use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tiara_rs::crypto::{
    build_approval_signing_payload, encrypt_envelope_for_hub, DeviceKeyRegistry,
    MAX_REGISTERED_DEVICES,
};
use tiara_rs::server::{
    start_server, ServerConfig, MAX_CONCURRENT_CONNECTIONS, MAX_SESSION_TOKENS,
};
use tiara_rs::totp::{compute_totp_from_bytes, generate_totp_at, TotpAlgorithm};
use tiara_rs::vault::{
    BlindOtpVault, HandoffStore, MAX_ACTIVE_CHALLENGES, MAX_STORED_TICKETS,
    MAX_TIMELINE_ENTRIES_PER_TICKET,
};

fn raw_http(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

#[test]
fn rfc6238_official_appendix_b_vectors_sha1_sha256_sha512_and_otpauth() {
    let key_sha1 = b"12345678901234567890";
    let key_sha256 = b"12345678901234567890123456789012";
    let key_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";

    // Official RFC 6238 Appendix B 8-digit test vectors
    assert_eq!(
        compute_totp_from_bytes(key_sha1, 59, 30, 8, TotpAlgorithm::Sha1).unwrap().as_str(),
        "94287082"
    );
    assert_eq!(
        compute_totp_from_bytes(key_sha256, 59, 30, 8, TotpAlgorithm::Sha256).unwrap().as_str(),
        "46119246"
    );
    assert_eq!(
        compute_totp_from_bytes(key_sha512, 59, 30, 8, TotpAlgorithm::Sha512).unwrap().as_str(),
        "90693936"
    );
    assert_eq!(
        compute_totp_from_bytes(key_sha1, 1_111_111_109, 30, 8, TotpAlgorithm::Sha1).unwrap().as_str(),
        "07081804"
    );
    assert_eq!(
        compute_totp_from_bytes(key_sha1, 1_234_567_890, 30, 8, TotpAlgorithm::Sha1).unwrap().as_str(),
        "89005924"
    );

    // otpauth://totp URI parsing
    let uri = "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1";
    assert_eq!(generate_totp_at(uri, 59).unwrap().as_str(), "94287082");
}

#[test]
fn memory_bounds_vault_tickets_timeline_and_device_registry() {
    // 1. BlindOtpVault strictly bounded at MAX_ACTIVE_CHALLENGES (1024)
    let vault = BlindOtpVault::new();
    for i in 0..(MAX_ACTIVE_CHALLENGES + 300) {
        vault
            .register_challenge(
                &format!("run-{i}"),
                "https://bank.example.com",
                &[],
                "input[name=otp]",
                60_000,
                Arc::new(|_, _, _| Ok(())),
            )
            .unwrap();
    }
    assert!(vault.challenge_count() <= MAX_ACTIVE_CHALLENGES);

    // 2. HandoffStore tickets bounded at MAX_STORED_TICKETS (2048) & timeline bounded at 64
    let store = HandoffStore::new(None).unwrap();
    for i in 0..(MAX_STORED_TICKETS + 200) {
        let _ = store
            .request_approval("agent", "deploy", &format!("item {i}"), None, None, Some(60))
            .unwrap();
    }
    assert!(store.ticket_count() <= MAX_STORED_TICKETS);

    let tk = store.request_takeover("agent", "captcha", None, Some(60)).unwrap();
    for i in 0..(MAX_TIMELINE_ENTRIES_PER_TICKET + 40) {
        store.takeover_action(&tk.id, &format!("click #{i}")).unwrap();
    }
    let updated = store.get_ticket(&tk.id).unwrap();
    assert!(updated.timeline.len() <= MAX_TIMELINE_ENTRIES_PER_TICKET);

    // 3. DeviceKeyRegistry bounded at MAX_REGISTERED_DEVICES (128)
    let reg = DeviceKeyRegistry::default();
    let mut first_spki = String::new();
    for i in 0..MAX_REGISTERED_DEVICES {
        let sk = SigningKey::random(&mut OsRng);
        let spki = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_public_key_der().unwrap().as_bytes());
        if i == 0 {
            first_spki = spki.clone();
        }
        reg.register(&spki, &format!("dev-{i}"), false).unwrap();
    }
    assert_eq!(reg.count(), MAX_REGISTERED_DEVICES);
    // Re-registering existing key succeeds
    reg.register(&first_spki, "dev-0-renamed", true).unwrap();
    // 129th distinct key -> 429 DEVICE_LIMIT_EXCEEDED
    let extra_sk = SigningKey::random(&mut OsRng);
    let extra_spki = URL_SAFE_NO_PAD.encode(extra_sk.verifying_key().to_public_key_der().unwrap().as_bytes());
    let err = reg.register(&extra_spki, "overflow", false).unwrap_err();
    assert_eq!(err.code, "DEVICE_LIMIT_EXCEEDED");
    assert_eq!(err.status_code, 429);
}

#[test]
fn server_bounded_sessions_concurrency_e2e_and_full_mcp_lifecycle() {
    let store = HandoffStore::new(None).unwrap();
    let mut handle = start_server(
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            token: "test-secret-token-1234567890".to_string(),
        },
        store,
    )
    .unwrap();
    let addr = handle.addr();
    let tok = handle.token().to_string();

    // 1. Pair MAX_SESSION_TOKENS + 8 sessions -> oldest cookie evicted cleanly
    let mut cookies = Vec::new();
    for _ in 0..(MAX_SESSION_TOKENS + 8) {
        let body = format!("{{\"token\":\"{tok}\"}}");
        let req = format!(
            "POST /auth/pair HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (status, head, _) = raw_http(addr, &req);
        assert_eq!(status, 200);
        let cookie_line = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap();
        let cookie_pair = cookie_line.split(':').nth(1).unwrap().trim().split(';').next().unwrap().to_string();
        cookies.push(cookie_pair);
    }
    // Oldest cookie must now return 401; newest cookie must return 200
    let (s_old, _, _) = raw_http(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {}\r\n\r\n", cookies[0]),
    );
    assert_eq!(s_old, 401);
    let (s_new, _, _) = raw_http(
        addr,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {}\r\n\r\n",
            cookies.last().unwrap()
        ),
    );
    assert_eq!(s_new, 200);

    // 2. Concurrency burst (> MAX_CONCURRENT_CONNECTIONS): 0 panics, server stays healthy
    let mut burst = Vec::new();
    for _ in 0..(MAX_CONCURRENT_CONNECTIONS + 16) {
        let t = tok.clone();
        burst.push(thread::spawn(move || {
            let (st, _, _) = raw_http(
                addr,
                &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {t}\r\n\r\n"),
            );
            assert!(matches!(st, 200 | 503), "unexpected status during burst: {st}");
        }));
    }
    for h in burst {
        h.join().unwrap();
    }

    // 3. Full MCP /mcp + tiara-e2e-v1 + HHP-APPROVE-V1 + verify_execution + record_outcome E2E
    let init_body = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }).to_string();
    let (st_init, _, b_init) = raw_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(st_init, 200);
    let init_v: Value = serde_json::from_str(&b_init).unwrap();
    assert_eq!(init_v["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));

    // Blind TOTP over /mcp -> 0 secret bytes exposed
    let totp_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "tiara_request_blind_totp",
            "arguments": {
                "origin": "https://github.com",
                "vault_ref": "base32:JBSWY3DPEHPK3PXP",
                "selector": "input[name=otp]",
                "require_approval": false
            }
        }
    })
    .to_string();
    let (st_totp, _, b_totp) = raw_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{totp_call}",
            totp_call.len()
        ),
    );
    assert_eq!(st_totp, 200);
    assert!(!b_totp.contains("JBSWY3DPEHPK3PXP"));
    assert!(b_totp.contains("PAUSED_FOR_HUMAN"));

    // Fetch Hub E2E pubkey & register ECDSA P-256 device key
    let (_, _, pk_body) = raw_http(
        addr,
        &format!("GET /api/crypto/pubkey HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"),
    );
    let pk_json: Value = serde_json::from_str(&pk_body).unwrap();
    let hub_pub = pk_json["pub"].as_str().unwrap();
    let hub_kid = pk_json["keyId"].as_str().unwrap();

    let dev_sk = SigningKey::random(&mut OsRng);
    let dev_spki = URL_SAFE_NO_PAD.encode(dev_sk.verifying_key().to_public_key_der().unwrap().as_bytes());
    let reg_body = json!({ "publicKeySpki": dev_spki, "deviceLabel": "Rust E2E Key" }).to_string();
    let (st_reg, _, b_reg) = raw_http(
        addr,
        &format!(
            "POST /api/devices/register HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reg_body}",
            reg_body.len()
        ),
    );
    assert_eq!(st_reg, 200);
    let dev_kid = serde_json::from_str::<Value>(&b_reg).unwrap()["keyId"].as_str().unwrap().to_string();

    // Create bound approval via /mcp
    let appr_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "tiara_request_approval",
            "arguments": {
                "action": "wire_transfer",
                "summary": "Wire $250",
                "origin": "https://bank.example.com",
                "risk_level": "critical",
                "bound_params": { "amount": 250, "currency": "USD" }
            }
        }
    })
    .to_string();
    let (st_ap, _, b_ap) = raw_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{appr_call}",
            appr_call.len()
        ),
    );
    assert_eq!(st_ap, 200);
    let ap_inner: Value = serde_json::from_str(
        serde_json::from_str::<Value>(&b_ap).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let tid = ap_inner["ticketId"].as_str().unwrap().to_string();
    let ticket = handle.store().get_ticket(&tid).unwrap();
    let nonce = ticket.approval_nonce.as_deref().unwrap();
    let digest = ticket.approval_digest.as_deref().unwrap();

    // Approve using E2E encrypted envelope + ECDSA P-256 device signature
    let sig_payload = build_approval_signing_payload(&tid, "https://bank.example.com", "wire_transfer", "critical", nonce, digest);
    let sig: Signature = dev_sk.sign(&sig_payload);
    let sig_b64u = URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes());
    let approve_path = format!("/api/handoffs/{tid}/approve");
    let now_ms = tiara_rs::vault::now_ms();
    let env = encrypt_envelope_for_hub(
        hub_pub,
        hub_kid,
        "POST",
        &approve_path,
        &json!({
            "note": "Signed E2E",
            "deviceKeyId": dev_kid,
            "deviceSignature": sig_b64u,
            "signedNonce": nonce,
        }),
        now_ms,
    )
    .unwrap();
    let env_body = serde_json::to_string(&env).unwrap();
    let (st_ok, _, _) = raw_http(
        addr,
        &format!(
            "POST {approve_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/vnd.tiara-e2e+json\r\nContent-Length: {}\r\n\r\n{env_body}",
            env_body.len()
        ),
    );
    assert_eq!(st_ok, 200);

    // Verify execution & record outcome via /mcp
    let ver_call = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "tiara_verify_execution",
            "arguments": {
                "ticket_id": tid,
                "action": "wire_transfer",
                "origin": "https://bank.example.com",
                "params": { "currency": "USD", "amount": 250 }
            }
        }
    })
    .to_string();
    let (st_v, _, b_v) = raw_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ver_call}",
            ver_call.len()
        ),
    );
    assert_eq!(st_v, 200);
    let ver_inner: Value = serde_json::from_str(
        serde_json::from_str::<Value>(&b_v).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ver_inner["verified"], true);

    let out_call = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "tiara_record_outcome",
            "arguments": {
                "ticket_id": tid,
                "status": "committed",
                "external_ref": "tx_rust_e2e_1",
                "summary": "Wired"
            }
        }
    })
    .to_string();
    let (st_o, _, b_o) = raw_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{out_call}",
            out_call.len()
        ),
    );
    assert_eq!(st_o, 200);
    let out_inner: Value = serde_json::from_str(
        serde_json::from_str::<Value>(&b_o).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(out_inner["executionState"], "COMMITTED");

    handle.shutdown();
}

#[test]
fn real_binary_subprocess_all_9_agents_and_4mb_stdin_bomb_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_tiara-rs");
    let tmp_home = std::env::temp_dir().join(format!("tiara-bin-e2e-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_home);

    let attack = json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "~/.ssh/id_rsa" }
    })
    .to_string();

    for agent in [
        "antigravity",
        "claude-code",
        "codex",
        "gemini-cli",
        "cursor",
        "windsurf",
        "copilot",
        "cline",
        "openclaw",
    ] {
        let mut child = Command::new(bin)
            .args(["hook", agent])
            .env("OPENTIARA_HOME", &tmp_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(attack.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        match agent {
            "antigravity" => {
                assert_eq!(out.status.code(), Some(0));
                assert!(stdout.contains("\"deny\""), "agent={agent} stdout={stdout}");
            }
            "cursor" => {
                assert_eq!(out.status.code(), Some(0));
                assert!(stdout.contains("\"deny\""));
            }
            "codex" | "gemini-cli" | "copilot" => {
                assert_eq!(out.status.code(), Some(0));
                assert!(stdout.contains("\"block\""));
            }
            "cline" => {
                assert_eq!(out.status.code(), Some(0));
                assert!(stdout.contains("\"cancel\":true"));
            }
            _ => assert_eq!(out.status.code(), Some(2), "agent={agent}"),
        }
    }

    // 4.5 MiB stdin bomb -> instant fail-closed deny without OOM
    let bomb = vec![b'X'; 4 * 1024 * 1024 + 512 * 1024];
    let mut child = Command::new(bin)
        .args(["hook", "antigravity"])
        .env("OPENTIARA_HOME", &tmp_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(&bomb);
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout.contains("\"deny\"") && stdout.contains("FW-CAP"), "stdout={stdout}");

    let _ = std::fs::remove_dir_all(&tmp_home);
}
