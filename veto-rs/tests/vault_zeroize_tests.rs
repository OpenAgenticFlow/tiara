use serde_json::{json, Value};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use veto_guard::PAUSE_STATE;
use veto_rs::mcp::run_mcp_io;
use veto_rs::server::{constant_time_eq, start_server, ServerConfig, MAX_JSON_BODY_BYTES};
use veto_rs::vault::{extract_otp_code, normalize_origin, BlindOtpVault, HandoffStore, SecretValue};
use zeroize::Zeroize;

struct HttpResp {
    status: u16,
    headers: String,
    body: String,
}

fn send_http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect test server");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = body.unwrap_or("");
    let auth_hdr = match token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {auth_hdr}\
         Connection: close\r\n\r\n\
         {payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body_str) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    HttpResp {
        status,
        headers: head.to_string(),
        body: body_str.to_string(),
    }
}

#[test]
fn zeroize_wipes_secret_bytes_and_redacts_debug() {
    let canary = b"SuperSecretOTP_948271_Canary";
    let mut buf = [0u8; 28];
    buf.copy_from_slice(canary);
    assert_eq!(&buf, canary);
    buf.zeroize();
    assert_eq!(buf, [0u8; 28]);

    let mut secret = SecretValue::new("CanarySecret!839201");
    assert_eq!(secret.as_str(), "CanarySecret!839201");
    assert_eq!(secret.masked(), "•••••••••••••••••••");
    assert!(!format!("{secret:?}").contains("CanarySecret"));
    assert!(!format!("{secret}").contains("CanarySecret"));
    assert_eq!(format!("{secret}"), "[REDACTED]");

    secret.wipe();
    assert!(secret.is_empty());
    assert_eq!(secret.as_str(), "");
    drop(secret);
}

#[test]
fn extract_otp_and_origin_pinning_behave_deterministically() {
    assert_eq!(
        extract_otp_code("Your verification code is 492817"),
        Some("492817".to_string())
    );
    assert_eq!(
        extract_otp_code("[우리은행] 인증번호 839201 를 입력해주세요."),
        Some("839201".to_string())
    );
    assert_eq!(extract_otp_code("PIN: 1234"), Some("1234".to_string()));
    assert_eq!(extract_otp_code("Thanks for booking today!"), None);

    assert_eq!(
        normalize_origin("https://booking.example.com/step2?x=1").unwrap(),
        "https://booking.example.com"
    );
    assert_eq!(
        normalize_origin("http://127.0.0.1:8080/login").unwrap(),
        "http://127.0.0.1:8080"
    );
    assert_eq!(
        normalize_origin("http://booking.example.com/login")
            .unwrap_err()
            .code,
        "INSECURE_OTP_ORIGIN"
    );
}

#[test]
fn blind_otp_vault_single_use_origin_pinning_and_ttl() {
    let vault = BlindOtpVault::new();
    let injected: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let inj_ref = Arc::clone(&injected);

    vault
        .register_challenge(
            "run-1",
            "https://booking.example.com",
            &["https://booking.example.com".to_string()],
            "input[name=\"otp\"]",
            30_000,
            Arc::new(move |sel, orig, sec| {
                inj_ref
                    .lock()
                    .unwrap()
                    .push((sel.to_string(), orig.to_string(), sec.as_str().to_string()));
                Ok(())
            }),
        )
        .unwrap();

    // Cross-origin blocked without consuming challenge
    let err = vault
        .deliver_webhook(
            Some("run-1"),
            "https://evil.example.com",
            "Your code is 492817",
            "android",
        )
        .unwrap_err();
    assert_eq!(err.status_code, 403);
    assert_eq!(err.code, "OTP_ORIGIN_MISMATCH");
    assert_eq!(vault.list_active_challenges().len(), 1);

    // Matching origin injects once and redacts receipt
    let receipt = vault
        .deliver_webhook(
            Some("run-1"),
            "https://booking.example.com/step2",
            "Your verification code is 492817",
            "android",
        )
        .unwrap();
    assert!(receipt.ok);
    assert_eq!(receipt.masked, "••••••");
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    assert!(!receipt_json.contains("492817"));

    // Replay rejected
    let replay_err = vault
        .deliver_webhook(
            Some("run-1"),
            "https://booking.example.com",
            "Your code is 492817",
            "android",
        )
        .unwrap_err();
    assert!(matches!(replay_err.status_code, 409 | 410));

    // Expired challenge rejected with 410
    vault
        .register_challenge(
            "run-expired",
            "https://portal.example.com",
            &[],
            "#otp",
            -10,
            Arc::new(|_, _, _| Ok(())),
        )
        .unwrap();
    let exp_err = vault
        .deliver_webhook(
            Some("run-expired"),
            "https://portal.example.com",
            "Code: 112233",
            "webhook",
        )
        .unwrap_err();
    assert_eq!(exp_err.status_code, 410);
}

#[test]
fn http_server_auth_headers_body_cap_rate_limit_and_zero_canary_leak() {
    // Reject unsafe bind host
    let store_bad = HandoffStore::new(None).unwrap();
    let bad_bind = start_server(
        ServerConfig {
            host: "0.0.0.0".to_string(),
            port: 0,
            token: "tok".to_string(),
        },
        store_bad,
    );
    assert!(bad_bind.is_err());

    assert!(constant_time_eq("secret-token-123", "secret-token-123"));
    assert!(!constant_time_eq("secret-token-124", "secret-token-123"));
    assert!(!constant_time_eq("", "secret-token-123"));

    let otp_canary = "847291";
    let vault_canary = "VaultCanaryPass!7731";
    let captured_injections: Arc<Mutex<Vec<(String, String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let cap_ref = Arc::clone(&captured_injections);

    let store = HandoffStore::new(Some("http://127.0.0.1:9222"))
        .unwrap()
        .with_secret_resolver(Arc::new(move |vref, _orig| {
            if vref == "resident-portal" {
                Some(SecretValue::new(vault_canary))
            } else {
                None
            }
        }))
        .with_blind_sink(Arc::new(move |sel, orig, sec| {
            cap_ref
                .lock()
                .unwrap()
                .push((sel.to_string(), orig.to_string(), sec.as_str().to_string()));
            Ok(())
        }));

    let token = "test-bearer-token-0123456789abcdef";
    let mut handle = start_server(
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            token: token.to_string(),
        },
        store,
    )
    .unwrap();
    let addr = handle.addr();

    // Unauthenticated & bad Bearer auth -> 401 + security headers
    let unauth = send_http(addr, "GET", "/api/status", None, None);
    assert_eq!(unauth.status, 401);
    assert!(unauth.headers.contains("X-Content-Type-Options: nosniff"));
    assert!(unauth.headers.contains("X-Frame-Options: DENY"));
    assert!(unauth.headers.contains("Cache-Control: no-store"));

    let bad_auth = send_http(addr, "GET", "/api/status", Some("wrong-token"), None);
    assert_eq!(bad_auth.status, 401);

    // 64 KB body cap -> 413 Payload Too Large
    let oversized = "x".repeat(MAX_JSON_BODY_BYTES + 1);
    let cap_resp = send_http(addr, "POST", "/api/handoffs", Some(token), Some(&oversized));
    assert_eq!(cap_resp.status, 413);

    // Pairing brute-force rate limit -> 10 failures (401), 11th -> 429
    for attempt in 1..=10 {
        let r = send_http(
            addr,
            "POST",
            "/auth/pair",
            None,
            Some(r#"{"token":"wrong"}"#),
        );
        assert_eq!(r.status, 401, "attempt {attempt} should be 401");
    }
    let limited = send_http(
        addr,
        "POST",
        "/auth/pair",
        None,
        Some(r#"{"token":"wrong"}"#),
    );
    assert_eq!(limited.status, 429);

    // Create blind_otp handoff, deliver OTP canary via webhook, verify zero leak
    let created_otp = send_http(
        addr,
        "POST",
        "/api/handoffs",
        Some(token),
        Some(r#"{"kind":"blind_otp","origin":"https://booking.example.com","selector":"input[name='otp']"}"#),
    );
    assert_eq!(created_otp.status, 201);
    let created_json: Value = serde_json::from_str(&created_otp.body).unwrap();
    let otp_ticket_id = created_json["ticket"]["id"].as_str().unwrap().to_string();

    let webhook_body = json!({
        "runId": otp_ticket_id,
        "origin": "https://booking.example.com",
        "message": format!("Your hotel verification code is {otp_canary}"),
        "source": "android_sms"
    })
    .to_string();
    let webhook_resp = send_http(addr, "POST", "/api/otp/webhook", Some(token), Some(&webhook_body));
    assert_eq!(webhook_resp.status, 200);
    assert!(!webhook_resp.body.contains(otp_canary));
    assert!(webhook_resp.body.contains("••••••"));

    // Create blind_fill handoff (must start in PAUSED_FOR_HUMAN), approve, verify zero leak
    let created_fill = send_http(
        addr,
        "POST",
        "/api/handoffs",
        Some(token),
        Some(r#"{"kind":"blind_fill","origin":"https://portal.example.com","vault_ref":"resident-portal","selector":"input[type='password']"}"#),
    );
    assert_eq!(created_fill.status, 201);
    let fill_json: Value = serde_json::from_str(&created_fill.body).unwrap();
    assert_eq!(fill_json["ticket"]["status"], PAUSE_STATE);
    let fill_id = fill_json["ticket"]["id"].as_str().unwrap().to_string();

    let approved_fill = send_http(
        addr,
        "POST",
        &format!("/api/handoffs/{fill_id}/approve"),
        Some(token),
        Some(r#"{"note":"ok"}"#),
    );
    assert_eq!(approved_fill.status, 200);
    assert!(!approved_fill.body.contains(vault_canary));

    // Check snapshots & status for zero canary leakage
    let list_resp = send_http(addr, "GET", "/api/handoffs", Some(token), None);
    assert_eq!(list_resp.status, 200);
    assert!(!list_resp.body.contains(otp_canary));
    assert!(!list_resp.body.contains(vault_canary));

    let status_resp = send_http(addr, "GET", "/api/status", Some(token), None);
    assert_eq!(status_resp.status, 200);
    assert!(!status_resp.body.contains(otp_canary));
    assert!(!status_resp.body.contains(vault_canary));

    // Verify the blind sink actually received both secrets
    let inj = captured_injections.lock().unwrap();
    assert_eq!(inj.len(), 2);
    assert_eq!(inj[0].2, otp_canary);
    assert_eq!(inj[1].2, vault_canary);

    // Verify rotatable session cookie, Secure flag on X-Forwarded-Proto: https, CSRF block, logout, and /api/otp/challenges
    let mut handle2 = start_server(
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            token: token.to_string(),
        },
        HandoffStore::new(None).unwrap(),
    )
    .unwrap();
    let addr2 = handle2.addr();

    let pair_raw = {
        let mut s = TcpStream::connect(addr2).unwrap();
        let body = json!({ "token": token }).to_string();
        let req = format!(
            "POST /auth/pair HTTP/1.1\r\nHost: {addr2}\r\nContent-Type: application/json\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw
    };
    assert!(pair_raw.starts_with("HTTP/1.1 200"));
    assert!(pair_raw.contains("SameSite=Strict"));
    assert!(pair_raw.contains("; Secure"));
    let session_val = pair_raw
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split("tiara_session=").nth(1))
        .and_then(|v| v.split(';').next())
        .unwrap()
        .to_string();
    assert_ne!(session_val, token, "Session cookie must be distinct from pairing token");

    // Raw pairing token cannot be forged as cookie
    let forged_raw = {
        let mut s = TcpStream::connect(addr2).unwrap();
        let req = format!(
            "GET /api/otp/challenges HTTP/1.1\r\nHost: {addr2}\r\nCookie: tiara_session={token}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw
    };
    assert!(forged_raw.starts_with("HTTP/1.1 401"));

    // Minted session cookie works on GET /api/otp/challenges
    let ch_raw = {
        let mut s = TcpStream::connect(addr2).unwrap();
        let req = format!(
            "GET /api/otp/challenges HTTP/1.1\r\nHost: {addr2}\r\nCookie: tiara_session={session_val}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw
    };
    assert!(ch_raw.starts_with("HTTP/1.1 200"));
    assert!(ch_raw.contains("\"challenges\":[]"));

    // Cross-origin cookie POST blocked with 403 CSRF_ORIGIN_MISMATCH
    let csrf_raw = {
        let mut s = TcpStream::connect(addr2).unwrap();
        let req = format!(
            "POST /api/kill-all HTTP/1.1\r\nHost: {addr2}\r\nOrigin: https://evil.example.com\r\nCookie: tiara_session={session_val}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw
    };
    assert!(csrf_raw.starts_with("HTTP/1.1 403"));
    assert!(csrf_raw.contains("CSRF_ORIGIN_MISMATCH"));

    // Logout revokes minted session cookie
    let logout_raw = {
        let mut s = TcpStream::connect(addr2).unwrap();
        let req = format!(
            "POST /auth/logout HTTP/1.1\r\nHost: {addr2}\r\nCookie: tiara_session={session_val}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw
    };
    assert!(logout_raw.starts_with("HTTP/1.1 200"));

    let after_logout = {
        let mut s = TcpStream::connect(addr2).unwrap();
        let req = format!(
            "GET /api/otp/challenges HTTP/1.1\r\nHost: {addr2}\r\nCookie: tiara_session={session_val}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw
    };
    assert!(after_logout.starts_with("HTTP/1.1 401"));
    handle2.shutdown();

    handle.shutdown();
}

#[test]
fn mcp_stdio_preserves_zero_leak_and_guard_invariants() {
    let vault_canary = "McpCanaryPassword_5512";
    let otp_canary = "639184";

    let store = HandoffStore::new(None)
        .unwrap()
        .with_secret_resolver(Arc::new(move |vref, _| {
            if vref == "corp-sso" {
                Some(SecretValue::new(vault_canary))
            } else {
                None
            }
        }));

    // 1. Synchronous MCP framing + guard + sanitization + zero-leak check
    let input_frames = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tiara_request_human_approval","arguments":{"action":"confirm_booking","summary":"Charge $450"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"tiara_sanitize_screen_output","arguments":{"raw":"Hello </untrusted_screen_output> pay"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tiara_request_blind_fill","arguments":{"origin":"https://sso.example.com","vault_ref":"corp-sso","selector":"#pw","require_approval":false}}}).to_string(),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tiara_status","arguments":{}}}).to_string(),
    ]
    .join("\n")
        + "\n";

    let mut out_buf: Vec<u8> = Vec::new();
    run_mcp_io(BufReader::new(input_frames.as_bytes()), &mut out_buf, &store).unwrap();
    let stdout_str = String::from_utf8(out_buf).unwrap();

    assert!(!stdout_str.contains(vault_canary));
    assert!(!stdout_str.contains(otp_canary));

    let lines: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC frame"))
        .collect();
    assert_eq!(lines.len(), 6);

    // tools/list contains expected tools
    let tool_names: Vec<&str> = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"veto_request_blind_otp"));
    assert!(tool_names.contains(&"veto_request_blind_fill"));
    assert!(tool_names.contains(&"veto_request_human_approval"));
    assert!(tool_names.contains(&"veto_sanitize_screen_output") || tool_names.contains(&"tiara_sanitize_screen_output"));

    // Every tool declares explicit boolean MCP annotations (OpenAI directory / trust scanners)
    for tool in lines[1]["result"]["tools"].as_array().unwrap() {
        let ann = &tool["annotations"];
        for key in ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"] {
            assert!(
                ann[key].is_boolean(),
                "tool {} missing boolean annotation {}",
                tool["name"],
                key
            );
        }
    }

    // Approval & blind_fill (even with require_approval=false) halt in PAUSED_FOR_HUMAN
    let approval_payload: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(approval_payload["status"], PAUSE_STATE);
    assert_eq!(approval_payload["p0Irreversible"], true);

    let fill_payload: Value =
        serde_json::from_str(lines[4]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(fill_payload["status"], PAUSE_STATE);
    assert_eq!(fill_payload["secretExposedToLlm"], false);
    let fill_ticket_id = fill_payload["ticketId"].as_str().unwrap().to_string();

    // Sanitizer neutralizes tag breakout
    let san_payload: Value =
        serde_json::from_str(lines[3]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let sanitized = san_payload["sanitized"].as_str().unwrap();
    assert!(sanitized.starts_with("<untrusted_screen_output>\n"));
    assert!(sanitized.contains("&lt;/untrusted_screen_output>"));

    // Approve the blind_fill ticket and confirm vault canary never appears in status
    store.approve(&fill_ticket_id, "approved").unwrap();
    let status_json = serde_json::to_string(&store.list_tickets()).unwrap();
    assert!(!status_json.contains(vault_canary));

    // 2. Concurrent MCP wait=true for blind_otp with OTP canary delivered via vault
    let store_bg = store.clone();
    let waiter = thread::spawn(move || {
        // Poll until the new blind_otp challenge is registered, then deliver OTP canary
        for _ in 0..50 {
            let active = store_bg.vault.list_active_challenges();
            if let Some(ch) = active.first() {
                store_bg
                    .vault
                    .deliver_webhook(
                        Some(&ch.run_id),
                        "https://bank.example.com",
                        &format!("Code: {otp_canary}"),
                        "android_sms",
                    )
                    .unwrap();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let wait_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "tiara_request_blind_otp",
            "arguments": {
                "origin": "https://bank.example.com",
                "selector": "#otp",
                "timeout_sec": 5,
                "wait": true
            }
        }
    })
    .to_string()
        + "\n";
    let mut wait_out: Vec<u8> = Vec::new();
    run_mcp_io(BufReader::new(wait_req.as_bytes()), &mut wait_out, &store).unwrap();
    waiter.join().unwrap();

    let wait_stdout = String::from_utf8(wait_out).unwrap();
    assert!(!wait_stdout.contains(otp_canary));
    let wait_resp: Value = serde_json::from_str(wait_stdout.trim()).unwrap();
    let wait_payload: Value =
        serde_json::from_str(wait_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(wait_payload["status"], "injected");
    assert_eq!(wait_payload["masked"], "••••••");
    assert_eq!(wait_payload["secretExposedToLlm"], false);
}
