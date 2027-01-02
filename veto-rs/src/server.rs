use crate::crypto::{
    is_e2e_content_type, ApprovalVerifyRequest, DeviceKeyRegistry, E2eEnvelope, TiaraE2eHub,
};
use crate::vault::{generate_token, lock_unpoisoned, HandoffStore, HandoffTicket, VaultError};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use veto_guard::assert_safe_bind_host;
use zeroize::Zeroizing;

pub const MAX_JSON_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;
pub const MAX_SESSION_TOKENS: usize = 32;
const MAX_RATE_LIMIT_KEYS: usize = 2048;
const MAX_FAILED_PAIR_ATTEMPTS: u32 = 10;
const PAIR_RATE_WINDOW: Duration = Duration::from_secs(60);

struct ServerContext {
    expected_token: Zeroizing<String>,
    safe_host: String,
    store: HandoffStore,
    rate_limiter: Mutex<RateLimiter>,
    session_tokens: Mutex<VecDeque<Zeroizing<String>>>,
    e2e_hub: TiaraE2eHub,
    device_registry: DeviceKeyRegistry,
}

struct ConnectionPermit(Arc<AtomicUsize>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub token: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 7742,
            token: generate_token(),
        }
    }
}

pub struct ServerHandle {
    addr: SocketAddr,
    host: String,
    token: String,
    store: HandoffStore,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn store(&self) -> &HandoffStore {
        &self.store
    }

    pub fn shutdown(&mut self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            let _ = TcpStream::connect(self.addr);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Default)]
struct RateLimiter {
    attempts: HashMap<String, (u32, Instant)>,
}

impl RateLimiter {
    fn is_limited(&mut self, key: &str) -> bool {
        let now = Instant::now();
        if let Some((count, reset_at)) = self.attempts.get(key) {
            if now >= *reset_at {
                self.attempts.remove(key);
                return false;
            }
            return *count >= MAX_FAILED_PAIR_ATTEMPTS;
        }
        false
    }

    fn record_failure(&mut self, key: &str) {
        let now = Instant::now();
        if self.attempts.len() >= MAX_RATE_LIMIT_KEYS {
            self.attempts.retain(|_, (_, reset_at)| now < *reset_at);
            if self.attempts.len() >= MAX_RATE_LIMIT_KEYS {
                if let Some(evict) = self
                    .attempts
                    .iter()
                    .min_by_key(|(_, (_, reset_at))| *reset_at)
                    .map(|(k, _)| k.clone())
                {
                    self.attempts.remove(&evict);
                }
            }
        }
        match self.attempts.get_mut(key) {
            Some((count, reset_at)) if now < *reset_at => {
                *count = count.saturating_add(1);
            }
            _ => {
                self.attempts
                    .insert(key.to_string(), (1, now + PAIR_RATE_WINDOW));
            }
        }
    }

    fn clear(&mut self, key: &str) {
        self.attempts.remove(key);
    }
}

pub fn constant_time_eq(candidate: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let cb = candidate.as_bytes();
    let eb = expected.as_bytes();
    let max_len = cb.len().max(eb.len());
    let mut diff: usize = cb.len() ^ eb.len();
    if cb.is_empty() {
        diff |= 1;
    }
    for i in 0..max_len {
        let a = cb.get(i).copied().unwrap_or(0);
        let b = eb.get(i).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    black_box(diff) == 0
}

pub fn start_server(
    config: ServerConfig,
    store: HandoffStore,
) -> Result<ServerHandle, VaultError> {
    let safe_host = assert_safe_bind_host(&config.host)
        .map_err(|e| VaultError::new(e.code, 403, e.message))?;
    let bind_addr = if safe_host.contains(':') && !safe_host.starts_with('[') {
        format!("[{safe_host}]:{}", config.port)
    } else {
        format!("{safe_host}:{}", config.port)
    };
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| VaultError::new("BIND_FAILED", 500, format!("Failed to bind {bind_addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| VaultError::new("BIND_FAILED", 500, format!("Failed to read local_addr: {e}")))?;

    let stop = Arc::new(AtomicBool::new(false));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let ctx = Arc::new(ServerContext {
        expected_token: Zeroizing::new(config.token.clone()),
        safe_host: safe_host.clone(),
        store: store.clone(),
        rate_limiter: Mutex::new(RateLimiter::default()),
        session_tokens: Mutex::new(VecDeque::with_capacity(MAX_SESSION_TOKENS)),
        e2e_hub: TiaraE2eHub::generate(),
        device_registry: DeviceKeyRegistry::default(),
    });
    let stop_clone = Arc::clone(&stop);

    let join = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = incoming else { continue };
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_CONCURRENT_CONNECTIONS {
                active_conns.fetch_sub(1, Ordering::AcqRel);
                let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
                let _ = send_json(
                    &mut stream,
                    503,
                    &json!({ "error": "Server busy", "code": "TOO_MANY_CONNECTIONS" }),
                    None,
                );
                continue;
            }
            let permit = ConnectionPermit(Arc::clone(&active_conns));
            let ctx_ref = Arc::clone(&ctx);
            thread::spawn(move || {
                let _permit = permit;
                let _ = handle_connection(stream, &ctx_ref);
            });
        }
    });

    Ok(ServerHandle {
        addr: local_addr,
        host: safe_host,
        token: config.token,
        store,
        stop,
        join: Some(join),
    })
}

fn parse_api_body(
    method: &str,
    pathname: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    e2e_hub: &TiaraE2eHub,
) -> Result<Value, VaultError> {
    let ct = headers.get("content-type").map(|s| s.as_str());
    if is_e2e_content_type(ct) {
        let env: E2eEnvelope = serde_json::from_slice(body_bytes).map_err(|_| {
            VaultError::new("E2E_INVALID_ENVELOPE", 400, "Malformed E2E envelope JSON")
        })?;
        return e2e_hub.decrypt_envelope(method, pathname, &env);
    }
    parse_json_object(body_bytes)
}

fn is_untrusted_mcp_caller(headers: &HashMap<String, String>) -> bool {
    let opentiara_caller = headers
        .get("x-openveto-caller")
        .or_else(|| headers.get("x-opentiara-caller"))
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if opentiara_caller == "mcp-bridge" || opentiara_caller == "mcp-agent" {
        return true;
    }
    headers
        .get("x-tiara-mcp-caller")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

fn is_strictly_loopback_request(peer_key: &str, headers: &HashMap<String, String>) -> bool {
    let is_loopback_ip = matches!(peer_key, "127.0.0.1" | "::1" | "::ffff:127.0.0.1");
    if !is_loopback_ip {
        return false;
    }
    !headers.contains_key("cf-connecting-ip")
        && !headers.contains_key("x-forwarded-for")
        && !headers.contains_key("tailscale-user-login")
}

fn redact_ticket_for_caller(ticket: &HandoffTicket, is_human_caller: bool) -> Value {
    let mut val = serde_json::to_value(ticket).unwrap_or_else(|_| json!({}));
    if !is_human_caller {
        if let Some(obj) = val.as_object_mut() {
            obj.remove("approvalNonce");
            obj.remove("tabWsUrl");
        }
    }
    val
}

fn handle_connection(mut stream: TcpStream, ctx: &ServerContext) -> std::io::Result<()> {
    let expected_token = ctx.expected_token.as_str();
    let safe_host = ctx.safe_host.as_str();
    let store = &ctx.store;
    let rate_limiter = &ctx.rate_limiter;
    let session_tokens = &ctx.session_tokens;
    let e2e_hub = &ctx.e2e_hub;
    let device_registry = &ctx.device_registry;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let peer_key = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "local".to_string());

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.trim_end_matches(['\r', '\n']).split_whitespace().collect();
    if parts.len() < 2 {
        return send_json(&mut stream, 400, &json!({ "error": "Malformed HTTP request line" }), None);
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_target = parts[1];
    let (pathname, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_bytes = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > 16 * 1024 {
            return send_json(&mut stream, 431, &json!({ "error": "Headers too large" }), None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length: usize = match headers.get("content-length") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                return send_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Invalid Content-Length", "code": "INVALID_CONTENT_LENGTH" }),
                    None,
                );
            }
        },
        None => 0,
    };

    if content_length > MAX_JSON_BODY_BYTES {
        let to_drain = content_length.min(256 * 1024) as u64;
        let _ = std::io::copy(&mut reader.by_ref().take(to_drain), &mut std::io::sink());
        return send_json(
            &mut stream,
            413,
            &json!({ "error": "Request body exceeds 64 KB limit.", "code": "PAYLOAD_TOO_LARGE" }),
            None,
        );
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body_bytes = if is_chunked {
        match read_chunked_capped(&mut reader, MAX_JSON_BODY_BYTES) {
            Ok(b) => b,
            Err(ReadCapError::TooLarge) => {
                return send_json(
                    &mut stream,
                    413,
                    &json!({ "error": "Request body exceeds 64 KB limit.", "code": "PAYLOAD_TOO_LARGE" }),
                    None,
                );
            }
            Err(ReadCapError::Io) => {
                return send_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Malformed chunked request body.", "code": "INVALID_BODY" }),
                    None,
                );
            }
        }
    } else if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        if reader.read_exact(&mut buf).is_err() {
            return send_json(
                &mut stream,
                400,
                &json!({ "error": "Incomplete request body." }),
                None,
            );
        }
        buf
    } else {
        Vec::new()
    };

    // Route: POST /auth/pair
    if method == "POST" && pathname == "/auth/pair" {
        if lock_unpoisoned(rate_limiter).is_limited(&peer_key) {
            return send_json(
                &mut stream,
                429,
                &json!({
                    "error": "Too many failed pairing attempts; retry in 60s.",
                    "code": "RATE_LIMITED"
                }),
                None,
            );
        }
        let body = match parse_json_object(&body_bytes) {
            Ok(v) => v,
            Err(err) => return send_vault_error(&mut stream, &err),
        };
        let candidate = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
        if !constant_time_eq(candidate, expected_token) {
            lock_unpoisoned(rate_limiter).record_failure(&peer_key);
            return send_json(&mut stream, 401, &json!({ "error": "Invalid pairing token" }), None);
        }
        lock_unpoisoned(rate_limiter).clear(&peer_key);
        let minted = Zeroizing::new(generate_token());
        {
            let mut sessions = lock_unpoisoned(session_tokens);
            if sessions.len() >= MAX_SESSION_TOKENS {
                sessions.pop_front();
            }
            sessions.push_back(minted.clone());
        }
        let cookie = build_session_cookie(minted.as_str(), &headers);
        return send_json(&mut stream, 200, &json!({ "ok": true }), Some(&cookie));
    }

    // Route: POST /auth/logout
    if method == "POST" && pathname == "/auth/logout" {
        let cookie_val = extract_cookie_token(&headers);
        if !cookie_val.is_empty() {
            let mut sessions = lock_unpoisoned(session_tokens);
            sessions.retain(|s| !constant_time_eq(&cookie_val, s.as_str()));
        }
        let clear = build_clear_cookie(&headers);
        return send_json(&mut stream, 200, &json!({ "ok": true }), Some(&clear));
    }

    // Route: POST /auth/revoke-sessions
    if method == "POST" && pathname == "/auth/revoke-sessions" {
        let bearer = extract_bearer_token(&headers);
        let bearer_ok = !bearer.is_empty() && constant_time_eq(&bearer, expected_token);
        let cookie_val = extract_cookie_token(&headers);
        let cookie_ok = !bearer_ok && !cookie_val.is_empty() && {
            let sessions = lock_unpoisoned(session_tokens);
            sessions.iter().any(|s| constant_time_eq(&cookie_val, s.as_str()))
        };
        if !bearer_ok && !cookie_ok {
            return send_json(&mut stream, 401, &json!({ "error": "Unauthorized" }), None);
        }
        if is_untrusted_mcp_caller(&headers)
            || (!cookie_ok && !is_strictly_loopback_request(&peer_key, &headers))
        {
            return send_json(
                &mut stream,
                403,
                &json!({ "error": "Human session or direct loopback operator required.", "code": "HUMAN_SESSION_REQUIRED" }),
                None,
            );
        }
        let mut sessions = lock_unpoisoned(session_tokens);
        let revoked = sessions.len();
        sessions.clear();
        let clear = build_clear_cookie(&headers);
        return send_json(
            &mut stream,
            200,
            &json!({ "ok": true, "revoked": revoked }),
            Some(&clear),
        );
    }

    // Authenticated Streamable HTTP MCP transport (/mcp) for Docker, VMs & remote agents
    if pathname == "/mcp" {
        let bearer = extract_bearer_token(&headers);
        let bearer_ok = !bearer.is_empty() && constant_time_eq(&bearer, expected_token);
        let cookie_ok = if bearer_ok {
            false
        } else {
            let cookie_val = extract_cookie_token(&headers);
            if cookie_val.is_empty() {
                false
            } else {
                let sessions = lock_unpoisoned(session_tokens);
                let mut hit = false;
                for s in sessions.iter() {
                    if constant_time_eq(&cookie_val, s.as_str()) {
                        hit = true;
                    }
                }
                hit
            }
        };
        if !bearer_ok && !cookie_ok {
            return send_json(&mut stream, 401, &json!({ "error": "Unauthorized" }), None);
        }
        if cookie_ok && method != "GET" && method != "HEAD" {
            if let Err(err) = check_cookie_csrf(&headers) {
                return send_vault_error(&mut stream, &err);
            }
        }
        if method == "DELETE" {
            return send_json(&mut stream, 200, &json!({ "ok": true }), None);
        }
        if method != "POST" {
            return send_json(&mut stream, 405, &json!({ "error": "Method Not Allowed" }), None);
        }
        let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
            Ok(v) => v,
            Err(err) => return send_vault_error(&mut stream, &err),
        };
        let is_init = body.get("method").and_then(|v| v.as_str()) == Some("initialize");
        let resp_opt = crate::mcp::handle_jsonrpc_message(&body, store);
        return match resp_opt {
            Some(resp) => {
                let sid = if is_init {
                    Some(format!("Mcp-Session-Id: {}", crate::vault::generate_uuid_v4()))
                } else {
                    headers
                        .get("mcp-session-id")
                        .map(|s| format!("Mcp-Session-Id: {}", s.trim()))
                };
                send_json_with_extra_header(&mut stream, 200, &resp, sid.as_deref())
            }
            None => {
                let res = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
                stream.write_all(res.as_bytes())?;
                stream.flush()
            }
        };
    }

    // All /api/* routes require constant-time Bearer or minted tiara_session cookie auth
    if pathname.starts_with("/api/") {
        let bearer = extract_bearer_token(&headers);
        let bearer_ok = !bearer.is_empty() && constant_time_eq(&bearer, expected_token);
        let cookie_ok = if bearer_ok {
            false
        } else {
            let cookie_val = extract_cookie_token(&headers);
            if cookie_val.is_empty() {
                false
            } else {
                let sessions = lock_unpoisoned(session_tokens);
                let mut hit = false;
                for s in sessions.iter() {
                    if constant_time_eq(&cookie_val, s.as_str()) {
                        hit = true;
                    }
                }
                hit
            }
        };
        if !bearer_ok && !cookie_ok {
            return send_json(&mut stream, 401, &json!({ "error": "Unauthorized" }), None);
        }
        if cookie_ok && method != "GET" && method != "HEAD" {
            if let Err(err) = check_cookie_csrf(&headers) {
                return send_vault_error(&mut stream, &err);
            }
        }

        if method == "GET" && pathname == "/api/crypto/pubkey" {
            let mut info = e2e_hub.public_json();
            if let Some(obj) = info.as_object_mut() {
                obj.insert("registeredDevices".to_string(), json!(device_registry.count()));
            }
            return send_json(&mut stream, 200, &info, None);
        }

        let untrusted_mcp = is_untrusted_mcp_caller(&headers);
        let strictly_loopback = is_strictly_loopback_request(&peer_key, &headers);
        let is_human_caller = !untrusted_mcp && (cookie_ok || strictly_loopback);

        if method == "POST" && pathname == "/api/devices/register" {
            if !is_human_caller {
                return send_json(
                    &mut stream,
                    403,
                    &json!({
                        "error": "Device key registration requires an authenticated human session or direct loopback operator.",
                        "code": "HUMAN_SESSION_REQUIRED"
                    }),
                    None,
                );
            }
            let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                Ok(v) => v,
                Err(err) => return send_vault_error(&mut stream, &err),
            };
            let spki = body.get("publicKeySpki").and_then(|v| v.as_str()).unwrap_or("");
            let label = body.get("deviceLabel").and_then(|v| v.as_str()).unwrap_or("Paired Companion");
            let hw = body.get("hardwareBacked").and_then(|v| v.as_bool()).unwrap_or(false);
            return match device_registry.register(spki, label, hw) {
                Ok(meta) => send_json(
                    &mut stream,
                    200,
                    &json!({
                        "ok": true,
                        "keyId": meta.key_id,
                        "deviceLabel": meta.device_label,
                        "hardwareBacked": meta.hardware_backed,
                        "algorithm": meta.algorithm,
                    }),
                    None,
                ),
                Err(err) => send_vault_error(&mut stream, &err),
            };
        }

        if method == "GET" && pathname == "/api/devices" {
            return send_json(
                &mut stream,
                200,
                &json!({ "devices": device_registry.list() }),
                None,
            );
        }

        if method == "GET" && pathname == "/api/otp/challenges" {
            return send_json(
                &mut stream,
                200,
                &json!({ "challenges": store.list_active_challenges() }),
                None,
            );
        }

        if method == "GET" && pathname == "/api/status" {
            let safe_tickets: Vec<Value> = store
                .list_tickets()
                .iter()
                .map(|t| redact_ticket_for_caller(t, is_human_caller))
                .collect();
            return send_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "host": safe_host,
                    "cdpUrl": store.cdp_url,
                    "capture": crate::capture::detect_capture_capabilities(),
                    "e2e": e2e_hub.public_json(),
                    "handoffs": safe_tickets,
                }),
                None,
            );
        }

        if method == "GET" && pathname == "/api/capture/capabilities" {
            return send_json(
                &mut stream,
                200,
                &json!(crate::capture::detect_capture_capabilities()),
                None,
            );
        }

        if method == "GET" && pathname == "/api/cdp/tabs" {
            let client = match crate::cdp::RustCdpClient::new(&store.cdp_url, true) {
                Ok(c) => c,
                Err(err) => return send_vault_error(&mut stream, &err),
            };
            return send_json(&mut stream, 200, &json!(client.probe()), None);
        }

        if method == "GET" && pathname == "/api/audit" {
            let limit = query_usize(query_str, "limit").unwrap_or(100);
            return send_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "verification": store.audit_log.verify(),
                    "entries": store.audit_log.list(limit),
                }),
                None,
            );
        }

        if method == "GET" && pathname == "/api/audit/head" {
            return send_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "protocol": crate::audit::AUDIT_ANCHOR_PROTOCOL,
                    "head": store.audit_log.get_head(),
                    "latestAnchor": store.audit_log.latest_anchor(),
                }),
                None,
            );
        }

        if method == "POST" && pathname == "/api/audit/anchor" {
            let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                Ok(v) => v,
                Err(err) => return send_vault_error(&mut stream, &err),
            };
            let sig = body
                .get("signature")
                .and_then(|v| v.as_str())
                .or_else(|| body.get("deviceSignature").and_then(|v| v.as_str()))
                .unwrap_or("");
            if !sig.is_empty() {
                let seq = body.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
                let head_hash = str_field(&body, "headHash", "head_hash").unwrap_or("");
                let anchored_at = str_field(&body, "anchoredAt", "anchored_at");
                let hub_id = str_field(&body, "hubId", "hub_id").unwrap_or("");
                let device_id = body
                    .get("deviceId")
                    .and_then(|v| v.as_str())
                    .or_else(|| body.get("deviceKeyId").and_then(|v| v.as_str()))
                    .or_else(|| headers.get("x-tiara-key-id").map(|s| s.as_str()))
                    .unwrap_or("");
                let Some(spki) = device_registry.get_spki_b64u(device_id) else {
                    return send_vault_error(
                        &mut stream,
                        &VaultError::new(
                            "UNKNOWN_DEVICE_KEY",
                            403,
                            "Unknown or unregistered device signing keyId for audit anchoring.",
                        ),
                    );
                };
                return match store.audit_log.record_cosigned_anchor(
                    seq,
                    head_hash,
                    anchored_at,
                    device_id,
                    &spki,
                    sig,
                    hub_id,
                ) {
                    Ok(anchor) => send_json(&mut stream, 200, &json!({ "ok": true, "anchor": anchor }), None),
                    Err(err) => send_vault_error(&mut stream, &err),
                };
            }
            let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("manual");
            let anchor = store.audit_log.anchor_manual(reason);
            return send_json(&mut stream, 200, &json!({ "ok": true, "anchor": anchor }), None);
        }

        if method == "GET" && pathname == "/api/privacy/receipt" {
            let entries = store.audit_log.list(200);
            let blocked_count = entries
                .iter()
                .filter(|e| e.status == "BLOCKED" || e.decision == "denied" || e.decision == "rejected")
                .count();
            let approval_count = entries
                .iter()
                .filter(|e| e.status == "PAUSED_FOR_HUMAN" || e.decision == "approved")
                .count();
            return send_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "schema": "TIARA-PRIVACY-RECEIPT-V1",
                    "runtime": "veto-rs",
                    "observeOnly": true,
                    "counts": {
                        "totalEvents": 0,
                        "piiEvents": 0,
                        "reads": 0,
                        "shares": 0,
                        "memoryWrites": 0,
                        "sensitiveMemoryWrites": 0,
                        "blocked": blocked_count,
                        "approvals": approval_count,
                    },
                    "note": "Rust veto-rs exposes audit-backed counts; run Node.js hooks (`opentiara receipt`) for full PII-001..PII-008 file observation."
                }),
                None,
            );
        }

        if method == "GET" && pathname == "/api/receipts" {
            let limit = query_usize(query_str, "limit").unwrap_or(50);
            return send_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "receipts": store.list_receipts(limit),
                }),
                None,
            );
        }

        if method == "GET" && pathname == "/api/handoffs" {
            return send_json(
                &mut stream,
                200,
                &json!({ "handoffs": store.list_tickets() }),
                None,
            );
        }

        if method == "POST" && pathname == "/api/handoffs" {
            let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                Ok(v) => v,
                Err(err) => return send_vault_error(&mut stream, &err),
            };
            let kind = body.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let agent = body.get("agent").and_then(|v| v.as_str()).unwrap_or("http-agent");
            let wait = body.get("wait").and_then(|v| v.as_bool()).unwrap_or(false);

            let created: Result<HandoffTicket, VaultError> = match kind {
                "blind_otp" => {
                    let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
                    let selector = body.get("selector").and_then(|v| v.as_str()).unwrap_or("");
                    let hint = str_field(&body, "serviceHint", "service_hint");
                    let timeout = u64_field(&body, "timeoutSec", "timeout_sec");
                    store.request_blind_otp(agent, origin, selector, hint, timeout)
                }
                "blind_totp" => {
                    let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
                    let vault_ref = str_field(&body, "vaultRef", "vault_ref").unwrap_or("");
                    let selector = body.get("selector").and_then(|v| v.as_str()).unwrap_or("");
                    let require_approval = body
                        .get("requireApproval")
                        .or_else(|| body.get("require_approval"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let timeout = u64_field(&body, "timeoutSec", "timeout_sec");
                    store.request_blind_totp(agent, origin, vault_ref, selector, require_approval, timeout)
                }
                "blind_fill" => {
                    let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
                    let vault_ref = str_field(&body, "vaultRef", "vault_ref").unwrap_or("");
                    let selector = body.get("selector").and_then(|v| v.as_str()).unwrap_or("");
                    let timeout = u64_field(&body, "timeoutSec", "timeout_sec");
                    store.request_blind_fill(agent, origin, vault_ref, selector, timeout)
                }
                "approval" => {
                    let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    let summary = body.get("summary").and_then(|v| v.as_str()).unwrap_or("");
                    let origin = body.get("origin").and_then(|v| v.as_str());
                    let risk = str_field(&body, "riskLevel", "risk_level");
                    let timeout = u64_field(&body, "timeoutSec", "timeout_sec");
                    let bound_params = body.get("boundParams").or_else(|| body.get("bound_params"));
                    let page_state = body.get("pageState").or_else(|| body.get("page_state"));
                    store.request_approval_with_binding(
                        agent,
                        action,
                        summary,
                        origin,
                        risk,
                        timeout,
                        bound_params,
                        page_state,
                    )
                }
                "takeover" => {
                    let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                    let origin = str_field(&body, "tabUrl", "tab_url")
                        .or_else(|| body.get("origin").and_then(|v| v.as_str()));
                    let max_dur = u64_field(&body, "maxDurationSec", "max_duration_sec");
                    store.request_takeover(agent, reason, origin, max_dur)
                }
                other => Err(VaultError::new(
                    "INVALID_HANDOFF_KIND",
                    400,
                    format!("Unsupported handoff kind: {other}"),
                )),
            };

            let ticket = match created {
                Ok(t) => t,
                Err(err) => return send_vault_error(&mut stream, &err),
            };

            if kind == "blind_totp" && ticket.status == "COMPLETED" {
                return send_json(
                    &mut stream,
                    200,
                    &json!({
                        "ticket": ticket,
                        "result": {
                            "status": "injected",
                            "ticketId": ticket.id,
                            "origin": ticket.origin,
                            "selector": ticket.selector,
                            "masked": ticket.masked,
                            "secretExposedToLlm": false,
                        }
                    }),
                    None,
                );
            }

            if wait {
                let wait_ms = ticket.expires_at.saturating_sub(crate::vault::now_ms()).max(50);
                match store.wait_for_ticket(&ticket.id, Duration::from_millis(wait_ms)) {
                    Ok(final_ticket) => {
                        return send_json(&mut stream, 200, &json!({ "ticket": final_ticket }), None);
                    }
                    Err(err) => return send_vault_error(&mut stream, &err),
                }
            }
            return send_json(&mut stream, 201, &json!({ "ticket": ticket }), None);
        }

        if method == "POST" && pathname == "/api/otp/webhook" {
            let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                Ok(v) => v,
                Err(err) => return send_vault_error(&mut stream, &err),
            };
            let run_id = str_field(&body, "runId", "run_id");
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let message = body.get("message").and_then(|v| v.as_str()).unwrap_or("");
            let source = body.get("source").and_then(|v| v.as_str()).unwrap_or("webhook");
            return match store.vault.deliver_webhook(run_id, origin, message, source) {
                Ok(receipt) => send_json(&mut stream, 200, &json!(receipt), None),
                Err(err) => send_vault_error(&mut stream, &err),
            };
        }

        if method == "POST" && pathname == "/api/kill-all" {
            let stopped_handoff_ids = store.kill_all();
            return send_json(
                &mut stream,
                200,
                &json!({ "ok": true, "stoppedHandoffIds": stopped_handoff_ids }),
                None,
            );
        }

        if let Some(rest) = pathname.strip_prefix("/api/handoffs/") {
            let mut segs = rest.splitn(2, '/');
            let ticket_id = segs.next().unwrap_or("");
            let action = segs.next();
            if ticket_id.is_empty() {
                return send_json(&mut stream, 404, &json!({ "error": "Handoff ticket not found" }), None);
            }

            match (method.as_str(), action) {
                ("GET", Some("receipt")) => {
                    return match store.get_receipt(ticket_id) {
                        Some(receipt) => send_json(&mut stream, 200, &json!({ "ok": true, "receipt": receipt }), None),
                        None => send_json(&mut stream, 404, &json!({ "error": "Handoff receipt not found" }), None),
                    };
                }
                ("POST", Some("verify-execution")) => {
                    let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                        Ok(v) => v,
                        Err(err) => return send_vault_error(&mut stream, &err),
                    };
                    let act = body.get("action").and_then(|v| v.as_str());
                    let orig = body.get("origin").and_then(|v| v.as_str());
                    let params = body.get("params");
                    let live_ps = body.get("pageState").or_else(|| body.get("page_state"));
                    let live_psd = str_field(&body, "pageStateDigest", "page_state_digest");
                    return match store.verify_approved_execution(
                        ticket_id, act, orig, params, live_ps, live_psd,
                    ) {
                        Ok(res) => send_json(&mut stream, 200, &res, None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                ("POST", Some("outcome")) => {
                    let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                        Ok(v) => v,
                        Err(err) => return send_vault_error(&mut stream, &err),
                    };
                    let status = body.get("status").and_then(|v| v.as_str()).unwrap_or("");
                    let ext_ref = str_field(&body, "externalRef", "external_ref").unwrap_or("");
                    let summary = body.get("summary").and_then(|v| v.as_str()).unwrap_or("");
                    return match store.record_execution_outcome(
                        ticket_id,
                        status,
                        ext_ref,
                        summary,
                        cookie_ok,
                    ) {
                        Ok(res) => send_json(&mut stream, 200, &res, None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                ("GET", None) => {
                    return match store.get_ticket(ticket_id) {
                        Some(t) => send_json(
                            &mut stream,
                            200,
                            &json!({ "ticket": redact_ticket_for_caller(&t, is_human_caller) }),
                            None,
                        ),
                        None => send_json(&mut stream, 404, &json!({ "error": "Handoff ticket not found" }), None),
                    };
                }
                ("POST", Some("approve")) => {
                    if untrusted_mcp {
                        return send_json(
                            &mut stream,
                            403,
                            &json!({
                                "error": "MCP agent callers cannot self-approve PAUSED_FOR_HUMAN tickets.",
                                "code": "HUMAN_SESSION_REQUIRED"
                            }),
                            None,
                        );
                    }
                    let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                        Ok(v) => v,
                        Err(err) => return send_vault_error(&mut stream, &err),
                    };
                    let note = body.get("note").and_then(|v| v.as_str()).unwrap_or("");
                    let key_id = body
                        .get("deviceKeyId")
                        .and_then(|v| v.as_str())
                        .or_else(|| headers.get("x-tiara-key-id").map(|s| s.as_str()))
                        .unwrap_or("");
                    let sig = body
                        .get("deviceSignature")
                        .and_then(|v| v.as_str())
                        .or_else(|| headers.get("x-tiara-device-sig").map(|s| s.as_str()))
                        .unwrap_or("");
                    let signed_nonce = body.get("signedNonce").and_then(|v| v.as_str()).unwrap_or("");

                    let attestation = if !key_id.is_empty() || !sig.is_empty() {
                        let Some(existing) = store.get_ticket(ticket_id) else {
                            return send_json(&mut stream, 404, &json!({ "error": "Handoff ticket not found" }), None);
                        };
                        let expected_nonce = existing.approval_nonce.as_deref().unwrap_or("");
                        let approval_digest = existing.approval_digest.as_deref().unwrap_or("");
                        match device_registry.verify_approval_request(&ApprovalVerifyRequest {
                            ticket_id: &existing.id,
                            origin: &existing.origin,
                            action: &existing.action,
                            risk_level: &existing.risk_level,
                            expected_nonce,
                            approval_digest,
                            device_key_id: key_id,
                            device_signature_b64u: sig,
                            signed_nonce,
                        }) {
                            Ok(att) => Some(att),
                            Err(err) => return send_vault_error(&mut stream, &err),
                        }
                    } else {
                        None
                    };

                    if !is_human_caller && attestation.is_none() {
                        return send_json(
                            &mut stream,
                            403,
                            &json!({
                                "error": "Remote approval requires an authenticated human session or hardware device signature.",
                                "code": "HUMAN_SESSION_REQUIRED"
                            }),
                            None,
                        );
                    }

                    return match store.approve_with_attestation(ticket_id, note, attestation) {
                        Ok(t) => send_json(&mut stream, 200, &json!({ "ticket": t }), None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                ("POST", Some("reject")) => {
                    if !is_human_caller {
                        return send_json(
                            &mut stream,
                            403,
                            &json!({
                                "error": "Human session or direct loopback operator required to reject tickets.",
                                "code": "HUMAN_SESSION_REQUIRED"
                            }),
                            None,
                        );
                    }
                    let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                        Ok(v) => v,
                        Err(err) => return send_vault_error(&mut stream, &err),
                    };
                    let note = body.get("note").and_then(|v| v.as_str()).unwrap_or("");
                    return match store.reject(ticket_id, note) {
                        Ok(t) => send_json(&mut stream, 200, &json!({ "ticket": t }), None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                ("POST", Some("kill")) => {
                    return match store.kill_ticket(ticket_id) {
                        Ok(t) => send_json(&mut stream, 200, &json!({ "ticket": t }), None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                ("POST", Some("takeover/action")) => {
                    if !is_human_caller {
                        return send_json(
                            &mut stream,
                            403,
                            &json!({
                                "error": "Human session or direct loopback operator required for takeover actions.",
                                "code": "HUMAN_SESSION_REQUIRED"
                            }),
                            None,
                        );
                    }
                    let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                        Ok(v) => v,
                        Err(err) => return send_vault_error(&mut stream, &err),
                    };
                    let kind = body.get("type").and_then(|v| v.as_str()).unwrap_or("click");
                    let Some(existing_ticket) = store.get_ticket(ticket_id) else {
                        return send_json(&mut stream, 404, &json!({ "error": "Handoff ticket not found" }), None);
                    };
                    if let Some(caller_ws) = str_field(&body, "wsUrl", "ws_url") {
                        if existing_ticket.tab_ws_url.as_deref() != Some(caller_ws) {
                            return send_vault_error(
                                &mut stream,
                                &VaultError::new(
                                    "TAKEOVER_TARGET_MISMATCH",
                                    403,
                                    "Takeover CDP target is pinned to the ticket's server-resolved tab.",
                                ),
                            );
                        }
                    }
                    if let Some(ws_url) = existing_ticket.tab_ws_url.as_deref() {
                        let client = match crate::cdp::RustCdpClient::new(&store.cdp_url, false) {
                            Ok(c) => c,
                            Err(err) => return send_vault_error(&mut stream, &err),
                        };
                        let cdp_res = match kind {
                            "type" => {
                                let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
                                client.type_text(ws_url, text)
                            }
                            "scroll" => {
                                let x = body.get("x").and_then(|v| v.as_f64()).unwrap_or(640.0);
                                let y = body.get("y").and_then(|v| v.as_f64()).unwrap_or(400.0);
                                let dy = body
                                    .get("deltaY")
                                    .and_then(|v| v.as_f64())
                                    .unwrap_or(320.0);
                                client.scroll_at(ws_url, x, y, dy)
                            }
                            _ => {
                                let x = body.get("x").and_then(|v| v.as_f64()).unwrap_or(640.0);
                                let y = body.get("y").and_then(|v| v.as_f64()).unwrap_or(400.0);
                                client.click_at(ws_url, x, y)
                            }
                        };
                        if let Err(err) = cdp_res {
                            return send_vault_error(&mut stream, &err);
                        }
                    }
                    return match store.takeover_action(ticket_id, &format!("Takeover action: {kind}")) {
                        Ok(t) => send_json(&mut stream, 200, &json!({ "ticket": t }), None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                ("POST", Some("takeover/handback")) => {
                    if !is_human_caller {
                        return send_json(
                            &mut stream,
                            403,
                            &json!({
                                "error": "Human session or direct loopback operator required for takeover handback.",
                                "code": "HUMAN_SESSION_REQUIRED"
                            }),
                            None,
                        );
                    }
                    let body = match parse_api_body(&method, pathname, &headers, &body_bytes, e2e_hub) {
                        Ok(v) => v,
                        Err(err) => return send_vault_error(&mut stream, &err),
                    };
                    let note = body.get("note").and_then(|v| v.as_str()).unwrap_or("");
                    let raw_screen = str_field(&body, "rawScreen", "raw_screen");
                    return match store.hand_back(ticket_id, note, raw_screen) {
                        Ok(t) => send_json(&mut stream, 200, &json!({ "ticket": t }), None),
                        Err(err) => send_vault_error(&mut stream, &err),
                    };
                }
                _ => {}
            }
        }

        return send_json(&mut stream, 404, &json!({ "error": "API route not found" }), None);
    }

    send_json(&mut stream, 404, &json!({ "error": "Not found" }), None)
}

enum ReadCapError {
    TooLarge,
    Io,
}

fn read_chunked_capped<R: BufRead>(reader: &mut R, cap: usize) -> Result<Vec<u8>, ReadCapError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line).map_err(|_| ReadCapError::Io)? == 0 {
            return Err(ReadCapError::Io);
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| ReadCapError::Io)?;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > cap {
            return Err(ReadCapError::TooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|_| ReadCapError::Io)?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| ReadCapError::Io)?;
    }
    Ok(out)
}

fn parse_json_object(bytes: &[u8]) -> Result<Value, VaultError> {
    if bytes.is_empty() || bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|_| VaultError::new("INVALID_JSON", 400, "Malformed JSON payload."))?;
    if !val.is_object() {
        return Err(VaultError::new(
            "INVALID_JSON_BODY",
            400,
            "Request body must be a JSON object.",
        ));
    }
    Ok(val)
}

fn str_field<'a>(obj: &'a Value, camel: &str, snake: &str) -> Option<&'a str> {
    obj.get(camel)
        .and_then(|v| v.as_str())
        .or_else(|| obj.get(snake).and_then(|v| v.as_str()))
}

fn u64_field(obj: &Value, camel: &str, snake: &str) -> Option<u64> {
    obj.get(camel)
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get(snake).and_then(|v| v.as_u64()))
}

fn query_usize(query: &str, key: &str) -> Option<usize> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<usize>().ok();
            }
        }
    }
    None
}

fn is_https_headers(headers: &HashMap<String, String>) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

fn build_session_cookie(session_token: &str, headers: &HashMap<String, String>) -> String {
    let secure = if is_https_headers(headers) { "; Secure" } else { "" };
    format!("tiara_session={session_token}; HttpOnly; SameSite=Strict; Path=/{secure}")
}

fn build_clear_cookie(headers: &HashMap<String, String>) -> String {
    let secure = if is_https_headers(headers) { "; Secure" } else { "" };
    format!("tiara_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")
}

fn parse_origin_authority(origin: &str) -> Option<&str> {
    let trimmed = origin.trim();
    let rest = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else {
        return None;
    };
    if rest.is_empty() {
        return None;
    }
    if rest
        .bytes()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | 0x00..=0x20 | 0x7f))
    {
        return None;
    }
    Some(rest)
}

fn check_cookie_csrf(headers: &HashMap<String, String>) -> Result<(), VaultError> {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        if sfs.trim().eq_ignore_ascii_case("cross-site") {
            return Err(VaultError::new(
                "CSRF_CROSS_SITE",
                403,
                "Cross-site cookie-authenticated mutation blocked.",
            ));
        }
    }
    let has_csrf_header = headers
        .get("x-tiara-csrf")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let mut has_valid_origin = false;
    if let Some(origin) = headers.get("origin") {
        let trimmed = origin.trim();
        if !trimmed.is_empty() {
            let origin_host = parse_origin_authority(trimmed).ok_or_else(|| {
                VaultError::new(
                    "CSRF_ORIGIN_MISMATCH",
                    403,
                    "Malformed Origin header on cookie-authenticated request.",
                )
            })?;
            let req_host = headers.get("host").map(|s| s.trim()).unwrap_or("");
            if req_host.is_empty() || !origin_host.eq_ignore_ascii_case(req_host) {
                return Err(VaultError::new(
                    "CSRF_ORIGIN_MISMATCH",
                    403,
                    format!("Cross-origin cookie mutation blocked ({origin_host} != {req_host})."),
                ));
            }
            has_valid_origin = true;
        }
    }
    if !has_csrf_header && !has_valid_origin {
        return Err(VaultError::new(
            "CSRF_HEADER_REQUIRED",
            403,
            "Cookie-authenticated mutation requires X-Tiara-Csrf: 1 or a verified same-origin Origin header.",
        ));
    }
    Ok(())
}

fn extract_bearer_token(headers: &HashMap<String, String>) -> String {
    if let Some(auth) = headers.get("authorization") {
        if let Some(rest) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            return rest.trim().to_string();
        }
    }
    String::new()
}

fn extract_cookie_token(headers: &HashMap<String, String>) -> String {
    if let Some(cookie) = headers.get("cookie") {
        for part in cookie.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == "tiara_session" {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

fn send_vault_error(stream: &mut TcpStream, err: &VaultError) -> std::io::Result<()> {
    send_json(
        stream,
        err.status_code,
        &json!({ "error": err.message, "code": err.code }),
        None,
    )
}

fn send_json(
    stream: &mut TcpStream,
    status: u16,
    payload: &Value,
    set_cookie: Option<&str>,
) -> std::io::Result<()> {
    let extra = set_cookie.map(|c| format!("Set-Cookie: {c}"));
    send_json_with_extra_header(stream, status, payload, extra.as_deref())
}

fn send_json_with_extra_header(
    stream: &mut TcpStream,
    status: u16,
    payload: &Value,
    extra_header: Option<&str>,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        202 => "Accepted",
        405 => "Method Not Allowed",
        _ => status_reason(status),
    };
    let extra_line = match extra_header {
        Some(h) => format!("{h}\r\n"),
        None => String::new(),
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'\r\n\
         {extra_line}\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

#[cfg(test)]
mod csrf_origin_tests {
    use super::parse_origin_authority;

    #[test]
    fn validates_origin_authority_strictly() {
        assert_eq!(parse_origin_authority("http://127.0.0.1:7742"), Some("127.0.0.1:7742"));
        assert_eq!(parse_origin_authority("https://box.tail.ts.net"), Some("box.tail.ts.net"));
        assert_eq!(parse_origin_authority("http://[::1]:7742"), Some("[::1]:7742"));

        assert_eq!(parse_origin_authority("https://evil@127.0.0.1:7742"), None);
        assert_eq!(parse_origin_authority("http://127.0.0.1:7742/path"), None);
        assert_eq!(parse_origin_authority("http://127.0.0.1:7742?q=1"), None);
        assert_eq!(parse_origin_authority("javascript://127.0.0.1:7742"), None);
        assert_eq!(parse_origin_authority(""), None);
    }
}
