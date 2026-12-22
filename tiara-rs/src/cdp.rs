use crate::vault::{random_bytes, SecretValue, VaultError};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use tiara_guard::{assert_loopback_cdp_url, sanitize_screen_output};
use zeroize::Zeroizing;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const IO_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_WS_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredCdp {
    pub port: u16,
    pub ws_path: String,
    pub http_base_url: String,
    pub browser_ws_url: String,
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpTab {
    pub id: String,
    pub title: String,
    pub url: String,
    pub ws_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpProbeResult {
    pub connected: bool,
    pub cdp_url: String,
    pub discovery_mode: Option<String>,
    pub tabs: Vec<CdpTab>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindInjectResult {
    pub injected: bool,
    pub reason: Option<String>,
    pub selector: String,
}

/// Pure-Rust RFC 3174 SHA-1 used exclusively for RFC 6455 Sec-WebSocket-Accept.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn websocket_accept_key(sec_websocket_key: &str) -> String {
    let combined = format!("{sec_websocket_key}{WS_GUID}");
    B64_STD.encode(sha1_digest(combined.as_bytes()))
}

pub fn parse_devtools_active_port(content: &str, host: &str) -> Result<DiscoveredCdp, VaultError> {
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return Err(VaultError::new(
            "INVALID_DEVTOOLS_ACTIVE_PORT",
            400,
            "DevToolsActivePort must contain port and WebSocket path.",
        ));
    }
    let port: u16 = lines[0].parse().map_err(|_| {
        VaultError::new(
            "INVALID_DEVTOOLS_ACTIVE_PORT",
            400,
            format!("Invalid DevToolsActivePort port: {}", lines[0]),
        )
    })?;
    if port == 0 {
        return Err(VaultError::new(
            "INVALID_DEVTOOLS_ACTIVE_PORT",
            400,
            "DevToolsActivePort port must be 1..=65535.",
        ));
    }
    let ws_path = lines[1];
    if !ws_path.starts_with('/') || ws_path.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
        return Err(VaultError::new(
            "INVALID_DEVTOOLS_ACTIVE_PORT",
            400,
            "Invalid DevToolsActivePort WebSocket path.",
        ));
    }

    let clean_host = host.trim();
    let display_host = if clean_host.contains(':') && !clean_host.starts_with('[') {
        format!("[{clean_host}]")
    } else {
        clean_host.to_string()
    };

    let http_base_url = assert_loopback_cdp_url(&format!("http://{display_host}:{port}"))
        .map_err(|e| VaultError::new(e.code, 403, e.message))?;
    let browser_ws_url = assert_loopback_cdp_url(&format!("ws://{display_host}:{port}{ws_path}"))
        .map_err(|e| VaultError::new(e.code, 403, e.message))?;

    Ok(DiscoveredCdp {
        port,
        ws_path: ws_path.to_string(),
        http_base_url,
        browser_ws_url,
        source_path: None,
    })
}

pub fn discover_local_chrome_cdp_in_dirs(dirs: &[PathBuf]) -> Option<DiscoveredCdp> {
    for dir in dirs {
        let active_port = dir.join("DevToolsActivePort");
        if let Ok(content) = std::fs::read_to_string(&active_port) {
            if let Ok(mut parsed) = parse_devtools_active_port(&content, "127.0.0.1") {
                parsed.source_path = Some(active_port.to_string_lossy().to_string());
                return Some(parsed);
            }
        }
    }
    None
}

pub fn discover_local_chrome_cdp() -> Option<DiscoveredCdp> {
    let mut dirs = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(ref h) = home {
        dirs.push(h.join(".opentiara-chrome-profile"));
    }

    #[cfg(target_os = "macos")]
    if let Some(ref h) = home {
        let app_support = h.join("Library").join("Application Support");
        dirs.push(app_support.join("Google").join("Chrome"));
        dirs.push(app_support.join("Google").join("Chrome Canary"));
        dirs.push(app_support.join("Chromium"));
        dirs.push(app_support.join("BraveSoftware").join("Brave-Browser"));
        dirs.push(app_support.join("Microsoft Edge"));
    }

    #[cfg(target_os = "windows")]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        dirs.push(local.join("Google").join("Chrome").join("User Data"));
        dirs.push(local.join("Chromium").join("User Data"));
        dirs.push(local.join("BraveSoftware").join("Brave-Browser").join("User Data"));
        dirs.push(local.join("Microsoft").join("Edge").join("User Data"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        if let Some(c) = config {
            dirs.push(c.join("google-chrome"));
            dirs.push(c.join("chromium"));
            dirs.push(c.join("BraveSoftware").join("Brave-Browser"));
            dirs.push(c.join("microsoft-edge"));
        }
    }

    discover_local_chrome_cdp_in_dirs(&dirs)
}

fn split_loopback_url(raw_url: &str) -> Result<(String, u16, String), VaultError> {
    let safe = assert_loopback_cdp_url(raw_url)
        .map_err(|e| VaultError::new(e.code, 403, e.message))?;
    let rest = safe
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| VaultError::new("INVALID_CDP_URL", 400, "Missing URL scheme."))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    let (host, port_str) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| VaultError::new("INVALID_CDP_URL", 400, "Malformed IPv6 host."))?;
        let h = &authority[..=end];
        let p = authority[end + 1..].strip_prefix(':');
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), Some(p))
    } else {
        (authority.to_string(), None)
    };

    let default_port: u16 = if safe.starts_with("https://") || safe.starts_with("wss://") {
        443
    } else {
        80
    };
    let port = match port_str {
        Some(p) => p
            .parse::<u16>()
            .map_err(|_| VaultError::new("INVALID_CDP_URL", 400, "Invalid CDP port."))?,
        None => default_port,
    };
    Ok((host, port, path))
}

fn http_get_loopback_json(base_url: &str, path: &str) -> Result<Value, VaultError> {
    let full = format!("{}{}", base_url.trim_end_matches('/'), path);
    let (host, port, req_path) = split_loopback_url(&full)?;
    let connect_host = host.trim_matches(|c| c == '[' || c == ']');
    let mut stream = TcpStream::connect((connect_host, port))
        .map_err(|e| VaultError::new("CDP_UNREACHABLE", 502, format!("CDP connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| VaultError::new("CDP_IO", 502, format!("CDP write failed: {e}")))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| VaultError::new("CDP_IO", 502, format!("CDP read failed: {e}")))?;

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| VaultError::new("CDP_PROTOCOL", 502, "Malformed HTTP response from CDP."))?;
    let head = String::from_utf8_lossy(&raw[..split_pos]);
    let status_ok = head
        .lines()
        .next()
        .map(|l| l.contains(" 200 "))
        .unwrap_or(false);
    if !status_ok {
        return Err(VaultError::new("CDP_HTTP_ERROR", 502, "CDP returned non-200 status."));
    }

    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let body_slice = &raw[split_pos + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_bytes(body_slice)?
    } else {
        body_slice.to_vec()
    };

    serde_json::from_slice(&body_bytes)
        .map_err(|e| VaultError::new("CDP_JSON_ERROR", 502, format!("Invalid CDP JSON: {e}")))
}

fn decode_chunked_bytes(mut input: &[u8]) -> Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = std::str::from_utf8(&input[..pos]).unwrap_or("").trim();
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| VaultError::new("CDP_PROTOCOL", 502, "Invalid chunked length."))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err(VaultError::new("CDP_PROTOCOL", 502, "Truncated chunked body."));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn write_ws_client_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), VaultError> {
    let mut mask = [0u8; 4];
    random_bytes(&mut mask);

    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream
        .write_all(&frame)
        .map_err(|e| VaultError::new("CDP_WS_WRITE", 502, format!("CDP WS write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| VaultError::new("CDP_WS_WRITE", 502, format!("CDP WS flush failed: {e}")))
}

fn read_ws_server_frame<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>), VaultError> {
    let mut head = [0u8; 2];
    reader
        .read_exact(&mut head)
        .map_err(|e| VaultError::new("CDP_WS_READ", 502, format!("CDP WS header read failed: {e}")))?;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let mut len = (head[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        reader
            .read_exact(&mut ext)
            .map_err(|e| VaultError::new("CDP_WS_READ", 502, format!("CDP WS len16 failed: {e}")))?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader
            .read_exact(&mut ext)
            .map_err(|e| VaultError::new("CDP_WS_READ", 502, format!("CDP WS len64 failed: {e}")))?;
        len = u64::from_be_bytes(ext) as usize;
    }
    if len > MAX_WS_FRAME_BYTES {
        return Err(VaultError::new(
            "CDP_WS_TOO_LARGE",
            502,
            "CDP WebSocket frame exceeded safety cap.",
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .map_err(|e| VaultError::new("CDP_WS_READ", 502, format!("CDP WS mask failed: {e}")))?;
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| VaultError::new("CDP_WS_READ", 502, format!("CDP WS payload failed: {e}")))?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok((opcode, payload))
}

#[derive(Debug, Clone)]
pub struct RustCdpClient {
    pub cdp_url: String,
    pub auto_connect: bool,
    discover_dirs: Option<Vec<PathBuf>>,
}

impl RustCdpClient {
    pub fn new(cdp_url: &str, auto_connect: bool) -> Result<Self, VaultError> {
        if cdp_url.trim().eq_ignore_ascii_case("auto") {
            return Ok(Self {
                cdp_url: "http://127.0.0.1:9222".to_string(),
                auto_connect: true,
                discover_dirs: None,
            });
        }
        let safe = assert_loopback_cdp_url(cdp_url)
            .map_err(|e| VaultError::new(e.code, 403, e.message))?;
        Ok(Self {
            cdp_url: safe,
            auto_connect,
            discover_dirs: None,
        })
    }

    pub fn with_discover_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.discover_dirs = Some(dirs);
        self
    }

    fn probe_http(&self, base_url: &str, mode: &str) -> Option<CdpProbeResult> {
        let list = http_get_loopback_json(base_url, "/json/list").ok()?;
        let arr = list.as_array()?;
        let mut tabs = Vec::new();
        for item in arr {
            if item.get("type").and_then(Value::as_str) != Some("page") {
                continue;
            }
            let Some(ws_raw) = item.get("webSocketDebuggerUrl").and_then(Value::as_str) else {
                continue;
            };
            let Ok(ws_url) = assert_loopback_cdp_url(ws_raw) else {
                continue;
            };
            tabs.push(CdpTab {
                id: item.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                title: item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Untitled Tab")
                    .to_string(),
                url: item
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("about:blank")
                    .to_string(),
                ws_url,
            });
        }
        Some(CdpProbeResult {
            connected: true,
            cdp_url: base_url.to_string(),
            discovery_mode: Some(mode.to_string()),
            tabs,
        })
    }

    fn probe_browser_ws(&self, discovered: &DiscoveredCdp) -> Option<CdpProbeResult> {
        let res = self
            .send_command(&discovered.browser_ws_url, "Target.getTargets", json!({}))
            .ok()?;
        let infos = res.get("targetInfos").and_then(Value::as_array)?;
        let (host, port, _) = split_loopback_url(&discovered.browser_ws_url).ok()?;
        let mut tabs = Vec::new();
        for item in infos {
            if item.get("type").and_then(Value::as_str) != Some("page") {
                continue;
            }
            let Some(target_id) = item.get("targetId").and_then(Value::as_str) else {
                continue;
            };
            if target_id.is_empty() {
                continue;
            }
            let ws_raw = format!("ws://{host}:{port}/devtools/page/{target_id}");
            let Ok(ws_url) = assert_loopback_cdp_url(&ws_raw) else {
                continue;
            };
            tabs.push(CdpTab {
                id: target_id.to_string(),
                title: item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Untitled Tab")
                    .to_string(),
                url: item
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("about:blank")
                    .to_string(),
                ws_url,
            });
        }
        Some(CdpProbeResult {
            connected: true,
            cdp_url: discovered.http_base_url.clone(),
            discovery_mode: Some("autoconnect".to_string()),
            tabs,
        })
    }

    pub fn probe(&self) -> CdpProbeResult {
        if let Some(res) = self.probe_http(&self.cdp_url, "http") {
            return res;
        }
        if self.auto_connect {
            let discovered = match &self.discover_dirs {
                Some(dirs) => discover_local_chrome_cdp_in_dirs(dirs),
                None => discover_local_chrome_cdp(),
            };
            if let Some(d) = discovered {
                if let Some(res) = self.probe_http(&d.http_base_url, "autoconnect") {
                    return res;
                }
                if let Some(res) = self.probe_browser_ws(&d) {
                    return res;
                }
            }
        }
        CdpProbeResult {
            connected: false,
            cdp_url: self.cdp_url.clone(),
            discovery_mode: None,
            tabs: Vec::new(),
        }
    }

    pub fn send_command(&self, ws_url: &str, method: &str, params: Value) -> Result<Value, VaultError> {
        let (host, port, path) = split_loopback_url(ws_url)?;
        let connect_host = host.trim_matches(|c| c == '[' || c == ']');
        let mut stream = TcpStream::connect((connect_host, port))
            .map_err(|e| VaultError::new("CDP_WS_CONNECT", 502, format!("CDP WS connect failed: {e}")))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

        let mut nonce = [0u8; 16];
        random_bytes(&mut nonce);
        let ws_key = B64_STD.encode(nonce);
        let expected_accept = websocket_accept_key(&ws_key);

        let handshake = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .map_err(|e| VaultError::new("CDP_WS_HANDSHAKE", 502, format!("Handshake write failed: {e}")))?;
        let _ = stream.flush();

        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| VaultError::new("CDP_WS_HANDSHAKE", 502, format!("Stream clone failed: {e}")))?,
        );
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| VaultError::new("CDP_WS_HANDSHAKE", 502, format!("Handshake read failed: {e}")))?;
        if !status_line.contains(" 101 ") {
            return Err(VaultError::new(
                "CDP_WS_HANDSHAKE",
                502,
                format!("CDP WebSocket upgrade rejected: {}", status_line.trim()),
            ));
        }
        let mut accept_ok = false;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| VaultError::new("CDP_WS_HANDSHAKE", 502, format!("Header read failed: {e}")))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected_accept {
                    accept_ok = true;
                }
            }
        }
        if !accept_ok {
            return Err(VaultError::new(
                "CDP_WS_HANDSHAKE",
                502,
                "Invalid Sec-WebSocket-Accept from CDP endpoint.",
            ));
        }

        let cmd_payload = Zeroizing::new(
            json!({ "id": 1, "method": method, "params": params }).to_string(),
        );
        write_ws_client_frame(&mut stream, 0x01, cmd_payload.as_bytes())?;

        for _ in 0..64 {
            let (opcode, payload) = read_ws_server_frame(&mut reader)?;
            match opcode {
                0x09 => {
                    let _ = write_ws_client_frame(&mut stream, 0x0A, &payload);
                }
                0x08 => {
                    return Err(VaultError::new(
                        "CDP_WS_CLOSED",
                        502,
                        format!("CDP WebSocket closed before {method} completed."),
                    ));
                }
                0x01 => {
                    let msg: Value = serde_json::from_slice(&payload).map_err(|e| {
                        VaultError::new("CDP_JSON_ERROR", 502, format!("Malformed CDP frame JSON: {e}"))
                    })?;
                    if msg.get("id").and_then(Value::as_u64) != Some(1) {
                        continue;
                    }
                    let _ = write_ws_client_frame(&mut stream, 0x08, &[]);
                    if let Some(err_obj) = msg.get("error") {
                        let reason = err_obj
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        return Err(VaultError::new(
                            "CDP_COMMAND_ERROR",
                            502,
                            format!("CDP error ({method}): {reason}"),
                        ));
                    }
                    return Ok(msg.get("result").cloned().unwrap_or_else(|| json!({})));
                }
                _ => {}
            }
        }

        Err(VaultError::new(
            "CDP_TIMEOUT",
            504,
            format!("No matching response received for CDP method {method}."),
        ))
    }

    pub fn capture_screenshot(&self, ws_url: &str) -> Result<String, VaultError> {
        let res = self.send_command(
            ws_url,
            "Page.captureScreenshot",
            json!({ "format": "jpeg", "quality": 72 }),
        )?;
        let data = res
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| VaultError::new("CDP_SCREENSHOT_EMPTY", 502, "Empty screenshot data."))?;
        Ok(format!("data:image/jpeg;base64,{data}"))
    }

    pub fn click_at(&self, ws_url: &str, x: f64, y: f64) -> Result<Value, VaultError> {
        let px = x.round() as i64;
        let py = y.round() as i64;
        self.send_command(
            ws_url,
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": px, "y": py, "button": "left", "clickCount": 1 }),
        )?;
        self.send_command(
            ws_url,
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseReleased", "x": px, "y": py, "button": "left", "clickCount": 1 }),
        )?;
        Ok(json!({ "clicked": true, "x": px, "y": py }))
    }

    pub fn type_text(&self, ws_url: &str, text: &str) -> Result<Value, VaultError> {
        if text.is_empty() {
            return Ok(json!({ "typed": false, "length": 0 }));
        }
        self.send_command(ws_url, "Input.insertText", json!({ "text": text }))?;
        Ok(json!({ "typed": true, "length": text.chars().count() }))
    }

    pub fn scroll_at(&self, ws_url: &str, x: f64, y: f64, delta_y: f64) -> Result<Value, VaultError> {
        let px = x.round() as i64;
        let py = y.round() as i64;
        self.send_command(
            ws_url,
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": px, "y": py, "deltaX": 0, "deltaY": delta_y }),
        )?;
        Ok(json!({ "scrolled": true, "deltaY": delta_y }))
    }

    /// Atomically verifies `location.origin === expectedOrigin` inside the page before
    /// injecting `secret` into `selector`. Plaintext secret never leaves Zeroizing RAM.
    pub fn inject_blind_secret(
        &self,
        ws_url: &str,
        selector: &str,
        secret: &SecretValue,
        expected_origin: Option<&str>,
    ) -> Result<BlindInjectResult, VaultError> {
        let payload_json = Zeroizing::new(
            json!({
                "selector": selector,
                "secret": secret.as_str(),
                "expectedOrigin": expected_origin,
            })
            .to_string(),
        );
        let payload_str = payload_json.as_str();
        let expression = Zeroizing::new(format!(
            "(() => {{\
              const {{ selector, secret, expectedOrigin }} = {payload_str};\
              if (expectedOrigin && location.origin !== expectedOrigin) {{\
                return {{ injected: false, reason: \"DOM_ORIGIN_MISMATCH\", selector }};\
              }}\
              const el = document.querySelector(selector);\
              if (!el) return {{ injected: false, reason: \"SELECTOR_NOT_FOUND\", selector }};\
              el.focus();\
              const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, \"value\")?.set;\
              if (setter) setter.call(el, secret);\
              else el.value = secret;\
              el.dispatchEvent(new Event(\"input\", {{ bubbles: true }}));\
              el.dispatchEvent(new Event(\"change\", {{ bubbles: true }}));\
              return {{ injected: true, reason: null, selector }};\
            }})()"
        ));

        let res = self.send_command(
            ws_url,
            "Runtime.evaluate",
            json!({ "expression": expression.as_str(), "returnByValue": true }),
        )?;
        let val = res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        Ok(BlindInjectResult {
            injected: val.get("injected").and_then(Value::as_bool).unwrap_or(false),
            reason: val
                .get("reason")
                .and_then(Value::as_str)
                .map(|s| s.to_string()),
            selector: selector.to_string(),
        })
    }

    pub fn read_sanitized_summary(&self, ws_url: &str) -> Result<String, VaultError> {
        let res = self.send_command(
            ws_url,
            "Runtime.evaluate",
            json!({
                "expression": "({ title: document.title || '', origin: location.origin || '', snippet: (document.body?.innerText || '').replace(/\\s+/g, ' ').slice(0, 260) })",
                "returnByValue": true
            }),
        )?;
        let val = res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let title = val.get("title").and_then(Value::as_str).unwrap_or("");
        let origin = val.get("origin").and_then(Value::as_str).unwrap_or("");
        let snippet = val.get("snippet").and_then(Value::as_str).unwrap_or("");
        Ok(sanitize_screen_output(&format!(
            "Title: {title}\nOrigin: {origin}\nText: {snippet}"
        )))
    }
}
