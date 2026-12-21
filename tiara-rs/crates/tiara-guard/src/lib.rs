use std::fmt;

pub const PAUSE_STATE: &str = "PAUSED_FOR_HUMAN";
const LOOPBACK: &[&str] = &["127.0.0.1", "localhost", "::1", "[::1]"];
const P0_KEYWORDS: &[&str] = &[
    "pay", "payment", "wire", "transfer", "checkout", "purchase", "delete", "delete_account",
    "account_deletion", "submit_final", "send_email", "send_dm", "send_sms", "outbound_call",
    "grant_oauth", "confirm_booking", "biometric", "passkey", "face_id", "send email",
    "send-email", "send dm", "send-dm", "send sms", "send-sms", "send call", "send-call",
    "outbound email", "outbound-email", "outbound dm", "outbound-dm", "outbound sms",
    "outbound-sms", "outbound call", "outbound-call",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardError { pub code: &'static str, pub message: String }

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}: {}", self.code, self.message) }
}
impl std::error::Error for GuardError {}

fn err(code: &'static str, msg: impl Into<String>) -> GuardError { GuardError { code, message: msg.into() } }

fn is_tailscale_cgnat(host: &str) -> bool {
    let p: Vec<&str> = host.split('.').collect();
    if p.len() != 4 || !p.iter().all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) { return false; }
    matches!((p[0].parse::<u8>(), p[1].parse::<u8>(), p[2].parse::<u8>(), p[3].parse::<u8>()), (Ok(100), Ok(64..=127), Ok(_), Ok(_)))
}

pub fn assert_safe_bind_host(host: &str) -> Result<String, GuardError> {
    let h = host.trim().to_ascii_lowercase();
    if LOOPBACK.contains(&h.as_str()) || is_tailscale_cgnat(&h) { Ok(h) }
    else { Err(err("UNSAFE_BIND_HOST", format!("Unsafe bind host rejected: {host}"))) }
}

pub fn assert_loopback_cdp_url(url: &str) -> Result<String, GuardError> {
    let raw = url.trim();
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| err("INVALID_CDP_URL", format!("Invalid CDP URL: {url}")))?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "ws" | "wss") {
        return Err(err("INVALID_CDP_PROTOCOL", format!("Unsupported CDP protocol: {scheme}")));
    }
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.contains('@') { return Err(err("INVALID_CDP_URL", "CDP URL must not contain userinfo")); }
    let (host, tail) = if auth.starts_with('[') {
        let i = auth.find(']').ok_or_else(|| err("INVALID_CDP_URL", "Malformed IPv6 CDP host"))?;
        (&auth[..=i], &auth[i + 1..])
    } else { auth.find(':').map_or((auth, ""), |i| (&auth[..i], &auth[i..])) };
    if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0)) {
        return Err(err("INVALID_CDP_URL", format!("Invalid CDP authority: {auth}")));
    }
    if !LOOPBACK.contains(&host.to_ascii_lowercase().as_str()) { return Err(err("NON_LOOPBACK_CDP", format!("Non-loopback CDP host rejected: {host}"))); }
    Ok(raw.trim_end_matches('/').to_string())
}

pub fn validate_hitl_enforced(enforce_core_hitl: bool, pause_state: &str) -> Result<(), GuardError> {
    if !enforce_core_hitl { return Err(err("HITL_DISABLED", "enforce_core_hitl MUST be strictly true")); }
    if pause_state != PAUSE_STATE { return Err(err("INVALID_PAUSE_STATE", format!("pause_state MUST equal {PAUSE_STATE}"))); }
    Ok(())
}

fn contains_word(hay: &str, kw: &str) -> bool {
    let (hb, is_w) = (hay.as_bytes(), |b: u8| b.is_ascii_alphanumeric() || b == b'_');
    !kw.is_empty() && hay.match_indices(kw).any(|(i, _)| {
        (i == 0 || !is_w(hb[i - 1])) && (i + kw.len() == hb.len() || !is_w(hb[i + kw.len()]))
    })
}

fn strip_invisible(s: &str) -> String {
    s.chars().filter(|&c| !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'))
        .map(|c| match c { '\u{FF1C}' => '<', '\u{FF1E}' => '>', '\u{0430}' | '\u{0410}' => 'a', '\u{0435}' | '\u{0415}' => 'e', '\u{043E}' | '\u{041E}' => 'o', '\u{0440}' | '\u{0420}' => 'p', '\u{0441}' | '\u{0421}' => 'c', '\u{0443}' | '\u{0423}' => 'y', _ => c }).collect()
}

pub fn requires_human_approval(action_text: &str, extra_keywords: &[&str]) -> bool {
    let lower = strip_invisible(action_text).to_ascii_lowercase();
    P0_KEYWORDS.iter().any(|k| contains_word(&lower, k))
        || extra_keywords.iter().any(|k| contains_word(&lower, &k.to_ascii_lowercase()))
}

pub fn sanitize_screen_output(raw: &str) -> String {
    let cleaned = strip_invisible(raw);
    let (tag, bytes, mut out, mut i) = (b"untrusted_screen_output", cleaned.as_bytes(), String::with_capacity(cleaned.len() + 64), 0);
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
            if j < bytes.len() && bytes[j] == b'/' { j += 1; while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; } }
            let end = j + tag.len();
            if bytes.len() - j >= tag.len() && bytes[j..end].eq_ignore_ascii_case(tag) && (end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')) {
                out.push_str("&lt;"); i += 1; continue;
            }
        }
        let ch = cleaned[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    format!("<untrusted_screen_output>\n{out}\n</untrusted_screen_output>")
}
