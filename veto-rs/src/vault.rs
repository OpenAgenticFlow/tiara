use crate::audit::AuditLog;
use crate::binding::{
    build_execution_receipt, canonicalize_bound_params, compute_approval_digest,
    compute_page_state_digest, normalize_page_state_snapshot, PageStateSnapshot,
};
use crate::crypto::ApprovalAttestation;
use crate::totp::generate_totp_at;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use veto_guard::{assert_loopback_cdp_url, sanitize_screen_output, PAUSE_STATE};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_ACTIVE_CHALLENGES: usize = 1024;
pub const MAX_STORED_TICKETS: usize = 2048;
pub const MAX_TIMELINE_ENTRIES_PER_TICKET: usize = 64;

pub(crate) fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn push_timeline_bounded(timeline: &mut Vec<TimelineEntry>, entry: TimelineEntry) {
    timeline.push(entry);
    if timeline.len() > MAX_TIMELINE_ENTRIES_PER_TICKET {
        let excess = timeline.len() - MAX_TIMELINE_ENTRIES_PER_TICKET;
        timeline.drain(0..excess);
    }
}

const LOOPBACK_HOSTS: &[&str] = &["127.0.0.1", "localhost", "::1", "[::1]"];

pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn masked(&self) -> String {
        "•".repeat(self.0.chars().count())
    }

    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecretValue").field(&"[REDACTED]").finish()
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultError {
    pub code: &'static str,
    pub status_code: u16,
    pub message: String,
}

impl VaultError {
    pub fn new(code: &'static str, status_code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            status_code,
            message: message.into(),
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status_code, self.message)
    }
}

impl std::error::Error for VaultError {}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn format_iso_utc(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1000) as i64;
    let ms = epoch_ms % 1000;
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400) as u64;
    let (h, m, s) = (day_secs / 3600, (day_secs % 3600) / 60, day_secs % 60);

    // Civil-from-days algorithm (Howard Hinnant)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

#[cfg(unix)]
pub fn random_bytes(buf: &mut [u8]) {
    let mut f = File::open("/dev/urandom")
        .expect("CSPRNG failure: unable to open /dev/urandom (fail-closed)");
    f.read_exact(buf)
        .expect("CSPRNG failure: unable to read entropy from /dev/urandom (fail-closed)");
}

#[cfg(windows)]
pub fn random_bytes(buf: &mut [u8]) {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    assert_eq!(
        status, 0,
        "CSPRNG failure: BCryptGenRandom returned non-zero status {status} (fail-closed)"
    );
}

#[cfg(not(any(unix, windows)))]
pub fn random_bytes(_buf: &mut [u8]) {
    panic!("CSPRNG failure: unsupported OS target without hardware/OS entropy (fail-closed)");
}

pub fn generate_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    random_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 24];
    random_bytes(&mut bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(48);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn normalize_origin(input: &str) -> Result<String, VaultError> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(VaultError::new("INVALID_ORIGIN", 400, "Origin URL is required."));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(VaultError::new("INVALID_ORIGIN", 400, "Malformed origin URL."));
    }
    let Some((scheme_raw, rest)) = raw.split_once("://") else {
        return Err(VaultError::new(
            "INSECURE_OTP_ORIGIN",
            400,
            "Insecure or malformed OTP origin; use HTTPS or loopback HTTP.",
        ));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(VaultError::new("INVALID_ORIGIN", 400, "Malformed origin authority."));
    }

    let (host, port_opt) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(VaultError::new("INVALID_ORIGIN", 400, "Malformed IPv6 origin."));
        };
        let host = &authority[..=end];
        let tail = &authority[end + 1..];
        if tail.is_empty() {
            (host.to_ascii_lowercase(), None)
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| VaultError::new("INVALID_ORIGIN", 400, "Invalid origin port."))?;
            (host.to_ascii_lowercase(), Some(port))
        } else {
            return Err(VaultError::new("INVALID_ORIGIN", 400, "Malformed origin host."));
        }
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if h.is_empty() || port_str.contains(':') {
            return Err(VaultError::new("INVALID_ORIGIN", 400, "Malformed origin host."));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| VaultError::new("INVALID_ORIGIN", 400, "Invalid origin port."))?;
        (h.to_ascii_lowercase(), Some(port))
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    if host.is_empty() {
        return Err(VaultError::new("INVALID_ORIGIN", 400, "Origin host is empty."));
    }

    let is_https = scheme == "https";
    let is_loopback_http = scheme == "http" && LOOPBACK_HOSTS.contains(&host.as_str());
    if !is_https && !is_loopback_http {
        return Err(VaultError::new(
            "INSECURE_OTP_ORIGIN",
            400,
            format!("Insecure OTP origin protocol disallowed ({scheme}); use HTTPS or loopback HTTP."),
        ));
    }

    let default_port = if is_https { 443 } else { 80 };
    match port_opt {
        Some(p) if p != default_port => Ok(format!("{scheme}://{host}:{p}")),
        _ => Ok(format!("{scheme}://{host}")),
    }
}

pub fn extract_otp_code(raw_message: &str) -> Option<String> {
    if raw_message.trim().is_empty() {
        return None;
    }
    let lower = raw_message.to_lowercase();
    let keywords = [
        "verification", "passcode", "verify", "code", "otp", "pin",
        "인증번호", "인증코드", "확인코드",
    ];
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    let mut best: Option<(usize, String)> = None;
    for kw in keywords {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(kw) {
            let start = search_from + rel;
            let after_kw = start + kw.len();
            if let Some(code) = scan_otp_after_keyword(&lower[after_kw..], is_word) {
                match &best {
                    Some((best_start, _)) if *best_start <= start => {}
                    _ => best = Some((start, code)),
                }
                break;
            }
            search_from = after_kw;
        }
    }
    if let Some((_, code)) = best {
        return Some(code);
    }

    // Fallback: standalone 6-digit token
    let bytes = raw_message.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            let left_ok = start == 0 || !is_word(bytes[start - 1]);
            let right_ok = i == bytes.len() || !is_word(bytes[i]);
            if len == 6 && left_ok && right_ok {
                return Some(raw_message[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

fn scan_otp_after_keyword(tail: &str, is_word: impl Fn(u8) -> bool) -> Option<String> {
    let mut non_digit_chars = 0usize;
    let mut idx = 0usize;
    for (byte_idx, ch) in tail.char_indices() {
        if ch == '\n' {
            return None;
        }
        if ch.is_ascii_digit() {
            idx = byte_idx;
            let bytes = tail.as_bytes();
            let mut end = idx;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let len = end - idx;
            let right_ok = end == bytes.len() || !is_word(bytes[end]);
            if (4..=8).contains(&len) && right_ok {
                return Some(tail[idx..end].to_string());
            }
            return None;
        }
        non_digit_chars += 1;
        if non_digit_chars > 20 {
            return None;
        }
        idx = byte_idx + ch.len_utf8();
    }
    let _ = idx;
    None
}

pub type InjectCallback = Arc<dyn Fn(&str, &str, &SecretValue) -> Result<(), VaultError> + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeSummary {
    pub run_id: String,
    pub allowed_origin: String,
    pub target_selector: String,
    pub service_hint: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookReceipt {
    pub ok: bool,
    pub run_id: String,
    pub origin: String,
    pub selector: String,
    pub masked: String,
    pub source: String,
    pub injected_at: String,
}

struct ChallengeRecord {
    run_id: String,
    allowed_origin: String,
    target_selector: String,
    service_hint: String,
    created_at: u64,
    expires_at: u64,
    consumed: bool,
    on_inject: InjectCallback,
}

impl ChallengeRecord {
    fn summary(&self) -> ChallengeSummary {
        ChallengeSummary {
            run_id: self.run_id.clone(),
            allowed_origin: self.allowed_origin.clone(),
            target_selector: self.target_selector.clone(),
            service_hint: self.service_hint.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }
}

#[derive(Default)]
pub struct BlindOtpVault {
    challenges: Mutex<HashMap<String, ChallengeRecord>>,
}

impl fmt::Debug for BlindOtpVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.challenges.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("BlindOtpVault")
            .field("challenge_count", &count)
            .finish()
    }
}

impl BlindOtpVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_challenge(
        &self,
        run_id: &str,
        allowed_origin: &str,
        origin_allowlist: &[String],
        target_selector: &str,
        ttl_ms: i64,
        on_inject: InjectCallback,
    ) -> Result<ChallengeSummary, VaultError> {
        self.register_challenge_with_hint(
            run_id,
            allowed_origin,
            origin_allowlist,
            target_selector,
            "",
            ttl_ms,
            on_inject,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_challenge_with_hint(
        &self,
        run_id: &str,
        allowed_origin: &str,
        origin_allowlist: &[String],
        target_selector: &str,
        service_hint: &str,
        ttl_ms: i64,
        on_inject: InjectCallback,
    ) -> Result<ChallengeSummary, VaultError> {
        if run_id.is_empty() {
            return Err(VaultError::new("INVALID_RUN_ID", 400, "Challenge runId is required."));
        }
        let selector = target_selector.trim();
        if selector.is_empty() {
            return Err(VaultError::new(
                "INVALID_SELECTOR",
                400,
                "Target selector is required for blind OTP challenge.",
            ));
        }

        let normalized_origin = normalize_origin(allowed_origin)?;
        if !origin_allowlist.is_empty() {
            let mut allow_hit = false;
            for entry in origin_allowlist {
                if normalize_origin(entry)? == normalized_origin {
                    allow_hit = true;
                    break;
                }
            }
            if !allow_hit {
                return Err(VaultError::new(
                    "ORIGIN_NOT_ALLOWLISTED",
                    403,
                    format!("Challenge origin {normalized_origin} is not in origin allowlist."),
                ));
            }
        }

        let now = now_ms();
        let expires_at = if ttl_ms <= 0 {
            now.saturating_sub((-ttl_ms) as u64).saturating_sub(1)
        } else {
            now.saturating_add(ttl_ms as u64)
        };

        let record = ChallengeRecord {
            run_id: run_id.to_string(),
            allowed_origin: normalized_origin,
            target_selector: selector.to_string(),
            service_hint: service_hint.trim().to_string(),
            created_at: now,
            expires_at,
            consumed: false,
            on_inject,
        };
        let summary = record.summary();
        let mut guard = lock_unpoisoned(&self.challenges);
        guard.retain(|_, c| !c.consumed && now <= c.expires_at);
        if !guard.contains_key(run_id) && guard.len() >= MAX_ACTIVE_CHALLENGES {
            if let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, c)| (c.expires_at, c.created_at))
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
        guard.insert(run_id.to_string(), record);
        Ok(summary)
    }

    pub fn challenge_count(&self) -> usize {
        let now = now_ms();
        let mut guard = lock_unpoisoned(&self.challenges);
        guard.retain(|_, c| !c.consumed && now <= c.expires_at);
        guard.len()
    }

    pub fn get_challenge(&self, run_id: &str) -> Option<ChallengeSummary> {
        let guard = lock_unpoisoned(&self.challenges);
        let c = guard.get(run_id)?;
        if c.consumed || now_ms() > c.expires_at {
            return None;
        }
        Some(c.summary())
    }

    pub fn list_active_challenges(&self) -> Vec<ChallengeSummary> {
        let now = now_ms();
        let mut guard = lock_unpoisoned(&self.challenges);
        guard.retain(|_, c| !c.consumed && now <= c.expires_at);
        guard.values().map(|c| c.summary()).collect()
    }

    pub fn cancel_challenge(&self, run_id: &str) -> bool {
        lock_unpoisoned(&self.challenges).remove(run_id).is_some()
    }

    pub fn deliver_webhook(
        &self,
        run_id: Option<&str>,
        origin: &str,
        message: &str,
        source: &str,
    ) -> Result<WebhookReceipt, VaultError> {
        let incoming_origin = normalize_origin(origin)?;

        // Extract OTP into zeroized SecretValue before touching challenge consumption,
        // or check challenge existence & origin first so invalid requests don't consume.
        let (target_run_id, allowed_origin, target_selector, on_inject, secret) = {
            let mut guard = lock_unpoisoned(&self.challenges);
            let now = now_ms();

            let key = match run_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(id) => {
                    if !guard.contains_key(id) {
                        return Err(VaultError::new(
                            "NO_ACTIVE_OTP_CHALLENGE",
                            409,
                            "No active OTP challenge matches runId.",
                        ));
                    }
                    id.to_string()
                }
                None => {
                    let active_ids: Vec<String> = guard
                        .values()
                        .filter(|c| !c.consumed && now <= c.expires_at)
                        .map(|c| c.run_id.clone())
                        .collect();
                    if active_ids.len() == 1 {
                        active_ids[0].clone()
                    } else if active_ids.len() > 1 {
                        return Err(VaultError::new(
                            "AMBIGUOUS_OTP_CHALLENGE",
                            409,
                            "Multiple OTP challenges active; specify runId explicitly.",
                        ));
                    } else if guard.len() == 1 {
                        guard.keys().next().unwrap().clone()
                    } else {
                        return Err(VaultError::new(
                            "NO_ACTIVE_OTP_CHALLENGE",
                            409,
                            "No active workflow is awaiting an OTP.",
                        ));
                    }
                }
            };

            let challenge = guard.get(&key).unwrap();
            if challenge.consumed || now > challenge.expires_at {
                guard.remove(&key);
                return Err(VaultError::new(
                    "OTP_CHALLENGE_EXPIRED",
                    410,
                    "OTP challenge is expired or already consumed.",
                ));
            }

            if incoming_origin != challenge.allowed_origin {
                return Err(VaultError::new(
                    "OTP_ORIGIN_MISMATCH",
                    403,
                    format!(
                        "Cross-scope OTP relay blocked: expected {}, got {incoming_origin}.",
                        challenge.allowed_origin
                    ),
                ));
            }

            let extracted = extract_otp_code(message).ok_or_else(|| {
                VaultError::new(
                    "OTP_NOT_FOUND",
                    422,
                    "No 4-8 digit OTP code found in webhook payload.",
                )
            })?;
            let secret = SecretValue::new(extracted);

            // Consume and remove BEFORE injection to guarantee single-use.
            let mut removed = guard.remove(&key).unwrap();
            removed.consumed = true;
            (
                removed.run_id,
                removed.allowed_origin,
                removed.target_selector,
                removed.on_inject,
                secret,
            )
        };

        let masked = secret.masked();
        let inject_res = (on_inject)(&target_selector, &allowed_origin, &secret);
        drop(secret); // Explicitly zeroizes SecretValue immediately after injection
        inject_res?;

        Ok(WebhookReceipt {
            ok: true,
            run_id: target_run_id,
            origin: allowed_origin,
            selector: target_selector,
            masked,
            source: if source.trim().is_empty() {
                "webhook".to_string()
            } else {
                source.trim().to_string()
            },
            injected_at: format_iso_utc(now_ms()),
        })
    }
}

pub type SecretResolver = Arc<dyn Fn(&str, &str) -> Option<SecretValue> + Send + Sync>;
pub type BlindSink = Arc<dyn Fn(&str, &str, &SecretValue) -> Result<(), VaultError> + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEntry {
    pub kind: String,
    pub message: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffTicket {
    pub id: String,
    pub kind: String,
    pub agent: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
    pub expires_at: u64,
    pub origin: String,
    pub tab_ws_url: Option<String>,
    pub selector: Option<String>,
    pub vault_ref: Option<String>,
    pub service_hint: Option<String>,
    pub action: String,
    pub summary: String,
    pub risk_level: String,
    pub masked: Option<String>,
    pub decision: Option<String>,
    pub note: String,
    pub approval_nonce: Option<String>,
    pub approval_digest: Option<String>,
    pub bound_params: Option<Value>,
    pub page_state: Option<PageStateSnapshot>,
    pub page_state_digest: Option<String>,
    pub live_page_state_digest: Option<String>,
    pub execution_state: Option<String>,
    pub execution_consumed_at: Option<String>,
    pub approved_at: Option<String>,
    pub execution_outcome: Option<Value>,
    pub approval_attestation: Option<ApprovalAttestation>,
    pub actions_performed: u32,
    pub duration_ms: Option<u64>,
    pub sanitized_summary: Option<String>,
    pub timeline: Vec<TimelineEntry>,
}

const TERMINAL_STATUSES: &[&str] = &[
    "COMPLETED",
    "APPROVED",
    "REJECTED",
    "HANDED_BACK",
    "EXPIRED",
    "KILLED",
];

fn is_terminal(status: &str) -> bool {
    TERMINAL_STATUSES.contains(&status)
}

#[derive(Clone)]
pub struct HandoffStore {
    pub vault: Arc<BlindOtpVault>,
    pub cdp_url: String,
    pub audit_log: AuditLog,
    tickets: Arc<Mutex<HashMap<String, HandoffTicket>>>,
    wait_cv: Arc<Condvar>,
    secret_resolver: Option<SecretResolver>,
    blind_sink: Option<BlindSink>,
}

impl fmt::Debug for HandoffStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandoffStore")
            .field("cdp_url", &self.cdp_url)
            .field("vault", &self.vault)
            .finish()
    }
}

impl HandoffStore {
    pub fn new(cdp_url: Option<&str>) -> Result<Self, VaultError> {
        let checked_cdp = match cdp_url {
            Some(u) if !u.trim().is_empty() => assert_loopback_cdp_url(u)
                .map_err(|e| VaultError::new(e.code, 403, e.message))?,
            _ => "http://127.0.0.1:9222".to_string(),
        };
        Ok(Self {
            vault: Arc::new(BlindOtpVault::new()),
            cdp_url: checked_cdp,
            audit_log: AuditLog::new(),
            tickets: Arc::new(Mutex::new(HashMap::new())),
            wait_cv: Arc::new(Condvar::new()),
            secret_resolver: None,
            blind_sink: None,
        })
    }

    pub fn with_secret_resolver(mut self, resolver: SecretResolver) -> Self {
        self.secret_resolver = Some(resolver);
        self
    }

    pub fn with_blind_sink(mut self, sink: BlindSink) -> Self {
        self.blind_sink = Some(sink);
        self
    }

    pub fn list_tickets(&self) -> Vec<HandoffTicket> {
        let guard = lock_unpoisoned(&self.tickets);
        let mut out: Vec<HandoffTicket> = guard.values().cloned().collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        out
    }

    pub fn ticket_count(&self) -> usize {
        lock_unpoisoned(&self.tickets).len()
    }

    pub fn get_ticket(&self, id: &str) -> Option<HandoffTicket> {
        lock_unpoisoned(&self.tickets).get(id).cloned()
    }

    fn insert_ticket_bounded(&self, ticket: HandoffTicket) {
        let now = now_ms();
        let ts = format_iso_utc(now);
        let mut cancelled_otps = Vec::new();
        {
            let mut guard = lock_unpoisoned(&self.tickets);
            for t in guard.values_mut() {
                if !is_terminal(&t.status) && now > t.expires_at {
                    t.status = "EXPIRED".to_string();
                    t.finished_at = Some(ts.clone());
                    t.updated_at = ts.clone();
                    if t.kind == "blind_otp" {
                        cancelled_otps.push(t.id.clone());
                    }
                }
            }
            while guard.len() >= MAX_STORED_TICKETS {
                let evict_id = guard
                    .values()
                    .filter(|t| is_terminal(&t.status))
                    .min_by_key(|t| (t.expires_at, t.created_at.clone()))
                    .or_else(|| guard.values().min_by_key(|t| (t.expires_at, t.created_at.clone())))
                    .map(|t| (t.id.clone(), t.kind == "blind_otp"));
                match evict_id {
                    Some((id, is_otp)) => {
                        guard.remove(&id);
                        if is_otp {
                            cancelled_otps.push(id);
                        }
                    }
                    None => break,
                }
            }
            guard.insert(ticket.id.clone(), ticket);
        }
        for id in cancelled_otps {
            self.vault.cancel_challenge(&id);
        }
    }

    fn resolve_totp_code(&self, vault_ref: &str, origin: &str) -> Result<SecretValue, VaultError> {
        let unix_secs = now_ms() / 1000;
        if let Some(resolver) = &self.secret_resolver {
            if let Some(seed) = resolver(vault_ref, origin) {
                return generate_totp_at(seed.as_str(), unix_secs);
            }
        }
        if vault_ref.starts_with("otpauth://")
            || vault_ref.starts_with("base32:")
            || vault_ref.starts_with("totp-seed:")
        {
            return generate_totp_at(vault_ref, unix_secs);
        }
        if let Ok(env_seed) = std::env::var("OPENVETO_TOTP_SEED").or_else(|_| std::env::var("OPENTIARA_TOTP_SEED")) {
            if !env_seed.trim().is_empty() {
                return generate_totp_at(&env_seed, unix_secs);
            }
        }
        Err(VaultError::new(
            "VAULT_SECRET_NOT_FOUND",
            404,
            format!("No TOTP secret configured for vault_ref \"{vault_ref}\"."),
        ))
    }

    pub fn request_blind_totp(
        &self,
        agent: &str,
        origin: &str,
        vault_ref: &str,
        selector: &str,
        require_approval: bool,
        timeout_sec: Option<u64>,
    ) -> Result<HandoffTicket, VaultError> {
        let normalized_origin = normalize_origin(origin)?;
        let vref = vault_ref.trim();
        if vref.is_empty() {
            return Err(VaultError::new(
                "INVALID_VAULT_REF",
                400,
                "vault_ref is required for tiara_request_blind_totp.",
            ));
        }
        let sel = selector.trim();
        if sel.is_empty() {
            return Err(VaultError::new(
                "INVALID_SELECTOR",
                400,
                "selector is required for tiara_request_blind_totp.",
            ));
        }

        let ttl_ms = timeout_sec.unwrap_or(60).clamp(1, 600) * 1000;
        let now = now_ms();
        let ts = format_iso_utc(now);
        let ticket_id = generate_uuid_v4();
        let agent_name = if agent.trim().is_empty() { "mcp-agent" } else { agent.trim() };

        if !require_approval {
            let code = self.resolve_totp_code(vref, &normalized_origin)?;
            let masked = code.masked();
            if let Some(sink) = &self.blind_sink {
                sink(sel, &normalized_origin, &code)?;
            }
            drop(code);
            let ticket = HandoffTicket {
                id: ticket_id.clone(),
                kind: "blind_totp".to_string(),
                agent: agent_name.to_string(),
                status: "COMPLETED".to_string(),
                created_at: ts.clone(),
                updated_at: ts.clone(),
                finished_at: Some(ts.clone()),
                expires_at: now + ttl_ms,
                origin: normalized_origin.clone(),
                tab_ws_url: None,
                selector: Some(sel.to_string()),
                vault_ref: Some(vref.to_string()),
                service_hint: None,
                action: "blind_totp".to_string(),
                summary: format!("Blind TOTP \"{vref}\" injected into {normalized_origin}"),
                risk_level: "high".to_string(),
                masked: Some(masked.clone()),
                decision: Some("auto_injected".to_string()),
                note: String::new(),
                approval_nonce: None,
                approval_digest: None,
                bound_params: None,
                page_state: None,
                page_state_digest: None,
                live_page_state_digest: None,
                execution_state: Some("COMMITTED".to_string()),
                execution_consumed_at: Some(ts.clone()),
                approved_at: Some(ts.clone()),
                execution_outcome: None,
                approval_attestation: None,
                actions_performed: 0,
                duration_ms: Some(0),
                sanitized_summary: None,
                timeline: vec![TimelineEntry {
                    kind: "success".to_string(),
                    message: format!(
                        "[{agent_name}] Blind TOTP {masked} injected into {normalized_origin} ({sel}) — 0 bytes exposed to LLM"
                    ),
                    timestamp: ts,
                }],
            };
            self.insert_ticket_bounded(ticket.clone());
            self.audit_log.record(
                "BLIND_TOTP_INJECTED",
                &ticket_id,
                agent_name,
                "blind_totp",
                "COMPLETED",
                "approved",
                &normalized_origin,
            );
            return Ok(ticket);
        }

        let ticket = HandoffTicket {
            id: ticket_id.clone(),
            kind: "blind_totp".to_string(),
            agent: agent_name.to_string(),
            status: PAUSE_STATE.to_string(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            finished_at: None,
            expires_at: now + ttl_ms,
            origin: normalized_origin.clone(),
            tab_ws_url: None,
            selector: Some(sel.to_string()),
            vault_ref: Some(vref.to_string()),
            service_hint: None,
            action: "blind_totp".to_string(),
            summary: format!("Blind TOTP \"{vref}\" into {normalized_origin}"),
            risk_level: "high".to_string(),
            masked: None,
            decision: None,
            note: String::new(),
            approval_nonce: Some(generate_token()),
            approval_digest: None,
            bound_params: None,
            page_state: None,
            page_state_digest: None,
            live_page_state_digest: None,
            execution_state: Some("PENDING".to_string()),
            execution_consumed_at: None,
            approved_at: None,
            execution_outcome: None,
            approval_attestation: None,
            actions_performed: 0,
            duration_ms: None,
            sanitized_summary: None,
            timeline: vec![TimelineEntry {
                kind: "hitl".to_string(),
                message: format!(
                    "[{agent_name}] {PAUSE_STATE}: approve Blind TOTP \"{vref}\" -> {normalized_origin}"
                ),
                timestamp: ts,
            }],
        };
        self.insert_ticket_bounded(ticket.clone());
        self.audit_log.record(
            "HANDOFF_CREATED",
            &ticket_id,
            agent_name,
            "blind_totp",
            PAUSE_STATE,
            "",
            &normalized_origin,
        );
        Ok(ticket)
    }

    pub fn list_active_challenges(&self) -> Vec<ChallengeSummary> {
        self.vault.list_active_challenges()
    }

    pub fn request_blind_otp(
        &self,
        agent: &str,
        origin: &str,
        selector: &str,
        service_hint: Option<&str>,
        timeout_sec: Option<u64>,
    ) -> Result<HandoffTicket, VaultError> {
        let normalized_origin = normalize_origin(origin)?;
        let sel = selector.trim();
        if sel.is_empty() {
            return Err(VaultError::new(
                "INVALID_SELECTOR",
                400,
                "CSS selector is required for tiara_request_blind_otp.",
            ));
        }

        let ttl_sec = timeout_sec.unwrap_or(120).clamp(1, 600);
        let ttl_ms = ttl_sec * 1000;
        let now = now_ms();
        let ts = format_iso_utc(now);
        let ticket_id = generate_uuid_v4();
        let agent_name = if agent.trim().is_empty() { "mcp-agent" } else { agent.trim() };

        let ticket = HandoffTicket {
            id: ticket_id.clone(),
            kind: "blind_otp".to_string(),
            agent: agent_name.to_string(),
            status: "AWAITING_OTP".to_string(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            finished_at: None,
            expires_at: now + ttl_ms,
            origin: normalized_origin.clone(),
            tab_ws_url: None,
            selector: Some(sel.to_string()),
            vault_ref: None,
            service_hint: service_hint.map(|s| s.to_string()),
            action: "blind_otp".to_string(),
            summary: service_hint
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("Inject scoped SMS/Push OTP into {normalized_origin}")),
            risk_level: "high".to_string(),
            masked: None,
            decision: None,
            note: String::new(),
            approval_nonce: None,
            approval_digest: None,
            bound_params: None,
            page_state: None,
            page_state_digest: None,
            live_page_state_digest: None,
            execution_state: None,
            execution_consumed_at: None,
            approved_at: None,
            execution_outcome: None,
            approval_attestation: None,
            actions_performed: 0,
            duration_ms: None,
            sanitized_summary: None,
            timeline: vec![TimelineEntry {
                kind: "otp".to_string(),
                message: format!(
                    "[{agent_name}] Awaiting Blind OTP for {normalized_origin} ({sel}) — 0 bytes exposed to LLM"
                ),
                timestamp: ts,
            }],
        };

        self.insert_ticket_bounded(ticket.clone());
        self.audit_log.record(
            "HANDOFF_CREATED",
            &ticket_id,
            agent_name,
            "blind_otp",
            "AWAITING_OTP",
            "",
            &normalized_origin,
        );

        let tickets_ref = Arc::clone(&self.tickets);
        let cv_ref = Arc::clone(&self.wait_cv);
        let sink_ref = self.blind_sink.clone();
        let tid = ticket_id.clone();

        self.vault.register_challenge_with_hint(
            &ticket_id,
            &normalized_origin,
            &[],
            sel,
            service_hint.unwrap_or(""),
            ttl_ms as i64,
            Arc::new(move |s, o, secret| {
                if let Some(sink) = &sink_ref {
                    sink(s, o, secret)?;
                }
                let masked = secret.masked();
                let fin = format_iso_utc(now_ms());
                let mut guard = lock_unpoisoned(&tickets_ref);
                if let Some(t) = guard.get_mut(&tid) {
                    t.masked = Some(masked.clone());
                    t.status = "COMPLETED".to_string();
                    t.finished_at = Some(fin.clone());
                    t.updated_at = fin.clone();
                    t.duration_ms = Some(now_ms().saturating_sub(now));
                    t.timeline.push(TimelineEntry {
                        kind: "success".to_string(),
                        message: format!(
                            "Blind OTP {masked} injected directly into {o} ({s}) — 0 bytes exposed to LLM"
                        ),
                        timestamp: fin,
                    });
                }
                cv_ref.notify_all();
                Ok(())
            }),
        )?;

        Ok(ticket)
    }

    pub fn request_blind_fill(
        &self,
        agent: &str,
        origin: &str,
        vault_ref: &str,
        selector: &str,
        timeout_sec: Option<u64>,
    ) -> Result<HandoffTicket, VaultError> {
        let normalized_origin = normalize_origin(origin)?;
        let vref = vault_ref.trim();
        if vref.is_empty() {
            return Err(VaultError::new(
                "INVALID_VAULT_REF",
                400,
                "vault_ref is required for tiara_request_blind_fill.",
            ));
        }
        let sel = selector.trim();
        if sel.is_empty() {
            return Err(VaultError::new(
                "INVALID_SELECTOR",
                400,
                "selector is required for tiara_request_blind_fill.",
            ));
        }

        let ttl_ms = timeout_sec.unwrap_or(120).clamp(1, 600) * 1000;
        let now = now_ms();
        let ts = format_iso_utc(now);
        let ticket_id = generate_uuid_v4();
        let agent_name = if agent.trim().is_empty() { "mcp-agent" } else { agent.trim() };

        let ticket = HandoffTicket {
            id: ticket_id.clone(),
            kind: "blind_fill".to_string(),
            agent: agent_name.to_string(),
            status: PAUSE_STATE.to_string(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            finished_at: None,
            expires_at: now + ttl_ms,
            origin: normalized_origin.clone(),
            tab_ws_url: None,
            selector: Some(sel.to_string()),
            vault_ref: Some(vref.to_string()),
            service_hint: None,
            action: "blind_fill".to_string(),
            summary: format!("Blind-fill local vault entry \"{vref}\" into {normalized_origin}"),
            risk_level: "high".to_string(),
            masked: None,
            decision: None,
            note: String::new(),
            approval_nonce: Some(generate_token()),
            approval_digest: None,
            bound_params: None,
            page_state: None,
            page_state_digest: None,
            live_page_state_digest: None,
            execution_state: Some("PENDING".to_string()),
            execution_consumed_at: None,
            approved_at: None,
            execution_outcome: None,
            approval_attestation: None,
            actions_performed: 0,
            duration_ms: None,
            sanitized_summary: None,
            timeline: vec![TimelineEntry {
                kind: "hitl".to_string(),
                message: format!(
                    "[{agent_name}] {PAUSE_STATE}: approve local blind-fill \"{vref}\" -> {normalized_origin}"
                ),
                timestamp: ts,
            }],
        };

        self.insert_ticket_bounded(ticket.clone());
        self.audit_log.record(
            "HANDOFF_CREATED",
            &ticket_id,
            agent_name,
            "blind_fill",
            PAUSE_STATE,
            "",
            &normalized_origin,
        );
        Ok(ticket)
    }

    pub fn request_approval(
        &self,
        agent: &str,
        action: &str,
        summary: &str,
        origin: Option<&str>,
        risk_level: Option<&str>,
        timeout_sec: Option<u64>,
    ) -> Result<HandoffTicket, VaultError> {
        self.request_approval_with_binding(
            agent,
            action,
            summary,
            origin,
            risk_level,
            timeout_sec,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_approval_with_binding(
        &self,
        agent: &str,
        action: &str,
        summary: &str,
        origin: Option<&str>,
        risk_level: Option<&str>,
        timeout_sec: Option<u64>,
        bound_params: Option<&Value>,
        page_state_raw: Option<&Value>,
    ) -> Result<HandoffTicket, VaultError> {
        let act = action.trim();
        let sum = summary.trim();
        if act.is_empty() {
            return Err(VaultError::new(
                "INVALID_ACTION",
                400,
                "action is required for tiara_request_approval.",
            ));
        }
        if sum.is_empty() {
            return Err(VaultError::new(
                "INVALID_SUMMARY",
                400,
                "summary is required for tiara_request_approval.",
            ));
        }

        let norm_origin = origin.unwrap_or("").to_string();
        let canon_params = match bound_params {
            Some(p) if !p.is_null() => Some(canonicalize_bound_params(p)?.0),
            _ => None,
        };
        let norm_page = page_state_raw.and_then(normalize_page_state_snapshot);
        let page_digest = norm_page.as_ref().map(compute_page_state_digest);
        let approval_digest = if canon_params.is_some() || page_digest.is_some() {
            Some(compute_approval_digest(
                act,
                &norm_origin,
                canon_params.as_ref(),
                page_digest.as_deref(),
            )?)
        } else {
            None
        };

        let ttl_ms = timeout_sec.unwrap_or(300).clamp(1, 900) * 1000;
        let now = now_ms();
        let ts = format_iso_utc(now);
        let ticket_id = generate_uuid_v4();
        let agent_name = if agent.trim().is_empty() { "mcp-agent" } else { agent.trim() };
        let risk = match risk_level {
            Some(r @ ("medium" | "high" | "critical")) => r.to_string(),
            _ => "high".to_string(),
        };

        let ticket = HandoffTicket {
            id: ticket_id.clone(),
            kind: "approval".to_string(),
            agent: agent_name.to_string(),
            status: PAUSE_STATE.to_string(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            finished_at: None,
            expires_at: now + ttl_ms,
            origin: norm_origin,
            tab_ws_url: None,
            selector: None,
            vault_ref: None,
            service_hint: None,
            action: act.to_string(),
            summary: sum.to_string(),
            risk_level: risk,
            masked: None,
            decision: None,
            note: String::new(),
            approval_nonce: Some(generate_token()),
            approval_digest,
            bound_params: canon_params,
            page_state: norm_page,
            page_state_digest: page_digest,
            live_page_state_digest: None,
            execution_state: Some("PENDING".to_string()),
            execution_consumed_at: None,
            approved_at: None,
            execution_outcome: None,
            approval_attestation: None,
            actions_performed: 0,
            duration_ms: None,
            sanitized_summary: None,
            timeline: vec![TimelineEntry {
                kind: "hitl".to_string(),
                message: format!("[{agent_name}] {PAUSE_STATE}: \"{act}\" — {sum}"),
                timestamp: ts,
            }],
        };

        self.insert_ticket_bounded(ticket.clone());
        self.audit_log.record(
            "HANDOFF_CREATED",
            &ticket_id,
            agent_name,
            act,
            PAUSE_STATE,
            "",
            sum,
        );
        Ok(ticket)
    }

    pub fn request_takeover(
        &self,
        agent: &str,
        reason: &str,
        origin: Option<&str>,
        max_duration_sec: Option<u64>,
    ) -> Result<HandoffTicket, VaultError> {
        let rsn = reason.trim();
        if rsn.is_empty() {
            return Err(VaultError::new(
                "INVALID_REASON",
                400,
                "reason is required for tiara_request_takeover.",
            ));
        }

        let ttl_ms = max_duration_sec.unwrap_or(180).clamp(1, 600) * 1000;
        let now = now_ms();
        let ts = format_iso_utc(now);
        let ticket_id = generate_uuid_v4();
        let agent_name = if agent.trim().is_empty() { "mcp-agent" } else { agent.trim() };

        let ticket = HandoffTicket {
            id: ticket_id.clone(),
            kind: "takeover".to_string(),
            agent: agent_name.to_string(),
            status: "LIVE_TAKEOVER".to_string(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            finished_at: None,
            expires_at: now + ttl_ms,
            origin: origin.unwrap_or("").to_string(),
            tab_ws_url: None,
            selector: None,
            vault_ref: None,
            service_hint: None,
            action: "live_takeover".to_string(),
            summary: rsn.to_string(),
            risk_level: "medium".to_string(),
            masked: None,
            decision: None,
            note: String::new(),
            approval_nonce: None,
            approval_digest: None,
            bound_params: None,
            page_state: None,
            page_state_digest: None,
            live_page_state_digest: None,
            execution_state: None,
            execution_consumed_at: None,
            approved_at: None,
            execution_outcome: None,
            approval_attestation: None,
            actions_performed: 0,
            duration_ms: None,
            sanitized_summary: None,
            timeline: vec![TimelineEntry {
                kind: "takeover".to_string(),
                message: format!("[{agent_name}] Live Touch Takeover active: {rsn}"),
                timestamp: ts,
            }],
        };

        self.insert_ticket_bounded(ticket.clone());
        self.audit_log.record(
            "HANDOFF_CREATED",
            &ticket_id,
            agent_name,
            "live_takeover",
            "LIVE_TAKEOVER",
            "",
            rsn,
        );
        Ok(ticket)
    }

    pub fn approve(&self, ticket_id: &str, note: &str) -> Result<HandoffTicket, VaultError> {
        self.approve_with_attestation(ticket_id, note, None)
    }

    pub fn approve_with_attestation(
        &self,
        ticket_id: &str,
        note: &str,
        attestation: Option<ApprovalAttestation>,
    ) -> Result<HandoffTicket, VaultError> {
        let (kind, vault_ref, origin, selector) = {
            let guard = lock_unpoisoned(&self.tickets);
            let t = guard.get(ticket_id).ok_or_else(|| {
                VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}."))
            })?;
            if t.status != PAUSE_STATE {
                return Err(VaultError::new(
                    "NOT_PAUSED_FOR_HUMAN",
                    409,
                    "Handoff ticket is not currently in PAUSED_FOR_HUMAN.",
                ));
            }
            (
                t.kind.clone(),
                t.vault_ref.clone(),
                t.origin.clone(),
                t.selector.clone(),
            )
        };

        let mut masked_out: Option<String> = None;
        let mut fill_msg = "Approved by human on Pocket Inbox.".to_string();

        if kind == "blind_fill" || kind == "blind_totp" {
            let vref = vault_ref.as_deref().unwrap_or("");
            let sel = selector.as_deref().unwrap_or("");
            if kind == "blind_totp" {
                let code = self.resolve_totp_code(vref, &origin)?;
                if let Some(sink) = &self.blind_sink {
                    sink(sel, &origin, &code)?;
                }
                masked_out = Some(code.masked());
                drop(code);
                fill_msg = format!(
                    "Blind TOTP \"{vref}\" injected into {origin} — 0 bytes exposed to LLM"
                );
            } else if let Some(resolver) = &self.secret_resolver {
                if let Some(secret) = resolver(vref, &origin) {
                    if let Some(sink) = &self.blind_sink {
                        sink(sel, &origin, &secret)?;
                    }
                    masked_out = Some("••••••••".to_string());
                    drop(secret);
                    fill_msg = format!(
                        "Blind-filled \"{vref}\" into {origin} — 0 bytes exposed to LLM"
                    );
                } else {
                    fill_msg = format!(
                        "Approved blind-fill \"{vref}\", but no vault secret matched."
                    );
                }
            } else {
                fill_msg = format!(
                    "Approved blind-fill \"{vref}\", but no local vault provider is configured yet."
                );
            }
        }

        let fin = format_iso_utc(now_ms());
        let mut guard = lock_unpoisoned(&self.tickets);
        let t = guard.get_mut(ticket_id).ok_or_else(|| {
            VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}."))
        })?;
        t.status = if kind == "blind_fill" || kind == "blind_totp" {
            "COMPLETED".to_string()
        } else {
            "APPROVED".to_string()
        };
        t.decision = Some("approved".to_string());
        t.note = note.to_string();
        t.approved_at = Some(fin.clone());
        t.execution_state = Some("APPROVED".to_string());
        t.approval_attestation = attestation;
        if masked_out.is_some() {
            t.masked = masked_out;
        }
        t.finished_at = Some(fin.clone());
        t.updated_at = fin.clone();
        t.timeline.push(TimelineEntry {
            kind: "success".to_string(),
            message: fill_msg,
            timestamp: fin,
        });
        let cloned = t.clone();
        drop(guard);
        self.audit_log.record(
            "HANDOFF_APPROVED",
            &cloned.id,
            &cloned.agent,
            &cloned.action,
            &cloned.status,
            "approved",
            note,
        );
        self.wait_cv.notify_all();
        Ok(cloned)
    }

    pub fn reject(&self, ticket_id: &str, note: &str) -> Result<HandoffTicket, VaultError> {
        let fin = format_iso_utc(now_ms());
        let mut guard = lock_unpoisoned(&self.tickets);
        let t = guard.get_mut(ticket_id).ok_or_else(|| {
            VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}."))
        })?;
        if t.status != PAUSE_STATE {
            return Err(VaultError::new(
                "NOT_PAUSED_FOR_HUMAN",
                409,
                "Handoff ticket is not currently in PAUSED_FOR_HUMAN.",
            ));
        }
        t.status = "REJECTED".to_string();
        t.decision = Some("rejected".to_string());
        t.note = note.to_string();
        t.finished_at = Some(fin.clone());
        t.updated_at = fin.clone();
        t.timeline.push(TimelineEntry {
            kind: "danger".to_string(),
            message: "Rejected by human at PAUSED_FOR_HUMAN gate.".to_string(),
            timestamp: fin,
        });
        let cloned = t.clone();
        drop(guard);
        self.audit_log.record(
            "HANDOFF_REJECTED",
            &cloned.id,
            &cloned.agent,
            &cloned.action,
            "REJECTED",
            "rejected",
            note,
        );
        self.wait_cv.notify_all();
        Ok(cloned)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_approved_execution(
        &self,
        ticket_id: &str,
        action: Option<&str>,
        origin: Option<&str>,
        params: Option<&Value>,
        live_page_state: Option<&Value>,
        live_page_state_digest: Option<&str>,
    ) -> Result<Value, VaultError> {
        let mut guard = lock_unpoisoned(&self.tickets);
        let t = guard.get_mut(ticket_id).ok_or_else(|| {
            VaultError::new("TICKET_NOT_FOUND", 404, "Approval ticket not found.")
        })?;
        if t.status != "APPROVED" {
            return Err(VaultError::new(
                "APPROVAL_NOT_GRANTED",
                403,
                format!("Ticket {} is not APPROVED (status: {}).", t.id, t.status),
            ));
        }
        if let Some(consumed_at) = &t.execution_consumed_at {
            return Err(VaultError::new(
                "APPROVAL_ALREADY_CONSUMED",
                409,
                format!("Approval ticket {} was already consumed at {consumed_at}.", t.id),
            ));
        }
        if let Some(act) = action {
            if act.trim() != t.action {
                return Err(VaultError::new(
                    "APPROVAL_BINDING_MISMATCH",
                    403,
                    format!("Execution action mismatch: approved \"{}\", attempted \"{}\".", t.action, act.trim()),
                ));
            }
        }
        if !t.origin.is_empty() {
            if let Some(orig) = origin {
                if !orig.trim().eq_ignore_ascii_case(t.origin.trim()) {
                    return Err(VaultError::new(
                        "APPROVAL_BINDING_MISMATCH",
                        403,
                        "Execution origin mismatch.",
                    ));
                }
            }
        }

        let live_digest = match live_page_state_digest.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d) => Some(d.to_string()),
            None => live_page_state
                .and_then(normalize_page_state_snapshot)
                .map(|s| compute_page_state_digest(&s)),
        };

        if let Some(expected_psd) = t.page_state_digest.clone() {
            if let Some(ref actual_psd) = live_digest {
                if actual_psd != &expected_psd {
                    let now = format_iso_utc(now_ms());
                    t.live_page_state_digest = Some(actual_psd.clone());
                    t.execution_state = Some("DRIFT_BLOCKED".to_string());
                    t.updated_at = now;
                    let agent = t.agent.clone();
                    let act = t.action.clone();
                    drop(guard);
                    self.audit_log.record(
                        "EXECUTION_DRIFT_BLOCKED",
                        ticket_id,
                        &agent,
                        &act,
                        "DRIFT_BLOCKED",
                        "denied",
                        "HHP-PAGE-V1 DOM state drift detected",
                    );
                    return Err(VaultError::new(
                        "DOM_STATE_DRIFT",
                        409,
                        "Page state changed after approval (HHP-PAGE-V1 digest mismatch).",
                    ));
                }
            }
        }

        let has_bound_params = t.bound_params.is_some();
        let has_page_state = t.page_state_digest.is_some();
        if has_bound_params || has_page_state {
            let expected_digest = t.approval_digest.clone().unwrap_or_default();
            let candidate_digest = compute_approval_digest(
                action.unwrap_or(&t.action),
                origin.unwrap_or(&t.origin),
                if has_bound_params { params } else { None },
                if has_page_state {
                    live_digest.as_deref().or(t.page_state_digest.as_deref())
                } else {
                    None
                },
            )?;
            let eq = expected_digest.len() == candidate_digest.len()
                && expected_digest
                    .as_bytes()
                    .iter()
                    .zip(candidate_digest.as_bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0;
            if !eq {
                return Err(VaultError::new(
                    "APPROVAL_BINDING_MISMATCH",
                    403,
                    "Execution bound parameters digest mismatch.",
                ));
            }
        }

        let now = format_iso_utc(now_ms());
        t.live_page_state_digest = live_digest.clone();
        t.execution_consumed_at = Some(now.clone());
        t.execution_state = Some("EXECUTING".to_string());
        t.updated_at = now;
        let approval_digest = t.approval_digest.clone();
        let page_state_digest = t.page_state_digest.clone();
        let agent = t.agent.clone();
        let act = t.action.clone();
        drop(guard);

        self.audit_log.record(
            "EXECUTION_VERIFIED",
            ticket_id,
            &agent,
            &act,
            "EXECUTING",
            "approved",
            "Single-use approval digest consumed",
        );

        Ok(json!({
            "ok": true,
            "verified": true,
            "ticketId": ticket_id,
            "approvalDigest": approval_digest,
            "pageStateDigest": page_state_digest,
            "livePageStateDigest": live_digest,
            "executionState": "EXECUTING",
        }))
    }

    pub fn record_execution_outcome(
        &self,
        ticket_id: &str,
        status: &str,
        external_ref: &str,
        summary: &str,
        trusted_reconciler: bool,
    ) -> Result<Value, VaultError> {
        let norm_status = status.trim().to_ascii_lowercase();
        let requested_state = match norm_status.as_str() {
            "committed" => "COMMITTED",
            "failed" => "FAILED",
            "unknown_outcome" => "UNKNOWN_OUTCOME",
            _ => {
                return Err(VaultError::new(
                    "INVALID_OUTCOME_STATUS",
                    400,
                    "status must be committed, failed, or unknown_outcome.",
                ));
            }
        };
        let now = format_iso_utc(now_ms());
        let reconciled_by = if trusted_reconciler { "pocket_tap" } else { "agent_mcp" };
        let (agent, act, exec_state, outcome) = {
            let mut guard = lock_unpoisoned(&self.tickets);
            let t = guard.get_mut(ticket_id).ok_or_else(|| {
                VaultError::new("TICKET_NOT_FOUND", 404, "Handoff ticket not found.")
            })?;
            if t.status != "APPROVED" {
                return Err(VaultError::new(
                    "APPROVAL_NOT_GRANTED",
                    403,
                    format!("Ticket {} is not APPROVED (status: {}).", t.id, t.status),
                ));
            }
            match t.execution_state.as_deref() {
                Some("EXECUTING") | Some("UNKNOWN_OUTCOME") => {}
                Some("COMMITTED") if requested_state == "COMMITTED" => {
                    let existing = t.execution_outcome.clone().unwrap_or_else(|| json!({}));
                    return Ok(json!({
                        "ok": true,
                        "deduplicated": true,
                        "ticketId": ticket_id,
                        "executionState": "COMMITTED",
                        "executionOutcome": existing,
                    }));
                }
                other => {
                    return Err(VaultError::new(
                        "INVALID_EXECUTION_TRANSITION",
                        409,
                        format!(
                            "Cannot record outcome \"{requested_state}\" from executionState \"{}\".",
                            other.unwrap_or("NONE")
                        ),
                    ));
                }
            }
            let final_state = requested_state;
            let out = json!({
                "status": norm_status,
                "externalRef": external_ref.chars().take(160).collect::<String>(),
                "summary": summary.chars().take(320).collect::<String>(),
                "reconciledBy": reconciled_by,
                "recordedAt": now,
            });
            t.execution_state = Some(final_state.to_string());
            t.execution_outcome = Some(out.clone());
            t.updated_at = now;
            (t.agent.clone(), t.action.clone(), final_state, out)
        };
        self.audit_log.record(
            "EXECUTION_OUTCOME",
            ticket_id,
            &agent,
            &act,
            exec_state,
            "",
            summary,
        );
        Ok(json!({
            "ok": true,
            "ticketId": ticket_id,
            "executionState": exec_state,
            "executionOutcome": outcome,
        }))
    }

    pub fn get_receipt(&self, ticket_id: &str) -> Option<Value> {
        let ticket = self.get_ticket(ticket_id)?;
        let entries = self.audit_log.entries_for_ticket(ticket_id);
        Some(build_execution_receipt(&ticket, &entries))
    }

    pub fn list_receipts(&self, limit: usize) -> Vec<Value> {
        let cap = limit.clamp(1, 200);
        let mut tickets = self.list_tickets();
        tickets.truncate(cap);
        tickets
            .into_iter()
            .map(|t| {
                let entries = self.audit_log.entries_for_ticket(&t.id);
                build_execution_receipt(&t, &entries)
            })
            .collect()
    }

    pub fn takeover_action(&self, ticket_id: &str, detail: &str) -> Result<HandoffTicket, VaultError> {
        let ts = format_iso_utc(now_ms());
        let mut guard = lock_unpoisoned(&self.tickets);
        let t = guard.get_mut(ticket_id).ok_or_else(|| {
            VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}."))
        })?;
        if t.status != "LIVE_TAKEOVER" {
            return Err(VaultError::new(
                "NOT_IN_TAKEOVER",
                409,
                "Handoff ticket is not currently in LIVE_TAKEOVER.",
            ));
        }
        t.actions_performed += 1;
        t.updated_at = ts.clone();
        push_timeline_bounded(
            &mut t.timeline,
            TimelineEntry {
                kind: "takeover".to_string(),
                message: detail.to_string(),
                timestamp: ts,
            },
        );
        Ok(t.clone())
    }

    pub fn hand_back(&self, ticket_id: &str, note: &str, raw_screen: Option<&str>) -> Result<HandoffTicket, VaultError> {
        let fin = format_iso_utc(now_ms());
        let mut guard = lock_unpoisoned(&self.tickets);
        let t = guard.get_mut(ticket_id).ok_or_else(|| {
            VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}."))
        })?;
        if t.status != "LIVE_TAKEOVER" {
            return Err(VaultError::new(
                "NOT_IN_TAKEOVER",
                409,
                "Handoff ticket is not currently in LIVE_TAKEOVER.",
            ));
        }
        let summary_text = raw_screen
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("Human handed back control after {} action(s).", t.actions_performed));
        t.sanitized_summary = Some(sanitize_screen_output(&summary_text));
        t.status = "HANDED_BACK".to_string();
        t.note = note.to_string();
        t.finished_at = Some(fin.clone());
        t.updated_at = fin.clone();
        t.timeline.push(TimelineEntry {
            kind: "success".to_string(),
            message: format!("Handed back after {} action(s).", t.actions_performed),
            timestamp: fin,
        });
        let cloned = t.clone();
        self.wait_cv.notify_all();
        Ok(cloned)
    }

    pub fn kill_ticket(&self, ticket_id: &str) -> Result<HandoffTicket, VaultError> {
        let fin = format_iso_utc(now_ms());
        let mut guard = lock_unpoisoned(&self.tickets);
        let t = guard.get_mut(ticket_id).ok_or_else(|| {
            VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}."))
        })?;
        if !is_terminal(&t.status) {
            self.vault.cancel_challenge(ticket_id);
            t.status = "KILLED".to_string();
            t.finished_at = Some(fin.clone());
            t.updated_at = fin.clone();
            t.timeline.push(TimelineEntry {
                kind: "danger".to_string(),
                message: "Handoff halted via Kill Switch".to_string(),
                timestamp: fin,
            });
            self.wait_cv.notify_all();
        }
        Ok(t.clone())
    }

    pub fn kill_all(&self) -> Vec<String> {
        let fin = format_iso_utc(now_ms());
        let mut stopped = Vec::new();
        let mut guard = lock_unpoisoned(&self.tickets);
        for (id, t) in guard.iter_mut() {
            if !is_terminal(&t.status) {
                self.vault.cancel_challenge(id);
                t.status = "KILLED".to_string();
                t.finished_at = Some(fin.clone());
                t.updated_at = fin.clone();
                t.timeline.push(TimelineEntry {
                    kind: "danger".to_string(),
                    message: "Global Kill Switch engaged".to_string(),
                    timestamp: fin.clone(),
                });
                stopped.push(id.clone());
            }
        }
        if !stopped.is_empty() {
            self.wait_cv.notify_all();
        }
        stopped
    }

    pub fn wait_for_ticket(&self, ticket_id: &str, timeout: Duration) -> Result<HandoffTicket, VaultError> {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = lock_unpoisoned(&self.tickets);
        loop {
            let Some(t) = guard.get(ticket_id) else {
                return Err(VaultError::new("UNKNOWN_HANDOFF", 404, format!("Unknown handoff ticket {ticket_id}.")));
            };
            if is_terminal(&t.status) {
                return Ok(t.clone());
            }
            let now_inst = std::time::Instant::now();
            if now_inst >= deadline {
                self.vault.cancel_challenge(ticket_id);
                let fin = format_iso_utc(now_ms());
                let t_mut = guard.get_mut(ticket_id).unwrap();
                t_mut.status = "EXPIRED".to_string();
                t_mut.finished_at = Some(fin.clone());
                t_mut.updated_at = fin.clone();
                t_mut.timeline.push(TimelineEntry {
                    kind: "danger".to_string(),
                    message: "Handoff ticket timed out.".to_string(),
                    timestamp: fin,
                });
                return Ok(t_mut.clone());
            }
            let (new_guard, _) = self.wait_cv.wait_timeout(guard, deadline - now_inst).unwrap();
            guard = new_guard;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_execution_enforces_bound_params_and_outcome_state_machine() {
        let store = HandoffStore::new(None).unwrap();
        let bound = json!({ "amount": "$42.00", "recipient": "kyoto-hotel" });
        let ticket = store
            .request_approval_with_binding(
                "test-agent",
                "wire_transfer",
                "Wire $42.00",
                Some("https://bank.example.com"),
                Some("critical"),
                Some(60),
                Some(&bound),
                None,
            )
            .unwrap();

        // Cannot record outcome while still PAUSED_FOR_HUMAN
        let pre_err = store
            .record_execution_outcome(&ticket.id, "committed", "tx_1", "early", false)
            .unwrap_err();
        assert_eq!(pre_err.code, "APPROVAL_NOT_GRANTED");

        store.approve(&ticket.id, "ok").unwrap();

        // Cannot skip verify_approved_execution (APPROVED -> COMMITTED blocked)
        let skip_err = store
            .record_execution_outcome(&ticket.id, "committed", "tx_1", "skip", false)
            .unwrap_err();
        assert_eq!(skip_err.code, "INVALID_EXECUTION_TRANSITION");

        // Omitting bound params MUST fail-closed (no fallback to stored bound_params)
        let omit_err = store
            .verify_approved_execution(
                &ticket.id,
                Some("wire_transfer"),
                Some("https://bank.example.com"),
                None,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(omit_err.code, "APPROVAL_BINDING_MISMATCH");

        // Matching bound params consumes approval and transitions to EXECUTING
        let verified = store
            .verify_approved_execution(
                &ticket.id,
                Some("wire_transfer"),
                Some("https://bank.example.com"),
                Some(&bound),
                None,
                None,
            )
            .unwrap();
        assert_eq!(verified["verified"], true);

        // Now outcome transitions EXECUTING -> COMMITTED cleanly
        let out = store
            .record_execution_outcome(&ticket.id, "committed", "tx_1", "settled", true)
            .unwrap();
        assert_eq!(out["executionState"], "COMMITTED");
        assert_eq!(out["executionOutcome"]["reconciledBy"], "pocket_tap");
    }
}
