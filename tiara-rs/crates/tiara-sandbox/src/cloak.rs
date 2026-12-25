//! `zeroize`-backed RAM-only LLM Cloak Vault & Split-Chunk Streaming Rehydrator.
//!
//! Unlike V8/JavaScript strings (which linger in GC heap), every raw secret stored in
//! `CloakVault` lives inside `zeroize::Zeroizing<String>` and is cryptographically
//! overwritten with zeroes in RAM upon TTL expiry, eviction, `.clear()`, or drop.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tiara_firewall::egress::dlp_rules;
use tiara_firewall::privacy::pii_rules;
use zeroize::Zeroizing;

pub const CLOAK_UPSTREAMS: &[(&str, &str)] = &[
    ("anthropic", "https://api.anthropic.com"),
    ("openai", "https://api.openai.com"),
    ("gemini", "https://generativelanguage.googleapis.com"),
];

const DEFAULT_TTL_SECS: u64 = 30 * 60;
const DEFAULT_MAX_ENTRIES: usize = 2048;
const MAX_PARTIAL_PLACEHOLDER_LEN: usize = 64;

struct VaultEntry {
    raw: Zeroizing<String>,
    lookup_key: String,
    expires_at: Instant,
    inserted_seq: u64,
}

/// Ephemeral, RAM-only, `zeroize`-wiped reversible placeholder vault.
pub struct CloakVault {
    ttl: Duration,
    max_entries: usize,
    by_placeholder: HashMap<String, VaultEntry>,
    by_key: HashMap<String, String>,
    counter: u64,
}

impl Default for CloakVault {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_TTL_SECS), DEFAULT_MAX_ENTRIES)
    }
}

impl CloakVault {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl: ttl.max(Duration::from_secs(1)),
            max_entries: max_entries.max(1),
            by_placeholder: HashMap::new(),
            by_key: HashMap::new(),
            counter: 0,
        }
    }

    fn prune(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .by_placeholder
            .iter()
            .filter(|(_, e)| e.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for ph in expired {
            if let Some(entry) = self.by_placeholder.remove(&ph) {
                self.by_key.remove(&entry.lookup_key);
                // `entry.raw` (Zeroizing<String>) is zeroized on drop here!
            }
        }
    }

    pub fn get_or_mint(&mut self, kind: &str, raw_value: &str) -> String {
        let now = Instant::now();
        let norm_kind: String = kind
            .to_ascii_uppercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let hash = Sha256::digest(raw_value.as_bytes());
        let mut hex = String::with_capacity(64);
        for b in hash {
            hex.push_str(&format!("{b:02x}"));
        }
        let lookup_key = format!("{norm_kind}:{hex}");

        if let Some(existing) = self.by_key.get(&lookup_key).cloned() {
            if let Some(entry) = self.by_placeholder.get_mut(&existing) {
                if entry.expires_at > now {
                    entry.expires_at = now + self.ttl;
                    return existing;
                }
            }
            self.by_key.remove(&lookup_key);
            self.by_placeholder.remove(&existing);
        }

        if self.by_placeholder.len() >= self.max_entries {
            self.prune(now);
            while self.by_placeholder.len() >= self.max_entries {
                if let Some(oldest_ph) = self
                    .by_placeholder
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_seq)
                    .map(|(k, _)| k.clone())
                {
                    if let Some(evicted) = self.by_placeholder.remove(&oldest_ph) {
                        self.by_key.remove(&evicted.lookup_key);
                    }
                } else {
                    break;
                }
            }
        }

        self.counter += 1;
        let placeholder = format!("{{{{TIARA_{norm_kind}_{}}}}}", self.counter);
        self.by_placeholder.insert(
            placeholder.clone(),
            VaultEntry {
                raw: Zeroizing::new(raw_value.to_string()),
                lookup_key: lookup_key.clone(),
                expires_at: now + self.ttl,
                inserted_seq: self.counter,
            },
        );
        self.by_key.insert(lookup_key, placeholder.clone());
        placeholder
    }

    pub fn lookup(&mut self, placeholder: &str) -> Option<String> {
        let now = Instant::now();
        if let Some(entry) = self.by_placeholder.get(placeholder) {
            if entry.expires_at > now {
                return Some(entry.raw.as_str().to_string());
            }
        }
        if let Some(expired) = self.by_placeholder.remove(placeholder) {
            self.by_key.remove(&expired.lookup_key);
        }
        None
    }

    pub fn rehydrate_text(&mut self, text: &str) -> String {
        if !text.contains("{{TIARA_") {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find("{{TIARA_") {
            out.push_str(&rest[..start]);
            let after = &rest[start..];
            if let Some(end_rel) = after.find("}}") {
                let token = &after[..end_rel + 2];
                if let Some(raw) = self.lookup(token) {
                    out.push_str(&raw);
                } else {
                    out.push_str(token);
                }
                rest = &after[end_rel + 2..];
            } else {
                out.push_str(after);
                rest = "";
                break;
            }
        }
        out.push_str(rest);
        out
    }

    pub fn len(&mut self) -> usize {
        self.prune(Instant::now());
        self.by_placeholder.len()
    }

    pub fn is_empty(&mut self) -> bool {
        self.len() == 0
    }

    /// Drops and cryptographically zeroizes every secret in RAM.
    pub fn clear(&mut self) {
        self.by_placeholder.clear();
        self.by_key.clear();
        self.counter = 0;
    }
}

/// Streaming-safe rehydrator that holds back incomplete `{{TIARA_...` tokens across split TCP/SSE chunks.
pub struct StreamingRehydrator {
    carry: String,
}

impl Default for StreamingRehydrator {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingRehydrator {
    pub fn new() -> Self {
        Self {
            carry: String::new(),
        }
    }

    fn find_holdback(buf: &str) -> Option<usize> {
        if let Some(last_open) = buf.rfind("{{") {
            let tail = &buf[last_open..];
            if tail.len() <= MAX_PARTIAL_PLACEHOLDER_LEN && !tail.contains("}}") {
                let prefix = "{{TIARA_";
                if prefix.starts_with(tail) || tail.starts_with(prefix) {
                    return Some(last_open);
                }
            }
        }
        if buf.ends_with('{') {
            return Some(buf.len() - 1);
        }
        None
    }

    pub fn push(&mut self, chunk: &str, vault: &mut CloakVault) -> String {
        let mut combined = String::with_capacity(self.carry.len() + chunk.len());
        combined.push_str(&self.carry);
        combined.push_str(chunk);
        self.carry.clear();

        if let Some(idx) = Self::find_holdback(&combined) {
            self.carry.push_str(&combined[idx..]);
            vault.rehydrate_text(&combined[..idx])
        } else {
            vault.rehydrate_text(&combined)
        }
    }

    pub fn flush(&mut self, vault: &mut CloakVault) -> String {
        if self.carry.is_empty() {
            return String::new();
        }
        let leftover = std::mem::take(&mut self.carry);
        vault.rehydrate_text(&leftover)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloakResult {
    pub cloaked_text: String,
    pub replacements: usize,
}

/// Replaces all detected secrets (`DLP-001`..`DLP-012`) and PII (`PII-001`..`PII-008`)
/// with deterministic RAM-only `{{TIARA_<TYPE>_<N>}}` placeholders.
pub fn cloak_text(input: &str, vault: &mut CloakVault) -> CloakResult {
    let mut text = input.to_string();
    let mut replacements = 0usize;

    for rule in dlp_rules() {
        let matches: Vec<(usize, usize, String)> = rule
            .regex
            .find_iter(&text)
            .filter(|m| !m.as_str().contains("{{TIARA_"))
            .map(|m| (m.start(), m.end(), m.as_str().to_string()))
            .collect();
        for (start, end, matched) in matches.into_iter().rev() {
            let ph = vault.get_or_mint("SECRET", &matched);
            text.replace_range(start..end, &ph);
            replacements += 1;
        }
    }

    for rule in pii_rules() {
        let matches: Vec<(usize, usize, String)> = rule
            .regex
            .find_iter(&text)
            .filter(|m| !m.as_str().contains("{{TIARA_") && (rule.validate)(m.as_str()))
            .map(|m| (m.start(), m.end(), m.as_str().to_string()))
            .collect();
        for (start, end, matched) in matches.into_iter().rev() {
            let ph = vault.get_or_mint(rule.pii_type, &matched);
            text.replace_range(start..end, &ph);
            replacements += 1;
        }
    }

    CloakResult {
        cloaked_text: text,
        replacements,
    }
}
