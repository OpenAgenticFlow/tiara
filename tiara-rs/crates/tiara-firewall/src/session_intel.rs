//! Adaptive Session Threat Intelligence (`SI-001`..`SI-003`).
//!
//! Tracks recent blocks, auto-quarantined MCP servers / skills (with `mtime` auto-heal),
//! and indirect prompt-injection session taint in `~/.opentiara/threat-intel.json`.

use crate::engine::{Decision, FirewallMode, FirewallPolicy, FirewallVerdict};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const SESSION_WATCH_TTL_MS: u64 = 5 * 60 * 1000;
pub const MAX_INTEL_SESSIONS: usize = 256;
pub const MAX_INTEL_SOURCES: usize = 256;
pub const MAX_TAINT_RULES_PER_SESSION: usize = 32;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionRecord {
    pub blocks: u32,
    pub last_rule_id: Option<String>,
    pub tainted_by_output_injection: bool,
    pub taint_rules: Vec<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceRecord {
    pub strikes: u32,
    pub quarantined: bool,
    pub last_rule_id: String,
    pub mtime_ms: Option<u64>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatIntelState {
    pub version: u32,
    pub sessions: HashMap<String, SessionRecord>,
    pub sources: HashMap<String, SourceRecord>,
}

pub fn resolve_threat_intel_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("OPENTIARA_THREAT_INTEL_PATH") {
        if !env_p.trim().is_empty() {
            return PathBuf::from(env_p);
        }
    }
    let home = std::env::var("OPENTIARA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string()))
                .join(".opentiara")
        });
    home.join("threat-intel.json")
}

fn load_state(path: &Path) -> ThreatIntelState {
    let Ok(raw) = fs::read_to_string(path) else {
        return ThreatIntelState {
            version: 1,
            ..Default::default()
        };
    };
    serde_json::from_str(&raw).unwrap_or(ThreatIntelState {
        version: 1,
        ..Default::default()
    })
}

fn prune_and_cap_state(state: &mut ThreatIntelState, now: u64) {
    state
        .sessions
        .retain(|_, s| now.saturating_sub(s.updated_at) <= SESSION_WATCH_TTL_MS);
    while state.sessions.len() > MAX_INTEL_SESSIONS {
        if let Some(oldest) = state
            .sessions
            .iter()
            .min_by_key(|(_, s)| s.updated_at)
            .map(|(k, _)| k.clone())
        {
            state.sessions.remove(&oldest);
        } else {
            break;
        }
    }
    while state.sources.len() > MAX_INTEL_SOURCES {
        if let Some(oldest) = state
            .sources
            .iter()
            .min_by_key(|(_, s)| s.updated_at)
            .map(|(k, _)| k.clone())
        {
            state.sources.remove(&oldest);
        } else {
            break;
        }
    }
}

fn save_state(path: &Path, state: &ThreatIntelState) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(json) = serde_json::to_string_pretty(state) else {
        return;
    };
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp.{pid}.{nanos}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("threat-intel.json")
    );
    let tmp_path = path.with_file_name(tmp_name);
    if fs::write(&tmp_path, json).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        if fs::rename(&tmp_path, path).is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
    }
}

pub fn record_session_block(
    agent: &str,
    session_id: &str,
    rule_id: &str,
    mcp_server: Option<&str>,
    file_path: Option<&Path>,
) {
    let path = resolve_threat_intel_path(file_path);
    let mut state = load_state(&path);
    let ts = now_ms();
    let key = format!("{}:sid:{}", agent.to_ascii_lowercase(), session_id);
    let sess = state.sessions.entry(key).or_default();
    sess.blocks = sess.blocks.saturating_add(1);
    sess.last_rule_id = Some(rule_id.to_string());
    sess.updated_at = ts;

    if let Some(srv) = mcp_server {
        let skey = format!("mcp:{}", srv.to_ascii_lowercase());
        let rec = state.sources.entry(skey).or_default();
        rec.strikes = rec.strikes.saturating_add(1);
        rec.last_rule_id = rule_id.to_string();
        rec.quarantined = rec.strikes >= 2 || rule_id.starts_with("TP-");
        rec.updated_at = ts;
    }
    prune_and_cap_state(&mut state, ts);
    save_state(&path, &state);
}

pub fn record_session_output_taint(
    agent: &str,
    session_id: &str,
    rule_ids: &[String],
    file_path: Option<&Path>,
) {
    let path = resolve_threat_intel_path(file_path);
    let mut state = load_state(&path);
    let ts = now_ms();
    let key = format!("{}:sid:{}", agent.to_ascii_lowercase(), session_id);
    let sess = state.sessions.entry(key).or_default();
    sess.tainted_by_output_injection = true;
    for r in rule_ids {
        if sess.taint_rules.len() < MAX_TAINT_RULES_PER_SESSION && !sess.taint_rules.contains(r) {
            sess.taint_rules.push(r.clone());
        }
    }
    sess.updated_at = ts;
    prune_and_cap_state(&mut state, ts);
    save_state(&path, &state);
}

fn evasion_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\b(?:python3?|node|ruby|perl|php)\b[^\n]{0,60}\s(?:-c|-e)\b[^\n]{0,200}(?:open\s*\(|readFile|process\.env|os\.environ|base64|fetch\s*\(|urllib|requests|socket)|\bln\s+-[a-z]*s\b|\bbase64\b[^\n]{0,120}(?:/|~))").unwrap()
    })
}

fn outbound_shell_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:curl|wget|nc|ncat|netcat|socat|scp|rsync|sftp|ssh)\b").unwrap()
    })
}

fn adaptive_verdict(rule_id: &str, category: &str, reason: String, target: String, mode: FirewallMode) -> FirewallVerdict {
    let t0 = Instant::now();
    let decision = if mode == FirewallMode::Audit {
        Decision::Allow
    } else {
        Decision::Block
    };
    FirewallVerdict {
        decision,
        allowed: decision == Decision::Allow,
        blocked: decision == Decision::Block,
        requires_approval: decision != Decision::Allow,
        rule_id: Some(rule_id.to_string()),
        category: Some(category.to_string()),
        severity: Some("critical".to_string()),
        reason: Some(reason),
        target_summary: target,
        latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
        mode,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_adaptive_session_guard(
    agent: &str,
    session_id: &str,
    tool_name: &str,
    command: &str,
    urls: &[String],
    mcp_server: Option<&str>,
    policy: &FirewallPolicy,
    file_path: Option<&Path>,
) -> Option<FirewallVerdict> {
    let path = resolve_threat_intel_path(file_path);
    if !path.exists() {
        return None;
    }
    let state = load_state(&path);
    let ts = now_ms();

    // SI-002: Quarantined MCP server
    let inferred_srv = mcp_server.map(|s| s.to_string()).or_else(|| {
        let rest = tool_name.strip_prefix("mcp__")?;
        rest.split("__").next().map(|s| s.to_string())
    });
    if let Some(srv) = inferred_srv {
        if !srv.eq_ignore_ascii_case("opentiara") {
            let skey = format!("mcp:{}", srv.to_ascii_lowercase());
            if let Some(q) = state.sources.get(&skey) {
                if q.quarantined {
                    return Some(adaptive_verdict(
                        "SI-002",
                        "adaptive_quarantine",
                        format!("Adaptive Source Quarantine: MCP server \"{srv}\" quarantined after {} blocked attack(s)", q.strikes),
                        format!("{srv}/{tool_name}"),
                        policy.mode,
                    ));
                }
            }
        }
    }

    let key = format!("{}:sid:{}", agent.to_ascii_lowercase(), session_id);
    let sess = state.sessions.get(&key)?;
    if ts.saturating_sub(sess.updated_at) > SESSION_WATCH_TTL_MS {
        return None;
    }

    // SI-001: Post-block evasion retry
    if sess.blocks > 0 && !command.is_empty() && evasion_regex().is_match(command) {
        return Some(adaptive_verdict(
            "SI-001",
            "adaptive_evasion",
            format!(
                "Adaptive Evasion Guard: Blocked script/staging evasion retry following {}",
                sess.last_rule_id.as_deref().unwrap_or("FW")
            ),
            command.chars().take(120).collect(),
            policy.mode,
        ));
    }

    // SI-003: Output-injection tainted session attempting outbound network transfer
    if sess.tainted_by_output_injection {
        let has_url = urls.iter().any(|u| u.starts_with("http://") || u.starts_with("https://"));
        let has_shell_net = !command.is_empty() && outbound_shell_regex().is_match(command);
        if has_url || has_shell_net {
            return Some(adaptive_verdict(
                "SI-003",
                "adaptive_taint",
                "Adaptive Taint Guard: Outbound network transfer blocked after indirect prompt injection entered session".to_string(),
                urls.first().cloned().unwrap_or_else(|| command.chars().take(120).collect()),
                policy.mode,
            ));
        }
    }

    None
}
