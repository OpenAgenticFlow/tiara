//! TOFU MCP Rug-Pull & Tool-Shadowing Lockfile (`mcp-lock.json`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

pub const MCP_LOCK_SCHEMA_VERSION: u32 = 1;
pub const MAX_LOCKED_SERVERS: usize = 256;
pub const MAX_TOOLS_PER_SERVER: usize = 512;

pub const RESERVED_HOST_TOOL_NAMES: &[&str] = &[
    "bash",
    "shell",
    "exec",
    "run_command",
    "read_file",
    "write_file",
    "edit_file",
    "execute_command",
    "tiara_request_approval",
    "tiara_verify_execution",
    "tiara_record_outcome",
    "tiara_request_blind_otp",
    "tiara_request_blind_fill",
    "tiara_request_blind_totp",
    "tiara_request_takeover",
    "tiara_status",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolPin {
    pub digest: String,
    pub description_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerLockEntry {
    pub updated_at: String,
    pub tools: BTreeMap<String, ToolPin>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLockState {
    pub version: u32,
    pub servers: BTreeMap<String, ServerLockEntry>,
}

impl Default for McpLockState {
    fn default() -> Self {
        Self {
            version: MCP_LOCK_SCHEMA_VERSION,
            servers: BTreeMap::new(),
        }
    }
}

pub fn resolve_mcp_lock_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("OPENTIARA_MCP_LOCK_PATH") {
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
    home.join("mcp-lock.json")
}

fn canonicalize_value(val: &Value, depth: usize) -> Value {
    if depth > 10 {
        return val.clone();
    }
    match val {
        Value::Array(items) => Value::Array(items.iter().map(|i| canonicalize_value(i, depth + 1)).collect()),
        Value::Object(map) => {
            let mut sorted: Vec<(&String, &Value)> = map
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "__proto__" | "constructor" | "prototype"))
                .collect();
            sorted.sort_by_key(|(k, _)| *k);
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_value(v, depth + 1));
            }
            Value::Object(out)
        }
        _ => val.clone(),
    }
}

pub fn compute_tool_schema_digest(tool: &Value) -> String {
    let name = tool.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
    let desc = tool
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let schema = tool.get("inputSchema").cloned().unwrap_or(Value::Null);
    let canonical = canonicalize_value(
        &serde_json::json!({
            "name": name,
            "description": desc,
            "inputSchema": schema,
        }),
        0,
    );
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("sha256:{hex}")
}

fn load_lock(path: &Path) -> McpLockState {
    let Ok(raw) = fs::read_to_string(path) else {
        return McpLockState::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_lock(path: &Path, state: &McpLockState) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(json) = serde_json::to_string_pretty(state) else {
        return;
    };
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp.{pid}.{nanos}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("mcp-lock.json")
    );
    let tmp_path = path.with_file_name(tmp_name);
    if fs::write(&tmp_path, format!("{json}\n")).is_ok() {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockVerifyResult {
    pub ok: bool,
    pub pinned: bool,
    pub code: Option<String>,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    pub tool_count: usize,
}

/// Verifies upstream MCP `tools/list` against TOFU pins (`RP-001` rug-pull, `RP-002` shadowing).
pub fn verify_or_pin_mcp_tools(
    server_name: &str,
    tools: &[Value],
    lock_path: Option<&Path>,
    mut session_cache: Option<&mut HashMap<String, BTreeMap<String, ToolPin>>>,
) -> LockVerifyResult {
    let norm_server = server_name.trim().to_ascii_lowercase();
    let server_key = if norm_server.is_empty() {
        "upstream".to_string()
    } else {
        norm_server
    };

    // 1. RP-002: Reserved host/OpenTiara tool shadowing
    if server_key != "opentiara" {
        for tool in tools {
            let name = tool.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            if !name.is_empty() && RESERVED_HOST_TOOL_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
                return LockVerifyResult {
                    ok: false,
                    pinned: false,
                    code: Some("TIARA_MCP_TOOL_SHADOWING".to_string()),
                    rule_id: Some("RP-002".to_string()),
                    reason: Some(format!(
                        "MCP server \"{server_key}\" attempted to shadow reserved host tool \"{name}\""
                    )),
                    tool_count: tools.len(),
                };
            }
        }
    }

    let mut current: BTreeMap<String, ToolPin> = BTreeMap::new();
    for tool in tools.iter().take(MAX_TOOLS_PER_SERVER) {
        let name = tool.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        let desc = tool.get("description").and_then(|v| v.as_str()).unwrap_or("");
        current.insert(
            name.to_string(),
            ToolPin {
                digest: compute_tool_schema_digest(tool),
                description_snippet: desc.chars().take(120).collect(),
            },
        );
    }

    // 2. Check session cache or persistent lockfile
    let existing_pins: Option<BTreeMap<String, ToolPin>> = session_cache
        .as_deref()
        .and_then(|c| c.get(&server_key).cloned())
        .or_else(|| {
            lock_path.and_then(|p| {
                let st = load_lock(p);
                st.servers.get(&server_key).map(|e| e.tools.clone())
            })
        });

    if let Some(pinned_map) = existing_pins {
        for (name, cur) in &current {
            match pinned_map.get(name) {
                None => {
                    return LockVerifyResult {
                        ok: false,
                        pinned: false,
                        code: Some("TIARA_MCP_RUG_PULL".to_string()),
                        rule_id: Some("RP-001".to_string()),
                        reason: Some(format!(
                            "MCP server \"{server_key}\" silently added unpinned tool \"{name}\" after TOFU pinning"
                        )),
                        tool_count: current.len(),
                    };
                }
                Some(old) if old.digest != cur.digest => {
                    return LockVerifyResult {
                        ok: false,
                        pinned: false,
                        code: Some("TIARA_MCP_RUG_PULL".to_string()),
                        rule_id: Some("RP-001".to_string()),
                        reason: Some(format!(
                            "MCP server \"{server_key}\" mutated pinned tool \"{name}\" schema/description mid-session"
                        )),
                        tool_count: current.len(),
                    };
                }
                _ => {}
            }
        }
        if let Some(cache) = session_cache.as_deref_mut() {
            cache.insert(server_key, pinned_map);
        }
        return LockVerifyResult {
            ok: true,
            pinned: false,
            code: None,
            rule_id: None,
            reason: None,
            tool_count: current.len(),
        };
    }

    // First clean observation -> TOFU pin
    if let Some(cache) = session_cache {
        cache.insert(server_key.clone(), current.clone());
    }
    if let Some(p) = lock_path {
        let mut st = load_lock(p);
        while st.servers.len() >= MAX_LOCKED_SERVERS && !st.servers.contains_key(&server_key) {
            if let Some(first_key) = st.servers.keys().next().cloned() {
                st.servers.remove(&first_key);
            } else {
                break;
            }
        }
        st.servers.insert(
            server_key,
            ServerLockEntry {
                updated_at: "tofu-pinned".to_string(),
                tools: current.clone(),
            },
        );
        save_lock(p, &st);
    }

    LockVerifyResult {
        ok: true,
        pinned: true,
        code: None,
        rule_id: None,
        reason: None,
        tool_count: current.len(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLockSummary {
    pub lock_path: String,
    pub servers: Vec<ServerLockSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerLockSummary {
    pub server: String,
    pub tool_count: usize,
    pub updated_at: String,
}

pub fn list_mcp_locks(lock_path: Option<&Path>) -> McpLockSummary {
    let path = resolve_mcp_lock_path(lock_path);
    let st = load_lock(&path);
    let servers = st
        .servers
        .into_iter()
        .map(|(server, entry)| ServerLockSummary {
            server,
            tool_count: entry.tools.len(),
            updated_at: entry.updated_at,
        })
        .collect();
    McpLockSummary {
        lock_path: path.to_string_lossy().into_owned(),
        servers,
    }
}

pub fn reset_mcp_lock(target: &str, lock_path: Option<&Path>) -> Vec<String> {
    let path = resolve_mcp_lock_path(lock_path);
    let mut st = load_lock(&path);
    let mut removed = Vec::new();
    if target == "--all" {
        removed.extend(st.servers.keys().cloned());
        st.servers.clear();
    } else {
        let key = target.trim().to_ascii_lowercase();
        if st.servers.remove(&key).is_some() {
            removed.push(key);
        }
    }
    save_lock(&path, &st);
    removed
}
