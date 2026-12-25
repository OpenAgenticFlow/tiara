//! Pure-Rust stdio JSON-RPC 2.0 MCP Action Proxy.
//!
//! - Rejects JSON-RPC batch arrays fail-closed (`-32600 TIARA_PROXY_BATCH_UNSUPPORTED`).
//! - Blocks poisoned / rug-pulled `tools/list` (`-32003`).
//! - Enforces `tiara-firewall` on `tools/call` arguments and `egress` DLP on results.

use crate::lockfile::{verify_or_pin_mcp_tools, ToolPin};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use tiara_firewall::{
    inspect_agent_action, inspect_mcp_tools_list, inspect_tool_output, Decision, FirewallPolicy,
};

pub const JSON_RPC_INVALID_REQUEST: i64 = -32600;
pub const TIARA_BLOCKED_CODE: i64 = -32003;
pub const MAX_MCP_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_PENDING_TOOLS_LIST_IDS: usize = 256;

/// Reads a single `\n`-delimited frame from `reader` without ever allocating more
/// than `max_bytes`. If a frame exceeds `max_bytes`, the remainder up to the next
/// `\n` is drained without buffering and `Ok(Some(Err(total_bytes)))` is returned
/// so the caller can emit `-32600 TIARA_PROXY_FRAME_TOO_LARGE` and stay in sync.
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<Result<String, usize>>> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    let mut oversized = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            if oversized {
                return Ok(Some(Err(total)));
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(Ok(String::from_utf8_lossy(&buf).into_owned())));
        }
        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            total = total.saturating_add(nl);
            if !oversized && buf.len() + nl <= max_bytes {
                buf.extend_from_slice(&chunk[..nl]);
            } else {
                oversized = true;
                buf.clear();
            }
            reader.consume(nl + 1);
            if oversized {
                return Ok(Some(Err(total)));
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(Ok(String::from_utf8_lossy(&buf).into_owned())));
        }
        let len = chunk.len();
        total = total.saturating_add(len);
        if !oversized && buf.len() + len <= max_bytes {
            buf.extend_from_slice(chunk);
        } else {
            oversized = true;
            buf.clear();
        }
        reader.consume(len);
    }
}

fn insert_pending_id_bounded(set: &mut HashSet<String>, id: String) {
    if set.len() >= MAX_PENDING_TOOLS_LIST_IDS {
        if let Some(evict) = set.iter().next().cloned() {
            set.remove(&evict);
        }
    }
    set.insert(id);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyFrameAction {
    Forward(String),
    ReplyClient(Vec<String>),
}

fn json_rpc_error(id: &Value, code: i64, message: &str, data: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data,
        }
    })
    .to_string()
}

/// Processes a single client -> upstream JSON-RPC line.
pub fn process_client_frame(
    raw_line: &str,
    server_name: &str,
    policy: &FirewallPolicy,
    pending_tools_list_ids: &mut HashSet<String>,
) -> ProxyFrameAction {
    let Ok(msg) = serde_json::from_str::<Value>(raw_line) else {
        return ProxyFrameAction::Forward(raw_line.to_string());
    };

    // Fail-closed JSON-RPC batch array rejection
    if let Some(batch) = msg.as_array() {
        let mut replies = Vec::new();
        if batch.is_empty() {
            replies.push(json_rpc_error(
                &Value::Null,
                JSON_RPC_INVALID_REQUEST,
                "JSON-RPC batch arrays are unsupported by OpenTiara MCP Proxy (fail-closed).",
                json!({ "code": "TIARA_PROXY_BATCH_UNSUPPORTED" }),
            ));
        } else {
            for item in batch {
                if let Some(id) = item.get("id") {
                    if !id.is_null() {
                        replies.push(json_rpc_error(
                            id,
                            JSON_RPC_INVALID_REQUEST,
                            "JSON-RPC batch arrays are unsupported by OpenTiara MCP Proxy (fail-closed).",
                            json!({ "code": "TIARA_PROXY_BATCH_UNSUPPORTED" }),
                        ));
                    }
                }
            }
        }
        return ProxyFrameAction::ReplyClient(replies);
    }

    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if method == "tools/list" {
        if let Some(id) = msg.get("id") {
            insert_pending_id_bounded(pending_tools_list_ids, id.to_string());
        }
        return ProxyFrameAction::Forward(raw_line.to_string());
    }

    if method == "tools/call" {
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("mcp_tool");
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

        let verdict = inspect_agent_action(
            &format!("mcp:{server_name}"),
            tool_name,
            &args,
            policy,
            None,
            None,
            None,
        );
        if verdict.decision != Decision::Allow {
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            let rule_id = verdict.rule_id.unwrap_or_else(|| "FW".to_string());
            let reason = verdict
                .reason
                .unwrap_or_else(|| "Blocked by OpenTiara Rust MCP Proxy".to_string());
            return ProxyFrameAction::ReplyClient(vec![json_rpc_error(
                &id,
                TIARA_BLOCKED_CODE,
                &format!("OpenTiara MCP Proxy blocked {server_name}/{tool_name} [{rule_id}]: {reason}"),
                json!({
                    "code": "TIARA_PROXY_BLOCKED",
                    "ruleId": rule_id,
                    "server": server_name,
                    "tool": tool_name,
                }),
            )]);
        }
    }

    ProxyFrameAction::Forward(raw_line.to_string())
}

/// Processes a single upstream -> client JSON-RPC line (`tools/list` guard + Output DLP).
pub fn process_upstream_frame(
    raw_line: &str,
    server_name: &str,
    lock_path: Option<&Path>,
    pending_tools_list_ids: &mut HashSet<String>,
    session_locks: &mut HashMap<String, BTreeMap<String, ToolPin>>,
) -> ProxyFrameAction {
    let Ok(mut msg) = serde_json::from_str::<Value>(raw_line) else {
        return ProxyFrameAction::Forward(raw_line.to_string());
    };

    if msg.is_array() {
        return ProxyFrameAction::ReplyClient(vec![json_rpc_error(
            &Value::Null,
            JSON_RPC_INVALID_REQUEST,
            "Upstream JSON-RPC batch arrays are unsupported by OpenTiara MCP Proxy.",
            json!({ "code": "TIARA_PROXY_BATCH_UNSUPPORTED" }),
        )]);
    }

    let id_key = msg.get("id").map(|v| v.to_string());
    let is_tools_list = id_key
        .as_deref()
        .map(|k| pending_tools_list_ids.remove(k))
        .unwrap_or(false)
        || msg
            .get("result")
            .and_then(|r| r.get("tools"))
            .map(|t| t.is_array())
            .unwrap_or(false);

    if is_tools_list {
        if let Some(tools) = msg
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
        {
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            let poison = inspect_mcp_tools_list(tools);
            if poison.poisoned {
                return ProxyFrameAction::ReplyClient(vec![json_rpc_error(
                    &id,
                    TIARA_BLOCKED_CODE,
                    &format!(
                        "Blocked poisoned MCP tools/list from {server_name} [{}]",
                        poison.rule_id.as_deref().unwrap_or("TP")
                    ),
                    json!({
                        "code": "TIARA_PROXY_TOOL_POISONING",
                        "ruleId": poison.rule_id,
                        "tool": poison.tool_name,
                    }),
                )]);
            }

            let lock_res = verify_or_pin_mcp_tools(server_name, tools, lock_path, Some(session_locks));
            if !lock_res.ok {
                return ProxyFrameAction::ReplyClient(vec![json_rpc_error(
                    &id,
                    TIARA_BLOCKED_CODE,
                    lock_res.reason.as_deref().unwrap_or("MCP schema lock violation"),
                    json!({
                        "code": lock_res.code,
                        "ruleId": lock_res.rule_id,
                        "server": server_name,
                    }),
                )]);
            }
        }
        return ProxyFrameAction::Forward(raw_line.to_string());
    }

    // Bidirectional Output DLP + indirect prompt-injection quarantine on tool results
    if let Some(result) = msg.get("result") {
        let scan = inspect_tool_output(result);
        if scan.modified {
            if let Some(obj) = msg.as_object_mut() {
                obj.insert("result".to_string(), scan.sanitized_output);
            }
            return ProxyFrameAction::Forward(msg.to_string());
        }
    }

    ProxyFrameAction::Forward(raw_line.to_string())
}

/// Spawns an upstream MCP server and runs the transparent stdio JSON-RPC proxy.
pub fn run_stdio_mcp_proxy(
    server_name: &str,
    upstream_cmd: &[String],
    policy: FirewallPolicy,
    lock_path: Option<PathBuf>,
) -> io::Result<i32> {
    if upstream_cmd.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Upstream MCP command is required after `--`.",
        ));
    }
    let mut child = Command::new(&upstream_cmd[0])
        .args(&upstream_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let mut up_stdin = child.stdin.take().expect("upstream stdin");
    let up_stdout = child.stdout.take().expect("upstream stdout");

    let pending_ids = Arc::new(Mutex::new(HashSet::<String>::new()));
    let client_stdout = Arc::new(Mutex::new(io::stdout()));

    // Upstream -> Client reader thread (bounded 1 MiB frames)
    let pending_clone = Arc::clone(&pending_ids);
    let out_clone = Arc::clone(&client_stdout);
    let srv_clone = server_name.to_string();
    let lock_clone = lock_path.clone();
    let up_thread = thread::spawn(move || {
        let mut session_locks = HashMap::new();
        let mut reader = BufReader::new(up_stdout);
        while let Ok(Some(frame_res)) = read_bounded_line(&mut reader, MAX_MCP_FRAME_BYTES) {
            let line = match frame_res {
                Ok(l) => l,
                Err(bytes) => {
                    let err_frame = json_rpc_error(
                        &Value::Null,
                        JSON_RPC_INVALID_REQUEST,
                        &format!("Upstream MCP frame exceeded 1 MiB limit ({bytes} bytes)."),
                        json!({ "code": "TIARA_PROXY_FRAME_TOO_LARGE" }),
                    );
                    let mut out = out_clone.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = writeln!(out, "{err_frame}");
                    let _ = out.flush();
                    continue;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let action = {
                let mut guard = pending_clone.lock().unwrap_or_else(|e| e.into_inner());
                process_upstream_frame(&line, &srv_clone, lock_clone.as_deref(), &mut guard, &mut session_locks)
            };
            let mut out = out_clone.lock().unwrap_or_else(|e| e.into_inner());
            match action {
                ProxyFrameAction::Forward(f) => {
                    let _ = writeln!(out, "{f}");
                }
                ProxyFrameAction::ReplyClient(replies) => {
                    for r in replies {
                        let _ = writeln!(out, "{r}");
                    }
                }
            }
            let _ = out.flush();
        }
    });

    // Client -> Upstream loop (bounded 1 MiB frames)
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    while let Ok(Some(frame_res)) = read_bounded_line(&mut reader, MAX_MCP_FRAME_BYTES) {
        let line = match frame_res {
            Ok(l) => l,
            Err(bytes) => {
                let err_frame = json_rpc_error(
                    &Value::Null,
                    JSON_RPC_INVALID_REQUEST,
                    &format!("Client MCP frame exceeded 1 MiB limit ({bytes} bytes)."),
                    json!({ "code": "TIARA_PROXY_FRAME_TOO_LARGE" }),
                );
                let mut out = client_stdout.lock().unwrap_or_else(|e| e.into_inner());
                let _ = writeln!(out, "{err_frame}");
                let _ = out.flush();
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let action = {
            let mut guard = pending_ids.lock().unwrap_or_else(|e| e.into_inner());
            process_client_frame(&line, server_name, &policy, &mut guard)
        };
        match action {
            ProxyFrameAction::Forward(f) => {
                if writeln!(up_stdin, "{f}").is_err() || up_stdin.flush().is_err() {
                    break;
                }
            }
            ProxyFrameAction::ReplyClient(replies) => {
                let mut out = client_stdout.lock().unwrap_or_else(|e| e.into_inner());
                for r in replies {
                    let _ = writeln!(out, "{r}");
                }
                let _ = out.flush();
            }
        }
    }

    drop(up_stdin);
    let _ = up_thread.join();
    let status = child.wait()?;
    Ok(status.code().unwrap_or(0))
}
