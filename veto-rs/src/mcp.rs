use crate::vault::{HandoffStore, VaultError};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::Duration;
use veto_guard::{requires_human_approval, sanitize_screen_output, PAUSE_STATE};

pub fn mcp_tools() -> Value {
    json!([
        {
            "name": "veto_request_blind_otp",
            "description": "Request a single-use 4-8 digit SMS/Push OTP scoped to an exact origin and inject it directly without exposing plaintext bytes to the LLM.",
            "inputSchema": {
                "type": "object",
                "required": ["origin", "selector"],
                "properties": {
                    "origin": { "type": "string" },
                    "selector": { "type": "string" },
                    "agent": { "type": "string" },
                    "service_hint": { "type": "string" },
                    "timeout_sec": { "type": "number" },
                    "wait": { "type": "boolean" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "veto_request_blind_fill",
            "description": "Request a local secret vault fill gated behind PAUSED_FOR_HUMAN approval with zero secret bytes returned to the LLM.",
            "inputSchema": {
                "type": "object",
                "required": ["origin", "vault_ref", "selector"],
                "properties": {
                    "origin": { "type": "string" },
                    "vault_ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "agent": { "type": "string" },
                    "require_approval": { "type": "boolean" },
                    "timeout_sec": { "type": "number" },
                    "wait": { "type": "boolean" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "veto_request_approval",
            "description": "Hard-halt execution in PAUSED_FOR_HUMAN until explicit human approval.",
            "inputSchema": {
                "type": "object",
                "required": ["action", "summary"],
                "properties": {
                    "action": { "type": "string" },
                    "summary": { "type": "string" },
                    "agent": { "type": "string" },
                    "origin": { "type": "string" },
                    "risk_level": { "type": "string", "enum": ["medium", "high", "critical"] },
                    "timeout_sec": { "type": "number" },
                    "wait": { "type": "boolean" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "veto_request_human_approval",
            "description": "Hard-halt execution in PAUSED_FOR_HUMAN until explicit human approval.",
            "inputSchema": {
                "type": "object",
                "required": ["action", "summary"],
                "properties": {
                    "action": { "type": "string" },
                    "summary": { "type": "string" },
                    "agent": { "type": "string" },
                    "origin": { "type": "string" },
                    "risk_level": { "type": "string", "enum": ["medium", "high", "critical"] },
                    "timeout_sec": { "type": "number" },
                    "wait": { "type": "boolean" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "veto_request_takeover",
            "description": "Open a scoped Live Touch Takeover window for human interaction.",
            "inputSchema": {
                "type": "object",
                "required": ["reason"],
                "properties": {
                    "reason": { "type": "string" },
                    "agent": { "type": "string" },
                    "tab_url": { "type": "string" },
                    "max_duration_sec": { "type": "number" },
                    "wait": { "type": "boolean" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "veto_sanitize_screen_output",
            "description": "Wrap untrusted DOM/OCR/screen text in <untrusted_screen_output> and neutralize tag-breakout sequences.",
            "inputSchema": {
                "type": "object",
                "required": ["raw"],
                "properties": {
                    "raw": { "type": "string" }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "veto_request_blind_totp",
            "description": "Compute a single-use RFC 6238 TOTP code in zeroized RAM and inject it directly into an origin-pinned selector without exposing plaintext bytes to the LLM.",
            "inputSchema": {
                "type": "object",
                "required": ["origin", "vault_ref", "selector"],
                "properties": {
                    "origin": { "type": "string" },
                    "vault_ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "agent": { "type": "string" },
                    "require_approval": { "type": "boolean" },
                    "timeout_sec": { "type": "number" },
                    "wait": { "type": "boolean" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "veto_verify_execution",
            "description": "Verify and atomically consume a single-use HHP-BIND-V1 approval before committing an irreversible action.",
            "inputSchema": {
                "type": "object",
                "required": ["ticket_id"],
                "properties": {
                    "ticket_id": { "type": "string" },
                    "action": { "type": "string" },
                    "origin": { "type": "string" },
                    "params": { "type": "object" },
                    "page_state": { "type": "object" },
                    "page_state_digest": { "type": "string" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "veto_record_outcome",
            "description": "Record the post-execution outcome (committed, failed, or unknown_outcome) and seal the HHP-RECEIPT-V1 audit chain.",
            "inputSchema": {
                "type": "object",
                "required": ["ticket_id", "status"],
                "properties": {
                    "ticket_id": { "type": "string" },
                    "status": { "type": "string", "enum": ["committed", "failed", "unknown_outcome"] },
                    "external_ref": { "type": "string" },
                    "summary": { "type": "string" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "veto_status",
            "description": "Inspect OpenVeto Hub health and sanitized active handoff tickets (never returns secrets).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }
    ])
}

pub const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

pub fn run_mcp_io<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    store: &HandoffStore,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let mut oversized = false;
        let mut eof = false;
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                eof = true;
                break;
            }
            if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                if !oversized && buf.len() + nl <= MAX_MCP_LINE_BYTES {
                    buf.extend_from_slice(&chunk[..nl]);
                } else {
                    oversized = true;
                }
                reader.consume(nl + 1);
                break;
            }
            if !oversized && buf.len() + chunk.len() <= MAX_MCP_LINE_BYTES {
                buf.extend_from_slice(chunk);
            } else {
                oversized = true;
                buf.clear();
            }
            let len = chunk.len();
            reader.consume(len);
        }
        if eof && buf.is_empty() && !oversized {
            break;
        }
        if oversized {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: MCP frame exceeds 1 MiB limit" }
            });
            writeln!(writer, "{err_resp}")?;
            writer.flush()?;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error: invalid JSON" }
                });
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_message(&msg, store) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

pub fn handle_jsonrpc_message(msg: &Value, store: &HandoffStore) -> Option<Value> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid JSON-RPC 2.0 request" }
            }));
        }
    };

    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32600, "message": "Invalid JSON-RPC 2.0 request" }
        }));
    }

    let id = obj.get("id").cloned();
    let is_notification = id.as_ref().map(|v| v.is_null()).unwrap_or(true);
    let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "notifications/initialized" | "notifications/cancelled" => None,
        "initialize" => {
            if is_notification {
                return None;
            }
            let protocol_version = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-06-18");
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": {
                    "protocolVersion": protocol_version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "opentiara",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "ping" => {
            if is_notification {
                return None;
            }
            Some(json!({ "jsonrpc": "2.0", "id": id.unwrap(), "result": {} }))
        }
        "tools/list" => {
            if is_notification {
                return None;
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": { "tools": mcp_tools() }
            }))
        }
        "tools/call" => {
            let raw_tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let owned_canonical = if let Some(rest) = raw_tool_name.strip_prefix("tiara_") {
        format!("veto_{rest}")
    } else {
        raw_tool_name.to_string()
    };
    let tool_name = owned_canonical.as_str();
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !is_known_tool(tool_name) {
                if is_notification {
                    return None;
                }
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap(),
                    "error": { "code": -32602, "message": format!("Unknown tool: {tool_name}") }
                }));
            }

            let out = execute_tool(tool_name, &args, store);
            if is_notification {
                return None;
            }
            match out {
                Ok(payload) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap(),
                    "result": {
                        "content": [{ "type": "text", "text": payload.to_string() }],
                        "isError": false
                    }
                })),
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap(),
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": json!({ "error": err.message, "code": err.code }).to_string()
                        }],
                        "isError": true
                    }
                })),
            }
        }
        _ => {
            if is_notification {
                return None;
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }))
        }
    }
}

fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "veto_request_blind_otp"
            | "veto_request_blind_totp"
            | "veto_request_blind_fill"
            | "veto_request_approval"
            | "veto_request_human_approval"
            | "veto_verify_execution"
            | "veto_record_outcome"
            | "veto_request_takeover"
            | "veto_sanitize_screen_output"
            | "veto_status"
    )
}

fn execute_tool(name: &str, args: &Value, store: &HandoffStore) -> Result<Value, VaultError> {
    let wait = args.get("wait").and_then(|v| v.as_bool()).unwrap_or(false);
    let agent = args.get("agent").and_then(|v| v.as_str()).unwrap_or("mcp-agent");

    match name {
        "veto_request_blind_otp" => {
            let origin = args.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let selector = args.get("selector").and_then(|v| v.as_str()).unwrap_or("");
            let hint = args.get("service_hint").and_then(|v| v.as_str());
            let timeout_sec = args.get("timeout_sec").and_then(|v| v.as_u64());
            let ticket = store.request_blind_otp(agent, origin, selector, hint, timeout_sec)?;
            if wait {
                let dur = Duration::from_secs(timeout_sec.unwrap_or(120).clamp(1, 600));
                let settled = store.wait_for_ticket(&ticket.id, dur)?;
                return Ok(json!({
                    "status": if settled.status == "COMPLETED" { "injected" } else { settled.status.as_str() },
                    "ticketId": settled.id,
                    "origin": settled.origin,
                    "selector": settled.selector,
                    "masked": settled.masked,
                    "secretExposedToLlm": false
                }));
            }
            Ok(json!({
                "status": ticket.status,
                "ticketId": ticket.id,
                "origin": ticket.origin,
                "selector": ticket.selector,
                "masked": Value::Null,
                "secretExposedToLlm": false
            }))
        }
        "veto_request_blind_fill" => {
            let origin = args.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let vault_ref = args.get("vault_ref").and_then(|v| v.as_str()).unwrap_or("");
            let selector = args.get("selector").and_then(|v| v.as_str()).unwrap_or("");
            let timeout_sec = args.get("timeout_sec").and_then(|v| v.as_u64());
            // Hardcoded PAUSED_FOR_HUMAN: cannot be bypassed even if require_approval is false
            let ticket = store.request_blind_fill(agent, origin, vault_ref, selector, timeout_sec)?;
            if wait {
                let dur = Duration::from_secs(timeout_sec.unwrap_or(120).clamp(1, 600));
                let settled = store.wait_for_ticket(&ticket.id, dur)?;
                return Ok(json!({
                    "status": if settled.status == "COMPLETED" { "filled" } else { settled.status.as_str() },
                    "ticketId": settled.id,
                    "origin": settled.origin,
                    "vaultRef": settled.vault_ref,
                    "secretExposedToLlm": false
                }));
            }
            Ok(json!({
                "status": PAUSE_STATE,
                "ticketId": ticket.id,
                "origin": ticket.origin,
                "vaultRef": ticket.vault_ref,
                "secretExposedToLlm": false
            }))
        }
        "veto_request_blind_totp" => {
            let origin = args.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let vault_ref = args.get("vault_ref").or_else(|| args.get("vaultRef")).and_then(|v| v.as_str()).unwrap_or("");
            let selector = args.get("selector").and_then(|v| v.as_str()).unwrap_or("");
            // Always require human approval for untrusted MCP callers unless explicitly bound.
            let require_approval = true;
            let timeout_sec = args.get("timeout_sec").or_else(|| args.get("timeoutSec")).and_then(|v| v.as_u64());
            let ticket = store.request_blind_totp(agent, origin, vault_ref, selector, require_approval, timeout_sec)?;
            if !require_approval || ticket.status == "COMPLETED" {
                return Ok(json!({
                    "status": "injected",
                    "ticketId": ticket.id,
                    "origin": ticket.origin,
                    "selector": ticket.selector,
                    "masked": ticket.masked,
                    "secretExposedToLlm": false
                }));
            }
            if wait {
                let dur = Duration::from_secs(timeout_sec.unwrap_or(60).clamp(1, 600));
                let settled = store.wait_for_ticket(&ticket.id, dur)?;
                return Ok(json!({
                    "status": if settled.status == "COMPLETED" { "injected" } else { settled.status.as_str() },
                    "ticketId": settled.id,
                    "origin": settled.origin,
                    "selector": settled.selector,
                    "masked": settled.masked,
                    "secretExposedToLlm": false
                }));
            }
            Ok(json!({
                "status": PAUSE_STATE,
                "ticketId": ticket.id,
                "origin": ticket.origin,
                "selector": ticket.selector,
                "masked": Value::Null,
                "secretExposedToLlm": false
            }))
        }
        "veto_verify_execution" => {
            let ticket_id = args
                .get("ticket_id")
                .or_else(|| args.get("ticketId"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let action = args.get("action").and_then(|v| v.as_str());
            let origin = args.get("origin").and_then(|v| v.as_str());
            let params = args.get("params");
            let page_state = args.get("page_state").or_else(|| args.get("pageState"));
            let page_state_digest = args
                .get("page_state_digest")
                .or_else(|| args.get("pageStateDigest"))
                .and_then(|v| v.as_str());
            store.verify_approved_execution(ticket_id, action, origin, params, page_state, page_state_digest)
        }
        "veto_record_outcome" => {
            let ticket_id = args
                .get("ticket_id")
                .or_else(|| args.get("ticketId"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let status = args.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let external_ref = args
                .get("external_ref")
                .or_else(|| args.get("externalRef"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let summary = args.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            store.record_execution_outcome(ticket_id, status, external_ref, summary, false)
        }
        "veto_request_approval" | "veto_request_human_approval" => {
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let summary = args.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            let origin = args.get("origin").and_then(|v| v.as_str());
            let risk = args.get("risk_level").or_else(|| args.get("riskLevel")).and_then(|v| v.as_str());
            let timeout_sec = args.get("timeout_sec").or_else(|| args.get("timeoutSec")).and_then(|v| v.as_u64());
            let bound_params = args.get("bound_params").or_else(|| args.get("boundParams"));
            let page_state = args.get("page_state").or_else(|| args.get("pageState"));
            let _p0_flagged = requires_human_approval(&format!("{action} {summary}"), &[]);
            let ticket = store.request_approval_with_binding(
                agent,
                action,
                summary,
                origin,
                risk,
                timeout_sec,
                bound_params,
                page_state,
            )?;
            if wait {
                let dur = Duration::from_secs(timeout_sec.unwrap_or(300).clamp(1, 900));
                let settled = store.wait_for_ticket(&ticket.id, dur)?;
                return Ok(json!({
                    "decision": settled.decision.unwrap_or_else(|| settled.status.to_lowercase()),
                    "ticketId": settled.id,
                    "action": settled.action,
                    "note": settled.note
                }));
            }
            Ok(json!({
                "status": PAUSE_STATE,
                "decision": Value::Null,
                "ticketId": ticket.id,
                "action": ticket.action,
                "p0Irreversible": _p0_flagged
            }))
        }
        "veto_request_takeover" => {
            let reason = args.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            let tab_url = args.get("tab_url").and_then(|v| v.as_str());
            let max_dur = args.get("max_duration_sec").and_then(|v| v.as_u64());
            let ticket = store.request_takeover(agent, reason, tab_url, max_dur)?;
            if wait {
                let dur = Duration::from_secs(max_dur.unwrap_or(180).clamp(1, 600));
                let settled = store.wait_for_ticket(&ticket.id, dur)?;
                return Ok(json!({
                    "status": settled.status,
                    "ticketId": settled.id,
                    "actionsPerformed": settled.actions_performed,
                    "note": settled.note,
                    "sanitizedSummary": settled.sanitized_summary
                }));
            }
            Ok(json!({
                "status": ticket.status,
                "ticketId": ticket.id,
                "actionsPerformed": ticket.actions_performed
            }))
        }
        "veto_sanitize_screen_output" => {
            let raw = args
                .get("raw")
                .and_then(|v| v.as_str())
                .ok_or_else(|| VaultError::new("INVALID_RAW", 400, "raw string is required."))?;
            Ok(json!({
                "sanitized": sanitize_screen_output(raw)
            }))
        }
        "veto_status" => {
            let safe_handoffs: Vec<Value> = store
                .list_tickets()
                .into_iter()
                .map(|t| {
                    json!({
                        "id": t.id,
                        "kind": t.kind,
                        "agent": t.agent,
                        "status": t.status,
                        "origin": t.origin,
                        "action": t.action,
                        "riskLevel": t.risk_level,
                    })
                })
                .collect();
            Ok(json!({
                "ok": true,
                "cdpUrl": store.cdp_url,
                "activeChallenges": store.vault.list_active_challenges().len(),
                "handoffs": safe_handoffs
            }))
        }
        _ => Err(VaultError::new("UNKNOWN_TOOL", 400, "Unknown tool")),
    }
}
