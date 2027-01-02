//! Native multi-agent lifecycle hook wire engine for all 9 AI coding ecosystems.

use crate::egress::inspect_tool_output;
use crate::engine::{inspect_agent_action, Decision, FirewallPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SUPPORTED_HOOK_AGENTS: &[&str] = &[
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "cursor",
    "windsurf",
    "copilot",
    "cline",
    "openclaw",
];

pub fn canonicalize_hook_agent(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "antigravity" | "agy" | "google-antigravity" => "antigravity",
        "claude" | "claude-code" | "claudecode" => "claude-code",
        "codex" | "codex-cli" | "openai-codex" => "codex",
        "gemini" | "gemini-cli" => "gemini-cli",
        "cursor" => "cursor",
        "windsurf" => "windsurf",
        "copilot" | "vscode" | "vs-code" | "github-copilot" => "copilot",
        "cline" => "cline",
        "openclaw" => "openclaw",
        _ => "antigravity",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookOutcome {
    pub exit_code: i32,
    pub stdout_json: Option<String>,
    pub stderr_banner: Option<String>,
    pub decision: String,
    pub rule_id: Option<String>,
}

fn extract_tool_and_input(payload: &Value) -> (String, Value) {
    let tool = payload
        .get("tool_name")
        .or_else(|| payload.get("toolName"))
        .or_else(|| payload.get("name"))
        .or_else(|| payload.get("tool"))
        .and_then(|v| v.as_str())
        .unwrap_or("Bash")
        .to_string();

    let input = payload
        .get("tool_input")
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| payload.clone());

    (tool, input)
}

/// Evaluates an agent lifecycle hook JSON payload and emits the exact wire contract
/// expected by each of the 9 supported AI coding agents.
pub fn evaluate_hook_json(
    agent: &str,
    event_hint: &str,
    stdin_json: &str,
    policy: &FirewallPolicy,
) -> HookOutcome {
    let canonical = canonicalize_hook_agent(agent);
    let trimmed = stdin_json.trim();
    if trimmed.is_empty() {
        let stdout_json = match canonical {
            "antigravity" if !event_hint.eq_ignore_ascii_case("post") => {
                Some(json!({ "decision": "allow" }).to_string())
            }
            "cursor" => Some(json!({ "permission": "allow" }).to_string()),
            "cline" => Some(json!({ "cancel": false }).to_string()),
            _ => None,
        };
        return HookOutcome {
            exit_code: 0,
            stdout_json,
            stderr_banner: None,
            decision: "allow".to_string(),
            rule_id: None,
        };
    }

    let payload: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            let reason =
                "[opentiara-hook] BLOCKED (fail-closed): Malformed JSON tool payload on stdin.";
            let (exit_code, stdout_json) = match canonical {
                "antigravity" => (0, Some(json!({ "decision": "deny", "reason": reason }).to_string())),
                "gemini-cli" => (
                    0,
                    Some(json!({ "decision": "deny", "reason": reason, "systemMessage": reason }).to_string()),
                ),
                "codex" => (0, Some(json!({ "decision": "block", "reason": reason }).to_string())),
                "cursor" => (
                    0,
                    Some(json!({ "permission": "deny", "user_message": reason, "agent_message": reason }).to_string()),
                ),
                "vscode" => (
                    0,
                    Some(json!({ "permissionDecision": "deny", "permissionDecisionReason": reason }).to_string()),
                ),
                "cline" => (0, Some(json!({ "cancel": true, "errorMessage": reason }).to_string())),
                _ => (2, None),
            };
            return HookOutcome {
                exit_code,
                stdout_json,
                stderr_banner: Some(reason.to_string()),
                decision: "block".to_string(),
                rule_id: Some("PARSE-FAIL-CLOSED".to_string()),
            };
        }
    };

    if event_hint.eq_ignore_ascii_case("post") {
        let output = payload
            .get("tool_response")
            .or_else(|| payload.get("tool_output"))
            .or_else(|| payload.get("output"))
            .cloned()
            .unwrap_or(Value::Null);
        let scan = inspect_tool_output(&output);
        let stdout_json = if scan.modified {
            Some(
                json!({
                    "modified": true,
                    "secretCount": scan.secret_count,
                    "injectionDetected": scan.injection_detected,
                    "sanitizedOutput": scan.sanitized_output,
                })
                .to_string(),
            )
        } else {
            None
        };
        return HookOutcome {
            exit_code: 0,
            stdout_json,
            stderr_banner: if scan.modified {
                Some(format!(
                    "[OPENTIARA OUTPUT FIREWALL] redacted {} secret(s), injection={}",
                    scan.secret_count, scan.injection_detected
                ))
            } else {
                None
            },
            decision: "allow".to_string(),
            rule_id: None,
        };
    }

    let (tool_name, tool_input) = extract_tool_and_input(&payload);
    let session_id = payload
        .get("session_id")
        .or_else(|| payload.get("sessionId"))
        .and_then(|v| v.as_str());

    let verdict = inspect_agent_action(
        canonical,
        &tool_name,
        &tool_input,
        policy,
        None,
        session_id,
        None,
    );

    if verdict.decision == Decision::Allow {
        let stdout_json = match canonical {
            "antigravity" => Some(json!({ "decision": "allow" }).to_string()),
            "cursor" => Some(json!({ "permission": "allow" }).to_string()),
            "cline" => Some(json!({ "cancel": false }).to_string()),
            _ => None,
        };
        return HookOutcome {
            exit_code: 0,
            stdout_json,
            stderr_banner: None,
            decision: "allow".to_string(),
            rule_id: None,
        };
    }

    let rule_id = verdict.rule_id.clone().unwrap_or_else(|| "FW".to_string());
    let reason = verdict
        .reason
        .clone()
        .unwrap_or_else(|| "Blocked by OpenTiara Rust firewall".to_string());
    let banner = format!(
        "━━━ 🛡  OPENTIARA RUST FIREWALL BLOCKED ({:.2}ms) ━━━\n  Rule:   {} [{}]\n  Target: {}\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        verdict.latency_ms,
        rule_id,
        verdict.category.as_deref().unwrap_or("policy"),
        verdict.target_summary
    );

    let (exit_code, stdout_json) = match canonical {
        "antigravity" => (
            0,
            Some(json!({ "decision": "deny", "reason": format!("[{rule_id}] {reason}") }).to_string()),
        ),
        "cursor" => (
            0,
            Some(json!({ "permission": "deny", "user_message": format!("[{rule_id}] {reason}") }).to_string()),
        ),
        "gemini-cli" | "codex" | "copilot" => (
            0,
            Some(json!({ "decision": "block", "reason": format!("[{rule_id}] {reason}") }).to_string()),
        ),
        "cline" => (
            0,
            Some(json!({ "cancel": true, "errorMessage": format!("[{rule_id}] {reason}") }).to_string()),
        ),
        _ => (2, None), // claude-code, windsurf, openclaw: exit 2 fail-closed
    };

    HookOutcome {
        exit_code,
        stdout_json,
        stderr_banner: Some(banner),
        decision: if verdict.blocked { "block" } else { "require_approval" }.to_string(),
        rule_id: Some(rule_id),
    }
}
