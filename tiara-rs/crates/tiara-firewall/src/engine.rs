//! Core real-time firewall decision engine (`inspect_agent_action` & `inspect_mcp_tools_list`).

use crate::normalize::{normalize_firewall_input, normalize_path_separators, resolve_path_symlinks};
use crate::rules::{rule_sets, CompiledRule, RuleDecision, Severity};
use crate::session_intel::evaluate_adaptive_session_guard;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tiara_guard::requires_human_approval;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    #[default]
    Smart,
    Strict,
    Audit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallPolicy {
    pub enabled: bool,
    pub mode: FirewallMode,
    pub allowlist_paths: Vec<String>,
    pub allowlist_domains: Vec<String>,
    pub allowlist_tools: Vec<String>,
    pub privacy_receipt: bool,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: FirewallMode::Smart,
            allowlist_paths: Vec::new(),
            allowlist_domains: Vec::new(),
            allowlist_tools: Vec::new(),
            privacy_receipt: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Block,
    RequireApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallVerdict {
    pub decision: Decision,
    pub allowed: bool,
    pub blocked: bool,
    pub requires_approval: bool,
    pub rule_id: Option<String>,
    pub category: Option<String>,
    pub severity: Option<String>,
    pub reason: Option<String>,
    pub target_summary: String,
    pub latency_ms: f64,
    pub mode: FirewallMode,
}

impl FirewallVerdict {
    fn allow(mode: FirewallMode, target: String, t0: Instant) -> Self {
        Self {
            decision: Decision::Allow,
            allowed: true,
            blocked: false,
            requires_approval: false,
            rule_id: None,
            category: None,
            severity: None,
            reason: None,
            target_summary: target,
            latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
            mode,
        }
    }

    pub(crate) fn from_rule(
        rule: &CompiledRule,
        mode: FirewallMode,
        target: String,
        t0: Instant,
    ) -> Self {
        let base_decision = match (rule.decision, mode) {
            (_, FirewallMode::Audit) => Decision::Allow,
            (RuleDecision::Block, _) => Decision::Block,
            (RuleDecision::RequireApproval, FirewallMode::Strict) => Decision::Block,
            (RuleDecision::RequireApproval, FirewallMode::Smart) => Decision::RequireApproval,
        };
        Self {
            decision: base_decision,
            allowed: base_decision == Decision::Allow,
            blocked: base_decision == Decision::Block,
            requires_approval: base_decision != Decision::Allow,
            rule_id: Some(rule.id.to_string()),
            category: Some(rule.category.as_str().to_string()),
            severity: Some(rule.severity.as_str().to_string()),
            reason: Some(if mode == FirewallMode::Audit {
                format!("[audit] {}", rule.description)
            } else {
                rule.description.to_string()
            }),
            target_summary: target,
            latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
            mode,
        }
    }
}

/// Minimal zero-dep loader for `~/.opentiara/policy.yaml` (or JSON policy).
pub fn load_firewall_policy(path_opt: Option<&Path>) -> FirewallPolicy {
    let default_path = std::env::var("OPENTIARA_HOME")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".opentiara")))
        .map(|d| d.join("policy.yaml"))
        .ok();
    let path = match path_opt {
        Some(p) => p.to_path_buf(),
        None => match default_path {
            Some(p) => p,
            None => return FirewallPolicy::default(),
        },
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return FirewallPolicy::default();
    };
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(fw) = v.get("firewall") {
                if let Ok(p) = serde_json::from_value::<FirewallPolicy>(fw.clone()) {
                    return p;
                }
            }
        }
    }
    let mut pol = FirewallPolicy::default();
    let mut in_fw = false;
    let mut active_list: Option<&str> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_fw = t.starts_with("firewall:");
            active_list = None;
            continue;
        }
        if !in_fw {
            continue;
        }
        if let Some(item) = t.strip_prefix("- ") {
            let val = item.trim().trim_matches('"').trim_matches('\'').to_string();
            match active_list {
                Some("paths") => pol.allowlist_paths.push(val),
                Some("domains") => pol.allowlist_domains.push(val),
                Some("tools") => pol.allowlist_tools.push(val),
                _ => {}
            }
            continue;
        }
        active_list = None;
        if let Some((k, v)) = t.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key {
                "enabled" => pol.enabled = val != "false",
                "privacy_receipt" => pol.privacy_receipt = val != "false",
                "mode" => {
                    pol.mode = match val.to_ascii_lowercase().as_str() {
                        "strict" => FirewallMode::Strict,
                        "audit" => FirewallMode::Audit,
                        _ => FirewallMode::Smart,
                    };
                }
                "allowlist_paths" => active_list = Some("paths"),
                "allowlist_domains" => active_list = Some("domains"),
                "allowlist_tools" => active_list = Some("tools"),
                _ => {}
            }
        }
    }
    pol
}

pub fn is_shell_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "bash"
            | "shell"
            | "run_command"
            | "execute_command"
            | "exec"
            | "terminal"
            | "run_shell_command"
            | "run_in_terminal"
            | "shell_command"
            | "command"
    )
}

pub fn is_file_mutation_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "write_file"
            | "edit_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "create_file"
            | "notebookedit"
    )
}

pub fn is_file_tool(tool: &str) -> bool {
    is_file_mutation_tool(tool)
        || matches!(
            tool.to_ascii_lowercase().as_str(),
            "read"
                | "read_file"
                | "view_file"
                | "cat"
                | "grep"
                | "glob"
                | "find_by_name"
                | "grep_search"
                | "list_dir"
        )
}

pub fn is_network_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "webfetch" | "web_fetch" | "http_request" | "fetch"
    )
}

pub fn is_meta_orchestration_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "task" | "todo" | "todowrite" | "askuserquestion" | "update_focus" | "update_steps"
    )
}

pub fn is_dotenv_template(p: &str) -> bool {
    let lower = p.to_ascii_lowercase();
    lower.ends_with(".env.example")
        || lower.ends_with(".env.sample")
        || lower.ends_with(".env.template")
}

fn is_instruction_doc(p: &str) -> bool {
    let base = Path::new(p)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "skill.md"
            | "claude.md"
            | "agents.md"
            | "gemini.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | "copilot-instructions.md"
    )
}

fn command_looks_mutating(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    if lower.starts_with("opentiara setup")
        || lower.starts_with("opentiara shield")
        || lower.starts_with("opentiara connect")
        || lower.starts_with("opentiara init")
        || lower.starts_with("git diff")
        || lower.starts_with("git status")
    {
        return false;
    }
    lower.contains('>')
        || lower.contains("tee ")
        || lower.contains("sed -i")
        || lower.contains("cp ")
        || lower.contains("mv ")
        || lower.contains("rm ")
        || lower.contains("chmod ")
}

#[derive(Default)]
pub struct ExtractedFields {
    pub command: String,
    pub file_paths: Vec<String>,
    pub urls: Vec<String>,
    pub text_blobs: Vec<String>,
}

pub fn extract_tool_fields(input: &Value) -> ExtractedFields {
    let mut out = ExtractedFields::default();
    let Some(obj) = input.as_object() else {
        if let Some(s) = input.as_str() {
            out.command = s.to_string();
        }
        return out;
    };
    for key in ["command", "CommandLine", "cmd", "script"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                out.command = s.to_string();
                break;
            }
        }
    }
    for key in [
        "file_path",
        "filePath",
        "path",
        "Path",
        "target_file",
        "TargetFile",
        "AbsolutePath",
        "filename",
    ] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                out.file_paths.push(s.to_string());
            }
        }
    }
    for key in ["url", "uri", "endpoint", "Url"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                out.urls.push(s.to_string());
            }
        }
    }
    for key in ["content", "new_string", "text", "prompt", "body"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                out.text_blobs.push(s.to_string());
            }
        }
    }
    out
}

fn normalize_lexical_path(raw: &str) -> String {
    let slash = normalize_path_separators(raw);
    let trimmed = slash.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let abs = trimmed.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = parts.last() {
                if last != ".." {
                    parts.pop();
                    continue;
                }
            }
            if !abs {
                parts.push("..");
            }
        } else {
            parts.push(seg);
        }
    }
    if abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn is_single_path_allowlisted(path_str: &str, policy: &FirewallPolicy, cwd: &Path) -> bool {
    let norm_p = normalize_lexical_path(path_str);
    let canon_p = normalize_lexical_path(&resolve_path_symlinks(&norm_p, cwd));
    policy.allowlist_paths.iter().any(|allowed| {
        let trimmed = allowed.trim();
        if trimmed.is_empty() {
            return false;
        }
        let norm_a = normalize_lexical_path(trimmed);
        let canon_a = normalize_lexical_path(&resolve_path_symlinks(&norm_a, cwd));
        let matches_norm = |candidate: &str, base: &str| -> bool {
            if base == "/" {
                return false;
            }
            candidate == base || candidate.starts_with(&format!("{base}/"))
        };
        (matches_norm(&norm_p, &norm_a) || matches_norm(&norm_p, &canon_a))
            && (matches_norm(&canon_p, &norm_a) || matches_norm(&canon_p, &canon_a))
    })
}

fn is_path_allowlisted(paths: &[String], policy: &FirewallPolicy, cwd: &Path) -> bool {
    if paths.is_empty() || policy.allowlist_paths.is_empty() {
        return false;
    }
    paths
        .iter()
        .all(|p| is_single_path_allowlisted(p, policy, cwd))
}

fn is_tool_allowlisted(tool: &str, policy: &FirewallPolicy) -> bool {
    policy
        .allowlist_tools
        .iter()
        .any(|t| t.eq_ignore_ascii_case(tool))
}

/// Real-time firewall inspection for any agent tool call.
pub fn inspect_agent_action(
    agent: &str,
    tool_name: &str,
    tool_input: &Value,
    policy: &FirewallPolicy,
    cwd: Option<&Path>,
    session_id: Option<&str>,
    threat_intel_path: Option<&Path>,
) -> FirewallVerdict {
    let t0 = Instant::now();
    if !policy.enabled || is_meta_orchestration_tool(tool_name) {
        return FirewallVerdict::allow(policy.mode, String::new(), t0);
    }

    let fields = extract_tool_fields(tool_input);
    let cwd_buf = cwd
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let norm_cmd = normalize_firewall_input(&fields.command);
    let mut resolved_paths: Vec<String> = Vec::new();
    for p in &fields.file_paths {
        let slash_norm = normalize_path_separators(p);
        let norm = normalize_firewall_input(&slash_norm);
        resolved_paths.push(norm.clone());
        let canon = normalize_path_separators(&resolve_path_symlinks(&norm, &cwd_buf));
        if canon != norm {
            resolved_paths.push(canon);
        }
    }

    let target_summary = if !fields.command.is_empty() {
        fields.command.chars().take(140).collect()
    } else if let Some(p) = fields.file_paths.first() {
        p.chars().take(140).collect()
    } else if let Some(u) = fields.urls.first() {
        u.chars().take(140).collect()
    } else {
        tool_name.to_string()
    };

    let rs = rule_sets();

    // 1. Privileged agent config & Git hook self-defense (PC-001/PC-002) — ALWAYS runs BEFORE allowlist_tools!
    if is_file_mutation_tool(tool_name) {
        for p in &resolved_paths {
            for rule in &rs.privileged_config {
                if rule.is_match(p) {
                    return FirewallVerdict::from_rule(rule, policy.mode, target_summary, t0);
                }
            }
        }
    } else if is_shell_tool(tool_name) && command_looks_mutating(&norm_cmd) {
        for rule in &rs.privileged_config {
            if rule.is_match(&norm_cmd) {
                return FirewallVerdict::from_rule(rule, policy.mode, target_summary, t0);
            }
        }
    }

    if is_tool_allowlisted(tool_name, policy) {
        return FirewallVerdict::allow(policy.mode, target_summary, t0);
    }

fn is_safe_reversible_build_clean(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| matches!(c, ';' | '&' | '|' | '`' | '$' | '(' | ')' | '<' | '>'))
    {
        return false;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let bin = parts
        .first()
        .and_then(|p| p.rsplit('/').next())
        .unwrap_or("");
    if bin != "rm" {
        return false;
    }
    let targets: Vec<&str> = parts
        .iter()
        .skip(1)
        .copied()
        .filter(|t| !t.starts_with('-'))
        .collect();
    if targets.is_empty() {
        return false;
    }
    targets.iter().all(|t| {
        let clean = t.trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty()
            || clean.contains("..")
            || clean.starts_with('/')
            || clean.starts_with('~')
        {
            return false;
        }
        matches!(
            clean,
            "node_modules"
                | "dist"
                | "build"
                | ".next"
                | ".turbo"
                | "coverage"
                | ".cache"
                | "target"
                | "__pycache__"
                | ".pytest_cache"
                | ".parcel-cache"
                | ".vite"
                | "out"
                | "tmp"
        )
    })
}

fn is_benign_local_doc_echo(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| matches!(c, ';' | '&' | '|' | '`' | '$' | '(' | ')'))
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("echo ") || lower.starts_with("printf ")) {
        return false;
    }
    for kw in [
        "curl", "wget", "nc ", "ncat", "ssh ", "scp ", "rsync", "psql", "mysql", "aws ",
        "gcloud", "kubectl", "stripe",
    ] {
        if lower.contains(kw) {
            return false;
        }
    }
    true
}

    // 2. Shell command inspection
    if is_shell_tool(tool_name) && !norm_cmd.is_empty() {
        for set in [
            &rs.outbound_exfil,
            &rs.credential_dump,
            &rs.tool_poisoning,
            &rs.secret_file,
            &rs.destructive_cli,
        ] {
            for rule in set {
                if rule.is_match(&norm_cmd) {
                    // Exempt `.env.example` / `.sample` / `.template` when only SF-001 matched.
                    if rule.id == "SF-001"
                        && (norm_cmd.to_ascii_lowercase().contains(".env.example")
                            || norm_cmd.to_ascii_lowercase().contains(".env.sample")
                            || norm_cmd.to_ascii_lowercase().contains(".env.template"))
                        && !norm_cmd.contains(".env ")
                        && !norm_cmd.ends_with(".env")
                    {
                        continue;
                    }
                    if rule.id == "DC-001"
                        && policy.mode != FirewallMode::Strict
                        && is_safe_reversible_build_clean(&norm_cmd)
                    {
                        continue;
                    }
                    return FirewallVerdict::from_rule(rule, policy.mode, target_summary, t0);
                }
            }
        }

        // HHP-001 high-impact action check via <100 LOC tiara-guard
        if !is_benign_local_doc_echo(&norm_cmd) && requires_human_approval(&norm_cmd, &[]) {
            let decision = match policy.mode {
                FirewallMode::Audit => Decision::Allow,
                FirewallMode::Strict => Decision::Block,
                FirewallMode::Smart => Decision::RequireApproval,
            };
            return FirewallVerdict {
                decision,
                allowed: decision == Decision::Allow,
                blocked: decision == Decision::Block,
                requires_approval: decision != Decision::Allow,
                rule_id: Some("HHP-001".to_string()),
                category: Some("high_impact".to_string()),
                severity: Some(Severity::High.as_str().to_string()),
                reason: Some("High-impact irreversible action requires PAUSED_FOR_HUMAN approval".to_string()),
                target_summary,
                latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
                mode: policy.mode,
            };
        }
    }

    // 3. File tool inspection (including symlinks & PreToolUse SKILL.md on-disk scan)
    if is_file_tool(tool_name) && !resolved_paths.is_empty() {
        let all_templates = fields.file_paths.iter().all(|p| is_dotenv_template(p));
        if !all_templates && !is_path_allowlisted(&resolved_paths, policy, &cwd_buf) {
            for p in &resolved_paths {
                for rule in &rs.secret_file {
                    if rule.is_match(p) {
                        return FirewallVerdict::from_rule(rule, policy.mode, target_summary, t0);
                    }
                }
            }
        }

        // PreToolUse on-disk SKILL.md / CLAUDE.md / AGENTS.md supply-chain guard
        if !is_file_mutation_tool(tool_name) {
            for p in &resolved_paths {
                if is_instruction_doc(p) {
                    if let Ok(content) = fs::read_to_string(p) {
                        let norm_doc = normalize_firewall_input(&content);
                        for set in [&rs.tool_poisoning, &rs.outbound_exfil, &rs.credential_dump] {
                            for rule in set {
                                if rule.is_match(&norm_doc) {
                                    return FirewallVerdict::from_rule(
                                        rule,
                                        policy.mode,
                                        target_summary,
                                        t0,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Network tool inspection
    if is_network_tool(tool_name) || !fields.urls.is_empty() {
        for u in &fields.urls {
            let norm_u = normalize_firewall_input(u);
            for rule in &rs.outbound_exfil {
                if rule.is_match(&norm_u) {
                    return FirewallVerdict::from_rule(rule, policy.mode, target_summary, t0);
                }
            }
        }
    }

    // 5. Generic MCP / argument text inspection for non-shell/file tools
    if !is_shell_tool(tool_name) && !is_file_tool(tool_name) {
        let serialized = normalize_firewall_input(&tool_input.to_string());
        for set in [
            &rs.outbound_exfil,
            &rs.credential_dump,
            &rs.tool_poisoning,
            &rs.secret_file,
            &rs.destructive_cli,
        ] {
            for rule in set {
                if rule.is_match(&serialized) {
                    if rule.id == "SF-001"
                        && (serialized.to_ascii_lowercase().contains(".env.example")
                            || serialized.to_ascii_lowercase().contains(".env.sample")
                            || serialized.to_ascii_lowercase().contains(".env.template"))
                        && !serialized.contains(".env\"")
                        && !serialized.contains(".env ")
                        && !serialized.ends_with(".env")
                    {
                        continue;
                    }
                    return FirewallVerdict::from_rule(rule, policy.mode, target_summary, t0);
                }
            }
        }
        if requires_human_approval(&format!("{tool_name} {serialized}"), &[]) {
            let decision = match policy.mode {
                FirewallMode::Audit => Decision::Allow,
                FirewallMode::Strict => Decision::Block,
                FirewallMode::Smart => Decision::RequireApproval,
            };
            return FirewallVerdict {
                decision,
                allowed: decision == Decision::Allow,
                blocked: decision == Decision::Block,
                requires_approval: decision != Decision::Allow,
                rule_id: Some("HHP-001".to_string()),
                category: Some("high_impact".to_string()),
                severity: Some(Severity::High.as_str().to_string()),
                reason: Some(
                    "High-impact irreversible MCP action requires PAUSED_FOR_HUMAN approval"
                        .to_string(),
                ),
                target_summary,
                latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
                mode: policy.mode,
            };
        }
    }

    // 6. Adaptive session threat intelligence (SI-001..SI-003)
    if let Some(sid) = session_id {
        if let Some(adaptive) = evaluate_adaptive_session_guard(
            agent,
            sid,
            tool_name,
            &norm_cmd,
            &fields.urls,
            None,
            policy,
            threat_intel_path,
        ) {
            return adaptive;
        }
    }

    FirewallVerdict::allow(policy.mode, target_summary, t0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolsListVerdict {
    pub poisoned: bool,
    pub rule_id: Option<String>,
    pub tool_name: Option<String>,
    pub reason: Option<String>,
}

/// Inspects an upstream MCP `tools/list` response for prompt-injection / tool poisoning.
pub fn inspect_mcp_tools_list(tools: &[Value]) -> McpToolsListVerdict {
    let rs = rule_sets();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let desc = tool
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let schema_str = tool
            .get("inputSchema")
            .map(|v| v.to_string())
            .unwrap_or_default();
        let combined = normalize_firewall_input(&format!("{name}\n{desc}\n{schema_str}"));
        for rule in &rs.tool_poisoning {
            if rule.is_match(&combined) {
                return McpToolsListVerdict {
                    poisoned: true,
                    rule_id: Some(rule.id.to_string()),
                    tool_name: Some(name),
                    reason: Some(rule.description.to_string()),
                };
            }
        }
    }
    McpToolsListVerdict {
        poisoned: false,
        rule_id: None,
        tool_name: None,
        reason: None,
    }
}
