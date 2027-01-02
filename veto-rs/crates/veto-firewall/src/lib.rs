//! Pure-Rust AI agent exfiltration firewall, bidirectional Output DLP,
//! Privacy Receipt PII detector, adaptive session threat intelligence,
//! 9-agent lifecycle hook wire engine, static scanner, and repo trust scorecard.
//!
//! Every regular expression uses Rust's finite-automaton `regex` crate
//! (guaranteed O(n) linear-time matching — structurally immune to ReDoS).

pub mod egress;
pub mod engine;
pub mod hook;
pub mod normalize;
pub mod privacy;
pub mod rules;
pub mod scanner;
pub mod scorecard;
pub mod session_intel;

pub use egress::{inspect_tool_output, DlpFinding, OutputScanResult, SECRET_OUTPUT_RULE_COUNT};
pub use engine::{
    inspect_agent_action, inspect_mcp_tools_list, load_firewall_policy, Decision, FirewallMode,
    FirewallPolicy, FirewallVerdict, McpToolsListVerdict,
};
pub use hook::{canonicalize_hook_agent, evaluate_hook_json, HookOutcome, SUPPORTED_HOOK_AGENTS};
pub use normalize::{normalize_firewall_input, resolve_path_symlinks};
pub use privacy::{
    classify_agent_memory_path, mask_preview, scan_personal_data, PiiFinding, PiiScanResult,
};
pub use rules::{all_firewall_rules, CompiledRule, RuleCategory, Severity};
pub use scanner::{scan_skills_and_mcp, ScanFinding, ScanReport};
pub use scorecard::{
    compute_repo_trust_score, meets_fail_under, render_trust_score_badge, score_to_grade,
    RepoTrustScore, ScoreDimension,
};
pub use session_intel::{
    evaluate_adaptive_session_guard, record_session_block, record_session_output_taint,
    resolve_threat_intel_path,
};
