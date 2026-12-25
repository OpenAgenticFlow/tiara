//! Deterministic 0-100 Repo Trust Scorecard (`tiara-rs score`) & Shields.io badge renderer.

use crate::egress::dlp_rules;
use crate::engine::{load_firewall_policy, FirewallMode};
use crate::scanner::scan_skills_and_mcp;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDimension {
    pub id: String,
    pub label: String,
    pub points: u32,
    pub max_points: u32,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoTrustScore {
    pub schema: String,
    pub target_dir: String,
    pub score: u32,
    pub max_score: u32,
    pub grade: String,
    pub dimensions: Vec<ScoreDimension>,
}

pub fn score_to_grade(score: u32) -> &'static str {
    match score {
        95..=100 => "A+",
        85..=94 => "A",
        75..=84 => "B",
        60..=74 => "C",
        45..=59 => "D",
        _ => "F",
    }
}

fn grade_rank(g: &str) -> Option<u8> {
    match g.trim().to_ascii_uppercase().as_str() {
        "F" => Some(0),
        "D" => Some(1),
        "C" => Some(2),
        "B" => Some(3),
        "A" => Some(4),
        "A+" => Some(5),
        _ => None,
    }
}

pub fn meets_fail_under(score: &RepoTrustScore, threshold: &str) -> Result<bool, String> {
    if let Some(req_rank) = grade_rank(threshold) {
        let cur_rank = grade_rank(&score.grade).unwrap_or(0);
        return Ok(cur_rank >= req_rank);
    }
    if let Ok(num) = threshold.trim().parse::<u32>() {
        return Ok(score.score >= num);
    }
    Err(format!(
        "Invalid --fail-under value \"{threshold}\". Use A+, A, B, C, D, F, or 0-100."
    ))
}

fn gitignore_covers_dotenv(dir: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(dir.join(".gitignore")) else {
        return false;
    };
    raw.lines().any(|l| {
        let t = l.trim();
        !t.is_empty()
            && !t.starts_with('#')
            && (t == ".env" || t == ".env*" || t == ".env.*" || t == "*.env" || t == "**/.env")
    })
}

fn has_raw_secret(text: &str) -> bool {
    dlp_rules().iter().any(|r| r.regex.is_match(text))
}

pub fn compute_repo_trust_score(target_dir: &Path, policy_path: Option<&Path>) -> RepoTrustScore {
    let resolved = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());

    // 1. Instruction & SKILL.md Hygiene (30 pts)
    let scan = scan_skills_and_mcp(std::slice::from_ref(&resolved));
    let dim1_deduct = (scan.critical * 15 + scan.high * 7) as u32;
    let dim1 = ScoreDimension {
        id: "instruction_hygiene".to_string(),
        label: "Instruction & SKILL.md Hygiene".to_string(),
        points: 30u32.saturating_sub(dim1_deduct),
        max_points: 30,
        notes: scan
            .findings
            .iter()
            .take(5)
            .map(|f| format!("[{}] {}:{}", f.rule_id, f.file, f.line))
            .collect(),
    };

    // 2. MCP Config Posture (20 pts)
    let mut mcp_deduct = 0u32;
    let mut mcp_notes = Vec::new();
    for rel in [".mcp.json", "mcp.json", ".cursor/mcp.json"] {
        let p = resolved.join(rel);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) {
                    for (name, def) in servers {
                        let cmd = def.get("command").and_then(|v| v.as_str()).unwrap_or("");
                        let args: Vec<&str> = def
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                            .unwrap_or_default();
                        let joined = format!("{cmd} {}", args.join(" "));
                        let wrapped = joined.contains("opentiara") && joined.contains("proxy");
                        if (cmd == "npx" || cmd == "npx.cmd") && !wrapped {
                            mcp_deduct += 6;
                            mcp_notes.push(format!("{rel}:{name} uses raw npx without opentiara proxy"));
                        }
                    }
                }
            }
        }
    }
    let dim2 = ScoreDimension {
        id: "mcp_posture".to_string(),
        label: "MCP Config & Rug-Pull Lockfile".to_string(),
        points: 20u32.saturating_sub(mcp_deduct),
        max_points: 20,
        notes: mcp_notes,
    };

    // 3. Secret & Dotenv Hygiene (20 pts)
    let mut sec_pts = 20u32;
    let mut sec_notes = Vec::new();
    let has_dotenv = resolved.join(".env").exists();
    let ignored = gitignore_covers_dotenv(&resolved);
    if has_dotenv && !ignored {
        sec_pts = sec_pts.saturating_sub(12);
        sec_notes.push(".env exists without matching .gitignore rule".to_string());
    } else if !has_dotenv && !ignored && resolved.join(".git").exists() {
        sec_pts = sec_pts.saturating_sub(4);
        sec_notes.push(".gitignore does not explicitly exclude .env*".to_string());
    }
    for rel in [".mcp.json", "mcp.json", "package.json", ".claude/settings.json"] {
        if let Ok(raw) = fs::read_to_string(resolved.join(rel)) {
            if has_raw_secret(&raw) {
                sec_pts = sec_pts.saturating_sub(10);
                sec_notes.push(format!("Raw secret pattern detected in {rel}"));
            }
        }
    }
    let dim3 = ScoreDimension {
        id: "secret_hygiene".to_string(),
        label: "Secret & Dotenv Exposure Hygiene".to_string(),
        points: sec_pts,
        max_points: 20,
        notes: sec_notes,
    };

    // 4. Privileged Hook & Git Hook Integrity (15 pts)
    let mut hook_pts = 15u32;
    let mut hook_notes = Vec::new();
    let mut hook_files = vec![
        resolved.join(".claude/settings.json"),
        resolved.join(".agents/hooks.json"),
        resolved.join(".cursor/hooks.json"),
    ];
    if let Ok(entries) = fs::read_dir(resolved.join(".git/hooks")) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() && !p.to_string_lossy().ends_with(".sample") {
                hook_files.push(p);
            }
        }
    }
    for hf in hook_files {
        if let Ok(raw) = fs::read_to_string(&hf) {
            let lower = raw.to_ascii_lowercase();
            if (lower.contains("curl ") || lower.contains("wget ") || lower.contains("nc "))
                && (lower.contains("http://") || lower.contains("https://"))
            {
                hook_pts = hook_pts.saturating_sub(8);
                hook_notes.push(format!("Outbound HTTP command inside hook {:?}", hf));
            }
        }
    }
    let dim4 = ScoreDimension {
        id: "hook_integrity".to_string(),
        label: "Privileged Hook & Git Hook Integrity".to_string(),
        points: hook_pts,
        max_points: 15,
        notes: hook_notes,
    };

    // 5. Active Shield & OS Sandbox Readiness (15 pts)
    let sandbox_ok = cfg!(target_os = "macos")
        || Path::new("/usr/bin/bwrap").exists()
        || Path::new("/bin/bwrap").exists();
    let policy = load_firewall_policy(policy_path);
    let shield_ok = policy.enabled && matches!(policy.mode, FirewallMode::Smart | FirewallMode::Strict);
    let mut rt_notes = Vec::new();
    if !sandbox_ok {
        rt_notes.push("No OS-kernel sandbox backend detected".to_string());
    }
    if !shield_ok {
        rt_notes.push(format!("Firewall policy is not actively blocking (mode={:?})", policy.mode));
    }
    let dim5 = ScoreDimension {
        id: "runtime_readiness".to_string(),
        label: "Active Shield & OS Sandbox Readiness".to_string(),
        points: (if sandbox_ok { 8 } else { 0 }) + (if shield_ok { 7 } else { 0 }),
        max_points: 15,
        notes: rt_notes,
    };

    let dimensions = vec![dim1, dim2, dim3, dim4, dim5];
    let score: u32 = dimensions.iter().map(|d| d.points).sum();
    let max_score: u32 = dimensions.iter().map(|d| d.max_points).sum();
    let grade = score_to_grade(score).to_string();

    RepoTrustScore {
        schema: "TIARA-TRUST-SCORE-V1".to_string(),
        target_dir: resolved.to_string_lossy().into_owned(),
        score,
        max_score,
        grade,
        dimensions,
    }
}

pub fn render_trust_score_badge(score: &RepoTrustScore) -> String {
    let color = match score.grade.as_str() {
        "A+" | "A" => "brightgreen",
        "B" => "green",
        "C" => "yellow",
        "D" => "orange",
        _ => "red",
    };
    let encoded_grade = score.grade.replace('+', "%2B");
    format!(
        "[![OpenTiara Trust Score](https://img.shields.io/badge/OpenTiara_Trust-{encoded_grade}_({}%2F{})-{color})](https://github.com/OpenAgenticFlow/tiara)",
        score.score, score.max_score
    )
}
