//! Static supply-chain scanner (`tiara-rs scan`) for `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and MCP configs.

use crate::normalize::normalize_firewall_input;
use crate::rules::{rule_sets, CompiledRule};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const SKILL_FILENAMES: &[&str] = &[
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
];

const MCP_FILENAMES: &[&str] = &["mcp.json", ".mcp.json", ".claude.json", "mcp_config.json"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub description: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub findings: Vec<ScanFinding>,
    pub latency_ms: f64,
}

fn walk_matching_files(dir: &Path, max_depth: usize, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "node_modules" | ".git" | "target" | ".venv") {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            walk_matching_files(&path, max_depth, depth + 1, out);
        } else if path.is_file()
            && (SKILL_FILENAMES.contains(&name_str.as_ref())
                || MCP_FILENAMES.contains(&name_str.as_ref()))
        {
            out.push(path);
        }
    }
}

fn static_rules() -> Vec<&'static CompiledRule> {
    let rs = rule_sets();
    let mut out = Vec::new();
    out.extend(rs.tool_poisoning.iter());
    out.extend(rs.outbound_exfil.iter());
    out.extend(rs.credential_dump.iter());
    out.extend(rs.secret_file.iter());
    out.extend(rs.destructive_cli.iter().filter(|r| r.id == "DC-003"));
    out
}

/// Scans target directories or files for prompt injection, secret exfil, and credential dumps.
pub fn scan_skills_and_mcp(targets: &[PathBuf]) -> ScanReport {
    let t0 = Instant::now();
    let mut files = Vec::new();
    for target in targets {
        if target.is_file() {
            files.push(target.clone());
        } else if target.is_dir() {
            walk_matching_files(target, 5, 0, &mut files);
        }
    }
    files.sort();
    files.dedup();

    let rules = static_rules();
    let mut findings = Vec::new();
    let mut critical = 0usize;
    let mut high = 0usize;

    for file in &files {
        let Ok(meta) = fs::metadata(file) else {
            continue;
        };
        if meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(content) = fs::read_to_string(file) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || (trimmed.starts_with('|') && trimmed.ends_with('|')) {
                continue;
            }
            let norm = normalize_firewall_input(line);
            for rule in &rules {
                if rule.is_match(&norm) {
                    if rule.id == "SF-001"
                        && (norm.contains(".env.example")
                            || norm.contains(".env.sample")
                            || norm.contains(".env.template"))
                    {
                        continue;
                    }
                    match rule.severity.as_str() {
                        "critical" => critical += 1,
                        "high" => high += 1,
                        _ => {}
                    }
                    findings.push(ScanFinding {
                        file: file.to_string_lossy().into_owned(),
                        line: idx + 1,
                        rule_id: rule.id.to_string(),
                        category: rule.category.as_str().to_string(),
                        severity: rule.severity.as_str().to_string(),
                        description: rule.description.to_string(),
                        snippet: trimmed.chars().take(120).collect(),
                    });
                    break;
                }
            }
        }
    }

    ScanReport {
        files_scanned: files.len(),
        total_findings: findings.len(),
        critical,
        high,
        findings,
        latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}
