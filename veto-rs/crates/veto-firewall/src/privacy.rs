//! Pure-Rust Privacy Receipt PII detector (`PII-001`..`PII-008`) & agent memory classifier.
//!
//! Hard invariant: raw personal data is NEVER stored or returned — only masked preview,
//! length, count, and a truncated 16-hex SHA-256 hash.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::OnceLock;

pub struct PiiRule {
    pub id: &'static str,
    pub pii_type: &'static str,
    pub severity: &'static str,
    pub regex: Regex,
    pub validate: fn(&str) -> bool,
}

pub fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        if !b.is_ascii_digit() {
            return false;
        }
        let mut n = (b - b'0') as u32;
        if double {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn all_same_digit(digits: &str) -> bool {
    let mut iter = digits.bytes();
    let Some(first) = iter.next() else {
        return false;
    };
    iter.all(|b| b == first)
}

fn is_sequential_digits(digits: &str) -> bool {
    if digits.len() < 4 {
        return false;
    }
    const UP: &str = "012345678901234567890123456789";
    const DOWN: &str = "987654321098765432109876543210";
    UP.contains(digits) || DOWN.contains(digits)
}

pub fn validate_email(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    let Some((local, domain)) = lower.split_once('@') else {
        return false;
    };
    if matches!(
        local,
        "git" | "noreply" | "no-reply" | "donotreply" | "do-not-reply" | "notifications" | "postmaster"
    ) {
        return false;
    }
    if matches!(
        domain,
        "example.com" | "example.org" | "example.net" | "example.edu" | "localhost" | "users.noreply.github.com"
    ) || domain.ends_with(".example")
    {
        return false;
    }
    let tld = domain.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || tld.len() > 24 {
        return false;
    }
    !matches!(
        tld,
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "json" | "js" | "mjs" | "ts" | "md" | "html" | "css" | "pdf" | "zip"
    )
}

pub fn validate_phone(val: &str) -> bool {
    let raw = val.trim();
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 9 || digits.len() > 15 || all_same_digit(&digits) {
        return false;
    }
    // Reject IPv4 and version tuples
    let dots = raw.matches('.').count();
    !(dots == 3 || (dots == 2 && !raw.chars().all(|c| c.is_ascii_digit() || c == '.')))
}

pub fn validate_ssn(val: &str) -> bool {
    let parts: Vec<&str> = val.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 3 || parts[1].len() != 2 || parts[2].len() != 4 {
        return false;
    }
    let (Ok(a), Ok(g), Ok(s)) = (
        parts[0].parse::<u16>(),
        parts[1].parse::<u16>(),
        parts[2].parse::<u16>(),
    ) else {
        return false;
    };
    !(a == 0 || a == 666 || a >= 900 || g == 0 || s == 0)
}

pub fn validate_kr_rrn(val: &str) -> bool {
    let Some((left, right)) = val.split_once('-') else {
        return false;
    };
    if left.len() != 6 || right.len() != 7 {
        return false;
    }
    let (Ok(mm), Ok(dd), Ok(g)) = (
        left[2..4].parse::<u8>(),
        left[4..6].parse::<u8>(),
        right[0..1].parse::<u8>(),
    ) else {
        return false;
    };
    if !(1..=8).contains(&g) || !(1..=12).contains(&mm) || !(1..=31).contains(&dd) {
        return false;
    }
    let max_day = match mm {
        2 => 29,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    dd <= max_day
}

pub fn validate_card(val: &str) -> bool {
    let digits: String = val
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let first = digits.as_bytes()[0];
    if !(b'2'..=b'6').contains(&first) {
        return false;
    }
    if all_same_digit(&digits) || is_sequential_digits(&digits) {
        return false;
    }
    luhn_valid(&digits)
}

fn accept_all(_: &str) -> bool {
    true
}

static PII_RULES: OnceLock<Vec<PiiRule>> = OnceLock::new();

pub fn pii_rules() -> &'static [PiiRule] {
    PII_RULES.get_or_init(|| {
        vec![
            PiiRule {
                id: "PII-005",
                pii_type: "CARD",
                severity: "high",
                regex: Regex::new(r"\b(?:\d[ -]?){12,18}\d\b").unwrap(),
                validate: validate_card,
            },
            PiiRule {
                id: "PII-004",
                pii_type: "KR_RRN",
                severity: "high",
                regex: Regex::new(r"\b\d{6}-[1-8]\d{6}\b").unwrap(),
                validate: validate_kr_rrn,
            },
            PiiRule {
                id: "PII-003",
                pii_type: "SSN",
                severity: "high",
                regex: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
                validate: validate_ssn,
            },
            PiiRule {
                id: "PII-001",
                pii_type: "EMAIL",
                severity: "medium",
                regex: Regex::new(r"(?i)\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}\.[A-Za-z0-9-]{2,24}(?:\.[A-Za-z0-9-]{2,24})?\b").unwrap(),
                validate: validate_email,
            },
            PiiRule {
                id: "PII-002",
                pii_type: "PHONE",
                severity: "medium",
                regex: Regex::new(r"(?:\+[0-9]{1,3}[ .-]?)?(?:\([0-9]{2,4}\)[ .-]?|[0-9]{2,4}[ .-])[0-9]{3,4}[ .-][0-9]{4}\b").unwrap(),
                validate: validate_phone,
            },
            PiiRule {
                id: "PII-006",
                pii_type: "ADDRESS",
                severity: "low",
                regex: Regex::new(r"\b\d{1,5}[ \t]+[A-Z][A-Za-z]+(?:[ \t]+[A-Z][A-Za-z]+){0,3}[ \t]+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter)\b").unwrap(),
                validate: accept_all,
            },
            PiiRule {
                id: "PII-007",
                pii_type: "DOB",
                severity: "medium",
                regex: Regex::new(r"(?i)(?:date of birth|birth[ \t]?date|birthday|dob|생년월일)[ \t]*[:=#]?[ \t]*\d{2,4}[-/.]\d{1,2}[-/.]\d{1,2}").unwrap(),
                validate: accept_all,
            },
            PiiRule {
                id: "PII-008",
                pii_type: "PASSPORT",
                severity: "high",
                regex: Regex::new(r"(?i)(?:passport(?:[ \t]+(?:no|number|num|#))?|여권[ \t]?번호)[ \t]*[:#]?[ \t]*[A-Z0-9]{6,9}\b").unwrap(),
                validate: accept_all,
            },
        ]
    })
}

fn sha256_short(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Masks a raw PII string so zero raw bytes leave this module.
pub fn mask_preview(pii_type: &str, raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let tail4 = if digits.len() >= 4 {
        &digits[digits.len() - 4..]
    } else {
        ""
    };
    match pii_type {
        "EMAIL" => {
            if let Some((local, domain)) = raw.split_once('@') {
                let l = local.chars().next().unwrap_or('*');
                let d = domain.chars().next().unwrap_or('*');
                let tld = domain.rsplit('.').next().unwrap_or("");
                format!("{l}***@{d}***.{tld}")
            } else {
                "***@***".to_string()
            }
        }
        "PHONE" | "CARD" => format!("••••{tail4}"),
        "SSN" => format!("•••-••-{tail4}"),
        "KR_RRN" => "••••••-•••••••".to_string(),
        "ADDRESS" => format!("[address · {} chars]", raw.len()),
        "DOB" => "••••-••-••".to_string(),
        "PASSPORT" => {
            let tail2: String = raw.chars().rev().take(2).collect::<String>().chars().rev().collect();
            format!("••••{tail2}")
        }
        _ => "••••••".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiFinding {
    pub rule_id: String,
    pub pii_type: String,
    pub severity: String,
    pub count: usize,
    pub preview: String,
    pub length: usize,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiScanResult {
    pub findings: Vec<PiiFinding>,
    pub total: usize,
    pub types: Vec<String>,
}

/// Scans text for PII and returns only masked metadata (never raw values).
pub fn scan_personal_data(text: &str) -> PiiScanResult {
    if text.trim().is_empty() {
        return PiiScanResult {
            findings: Vec::new(),
            total: 0,
            types: Vec::new(),
        };
    }
    let slice = if text.len() > 256 * 1024 {
        let mut end = 256 * 1024;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };

    let rules = pii_rules();
    // Collect all validated candidate spans and resolve overlaps by (start, longest-first, rule-priority)
    let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
    for (rule_idx, rule) in rules.iter().enumerate() {
        let mut per_rule = 0usize;
        for m in rule.regex.find_iter(slice) {
            if !(rule.validate)(m.as_str()) {
                continue;
            }
            candidates.push((m.start(), m.end(), rule_idx));
            per_rule += 1;
            if per_rule >= 200 {
                break;
            }
        }
    }
    candidates.sort_by_key(|&(start, end, rule_idx)| (start, std::cmp::Reverse(end - start), rule_idx));

    let mut per_rule_counts = vec![0usize; rules.len()];
    let mut per_rule_first: Vec<Option<(String, usize, String)>> = vec![None; rules.len()];
    let mut last_end = 0usize;
    for (start, end, rule_idx) in candidates {
        if start < last_end {
            continue;
        }
        last_end = end;
        let val = &slice[start..end];
        per_rule_counts[rule_idx] += 1;
        if per_rule_first[rule_idx].is_none() {
            per_rule_first[rule_idx] = Some((
                mask_preview(rules[rule_idx].pii_type, val),
                val.len(),
                sha256_short(val),
            ));
        }
    }

    let mut findings = Vec::new();
    let mut total = 0usize;
    let mut types = Vec::new();
    for (rule_idx, rule) in rules.iter().enumerate() {
        if let Some((preview, length, hash)) = per_rule_first[rule_idx].take() {
            let count = per_rule_counts[rule_idx];
            findings.push(PiiFinding {
                rule_id: rule.id.to_string(),
                pii_type: rule.pii_type.to_string(),
                severity: rule.severity.to_string(),
                count,
                preview,
                length,
                hash,
            });
            types.push(rule.pii_type.to_string());
            total += count;
        }
    }

    PiiScanResult {
        findings,
        total,
        types,
    }
}

/// Classifies local agent memory files (`CLAUDE.md`, `MEMORY.md`, `.cursor/rules/**`, etc.).
pub fn classify_agent_memory_path(raw_path: &str) -> Option<&'static str> {
    let norm = raw_path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let base = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if matches!(
        base,
        "claude.md"
            | "memory.md"
            | "agents.md"
            | "gemini.md"
            | "codex.md"
            | "copilot-instructions.md"
            | ".cursorrules"
            | ".windsurfrules"
    ) {
        return Some("agent_memory");
    }
    if lower.contains("/.claude/memory/")
        || lower.contains("/.claude/rules/")
        || lower.contains("/.cursor/rules/")
        || lower.contains("/.openclaw/memory/")
    {
        return Some("agent_memory");
    }
    None
}
