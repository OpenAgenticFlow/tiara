use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

use crate::audit::{sha256_hex, AuditEntry};
use crate::vault::{HandoffTicket, VaultError};

pub const PAGE_STATE_PROTOCOL: &str = "HHP-PAGE-V1";
pub const BIND_PROTOCOL: &str = "HHP-BIND-V1";
pub const RECEIPT_SCHEMA_VERSION: &str = "HHP-RECEIPT-V1";

const MAX_BOUND_PARAMS_BYTES: usize = 8 * 1024;
const FORBIDDEN_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];
const SENSITIVE_KEY_NEEDLES: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "token",
    "otp",
    "code",
    "cookie",
    "authorization",
    "private",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PageStateSnapshot {
    pub origin: String,
    pub pathname: String,
    pub title: String,
    pub heading: String,
    pub visible_amounts: Vec<String>,
    pub primary_buttons: Vec<String>,
    pub form_actions: Vec<String>,
}

fn normalize_origin_loose(origin: &str) -> String {
    let raw = origin.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return format!("{}://{}", scheme.to_ascii_lowercase(), authority.to_ascii_lowercase());
    }
    raw.to_ascii_lowercase()
}

fn normalize_page_text(value: Option<&Value>, max_len: usize) -> String {
    let raw = value.and_then(|v| v.as_str()).unwrap_or("");
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_len)
        .collect()
}

fn normalize_page_list(value: Option<&Value>, max_items: usize, max_len: usize) -> Vec<String> {
    let Some(arr) = value.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut set = BTreeSet::new();
    for item in arr {
        let text = normalize_page_text(Some(item), max_len);
        if !text.is_empty() {
            set.insert(text);
        }
    }
    set.into_iter().take(max_items).collect()
}

fn normalize_form_action(raw: &str) -> String {
    let text = raw.trim();
    if text.is_empty() {
        return String::new();
    }
    if let Some((scheme, rest)) = text.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        if lower_scheme != "http" && lower_scheme != "https" {
            return String::new();
        }
        let no_query = rest.split(['?', '#']).next().unwrap_or("");
        let (auth, path) = match no_query.find('/') {
            Some(idx) => (&no_query[..idx], &no_query[idx..]),
            None => (no_query, ""),
        };
        return format!("{lower_scheme}://{}{}", auth.to_ascii_lowercase(), path)
            .chars()
            .take(160)
            .collect();
    }
    text.split(['?', '#'])
        .next()
        .unwrap_or("")
        .chars()
        .take(160)
        .collect()
}

/// Normalizes a strictly non-secret page/DOM state snapshot matching `src/core/binding.mjs`.
pub fn normalize_page_state_snapshot(raw: &Value) -> Option<PageStateSnapshot> {
    let obj = raw.as_object()?;
    let origin = normalize_origin_loose(obj.get("origin").and_then(|v| v.as_str()).unwrap_or(""));
    let raw_path = obj
        .get("pathname")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let pathname: String = if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.chars().take(180).collect()
    };
    let title = normalize_page_text(obj.get("title"), 160);
    let heading = normalize_page_text(obj.get("heading"), 160);
    let mut visible_amounts = normalize_page_list(obj.get("visibleAmounts"), 8, 48);
    let mut primary_buttons = normalize_page_list(obj.get("primaryButtons"), 6, 64);

    let mut form_set = BTreeSet::new();
    if let Some(arr) = obj.get("formActions").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let norm = normalize_form_action(s);
                if !norm.is_empty() {
                    form_set.insert(norm);
                }
            }
        }
    }
    let mut form_actions: Vec<String> = form_set.into_iter().take(4).collect();

    let mut snap = PageStateSnapshot {
        origin,
        pathname,
        title,
        heading,
        visible_amounts: visible_amounts.clone(),
        primary_buttons: primary_buttons.clone(),
        form_actions: form_actions.clone(),
    };
    if serde_json::to_vec(&snap).map(|b| b.len()).unwrap_or(0) > MAX_BOUND_PARAMS_BYTES {
        visible_amounts.truncate(4);
        primary_buttons.truncate(4);
        form_actions.truncate(2);
        snap.visible_amounts = visible_amounts;
        snap.primary_buttons = primary_buttons;
        snap.form_actions = form_actions;
    }
    Some(snap)
}

/// Deterministic SHA-256 digest over a normalized HHP-PAGE-V1 snapshot.
pub fn compute_page_state_digest(snapshot: &PageStateSnapshot) -> String {
    let canonical = serde_json::to_string(snapshot).unwrap_or_else(|_| "{}".to_string());
    let payload = format!("{PAGE_STATE_PROTOCOL}\n{canonical}");
    format!("sha256:{}", sha256_hex(payload.as_bytes()))
}

fn canonicalize_value(val: &Value, depth: usize) -> Result<Value, VaultError> {
    if depth > 8 {
        return Err(VaultError::new(
            "INVALID_BOUND_PARAMS",
            400,
            "bound_params exceeds maximum nesting depth (8).",
        ));
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(val.clone()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted_keys: Vec<&String> = map.keys().collect();
            sorted_keys.sort();
            let mut out = Map::new();
            for key in sorted_keys {
                if FORBIDDEN_KEYS.contains(&key.as_str()) {
                    continue;
                }
                out.insert(key.clone(), canonicalize_value(&map[key], depth + 1)?);
            }
            Ok(Value::Object(out))
        }
    }
}

pub fn canonicalize_bound_params(params: &Value) -> Result<(Value, String), VaultError> {
    if !params.is_object() {
        return Err(VaultError::new(
            "INVALID_BOUND_PARAMS",
            400,
            "bound_params must be a JSON object.",
        ));
    }
    let canon_val = canonicalize_value(params, 0)?;
    let canon_json = serde_json::to_string(&canon_val)
        .map_err(|_| VaultError::new("INVALID_BOUND_PARAMS", 400, "Failed to serialize bound_params"))?;
    if canon_json.len() > MAX_BOUND_PARAMS_BYTES {
        return Err(VaultError::new(
            "INVALID_BOUND_PARAMS",
            400,
            "bound_params exceeds 8 KB limit.",
        ));
    }
    Ok((canon_val, canon_json))
}

/// Computes deterministic HHP-BIND-V1 approval digest matching Node.js byte-identically.
pub fn compute_approval_digest(
    action: &str,
    origin: &str,
    bound_params: Option<&Value>,
    page_state_digest: Option<&str>,
) -> Result<String, VaultError> {
    let params_json = match bound_params {
        Some(p) if !p.is_null() => canonicalize_bound_params(p)?.1,
        _ => String::new(),
    };
    let mut lines = vec![
        BIND_PROTOCOL.to_string(),
        action.trim().to_string(),
        normalize_origin_loose(origin),
        params_json,
    ];
    if let Some(psd) = page_state_digest.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(psd.to_string());
    }
    let payload = lines.join("\n");
    Ok(format!("sha256:{}", sha256_hex(payload.as_bytes())))
}

pub fn redact_receipt_value(val: &Value, depth: usize) -> Value {
    if depth > 5 {
        return val.clone();
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => val.clone(),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(32)
                .map(|i| redact_receipt_value(i, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let lower = key.to_ascii_lowercase();
                if SENSITIVE_KEY_NEEDLES.iter().any(|n| lower.contains(n)) {
                    out.insert(key.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(key.clone(), redact_receipt_value(&map[key], depth + 1));
                }
            }
            Value::Object(out)
        }
    }
}

/// Projects a single HandoffTicket + its audit entries into an HHP-RECEIPT-V1 document.
pub fn build_execution_receipt(ticket: &HandoffTicket, audit_entries: &[AuditEntry]) -> Value {
    let mut refs: Vec<&AuditEntry> = audit_entries
        .iter()
        .filter(|e| e.ticket_id == ticket.id)
        .collect();
    refs.sort_by_key(|e| e.seq);
    let audit_refs: Vec<Value> = refs
        .into_iter()
        .map(|e| {
            json!({
                "seq": e.seq,
                "event": e.event,
                "at": e.at,
                "status": e.status,
                "decision": e.decision,
                "hash": e.hash,
            })
        })
        .collect();

    let attestation = ticket.approval_attestation.as_ref().map(|att| {
        json!({
            "verified": att.verified,
            "protocol": att.protocol,
            "algorithm": att.algorithm,
            "keyId": att.key_id,
            "deviceLabel": att.device_label,
            "hardwareBacked": att.hardware_backed,
            "verifiedAt": ticket.approved_at,
        })
    });

    json!({
        "schema": RECEIPT_SCHEMA_VERSION,
        "ticketId": ticket.id,
        "kind": ticket.kind,
        "agent": ticket.agent,
        "status": ticket.status,
        "before": {
            "action": if ticket.action.is_empty() { &ticket.kind } else { &ticket.action },
            "origin": ticket.origin,
            "summary": ticket.summary,
            "riskLevel": ticket.risk_level,
            "vaultRef": ticket.vault_ref,
            "selector": ticket.selector,
            "boundParams": ticket.bound_params.as_ref().map(|p| redact_receipt_value(p, 0)),
            "approvalDigest": ticket.approval_digest,
            "pageState": ticket.page_state,
            "pageStateDigest": ticket.page_state_digest,
            "policyRules": [],
            "createdAt": ticket.created_at,
        },
        "approved": {
            "decision": ticket.decision,
            "signedBy": ticket.approval_attestation.as_ref().map(|a| &a.device_label),
            "approvalAttestation": attestation,
            "approvedAt": ticket.approved_at,
            "note": ticket.note,
        },
        "after": {
            "status": ticket.status,
            "executionState": ticket.execution_state,
            "liveDomAmount": null,
            "livePageStateDigest": ticket.live_page_state_digest,
            "executionOutcome": ticket.execution_outcome,
            "masked": ticket.masked,
            "actionsPerformed": ticket.actions_performed,
            "durationMs": ticket.duration_ms,
            "finishedAt": ticket.finished_at,
            "updatedAt": ticket.updated_at,
            "auditRefs": audit_refs,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_state_and_approval_digest_are_deterministic() {
        let raw = json!({
            "origin": "https://Shop.Example.COM",
            "pathname": "/checkout?utm=123",
            "title": "  Checkout   Page ",
            "heading": "Confirm order",
            "visibleAmounts": ["$49.00", "$49.00", "$10.00"],
            "primaryButtons": ["Pay Now"],
            "formActions": ["https://pay.example.com/submit?ref=abc"]
        });
        let snap = normalize_page_state_snapshot(&raw).unwrap();
        assert_eq!(snap.origin, "https://shop.example.com");
        assert_eq!(snap.pathname, "/checkout");
        assert_eq!(snap.visible_amounts, vec!["$10.00", "$49.00"]);
        let d1 = compute_page_state_digest(&snap);
        let d2 = compute_page_state_digest(&snap);
        assert!(d1.starts_with("sha256:"));
        assert_eq!(d1, d2);

        let a1 = compute_approval_digest("pay", "https://shop.example.com", Some(&json!({"b":2,"a":1})), Some(&d1)).unwrap();
        let a2 = compute_approval_digest("pay", "https://shop.example.com", Some(&json!({"a":1,"b":2})), Some(&d1)).unwrap();
        assert_eq!(a1, a2);
    }

    #[test]
    fn redacts_sensitive_keys_in_receipt_values() {
        let val = json!({ "amount": 42, "apiToken": "secret123", "nested": { "otpCode": "999999" } });
        let red = redact_receipt_value(&val, 0);
        assert_eq!(red["amount"], 42);
        assert_eq!(red["apiToken"], "[REDACTED]");
        assert_eq!(red["nested"]["otpCode"], "[REDACTED]");
    }
}
