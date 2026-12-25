use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

use crate::vault::{format_iso_utc, now_ms, VaultError};

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const AUDIT_ANCHOR_PROTOCOL: &str = "HHP-AUDIT-ANCHOR-V1";
const MAX_AUDIT_ENTRIES: usize = 2000;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn decode_b64_flexible(raw: &str) -> Result<Vec<u8>, VaultError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(VaultError::new(
            "INVALID_ANCHOR_SIGNATURE",
            400,
            "Empty base64 input",
        ));
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(&cleaned) {
        return Ok(bytes);
    }
    STANDARD.decode(&cleaned).map_err(|_| {
        VaultError::new(
            "INVALID_ANCHOR_SIGNATURE",
            400,
            "Invalid base64 encoding for audit anchor",
        )
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub seq: u64,
    pub at: String,
    pub event: String,
    pub ticket_id: String,
    pub agent: String,
    pub action: String,
    pub status: String,
    pub decision: String,
    pub note: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditEntryBody {
    seq: u64,
    at: String,
    event: String,
    ticket_id: String,
    agent: String,
    action: String,
    status: String,
    decision: String,
    note: String,
    prev_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditHead {
    pub seq: u64,
    pub head_hash: String,
    pub at: Option<String>,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnchorCosignature {
    pub device_id: String,
    pub public_key_spki: String,
    pub signature: String,
    pub anchored_at: String,
    pub hub_id: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditAnchorRecord {
    pub protocol: String,
    pub seq: u64,
    pub head_hash: String,
    pub count: usize,
    pub anchored_at: String,
    pub reason: String,
    pub hub_id: String,
    pub cosignature: Option<AnchorCosignature>,
}

/// Deterministic canonical payload matching Node.js `buildAuditAnchorSigningPayload`.
pub fn build_audit_anchor_signing_payload(
    seq: u64,
    head_hash: &str,
    anchored_at: &str,
    hub_id: &str,
) -> Vec<u8> {
    format!(
        "{AUDIT_ANCHOR_PROTOCOL}\n{seq}\n{}\n{}\n{}",
        head_hash.trim(),
        anchored_at.trim(),
        hub_id.trim()
    )
    .into_bytes()
}

/// Verifies an ECDSA P-256 co-signature over an HHP-AUDIT-ANCHOR-V1 record.
/// Supports both IEEE-P1363 (64-byte raw r||s) and ASN.1 DER encodings.
pub fn verify_anchor_cosignature(
    seq: u64,
    head_hash: &str,
    anchored_at: &str,
    hub_id: &str,
    public_key_spki_b64: &str,
    signature_b64: &str,
) -> Result<bool, VaultError> {
    let spki_der = decode_b64_flexible(public_key_spki_b64)?;
    let verifying_key = VerifyingKey::from_public_key_der(&spki_der).map_err(|_| {
        VaultError::new(
            "INVALID_ANCHOR_KEY",
            400,
            "Audit anchor co-signing key MUST be a valid EC P-256 SPKI DER key",
        )
    })?;
    let sig_bytes = decode_b64_flexible(signature_b64)?;
    let payload = build_audit_anchor_signing_payload(seq, head_hash, anchored_at, hub_id);

    if sig_bytes.len() == 64 {
        let Ok(sig) = Signature::from_slice(&sig_bytes) else {
            return Ok(false);
        };
        Ok(verifying_key.verify(&payload, &sig).is_ok())
    } else {
        let Ok(der_sig) = DerSignature::from_bytes(&sig_bytes) else {
            return Ok(false);
        };
        Ok(verifying_key.verify(&payload, &der_sig).is_ok())
    }
}

fn compute_entry_hash(prev_hash: &str, body: &AuditEntryBody) -> String {
    let json_body = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    sha256_hex(format!("{prev_hash}\n{json_body}").as_bytes())
}

#[derive(Default)]
struct AuditLogInner {
    entries: Vec<AuditEntry>,
    next_seq: u64,
    last_hash: String,
    latest_anchor: Option<AuditAnchorRecord>,
}

#[derive(Clone, Default)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditLogInner>>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        event: &str,
        ticket_id: &str,
        agent: &str,
        action: &str,
        status: &str,
        decision: &str,
        note: &str,
    ) -> AuditEntry {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let seq = guard.next_seq.saturating_add(1);
        guard.next_seq = seq;
        let prev_hash = if guard.last_hash.is_empty() {
            GENESIS_HASH.to_string()
        } else {
            guard.last_hash.clone()
        };
        let body = AuditEntryBody {
            seq,
            at: format_iso_utc(now_ms()),
            event: event.chars().take(64).collect(),
            ticket_id: ticket_id.chars().take(128).collect(),
            agent: agent.chars().take(80).collect(),
            action: action.chars().take(120).collect(),
            status: status.chars().take(40).collect(),
            decision: decision.chars().take(40).collect(),
            note: note.chars().take(240).collect(),
            prev_hash: prev_hash.clone(),
        };
        let hash = compute_entry_hash(&prev_hash, &body);
        guard.last_hash = hash.clone();
        let entry = AuditEntry {
            seq: body.seq,
            at: body.at,
            event: body.event,
            ticket_id: body.ticket_id,
            agent: body.agent,
            action: body.action,
            status: body.status,
            decision: body.decision,
            note: body.note,
            prev_hash: body.prev_hash,
            hash,
        };
        guard.entries.push(entry.clone());
        if guard.entries.len() > MAX_AUDIT_ENTRIES {
            let overflow = guard.entries.len() - MAX_AUDIT_ENTRIES;
            guard.entries.drain(0..overflow);
        }
        entry
    }

    pub fn get_head(&self) -> AuditHead {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let head_hash = if guard.last_hash.is_empty() {
            GENESIS_HASH.to_string()
        } else {
            guard.last_hash.clone()
        };
        let at = guard.entries.last().map(|e| e.at.clone());
        AuditHead {
            seq: guard.next_seq,
            head_hash,
            at,
            count: guard.entries.len(),
        }
    }

    pub fn get_entry_by_seq(&self, seq: u64) -> Option<AuditEntry> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.iter().find(|e| e.seq == seq).cloned()
    }

    pub fn list(&self, limit: usize) -> Vec<AuditEntry> {
        let cap = limit.clamp(1, 200);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let start = guard.entries.len().saturating_sub(cap);
        guard.entries[start..].to_vec()
    }

    pub fn entries_for_ticket(&self, ticket_id: &str) -> Vec<AuditEntry> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .iter()
            .filter(|e| e.ticket_id == ticket_id)
            .cloned()
            .collect()
    }

    pub fn verify(&self) -> Value {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut expected_prev = guard
            .entries
            .first()
            .map(|e| e.prev_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        for entry in &guard.entries {
            if entry.prev_hash != expected_prev {
                return json!({
                    "valid": false,
                    "count": guard.entries.len(),
                    "brokenAtSeq": entry.seq,
                    "reason": "prevHash chain link mismatch",
                    "headHash": expected_prev,
                });
            }
            let body = AuditEntryBody {
                seq: entry.seq,
                at: entry.at.clone(),
                event: entry.event.clone(),
                ticket_id: entry.ticket_id.clone(),
                agent: entry.agent.clone(),
                action: entry.action.clone(),
                status: entry.status.clone(),
                decision: entry.decision.clone(),
                note: entry.note.clone(),
                prev_hash: entry.prev_hash.clone(),
            };
            let recomputed = compute_entry_hash(&expected_prev, &body);
            if entry.hash != recomputed {
                return json!({
                    "valid": false,
                    "count": guard.entries.len(),
                    "brokenAtSeq": entry.seq,
                    "reason": "Entry SHA-256 hash mismatch",
                    "headHash": expected_prev,
                });
            }
            expected_prev = entry.hash.clone();
        }
        json!({
            "valid": true,
            "count": guard.entries.len(),
            "brokenAtSeq": null,
            "reason": null,
            "headHash": expected_prev,
        })
    }

    pub fn anchor_manual(&self, reason: &str) -> AuditAnchorRecord {
        let head = self.get_head();
        let record = AuditAnchorRecord {
            protocol: AUDIT_ANCHOR_PROTOCOL.to_string(),
            seq: head.seq,
            head_hash: head.head_hash,
            count: head.count,
            anchored_at: format_iso_utc(now_ms()),
            reason: reason.chars().take(64).collect(),
            hub_id: String::new(),
            cosignature: None,
        };
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).latest_anchor = Some(record.clone());
        record
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_cosigned_anchor(
        &self,
        seq: u64,
        head_hash: &str,
        anchored_at: Option<&str>,
        device_id: &str,
        public_key_spki: &str,
        signature: &str,
        hub_id: &str,
    ) -> Result<AuditAnchorRecord, VaultError> {
        let Some(entry) = self.get_entry_by_seq(seq) else {
            return Err(VaultError::new(
                "AUDIT_SEQ_NOT_FOUND",
                404,
                format!("Audit entry seq {seq} not found."),
            ));
        };
        let clean_hash = head_hash.trim();
        if entry.hash != clean_hash {
            return Err(VaultError::new(
                "ANCHOR_HASH_MISMATCH",
                409,
                "Provided headHash does not match local audit entry hash.",
            ));
        }
        let ts = anchored_at
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format_iso_utc(now_ms()));

        let ok = verify_anchor_cosignature(seq, clean_hash, &ts, hub_id, public_key_spki, signature)?;
        if !ok {
            return Err(VaultError::new(
                "INVALID_ANCHOR_SIGNATURE",
                403,
                "Invalid ECDSA P-256 audit anchor co-signature.",
            ));
        }

        let record = AuditAnchorRecord {
            protocol: AUDIT_ANCHOR_PROTOCOL.to_string(),
            seq,
            head_hash: clean_hash.to_string(),
            count: seq as usize,
            anchored_at: ts.clone(),
            reason: "cosigned".to_string(),
            hub_id: hub_id.chars().take(80).collect(),
            cosignature: Some(AnchorCosignature {
                device_id: device_id.chars().take(64).collect(),
                public_key_spki: public_key_spki.to_string(),
                signature: signature.to_string(),
                anchored_at: ts,
                hub_id: hub_id.chars().take(80).collect(),
                verified: true,
            }),
        };
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).latest_anchor = Some(record.clone());
        Ok(record)
    }

    pub fn latest_anchor(&self) -> Option<AuditAnchorRecord> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).latest_anchor.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use rand_core::OsRng;

    #[test]
    fn audit_chain_verifies_and_cosigns_valid_and_forged_signatures() {
        let log = AuditLog::new();
        let e1 = log.record("HANDOFF_CREATED", "t1", "agent", "pay", "PAUSED_FOR_HUMAN", "", "init");
        let e2 = log.record("HANDOFF_APPROVED", "t1", "agent", "pay", "APPROVED", "approved", "ok");
        assert_eq!(e2.prev_hash, e1.hash);
        assert_eq!(log.verify()["valid"], true);

        let signing_key = SigningKey::random(&mut OsRng);
        let spki_der = signing_key.verifying_key().to_public_key_der().unwrap();
        let spki_b64 = URL_SAFE_NO_PAD.encode(spki_der.as_bytes());
        let ts = "2026-12-24T00:00:00.000Z";
        let payload = build_audit_anchor_signing_payload(e2.seq, &e2.hash, ts, "");

        let raw_sig: Signature = signing_key.sign(&payload);
        let raw_b64 = URL_SAFE_NO_PAD.encode(raw_sig.to_bytes());
        let rec = log
            .record_cosigned_anchor(e2.seq, &e2.hash, Some(ts), "dev1", &spki_b64, &raw_b64, "")
            .unwrap();
        assert_eq!(rec.protocol, AUDIT_ANCHOR_PROTOCOL);
        assert!(rec.cosignature.unwrap().verified);

        let der_sig = raw_sig.to_der();
        let der_b64 = URL_SAFE_NO_PAD.encode(der_sig.as_bytes());
        assert!(verify_anchor_cosignature(e2.seq, &e2.hash, ts, "", &spki_b64, &der_b64).unwrap());

        let forged = log.record_cosigned_anchor(
            e2.seq,
            &e2.hash,
            Some("2026-12-25T00:00:00.000Z"),
            "dev1",
            &spki_b64,
            &raw_b64,
            "",
        );
        assert_eq!(forged.unwrap_err().code, "INVALID_ANCHOR_SIGNATURE");
    }
}
