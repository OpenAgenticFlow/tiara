#![allow(deprecated)]
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePublicKey;
use p256::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::vault::VaultError;

pub const E2E_PROTOCOL: &str = "tiara-e2e-v1";
pub const E2E_CURVE: &str = "P-256";
pub const E2E_CONTENT_TYPE: &str = "application/vnd.opentiara.e2e+json";
pub const APPROVE_SIGNING_PROTOCOL: &str = "HHP-APPROVE-V1";
pub const APPROVE_SIGNING_ALGORITHM: &str = "ECDSA-P256-SHA256";

const MAX_CLOCK_SKEW_MS: u64 = 60_000;
const REPLAY_TTL_MS: u64 = 120_000;
const MAX_REPLAY_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2ePublicInfo {
    pub protocol: String,
    pub curve: String,
    #[serde(rename = "keyId")]
    pub key_id: String,
    pub pub_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eEnvelope {
    pub v: String,
    pub kid: String,
    pub epk: String,
    pub salt: String,
    pub iv: String,
    pub ts: u64,
    pub ct: String,
    pub tag: String,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn compute_key_id(pub_uncompressed: &[u8]) -> String {
    let digest = Sha256::digest(pub_uncompressed);
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn build_aad(method: &str, pathname: &str, ts: u64, key_id: &str) -> Vec<u8> {
    format!(
        "{E2E_PROTOCOL}|{}|{pathname}|{ts}|{key_id}",
        method.to_ascii_uppercase()
    )
    .into_bytes()
}

fn derive_aes_key(shared_secret: &[u8], salt: &[u8], key_id: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let info = format!("{E2E_PROTOCOL}:aes-256-gcm:{key_id}");
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), okm.as_mut())
        .map_err(|_| VaultError::new("E2E_KDF_FAILED", 500, "HKDF-SHA256 expansion failed"))?;
    Ok(okm)
}

pub fn is_e2e_content_type(content_type: Option<&str>) -> bool {
    content_type
        .map(|ct| ct.to_ascii_lowercase().contains(E2E_CONTENT_TYPE))
        .unwrap_or(false)
}

#[derive(Clone)]
pub struct TiaraE2eHub {
    secret: Arc<SecretKey>,
    pub_b64u: String,
    key_id: String,
    replay_cache: Arc<Mutex<HashMap<String, u64>>>,
}

impl TiaraE2eHub {
    pub fn generate() -> Self {
        let secret = SecretKey::random(&mut OsRng);
        let pub_key = secret.public_key();
        let point = pub_key.to_encoded_point(false);
        let raw = point.as_bytes();
        let key_id = compute_key_id(raw);
        let pub_b64u = URL_SAFE_NO_PAD.encode(raw);
        Self {
            secret: Arc::new(secret),
            pub_b64u,
            key_id,
            replay_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn pub_b64u(&self) -> &str {
        &self.pub_b64u
    }

    pub fn public_json(&self) -> Value {
        serde_json::json!({
            "protocol": E2E_PROTOCOL,
            "curve": E2E_CURVE,
            "keyId": self.key_id,
            "pub": self.pub_b64u,
        })
    }

    pub fn decrypt_envelope(
        &self,
        method: &str,
        pathname: &str,
        envelope: &E2eEnvelope,
    ) -> Result<Value, VaultError> {
        self.decrypt_envelope_at(method, pathname, envelope, now_epoch_ms())
    }

    pub fn decrypt_envelope_at(
        &self,
        method: &str,
        pathname: &str,
        envelope: &E2eEnvelope,
        now_ms: u64,
    ) -> Result<Value, VaultError> {
        if envelope.v != E2E_PROTOCOL {
            return Err(VaultError::new(
                "E2E_UNSUPPORTED_VERSION",
                400,
                format!("Unsupported E2E protocol version: {}", envelope.v),
            ));
        }
        if envelope.kid != self.key_id {
            return Err(VaultError::new(
                "E2E_KEY_MISMATCH",
                409,
                "E2E key ID mismatch (refresh /api/crypto/pubkey)",
            ));
        }

        let diff = now_ms.abs_diff(envelope.ts);
        if diff > MAX_CLOCK_SKEW_MS {
            return Err(VaultError::new(
                "E2E_STALE_TIMESTAMP",
                403,
                "E2E envelope timestamp outside 60-second freshness window",
            ));
        }

        let epk_raw = URL_SAFE_NO_PAD
            .decode(&envelope.epk)
            .map_err(|_| VaultError::new("E2E_INVALID_ENVELOPE", 400, "Invalid base64url epk"))?;
        let salt = URL_SAFE_NO_PAD
            .decode(&envelope.salt)
            .map_err(|_| VaultError::new("E2E_INVALID_ENVELOPE", 400, "Invalid base64url salt"))?;
        let iv = URL_SAFE_NO_PAD
            .decode(&envelope.iv)
            .map_err(|_| VaultError::new("E2E_INVALID_ENVELOPE", 400, "Invalid base64url iv"))?;
        let ct = URL_SAFE_NO_PAD
            .decode(&envelope.ct)
            .map_err(|_| VaultError::new("E2E_INVALID_ENVELOPE", 400, "Invalid base64url ct"))?;
        let tag = URL_SAFE_NO_PAD
            .decode(&envelope.tag)
            .map_err(|_| VaultError::new("E2E_INVALID_ENVELOPE", 400, "Invalid base64url tag"))?;

        if epk_raw.len() != 65 || epk_raw[0] != 0x04 || salt.len() != 16 || iv.len() != 12 || tag.len() != 16 {
            return Err(VaultError::new(
                "E2E_INVALID_ENVELOPE",
                400,
                "Invalid field lengths in E2E envelope",
            ));
        }

        let replay_key = format!("{}:{}", envelope.epk, envelope.iv);
        {
            let mut cache = self.replay_cache.lock().unwrap();
            cache.retain(|_, exp| *exp > now_ms);
            if cache.contains_key(&replay_key) {
                return Err(VaultError::new(
                    "E2E_REPLAY_DETECTED",
                    409,
                    "Replayed E2E envelope rejected",
                ));
            }
            if cache.len() >= MAX_REPLAY_ENTRIES {
                if let Some(first_key) = cache.keys().next().cloned() {
                    cache.remove(&first_key);
                }
            }
            cache.insert(replay_key, now_ms.saturating_add(REPLAY_TTL_MS));
        }

        let peer_pub = PublicKey::from_sec1_bytes(&epk_raw).map_err(|_| {
            VaultError::new("E2E_INVALID_PUBKEY", 400, "Invalid P-256 ephemeral public key")
        })?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer_pub.as_affine());
        let aes_key = derive_aes_key(shared.raw_secret_bytes().as_slice(), &salt, &self.key_id)?;

        let mut combined_ct = Vec::with_capacity(ct.len() + tag.len());
        combined_ct.extend_from_slice(&ct);
        combined_ct.extend_from_slice(&tag);

        let aad = build_aad(method, pathname, envelope.ts, &self.key_id);
        let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref())
            .map_err(|_| VaultError::new("E2E_DECRYPT_FAILED", 500, "AES-GCM init failed"))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&iv),
                    Payload {
                        msg: &combined_ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    VaultError::new(
                        "E2E_DECRYPT_FAILED",
                        403,
                        "E2E envelope authentication failed (tampered ciphertext or AAD)",
                    )
                })?,
        );

        let parsed: Value = serde_json::from_slice(&plaintext).map_err(|_| {
            VaultError::new("E2E_INVALID_PLAINTEXT", 400, "Decrypted E2E payload is not valid JSON")
        })?;
        if !parsed.is_object() {
            return Err(VaultError::new(
                "E2E_INVALID_PLAINTEXT",
                400,
                "Decrypted E2E payload must be a JSON object",
            ));
        }
        Ok(parsed)
    }
}

pub fn encrypt_envelope_for_hub(
    hub_pub_b64u: &str,
    hub_key_id: &str,
    method: &str,
    pathname: &str,
    payload: &Value,
    ts_ms: u64,
) -> Result<E2eEnvelope, VaultError> {
    let hub_raw = URL_SAFE_NO_PAD
        .decode(hub_pub_b64u)
        .map_err(|_| VaultError::new("E2E_INVALID_PUBKEY", 400, "Invalid base64url hub pubkey"))?;
    let hub_pub = PublicKey::from_sec1_bytes(&hub_raw)
        .map_err(|_| VaultError::new("E2E_INVALID_PUBKEY", 400, "Invalid P-256 hub pubkey"))?;

    let eph = SecretKey::random(&mut OsRng);
    let epk_point = eph.public_key().to_encoded_point(false);
    let epk_b64u = URL_SAFE_NO_PAD.encode(epk_point.as_bytes());

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);

    let shared = diffie_hellman(eph.to_nonzero_scalar(), hub_pub.as_affine());
    let aes_key = derive_aes_key(shared.raw_secret_bytes().as_slice(), &salt, hub_key_id)?;
    let aad = build_aad(method, pathname, ts_ms, hub_key_id);
    let pt = Zeroizing::new(serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec()));

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref())
        .map_err(|_| VaultError::new("E2E_ENCRYPT_FAILED", 500, "AES-GCM init failed"))?;
    let ct_with_tag = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::new("E2E_ENCRYPT_FAILED", 500, "AES-GCM encryption failed"))?;

    let split = ct_with_tag.len().saturating_sub(16);
    Ok(E2eEnvelope {
        v: E2E_PROTOCOL.to_string(),
        kid: hub_key_id.to_string(),
        epk: epk_b64u,
        salt: URL_SAFE_NO_PAD.encode(salt),
        iv: URL_SAFE_NO_PAD.encode(iv),
        ts: ts_ms,
        ct: URL_SAFE_NO_PAD.encode(&ct_with_tag[..split]),
        tag: URL_SAFE_NO_PAD.encode(&ct_with_tag[split..]),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeyPublic {
    pub key_id: String,
    pub device_label: String,
    pub hardware_backed: bool,
    pub algorithm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalAttestation {
    pub verified: bool,
    pub protocol: String,
    pub algorithm: String,
    pub key_id: String,
    pub device_label: String,
    pub hardware_backed: bool,
}

#[derive(Clone)]
struct RegisteredDevice {
    meta: DeviceKeyPublic,
    spki_b64u: String,
    verifying_key: VerifyingKey,
}

#[derive(Default)]
struct BoundedNonceCache {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl BoundedNonceCache {
    fn contains(&self, nonce: &str) -> bool {
        self.set.contains(nonce)
    }

    fn insert(&mut self, nonce: String) {
        if self.set.contains(&nonce) {
            return;
        }
        if self.order.len() >= MAX_REPLAY_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.order.push_back(nonce.clone());
        self.set.insert(nonce);
    }
}

#[derive(Clone, Default)]
pub struct DeviceKeyRegistry {
    devices: Arc<Mutex<HashMap<String, RegisteredDevice>>>,
    consumed_nonces: Arc<Mutex<BoundedNonceCache>>,
}

pub fn build_approval_signing_payload(
    ticket_id: &str,
    origin: &str,
    action: &str,
    risk_level: &str,
    approval_nonce: &str,
    approval_digest: &str,
) -> Vec<u8> {
    if approval_digest.is_empty() {
        format!("{APPROVE_SIGNING_PROTOCOL}\n{ticket_id}\n{origin}\n{action}\n{risk_level}\n{approval_nonce}")
            .into_bytes()
    } else {
        format!("{APPROVE_SIGNING_PROTOCOL}\n{ticket_id}\n{origin}\n{action}\n{risk_level}\n{approval_nonce}\n{approval_digest}")
            .into_bytes()
    }
}

pub const MAX_REGISTERED_DEVICES: usize = 128;

/// Typed approval verification request for `HHP-APPROVE-V1`.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalVerifyRequest<'a> {
    pub ticket_id: &'a str,
    pub origin: &'a str,
    pub action: &'a str,
    pub risk_level: &'a str,
    pub expected_nonce: &'a str,
    pub approval_digest: &'a str,
    pub device_key_id: &'a str,
    pub device_signature_b64u: &'a str,
    pub signed_nonce: &'a str,
}

impl DeviceKeyRegistry {
    pub fn register(
        &self,
        public_key_spki_b64u: &str,
        device_label: &str,
        hardware_backed: bool,
    ) -> Result<DeviceKeyPublic, VaultError> {
        let spki_der = URL_SAFE_NO_PAD.decode(public_key_spki_b64u).map_err(|_| {
            VaultError::new("INVALID_DEVICE_KEY", 400, "Invalid base64url SPKI public key")
        })?;
        let verifying_key = VerifyingKey::from_public_key_der(&spki_der).map_err(|_| {
            VaultError::new("INVALID_DEVICE_KEY", 400, "Malformed ECDSA P-256 SPKI public key")
        })?;
        let key_id = compute_key_id(&spki_der);
        let meta = DeviceKeyPublic {
            key_id: key_id.clone(),
            device_label: if device_label.trim().is_empty() {
                "Paired Companion".to_string()
            } else {
                device_label.trim().chars().take(80).collect()
            },
            hardware_backed,
            algorithm: APPROVE_SIGNING_ALGORITHM.to_string(),
        };
        let mut guard = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&key_id) && guard.len() >= MAX_REGISTERED_DEVICES {
            return Err(VaultError::new(
                "DEVICE_LIMIT_EXCEEDED",
                429,
                format!("Maximum registered devices ({MAX_REGISTERED_DEVICES}) reached."),
            ));
        }
        guard.insert(
            key_id,
            RegisteredDevice {
                meta: meta.clone(),
                spki_b64u: public_key_spki_b64u.trim().to_string(),
                verifying_key,
            },
        );
        Ok(meta)
    }

    pub fn get_spki_b64u(&self, key_id: &str) -> Option<String> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id.trim())
            .map(|d| d.spki_b64u.clone())
    }

    pub fn list(&self) -> Vec<DeviceKeyPublic> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|d| d.meta.clone())
            .collect()
    }

    pub fn count(&self) -> usize {
        self.devices.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn verify_approval_request(
        &self,
        req: &ApprovalVerifyRequest<'_>,
    ) -> Result<ApprovalAttestation, VaultError> {
        let reg = self
            .devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(req.device_key_id.trim())
            .cloned()
            .ok_or_else(|| {
                VaultError::new("UNKNOWN_DEVICE_KEY", 403, "Unknown device signing keyId")
            })?;

        if req.expected_nonce.is_empty() || req.signed_nonce != req.expected_nonce {
            return Err(VaultError::new(
                "INVALID_APPROVAL_NONCE",
                403,
                "Approval nonce mismatch",
            ));
        }

        {
            let nonces = self.consumed_nonces.lock().unwrap_or_else(|e| e.into_inner());
            if nonces.contains(req.expected_nonce) {
                return Err(VaultError::new(
                    "NONCE_REPLAYED",
                    409,
                    "Approval nonce already consumed",
                ));
            }
        }

        let sig_der = URL_SAFE_NO_PAD.decode(req.device_signature_b64u).map_err(|_| {
            VaultError::new("INVALID_DEVICE_SIGNATURE", 400, "Invalid base64url signature")
        })?;
        let der_sig = DerSignature::from_bytes(&sig_der).map_err(|_| {
            VaultError::new("INVALID_DEVICE_SIGNATURE", 403, "Malformed DER ECDSA signature")
        })?;
        let payload = build_approval_signing_payload(
            req.ticket_id,
            req.origin,
            req.action,
            req.risk_level,
            req.expected_nonce,
            req.approval_digest,
        );
        reg.verifying_key.verify(&payload, &der_sig).map_err(|_| {
            VaultError::new(
                "INVALID_DEVICE_SIGNATURE",
                403,
                "ECDSA P-256 device approval signature verification failed",
            )
        })?;

        {
            let mut nonces = self.consumed_nonces.lock().unwrap_or_else(|e| e.into_inner());
            nonces.insert(req.expected_nonce.to_string());
        }

        Ok(ApprovalAttestation {
            verified: true,
            protocol: APPROVE_SIGNING_PROTOCOL.to_string(),
            algorithm: APPROVE_SIGNING_ALGORITHM.to_string(),
            key_id: reg.meta.key_id,
            device_label: reg.meta.device_label,
            hardware_backed: reg.meta.hardware_backed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip_encrypt_decrypt_and_reject_tampering() {
        let hub = TiaraE2eHub::generate();
        let now = now_epoch_ms();
        let payload = json!({ "origin": "https://bank.example.com", "message": "Code 492817" });
        let env = encrypt_envelope_for_hub(
            hub.pub_b64u(),
            hub.key_id(),
            "POST",
            "/api/otp/webhook",
            &payload,
            now,
        )
        .unwrap();

        let dec = hub
            .decrypt_envelope_at("POST", "/api/otp/webhook", &env, now)
            .unwrap();
        assert_eq!(dec["message"], "Code 492817");

        // Replay must be rejected
        let replay = hub.decrypt_envelope_at("POST", "/api/otp/webhook", &env, now);
        assert_eq!(replay.unwrap_err().code, "E2E_REPLAY_DETECTED");

        // Wrong path AAD must be rejected
        let env2 = encrypt_envelope_for_hub(
            hub.pub_b64u(),
            hub.key_id(),
            "POST",
            "/api/otp/webhook",
            &payload,
            now,
        )
        .unwrap();
        let wrong_path = hub.decrypt_envelope_at("POST", "/api/handoffs", &env2, now);
        assert_eq!(wrong_path.unwrap_err().code, "E2E_DECRYPT_FAILED");

        // Stale timestamp must be rejected
        let stale = encrypt_envelope_for_hub(
            hub.pub_b64u(),
            hub.key_id(),
            "POST",
            "/api/otp/webhook",
            &payload,
            now.saturating_sub(120_000),
        )
        .unwrap();
        let stale_res = hub.decrypt_envelope_at("POST", "/api/otp/webhook", &stale, now);
        assert_eq!(stale_res.unwrap_err().code, "E2E_STALE_TIMESTAMP");
    }

    #[test]
    fn bounded_nonce_cache_evicts_fifo_without_clearing_recent() {
        let mut cache = BoundedNonceCache::default();
        for i in 0..4100 {
            cache.insert(format!("n-{i}"));
        }
        assert!(!cache.contains("n-0"), "oldest nonce should be evicted FIFO");
        assert!(cache.contains("n-4099"), "most recent nonce must remain tracked");
        assert!(cache.contains("n-4000"), "recent nonces must not be bulk-cleared");
    }
}
