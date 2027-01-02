//! Pure-Rust, zero-dependency, `zeroize`-backed RFC 6238 TOTP & RFC 4648 Base32 engine.
//!
//! Computes time-based one-time passwords (SHA1, SHA256, SHA512) inside ephemeral
//! `Zeroizing<Vec<u8>>` / `SecretValue` buffers that are cryptographically wiped on drop.

use crate::cdp::sha1_digest;
use crate::vault::{SecretValue, VaultError};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone)]
pub struct ParsedTotpConfig {
    pub secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

/// Decodes an RFC 4648 Base32 secret (ignoring spaces, dashes, and padding) into `Zeroizing<Vec<u8>>`.
pub fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                return Err(VaultError::new(
                    "INVALID_TOTP_SECRET",
                    400,
                    "TOTP secret contains non-Base32 characters.",
                ));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    if out.is_empty() {
        return Err(VaultError::new(
            "INVALID_TOTP_SECRET",
            400,
            "TOTP secret decoded to 0 bytes.",
        ));
    }
    Ok(out)
}

/// Parses either a raw Base32 secret or an `otpauth://totp/...` URI.
pub fn parse_totp_config(raw_secret_or_uri: &str) -> Result<ParsedTotpConfig, VaultError> {
    let trimmed = raw_secret_or_uri.trim();
    if trimmed.is_empty() {
        return Err(VaultError::new(
            "INVALID_TOTP_SECRET",
            400,
            "TOTP secret or otpauth URI is required.",
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("otpauth://") {
        let Some((kind, after_kind)) = rest.split_once('/') else {
            return Err(VaultError::new(
                "INVALID_OTPAUTH_URI",
                400,
                "Malformed otpauth:// URI.",
            ));
        };
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(VaultError::new(
                "UNSUPPORTED_OTP_TYPE",
                400,
                "Only otpauth://totp URIs are supported.",
            ));
        }
        let query = after_kind.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut secret_raw: Option<&str> = None;
        let mut digits: u32 = 6;
        let mut period: u64 = 30;
        let mut algorithm = TotpAlgorithm::Sha1;

        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret_raw = Some(v),
                    "digits" => {
                        if let Ok(d) = v.parse::<u32>() {
                            if (6..=8).contains(&d) {
                                digits = d;
                            }
                        }
                    }
                    "period" => {
                        if let Ok(p) = v.parse::<u64>() {
                            if (15..=120).contains(&p) {
                                period = p;
                            }
                        }
                    }
                    "algorithm" => {
                        algorithm = match v.to_ascii_uppercase().as_str() {
                            "SHA256" | "SHA-256" => TotpAlgorithm::Sha256,
                            "SHA512" | "SHA-512" => TotpAlgorithm::Sha512,
                            _ => TotpAlgorithm::Sha1,
                        };
                    }
                    _ => {}
                }
            }
        }

        let sec = secret_raw.ok_or_else(|| {
            VaultError::new(
                "INVALID_OTPAUTH_URI",
                400,
                "otpauth://totp URI is missing required secret parameter.",
            )
        })?;
        return Ok(ParsedTotpConfig {
            secret: decode_base32_secret(sec)?,
            digits,
            period,
            algorithm,
        });
    }

    let stripped = trimmed
        .strip_prefix("base32:")
        .or_else(|| trimmed.strip_prefix("totp-seed:"))
        .unwrap_or(trimmed);
    Ok(ParsedTotpConfig {
        secret: decode_base32_secret(stripped)?,
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    })
}

fn hmac_generic<const BLOCK: usize, const OUT: usize>(
    key: &[u8],
    msg: &[u8],
    hash_fn: fn(&[u8]) -> [u8; OUT],
) -> Zeroizing<[u8; OUT]> {
    let mut key_block = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let hashed = hash_fn(key);
        key_block[..OUT].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new(Vec::with_capacity(BLOCK + msg.len()));
    for &b in key_block.iter() {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = Zeroizing::new(hash_fn(&ipad));

    let mut opad = Zeroizing::new(Vec::with_capacity(BLOCK + OUT));
    for &b in key_block.iter() {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&*inner);
    Zeroizing::new(hash_fn(&opad))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(data));
    out
}

/// Computes an RFC 6238 TOTP code from raw secret bytes at `unix_secs`.
pub fn compute_totp_from_bytes(
    key: &[u8],
    unix_secs: u64,
    period: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> Result<SecretValue, VaultError> {
    if key.is_empty() || period == 0 || !(6..=8).contains(&digits) {
        return Err(VaultError::new(
            "INVALID_TOTP_PARAMS",
            400,
            "Invalid TOTP parameters.",
        ));
    }
    let counter = (unix_secs / period).to_be_bytes();
    let binary: u32 = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mac = hmac_generic::<64, 20>(key, &counter, sha1_digest);
            let off = (mac[19] & 0x0f) as usize;
            ((u32::from(mac[off] & 0x7f)) << 24)
                | (u32::from(mac[off + 1]) << 16)
                | (u32::from(mac[off + 2]) << 8)
                | u32::from(mac[off + 3])
        }
        TotpAlgorithm::Sha256 => {
            let mac = hmac_generic::<64, 32>(key, &counter, sha256_bytes);
            let off = (mac[31] & 0x0f) as usize;
            ((u32::from(mac[off] & 0x7f)) << 24)
                | (u32::from(mac[off + 1]) << 16)
                | (u32::from(mac[off + 2]) << 8)
                | u32::from(mac[off + 3])
        }
        TotpAlgorithm::Sha512 => {
            let mac = hmac_generic::<128, 64>(key, &counter, sha512_bytes);
            let off = (mac[63] & 0x0f) as usize;
            ((u32::from(mac[off] & 0x7f)) << 24)
                | (u32::from(mac[off + 1]) << 16)
                | (u32::from(mac[off + 2]) << 8)
                | u32::from(mac[off + 3])
        }
    };
    let modulo = 10u32.pow(digits);
    let code = format!("{:0width$}", binary % modulo, width = digits as usize);
    Ok(SecretValue::new(code))
}

/// Computes an RFC 6238 TOTP code from a Base32 string or `otpauth://totp/...` URI.
pub fn generate_totp_at(raw_secret_or_uri: &str, unix_secs: u64) -> Result<SecretValue, VaultError> {
    let cfg = parse_totp_config(raw_secret_or_uri)?;
    compute_totp_from_bytes(&cfg.secret, unix_secs, cfg.period, cfg.digits, cfg.algorithm)
}
