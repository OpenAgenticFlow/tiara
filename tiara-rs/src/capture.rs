#[cfg(target_os = "macos")]
use crate::vault::random_bytes;
use crate::vault::VaultError;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use tiara_guard::sanitize_screen_output;
use zeroize::Zeroize;

pub const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBackend {
    MacOsScreenCaptureKit,
    WindowsGraphicsCapture,
    LinuxWaylandPipeWire,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureCapabilities {
    pub platform: String,
    pub recommended_backend: CaptureBackend,
    pub available_backends: Vec<CaptureBackend>,
    pub supports_window_capture: bool,
    pub permission_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureFrame {
    pub backend: CaptureBackend,
    pub mime_type: String,
    pub byte_len: usize,
    pub data_uri: String,
    pub sanitized_window_title: String,
}

/// Validates an OS window identifier strictly against CLI flag injection and shell chars.
pub fn validate_window_id(window_id: &str) -> Result<&str, VaultError> {
    let trimmed = window_id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(VaultError::new(
            "INVALID_WINDOW_ID",
            400,
            "Window ID must be 1..=64 ASCII characters.",
        ));
    }
    if trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(VaultError::new(
            "INVALID_WINDOW_ID",
            400,
            "Window ID contains forbidden characters or leading dash.",
        ));
    }
    Ok(trimmed)
}

/// Wraps untrusted OS window titles in `<untrusted_screen_output>` to defeat prompt injection.
pub fn sanitize_window_title(raw_title: &str) -> String {
    sanitize_screen_output(raw_title)
}

fn binary_exists(path: &str) -> bool {
    Path::new(path).is_file()
}

pub fn detect_capture_capabilities() -> CaptureCapabilities {
    #[cfg(target_os = "macos")]
    {
        let has_sc = binary_exists("/usr/sbin/screencapture");
        let available = if has_sc {
            vec![CaptureBackend::MacOsScreenCaptureKit]
        } else {
            vec![]
        };
        return CaptureCapabilities {
            platform: "macos".to_string(),
            recommended_backend: if has_sc {
                CaptureBackend::MacOsScreenCaptureKit
            } else {
                CaptureBackend::Unavailable
            },
            available_backends: available,
            supports_window_capture: has_sc,
            permission_hint: "Grant Screen Recording permission to your terminal/daemon in macOS System Settings -> Privacy & Security -> Screen & System Audio Recording.".to_string(),
        };
    }

    #[cfg(target_os = "windows")]
    {
        return CaptureCapabilities {
            platform: "windows".to_string(),
            recommended_backend: CaptureBackend::WindowsGraphicsCapture,
            available_backends: vec![CaptureBackend::WindowsGraphicsCapture],
            supports_window_capture: true,
            permission_hint: "Uses Windows.Graphics.Capture (Windows 10 1903+ / Windows 11).".to_string(),
        };
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE")
                .map(|v| v.eq_ignore_ascii_case("wayland"))
                .unwrap_or(false);
        let has_grim = binary_exists("/usr/bin/grim") || binary_exists("/usr/local/bin/grim");
        let available = if wayland && has_grim {
            vec![CaptureBackend::LinuxWaylandPipeWire]
        } else {
            vec![]
        };
        let has_wayland_capture = !available.is_empty();
        CaptureCapabilities {
            platform: "linux".to_string(),
            recommended_backend: if has_wayland_capture {
                CaptureBackend::LinuxWaylandPipeWire
            } else {
                CaptureBackend::Unavailable
            },
            available_backends: available,
            supports_window_capture: has_wayland_capture,
            permission_hint: "Requires a Wayland PipeWire / xdg-desktop-portal session (or grim) for native OS capture; headless Linux uses Chrome CDP.".to_string(),
        }
    }
}

pub fn capture_window_frame(
    window_id: Option<&str>,
    window_title: Option<&str>,
) -> Result<CaptureFrame, VaultError> {
    let valid_wid = match window_id {
        Some(wid) => Some(validate_window_id(wid)?),
        None => None,
    };
    let sanitized_title = sanitize_window_title(window_title.unwrap_or("Native OS Window"));

    #[cfg(target_os = "macos")]
    {
        if !binary_exists("/usr/sbin/screencapture") {
            return Err(VaultError::new(
                "CAPTURE_UNAVAILABLE",
                501,
                "macOS screencapture binary not found.",
            ));
        }
        let mut nonce = [0u8; 8];
        random_bytes(&mut nonce);
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_path = std::env::temp_dir().join(format!("opentiara-cap-{hex}.jpg"));

        let mut cmd = Command::new("/usr/sbin/screencapture");
        cmd.arg("-x").arg("-t").arg("jpg");
        if let Some(wid) = valid_wid {
            if wid.bytes().all(|b| b.is_ascii_digit()) {
                cmd.arg("-l").arg(wid);
            }
        }
        cmd.arg(&tmp_path);

        let status = cmd.status().map_err(|e| {
            VaultError::new(
                "CAPTURE_FAILED",
                500,
                format!("Failed to invoke macOS screencapture: {e}"),
            )
        })?;

        let read_res = std::fs::read(&tmp_path);
        let _ = std::fs::remove_file(&tmp_path);

        if !status.success() {
            return Err(VaultError::new(
                "CAPTURE_FAILED",
                500,
                "macOS ScreenCaptureKit capture failed (check Screen Recording permission).",
            ));
        }

        let mut bytes = read_res.map_err(|e| {
            VaultError::new("CAPTURE_IO", 500, format!("Failed to read capture frame: {e}"))
        })?;
        if bytes.len() > MAX_CAPTURE_BYTES {
            bytes.zeroize();
            return Err(VaultError::new(
                "CAPTURE_TOO_LARGE",
                413,
                "Captured frame exceeded 4 MiB safety cap.",
            ));
        }
        let byte_len = bytes.len();
        let data_uri = format!("data:image/jpeg;base64,{}", B64_STD.encode(&bytes));
        bytes.zeroize();

        return Ok(CaptureFrame {
            backend: CaptureBackend::MacOsScreenCaptureKit,
            mime_type: "image/jpeg".to_string(),
            byte_len,
            data_uri,
            sanitized_window_title: sanitized_title,
        });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = valid_wid;
        let grim = if binary_exists("/usr/bin/grim") {
            "/usr/bin/grim"
        } else if binary_exists("/usr/local/bin/grim") {
            "/usr/local/bin/grim"
        } else {
            return Err(VaultError::new(
                "CAPTURE_UNAVAILABLE",
                501,
                "Wayland capture backend (grim / PipeWire portal) unavailable in this session.",
            ));
        };
        let out = Command::new(grim)
            .args(["-t", "jpeg", "-"])
            .output()
            .map_err(|e| {
                VaultError::new("CAPTURE_FAILED", 500, format!("Failed to invoke grim: {e}"))
            })?;
        if !out.status.success() {
            return Err(VaultError::new(
                "CAPTURE_FAILED",
                500,
                "Wayland PipeWire capture exited non-zero.",
            ));
        }
        let mut bytes = out.stdout;
        if bytes.len() > MAX_CAPTURE_BYTES {
            bytes.zeroize();
            return Err(VaultError::new(
                "CAPTURE_TOO_LARGE",
                413,
                "Captured frame exceeded 4 MiB safety cap.",
            ));
        }
        let byte_len = bytes.len();
        let data_uri = format!("data:image/jpeg;base64,{}", B64_STD.encode(&bytes));
        bytes.zeroize();
        return Ok(CaptureFrame {
            backend: CaptureBackend::LinuxWaylandPipeWire,
            mime_type: "image/jpeg".to_string(),
            byte_len,
            data_uri,
            sanitized_window_title: sanitized_title,
        });
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (valid_wid, sanitized_title);
        Err(VaultError::new(
            "CAPTURE_UNAVAILABLE",
            501,
            "Windows.Graphics.Capture interactive bridge requires a desktop session; use Chrome CDP for browser tabs.",
        ))
    }
}
