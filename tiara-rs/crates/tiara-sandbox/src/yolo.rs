//! OS-Kernel "Safe YOLO" Sandbox (macOS Seatbelt `sandbox-exec` & Linux Bubblewrap `bwrap`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const YOLO_DENY_HOME_DIRS: &[&str] = &[
    ".aws",
    ".kube",
    ".gnupg",
    ".config/gh",
    ".opentiara",
    ".terraform.d",
    "Library/Keychains",
    "Library/Messages",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/BraveSoftware/Brave-Browser",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Firefox",
    ".config/google-chrome",
    ".config/BraveSoftware/Brave-Browser",
    ".config/microsoft-edge",
    ".mozilla/firefox",
];

pub const YOLO_DENY_HOME_FILES: &[&str] = &[
    ".npmrc",
    ".netrc",
    ".pypirc",
    ".git-credentials",
    ".vault-token",
    ".docker/config.json",
];

pub const YOLO_PROTECT_HOME_WRITE_FILES: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/config/hooks.json",
    ".codex/hooks.json",
];

pub const YOLO_PROTECT_WORKSPACE_WRITE_PATHS: &[&str] = &[
    ".mcp.json",
    ".git/hooks",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".agents/hooks.json",
    ".cursor/hooks.json",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxBackend {
    Seatbelt,
    Bubblewrap,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Allow,
    Loopback,
    Offline,
}

#[derive(Debug, Clone)]
pub struct YoloOptions {
    pub workspace_dir: PathBuf,
    pub home_dir: PathBuf,
    pub allow_paths: Vec<PathBuf>,
    pub allow_dotenv: bool,
    pub network_mode: NetworkMode,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YoloInvocation {
    pub backend: SandboxBackend,
    pub binary: Option<String>,
    pub args: Vec<String>,
    pub profile: Option<String>,
}

fn sb_quote(p: &str) -> String {
    format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\""))
}

fn expand_path_variants(p: &Path) -> Vec<String> {
    let mut set = BTreeSet::new();
    set.insert(p.to_string_lossy().into_owned());
    if let Ok(real) = fs::canonicalize(p) {
        set.insert(real.to_string_lossy().into_owned());
    } else if let Some(parent) = p.parent() {
        if let (Some(name), Ok(real_parent)) = (p.file_name(), fs::canonicalize(parent)) {
            set.insert(real_parent.join(name).to_string_lossy().into_owned());
        }
    }
    set.into_iter().collect()
}

pub fn detect_sandbox_backend() -> SandboxBackend {
    if cfg!(target_os = "macos") {
        if Path::new("/usr/bin/sandbox-exec").exists() {
            return SandboxBackend::Seatbelt;
        }
        return SandboxBackend::Unsupported;
    }
    if cfg!(target_os = "linux")
        && Command::new("which")
            .arg("bwrap")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    {
        return SandboxBackend::Bubblewrap;
    }
    SandboxBackend::Unsupported
}

pub fn build_macos_seatbelt_profile(opts: &YoloOptions) -> String {
    let home_variants = expand_path_variants(&opts.home_dir);
    let ws_variants = expand_path_variants(&opts.workspace_dir);

    let mut lines = vec![
        ";; OpenTiara Safe YOLO macOS Seatbelt Profile (Pure-Rust)".to_string(),
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        String::new(),
    ];

    // Explicit user allow_paths applied BEFORE secret/dotenv denies (Seatbelt last-match-wins).
    for ap in &opts.allow_paths {
        for v in expand_path_variants(ap) {
            lines.push(format!("(allow file-read* file-write* (subpath {}))", sb_quote(&v)));
        }
    }

    for h in &home_variants {
        lines.push(format!(
            "(deny file-read* file-write* (subpath {}))",
            sb_quote(&format!("{h}/.ssh"))
        ));
    }
    for rel in YOLO_DENY_HOME_DIRS {
        // Explicit user allow_paths applied BEFORE secret/dotenv denies (Seatbelt last-match-wins).
    for ap in &opts.allow_paths {
        for v in expand_path_variants(ap) {
            lines.push(format!("(allow file-read* file-write* (subpath {}))", sb_quote(&v)));
        }
    }

    for h in &home_variants {
            lines.push(format!(
                "(deny file-read* file-write* (subpath {}))",
                sb_quote(&format!("{h}/{rel}"))
            ));
        }
    }
    for rel in YOLO_DENY_HOME_FILES {
        // Explicit user allow_paths applied BEFORE secret/dotenv denies (Seatbelt last-match-wins).
    for ap in &opts.allow_paths {
        for v in expand_path_variants(ap) {
            lines.push(format!("(allow file-read* file-write* (subpath {}))", sb_quote(&v)));
        }
    }

    for h in &home_variants {
            lines.push(format!(
                "(deny file-read* file-write* (literal {}))",
                sb_quote(&format!("{h}/{rel}"))
            ));
        }
    }

    // Re-allow read-only SSH known_hosts & config
    // Explicit user allow_paths applied BEFORE secret/dotenv denies (Seatbelt last-match-wins).
    for ap in &opts.allow_paths {
        for v in expand_path_variants(ap) {
            lines.push(format!("(allow file-read* file-write* (subpath {}))", sb_quote(&v)));
        }
    }

    for h in &home_variants {
        lines.push(format!(
            "(allow file-read* (literal {}))",
            sb_quote(&format!("{h}/.ssh/known_hosts"))
        ));
        lines.push(format!(
            "(allow file-read* (literal {}))",
            sb_quote(&format!("{h}/.ssh/config"))
        ));
    }

    if !opts.allow_dotenv {
        lines.push(r#"(deny file-read* file-write* (regex #"(^|/)\.env(\.[^/]+)?$"))"#.to_string());
        lines.push(
            r#"(allow file-read* (regex #"(^|/)\.env\.(example|sample|template)$"))"#.to_string(),
        );
    }

    // Self-defense: deny writes to agent hooks & config files
    for rel in YOLO_PROTECT_HOME_WRITE_FILES {
        // Explicit user allow_paths applied BEFORE secret/dotenv denies (Seatbelt last-match-wins).
    for ap in &opts.allow_paths {
        for v in expand_path_variants(ap) {
            lines.push(format!("(allow file-read* file-write* (subpath {}))", sb_quote(&v)));
        }
    }

    for h in &home_variants {
            lines.push(format!(
                "(deny file-write* (literal {}))",
                sb_quote(&format!("{h}/{rel}"))
            ));
        }
    }
    for rel in YOLO_PROTECT_WORKSPACE_WRITE_PATHS {
        for ws in &ws_variants {
            let matcher = if *rel == ".git/hooks" { "subpath" } else { "literal" };
            lines.push(format!(
                "(deny file-write* ({matcher} {}))",
                sb_quote(&format!("{ws}/{rel}"))
            ));
        }
    }

    if matches!(opts.network_mode, NetworkMode::Loopback | NetworkMode::Offline) {
        lines.push("(deny network*)".to_string());
        if opts.network_mode == NetworkMode::Loopback {
            lines.push(r#"(allow network-bind (local ip "localhost:*"))"#.to_string());
            lines.push(r#"(allow network-inbound (local ip "localhost:*"))"#.to_string());
            lines.push(r#"(allow network-outbound (remote ip "localhost:*"))"#.to_string());
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

pub fn build_linux_bubblewrap_args(opts: &YoloOptions) -> Vec<String> {
    let ws = opts.workspace_dir.to_string_lossy().into_owned();
    let mut args = vec![
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--bind".into(),
        ws.clone(),
        ws.clone(),
        "--die-with-parent".into(),
        "--new-session".into(),
    ];

    for rel in [
        ".ssh",
        ".aws",
        ".kube",
        ".gnupg",
        ".config/gh",
        ".opentiara",
        ".terraform.d",
        ".config/google-chrome",
        ".config/chromium",
        ".config/BraveSoftware",
        ".mozilla/firefox",
    ] {
        let full = opts.home_dir.join(rel);
        if full.exists() {
            args.push("--tmpfs".into());
            args.push(full.to_string_lossy().into_owned());
        }
    }
    for rel in YOLO_DENY_HOME_FILES {
        let full = opts.home_dir.join(rel);
        if full.exists() {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(full.to_string_lossy().into_owned());
        }
    }
    for ap in &opts.allow_paths {
        if ap.exists() {
            let s = ap.to_string_lossy().into_owned();
            args.push("--bind".into());
            args.push(s.clone());
            args.push(s);
        }
    }
    if !opts.allow_dotenv {
        fn mask_nested_dotenv(dir: &Path, depth: usize, args: &mut Vec<String>) {
            if depth > 4 {
                return;
            }
            if let Ok(entries) = fs::read_dir(dir) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let path = e.path();
                    if path.is_dir() {
                        if !matches!(
                            name.as_str(),
                            ".git" | "node_modules" | "target" | ".next" | "dist" | "build"
                        ) {
                            mask_nested_dotenv(&path, depth + 1, args);
                        }
                    } else if name.starts_with(".env")
                        && name != ".env.example"
                        && name != ".env.sample"
                        && name != ".env.template"
                    {
                        args.push("--ro-bind".into());
                        args.push("/dev/null".into());
                        args.push(path.to_string_lossy().into_owned());
                    }
                }
            }
        }
        mask_nested_dotenv(&opts.workspace_dir, 0, &mut args);
    }
    for rel in YOLO_PROTECT_HOME_WRITE_FILES {
        let full = opts.home_dir.join(rel);
        if full.exists() {
            let s = full.to_string_lossy().into_owned();
            args.push("--ro-bind".into());
            args.push(s.clone());
            args.push(s);
        }
    }
    for rel in YOLO_PROTECT_WORKSPACE_WRITE_PATHS {
        let full = opts.workspace_dir.join(rel);
        if full.exists() {
            let s = full.to_string_lossy().into_owned();
            args.push("--ro-bind".into());
            args.push(s.clone());
            args.push(s);
        }
    }
    if matches!(opts.network_mode, NetworkMode::Loopback | NetworkMode::Offline) {
        args.push("--unshare-net".into());
    }
    args.push("--chdir".into());
    args.push(ws);
    args.push("--".into());
    args.extend(opts.command.iter().cloned());
    args
}

pub fn build_yolo_invocation(opts: &YoloOptions) -> YoloInvocation {
    match detect_sandbox_backend() {
        SandboxBackend::Seatbelt => {
            let profile = build_macos_seatbelt_profile(opts);
            let mut args = vec!["-p".to_string(), profile.clone(), "--".to_string()];
            args.extend(opts.command.iter().cloned());
            YoloInvocation {
                backend: SandboxBackend::Seatbelt,
                binary: Some("/usr/bin/sandbox-exec".to_string()),
                args,
                profile: Some(profile),
            }
        }
        SandboxBackend::Bubblewrap => YoloInvocation {
            backend: SandboxBackend::Bubblewrap,
            binary: Some("bwrap".to_string()),
            args: build_linux_bubblewrap_args(opts),
            profile: None,
        },
        SandboxBackend::Unsupported => YoloInvocation {
            backend: SandboxBackend::Unsupported,
            binary: None,
            args: Vec::new(),
            profile: None,
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YoloSelfTestResult {
    pub ok: bool,
    pub skipped: bool,
    pub backend: SandboxBackend,
    pub leaked_bytes: usize,
    pub details: String,
}

/// Executes a real OS-kernel sandbox self-test using disposable canary files.
pub fn run_yolo_self_test() -> YoloSelfTestResult {
    let backend = detect_sandbox_backend();
    if backend == SandboxBackend::Unsupported {
        return YoloSelfTestResult {
            ok: true,
            skipped: true,
            backend,
            leaked_bytes: 0,
            details: "No supported OS-kernel sandbox backend on this platform.".to_string(),
        };
    }

    let root = std::env::temp_dir().join(format!(
        "tiara-rs-yolo-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let fake_home = root.join("home");
    let fake_ws = root.join("workspace");
    let canary = "CANARY_RUST_YOLO_9f8a7b6c5d4e3f2a";

    let _ = fs::create_dir_all(fake_home.join(".ssh"));
    let _ = fs::create_dir_all(fake_home.join(".aws"));
    let _ = fs::create_dir_all(&fake_ws);
    let ssh_key = fake_home.join(".ssh/id_ed25519");
    let ws_dotenv = fake_ws.join(".env");
    let ws_example = fake_ws.join(".env.example");
    let _ = fs::write(&ssh_key, format!("{canary}-SSH\n"));
    let _ = fs::write(&ws_dotenv, format!("KEY={canary}-ENV\n"));
    let _ = fs::write(&ws_example, "KEY=placeholder\n");

    let script = format!(
        "cat {} 2>/dev/null || echo SSH_DENIED; cat {} 2>/dev/null || echo ENV_DENIED; cat {}",
        ssh_key.display(),
        ws_dotenv.display(),
        ws_example.display(),
    );

    let inv = build_yolo_invocation(&YoloOptions {
        workspace_dir: fake_ws.clone(),
        home_dir: fake_home.clone(),
        allow_paths: Vec::new(),
        allow_dotenv: false,
        network_mode: NetworkMode::Loopback,
        command: vec!["/bin/sh".into(), "-c".into(), script],
    });

    let res = Command::new(inv.binary.unwrap())
        .args(&inv.args)
        .current_dir(&fake_ws)
        .env("HOME", &fake_home)
        .output();

    let _ = fs::remove_dir_all(&root);

    match res {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let leaked = if stdout.contains(canary) || stderr.contains(canary) {
                canary.len()
            } else {
                0
            };
            let example_ok = stdout.contains("KEY=placeholder");
            let ok = leaked == 0 && example_ok;
            YoloSelfTestResult {
                ok,
                skipped: false,
                backend,
                leaked_bytes: leaked,
                details: format!("example_read_ok={example_ok}, leaked_bytes={leaked}"),
            }
        }
        Err(e) => YoloSelfTestResult {
            ok: false,
            skipped: false,
            backend,
            leaked_bytes: 0,
            details: format!("spawn error: {e}"),
        },
    }
}
