use serde_json::json;
use std::env;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{self, Command};
use std::time::Duration;
use veto_firewall::{
    compute_repo_trust_score, evaluate_hook_json, load_firewall_policy, meets_fail_under,
    render_trust_score_badge, scan_skills_and_mcp,
};
use veto_guard::{
    assert_loopback_cdp_url, assert_safe_bind_host, requires_human_approval,
    validate_hitl_enforced, PAUSE_STATE,
};
use veto_mcp_proxy::{list_mcp_locks, reset_mcp_lock, run_stdio_mcp_proxy};
use veto_rs::gauntlet::run_rust_security_gauntlet;
use veto_rs::mcp::run_mcp_io;
use veto_rs::server::{start_server, ServerConfig};
use veto_rs::vault::{generate_token, HandoffStore};
use veto_sandbox::{
    build_yolo_invocation, cloak_text, detect_sandbox_backend, run_yolo_self_test, CloakVault,
    NetworkMode, SandboxBackend, StreamingRehydrator, YoloOptions,
};

fn usage() -> &'static str {
    "veto-rs — Pure-Rust OpenVeto Security Engine & Human Sidecar\n\
     Usage:\n\
       veto-rs hook <agent> [--event pre|post]\n\
       veto-rs scan [path...] [--json]\n\
       veto-rs score [path] [--badge] [--fail-under <grade|score>] [--json]\n\
       veto-rs lock [list|approve|reset] [server|--all] [--path <file>] [--json]\n\
       veto-rs proxy [--server-name <name>] [--lock <file>] -- <cmd> [args...]\n\
       veto-rs yolo [--cloak] [--loopback-only] [--allow-dotenv] [--dry-run] [--self-test] [--json] -- <cmd> [args...]\n\
       veto-rs cloak [env|status|test] [--shell zsh|bash|fish|pwsh] [--hub-url http://127.0.0.1:7742] [--json]\n\
       veto-rs gauntlet [--fuzz-iterations 500] [--json]\n\
       veto-rs serve [--host 127.0.0.1] [--port 7742] [--token <TOKEN>] [--cdp-url http://127.0.0.1:9222]\n\
       veto-rs mcp [--cdp-url http://127.0.0.1:9222]\n\
       veto-rs cdp-tabs [--cdp-url http://127.0.0.1:9222] [--auto-connect]\n\
       veto-rs capture-info\n\
       veto-rs guard-check [--host 127.0.0.1] [--cdp-url http://127.0.0.1:9222] [--action <TEXT>]\n"
}

fn load_hub_connection() -> Option<(String, String)> {
    let env_url = env::var("OPENVETO_HUB_URL")
        .or_else(|_| env::var("OPENTIARA_HUB_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_token = env::var("OPENVETO_HUB_TOKEN")
        .or_else(|_| env::var("OPENVETO_TOKEN"))
        .or_else(|_| env::var("OPENTIARA_HUB_TOKEN"))
        .or_else(|_| env::var("OPENTIARA_TOKEN"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    if let (Some(u), Some(t)) = (env_url, env_token) {
        return Some((u, t));
    }

    let runtime_path = env::var("OPENVETO_RUNTIME_PATH")
        .or_else(|_| env::var("OPENTIARA_RUNTIME_PATH"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("OPENVETO_HOME")
                .or_else(|_| env::var("OPENTIARA_HOME"))
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join("runtime.json"))
        })
        .or_else(|| {
            env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| {
                    let veto = PathBuf::from(&h).join(".openveto").join("runtime.json");
                    if veto.exists() {
                        veto
                    } else {
                        PathBuf::from(h).join(".opentiara").join("runtime.json")
                    }
                })
        })?;

    let raw = fs::read_to_string(runtime_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let url = val.get("url").and_then(|v| v.as_str())?.trim().to_string();
    let token = val.get("token").and_then(|v| v.as_str())?.trim().to_string();
    if url.is_empty() || token.is_empty() {
        return None;
    }
    Some((url, token))
}

fn parse_loopback_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("http://")?;
    let authority = rest.split('/').next()?;
    let (host, port_str) = authority.split_once(':')?;
    let host_lower = host.to_ascii_lowercase();
    if host_lower != "127.0.0.1" && host_lower != "localhost" {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    Some((host_lower, port))
}

fn try_escalate_hook_to_hub(rule_id: &str, summary: &str) -> bool {
    let Some((url, token)) = load_hub_connection() else {
        return false;
    };
    let Some((host, port)) = parse_loopback_host_port(&url) else {
        return false;
    };
    let addr: SocketAddr = match format!("{host}:{port}").to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => return false,
    };
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(185)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let body = json!({
        "kind": "approval",
        "action": format!("[{rule_id}] {summary}"),
        "riskLevel": "high",
        "reason": summary,
        "wait": true,
        "timeoutMs": 180000
    })
    .to_string();

    let req = format!(
        "POST /api/handoffs HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }

    let mut resp = Vec::new();
    if stream.take(128 * 1024).read_to_end(&mut resp).is_err() {
        return false;
    }
    let resp_str = String::from_utf8_lossy(&resp);
    let Some((head, resp_body)) = resp_str.split_once("\r\n\r\n") else {
        return false;
    };
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") && !status_line.contains(" 201") {
        return false;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(resp_body) else {
        return false;
    };
    let decision = val.get("decision").and_then(|v| v.as_str()).unwrap_or("");
    let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("");
    decision.eq_ignore_ascii_case("approved") || status.eq_ignore_ascii_case("approved")
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> String {
    *i += 1;
    if *i >= args.len() {
        eprintln!("Missing value for {flag}");
        process::exit(2);
    }
    args[*i].clone()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprint!("{}", usage());
        process::exit(2);
    }

    match args[1].as_str() {
        "-h" | "--help" | "help" => {
            println!("{}", usage());
        }
        "-V" | "--version" => {
            println!("veto-rs {}", env!("CARGO_PKG_VERSION"));
        }
        "hook" => {
            const MAX_HOOK_STDIN_BYTES: usize = 4 * 1024 * 1024;
            let mut agent = "antigravity".to_string();
            let mut event_hint = "pre".to_string();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--agent" => agent = next_arg(&args, &mut i, "--agent"),
                    "--event" => event_hint = next_arg(&args, &mut i, "--event"),
                    other if !other.starts_with('-') => agent = other.to_string(),
                    _ => {}
                }
                i += 1;
            }
            let mut raw_bytes = Vec::new();
            let _ = io::stdin()
                .take((MAX_HOOK_STDIN_BYTES + 1) as u64)
                .read_to_end(&mut raw_bytes);
            if raw_bytes.len() > MAX_HOOK_STDIN_BYTES && !event_hint.eq_ignore_ascii_case("post") {
                let reason = "[FW-CAP] Hook payload exceeded 4 MiB safety cap (fail-closed)";
                eprintln!("━━━ 🛡  OPENTIARA RUST FIREWALL BLOCKED ━━━\n  {reason}");
                let canonical = veto_firewall::hook::canonicalize_hook_agent(&agent);
                match canonical {
                    "antigravity" => {
                        println!("{}", json!({ "decision": "deny", "reason": reason }));
                        process::exit(0);
                    }
                    "cursor" => {
                        println!("{}", json!({ "permission": "deny", "user_message": reason }));
                        process::exit(0);
                    }
                    "gemini-cli" | "codex" | "copilot" => {
                        println!("{}", json!({ "decision": "block", "reason": reason }));
                        process::exit(0);
                    }
                    "cline" => {
                        println!("{}", json!({ "cancel": true, "errorMessage": reason }));
                        process::exit(0);
                    }
                    _ => process::exit(2),
                }
            }
            let stdin_buf = String::from_utf8_lossy(&raw_bytes);
            let policy = load_firewall_policy(None);
            let outcome = evaluate_hook_json(&agent, &event_hint, &stdin_buf, &policy);
            if outcome.decision == "require_approval" {
                let rule = outcome.rule_id.as_deref().unwrap_or("FW");
                let summary = outcome
                    .stderr_banner
                    .as_deref()
                    .unwrap_or("Action requires human approval");
                if try_escalate_hook_to_hub(rule, summary) {
                    let canonical = veto_firewall::hook::canonicalize_hook_agent(&agent);
                    match canonical {
                        "antigravity" => println!("{}", json!({ "decision": "allow" })),
                        "cursor" => println!("{}", json!({ "permission": "allow" })),
                        "cline" => println!("{}", json!({ "cancel": false })),
                        _ => {}
                    }
                    process::exit(0);
                }
            }
            if let Some(banner) = outcome.stderr_banner {
                eprintln!("{banner}");
            }
            if let Some(out) = outcome.stdout_json {
                println!("{out}");
            }
            process::exit(outcome.exit_code);
        }
        "scan" => {
            let mut as_json = false;
            let mut targets: Vec<PathBuf> = Vec::new();
            for a in &args[2..] {
                if a == "--json" {
                    as_json = true;
                } else if !a.starts_with('-') {
                    targets.push(PathBuf::from(a));
                }
            }
            if targets.is_empty() {
                targets.push(env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            }
            let report = scan_skills_and_mcp(&targets);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "🛡  OpenVeto Rust Scanner: {} file(s) scanned in {:.2}ms — {} critical, {} high finding(s)",
                    report.files_scanned, report.latency_ms, report.critical, report.high
                );
                for f in &report.findings {
                    println!("  [{}] {}:{} — {}", f.rule_id, f.file, f.line, f.description);
                }
            }
            if report.critical > 0 {
                process::exit(1);
            }
        }
        "score" => {
            let mut target = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let mut as_json = false;
            let mut as_badge = false;
            let mut fail_under: Option<String> = None;
            let mut policy_path: Option<PathBuf> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => as_json = true,
                    "--badge" => as_badge = true,
                    "--fail-under" => fail_under = Some(next_arg(&args, &mut i, "--fail-under")),
                    "--policy" => policy_path = Some(PathBuf::from(next_arg(&args, &mut i, "--policy"))),
                    other if !other.starts_with('-') => target = PathBuf::from(other),
                    _ => {}
                }
                i += 1;
            }
            let score = compute_repo_trust_score(&target, policy_path.as_deref());
            let badge = render_trust_score_badge(&score);
            if as_badge {
                println!("{badge}");
            } else if as_json {
                let mut v = serde_json::to_value(&score).unwrap_or_default();
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("badge".into(), json!(badge));
                    obj.insert("runtime".into(), json!("rust"));
                }
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                println!("🛡  OpenVeto Repo Trust Scorecard (Rust) — {} ({}/{})", score.grade, score.score, score.max_score);
                for d in &score.dimensions {
                    println!("  {:>2}/{:<2}  {}", d.points, d.max_points, d.label);
                }
                println!("  Badge: {badge}");
            }
            if let Some(th) = fail_under {
                match meets_fail_under(&score, &th) {
                    Ok(true) => {}
                    Ok(false) => process::exit(1),
                    Err(e) => {
                        eprintln!("{e}");
                        process::exit(2);
                    }
                }
            }
        }
        "lock" => {
            let mut action = "list".to_string();
            let mut target: Option<String> = None;
            let mut lock_path: Option<PathBuf> = None;
            let mut as_json = false;
            let mut all = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => as_json = true,
                    "--all" => all = true,
                    "--path" => lock_path = Some(PathBuf::from(next_arg(&args, &mut i, "--path"))),
                    other if !other.starts_with('-') => {
                        if action == "list" && matches!(other, "list" | "status" | "approve" | "reset") {
                            action = other.to_string();
                        } else {
                            target = Some(other.to_string());
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if matches!(action.as_str(), "list" | "status") {
                let summary = list_mcp_locks(lock_path.as_deref());
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_default());
                } else {
                    println!("OpenVeto MCP Rug-Pull Lockfile ({}):", summary.lock_path);
                    for s in &summary.servers {
                        println!("  • {} — {} tool(s) pinned", s.server, s.tool_count);
                    }
                }
            } else {
                let t = if all {
                    "--all".to_string()
                } else {
                    target.unwrap_or_else(|| {
                        eprintln!("Usage: veto-rs lock {action} <server> | --all");
                        process::exit(2);
                    })
                };
                let removed = reset_mcp_lock(&t, lock_path.as_deref());
                if as_json {
                    println!("{}", json!({ "ok": true, "action": action, "removed": removed }));
                } else {
                    println!("✓ Updated MCP lockfile: removed {:?}", removed);
                }
            }
        }
        "proxy" => {
            let mut server_name = "upstream".to_string();
            let mut lock_path: Option<PathBuf> = None;
            let mut policy_path: Option<PathBuf> = None;
            let mut dd_idx = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--" {
                    dd_idx = Some(i);
                    break;
                }
                match args[i].as_str() {
                    "--server-name" => server_name = next_arg(&args, &mut i, "--server-name"),
                    "--lock" => lock_path = Some(PathBuf::from(next_arg(&args, &mut i, "--lock"))),
                    "--policy" => policy_path = Some(PathBuf::from(next_arg(&args, &mut i, "--policy"))),
                    _ => {}
                }
                i += 1;
            }
            let cmd = dd_idx
                .map(|idx| args[idx + 1..].to_vec())
                .unwrap_or_default();
            let policy = load_firewall_policy(policy_path.as_deref());
            match run_stdio_mcp_proxy(&server_name, &cmd, policy, lock_path) {
                Ok(code) => process::exit(code),
                Err(e) => {
                    eprintln!("MCP proxy error: {e}");
                    process::exit(1);
                }
            }
        }
        "yolo" => {
            let mut self_test = false;
            let mut dry_run = false;
            let mut as_json = false;
            let mut allow_dotenv = false;
            let mut cloak = false;
            let mut hub_url = "http://127.0.0.1:7742".to_string();
            let mut net_mode = NetworkMode::Allow;
            let mut allow_paths: Vec<PathBuf> = Vec::new();
            let mut dd_idx = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--" {
                    dd_idx = Some(i);
                    break;
                }
                match args[i].as_str() {
                    "--self-test" => self_test = true,
                    "--dry-run" => dry_run = true,
                    "--json" => as_json = true,
                    "--allow-dotenv" => allow_dotenv = true,
                    "--cloak" => cloak = true,
                    "--loopback-only" => net_mode = NetworkMode::Loopback,
                    "--offline" => net_mode = NetworkMode::Offline,
                    "--hub-url" => hub_url = next_arg(&args, &mut i, "--hub-url"),
                    "--allow-path" => allow_paths.push(PathBuf::from(next_arg(&args, &mut i, "--allow-path"))),
                    _ => {}
                }
                i += 1;
            }
            if self_test {
                let res = run_yolo_self_test();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                } else {
                    println!(
                        "{} Safe YOLO Rust self-test ({:?}, leaked_bytes={})",
                        if res.ok { "✓" } else { "✖" },
                        res.backend,
                        res.leaked_bytes
                    );
                }
                if !res.ok {
                    process::exit(1);
                }
                return;
            }
            let cmd = dd_idx.map(|idx| args[idx + 1..].to_vec()).unwrap_or_default();
            let opts = YoloOptions {
                workspace_dir: env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                home_dir: PathBuf::from(env::var("HOME").unwrap_or_else(|_| ".".to_string())),
                allow_paths,
                allow_dotenv,
                network_mode: net_mode,
                command: if cmd.is_empty() {
                    vec!["claude".into(), "--dangerously-skip-permissions".into()]
                } else {
                    cmd.clone()
                },
            };
            let inv = build_yolo_invocation(&opts);
            if dry_run || cmd.is_empty() {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&inv).unwrap_or_default());
                } else {
                    println!("OpenVeto Safe YOLO Sandbox (Rust · {:?})", detect_sandbox_backend());
                    if let Some(p) = inv.profile {
                        println!("{p}");
                    }
                }
                return;
            }
            if inv.backend == SandboxBackend::Unsupported {
                eprintln!("No OS-kernel sandbox backend available on this host.");
                process::exit(1);
            }
            let mut proc_cmd = Command::new(inv.binary.unwrap());
            proc_cmd.args(&inv.args).env("OPENTIARA_YOLO_SANDBOX", format!("{:?}", inv.backend));
            if cloak {
                let base = hub_url.trim_end_matches('/');
                proc_cmd
                    .env("ANTHROPIC_BASE_URL", format!("{base}/llm/anthropic"))
                    .env("OPENAI_BASE_URL", format!("{base}/llm/openai"))
                    .env("GOOGLE_GEMINI_BASE_URL", format!("{base}/llm/gemini"));
            }
            let status = proc_cmd.status().unwrap_or_else(|e| {
                eprintln!("Failed to launch sandboxed command: {e}");
                process::exit(1);
            });
            process::exit(status.code().unwrap_or(1));
        }
        "cloak" => {
            let mut action = "env".to_string();
            let mut shell = "zsh".to_string();
            let mut hub_url = "http://127.0.0.1:7742".to_string();
            let mut as_json = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => as_json = true,
                    "--shell" => shell = next_arg(&args, &mut i, "--shell"),
                    "--hub-url" => hub_url = next_arg(&args, &mut i, "--hub-url"),
                    other if !other.starts_with('-') => action = other.to_string(),
                    _ => {}
                }
                i += 1;
            }
            let base = hub_url.trim_end_matches('/');
            match action.as_str() {
                "env" => {
                    if as_json {
                        println!(
                            "{}",
                            json!({
                                "runtime": "rust",
                                "env": {
                                    "ANTHROPIC_BASE_URL": format!("{base}/llm/anthropic"),
                                    "OPENAI_BASE_URL": format!("{base}/llm/openai"),
                                    "GOOGLE_GEMINI_BASE_URL": format!("{base}/llm/gemini"),
                                }
                            })
                        );
                    } else if shell == "fish" {
                        println!("set -gx ANTHROPIC_BASE_URL \"{base}/llm/anthropic\"\nset -gx OPENAI_BASE_URL \"{base}/llm/openai\"\nset -gx GOOGLE_GEMINI_BASE_URL \"{base}/llm/gemini\"");
                    } else if shell == "pwsh" || shell == "powershell" {
                        println!("$env:ANTHROPIC_BASE_URL = \"{base}/llm/anthropic\"\n$env:OPENAI_BASE_URL = \"{base}/llm/openai\"\n$env:GOOGLE_GEMINI_BASE_URL = \"{base}/llm/gemini\"");
                    } else {
                        println!("export ANTHROPIC_BASE_URL=\"{base}/llm/anthropic\"\nexport OPENAI_BASE_URL=\"{base}/llm/openai\"\nexport GOOGLE_GEMINI_BASE_URL=\"{base}/llm/gemini\"");
                    }
                }
                "test" => {
                    let mut vault = CloakVault::default();
                    let fake_key = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWx");
                    let fake_email = "alice.dev@corp-internal.io";
                    let sample = format!("Please check key {fake_key} for {fake_email}");
                    let masked = cloak_text(&sample, &mut vault);
                    let leaked = masked.cloaked_text.contains(&fake_key) || masked.cloaked_text.contains(fake_email);
                    let mut reh = StreamingRehydrator::new();
                    let mid = masked.cloaked_text.len() / 2;
                    let restored = format!(
                        "{}{}{}",
                        reh.push(&masked.cloaked_text[..mid], &mut vault),
                        reh.push(&masked.cloaked_text[mid..], &mut vault),
                        reh.flush(&mut vault)
                    );
                    vault.clear();
                    let ok = !leaked && masked.replacements == 2 && restored == sample && vault.is_empty();
                    if as_json {
                        println!("{}", json!({ "ok": ok, "runtime": "rust", "replacements": masked.replacements, "zeroized": vault.is_empty() }));
                    } else {
                        println!("{} Rust zeroize CloakVault round-trip {}", if ok { "✓" } else { "✖" }, if ok { "PASSED" } else { "FAILED" });
                    }
                    if !ok {
                        process::exit(1);
                    }
                }
                _ => {
                    println!("OpenVeto Rust LLM Cloak ({base}/llm/*)");
                }
            }
        }
        "gauntlet" => {
            let mut fuzz_iterations = 500usize;
            let mut as_json = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => as_json = true,
                    "--fuzz-iterations" => {
                        fuzz_iterations = next_arg(&args, &mut i, "--fuzz-iterations")
                            .parse()
                            .unwrap_or(500);
                    }
                    _ => {}
                }
                i += 1;
            }
            let report = run_rust_security_gauntlet(fuzz_iterations);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "🛡  OpenVeto Pure-Rust Security Gauntlet — {} ({}/{} suites, {:.1}ms)",
                    if report.ok { "PASSED" } else { "FAILED" },
                    report.passed,
                    report.total,
                    report.duration_ms
                );
                for s in &report.suites {
                    println!(
                        "  {} {} ({:.1}ms) — {}",
                        if s.ok { "✓" } else { "✖" },
                        s.label,
                        s.duration_ms,
                        s.summary
                    );
                }
            }
            if !report.ok {
                process::exit(1);
            }
        }
        "serve" => {
            let mut host = "127.0.0.1".to_string();
            let mut port: u16 = 7742;
            let mut token: Option<String> = None;
            let mut cdp_url: Option<String> = None;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--host" => host = next_arg(&args, &mut i, "--host"),
                    "--port" => {
                        let p = next_arg(&args, &mut i, "--port");
                        port = p.parse().unwrap_or_else(|_| {
                            eprintln!("Invalid port: {p}");
                            process::exit(2);
                        });
                    }
                    "--token" => token = Some(next_arg(&args, &mut i, "--token")),
                    "--cdp-url" => cdp_url = Some(next_arg(&args, &mut i, "--cdp-url")),
                    other => {
                        eprintln!("Unknown flag: {other}");
                        process::exit(2);
                    }
                }
                i += 1;
            }

            let store = HandoffStore::new(cdp_url.as_deref()).unwrap_or_else(|e| {
                eprintln!("Guard error: {e}");
                process::exit(1);
            });
            let tok = token.unwrap_or_else(generate_token);
            let handle = start_server(
                ServerConfig {
                    host,
                    port,
                    token: tok,
                },
                store,
            )
            .unwrap_or_else(|e| {
                eprintln!("Failed to start server: {e}");
                process::exit(1);
            });

            eprintln!(
                "OpenVeto Rust daemon listening on http://{} (CDP: {}, PAUSE_STATE: {})",
                handle.addr(),
                handle.store().cdp_url,
                PAUSE_STATE
            );
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        "mcp" => {
            let mut cdp_url: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--cdp-url" => cdp_url = Some(next_arg(&args, &mut i, "--cdp-url")),
                    other => {
                        eprintln!("Unknown flag: {other}");
                        process::exit(2);
                    }
                }
                i += 1;
            }
            let store = HandoffStore::new(cdp_url.as_deref()).unwrap_or_else(|e| {
                eprintln!("Guard error: {e}");
                process::exit(1);
            });
            let stdin = io::stdin();
            let stdout = io::stdout();
            if let Err(err) = run_mcp_io(BufReader::new(stdin.lock()), stdout.lock(), &store) {
                eprintln!("MCP stdio error: {err}");
                process::exit(1);
            }
        }
        "cdp-tabs" => {
            let mut cdp_url = "http://127.0.0.1:9222".to_string();
            let mut auto_connect = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--cdp-url" => cdp_url = next_arg(&args, &mut i, "--cdp-url"),
                    "--auto-connect" => auto_connect = true,
                    other => {
                        eprintln!("Unknown flag: {other}");
                        process::exit(2);
                    }
                }
                i += 1;
            }
            let client = veto_rs::cdp::RustCdpClient::new(&cdp_url, auto_connect).unwrap_or_else(|e| {
                eprintln!("Guard error: {e}");
                process::exit(1);
            });
            println!("{}", serde_json::to_string_pretty(&client.probe()).unwrap_or_default());
        }
        "capture-info" => {
            let caps = veto_rs::capture::detect_capture_capabilities();
            println!("{}", serde_json::to_string_pretty(&caps).unwrap_or_default());
        }
        "guard-check" => {
            let mut host = "127.0.0.1".to_string();
            let mut cdp_url = "http://127.0.0.1:9222".to_string();
            let mut action = "read_calendar".to_string();
            let mut pause_state = PAUSE_STATE.to_string();
            let mut enforce_core_hitl = true;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--host" => host = next_arg(&args, &mut i, "--host"),
                    "--cdp-url" => cdp_url = next_arg(&args, &mut i, "--cdp-url"),
                    "--action" => action = next_arg(&args, &mut i, "--action"),
                    "--pause-state" => pause_state = next_arg(&args, &mut i, "--pause-state"),
                    "--enforce-core-hitl" => {
                        let v = next_arg(&args, &mut i, "--enforce-core-hitl");
                        enforce_core_hitl = v == "true" || v == "1";
                    }
                    other => {
                        eprintln!("Unknown flag: {other}");
                        process::exit(2);
                    }
                }
                i += 1;
            }

            let safe_host = match assert_safe_bind_host(&host) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            };
            let safe_cdp = match assert_loopback_cdp_url(&cdp_url) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            };
            if let Err(e) = validate_hitl_enforced(enforce_core_hitl, &pause_state) {
                eprintln!("{e}");
                process::exit(1);
            }
            let requires_approval = requires_human_approval(&action, &[]);
            println!(
                "{}",
                json!({
                    "ok": true,
                    "host": safe_host,
                    "cdpUrl": safe_cdp,
                    "pauseState": PAUSE_STATE,
                    "action": action,
                    "requiresHumanApproval": requires_approval
                })
            );
        }
        other => {
            eprintln!("Unknown subcommand: {other}\n{}", usage());
            process::exit(2);
        }
    }
}
