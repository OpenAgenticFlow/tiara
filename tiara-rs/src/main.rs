use serde_json::json;
use std::env;
use std::io::{self, BufReader};
use std::process;
use std::time::Duration;
use tiara_guard::{
    assert_loopback_cdp_url, assert_safe_bind_host, requires_human_approval,
    validate_hitl_enforced, PAUSE_STATE,
};
use tiara_rs::mcp::run_mcp_io;
use tiara_rs::server::{start_server, ServerConfig};
use tiara_rs::vault::{generate_token, HandoffStore};

fn usage() -> &'static str {
    "tiara-rs 0.4.1 — Pure-Rust OpenTiara Human Sidecar\n\
     Usage:\n\
       tiara-rs serve [--host 127.0.0.1] [--port 7742] [--token <TOKEN>] [--cdp-url http://127.0.0.1:9222]\n\
       tiara-rs mcp [--cdp-url http://127.0.0.1:9222]\n\
       tiara-rs cdp-tabs [--cdp-url http://127.0.0.1:9222] [--auto-connect]\n\
       tiara-rs capture-info\n\
       tiara-rs guard-check [--host 127.0.0.1] [--cdp-url http://127.0.0.1:9222] [--action <TEXT>] [--pause-state PAUSED_FOR_HUMAN] [--enforce-core-hitl true]\n"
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
            println!("tiara-rs {}", env!("CARGO_PKG_VERSION"));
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
                "OpenTiara Rust daemon listening on http://{} (CDP: {}, PAUSE_STATE: {})",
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
            let client = tiara_rs::cdp::RustCdpClient::new(&cdp_url, auto_connect).unwrap_or_else(|e| {
                eprintln!("Guard error: {e}");
                process::exit(1);
            });
            println!("{}", serde_json::to_string_pretty(&client.probe()).unwrap_or_default());
        }
        "capture-info" => {
            let caps = tiara_rs::capture::detect_capture_capabilities();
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
