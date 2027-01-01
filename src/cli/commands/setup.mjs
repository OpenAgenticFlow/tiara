/** `opentiara setup` — zero-touch interactive onboarding, shield install and demo. */
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { saveConfig } from "../../core/config.mjs";
import {
  configureAgentMcp,
  detectInstalledAgents,
  installAgentShield,
  installClaudeCodeShield,
  installOpenClawShield,
  isEphemeralNpxPath,
  openInDefaultBrowser,
  wrapAgentMcpConfigs,
} from "../../core/onboarding.mjs";
import { scanSkillsAndMcp } from "../../firewall/scanner.mjs";
import { runSafeOnboardingDemo } from "../../firewall/demo.mjs";
import { DEFAULT_POLICY_PATH, updatePolicyFirewall } from "../../core/policy.mjs";
import { installService } from "../../core/service.mjs";
import { buildMacOsMenuBarApp, installMacOsMenuBarLoginItem, startMacOsMenuBar } from "../../../desktop/macos-menubar/index.mjs";
import { REPO_ROOT, DEFAULT_RUNTIME_PATH, probeRunningHub } from "../shared.mjs";
import { bootHub } from "../hub.mjs";

export async function askYesNo(rl, promptText, defaultYes = true) {
  if (!rl) return defaultYes;
  const suffix = defaultYes ? " [Y/n] " : " [y/N] ";
  const answer = (await rl.question(`${promptText}${suffix}`)).trim().toLowerCase();
  if (!answer) return defaultYes;
  return answer === "y" || answer === "yes";
}


export async function cmdSetup(opts) {
  const dryRun = Boolean(opts["dry-run"]);
  const jsonMode = Boolean(opts.json);
  const mobileMode = Boolean(opts.mobile || opts.foreground);
  const interactive = !opts.yes && !jsonMode && !dryRun && Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const rl = interactive
    ? readline.createInterface({ input: process.stdin, output: process.stdout })
    : null;
  const log = (msg) => {
    if (!jsonMode) console.log(msg);
  };

  const cliPath = fileURLToPath(import.meta.url);
  const hookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "pre-tool-use-hook.mjs");
  const postHookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "post-tool-use-hook.mjs");
  const openclawPluginPath = path.join(REPO_ROOT, "integrations", "openclaw", "opentiara-firewall-plugin.mjs");
  const universalHookPath = path.join(REPO_ROOT, "integrations", "universal", "hook.mjs");
  const multiAgentIds = ["antigravity", "codex", "gemini-cli", "cursor", "windsurf", "vscode", "cline"];
  const mode = String(opts.mode || "smart").toLowerCase();
  const host = String(opts.host || process.env.OPENTIARA_HOST || "127.0.0.1");
  const port = Number(opts.port ?? process.env.OPENTIARA_PORT ?? 7742);
  const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || "http://127.0.0.1:9222");
  const imessageOtp = Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1");
  const keepAwake = Boolean(opts["keep-awake"] || process.env.OPENTIARA_KEEP_AWAKE === "1");
  const launchChrome = Boolean(opts["launch-chrome"]);
  const ephemeralNpx = isEphemeralNpxPath(cliPath);

  const summary = {
    ok: true,
    dryRun,
    ephemeralNpx,
    scan: null,
    detectedAgents: [],
    shield: { claudeCode: null, openclaw: null, agents: {}, wrappedMcpCount: 0 },
    mcpConfigured: [],
    policy: null,
    service: null,
    hub: { running: false, baseUrl: `http://${host}:${port}` },
    menubar: null,
    consoleOpened: false,
    demo: null,
  };

  log(`\n🛡  OpenTiara — Zero-Touch Desktop Setup${dryRun ? " (dry-run)" : ""}`);
  log("   Clear approvals for AI agents · State-bound Approval · Signed Receipts · Fast Local Tripwire\n");

  let selectedTunnel = opts.tunnel ? String(opts.tunnel) : null;
  let runDemo = Boolean(opts.demo);

  try {
    // Step 1/5: Pre-Flight Risk Audit (read-only)
    log("Step 1/5 · Pre-Flight Risk Audit (`opentiara scan`)");
    const scanReport = scanSkillsAndMcp({ includeDefaults: true });
    summary.scan = {
      filesScanned: scanReport.filesScanned,
      critical: scanReport.summary.critical,
      high: scanReport.summary.high,
      info: scanReport.summary.info,
      totalFindings: scanReport.summary.total,
      findings: scanReport.findings.slice(0, 50).map((f) => ({
        file: f.file,
        line: f.line,
        ruleId: f.ruleId,
        category: f.category,
        severity: f.severity,
        reason: f.reason,
      })),
    };
    log(
      `  ✓ Scanned ${scanReport.filesScanned} file(s): ${scanReport.summary.critical} critical, ${scanReport.summary.high} high, ${scanReport.summary.info} info finding(s).`,
    );

    // Step 2/5: Universal Firewall Shield + MCP Registration across all detected AI agents
    log("\nStep 2/5 · Universal Firewall Shield & MCP Registration");
    const agents = detectInstalledAgents();
    const detected = agents.filter((a) => a.detected);
    const detectedMap = new Map(agents.map((a) => [a.id, a.detected]));
    summary.detectedAgents = detected.map((a) => a.id);

    const shouldArmClaude = detectedMap.get("claude-code") || fs.existsSync(path.join(os.homedir(), ".claude"));
    if (shouldArmClaude) {
      summary.shield.claudeCode = installClaudeCodeShield({
        hookScriptPath,
        postHookScriptPath,
        dryRun,
      });
      log(
        `  ✓ Claude Code Pre+Post Shield: ${dryRun ? "would configure" : summary.shield.claudeCode.alreadyConfigured ? "already active" : "installed"} (${summary.shield.claudeCode.settingsPath})`,
      );
    }

    if (detectedMap.get("openclaw") || fs.existsSync(path.join(os.homedir(), ".openclaw"))) {
      summary.shield.openclaw = installOpenClawShield({ pluginPath: openclawPluginPath, dryRun });
      log(`  ✓ OpenClaw Firewall Plugin: ${dryRun ? "would configure" : "active"}`);
    }

    for (const id of multiAgentIds) {
      if (detectedMap.get(id)) {
        const res = installAgentShield(id, { universalHookPath, dryRun });
        summary.shield.agents[id] = res;
        log(`  ✓ ${id} Firewall Hook: ${dryRun ? "would configure" : res.alreadyConfigured ? "already active" : "installed"} (${res.configPath})`);
      }
    }

    const wrapRes = wrapAgentMcpConfigs({ dryRun });
    summary.shield.wrappedMcpCount = wrapRes.wrapped.length;
    if (wrapRes.wrapped.length > 0) {
      log(`  ✓ Wrapped ${wrapRes.wrapped.length} third-party MCP server(s) with opentiara proxy${dryRun ? " (dry-run)" : ""}.`);
    }

    for (const agent of detected) {
      if (dryRun) {
        summary.mcpConfigured.push({ id: agent.id, name: agent.name, dryRun: true });
        log(`  • Would register OpenTiara MCP in ${agent.name}`);
      } else {
        try {
          const res = configureAgentMcp(agent.id);
          summary.mcpConfigured.push({
            id: agent.id,
            name: agent.name,
            alreadyConfigured: Boolean(res.alreadyConfigured),
            configPath: res.configPath,
          });
          log(
            `  ✓ ${agent.name} MCP: ${res.alreadyConfigured ? "already configured" : `configured (${res.configPath})`}`,
          );
        } catch (err) {
          summary.mcpConfigured.push({ id: agent.id, name: agent.name, error: err.message });
          log(`  ! ${agent.name} MCP skipped: ${err.message}`);
        }
      }
    }
    if (detected.length === 0) {
      log("  • No AI agent config directories detected yet. Run `npx -y opentiara shield --all` after installing an agent.");
    }

    if (!dryRun) {
      summary.policy = updatePolicyFirewall({
        filePath: opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH,
        mode,
        enabled: true,
      });
      log(`  ✓ Firewall Policy: mode=${summary.policy.firewall.mode}, enabled=true (${summary.policy.filePath})`);
    } else {
      summary.policy = { dryRun: true, mode, filePath: opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH };
      log(`  • Would ensure policy.yaml (mode=${mode}, enabled=true)`);
    }

    // Step 3/5: Local Background Hub Daemon
    log("\nStep 3/5 · Local Background Hub Daemon");
    if (!dryRun) {
      saveConfig({
        host,
        port,
        cdpUrl,
        autoConnect: true,
        launchChrome,
        tunnel: selectedTunnel || "none",
        imessageOtp,
        keepAwake,
        persistentPair: true,
      });
    }

    if (opts["no-service"]) {
      summary.service = { skipped: true };
      log("  • Skipped background Hub service (--no-service).");
    } else if (dryRun) {
      summary.service = installService({ cliPath, dryRun: true });
      log(`  • Would install background service: ${summary.service.servicePath}`);
    } else if (!mobileMode) {
      try {
        summary.service = installService({ cliPath, dryRun: false });
        log(
          `  ✓ Background Hub service installed (${summary.service.servicePath})${summary.service.loaded ? " & loaded" : ""}.`,
        );
      } catch (err) {
        summary.service = { installed: false, error: err.message };
        log(`  ! Background service registration skipped: ${err.message}`);
      }

      // Ensure Hub is actually reachable right now
      let liveRuntime = await probeRunningHub(DEFAULT_RUNTIME_PATH);
      if (!liveRuntime) {
        for (let i = 0; i < 6; i += 1) {
          await new Promise((r) => setTimeout(r, 250));
          liveRuntime = await probeRunningHub(DEFAULT_RUNTIME_PATH);
          if (liveRuntime) break;
        }
      }
      if (!liveRuntime) {
        try {
          const child = spawn(
            process.execPath,
            [cliPath, "start", "--persistent-pair", "--no-qr", "--host", host, "--port", String(port)],
            { detached: true, stdio: "ignore", shell: false },
          );
          child.unref?.();
          for (let i = 0; i < 10; i += 1) {
            await new Promise((r) => setTimeout(r, 250));
            liveRuntime = await probeRunningHub(DEFAULT_RUNTIME_PATH);
            if (liveRuntime) break;
          }
        } catch {
          // best effort
        }
      }
      if (liveRuntime) {
        summary.hub = { running: true, baseUrl: liveRuntime.baseUrl, pid: liveRuntime.pid ?? null };
        log(`  ✓ Local Hub LIVE at ${liveRuntime.baseUrl} (0 public ports).`);
      } else {
        log(`  • Local Hub will start automatically on next MCP call or via \`opentiara start\`.`);
      }
    }

    // Step 4/5: Native macOS Menu Bar + 1-Click Desktop Console
    log("\nStep 4/5 · Native Desktop Menu Bar & 1-Click Console");
    if (process.platform === "darwin" && !opts["no-menubar"]) {
      if (dryRun) {
        const b = buildMacOsMenuBarApp({ dryRun: true });
        const li = installMacOsMenuBarLoginItem({ cliPath, dryRun: true });
        summary.menubar = { dryRun: true, appPath: b.appPath, launchAgentPath: li.launchAgentPath };
        log(`  • Would build & launch macOS Menu Bar app (${b.appPath}) + Login Item.`);
      } else {
        try {
          const li = installMacOsMenuBarLoginItem({ cliPath });
          const started = startMacOsMenuBar({ cliPath });
          summary.menubar = {
            installed: li.installed,
            loaded: li.loaded,
            started: started.started,
            alreadyRunning: started.alreadyRunning,
            pid: started.pid,
            appPath: started.appPath,
          };
          log(
            `  ✓ macOS Menu Bar Shield ${started.alreadyRunning ? "already running" : "LAUNCHED"} in top-right status bar${started.pid ? ` (pid ${started.pid})` : ""} + Login Item installed.`,
          );
        } catch (err) {
          summary.menubar = { installed: false, error: err.message };
          log(`  ! macOS Menu Bar skipped: ${err.message}`);
        }
      }
    } else if (opts["no-menubar"]) {
      summary.menubar = { skipped: true };
      log("  • Skipped macOS Menu Bar (--no-menubar).");
    } else {
      summary.menubar = { supported: false, platform: process.platform };
      log(`  • Native macOS Menu Bar skipped on ${process.platform} (use \`opentiara open\` for 1-click Desktop Console).`);
    }

    if (!opts["no-open"] && !dryRun && !jsonMode && process.env.CI !== "true" && summary.hub.running) {
      try {
        const rt = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
        const res = await fetch(`${rt.baseUrl}/api/auth/local-link`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${rt.token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ view: "live" }),
          signal: AbortSignal.timeout(2500),
        });
        if (res.ok) {
          const data = await res.json();
          openInDefaultBrowser(data.url);
          summary.consoleOpened = true;
          log("  ✓ Opened 1-click Desktop Console in your browser (auto-signed-in, zero token paste).");
        }
      } catch {
        // non-fatal
      }
    }

    // Step 5/5: Interactive Guided Safe Onboarding Demo (#162)
    log("\nStep 5/5 · Safe Onboarding Demo (0 Real Secrets)");
    if (dryRun) {
      log("  • Would offer 15-second Safe Onboarding Demo (`opentiara demo onboarding`).");
    } else if (opts["skip-demo"]) {
      log("  • Skipped safe demo (--skip-demo). Run anytime: `npx -y opentiara demo onboarding`");
    } else {
      if (interactive && !runDemo) {
        runDemo = await askYesNo(
          rl,
          "  Run the 15-second Safe Demo (1 synthetic firewall block + 1 dummy approval popup, 0 real secrets)?",
          true,
        );
      }
      if (runDemo) {
        let rt = null;
        try {
          if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
            rt = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
          }
        } catch {
          rt = null;
        }
        summary.demo = await runSafeOnboardingDemo({
          fast: !interactive || Boolean(opts.yes || opts.fast),
          json: false,
          interactive,
          color: !opts["no-color"] && Boolean(process.stdout.isTTY),
          hubUrl: summary.hub.running ? rt?.baseUrl || "" : "",
          token: summary.hub.running ? rt?.token || "" : "",
          stdout: jsonMode ? { write: () => {} } : process.stdout,
        });
      } else {
        log("  • Run anytime to test a safe synthetic block & dummy approval: `npx -y opentiara demo onboarding`");
      }
    }
  } finally {
    rl?.close();
  }

  if (mobileMode && !dryRun) {
    // Opt-in legacy foreground Hub + QR/tunnel flow
    log("\nLaunching foreground Hub for Mobile Pairing (`--mobile`)...");
    const hub = await bootHub({
      host,
      port,
      cdpUrl,
      autoConnect: true,
      launchChrome,
      tunnel: selectedTunnel,
      imessageOtp,
      keepAwake,
      persistentPair: true,
      persistRuntime: true,
      showQr: !opts["no-qr"],
      log: console.log,
    });
    const shutdown = async () => {
      await hub.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (jsonMode) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (ephemeralNpx) {
    log("\nTip: Installed via ephemeral `npx` cache — hooks & daemon use resilient `opentiara` commands.");
    log("     For instant zero-cache startup, install globally: `npm i -g opentiara` or `brew install OpenAgenticFlow/tap/opentiara`");
  }
  log("\n✅ OpenTiara Desktop Shield is ready!");
  log("   • Open Console anytime : `npx -y opentiara open`");
  log("   • Check diagnostics    : `npx -y opentiara doctor`");
  log("   • macOS Menu Bar       : `npx -y opentiara menubar status`\n");
}

