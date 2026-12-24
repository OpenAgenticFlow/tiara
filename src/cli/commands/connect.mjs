/** Agent MCP connect/disconnect and OS service management commands. */
import { fileURLToPath } from "node:url";
import { PROXY_PRESETS, configureAgentMcp, detectInstalledAgents } from "../../core/onboarding.mjs";
import { getServiceStatus, installService, uninstallService } from "../../core/service.mjs";

export async function cmdConnect(opts) {
  if (opts["list-presets"]) {
    console.log("Available `opentiara proxy` hard-interception presets:\n");
    for (const p of Object.values(PROXY_PRESETS)) {
      console.log(`  • ${p.id.padEnd(16)} (${p.serverName}) — ${p.description}`);
    }
    console.log("\nExample: npx -y opentiara connect cursor --proxy playwright");
    console.log("         npx -y opentiara connect claude-code --proxy playwright --cdp-proxy-port 9223");
    return;
  }

  const agents = detectInstalledAgents();
  const target = opts._[1];
  const proxyPreset = opts.proxy ? String(opts.proxy).trim() : null;
  const cdpProxyPort = opts["cdp-proxy-port"] !== undefined ? Number(opts["cdp-proxy-port"]) : 9223;
  const bridgeElicitation = opts["bridge-elicitation"] ? String(opts["bridge-elicitation"]).trim() : null;

  if (opts.list || (!target && !opts.all)) {
    console.log(`Supported AI Agents (${agents.length}):\n`);
    for (const a of agents) {
      console.log(
        `  ${a.detected ? "✓" : "·"} ${a.id.padEnd(15)} ${a.name.padEnd(25)} (${a.detected ? "detected" : "not detected"})`,
      );
    }
    console.log("\nUsage: opentiara connect <agent-id> [--proxy playwright|chrome-devtools|playwright-raw]");
    console.log("       opentiara connect --all | opentiara connect --list-presets");
    return;
  }

  const targets = opts.all
    ? agents.filter((a) => a.detected)
    : agents.filter((a) => a.id === target);

  if (targets.length === 0) {
    if (opts.all) {
      console.log("No supported AI agents detected automatically. Run `opentiara connect --list` to configure one explicitly.");
      return;
    }
    throw new Error(`Unknown agent "${target}". Run "opentiara connect --list" to see supported IDs.`);
  }

  for (const agent of targets) {
    const res = configureAgentMcp(agent.id, {
      proxyPreset,
      cdpProxyPort,
      bridgeElicitation,
    });
    const presetTag = res.proxyPreset ? ` [preset=${res.proxyPreset}: ${(res.servers || []).join(" + ")}]` : "";
    console.log(
      `  ✓ ${agent.name}${presetTag}: ${res.alreadyConfigured ? "already configured" : `configured (${res.configPath})`}`,
    );
  }
}


export async function cmdService(opts) {
  const action = opts._[1] || "status";
  const cliPath = fileURLToPath(import.meta.url);

  if (action === "status") {
    const status = getServiceStatus({ cliPath });
    if (opts.json) {
      console.log(JSON.stringify(status, null, 2));
      return;
    }
    console.log(
      `OpenTiara Background Service (${status.platform}): ${status.installed ? `Installed at ${status.servicePath}` : "Not installed"}`,
    );
    return;
  }

  if (action === "install") {
    const args = ["start", "--persistent-pair", "--auto-connect", "--no-qr"];
    if (opts.tunnel && opts.tunnel !== "none") {
      args.push("--tunnel", String(opts.tunnel));
    }
    if (opts["launch-chrome"]) args.push("--launch-chrome");
    if (opts["imessage-otp"]) args.push("--imessage-otp");
    if (opts["keep-awake"]) args.push("--keep-awake");

    const res = installService({
      cliPath,
      args,
      dryRun: Boolean(opts["dry-run"]),
    });
    if (res.dryRun) {
      console.log(`# Dry-run (${res.platform}) -> ${res.servicePath}\n${res.content}`);
      return;
    }
    console.log(`Installed OpenTiara background service: ${res.servicePath} (loaded=${res.loaded})`);
    if (res.loadError) console.log(`Note: ${res.loadError}`);
    return;
  }

  if (action === "uninstall") {
    const res = uninstallService({ cliPath });
    console.log(`Uninstalled OpenTiara background service (${res.servicePath}, removed=${res.removed}).`);
    return;
  }

  throw new Error(`Unknown service action "${action}". Use: install | status | uninstall`);
}

