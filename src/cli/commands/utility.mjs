/** Small utility commands: validate, cdp-tabs, harness, completion, mcp proxy passthrough. */
import fs from "node:fs";
import http from "node:http";
import { spawn } from "node:child_process";
import { detectDefaultShell, generateShellCompletion } from "../../core/completions.mjs";
import { DEFAULT_POLICY_PATH, parsePolicyFile } from "../../core/policy.mjs";
import { loadWorkflowsFromDir } from "../../core/yaml.mjs";
import { spawnMcpActionProxy } from "../../mcp/proxy.mjs";
import { ChromeCdpNode, launchIsolatedChrome } from "../../nodes/index.mjs";
import {
  WORKFLOWS_DIR,
  HARNESS_PATH,
  DEFAULT_RUNTIME_PATH,
  parseArgs,
} from "../shared.mjs";

export async function cmdValidate() {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  console.log(`Validated ${workflows.length} OpenTiara workflow(s) against SECURITY.md invariants:`);
  for (const wf of workflows) {
    console.log(
      `  ✓ ${wf.metadata.id} (${wf.steps.length} steps, blind_otp=${Boolean(wf.auth_bridge.blind_otp)}, pause_state=${wf.validatedHitl.pauseState})`,
    );
  }
}


export async function cmdCdpTabs(cdpUrl, autoConnect = false) {
  const cdp = new ChromeCdpNode({ cdpUrl, autoConnect });
  try {
    const result = await cdp.probe({ allowInteractiveWs: Boolean(autoConnect) });
    if (!result.connected) {
      console.log(`No Chrome CDP listener detected at ${result.cdpUrl}.`);
      console.log(
        'Tip: Enable chrome://inspect/#remote-debugging and run with --auto-connect, or launch Chrome with --remote-debugging-port=9222.',
      );
      return;
    }
    console.log(
      `Connected to Chrome CDP at ${result.cdpUrl} (${result.tabs.length} page tab(s), mode=${result.discoveryMode || "http"}):`,
    );
    for (const tab of result.tabs) {
      console.log(`  • ${tab.title} — ${tab.url}`);
    }
  } finally {
    cdp.close();
  }
}


export async function cmdHarness(opts) {
  const port = Number(opts.port ?? 7743);
  const server = http.createServer((req, res) => {
    const html = fs.readFileSync(HARNESS_PATH, "utf8");
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(html);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  const addr = server.address();
  const sandboxUrl = `http://127.0.0.1:${addr.port}`;
  console.log(`OpenTiara 2FA, Passkey/Turnstile & Takeover Sandbox running at ${sandboxUrl}`);

  if (opts["launch-chrome"]) {
    const cdpPort = Number(opts["cdp-port"] ?? 9222);
    const launched = await launchIsolatedChrome({ port: cdpPort, url: sandboxUrl });
    if (launched.fallbackFromPort) {
      console.log(
        `Note: 127.0.0.1:${launched.fallbackFromPort} was already occupied (e.g. main Chrome remote debugging); bound isolated Chrome to ${launched.cdpUrl} instead.`,
      );
      console.log(`Tip: Pass --cdp-url ${launched.cdpUrl} to \`opentiara start\`.`);
    }
    console.log(
      `Isolated loopback Chrome launched (${launched.cdpUrl}, ready=${launched.ready}, profile=${launched.userDataDir}).`,
    );
  } else {
    console.log("Tip: Re-run with --launch-chrome to open an isolated loopback Chrome automatically.");
  }

  const shutdown = () => {
    server.closeAllConnections?.();
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}


export function cmdCompletion(opts) {
  const shell = opts._[1] || detectDefaultShell();
  process.stdout.write(generateShellCompletion(shell));
}


export async function cmdProxy(rawArgv) {
  // CRITICAL: In MCP action proxy stdio mode, stdout is strictly reserved for JSON-RPC 2.0.
  const dashDashIdx = rawArgv.indexOf("--");
  if (dashDashIdx === -1 || dashDashIdx >= rawArgv.length - 1) {
    process.stderr.write(
      "[opentiara-proxy] Missing upstream MCP command after \"--\".\n" +
        "Usage: opentiara proxy [--hub-url <url>] [--token <tok>] [--policy <file>] -- <cmd> [args...]\n",
    );
    process.exit(1);
  }
  const proxyOpts = parseArgs(rawArgv.slice(0, dashDashIdx));
  const upstreamCmd = rawArgv[dashDashIdx + 1];
  const upstreamArgs = rawArgv.slice(dashDashIdx + 2);

  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }

  const hubUrl = String(
    proxyOpts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  );
  const token = String(
    proxyOpts.token || process.env.OPENTIARA_HUB_TOKEN || runtime?.token || "",
  );
  const policyFilePath = proxyOpts.policy
    ? String(proxyOpts.policy)
    : DEFAULT_POLICY_PATH;
  let loadedPolicy = null;
  try {
    loadedPolicy = parsePolicyFile(policyFilePath);
  } catch (err) {
    process.stderr.write(`[opentiara-proxy] Policy load error (${policyFilePath}): ${err.message}\n`);
    process.exit(1);
  }

  const handle = spawnMcpActionProxy({
    command: upstreamCmd,
    args: upstreamArgs,
    hubUrl,
    token,
    policy: loadedPolicy,
    serverName: proxyOpts["server-name"] ? String(proxyOpts["server-name"]) : "",
    bridgeElicitation: String(proxyOpts["bridge-elicitation"] || "auto"),
    urlElicitationKind: proxyOpts["elicitation-takeover"] ? "takeover" : "approval",
  });

  handle.child.on("exit", (code, signal) => {
    handle.proxy.stop();
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 0);
    }
  });
  handle.child.on("error", (err) => {
    process.stderr.write(`[opentiara-proxy] Failed to spawn upstream MCP server: ${err.message}\n`);
    handle.proxy.stop();
    process.exit(1);
  });

  const shutdown = () => {
    handle.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

