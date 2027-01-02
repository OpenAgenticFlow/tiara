import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { renderOpentiaraFormula, renderTiaraRsFormula } from "../scripts/generate-homebrew-formula.mjs";
import { OpenTiaraClient } from "../src/client/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

test("OpenTiaraClient SDK connects via explicit creds and runtime.json auto-discovery with zero secret leak", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19231" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
  });

  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-sdk-"));
  const runtimePath = path.join(tmpDir, "runtime.json");
  fs.writeFileSync(runtimePath, JSON.stringify({ baseUrl, token: server.token, pid: process.pid }), "utf8");

  try {
    const client = new OpenTiaraClient({ runtimePath });
    assert.equal(client.baseUrl, baseUrl);

    const light = await client.status({ light: true });
    assert.equal(light.ok, true);
    assert.deepEqual(light.handoffs, []);

    // Non-blocking approval ticket -> approve via API -> verify via getTicket
    const created = await client.requestApproval({
      action: "confirm_booking",
      summary: "SDK approval test",
      origin: "https://booking.example.com",
      wait: false,
    });
    assert.equal(created.ticket.status, "PAUSED_FOR_HUMAN");

    await handoffQueue.approve(created.ticket.id, { note: "sdk verified" });
    const fetched = await client.getTicket(created.ticket.id);
    assert.equal(fetched.status, "APPROVED");

    // Blind OTP request -> deliver via vault -> SDK receives masked receipt with 0 secret bytes
    const otpPromise = client.requestBlindOtp({
      origin: "https://booking.example.com",
      selector: 'input[name="otp"]',
      serviceHint: "SDK OTP",
      wait: true,
    });
    let pendingId = null;
    for (let i = 0; i < 30 && !pendingId; i += 1) {
      const list = await client.listHandoffs();
      const found = list.find((h) => h.status === "AWAITING_OTP");
      if (found) pendingId = found.id;
      else await new Promise((r) => setTimeout(r, 15));
    }
    assert.ok(pendingId);
    const secretCode = "739204";
    await vault.deliverWebhook({
      runId: pendingId,
      origin: "https://booking.example.com",
      message: `Your code is ${secretCode}`,
      source: "sdk_test",
    });
    const otpOutcome = await otpPromise;
    assert.equal(otpOutcome.result.status, "injected");
    assert.equal(otpOutcome.result.masked, "••••••");
    assert.equal(JSON.stringify(otpOutcome).includes(secretCode), false);

    const killed = await client.killAll();
    assert.equal(killed.ok, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    await server.stop();
  }
});

test("package.json, server.json, and Claude Code plugin manifests are valid, zero-dep, and version-aligned", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.mcpName, "io.github.OpenAgenticFlow/openveto");
  assert.equal(pkg.exports["."], "./src/client/index.mjs");
  assert.equal(pkg.exports["./client"], "./src/client/index.mjs");
  assert.equal(pkg.exports["./guard"], "./src/guard/index.mjs");
  assert.equal(pkg.exports["./mcp"], "./src/mcp/stdio.mjs");

  const srv = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "server.json"), "utf8"));
  assert.equal(srv.name, pkg.mcpName);
  assert.equal(srv.version, pkg.version);
  assert.equal(srv.packages[0].registryType, "npm");
  assert.equal(srv.packages[0].identifier, "openveto");
  assert.equal(srv.packages[0].transport.type, "stdio");

  const plugin = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, ".claude-plugin/plugin.json"), "utf8"));
  const marketplace = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, ".claude-plugin/marketplace.json"), "utf8"));
  const hooks = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, ".claude-plugin/hooks/hooks.json"), "utf8"));
  assert.equal(plugin.name, "openveto");
  assert.equal(plugin.version, pkg.version);
  assert.equal(marketplace.name, "openagenticflow");
  assert.equal(marketplace.plugins[0].name, "openveto");
  assert.ok(hooks.hooks.PreToolUse[0].hooks[0].command.includes("pre-tool-use-hook.mjs"));
  assert.ok(fs.existsSync(path.join(REPO_ROOT, ".claude-plugin/skills/opentiara-pair/SKILL.md")));
});

test("README 1-click Cursor and VS Code MCP install deeplinks decode cleanly and Homebrew generator renders valid formulas", () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, "README.md"), "utf8");
  assert.ok(Buffer.byteLength(readme, "utf8") < 20_000, "README.md should stay concise (<20KB)");

  const cursorMatch = readme.match(/cursor:\/\/anysphere\.cursor-deeplink\/mcp\/install\?name=openveto&config=([A-Za-z0-9+/=_-]+)/);
  assert.ok(cursorMatch, "README should contain Cursor 1-click MCP deeplink");
  const cursorCfg = JSON.parse(Buffer.from(cursorMatch[1], "base64").toString("utf8"));
  assert.equal(cursorCfg.command, "npx");
  assert.deepEqual(cursorCfg.args, ["-y", "openveto", "mcp", "--auto-connect"]);

  const vscodeMatch = readme.match(/https:\/\/insiders\.vscode\.dev\/redirect\/mcp\/install\?name=openveto&config=([^)\s]+)/);
  assert.ok(vscodeMatch, "README should contain VS Code 1-click MCP install badge");
  const vscodeCfg = JSON.parse(decodeURIComponent(vscodeMatch[1]));
  assert.equal(vscodeCfg.type, "stdio");
  assert.equal(vscodeCfg.command, "npx");
  assert.deepEqual(vscodeCfg.args, ["-y", "openveto", "mcp", "--auto-connect"]);

  const fakeSha = "a".repeat(64);
  const opentiaraRb = renderOpentiaraFormula({ version: "0.4.1", tarballSha256: fakeSha });
  assert.ok(opentiaraRb.includes('version "0.4.1"'));
  assert.ok(opentiaraRb.includes(`sha256 "${fakeSha}"`));
  const tiaraRsRb = renderTiaraRsFormula({ version: "0.4.1", tarballSha256: fakeSha });
  assert.ok(tiaraRsRb.includes("class VetoRs < Formula"));
  assert.ok(tiaraRsRb.includes(`sha256 "${fakeSha}"`));

  // CLI --sha256 alias must populate sha256 line
  const cliRes = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, "scripts/generate-homebrew-formula.mjs"), "--version", "0.4.1", "--sha256", fakeSha],
    { encoding: "utf8" },
  );
  assert.equal(cliRes.status, 0, cliRes.stderr);
  assert.ok(cliRes.stdout.includes(`sha256 "${fakeSha}"`));
});

test("npm pack tarball includes runtime icon and README install pages while excluding tiara-rs/target", () => {
  const res = spawnSync("npm", ["pack", "--dry-run", "--json"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    shell: false,
    timeout: 20_000,
  });
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  const entry = Array.isArray(parsed)
    ? parsed[0]
    : (parsed?.openveto ?? parsed?.opentiara ?? Object.values(parsed || {})[0]);
  const files = new Set((entry?.files || []).map((f) => f.path));
  assert.ok(files.has("docs/assets/openveto-icon.svg"), "tarball must include openveto-icon.svg");
  assert.ok(files.has("docs/assets/openveto-icon.png"), "tarball must include openveto-icon.png");
  assert.ok(files.has("docs/install.html"), "tarball must include docs/install.html linked by README");
  assert.ok(files.has("docs/install/antigravity.md"), "tarball must include docs/install/*.md pages linked by README");
  for (const p of files) {
    assert.equal(p.startsWith("tiara-rs/target/"), false, `tarball must never ship Rust build artifacts: ${p}`);
  }
});
