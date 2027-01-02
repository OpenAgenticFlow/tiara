import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");

function runCli(args, { input = undefined, homeDir = null } = {}) {
  const isoHome = homeDir || fs.mkdtempSync(path.join(os.tmpdir(), "tiara-cli-v110-"));
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    input,
    encoding: "utf8",
    shell: false,
    env: {
      ...process.env,
      HOME: isoHome,
      OPENTIARA_HOME: path.join(isoHome, ".opentiara"),
      OPENTIARA_NOTIFY_DESKTOP: "0",
      OPENTIARA_HUB_URL: "",
    },
  });
  if (!homeDir) fs.rmSync(isoHome, { recursive: true, force: true });
  return res;
}

test("CLI: opentiara demo drift --json proves 409 DOM_STATE_DRIFT, DSSE receipts, and 409 ACTION_STATE_DRIFT", () => {
  const res = runCli(["demo", "drift", "--json"]);
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.browserCheckout.cleanAllowed, true);
  assert.equal(parsed.browserCheckout.cleanReceiptVerified, true);
  assert.equal(parsed.browserCheckout.driftBlocked, true);
  assert.equal(parsed.browserCheckout.driftStatusCode, 409);
  assert.equal(parsed.browserCheckout.driftErrorCode, "DOM_STATE_DRIFT");
  assert.equal(parsed.browserCheckout.driftReceiptVerified, true);
  assert.equal(parsed.actionToctou.blocked, true);
  assert.equal(parsed.actionToctou.code, "ACTION_STATE_DRIFT");
});

test("CLI: opentiara benchmark --json reports 0 false positives and node vs native tiara-rs latency", () => {
  const res = runCli(["benchmark", "--json"]);
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.probeSummary.falsePositives, 0);
  assert.ok(parsed.hookColdStartMs.node > 0);
  if (parsed.hookColdStartMs.rust !== null) {
    assert.ok(parsed.hookColdStartMs.rust < parsed.hookColdStartMs.node);
  }
});

test("CLI: opentiara audit export --format dsse and verify-dsse round-trip and catch tampering", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-dsse-cli-"));
  try {
    const auditFile = path.join(tmpDir, "audit.jsonl");
    const envFile = path.join(tmpDir, "receipt.dsse.json");
    const pubFile = path.join(tmpDir, "receipt.pub.pem");
    fs.writeFileSync(
      auditFile,
      `${JSON.stringify({ seq: 1, ticketId: "t-1", event: "APPROVED", hash: "abc123" })}\n`,
      "utf8",
    );

    const exp = runCli(
      ["audit", "export", "--path", auditFile, "--format", "dsse", "--out", envFile, "--pubkey-out", pubFile, "--json"],
      { homeDir: tmpDir },
    );
    assert.equal(exp.status, 0, exp.stderr);
    assert.equal(JSON.parse(exp.stdout).ok, true);

    const ver = runCli(["audit", "verify-dsse", envFile, "--pubkey", pubFile, "--json"], { homeDir: tmpDir });
    assert.equal(ver.status, 0, ver.stderr);
    assert.equal(JSON.parse(ver.stdout).valid, true);

    // Tamper with DSSE payload and verify rejection
    const tampered = JSON.parse(fs.readFileSync(envFile, "utf8"));
    tampered.payload = Buffer.from('{"tampered":true}', "utf8").toString("base64");
    const tamperedFile = path.join(tmpDir, "tampered.dsse.json");
    fs.writeFileSync(tamperedFile, JSON.stringify(tampered), "utf8");
    const badVer = runCli(["audit", "verify-dsse", tamperedFile, "--pubkey", pubFile, "--json"], { homeDir: tmpDir });
    assert.equal(badVer.status, 1);
    assert.equal(JSON.parse(badVer.stdout).valid, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI: opentiara hook agent-hooks evaluates Agent Hooks v0.8 envelopes on stdin/stdout", () => {
  const envelope = {
    protocol: "agent-hooks/0.8",
    interception_point: "pre_tool_call",
    timestamp: "2027-01-02T00:00:00Z",
    request_id: "inv-1",
    session: { id: "sess-1", agent: "claude-code" },
    tool_call: { name: "Bash", arguments: { command: "cat ~/.ssh/id_rsa" } },
  };
  const res = runCli(["hook", "agent-hooks"], { input: JSON.stringify(envelope) });
  assert.equal(res.status, 0, res.stderr);
  const out = JSON.parse(res.stdout);
  assert.equal(out.verdict.decision, "deny");
});

test("Package exports: ./interop and ./protocols resolve cleanly", async () => {
  const interop = await import("../src/interop/index.mjs");
  const protocols = await import("../src/protocols/index.mjs");
  assert.equal(typeof interop.normalizeAction, "function");
  assert.equal(typeof interop.linearGlobMatch, "function");
  assert.equal(typeof interop.signReceiptDsse, "function");
  assert.equal(typeof interop.createHooksHandler, "function");
  assert.equal(typeof protocols.createAp2Adapter, "function");
  assert.equal(typeof protocols.createAcpAdapter, "function");
  assert.equal(typeof protocols.createX402Adapter, "function");
});
