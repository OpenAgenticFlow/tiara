import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { OpenVetoClient, OpenTiaraClient } from "../src/client/index.mjs";
import { MCP_TOOLS, handleMcpJsonRpc } from "../src/mcp/stdio.mjs";
import { openvetoHome, opentiaraHome } from "../src/core/paths.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");

test("OpenVeto rebrand: primary exports + backward-compatible OpenTiara aliases", () => {
  assert.equal(OpenVetoClient, OpenTiaraClient);
  assert.equal(openvetoHome, opentiaraHome);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ov-home-"));
  try {
    // Fresh home defaults to ~/.openveto
    assert.equal(openvetoHome({ env: {}, homeDir: tmp }), path.join(tmp, ".openveto"));
    // Legacy-only ~/.opentiara falls back cleanly
    fs.mkdirSync(path.join(tmp, ".opentiara"));
    assert.equal(openvetoHome({ env: {}, homeDir: tmp }), path.join(tmp, ".opentiara"));
    // Explicit OPENVETO_HOME wins over OPENTIARA_HOME
    assert.equal(
      openvetoHome({ env: { OPENVETO_HOME: "/x/veto", OPENTIARA_HOME: "/x/tiara" }, homeDir: tmp }),
      "/x/veto",
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("OpenVeto MCP: lists veto_* tools and executes legacy tiara_* calls seamlessly", async () => {
  const names = MCP_TOOLS.map((t) => t.name);
  assert.ok(names.includes("veto_request_approval"));
  assert.ok(names.includes("veto_request_blind_otp"));
  assert.ok(names.includes("veto_request_blind_fill"));
  assert.ok(names.includes("veto_request_blind_totp"));
  assert.ok(names.includes("veto_verify_execution"));
  assert.ok(names.includes("veto_record_outcome"));
  assert.ok(names.includes("veto_request_takeover"));
  assert.ok(names.includes("veto_status"));

  const seen = [];
  const opts = {
    serverVersion: "1.1.0",
    executeTool: async (name) => {
      seen.push(name);
      return { ok: true, tool: name };
    },
  };
  const r1 = await handleMcpJsonRpc(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "veto_status", arguments: {} },
    },
    opts,
  );
  const r2 = await handleMcpJsonRpc(
    {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "tiara_status", arguments: {} },
    },
    opts,
  );
  assert.equal(r1.response.error, undefined);
  assert.equal(r2.response.error, undefined);
  assert.deepEqual(seen, ["veto_status", "veto_status"]);
});

test("OpenVeto Python SDK: openveto primary and opentiara compat shim both import", () => {
  const pyCheck = spawnSync("python3", ["--version"], { stdio: "ignore" });
  if (pyCheck.status !== 0) return;
  const res = spawnSync(
    "python3",
    [
      "-c",
      "import openveto, opentiara; assert openveto.OpenVetoClient is opentiara.OpenTiaraClient; assert openveto.__version__ == opentiara.__version__ == '1.1.0'; print('OK')",
    ],
    {
      cwd: path.join(REPO_ROOT, "sdk/python"),
      encoding: "utf8",
      shell: false,
    },
  );
  assert.equal(res.status, 0, res.stderr);
  assert.ok(res.stdout.includes("OK"));
});

test("OpenVeto CLI: demo real-pay proves x402 HTTP 402 wallet-swap veto and checkout DOM drift veto", () => {
  const isoHome = fs.mkdtempSync(path.join(os.tmpdir(), "ov-realpay-"));
  try {
    const res = spawnSync(process.execPath, [CLI_PATH, "demo", "real-pay", "--json"], {
      encoding: "utf8",
      shell: false,
      env: { ...process.env, HOME: isoHome, OPENVETO_HOME: path.join(isoHome, ".openveto") },
    });
    assert.equal(res.status, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.x402.vetoed, true);
    assert.equal(parsed.x402.statusCode, 409);
    assert.equal(parsed.x402.code, "X402_CHALLENGE_DRIFT");
    assert.equal(parsed.x402.dsseReceiptVerified, true);
    assert.equal(parsed.checkoutDomDrift.vetoed, true);
    assert.equal(parsed.checkoutDomDrift.code, "DOM_STATE_DRIFT");
  } finally {
    fs.rmSync(isoHome, { recursive: true, force: true });
  }
});
