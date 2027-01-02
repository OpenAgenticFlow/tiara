import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { OpenTiaraClient } from "../src/client/index.mjs";
import { resolveNativeRustBinary } from "../src/core/native-rust.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHub(baseUrl, token, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/api/status`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(400),
      });
      if (res.ok) return;
    } catch {
      // retry until server binds
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`Timed out waiting for Rust tiara-rs Hub at ${baseUrl}`);
}

test("3P E2E interop: Python SDK & Node.js OpenTiaraClient run end-to-end against live Pure-Rust tiara-rs Hub", async (t) => {
  const rustBin = resolveNativeRustBinary();
  if (!rustBin) {
    t.skip("Native tiara-rs binary not built in this environment");
    return;
  }

  const port = await getFreePort();
  const token = crypto.randomBytes(16).toString("hex");
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(rustBin, ["serve", "--host", "127.0.0.1", "--port", String(port), "--token", token], {
    stdio: "ignore",
    shell: false,
    env: {
      ...process.env,
      OPENTIARA_TOTP_SEED: "GEZDGNBVGY3TQOJQ",
    },
  });

  try {
    await waitForHub(baseUrl, token);

    // 1. Node.js OpenTiaraClient SDK against live Pure-Rust Hub
    const client = new OpenTiaraClient({ baseUrl, token, agent: "node-3p-e2e" });
    const st = await client.status({ light: true });
    assert.equal(st.ok, true);

    const created = await client.requestApproval({
      action: "deploy_prod",
      summary: "Deploy v1.0.0 to us-east-1",
      origin: "https://deploy.example.com",
      riskLevel: "critical",
      boundParams: { region: "us-east-1", replicas: 3 },
      wait: false,
    });
    const tid = created.ticket.id;
    const approveRes = await fetch(`${baseUrl}/api/handoffs/${tid}/approve`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ note: "Approved in 3P E2E" }),
    });
    assert.equal(approveRes.status, 200);

    const verified = await client.verifyExecution(tid, {
      action: "deploy_prod",
      origin: "https://deploy.example.com",
      params: { replicas: 3, region: "us-east-1" },
    });
    assert.equal(verified.verified, true);

    // 2. Python 3P SDK (`sdk/python/tests/test_client.py`) directly against live Pure-Rust Hub!
    const pyCheck = spawnSync("python3", ["--version"], { stdio: "ignore" });
    if (pyCheck.status === 0) {
      const pyTest = spawnSync("python3", ["-m", "unittest", "discover", "-s", "sdk/python/tests", "-v"], {
        cwd: REPO_ROOT,
        env: {
          ...process.env,
          OPENTIARA_TEST_HUB_URL: baseUrl,
          OPENTIARA_TEST_TOKEN: token,
        },
        encoding: "utf8",
        shell: false,
        timeout: 15_000,
      });
      assert.equal(pyTest.status, 0, `Python SDK failed against Pure-Rust Hub:\n${pyTest.stdout}\n${pyTest.stderr}`);
    }
  } finally {
    child.kill("SIGTERM");
  }
});
