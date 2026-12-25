import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildLinuxBubblewrapArgs,
  buildMacOsYoloSeatbeltProfile,
  detectSandboxBackend,
  runYoloSelfTest,
} from "../src/sandbox/yolo.mjs";
import {
  CloakVault,
  cloakText,
  createStreamingRehydrator,
} from "../src/firewall/cloak-proxy.mjs";
import { buildPrivacyReceipt } from "../src/firewall/privacy/receipt.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

function makeDummyOrchestrator() {
  const et = new EventTarget();
  return Object.assign(et, {
    listRuns: () => [],
    getRun: () => null,
    killAll: () => {},
  });
}

function makeDummyCdpNode() {
  return { probe: async () => ({ connected: false, tabs: [] }), close: () => {} };
}

test("Safe YOLO Seatbelt profile denies secrets, dotenv, hooks, and supports loopback mode", () => {
  const profile = buildMacOsYoloSeatbeltProfile({
    workspaceDir: "/tmp/my-repo",
    homeDir: "/tmp/fake-home",
    allowDotenv: false,
    networkMode: "loopback",
  });
  assert.ok(profile.includes("(version 1)"));
  assert.ok(profile.includes("(allow default)"));
  assert.ok(profile.includes('(deny file-read* file-write* (subpath "/tmp/fake-home/.ssh"))'));
  assert.ok(profile.includes('(allow file-read* (literal "/tmp/fake-home/.ssh/known_hosts"))'));
  assert.ok(profile.includes('(allow file-read* (literal "/tmp/fake-home/.ssh/config"))'));
  assert.ok(profile.includes('(deny file-read* file-write* (subpath "/tmp/fake-home/.aws"))'));
  assert.ok(profile.includes('(deny file-read* file-write* (subpath "/tmp/fake-home/.opentiara"))'));
  assert.ok(profile.includes("example|sample|template"));
  assert.ok(profile.includes('(deny file-write* (literal "/tmp/fake-home/.claude/settings.json"))'));
  assert.ok(profile.includes('(deny file-write* (subpath "/tmp/my-repo/.git/hooks"))'));
  assert.ok(profile.includes("(deny network*)"));
  assert.ok(profile.includes('localhost:*'));
});

test("Safe YOLO Bubblewrap args isolate workspace, tmpfs secrets, and unshare net when requested", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-bwrap-unit-"));
  const fakeHome = path.join(tmpRoot, "home");
  const fakeWs = path.join(tmpRoot, "ws");
  try {
    fs.mkdirSync(path.join(fakeHome, ".ssh"), { recursive: true });
    fs.mkdirSync(fakeWs, { recursive: true });
    fs.writeFileSync(path.join(fakeWs, ".env"), "SECRET=123\n");
    fs.writeFileSync(path.join(fakeWs, ".env.example"), "SECRET=placeholder\n");

    const args = buildLinuxBubblewrapArgs({
      workspaceDir: fakeWs,
      homeDir: fakeHome,
      allowDotenv: false,
      networkMode: "loopback",
      command: ["node", "-v"],
    });
    assert.ok(args.includes("--ro-bind"));
    assert.ok(args.includes("--tmpfs"));
    assert.ok(args.includes(path.join(fakeHome, ".ssh")));
    assert.ok(args.includes(path.join(fakeWs, ".env")));
    assert.equal(args.includes(path.join(fakeWs, ".env.example")), false);
    assert.ok(args.includes("--unshare-net"));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("Safe YOLO live OS-kernel self-test enforces real boundaries with 0 leaked canary bytes", () => {
  const backend = detectSandboxBackend();
  const res = runYoloSelfTest();
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.leakedBytes, 0);
  if (backend !== "unsupported") {
    assert.equal(res.skipped, false);
    assert.ok(res.checks.length >= 8);
    for (const c of res.checks) {
      assert.equal(c.pass, true, `check ${c.id} failed: ${JSON.stringify(c.detail)}`);
    }
  }
});

test("CloakVault supports deterministic reuse, TTL expiry, LRU cap, and .clear()", () => {
  const vault = new CloakVault({ ttlMs: 5000, maxEntries: 2 });
  const p1 = vault.getOrMint("EMAIL", "a@corp.internal", { now: 1000 });
  const p1Again = vault.getOrMint("EMAIL", "a@corp.internal", { now: 1500 });
  assert.equal(p1, p1Again);
  assert.equal(p1, "{{TIARA_EMAIL_1}}");

  const p2 = vault.getOrMint("SECRET", "tok-2", { now: 2000 });
  const p3 = vault.getOrMint("SECRET", "tok-3", { now: 2500 }); // evicts p1
  assert.equal(vault.lookup(p1, { now: 2500 }), null);
  assert.equal(vault.lookup(p2, { now: 2500 }), "tok-2");
  assert.equal(vault.lookup(p3, { now: 2500 }), "tok-3");

  // Expired after TTL
  assert.equal(vault.lookup(p2, { now: 9000 }), null);
  vault.clear();
  assert.equal(vault.size(), 0);
});

test("cloakText masks secrets and PII with zero raw bytes left and rehydrates char-by-char", () => {
  const vault = new CloakVault();
  const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
  const fakeOpenAi = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx";
  const fakeEmail = "dana.kim@internal-org.io";
  const fakeSsn = "123-45-6789";
  const text = `aws=${fakeAws} openai=${fakeOpenAi} email=${fakeEmail} ssn=${fakeSsn}`;

  const { cloakedText, replacements, findings } = cloakText(text, vault);
  assert.equal(replacements, 4);
  assert.equal(cloakedText.includes(fakeAws), false);
  assert.equal(cloakedText.includes(fakeOpenAi), false);
  assert.equal(cloakedText.includes(fakeEmail), false);
  assert.equal(cloakedText.includes(fakeSsn), false);
  assert.ok(findings.every((f) => !JSON.stringify(f).includes(fakeAws)));
  assert.ok(findings.every((f) => !JSON.stringify(f).includes(fakeEmail)));

  // Feed 1 character at a time to stress-test split-chunk streaming rehydration.
  const rehydrator = createStreamingRehydrator(vault);
  let rebuilt = "";
  for (const ch of cloakedText) {
    rebuilt += rehydrator.push(ch);
  }
  rebuilt += rehydrator.flush();
  assert.equal(rebuilt, text);
});

test("Hub /llm/anthropic/* cloak proxy masks outbound secrets, rehydrates split SSE, keeps auth headers, blocks CSRF & non-loopback", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-cloak-e2e-"));
  const privacyLog = path.join(tmpDir, "privacy-receipt.jsonl");
  const prevPrivacyEnv = process.env.OPENTIARA_PRIVACY_LOG_PATH;
  process.env.OPENTIARA_PRIVACY_LOG_PATH = privacyLog;

  let capturedBody = "";
  let capturedApiKey = "";
  const mockUpstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    capturedBody = Buffer.concat(chunks).toString("utf8");
    capturedApiKey = String(req.headers["x-api-key"] || "");

    if (req.url === "/v1/auth-fail") {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_api_key" }));
      return;
    }

    const match = /\{\{TIARA_SECRET_\d+\}\}/.exec(capturedBody);
    const placeholder = match ? match[0] : "NONE";
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    // Deliberately split the placeholder right in the middle across two SSE chunks.
    const split = Math.floor(placeholder.length / 2);
    res.write(`data: ${placeholder.slice(0, split)}`);
    setTimeout(() => {
      res.write(`${placeholder.slice(split)}\n\n`);
      res.end();
    }, 15);
  });

  await new Promise((resolve) => mockUpstream.listen(0, "127.0.0.1", resolve));
  const upPort = mockUpstream.address().port;

  const hub = createTiaraServer({
    orchestrator: makeDummyOrchestrator(),
    handoffQueue: new HandoffQueue({ auditLogPath: path.join(tmpDir, "audit.jsonl") }),
    chromeCdpNode: makeDummyCdpNode(),
    host: "127.0.0.1",
    port: 0,
    sessionStorePath: path.join(tmpDir, "sessions.json"),
    deviceStorePath: path.join(tmpDir, "devices.json"),
    policyPath: path.join(tmpDir, "policy.yaml"),
    cloakUpstreamOverrides: {
      anthropic: `http://127.0.0.1:${upPort}`,
    },
  });

  const blockHub = createTiaraServer({
    orchestrator: makeDummyOrchestrator(),
    handoffQueue: new HandoffQueue({ auditLogPath: path.join(tmpDir, "audit-b.jsonl") }),
    chromeCdpNode: makeDummyCdpNode(),
    host: "127.0.0.1",
    port: 0,
    sessionStorePath: path.join(tmpDir, "sessions-b.json"),
    deviceStorePath: path.join(tmpDir, "devices-b.json"),
    policyPath: path.join(tmpDir, "policy-b.yaml"),
    cloakMode: "block",
    cloakUpstreamOverrides: {
      anthropic: `http://127.0.0.1:${upPort}`,
    },
  });

  try {
    const { port } = await hub.start();
    const { port: blockPort } = await blockHub.start();
    const fakeSecret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";

    // 1. Auto cloak + split SSE rehydration + auth header passthrough
    const res = await fetch(`http://127.0.0.1:${port}/llm/anthropic/v1/messages`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": "provider-real-auth-header",
      },
      body: JSON.stringify({ prompt: `token is ${fakeSecret}` }),
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-opentiara-cloak-count"), "1");
    const responseText = await res.text();
    assert.equal(capturedBody.includes(fakeSecret), false, "raw secret MUST NOT reach upstream");
    assert.ok(capturedBody.includes("{{TIARA_SECRET_1}}"));
    assert.equal(capturedApiKey, "provider-real-auth-header");
    assert.ok(responseText.includes(fakeSecret), `expected rehydrated secret in SSE, got: ${responseText}`);

    // 2. Real-auth 401 safeguard (never auto-unmasks)
    const auth401 = await fetch(`http://127.0.0.1:${port}/llm/anthropic/v1/auth-fail`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": "bad" },
      body: JSON.stringify({ prompt: `token is ${fakeSecret}` }),
    });
    assert.equal(auth401.status, 401);
    assert.equal(auth401.headers.get("x-opentiara-cloak-auth"), "pass-through-401");
    assert.equal(capturedBody.includes(fakeSecret), false);

    // 3. Reject cross-origin browser request (CSRF guard)
    const csrfRes = await fetch(`http://127.0.0.1:${port}/llm/anthropic/v1/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
      body: JSON.stringify({ prompt: "hi" }),
    });
    assert.equal(csrfRes.status, 403);

    // 4. Reject spoofed forwarded header (non-loopback)
    const fwdRes = await fetch(`http://127.0.0.1:${port}/llm/anthropic/v1/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10" },
      body: JSON.stringify({ prompt: "hi" }),
    });
    assert.equal(fwdRes.status, 403);

    // 5. Block mode rejects sensitive outbound payload with 403
    const blkRes = await fetch(`http://127.0.0.1:${blockPort}/llm/anthropic/v1/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: `token is ${fakeSecret}` }),
    });
    assert.equal(blkRes.status, 403);
    const blkJson = await blkRes.json();
    assert.equal(blkJson.code, "TIARA_CLOAK_BLOCKED");

    // 6. Privacy log stores zero raw secret bytes and receipt counts cloakedRoundTrips
    const rawLog = fs.readFileSync(privacyLog, "utf8");
    assert.equal(rawLog.includes(fakeSecret), false, "privacy log must NEVER contain raw secret");
    const receipt = buildPrivacyReceipt({
      events: rawLog.trim().split("\n").map((l) => JSON.parse(l)),
      auditEntries: [],
    });
    assert.equal(receipt.totals.cloakedRoundTrips, 2);
    assert.equal(receipt.totals.cloakedMatches, 3);
  } finally {
    if (prevPrivacyEnv === undefined) delete process.env.OPENTIARA_PRIVACY_LOG_PATH;
    else process.env.OPENTIARA_PRIVACY_LOG_PATH = prevPrivacyEnv;
    await hub.stop();
    await blockHub.stop();
    await new Promise((resolve) => mockUpstream.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI smoke: yolo --dry-run, yolo --self-test, cloak env, cloak test", () => {
  const dry = spawnSync(process.execPath, [CLI_PATH, "yolo", "--dry-run", "--cloak", "--json"], {
    encoding: "utf8",
    shell: false,
  });
  assert.equal(dry.status, 0, dry.stderr);
  const dryJson = JSON.parse(dry.stdout);
  assert.ok(dryJson.cloakEnv.ANTHROPIC_BASE_URL.endsWith("/llm/anthropic"));

  const self = spawnSync(process.execPath, [CLI_PATH, "yolo", "--self-test", "--json"], {
    encoding: "utf8",
    shell: false,
  });
  assert.equal(self.status, 0, self.stderr);
  assert.equal(JSON.parse(self.stdout).ok, true);

  const env = spawnSync(process.execPath, [CLI_PATH, "cloak", "env", "--shell", "zsh"], {
    encoding: "utf8",
    shell: false,
  });
  assert.equal(env.status, 0, env.stderr);
  assert.ok(env.stdout.includes("export ANTHROPIC_BASE_URL="));

  const testCmd = spawnSync(process.execPath, [CLI_PATH, "cloak", "test", "--json"], {
    encoding: "utf8",
    shell: false,
  });
  assert.equal(testCmd.status, 0, testCmd.stderr);
  assert.equal(JSON.parse(testCmd.stdout).ok, true);
});
