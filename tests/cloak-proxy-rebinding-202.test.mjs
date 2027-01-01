import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import {
  CloakVault,
  CloakVaultPool,
  cloakText,
  isCloakableContentType,
  isLoopbackHostHeader,
  resolveCloakCallerKey,
} from "../src/firewall/cloak-proxy.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";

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

function rawRequest({ port, reqPath, method = "POST", headers = {}, body = "" }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          text: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

test("#202 host header guard accepts only strict loopback Host values", () => {
  for (const ok of [
    "127.0.0.1",
    "127.0.0.1:7742",
    "localhost",
    "LOCALHOST:80",
    "[::1]",
    "[::1]:7742",
    " 127.0.0.1:8080 ",
  ]) {
    assert.equal(isLoopbackHostHeader(ok), true, `expected loopback Host accepted: ${ok}`);
  }
  for (const bad of [
    undefined,
    null,
    "",
    "   ",
    "evil.example",
    "evil.example:7742",
    "127.0.0.1.evil.example",
    "localhost.evil.example",
    "localhost.evil.example:7742",
    "127.0.0.1@evil.example",
    "evil.example@127.0.0.1",
    "127.0.0.2:7742",
    "0.0.0.0:7742",
    "::1",
    "[::1]evil.example",
    "[::1]:abc",
    "127.0.0.1:80:90",
  ]) {
    assert.equal(isLoopbackHostHeader(bad), false, `expected Host rejected: ${String(bad)}`);
  }
});

test("#202 content-type guard covers form-urlencoded and rejects binary bodies", () => {
  assert.equal(isCloakableContentType(""), true);
  assert.equal(isCloakableContentType("application/json"), true);
  assert.equal(isCloakableContentType("application/json; charset=utf-8"), true);
  assert.equal(isCloakableContentType("text/plain"), true);
  assert.equal(isCloakableContentType("application/x-www-form-urlencoded"), true);
  assert.equal(isCloakableContentType("application/x-www-form-urlencoded; charset=utf-8"), true);
  assert.equal(isCloakableContentType("application/ld+json"), true);
  assert.equal(isCloakableContentType("application/octet-stream"), false);
  assert.equal(isCloakableContentType("multipart/form-data; boundary=x"), false);
  assert.equal(isCloakableContentType("image/png"), false);
});

test("#202 CloakVaultPool isolates caller partitions, bounds LRU, and keeps anonymous vaults ephemeral", () => {
  const pool = new CloakVaultPool({ maxCallers: 2 });
  const a1 = pool.vaultFor(resolveCloakCallerKey({ "x-tiara-cloak-session": "proc-a" }));
  const a2 = pool.vaultFor(resolveCloakCallerKey({ "x-tiara-cloak-session": "proc-a" }));
  assert.equal(a1, a2, "same caller session must reuse its vault");
  const b = pool.vaultFor(resolveCloakCallerKey({ authorization: "Bearer key-b" }));
  assert.notEqual(a1, b, "different callers must not share a vault");
  assert.notEqual(
    resolveCloakCallerKey({ "x-tiara-cloak-session": "proc-a" }),
    resolveCloakCallerKey({ authorization: "Bearer same" }),
  );
  assert.equal(resolveCloakCallerKey({}), null);

  const anon1 = pool.vaultFor(null);
  const anon2 = pool.vaultFor(null);
  assert.ok(anon1 instanceof CloakVault);
  assert.notEqual(anon1, anon2, "anonymous callers get ephemeral per-request vaults");

  // Adding a third caller evicts the oldest partition and wipes its entries.
  cloakText("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4", a1);
  assert.equal(a1.size(), 1);
  const c = pool.vaultFor("caller-c");
  assert.equal(pool.size(), 2);
  assert.equal(a1.size(), 0, "evicted vault must be cleared");
  assert.ok(c instanceof CloakVault);
});

test("#202 live /llm/* Hub enforces loopback Host, rejects empty Origin, cloaks form bodies, fails closed on binary, and isolates vaults per caller", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-cloak-202-"));
  const privacyLog = path.join(tmpDir, "privacy-receipt.jsonl");
  const prevPrivacyEnv = process.env.OPENTIARA_PRIVACY_LOG_PATH;
  process.env.OPENTIARA_PRIVACY_LOG_PATH = privacyLog;

  const upstreamBodies = [];
  let upstreamHits = 0;
  const mockUpstream = http.createServer(async (req, res) => {
    upstreamHits += 1;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString("utf8");
    upstreamBodies.push(body);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ echo: body }));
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
    cloakUpstreamOverrides: { anthropic: `http://127.0.0.1:${upPort}` },
  });

  try {
    const { port } = await hub.start();
    const fakeSecret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    const jsonHeaders = (extra = {}) => ({ "Content-Type": "application/json", ...extra });

    // 1. DNS rebinding: a non-loopback Host header is rejected before reaching upstream.
    const hitsBefore = upstreamHits;
    const rebind = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ Host: "evil.example" }),
      body: JSON.stringify({ prompt: "hello" }),
    });
    assert.equal(rebind.status, 403);
    assert.equal(JSON.parse(rebind.text).code, "HOST_FORBIDDEN");
    assert.equal(upstreamHits, hitsBefore, "rebound Host request must not reach upstream");

    // 2. Loopback Host names (localhost / [::1] / 127.0.0.1) stay accepted.
    for (const host of [`localhost:${port}`, `[::1]:${port}`, `127.0.0.1:${port}`]) {
      const okRes = await rawRequest({
        port,
        reqPath: "/llm/anthropic/v1/messages",
        headers: jsonHeaders({ Host: host }),
        body: JSON.stringify({ prompt: "hello from loopback" }),
      });
      assert.equal(okRes.status, 200, `expected 200 for loopback Host ${host}`);
    }

    // 3. Empty-string Origin header is rejected too.
    const emptyOrigin = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ Origin: "" }),
      body: JSON.stringify({ prompt: "hello" }),
    });
    assert.equal(emptyOrigin.status, 403);
    assert.equal(JSON.parse(emptyOrigin.text).code, "ORIGIN_FORBIDDEN");

    // 4. application/x-www-form-urlencoded bodies are cloaked (previously bypassed).
    const formRes = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "x-api-key": "form-key",
      },
      body: `token=${fakeSecret}`,
    });
    assert.equal(formRes.status, 200);
    const formUpstream = upstreamBodies[upstreamBodies.length - 1];
    assert.equal(formUpstream.includes(fakeSecret), false, "form body raw secret must not reach upstream");
    assert.ok(formUpstream.includes("{{TIARA_SECRET_"));
    assert.ok(formRes.text.includes(fakeSecret), "form response placeholder should rehydrate for same caller");

    // 5. Unsupported binary Content-Type fails closed with 415 and never hits upstream.
    const hitsBeforeBinary = upstreamHits;
    const binRes = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: { "Content-Type": "application/octet-stream", "x-api-key": "bin-key" },
      body: Buffer.from("raw-bytes-secret"),
    });
    assert.equal(binRes.status, 415);
    assert.equal(JSON.parse(binRes.text).code, "UNSUPPORTED_CONTENT_TYPE");
    assert.equal(upstreamHits, hitsBeforeBinary);

    // 6. Cross-caller vault isolation via X-Tiara-Cloak-Session.
    const callerA = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ "X-Tiara-Cloak-Session": "proc-a" }),
      body: JSON.stringify({ prompt: `key is ${fakeSecret}` }),
    });
    assert.equal(callerA.status, 200);
    const placeholder = /\{\{TIARA_SECRET_\d+\}\}/.exec(upstreamBodies[upstreamBodies.length - 1])?.[0];
    assert.ok(placeholder, "caller A should have minted a placeholder");
    assert.ok(callerA.text.includes(fakeSecret), "caller A rehydrates its own placeholder");

    const callerB = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ "X-Tiara-Cloak-Session": "proc-b" }),
      body: JSON.stringify({ prompt: `replay ${placeholder}` }),
    });
    assert.equal(callerB.status, 200);
    assert.equal(callerB.text.includes(fakeSecret), false, "caller B must not rehydrate caller A's secret");
    assert.ok(callerB.text.includes(placeholder), "placeholder stays untouched for unrelated caller");

    // Same caller A keeps multi-turn placeholder continuity.
    const callerAAgain = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ "X-Tiara-Cloak-Session": "proc-a" }),
      body: JSON.stringify({ prompt: `continue ${placeholder}` }),
    });
    assert.equal(callerAAgain.status, 200);
    assert.ok(callerAAgain.text.includes(fakeSecret), "caller A rehydrates across its own turns");

    // 7. Credential-keyed isolation when no session header is supplied.
    const credA = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ "x-api-key": "cred-key-a" }),
      body: JSON.stringify({ prompt: `key is ${fakeSecret}` }),
    });
    assert.equal(credA.status, 200);
    const credPlaceholder = /\{\{TIARA_SECRET_\d+\}\}/.exec(upstreamBodies[upstreamBodies.length - 1])?.[0];
    assert.ok(credPlaceholder);
    const credB = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders({ "x-api-key": "cred-key-b" }),
      body: JSON.stringify({ prompt: `replay ${credPlaceholder}` }),
    });
    assert.equal(credB.text.includes(fakeSecret), false, "different credentials must not share vault entries");

    // 8. Anonymous callers get ephemeral vaults: no cross-caller rehydration across requests.
    const anonA = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders(),
      body: JSON.stringify({ prompt: `key is ${fakeSecret}` }),
    });
    assert.equal(anonA.status, 200);
    const anonPlaceholder = /\{\{TIARA_SECRET_\d+\}\}/.exec(upstreamBodies[upstreamBodies.length - 1])?.[0];
    const anonB = await rawRequest({
      port,
      reqPath: "/llm/anthropic/v1/messages",
      headers: jsonHeaders(),
      body: JSON.stringify({ prompt: `replay ${anonPlaceholder}` }),
    });
    assert.equal(anonB.text.includes(fakeSecret), false, "anonymous request must not rehydrate another caller's secret");

    // Privacy log still stores zero raw secret bytes.
    const rawLog = fs.readFileSync(privacyLog, "utf8");
    assert.equal(rawLog.includes(fakeSecret), false);
  } finally {
    if (prevPrivacyEnv === undefined) delete process.env.OPENTIARA_PRIVACY_LOG_PATH;
    else process.env.OPENTIARA_PRIVACY_LOG_PATH = prevPrivacyEnv;
    await hub.stop();
    await new Promise((resolve) => mockUpstream.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
