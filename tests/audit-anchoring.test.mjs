import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import {
  AUDIT_ANCHOR_PROTOCOL,
  AuditAnchorManager,
  assertSafeAnchorWebhookUrl,
  buildAuditAnchorSigningPayload,
  verifyAnchorCosignature,
} from "../src/core/audit-anchor.mjs";
import { AuditLog, verifyAuditAgainstAnchor } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import { SimulatorNode } from "../src/nodes/simulator.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

function makeP256KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  return {
    publicKey,
    privateKey,
    publicKeySpki: spkiDer.toString("base64url"),
    keyId: crypto.createHash("sha256").update(spkiDer).digest("hex").slice(0, 16),
  };
}

test("assertSafeAnchorWebhookUrl permits HTTPS & loopback HTTP, rejects plaintext remote HTTP", () => {
  assert.equal(assertSafeAnchorWebhookUrl("https://anchors.example.com/hook"), "https://anchors.example.com/hook");
  assert.equal(assertSafeAnchorWebhookUrl("http://127.0.0.1:8080/hook"), "http://127.0.0.1:8080/hook");
  assert.equal(assertSafeAnchorWebhookUrl("http://localhost:8080/hook"), "http://localhost:8080/hook");
  assert.equal(assertSafeAnchorWebhookUrl("http://[::1]:8080/hook"), "http://[::1]:8080/hook");
  assert.throws(
    () => assertSafeAnchorWebhookUrl("http://evil.example.com/hook"),
    (err) => err.code === "INSECURE_ANCHOR_WEBHOOK_URL" && err.statusCode === 400,
  );
  assert.throws(
    () => assertSafeAnchorWebhookUrl("ftp://anchors.example.com/hook"),
    (err) => err.code === "INSECURE_ANCHOR_WEBHOOK_URL",
  );
});

test("verifyAnchorCosignature supports both DER and IEEE-P1363 ECDSA P-256 signatures and rejects forgery", () => {
  const kp = makeP256KeyPair();
  const other = makeP256KeyPair();
  const anchoredAt = "2026-12-23T00:00:00.000Z";
  const headHash = "a".repeat(64);
  const payload = buildAuditAnchorSigningPayload({ seq: 3, headHash, anchoredAt, hubId: "hub-1" });

  const derSig = crypto.sign("sha256", payload, kp.privateKey).toString("base64url");
  const ieeeSig = crypto
    .sign("sha256", payload, { key: kp.privateKey, dsaEncoding: "ieee-p1363" })
    .toString("base64url");

  assert.equal(
    verifyAnchorCosignature({ seq: 3, headHash, anchoredAt, hubId: "hub-1", cosignature: { signature: derSig } }, { publicKeySpki: kp.publicKeySpki }),
    true,
  );
  assert.equal(
    verifyAnchorCosignature({ seq: 3, headHash, anchoredAt, hubId: "hub-1", cosignature: { signature: ieeeSig } }, { publicKeySpki: kp.publicKeySpki }),
    true,
  );
  // Wrong key fails
  assert.equal(
    verifyAnchorCosignature({ seq: 3, headHash, anchoredAt, hubId: "hub-1", cosignature: { signature: ieeeSig } }, { publicKeySpki: other.publicKeySpki }),
    false,
  );
  // Tampered hash fails
  assert.equal(
    verifyAnchorCosignature({ seq: 3, headHash: "b".repeat(64), anchoredAt, hubId: "hub-1", cosignature: { signature: derSig } }, { publicKeySpki: kp.publicKeySpki }),
    false,
  );
});

test("verifyAuditAgainstAnchor detects truncation and full-rewrite tampering", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-anchor-verify-"));
  const auditPath = path.join(tmpDir, "audit.jsonl");
  try {
    const log = new AuditLog({ filePath: auditPath });
    log.record({ event: "approval_requested", ticketId: "t1" });
    log.record({ event: "approved", ticketId: "t1", decision: "approved" });
    const head = log.getHead();
    assert.equal(head.seq, 2);

    const anchor = { protocol: AUDIT_ANCHOR_PROTOCOL, seq: head.seq, headHash: head.headHash, anchoredAt: new Date().toISOString() };
    assert.equal(verifyAuditAgainstAnchor(auditPath, anchor).valid, true);

    // Append a 3rd entry -> still valid because seq 2 hash matches anchor
    log.record({ event: "execution_verified", ticketId: "t1" });
    assert.equal(verifyAuditAgainstAnchor(auditPath, anchor).valid, true);

    // Truncate back to 1 entry -> ANCHOR_TRUNCATED_OR_MISSING
    const lines = fs.readFileSync(auditPath, "utf8").trim().split("\n");
    fs.writeFileSync(auditPath, `${lines[0]}\n`);
    const truncRes = verifyAuditAgainstAnchor(auditPath, anchor);
    assert.equal(truncRes.valid, false);
    assert.equal(truncRes.code, "ANCHOR_TRUNCATED_OR_MISSING");

    // Rewrite completely from seq 1 with a fresh valid chain -> ANCHOR_HASH_MISMATCH
    fs.unlinkSync(auditPath);
    const rewritten = new AuditLog({ filePath: auditPath });
    rewritten.record({ event: "fake_1", ticketId: "x1" });
    rewritten.record({ event: "fake_2", ticketId: "x2" });
    const mismatchRes = verifyAuditAgainstAnchor(auditPath, anchor);
    assert.equal(mismatchRes.valid, false);
    assert.equal(mismatchRes.code, "ANCHOR_HASH_MISMATCH");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("AuditAnchorManager writes 0600 file and delivers HMAC-signed webhook payload", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-anchor-hook-"));
  const anchorFile = path.join(tmpDir, "anchors.jsonl");
  const secret = "anchor-hmac-test-secret";
  let received = null;

  const hookServer = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c.toString("utf8"); });
    req.on("end", () => {
      received = { headers: req.headers, body };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => hookServer.listen(0, "127.0.0.1", r));

  try {
    const port = hookServer.address().port;
    const mgr = new AuditAnchorManager({
      mode: "per-approval",
      filePath: anchorFile,
      webhookUrl: `http://127.0.0.1:${port}/anchor`,
      webhookSecret: secret,
      hubId: "hub-test",
    });

    const record = await mgr.anchorHead({ seq: 5, headHash: "c".repeat(64), count: 5 }, { reason: "approval" });
    assert.equal(record.protocol, AUDIT_ANCHOR_PROTOCOL);
    assert.equal(fs.existsSync(anchorFile), true);
    const mode = fs.statSync(anchorFile).mode & 0o777;
    if (process.platform !== "win32") assert.equal(mode, 0o600);

    assert.ok(received);
    const expectedMac = `sha256=${crypto.createHmac("sha256", secret).update(received.body, "utf8").digest("hex")}`;
    assert.equal(received.headers["x-tiara-anchor-signature"], expectedMac);
    assert.equal(received.headers["x-tiara-anchor-protocol"], AUDIT_ANCHOR_PROTOCOL);
  } finally {
    hookServer.closeAllConnections?.();
    await new Promise((r) => hookServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("HTTP GET /api/audit/head and POST /api/audit/anchor with registered P-256 device co-signature", async () => {
  const kp = makeP256KeyPair();
  const auditLog = new AuditLog({ filePath: null });
  auditLog.record({ event: "boot", note: "ready" });
  const anchorMgr = new AuditAnchorManager({ mode: "off", hubId: "hub-http" });

  const vault = new BlindOtpVault();
  const queue = new HandoffQueue({
    vault,
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: null,
    auditLog,
  });

  const mockOrchestrator = Object.assign(new EventTarget(), {
    listWorkflows: () => [],
    listRuns: () => [],
    killAll: () => {},
  });
  const server = createTiaraServer({
    orchestrator: mockOrchestrator,
    handoffQueue: queue,
    vault,
    chromeCdpNode: null,
    host: "127.0.0.1",
    port: 0,
    auditAnchorManager: anchorMgr,
  });
  const addr = await server.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const headers = { Authorization: `Bearer ${server.token}`, "Content-Type": "application/json" };

  try {
    // Register device key
    const regRes = await fetch(`${baseUrl}/api/devices/register`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        publicKeySpki: kp.publicKeySpki,
        deviceLabel: "Test Phone",
        hardwareBacked: true,
      }),
    });
    assert.equal(regRes.status, 200);

    // Fetch current head
    const headRes = await fetch(`${baseUrl}/api/audit/head`, { headers });
    assert.equal(headRes.status, 200);
    const headData = await headRes.json();
    assert.equal(headData.protocol, AUDIT_ANCHOR_PROTOCOL);
    assert.equal(headData.head.seq, 1);

    // Co-sign head and submit
    const anchoredAt = new Date().toISOString();
    const payload = buildAuditAnchorSigningPayload({
      seq: headData.head.seq,
      headHash: headData.head.headHash,
      anchoredAt,
      hubId: "hub-http",
    });
    const signature = crypto
      .sign("sha256", payload, { key: kp.privateKey, dsaEncoding: "ieee-p1363" })
      .toString("base64url");

    const postRes = await fetch(`${baseUrl}/api/audit/anchor`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        seq: headData.head.seq,
        headHash: headData.head.headHash,
        anchoredAt,
        deviceId: kp.keyId,
        signature,
        hubId: "hub-http",
      }),
    });
    assert.equal(postRes.status, 200);
    const postData = await postRes.json();
    assert.equal(postData.ok, true);
    assert.equal(postData.anchor.cosignature.deviceId, kp.keyId);

    // Invalid signature rejected 403
    const badRes = await fetch(`${baseUrl}/api/audit/anchor`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        seq: headData.head.seq,
        headHash: headData.head.headHash,
        anchoredAt,
        deviceId: kp.keyId,
        signature: Buffer.alloc(64, 7).toString("base64url"),
        hubId: "hub-http",
      }),
    });
    assert.equal(badRes.status, 403);
  } finally {
    await server.stop();
  }
});

test("CLI: opentiara audit anchor --out & verify --anchor (pass intact, exit 1 truncated)", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-audit-cli-"));
  const auditPath = path.join(tmpDir, "audit.jsonl");
  const anchorPath = path.join(tmpDir, "anchor.json");
  try {
    const log = new AuditLog({ filePath: auditPath });
    log.record({ event: "e1", ticketId: "t1" });
    log.record({ event: "e2", ticketId: "t2" });

    const { stdout: anchorOut } = await execFileAsync(process.execPath, [
      CLI_PATH, "audit", "anchor", "--path", auditPath, "--out", anchorPath, "--json",
    ]);
    const anchorJson = JSON.parse(anchorOut);
    assert.equal(anchorJson.seq, 2);
    assert.equal(anchorJson.protocol, AUDIT_ANCHOR_PROTOCOL);

    const { stdout: verifyOut } = await execFileAsync(process.execPath, [
      CLI_PATH, "audit", "verify", "--path", auditPath, "--anchor", anchorPath, "--json",
    ]);
    const verifyJson = JSON.parse(verifyOut);
    assert.equal(verifyJson.valid, true);
    assert.equal(verifyJson.anchoredSeq, 2);

    // Truncate log -> verify exits 1
    const firstLine = fs.readFileSync(auditPath, "utf8").trim().split("\n")[0];
    fs.writeFileSync(auditPath, `${firstLine}\n`);
    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, "audit", "verify", "--path", auditPath, "--anchor", anchorPath]),
      (err) => err.code === 1 && /truncated|missing/i.test(err.stderr),
    );

    // policy parses audit_anchoring block
    const parsedPolicy = parsePolicyObject({
      audit_anchoring: { mode: "periodic", interval_sec: 120, file_path: anchorPath },
    });
    assert.equal(parsedPolicy.audit_anchoring.mode, "periodic");
    assert.equal(parsedPolicy.audit_anchoring.interval_sec, 120);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
