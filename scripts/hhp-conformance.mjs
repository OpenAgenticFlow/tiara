#!/usr/bin/env node
/**
 * HHP v1.0 Language-Agnostic Cross-Runtime Conformance Suite.
 * Validates both the Node.js Core Hub and the compiled Rust `tiara-rs` daemon
 * against the exact same black-box HTTP, E2E crypto, ECDSA device-signing,
 * CSRF, zero-leak, and PAUSED_FOR_HUMAN security contract.
 *
 * Usage:
 *   node scripts/hhp-conformance.mjs [--node-only | --rust-only] [--rust-bin <path>]
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AUDIT_ANCHOR_PROTOCOL,
  buildAuditAnchorSigningPayload,
} from "../src/core/audit-anchor.mjs";
import { RECEIPT_SCHEMA_VERSION } from "../src/core/receipt.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  APPROVE_SIGNING_ALGORITHM,
  buildApprovalSigningPayload,
} from "../src/crypto/device-signing.mjs";
import { E2E_CONTENT_TYPE, encryptEnvelope } from "../src/crypto/e2e.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on("error", reject);
  });
}

function findRustBin(explicitPath) {
  if (explicitPath && fs.existsSync(explicitPath)) return explicitPath;
  const candidates = [
    path.join(REPO_ROOT, "tiara-rs/target/x86_64-unknown-linux-musl/release/tiara-rs"),
    path.join(REPO_ROOT, "tiara-rs/target/release/tiara-rs"),
    path.join(REPO_ROOT, "tiara-rs/target/debug/tiara-rs"),
  ].filter((p) => fs.existsSync(p));
  if (candidates.length === 0) return null;
  candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  return candidates[0];
}

async function runHhpConformance(label, baseUrl, pairToken) {
  console.log(`\n[conformance] Testing ${label} (${baseUrl})...`);
  const bearer = { Authorization: `Bearer ${pairToken}` };

  // 1. Unauthenticated access MUST be rejected (401)
  const unauth = await fetch(`${baseUrl}/api/status`);
  assert.equal(unauth.status, 401, `${label}: unauthenticated /api/status must return 401`);

  // 2. Pairing mints rotated SameSite=Lax (+ Secure on HTTPS) cookie + CSRF guard
  const pairRes = await fetch(`${baseUrl}/auth/pair`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Forwarded-Proto": "https",
    },
    body: JSON.stringify({ token: pairToken }),
  });
  assert.equal(pairRes.status, 200, `${label}: /auth/pair must succeed`);
  const setCookie = pairRes.headers.get("set-cookie") || "";
  assert.equal(setCookie.includes("HttpOnly"), true, `${label}: cookie must be HttpOnly`);
  assert.equal(setCookie.includes("SameSite=Strict"), true, `${label}: cookie must be SameSite=Strict`);
  assert.equal(setCookie.includes("Secure"), true, `${label}: HTTPS cookie must be Secure`);
  assert.equal(setCookie.includes(pairToken), false, `${label}: session cookie must be rotated`);
  const cookiePair = setCookie.split(";")[0];

  const csrfRes = await fetch(`${baseUrl}/api/kill-all`, {
    method: "POST",
    headers: {
      Cookie: cookiePair,
      "Sec-Fetch-Site": "cross-site",
      "Content-Type": "application/json",
    },
    body: "{}",
  });
  assert.equal(csrfRes.status, 403, `${label}: cross-site cookie mutation must be blocked (403)`);

  // 3. E2E Public Key Discovery (tiara-e2e-v1)
  const pkRes = await fetch(`${baseUrl}/api/crypto/pubkey`, { headers: bearer });
  assert.equal(pkRes.status, 200, `${label}: /api/crypto/pubkey must return 200`);
  const pk = await pkRes.json();
  assert.equal(pk.protocol, "tiara-e2e-v1");
  assert.equal(pk.curve, "P-256");
  assert.equal(pk.keyId.length, 16);
  const pubRaw = Buffer.from(pk.pub, "base64url");
  assert.equal(pubRaw.length, 65);
  assert.equal(pubRaw[0], 0x04);

  // 4. tiara-e2e-v1 encrypted Blind OTP + zero-leak + replay rejection
  const canaryOtp = "749261";
  const createOtpEnv = encryptEnvelope({
    hubPub: pk.pub,
    hubKeyId: pk.keyId,
    method: "POST",
    pathname: "/api/handoffs",
    payload: {
      kind: "blind_otp",
      agent: "hhp-conformance",
      origin: "https://conformance.example.com",
      selector: 'input[name="otp"]',
    },
  });
  const otpCreateRes = await fetch(`${baseUrl}/api/handoffs`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": E2E_CONTENT_TYPE },
    body: JSON.stringify(createOtpEnv),
  });
  assert.equal(otpCreateRes.status, 201);
  const otpTicket = (await otpCreateRes.json()).ticket;
  assert.equal(otpTicket.status, "AWAITING_OTP");

  const otpWireEnv = encryptEnvelope({
    hubPub: pk.pub,
    hubKeyId: pk.keyId,
    method: "POST",
    pathname: "/api/otp/webhook",
    payload: {
      runId: otpTicket.id,
      origin: "https://conformance.example.com",
      message: `Your code is ${canaryOtp}`,
      source: "conformance_e2e",
    },
  });
  const otpWireStr = JSON.stringify(otpWireEnv);
  assert.equal(otpWireStr.includes(canaryOtp), false, `${label}: OTP must not appear on wire`);

  const deliverRes = await fetch(`${baseUrl}/api/otp/webhook`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": E2E_CONTENT_TYPE },
    body: otpWireStr,
  });
  assert.equal(deliverRes.status, 200);
  const receipt = await deliverRes.json();
  assert.equal(receipt.masked, "••••••");
  assert.equal(JSON.stringify(receipt).includes(canaryOtp), false);

  const replayRes = await fetch(`${baseUrl}/api/otp/webhook`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": E2E_CONTENT_TYPE },
    body: otpWireStr,
  });
  assert.equal(replayRes.status, 409, `${label}: replayed E2E envelope must return 409`);

  // 5. HHP-APPROVE-V1 Hardware/Device ECDSA P-256 registration, signing & forgery rejection
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spkiB64 = publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  const regRes = await fetch(`${baseUrl}/api/devices/register`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({
      publicKeySpki: spkiB64,
      deviceLabel: "HHP Conformance Signer",
      hardwareBacked: true,
      algorithm: APPROVE_SIGNING_ALGORITHM,
    }),
  });
  assert.equal(regRes.status, 200);
  const reg = await regRes.json();
  assert.equal(reg.keyId.length, 16);

  const appCreateRes = await fetch(`${baseUrl}/api/handoffs`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({
      kind: "approval",
      agent: "hhp-conformance",
      action: "confirm_booking",
      summary: "Confirm $0 conformance booking",
      origin: "https://conformance.example.com",
      risk_level: "critical",
    }),
  });
  assert.equal(appCreateRes.status, 201);
  const appTicket = (await appCreateRes.json()).ticket;
  assert.equal(appTicket.status, "PAUSED_FOR_HUMAN");
  assert.ok(appTicket.approvalNonce, `${label}: approval ticket must have approvalNonce`);

  // Forged signature MUST be rejected (403)
  const forgedPayload = buildApprovalSigningPayload({
    ticketId: appTicket.id,
    origin: appTicket.origin,
    action: "forged_action",
    riskLevel: appTicket.riskLevel,
    approvalNonce: appTicket.approvalNonce,
  });
  const forgedSig = crypto.sign("sha256", forgedPayload, privateKey).toString("base64url");
  const forgedRes = await fetch(`${baseUrl}/api/handoffs/${appTicket.id}/approve`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({
      deviceKeyId: reg.keyId,
      deviceSignature: forgedSig,
      signedNonce: appTicket.approvalNonce,
    }),
  });
  assert.equal(forgedRes.status, 403, `${label}: forged ECDSA signature must return 403`);

  // Valid ECDSA P-256 signature over E2E envelope MUST succeed
  const validPayload = buildApprovalSigningPayload({
    ticketId: appTicket.id,
    origin: appTicket.origin,
    action: appTicket.action,
    riskLevel: appTicket.riskLevel,
    approvalNonce: appTicket.approvalNonce,
    approvalDigest: appTicket.approvalDigest || "",
  });
  const validSig = crypto.sign("sha256", validPayload, privateKey).toString("base64url");
  const approveEnv = encryptEnvelope({
    hubPub: pk.pub,
    hubKeyId: pk.keyId,
    method: "POST",
    pathname: `/api/handoffs/${appTicket.id}/approve`,
    payload: {
      note: "Conformance ECDSA signed",
      deviceKeyId: reg.keyId,
      deviceSignature: validSig,
      signedNonce: appTicket.approvalNonce,
    },
  });
  const okApproveRes = await fetch(`${baseUrl}/api/handoffs/${appTicket.id}/approve`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": E2E_CONTENT_TYPE },
    body: JSON.stringify(approveEnv),
  });
  assert.equal(okApproveRes.status, 200);
  const approved = (await okApproveRes.json()).ticket;
  assert.equal(approved.status, "APPROVED");
  assert.equal(approved.approvalAttestation?.verified, true);
  assert.equal(approved.approvalAttestation?.keyId, reg.keyId);

  // 6. Kill Switch halts pending tickets cleanly
  await fetch(`${baseUrl}/api/handoffs`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({
      kind: "approval",
      agent: "hhp-conformance",
      action: "delete_account",
      summary: "Should be halted by kill switch",
      origin: "https://conformance.example.com",
    }),
  });
  const killRes = await fetch(`${baseUrl}/api/kill-all`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(killRes.status, 200);
  const killBody = await killRes.json();
  assert.equal(killBody.ok, true);
  assert.equal(killBody.stoppedHandoffIds.length >= 1, true);

  // 7. Authenticated Streamable HTTP MCP transport (/mcp)
  const mcpUnauth = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
  });
  assert.equal(mcpUnauth.status, 401, `${label}: unauthenticated /mcp must return 401`);

  const mcpInit = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
  });
  assert.equal(mcpInit.status, 200, `${label}: /mcp initialize must return 200`);
  assert.ok(mcpInit.headers.get("mcp-session-id"), `${label}: /mcp initialize must return Mcp-Session-Id`);

  const mcpTools = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  assert.equal(mcpTools.status, 200);
  const mcpToolsJson = await mcpTools.json();
  assert.equal(Array.isArray(mcpToolsJson.result?.tools) && mcpToolsJson.result.tools.length >= 5, true);

  // 8. HHP-RECEIPT-V1 & HHP-AUDIT-ANCHOR-V1 cross-runtime parity
  const receiptRes = await fetch(`${baseUrl}/api/handoffs/${appTicket.id}/receipt`, { headers: bearer });
  assert.equal(receiptRes.status, 200, `${label}: /api/handoffs/:id/receipt must return 200`);
  const receiptBody = await receiptRes.json();
  assert.equal(receiptBody.receipt.schema, RECEIPT_SCHEMA_VERSION);
  assert.equal(receiptBody.receipt.ticketId, appTicket.id);
  assert.equal(receiptBody.receipt.approved.approvalAttestation?.verified, true);
  assert.equal(JSON.stringify(receiptBody).includes(canaryOtp), false);

  const receiptsListRes = await fetch(`${baseUrl}/api/receipts`, { headers: bearer });
  assert.equal(receiptsListRes.status, 200);
  const receiptsList = await receiptsListRes.json();
  assert.ok(
    Array.isArray(receiptsList.receipts) &&
      receiptsList.receipts.some((r) => r.ticketId === appTicket.id),
    `${label}: /api/receipts must include approved ticket receipt`,
  );

  const headRes = await fetch(`${baseUrl}/api/audit/head`, { headers: bearer });
  assert.equal(headRes.status, 200, `${label}: /api/audit/head must return 200`);
  const headBody = await headRes.json();
  assert.equal(headBody.protocol, AUDIT_ANCHOR_PROTOCOL);
  assert.equal(headBody.head.seq >= 1, true);
  assert.match(headBody.head.headHash, /^[0-9a-f]{64}$/);

  const anchoredAt = new Date().toISOString();
  const anchorPayload = buildAuditAnchorSigningPayload({
    seq: headBody.head.seq,
    headHash: headBody.head.headHash,
    anchoredAt,
    hubId: "",
  });
  const forgedAnchorSig = crypto
    .sign("sha256", Buffer.from("forged-anchor-payload"), privateKey)
    .toString("base64url");
  const forgedAnchorRes = await fetch(`${baseUrl}/api/audit/anchor`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({
      seq: headBody.head.seq,
      headHash: headBody.head.headHash,
      anchoredAt,
      deviceId: reg.keyId,
      signature: forgedAnchorSig,
    }),
  });
  assert.equal(forgedAnchorRes.status, 403, `${label}: forged audit anchor co-signature must return 403`);

  const validAnchorSig = crypto.sign("sha256", anchorPayload, privateKey).toString("base64url");
  const okAnchorRes = await fetch(`${baseUrl}/api/audit/anchor`, {
    method: "POST",
    headers: { ...bearer, "Content-Type": "application/json" },
    body: JSON.stringify({
      seq: headBody.head.seq,
      headHash: headBody.head.headHash,
      anchoredAt,
      deviceId: reg.keyId,
      signature: validAnchorSig,
    }),
  });
  assert.equal(okAnchorRes.status, 200, `${label}: valid audit anchor co-signature must return 200`);
  const okAnchorBody = await okAnchorRes.json();
  assert.equal(okAnchorBody.anchor.protocol, AUDIT_ANCHOR_PROTOCOL);
  assert.equal(okAnchorBody.anchor.reason, "cosigned");
  assert.equal(okAnchorBody.anchor.cosignature?.deviceId, reg.keyId);
  assert.equal(okAnchorBody.anchor.cosignature?.signature, validAnchorSig);

  const headAfterRes = await fetch(`${baseUrl}/api/audit/head`, { headers: bearer });
  const headAfter = await headAfterRes.json();
  assert.equal(headAfter.latestAnchor?.seq, headBody.head.seq);

  console.log(`  ✓ ${label} PASSED all 8 HHP v1.0 conformance suites!`);
}

async function main() {
  const args = process.argv.slice(2);
  const nodeOnly = args.includes("--node-only");
  const rustOnly = args.includes("--rust-only");
  const binIdx = args.indexOf("--rust-bin");
  const explicitRustBin = binIdx !== -1 ? args[binIdx + 1] : null;

  if (!rustOnly) {
    const vault = new BlindOtpVault();
    const simulatorNode = new SimulatorNode();
    const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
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
    try {
      await runHhpConformance("Node.js Core Hub", `http://${addr.host}:${addr.port}`, server.token);
    } finally {
      await server.stop();
    }
  }

  if (!nodeOnly) {
    const rustBin = findRustBin(explicitRustBin);
    if (!rustBin) {
      if (rustOnly) {
        throw new Error("tiara-rs binary not found; build with cargo build --manifest-path tiara-rs/Cargo.toml");
      }
      console.log("\n[conformance] Skipping Rust tiara-rs (binary not built yet; run cargo build first).");
    } else {
      const port = await getFreePort();
      const token = crypto.randomBytes(18).toString("hex");
      const proc = spawn(rustBin, ["serve", "--host", "127.0.0.1", "--port", String(port), "--token", token], {
        stdio: "ignore",
      });
      const baseUrl = `http://127.0.0.1:${port}`;
      try {
        let up = false;
        for (let i = 0; i < 40; i += 1) {
          try {
            const r = await fetch(`${baseUrl}/api/status`, {
              headers: { Authorization: `Bearer ${token}` },
              signal: AbortSignal.timeout(500),
            });
            if (r.status === 200) {
              up = true;
              break;
            }
          } catch {
            // waiting for startup
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        assert.ok(up, `Rust tiara-rs daemon did not start on ${baseUrl}`);
        await runHhpConformance("Rust tiara-rs Daemon", baseUrl, token);
      } finally {
        try {
          proc.kill("SIGTERM");
        } catch {
          // ignore
        }
      }
    }
  }

  console.log("\nALL HHP v1.0 CROSS-RUNTIME CONFORMANCE CHECKS PASSED!");
}

main().catch((err) => {
  console.error("[conformance] FAILED:", err?.message || err);
  process.exit(1);
});
