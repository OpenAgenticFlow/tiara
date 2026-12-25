import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createOnePasswordSecretResolver } from "../providers/vault-1password-cli/index.mjs";
import { OpenTiaraClient } from "../src/client/index.mjs";
import { AuditLog, verifyAuditChain } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import { decodeBase32, generateTotp, parseOtpAuthUri, resolveTotpCode } from "../src/crypto/totp.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

test("RFC 6238 TOTP generator matches official test vectors, parses otpauth:// URIs, and 1Password CLI uses --otp for totp refs", async () => {
  // RFC 6238 Appendix B SHA-1 test vector: ASCII "12345678901234567890" at T = 59s -> 94287082 (8 digits)
  const rfcSecret = Buffer.from("12345678901234567890", "ascii");
  const v8 = generateTotp({ secret: rfcSecret, algorithm: "SHA1", digits: 8, period: 30, timestampMs: 59_000 });
  assert.equal(v8.code, "94287082");
  const v6 = generateTotp({ secret: rfcSecret, algorithm: "SHA1", digits: 6, period: 30, timestampMs: 59_000 });
  assert.equal(v6.code, "287082");

  // Base32 decode + otpauth:// URI
  assert.equal(decodeBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").toString("ascii"), "12345678901234567890");
  const uri = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30";
  const parsed = parseOtpAuthUri(uri);
  assert.equal(parsed.digits, 6);
  assert.equal(resolveTotpCode(uri, { timestampMs: 59_000 }).code, "287082");
  assert.equal(resolveTotpCode("492817", { timestampMs: 59_000 }).code, "492817");

  // 1Password CLI invokes `op item get <item> --vault <vault> --otp` for /totp fields
  let capturedArgs = null;
  const opResolver = createOnePasswordSecretResolver({
    execFileFn: (_bin, args) => {
      capturedArgs = args;
      return { stdout: "619420\n", stderr: "" };
    },
  });
  const opRes = await opResolver({ vaultRef: "op://Personal/GitHub/totp" });
  assert.equal(opRes.ok, true);
  assert.equal(opRes.secret, "619420");
  assert.deepEqual(capturedArgs, ["item", "get", "GitHub", "--vault", "Personal", "--otp"]);
});

test("Blind TOTP injects with 0 bytes to LLM (both 0s auto-inject and PAUSED_FOR_HUMAN gated) and logs hash-chained audit", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-p3a-"));
  const auditPath = path.join(tmpDir, "audit.jsonl");
  const auditLog = new AuditLog({ filePath: auditPath });
  const totpSecretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  const liveExpectedCode = resolveTotpCode(totpSecretB32).code;

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19241" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    auditLog,
    policy: parsePolicyObject({
      vault_bindings: {
        "keychain:github-totp": ["https://github.com"],
      },
    }),
    frameIntervalMs: 0,
    secretResolver: async () => ({ ok: true, secret: totpSecretB32, provider: "test-keychain" }),
  });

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

  try {
    const client = new OpenTiaraClient({ baseUrl, token: server.token });

    // 1. Instant 0-second Blind TOTP (requireApproval: false)
    const totpRes = await client.requestBlindTotp({
      origin: "https://github.com",
      vaultRef: "keychain:github-totp",
      selector: 'input[name="app_otp"]',
      requireApproval: false,
      wait: true,
    });
    assert.equal(totpRes.result.status, "injected");
    assert.equal(totpRes.result.masked, "••••••");
    assert.equal(totpRes.result.secretExposedToLlm, false);
    const serialized = JSON.stringify(totpRes);
    assert.equal(serialized.includes(totpSecretB32), false, "Base32 TOTP secret leaked!");
    assert.equal(serialized.includes(liveExpectedCode), false, "Live TOTP code leaked!");

    // 2. Gated Blind TOTP (requireApproval: true) pauses in PAUSED_FOR_HUMAN until approved
    const gated = await client.requestBlindTotp({
      origin: "https://admin.example.com",
      vaultRef: "keychain:admin-totp",
      selector: 'input[name="otp"]',
      requireApproval: true,
      wait: false,
    });
    assert.equal(gated.ticket.status, "PAUSED_FOR_HUMAN");
    await handoffQueue.approve(gated.ticket.id, { note: "approved totp" });
    const afterGated = await client.getTicket(gated.ticket.id);
    assert.equal(afterGated.status, "COMPLETED");
    assert.equal(afterGated.masked, "••••••");

    // 3. Sidecar Parameter Binding (#46): approve exact params, reject tampered, reject replay
    const bound = await client.requestApproval({
      action: "wire_transfer",
      summary: "Wire $42.00 to Kyoto Hotel",
      origin: "https://bank.example.com",
      riskLevel: "critical",
      boundParams: { amount: "$42.00", currency: "USD", recipient: "kyoto-hotel" },
      wait: false,
    });
    assert.equal(bound.ticket.status, "PAUSED_FOR_HUMAN");
    assert.ok(bound.ticket.approvalDigest.startsWith("sha256:"));

    // Before approval -> 403 APPROVAL_NOT_GRANTED
    await assert.rejects(
      () =>
        client.verifyExecution(bound.ticket.id, {
          action: "wire_transfer",
          origin: "https://bank.example.com",
          params: { amount: "$42.00", currency: "USD", recipient: "kyoto-hotel" },
        }),
      (err) => err.status === 403 && err.code === "APPROVAL_NOT_GRANTED",
    );

    await handoffQueue.approve(bound.ticket.id, { note: "approved transfer" });

    // Tampered amount -> 403 APPROVAL_BINDING_MISMATCH
    await assert.rejects(
      () =>
        client.verifyExecution(bound.ticket.id, {
          action: "wire_transfer",
          origin: "https://bank.example.com",
          params: { amount: "$4200.00", currency: "USD", recipient: "kyoto-hotel" },
        }),
      (err) => err.status === 403 && err.code === "APPROVAL_BINDING_MISMATCH",
    );

    // Exact match (different key order proves canonical sorting!) -> 200 verified
    const verified = await client.verifyExecution(bound.ticket.id, {
      action: "wire_transfer",
      origin: "https://bank.example.com",
      params: { recipient: "kyoto-hotel", currency: "USD", amount: "$42.00" },
    });
    assert.equal(verified.verified, true);
    assert.equal(verified.approvalDigest, bound.ticket.approvalDigest);

    // Replay attempt -> 409 APPROVAL_ALREADY_CONSUMED
    await assert.rejects(
      () =>
        client.verifyExecution(bound.ticket.id, {
          action: "wire_transfer",
          origin: "https://bank.example.com",
          params: { amount: "$42.00", currency: "USD", recipient: "kyoto-hotel" },
        }),
      (err) => err.status === 409 && err.code === "APPROVAL_ALREADY_CONSUMED",
    );

    // 4. Tamper-Evident Hash-Chained Audit Log (#45)
    const auditRes = await client.audit({ limit: 50 });
    assert.equal(auditRes.ok, true);
    assert.equal(auditRes.verification.valid, true);
    assert.ok(auditRes.entries.length >= 5);
    const auditDisk = fs.readFileSync(auditPath, "utf8");
    assert.equal(auditDisk.includes(totpSecretB32), false, "Audit log MUST NOT contain TOTP secret");
    assert.equal(auditDisk.includes(liveExpectedCode), false, "Audit log MUST NOT contain TOTP code");

    // CLI `opentiara audit verify --json` succeeds on intact chain
    const cliVerifyOk = spawnSync(process.execPath, [CLI_PATH, "audit", "verify", "--path", auditPath, "--json"], {
      encoding: "utf8",
    });
    assert.equal(cliVerifyOk.status, 0, cliVerifyOk.stderr);
    assert.equal(JSON.parse(cliVerifyOk.stdout).valid, true);

    // Tamper 1 byte in audit.jsonl -> verifyAuditChain & CLI catch exact brokenAtSeq!
    const lines = auditDisk.trim().split("\n");
    const tampered = JSON.parse(lines[1]);
    tampered.action = "tampered_action";
    lines[1] = JSON.stringify(tampered);
    fs.writeFileSync(auditPath, `${lines.join("\n")}\n`, "utf8");

    const broken = verifyAuditChain(auditPath);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, 2);

    const cliVerifyFail = spawnSync(process.execPath, [CLI_PATH, "audit", "verify", "--path", auditPath, "--json"], {
      encoding: "utf8",
    });
    assert.equal(cliVerifyFail.status, 1);
    assert.equal(JSON.parse(cliVerifyFail.stdout).valid, false);
  } finally {
    await server.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
