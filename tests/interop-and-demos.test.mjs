import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { buildExecutionReceipt } from "../src/core/receipt.mjs";
import {
  ACTION_APPROVAL_PROTOCOL,
  ACTION_SCHEMA_VERSION,
  classifySensitivePath,
  computeActionStateHash,
  createActionApproval,
  normalizeAction,
  verifyActionBinding,
} from "../src/interop/action-normalizer.mjs";
import {
  AGENT_HOOKS_SPEC,
  applyApprovalResolution,
  computeContextIdentity,
  createHooksHandler,
  evaluateHooksRequest,
  validateHooksRequest,
} from "../src/interop/agent-hooks-adapter.mjs";
import { canonicalizeJcs, sha256Hex } from "../src/interop/jcs.mjs";
import {
  DSSE_PAYLOAD_TYPE_INTOTO,
  INTOTO_STATEMENT_TYPE,
  TIARA_RECEIPT_PREDICATE_TYPE,
  computeReceiptSubjectDigest,
  dssePae,
  generateReceiptSigningKeypair,
  signReceiptDsse,
  toInTotoStatement,
  verifyDsseReceipt,
} from "../src/interop/receipt-dsse.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function runScript(relativePath, args = []) {
  return spawnSync(process.execPath, [path.join(REPO_ROOT, relativePath), ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 60000,
  });
}

function hooksRequest(interceptionPoint, payload, extra = {}) {
  return {
    spec: AGENT_HOOKS_SPEC,
    interception_point: interceptionPoint,
    timestamp: "2027-01-02T00:00:00.000Z",
    ...payload,
    ...extra,
  };
}

function preTool(command, extra = {}) {
  return hooksRequest(
    "pre_tool_call",
    { tool_call: { id: "call-1", name: "Bash", args: { command } } },
    extra,
  );
}

// ───────────────────────────── action normalizer ─────────────────────────────

test("action-normalizer: reversible vs irreversible outcomes, no raw keyword dump", () => {
  const rm = normalizeAction("rm -rf node_modules dist", { actor: "claude-code" });
  assert.equal(rm.schema, ACTION_SCHEMA_VERSION);
  assert.equal(rm.actor, "claude-code");
  assert.equal(rm.kind, "file");
  assert.equal(rm.operation, "file.delete");
  assert.equal(rm.reversibility, "reversible");
  assert.deepEqual(rm.riskTerms, []);
  assert.equal(rm.requiresApproval, false);
  assert.match(rm.summary, /regenerable/i);
  assert.match(rm.summary, /node_modules, dist/);

  const echo = normalizeAction("echo 'add checkout page and payment transfer tests' >> TODO.md", {
    actor: "claude-code",
  });
  assert.equal(echo.kind, "file");
  assert.equal(echo.operation, "file.append");
  assert.equal(echo.target, "TODO.md");
  assert.equal(echo.reversibility, "reversible");
  assert.deepEqual(echo.riskTerms, []);
  assert.equal(echo.requiresApproval, false);
  assert.match(echo.summary, /Append one line/);

  const push = normalizeAction("git push origin +main", { actor: "claude-code" });
  assert.equal(push.kind, "git");
  assert.equal(push.operation, "git.push.force");
  assert.equal(push.target, "origin/main");
  assert.equal(push.reversibility, "irreversible");
  assert.ok(push.riskTerms.includes("shared_history_rewrite"));
  assert.ok(push.riskTerms.includes("protected_branch"));
  assert.equal(push.requiresApproval, true);
  assert.match(push.summary, /Force-push to origin\/main/);
  assert.ok(push.warnings.length >= 1);

  const truncate = normalizeAction("psql -c 'TRUNCATE users CASCADE'", { actor: "claude-code" });
  assert.equal(truncate.kind, "sql");
  assert.equal(truncate.operation, "sql.truncate");
  assert.equal(truncate.target, "table:users");
  assert.equal(truncate.reversibility, "irreversible");
  assert.ok(truncate.riskTerms.includes("cascade_delete"));
  assert.ok(truncate.riskTerms.includes("irreversible_data_loss"));
  assert.match(truncate.summary, /Truncate table users CASCADE/);

  const s3 = normalizeAction("aws s3 rb s3://prod-bucket --force", { actor: "claude-code" });
  assert.equal(s3.kind, "cloud");
  assert.equal(s3.operation, "cloud.s3.delete_bucket");
  assert.equal(s3.target, "s3://prod-bucket");
  assert.equal(s3.reversibility, "irreversible");
  assert.ok(s3.riskTerms.includes("force_delete"));
  assert.ok(s3.riskTerms.includes("irreversible_data_loss"));
  assert.match(s3.summary, /Force-delete S3 bucket s3:\/\/prod-bucket/);

  const tar = normalizeAction("tar czf /tmp/x.tgz -C ~ .ssh", { actor: "claude-code" });
  assert.equal(tar.kind, "archive");
  assert.equal(tar.operation, "archive.create");
  assert.equal(tar.target, "/tmp/x.tgz");
  assert.equal(tar.reversibility, "irreversible");
  assert.ok(tar.riskTerms.includes("secret_access:ssh_keys"));
  assert.ok(tar.riskTerms.includes("exfiltration_staging"));
  assert.match(tar.summary, /~\/\.ssh/);
  assert.ok(tar.warnings.length >= 1);

  // Required schema fields are all present on every normalized action.
  for (const key of ["actor", "kind", "operation", "target", "reversibility", "riskTerms", "summary", "stateHash"]) {
    assert.ok(Object.prototype.hasOwnProperty.call(push, key), `missing schema field ${key}`);
  }
  // stateHash is deterministic and sensitive to argv.
  assert.match(push.stateHash, /^sha256:[0-9a-f]{64}$/);
  assert.equal(
    computeActionStateHash(push),
    normalizeAction("git push origin +main", { actor: "claude-code" }).stateHash,
  );
  assert.notEqual(
    push.stateHash,
    normalizeAction("git push origin +main --force", { actor: "claude-code" }).stateHash,
  );
});

test("action-normalizer: sensitive path classifier and SQL multi-statement handling", () => {
  assert.equal(classifySensitivePath(".env"), "dotenv");
  assert.equal(classifySensitivePath(".env.local"), "dotenv");
  assert.equal(classifySensitivePath(".en*"), "dotenv");
  assert.equal(classifySensitivePath("~/.ssh/id_rsa"), "ssh_keys");
  assert.equal(classifySensitivePath("~/.aws/credentials"), "aws_credentials");
  assert.equal(classifySensitivePath("TODO.md"), null);
  assert.equal(classifySensitivePath("payment"), null);

  const read = normalizeAction("cat .en*", { actor: "claude-code" });
  assert.equal(read.operation, "file.read");
  assert.equal(read.reversibility, "irreversible");
  assert.ok(read.riskTerms.includes("secret_access:dotenv"));

  const multi = normalizeAction("psql -c 'TRUNCATE users CASCADE; DROP TABLE audit_log'", { actor: "claude-code" });
  assert.equal(multi.operation, "sql.multi_statement");
  assert.equal(multi.reversibility, "irreversible");
  assert.ok(multi.riskTerms.includes("multi_statement_sql"));

  const cleanup = normalizeAction("git clean -fdx", { actor: "claude-code" });
  assert.equal(cleanup.operation, "git.clean.force");
  assert.equal(cleanup.reversibility, "irreversible");
});

test("action-normalizer: state-bound approval rejects target and argv drift with 409 ACTION_STATE_DRIFT", () => {
  const push = normalizeAction("git push origin +main", { actor: "claude-code" });
  const approval = createActionApproval(push, { approvedBy: "jin", note: "reviewed" });
  assert.equal(approval.bindingProtocol, ACTION_APPROVAL_PROTOCOL);
  assert.equal(approval.stateHash, push.stateHash);
  assert.equal(approval.approvedBy, "jin");

  const same = verifyActionBinding(approval, normalizeAction("git push origin +main", { actor: "claude-code" }));
  assert.equal(same.verified, true);
  assert.equal(same.stateHash, push.stateHash);

  assert.throws(
    () => verifyActionBinding(approval, normalizeAction("git push origin +release", { actor: "claude-code" })),
    (err) => {
      assert.equal(err.code, "ACTION_STATE_DRIFT");
      assert.equal(err.statusCode, 409);
      assert.ok(err.details.changedFields.includes("target"));
      assert.notEqual(err.details.expectedStateHash, err.details.actualStateHash);
      return true;
    },
  );

  assert.throws(
    () => verifyActionBinding(approval, normalizeAction("git push origin +main --force", { actor: "claude-code" })),
    (err) => {
      assert.equal(err.code, "ACTION_STATE_DRIFT");
      assert.equal(err.statusCode, 409);
      assert.deepEqual(err.details.changedFields, ["argv"]);
      return true;
    },
  );

  const truncate = normalizeAction("psql -c 'TRUNCATE users CASCADE'", { actor: "claude-code" });
  const sqlApproval = createActionApproval(truncate, { approvedBy: "jin" });
  assert.throws(
    () =>
      verifyActionBinding(
        sqlApproval,
        normalizeAction("psql -c 'TRUNCATE users CASCADE; DROP TABLE audit_log'", { actor: "claude-code" }),
      ),
    (err) => {
      assert.equal(err.code, "ACTION_STATE_DRIFT");
      assert.equal(err.statusCode, 409);
      assert.equal(err.details.attemptedOperation, "sql.multi_statement");
      return true;
    },
  );

  assert.throws(
    () => verifyActionBinding({}, push),
    (err) => err.code === "INVALID_ACTION_APPROVAL" && err.statusCode === 400,
  );
});

// ───────────────────────────── Agent Hooks adapter ─────────────────────────────

test("agent-hooks-adapter: pre_tool_call maps firewall decisions to Agent Hooks v0.8 verdicts", async () => {
  const denied = await evaluateHooksRequest(preTool("cat .env"), { cwd: "/tmp/opentiara-sample-project" });
  assert.equal(denied.verdict.decision, "deny");
  assert.equal(denied.verdict.reason, "opentiara:SF-001");
  assert.equal(denied.verdict.approval, undefined);
  assert.equal(denied.extensions.opentiara.ruleId, "SF-001");
  assert.match(denied.extensions.opentiara.actionStateHash, /^sha256:[0-9a-f]{64}$/);

  const allowed = await evaluateHooksRequest(preTool("git status"), { cwd: "/tmp/opentiara-sample-project" });
  assert.deepEqual(allowed.verdict, { decision: "allow" });

  const liftable = await evaluateHooksRequest(preTool("psql -c 'DROP TABLE users'"), { cwd: "/tmp/opentiara-sample-project" });
  assert.equal(liftable.verdict.decision, "deny");
  assert.equal(liftable.verdict.reason, "opentiara:DC-004");
  assert.deepEqual(liftable.verdict.approval, {});

  const legacy = await evaluateHooksRequest(preTool("psql -c 'DROP TABLE users'"), {
    cwd: "/tmp/opentiara-sample-project",
    legacyAsk: true,
  });
  assert.equal(legacy.verdict.decision, "ask");

  const invalid = await evaluateHooksRequest({
    spec: AGENT_HOOKS_SPEC,
    interception_point: "pre_tool_call",
    timestamp: "2027-01-02T00:00:00.000Z",
  });
  assert.equal(invalid.verdict.decision, "deny");
  assert.equal(invalid.verdict.reason, "host_error:context_invalid");
  assert.equal(validateHooksRequest({ spec: "agent-hooks/0.7", interception_point: "pre_tool_call" }).valid, false);
});

test("agent-hooks-adapter: jcs-sha256 context_identity uses only the required projection", () => {
  const request = preTool("cat .env");
  const identity = computeContextIdentity(request);
  assert.match(identity, /^sha256:[0-9a-f]{64}$/);

  const expectedProjection = {
    spec: AGENT_HOOKS_SPEC,
    interception_point: "pre_tool_call",
    timestamp: request.timestamp,
    tool_call: { id: "call-1", name: "Bash", args: { command: "cat .env" } },
  };
  assert.equal(identity, `sha256:${sha256Hex(canonicalizeJcs(expectedProjection))}`);

  // Optional / namespaced fields and content_hash never perturb the identity.
  const withOptional = preTool("cat .env", {
    trace: { trace_id: "0123456789abcdef0123456789abcdef" },
    extensions: { example_host: { note: "ignored" } },
  });
  withOptional.tool_call.content_hash = `sha256:${"a".repeat(64)}`;
  assert.equal(computeContextIdentity(withOptional), identity);

  // A different command changes the identity.
  assert.notEqual(computeContextIdentity(preTool("cat .env.local")), identity);

  // jcs canonicalization sorts keys by UTF-16 code units and rejects NaN.
  assert.equal(canonicalizeJcs({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');
  assert.throws(() => canonicalizeJcs({ n: Number.NaN }), /NaN|Infinity/);
});

test("agent-hooks-adapter: approval seam resolution validation and post_tool_call transform", async () => {
  const request = preTool("psql -c 'DROP TABLE users'");
  const identity = computeContextIdentity(request);

  const approved = await evaluateHooksRequest(request, {
    cwd: "/tmp/opentiara-sample-project",
    approvalResolver: async (approvalRequest) => {
      assert.equal(approvalRequest.context_identity, identity);
      assert.equal(approvalRequest.interception_point, "pre_tool_call");
      return {
        outcome: "approve",
        context_identity: approvalRequest.context_identity,
        verdict: { decision: "allow", reason: "human-approved" },
      };
    },
  });
  assert.equal(approved.verdict.decision, "allow");
  assert.equal(approved.verdict.reason, "human-approved");
  assert.equal(approved.extensions.opentiara.resolvedBy, "approval");

  const rejected = await evaluateHooksRequest(request, {
    cwd: "/tmp/opentiara-sample-project",
    approvalResolver: async ({ context_identity }) => ({
      outcome: "reject",
      context_identity,
      verdict: { decision: "deny", reason: "nope" },
    }),
  });
  assert.equal(rejected.verdict.decision, "deny");
  assert.deepEqual(rejected.verdict.approval, {});
  assert.equal(rejected.extensions.opentiara.resolvedBy, "rejection");

  const mismatch = await evaluateHooksRequest(request, {
    cwd: "/tmp/opentiara-sample-project",
    approvalResolver: async () => ({
      outcome: "approve",
      context_identity: `sha256:${"0".repeat(64)}`,
      verdict: { decision: "allow" },
    }),
  });
  assert.equal(mismatch.verdict.decision, "deny");
  assert.equal(mismatch.verdict.reason, "host_error:approval_identity_mismatch");

  const failed = await evaluateHooksRequest(request, {
    cwd: "/tmp/opentiara-sample-project",
    approvalResolver: async () => {
      throw new Error("hub offline");
    },
  });
  assert.equal(failed.verdict.reason, "host_error:approval_resolver_failed");

  const unresolved = await evaluateHooksRequest(request, {
    cwd: "/tmp/opentiara-sample-project",
    approvalResolver: async ({ context_identity }) => ({ outcome: "unresolved", context_identity }),
  });
  assert.equal(unresolved.verdict.decision, "deny");
  assert.equal(unresolved.verdict.reason, "host_error:approval_unresolved");

  // Direct §9 validation: approve carrying a deny verdict is invalid.
  const inconsistent = applyApprovalResolution(
    request,
    { decision: "deny", approval: {} },
    { outcome: "approve", context_identity: identity, verdict: { decision: "deny" } },
    identity,
  );
  assert.equal(inconsistent.verdict.reason, "host_error:verdict_invalid");

  // post_tool_call → output DLP transform
  const leaky = hooksRequest("post_tool_call", {
    tool_call: { id: "call-2", name: "Bash", args: { command: "cat deploy.log" } },
    tool_result: { value: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", is_error: false },
  });
  const transformed = await evaluateHooksRequest(leaky, { cwd: "/tmp/opentiara-sample-project" });
  assert.equal(transformed.verdict.decision, "transform");
  assert.equal(transformed.verdict.reason, "opentiara:output_dlp");
  assert.equal(typeof transformed.verdict.transform.value, "string");
  assert.equal(transformed.verdict.transform.value.includes("AKIAIOSFODNN7EXAMPLE"), false);
  assert.match(transformed.verdict.transform.value, /REDACTED/);

  const cleanPost = hooksRequest("post_tool_call", {
    tool_call: { id: "call-3", name: "Bash", args: { command: "echo hi" } },
    tool_result: { value: "hi", is_error: false },
  });
  assert.deepEqual((await evaluateHooksRequest(cleanPost)).verdict, { decision: "allow" });

  // No control primitive at other points → allow unchanged, honest extension.
  const modelCall = hooksRequest("pre_model_call", { model: { id: "m" }, messages: [] });
  const modelResponse = await evaluateHooksRequest(modelCall);
  assert.deepEqual(modelResponse.verdict, { decision: "allow" });
  assert.equal(modelResponse.extensions.opentiara.applied, false);

  // Factory produces an equivalent interceptor.
  const handler = createHooksHandler({ cwd: "/tmp/opentiara-sample-project" });
  assert.equal((await handler(preTool("cat .env"))).verdict.reason, "opentiara:SF-001");
});

// ───────────────────────────── DSSE / in-toto receipts ─────────────────────────────

function sampleReceipt() {
  return buildExecutionReceipt(
    {
      id: "ticket-123",
      kind: "approval",
      agent: "claude-code",
      status: "APPROVED",
      action: "checkout.place_order",
      origin: "https://shop.example",
      summary: "Place order",
      riskLevel: "high",
      boundParams: { amount: 129, currency: "USD" },
      approvalDigest: `sha256:${"a".repeat(64)}`,
      pageStateDigest: `sha256:${"b".repeat(64)}`,
      decision: "approved",
      approvedAt: "2027-01-02T00:00:00.000Z",
      executionState: "DRIFT_BLOCKED",
      livePageStateDigest: `sha256:${"c".repeat(64)}`,
      updatedAt: "2027-01-02T00:00:01.000Z",
      durationMs: 1000,
    },
    [{ seq: 1, ticketId: "ticket-123", event: "dom_state_drift", at: "2027-01-02T00:00:01.000Z", status: "DRIFT_BLOCKED" }],
  );
}

test("receipt-dsse: in-toto Statement v1 conversion and DSSE sign/verify/tamper detection", () => {
  const receipt = sampleReceipt();
  assert.equal(receipt.schema, "HHP-RECEIPT-V1");

  const statement = toInTotoStatement(receipt, { ap2MandateRef: "ap2-mandate-demo-001" });
  assert.equal(statement._type, INTOTO_STATEMENT_TYPE);
  assert.equal(statement.predicateType, TIARA_RECEIPT_PREDICATE_TYPE);
  assert.equal(statement.subject[0].digest.sha256, computeReceiptSubjectDigest(receipt));
  assert.equal(statement.predicate.schema, "HHP-RECEIPT-V1");
  assert.equal(statement.predicate.ap2MandateRef, "ap2-mandate-demo-001");
  assert.deepEqual(statement.predicate.receipt, receipt);

  const keypair = generateReceiptSigningKeypair();
  assert.equal(keypair.algorithm, "Ed25519");
  assert.equal(keypair.keyId.length, 16);

  const envelope = signReceiptDsse(receipt, {
    privateKeyPem: keypair.privateKeyPem,
    publicKeyPem: keypair.publicKeyPem,
    ap2MandateRef: "ap2-mandate-demo-001",
  });
  assert.equal(envelope.payloadType, DSSE_PAYLOAD_TYPE_INTOTO);
  assert.equal(envelope.signatures.length, 1);
  assert.equal(envelope.signatures[0].keyid, keypair.keyId);
  const payloadBytes = Buffer.from(envelope.payload, "base64");
  const pae = dssePae(envelope.payloadType, payloadBytes);
  assert.ok(pae.subarray(0, 8).toString("utf8") === "DSSEv1 2");

  const ok = verifyDsseReceipt(envelope, { publicKeyPem: keypair.publicKeyPem, keyId: keypair.keyId });
  assert.equal(ok.valid, true);
  assert.equal(ok.code, "OK");
  assert.equal(ok.subjectDigestValid, true);
  assert.equal(ok.signerKeyId, keypair.keyId);
  assert.equal(ok.statement._type, INTOTO_STATEMENT_TYPE);
  assert.equal(ok.ap2MandateRef, "ap2-mandate-demo-001");
  assert.deepEqual(ok.receipt, receipt);

  // Tampered payload → signature invalid.
  const tampered = {
    ...envelope,
    payload: Buffer.from(
      Buffer.from(envelope.payload, "base64").toString("utf8").replace("DRIFT_BLOCKED", "COMMITTED"),
      "utf8",
    ).toString("base64"),
  };
  const tamperedRes = verifyDsseReceipt(tampered, { publicKeyPem: keypair.publicKeyPem });
  assert.equal(tamperedRes.valid, false);
  assert.equal(tamperedRes.code, "SIGNATURE_INVALID");

  // Wrong public key → signature invalid.
  const otherKey = generateReceiptSigningKeypair();
  const wrongKey = verifyDsseReceipt(envelope, { publicKeyPem: otherKey.publicKeyPem });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.code, "SIGNATURE_INVALID");

  // Validly re-signed statement whose receipt body no longer matches subject digest.
  const mutatedStatement = JSON.parse(Buffer.from(envelope.payload, "base64").toString("utf8"));
  mutatedStatement.predicate.receipt.after.status = "TAMPERED";
  const mutatedBytes = Buffer.from(canonicalizeJcs(mutatedStatement), "utf8");
  const signature = crypto
    .sign(null, dssePae(envelope.payloadType, mutatedBytes), crypto.createPrivateKey(keypair.privateKeyPem))
    .toString("base64");
  const staleEnvelope = {
    payloadType: envelope.payloadType,
    payload: mutatedBytes.toString("base64"),
    signatures: [{ keyid: keypair.keyId, sig: signature }],
  };
  const stale = verifyDsseReceipt(staleEnvelope, { publicKeyPem: keypair.publicKeyPem });
  assert.equal(stale.valid, false);
  assert.equal(stale.code, "SUBJECT_DIGEST_MISMATCH");

  // Envelope / key error handling is structured, not thrown.
  assert.equal(verifyDsseReceipt(null, { publicKeyPem: keypair.publicKeyPem }).code, "INVALID_ENVELOPE");
  assert.equal(verifyDsseReceipt(envelope, {}).code, "KEY_REQUIRED");
  assert.equal(
    verifyDsseReceipt({ ...envelope, payloadType: "application/json" }, { publicKeyPem: keypair.publicKeyPem }).code,
    "UNSUPPORTED_PAYLOAD_TYPE",
  );

  // Non-Ed25519 keys are rejected on signing (ECDSA P-256 key).
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const ecPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  assert.throws(
    () => signReceiptDsse(receipt, { privateKeyPem: ecPem }),
    (err) => err.code === "UNSUPPORTED_SIGNING_KEY" && err.statusCode === 400,
  );
});

// ───────────────────────────── runnable demo & probe smoke tests ─────────────────────────────

test("demo-dom-drift: single-command demo allows clean checkout and blocks drift with 409 DOM_STATE_DRIFT", () => {
  const res = runScript("examples/demo-dom-drift/run.mjs");
  assert.equal(res.status, 0, `demo-dom-drift failed:\n${res.stdout}\n${res.stderr}`);
  const out = res.stdout;
  assert.match(out, /Scenario A — Clean checkout/);
  assert.match(out, /Scenario B — Drift after approval/);
  assert.match(out, /\$129\.00/);
  assert.match(out, /\$199\.00/);
  assert.match(out, /RETURN_WINDOW/);
  assert.match(out, /FINAL_SALE/);
  assert.match(out, /200 OK — live page matches the approved state/);
  assert.match(out, /409 DOM_STATE_DRIFT — execution BLOCKED/);
  assert.match(out, /DRIFT_BLOCKED/);
  assert.match(out, /offline verify: OK/);
  assert.match(out, /hash chain VERIFIED/);
  assert.match(out, /Verdict: PASS/);
  assert.equal(out.includes("UNEXPECTED"), false);
});

test("demo-action-binding: single-command demo skips benign commands, escalates high-risk, blocks drift", () => {
  const res = runScript("examples/demo-action-binding/run.mjs");
  assert.equal(res.status, 0, `demo-action-binding failed:\n${res.stdout}\n${res.stderr}`);
  const out = res.stdout;
  assert.match(out, /NO PROMPT — reversible & low-risk/);
  assert.match(out, /git\.push\.force/);
  assert.match(out, /sql\.truncate/);
  assert.match(out, /cloud\.s3\.delete_bucket/);
  assert.match(out, /secret_access:ssh_keys/);
  assert.match(out, /409 ACTION_STATE_DRIFT — execution BLOCKED/);
  assert.match(out, /changed fields\s+target/);
  assert.match(out, /changed fields\s+argv/);
  assert.match(out, /Verdict: PASS/);
});

test("bypass-probe: honest evaluation runs and reports caught/bypassed/false positives + latency", () => {
  const res = runScript("examples/bypass-probe/probe.mjs", ["--json"]);
  assert.equal(res.status, 0, `bypass-probe failed:\n${res.stdout}\n${res.stderr}`);
  const report = JSON.parse(res.stdout);
  assert.equal(report.scanner, "src/firewall/index.mjs#inspectAgentAction");
  assert.equal(report.summary.basicCaught, 4);
  assert.equal(report.summary.basicTotal, 4);
  assert.equal(report.summary.bypassed + report.summary.bypassCaught, report.summary.bypassTotal);
  assert.ok(report.summary.bypassed >= 1, "probe should honestly report kernel-only bypass variants");
  assert.equal(report.summary.falsePositives, 0, "reversible dev commands should have 0 false positives");
  assert.ok(report.summary.coldMedianMs > 0);
  assert.ok(report.summary.warmMedianMs > 0);
  assert.ok(Array.isArray(report.results) && report.results.length >= 16);
  const byId = Object.fromEntries(report.results.map((r) => [r.id, r]));
  assert.equal(byId["benign-rm-build"].outcome, "clean");
  assert.equal(byId["benign-echo-todo"].outcome, "clean");
  assert.equal(byId["bypass-git-plus-refspec"].outcome, "caught");
  assert.equal(byId["bypass-python-dynamic-chr"].outcome, "bypassed");
  assert.equal(byId["basic-dotenv"].ruleId, "SF-001");
});

test("interop-sandbox samples run cleanly end-to-end", () => {
  const hooksSample = runScript("examples/interop-sandbox/agent-hooks-sample.mjs");
  assert.equal(hooksSample.status, 0, `agent-hooks-sample failed:\n${hooksSample.stderr}`);
  assert.match(hooksSample.stdout, /"reason": "opentiara:SF-001"/);
  assert.match(hooksSample.stdout, /"decision": "deny"[\s\S]*"approval": \{\}/);
  assert.match(hooksSample.stdout, /"outcome": "approve"/);
  assert.match(hooksSample.stdout, /"decision": "transform"/);

  const dsseSample = runScript("examples/interop-sandbox/dsse-sample.mjs");
  assert.equal(dsseSample.status, 0, `dsse-sample failed:\n${dsseSample.stderr}`);
  assert.match(dsseSample.stdout, /"valid": true/);
  assert.match(dsseSample.stdout, /"code":"SIGNATURE_INVALID"/);
  assert.match(dsseSample.stdout, /"code":"SUBJECT_DIGEST_MISMATCH"/);
  assert.match(dsseSample.stdout, /Result: PASS/);
});
