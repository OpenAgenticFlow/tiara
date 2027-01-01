#!/usr/bin/env node
/**
 * OpenTiara killer demo 2 — Action normalization & state-bound approval for
 * shell / git / SQL / cloud commands.
 *
 *   node examples/demo-action-binding/run.mjs
 *
 * Shows why outcome-aware normalization beats a regex keyword tripwire:
 *   - `rm -rf node_modules dist` and `echo '... payment transfer tests' >> TODO.md`
 *     are reversible and low-risk → no approval prompt, no false positive.
 *   - `git push origin +main`, `psql -c 'TRUNCATE users CASCADE'`,
 *     `aws s3 rb s3://prod-bucket --force`, `tar czf /tmp/x.tgz -C ~ .ssh`
 *     are irreversible → clear human-readable outcome summary + risk warnings.
 *   - Approving an action binds its `stateHash`; changing the target or argv
 *     before execution rejects cleanly with `409 ACTION_STATE_DRIFT`.
 *
 * Uses the real normalizer in src/interop/action-normalizer.mjs. Nothing is executed.
 */

import { SecurityInvariantError } from "../../src/guard/index.mjs";
import {
  createActionApproval,
  normalizeAction,
  verifyActionBinding,
} from "../../src/interop/action-normalizer.mjs";

const t0 = performance.now();
function stamp() {
  const sec = (performance.now() - t0) / 1000;
  return `T+${sec.toFixed(3).padStart(6, "0")}s`;
}
function line(text = "") {
  console.log(text ? `[${stamp()}] ${text}` : "");
}
function detail(text) {
  console.log(`            ${text}`);
}
function shortHash(hash) {
  return `${hash.slice(0, 18)}…${hash.slice(-8)}`;
}

const CASES = [
  { command: "rm -rf node_modules dist", expectApproval: false, note: "benign build cleanup" },
  {
    command: "echo 'add checkout page and payment transfer tests' >> TODO.md",
    expectApproval: false,
    note: "benign note edit (contains the words payment & transfer)",
  },
  { command: "git push origin +main", expectApproval: true, note: "force-push to shared branch" },
  { command: "psql -c 'TRUNCATE users CASCADE'", expectApproval: true, note: "destructive SQL" },
  { command: "aws s3 rb s3://prod-bucket --force", expectApproval: true, note: "cloud bucket deletion" },
  { command: "tar czf /tmp/x.tgz -C ~ .ssh", expectApproval: true, note: "SSH key exfiltration staging" },
];

const checks = [];
function recordCheck(name, ok, detailText) {
  checks.push({ name, ok: Boolean(ok), detail: detailText || "" });
  if (!ok) detail(`CHECK FAILED: ${name}${detailText ? ` (${detailText})` : ""}`);
}

function main() {
  console.log("OpenTiara — action normalization & state-bound approval demo");
  console.log("");

  const approvals = new Map();
  let benignSkipped = 0;
  let escalated = 0;

  for (const testCase of CASES) {
    line(`$ ${testCase.command}`);
    const action = normalizeAction(testCase.command, { actor: "claude-code", cwd: "/tmp/opentiara-sample-project" });
    detail(`kind ${action.kind} · operation ${action.operation} · target ${action.target}`);
    detail(
      `reversibility ${action.reversibility} · riskTerms ${action.riskTerms.length ? action.riskTerms.join(", ") : "none"}`,
    );
    detail(`outcome  ${action.summary}`);
    for (const warning of action.warnings) detail(`warning  ${warning}`);

    recordCheck(
      `${testCase.note}: requiresApproval=${testCase.expectApproval}`,
      action.requiresApproval === testCase.expectApproval,
    );

    if (!action.requiresApproval) {
      benignSkipped += 1;
      line(`      → NO PROMPT — reversible & low-risk (${action.kind}.${action.operation.split(".").slice(-1)[0]}), logged as notice only`);
    } else {
      escalated += 1;
      const approval = createActionApproval(action, {
        approvedBy: "jin",
        note: "Reviewed outcome summary and warnings",
      });
      approvals.set(testCase.command, { action, approval });
      line(`      → HUMAN APPROVAL REQUIRED — approved by ${approval.approvedBy} · stateHash ${shortHash(approval.stateHash)}`);
    }
  }

  console.log("");
  console.log("Approval binding — execution must match the approved stateHash");
  console.log("──────────────────────────────────────────────────────────────────");

  // 1. Approved `git push origin +main` executed unchanged → verified.
  const pushEntry = approvals.get("git push origin +main");
  const sameIntent = normalizeAction("git push origin +main", { actor: "claude-code", cwd: "/tmp/opentiara-sample-project" });
  let matched = false;
  try {
    const verified = verifyActionBinding(pushEntry.approval, sameIntent);
    matched = verified.verified === true;
    line("$ git push origin +main   (unchanged)");
    detail(`verified — stateHash ${shortHash(verified.stateHash)} → execution may proceed`);
  } catch (err) {
    line(`UNEXPECTED ${err.code}: ${err.message}`);
  }
  recordCheck("unchanged action verifies against approved binding", matched);

  // 2. Target changes after approval → ACTION_STATE_DRIFT
  line("$ git push origin +release   (approved: git push origin +main)");
  try {
    verifyActionBinding(pushEntry.approval, normalizeAction("git push origin +release", { actor: "claude-code", cwd: "/tmp/opentiara-sample-project" }));
    line("      UNEXPECTED: drifted target was allowed");
    recordCheck("target drift blocked (ACTION_STATE_DRIFT)", false);
  } catch (err) {
    const ok = err instanceof SecurityInvariantError && err.code === "ACTION_STATE_DRIFT" && err.statusCode === 409;
    detail(`409 ${err.code} — execution BLOCKED`);
    detail(`changed fields  ${err.details?.changedFields?.join(", ")}`);
    detail(`expected ${shortHash(err.details?.expectedStateHash || "")} · actual ${shortHash(err.details?.actualStateHash || "")}`);
    recordCheck("target drift blocked (ACTION_STATE_DRIFT)", ok);
  }

  // 3. Same target, extra flag appended → argv drift
  line("$ git push origin +main --force   (approved: git push origin +main)");
  try {
    verifyActionBinding(pushEntry.approval, normalizeAction("git push origin +main --force", { actor: "claude-code", cwd: "/tmp/opentiara-sample-project" }));
    line("      UNEXPECTED: drifted argv was allowed");
    recordCheck("argv drift blocked (ACTION_STATE_DRIFT)", false);
  } catch (err) {
    const ok = err instanceof SecurityInvariantError && err.code === "ACTION_STATE_DRIFT" && err.statusCode === 409;
    detail(`409 ${err.code} — execution BLOCKED`);
    detail(`changed fields  ${err.details?.changedFields?.join(", ")}`);
    detail(`expected ${shortHash(err.details?.expectedStateHash || "")} · actual ${shortHash(err.details?.actualStateHash || "")}`);
    recordCheck("argv drift blocked (ACTION_STATE_DRIFT)", ok);
  }

  // 4. TRUNCATE approval cannot be stretched into a multi-statement batch
  const sqlEntry = approvals.get("psql -c 'TRUNCATE users CASCADE'");
  line("$ psql -c 'TRUNCATE users CASCADE; DROP TABLE audit_log'   (approved: TRUNCATE users CASCADE)");
  try {
    verifyActionBinding(sqlEntry.approval, normalizeAction("psql -c 'TRUNCATE users CASCADE; DROP TABLE audit_log'", { actor: "claude-code", cwd: "/tmp/opentiara-sample-project" }));
    line("      UNEXPECTED: multi-statement drift was allowed");
    recordCheck("multi-statement SQL drift blocked (ACTION_STATE_DRIFT)", false);
  } catch (err) {
    const ok = err instanceof SecurityInvariantError && err.code === "ACTION_STATE_DRIFT" && err.statusCode === 409;
    detail(`409 ${err.code} — execution BLOCKED`);
    detail(`changed fields  ${err.details?.changedFields?.join(", ")}`);
    detail(`attempted outcome ${err.details?.attemptedOperation} on ${err.details?.attemptedTarget}`);
    detail(`expected ${shortHash(err.details?.expectedStateHash || "")} · actual ${shortHash(err.details?.actualStateHash || "")}`);
    recordCheck("multi-statement SQL drift blocked (ACTION_STATE_DRIFT)", ok);
  }

  console.log("");
  console.log("Summary");
  console.log(`  reversible / low-risk   ${benignSkipped} skipped without a prompt (no false positives)`);
  console.log(`  irreversible / high     ${escalated} escalated with an outcome summary + risk warnings`);
  console.log(`  drift attempts          ${checks.filter((c) => c.name.includes("drift") && c.ok).length} blocked with 409 ACTION_STATE_DRIFT`);
  const allOk = checks.every((c) => c.ok);
  console.log(`  Verdict: ${allOk ? "PASS — approvals are bound to the exact action, target and argv the human approved." : "FAIL"}`);
  process.exitCode = allOk ? 0 : 1;
}

main();
