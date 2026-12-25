/** `opentiara policy check` — evaluate an action against policy.yaml. */
import {
  DEFAULT_POLICY_PATH,
  evaluateApprovalPolicy,
  parsePolicyFile,
  parsePolicyObject,
} from "../../core/policy.mjs";

export function cmdPolicy(opts) {
  const sub = String(opts._[1] || "check").toLowerCase();
  if (sub !== "check") {
    throw new Error(`Unknown policy subcommand "${sub}". Use: opentiara policy check`);
  }
  const policyFile = String(opts.path || DEFAULT_POLICY_PATH);
  const loadedPolicy = opts.preset
    ? parsePolicyObject({ preset: String(opts.preset) })
    : parsePolicyFile(policyFile);
  const action = String(opts.action || "submit_payment");
  const origin = String(opts.origin || "https://example.com");
  const riskLevel = String(opts.risk || "medium");
  const boundParams = opts.amount !== undefined ? { amount: opts.amount } : null;

  let result;
  let exitCode = 0;
  try {
    result = evaluateApprovalPolicy(loadedPolicy, {
      action,
      origin,
      riskLevel,
      boundParams,
    });
  } catch (err) {
    exitCode = 1;
    result = {
      allowed: false,
      code: err?.code || "POLICY_DENIED",
      error: err?.message || "Denied by policy",
      action,
      origin,
    };
  }

  const output = {
    policyPath: policyFile,
    policyLoaded: Boolean(loadedPolicy),
    ...result,
  };

  if (opts.json) {
    console.log(JSON.stringify(output, null, 2));
  } else {
    console.log(`Policy file : ${policyFile} (${loadedPolicy ? "loaded" : "not found — default allow"})`);
    if (result.allowed) {
      console.log(`Decision    : ALLOWED (effectiveRiskLevel=${result.effectiveRiskLevel})`);
      if (result.matchedRules?.length) {
        console.log(`Rules       : ${result.matchedRules.join(", ")}`);
      }
      if (result.escalateAfterSec) {
        console.log(`Escalation  : after ${result.escalateAfterSec}s → ${result.escalationChannels.join(", ")}`);
      }
    } else {
      console.log(`Decision    : DENIED (${result.code}) — ${result.error}`);
    }
  }
  if (exitCode !== 0) process.exit(exitCode);
}

