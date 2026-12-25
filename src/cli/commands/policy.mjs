/** `opentiara policy` — check, keygen, sign, verify policy.yaml manifests. */
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_POLICY_PATH,
  evaluateApprovalPolicy,
  parsePolicyFile,
  parsePolicyObject,
} from "../../core/policy.mjs";
import {
  generatePolicySigningKeypair,
  signPolicyFile,
  verifyPolicyFileSignature,
} from "../../core/policy-signing.mjs";

export function cmdPolicy(opts) {
  const sub = String(opts._[1] || "check").toLowerCase();
  const policyFile = String(opts.path || DEFAULT_POLICY_PATH);

  if (sub === "keygen") {
    const kp = generatePolicySigningKeypair();
    if (opts["out-dir"]) {
      const dir = path.resolve(String(opts["out-dir"]));
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const pubPath = path.join(dir, "org-policy.pub.pem");
      const privPath = path.join(dir, "org-policy.key.pem");
      fs.writeFileSync(pubPath, kp.publicKeyPem, { mode: 0o644 });
      fs.writeFileSync(privPath, kp.privateKeyPem, { mode: 0o600 });
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, algorithm: kp.algorithm, keyId: kp.keyId, pubPath, privPath }, null, 2));
      } else {
        console.log(`✓ Generated Ed25519 org policy keypair (keyId=${kp.keyId})`);
        console.log(`  Public : ${pubPath}`);
        console.log(`  Private: ${privPath} (mode 0600 — keep secret!)`);
      }
      return;
    }
    console.log(JSON.stringify(kp, null, 2));
    return;
  }

  if (sub === "sign") {
    const keyPath = opts.key ? String(opts.key) : null;
    if (!keyPath || !fs.existsSync(keyPath)) {
      throw new Error("Usage: opentiara policy sign [--path <policy.yaml>] --key <priv.pem> [--org <id>] [--sig <out.sig>]");
    }
    const privateKeyPem = fs.readFileSync(keyPath, "utf8");
    const sigPath = opts.sig ? String(opts.sig) : `${policyFile}.sig`;
    const orgId = String(opts.org || "default-org");
    const res = signPolicyFile(policyFile, { privateKeyPem, sigPath, orgId, lockAllowlist: opts["no-lock"] ? false : true });
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, policyFile, sigPath: res.sigPath, envelope: res.envelope }, null, 2));
    } else {
      console.log(`✓ Signed ${policyFile} → ${res.sigPath} (org=${orgId}, keyId=${res.envelope.keyId})`);
    }
    return;
  }

  if (sub === "verify") {
    const pubPath = opts.pubkey ? String(opts.pubkey) : null;
    const publicKeyPem = pubPath && fs.existsSync(pubPath) ? fs.readFileSync(pubPath, "utf8") : pubPath;
    const sigPath = opts.sig ? String(opts.sig) : `${policyFile}.sig`;
    const res = verifyPolicyFileSignature(policyFile, { publicKeyPem, sigPath });
    if (opts.json) {
      console.log(JSON.stringify({ policyFile, sigPath, ...res }, null, 2));
    } else if (res.valid) {
      console.log(`✓ Policy signature VERIFIED (org=${res.orgId}, keyId=${res.keyId}, algo=${res.algorithm})`);
    } else {
      console.error(`✖ Policy signature INVALID (${res.code}): ${res.reason}`);
    }
    if (!res.valid) process.exit(1);
    return;
  }

  if (sub !== "check") {
    throw new Error(`Unknown policy subcommand "${sub}". Use: check | keygen | sign | verify`);
  }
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

