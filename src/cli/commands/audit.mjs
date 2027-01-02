/** Audit trail & privacy receipt commands: `opentiara audit`, `receipt`. */
import fs from "node:fs";
import path from "node:path";
import { AUDIT_ANCHOR_PROTOCOL } from "../../core/audit-anchor.mjs";
import { DEFAULT_AUDIT_LOG_PATH, verifyAuditAgainstAnchor, verifyAuditChain } from "../../core/audit-log.mjs";
import { exportAuditToCef, exportAuditToOtlpJson } from "../../core/siem-export.mjs";
import { tryDelegateToRust } from "../../core/native-rust.mjs";
import {
  generateReceiptSigningKeypair,
  signReceiptDsse,
  verifyDsseReceipt,
} from "../../interop/receipt-dsse.mjs";
import { formatGauntletReport, runSecurityGauntlet } from "../../firewall/gauntlet.mjs";
import {
  buildPrivacyReceipt,
  clearPrivacyLog,
  formatPrivacyReceipt,
  parseSinceWindow,
  readPrivacyEvents,
  resolvePrivacyLogPath,
} from "../../firewall/privacy.mjs";

export async function cmdAudit(opts) {
  const action = opts._[1] || "verify";
  const auditPath = String(opts.path || DEFAULT_AUDIT_LOG_PATH);

  if (action === "verify") {
    const anchorPath = opts.anchor ? String(opts.anchor) : null;
    const pubkey = opts.pubkey ? String(opts.pubkey) : null;
    const result = anchorPath
      ? verifyAuditAgainstAnchor(auditPath, anchorPath, { publicKeySpki: pubkey })
      : verifyAuditChain(auditPath);
    if (opts.json) {
      console.log(JSON.stringify({ path: auditPath, anchor: anchorPath, ...result }, null, 2));
    } else if (result.valid) {
      const suffix = anchorPath ? ` (anchored at seq ${result.anchoredSeq})` : "";
      console.log(`Audit chain VERIFIED (${result.count} entries)${suffix} — ${auditPath}`);
    } else {
      console.error(`Audit chain BROKEN at seq ${result.brokenAtSeq}: ${result.reason}`);
    }
    if (!result.valid) process.exit(1);
    return;
  }

  if (action === "anchor") {
    const verifyRes = verifyAuditChain(auditPath);
    if (!verifyRes.valid) {
      console.error(`Cannot anchor broken audit chain at seq ${verifyRes.brokenAtSeq}: ${verifyRes.reason}`);
      process.exit(1);
    }
    const anchor = {
      protocol: AUDIT_ANCHOR_PROTOCOL,
      seq: verifyRes.count,
      headHash: verifyRes.headHash,
      count: verifyRes.count,
      anchoredAt: new Date().toISOString(),
      reason: "cli",
      hubId: "",
      cosignature: null,
    };
    const outPath = opts.out ? String(opts.out) : null;
    if (outPath) {
      fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(outPath, `${JSON.stringify(anchor)}\n`, { mode: 0o600 });
      try {
        fs.chmodSync(outPath, 0o600);
      } catch {
        // Ignore chmod on Windows
      }
    }
    if (opts.json || !outPath) {
      console.log(JSON.stringify(anchor, null, 2));
    } else {
      console.log(`Wrote audit anchor (seq=${anchor.seq}, head=${anchor.headHash.slice(0, 16)}…) → ${outPath}`);
    }
    return;
  }

  if (action === "security") {
    const fuzzIterations = Math.max(10, Number(opts["fuzz-iterations"]) || 500);
    const report = await runSecurityGauntlet({ fuzzIterations });
    let rustGauntlet = null;
    if (!opts["node-only"]) {
      const delegated = tryDelegateToRust(
        ["gauntlet", "--fuzz-iterations", String(fuzzIterations), "--json"],
        { inheritStdio: false },
      );
      if (delegated.delegated) {
        try {
          rustGauntlet = JSON.parse(delegated.stdout);
        } catch {
          rustGauntlet = { ok: false, runtime: "rust", error: delegated.stderr || "Invalid Rust gauntlet JSON" };
        }
      }
    }
    const allOk = Boolean(report.ok && (!rustGauntlet || rustGauntlet.ok));
    if (opts.json) {
      console.log(JSON.stringify({ ...report, ok: allOk, ...(rustGauntlet ? { rustGauntlet } : {}) }, null, 2));
    } else {
      console.log(formatGauntletReport(report, { color: Boolean(process.stdout.isTTY) }));
      if (rustGauntlet) {
        const status = rustGauntlet.ok ? "PASSED" : "FAILED";
        const ms = typeof rustGauntlet.elapsed_ms === "number" ? `${rustGauntlet.elapsed_ms.toFixed(1)}ms` : "";
        console.log(
          `\n🦀 Pure-Rust Security Gauntlet (tiara-rs) — ${status} (${rustGauntlet.passed ?? 0}/${rustGauntlet.total ?? 5} suites${ms ? `, ${ms}` : ""})`,
        );
      }
    }
    if (!allOk) process.exit(1);
    return;
  }

  if (action === "export") {
    const format = String(opts.format || "jsonl").toLowerCase();
    const raw = fs.existsSync(auditPath) ? fs.readFileSync(auditPath, "utf8") : "";
    const entries = raw
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l));
    let output;
    if (format === "dsse") {
      let privateKeyPem = null;
      let publicKeyPem = null;
      if (opts.key && fs.existsSync(String(opts.key))) {
        privateKeyPem = fs.readFileSync(String(opts.key), "utf8");
        if (opts.pubkey && fs.existsSync(String(opts.pubkey))) {
          publicKeyPem = fs.readFileSync(String(opts.pubkey), "utf8");
        }
      } else {
        const kp = generateReceiptSigningKeypair();
        privateKeyPem = kp.privateKeyPem;
        publicKeyPem = kp.publicKeyPem;
      }
      const receipt = {
        protocol: "HHP-RECEIPT-V1",
        receiptId: `audit-export-${Date.now()}`,
        ticketId: entries[entries.length - 1]?.ticketId || "audit-log",
        action: "audit.export",
        status: "APPROVED",
        issuedAt: new Date().toISOString(),
        auditCount: entries.length,
        headHash: entries[entries.length - 1]?.hash || null,
        entries,
      };
      const envelope = signReceiptDsse(receipt, { privateKeyPem, publicKeyPem });
      output = `${JSON.stringify(envelope, null, 2)}\n`;
      if (opts["pubkey-out"] && publicKeyPem) {
        fs.mkdirSync(path.dirname(String(opts["pubkey-out"])), { recursive: true, mode: 0o700 });
        fs.writeFileSync(String(opts["pubkey-out"]), publicKeyPem, { mode: 0o600 });
      }
      if (opts.out) {
        fs.mkdirSync(path.dirname(String(opts.out)), { recursive: true, mode: 0o700 });
        fs.writeFileSync(String(opts.out), output, { mode: 0o600 });
        if (opts.json) {
          console.log(
            JSON.stringify(
              { ok: true, format: "dsse", count: entries.length, out: String(opts.out), publicKeyPem },
              null,
              2,
            ),
          );
        } else {
          console.log(`✓ Exported ${entries.length} audit entry(s) as DSSE/in-toto → ${opts.out}`);
        }
      } else {
        process.stdout.write(output);
      }
      return;
    }

    if (format === "json") {
      output = `${JSON.stringify(entries, null, 2)}\n`;
    } else if (format === "otlp") {
      output = `${JSON.stringify(exportAuditToOtlpJson(entries), null, 2)}\n`;
    } else if (format === "cef") {
      output = exportAuditToCef(entries);
    } else {
      output = raw;
    }
    if (opts.out) {
      fs.mkdirSync(path.dirname(String(opts.out)), { recursive: true, mode: 0o700 });
      fs.writeFileSync(String(opts.out), output, { mode: 0o600 });
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, format, count: entries.length, out: String(opts.out) }, null, 2));
      } else {
        console.log(`✓ Exported ${entries.length} audit entry(s) as ${format} → ${opts.out}`);
      }
    } else {
      process.stdout.write(output);
    }
    return;
  }

  if (action === "verify-dsse") {
    const targetPath = opts._[2] ? String(opts._[2]) : String(opts.in || "");
    if (!targetPath || !fs.existsSync(targetPath)) {
      throw new Error("Usage: opentiara audit verify-dsse <envelope.json> --pubkey <pubkey.pem>");
    }
    const pubkeyArg = String(opts.pubkey || "");
    if (!pubkeyArg) {
      throw new Error("--pubkey <path-or-pem> is required for verify-dsse.");
    }
    const publicKeyPem = fs.existsSync(pubkeyArg) ? fs.readFileSync(pubkeyArg, "utf8") : pubkeyArg;
    const envelope = JSON.parse(fs.readFileSync(targetPath, "utf8"));
    const result = verifyDsseReceipt(envelope, { publicKeyPem });
    if (opts.json) {
      console.log(JSON.stringify({ path: targetPath, ...result }, null, 2));
    } else if (result.valid) {
      console.log(`DSSE receipt VERIFIED (keyId=${result.keyId}) — ${targetPath}`);
    } else {
      console.error(`DSSE receipt INVALID: ${result.reason}`);
    }
    if (!result.valid) process.exit(1);
    return;
  }

  throw new Error(`Unknown audit action "${action}". Use: verify | verify-dsse | anchor | export | security`);
}


export function readAuditEntriesForReceipt(auditPath) {
  try {
    if (!auditPath || !fs.existsSync(auditPath)) return [];
    const raw = fs.readFileSync(auditPath, "utf8");
    const entries = [];
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        entries.push(JSON.parse(line));
      } catch {
        // Skip malformed lines without failing the receipt
      }
    }
    return entries;
  } catch {
    return [];
  }
}


export async function cmdReceipt(opts) {
  const privacyLogPath = String(opts.path || resolvePrivacyLogPath());
  if (opts.clear) {
    const cleared = clearPrivacyLog({ logPath: privacyLogPath });
    if (opts.json) {
      console.log(JSON.stringify({ ok: cleared, cleared, path: privacyLogPath }, null, 2));
    } else {
      console.log(cleared ? `✓ Cleared local privacy receipt log (${privacyLogPath}).` : `No privacy receipt log found at ${privacyLogPath}.`);
    }
    return;
  }
  const auditPath = String(opts.audit || DEFAULT_AUDIT_LOG_PATH);
  const sinceArg = opts.all ? "all" : String(opts.since || "24h");
  const window = parseSinceWindow(sinceArg);
  const limit = Math.min(10000, Math.max(1, Number(opts.limit) || 5000));
  const events = readPrivacyEvents({ logPath: privacyLogPath, since: window.since, limit });
  const auditEntries = readAuditEntriesForReceipt(auditPath);
  const receipt = buildPrivacyReceipt({
    events,
    auditEntries,
    since: window.since,
    sinceLabel: window.label,
    now: Date.now(),
  });
  if (opts.json) {
    console.log(JSON.stringify({ path: privacyLogPath, auditPath, ...receipt }, null, 2));
    return;
  }
  const color = !opts["no-color"] && Boolean(process.stdout.isTTY);
  console.log(formatPrivacyReceipt(receipt, { color }));
}

