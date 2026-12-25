#!/usr/bin/env node
/**
 * Reusable OpenTiara Adversarial Security Gauntlet runner (`npm run security:gauntlet`).
 */
import { formatGauntletReport, runSecurityGauntlet } from "../src/firewall/gauntlet.mjs";

const args = process.argv.slice(2);
const asJson = args.includes("--json");
const fuzzIdx = args.indexOf("--fuzz-iterations");
const fuzzIterations =
  fuzzIdx >= 0 && args[fuzzIdx + 1] ? Math.max(10, Number(args[fuzzIdx + 1]) || 500) : 500;

const report = await runSecurityGauntlet({ fuzzIterations });
if (asJson) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(formatGauntletReport(report, { color: Boolean(process.stdout.isTTY) }));
}
if (!report.ok) process.exit(1);
