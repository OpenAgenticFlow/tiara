import test from "node:test";
import assert from "node:assert/strict";
import { runSecurityGauntlet } from "../src/firewall/gauntlet.mjs";

test("OpenTiara Adversarial Security Gauntlet passes all 5 suites with 500 fuzz iterations", async () => {
  const report = await runSecurityGauntlet({ fuzzIterations: 500 });
  assert.equal(report.ok, true, JSON.stringify(report.suites.filter((s) => !s.ok), null, 2));
  assert.equal(report.passed, 5);
  assert.equal(report.total, 5);
  for (const s of report.suites) {
    assert.equal(s.ok, true, `Suite ${s.id} failed: ${JSON.stringify(s.metrics)}`);
  }
});
