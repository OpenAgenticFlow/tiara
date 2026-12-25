/** `opentiara score` — Viral 0-100 Repo Trust Scorecard & Shields.io badge. */
import {
  computeRepoTrustScore,
  formatTrustScoreReport,
  meetsFailUnder,
  renderTrustScoreBadge,
} from "../../firewall/scorecard.mjs";

export function cmdScore(opts = {}) {
  const targetDir = opts._[1] ? String(opts._[1]) : process.cwd();
  const result = computeRepoTrustScore({
    targetDir,
    policyPath: opts.policy ? String(opts.policy) : null,
    lockPath: opts.lock ? String(opts.lock) : null,
  });

  if (opts.badge) {
    console.log(renderTrustScoreBadge(result));
  } else if (opts.json) {
    console.log(JSON.stringify({ ...result, badge: renderTrustScoreBadge(result) }, null, 2));
  } else {
    const color = !opts["no-color"] && Boolean(process.stdout.isTTY);
    console.log(formatTrustScoreReport(result, { color }));
  }

  if (opts["fail-under"] !== undefined && !meetsFailUnder(result, opts["fail-under"])) {
    process.exit(1);
  }
}
