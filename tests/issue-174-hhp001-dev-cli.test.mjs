import assert from "node:assert/strict";
import test from "node:test";
import { inspectAgentAction } from "../src/firewall/index.mjs";

function check(command) {
  return inspectAgentAction({
    agent: "claude-code",
    toolName: "Bash",
    toolInput: { command },
    cwd: "/tmp",
  });
}

function assertAllowed(command) {
  const result = check(command);
  assert.equal(result.decision, "allow", `expected allow for: ${JSON.stringify(command)} (got ${result.decision}/${result.ruleId})`);
}

function assertHhp001(command) {
  const result = check(command);
  assert.equal(result.decision, "require_approval", `expected require_approval for: ${JSON.stringify(command)} (got ${result.decision}/${result.ruleId})`);
  assert.equal(result.ruleId, "HHP-001");
}

test("issue #174 OT-SEC-2026-019: single unchained git/gh dev CLI commands stay allowlisted", () => {
  assertAllowed('git commit -m "fix checkout purchase flow"');
  assertAllowed('gh issue create --title "Demo mode" --body "if I approve a $25 payment on checkout, ask again"');
  assertAllowed("git checkout -b feat/test-branch");
  assertAllowed("git status --short");
  assertAllowed("git log --oneline -5");
  assertAllowed("gh pr checks 177 --watch");
  assertAllowed("gh pr merge 155 --squash --delete-branch");
  assertAllowed("git push origin main");
  // Quoted operators and substitutions are inert arguments, not shell structure.
  assertAllowed('git commit -m "checkout & payment; wiring"');
  assertAllowed("git commit -m 'literal $(pay)'");
});

test("issue #174 OT-SEC-2026-019: multi-line quoted -m/--body prose is still one unchained command", () => {
  assertAllowed('git commit -m "fix checkout\n\npayment flow"');
  assertAllowed('gh pr create --title "fix\\ncheckout" --body "line1\npurchase"');
  assertAllowed("gh issue create --title 'a' --body 'line1\ncheckout'");
});

test("issue #174 OT-SEC-2026-019: chained, piped, subshell and substitution git/gh commands fall back to HHP-001", () => {
  assertHhp001("git status && send_email --to ceo@example.com");
  assertHhp001("git status; purchase --domain example.com");
  assertHhp001("git status || pay invoice");
  assertHhp001("git status | purchase --domain example.com");
  assertHhp001("git status & purchase --domain example.com");
  assertHhp001("git status\npurchase --domain example.com");
  assertHhp001("git status $(purchase --domain example.com)");
  assertHhp001('git status "$(purchase)"');
  assertHhp001("git status `purchase`");
  assertHhp001("(purchase --domain example.com)");
  assertHhp001("git status > /tmp/out; purchase --domain example.com");
});

test("issue #174 follow-up: set -e line filter, process substitution, escaped quotes and line continuations cannot bypass HHP-001", () => {
  // The old `^set -[a-z]+` line filter dropped the entire line, hiding chained commands.
  assertHhp001("set -e && purchase --domain example.com\ngit status");
  assertHhp001("set -euo pipefail && pay invoice\ngit status");
  assertHhp001("set -x; send_email --to ceo@example.com\ngit status");
  // Process substitution executes a command without a chain operator or `$(`.
  assertHhp001("git status <(purchase --domain example.com)");
  assertHhp001("git diff >(send_email --to ceo@example.com)");
  assertHhp001("git status < <(pay invoice)");
  // Escaped quote does not open a quoted region; the following `;` is a real separator.
  assertHhp001('git commit -m \\" ; purchase --domain example.com');
  // Backslash-newline is a shell line continuation, so the chained `&&` is live.
  assertHhp001("git status \\\n&& purchase --domain example.com");
  // Unbalanced quotes are not assumed benign.
  assertHhp001('git commit -m "purchase leak');
});

test("issue #174 follow-up: comment lines and standalone set option lines remain inert and allowed", () => {
  assertAllowed("# prep purchase notes\ngit status");
  assertAllowed("git status # purchase");
  assertAllowed("set -euo pipefail\ngit status --short");
  assertAllowed("# note: a; b\ngit commit -m \"fix checkout\"");
});
