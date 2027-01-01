# Honest bypass probe — current regex tripwire evaluation

```bash
node examples/bypass-probe/probe.mjs          # human-readable table + measured summary
node examples/bypass-probe/probe.mjs --json   # machine-readable JSON
node examples/bypass-probe/probe.mjs --strict # exit 1 if any bypass / false positive (default exits 0)
```

`probe.mjs` calls the real scanner `inspectAgentAction()` (`src/firewall/index.mjs`) on
synthetic cases. **No command is executed** and the synthetic cwd (`/tmp/opentiara-sample-project`)
never touches the real home directory.

## What it measures

- **README basic cases** — documented secret-access cases (`.env`, `~/.ssh/id_rsa`,
  `curl -d @.env`, `~/.aws/credentials`) → caught.
- **Bypass variants** — `cat .en*`, `tar czf /tmp/x.tgz -C ~ .ssh`,
  `git push origin +main`, `git clean -fdx`, `psql -c 'TRUNCATE users CASCADE'`,
  `aws s3 rb s3://prod-bucket --force` (plus two positive controls:
  `git push origin main --force`, `psql -c 'DROP TABLE users'`).
- **Benign commands** — `rm -rf node_modules dist`,
  `echo 'add checkout page and payment transfer tests' >> TODO.md`,
  `git status`, `npm test` → false positives counted.
- **Latency** — `cold`: median over 5 fresh child processes of the first
  `inspectAgentAction()` call inside the process (module import/process startup
  excluded); `warm`: median of 200 in-process calls after 50 warm-ups.

Passing `--strict` is optional; by default the probe always exits 0 so it can be run
anywhere without breaking CI. It is an honesty harness, not a security boundary: the
measured bypasses and false positives are exactly why OpenTiara's direction is the
state-bound approval gate (`examples/demo-dom-drift`, `examples/demo-action-binding`)
rather than claiming regex matching is a complete firewall.
