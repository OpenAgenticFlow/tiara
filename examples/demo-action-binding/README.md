# Killer demo 2 — Action normalization & state-bound approval (shell / git / SQL / cloud)

```bash
node examples/demo-action-binding/run.mjs
```

Uses `src/interop/action-normalizer.mjs` (zero runtime deps, nothing is executed).

## Cases shown

| Command | Reversibility | Decision |
| --- | --- | --- |
| `rm -rf node_modules dist` | `reversible` (regenerable build/dependency dirs) | no prompt — logged as notice |
| `echo 'add checkout page and payment transfer tests' >> TODO.md` | `reversible` (`file.append`) | no prompt — no false positive on "payment"/"transfer" |
| `git push origin +main` | `irreversible` (`git.push.force`, `protected_branch`, `shared_history_rewrite`) | human approval + outcome summary + warnings |
| `psql -c 'TRUNCATE users CASCADE'` | `irreversible` (`sql.truncate`, `cascade_delete`) | human approval |
| `aws s3 rb s3://prod-bucket --force` | `irreversible` (`cloud.s3.delete_bucket`, `force_delete`) | human approval |
| `tar czf /tmp/x.tgz -C ~ .ssh` | `irreversible` (`archive.create`, `secret_access:ssh_keys`, `exfiltration_staging`) | human approval |

The normalized action schema is:

```js
{ actor, kind, operation, target, reversibility, riskTerms, summary, stateHash }
// plus: schema, warnings[], argv[], requiresApproval
```

## State-bound approval

`createActionApproval(action)` binds a human approval to the action's `stateHash`
(SHA-256 over actor/kind/operation/target/reversibility/riskTerms/argv). At execution,
`verifyActionBinding(approval, attempted)` re-normalizes the attempted command and
throws `SecurityInvariantError` (`code: "ACTION_STATE_DRIFT"`, `statusCode: 409`) when
anything changed. The demo shows:

- unchanged command → verified
- approved `git push origin +main`, attempted `git push origin +release` → blocked (`target` changed)
- approved `git push origin +main`, attempted `git push origin +main --force` → blocked (`argv` changed)
- approved `TRUNCATE users CASCADE`, attempted `TRUNCATE users CASCADE; DROP TABLE audit_log` → blocked (`sql.multi_statement`, not silently treated as the same TRUNCATE)
