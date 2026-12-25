/** `opentiara lock` — inspect or manage MCP Rug-Pull schema pins (`mcp-lock.json`). */
import {
  listMcpLocks,
  resetMcpLock,
  resolveMcpLockPath,
} from "../../mcp/lockfile.mjs";

export function cmdLock(opts) {
  const action = String(opts._[1] || "list").toLowerCase();
  const target = opts._[2] ? String(opts._[2]) : null;
  const lockPath = opts.path ? String(opts.path) : resolveMcpLockPath();

  if (action === "list" || action === "status") {
    const data = listMcpLocks({ lockPath });
    if (opts.json) {
      console.log(JSON.stringify(data, null, 2));
      return;
    }
    console.log(`OpenTiara MCP Rug-Pull Lockfile (${data.lockPath}):`);
    if (data.servers.length === 0) {
      console.log("  (no pinned MCP servers yet — pins automatically on first clean `tools/list` via `opentiara proxy`)");
      return;
    }
    for (const s of data.servers) {
      console.log(`  • ${s.server} — ${s.toolCount} tool(s) pinned (updated ${s.updatedAt || "unknown"})`);
    }
    return;
  }

  if (action === "reset" || action === "approve" || action === "unlock") {
    if (!target && !opts.all) {
      throw new Error(`Usage: opentiara lock ${action} <server-name> | --all`);
    }
    const res = resetMcpLock(opts.all ? "--all" : target, { lockPath });
    if (opts.json) {
      console.log(JSON.stringify({ ...res, action, lockPath }, null, 2));
      return;
    }
    if (res.removed.length === 0) {
      console.log(`No lock entry found for "${target}" in ${lockPath}.`);
    } else {
      const verb = action === "approve" ? "Cleared pin for re-TOFU on next clean tools/list" : "Removed pin(s)";
      console.log(`✓ ${verb}: ${res.removed.join(", ")} (${lockPath})`);
    }
    return;
  }

  throw new Error(`Unknown lock action "${action}". Use: list | approve | reset`);
}
