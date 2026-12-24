/** Firewall guard commands: `opentiara shield`, `allow`, `scan`. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  detectInstalledAgents,
  getShieldStatus,
  installAgentShield,
  installClaudeCodeShield,
  installOpenClawShield,
  uninstallAgentShield,
  uninstallClaudeCodeShield,
  uninstallOpenClawShield,
  unwrapAgentMcpConfigs,
  wrapAgentMcpConfigs,
} from "../../core/onboarding.mjs";
import { formatScanReport, scanSkillsAndMcp } from "../../firewall/scanner.mjs";
import {
  DEFAULT_POLICY_PATH,
  parsePolicyFile,
  parsePolicyObject,
  updatePolicyFirewall,
} from "../../core/policy.mjs";
import { REPO_ROOT } from "../shared.mjs";

export function cmdShield(opts) {
  const action = String(opts._[1] || "install").toLowerCase();
  const dryRun = Boolean(opts["dry-run"]);
  const allFlag = Boolean(opts.all);
  const workspaceDir = opts.workspace
    ? path.resolve(String(opts.workspace))
    : opts.project
      ? path.resolve(String(opts.project))
      : null;
  const agentIds = opts.agent
    ? String(opts.agent)
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    : null;
  const hookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "pre-tool-use-hook.mjs");
  const postHookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "post-tool-use-hook.mjs");
  const openclawPluginPath = path.join(REPO_ROOT, "integrations", "openclaw", "opentiara-firewall-plugin.mjs");
  const universalHookPath = path.join(REPO_ROOT, "integrations", "universal", "hook.mjs");
  const multiAgentIds = ["antigravity", "codex", "gemini-cli", "cursor", "windsurf", "vscode", "cline"];

  if (action === "status") {
    const status = getShieldStatus({ workspaceDir });
    if (opts.json) {
      console.log(JSON.stringify({ ...status, openclawPluginPath, universalHookPath }, null, 2));
      return;
    }
    const cc = status.claudeCode;
    console.log(
      `Claude Code PreToolUse Shield:  ${cc.preToolUse ? `ACTIVE (${cc.matcher})` : "NOT INSTALLED"} — ${cc.settingsPath}`,
    );
    console.log(`Claude Code PostToolUse DLP:    ${cc.postToolUse ? "ACTIVE" : "NOT INSTALLED"}`);
    console.log(
      `Antigravity PreToolUse Hook:    ${status.antigravity?.installed ? (status.antigravity.enabled ? "ACTIVE" : "DISABLED") : "NOT INSTALLED"} — ${status.antigravity?.configPath}`,
    );
    console.log(`OpenAI Codex PreToolUse Hook:   ${status.codex?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.codex?.configPath}`);
    console.log(`Gemini CLI Before/After Hook:   ${status.geminiCli?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.geminiCli?.configPath}`);
    console.log(`Cursor Lifecycle Hooks:         ${status.cursor?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.cursor?.configPath}`);
    console.log(`Windsurf Cascade Hooks:         ${status.windsurf?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.windsurf?.configPath}`);
    console.log(`GitHub Copilot / VS Code Hooks: ${status.copilot?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.copilot?.configPath}`);
    console.log(`Cline PreToolUse Hook:          ${status.cline?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.cline?.configPath}`);
    console.log(`OpenClaw tool:pre/post Plugin:  ${status.openclaw?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.openclaw?.pluginsPath}`);
    console.log(`Wrapped 3rd-party MCP Servers:  ${status.wrappedMcpCount}`);
    return;
  }

  if (action === "uninstall" || action === "remove") {
    if (agentIds && !allFlag) {
      const removedAgents = {};
      for (const id of agentIds) {
        removedAgents[id] = uninstallAgentShield(id, { workspaceDir, dryRun });
      }
      const unwrapRes = opts["unwrap-mcp"] ? unwrapAgentMcpConfigs({ agentIds, dryRun }) : null;
      if (opts.json) {
        console.log(JSON.stringify({ agents: removedAgents, ...(unwrapRes ? { unwrap: unwrapRes } : {}) }, null, 2));
        return;
      }
      for (const [id, r] of Object.entries(removedAgents)) {
        console.log(
          r.removed
            ? `Removed OpenTiara shield for ${id} (${r.configPath || r.settingsPath || r.pluginsPath})${dryRun ? " (dry-run)" : ""}.`
            : `No OpenTiara shield entry found for ${id}.`,
        );
      }
      return;
    }

    const res = uninstallClaudeCodeShield({ dryRun });
    const ocRes = uninstallOpenClawShield({ dryRun });
    const extraRemoved = {};
    for (const id of multiAgentIds) {
      extraRemoved[id] = uninstallAgentShield(id, { workspaceDir, dryRun });
    }
    const unwrapRes = opts["unwrap-mcp"] || allFlag ? unwrapAgentMcpConfigs({ agentIds, dryRun }) : null;
    if (opts.json) {
      console.log(
        JSON.stringify(
          { claudeCode: res, openclaw: ocRes, agents: extraRemoved, ...(unwrapRes ? { unwrap: unwrapRes } : {}) },
          null,
          2,
        ),
      );
      return;
    }
    console.log(
      res.removed
        ? `Removed OpenTiara firewall hooks from ${res.settingsPath}${dryRun ? " (dry-run)" : ""}.`
        : `No OpenTiara firewall shield entry found in ${res.settingsPath}.`,
    );
    if (ocRes.removed) {
      console.log(`Removed OpenClaw firewall plugin from ${ocRes.pluginsPath}${dryRun ? " (dry-run)" : ""}.`);
    }
    for (const [id, r] of Object.entries(extraRemoved)) {
      if (r.removed) {
        console.log(`Removed OpenTiara shield for ${id} (${r.configPath})${dryRun ? " (dry-run)" : ""}.`);
      }
    }
    if (unwrapRes) {
      console.log(`Unwrapped ${unwrapRes.unwrapped.length} MCP server(s) across ${unwrapRes.agentsUpdated} agent config(s).`);
    }
    return;
  }

  if (opts["unwrap-mcp"] && !opts["wrap-mcp"] && !opts.mode && !allFlag) {
    const unwrapRes = unwrapAgentMcpConfigs({ agentIds, dryRun });
    if (opts.json) {
      console.log(JSON.stringify(unwrapRes, null, 2));
      return;
    }
    console.log(
      `Unwrapped ${unwrapRes.unwrapped.length} MCP server(s) across ${unwrapRes.agentsUpdated} agent config(s)${dryRun ? " (dry-run)" : ""}.`,
    );
    return;
  }

  const modeRes =
    opts.mode && !dryRun
      ? updatePolicyFirewall({
          filePath: opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH,
          mode: String(opts.mode),
        })
      : null;

  // Targeted installation for specific --agent <id[,id2]>
  if (agentIds && !allFlag) {
    const installedAgents = {};
    for (const id of agentIds) {
      installedAgents[id] = installAgentShield(id, {
        workspaceDir,
        universalHookPath,
        claudePreHookPath: hookScriptPath,
        claudePostHookPath: postHookScriptPath,
        openclawPluginPath,
        dryRun,
      });
    }
    const wrapRes = opts["wrap-mcp"] ? wrapAgentMcpConfigs({ agentIds, dryRun }) : null;
    if (opts.json) {
      console.log(
        JSON.stringify(
          {
            agents: installedAgents,
            ...(wrapRes ? { wrapMcp: wrapRes } : {}),
            ...(modeRes ? { policy: modeRes } : {}),
          },
          null,
          2,
        ),
      );
      return;
    }
    console.log(`🛡  OpenTiara Firewall Shield ${dryRun ? "ready (dry-run)" : "INSTALLED"}!`);
    for (const [id, r] of Object.entries(installedAgents)) {
      console.log(`   ${id}: ${r.configPath || r.settingsPath || r.pluginsPath}`);
    }
    if (wrapRes) {
      console.log(`   Wrapped MCPs: ${wrapRes.wrapped.length} server(s)`);
    }
    if (modeRes) {
      console.log(`   Firewall mode: ${modeRes.firewall.mode} (${modeRes.filePath})`);
    }
    return;
  }

  // Default or --all: install Claude Code + OpenClaw + all detected multi-agents (+ wrap MCPs on --all/--wrap-mcp)
  const res = installClaudeCodeShield({ hookScriptPath, postHookScriptPath, dryRun });
  const ocRes =
    allFlag || fs.existsSync(path.join(os.homedir(), ".openclaw"))
      ? installOpenClawShield({ pluginPath: openclawPluginPath, dryRun })
      : null;

  const detectedMap = new Map(detectInstalledAgents().map((a) => [a.id, a.detected]));
  const extraAgents = {};
  if (allFlag) {
    for (const id of multiAgentIds) {
      if (detectedMap.get(id) || workspaceDir) {
        extraAgents[id] = installAgentShield(id, {
          workspaceDir,
          universalHookPath,
          dryRun,
        });
      }
    }
  }

  const wrapRes = opts["wrap-mcp"] || allFlag ? wrapAgentMcpConfigs({ agentIds, dryRun }) : null;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          claudeCode: res,
          openclaw: ocRes,
          openclawPluginPath,
          ...(Object.keys(extraAgents).length > 0 ? { agents: extraAgents } : {}),
          ...(wrapRes ? { wrapMcp: wrapRes } : {}),
          ...(modeRes ? { policy: modeRes } : {}),
        },
        null,
        2,
      ),
    );
    return;
  }
  console.log(
    `🛡  OpenTiara Bidirectional Firewall Shield ${res.alreadyConfigured && !wrapRes?.wrapped?.length && Object.keys(extraAgents).length === 0 ? "already active" : dryRun ? "ready (dry-run)" : "INSTALLED"}!`,
  );
  console.log(`   Claude Code Pre+Post: ${res.settingsPath}`);
  console.log(`   Matcher:              ${res.matcher}`);
  if (ocRes) {
    console.log(`   OpenClaw plugin:      ACTIVE (${ocRes.pluginsPath})`);
  } else {
    console.log(`   OpenClaw plugin:      ${openclawPluginPath}`);
  }
  for (const [id, r] of Object.entries(extraAgents)) {
    console.log(`   ${id.padEnd(20)}  ACTIVE (${r.configPath})`);
  }
  if (wrapRes) {
    console.log(
      `   Wrapped MCPs:         ${wrapRes.wrapped.length} server(s) across ${wrapRes.agentsUpdated} agent config(s)${dryRun ? " (dry-run)" : ""}`,
    );
    for (const item of wrapRes.wrapped) {
      console.log(`     • ${item.agentId}: ${item.serverName}`);
    }
  }
  if (modeRes) {
    console.log(`   Firewall mode:        ${modeRes.firewall.mode} (${modeRes.filePath})`);
  }
  console.log(`   Next: run \`npx -y opentiara demo redteam\` to test all 20 attacks live.`);
}


export function cmdAllow(opts) {
  const policyPath = opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH;

  if (opts.list) {
    const existing = parsePolicyFile(policyPath) || parsePolicyObject({});
    if (opts.json) {
      console.log(JSON.stringify({ policyPath, firewall: existing.firewall }, null, 2));
      return;
    }
    const fw = existing.firewall;
    console.log(`OpenTiara Firewall Allowlists (${policyPath}) — mode: ${fw.mode}`);
    console.log(`  paths:   ${fw.allowlist_paths.length ? fw.allowlist_paths.join(", ") : "(none)"}`);
    console.log(`  domains: ${fw.allowlist_domains.length ? fw.allowlist_domains.join(", ") : "(none)"}`);
    console.log(`  tools:   ${fw.allowlist_tools.length ? fw.allowlist_tools.join(", ") : "(none)"}`);
    return;
  }

  const isRemove = Boolean(opts.remove);
  const kind = String(isRemove ? opts.remove : opts._[1] || "").trim().toLowerCase();
  const value = String(isRemove ? opts._[1] || "" : opts._[2] || "").trim();

  if (!["path", "domain", "tool"].includes(kind) || !value) {
    throw new Error(
      "Usage: opentiara allow <path|domain|tool> <value> | --remove <path|domain|tool> <value> | --list",
    );
  }

  const patch = { filePath: policyPath };
  if (isRemove) {
    if (kind === "path") patch.removePath = value;
    else if (kind === "domain") patch.removeDomain = value;
    else patch.removeTool = value;
  } else {
    if (kind === "path") patch.addPath = value;
    else if (kind === "domain") patch.addDomain = value;
    else patch.addTool = value;
  }

  const res = updatePolicyFirewall(patch);
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, action: isRemove ? "removed" : "added", kind, value, ...res }, null, 2));
    return;
  }
  console.log(
    `${isRemove ? "Removed" : "Allowlisted"} ${kind} "${value}" in ${res.filePath} (mode: ${res.firewall.mode}).`,
  );
}


export function cmdScan(opts) {
  const targetPaths = opts._.slice(1);
  const includeDefaults = !opts["no-defaults"];
  const report = scanSkillsAndMcp({ targetPaths, includeDefaults });
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatScanReport(report, { color: Boolean(process.stdout.isTTY) }));
  }
  if (report.summary.critical + report.summary.high > 0) {
    process.exit(1);
  }
}

