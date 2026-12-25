/**
 * Phase 1 Privacy Receipt — receipt window parsing and plain-language projection
 * (`opentiara receipt`, Hub /api/privacy/receipt, web console pane).
 */

import { ansiPalette } from "../../core/ansi.mjs";
import { piiTypeLabel } from "./pii.mjs";

export const PRIVACY_RECEIPT_SCHEMA = "TIARA-PRIVACY-RECEIPT-V1";

// ---------------------------------------------------------------------------
// Receipt window parsing & plain-language projection
// ---------------------------------------------------------------------------

export function parseSinceWindow(since = "24h", { now = Date.now() } = {}) {
  const raw = String(since ?? "").trim().toLowerCase();
  if (raw === "" || raw === "all") return { since: null, label: "all recorded events" };
  const m = /^(\d+)\s*([mhd])$/.exec(raw);
  if (m) {
    const amount = Math.max(1, Number(m[1]));
    const unitMs = m[2] === "m" ? 60_000 : m[2] === "h" ? 3_600_000 : 86_400_000;
    const label = m[2] === "m" ? `${amount} min` : m[2] === "h" ? `${amount}h` : `${amount}d`;
    return { since: new Date(now - amount * unitMs).toISOString(), label: `last ${label}` };
  }
  const date = new Date(since);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`Invalid --since value "${since}". Use e.g. 30m, 24h, 7d, an ISO date, or "all".`);
  }
  return { since: date.toISOString(), label: `since ${date.toISOString()}` };
}

const BOUNDARY_NOTES = Object.freeze([
  "OpenTiara only observes local coding agents that run its hooks (Claude Code, Codex CLI, Gemini CLI, Antigravity, Cursor, Windsurf, VS Code/Copilot, Cline, OpenClaw) and MCP servers launched through `opentiara proxy`.",
  "Hosted / server-side personal agents (for example a cloud-hosted assistant) are only observable where their LLM or MCP traffic is routed through `opentiara proxy`. Phase 1 cannot see inside a provider's servers.",
  "Raw personal data is never written to the receipt or the local privacy log: only a masked preview, category, character length and a truncated SHA-256 hash are stored.",
  "Observation never blocks anything. Blocking is reported separately from the firewall rules (SF-* / EX-* / CD-* / TP-* / DC-*) recorded in audit.jsonl.",
]);

function pluralize(count, singular, plural) {
  return `${count} ${count === 1 ? singular : plural || `${singular}s`}`;
}

function describePiiTypes(findings = []) {
  return findings
    .filter((f) => f && f.type)
    .map((f) => piiTypeLabel(f.type, f.count))
    .join(", ");
}

/**
 * Builds the human-readable Privacy Receipt from local privacy events and firewall audit entries.
 */
export function buildPrivacyReceipt({
  events = [],
  auditEntries = [],
  since = null,
  sinceLabel = null,
  now = Date.now(),
} = {}) {
  const nowIso = new Date(now).toISOString();
  const sinceIso = since ? new Date(since).toISOString() : null;
  const inWindow = (iso) => {
    if (!iso) return false;
    if (!sinceIso) return true;
    return String(iso) >= sinceIso;
  };
  const evs = (Array.isArray(events) ? events : []).filter((e) => e && inWindow(e.at));

  // Group observations by kind + source + action
  const groupKey = (e) => `${e.kind}|${e.action}|${e.source?.label || e.agent}|${e.agent}`;
  const groups = new Map();
  for (const e of evs) {
    const key = groupKey(e);
    let g = groups.get(key);
    if (!g) {
      g = {
        kind: e.kind,
        action: e.action,
        channel: e.channel,
        agent: e.agent,
        toolName: e.toolName,
        sourceLabel: e.source?.label || e.agent,
        sourceType: e.source?.sourceType || "unknown",
        target: e.target || null,
        memory: e.memory || null,
        count: 0,
        piiCount: 0,
        types: new Map(),
        lastAt: e.at,
      };
      groups.set(key, g);
    }
    g.count += 1;
    g.piiCount += Number(e.piiCount) || 0;
    g.lastAt = e.at > g.lastAt ? e.at : g.lastAt;
    for (const f of e.findings || []) {
      const prev = g.types.get(f.type);
      if (prev) {
        prev.count += f.count;
      } else {
        g.types.set(f.type, { type: f.type, ruleId: f.ruleId, count: f.count, preview: f.preview, severity: f.severity });
      }
    }
  }
  const allGroups = Array.from(groups.values())
    .map((g) => ({ ...g, types: Array.from(g.types.values()).sort((a, b) => b.count - a.count) }))
    .sort((a, b) => String(b.lastAt).localeCompare(String(a.lastAt)));

  const reads = allGroups.filter(
    (g) => (g.kind === "pii_exposure" && g.action === "read") || (g.kind === "memory_read" && g.piiCount > 0),
  );
  const shares = allGroups.filter(
    (g) => g.kind === "pii_exposure" && g.action !== "read",
  );
  const memoryWrites = allGroups
    .filter((g) => g.kind === "memory_write")
    .map((g) => ({
      path: g.memory?.path || g.target?.path || g.sourceLabel,
      memoryKind: g.memory?.kind || "agent_memory",
      agent: g.agent,
      toolName: g.toolName,
      sourceLabel: g.sourceLabel,
      writes: g.count,
      piiCount: g.piiCount,
      sensitive: g.piiCount > 0,
      types: g.types,
      lastAt: g.lastAt,
    }));
  const memoryReads = allGroups.filter((g) => g.kind === "memory_read");
  const personalDocuments = allGroups.filter((g) => g.kind === "personal_document_read");
  const cloakedEvents = evs.filter((e) => e.kind === "llm_cloak");
  const cloakedRoundTrips = cloakedEvents.filter((e) => e.action === "cloaked").length;
  const cloakedMatches = cloakedEvents.reduce((s, e) => s + (Number(e.piiCount) || 0), 0);

  // Firewall block/approval counts from the hash-chained audit.jsonl
  const firewallAudits = (Array.isArray(auditEntries) ? auditEntries : []).filter(
    (a) => a && a.event === "FIREWALL_EVENT" && inWindow(a.at),
  );
  const blocked = [];
  const pending = [];
  let allowedAudits = 0;
  for (const a of firewallAudits) {
    const status = String(a.status || "").toUpperCase();
    if (status === "BLOCK") {
      blocked.push({
        at: a.at,
        ruleId: String(a.action || "").split(":")[0] || "FW",
        toolName: String(a.action || "").split(":").slice(1).join(":") || "",
        agent: a.agent || "",
        note: a.note || "",
      });
    } else if (status === "REQUIRE_APPROVAL") {
      pending.push({
        at: a.at,
        ruleId: String(a.action || "").split(":")[0] || "FW",
        toolName: String(a.action || "").split(":").slice(1).join(":") || "",
        agent: a.agent || "",
        note: a.note || "",
      });
    } else if (status === "ALLOW") {
      allowedAudits += 1;
    }
  }

  const totals = {
    observations: evs.length,
    piiCount: evs.reduce((s, e) => s + (Number(e.piiCount) || 0), 0),
    readEvents: reads.reduce((s, g) => s + g.count, 0),
    shareEvents: shares.reduce((s, g) => s + g.count, 0),
    memoryWrites: memoryWrites.reduce((s, g) => s + g.writes, 0),
    memoryWritesWithPii: memoryWrites.filter((g) => g.sensitive).length,
    memoryReads: memoryReads.reduce((s, g) => s + g.count, 0),
    personalDocuments: personalDocuments.reduce((s, g) => s + g.count, 0),
    cloakedRoundTrips,
    cloakedMatches,
    blocked: blocked.length,
    pendingApprovals: pending.length,
    allowedAuditEvents: allowedAudits,
  };

  return {
    schema: PRIVACY_RECEIPT_SCHEMA,
    generatedAt: nowIso,
    window: {
      since: sinceIso,
      until: nowIso,
      label: sinceLabel || (sinceIso ? `since ${sinceIso}` : "all recorded events"),
    },
    totals,
    reads,
    shares,
    memoryWrites,
    memoryReads,
    personalDocuments,
    blocked,
    pendingApprovals: pending,
    allowedAuditEvents: allowedAudits,
    boundaries: [...BOUNDARY_NOTES],
  };
}

/** Formats the Privacy Receipt as plain-language terminal text. */
export function formatPrivacyReceipt(receipt, { color = true } = {}) {
  const { bold, red, yellow, green, cyan, dim, reset } = ansiPalette(color);

  const t = receipt.totals;
  const readPii = receipt.reads.reduce((sum, g) => sum + g.piiCount, 0);
  const lines = [];
  lines.push(`${bold}🛡  OpenTiara Privacy Receipt${reset} ${dim}· ${receipt.window.label} · generated ${receipt.generatedAt}${reset}`);
  lines.push("");
  lines.push(
    `${cyan}${bold}WHAT THE AI READ${reset}  ${dim}(${t.readEvents} event${t.readEvents === 1 ? "" : "s"}, ${readPii} personal-data match${readPii === 1 ? "" : "es"})${reset}`,
  );
  if (receipt.reads.length === 0) {
    lines.push(`  ${green}✓${reset} No personal data observed in tool output in this window.`);
  } else {
    for (const g of receipt.reads) {
      const what = g.piiCount > 0 ? describePiiTypes(g.types) : "memory file content";
      const via = g.toolName ? ` via ${g.toolName}` : "";
      const suffix = g.memory ? ` (${g.memory.path})` : "";
      const who = String(g.sourceLabel).startsWith(g.agent) ? "" : `${g.agent} `;
      lines.push(`  • ${cyan}${g.sourceLabel}${reset} ${dim}${who}${via}${suffix}${reset} — saw ${what} ${dim}(x${g.count}, last ${shortTime(g.lastAt)})${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}WHAT THE AI SHARED WITH TOOLS / MCP SERVERS${reset}  ${dim}(${t.shareEvents} event${t.shareEvents === 1 ? "" : "s"})${reset}`);
  if (receipt.shares.length === 0) {
    lines.push(`  ${green}✓${reset} No personal data sent through MCP, network, shell, or file writes.`);
  } else {
    for (const g of receipt.shares) {
      const where =
        g.channel === "mcp"
          ? `with MCP server ${g.target?.server || "?"}`
          : g.channel === "network"
          ? `to ${g.target?.host || "a network endpoint"}`
          : g.channel === "file_write"
          ? `into file ${g.target?.path || g.sourceLabel}`
          : `via ${g.toolName || "tool"}`;
      lines.push(`  • ${yellow}${g.sourceLabel}${reset} ${dim}${g.agent}${reset} — shared ${describePiiTypes(g.types)} ${where} ${dim}(x${g.count}, last ${shortTime(g.lastAt)})${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}AGENT MEMORY FILES WRITTEN${reset}  ${dim}(${t.memoryWrites} write${t.memoryWrites === 1 ? "" : "s"}, ${t.memoryWritesWithPii} with personal data)${reset}`);
  if (receipt.memoryWrites.length === 0) {
    lines.push(`  ${green}✓${reset} No local agent memory files (CLAUDE.md, MEMORY.md, .cursor/rules, ~/.claude, OpenClaw memory) were written.`);
  } else {
    for (const m of receipt.memoryWrites) {
      const flag = m.sensitive ? `${yellow}⚠${reset}` : `${green}✓${reset}`;
      const what = m.sensitive
        ? `written with sensitive data: ${describePiiTypes(m.types)}`
        : "written (no personal data detected)";
      lines.push(`  ${flag} ${m.path} ${dim}(${m.memoryKind}, ${m.agent}, last ${shortTime(m.lastAt)})${reset} — ${what}`);
    }
  }
  if (receipt.memoryReads.length > 0) {
    const withPii = receipt.memoryReads.filter((g) => g.piiCount > 0).length;
    lines.push(`  ${dim}· ${pluralize(t.memoryReads, "memory read")} observed (${withPii} group(s) containing personal data)${reset}`);
  }
  if (receipt.personalDocuments.length > 0) {
    lines.push("");
    lines.push(`${cyan}${bold}PERSONAL DOCUMENTS OPENED${reset}`);
    for (const d of receipt.personalDocuments) {
      lines.push(`  • ${d.target?.path || d.sourceLabel} ${dim}(${d.agent}, via ${d.toolName || "tool"}, last ${shortTime(d.lastAt)})${reset}`);
    }
  }
  if (t.cloakedRoundTrips > 0 || t.cloakedMatches > 0) {
    lines.push("");
    lines.push(
      `${cyan}${bold}CLOAKED LLM ROUND-TRIPS${reset}  ${dim}(${t.cloakedRoundTrips} request${t.cloakedRoundTrips === 1 ? "" : "s"}, ${t.cloakedMatches} secret/PII item${t.cloakedMatches === 1 ? "" : "s"} masked before leaving your Mac)${reset}`,
    );
  }
  lines.push("");
  lines.push(`${cyan}${bold}BLOCKED BY THE FIREWALL${reset}  ${dim}(from hash-chained audit.jsonl)${reset}`);
  if (receipt.blocked.length === 0 && receipt.pendingApprovals.length === 0) {
    lines.push(`  ${green}✓${reset} No firewall blocks or pending approvals recorded in this window.`);
  } else {
    lines.push(
      `  ${receipt.blocked.length > 0 ? red : green}${t.blocked} blocked${reset} · ${receipt.pendingApprovals.length > 0 ? yellow : green}${t.pendingApprovals} awaiting approval${reset}`,
    );
    for (const b of receipt.blocked.slice(0, 12)) {
      lines.push(`  ${red}✖ ${b.ruleId}${reset} ${b.agent} · ${b.toolName} ${dim}${b.note} · ${shortTime(b.at)}${reset}`);
    }
    for (const p of receipt.pendingApprovals.slice(0, 6)) {
      lines.push(`  ${yellow}⚠ ${p.ruleId}${reset} ${p.agent} · ${p.toolName} ${dim}${p.note} · ${shortTime(p.at)}${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}WHAT OPENTIARA CAN AND CANNOT SEE${reset}`);
  for (const note of receipt.boundaries) {
    lines.push(`  ${dim}· ${note}${reset}`);
  }
  return lines.join("\n");
}

function shortTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso || "");
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

