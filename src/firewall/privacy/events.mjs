/**
 * Phase 1 Privacy Receipt — canonical privacy event model and shared event-building
 * helpers (attribution / finding sanitization, tool-input extraction, event ids).
 */

import crypto from "node:crypto";
import { attributeBlockedAction } from "../attribution.mjs";

export const PRIVACY_EVENT_VERSION = 1;
const MAX_WRITE_CONTENT_CHARS = 128 * 1024;

// ---------------------------------------------------------------------------
// Event building
// ---------------------------------------------------------------------------

export function extractWrittenText(toolInput) {
  if (toolInput == null) return "";
  if (typeof toolInput === "string") return toolInput.slice(0, MAX_WRITE_CONTENT_CHARS);
  if (typeof toolInput !== "object") return String(toolInput).slice(0, MAX_WRITE_CONTENT_CHARS);
  const parts = [];
  for (const key of [
    "content",
    "new_string",
    "newString",
    "new_str",
    "new_text",
    "text",
    "contents",
    "code",
    "patch",
    "file_text",
  ]) {
    if (typeof toolInput[key] === "string" && toolInput[key]) parts.push(toolInput[key]);
  }
  if (Array.isArray(toolInput.edits)) {
    for (const edit of toolInput.edits.slice(0, 50)) {
      if (!edit || typeof edit !== "object") continue;
      const s = edit.new_string ?? edit.newString ?? edit.new_str ?? edit.text;
      if (typeof s === "string" && s) parts.push(s);
    }
  }
  if (Array.isArray(toolInput.files)) {
    for (const f of toolInput.files.slice(0, 50)) {
      if (f && typeof f === "object" && typeof f.content === "string") parts.push(f.content);
    }
  }
  return parts.join("\n").slice(0, MAX_WRITE_CONTENT_CHARS);
}

export function outputToTextAndPath(output) {
  if (output == null) return { text: "", filePath: "" };
  if (typeof output === "string") return { text: output, filePath: "" };
  if (typeof output !== "object") return { text: String(output), filePath: "" };
  const parts = [];
  let filePath = "";
  const file = output.file && typeof output.file === "object" ? output.file : null;
  if (file) {
    if (typeof file.filePath === "string") filePath = file.filePath;
    if (typeof file.content === "string") parts.push(file.content);
  }
  for (const key of ["content", "stdout", "stderr", "text", "output", "result", "message"]) {
    if (typeof output[key] === "string" && output[key]) parts.push(output[key]);
  }
  if (typeof output.filePath === "string" && !filePath) filePath = output.filePath;
  if (parts.length === 0) {
    try {
      parts.push(JSON.stringify(output));
    } catch {
      // ignore unserializable output
    }
  }
  return { text: parts.join("\n"), filePath };
}

export function sanitizeAttribution(attr) {
  if (!attr || typeof attr !== "object") {
    return { label: "unknown", sourceType: "unknown", file: null, line: null, server: null, tool: null };
  }
  return {
    label: String(attr.label || "unknown").slice(0, 200),
    sourceType: String(attr.sourceType || "unknown").slice(0, 32),
    file: attr.file ? String(attr.file).slice(0, 240) : null,
    line: Number.isInteger(attr.line) && attr.line > 0 ? attr.line : null,
    server: attr.server ? String(attr.server).slice(0, 80) : null,
    tool: attr.tool ? String(attr.tool).slice(0, 80) : null,
  };
}

export function sanitizeFindings(findings) {
  if (!Array.isArray(findings)) return [];
  return findings.slice(0, 16).map((f) => ({
    ruleId: String(f.ruleId || "PII-000").slice(0, 16),
    type: String(f.type || "UNKNOWN").slice(0, 24),
    category: "pii",
    severity: ["low", "medium", "high", "critical"].includes(f.severity) ? f.severity : "medium",
    count: Number.isFinite(Number(f.count)) ? Number(f.count) : 0,
    preview: String(f.preview || "••••••").slice(0, 48),
    length: Number.isFinite(Number(f.length)) ? Number(f.length) : 0,
    hash: String(f.hash || "").slice(0, 32),
    samples: Array.isArray(f.samples)
      ? f.samples.slice(0, 3).map((s) => ({
          preview: String(s?.preview || "••••••").slice(0, 48),
          length: Number.isFinite(Number(s?.length)) ? Number(s.length) : 0,
          hash: String(s?.hash || "").slice(0, 32),
        }))
      : [],
  }));
}

export function newEventId() {
  return `prv_${crypto.randomBytes(6).toString("hex")}`;
}

export function summarizeFindings(findings) {
  return findings.map((f) => `${f.ruleId}:${f.type}(x${f.count})`).join(", ");
}

export function buildEvent({
  kind,
  action,
  channel,
  agent,
  toolName,
  attribution,
  target = null,
  memory = null,
  findings = [],
  atIso = null,
}) {
  const safeFindings = sanitizeFindings(findings);
  return {
    v: PRIVACY_EVENT_VERSION,
    id: newEventId(),
    at: atIso || new Date().toISOString(),
    kind,
    action,
    channel,
    agent: String(agent || "unknown").slice(0, 64),
    toolName: String(toolName || "").slice(0, 96),
    source: sanitizeAttribution(attribution),
    target: target
      ? {
          path: target.path ? String(target.path).slice(0, 240) : undefined,
          host: target.host ? String(target.host).slice(0, 120) : undefined,
          server: target.server ? String(target.server).slice(0, 80) : undefined,
          tool: target.tool ? String(target.tool).slice(0, 80) : undefined,
        }
      : null,
    memory: memory ? { kind: String(memory.kind || "agent_memory").slice(0, 32), path: String(memory.path || "").slice(0, 240) } : null,
    findings: safeFindings,
    piiCount: safeFindings.reduce((sum, f) => sum + f.count, 0),
    piiTypes: Array.from(new Set(safeFindings.map((f) => f.type))),
  };
}

export function attribute({
  agent,
  toolName,
  toolInput,
  transcriptPath,
  mcpServer,
  skillHint,
  cwd,
  matchedText,
}) {
  try {
    return attributeBlockedAction({
      agent,
      toolName,
      toolInput,
      transcriptPath,
      mcpServer,
      skillHint,
      cwd,
      matchedText,
      ruleRegex: null,
    });
  } catch {
    return { label: `${agent || "unknown"}:${toolName || "action"}`, sourceType: "prompt" };
  }
}

export function isMcpTool(toolName, mcpServer) {
  const t = String(toolName || "");
  return Boolean(mcpServer) || /^mcp__/.test(t) || /^mcp_/.test(t);
}

export function mcpServerFromToolName(toolName, mcpServer) {
  if (mcpServer) return String(mcpServer);
  const m = /^mcp__([^_]+(?:_[^_]+)*)__(.+)$/.exec(String(toolName || ""));
  return m ? m[1] : "";
}

export function hostFromUrls(urls) {
  for (const u of urls) {
    try {
      return new URL(String(u).includes("://") ? String(u) : `https://${u}`).hostname.toLowerCase();
    } catch {
      // ignore malformed URL
    }
  }
  return "";
}

export function commandLooksLikeWrite(command) {
  return /(?:>>?|\btee\b|\bsed[ \t]+-i\b|\bcp\b|\bmv\b|\btruncate\b|\bdd\b|\binstall\b)/.test(String(command || ""));
}

export function commandLooksLikeNetwork(command) {
  return /\b(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|rsync|http|httpie|xh|fetch)\b/i.test(String(command || ""));
}

export function extractShellPathTokens(command) {
  const raw = String(command || "");
  if (!raw) return [];
  const tokens = raw.match(/[^\s'";|&<>()]+/g) || [];
  const cleaned = [];
  for (const tok of tokens) {
    let t = tok.replace(/^[0-9]*>>?|^>>?|^<(?:<)?/, "");
    t = t.replace(/[),.:]+$/, "");
    if (!t) continue;
    if (t.includes("/") || /\.(?:md|mdc|rules)$/i.test(t) || t.startsWith("~")) cleaned.push(t);
  }
  return Array.from(new Set(cleaned));
}

export function filePathsFromInput(toolInput) {
  if (!toolInput || typeof toolInput !== "object") return [];
  const paths = [];
  const push = (p) => {
    if (typeof p === "string" && p.trim()) paths.push(p.trim());
  };
  for (const key of ["file_path", "filePath", "path", "target_file", "Path", "TargetFile", "AbsolutePath", "filename", "file"]) {
    push(toolInput[key]);
  }
  if (Array.isArray(toolInput.edits)) {
    for (const e of toolInput.edits) if (e && typeof e === "object") push(e.file_path || e.filePath || e.path);
  }
  if (Array.isArray(toolInput.files)) {
    for (const f of toolInput.files) if (f && typeof f === "object") push(f.filePath || f.path);
  }
  return Array.from(new Set(paths));
}

