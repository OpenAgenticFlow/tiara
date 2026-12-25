/**
 * OpenTiara Phase 1 — AI Privacy Receipt & Monitoring (observe-only).
 *
 * Detects personal / sensitive data (emails, phone numbers, US SSN, Korean resident
 * registration numbers, Luhn-validated payment card numbers, street addresses, labeled
 * dates of birth and passport numbers) in what a local coding agent reads, sends to an
 * MCP tool, or writes into local agent memory files (`CLAUDE.md`, `MEMORY.md`,
 * `.cursor/rules/**`, `~/.claude/**`, OpenClaw memory paths).
 *
 * Hard privacy invariants:
 *   - Observation NEVER blocks an action. Blocking stays in `rules.mjs` / `egress.mjs`.
 *   - Raw personal data is NEVER written to the privacy log or receipt: only masked
 *     preview, category, character length, and a truncated SHA-256 hash.
 *   - Local-only, zero network, zero telemetry. Everything is appended to
 *     `~/.opentiara/privacy-receipt.jsonl` (mode 0600).
 *
 * Implementation is split under `./privacy/`:
 *   - `pii.mjs`           — PII rule set, validators, masking, `scanPersonalData`
 *   - `memory-paths.mjs`  — agent memory-file & personal-document path classification
 *   - `events.mjs`        — privacy event model + shared event-building helpers
 *   - `observe.mjs`       — observe-only `observePreTool` / `observeToolOutput`
 *   - `receipt.mjs`       — `parseSinceWindow`, `buildPrivacyReceipt`, `formatPrivacyReceipt`
 *
 * This module keeps the public surface stable (re-exports) and owns the append-only
 * privacy log I/O.
 *
 * Phase 2 (not in this module): opt-in local `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`
 * egress proxy with reversible `{{TIARA_SECRET_N}}` placeholders and interactive
 * `[Redact / Block / Allow once]` prompts. Server-side/cloud personal agents are only
 * observable where their traffic is routed through `opentiara proxy`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { appendJsonl, readJsonl } from "../core/jsonl.mjs";
import { opentiaraHome } from "../core/paths.mjs";
import {
  PRIVACY_EVENT_VERSION,
  newEventId,
  sanitizeAttribution,
  sanitizeFindings,
  summarizeFindings,
} from "./privacy/events.mjs";
import { observePreTool, observeToolOutput } from "./privacy/observe.mjs";

export function resolvePrivacyLogPath({ env = process.env, homeDir = os.homedir() } = {}) {
  if (env.OPENTIARA_PRIVACY_LOG_PATH) return env.OPENTIARA_PRIVACY_LOG_PATH;
  return path.join(opentiaraHome({ env, homeDir }), "privacy-receipt.jsonl");
}

// ---------------------------------------------------------------------------
// Local append-only privacy log (0600, never synced anywhere)
// ---------------------------------------------------------------------------

function normalizeStoredEvent(ev) {
  if (!ev || typeof ev !== "object") return null;
  if (!ev.kind || !ev.at) return null;
  return {
    v: PRIVACY_EVENT_VERSION,
    id: String(ev.id || newEventId()),
    at: String(ev.at),
    kind: String(ev.kind).slice(0, 40),
    action: String(ev.action || "").slice(0, 24),
    channel: String(ev.channel || "").slice(0, 24),
    agent: String(ev.agent || "unknown").slice(0, 64),
    toolName: String(ev.toolName || "").slice(0, 96),
    source: sanitizeAttribution(ev.source),
    target: ev.target && typeof ev.target === "object"
      ? {
          path: ev.target.path ? String(ev.target.path).slice(0, 240) : undefined,
          host: ev.target.host ? String(ev.target.host).slice(0, 120) : undefined,
          server: ev.target.server ? String(ev.target.server).slice(0, 80) : undefined,
          tool: ev.target.tool ? String(ev.target.tool).slice(0, 80) : undefined,
        }
      : null,
    memory: ev.memory && typeof ev.memory === "object"
      ? { kind: String(ev.memory.kind || "agent_memory").slice(0, 32), path: String(ev.memory.path || "").slice(0, 240) }
      : null,
    findings: sanitizeFindings(ev.findings),
    piiCount: Number.isFinite(Number(ev.piiCount)) ? Number(ev.piiCount) : 0,
    piiTypes: Array.isArray(ev.piiTypes) ? ev.piiTypes.slice(0, 16).map((t) => String(t).slice(0, 24)) : [],
  };
}

/**
 * Appends privacy observation events to the local JSONL log. Best-effort; never throws.
 * Rotates to `${logPath}.1` (0o600) once the log exceeds `maxBytes` (default 2 MB).
 */
export const MAX_PRIVACY_LOG_BYTES = 2 * 1024 * 1024;

export function appendPrivacyEvents(
  events,
  { logPath = resolvePrivacyLogPath(), now = Date.now(), maxBytes = MAX_PRIVACY_LOG_BYTES } = {},
) {
  const list = (Array.isArray(events) ? events : [events]).map(normalizeStoredEvent).filter(Boolean);
  if (list.length === 0) return 0;
  try {
    if (maxBytes > 0 && fs.existsSync(logPath)) {
      const st = fs.statSync(logPath);
      if (st.size >= maxBytes) {
        const rotated = `${logPath}.1`;
        fs.renameSync(logPath, rotated);
        try {
          fs.chmodSync(rotated, 0o600);
        } catch {
          // ignore chmod on Windows
        }
      }
    }
    const capped = list.slice(0, 200).map((ev) => ({ ...ev, at: ev.at || new Date(now).toISOString() }));
    return appendJsonl(logPath, capped);
  } catch {
    return 0;
  }
}

/**
 * Reads privacy events from the local JSONL log (oldest → newest), filtered by `since`.
 */
export function readPrivacyEvents({ logPath = resolvePrivacyLogPath(), since = null, limit = 5000 } = {}) {
  if (!logPath) return [];
  const sinceMs = since ? new Date(since).getTime() : null;
  const events = [];
  for (const parsed of readJsonl(logPath)) {
    const ev = normalizeStoredEvent(parsed);
    if (!ev) continue;
    if (sinceMs !== null) {
      const t = new Date(ev.at).getTime();
      if (!Number.isFinite(t) || t < sinceMs) continue;
    }
    events.push(ev);
  }
  const cap = Math.max(1, Number(limit) || 5000);
  return events.length > cap ? events.slice(-cap) : events;
}

/** Clears the local privacy log (used by tests and `opentiara receipt --clear`). */
export function clearPrivacyLog({ logPath = resolvePrivacyLogPath() } = {}) {
  try {
    if (fs.existsSync(logPath)) fs.unlinkSync(logPath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Convenience helper: observe + append in one call (used by hooks / MCP proxy).
 */
export function recordPrivacyObservation(kind, payload = {}, { logPath = resolvePrivacyLogPath() } = {}) {
  const res = kind === "output" ? observeToolOutput(payload) : observePreTool(payload);
  if (res.events.length > 0) appendPrivacyEvents(res.events, { logPath });
  return res;
}

// ---------------------------------------------------------------------------
// Public API re-exports (previous single-file surface kept intact)
// ---------------------------------------------------------------------------

export {
  PII_RULES,
  PII_TYPE_LABELS,
  piiTypeLabel,
  maskPreview,
  scanPersonalData,
} from "./privacy/pii.mjs";
export {
  AGENT_MEMORY_BASENAMES,
  classifyAgentMemoryPath,
  isPersonalDocumentPath,
} from "./privacy/memory-paths.mjs";
export { isPrivacyObservationEnabled, observePreTool, observeToolOutput } from "./privacy/observe.mjs";
export {
  PRIVACY_RECEIPT_SCHEMA,
  parseSinceWindow,
  buildPrivacyReceipt,
  formatPrivacyReceipt,
} from "./privacy/receipt.mjs";
export { PRIVACY_EVENT_VERSION, summarizeFindings };
