/**
 * OpenTiara SIEM Export (`#118`) — OpenTelemetry Logs (OTLP/JSON) & ArcSight CEF.
 * Zero runtime dependencies; supports multi-host Tailscale Sidecar Mesh node labels.
 */

import os from "node:os";

export function resolveMeshNodeLabel({ env = process.env } = {}) {
  const explicit = String(env?.OPENTIARA_MESH_NODE_ID || "").trim();
  if (explicit) return explicit.slice(0, 96);
  try {
    return os.hostname().slice(0, 96);
  } catch {
    return "local-node";
  }
}

function entrySeverity(entry) {
  const status = String(entry?.status || "").toUpperCase();
  const event = String(entry?.event || "").toLowerCase();
  if (status === "BLOCK" || event.includes("tamper") || event.includes("drift") || event.includes("mismatch")) {
    return { otelNum: 17, otelText: "ERROR", cef: 8 };
  }
  if (status === "REQUIRE_APPROVAL" || status === "PAUSED_FOR_HUMAN" || event.includes("unknown_outcome")) {
    return { otelNum: 13, otelText: "WARN", cef: 5 };
  }
  return { otelNum: 9, otelText: "INFO", cef: 2 };
}

function toNanoTimestamp(iso) {
  const ms = new Date(iso || Date.now()).getTime();
  const safeMs = Number.isFinite(ms) ? ms : Date.now();
  return `${BigInt(safeMs) * 1_000_000n}`;
}

function kvAttr(key, value) {
  return {
    key,
    value: { stringValue: String(value ?? "") },
  };
}

/**
 * Converts OpenTiara audit.jsonl entries into standard OTLP Logs JSON.
 */
export function exportAuditToOtlpJson(
  entries = [],
  { serviceName = "opentiara", serviceVersion = "1.0.0", hostLabel = resolveMeshNodeLabel() } = {},
) {
  const logRecords = (Array.isArray(entries) ? entries : []).map((entry) => {
    const sev = entrySeverity(entry);
    const nodeHost = String(entry?.hostLabel || entry?.meta?.hostLabel || hostLabel);
    const attributes = [
      kvAttr("opentiara.seq", entry?.seq ?? 0),
      kvAttr("opentiara.event", entry?.event || "unknown"),
      kvAttr("opentiara.agent", entry?.agent || ""),
      kvAttr("opentiara.action", entry?.action || ""),
      kvAttr("opentiara.status", entry?.status || ""),
      kvAttr("opentiara.origin", entry?.origin || ""),
      kvAttr("opentiara.ticket_id", entry?.ticketId || ""),
      kvAttr("opentiara.hash", entry?.hash || ""),
      kvAttr("opentiara.mesh_node", nodeHost),
    ];
    return {
      timeUnixNano: toNanoTimestamp(entry?.at),
      severityNumber: sev.otelNum,
      severityText: sev.otelText,
      body: {
        stringValue: `${entry?.event || "event"} ${entry?.status || ""} ${entry?.action || ""} ${entry?.note || ""}`.trim(),
      },
      attributes,
    };
  });

  return {
    resourceLogs: [
      {
        resource: {
          attributes: [
            kvAttr("service.name", serviceName),
            kvAttr("service.version", serviceVersion),
            kvAttr("host.name", hostLabel),
          ],
        },
        scopeLogs: [
          {
            scope: { name: "opentiara.audit", version: serviceVersion },
            logRecords,
          },
        ],
      },
    ],
  };
}

function escapeCefHeader(value) {
  return String(value ?? "").replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
}

function escapeCefExtValue(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/=/g, "\\=")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
}

/**
 * Converts OpenTiara audit.jsonl entries into ArcSight Common Event Format (CEF) lines.
 */
export function exportAuditToCef(
  entries = [],
  { version = "1.0.0", hostLabel = resolveMeshNodeLabel() } = {},
) {
  const lines = (Array.isArray(entries) ? entries : []).map((entry) => {
    const sev = entrySeverity(entry);
    const nodeHost = String(entry?.hostLabel || entry?.meta?.hostLabel || hostLabel);
    const header = [
      "CEF:0",
      "OpenAgenticFlow",
      "OpenTiara",
      escapeCefHeader(version),
      escapeCefHeader(entry?.event || "unknown"),
      escapeCefHeader(entry?.action || entry?.event || "event"),
      String(sev.cef),
    ].join("|");

    const ext = [
      `rt=${escapeCefExtValue(entry?.at || "")}`,
      `dvchost=${escapeCefExtValue(nodeHost)}`,
      `suser=${escapeCefExtValue(entry?.agent || "")}`,
      `act=${escapeCefExtValue(entry?.status || entry?.decision || "")}`,
      `request=${escapeCefExtValue(entry?.origin || "")}`,
      `externalId=${escapeCefExtValue(entry?.ticketId || "")}`,
      `cs1Label=auditHash`,
      `cs1=${escapeCefExtValue(entry?.hash || "")}`,
      `msg=${escapeCefExtValue(entry?.note || "")}`,
    ].join(" ");

    return `${header}|${ext}`;
  });
  return lines.join("\n") + (lines.length ? "\n" : "");
}
