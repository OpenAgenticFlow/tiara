export const RECEIPT_SCHEMA_VERSION = "HHP-RECEIPT-V1";

const SENSITIVE_KEY_RE = /(?:secret|password|passwd|token|otp|code|cookie|authorization|private)/i;

function redactReceiptValue(value, depth = 0) {
  if (value === null || value === undefined || depth > 5) return value ?? null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 32).map((item) => redactReceiptValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (SENSITIVE_KEY_RE.test(key)) {
        out[key] = "[REDACTED]";
      } else {
        out[key] = redactReceiptValue(value[key], depth + 1);
      }
    }
    return out;
  }
  return null;
}

/**
 * Builds a unified, strictly non-secret Before → Approved → After execution receipt
 * projection for a single HHP handoff ticket.
 */
export function buildExecutionReceipt(ticket, auditEntries = []) {
  if (!ticket || typeof ticket !== "object") return null;

  const auditRefs = (Array.isArray(auditEntries) ? auditEntries : [])
    .filter((entry) => entry && entry.ticketId === ticket.id)
    .sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0))
    .map((entry) => ({
      seq: Number(entry.seq) || 0,
      event: String(entry.event || ""),
      at: String(entry.at || ""),
      status: String(entry.status || ""),
      decision: String(entry.decision || ""),
      hash: String(entry.hash || ""),
    }));

  const att = ticket.approvalAttestation;
  const normalizedAttestation = att && typeof att === "object"
    ? {
        verified: Boolean(att.verified),
        protocol: att.protocol || null,
        algorithm: att.algorithm || null,
        keyId: att.keyId || null,
        deviceLabel: att.deviceLabel || null,
        hardwareBacked: Boolean(att.hardwareBacked),
        verifiedAt: att.verifiedAt || null,
      }
    : null;

  const outcome = ticket.executionOutcome && typeof ticket.executionOutcome === "object"
    ? {
        status: String(ticket.executionOutcome.status || ""),
        externalRef: String(ticket.executionOutcome.externalRef || ""),
        summary: String(ticket.executionOutcome.summary || ""),
        reconciledBy: ticket.executionOutcome.reconciledBy || null,
        recordedAt: ticket.executionOutcome.recordedAt || null,
      }
    : null;

  return {
    schema: RECEIPT_SCHEMA_VERSION,
    ticketId: String(ticket.id || ""),
    kind: String(ticket.kind || ""),
    agent: String(ticket.agent || ""),
    status: String(ticket.status || ""),
    before: {
      action: String(ticket.action || ticket.kind || ""),
      origin: String(ticket.origin || ""),
      summary: String(ticket.summary || ticket.reason || ""),
      riskLevel: ticket.riskLevel || null,
      vaultRef: ticket.vaultRef || null,
      selector: ticket.selector || null,
      boundParams: ticket.boundParams ? redactReceiptValue(ticket.boundParams) : null,
      approvalDigest: ticket.approvalDigest || null,
      pageState: ticket.pageState ? structuredClone(ticket.pageState) : null,
      pageStateDigest: ticket.pageStateDigest || null,
      policyRules: Array.isArray(ticket.policyRules) ? [...ticket.policyRules] : [],
      createdAt: ticket.createdAt || null,
    },
    approved: {
      decision: ticket.decision || (ticket.status === "APPROVED" ? "approved" : null),
      signedBy: ticket.signedBy || normalizedAttestation?.deviceLabel || null,
      approvalAttestation: normalizedAttestation,
      approvedAt: ticket.approvedAt || null,
      note: String(ticket.note || ""),
    },
    after: {
      status: String(ticket.status || ""),
      executionState: ticket.executionState || null,
      liveDomAmount: ticket.liveDomAmount ?? null,
      livePageStateDigest: ticket.livePageStateDigest || null,
      executionOutcome: outcome,
      masked: ticket.masked || null,
      actionsPerformed: typeof ticket.actionsPerformed === "number" ? ticket.actionsPerformed : null,
      durationMs: ticket.durationMs ?? null,
      finishedAt: ticket.finishedAt || null,
      updatedAt: ticket.updatedAt || null,
      auditRefs,
    },
  };
}

/**
 * Projects a list of handoff tickets (newest first) into Before → Approved → After receipts.
 */
export function listExecutionReceipts(tickets = [], auditEntries = [], { limit = 50 } = {}) {
  const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
  return (Array.isArray(tickets) ? tickets : [])
    .slice()
    .sort((a, b) => String(b?.updatedAt || b?.createdAt || "").localeCompare(String(a?.updatedAt || a?.createdAt || "")))
    .slice(0, safeLimit)
    .map((ticket) => buildExecutionReceipt(ticket, auditEntries))
    .filter(Boolean);
}
