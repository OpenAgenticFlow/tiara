/**
 * Bounded ticket retention and zero-copy light-polling helpers for `HandoffQueue`.
 *
 * Prevents unbounded memory growth in long-running Hub daemons by:
 *   1. Stripping heavy base64 `viewport` screenshots (50-250KB each) from settled
 *      terminal tickets beyond the most recent `maxTerminalViewports`, while
 *      preserving all cryptographic digests, bound parameters, and receipt metadata.
 *   2. Evicting oldest terminal tickets once total retained tickets exceed
 *      `maxRetainedTickets` (active / pending tickets are never evicted).
 *   3. Providing `cloneTicket(ticket, { light: true })` so 2-second Menu Bar polls
 *      (`/api/status?light=1`) never `structuredClone` megabytes of base64 PNG/JPEG data.
 */

export const TERMINAL_TICKET_STATUSES = Object.freeze(
  new Set([
    "APPROVED",
    "REJECTED",
    "EXPIRED",
    "CANCELLED",
    "INJECTED",
    "TAKEN_OVER",
    "COMPLETED",
    "DRIFT_BLOCKED",
    "FAILED",
    "DENIED",
  ]),
);

export function isTerminalTicketStatus(status) {
  return TERMINAL_TICKET_STATUSES.has(String(status || ""));
}

/**
 * Clones a ticket for external callers. When `light === true`, skips cloning the
 * heavy base64 `viewport` buffer (sets `viewport: null`).
 */
export function cloneTicket(ticket, { light = false } = {}) {
  if (!ticket) return null;
  if (light && ticket.viewport) {
    const { viewport: _omitted, ...rest } = ticket;
    const cloned = structuredClone(rest);
    cloned.viewport = null;
    return cloned;
  }
  return structuredClone(ticket);
}

/**
 * Compacts `ticketsMap` in place: strips old terminal `viewport` buffers and evicts
 * oldest terminal tickets above `maxRetainedTickets`.
 */
export function compactTicketStore(
  ticketsMap,
  { maxRetainedTickets = 512, maxTerminalViewports = 16, onEvict = null } = {},
) {
  if (!ticketsMap || ticketsMap.size === 0) return { strippedViewports: 0, evictedTickets: 0 };

  const terminal = [];
  for (const ticket of ticketsMap.values()) {
    if (isTerminalTicketStatus(ticket.status)) {
      terminal.push(ticket);
    }
  }
  if (terminal.length === 0) return { strippedViewports: 0, evictedTickets: 0 };

  // Sort oldest-first by finishedAt / updatedAt / createdAt
  terminal.sort((a, b) =>
    String(a.finishedAt || a.updatedAt || a.createdAt || "").localeCompare(
      String(b.finishedAt || b.updatedAt || b.createdAt || ""),
    ),
  );

  let strippedViewports = 0;
  const maxVp = Math.max(0, Number(maxTerminalViewports) || 0);
  const stripCutoff = Math.max(0, terminal.length - maxVp);
  for (let i = 0; i < stripCutoff; i += 1) {
    if (terminal[i].viewport) {
      terminal[i].viewport = null;
      strippedViewports += 1;
    }
  }

  let evictedTickets = 0;
  const maxRetained = Math.max(1, Number(maxRetainedTickets) || 512);
  let excess = ticketsMap.size - maxRetained;
  for (let i = 0; i < terminal.length && excess > 0; i += 1) {
    const victim = terminal[i];
    ticketsMap.delete(victim.id);
    if (typeof onEvict === "function") {
      onEvict(victim);
    }
    evictedTickets += 1;
    excess -= 1;
  }

  return { strippedViewports, evictedTickets };
}
