/**
 * Shared HandoffQueue ticket constants, optional origin normalization, and
 * viewport data-URI binary decoding helpers.
 */

export const TERMINAL_STATUSES = new Set([
  "COMPLETED",
  "APPROVED",
  "REJECTED",
  "HANDED_BACK",
  "EXPIRED",
  "KILLED",
  "FAILED",
]);

export function normalizeOptionalOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
    return "";
  } catch {
    return "";
  }
}

export function decodeDataUriBinary(viewport) {
  if (typeof viewport !== "string" || !viewport.startsWith("data:")) {
    return null;
  }
  const commaIdx = viewport.indexOf(",");
  if (commaIdx === -1) return null;
  const header = viewport.slice(5, commaIdx);
  const payload = viewport.slice(commaIdx + 1);
  const isBase64 = header.endsWith(";base64");
  const contentType = (isBase64 ? header.slice(0, -7) : header.split(";")[0]) || "application/octet-stream";
  const buffer = isBase64
    ? Buffer.from(payload, "base64")
    : Buffer.from(decodeURIComponent(payload), "utf8");
  return { contentType, buffer };
}
