/**
 * Shared origin / host matching helpers for policy blocked-origins, allow-lists and
 * MCP proxy origin checks. Rules support exact origins (`https://api.example.com`),
 * bare hosts (`api.example.com`) and wildcard hosts (`*.example.com`).
 */

export function parseOriginLike(raw) {
  const text = String(raw || "").trim();
  if (!text) return { origin: "", host: "" };
  try {
    const u = new URL(text.includes("://") ? text : `https://${text}`);
    return {
      origin: u.origin.toLowerCase(),
      host: u.hostname.toLowerCase(),
    };
  } catch {
    return {
      origin: text.toLowerCase(),
      host: text.toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0],
    };
  }
}

/** Normalizes an http(s) URL string to its lowercase origin, or "" when not a valid URL. */
export function normalizeOriginString(raw) {
  const text = String(raw || "").trim();
  if (!text) return "";
  try {
    const parsed = new URL(text);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin.toLowerCase();
    }
    return "";
  } catch {
    return "";
  }
}

export function originMatchesRule(targetOrigin, rule) {
  const cleanedRule = String(rule || "").trim().toLowerCase();
  if (!cleanedRule) return false;
  const target = parseOriginLike(targetOrigin);
  if (!target.origin && !target.host) return false;

  // Wildcard host rule: *.example.com or https://*.example.com
  const wildcardHost = cleanedRule
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0];
  if (wildcardHost.startsWith("*.")) {
    const suffix = wildcardHost.slice(2);
    return target.host === suffix || target.host.endsWith(`.${suffix}`);
  }

  if (cleanedRule.includes("://")) {
    const parsedRule = parseOriginLike(cleanedRule);
    return target.origin === parsedRule.origin;
  }

  return target.host === wildcardHost || target.origin === cleanedRule;
}
