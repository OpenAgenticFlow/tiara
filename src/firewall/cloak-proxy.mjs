/**
 * OpenTiara Phase 2 — Zero-Cert Local LLM Cloak Proxy (`#169`).
 *
 * Sits on strict loopback behind the existing Hub (`/llm/anthropic/*`, `/llm/openai/*`,
 * `/llm/gemini/*`). No MITM certificate is needed: coding agents simply point
 * `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `GOOGLE_GEMINI_BASE_URL` at localhost.
 *
 * Guarantees:
 *   - RAM-only `CloakVault` (TTL 30 min, max 2,048 entries, `.clear()`, 0 raw bytes on disk).
 *   - Deterministic `{{TIARA_<TYPE>_<N>}}` placeholder substitution for secrets & PII in
 *     request bodies BEFORE leaving your machine.
 *   - Streaming-safe `createStreamingRehydrator(vault)` restores placeholders across split
 *     TCP / SSE chunks on responses coming back from the LLM.
 *   - Provider auth headers (`Authorization`, `x-api-key`, `x-goog-api-key`) are passed
 *     through untouched; a real-auth `401` is NEVER auto-unmasked or retried with raw values.
 *   - Fixed upstream allowlist (zero header-driven SSRF).
 *   - Masked-only `kind: "llm_cloak"` events logged to `privacy-receipt.jsonl`.
 */

import crypto from "node:crypto";
import { SECRET_OUTPUT_RULES } from "./egress.mjs";
import { appendPrivacyEvents, maskPreview, PII_RULES, resolvePrivacyLogPath } from "./privacy.mjs";

export const CLOAK_UPSTREAMS = Object.freeze({
  anthropic: "https://api.anthropic.com",
  openai: "https://api.openai.com",
  gemini: "https://generativelanguage.googleapis.com",
});

const DEFAULT_TTL_MS = 30 * 60 * 1000;
const DEFAULT_MAX_ENTRIES = 2048;
const MAX_CLOAK_BODY_BYTES = 8 * 1024 * 1024; // 8 MB
const PLACEHOLDER_RE = /\{\{TIARA_[A-Z0-9_]+_\d+\}\}/g;
const MAX_PARTIAL_PLACEHOLDER_LEN = 64;
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);
const CLOAK_SESSION_HEADER = "x-tiara-cloak-session";
const CLOAK_SESSION_VALUE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const DEFAULT_MAX_CALLERS = 256;

/**
 * Strict loopback `Host` header validation for `/llm/*` (DNS rebinding defense).
 * Accepts only `127.0.0.1`, `localhost`, or `[::1]` with an optional numeric port.
 */
export function isLoopbackHostHeader(hostHeader) {
  if (typeof hostHeader !== "string") return false;
  const raw = hostHeader.trim().toLowerCase();
  if (!raw) return false;
  let hostname = raw;
  if (raw.startsWith("[")) {
    const match = /^(\[[0-9a-f:]+\])(?::(\d{1,5}))?$/.exec(raw);
    if (!match) return false;
    hostname = match[1];
  } else {
    const parts = raw.split(":");
    if (parts.length > 2) return false;
    if (parts.length === 2 && !/^\d{1,5}$/.test(parts[1])) return false;
    hostname = parts[0];
  }
  return LOOPBACK_HOSTNAMES.has(hostname);
}

/**
 * Text-like request bodies that can be passed through `cloakText` without corrupting
 * binary data. `application/x-www-form-urlencoded` is included because LLM gateways
 * accept form-encoded payloads; any other binary media type fails closed in the handler.
 */
export function isCloakableContentType(contentType) {
  const mediaType = String(contentType || "").split(";")[0].trim().toLowerCase();
  if (!mediaType) return true;
  if (mediaType === "application/x-www-form-urlencoded") return true;
  if (mediaType === "application/graphql" || mediaType === "application/xml") return true;
  if (mediaType.includes("json") || mediaType.includes("xml") || mediaType.includes("javascript")) {
    return true;
  }
  if (mediaType.startsWith("text/")) return true;
  if (/\+(?:json|xml|text)$/.test(mediaType)) return true;
  return false;
}

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value), "utf8").digest("hex");
}

/**
 * Resolves an optional caller-scoped vault partition key so placeholders minted by one
 * local session cannot be rehydrated by an unrelated local process. Returns `null` when
 * the caller carries no session header or credential; such requests get an ephemeral
 * per-request vault.
 */
export function resolveCloakCallerKey(headers = {}, search = "") {
  const rawSession = headers?.[CLOAK_SESSION_HEADER];
  const session = typeof rawSession === "string" ? rawSession.trim() : "";
  if (session && CLOAK_SESSION_VALUE_RE.test(session)) {
    return `session:${sha256Hex(session)}`;
  }
  const credRaw =
    headers?.authorization ||
    headers?.["x-api-key"] ||
    headers?.["x-goog-api-key"] ||
    headers?.["api-key"] ||
    "";
  let cred = typeof credRaw === "string" ? credRaw.trim() : "";
  if (!cred && search) {
    const key = new URLSearchParams(search).get("key");
    if (key) cred = `?key=${key}`;
  }
  if (cred) return `cred:${sha256Hex(cred)}`;
  return null;
}

/**
 * Session/caller-scoped `CloakVault` pool. Bounded LRU over caller keys so one local
 * caller cannot rehydrate placeholders minted by another; anonymous callers receive an
 * ephemeral vault scoped to a single request/response round trip.
 */
export class CloakVaultPool {
  constructor({ maxCallers = DEFAULT_MAX_CALLERS, ttlMs, maxEntries } = {}) {
    this.maxCallers = Math.max(1, Number(maxCallers) || DEFAULT_MAX_CALLERS);
    this.vaultOptions = {};
    if (ttlMs !== undefined) this.vaultOptions.ttlMs = ttlMs;
    if (maxEntries !== undefined) this.vaultOptions.maxEntries = maxEntries;
    this._vaults = new Map();
  }

  vaultFor(callerKey) {
    if (!callerKey) return new CloakVault(this.vaultOptions);
    const existing = this._vaults.get(callerKey);
    if (existing) {
      this._vaults.delete(callerKey);
      this._vaults.set(callerKey, existing);
      return existing;
    }
    while (this._vaults.size >= this.maxCallers) {
      const oldestKey = this._vaults.keys().next().value;
      const oldest = this._vaults.get(oldestKey);
      oldest?.clear?.();
      this._vaults.delete(oldestKey);
    }
    const vault = new CloakVault(this.vaultOptions);
    this._vaults.set(callerKey, vault);
    return vault;
  }

  size() {
    return this._vaults.size;
  }

  stats() {
    const totals = {
      roundTrips: 0,
      cloakedMatches: 0,
      blockedRequests: 0,
      realAuth401: 0,
      activeEntries: 0,
    };
    for (const vault of this._vaults.values()) {
      const s = vault.stats();
      totals.roundTrips += s.roundTrips;
      totals.cloakedMatches += s.cloakedMatches;
      totals.blockedRequests += s.blockedRequests;
      totals.realAuth401 += s.realAuth401;
      totals.activeEntries += s.activeEntries;
    }
    return { ...totals, activeVaults: this._vaults.size, maxCallers: this.maxCallers };
  }

  clear() {
    for (const vault of this._vaults.values()) vault.clear();
    this._vaults.clear();
  }
}

function normalizePlaceholderType(type) {
  return String(type || "SECRET")
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "") || "SECRET";
}

function sha256Short(value) {
  return crypto.createHash("sha256").update(String(value), "utf8").digest("hex").slice(0, 16);
}

/**
 * Ephemeral, RAM-only reversible placeholder vault. Never writes raw values to disk.
 */
export class CloakVault {
  constructor({ ttlMs = DEFAULT_TTL_MS, maxEntries = DEFAULT_MAX_ENTRIES } = {}) {
    this.ttlMs = Math.max(1000, Number(ttlMs) || DEFAULT_TTL_MS);
    this.maxEntries = Math.max(1, Number(maxEntries) || DEFAULT_MAX_ENTRIES);
    this._byPlaceholder = new Map(); // placeholder -> { raw, type, expiresAt }
    this._byKey = new Map(); // `${type}:${sha256}` -> placeholder
    this._counter = 0;
    this._stats = { roundTrips: 0, cloakedMatches: 0, blockedRequests: 0, realAuth401: 0 };
  }

  _prune(now = Date.now()) {
    for (const [placeholder, entry] of this._byPlaceholder.entries()) {
      if (entry.expiresAt <= now) {
        this._byPlaceholder.delete(placeholder);
        if (entry.lookupKey) this._byKey.delete(entry.lookupKey);
      }
    }
  }

  getOrMint(type, rawValue, { now = Date.now() } = {}) {
    const raw = String(rawValue);
    const normType = normalizePlaceholderType(type);
    const lookupKey = `${normType}:${crypto.createHash("sha256").update(raw, "utf8").digest("hex")}`;

    const existing = this._byKey.get(lookupKey);
    if (existing) {
      const rec = this._byPlaceholder.get(existing);
      if (rec && rec.expiresAt > now) {
        rec.expiresAt = now + this.ttlMs;
        return existing;
      }
      this._byKey.delete(lookupKey);
      this._byPlaceholder.delete(existing);
    }

    if (this._byPlaceholder.size >= this.maxEntries) {
      this._prune(now);
      while (this._byPlaceholder.size >= this.maxEntries) {
        const oldest = this._byPlaceholder.keys().next().value;
        if (!oldest) break;
        const entry = this._byPlaceholder.get(oldest);
        this._byPlaceholder.delete(oldest);
        if (entry?.lookupKey) this._byKey.delete(entry.lookupKey);
      }
    }

    this._counter += 1;
    const placeholder = `{{TIARA_${normType}_${this._counter}}}`;
    this._byPlaceholder.set(placeholder, {
      raw,
      type: normType,
      lookupKey,
      expiresAt: now + this.ttlMs,
    });
    this._byKey.set(lookupKey, placeholder);
    return placeholder;
  }

  lookup(placeholder, { now = Date.now() } = {}) {
    const entry = this._byPlaceholder.get(placeholder);
    if (!entry) return null;
    if (entry.expiresAt <= now) {
      this._byPlaceholder.delete(placeholder);
      if (entry.lookupKey) this._byKey.delete(entry.lookupKey);
      return null;
    }
    return entry.raw;
  }

  rehydrateText(text) {
    if (typeof text !== "string" || !text.includes("{{TIARA_")) return text;
    return text.replace(PLACEHOLDER_RE, (token) => {
      const raw = this.lookup(token);
      return raw !== null ? raw : token;
    });
  }

  recordRoundTrip(cloakedCount = 0) {
    this._stats.roundTrips += 1;
    this._stats.cloakedMatches += Math.max(0, Number(cloakedCount) || 0);
  }

  recordBlocked() {
    this._stats.blockedRequests += 1;
  }

  recordAuth401() {
    this._stats.realAuth401 += 1;
  }

  size() {
    this._prune();
    return this._byPlaceholder.size;
  }

  stats() {
    return {
      ...this._stats,
      activeEntries: this.size(),
      ttlMs: this.ttlMs,
      maxEntries: this.maxEntries,
    };
  }

  clear() {
    this._byPlaceholder.clear();
    this._byKey.clear();
    this._counter = 0;
  }
}

/**
 * Streaming-safe rehydrator that holds back any incomplete `{{TIARA_...` prefix across
 * split TCP / SSE chunk boundaries and rehydrates complete tokens seamlessly.
 */
export function createStreamingRehydrator(vault) {
  let carry = "";

  function findHoldbackStart(buf) {
    const lastOpen = buf.lastIndexOf("{{");
    if (lastOpen !== -1) {
      const tail = buf.slice(lastOpen);
      if (tail.length <= MAX_PARTIAL_PLACEHOLDER_LEN && !tail.includes("}}")) {
        const prefix = "{{TIARA_";
        if (prefix.startsWith(tail) || tail.startsWith(prefix)) {
          return lastOpen;
        }
      }
    }
    if (buf.endsWith("{")) {
      return buf.length - 1;
    }
    return -1;
  }

  return {
    push(chunk) {
      const text = carry + (typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      carry = "";
      const holdIdx = findHoldbackStart(text);
      if (holdIdx !== -1) {
        carry = text.slice(holdIdx);
        return vault.rehydrateText(text.slice(0, holdIdx));
      }
      return vault.rehydrateText(text);
    },
    flush() {
      const out = carry ? vault.rehydrateText(carry) : "";
      carry = "";
      return out;
    },
  };
}

/**
 * Masks secrets (`SECRET_OUTPUT_RULES`) and PII (`PII_RULES`) inside a string using the
 * RAM-only `CloakVault`. Returns masked text and metadata-only findings (never raw values).
 */
export function cloakText(input, vault) {
  let text = typeof input === "string" ? input : String(input ?? "");
  const findingsMap = new Map();
  let totalReplacements = 0;

  const recordFinding = (ruleId, type, severity, rawVal) => {
    totalReplacements += 1;
    const key = `${ruleId}:${type}`;
    const prev = findingsMap.get(key);
    const preview = ruleId.startsWith("DLP-")
      ? `[secret · ${rawVal.length} chars]`
      : maskPreview(type, rawVal);
    if (prev) {
      prev.count += 1;
    } else {
      findingsMap.set(key, {
        ruleId,
        type,
        category: "pii",
        severity: severity || "high",
        count: 1,
        preview,
        length: rawVal.length,
        hash: sha256Short(rawVal),
        samples: [{ preview, length: rawVal.length, hash: sha256Short(rawVal) }],
      });
    }
  };

  // 1. High-signal secrets (DLP-001..DLP-012)
  for (const rule of SECRET_OUTPUT_RULES) {
    rule.regex.lastIndex = 0;
    text = text.replace(rule.regex, (matched) => {
      if (matched.includes("{{TIARA_")) return matched;
      if (rule.id === "DLP-011") {
        const bearerMatch = /^(Authorization:[ \t]*Bearer[ \t]+)(.+)$/i.exec(matched);
        if (!bearerMatch) return matched;
        const placeholder = vault.getOrMint("SECRET", bearerMatch[2]);
        recordFinding(rule.id, rule.type, rule.severity, bearerMatch[2]);
        return `${bearerMatch[1]}${placeholder}`;
      }
      if (rule.id === "DLP-012") {
        const eqIdx = matched.indexOf("=");
        const rawVal = matched.slice(eqIdx + 1).replace(/^['"]|['"]$/g, "");
        if (!rawVal || rawVal.includes("{{TIARA_")) return matched;
        const placeholder = vault.getOrMint("SECRET", rawVal);
        recordFinding(rule.id, rule.type, rule.severity, rawVal);
        return `${matched.slice(0, eqIdx + 1)}${placeholder}`;
      }
      if (rule.id === "DLP-010") {
        const schemeEnd = matched.indexOf("://");
        const creds = matched.slice(schemeEnd + 3, -1);
        const placeholder = vault.getOrMint("SECRET", creds);
        recordFinding(rule.id, rule.type, rule.severity, creds);
        return `${matched.slice(0, schemeEnd + 3)}${placeholder}@`;
      }
      const placeholder = vault.getOrMint("SECRET", matched);
      recordFinding(rule.id, rule.type, rule.severity, matched);
      return placeholder;
    });
  }

  // 2. Personal data (PII-001..PII-008)
  for (const rule of PII_RULES) {
    rule.regex.lastIndex = 0;
    text = text.replace(rule.regex, (matched) => {
      if (matched.includes("{{TIARA_")) return matched;
      let accepted = false;
      try {
        accepted = rule.validate ? rule.validate(matched) : true;
      } catch {
        accepted = false;
      }
      if (!accepted) return matched;
      const placeholder = vault.getOrMint(rule.type, matched);
      recordFinding(rule.id, rule.type, rule.severity, matched);
      return placeholder;
    });
  }

  return {
    cloakedText: text,
    replacements: totalReplacements,
    findings: Array.from(findingsMap.values()),
  };
}

function readRawRequestBody(req, maxBytes = MAX_CLOAK_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`Cloak proxy request body exceeded ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function resolveUpstreamBase(provider, upstreamOverrides = null) {
  const key = String(provider || "").toLowerCase();
  if (!Object.hasOwn(CLOAK_UPSTREAMS, key)) return null;
  if (upstreamOverrides && typeof upstreamOverrides === "object" && typeof upstreamOverrides[key] === "string") {
    return upstreamOverrides[key].replace(/\/+$/, "");
  }
  return CLOAK_UPSTREAMS[key];
}

function buildUpstreamHeaders(incomingHeaders, providerHost) {
  const hopByHop = new Set([
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
  ]);
  const out = {};
  for (const [k, v] of Object.entries(incomingHeaders || {})) {
    const lower = k.toLowerCase();
    if (hopByHop.has(lower) || v === undefined) continue;
    // Never forward browser cookies/origin to LLM APIs.
    if (lower === "cookie" || lower === "origin" || lower === "referer") continue;
    out[k] = v;
  }
  out.host = providerHost;
  return out;
}

/**
 * Handles a local loopback `/llm/<provider>/*` request:
 *   1. Validates provider against the fixed allowlist (no SSRF).
 *   2. Enforces a strict loopback `Host` header (DNS rebinding defense).
 *   3. Rejects requests carrying any `Origin` header, including empty-string values.
 *   4. Cloaks secrets & PII in the request body using `CloakVault`.
 *   5. Applies `cloakMode` (`"auto"` | `"block"` | `"ask"`).
 *   6. Forwards to upstream (preserving provider auth headers).
 *   7. Streams/rehydrates the response via `createStreamingRehydrator`.
 *   8. Logs masked-only `llm_cloak` event to `privacy-receipt.jsonl`.
 */
export async function handleCloakProxyRequest({
  req,
  res,
  provider,
  upstreamPath = "/",
  search = "",
  vault,
  mode = "auto",
  upstreamOverrides = null,
  privacyLogPath = null,
  fetchImpl = globalThis.fetch,
} = {}) {
  const normProvider = String(provider || "").toLowerCase();
  const base = resolveUpstreamBase(normProvider, upstreamOverrides);
  if (!base) {
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: `Unknown cloak provider "${provider}"`, code: "UNKNOWN_PROVIDER" }));
    return;
  }

  // DNS rebinding defense: only a strict loopback Host header is accepted on /llm/*.
  if (!isLoopbackHostHeader(req.headers?.host)) {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        error: "Local LLM Cloak Proxy requires a strict loopback Host header (127.0.0.1, localhost, or [::1]).",
        code: "HOST_FORBIDDEN",
      }),
    );
    return;
  }

  // Reject any Origin header, including an empty-string value (CSRF/rebinding guard
  // for the unauthenticated loopback endpoint).
  if (req.headers?.origin !== undefined) {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Cross-origin browser requests are forbidden on /llm/*", code: "ORIGIN_FORBIDDEN" }));
    return;
  }

  const normalizedPath = upstreamPath.startsWith("/") ? upstreamPath : `/${upstreamPath}`;
  const targetUrl = new URL(`${base}${normalizedPath}${search || ""}`);
  // Extra SSRF invariant: ensure resolved origin matches the configured base origin exactly.
  const baseOrigin = new URL(base).origin;
  if (targetUrl.origin !== baseOrigin) {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Upstream origin mismatch rejected.", code: "SSRF_BLOCKED" }));
    return;
  }

  const activeVault = vault || new CloakVault();
  const rawBody = req.method === "GET" || req.method === "HEAD" ? Buffer.alloc(0) : await readRawRequestBody(req);
  let outboundBody = rawBody;
  let cloakResult = { cloakedText: "", replacements: 0, findings: [] };

  const contentType = String(req.headers["content-type"] || "").toLowerCase();
  if (rawBody.length > 0 && !isCloakableContentType(contentType)) {
    // Fail closed instead of forwarding a body type that cloakText cannot inspect safely.
    res.writeHead(415, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        error: "Unsupported Content-Type on /llm/*; text, JSON, form-urlencoded, or XML bodies are required so secrets can be cloaked.",
        code: "UNSUPPORTED_CONTENT_TYPE",
      }),
    );
    return;
  }

  if (rawBody.length > 0) {
    cloakResult = cloakText(rawBody.toString("utf8"), activeVault);
    outboundBody = Buffer.from(cloakResult.cloakedText, "utf8");
  }

  const effMode = String(mode || "auto").toLowerCase();
  if (cloakResult.replacements > 0 && (effMode === "block" || effMode === "ask")) {
    activeVault.recordBlocked();
    appendPrivacyEvents(
      [
        {
          at: new Date().toISOString(),
          kind: "llm_cloak",
          action: effMode === "block" ? "blocked" : "approval_required",
          channel: "llm_proxy",
          agent: "llm-client",
          toolName: `${normProvider}:${normalizedPath}`,
          source: { label: `cloak:${normProvider}`, sourceType: "llm_proxy" },
          target: { host: targetUrl.hostname },
          findings: cloakResult.findings,
          piiCount: cloakResult.replacements,
          piiTypes: cloakResult.findings.map((f) => f.type),
        },
      ],
      { logPath: privacyLogPath || resolvePrivacyLogPath() },
    );
    const status = effMode === "block" ? 403 : 409;
    res.writeHead(status, { "Content-Type": "application/json", "X-OpenTiara-Cloak": effMode });
    res.end(
      JSON.stringify({
        error:
          effMode === "block"
            ? `OpenTiara Cloak blocked ${cloakResult.replacements} sensitive item(s) before leaving your machine.`
            : `OpenTiara Cloak paused ${cloakResult.replacements} sensitive item(s) pending approval.`,
        code: effMode === "block" ? "TIARA_CLOAK_BLOCKED" : "TIARA_CLOAK_APPROVAL_REQUIRED",
        provider: normProvider,
        count: cloakResult.replacements,
        types: cloakResult.findings.map((f) => f.type),
      }),
    );
    return;
  }

  if (cloakResult.replacements > 0) {
    activeVault.recordRoundTrip(cloakResult.replacements);
    appendPrivacyEvents(
      [
        {
          at: new Date().toISOString(),
          kind: "llm_cloak",
          action: "cloaked",
          channel: "llm_proxy",
          agent: "llm-client",
          toolName: `${normProvider}:${normalizedPath}`,
          source: { label: `cloak:${normProvider}`, sourceType: "llm_proxy" },
          target: { host: targetUrl.hostname },
          findings: cloakResult.findings,
          piiCount: cloakResult.replacements,
          piiTypes: cloakResult.findings.map((f) => f.type),
        },
      ],
      { logPath: privacyLogPath || resolvePrivacyLogPath() },
    );
  }

  const upstreamHeaders = buildUpstreamHeaders(req.headers, targetUrl.host);
  const fetchRes = await fetchImpl(targetUrl, {
    method: req.method,
    headers: upstreamHeaders,
    body: outboundBody.length > 0 ? outboundBody : undefined,
    redirect: "manual",
  });

  // Real-auth 401 safeguard: NEVER auto-unmask or retry with raw secrets.
  if (fetchRes.status === 401) {
    activeVault.recordAuth401();
  }

  const respHeaders = {};
  fetchRes.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === "content-length" || lower === "content-encoding" || lower === "transfer-encoding") return;
    respHeaders[key] = value;
  });
  respHeaders["X-OpenTiara-Cloak-Count"] = String(cloakResult.replacements);
  if (fetchRes.status === 401) {
    respHeaders["X-OpenTiara-Cloak-Auth"] = "pass-through-401";
  }

  res.writeHead(fetchRes.status, respHeaders);

  const respType = String(fetchRes.headers.get("content-type") || "").toLowerCase();
  const shouldRehydrate =
    Boolean(fetchRes.body) &&
    (respType.includes("json") || respType.includes("text/") || respType.includes("event-stream"));

  if (!fetchRes.body) {
    res.end();
    return;
  }

  const reader = fetchRes.body.getReader();
  if (!shouldRehydrate) {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      res.write(value);
    }
    res.end();
    return;
  }

  const decoder = new TextDecoder("utf-8");
  const rehydrator = createStreamingRehydrator(activeVault);
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    const text = decoder.decode(value, { stream: true });
    const out = rehydrator.push(text);
    if (out) res.write(out);
  }
  const rest = decoder.decode();
  if (rest) {
    const out = rehydrator.push(rest);
    if (out) res.write(out);
  }
  const flushed = rehydrator.flush();
  if (flushed) res.write(flushed);
  res.end();
}
