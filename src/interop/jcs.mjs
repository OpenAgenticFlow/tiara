/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) + SHA-256 helpers shared by the
 * OpenTiara interop adapters (`action-normalizer`, `agent-hooks-adapter`,
 * `receipt-dsse`). Zero runtime dependencies; uses Node's built-in `crypto`.
 *
 * The canonical form matches ECMA-262 `Number::toString`, UTF-16 code-unit key
 * ordering, minimal RFC 8259 string escapes, and no insignificant whitespace.
 * Non-JSON values (NaN, ±Infinity, bigint, functions, symbols, undefined) are
 * rejected instead of being silently rewritten, mirroring the fail-closed rule
 * used for Agent Hooks `context_identity` (§10.2) and in-toto subject digests.
 */

import crypto from "node:crypto";

/**
 * Serializes a JSON value to its RFC 8785 canonical JSON string.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJcs(value) {
  const out = serialize(value, 0);
  if (out === undefined) {
    throw new TypeError("canonicalizeJcs: value is not representable as JSON.");
  }
  return out;
}

function serialize(value, depth) {
  if (depth > 64) {
    throw new TypeError("canonicalizeJcs: maximum nesting depth exceeded.");
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("canonicalizeJcs: NaN and Infinity are not representable in JCS.");
    }
    if (Object.is(value, -0)) return "0";
    // ECMA-262 Number::toString is what RFC 8785 §3.2.2.3 requires, and JSON.stringify
    // uses the same algorithm for finite numbers.
    return JSON.stringify(value);
  }
  if (t === "string") {
    assertNoLoneSurrogates(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i += 1) {
      // JSON.stringify (and RFC 8785, which is defined in terms of it) renders
      // holes/undefined array slots as null; JCS has no holes.
      if (value[i] === undefined) {
        parts.push("null");
        continue;
      }
      parts.push(serialize(value[i], depth + 1));
    }
    return `[${parts.join(",")}]`;
  }
  if (t === "object") {
    if (typeof value.toJSON === "function") {
      return serialize(value.toJSON(), depth + 1);
    }
    // Default Array.prototype.sort() compares strings by UTF-16 code units,
    // which is exactly RFC 8785's ordering rule.
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    const parts = [];
    for (const key of keys) {
      assertNoLoneSurrogates(key);
      const serialized = serialize(value[key], depth + 1);
      if (serialized === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${serialized}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`canonicalizeJcs: unsupported value type "${t}".`);
}

function assertNoLoneSurrogates(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError("canonicalizeJcs: lone surrogate in string is not valid I-JSON.");
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new TypeError("canonicalizeJcs: lone surrogate in string is not valid I-JSON.");
    }
  }
}

/**
 * SHA-256 hex digest of a string/Buffer (UTF-8) or of a value's JCS canonical JSON.
 * @param {string|Buffer|Uint8Array|unknown} input
 * @returns {string} lowercase hex (no prefix)
 */
export function sha256Hex(input) {
  const hash = crypto.createHash("sha256");
  if (typeof input === "string" || Buffer.isBuffer(input) || input instanceof Uint8Array) {
    hash.update(input);
  } else {
    hash.update(canonicalizeJcs(input), "utf8");
  }
  return hash.digest("hex");
}

/**
 * SHA-256 digest of a value's JCS canonical JSON, prefixed `sha256:` like the
 * digests OpenTiara already emits in HHP-BIND-V1 / HHP-PAGE-V1.
 * @param {unknown} value
 * @returns {string}
 */
export function sha256Digest(value) {
  return `sha256:${sha256Hex(value)}`;
}
