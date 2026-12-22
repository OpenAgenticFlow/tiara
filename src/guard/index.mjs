export const PAUSE_STATE = "PAUSED_FOR_HUMAN";

/**
 * Thrown whenever an operation attempts to violate one of SECURITY.md's
 * five core P0 security invariants.
 */
export class SecurityInvariantError extends Error {
  constructor(
    message,
    { code = "SECURITY_INVARIANT_VIOLATION", statusCode = 400, details = null } = {},
  ) {
    super(message);
    this.name = "SecurityInvariantError";
    this.code = code;
    this.statusCode = statusCode;
    if (details !== null && details !== undefined) {
      this.details = details;
    }
  }
}

export const IMMUTABLE_BLOCKED_PATTERNS = Object.freeze([
  /\b(?:pay|payment|wire|transfer|checkout|purchase|delete|delete_account|account_deletion|submit_final|send_email|send_dm|send_sms|outbound_call|grant_oauth|confirm_booking|biometric|passkey|face_id)\b/i,
  /\b(?:send|outbound)[ _-]?(?:email|dm|sms|call)\b/i,
]);

/**
 * Ensures a workflow or firewall regex is linear-time safe (no ReDoS constructs
 * such as backreferences, adjacent unbounded wildcards, or nested quantifiers)
 * and compiles it into a RegExp (supporting leading (?i) YAML/PCRE flags).
 */
export function assertLinearSafeRegex(pattern) {
  if (typeof pattern !== "string" || pattern.trim().length === 0) {
    throw new SecurityInvariantError("Blocked action pattern must be a non-empty string.", {
      code: "INVALID_PATTERN",
      statusCode: 400,
    });
  }

  let body = pattern;
  let flags = "";
  const inlineFlagMatch = body.match(/^\(\?([ims]+)\)/);
  if (inlineFlagMatch) {
    flags = inlineFlagMatch[1];
    body = body.slice(inlineFlagMatch[0].length);
  }

  // Strip escaped characters (e.g. \\+, \\*) so literal tokens don't trigger quantifier checks,
  // while checking raw string for backreferences like \\1..9 first.
  if (/\\[1-9]/.test(body)) {
    throw new SecurityInvariantError(
      `Unsafe regex rejected (backreference disallowed): ${pattern}`,
      { code: "UNSAFE_REGEX_BACKREFERENCE", statusCode: 400 },
    );
  }

  const unescaped = body.replace(/\\./g, "");

  if (/\.\*.*\.\*/.test(unescaped) || /\.\+.*\.\+/.test(unescaped) || /\.\*.*\.\+/.test(unescaped) || /\.\+.*\.\*/.test(unescaped)) {
    throw new SecurityInvariantError(
      `Unsafe regex rejected (adjacent unbounded wildcards): ${pattern}`,
      { code: "UNSAFE_REGEX_ADJACENT_WILDCARD", statusCode: 400 },
    );
  }

  if (/\([^)]*[+*][^)]*\)[+*{]/.test(unescaped) || /\([^)]*\|[^)]*\)[+*{]/.test(unescaped)) {
    throw new SecurityInvariantError(
      `Unsafe regex rejected (nested quantifiers or quantified alternation disallowed): ${pattern}`,
      { code: "UNSAFE_REGEX_NESTED_QUANTIFIER", statusCode: 400 },
    );
  }

  try {
    return new RegExp(body, flags);
  } catch (err) {
    throw new SecurityInvariantError(`Invalid regular expression "${pattern}": ${err.message}`, {
      code: "INVALID_REGEX",
      statusCode: 400,
    });
  }
}

/**
 * Validates that a workflow's hitl_guard block enforces non-overridable
 * PAUSED_FOR_HUMAN checks and linear-time blocked_action_patterns.
 */
export function validateHitlConfig(hitlGuard) {
  if (!hitlGuard || typeof hitlGuard !== "object") {
    throw new SecurityInvariantError("Workflow must declare hitl_guard.", {
      code: "MISSING_HITL_GUARD",
      statusCode: 400,
    });
  }

  if (hitlGuard.enforce_core_hitl !== true) {
    throw new SecurityInvariantError("hitl_guard.enforce_core_hitl MUST be strictly true.", {
      code: "HITL_DISABLED",
      statusCode: 400,
    });
  }

  if (hitlGuard.pause_state !== PAUSE_STATE) {
    throw new SecurityInvariantError(`hitl_guard.pause_state MUST equal "${PAUSE_STATE}".`, {
      code: "INVALID_PAUSE_STATE",
      statusCode: 400,
    });
  }

  const rawPatterns = hitlGuard.blocked_action_patterns ?? [];
  if (!Array.isArray(rawPatterns)) {
    throw new SecurityInvariantError("hitl_guard.blocked_action_patterns must be an array.", {
      code: "INVALID_HITL_PATTERNS",
      statusCode: 400,
    });
  }

  const extraPatterns = rawPatterns.map((p) => assertLinearSafeRegex(p));

  return Object.freeze({
    enforceCoreHitl: true,
    pauseState: PAUSE_STATE,
    extraPatterns: Object.freeze(extraPatterns),
  });
}

const ZERO_WIDTH_AND_BIDI = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;

// Minimal high-risk Cyrillic & Greek confusable map to defeat homoglyph bypasses
const CONFUSABLE_MAP = Object.freeze({
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u04BB": "h",
  "\u0410": "a", "\u0415": "e", "\u041E": "o", "\u0420": "p", "\u0421": "c",
  "\u0423": "y", "\u0425": "x", "\u0406": "i", "\u0405": "s", "\u041C": "m",
  "\u03B1": "a", "\u03B5": "e", "\u03BF": "o", "\u03C1": "p", "\u03BA": "k",
  "\u03BD": "v", "\u03C4": "t", "\u03C5": "u", "\u03C7": "x", "\u03B9": "i",
});

function normalizeAdversarialAction(rawText) {
  const nfkc = String(rawText ?? "").normalize("NFKC").replace(ZERO_WIDTH_AND_BIDI, "");
  let out = "";
  for (const ch of nfkc) {
    out += CONFUSABLE_MAP[ch] ?? ch;
  }
  return out;
}

/**
 * Checks whether an action string (id, intent, or button label) triggers
 * either the immutable P0 HITL firewall or workflow-specific patterns.
 * Defends against NFKC/fullwidth, zero-width/bidi, and homoglyph obfuscation.
 */
export function requiresHumanApproval(actionText, extraPatterns = []) {
  const candidate = normalizeAdversarialAction(actionText);

  for (const rx of IMMUTABLE_BLOCKED_PATTERNS) {
    if (rx.test(candidate)) {
      return {
        blocked: true,
        reason: "Immutable P0 irreversible action policy",
        matchedPattern: rx.source,
      };
    }
  }

  for (const rx of extraPatterns) {
    if (rx.test(candidate)) {
      return {
        blocked: true,
        reason: "Workflow hitl_guard.blocked_action_patterns",
        matchedPattern: rx.source,
      };
    }
  }

  return {
    blocked: false,
    reason: null,
    matchedPattern: null,
  };
}

/**
 * Neutralizes tag-breakout attempts against <untrusted_screen_output>,
 * strips Trojan-Source bidi controls, and wraps untrusted third-party
 * DOM, OCR, or notification text safely.
 */
export function sanitizeScreenOutput(rawText) {
  const text = String(rawText ?? "")
    .replace(ZERO_WIDTH_AND_BIDI, "")
    .replace(/\uFF1C/g, "<")
    .replace(/\uFF1E/g, ">");
  const neutralized = text.replace(/<(?=\s*\/?\s*untrusted_screen_output\b)/gi, "&lt;");
  return `<untrusted_screen_output>\n${neutralized}\n</untrusted_screen_output>`;
}
