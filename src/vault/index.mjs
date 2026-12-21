import { SecurityInvariantError } from "../guard/index.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Normalizes an origin URL and strictly restricts OTP delivery targets to HTTPS
 * or loopback HTTP origins.
 */
export function normalizeOrigin(input) {
  if (typeof input !== "string" || input.trim().length === 0) {
    throw new SecurityInvariantError("Origin URL is required.", {
      code: "INVALID_ORIGIN",
      statusCode: 400,
    });
  }

  let parsed;
  try {
    parsed = new URL(input.trim());
  } catch {
    throw new SecurityInvariantError(`Malformed origin URL: ${input}`, {
      code: "INVALID_ORIGIN",
      statusCode: 400,
    });
  }

  if (parsed.username || parsed.password) {
    throw new SecurityInvariantError("Origin URL must not contain embedded credentials/userinfo.", {
      code: "INVALID_ORIGIN",
      statusCode: 400,
    });
  }

  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp = parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname);

  if (!isHttps && !isLoopbackHttp) {
    throw new SecurityInvariantError(
      `Insecure OTP origin protocol disallowed (${parsed.protocol}); use HTTPS or loopback HTTP.`,
      { code: "INSECURE_OTP_ORIGIN", statusCode: 400 },
    );
  }

  return parsed.origin;
}

/**
 * Deterministically extracts a 4-8 digit single-use OTP code from a raw
 * SMS or push notification string without sending anything to an LLM.
 */
export function extractOtpCode(rawMessage) {
  if (typeof rawMessage !== "string" || rawMessage.trim().length === 0) {
    return null;
  }

  const keywordMatch = rawMessage.match(
    /(?:code|otp|pin|passcode|verification|verify|인증번호|인증코드|확인코드)[^\d\n]{0,20}(\d{4,8})\b/i,
  );
  if (keywordMatch) {
    return keywordMatch[1];
  }

  const fallbackSixDigit = rawMessage.match(/\b(\d{6})\b/);
  return fallbackSixDigit ? fallbackSixDigit[1] : null;
}

/**
 * Layer 3 (tiara-vault): Scoped, zero-knowledge single-use OTP broker.
 * Plaintext messages and extracted codes are strictly ephemeral during injection
 * and are never logged, persisted, or exposed to LLM prompts / SSE streams.
 */
export class BlindOtpVault {
  #challenges = new Map();

  registerChallenge({
    runId,
    allowedOrigin,
    originAllowlist = [],
    targetSelector,
    serviceHint = "",
    ttlMs = 120_000,
    onInject,
  }) {
    if (typeof runId !== "string" || runId.length === 0) {
      throw new SecurityInvariantError("Challenge runId is required.", {
        code: "INVALID_RUN_ID",
        statusCode: 400,
      });
    }
    if (typeof targetSelector !== "string" || targetSelector.trim().length === 0) {
      throw new SecurityInvariantError("Target selector is required for blind OTP challenge.", {
        code: "INVALID_SELECTOR",
        statusCode: 400,
      });
    }
    if (typeof onInject !== "function") {
      throw new SecurityInvariantError("onInject callback is required.", {
        code: "INVALID_INJECT_CALLBACK",
        statusCode: 500,
      });
    }

    const normalizedOrigin = normalizeOrigin(allowedOrigin);
    if (Array.isArray(originAllowlist) && originAllowlist.length > 0) {
      const normalizedList = originAllowlist.map((entry) => normalizeOrigin(entry));
      if (!normalizedList.includes(normalizedOrigin)) {
        throw new SecurityInvariantError(
          `Challenge origin ${normalizedOrigin} is not in workflow otp_origin_allowlist.`,
          { code: "ORIGIN_NOT_ALLOWLISTED", statusCode: 403 },
        );
      }
    }

    const now = Date.now();
    const challenge = {
      runId,
      allowedOrigin: normalizedOrigin,
      targetSelector: targetSelector.trim(),
      serviceHint: String(serviceHint || "").trim(),
      createdAt: now,
      expiresAt: now + ttlMs,
      consumed: false,
      onInject,
    };

    this.#challenges.set(runId, challenge);
    return this.#sanitize(challenge);
  }

  getChallenge(runId) {
    const challenge = this.#challenges.get(runId);
    if (!challenge || challenge.consumed || Date.now() > challenge.expiresAt) {
      return null;
    }
    return this.#sanitize(challenge);
  }

  listActiveChallenges() {
    const now = Date.now();
    const out = [];
    for (const challenge of this.#challenges.values()) {
      if (!challenge.consumed && now <= challenge.expiresAt) {
        out.push(this.#sanitize(challenge));
      }
    }
    return out;
  }

  cancelChallenge(runId) {
    return this.#challenges.delete(runId);
  }

  async deliverWebhook({ runId, origin, message, source = "webhook" }) {
    let challenge;
    if (typeof runId === "string" && runId.length > 0) {
      challenge = this.#challenges.get(runId);
      if (!challenge) {
        throw new SecurityInvariantError("No active OTP challenge matches runId.", {
          code: "NO_ACTIVE_OTP_CHALLENGE",
          statusCode: 409,
        });
      }
    } else {
      const active = this.listActiveChallenges();
      if (active.length === 1) {
        challenge = this.#challenges.get(active[0].runId);
      } else if (active.length > 1) {
        throw new SecurityInvariantError(
          "Multiple OTP challenges active; specify runId explicitly.",
          { code: "AMBIGUOUS_OTP_CHALLENGE", statusCode: 409 },
        );
      } else if (this.#challenges.size === 1) {
        challenge = this.#challenges.values().next().value;
      } else {
        throw new SecurityInvariantError("No active workflow is awaiting an OTP.", {
          code: "NO_ACTIVE_OTP_CHALLENGE",
          statusCode: 409,
        });
      }
    }

    if (challenge.consumed || Date.now() > challenge.expiresAt) {
      this.#challenges.delete(challenge.runId);
      throw new SecurityInvariantError("OTP challenge is expired or already consumed.", {
        code: "OTP_CHALLENGE_EXPIRED",
        statusCode: 410,
      });
    }

    const incomingOrigin = normalizeOrigin(origin);
    if (incomingOrigin !== challenge.allowedOrigin) {
      throw new SecurityInvariantError(
        `Cross-scope OTP relay blocked: expected ${challenge.allowedOrigin}, got ${incomingOrigin}.`,
        { code: "OTP_ORIGIN_MISMATCH", statusCode: 403 },
      );
    }

    const code = extractOtpCode(message);
    if (!code) {
      throw new SecurityInvariantError("No 4-8 digit OTP code found in webhook payload.", {
        code: "OTP_NOT_FOUND",
        statusCode: 422,
      });
    }

    // Consume and remove BEFORE async DOM/simulator injection to guarantee single-use.
    challenge.consumed = true;
    this.#challenges.delete(challenge.runId);

    await challenge.onInject({
      selector: challenge.targetSelector,
      origin: challenge.allowedOrigin,
      code,
    });

    return {
      ok: true,
      runId: challenge.runId,
      origin: challenge.allowedOrigin,
      selector: challenge.targetSelector,
      masked: "•".repeat(code.length),
      source: String(source || "webhook"),
      injectedAt: new Date().toISOString(),
    };
  }

  #sanitize(challenge) {
    return {
      runId: challenge.runId,
      allowedOrigin: challenge.allowedOrigin,
      targetSelector: challenge.targetSelector,
      serviceHint: challenge.serviceHint || "",
      createdAt: challenge.createdAt || 0,
      expiresAt: challenge.expiresAt,
    };
  }
}
