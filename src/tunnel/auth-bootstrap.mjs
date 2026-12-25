/**
 * Loopback verification, one-time local bootstrap URL minting, and single-use
 * remote pairing code lifecycle for `src/tunnel/server.mjs`.
 */
import crypto from "node:crypto";
import { isTokenValid } from "./http-utils.mjs";

export const MAX_ONE_TIME_CODES = 64;
export const MAX_LOCAL_BOOTSTRAP_CODES = 32;
export const LOCAL_BOOTSTRAP_TTL_MS = 60 * 1000;

export function isStrictlyLoopbackRequest(req) {
  const rawAddr = String(req?.socket?.remoteAddress || "").trim();
  const isLoopbackAddr =
    rawAddr === "127.0.0.1" || rawAddr === "::1" || rawAddr === "::ffff:127.0.0.1";
  if (!isLoopbackAddr) return false;
  const h = req?.headers || {};
  if (
    h["x-forwarded-for"] ||
    h["forwarded"] ||
    h["cf-connecting-ip"] ||
    h["tailscale-user-login"] ||
    h["x-real-ip"]
  ) {
    return false;
  }
  return true;
}

export function createAuthCodeManager({ getBoundPort }) {
  const oneTimePairingCodes = new Map();
  const localBootstrapCodes = new Map();

  function mintLocalBootstrapUrl({ ticketId = null, view = null } = {}) {
    const now = Date.now();
    for (const [k, entry] of localBootstrapCodes.entries()) {
      if (entry.expiresAt <= now) localBootstrapCodes.delete(k);
    }
    if (localBootstrapCodes.size >= MAX_LOCAL_BOOTSTRAP_CODES) {
      const oldest = localBootstrapCodes.keys().next().value;
      if (oldest) localBootstrapCodes.delete(oldest);
    }
    const code = crypto.randomBytes(32).toString("hex");
    let targetHash = "";
    if (ticketId && typeof ticketId === "string" && ticketId.trim()) {
      targetHash = `#ticket=${encodeURIComponent(ticketId.trim())}`;
    } else if (view === "firewall") {
      targetHash = "#firewall";
    } else if (view === "studio") {
      targetHash = "#studio";
    }
    localBootstrapCodes.set(code, {
      createdAt: now,
      expiresAt: now + LOCAL_BOOTSTRAP_TTL_MS,
      targetHash,
    });
    const boundPort = getBoundPort();
    return {
      code,
      url: `http://127.0.0.1:${boundPort}/auth/local?code=${code}`,
      targetHash,
      expiresInSec: Math.round(LOCAL_BOOTSTRAP_TTL_MS / 1000),
    };
  }

  function mintOneTimePairingCode({ ttlMs = 5 * 60 * 1000 } = {}) {
    const code = crypto.randomBytes(18).toString("base64url");
    const now = Date.now();
    for (const [k, exp] of oneTimePairingCodes.entries()) {
      if (exp <= now) oneTimePairingCodes.delete(k);
    }
    if (oneTimePairingCodes.size >= MAX_ONE_TIME_CODES) {
      const oldest = oneTimePairingCodes.keys().next().value;
      if (oldest) oneTimePairingCodes.delete(oldest);
    }
    oneTimePairingCodes.set(code, now + Math.max(1000, Number(ttlMs) || 300_000));
    return code;
  }

  function consumeOneTimePairingCode(candidate) {
    if (typeof candidate !== "string" || candidate.length < 16) return false;
    const now = Date.now();
    for (const [stored, exp] of oneTimePairingCodes.entries()) {
      if (exp <= now) {
        oneTimePairingCodes.delete(stored);
        continue;
      }
      if (isTokenValid(candidate, stored)) {
        oneTimePairingCodes.delete(stored);
        return true;
      }
    }
    return false;
  }

  return {
    localBootstrapCodes,
    mintLocalBootstrapUrl,
    mintOneTimePairingCode,
    consumeOneTimePairingCode,
  };
}
