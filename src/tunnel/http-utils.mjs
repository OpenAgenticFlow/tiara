/**
 * Shared HTTP helpers for the OpenTiara Hub server: bind-host safety, token/cookie auth
 * primitives, security headers, JSON/E2E body reading and the pairing lock page.
 */

import crypto from "node:crypto";
import { decryptEnvelope, isE2eContentType } from "../crypto/e2e.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";

export const LOOPBACK_BIND_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
export const MAX_JSON_BODY_BYTES = 64 * 1024;
export const MAX_FAILED_PAIR_ATTEMPTS = 10;
export const PAIR_RATE_WINDOW_MS = 60_000;

export function isTailscaleCgnatIp(host) {
  const parts = String(host || "").split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (octets.some((n) => n < 0 || n > 255)) return false;
  // Tailscale CGNAT range: 100.64.0.0/10
  return octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127;
}

/**
 * Enforces P0 Invariant #3: refuses binding the remote control plane
 * to public/wildcard interfaces (0.0.0.0, ::, or non-Tailscale external IPs).
 */
export function assertSafeBindHost(host) {
  const candidate = String(host || "").trim().toLowerCase();
  if (LOOPBACK_BIND_HOSTS.has(candidate) || isTailscaleCgnatIp(candidate)) {
    return candidate;
  }
  throw new SecurityInvariantError(
    `Unsafe bind host rejected (${host}); bind only to loopback (127.0.0.1 / localhost / ::1) or Tailscale CGNAT (100.64.0.0/10).`,
    { code: "UNSAFE_BIND_HOST", statusCode: 403 },
  );
}

export function sha256Digest(value) {
  return crypto.createHash("sha256").update(String(value ?? ""), "utf8").digest();
}

export function isTokenValid(candidate, expected) {
  if (typeof candidate !== "string" || candidate.length === 0) return false;
  return crypto.timingSafeEqual(sha256Digest(candidate), sha256Digest(expected));
}

export function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of String(cookieHeader).split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const name = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (name) {
      try {
        cookies[name] = decodeURIComponent(val);
      } catch {
        cookies[name] = val;
      }
    }
  }
  return cookies;
}

export function extractBearerToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  return "";
}

export function extractSessionCookie(req) {
  const cookies = parseCookies(req.headers.cookie);
  return cookies.tiara_session || "";
}

export function isHttpsRequest(req) {
  if (req.socket?.encrypted) return true;
  const xfp = String(req.headers["x-forwarded-proto"] || "")
    .split(",")[0]
    .trim()
    .toLowerCase();
  return xfp === "https";
}

export function buildSessionCookie(sessionToken, req) {
  const secureFlag = isHttpsRequest(req) ? "; Secure" : "";
  return `tiara_session=${encodeURIComponent(sessionToken)}; HttpOnly; SameSite=Strict; Path=/${secureFlag}`;
}

export function buildClearCookie(req) {
  const secureFlag = isHttpsRequest(req) ? "; Secure" : "";
  return `tiara_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureFlag}`;
}

export function assertSameOriginForCookieMutation(req) {
  if (req.method === "GET" || req.method === "HEAD") return;
  const secFetchSite = String(req.headers["sec-fetch-site"] || "")
    .trim()
    .toLowerCase();
  if (secFetchSite === "cross-site") {
    throw new SecurityInvariantError("Cross-site cookie-authenticated mutation blocked.", {
      code: "CSRF_CROSS_SITE",
      statusCode: 403,
    });
  }
  const hasCsrfHeader = String(req.headers["x-tiara-csrf"] || "").trim() === "1";
  const originHeader = req.headers.origin;
  let hasValidOrigin = false;
  if (typeof originHeader === "string" && originHeader.trim().length > 0) {
    let parsedOrigin;
    try {
      parsedOrigin = new URL(originHeader.trim());
    } catch {
      throw new SecurityInvariantError("Malformed Origin header on cookie-authenticated request.", {
        code: "CSRF_ORIGIN_MISMATCH",
        statusCode: 403,
      });
    }
    const requestHost = String(req.headers.host || "").trim().toLowerCase();
    if (!requestHost || parsedOrigin.host.toLowerCase() !== requestHost) {
      throw new SecurityInvariantError(
        `Cross-origin cookie mutation blocked (Origin ${parsedOrigin.host} != Host ${requestHost}).`,
        { code: "CSRF_ORIGIN_MISMATCH", statusCode: 403 },
      );
    }
    hasValidOrigin = true;
  }
  if (!hasCsrfHeader && !hasValidOrigin) {
    throw new SecurityInvariantError(
      "Cookie-authenticated mutation requires X-Tiara-Csrf: 1 or a verified same-origin Origin header.",
      { code: "CSRF_HEADER_REQUIRED", statusCode: 403 },
    );
  }
}

export function applySecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
  );
}

export function sendJson(res, statusCode, payload, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

export function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BODY_BYTES) {
        reject(
          new SecurityInvariantError("Request body exceeds 64 KB limit.", {
            code: "PAYLOAD_TOO_LARGE",
            statusCode: 413,
          }),
        );
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", (err) => reject(err));
  });
}

export function readJsonBody(req, e2eOpts = null) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BODY_BYTES) {
        reject(
          new SecurityInvariantError("Request body exceeds 64 KB limit.", {
            code: "PAYLOAD_TOO_LARGE",
            statusCode: 413,
          }),
        );
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      const contentType = String(req.headers["content-type"] || "");
      const isE2e = isE2eContentType(contentType);

      if (e2eOpts?.requireE2e && !isE2e) {
        reject(
          new SecurityInvariantError(
            "Application-layer E2E encryption (tiara-e2e-v1) is required for this Hub.",
            { code: "E2E_REQUIRED", statusCode: 426 },
          ),
        );
        return;
      }

      if (!raw) {
        if (isE2e) {
          reject(
            new SecurityInvariantError("Empty E2E envelope body.", {
              code: "E2E_INVALID_ENVELOPE",
              statusCode: 400,
            }),
          );
          return;
        }
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(
            new SecurityInvariantError("Request body must be a JSON object.", {
              code: "INVALID_JSON_BODY",
              statusCode: 400,
            }),
          );
          return;
        }
        if (isE2e && e2eOpts?.keypair) {
          const decrypted = decryptEnvelope({
            keypair: e2eOpts.keypair,
            method: req.method || "POST",
            pathname: e2eOpts.pathname || "/",
            envelope: parsed,
            replayCache: e2eOpts.replayCache || null,
          });
          resolve(decrypted);
          return;
        }
        resolve(parsed);
      } catch (err) {
        if (err instanceof SecurityInvariantError) {
          reject(err);
          return;
        }
        reject(
          new SecurityInvariantError("Malformed JSON payload.", {
            code: "INVALID_JSON",
            statusCode: 400,
          }),
        );
      }
    });
    req.on("error", (err) => reject(err));
  });
}

export function renderPairingLockHtml(errorMessage = "") {
  const errBlock = errorMessage
    ? `<p style="color:#B91C1C;background:#FEF2F2;border:1px solid #FECACA;border-radius:10px;padding:9px 12px;font-size:12.5px;font-weight:600;margin:0 0 12px;">${errorMessage}</p>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="apple-touch-icon" href="/assets/opentiara-icon.png" />
  <title>OpenTiara · Pair Pocket Device</title>
</head>
<body style="margin:0;background:#F4F2EC;color:#151513;font-family:-apple-system,BlinkMacSystemFont,'SF Pro Text',Inter,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px;">
  <main style="width:100%;max-width:440px;background:#FFFFFF;border:1px solid #E2DDD3;border-top:3.5px solid #D97706;border-radius:18px;padding:28px;box-shadow:0 16px 40px rgba(20,20,19,0.07);">
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:14px;">
      <img src="/assets/opentiara-icon.png" alt="OpenTiara" width="40" height="40" style="border-radius:11px;border:1px solid #E2DDD3;" />
      <div>
        <h1 style="margin:0;font-size:18px;font-weight:700;letter-spacing:-0.02em;">OpenTiara · Desktop Console</h1>
        <p style="margin:2px 0 0;font-size:11.5px;color:#6B665D;font-family:ui-monospace,Menlo,monospace;">AI Agent Firewall &amp; Action Approval · HHP v1.0</p>
      </div>
    </div>
    <p style="font-size:14px;line-height:1.5;color:#57534E;margin:0 0 12px;">
      On this Mac? Run <code style="background:#FAF8F4;border:1px solid #E2DDD3;padding:2px 6px;border-radius:6px;color:#151513;">npx -y opentiara open</code> in Terminal to sign in automatically in 1 click (no token copy-paste or mobile app required).
    </p>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;">
      <span style="font-family:ui-monospace,Menlo,monospace;font-size:10.5px;font-weight:700;padding:4px 9px;border-radius:999px;background:#ECFDF3;color:#15803D;border:1px solid #BBF7D0;">0 B to LLM</span>
      <span style="font-family:ui-monospace,Menlo,monospace;font-size:10.5px;font-weight:700;padding:4px 9px;border-radius:999px;background:#FAF8F4;color:#57534E;border:1px solid #E2DDD3;">AES-256-GCM E2E</span>
      <span style="font-family:ui-monospace,Menlo,monospace;font-size:10.5px;font-weight:700;padding:4px 9px;border-radius:999px;background:#FAF8F4;color:#57534E;border:1px solid #E2DDD3;">Zero Public Ports</span>
    </div>
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:16px;">
      <div style="background:#FAF8F4;border:1px solid #E2DDD3;border-radius:10px;padding:9px;">
        <div style="font-family:ui-monospace,Menlo,monospace;font-size:10px;font-weight:700;color:#15803D;">01 · OTP</div>
        <div style="font-size:11.5px;font-weight:600;margin-top:2px;">Blind SMS Fill</div>
      </div>
      <div style="background:#FAF8F4;border:1px solid #E2DDD3;border-radius:10px;padding:9px;">
        <div style="font-family:ui-monospace,Menlo,monospace;font-size:10px;font-weight:700;color:#B45309;">02 · HITL</div>
        <div style="font-size:11.5px;font-weight:600;margin-top:2px;">1-Tap Approval</div>
      </div>
      <div style="background:#FAF8F4;border:1px solid #E2DDD3;border-radius:10px;padding:9px;">
        <div style="font-family:ui-monospace,Menlo,monospace;font-size:10px;font-weight:700;color:#141413;">03 · 5s</div>
        <div style="font-size:11.5px;font-weight:600;margin-top:2px;">Live Takeover</div>
      </div>
    </div>
    ${errBlock}
    <form id="pairForm" style="display:flex;flex-direction:column;gap:10px;">
      <input id="tokenInput" type="password" placeholder="Paste pairing token" autocomplete="off" required
        style="padding:11px 13px;border:1.5px solid #D1CBC0;border-radius:10px;font-size:14px;background:#FAF8F4;color:#151513;" />
      <button type="submit"
        style="padding:12px 14px;border:none;border-radius:10px;background:#141413;color:#FFFFFF;font-weight:700;font-size:14px;cursor:pointer;">
        Pair This Device
      </button>
    </form>
  </main>
  <script>
    async function exchangePairToken(pairVal) {
      const res = await fetch("/auth/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Tiara-Csrf": "1" },
        body: JSON.stringify({ token: pairVal })
      });
      if (res.ok) location.reload();
      else if (res.status === 429) alert("Too many failed attempts. Wait 60 seconds.");
      else alert("Invalid or expired pairing code");
    }
    (function autoConsumeFragmentPair() {
      const hash = String(window.location.hash || "");
      const m = hash.match(/[#&]pair=([^&]+)/);
      if (!m) return;
      const code = decodeURIComponent(m[1]);
      const restHash = hash.replace(/([#&])pair=[^&]+/, "").replace(/^&/, "#");
      try { history.replaceState(null, "", "/" + (restHash && restHash !== "#" ? restHash : "")); } catch {}
      void exchangePairToken(code);
    })();
    document.getElementById("pairForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const token = document.getElementById("tokenInput").value.trim();
      await exchangePairToken(token);
    });
  </script>
</body>
</html>`;
}
