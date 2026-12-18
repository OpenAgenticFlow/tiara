import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SecurityInvariantError } from "../guard/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const WEB_INDEX_PATH = path.join(REPO_ROOT, "src/web/index.html");
const ICON_PATH = path.join(REPO_ROOT, "docs/assets/opentiara-icon.png");

const LOOPBACK_BIND_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const MAX_JSON_BODY_BYTES = 64 * 1024;

function isTailscaleCgnatIp(host) {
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

function sha256Digest(value) {
  return crypto.createHash("sha256").update(String(value ?? ""), "utf8").digest();
}

function isTokenValid(candidate, expected) {
  if (typeof candidate !== "string" || candidate.length === 0) return false;
  return crypto.timingSafeEqual(sha256Digest(candidate), sha256Digest(expected));
}

function parseCookies(cookieHeader) {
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

function extractAuthToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies.tiara_session || "";
}

function applySecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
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
      if (!raw) {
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
        resolve(parsed);
      } catch {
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

function renderPairingLockHtml(errorMessage = "") {
  const errBlock = errorMessage
    ? `<p style="color:#DC2626;font-size:13px;font-weight:600;margin:0 0 12px;">${errorMessage}</p>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>OpenTiara · Pair Pocket Device</title>
</head>
<body style="margin:0;background:#F6F8FB;color:#0F172A;font-family:-apple-system,BlinkMacSystemFont,'SF Pro Text',Inter,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px;">
  <main style="width:100%;max-width:420px;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:16px;padding:28px;box-shadow:0 12px 30px rgba(15,23,42,0.08);">
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:14px;">
      <img src="/assets/opentiara-icon.png" alt="OpenTiara" width="36" height="36" style="border-radius:10px;" />
      <div>
        <h1 style="margin:0;font-size:18px;font-weight:700;">OpenTiara Pocket Deck</h1>
        <p style="margin:2px 0 0;font-size:12px;color:#64748B;">Encrypted Local-First Control Plane</p>
      </div>
    </div>
    <p style="font-size:14px;line-height:1.5;color:#334155;margin:0 0 16px;">
      Enter your pairing token or open the <code>?pair=&lt;token&gt;</code> URL printed by <code>npm start</code>.
    </p>
    ${errBlock}
    <form id="pairForm" style="display:flex;flex-direction:column;gap:10px;">
      <input id="tokenInput" type="password" placeholder="Paste pairing token" autocomplete="off" required
        style="padding:11px 13px;border:1px solid #CBD5E1;border-radius:10px;font-size:14px;" />
      <button type="submit"
        style="padding:11px 14px;border:none;border-radius:10px;background:#4F46E5;color:#FFFFFF;font-weight:600;font-size:14px;cursor:pointer;">
        Pair This Device
      </button>
    </form>
  </main>
  <script>
    document.getElementById("pairForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const token = document.getElementById("tokenInput").value.trim();
      const res = await fetch("/auth/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token })
      });
      if (res.ok) location.reload();
      else alert("Invalid pairing token");
    });
  </script>
</body>
</html>`;
}

/**
 * Layer 1 (tiara-tunnel): Authenticated remote command HTTP + SSE server
 * binding strictly to loopback or Tailscale interfaces.
 */
export function createTiaraServer({
  orchestrator,
  vault,
  chromeCdpNode,
  host = "127.0.0.1",
  port = 7742,
  token = crypto.randomBytes(24).toString("base64url"),
} = {}) {
  const safeHost = assertSafeBindHost(host);
  const sseClients = new Set();

  const handleUpdate = (event) => {
    const payload = `event: update\ndata: ${JSON.stringify(event.detail)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
  };
  orchestrator.addEventListener("update", handleUpdate);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
      const pathname = url.pathname;

      if (req.method === "GET" && pathname === "/assets/opentiara-icon.png") {
        applySecurityHeaders(res);
        if (fs.existsSync(ICON_PATH)) {
          res.writeHead(200, { "Content-Type": "image/png" });
          fs.createReadStream(ICON_PATH).pipe(res);
        } else {
          res.writeHead(404).end();
        }
        return;
      }

      if (req.method === "POST" && pathname === "/auth/pair") {
        const body = await readJsonBody(req);
        if (!isTokenValid(body.token, token)) {
          return sendJson(res, 401, { error: "Invalid pairing token" });
        }
        return sendJson(
          res,
          200,
          { ok: true },
          {
            "Set-Cookie": `tiara_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/`,
          },
        );
      }

      if (req.method === "GET" && pathname === "/") {
        const pairParam = url.searchParams.get("pair");
        if (pairParam !== null) {
          if (!isTokenValid(pairParam, token)) {
            applySecurityHeaders(res);
            res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
            res.end(renderPairingLockHtml("Invalid or expired pairing token."));
            return;
          }
          applySecurityHeaders(res);
          res.writeHead(302, {
            Location: "/",
            "Set-Cookie": `tiara_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/`,
          });
          res.end();
          return;
        }

        const cookieToken = extractAuthToken(req);
        if (!isTokenValid(cookieToken, token)) {
          applySecurityHeaders(res);
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end(renderPairingLockHtml());
          return;
        }

        applySecurityHeaders(res);
        const html = fs.readFileSync(WEB_INDEX_PATH, "utf8");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      if (pathname.startsWith("/api/")) {
        const providedToken = extractAuthToken(req);
        if (!isTokenValid(providedToken, token)) {
          return sendJson(res, 401, { error: "Unauthorized" });
        }

        if (req.method === "GET" && pathname === "/api/status") {
          const cdp = await chromeCdpNode.probe();
          return sendJson(res, 200, {
            ok: true,
            host: safeHost,
            cdp,
            workflows: orchestrator.listWorkflows(),
            runs: orchestrator.listRuns(),
          });
        }

        if (req.method === "GET" && pathname === "/api/events") {
          applySecurityHeaders(res);
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-store",
            Connection: "keep-alive",
          });
          const snapshot = {
            workflows: orchestrator.listWorkflows(),
            runs: orchestrator.listRuns(),
          };
          res.write(`event: snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`);
          sseClients.add(res);

          const heartbeat = setInterval(() => {
            if (!res.writableEnded) {
              res.write(": keepalive\n\n");
            }
          }, 20_000);
          heartbeat.unref?.();

          req.on("close", () => {
            clearInterval(heartbeat);
            sseClients.delete(res);
          });
          return;
        }

        if (req.method === "POST" && pathname === "/api/runs") {
          const body = await readJsonBody(req);
          const run = await orchestrator.startRun(body.workflowId, {
            mode: body.mode,
            tabWsUrl: body.tabWsUrl || null,
          });
          return sendJson(res, 201, { run });
        }

        if (req.method === "POST" && pathname === "/api/kill-all") {
          const stoppedIds = orchestrator.killAll();
          return sendJson(res, 200, { ok: true, stoppedIds });
        }

        if (req.method === "POST" && pathname === "/api/otp/webhook") {
          const body = await readJsonBody(req);
          const receipt = await vault.deliverWebhook({
            runId: body.runId,
            origin: body.origin,
            message: body.message,
            source: body.source || "webhook",
          });
          return sendJson(res, 200, receipt);
        }

        const runMatch = pathname.match(
          /^\/api\/runs\/([^/]+)(?:\/(approve|reject|kill|takeover\/click))?$/,
        );
        if (runMatch) {
          const runId = decodeURIComponent(runMatch[1]);
          const action = runMatch[2] || null;

          if (!action && req.method === "GET") {
            const run = orchestrator.getRun(runId);
            if (!run) return sendJson(res, 404, { error: "Run not found" });
            return sendJson(res, 200, { run });
          }
          if (action === "approve" && req.method === "POST") {
            const run = orchestrator.approveHitl(runId);
            return sendJson(res, 200, { run });
          }
          if (action === "reject" && req.method === "POST") {
            const run = orchestrator.rejectHitl(runId);
            return sendJson(res, 200, { run });
          }
          if (action === "takeover/click" && req.method === "POST") {
            const body = await readJsonBody(req);
            const run = await orchestrator.handleTakeoverClick(runId, {
              x: body.x,
              y: body.y,
            });
            return sendJson(res, 200, { run });
          }
          if (action === "kill" && req.method === "POST") {
            const run = orchestrator.killRun(runId);
            return sendJson(res, 200, { run });
          }
        }

        return sendJson(res, 404, { error: "API route not found" });
      }

      return sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      if (err instanceof SecurityInvariantError) {
        return sendJson(res, err.statusCode || 400, {
          error: err.message,
          code: err.code,
        });
      }
      return sendJson(res, 500, { error: "Internal server error" });
    }
  });

  return {
    server,
    token,
    host: safeHost,
    start() {
      return new Promise((resolve, reject) => {
        const onError = (err) => reject(err);
        server.once("error", onError);
        server.listen(port, safeHost, () => {
          server.removeListener("error", onError);
          resolve(this.getAddress());
        });
      });
    },
    getAddress() {
      const addr = server.address();
      if (!addr || typeof addr === "string") return { host: safeHost, port };
      return { host: safeHost, port: addr.port };
    },
    stop() {
      orchestrator.removeEventListener("update", handleUpdate);
      orchestrator.killAll();
      for (const client of sseClients) {
        try {
          client.end();
        } catch {
          // ignore cleanup error
        }
      }
      sseClients.clear();
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}
