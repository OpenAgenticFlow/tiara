import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PersistentSessionStore } from "../core/config.mjs";
import { AUDIT_ANCHOR_PROTOCOL, AuditAnchorManager } from "../core/audit-anchor.mjs";
import { HandoffQueue } from "../core/handoff-queue.mjs";
import {
  DEFAULT_POLICY_PATH,
  isCoreBuiltinTool,
  parsePolicyFile,
  sanitizeCdpTabForLlm,
  updatePolicyFirewall,
} from "../core/policy.mjs";
import {
  SIMULATION_SCENARIOS,
  inspectCustomPayload,
  runFirewallSimulation,
} from "../firewall/simulator.mjs";
import {
  CloakVaultPool,
  handleCloakProxyRequest,
  resolveCloakCallerKey,
} from "../firewall/cloak-proxy.mjs";
import {
  buildPrivacyReceipt,
  formatPrivacyReceipt,
  parseSinceWindow,
  readPrivacyEvents,
  resolvePrivacyLogPath,
} from "../firewall/privacy.mjs";
import { DeviceKeyRegistry } from "../crypto/device-signing.mjs";
import {
  E2eReplayCache,
  createE2eKeypair,
} from "../crypto/e2e.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";
import { handleMcpJsonRpc } from "../mcp/stdio.mjs";
import { SimulatorNode } from "../nodes/simulator.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const WEB_INDEX_PATH = path.join(REPO_ROOT, "src/web/index.html");
const WEB_SW_PATH = path.join(REPO_ROOT, "src/web/sw.js");
const ICON_PATH = path.join(REPO_ROOT, "docs/assets/openveto-icon.png");
const ICON_SVG_PATH = path.join(REPO_ROOT, "docs/assets/openveto-icon.svg");
const AGENTS_ASSET_DIR = path.join(REPO_ROOT, "docs/assets/agents");

import {
  MAX_FAILED_PAIR_ATTEMPTS,
  PAIR_RATE_WINDOW_MS,
  applySecurityHeaders,
  assertSafeBindHost,
  assertSameOriginForCookieMutation,
  buildClearCookie,
  buildSessionCookie,
  extractBearerToken,
  extractSessionCookie,
  isTokenValid,
  readJsonBody,
  readRawBody,
  renderPairingLockHtml,
  sendJson,
} from "./http-utils.mjs";
import { createAuthCodeManager, isStrictlyLoopbackRequest } from "./auth-bootstrap.mjs";

export { assertSafeBindHost };

/**
 * Layer 1 (tiara-tunnel): Authenticated remote command HTTP + SSE server
 * binding strictly to loopback or Tailscale interfaces.
 */
export function createTiaraServer({
  orchestrator,
  handoffQueue = null,
  vault,
  chromeCdpNode,
  extensionBridge = null,
  ntfyChannel = null,
  webPushChannel = null,
  slackChannel = null,
  discordChannel = null,
  host = "127.0.0.1",
  port = 7742,
  token = crypto.randomBytes(24).toString("base64url"),
  requireE2e = false,
  requireDeviceSignature = false,
  enforceSignedCritical = false,
  trustProxyHeaders = false,
  sessionStorePath = null,
  deviceStorePath = null,
  auditAnchorManager = null,
  policyPath = null,
  cloakUpstreamOverrides = null,
  cloakMode = "auto",
  cloakVault = null,
} = {}) {
  const safeHost = assertSafeBindHost(host);
  const resolvedPolicyPath = policyPath || DEFAULT_POLICY_PATH;
  const activeAuditAnchorManager = auditAnchorManager || new AuditAnchorManager({ mode: "off" });
  const cloakVaultPool = cloakVault ? null : new CloakVaultPool();
  const activeCloakVault = cloakVault || cloakVaultPool;
  const resolveCloakVaultForRequest = (req, search = "") => {
    if (!cloakVaultPool) return activeCloakVault;
    return cloakVaultPool.vaultFor(resolveCloakCallerKey(req?.headers || {}, search));
  };
  let activeNtfyChannel = ntfyChannel;
  let activeWebPushChannel = webPushChannel;
  let activeSlackChannel = slackChannel;
  let activeDiscordChannel = discordChannel;
  const e2eKeypair = createE2eKeypair();
  const e2eReplayCache = new E2eReplayCache();
  const deviceKeyRegistry = new DeviceKeyRegistry({ filePath: deviceStorePath });
  const activeHandoffQueue =
    handoffQueue ||
    new HandoffQueue({
      vault,
      simulatorNode: new SimulatorNode(),
      chromeCdpNode,
      extensionBridge,
    });
  const activeExtensionBridge =
    extensionBridge ||
    (typeof activeHandoffQueue.getExtensionBridge === "function"
      ? activeHandoffQueue.getExtensionBridge()
      : null);
  if (typeof activeHandoffQueue.setApprovalSecurity === "function") {
    activeHandoffQueue.setApprovalSecurity({
      deviceKeyRegistry,
      requireDeviceSignature,
      enforceSignedCritical,
    });
  }

  const sseClients = new Set();
  const activeFrameStreams = new Set();
  const MAX_FRAME_STREAMS = 16;
  const failedPairAttempts = new Map();
  const MAX_FAILED_PAIR_KEYS = 4096;
  const {
    localBootstrapCodes,
    mintLocalBootstrapUrl,
    mintOneTimePairingCode,
    consumeOneTimePairingCode,
  } = createAuthCodeManager({
    getBoundPort: () => {
      const addr = server.address();
      return addr && typeof addr === "object" ? addr.port : port;
    },
  });
  const MAX_ACTIVE_SESSIONS = 32;
  const sessionStore = new PersistentSessionStore({
    filePath: sessionStorePath,
    maxSessions: MAX_ACTIVE_SESSIONS,
  });
  const mcpSessions = new Set();

  function isUntrustedMcpCaller(req) {
    const caller = String(req?.headers?.["x-opentiara-caller"] || "").trim().toLowerCase();
    return caller === "mcp-bridge" || caller === "mcp-agent";
  }

  async function executeMcpTool(name, args = {}) {
    if (name === "veto_status") {
      const cdp = await chromeCdpNode.probe();
      return {
        ok: true,
        cdpConnected: Boolean(cdp?.connected),
        cdpTabs: (cdp?.tabs || []).map((t) => sanitizeCdpTabForLlm(t)),
        activeHandoffs: activeHandoffQueue.listTickets({ light: true }).map((h) => ({
          id: h.id,
          kind: h.kind,
          agent: h.agent,
          status: h.status,
          origin: h.origin,
        })),
      };
    }
    let created;
    if (name === "veto_request_blind_otp") {
      created = await activeHandoffQueue.requestBlindOtp({
        agent: args.agent,
        origin: args.origin,
        selector: args.selector,
        tabUrl: args.tabUrl || args.tab_url,
        serviceHint: args.serviceHint || args.service_hint,
        autoSubmit: Boolean(args.autoSubmit ?? args.auto_submit),
        timeoutSec: args.timeoutSec || args.timeout_sec,
      });
    } else if (name === "veto_request_blind_fill") {
      created = await activeHandoffQueue.requestBlindFill({
        agent: args.agent,
        origin: args.origin,
        vaultRef: args.vaultRef || args.vault_ref,
        selector: args.selector,
        tabUrl: args.tabUrl || args.tab_url,
        autoSubmit: Boolean(args.autoSubmit ?? args.auto_submit),
        timeoutSec: args.timeoutSec || args.timeout_sec,
      });
    } else if (name === "veto_request_blind_totp") {
      created = await activeHandoffQueue.requestBlindTotp({
        agent: args.agent,
        origin: args.origin,
        vaultRef: args.vaultRef || args.vault_ref,
        selector: args.selector,
        tabUrl: args.tabUrl || args.tab_url,
        requireApproval: Boolean(args.requireApproval ?? args.require_approval) ? true : undefined,
        autoSubmit: Boolean(args.autoSubmit ?? args.auto_submit),
        timeoutSec: args.timeoutSec || args.timeout_sec,
      });
    } else if (name === "veto_request_approval") {
      created = await activeHandoffQueue.requestApproval({
        agent: args.agent,
        action: args.action,
        summary: args.summary,
        origin: args.origin,
        riskLevel: args.riskLevel || args.risk_level,
        boundParams: args.boundParams ?? args.bound_params ?? null,
        idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
        tabUrl: args.tabUrl || args.tab_url,
        timeoutSec: args.timeoutSec || args.timeout_sec,
      });
    } else if (name === "veto_verify_execution") {
      return await activeHandoffQueue.verifyApprovedExecution(args.ticketId || args.ticket_id, {
        action: args.action,
        origin: args.origin,
        params: args.params,
        idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
        leaseSec: args.leaseSec ?? args.lease_sec,
        domTotalSelector: args.domTotalSelector ?? args.dom_total_selector ?? null,
        domTotalTolerance: args.domTotalTolerance ?? args.dom_total_tolerance ?? 0,
      });
    } else if (name === "veto_record_outcome") {
      return activeHandoffQueue.recordExecutionOutcome(args.ticketId || args.ticket_id, {
        status: args.status,
        idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
        externalRef: args.externalRef ?? args.external_ref ?? "",
        summary: args.summary || "",
        reconciledBy: null,
        trustedReconciler: false,
      });
    } else if (name === "veto_request_takeover") {
      created = await activeHandoffQueue.requestTakeover({
        agent: args.agent,
        reason: args.reason,
        tabUrl: args.tabUrl || args.tab_url,
        maxDurationSec: args.maxDurationSec || args.max_duration_sec,
      });
    } else {
      throw new SecurityInvariantError(`Unknown MCP tool: ${name}`, {
        code: "UNKNOWN_TOOL",
        statusCode: 400,
      });
    }
    return created.wait();
  }

  function mintSessionToken() {
    const minted = crypto.randomBytes(32).toString("base64url");
    sessionStore.add(minted);
    return minted;
  }

  function isBearerAuthorized(req) {
    const bearer = extractBearerToken(req);
    return isTokenValid(bearer, token);
  }

  function isSessionCookieAuthorized(req) {
    return sessionStore.matches(extractSessionCookie(req));
  }

  function isAuthorized(req) {
    return isBearerAuthorized(req) || isSessionCookieAuthorized(req);
  }

  function getClientKey(req) {
    const remote = String(req.socket?.remoteAddress || "local");
    const isLoopbackRemote =
      remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1";
    if (isLoopbackRemote && trustProxyHeaders === "cloudflare") {
      const cfIp = String(req.headers["cf-connecting-ip"] || "").trim();
      if (cfIp) return `proxy:${cfIp}`;
    } else if (isLoopbackRemote && trustProxyHeaders === "tailscale") {
      const tsUser = String(req.headers["tailscale-user-login"] || "").trim();
      if (tsUser) return `tailscale:${tsUser.toLowerCase()}`;
      const xffParts = String(req.headers["x-forwarded-for"] || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const rightmostHop = xffParts.length > 0 ? xffParts[xffParts.length - 1] : "";
      if (rightmostHop) return `proxy:${rightmostHop}`;
    }
    return remote;
  }

  function isRateLimited(req) {
    const key = getClientKey(req);
    const rec = failedPairAttempts.get(key);
    if (!rec) return false;
    if (Date.now() > rec.resetAt) {
      failedPairAttempts.delete(key);
      return false;
    }
    return rec.count >= MAX_FAILED_PAIR_ATTEMPTS;
  }

  function recordFailedPair(req) {
    const key = getClientKey(req);
    const now = Date.now();
    const rec = failedPairAttempts.get(key);
    if (!rec || now > rec.resetAt) {
      if (!rec && failedPairAttempts.size >= MAX_FAILED_PAIR_KEYS) {
        for (const [k, entry] of failedPairAttempts.entries()) {
          if (now > entry.resetAt) failedPairAttempts.delete(k);
        }
        if (failedPairAttempts.size >= MAX_FAILED_PAIR_KEYS) {
          const oldest = failedPairAttempts.keys().next().value;
          if (oldest !== undefined) failedPairAttempts.delete(oldest);
        }
      }
      failedPairAttempts.set(key, { count: 1, resetAt: now + PAIR_RATE_WINDOW_MS });
    } else {
      rec.count += 1;
    }
  }

  function clearFailedPair(req) {
    failedPairAttempts.delete(getClientKey(req));
  }

  let privacySummaryCache = { at: 0, value: { piiEvents24h: 0, sensitiveMemoryWrites24h: 0 } };

  function buildFirewallSummary() {
    let policyObj = null;
    try {
      if (resolvedPolicyPath && fs.existsSync(resolvedPolicyPath)) {
        policyObj = parsePolicyFile(resolvedPolicyPath);
      }
    } catch {
      policyObj = null;
    }
    if (!policyObj) {
      policyObj = activeHandoffQueue.getPolicy?.() || null;
    }
    const fw = policyObj?.firewall || {};
    const stats = activeHandoffQueue.getFirewallStats?.() || { blockCount: 0, recentCount: 0 };
    const now = Date.now();
    if (now - privacySummaryCache.at > 5000) {
      try {
        const win = parseSinceWindow("24h");
        const events = readPrivacyEvents({ since: win.since, limit: 1000 });
        const sensitiveMem = events.filter((e) => e.memory && e.piiCount > 0).length;
        const piiEvents = events.filter((e) => e.piiCount > 0).length;
        privacySummaryCache = {
          at: now,
          value: { piiEvents24h: piiEvents, sensitiveMemoryWrites24h: sensitiveMem },
        };
      } catch {
        privacySummaryCache = { at: now, value: { piiEvents24h: 0, sensitiveMemoryWrites24h: 0 } };
      }
    }
    return {
      enabled: fw.enabled !== false,
      mode: fw.mode || "smart",
      blockCount: stats.blockCount,
      allowlistCount:
        (fw.allowlist_paths?.length || 0) +
        (fw.allowlist_domains?.length || 0) +
        (fw.allowlist_tools?.length || 0),
      privacy: privacySummaryCache.value,
      recentEvents: activeHandoffQueue.listFirewallEvents({ limit: 8 }),
    };
  }

  function broadcastSse(eventName, detail) {
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(detail)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  const handleRunUpdate = (event) => broadcastSse("update", event.detail);
  const handleHandoffUpdate = (event) => broadcastSse("handoff", event.detail);
  const handleFirewallEvent = (event) => broadcastSse("firewall", event.detail);

  orchestrator.addEventListener("update", handleRunUpdate);
  activeHandoffQueue.addEventListener("update", handleHandoffUpdate);
  activeHandoffQueue.addEventListener("firewall", handleFirewallEvent);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
      const pathname = url.pathname;

      if (req.method === "GET" && (pathname === "/assets/openveto-icon.png" || pathname === "/assets/openveto-icon.svg" || pathname === "/assets/opentiara-icon.png")) {
        applySecurityHeaders(res);
        if (pathname.endsWith(".svg") && fs.existsSync(ICON_SVG_PATH)) {
          res.writeHead(200, { "Content-Type": "image/svg+xml; charset=utf-8" });
          fs.createReadStream(ICON_SVG_PATH).pipe(res);
        } else if (fs.existsSync(ICON_PATH)) {
          res.writeHead(200, { "Content-Type": "image/png" });
          fs.createReadStream(ICON_PATH).pipe(res);
        } else {
          res.writeHead(404).end();
        }
        return;
      }

      if (req.method === "GET" && pathname.startsWith("/assets/agents/")) {
        applySecurityHeaders(res);
        const assetName = pathname.slice("/assets/agents/".length);
        if (/^[a-z0-9-]+\.svg$/.test(assetName)) {
          const svgPath = path.join(AGENTS_ASSET_DIR, assetName);
          if (fs.existsSync(svgPath)) {
            res.writeHead(200, { "Content-Type": "image/svg+xml; charset=utf-8" });
            fs.createReadStream(svgPath).pipe(res);
            return;
          }
        }
        res.writeHead(404).end();
        return;
      }

      if (req.method === "GET" && pathname === "/sw.js") {
        applySecurityHeaders(res);
        if (fs.existsSync(WEB_SW_PATH)) {
          res.writeHead(200, {
            "Content-Type": "application/javascript; charset=utf-8",
            "Service-Worker-Allowed": "/",
          });
          fs.createReadStream(WEB_SW_PATH).pipe(res);
        } else {
          res.writeHead(404).end();
        }
        return;
      }

      if (req.method === "GET" && pathname === "/manifest.webmanifest") {
        return sendJson(
          res,
          200,
          {
            name: "OpenVeto Approval Inbox",
            short_name: "OpenVeto",
            start_url: "/",
            display: "standalone",
            background_color: "#F6F5F0",
            theme_color: "#141413",
            icons: [
              {
                src: "/assets/openveto-icon.png",
                sizes: "256x256",
                type: "image/png",
              },
            ],
          },
          { "Content-Type": "application/manifest+json; charset=utf-8" },
        );
      }

      if (req.method === "GET" && pathname === "/auth/local") {
        if (!isStrictlyLoopbackRequest(req)) {
          return sendJson(res, 403, {
            error: "Local 1-click auto-login is restricted to direct loopback connections.",
            code: "LOOPBACK_REQUIRED",
          });
        }
        const code = String(url.searchParams.get("code") || "").trim();
        const now = Date.now();
        for (const [k, entry] of localBootstrapCodes.entries()) {
          if (entry.expiresAt <= now) localBootstrapCodes.delete(k);
        }
        const entry = code ? localBootstrapCodes.get(code) : null;
        if (!entry || entry.expiresAt <= now) {
          if (code) localBootstrapCodes.delete(code);
          return sendJson(res, 401, {
            error: "Invalid or expired local auto-login code. Run `npx -y opentiara open` again.",
            code: "INVALID_LOCAL_CODE",
          });
        }
        localBootstrapCodes.delete(code);
        const sessionToken = mintSessionToken();
        applySecurityHeaders(res);
        res.writeHead(302, {
          Location: `/${entry.targetHash || ""}`,
          "Set-Cookie": buildSessionCookie(sessionToken, req),
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        });
        res.end();
        return;
      }

      if (req.method === "POST" && pathname === "/api/auth/local-link") {
        if (!isStrictlyLoopbackRequest(req) || isUntrustedMcpCaller(req)) {
          return sendJson(res, 403, {
            error: "Local auto-login link minting is restricted to trusted local desktop callers.",
            code: "LOOPBACK_REQUIRED",
          });
        }
        if (!isBearerAuthorized(req)) {
          return sendJson(res, 401, { error: "Unauthorized" });
        }
        const body = await readJsonBody(req);
        const minted = mintLocalBootstrapUrl({
          ticketId: typeof body?.ticketId === "string" ? body.ticketId : null,
          view: typeof body?.view === "string" ? body.view : null,
        });
        return sendJson(res, 200, {
          ok: true,
          url: minted.url,
          expiresInSec: minted.expiresInSec,
        });
      }

      if (req.method === "POST" && pathname === "/auth/pair") {
        if (isRateLimited(req)) {
          return sendJson(res, 429, {
            error: "Too many failed pairing attempts; retry in 60s.",
            code: "RATE_LIMITED",
          });
        }
        const body = await readJsonBody(req);
        const validPair =
          consumeOneTimePairingCode(body.token) || isTokenValid(body.token, token);
        if (!validPair) {
          recordFailedPair(req);
          return sendJson(res, 401, { error: "Invalid pairing token" });
        }
        clearFailedPair(req);
        const sessionToken = mintSessionToken();
        return sendJson(
          res,
          200,
          { ok: true },
          {
            "Set-Cookie": buildSessionCookie(sessionToken, req),
          },
        );
      }

      if (req.method === "POST" && pathname === "/auth/logout") {
        const cookieToken = extractSessionCookie(req);
        if (cookieToken) sessionStore.delete(cookieToken);
        return sendJson(
          res,
          200,
          { ok: true },
          {
            "Set-Cookie": buildClearCookie(req),
          },
        );
      }

      if (req.method === "POST" && pathname === "/auth/revoke-sessions") {
        const bearerOk = isBearerAuthorized(req);
        const cookieOk = !bearerOk && isSessionCookieAuthorized(req);
        if (!bearerOk && !cookieOk) {
          return sendJson(res, 401, { error: "Unauthorized" });
        }
        if (cookieOk) assertSameOriginForCookieMutation(req);
        const revoked = sessionStore.clear();
        return sendJson(
          res,
          200,
          { ok: true, revoked },
          {
            "Set-Cookie": buildClearCookie(req),
          },
        );
      }

      if (req.method === "GET" && pathname === "/") {
        const pairParam = url.searchParams.get("pair");
        if (pairParam !== null) {
          applySecurityHeaders(res);
          res.writeHead(410, { "Content-Type": "text/html; charset=utf-8" });
          res.end(
            renderPairingLockHtml(
              "Query-string ?pair= authentication is retired for security. Use a one-time /#pair=&lt;code&gt; link or paste your pairing code below.",
            ),
          );
          return;
        }

        if (!isAuthorized(req)) {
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

      if (req.method === "POST" && pathname === "/api/channels/ntfy/action") {
        if (!activeNtfyChannel) {
          return sendJson(res, 404, {
            error: "ntfy channel is not configured",
            code: "NTFY_NOT_CONFIGURED",
          });
        }
        const body = await readJsonBody(req);
        const result = await activeNtfyChannel.verifyAndHandleAction(body);
        return sendJson(res, result.statusCode || (result.ok ? 200 : 403), result);
      }

      if (req.method === "POST" && pathname === "/api/channels/slack/action") {
        if (!activeSlackChannel) {
          return sendJson(res, 404, {
            error: "Slack channel is not configured",
            code: "SLACK_NOT_CONFIGURED",
          });
        }
        const rawBody = await readRawBody(req);
        const result = await activeSlackChannel.handleAction({ rawBody, headers: req.headers });
        return sendJson(res, result.statusCode || 200, result.body || result);
      }

      if (req.method === "POST" && pathname === "/api/channels/discord/interactions") {
        if (!activeDiscordChannel) {
          return sendJson(res, 404, {
            error: "Discord channel is not configured",
            code: "DISCORD_NOT_CONFIGURED",
          });
        }
        const rawBody = await readRawBody(req);
        const result = await activeDiscordChannel.handleInteraction({ rawBody, headers: req.headers });
        return sendJson(res, result.statusCode || 200, result.body || result);
      }

      // Authenticated Streamable HTTP MCP transport (/mcp) for Docker, VMs & remote agents
      if (pathname === "/mcp") {
        const bearerOk = isBearerAuthorized(req);
        const cookieOk = !bearerOk && isSessionCookieAuthorized(req);
        if (!bearerOk && !cookieOk) {
          return sendJson(res, 401, { error: "Unauthorized" });
        }
        if (cookieOk) {
          assertSameOriginForCookieMutation(req);
        }

        if (req.method === "DELETE") {
          const sid = String(req.headers["mcp-session-id"] || "").trim();
          if (sid) mcpSessions.delete(sid);
          return sendJson(res, 200, { ok: true, terminated: Boolean(sid) });
        }

        if (req.method !== "POST") {
          return sendJson(res, 405, { error: "Method Not Allowed (use POST or DELETE for /mcp)" });
        }

        const mcpBodyOpts = {
          pathname,
          keypair: e2eKeypair,
          replayCache: e2eReplayCache,
          requireE2e: Boolean(requireE2e),
        };
        const msg = await readJsonBody(req, mcpBodyOpts);
        let sessionId = String(req.headers["mcp-session-id"] || "").trim();
        if (msg?.method === "initialize") {
          sessionId = crypto.randomUUID();
          if (mcpSessions.size >= 64) {
            const oldest = mcpSessions.values().next().value;
            if (oldest) mcpSessions.delete(oldest);
          }
          mcpSessions.add(sessionId);
        }

        const { response, isNotification } = await handleMcpJsonRpc(msg, {
          executeTool: executeMcpTool,
          serverVersion: "1.1.0",
        });

        const extraHeaders = sessionId ? { "Mcp-Session-Id": sessionId } : {};
        if (isNotification || !response) {
          applySecurityHeaders(res);
          res.writeHead(202, extraHeaders);
          res.end();
          return;
        }

        const accept = String(req.headers.accept || "").toLowerCase();
        if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
          applySecurityHeaders(res);
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-store",
            ...extraHeaders,
          });
          res.end(`event: message\ndata: ${JSON.stringify(response)}\n\n`);
          return;
        }

        return sendJson(res, 200, response, extraHeaders);
      }

      // Zero-cert local LLM Cloak Proxy (/llm/anthropic/*, /llm/openai/*, /llm/gemini/*)
      // Strictly loopback-only with fixed upstream allowlist (no MITM cert, no SSRF).
      const llmMatch = pathname.match(/^\/llm\/(anthropic|openai|gemini)(\/.*)?$/);
      if (llmMatch) {
        if (!isStrictlyLoopbackRequest(req)) {
          return sendJson(res, 403, {
            error: "Local LLM Cloak Proxy is restricted to direct loopback connections.",
            code: "LOOPBACK_REQUIRED",
          });
        }
        const effectiveCloakMode = (() => {
          try {
            if (resolvedPolicyPath && fs.existsSync(resolvedPolicyPath)) {
              const p = parsePolicyFile(resolvedPolicyPath);
              if (p?.firewall?.cloak_mode) return p.firewall.cloak_mode;
            }
          } catch {
            // fallback to server option
          }
          return cloakMode;
        })();
        await handleCloakProxyRequest({
          req,
          res,
          provider: llmMatch[1],
          upstreamPath: llmMatch[2] || "/",
          search: url.search || "",
          vault: resolveCloakVaultForRequest(req, url.search || ""),
          mode: effectiveCloakMode,
          upstreamOverrides: cloakUpstreamOverrides,
        });
        return;
      }

      if (pathname.startsWith("/api/")) {
        const bearerOk = isBearerAuthorized(req);
        const cookieOk = !bearerOk && isSessionCookieAuthorized(req);
        if (!bearerOk && !cookieOk) {
          return sendJson(res, 401, { error: "Unauthorized" });
        }
        if (cookieOk) {
          assertSameOriginForCookieMutation(req);
        }

        const apiBodyOpts = {
          pathname,
          keypair: e2eKeypair,
          replayCache: e2eReplayCache,
          requireE2e: Boolean(requireE2e),
        };

        if (req.method === "GET" && pathname === "/api/crypto/pubkey") {
          return sendJson(res, 200, {
            ...e2eKeypair.publicInfo(),
            requireE2e: Boolean(requireE2e),
            requireDeviceSignature: Boolean(requireDeviceSignature),
            enforceSignedCritical: Boolean(enforceSignedCritical),
            registeredDevices: deviceKeyRegistry.count(),
          });
        }

        if (req.method === "POST" && pathname === "/api/devices/register") {
          if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
            return sendJson(res, 403, {
              error: "Device key registration requires an authenticated human session or direct loopback operator.",
              code: "HUMAN_SESSION_REQUIRED",
            });
          }
          const body = await readJsonBody(req, apiBodyOpts);
          const device = deviceKeyRegistry.register({
            publicKeySpki: body.publicKeySpki,
            deviceLabel: body.deviceLabel,
            hardwareBacked: body.hardwareBacked,
            algorithm: body.algorithm,
          });
          return sendJson(res, 200, { ok: true, ...device });
        }

        if (req.method === "GET" && pathname === "/api/devices") {
          return sendJson(res, 200, { devices: deviceKeyRegistry.list() });
        }

        if (req.method === "GET" && pathname === "/api/otp/challenges") {
          return sendJson(res, 200, { challenges: vault.listActiveChallenges() });
        }

        if (req.method === "GET" && pathname === "/api/push/vapid-key") {
          return sendJson(res, 200, {
            enabled: Boolean(activeWebPushChannel),
            publicKey: activeWebPushChannel ? activeWebPushChannel.getPublicKey() : null,
            subscriptionCount: activeWebPushChannel ? activeWebPushChannel.count() : 0,
          });
        }

        if (req.method === "POST" && pathname === "/api/push/subscribe") {
          if (!activeWebPushChannel) {
            return sendJson(res, 503, { error: "Web Push channel is not enabled.", code: "WEB_PUSH_DISABLED" });
          }
          const body = await readJsonBody(req, apiBodyOpts);
          const result = activeWebPushChannel.subscribe(body.subscription || body);
          return sendJson(res, 200, result);
        }

        if (req.method === "POST" && pathname === "/api/push/unsubscribe") {
          if (!activeWebPushChannel) {
            return sendJson(res, 503, { error: "Web Push channel is not enabled.", code: "WEB_PUSH_DISABLED" });
          }
          const body = await readJsonBody(req, apiBodyOpts);
          const result = activeWebPushChannel.unsubscribe(body.endpoint);
          return sendJson(res, 200, result);
        }

        if (req.method === "POST" && pathname === "/api/push/test") {
          if (!activeWebPushChannel) {
            return sendJson(res, 503, { error: "Web Push channel is not enabled.", code: "WEB_PUSH_DISABLED" });
          }
          const delivery = await activeWebPushChannel.sendTestPush();
          return sendJson(res, 200, { ok: true, ...delivery });
        }

        if (pathname.startsWith("/api/extension/bridge/")) {
          if (!isStrictlyLoopbackRequest(req) || isUntrustedMcpCaller(req)) {
            return sendJson(res, 403, {
              error: "Extension native-host bridge endpoints require a direct loopback non-MCP connection.",
              code: "EXTENSION_BRIDGE_LOOPBACK_ONLY",
            });
          }
          if (!isBearerAuthorized(req)) {
            return sendJson(res, 401, { error: "Unauthorized" });
          }
          if (String((req.headers["x-veto-native-bridge"] || req.headers["x-tiara-native-bridge"]) || "").trim() !== "1") {
            return sendJson(res, 403, {
              error: "Missing native-host bridge header (X-Tiara-Native-Bridge: 1).",
              code: "EXTENSION_BRIDGE_HEADER_REQUIRED",
            });
          }
          if (!activeExtensionBridge) {
            return sendJson(res, 503, {
              error: "Extension bridge is not enabled on this Hub.",
              code: "EXTENSION_BRIDGE_DISABLED",
            });
          }

          if (req.method === "GET" && pathname === "/api/extension/bridge/events") {
            applySecurityHeaders(res);
            res.writeHead(200, {
              "Content-Type": "text/event-stream; charset=utf-8",
              "Cache-Control": "no-cache, no-store, no-transform",
              Connection: "keep-alive",
              "X-Accel-Buffering": "no",
            });
            res.flushHeaders?.();
            const extId = String(req.headers["x-tiara-extension-id"] || "").trim() || null;
            const bridgeSessionId = activeExtensionBridge.attachBridge(res, { extensionId: extId });
            res.write(
              `retry: 1500\n\nevent: ready\ndata: ${JSON.stringify({ ok: true, bridgeSessionId })}\n\n`,
            );
            req.on("close", () => activeExtensionBridge.detachBridge(res));
            return;
          }

          if (req.method === "POST" && pathname === "/api/extension/bridge/reply") {
            const body = await readJsonBody(req, apiBodyOpts);
            return sendJson(res, 200, activeExtensionBridge.handleReply(body));
          }

          if (req.method === "POST" && pathname === "/api/extension/bridge/claim") {
            const body = await readJsonBody(req, apiBodyOpts);
            const bridgeSessionId =
              String(req.headers["x-tiara-bridge-session"] || body.bridgeSessionId || "").trim() || null;
            const claimed = activeExtensionBridge.claimSecret(body.claimId, { bridgeSessionId });
            return sendJson(res, 200, claimed);
          }

          return sendJson(res, 404, { error: "Extension bridge route not found" });
        }

        if (req.method === "GET" && pathname === "/api/ledger") {
          const ledger = activeHandoffQueue.getSpendingLedger?.();
          return sendJson(res, 200, {
            ok: true,
            ...(ledger ? ledger.summary() : { rolling24h: { committed: 0, pending: 0, total: 0 }, activePendingCount: 0, merchants: [] }),
          });
        }

        const sanitizeTicketForCaller = (t) => {
          if (!t || typeof t !== "object") return t;
          const isHumanCaller = !isUntrustedMcpCaller(req) && (cookieOk || isStrictlyLoopbackRequest(req));
          if (isHumanCaller) return t;
          const { approvalNonce: _nonce, tabWsUrl: _ws, ...safe } = t;
          return safe;
        };

        if (req.method === "GET" && pathname === "/api/status") {
          const isLight = url.searchParams.get("light") === "1";
          const tickets = activeHandoffQueue.listTickets({ light: isLight }).map(sanitizeTicketForCaller);
          if (isLight) {
            return sendJson(res, 200, {
              ok: true,
              runs: orchestrator.listRuns(),
              handoffs: tickets,
              firewall: buildFirewallSummary(),
            });
          }
          const cdp = await chromeCdpNode.probe();
          return sendJson(res, 200, {
            ok: true,
            host: safeHost,
            meshNodeId: process.env.OPENTIARA_MESH_NODE_ID || null,
            cdp,
            extensionBridge: activeExtensionBridge
              ? activeExtensionBridge.status()
              : { connected: false, extensionId: null, connectedAt: null, pendingCommands: 0 },
            e2e: {
              ...e2eKeypair.publicInfo(),
              requireE2e: Boolean(requireE2e),
            },
            webPush: {
              enabled: Boolean(activeWebPushChannel),
              subscriptionCount: activeWebPushChannel ? activeWebPushChannel.count() : 0,
            },
            registeredDevices: deviceKeyRegistry.count(),
            persistentSessions: sessionStore.size(),
            workflows: orchestrator.listWorkflows(),
            runs: orchestrator.listRuns(),
            handoffs: tickets,
            firewall: buildFirewallSummary(),
          });
        }

        if (req.method === "GET" && pathname === "/api/firewall/events") {
          const limit = Number(url.searchParams.get("limit") || 50);
          return sendJson(res, 200, {
            events: activeHandoffQueue.listFirewallEvents({ limit }),
          });
        }

        if (req.method === "POST" && pathname === "/api/firewall/events") {
          const body = await readJsonBody(req, apiBodyOpts);
          const event = activeHandoffQueue.recordFirewallEvent(body);
          return sendJson(res, 201, { ok: true, event });
        }

        if (req.method === "POST" && pathname === "/api/firewall/allow") {
          if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
            return sendJson(res, 403, {
              error: "Firewall policy mutation requires an authenticated human session or direct loopback operator.",
              code: "HUMAN_SESSION_REQUIRED",
            });
          }
          const body = await readJsonBody(req, apiBodyOpts);
          const patch = { filePath: resolvedPolicyPath };
          if (typeof body.enabled === "boolean") {
            patch.enabled = body.enabled;
          }
          if (body.mode !== undefined && body.mode !== null && body.mode !== "") {
            patch.mode = String(body.mode);
          }
          if (body.kind && body.value) {
            const k = String(body.kind).trim().toLowerCase();
            const v = String(body.value).trim();
            if (!["path", "domain", "tool"].includes(k)) {
              return sendJson(res, 400, { error: `Invalid allowlist kind "${k}". Use path, domain, or tool.` });
            }
            if (k === "tool" && !body.remove && isCoreBuiltinTool(v)) {
              return sendJson(res, 400, {
                error: `Core built-in tool "${v}" cannot be allowlisted because it disables firewall inspection for every call. Allowlist a specific path, domain, or individual MCP tool instead.`,
                code: "CORE_TOOL_NOT_ALLOWLISTABLE",
              });
            }
            if (body.remove) {
              if (k === "path") patch.removePath = v;
              else if (k === "domain") patch.removeDomain = v;
              else patch.removeTool = v;
            } else {
              if (k === "path") patch.addPath = v;
              else if (k === "domain") patch.addDomain = v;
              else patch.addTool = v;
            }
          }
          const updated = updatePolicyFirewall(patch);
          const reloadedPolicy = parsePolicyFile(resolvedPolicyPath);
          activeHandoffQueue.setPolicy?.(reloadedPolicy);
          broadcastSse("firewall_policy", { firewall: updated.firewall });
          return sendJson(res, 200, {
            ok: true,
            format: updated.format,
            firewall: updated.firewall,
          });
        }

        if (req.method === "GET" && pathname === "/api/firewall/scenarios") {
          return sendJson(res, 200, { ok: true, scenarios: SIMULATION_SCENARIOS });
        }

        if (req.method === "POST" && pathname === "/api/firewall/simulate") {
          const body = await readJsonBody(req, apiBodyOpts);
          const scenarioId = String(body.scenarioId || "all");
          const results = runFirewallSimulation(scenarioId, {
            handoffQueue: activeHandoffQueue,
          });
          return sendJson(res, 200, { ok: true, results });
        }

        if (req.method === "POST" && pathname === "/api/firewall/test-payload") {
          const body = await readJsonBody(req, apiBodyOpts);
          const result = inspectCustomPayload({
            mode: body.mode || "input",
            toolName: body.toolName || "Bash",
            payload: body.payload || "",
            mcpServer: body.mcpServer || "custom-mcp",
          });
          if (body.record && result.blocked) {
            activeHandoffQueue.recordFirewallEvent({
              agent: "redteam-lab",
              toolName: body.toolName || "Bash",
              decision: result.decision === "require_approval" ? "require_approval" : "block",
              severity: "critical",
              category: result.category || (result.mode === "output" ? "secret_dlp" : "policy"),
              ruleId: result.ruleId || "FW-000",
              reason: result.reason,
              targetSummary: String(body.payload || "").slice(0, 100),
              attribution: { sourceType: "lab", label: result.source || "redteam-lab", file: null, line: null, snippet: null, server: null, tool: null },
              latencyMs: result.latencyMs,
            });
          }
          return sendJson(res, 200, { ok: true, result });
        }

        if (req.method === "GET" && pathname === "/api/events") {
          applySecurityHeaders(res);
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-store, no-transform",
            Connection: "keep-alive",
            "X-Accel-Buffering": "no",
          });
          res.flushHeaders?.();
          const snapshot = {
            workflows: orchestrator.listWorkflows(),
            runs: orchestrator.listRuns(),
            handoffs: activeHandoffQueue.listTickets(),
            firewallEvents: activeHandoffQueue.listFirewallEvents({ limit: 25 }),
            firewall: buildFirewallSummary(),
          };
          res.write(`retry: 2000\n\nevent: snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`);
          sseClients.add(res);

          const heartbeat = setInterval(() => {
            if (!res.writableEnded) {
              res.write(`event: ping\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`);
            }
          }, 10_000);
          heartbeat.unref?.();

          req.on("close", () => {
            clearInterval(heartbeat);
            sseClients.delete(res);
          });
          return;
        }

        if (req.method === "POST" && pathname === "/api/runs") {
          const body = await readJsonBody(req, apiBodyOpts);
          const run = await orchestrator.startRun(body.workflowId, {
            mode: body.mode,
            tabWsUrl: body.tabWsUrl || null,
          });
          return sendJson(res, 201, { run });
        }

        if (req.method === "POST" && pathname === "/api/kill-all") {
          const stoppedIds = orchestrator.killAll();
          const stoppedHandoffIds = activeHandoffQueue.killAll();
          return sendJson(res, 200, { ok: true, stoppedIds, stoppedHandoffIds });
        }

        if (req.method === "POST" && pathname === "/api/otp/webhook") {
          const body = await readJsonBody(req, apiBodyOpts);
          const receipt = await vault.deliverWebhook({
            runId: body.runId,
            origin: body.origin,
            message: body.message,
            source: body.source || "webhook",
          });
          return sendJson(res, 200, receipt);
        }

        if (req.method === "GET" && pathname === "/api/audit") {
          const auditLog = activeHandoffQueue.getAuditLog();
          const limit = Number(url.searchParams.get("limit") || 100);
          return sendJson(res, 200, {
            ok: true,
            verification: auditLog.verify(),
            entries: auditLog.list({ limit }),
          });
        }

        if (req.method === "GET" && pathname === "/api/audit/head") {
          const auditLog = activeHandoffQueue.getAuditLog();
          return sendJson(res, 200, {
            ok: true,
            protocol: AUDIT_ANCHOR_PROTOCOL,
            head: auditLog.getHead(),
            latestAnchor: activeAuditAnchorManager.getLatest(),
          });
        }

        if (req.method === "POST" && pathname === "/api/audit/anchor") {
          const body = await readJsonBody(req, apiBodyOpts);
          const auditLog = activeHandoffQueue.getAuditLog();
          const hasCosig = Boolean(body.signature || body.deviceSignature);
          if (hasCosig) {
            const seq = Number(body.seq);
            const entry = auditLog.getEntryBySeq(seq);
            if (!entry) {
              throw new SecurityInvariantError(`Audit entry seq ${seq} not found.`, {
                code: "AUDIT_SEQ_NOT_FOUND",
                statusCode: 404,
              });
            }
            const headHash = String(body.headHash || "").trim();
            if (headHash !== entry.hash) {
              throw new SecurityInvariantError("Provided headHash does not match local audit entry hash.", {
                code: "ANCHOR_HASH_MISMATCH",
                statusCode: 409,
              });
            }
            const deviceId = String(body.deviceId || body.deviceKeyId || req.headers["x-tiara-key-id"] || "").trim();
            const registeredSpki = deviceId ? deviceKeyRegistry.getPublicKeySpki(deviceId) : null;
            const resolvedSpki = registeredSpki || null;
            if (!resolvedSpki) {
              throw new SecurityInvariantError("Unknown or unregistered device signing keyId for audit anchoring.", {
                code: "UNKNOWN_DEVICE_KEY",
                statusCode: 403,
              });
            }
            const anchor = await activeAuditAnchorManager.recordCosignedAnchor({
              seq,
              headHash,
              anchoredAt: body.anchoredAt,
              deviceId,
              publicKeySpki: resolvedSpki,
              signature: body.signature || body.deviceSignature,
              hubId: body.hubId,
            });
            return sendJson(res, 200, { ok: true, anchor });
          }

          const head = auditLog.getHead();
          const anchor = await activeAuditAnchorManager.anchorHead(head, {
            reason: String(body.reason || "manual"),
          });
          return sendJson(res, 200, { ok: true, anchor });
        }

        if (req.method === "GET" && pathname === "/api/privacy/receipt") {
          const sinceRaw = url.searchParams.get("since") || "24h";
          let window;
          try {
            window = parseSinceWindow(sinceRaw);
          } catch {
            window = parseSinceWindow("24h");
          }
          const privacyLogPath = resolvePrivacyLogPath();
          const events = readPrivacyEvents({ logPath: privacyLogPath, since: window.since, limit: 5000 });
          const auditLog = activeHandoffQueue.getAuditLog();
          const receipt = buildPrivacyReceipt({
            events,
            auditEntries: auditLog.list({ limit: 2000 }),
            since: window.since,
            sinceLabel: window.label,
          });
          return sendJson(res, 200, {
            ok: true,
            receipt,
            text: formatPrivacyReceipt(receipt, { color: false }),
          });
        }

        if (req.method === "GET" && pathname === "/api/receipts") {
          const limit = Number(url.searchParams.get("limit") || 50);
          return sendJson(res, 200, {
            ok: true,
            receipts: activeHandoffQueue.listReceipts({ limit }),
          });
        }

        // HHP v1.0 Multi-Agent Handoff routes
        if (req.method === "GET" && pathname === "/api/handoffs") {
          return sendJson(res, 200, {
            handoffs: activeHandoffQueue.listTickets().map(sanitizeTicketForCaller),
          });
        }

        if (req.method === "POST" && pathname === "/api/handoffs") {
          const body = await readJsonBody(req, apiBodyOpts);
          let created;
          if (body.kind === "blind_otp") {
            created = await activeHandoffQueue.requestBlindOtp({
              agent: body.agent,
              origin: body.origin,
              selector: body.selector,
              tabUrl: body.tabUrl || body.tab_url,
              serviceHint: body.serviceHint || body.service_hint,
              autoSubmit: Boolean(body.autoSubmit ?? body.auto_submit),
              timeoutSec: body.timeoutSec || body.timeout_sec,
            });
          } else if (body.kind === "blind_fill") {
            created = await activeHandoffQueue.requestBlindFill({
              agent: body.agent,
              origin: body.origin,
              vaultRef: body.vaultRef || body.vault_ref,
              selector: body.selector,
              tabUrl: body.tabUrl || body.tab_url,
              autoSubmit: Boolean(body.autoSubmit ?? body.auto_submit),
              timeoutSec: body.timeoutSec || body.timeout_sec,
            });
          } else if (body.kind === "blind_totp") {
            created = await activeHandoffQueue.requestBlindTotp({
              agent: body.agent,
              origin: body.origin,
              vaultRef: body.vaultRef || body.vault_ref,
              selector: body.selector,
              tabUrl: body.tabUrl || body.tab_url,
              requireApproval: Boolean(body.requireApproval ?? body.require_approval) ? true : undefined,
              autoSubmit: Boolean(body.autoSubmit ?? body.auto_submit),
              timeoutSec: body.timeoutSec || body.timeout_sec,
            });
          } else if (body.kind === "approval") {
            created = await activeHandoffQueue.requestApproval({
              agent: body.agent,
              action: body.action,
              summary: body.summary,
              origin: body.origin,
              riskLevel: body.riskLevel || body.risk_level,
              boundParams: body.boundParams ?? body.bound_params ?? null,
              idempotencyKey: body.idempotencyKey ?? body.idempotency_key ?? null,
              tabUrl: body.tabUrl || body.tab_url,
              timeoutSec: body.timeoutSec || body.timeout_sec,
            });
          } else if (body.kind === "takeover") {
            created = await activeHandoffQueue.requestTakeover({
              agent: body.agent,
              reason: body.reason,
              tabUrl: body.tabUrl || body.tab_url,
              maxDurationSec: body.maxDurationSec || body.max_duration_sec,
            });
          } else {
            return sendJson(res, 400, {
              error: `Unsupported handoff kind: ${body.kind}`,
              code: "INVALID_HANDOFF_KIND",
            });
          }

          if (body.wait === true) {
            const result = await created.wait();
            return sendJson(res, 200, {
              ticket: activeHandoffQueue.getTicket(created.ticket.id),
              result,
            });
          }
          return sendJson(res, 201, { ticket: created.ticket });
        }

        const handoffMatch = pathname.match(
          /^\/api\/handoffs\/([^/]+)(?:\/(receipt|frame|stream|approve|reject|kill|verify-execution|outcome|takeover\/action|takeover\/handback))?$/,
        );
        if (handoffMatch) {
          const ticketId = decodeURIComponent(handoffMatch[1]);
          const action = handoffMatch[2] || null;

          if (action === "receipt" && req.method === "GET") {
            const receipt = activeHandoffQueue.getTicketReceipt(ticketId);
            if (!receipt) {
              return sendJson(res, 404, { error: "Handoff receipt not found" });
            }
            return sendJson(res, 200, { ok: true, receipt });
          }

          if (action === "frame" && req.method === "GET") {
            const frame = activeHandoffQueue.getTicketFrameBinary(ticketId);
            if (!frame) return sendJson(res, 404, { error: "Handoff frame not found" });
            applySecurityHeaders(res);
            res.writeHead(200, {
              "Content-Type": frame.contentType,
              "Content-Length": frame.buffer.length,
              "Cache-Control": "no-store",
            });
            res.end(frame.buffer);
            return;
          }

          if (action === "stream" && req.method === "GET") {
            const initialTicket = activeHandoffQueue.getTicket(ticketId);
            if (!initialTicket) {
              return sendJson(res, 404, { error: "Handoff ticket not found" });
            }
            if (activeFrameStreams.size >= MAX_FRAME_STREAMS) {
              return sendJson(res, 429, {
                error: "Too many concurrent frame streams.",
                code: "STREAM_LIMIT_REACHED",
              });
            }

            const targetFps = Math.max(1, Math.min(15, Math.round(Number(url.searchParams.get("fps")) || 12)));
            const initialQuality = Math.max(30, Math.min(90, Math.round(Number(url.searchParams.get("quality")) || 62)));
            const maxFramesParam = url.searchParams.get("maxFrames");
            const maxFrames =
              maxFramesParam !== null && Number.isFinite(Number(maxFramesParam)) && Number(maxFramesParam) >= 1
                ? Math.floor(Number(maxFramesParam))
                : Infinity;
            const targetIntervalMs = Math.round(1000 / targetFps);
            const boundary = "tiaraframe";

            applySecurityHeaders(res);
            res.writeHead(200, {
              "Content-Type": `multipart/x-mixed-replace; boundary=${boundary}`,
              "Cache-Control": "no-store, no-transform",
              Pragma: "no-cache",
              "X-Accel-Buffering": "no",
              Connection: "keep-alive",
            });
            res.flushHeaders?.();

            let closed = false;
            let seq = 0;
            let currentQuality = initialQuality;
            let effectiveIntervalMs = targetIntervalMs;
            let wakeTimer = null;
            let wakeResolve = null;

            const wakeNow = () => {
              if (wakeTimer) {
                clearTimeout(wakeTimer);
                wakeTimer = null;
              }
              if (wakeResolve) {
                const fn = wakeResolve;
                wakeResolve = null;
                fn();
              }
            };

            const onFrameEvent = (ev) => {
              if (ev?.detail?.ticketId === ticketId) {
                wakeNow();
              }
            };
            const onTicketUpdate = (ev) => {
              const t = ev?.detail;
              if (t?.id === ticketId && t.status !== "LIVE_TAKEOVER") {
                wakeNow();
              }
            };

            const streamHandle = {
              close() {
                if (closed) return;
                closed = true;
                activeHandoffQueue.removeEventListener("frame", onFrameEvent);
                activeHandoffQueue.removeEventListener("update", onTicketUpdate);
                wakeNow();
                activeFrameStreams.delete(streamHandle);
                try {
                  res.end();
                } catch {
                  // ignore socket close errors
                }
              },
            };

            activeFrameStreams.add(streamHandle);
            activeHandoffQueue.addEventListener("frame", onFrameEvent);
            activeHandoffQueue.addEventListener("update", onTicketUpdate);
            req.on("close", () => streamHandle.close());
            res.on("close", () => streamHandle.close());

            const waitInterval = (ms) =>
              new Promise((resolve) => {
                if (closed) {
                  resolve();
                  return;
                }
                wakeResolve = resolve;
                wakeTimer = setTimeout(() => {
                  wakeTimer = null;
                  if (wakeResolve === resolve) wakeResolve = null;
                  resolve();
                }, ms);
                wakeTimer.unref?.();
              });

            const writeDrainSafe = async (chunk) => {
              if (closed || res.writableEnded || res.destroyed) return false;
              const ok = res.write(chunk);
              if (ok) return true;
              await new Promise((resolve) => {
                const onDone = () => {
                  res.removeListener("drain", onDone);
                  res.removeListener("close", onDone);
                  resolve();
                };
                res.once("drain", onDone);
                res.once("close", onDone);
              });
              return false;
            };

            (async () => {
              try {
                while (!closed && seq < maxFrames) {
                  const currentTicket = activeHandoffQueue.getTicket(ticketId);
                  if (!currentTicket) break;
                  const startedAt = Date.now();
                  const frame = await activeHandoffQueue.captureTicketFrameBinary(ticketId, {
                    quality: currentQuality,
                  });
                  if (closed) break;
                  if (frame && frame.buffer.length > 0) {
                    seq += 1;
                    const effectiveFps = Math.max(1, Math.min(15, Math.round(1000 / Math.max(1, effectiveIntervalMs))));
                    const header = Buffer.from(
                      `--${boundary}\r\n` +
                        `Content-Type: ${frame.contentType}\r\n` +
                        `Content-Length: ${frame.buffer.length}\r\n` +
                        `X-Tiara-Frame-Seq: ${seq}\r\n` +
                        `X-Tiara-Fps: ${effectiveFps}\r\n` +
                        `X-Tiara-Quality: ${currentQuality}\r\n\r\n`,
                      "utf8",
                    );
                    const noBackpressure = await writeDrainSafe(
                      Buffer.concat([header, frame.buffer, Buffer.from("\r\n", "utf8")]),
                    );
                    const elapsed = Date.now() - startedAt;
                    if (!noBackpressure) {
                      currentQuality = Math.max(32, currentQuality - 10);
                      effectiveIntervalMs = Math.min(500, Math.round(effectiveIntervalMs * 1.4));
                    } else if (elapsed < targetIntervalMs * 0.6) {
                      currentQuality = Math.min(initialQuality, currentQuality + 4);
                      effectiveIntervalMs = Math.max(targetIntervalMs, Math.round(effectiveIntervalMs * 0.8));
                    }
                  }
                  if (currentTicket.status !== "LIVE_TAKEOVER") break;
                  if (seq >= maxFrames) break;
                  await waitInterval(effectiveIntervalMs);
                }
              } finally {
                streamHandle.close();
              }
            })();
            return;
          }

          if (!action && req.method === "GET") {
            const ticket = activeHandoffQueue.getTicket(ticketId);
            if (!ticket) return sendJson(res, 404, { error: "Handoff ticket not found" });
            return sendJson(res, 200, { ticket: sanitizeTicketForCaller(ticket) });
          }
          if (action === "approve" && req.method === "POST") {
            if (isUntrustedMcpCaller(req)) {
              return sendJson(res, 403, {
                error: "MCP agent callers cannot self-approve PAUSED_FOR_HUMAN tickets.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const body = await readJsonBody(req, apiBodyOpts);
            const existingTicket = activeHandoffQueue.getTicket(ticketId);
            if (!existingTicket) {
              return sendJson(res, 404, { error: "Handoff ticket not found" });
            }
            const deviceKeyId = body.deviceKeyId || req.headers["x-tiara-key-id"] || "";
            const deviceSignature = body.deviceSignature || req.headers["x-tiara-device-sig"] || "";
            const signedNonce = body.signedNonce || "";
            const hasSig = Boolean(deviceKeyId || deviceSignature);
            const mustSign =
              Boolean(requireDeviceSignature) ||
              (Boolean(enforceSignedCritical) &&
                deviceKeyRegistry.count() > 0 &&
                existingTicket.riskLevel === "critical");

            let attestation = null;
            if (hasSig) {
              attestation = deviceKeyRegistry.verifyApproval({
                ticket: existingTicket,
                deviceKeyId,
                deviceSignature,
                signedNonce,
              });
            } else if (mustSign) {
              throw new SecurityInvariantError(
                "Hardware/device ECDSA P-256 signature is required to approve this ticket.",
                { code: "DEVICE_SIGNATURE_REQUIRED", statusCode: 403 },
              );
            }

            if (!cookieOk && !isStrictlyLoopbackRequest(req) && !attestation?.verified) {
              return sendJson(res, 403, {
                error: "Remote approval requires an authenticated human session or hardware device signature.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }

            const sessionHashPrefix = cookieOk
              ? crypto
                  .createHash("sha256")
                  .update(String(extractSessionCookie(req) || ""), "utf8")
                  .digest("hex")
                  .slice(0, 12)
              : null;
            const trustedTsLogin =
              trustProxyHeaders === "tailscale"
                ? String(req.headers["tailscale-user-login"] || "").trim()
                : "";
            const approverId =
              (attestation?.verified && attestation.keyId ? `device:${attestation.keyId}` : null) ||
              (trustedTsLogin ? `tailscale:${trustedTsLogin}` : null) ||
              (sessionHashPrefix ? `session:${sessionHashPrefix}` : "bearer-operator");

            const ticket = await activeHandoffQueue.approve(ticketId, {
              note: body.note,
              attestation,
              approverId,
              elicitationContent: body.elicitationContent ?? body.elicitation_content ?? null,
            });
            if (activeAuditAnchorManager.mode === "per-approval") {
              void activeAuditAnchorManager
                .anchorHead(activeHandoffQueue.getAuditLog().getHead(), { reason: "approval" })
                .catch(() => {});
            }
            return sendJson(res, 200, { ticket });
          }
          if (action === "reject" && req.method === "POST") {
            if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
              return sendJson(res, 403, {
                error: "Human session or direct loopback operator is required to reject tickets.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const body = await readJsonBody(req, apiBodyOpts);
            const ticket = activeHandoffQueue.reject(ticketId, { note: body.note });
            return sendJson(res, 200, { ticket });
          }
          if (action === "takeover/action" && req.method === "POST") {
            if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
              return sendJson(res, 403, {
                error: "Human session or direct loopback operator is required for live takeover actions.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const body = await readJsonBody(req, apiBodyOpts);
            const ticket = await activeHandoffQueue.handleTakeoverAction(ticketId, body);
            return sendJson(res, 200, { ticket });
          }
          if (action === "takeover/handback" && req.method === "POST") {
            if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
              return sendJson(res, 403, {
                error: "Human session or direct loopback operator is required for takeover handback.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const body = await readJsonBody(req, apiBodyOpts);
            const ticket = await activeHandoffQueue.handBack(ticketId, { note: body.note });
            return sendJson(res, 200, { ticket });
          }
          if (action === "kill" && req.method === "POST") {
            const ticket = activeHandoffQueue.killTicket(ticketId);
            return sendJson(res, 200, { ticket });
          }
          if (action === "verify-execution" && req.method === "POST") {
            const body = await readJsonBody(req, apiBodyOpts);
            const receipt = await activeHandoffQueue.verifyApprovedExecution(ticketId, {
              action: body.action,
              origin: body.origin,
              params: body.params,
              idempotencyKey: body.idempotencyKey ?? body.idempotency_key ?? null,
              leaseSec: body.leaseSec ?? body.lease_sec,
              domTotalSelector: body.domTotalSelector ?? body.dom_total_selector ?? null,
              domTotalTolerance: body.domTotalTolerance ?? body.dom_total_tolerance ?? 0,
            });
            return sendJson(res, 200, receipt);
          }
          if (action === "outcome" && req.method === "POST") {
            const body = await readJsonBody(req, apiBodyOpts);
            let trustedReconciler = false;
            let resolvedReconciledBy = null;
            if (cookieOk) {
              trustedReconciler = true;
              resolvedReconciledBy = String(body.reconciledBy ?? body.reconciled_by ?? "pocket_tap");
            } else {
              const deviceKeyId = body.deviceKeyId || req.headers["x-tiara-key-id"] || "";
              const deviceSignature = body.deviceSignature || req.headers["x-tiara-device-sig"] || "";
              const signedNonce = body.signedNonce || "";
              if (deviceKeyId && deviceSignature) {
                const existingTicket = activeHandoffQueue.getTicket(ticketId);
                if (existingTicket) {
                  const attestation = deviceKeyRegistry.verifyApproval({
                    ticket: existingTicket,
                    deviceKeyId,
                    deviceSignature,
                    signedNonce,
                  });
                  if (attestation?.verified) {
                    trustedReconciler = true;
                    resolvedReconciledBy = `device:${attestation.keyId}`;
                  }
                }
              }
            }
            const outcome = activeHandoffQueue.recordExecutionOutcome(ticketId, {
              status: body.status,
              idempotencyKey: body.idempotencyKey ?? body.idempotency_key ?? null,
              externalRef: body.externalRef ?? body.external_ref ?? "",
              summary: body.summary || "",
              reconciledBy: resolvedReconciledBy,
              trustedReconciler,
            });
            return sendJson(res, 200, outcome);
          }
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
            if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
              return sendJson(res, 403, {
                error: "Human session or direct loopback operator is required to approve runs.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const run = orchestrator.approveHitl(runId);
            return sendJson(res, 200, { run });
          }
          if (action === "reject" && req.method === "POST") {
            if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
              return sendJson(res, 403, {
                error: "Human session or direct loopback operator is required to reject runs.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const run = orchestrator.rejectHitl(runId);
            return sendJson(res, 200, { run });
          }
          if (action === "takeover/click" && req.method === "POST") {
            if (isUntrustedMcpCaller(req) || (!cookieOk && !isStrictlyLoopbackRequest(req))) {
              return sendJson(res, 403, {
                error: "Human session or direct loopback operator is required for takeover clicks.",
                code: "HUMAN_SESSION_REQUIRED",
              });
            }
            const body = await readJsonBody(req, apiBodyOpts);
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
          ...(err.details ? { details: err.details } : {}),
        });
      }
      return sendJson(res, 500, { error: "Internal server error" });
    }
  });

  return {
    server,
    token,
    host: safeHost,
    handoffQueue: activeHandoffQueue,
    cloakVault: activeCloakVault,
    e2ePublicInfo: e2eKeypair.publicInfo(),
    mintOneTimePairingCode,
    mintLocalBootstrapUrl,
    sessionCount() {
      return sessionStore.size();
    },
    setNtfyChannel(channel) {
      activeNtfyChannel = channel || null;
    },
    setWebPushChannel(channel) {
      activeWebPushChannel = channel || null;
    },
    setSlackChannel(channel) {
      activeSlackChannel = channel || null;
    },
    setDiscordChannel(channel) {
      activeDiscordChannel = channel || null;
    },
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
      e2eKeypair.zeroize();
      activeCloakVault.clear();
      activeExtensionBridge?.close?.();
      chromeCdpNode?.close?.();
      orchestrator.removeEventListener("update", handleRunUpdate);
      activeHandoffQueue.removeEventListener("update", handleHandoffUpdate);
      activeHandoffQueue.removeEventListener("firewall", handleFirewallEvent);
      orchestrator.killAll();
      activeHandoffQueue.killAll();
      for (const streamHandle of Array.from(activeFrameStreams)) {
        streamHandle.close();
      }
      activeFrameStreams.clear();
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
