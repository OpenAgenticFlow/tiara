/** `opentiara mcp` — MCP stdio bridge that boots the local Hub on demand. */
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { DEFAULT_SESSION_STORE_PATH, loadConfig } from "../../core/config.mjs";
import { createMcpBridge } from "../../mcp/stdio.mjs";
import { sanitizeCdpTabForLlm } from "../../core/policy.mjs";
import { runWithClientUrlElicitation } from "../../mcp/elicitation.mjs";
import { DEFAULT_RUNTIME_PATH, probeRunningHub } from "../shared.mjs";
import { bootHub } from "../hub.mjs";

export async function cmdMcp(opts) {
  // CRITICAL: In MCP stdio mode, stdout is strictly reserved for JSON-RPC 2.0.
  const runtimePath = DEFAULT_RUNTIME_PATH;
  const existing = await probeRunningHub(runtimePath);

  let ownedHub = null;
  let baseUrl;
  let token;

  if (existing) {
    baseUrl = existing.baseUrl;
    token = existing.token;
    console.error(`[opentiara-mcp] Attached to running Hub at ${baseUrl}`);
  } else {
    const saved = loadConfig();
    const ephemeral = Boolean(opts.ephemeral || process.env.OPENTIARA_NO_RUNTIME_FILE === "1");
    const requestedPort = Number(
      opts.port ?? process.env.OPENTIARA_PORT ?? (ephemeral ? 0 : saved.port ?? 7742),
    );
    const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || saved.cdpUrl || "http://127.0.0.1:9222");
    const tunnelVal =
      opts.tunnel === "none"
        ? null
        : typeof opts.tunnel === "string"
        ? opts.tunnel
        : !ephemeral && saved.tunnel && saved.tunnel !== "none"
        ? saved.tunnel
        : null;
    const persistentPair = !ephemeral && Boolean(
      opts["persistent-pair"] || process.env.OPENTIARA_PERSISTENT_PAIR === "1" || saved.persistentPair,
    );
    const hasSavedPair =
      persistentPair &&
      (fs.existsSync(DEFAULT_SESSION_STORE_PATH) ||
        fs.existsSync(path.join(path.dirname(runtimePath), "push-subscriptions.json")));

    const commonOpts = {
      host: "127.0.0.1",
      cdpUrl,
      autoConnect: Boolean(opts["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1" || saved.autoConnect),
      launchChrome: Boolean(opts["launch-chrome"]),
      cdpProxyPort: opts["cdp-proxy-port"] !== undefined ? Number(opts["cdp-proxy-port"]) : undefined,
      tunnel: tunnelVal,
      imessageOtp: Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1" || saved.imessageOtp),
      requireE2e:
        opts["no-require-e2e"]
          ? false
          : opts["require-e2e"] !== undefined
          ? Boolean(opts["require-e2e"])
          : undefined,
      persistentPair,
      persistRuntime: !ephemeral,
      runtimePath,
      showQr: !opts["no-qr"] && !hasSavedPair,
      log: (...msg) => console.error(...msg),
    };

    try {
      ownedHub = await bootHub({ ...commonOpts, port: requestedPort });
      baseUrl = ownedHub.localBaseUrl;
      token = ownedHub.token;
    } catch (err) {
      if (err?.code === "EADDRINUSE") {
        const raced = await probeRunningHub(runtimePath);
        if (raced) {
          baseUrl = raced.baseUrl;
          token = raced.token;
          console.error(`[opentiara-mcp] Attached to concurrently started Hub at ${baseUrl}`);
        } else {
          ownedHub = await bootHub({ ...commonOpts, port: 0, persistRuntime: false });
          baseUrl = ownedHub.localBaseUrl;
          token = ownedHub.token;
        }
      } else {
        throw err;
      }
    }
  }

  async function callHub(method, endpoint, body = null) {
    const res = await fetch(`${baseUrl}${endpoint}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "X-OpenVeto-Caller": "mcp-bridge",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code || "HUB_ERROR";
      throw err;
    }
    return data;
  }

  const elicitationInterop = Boolean(
    opts["elicitation-interop"] || process.env.OPENTIARA_ELICITATION_INTEROP === "1",
  );

  const bridge = createMcpBridge({
    serverVersion: "1.1.0",
    executeTool: async (rawName, args, context) => {
      const name = String(rawName || "").replace(/^tiara_/, "veto_");
      if (name === "veto_status") {
        const status = await callHub("GET", "/api/status");
        return {
          ok: status.ok,
          cdpConnected: Boolean(status.cdp?.connected),
          cdpTabs: (status.cdp?.tabs || []).map((t) => sanitizeCdpTabForLlm(t)),
          activeHandoffs: (status.handoffs || []).map((h) => ({
            id: h.id,
            kind: h.kind,
            agent: h.agent,
            status: h.status,
            origin: h.origin,
          })),
        };
      }

      if (name === "veto_verify_execution") {
        const tid = args.ticketId || args.ticket_id;
        return callHub("POST", `/api/handoffs/${encodeURIComponent(tid)}/verify-execution`, {
          action: args.action,
          origin: args.origin,
          params: args.params,
          idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
          leaseSec: args.leaseSec ?? args.lease_sec,
          domTotalSelector: args.domTotalSelector ?? args.dom_total_selector ?? null,
          domTotalTolerance: args.domTotalTolerance ?? args.dom_total_tolerance ?? 0,
        });
      }

      if (name === "veto_record_outcome") {
        const tid = args.ticketId || args.ticket_id;
        return callHub("POST", `/api/handoffs/${encodeURIComponent(tid)}/outcome`, {
          status: args.status,
          idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
          externalRef: args.externalRef ?? args.external_ref ?? "",
          summary: args.summary || "",
        });
      }

      const kindMap = {
        veto_request_blind_otp: "blind_otp",
        veto_request_blind_fill: "blind_fill",
        veto_request_blind_totp: "blind_totp",
        veto_request_approval: "approval",
        veto_request_takeover: "takeover",
      };
      const kind = kindMap[name];
      if (
        elicitationInterop &&
        context?.supportsUrlElicitation &&
        (kind === "approval" || kind === "takeover")
      ) {
        const created = await callHub("POST", "/api/handoffs", { kind, wait: false, ...args });
        const ticket = created.ticket;
        const terminalStatuses = new Set(["APPROVED", "REJECTED", "HANDED_BACK", "EXPIRED", "KILLED", "FAILED", "COMPLETED"]);
        return runWithClientUrlElicitation({
          ticket,
          publicUrl: baseUrl,
          requestUrlElicitation: context.requestUrlElicitation,
          sendElicitationComplete: context.sendElicitationComplete,
          onClientDeclineOrCancel: async (action) => {
            try {
              const endpoint =
                kind === "approval" && action === "decline"
                  ? `/api/handoffs/${encodeURIComponent(ticket.id)}/reject`
                  : `/api/handoffs/${encodeURIComponent(ticket.id)}/kill`;
              await callHub("POST", endpoint, { note: `Desktop MCP elicitation ${action}` });
            } catch {
              // Ignore if ticket already resolved on phone
            }
          },
          waitTicket: async () => {
            while (true) {
              const cur = await callHub("GET", `/api/handoffs/${encodeURIComponent(ticket.id)}`);
              const t = cur.ticket;
              if (t && terminalStatuses.has(t.status)) {
                if (kind === "approval") {
                  return {
                    decision: t.decision || t.status.toLowerCase(),
                    ticketId: t.id,
                    action: t.action,
                    approvalDigest: t.approvalDigest || null,
                    signedBy: t.signedBy || null,
                    note: t.note || "",
                  };
                }
                return {
                  status: t.status.toLowerCase(),
                  ticketId: t.id,
                  actionsPerformed: t.actionsPerformed || 0,
                  durationMs: t.durationMs || 0,
                  note: t.note || "",
                };
              }
              await new Promise((r) => setTimeout(r, 250));
            }
          },
        });
      }

      const payload = { kind, wait: true, ...args };
      const data = await callHub("POST", "/api/handoffs", payload);
      const res = data.result;
      if (kind === "approval" && res && typeof res === "object") {
        return {
          ...res,
          consoleUrl: baseUrl,
          openCommand: "npx -y opentiara open",
          desktopGuidance:
            "On macOS, approve or block directly in the OpenTiara desktop popup — or run `npx -y opentiara open` in Terminal to open the local Desktop Console already signed in (no mobile app required).",
        };
      }
      return res;
    },
  });

  bridge.start();

  const cleanup = async () => {
    bridge.stop();
    if (ownedHub) await ownedHub.stop();
    process.exit(0);
  };

  process.stdin.on("end", () => void cleanup());
  process.on("SIGINT", () => void cleanup());
  process.on("SIGTERM", () => void cleanup());
}

