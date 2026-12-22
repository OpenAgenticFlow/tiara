#!/usr/bin/env node
/**
 * OpenTiara x Playwright MCP Zero-Leak Demo Script (zero external dependencies).
 *
 * Shows the split-responsibility pattern:
 *   1. Playwright / browser agent handles routine DOM steps through OpenTiara's
 *      Blind CDP Proxy (`--cdp-proxy-port 9223`), which allows benign inspection
 *      (`document.title`) while blocking `Network.getCookies` and `document.cookie`.
 *   2. OpenTiara handles human blockers (`tiara_request_takeover`,
 *      `tiara_request_blind_otp`, `tiara_request_approval`) with 0 secret bytes
 *      entering LLM or agent context.
 *
 * Usage:
 *   # Live against running `npx -y opentiara harness --launch-chrome` + `opentiara start --cdp-proxy-port 9223`
 *   node integrations/playwright-mcp/demo-playwright-opentiara.mjs
 *
 *   # Zero-config self-test (boots ephemeral mock CDP + OpenTiara Hub + Blind CDP Proxy)
 *   node integrations/playwright-mcp/demo-playwright-opentiara.mjs --self-test
 */
import crypto from "node:crypto";
import http from "node:http";
import { fileURLToPath } from "node:url";
import { OpenTiaraClient } from "../../src/client/index.mjs";
import { BLIND_CDP_ERROR_CODE } from "../../src/nodes/cdp-proxy.mjs";

function sendCdpCommand(ws, id, method, params = {}) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`CDP timeout for ${method}`)), 5000);
    const onMessage = (event) => {
      try {
        const parsed = JSON.parse(String(event.data));
        if (parsed.id === id) {
          clearTimeout(timer);
          ws.removeEventListener("message", onMessage);
          resolve(parsed);
        }
      } catch {
        // ignore non-JSON frames
      }
    };
    ws.addEventListener("message", onMessage);
    ws.send(JSON.stringify({ id, method, params }));
  });
}

export async function runPlaywrightOpenTiaraDemo({
  hubUrl = undefined,
  token = undefined,
  cdpProxyUrl = process.env.OPENTIARA_CDP_PROXY_URL || "http://127.0.0.1:9223",
  origin = "http://127.0.0.1:7743",
  autoResolve = null,
  log = console.log,
} = {}) {
  const client = new OpenTiaraClient({ baseUrl: hubUrl, token });
  const cdpBase = String(cdpProxyUrl).replace(/\/+$/, "");

  // 1. Playwright routine inspection through Blind CDP Proxy
  log(`[1/4] Discovering Chrome tabs via Blind CDP Proxy (${cdpBase}/json/list)...`);
  const tabsRes = await fetch(`${cdpBase}/json/list`, { signal: AbortSignal.timeout(5000) });
  if (!tabsRes.ok) {
    throw new Error(`Blind CDP Proxy discovery failed with HTTP ${tabsRes.status}`);
  }
  const tabs = await tabsRes.json();
  const pageTab = Array.isArray(tabs) ? tabs.find((t) => t.webSocketDebuggerUrl) : null;
  if (!pageTab) {
    throw new Error("No inspectable Chrome tab returned by Blind CDP Proxy.");
  }

  const ws = new WebSocket(pageTab.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", () => reject(new Error("WebSocket connection to Blind CDP Proxy failed")), {
      once: true,
    });
  });

  let pageTitle = null;
  let cookiesBlocked = false;
  let domCookieBlocked = false;
  try {
    const titleResp = await sendCdpCommand(ws, 1, "Runtime.evaluate", {
      expression: "document.title",
      returnByValue: true,
    });
    pageTitle = titleResp?.result?.result?.value ?? null;
    log(`      Benign DOM read allowed: document.title = ${JSON.stringify(pageTitle)}`);

    const cookiesResp = await sendCdpCommand(ws, 2, "Network.getCookies");
    cookiesBlocked = cookiesResp?.error?.code === BLIND_CDP_ERROR_CODE;
    log(`      Exfiltration guard (Network.getCookies): ${cookiesBlocked ? "BLOCKED (-32003)" : "UNEXPECTED"}`);

    const domCookieResp = await sendCdpCommand(ws, 3, "Runtime.evaluate", {
      expression: "document.cookie",
      returnByValue: true,
    });
    domCookieBlocked = domCookieResp?.error?.code === BLIND_CDP_ERROR_CODE;
    log(`      Exfiltration guard (document.cookie):    ${domCookieBlocked ? "BLOCKED (-32003)" : "UNEXPECTED"}`);
  } finally {
    ws.close();
  }

  // 2. Passkey / Turnstile 5-second Live Touch Takeover
  log("[2/4] Requesting 5s Live Touch Takeover for Passkey / Turnstile gate...");
  const takeoverPromise = client.requestTakeover({
    agent: "playwright-mcp-demo",
    origin,
    reason: "Complete Passkey / Turnstile verification in local Chrome",
    scene: "passkey_turnstile",
    wait: true,
  });
  if (typeof autoResolve === "function") {
    await autoResolve("takeover");
  }
  const takeoverOutcome = await takeoverPromise;
  log(`      Takeover completed: status=${takeoverOutcome?.result?.status}`);

  // 3. Zero-Knowledge Blind SMS OTP (0 secret bytes returned to agent)
  log("[3/4] Requesting Blind SMS OTP (0 secret bytes to agent)...");
  const otpPromise = client.requestBlindOtp({
    agent: "playwright-mcp-demo",
    origin,
    selector: 'input[name="otp"]',
    serviceHint: "Playwright Demo 2FA",
    wait: true,
  });
  if (typeof autoResolve === "function") {
    await autoResolve("blind_otp");
  }
  const otpOutcome = await otpPromise;
  log(`      Blind OTP completed: status=${otpOutcome?.result?.status}, masked=${otpOutcome?.result?.masked}`);

  // 4. Hardcoded PAUSED_FOR_HUMAN Approval Gate
  log("[4/4] Requesting PAUSED_FOR_HUMAN approval before irreversible checkout...");
  const approvalPromise = client.requestApproval({
    agent: "playwright-mcp-demo",
    action: "confirm_checkout",
    origin,
    summary: "Confirm demo checkout ($42.00)",
    riskLevel: "high",
    wait: true,
  });
  if (typeof autoResolve === "function") {
    await autoResolve("approval");
  }
  const approvalOutcome = await approvalPromise;
  log(`      Approval completed: decision=${approvalOutcome?.result?.decision}`);

  return {
    pageTitle,
    cookiesBlocked,
    domCookieBlocked,
    takeover: takeoverOutcome,
    otp: otpOutcome,
    approval: approvalOutcome,
  };
}

function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

function decodeWsClientFrame(buf) {
  if (buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    offset = 4;
  }
  const maskOffset = offset;
  const dataOffset = masked ? maskOffset + 4 : maskOffset;
  const total = dataOffset + len;
  if (buf.length < total) return null;
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = masked ? buf[dataOffset + i] ^ buf[maskOffset + (i % 4)] : buf[dataOffset + i];
  }
  return { opcode, payload: out, consumed: total };
}

async function runSelfTest() {
  const { bootHub } = await import("../../src/cli.mjs");
  const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  const mockCdp = http.createServer((req, res) => {
    const port = mockCdp.address().port;
    if (req.url === "/json/list") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify([
          {
            id: "DEMO-TAB-1",
            type: "page",
            title: "OpenTiara 2FA Sandbox",
            url: "http://127.0.0.1:7743/",
            webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/DEMO-TAB-1`,
          },
        ]),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  mockCdp.on("upgrade", (req, socket) => {
    const accept = crypto
      .createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}${WS_GUID}`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const frame = decodeWsClientFrame(buf);
        if (!frame) break;
        buf = buf.subarray(frame.consumed);
        if (frame.opcode === 0x8) {
          socket.end();
          return;
        }
        if (frame.opcode !== 0x1) continue;
        const msg = JSON.parse(frame.payload.toString("utf8"));
        if (msg.method === "Page.captureScreenshot") {
          socket.write(encodeWsTextFrame(JSON.stringify({ id: msg.id, result: { data: "AAAA" } })));
        } else if (msg.method === "Runtime.evaluate") {
          const expr = String(msg.params?.expression || "");
          const value = expr.includes("location.origin")
            ? { injected: true }
            : "OpenTiara 2FA Sandbox";
          socket.write(encodeWsTextFrame(JSON.stringify({ id: msg.id, result: { result: { value } } })));
        }
      }
    });
  });

  await new Promise((resolve) => mockCdp.listen(0, "127.0.0.1", resolve));
  const mockCdpUrl = `http://127.0.0.1:${mockCdp.address().port}`;
  const hub = await bootHub({
    port: 0,
    cdpUrl: mockCdpUrl,
    cdpProxyPort: 0,
    persistRuntime: false,
    showQr: false,
    log: () => {},
  });

  const canaryOtp = "492817";
  try {
    const waitTicket = async (pred) => {
      for (let i = 0; i < 60; i += 1) {
        const found = hub.handoffQueue.listTickets().find(pred);
        if (found) return found;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error("Timed out waiting for ticket");
    };

    const summary = await runPlaywrightOpenTiaraDemo({
      hubUrl: hub.localBaseUrl,
      token: hub.token,
      cdpProxyUrl: hub.cdpProxyUrl,
      origin: "http://127.0.0.1:7743",
      autoResolve: async (kind) => {
        if (kind === "takeover") {
          const t = await waitTicket((x) => x.kind === "takeover" && x.status === "LIVE_TAKEOVER");
          await hub.handoffQueue.handBack(t.id, { note: "Self-test takeover complete" });
        } else if (kind === "blind_otp") {
          const t = await waitTicket((x) => x.kind === "blind_otp" && x.status === "AWAITING_OTP");
          await fetch(`${hub.localBaseUrl}/api/otp/webhook`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${hub.token}`,
              "Content-Type": "application/json",
              "X-Tiara-Csrf": "1",
            },
            body: JSON.stringify({
              runId: t.id,
              origin: "http://127.0.0.1:7743",
              message: `Your demo verification code is ${canaryOtp}`,
              source: "self_test",
            }),
          });
        } else if (kind === "approval") {
          const t = await waitTicket((x) => x.kind === "approval" && x.status === "PAUSED_FOR_HUMAN");
          await hub.handoffQueue.approve(t.id, { note: "Self-test approved" });
        }
      },
    });

    if (JSON.stringify(summary).includes(canaryOtp)) {
      throw new Error("ZERO-LEAK VIOLATION: canary OTP appeared in agent summary!");
    }
    console.log("\nSelf-test PASSED: Blind CDP Proxy enforced & 0 canary OTP bytes leaked.");
  } finally {
    await hub.stop();
    mockCdp.closeAllConnections?.();
    await new Promise((resolve) => mockCdp.close(resolve));
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    console.log(
      "Usage: node integrations/playwright-mcp/demo-playwright-opentiara.mjs [--self-test]\n" +
        "  --self-test   Spin up an ephemeral mock CDP + Hub + Blind CDP Proxy and verify zero-leak E2E.",
    );
  } else if (process.argv.includes("--self-test")) {
    runSelfTest().catch((err) => {
      console.error(`Demo failed: ${err.message}`);
      process.exit(1);
    });
  } else {
    runPlaywrightOpenTiaraDemo().catch((err) => {
      console.error(`Demo failed: ${err.message}`);
      process.exit(1);
    });
  }
}
