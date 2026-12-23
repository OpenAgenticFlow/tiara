import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  ChromeCdpNode,
  ExtensionBridgeNode,
  SimulatorNode,
  buildIsolatedChromeArgs,
  findAvailableLoopbackPort,
  findLocalChromeBinary,
} from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

test("#95: Web UI api() fails closed and encrypts empty-body POSTs when requireE2e is true", async () => {
  const html = fs.readFileSync(path.join(REPO_ROOT, "src/web/index.html"), "utf8");
  const fnMatch = html.match(/async function api\(url, opts = \{\}\) \{[\s\S]*?\n    \}/);
  assert.ok(fnMatch, "Expected api() function in src/web/index.html");

  const capturedEnvelopes = [];
  const makeContext = ({ state, hasCrypto = true, shouldFailEncrypt = false }) => {
    const fetchCalls = [];
    const ctx = {
      state,
      URL,
      window: {
        location: { origin: "https://tiara.example" },
        crypto: hasCrypto ? { subtle: {} } : undefined,
      },
      encryptE2eEnvelope: async (method, pathname, payloadObj) => {
        if (shouldFailEncrypt) throw new Error("subtle encrypt failed");
        capturedEnvelopes.push({ method, pathname, payloadObj });
        return { v: "tiara-e2e-v1", mock: true, payloadObj };
      },
      fetch: async (url, opts) => {
        fetchCalls.push({ url, opts });
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    };
    vm.createContext(ctx);
    vm.runInContext(fnMatch[0], ctx);
    return { ctx, fetchCalls };
  };

  // 1. Empty-body POST (approve/reject/handback) encrypts `{}` under tiara-e2e-v1
  const okRun = makeContext({ state: { e2e: { requireE2e: true, pub: "pub-key" } } });
  await okRun.ctx.api("/api/handoffs/t-1/approve", { method: "POST" });
  assert.equal(capturedEnvelopes.length, 1);
  assert.equal(capturedEnvelopes[0].method, "POST");
  assert.equal(capturedEnvelopes[0].pathname, "/api/handoffs/t-1/approve");
  assert.equal(JSON.stringify(capturedEnvelopes[0].payloadObj), "{}");
  assert.equal(okRun.fetchCalls[0].opts.headers["Content-Type"], "application/vnd.tiara.e2e+json");

  // 2. Encryption error fails closed (NEVER falls back to plaintext JSON)
  const failRun = makeContext({
    state: { e2e: { requireE2e: true, pub: "pub-key" } },
    shouldFailEncrypt: true,
  });
  await assert.rejects(
    () => failRun.ctx.api("/api/handoffs/t-1/reject", { method: "POST" }),
    /subtle encrypt failed/,
  );
  assert.equal(failRun.fetchCalls.length, 0);

  // 3. Missing WebCrypto fails closed when requireE2e is true
  const noCryptoRun = makeContext({
    state: { e2e: { requireE2e: true, pub: "pub-key" } },
    hasCrypto: false,
  });
  await assert.rejects(
    () => noCryptoRun.ctx.api("/api/handoffs/t-1/takeover/handback", { method: "POST" }),
    /WebCrypto is unavailable/,
  );
  assert.equal(noCryptoRun.fetchCalls.length, 0);
});

test("#95: Tunnel pairing rate-limit ignores spoofed proxy headers unless trusted, and retires GET /?pair=", async () => {
  const mkServer = async (trustProxyHeaders) => {
    const vault = new BlindOtpVault();
    const simulatorNode = new SimulatorNode();
    const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
    const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
    const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
    const server = createTiaraServer({
      orchestrator,
      handoffQueue,
      vault,
      chromeCdpNode,
      host: "127.0.0.1",
      port: 0,
      token: "master-token-secret-95",
      trustProxyHeaders,
    });
    const addr = await server.start();
    return { server, baseUrl: `http://${addr.host}:${addr.port}` };
  };

  // 1. Default trustProxyHeaders=false: spoofed CF-Connecting-IP / X-Forwarded-For CANNOT bypass 10-attempt limit
  const untrusted = await mkServer(false);
  try {
    const retired = await fetch(`${untrusted.baseUrl}/?pair=master-token-secret-95`, { redirect: "manual" });
    assert.equal(retired.status, 410);
    assert.equal(retired.headers.get("set-cookie"), null);

    let lastStatus = 0;
    for (let i = 0; i < 11; i += 1) {
      const res = await fetch(`${untrusted.baseUrl}/auth/pair`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": `198.51.100.${i + 1}`,
          "X-Forwarded-For": `203.0.113.${i + 1}`,
        },
        body: JSON.stringify({ token: `wrong-${i}` }),
      });
      lastStatus = res.status;
    }
    assert.equal(lastStatus, 429, "Spoofed proxy headers must not bypass rate limit when trustProxyHeaders=false");
  } finally {
    await untrusted.server.stop();
  }

  // 2. trustProxyHeaders="cloudflare": distinct CF-Connecting-IP values are bucketed separately
  const cfTrusted = await mkServer("cloudflare");
  try {
    for (let i = 0; i < 10; i += 1) {
      const res = await fetch(`${cfTrusted.baseUrl}/auth/pair`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.10",
        },
        body: JSON.stringify({ token: `wrong-${i}` }),
      });
      assert.equal(res.status, 401);
    }
    const blocked = await fetch(`${cfTrusted.baseUrl}/auth/pair`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.10",
      },
      body: JSON.stringify({ token: "wrong-again" }),
    });
    assert.equal(blocked.status, 429);

    const otherClient = await fetch(`${cfTrusted.baseUrl}/auth/pair`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.20",
      },
      body: JSON.stringify({ token: "wrong-other" }),
    });
    assert.equal(otherClient.status, 401);
  } finally {
    await cfTrusted.server.stop();
  }
});

test("#94 & #96: HandoffQueue normalizes takeover origin and MV3 background.js enforces tabId pinning + origin guard + masking", async () => {
  const extensionBridge = new ExtensionBridgeNode();
  const capturedCommands = [];
  extensionBridge.attachBridge({
    writableEnded: false,
    destroyed: false,
    on() {},
    end() {},
    write(chunk) {
      const match = String(chunk).match(/data: (.+)\n\n/);
      if (match) {
        const msg = JSON.parse(match[1]);
        capturedCommands.push(msg);
        if (msg.type === "list_tabs") {
          extensionBridge.handleReply({
            type: "list_tabs_result",
            requestId: msg.requestId,
            tabs: [{ id: 42, title: "Checkout", url: "https://shop.example/checkout/step-2?cart=1", origin: "https://shop.example" }],
          });
        } else if (msg.type === "capture_frame") {
          extensionBridge.handleReply({
            type: "capture_frame_result",
            requestId: msg.requestId,
            dataUri: "data:image/jpeg;base64,AAAA",
          });
        } else if (msg.type === "read_summary") {
          extensionBridge.handleReply({
            type: "read_summary_result",
            requestId: msg.requestId,
            title: "Checkout",
            origin: "https://shop.example",
            snippet: "Done",
          });
        }
      }
    },
  });

  const queue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" }),
    extensionBridge,
    frameIntervalMs: 0,
  });

  const { ticket } = await queue.requestTakeover({
    agent: "test",
    reason: "Turnstile check",
    tabUrl: "https://shop.example/checkout/step-2?cart=1",
  });
  // MUST store normalized bare origin (not full URL with path/query)
  assert.equal(ticket.origin, "https://shop.example");
  assert.equal(ticket.extensionTabId, 42);

  await queue.handBack(ticket.id, { note: "done" });
  const captureCmd = capturedCommands.find((c) => c.type === "capture_frame");
  const summaryCmd = capturedCommands.find((c) => c.type === "read_summary");
  assert.equal(captureCmd.origin, "https://shop.example");
  assert.equal(summaryCmd.origin, "https://shop.example");

  // Execute real extensions/chrome/background.js inside VM with mocked chrome API
  const bgSource = fs.readFileSync(path.join(REPO_ROOT, "extensions/chrome/background.js"), "utf8");
  const responses = [];
  let onMessageListener = null;
  const tabDb = {
    42: { id: 42, windowId: 1, active: false, url: "https://shop.example/checkout/step-2", title: "Pinned" },
    99: { id: 99, windowId: 1, active: true, url: "https://other.example/home", title: "Unrelated Active" },
  };
  let lastScriptTabId = null;

  const ctx = {
    URL,
    Event: class Event { constructor(t) { this.type = t; } },
    KeyboardEvent: class KeyboardEvent { constructor(t) { this.type = t; } },
    setTimeout,
    clearTimeout,
    chrome: {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        connectNative: () => ({
          onMessage: { addListener: (fn) => { onMessageListener = fn; } },
          onDisconnect: { addListener: () => {} },
          postMessage: (p) => responses.push(p),
        }),
      },
      tabs: {
        query: async () => [tabDb[99]],
        get: async (id) => tabDb[id] || null,
        captureVisibleTab: async () => "data:image/jpeg;base64,BBBB",
      },
      scripting: {
        executeScript: async ({ target, func, args }) => {
          lastScriptTabId = target.tabId;
          // Minimal DOM mock supporting queryDeep, masking & value set
          const styleMap = new Map();
          const fakeInput = {
            tagName: "INPUT",
            type: "text",
            maxLength: -1,
            value: "",
            dataset: {},
            style: { setProperty: (k, v) => styleMap.set(k, v) },
            getAttribute: () => null,
            focus() {},
            dispatchEvent() {},
          };
          const prevDoc = ctx.document;
          const prevLoc = ctx.location;
          const prevWin = ctx.window;
          ctx.location = { origin: new URL(tabDb[target.tabId].url).origin };
          ctx.document = {
            title: tabDb[target.tabId].title,
            body: { innerText: "body" },
            querySelector: (s) => (s === "#otp" ? fakeInput : null),
            querySelectorAll: () => [],
          };
          ctx.window = {
            HTMLInputElement: class HTMLInputElement {},
            HTMLTextAreaElement: class HTMLTextAreaElement {},
          };
          try {
            const result = func(...(args || []));
            return [{ result, _styleMap: styleMap, _fakeInput: fakeInput }];
          } finally {
            ctx.document = prevDoc;
            ctx.location = prevLoc;
            ctx.window = prevWin;
          }
        },
      },
    },
  };
  vm.createContext(ctx);
  vm.runInContext(bgSource, ctx);
  ctx.connectNativeHost();

  const waitResp = async (prevLen) => {
    for (let i = 0; i < 40 && responses.length <= prevLen; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    return responses.at(-1);
  };

  // capture_frame on background pinned tabId 42 fails closed with TAB_NOT_ACTIVE (does NOT capture active tab 99)
  let before = responses.length;
  onMessageListener({ type: "capture_frame", requestId: "r-cap", tabId: 42, origin: "https://shop.example" });
  assert.equal((await waitResp(before)).code, "TAB_NOT_ACTIVE");

  // read_summary with mismatched origin fails closed with DOM_ORIGIN_MISMATCH
  before = responses.length;
  onMessageListener({ type: "read_summary", requestId: "r-sum", tabId: 42, origin: "https://evil.example" });
  assert.equal((await waitResp(before)).code, "DOM_ORIGIN_MISMATCH");

  // blind_inject pins tabId 42 (not active tab 99), compares normalized origin against non-root URL
  before = responses.length;
  onMessageListener({
    type: "blind_inject",
    requestId: "r-inj",
    tabId: 42,
    origin: "https://shop.example/checkout/step-2",
    selector: "#otp",
    secret: "581024",
    maskInput: true,
    autoSubmit: false,
  });
  const injResp = await waitResp(before);
  assert.equal(lastScriptTabId, 42);
  assert.equal(injResp.injected, true);
  assert.equal(injResp.masked, true);
});

test("#96: Real Headless Chrome verifies OTP pixel masking, 6-box split fill, Shadow DOM & autoSubmit", async (t) => {
  const chromeBin = findLocalChromeBinary();
  if (!chromeBin) {
    t.skip("No local Chrome binary installed");
    return;
  }

  const pageHtml = `<!doctype html>
<html><body>
  <form id="f1">
    <input id="otp-single" type="text" inputmode="numeric" />
  </form>
  <form id="f2">
    <input class="box" maxlength="1" />
    <input class="box" maxlength="1" />
    <input class="box" maxlength="1" />
    <input class="box" maxlength="1" />
    <input class="box" maxlength="1" />
    <input class="box" maxlength="1" />
  </form>
  <div id="shadow-host"></div>
  <script>
    window.__submitted = false;
    document.getElementById("f1").addEventListener("submit", (e) => { e.preventDefault(); window.__submitted = true; });
    const host = document.getElementById("shadow-host");
    const root = host.attachShadow({ mode: "open" });
    const sInp = document.createElement("input");
    sInp.id = "shadow-otp";
    sInp.type = "text";
    root.appendChild(sInp);
  </script>
</body></html>`;

  const site = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(pageHtml);
  });
  await new Promise((resolve) => site.listen(0, "127.0.0.1", resolve));
  const siteOrigin = `http://127.0.0.1:${site.address().port}`;

  const cdpPort = await findAvailableLoopbackPort(19444, { fallbackStart: 19445 });
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-otp-mask-"));
  const chromeArgs = [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-background-networking",
    "--disable-sync",
    "--no-pings",
    "--mute-audio",
    ...buildIsolatedChromeArgs({ port: cdpPort, userDataDir: profileDir, url: `${siteOrigin}/` }),
  ];
  const proc = spawn(chromeBin, chromeArgs, { stdio: ["ignore", "ignore", "pipe"] });
  let chromeStderr = "";
  proc.stderr?.on("data", (chunk) => {
    chromeStderr = (chromeStderr + chunk.toString("utf8")).slice(-2048);
  });
  let chromeExit = null;
  proc.once("exit", (code, signal) => {
    chromeExit = { code, signal };
  });
  const cdpNode = new ChromeCdpNode({ cdpUrl: `http://127.0.0.1:${cdpPort}` });

  try {
    let tab = null;
    let ready = false;
    let lastProbe = null;
    let fallbackNavigated = false;
    const startMs = Date.now();
    const deadline = startMs + 30_000;

    while (Date.now() < deadline) {
      if (chromeExit) break;
      lastProbe = await cdpNode.probe();
      tab = lastProbe.tabs?.find((tb) => String(tb.url || "").startsWith(siteOrigin)) || null;
      if (tab) {
        try {
          const rd = await cdpNode.sendCommand(tab.wsUrl, "Runtime.evaluate", {
            expression: `Boolean(document.querySelector("#otp-single") && document.querySelector("#shadow-host")?.shadowRoot?.querySelector("#shadow-otp"))`,
            returnByValue: true,
          });
          if (rd?.result?.value === true) {
            ready = true;
            break;
          }
        } catch {
          // retry while tab finishes initial navigation
        }
      } else if (
        !fallbackNavigated &&
        lastProbe.connected &&
        (lastProbe.tabs?.length || 0) > 0 &&
        Date.now() - startMs >= 2000
      ) {
        fallbackNavigated = true;
        await cdpNode
          .sendCommand(lastProbe.tabs[0].wsUrl, "Page.navigate", { url: `${siteOrigin}/` })
          .catch(() => null);
      }
      await new Promise((r) => setTimeout(r, 200));
    }

    assert.ok(
      tab && ready,
      `Headless Chrome did not load OTP fixture within ${Date.now() - startMs}ms ` +
        `(exit=${JSON.stringify(chromeExit)}, tabs=${JSON.stringify((lastProbe?.tabs || []).map((t) => t.url))}, ` +
        `stderr=${JSON.stringify(chromeStderr.trim().slice(-400))})`,
    );

    // 1. Single <input type="text"> OTP -> masked with -webkit-text-security: disc + autoSubmit fires
    const r1 = await cdpNode.injectBlindSecret(tab.wsUrl, "#otp-single", "123456", siteOrigin, {
      maskInput: true,
      autoSubmit: true,
    });
    assert.equal(r1.injected, true, `injectBlindSecret failed: ${r1.reason}`);
    assert.equal(r1.masked, true);
    assert.equal(r1.submitted, true);
    const check1 = await cdpNode.sendCommand(tab.wsUrl, "Runtime.evaluate", {
      expression: `(() => {
        const el = document.querySelector("#otp-single");
        return {
          val: el.value,
          sec: getComputedStyle(el).webkitTextSecurity,
          flag: el.dataset.tiaraMasked,
          submitted: window.__submitted,
        };
      })()`,
      returnByValue: true,
    });
    assert.equal(check1.result.value.val, "123456");
    assert.equal(check1.result.value.sec, "disc");
    assert.equal(check1.result.value.flag, "1");
    assert.equal(check1.result.value.submitted, true);

    // 2. 6-box split <input maxlength="1"> -> distributes across all 6 boxes & masks each
    const r2 = await cdpNode.injectBlindSecret(tab.wsUrl, ".box", "739204", siteOrigin, { maskInput: true });
    assert.equal(r2.injected, true);
    assert.equal(r2.splitCount, 6);
    const check2 = await cdpNode.sendCommand(tab.wsUrl, "Runtime.evaluate", {
      expression: `Array.from(document.querySelectorAll(".box")).map(el => ({ v: el.value, sec: getComputedStyle(el).webkitTextSecurity }))`,
      returnByValue: true,
    });
    assert.deepEqual(check2.result.value.map((x) => x.v), ["7", "3", "9", "2", "0", "4"]);
    assert.ok(check2.result.value.every((x) => x.sec === "disc"));

    // 3. Open Shadow DOM lookup -> injects and masks cleanly
    const r3 = await cdpNode.injectBlindSecret(tab.wsUrl, "#shadow-otp", "908172", siteOrigin, { maskInput: true });
    assert.equal(r3.injected, true);
    const check3 = await cdpNode.sendCommand(tab.wsUrl, "Runtime.evaluate", {
      expression: `(() => {
        const el = document.querySelector("#shadow-host").shadowRoot.querySelector("#shadow-otp");
        return { val: el.value, sec: getComputedStyle(el).webkitTextSecurity };
      })()`,
      returnByValue: true,
    });
    assert.equal(check3.result.value.val, "908172");
    assert.equal(check3.result.value.sec, "disc");
  } finally {
    cdpNode.close();
    if (proc.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try { proc.kill("SIGKILL"); } catch {}
          resolve();
        }, 2500);
        timer.unref?.();
        proc.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
        proc.kill("SIGTERM");
      });
    }
    site.closeAllConnections?.();
    await new Promise((resolve) => site.close(resolve));
    try {
      fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
    } catch {
      // Ignore delayed Chrome helper file flush in ephemeral temp dir
    }
  }
});
