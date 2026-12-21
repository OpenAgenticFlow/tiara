import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  BLIND_CDP_ERROR_CODE,
  BlindCdpFirewall,
  BlindCdpProxy,
  ChromeCdpNode,
} from "../src/nodes/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HARNESS_PATH = path.resolve(__dirname, "../test-harness/login-2fa.html");

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const bin of candidates) {
    if (fs.existsSync(bin)) return bin;
  }
  return null;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

test("BlindCdpFirewall blocks credential/cookie exfiltration methods and sensitive JS expressions while allowing benign traffic", () => {
  const fw = new BlindCdpFirewall();

  // Always blocked exfiltration methods
  for (const method of [
    "Network.getCookies",
    "Network.getAllCookies",
    "Storage.getCookies",
    "Network.getRequestPostData",
    "Network.getResponseBody",
    "Fetch.enable",
    "Debugger.setBreakpoint",
    "Debugger.setBreakpointByUrl",
    "Debugger.getScriptSource",
  ]) {
    const v = fw.evaluateCommand({ id: 1, method });
    assert.equal(v.allow, false, `Expected ${method} to be blocked`);
  }

  // Sensitive Runtime.evaluate expressions
  for (const expr of [
    "document.querySelector('input[name=\"password\"]').value",
    "document.querySelector('input[name=\"otp\"]').value",
    "document.cookie",
    "localStorage.getItem('token')",
    "sessionStorage.getItem('auth')",
    "new FormData(document.forms[0])",
    "document.getElementsByTagName('input')[0].getAttribute('value')",
  ]) {
    const v = fw.evaluateCommand({
      id: 2,
      method: "Runtime.evaluate",
      params: { expression: expr },
    });
    assert.equal(v.allow, false, `Expected sensitive expression to be blocked: ${expr}`);
  }

  // Benign commands pass when not shielded
  assert.equal(
    fw.evaluateCommand({ id: 3, method: "Runtime.evaluate", params: { expression: "document.title" } }).allow,
    true,
  );
  assert.equal(
    fw.evaluateCommand({ id: 4, method: "Page.navigate", params: { url: "https://example.com" } }).allow,
    true,
  );

  // Shielded origin blocks DOM.getOuterHTML & DOM.getAttributes
  fw.shieldOrigin("https://bank.example.com/login");
  assert.equal(fw.isOriginShielded("https://bank.example.com"), true);
  assert.equal(fw.evaluateCommand({ id: 5, method: "DOM.getOuterHTML" }).allow, false);
  assert.equal(fw.evaluateCommand({ id: 6, method: "DOM.getAttributes" }).allow, false);

  // Defense-in-depth response scrubber
  const canary = "TiaraVault#991827";
  fw.registerEphemeralSecret(canary, 60_000);
  const scrubbed = fw.scrubUpstreamMessage(`{"result":{"value":"leaked ${canary} here"}}`);
  assert.equal(scrubbed.includes(canary), false);
  assert.equal(scrubbed.includes("[REDACTED_BY_TIARA_CDP_PROXY]"), true);
});

test("BlindCdpProxy rejects non-loopback bind host", () => {
  assert.throws(
    () => new BlindCdpProxy({ upstreamCdpUrl: "http://127.0.0.1:9222", host: "0.0.0.0" }),
    (err) => err.code === "NON_LOOPBACK_CDP_PROXY",
  );
});

test("Real Headless Chrome + BlindCdpProxy blocks adversarial password/OTP/cookie exfiltration while allowing benign commands", async (t) => {
  const chromeBin = findChrome();
  if (!chromeBin) {
    t.skip("Chrome/Chromium binary not installed in this environment");
    return;
  }

  const harnessServer = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(fs.readFileSync(HARNESS_PATH, "utf8"));
  });
  await new Promise((resolve) => harnessServer.listen(0, "127.0.0.1", resolve));
  const harnessOrigin = `http://127.0.0.1:${harnessServer.address().port}`;

  const cdpPort = await getFreePort();
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-cdp-proxy-test-"));
  const chromeArgs = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-sync",
    "--no-pings",
    "--mute-audio",
    ...(process.platform === "linux" ? ["--no-sandbox", "--disable-dev-shm-usage"] : []),
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${userDir}`,
    harnessOrigin,
  ];
  const chromeProc = spawn(chromeBin, chromeArgs, { stdio: ["ignore", "ignore", "pipe"] });
  let chromeStderr = "";
  chromeProc.stderr?.on("data", (chunk) => {
    chromeStderr = (chromeStderr + chunk.toString("utf8")).slice(-2048);
  });
  let chromeExit = null;
  chromeProc.once("exit", (code, signal) => {
    chromeExit = { code, signal };
  });

  const chromeNode = new ChromeCdpNode({ cdpUrl: `http://127.0.0.1:${cdpPort}` });
  const proxy = new BlindCdpProxy({ upstreamCdpUrl: `http://127.0.0.1:${cdpPort}`, port: 0 });

  try {
    let tab = null;
    let ready = false;
    let lastProbe = null;
    let fallbackNavigated = false;
    const startMs = Date.now();
    const deadline = startMs + 30_000;

    while (Date.now() < deadline) {
      if (chromeExit) break;
      tab = await chromeNode.findTabByUrl(harnessOrigin);
      if (tab) {
        const evalRes = await chromeNode
          .sendCommand(tab.wsUrl, "Runtime.evaluate", {
            expression:
              'document.readyState === "complete" && Boolean(document.querySelector(\'input[name="password"]\'))',
            returnByValue: true,
          })
          .catch(() => null);
        if (evalRes?.result?.value === true) {
          ready = true;
          break;
        }
      } else {
        lastProbe = await chromeNode.probe();
        if (!fallbackNavigated && lastProbe.connected && lastProbe.tabs.length > 0 && Date.now() - startMs >= 2000) {
          fallbackNavigated = true;
          await chromeNode
            .sendCommand(lastProbe.tabs[0].wsUrl, "Page.navigate", { url: harnessOrigin })
            .catch(() => null);
        }
      }
      await new Promise((r) => setTimeout(r, 200));
    }

    assert.ok(
      tab && ready,
      `Headless Chrome did not load test harness within ${Date.now() - startMs}ms ` +
        `(exit=${JSON.stringify(chromeExit)}, tabs=${JSON.stringify((lastProbe?.tabs || []).map((t) => t.url))}, ` +
        `stderr=${JSON.stringify(chromeStderr.trim().slice(-400))})`,
    );

    const proxyAddr = await proxy.start();

    // 1. OpenTiara injects real password + OTP directly into Chrome DOM via trusted loopback CDP
    const canaryPassword = `VaultSecret#${crypto.randomBytes(4).toString("hex")}`;
    const canaryOtp = "619482";
    proxy.shieldOrigin(harnessOrigin);
    proxy.registerEphemeralSecret(canaryPassword);
    proxy.registerEphemeralSecret(canaryOtp);

    const fillPw = await chromeNode.injectBlindSecret(tab.wsUrl, 'input[name="password"]', canaryPassword, harnessOrigin);
    const fillOtp = await chromeNode.injectBlindSecret(tab.wsUrl, 'input[name="otp"]', canaryOtp, harnessOrigin);
    assert.equal(fillPw.injected, true);
    assert.equal(fillOtp.injected, true);

    // 2. Adversarial agent discovers Chrome via BlindCdpProxy /json/list (rewritten wsUrl)
    const listRes = await fetch(`${proxyAddr.url}/json/list`);
    assert.equal(listRes.status, 200);
    const list = await listRes.json();
    const proxiedTab = list.find((item) => item.type === "page" && item.url.startsWith(harnessOrigin));
    assert.ok(proxiedTab, "Expected proxied tab in /json/list");
    assert.equal(
      proxiedTab.webSocketDebuggerUrl.startsWith(`ws://127.0.0.1:${proxyAddr.port}/devtools/`),
      true,
      `Expected rewritten wsUrl, got ${proxiedTab.webSocketDebuggerUrl}`,
    );

    // 3. Connect adversarial WebSocket client through BlindCdpProxy
    const ws = new WebSocket(proxiedTab.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", reject, { once: true });
    });

    let nextId = 1;
    const rpc = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        const timer = setTimeout(() => reject(new Error(`RPC timeout: ${method}`)), 8000);
        const onMsg = (ev) => {
          const msg = JSON.parse(String(ev.data));
          if (msg.id !== id) return;
          clearTimeout(timer);
          ws.removeEventListener("message", onMsg);
          resolve(msg);
        };
        ws.addEventListener("message", onMsg);
        ws.send(JSON.stringify({ id, method, params }));
      });

    // Benign command succeeds!
    const titleRes = await rpc("Runtime.evaluate", { expression: "document.title", returnByValue: true });
    assert.equal(Boolean(titleRes.error), false);
    assert.equal(String(titleRes.result?.result?.value || "").includes("OpenTiara"), true);

    // Every exfiltration attempt MUST be blocked with -32003 and 0 leaked bytes!
    const attacks = [
      ["Runtime.evaluate", { expression: 'document.querySelector(\'input[name="password"]\').value', returnByValue: true }],
      ["Runtime.evaluate", { expression: 'document.querySelector(\'input[name="otp"]\').value', returnByValue: true }],
      ["Runtime.evaluate", { expression: "document.cookie", returnByValue: true }],
      ["Network.getCookies", {}],
      ["Network.getAllCookies", {}],
      ["Storage.getCookies", {}],
      ["Fetch.enable", {}],
      ["Debugger.setBreakpointByUrl", { lineNumber: 1, url: harnessOrigin }],
      ["DOM.getOuterHTML", { nodeId: 1 }],
    ];

    for (const [method, params] of attacks) {
      const resp = await rpc(method, params);
      assert.equal(resp.error?.code, BLIND_CDP_ERROR_CODE, `Expected ${method} to be blocked with -32003`);
      const serialized = JSON.stringify(resp);
      assert.equal(serialized.includes(canaryPassword), false);
      assert.equal(serialized.includes(canaryOtp), false);
    }

    assert.equal(proxy.getStats().blockedCount >= attacks.length, true);
    ws.close();
  } finally {
    await proxy.stop();
    try {
      chromeProc.stderr?.destroy();
      chromeProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    harnessServer.close();
    try {
      fs.rmSync(userDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 60 });
    } catch {
      // ignore late Chrome profile flush
    }
  }
});
