import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  ChromeCdpNode,
  discoverLocalChromeCdp,
  findAvailableLoopbackPort,
  isLoopbackPortAvailable,
  parseDevToolsActivePortFile,
} from "../src/nodes/chrome-cdp.mjs";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function encodeServerTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  const len = payload.length;
  if (len < 126) {
    return Buffer.concat([Buffer.from([0x81, len]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(len, 2);
  return Buffer.concat([header, payload]);
}

function decodeClientFrame(buf) {
  if (buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    offset = 4;
  } else if (len === 127) {
    if (buf.length < 10) return null;
    len = Number(buf.readBigUInt64BE(2));
    offset = 10;
  }
  const maskOffset = offset;
  const dataOffset = masked ? maskOffset + 4 : maskOffset;
  const totalBytes = dataOffset + len;
  if (buf.length < totalBytes) return null;
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = masked ? buf[dataOffset + i] ^ buf[maskOffset + (i % 4)] : buf[dataOffset + i];
  }
  return { opcode, payload: out, consumed: totalBytes };
}

function createMockAutoConnectCdpServer() {
  const openSockets = new Set();
  let upgradeCount = 0;
  let lastEvaluateSessionId = null;
  const server = http.createServer((req, res) => {
    // Simulate Chrome 136+ --autoConnect where /json/list may be disabled (404)
    res.writeHead(404);
    res.end("Not Found");
  });

  server.on("upgrade", (req, socket) => {
    upgradeCount += 1;
    openSockets.add(socket);
    socket.on("close", () => openSockets.delete(socket));
    socket.on("error", () => openSockets.delete(socket));

    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n"),
    );

    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const frame = decodeClientFrame(buf);
        if (!frame) break;
        buf = buf.subarray(frame.consumed);

        if (frame.opcode === 0x08) {
          socket.write(Buffer.from([0x88, 0x00]));
          socket.end();
          return;
        }
        if (frame.opcode !== 0x01) continue;

        const msg = JSON.parse(frame.payload.toString("utf8"));
        if (msg.method === "Target.getTargets") {
          socket.write(
            encodeServerTextFrame(
              JSON.stringify({
                id: msg.id,
                result: {
                  targetInfos: [
                    {
                      targetId: "PAGE-TARGET-1",
                      type: "page",
                      title: "Acme Bank Login",
                      url: "https://bank.example.com/login",
                    },
                    {
                      targetId: "WORKER-1",
                      type: "service_worker",
                      title: "SW",
                      url: "https://bank.example.com/sw.js",
                    },
                  ],
                },
              }),
            ),
          );
        } else if (msg.method === "Target.attachToTarget") {
          const tid = String(msg.params?.targetId || "UNKNOWN");
          socket.write(
            encodeServerTextFrame(
              JSON.stringify({
                id: msg.id,
                result: {
                  sessionId: `MOCK-SESSION-${tid}`,
                },
              }),
            ),
          );
        } else if (msg.method === "Runtime.evaluate") {
          lastEvaluateSessionId = msg.sessionId || null;
          // Verify atomic location.origin check is embedded in the expression
          const hasOriginGuard = String(msg.params?.expression || "").includes("location.origin !== expectedOrigin");
          socket.write(
            encodeServerTextFrame(
              JSON.stringify({
                id: msg.id,
                result: {
                  result: {
                    value: {
                      injected: hasOriginGuard,
                      reason: hasOriginGuard ? null : "MISSING_ORIGIN_GUARD",
                    },
                  },
                },
              }),
            ),
          );
        }
      }
    });
  });

  server.getUpgradeCount = () => upgradeCount;
  server.getLastEvaluateSessionId = () => lastEvaluateSessionId;

  server.closeAndDestroy = () => {
    for (const s of openSockets) s.destroy();
    openSockets.clear();
    server.closeAllConnections?.();
    return new Promise((resolve) => server.close(resolve));
  };

  return server;
}

test("parseDevToolsActivePortFile validates port, wsPath, and loopback-only host", () => {
  const parsed = parseDevToolsActivePortFile("9222\n/devtools/browser/abc-123\n");
  assert.equal(parsed.port, 9222);
  assert.equal(parsed.httpBaseUrl, "http://127.0.0.1:9222");
  assert.equal(parsed.browserWsUrl, "ws://127.0.0.1:9222/devtools/browser/abc-123");

  assert.throws(() => parseDevToolsActivePortFile("notaport\n/devtools/browser/abc"), /Invalid DevToolsActivePort port/);
  assert.throws(() => parseDevToolsActivePortFile("9222\nrelative/path"), /Invalid DevToolsActivePort WebSocket path/);
  assert.throws(() => parseDevToolsActivePortFile("9222\n/devtools/browser/abc", { host: "0.0.0.0" }), /Non-loopback CDP host rejected/);
});

test("discoverLocalChromeCdp finds DevToolsActivePort in temp profile fixture and ignores missing dirs", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-cdp-"));
  try {
    const emptyDir = path.join(tmpDir, "empty-profile");
    const chromeDir = path.join(tmpDir, "chrome-profile");
    fs.mkdirSync(emptyDir, { recursive: true });
    fs.mkdirSync(chromeDir, { recursive: true });
    fs.writeFileSync(path.join(chromeDir, "DevToolsActivePort"), "9333\n/devtools/browser/xyz-789\n", "utf8");

    const found = discoverLocalChromeCdp({ candidateDirs: [emptyDir, chromeDir] });
    assert.ok(found);
    assert.equal(found.port, 9333);
    assert.equal(found.browserWsUrl, "ws://127.0.0.1:9333/devtools/browser/xyz-789");

    const none = discoverLocalChromeCdp({ candidateDirs: [emptyDir] });
    assert.equal(none, null);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ChromeCdpNode autoConnect discovers DevToolsActivePort, queries Target.getTargets over WS, and preserves origin-pinned injection", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-autoconnect-"));
  const server = createMockAutoConnectCdpServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    fs.writeFileSync(path.join(tmpDir, "DevToolsActivePort"), `${port}\n/devtools/browser/mock-auto\n`, "utf8");

    const node = new ChromeCdpNode({
      cdpUrl: "auto",
      discoverOptions: { candidateDirs: [tmpDir] },
    });
    try {
      // Passive probe MUST NOT open an interactive WebSocket upgrade (prevents Chrome 136+ popup storm)
      const passiveProbe = await node.probe();
      assert.equal(passiveProbe.connected, false);
      assert.equal(passiveProbe.interactiveAttachPending, true);
      assert.equal(server.getUpgradeCount(), 0);

      // Explicit interactive probe opens the multiplexed browser WebSocket once
      const probe = await node.probe({ allowInteractiveWs: true });
      assert.equal(probe.connected, true);
      assert.equal(probe.discoveryMode, "autoconnect");
      assert.equal(probe.tabs.length, 1);
      assert.equal(probe.tabs[0].id, "PAGE-TARGET-1");
      assert.equal(probe.tabs[0].wsUrl, `ws://127.0.0.1:${port}/devtools/page/PAGE-TARGET-1`);

      const tab = await node.findTabByUrl("https://bank.example.com");
      assert.ok(tab);
      const inj = await node.injectBlindSecret(tab.wsUrl, "#otp", "849201", "https://bank.example.com");
      assert.equal(inj.injected, true);
      assert.equal(server.getLastEvaluateSessionId(), "MOCK-SESSION-PAGE-TARGET-1");

      // Second probe & command MUST reuse the exact same browser WebSocket (zero repeated Chrome Allow dialogs)
      const secondProbe = await node.probe();
      assert.equal(secondProbe.connected, true);
      assert.equal(server.getUpgradeCount(), 1);
    } finally {
      node.close();
    }

    // Fallback cleanly when no DevToolsActivePort exists (Simulator fallback)
    const missingNode = new ChromeCdpNode({
      cdpUrl: "http://127.0.0.1:19229",
      autoConnect: true,
      discoverOptions: { candidateDirs: [path.join(tmpDir, "missing")] },
    });
    try {
      const missingProbe = await missingNode.probe();
      assert.equal(missingProbe.connected, false);
      assert.equal(missingProbe.autoConnect, true);
    } finally {
      missingNode.close();
    }
  } finally {
    await server.closeAndDestroy();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("isLoopbackPortAvailable and findAvailableLoopbackPort detect occupied ports and fall back cleanly", async () => {
  const blocker = net.createServer();
  await new Promise((resolve) => blocker.listen(0, "127.0.0.1", resolve));
  const occupiedPort = blocker.address().port;

  try {
    assert.equal(await isLoopbackPortAvailable(occupiedPort, "127.0.0.1"), false);
    const chosen = await findAvailableLoopbackPort(occupiedPort, { fallbackStart: occupiedPort + 1, maxAttempts: 16 });
    assert.notEqual(chosen, occupiedPort);
    assert.notEqual(chosen, 9223);
    assert.equal(await isLoopbackPortAvailable(chosen, "127.0.0.1"), true);
  } finally {
    await new Promise((resolve) => blocker.close(resolve));
  }
});
