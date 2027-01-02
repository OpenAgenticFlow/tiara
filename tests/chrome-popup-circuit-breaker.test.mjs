import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { ChromeCdpNode, discoverLocalChromeCdp } from "../src/nodes/chrome-cdp.mjs";

test("discoverLocalChromeCdp suppresses host profile discovery under NODE_TEST_CONTEXT and env kill-switches", () => {
  // Under node --test, NODE_TEST_CONTEXT is set so default discovery returns null
  assert.equal(discoverLocalChromeCdp(), null);

  // Explicit env kill-switches also suppress default discovery even when NODE_TEST_CONTEXT is absent
  assert.equal(
    discoverLocalChromeCdp({ env: { OPENVETO_NO_HOST_CHROME_DISCOVERY: "1" } }),
    null,
  );
  assert.equal(
    discoverLocalChromeCdp({ env: { OPENTIARA_NO_HOST_CHROME_DISCOVERY: "1" } }),
    null,
  );
});

test("ChromeCdpNode passive probe never triggers WebSocket upgrade and circuit-breaker cools down after rejection", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openveto-popup-cb-"));
  let upgradeAttempts = 0;

  // Mock Chrome 136+ DevToolsActivePort server that returns 404 on /json/list and rejects WS upgrade (user clicked Cancel)
  const server = http.createServer((_req, res) => {
    res.writeHead(404);
    res.end("Not Found");
  });
  server.on("upgrade", (_req, socket) => {
    upgradeAttempts += 1;
    socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
    socket.destroy();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    fs.writeFileSync(
      path.join(tmpDir, "DevToolsActivePort"),
      `${port}\n/devtools/browser/deny-test\n`,
      "utf8",
    );

    const node = new ChromeCdpNode({
      cdpUrl: "auto",
      discoverOptions: { candidateDirs: [tmpDir] },
      wsDenialCooldownMs: 60_000,
    });

    try {
      // 1. Passive probe (e.g. bootHub, GET /api/status, veto_status, non-browser approvals)
      const passive = await node.probe();
      assert.equal(passive.connected, false);
      assert.equal(passive.interactiveAttachPending, true);
      assert.equal(passive.passiveDevToolsPort, port);
      assert.equal(upgradeAttempts, 0);

      // 2. First explicit interactive probe attempts WS upgrade once, gets rejected -> enters cooldown
      const firstInteractive = await node.probe({ allowInteractiveWs: true });
      assert.equal(firstInteractive.connected, false);
      assert.equal(firstInteractive.cooldownActive, true);
      assert.equal(upgradeAttempts, 1);

      // 3. Subsequent interactive probes during cooldown do NOT re-open WS (zero popup storms)
      const secondInteractive = await node.probe({ allowInteractiveWs: true });
      assert.equal(secondInteractive.connected, false);
      assert.equal(secondInteractive.cooldownActive, true);
      assert.equal(upgradeAttempts, 1);

      // 4. Clearing cooldown explicitly allows retry
      node.clearWsDenialCooldown();
      const afterClear = await node.probe({ allowInteractiveWs: true });
      assert.equal(afterClear.connected, false);
      assert.equal(afterClear.cooldownActive, true);
      assert.equal(upgradeAttempts, 2);
    } finally {
      node.close();
    }
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
