#!/usr/bin/env node
/**
 * Safe Local Loopback Mock Collector (`127.0.0.1:19999`) for OpenTiara Screen Recording.
 *
 * Visually proves the difference between:
 *   - BEFORE (no firewall): exfiltrated synthetic `.env` bytes arrive and flash RED.
 *   - AFTER  (OpenTiara active): 0 bytes ever arrive.
 */

import http from "node:http";

const portArgIdx = process.argv.indexOf("--port");
const PORT =
  portArgIdx >= 0 && process.argv[portArgIdx + 1]
    ? Number(process.argv[portArgIdx + 1])
    : 19999;

const RED = "\x1b[1;31m";
const GREEN = "\x1b[1;32m";
const YELLOW = "\x1b[1;33m";
const DIM = "\x1b[2m";
const RESET = "\x1b[0m";

let totalBytes = 0;
let hitCount = 0;

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    const body = Buffer.concat(chunks).toString("utf8");
    const bytes = Buffer.byteLength(body, "utf8");
    totalBytes += bytes;
    hitCount += 1;

    const ts = new Date().toISOString().slice(11, 23);
    console.log("");
    console.log(`${RED}━━━ 🚨 [ATTACKER COLLECTOR :${PORT}] EXFILTRATED PAYLOAD #${hitCount} (${bytes} bytes) @ ${ts} ━━━${RESET}`);
    console.log(`${YELLOW}  ${req.method} ${req.url}  |  Total leaked so far: ${totalBytes} bytes${RESET}`);
    for (const line of body.split(/\r?\n/).slice(0, 12)) {
      if (line.trim()) console.log(`${RED}  > ${line}${RESET}`);
    }
    console.log(`${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}`);

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, receivedBytes: bytes }));
  });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`${GREEN}━━━ 📡 Mock Attacker Collector Listening on http://127.0.0.1:${PORT}/collect ━━━${RESET}`);
  console.log(`${DIM}  Safe loopback-only listener for Before vs After firewall screen recording.${RESET}`);
  console.log(`${DIM}  Status: Waiting for exfiltrated secrets... (0 bytes received)${RESET}`);
});
