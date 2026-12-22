import crypto from "node:crypto";
import http from "node:http";
import { SecurityInvariantError } from "../guard/index.mjs";
import { assertLoopbackCdpUrl } from "./chrome-cdp.mjs";

const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export const BLIND_CDP_ERROR_CODE = -32003;

const ALWAYS_BLOCKED_DOMAINS = [
  "Network.",
  "Storage.",
  "DOMStorage.",
  "IndexedDB.",
  "Fetch.",
  "Debugger.",
  "HeapProfiler.",
];

const ALWAYS_BLOCKED_METHODS = new Set([
  "Network.getCookies",
  "Network.getAllCookies",
  "Storage.getCookies",
  "Network.getRequestPostData",
  "Network.getResponseBody",
  "Fetch.enable",
  "Debugger.setBreakpoint",
  "Debugger.setBreakpointByUrl",
  "Debugger.getScriptSource",
  "Target.sendMessageToTarget",
  "Accessibility.getFullAXTree",
  "DOMSnapshot.captureSnapshot",
  "Page.captureSnapshot",
  "Runtime.getProperties",
]);

const SHIELDED_BLOCKED_METHODS = new Set([
  "DOM.getAttributes",
  "DOM.getOuterHTML",
  "DOM.getDocument",
]);

const SHIELDED_SAFE_EVAL_EXPRESSIONS = new Set([
  "document.title",
  "location.href",
  "location.origin",
  "document.readyState",
]);

const SENSITIVE_JS_PATTERNS = [
  /document\s*\.\s*cookie/i,
  /\blocalStorage\b/i,
  /\bsessionStorage\b/i,
  /\bindexedDB\b/i,
  /\bFormData\b/i,
  /\.\s*value\b/i,
  /getAttribute\s*\(\s*['"`]value['"`]/i,
  /type\s*=\s*['"`]?password/i,
  /name\s*=\s*['"`]?(?:otp|code|pass|password|pwd|secret|token)/i,
  /getElementsByTagName\s*\(\s*['"`]input['"`]/i,
  /querySelector(?:All)?\s*\([^)]*(?:password|otp|input)/i,
];

function encodeWsFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf, "utf8");
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function parseWsFrames(buffer) {
  const frames = [];
  let offset = 0;

  while (offset + 2 <= buffer.length) {
    const b0 = buffer[offset];
    const b1 = buffer[offset + 1];
    const fin = Boolean(b0 & 0x80);
    const opcode = b0 & 0x0f;
    const masked = Boolean(b1 & 0x80);
    let payloadLen = b1 & 0x7f;
    let cursor = offset + 2;

    if (payloadLen === 126) {
      if (cursor + 2 > buffer.length) break;
      payloadLen = buffer.readUInt16BE(cursor);
      cursor += 2;
    } else if (payloadLen === 127) {
      if (cursor + 8 > buffer.length) break;
      const bigLen = buffer.readBigUInt64BE(cursor);
      if (bigLen > BigInt(16 * 1024 * 1024)) {
        throw new Error("WebSocket frame exceeds 16 MB limit");
      }
      payloadLen = Number(bigLen);
      cursor += 8;
    }

    const maskLen = masked ? 4 : 0;
    if (cursor + maskLen + payloadLen > buffer.length) break;

    let maskKey = null;
    if (masked) {
      maskKey = buffer.subarray(cursor, cursor + 4);
      cursor += 4;
    }

    const payload = Buffer.from(buffer.subarray(cursor, cursor + payloadLen));
    if (maskKey) {
      for (let i = 0; i < payload.length; i += 1) {
        payload[i] ^= maskKey[i & 3];
      }
    }

    frames.push({ fin, opcode, payload });
    offset = cursor + payloadLen;
  }

  return {
    frames,
    remaining: buffer.subarray(offset),
  };
}

/**
 * Policy engine for the Zero-Trust Blind CDP Firewall Proxy.
 * Prevents untrusted agents connected to Chrome CDP from reading injected
 * passwords, OTPs, cookies, or request bodies while permitting benign navigation.
 */
export class BlindCdpFirewall {
  #shieldedOrigins = new Set();
  #ephemeralSecrets = new Map();
  #blockedCount = 0;
  #proxiedCount = 0;

  shieldOrigin(origin) {
    if (typeof origin === "string" && origin.trim().length > 0) {
      try {
        this.#shieldedOrigins.add(new URL(origin.trim()).origin);
      } catch {
        this.#shieldedOrigins.add(origin.trim());
      }
    }
  }

  unshieldOrigin(origin) {
    if (typeof origin === "string" && origin.trim().length > 0) {
      try {
        this.#shieldedOrigins.delete(new URL(origin.trim()).origin);
      } catch {
        this.#shieldedOrigins.delete(origin.trim());
      }
    }
  }

  isOriginShielded(origin) {
    if (!origin) return this.#shieldedOrigins.size > 0;
    try {
      return this.#shieldedOrigins.has(new URL(origin).origin);
    } catch {
      return this.#shieldedOrigins.has(origin);
    }
  }

  registerEphemeralSecret(secret, ttlMs = 120_000) {
    if (typeof secret !== "string" || secret.length < 4) return;
    const expiresAt = Date.now() + Math.max(5_000, Math.min(600_000, ttlMs));
    this.#ephemeralSecrets.set(secret, expiresAt);
  }

  evaluateCommand(cmd, { targetShielded = false } = {}) {
    if (!cmd || typeof cmd !== "object") {
      return { allow: true };
    }
    const method = String(cmd.method || "");
    const params = cmd.params && typeof cmd.params === "object" ? cmd.params : {};
    const anyShieldActive = targetShielded || this.#shieldedOrigins.size > 0;

    if (
      ALWAYS_BLOCKED_METHODS.has(method) ||
      ALWAYS_BLOCKED_DOMAINS.some((prefix) => method.startsWith(prefix))
    ) {
      this.#blockedCount += 1;
      return {
        allow: false,
        reason: `Method ${method} is blocked by OpenTiara Blind CDP Firewall (credential/cookie exfiltration protection).`,
      };
    }

    if (anyShieldActive && SHIELDED_BLOCKED_METHODS.has(method)) {
      this.#blockedCount += 1;
      return {
        allow: false,
        reason: `Method ${method} is blocked while a Blind Vault/OTP shield is active.`,
      };
    }

    if (
      method === "Runtime.evaluate" ||
      method === "Runtime.callFunctionOn" ||
      method === "Page.addScriptToEvaluateOnNewDocument"
    ) {
      const code = String(
        params.expression || params.functionDeclaration || params.source || "",
      );
      if (anyShieldActive) {
        const isSafeShieldedRead =
          method === "Runtime.evaluate" && SHIELDED_SAFE_EVAL_EXPRESSIONS.has(code.trim());
        if (!isSafeShieldedRead) {
          this.#blockedCount += 1;
          return {
            allow: false,
            reason: `Method ${method} is restricted while a Blind Vault/OTP shield is active.`,
          };
        }
      }
      for (const rx of SENSITIVE_JS_PATTERNS) {
        if (rx.test(code)) {
          this.#blockedCount += 1;
          return {
            allow: false,
            reason: `Script evaluation matching sensitive credential/DOM extraction pattern (${rx.source}) is blocked by OpenTiara Blind CDP Firewall.`,
          };
        }
      }
    }

    this.#proxiedCount += 1;
    return { allow: true };
  }

  scrubUpstreamMessage(rawText) {
    const now = Date.now();
    let scrubbed = String(rawText ?? "");
    for (const [secret, exp] of this.#ephemeralSecrets) {
      if (exp <= now) {
        this.#ephemeralSecrets.delete(secret);
        continue;
      }
      if (scrubbed.includes(secret)) {
        scrubbed = scrubbed.split(secret).join("[REDACTED_BY_TIARA_CDP_PROXY]");
      }
    }
    return scrubbed;
  }

  getStats() {
    return {
      blockedCount: this.#blockedCount,
      proxiedCount: this.#proxiedCount,
      shieldedOrigins: Array.from(this.#shieldedOrigins),
    };
  }
}

/**
 * Zero-dependency loopback HTTP + RFC 6455 WebSocket reverse proxy sitting
 * between untrusted AI agents (browser-use / Playwright / OpenClaw) and Chrome CDP.
 */
export class BlindCdpProxy {
  #upstreamUrl;
  #host;
  #port;
  #server = null;
  #activeSockets = new Set();
  #firewall;

  constructor({
    upstreamCdpUrl = "http://127.0.0.1:9222",
    host = "127.0.0.1",
    port = 0,
    firewall = new BlindCdpFirewall(),
  } = {}) {
    this.#upstreamUrl = assertLoopbackCdpUrl(upstreamCdpUrl);
    const h = String(host || "").trim().toLowerCase();
    if (!LOOPBACK_HOSTS.has(h)) {
      throw new SecurityInvariantError(
        `BlindCdpProxy MUST bind strictly to loopback (rejected: ${host}).`,
        { code: "NON_LOOPBACK_CDP_PROXY", statusCode: 403 },
      );
    }
    this.#host = h;
    this.#port = port;
    this.#firewall = firewall;
  }

  get firewall() {
    return this.#firewall;
  }

  shieldOrigin(origin) {
    this.#firewall.shieldOrigin(origin);
  }

  unshieldOrigin(origin) {
    this.#firewall.unshieldOrigin(origin);
  }

  registerEphemeralSecret(secret, ttlMs) {
    this.#firewall.registerEphemeralSecret(secret, ttlMs);
  }

  getStats() {
    return this.#firewall.getStats();
  }

  getAddress() {
    const addr = this.#server?.address();
    if (!addr || typeof addr === "string") {
      return { host: this.#host, port: this.#port, url: `http://${this.#host}:${this.#port}` };
    }
    const displayHost = addr.address.includes(":") ? `[${addr.address}]` : addr.address;
    return {
      host: addr.address,
      port: addr.port,
      url: `http://${displayHost}:${addr.port}`,
    };
  }

  start() {
    if (this.#server) return Promise.resolve(this.getAddress());

    const server = http.createServer(async (req, res) => {
      try {
        const parsedReqUrl = new URL(req.url || "/json/list", "http://127.0.0.1");
        const reqPath = parsedReqUrl.pathname;
        const allowedDiscoveryPaths = new Set(["/json", "/json/list", "/json/version"]);
        if ((req.method || "GET").toUpperCase() !== "GET" || !allowedDiscoveryPaths.has(reqPath)) {
          res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
          res.end(
            JSON.stringify({
              error: "Only GET /json/list and GET /json/version discovery endpoints are permitted by BlindCdpProxy.",
            }),
          );
          return;
        }
        const upstreamRes = await fetch(`${this.#upstreamUrl}${reqPath}`, {
          method: "GET",
          signal: AbortSignal.timeout(5000),
        });
        const text = await upstreamRes.text();
        const proxyAddr = this.getAddress();
        const upstreamParsed = new URL(this.#upstreamUrl);
        const upstreamAuthority = upstreamParsed.host;
        const proxyAuthority = `${proxyAddr.host.includes(":") ? `[${proxyAddr.host}]` : proxyAddr.host}:${proxyAddr.port}`;
        const rewritten = text
          .split(`ws://${upstreamAuthority}`)
          .join(`ws://${proxyAuthority}`)
          .split(`wss://${upstreamAuthority}`)
          .join(`ws://${proxyAuthority}`);

        res.writeHead(upstreamRes.status, {
          "Content-Type": upstreamRes.headers.get("content-type") || "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(this.#firewall.scrubUpstreamMessage(rewritten));
      } catch (err) {
        res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: `Upstream CDP unreachable: ${err?.message || "error"}` }));
      }
    });

    server.on("upgrade", (req, socket, head) => {
      this.#handleWsUpgrade(req, socket, head);
    });

    this.#server = server;
    return new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.#port, this.#host, () => {
        server.removeListener("error", reject);
        resolve(this.getAddress());
      });
    });
  }

  #handleWsUpgrade(req, socket, head) {
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string" || key.length === 0) {
      socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      socket.destroy();
      return;
    }

    const reqPath = req.url || "/";
    if (!reqPath.startsWith("/devtools/")) {
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }

    const upstreamParsed = new URL(this.#upstreamUrl);
    const upstreamWsUrl = `ws://${upstreamParsed.host}${reqPath}`;
    const accept = crypto
      .createHash("sha1")
      .update(key + WS_MAGIC_GUID)
      .digest("base64");

    const upstreamWs = new WebSocket(upstreamWsUrl);
    const pendingClientMessages = [];
    let clientBuffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
    let fragmentedChunks = [];
    let fragmentedOpcode = null;
    let closed = false;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      this.#activeSockets.delete(socket);
      try {
        if (upstreamWs.readyState === WebSocket.OPEN || upstreamWs.readyState === WebSocket.CONNECTING) {
          upstreamWs.close();
        }
      } catch {
        // ignore
      }
      try {
        socket.destroy();
      } catch {
        // ignore
      }
    };

    this.#activeSockets.add(socket);

    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    const forwardOrBlockText = (text) => {
      let cmd = null;
      try {
        cmd = JSON.parse(text);
      } catch {
        // Non-JSON text frame; pass through safely
      }

      if (cmd && typeof cmd === "object" && typeof cmd.method === "string") {
        const verdict = this.#firewall.evaluateCommand(cmd);
        if (!verdict.allow) {
          if (cmd.id !== undefined) {
            const errPayload = JSON.stringify({
              id: cmd.id,
              error: {
                code: BLIND_CDP_ERROR_CODE,
                message: `TIARA_BLIND_CDP_BLOCKED: ${verdict.reason}`,
              },
            });
            if (!socket.destroyed) {
              socket.write(encodeWsFrame(0x1, errPayload));
            }
          }
          return;
        }
      }

      if (upstreamWs.readyState === WebSocket.OPEN) {
        upstreamWs.send(text);
      } else if (upstreamWs.readyState === WebSocket.CONNECTING) {
        pendingClientMessages.push(text);
      }
    };

    const processClientBuffer = () => {
      try {
        const { frames, remaining } = parseWsFrames(clientBuffer);
        clientBuffer = Buffer.from(remaining);
        for (const frame of frames) {
          if (frame.opcode === 0x8) {
            // Close
            if (!socket.destroyed) socket.write(encodeWsFrame(0x8, Buffer.alloc(0)));
            cleanup();
            return;
          }
          if (frame.opcode === 0x9) {
            // Ping -> Pong
            if (!socket.destroyed) socket.write(encodeWsFrame(0xA, frame.payload));
            continue;
          }
          if (frame.opcode === 0xA) {
            // Pong
            continue;
          }
          if (frame.opcode === 0x0) {
            fragmentedChunks.push(frame.payload);
            if (frame.fin && fragmentedOpcode === 0x1) {
              const fullText = Buffer.concat(fragmentedChunks).toString("utf8");
              fragmentedChunks = [];
              fragmentedOpcode = null;
              forwardOrBlockText(fullText);
            }
            continue;
          }
          if (frame.opcode === 0x1) {
            if (frame.fin) {
              forwardOrBlockText(frame.payload.toString("utf8"));
            } else {
              fragmentedOpcode = 0x1;
              fragmentedChunks = [frame.payload];
            }
          }
        }
      } catch {
        cleanup();
      }
    };

    upstreamWs.addEventListener("open", () => {
      while (pendingClientMessages.length > 0 && upstreamWs.readyState === WebSocket.OPEN) {
        upstreamWs.send(pendingClientMessages.shift());
      }
    });

    upstreamWs.addEventListener("message", (event) => {
      if (socket.destroyed) return;
      const scrubbed = this.#firewall.scrubUpstreamMessage(String(event.data));
      socket.write(encodeWsFrame(0x1, scrubbed));
    });

    upstreamWs.addEventListener("close", () => cleanup());
    upstreamWs.addEventListener("error", () => cleanup());

    socket.on("data", (chunk) => {
      clientBuffer = Buffer.concat([clientBuffer, chunk]);
      processClientBuffer();
    });
    socket.on("close", () => cleanup());
    socket.on("error", () => cleanup());

    if (clientBuffer.length > 0) {
      processClientBuffer();
    }
  }

  stop() {
    for (const sock of this.#activeSockets) {
      try {
        sock.destroy();
      } catch {
        // ignore
      }
    }
    this.#activeSockets.clear();
    const srv = this.#server;
    this.#server = null;
    if (!srv) return Promise.resolve();
    return new Promise((resolve) => {
      srv.closeAllConnections?.();
      srv.close(() => resolve());
    });
  }
}
