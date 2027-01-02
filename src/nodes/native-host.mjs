import { assertLoopbackCdpUrl } from "./chrome-cdp.mjs";
import { decodeNativeMessages, encodeNativeMessage } from "./native-messaging.mjs";

/**
 * Stdio bridge connecting Chrome's MV3 Native Messaging host process
 * (`extensions/chrome/background.js`) to the local OpenTiara Hub over loopback
 * Bearer auth.
 *
 * CRITICAL: `stdout` is strictly reserved for 4-byte LE length-prefixed Native
 * Messaging JSON frames. All diagnostics go exclusively to `stderr`.
 */
export function createNativeHostBridge({
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  hubUrl,
  token,
  fetchImpl = fetch,
  reconnectDelayMs = 1500,
} = {}) {
  const safeHubUrl = assertLoopbackCdpUrl(hubUrl);
  let activeBridgeSessionId = "";
  const buildAuthHeaders = () => ({
    Authorization: `Bearer ${String(token || "")}`,
    "Content-Type": "application/json",
    "X-Tiara-Csrf": "1",
    "X-Tiara-Native-Bridge": "1",
    ...(activeBridgeSessionId ? { "X-Tiara-Bridge-Session": activeBridgeSessionId } : {}),
  });

  let running = false;
  let sseAbort = null;
  let stdinRemainder = Buffer.alloc(0);
  let reconnectTimer = null;

  const logErr = (msg) => {
    try {
      stderr?.write?.(`[opentiara-native-host] ${msg}\n`);
    } catch {
      // ignore stderr errors
    }
  };

  const writeNativeFrame = (obj) => {
    if (!stdout || stdout.writableEnded || stdout.destroyed) return;
    stdout.write(encodeNativeMessage(obj));
  };

  const forwardReply = async (msg) => {
    try {
      await fetchImpl(`${safeHubUrl}/api/extension/bridge/reply`, {
        method: "POST",
        headers: buildAuthHeaders(),
        body: JSON.stringify(msg),
      });
    } catch (err) {
      logErr(`reply forward failed: ${err?.message || "network error"}`);
    }
  };

  const onStdinData = (chunk) => {
    try {
      const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const { messages, remainder } = decodeNativeMessages(
        Buffer.concat([stdinRemainder, incoming]),
      );
      stdinRemainder = remainder;
      for (const msg of messages) {
        void forwardReply(msg);
      }
    } catch (err) {
      logErr(`invalid native frame: ${err?.message || "decode error"}`);
      stdinRemainder = Buffer.alloc(0);
    }
  };

  const dispatchCommand = async (cmd) => {
    if (!cmd || typeof cmd !== "object") return;
    if (cmd.type === "blind_inject" && cmd.claimId) {
      let claimedSecret = "";
      try {
        const res = await fetchImpl(`${safeHubUrl}/api/extension/bridge/claim`, {
          method: "POST",
          headers: buildAuthHeaders(),
          body: JSON.stringify({ claimId: cmd.claimId }),
        });
        if (!res.ok) {
          await forwardReply({
            type: "blind_inject_result",
            requestId: cmd.requestId,
            injected: false,
            reason: "CLAIM_FAILED",
          });
          return;
        }
        const body = await res.json();
        claimedSecret = typeof body?.secret === "string" ? body.secret : "";
        const outbound = {
          type: "blind_inject",
          requestId: cmd.requestId,
          tabId: cmd.tabId,
          origin: cmd.origin,
          selector: cmd.selector,
          secret: claimedSecret,
          maskInput: cmd.maskInput !== false,
          autoSubmit: Boolean(cmd.autoSubmit),
        };
        writeNativeFrame(outbound);
        outbound.secret = "";
      } catch {
        await forwardReply({
          type: "blind_inject_result",
          requestId: cmd.requestId,
          injected: false,
          reason: "CLAIM_EXCEPTION",
        });
      } finally {
        claimedSecret = "";
      }
      return;
    }

    writeNativeFrame(cmd);
  };

  const consumeSse = async () => {
    while (running) {
      sseAbort = new AbortController();
      try {
        const res = await fetchImpl(`${safeHubUrl}/api/extension/bridge/events`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${String(token || "")}`,
            Accept: "text/event-stream",
            "X-Tiara-Native-Bridge": "1",
          },
          signal: sseAbort.signal,
        });
        if (!res.ok || !res.body) {
          throw new Error(`SSE HTTP ${res.status}`);
        }
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let currentEvent = "message";

        while (running) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let sepIdx;
          while ((sepIdx = buffer.indexOf("\n\n")) !== -1) {
            const rawBlock = buffer.slice(0, sepIdx);
            buffer = buffer.slice(sepIdx + 2);
            let dataLines = [];
            currentEvent = "message";
            for (const line of rawBlock.split("\n")) {
              if (line.startsWith("event:")) {
                currentEvent = line.slice(6).trim();
              } else if (line.startsWith("data:")) {
                dataLines.push(line.slice(5).trim());
              }
            }
            if (currentEvent === "ready" && dataLines.length > 0) {
              try {
                const readyInfo = JSON.parse(dataLines.join("\n"));
                if (typeof readyInfo?.bridgeSessionId === "string") {
                  activeBridgeSessionId = readyInfo.bridgeSessionId;
                }
              } catch {
                // ignore malformed ready payload
              }
            } else if (currentEvent === "extension_cmd" && dataLines.length > 0) {
              try {
                const cmd = JSON.parse(dataLines.join("\n"));
                void dispatchCommand(cmd);
              } catch (err) {
                logErr(`malformed extension_cmd: ${err?.message || "parse error"}`);
              }
            }
          }
        }
      } catch (err) {
        if (!running) break;
        logErr(`SSE disconnected: ${err?.message || "retry"}`);
      }

      if (!running) break;
      await new Promise((resolve) => {
        reconnectTimer = setTimeout(resolve, reconnectDelayMs);
        reconnectTimer.unref?.();
      });
    }
  };

  return {
    start() {
      if (running) return;
      running = true;
      stdin.on("data", onStdinData);
      stdin.resume?.();
      void consumeSse();
    },
    stop() {
      running = false;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      sseAbort?.abort();
      stdin.removeListener?.("data", onStdinData);
    },
  };
}
