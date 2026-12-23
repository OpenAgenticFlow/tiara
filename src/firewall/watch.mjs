/**
 * Live Little Snitch style terminal monitor (`opentiara watch`) streaming
 * real-time firewall blocks & escalations from the local OpenTiara Hub SSE feed.
 */

export function formatWatchLine(event, { color = true } = {}) {
  const red = color ? "\x1b[1;31m" : "";
  const yellow = color ? "\x1b[1;33m" : "";
  const green = color ? "\x1b[32m" : "";
  const cyan = color ? "\x1b[36m" : "";
  const dim = color ? "\x1b[2m" : "";
  const reset = color ? "\x1b[0m" : "";

  const ts = event?.ts ? new Date(event.ts) : new Date();
  const timeStr = Number.isNaN(ts.getTime())
    ? "00:00:00"
    : ts.toTimeString().slice(0, 8);

  const decision = String(event?.decision || "block").toLowerCase();
  const badge =
    decision === "block"
      ? `${red}🛡 BLOCK ${reset}`
      : decision === "require_approval"
      ? `${yellow}⚠ PAUSE ${reset}`
      : `${green}✓ ALLOW ${reset}`;

  const ruleId = String(event?.ruleId || "FW-000").padEnd(6);
  const latency =
    typeof event?.latencyMs === "number"
      ? `${event.latencyMs.toFixed(2)}ms`.padStart(7)
      : " <0.1ms";
  const agent = String(event?.agent || "agent").slice(0, 14).padEnd(12);
  const source = String(event?.attribution?.label || event?.toolName || "unknown").slice(0, 38);
  const target = String(event?.targetSummary || event?.reason || "").slice(0, 72);

  return `${dim}[${timeStr}]${reset} ${badge} ${ruleId} ${dim}${latency}${reset}  ${agent}  ${cyan}${source}${reset}  ${target}`;
}

/**
 * Connects to `${hubUrl}/api/events` (SSE) and streams live firewall events to `stdout`.
 */
export async function runFirewallWatch({
  hubUrl = "http://127.0.0.1:7742",
  token = "",
  color = Boolean(process.stdout.isTTY),
  stdout = process.stdout,
  stderr = process.stderr,
  signal = null,
  fetchFn = fetch,
} = {}) {
  const base = String(hubUrl || "http://127.0.0.1:7742").replace(/\/+$/, "");
  const headers = { Accept: "text/event-stream" };
  if (token) headers.Authorization = `Bearer ${token}`;

  stdout.write(
    `🛡  OpenTiara Firewall Monitor — streaming live blocks from ${base}/api/events (Ctrl+C to exit)\n`,
  );

  const res = await fetchFn(`${base}/api/events`, {
    headers,
    signal: signal || undefined,
  });

  if (!res.ok || !res.body) {
    throw new Error(`Failed to connect to OpenTiara Hub SSE (${res.status} ${res.statusText || ""})`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let currentEvent = "message";

  const dispatchFrame = (eventType, dataLines) => {
    if (dataLines.length === 0) return;
    const raw = dataLines.join("\n").trim();
    if (!raw) return;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (eventType === "snapshot" && Array.isArray(parsed?.firewallEvents)) {
      const recent = [...parsed.firewallEvents].reverse();
      for (const ev of recent) {
        stdout.write(`${formatWatchLine(ev, { color })}\n`);
      }
    } else if (eventType === "firewall") {
      stdout.write(`${formatWatchLine(parsed, { color })}\n`);
    }
  };

  let dataLines = [];
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        if (line === "") {
          dispatchFrame(currentEvent, dataLines);
          currentEvent = "message";
          dataLines = [];
        } else if (line.startsWith("event:")) {
          currentEvent = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
    }
  } catch (err) {
    if (signal?.aborted) return;
    stderr?.write?.(`[opentiara-watch] Stream ended: ${err?.message || "disconnected"}\n`);
    throw err;
  }
}
