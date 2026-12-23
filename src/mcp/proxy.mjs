import { spawn } from "node:child_process";
import { requiresHumanApproval } from "../guard/index.mjs";
import { isOriginCritical } from "../core/policy.mjs";

export const MAX_LINE_BYTES = 1024 * 1024;
export const PROXY_ERROR_CODE = -32003;

const INTERACTIVE_MUTATION_TOOLS = new Set([
  "click",
  "submit",
  "press_key",
  "evaluate",
  "fill_form",
  "type",
  "browser_click",
  "browser_press_key",
  "browser_evaluate",
  "browser_fill_form",
]);

const PRESS_KEY_TOOLS = new Set(["press_key", "browser_press_key"]);

const URL_ARG_KEYS = ["url", "origin", "targetUrl", "target_url", "tabUrl", "tab_url", "href", "pageUrl", "page_url", "endpoint"];
const TEXT_ARG_KEYS = [
  "action",
  "intent",
  "label",
  "text",
  "selector",
  "element",
  "ref",
  "button",
  "name",
  "title",
  "description",
  "expression",
  "function",
  "code",
  "command",
  "key",
  "keys",
];

function normalizeOriginString(raw) {
  const text = String(raw || "").trim();
  if (!text) return "";
  try {
    const parsed = new URL(text);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin.toLowerCase();
    }
    return "";
  } catch {
    return "";
  }
}

function originMatchesRule(targetOrigin, rule) {
  const cleanedRule = String(rule || "").trim().toLowerCase();
  if (!cleanedRule || !targetOrigin) return false;
  let targetHost = "";
  let targetOrig = "";
  try {
    const u = new URL(targetOrigin.includes("://") ? targetOrigin : `https://${targetOrigin}`);
    targetOrig = u.origin.toLowerCase();
    targetHost = u.hostname.toLowerCase();
  } catch {
    targetOrig = targetOrigin.toLowerCase();
    targetHost = targetOrig.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  }
  const wildcardHost = cleanedRule.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (wildcardHost.startsWith("*.")) {
    const suffix = wildcardHost.slice(2);
    return targetHost === suffix || targetHost.endsWith(`.${suffix}`);
  }
  if (cleanedRule.includes("://")) {
    const ruleOrig = normalizeOriginString(cleanedRule);
    return ruleOrig ? targetOrig === ruleOrig : targetOrig === cleanedRule;
  }
  return targetHost === wildcardHost || targetOrig === cleanedRule;
}

function extractOriginsFromArgs(args, depth = 0, out = new Set()) {
  if (!args || typeof args !== "object" || depth > 3) return out;
  for (const [key, val] of Object.entries(args)) {
    if (typeof val === "string") {
      if (URL_ARG_KEYS.includes(key) || /^https?:\/\//i.test(val.trim())) {
        const orig = normalizeOriginString(val);
        if (orig) out.add(orig);
      }
    } else if (val && typeof val === "object") {
      extractOriginsFromArgs(val, depth + 1, out);
    }
  }
  return out;
}

function collectActionText(name, args) {
  const parts = [String(name || "")];
  if (args && typeof args === "object") {
    for (const key of TEXT_ARG_KEYS) {
      const val = args[key];
      if (typeof val === "string" && val.trim()) {
        parts.push(val.trim());
      } else if (Array.isArray(val)) {
        for (const item of val) {
          if (typeof item === "string" && item.trim()) parts.push(item.trim());
        }
      }
    }
    if (Array.isArray(args.fields)) {
      for (const f of args.fields) {
        if (f && typeof f === "object") {
          for (const k of ["name", "label", "selector", "ref", "description"]) {
            if (typeof f[k] === "string" && f[k].trim()) parts.push(f[k].trim());
          }
        }
      }
    }
  }
  return parts.join(" ");
}

function isInteractiveMutationTool(toolName, args) {
  const lower = String(toolName || "").trim().toLowerCase();
  if (!lower) return false;
  const tail = lower.split(/(?:__|[./:])/).pop() || lower;
  const matched = INTERACTIVE_MUTATION_TOOLS.has(lower) || INTERACTIVE_MUTATION_TOOLS.has(tail);
  if (!matched) return false;

  if (PRESS_KEY_TOOLS.has(lower) || PRESS_KEY_TOOLS.has(tail)) {
    const rawKey = args?.key ?? args?.keys ?? args?.code ?? "";
    const keyList = Array.isArray(rawKey) ? rawKey : [rawKey];
    const hasSubmitKey = keyList.some((k) => {
      const s = String(k ?? "");
      return /^(?:enter|return|space|numpadenter|\r|\n|\s)$/i.test(s);
    });
    return hasSubmitKey;
  }
  return true;
}

/**
 * Inspects a single MCP `tools/call` invocation before it reaches an upstream MCP server.
 * Returns `{ verdict: "allow" | "deny" | "require_approval", ... }`.
 */
export function inspectMcpToolCall({ name = "", args = {}, policy = null } = {}) {
  const toolName = String(name || "").trim();
  const safeArgs = args && typeof args === "object" ? args : {};
  const origins = Array.from(extractOriginsFromArgs(safeArgs));
  const primaryOrigin = origins[0] || "";

  // 1. Hard policy deny for blocked_origins
  if (policy && Array.isArray(policy.blocked_origins) && policy.blocked_origins.length > 0) {
    for (const origin of origins) {
      for (const blockedRule of policy.blocked_origins) {
        if (originMatchesRule(origin, blockedRule)) {
          return {
            verdict: "deny",
            code: "TIARA_PROXY_POLICY_DENIED",
            riskLevel: "critical",
            origin,
            matchedRule: blockedRule,
            reason: `MCP tool "${toolName}" targeting blocked origin "${origin}" denied by policy rule "${blockedRule}".`,
          };
        }
      }
    }
  }

  // 2. Check critical_origins match
  let matchedCriticalOrigin = "";
  if (policy && Array.isArray(policy.critical_origins) && policy.critical_origins.length > 0) {
    for (const origin of origins) {
      if (isOriginCritical(policy, origin)) {
        matchedCriticalOrigin = origin;
        break;
      }
    }
  }

  // 3. Immutable P0 irreversible action guard (NFKC, zero-width/bidi & homoglyph safe)
  const actionText = collectActionText(toolName, safeArgs);
  const hitlCheck = requiresHumanApproval(actionText);
  if (hitlCheck.blocked) {
    return {
      verdict: "require_approval",
      code: "TIARA_PROXY_APPROVAL_REQUIRED",
      riskLevel: matchedCriticalOrigin ? "critical" : "high",
      origin: matchedCriticalOrigin || primaryOrigin,
      matchedPattern: hitlCheck.matchedPattern,
      reason: `MCP tool "${toolName}" matched irreversible action guard (${hitlCheck.reason}).`,
    };
  }

  // 4. Interactive browser mutation targeting policy.critical_origins
  if (matchedCriticalOrigin && isInteractiveMutationTool(toolName, safeArgs)) {
    return {
      verdict: "require_approval",
      code: "TIARA_PROXY_CRITICAL_ORIGIN_MUTATION",
      riskLevel: "critical",
      origin: matchedCriticalOrigin,
      matchedRule: matchedCriticalOrigin,
      reason: `Interactive browser mutation tool "${toolName}" targets critical origin "${matchedCriticalOrigin}".`,
    };
  }

  return {
    verdict: "allow",
    code: null,
    riskLevel: null,
    origin: primaryOrigin,
    reason: null,
  };
}

function writeJsonRpcError(output, id, code, message, data = undefined) {
  if (id === undefined || id === null) return;
  const errObj = { code, message };
  if (data !== undefined) errObj.data = data;
  const line = `${JSON.stringify({ jsonrpc: "2.0", id, error: errObj })}\n`;
  output.write(line);
}

function createBoundedLineReader(stream, { maxBytes = MAX_LINE_BYTES, onLine, onOversize, onEnd }) {
  let chunks = [];
  let bufferedBytes = 0;
  let droppingOversize = false;

  stream.on("data", (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    let offset = 0;

    while (offset < buf.length) {
      const nlIdx = buf.indexOf(0x0a, offset);
      if (nlIdx === -1) {
        const piece = buf.subarray(offset);
        if (!droppingOversize) {
          if (bufferedBytes + piece.length > maxBytes) {
            chunks = [];
            bufferedBytes = 0;
            droppingOversize = true;
            onOversize?.(maxBytes);
          } else {
            chunks.push(piece);
            bufferedBytes += piece.length;
          }
        }
        break;
      }

      const piece = buf.subarray(offset, nlIdx);
      offset = nlIdx + 1;

      if (droppingOversize) {
        droppingOversize = false;
        chunks = [];
        bufferedBytes = 0;
        continue;
      }

      if (bufferedBytes + piece.length > maxBytes) {
        chunks = [];
        bufferedBytes = 0;
        onOversize?.(maxBytes);
        continue;
      }

      const fullBuf = chunks.length > 0 ? Buffer.concat([...chunks, piece]) : piece;
      chunks = [];
      bufferedBytes = 0;
      const line = fullBuf.toString("utf8").replace(/\r$/, "");
      if (line.length > 0) {
        onLine(line);
      }
    }
  });

  stream.on("end", () => {
    if (!droppingOversize && bufferedBytes > 0) {
      const line = Buffer.concat(chunks).toString("utf8").replace(/\r$/, "");
      chunks = [];
      bufferedBytes = 0;
      if (line.length > 0) {
        onLine(line);
      }
    }
    onEnd?.();
  });
}

/**
 * Transparent stdio JSON-RPC 2.0 MCP Action Proxy.
 * Strictly reserves clientOutput (stdout) for JSON-RPC 2.0 frames.
 */
export function createMcpActionProxy({
  clientInput,
  clientOutput,
  upstreamInput,
  upstreamOutput,
  policy = null,
  requestApprovalFn = null,
  stderr = process.stderr,
  maxLineBytes = MAX_LINE_BYTES,
} = {}) {
  let stopped = false;

  const logErr = (msg) => {
    try {
      stderr?.write?.(`[opentiara-proxy] ${msg}\n`);
    } catch {
      // ignore stderr failure
    }
  };

  const handleClientLine = async (rawLine) => {
    if (stopped) return;
    let msg;
    try {
      msg = JSON.parse(rawLine);
    } catch {
      // Non-JSON or malformed frame: forward unchanged
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    if (!msg || typeof msg !== "object" || msg.method !== "tools/call") {
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    const toolName = String(msg.params?.name || "");
    const toolArgs =
      msg.params?.arguments && typeof msg.params.arguments === "object"
        ? msg.params.arguments
        : {};

    const inspection = inspectMcpToolCall({
      name: toolName,
      args: toolArgs,
      policy,
    });

    if (inspection.verdict === "allow") {
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    if (inspection.verdict === "deny") {
      logErr(`BLOCKED ${toolName}: ${inspection.reason}`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `${inspection.code}: ${inspection.reason}`,
        { code: inspection.code, origin: inspection.origin || undefined },
      );
      return;
    }

    // verdict === "require_approval" — strictly fail-closed
    if (typeof requestApprovalFn !== "function") {
      logErr(`FAIL-CLOSED ${toolName}: No approval handler configured.`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `TIARA_PROXY_HUB_UNAVAILABLE: Human approval required for "${toolName}" but OpenTiara Hub is unavailable.`,
        { code: "TIARA_PROXY_HUB_UNAVAILABLE", origin: inspection.origin || undefined },
      );
      return;
    }

    try {
      const result = await requestApprovalFn({
        name: toolName,
        args: toolArgs,
        inspection,
        message: msg,
      });
      if (result?.decision === "approved") {
        upstreamOutput.write(`${rawLine}\n`);
        return;
      }
      const decision = String(result?.decision || "rejected");
      logErr(`REJECTED ${toolName} (decision=${decision})`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `TIARA_PROXY_APPROVAL_REJECTED: Human decision "${decision}" blocked MCP tool "${toolName}".`,
        {
          code: "TIARA_PROXY_APPROVAL_REJECTED",
          decision,
          ticketId: result?.ticketId || undefined,
          origin: inspection.origin || undefined,
        },
      );
    } catch (err) {
      logErr(`FAIL-CLOSED ${toolName}: Hub approval failed (${err?.message || "error"})`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `TIARA_PROXY_HUB_UNAVAILABLE: Failed to obtain human approval for "${toolName}" (${err?.message || "hub offline"}).`,
        {
          code: "TIARA_PROXY_HUB_UNAVAILABLE",
          origin: inspection.origin || undefined,
        },
      );
    }
  };

  createBoundedLineReader(clientInput, {
    maxBytes: maxLineBytes,
    onLine: (line) => {
      void handleClientLine(line);
    },
    onOversize: (limit) => {
      logErr(`Dropped oversized client frame exceeding ${limit} bytes.`);
    },
    onEnd: () => {
      try {
        upstreamOutput.end?.();
      } catch {
        // ignore
      }
    },
  });

  createBoundedLineReader(upstreamInput, {
    maxBytes: maxLineBytes,
    onLine: (line) => {
      if (!stopped) {
        clientOutput.write(`${line}\n`);
      }
    },
    onOversize: (limit) => {
      logErr(`Dropped oversized upstream frame exceeding ${limit} bytes.`);
    },
  });

  return {
    stop() {
      stopped = true;
    },
  };
}

/**
 * Spawns an upstream MCP server process (shell: false) wrapped by createMcpActionProxy.
 */
export function spawnMcpActionProxy({
  command,
  args = [],
  hubUrl = "http://127.0.0.1:7742",
  token = "",
  policy = null,
  clientInput = process.stdin,
  clientOutput = process.stdout,
  stderr = process.stderr,
  requestApprovalFn = null,
  timeoutMs = 120_000,
} = {}) {
  if (!command || typeof command !== "string") {
    throw new Error("spawnMcpActionProxy requires a non-empty command.");
  }

  const child = spawn(command, args, {
    shell: false,
    stdio: ["pipe", "pipe", "inherit"],
  });

  const defaultRequestApproval = async ({ name, args: toolArgs, inspection }) => {
    if (!token) {
      throw new Error("Missing OpenTiara Hub Bearer token");
    }
    const base = String(hubUrl || "http://127.0.0.1:7742").replace(/\/+$/, "");
    const res = await fetch(`${base}/api/handoffs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        kind: "approval",
        wait: true,
        agent: "mcp-action-proxy",
        action: name,
        origin: inspection.origin || "",
        riskLevel: inspection.riskLevel || "high",
        summary: inspection.reason || `Approve MCP tool call: ${name}`,
        boundParams: toolArgs,
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data.result || data;
  };

  const proxy = createMcpActionProxy({
    clientInput,
    clientOutput,
    upstreamInput: child.stdout,
    upstreamOutput: child.stdin,
    policy,
    stderr,
    requestApprovalFn: requestApprovalFn || defaultRequestApproval,
  });

  const stop = () => {
    proxy.stop();
    try {
      if (!child.killed) child.kill("SIGTERM");
    } catch {
      // ignore
    }
  };

  return { child, proxy, stop };
}
