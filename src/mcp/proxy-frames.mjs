/**
 * Bounded JSON-RPC 2.0 framing, fail-closed batch rejection, and MCP tool-argument
 * origin/action extractors shared by `src/mcp/proxy.mjs`.
 */
import { normalizeOriginString } from "../core/origin.mjs";

export const MAX_LINE_BYTES = 1024 * 1024;
export const PROXY_ERROR_CODE = -32003;
export const JSON_RPC_INVALID_REQUEST = -32600;

export const BATCH_UNSUPPORTED_MESSAGE =
  "Invalid Request: JSON-RPC 2.0 batch arrays are not supported by the OpenTiara MCP Action Proxy. Send one JSON-RPC frame per line.";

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

const URL_ARG_KEYS = [
  "url",
  "origin",
  "targetUrl",
  "target_url",
  "tabUrl",
  "tab_url",
  "href",
  "pageUrl",
  "page_url",
  "endpoint",
];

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

export function extractOriginsFromArgs(args, depth = 0, out = new Set()) {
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

export function collectActionText(name, args) {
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

export function isInteractiveMutationTool(toolName, args) {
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

export function writeJsonRpcError(output, id, code, message, data = undefined) {
  if (id === undefined || id === null) return;
  const errObj = { code, message };
  if (data !== undefined) errObj.data = data;
  const line = `${JSON.stringify({ jsonrpc: "2.0", id, error: errObj })}\n`;
  output.write(line);
}

/**
 * Fail-closed rejection for JSON-RPC 2.0 batch arrays. Every element is dropped
 * uninspected so a batch can never smuggle `tools/call`, `tools/list`, or
 * `elicitation/create` past the proxy pipeline.
 */
export function rejectBatchFrame(output, batch) {
  if (batch.length === 0) {
    output.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: JSON_RPC_INVALID_REQUEST,
          message: BATCH_UNSUPPORTED_MESSAGE,
          data: { code: "TIARA_PROXY_BATCH_UNSUPPORTED" },
        },
      })}\n`,
    );
    return;
  }
  for (const item of batch) {
    if (
      item &&
      typeof item === "object" &&
      !Array.isArray(item) &&
      item.id !== undefined &&
      item.id !== null
    ) {
      writeJsonRpcError(output, item.id, JSON_RPC_INVALID_REQUEST, BATCH_UNSUPPORTED_MESSAGE, {
        code: "TIARA_PROXY_BATCH_UNSUPPORTED",
      });
    }
  }
}

export function createBoundedLineReader(stream, { maxBytes = MAX_LINE_BYTES, onLine, onOversize, onEnd }) {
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
