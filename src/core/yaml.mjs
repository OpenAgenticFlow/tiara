import fs from "node:fs";
import path from "node:path";
import { SecurityInvariantError, validateHitlConfig } from "../guard/index.mjs";
import { normalizeOrigin } from "../vault/index.mjs";

const ALLOWED_TRANSPORTS = new Set(["tailscale", "wireguard", "cloudflare_access"]);
const ALLOWED_STEP_TYPES = new Set([
  "navigate",
  "desktop",
  "browser",
  "await_otp",
  "takeover",
  "hitl_action",
]);

function stripInlineComment(rawLine) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && rawLine[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      let backslashes = 0;
      for (let j = i - 1; j >= 0 && rawLine[j] === "\\"; j -= 1) {
        backslashes += 1;
      }
      if (backslashes % 2 === 0) {
        inDouble = !inDouble;
      }
      continue;
    }
    if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(rawLine[i - 1])) {
        return rawLine.slice(0, i);
      }
    }
  }
  return rawLine;
}

function unquoteDouble(raw) {
  let out = "";
  for (let i = 1; i < raw.length - 1; i += 1) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length - 1) {
      const next = raw[i + 1];
      i += 1;
      if (next === "n") out += "\n";
      else if (next === "r") out += "\r";
      else if (next === "t") out += "\t";
      else if (next === '"') out += '"';
      else if (next === "\\") out += "\\";
      else out += "\\" + next;
    } else {
      out += ch;
    }
  }
  return out;
}

function splitTopLevelCommas(inner) {
  const parts = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
    } else if (ch === '"' && !inSingle) {
      let backslashes = 0;
      for (let j = i - 1; j >= 0 && inner[j] === "\\"; j -= 1) backslashes += 1;
      if (backslashes % 2 === 0) inDouble = !inDouble;
      current += ch;
    } else if (ch === "," && !inSingle && !inDouble) {
      parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim().length > 0) parts.push(current.trim());
  return parts;
}

function parseScalar(raw) {
  const val = raw.trim();
  if (val === "true") return true;
  if (val === "false") return false;
  if (val === "null" || val === "~" || val === "") return null;
  if (/^-?\d+(\.\d+)?$/.test(val)) return Number(val);

  if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
    return unquoteDouble(val);
  }
  if (val.startsWith("'") && val.endsWith("'") && val.length >= 2) {
    return val.slice(1, -1).replace(/''/g, "'");
  }
  if (val.startsWith("[") && val.endsWith("]")) {
    const inner = val.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevelCommas(inner).map((item) => parseScalar(item));
  }
  return val;
}

function findUnquotedColon(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      let backslashes = 0;
      for (let j = i - 1; j >= 0 && text[j] === "\\"; j -= 1) backslashes += 1;
      if (backslashes % 2 === 0) inDouble = !inDouble;
    } else if (ch === ":" && !inSingle && !inDouble) {
      const next = text[i + 1];
      if (next === undefined || /\s/.test(next)) {
        return i;
      }
    }
  }
  return -1;
}

/**
 * Zero-dependency YAML subset parser tailored for declarative opentiara/v0.1 manifests.
 */
export function parseYaml(yamlText) {
  const tokens = [];
  for (const rawLine of String(yamlText ?? "").split(/\r?\n/)) {
    const cleaned = stripInlineComment(rawLine).replace(/\s+$/, "");
    if (!cleaned.trim()) continue;
    const indent = cleaned.length - cleaned.trimStart().length;
    tokens.push({ indent, text: cleaned.trimStart() });
  }

  if (tokens.length === 0) return {};

  function parseBlock(idx) {
    const tok = tokens[idx];
    if (tok.text === "-" || tok.text.startsWith("- ")) {
      return parseSequence(idx, tok.indent);
    }
    return parseMapping(idx, tok.indent);
  }

  function parseMapping(startIdx, mapIndent, initialEntries = null) {
    const obj = initialEntries ? { ...initialEntries } : {};
    let idx = startIdx;

    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        throw new Error(`Unexpected indentation near "${tok.text}"`);
      }
      if (tok.text === "-" || tok.text.startsWith("- ")) break;

      const colonIdx = findUnquotedColon(tok.text);
      if (colonIdx === -1) {
        throw new Error(`Expected key: value near "${tok.text}"`);
      }

      const key = tok.text.slice(0, colonIdx).trim();
      const rest = tok.text.slice(colonIdx + 1).trim();
      idx += 1;

      if (rest.length > 0) {
        obj[key] = parseScalar(rest);
      } else if (
        idx < tokens.length &&
        (tokens[idx].indent > mapIndent ||
          (tokens[idx].indent === mapIndent &&
            (tokens[idx].text === "-" || tokens[idx].text.startsWith("- "))))
      ) {
        const child = parseBlock(idx);
        obj[key] = child.value;
        idx = child.nextIdx;
      } else {
        obj[key] = {};
      }
    }

    return { value: obj, nextIdx: idx };
  }

  function parseSequence(startIdx, seqIndent) {
    const arr = [];
    let idx = startIdx;

    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) {
        throw new Error(`Unexpected sequence indentation near "${tok.text}"`);
      }
      if (tok.text !== "-" && !tok.text.startsWith("- ")) break;

      const remainder = tok.text.slice(1).trimStart();
      idx += 1;

      if (remainder.length === 0) {
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          const child = parseBlock(idx);
          arr.push(child.value);
          idx = child.nextIdx;
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findUnquotedColon(remainder);
      if (colonIdx !== -1) {
        const key = remainder.slice(0, colonIdx).trim();
        const rest = remainder.slice(colonIdx + 1).trim();
        const item = {};

        if (rest.length > 0) {
          item[key] = parseScalar(rest);
        } else if (idx < tokens.length && tokens[idx].indent > seqIndent + 2) {
          const child = parseBlock(idx);
          item[key] = child.value;
          idx = child.nextIdx;
        } else {
          item[key] = {};
        }

        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          const restMap = parseMapping(idx, tokens[idx].indent, item);
          arr.push(restMap.value);
          idx = restMap.nextIdx;
        } else {
          arr.push(item);
        }
      } else {
        arr.push(parseScalar(remainder));
      }
    }

    return { value: arr, nextIdx: idx };
  }

  return parseBlock(0).value;
}

/**
 * Validates a parsed opentiara/v0.1 workflow against schema rules and all P0 invariants
 * in SECURITY.md.
 */
export function validateWorkflow(doc, filename = "<memory>") {
  if (!doc || typeof doc !== "object") {
    throw new SecurityInvariantError(`Workflow ${filename} must parse to an object.`);
  }
  if (doc.api_version !== "opentiara/v0.1") {
    throw new SecurityInvariantError(
      `Workflow ${filename}: unsupported api_version "${doc.api_version}".`,
    );
  }
  if (doc.kind !== "CrossDeviceWorkflow") {
    throw new SecurityInvariantError(`Workflow ${filename}: kind must be "CrossDeviceWorkflow".`);
  }

  if (!doc.metadata?.id || !doc.metadata?.name) {
    throw new SecurityInvariantError(`Workflow ${filename}: metadata.id and metadata.name required.`);
  }

  const transport = doc.remote_control?.transport || "tailscale";
  if (!ALLOWED_TRANSPORTS.has(transport)) {
    throw new SecurityInvariantError(
      `Workflow ${filename}: unsupported transport "${transport}".`,
    );
  }

  if (!doc.auth_bridge || doc.auth_bridge.expose_secrets_to_llm !== false) {
    throw new SecurityInvariantError(
      `Workflow ${filename}: auth_bridge.expose_secrets_to_llm MUST be strictly false.`,
      { code: "SECRETS_TO_LLM_DISALLOWED", statusCode: 400 },
    );
  }

  const allowlist = Array.isArray(doc.auth_bridge.otp_origin_allowlist)
    ? doc.auth_bridge.otp_origin_allowlist.map((entry) => normalizeOrigin(entry))
    : [];

  const validatedHitl = validateHitlConfig(doc.hitl_guard);

  if (!Array.isArray(doc.steps) || doc.steps.length === 0) {
    throw new SecurityInvariantError(`Workflow ${filename}: steps must be a non-empty list.`);
  }

  for (const step of doc.steps) {
    if (!step?.id || !step?.title || !ALLOWED_STEP_TYPES.has(step?.type)) {
      throw new SecurityInvariantError(
        `Workflow ${filename}: invalid step definition (${JSON.stringify(step?.id || step)}).`,
      );
    }
    if (step.type === "await_otp") {
      const origin = normalizeOrigin(step.origin);
      if (!step.selector || typeof step.selector !== "string") {
        throw new SecurityInvariantError(
          `Workflow ${filename}: await_otp step "${step.id}" requires a DOM selector.`,
        );
      }
      if (allowlist.length > 0 && !allowlist.includes(origin)) {
        throw new SecurityInvariantError(
          `Workflow ${filename}: await_otp origin ${origin} not in otp_origin_allowlist.`,
          { code: "ORIGIN_NOT_ALLOWLISTED", statusCode: 403 },
        );
      }
    }
  }

  return {
    ...doc,
    auth_bridge: {
      ...doc.auth_bridge,
      otp_origin_allowlist: allowlist,
    },
    validatedHitl,
  };
}

export function loadWorkflowsFromDir(dirPath) {
  const entries = fs
    .readdirSync(dirPath, { withFileTypes: true })
    .filter((entry) => entry.isFile() && (entry.name.endsWith(".yaml") || entry.name.endsWith(".yml")))
    .sort((a, b) => a.name.localeCompare(b.name));

  return entries.map((entry) => {
    const fullPath = path.join(dirPath, entry.name);
    const parsed = parseYaml(fs.readFileSync(fullPath, "utf8"));
    return validateWorkflow(parsed, entry.name);
  });
}
