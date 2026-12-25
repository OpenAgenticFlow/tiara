/**
 * Phase 1 Privacy Receipt — observe-only hooks for pre-tool calls and tool outputs.
 * Observation NEVER blocks and never throws; callers append returned events to the log.
 */

import os from "node:os";
import {
  FILE_TOOLS,
  META_ORCHESTRATION_TOOLS,
  NETWORK_TOOLS,
  SHELL_TOOLS,
  extractToolFields,
} from "../index.mjs";
import { scanPersonalData } from "./pii.mjs";
import { classifyAgentMemoryPath, isPersonalDocumentPath } from "./memory-paths.mjs";
import {
  attribute,
  buildEvent,
  commandLooksLikeNetwork,
  commandLooksLikeWrite,
  extractShellPathTokens,
  extractWrittenText,
  filePathsFromInput,
  hostFromUrls,
  isMcpTool,
  mcpServerFromToolName,
  outputToTextAndPath,
} from "./events.mjs";

const WRITE_TOOLS = new Set([
  "edit",
  "write",
  "multiedit",
  "notebookedit",
  "write_file",
  "edit_file",
  "editfiles",
  "replace",
  "strreplace",
  "replace_file_content",
  "multi_replace_file_content",
  "write_code",
  "pre_write_code",
  "apply_patch",
]);

const SKIP_OBSERVATION_TOOLS = new Set([
  ...META_ORCHESTRATION_TOOLS,
  "todowrite",
  "todo_write",
  "update_plan",
  "enter_plan_mode",
]);
export function isPrivacyObservationEnabled(policy = null, env = process.env) {
  if (env.OPENTIARA_PRIVACY_RECEIPT === "0" || env.OPENTIARA_PRIVACY_RECEIPT === "false") return false;
  if (policy?.firewall?.privacy_receipt === false) return false;
  return true;
}
export function observePreTool({
  agent = "unknown",
  toolName = "",
  toolInput = null,
  cwd = process.cwd(),
  transcriptPath = "",
  mcpServer = "",
  skillHint = null,
  policy = null,
  env = process.env,
  homeDir = os.homedir(),
  now = Date.now(),
} = {}) {
  const result = { events: [], piiCount: 0 };
  try {
    if (!isPrivacyObservationEnabled(policy, env)) return result;

    const normTool = String(toolName || "").trim();
    const lowerTool = normTool.toLowerCase();
    if (SKIP_OBSERVATION_TOOLS.has(lowerTool)) return result;

    const fields = extractToolFields(toolInput);
    const command = fields.command || "";
    const filePaths = Array.from(new Set([...fields.filePaths, ...filePathsFromInput(toolInput)]));
    const urls = fields.urls || [];
    const rawText = typeof fields.rawText === "string" ? fields.rawText : "";
    const isShell = SHELL_TOOLS.has(lowerTool);
    const isFileTool = FILE_TOOLS.has(lowerTool);
    const isNet = NETWORK_TOOLS.has(lowerTool);
    const isMcp = isMcpTool(normTool, mcpServer);
    const atIso = new Date(now).toISOString();
    const events = [];
    let matchedForAttribution = "";

    const makeAttr = (matchedText) => attribute({ agent, toolName: normTool, toolInput, transcriptPath, mcpServer, skillHint, cwd, matchedText });

    // 1. Local agent memory files (write or read) — file tools
    let memoryWriteFindings = null;
    if (isFileTool) {
      const isWrite = WRITE_TOOLS.has(lowerTool);
      for (const fp of filePaths) {
        const mem = classifyAgentMemoryPath(fp, { cwd, homeDir });
        if (!mem) {
          if (!isWrite && isPersonalDocumentPath(fp)) {
            matchedForAttribution = matchedForAttribution || fp;
            events.push(
              buildEvent({
                kind: "personal_document_read",
                action: "read",
                channel: "file",
                agent,
                toolName: normTool,
                attribution: makeAttr(fp),
                target: { path: fp },
                atIso,
              }),
            );
          }
          continue;
        }
        matchedForAttribution = matchedForAttribution || fp;
        if (isWrite) {
          const written = extractWrittenText(toolInput);
          const scan = scanPersonalData(written);
          memoryWriteFindings = scan.findings;
          events.push(
            buildEvent({
              kind: "memory_write",
              action: "write",
              channel: "file",
              agent,
              toolName: normTool,
              attribution: makeAttr(fp),
              target: { path: mem.path },
              memory: mem,
              findings: scan.findings,
              atIso,
            }),
          );
        } else {
          events.push(
            buildEvent({
              kind: "memory_read",
              action: "read",
              channel: "file",
              agent,
              toolName: normTool,
              attribution: makeAttr(fp),
              target: { path: mem.path },
              memory: mem,
              atIso,
            }),
          );
        }
      }
    }

    // 2. Shell commands: memory file redirection, personal documents, inline PII
    if (isShell) {
      const tokens = extractShellPathTokens(command);
      const writeOp = commandLooksLikeWrite(command);
      const netOp = commandLooksLikeNetwork(command);
      const memPaths = [];
      const docPaths = [];
      for (const tok of tokens) {
        const mem = classifyAgentMemoryPath(tok, { cwd, homeDir });
        if (mem) {
          memPaths.push({ raw: tok, mem });
          continue;
        }
        if (isPersonalDocumentPath(tok)) docPaths.push(tok);
      }

      const cmdScan = scanPersonalData(command);
      let commandFindingsUsed = false;

      for (const { raw, mem } of memPaths) {
        matchedForAttribution = matchedForAttribution || raw;
        if (writeOp) {
          commandFindingsUsed = true;
          events.push(
            buildEvent({
              kind: "memory_write",
              action: "write",
              channel: "shell",
              agent,
              toolName: normTool,
              attribution: makeAttr(raw),
              target: { path: mem.path },
              memory: mem,
              findings: cmdScan.findings,
              atIso,
            }),
          );
        } else {
          events.push(
            buildEvent({
              kind: "memory_read",
              action: "read",
              channel: "shell",
              agent,
              toolName: normTool,
              attribution: makeAttr(raw),
              target: { path: mem.path },
              memory: mem,
              atIso,
            }),
          );
        }
      }

      // Shell commands that read a memory file with a personal-data payload piped out
      if (memPaths.length > 0 && cmdScan.total > 0 && !commandFindingsUsed) {
        commandFindingsUsed = true;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: netOp ? "share" : "tool_call",
            channel: "shell",
            agent,
            toolName: normTool,
            attribution: makeAttr(command),
            target: {},
            findings: cmdScan.findings,
            atIso,
          }),
        );
      }

      for (const doc of docPaths) {
        matchedForAttribution = matchedForAttribution || doc;
        events.push(
          buildEvent({
            kind: "personal_document_read",
            action: "read",
            channel: "shell",
            agent,
            toolName: normTool,
            attribution: makeAttr(doc),
            target: { path: doc },
            atIso,
          }),
        );
      }

      if (!commandFindingsUsed && cmdScan.total > 0) {
        matchedForAttribution = matchedForAttribution || command.slice(0, 120);
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: netOp ? "share" : "tool_call",
            channel: "shell",
            agent,
            toolName: normTool,
            attribution: makeAttr(command),
            target: { host: hostFromUrls(urls) || undefined },
            findings: cmdScan.findings,
            atIso,
          }),
        );
      }
    }

    // 3. MCP tool calls: PII in the tool arguments is being shared with the MCP server
    if (isMcp && !isFileTool && !isShell) {
      const scan = scanPersonalData(rawText);
      if (scan.total > 0) {
        const server = mcpServerFromToolName(normTool, mcpServer);
        matchedForAttribution = matchedForAttribution || rawText;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "share",
            channel: "mcp",
            agent,
            toolName: normTool,
            attribution: makeAttr(rawText),
            target: { server: server || undefined, tool: normTool },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    // 4. Network tools (WebFetch / http_request): PII in URL or body is leaving the machine
    if (isNet) {
      const scan = scanPersonalData(`${urls.join(" ")}\n${rawText}`);
      if (scan.total > 0) {
        matchedForAttribution = matchedForAttribution || urls[0] || rawText;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "send",
            channel: "network",
            agent,
            toolName: normTool,
            attribution: makeAttr(urls[0] || rawText),
            target: { host: hostFromUrls(urls) || undefined },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    // 5. Regular file writes: PII written by the agent into a project file
    if (isFileTool && WRITE_TOOLS.has(lowerTool) && memoryWriteFindings === null) {
      const written = extractWrittenText(toolInput);
      const scan = scanPersonalData(written);
      if (scan.total > 0) {
        matchedForAttribution = matchedForAttribution || filePaths[0] || normTool;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "write",
            channel: "file_write",
            agent,
            toolName: normTool,
            attribution: makeAttr(filePaths[0] || normTool),
            target: { path: filePaths[0] },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    // 6. Unknown / custom tools: PII inside arbitrary arguments
    if (!isMcp && !isFileTool && !isShell && !isNet) {
      const scan = scanPersonalData(rawText);
      if (scan.total > 0) {
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "tool_call",
            channel: "tool",
            agent,
            toolName: normTool || "tool",
            attribution: makeAttr(rawText),
            target: { tool: normTool || undefined },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    result.events = events;
    result.piiCount = events.reduce((sum, e) => sum + e.piiCount, 0);
    return result;
  } catch {
    return result;
  }
}

/**
 * Post-tool privacy observation: detects personal data in tool output (what the AI read),
 * including reads of local agent memory files.
 */
export function observeToolOutput({
  agent = "unknown",
  toolName = "",
  toolInput = null,
  output = "",
  cwd = process.cwd(),
  transcriptPath = "",
  mcpServer = "",
  skillHint = null,
  policy = null,
  env = process.env,
  homeDir = os.homedir(),
  now = Date.now(),
} = {}) {
  const result = { events: [], piiCount: 0 };
  try {
    if (!isPrivacyObservationEnabled(policy, env)) return result;
    const normTool = String(toolName || "").trim();
    const lowerTool = normTool.toLowerCase();
    if (SKIP_OBSERVATION_TOOLS.has(lowerTool)) return result;

    const { text, filePath } = outputToTextAndPath(output);
    if (!text || !text.trim()) return result;

    const inputPaths = filePathsFromInput(toolInput);
    const candidatePath = filePath || inputPaths[0] || "";
    const mem = candidatePath ? classifyAgentMemoryPath(candidatePath, { cwd, homeDir }) : null;
    const scan = scanPersonalData(text);
    if (scan.total === 0 && !mem) return result;

    const isMcp = isMcpTool(normTool, mcpServer);
    const atIso = new Date(now).toISOString();
    const attr = attribute({
      agent,
      toolName: normTool,
      toolInput,
      transcriptPath,
      mcpServer,
      skillHint,
      cwd,
      matchedText: candidatePath || scan.findings[0]?.preview || normTool,
    });

    const events = [];
    if (mem) {
      events.push(
        buildEvent({
          kind: "memory_read",
          action: "read",
          channel: isMcp ? "mcp" : "tool_output",
          agent,
          toolName: normTool,
          attribution: attr,
          target: { path: mem.path },
          memory: mem,
          findings: scan.findings,
          atIso,
        }),
      );
    } else if (scan.total > 0) {
      events.push(
        buildEvent({
          kind: "pii_exposure",
          action: "read",
          channel: isMcp ? "mcp" : "tool_output",
          agent,
          toolName: normTool,
          attribution: attr,
          target: { path: candidatePath || undefined, server: mcpServer || undefined },
          findings: scan.findings,
          atIso,
        }),
      );
    }

    result.events = events;
    result.piiCount = events.reduce((sum, e) => sum + e.piiCount, 0);
    return result;
  } catch {
    return result;
  }
}
