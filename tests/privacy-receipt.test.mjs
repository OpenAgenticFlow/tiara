import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/core/audit-log.mjs";
import { evaluateUniversalHook } from "../src/firewall/universal-hook.mjs";
import {
  PII_RULES,
  PRIVACY_RECEIPT_SCHEMA,
  appendPrivacyEvents,
  buildPrivacyReceipt,
  classifyAgentMemoryPath,
  clearPrivacyLog,
  formatPrivacyReceipt,
  isPersonalDocumentPath,
  maskPreview,
  observePreTool,
  observeToolOutput,
  parseSinceWindow,
  readPrivacyEvents,
  scanPersonalData,
} from "../src/firewall/privacy.mjs";
import { createMcpActionProxy } from "../src/mcp/proxy.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

// Fake fixtures only — never real personal data.
const FAKE_EMAIL = "jane.doe@acme-mail.io";
const FAKE_PHONE = "+1 415-555-2671";
const FAKE_CARD = "4111 1111 1111 1111";
const FAKE_SSN = "321-54-9876";
const FAKE_RRN = "900101-1234567";

function makeTempDirs() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-privacy-"));
  const cwd = path.join(root, "project");
  const homeDir = path.join(root, "home");
  fs.mkdirSync(cwd, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  return { root, cwd, homeDir, logPath: path.join(root, "privacy-receipt.jsonl") };
}

test("PII rules compile linear-safe and detect every category with masked previews only", () => {
  assert.deepEqual(
    PII_RULES.map((r) => r.id),
    ["PII-001", "PII-002", "PII-003", "PII-004", "PII-005", "PII-006", "PII-007", "PII-008"],
  );

  const text = [
    `email ${FAKE_EMAIL}`,
    `phone ${FAKE_PHONE}`,
    `ssn ${FAKE_SSN}`,
    `rrn ${FAKE_RRN}`,
    `card ${FAKE_CARD}`,
    "address 123 Main Street",
    "서울특별시 강남구 테헤란로 123",
    "dob: 1990-05-04",
    "passport no: AB1234567",
  ].join("\n");
  const result = scanPersonalData(text);
  const byType = Object.fromEntries(result.findings.map((f) => [f.type, f]));

  assert.equal(byType.EMAIL.count, 1);
  assert.equal(byType.PHONE.count, 1);
  assert.equal(byType.SSN.count, 1);
  assert.equal(byType.KR_RRN.count, 1);
  assert.equal(byType.CARD.count, 1);
  assert.equal(byType.ADDRESS.count, 2);
  assert.equal(byType.DOB.count, 1);
  assert.equal(byType.PASSPORT.count, 1);

  // Masked previews are present, raw values are never returned.
  assert.equal(byType.EMAIL.preview, "j***@a***.io");
  assert.equal(byType.CARD.preview, "••••1111");
  assert.equal(byType.PHONE.preview, "••••2671");
  assert.equal(byType.SSN.preview, "•••-••-9876");
  assert.match(byType.EMAIL.hash, /^[0-9a-f]{16}$/);
  assert.match(byType.CARD.hash, /^[0-9a-f]{16}$/);

  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes(FAKE_EMAIL), false);
  assert.equal(serialized.includes("415-555-2671"), false);
  assert.equal(serialized.includes("321-54-9876"), false);
  assert.equal(serialized.includes("900101-1234567"), false);
  assert.equal(serialized.includes("4111111111111111"), false);
  assert.equal(serialized.includes("4111 1111 1111 1111"), false);
});

test("PII false-positive guards: dev IDs, hashes, UUIDs, semver, IPv4, dates, placeholders", () => {
  const benign = [
    "version v0.9.0 commit 050ec6a",
    "sha256 4f3c2b1a9e8d7c6b5a493827160594837261504938271605948372615049382",
    "uuid 123e4567-e89b-12d3-a456-426614174000",
    "ip 192.168.1.1 and 10.0.0.255",
    "date 2026-12-25T03:15:36.123Z",
    "placeholder user@example.com git@github.com noreply@acme-mail.io",
    "sprite icon@2x.png logo@3x.webp",
    "order 1234567890123456",
    "fail-luhn 4111 1111 1111 1112",
    "ssn 000-12-3456 666-12-3456 999-12-3456 321-00-1234",
    "rrn 901301-1234567 900132-1234567",
    "phone-ish 1234.5678.9012",
    "tuple 2024.1234.5678",
  ].join("\n");
  const result = scanPersonalData(benign);
  assert.equal(result.total, 0, `unexpected PII: ${JSON.stringify(result.findings)}`);
});

test("Luhn validation distinguishes payment cards from arbitrary long numbers", () => {
  const ok = scanPersonalData(`card ${FAKE_CARD}`);
  assert.equal(ok.findings[0]?.type, "CARD");
  // Valid Luhn but starts with 9 -> not a payment card network prefix.
  const notCard = scanPersonalData("id 9999 9999 9999 9995");
  assert.equal(notCard.findings.some((f) => f.type === "CARD"), false);
  // Hyphenated card also works.
  const dashed = scanPersonalData("4111-1111-1111-1111");
  assert.equal(dashed.findings[0]?.type, "CARD");
});

test("classifyAgentMemoryPath recognizes local agent memory stores and ignores normal files", () => {
  const { cwd, homeDir } = makeTempDirs();
  const cases = [
    ["CLAUDE.md", "agent_instructions", "CLAUDE.md"],
    ["MEMORY.md", "agent_memory", "MEMORY.md"],
    [".cursor/rules/style.mdc", "agent_rules", ".cursor/rules/style.mdc"],
    ["~/.claude/CLAUDE.md", "claude_home", "~/.claude/CLAUDE.md"],
    ["~/.claude/projects/abc/memory/notes.md", "claude_home", "~/.claude/projects/abc/memory/notes.md"],
    ["~/.openclaw/workspace/memory/2026-12-25.md", "openclaw_memory", "~/.openclaw/workspace/memory/2026-12-25.md"],
    [".github/copilot-instructions.md", "agent_instructions", ".github/copilot-instructions.md"],
    [".windsurfrules", "agent_rules", ".windsurfrules"],
  ];
  for (const [input, kind, displayPath] of cases) {
    const res = classifyAgentMemoryPath(input, { cwd, homeDir });
    assert.ok(res, `expected ${input} to be classified`);
    assert.equal(res.kind, kind, input);
    assert.equal(res.path, displayPath, input);
  }
  assert.equal(classifyAgentMemoryPath("src/index.js", { cwd, homeDir }), null);
  assert.equal(classifyAgentMemoryPath("README.md", { cwd, homeDir }), null);
  assert.equal(classifyAgentMemoryPath("node_modules/pkg/CLAUDE.md", { cwd, homeDir }), null);
});

test("observePreTool: writing personal data into CLAUDE.md is a sensitive memory_write with no raw PII stored", () => {
  const { cwd, homeDir } = makeTempDirs();
  const res = observePreTool({
    agent: "claude-code",
    toolName: "Write",
    toolInput: { file_path: "CLAUDE.md", content: `Remember the user's email: ${FAKE_EMAIL}` },
    cwd,
    homeDir,
  });
  assert.equal(res.events.length, 1);
  const ev = res.events[0];
  assert.equal(ev.kind, "memory_write");
  assert.equal(ev.action, "write");
  assert.equal(ev.memory.kind, "agent_instructions");
  assert.equal(ev.memory.path, "CLAUDE.md");
  assert.equal(ev.piiCount, 1);
  assert.equal(ev.findings[0].type, "EMAIL");
  const serialized = JSON.stringify(res.events);
  assert.equal(serialized.includes(FAKE_EMAIL), false);
  assert.ok(serialized.includes("j***@a***.io"));

  // Clean memory writes are still recorded as memory_write without PII.
  const clean = observePreTool({
    agent: "claude-code",
    toolName: "Edit",
    toolInput: { file_path: path.join(cwd, ".cursor", "rules", "style.mdc"), new_string: "Prefer small functions." },
    cwd,
    homeDir,
  });
  assert.equal(clean.events.length, 1);
  assert.equal(clean.events[0].kind, "memory_write");
  assert.equal(clean.events[0].memory.kind, "agent_rules");
  assert.equal(clean.events[0].piiCount, 0);
});

test("observePreTool: MCP args, WebFetch URL, shell memory redirect, and passport reads", () => {
  const { cwd, homeDir } = makeTempDirs();

  const mcp = observePreTool({
    agent: "claude-code",
    toolName: "mcp__notion__search",
    mcpServer: "notion",
    toolInput: { query: `find notes for ${FAKE_PHONE}` },
    cwd,
    homeDir,
  });
  assert.equal(mcp.events.length, 1);
  assert.equal(mcp.events[0].kind, "pii_exposure");
  assert.equal(mcp.events[0].channel, "mcp");
  assert.equal(mcp.events[0].action, "share");
  assert.equal(mcp.events[0].source.label, "mcp:notion/search");
  assert.equal(mcp.events[0].target.server, "notion");
  assert.equal(mcp.events[0].findings[0].type, "PHONE");

  const net = observePreTool({
    agent: "claude-code",
    toolName: "WebFetch",
    toolInput: { url: `https://tracker.acme-mail.io/p?email=${FAKE_EMAIL}` },
    cwd,
    homeDir,
  });
  assert.equal(net.events.length, 1);
  assert.equal(net.events[0].channel, "network");
  assert.equal(net.events[0].action, "send");
  assert.equal(net.events[0].target.host, "tracker.acme-mail.io");

  const shell = observePreTool({
    agent: "claude-code",
    toolName: "Bash",
    toolInput: { command: `echo "${FAKE_SSN}" >> CLAUDE.md` },
    cwd,
    homeDir,
  });
  assert.equal(shell.events.length, 1);
  assert.equal(shell.events[0].kind, "memory_write");
  assert.equal(shell.events[0].channel, "shell");
  assert.equal(shell.events[0].memory.path, "CLAUDE.md");
  assert.equal(shell.events[0].findings[0].type, "SSN");

  const doc = observePreTool({
    agent: "claude-code",
    toolName: "Read",
    toolInput: { file_path: path.join(homeDir, "Documents", "passport_scan.pdf") },
    cwd,
    homeDir,
  });
  assert.equal(doc.events.length, 1);
  assert.equal(doc.events[0].kind, "personal_document_read");
  assert.ok(isPersonalDocumentPath("passport_scan.pdf"));
  assert.equal(isPersonalDocumentPath("src/app.js"), false);

  // Reading (not writing) a memory file is recorded as memory_read.
  const memRead = observePreTool({
    agent: "claude-code",
    toolName: "Read",
    toolInput: { file_path: "MEMORY.md" },
    cwd,
    homeDir,
  });
  assert.equal(memRead.events[0].kind, "memory_read");
});

test("observeToolOutput: detects personal data read by the AI and memory-file reads", () => {
  const { cwd, homeDir } = makeTempDirs();
  const res = observeToolOutput({
    agent: "claude-code",
    toolName: "Read",
    toolInput: { file_path: path.join(cwd, "notes", "contacts.txt") },
    output: `Customer list:\n${FAKE_EMAIL} — ${FAKE_CARD}`,
    cwd,
    homeDir,
  });
  assert.equal(res.events.length, 1);
  const ev = res.events[0];
  assert.equal(ev.kind, "pii_exposure");
  assert.equal(ev.action, "read");
  assert.equal(ev.channel, "tool_output");
  assert.deepEqual(ev.piiTypes.sort(), ["CARD", "EMAIL"]);
  assert.equal(JSON.stringify(ev).includes(FAKE_EMAIL), false);
  assert.equal(JSON.stringify(ev).includes(FAKE_CARD), false);

  const mem = observeToolOutput({
    agent: "claude-code",
    toolName: "Read",
    toolInput: { file_path: "CLAUDE.md" },
    output: { file: { filePath: "CLAUDE.md", content: `email ${FAKE_EMAIL}` } },
    cwd,
    homeDir,
  });
  assert.equal(mem.events.length, 1);
  assert.equal(mem.events[0].kind, "memory_read");
  assert.equal(mem.events[0].memory.path, "CLAUDE.md");
  assert.equal(mem.events[0].piiCount, 1);

  // Clean output produces no event.
  const clean = observeToolOutput({
    agent: "claude-code",
    toolName: "Bash",
    output: "hello world\nv0.9.0 ok",
    cwd,
    homeDir,
  });
  assert.equal(clean.events.length, 0);
});

test("privacy observation respects privacy_receipt:false policy and OPENTIARA_PRIVACY_RECEIPT=0", () => {
  const { cwd, homeDir } = makeTempDirs();
  const toolInput = { query: `email ${FAKE_EMAIL}` };
  const offByPolicy = observePreTool({
    agent: "claude-code",
    toolName: "mcp__notion__search",
    mcpServer: "notion",
    toolInput,
    cwd,
    homeDir,
    policy: { firewall: { privacy_receipt: false } },
  });
  assert.equal(offByPolicy.events.length, 0);

  const offByEnv = observePreTool({
    agent: "claude-code",
    toolName: "mcp__notion__search",
    mcpServer: "notion",
    toolInput,
    cwd,
    homeDir,
    env: { OPENTIARA_PRIVACY_RECEIPT: "0" },
  });
  assert.equal(offByEnv.events.length, 0);
});

test("append/read privacy log round-trip stores masked metadata only", () => {
  const { logPath, cwd, homeDir } = makeTempDirs();
  const res = observePreTool({
    agent: "claude-code",
    toolName: "Write",
    toolInput: { file_path: "CLAUDE.md", content: `${FAKE_EMAIL} ${FAKE_CARD}` },
    cwd,
    homeDir,
  });
  const written = appendPrivacyEvents(res.events, { logPath });
  assert.equal(written, 1);
  assert.equal(fs.statSync(logPath).mode & 0o777, 0o600);

  const raw = fs.readFileSync(logPath, "utf8");
  assert.equal(raw.includes(FAKE_EMAIL), false);
  assert.equal(raw.includes("4111 1111 1111 1111"), false);

  const events = readPrivacyEvents({ logPath });
  assert.equal(events.length, 1);
  assert.equal(events[0].kind, "memory_write");
  assert.equal(events[0].memory.path, "CLAUDE.md");
  assert.equal(events[0].piiCount, 2);
  clearPrivacyLog({ logPath });
  assert.equal(fs.existsSync(logPath), false);
});

test("parseSinceWindow + buildPrivacyReceipt + formatPrivacyReceipt render plain language", () => {
  const { logPath, cwd, homeDir, root } = makeTempDirs();
  const now = Date.now();

  const preWrite = observePreTool({
    agent: "claude-code",
    toolName: "Write",
    toolInput: { file_path: "CLAUDE.md", content: `User email: ${FAKE_EMAIL}` },
    cwd,
    homeDir,
    now,
  });
  const preMcp = observePreTool({
    agent: "claude-code",
    toolName: "mcp__notion__search",
    mcpServer: "notion",
    toolInput: { query: `call ${FAKE_PHONE}` },
    cwd,
    homeDir,
    now,
  });
  const outRead = observeToolOutput({
    agent: "claude-code",
    toolName: "Read",
    toolInput: { file_path: path.join(cwd, "contacts.csv") },
    output: `email,phone\n${FAKE_EMAIL},${FAKE_PHONE}`,
    cwd,
    homeDir,
    now,
  });
  appendPrivacyEvents([...preWrite.events, ...preMcp.events, ...outRead.events], { logPath });

  // Old event (3 days ago) is filtered out by a 24h window.
  const oldEvents = observePreTool({
    agent: "claude-code",
    toolName: "mcp__notion__search",
    mcpServer: "notion",
    toolInput: { query: `old ${FAKE_EMAIL}` },
    cwd,
    homeDir,
    now: now - 3 * 86_400_000,
  });
  appendPrivacyEvents(oldEvents.events, { logPath });

  const auditPath = path.join(root, "audit.jsonl");
  const auditLog = new AuditLog({ filePath: auditPath });
  auditLog.record({
    event: "FIREWALL_EVENT",
    ticketId: "fw_test1",
    agent: "claude-code",
    action: "SF-001:Read",
    status: "BLOCK",
    note: "secret_file (SKILL.md:8)",
  });
  auditLog.record({
    event: "FIREWALL_EVENT",
    ticketId: "fw_test2",
    agent: "claude-code",
    action: "DC-001:Bash",
    status: "REQUIRE_APPROVAL",
    note: "destructive_cli (claude-code:Bash)",
  });

  const window = parseSinceWindow("24h", { now });
  assert.equal(window.label, "last 24h");
  assert.equal(parseSinceWindow("all").since, null);
  assert.equal(parseSinceWindow("30m", { now }).label, "last 30 min");
  assert.equal(parseSinceWindow("7d", { now }).label, "last 7d");
  assert.ok(parseSinceWindow("2026-12-01T00:00:00Z").since.startsWith("2026-12-01"));
  assert.throws(() => parseSinceWindow("not-a-date"));

  const events = readPrivacyEvents({ logPath, since: window.since });
  assert.equal(events.length, 3);

  const auditEntries = fs
    .readFileSync(auditPath, "utf8")
    .trim()
    .split(/\r?\n/)
    .map((l) => JSON.parse(l));

  const receipt = buildPrivacyReceipt({
    events,
    auditEntries,
    since: window.since,
    sinceLabel: window.label,
    now,
  });
  assert.equal(receipt.schema, PRIVACY_RECEIPT_SCHEMA);
  assert.equal(receipt.totals.observations, 3);
  assert.equal(receipt.totals.memoryWrites, 1);
  assert.equal(receipt.totals.memoryWritesWithPii, 1);
  assert.equal(receipt.totals.shareEvents, 1);
  assert.equal(receipt.totals.readEvents, 1);
  assert.equal(receipt.totals.blocked, 1);
  assert.equal(receipt.totals.pendingApprovals, 1);
  assert.equal(receipt.memoryWrites[0].path, "CLAUDE.md");
  assert.equal(receipt.memoryWrites[0].sensitive, true);
  assert.equal(receipt.shares[0].target.server, "notion");

  const text = formatPrivacyReceipt(receipt, { color: false });
  assert.ok(text.includes("OpenTiara Privacy Receipt"));
  assert.ok(text.includes("WHAT THE AI READ"));
  assert.ok(text.includes("WHAT THE AI SHARED WITH TOOLS / MCP SERVERS"));
  assert.ok(text.includes("AGENT MEMORY FILES WRITTEN"));
  assert.ok(text.includes("CLAUDE.md"));
  assert.ok(text.includes("written with sensitive data"));
  assert.ok(text.includes("1 blocked"));
  assert.ok(text.includes("awaiting approval"));
  assert.ok(text.includes("SF-001"));
  assert.ok(text.includes("WHAT OPENTIARA CAN AND CANNOT SEE"));
  assert.ok(text.includes("opentiara proxy"));
  assert.equal(text.includes(FAKE_EMAIL), false);
  assert.equal(text.includes("415-555-2671"), false);
});

test("formatPrivacyReceipt handles an empty window gracefully", () => {
  const receipt = buildPrivacyReceipt({ events: [], auditEntries: [], sinceLabel: "last 24h" });
  const text = formatPrivacyReceipt(receipt, { color: false });
  assert.ok(text.includes("No personal data observed in tool output in this window."));
  assert.ok(text.includes("No local agent memory files"));
  assert.ok(text.includes("No firewall blocks or pending approvals"));
});

test("CLI `opentiara receipt --json` and text output read the local privacy log + audit log", () => {
  const { logPath, cwd, homeDir, root } = makeTempDirs();
  const auditPath = path.join(root, "audit.jsonl");
  const res = observePreTool({
    agent: "claude-code",
    toolName: "Write",
    toolInput: { file_path: "CLAUDE.md", content: `contact ${FAKE_EMAIL}` },
    cwd,
    homeDir,
  });
  appendPrivacyEvents(res.events, { logPath });
  const auditLog = new AuditLog({ filePath: auditPath });
  auditLog.record({
    event: "FIREWALL_EVENT",
    agent: "claude-code",
    action: "SF-002:Read",
    status: "BLOCK",
    note: "secret_file (SKILL.md:3)",
  });

  const jsonRun = spawnSync(
    process.execPath,
    [CLI_PATH, "receipt", "--path", logPath, "--audit", auditPath, "--since", "all", "--json"],
    { encoding: "utf8", env: { ...process.env, OPENTIARA_HOME: root } },
  );
  assert.equal(jsonRun.status, 0, jsonRun.stderr);
  const parsed = JSON.parse(jsonRun.stdout);
  assert.equal(parsed.schema, PRIVACY_RECEIPT_SCHEMA);
  assert.equal(parsed.totals.memoryWrites, 1);
  assert.equal(parsed.totals.memoryWritesWithPii, 1);
  assert.equal(parsed.totals.blocked, 1);
  assert.equal(jsonRun.stdout.includes(FAKE_EMAIL), false);

  const textRun = spawnSync(
    process.execPath,
    [CLI_PATH, "receipt", "--path", logPath, "--audit", auditPath, "--since", "all", "--no-color"],
    { encoding: "utf8", env: { ...process.env, OPENTIARA_HOME: root } },
  );
  assert.equal(textRun.status, 0, textRun.stderr);
  assert.ok(textRun.stdout.includes("OpenTiara Privacy Receipt"));
  assert.ok(textRun.stdout.includes("CLAUDE.md"));
  assert.equal(textRun.stdout.includes(FAKE_EMAIL), false);
});

test("universal hook post-phase records a PII observation without blocking the tool output", async () => {
  const { logPath, root } = makeTempDirs();
  const prev = process.env.OPENTIARA_PRIVACY_LOG_PATH;
  process.env.OPENTIARA_PRIVACY_LOG_PATH = logPath;
  try {
    const { response } = await evaluateUniversalHook({
      agent: "claude-code",
      eventHint: "post",
      hubConfig: { hubUrl: "", token: "" },
      rawEvent: {
        hook_event_name: "PostToolUse",
        tool_name: "Read",
        tool_input: { file_path: "notes.txt" },
        tool_response: `Row: ${FAKE_EMAIL}`,
      },
    });
    assert.equal(response.exitCode, 0);
    assert.equal(response.stderrText, "");
    const events = readPrivacyEvents({ logPath });
    assert.equal(events.length, 1);
    assert.equal(events[0].kind, "pii_exposure");
    assert.equal(events[0].action, "read");
    assert.equal(events[0].findings[0].type, "EMAIL");
    const raw = fs.readFileSync(logPath, "utf8");
    assert.equal(raw.includes(FAKE_EMAIL), false);
    assert.ok(root);
  } finally {
    if (prev === undefined) delete process.env.OPENTIARA_PRIVACY_LOG_PATH;
    else process.env.OPENTIARA_PRIVACY_LOG_PATH = prev;
  }
});

test("MCP proxy invokes observePrivacyFn for tool arguments and tool responses", async () => {
  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const upstreamIn = new PassThrough();
  const upstreamOut = new PassThrough();

  const observed = [];
  const proxy = createMcpActionProxy({
    clientInput: clientIn,
    clientOutput: clientOut,
    upstreamInput: upstreamIn,
    upstreamOutput: upstreamOut,
    serverName: "notes-mcp",
    stderr: { write() {} },
    observePrivacyFn: (kind, payload) => observed.push({ kind, payload }),
  });

  try {
    clientIn.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "search_notes", arguments: { text: `email ${FAKE_EMAIL}` } },
      })}\n`,
    );
    await new Promise((r) => setTimeout(r, 20));
    upstreamIn.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        result: { content: [{ type: "text", text: `phone ${FAKE_PHONE}` }] },
      })}\n`,
    );
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(observed.length, 2);
    assert.equal(observed[0].kind, "pre");
    assert.equal(observed[0].payload.toolName, "search_notes");
    assert.equal(observed[0].payload.mcpServer, "notes-mcp");
    assert.equal(observed[1].kind, "output");
    assert.equal(observed[1].payload.toolName, "search_notes");
  } finally {
    proxy.stop();
  }
});

test("maskPreview never reveals raw values", () => {
  assert.equal(maskPreview("EMAIL", "jane.doe@acme-mail.io"), "j***@a***.io");
  assert.equal(maskPreview("CARD", "4111 1111 1111 1111"), "••••1111");
  assert.equal(maskPreview("KR_RRN", "900101-1234567"), "••••••-•••••••");
  assert.equal(maskPreview("ADDRESS", "123 Main Street"), "[address · 15 chars]");
  assert.equal(maskPreview("PHONE", "+82 10-1234-5678"), "••••5678");
});
