import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { promisify } from "node:util";
import {
  APPLE_EPOCH_MS,
  appleTimestampToMs,
  createImessageOtpProvider,
  extractMatchTokens,
  msToAppleNs,
  queryChatDbRows,
} from "../providers/otp-imessage-macos/index.mjs";
import {
  createKeychainSecretResolver,
  parseVaultRef,
} from "../providers/vault-keychain-macos/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { createMcpBridge } from "../src/mcp/stdio.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const execFileAsync = promisify(execFile);

test("Apple timestamp helpers convert nanosecond and legacy second timestamps accurately", () => {
  const sampleMs = Date.UTC(2026, 5, 15, 12, 30, 0);
  const appleNs = msToAppleNs(sampleMs);
  assert.equal(appleTimestampToMs(appleNs), sampleMs);

  const legacySec = Math.floor((sampleMs - APPLE_EPOCH_MS) / 1000);
  assert.equal(appleTimestampToMs(legacySec), APPLE_EPOCH_MS + legacySec * 1000);
  assert.equal(appleTimestampToMs(0), 0);
});

test("extractMatchTokens derives non-generic lowercase tokens strictly from origin (ignoring untrusted serviceHint)", () => {
  const tokens = extractMatchTokens("https://www.booking.example.com", "EvilBank Kyoto Grand Hotel 2FA");
  assert.deepEqual(tokens, ["booking"]);
  assert.equal(tokens.includes("evilbank"), false);
  assert.equal(tokens.includes("https"), false);
  assert.equal(tokens.includes("www"), false);
  assert.equal(tokens.includes("com"), false);
  assert.equal(tokens.includes("example"), false);
});

test("iMessage OTP provider skips chat.db when no challenges are active and handles non-darwin & errors", async () => {
  const vault = new BlindOtpVault();
  let queryCalled = 0;

  const provider = createImessageOtpProvider({
    vault,
    platform: "darwin",
    queryRows: async () => {
      queryCalled += 1;
      return [];
    },
  });

  const idleRes = await provider.pollOnce();
  assert.deepEqual(idleRes, { active: false, queried: false, delivered: [] });
  assert.equal(queryCalled, 0);

  vault.registerChallenge({
    runId: "run-non-darwin",
    allowedOrigin: "https://github.com",
    targetSelector: 'input[name="otp"]',
    onInject: async () => {},
  });

  const nonDarwin = createImessageOtpProvider({ vault, platform: "linux" });
  const linuxRes = await nonDarwin.pollOnce();
  assert.equal(linuxRes.active, true);
  assert.equal(linuxRes.queried, false);
  assert.equal(linuxRes.error.code, "UNSUPPORTED_PLATFORM");

  await assert.rejects(
    () =>
      queryChatDbRows({
        dbPath: "/nonexistent/chat.db",
        sinceMs: Date.now() - 10_000,
        execFileFn: async () => {
          const err = new Error("unable to open database file (SQLITE_CANTOPEN)");
          throw err;
        },
      }),
    (err) => err.code === "CHAT_DB_UNAVAILABLE",
  );

  await assert.rejects(
    () =>
      queryChatDbRows({
        dbPath: "/mock/Library/Messages/chat.db",
        sinceMs: Date.now() - 10_000,
        execFileFn: async () => {
          const err = new Error("Error: authorization denied");
          throw err;
        },
      }),
    (err) => err.code === "PERMISSION_DENIED",
  );
});

test(
  "iMessage OTP provider extracts origin-scoped OTP from SQLite chat.db fixture with zero-leak & error isolation",
  { skip: !fs.existsSync("/usr/bin/sqlite3") },
  async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-chatdb-"));
  const dbPath = path.join(tmpDir, "chat.db");

  try {
    const nowMs = Date.now();
    const oldNs = msToAppleNs(nowMs - 300_000); // older than challenge start
    const validNs = msToAppleNs(nowMs + 100);
    const secondChallengeNs = msToAppleNs(nowMs + 200);

    const setupSql = [
      "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);",
      "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, date INTEGER, is_from_me INTEGER, handle_id INTEGER);",
      "INSERT INTO handle (ROWID, id) VALUES (1, '+15550101');",
      "INSERT INTO handle (ROWID, id) VALUES (2, 'GitHub');",
      `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (10, 'GitHub code 111222', ${oldNs}, 0, 2);`,
      `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (11, 'From me code 333444', ${validNs}, 1, 1);`,
      `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (12, 'Random bank code 555666', ${validNs}, 0, 1);`,
      `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (13, 'GitHub verification code 739104', ${validNs}, 0, 2);`,
      `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (14, 'Booking verification code 842910', ${secondChallengeNs}, 0, 1);`,
    ].join(" ");

    await execFileAsync("/usr/bin/sqlite3", [dbPath, setupSql]);

    const vault = new BlindOtpVault();
    const injectedCodes = [];
    const simulatorNode = new SimulatorNode({
      onBlindSecretForTest: async (payload) => {
        injectedCodes.push(payload);
      },
    });
    const handoffQueue = new HandoffQueue({
      vault,
      simulatorNode,
      chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" }),
    });

    const ghOtp = await handoffQueue.requestBlindOtp({
      agent: "test-agent",
      origin: "https://github.com",
      selector: 'input[name="otp"]',
      serviceHint: "GitHub 2FA",
    });

    // Register a second challenge whose onInject throws to verify per-row error isolation
    vault.registerChallenge({
      runId: "failing-challenge",
      allowedOrigin: "https://booking.example.com",
      targetSelector: "#otp",
      onInject: async () => {
        throw new Error("Simulated CDP disconnect");
      },
    });

    const loggedLines = [];
    const provider = createImessageOtpProvider({
      vault,
      handoffQueue,
      dbPath,
      platform: "darwin",
      logger: (line) => loggedLines.push(String(line)),
    });

    const pollRes = await provider.pollOnce();
    assert.equal(pollRes.active, true);
    assert.equal(pollRes.queried, true);
    assert.equal(pollRes.delivered.length, 1);
    assert.equal(pollRes.delivered[0].runId, ghOtp.ticket.id);
    assert.equal(pollRes.delivered[0].masked, "••••••");

    const waitRes = await ghOtp.wait();
    assert.equal(waitRes.status, "injected");
    assert.equal(waitRes.masked, "••••••");
    assert.deepEqual(injectedCodes, [
      { selector: 'input[name="otp"]', origin: "https://github.com", code: "739104" },
    ]);

    // Zero-leak assertions: raw OTPs, SMS bodies, and sender strings never appear in outputs or logs
    const serialized = JSON.stringify({ pollRes, status: provider.getStatus(), loggedLines });
    for (const secretCanary of ["739104", "842910", "111222", "555666", "+15550101", "GitHub verification"]) {
      assert.equal(serialized.includes(secretCanary), false, `Leaked ${secretCanary}`);
    }
    assert.equal(loggedLines.some((l) => l.includes("failing-challenge")), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("parseVaultRef rejects flag injection and control chars while parsing service/account", () => {
  assert.deepEqual(parseVaultRef("keychain:portal.resident.example/alice", "https://portal.resident.example"), {
    service: "portal.resident.example",
    account: "alice",
    host: "portal.resident.example",
  });
  assert.deepEqual(parseVaultRef("my-service", "https://app.example.com"), {
    service: "my-service",
    account: null,
    host: "app.example.com",
  });

  assert.throws(() => parseVaultRef("-w"), (err) => err.code === "INVALID_VAULT_REF");
  assert.throws(() => parseVaultRef("svc/-flag"), (err) => err.code === "INVALID_VAULT_REF");
  assert.throws(() => parseVaultRef("keychain:-bad"), (err) => err.code === "INVALID_VAULT_REF");
  assert.throws(() => parseVaultRef("svc\x00evil"), (err) => err.code === "INVALID_VAULT_REF");
  assert.throws(() => parseVaultRef("   "), (err) => err.code === "INVALID_VAULT_REF");
});

test("createKeychainSecretResolver handles macOS lookup, whitespace preservation, errors, and non-darwin fallback", async () => {
  let spawnCount = 0;
  const resolverBadRef = createKeychainSecretResolver({
    platform: "darwin",
    execFileFn: async () => {
      spawnCount += 1;
      return { stdout: "" };
    },
  });
  const badRefRes = await resolverBadRef({ vaultRef: "-malicious", origin: "https://example.com" });
  assert.equal(badRefRes.ok, false);
  assert.equal(badRefRes.code, "INVALID_VAULT_REF");
  assert.equal(spawnCount, 0);

  // Non-darwin without fallback vs with fallback
  const linuxNoFallback = createKeychainSecretResolver({ platform: "linux" });
  const linuxRes = await linuxNoFallback({ vaultRef: "svc", origin: "https://example.com" });
  assert.equal(linuxRes.ok, false);
  assert.equal(linuxRes.code, "UNSUPPORTED_PLATFORM");

  const linuxWithFallback = createKeychainSecretResolver({
    platform: "linux",
    fallbackResolver: async () => ({ ok: true, secret: "fallback-pw", provider: "env" }),
  });
  assert.deepEqual(await linuxWithFallback({ vaultRef: "svc", origin: "https://example.com" }), {
    ok: true,
    secret: "fallback-pw",
    provider: "env",
  });

  // Trailing/leading spaces preserved in password, only trailing \r?\n stripped
  const darwinTrimCheck = createKeychainSecretResolver({
    platform: "darwin",
    execFileFn: async (_file, args) => {
      assert.equal(args[0], "find-generic-password");
      return { stdout: "  p@ss word  \n" };
    },
  });
  const pwRes = await darwinTrimCheck({ vaultRef: "svc/acct", origin: "https://example.com" });
  assert.equal(pwRes.ok, true);
  assert.equal(pwRes.secret, "  p@ss word  ");

  // Internet-password fallback when generic-password returns exit 44
  const calls = [];
  const darwinInternetFallback = createKeychainSecretResolver({
    platform: "darwin",
    execFileFn: async (_file, args) => {
      calls.push(args);
      if (args[0] === "find-generic-password") {
        const err = new Error("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.");
        err.code = 44;
        throw err;
      }
      return { stdout: "inet-secret\r\n" };
    },
  });
  const inetRes = await darwinInternetFallback({ vaultRef: "portal", origin: "https://portal.example.com" });
  assert.equal(inetRes.ok, true);
  assert.equal(inetRes.secret, "inet-secret");
  assert.equal(calls[1][0], "find-internet-password");
  assert.deepEqual(calls[1], ["find-internet-password", "-s", "portal.example.com", "-w"]);

  // Access denied
  const darwinDenied = createKeychainSecretResolver({
    platform: "darwin",
    execFileFn: async () => {
      const err = new Error("User interaction is not allowed.");
      err.code = 36;
      throw err;
    },
  });
  const deniedRes = await darwinDenied({ vaultRef: "svc", origin: "https://example.com" });
  assert.equal(deniedRes.ok, false);
  assert.equal(deniedRes.code, "KEYCHAIN_ACCESS_DENIED");
});

test("HandoffQueue blind_fill settles cleanly on Keychain success, missing/unconfigured, and DOM failure with zero leak", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });

  // 1. Keychain success + MCP stdout zero-leak check
  const canarySecret = "K3ych4in_S3cr3t_!99";
  const queueSuccess = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver: createKeychainSecretResolver({
      platform: "darwin",
      execFileFn: async () => ({ stdout: `${canarySecret}\n` }),
    }),
  });

  let injectedSecret = null;
  simulatorNode.setBlindSecretHookForTest(async ({ code }) => {
    injectedSecret = code;
  });

  const input = new PassThrough();
  const output = new PassThrough();
  let rawStdout = "";
  output.on("data", (c) => {
    rawStdout += c.toString("utf8");
  });

  const bridge = createMcpBridge({
    input,
    output,
    executeTool: async (name, args) => {
      assert.equal(name, "veto_request_blind_fill");
      const created = await queueSuccess.requestBlindFill({
        origin: args.origin,
        vaultRef: args.vault_ref ?? args.vaultRef,
        selector: args.selector,
      });
      await queueSuccess.approve(created.ticket.id, { note: "Approved in test" });
      return created.wait();
    },
  });
  bridge.start();

  const rpcResponse = await new Promise((resolve) => {
    output.once("data", (chunk) => {
      resolve(JSON.parse(chunk.toString("utf8").trim()));
    });
    input.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "tiara_request_blind_fill",
          arguments: {
            origin: "https://portal.resident.example",
            vault_ref: "portal.resident.example/alice",
            selector: 'input[type="password"]',
          },
        },
      })}\n`,
    );
  });
  bridge.stop();

  const fillPayload = JSON.parse(rpcResponse.result.content[0].text);
  assert.equal(fillPayload.status, "filled");
  assert.equal(fillPayload.secretExposedToLlm, false);
  assert.equal(injectedSecret, canarySecret);
  assert.equal(rawStdout.includes(canarySecret), false);

  // 2. Unconfigured / null resolver
  const queueUnconfigured = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver: async () => null,
  });
  const unconf = await queueUnconfigured.requestBlindFill({
    origin: "https://portal.resident.example",
    vaultRef: "missing-entry",
    selector: "#pw",
  });
  await queueUnconfigured.approve(unconf.ticket.id);
  const unconfWait = await unconf.wait();
  assert.equal(unconfWait.status, "unconfigured");
  assert.equal(unconfWait.secretExposedToLlm, false);

  // 3. Structured missing item
  const queueMissing = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver: async () => ({
      ok: false,
      secret: null,
      code: "KEYCHAIN_ITEM_NOT_FOUND",
      message: "Missing item",
    }),
  });
  const missing = await queueMissing.requestBlindFill({
    origin: "https://portal.resident.example",
    vaultRef: "missing-entry",
    selector: "#pw",
  });
  await queueMissing.approve(missing.ticket.id);
  const missingWait = await missing.wait();
  assert.equal(missingWait.status, "missing");
  assert.equal(missingWait.code, "KEYCHAIN_ITEM_NOT_FOUND");

  // 4. DOM injection failure (DOM_ORIGIN_MISMATCH) settles wait() cleanly instead of hanging!
  const fakeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  fakeCdpNode.findTabByUrl = async () => ({
    wsUrl: "ws://127.0.0.1:9222/devtools/page/99",
    url: "https://portal.resident.example/login",
  });
  fakeCdpNode.captureScreenshot = async () => "data:image/jpeg;base64,AA==";
  fakeCdpNode.injectBlindSecret = async () => ({
    injected: false,
    reason: "DOM_ORIGIN_MISMATCH",
    selector: "#pw",
  });

  const queueDomFail = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode: fakeCdpNode,
    secretResolver: async () => ({ ok: true, secret: canarySecret }),
  });

  const domFailReq = await queueDomFail.requestBlindFill({
    origin: "https://portal.resident.example",
    vaultRef: "portal/alice",
    selector: "#pw",
  });
  const updatedTicket = await queueDomFail.approve(domFailReq.ticket.id);
  const domFailWait = await domFailReq.wait();

  assert.equal(updatedTicket.status, "FAILED");
  assert.equal(updatedTicket.errorCode, "DOM_ORIGIN_MISMATCH");
  assert.equal(domFailWait.status, "failed");
  assert.equal(domFailWait.code, "DOM_ORIGIN_MISMATCH");
  assert.equal(domFailWait.secretExposedToLlm, false);
  assert.equal(JSON.stringify(updatedTicket).includes(canarySecret), false);
});
