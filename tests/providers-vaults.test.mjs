import assert from "node:assert/strict";
import test from "node:test";
import { createOnePasswordSecretResolver, parseOnePasswordRef } from "../providers/vault-1password-cli/index.mjs";
import { createBitwardenSecretResolver, parseBitwardenRef } from "../providers/vault-bitwarden-cli/index.mjs";
import { createKeePassXcSecretResolver, parseKeePassXcRef } from "../providers/vault-keepassxc-cli/index.mjs";
import { createPassGpgSecretResolver, parsePassRef } from "../providers/vault-pass-gpg/index.mjs";
import { createDefaultSecretResolver } from "../providers/vault-router/index.mjs";
import {
  createLinuxSecretServiceResolver,
  parseLinuxSecretRef,
} from "../providers/vault-secret-service-linux/index.mjs";
import { createWinCredSecretResolver, parseWinCredRef } from "../providers/vault-wincred-windows/index.mjs";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("Bitwarden CLI provider validates vault_ref, blocks flag injection, and resolves cleanly", async () => {
  assert.deepEqual(parseBitwardenRef("bw:resident-portal"), { item: "resident-portal", field: "password" });
  assert.deepEqual(parseBitwardenRef("bw:resident-portal/username"), { item: "resident-portal", field: "username" });
  assert.throws(() => parseBitwardenRef("bw:-flag"), /start with '-'/);
  assert.throws(() => parseBitwardenRef("bw:bad\nline"), /control characters/);

  let seenArgs = null;
  const resolver = createBitwardenSecretResolver({
    execFileFn: async (bin, args) => {
      assert.equal(bin, "bw");
      seenArgs = args;
      return { stdout: "BwCanary#991\n", stderr: "" };
    },
  });
  const ok = await resolver({ vaultRef: "bw:resident-portal" });
  assert.equal(ok.ok, true);
  assert.equal(ok.secret, "BwCanary#991");
  assert.deepEqual(seenArgs, ["get", "password", "resident-portal", "--raw"]);

  const locked = createBitwardenSecretResolver({
    execFileFn: async () => {
      const e = new Error("Vault is locked.");
      e.stderr = "Vault is locked.";
      throw e;
    },
  });
  const lockedRes = await locked({ vaultRef: "bw:resident-portal" });
  assert.equal(lockedRes.ok, false);
  assert.equal(lockedRes.code, "BITWARDEN_LOCKED");
});

test("1Password CLI provider validates op:// URIs, blocks flag injection, and resolves cleanly", async () => {
  assert.equal(parseOnePasswordRef("op://Personal/Hotel/password").opUri, "op://Personal/Hotel/password");
  assert.equal(parseOnePasswordRef("op:Personal/Hotel").opUri, "op://Personal/Hotel/password");
  assert.throws(() => parseOnePasswordRef("op://-vault/item/password"), /start with '-'/);
  assert.throws(() => parseOnePasswordRef("op://Personal/item\x00/pw"), /control characters/);

  let seenArgs = null;
  const resolver = createOnePasswordSecretResolver({
    execFileFn: async (bin, args) => {
      assert.equal(bin, "op");
      seenArgs = args;
      return { stdout: "OpCanary#772", stderr: "" };
    },
  });
  const ok = await resolver({ vaultRef: "op://Personal/Hotel/password" });
  assert.equal(ok.ok, true);
  assert.equal(ok.secret, "OpCanary#772");
  assert.deepEqual(seenArgs, ["read", "--no-newline", "op://Personal/Hotel/password"]);

  const missing = createOnePasswordSecretResolver({
    execFileFn: async () => {
      const e = new Error("ENOENT");
      e.code = "ENOENT";
      throw e;
    },
  });
  const missRes = await missing({ vaultRef: "op://Personal/Hotel/password" });
  assert.equal(missRes.ok, false);
  assert.equal(missRes.code, "ONEPASSWORD_UNAVAILABLE");
});

test("Linux Secret Service and Windows Credential Manager providers enforce platform, flag-injection, and env-only target passing", async () => {
  assert.deepEqual(parseLinuxSecretRef("secret-service:opentiara/alice"), { service: "opentiara", account: "alice" });
  assert.throws(() => parseLinuxSecretRef("-evil/alice"), /start with '-'/);
  assert.throws(() => parseLinuxSecretRef("svc/a\nb"), /control characters/);

  const nonLinux = createLinuxSecretServiceResolver({ platform: "darwin" });
  assert.equal((await nonLinux({ vaultRef: "opentiara/alice" })).code, "UNSUPPORTED_PLATFORM");

  let linuxArgs = null;
  const linuxOk = createLinuxSecretServiceResolver({
    platform: "linux",
    execFileFn: async (bin, args) => {
      assert.equal(bin, "secret-tool");
      linuxArgs = args;
      return { stdout: "LinuxSecret#551\n", stderr: "" };
    },
  });
  const lRes = await linuxOk({ vaultRef: "secret-service:opentiara/alice" });
  assert.equal(lRes.ok, true);
  assert.equal(lRes.secret, "LinuxSecret#551");
  assert.deepEqual(linuxArgs, ["lookup", "service", "opentiara", "account", "alice"]);

  assert.deepEqual(parseWinCredRef("wincred:opentiara/bob"), { target: "opentiara/bob" });
  assert.throws(() => parseWinCredRef("-badtarget"), /start with '-'/);

  const nonWin = createWinCredSecretResolver({ platform: "darwin" });
  assert.equal((await nonWin({ vaultRef: "wincred:opentiara/bob" })).code, "UNSUPPORTED_PLATFORM");

  let seenEnvTarget = null;
  const winOk = createWinCredSecretResolver({
    platform: "win32",
    execFileFn: async (bin, args, opts) => {
      assert.equal(bin, "powershell.exe");
      assert.equal(args.includes("-NoProfile"), true);
      // Target MUST NEVER be interpolated into the PowerShell command string
      assert.equal(args.join(" ").includes("opentiara/bob"), false);
      seenEnvTarget = opts.env.OPENTIARA_WINCRED_TARGET;
      return { stdout: "WinCanary#884", stderr: "" };
    },
  });
  const wRes = await winOk({ vaultRef: "wincred:opentiara/bob" });
  assert.equal(wRes.ok, true);
  assert.equal(wRes.secret, "WinCanary#884");
  assert.equal(seenEnvTarget, "opentiara/bob");
});

test("Vault router + HandoffQueue enforce PAUSED_FOR_HUMAN before resolving secrets and leak 0 canary bytes", async () => {
  const canary = "TiaraCrossVaultCanary#99412";
  let resolvedCalls = 0;
  const router = createDefaultSecretResolver({
    platform: "linux",
    resolvers: {
      onePassword: async () => {
        resolvedCalls += 1;
        return { ok: true, secret: canary, provider: "1password-cli" };
      },
      linuxSecretService: async () => ({ ok: true, secret: "linux-default", provider: "secret-service-linux" }),
    },
  });

  // Prefix routes to 1Password; unprefixed routes to native OS (Linux)
  assert.equal((await router({ vaultRef: "svc/user" })).provider, "secret-service-linux");

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const queue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver: router,
    frameIntervalMs: 0,
  });

  const { ticket, wait } = await queue.requestBlindFill({
    agent: "test-agent",
    origin: "https://portal.example.com",
    vaultRef: "op://Personal/Portal/password",
    selector: 'input[name="password"]',
  });

  // MUST NOT resolve before human approves PAUSED_FOR_HUMAN
  assert.equal(ticket.status, "PAUSED_FOR_HUMAN");
  assert.equal(resolvedCalls, 0);

  await queue.approve(ticket.id, { note: "Approved blind fill" });
  const result = await wait();

  assert.equal(resolvedCalls, 1);
  assert.equal(result.status, "filled");
  assert.equal(result.secretExposedToLlm, false);
  assert.equal(JSON.stringify(result).includes(canary), false);
  assert.equal(JSON.stringify(queue.getTicket(ticket.id)).includes(canary), false);
});

test("KeePassXC CLI provider validates vault_ref, blocks flag/traversal injection, enforces shell:false, and resolves cleanly", async () => {
  assert.deepEqual(parseKeePassXcRef("keepassxc://Work/Portal"), {
    entry: "Work/Portal",
    attribute: "Password",
    isTotp: false,
  });
  assert.deepEqual(parseKeePassXcRef("keepassxc://Work/Portal#UserName"), {
    entry: "Work/Portal",
    attribute: "UserName",
    isTotp: false,
  });
  assert.deepEqual(parseKeePassXcRef("keepassxc://Work/Portal/totp"), {
    entry: "Work/Portal",
    attribute: "totp",
    isTotp: true,
  });
  assert.deepEqual(parseKeePassXcRef("keepassxc:Personal/Bank"), {
    entry: "Personal/Bank",
    attribute: "Password",
    isTotp: false,
  });

  assert.throws(() => parseKeePassXcRef("keepassxc://-evil"), /start with '-'/);
  assert.throws(() => parseKeePassXcRef("keepassxc://Work/-evil"), /start with '-'/);
  assert.throws(() => parseKeePassXcRef("keepassxc://Work/Portal#-bad"), /start with '-'/);
  assert.throws(() => parseKeePassXcRef("keepassxc://../etc/passwd"), /\.\./);
  assert.throws(() => parseKeePassXcRef("keepassxc://Work/Portal\x00"), /control characters/);

  // Missing DB config returns clean unavailable without invoking CLI
  let invoked = false;
  const unconfigured = createKeePassXcSecretResolver({
    env: {},
    execFileFn: async () => {
      invoked = true;
      return { stdout: "", stderr: "" };
    },
  });
  const uncfgRes = await unconfigured({ vaultRef: "keepassxc://Work/Portal" });
  assert.equal(uncfgRes.ok, false);
  assert.equal(uncfgRes.code, "KEEPASSXC_DB_UNCONFIGURED");
  assert.equal(invoked, false);

  // Standard password lookup with keyfile and strict shell:false
  let seenBin = null;
  let seenArgs = null;
  let seenOpts = null;
  const resolver = createKeePassXcSecretResolver({
    env: {
      OPENTIARA_KEEPASSXC_DB: "/vaults/work.kdbx",
      OPENTIARA_KEEPASSXC_KEYFILE: "/vaults/work.keyx",
    },
    execFileFn: async (bin, args, opts) => {
      seenBin = bin;
      seenArgs = args;
      seenOpts = opts;
      return { stdout: "KpCanary#331\n", stderr: "" };
    },
  });
  const ok = await resolver({ vaultRef: "keepassxc://Work/Portal" });
  assert.equal(ok.ok, true);
  assert.equal(ok.secret, "KpCanary#331");
  assert.equal(ok.provider, "keepassxc-cli");
  assert.equal(seenBin, "keepassxc-cli");
  assert.equal(seenOpts.shell, false);
  assert.deepEqual(seenArgs, [
    "show",
    "-q",
    "-s",
    "-a",
    "Password",
    "-k",
    "/vaults/work.keyx",
    "--",
    "/vaults/work.kdbx",
    "Work/Portal",
  ]);

  // TOTP mode
  const totpOk = await resolver({ vaultRef: "keepassxc://Work/Portal/totp" });
  assert.equal(totpOk.ok, true);
  assert.deepEqual(seenArgs, [
    "show",
    "-q",
    "-t",
    "-k",
    "/vaults/work.keyx",
    "--",
    "/vaults/work.kdbx",
    "Work/Portal",
  ]);

  // Locked DB and missing CLI error classification
  const locked = createKeePassXcSecretResolver({
    dbPath: "/vaults/work.kdbx",
    execFileFn: async () => {
      const e = new Error("Invalid credentials");
      e.stderr = "Error while reading the database: Invalid credentials were provided";
      throw e;
    },
  });
  assert.equal((await locked({ vaultRef: "keepassxc://Work/Portal" })).code, "KEEPASSXC_LOCKED");

  const missing = createKeePassXcSecretResolver({
    dbPath: "/vaults/work.kdbx",
    execFileFn: async () => {
      const e = new Error("ENOENT");
      e.code = "ENOENT";
      throw e;
    },
  });
  assert.equal((await missing({ vaultRef: "keepassxc://Work/Portal" })).code, "KEEPASSXC_UNAVAILABLE");
});

test("pass (GPG password-store) provider validates vault_ref, extracts line 1 / metadata fields / totp, and blocks injection", async () => {
  assert.deepEqual(parsePassRef("pass://work/portal"), {
    entry: "work/portal",
    field: "password",
    isTotp: false,
  });
  assert.deepEqual(parsePassRef("pass:work/portal#username"), {
    entry: "work/portal",
    field: "username",
    isTotp: false,
  });
  assert.deepEqual(parsePassRef("pass://work/portal#totp"), {
    entry: "work/portal",
    field: "totp",
    isTotp: true,
  });

  assert.throws(() => parsePassRef("pass://-c"), /start with '-'/);
  assert.throws(() => parsePassRef("pass://work/-evil"), /start with '-'/);
  assert.throws(() => parsePassRef("pass://../secret"), /\.\./);
  assert.throws(() => parsePassRef("pass:///etc/passwd"), /relative/);
  assert.throws(() => parsePassRef("pass://work/portal\n-bad"), /control characters/);

  let seenArgs = null;
  let seenOpts = null;
  const resolver = createPassGpgSecretResolver({
    execFileFn: async (bin, args, opts) => {
      assert.equal(bin, "pass");
      seenArgs = args;
      seenOpts = opts;
      if (args[0] === "otp") {
        return { stdout: "619402\n", stderr: "" };
      }
      return {
        stdout: "PassCanary#882\nusername: alice@example.com\nurl: https://portal.example.com\n",
        stderr: "",
      };
    },
  });

  // Default returns ONLY line 1 (never dumps metadata lines into password input)
  const pwRes = await resolver({ vaultRef: "pass://work/portal" });
  assert.equal(pwRes.ok, true);
  assert.equal(pwRes.secret, "PassCanary#882");
  assert.equal(pwRes.provider, "pass-gpg");
  assert.equal(seenOpts.shell, false);
  assert.deepEqual(seenArgs, ["show", "--", "work/portal"]);

  // Metadata field extraction
  const userRes = await resolver({ vaultRef: "pass://work/portal#username" });
  assert.equal(userRes.ok, true);
  assert.equal(userRes.secret, "alice@example.com");

  // TOTP via `pass otp`
  const totpRes = await resolver({ vaultRef: "pass://work/portal#totp" });
  assert.equal(totpRes.ok, true);
  assert.equal(totpRes.secret, "619402");
  assert.deepEqual(seenArgs, ["otp", "--", "work/portal"]);

  // Locked GPG & unavailable CLI
  const locked = createPassGpgSecretResolver({
    execFileFn: async () => {
      const e = new Error("gpg failed");
      e.stderr = "gpg: decryption failed: No secret key";
      throw e;
    },
  });
  assert.equal((await locked({ vaultRef: "pass://work/portal" })).code, "PASS_GPG_LOCKED");

  const missing = createPassGpgSecretResolver({
    execFileFn: async () => {
      const e = new Error("ENOENT");
      e.code = "ENOENT";
      throw e;
    },
  });
  assert.equal((await missing({ vaultRef: "pass://work/portal" })).code, "PASS_UNAVAILABLE");
});

test("Vault router routes keepassxc:// and pass:// through MCP + SSE + AuditLog with 0 leaked canary bytes", async () => {
  const kpCanary = "TiaraKeePassCanary#77219";
  const passCanary = "TiaraPassGpgCanary#55104";
  let kpCalls = 0;
  let passCalls = 0;
  const injectedSecrets = [];

  const router = createDefaultSecretResolver({
    platform: "linux",
    resolvers: {
      keepassxc: createKeePassXcSecretResolver({
        dbPath: "/vaults/demo.kdbx",
        execFileFn: async () => {
          kpCalls += 1;
          return { stdout: `${kpCanary}\n`, stderr: "" };
        },
      }),
      pass: createPassGpgSecretResolver({
        execFileFn: async () => {
          passCalls += 1;
          return { stdout: `${passCanary}\nusername: canary\n`, stderr: "" };
        },
      }),
    },
  });

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode({
    onBlindSecretForTest: ({ code }) => injectedSecrets.push(code),
  });
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:1" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const auditLog = new AuditLog({ filePath: null });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver: router,
    auditLog,
    frameIntervalMs: 0,
  });
  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const headers = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
    "X-Tiara-Csrf": "1",
  };

  let sseTranscript = "";
  const sseAbort = new AbortController();
  const ssePromise = fetch(`${baseUrl}/api/events`, {
    headers: { Authorization: `Bearer ${server.token}` },
    signal: sseAbort.signal,
  })
    .then(async (res) => {
      if (!res.body) return;
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        sseTranscript += decoder.decode(value, { stream: true });
      }
    })
    .catch(() => {});

  let observed = "";
  try {
    for (const [id, vaultRef, expectedCallsBefore] of [
      [1, "keepassxc://Work/Portal", () => kpCalls],
      [2, "pass://work/portal", () => passCalls],
    ]) {
      const mcpPromise = fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: {
            name: "tiara_request_blind_fill",
            arguments: {
              agent: "vault-canary-test",
              origin: "https://portal.example.com",
              vault_ref: vaultRef,
              selector: 'input[type="password"]',
            },
          },
        }),
      }).then((r) => r.text());

      let pending = null;
      for (let i = 0; i < 40 && !pending; i += 1) {
        pending = handoffQueue.listTickets().find((t) => t.kind === "blind_fill" && t.status === "PAUSED_FOR_HUMAN");
        if (!pending) await new Promise((r) => setTimeout(r, 20));
      }
      assert.ok(pending, `Expected PAUSED_FOR_HUMAN ticket for ${vaultRef}`);
      // Vault CLI MUST NOT be called before human approval
      assert.equal(expectedCallsBefore(), 0);

      const appRes = await fetch(`${baseUrl}/api/handoffs/${pending.id}/approve`, {
        method: "POST",
        headers,
        body: JSON.stringify({ note: "Approved in canary test" }),
      });
      observed += await appRes.text();
      observed += await mcpPromise;
    }

    observed += JSON.stringify(handoffQueue.listTickets());
    observed += JSON.stringify(auditLog.list());
  } finally {
    sseAbort.abort();
    await ssePromise;
    await server.stop();
  }

  observed += sseTranscript;
  assert.equal(kpCalls, 1);
  assert.equal(passCalls, 1);
  assert.deepEqual(injectedSecrets, [kpCanary, passCanary]);
  assert.equal(observed.includes(kpCanary), false, "KeePassXC canary leaked!");
  assert.equal(observed.includes(passCanary), false, "pass GPG canary leaked!");
});
