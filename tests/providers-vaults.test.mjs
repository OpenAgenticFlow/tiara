import assert from "node:assert/strict";
import test from "node:test";
import { createOnePasswordSecretResolver, parseOnePasswordRef } from "../providers/vault-1password-cli/index.mjs";
import { createBitwardenSecretResolver, parseBitwardenRef } from "../providers/vault-bitwarden-cli/index.mjs";
import { createDefaultSecretResolver } from "../providers/vault-router/index.mjs";
import {
  createLinuxSecretServiceResolver,
  parseLinuxSecretRef,
} from "../providers/vault-secret-service-linux/index.mjs";
import { createWinCredSecretResolver, parseWinCredRef } from "../providers/vault-wincred-windows/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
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
