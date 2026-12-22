import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RECIPE_PATH = path.resolve(__dirname, "../mobile/ios/shortcuts/opentiara-blind-otp-shortcut.json");

test("iOS Shortcuts Blind-OTP recipe satisfies HHP v1.0 HTTPS/PII invariants and works E2E with live Hub", async () => {
  const recipe = JSON.parse(fs.readFileSync(RECIPE_PATH, "utf8"));
  assert.equal(recipe.protocol, "HHP v1.0");
  assert.equal(recipe.transportSecurity.requireHttpsForRemote, true);
  assert.equal(recipe.transportSecurity.zeroLeakLogging, true);

  const getIdx = recipe.steps.findIndex((s) => s.method === "GET" && s.url.endsWith("/api/otp/challenges"));
  const stopIdx = recipe.steps.findIndex((s) => s.id === "stop_if_idle");
  const postIdx = recipe.steps.findIndex((s) => s.method === "POST" && s.url.endsWith("/api/otp/webhook"));
  assert.ok(getIdx >= 0 && stopIdx > getIdx && postIdx > stopIdx, "Shortcut must fetch challenges and stop if idle before POST");
  assert.equal(recipe.steps[postIdx].piiStripped, true);
  assert.equal(recipe.steps[postIdx].bodyTemplate.source, "ios_shortcut");

  // Simulate the exact iOS Shortcut flow against a live loopback OpenTiara Hub
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  let injectedCode = null;
  simulatorNode.setBlindSecretHookForTest(({ code }) => {
    injectedCode = code;
  });
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({ orchestrator, handoffQueue, vault, chromeCdpNode, host: "127.0.0.1", port: 0 });
  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const auth = { Authorization: `Bearer ${server.token}` };

  try {
    // 1. Idle check -> empty challenges -> Shortcut stops with 0 POSTs
    const idleRes = await fetch(`${baseUrl}/api/otp/challenges`, { headers: auth });
    assert.equal(idleRes.status, 200);
    const idleBody = await idleRes.json();
    assert.equal(idleBody.challenges.length, 0);

    // 2. Agent requests Blind OTP
    const { wait: waitForOtp } = await handoffQueue.requestBlindOtp({
      agent: "claude-code",
      origin: "https://booking.kyotogrand.example",
      selector: 'input[name="otp"]',
      serviceHint: "Kyoto Grand Hotel",
      timeoutSec: 30,
    });

    // 3. Shortcut fetches active challenges
    const activeRes = await fetch(`${baseUrl}/api/otp/challenges`, { headers: auth });
    const activeBody = await activeRes.json();
    assert.equal(activeBody.challenges.length, 1);
    const matched = activeBody.challenges[0];

    // 4. Shortcut strips personal PII on-device and relays only minimal code
    const rawSms = "[Kyoto Grand Hotel] Dear Jin, card 4421, balance $12,345, code 739104";
    const extracted = rawSms.match(/\b([0-9]{6})\b/)?.[1];
    assert.equal(extracted, "739104");

    const matchedOrigin = matched.allowedOrigin || matched.origin;
    assert.equal(matchedOrigin, "https://booking.kyotogrand.example");

    const postRes = await fetch(`${baseUrl}/api/otp/webhook`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({
        origin: matchedOrigin,
        message: `Verification code: ${extracted}`,
        source: "ios_shortcut",
      }),
    });
    assert.equal(postRes.status, 200);
    const receipt = await postRes.json();
    assert.equal(JSON.stringify(receipt).includes("739104"), false);
    assert.equal(JSON.stringify(receipt).includes("12,345"), false);

    const settled = await waitForOtp();
    assert.equal(settled.status, "injected");
    assert.equal(injectedCode, "739104");
    assert.equal(JSON.stringify(settled).includes("739104"), false);
  } finally {
    await server.stop();
  }
});
