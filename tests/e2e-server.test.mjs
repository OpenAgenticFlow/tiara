import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { SecurityInvariantError } from "../src/guard/index.mjs";
import { ChromeCdpNode, SimulatorNode, assertLoopbackCdpUrl } from "../src/nodes/index.mjs";
import { assertSafeBindHost, createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKFLOWS_DIR = path.resolve(__dirname, "../workflows");

async function waitForStatus(baseUrl, token, runId, targetStatus, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await fetch(`${baseUrl}/api/runs/${runId}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await res.json();
    if (data.run?.status === targetStatus) {
      return data.run;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`Timed out waiting for run ${runId} to reach ${targetStatus}`);
}

test("bind host and CDP guards reject public network interfaces", () => {
  assert.throws(() => assertSafeBindHost("0.0.0.0"), SecurityInvariantError);
  assert.throws(() => assertSafeBindHost("8.8.8.8"), SecurityInvariantError);
  assert.equal(assertSafeBindHost("127.0.0.1"), "127.0.0.1");
  assert.equal(assertSafeBindHost("100.101.202.5"), "100.101.202.5");

  assert.throws(() => assertLoopbackCdpUrl("http://192.168.1.50:9222"), SecurityInvariantError);
  assert.equal(assertLoopbackCdpUrl("http://127.0.0.1:9222"), "http://127.0.0.1:9222");
});

test("E2E server enforces auth, blind OTP isolation (zero SSE/state leak), takeover, HITL, and kill switch", async () => {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  let spySecret = null;
  const simulatorNode = new SimulatorNode({
    onBlindSecretForTest: async (payload) => {
      spySecret = payload;
    },
  });
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
    stepDelayMs: 10,
  });

  const serverObj = createTiaraServer({
    orchestrator,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: "test-pair-secret-token",
  });

  const addr = await serverObj.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const sseAbort = new AbortController();
  let sseBuffer = "";
  let sseReader = null;

  try {
    // 1. Unauthenticated API calls MUST fail with 401
    const unauthStatus = await fetch(`${baseUrl}/api/status`);
    assert.equal(unauthStatus.status, 401);

    const unauthOtp = await fetch(`${baseUrl}/api/otp/webhook`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ origin: "https://booking.example.com", message: "492817" }),
    });
    assert.equal(unauthOtp.status, 401);

    // 2. Legacy GET /?pair=<master-token> is retired (HTTP 410, no cookie)
    const retiredQueryPairRes = await fetch(`${baseUrl}/?pair=test-pair-secret-token`, {
      redirect: "manual",
    });
    assert.equal(retiredQueryPairRes.status, 410);
    assert.equal(retiredQueryPairRes.headers.get("set-cookie"), null);

    // 2a. One-time fragment pairing code exchanges cleanly for a rotatable HttpOnly SameSite=Strict session cookie
    const oneTimeCode = serverObj.mintOneTimePairingCode();
    const pairRes = await fetch(`${baseUrl}/auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: oneTimeCode }),
    });
    assert.equal(pairRes.status, 200);
    const setCookie = pairRes.headers.get("set-cookie") || "";
    const cookieMatch = setCookie.match(/tiara_session=([^;]+)/);
    assert.ok(cookieMatch, "Expected tiara_session cookie");
    const mintedSession = decodeURIComponent(cookieMatch[1]);
    assert.notEqual(mintedSession, "test-pair-secret-token", "Session cookie must be distinct from pairing token");
    assert.notEqual(mintedSession, oneTimeCode, "Session cookie must be distinct from one-time code");
    assert.equal(setCookie.includes("HttpOnly"), true);
    assert.equal(setCookie.includes("SameSite=Strict"), true);
    assert.equal(setCookie.includes("Secure"), false, "Plain HTTP loopback should not set Secure flag");

    // 2b. HTTPS proxy header (Cloudflare Tunnel / Tailscale Serve) sets Secure flag
    const httpsPairRes = await fetch(`${baseUrl}/auth/pair`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https",
      },
      body: JSON.stringify({ token: "test-pair-secret-token" }),
    });
    assert.equal(httpsPairRes.status, 200);
    const httpsCookie = httpsPairRes.headers.get("set-cookie") || "";
    assert.equal(httpsCookie.includes("Secure"), true, "HTTPS pairing must set Secure cookie attribute");
    assert.equal(httpsCookie.includes("SameSite=Strict"), true);

    // 2c. Minted session cookie opens authenticated Pocket Inbox (not lock screen) & blocks cross-origin CSRF POST
    const inboxRes = await fetch(`${baseUrl}/`, {
      headers: { Cookie: `tiara_session=${encodeURIComponent(mintedSession)}` },
    });
    assert.equal(inboxRes.status, 200);
    const inboxHtml = await inboxRes.text();
    assert.equal(inboxHtml.includes("Pocket Inbox"), true);
    assert.equal(inboxHtml.includes("Paste pairing token"), false);

    const csrfBlocked = await fetch(`${baseUrl}/api/kill-all`, {
      method: "POST",
      headers: {
        Cookie: `tiara_session=${encodeURIComponent(mintedSession)}`,
        Origin: "https://evil.example.com",
      },
    });
    assert.equal(csrfBlocked.status, 403);
    const csrfJson = await csrfBlocked.json();
    assert.equal(csrfJson.code, "CSRF_ORIGIN_MISMATCH");

    // 2d. Raw pairing token cannot be forged as a session cookie, and logout revokes the minted session
    const forgedCookieRes = await fetch(`${baseUrl}/api/status`, {
      headers: { Cookie: "tiara_session=test-pair-secret-token" },
    });
    assert.equal(forgedCookieRes.status, 401);

    const logoutRes = await fetch(`${baseUrl}/auth/logout`, {
      method: "POST",
      headers: { Cookie: `tiara_session=${encodeURIComponent(mintedSession)}` },
    });
    assert.equal(logoutRes.status, 200);
    const afterLogout = await fetch(`${baseUrl}/api/status`, {
      headers: { Cookie: `tiara_session=${encodeURIComponent(mintedSession)}` },
    });
    assert.equal(afterLogout.status, 401);

    // 2e. Active OTP challenges discovery endpoint returns empty list when idle
    const emptyChallengesRes = await fetch(`${baseUrl}/api/otp/challenges`, {
      headers: { Authorization: `Bearer ${serverObj.token}` },
    });
    assert.equal(emptyChallengesRes.status, 200);
    const emptyChallenges = await emptyChallengesRes.json();
    assert.deepEqual(emptyChallenges.challenges, []);

    // 3. Connect SSE stream and capture every emitted byte to assert zero plaintext OTP leakage
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${serverObj.token}` },
      signal: sseAbort.signal,
    });
    assert.equal(sseRes.status, 200);
    sseReader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    const pumpSse = (async () => {
      try {
        while (true) {
          const { done, value } = await sseReader.read();
          if (done) break;
          sseBuffer += decoder.decode(value, { stream: true });
        }
      } catch {
        // Closed on abort/teardown
      }
    })();

    // 4. Hotel Rebooking + Blind SMS OTP + PAUSED_FOR_HUMAN
    const startHotel = await fetch(`${baseUrl}/api/runs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${serverObj.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ workflowId: "hotel-rebooking-otp", mode: "simulator" }),
    });
    assert.equal(startHotel.status, 201);
    const { run: hotelRun } = await startHotel.json();

    await waitForStatus(baseUrl, serverObj.token, hotelRun.id, "AWAITING_OTP");

    // Wrong origin must be blocked (403)
    const wrongOtpRes = await fetch(`${baseUrl}/api/otp/webhook`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${serverObj.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        runId: hotelRun.id,
        origin: "https://evil.example.com",
        message: "Kyoto Grand Hotel: your one-time verification code is 492817",
      }),
    });
    assert.equal(wrongOtpRes.status, 403);

    // Matching origin delivers blindly without leaking into receipt, run state, or SSE stream
    const goodOtpRes = await fetch(`${baseUrl}/api/otp/webhook`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${serverObj.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        runId: hotelRun.id,
        origin: "https://booking.example.com",
        message: "Kyoto Grand Hotel: your one-time verification code is 847392",
        source: "ios_shortcut",
      }),
    });
    assert.equal(goodOtpRes.status, 200);
    const receipt = await goodOtpRes.json();
    assert.equal(receipt.masked, "••••••");
    assert.equal(JSON.stringify(receipt).includes("847392"), false);
    assert.deepEqual(spySecret, {
      selector: 'input[name="otp"]',
      origin: "https://booking.example.com",
      code: "847392",
    });

    const hitlRun = await waitForStatus(baseUrl, serverObj.token, hotelRun.id, "PAUSED_FOR_HUMAN");
    assert.equal(hitlRun.pendingHitl.action, "confirm_booking");

    const approveRes = await fetch(`${baseUrl}/api/runs/${hotelRun.id}/approve`, {
      method: "POST",
      headers: { Authorization: `Bearer ${serverObj.token}` },
    });
    assert.equal(approveRes.status, 200);

    const finishedHotel = await waitForStatus(baseUrl, serverObj.token, hotelRun.id, "COMPLETED");
    assert.equal(finishedHotel.otpMasked, "••••••");
    assert.equal(JSON.stringify(finishedHotel).includes("847392"), false);
    assert.equal(sseBuffer.includes("847392"), false);

    // 5. Clinic Live Touch Takeover flow
    const startClinic = await fetch(`${baseUrl}/api/runs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${serverObj.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ workflowId: "clinic-live-takeover", mode: "simulator" }),
    });
    assert.equal(startClinic.status, 201);
    const { run: clinicRun } = await startClinic.json();

    await waitForStatus(baseUrl, serverObj.token, clinicRun.id, "TAKEOVER");
    const tapRes = await fetch(`${baseUrl}/api/runs/${clinicRun.id}/takeover/click`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${serverObj.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ x: 0.35, y: 0.56 }),
    });
    assert.equal(tapRes.status, 200);

    await waitForStatus(baseUrl, serverObj.token, clinicRun.id, "PAUSED_FOR_HUMAN");
    await fetch(`${baseUrl}/api/runs/${clinicRun.id}/approve`, {
      method: "POST",
      headers: { Authorization: `Bearer ${serverObj.token}` },
    });
    const completedClinic = await waitForStatus(baseUrl, serverObj.token, clinicRun.id, "COMPLETED");
    assert.equal(completedClinic.selectedSlot, "Thu 10:30 AM");

    // 6. Global Kill Switch terminates active OTP challenge and marks run KILLED
    const startKillTest = await fetch(`${baseUrl}/api/runs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${serverObj.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ workflowId: "hotel-rebooking-otp", mode: "simulator" }),
    });
    const { run: killRun } = await startKillTest.json();
    await waitForStatus(baseUrl, serverObj.token, killRun.id, "AWAITING_OTP");

    const killAllRes = await fetch(`${baseUrl}/api/kill-all`, {
      method: "POST",
      headers: { Authorization: `Bearer ${serverObj.token}` },
    });
    assert.equal(killAllRes.status, 200);
    const killData = await killAllRes.json();
    assert.equal(killData.stoppedIds.includes(killRun.id), true);

    const killedRun = await waitForStatus(baseUrl, serverObj.token, killRun.id, "KILLED");
    assert.equal(killedRun.pendingOtp, null);
    assert.equal(vault.listActiveChallenges().length, 0);

    sseAbort.abort();
    await pumpSse;
  } finally {
    sseAbort.abort();
    await sseReader?.cancel().catch(() => {});
    await serverObj.stop();
  }
});
