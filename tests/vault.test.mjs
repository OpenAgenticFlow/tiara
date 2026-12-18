import assert from "node:assert/strict";
import test from "node:test";
import { SecurityInvariantError } from "../src/guard/index.mjs";
import { BlindOtpVault, extractOtpCode, normalizeOrigin } from "../src/vault/index.mjs";

test("extractOtpCode handles English, Korean, and empty messages deterministically", () => {
  assert.equal(extractOtpCode("Your Kyoto Grand Hotel verification code is 492817"), "492817");
  assert.equal(extractOtpCode("[우리은행] 인증번호 839201 를 입력해주세요."), "839201");
  assert.equal(extractOtpCode("PIN: 1234"), "1234");
  assert.equal(extractOtpCode("2FA token 731904 expires in 3 min"), "731904");
  assert.equal(extractOtpCode("Thanks for booking with us today!"), null);
});

test("normalizeOrigin restricts OTP targets to HTTPS or loopback HTTP", () => {
  assert.equal(normalizeOrigin("https://booking.example.com/modify?id=1"), "https://booking.example.com");
  assert.equal(normalizeOrigin("http://127.0.0.1:8080/login"), "http://127.0.0.1:8080");
  assert.throws(() => normalizeOrigin("http://booking.example.com/login"), SecurityInvariantError);
  assert.throws(() => normalizeOrigin("javascript:alert(1)"), SecurityInvariantError);
});

test("BlindOtpVault blocks cross-origin abuse, delivers blindly once, and rejects replays", async () => {
  const vault = new BlindOtpVault();
  let injectedRecord = null;

  vault.registerChallenge({
    runId: "run-hotel-1",
    allowedOrigin: "https://booking.example.com",
    originAllowlist: ["https://booking.example.com"],
    targetSelector: 'input[name="otp"]',
    ttlMs: 30_000,
    onInject: async ({ selector, origin, code }) => {
      injectedRecord = { selector, origin, code };
    },
  });

  // Wrong origin must be blocked with 403 and keep challenge active/unconsumed
  await assert.rejects(
    () =>
      vault.deliverWebhook({
        runId: "run-hotel-1",
        origin: "https://evil.example.com",
        message: "Your verification code is 492817",
      }),
    (err) => err instanceof SecurityInvariantError && err.statusCode === 403 && err.code === "OTP_ORIGIN_MISMATCH",
  );
  assert.equal(injectedRecord, null);
  assert.equal(vault.listActiveChallenges().length, 1);

  // Matching origin delivers once and returns redacted receipt only
  const receipt = await vault.deliverWebhook({
    runId: "run-hotel-1",
    origin: "https://booking.example.com/step2",
    message: "Kyoto Grand Hotel: your one-time verification code is 492817",
    source: "ios_shortcut",
  });

  assert.deepEqual(injectedRecord, {
    selector: 'input[name="otp"]',
    origin: "https://booking.example.com",
    code: "492817",
  });
  assert.equal(receipt.ok, true);
  assert.equal(receipt.masked, "••••••");
  assert.equal(JSON.stringify(receipt).includes("492817"), false);
  assert.equal(JSON.stringify(vault.listActiveChallenges()).includes("492817"), false);

  // Second replay attempt must fail
  await assert.rejects(
    () =>
      vault.deliverWebhook({
        runId: "run-hotel-1",
        origin: "https://booking.example.com",
        message: "Your code is 492817",
      }),
    (err) => err instanceof SecurityInvariantError && [409, 410].includes(err.statusCode),
  );
});

test("BlindOtpVault rejects expired OTP challenges with 410", async () => {
  const vault = new BlindOtpVault();
  vault.registerChallenge({
    runId: "run-expired",
    allowedOrigin: "https://portal.example.com",
    targetSelector: "#otp",
    ttlMs: -10,
    onInject: async () => {},
  });

  await assert.rejects(
    () =>
      vault.deliverWebhook({
        runId: "run-expired",
        origin: "https://portal.example.com",
        message: "Code: 112233",
      }),
    (err) => err instanceof SecurityInvariantError && err.statusCode === 410,
  );
});
