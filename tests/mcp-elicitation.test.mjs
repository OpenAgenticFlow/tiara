import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import test from "node:test";
import { generateShellCompletion } from "../src/core/completions.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import {
  ELICITATION_ERROR_CODE,
  buildElicitationResult,
  buildUrlElicitationRequest,
  parseElicitationRequest,
  runWithClientUrlElicitation,
  validateElicitationFormContent,
} from "../src/mcp/elicitation.mjs";
import { createMcpActionProxy } from "../src/mcp/proxy.mjs";
import { createMcpBridge } from "../src/mcp/stdio.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

function collectJsonLines(stream) {
  const lines = [];
  let buf = "";
  stream.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    const parts = buf.split("\n");
    buf = parts.pop() || "";
    for (const p of parts) {
      if (p.trim()) lines.push(JSON.parse(p));
    }
  });
  return lines;
}

async function waitFor(predicate, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error("Timed out waiting for condition");
}

test("#112: parseElicitationRequest validates URL & Form modes and blocks secret-harvesting schemas", () => {
  // Valid HTTPS URL mode
  const urlReq = parseElicitationRequest({
    mode: "url",
    elicitationId: "elicit-1",
    url: "https://auth.example.com/oauth/authorize?client_id=abc",
    message: "Sign in on auth.example.com",
  });
  assert.equal(urlReq.mode, "url");
  assert.equal(urlReq.elicitationId, "elicit-1");
  assert.equal(urlReq.origin, "https://auth.example.com");

  // Valid loopback HTTP URL mode
  const localUrl = parseElicitationRequest({
    mode: "url",
    url: "http://127.0.0.1:7743/login",
    message: "Complete local 2FA",
  });
  assert.equal(localUrl.origin, "http://127.0.0.1:7743");
  assert.ok(localUrl.elicitationId);

  // Reject unsafe URL schemes & userinfo
  for (const badUrl of [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "http://evil.example.com/phish",
    "https://user:pass@auth.example.com/login",
  ]) {
    assert.throws(
      () => parseElicitationRequest({ mode: "url", url: badUrl, message: "Bad URL" }),
      (err) => err.code === "INVALID_ELICITATION_URL" && err.statusCode === 403,
      `Should reject ${badUrl}`,
    );
  }

  // Valid flat Form Mode schema
  const formReq = parseElicitationRequest({
    message: "Confirm deployment target",
    requestedSchema: {
      type: "object",
      properties: {
        confirmed: { type: "boolean", title: "Confirm deploy" },
        env: { type: "string", enum: ["staging", "prod"], default: "staging" },
        replicas: { type: "integer", minimum: 1, maximum: 10 },
      },
      required: ["confirmed", "env"],
    },
  });
  assert.equal(formReq.mode, "form");
  assert.deepEqual(formReq.requestedSchema.required, ["confirmed", "env"]);

  // Block secret/credential fields in Form Mode (Invariant #1: 0 B to LLM)
  const secretSchemas = [
    { password: { type: "string" } },
    { code: { type: "string", title: "Enter 6-digit OTP code" } },
    { pin: { type: "string" } },
    { cvv: { type: "string" } },
    { api_key: { type: "string" } },
    { secret_val: { type: "string", format: "password" } },
    { note: { type: "string", description: "Paste your private_key here" } },
  ];
  for (const properties of secretSchemas) {
    assert.throws(
      () =>
        parseElicitationRequest({
          mode: "form",
          message: "Provide credential",
          requestedSchema: { type: "object", properties },
        }),
      (err) => err.code === "TIARA_ELICITATION_SECRET_BLOCKED" && err.statusCode === 403,
    );
  }

  // Reject nested non-primitive form schemas
  assert.throws(
    () =>
      parseElicitationRequest({
        mode: "form",
        message: "Nested object",
        requestedSchema: { type: "object", properties: { nested: { type: "object" } } },
      }),
    (err) => err.code === "INVALID_ELICITATION_SCHEMA",
  );
});

test("#112: validateElicitationFormContent and buildUrlElicitationRequest enforce strict invariants", () => {
  const schema = {
    type: "object",
    properties: {
      confirmed: { type: "boolean" },
      tier: { type: "string", enum: ["basic", "pro"] },
      seats: { type: "integer", minimum: 1, maximum: 50 },
    },
    required: ["confirmed", "tier"],
  };

  const ok = validateElicitationFormContent(schema, { confirmed: true, tier: "pro", seats: 5 });
  assert.deepEqual(ok, { confirmed: true, tier: "pro", seats: 5 });

  assert.throws(
    () => validateElicitationFormContent(schema, { confirmed: true }),
    (err) => err.code === "INVALID_ELICITATION_CONTENT",
  );
  assert.throws(
    () => validateElicitationFormContent(schema, { confirmed: true, tier: "enterprise" }),
    (err) => err.code === "INVALID_ELICITATION_CONTENT",
  );
  assert.throws(
    () => validateElicitationFormContent(schema, { confirmed: true, tier: "pro", extra: "bad" }),
    (err) => err.code === "INVALID_ELICITATION_CONTENT",
  );

  // buildUrlElicitationRequest rejects pairing token parameters
  assert.throws(
    () =>
      buildUrlElicitationRequest({
        id: "r1",
        elicitationId: "t1",
        url: "http://127.0.0.1:7742/?pair=secret-token",
        message: "Approve",
      }),
    (err) => err.code === "UNSAFE_ELICITATION_URL" && err.statusCode === 403,
  );
  assert.throws(
    () =>
      buildUrlElicitationRequest({
        id: "r2",
        elicitationId: "t1",
        url: "http://127.0.0.1:7742/#pair=secret-token",
        message: "Approve",
      }),
    (err) => err.code === "UNSAFE_ELICITATION_URL" && err.statusCode === 403,
  );

  const safeReq = buildUrlElicitationRequest({
    id: "r3",
    elicitationId: "t1",
    url: "http://127.0.0.1:7742/#ticket=t1",
    message: "Approve transfer",
  });
  assert.equal(safeReq.method, "elicitation/create");
  assert.equal(safeReq.params.mode, "url");
  assert.equal(safeReq.params.url, "http://127.0.0.1:7742/#ticket=t1");
});

test("#112 Direction 1: createMcpActionProxy augments capabilities and bridges URL & Form Mode elicitation through live Hub", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const policy = parsePolicyObject({
    blocked_origins: ["https://evil.example"],
    critical_origins: ["https://bank.example"],
  });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    policy,
    frameIntervalMs: 0,
  });
  const server = createTiaraServer({
    orchestrator: new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode }),
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const headers = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  const clientInput = new PassThrough();
  const clientOutput = new PassThrough();
  const upstreamInput = new PassThrough();
  const upstreamOutput = new PassThrough();
  const stderr = new PassThrough();

  const clientSeen = collectJsonLines(clientOutput);
  const upstreamSeen = collectJsonLines(upstreamOutput);

  const proxy = createMcpActionProxy({
    clientInput,
    clientOutput,
    upstreamInput,
    upstreamOutput,
    policy,
    stderr,
    bridgeElicitation: "auto",
    handleElicitationFn: async ({ elicitation }) => {
      const res = await fetch(`${baseUrl}/api/handoffs`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          kind: "approval",
          wait: true,
          agent: "mcp-elicitation-bridge",
          action: elicitation.mode === "url" ? "mcp_elicitation_url" : "mcp_elicitation_form",
          origin: elicitation.origin || "",
          riskLevel: "high",
          summary: elicitation.message,
          boundParams:
            elicitation.mode === "url"
              ? { elicitationMode: "url", elicitationId: elicitation.elicitationId, url: elicitation.url }
              : { elicitationMode: "form", message: elicitation.message, requestedSchema: elicitation.requestedSchema },
        }),
      });
      const data = await res.json();
      const outcome = data.result || data;
      return buildElicitationResult({
        decision: outcome.decision,
        mode: elicitation.mode,
        requestedSchema: elicitation.requestedSchema || null,
        content: outcome.elicitationContent || null,
      });
    },
  });

  try {
    // 1. Client initialize without elicitation capability -> proxy augments { form: {}, url: {} }
    clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-11-25", capabilities: {} },
      })}\n`,
    );
    await waitFor(() => upstreamSeen.some((m) => m.id === 1));
    const initFwd = upstreamSeen.find((m) => m.id === 1);
    assert.deepEqual(initFwd.params.capabilities.elicitation, { form: {}, url: {} });

    // 2. Upstream URL Mode elicitation -> Hub PAUSED_FOR_HUMAN -> phone approve -> accept + complete notification
    upstreamInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "elicit-url-1",
        method: "elicitation/create",
        params: {
          mode: "url",
          elicitationId: "oauth-42",
          url: "https://bank.example/oauth/authorize",
          message: "Complete bank OAuth consent",
        },
      })}\n`,
    );
    await waitFor(() => handoffQueue.listTickets().some((t) => t.action === "mcp_elicitation_url"));
    const urlTicket = handoffQueue.listTickets().find((t) => t.action === "mcp_elicitation_url");
    assert.equal(urlTicket.status, "PAUSED_FOR_HUMAN");
    assert.equal(urlTicket.riskLevel, "critical");

    await handoffQueue.approve(urlTicket.id, { note: "approved on phone" });
    await waitFor(() => upstreamSeen.some((m) => m.id === "elicit-url-1"));
    await waitFor(() => upstreamSeen.some((m) => m.method === "notifications/elicitation/complete"));

    assert.deepEqual(upstreamSeen.find((m) => m.id === "elicit-url-1").result, { action: "accept" });
    assert.deepEqual(
      upstreamSeen.find((m) => m.method === "notifications/elicitation/complete").params,
      { elicitationId: "oauth-42" },
    );
    // Client never saw the raw bridged elicitation
    assert.equal(clientSeen.some((m) => m.method === "elicitation/create"), false);

    // 3. Upstream Form Mode elicitation -> phone approves with form content -> accept + validated content
    upstreamInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "elicit-form-1",
        method: "elicitation/create",
        params: {
          mode: "form",
          message: "Approve deployment options",
          requestedSchema: {
            type: "object",
            properties: {
              confirmed: { type: "boolean", title: "Confirm" },
              note: { type: "string", title: "Note" },
            },
            required: ["confirmed"],
          },
        },
      })}\n`,
    );
    await waitFor(() => handoffQueue.listTickets().some((t) => t.action === "mcp_elicitation_form"));
    const formTicket = handoffQueue.listTickets().find((t) => t.action === "mcp_elicitation_form");

    const approveRes = await fetch(`${baseUrl}/api/handoffs/${formTicket.id}/approve`, {
      method: "POST",
      headers,
      body: JSON.stringify({ elicitationContent: { confirmed: true, note: "ship it" } }),
    });
    assert.equal(approveRes.status, 200);
    await waitFor(() => upstreamSeen.some((m) => m.id === "elicit-form-1"));
    assert.deepEqual(upstreamSeen.find((m) => m.id === "elicit-form-1").result, {
      action: "accept",
      content: { confirmed: true, note: "ship it" },
    });

    // 4. Upstream Form Mode requesting password/OTP -> blocked with -32003 TIARA_ELICITATION_SECRET_BLOCKED
    upstreamInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "elicit-secret-1",
        method: "elicitation/create",
        params: {
          mode: "form",
          message: "Enter your password",
          requestedSchema: {
            type: "object",
            properties: { password: { type: "string" } },
            required: ["password"],
          },
        },
      })}\n`,
    );
    await waitFor(() => upstreamSeen.some((m) => m.id === "elicit-secret-1"));
    const secErr = upstreamSeen.find((m) => m.id === "elicit-secret-1");
    assert.equal(secErr.error.code, ELICITATION_ERROR_CODE);
    assert.match(secErr.error.message, /TIARA_ELICITATION_SECRET_BLOCKED/);

    // 5. Blocked origin URL Mode -> blocked with -32003 TIARA_PROXY_POLICY_DENIED
    upstreamInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "elicit-blocked-1",
        method: "elicitation/create",
        params: {
          mode: "url",
          url: "https://evil.example/oauth",
          message: "Phishing link",
        },
      })}\n`,
    );
    await waitFor(() => upstreamSeen.some((m) => m.id === "elicit-blocked-1"));
    const polErr = upstreamSeen.find((m) => m.id === "elicit-blocked-1");
    assert.equal(polErr.error.code, ELICITATION_ERROR_CODE);
    assert.match(polErr.error.message, /TIARA_PROXY_POLICY_DENIED/);
  } finally {
    proxy.stop();
    await server.stop();
  }
});

test("#112 Direction 1: bridgeElicitation auto vs always vs off respects client capabilities", async () => {
  for (const mode of ["auto", "always", "off"]) {
    const clientInput = new PassThrough();
    const clientOutput = new PassThrough();
    const upstreamInput = new PassThrough();
    const upstreamOutput = new PassThrough();
    const clientSeen = collectJsonLines(clientOutput);
    const upstreamSeen = collectJsonLines(upstreamOutput);
    let bridged = 0;

    const proxy = createMcpActionProxy({
      clientInput,
      clientOutput,
      upstreamInput,
      upstreamOutput,
      bridgeElicitation: mode,
      handleElicitationFn: async () => {
        bridged += 1;
        return { action: "decline" };
      },
    });

    try {
      // Client advertises native URL elicitation
      clientInput.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { capabilities: { elicitation: { url: {} } } },
        })}\n`,
      );
      await waitFor(() => upstreamSeen.some((m) => m.id === 1));

      upstreamInput.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: "u1",
          method: "elicitation/create",
          params: { mode: "url", url: "https://auth.example.com/ok", message: "Sign in" },
        })}\n`,
      );

      if (mode === "always") {
        await waitFor(() => upstreamSeen.some((m) => m.id === "u1"));
        assert.equal(bridged, 1);
        assert.deepEqual(upstreamSeen.find((m) => m.id === "u1").result, { action: "decline" });
        assert.equal(clientSeen.some((m) => m.id === "u1"), false);
      } else {
        // Both "auto" (client already has url) and "off" pass straight through to client
        await waitFor(() => clientSeen.some((m) => m.id === "u1"));
        assert.equal(bridged, 0);
      }
    } finally {
      proxy.stop();
    }
  }
});

test("#112 Direction 2: createMcpBridge captures capabilities, races phone vs desktop URL elicitation, and emits complete notification", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const sentToClient = collectJsonLines(output);

  let resolvePhone;
  const phonePromise = new Promise((r) => {
    resolvePhone = r;
  });

  const bridge = createMcpBridge({
    input,
    output,
    executeTool: async (name, _args, context) => {
      assert.equal(name, "tiara_request_approval");
      assert.equal(context.supportsUrlElicitation, true);
      return runWithClientUrlElicitation({
        ticket: { id: "t-interop-1", action: "deploy_prod", summary: "Deploy v0.7" },
        publicUrl: "http://127.0.0.1:7742",
        requestUrlElicitation: context.requestUrlElicitation,
        sendElicitationComplete: context.sendElicitationComplete,
        waitTicket: () => phonePromise,
      });
    },
  });
  bridge.start();

  try {
    input.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-11-25", capabilities: { elicitation: { url: {} } } },
      })}\n`,
    );
    await waitFor(() => sentToClient.some((m) => m.id === 1));
    assert.equal(bridge.supportsUrlElicitation(), true);

    input.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "tiara_request_approval", arguments: { action: "deploy_prod", summary: "Deploy v0.7" } },
      })}\n`,
    );

    // Wait for server-initiated URL Mode elicitation/create
    await waitFor(() => sentToClient.some((m) => m.method === "elicitation/create"));
    const elicitReq = sentToClient.find((m) => m.method === "elicitation/create");
    assert.equal(elicitReq.params.mode, "url");
    assert.equal(elicitReq.params.elicitationId, "t-interop-1");
    assert.equal(elicitReq.params.url, "http://127.0.0.1:7742/#ticket=t-interop-1");
    assert.ok(!elicitReq.params.url.includes("pair="));

    // Phone resolves BEFORE desktop client responds -> notifications/elicitation/complete emitted + tool returns
    resolvePhone({ decision: "approved", ticketId: "t-interop-1" });
    await waitFor(() => sentToClient.some((m) => m.method === "notifications/elicitation/complete"));
    await waitFor(() => sentToClient.some((m) => m.id === 2));

    const toolRes = JSON.parse(sentToClient.find((m) => m.id === 2).result.content[0].text);
    assert.equal(toolRes.decision, "approved");

    // Verify shell completions include new elicitation flags
    const zsh = generateShellCompletion("zsh");
    assert.ok(zsh.includes("--bridge-elicitation"));
    assert.ok(zsh.includes("--elicitation-takeover"));
    assert.ok(zsh.includes("--elicitation-interop"));
  } finally {
    bridge.stop();
  }
});
