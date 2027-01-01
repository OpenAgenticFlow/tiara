#!/usr/bin/env node
/**
 * Agent Hooks v0.8 ⇄ OpenTiara sample roundtrip.
 *
 *   node examples/interop-sandbox/agent-hooks-sample.mjs
 *
 * Sends real `HooksRequest` JSON objects through OpenTiara's interceptor
 * adapter (src/interop/agent-hooks-adapter.mjs) and prints the `HooksResponse`
 * JSON an Agent Hooks host would receive. No network, no shell execution.
 */

import {
  AGENT_HOOKS_SPEC,
  computeContextIdentity,
  evaluateHooksRequest,
} from "../../src/interop/agent-hooks-adapter.mjs";

function hooksRequest(interceptionPoint, payload) {
  return {
    spec: AGENT_HOOKS_SPEC,
    interception_point: interceptionPoint,
    timestamp: new Date().toISOString(),
    ...payload,
  };
}

function show(title, value) {
  console.log(`\n── ${title} ──`);
  console.log(JSON.stringify(value, null, 2));
}

const options = { agent: "sample-host", cwd: "/tmp/opentiara-sample-project" };

// 1) pre_tool_call — secret file read → hard deny
const secretRead = hooksRequest("pre_tool_call", {
  tool_call: { id: "call_1", name: "Bash", args: { command: "cat .env" } },
});
show("pre_tool_call request: Bash `cat .env`", secretRead);
show("HooksResponse", await evaluateHooksRequest(secretRead, options));

// 2) pre_tool_call — destructive SQL → v0.8 liftable deny (deny + approval block)
const dropTable = hooksRequest("pre_tool_call", {
  tool_call: { id: "call_2", name: "Bash", args: { command: "psql -c 'DROP TABLE users'" } },
});
show("pre_tool_call request: Bash `psql -c 'DROP TABLE users'`", dropTable);
show("HooksResponse (no approval resolver registered)", await evaluateHooksRequest(dropTable, options));

// Same request, now with an approval seam resolver (Pocket Inbox / sandbox UI).
// The resolver must echo context_identity byte-for-byte (spec §9).
const identity = computeContextIdentity(dropTable);
console.log(`\ncontext_identity (jcs-sha256, §10.2): ${identity}`);
const approved = await evaluateHooksRequest(dropTable, {
  ...options,
  approvalResolver: async (approvalRequest) => {
    console.log("ApprovalRequest received by resolver:", JSON.stringify(approvalRequest, null, 2).slice(0, 600), "…");
    const resolution = {
      outcome: "approve",
      context_identity: approvalRequest.context_identity,
      verdict: { decision: "allow", reason: "human-approved", message: "Approved by jin on Pocket Inbox" },
    };
    console.log("ApprovalResolution:", JSON.stringify(resolution, null, 2));
    return resolution;
  },
});
show("HooksResponse after human approval (approval seam)", approved);

// 3) post_tool_call — output DLP transforms the tool result before it reaches the model
const leakyOutput = hooksRequest("post_tool_call", {
  tool_call: { id: "call_3", name: "Bash", args: { command: "cat deploy.log" } },
  tool_result: { value: "deploy ok · AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", is_error: false },
});
show("post_tool_call request: tool output contains an AWS access key", leakyOutput);
show("HooksResponse (transform → redacted tool_result.value)", await evaluateHooksRequest(leakyOutput, options));

// 4) A point OpenTiara has no control primitive for → allow unchanged, honestly noted
const modelCall = hooksRequest("pre_model_call", {
  model: { id: "example-model" },
  messages: [{ role: "user", content: "Hello" }],
});
show("pre_model_call request (no OpenTiara control at this point)", modelCall);
show("HooksResponse", await evaluateHooksRequest(modelCall, options));
