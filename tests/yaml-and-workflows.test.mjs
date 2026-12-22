import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { SecurityInvariantError } from "../src/guard/index.mjs";
import { loadWorkflowsFromDir, parseYaml, validateWorkflow } from "../src/core/yaml.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKFLOWS_DIR = path.resolve(__dirname, "../workflows");

test("all 5 real-life workflows under workflows/ load and satisfy SECURITY.md invariants", () => {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  assert.equal(workflows.length, 5);

  const ids = workflows.map((w) => w.metadata.id);
  assert.deepEqual(ids.sort(), [
    "budget-gmail-draft",
    "clinic-live-takeover",
    "home-macbook-pdf-upload",
    "hotel-rebooking-otp",
    "passkey-turnstile-takeover",
  ]);
});

test("validateWorkflow rejects secrets-to-LLM exposure and disabled HITL", () => {
  const baseYaml = `
api_version: "opentiara/v0.1"
kind: "CrossDeviceWorkflow"
metadata:
  id: "unsafe-test"
  name: "Unsafe Test"
remote_control:
  transport: "tailscale"
auth_bridge:
  blind_otp: true
  expose_secrets_to_llm: true
hitl_guard:
  enforce_core_hitl: true
  pause_state: "PAUSED_FOR_HUMAN"
steps:
  - id: "step-1"
    type: "browser"
    title: "Test step"
`;

  assert.throws(
    () => validateWorkflow(parseYaml(baseYaml), "unsafe.yaml"),
    (err) => err instanceof SecurityInvariantError && err.code === "SECRETS_TO_LLM_DISALLOWED",
  );

  const disabledHitlYaml = baseYaml
    .replace("expose_secrets_to_llm: true", "expose_secrets_to_llm: false")
    .replace("enforce_core_hitl: true", "enforce_core_hitl: false");

  assert.throws(
    () => validateWorkflow(parseYaml(disabledHitlYaml), "disabled-hitl.yaml"),
    (err) => err instanceof SecurityInvariantError && err.code === "HITL_DISABLED",
  );
});
