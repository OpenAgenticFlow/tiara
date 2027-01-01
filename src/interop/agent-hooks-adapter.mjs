/**
 * OpenTiara interceptor adapter for the Agent Hooks v0.8 contract
 * (https://responsibleai.github.io/agent-hooks/spec/0.8/, wire string
 * `agent-hooks/0.8`, released 2026-12-10).
 *
 * Mapping (what is real, what is adapted)
 * ---------------------------------------
 * - `pre_tool_call` → `inspectAgentAction()` (src/firewall/index.mjs, the real
 *   OpenTiara firewall engine):
 *     decision `allow`            → verdict `{ decision: "allow" }`
 *     decision `block`            → verdict `{ decision: "deny", reason: "opentiara:<ruleId>" }`
 *     decision `require_approval` → v0.8 liftable deny `{ decision: "deny", approval: {} }`
 *   Note: v0.8 has NO `ask` decision. Its escalation is a `deny` carrying an
 *   `approval` object (see spec §5.1). Older drafts used `ask`; pass
 *   `{ legacyAsk: true }` only for a pre-0.8 host that expects `ask`.
 * - `post_tool_call` → `inspectToolOutput()` (src/firewall/egress.mjs, the real
 *   output DLP + prompt-injection quarantine): when it modified the result the
 *   adapter returns `{ decision: "transform", transform: { value: sanitizedOutput } }`.
 * - The other six interception points (`agent_startup`, `input`,
 *   `pre_model_call`, `post_model_call`, `output`, `agent_shutdown`) have no
 *   OpenTiara control primitive. The adapter validates the envelope and returns
 *   `allow` unchanged with a response extension noting no control was applied
 *   (conformant: an interceptor with no decision returns allow, §1.1).
 * - Approval seam (§9): pass `approvalResolver` to let OpenTiara's liftable deny
 *   be resolved by an external approver (Pocket Inbox, a sandbox UI, ...). The
 *   adapter validates the resolution in the normative §9 order (echo rule →
 *   outcome/verdict presence → verdict schema → outcome/verdict consistency).
 * - `context_identity` implements the §10.2 `jcs-sha256` provider over the closed
 *   required projection for each interception point. Optional/extension request
 *   fields never perturb the identity.
 *
 * Honest limits: this adapter does not implement the full host declaration /
 * CTK surface (§7.7, §13), composition across multiple interceptors, or the
 * §10.3 interception record sink — the embedding host owns those. It is an
 * interceptor (verdict producer), not a certified host.
 */

import { inspectAgentAction } from "../firewall/index.mjs";
import { inspectToolOutput } from "../firewall/egress.mjs";
import { normalizeAction } from "./action-normalizer.mjs";
import { canonicalizeJcs, sha256Hex } from "./jcs.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";

export const AGENT_HOOKS_SPEC = "agent-hooks/0.8";

export const INTERCEPTION_POINTS = Object.freeze([
  "agent_startup",
  "input",
  "pre_model_call",
  "post_model_call",
  "pre_tool_call",
  "post_tool_call",
  "output",
  "agent_shutdown",
]);

const POINT_SET = new Set(INTERCEPTION_POINTS);
const RFC3339_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|([+-])(\d{2}):(\d{2}))$/;

function isValidRfc3339Instant(value) {
  if (typeof value !== "string") return false;
  const match = RFC3339_RE.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) return false;
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > daysInMonth) return false;
  if (match[7]) {
    const offsetHour = Number(match[8]);
    const offsetMinute = Number(match[9]);
    if (offsetHour > 23 || offsetMinute > 59) return false;
  }
  return true;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function ensureJsonSerializable(value) {
  try {
    JSON.stringify(value);
    return value;
  } catch {
    const seen = new WeakSet();
    const walk = (item, depth) => {
      if (item === null) return null;
      const type = typeof item;
      if (type === "bigint") return item.toString();
      if (type === "function" || type === "symbol" || type === "undefined") return undefined;
      if (type !== "object") return item;
      if (seen.has(item) || depth > 32) return "[Circular]";
      seen.add(item);
      let out;
      if (Array.isArray(item)) {
        out = item.map((entry) => {
          const walked = walk(entry, depth + 1);
          return walked === undefined ? null : walked;
        });
      } else {
        out = {};
        for (const [key, entry] of Object.entries(item)) {
          const walked = walk(entry, depth + 1);
          if (walked !== undefined) out[key] = walked;
        }
      }
      seen.delete(item);
      return out;
    };
    return walk(value, 0);
  }
}

function hasOwn(obj, key) {
  return isPlainObject(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

function invalidRequest(message) {
  return { valid: false, message };
}

/**
 * Validates the Agent Hooks v0.8 request envelope and per-point required fields.
 * @param {object} request
 * @returns {{ valid: true } | { valid: false, message: string }}
 */
export function validateHooksRequest(request) {
  if (!isPlainObject(request)) return invalidRequest("HooksRequest must be a JSON object.");
  if (request.spec !== AGENT_HOOKS_SPEC) {
    return invalidRequest(`HooksRequest.spec must be "${AGENT_HOOKS_SPEC}".`);
  }
  if (typeof request.interception_point !== "string" || !POINT_SET.has(request.interception_point)) {
    return invalidRequest("HooksRequest.interception_point is missing or not a defined interception point.");
  }
  if (!isValidRfc3339Instant(request.timestamp)) {
    return invalidRequest("HooksRequest.timestamp must be a valid RFC 3339 instant with a UTC offset.");
  }

  switch (request.interception_point) {
    case "agent_startup": {
      const init = request.agent_init;
      if (!isPlainObject(init) || !Array.isArray(init.tools_registered) || !init.tools_registered.every((t) => typeof t === "string")) {
        return invalidRequest("agent_startup requires agent_init.tools_registered (string[]).");
      }
      return { valid: true };
    }
    case "input": {
      const input = request.input;
      if (!isPlainObject(input) || !hasOwn(input, "content") || input.content === undefined || input.content === null) {
        return invalidRequest("input requires input.content.");
      }
      if (!["user", "system", "external"].includes(input.role)) {
        return invalidRequest("input.role must be user, system, or external.");
      }
      return { valid: true };
    }
    case "pre_model_call": {
      if (!isPlainObject(request.model) || typeof request.model.id !== "string") {
        return invalidRequest("pre_model_call requires model.id (string).");
      }
      if (!Array.isArray(request.messages)) {
        return invalidRequest("pre_model_call requires messages (array).");
      }
      return { valid: true };
    }
    case "post_model_call": {
      if (!isPlainObject(request.model) || typeof request.model.id !== "string") {
        return invalidRequest("post_model_call requires model.id (string).");
      }
      const response = request.response;
      if (
        !isPlainObject(response) ||
        !hasOwn(response, "content") ||
        !Array.isArray(response.tool_calls) ||
        typeof response.finish_reason !== "string"
      ) {
        return invalidRequest("post_model_call requires response.{content, tool_calls[], finish_reason}.");
      }
      return { valid: true };
    }
    case "pre_tool_call": {
      const tc = request.tool_call;
      if (!isPlainObject(tc) || typeof tc.id !== "string" || tc.id.length === 0) {
        return invalidRequest("pre_tool_call requires tool_call.id (non-empty string).");
      }
      if (typeof tc.name !== "string" || tc.name.length === 0) {
        return invalidRequest("pre_tool_call requires tool_call.name (non-empty string).");
      }
      if (!isPlainObject(tc.args)) {
        return invalidRequest("pre_tool_call requires tool_call.args (object).");
      }
      return { valid: true };
    }
    case "post_tool_call": {
      const tc = request.tool_call;
      if (!isPlainObject(tc) || typeof tc.id !== "string" || tc.id.length === 0) {
        return invalidRequest("post_tool_call requires tool_call.id (non-empty string).");
      }
      if (typeof tc.name !== "string" || tc.name.length === 0) {
        return invalidRequest("post_tool_call requires tool_call.name (non-empty string).");
      }
      if (!isPlainObject(tc.args)) {
        return invalidRequest("post_tool_call requires tool_call.args (object).");
      }
      const tr = request.tool_result;
      if (!isPlainObject(tr) || !hasOwn(tr, "value") || typeof tr.is_error !== "boolean") {
        return invalidRequest("post_tool_call requires tool_result.{value, is_error}.");
      }
      return { valid: true };
    }
    case "output": {
      if (
        !isPlainObject(request.output) ||
        !hasOwn(request.output, "content") ||
        request.output.content === undefined ||
        request.output.content === null
      ) {
        return invalidRequest("output requires output.content.");
      }
      return { valid: true };
    }
    case "agent_shutdown": {
      if (!isPlainObject(request.summary) || typeof request.summary.reason !== "string") {
        return invalidRequest("agent_shutdown requires summary.reason (string).");
      }
      return { valid: true };
    }
    default:
      return invalidRequest("Unsupported interception point.");
  }
}

/**
 * Closed required+conditional projection used by `jcs-sha256` (§10.2).
 * Excludes optional and namespaced fields (trace, extensions, content_hash, duration_ms...).
 */
function projectContextForIdentity(request) {
  const base = {
    spec: request.spec,
    interception_point: request.interception_point,
    timestamp: request.timestamp,
  };
  switch (request.interception_point) {
    case "agent_startup":
      return { ...base, agent_init: { tools_registered: request.agent_init.tools_registered } };
    case "input":
      return { ...base, input: { content: request.input.content, role: request.input.role } };
    case "pre_model_call":
      return { ...base, model: { id: request.model.id }, messages: request.messages };
    case "post_model_call":
      return {
        ...base,
        model: { id: request.model.id },
        response: {
          content: request.response.content,
          tool_calls: request.response.tool_calls,
          finish_reason: request.response.finish_reason,
        },
      };
    case "pre_tool_call":
      return {
        ...base,
        tool_call: { id: request.tool_call.id, name: request.tool_call.name, args: request.tool_call.args },
      };
    case "post_tool_call":
      return {
        ...base,
        tool_call: { id: request.tool_call.id, name: request.tool_call.name, args: request.tool_call.args },
        tool_result: { value: request.tool_result.value, is_error: request.tool_result.is_error },
      };
    case "output":
      return { ...base, output: { content: request.output.content } };
    case "agent_shutdown":
      return { ...base, summary: { reason: request.summary.reason } };
    default:
      throw new SecurityInvariantError("Unsupported interception point.", {
        code: "INVALID_HOOKS_REQUEST",
        statusCode: 400,
      });
  }
}

/**
 * Computes the Agent Hooks v0.8 `jcs-sha256` context identity (§10.2):
 * `"sha256:" + hex(SHA-256(canonical_json(projected_required_context)))`.
 * @param {object} request
 * @returns {string}
 */
export function computeContextIdentity(request) {
  const check = validateHooksRequest(request);
  if (!check.valid) {
    throw new SecurityInvariantError(check.message, { code: "INVALID_HOOKS_REQUEST", statusCode: 400 });
  }
  const projected = projectContextForIdentity(request);
  let canonical;
  try {
    canonical = canonicalizeJcs(projected);
  } catch (err) {
    throw new SecurityInvariantError(
      `Context cannot be canonicalized: ${err.message}`,
      { code: "INVALID_HOOKS_REQUEST", statusCode: 400 },
    );
  }
  return `sha256:${sha256Hex(canonical)}`;
}

function makeResponse(verdict, extensions) {
  const response = { verdict };
  if (extensions && Object.keys(extensions).length > 0) {
    response.extensions = extensions;
  }
  return response;
}

function baseVerdictFields(verdict) {
  const out = { decision: verdict.decision };
  for (const key of ["reason", "message", "warnings", "evidence", "result_labels"]) {
    if (verdict[key] !== undefined) out[key] = verdict[key];
  }
  if (verdict.decision === "transform" && verdict.transform !== undefined) out.transform = verdict.transform;
  if (verdict.decision === "deny" && verdict.approval !== undefined) out.approval = verdict.approval;
  return out;
}

/**
 * Applies the §9 approval seam resolution to a liftable-deny verdict.
 * Returns the final verdict (never throws); validation order follows spec §9.
 * @param {object} request
 * @param {object} liftableVerdict
 * @param {object} resolution
 * @param {string} expectedIdentity
 * @returns {{ verdict: object, resolvedBy: "approval"|"rejection" }}
 */
export function applyApprovalResolution(request, liftableVerdict, resolution, expectedIdentity) {
  const identity = expectedIdentity !== undefined ? expectedIdentity : computeContextIdentity(request);
  if (!isPlainObject(resolution)) {
    return {
      verdict: { decision: "deny", reason: "host_error:approval_resolver_failed", message: "Approval resolver returned a non-object." },
      resolvedBy: "rejection",
    };
  }
  // 1. Echo rule
  if (resolution.context_identity !== identity) {
    return {
      verdict: { decision: "deny", reason: "host_error:approval_identity_mismatch", message: "Approval resolution context_identity does not echo the request." },
      resolvedBy: "rejection",
    };
  }
  // 2. outcome + verdict presence
  const outcome = resolution.outcome;
  if (!["approve", "reject", "unresolved"].includes(outcome)) {
    return {
      verdict: { decision: "deny", reason: "host_error:approval_resolver_failed", message: "Approval resolution outcome is not approve, reject, or unresolved." },
      resolvedBy: "rejection",
    };
  }
  if (outcome === "unresolved") {
    if (resolution.verdict !== undefined) {
      return {
        verdict: { decision: "deny", reason: "host_error:approval_resolver_failed", message: "Unresolved approval resolution must not carry a verdict." },
        resolvedBy: "rejection",
      };
    }
    return {
      verdict: { decision: "deny", reason: "host_error:approval_unresolved", message: "Approval resolver could not decide." },
      resolvedBy: "rejection",
    };
  }
  if (!isPlainObject(resolution.verdict)) {
    return {
      verdict: { decision: "deny", reason: "host_error:approval_resolver_failed", message: "Approval resolution is missing its verdict." },
      resolvedBy: "rejection",
    };
  }
  // 3. verdict schema for the outcome
  const decision = resolution.verdict.decision;
  if (decision !== "allow" && decision !== "deny") {
    return {
      verdict: { decision: "deny", reason: "host_error:verdict_invalid", message: "Approval resolution verdict.decision is invalid." },
      resolvedBy: "rejection",
    };
  }
  // 4. outcome/verdict consistency
  if (outcome === "approve" && decision !== "allow") {
    return {
      verdict: { decision: "deny", reason: "host_error:verdict_invalid", message: "Approve resolution must carry an allow verdict." },
      resolvedBy: "rejection",
    };
  }
  if (outcome === "reject" && decision !== "deny") {
    return {
      verdict: { decision: "deny", reason: "host_error:verdict_invalid", message: "Reject resolution must carry a deny verdict." },
      resolvedBy: "rejection",
    };
  }
  if (outcome === "approve") {
    const allow = baseVerdictFields({ ...resolution.verdict, decision: "allow" });
    delete allow.approval;
    delete allow.transform;
    return { verdict: allow, resolvedBy: "approval" };
  }
  return { verdict: baseVerdictFields(liftableVerdict), resolvedBy: "rejection" };
}

function normalizeToolCallArgsForAction(request) {
  const args = request?.tool_call?.args;
  if (!isPlainObject(args)) return null;
  const command = typeof args.command === "string" ? args.command : null;
  if (!command || !command.trim()) return null;
  try {
    return normalizeAction(command, { actor: "agent-hooks" });
  } catch {
    return null;
  }
}

/**
 * Evaluates one Agent Hooks v0.8 `HooksRequest` and returns a `HooksResponse`.
 *
 * @param {object} request
 * @param {{
 *   agent?: string,
 *   cwd?: string,
 *   policy?: object|null,
 *   approvalResolver?: ((approvalRequest: object) => object|Promise<object>)|null,
 *   legacyAsk?: boolean,
 *   warnOnUnsupportedPoints?: boolean,
 *   includeExtensions?: boolean,
 * }} [options]
 * @returns {Promise<{ verdict: object, extensions?: object }>}
 */
export async function evaluateHooksRequest(request, options = {}) {
  const check = validateHooksRequest(request);
  if (!check.valid) {
    // Fail closed: an invalid envelope is denied before any control runs (§6.3).
    return makeResponse(
      { decision: "deny", reason: "host_error:context_invalid", message: check.message },
      options.includeExtensions === false ? null : { opentiara: { adapter: "opentiara", spec: AGENT_HOOKS_SPEC, applied: false } },
    );
  }

  const agent = String(options.agent || "agent-hooks");
  const point = request.interception_point;
  const includeExt = options.includeExtensions !== false;
  const failClosed = (reason, message) =>
    makeResponse(
      { decision: "deny", reason, message },
      includeExt
        ? {
            opentiara: {
              adapter: "opentiara",
              spec: AGENT_HOOKS_SPEC,
              interceptionPoint: point,
              applied: false,
              error: reason,
            },
          }
        : null,
    );

  try {
    return await evaluateHooksRequestInner(request, options, { agent, point, includeExt, failClosed });
  } catch (err) {
    // Never fall through to allow when an unexpected internal error occurs (§6.3 fail-closed).
    return failClosed(
      "host_error:internal_error",
      `OpenTiara adapter failed closed: ${err?.message || "internal error"}`,
    );
  }
}

async function evaluateHooksRequestInner(request, options, { agent, point, includeExt, failClosed }) {
  if (point === "pre_tool_call") {
    const started = performance.now();
    const toolName = request.tool_call.name;
    const args = request.tool_call.args;
    const fw = inspectAgentAction({
      agent,
      toolName,
      toolInput: args,
      cwd: options.cwd || process.cwd(),
      policy: options.policy || null,
    });
    const normalized = normalizeToolCallArgsForAction(request);
    const ext = includeExt
      ? {
          opentiara: {
            adapter: "opentiara",
            spec: AGENT_HOOKS_SPEC,
            interceptionPoint: point,
            ruleId: fw.ruleId || null,
            category: fw.category || null,
            severity: fw.severity || "none",
            latencyMs: fw.latencyMs,
            ...(normalized
              ? {
                  actionStateHash: normalized.stateHash,
                  actionOperation: normalized.operation,
                  reversibility: normalized.reversibility,
                }
              : {}),
          },
        }
      : null;

    if (fw.decision === "allow") {
      return makeResponse({ decision: "allow" }, ext);
    }

    if (fw.decision === "block") {
      return makeResponse(
        {
          decision: "deny",
          reason: `opentiara:${fw.ruleId || "blocked"}`,
          message: fw.reason || "Blocked by the OpenTiara firewall.",
        },
        ext,
      );
    }

    // require_approval (or any non-allow/non-block decision) → human approval seam.
    let verdict;
    if (options.legacyAsk) {
      verdict = {
        decision: "ask",
        reason: `opentiara:${fw.ruleId || "requires_approval"}`,
        message: fw.reason || "Human approval is required.",
      };
    } else {
      verdict = {
        decision: "deny",
        reason: `opentiara:${fw.ruleId || "requires_approval"}`,
        message: fw.reason || "Human approval is required (liftable deny).",
        approval: {},
      };
    }

    if (!options.legacyAsk && typeof options.approvalResolver === "function") {
      let identity;
      try {
        identity = computeContextIdentity(request);
      } catch (err) {
        return failClosed(
          "host_error:context_invalid",
          `Request context cannot be canonicalized for approval: ${err?.message || "invalid context"}`,
        );
      }
      const approvalRequest = {
        context_identity: identity,
        interception_point: point,
        verdict: baseVerdictFields(verdict),
        context: request,
      };
      let resolution;
      try {
        resolution = await options.approvalResolver(approvalRequest);
      } catch (err) {
        return makeResponse(
          {
            decision: "deny",
            reason: "host_error:approval_resolver_failed",
            message: `Approval resolver failed: ${err?.name || "Error"}`,
          },
          ext ? { ...ext, opentiara: { ...ext.opentiara, approval: "resolver_failed" } } : null,
        );
      }
      const applied = applyApprovalResolution(request, verdict, resolution, identity);
      return makeResponse(
        applied.verdict,
        ext ? { ...ext, opentiara: { ...ext.opentiara, resolvedBy: applied.resolvedBy } } : null,
      );
    }

    return makeResponse(verdict, ext);
  }

  if (point === "post_tool_call") {
    // Circular / non-JSON values cannot be a valid wire payload; break cycles before
    // DLP so the sanitizer can traverse every reachable secret and the response stays
    // JSON-serializable.
    const safeOutput = ensureJsonSerializable(request.tool_result.value);
    const scan = inspectToolOutput({
      agent,
      toolName: request.tool_call.name,
      output: safeOutput,
      policy: options.policy || null,
    });
    const ext = includeExt
      ? {
          opentiara: {
            adapter: "opentiara",
            spec: AGENT_HOOKS_SPEC,
            interceptionPoint: point,
            modified: Boolean(scan.modified),
            secretCount: scan.secretCount || 0,
            injectionDetected: Boolean(scan.injectionDetected),
            latencyMs: scan.latencyMs,
          },
        }
      : null;
    if (scan.modified) {
      const reason = scan.secretCount > 0 ? "opentiara:output_dlp" : "opentiara:prompt_injection_quarantine";
      const message =
        scan.secretCount > 0
          ? `Output DLP redacted ${scan.secretCount} secret value(s) before the result reached the model.`
          : "Indirect prompt-injection text was quarantined before the result reached the model.";
      return makeResponse(
        {
          decision: "transform",
          reason,
          message,
          transform: { value: ensureJsonSerializable(scan.sanitizedOutput) },
        },
        ext,
      );
    }
    return makeResponse({ decision: "allow" }, ext);
  }

  // No OpenTiara control primitive at this interception point: allow unchanged.
  const ext = includeExt
    ? {
        opentiara: {
          adapter: "opentiara",
          spec: AGENT_HOOKS_SPEC,
          interceptionPoint: point,
          applied: false,
          note: "no OpenTiara control primitive at this interception point",
        },
      }
    : null;
  const verdict = { decision: "allow" };
  if (options.warnOnUnsupportedPoints) {
    verdict.warnings = [
      {
        reason: "opentiara:point_not_intercepted",
        message: `OpenTiara adapter has no control primitive at ${point}; payload allowed unchanged.`,
      },
    ];
  }
  return makeResponse(verdict, ext);
}

/**
 * Creates a reusable Agent Hooks v0.8 interceptor function.
 * @param {object} [options] Same options as evaluateHooksRequest.
 * @returns {(request: object) => Promise<{ verdict: object, extensions?: object }>}
 */
export function createHooksHandler(options = {}) {
  return function opentiaraHooksInterceptor(request) {
    return evaluateHooksRequest(request, options);
  };
}
