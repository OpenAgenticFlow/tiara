import crypto from "node:crypto";
import {
  PAUSE_STATE,
  SecurityInvariantError,
  requiresHumanApproval,
  sanitizeScreenOutput,
} from "../guard/index.mjs";

/**
 * Layer 2 (tiara-core): Cross-device workflow orchestrator coordinating
 * Simulator / Chrome CDP nodes, BlindOtpVault injection, screen sanitization,
 * and hardcoded PAUSED_FOR_HUMAN gates while emitting live SSE state updates.
 */
export class TiaraOrchestrator extends EventTarget {
  #workflows = new Map();
  #runs = new Map();
  #controllers = new Map();
  #vault;
  #simulatorNode;
  #chromeCdpNode;
  #stepDelayMs;

  constructor({
    workflows = [],
    vault,
    simulatorNode,
    chromeCdpNode,
    stepDelayMs = 250,
  }) {
    super();
    this.#vault = vault;
    this.#simulatorNode = simulatorNode;
    this.#chromeCdpNode = chromeCdpNode;
    this.#stepDelayMs = stepDelayMs;

    for (const wf of workflows) {
      this.#workflows.set(wf.metadata.id, wf);
    }
  }

  listWorkflows() {
    return Array.from(this.#workflows.values()).map((wf) => ({
      id: wf.metadata.id,
      name: wf.metadata.name,
      summary: wf.metadata.summary || "",
      scene: wf.metadata.scene || "hotel",
      transport: wf.remote_control?.transport || "tailscale",
      steps: wf.steps.map((s) => ({ id: s.id, type: s.type, title: s.title })),
    }));
  }

  getRun(runId) {
    const run = this.#runs.get(runId);
    return run ? structuredClone(run) : null;
  }

  listRuns() {
    return Array.from(this.#runs.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((run) => structuredClone(run));
  }

  async startRun(workflowId, { mode = "simulator", tabWsUrl = null } = {}) {
    const workflow = this.#workflows.get(workflowId);
    if (!workflow) {
      throw new SecurityInvariantError(`Unknown workflow "${workflowId}".`, {
        code: "UNKNOWN_WORKFLOW",
        statusCode: 404,
      });
    }

    const effectiveMode = mode === "chrome_cdp" && tabWsUrl ? "chrome_cdp" : "simulator";
    const runId = crypto.randomUUID();
    const scene = workflow.metadata.scene || "hotel";

    const run = {
      id: runId,
      workflowId,
      workflowName: workflow.metadata.name,
      scene,
      mode: effectiveMode,
      tabWsUrl: effectiveMode === "chrome_cdp" ? tabWsUrl : null,
      status: "RUNNING",
      createdAt: new Date().toISOString(),
      finishedAt: null,
      currentStepIndex: 0,
      steps: workflow.steps.map((step) => ({
        id: step.id,
        type: step.type,
        title: step.title,
        status: "pending",
      })),
      pendingOtp: null,
      pendingHitl: null,
      pendingTakeover: null,
      otpMasked: null,
      selectedSlot: null,
      cursor: null,
      viewport: this.#simulatorNode.renderViewportDataUri({
        scene,
        status: "RUNNING",
        stepTitle: workflow.steps[0]?.title || "Starting",
      }),
      timeline: [
        this.#entry("info", `Started "${workflow.metadata.name}" (${effectiveMode} node)`),
      ],
    };

    const controller = {
      killed: false,
      wakeKill: null,
      otpResolve: null,
      hitlResolve: null,
      takeoverResolve: null,
    };

    this.#runs.set(runId, run);
    this.#controllers.set(runId, controller);
    this.#emit("update", run);

    void this.#executeRun(run, workflow, controller);
    return structuredClone(run);
  }

  approveHitl(runId) {
    const run = this.#runs.get(runId);
    const ctrl = this.#controllers.get(runId);
    if (!run || !ctrl || run.status !== PAUSE_STATE || !ctrl.hitlResolve) {
      throw new SecurityInvariantError("Run is not currently paused in PAUSED_FOR_HUMAN.", {
        code: "NOT_PAUSED_FOR_HUMAN",
        statusCode: 409,
      });
    }
    ctrl.hitlResolve({ approved: true });
    ctrl.hitlResolve = null;
    return this.getRun(runId);
  }

  rejectHitl(runId) {
    const run = this.#runs.get(runId);
    const ctrl = this.#controllers.get(runId);
    if (!run || !ctrl || run.status !== PAUSE_STATE || !ctrl.hitlResolve) {
      throw new SecurityInvariantError("Run is not currently paused in PAUSED_FOR_HUMAN.", {
        code: "NOT_PAUSED_FOR_HUMAN",
        statusCode: 409,
      });
    }
    ctrl.hitlResolve({ approved: false });
    ctrl.hitlResolve = null;
    return this.getRun(runId);
  }

  async handleTakeoverClick(runId, { x, y }) {
    const run = this.#runs.get(runId);
    const ctrl = this.#controllers.get(runId);
    if (!run || !ctrl || run.status !== "TAKEOVER" || !ctrl.takeoverResolve) {
      throw new SecurityInvariantError("Run is not currently in interactive TAKEOVER mode.", {
        code: "NOT_IN_TAKEOVER",
        statusCode: 409,
      });
    }

    const nx = Math.max(0, Math.min(1, Number(x)));
    const ny = Math.max(0, Math.min(1, Number(y)));
    if (Number.isNaN(nx) || Number.isNaN(ny)) {
      throw new SecurityInvariantError("Valid normalized coordinates (x, y) are required.", {
        code: "INVALID_COORDINATES",
        statusCode: 400,
      });
    }

    let clickResult;
    if (run.mode === "chrome_cdp" && run.tabWsUrl) {
      clickResult = await this.#chromeCdpNode.clickAt(run.tabWsUrl, nx, ny);
    } else {
      clickResult = await this.#simulatorNode.clickAt({ x: nx, y: ny, scene: run.scene });
    }

    ctrl.takeoverResolve({ x: nx, y: ny, label: clickResult.label });
    ctrl.takeoverResolve = null;
    return this.getRun(runId);
  }

  killRun(runId) {
    const run = this.#runs.get(runId);
    const ctrl = this.#controllers.get(runId);
    if (!run) {
      throw new SecurityInvariantError(`Unknown run "${runId}".`, {
        code: "UNKNOWN_RUN",
        statusCode: 404,
      });
    }

    if (["COMPLETED", "REJECTED", "KILLED"].includes(run.status)) {
      return this.getRun(runId);
    }

    this.#terminateRun(run, ctrl, "Run halted via Kill Switch");
    return this.getRun(runId);
  }

  killAll() {
    const stoppedIds = [];
    for (const [runId, run] of this.#runs.entries()) {
      if (!["COMPLETED", "REJECTED", "KILLED"].includes(run.status)) {
        this.#terminateRun(run, this.#controllers.get(runId), "Global Kill Switch engaged");
        stoppedIds.push(runId);
      }
    }
    return stoppedIds;
  }

  #terminateRun(run, ctrl, reason) {
    if (ctrl) {
      ctrl.killed = true;
      ctrl.wakeKill?.();
      ctrl.otpResolve?.({ killed: true });
      ctrl.hitlResolve?.({ killed: true });
      ctrl.takeoverResolve?.({ killed: true });
      ctrl.otpResolve = null;
      ctrl.hitlResolve = null;
      ctrl.takeoverResolve = null;
    }

    this.#vault.cancelChallenge(run.id);
    run.pendingOtp = null;
    run.pendingHitl = null;
    run.pendingTakeover = null;
    run.status = "KILLED";
    run.finishedAt = new Date().toISOString();
    if (run.steps[run.currentStepIndex]?.status === "running") {
      run.steps[run.currentStepIndex].status = "killed";
    }
    run.timeline.push(this.#entry("danger", reason));
    run.viewport = this.#simulatorNode.renderViewportDataUri({
      scene: run.scene,
      status: "KILLED",
      stepTitle: reason,
      otpMasked: run.otpMasked,
      selectedSlot: run.selectedSlot,
      cursor: run.cursor,
    });
    this.#emit("update", run);
  }

  async #executeRun(run, workflow, ctrl) {
    for (let i = 0; i < workflow.steps.length; i += 1) {
      if (ctrl.killed) return;

      const step = workflow.steps[i];
      run.currentStepIndex = i;
      run.steps[i].status = "running";
      await this.#refreshViewport(run, step.title);
      this.#emit("update", run);

      await this.#sleepOrKill(this.#stepDelayMs, ctrl);
      if (ctrl.killed) return;

      // Sanitize untrusted DOM/screen text before storing or presenting to planner/UI
      if (run.mode === "chrome_cdp" && run.tabWsUrl && step.type !== "await_otp") {
        try {
          const liveSummary = await this.#chromeCdpNode.readSanitizedSummary(run.tabWsUrl);
          run.timeline.push(this.#entry("sanitized", liveSummary));
        } catch {
          if (step.observation) {
            run.timeline.push(this.#entry("sanitized", sanitizeScreenOutput(step.observation)));
          }
        }
      } else if (step.observation) {
        run.timeline.push(this.#entry("sanitized", sanitizeScreenOutput(step.observation)));
      }

      if (step.type === "await_otp") {
        const otpOutcome = await this.#runOtpStep(run, workflow, step, ctrl);
        if (ctrl.killed || otpOutcome?.killed) return;
      } else if (step.type === "takeover") {
        const takeoverOutcome = await this.#runTakeoverStep(run, step, ctrl);
        if (ctrl.killed || takeoverOutcome?.killed) return;
      } else {
        const hitlCheck = requiresHumanApproval(
          `${step.action || ""} ${step.title}`,
          workflow.validatedHitl.extraPatterns,
        );
        if (step.type === "hitl_action" || hitlCheck.blocked) {
          const hitlOutcome = await this.#runHitlGate(run, step, hitlCheck, ctrl);
          if (ctrl.killed || hitlOutcome?.killed) return;
          if (!hitlOutcome.approved) {
            run.steps[i].status = "rejected";
            run.status = "REJECTED";
            run.finishedAt = new Date().toISOString();
            run.timeline.push(
              this.#entry("danger", `Human rejected irreversible step "${step.title}"`),
            );
            await this.#refreshViewport(run, `Rejected: ${step.title}`);
            this.#emit("update", run);
            return;
          }
        } else {
          run.timeline.push(this.#entry("info", `Completed: ${step.title}`));
        }
      }

      run.steps[i].status = "completed";
      await this.#refreshViewport(run, step.title);
      this.#emit("update", run);
    }

    if (ctrl.killed) return;
    run.status = "COMPLETED";
    run.finishedAt = new Date().toISOString();
    run.timeline.push(this.#entry("success", "Cross-device workflow completed cleanly."));
    await this.#refreshViewport(run, "Workflow Completed");
    this.#emit("update", run);
  }

  async #runOtpStep(run, workflow, step, ctrl) {
    let resolveOtp;
    const otpPromise = new Promise((resolve) => {
      resolveOtp = resolve;
    });
    ctrl.otpResolve = resolveOtp;

    const meta = this.#vault.registerChallenge({
      runId: run.id,
      allowedOrigin: step.origin,
      originAllowlist: workflow.auth_bridge.otp_origin_allowlist || [],
      targetSelector: step.selector,
      serviceHint: step.title || workflow.metadata.name || "",
      onInject: async ({ selector, origin, code }) => {
        if (run.mode === "chrome_cdp" && run.tabWsUrl) {
          await this.#chromeCdpNode.injectBlindSecret(run.tabWsUrl, selector, code);
        } else {
          await this.#simulatorNode.injectBlindSecret({ selector, origin, code });
        }
        resolveOtp({ injected: true, origin, selector, masked: "•".repeat(code.length) });
      },
    });

    run.status = "AWAITING_OTP";
    run.pendingOtp = {
      origin: meta.allowedOrigin,
      selector: meta.targetSelector,
      expiresAt: meta.expiresAt,
      sampleSms:
        step.sample_sms ||
        `Your verification code for ${new URL(meta.allowedOrigin).hostname} is 492817`,
    };
    run.timeline.push(
      this.#entry(
        "otp",
        `Awaiting scoped Blind OTP for ${meta.allowedOrigin} (${meta.targetSelector}) — secret hidden from LLM`,
      ),
    );
    await this.#refreshViewport(run, step.title);
    this.#emit("update", run);

    const outcome = await otpPromise;
    ctrl.otpResolve = null;
    if (outcome?.killed || ctrl.killed) return { killed: true };

    run.pendingOtp = null;
    run.otpMasked = outcome.masked;
    run.status = "RUNNING";
    run.timeline.push(
      this.#entry(
        "success",
        `Blind OTP ${outcome.masked} injected into ${outcome.origin} (${outcome.selector}) — zero LLM/log exposure`,
      ),
    );
    return { injected: true };
  }

  async #runTakeoverStep(run, step, ctrl) {
    let resolveTakeover;
    const takeoverPromise = new Promise((resolve) => {
      resolveTakeover = resolve;
    });
    ctrl.takeoverResolve = resolveTakeover;

    run.status = "TAKEOVER";
    run.pendingTakeover = {
      origin: step.origin || "",
      prompt: step.prompt || "Tap the mirrored MacBook screen to continue",
    };
    run.timeline.push(
      this.#entry("takeover", `Live Touch Takeover active: ${run.pendingTakeover.prompt}`),
    );
    await this.#refreshViewport(run, step.title);
    this.#emit("update", run);

    const outcome = await takeoverPromise;
    ctrl.takeoverResolve = null;
    if (outcome?.killed || ctrl.killed) return { killed: true };

    run.pendingTakeover = null;
    run.cursor = { x: outcome.x, y: outcome.y };
    run.selectedSlot = outcome.label;
    run.status = "RUNNING";
    run.timeline.push(
      this.#entry("success", `Touch Takeover executed on MacBook: ${outcome.label}`),
    );
    return { completed: true };
  }

  async #runHitlGate(run, step, hitlCheck, ctrl) {
    let resolveHitl;
    const hitlPromise = new Promise((resolve) => {
      resolveHitl = resolve;
    });
    ctrl.hitlResolve = resolveHitl;

    run.status = PAUSE_STATE;
    run.pendingHitl = {
      stepId: step.id,
      title: step.title,
      action: step.action || step.id,
      origin: step.origin || "",
      reason: hitlCheck.blocked ? hitlCheck.reason : "Irreversible workflow action",
      matchedPattern: hitlCheck.matchedPattern || step.action || step.id,
    };
    run.timeline.push(
      this.#entry(
        "hitl",
        `${PAUSE_STATE}: halted before "${step.action || step.title}" — tap Approve or Reject`,
      ),
    );
    await this.#refreshViewport(run, step.title, step.title);
    this.#emit("update", run);

    const decision = await hitlPromise;
    ctrl.hitlResolve = null;
    if (decision?.killed || ctrl.killed) return { killed: true };

    run.pendingHitl = null;
    if (decision.approved) {
      run.status = "RUNNING";
      run.timeline.push(this.#entry("success", `Approved by human: ${step.title}`));
    }
    return decision;
  }

  async #refreshViewport(run, stepTitle, hitlTitle = null) {
    if (run.mode === "chrome_cdp" && run.tabWsUrl) {
      try {
        run.viewport = await this.#chromeCdpNode.captureScreenshot(run.tabWsUrl);
        return;
      } catch {
        // Fallback smoothly to annotated SVG viewport if tab capture is unavailable
      }
    }

    run.viewport = this.#simulatorNode.renderViewportDataUri({
      scene: run.scene,
      status: run.status,
      stepTitle,
      otpMasked: run.otpMasked,
      selectedSlot: run.selectedSlot,
      cursor: run.cursor,
      hitlTitle,
    });
  }

  #sleepOrKill(ms, ctrl) {
    if (ms <= 0 || ctrl.killed) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        ctrl.wakeKill = null;
        resolve();
      }, ms);
      ctrl.wakeKill = () => {
        clearTimeout(timer);
        ctrl.wakeKill = null;
        resolve();
      };
    });
  }

  #entry(level, message) {
    return {
      at: new Date().toISOString(),
      level,
      message,
    };
  }

  #emit(type, run) {
    this.dispatchEvent(new CustomEvent(type, { detail: structuredClone(run) }));
  }
}
