/** Live demo commands: `opentiara watch` and `opentiara demo`. */
import fs from "node:fs";
import http from "node:http";
import { printRedTeamBenchmark, runFirewallDemo, runSafeOnboardingDemo } from "../../firewall/demo.mjs";
import { runFirewallWatch } from "../../firewall/watch.mjs";
import { DEFAULT_RUNTIME_PATH } from "../shared.mjs";

export async function cmdWatch(opts) {
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  );
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || process.env.OPENTIARA_TOKEN || runtime?.token || "",
  );
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  try {
    await runFirewallWatch({
      hubUrl,
      token,
      color: !opts["no-color"] && Boolean(process.stdout.isTTY),
      signal: controller.signal,
    });
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}


export async function cmdDemo(opts) {
  const target = String(opts._[1] || "firewall").toLowerCase();
  if (target === "redteam") {
    const report = printRedTeamBenchmark({
      json: Boolean(opts.json),
      color: !opts["no-color"] && Boolean(process.stdout.isTTY),
    });
    if (report.bypasses > 0 || report.falsePositives > 0) {
      process.exit(1);
    }
    return;
  }
  if (target !== "firewall" && target !== "onboarding") {
    throw new Error(`Unknown demo "${target}". Available: firewall | redteam | onboarding`);
  }
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "",
  );
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || process.env.OPENTIARA_TOKEN || runtime?.token || "",
  );
  if (target === "onboarding") {
    await runSafeOnboardingDemo({
      fast: Boolean(opts.fast),
      json: Boolean(opts.json),
      interactive: !opts.fast && Boolean(process.stdin.isTTY && process.stdout.isTTY),
      color: !opts["no-color"] && Boolean(process.stdout.isTTY),
      hubUrl,
      token,
    });
    return;
  }
  await runFirewallDemo({
    fast: Boolean(opts.fast),
    json: Boolean(opts.json),
    color: !opts["no-color"] && Boolean(process.stdout.isTTY),
    hubUrl,
    token,
  });
}

