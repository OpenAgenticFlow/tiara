/** `opentiara yolo` — run any AI agent inside an OS-kernel Safe YOLO sandbox. */
import { spawnSync } from "node:child_process";
import { buildYoloInvocation, detectSandboxBackend, runYoloSelfTest } from "../../sandbox/yolo.mjs";

export function buildCloakEnv(hubUrl = "http://127.0.0.1:7742") {
  const base = String(hubUrl).replace(/\/+$/, "");
  return {
    ANTHROPIC_BASE_URL: `${base}/llm/anthropic`,
    OPENAI_BASE_URL: `${base}/llm/openai`,
    GOOGLE_GEMINI_BASE_URL: `${base}/llm/gemini`,
  };
}

function collectAllowPaths(opts) {
  const raw = opts["allow-path"];
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : [raw];
  return items.flatMap((v) => String(v).split(",")).map((s) => s.trim()).filter(Boolean);
}

export function cmdYolo(rawArgv = [], opts = {}) {
  if (opts["self-test"]) {
    const result = runYoloSelfTest();
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.skipped) {
      console.log(`Skipped Safe YOLO self-test: ${result.reason}`);
    } else if (result.ok) {
      console.log(`✓ Safe YOLO OS-kernel sandbox self-test PASSED (${result.backend}, ${result.checks.length} checks, 0 canary bytes leaked)`);
      for (const c of result.checks) {
        console.log(`  ✓ ${c.id}`);
      }
    } else {
      console.error(`✖ Safe YOLO self-test FAILED (${result.backend}): ${result.error || "policy check failed"}`);
      for (const c of result.checks || []) {
        console.error(`  ${c.pass ? "✓" : "✖"} ${c.id} ${JSON.stringify(c.detail)}`);
      }
    }
    if (!result.ok) process.exit(1);
    return;
  }

  const ddIdx = rawArgv.indexOf("--");
  const command = ddIdx >= 0 ? rawArgv.slice(ddIdx + 1) : opts._.slice(1);
  const networkMode = opts["loopback-only"] ? "loopback" : opts.offline ? "offline" : "allow";
  const allowPaths = collectAllowPaths(opts);
  const allowDotenv = Boolean(opts["allow-dotenv"]);
  const cloak = Boolean(opts.cloak);
  const hubUrl = String(opts["hub-url"] || "http://127.0.0.1:7742");
  const backend = detectSandboxBackend();

  if (opts["dry-run"] || command.length === 0) {
    const inv = buildYoloInvocation({
      workspaceDir: process.cwd(),
      allowPaths,
      allowDotenv,
      networkMode,
      command: command.length > 0 ? command : ["claude", "--dangerously-skip-permissions"],
    });
    const payload = {
      ok: inv.backend !== "unsupported",
      backend: inv.backend,
      networkMode,
      allowDotenv,
      allowPaths,
      cloakEnv: cloak ? buildCloakEnv(hubUrl) : null,
      binary: inv.binary,
      command: command.length > 0 ? command : ["claude", "--dangerously-skip-permissions"],
      profile: inv.profile,
    };
    if (opts.json) {
      console.log(JSON.stringify(payload, null, 2));
      return;
    }
    console.log(`OpenTiara Safe YOLO Sandbox (${backend})`);
    console.log(`  Network:  ${networkMode}`);
    console.log(`  Dotenv:   ${allowDotenv ? "ALLOWED (--allow-dotenv)" : "DENIED (templates allowed)"}`);
    if (cloak) {
      console.log(`  Cloak:    enabled → ${hubUrl}/llm/*`);
    }
    if (inv.profile) {
      console.log("\n" + inv.profile);
    } else if (inv.backend === "bubblewrap") {
      console.log(`  Command:  ${inv.binary} ${inv.args.join(" ")}`);
    } else {
      console.log("  Install bubblewrap (`bwrap`) on Linux or run on macOS (Seatbelt built in).");
    }
    if (command.length === 0 && !opts["dry-run"]) {
      console.log("\nUsage: opentiara yolo [--cloak] [--loopback-only] [--allow-dotenv] [--dry-run] [--self-test] -- <cmd> [args...]");
    }
    return;
  }

  const inv = buildYoloInvocation({
    workspaceDir: process.cwd(),
    allowPaths,
    allowDotenv,
    networkMode,
    command,
  });
  if (inv.backend === "unsupported") {
    throw new Error(
      `No OS-kernel sandbox backend available on ${process.platform}. macOS uses built-in sandbox-exec; Linux requires bubblewrap (bwrap).`,
    );
  }

  const childEnv = {
    ...process.env,
    OPENTIARA_YOLO_SANDBOX: inv.backend,
    ...(cloak ? buildCloakEnv(hubUrl) : {}),
  };

  const res = spawnSync(inv.binary, inv.args, {
    stdio: "inherit",
    env: childEnv,
    shell: false,
  });
  process.exit(res.status ?? 1);
}
