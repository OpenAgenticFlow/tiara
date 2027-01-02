#!/usr/bin/env node
/**
 * OpenTiara CLI entrypoint.
 *
 * Command implementations live in `./cli/` (shared plumbing, help text, Hub bootstrap)
 * and `./cli/commands/` (one module per command family). This file only wires the
 * argument dispatch in `main()`.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { printHelp } from "./cli/help.mjs";
import { parseArgs } from "./cli/shared.mjs";
import { cmdSetup } from "./cli/commands/setup.mjs";
import { cmdDoctor } from "./cli/commands/doctor.mjs";
import { cmdShield, cmdAllow, cmdScan } from "./cli/commands/shield.mjs";
import { cmdMcp } from "./cli/commands/mcp.mjs";
import { cmdAudit, cmdReceipt } from "./cli/commands/audit.mjs";
import { cmdExtension, cmdNativeHost } from "./cli/commands/extension.mjs";
import { cmdPolicy } from "./cli/commands/policy.mjs";
import { cmdConnect, cmdService } from "./cli/commands/connect.mjs";
import { cmdOpen, cmdMenubar } from "./cli/commands/open.mjs";
import { cmdWatch, cmdDemo, cmdBenchmark } from "./cli/commands/demo.mjs";
import { createHooksHandler } from "./interop/agent-hooks-adapter.mjs";
import { cmdLock } from "./cli/commands/lock.mjs";
import { cmdYolo } from "./cli/commands/yolo.mjs";
import { cmdCloak } from "./cli/commands/cloak.mjs";
import { cmdScore } from "./cli/commands/score.mjs";
import { cmdValidate, cmdCdpTabs, cmdHarness, cmdCompletion, cmdProxy } from "./cli/commands/utility.mjs";
import { cmdStart } from "./cli/hub.mjs";
import { runUniversalHookCli } from "./firewall/universal-hook.mjs";

export { bootHub } from "./cli/hub.mjs";

async function main() {
  const rawArgv = process.argv.slice(2);
  if (typeof rawArgv[0] === "string" && rawArgv[0].startsWith("chrome-extension://")) {
    await cmdNativeHost({});
    return;
  }
  if (rawArgv[0] === "proxy") {
    if (rawArgv.includes("--help") || rawArgv.includes("-h")) {
      const dd = rawArgv.indexOf("--");
      const helpBeforeDd = dd === -1 || rawArgv.indexOf("--help") < dd || rawArgv.indexOf("-h") < dd;
      if (helpBeforeDd) {
        printHelp();
        return;
      }
    }
    await cmdProxy(rawArgv.slice(1));
    return;
  }
  if (rawArgv[0] === "yolo") {
    const dd = rawArgv.indexOf("--");
    const head = dd === -1 ? rawArgv : rawArgv.slice(0, dd);
    if (head.includes("--help") || head.includes("-h")) {
      printHelp();
      return;
    }
    const yoloOpts = parseArgs(head);
    cmdYolo(rawArgv, yoloOpts);
    return;
  }
  const args = parseArgs(rawArgv);
  if (args.help) {
    printHelp();
    return;
  }

  const isBareTty = rawArgv.length === 0 && Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const command = args._[0] || (isBareTty ? "setup" : "start");
  if (command === "setup" || command === "init") {
    await cmdSetup(args);
  } else if (command === "shield") {
    cmdShield(args);
  } else if (command === "hook") {
    const hookAgent = String(args._[1] || args.agent || "antigravity");
    if (hookAgent === "agent-hooks") {
      const chunks = [];
      for await (const chunk of process.stdin) chunks.push(chunk);
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      const handler = createHooksHandler();
      let request = null;
      try {
        request = raw ? JSON.parse(raw) : null;
      } catch {
        request = null;
      }
      const response = await handler(request);
      process.stdout.write(`${JSON.stringify(response)}\n`);
      return;
    }
    await runUniversalHookCli({
      agent: hookAgent,
      eventHint: String(args.event || "pre"),
    });
  } else if (command === "benchmark") {
    await cmdBenchmark(args);
  } else if (command === "allow") {
    cmdAllow(args);
  } else if (command === "scan") {
    cmdScan(args);
  } else if (command === "lock") {
    cmdLock(args);
  } else if (command === "cloak") {
    cmdCloak(args);
  } else if (command === "score") {
    cmdScore(args);
  } else if (command === "open") {
    await cmdOpen(args);
  } else if (command === "menubar") {
    await cmdMenubar(args);
  } else if (command === "watch") {
    await cmdWatch(args);
  } else if (command === "demo") {
    await cmdDemo(args);
  } else if (command === "connect") {
    await cmdConnect(args);
  } else if (command === "service") {
    await cmdService(args);
  } else if (command === "audit") {
    await cmdAudit(args);
  } else if (command === "gauntlet") {
    await cmdAudit({ ...args, _: ["audit", "security", ...args._.slice(1)] });
  } else if (command === "receipt") {
    await cmdReceipt(args);
  } else if (command === "policy") {
    cmdPolicy(args);
  } else if (command === "extension") {
    await cmdExtension(args);
  } else if (command === "native-host") {
    await cmdNativeHost(args);
  } else if (command === "validate") {
    await cmdValidate();
  } else if (command === "completion" || command === "completions") {
    cmdCompletion(args);
  } else if (command === "cdp-tabs") {
    await cmdCdpTabs(
      String(args["cdp-url"] || "http://127.0.0.1:9222"),
      Boolean(args["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1"),
    );
  } else if (command === "doctor" || command === "cdp-doctor") {
    await cmdDoctor(args);
  } else if (command === "harness") {
    await cmdHarness(args);
  } else if (command === "mcp") {
    await cmdMcp(args);
  } else if (command === "start") {
    await cmdStart(args);
  } else {
    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  }
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  (() => {
    try {
      return fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
    } catch {
      return false;
    }
  })();

if (isDirectExecution) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
