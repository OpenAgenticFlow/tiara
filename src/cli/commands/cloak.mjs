/** `opentiara cloak` — Zero-Cert Local LLM Cloak Proxy helpers (`env`, `status`, `test`). */
import {
  CLOAK_UPSTREAMS,
  CloakVault,
  cloakText,
  createStreamingRehydrator,
} from "../../firewall/cloak-proxy.mjs";
import { parseSinceWindow, readPrivacyEvents, resolvePrivacyLogPath } from "../../firewall/privacy.mjs";
import { buildCloakEnv } from "./yolo.mjs";

function formatShellExports(envMap, shell = "zsh") {
  const s = String(shell || "zsh").toLowerCase();
  const entries = Object.entries(envMap);
  if (s === "fish") {
    return entries.map(([k, v]) => `set -gx ${k} "${v}"`).join("\n");
  }
  if (s === "pwsh" || s === "powershell") {
    return entries.map(([k, v]) => `$env:${k} = "${v}"`).join("\n");
  }
  return entries.map(([k, v]) => `export ${k}="${v}"`).join("\n");
}

export function cmdCloak(opts = {}) {
  const action = String(opts._[1] || "env").toLowerCase();
  const hubUrl = String(opts["hub-url"] || "http://127.0.0.1:7742").replace(/\/+$/, "");
  const envMap = buildCloakEnv(hubUrl);

  if (action === "env") {
    if (opts.json) {
      console.log(JSON.stringify({ hubUrl, env: envMap, upstreams: CLOAK_UPSTREAMS }, null, 2));
      return;
    }
    console.log(formatShellExports(envMap, opts.shell || "zsh"));
    return;
  }

  if (action === "status") {
    let cloaked24h = 0;
    let matches24h = 0;
    try {
      const win = parseSinceWindow("24h");
      const evs = readPrivacyEvents({ logPath: resolvePrivacyLogPath(), since: win.since, limit: 2000 });
      for (const e of evs) {
        if (e.kind === "llm_cloak" && e.action === "cloaked") {
          cloaked24h += 1;
          matches24h += Number(e.piiCount) || 0;
        }
      }
    } catch {
      // ignore unreadable log
    }
    const payload = {
      ok: true,
      hubUrl,
      endpoints: envMap,
      upstreams: CLOAK_UPSTREAMS,
      last24h: { cloakedRequests: cloaked24h, cloakedMatches: matches24h },
    };
    if (opts.json) {
      console.log(JSON.stringify(payload, null, 2));
      return;
    }
    console.log(`OpenTiara Zero-Cert LLM Cloak Proxy (${hubUrl}):`);
    for (const [k, v] of Object.entries(envMap)) {
      console.log(`  ${k}=${v}`);
    }
    console.log(`  Last 24h: ${cloaked24h} cloaked request(s), ${matches24h} masked item(s)`);
    console.log(`\nEnable in current shell:\n  eval "$(opentiara cloak env)"`);
    return;
  }

  if (action === "test") {
    const vault = new CloakVault();
    const fakeKey = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx";
    const fakeEmail = "alice.dev@corp-internal.io";
    const sample = `Please check key ${fakeKey} for ${fakeEmail}`;
    const masked = cloakText(sample, vault);
    const leaked = masked.cloakedText.includes(fakeKey) || masked.cloakedText.includes(fakeEmail);

    // Split across chunk boundary inside placeholder token to prove streaming rehydration.
    const rehydrator = createStreamingRehydrator(vault);
    const mid = Math.floor(masked.cloakedText.length / 2);
    const partA = rehydrator.push(masked.cloakedText.slice(0, mid));
    const partB = rehydrator.push(masked.cloakedText.slice(mid));
    const rest = rehydrator.flush();
    const restored = partA + partB + rest;
    const ok = !leaked && masked.replacements === 2 && restored === sample;
    vault.clear();

    const result = {
      ok,
      replacements: masked.replacements,
      leakedRawBytes: leaked ? 1 : 0,
      streamingRoundTripExact: restored === sample,
      vaultAfterClear: vault.size(),
    };
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (ok) {
      console.log("✓ LLM Cloak round-trip PASSED (2 items masked, 0 raw bytes leaked, split-chunk streaming rehydration exact, vault cleared)");
    } else {
      console.error(`✖ LLM Cloak round-trip FAILED: ${JSON.stringify(result)}`);
    }
    if (!ok) process.exit(1);
    return;
  }

  throw new Error(`Unknown cloak action "${action}". Use: env | status | test`);
}
