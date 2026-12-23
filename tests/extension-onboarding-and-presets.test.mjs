import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import zlib from "node:zlib";
import { generateShellCompletion } from "../src/core/completions.mjs";
import {
  PROXY_PRESETS,
  buildProxyPresetConfig,
  configureAgentMcp,
} from "../src/core/onboarding.mjs";
import {
  CHROMIUM_BROWSERS,
  createNativeHostWrapper,
  getExtensionInstallStatus,
  installNativeMessagingHost,
  resolveBundledExtensionDir,
  resolveNativeMessagingDirs,
} from "../src/nodes/index.mjs";
import {
  packageChromeExtension,
  verifyChromeExtensionSource,
} from "../scripts/package-extension.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");
const VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop";

function parseZipEntries(buf) {
  const entries = new Map();
  let offset = 0;
  while (offset + 30 <= buf.length && buf.readUInt32LE(offset) === 0x04034b50) {
    const method = buf.readUInt16LE(offset + 8);
    const compSize = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    const name = buf.subarray(nameStart, nameStart + nameLen).toString("utf8");
    const compData = buf.subarray(dataStart, dataStart + compSize);
    const rawData = method === 8 ? zlib.inflateRawSync(compData) : compData;
    entries.set(name, rawData);
    offset = dataStart + compSize;
  }
  return entries;
}

test("#113: createNativeHostWrapper & installNativeMessagingHost create 0700 wrapper + 0600 multi-browser manifests", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-ext-install-"));
  const stateDir = path.join(tmpDir, "state");
  const homeDir = path.join(tmpDir, "home");

  try {
    // Simulate Chrome + Brave installed on macOS
    const braveParent = path.join(homeDir, "Library", "Application Support", "BraveSoftware", "Brave-Browser");
    fs.mkdirSync(braveParent, { recursive: true });

    // Dry-run writes nothing
    const dryRes = installNativeMessagingHost({
      extensionId: VALID_EXT_ID,
      stateDir,
      nodePath: "/opt/homebrew/bin/node",
      cliPath: "/opt/opentiara/src/cli.mjs",
      browser: "all",
      platform: "darwin",
      homeDir,
      dryRun: true,
    });
    assert.equal(dryRes.dryRun, true);
    assert.equal(fs.existsSync(dryRes.wrapperPath), false);
    assert.deepEqual(
      dryRes.manifests.map((m) => m.browser),
      ["chrome", "brave"],
    );

    // Real install writes executable 0700 wrapper + 0600 manifests
    const realRes = installNativeMessagingHost({
      extensionId: VALID_EXT_ID,
      stateDir,
      nodePath: "/opt/homebrew/bin/node",
      cliPath: "/opt/opentiara/src/cli.mjs",
      browser: "all",
      platform: "darwin",
      homeDir,
      dryRun: false,
    });
    assert.equal(fs.existsSync(realRes.wrapperPath), true);
    const wrapperMode = fs.statSync(realRes.wrapperPath).mode & 0o777;
    assert.equal(wrapperMode, 0o700);
    const wrapperText = fs.readFileSync(realRes.wrapperPath, "utf8");
    assert.match(wrapperText, /^#!\/bin\/sh\nexec '\/opt\/homebrew\/bin\/node' '\/opt\/opentiara\/src\/cli\.mjs' native-host "\$@"/);

    for (const m of realRes.manifests) {
      assert.equal(fs.existsSync(m.manifestPath), true);
      const mode = fs.statSync(m.manifestPath).mode & 0o777;
      assert.equal(mode, 0o600);
      const parsed = JSON.parse(fs.readFileSync(m.manifestPath, "utf8"));
      assert.equal(parsed.path, realRes.wrapperPath);
      assert.deepEqual(parsed.allowed_origins, [`chrome-extension://${VALID_EXT_ID}/`]);
    }

    // Status reflects installed wrapper and manifests
    const status = getExtensionInstallStatus({ stateDir, platform: "darwin", homeDir });
    assert.equal(status.bundledReady, true);
    assert.equal(status.wrapperInstalled, true);
    assert.deepEqual(
      status.installedManifests.map((m) => m.browser),
      ["chrome", "brave"],
    );

    // Windows wrapper + registry hint
    const winRes = installNativeMessagingHost({
      extensionId: VALID_EXT_ID,
      stateDir: path.join(tmpDir, "win-state"),
      nodePath: "C:\\Program Files\\nodejs\\node.exe",
      cliPath: "C:\\opentiara\\src\\cli.mjs",
      browser: "chrome",
      platform: "win32",
      homeDir: path.join(tmpDir, "win-home"),
      dryRun: true,
    });
    assert.ok(winRes.wrapperPath.endsWith("opentiara-native-host.cmd"));
    assert.equal(winRes.windowsRegistryHints.length, 1);
    assert.match(winRes.windowsRegistryHints[0], /HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\dev\.opentiara\.host/);

    // Invalid extension ID & unknown browser fail closed
    assert.throws(
      () => installNativeMessagingHost({ extensionId: "not-valid", cliPath: CLI_PATH }),
      (err) => err.code === "INVALID_EXTENSION_ID",
    );
    assert.throws(
      () => resolveNativeMessagingDirs({ browser: "netscape" }),
      (err) => err.code === "INVALID_BROWSER",
    );
    assert.throws(
      () => createNativeHostWrapper({ nodePath: "/bin/node\nrm -rf /", cliPath: CLI_PATH, dryRun: true }),
      (err) => err.code === "INVALID_HOST_PATH",
    );
    assert.ok(CHROMIUM_BROWSERS.includes("brave"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("#113: scripts/package-extension.mjs creates deterministic valid ZIP and enforces MV3 invariants", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-ext-zip-"));
  try {
    const out1 = path.join(tmpDir, "ext-1.zip");
    const out2 = path.join(tmpDir, "ext-2.zip");
    const res1 = packageChromeExtension({ outPath: out1 });
    const res2 = packageChromeExtension({ outPath: out2 });

    const buf1 = fs.readFileSync(out1);
    const buf2 = fs.readFileSync(out2);
    // Deterministic reproducible build: identical bytes on repeated runs
    assert.equal(Buffer.compare(buf1, buf2), 0);
    assert.equal(res1.bytes, buf1.length);
    assert.equal(res2.bytes, buf2.length);
    assert.deepEqual(res1.files, ["manifest.json", "background.js", "README.md"]);

    const entries = parseZipEntries(buf1);
    const bundledDir = resolveBundledExtensionDir();
    for (const file of ["manifest.json", "background.js", "README.md"]) {
      assert.equal(
        Buffer.compare(entries.get(file), fs.readFileSync(path.join(bundledDir, file))),
        0,
        `${file} inside ZIP must match source byte-for-byte`,
      );
    }

    // Tampered permissions fail invariant check
    const badDir = path.join(tmpDir, "bad-ext");
    fs.mkdirSync(badDir, { recursive: true });
    fs.writeFileSync(
      path.join(badDir, "manifest.json"),
      JSON.stringify({ manifest_version: 3, permissions: ["activeTab", "<all_urls>"] }),
    );
    fs.writeFileSync(path.join(badDir, "background.js"), "DOM_ORIGIN_MISMATCH new URL(activeTab.url).origin");
    assert.throws(() => verifyChromeExtensionSource(badDir), /MV3 permission invariant violated/);

    // console.log in background.js fails invariant check
    fs.writeFileSync(
      path.join(badDir, "manifest.json"),
      JSON.stringify({ manifest_version: 3, permissions: ["activeTab", "nativeMessaging", "scripting"] }),
    );
    fs.writeFileSync(
      path.join(badDir, "background.js"),
      "console.log('leak'); DOM_ORIGIN_MISMATCH new URL(activeTab.url).origin",
    );
    assert.throws(() => verifyChromeExtensionSource(badDir), /console\.log/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("#113: PROXY_PRESETS & configureAgentMcp wire opentiara + proxy-wrapped browser MCP across JSON, VS Code, TOML & CLI", () => {
  assert.ok(PROXY_PRESETS.playwright);
  assert.ok(PROXY_PRESETS["chrome-devtools"]);
  assert.ok(PROXY_PRESETS["playwright-raw"]);

  const pwPreset = buildProxyPresetConfig("playwright", {
    cdpProxyPort: 9225,
    bridgeElicitation: "always",
  });
  assert.equal(pwPreset.serverName, "playwright");
  assert.deepEqual(pwPreset.opentiaraEntry.args, [
    "-y",
    "opentiara",
    "mcp",
    "--auto-connect",
    "--cdp-proxy-port",
    "9225",
  ]);
  assert.deepEqual(pwPreset.proxyEntry.args, [
    "-y",
    "opentiara",
    "proxy",
    "--bridge-elicitation",
    "always",
    "--",
    "npx",
    "-y",
    "@playwright/mcp@latest",
    "--cdp-endpoint",
    "http://127.0.0.1:9225",
  ]);

  assert.throws(() => buildProxyPresetConfig("unknown-preset"), (err) => err.code === "INVALID_PROXY_PRESET");
  assert.throws(() => buildProxyPresetConfig("playwright", { cdpProxyPort: 80 }), (err) => err.code === "INVALID_CDP_PROXY_PORT");

  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-presets-"));
  try {
    // 1. Cursor JSON config
    const curRes = configureAgentMcp("cursor", {
      homeDir: tmpHome,
      platform: "darwin",
      proxyPreset: "playwright",
      cdpProxyPort: 9223,
    });
    assert.equal(curRes.updated, true);
    assert.deepEqual(curRes.servers, ["opentiara", "playwright"]);
    const cursorJson = JSON.parse(fs.readFileSync(curRes.configPath, "utf8"));
    assert.ok(cursorJson.mcpServers.opentiara.args.includes("--cdp-proxy-port"));
    assert.ok(cursorJson.mcpServers.playwright.args.includes("proxy"));

    // Idempotent second run
    const curAgain = configureAgentMcp("cursor", {
      homeDir: tmpHome,
      platform: "darwin",
      proxyPreset: "playwright",
      cdpProxyPort: 9223,
    });
    assert.equal(curAgain.updated, false);
    assert.equal(curAgain.alreadyConfigured, true);

    // 2. VS Code config (`servers` + `type: "stdio"`)
    const vsRes = configureAgentMcp("vscode", {
      homeDir: tmpHome,
      platform: "darwin",
      proxyPreset: "chrome-devtools",
    });
    const vsJson = JSON.parse(fs.readFileSync(vsRes.configPath, "utf8"));
    assert.equal(vsJson.servers["chrome-devtools"].type, "stdio");
    assert.ok(vsJson.servers["chrome-devtools"].args.includes("chrome-devtools-mcp@latest"));

    // 3. Codex TOML config
    const codexRes = configureAgentMcp("codex", {
      homeDir: tmpHome,
      platform: "darwin",
      proxyPreset: "playwright-raw",
    });
    const toml = fs.readFileSync(codexRes.configPath, "utf8");
    assert.ok(toml.includes("[mcp_servers.opentiara]"));
    assert.ok(toml.includes("[mcp_servers.playwright]"));
    assert.ok(!toml.includes("--cdp-proxy-port"));

    // 4. Claude Code CLI path
    const cliCalls = [];
    const claudeRes = configureAgentMcp("claude-code", {
      homeDir: tmpHome,
      proxyPreset: "playwright",
      spawnSyncFn: (bin, args) => {
        cliCalls.push([bin, args]);
        return { status: 0 };
      },
    });
    assert.equal(claudeRes.viaCli, true);
    assert.equal(cliCalls.filter(([bin, args]) => bin === "claude" && args[0] === "mcp").length, 2);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("#113: CLI extension path/status/install --dry-run, connect --list-presets & completions work end-to-end", async () => {
  const pathOut = await execFileAsync(process.execPath, [CLI_PATH, "extension", "path", "--json"]);
  const pathJson = JSON.parse(pathOut.stdout);
  assert.equal(pathJson.ready, true);
  assert.ok(pathJson.extensionDir.endsWith(path.join("extensions", "chrome")));

  const statusOut = await execFileAsync(process.execPath, [CLI_PATH, "extension", "status", "--json"]);
  const statusJson = JSON.parse(statusOut.stdout);
  assert.equal(statusJson.bundledReady, true);
  assert.ok(typeof statusJson.wrapperPath === "string");

  const dryOut = await execFileAsync(process.execPath, [
    CLI_PATH,
    "extension",
    "install",
    "--extension-id",
    VALID_EXT_ID,
    "--dry-run",
    "--json",
  ]);
  const dryJson = JSON.parse(dryOut.stdout);
  assert.equal(dryJson.dryRun, true);
  assert.equal(dryJson.extensionId, VALID_EXT_ID);
  assert.equal(dryJson.manifests.length, 1);

  const presetsOut = await execFileAsync(process.execPath, [CLI_PATH, "connect", "--list-presets"]);
  assert.match(presetsOut.stdout, /playwright/);
  assert.match(presetsOut.stdout, /chrome-devtools/);
  assert.match(presetsOut.stdout, /playwright-raw/);

  const zsh = generateShellCompletion("zsh");
  assert.ok(zsh.includes("--list-presets"));
  assert.ok(zsh.includes("--proxy"));
  assert.ok(zsh.includes("install"));
});
