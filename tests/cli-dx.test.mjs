import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  SimulatorNode,
  buildIsolatedChromeArgs,
  findLocalChromeBinary,
} from "../src/nodes/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

test("findLocalChromeBinary resolves OS-specific binaries and respects OPENTIARA_CHROME_BIN", () => {
  const custom = findLocalChromeBinary({
    platform: "linux",
    env: { OPENTIARA_CHROME_BIN: "/opt/custom/chrome" },
    existsSync: (p) => p === "/opt/custom/chrome",
  });
  assert.equal(custom, "/opt/custom/chrome");

  const mac = findLocalChromeBinary({
    platform: "darwin",
    env: {},
    existsSync: (p) => p === "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  });
  assert.equal(mac, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");

  const linux = findLocalChromeBinary({
    platform: "linux",
    env: {},
    existsSync: (p) => p === "/usr/bin/chromium",
  });
  assert.equal(linux, "/usr/bin/chromium");

  const win = findLocalChromeBinary({
    platform: "win32",
    env: { LOCALAPPDATA: "D:\\AppData\\Local" },
    existsSync: (p) => p.endsWith("chrome.exe"),
  });
  assert.ok(win && win.endsWith("chrome.exe"));

  const none = findLocalChromeBinary({
    platform: "linux",
    env: {},
    existsSync: () => false,
  });
  assert.equal(none, null);
});

test("buildIsolatedChromeArgs strictly enforces loopback binding and valid CDP port", () => {
  const args = buildIsolatedChromeArgs({
    port: 9333,
    userDataDir: "/tmp/opentiara-test-profile",
    url: "http://127.0.0.1:7743",
  });
  assert.ok(args.includes("--remote-debugging-address=127.0.0.1"));
  assert.ok(args.includes("--remote-debugging-port=9333"));
  assert.ok(args.includes("--user-data-dir=/tmp/opentiara-test-profile"));
  assert.equal(args[args.length - 1], "http://127.0.0.1:7743");

  assert.throws(() => buildIsolatedChromeArgs({ port: 0 }), /Invalid Chrome CDP port/);
  assert.throws(() => buildIsolatedChromeArgs({ port: 70000 }), /Invalid Chrome CDP port/);
  assert.throws(() => buildIsolatedChromeArgs({ port: 9222, userDataDir: "" }), /userDataDir is required/);
});

test("opentiara doctor --json returns structured diagnostics without leaking secrets or probing Chrome WS", async () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-doctor-home-"));
  let wsUpgrades = 0;
  const mockChrome = http.createServer((req, res) => {
    res.writeHead(404);
    res.end("Not Found");
  });
  mockChrome.on("upgrade", (req, socket) => {
    wsUpgrades += 1;
    socket.destroy();
  });
  await new Promise((resolve) => mockChrome.listen(0, "127.0.0.1", resolve));
  const mockPort = mockChrome.address().port;

  try {
    // Seed a DevToolsActivePort in temp HOME to verify doctor reads it passively with 0 WS upgrades
    const profileDir = path.join(tmpHome, ".opentiara-chrome-profile");
    fs.mkdirSync(profileDir, { recursive: true });
    fs.writeFileSync(
      path.join(profileDir, "DevToolsActivePort"),
      `${mockPort}\n/devtools/browser/passive-check\n`,
      "utf8",
    );

    const res = spawnSync(
      process.execPath,
      [CLI_PATH, "doctor", "--cdp-url", "http://127.0.0.1:19228", "--json"],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          HOME: tmpHome,
          XDG_CONFIG_HOME: tmpHome,
          NODE_TEST_CONTEXT: "",
          OPENTIARA_RUNTIME_PATH: path.join(tmpHome, "nonexistent-runtime.json"),
        },
      },
    );
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    const pkgVersion = JSON.parse(
      fs.readFileSync(path.resolve(path.dirname(CLI_PATH), "../package.json"), "utf8"),
    ).version;
    assert.equal(report.ok, true);
    assert.equal(report.openTiaraVersion, pkgVersion);
    assert.equal(typeof report.cdp.connected, "boolean");
    assert.equal(report.devToolsActivePort.found, true);
    assert.equal(report.devToolsActivePort.port, mockPort);
    assert.equal(report.devToolsActivePort.passiveOnly, true);
    assert.equal(wsUpgrades, 0);
    assert.equal(typeof report.tunnels.cloudflared, "boolean");
    assert.equal(typeof report.tunnels.tailscale, "boolean");
    assert.equal(report.runningHub.running, false);
    assert.equal("token" in report.runningHub, false);
    assert.ok(Array.isArray(report.recommendations));
  } finally {
    await new Promise((resolve) => mockChrome.close(resolve));
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("SimulatorNode renders and handles clicks for passkey_turnstile scene", async () => {
  const sim = new SimulatorNode();
  const svgUri = sim.renderViewportDataUri({
    scene: "passkey_turnstile",
    status: "TAKEOVER",
    stepTitle: "Complete Turnstile / Passkey",
  });
  assert.ok(svgUri.startsWith("data:image/svg+xml;base64,"));
  const decoded = Buffer.from(svgUri.slice("data:image/svg+xml;base64,".length), "base64").toString("utf8");
  assert.ok(decoded.includes("Turnstile"));
  assert.ok(decoded.includes("Passkey"));

  const click = await sim.clickAt({ x: 0.25, y: 0.6, scene: "passkey_turnstile" });
  assert.equal(click.clicked, true);
  assert.ok(click.label.includes("Turnstile"));
});

test("opentiara doctor --leak-check --json verifies 0 canary secret bytes across MCP, HTTP, SSE & audit log", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-leak-home-"));
  try {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, "doctor", "--cdp-url", "http://127.0.0.1:19228", "--leak-check", "--json"],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          HOME: tmpHome,
          XDG_CONFIG_HOME: tmpHome,
          NODE_TEST_CONTEXT: "",
          OPENTIARA_RUNTIME_PATH: path.join(tmpHome, "nonexistent-runtime.json"),
        },
      },
    );
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.leakCheck.passed, true);
    assert.equal(report.leakCheck.passwordInjected, true);
    assert.equal(report.leakCheck.otpInjected, true);
    assert.equal(report.leakCheck.passwordLeaked, false);
    assert.equal(report.leakCheck.otpLeaked, false);
    assert.equal(report.leakCheck.leakedBytes, 0);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("opentiara completion generates valid zsh, bash, fish & powershell scripts and rejects unknown shells", () => {
  for (const [shell, expectedSnippet] of [
    ["zsh", "#compdef opentiara"],
    ["bash", "complete -F _opentiara_completions opentiara"],
    ["fish", "complete -c opentiara"],
    ["powershell", "Register-ArgumentCompleter -Native -CommandName opentiara"],
  ]) {
    const res = spawnSync(process.execPath, [CLI_PATH, "completion", shell], { encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.stdout.includes(expectedSnippet), `${shell} completion missing expected header`);
    assert.ok(res.stdout.includes("doctor"));
    assert.ok(res.stdout.includes("native-host"));
    assert.ok(res.stdout.includes(shell === "fish" ? '-l "leak-check"' : "--leak-check"));
    assert.ok(res.stdout.includes(shell === "fish" ? '-l "cdp-proxy-port"' : "--cdp-proxy-port"));
    assert.ok(res.stdout.includes("completion"));

    if (shell === "bash") {
      const bashCheck = spawnSync("bash", ["-n"], { input: res.stdout, encoding: "utf8" });
      if (!bashCheck.error) {
        assert.equal(bashCheck.status, 0, `bash -n failed: ${bashCheck.stderr}`);
      }
    }
  }

  const invalid = spawnSync(process.execPath, [CLI_PATH, "completion", "tcsh"], { encoding: "utf8" });
  assert.notEqual(invalid.status, 0);
  assert.ok(invalid.stderr.includes("Unsupported shell"));
});

test("Windows PowerShell DX: Chrome/Edge binary discovery, spaced userDataDir args & doctor --json", () => {
  // Mixed-case PowerShell env keys (ProgramFiles, ProgramFiles(x86), LocalAppData)
  const edgeWin = findLocalChromeBinary({
    platform: "win32",
    env: {
      ProgramFiles: "C:\\Program Files",
      "ProgramFiles(x86)": "C:\\Program Files (x86)",
      LocalAppData: "D:\\AppData\\Local",
    },
    existsSync: (p) => p === "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  });
  assert.equal(edgeWin, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe");

  const braveWin = findLocalChromeBinary({
    platform: "win32",
    env: { LocalAppData: "D:\\AppData\\Local" },
    existsSync: (p) => p === "D:\\AppData\\Local\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
  });
  assert.equal(braveWin, "D:\\AppData\\Local\\BraveSoftware\\Brave-Browser\\Application\\brave.exe");

  const customWin = findLocalChromeBinary({
    platform: "win32",
    env: { OPENTIARA_CHROME_BIN: "D:\\Custom Apps\\Google Chrome\\chrome.exe" },
    existsSync: (p) => p === "D:\\Custom Apps\\Google Chrome\\chrome.exe",
  });
  assert.equal(customWin, "D:\\Custom Apps\\Google Chrome\\chrome.exe");

  // Windows path with spaces preserves exact unquoted argv elements (safe for shell:false)
  const winArgs = buildIsolatedChromeArgs({
    port: 9333,
    userDataDir: "D:\\Profiles\\Dev User\\.opentiara-chrome-profile",
    url: "http://127.0.0.1:7743",
  });
  assert.ok(winArgs.includes("--remote-debugging-address=127.0.0.1"));
  assert.ok(winArgs.includes("--remote-debugging-port=9333"));
  assert.ok(winArgs.includes("--user-data-dir=D:\\Profiles\\Dev User\\.opentiara-chrome-profile"));
  assert.equal(winArgs[winArgs.length - 1], "http://127.0.0.1:7743");

  // Simulated Windows PowerShell env vars produce valid doctor --json with zero leaked tokens
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-win-doc-"));
  try {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, "doctor", "--cdp-url", "http://127.0.0.1:19238", "--json"],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          HOME: tmpHome,
          USERPROFILE: tmpHome,
          LOCALAPPDATA: path.join(tmpHome, "AppData", "Local"),
          APPDATA: path.join(tmpHome, "AppData", "Roaming"),
          OPENTIARA_RUNTIME_PATH: path.join(tmpHome, "nonexistent-runtime.json"),
        },
      },
    );
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.nodeSupported, true);
    assert.equal(typeof report.cdp.connected, "boolean");
    assert.equal(typeof report.devToolsActivePort.found, "boolean");
    assert.equal(typeof report.tunnels.tailscale, "boolean");
    assert.equal("token" in report.runningHub, false);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});
