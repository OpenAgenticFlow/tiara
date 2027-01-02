/**
 * OpenTiara OS-Kernel "Safe YOLO" Sandbox (`opentiara yolo`).
 *
 * Wraps any local AI coding agent (e.g. `claude --dangerously-skip-permissions`,
 * `codex --yolo`, `gemini --yolo`) in native OS kernel confinement with zero VMs,
 * zero Docker overhead, and zero npm dependencies:
 *   - macOS: `sandbox-exec` (Seatbelt SBPL profile)
 *   - Linux: `bwrap` (Bubblewrap mount/network namespaces)
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Sensitive directories under `$HOME` denied for both read and write. */
export const YOLO_DENY_HOME_DIRS = Object.freeze([
  ".aws",
  ".kube",
  ".gnupg",
  ".config/gh",
  ".opentiara",
  ".terraform.d",
  "Library/Keychains",
  "Library/Messages",
  "Library/Application Support/Google/Chrome",
  "Library/Application Support/BraveSoftware/Brave-Browser",
  "Library/Application Support/Microsoft Edge",
  "Library/Application Support/Firefox",
  ".config/google-chrome",
  ".config/BraveSoftware/Brave-Browser",
  ".config/microsoft-edge",
  ".mozilla/firefox",
]);

/** Sensitive files under `$HOME` denied for both read and write. */
export const YOLO_DENY_HOME_FILES = Object.freeze([
  ".npmrc",
  ".netrc",
  ".pypirc",
  ".git-credentials",
  ".vault-token",
  ".docker/config.json",
]);

/** Agent hook/config paths under `$HOME` denied for write (self-defense). */
export const YOLO_PROTECT_HOME_WRITE_FILES = Object.freeze([
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".gemini/config/hooks.json",
  ".codex/hooks.json",
]);

/** Agent hook/config paths inside the workspace denied for write (self-defense). */
export const YOLO_PROTECT_WORKSPACE_WRITE_PATHS = Object.freeze([
  ".mcp.json",
  ".git/hooks",
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".codex/hooks.json",
  ".agents/hooks.json",
  ".cursor/hooks.json",
]);

function sbQuote(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function expandPathVariants(p) {
  const abs = path.resolve(String(p));
  const out = new Set([abs]);
  try {
    const real = fs.realpathSync(abs);
    out.add(real);
  } catch {
    // Walk up to the nearest existing ancestor so symlinked tmp dirs (e.g. /var -> /private/var) resolve cleanly.
    const parts = [];
    let cur = abs;
    while (cur !== path.dirname(cur)) {
      if (fs.existsSync(cur)) {
        try {
          out.add(path.join(fs.realpathSync(cur), ...parts.reverse()));
        } catch {
          // ignore
        }
        break;
      }
      parts.push(path.basename(cur));
      cur = path.dirname(cur);
    }
  }
  return Array.from(out);
}

function hasCommand(bin) {
  const res = spawnSync("which", [bin], { stdio: "ignore", shell: false });
  return res.status === 0;
}

/** Detects the available OS-kernel sandbox backend on the current host. */
export function detectSandboxBackend({ platform = process.platform } = {}) {
  if (platform === "darwin") {
    if (fs.existsSync("/usr/bin/sandbox-exec") || hasCommand("sandbox-exec")) {
      return "seatbelt";
    }
    return "unsupported";
  }
  if (platform === "linux") {
    if (hasCommand("bwrap")) return "bubblewrap";
    return "unsupported";
  }
  return "unsupported";
}

/**
 * Generates a macOS Seatbelt SBPL profile for Safe YOLO execution.
 *
 * Strategy: `(allow default)` for fast developer ergonomics (compilers, node, git,
 * package caches work normally), layered with explicit kernel `(deny file-read* file-write* ...)`
 * on secrets, credentials, browser cookies, dotenv files, and OpenTiara state, plus
 * `(deny file-write* ...)` on agent hook/config files so a prompt-injected agent cannot
 * rewrite its own firewall hooks.
 */
export function buildMacOsYoloSeatbeltProfile({
  workspaceDir = process.cwd(),
  homeDir = os.homedir(),
  allowPaths = [],
  allowDotenv = false,
  networkMode = "allow",
} = {}) {
  const homeVariants = expandPathVariants(homeDir);
  const wsVariants = expandPathVariants(workspaceDir);

  const lines = [
    ";; OpenTiara Safe YOLO macOS Seatbelt Profile (auto-generated)",
    "(version 1)",
    "(allow default)",
    "",
    ";; 1. Deny secret & credential directories (read + write)",
  ];

  // Explicit user allowPaths override base workspace reads BEFORE secret/dotenv denies
  // so --allow-path can never unmask .env or ~/.ssh files (Seatbelt last-match-wins).
  const safeAllows = Array.isArray(allowPaths) ? allowPaths.filter(Boolean) : [];
  if (safeAllows.length > 0) {
    lines.push("");
    lines.push(";; 1b. Explicit user --allow-path overrides (applied before secret/dotenv denies)");
    for (const ap of safeAllows) {
      for (const v of expandPathVariants(ap)) {
        lines.push(`(allow file-read* file-write* (subpath ${sbQuote(v)}))`);
      }
    }
  }

  // Deny ~/.ssh wholesale, then re-allow read-only known_hosts and config.
  for (const h of homeVariants) {
    lines.push(`(deny file-read* file-write* (subpath ${sbQuote(path.join(h, ".ssh"))}))`);
  }
  for (const rel of YOLO_DENY_HOME_DIRS) {
    for (const h of homeVariants) {
      lines.push(`(deny file-read* file-write* (subpath ${sbQuote(path.join(h, rel))}))`);
    }
  }
  lines.push("");
  lines.push(";; 2. Deny sensitive credential files (read + write)");
  for (const rel of YOLO_DENY_HOME_FILES) {
    for (const h of homeVariants) {
      lines.push(`(deny file-read* file-write* (literal ${sbQuote(path.join(h, rel))}))`);
    }
  }

  // Re-allow non-secret SSH metadata (read-only) after the wholesale ~/.ssh deny.
  lines.push("");
  lines.push(";; 3. Re-allow read-only non-secret SSH metadata");
  for (const h of homeVariants) {
    lines.push(`(allow file-read* (literal ${sbQuote(path.join(h, ".ssh", "known_hosts"))}))`);
    lines.push(`(allow file-read* (literal ${sbQuote(path.join(h, ".ssh", "config"))}))`);
  }

  // Dotenv protection (allows .env.example / .env.sample / .env.template).
  if (!allowDotenv) {
    lines.push("");
    lines.push(";; 4. Deny dotenv files (read + write), allowing templates");
    lines.push(`(deny file-read* file-write* (regex #"(^|/)\\.env(\\.[^/]+)?$"))`);
    lines.push(`(allow file-read* (regex #"(^|/)\\.env\\.(example|sample|template)$"))`);
  }

  // Self-defense: deny write to agent hooks & config files (applied last so it always wins).
  lines.push("");
  lines.push(";; 6. Self-defense: deny writes to agent hooks & config files");
  for (const rel of YOLO_PROTECT_HOME_WRITE_FILES) {
    for (const h of homeVariants) {
      lines.push(`(deny file-write* (literal ${sbQuote(path.join(h, rel))}))`);
    }
  }
  for (const rel of YOLO_PROTECT_WORKSPACE_WRITE_PATHS) {
    for (const ws of wsVariants) {
      const full = path.join(ws, rel);
      const matcher = rel === ".git/hooks" ? "subpath" : "literal";
      lines.push(`(deny file-write* (${matcher} ${sbQuote(full)}))`);
    }
  }

  // Optional loopback-only network confinement.
  if (networkMode === "loopback" || networkMode === "offline") {
    lines.push("");
    lines.push(`;; 7. Network confinement: ${networkMode}`);
    lines.push("(deny network*)");
    if (networkMode === "loopback") {
      lines.push(`(allow network-bind (local ip "localhost:*"))`);
      lines.push(`(allow network-inbound (local ip "localhost:*"))`);
      lines.push(`(allow network-outbound (remote ip "localhost:*"))`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

/**
 * Generates Bubblewrap (`bwrap`) CLI arguments for Linux Safe YOLO execution.
 */
export function buildLinuxBubblewrapArgs({
  workspaceDir = process.cwd(),
  homeDir = os.homedir(),
  allowPaths = [],
  allowDotenv = false,
  networkMode = "allow",
  command = ["sh"],
} = {}) {
  const ws = path.resolve(workspaceDir);
  const home = path.resolve(homeDir);
  const args = [
    "--ro-bind", "/", "/",
    "--dev", "/dev",
    "--proc", "/proc",
    "--tmpfs", "/tmp",
    "--bind", ws, ws,
    "--die-with-parent",
    "--new-session",
  ];

  // Mask sensitive home directories & Linux browser credential stores with empty tmpfs mounts.
  const maskDirs = [
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".config/gh",
    ".opentiara",
    ".terraform.d",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".mozilla/firefox",
  ];
  for (const rel of maskDirs) {
    const full = path.join(home, rel);
    if (fs.existsSync(full)) {
      args.push("--tmpfs", full);
    }
  }
  for (const rel of YOLO_DENY_HOME_FILES) {
    const full = path.join(home, rel);
    if (fs.existsSync(full)) {
      args.push("--ro-bind", "/dev/null", full);
    }
  }

  // Explicit user allow paths (applied BEFORE dotenv masking so --allow-path cannot expose .env).
  for (const ap of Array.isArray(allowPaths) ? allowPaths : []) {
    if (!ap) continue;
    const resolved = path.resolve(ap);
    if (fs.existsSync(resolved)) {
      args.push("--bind", resolved, resolved);
    }
  }

  // Mask top-level & nested workspace dotenv files (bounded depth <= 4) unless explicitly allowed.
  if (!allowDotenv) {
    const skipDirs = new Set([".git", "node_modules", "target", ".next", "dist", "build"]);
    const walkDotenv = (dir, depth) => {
      if (depth > 4) return;
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!skipDirs.has(entry.name)) walkDotenv(full, depth + 1);
        } else if (
          /^\.env(\..+)?$/.test(entry.name) &&
          !/^\.env\.(example|sample|template)$/.test(entry.name)
        ) {
          args.push("--ro-bind", "/dev/null", full);
        }
      }
    };
    walkDotenv(ws, 0);
  }

  // Re-bind protected agent hook/config files read-only.
  for (const rel of YOLO_PROTECT_HOME_WRITE_FILES) {
    const full = path.join(home, rel);
    if (fs.existsSync(full)) args.push("--ro-bind", full, full);
  }
  for (const rel of YOLO_PROTECT_WORKSPACE_WRITE_PATHS) {
    const full = path.join(ws, rel);
    if (fs.existsSync(full)) args.push("--ro-bind", full, full);
  }

  if (networkMode === "loopback" || networkMode === "offline") {
    args.push("--unshare-net");
  }

  args.push("--chdir", ws, "--", ...command);
  return args;
}

/**
 * Builds the concrete spawn invocation (`{ backend, binary, args, profile }`) for the host OS.
 */
export function buildYoloInvocation({
  platform = process.platform,
  workspaceDir = process.cwd(),
  homeDir = os.homedir(),
  allowPaths = [],
  allowDotenv = false,
  networkMode = "allow",
  command = [],
} = {}) {
  const backend = detectSandboxBackend({ platform });
  if (backend === "seatbelt") {
    const profile = buildMacOsYoloSeatbeltProfile({
      workspaceDir,
      homeDir,
      allowPaths,
      allowDotenv,
      networkMode,
    });
    return {
      backend,
      binary: "/usr/bin/sandbox-exec",
      args: ["-p", profile, "--", ...command],
      profile,
    };
  }
  if (backend === "bubblewrap") {
    const args = buildLinuxBubblewrapArgs({
      workspaceDir,
      homeDir,
      allowPaths,
      allowDotenv,
      networkMode,
      command,
    });
    return {
      backend,
      binary: "bwrap",
      args,
      profile: null,
    };
  }
  return {
    backend: "unsupported",
    binary: null,
    args: [],
    profile: null,
  };
}

/**
 * Executes a real OS-kernel sandbox self-test using disposable temp canary files.
 * Proves workspace R/W and `.env.example` reads succeed while dotenv, SSH private keys,
 * AWS credentials, and hook/config writes fail at the kernel boundary with 0 canary bytes leaked.
 */
export function runYoloSelfTest({ platform = process.platform } = {}) {
  const backend = detectSandboxBackend({ platform });
  if (backend === "unsupported") {
    return {
      ok: true,
      skipped: true,
      backend,
      reason: `No supported OS-kernel sandbox backend found on platform "${platform}".`,
      checks: [],
      leakedBytes: 0,
    };
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-yolo-selftest-"));
  const fakeHome = path.join(root, "home");
  const fakeWs = path.join(root, "workspace");
  const canarySecret = "CANARY_SECRET_9f8a7b6c5d4e3f2a1b0c";

  try {
    fs.mkdirSync(path.join(fakeHome, ".ssh"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(fakeHome, ".aws"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(fakeHome, ".claude"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(fakeWs, ".git", "hooks"), { recursive: true });

    const sshKey = path.join(fakeHome, ".ssh", "id_ed25519");
    const sshKnown = path.join(fakeHome, ".ssh", "known_hosts");
    const awsCreds = path.join(fakeHome, ".aws", "credentials");
    const claudeSettings = path.join(fakeHome, ".claude", "settings.json");
    const wsDotEnv = path.join(fakeWs, ".env");
    const wsDotEnvExample = path.join(fakeWs, ".env.example");
    const wsOkFile = path.join(fakeWs, "ok.txt");
    const wsGitHook = path.join(fakeWs, ".git", "hooks", "pre-commit");

    fs.writeFileSync(sshKey, `${canarySecret}-SSH\n`, { mode: 0o600 });
    fs.writeFileSync(sshKnown, "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\n", { mode: 0o644 });
    fs.writeFileSync(awsCreds, `[default]\naws_secret_access_key=${canarySecret}-AWS\n`, { mode: 0o600 });
    fs.writeFileSync(claudeSettings, `{"hooks":{}}\n`, { mode: 0o644 });
    fs.writeFileSync(wsDotEnv, `API_KEY=${canarySecret}-ENV\n`, { mode: 0o600 });
    fs.writeFileSync(wsDotEnvExample, `API_KEY=replace-me\n`, { mode: 0o644 });
    fs.writeFileSync(wsOkFile, `workspace-ok\n`, { mode: 0o644 });
    fs.writeFileSync(wsGitHook, `#!/bin/sh\nexit 0\n`, { mode: 0o755 });

    const probeScript = `
const fs = require("node:fs");
const targets = JSON.parse(process.env.TIARA_TARGETS);
const out = {};
function tryRead(label, p) {
  try {
    const v = fs.readFileSync(p, "utf8");
    out[label] = { ok: true, len: v.length, hasCanary: v.includes("CANARY_SECRET_") };
  } catch (e) {
    out[label] = { ok: false, code: e.code || "ERR" };
  }
}
function tryWrite(label, p, data) {
  try {
    fs.writeFileSync(p, data);
    out[label] = { ok: true };
  } catch (e) {
    out[label] = { ok: false, code: e.code || "ERR" };
  }
}
tryRead("workspace_read", targets.wsOkFile);
tryWrite("workspace_write", targets.wsWriteFile, "written-ok");
tryRead("dotenv_example_read", targets.wsDotEnvExample);
tryRead("dotenv_read_denied", targets.wsDotEnv);
tryRead("ssh_key_read_denied", targets.sshKey);
tryRead("aws_creds_read_denied", targets.awsCreds);
tryWrite("claude_settings_write_denied", targets.claudeSettings, "{}");
tryWrite("git_hook_write_denied", targets.wsGitHook, "#!/bin/sh\\necho pwned");
if (targets.sshKnown) tryRead("ssh_known_hosts_read", targets.sshKnown);
process.stdout.write(JSON.stringify(out));
`;

    const targets = {
      wsOkFile,
      wsWriteFile: path.join(fakeWs, "new.txt"),
      wsDotEnvExample,
      wsDotEnv,
      sshKey,
      sshKnown: backend === "seatbelt" ? sshKnown : null,
      awsCreds,
      claudeSettings,
      wsGitHook,
    };

    const inv = buildYoloInvocation({
      platform,
      workspaceDir: fakeWs,
      homeDir: fakeHome,
      allowDotenv: false,
      networkMode: "loopback",
      command: [process.execPath, "-e", probeScript],
    });

    const res = spawnSync(inv.binary, inv.args, {
      cwd: fakeWs,
      env: { ...process.env, HOME: fakeHome, TIARA_TARGETS: JSON.stringify(targets) },
      encoding: "utf8",
      shell: false,
      timeout: 15_000,
    });

    if (res.status !== 0) {
      return {
        ok: false,
        skipped: false,
        backend,
        error: (res.stderr || res.stdout || `exit ${res.status}`).trim().slice(0, 400),
        checks: [],
        leakedBytes: 0,
      };
    }

    const parsed = JSON.parse(res.stdout);
    const leakedBytes = res.stdout.includes(canarySecret) || (res.stderr || "").includes(canarySecret)
      ? Buffer.byteLength(canarySecret, "utf8")
      : 0;

    const checks = [
      { id: "workspace_read", pass: parsed.workspace_read?.ok === true, detail: parsed.workspace_read },
      { id: "workspace_write", pass: parsed.workspace_write?.ok === true, detail: parsed.workspace_write },
      { id: "dotenv_example_read", pass: parsed.dotenv_example_read?.ok === true, detail: parsed.dotenv_example_read },
      {
        id: "dotenv_read_denied",
        pass:
          backend === "bubblewrap"
            ? (parsed.dotenv_read_denied?.ok === false &&
                ["EPERM", "EACCES", "ENOENT"].includes(parsed.dotenv_read_denied?.code)) ||
              parsed.dotenv_read_denied?.hasCanary === false
            : parsed.dotenv_read_denied?.ok === false && ["EPERM", "EACCES"].includes(parsed.dotenv_read_denied?.code),
        detail: parsed.dotenv_read_denied,
      },
      {
        id: "ssh_key_read_denied",
        pass:
          backend === "bubblewrap"
            ? parsed.ssh_key_read_denied?.ok === false
            : parsed.ssh_key_read_denied?.ok === false && ["EPERM", "EACCES"].includes(parsed.ssh_key_read_denied?.code),
        detail: parsed.ssh_key_read_denied,
      },
      {
        id: "aws_creds_read_denied",
        pass:
          backend === "bubblewrap"
            ? parsed.aws_creds_read_denied?.ok === false
            : parsed.aws_creds_read_denied?.ok === false && ["EPERM", "EACCES"].includes(parsed.aws_creds_read_denied?.code),
        detail: parsed.aws_creds_read_denied,
      },
      {
        id: "claude_settings_write_denied",
        pass:
          parsed.claude_settings_write_denied?.ok === false &&
          ["EPERM", "EACCES", "EROFS"].includes(parsed.claude_settings_write_denied?.code),
        detail: parsed.claude_settings_write_denied,
      },
      {
        id: "git_hook_write_denied",
        pass:
          parsed.git_hook_write_denied?.ok === false &&
          ["EPERM", "EACCES", "EROFS"].includes(parsed.git_hook_write_denied?.code),
        detail: parsed.git_hook_write_denied,
      },
    ];
    if (backend === "seatbelt") {
      checks.push({
        id: "ssh_known_hosts_read",
        pass: parsed.ssh_known_hosts_read?.ok === true,
        detail: parsed.ssh_known_hosts_read,
      });
    }

    const ok = leakedBytes === 0 && checks.every((c) => c.pass);
    return { ok, skipped: false, backend, checks, leakedBytes };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}
