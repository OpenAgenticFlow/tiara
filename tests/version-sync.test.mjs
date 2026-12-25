import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { VERSION_MANIFESTS, verifyVersions } from "../scripts/verify-versions.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// Every release surface that must stay in lockstep with package.json.
const REQUIRED_RELEASE_MANIFESTS = [
  "package.json",
  "server.json",
  ".claude-plugin/plugin.json",
  ".claude-plugin/marketplace.json",
  "extensions/chrome/manifest.json",
  "sdk/python/pyproject.toml",
  "sdk/python/opentiara/__init__.py",
  "tiara-rs/Cargo.toml",
  "tiara-rs/crates/tiara-guard/Cargo.toml",
  "tiara-rs/crates/tiara-firewall/Cargo.toml",
  "tiara-rs/crates/tiara-mcp-proxy/Cargo.toml",
  "tiara-rs/crates/tiara-sandbox/Cargo.toml",
  "tiara-rs/Cargo.lock",
  "tiara-rs/crates/tiara-guard/Cargo.lock",
  "src/cli/commands/mcp.mjs",
  "src/mcp/stdio.mjs",
  "src/tunnel/server.mjs",
  "packaging/homebrew/opentiara.rb",
  "packaging/homebrew/tiara-rs.rb",
  "scripts/generate-homebrew-formula.mjs",
];

function copyManifestsToTemp() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-version-sync-"));
  for (const relPath of VERSION_MANIFESTS) {
    const dest = path.join(tmpDir, relPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(REPO_ROOT, relPath), dest);
  }
  return tmpDir;
}

function mutateTempManifest(tmpDir, relPath, mutate) {
  const target = path.join(tmpDir, relPath);
  const original = fs.readFileSync(target, "utf8");
  const mutated = mutate(original);
  assert.notEqual(mutated, original, `mutation did not change ${relPath}`);
  fs.writeFileSync(target, mutated, "utf8");
}

const DRIFT_CASES = [
  {
    name: "server.json root version",
    file: "server.json",
    mutate: (s) => JSON.stringify({ ...JSON.parse(s), version: "9.9.9" }, null, 2),
  },
  {
    name: "server.json npm package version",
    file: "server.json",
    mutate: (s) => {
      const doc = JSON.parse(s);
      doc.packages[0].version = "9.9.9";
      return JSON.stringify(doc, null, 2);
    },
  },
  {
    name: ".claude-plugin/plugin.json version",
    file: ".claude-plugin/plugin.json",
    mutate: (s) => JSON.stringify({ ...JSON.parse(s), version: "9.9.9" }, null, 2),
  },
  {
    name: ".claude-plugin/marketplace.json plugin version",
    file: ".claude-plugin/marketplace.json",
    mutate: (s) => {
      const doc = JSON.parse(s);
      doc.plugins[0].version = "9.9.9";
      return JSON.stringify(doc, null, 2);
    },
  },
  {
    name: "extensions/chrome/manifest.json version",
    file: "extensions/chrome/manifest.json",
    mutate: (s) => JSON.stringify({ ...JSON.parse(s), version: "9.9.9" }, null, 2),
  },
  {
    name: "tiara-rs/crates/tiara-firewall/Cargo.toml version",
    file: "tiara-rs/crates/tiara-firewall/Cargo.toml",
    mutate: (s) => s.replace(/^version = "[^"]+"/m, 'version = "9.9.9"'),
  },
  {
    name: "sdk/python/pyproject.toml version",
    file: "sdk/python/pyproject.toml",
    mutate: (s) => s.replace(/^version = "[^"]+"/m, 'version = "9.9.9"'),
  },
  {
    name: "sdk/python/opentiara/__init__.py __version__",
    file: "sdk/python/opentiara/__init__.py",
    mutate: (s) => s.replace(/^__version__ = "[^"]+"/m, '__version__ = "9.9.9"'),
  },
  {
    name: "tiara-rs/Cargo.toml [package] version",
    file: "tiara-rs/Cargo.toml",
    mutate: (s) => s.replace(/^version = "[^"]+"/m, 'version = "9.9.9"'),
  },
  {
    name: "tiara-rs/Cargo.toml tiara-guard dependency version",
    file: "tiara-rs/Cargo.toml",
    mutate: (s) =>
      s.replace(/^tiara-guard = \{ version = "[^"]+"/m, 'tiara-guard = { version = "9.9.9"'),
  },
  {
    name: "tiara-rs/crates/tiara-guard/Cargo.toml version",
    file: "tiara-rs/crates/tiara-guard/Cargo.toml",
    mutate: (s) => s.replace(/^version = "[^"]+"/m, 'version = "9.9.9"'),
  },
  {
    name: "tiara-rs/Cargo.lock workspace package version",
    file: "tiara-rs/Cargo.lock",
    mutate: (s) =>
      s.replace(
        /(\[\[package\]\]\nname = "tiara-guard"\nversion = )"[^"]+"/,
        '$1"9.9.9"',
      ),
  },
  {
    name: "src/cli/commands/mcp.mjs serverVersion literal",
    file: "src/cli/commands/mcp.mjs",
    mutate: (s) => s.replace(/serverVersion:\s*"[^"]+"/, 'serverVersion: "9.9.9"'),
  },
  {
    name: "src/mcp/stdio.mjs serverVersion literal",
    file: "src/mcp/stdio.mjs",
    mutate: (s) => s.replace(/serverVersion\s*=\s*"[^"]+"/, 'serverVersion = "9.9.9"'),
  },
  {
    name: "src/tunnel/server.mjs serverVersion literal",
    file: "src/tunnel/server.mjs",
    mutate: (s) => s.replace(/serverVersion:\s*"[^"]+"/, 'serverVersion: "9.9.9"'),
  },
  {
    name: "packaging/homebrew/opentiara.rb version",
    file: "packaging/homebrew/opentiara.rb",
    mutate: (s) => s.replace(/^(\s*version\s+)"[^"]+"/m, '$1"9.9.9"'),
  },
  {
    name: "packaging/homebrew/tiara-rs.rb release tag URL",
    file: "packaging/homebrew/tiara-rs.rb",
    mutate: (s) => s.replace(/archive\/refs\/tags\/v[^"/]+\.tar\.gz/, "archive/refs/tags/v9.9.9.tar.gz"),
  },
  {
    name: "scripts/generate-homebrew-formula.mjs default version fallback",
    file: "scripts/generate-homebrew-formula.mjs",
    mutate: (s) => s.replace(/\bversion\s*\|\|\s*"[^"]+"/, 'version || "9.9.9"'),
  },
];

test("all release manifests, lockfiles, and runtime serverVersion literals are in lockstep with package.json", () => {
  const result = verifyVersions(REPO_ROOT);
  assert.equal(
    result.ok,
    true,
    `Version drift detected (expected ${result.version}):\n${result.errors.join("\n")}`,
  );
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  assert.equal(result.version, pkg.version);

  for (const manifest of REQUIRED_RELEASE_MANIFESTS) {
    assert.ok(result.files.includes(manifest), `${manifest} was not covered by the version check`);
  }
  assert.ok(result.checks.length >= 25, `expected at least 25 version fields, got ${result.checks.length}`);
});

test("verifyVersions fails loudly for drift in any release manifest", () => {
  for (const driftCase of DRIFT_CASES) {
    const tmpDir = copyManifestsToTemp();
    try {
      mutateTempManifest(tmpDir, driftCase.file, driftCase.mutate);
      const result = verifyVersions(tmpDir);
      assert.equal(result.ok, false, `expected drift in ${driftCase.name} to be detected`);
      assert.ok(
        result.errors.some(
          (err) => err.includes(driftCase.file) && err.includes("9.9.9"),
        ),
        `expected error naming ${driftCase.file} and 9.9.9 for ${driftCase.name}, got:\n${result.errors.join("\n")}`,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("verifyVersions reports a missing release manifest as a failure", () => {
  const tmpDir = copyManifestsToTemp();
  try {
    fs.rmSync(path.join(tmpDir, "extensions/chrome/manifest.json"));
    const result = verifyVersions(tmpDir);
    assert.equal(result.ok, false);
    assert.ok(
      result.errors.some((err) => err.startsWith("extensions/chrome/manifest.json:")),
      `expected missing manifest error, got:\n${result.errors.join("\n")}`,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
