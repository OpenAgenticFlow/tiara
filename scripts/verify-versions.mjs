#!/usr/bin/env node
/**
 * Lockstep version verification for OpenTiara release manifests.
 *
 * `package.json` is the single source of truth. Every release manifest, lockfile
 * workspace entry, runtime serverVersion literal, and Homebrew formula shipped
 * from this repository must carry the exact same semver string. Run directly
 * (`node scripts/verify-versions.mjs`), via `npm run validate`, or via the
 * `tests/version-sync.test.mjs` regression suite.
 *
 * Deterministic and offline: uses only Node.js built-ins, no network and no
 * external dependencies.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Every file whose version-bearing fields are checked. */
export const VERSION_MANIFESTS = [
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

function readText(rootDir, relPath) {
  return fs.readFileSync(path.join(rootDir, relPath), "utf8");
}

function readJson(rootDir, relPath) {
  return JSON.parse(readText(rootDir, relPath));
}

function requireString(value, source, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`missing or non-string ${field}`);
  }
  return value.trim();
}

function matchAllRequired(text, regex, source, label, { exact = null } = {}) {
  const values = [...text.matchAll(regex)].map((m) => m[1]);
  if (values.length === 0) {
    throw new Error(`could not locate ${label}`);
  }
  if (exact !== null && values.length !== exact) {
    throw new Error(`expected ${exact} ${label} occurrence(s), found ${values.length}`);
  }
  return values.map((actual, index) => ({
    field: values.length > 1 ? `${label}[${index}]` : label,
    actual,
  }));
}

/** Extract the raw lines of a TOML `[section]` body. */
function tomlSection(text, section, source) {
  const lines = text.split(/\r?\n/);
  const headerRe = /^\s*\[\s*([A-Za-z0-9_.-]+)\s*\]\s*(?:#.*)?$/;
  const start = lines.findIndex((line) => {
    const m = line.match(headerRe);
    return m !== null && m[1] === section;
  });
  if (start === -1) {
    throw new Error(`could not locate [${section}] section`);
  }
  const body = [];
  for (let i = start + 1; i < lines.length; i += 1) {
    if (headerRe.test(lines[i]) || /^\s*\[\[/.test(lines[i])) break;
    body.push(lines[i]);
  }
  return body.join("\n");
}

function tomlSectionVersion(text, section, source) {
  const body = tomlSection(text, section, source);
  const values = [...body.matchAll(/^\s*version\s*=\s*"([^"]+)"/gm)].map((m) => m[1]);
  if (values.length !== 1) {
    throw new Error(`expected exactly one version field in [${section}], found ${values.length}`);
  }
  return values[0];
}

/** Version of a named package block inside a Cargo.lock. */
function cargoLockPackageVersion(text, packageName) {
  const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    if (nameMatch && nameMatch[1] === packageName) {
      const versionMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
      if (!versionMatch) {
        throw new Error(`package "${packageName}" has no version in Cargo.lock`);
      }
      return versionMatch[1];
    }
  }
  throw new Error(`could not locate package "${packageName}" in Cargo.lock`);
}

/**
 * Collect every version-bearing field at `rootDir` and compare it against
 * `package.json`'s `version`. Returns structured results; never throws for
 * manifest drift (only unexpected filesystem errors propagate).
 */
export function verifyVersions(rootDir = REPO_ROOT) {
  const checks = [];
  const errors = [];

  const collect = (file, fn) => {
    try {
      const entries = fn();
      for (const entry of entries) {
        checks.push({ file, field: entry.field, actual: entry.actual });
      }
    } catch (err) {
      errors.push(`${file}: ${err.message}`);
    }
  };

  let expected = null;
  try {
    const pkg = readJson(rootDir, "package.json");
    expected = requireString(pkg.version, "package.json", "version");
    if (!SEMVER_RE.test(expected)) {
      errors.push(`package.json [version] "${expected}" is not a valid semver string`);
    }
  } catch (err) {
    errors.push(`package.json: ${err.message}`);
    return { ok: false, version: null, files: [], checks: [], errors };
  }

  collect("package.json", () => {
    const pkg = readJson(rootDir, "package.json");
    const values = [requireString(pkg.version, "package.json", "version")];
    if (typeof pkg.mcpName !== "string" || pkg.mcpName.trim() === "") {
      throw new Error("missing mcpName");
    }
    if (pkg.name !== "opentiara") throw new Error(`expected package name "opentiara", got "${pkg.name}"`);
    return values.map((actual) => ({ field: "version", actual }));
  });

  collect("server.json", () => {
    const srv = readJson(rootDir, "server.json");
    const out = [{ field: "version", actual: requireString(srv.version, "server.json", "version") }];
    if (!Array.isArray(srv.packages) || srv.packages.length === 0) {
      throw new Error("missing packages array");
    }
    srv.packages.forEach((pkg, i) => {
      const label = `packages[${i}] (${pkg?.identifier ?? "unknown"}).version`;
      out.push({ field: label, actual: requireString(pkg?.version, "server.json", label) });
    });
    return out;
  });

  collect(".claude-plugin/plugin.json", () => {
    const plugin = readJson(rootDir, ".claude-plugin/plugin.json");
    return [{ field: "version", actual: requireString(plugin.version, "plugin.json", "version") }];
  });

  collect(".claude-plugin/marketplace.json", () => {
    const market = readJson(rootDir, ".claude-plugin/marketplace.json");
    const out = [
      {
        field: "metadata.version",
        actual: requireString(market?.metadata?.version, "marketplace.json", "metadata.version"),
      },
    ];
    if (!Array.isArray(market.plugins) || market.plugins.length === 0) {
      throw new Error("missing plugins array");
    }
    market.plugins.forEach((plugin, i) => {
      out.push({
        field: `plugins[${i}].version`,
        actual: requireString(plugin?.version, "marketplace.json", `plugins[${i}].version`),
      });
    });
    return out;
  });

  collect("extensions/chrome/manifest.json", () => {
    const manifest = readJson(rootDir, "extensions/chrome/manifest.json");
    return [{ field: "version", actual: requireString(manifest.version, "manifest.json", "version") }];
  });

  collect("sdk/python/pyproject.toml", () => {
    const text = readText(rootDir, "sdk/python/pyproject.toml");
    return [{ field: "[project] version", actual: tomlSectionVersion(text, "project", "pyproject.toml") }];
  });

  collect("sdk/python/opentiara/__init__.py", () => {
    const text = readText(rootDir, "sdk/python/opentiara/__init__.py");
    const matches = matchAllRequired(
      text,
      /^__version__\s*=\s*"([^"]+)"/gm,
      "__init__.py",
      "__version__",
      { exact: 1 },
    );
    return matches.map((m) => ({ field: "__version__", actual: m.actual }));
  });

  collect("tiara-rs/Cargo.toml", () => {
    const text = readText(rootDir, "tiara-rs/Cargo.toml");
    const out = [
      {
        field: "[package] version",
        actual: tomlSectionVersion(text, "package", "tiara-rs/Cargo.toml"),
      },
    ];
    for (const dep of ["tiara-guard", "tiara-firewall", "tiara-mcp-proxy", "tiara-sandbox"]) {
      const re = new RegExp(`^${dep}\\s*=\\s*\\{[^}\\n]*\\bversion\\s*=\\s*"([^"]+)"`, "gm");
      const depMatches = matchAllRequired(
        text,
        re,
        "tiara-rs/Cargo.toml",
        `${dep} dependency version`,
        { exact: 1 },
      );
      out.push({ field: `[dependencies] ${dep}.version`, actual: depMatches[0].actual });
    }
    return out;
  });

  collect("tiara-rs/crates/tiara-guard/Cargo.toml", () => {
    const text = readText(rootDir, "tiara-rs/crates/tiara-guard/Cargo.toml");
    return [
      {
        field: "[package] version",
        actual: tomlSectionVersion(text, "package", "tiara-rs/crates/tiara-guard/Cargo.toml"),
      },
    ];
  });

  for (const [crateName, depName] of [
    ["tiara-firewall", "tiara-guard"],
    ["tiara-mcp-proxy", "tiara-firewall"],
    ["tiara-sandbox", "tiara-firewall"],
  ]) {
    const rel = `tiara-rs/crates/${crateName}/Cargo.toml`;
    collect(rel, () => {
      const text = readText(rootDir, rel);
      const re = new RegExp(`^${depName}\\s*=\\s*\\{[^}\\n]*\\bversion\\s*=\\s*"([^"]+)"`, "gm");
      const depMatches = matchAllRequired(text, re, rel, `${depName} dependency version`, { exact: 1 });
      return [
        { field: "[package] version", actual: tomlSectionVersion(text, "package", rel) },
        { field: `[dependencies] ${depName}.version`, actual: depMatches[0].actual },
      ];
    });
  }

  collect("tiara-rs/Cargo.lock", () => {
    const text = readText(rootDir, "tiara-rs/Cargo.lock");
    return [
      { field: 'package "tiara-rs" version', actual: cargoLockPackageVersion(text, "tiara-rs") },
      { field: 'package "tiara-guard" version', actual: cargoLockPackageVersion(text, "tiara-guard") },
      { field: 'package "tiara-firewall" version', actual: cargoLockPackageVersion(text, "tiara-firewall") },
      { field: 'package "tiara-mcp-proxy" version', actual: cargoLockPackageVersion(text, "tiara-mcp-proxy") },
      { field: 'package "tiara-sandbox" version', actual: cargoLockPackageVersion(text, "tiara-sandbox") },
    ];
  });

  collect("tiara-rs/crates/tiara-guard/Cargo.lock", () => {
    const text = readText(rootDir, "tiara-rs/crates/tiara-guard/Cargo.lock");
    return [
      {
        field: 'package "tiara-guard" version',
        actual: cargoLockPackageVersion(text, "tiara-guard"),
      },
    ];
  });

  collect("src/cli/commands/mcp.mjs", () => {
    const text = readText(rootDir, "src/cli/commands/mcp.mjs");
    const matches = matchAllRequired(
      text,
      /serverVersion:\s*"([^"]+)"/g,
      "src/cli/commands/mcp.mjs",
      "serverVersion",
    );
    return matches.map((m) => ({ field: "serverVersion", actual: m.actual }));
  });

  collect("src/mcp/stdio.mjs", () => {
    const text = readText(rootDir, "src/mcp/stdio.mjs");
    const matches = matchAllRequired(
      text,
      /serverVersion\s*=\s*"([^"]+)"/g,
      "src/mcp/stdio.mjs",
      "serverVersion",
    );
    return matches.map((m) => ({ field: m.field, actual: m.actual }));
  });

  collect("src/tunnel/server.mjs", () => {
    const text = readText(rootDir, "src/tunnel/server.mjs");
    const matches = matchAllRequired(
      text,
      /serverVersion:\s*"([^"]+)"/g,
      "src/tunnel/server.mjs",
      "serverVersion",
    );
    return matches.map((m) => ({ field: "serverVersion", actual: m.actual }));
  });

  for (const formulaPath of ["packaging/homebrew/opentiara.rb", "packaging/homebrew/tiara-rs.rb"]) {
    collect(formulaPath, () => {
      const text = readText(rootDir, formulaPath);
      const versionMatches = matchAllRequired(
        text,
        /^[ \t]*version[ \t]+"([^"]+)"/gm,
        formulaPath,
        "version",
        { exact: 1 },
      );
      const tagMatches = matchAllRequired(
        text,
        /archive\/refs\/tags\/v([^"/]+)\.tar\.gz/g,
        formulaPath,
        "release tag URL",
        { exact: 1 },
      );
      return [
        { field: "version", actual: versionMatches[0].actual },
        { field: "url tag", actual: tagMatches[0].actual },
      ];
    });
  }

  collect("scripts/generate-homebrew-formula.mjs", () => {
    const text = readText(rootDir, "scripts/generate-homebrew-formula.mjs");
    const matches = matchAllRequired(
      text,
      /\bversion\s*\|\|\s*"([^"]+)"/g,
      "scripts/generate-homebrew-formula.mjs",
      "default version fallback",
      { exact: 3 },
    );
    return matches.map((m) => ({ field: m.field, actual: m.actual }));
  });

  // Every non-package.json field must equal package.json's version.
  for (const check of checks) {
    if (check.file === "package.json") continue;
    if (check.actual !== expected) {
      errors.push(`${check.file} [${check.field}] is "${check.actual}" but package.json is "${expected}"`);
    }
  }

  // Every declared manifest must have been read successfully.
  for (const manifest of VERSION_MANIFESTS) {
    if (!checks.some((c) => c.file === manifest) && !errors.some((e) => e.startsWith(`${manifest}:`))) {
      errors.push(`${manifest}: not checked`);
    }
  }

  return {
    ok: errors.length === 0,
    version: expected,
    files: [...new Set(checks.map((c) => c.file))],
    checks,
    errors,
  };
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
  const result = verifyVersions();
  if (!result.ok) {
    console.error(
      `✗ Version lockstep check failed (package.json version = ${result.version ?? "missing"}):`,
    );
    for (const err of result.errors) {
      console.error(`  - ${err}`);
    }
    console.error("Bump every release manifest together; package.json is the source of truth.");
    process.exit(1);
  }
  console.log(
    `✓ Version lockstep check passed: v${result.version} across ${result.files.length} files (${result.checks.length} version fields).`,
  );
}
