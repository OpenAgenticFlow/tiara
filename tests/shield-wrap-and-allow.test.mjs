import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  getShieldStatus,
  unwrapAgentMcpConfigs,
  wrapAgentMcpConfigs,
} from "../src/core/onboarding.mjs";
import { parsePolicyFile, updatePolicyFirewall } from "../src/core/policy.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");

test("wrapAgentMcpConfigs / unwrapAgentMcpConfigs: wraps 3rd-party stdio MCPs idempotently and preserves self/HTTP/env", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-wrap-mcp-"));
  try {
    // Claude Code (~/.claude.json)
    fs.writeFileSync(
      path.join(tmpHome, ".claude.json"),
      JSON.stringify(
        {
          mcpServers: {
            opentiara: { command: "npx", args: ["-y", "opentiara", "mcp", "--auto-connect"] },
            github: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-github"],
              env: { GITHUB_PERSONAL_ACCESS_TOKEN: "placeholder" },
            },
            remoteOnly: { url: "https://mcp.example.com/sse" },
          },
        },
        null,
        2,
      ),
    );

    // OpenClaw (~/.openclaw/mcp.json)
    fs.mkdirSync(path.join(tmpHome, ".openclaw"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpHome, ".openclaw", "mcp.json"),
      JSON.stringify(
        {
          mcpServers: {
            filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "."] },
          },
        },
        null,
        2,
      ),
    );

    // VS Code (servers rootKey + type: stdio)
    const vscodeDir = path.join(tmpHome, "Library", "Application Support", "Code", "User");
    fs.mkdirSync(vscodeDir, { recursive: true });
    fs.writeFileSync(
      path.join(vscodeDir, "mcp.json"),
      JSON.stringify(
        {
          servers: {
            playwright: { type: "stdio", command: "npx", args: ["-y", "@playwright/mcp@latest"] },
          },
        },
        null,
        2,
      ),
    );

    const w1 = wrapAgentMcpConfigs({ homeDir: tmpHome, platform: "darwin" });
    assert.equal(w1.agentsUpdated, 3);
    assert.equal(w1.wrapped.length, 3);

    // Idempotent second run
    const w2 = wrapAgentMcpConfigs({ homeDir: tmpHome, platform: "darwin" });
    assert.equal(w2.agentsUpdated, 0);
    assert.equal(w2.wrapped.length, 0);

    // Check Claude Code config preserved opentiara, env, and remoteOnly
    const cc = JSON.parse(fs.readFileSync(path.join(tmpHome, ".claude.json"), "utf8"));
    assert.deepEqual(cc.mcpServers.opentiara.args, ["-y", "opentiara", "mcp", "--auto-connect"]);
    assert.deepEqual(cc.mcpServers.remoteOnly, { url: "https://mcp.example.com/sse" });
    assert.deepEqual(cc.mcpServers.github.env, { GITHUB_PERSONAL_ACCESS_TOKEN: "placeholder" });
    assert.deepEqual(cc.mcpServers.github.args, [
      "-y",
      "opentiara",
      "proxy",
      "--server-name",
      "github",
      "--",
      "npx",
      "-y",
      "@modelcontextprotocol/server-github",
    ]);
    assert.ok(fs.existsSync(path.join(tmpHome, ".claude.json.bak")));

    // Check shield status counts all 3 wrapped servers
    const st = getShieldStatus({ homeDir: tmpHome, platform: "darwin" });
    assert.equal(st.wrappedMcpCount, 3);

    // Cleanly unwrap all 3
    const u1 = unwrapAgentMcpConfigs({ homeDir: tmpHome, platform: "darwin" });
    assert.equal(u1.agentsUpdated, 3);
    assert.equal(u1.unwrapped.length, 3);

    const ccAfter = JSON.parse(fs.readFileSync(path.join(tmpHome, ".claude.json"), "utf8"));
    assert.deepEqual(ccAfter.mcpServers.github.args, ["-y", "@modelcontextprotocol/server-github"]);
    const vsAfter = JSON.parse(fs.readFileSync(path.join(vscodeDir, "mcp.json"), "utf8"));
    assert.equal(vsAfter.servers.playwright.type, "stdio");
    assert.deepEqual(vsAfter.servers.playwright.args, ["-y", "@playwright/mcp@latest"]);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("updatePolicyFirewall & opentiara allow CLI: round-trips YAML/JSON allowlists and mode cleanly", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-allow-cli-"));
  try {
    const yamlPath = path.join(tmpDir, "policy.yaml");
    fs.writeFileSync(
      yamlPath,
      'blocked_origins:\n  - "https://evil.example"\nfirewall:\n  mode: "smart"\n',
    );

    const r1 = updatePolicyFirewall({
      filePath: yamlPath,
      mode: "strict",
      addPath: "fixtures/.env",
      addDomain: "api.internal.example",
      addTool: "mcp__safe__ping",
    });
    assert.equal(r1.format, "yaml");
    assert.equal(r1.firewall.mode, "strict");

    const loaded = parsePolicyFile(yamlPath);
    assert.deepEqual(loaded.blocked_origins, ["https://evil.example"]);
    assert.equal(loaded.firewall.mode, "strict");
    assert.deepEqual(loaded.firewall.allowlist_paths, ["fixtures/.env"]);
    assert.deepEqual(loaded.firewall.allowlist_domains, ["api.internal.example"]);
    assert.deepEqual(loaded.firewall.allowlist_tools, ["mcp__safe__ping"]);

    // CLI allow add / list / remove
    const addRes = spawnSync(
      process.execPath,
      [CLI_PATH, "allow", "path", "test/.env.local", "--policy", yamlPath, "--json"],
      { encoding: "utf8" },
    );
    assert.equal(addRes.status, 0, addRes.stderr);
    const listRes = spawnSync(
      process.execPath,
      [CLI_PATH, "allow", "--list", "--policy", yamlPath, "--json"],
      { encoding: "utf8" },
    );
    assert.equal(listRes.status, 0, listRes.stderr);
    const listJson = JSON.parse(listRes.stdout);
    assert.ok(listJson.firewall.allowlist_paths.includes("test/.env.local"));

    const remRes = spawnSync(
      process.execPath,
      [CLI_PATH, "allow", "--remove", "path", "test/.env.local", "--policy", yamlPath, "--json"],
      { encoding: "utf8" },
    );
    assert.equal(remRes.status, 0, remRes.stderr);
    const afterRem = parsePolicyFile(yamlPath);
    assert.ok(!afterRem.firewall.allowlist_paths.includes("test/.env.local"));

    // JSON policy round-trip
    const jsonPath = path.join(tmpDir, "policy.json");
    fs.writeFileSync(jsonPath, JSON.stringify({ blocked_origins: ["https://bad.test"] }));
    const jr = updatePolicyFirewall({ filePath: jsonPath, addDomain: "ok.test" });
    assert.equal(jr.format, "json");
    assert.deepEqual(parsePolicyFile(jsonPath).firewall.allowlist_domains, ["ok.test"]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
