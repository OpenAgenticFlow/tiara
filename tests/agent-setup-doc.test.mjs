import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");
const README_PATH = path.join(REPO_ROOT, "README.md");
const PLAYBOOK_PATH = path.join(REPO_ROOT, "docs", "AGENT_SETUP.md");
const LLMS_PATH = path.join(REPO_ROOT, "llms.txt");
const PLAYBOOK_URL = "https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md";

// Subcommands accepted by `main()` in src/cli.mjs (plus `proxy` handled before parseArgs).
const CLI_SUBCOMMANDS = new Set([
  "setup",
  "init",
  "shield",
  "hook",
  "allow",
  "scan",
  "lock",
  "yolo",
  "cloak",
  "score",
  "receipt",
  "open",
  "menubar",
  "watch",
  "demo",
  "connect",
  "service",
  "audit",
  "gauntlet",
  "policy",
  "extension",
  "native-host",
  "validate",
  "completion",
  "completions",
  "cdp-tabs",
  "doctor",
  "harness",
  "mcp",
  "start",
  "proxy",
]);

test("docs/AGENT_SETUP.md playbook exists, covers all 9 ecosystems, and only cites real CLI commands", () => {
  const doc = fs.readFileSync(PLAYBOOK_PATH, "utf8");
  assert.ok(doc.length > 4000, "playbook should be a complete, self-contained runbook");

  const requiredTokens = [
    "Step 0",
    "Step 1",
    "Step 2",
    "Step 3",
    "Step 4",
    "Step 5",
    "Step 6",
    "DONE WHEN",
    // 9 ecosystems used by `opentiara shield --agent <id>`
    "claude-code",
    "antigravity",
    "codex",
    "gemini-cli",
    "cursor",
    "windsurf",
    "copilot",
    "cline",
    "openclaw",
    // platforms
    "darwin",
    "win32",
    "linux",
    // verified commands and flags
    "opentiara setup --dry-run",
    "opentiara setup --yes --demo",
    "opentiara scan",
    "opentiara doctor",
    "opentiara shield status",
    "opentiara demo onboarding",
    "opentiara open",
    "opentiara menubar start",
    "opentiara menubar status",
    "opentiara menubar uninstall",
    "opentiara service status",
    "opentiara service uninstall",
    "opentiara shield uninstall --all --unwrap-mcp",
    "opentiara shield --agent",
    "opentiara connect --list",
    "opentiara allow path",
    "opentiara start --persistent-pair --no-qr",
    "--mode strict",
    "--mode audit",
    "PAUSED_FOR_HUMAN",
  ];
  for (const token of requiredTokens) {
    assert.ok(doc.includes(token), `AGENT_SETUP.md is missing expected content: "${token}"`);
  }

  // Every `opentiara <subcommand>` mention must be a real subcommand.
  const mentioned = new Set();
  for (const match of doc.matchAll(/\bopentiara ([a-z][a-z-]*)/g)) {
    mentioned.add(match[1]);
  }
  for (const sub of mentioned) {
    assert.ok(
      CLI_SUBCOMMANDS.has(sub),
      `AGENT_SETUP.md mentions "opentiara ${sub}" which is not a CLI subcommand`,
    );
  }
  assert.ok(mentioned.has("setup") && mentioned.has("shield") && mentioned.has("doctor"));

  // `setup --yes` runs from either PowerShell or bash; the playbook must not leak hardcoded machine paths.
  // (Pattern is assembled from parts so the CI hygiene grep does not flag this test itself.)
  const absUserPathRe = new RegExp(
    "(" + "/Use" + "rs/|" + "/ho" + "me/|" + "C:" + "\\\\" + "Use" + "rs" + "\\\\" + ")",
  );
  assert.equal(absUserPathRe.test("C:" + "\\" + "Users" + "\\" + "x"), true);
  assert.equal(absUserPathRe.test(doc), false, "playbook must use ~ or %APPDATA%, not absolute user paths");

  // Every relative markdown link in the playbook must resolve from docs/.
  const linkRe = /\]\(([^)#\s]+)\)/g;
  let match;
  while ((match = linkRe.exec(doc)) !== null) {
    const target = match[1];
    if (/^[a-z]+:\/\//i.test(target) || target.startsWith("mailto:")) continue;
    const absTarget = path.resolve(path.dirname(PLAYBOOK_PATH), target);
    assert.ok(fs.existsSync(absTarget), `Broken relative link in docs/AGENT_SETUP.md: ${target}`);
  }
});

test("README onboarding keeps a short copy-paste prompt to the playbook plus an inline fallback, under 20KB", () => {
  const readme = fs.readFileSync(README_PATH, "utf8");
  assert.ok(Buffer.byteLength(readme, "utf8") < 20_000, "README.md should stay under 20KB");

  assert.ok(readme.includes(PLAYBOOK_URL), "README must point at the raw AGENT_SETUP.md playbook URL");
  assert.ok(readme.includes("](docs/AGENT_SETUP.md)"), "README must link docs/AGENT_SETUP.md");
  assert.ok(
    readme.includes("following it exactly"),
    "README paste prompt must tell the agent to follow the playbook exactly",
  );
  // Compact fallback for agents that cannot fetch URLs.
  for (const token of [
    "setup --dry-run",
    "setup --yes --demo",
    "opentiara doctor",
    "opentiara shield status",
    "opentiara open",
  ]) {
    assert.ok(readme.includes(token), `README fallback is missing: "${token}"`);
  }

  // The onboarding prompt block itself stays short (2-4 lines) so it reads as a paste, not a wall of text.
  const sectionStart = readme.indexOf("## Install with Your AI Agent");
  const sectionEnd = readme.indexOf("## Try It in 15 Seconds");
  assert.ok(sectionStart >= 0 && sectionEnd > sectionStart);
  const section = readme.slice(sectionStart, sectionEnd);
  const promptMatch = section.match(/```text\n([\s\S]*?)```/);
  assert.ok(promptMatch, "README onboarding section should contain a ```text prompt block");
  const promptLines = promptMatch[1].trim().split(/\r?\n/);
  assert.ok(
    promptLines.length >= 1 && promptLines.length <= 4,
    `onboarding prompt should be 1-4 lines, got ${promptLines.length}`,
  );
  assert.ok(
    Buffer.byteLength(promptMatch[1].trim(), "utf8") <= 400,
    "onboarding prompt should stay under 400 bytes",
  );
});

test("llms.txt indexes the agent playbook for URL-fetching agents", () => {
  const llms = fs.readFileSync(LLMS_PATH, "utf8");
  assert.ok(llms.startsWith("# OpenTiara"), "llms.txt should follow the llms.txt H1 header");
  assert.ok(llms.includes(PLAYBOOK_URL), "llms.txt must point to the raw AGENT_SETUP.md playbook");
  assert.ok(llms.includes("docs/FAQ.md") || llms.includes("docs%2FFAQ.md") || llms.includes("/docs/FAQ.md"));
  for (const url of llms.matchAll(/https:\/\/raw\.githubusercontent\.com\/OpenAgenticFlow\/tiara\/main\/([^\s)]+)/g)) {
    const rel = url[1];
    assert.ok(
      fs.existsSync(path.join(REPO_ROOT, rel)),
      `llms.txt links a file that does not exist in the repo: ${rel}`,
    );
  }
});

test("setup preflight reports real scan counts (never `undefined`)", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-agent-setup-"));
  try {
    const jsonRes = spawnSync(
      process.execPath,
      [CLI_PATH, "setup", "--dry-run", "--json"],
      {
        env: { ...process.env, HOME: tmpHome, CI: "true" },
        encoding: "utf8",
        shell: false,
        timeout: 20_000,
      },
    );
    assert.equal(jsonRes.status, 0, jsonRes.stderr);
    const summary = JSON.parse(jsonRes.stdout);
    assert.equal(summary.dryRun, true);
    assert.equal(typeof summary.scan.filesScanned, "number");
    assert.equal(typeof summary.scan.critical, "number");
    assert.equal(typeof summary.scan.high, "number");
    assert.equal(typeof summary.scan.info, "number");
    assert.equal(typeof summary.scan.totalFindings, "number");

    const textRes = spawnSync(process.execPath, [CLI_PATH, "setup", "--dry-run"], {
      env: { ...process.env, HOME: tmpHome, CI: "true" },
      encoding: "utf8",
      shell: false,
      timeout: 20_000,
    });
    assert.equal(textRes.status, 0, textRes.stderr);
    assert.equal(textRes.stdout.includes("undefined"), false, "setup --dry-run printed an undefined value");
    assert.match(textRes.stdout, /Scanned \d+ file\(s\): \d+ critical, \d+ high, \d+ info finding\(s\)\./);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("README agent tabs open 9 dedicated install pages with a shared tab bar, aligned 20px logos, and a zero-dep interactive installer", () => {
  const readme = fs.readFileSync(README_PATH, "utf8");
  const slugs = [
    "claude-code",
    "antigravity",
    "codex",
    "gemini-cli",
    "cursor",
    "windsurf",
    "github-copilot",
    "cline",
    "openclaw",
  ];
  const hookMarkers = {
    "claude-code": "~/.claude/settings.json",
    antigravity: "~/.gemini/config/hooks.json",
    codex: "~/.codex/hooks.json",
    "gemini-cli": "~/.gemini/settings.json",
    cursor: "~/.cursor/hooks.json",
    windsurf: "~/.codeium/windsurf/hooks.json",
    "github-copilot": ".copilot/hooks/opentiara-firewall.json",
    cline: "Documents/Cline/Hooks/PreToolUse",
    openclaw: "~/.openclaw/plugins.json",
  };

  // README: logo tab bar links to each dedicated page + the interactive installer, and
  // the Supported Platforms table icons are vertically centered HTML <img> at a fixed 18px.
  for (const slug of slugs) {
    assert.ok(readme.includes(`href="docs/install/${slug}.md"`), `README tab bar is missing docs/install/${slug}.md`);
  }
  assert.ok(readme.includes('href="docs/install.html"'), "README must link docs/install.html");
  assert.ok((readme.match(/align="absmiddle"/g) || []).length >= 10, "platform table logos must be vertically centered with align=absmiddle");

  for (const slug of slugs) {
    const pagePath = path.join(REPO_ROOT, "docs", "install", `${slug}.md`);
    assert.ok(fs.existsSync(pagePath), `missing docs/install/${slug}.md`);
    const page = fs.readFileSync(pagePath, "utf8");
    // shared tab bar with every agent, active tab marked with a bold ▸
    for (const other of slugs) {
      assert.ok(page.includes(`href="${other}.md"`), `${slug}.md tab bar is missing ${other}`);
    }
    assert.ok(page.includes("<b>▸ "), `${slug}.md must highlight its own tab`);
    assert.ok(page.includes("← Back to README"), `${slug}.md must link back to README`);
    // tailored prompt points at the playbook and latest per-agent hook path + shield command
    assert.ok(page.includes(`Read ${PLAYBOOK_URL} and set up OpenTiara for `), `${slug}.md prompt must fetch the playbook`);
    assert.ok(page.includes("```text\n"), `${slug}.md must have a copyable prompt block`);
    assert.ok(page.includes(hookMarkers[slug]), `${slug}.md is missing its hook path ${hookMarkers[slug]}`);
    assert.ok(page.includes(`npx -y opentiara shield --agent ${slug === "github-copilot" ? "copilot" : slug}`), `${slug}.md must include its shield command`);
    // every relative link / icon target resolves from docs/install/
    for (const m of page.matchAll(/(?:href|src)="([^"]+)"/g)) {
      const target = m[1];
      if (/^https?:/.test(target)) continue;
      assert.ok(fs.existsSync(path.resolve(path.dirname(pagePath), target)), `${slug}.md has a broken link: ${target}`);
    }
    // uniform 24x24 square SVG logos at 20px intrinsic size
    const svg = fs.readFileSync(path.join(REPO_ROOT, "docs", "assets", "agents", `${slug}.svg`), "utf8");
    assert.ok(svg.includes('width="20" height="20"') && svg.includes('viewBox="0 0 24 24"'), `${slug}.svg must be a 20px 24x24 logo`);
  }

  // Interactive single-page installer: self-contained, real tabs for all 9 agents, no external scripts or fonts.
  const htmlPath = path.join(REPO_ROOT, "docs", "install.html");
  const html = fs.readFileSync(htmlPath, "utf8");
  assert.ok(html.includes('role="tablist"') && html.includes('role="tabpanel"'), "install.html needs accessible tabs");
  for (const slug of slugs) {
    assert.ok(html.includes(`slug: "${slug}"`), `install.html is missing agent ${slug}`);
    assert.ok(html.includes(`assets/agents/${slug}.svg`) || html.includes(`assets/agents/' + a.slug + '.svg`), `install.html logo path broken for ${slug}`);
  }
  assert.equal(/<script[^>]+src=/.test(html), false, "install.html must stay zero-dependency (no external scripts)");
  assert.equal(/<link[^>]+href="https?:/.test(html), false, "install.html must not load remote stylesheets/fonts");
  assert.equal(/@import\s+url\(\s*["']?https?:/.test(html), false, "install.html must not import remote CSS");
});

test("README top-nav anchors resolve cleanly and no active docs reference removed legacy mobile paths", () => {
  const readme = fs.readFileSync(README_PATH, "utf8");
  const explicitIds = new Set([...readme.matchAll(/<a\s+id="([^"]+)"/g)].map((m) => m[1]));
  const headingSlugs = new Set(
    [...readme.matchAll(/^#{1,6}\s+(.+)$/gm)].map((m) =>
      m[1]
        .toLowerCase()
        .replace(/[^\p{L}\p{N}\s-]/gu, "")
        .replace(/\s+/g, "-"),
    ),
  );
  for (const m of readme.matchAll(/href="#([^"]+)"/g)) {
    const target = m[1];
    assert.ok(
      explicitIds.has(target) || headingSlugs.has(target),
      `Broken README anchor link: #${target}`,
    );
  }

  const staleRe = /MOBILE_ONBOARDING\.md|mobile\/android|mobile\/ios/i;
  const checkFiles = [
    README_PATH,
    path.join(REPO_ROOT, "CONTRIBUTING.md"),
    path.join(REPO_ROOT, ".github", "PULL_REQUEST_TEMPLATE.md"),
    ...fs
      .readdirSync(path.join(REPO_ROOT, "docs"))
      .filter((f) => f.endsWith(".md"))
      .map((f) => path.join(REPO_ROOT, "docs", f)),
  ];
  for (const file of checkFiles) {
    const content = fs.readFileSync(file, "utf8");
    assert.equal(
      staleRe.test(content),
      false,
      `Stale legacy mobile reference found in ${path.relative(REPO_ROOT, file)}`,
    );
  }
});
