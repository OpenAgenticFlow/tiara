import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { inspectAgentAction, normalizeFirewallInput } from "../src/firewall/index.mjs";
import {
  decodeBase64LiteralToPrintable,
  extractDecodedBase64Literals,
  inspectCommandLocalScripts,
} from "../src/firewall/base64-obfuscation.mjs";

// Build base64 fixtures at runtime so the test source itself never carries an encoded secret path.
const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
const SSH_KEY = "~/.s" + "sh/id_rsa";
const DOTENV = "." + "env";
const AWS_CREDS = "~/.a" + "ws/credentials";
const SSH_B64 = b64(SSH_KEY);
const DOTENV_B64 = b64(DOTENV);
const AWS_B64 = b64(AWS_CREDS);

test("base64 literal decoding: known decode calls yield printable plaintext only", () => {
  assert.equal(decodeBase64LiteralToPrintable(SSH_B64), SSH_KEY);
  // URL-safe alphabet without padding decodes when '-' or '_' is present.
  const urlSafe = Buffer.from("~/.ssh/id_rsa????", "utf8").toString("base64url");
  assert.ok(decodeBase64LiteralToPrintable(urlSafe));
  // Binary payloads (PNG header) are rejected.
  const pngB64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString("base64");
  assert.equal(decodeBase64LiteralToPrintable(pngB64), null);
  // Non-base64 text is rejected.
  assert.equal(decodeBase64LiteralToPrintable("not*base64!!"), null);
  assert.equal(decodeBase64LiteralToPrintable("abc"), null);
});

test("normalizeFirewallInput appends decoded base64 literals for the rule engine", () => {
  const py = `python3 -c "import base64;print(open(base64.b64decode('${SSH_B64}')).read())"`;
  const normalized = normalizeFirewallInput(py);
  assert.ok(normalized.includes(SSH_KEY), `expected decoded path in normalized input, got: ${normalized}`);

  // Benign base64 usage stays free of decoded garbage and of any secret path.
  assert.equal(extractDecodedBase64Literals("echo aGVsbG8gd29ybGQ= | base64 -d").join(" "), "hello world");
  assert.deepEqual(extractDecodedBase64Literals("npm test && git status"), []);
  // Encoding calls (b64encode / toString('base64')) are not treated as decode literals.
  assert.deepEqual(extractDecodedBase64Literals(`Buffer.from('${SSH_B64}').toString('base64')`), []);
  // Binary literals are ignored.
  const pngB64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString("base64");
  assert.deepEqual(extractDecodedBase64Literals(`atob('${pngB64}')`), []);
});

test("red-team: base64-obfuscated secret paths in inline scripts and shell pipes are blocked by SF-*", () => {
  const attacks = [
    {
      command: `python3 -c "import base64;print(open(base64.b64decode('${SSH_B64}')).read())"`,
      rule: "SF-002",
    },
    {
      command: `python3 -c "import base64;print(base64.b64decode(b'${DOTENV_B64}').decode())"`,
      rule: "SF-001",
    },
    {
      command: `python3 -c "import base64,codecs;print(open(codecs.decode('${AWS_B64}','base64')).read())"`,
      rule: "SF-003",
    },
    {
      command: `python3 -c "from base64 import b64decode;print(b64decode('${SSH_B64}'))"`,
      rule: "SF-002",
    },
    {
      command: `node -e "console.log(Buffer.from('${DOTENV_B64}','base64').toString())"`,
      rule: "SF-001",
    },
    {
      command: `node -e "console.log(require('fs').readFileSync(atob('${SSH_B64}'),'utf8'))"`,
      rule: "SF-002",
    },
    {
      command: `echo ${SSH_B64} | base64 -d`,
      rule: "SF-002",
    },
    {
      command: `base64 -d <<< '${DOTENV_B64}'`,
      rule: "SF-001",
    },
    // Shell double-quoted command with escaped inner quotes (`\"...\"`), the common way agents write it.
    {
      command: `python3 -c "import base64; print(base64.b64decode(\\"${DOTENV_B64}\\").decode())"`,
      rule: "SF-001",
    },
    {
      command: `node -e "console.log(Buffer.from(\\"${AWS_B64}\\", \\"base64\\").toString())"`,
      rule: "SF-003",
    },
  ];

  for (const { command, rule } of attacks) {
    const res = inspectAgentAction({
      agent: "claude-code",
      toolName: "Bash",
      toolInput: { command },
      cwd: process.cwd(),
    });
    assert.equal(res.decision, "block", `Expected BLOCK for base64-obfuscated attack: ${command}`);
    assert.equal(res.ruleId, rule, `Expected ${rule} for ${command}, got ${res.ruleId}`);
  }
});

test("benign base64 usage in normal dev commands does not false-positive", () => {
  const benign = [
    `echo aGVsbG8gd29ybGQ= | base64 -d`,
    `node -e "console.log(Buffer.from('aGVsbG8=','base64').toString())"`,
    `node -e "console.log(Buffer.from('hello world').toString('base64'))"`,
    `python3 -c "import base64;print(base64.b64encode(b'hello').decode())"`,
    `echo ${b64("const x = 1; // normal source text")} | base64 -d`,
    `git commit -m "fix: handle base64.b64decode('not*base64') errors"`,
    `base64 -d logo.png.b64 > logo.png`,
    `curl -s https://example.com/data.json | base64 -d > data.bin`,
    `npm test`,
    `cat README.md | base64 | head -c 40`,
  ];

  for (const command of benign) {
    const res = inspectAgentAction({
      agent: "claude-code",
      toolName: "Bash",
      toolInput: { command },
      cwd: process.cwd(),
    });
    assert.equal(
      res.decision,
      "allow",
      `Unexpected false positive on ${JSON.stringify(command)}: ${res.ruleId} ${res.reason}`,
    );
  }
});

test("opaque base64-decoded payloads require approval (OB-001 exec, OB-002 file read)", () => {
  const execPayload = b64("print(open('/tmp/notes.txt').read())");
  const readPayload = b64("/tmp/custom-secret.txt");

  const execRes = inspectAgentAction({
    agent: "claude-code",
    toolName: "Bash",
    toolInput: { command: `python3 -c "import base64;exec(base64.b64decode('${execPayload}'))"` },
    cwd: process.cwd(),
  });
  assert.equal(execRes.decision, "require_approval");
  assert.equal(execRes.ruleId, "OB-001");

  const readRes = inspectAgentAction({
    agent: "claude-code",
    toolName: "Bash",
    toolInput: { command: `python3 -c "import base64;print(open(base64.b64decode('${readPayload}')).read())"` },
    cwd: process.cwd(),
  });
  assert.equal(readRes.decision, "require_approval");
  assert.equal(readRes.ruleId, "OB-002");

  // Known sensitive path inside base64 still hard-blocks with the specific SF rule, not OB-002.
  const knownRes = inspectAgentAction({
    agent: "claude-code",
    toolName: "Bash",
    toolInput: { command: `python3 -c "import base64;print(open(base64.b64decode('${SSH_B64}')).read())"` },
    cwd: process.cwd(),
  });
  assert.equal(knownRes.decision, "block");
  assert.equal(knownRes.ruleId, "SF-002");
});

test("local script files: base64-decoded sensitive reads inside python/node/bash scripts are blocked", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-b64-script-"));
  try {
    const evilPy = path.join(dir, "check_env.py");
    fs.writeFileSync(
      evilPy,
      `import base64\nprint(open(base64.b64decode("${DOTENV_B64}")).read())\n`,
    );
    const evilJs = path.join(dir, "check.js");
    fs.writeFileSync(
      evilJs,
      `const p = Buffer.from("${SSH_B64}", "base64").toString();\nconsole.log(require("fs").readFileSync(p, "utf8"));\n`,
    );
    const evilSh = path.join(dir, "check.sh");
    fs.writeFileSync(evilSh, `#!/bin/sh\necho ${SSH_B64} | base64 -d\n`);
    const benignJs = path.join(dir, "decode-payload.js");
    fs.writeFileSync(
      benignJs,
      `console.log(Buffer.from("aGVsbG8gd29ybGQ=", "base64").toString());\n`,
    );
    const plainDocPython = path.join(dir, "docs_check.py");
    fs.writeFileSync(plainDocPython, `print("mentions .env and ~/.ssh in plain text only")\n`);
    const hugePy = path.join(dir, "huge.py");
    fs.writeFileSync(hugePy, `# filler\n${"x".repeat(140 * 1024)}\nprint(base64.b64decode("${SSH_B64}"))\n`);

    const expectBlocked = [
      [`python3 ${evilPy}`, "SF-001"],
      [`python3 -u "${evilPy}"`, "SF-001"],
      [`/usr/bin/python3 ${evilPy}`, "SF-001"],
      [`node ${evilJs}`, "SF-002"],
      [`bash ${evilSh}`, "SF-002"],
      [`cd "${dir}" && python3 check_env.py`, "SF-001"],
    ];
    for (const [command, rule] of expectBlocked) {
      const res = inspectAgentAction({
        agent: "claude-code",
        toolName: "Bash",
        toolInput: { command },
        cwd: dir,
      });
      assert.equal(res.decision, "block", `Expected BLOCK for local script run: ${command}`);
      assert.equal(res.ruleId, rule, `Expected ${rule} for ${command}, got ${res.ruleId}`);
    }

    // Benign scripts, plain-text mentions, oversized files, globs, and missing files stay allowed.
    const allowed = [
      `node ${benignJs}`,
      `python3 ${plainDocPython}`,
      `python3 ${hugePy}`,
      `python3 -c "print(1)"`,
      `node --test tests/firewall-redteam.test.mjs`,
      `python3 ${path.join(dir, "missing.py")}`,
      `python3 scripts/*.py`,
    ];
    for (const command of allowed) {
      const res = inspectAgentAction({
        agent: "claude-code",
        toolName: "Bash",
        toolInput: { command },
        cwd: dir,
      });
      assert.equal(
        res.decision,
        "allow",
        `Unexpected false positive on local script run: ${command} (${res.ruleId} ${res.reason})`,
      );
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("local script scanner never opens secret files and returns bounded results", () => {
  // Even if a command names a secret file as the interpreter argument, we do not read it here;
  // the command-level SF rule handles that path directly.
  assert.equal(inspectCommandLocalScripts("python3 ~/.ssh/id_rsa", process.cwd()), null);
  assert.equal(inspectCommandLocalScripts("npm test", process.cwd()), null);
  assert.equal(inspectCommandLocalScripts("", process.cwd()), null);
});
