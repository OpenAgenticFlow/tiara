import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  getNativeEngineStatus,
  resolveNativeRustBinary,
  tryDelegateToRust,
} from "../src/core/native-rust.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

test("native-rust discovery respects OPENTIARA_NO_RUST=1 fallback and executes Rust core when built", () => {
  assert.equal(resolveNativeRustBinary({ env: { ...process.env, OPENTIARA_NO_RUST: "1" } }), null);
  assert.equal(
    getNativeEngineStatus({ env: { ...process.env, OPENTIARA_NO_RUST: "1" } }).runtime,
    "node-js-fallback",
  );

  const bin = resolveNativeRustBinary();
  if (!bin) {
    // Environments where Rust binary has not been compiled yet still pass JS fallback cleanly.
    const jsScore = spawnSync(process.execPath, [CLI_PATH, "score", ".", "--json"], {
      env: { ...process.env, OPENTIARA_NO_RUST: "1" },
      encoding: "utf8",
      shell: false,
    });
    assert.equal(jsScore.status, 0, jsScore.stderr);
    return;
  }

  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-rust-test-"));
  const hermeticEnv = { ...process.env, OPENTIARA_HOME: tmpHome };
  try {
    // Native Rust binary tests: gauntlet, hook, score, yolo --self-test, cloak test
    const g = tryDelegateToRust(["gauntlet", "--fuzz-iterations", "200", "--json"], {
      env: hermeticEnv,
      inheritStdio: false,
    });
    assert.equal(g.delegated, true);
    assert.equal(g.status, 0, g.stderr);
    const gJson = JSON.parse(g.stdout);
    assert.equal(gJson.ok, true);
    assert.equal(gJson.runtime, "rust");
    assert.equal(gJson.passed, 5);

    const hook = spawnSync(bin, ["hook", "antigravity"], {
      input: JSON.stringify({ tool_name: "Read", tool_input: { file_path: "~/.ssh/id_rsa" } }),
      env: hermeticEnv,
      encoding: "utf8",
      shell: false,
    });
    assert.equal(hook.status, 0);
    assert.equal(JSON.parse(hook.stdout).decision, "deny");

    const yolo = tryDelegateToRust(["yolo", "--self-test", "--json"], {
      env: hermeticEnv,
      inheritStdio: false,
    });
    assert.equal(yolo.status, 0, yolo.stderr);
    assert.equal(JSON.parse(yolo.stdout).ok, true);

    const cloak = tryDelegateToRust(["cloak", "test", "--json"], {
      env: hermeticEnv,
      inheritStdio: false,
    });
    assert.equal(cloak.status, 0, cloak.stderr);
    assert.equal(JSON.parse(cloak.stdout).ok, true);

    // Top-level `opentiara gauntlet --json` executes both Node + Pure-Rust gauntlets
    const dual = spawnSync(process.execPath, [CLI_PATH, "gauntlet", "--fuzz-iterations", "50", "--json"], {
      env: { ...hermeticEnv, HOME: tmpHome },
      encoding: "utf8",
      shell: false,
      timeout: 20_000,
    });
    assert.equal(dual.status, 0, dual.stderr);
    const dualJson = JSON.parse(dual.stdout);
    assert.equal(dualJson.ok, true);
    assert.equal(dualJson.rustGauntlet?.ok, true);
    assert.equal(dualJson.rustGauntlet?.passed, 5);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});
