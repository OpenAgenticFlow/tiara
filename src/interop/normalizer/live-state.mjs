import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { SecurityInvariantError } from "../../guard/index.mjs";
import { sha256Digest } from "../jcs.mjs";

export const ACTION_LIVE_STATE_PROTOCOL = "TIARA-STATE-V1";
const MAX_HASHED_FILE_BYTES = 4 * 1024 * 1024;
const MAX_HASHED_FILES = 8;
const CLOUD_ENV_KEYS = Object.freeze([
  "AWS_PROFILE",
  "AWS_DEFAULT_REGION",
  "AWS_REGION",
  "CLOUDSDK_CORE_PROJECT",
  "GOOGLE_CLOUD_PROJECT",
  "KUBECONFIG",
]);

/**
 * Deterministic O(n*m) wildcard + character-class glob matcher (zero RegExp, zero ReDoS).
 * Supports `*`, `?`, `[abc]`, `[a-z]`, `[!abc]`, `[^abc]`. Case-insensitive.
 */
export function linearGlobMatch(pattern, target) {
  const p = String(pattern || "").toLowerCase();
  const s = String(target || "").toLowerCase();
  if (p.length > 256 || s.length > 256) return false;

  // Tokenize pattern into atomic match units to keep complexity strictly O(|p| * |s|).
  const tokens = [];
  for (let i = 0; i < p.length; i += 1) {
    const ch = p[i];
    if (ch === "*") {
      if (tokens.length === 0 || tokens[tokens.length - 1].type !== "star") {
        tokens.push({ type: "star" });
      }
    } else if (ch === "?") {
      tokens.push({ type: "any" });
    } else if (ch === "[") {
      const close = p.indexOf("]", i + 1);
      if (close > i + 1) {
        let body = p.slice(i + 1, close);
        let negate = false;
        if (body.startsWith("!") || body.startsWith("^")) {
          negate = true;
          body = body.slice(1);
        }
        tokens.push({ type: "class", body, negate });
        i = close;
      } else {
        tokens.push({ type: "lit", ch: "[" });
      }
    } else {
      tokens.push({ type: "lit", ch });
    }
  }

  const matchClass = (body, negate, ch) => {
    let hit = false;
    for (let i = 0; i < body.length; i += 1) {
      if (i + 2 < body.length && body[i + 1] === "-") {
        if (ch >= body[i] && ch <= body[i + 2]) {
          hit = true;
          break;
        }
        i += 2;
      } else if (body[i] === ch) {
        hit = true;
        break;
      }
    }
    return negate ? !hit : hit;
  };

  // Iterative DP row (O(|tokens| * |s|) time, O(|s|) memory).
  let prev = new Uint8Array(s.length + 1);
  prev[0] = 1;
  for (const tok of tokens) {
    const next = new Uint8Array(s.length + 1);
    if (tok.type === "star") {
      let seen = 0;
      for (let j = 0; j <= s.length; j += 1) {
        if (prev[j]) seen = 1;
        next[j] = seen;
      }
    } else {
      for (let j = 0; j < s.length; j += 1) {
        if (!prev[j]) continue;
        const ch = s[j];
        const ok =
          tok.type === "any" ||
          (tok.type === "lit" && tok.ch === ch) ||
          (tok.type === "class" && matchClass(tok.body, tok.negate, ch));
        if (ok) next[j + 1] = 1;
      }
    }
    prev = next;
  }
  return prev[s.length] === 1;
}

function extractCandidateLocalFiles(action, cwd) {
  const candidates = new Set();
  const baseCwd = path.resolve(cwd || action?.cwd || process.cwd());
  const rawTokens = [];
  if (typeof action?.target === "string" && action.target) {
    rawTokens.push(action.target);
  }
  if (Array.isArray(action?.argv)) {
    for (const tok of action.argv.slice(1)) {
      if (typeof tok === "string") rawTokens.push(tok);
    }
  }
  for (const raw of rawTokens) {
    const tok = raw.trim().replace(/^['"]|['"]$/g, "");
    if (!tok || tok.startsWith("-") || /^https?:\/\//i.test(tok) || /^s3:\/\//i.test(tok)) continue;
    const abs = path.isAbsolute(tok) ? path.resolve(tok) : path.resolve(baseCwd, tok);
    try {
      const st = fs.statSync(abs);
      if (st.isFile() && st.size <= MAX_HASHED_FILE_BYTES) {
        candidates.add(abs);
      }
    } catch {
      // Not an existing regular file on disk
    }
    if (candidates.size >= MAX_HASHED_FILES) break;
  }
  return Array.from(candidates).sort();
}

function hashFileSnapshot(absPath, baseCwd) {
  const relPath = path.relative(baseCwd, absPath) || path.basename(absPath);
  try {
    const realpath = fs.realpathSync(absPath);
    const buf = fs.readFileSync(absPath);
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    return {
      relPath,
      realpath,
      exists: true,
      size: buf.length,
      sha256,
    };
  } catch {
    return {
      relPath,
      realpath: null,
      exists: false,
      size: 0,
      sha256: null,
    };
  }
}

function captureGitState(cwd) {
  const res = spawnSync("git", ["rev-parse", "--verify", "HEAD"], {
    cwd,
    encoding: "utf8",
    timeout: 500,
    shell: false,
  });
  if (!res || res.status !== 0) return null;
  const headSha = String(res.stdout || "").trim();
  const branchRes = spawnSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
    cwd,
    encoding: "utf8",
    timeout: 500,
    shell: false,
  });
  const branch = branchRes && branchRes.status === 0 ? String(branchRes.stdout || "").trim() : "";
  return { headSha, branch };
}

/**
 * Captures real local execution-time state (disk file SHA-256 + symlink realpath,
 * git HEAD commit SHA, and active cloud/cluster env pins) to detect TOCTOU drift
 * between human approval and execution.
 */
export function captureLiveActionState(action, { cwd = null, env = process.env } = {}) {
  const baseCwd = path.resolve(cwd || action?.cwd || process.cwd());
  const filePaths = extractCandidateLocalFiles(action, baseCwd);
  const files = filePaths.map((abs) => hashFileSnapshot(abs, baseCwd));
  const git = action?.kind === "git" ? captureGitState(baseCwd) : null;

  const envPins = {};
  for (const key of CLOUD_ENV_KEYS) {
    const val = env?.[key];
    if (typeof val === "string" && val.trim().length > 0) {
      envPins[key] = val.trim();
    }
  }

  const core = {
    protocol: ACTION_LIVE_STATE_PROTOCOL,
    cwd: baseCwd,
    files,
    git,
    envPins,
  };
  return {
    ...core,
    digest: sha256Digest(core),
  };
}

/**
 * Re-captures live disk/git/env state right before execution and throws
 * `SecurityInvariantError(409, "ACTION_STATE_DRIFT")` if any file digest,
 * symlink target, git HEAD, or cloud context mutated since approval.
 */
export function verifyLiveActionState(expectedSnapshot, action, { cwd = null, env = process.env } = {}) {
  if (!expectedSnapshot || expectedSnapshot.protocol !== ACTION_LIVE_STATE_PROTOCOL) {
    throw new SecurityInvariantError("Malformed TIARA-STATE-V1 live state snapshot.", {
      code: "INVALID_LIVE_STATE",
      statusCode: 400,
    });
  }
  const baseCwd = path.resolve(cwd || expectedSnapshot.cwd || action?.cwd || process.cwd());
  const expectedFiles = Array.isArray(expectedSnapshot.files) ? expectedSnapshot.files : [];
  const currentFiles = expectedFiles.map((f) => {
    const abs = path.isAbsolute(f.relPath) ? f.relPath : path.resolve(baseCwd, f.relPath);
    return hashFileSnapshot(abs, baseCwd);
  });
  const currentGit = expectedSnapshot.git ? captureGitState(baseCwd) : null;
  const currentEnvPins = {};
  for (const key of CLOUD_ENV_KEYS) {
    const val = env?.[key];
    if (typeof val === "string" && val.trim().length > 0) {
      currentEnvPins[key] = val.trim();
    }
  }

  const changedFields = [];
  for (let i = 0; i < expectedFiles.length; i += 1) {
    const exp = expectedFiles[i];
    const cur = currentFiles[i];
    if (exp.exists !== cur.exists || exp.sha256 !== cur.sha256 || exp.realpath !== cur.realpath) {
      changedFields.push(`file:${exp.relPath}`);
    }
  }
  if (expectedSnapshot.git) {
    if (!currentGit || currentGit.headSha !== expectedSnapshot.git.headSha) {
      changedFields.push("git:HEAD");
    }
    if (!currentGit || currentGit.branch !== expectedSnapshot.git.branch) {
      changedFields.push("git:branch");
    }
  }
  const expectedEnv = expectedSnapshot.envPins || {};
  const allEnvKeys = new Set([...Object.keys(expectedEnv), ...Object.keys(currentEnvPins)]);
  for (const k of allEnvKeys) {
    if (expectedEnv[k] !== currentEnvPins[k]) {
      changedFields.push(`env:${k}`);
    }
  }

  const actualCore = {
    protocol: ACTION_LIVE_STATE_PROTOCOL,
    cwd: baseCwd,
    files: currentFiles,
    git: currentGit,
    envPins: currentEnvPins,
  };
  const actualDigest = sha256Digest(actualCore);

  if (changedFields.length > 0 || actualDigest !== expectedSnapshot.digest) {
    throw new SecurityInvariantError(
      `Live execution state drifted since approval (${changedFields.join(", ") || "digest mismatch"}). Execution blocked.`,
      {
        code: "ACTION_STATE_DRIFT",
        statusCode: 409,
        details: {
          expectedDigest: expectedSnapshot.digest,
          actualDigest,
          changedFields,
        },
      },
    );
  }

  return { verified: true, digest: actualDigest };
}
