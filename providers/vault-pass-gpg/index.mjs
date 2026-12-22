import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const FIELD_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

/**
 * Parses and validates a Unix `pass` (GPG password-store) vault_ref (`pass://<entry>`,
 * `pass://<entry>#<field>`, or `pass:<entry>`). Rejects control chars, absolute paths,
 * path traversal (`..`), and leading `-` option injection.
 */
export function parsePassRef(vaultRef) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid pass vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("pass vault_ref contains disallowed control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let raw = vaultRef.trim();
  if (raw.startsWith("pass://")) {
    raw = raw.slice("pass://".length).trim();
  } else if (raw.startsWith("pass:")) {
    raw = raw.slice("pass:".length).trim();
  }

  if (!raw) {
    throw new SecurityInvariantError("pass vault_ref cannot be empty.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let entryPart = raw;
  let field = "password";
  const hashIdx = raw.indexOf("#");
  if (hashIdx !== -1) {
    if (raw.indexOf("#", hashIdx + 1) !== -1) {
      throw new SecurityInvariantError("pass vault_ref may contain at most one '#field' suffix.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
    entryPart = raw.slice(0, hashIdx).trim();
    field = raw.slice(hashIdx + 1).trim();
    if (!field || field.startsWith("-") || !FIELD_NAME_RE.test(field)) {
      throw new SecurityInvariantError("pass vault_ref field must be alphanumeric/._- and not start with '-'.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
  }

  if (!entryPart || entryPart.startsWith("/") || entryPart.includes("\\")) {
    throw new SecurityInvariantError("pass entry path must be a relative non-empty path.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  const segments = entryPart.split("/");
  if (segments.some((seg) => !seg || seg === "." || seg === ".." || seg.startsWith("-"))) {
    throw new SecurityInvariantError(
      "pass entry segments must not be empty, '.', '..', or start with '-'.",
      { code: "INVALID_VAULT_REF", statusCode: 400 },
    );
  }

  return {
    entry: segments.join("/"),
    field,
    isTotp: /^(?:totp|otp)$/i.test(field),
  };
}

function runExec(execFileFn, file, args, options) {
  if (execFileFn === execFile || execFileFn.length >= 4) {
    return new Promise((resolve, reject) => {
      execFileFn(file, args, options, (err, stdout, stderr) => {
        if (err) {
          err.stdout = err.stdout ?? stdout;
          err.stderr = err.stderr ?? stderr;
          reject(err);
        } else {
          resolve({ stdout: stdout ?? "", stderr: stderr ?? "" });
        }
      });
    });
  }
  return Promise.resolve(execFileFn(file, args, options)).then((res) =>
    typeof res === "string" ? { stdout: res, stderr: "" } : { stdout: res?.stdout ?? "", stderr: res?.stderr ?? "" },
  );
}

function classifyPassError(err) {
  const msg = String(err?.stderr || err?.message || "");
  if (err?.code === "ENOENT" || /ENOENT|not found|command not found/i.test(msg)) {
    return {
      code: "PASS_UNAVAILABLE",
      status: "unavailable",
      message: "Unix `pass` CLI is not installed.",
    };
  }
  if (/gpg:|decryption failed|no secret key|pinentry|cancelled|bad passphrase/i.test(msg)) {
    return {
      code: "PASS_GPG_LOCKED",
      status: "missing",
      message: "GPG key is locked or unavailable; unlock gpg-agent and retry.",
    };
  }
  return {
    code: "PASS_NOT_FOUND",
    status: "missing",
    message: "No password-store entry matched the requested reference.",
  };
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Local zero-dependency Unix `pass` (GPG password-store) blind-fill secretResolver.
 * Reads only line 1 for default passwords (ignoring metadata lines 2+), supports
 * `#<key>` metadata lookup and `#totp` (`pass otp`), and never leaks secrets in errors.
 */
export function createPassGpgSecretResolver({
  execFileFn = execFile,
  env = process.env,
  timeoutMs = 5000,
  passBin = "pass",
} = {}) {
  return async function resolvePassSecret({ vaultRef } = {}) {
    const { entry, field, isTotp } = parsePassRef(vaultRef);
    const args = isTotp ? ["otp", "--", entry] : ["show", "--", entry];

    try {
      const { stdout } = await runExec(execFileFn, passBin, args, {
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 64 * 1024,
        shell: false,
        env,
      });

      const rawOutput = String(stdout ?? "");
      const lowerField = field.toLowerCase();
      let secret = "";

      if (isTotp) {
        secret = rawOutput.trim();
      } else if (lowerField === "raw") {
        secret = rawOutput.replace(/\r?\n$/, "");
      } else if (lowerField === "password") {
        secret = rawOutput.split(/\r?\n/)[0] ?? "";
      } else {
        const lines = rawOutput.split(/\r?\n/).slice(1);
        const keyRe = new RegExp(`^\\s*${escapeRegExp(field)}\\s*:\\s*(.+)$`, "i");
        for (const line of lines) {
          const match = line.match(keyRe);
          if (match) {
            secret = match[1].trim();
            break;
          }
        }
        if (!secret) {
          return {
            ok: false,
            secret: null,
            code: "PASS_FIELD_NOT_FOUND",
            status: "missing",
            provider: "pass-gpg",
            message: `Requested metadata field "${field}" was not found in the pass entry.`,
          };
        }
      }

      if (!secret) {
        return {
          ok: false,
          secret: null,
          code: "PASS_NOT_FOUND",
          status: "missing",
          provider: "pass-gpg",
          message: "pass returned an empty value for the requested entry.",
        };
      }

      return { ok: true, secret, provider: "pass-gpg" };
    } catch (err) {
      const info = classifyPassError(err);
      return {
        ok: false,
        secret: null,
        code: info.code,
        status: info.status,
        provider: "pass-gpg",
        message: info.message,
      };
    }
  };
}
