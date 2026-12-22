import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Parses and validates a 1Password CLI vault_ref (`op://vault/item/field`,
 * `op:<vault>/<item>/<field>`, or `<vault>/<item>` defaulting field to `password`).
 * Rejects control characters and leading `-` to prevent CLI flag injection.
 */
export function parseOnePasswordRef(vaultRef) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid 1Password vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("1Password vault_ref contains disallowed control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  let raw = vaultRef.trim();
  if (!raw) {
    throw new SecurityInvariantError("1Password vault_ref cannot be empty.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let body;
  if (raw.startsWith("op://")) {
    body = raw.slice("op://".length);
  } else if (raw.startsWith("op:")) {
    body = raw.slice("op:".length).trim();
  } else {
    body = raw;
  }

  const parts = body.split("/").map((p) => p.trim()).filter(Boolean);
  if (parts.length < 2 || parts.length > 4) {
    throw new SecurityInvariantError(
      "1Password vault_ref must be `op://<vault>/<item>/<field>` or `<vault>/<item>`.",
      { code: "INVALID_VAULT_REF", statusCode: 400 },
    );
  }

  if (parts.some((p) => p.startsWith("-"))) {
    throw new SecurityInvariantError("1Password vault_ref segments must not start with '-'.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  const normalizedParts = parts.length === 2 ? [...parts, "password"] : parts;
  return {
    opUri: `op://${normalizedParts.join("/")}`,
    vault: normalizedParts[0],
    item: normalizedParts[1],
    field: normalizedParts.slice(2).join("/"),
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

function classifyOpError(err) {
  const msg = String(err?.stderr || err?.message || "");
  if (err?.code === "ENOENT" || /ENOENT|not found|command not found/i.test(msg)) {
    return { code: "ONEPASSWORD_UNAVAILABLE", status: "unavailable", message: "1Password CLI (`op`) is not installed." };
  }
  if (/not signed in|account is not signed in|authorization|biometric|locked/i.test(msg)) {
    return {
      code: "ONEPASSWORD_LOCKED",
      status: "missing",
      message: "1Password CLI is locked or not signed in; run `op signin` or enable desktop app integration.",
    };
  }
  return {
    code: "ONEPASSWORD_ITEM_NOT_FOUND",
    status: "missing",
    message: "No 1Password item matched the requested reference.",
  };
}

/**
 * Local zero-dependency 1Password CLI (`op`) blind-fill secretResolver.
 */
export function createOnePasswordSecretResolver({
  execFileFn = execFile,
  env = process.env,
  timeoutMs = 5000,
  opBin = "op",
} = {}) {
  return async function resolveOnePasswordSecret({ vaultRef } = {}) {
    const { opUri, vault, item, field } = parseOnePasswordRef(vaultRef);
    const isTotp = /^(?:totp|otp)$/i.test(field);
    const args = isTotp
      ? ["item", "get", item, "--vault", vault, "--otp"]
      : ["read", "--no-newline", opUri];
    try {
      const { stdout } = await runExec(execFileFn, opBin, args, {
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 64 * 1024,
        env,
      });
      const secret = isTotp ? String(stdout ?? "").trim() : String(stdout ?? "");
      if (!secret) {
        return {
          ok: false,
          secret: null,
          code: "ONEPASSWORD_ITEM_NOT_FOUND",
          status: "missing",
          provider: "1password-cli",
          message: "1Password returned an empty value for the requested reference.",
        };
      }
      return { ok: true, secret, provider: "1password-cli" };
    } catch (err) {
      const info = classifyOpError(err);
      return {
        ok: false,
        secret: null,
        code: info.code,
        status: info.status,
        provider: "1password-cli",
        message: info.message,
      };
    }
  };
}
