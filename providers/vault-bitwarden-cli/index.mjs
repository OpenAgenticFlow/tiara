import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const ALLOWED_FIELDS = new Set(["password", "username", "totp", "notes"]);

/**
 * Parses and validates a Bitwarden CLI vault_ref (`bw:<item>` or `bw:<item>/<field>`
 * or `<item>`). Rejects control characters and leading `-` to prevent option injection.
 */
export function parseBitwardenRef(vaultRef) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid Bitwarden vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("Bitwarden vault_ref contains disallowed control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  let raw = vaultRef.trim();
  if (raw.startsWith("bw:")) {
    raw = raw.slice(3).trim();
  }
  if (!raw) {
    throw new SecurityInvariantError("Bitwarden vault_ref cannot be empty.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let item = raw;
  let field = "password";
  const slashIdx = raw.lastIndexOf("/");
  if (slashIdx !== -1) {
    const maybeItem = raw.slice(0, slashIdx).trim();
    const maybeField = raw.slice(slashIdx + 1).trim().toLowerCase();
    if (ALLOWED_FIELDS.has(maybeField)) {
      item = maybeItem;
      field = maybeField;
    }
  }

  if (!item || item.startsWith("-") || field.startsWith("-")) {
    throw new SecurityInvariantError("Bitwarden vault_ref item and field must not be empty or start with '-'.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  return { item, field };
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

function classifyBwError(err) {
  const msg = String(err?.stderr || err?.message || "");
  if (err?.code === "ENOENT" || /ENOENT|not found|command not found/i.test(msg)) {
    return { code: "BITWARDEN_UNAVAILABLE", status: "unavailable", message: "Bitwarden CLI (`bw`) is not installed." };
  }
  if (/vault is locked|not logged in|session key/i.test(msg)) {
    return {
      code: "BITWARDEN_LOCKED",
      status: "missing",
      message: "Bitwarden vault is locked; unlock with `export BW_SESSION=$(bw unlock --raw)`.",
    };
  }
  return {
    code: "BITWARDEN_NOT_FOUND",
    status: "missing",
    message: "No Bitwarden vault entry matched the requested item.",
  };
}

/**
 * Local zero-dependency Bitwarden CLI (`bw`) blind-fill secretResolver.
 * Never logs or returns secrets inside error messages.
 */
export function createBitwardenSecretResolver({
  execFileFn = execFile,
  env = process.env,
  timeoutMs = 5000,
  bwBin = "bw",
} = {}) {
  return async function resolveBitwardenSecret({ vaultRef } = {}) {
    const { item, field } = parseBitwardenRef(vaultRef);
    const args = ["get", field, item, "--raw"];
    try {
      const { stdout } = await runExec(execFileFn, bwBin, args, {
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 64 * 1024,
        env,
      });
      const secret = String(stdout ?? "").replace(/\r?\n$/, "");
      if (!secret) {
        return {
          ok: false,
          secret: null,
          code: "BITWARDEN_NOT_FOUND",
          status: "missing",
          provider: "bitwarden-cli",
          message: "Bitwarden returned an empty value for the requested item.",
        };
      }
      return { ok: true, secret, provider: "bitwarden-cli" };
    } catch (err) {
      const info = classifyBwError(err);
      return {
        ok: false,
        secret: null,
        code: info.code,
        status: info.status,
        provider: "bitwarden-cli",
        message: info.message,
      };
    }
  };
}
