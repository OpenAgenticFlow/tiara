import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Parses and validates a Keychain vault reference (`<service>` or `<service>/<account>`,
 * optionally prefixed with `keychain:`). Rejects control characters and leading `-`
 * to prevent CLI option injection against `/usr/bin/security`.
 */
export function parseVaultRef(vaultRef, origin = null) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid Keychain vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("Keychain vault_ref contains disallowed control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let raw = vaultRef.trim();
  if (raw.length === 0) {
    throw new SecurityInvariantError("Keychain vault_ref cannot be empty.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  if (raw.startsWith("keychain:")) {
    raw = raw.slice("keychain:".length).trim();
  }

  if (raw.length === 0) {
    throw new SecurityInvariantError("Keychain vault_ref cannot be empty.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let service;
  let account = null;
  const slashIdx = raw.indexOf("/");
  if (slashIdx !== -1) {
    service = raw.slice(0, slashIdx).trim();
    account = raw.slice(slashIdx + 1).trim();
    if (!service || !account) {
      throw new SecurityInvariantError("Keychain vault_ref with '/' must specify both service and account.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
  } else {
    service = raw;
  }

  if (service.startsWith("-") || (account !== null && account.startsWith("-"))) {
    throw new SecurityInvariantError("Keychain vault_ref service and account must not start with '-'.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let host = null;
  if (typeof origin === "string" && origin.trim().length > 0) {
    try {
      const hostname = new URL(origin.trim()).hostname;
      if (hostname && !hostname.startsWith("-")) {
        host = hostname;
      }
    } catch {
      host = null;
    }
  }

  return { service, account, host };
}

function runExecFile(execFileFn, file, args, options) {
  if (execFileFn.length >= 4 || execFileFn === execFile) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const maybePromise = execFileFn(file, args, options, (err, stdout, stderr) => {
        if (settled) return;
        settled = true;
        if (err) {
          err.stdout = err.stdout ?? stdout;
          err.stderr = err.stderr ?? stderr;
          reject(err);
        } else {
          resolve({ stdout: stdout ?? "", stderr: stderr ?? "" });
        }
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (res) => {
            if (settled) return;
            settled = true;
            resolve(
              typeof res === "string"
                ? { stdout: res, stderr: "" }
                : { stdout: res?.stdout ?? "", stderr: res?.stderr ?? "" },
            );
          },
          (err) => {
            if (settled) return;
            settled = true;
            reject(err);
          },
        );
      }
    });
  }

  return Promise.resolve(execFileFn(file, args, options)).then((res) =>
    typeof res === "string"
      ? { stdout: res, stderr: "" }
      : { stdout: res?.stdout ?? "", stderr: res?.stderr ?? "" },
  );
}

function classifySecurityError(err) {
  const numericCode = typeof err?.code === "number" ? err.code : Number(err?.status);
  const strCode = typeof err?.code === "string" ? err.code : "";
  const msg = String(err?.stderr || err?.message || "");

  if (
    numericCode === 44 ||
    /could not be found in the keychain|errSecItemNotFound|SecKeychainSearchCopyNext/i.test(msg)
  ) {
    return "KEYCHAIN_ITEM_NOT_FOUND";
  }

  if (
    numericCode === 36 ||
    numericCode === 51 ||
    numericCode === -128 ||
    /user interaction is not allowed|authorization|denied|canceled|cancelled|locked/i.test(msg)
  ) {
    return "KEYCHAIN_ACCESS_DENIED";
  }

  if (strCode === "ENOENT" || strCode === "EACCES" || /ENOENT|not found|unavailable/i.test(msg)) {
    return "KEYCHAIN_UNAVAILABLE";
  }

  return "KEYCHAIN_UNAVAILABLE";
}

function normalizeFallbackResult(fb) {
  if (typeof fb === "string" && fb.length > 0) {
    return { ok: true, secret: fb, provider: "fallback" };
  }
  if (fb && typeof fb === "object") {
    if (fb.ok === true && typeof fb.secret === "string" && fb.secret.length > 0) {
      return { ok: true, secret: fb.secret, provider: fb.provider || "fallback" };
    }
    if (fb.ok === false) {
      return {
        ok: false,
        secret: null,
        code: fb.code || "KEYCHAIN_ITEM_NOT_FOUND",
        message: fb.message || "Fallback secret resolver failed.",
        status: fb.status,
      };
    }
  }
  return null;
}

/**
 * Issue #2: macOS Keychain secretResolver for `tiara_request_blind_fill`.
 * Reads passwords directly in RAM via `/usr/bin/security -w` without exposing secrets in errors.
 */
export function createKeychainSecretResolver({
  execFileFn = execFile,
  platform = process.platform,
  fallbackResolver = null,
} = {}) {
  return async function resolve({ vaultRef, origin } = {}) {
    let parsed;
    try {
      parsed = parseVaultRef(vaultRef, origin);
    } catch {
      return {
        ok: false,
        secret: null,
        code: "INVALID_VAULT_REF",
        message: "Invalid Keychain vault_ref.",
      };
    }

    if (platform !== "darwin") {
      if (typeof fallbackResolver === "function") {
        return fallbackResolver({ vaultRef, origin });
      }
      return {
        ok: false,
        secret: null,
        code: "UNSUPPORTED_PLATFORM",
        message: "macOS Keychain resolver requires darwin (macOS).",
      };
    }

    const runLookup = async (args) => {
      const { stdout } = await runExecFile(execFileFn, "/usr/bin/security", args, {
        encoding: "utf8",
        timeout: 5000,
        maxBuffer: 64 * 1024,
      });
      // Strip only trailing newline(s) appended by `security -w`; preserve leading/trailing password whitespace.
      return String(stdout ?? "").replace(/\r?\n$/, "");
    };

    const genericArgs = ["find-generic-password", "-s", parsed.service];
    if (parsed.account) {
      genericArgs.push("-a", parsed.account);
    }
    genericArgs.push("-w");

    try {
      const secret = await runLookup(genericArgs);
      if (secret.length > 0) {
        return { ok: true, secret, provider: "macos_keychain" };
      }
    } catch (err) {
      const kind = classifySecurityError(err);
      if (kind !== "KEYCHAIN_ITEM_NOT_FOUND") {
        return {
          ok: false,
          secret: null,
          code: kind,
          message:
            kind === "KEYCHAIN_ACCESS_DENIED"
              ? "macOS Keychain access was denied or the keychain is locked."
              : "macOS Keychain tool (/usr/bin/security) is unavailable.",
        };
      }
    }

    // Fallback to internet-password lookup by origin hostname when no explicit account was given
    if (!parsed.account && parsed.host) {
      try {
        const internetSecret = await runLookup([
          "find-internet-password",
          "-s",
          parsed.host,
          "-w",
        ]);
        if (internetSecret.length > 0) {
          return { ok: true, secret: internetSecret, provider: "macos_keychain" };
        }
      } catch (err) {
        const kind = classifySecurityError(err);
        if (kind !== "KEYCHAIN_ITEM_NOT_FOUND") {
          return {
            ok: false,
            secret: null,
            code: kind,
            message:
              kind === "KEYCHAIN_ACCESS_DENIED"
                ? "macOS Keychain access was denied or the keychain is locked."
                : "macOS Keychain tool (/usr/bin/security) is unavailable.",
          };
        }
      }
    }

    if (typeof fallbackResolver === "function") {
      const fb = normalizeFallbackResult(await fallbackResolver({ vaultRef, origin }));
      if (fb) {
        return fb;
      }
    }

    return {
      ok: false,
      secret: null,
      code: "KEYCHAIN_ITEM_NOT_FOUND",
      message: "No macOS Keychain item matched the requested vault_ref.",
    };
  };
}
