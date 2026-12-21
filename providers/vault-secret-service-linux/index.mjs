import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Parses a Linux Secret Service (`secret-tool`) vault_ref (`secret-service:<service>/<account>`,
 * `<service>/<account>`, or `<service>`). Rejects control chars and leading `-`.
 */
export function parseLinuxSecretRef(vaultRef) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid Linux Secret Service vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("Linux Secret Service vault_ref contains control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  let raw = vaultRef.trim();
  if (raw.startsWith("secret-service:")) {
    raw = raw.slice("secret-service:".length).trim();
  }
  if (!raw) {
    throw new SecurityInvariantError("Linux Secret Service vault_ref cannot be empty.", {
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
      throw new SecurityInvariantError("Linux Secret Service vault_ref with '/' must include both service and account.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
  } else {
    service = raw;
  }

  if (service.startsWith("-") || (account !== null && account.startsWith("-"))) {
    throw new SecurityInvariantError("Linux Secret Service vault_ref attributes must not start with '-'.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  return { service, account };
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

/**
 * Local zero-dependency Linux Secret Service (`secret-tool lookup`) blind-fill secretResolver.
 */
export function createLinuxSecretServiceResolver({
  platform = process.platform,
  execFileFn = execFile,
  timeoutMs = 5000,
  secretToolBin = "secret-tool",
} = {}) {
  return async function resolveLinuxSecret({ vaultRef } = {}) {
    const { service, account } = parseLinuxSecretRef(vaultRef);
    if (platform !== "linux") {
      return {
        ok: false,
        secret: null,
        code: "UNSUPPORTED_PLATFORM",
        status: "unavailable",
        provider: "secret-service-linux",
        message: "Linux Secret Service provider requires Linux (`secret-tool`).",
      };
    }

    const args = ["lookup", "service", service];
    if (account) {
      args.push("account", account);
    }

    try {
      const { stdout } = await runExec(execFileFn, secretToolBin, args, {
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 64 * 1024,
      });
      const secret = String(stdout ?? "").replace(/\r?\n$/, "");
      if (!secret) {
        return {
          ok: false,
          secret: null,
          code: "SECRET_SERVICE_NOT_FOUND",
          status: "missing",
          provider: "secret-service-linux",
          message: "No Linux Secret Service entry matched the requested attributes.",
        };
      }
      return { ok: true, secret, provider: "secret-service-linux" };
    } catch (err) {
      const unavailable = err?.code === "ENOENT";
      return {
        ok: false,
        secret: null,
        code: unavailable ? "SECRET_SERVICE_UNAVAILABLE" : "SECRET_SERVICE_NOT_FOUND",
        status: unavailable ? "unavailable" : "missing",
        provider: "secret-service-linux",
        message: unavailable
          ? "Linux `secret-tool` (libsecret-tools) is not installed."
          : "No Linux Secret Service entry matched or keyring is locked.",
      };
    }
  };
}
