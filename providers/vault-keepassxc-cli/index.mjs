import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const CUSTOM_ATTR_RE = /^[A-Za-z0-9._-]{1,64}$/;
const CANONICAL_ATTRS = new Map([
  ["password", "Password"],
  ["username", "UserName"],
  ["url", "URL"],
  ["notes", "Notes"],
  ["totp", "totp"],
  ["otp", "totp"],
]);

function normalizeAttribute(rawAttr) {
  const trimmed = String(rawAttr || "").trim();
  if (!trimmed || trimmed.startsWith("-")) {
    throw new SecurityInvariantError("KeePassXC attribute must not be empty or start with '-'.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  const canonical = CANONICAL_ATTRS.get(trimmed.toLowerCase());
  if (canonical) return canonical;
  if (!CUSTOM_ATTR_RE.test(trimmed)) {
    throw new SecurityInvariantError("KeePassXC attribute contains unsupported characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  return trimmed;
}

/**
 * Parses and validates a KeePassXC CLI vault_ref (`keepassxc://<entry>`,
 * `keepassxc://<entry>#<attribute>`, `keepassxc://<entry>/<field>`, or
 * `keepassxc:<entry>`). Rejects control characters, traversal, and leading `-`.
 */
export function parseKeePassXcRef(vaultRef) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid KeePassXC vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("KeePassXC vault_ref contains disallowed control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let raw = vaultRef.trim();
  if (raw.startsWith("keepassxc://")) {
    raw = raw.slice("keepassxc://".length).trim();
  } else if (raw.startsWith("keepassxc:")) {
    raw = raw.slice("keepassxc:".length).trim();
  }

  if (!raw) {
    throw new SecurityInvariantError("KeePassXC vault_ref cannot be empty.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  let entryPart = raw;
  let attribute = "Password";

  const hashIdx = raw.indexOf("#");
  if (hashIdx !== -1) {
    if (raw.indexOf("#", hashIdx + 1) !== -1) {
      throw new SecurityInvariantError("KeePassXC vault_ref may contain at most one '#attribute' suffix.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
    entryPart = raw.slice(0, hashIdx).trim();
    attribute = normalizeAttribute(raw.slice(hashIdx + 1));
  } else {
    const slashIdx = raw.lastIndexOf("/");
    if (slashIdx > 0) {
      const maybeEntry = raw.slice(0, slashIdx).trim();
      const maybeField = raw.slice(slashIdx + 1).trim().toLowerCase();
      if (maybeEntry && CANONICAL_ATTRS.has(maybeField)) {
        entryPart = maybeEntry;
        attribute = CANONICAL_ATTRS.get(maybeField);
      }
    }
  }

  if (!entryPart || entryPart.includes("\\") || entryPart.startsWith("/")) {
    throw new SecurityInvariantError("KeePassXC entry path must be a relative non-empty path.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }

  const segments = entryPart.split("/");
  if (segments.some((seg) => !seg || seg === "." || seg === ".." || seg.startsWith("-"))) {
    throw new SecurityInvariantError(
      "KeePassXC entry segments must not be empty, '.', '..', or start with '-'.",
      { code: "INVALID_VAULT_REF", statusCode: 400 },
    );
  }

  return {
    entry: segments.join("/"),
    attribute,
    isTotp: attribute === "totp",
  };
}

function validateCliPath(value, label) {
  if (CONTROL_CHAR_RE.test(value) || value.startsWith("-")) {
    throw new SecurityInvariantError(`${label} must not contain control characters or start with '-'.`, {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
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

function classifyKeePassXcError(err) {
  const msg = String(err?.stderr || err?.message || "");
  if (err?.code === "ENOENT" || /ENOENT|not found|command not found/i.test(msg)) {
    return {
      code: "KEEPASSXC_UNAVAILABLE",
      status: "unavailable",
      message: "KeePassXC CLI (`keepassxc-cli`) is not installed.",
    };
  }
  if (/invalid credentials|wrong password|unable to open|locked|hmac|decrypt/i.test(msg)) {
    return {
      code: "KEEPASSXC_LOCKED",
      status: "missing",
      message: "KeePassXC database could not be unlocked; verify keyfile or unlock credentials.",
    };
  }
  return {
    code: "KEEPASSXC_NOT_FOUND",
    status: "missing",
    message: "No KeePassXC entry matched the requested reference.",
  };
}

/**
 * Local zero-dependency KeePassXC CLI (`keepassxc-cli`) blind-fill secretResolver.
 * Strictly invokes `execFile` with `shell: false` and never logs secrets in errors.
 */
export function createKeePassXcSecretResolver({
  execFileFn = execFile,
  env = process.env,
  timeoutMs = 5000,
  keepassxcBin = "keepassxc-cli",
  dbPath = null,
  keyFile = null,
} = {}) {
  return async function resolveKeePassXcSecret({ vaultRef } = {}) {
    const { entry, attribute, isTotp } = parseKeePassXcRef(vaultRef);
    const resolvedDb = String(dbPath ?? env?.OPENTIARA_KEEPASSXC_DB ?? env?.KEEPASSXC_DB ?? "").trim();
    if (!resolvedDb) {
      return {
        ok: false,
        secret: null,
        code: "KEEPASSXC_DB_UNCONFIGURED",
        status: "unavailable",
        provider: "keepassxc-cli",
        message: "Set OPENTIARA_KEEPASSXC_DB to your local .kdbx database path.",
      };
    }
    validateCliPath(resolvedDb, "KeePassXC database path");

    const resolvedKeyFile = String(keyFile ?? env?.OPENTIARA_KEEPASSXC_KEYFILE ?? "").trim();
    if (resolvedKeyFile) {
      validateCliPath(resolvedKeyFile, "KeePassXC keyfile path");
    }

    const args = isTotp ? ["show", "-q", "-t"] : ["show", "-q", "-s", "-a", attribute];
    if (env?.OPENTIARA_KEEPASSXC_NO_PASSWORD === "1") {
      args.push("--no-password");
    }
    if (resolvedKeyFile) {
      args.push("-k", resolvedKeyFile);
    }
    args.push("--", resolvedDb, entry);

    try {
      const { stdout } = await runExec(execFileFn, keepassxcBin, args, {
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 64 * 1024,
        shell: false,
        env,
      });
      const secret = isTotp ? String(stdout ?? "").trim() : String(stdout ?? "").replace(/\r?\n$/, "");
      if (!secret) {
        return {
          ok: false,
          secret: null,
          code: "KEEPASSXC_NOT_FOUND",
          status: "missing",
          provider: "keepassxc-cli",
          message: "KeePassXC returned an empty value for the requested entry.",
        };
      }
      return { ok: true, secret, provider: "keepassxc-cli" };
    } catch (err) {
      const info = classifyKeePassXcError(err);
      return {
        ok: false,
        secret: null,
        code: info.code,
        status: info.status,
        provider: "keepassxc-cli",
        message: info.message,
      };
    }
  };
}
