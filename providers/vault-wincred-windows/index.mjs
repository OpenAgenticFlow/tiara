import { execFile } from "node:child_process";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

// Static P/Invoke script reading strictly from env:OPENTIARA_WINCRED_TARGET (zero string interpolation!)
const WINCRED_PS_SCRIPT = [
  "$target = $env:OPENTIARA_WINCRED_TARGET;",
  "if ([string]::IsNullOrWhiteSpace($target)) { exit 2 }",
  "$sig = '[DllImport(\"advapi32.dll\", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CredReadW(string target, int type, int flags, out IntPtr cred); [DllImport(\"advapi32.dll\", SetLastError=true)] public static extern void CredFree(IntPtr cred); [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct CREDENTIAL { public uint Flags; public uint Type; public string TargetName; public string Comment; public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist; public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }';",
  "$t = Add-Type -MemberDefinition $sig -Name 'TiaraCred' -Namespace 'OpenTiara' -PassThru;",
  "$ptr = [IntPtr]::Zero;",
  "if (-not $t::CredReadW($target, 1, 0, [ref]$ptr)) { exit 3 }",
  "try { $c = [System.Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [Type]($t.GetNestedType('CREDENTIAL'))); $bytes = New-Object byte[] $c.CredentialBlobSize; [System.Runtime.InteropServices.Marshal]::Copy($c.CredentialBlob, $bytes, 0, [int]$c.CredentialBlobSize); [Console]::Out.Write([System.Text.Encoding]::Unicode.GetString($bytes)); } finally { $t::CredFree($ptr) }",
].join(" ");

/**
 * Parses a Windows Credential Manager vault_ref (`wincred:<target>` or `<service>/<account>`).
 * Rejects control characters and leading `-`.
 */
export function parseWinCredRef(vaultRef) {
  if (typeof vaultRef !== "string") {
    throw new SecurityInvariantError("Invalid Windows Credential Manager vault_ref.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  if (CONTROL_CHAR_RE.test(vaultRef)) {
    throw new SecurityInvariantError("Windows Credential Manager vault_ref contains control characters.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  let target = vaultRef.trim();
  if (target.startsWith("wincred:")) {
    target = target.slice("wincred:".length).trim();
  }
  if (!target || target.startsWith("-")) {
    throw new SecurityInvariantError("Windows Credential Manager target must not be empty or start with '-'.", {
      code: "INVALID_VAULT_REF",
      statusCode: 400,
    });
  }
  return { target };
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
 * Local zero-dependency Windows Credential Manager blind-fill secretResolver.
 * Passes target strictly via OPENTIARA_WINCRED_TARGET env var (zero shell interpolation).
 */
export function createWinCredSecretResolver({
  platform = process.platform,
  execFileFn = execFile,
  env = process.env,
  timeoutMs = 5000,
  powershellBin = "powershell.exe",
} = {}) {
  return async function resolveWinCredSecret({ vaultRef } = {}) {
    const { target } = parseWinCredRef(vaultRef);
    if (platform !== "win32") {
      return {
        ok: false,
        secret: null,
        code: "UNSUPPORTED_PLATFORM",
        status: "unavailable",
        provider: "wincred-windows",
        message: "Windows Credential Manager provider requires Windows (`win32`).",
      };
    }

    try {
      const { stdout } = await runExec(
        execFileFn,
        powershellBin,
        ["-NoProfile", "-NonInteractive", "-Command", WINCRED_PS_SCRIPT],
        {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 64 * 1024,
          env: { ...env, OPENTIARA_WINCRED_TARGET: target },
        },
      );
      const secret = String(stdout ?? "");
      if (!secret) {
        return {
          ok: false,
          secret: null,
          code: "WINCRED_NOT_FOUND",
          status: "missing",
          provider: "wincred-windows",
          message: "No Windows Credential Manager entry matched the requested target.",
        };
      }
      return { ok: true, secret, provider: "wincred-windows" };
    } catch (err) {
      const unavailable = err?.code === "ENOENT";
      return {
        ok: false,
        secret: null,
        code: unavailable ? "WINCRED_UNAVAILABLE" : "WINCRED_NOT_FOUND",
        status: unavailable ? "unavailable" : "missing",
        provider: "wincred-windows",
        message: unavailable
          ? "PowerShell runtime is unavailable for Windows Credential Manager lookup."
          : "No Windows Credential Manager entry matched the requested target.",
      };
    }
  };
}
