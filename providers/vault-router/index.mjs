import { createOnePasswordSecretResolver } from "../vault-1password-cli/index.mjs";
import { createBitwardenSecretResolver } from "../vault-bitwarden-cli/index.mjs";
import { createKeePassXcSecretResolver } from "../vault-keepassxc-cli/index.mjs";
import { createKeychainSecretResolver } from "../vault-keychain-macos/index.mjs";
import { createPassGpgSecretResolver } from "../vault-pass-gpg/index.mjs";
import { createLinuxSecretServiceResolver } from "../vault-secret-service-linux/index.mjs";
import { createWinCredSecretResolver } from "../vault-wincred-windows/index.mjs";

/**
 * Unified cross-platform secretResolver routing `vault_ref` by explicit prefix
 * (`op://`, `op:`, `bw:`, `keepassxc://`, `keepassxc:`, `pass://`, `pass:`,
 * `keychain:`, `secret-service:`, `wincred:`),
 * optional `OPENTIARA_VAULT_PROVIDER` env override, or native OS vault default.
 */
export function createDefaultSecretResolver({
  platform = process.platform,
  env = process.env,
  resolvers = {},
} = {}) {
  const onePassword = resolvers.onePassword || createOnePasswordSecretResolver({ env });
  const bitwarden = resolvers.bitwarden || createBitwardenSecretResolver({ env });
  const keepassxc = resolvers.keepassxc || createKeePassXcSecretResolver({ env });
  const passGpg = resolvers.pass || createPassGpgSecretResolver({ env });
  const keychain = resolvers.keychain || createKeychainSecretResolver({ platform });
  const linuxSecretService = resolvers.linuxSecretService || createLinuxSecretServiceResolver({ platform });
  const winCred = resolvers.winCred || createWinCredSecretResolver({ platform, env });

  const envOverride = String(env?.OPENTIARA_VAULT_PROVIDER || "").trim().toLowerCase();

  return async function resolveRoutedSecret(request = {}) {
    const rawRef = String(request?.vaultRef || "").trim();

    if (rawRef.startsWith("op://") || rawRef.startsWith("op:")) {
      return onePassword(request);
    }
    if (rawRef.startsWith("bw:")) {
      return bitwarden(request);
    }
    if (rawRef.startsWith("keepassxc://") || rawRef.startsWith("keepassxc:")) {
      return keepassxc(request);
    }
    if (rawRef.startsWith("pass://") || rawRef.startsWith("pass:")) {
      return passGpg(request);
    }
    if (rawRef.startsWith("keychain:")) {
      return keychain(request);
    }
    if (rawRef.startsWith("secret-service:")) {
      return linuxSecretService(request);
    }
    if (rawRef.startsWith("wincred:")) {
      return winCred(request);
    }

    if (envOverride === "1password" || envOverride === "op") return onePassword(request);
    if (envOverride === "bitwarden" || envOverride === "bw") return bitwarden(request);
    if (envOverride === "keepassxc" || envOverride === "keepassxc-cli") return keepassxc(request);
    if (envOverride === "pass" || envOverride === "pass-gpg") return passGpg(request);
    if (envOverride === "keychain") return keychain(request);
    if (envOverride === "secret-service") return linuxSecretService(request);
    if (envOverride === "wincred") return winCred(request);

    if (platform === "darwin") return keychain(request);
    if (platform === "linux") return linuxSecretService(request);
    if (platform === "win32") return winCred(request);

    return {
      ok: false,
      secret: null,
      code: "UNSUPPORTED_PLATFORM",
      status: "unavailable",
      message: `No native OS vault provider available for platform "${platform}". Use op://, bw:, keepassxc://, or pass:// prefix.`,
    };
  };
}
