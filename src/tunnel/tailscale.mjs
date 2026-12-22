import { spawnSync } from "node:child_process";

const TS_NET_HOST_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ts\.net$/i;

/**
 * Resolves the local machine's permanent Tailscale MagicDNS hostname (`*.ts.net`).
 */
export function resolveTailscaleDnsName({
  binary = "tailscale",
  spawnSyncFn = spawnSync,
} = {}) {
  const res = spawnSyncFn(binary, ["status", "--json"], {
    encoding: "utf8",
    timeout: 8000,
    shell: false,
  });
  if (res.error) {
    throw new Error(
      `Failed to run "${binary}": ${res.error.message}. Install Tailscale for permanent HTTPS phone pairing.`,
    );
  }
  if (res.status !== 0) {
    const detail = String(res.stderr || res.stdout || "").trim();
    throw new Error(
      `Tailscale is not connected (exit ${res.status})${detail ? `: ${detail}` : ""}. Run "tailscale up" first.`,
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(String(res.stdout || "{}"));
  } catch (err) {
    throw new Error(`Unable to parse "tailscale status --json": ${err.message}`);
  }

  const rawDns = String(parsed?.Self?.DNSName || "")
    .trim()
    .replace(/\.$/, "");
  if (!rawDns || !TS_NET_HOST_RE.test(rawDns)) {
    throw new Error(
      `Tailscale MagicDNS hostname is missing or invalid ("${rawDns || "empty"}"). Enable MagicDNS & HTTPS certificates in your Tailscale admin console.`,
    );
  }
  return rawDns.toLowerCase();
}

/**
 * Configures permanent, zero-public-port Tailscale Serve HTTPS forwarding to OpenTiara's loopback port.
 * Unlike ephemeral Quick Tunnels, `https://<machine>.ts.net` never changes across restarts,
 * keeping phone PWA Home Screen icons, sessions, and Web Push subscriptions valid permanently.
 */
export function startTailscaleServe({
  port,
  binary = "tailscale",
  spawnSyncFn = spawnSync,
  keepOnStop = true,
} = {}) {
  const numPort = Number(port);
  if (!Number.isInteger(numPort) || numPort < 1 || numPort > 65535) {
    throw new Error(`Invalid port for Tailscale Serve: ${port}`);
  }

  const dnsName = resolveTailscaleDnsName({ binary, spawnSyncFn });
  const target = `http://127.0.0.1:${numPort}`;
  const serveRes = spawnSyncFn(binary, ["serve", "--bg", "--https=443", target], {
    encoding: "utf8",
    timeout: 10_000,
    shell: false,
  });
  if (serveRes.error) {
    throw new Error(`Failed to start Tailscale Serve: ${serveRes.error.message}`);
  }
  if (serveRes.status !== 0) {
    const detail = String(serveRes.stderr || serveRes.stdout || "").trim();
    throw new Error(
      `Tailscale Serve failed (exit ${serveRes.status})${detail ? `: ${detail}` : ""}. Ensure HTTPS certificates are enabled in Tailscale admin settings.`,
    );
  }

  return {
    publicUrl: `https://${dnsName}`,
    permanent: true,
    stop() {
      if (keepOnStop) return;
      try {
        spawnSyncFn(binary, ["serve", "--https=443", "off"], {
          stdio: "ignore",
          timeout: 5000,
          shell: false,
        });
      } catch {
        // Ignore cleanup errors
      }
    },
  };
}
