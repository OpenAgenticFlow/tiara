import { spawn } from "node:child_process";

const TRYCLOUDFLARE_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;

/**
 * Spawns an outbound-only Cloudflare Quick Tunnel (`cloudflared`) pointing at
 * OpenTiara's loopback server so iPhones and Androids can pair cleanly over 5G
 * with zero open firewall or router ports.
 */
export function startCloudflareTunnel({
  host = "127.0.0.1",
  port,
  binary = "cloudflared",
  timeoutMs = 15_000,
} = {}) {
  return new Promise((resolve, reject) => {
    const targetUrl = `http://${host}:${port}`;
    const child = spawn(binary, ["tunnel", "--url", targetUrl, "--no-autoupdate"], {
      stdio: ["ignore", "pipe", "pipe"],
    });

    let settled = false;
    let combined = "";

    const stop = () => {
      if (!child.killed) {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore cleanup errors
        }
      }
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      stop();
      reject(
        new Error(
          `Timed out waiting for cloudflared tunnel URL (${timeoutMs}ms). Ensure cloudflared is installed and online.`,
        ),
      );
    }, timeoutMs);
    timer.unref?.();

    const inspectChunk = (chunk) => {
      combined += chunk.toString("utf8");
      const match = combined.match(TRYCLOUDFLARE_RE);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          publicUrl: match[0],
          permanent: false,
          stop,
        });
      }
    };

    child.stdout.on("data", inspectChunk);
    child.stderr.on("data", inspectChunk);

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new Error(
          `Failed to start "${binary}": ${err.message}. Install via "brew install cloudflared".`,
        ),
      );
    });

    child.on("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`cloudflared exited early (code ${code}) before assigning a tunnel URL.`));
    });
  });
}

/**
 * Starts a permanent Named Cloudflare Tunnel using `TUNNEL_TOKEN` passed strictly via
 * process environment (never CLI argv, so `ps` cannot expose the token).
 */
export function startNamedCloudflareTunnel({
  host = "127.0.0.1",
  port,
  tunnelToken,
  publicUrl,
  binary = "cloudflared",
  spawnFn = spawn,
  timeoutMs = 15_000,
} = {}) {
  const cleanToken = String(tunnelToken || "").trim();
  if (!cleanToken) {
    throw new Error(
      "Named Cloudflare Tunnel requires a tunnel token (--tunnel-token or OPENTIARA_CLOUDFLARE_TUNNEL_TOKEN).",
    );
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(String(publicUrl || "").trim());
  } catch {
    throw new Error(
      "Named Cloudflare Tunnel requires a valid HTTPS --public-url (or OPENTIARA_PUBLIC_URL).",
    );
  }
  if (parsedUrl.protocol !== "https:" || parsedUrl.username || parsedUrl.password) {
    throw new Error(
      "Named Cloudflare Tunnel --public-url MUST use HTTPS with no embedded credentials.",
    );
  }
  const normalizedUrl = parsedUrl.origin;

  return new Promise((resolve, reject) => {
    const targetUrl = `http://${host}:${port}`;
    const child = spawnFn(
      binary,
      ["tunnel", "--no-autoupdate", "run", "--url", targetUrl],
      {
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, TUNNEL_TOKEN: cleanToken },
      },
    );

    let settled = false;
    let combined = "";

    const stop = () => {
      if (!child.killed) {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore cleanup errors
        }
      }
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      stop();
      reject(
        new Error(
          `Timed out waiting for Named Cloudflare Tunnel to connect (${timeoutMs}ms).`,
        ),
      );
    }, timeoutMs);
    timer.unref?.();

    const inspectChunk = (chunk) => {
      combined += chunk.toString("utf8");
      if (!settled && /Registered tunnel connection|Connection .* registered/i.test(combined)) {
        settled = true;
        clearTimeout(timer);
        resolve({
          publicUrl: normalizedUrl,
          permanent: true,
          stop,
        });
      }
    };

    child.stdout?.on("data", inspectChunk);
    child.stderr?.on("data", inspectChunk);

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`Failed to start "${binary}": ${err.message}`));
    });

    child.on("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`cloudflared named tunnel exited early (code ${code}).`));
    });
  });
}
