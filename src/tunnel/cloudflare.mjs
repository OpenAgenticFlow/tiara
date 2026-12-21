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
