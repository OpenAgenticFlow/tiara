#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        args[key] = next;
        i += 1;
      } else {
        args[key] = true;
      }
    }
  }
  return args;
}

export function renderOpentiaraFormula({ version, tarballSha256 = null }) {
  const cleanVer = String(version || "1.0.2").replace(/^v/, "");
  const shaLine = tarballSha256 ? `\n  sha256 "${tarballSha256}"` : "";
  return `class Opentiara < Formula
  desc "Open-source Human Sidecar (MCP) for AI agents — Blind OTP, Live Takeover & PAUSED_FOR_HUMAN"
  homepage "https://github.com/OpenAgenticFlow/tiara"
  url "https://github.com/OpenAgenticFlow/tiara/archive/refs/tags/v${cleanVer}.tar.gz"${shaLine}
  version "${cleanVer}"
  license "Apache-2.0"
  head "https://github.com/OpenAgenticFlow/tiara.git", branch: "main"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"src/cli.mjs" => "opentiara"
    bin.install_symlink libexec/"src/cli.mjs" => "tiara"
  end

  test do
    output = shell_output("#{bin}/opentiara --help")
    assert_match "OpenTiara", output
  end
end
`;
}

export function renderTiaraRsFormula({ version, tarballSha256 = null }) {
  const cleanVer = String(version || "1.0.2").replace(/^v/, "");
  const shaLine = tarballSha256 ? `\n  sha256 "${tarballSha256}"` : "";
  return `class TiaraRs < Formula
  desc "Pure-Rust OpenTiara Human Sidecar daemon with zeroize vault and <100 LOC HITL guard"
  homepage "https://github.com/OpenAgenticFlow/tiara"
  url "https://github.com/OpenAgenticFlow/tiara/archive/refs/tags/v${cleanVer}.tar.gz"${shaLine}
  version "${cleanVer}"
  license "Apache-2.0"
  head "https://github.com/OpenAgenticFlow/tiara.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "tiara-rs")
  end

  test do
    output = shell_output("#{bin}/tiara-rs guard-check --action navigate")
    assert_match "PAUSED_FOR_HUMAN", output
  end
end
`;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const args = parseArgs(process.argv.slice(2));
  const version = args.version || "1.0.2";
  const tarballSha256 = args["tarball-sha256"] || args.sha256 || null;
  const outDir = args["out-dir"] || null;

  const opentiaraRb = renderOpentiaraFormula({ version, tarballSha256 });
  const tiaraRsRb = renderTiaraRsFormula({ version, tarballSha256 });

  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, "opentiara.rb"), opentiaraRb, "utf8");
    fs.writeFileSync(path.join(outDir, "tiara-rs.rb"), tiaraRsRb, "utf8");
    console.log(`Generated Homebrew formulas for v${version} in ${outDir}`);
  } else {
    process.stdout.write(opentiaraRb);
  }
}
