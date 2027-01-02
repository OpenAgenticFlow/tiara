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

export function renderOpenvetoFormula({ version, tarballSha256 = null }) {
  const cleanVer = String(version || "1.1.0").replace(/^v/, "");
  const shaLine = tarballSha256 ? `\n  sha256 "${tarballSha256}"` : "";
  return `class Openveto < Formula
  desc "Open-source approval & veto layer (MCP) for AI agents — State-bound approval, 409 drift veto & DSSE receipts"
  homepage "https://github.com/OpenAgenticFlow/openveto"
  url "https://github.com/OpenAgenticFlow/openveto/archive/refs/tags/v${cleanVer}.tar.gz"${shaLine}
  version "${cleanVer}"
  license "Apache-2.0"
  head "https://github.com/OpenAgenticFlow/openveto.git", branch: "main"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"src/cli.mjs" => "openveto"
    bin.install_symlink libexec/"src/cli.mjs" => "veto"
    bin.install_symlink libexec/"src/cli.mjs" => "opentiara"
    bin.install_symlink libexec/"src/cli.mjs" => "tiara"
  end

  test do
    output = shell_output("#{bin}/openveto --help")
    assert_match "OpenVeto", output
  end
end
`;
}

export function renderVetoRsFormula({ version, tarballSha256 = null }) {
  const cleanVer = String(version || "1.1.0").replace(/^v/, "");
  const shaLine = tarballSha256 ? `\n  sha256 "${tarballSha256}"` : "";
  return `class VetoRs < Formula
  desc "Pure-Rust OpenVeto engine daemon with zeroize vault and <100 LOC HITL guard"
  homepage "https://github.com/OpenAgenticFlow/openveto"
  url "https://github.com/OpenAgenticFlow/openveto/archive/refs/tags/v${cleanVer}.tar.gz"${shaLine}
  version "${cleanVer}"
  license "Apache-2.0"
  head "https://github.com/OpenAgenticFlow/openveto.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "veto-rs")
  end

  test do
    output = shell_output("#{bin}/veto-rs guard-check --action navigate")
    assert_match "PAUSED_FOR_HUMAN", output
  end
end
`;
}

// Backward-compatible aliases
export const renderOpentiaraFormula = renderOpenvetoFormula;
export const renderTiaraRsFormula = renderVetoRsFormula;

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const args = parseArgs(process.argv.slice(2));
  const version = args.version || "1.1.0";
  const tarballSha256 = args["tarball-sha256"] || args.sha256 || null;
  const outDir = args["out-dir"] || null;

  const openvetoRb = renderOpenvetoFormula({ version, tarballSha256 });
  const vetoRsRb = renderVetoRsFormula({ version, tarballSha256 });

  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, "openveto.rb"), openvetoRb, "utf8");
    fs.writeFileSync(path.join(outDir, "veto-rs.rb"), vetoRsRb, "utf8");
    console.log(`Generated Homebrew formulas for v${version} in ${outDir}`);
  } else {
    process.stdout.write(openvetoRb);
  }
}
