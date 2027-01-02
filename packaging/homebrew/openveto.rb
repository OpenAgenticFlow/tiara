class Openveto < Formula
  desc "Open-source Human Sidecar (MCP) for AI agents — Blind OTP, Live Takeover & PAUSED_FOR_HUMAN"
  homepage "https://github.com/OpenAgenticFlow/openveto"
  url "https://github.com/OpenAgenticFlow/openveto/archive/refs/tags/v1.1.0.tar.gz"
  version "1.1.0"
  license "Apache-2.0"
  head "https://github.com/OpenAgenticFlow/openveto.git", branch: "main"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"src/cli.mjs" => "openveto"
    bin.install_symlink libexec/"src/cli.mjs" => "tiara"
  end

  test do
    output = shell_output("#{bin}/openveto --help")
    assert_match "OpenVeto", output
  end
end
