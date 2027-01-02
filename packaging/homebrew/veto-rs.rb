class VetoRs < Formula
  desc "Pure-Rust OpenVeto Human Sidecar daemon with zeroize vault and <100 LOC HITL guard"
  homepage "https://github.com/OpenAgenticFlow/openveto"
  url "https://github.com/OpenAgenticFlow/openveto/archive/refs/tags/v1.1.0.tar.gz"
  version "1.1.0"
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
