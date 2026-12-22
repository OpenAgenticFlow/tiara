class TiaraRs < Formula
  desc "Pure-Rust OpenTiara Human Sidecar daemon with zeroize vault and <100 LOC HITL guard"
  homepage "https://github.com/openkeep/opentiara"
  url "https://github.com/openkeep/opentiara/archive/refs/tags/v0.4.1.tar.gz"
  version "0.4.1"
  license "Apache-2.0"
  head "https://github.com/openkeep/opentiara.git", branch: "main"

  depends_on "rust" => :build

  # Note: Prebuilt static binaries (x86_64-unknown-linux-musl, aarch64-apple-darwin)
  # with SHA256SUMS.txt and SLSA provenance are published on each GitHub Release:
  # https://github.com/openkeep/opentiara/releases

  def install
    system "cargo", "install", *std_cargo_args(path: "tiara-rs")
  end

  test do
    output = shell_output("#{bin}/tiara-rs guard-check --action navigate")
    assert_match "PAUSED_FOR_HUMAN", output
  end
end
