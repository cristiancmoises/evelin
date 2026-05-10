# Homebrew formula for Evelin (post-quantum SSH replacement).
#
# This file is installed into the homebrew-evelin tap (a separate
# repository at forgejo.securityops.co/evelin/homebrew-evelin)
# by the release CI, with `sha256` and `url` filled in for each
# tagged release. Users install with:
#
#   brew tap securityops/evelin https://forgejo.securityops.co/evelin/homebrew-evelin
#   brew install evelin
#
# The formula here is the source-of-truth template; the CI
# pipeline rewrites the `url` and `sha256` lines on each release
# and pushes the result to the tap repo.

class Evelin < Formula
  desc "Post-quantum secure tunnel and SSH replacement (NIST level 5)"
  homepage "https://securityops.co/evelin"
  license "AGPL-3.0-or-later"

  # Filled in by release CI. The `version` line is rewritten too.
  version "0.2.0"
  url "https://forgejo.securityops.co/evelin/evelin/releases/download/v#{version}/evelin-v#{version}-source.tar.gz"
  sha256 "f8c11a6750a30219c8c4c6407714b96c7cd12ffba056bbed5cb594799f3c2b08"

  depends_on "rust" => :build

  def install
    # Build all binaries with the pty-shell feature.
    system "cargo", "build",
           "--workspace",
           "--release",
           "--features", "evelin-server/pty-shell,evelin-session/pty-shell"

    %w[evelin-server evelin-client evelin-agent
       evelin-keygen evelin-keyscan evelin-multisig-verify].each do |b|
      bin.install "target/release/#{b}"
    end

    # Documentation.
    doc.install "README.md", "CHANGELOG.md"
    doc.install "docs/QUICKSTART.md",
                "docs/PROTOCOL.md",
                "docs/THREAT-MODEL.md",
                "docs/OPERATING.md",
                "docs/AUDIT-CHECKLIST.md",
                "docs/SECURITY-FILECOPY.md"
  end

  def caveats
    <<~EOS
      Quick start:
        evelin-keygen --out ~/.config/evelin/id
        evelin-keyscan <server>:2200
        evelin-client trust --addr <server>:2200 --fingerprint <hex>
        evelin-client --config ~/.config/evelin/client.toml exec uname -a

      Full guide:
        #{doc}/QUICKSTART.md

      Note: the macOS Homebrew installation does NOT include the
      Landlock filesystem sandbox (Linux-only). For server
      deployments use a Linux distribution.
    EOS
  end

  test do
    # Smoke test: each binary's --version must exit 0.
    %w[evelin-server evelin-client evelin-agent
       evelin-keygen evelin-keyscan].each do |b|
      assert_match version.to_s, shell_output("#{bin}/#{b} --version")
    end

    # Functional test: round-trip a key generation.
    system "#{bin}/evelin-keygen", "--out", "#{testpath}/test.key"
    assert_predicate testpath/"test.key", :exist?
  end
end
