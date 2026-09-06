# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
# Install with: brew install --formula ./packaging/homebrew/evelin.rb
class Evelin < Formula
  desc "Post-quantum remote shell, command and tunnel tools"
  homepage "https://evelin.securityops.co"
  version "4.4.0"
  license "AGPL-3.0-or-later"

  depends_on :macos
  if Hardware::CPU.arm?
    url "https://git.securityops.co/cristiancmoises/evelin/releases/download/v4.4.0/evelin-v4.4.0-macos-aarch64.tar.gz"
    sha256 "a185d25db65b63138b52e341de03eadd4f0a18a9e8f9fdfa6aca2870ccf113c2"
  else
    url "https://git.securityops.co/cristiancmoises/evelin/releases/download/v4.4.0/evelin-v4.4.0-macos-x86_64.tar.gz"
    sha256 "8c84943381fb18f6378f1978ac92922694b6cd69aa129f421784ebc6d2bdcf4f"
  end

  def install
    bin.install Dir["bin/*"]
    lib.install Dir["lib/*"] if Dir.exist?("lib")
    include.install "include/evelin.h"
    man.install Dir["share/man/*"]
    doc.install Dir["share/doc/evelin/*"]
    doc.install "BUILD-INFO.json"
  end

  def caveats
    <<~EOS
      Configure an identity, client.toml and pinned server fingerprint before
      connecting. See #{doc}/docs/en/getting-started.md or
      #{doc}/docs/pt-br/getting-started.md.
      Fixed exports and Landlock confinement require the Linux build.
      These archives are not Apple-notarized releases.
    EOS
  end

  test do
    %w[evelin-server evelin-client evelin-keygen evelin-multisig-verify].each do |name|
      assert_match version.to_s, shell_output("#{bin}/#{name} --version")
    end
  end
end
