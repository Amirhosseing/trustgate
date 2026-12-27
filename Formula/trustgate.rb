class Trustgate < Formula
  desc "Offline CI-to-cloud OIDC identity trust audit for GitHub Actions and AWS IAM"
  homepage "https://github.com/Amirhosseing/trustgate"
  version "0.3.0"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.3.0/trustgate_0.3.0_darwin_arm64.tar.gz"
      sha256 "82aaf006834b166beabedd7084d2ffcbc081b37f9b6d8e44a2352eb98a12fd72"
    else
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.3.0/trustgate_0.3.0_darwin_amd64.tar.gz"
      sha256 "fba06e99fbb380e1f5ad808354eb3dd10d7a7a08ab4248ad5578057d0bcb1e91"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.3.0/trustgate_0.3.0_linux_arm64.tar.gz"
      sha256 "9e983a2a344c2378b80c0e885933efdfcd0b2db73880df78bc231d007ed53364"
    else
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.3.0/trustgate_0.3.0_linux_amd64.tar.gz"
      sha256 "797798da0817c1305c9e297a5532bdcc6c5a7f27e1a3bf0014fb7a96dbe69980"
    end
  end

  def install
    bin.install Dir["*/trustgate"].first => "trustgate"
  end

  test do
    assert_match "trustgate 0.3.0", shell_output("#{bin}/trustgate version")
  end
end
