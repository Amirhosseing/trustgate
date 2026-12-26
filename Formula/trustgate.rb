class Trustgate < Formula
  desc "Offline CI-to-cloud OIDC identity trust audit for GitHub Actions and AWS IAM"
  homepage "https://github.com/Amirhosseing/trustgate"
  version "0.2.1"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.2.1/trustgate_0.2.1_darwin_arm64.tar.gz"
      sha256 "e3e56e5730683d5c4bf5a9bdcaacdbb53fb72f367080a42142e05670e0921ece"
    else
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.2.1/trustgate_0.2.1_darwin_amd64.tar.gz"
      sha256 "1fef75f6fe60bb251073d850a484979936042b59c57525511eeaab1109991e89"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.2.1/trustgate_0.2.1_linux_arm64.tar.gz"
      sha256 "7bedf5a589682f2373c77d75584683d6f6842a055e7658704266773957335d3e"
    else
      url "https://github.com/Amirhosseing/trustgate/releases/download/v0.2.1/trustgate_0.2.1_linux_amd64.tar.gz"
      sha256 "ea0d79b30d86055a73f38a67c30d0b7b07e2d0cf69a3b82adc7c4a5cccc93631"
    end
  end

  def install
    bin.install Dir["*/trustgate"].first => "trustgate"
  end

  test do
    assert_match "trustgate 0.2.1", shell_output("#{bin}/trustgate version")
  end
end
