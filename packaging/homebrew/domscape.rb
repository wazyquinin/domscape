class Domscape < Formula
  desc "Zero-pixel C++23 AI-agent-native web browser (0 MB idle Chrome RAM)"
  homepage "https://github.com/wazyquinin/domscape"
  head "https://github.com/wazyquinin/domscape.git", branch: "main"
  license "MIT"

  depends_on "cmake" => :build
  depends_on "ninja" => :build
  depends_on "pkg-config" => :build
  depends_on "brotli"
  depends_on "openssl@3"
  depends_on "zstd"

  def install
    system "cmake", "-S", ".", "-B", "build", "-G", "Ninja",
           "-DCMAKE_BUILD_TYPE=Release", *std_cmake_args
    system "cmake", "--build", "build", "--target", "domscape", "-j#{ENV.make_jobs}"
    bin.install "build/domscape"
    (pkgshare/"models").install "models/dsocr01_cursive.bin"
  end

  test do
    assert_path_exists pkgshare/"models/dsocr01_cursive.bin"
    assert_match "domscape", shell_output("#{bin}/domscape cli 2>&1", 1)
    assert_match "ok=100", shell_output("#{bin}/domscape bench --bulk 100 --concurrency 16")
  end
end
