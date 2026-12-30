cask "traffic-inspector" do
  version "1.1.0"
  sha256 "d38929e3c759b7253b923dbd3ae6c7f226916328bcfef1bc1ec95e1bbfb54532"

  url "https://github.com/andriitishchenko/traffic-inspector/releases/download/v#{version}/TrafficInspector-#{version}.pkg"
  name "Traffic Inspector"
  desc "Shows and changes the network traffic of apps and devices"
  homepage "https://andriitishchenko.github.io/traffic-inspector/"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  depends_on macos: :sequoia

  pkg "TrafficInspector-#{version}.pkg"

  uninstall quit:    "at.traffic-inspector",
            pkgutil: "at.traffic-inspector.pkg"

  zap trash: [
    "~/Library/Application Support/TrafficInspector",
    "~/Library/Preferences/at.traffic-inspector.plist",
  ]
end
