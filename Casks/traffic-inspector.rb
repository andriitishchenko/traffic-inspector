cask "traffic-inspector" do
  version "1.2.2"
  sha256 "bace91ee6897704e9e92cffce6c294fbf36cdbc74d314668c8fb18d89bb7f2a4"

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
