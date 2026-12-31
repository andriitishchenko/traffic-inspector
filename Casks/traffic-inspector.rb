cask "traffic-inspector" do
  version "1.2.1"
  sha256 "2ab3033acfeff71a1a84d67cdf2308db244a499773c9f2e7ce6c1616cb0bc8fc"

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
