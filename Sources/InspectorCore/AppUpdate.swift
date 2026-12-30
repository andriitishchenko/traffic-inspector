import CryptoKit
import Foundation

/// A release of the app on GitHub, and whether its installer may be opened.
public struct AppRelease: Equatable, Sendable {
    public static let latest = URL(string: "https://api.github.com/repos/andriitishchenko/traffic-inspector/releases/latest")!

    public var version: String
    public var installer: URL
    /// Of the installer, in hex.
    public var sha256: String

    /// From GitHub's answer about one release.
    public init(github data: Data) throws {
        struct Answer: Decodable {
            struct Asset: Decodable { var name: String, digest: String?, browser_download_url: URL }
            var tag_name: String, assets: [Asset]
        }
        guard let answer = try? JSONDecoder().decode(Answer.self, from: data) else { throw StoreError("GitHub's answer about the latest release could not be read.") }
        version = answer.tag_name.hasPrefix("v") ? String(answer.tag_name.dropFirst()) : answer.tag_name
        // It becomes a file name.
        guard Self.numbers(version) != nil else { throw StoreError("The latest release has no version number.") }
        // Named by scripts/package.sh.
        let name = "TrafficInspector-\(version).pkg"
        guard let asset = answer.assets.first(where: { $0.name == name }), asset.browser_download_url.scheme == "https",
              let digest = asset.digest, digest.hasPrefix("sha256:") else { throw StoreError("Release \(version) has no installer with a checksum.") }
        installer = asset.browser_download_url
        sha256 = digest.dropFirst("sha256:".count).lowercased()
    }

    private static func numbers(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false).map { $0.allSatisfy { ("0"..."9").contains($0) } ? Int($0) : nil }
        return parts.contains(nil) ? nil : parts.compactMap { $0 }
    }

    public func isNewer(than installed: String) -> Bool {
        guard var new = Self.numbers(version), var old = Self.numbers(installed) else { return false }
        while new.count < old.count { new.append(0) }
        while old.count < new.count { old.append(0) }
        return old.lexicographicallyPrecedes(new)
    }

    /// Throws unless the file is the one GitHub names, signed for distribution by `team`.
    public func check(_ file: URL, team: String) throws {
        let digest = SHA256.hash(data: try Data(contentsOf: file, options: .mappedIfSafe)).map { String(format: "%02x", $0) }.joined()
        guard digest == sha256 else { throw StoreError("The downloaded installer is damaged: its checksum is not the one of the release.") }
        // Fails by itself when there is no signature.
        let report = try? Shell.run("/usr/sbin/pkgutil", ["--check-signature", file.path])
        guard let report, Self.isSigned(report, by: team) else { throw StoreError("The downloaded installer is not signed by the developer of this app. It was not opened.") }
    }

    /// Reads what `pkgutil --check-signature` says.
    static func isSigned(_ report: String, by team: String) -> Bool {
        let lines = report.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        return !team.isEmpty && lines.contains("Status: signed by a developer certificate issued by Apple for distribution")
            && lines.first { $0.hasPrefix("1. ") }.map { $0.hasPrefix("1. Developer ID Installer: ") && $0.hasSuffix(" (\(team))") } == true
    }
}
