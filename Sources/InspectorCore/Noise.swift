import Foundation

/// Traffic that is seldom what one is looking for.
public enum NoiseKind: String, Codable, CaseIterable, Sendable {
    case telemetry, ads, system, assets, media, preflight, unchanged, dns, unread

    public var label: String {
        switch self {
        case .telemetry: return "Analytics and crash reports"
        case .ads: return "Advertising"
        case .system: return "Checks of the system (certificates, network, time)"
        case .assets: return "Pictures, fonts, styles and scripts"
        case .media: return "Pieces of video and sound"
        case .preflight: return "CORS preflight requests"
        case .unchanged: return "Unchanged since last time (304)"
        case .dns: return "Name lookups (DNS)"
        case .unread: return "Connections that were not inspected"
        }
    }

    private static let telemetryHosts: Set<String> = [
        "google-analytics.com", "analytics.google.com", "googletagmanager.com", "app-measurement.com", "crashlytics.com", "firebaselogging-pa.googleapis.com",
        "firebaselogging.googleapis.com", "crashlyticsreports-pa.googleapis.com", "segment.io", "amplitude.com", "mixpanel.com", "sentry.io",
        "bugsnag.com", "newrelic.com", "nr-data.net", "browser-intake-datadoghq.com", "browser-intake-datadoghq.eu", "hotjar.com", "hotjar.io", "fullstory.com",
        "clarity.ms", "appsflyer.com", "adjust.com", "branch.io", "heapanalytics.com", "statsigapi.net", "events.data.microsoft.com", "vortex.data.microsoft.com",
        "metrics.apple.com", "xp.apple.com", "scorecardresearch.com", "rudderstack.com", "posthog.com", "mc.yandex.ru",
    ]
    private static let adHosts: Set<String> = [
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "adnxs.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
        "amazon-adsystem.com", "adsrvr.org", "rubiconproject.com", "pubmatic.com", "applovin.com", "unityads.unity3d.com", "iadsdk.apple.com", "moatads.com",
    ]
    private static let systemHosts: Set<String> = [
        "captive.apple.com", "ocsp.apple.com", "ocsp2.apple.com", "crl.apple.com", "ocsp.digicert.com", "crl3.digicert.com", "crl4.digicert.com", "ocsp.pki.goog", "o.pki.goog", "c.pki.goog",
        "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "detectportal.firefox.com", "msftconnecttest.com", "time.apple.com", "mesu.apple.com",
        "gsp-ssl.ls.apple.com", "configuration.apple.com", "push.apple.com", "valid.apple.com",
    ]

    /// The first kind it belongs to.
    public static func of(_ e: Exchange) -> NoiseKind? {
        if e.proto == .dns || e.api?.format == "DoH" { return .dns }
        if e.scheme == "ntp" || e.scheme == "mdns" || e.path.hasSuffix("/generate_204") { return .system }
        if e.method == "OPTIONS", e.request.headers.first("Access-Control-Request-Method") != nil { return .preflight }
        if HostPattern.isIn(e.host, telemetryHosts) { return .telemetry }
        if HostPattern.isIn(e.host, adHosts) { return .ads }
        if HostPattern.isIn(e.host, systemHosts) { return .system }
        if e.proto == .tunnel, e.interception == .tunneled { return .unread }
        guard e.proto.isHTTP else { return nil }
        let type = (e.response.contentType ?? "").split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces).lowercased() } ?? ""
        if e.method == "GET" || e.method == "HEAD" {
            if e.api?.operation == "segment" || type.hasPrefix("video/") || type.hasPrefix("audio/") { return .media }
            if type.hasPrefix("image/") || type.hasPrefix("font/") || type.contains("font-") || type == "text/css" || type.hasSuffix("/javascript") || type.hasSuffix("/x-javascript") { return .assets }
        }
        return e.status == 304 ? .unchanged : nil
    }
}

/// What the list leaves out. It is recorded all the same.
public struct NoiseSettings: Codable, Hashable, Sendable {
    public var hides = false
    public var kinds: [NoiseKind] = NoiseKind.allCases.filter { $0 != .unread }
    /// Domains with their subdomains.
    public var hosts: [String] = []
    /// Names or bundle IDs.
    public var apps: [String] = []
    public init() {}

    /// Marked, changed or with sensitive data in it: never noise, or an app could hide a leak among its statistics.
    public func covers(_ e: Exchange) -> Bool {
        guard !e.flagged, e.comment == nil, e.findings.isEmpty, e.appliedRules.isEmpty, e.originalRequest == nil, e.originalResponse == nil else { return false }
        if hosts.contains(where: { HostPattern.matches(e.host, $0) }) { return true }
        if apps.contains(where: { a in [e.source.name, e.source.bundleID].contains { $0?.caseInsensitiveCompare(a) == .orderedSame } }) { return true }
        return NoiseKind.of(e).map(kinds.contains) ?? false
    }
}
