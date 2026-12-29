import Foundation

public enum CaptureMode: String, Codable, CaseIterable, Sendable {
    case selected, allExcept, all
    public var label: String {
        switch self {
        case .selected: return "Only the apps on the list"
        case .allExcept: return "Everything except the apps on the list"
        case .all: return "Everything"
        }
    }
}

/// One line of the app list: an app, an executable or one running process.
public struct AppRule: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var name: String
    public var enabled = true
    /// An app and its helpers (`com.google.Chrome` covers `com.google.Chrome.helper`).
    public var bundleID: String?
    /// An executable, or a folder (an app bundle): anything inside it.
    public var path: String?
    public var pid: Int32?
    /// Only these hosts and ports of the app; empty is all.
    public var hosts: [String] = []
    public var ports: [Int] = []

    public init(name: String, bundleID: String? = nil, path: String? = nil, pid: Int32? = nil, hosts: [String] = [], ports: [Int] = []) {
        self.name = name; self.bundleID = bundleID; self.path = path; self.pid = pid; self.hosts = hosts; self.ports = ports
    }

    public func matches(_ s: TrafficSource) -> Bool {
        if let pid { return s.pid == pid }
        if let bundleID, !bundleID.isEmpty {
            for id in [s.signingID, s.bundleID].compactMap({ $0?.lowercased() }) {
                let b = bundleID.lowercased()
                if id == b || id.hasPrefix(b + ".") { return true }
            }
        }
        if let path, !path.isEmpty, let own = s.path { return own == path || own.hasPrefix(path.hasSuffix("/") ? path : path + "/") }
        return false
    }
}

/// What is decrypted. Everything else is relayed untouched.
public struct CaptureScope: Codable, Hashable, Sendable {
    public var mode = CaptureMode.selected
    public var apps: [AppRule] = []
    /// Empty is every host.
    public var includeHosts: [String] = []
    public var excludeHosts: [String] = Self.defaultExclusions
    /// Empty is every port.
    public var ports: [Int] = []
    /// Devices are on the network because the user pointed them here: always in scope for the app list.
    public var devices = true
    public init() {}

    /// Apple services that pin their certificates; decrypting them only breaks them.
    public static let defaultExclusions = ["push.apple.com", "gs.apple.com", "albert.apple.com", "gdmf.apple.com", "mesu.apple.com",
                                           "setup.icloud.com", "gateway.icloud.com", "ocsp.apple.com"]

    /// What keeps traffic from being read, for whoever wonders why a rule or breakpoint does nothing. Nil when everything is read.
    public var limits: String? {
        var only: [String] = []
        if !ports.isEmpty { only.append("ports " + ports.map(String.init).joined(separator: ", ")) }
        if !includeHosts.isEmpty { only.append("domains " + includeHosts.prefix(5).joined(separator: ", ") + (includeHosts.count > 5 ? ", …" : "")) }
        if mode == .selected {
            let names = apps.filter(\.enabled).map(\.name)
            only.append(names.isEmpty ? "chosen apps, and none is chosen" : "apps " + names.prefix(5).joined(separator: ", ") + (names.count > 5 ? ", …" : ""))
        }
        return only.isEmpty ? nil : "Only these are read: " + only.joined(separator: "; ")
    }

    /// Whether anything of an app on this Mac is captured, be it only some hosts or ports.
    public func covers(_ source: TrafficSource) -> Bool {
        let rules = apps.filter { $0.enabled && $0.matches(source) }
        switch mode {
        case .all: return true
        case .selected: return !rules.isEmpty
        case .allExcept: return !rules.contains { $0.hosts.isEmpty && $0.ports.isEmpty }
        }
    }

    public enum Decision: Equatable, Sendable { case inspect, tunnel(String) }

    public func decide(source: TrafficSource, host: String, port: Int) -> Decision {
        // One app may be listed more than once, each time with other hosts or ports.
        let rules = apps.filter { $0.enabled && $0.matches(source) }
        let forPort = rules.filter { $0.ports.isEmpty || $0.ports.contains(port) }
        let isListed = forPort.contains { $0.hosts.isEmpty || $0.hosts.contains { HostPattern.matches(host, $0) } }
        if source.device != nil {
            if !devices { return .tunnel("devices are off") }
        } else {
            switch mode {
            case .selected:
                guard !rules.isEmpty else { return .tunnel("app not selected") }
                guard !forPort.isEmpty else { return .tunnel("port not selected for the app") }
                guard isListed else { return .tunnel("host not selected for the app") }
            case .allExcept:
                if isListed { return .tunnel("app excluded") }
            case .all: break
            }
        }
        // Before the hosts: of an address without a name those are decided later, with what is sent already being read.
        if !ports.isEmpty, !ports.contains(port) { return .tunnel("port not selected") }
        if excludeHosts.contains(where: { HostPattern.matches(host, $0) }) { return .tunnel("host excluded") }
        if !includeHosts.isEmpty, !includeHosts.contains(where: { HostPattern.matches(host, $0) }) { return .tunnel("host not selected") }
        return .inspect
    }
}

public enum Grouping: String, Codable, CaseIterable, Sendable {
    case domain, app, device, format, chain, none
    public var label: String {
        switch self {
        case .domain: return "Domain"
        case .app: return "App"
        case .device: return "Device"
        case .format: return "API operation"
        case .chain: return "Stream or sign-in"
        case .none: return "No grouping"
        }
    }
}

public struct SavedFilter: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var name: String
    public var query: String
    public var node: FilterNode
    public init(name: String, query: String = "", node: FilterNode = .everything) { self.name = name; self.query = query; self.node = node }
}

/// A port on this Mac that stands for a server: for clients that take a server address but no proxy.
public struct ReversePort: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var localPort: Int
    public var host: String
    public var port: Int
    public init(localPort: Int, host: String, port: Int) { self.localPort = localPort; self.host = host; self.port = port }
}

public struct IngressSettings: Codable, Hashable, Sendable {
    public var proxyPort = 8899
    /// Listen on the network, for phones and virtual machines; off, only this Mac can connect.
    public var allowDevices = false
    public var reversePorts: [ReversePort] = []
    /// The VPN server for the clients built into phones and computers. Its devices are kept apart from the profiles, because of their secrets.
    public var vpnEnabled = false
    public var wireGuardEnabled = false
    public var wireGuardPort = 51820
    public init() {}
    /// For a new reverse port. One that is taken already would stop the capture.
    public var freeReversePort: Int {
        let taken = Set(reversePorts.map(\.localPort) + [proxyPort])
        return (9000...65535).first { !taken.contains($0) } ?? 0
    }
}

public enum CertificateTest: String, Codable, CaseIterable, Sendable {
    case none, untrustedIssuer, wrongHost, expired
    public var label: String {
        switch self {
        case .none: return "Off"
        case .untrustedIssuer: return "Untrusted issuer"
        case .wrongHost: return "Wrong host name"
        case .expired: return "Expired"
        }
    }
}

public struct TLSSettings: Codable, Hashable, Sendable {
    /// Relay a host untouched after the app refused our certificate, so the app keeps working.
    public var bypassAfterRefusal = true
    public var http2 = true
    /// Test servers with their own certificates: their real certificate is not checked.
    public var insecureUpstreamHosts: [String] = []
    /// Show apps a certificate they must refuse.
    public var certificateTest = CertificateTest.none
    /// Close UDP 443 of inspected apps, so they fall back from QUIC to TCP.
    public var blockQUIC = true
    /// DNS and other UDP of apps on this Mac, with the system extension.
    public var recordsUDP = false
    public init() {}
}

public struct StorageSettings: Codable, Hashable, Sendable {
    public var maxBodyMB = 64
    /// In bytes, for whatever number an imported profile has.
    public var maxBody: Int { min(1024, max(1, maxBodyMB)) << 20 }
    public var keepSessionsDays = 7
    public init() {}
}

/// Everything the user sets up, in one file that can be switched and shared. No keys and no traffic.
public struct Profile: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var name: String
    public var scope = CaptureScope()
    public var grouping = Grouping.domain
    /// The search bar's text and the filter builder's conditions; both apply.
    public var query = ""
    public var filter = FilterNode.everything
    public var savedFilters: [SavedFilter] = []
    public var noise = NoiseSettings()
    public var rules: [Rule] = []
    public var breakpoints: [Breakpoint] = []
    public var breakpointTimeout = 120
    public var conditions = NetworkConditions()
    public var ingress = IngressSettings()
    public var tls = TLSSettings()
    public var storage = StorageSettings()
    public init(name: String) { self.name = name }

    /// Fields added later get their defaults, so older files keep loading.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(name: try c.decode(String.self, forKey: .name))
        func read<T: Decodable>(_ key: CodingKeys, _ current: T) throws -> T { try c.decodeIfPresent(T.self, forKey: key) ?? current }
        /// The same for the fields of a group of settings.
        func group<T: Codable>(_ key: CodingKeys, _ current: T) throws -> T {
            guard let found = try c.decodeIfPresent([String: JSONValue].self, forKey: key) else { return current }
            let defaults = try JSONDecoder().decode([String: JSONValue].self, from: JSONEncoder().encode(current))
            return try JSONDecoder().decode(T.self, from: JSONEncoder().encode(defaults.merging(found) { $1 }))
        }
        id = try read(.id, id)
        scope = try group(.scope, scope)
        grouping = try read(.grouping, grouping)
        query = try read(.query, query)
        filter = try read(.filter, filter)
        savedFilters = try read(.savedFilters, savedFilters)
        noise = try group(.noise, noise)
        rules = try read(.rules, rules)
        breakpoints = try read(.breakpoints, breakpoints)
        breakpointTimeout = try read(.breakpointTimeout, breakpointTimeout)
        conditions = try group(.conditions, conditions)
        ingress = try group(.ingress, ingress)
        tls = try group(.tls, tls)
        storage = try group(.storage, storage)
    }

    public static let starters: [Profile] = {
        var mail = Profile(name: "Mail")
        mail.scope.mode = .all
        mail.scope.ports = [25, 110, 143, 465, 587, 993, 995]
        var device = Profile(name: "Phone or emulator")
        device.grouping = .device
        return [Profile(name: "Default"), mail, device]
    }()

    /// `self`, with the ways in as they are now. Devices are connected to this Mac, not to a profile: switching must neither cut them off nor let new ones in.
    /// Reverse ports lead to the servers a profile is about, so they stay its own.
    public func keepingConnections(of current: Profile) -> Profile {
        var p = self
        p.ingress = current.ingress
        p.ingress.reversePorts = ingress.reversePorts
        return p
    }

    /// What applying `self` over `current` would open up, for the import sheet.
    public func warnings(comparedTo current: Profile) -> [String] {
        var out: [String] = []
        if scope.mode != current.scope.mode, scope.mode != .selected { out.append("Captures: \(scope.mode.label.lowercased())") }
        if !tls.insecureUpstreamHosts.isEmpty { out.append("Does not check the certificates of: \(tls.insecureUpstreamHosts.joined(separator: ", "))") }
        if !rules.isEmpty { out.append("Brings \(rules.count) rule(s) that can change traffic") }
        let files = rules.flatMap(\.actions).compactMap(\.file)
        if !files.isEmpty { out.append("Rules read files: \(files.joined(separator: ", "))") }
        return out
    }
}

public enum InspectorPaths {
    public static var root: URL {
        if let custom = ProcessInfo.processInfo.environment["INSPECTOR_HOME"], !custom.isEmpty { return URL(fileURLWithPath: custom) }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("TrafficInspector")
    }
    public static var profiles: URL { folder("Profiles") }
    public static var sessions: URL { folder("Sessions") }
    public static var authority: URL { folder("CA") }
    /// Files that agents may name in rules, and where their exports go.
    public static var agentFiles: URL { folder("Agent Files") }
    /// Where the app listens for the command-line tool.
    public static var controlSocket: URL { root.appendingPathComponent("control.sock") }

    private static func folder(_ name: String) -> URL {
        let url = root.appendingPathComponent(name)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return url
    }
}

public enum ProfileStore {
    public static func encode(_ profile: Profile) throws -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try e.encode(profile)
    }
    public static func decode(_ data: Data) throws -> Profile { try JSONDecoder().decode(Profile.self, from: data) }

    /// Files that are there but cannot be read, for example of a newer version. They are left alone.
    public static func unreadable() -> [URL] {
        let files = (try? FileManager.default.contentsOfDirectory(at: InspectorPaths.profiles, includingPropertiesForKeys: nil)) ?? []
        return files.filter { $0.pathExtension == "json" && (try? decode(Data(contentsOf: $0))) == nil }
    }

    public static func load() -> [Profile] {
        let files = (try? FileManager.default.contentsOfDirectory(at: InspectorPaths.profiles, includingPropertiesForKeys: nil)) ?? []
        let all = files.filter { $0.pathExtension == "json" }.compactMap { u in (try? decode(Data(contentsOf: u))).map { (file: u, profile: $0) } }
        // A file copied by hand has the ID of the first: the one that is saved to counts.
        let found = Dictionary(grouping: all, by: \.profile.id).values.map { same in (same.first { $0.file.lastPathComponent == url($0.profile).lastPathComponent } ?? same[0]).profile }
        guard found.isEmpty else { return found.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending } }
        Profile.starters.forEach { try? save($0) }
        return Profile.starters
    }
    public static func save(_ profile: Profile) throws {
        try encode(profile).write(to: url(profile), options: .atomic)
    }
    public static func delete(_ profile: Profile) { try? FileManager.default.removeItem(at: url(profile)) }
    private static func url(_ p: Profile) -> URL { InspectorPaths.profiles.appendingPathComponent("\(p.id.uuidString).json") }
}
