import Foundation

/// Reads a finished exchange and adds what it learned. Bodies are content-decoded.
public protocol ExchangeAnalyzer: Sendable {
    func analyze(_ exchange: inout Exchange, request: Data, response: Data)
}

public enum AnalyzerRegistry {
    public static let analyzers: [ExchangeAnalyzer] = [APIAnalyzer(), FileAnalyzer(), SensitiveDataAnalyzer()]

    /// Runs the analyzers, then stores the exchange with its bodies. The store makes the index later.
    /// `request` and `response` are the bytes as they came; `edited…` what was passed on instead, never encoded.
    public static func finish(_ e: inout Exchange, request: Data, response: Data, editedRequest: Data? = nil, editedResponse: Data? = nil,
                              store: SessionStore) throws {
        let a = editedRequest ?? ContentCoding.decode(request, encoding: e.wireEncoding(.request))
        let b = editedResponse ?? ContentCoding.decode(response, encoding: e.wireEncoding(.response))
        for analyzer in analyzers { analyzer.analyze(&e, request: a, response: b) }
        var bodies = [SessionStore.Body(side: .request, data: request), .init(side: .response, data: response)]
        if let editedRequest { bodies.append(.init(side: .request, data: editedRequest, edited: true)) }
        if let editedResponse { bodies.append(.init(side: .response, data: editedResponse, edited: true)) }
        try store.record(e, bodies)
    }

    /// Of a body or file, the most that a plain word finds. The index takes several times the space of the text and by far the most time
    /// of all; conditions on the body itself look at more.
    static let searchable = 256 * 1024

    static func searchText(_ e: Exchange, _ request: Data, _ response: Data) -> String {
        func plain(_ d: Data) -> [String] { Encoded.unescaped(d).map { [String(decoding: $0, as: UTF8.self)] } ?? [] }
        var parts = [e.url] + plain(Data(e.url.utf8)) + (e.request.headers + e.response.headers).map { "\($0.name): \($0.value)" }
        for (side, body) in [(Side.request, request), (.response, response)] where !body.isEmpty {
            let files = FileInspector.files(in: e, side: side, body: body)
            // Binary bodies would only fill the index with noise.
            if e.proto.isMail || TextDecoding.isText(body, contentType: e.message(side).contentType, limit: searchable) {
                parts.append(String(SearchText.body(e, side: side, body: body, limit: searchable).prefix(searchable)))
                if !e.proto.isMail { parts += plain(Data(body.prefix(searchable))) }
            }
            parts += files.flatMap { [$0.info.name, String(FileInspector.texts($0.data, type: $0.info.detectedType).joined(separator: "\n").prefix(searchable))] }
        }
        parts += WebToken.find(in: e, request: request.prefix(searchable), response: response.prefix(searchable)).flatMap { [$0.header, $0.payload ?? ""] }
        parts += Encoded.find(in: e, request: request.prefix(searchable), response: response.prefix(searchable)).compactMap { v in
            FileInspector.text(v.data, type: v.type).map { String($0.prefix(searchable)) }
        }
        return parts.joined(separator: "\n").replacingOccurrences(of: "\0", with: " ")
    }
}

struct FileAnalyzer: ExchangeAnalyzer {
    func analyze(_ e: inout Exchange, request: Data, response: Data) {
        e.files = FileInspector.files(in: e, side: .request, body: request).map(\.info)
            + FileInspector.files(in: e, side: .response, body: response).map(\.info)
    }
}

/// Sensitive data in what was sent: bodies, mail and attachments.
struct SensitiveDataAnalyzer: ExchangeAnalyzer {
    func analyze(_ e: inout Exchange, request: Data, response: Data) {
        guard !request.isEmpty else { return }
        var texts = [SearchText.body(e, side: .request, body: request)]
        texts += FileInspector.files(in: e, side: .request, body: request).compactMap { FileInspector.text($0.data, type: $0.info.detectedType) }
        e.findings = SensitiveData.scan(texts.joined(separator: "\n"))
    }
}

public enum SensitiveData {
    private static let patterns: [(String, NSRegularExpression)] = [
        ("Social security number", try! NSRegularExpression(pattern: #"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"#)),
        ("AWS key", try! NSRegularExpression(pattern: #"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"#)),
        ("Private key", try! NSRegularExpression(pattern: "-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
        ("GitHub token", try! NSRegularExpression(pattern: #"\bgh[pousr]_[A-Za-z0-9]{36,}\b"#)),
        ("Slack token", try! NSRegularExpression(pattern: #"\bxox[abeprs]-[A-Za-z0-9-]{10,}"#)),
    ]
    private static let card = try! NSRegularExpression(pattern: #"(?<![\d.-])(?:\d[ -]?){12,18}\d(?![\d-])"#)

    public static func scan(_ text: String) -> [String] {
        let range = NSRange(text.startIndex..., in: text)
        var found = patterns.filter { $0.1.firstMatch(in: text, range: range) != nil }.map(\.0)
        let cards = card.matches(in: text, range: range).contains { m in
            isCard(text[Range(m.range, in: text)!].filter(\.isNumber))
        }
        if cards { found.insert("Credit card", at: 0) }
        return found
    }

    /// A known network's prefix and length, and the Luhn checksum: long IDs pass Luhn alone one time in ten.
    static func isCard(_ digits: String) -> Bool {
        let network = #"^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{13}|3[47]\d{13}|6(?:011|5\d\d)\d{12}|35\d{14})$"#
        guard digits.range(of: network, options: .regularExpression) != nil, Set(digits).count > 1 else { return false }
        let sum = digits.reversed().enumerated().reduce(0) { sum, item in
            let d = item.element.wholeNumberValue!
            return sum + (item.offset % 2 == 1 ? (d * 2 > 9 ? d * 2 - 9 : d * 2) : d)
        }
        return sum % 10 == 0
    }
}

// MARK: Pinning

public enum HandshakeResult: Codable, Hashable, Sendable {
    case accepted
    /// The TLS alert the app sent, or "closed" when it just hung up.
    case refused(String)
}

public enum PinningVerdict: String, Codable, CaseIterable, Sendable {
    case intercepted, authorityNotTrusted, ownTrustStore, likelyPinned, unclear

    public var label: String {
        switch self {
        case .intercepted: return "Can be inspected"
        case .authorityNotTrusted: return "Our certificate authority is not trusted yet"
        case .ownTrustStore: return "Uses its own certificate store"
        case .likelyPinned: return "Certificate pinning (likely)"
        case .unclear: return "Refused, reason unclear"
        }
    }
    public var advice: String {
        switch self {
        case .intercepted: return "Nothing to do."
        case .authorityNotTrusted: return "Trust the certificate authority in Setup, then restart the app."
        case .ownTrustStore: return "The app refuses every host. Add our certificate to its own store (Firefox, Java, Node.js and Python have one), or it pins everything."
        case .likelyPinned: return "The app accepts our certificate for other hosts but not for this one. This host is relayed without inspection."
        case .unclear: return "Too little was seen so far. Use more of the app, then look again."
        }
    }
}

/// Tells apart the reasons an app refuses our certificate, from the handshakes seen: for one host against the app's others.
public final class PinningTracker: @unchecked Sendable {
    public struct Row: Codable, Hashable, Sendable, Identifiable {
        public var id: String { app + "|" + host }
        public var app: String
        public var host: String
        public var accepted = 0
        public var refused = 0
        public var lastAlert: String?
        public var bypassed = false
    }

    /// One program behind an app's name: all of a phone or a virtual machine has one name here, and its programs differ in what they trust.
    private struct Client: Hashable { var app: String, id: String }
    private struct Handshakes {
        var accepted = 0, refused = 0
        /// An alert says it plainly. Hanging up without a word counts once for connections side by side: apps open some ahead of need.
        var alerts = 0, hangUps = 0, lastHangUp = -TimeInterval.infinity
        var isRefusal: Bool { accepted == 0 && (alerts > 0 || hangUps > 1) }
        /// Set while the host passes untouched.
        var bypassedAt: TimeInterval?
        /// How long, before the next try; nil: for good.
        var pause: TimeInterval?
    }
    private let lock = NSLock()
    private var rows: [String: Row] = [:]
    private var clients: [Client: [String: Handshakes]] = [:]
    /// When a client first accepted our certificate, for any host.
    private var trustedSince: [Client: TimeInterval] = [:]
    private let now: @Sendable () -> TimeInterval

    public init(now: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) { self.now = now }

    public var time: TimeInterval { now() }
    /// `client` tells the programs behind one name apart. `began`: the connection, by `time`.
    public func record(app: String, client: String = "", host: String, began: TimeInterval? = nil, _ result: HandshakeResult) {
        lock.withLock {
            let c = Client(app: app, id: client)
            var h = clients[c]?[host] ?? Handshakes()
            if result == .accepted {
                h.accepted += 1
                h.bypassedAt = nil
                if trustedSince[c] == nil { trustedSince[c] = now() }
            } else {
                h.refused += 1
                if result != .refused("closed") { h.alerts += 1 } else if began ?? now() >= h.lastHangUp { h.hangUps += 1; h.lastHangUp = now() }
            }
            clients[c, default: [:]][host] = h
            var row = rows[app + "|" + host] ?? Row(app: app, host: host)
            switch result {
            case .accepted: row.accepted += 1
            case .refused(let alert): row.refused += 1; row.lastAlert = alert
            }
            rows[row.id] = row
        }
    }
    /// Hanging up without an alert may be anything: true only when it keeps happening.
    public func keepsRefusing(app: String, client: String = "", host: String) -> Bool {
        lock.withLock { clients[Client(app: app, id: client)]?[host]?.isRefusal ?? false }
    }

    /// From now on this client's connections to the host pass untouched.
    /// `isDevice`: nobody tells us when a device gets our certificate, so until its program has accepted it once, we try again:
    /// after a minute, then after twice as long each time, up to an hour.
    public func bypass(app: String, client: String = "", host: String, isDevice: Bool = false) {
        lock.withLock {
            let c = Client(app: app, id: client)
            guard var h = clients[c]?[host] else { return }
            h.bypassedAt = now()
            h.pause = isDevice && trustedSince[c] == nil ? min(3600, 60 * pow(2, Double(min(h.refused, 10) - 1))) : nil
            clients[c]?[host] = h
        }
    }

    private func bypassed(_ c: Client, _ host: String) -> Bool {
        guard let h = clients[c]?[host], let since = h.bypassedAt else { return false }
        guard let pause = h.pause else { return true }
        // Accepted elsewhere since then: it got the certificate in the meantime.
        return trustedSince[c] == nil && now() - since < pause
    }

    /// Without `client`: whether the host passes untouched for any program of that name.
    public func isBypassed(app: String, client: String? = nil, host: String) -> Bool {
        lock.withLock {
            if let client { return bypassed(Client(app: app, id: client), host) }
            return clients.keys.contains { $0.app == app && bypassed($0, host) }
        }
    }

    public func clear() {
        lock.withLock {
            rows.removeAll()
            clients.removeAll()
            trustedSince.removeAll()
        }
    }

    public var all: [Row] {
        lock.withLock {
            var untouched: Set<String> = []
            for (c, hosts) in clients { for host in hosts.keys where bypassed(c, host) { untouched.insert(c.app + "|" + host) } }
            return rows.values.map { var r = $0; r.bypassed = untouched.contains(r.id); return r }.sorted { ($0.app, $0.host) < ($1.app, $1.host) }
        }
    }

    public func verdict(app: String, host: String, authorityTrusted: Bool) -> PinningVerdict {
        lock.withLock {
            guard let row = rows[app + "|" + host] else { return .unclear }
            if row.accepted > 0 { return .intercepted }
            guard clients.contains(where: { $0.key.app == app && $0.value[host]?.isRefusal == true }) else { return .unclear }
            let others = rows.values.filter { $0.app == app && $0.host != host }
            // Another host accepted is proof that the app trusts our authority, whatever the system says.
            if others.contains(where: { $0.accepted > 0 }) { return .likelyPinned }
            if !authorityTrusted { return .authorityNotTrusted }
            return others.contains { $0.refused > 0 } ? .ownTrustStore : .unclear
        }
    }
}

/// Signs of pinning in an app's files, without running it.
public enum PinningScan {
    public struct Report: Sendable, Hashable { public var signs: [String]; public var ownStore: [String] }

    public static func scan(app: URL) -> Report {
        var signs: [String] = [], stores: [String] = []
        let info = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist"))
            ?? NSDictionary(contentsOf: app.appendingPathComponent("Info.plist"))
        if let ats = info?["NSAppTransportSecurity"] as? [String: Any], let pinned = ats["NSPinnedDomains"] as? [String: Any], !pinned.isEmpty {
            signs.append("Info.plist pins: " + pinned.keys.sorted().joined(separator: ", "))
        }
        if info?["TSKConfiguration"] != nil { signs.append("TrustKit configuration in Info.plist") }
        let files = FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil)
        var seen = 0
        while let url = files?.nextObject() as? URL, seen < 100_000 {
            seen += 1
            let name = url.lastPathComponent.lowercased()
            if name == "trustkit.framework" { signs.append("TrustKit framework") }
            if ["cer", "der", "crt"].contains(url.pathExtension.lowercased()) { signs.append("Bundled certificate: \(url.lastPathComponent)") }
            if name == "cacert.pem" || name == "cacerts" || name == "libnssckbi.dylib" || name == "libnss3.dylib" || name == "roots.pem" {
                stores.append("Own certificate store: \(url.lastPathComponent)")
            }
        }
        if let name = info?["CFBundleExecutable"] as? String {
            for path in ["Contents/MacOS/\(name)", name] {
                if let data = try? Data(contentsOf: app.appendingPathComponent(path), options: .mappedIfSafe),
                   data.range(of: Data("sha256/".utf8)) != nil { signs.append("Public key hashes (sha256/…) in the executable") }
            }
        }
        return Report(signs: Array(Set(signs)).sorted(), ownStore: Array(Set(stores)).sorted())
    }
}
