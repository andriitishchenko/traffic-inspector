import Foundation

/// Where a connection came from: a process on this Mac, or a device on the network.
public struct TrafficSource: Codable, Hashable, Sendable {
    /// What the user sees: the app's name, else the executable's, else the device's address.
    public var name: String
    public var bundleID: String?
    /// The process that opened the connection; an app's helper has its own.
    public var signingID: String?
    public var pid: Int32?
    public var path: String?
    /// Set for traffic that did not start on this Mac.
    public var device: String?

    /// What the user calls the device: the name it has in the VPN, else its address.
    public var deviceLabel: String? { device.map { name.hasPrefix("Device ") ? $0 : name } }

    public init(name: String, bundleID: String? = nil, signingID: String? = nil, pid: Int32? = nil,
                path: String? = nil, device: String? = nil) {
        self.name = name
        self.bundleID = bundleID
        self.signingID = signingID
        self.pid = pid
        self.path = path
        self.device = device
    }

    public static let unknown = TrafficSource(name: "Unknown")
}

public enum WireProtocol: String, Codable, CaseIterable, Sendable {
    case http1 = "HTTP/1.1", http2 = "HTTP/2", websocket = "WebSocket"
    /// One lookup, and one conversation of datagrams.
    case dns = "DNS", udp = "UDP"
    case smtp = "SMTP", imap = "IMAP", pop3 = "POP3"
    /// Decrypted or plain bytes of a protocol that is not parsed. `Exchange.scheme` has its name when it is known.
    case stream = "Stream"
    /// Relayed without looking inside.
    case tunnel = "Tunnel"

    public var isMail: Bool { self == .smtp || self == .imap || self == .pop3 }
    public var isHTTP: Bool { self == .http1 || self == .http2 || self == .websocket }
}

/// How far the inspector could see into the connection.
public enum InterceptionState: String, Codable, CaseIterable, Sendable {
    case decrypted, plaintext, tunneled, refusedByApp, failed

    public var label: String {
        switch self {
        case .decrypted: return "Decrypted"
        case .plaintext: return "Not encrypted"
        case .tunneled: return "Not inspected"
        case .refusedByApp: return "App refused the certificate"
        case .failed: return "Failed"
        }
    }
}

public struct Header: Codable, Hashable, Sendable {
    public var name: String
    public var value: String
    public init(_ name: String, _ value: String) { self.name = name; self.value = value }
}

extension Array where Element == Header {
    public func first(_ name: String) -> String? {
        first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }
    public func all(_ name: String) -> [String] {
        filter { $0.name.caseInsensitiveCompare(name) == .orderedSame }.map(\.value)
    }
    /// Replaces the first field called `name` in place and drops the others; appends when there is none.
    public mutating func set(_ name: String, _ value: String) {
        guard let index = firstIndex(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) else {
            append(Header(name, value))
            return
        }
        self[index].value = value
        let kept = self[index]
        var seen = false
        removeAll { h in
            guard h.name.caseInsensitiveCompare(name) == .orderedSame else { return false }
            if !seen, h == kept { seen = true; return false }
            return true
        }
    }
    public mutating func remove(_ name: String) {
        removeAll { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }
}

public enum Side: String, Codable, Sendable, CaseIterable { case request, response }

/// One direction of an exchange, without its body: bodies live in the `SessionStore`.
public struct MessageInfo: Codable, Hashable, Sendable {
    public var headers: [Header] = []
    public var trailers: [Header] = []
    /// Bytes on the wire; the stored copy is shorter when `truncated`.
    public var bodySize = 0
    public var truncated = false
    public init(headers: [Header] = []) { self.headers = headers }

    public var contentType: String? { headers.first("Content-Type") }
    public var contentEncoding: String? { headers.first("Content-Encoding") }
}

public struct MailSummary: Codable, Hashable, Sendable {
    /// The signed-in account, when the session showed it.
    public var account: String?
    public var from: String
    public var to: [String]
    public var subject: String
    public init(account: String? = nil, from: String = "", to: [String] = [], subject: String = "") {
        self.account = account
        self.from = from
        self.to = to
        self.subject = subject
    }
}

/// A file found in a body: an upload, a download, a form part or a mail attachment.
public struct FileInfo: Codable, Hashable, Sendable, Identifiable {
    public var id: String { "\(side.rawValue)-\(index)" }
    public var side: Side
    public var index: Int
    public var name: String
    public var declaredType: String?
    /// From the content, not the name.
    public var detectedType: String
    public var size: Int
    public var sha256: String
    /// Entries of an archive.
    public var contents: [String]?
}

public struct OriginalHead: Codable, Hashable, Sendable {
    public var line: String
    public var headers: [Header]
    public init(line: String, headers: [Header]) { self.line = line; self.headers = headers }
}

/// One request and its response, one mail message, or one connection that was not parsed.
public struct Exchange: Codable, Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var flowID: UUID
    public var source: TrafficSource
    public var proto: WireProtocol
    public var interception: InterceptionState
    public var scheme: String
    public var host: String
    public var port: Int
    public var remoteAddress: String?
    public var startedAt = Date()
    public var respondedAt: Date?
    public var endedAt: Date?
    public var method: String
    public var target: String
    public var status: Int?
    public var statusText: String?
    public var request = MessageInfo()
    public var response = MessageInfo()
    public var clientTLS: String?
    public var serverTLS: String?
    public var error: String?
    public var note: String?
    /// Names of the rules that changed it.
    public var appliedRules: [String] = []
    /// What the sender sent, when a rule or the user changed it; the fields above are what was passed on.
    public var originalRequest: OriginalHead?
    public var originalResponse: OriginalHead?
    public var mail: MailSummary?
    /// GraphQL, JSON-RPC and others: which operation.
    public var api: APICall?
    public var files: [FileInfo] = []
    /// What the content detectors found ("credit card").
    public var findings: [String] = []
    public var comment: String?
    public var flagged = false

    public init(flowID: UUID, source: TrafficSource, proto: WireProtocol, interception: InterceptionState,
                scheme: String, host: String, port: Int, method: String, target: String) {
        self.flowID = flowID
        self.source = source
        self.proto = proto
        self.interception = interception
        self.scheme = scheme
        self.host = host
        self.port = port
        self.method = method
        self.target = target
    }

    public var url: String {
        let standard = (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
        return "\(scheme)://\(host.contains(":") ? "[\(host)]" : host)\(standard ? "" : ":\(port)")\(target)"
    }
    public var path: String { target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? target }
    public var query: String? {
        let parts = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        return parts.count == 2 ? String(parts[1]) : nil
    }
    public var queryItems: [Header] { FormData.urlEncoded(query ?? "") }
    public var duration: TimeInterval? { endedAt?.timeIntervalSince(startedAt) }
    public var milliseconds: Int? { duration.map(Self.milliseconds) }
    /// Whole ones. A time from an imported file may be anything, and `Int` ends the program over what it cannot hold.
    public static func milliseconds(_ t: TimeInterval) -> Int { t.isFinite ? Int(min(max(t * 1000, -1e15), 1e15)) : 0 }
    /// The method of a mail connection itself, beside those of its messages.
    public static let sessionMethod = "SESSION"
    /// Recorded message by message, not only as two bodies.
    public var hasMessages: Bool { proto == .websocket || proto == .stream || proto == .udp || (proto.isMail && method == Self.sessionMethod) }
    public var isFinished: Bool { endedAt != nil }
    /// Data leaving the Mac: a body was sent (uploads, forms, outgoing mail).
    public var isOutgoing: Bool { request.bodySize > 0 }

    public func message(_ side: Side) -> MessageInfo { side == .request ? request : response }
    public func original(_ side: Side) -> OriginalHead? { side == .request ? originalRequest : originalResponse }
    /// The encoding of the body as it came, which an edited message may no longer name.
    public func wireEncoding(_ side: Side) -> String? { (original(side)?.headers ?? message(side).headers).first("Content-Encoding") }
}

/// One WebSocket message, or one line of a session transcript.
public struct Frame: Codable, Hashable, Sendable, Identifiable {
    public var id: Int
    public var at: Date
    public var fromClient: Bool
    public var kind: String
    public var data: Data
    public init(id: Int, at: Date = Date(), fromClient: Bool, kind: String, data: Data) {
        self.id = id
        self.at = at
        self.fromClient = fromClient
        self.kind = kind
        self.data = data
    }
}

extension Int {
    /// Sizes come from files too, and a damaged one must not end the program.
    public func capped(plus n: Int) -> Int {
        let (sum, isOver) = addingReportingOverflow(n)
        return isOver ? (n < 0 ? .min : .max) : sum
    }
}
