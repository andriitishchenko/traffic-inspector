import Foundation

/// A complete message in the pipeline: content-decoded body, ready to be changed.
public struct EditableRequest: Codable, Hashable, Sendable {
    public var method: String
    public var scheme: String
    public var host: String
    public var port: Int
    public var target: String
    public var headers: [Header]
    public var body: Data
    public init(method: String, scheme: String, host: String, port: Int, target: String, headers: [Header], body: Data) {
        self.method = method; self.scheme = scheme; self.host = host; self.port = port
        self.target = target; self.headers = headers; self.body = body
    }

    /// What names the server in a Host header: brackets around an IPv6 address, and the port unless it is the usual one.
    public static func authority(scheme: String, host: String, port: Int) -> String {
        (host.contains(":") ? "[\(host)]" : host) + (port == (scheme == "https" ? 443 : 80) ? "" : ":\(port)")
    }

    /// A name with other letters than ASCII as servers know it: `bücher.example` is `xn--bcher-kva.example`.
    public static func asciiHost(_ host: String) -> String {
        guard !host.utf8.allSatisfy({ $0 < 0x80 }) else { return host }
        var c = URLComponents()
        c.host = host
        return c.encodedHost ?? host
    }
}

public struct EditableResponse: Codable, Hashable, Sendable {
    public var status: Int
    public var reason: String
    public var headers: [Header]
    public var body: Data
    public init(status: Int, reason: String = "", headers: [Header] = [], body: Data = Data()) {
        self.status = status; self.reason = reason; self.headers = headers; self.body = body
    }
}

public enum BlockKind: String, Codable, CaseIterable, Sendable {
    case reset, hang
    public var label: String { self == .reset ? "Close the connection" : "Never answer" }
}

public enum RuleAction: Codable, Hashable, Sendable {
    // Request
    case setMethod(String)
    case redirect(host: String, port: Int?)
    case replaceInURL(find: String, with: String, regex: Bool)
    case setQuery(name: String, value: String)
    // Either side
    case setHeader(name: String, value: String)
    case removeHeader(name: String)
    case setCookie(name: String, value: String)
    case setJSON(path: String, value: String)
    case replaceInBody(find: String, with: String, regex: Bool)
    case setBody(String)
    case setBodyFromFile(path: String)
    // Response
    case setStatus(Int)
    // Instead of the server
    case respond(status: Int, contentType: String, body: String)
    case respondWithFile(path: String, status: Int)
    case block(BlockKind)
    case delay(milliseconds: Int)

    /// Whether it works on the body, which is then held until all of it is there. An action that forgets to say so would get an empty one.
    public func needsBody(_ side: Side) -> Bool {
        switch self {
        case .setJSON, .replaceInBody, .setBody, .setBodyFromFile: return true
        case .respond, .respondWithFile: return side == .response
        case .setMethod, .redirect, .replaceInURL, .setQuery, .setHeader, .removeHeader, .setCookie, .setStatus, .block, .delay: return false
        }
    }

    /// The message goes no further than this.
    public var endsMessage: Bool {
        switch self {
        case .respond, .respondWithFile, .block: return true
        default: return false
        }
    }

    /// The file it reads.
    public var file: String? {
        switch self {
        case .setBodyFromFile(let path), .respondWithFile(let path, _): return path
        case .setMethod, .redirect, .replaceInURL, .setQuery, .setHeader, .removeHeader, .setCookie, .setJSON, .replaceInBody, .setBody, .setStatus,
             .respond, .block, .delay: return nil
        }
    }

    public var label: String {
        switch self {
        case .setMethod: return "Set method"
        case .redirect: return "Send to another host"
        case .replaceInURL: return "Replace in URL"
        case .setQuery: return "Set query parameter"
        case .setHeader: return "Set header"
        case .removeHeader: return "Remove header"
        case .setCookie: return "Set cookie"
        case .setJSON: return "Set JSON field"
        case .replaceInBody: return "Replace in body"
        case .setBody: return "Set body"
        case .setBodyFromFile: return "Body from file"
        case .setStatus: return "Set status"
        case .respond: return "Answer without the server"
        case .respondWithFile: return "Answer with a file"
        case .block: return "Block"
        case .delay: return "Delay"
        }
    }

    /// One of each, for the "add action" menu.
    public static let templates: [RuleAction] = [
        .setHeader(name: "", value: ""), .removeHeader(name: ""), .setCookie(name: "", value: ""), .setQuery(name: "", value: ""),
        .setJSON(path: "", value: ""), .replaceInBody(find: "", with: "", regex: false), .setBody(""), .setBodyFromFile(path: ""),
        .setMethod("GET"), .replaceInURL(find: "", with: "", regex: false), .redirect(host: "", port: nil), .setStatus(200),
        .respond(status: 200, contentType: "application/json", body: "{}"), .respondWithFile(path: "", status: 200),
        .block(.reset), .delay(milliseconds: 1000),
    ]
}

public struct Rule: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var name: String
    public var enabled = true
    public var side: Side
    public var filter: FilterNode
    public var actions: [RuleAction]
    public init(name: String, side: Side = .request, filter: FilterNode = .everything, actions: [RuleAction] = []) {
        self.name = name; self.side = side; self.filter = filter; self.actions = actions
    }
}

public struct Breakpoint: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var name: String
    public var enabled = true
    public var filter: FilterNode
    public var onRequest = true
    public var onResponse = false
    /// Switches itself off after the first hit.
    public var once = false
    public init(name: String, filter: FilterNode = .everything, onRequest: Bool = true, onResponse: Bool = false, once: Bool = false) {
        self.name = name; self.filter = filter; self.onRequest = onRequest; self.onResponse = onResponse; self.once = once
    }
}

/// What a side of the pipeline decided about a message.
/// `clientLeft`: nobody waits for the answer any more, so the message goes nowhere.
public enum RequestOutcome: Sendable { case forward(EditableRequest), respond(EditableResponse), block(BlockKind), clientLeft }
public enum ResponseOutcome: Sendable { case forward(EditableResponse), block(BlockKind), clientLeft }

/// Applies rule actions to messages. Pure: no networking; the only side effects are reading a rule's file and delays,
/// which are returned to the caller, as are the JSON fields that a message does not have and files that are not there.
public enum RuleEngine {
    /// What an action can do to one message of an open connection.
    public static func worksOnMessages(_ a: RuleAction) -> Bool {
        switch a {
        case .setJSON, .replaceInBody, .setBody, .setBodyFromFile, .block, .delay: return true
        default: return false
        }
    }

    /// Still being typed in, with the rule in force already: sent without a name, a header or a host would break every request.
    private static func isUnfinished(_ a: RuleAction) -> Bool {
        switch a {
        case .setMethod(let s), .redirect(let s, _), .setQuery(let s, _), .setHeader(let s, _), .setCookie(let s, _): return s.trimmingCharacters(in: .whitespaces).isEmpty
        // The first digits of a status.
        case .setStatus(let s), .respond(let s, _, _), .respondWithFile(_, let s): return !(100...999).contains(s)
        default: return false
        }
    }

    /// An hour at most: numbers of any size can be typed, and the sum has to stay one.
    private static func add(_ ms: Int, to delay: inout Int) { delay = min(3_600_000, delay + min(3_600_000, max(0, ms))) }

    public static func apply(_ actions: [RuleAction], to request: EditableRequest) -> (RequestOutcome, delay: Int, missing: [String]) {
        var r = request, delay = 0, missing: [String] = []
        for action in actions where !isUnfinished(action) {
            switch action {
            case .setMethod(let m): r.method = m
            case let .redirect(written, port):
                // An IPv6 address may be written as in a URL.
                let host = EditableRequest.asciiHost(written.trimmingCharacters(in: CharacterSet(charactersIn: "[] ")))
                r.host = host
                if let port { r.port = port }
                r.headers.set("Host", EditableRequest.authority(scheme: r.scheme, host: host, port: r.port))
            case let .replaceInURL(find, with, regex): r.target = replace(r.target, find, with, regex)
            case let .setQuery(name, value): r.target = setQuery(r.target, name, value)
            case let .setCookie(name, value): setCookie(&r.headers, name, value)
            case let .respond(status, type, body):
                return (.respond(EditableResponse(status: status, headers: [Header("Content-Type", type)], body: Data(body.utf8))), delay, missing)
            case let .respondWithFile(path, status):
                guard let data = FileManager.default.contents(atPath: (path as NSString).expandingTildeInPath) else {
                    return (.respond(EditableResponse(status: 502, headers: [Header("Content-Type", "text/plain")],
                                                      body: Data("Rule file not found: \(path)".utf8))), delay, missing)
                }
                return (.respond(EditableResponse(status: status, headers: [Header("Content-Type", FileInspector.type(of: data, at: path))], body: data)), delay, missing)
            case .block(let kind): return (.block(kind), delay, missing)
            case .delay(let ms): add(ms, to: &delay)
            case .setStatus: break
            default: common(action, &r.headers, &r.body, &missing)
            }
        }
        return (.forward(r), delay, missing)
    }

    public static func apply(_ actions: [RuleAction], to response: EditableResponse) -> (ResponseOutcome, delay: Int, missing: [String]) {
        var r = response, delay = 0, missing: [String] = []
        for action in actions where !isUnfinished(action) {
            switch action {
            case .setStatus(let s): r.status = s; r.reason = ""
            case let .setCookie(name, value): r.headers.append(Header("Set-Cookie", "\(name)=\(value); Path=/"))
            case let .respond(status, type, body):
                r = EditableResponse(status: status, headers: [Header("Content-Type", type)], body: Data(body.utf8))
            case let .respondWithFile(path, status):
                if let data = FileManager.default.contents(atPath: (path as NSString).expandingTildeInPath) {
                    r = EditableResponse(status: status, headers: [Header("Content-Type", FileInspector.type(of: data, at: path))], body: data)
                } else { missing.append("file “\(path)” to use") }
            case .block(let kind): return (.block(kind), delay, missing)
            case .delay(let ms): add(ms, to: &delay)
            case .setMethod, .redirect, .replaceInURL, .setQuery: break
            default: common(action, &r.headers, &r.body, &missing)
            }
        }
        return (.forward(r), delay, missing)
    }

    private static func common(_ action: RuleAction, _ headers: inout [Header], _ body: inout Data, _ missing: inout [String]) {
        // In words that nobody here can read there is nothing to find, and changed they would mean nothing.
        let isReadable = body.isEmpty || ContentCoding.canDecode(headers.first("Content-Encoding"))
        switch action {
        case .setJSON where !isReadable, .replaceInBody where !isReadable: missing.append("body that can be decoded")
        case let .setHeader(name, value): headers.set(name, value)
        case let .removeHeader(name): headers.remove(name)
        case let .setJSON(path, value):
            if let next = JSONPath.set(TextDecoding.utf8(body, headers), path: path, to: value) { TextDecoding.replace(&body, &headers, with: next) } else { missing.append("JSON field “\(path)”") }
        case let .replaceInBody(find, with, regex):
            guard !find.isEmpty else { return }
            let old = TextDecoding.utf8(body, headers)
            // Reading the text drops a byte order mark, which has to stay.
            if let text = String(data: old, encoding: .utf8) {
                let new = (old.starts(with: [0xEF, 0xBB, 0xBF]) ? old.prefix(3) : Data()) + Data(replace(text, find, with, regex).utf8)
                if new != old { TextDecoding.replace(&body, &headers, with: new) }
            } else if !regex { body = replaceBytes(body, Data(find.utf8), Data(with.utf8)) }
        case .setBody(let text):
            TextDecoding.replace(&body, &headers, with: Data(text.utf8))
            if !isReadable { headers.remove("Content-Encoding") }
        case .setBodyFromFile(let path):
            if let data = FileManager.default.contents(atPath: (path as NSString).expandingTildeInPath) {
                body = data
                if !isReadable { headers.remove("Content-Encoding") }
            } else { missing.append("file “\(path)” to use") }
        // Done by the callers. No `default`, so that a new action is not passed over in silence.
        case .setMethod, .redirect, .replaceInURL, .setQuery, .setCookie, .setStatus, .respond, .respondWithFile, .block, .delay: break
        }
    }

    private static func replace(_ text: String, _ find: String, _ with: String, _ regex: Bool) -> String {
        guard !find.isEmpty else { return text }
        guard regex else { return text.replacingOccurrences(of: find, with: with) }
        guard let r = RegexCache.regex(find) else { return text }
        return r.stringByReplacingMatches(in: text, range: NSRange(text.startIndex..., in: text), withTemplate: with)
    }

    private static func replaceBytes(_ data: Data, _ find: Data, _ with: Data) -> Data {
        var out = Data(), from = data.startIndex
        while let r = data.range(of: find, in: from..<data.endIndex) {
            out.append(data[from..<r.lowerBound]); out.append(with); from = r.upperBound
        }
        out.append(data[from...])
        return out
    }

    /// The other parameters stay exactly as they are: written anew, `%2B` would become `+`, which servers read as a space.
    private static func setQuery(_ target: String, _ name: String, _ value: String) -> String {
        func encoded(_ s: String) -> String {
            let safe = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/:@,")
            return s.addingPercentEncoding(withAllowedCharacters: safe) ?? s
        }
        func decoded(_ s: Substring) -> String {
            let text = s.replacingOccurrences(of: "+", with: " ")
            return text.removingPercentEncoding ?? text
        }
        let parts = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        var items = parts.count == 2 ? parts[1].split(separator: "&").filter { decoded($0.prefix { $0 != "=" }) != name }.map(String.init) : []
        items.append(encoded(name) + "=" + encoded(value))
        return (parts.first ?? "") + "?" + items.joined(separator: "&")
    }

    private static func setCookie(_ headers: inout [Header], _ name: String, _ value: String) {
        var pairs = headers.all("Cookie").flatMap { $0.components(separatedBy: ";") }.map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix(name + "=") }
        pairs.append("\(name)=\(value)")
        headers.remove("Cookie")
        headers.append(Header("Cookie", pairs.joined(separator: "; ")))
    }
}

/// A bad network, for the connections `scope` selects.
public struct NetworkConditions: Codable, Hashable, Sendable {
    public var name = "Off"
    public var enabled = false
    /// Connection-level fields only (`FilterField.isConnectionLevel`).
    public var scope = FilterNode.everything
    public var latencyMS = 0
    public var jitterMS = 0
    /// Kilobits per second; 0 is unlimited.
    public var downKbps = 0
    public var upKbps = 0
    /// UDP datagrams and WireGuard packets are dropped. A proxy cannot drop TCP segments, so for TCP the
    /// effect is imitated: a chunk that would have been lost waits for a retransmission timeout.
    public var lossPercent = 0.0
    /// Chance that a connection is reset at some point.
    public var resetPercent = 0.0
    /// The network disappears for `outageSeconds` every `outageEvery` seconds; 0 is never.
    public var outageEvery = 0
    public var outageSeconds = 0
    public var offline = false
    public var dnsFailure = false
    public init() {}

    /// What is in force, for whoever wonders: the name stays that of the last preset when the numbers are changed, or "Off".
    public var label: String {
        if let p = Self.presets.first(where: { p in var c = self; (c.name, c.enabled, c.scope) = (p.name, p.enabled, p.scope); return c == p }) { return p.name }
        return name == "Off" || Self.presets.contains { $0.name == name } ? "Custom" : name
    }

    public static let presets: [NetworkConditions] = {
        func make(_ name: String, _ edit: (inout NetworkConditions) -> Void) -> NetworkConditions {
            var c = NetworkConditions(); c.name = name; edit(&c); return c
        }
        return [
            make("3G") { $0.latencyMS = 100; $0.jitterMS = 30; $0.downKbps = 1600; $0.upKbps = 750 },
            make("EDGE") { $0.latencyMS = 400; $0.jitterMS = 100; $0.downKbps = 240; $0.upKbps = 200 },
            make("Bad Wi-Fi") { $0.latencyMS = 40; $0.jitterMS = 150; $0.downKbps = 4000; $0.upKbps = 1000; $0.lossPercent = 5 },
            make("Very lossy") { $0.latencyMS = 80; $0.lossPercent = 30 },
            make("Flapping") { $0.outageEvery = 20; $0.outageSeconds = 5 },
            make("DNS failure") { $0.dnsFailure = true },
            make("100% loss") { $0.offline = true },
        ]
    }()
}
