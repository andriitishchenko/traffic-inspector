import Foundation

public enum FilterField: String, Codable, CaseIterable, Sendable {
    case text, app, pid, device, host, port, url, path, query, method, status, proto, scheme, interception
    case contentType, size, requestSize, responseSize, duration, time, direction
    case header, requestHeader, responseHeader, cookie, formField, json
    case body, requestBody, responseBody
    case fileName, fileType, fileHash, fileContent
    case mailFrom, mailTo, mailSubject
    case finding, rule, note, flagged
    case format, operation, chain, noise

    public var label: String {
        switch self {
        case .text: return "Anything"
        case .app: return "App or process"
        case .pid: return "Process ID"
        case .device: return "Device"
        case .host: return "Domain"
        case .port: return "Port"
        case .url: return "URL"
        case .path: return "URL path"
        case .query: return "Query parameter"
        case .method: return "Method"
        case .status: return "Status code"
        case .proto: return "Protocol"
        case .scheme: return "Scheme"
        case .interception: return "Interception"
        case .contentType: return "Content type"
        case .size: return "Total size"
        case .requestSize: return "Request size"
        case .responseSize: return "Response size"
        case .duration: return "Duration (ms)"
        case .time: return "Seconds ago"
        case .direction: return "Direction (out, in)"
        case .header: return "Header"
        case .requestHeader: return "Request header"
        case .responseHeader: return "Response header"
        case .cookie: return "Cookie"
        case .formField: return "Form field"
        case .json: return "JSON field"
        case .body: return "Body"
        case .requestBody: return "Request body"
        case .responseBody: return "Response body"
        case .fileName: return "File name"
        case .fileType: return "File type"
        case .fileHash: return "File SHA-256"
        case .fileContent: return "File content"
        case .mailFrom: return "Mail sender"
        case .mailTo: return "Mail recipient"
        case .mailSubject: return "Mail subject"
        case .finding: return "Sensitive data"
        case .rule: return "Applied rule"
        case .note: return "Note or error"
        case .flagged: return "Flagged"
        case .format: return "API format"
        case .operation: return "API operation"
        case .chain: return "Stream or sign-in"
        case .noise: return "Kind of noise"
        }
    }

    /// The field takes a name too: which header, which cookie, which JSON key.
    public var takesKey: Bool {
        [.query, .header, .requestHeader, .responseHeader, .cookie, .formField, .json].contains(self)
    }
    public var isNumeric: Bool {
        [.pid, .port, .status, .size, .requestSize, .responseSize, .duration, .time].contains(self)
    }
    /// Needs the stored bodies, not just the exchange.
    public var needsBody: Bool { [.formField, .json, .body, .requestBody, .responseBody, .fileContent].contains(self) }
    /// Worked out from the bodies once an exchange has ended; while it is under way, when a filter asks.
    var isLearned: Bool { [.fileName, .fileType, .fileHash, .finding, .format, .operation, .chain].contains(self) }
    /// Whether a rule or breakpoint for `side` can find anything in it. The answer is not known at the request, and flags are set later.
    public func isKnown(at side: Side) -> Bool {
        self != .flagged && (side == .response || ![.status, .responseHeader, .responseBody, .responseSize, .duration].contains(self))
    }
    /// Known when the connection opens: usable for connection-wide decisions.
    public var isConnectionLevel: Bool { [.app, .pid, .device, .host, .port, .scheme].contains(self) }
}

public enum FilterOp: String, Codable, CaseIterable, Sendable {
    case contains, equals, hasPrefix, hasSuffix, matches, greater, less, exists
    public var label: String {
        switch self {
        case .contains: return "contains"
        case .equals: return "is"
        case .hasPrefix: return "starts with"
        case .hasSuffix: return "ends with"
        case .matches: return "matches regex"
        case .greater: return "≥"
        case .less: return "≤"
        case .exists: return "exists"
        }
    }
}

public struct FilterCondition: Codable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var field: FilterField
    public var key: String
    public var op: FilterOp
    public var value: String
    public var negated: Bool

    public init(_ field: FilterField, _ op: FilterOp = .contains, _ value: String = "", key: String = "", negated: Bool = false) {
        self.field = field
        self.op = op
        self.value = value
        self.key = key
        self.negated = negated
    }
}

public indirect enum FilterNode: Codable, Hashable, Sendable {
    case all([FilterNode])
    case any([FilterNode])
    case not(FilterNode)
    case condition(FilterCondition)

    public static let everything = FilterNode.all([])

    public var isEverything: Bool { if case .all(let n) = self { return n.isEmpty } else { return false } }

    public var conditions: [FilterCondition] {
        switch self {
        case .all(let n), .any(let n): return n.flatMap(\.conditions)
        case .not(let n): return n.conditions
        case .condition(let c): return [c]
        }
    }
    public var needsBody: Bool { conditions.contains { $0.field.needsBody } }
    public func needsBody(_ side: Side) -> Bool {
        conditions.contains { c in
            c.field.needsBody && (c.field != .requestBody || side == .request) && (c.field != .responseBody || side == .response)
        }
    }
}

/// An exchange with its bodies at hand, content-decoded, loaded only when a condition asks.
public final class FilterSubject {
    public let exchange: Exchange
    private let load: (Side) -> Data
    private lazy var requestBody = load(.request)
    private lazy var responseBody = load(.response)
    /// For plain words in a search: whether the full-text index has the word in this exchange.
    public var fullText: ((String) -> Bool)?
    /// Under way: what is learned at the end must be worked out here.
    fileprivate var isLive = false
    fileprivate lazy var learned: Exchange = {
        guard isLive else { return exchange }
        var e = exchange
        for a in AnalyzerRegistry.analyzers { a.analyze(&e, request: requestBody, response: responseBody) }
        return e
    }()

    public init(_ exchange: Exchange, body: @escaping (Side) -> Data = { _ in Data() }) {
        self.exchange = exchange
        self.load = body
    }
    public func body(_ side: Side) -> Data { side == .request ? requestBody : responseBody }

    /// A message on its way: no index has it yet, so plain words are looked up in all of it.
    public static func live(_ exchange: Exchange, body: @escaping (Side) -> Data) -> FilterSubject {
        let s = FilterSubject(exchange, body: body)
        s.isLive = true
        s.fullText = { [unowned s] word in SearchText.isAnywhere(word, in: exchange, request: s.body(.request), response: s.body(.response)) }
        return s
    }
}

public enum FilterEvaluator {
    /// Whether what one message of an open connection says makes the filter hold. One that holds without it, such as only a domain, is
    /// about the connection: it does not take every message.
    public static func matches(_ node: FilterNode, message: Data, _ side: Side, of e: Exchange) -> Bool {
        func holds(_ data: Data) -> Bool {
            let s = FilterSubject(e) { $0 == side ? data : Data() }
            s.isLive = true
            s.fullText = { word in
                Encoded.contains(word, in: data) || !word.utf8.allSatisfy { $0 < 0x80 } && String(decoding: data, as: UTF8.self).range(of: word, options: .caseInsensitive) != nil
            }
            return matches(node, s)
        }
        return !message.isEmpty && holds(message) && !holds(Data())
    }
    /// False when no message of this connection can make the filter hold.
    public static func mayMatchMessages(_ node: FilterNode, of e: Exchange) -> Bool {
        node.conditions.contains { $0.field.needsBody || $0.field == .text } && early(node, e) != false
    }

    public static func matches(_ node: FilterNode, _ subject: FilterSubject) -> Bool {
        switch node {
        case .all(let nodes): return nodes.allSatisfy { matches($0, subject) }
        case .any(let nodes): return nodes.isEmpty || nodes.contains { matches($0, subject) }
        case .not(let inner): return !matches(inner, subject)
        case .condition(let c): return evaluate(c, subject) != c.negated
        }
    }

    /// What can be said before the bodies are there; nil when it depends on what is in one, or on its size.
    public static func early(_ node: FilterNode, _ e: Exchange) -> Bool? {
        switch node {
        case .all(let nodes):
            let all = nodes.map { early($0, e) }
            return all.contains(false) ? false : all.contains(nil) ? nil : true
        case .any(let nodes):
            let all = nodes.map { early($0, e) }
            return all.isEmpty || all.contains(true) ? true : all.contains(nil) ? nil : false
        case .not(let inner): return early(inner, e).map { !$0 }
        case .condition(let c):
            if c.field.needsBody || c.field.isLearned || [.size, .requestSize, .responseSize].contains(c.field) { return nil }
            let holds = evaluate(c, live(e))
            return holds || c.field != .text || c.op != .contains ? holds != c.negated : nil
        }
    }
    private static func live(_ e: Exchange) -> FilterSubject { .live(e) { _ in Data() } }

    private static func evaluate(_ c: FilterCondition, _ subject: FilterSubject) -> Bool {
        let values = self.values(c, subject)
        if c.op == .exists { return values.contains { !$0.isEmpty } }
        if c.op == .greater || c.op == .less {
            guard let limit = number(c.value) else { return false }
            return values.contains { v in number(v).map { c.op == .greater ? $0 >= limit : $0 <= limit } ?? false }
        }
        if c.field.isNumeric, c.op == .equals || c.op == .contains, let wanted = number(c.value) {
            return values.contains { number($0) == wanted }
        }
        // As in the search bar: 4xx is every status that begins with 4.
        if c.field == .status, c.op == .equals || c.op == .contains, c.value.count == 3, c.value.lowercased().hasSuffix("xx") {
            return values.contains { $0.first == c.value.first }
        }
        // A domain also stands for its subdomains, and `*.example.com` reads the same.
        if c.field == .host, c.op == .equals { return values.contains { HostPattern.matches($0, c.value) } }
        if c.op == .matches {
            guard let regex = RegexCache.regex(c.value) else { return false }
            return values.contains { regex.firstMatch(in: $0, range: NSRange($0.startIndex..., in: $0)) != nil }
        }
        let wanted = c.value.lowercased()
        if c.field == .text, c.op == .contains, subject.fullText?(c.value) == true { return true }
        return values.contains { raw in
            let v = raw.lowercased()
            switch c.op {
            case .contains: return v.contains(wanted)
            case .equals: return v == wanted
            case .hasPrefix: return v.hasPrefix(wanted)
            case .hasSuffix: return v.hasSuffix(wanted)
            default: return false
            }
        }
    }

    private static func values(_ c: FilterCondition, _ s: FilterSubject) -> [String] {
        let e = c.field.isLearned ? s.learned : s.exchange
        func named(_ fields: [Header]) -> [String] {
            c.key.isEmpty ? fields.map { "\($0.name): \($0.value)" } : fields.all(c.key)
        }
        func int(_ v: Int?) -> [String] { v.map { [String($0)] } ?? [] }
        switch c.field {
        case .text:
            return [e.url, e.source.name, e.method, e.status.map(String.init) ?? "", e.mail?.subject ?? "", e.comment ?? "", e.api?.operation ?? ""]
                + e.files.map(\.name)
        case .app: return [e.source.name, e.source.bundleID, e.source.signingID, e.source.path].compactMap { $0 }
        case .pid: return e.source.pid.map { [String($0)] } ?? []
        case .device: return [e.source.device, e.source.deviceLabel].compactMap { $0 }
        case .host: return [e.host]
        case .port: return [String(e.port)]
        case .url: return [e.url]
        case .path: return [e.path]
        case .query: return c.key.isEmpty ? [e.query ?? ""] : e.queryItems.all(c.key)
        case .method: return [e.method]
        case .status: return int(e.status)
        case .proto: return [e.proto.rawValue]
        case .scheme: return [e.scheme]
        case .interception: return [e.interception.rawValue, e.interception.label]
        case .contentType: return [e.request.contentType, e.response.contentType].compactMap { $0 }
        case .size: return [String(e.request.bodySize.capped(plus: e.response.bodySize))]
        case .requestSize: return [String(e.request.bodySize)]
        case .responseSize: return [String(e.response.bodySize)]
        // Of an answer on its way: how long it took until now.
        case .duration: return int(e.milliseconds ?? (s.isLive && e.status != nil ? Exchange.milliseconds(-e.startedAt.timeIntervalSinceNow) : nil))
        case .time: return [String(Exchange.milliseconds(-e.startedAt.timeIntervalSinceNow) / 1000)]
        case .direction: return [e.isOutgoing ? "out" : "in"]
        case .header: return named(e.request.headers + e.response.headers)
        case .requestHeader: return named(e.request.headers)
        case .responseHeader: return named(e.response.headers)
        case .cookie: return named(Cookies.parse(e))
        case .formField: return named(formFields(s))
        case .json:
            return Side.allCases.flatMap { side in JSONPath.values(s.body(side), key: c.key) }
        case .body: return Side.allCases.map { text(s, $0) }
        case .requestBody: return [text(s, .request)]
        case .responseBody: return [text(s, .response)]
        case .fileName: return e.files.flatMap { [$0.name] + ($0.contents ?? []) }
        case .fileType: return e.files.flatMap { [$0.detectedType, $0.declaredType ?? "", ($0.name as NSString).pathExtension] }
        case .fileHash: return e.files.map(\.sha256)
        case .fileContent:
            return Side.allCases.flatMap { side in
                FileInspector.files(in: e, side: side, body: s.body(side)).flatMap { FileInspector.texts($0.data, type: $0.info.detectedType) }
            }
        case .mailFrom: return [e.mail?.from, e.mail?.account].compactMap { $0 }
        case .mailTo: return e.mail?.to ?? []
        case .mailSubject: return e.mail.map { [$0.subject] } ?? []
        case .finding: return e.findings
        case .rule: return e.appliedRules
        case .note: return [e.note, e.error, e.comment, e.api?.error].compactMap { $0 }
        case .flagged: return e.flagged ? ["yes"] : []
        case .format: return [e.api?.format].compactMap { $0 }
        case .operation: return [e.api?.operation].compactMap { $0 }
        case .chain: return [e.api?.chain].compactMap { $0 }
        case .noise: return [NoiseKind.of(e)?.rawValue].compactMap { $0 }
        }
    }

    /// The body as text; a mail body with its parts transfer-decoded.
    private static func text(_ s: FilterSubject, _ side: Side) -> String {
        SearchText.body(s.exchange, side: side, body: s.body(side))
    }

    private static func formFields(_ s: FilterSubject) -> [Header] {
        let type = s.exchange.request.contentType?.lowercased() ?? ""
        if type.contains("x-www-form-urlencoded") {
            return FormData.urlEncoded(String(decoding: s.body(.request), as: UTF8.self))
        }
        return MIME.multipart(s.body(.request), contentType: s.exchange.request.contentType).compactMap { part in
            part.fieldName.map { Header($0, part.fileName ?? String(decoding: part.body.prefix(64 * 1024), as: UTF8.self)) }
        }
    }

    /// "10k", "5m", "2xx" is not a number.
    static func number(_ text: String) -> Double? {
        let t = text.trimmingCharacters(in: .whitespaces).lowercased()
        for (suffix, factor) in [("kb", 1024.0), ("mb", 1_048_576), ("gb", 1_073_741_824), ("k", 1024), ("m", 1_048_576), ("g", 1_073_741_824)]
        where t.hasSuffix(suffix) {
            return Double(t.dropLast(suffix.count)).map { $0 * factor }
        }
        return Double(t)
    }
}

public enum RegexCache {
    nonisolated(unsafe) private static let cache = NSCache<NSString, NSRegularExpression>()
    public static func regex(_ pattern: String) -> NSRegularExpression? {
        if let hit = cache.object(forKey: pattern as NSString) { return hit }
        guard let made = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        cache.setObject(made, forKey: pattern as NSString)
        return made
    }
}

public enum HostPattern {
    /// `example.com` and `*.example.com` cover the domain and its subdomains; `*` covers everything.
    public static func matches(_ host: String, _ pattern: String) -> Bool {
        let host = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        var p = pattern.lowercased().trimmingCharacters(in: .whitespaces)
        if p == "*" { return true }
        if p.hasPrefix("*.") { p.removeFirst(2) }
        return !p.isEmpty && (host == p || host.hasSuffix("." + p))
    }
    /// The host or a domain above it is in the list; quick for long lists.
    static func isIn(_ host: String, _ domains: Set<String>) -> Bool {
        var rest = host.lowercased()[...]
        while true {
            if domains.contains(String(rest)) { return true }
            guard let dot = rest.firstIndex(of: ".") else { return false }
            rest = rest[rest.index(after: dot)...]
        }
    }
}

public enum Cookies {
    public static func parse(_ e: Exchange) -> [Header] {
        e.request.headers.all("Cookie").flatMap { $0.split(separator: ";") }.compactMap { pair($0) }
            + e.response.headers.all("Set-Cookie").compactMap { $0.split(separator: ";").first.flatMap { pair($0) } }
    }
    private static func pair(_ s: Substring) -> Header? {
        // `sid=` is a cookie too: that is how servers clear one.
        let kv = s.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        return kv.count == 2 ? Header(kv[0], kv[1]) : nil
    }
}

/// Dotted paths: `user.items.0.name`. `*` is every item of a list or object, `**` any depth: `items.*.hp`, `**.health`.
/// A backslash takes the special meaning from a dot or an asterisk in a key.
public enum JSONPath {
    private enum Step: Equatable { case key(String), each, anywhere }

    private static func steps(_ path: String) -> [Step] {
        var out: [Step] = [], key = "", escaped = false, special = true
        func end() {
            if !key.isEmpty { out.append(special && key == "*" ? .each : special && key == "**" ? .anywhere : .key(key)) }
            key = ""; special = true
        }
        for c in path {
            if escaped { key.append(c); escaped = false; special = false }
            else if c == "\\" { escaped = true }
            else if c == "." { end() }
            else { key.append(c) }
        }
        if escaped { key.append("\\") }
        end()
        return out
    }

    /// Whether `set` can work with it: not empty, and `**` is followed by what to look for.
    public static func isSettable(_ path: String) -> Bool { let s = steps(path); return !s.isEmpty && s.last != .anywhere }

    /// The keys named in the path, without the asterisks.
    public static func keys(_ path: String) -> [String] { steps(path).compactMap { if case .key(let k) = $0 { return k } else { return nil } } }

    /// A key as it is written in a path. Nil for an empty one, which paths cannot name.
    public static func escape(_ key: String) -> String? {
        key.isEmpty ? nil : key.replacingOccurrences(of: "\\", with: "\\\\", options: .literal).replacingOccurrences(of: ".", with: "\\.", options: .literal).replacingOccurrences(of: "*", with: "\\*", options: .literal)
    }

    /// Every value found at `key`: a path, or a key at any depth.
    public static func values(_ data: Data, key: String) -> [String] {
        // A byte order mark may come first, and UTF-16 has zeros.
        guard let first = data.first(where: { ![0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF, 0xFF, 0xFE, 0].contains($0) }), first == 0x7B || first == 0x5B, let root = JSONValue.objects(data) else { return [] }
        if key.isEmpty { return leaves(root) }
        var found: [Any] = [], out: [String] = []
        collect(root, steps(key)[...], &found)
        if !found.isEmpty { return found.flatMap(leaves) }
        search(root, key, &out)
        return out
    }

    /// Sets the value at a path; nil when the path does not exist. A plain path may name a new key in an existing object;
    /// one with asterisks changes only what is there. Everything else stays byte for byte: read and written again, 19.99 would become
    /// 19.989999999999998, and a server that checks a signature would refuse the body.
    public static func set(_ data: Data, path: String, to text: String) -> Data? {
        // UTF-16 without a byte order mark passes for UTF-8 with zeros; the new value would not fit in.
        guard isSettable(path), JSONValue.objects(data) != nil, !data.contains(0), String(data: data, encoding: .utf8) != nil else { return nil }
        // A byte order mark is allowed only at the start of a document.
        var value = Data(text.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}"))).utf8)
        if JSONValue.objects(value, .fragmentsAllowed) == nil || hasSpareComma(value) {
            guard let quoted = try? JSONSerialization.data(withJSONObject: text, options: [.fragmentsAllowed, .withoutEscapingSlashes]) else { return nil }
            value = quoted
        }
        let steps = steps(path), bytes = [UInt8](data)
        var scanner = Scanner(bytes: bytes), edits: [(range: Range<Int>, new: Data)] = []
        guard let root = scanner.node() else { return nil }
        find(root, steps[...], value, adds: !steps.contains { $0 == .each || $0 == .anywhere }, &edits)
        // The outermost counts: what is put in is not searched again.
        edits.sort { ($0.range.lowerBound, $1.range.upperBound) < ($1.range.lowerBound, $0.range.upperBound) }
        var out = Data(), at = 0
        for e in edits where e.range.lowerBound >= at {
            out += bytes[at..<e.range.lowerBound]
            out += e.new
            at = e.range.upperBound
        }
        return edits.isEmpty ? nil : out + bytes[at...]
    }

    /// A comma before the end of a list or an object: Apple's parser lets it pass, others do not.
    private static func hasSpareComma(_ json: Data) -> Bool {
        var inText = false, isEscaped = false, afterComma = false
        for b in json {
            if inText {
                if isEscaped { isEscaped = false } else if b == 0x5C { isEscaped = true } else if b == 0x22 { inText = false }
                continue
            }
            switch b {
            case 0x20, 0x09, 0x0A, 0x0D: continue
            case 0x5D, 0x7D: if afterComma { return true }
            case 0x22: inText = true
            default: break
            }
            afterComma = b == 0x2C
        }
        return false
    }

    /// Indented, with sorted keys. Numbers stay as they are written: read and written again, 59.99 would become 59.990000000000002 and
    /// 1.0 would become 1. Nil when it is not JSON in UTF-8.
    static func pretty(_ data: Data) -> String? {
        guard JSONValue.objects(data, .fragmentsAllowed) != nil, !data.contains(0), String(data: data, encoding: .utf8) != nil else { return nil }
        var scanner = Scanner(bytes: [UInt8](data)), out = ""
        guard let root = scanner.node() else { return nil }
        write(root, scanner, "\n", &out)
        return out
    }

    private static func write(_ n: Node, _ s: Scanner, _ line: String, _ out: inout String) {
        func string(_ r: Range<Int>) {
            let raw = s.bytes[r]
            // Without the escapes that only make it hard to read.
            if raw.contains(0x5C), let d = try? JSONSerialization.data(withJSONObject: s.text(r), options: [.fragmentsAllowed, .withoutEscapingSlashes]) { out += String(decoding: d, as: UTF8.self) }
            else { out += String(decoding: raw, as: UTF8.self) }
        }
        let first = s.bytes[n.range.lowerBound], inner = line + "  "
        if first == 0x22 { return string(n.range) }
        guard first == 0x7B || first == 0x5B else { return out += String(decoding: s.bytes[n.range], as: UTF8.self) }
        out += n.isObject ? "{" : "["
        for (i, m) in n.members.sorted(by: { $0.key < $1.key }).enumerated() {
            out += (i > 0 ? "," : "") + inner
            string(m.name)
            out += " : "
            write(m.node, s, inner, &out)
        }
        for (i, item) in n.items.enumerated() {
            out += (i > 0 ? "," : "") + inner
            write(item, s, inner, &out)
        }
        out += (n.members.isEmpty && n.items.isEmpty ? "" : line) + (n.isObject ? "}" : "]")
    }

    /// A value and where it stands.
    private struct Node {
        var range: Range<Int>, members: [(key: String, name: Range<Int>, node: Node)] = [], items: [Node] = [], isObject = false
    }

    /// Finds the places of values in text that is known to be JSON.
    private struct Scanner {
        let bytes: [UInt8]
        var i = 0

        private mutating func skip() { while i < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[i]) { i += 1 } }
        private mutating func string() -> Range<Int> {
            let start = i
            i += 1
            while i < bytes.count, bytes[i] != 0x22 { i += bytes[i] == 0x5C ? 2 : 1 }
            i = min(i + 1, bytes.count)
            return start..<i
        }
        /// What the string in quotes at `r` says.
        func text(_ r: Range<Int>) -> String {
            // Nearly all have no escapes, and a parser for each would be slow.
            if !bytes[r].contains(0x5C) { return String(decoding: bytes[r].dropFirst().dropLast(), as: UTF8.self) }
            return (try? JSONSerialization.jsonObject(with: Data(bytes[r]), options: .fragmentsAllowed)) as? String ?? ""
        }
        mutating func node() -> Node? {
            if i == 0, bytes.starts(with: [0xEF, 0xBB, 0xBF]) { i = 3 }
            skip()
            guard i < bytes.count else { return nil }
            let start = i
            switch bytes[i] {
            case 0x22: return Node(range: string())
            case 0x7B, 0x5B:
                var n = Node(range: start..<start, isObject: bytes[i] == 0x7B)
                i += 1
                while true {
                    skip()
                    guard i < bytes.count else { return nil }
                    if bytes[i] == 0x7D || bytes[i] == 0x5D { i += 1; break }
                    if bytes[i] == 0x2C { i += 1; continue }
                    var key = "", name = i..<i
                    if n.isObject {
                        guard bytes[i] == 0x22 else { return nil }
                        let r = string()
                        (key, name) = (text(r), r)
                        skip()
                        guard i < bytes.count, bytes[i] == 0x3A else { return nil }
                        i += 1
                    }
                    guard let child = node() else { return nil }
                    if n.isObject { n.members.append((key, name, child)) } else { n.items.append(child) }
                }
                n.range = start..<i
                return n
            default:
                while i < bytes.count, ![0x2C, 0x7D, 0x5D, 0x20, 0x09, 0x0A, 0x0D].contains(bytes[i]) { i += 1 }
                return i > start ? Node(range: start..<i) : nil
            }
        }
    }

    private static func find(_ node: Node, _ path: ArraySlice<Step>, _ value: Data, adds: Bool, _ out: inout [(range: Range<Int>, new: Data)]) {
        guard let step = path.first else { return out.append((node.range, value)) }
        let rest = path.dropFirst(), children = node.isObject ? node.members.map(\.node) : node.items
        switch step {
        case .key(let key):
            if node.isObject {
                let found = node.members.filter { $0.key == key }
                found.forEach { find($0.node, rest, value, adds: adds, &out) }
                guard found.isEmpty, adds, rest.isEmpty, let name = try? JSONSerialization.data(withJSONObject: key, options: [.fragmentsAllowed, .withoutEscapingSlashes]) else { return }
                let at = node.members.last?.node.range.upperBound ?? node.range.lowerBound + 1
                out.append((at..<at, Data((node.members.isEmpty ? "" : ",").utf8) + name + Data(":".utf8) + value))
            } else if let i = Int(key), children.indices.contains(i) { find(children[i], rest, value, adds: adds, &out) }
        case .each: children.forEach { find($0, rest, value, adds: adds, &out) }
        case .anywhere:
            find(node, rest, value, adds: adds, &out)
            children.forEach { find($0, path, value, adds: adds, &out) }
        }
    }

    private static func collect(_ node: Any, _ path: ArraySlice<Step>, _ out: inout [Any]) {
        guard let step = path.first else { return out.append(node) }
        let rest = path.dropFirst()
        let children = (node as? [String: Any]).map { d in d.keys.sorted().compactMap { d[$0] } } ?? node as? [Any] ?? []
        switch step {
        case .key(let key):
            if let dict = node as? [String: Any] { if let child = dict[key] { collect(child, rest, &out) } }
            else if let i = Int(key), children.indices.contains(i) { collect(children[i], rest, &out) }
        case .each: children.forEach { collect($0, rest, &out) }
        case .anywhere:
            if !rest.isEmpty { collect(node, rest, &out) }
            children.forEach { collect($0, path, &out) }
        }
    }

    private static func leaves(_ node: Any) -> [String] {
        if let dict = node as? [String: Any] { return dict.keys.sorted().flatMap { leaves(dict[$0]!) } }
        if let list = node as? [Any] { return list.flatMap(leaves) }
        // As numbers, `true` and `false` would be 1 and 0.
        if let n = node as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() { return [n.boolValue ? "true" : "false"] }
        // An NSNumber describes itself with 15 digits: 0.30000000000000004 would read 0.3.
        if let n = node as? NSNumber, !(n is NSDecimalNumber), n.doubleValue != n.doubleValue.rounded() { return ["\(n.doubleValue)"] }
        return node is NSNull ? [] : ["\(node)"]
    }

    private static func search(_ node: Any, _ key: String, _ out: inout [String]) {
        if let dict = node as? [String: Any] {
            for (k, v) in dict { k.caseInsensitiveCompare(key) == .orderedSame ? out.append(contentsOf: leaves(v)) : search(v, key, &out) }
        } else if let list = node as? [Any] {
            list.forEach { search($0, key, &out) }
        }
    }
}

/// The search bar: `host:example.com method:POST status:>=400 header.x-api-key:abc -app:Chrome /regex/ "two words"`.
/// Terms are ANDed; `OR` between two terms ORs them; `-` negates.
public enum FilterQuery {
    private static let aliases: [String: FilterField] = [
        "domain": .host, "process": .app, "type": .contentType, "file": .fileName, "sha256": .fileHash, "from": .mailFrom,
        "to": .mailTo, "subject": .mailSubject, "protocol": .proto, "form": .formField, "ms": .duration, "state": .interception,
        "content": .fileContent, "sensitive": .finding, "api": .format, "op": .operation,
    ]

    public static func parse(_ text: String) -> FilterNode {
        var nodes: [FilterNode] = [], joinNext = false
        for token in tokens(text) {
            if token == "OR", !nodes.isEmpty { joinNext = true; continue }
            guard let c = condition(token) else { continue }
            let node = FilterNode.condition(c)
            if joinNext, let last = nodes.popLast() {
                if case .any(let list) = last { nodes.append(.any(list + [node])) } else { nodes.append(.any([last, node])) }
                joinNext = false
            } else {
                nodes.append(node)
            }
        }
        return .all(nodes)
    }

    public static func tokens(_ text: String) -> [String] {
        var out: [String] = [], current = "", quoted = false
        for c in text {
            if c == "\"" { quoted.toggle(); continue }
            if c.isWhitespace, !quoted { if !current.isEmpty { out.append(current) }; current = "" } else { current.append(c) }
        }
        return current.isEmpty ? out : out + [current]
    }

    private static func condition(_ raw: String) -> FilterCondition? {
        var token = raw, negated = false
        if token.count > 1, token.hasPrefix("-") { negated = true; token.removeFirst() }
        if let colon = token.firstIndex(of: ":") {
            let left = token[..<colon].split(separator: ".", maxSplits: 1).map(String.init)
            var value = String(token[token.index(after: colon)...])
            let name = left.first ?? ""
            if let field = aliases[name.lowercased()] ?? FilterField.allCases.first(where: { $0.rawValue.lowercased() == name.lowercased() }) {
                let key = left.count > 1 ? left[1] : ""
                var op: FilterOp = field == .host || field == .method ? .equals : .contains
                if value.isEmpty || value == "*" { op = .exists }
                else if value.hasPrefix(">=") { op = .greater; value.removeFirst(2) }
                else if value.hasPrefix("<=") { op = .less; value.removeFirst(2) }
                else if value.hasPrefix(">") { op = .greater; value = beside(value.dropFirst(), 1, field) }
                else if value.hasPrefix("<") { op = .less; value = beside(value.dropFirst(), -1, field) }
                else if value.hasPrefix("=") { op = .equals; value.removeFirst() }
                else if value.count > 2, value.hasPrefix("/"), value.hasSuffix("/"), field != .path { op = .matches; value = String(value.dropFirst().dropLast()) }
                else if field == .status, value.lowercased().hasSuffix("xx"), value.count == 3 { op = .matches; value = "^\(value.first!)" }
                return FilterCondition(field, op, value, key: key, negated: negated)
            }
        }
        return token.isEmpty ? nil : FilterCondition(.text, .contains, token, negated: negated)
    }

    /// The operators are ≥ and ≤. The numeric fields are whole numbers, so more than 400 is at least 401.
    private static func beside(_ limit: Substring, _ step: Double, _ field: FilterField) -> String {
        guard field.isNumeric, let n = FilterEvaluator.number(String(limit)), abs(n) < 1e15 else { return String(limit) }
        return String(Int((step > 0 ? n.rounded(.down) : n.rounded(.up)) + step))
    }
}

/// What the full-text index holds for an exchange.
public enum SearchText {
    /// Whether `word` stands anywhere in a message, however it is written there: URL, headers, tokens, body, files, also what is encoded in
    /// them. What is quick to look at comes first.
    static func isAnywhere(_ word: String, in e: Exchange, request: Data, response: Data) -> Bool {
        guard !word.isEmpty else { return true }
        let isASCII = word.utf8.allSatisfy { $0 < 0x80 }
        func has(_ s: String?) -> Bool { s?.range(of: word, options: .caseInsensitive) != nil }
        func isIn(_ s: String) -> Bool { has(s) || Encoded.contains(word, in: Data(s.utf8)) }
        if isIn(e.url) || e.queryItems.contains(where: { isIn($0.name) || isIn($0.value) }) { return true }
        if let m = e.mail, ([m.subject, m.from, m.account] + m.to).contains(where: has) { return true }
        for h in e.request.headers + e.request.trailers + e.response.headers + e.response.trailers where isIn("\(h.name): \(h.value)") { return true }
        for (side, data) in [(Side.request, request), (.response, response)] where !data.isEmpty {
            if Encoded.contains(word, in: data) { return true }
            let type = e.message(side).contentType?.lowercased() ?? ""
            // In other encodings than those that keep ASCII as it is, and in mail, the bytes are not the text.
            if e.proto.isMail || !isASCII || type.contains("utf-16") || data.starts(with: [0xFE, 0xFF]) || data.starts(with: [0xFF, 0xFE]),
               has(body(e, side: side, body: data, limit: .max)) { return true }
            if type.contains("x-www-form-urlencoded"),
               FormData.urlEncoded(String(decoding: data, as: UTF8.self)).contains(where: { isIn($0.name) || isIn($0.value) }) { return true }
            // Its files are taken apart: archives, Office, PDF, attachments.
            if FileInspector.files(in: e, side: side, body: data).contains(where: { f in
                has(f.info.name) || f.info.contents?.contains(where: has) == true || Encoded.contains(word, in: f.data)
                    || !isASCII && has(FileInspector.text(f.data, type: f.info.detectedType))
            }) { return true }
        }
        return false
    }

    public static func body(_ e: Exchange, side: Side, body: Data, limit: Int = 4 * 1024 * 1024) -> String {
        guard !body.isEmpty else { return "" }
        if e.proto.isMail {
            return MIME.parse(body).leaves.filter { !$0.isAttachment }
                .compactMap { TextDecoding.string($0.body, contentType: $0.headers.first("Content-Type")) }.joined(separator: "\n")
        }
        let start = TextDecoding.start(of: body, limit)
        return TextDecoding.string(start, contentType: e.message(side).contentType) ?? String(decoding: start, as: UTF8.self)
    }
}
