import Foundation

/// What is spoken on top of HTTP (or another protocol), and which operation of it: a hundred `POST /graphql` told apart.
public struct APICall: Codable, Hashable, Sendable {
    public var format: String
    /// `query GetUser`, `tools/list`, `PUBLISH`.
    public var operation: String?
    /// What went wrong according to the answer itself; the HTTP status may still be 200.
    public var error: String?
    /// What belongs together: the pieces of one stream, the steps of the sign-ins of one client.
    public var chain: String?
    public init(_ format: String, _ operation: String? = nil, error: String? = nil) { self.format = format; self.operation = operation; self.error = error }

    public static let formats = ["GraphQL", "JSON-RPC", "gRPC", "SOAP", "XML-RPC", "OAuth", "WebDAV", "CalDAV", "CardDAV", "SSE", "HLS", "DASH", "DoH", "DNS", "MQTT", "FTP"]
}

struct APIAnalyzer: ExchangeAnalyzer {
    func analyze(_ e: inout Exchange, request: Data, response: Data) {
        guard e.proto.isHTTP else { return }
        e.api = APIFormat.find(e, request: request, response: response)
        Chains.shared.link(&e, request: request, response: response)
    }
}

/// Finds what belongs together. A playlist names its pieces, and a sign-in gives a `state` that comes back, so the first is remembered for those after it.
final class Chains: @unchecked Sendable {
    static let shared = Chains()
    private let lock = NSLock()
    private var known: [String: String] = [:], order: [String] = []
    private static let most = 4000

    private func remember(_ key: String, _ chain: String) {
        lock.withLock {
            if known.updateValue(chain, forKey: key) == nil { order.append(key) }
            guard order.count > Self.most else { return }
            order.prefix(Self.most / 4).forEach { known[$0] = nil }
            order.removeFirst(Self.most / 4)
        }
    }
    private func chain(_ key: String) -> String? { lock.withLock { known[key] } }
    private static func folder(_ u: URL) -> String { "stream " + (u.host ?? "").lowercased() + u.deletingLastPathComponent().path }

    func link(_ e: inout Exchange, request: Data, response: Data) {
        let query = e.queryItems
        // The app's own address, to which the provider sends the browser back.
        if e.api == nil, let state = query.first("state"), query.first("code") != nil || query.first("error") != nil, let c = chain("state " + state) {
            e.api = APICall("OAuth", "callback", error: query.first("error"))
            e.api?.chain = c
            return
        }
        if e.api?.format == "OAuth" {
            guard let client = client(e, query, request) else { return }
            e.api?.chain = "Sign-in " + client
            if let state = query.first("state") { remember("state " + state, "Sign-in " + client) }
            return
        }
        guard let url = URL(string: e.url) else { return }
        let isList = e.api?.operation == "playlist" || e.api?.operation == "manifest", isStream = e.api.map { ["HLS", "DASH"].contains($0.format) } ?? false
        // Pieces may have any name (.ts, .aac, .mp4, .key): in a folder of a stream they are part of it.
        guard isList || isStream || e.api == nil && e.method == "GET", let c = chain(Self.folder(url)) ?? (isList ? "\(url.host ?? "")\(url.path)" : nil) else { return }
        if e.api == nil {
            guard ["ts", "m4s", "mp4", "m4a", "m4v", "aac", "vtt", "webvtt", "key"].contains(url.pathExtension.lowercased()) else { return }
            e.api = APICall(chain("format " + c) ?? "HLS", "segment")
        }
        e.api?.chain = c
        guard isList, response.count < 4 << 20 else { return }
        remember("format " + c, e.api?.format ?? "HLS")
        remember(Self.folder(url), c)
        for link in Self.links(String(decoding: response, as: UTF8.self), dash: e.api?.format == "DASH").prefix(5000) {
            if let u = URL(string: link, relativeTo: url)?.absoluteURL, u.host != nil { let f = Self.folder(u); if chain(f) != c { remember(f, c) } }
        }
    }

    private static func links(_ text: String, dash: Bool) -> [String] {
        if dash { return text.matches(of: #/<BaseURL[^<>]*>([^<]+)<|(?:media|initialization|sourceURL)="([^"]+)"/#).compactMap { ($0.1 ?? $0.2).map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) } } }
        return text.split(whereSeparator: \.isNewline).compactMap { line in
            if line.hasPrefix("#") { return line.firstMatch(of: #/URI="([^"]+)"/#).map { String($0.1) } }
            return String(line).trimmingCharacters(in: .whitespaces)
        }
    }

    private func client(_ e: Exchange, _ query: [Header], _ request: Data) -> String? {
        if let c = query.first("client_id") { return String(c.prefix(100)) }
        if let h = e.request.headers.first("Authorization"), h.lowercased().hasPrefix("basic "), let d = Data(base64Encoded: String(h.dropFirst(6))) {
            // Without a name before the colon there is only the secret.
            let name = String(decoding: d, as: UTF8.self).prefix { $0 != ":" }
            if !name.isEmpty { return String(name.prefix(100)) }
        }
        guard request.count < 256 * 1024 else { return nil }
        if let o = JSONValue.objects(request) as? [String: Any] { return (o["client_id"] as? String).map { String($0.prefix(100)) } }
        return FormData.urlEncoded(String(decoding: request, as: UTF8.self)).first("client_id").map { String($0.prefix(100)) }
    }
}

public enum APIFormat {
    /// Larger bodies are uploads and downloads, not calls.
    private static let limit = 4 << 20
    private static let davMethods: Set<String> = ["PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "MKCALENDAR", "ACL", "SEARCH"]

    static func find(_ e: Exchange, request: Data, response: Data) -> APICall? {
        let sent = type(e.request), got = type(e.response), path = e.path.lowercased()
        if sent == "application/dns-message" || got == "application/dns-message" { return dns(e, request, response) }
        if sent.hasPrefix("application/grpc") || got.hasPrefix("application/grpc") { return grpc(e) }
        if e.proto == .websocket {
            let spoken = (e.response.headers.first("Sec-WebSocket-Protocol") ?? e.request.headers.first("Sec-WebSocket-Protocol") ?? "").lowercased()
            if spoken.hasPrefix("mqtt") { return APICall("MQTT") }
            return spoken.contains("graphql") ? APICall("GraphQL", "subscriptions") : nil
        }
        if davMethods.contains(e.method) { return dav(e, request) }
        if let x = oauth(e, sent, path, request, response) { return x }
        if request.count < limit {
            if let x = json(e, request, response) { return x }
            if sent.contains("xml"), let x = xml(e, request, response) { return x }
        }
        if e.method == "GET", let q = e.queryItems.first("query"), path.hasSuffix("graphql") || e.queryItems.first("operationName") != nil {
            return APICall("GraphQL", graphQLName(q, e.queryItems.first("operationName")), error: graphQLError(response))
        }
        if got == "text/event-stream" { return APICall("SSE") }
        if got.contains("mpegurl") || path.hasSuffix(".m3u8") { return APICall("HLS", "playlist") }
        if got == "application/dash+xml" || path.hasSuffix(".mpd") { return APICall("DASH", "manifest") }
        if got == "video/mp2t" { return APICall("HLS", "segment") }
        if path.hasSuffix(".m4s") || got == "video/iso.segment" { return APICall("DASH", "segment") }
        return nil
    }

    private static func type(_ m: MessageInfo) -> String {
        (m.contentType ?? "").split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces).lowercased() } ?? ""
    }
    private static func short(_ s: String) -> String { String(s.split(whereSeparator: \.isNewline).joined(separator: " ").prefix(200)) }
    private static func object(_ d: Data) -> Any? {
        guard d.count < limit, let first = d.first(where: { ![0x20, 0x09, 0x0A, 0x0D].contains($0) }), first == 0x7B || first == 0x5B else { return nil }
        return JSONValue.objects(d)
    }
    /// A call, or several in one request.
    private static func list(_ o: Any?) -> [[String: Any]] { (o as? [String: Any]).map { [$0] } ?? o as? [[String: Any]] ?? [] }
    private static func joined(_ names: [String]) -> String? {
        var seen = Set<String>()
        let all = names.filter { seen.insert($0).inserted }
        return all.isEmpty ? nil : all.prefix(5).joined(separator: ", ") + (all.count > 5 ? ", …" : "")
    }

    // MARK: JSON

    private static func json(_ e: Exchange, _ request: Data, _ response: Data) -> APICall? {
        let calls = list(object(request))
        guard let first = calls.first else { return nil }
        if calls.allSatisfy({ $0["jsonrpc"] is String }) {
            return APICall("JSON-RPC", joined(calls.compactMap { $0["method"] as? String }), error: rpcError(response))
        }
        let hash = (first["extensions"] as? [String: Any])?["persistedQuery"] != nil
        // A search has a field `query` too, but no braces after a word of the language.
        let isQuery = { (q: String) -> Bool in
            let text = withoutComments(q).trimmingCharacters(in: .whitespacesAndNewlines)
            return text.contains("{") && (text.hasPrefix("{") || ["query", "mutation", "subscription", "fragment"].contains(String(text.prefix { $0.isLetter })))
        }
        guard hash || (first["query"] as? String).map({ isQuery(String($0.prefix(4000))) }) == true else { return nil }
        return APICall("GraphQL", joined(calls.compactMap { graphQLName($0["query"] as? String, $0["operationName"] as? String) }), error: graphQLError(response))
    }

    private static func withoutComments(_ s: String) -> String { s.replacingOccurrences(of: #"#[^\n]*"#, with: "", options: .regularExpression) }

    static func graphQLName(_ query: String?, _ name: String?) -> String? {
        let text = withoutComments(String((query ?? "").prefix(100_000)))
        let name = name.flatMap { $0.isEmpty ? nil : $0 }
        var kinds: [(kind: String, name: String)] = []
        let r = try! NSRegularExpression(pattern: #"(?:^|[}\s])(query|mutation|subscription)\b\s*+([_A-Za-z]\w*+)?+\s*+[({@]"#)
        for m in r.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
            kinds.append((String(text[Range(m.range(at: 1), in: text)!]), Range(m.range(at: 2), in: text).map { String(text[$0]) } ?? ""))
        }
        if let name { return [kinds.first { $0.name == name }?.kind, name].compactMap { $0 }.joined(separator: " ") }
        if let k = kinds.first { return k.name.isEmpty ? k.kind + field(text) : "\(k.kind) \(k.name)" }
        return text.isEmpty ? nil : "query" + field(text)
    }
    /// The first field asked for, when the operation has no name.
    private static func field(_ text: String) -> String {
        guard let r = text.range(of: #"\{\s*[_A-Za-z]\w*"#, options: .regularExpression) else { return "" }
        return " {" + text[r].dropFirst().trimmingCharacters(in: .whitespacesAndNewlines) + "}"
    }
    private static func graphQLError(_ response: Data) -> String? {
        for o in list(object(response)) {
            guard let errors = o["errors"] as? [Any], let first = errors.first else { continue }
            return short((first as? [String: Any])?["message"] as? String ?? "error") + (errors.count > 1 ? " (and \(errors.count - 1) more)" : "")
        }
        return nil
    }
    private static func rpcError(_ response: Data) -> String? {
        // The answer of an MCP server may come as an event stream.
        let answers = list(object(response)) + (object(response) == nil && response.count < limit ? EventStream.parse(response).flatMap { list(object(Data($0.data.utf8))) } : [])
        guard let error = answers.lazy.compactMap({ $0["error"] as? [String: Any] }).first else { return nil }
        return short([(error["code"] as? NSNumber)?.stringValue, error["message"] as? String].compactMap { $0 }.joined(separator: ": "))
    }

    // MARK: XML

    private static func xml(_ e: Exchange, _ request: Data, _ response: Data) -> APICall? {
        guard let root = XML.document(request)?.rootElement() else { return nil }
        let answer = { XML.document(response)?.rootElement() }
        switch root.localName {
        case "Envelope":
            let operation = XML.child(root, "Body")?.children?.first { $0.kind == .element }?.localName
            let fault = answer().flatMap { XML.child($0, "Body") }.flatMap { XML.child($0, "Fault") }
            let text = fault.map { f in XML.child(f, "faultstring")?.stringValue ?? XML.child(f, "Reason")?.stringValue ?? "Fault" }
            return APICall("SOAP", operation ?? e.request.headers.first("SOAPAction")?.trimmingCharacters(in: CharacterSet(charactersIn: "\"")), error: text.map(short))
        case "methodCall":
            let fault = answer().flatMap { XML.child($0, "fault") }
            return APICall("XML-RPC", XML.child(root, "methodName")?.stringValue, error: fault.map { f in
                let parts = ["faultCode", "faultString"].compactMap { name in (try? f.nodes(forXPath: "value/struct/member[name='\(name)']/value"))?.first?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) }
                return short(parts.isEmpty ? f.stringValue ?? "fault" : parts.joined(separator: ": "))
            })
        default: return nil
        }
    }

    private static func dav(_ e: Exchange, _ request: Data) -> APICall {
        let root = request.count < limit ? XML.document(request)?.rootElement() : nil
        let start = String(decoding: request.prefix(4096), as: UTF8.self), path = e.path.lowercased()
        let format = e.method == "MKCALENDAR" || start.contains("urn:ietf:params:xml:ns:caldav") || path.contains("caldav") ? "CalDAV"
            : start.contains("urn:ietf:params:xml:ns:carddav") || path.contains("carddav") ? "CardDAV" : "WebDAV"
        return APICall(format, [e.method, e.method == "REPORT" ? root?.localName : nil].compactMap { $0 }.joined(separator: " "))
    }

    // MARK: Others

    /// The steps of a sign-in. Codes and tokens are not taken over.
    private static func oauth(_ e: Exchange, _ sent: String, _ path: String, _ request: Data, _ response: Data) -> APICall? {
        let answer = { (object(response) as? [String: Any])?["error"] as? String }
        if path.hasSuffix("/.well-known/openid-configuration") || path.contains("/.well-known/oauth-") { return APICall("OAuth", "discovery") }
        if e.queryItems.first("response_type") != nil, e.queryItems.first("client_id") != nil { return APICall("OAuth", "authorize") }
        guard e.method == "POST", request.count < 256 * 1024 else { return nil }
        var fields: [Header] = []
        if sent == "application/x-www-form-urlencoded" { fields = FormData.urlEncoded(String(decoding: request, as: UTF8.self)) }
        else if let o = object(request) as? [String: Any], let grant = o["grant_type"] as? String { fields = [Header("grant_type", grant)] }
        if let grant = fields.first("grant_type") {
            return APICall("OAuth", "token (\(short(grant.split(separator: ":").last.map(String.init) ?? grant)))", error: answer().map(short))
        }
        if path.hasSuffix("/revoke") || path.hasSuffix("/introspect"), fields.first("token") != nil { return APICall("OAuth", path.hasSuffix("/revoke") ? "revoke" : "introspect") }
        return nil
    }

    private static func grpc(_ e: Exchange) -> APICall {
        let fields = e.response.trailers + e.response.headers, status = fields.first("grpc-status")
        let failed = status.map { $0 != "0" } ?? false
        return APICall("gRPC", e.path.split(separator: "/").suffix(2).joined(separator: "/"),
                       error: failed ? short("\(status!) \(fields.first("grpc-message").map { $0.removingPercentEncoding ?? $0 } ?? "")".trimmingCharacters(in: .whitespaces)) : nil)
    }

    private static func dns(_ e: Exchange, _ request: Data, _ response: Data) -> APICall {
        let question = e.queryItems.first("dns").flatMap(base64URL) ?? request
        let q = DNSPacket(question) ?? DNSPacket(response), a = DNSPacket(response)
        return APICall("DoH", q.flatMap { $0.question.isEmpty ? nil : $0.question }, error: a?.failure)
    }
    static func base64URL(_ s: String) -> Data? {
        let t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: t + String(repeating: "=", count: (4 - t.count % 4) % 4))
    }
}

public enum XML {
    /// Elements inside elements. The parser of macOS calls itself for each level and ends the program when the stack is full.
    static let deepest = 200
    /// Encodings in which the bytes of `<`, `>` and quotes mean nothing else. In others (UTF-7, UTF-16) `layout` would miss a DTD.
    private static let encodings = #"^(?i:utf-?8|(?:us-)?ascii|iso-8859-\d+|windows-125\d|shift_jis|euc-(?:jp|kr)|gb2312|gbk|gb18030|big5)$"#

    /// Nothing outside the text is loaded, whatever it refers to.
    static func document(_ d: Data) -> XMLDocument? { layout(d) == nil ? nil : parse(d) }
    private static func parse(_ d: Data) -> XMLDocument? { try? XMLDocument(data: d, options: [.nodeLoadExternalEntitiesNever, .nodePreserveCDATA]) }

    /// Looks through the tags before the parser does. Nil when it must not see them: nested too deeply, a DTD (entities made of entities can
    /// grow without end, and no API needs one), an encoding we cannot read, or no XML. Otherwise how many levels all tags are indented together.
    static func layout(_ d: Data) -> Int? {
        guard d.count < 4 << 20, let start = d.firstIndex(where: { ![0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF].contains($0) }), d[start] == 0x3C else { return nil }
        let b = [UInt8](d[start...])
        guard !b.contains(0) else { return nil }
        func at(_ i: Int, _ s: StaticString) -> Bool { i + s.utf8CodeUnitCount <= b.count && memcmp(Array(b[i..<(i + s.utf8CodeUnitCount)]), s.utf8Start, s.utf8CodeUnitCount) == 0 }
        func after(_ s: StaticString, from i: Int) -> Int? { var i = i; while i < b.count { if b[i] == s.utf8Start[0], at(i, s) { return i + s.utf8CodeUnitCount }; i += 1 }; return nil }
        if at(0, "<?xml"), let end = after("?>", from: 0) {
            let head = String(decoding: b[..<end], as: UTF8.self)
            if head.contains("encoding") {
                guard let name = head.firstMatch(of: #/^<\?xml\s+version\s*=\s*["'][\d.]+["']\s+encoding\s*=\s*["']([^"']*)["']/#)?.1, String(name).range(of: encodings, options: .regularExpression) != nil else { return nil }
            }
        }
        var i = 0, depth = 0, levels = 0
        while let open = b[i...].firstIndex(of: 0x3C) {
            i = open
            let end: Int?
            if at(i, "<!--") { end = after("-->", from: i + 4) }
            else if at(i, "<![CDATA[") { end = after("]]>", from: i + 9) }
            else if at(i, "<?") { end = after("?>", from: i + 2) }
            else if at(i, "<!") { return nil }
            else if at(i, "</") { depth -= 1; levels += max(0, depth); end = after(">", from: i) }
            else {
                var quote: UInt8 = 0, j = i + 1
                while j < b.count, quote != 0 || b[j] != 0x3E {
                    if quote != 0 { if b[j] == quote { quote = 0 } } else if b[j] == 0x22 || b[j] == 0x27 { quote = b[j] }
                    j += 1
                }
                levels += max(0, depth)
                if b[min(j, b.count) - 1] != 0x2F { depth += 1 }
                guard depth <= deepest else { return nil }
                end = j < b.count ? j + 1 : nil
            }
            guard let end else { return nil }
            i = end
        }
        return levels
    }
    static func child(_ e: XMLNode, _ name: String) -> XMLNode? { e.children?.first { $0.localName == name } }

    /// Indented. Nil when it is not well-formed XML, or when four spaces a level would make far more text than there is.
    public static func pretty(_ d: Data) -> String? {
        guard let levels = layout(d), levels < 4 << 20 else { return nil }
        return parse(d)?.xmlString(options: [.nodePrettyPrint])
    }
}

/// Server-sent events: one stream, taken apart.
public enum EventStream {
    public struct Event: Hashable, Sendable, Identifiable {
        public var id: Int
        public var name: String
        public var data: String
        /// The `id:` field, with which a client goes on after a break.
        public var key: String?
    }

    public static func parse(_ d: Data) -> [Event] {
        // The mark that may stand before the first line is none of its name.
        let text = String(decoding: d.starts(with: [0xEF, 0xBB, 0xBF]) ? d.dropFirst(3) : d, as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var out: [Event] = [], name = "", data: [Substring] = [], key: String?
        func end() {
            if !data.isEmpty { out.append(Event(id: out.count + 1, name: name.isEmpty ? "message" : name, data: data.joined(separator: "\n"), key: key)) }
            name = ""; data = []
        }
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if line.isEmpty { end(); continue }
            // By bytes: an accent at the start of a value would be one character with the colon or the space.
            let colon = line.utf8.firstIndex(of: 0x3A)
            var value = colon.map { line[line.utf8.index(after: $0)...] } ?? ""
            if value.utf8.first == 0x20 { value = value[value.utf8.index(after: value.startIndex)...] }
            switch line[..<(colon ?? line.endIndex)] {
            case "event": name = String(value)
            case "data": data.append(value)
            case "id": key = String(value)
            default: break
            }
        }
        // The stream may have been cut off: what came is shown.
        end()
        return out
    }

    public static func describe(_ d: Data) -> String? {
        let events = parse(d)
        guard !events.isEmpty else { return nil }
        let whole = written(events)
        return (whole.map { "Text written by the model:\n\($0)\n\n" } ?? "") + events.map { e in
            "#\(e.id) \(e.name)\(e.key.map { " (id \($0))" } ?? "")\n\(TextDecoding.pretty(Data(e.data.utf8)) ?? e.data)"
        }.joined(separator: "\n\n")
    }

    /// The answer of a language model comes in pieces of a word or two; here in one piece. Knows the streams of the OpenAI and Anthropic APIs.
    static func written(_ events: [Event]) -> String? {
        var out = ""
        for e in events {
            guard let o = JSONValue.objects(Data(e.data.utf8)) as? [String: Any] else { continue }
            if let t = (o["delta"] as? [String: Any])?["text"] as? String { out += t }
            else if o["type"] as? String == "response.output_text.delta", let t = o["delta"] as? String { out += t }
            else if let c = (o["choices"] as? [[String: Any]])?.first, let t = (c["delta"] as? [String: Any])?["content"] as? String { out += t }
        }
        return out.isEmpty ? nil : out
    }
}
