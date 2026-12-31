import Foundation
import InspectorCore

enum HTTP1 {
    static let maxHead = 512 * 1024

    /// As forgiving as the system's own client: what is no field is left out, a folded line goes on with the one before.
    static func fields(_ lines: ArraySlice<String>) -> [Header] {
        let blank = CharacterSet(charactersIn: " \t")
        var out: [Header] = []
        for line in lines {
            let text = line.trimmingCharacters(in: blank)
            if line.first == " " || line.first == "\t" {
                if let last = out.indices.last, !text.isEmpty { out[last].value += (out[last].value.isEmpty ? "" : " ") + text }
            } else if let colon = line.utf8.firstIndex(of: 0x3A) {
                let name = line[..<colon].trimmingCharacters(in: blank)
                if !name.isEmpty { out.append(Header(name, line[line.utf8.index(after: colon)...].trimmingCharacters(in: blank))) }
            }
        }
        return out
    }

    /// Lines may end without a CR.
    private static func lines(_ data: Data) -> (lines: [String], isLatin1: Bool) {
        // Latin-1 keeps every byte, whatever a server put in a header.
        let isLatin1 = String(data: data, encoding: .utf8) == nil
        return (data.split(separator: 0x0A).map { $0.last == 0x0D ? $0.dropLast() : $0 }.filter { !$0.isEmpty }
            .map { isLatin1 ? String(data: $0, encoding: .isoLatin1)! : String(decoding: $0, as: UTF8.self) }, isLatin1)
    }

    static func request(_ data: Data) throws -> RequestHead {
        let (lines, isLatin1) = lines(data)
        let parts = (lines.first ?? "").split(separator: " ", maxSplits: 2).map(String.init)
        guard parts.count == 3, parts[2].hasPrefix("HTTP/1.") else { throw EngineError("not an HTTP request") }
        return RequestHead(method: parts[0], target: parts[1], headers: fields(lines.dropFirst()), version: parts[2], isLatin1: isLatin1)
    }

    static func response(_ data: Data) throws -> ResponseHead {
        let (lines, isLatin1) = lines(data)
        let parts = (lines.first ?? "").split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."), let status = Int(parts[1]) else { throw EngineError("not an HTTP response") }
        return ResponseHead(status: status, reason: parts.count > 2 ? parts[2] : "", headers: fields(lines.dropFirst()), version: parts[0], isLatin1: isLatin1)
    }

    static func serialize(_ first: String, _ headers: [Header], isLatin1: Bool = false) -> Data {
        var s = clean(first) + "\r\n"
        // A header value, or an address, from a rule or the editor must not smuggle in more lines.
        for h in headers { s += "\(clean(h.name)): \(clean(h.value))\r\n" }
        s += "\r\n"
        return isLatin1 ? s.data(using: .isoLatin1) ?? Data(s.utf8) : Data(s.utf8)
    }
    /// Only CR and LF end a line; other characters that count as line ends may be bytes of a name in an old encoding.
    private static func clean(_ s: String) -> String { s.utf8.contains { $0 == 0x0D || $0 == 0x0A } ? String(String.UnicodeScalarView(s.unicodeScalars.filter { $0 != "\r" && $0 != "\n" })) : s }

    /// The server and the rest of a target that is a whole URL, as proxies get them. Cut, not parsed: the rest goes on exactly as the client wrote it.
    static func absolute(_ target: String) -> (scheme: String, host: String, port: Int, rest: String)? {
        guard let r = target.range(of: "^https?://", options: [.regularExpression, .caseInsensitive]) else { return nil }
        let scheme = target[r].dropLast(3).lowercased(), after = target[r.upperBound...]
        let end = after.firstIndex { "/?#".contains($0) } ?? after.endIndex
        var authority = after[..<end], port = scheme == "https" ? 443 : 80
        if let at = authority.lastIndex(of: "@") { authority = authority[authority.index(after: at)...] }
        if let colon = authority.lastIndex(of: ":"), authority.last != "]" {
            let text = authority[authority.index(after: colon)...]
            guard let n = text.isEmpty ? port : Int(text), (1...65535).contains(n) else { return nil }
            port = n
            authority = authority[..<colon]
        }
        let host = authority.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !host.isEmpty else { return nil }
        let rest = after[end...].prefix { $0 != "#" }
        return (scheme, host, port, rest.hasPrefix("/") ? String(rest) : "/" + rest)
    }

    enum Framing: Equatable { case none, length(Int), chunked, untilClose }

    static func framing(_ headers: [Header], response status: Int? = nil, requestMethod: String = "") throws -> Framing {
        if let status, requestMethod == "HEAD" || status == 204 || status == 304 || status < 200 || opensTunnel(requestMethod, status) { return .none }
        let encodings = headers.all("Transfer-Encoding").joined(separator: ",").lowercased()
        if encodings.contains("chunked") { return .chunked }
        // Nothing says where such a request ends: its body would be taken for the next one.
        if status == nil, !codings(headers).isEmpty { throw EngineError("a Transfer-Encoding without chunks") }
        let lengths = Set(headers.all("Content-Length").flatMap { $0.split(separator: ",") }.map { $0.trimmingCharacters(in: .whitespaces) })
        if lengths.count > 1 { throw EngineError("conflicting Content-Length") }
        if let text = lengths.first {
            guard let n = Int(text), n >= 0 else { throw EngineError("invalid Content-Length") }
            return n == 0 ? .none : .length(n)
        }
        return status == nil ? .none : .untilClose
    }

    /// What follows such an answer is neither a body nor another answer.
    static func opensTunnel(_ method: String, _ status: Int) -> Bool { method == "CONNECT" && (200..<300).contains(status) }

    /// How a body was compressed for the way, beside being sent in chunks.
    static func codings(_ headers: [Header]) -> [String] {
        headers.all("Transfer-Encoding").flatMap { $0.split(separator: ",") }.map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !["", "chunked", "identity"].contains($0.lowercased()) }
    }

    static func keepsAlive(_ version: String, _ headers: [Header]) -> Bool {
        let connection = (headers.all("Connection") + headers.all("Proxy-Connection")).joined(separator: ",").lowercased()
        return version == "HTTP/1.0" ? connection.contains("keep-alive") : !connection.contains("close")
    }
}

/// Read by one task; how far it got is asked by others too.
final class HTTP1Body: BodySource, @unchecked Sendable {
    private let reader: StreamReader
    private var framing: HTTP1.Framing
    private var chunkLeft = 0, isAfterChunk = false
    private let state = Guarded<(trailers: [Header], ended: Bool)>(([], false))
    private(set) var trailers: [Header] {
        get { state.value.trailers }
        set { state.withLock { $0.trailers = newValue } }
    }
    private(set) var ended: Bool {
        get { state.value.ended }
        set { state.withLock { $0.ended = newValue } }
    }

    init(_ reader: StreamReader, _ framing: HTTP1.Framing) {
        self.reader = reader
        self.framing = framing
        ended = framing == .none
    }

    func next() async throws -> Data? {
        if ended { return nil }
        switch framing {
        case .none: return nil
        case .length(let left):
            guard let d = try await reader.readSome(max: left) else { throw EngineError("connection closed in the middle of a body") }
            framing = .length(left - d.count)
            ended = d.count == left
            return d
        case .untilClose:
            guard let d = try await reader.readSome() else { ended = true; return nil }
            return d
        case .chunked:
            if chunkLeft == 0 {
                // Read only now: a server may send it with the next chunk, and what came must not wait for that.
                if isAfterChunk {
                    guard let end = try await reader.readLine(limit: 4096) else { throw EngineError("connection closed in the middle of a body") }
                    guard end.count == 1 || end.elementsEqual([0x0D, 0x0A]) else { throw EngineError("a chunk is longer than its size") }
                    isAfterChunk = false
                }
                guard let line = try await reader.readLine(limit: 4096) else { throw EngineError("connection closed in the middle of a body") }
                let size = String(decoding: line, as: UTF8.self).split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
                guard let n = Int(size, radix: 16), n >= 0 else { throw EngineError("invalid chunk size") }
                if n == 0 {
                    var lines: [String] = []
                    while let l = try await reader.readLine(limit: HTTP1.maxHead) {
                        let text = String(decoding: l, as: UTF8.self).trimmingCharacters(in: .newlines)
                        if text.isEmpty { break }
                        lines.append(text)
                    }
                    trailers = HTTP1.fields(lines[...])
                    ended = true
                    return nil
                }
                chunkLeft = n
            }
            guard let d = try await reader.readSome(max: chunkLeft) else { throw EngineError("connection closed in the middle of a body") }
            chunkLeft -= d.count
            isAfterChunk = chunkLeft == 0
            return d
        }
    }
}

/// Writes a message body in the framing its head announced.
private struct BodyWriter {
    let stream: ByteStream
    var chunked = false
    func body(_ d: Data) async throws {
        guard !d.isEmpty else { return }
        try await stream.write(chunked ? Data("\(String(d.count, radix: 16))\r\n".utf8) + d + Data("\r\n".utf8) : d)
    }
    func end(_ trailers: [Header]) async throws {
        if chunked { try await stream.write(HTTP1.serialize("0", trailers)) }
    }
    /// The framing headers for `length`, replacing the sender's own.
    static func frame(_ headers: inout [Header], length: Int?, hasBody: Bool, keepZero: Bool) -> Bool {
        let codings = HTTP1.codings(headers)
        headers.remove("Transfer-Encoding")
        guard hasBody || keepZero else { return false }
        // The bytes go on as they came, still compressed: whoever gets them must hear of it, and that goes only with chunks.
        if hasBody, !codings.isEmpty {
            headers.remove("Content-Length")
            headers.append(Header("Transfer-Encoding", (codings + ["chunked"]).joined(separator: ", ")))
            return true
        }
        if let length { headers.set("Content-Length", String(length)); return false }
        headers.remove("Content-Length")
        headers.append(Header("Transfer-Encoding", "chunked"))
        return true
    }
}

final class HTTP1Responder: Responder, @unchecked Sendable {
    private let stream: ByteStream
    private let request: RequestHead
    private let requestBody: BodySource
    private var writer: BodyWriter
    private(set) var keepAlive: Bool
    private(set) var ended = false
    private(set) var switched = false
    private(set) var reader: Task<Void, Error>?
    /// The client asked whether to send the body (`Expect`), and has not been told to.
    private(set) var isAsking: Bool

    init(_ stream: ByteStream, request: RequestHead, body: BodySource) {
        self.stream = stream
        self.request = request
        requestBody = body
        writer = BodyWriter(stream: stream)
        keepAlive = HTTP1.keepsAlive(request.version, request.headers)
        isAsking = request.headers.first("Expect") != nil
    }
    func interim(_ head: ResponseHead) async throws {
        guard request.version != "HTTP/1.0" else { return }
        if head.status == 100 { isAsking = false }
        try await stream.write(HTTP1.serialize("HTTP/1.1 \(head.status) \(head.reason)", head.headers, isLatin1: head.isLatin1))
    }
    func head(_ head: ResponseHead, length: Int?, hasBody: Bool) async throws {
        var headers = head.headers
        if head.status == 101 || HTTP1.opensTunnel(request.method, head.status) { switched = true } else {
            headers.remove("Connection")
            headers.remove("Keep-Alive")
            // Whether the body still comes, nobody knows: the connection ends here, and the client must hear it.
            if !requestBody.ended, isAsking { keepAlive = false }
            if request.method != "HEAD", head.status != 304, head.status != 204 {
                if length == nil, hasBody, request.version == "HTTP/1.0" {
                    headers.remove("Transfer-Encoding")
                    keepAlive = false
                } else {
                    writer.chunked = BodyWriter.frame(&headers, length: hasBody ? length : 0, hasBody: hasBody, keepZero: true)
                }
            }
            if !keepAlive { headers.append(Header("Connection", "close")) }
            else if request.version == "HTTP/1.0" { headers.append(Header("Connection", "keep-alive")) }
        }
        let reason = head.reason.isEmpty ? HTTPStatus.reason(head.status) : head.reason
        try await stream.write(HTTP1.serialize("HTTP/1.1 \(head.status) \(reason)", headers, isLatin1: head.isLatin1))
    }
    func body(_ data: Data) async throws { try await writer.body(data) }
    func end(trailers: [Header]) async throws { try await writer.end(trailers); ended = true }
    func abort() { stream.reset() }
    /// One that only ended its side still listens (`nc` does so), and one that is gone looks the same until something is written: so it is given up
    /// when nothing was for a while. TLS has no such half end.
    func whenLeft(_ passed: @escaping @Sendable () -> Int, _ f: @escaping @Sendable () -> Void) -> @Sendable () -> Void {
        stream.whenEnded { [stream] in
            Task {
                var seen = -1
                while !stream.isTLS, stream.channel.isActive, passed() != seen {
                    seen = passed()
                    try? await Task.sleep(for: .nanoseconds(LastWord.patience.value.nanoseconds))
                }
                f()
            }
        }
    }
    var client: ClientLink { stream.link }
    func isRead(by task: Task<Void, Error>) { reader = task }
}

enum HTTPStatus {
    static func reason(_ status: Int) -> String {
        HTTPURLResponse.localizedString(forStatusCode: status).capitalized
    }
}

/// One HTTP/1.1 connection to a server; one exchange at a time.
final class HTTP1Server: ServerExchange, @unchecked Sendable {
    let stream: ByteStream
    let reader: StreamReader
    private var writer: BodyWriter
    private var method = ""
    private var requestDone = false, serverKeepsAlive = true
    private var responseBody: HTTP1Body?
    private let release: @Sendable (HTTP1Server) -> Void
    private var used = false, heard = false
    /// Used before: the server may have closed it meanwhile, so a failure is worth one retry. Not once an answer has begun: the server
    /// has the request then, and would do a second time what it asks for.
    var mayRepeat: Bool { used && !heard && reader.buffered == 0 }

    init(_ stream: ByteStream, release: @escaping @Sendable (HTTP1Server) -> Void) {
        self.stream = stream
        self.release = release
        reader = StreamReader(stream)
        writer = BodyWriter(stream: stream)
    }
    var proto: WireProtocol { .http1 }
    var tls: String? { stream.tlsDescription }
    var remoteAddress: String? { stream.remoteAddress }
    var isOpen: Bool { stream.isOpen }
    private var unwatch: (@Sendable () -> Void)?

    /// While nobody uses it: servers close connections they have not heard from for a while.
    func rest() { unwatch = stream.whenEnded { [stream] in stream.close() } }
    /// False when the server closed it meanwhile, or said something nobody asked for: that would be taken for the next answer.
    func wake() async -> Bool {
        unwatch?()
        unwatch = nil
        guard isOpen, await !stream.hasUnread() else { stream.close(); return false }
        return true
    }

    func send(_ head: RequestHead, scheme: String, authority: String, length: Int?, hasBody: Bool) async throws {
        method = head.method
        requestDone = false
        heard = false
        var headers = head.headers
        if headers.first("Host") == nil { headers.insert(Header("Host", authority), at: 0) }
        headers.remove("Proxy-Connection")
        // The proxy that is asked for a tunnel here is the app's own.
        if method != "CONNECT" { headers.remove("Proxy-Authorization") }
        // Only between the client and us: a body compressed for the way would go on without the header that says so.
        if let te = headers.first("TE") { if te.lowercased().contains("trailers") { headers.set("TE", "trailers") } else { headers.remove("TE") } }
        writer.chunked = BodyWriter.frame(&headers, length: hasBody ? length : 0, hasBody: hasBody,
                                          keepZero: headers.first("Content-Length") != nil)
        try await stream.write(HTTP1.serialize("\(head.method) \(head.target) HTTP/1.1", headers, isLatin1: head.isLatin1))
    }
    func body(_ data: Data) async throws { try await writer.body(data) }
    func end(trailers: [Header]) async throws { try await writer.end(trailers); requestDone = true }

    func response(interim: @Sendable (ResponseHead) async throws -> Void) async throws -> (ResponseHead, BodySource) {
        while true {
            guard let data = try await reader.readHead(limit: HTTP1.maxHead) else { throw EngineError("the server closed the connection without an answer") }
            heard = true
            let head = try HTTP1.response(data)
            if (100..<200).contains(head.status), head.status != 101 { try await interim(head); continue }
            let framing = try HTTP1.framing(head.headers, response: head.status, requestMethod: method)
            serverKeepsAlive = HTTP1.keepsAlive(head.version, head.headers) && framing != .untilClose && head.status != 101
            let body = HTTP1Body(reader, framing)
            responseBody = body
            return (head, body)
        }
    }
    func finish(reusable: Bool) {
        used = true
        if reusable, requestDone, serverKeepsAlive, responseBody?.ended == true, reader.buffered == 0, isOpen { release(self) } else { stream.close() }
    }
    func cancel() { stream.close() }
}

/// The client's HTTP/1.1 connection: reads requests one after another and hands each to `relay`.
struct HTTP1ClientSession {
    let stream: ByteStream
    let scheme: String
    let host: String
    let port: Int
    /// A plain proxy connection: targets are absolute URLs, each naming its own server.
    var isProxy = false
    /// The user set the server (reverse port): a whole URL as the target leads nowhere else. From a device it could name a service that only this Mac may use.
    var isFixed = false
    /// Takes the connection over for a tunnel, which a client may also ask for after other requests.
    var tunnel: ((_ host: String, _ port: Int) async throws -> Void)?

    /// Whether the user wants to see what goes to this server: on a proxy connection only the request tells.
    var isCaptured: @Sendable (_ host: String, _ port: Int) -> Bool = { _, _ in true }

    /// The page that helps to set up a device: many clients ask for it on the connection they have to the proxy already.
    var setup: ((_ target: String) -> Data)?

    /// Returns when the connection is done. `upgrade` takes it over after 101, or when a proxy of the app has opened a tunnel.
    func run(relay captured: HTTPExchangeRelay, upgrade: (ByteStream, HTTP1Server, Exchange, Recorder, InterceptorChain) async throws -> Void) async throws {
        let reader = StreamReader(stream)
        while true {
            let data: Data
            // Cut off between two requests: the client had all it wanted, and nothing failed.
            do { guard let d = try await reader.readHead(limit: HTTP1.maxHead) else { return }; data = d } catch { if reader.buffered == 0 { return }; throw error }
            var head = try HTTP1.request(data)
            var (scheme, host, port) = (self.scheme, self.host, self.port)
            if isProxy, head.method == "CONNECT", let tunnel, let (host, port) = ProxyIngress.hostPort(head.target) {
                await stream.unread(reader.takeBuffered())
                return try await tunnel(host, port)
            }
            if let u = HTTP1.absolute(head.target), isProxy || u.scheme == "http" && !isFixed { (scheme, host, port, head.target) = u }
            if isProxy, let setup, host.lowercased() == SetupPage.magicHost { return try await stream.write(setup("http://\(host)" + head.target)) }
            let relay = isProxy && !isCaptured(host, port) ? captured.unseen() : captured
            let framing = try HTTP1.framing(head.headers)
            let body = HTTP1Body(reader, framing)
            let responder = HTTP1Responder(stream, request: head, body: body)
            let length: Int? = if case .length(let n) = framing { n } else { nil }
            let result = try await relay.run(head, scheme: scheme, host: host, port: port, body: body, length: length, hasBody: framing != .none,
                                             proto: .http1, responder: responder)
            if case .upgraded(let server, let exchange) = result {
                await stream.unread(reader.takeBuffered())
                return try await upgrade(stream, server, exchange, relay.recorder, relay.chain)
            }
            if responder.ended, !body.ended, !responder.isAsking { await Self.readRest(body, after: responder.reader, of: stream) }
            // An unread rest of the request body would be taken for the next request.
            guard responder.ended, responder.keepAlive, body.ended else { return }
        }
    }

    /// Answered before the client had sent everything. Closed now, it would get a reset in place of the answer; so it may finish, within limits.
    /// One that asked first (`Expect`) and got its answer instead may send nothing more, and is not waited for.
    private static func readRest(_ body: HTTP1Body, after reader: Task<Void, Error>?, of stream: ByteStream) async {
        let limit = Task { try await Task.sleep(for: .seconds(10)); stream.close() }
        defer { limit.cancel() }
        _ = try? await reader?.value
        while (try? await body.next()) != nil {}
    }
}
