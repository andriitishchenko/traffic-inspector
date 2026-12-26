import Foundation
import InspectorCore

/// Keeps the session: tells the app about exchanges as they happen and stores them, off the network threads.
public final class Recorder: Sendable {
    private struct State {
        var store: SessionStore?, recording = true
        /// Shown as going on. They are finished even while recording is paused, or they would stay so for good.
        var open: Set<UUID> = []
        /// Bytes of bodies handed over and not stored yet.
        var waiting = 0
        var onExchange: (@Sendable (Exchange) -> Void)?, onError: (@Sendable (String) -> Void)?
    }
    private let queue = DispatchQueue(label: "inspector.recorder", qos: .utility)
    private let state = Guarded(State())
    private let mostWaiting: Int

    /// `mostWaiting`: when the disk is slower than the network for so long that this many bytes pile up, exchanges are kept without their bodies.
    init(mostWaiting: Int = 512 << 20) { self.mostWaiting = mostWaiting }

    var onExchange: (@Sendable (Exchange) -> Void)? {
        get { state.withLock { $0.onExchange } }
        set { state.withLock { $0.onExchange = newValue } }
    }
    var onError: (@Sendable (String) -> Void)? {
        get { state.withLock { $0.onError } }
        set { state.withLock { $0.onError = newValue } }
    }
    public var store: SessionStore? {
        get { state.withLock { $0.store } }
        set { state.withLock { $0.store = newValue } }
    }
    public var recording: Bool {
        get { state.withLock { $0.recording } }
        set { state.withLock { $0.recording = newValue } }
    }

    func update(_ e: Exchange) {
        let shows = state.withLock {
            if $0.recording { $0.open.insert(e.id) }
            return $0.recording
        }
        if shows { onExchange?(e) }
    }

    func finish(_ exchange: Exchange, request: Data = Data(), response: Data = Data(), editedRequest: Data? = nil, editedResponse: Data? = nil) {
        let size = request.count + response.count + (editedRequest?.count ?? 0) + (editedResponse?.count ?? 0)
        let (kept, fits) = state.withLock { s -> (SessionStore?, Bool) in
            let wasOpen = s.open.remove(exchange.id) != nil
            guard s.recording || wasOpen, let store = s.store else { return (nil, false) }
            // One larger than the limit is taken when it is alone.
            guard size == 0 || s.waiting == 0 || s.waiting + size <= mostWaiting else { return (store, false) }
            s.waiting += size
            return (store, true)
        }
        guard let store = kept else { return }
        queue.async { [self] in
            var e = exchange
            if e.endedAt == nil { e.endedAt = Date() }
            do {
                if fits {
                    defer { state.withLock { $0.waiting -= size } }
                    try AnalyzerRegistry.finish(&e, request: request, response: response, editedRequest: editedRequest, editedResponse: editedResponse, store: store)
                } else {
                    e.note = [e.note, "The body was not kept: too much was waiting to be stored"].compactMap { $0 }.joined(separator: "; ")
                    e.request.truncated = e.request.bodySize > 0
                    e.response.truncated = e.response.bodySize > 0
                    try AnalyzerRegistry.finish(&e, request: Data(), response: Data(), store: store)
                }
            } catch { onError?("Could not store \(e.url): \(readable(error))") }
            onExchange?(e)
        }
    }

    func frame(_ f: Frame, of id: UUID) {
        guard let store = state.withLock({ $0.recording ? $0.store : nil }) else { return }
        queue.async { try? store.saveFrame(f, of: id) }
    }

    /// Waits until everything handed over so far is stored. The index comes later: see `SessionStore`.
    public func flush() { queue.sync {} }
}

/// Where a connection came from and how it is secured: the same for all its exchanges.
struct ConnectionContext: Sendable {
    var flowID = UUID()
    var source: TrafficSource
    var clientTLS: String?
    /// The way in already loses packets for real; delays in their place are not needed.
    var losesPackets = false
    /// The app asked for the server by name. Otherwise only what it sends can tell which host is meant.
    var byName = true
    /// The user set the server (reverse port): the name a client asks for is that of the port, and only our certificate has to show it.
    var isFixed = false
    /// Where the app connected to, for when the name does not resolve.
    var address: String?
}

/// The connections to servers that one client connection uses. HTTP/1.1 ones serve one exchange at a time, HTTP/2 ones many.
final class ServerPool: @unchecked Sendable {
    typealias Dial = @Sendable (_ scheme: String, _ host: String, _ port: Int, _ chosen: Bool) async throws -> (ByteStream, String?)
    private let dial: Dial
    private let lock = NSLock()
    private var idle: [String: [HTTP1Server]] = [:]
    private var shared: [String: HTTP2Connection] = [:]
    /// Replaced by newer ones, but perhaps still in use.
    private var retired: [HTTP2Connection] = []
    private var closed = false

    init(dial: @escaping Dial) { self.dial = dial }
    private static func key(_ scheme: String, _ host: String, _ port: Int) -> String { "\(scheme)://\(host.lowercased()):\(port)" }

    /// A connection made ahead, whose protocol decided what the client was offered.
    func seed(_ stream: ByteStream, negotiated: String?, scheme: String, host: String, port: Int) async throws {
        let key = Self.key(scheme, host, port)
        if negotiated == "h2" {
            let c = try await HTTP2Connection.start(on: stream)
            lock.withLock { shared[key] = c }
        } else {
            let server = http1(stream, key)
            lock.withLock { idle[key, default: []].append(server) }
        }
    }

    private func http1(_ stream: ByteStream, _ key: String) -> HTTP1Server {
        HTTP1Server(stream) { [weak self] server in
            guard let self else { return server.stream.close() }
            let keep = lock.withLock { () -> Bool in
                guard !self.closed, self.idle[key, default: []].count < 6 else { return false }
                self.idle[key, default: []].append(server)
                return true
            }
            if !keep { server.stream.close() }
        }
    }

    func acquire(scheme: String, host: String, port: Int, fresh: Bool = false, chosen: Bool = false) async throws -> ServerExchange {
        let key = Self.key(scheme, host, port)
        if !fresh {
            if let c = lock.withLock({ shared[key] }), c.isOpen, let e = try? await c.exchange() { return e }
            while let server = lock.withLock({ idle[key]?.popLast() }) { if server.isOpen { return server } }
        }
        let (stream, negotiated) = try await dial(scheme, host, port, chosen)
        if negotiated == "h2" {
            let c = try await HTTP2Connection.start(on: stream)
            lock.withLock {
                retired.removeAll { !$0.stream.channel.isActive }
                if let old = shared.updateValue(c, forKey: key) { retired.append(old) }
            }
            return try await c.exchange()
        }
        return http1(stream, key)
    }

    func close() {
        let (a, b) = lock.withLock { () -> ([HTTP1Server], [HTTP2Connection]) in
            closed = true
            defer { idle = [:]; shared = [:]; retired = [] }
            return (idle.values.flatMap { $0 }, shared.values + retired)
        }
        a.forEach { $0.stream.close() }
        b.forEach { $0.stream.close() }
    }
}

/// One HTTP exchange, whatever versions the two sides speak: the request goes through the interceptors and on to the server, the
/// answer back the same way, and what passed is recorded. Bodies are streamed, unless an interceptor asked for the whole one.
struct HTTPExchangeRelay: Sendable {
    enum Result { case done, upgraded(HTTP1Server, Exchange) }

    let context: ConnectionContext
    let pool: ServerPool
    let chain: InterceptorChain
    let recorder: Recorder
    let bodyLimit: Int
    /// False for what the user did not choose to see: passed on as it is.
    private(set) var isSeen = true

    func unseen() -> HTTPExchangeRelay {
        let nowhere = Recorder()
        nowhere.recording = false
        var r = HTTPExchangeRelay(context: context, pool: pool, chain: InterceptorChain(), recorder: nowhere, bodyLimit: 0)
        r.isSeen = false
        return r
    }

    /// Ends the server's side when the client has gone, unless the exchange is through by then.
    private final class Watch: @unchecked Sendable {
        private let lock = NSLock()
        private var server: ServerExchange?, isGone = false
        func watch(_ s: ServerExchange) { if lock.withLock({ server = s; return isGone }) { s.cancel() } }
        func gone() { lock.withLock { isGone = true; defer { server = nil }; return server }?.cancel() }
        func end() { lock.withLock { server = nil } }
    }

    /// Answers without a body, whatever their headers say.
    private static func isBodyless(_ method: String, _ status: Int) -> Bool { method == "HEAD" || status < 200 || status == 204 || status == 304 }

    private enum Outgoing { case streamed(Data), whole(Data) }

    func run(_ original: RequestHead, scheme: String, host: String, port: Int, body: BodySource, length: Int?, hasBody: Bool,
             proto: WireProtocol, responder: Responder) async throws -> Result {
        var e = Exchange(flowID: context.flowID, source: context.source, proto: proto, interception: scheme == "https" ? .decrypted : .plaintext,
                         scheme: scheme, host: host, port: port, method: original.method, target: original.target)
        e.request.headers = original.headers
        e.clientTLS = context.clientTLS
        recorder.update(e)

        let requestTap = Tap(limit: bodyLimit), responseTap = Tap(limit: bodyLimit)
        var editedRequest: Data?, editedResponse: Data?
        var answered = false, unfinished: ServerExchange?
        let watch = Watch()
        func record(error: Error? = nil) {
            if let error { e.error = readable(error) }
            e.request.bodySize = requestTap.total
            e.request.truncated = requestTap.truncated
            e.request.trailers = body.trailers
            e.response.bodySize = responseTap.total
            e.response.truncated = responseTap.truncated
            e.endedAt = Date()
            recorder.finish(e, request: requestTap.bytes, response: responseTap.bytes, editedRequest: editedRequest, editedResponse: editedResponse)
        }

        do {
            var head = original
            var target = (scheme: scheme, host: host, port: port)
            var outgoing = Outgoing.streamed(Data())
            if isSeen { Self.simplify(&head) }

            if chain.wants(e, .request) {
                var whole = Data(), complete = true
                if hasBody, chain.needsBody(e, .request) {
                    if head.headers.first("Expect") != nil {
                        try await responder.interim(ResponseHead(status: 100, reason: "Continue", headers: []))
                        head.headers.remove("Expect")
                    }
                    (whole, complete) = try await collect(body, requestTap)
                }
                if complete {
                    let decoded = ContentCoding.decode(whole, encoding: head.headers.first("Content-Encoding"))
                    let before = EditableRequest(method: head.method, scheme: scheme, host: host, port: port, target: head.target, headers: head.headers, body: decoded)
                    switch await chain.request(before, &e, client: responder.client) {
                    case .forward(let after):
                        if hasBody, body.ended { outgoing = .whole(whole) }
                        guard after != before else { break }
                        e.originalRequest = OriginalHead(line: "\(original.method) \(e.url)", headers: original.headers)
                        head.method = after.method
                        head.target = after.target
                        head.headers = after.headers
                        target = (after.scheme, after.host, after.port)
                        if after.body != before.body {
                            head.headers.remove("Content-Encoding")
                            outgoing = .whole(after.body)
                            editedRequest = after.body
                        }
                        e.method = head.method; e.target = head.target; e.host = target.host; e.port = target.port; e.scheme = target.scheme
                        e.request.headers = head.headers
                    case .respond(let answer):
                        e.note = "Answered by Traffic Inspector"
                        try await deliver(answer, responder, &e, responseTap, method: original.method)
                        record()
                        return .done
                    case .block(let kind):
                        e.note = "Blocked: \(kind.label.lowercased())"
                        record()
                        if kind == .hang { try? await Task.sleep(for: .seconds(300)) }
                        responder.abort()
                        return .done
                    case .clientLeft:
                        e.note = "Not sent: the client hung up while the request was held"
                        record()
                        responder.abort()
                        return .done
                    }
                } else {
                    outgoing = .streamed(whole)
                    e.note = "Body over the size limit: rules and breakpoints were skipped"
                }
            }

            // Send, then answer. A kept connection may have been closed by the server meanwhile: then once more on a new one.
            let authority = target.port == (target.scheme == "https" ? 443 : 80) ? target.host : "\(target.host):\(target.port)"
            let chosen = target.host != host || target.port != port
            var server = try await pool.acquire(scheme: target.scheme, host: target.host, port: target.port, chosen: chosen)
            unfinished = server
            watch.watch(server)
            responder.whenGone { watch.gone() }
            var sender: Task<Void, Error>?
            var answer: (ResponseHead, BodySource)
            let relayInterim: @Sendable (ResponseHead) async throws -> Void = { try await responder.interim($0) }
            var attempt = 0
            while true {
                attempt += 1
                let current = server
                do {
                    switch outgoing {
                    case .whole(let data):
                        try await current.send(head, scheme: target.scheme, authority: authority, length: data.count, hasBody: !data.isEmpty)
                        sender = Task { if !data.isEmpty { try await current.body(data) }; try await current.end(trailers: []) }
                    case .streamed(let early):
                        try await current.send(head, scheme: target.scheme, authority: authority, length: length, hasBody: hasBody)
                        sender = Task {
                            if !early.isEmpty { try await current.body(early) }
                            while true {
                                let piece: Data?
                                do { piece = try await body.next() } catch { current.cancel(); throw error }
                                guard let piece else { break }
                                requestTap.add(piece)
                                try await current.body(piece)
                            }
                            try await current.end(trailers: body.trailers)
                        }
                    }
                    answer = try await current.response(interim: relayInterim)
                    break
                } catch {
                    current.cancel()
                    let replayable = if case .whole = outgoing { true } else { !hasBody }
                    guard attempt == 1, replayable, (current as? HTTP1Server)?.used == true else { throw error }
                    server = try await pool.acquire(scheme: target.scheme, host: target.host, port: target.port, fresh: true, chosen: chosen)
                    unfinished = server
                    watch.watch(server)
                }
            }

            var (response, source) = answer
            e.respondedAt = Date()
            e.status = response.status
            e.statusText = response.reason.isEmpty ? HTTPStatus.reason(response.status) : response.reason
            e.response.headers = response.headers
            e.serverTLS = server.tls
            e.remoteAddress = server.remoteAddress
            recorder.update(e)

            if response.status == 101, let http1 = server as? HTTP1Server {
                try await responder.head(response, length: nil, hasBody: false)
                e.proto = .websocket
                // Its messages can be watched while it is open.
                recorder.update(e)
                return .upgraded(http1, e)
            }

            // With both, the chunks count and the length may be wrong.
            let isChunked = response.headers.all("Transfer-Encoding").contains { $0.lowercased().contains("chunked") }
            var length = original.method == "HEAD" || isChunked ? nil : response.headers.first("Content-Length").flatMap { Int($0) }
            var early = Data()
            if chain.wants(e, .response) {
                var whole = Data(), complete = true
                let live = Self.isLive(response)
                if !live, chain.needsBody(e, .response) { (whole, complete) = try await collect(source, responseTap) }
                early = whole
                if complete {
                    let collected = source.ended
                    let before = EditableResponse(status: response.status, reason: response.reason, headers: response.headers,
                                                  body: ContentCoding.decode(whole, encoding: response.headers.first("Content-Encoding")))
                    let sent = editedRequest ?? ContentCoding.decode(requestTap.bytes, encoding: e.wireEncoding(.request))
                    switch await chain.response(before, &e, request: sent, client: responder.client) {
                    case .forward(let after):
                        if after != before {
                            e.originalResponse = OriginalHead(line: "\(response.status) \(e.statusText ?? "")", headers: response.headers)
                            response.status = after.status
                            response.reason = after.reason
                            response.headers = after.headers
                            // A live answer has no end to wait for: only its head can be changed.
                            if after.body != before.body, collected {
                                response.headers.remove("Content-Encoding")
                                early = after.body
                                editedResponse = after.body
                                length = after.body.count
                                source = DataBody()
                            }
                            e.status = response.status
                            e.statusText = response.reason.isEmpty ? HTTPStatus.reason(response.status) : response.reason
                            e.response.headers = response.headers
                        }
                    case .block(let kind):
                        e.note = "Answer blocked: \(kind.label.lowercased())"
                        record()
                        server.cancel()
                        if kind == .hang { try? await Task.sleep(for: .seconds(300)) }
                        responder.abort()
                        return .done
                    case .clientLeft:
                        e.note = "The client hung up while the response was held"
                        record()
                        server.cancel()
                        responder.abort()
                        return .done
                    }
                } else {
                    e.note = "Body over the size limit: rules and breakpoints were skipped"
                }
            }

            let bodyless = Self.isBodyless(original.method, response.status), responseHasBody = !bodyless && (!early.isEmpty || !source.ended)
            if response.status == 204 {
                response.headers.remove("Content-Length")
                response.headers.remove("Transfer-Encoding")
            } else if !bodyless, !responseHasBody, response.headers.first("Content-Length") != nil { response.headers.set("Content-Length", "0") }
            answered = true
            try await responder.head(response, length: length, hasBody: responseHasBody)
            if !bodyless {
                if !early.isEmpty { try await responder.body(early) }
                while let piece = try await source.next() {
                    responseTap.add(piece)
                    try await responder.body(piece)
                }
            }
            watch.end()
            e.response.trailers = source.trailers
            try await responder.end(trailers: bodyless ? [] : source.trailers)
            // The server may answer without reading the whole request; the rest is then of no interest to anyone.
            if hasBody && !body.ended || !source.ended {
                sender?.cancel()
                server.finish(reusable: false)
            } else {
                _ = try? await sender?.value
                server.finish(reusable: true)
            }
            record()
            return .done
        } catch {
            watch.end()
            unfinished?.cancel()
            record(error: error)
            if answered { responder.abort() } else {
                try await deliver(EditableResponse(status: 502, headers: [Header("Content-Type", "text/plain; charset=utf-8")],
                                                   body: Data("Traffic Inspector could not get an answer: \(readable(error))\n".utf8)), responder, method: original.method)
            }
            return .done
        }
    }

    /// Small changes that make traffic readable: no zstd (the system cannot decode it) and no compressed WebSocket messages.
    /// The recorded request shows what the app sent.
    private static func simplify(_ head: inout RequestHead) {
        if let accept = head.headers.first("Accept-Encoding"), accept.lowercased().contains("zstd") {
            head.headers.set("Accept-Encoding", accept.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.lowercased().hasPrefix("zstd") }.joined(separator: ", "))
        }
        head.headers.remove("Sec-WebSocket-Extensions")
    }

    /// Answers that go on for as long as they like: never held back.
    private static func isLive(_ head: ResponseHead) -> Bool {
        let type = head.headers.first("Content-Type")?.lowercased() ?? ""
        return type.hasPrefix("text/event-stream") || type.hasPrefix("application/grpc") || type.hasPrefix("multipart/x-mixed-replace")
    }

    /// The whole body, or what fits in the limit and false.
    private func collect(_ body: BodySource, _ tap: Tap) async throws -> (Data, Bool) {
        var all = Data()
        while let piece = try await body.next() {
            tap.add(piece)
            all.append(piece)
            if all.count > bodyLimit { return (all, false) }
        }
        return (all, true)
    }

    private func deliver(_ r: EditableResponse, _ responder: Responder, method: String) async throws {
        let bodyless = Self.isBodyless(method, r.status)
        var headers = r.headers
        for name in ["Content-Encoding", "Content-Length", "Transfer-Encoding"] { headers.remove(name) }
        if !bodyless || method == "HEAD" { headers.set("Content-Length", String(r.body.count)) }
        let hasBody = !bodyless && !r.body.isEmpty
        try await responder.head(ResponseHead(status: r.status, reason: r.reason, headers: headers), length: r.body.count, hasBody: hasBody)
        if hasBody { try await responder.body(r.body) }
        try await responder.end(trailers: [])
    }
    private func deliver(_ r: EditableResponse, _ responder: Responder, _ e: inout Exchange, _ tap: Tap, method: String) async throws {
        e.respondedAt = Date()
        e.status = r.status
        e.statusText = r.reason.isEmpty ? HTTPStatus.reason(r.status) : r.reason
        e.response.headers = r.headers
        e.response.headers.remove("Content-Encoding")
        tap.add(r.body)
        try await deliver(r, responder, method: method)
    }
}

/// Collects an answer instead of sending it anywhere: for requests that start in the app.
final class CollectingResponder: Responder {
    func interim(_ head: ResponseHead) async throws {}
    func head(_ head: ResponseHead, length: Int?, hasBody: Bool) async throws {}
    func body(_ data: Data) async throws {}
    func end(trailers: [Header]) async throws {}
    func abort() {}
}

/// Relays WebSocket messages both ways and records each one. The bytes pass unchanged but for messages that a rule or breakpoint changes.
enum WebSocketRelay {
    static func run(client: ByteStream, server: HTTP1Server, exchange: Exchange, recorder: Recorder, chain: InterceptorChain) async {
        let transcript = Transcript(recorder, of: exchange.id, limit: Transcript.forWebSocket)
        await server.stream.unread(server.reader.takeBuffered())
        var e = exchange, changed = 0
        await withTaskGroup(of: (rules: [String], changed: Int).self) { group in
            for fromClient in [true, false] {
                group.addTask {
                    let from = fromClient ? client : server.stream, to = fromClient ? server.stream : client
                    let parser = FrameParser(), sorter = MessageSorter(), side = fromClient ? Side.request : .response
                    var seen = exchange, changed = 0
                    func pass(_ data: Data) async throws {
                        for (kind, payload) in parser.feed(data) { transcript.add(fromClient: fromClient, kind: kind, payload) }
                        try await to.write(data)
                    }
                    do {
                        while let data = try await from.read() {
                            for piece in sorter.feed(data, takes: chain.wantsMessages(seen, side)) {
                                guard case let .message(opcode, payload, raw) = piece else {
                                    if case .bytes(let raw) = piece { try await pass(raw) }
                                    continue
                                }
                                let kind = opcode == 1 ? "text" : "binary"
                                switch await chain.message(payload, &seen, side, client: client.link) {
                                case .forward(let next) where next == payload: try await pass(raw)
                                case .forward(let next):
                                    changed += 1
                                    transcript.add(fromClient: fromClient, kind: "original", payload)
                                    transcript.add(fromClient: fromClient, kind: kind, next)
                                    try await to.write(frame(opcode, next, masked: fromClient))
                                case .drop: transcript.add(fromClient: fromClient, kind: "dropped", payload)
                                case .clientLeft:
                                    transcript.add(fromClient: fromClient, kind: "dropped", payload)
                                    throw CancellationError()
                                }
                            }
                        }
                        try await pass(sorter.rest())
                    } catch {}
                    from.close()
                    to.close()
                    return (seen.appliedRules, changed)
                }
            }
            for await way in group {
                changed += way.changed
                e.appliedRules += way.rules.filter { !e.appliedRules.contains($0) }
            }
        }
        e.note = "\(transcript.total - changed) WebSocket message(s)" + (changed > 0 ? ", \(changed) changed" : "")
        recorder.finish(e)
    }

    /// One whole message. What a client sends must be masked, what a server sends must not.
    static func frame(_ opcode: UInt8, _ payload: Data, masked: Bool) -> Data {
        let n = payload.count, bit: UInt8 = masked ? 0x80 : 0
        var out = Data([0x80 | opcode])
        if n < 126 { out.append(bit | UInt8(n)) }
        else if n <= 0xFFFF { out.append(contentsOf: [bit | 126, UInt8(n >> 8), UInt8(n & 0xFF)]) }
        else { out.append(bit | 127); out.append(contentsOf: (0..<8).map { UInt8(truncatingIfNeeded: n >> (56 - 8 * $0)) }) }
        guard masked else { return out + payload }
        let mask = (0..<4).map { _ in UInt8.random(in: 0...255) }
        out.append(contentsOf: mask)
        out.append(contentsOf: payload.enumerated().map { $1 ^ mask[$0 & 3] })
        return out
    }

    /// Tells whole messages, for whoever may change them, from bytes that just pass.
    final class MessageSorter {
        enum Piece { case bytes(Data), message(opcode: UInt8, payload: Data, raw: Data) }
        /// Longer messages pass as they are.
        static let limit = 4 << 20
        private var held = Data()
        /// Bytes of the current frame that still just pass.
        private var passing = 0
        /// The frames so far of a message sent in parts.
        private var parts: (opcode: UInt8, payload: Data, raw: Data)?

        /// `takes`: whether messages that begin now are wanted whole.
        func feed(_ data: Data, takes: Bool) -> [Piece] {
            held.append(data)
            var out: [Piece] = [], at = held.startIndex
            func pass(_ d: Data) {
                if case .bytes(let before)? = out.last { out[out.count - 1] = .bytes(before + d) } else if !d.isEmpty { out.append(.bytes(d)) }
            }
            while at < held.endIndex {
                if passing > 0 {
                    let n = min(passing, held.endIndex - at)
                    pass(Data(held[at..<(at + n)]))
                    passing -= n
                    at += n
                    continue
                }
                let b = [UInt8](held[at...].prefix(14))
                guard b.count >= 2 else { break }
                let isMasked = b[1] & 0x80 != 0, short = Int(b[1] & 0x7F), opcode = b[0] & 0x0F
                let lengthBytes = short == 126 ? 2 : short == 127 ? 8 : 0, head = 2 + lengthBytes + (isMasked ? 4 : 0)
                guard b.count >= head else { break }
                // Room is left for adding the header: the number may be anything.
                let length = lengthBytes == 0 ? short : min(b[2..<(2 + lengthBytes)].reduce(0) { ($0 & (Int.max >> 8)) << 8 | Int($1) }, Int.max - 64)
                // Pings and the like may come between the parts of a message, and do not wait for it.
                let isPart = opcode == 0 ? parts != nil : takes && (opcode == 1 || opcode == 2)
                guard isPart, b[0] & 0x70 == 0, length <= Self.limit - (parts?.payload.count ?? 0) else {
                    if opcode < 8, let p = parts { pass(p.raw); parts = nil }
                    passing = head + length
                    continue
                }
                guard held.endIndex - at >= head + length else { break }
                let raw = Data(held[at..<(at + head + length)])
                var payload = [UInt8](raw.dropFirst(head))
                if isMasked { for i in payload.indices { payload[i] ^= b[head - 4 + (i & 3)] } }
                at += raw.count
                var p = parts ?? (opcode, Data(), Data())
                p.payload.append(contentsOf: payload)
                p.raw.append(raw)
                if b[0] & 0x80 != 0 { out.append(.message(opcode: p.opcode, payload: p.payload, raw: p.raw)); parts = nil } else { parts = p }
            }
            held = Data(held[at...])
            return out
        }

        /// What was still waited for when the connection ended.
        func rest() -> Data {
            defer { held = Data(); parts = nil }
            return (parts?.raw ?? Data()) + held
        }
    }

    /// Splits a byte stream into frames; payloads over the limit are cut.
    final class FrameParser {
        private var buffer = Data()
        private var skip = 0
        private static let limit = 4 * 1024 * 1024

        func feed(_ data: Data) -> [(String, Data)] {
            var data = data
            if skip > 0 {
                let n = min(skip, data.count)
                skip -= n
                data = Data(data.dropFirst(n))
            }
            buffer.append(data)
            var out: [(String, Data)] = []
            while let frame = take() { out.append(frame) }
            return out
        }

        private func take() -> (String, Data)? {
            let b = [UInt8](buffer.prefix(14))
            guard b.count >= 2 else { return nil }
            let masked = b[1] & 0x80 != 0
            var length = Int(b[1] & 0x7F), offset = 2
            if length == 126 {
                guard b.count >= 4 else { return nil }
                length = Int(b[2]) << 8 | Int(b[3]); offset = 4
            } else if length == 127 {
                guard b.count >= 10 else { return nil }
                // Room is left for adding the header's size: the number may be anything.
                length = min(b[2..<10].reduce(0) { ($0 & (Int.max >> 8)) << 8 | Int($1) }, Int.max - 64); offset = 10
            }
            guard b.count >= offset + (masked ? 4 : 0) else { return nil }
            let mask = masked ? Array(b[offset..<(offset + 4)]) : []
            offset += masked ? 4 : 0
            let kept = min(length, Self.limit)
            guard buffer.count >= offset + kept else { return nil }
            var payload = [UInt8](buffer.dropFirst(offset).prefix(kept))
            if masked { for i in payload.indices { payload[i] ^= mask[i & 3] } }
            let consumed = offset + length
            if consumed > buffer.count { skip = consumed - buffer.count; buffer = Data() } else { buffer = Data(buffer.dropFirst(consumed)) }
            let kinds: [UInt8: String] = [0: "continuation", 1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"]
            return (kinds[b[0] & 0x0F] ?? "unknown", Data(payload))
        }
    }
}
