import Foundation
import InspectorCore
import NIOCore
import NIOHPACK
import NIOHTTP2

/// One HTTP/2 stream, read and written with `await`. Reading on demand keeps the peer's window closed while the other side is slow.
final class HTTP2Stream: @unchecked Sendable {
    enum Event { case headers(HPACKHeaders, end: Bool), data(Data, end: Bool) }
    let channel: Channel
    private let handler = Handler()

    private init(_ channel: Channel) { self.channel = channel }

    /// On the stream's event loop, from its initializer.
    static func attach(_ channel: Channel) throws -> HTTP2Stream {
        let s = HTTP2Stream(channel)
        try channel.syncOptions?.setOption(.autoRead, value: false)
        try channel.pipeline.syncOperations.addHandler(s.handler)
        return s
    }

    func next() async throws -> Event? {
        try await withCheckedThrowingContinuation { c in channel.eventLoop.execute { self.handler.next(c, self.channel) } }
    }
    func write(_ headers: HPACKHeaders, end: Bool) async throws {
        try await channel.writeAndFlush(HTTP2Frame.FramePayload.headers(.init(headers: headers, endStream: end))).get()
    }
    func write(_ data: Data, end: Bool) async throws {
        try await channel.writeAndFlush(HTTP2Frame.FramePayload.data(.init(data: .byteBuffer(ByteBuffer(bytes: data)), endStream: end))).get()
    }
    func reset() {
        channel.writeAndFlush(HTTP2Frame.FramePayload.rstStream(.internalError), promise: nil)
        channel.close(promise: nil)
    }
    /// The answer is complete, and nobody reads the rest of the request.
    func stop() {
        channel.writeAndFlush(HTTP2Frame.FramePayload.rstStream(.noError), promise: nil)
        channel.close(promise: nil)
    }

    private final class Handler: ChannelInboundHandler {
        typealias InboundIn = HTTP2Frame.FramePayload
        private var queue: [Event] = [], waiter: CheckedContinuation<Event?, Error>?, ended = false, sawEnd = false, failure: Error?

        func next(_ c: CheckedContinuation<Event?, Error>, _ channel: Channel) {
            if !queue.isEmpty { return c.resume(returning: queue.removeFirst()) }
            if let failure { return c.resume(throwing: failure) }
            if sawEnd { return c.resume(returning: nil) }
            if ended { return c.resume(throwing: EngineError("the stream was closed")) }
            waiter = c
            channel.read()
        }
        private func push(_ e: Event, end: Bool) {
            if end { sawEnd = true }
            if let w = waiter { waiter = nil; w.resume(returning: e) } else { queue.append(e) }
        }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            switch unwrapInboundIn(data) {
            case .headers(let h): push(.headers(h.headers, end: h.endStream), end: h.endStream)
            case .data(let d):
                guard case .byteBuffer(let b) = d.data else { return }
                push(.data(Data(b.readableBytesView), end: d.endStream), end: d.endStream)
            case .rstStream(let code): fail(EngineError("stream reset (\(code))"))
            default: break
            }
        }
        func channelReadComplete(context: ChannelHandlerContext) { if waiter != nil { context.read() } }
        func errorCaught(context: ChannelHandlerContext, error: Error) { fail(error); context.close(promise: nil) }
        func channelInactive(context: ChannelHandlerContext) {
            ended = true
            guard let w = waiter else { return }
            waiter = nil
            if sawEnd { w.resume(returning: nil) } else { w.resume(throwing: EngineError("the stream was closed")) }
        }
        private func fail(_ e: Error) {
            if failure == nil { failure = e }
            if let w = waiter { waiter = nil; w.resume(throwing: e) }
        }
    }
}

/// Read by one task; how far it got is asked by others too.
final class HTTP2Body: BodySource, @unchecked Sendable {
    private let stream: HTTP2Stream
    private let state = Guarded<(trailers: [Header], ended: Bool)>(([], false))
    private(set) var trailers: [Header] {
        get { state.value.trailers }
        set { state.withLock { $0.trailers = newValue } }
    }
    private(set) var ended: Bool {
        get { state.value.ended }
        set { state.withLock { $0.ended = newValue } }
    }
    init(_ stream: HTTP2Stream, ended: Bool) { self.stream = stream; self.ended = ended }

    func next() async throws -> Data? {
        while !ended {
            guard let event = try await stream.next() else { ended = true; return nil }
            switch event {
            case .headers(let h, let end):
                trailers = HTTP2Headers.fields(h)
                ended = end
            case .data(let d, let end):
                ended = end
                if !d.isEmpty { return d }
            }
        }
        return nil
    }
}

enum HTTP2Headers {
    static func fields(_ h: HPACKHeaders) -> [Header] {
        // Cookies may come split into several fields; everything else reads them as one.
        var out: [Header] = [], cookies: [String] = []
        for f in h where !f.name.hasPrefix(":") { if f.name == "cookie" { cookies.append(f.value) } else { out.append(Header(f.name, f.value)) } }
        if !cookies.isEmpty { out.append(Header("cookie", cookies.joined(separator: "; "))) }
        return out
    }
    static func add(_ fields: [Header], to h: inout HPACKHeaders) {
        for f in fields {
            let name = f.name.lowercased()
            // `te: trailers` is the one connection header HTTP/2 allows; gRPC servers insist on it.
            if HopHeaders.names.contains(name), !(name == "te" && f.value.lowercased() == "trailers") { continue }
            if name == "host" || name.isEmpty || name.hasPrefix(":") { continue }
            h.add(name: name, value: f.value.filter { !$0.isNewline })
        }
    }
    static var configuration: NIOHTTP2Handler.ConnectionConfiguration {
        var c = NIOHTTP2Handler.ConnectionConfiguration()
        c.initialSettings = settings
        return c
    }
    private static let settings: [HTTP2Setting] = [
        HTTP2Setting(parameter: .maxConcurrentStreams, value: 200),
        HTTP2Setting(parameter: .initialWindowSize, value: 1 << 20),
        HTTP2Setting(parameter: .maxHeaderListSize, value: 512 * 1024),
        HTTP2Setting(parameter: .enablePush, value: 0),
    ]
}

final class HTTP2Responder: Responder, @unchecked Sendable {
    private let stream: HTTP2Stream
    private var ended = false
    init(_ stream: HTTP2Stream) { self.stream = stream }

    private func block(_ head: ResponseHead) -> HPACKHeaders {
        var h = HPACKHeaders([(":status", String(head.status))])
        HTTP2Headers.add(head.headers, to: &h)
        return h
    }
    func interim(_ head: ResponseHead) async throws { try await stream.write(block(head), end: false) }
    func head(_ head: ResponseHead, length: Int?, hasBody: Bool) async throws {
        var h = block(head)
        if hasBody {
            h.remove(name: "content-length")
            if let length { h.add(name: "content-length", value: String(length)) }
        }
        ended = !hasBody
        try await stream.write(h, end: !hasBody)
    }
    func body(_ data: Data) async throws { try await stream.write(data, end: false) }
    func end(trailers: [Header]) async throws {
        guard !ended else { return }
        ended = true
        if trailers.isEmpty { try await stream.write(Data(), end: true) } else {
            var h = HPACKHeaders()
            HTTP2Headers.add(trailers, to: &h)
            try await stream.write(h, end: true)
        }
    }
    func abort() { stream.reset() }
    func whenGone(_ f: @escaping @Sendable () -> Void) { stream.channel.closeFuture.whenComplete { _ in f() } }
    var client: ClientLink { ClientLink { [stream] f in stream.channel.closeFuture.whenComplete { _ in f() }; return {} } }
}

/// An HTTP/2 connection to a server, shared by many exchanges.
final class HTTP2Connection: @unchecked Sendable {
    let stream: ByteStream
    private let multiplexer: NIOHTTP2Handler.StreamMultiplexer

    static func start(on stream: ByteStream) async throws -> HTTP2Connection {
        let box = Box(), farewell = Guarded(false)
        try await stream.detach { channel in
            let handler = NIOHTTP2Handler(mode: .client, eventLoop: channel.eventLoop,
                                          connectionConfiguration: HTTP2Headers.configuration,
                                          streamConfiguration: .init()) { $0.close() }
            try channel.pipeline.syncOperations.addHandlers([handler, FarewellWatch(farewell), CloseOnError()])
            box.multiplexer = try handler.syncMultiplexer()
        }
        return HTTP2Connection(stream, box.multiplexer!, farewell)
    }
    private final class Box: @unchecked Sendable { var multiplexer: NIOHTTP2Handler.StreamMultiplexer? }

    private let farewell: Guarded<Bool>
    private init(_ stream: ByteStream, _ multiplexer: NIOHTTP2Handler.StreamMultiplexer, _ farewell: Guarded<Bool>) {
        self.stream = stream; self.multiplexer = multiplexer; self.farewell = farewell
    }
    /// For new exchanges. After the server's farewell (GOAWAY) only the ones under way go on.
    var isOpen: Bool { stream.isOpen && !farewell.value }

    private final class FarewellWatch: ChannelInboundHandler {
        typealias InboundIn = HTTP2Frame
        private let farewell: Guarded<Bool>
        init(_ farewell: Guarded<Bool>) { self.farewell = farewell }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            if case .goAway = unwrapInboundIn(data).payload { farewell.value = true }
            context.fireChannelRead(data)
        }
    }

    func exchange() async throws -> ServerExchange {
        let made = Guarded<HTTP2Stream?>(nil)
        let promise = stream.channel.eventLoop.makePromise(of: Channel.self)
        multiplexer.createStreamChannel(promise: promise) { channel in
            channel.eventLoop.makeCompletedFuture { made.value = try HTTP2Stream.attach(channel) }
        }
        _ = try await promise.futureResult.get()
        return HTTP2Exchange(made.value!, connection: self)
    }
}

/// Closes a connection whose HTTP/2 state is broken; its streams then fail on their own.
final class CloseOnError: ChannelInboundHandler {
    typealias InboundIn = Any
    func errorCaught(context: ChannelHandlerContext, error: Error) { context.close(promise: nil) }
}

private final class HTTP2Exchange: ServerExchange, @unchecked Sendable {
    private let stream: HTTP2Stream
    private let connection: HTTP2Connection
    private var ended = false
    init(_ stream: HTTP2Stream, connection: HTTP2Connection) { self.stream = stream; self.connection = connection }
    var proto: WireProtocol { .http2 }
    var tls: String? { connection.stream.tlsDescription }
    var remoteAddress: String? { connection.stream.remoteAddress }

    func send(_ head: RequestHead, scheme: String, authority: String, length: Int?, hasBody: Bool) async throws {
        var h = HPACKHeaders([(":method", head.method), (":scheme", scheme), (":authority", head.headers.first("Host") ?? authority), (":path", head.target)])
        HTTP2Headers.add(head.headers, to: &h)
        if let length, hasBody { h.replaceOrAdd(name: "content-length", value: String(length)) }
        // A rule took the body away.
        if !hasBody, h.contains(name: "content-length") { h.replaceOrAdd(name: "content-length", value: "0") }
        ended = !hasBody
        try await stream.write(h, end: !hasBody)
    }
    func body(_ data: Data) async throws { try await stream.write(data, end: false) }
    func end(trailers: [Header]) async throws {
        guard !ended else { return }
        ended = true
        if trailers.isEmpty { try await stream.write(Data(), end: true) } else {
            var h = HPACKHeaders()
            HTTP2Headers.add(trailers, to: &h)
            try await stream.write(h, end: true)
        }
    }
    func response(interim: @Sendable (ResponseHead) async throws -> Void) async throws -> (ResponseHead, BodySource) {
        while true {
            guard case .headers(let h, let end)? = try await stream.next(), let status = h.first(name: ":status").flatMap({ Int($0) }) else {
                throw EngineError("the server did not answer")
            }
            let head = ResponseHead(status: status, headers: HTTP2Headers.fields(h), version: "HTTP/2")
            if status < 200 { try await interim(head); continue }
            return (head, HTTP2Body(stream, ended: end))
        }
    }
    func finish(reusable: Bool) { if !reusable { stream.reset() } }
    func cancel() { stream.reset() }
}

/// The client's HTTP/2 connection: every stream is an exchange of its own.
struct HTTP2ClientSession {
    let stream: ByteStream
    let scheme: String
    let host: String
    let port: Int

    func run(relay: HTTPExchangeRelay) async throws {
        let (host, port, scheme) = (self.host, self.port, self.scheme)
        try await stream.detach { channel in
            let handler = NIOHTTP2Handler(mode: .server, eventLoop: channel.eventLoop,
                                          connectionConfiguration: HTTP2Headers.configuration,
                                          streamConfiguration: .init()) { child in
                child.eventLoop.makeCompletedFuture {
                    let s = try HTTP2Stream.attach(child)
                    Task { await Self.serve(s, relay: relay, scheme: scheme, host: host, port: port) }
                }
            }
            try channel.pipeline.syncOperations.addHandlers([handler, CloseOnError()])
        }
        try? await stream.channel.closeFuture.get()
    }

    private static func serve(_ s: HTTP2Stream, relay: HTTPExchangeRelay, scheme: String, host: String, port: Int) async {
        do {
            guard case .headers(let h, let end)? = try await s.next(), let method = h.first(name: ":method") else { return s.reset() }
            var fields = HTTP2Headers.fields(h)
            // Shown and matched like HTTP/1.1's.
            if let authority = h.first(name: ":authority"), fields.first("Host") == nil { fields.insert(Header("host", authority), at: 0) }
            let head = RequestHead(method: method, target: h.first(name: ":path") ?? "/", headers: fields, version: "HTTP/2")
            let body = HTTP2Body(s, ended: end)
            _ = try await relay.run(head, scheme: scheme, host: host, port: port, body: body,
                                    length: fields.first("Content-Length").flatMap { Int($0) }, hasBody: !end, proto: .http2, responder: HTTP2Responder(s))
            // Closing by itself once both sides have ended.
            if !body.ended { s.stop() }
        } catch { s.reset() }
    }
}
