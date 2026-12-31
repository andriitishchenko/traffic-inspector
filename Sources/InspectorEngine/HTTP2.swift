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

    /// Only on the event loop: whether the peer knows of this stream.
    private var hasBegun: Bool

    private init(_ channel: Channel, _ hasBegun: Bool) { self.channel = channel; self.hasBegun = hasBegun }

    /// On the stream's event loop, from its initializer. `isOurs`: it begins with what we write.
    static func attach(_ channel: Channel, isOurs: Bool = false) throws -> HTTP2Stream {
        let s = HTTP2Stream(channel, !isOurs)
        try channel.syncOptions?.setOption(.autoRead, value: false)
        try channel.pipeline.syncOperations.addHandler(s.handler)
        return s
    }

    func next() async throws -> Event? {
        try await withCheckedThrowingContinuation { c in channel.eventLoop.execute { self.handler.next(c, self.channel) } }
    }
    func write(_ headers: HPACKHeaders, end: Bool) async throws {
        let written = channel.eventLoop.flatSubmit {
            self.hasBegun = true
            return self.channel.writeAndFlush(HTTP2Frame.FramePayload.headers(.init(headers: headers, endStream: end)))
        }
        do { try await written.get() } catch { throw HTTP2Refused(error) ?? error }
    }
    /// In pieces every peer must take: `HTTP2Wire` keeps from the library how large a frame may really be.
    func write(_ data: Data, end: Bool) async throws {
        var rest = ByteBuffer(bytes: data)
        while rest.readableBytes > HTTP2Wire.frame, let piece = rest.readSlice(length: HTTP2Wire.frame) {
            channel.write(HTTP2Frame.FramePayload.data(.init(data: .byteBuffer(piece))), promise: nil)
        }
        try await channel.writeAndFlush(HTTP2Frame.FramePayload.data(.init(data: .byteBuffer(rest), endStream: end))).get()
    }
    func reset() { end(.internalError) }
    /// The answer is complete, and nobody reads the rest of the request.
    func stop() { end(.noError) }
    private func end(_ code: HTTP2ErrorCode) {
        channel.eventLoop.execute {
            // A request given up before it was sent: to end a stream that never began is an error, and it would cost the whole connection.
            if self.hasBegun { self.channel.writeAndFlush(HTTP2Frame.FramePayload.rstStream(code), promise: nil) }
            self.channel.close(promise: nil)
        }
    }

    private final class Handler: ChannelInboundHandler {
        typealias InboundIn = HTTP2Frame.FramePayload
        private var queue: [Event] = [], waiter: CheckedContinuation<Event?, Error>?, ended = false, sawEnd = false, failure: Error?
        /// Of an answer: the bytes still to come by its length, 0 when it has none.
        private var missing: Int?

        func next(_ c: CheckedContinuation<Event?, Error>, _ channel: Channel) {
            if !queue.isEmpty { return c.resume(returning: queue.removeFirst()) }
            if sawEnd { return c.resume(returning: nil) }
            if let failure { return c.resume(throwing: failure) }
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
            case .headers(let h):
                if missing == nil, let status = h.headers.first(name: ":status"), !status.hasPrefix("1") { missing = h.headers.first(name: "content-length").flatMap { Int($0) } ?? 0 }
                push(.headers(h.headers, end: h.endStream), end: h.endStream)
            case .data(let d):
                guard case .byteBuffer(let b) = d.data else { return }
                missing? -= b.readableBytes
                push(.data(Data(b.readableBytesView), end: d.endStream), end: d.endStream)
            // Node ends some answers so instead of with a last frame, and clients take it for the end.
            case .rstStream(.noError) where missing.map { $0 <= 0 } ?? false:
                sawEnd = true
                if let w = waiter { waiter = nil; w.resume(returning: nil) }
            case .rstStream(let code): fail(code == .refusedStream ? HTTP2Refused() : EngineError("stream reset (\(code))"))
            default: break
            }
        }
        func channelReadComplete(context: ChannelHandlerContext) { if waiter != nil { context.read() } }
        func errorCaught(context: ChannelHandlerContext, error: Error) { fail(HTTP2Refused(error) ?? error); context.close(promise: nil) }
        /// The library does not say that a stream has ended when it never began.
        func handlerRemoved(context: ChannelHandlerContext) { end() }
        func channelInactive(context: ChannelHandlerContext) { end() }
        private func end() {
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

/// The server has not looked at the request: it had no room, or its farewell crossed it on the way. It may be asked again.
struct HTTP2Refused: LocalizedError {
    var errorDescription: String? { "the server did not take the request" }
    init() {}
    init?(_ error: Error) {
        // `cancel` is how the library ends those above the last number of a farewell. The server's own arrives as a frame before.
        guard [.refusedStream, .cancel].contains((error as? NIOHTTP2Errors.StreamClosed)?.errorCode) || error is NIOHTTP2Errors.CreatedStreamAfterGoaway else { return nil }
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
            let value = f.value.filter { !$0.isNewline }
            // Browsers send them one by one, and servers limit the length of a field: nginx to 8 KB.
            if name == "cookie", value.utf8.count > 4096 { for c in value.components(separatedBy: "; ") { h.add(name: name, value: c) } } else { h.add(name: name, value: value) }
        }
    }
    /// The library guards servers against floods from strangers: 200 pings or 200 cancelled requests in 30 seconds end the connection with all
    /// that runs on it. A page that is left or a long gRPC call does that. Here only a real flood counts.
    static var configuration: NIOHTTP2Handler.ConnectionConfiguration {
        var c = NIOHTTP2Handler.ConnectionConfiguration()
        c.initialSettings = settings
        c.targetWindowSize = 16 << 20
        (c.controlFrameRateLimit.maximumCount, c.controlFrameRateLimit.windowLength) = flood
        c.maximumSequentialEmptyDataFrames = 1000
        // Long headers come in many frames; how long they may be is a setting of its own.
        c.maximumSequentialContinuationFrames = 1000
        c.maximumRecentlyResetStreams = 1000
        c.maximumConnectionGlitches = .max
        return c
    }
    static var streams: NIOHTTP2Handler.StreamConfiguration {
        var c = NIOHTTP2Handler.StreamConfiguration()
        // Of what is on the way or not read yet. Only so much comes in one round trip, and the library's own 64 KB make a distant server slow.
        c.targetWindowSize = 4 << 20
        (c.streamResetFrameRateLimit.maximumCount, c.streamResetFrameRateLimit.windowLength) = flood
        (c.streamErrorRateLimit.maximumCount, c.streamErrorRateLimit.windowLength) = flood
        return c
    }
    private static let flood = (1000, TimeAmount.milliseconds(100))
    private static let settings: [HTTP2Setting] = [
        // A client that has not heard of a limit yet may begin with more requests than that, and would lose them all: so none it could reach.
        HTTP2Setting(parameter: .maxConcurrentStreams, value: 10_000),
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
                                          streamConfiguration: HTTP2Headers.streams) { $0.close() }
            let wire = HTTP2Wire(isServer: false)
            try channel.pipeline.syncOperations.addHandlers([wire, handler, FarewellWatch(farewell), CloseOnError(wire)])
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
            channel.eventLoop.makeCompletedFuture { made.value = try HTTP2Stream.attach(channel, isOurs: true) }
        }
        _ = try await promise.futureResult.get()
        return HTTP2Exchange(made.value!, connection: self)
    }
}

/// Closes a connection whose HTTP/2 state is broken; its streams then fail on their own.
final class CloseOnError: ChannelInboundHandler {
    typealias InboundIn = Any
    private let wire: HTTP2Wire
    init(_ wire: HTTP2Wire) { self.wire = wire }
    func errorCaught(context: ChannelHandlerContext, error: Error) {
        // One bad message ends its own stream, not all the others; about a broken connection the library says farewell first.
        let isWhole = !(error is any NIOHTTP2Error) || wire.saidFarewell || error is NIOHTTP2Errors.UnableToSerializeFrame || error is NIOHTTP2Errors.ExcessiveOutboundFrameBuffering
        if isWhole { context.close(promise: nil) }
    }
}

/// Between HTTP/2 and the connection. The library cannot send headers that do not fit in one frame, and breaks the connection over them.
/// So it is told that the peer takes frames of any size, and long headers are cut here into the frames they should have been.
final class HTTP2Wire: ChannelDuplexHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer
    /// What every peer takes.
    static let frame = 1 << 14
    private(set) var saidFarewell = false
    /// The peer's bytes that are not passed on yet; nil once its settings and its answer to ours are through.
    private var held: ByteBuffer? = ByteBuffer()
    private var hasBegun = false, passing = 0
    private let preface: Int
    /// Bytes of a frame whose beginning was written before.
    private var left: Int
    init(isServer: Bool) { preface = isServer ? 24 : 0; left = isServer ? 0 : 24 }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard var b = held else { return context.fireChannelRead(data) }
        var more = unwrapInboundIn(data), out = ByteBuffer()
        b.writeBuffer(&more)
        held = b
        if !hasBegun {
            let at = b.readerIndex + preface
            guard b.readableBytes >= preface + 9, let head = b.getBytes(at: at, length: 9) else { return }
            let length = Int(head[0]) << 16 | Int(head[1]) << 8 | Int(head[2])
            guard head[3] == 4, head[4] & 1 == 0, length % 6 == 0, length < Self.frame else { held = nil; return context.fireChannelRead(wrapInboundOut(b)) }
            guard var values = b.getSlice(at: at + 9, length: length) else { return }
            var kept = ByteBuffer()
            while let (id, value) = values.readMultipleIntegers(as: (UInt16, UInt32).self) { if id != 5 { kept.writeMultipleIntegers(id, value) } }
            kept.writeMultipleIntegers(UInt16(5), UInt32(1 << 24 - 1))
            out = b.readSlice(length: preface)!
            Self.write(length: kept.readableBytes, type: 4, flags: head[4], stream: 0, to: &out)
            out.writeBuffer(&kept)
            // Our own settings count only from the peer's "yes" to them, and until then a first request with more than 16 KB of headers would
            // break the connection. They allow more than the defaults, so the "yes" is given here at once, and the real one is taken out.
            Self.write(length: 0, type: 4, flags: 1, stream: 0, to: &out)
            b.moveReaderIndex(forwardBy: 9 + length)
            hasBegun = true
        }
        while true {
            if let piece = b.readSlice(length: min(passing, b.readableBytes)) { passing -= piece.readableBytes; out.writeImmutableBuffer(piece) }
            guard passing == 0, let head = b.getBytes(at: b.readerIndex, length: 9) else { held = b; break }
            if head[3] == 4, head[4] & 1 == 1 {
                b.moveReaderIndex(forwardBy: 9)
                out.writeBuffer(&b)
                held = nil
                break
            }
            passing = 9 + (Int(head[0]) << 16 | Int(head[1]) << 8 | Int(head[2]))
        }
        if out.readableBytes > 0 { context.fireChannelRead(wrapInboundOut(out)) }
    }

    private static func write(length: Int, type: UInt8, flags: UInt8, stream: UInt32, to b: inout ByteBuffer) {
        b.writeMultipleIntegers(UInt8(length >> 16), UInt16(truncatingIfNeeded: length), type, flags, stream)
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let b = unwrapOutboundIn(data)
        var at = b.readerIndex + left, out: ByteBuffer?, copied = b.readerIndex
        while let h = b.getBytes(at: at, length: 9), at + 9 <= b.writerIndex {
            let length = Int(h[0]) << 16 | Int(h[1]) << 8 | Int(h[2]), end = at + 9 + length
            if h[3] == 7 { saidFarewell = true }
            if h[3] == 1, length > Self.frame, end <= b.writerIndex {
                var o = out ?? ByteBuffer()
                o.writeImmutableBuffer(b.getSlice(at: copied, length: at - copied)!)
                let stream = b.getInteger(at: at + 5, as: UInt32.self)!
                for from in stride(from: 0, to: length, by: Self.frame) {
                    let n = min(Self.frame, length - from), isLast: UInt8 = from + n == length ? 4 : 0
                    Self.write(length: n, type: from == 0 ? 1 : 9, flags: from == 0 ? h[4] & ~4 | isLast : isLast, stream: stream, to: &o)
                    o.writeImmutableBuffer(b.getSlice(at: at + 9 + from, length: n)!)
                }
                out = o
                copied = end
            }
            at = end
        }
        left = max(0, at - b.writerIndex)
        guard var o = out else { return context.write(data, promise: promise) }
        o.writeImmutableBuffer(b.getSlice(at: copied, length: b.writerIndex - copied)!)
        context.write(wrapOutboundOut(o), promise: promise)
    }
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
        if hasBody { if let length { h.replaceOrAdd(name: "content-length", value: String(length)) } else { h.remove(name: "content-length") } }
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
                                          streamConfiguration: HTTP2Headers.streams) { child in
                child.eventLoop.makeCompletedFuture {
                    let s = try HTTP2Stream.attach(child)
                    Task { await Self.serve(s, relay: relay, scheme: scheme, host: host, port: port) }
                }
            }
            let wire = HTTP2Wire(isServer: true)
            try channel.pipeline.syncOperations.addHandlers([wire, handler, CloseOnError(wire)])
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
