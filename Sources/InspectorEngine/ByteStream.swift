import Foundation
import InspectorCore
import NIOCore
import NIOHTTP2
import NIOPosix
import NIOSSL
import NIOTLS

public struct EngineError: LocalizedError {
    public var errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

/// What went wrong in words for the user: the errors of the network library only say more than a number in their description.
func readable(_ error: Error) -> String {
    switch error {
    case let e as LocalizedError where e.errorDescription != nil: return e.errorDescription!
    case let e as NIOConnectionError:
        if let first = e.connectionErrors.first { return "\(e.host):\(e.port) cannot be reached: \(readable(first.error))" }
        return "\(e.host): server not found"
    case let e as IOError: return String(cString: strerror(e.errnoCode))
    case ChannelError.connectTimeout: return "no answer in time"
    case ChannelError.ioOnClosedChannel, ChannelError.alreadyClosed, ChannelError.inputClosed, ChannelError.eof: return "the connection was closed"
    case is NIOHTTP2Errors.StreamClosed: return "the stream was closed"
    default:
        // The library's own words are for its authors.
        guard error is NIOSSLError || error is BoringSSLError else { return "\(error)" }
        return "the TLS handshake failed" + (NIOSSLErrorText.alert(in: error).map { ": " + $0.replacingOccurrences(of: "_", with: " ") } ?? "")
    }
}

/// A connection's bytes, read and written with `await`. The only transport the byte protocols see. Reads are on demand, so
/// a slow reader slows the sender down. It can become TLS in place (`startTLSServer`, `startTLSClient`), as STARTTLS needs.
///
/// One reader at a time. Closing the stream ends a pending read, so no task is left waiting.
public final class ByteStream: @unchecked Sendable {
    public let channel: Channel
    fileprivate let bridge: StreamBridge
    /// Set by the task that makes the handshake, read by those of both directions.
    private let state = Guarded<(isTLS: Bool, tls: String?, written: (@Sendable (Data) -> Void)?)>((false, nil, nil))
    var isTLS: Bool { state.value.isTLS }
    /// "TLS 1.3, h2", for display.
    var tlsDescription: String? { state.value.tls }

    init(channel: Channel, bridge: StreamBridge) {
        self.channel = channel
        self.bridge = bridge
    }

    /// Call on the channel's event loop, before the channel is active.
    static func attach(to channel: Channel) throws -> ByteStream {
        let bridge = StreamBridge()
        try channel.pipeline.syncOperations.addHandler(bridge)
        return ByteStream(channel: channel, bridge: bridge)
    }

    /// The next bytes; nil at the end of the stream.
    func read() async throws -> Data? { try await read(timeout: nil) }

    /// Throws `StreamBridge.TimedOut` when nothing came in time; what comes later is kept for the next read.
    func read(timeout: TimeAmount?) async throws -> Data? {
        try await withCheckedThrowingContinuation { c in
            channel.eventLoop.execute { self.bridge.read(c, channel: self.channel, timeout: timeout) }
        }
    }

    /// Puts bytes back; the next read gets them first.
    func unread(_ data: Data) async {
        guard !data.isEmpty else { return }
        _ = try? await channel.eventLoop.submit { self.bridge.queue.insert(data, at: 0) }.get()
    }

    /// Ends a pending read, or else the next one, with `TimedOut`. Nothing that arrives is lost.
    func interrupt() async { _ = try? await channel.eventLoop.submit { self.bridge.interrupt() }.get() }
    func clearInterrupt() async { _ = try? await channel.eventLoop.submit { self.bridge.interrupted = false }.get() }

    /// Sees all that passes from now on, decrypted, and first what nobody has read yet: true for what the peer sent. Set it before anything is written.
    func observe(_ tap: @escaping @Sendable (Bool, Data) -> Void) async {
        state.withLock { $0.written = { tap(false, $0) } }
        _ = try? await channel.eventLoop.submit {
            self.bridge.queue.forEach { tap(true, $0) }
            self.bridge.onRead = { tap(true, $0) }
        }.get()
    }

    func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        state.value.written?(data)
        try await channel.writeAndFlush(ByteBuffer(bytes: data)).get()
    }

    func write(_ text: String) async throws { try await write(Data(text.utf8)) }

    /// No more writes. TLS cannot be half-closed here: the stream then stays open until `close`.
    func finish() async {
        guard !isTLS else { return }
        try? await channel.close(mode: .output).get()
    }

    func close() { channel.close(promise: nil) }

    /// Sends a TCP reset where the system allows it.
    func reset() {
        _ = channel.eventLoop.submit { [channel] in
            guard let socket = channel as? SocketOptionProvider else { return channel.close(promise: nil) }
            socket.setSoLinger(linger(l_onoff: 1, l_linger: 0)).whenComplete { _ in channel.close(promise: nil) }
        }
    }

    /// Whether the peer sent anything after the TLS handshake.
    func hasReceived() async -> Bool { (try? await channel.eventLoop.submit { self.bridge.received }.get()) ?? false }

    /// Whether something came that nobody has read yet.
    func hasUnread() async -> Bool { (try? await channel.eventLoop.submit { !self.bridge.queue.isEmpty }.get()) ?? false }

    /// Both sides can still speak: a peer that said its last word may leave the connection half open.
    var isOpen: Bool { channel.isActive && !bridge.hasEnded }

    /// The peer as a client. One that said its last word but still listens looks the same as one that is gone, and counts as gone.
    var link: ClientLink { ClientLink { [self] in whenEnded($0) } }

    /// Calls `f` once the peer says no more, though nobody reads. Returns what takes it back.
    func whenEnded(_ f: @escaping @Sendable () -> Void) -> @Sendable () -> Void {
        let end = bridge.whenEnded(f)
        // The system tells of the end only to those who read.
        channel.eventLoop.execute { [channel] in channel.read() }
        return end
    }

    var remoteAddress: String? { channel.remoteAddress?.ipAddress }

    // MARK: TLS

    /// `clientHello`: bytes already read from the client, which start the handshake. Returns the protocol agreed on.
    func startTLSServer(_ context: NIOSSLContext, clientHello: Data) async throws -> String? {
        let done = channel.eventLoop.makePromise(of: String?.self)
        channel.eventLoop.execute { [self] in
            do {
                bridge.handshake = done
                let handler = NIOSSLServerHandler(context: context)
                try channel.pipeline.syncOperations.addHandler(handler, position: .before(bridge))
                if !clientHello.isEmpty {
                    // To this one alone: under it there may be TLS already, that of the app with its proxy.
                    let place = try channel.pipeline.syncOperations.context(handler: handler)
                    handler.channelRead(context: place, data: NIOAny(ByteBuffer(bytes: clientHello)))
                    handler.channelReadComplete(context: place)
                }
                channel.read()
            } catch { bridge.failHandshake(error) }
        }
        return try await finishHandshake(done)
    }

    func startTLSClient(_ context: NIOSSLContext, host: String,
                        verify: @escaping @Sendable ([NIOSSLCertificate], EventLoopPromise<NIOSSLVerificationResult>) -> Void) async throws -> String? {
        let done = channel.eventLoop.makePromise(of: String?.self)
        channel.eventLoop.execute { [self] in
            do {
                bridge.handshake = done
                // An address is not allowed as a server name.
                let name = (try? SocketAddress(ipAddress: host, port: 0)) == nil ? host : nil
                let handler = try NIOSSLClientHandler(context: context, serverHostname: name, customVerificationCallback: verify)
                try channel.pipeline.syncOperations.addHandler(handler, position: .before(bridge))
                channel.read()
            } catch { bridge.failHandshake(error) }
        }
        return try await finishHandshake(done)
    }

    private func finishHandshake(_ done: EventLoopPromise<String?>) async throws -> String? {
        let timeout = channel.eventLoop.scheduleTask(in: .seconds(30)) { self.bridge.failHandshake(EngineError("TLS handshake timed out")) }
        defer { timeout.cancel() }
        let negotiated = try await done.futureResult.get()
        state.withLock { $0.isTLS = true }
        let version = try? await channel.nioSSL_tlsVersion().get()
        let name = version.flatMap { $0 }.map { v -> String in
            switch v {
            case .tlsv13: return "TLS 1.3"
            case .tlsv12: return "TLS 1.2"
            default: return "older TLS"
            }
        } ?? "TLS"
        let description = name + (negotiated.map { ", \($0)" } ?? "")
        state.withLock { $0.tls = description }
        return negotiated
    }

    /// Hands the channel over to other handlers (HTTP/2): this stream is not used after it. Bytes already read are replayed.
    func detach(_ configure: @escaping @Sendable (Channel) throws -> Void) async throws {
        try await channel.eventLoop.submit { [self] in
            try bridge.handOver(channel, configure)
            try channel.syncOptions?.setOption(.autoRead, value: true)
        }.get()
    }
}

/// On the event loop only, but for `hasEnded` and `whenEnded`.
final class StreamBridge: ChannelInboundHandler, RemovableChannelHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    struct TimedOut: Error {}

    var queue: [Data] = []
    var interrupted = false
    var onRead: (@Sendable (Data) -> Void)?
    var handshake: EventLoopPromise<String?>?
    private var waiter: CheckedContinuation<Data?, Error>?
    private var timer: Scheduled<Void>?
    private var ended = false
    private let endSeen = Guarded<(ended: Bool, calls: [UUID: @Sendable () -> Void])>((false, [:]))
    /// The peer sends nothing more. From any thread.
    var hasEnded: Bool { endSeen.value.ended }
    /// Meanwhile what arrives is read ahead, up to this many bytes; behind more than that the end goes unseen.
    private static let mostReadAhead = 1 << 20
    private var isWatched: Bool { !endSeen.value.calls.isEmpty && queue.reduce(0) { $0 + $1.count } < Self.mostReadAhead }
    /// Calls `f` once the peer sends nothing more, at once if so already. Returns what takes it back. From any thread.
    func whenEnded(_ f: @escaping @Sendable () -> Void) -> @Sendable () -> Void {
        let id = UUID()
        if endSeen.withLock({ s in if !s.ended { s.calls[id] = f }; return s.ended }) { f() }
        return { [endSeen] in endSeen.withLock { $0.calls[id] = nil } }
    }
    private(set) var inactive = false
    private var failure: Error?
    private var context: ChannelHandlerContext?
    private var passing = false
    /// Something came after the TLS handshake, or ever without one.
    private(set) var received = false

    func handlerAdded(context: ChannelHandlerContext) { self.context = context }

    /// From now on everything goes to the handlers that `configure` adds after this one, beginning with what was not read yet.
    func handOver(_ channel: Channel, _ configure: (Channel) throws -> Void) throws {
        // Handlers added after the end have not heard of it. They must hear it exactly once (HTTP/2 stops the program otherwise):
        // adding them, or the bytes replayed below, can end the connection too, and that reaches them the normal way.
        let wasInactive = inactive
        try configure(channel)
        passing = true
        for data in queue { context?.fireChannelRead(wrapInboundOut(ByteBuffer(bytes: data))) }
        if !queue.isEmpty { context?.fireChannelReadComplete() }
        queue = []
        if wasInactive { context?.fireChannelInactive() }
        // The peer sends nothing more, but the connection is still there: closing it tells them.
        else if ended, !inactive { context?.close(promise: nil) }
    }

    func read(_ c: CheckedContinuation<Data?, Error>, channel: Channel, timeout: TimeAmount?) {
        if interrupted { interrupted = false; return c.resume(throwing: TimedOut()) }
        if !queue.isEmpty { return c.resume(returning: queue.removeFirst()) }
        if let failure { return c.resume(throwing: failure) }
        if ended { return c.resume(returning: nil) }
        // A mistake here, but no reason to end all other connections too.
        guard waiter == nil else { return c.resume(throwing: EngineError("the connection is being read already")) }
        waiter = c
        if let timeout {
            timer = channel.eventLoop.scheduleTask(in: timeout) { self.resume(.failure(TimedOut())) }
        }
        channel.read()
    }

    private func resume(_ result: Result<Data?, Error>) {
        timer?.cancel()
        timer = nil
        guard let w = waiter else { return }
        waiter = nil
        w.resume(with: result)
    }

    func interrupt() { if waiter != nil { resume(.failure(TimedOut())) } else { interrupted = true } }

    func failHandshake(_ error: Error) {
        guard let h = handshake else { return }
        handshake = nil
        h.fail(error)
    }

    /// A read asked for before the connection was up.
    func channelActive(context: ChannelHandlerContext) {
        if waiter != nil { context.read() }
        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if passing { return context.fireChannelRead(data) }
        let bytes = Data(unwrapInboundIn(data).readableBytesView)
        guard !bytes.isEmpty else { return }
        received = true
        onRead?(bytes)
        if waiter != nil { resume(.success(bytes)) } else { queue.append(bytes) }
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        if passing { return context.fireChannelReadComplete() }
        // Somebody still waits: what was read was not enough for a TLS record, or part of a handshake.
        // Or somebody holds a message and watches for the end.
        if waiter != nil || handshake != nil || isWatched { context.read() }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case TLSUserEvent.handshakeCompleted(let negotiated) = event {
            let h = handshake
            handshake = nil
            received = false
            h?.succeed(negotiated)
        } else if case ChannelEvent.inputClosed = event {
            finish()
            // HTTP/2 does not know this event, and would take the connection for a live one for good.
            if passing { return context.close(promise: nil) }
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if passing { return context.fireErrorCaught(error) }
        if handshake != nil {
            failHandshake(error)
        } else if case NIOSSLError.uncleanShutdown = error {
            // Common: the peer closed TCP without a TLS goodbye. The protocol above knows whether it was complete.
        } else {
            failure = error
            resume(.failure(error))
        }
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        inactive = true
        failHandshake(EngineError("closed during the TLS handshake"))
        finish()
        context.fireChannelInactive()
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil
        finish()
    }

    private func finish() {
        ended = true
        resume(.success(nil))
        let calls = endSeen.withLock { s in defer { s = (true, [:]) }; return s.calls.values }
        calls.forEach { $0() }
    }
}

/// Reads lines and counted bytes off a `ByteStream`.
/// Used by one task at a time.
final class StreamReader: @unchecked Sendable {
    let stream: ByteStream
    private var buffer = Data()
    init(_ stream: ByteStream) { self.stream = stream }

    var buffered: Int { buffer.count }

    /// Up to and including `delimiter`; nil at a clean end. Throws when over `limit` or cut short.
    func readUntil(_ delimiter: Data, limit: Int) async throws -> Data? {
        var searched = 0
        while true {
            let from = buffer.index(buffer.startIndex, offsetBy: max(0, searched - delimiter.count))
            if let r = buffer.range(of: delimiter, in: from..<buffer.endIndex) {
                let out = Data(buffer[buffer.startIndex..<r.upperBound])
                buffer = Data(buffer[r.upperBound...])
                return out
            }
            searched = buffer.count
            guard buffer.count <= limit else { throw EngineError("line or header over \(limit) bytes") }
            guard let more = try await stream.read() else {
                if buffer.isEmpty { return nil }
                throw EngineError("connection closed in the middle of a message")
            }
            buffer.append(more)
        }
    }

    /// The head of an HTTP message with the empty line that ends it, whether lines end with CR LF or, from simple servers, LF alone.
    /// Empty lines before it are left out. Nil at a clean end.
    func readHead(limit: Int) async throws -> Data? {
        var searched = 0
        while true {
            if searched == 0 { buffer = Data(buffer.drop { $0 == 0x0D || $0 == 0x0A }) }
            while let lf = buffer[(buffer.startIndex + searched)...].firstIndex(of: 0x0A) {
                let next = buffer[(lf + 1)...].prefix(2)
                if next.first == 0x0A || next.elementsEqual([0x0D, 0x0A]) {
                    let end = lf + (next.first == 0x0A ? 2 : 3)
                    defer { buffer = Data(buffer[end...]) }
                    return Data(buffer[..<end])
                }
                searched = lf - buffer.startIndex
                if next.isEmpty || next.elementsEqual([0x0D]) { break }
                searched += 1
            }
            guard buffer.count <= limit else { throw EngineError("line or header over \(limit) bytes") }
            guard let more = try await stream.read() else {
                if buffer.isEmpty { return nil }
                throw EngineError("connection closed in the middle of a message")
            }
            buffer.append(more)
        }
    }

    func readLine(limit: Int = 1 << 20) async throws -> Data? { try await readUntil(Data([0x0A]), limit: limit) }

    /// Whatever is there, at most `max`; nil at the end.
    func readSome(max: Int = .max) async throws -> Data? {
        if buffer.isEmpty {
            guard let more = try await stream.read() else { return nil }
            buffer = more
        }
        if buffer.count <= max {
            defer { buffer = Data() }
            return buffer
        }
        let out = Data(buffer.prefix(max))
        buffer = Data(buffer.dropFirst(max))
        return out
    }

    func readExactly(_ count: Int) async throws -> Data {
        while buffer.count < count {
            guard let more = try await stream.read() else { throw EngineError("connection closed in the middle of a message") }
            buffer.append(more)
        }
        let out = Data(buffer.prefix(count))
        buffer = Data(buffer.dropFirst(count))
        return out
    }

    /// Takes what was read ahead, for whoever reads the stream next.
    func takeBuffered() -> Data {
        defer { buffer = Data() }
        return buffer
    }
}
