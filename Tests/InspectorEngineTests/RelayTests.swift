import InspectorCore
@testable import InspectorEngine
import NIOCore
import NIOEmbedded
import NIOHPACK
import NIOHTTP2
import NIOPosix
import NIOSSL
import Security
import XCTest

/// HTTP exchanges that end early, late or in an odd way, between clients and servers that the test controls.
final class RelayTests: XCTestCase {
    // MARK: An HTTP/2 server

    private final class Peers: @unchecked Sendable {
        private let lock = NSLock()
        private var _channels: [ObjectIdentifier: Channel] = [:], _streams = 0, _asked: [String] = []
        var channels: [Channel] { lock.withLock { Array(_channels.values) } }
        var streams: Int { lock.withLock { _streams } }
        func opened(_ c: Channel) { lock.withLock { _channels[ObjectIdentifier(c)] = c } }
        func closed(_ c: Channel) { lock.withLock { _channels[ObjectIdentifier(c)] = nil } }
        /// The paths of all requests so far.
        var asked: [String] { lock.withLock { _asked } }
        func ask(_ path: String) { lock.withLock { _asked.append(path) } }
        func stream(_ n: Int) { lock.withLock { _streams += n } }
        /// Bytes of bodies: what came with the last request, and what could be sent of `/much`.
        private var _got = 0, _sent = 0
        var got: Int { get { lock.withLock { _got } } set { lock.withLock { _got = newValue } } }
        var sent: Int { lock.withLock { _sent } }
        func send(_ n: Int) { lock.withLock { _sent += n } }
    }
    private final class Connection: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        let peers: Peers
        init(_ p: Peers) { peers = p }
        func channelActive(context: ChannelHandlerContext) { peers.opened(context.channel); context.fireChannelActive() }
        func channelInactive(context: ChannelHandlerContext) { peers.closed(context.channel); context.fireChannelInactive() }
    }
    private final class App: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = HTTP2Frame.FramePayload
        typealias OutboundOut = HTTP2Frame.FramePayload
        let peers: Peers
        var path = "", isOpen = false, got = 0
        init(_ p: Peers) { peers = p }
        private func head(_ c: ChannelHandlerContext, _ more: [(String, String)] = []) {
            c.writeAndFlush(wrapOutboundOut(.headers(.init(headers: HPACKHeaders([(":status", "200")] + more)))), promise: nil)
        }
        private func data(_ c: ChannelHandlerContext, _ s: String, end: Bool) {
            c.writeAndFlush(wrapOutboundOut(.data(.init(data: .byteBuffer(ByteBuffer(string: s)), endStream: end))), promise: nil)
        }
        func channelRead(context: ChannelHandlerContext, data d: NIOAny) {
            switch unwrapInboundIn(d) {
            case .headers(let h):
                if !isOpen { isOpen = true; peers.stream(1) }
                path = h.headers.first(name: ":path") ?? ""
                peers.ask(path)
                if path == "/early" {
                    // The answer is complete before the request is.
                    head(context)
                    data(context, "x", end: false)
                    context.writeAndFlush(wrapOutboundOut(.headers(.init(headers: HPACKHeaders([("grpc-status", "7")]), endStream: true))), promise: nil)
                } else if path == "/only-trailers" {
                    head(context)
                    context.writeAndFlush(wrapOutboundOut(.headers(.init(headers: HPACKHeaders([("x-status", "7")]), endStream: true))), promise: nil)
                } else if path == "/ended-by-reset" {
                    head(context, [("content-length", "2")])
                    data(context, "ok", end: false)
                    // At once it would take the bytes with it.
                    context.eventLoop.scheduleTask(in: .milliseconds(100)) { context.writeAndFlush(self.wrapOutboundOut(.rstStream(.noError)), promise: nil) }
                } else if path == "/bad" {
                    head(context, [("content-length", "9")])
                    data(context, "ok", end: true)
                } else if path == "/talk" {
                    head(context, [("content-type", "application/grpc")])
                } else if path == "/long" {
                    head(context, [("x-long", h.headers.first(name: "x-long") ?? ""), ("x-cookies", String(h.headers["cookie"].count))])
                    data(context, "ok", end: true)
                } else if path == "/answer-first" {
                    head(context)
                    data(context, "ok", end: true)
                } else if path.hasPrefix("/much/") {
                    head(context)
                    let n = Int(path.dropFirst(6))!
                    for i in 0..<n {
                        context.writeAndFlush(wrapOutboundOut(.data(.init(data: .byteBuffer(ByteBuffer(repeating: 1, count: 16_384)), endStream: i == n - 1)))).whenSuccess { [peers] in peers.send(16_384) }
                    }
                } else if path == "/refused", peers.asked.filter({ $0 == path }).count == 1 {
                    context.writeAndFlush(wrapOutboundOut(.rstStream(.refusedStream)), promise: nil)
                } else if path == "/dropped", peers.asked.filter({ $0 == path }).count == 1 {
                    context.channel.parent?.writeAndFlush(HTTP2Frame(streamID: .rootStream, payload: .goAway(lastStreamID: 1, errorCode: .noError, opaqueData: nil)), promise: nil)
                } else if h.endStream { answer(context) }
            case .data(let d):
                if case .byteBuffer(let b) = d.data { got += b.readableBytes; peers.got = got }
                if path == "/answer-first" { return }
                if path == "/late-refusal" { if got > 1_500_000, isOpen { context.writeAndFlush(wrapOutboundOut(.rstStream(.refusedStream)), promise: nil) }; return }
                // Answers each piece at once: a call where both sides talk.
                if path == "/talk", case .byteBuffer(let b) = d.data { data(context, "<" + String(buffer: b) + ">", end: d.endStream) }
                else if d.endStream { answer(context) }
            default: break
            }
        }
        private func answer(_ c: ChannelHandlerContext) {
            if path == "/slow" { head(c); return data(c, "first", end: false) }
            head(c, [("content-length", "2")])
            data(c, "ok", end: true)
        }
        func errorCaught(context: ChannelHandlerContext, error: Error) { context.close(promise: nil) }
        func channelInactive(context: ChannelHandlerContext) { if isOpen { peers.stream(-1) } }
    }

    // MARK: Around the tests

    private let group = MultiThreadedEventLoopGroup(numberOfThreads: 1), peers = Peers(), plain = Process()
    private var engine: Engine!, store: SessionStore!, home: URL!, plainPort = 0

    override func setUp() async throws {
        home = FileManager.default.temporaryDirectory.appendingPathComponent("relay-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        setenv("INSPECTOR_HOME", home.path, 1)
        let pipe = Pipe()
        plain.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        plain.arguments = [Bundle.module.resourceURL!.appendingPathComponent("Fixtures/plain.py").path]
        plain.standardOutput = pipe
        try plain.run()
        plainPort = try XCTUnwrap(Int(String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)))

        let root = try CertificateFactory.makeRoot(commonName: "Test"), key = try CertificateFactory.makeKey()
        let leaf = try CertificateFactory.makeLeaf(host: "h2.test", publicKey: SecKeyCopyPublicKey(key)!, caCertificate: root.certificate, caKey: root.privateKey)
        var tls = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(try NIOSSLCertificate(bytes: [UInt8](SecCertificateCopyData(leaf) as Data), format: .der))],
            privateKey: .privateKey(try NIOSSLPrivateKey(bytes: [UInt8](CertificateFactory.pem(privateKey: key).utf8), format: .pem)))
        tls.applicationProtocols = ["h2"]
        let context = try NIOSSLContext(configuration: tls), peers = self.peers
        let http2 = try await ServerBootstrap(group: group).childChannelInitializer { ch in
            ch.eventLoop.makeCompletedFuture { try ch.pipeline.syncOperations.addHandlers([Connection(peers), NIOSSLServerHandler(context: context)]) }
                .flatMapThrowing {
                    // It may send what it should not.
                    var c = HTTP2Headers.configuration
                    (c.headerBlockValidation, c.contentLengthValidation) = (.disabled, .disabled)
                    let http2 = NIOHTTP2Handler(mode: .server, eventLoop: ch.eventLoop, connectionConfiguration: c, streamConfiguration: HTTP2Headers.streams) { $0.pipeline.addHandler(App(peers)) }
                    try ch.pipeline.syncOperations.addHandlers([HTTP2Wire(isServer: true), http2])
                }
        }.bind(host: "127.0.0.1", port: 0).get()

        engine = try Engine()
        store = try SessionStore.new(profile: Profile(name: "T"))
        engine.recorder.store = store
        engine.upstream.addresses = ["web.test:80": ("127.0.0.1", plainPort), "h2.test:443": ("127.0.0.1", try XCTUnwrap(http2.localAddress?.port))]
        try await start { _ in }
    }
    override func tearDown() async throws {
        plain.terminate()
        await engine.stop()
        engine.recorder.flush()
        store.close()
        try await group.shutdownGracefully()
        try? FileManager.default.removeItem(at: home)
    }

    private func start(_ rules: [RuleAction] = [], side: Side = .request, _ change: (inout Profile) -> Void = { _ in }) async throws {
        var p = Profile(name: "T")
        p.scope.mode = .all
        p.ingress.proxyPort = 0
        p.tls.insecureUpstreamHosts = ["*.test"]
        if !rules.isEmpty { p.rules = [Rule(name: "r", side: side, actions: rules)] }
        change(&p)
        try await engine.apply(p)
        engine.chain.enabled = !rules.isEmpty
        if !engine.isRunning { try await engine.start() }
    }
    private func recorded() throws -> [Exchange] {
        engine.recorder.flush()
        return try store.exchanges().sorted { $0.startedAt < $1.startedAt }
    }
    /// Waits for something that happens by itself soon.
    private func eventually(_ what: String, file: StaticString = #filePath, line: UInt = #line, _ check: () async throws -> Bool) async rethrows {
        for _ in 0..<200 {
            if try await check() { return }
            try? await Task.sleep(for: .milliseconds(50))
        }
        XCTFail(what, file: file, line: line)
    }
    private func within<T: Sendable>(_ seconds: Int, _ work: @escaping @Sendable () async throws -> T) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { g in
            g.addTask { try await work() }
            g.addTask { try await Task.sleep(for: .seconds(seconds)); throw EngineError("still waiting after \(seconds) s") }
            defer { g.cancelAll() }
            return try await g.next()!
        }
    }

    // MARK: Clients

    private func connect() async throws -> ByteStream { try await engine.upstream.connect(host: "127.0.0.1", port: engine.port, conditions: nil) }

    /// What arrives until it ends with `end`, or nothing more does.
    private func read(_ s: ByteStream, until end: String) async -> Data {
        var out = Data()
        while !out.suffix(end.utf8.count).elementsEqual(end.utf8), let d = try? await s.read(timeout: .seconds(8)) { out += d }
        return out
    }
    private func request(_ s: ByteStream, _ method: String, _ url: String, body: String = "", until end: String) async throws -> String {
        try await s.write("\(method) \(url) HTTP/1.1\r\nHost: web.test\r\n" + (body.isEmpty ? "" : "Content-Length: \(body.utf8.count)\r\n") + "\r\n" + body)
        return String(decoding: await read(s, until: end), as: UTF8.self)
    }
    private func connectHTTP2() async throws -> HTTP2Connection {
        let s = try await connect()
        try await s.write("CONNECT h2.test:443 HTTP/1.1\r\n\r\n")
        _ = try await s.read()
        _ = try await engine.upstream.startTLS(s, host: "h2.test", protocols: ["h2"], insecure: true)
        return try await HTTP2Connection.start(on: s)
    }
    private func send(_ c: HTTP2Connection, _ path: String, method: String = "GET", body: String? = nil) async throws -> (exchange: ServerExchange, head: ResponseHead, body: BodySource) {
        try await within(10) {
            let x = try await c.exchange()
            try await x.send(RequestHead(method: method, target: path, headers: []), scheme: "https", authority: "h2.test", length: body?.utf8.count, hasBody: body != nil)
            if let body { try await x.body(Data(body.utf8)); try await x.end(trailers: []) }
            let (h, b) = try await x.response { _ in }
            return (x, h, b)
        }
    }
    private func text(_ b: BodySource) async throws -> String {
        try await within(10) {
            var d = Data()
            while let p = try await b.next() { d += p }
            return String(decoding: d, as: UTF8.self)
        }
    }

    // MARK: Connections that end

    func testNothingAddsLinesToAMessage() {
        let out = HTTP1.serialize("GET /a\r\nX: 1 HTTP/1.1", [Header("A\n", "b\r\nC: d")])
        XCTAssertEqual(String(decoding: out, as: UTF8.self), "GET /aX: 1 HTTP/1.1\r\nA: bC: d\r\n\r\n")
    }

    func testAnHTTP2ServerThatHungUpIsNotAskedAgain() async throws {
        let c = try await connectHTTP2()
        let first = try await text(send(c, "/one").body)
        XCTAssertEqual(first, "ok")
        peers.channels.forEach { $0.close(promise: nil) }
        await eventually("our side is closed too") { peers.channels.isEmpty }
        let second = try await text(send(c, "/two").body)
        XCTAssertEqual(second, "ok")
        c.stream.close()
        await eventually("the connection to the server goes with the client") { peers.channels.isEmpty }
    }

    func testAServerThatSaidFarewellFinishesButGetsNothingNew() async throws {
        let c = try await connectHTTP2()
        let slow = try await send(c, "/slow"), piece = try await slow.body.next()
        XCTAssertEqual(piece, Data("first".utf8))
        let old = try XCTUnwrap(peers.channels.first)
        try await old.writeAndFlush(HTTP2Frame(streamID: .rootStream, payload: .goAway(lastStreamID: 1, errorCode: .noError, opaqueData: nil))).get()
        try await Task.sleep(for: .milliseconds(300))
        let next = try await send(c, "/two"), answer = try await text(next.body)
        XCTAssertEqual(next.head.status, 200)
        XCTAssertEqual(answer, "ok")
        XCTAssertTrue(old.isActive, "the running answer goes on")
        c.stream.close()
        await eventually("both connections are closed") { peers.channels.isEmpty }
    }

    func testCancelledStreamsEndAtTheServer() async throws {
        let c = try await connectHTTP2()
        for _ in 0..<5 {
            let x = try await send(c, "/slow")
            _ = try await x.body.next()
            x.exchange.cancel()
        }
        await eventually("no stream is left") { peers.streams == 0 }
        c.stream.close()
    }

    func testAnAbortedDownloadEndsAtTheServer() async throws {
        let s = try await connect()
        try await s.write("GET http://web.test/endless HTTP/1.1\r\nHost: web.test\r\n\r\n")
        _ = try await s.read()
        s.close()
        try await eventually("the server stops sending") {
            let t = try await connect()
            defer { t.close() }
            return try await request(t, "GET", "http://web.test/state", until: "}").contains(#""open": 0"#)
        }
    }

    // MARK: One stream among many

    /// Runs `work` beside a stream that is open all the time, which must go on, on the connection it has.
    private func besideAnother(_ work: (HTTP2Connection) async throws -> Void) async throws {
        let c = try await connectHTTP2(), slow = try await send(c, "/slow"), first = try await slow.body.next()
        XCTAssertEqual(first, Data("first".utf8))
        let server = try XCTUnwrap(peers.channels.first)
        try await work(c)
        let next = try await text(send(c, "/next").body)
        XCTAssertEqual(next, "ok")
        XCTAssertTrue(server.isActive && c.stream.isOpen, "the connections go on")
        XCTAssertFalse(slow.body.ended)
        c.stream.close()
    }

    func testABadAnswerEndsOnlyItsStream() async throws {
        try await besideAnother { c in
            let bad = try await send(c, "/bad")
            do { _ = try await text(bad.body); XCTFail("it is not complete") } catch {}
        }
    }

    func testManyPingsAndCancelledStreams() async throws {
        func ping(_ c: Channel) async throws { for _ in 0..<300 { try await c.writeAndFlush(HTTP2Frame(streamID: .rootStream, payload: .ping(HTTP2PingData(withInteger: 1), ack: false))).get() } }
        try await besideAnother { c in
            try await ping(c.stream.channel)
            try await ping(try XCTUnwrap(peers.channels.first))
            for _ in 0..<250 {
                let x = try await c.exchange()
                try await x.send(RequestHead(method: "GET", target: "/slow", headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: false)
                x.cancel()
            }
            await eventually("the others have ended") { peers.streams == 1 }
            XCTAssertEqual(peers.channels.count, 1, "a request given up before it was sent costs no connection")
        }
    }

    func testHeadersLongerThanAFrame() async throws {
        for length in [40_000, 200_000] { try await besideAnother { c in
            let long = (0..<length).map { _ in String(UnicodeScalar(UInt8.random(in: 35...126))) }.joined(), cookies = (0..<30).map { "c\($0)=" + long.prefix(1000).filter { $0 != ";" } }
            let x = try await c.exchange()
            try await x.send(RequestHead(method: "GET", target: "/long", headers: [Header("x-long", long), Header("cookie", cookies.joined(separator: "; "))]), scheme: "https", authority: "h2.test", length: nil, hasBody: false)
            let answer = try await within(10) { try await x.response { _ in } }.0
            XCTAssertEqual(answer.headers.first("x-long"), long)
            XCTAssertEqual(answer.headers.first("x-cookies"), "30", "one by one: servers limit the length of a field")
        } }
    }

    func testTheBeginningOfAConnectionInAnyPieces() throws {
        func frame(_ type: UInt8, _ flags: UInt8, _ body: [UInt8]) -> [UInt8] { [0, 0, UInt8(body.count), type, flags, 0, 0, 0, 0] + body }
        let preface = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8), ping = frame(6, 0, [4, 1, 0, 0, 0, 4, 1, 0]), table: [UInt8] = [0, 1, 0, 0, 0, 0], yes = frame(4, 1, [])
        let sent = preface + frame(4, 0, [0, 5, 0, 0, 0x40, 0] + table) + ping + yes + ping
        for step in [1, 7, 40, 1000] {
            let c = EmbeddedChannel(handler: HTTP2Wire(isServer: true))
            var got: [UInt8] = []
            for i in stride(from: 0, to: sent.count, by: step) {
                try c.writeInbound(ByteBuffer(bytes: sent[i..<min(sent.count, i + step)]))
                while let b = try c.readInbound(as: ByteBuffer.self) { got += b.readableBytesView }
            }
            XCTAssertEqual(got, preface + frame(4, 0, table + [0, 5, 0, 0xFF, 0xFF, 0xFF]) + yes + ping + ping, "\(step)")
        }
    }

    /// The client sends it before it has seen what we allow.
    func testALongFirstRequest() async throws {
        let curl = Process(), pipe = Pipe()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.arguments = ["-sSk", "--max-time", "10", "--http2", "-x", "http://127.0.0.1:\(engine.port)", "-H", "X-Long: " + String(repeating: "a", count: 40_000), "https://h2.test/first"]
        curl.standardOutput = pipe
        curl.standardError = pipe
        try curl.run()
        let out = await Task.detached { String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }.value
        XCTAssertEqual(out, "ok")
    }

    /// Nor how many requests it may make at once: none is a mistake that ends the others.
    func testManyRequestsBeforeAnythingIsAllowed() async throws {
        let s = try await connect(), count = 300
        try await s.write("CONNECT h2.test:443 HTTP/1.1\r\n\r\n")
        _ = try await s.read()
        _ = try await engine.upstream.startTLS(s, host: "h2.test", protocols: ["h2"], insecure: true)
        // GET https://h2.test/ in HPACK's own numbers.
        let block: [UInt8] = [0x82, 0x87, 0x84, 0x41, 7] + Array("h2.test".utf8)
        var sent = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8) + [0, 0, 0, 4, 0, 0, 0, 0, 0]
        for i in 0..<count { let id = 2 * i + 1; sent += [0, 0, UInt8(block.count), 1, 5, 0, 0, UInt8(id >> 8), UInt8(id & 0xFF)] + block }
        try await s.write(sent)
        let reader = StreamReader(s)
        let answered = try await within(20) {
            var n = 0
            while n < count {
                let h = [UInt8](try await reader.readExactly(9))
                _ = try await reader.readExactly(Int(h[0]) << 16 | Int(h[1]) << 8 | Int(h[2]))
                if h[3] == 7 { return -1 }
                if h[3] == 1 { n += 1 }
            }
            return n
        }
        XCTAssertEqual(answered, count, "-1: a farewell")
        s.close()
    }

    func testARequestTheServerDidNotTakeIsAskedAgain() async throws {
        let c = try await connectHTTP2()
        for path in ["/one", "/refused", "/dropped"] {
            // Of the connection that takes the farewell, the first stream only.
            let r = try await send(c, path), body = try await text(r.body)
            XCTAssertEqual("\(r.head.status) \(body)", "200 ok", path)
            if path == "/refused" { _ = try await text(send(c, "/two").body) }
        }
        XCTAssertEqual(peers.asked, ["/one", "/refused", "/refused", "/two", "/dropped", "/dropped"])
        c.stream.close()
    }

    func testAnAnswerEndedByAResetWithoutAnError() async throws {
        let c = try await connectHTTP2(), body = try? await text(send(c, "/ended-by-reset").body)
        XCTAssertEqual(body, "ok")
        try await eventually("it is recorded") { try recorded().first?.isFinished == true }
        XCTAssertNil(try recorded().first?.error)
        c.stream.close()
    }

    /// Only so much is on the way at once: with too little of it each round trip counts.
    func testADistantServerIsNotSlow() async throws {
        try await start { ($0.conditions.enabled, $0.conditions.latencyMS) = (true, 100) }
        engine.chain.enabled = true
        let c = try await connectHTTP2(), start = ContinuousClock.now, count = try await text(send(c, "/much/384").body).utf8.count
        XCTAssertEqual(count, 384 * 16_384)
        XCTAssertLessThan(start.duration(to: .now), .seconds(4))
        c.stream.close()
    }

    func testAClientThatDoesNotReadHoldsTheServerBack() async throws {
        let c = try await connectHTTP2(), x = try await send(c, "/much/4096")
        try await Task.sleep(for: .seconds(2))
        let sent = peers.sent
        try await Task.sleep(for: .seconds(1))
        XCTAssertEqual(peers.sent, sent, "nothing more comes")
        XCTAssertLessThan(sent, 24 << 20, "of 64 MB")
        // The others go on, and so does this one when it is read.
        let other = try await text(send(c, "/one").body), whole = try await text(x.body).utf8.count
        XCTAssertEqual(other, "ok")
        XCTAssertEqual(whole, 4096 * 16_384)
        c.stream.close()
    }

    func testABodyTheServerDidNotTakeIsSentAgain() async throws {
        for path in ["/refused", "/dropped"] {
            let c = try await connectHTTP2()
            // Of the connection that takes the farewell, the first stream only.
            _ = try await text(send(c, "/one").body)
            let before = peers.asked.count, x = try await c.exchange()
            // The second half comes when the request is on its way for the second time.
            try await x.send(RequestHead(method: "POST", target: path, headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: true)
            try await x.body(Data(repeating: 1, count: 30_000))
            await eventually("it is asked again") { peers.asked.count == before + 2 }
            try await x.body(Data(repeating: 2, count: 30_000))
            try await x.end(trailers: [])
            let r = try await within(10) { try await x.response { _ in } }.0
            XCTAssertEqual(r.status, 200, path)
            XCTAssertEqual(peers.got, 60_000)
            try await eventually("it is recorded") { try recorded().contains { $0.target == path && $0.request.bodySize == 60_000 } }
            c.stream.close()
        }
    }

    /// More than is kept.
    func testALongBodyTheServerDidNotTakeIsNotSentAgain() async throws {
        let c = try await connectHTTP2(), x = try await c.exchange()
        try await x.send(RequestHead(method: "POST", target: "/late-refusal", headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: true)
        for _ in 0..<20 { try? await x.body(Data(repeating: 1, count: 100_000)) }
        let r = try await within(10) { try await x.response { _ in } }.0
        XCTAssertEqual(r.status, 502)
        XCTAssertEqual(peers.asked, ["/late-refusal"])
        c.stream.close()
    }

    func testManyRequestsAfterAFarewellShareOneConnection() async throws {
        let c = try await connectHTTP2()
        _ = try await text(send(c, "/one").body)
        try await XCTUnwrap(peers.channels.first).writeAndFlush(HTTP2Frame(streamID: .rootStream, payload: .goAway(lastStreamID: 1, errorCode: .noError, opaqueData: nil))).get()
        try await Task.sleep(for: .milliseconds(300))
        try await withThrowingTaskGroup(of: Int.self) { g in
            for i in 0..<20 { g.addTask {
                let x = try await c.exchange()
                try await x.send(RequestHead(method: "GET", target: "/n\(i)", headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: false)
                return try await x.response { _ in }.0.status
            } }
            for try await status in g { XCTAssertEqual(status, 200) }
        }
        XCTAssertLessThanOrEqual(peers.channels.count, 2)
        c.stream.close()
        await eventually("all are closed") { peers.channels.isEmpty }
    }

    func testAConnectionThatComesAfterTheClientLeftIsClosed() async throws {
        let mayGoOn = Guarded(false), isDialing = Guarded(false), engine = self.engine!, place = try XCTUnwrap(engine.upstream.addresses["h2.test:443"])
        let pool = ServerPool { _, _, _, _ in
            let s = try await engine.upstream.connect(host: place.host, port: place.port, conditions: nil), name = try await engine.upstream.startTLS(s, host: "h2.test", protocols: ["h2"], insecure: true)
            isDialing.value = true
            while !mayGoOn.value { try await Task.sleep(for: .milliseconds(20)) }
            return (s, name)
        }
        let late = Task { try await pool.acquire(scheme: "https", host: "h2.test", port: 443) }
        await eventually("it is on its way") { isDialing.value }
        pool.close()
        mayGoOn.value = true
        let result = await late.result
        XCTAssertThrowsError(try result.get())
        await eventually("nothing stays open") { peers.channels.isEmpty }
    }

    /// Of several requests at once only one may have a connection that serves them one by one.
    func testRequestsAtOnceToAServerOfHTTP1() async throws {
        let engine = self.engine!, port = plainPort, dialed = Guarded(0)
        let pool = ServerPool { _, _, _, _ in
            dialed.withLock { $0 += 1 }
            try await Task.sleep(for: .milliseconds(100))
            return (try await engine.upstream.connect(host: "127.0.0.1", port: port, conditions: nil), "http/1.1")
        }
        let servers = try await withThrowingTaskGroup(of: ObjectIdentifier.self) { g in
            for _ in 0..<5 { g.addTask { let server = try await pool.acquire(scheme: "https", host: "web.test", port: 443); return ObjectIdentifier(try XCTUnwrap(server as? HTTP1Server).stream) } }
            return try await g.reduce(into: Set()) { $0.insert($1) }
        }
        XCTAssertEqual(dialed.value, 5)
        XCTAssertEqual(servers.count, 5)
        pool.close()
    }

    // MARK: Answers that come before the end of the request

    /// `late` bytes of the body have reached the server.
    private func late() async throws -> Int {
        let state = try await seen(), n = try XCTUnwrap(state.range(of: #"(?<="late": )\d+"#, options: .regularExpression))
        return Int(state[n])!
    }

    func testAServerThatAnswersFirstGetsTheWholeBody() async throws {
        let s = try await connect(), piece = Data(repeating: 120, count: 50_000)
        for expects in [false, true] {
            // With "Connection: close" a client that was told to go on would stop.
            try await s.write("POST http://web.test/answer-first HTTP/1.1\r\nHost: web.test\r\nContent-Length: 400000\r\n\(expects ? "Expect: 100-continue\r\n" : "")\r\n")
            let r = String(decoding: await read(s, until: "ok"), as: UTF8.self)
            XCTAssertTrue(r.hasPrefix("HTTP/1.1 \(expects ? 100 : 200)") && r.contains(" 200 ") && !r.contains("close"), r)
            for _ in 0..<8 { try await s.write(piece); try await Task.sleep(for: .milliseconds(100)) }
            try await s.write("GET http://web.test/next HTTP/1.1\r\nHost: web.test\r\n\r\n")
            let next = String(decoding: await read(s, until: "GET /next"), as: UTF8.self)
            XCTAssertTrue(next.hasSuffix("GET /next"), next)
            try await eventually("all of it is there") { try await late() == 400_000 }
        }
        s.close()
        try await eventually("both are recorded whole") { try recorded().filter { $0.target == "/answer-first" && $0.request.bodySize == 400_000 }.count == 2 }
        // Over HTTP/2.
        let c = try await connectHTTP2(), x = try await c.exchange()
        try await x.send(RequestHead(method: "POST", target: "/answer-first", headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: true)
        let answer = try await text(within(10) { try await x.response { _ in } }.1)
        XCTAssertEqual(answer, "ok")
        for _ in 0..<8 { try await x.body(piece); try await Task.sleep(for: .milliseconds(100)) }
        try await x.end(trailers: [])
        await eventually("all of it is there") { peers.got == 400_000 }
        c.stream.close()
    }

    func testNobodyWaitsForTheRestForGood() async throws {
        // The server reads no more: the client still gets rid of its body.
        let s = try await connect(), url = saying("HTTP/1.1 413 No\r\nContent-Length: 2\r\n\r\nno", now: true)
        let refused = try await request(s, "POST", url, body: String(repeating: "x", count: 8_000_000), until: "no")
        XCTAssertTrue(refused.hasPrefix("HTTP/1.1 413"), refused)
        let next = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        XCTAssertTrue(next.hasPrefix("HTTP/1.1 200"), next)
        s.close()
        // The client leaves, or stays and sends no more.
        for leaves in [true, false] {
            let t = try await connect()
            defer { t.close() }
            try await t.write("POST http://web.test/answer-first HTTP/1.1\r\nHost: web.test\r\nContent-Length: 400000\r\n\r\nabc")
            _ = await read(t, until: "ok")
            if leaves { t.close() }
            try await eventually("it is over") { try recorded().filter { $0.target == "/answer-first" }.count == (leaves ? 1 : 2) }
        }
    }

    func testAClientThatGivesUpBeforeTheAnswerIsGoneForTheServer() async throws {
        LastWord.patience.withLock { $0 = .milliseconds(100) }
        defer { LastWord.patience.withLock { $0 = .seconds(60) } }
        let s = try await connect()
        // On a connection used before, too: nothing may be asked again.
        _ = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        try await s.write("GET http://web.test/waits HTTP/1.1\r\nHost: web.test\r\n\r\n")
        try await eventually("the server has it") { try await seen().contains(#""open": 1"#) }
        s.close()
        try await eventually("the server knows") { try await seen().contains(#""open": 0"#) }
        try await eventually("it is recorded") { try recorded().contains { $0.target == "/waits" && $0.error == "the client hung up before the answer" } }
        XCTAssertEqual(try recorded().filter { $0.target == "/waits" }.count, 1)
    }

    func testAClientThatEndedItsSideGetsItsAnswer() async throws {
        let s = try await connect()
        try await s.write("GET \(saying("", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nla", "te")) HTTP/1.1\r\nHost: web.test\r\n\r\n")
        await s.finish()
        let r = String(decoding: await read(s, until: "late"), as: UTF8.self)
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 200") && r.hasSuffix("late"), r)
        s.close()
    }

    // MARK: Apps with a proxy of their own

    private func throughAppsProxy(_ target: String) async throws -> ByteStream {
        engine.upstream.addresses["proxy.test:3128"] = ("127.0.0.1", plainPort)
        let s = try await socks(Data([3, 10]) + Data("proxy.test".utf8) + Data([12, 56]))
        let who = try await request(s, "CONNECT", target, until: "\r\n\r\n")
        XCTAssertTrue(who.hasPrefix("HTTP/1.1 407"), who)
        try await s.write("CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\nProxy-Authorization: Basic eDp5\r\n\r\n")
        let yes = String(decoding: await read(s, until: "\r\n\r\n"), as: UTF8.self)
        XCTAssertEqual(yes, "HTTP/1.1 200 Yes\r\n\r\n")
        return s
    }

    func testATunnelThroughTheAppsOwnProxyIsRead() async throws {
        let port = try XCTUnwrap(engine.upstream.addresses["h2.test:443"]).port, s = try await throughAppsProxy("h2.test:\(port)")
        let name = try await engine.upstream.startTLS(s, host: "h2.test", protocols: ["h2"], insecure: true), c = try await HTTP2Connection.start(on: s)
        XCTAssertEqual(name, "h2")
        let answer = try await text(send(c, "/inside").body)
        XCTAssertEqual(answer, "ok")
        c.stream.close()
        try await eventually("all are recorded") { try recorded().count == 3 }
        XCTAssertEqual(try recorded().map { "\($0.method) \($0.status ?? 0) \($0.host) \($0.target)" },
                       ["CONNECT 407 proxy.test h2.test:\(port)", "CONNECT 200 proxy.test h2.test:\(port)", "GET 200 h2.test /inside"])
        XCTAssertEqual(try recorded().last?.interception, .decrypted)
        await eventually("nothing stays open") { peers.channels.isEmpty }
    }

    /// The server ends the connection after each answer: the next one must go through the proxy again.
    func testMoreConnectionsGoThroughTheAppsOwnProxy() async throws {
        let target = "web.test:\(plainPort)", s = try await throughAppsProxy(target)
        for _ in 0..<2 {
            let r = try await request(s, "GET", "/silent", until: "ok")
            XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
            try await Task.sleep(for: .milliseconds(300))
        }
        s.close()
        let state = try await seen()
        XCTAssertEqual(state.components(separatedBy: target).count - 1, 2, state)
    }

    func testAnExcludedHostStaysUnreadInATunnel() async throws {
        try await start { $0.scope.excludeHosts = ["h2.test"] }
        let port = try XCTUnwrap(engine.upstream.addresses["h2.test:443"]).port, s = try await throughAppsProxy("h2.test:\(port)"), shown = Guarded<[UInt8]>([])
        _ = try await s.startTLSClient(NIOSSLContext(configuration: .makeClientConfiguration()), host: "h2.test") { certificates, promise in
            shown.value = (try? certificates.first?.toDERBytes()) ?? []
            promise.succeed(.certificateVerified)
        }
        let certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, Data(shown.value) as CFData))
        XCTAssertEqual((SecCertificateCopyNormalizedIssuerSequence(certificate) as Data?).map { String(decoding: $0, as: UTF8.self).lowercased().contains("inspector ca") }, false, "the server's own")
        s.close()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(try recorded().map(\.method), ["CONNECT", "CONNECT"])
    }

    // MARK: Connections that turn to something else

    /// Over HTTP/2 the server would never see the wish.
    func testAnUpgradeGoesOverHTTP1() async throws {
        let pool = ServerPool(forUpgrade: { _, _, _, _ in throw EngineError("only HTTP/1.1") }) { _, _, _, _ in throw EngineError("HTTP/2 too") }
        let relay = HTTPExchangeRelay(context: ConnectionContext(source: TrafficSource(name: "x")), pool: pool, chain: InterceptorChain(), recorder: engine.recorder, bodyLimit: 1 << 20)
        for headers in [[Header("Upgrade", "websocket")], []] {
            _ = try await relay.run(RequestHead(method: "GET", target: "/", headers: headers), scheme: "https", host: "web.test", port: 443,
                                    body: DataBody(), length: 0, hasBody: false, proto: .http1, responder: CollectingResponder())
        }
        XCTAssertEqual(try recorded().map(\.error), ["only HTTP/1.1", "HTTP/2 too"])
    }

    func testAPlainConnectionStaysReadable() async throws {
        let s = try await connect()
        defer { s.close() }
        try await s.write("GET http://web.test/asked HTTP/1.1\r\nHost: web.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n")
        let r = String(decoding: await read(s, until: "\r\n!"), as: UTF8.self)
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
        XCTAssertFalse(r.lowercased().contains("h2c") || r.lowercased().contains("http2-settings"), r)
    }

    func testAnUpgradeThatIsNoWebSocket() async throws {
        let s = try await connect()
        try await s.write("POST http://web.test/tcp HTTP/1.1\r\nHost: web.test\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n")
        _ = await read(s, until: "\r\n\r\n")
        try await s.write("hello")
        // What the server sends after the client's last word belongs to the answer.
        await s.finish()
        let got = String(decoding: await read(s, until: "hello bye"), as: UTF8.self)
        XCTAssertEqual(got, "hello bye")
        s.close()
        try await eventually("it is recorded") { try recorded().first?.isFinished == true }
        let e = try XCTUnwrap(recorded().first)
        XCTAssertEqual(store.frames(e.id).map { "\($0.kind) \(String(decoding: $0.data, as: UTF8.self))" }.joined(separator: "|"), "text hello|text hello bye")
        XCTAssertEqual(e.note, "2 message(s) of “tcp”")
    }

    // MARK: Clients that leave while their message is held

    private func hold(_ side: Side) async throws {
        try await start { $0.breakpoints = [Breakpoint(name: "b", filter: .condition(FilterCondition(.path, .hasPrefix, "/held")), onRequest: side == .request, onResponse: side == .response)] }
        engine.chain.enabled = true
    }
    private func isHeld() async { await eventually("the message is held") { engine.breakpoints.paused.count == 1 } }
    private func isDropped() async { await eventually("the message is not held any more") { engine.breakpoints.paused.isEmpty } }
    /// What the server was asked for so far.
    private func seen() async throws -> String {
        let s = try await connect()
        defer { s.close() }
        return try await request(s, "GET", "http://web.test/state", until: "}")
    }

    func testAHeldRequestIsDroppedWhenItsClientLeaves() async throws {
        try await hold(.request)
        for reset in [false, true] {
            let s = try await connect()
            try await s.write("POST http://web.test/held HTTP/1.1\r\nHost: web.test\r\nContent-Length: 4\r\n\r\nbody")
            await isHeld()
            if reset { s.reset() } else { s.close() }
            await isDropped()
        }
        try await eventually("both are recorded") { try recorded().filter { $0.target == "/held" && $0.isFinished }.count == 2 }
        for e in try recorded() where e.target == "/held" {
            XCTAssertEqual(e.note, "Not sent: the client hung up while the request was held")
            XCTAssertNil(e.status)
        }
        let state = try await seen()
        XCTAssertFalse(state.contains("/held"), state)
    }

    func testAMessageBeingEditedOutlastsTheTimeLimit() async throws {
        try await hold(.request)
        engine.breakpoints.timeout = 1
        let s = try await connect()
        defer { s.close() }
        try await s.write("GET http://web.test/held HTTP/1.1\r\nHost: web.test\r\n\r\n")
        await isHeld()
        let id = try XCTUnwrap(engine.breakpoints.paused.first?.id)
        engine.breakpoints.keep(id)
        try await Task.sleep(for: .seconds(2.5))
        XCTAssertEqual(engine.breakpoints.paused.first?.isKept, true)
        engine.breakpoints.giveTime(id)
        let answer = String(decoding: await read(s, until: "GET /held"), as: UTF8.self)
        XCTAssertTrue(answer.hasPrefix("HTTP/1.1 200"), "it goes on by itself again")
    }

    func testAPlainWordStopsARequestThatHasItInItsBody() async throws {
        try await start { $0.breakpoints = [Breakpoint(name: "b", filter: FilterQuery.parse("host:web.test ya@ili.net"))] }
        engine.chain.enabled = true
        let s = try await connect()
        defer { s.close() }
        let other = try await request(s, "POST", "http://web.test/one", body: "from yo@ili.net", until: "yo@ili.net")
        XCTAssertTrue(other.hasPrefix("HTTP/1.1 200"), other)
        try await s.write("POST http://web.test/two HTTP/1.1\r\nHost: web.test\r\nContent-Length: 15\r\n\r\nfrom ya@ili.net")
        await isHeld()
        XCTAssertEqual(engine.breakpoints.paused.first?.request?.target, "/two")
        engine.breakpoints.resumeAll()
        let answer = String(decoding: await read(s, until: "ya@ili.net"), as: UTF8.self)
        XCTAssertTrue(answer.hasPrefix("HTTP/1.1 200"), answer)
    }

    func testAHeldHTTP2RequestIsDroppedWithItsStreamOnly() async throws {
        try await hold(.request)
        let c = try await connectHTTP2(), x = try await c.exchange()
        try await x.send(RequestHead(method: "GET", target: "/held", headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: false)
        await isHeld()
        x.cancel()
        await isDropped()
        let other = try await text(send(c, "/other").body)
        XCTAssertEqual(other, "ok")
        XCTAssertEqual(peers.asked, ["/other"])
        c.stream.close()
    }

    func testAHeldResponseIsDroppedWhenItsClientLeaves() async throws {
        try await hold(.response)
        let s = try await connect()
        try await s.write("GET http://web.test/held HTTP/1.1\r\nHost: web.test\r\n\r\n")
        await isHeld()
        s.close()
        await isDropped()
        try await eventually("it is recorded") { try recorded().contains { $0.note == "The client hung up while the response was held" && $0.isFinished } }
    }

    func testAClientThatStaysGetsItsAnswersAfterHolds() async throws {
        try await hold(.request)
        let s = try await connect()
        defer { s.close() }
        for n in 1...2 {
            try await s.write("GET http://web.test/held\(n) HTTP/1.1\r\nHost: web.test\r\n\r\n")
            await isHeld()
            engine.breakpoints.resumeAll()
            let answer = String(decoding: await read(s, until: "GET /held\(n)"), as: UTF8.self)
            XCTAssertTrue(answer.hasPrefix("HTTP/1.1 200"), answer)
        }
    }

    func testAnAnswerThatIsCompleteBeforeTheRequest() async throws {
        let c = try await connectHTTP2(), x = try await c.exchange()
        try await x.send(RequestHead(method: "POST", target: "/early", headers: []), scheme: "https", authority: "h2.test", length: nil, hasBody: true)
        let trailers = try await within(10) { () -> [Header] in
            let (_, b) = try await x.response { _ in }
            while try await b.next() != nil {}
            return b.trailers
        }
        XCTAssertEqual(trailers.first("grpc-status"), "7")
        try await eventually("it is recorded") { try recorded().first?.response.trailers.first("grpc-status") == "7" }
        c.stream.close()
    }

    func testAPostAfterTheServerClosedTheConnection() async throws {
        // At once, and when nobody reads from it any more.
        for path in ["/silent", "/silent-late"] {
            let s = try await connect()
            let first = try await request(s, "GET", "http://web.test\(path)", until: "ok")
            XCTAssertTrue(first.hasSuffix("ok"))
            try await Task.sleep(for: .seconds(1))
            let second = try await request(s, "POST", "http://web.test/p", body: "abc", until: "abc")
            XCTAssertTrue(second.hasPrefix("HTTP/1.1 200"), second)
            s.close()
        }
    }

    /// The server may have read it: the client gets the end it would have met without us, and sends it again if it wants to.
    func testAPostThatMeetsTheEndOfTheConnection() async throws {
        for _ in 0..<5 {
            let s = try await connect()
            _ = try await request(s, "GET", "http://web.test/silent-late", until: "ok")
            try await s.write("POST http://web.test/p HTTP/1.1\r\nHost: web.test\r\nContent-Length: 3\r\n\r\nabc")
            let got = String(decoding: await read(s, until: "abc"), as: UTF8.self)
            XCTAssertTrue(got.isEmpty || got.hasPrefix("HTTP/1.1 200"), got)
            s.close()
            let out = try await curl("-x", "http://127.0.0.1:\(engine.port)", "http://web.test/silent-late", "--next", "-sS", "--max-time", "10", "-x", "http://127.0.0.1:\(engine.port)", "-d", "abc", "http://web.test/p")
            XCTAssertEqual(out, "okPOST /p abc")
        }
    }

    func testTrailersPassARuleThatOnlyLooksAtTheBody() async throws {
        for rules in [[], [RuleAction.replaceInBody(find: "nothing", with: "x", regex: false)]] {
            try await start(rules)
            let s = try await connect()
            for body in ["3\r\nabc\r\n", ""] {
                try await s.write("POST http://web.test/t HTTP/1.1\r\nHost: web.test\r\nTransfer-Encoding: chunked\r\n\r\n\(body)0\r\nX-Sum: 1\r\n\r\n")
                let r = String(decoding: await read(s, until: "X-Sum: 1"), as: UTF8.self)
                XCTAssertTrue(r.contains(body + "0\r\nX-Sum: 1"), r)
            }
            s.close()
            try await start(rules, side: .response)
            let c = try await connectHTTP2(), x = try await send(c, "/only-trailers"), text = try await text(x.body)
            XCTAssertEqual(text, "")
            XCTAssertEqual(x.body.trailers.first("x-status"), "7")
            c.stream.close()
        }
    }

    func testABodyCompressedForTheWaySaysSo() async throws {
        for rules in [[], [RuleAction.replaceInBody(find: "nothing", with: "x", regex: false)]] {
            try await start(rules)
            let s = try await connect()
            try await s.write("POST http://web.test/asked HTTP/1.1\r\nHost: web.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
            let r = String(decoding: await read(s, until: "\r\n!"), as: UTF8.self)
            XCTAssertTrue(r.contains("Transfer-Encoding: gzip, chunked\r\n"), r)
            s.close()
        }
        let answer = saying("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"), s = try await connect()
        let r = try await request(s, "GET", answer, until: "0\r\n\r\n")
        XCTAssertTrue(r.contains("Transfer-Encoding: gzip, chunked\r\n"), r)
        s.close()
        XCTAssertThrowsError(try HTTP1.framing([Header("Transfer-Encoding", "gzip")]), "it has no end")
    }

    func testATunnelAfterAnotherRequest() async throws {
        let s = try await connect()
        _ = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        try await s.write("CONNECT web.test:80 HTTP/1.1\r\nHost: web.test:80\r\n\r\n")
        let yes = String(decoding: await read(s, until: "\r\n\r\n"), as: UTF8.self)
        XCTAssertTrue(yes.hasPrefix("HTTP/1.1 200"), yes)
        let inside = try await request(s, "GET", "/b", until: "GET /b")
        XCTAssertTrue(inside.hasPrefix("HTTP/1.1 200"), inside)
        s.close()
        try await eventually("both are recorded") { try recorded().map(\.target) == ["/a", "/b"] }
    }

    /// Those that may listen on this Mac only are not for devices.
    func testAReversePortLeadsNowhereElse() async throws {
        engine.upstream.addresses["web.test:80"] = nil
        for (target, fixed) in [("http://127.0.0.1:\(plainPort)/x", true), ("http://127.0.0.1:\(plainPort)/x", false)] {
            let made = Guarded<ByteStream?>(nil)
            let listener = try await ServerBootstrap(group: group).childChannelInitializer { ch in
                ch.eventLoop.makeCompletedFuture { made.value = try ByteStream.attach(to: ch) }
            }.bind(host: "127.0.0.1", port: 0).get()
            let client = try await engine.upstream.connect(host: "127.0.0.1", port: try XCTUnwrap(listener.localAddress?.port), conditions: nil)
            await eventually("it is connected") { made.value != nil }
            let stream = try XCTUnwrap(made.value), handler = engine.handler, device = ProxyIngress.device("10.0.0.7"), closed = try await closedPort()
            let handling = Task { await handler.handle(stream, source: device, host: "127.0.0.1", port: closed, isFixed: fixed) }
            let answer = try await request(client, "GET", target, until: "\n")
            XCTAssertFalse(answer.hasPrefix("HTTP/1.1 200"), answer)
            client.close()
            await handling.value
            try await listener.close()
        }
        let state = try await seen()
        XCTAssertFalse(state.contains("/x"), state)
    }

    func testARuleOnTheBodyWaitsOnlyForItsOwnHost() async throws {
        let live = saying("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst")
        for text in ["host:other.test body:foo", "host:other.test -body:foo", "host:other.test json.a:1"] {
            for isRule in [true, false] {
                try await start(side: .response) { p in
                    let f = FilterQuery.parse(text)
                    if isRule { p.rules = [Rule(name: "r", side: .response, filter: f, actions: [.setStatus(500)])] } else { p.breakpoints = [Breakpoint(name: "b", filter: f, onRequest: false, onResponse: true)] }
                }
                engine.chain.enabled = true
                let s = try await connect()
                try await s.write("GET \(live) HTTP/1.1\r\nHost: web.test\r\n\r\n")
                let first = try? await s.read(timeout: .seconds(3))
                XCTAssertNotNil(first, "\(text) \(isRule)")
                s.close()
            }
        }
        // Its own still is.
        try await start(side: .response) { $0.rules = [Rule(name: "r", side: .response, filter: FilterQuery.parse("host:web.test body:foo"), actions: [.setStatus(500)])] }
        engine.chain.enabled = true
        let s = try await connect(), r = try await request(s, "POST", "http://web.test/a", body: "foo", until: "foo")
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 500"), r)
        s.close()
    }

    /// The formats, files and findings of an exchange are worked out at its end, but rules come before it.
    func testRulesOnWhatIsLearnedFromTheBody() async throws {
        func rule(_ c: FilterCondition, _ side: Side, _ status: Int) -> Rule { Rule(name: "\(status)", side: side, filter: .condition(c), actions: [side == .request ? .respond(status: status, contentType: "text/plain", body: "stub") : .setStatus(status)]) }
        let card = "{\"card\":\"4111 1111 1111 1111\"}", query = #"{"query":"query GetUser { user { id } }"}"#
        for (c, body, side) in [(FilterCondition(.finding, .contains, "Credit card"), card, Side.request), (FilterCondition(.format, .equals, "GraphQL"), query, .request),
                                (FilterCondition(.operation, .contains, "GetUser"), query, .response), (FilterCondition(.duration, .less, "5000"), card, .response)] {
            try await start { $0.rules = [rule(c, side, 418)] }
            engine.chain.enabled = true
            let s = try await connect()
            defer { s.close() }
            try await s.write("POST http://web.test/graphql HTTP/1.1\r\nHost: web.test\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)")
            let r = String(decoding: await read(s, until: side == .request ? "stub" : body), as: UTF8.self)
            XCTAssertTrue(r.hasPrefix("HTTP/1.1 418"), "\(c.field) \(r)")
            let other = try await request(s, "POST", "http://web.test/other", body: "x", until: "x")
            XCTAssertEqual(other.hasPrefix("HTTP/1.1 418"), c.field == .duration, "\(c.field) \(other)")
        }
        try await start(side: .response) { $0.rules = [rule(FilterCondition(.fileType, .contains, "image/png"), .response, 418)] }
        engine.chain.enabled = true
        let s = try await connect()
        defer { s.close() }
        try await s.write("GET \(saying("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n\u{89}PNG\r\n\u{1A}\nabcd")) HTTP/1.1\r\nHost: web.test\r\n\r\n")
        let image = try await s.read(timeout: .seconds(8)) ?? Data()
        XCTAssertTrue(String(decoding: image, as: UTF8.self).hasPrefix("HTTP/1.1 418"))
    }

    func testLinesOfJSONWithoutEndAreNotHeldForGood() async throws {
        let old = LastWord.patience.value
        LastWord.patience.value = .milliseconds(300)
        defer { LastWord.patience.value = old }
        try await start([.replaceInBody(find: "a", with: "b", regex: false)], side: .response)
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n", s = try await connect()
        let r = try await request(s, "GET", saying(head + "\r\n{\"a\":1}\n"), until: "\n{\"a\":1}\n")
        XCTAssertTrue(r.contains(#"{"a":1}"#), r)
        s.close()
        try await eventually("it ends with its client") { try recorded().last?.isFinished == true }
        XCTAssertTrue(try recorded().last?.note?.contains("only its head") ?? false)
        // One that ends is changed as ever.
        let t = try await connect(), whole = try await request(t, "GET", saying(head + "Content-Length: 8\r\n\r\n{\"a\":1}\n"), until: "1}\n")
        XCTAssertTrue(whole.hasSuffix(#"{"b":1}"# + "\n"), whole)
        t.close()
    }

    func testAnAnswerHeldForItsEndIsGivenUpWithItsClient() async throws {
        let old = LastWord.patience.value
        LastWord.patience.value = .milliseconds(300)
        defer { LastWord.patience.value = old }
        try await start([.replaceInBody(find: "a", with: "b", regex: false)], side: .response)
        let s = try await connect()
        try await s.write("GET \(saying("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{")) HTTP/1.1\r\nHost: web.test\r\n\r\n")
        try await Task.sleep(for: .milliseconds(500))
        s.close()
        try await eventually("it is over") { try recorded().last?.isFinished == true }
    }

    func testAPortThatDoesNotExist() async throws {
        for port in [99999, 65536, 0, -1] {
            do {
                _ = try await engine.upstream.connect(host: "127.0.0.1", port: port, conditions: nil)
                XCTFail("connected to port \(port)")
            } catch let error as EngineError { XCTAssertTrue("\(error)".contains("\(port)"), "\(error)") }
        }
        for change in [{ $0.ingress.proxyPort = 70000 }, { $0.ingress.allowDevices = true; $0.ingress.wireGuardEnabled = true; $0.ingress.wireGuardPort = 70000 },
                       { $0.ingress.reversePorts = [ReversePort(localPort: 70000, host: "web.test", port: 80)] }] as [(inout Profile) -> Void] {
            do { try await start([], change); XCTFail("started on port 70000") } catch let error as EngineError { XCTAssertTrue("\(error)".contains("70000"), "\(error)") }
        }
        try await start()
    }

    /// It stayed "in progress" for ever, and was lost with the session.
    func testAWebSocketSentAgainIsRecorded() async throws {
        let engine = self.engine!
        try await within(10) { await engine.send(EditableRequest(method: "GET", scheme: "http", host: "web.test", port: 80, target: "/ws", headers: [Header("Upgrade", "websocket"), Header("Connection", "Upgrade")], body: Data())) }
        let e = try XCTUnwrap(try recorded().first)
        XCTAssertEqual(e.status, 101)
        XCTAssertTrue(e.isFinished)
        XCTAssertTrue(e.note?.contains("no messages") ?? false, e.note ?? "")
    }

    func testABodyThatCannotBeDecodedIsSentAgainWithItsEncoding() async throws {
        for (coding, isKept) in [("zstd", true), ("gzip", false)] {
            await engine.send(EditableRequest(method: "POST", scheme: "http", host: "web.test", port: 80, target: "/head", headers: [Header("Content-Encoding", coding)], body: Data("abc".utf8)))
            let e = try XCTUnwrap(try recorded().last)
            XCTAssertEqual(String(decoding: store.body(e, .response), as: UTF8.self).lowercased().contains("content-encoding"), isKept, coding)
        }
    }

    /// An imported profile may have any numbers.
    func testAProfileWithNumbersWithoutMeasure() async throws {
        try await start { ($0.storage.maxBodyMB, $0.conditions.latencyMS, $0.conditions.jitterMS) = (.max, .max, .max) }
        let s = try await connect()
        defer { s.close() }
        let answer = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        XCTAssertTrue(answer.hasPrefix("HTTP/1.1 200"), answer)
        try await start { ($0.conditions.enabled, $0.conditions.latencyMS, $0.conditions.jitterMS) = (true, .max, .max) }
        engine.chain.enabled = true
        let slow = try await connect()
        try await slow.write("GET http://web.test/a HTTP/1.1\r\nHost: web.test\r\n\r\n")
        let nothing = try? await slow.read(timeout: .milliseconds(500))
        XCTAssertNil(nothing, "it waits, and the program goes on")
        slow.close()
    }

    func testTheHostHeaderOfARequestMadeHere() async throws {
        engine.upstream.addresses["::1:8080"] = ("127.0.0.1", plainPort)
        engine.upstream.addresses["web.test:8080"] = ("127.0.0.1", plainPort)
        for (host, expected) in [("::1", "[::1]:8080"), ("web.test", "web.test:8080")] {
            let id = UUID()
            await engine.send(EditableRequest(method: "GET", scheme: "http", host: host, port: 8080, target: "/a", headers: [], body: Data()), flowID: id)
            let e = try XCTUnwrap(try recorded().first { $0.flowID == id })
            XCTAssertEqual(e.status, 200)
            XCTAssertEqual(e.request.headers.first("Host"), expected)
        }
        XCTAssertEqual(EditableRequest.authority(scheme: "https", host: "web.test", port: 443), "web.test")
        XCTAssertEqual(EditableRequest.authority(scheme: "http", host: "web.test", port: 443), "web.test:443")
    }

    /// It has failed and is recorded; a second error would be recorded as another exchange.
    func testAFailureNobodyWaitsFor() async throws {
        final class Gone: Responder, @unchecked Sendable {
            let aborted = Guarded(false)
            func interim(_ head: ResponseHead) async throws { throw EngineError("gone") }
            func head(_ head: ResponseHead, length: Int?, hasBody: Bool) async throws { throw EngineError("gone") }
            func body(_ data: Data) async throws { throw EngineError("gone") }
            func end(trailers: [Header]) async throws { throw EngineError("gone") }
            func abort() { aborted.value = true }
        }
        let client = Gone(), pool = ServerPool { _, _, _, _ in throw EngineError("no server") }
        let relay = HTTPExchangeRelay(context: ConnectionContext(source: TrafficSource(name: "x")), pool: pool, chain: InterceptorChain(), recorder: engine.recorder, bodyLimit: 1 << 20)
        _ = try await relay.run(RequestHead(method: "GET", target: "/", headers: []), scheme: "http", host: "web.test", port: 80,
                                body: DataBody(Data()), length: 0, hasBody: false, proto: .http1, responder: client)
        XCTAssertTrue(client.aborted.value)
        XCTAssertEqual(try recorded().map(\.error), ["no server"])
    }

    /// Rules and breakpoints see the message as the rules before them left it, with its body.
    func testABreakpointOnWhatARuleMade() async throws {
        try await start([.setStatus(500)], side: .response) {
            $0.rules.append(Rule(name: "next", side: .response, filter: FilterQuery.parse("status:500"), actions: [.setHeader(name: "X-Next", value: "1")]))
            $0.rules.append(Rule(name: "not reached", side: .response, filter: FilterQuery.parse("status:200"), actions: [.setHeader(name: "X-Old", value: "1")]))
            $0.breakpoints = [Breakpoint(name: "b", filter: FilterQuery.parse("status:500"), onRequest: false, onResponse: true)]
        }
        let s = try await connect()
        defer { s.close() }
        try await s.write("GET http://web.test/a HTTP/1.1\r\nHost: web.test\r\n\r\n")
        await isHeld()
        let held = try XCTUnwrap(engine.breakpoints.paused.first?.response)
        XCTAssertEqual(held.status, 500)
        XCTAssertEqual(held.headers.first("X-Next"), "1")
        XCTAssertNil(held.headers.first("X-Old"))
        XCTAssertEqual(String(decoding: held.body, as: UTF8.self), "GET /a")
        engine.breakpoints.resumeAll()
        let answer = String(decoding: await read(s, until: "GET /a"), as: UTF8.self)
        XCTAssertTrue(answer.hasPrefix("HTTP/1.1 500"), answer)
    }

    func testABreakpointOnTheServerARuleChose() async throws {
        try await start([.redirect(host: "web.test", port: 80)]) {
            $0.breakpoints = [Breakpoint(name: "b", filter: FilterQuery.parse("host:web.test"), onRequest: true)]
        }
        let s = try await connect()
        defer { s.close() }
        try await s.write("POST http://other.test/a HTTP/1.1\r\nHost: other.test\r\nContent-Length: 3\r\n\r\nabc")
        await isHeld()
        XCTAssertEqual(engine.breakpoints.paused.first?.request.map { "\($0.host) \(String(decoding: $0.body, as: UTF8.self))" }, "web.test abc")
        engine.breakpoints.resumeAll()
        let answer = String(decoding: await read(s, until: "abc"), as: UTF8.self)
        XCTAssertTrue(answer.hasPrefix("HTTP/1.1 200"), answer)
    }

    /// Python writes all of the request before it reads: a connection closed under it would cost it the answer.
    func testAnAnswerBeforeTheEndOfALargeRequest() async throws {
        let code = """
        import http.client, sys
        c = http.client.HTTPConnection('127.0.0.1', int(sys.argv[1]), timeout=10)
        for path in ('/up', '/up', '/early'):
            c.request('POST', 'http://web.test' + path, body=b'x' * 8000000)
            a = c.getresponse()
            print(a.status, a.read().decode())
        """
        try await start([.respond(status: 201, contentType: "text/plain", body: "stub")]) { $0.rules[0].filter = FilterQuery.parse("path:/up") }
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-c", code, String(engine.port)]
        p.standardOutput = out
        p.standardError = out
        try p.run()
        let text = await Task.detached { String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }.value
        XCTAssertEqual(text, "201 stub\n201 stub\n413 no\n")
    }

    func testAnEncryptedAddressAskedOfTheProxy() async throws {
        try await start([.respond(status: 201, contentType: "text/plain", body: "stub")])
        let s = try await connect()
        defer { s.close() }
        let answer = try await request(s, "GET", "https://web.test/a", until: "stub")
        XCTAssertTrue(answer.hasPrefix("HTTP/1.1 201"), answer)
        try await eventually("it is recorded") { try recorded().last?.url == "https://web.test/a" }
    }

    // MARK: What is passed on

    func testAnswersWithoutABody() async throws {
        let s = try await connect()
        let failed = try await request(s, "HEAD", "http://nowhere.invalid/", until: "\r\n\r\n")
        XCTAssertTrue(failed.hasPrefix("HTTP/1.1 502"), failed)
        // Anything after the head would be taken for the beginning of this one.
        let next = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        XCTAssertTrue(next.hasPrefix("HTTP/1.1 200"), next)

        try await start([.setStatus(204)], side: .response)
        let empty = try await request(s, "GET", "http://web.test/a", until: "\r\n\r\n")
        XCTAssertTrue(empty.hasPrefix("HTTP/1.1 204"), empty)
        XCTAssertFalse(empty.lowercased().contains("content-length"), empty)
        // Python waits for the chunks, whatever the status.
        try await start([.setStatus(304)], side: .response)
        let unchanged = try await request(s, "GET", "http://web.test/both", until: "\r\n\r\n")
        XCTAssertTrue(unchanged.hasPrefix("HTTP/1.1 304"), unchanged)
        XCTAssertFalse(unchanged.lowercased().contains("chunked"), unchanged)

        try await start([.respond(status: 200, contentType: "text/plain", body: "STUB")])
        let head = try await request(s, "HEAD", "http://web.test/a", until: "\r\n\r\n")
        XCTAssertTrue(head.contains("Content-Length: 4"), head)
        let full = try await request(s, "GET", "http://web.test/a", until: "STUB")
        XCTAssertTrue(full.hasPrefix("HTTP/1.1 200"), full)
        s.close()
    }

    /// Recorded as they were passed on: the length belongs to the new body, not to the old one.
    func testTheRecordedLengthIsThatOfTheChangedBody() async throws {
        let s = try await connect()
        try await start([.setBody("a longer body than before")], side: .response)
        let changed = try await request(s, "GET", "http://web.test/a", until: "than before")
        XCTAssertTrue(changed.contains("Content-Length: 25"), changed)
        try await start([.setBody("seven b")])
        try await s.write("POST http://web.test/up HTTP/1.1\r\nHost: web.test\r\nContent-Length: 3\r\n\r\nabc")
        _ = await read(s, until: "\r\n\r\n")
        try await start([.respond(status: 200, contentType: "text/plain", body: "STUB")])
        _ = try await request(s, "GET", "http://web.test/b", until: "STUB")
        s.close()
        try await eventually("all are recorded") { try recorded().filter(\.isFinished).count == 3 }
        let all = try recorded()
        XCTAssertEqual(all[0].response.headers.first("Content-Length"), "25")
        XCTAssertNotEqual(all[0].originalResponse?.headers.first("Content-Length"), "25", "what the server said stays")
        XCTAssertEqual(all[1].request.headers.first("Content-Length"), "7")
        XCTAssertEqual(all[1].originalRequest?.headers.first("Content-Length"), "3")
        XCTAssertEqual(all[2].response.headers.first("Content-Length"), "4")
    }

    func testBodiesEmptiedOverHTTP2() async throws {
        let c = try await connectHTTP2()
        try await start([.setBody("")], side: .response)
        let answer = try await send(c, "/x"), body = try await text(answer.body)
        XCTAssertEqual(answer.head.headers.first("content-length"), "0")
        XCTAssertEqual(body, "")
        try await start([.setBody("")])
        let request = try await send(c, "/x", method: "POST", body: "abc")
        XCTAssertEqual(request.head.status, 200)
        c.stream.close()
    }

    /// Both sides wait for the other's next words: held for its end, the request would never get there.
    func testARuleOnTheBodyDoesNotHoldACallWhereBothSidesTalk() async throws {
        let c = try await connectHTTP2()
        try await start([.replaceInBody(find: "a", with: "b", regex: false)])
        // Nothing else ends a wait for an answer.
        let limit = Task { try await Task.sleep(for: .seconds(10)); c.stream.close() }
        defer { limit.cancel() }
        let x = try await c.exchange()
        try await x.send(RequestHead(method: "POST", target: "/talk", headers: [Header("content-type", "application/grpc")]), scheme: "https", authority: "h2.test", length: nil, hasBody: true)
        try await x.body(Data("a1".utf8))
        let body = try await x.response { _ in }.1
        let first = try await body.next()
        XCTAssertEqual(first.map { String(decoding: $0, as: UTF8.self) }, "<a1>")
        try await x.body(Data("a2".utf8))
        let second = try await body.next()
        XCTAssertEqual(second.map { String(decoding: $0, as: UTF8.self) }, "<a2>")
        try await x.end(trailers: [])
        try await eventually("it is recorded whole") { try recorded().first { $0.target == "/talk" && $0.isFinished }?.request.bodySize == 4 }
        XCTAssertEqual(try recorded().first { $0.target == "/talk" }?.note, "It did not end before the answer: rules and breakpoints saw only its head")
        // One that ends at once is changed as ever.
        let one = try await send(c, "/one", method: "POST", body: "a")
        XCTAssertEqual(one.head.status, 200)
        try await eventually("its rule is recorded") { try recorded().first { $0.target == "/one" }?.appliedRules == ["r"] }
        c.stream.close()
    }

    func testAnAnswerWithoutEndIsReplacedWhole() async throws {
        let live = saying("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n", "data: 2\n\n")
        for action in [RuleAction.respond(status: 500, contentType: "application/json", body: "{}"), .setBody("{}")] {
            try await start([action], side: .response)
            let s = try await connect()
            let r = try await request(s, "GET", live, until: "{}")
            XCTAssertTrue(r.hasSuffix("\r\n\r\n{}") && r.contains("Content-Length: 2\r\n"), r)
            let next = try await request(s, "GET", "http://web.test/a", until: "{}")
            XCTAssertTrue(next.hasSuffix("\r\n\r\n{}"), next)
            s.close()
        }
    }

    func testTheSameWordsWithoutTheirCompression() async throws {
        let s = try await connect()
        defer { s.close() }
        try await start([.respond(status: 503, contentType: "text/plain", body: "plain words")], side: .response)
        let r = try await request(s, "GET", "http://web.test/gzip", until: "plain words")
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 503") && r.hasSuffix("\r\n\r\nplain words"), r)
    }

    func testARequestTheServerBeganToAnswerIsNotSentTwice() async throws {
        let s = try await connect()
        _ = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        let r = try await request(s, "POST", "http://web.test/cut", until: "message\n")
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 502"), r)
        let state = try await seen()
        XCTAssertEqual(state.components(separatedBy: "/cut").count - 1, 1, state)
        s.close()
    }

    func testABodyNobodyCanDecodeIsNotChangedInItsMiddle() async throws {
        let s = try await connect(), packed = "(packed hello)"
        defer { s.close() }
        for (action, body) in [(RuleAction.replaceInBody(find: "hello", with: "HI", regex: false), packed), (.setJSON(path: "a", value: "1"), packed), (.setBody("new"), "new")] {
            try await start([action])
            try await s.write("POST http://web.test/x HTTP/1.1\r\nHost: web.test\r\nContent-Encoding: zstd\r\nContent-Length: \(packed.utf8.count)\r\n\r\n\(packed)")
            let r = String(decoding: await read(s, until: body), as: UTF8.self)
            XCTAssertTrue(r.hasSuffix("POST /x " + body), r)
            try await eventually("it is recorded") { try recorded().last?.isFinished == true }
            let isNew = body == "new", e = try XCTUnwrap(try recorded().last)
            XCTAssertEqual(e.request.headers.first("Content-Encoding"), isNew ? nil : "zstd")
            XCTAssertEqual(e.note, isNew ? nil : "Rule “r”: no body that can be decoded in the request")
        }
        // Of an answer.
        try await start([.replaceInBody(find: "hello", with: "HI", regex: false)], side: .response)
        let r = try await request(s, "GET", saying("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 14\r\n\r\n" + packed), until: ")")
        XCTAssertTrue(r.contains("Content-Encoding: zstd\r\n") && r.hasSuffix(packed), r)
    }

    func testARuleAboutTheSizeOfABody() async throws {
        let s = try await connect()
        defer { s.close() }
        for side in Side.allCases {
            try await start([.setHeader(name: "X-Big", value: "1")], side: side) { $0.rules[0].filter = FilterQuery.parse(side == .request ? "requestSize:>10" : "responseSize:>30") }
            for (body, isBig) in [("abc", false), (String(repeating: "x", count: 40), true)] {
                let before = try recorded().count
                _ = try await request(s, "POST", "http://web.test/s", body: body, until: body)
                try await eventually("it is recorded") { try recorded().count > before }
                XCTAssertEqual(try recorded().last?.appliedRules, isBig ? ["r"] : [], "\(side) \(body)")
            }
        }
    }

    func testChunksCountWhenTheLengthIsWrong() async throws {
        let s = try await connect()
        let r = try await request(s, "GET", "http://web.test/both", until: "\r\n0\r\n\r\n")
        XCTAssertTrue(r.contains("hello"), r)
        XCTAssertFalse(r.lowercased().contains("content-length"), r)
        s.close()
    }

    func testHeaderBytesStayAsTheyAre() async throws {
        let s = try await connect()
        try await s.write("GET http://web.test/latin HTTP/1.1\r\nHost: web.test\r\n\r\n")
        let r = await read(s, until: "ok")
        XCTAssertNotNil(r.range(of: Data("X-Name: caf".utf8) + [0xE9, 0x0D, 0x0A]))
        s.close()
    }

    func testTargetsAreNotRewritten() async throws {
        let s = try await connect()
        let odd = try await request(s, "GET", "http://web.test/a|b%20c?x=[1]", until: "x=[1]")
        XCTAssertTrue(odd.hasSuffix("GET /a|b%20c?x=[1]"), odd)
        s.close()
        for (url, host, port, rest) in [("http://[::1]:81/six", "::1", 81, "/six"), ("http://a.b", "a.b", 80, "/"), ("HTTP://u:p@a.b:8080?q#f", "a.b", 8080, "/?q"), ("https://a.b/x", "a.b", 443, "/x")] {
            let u = try XCTUnwrap(HTTP1.absolute(url))
            XCTAssertEqual("\(u.host) \(u.port) \(u.rest)", "\(host) \(port) \(rest)")
        }
        for bad in ["/path", "http://", "http://a:99999/"] { XCTAssertNil(HTTP1.absolute(bad), bad) }
    }

    // MARK: Heads and chunks as servers really write them

    /// The server sends exactly these bytes, with a pause between the parts; `now`: before it has read the request's body.
    private func saying(_ parts: String..., now: Bool = false) -> String {
        "http://web.test/\(now ? "now" : "raw")/" + parts.map { $0.unicodeScalars.map { String(format: "%02x", $0.value) }.joined() }.joined(separator: "-")
    }

    func testAnswersThatAreNotQuiteToTheRules() async throws {
        let s = try await connect()
        for (head, expected) in [("200 OK\nContent-Length: 2\n\n", "Content-Length: 2\r\n"), ("200 OK\r\nA: 1\nContent-Length: 2\n\r\n", "A: 1\r\nContent-Length: 2\r\n"),
                                 ("200 OK\r\nA: 1\r\n  2\r\nContent-Length: 2\r\n\r\n", "A: 1 2\r\nContent-Length: 2\r\n"),
                                 ("200 OK\r\nnothing\r\n: x\r\nContent-Length : 2\r\n\r\n", "Content-Length: 2\r\n")] {
            let r = try await request(s, "GET", saying("HTTP/1.1 " + head + "ok"), until: "ok")
            XCTAssertEqual(r, "HTTP/1.1 200 OK\r\n\(expected)\r\nok")
        }
        // The same from the client, byte by byte.
        for c in "GET http://web.test/a HTTP/1.1\nHost: web.test\n\n".utf8 { try await s.write(Data([c])) }
        let r = String(decoding: await read(s, until: "GET /a"), as: UTF8.self)
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
        s.close()
    }

    func testBytesThatLookLikeLineEndsOrSpacesStay() async throws {
        let s = try await connect()
        // Latin-1, or half of a character in another old encoding; then the same characters as UTF-8.
        for value in ["a\u{85}b\u{A0}", "a\u{C2}\u{85}b\u{E2}\u{80}\u{A8}\u{C2}\u{A0}"] {
            try await s.write("GET \(saying("HTTP/1.1 200 OK\r\nA: \(value)\r\nContent-Length: 2\r\n\r\nok")) HTTP/1.1\r\nHost: web.test\r\n\r\n")
            let r = await read(s, until: "ok")
            XCTAssertNotNil(r.range(of: Data("A: ".utf8) + value.unicodeScalars.map { UInt8($0.value) } + Data("\r\n".utf8)), value)
        }
        s.close()
    }

    func testAChunkIsPassedOnBeforeItsLineEnd() async throws {
        let s = try await connect()
        try await s.write("GET \(saying("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst", "\r\n4\r\nnext\n0\n\n")) HTTP/1.1\r\nHost: web.test\r\n\r\n")
        var early = ""
        while !early.contains("next"), let d = try await s.read(timeout: .seconds(5)) { early = String(decoding: d, as: UTF8.self); if early.contains("first") { break } }
        XCTAssertTrue(early.contains("first") && !early.contains("next"), early)
        let rest = String(decoding: await read(s, until: "0\r\n\r\n"), as: UTF8.self)
        XCTAssertTrue(rest.hasSuffix("4\r\nnext\r\n0\r\n\r\n"), rest)
        s.close()
    }

    func testWordsNobodyAskedForAreNotTheNextAnswer() async throws {
        let s = try await connect()
        _ = try await request(s, "GET", saying("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong"), until: "ok")
        try await Task.sleep(for: .milliseconds(700))
        let next = try await request(s, "POST", "http://web.test/p", body: "abc", until: "abc")
        XCTAssertTrue(next.hasSuffix("POST /p abc"), next)
        s.close()
    }

    /// Two tasks would read the client's connection, which once ended the whole program.
    func testAnotherProtocolInTheMiddleOfABody() async throws {
        let s = try await connect(), url = saying("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", now: true)
        try await s.write("POST \(url) HTTP/1.1\r\nHost: web.test\r\nUpgrade: x\r\nContent-Length: 2\r\n\r\na")
        let r = String(decoding: await read(s, until: "unasked\n"), as: UTF8.self)
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 502"), r)
        s.close()
    }

    func testAServerThatAnswersAndStopsReading() async throws {
        try await start([.setBody(String(repeating: "x", count: 8_000_000))])
        let s = try await connect(), url = saying("HTTP/1.1 413 No\r\nContent-Length: 2\r\n\r\nno", now: true)
        let first = try await request(s, "POST", url, body: String(repeating: "x", count: 8_000_000), until: "no")
        XCTAssertTrue(first.hasPrefix("HTTP/1.1 413"), first)
        let next = try await request(s, "GET", "http://web.test/a", until: "GET /a")
        XCTAssertTrue(next.hasPrefix("HTTP/1.1 200"), next)
        XCTAssertEqual(try recorded().map(\.status), [413, 200])
        s.close()
    }

    func testARefusalBeforeTheBodySaysThatTheConnectionEnds() async throws {
        let s = try await connect(), url = saying("HTTP/1.1 401 No\r\nContent-Length: 2\r\n\r\nno", now: true)
        try await s.write("POST \(url) HTTP/1.1\r\nHost: web.test\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
        let r = String(decoding: await read(s, until: "no"), as: UTF8.self)
        XCTAssertTrue(r.contains("Connection: close\r\n"), r)
        s.close()
    }

    func testOffersThatOnlyWeWouldHaveToKeepAreNotPassedOn() async throws {
        let s = try await connect()
        try await s.write("GET http://web.test/head HTTP/1.1\r\nHost: web.test\r\nTE: gzip\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nLast: 1\r\n\r\n")
        let r = String(decoding: await read(s, until: "Last: 1|"), as: UTF8.self)
        XCTAssertTrue(r.hasSuffix("GET /head HTTP/1.1|Host: web.test|Last: 1|"), r)
        s.close()
    }

    /// Nothing is written that would tell, and the server would go on for good.
    func testAClientThatLeavesAQuietEventStreamEndsIt() async throws {
        LastWord.patience.withLock { $0 = .milliseconds(100) }
        defer { LastWord.patience.withLock { $0 = .seconds(60) } }
        let s = try await connect()
        _ = try await request(s, "GET", saying("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n", now: true), until: "data: 1\n\n\r\n")
        XCTAssertEqual(try recorded().count, 0)
        s.close()
        try await eventually("it is over") { try recorded().count == 1 }
    }

    /// It listens still: `nc` ends its side after the request.
    func testAnEventStreamForAClientThatEndedItsSide() async throws {
        let s = try await connect()
        try await s.write("GET \(saying("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n", "data: 2\n\n", "data: 3\n\n", now: true)) HTTP/1.1\r\nHost: web.test\r\n\r\n")
        await s.finish()
        let r = String(decoding: await read(s, until: "data: 3\n\n\r\n"), as: UTF8.self)
        XCTAssertTrue(r.contains("data: 3\n\n"), r)
        s.close()
    }

    func testTheFirstRequestMayBeAsLongAsTheNext() async throws {
        let s = try await connect(), long = (0..<300).map { "X-\($0): " + String(repeating: "a", count: 1000) + "\r\n" }.joined()
        try await s.write("GET http://web.test/a HTTP/1.1\r\nHost: web.test\r\n" + long + "\r\n")
        let r = String(decoding: await read(s, until: "GET /a"), as: UTF8.self)
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
        s.close()
    }

    func testAClosedStreamIsNamedInWords() {
        XCTAssertEqual(readable(NIOHTTP2Errors.streamClosed(streamID: 1, errorCode: .cancel)), "the stream was closed")
    }

    func testAClientThatResetsAnIdleConnectionIsNoFailure() async throws {
        let s = try await connect()
        try await s.write("CONNECT web.test:80 HTTP/1.1\r\n\r\n")
        _ = try await s.read()
        try await s.write("GET /a HTTP/1.1\r\nHost: web.test\r\n\r\n")
        _ = await read(s, until: "GET /a")
        s.reset()
        try await Task.sleep(for: .milliseconds(500))
        XCTAssertEqual(try recorded().map(\.method), ["GET"])
    }

    // MARK: WebSocket messages. The server sends back the bytes it gets.

    private func openWebSocket(_ change: (inout Profile) -> Void) async throws -> ByteStream {
        try await start([], change)
        engine.chain.enabled = true
        let s = try await connect()
        try await s.write("GET http://web.test/ws HTTP/1.1\r\nHost: web.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        let head = String(decoding: await read(s, until: "\r\n\r\n"), as: UTF8.self)
        XCTAssertTrue(head.hasPrefix("HTTP/1.1 101"), head)
        return s
    }
    private func say(_ s: ByteStream, _ text: String) async throws { try await s.write(WebSocketRelay.frame(1, Data(text.utf8), masked: true)) }
    private func messages(_ s: ByteStream, _ count: Int) async -> [String] {
        let parser = WebSocketRelay.FrameParser()
        var out: [String] = []
        while out.count < count, let d = try? await s.read(timeout: .seconds(8)) { out += parser.feed(d).map { "\($0.0) \(String(decoding: $0.1, as: UTF8.self))" } }
        return out
    }

    func testABreakpointHoldsOnlyTheWebSocketMessageWithTheWord() async throws {
        let shown = Guarded<[Exchange]>([])
        engine.recorder.onExchange = { e in shown.withLock { $0.append(e) } }
        let s = try await openWebSocket { $0.breakpoints = [Breakpoint(name: "b", filter: FilterQuery.parse("host:web.test ya@ili.net")), Breakpoint(name: "all", filter: FilterQuery.parse("path:/nothing"))] }
        try await say(s, "from yo@ili.net")
        let first = await messages(s, 1)
        XCTAssertEqual(first, ["text from yo@ili.net"])
        let open = try XCTUnwrap(shown.value.last)
        XCTAssertEqual(open.proto, .websocket, "its messages can be watched while it is open")
        XCTAssertFalse(open.isFinished)
        engine.recorder.flush()
        XCTAssertFalse(store.frames(open.id).isEmpty)
        try await say(s, #"{"v":"\(Data("from ya@ili.net".utf8).base64EncodedString())"}"#)
        await isHeld()
        let held = try XCTUnwrap(engine.breakpoints.paused.first)
        XCTAssertNotNil(held.message)
        XCTAssertEqual(held.side, .request)
        engine.breakpoints.decide(held.id, .message(Data("edited".utf8)))
        let second = await messages(s, 1)
        XCTAssertEqual(second, ["text edited"])
        try await say(s, "drop ya@ili.net")
        await isHeld()
        engine.breakpoints.decide(try XCTUnwrap(engine.breakpoints.paused.first?.id), .abort)
        try await say(s, "after")
        let third = await messages(s, 1)
        XCTAssertEqual(third, ["text after"], "the connection stays")
        s.close()
        try await eventually("it is recorded") { try recorded().contains { $0.proto == .websocket && $0.isFinished } }
        let e = try XCTUnwrap(recorded().first)
        XCTAssertEqual(store.frames(e.id).filter(\.fromClient).map(\.kind), ["text", "original", "text", "dropped", "text"])
        XCTAssertTrue(e.note?.contains("1 changed") ?? false, e.note ?? "")
        // The bytes that came, with the head and the mask of each frame. The server sends back what it got.
        XCTAssertEqual(e.response.bodySize, ["from yo@ili.net", "edited", "after"].reduce(0) { $0 + $1.utf8.count + 6 })
        XCTAssertGreaterThan(e.request.bodySize, e.response.bodySize)
    }

    func testRulesChangeWebSocketMessagesFromEitherSide() async throws {
        let s = try await openWebSocket { p in
            p.rules = [Rule(name: "up", side: .request, filter: FilterQuery.parse("body:secret"), actions: [.replaceInBody(find: "secret", with: "public", regex: false)]),
                       Rule(name: "down", side: .response, filter: FilterQuery.parse("body:hp"), actions: [.setJSON(path: "hp", value: "99")]),
                       Rule(name: "host only", side: .request, filter: FilterQuery.parse("host:web.test"), actions: [.setBody("never")])]
        }
        try await say(s, "a secret")
        try await say(s, #"{"hp":1}"#)
        let got = await messages(s, 2)
        XCTAssertEqual(got, ["text a public", #"text {"hp":99}"#])
        s.close()
        try await eventually("it is recorded") { try recorded().contains { $0.isFinished } }
        // The one for the host only took the request that opened the connection, no message.
        XCTAssertEqual(try recorded().first?.appliedRules.sorted(), ["down", "host only", "up"])
    }

    func testAHeldWebSocketMessageIsDroppedWhenItsClientLeaves() async throws {
        let s = try await openWebSocket { $0.breakpoints = [Breakpoint(name: "b", filter: FilterQuery.parse("ya@ili.net"))] }
        try await say(s, "ya@ili.net")
        await isHeld()
        s.close()
        await isDropped()
        try await eventually("it is recorded") { try recorded().contains { $0.isFinished } }
    }

    func testMessagesAreToldApartHoweverTheyArrive() {
        func part(_ first: UInt8, _ text: String) -> Data { var d = WebSocketRelay.frame(first & 0x0F, Data(text.utf8), masked: true); d[0] = first; return d }
        let long = String(repeating: "x", count: 70_000), huge = Data(count: WebSocketRelay.MessageSorter.limit + 1)
        let all = WebSocketRelay.frame(1, Data("one".utf8), masked: true) + part(0x01, "tw") + part(0x89, "ping") + part(0x80, "o")
            + WebSocketRelay.frame(2, Data(long.utf8), masked: false) + WebSocketRelay.frame(2, huge, masked: true) + part(0x81, "") + part(0x81, "end")
        for step in [1 << 30, 65_536, 1009] {
            let sorter = WebSocketRelay.MessageSorter()
            var out = Data(), found: [String] = []
            for i in stride(from: 0, to: all.count, by: step) {
                for piece in sorter.feed(Data(all[i..<min(all.count, i + step)]), takes: true) {
                    switch piece {
                    case .bytes(let d): out += d
                    case let .message(_, payload, raw): found.append(String(decoding: payload, as: UTF8.self)); out += raw
                    }
                }
            }
            XCTAssertEqual(found, ["one", "two", long, "", "end"], "\(step)")
            XCTAssertEqual(out.count, all.count)
            XCTAssertTrue(sorter.rest().isEmpty)
        }
        let idle = WebSocketRelay.MessageSorter()
        XCTAssertEqual(idle.feed(all, takes: false).count, 1, "nobody asks: it all just passes")
    }

    func testAFrameOfAnImpossibleLength() {
        let parser = WebSocketRelay.FrameParser()
        XCTAssertEqual(parser.feed(Data([0x82, 0x7F] + [UInt8](repeating: 0xFF, count: 8)) + Data(count: (4 << 20) + 10)).count, 1)
    }

    // MARK: What is recorded

    func testRulesLeaveMessagesOfAnExcludedHostAlone() async throws {
        let s = try await openWebSocket { p in
            p.scope.excludeHosts = ["web.test"]
            p.rules = [Rule(name: "up", side: .request, filter: FilterQuery.parse("body:secret"), actions: [.replaceInBody(find: "secret", with: "public", regex: false)])]
        }
        try await say(s, "a secret")
        let got = await messages(s, 1)
        XCTAssertEqual(got, ["text a secret"])
        s.close()
    }
    func testAServerNameLongerThanAnyHost() {
        func hello(_ n: Int) -> ClientHello? {
            func u16(_ v: Int) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }
            let name = u16(n + 3) + [0] + u16(n) + [UInt8](repeating: 0x61, count: n), ext = u16(0) + u16(name.count) + name
            let body = [3, 3] + [UInt8](repeating: 0, count: 32) + [0] + u16(2) + u16(0x1301) + [1, 0] + u16(ext.count) + ext
            let message = [1, 0] + u16(body.count) + body
            return ClientHello(Data([0x16, 3, 1] + u16(message.count) + message))
        }
        XCTAssertEqual(hello(200)?.serverName?.count, 200)
        XCTAssertNotNil(hello(5000))
        XCTAssertNil(hello(5000)?.serverName)
    }
    func testPlainRequestsToTheProxyKeepToTheScope() async throws {
        let s = try await connect()
        try await start([.setHeader(name: "X-Rule", value: "1")]) { $0.scope.excludeHosts = ["web.test"] }
        let hidden = try await request(s, "GET", "http://web.test/hidden", until: "GET /hidden")
        XCTAssertTrue(hidden.hasPrefix("HTTP/1.1 200"), hidden)
        try await start { $0.scope.mode = .selected }
        _ = try await request(s, "GET", "http://web.test/unselected", until: "GET /unselected")
        try await start()
        _ = try await request(s, "GET", "http://web.test/seen", until: "GET /seen")
        s.close()
        try await eventually("the last one is recorded") { try !recorded().isEmpty }
        XCTAssertEqual(try recorded().map(\.target), ["/seen"])
    }

    /// Through SOCKS, as an app that only knows an address or connects ahead.
    private func socks(_ host: Data) async throws -> ByteStream {
        let s = try await connect()
        try await s.write(Data([5, 1, 0]))
        _ = try await s.read()
        try await s.write(Data([5, 1, 0]) + host)
        _ = try await s.read()
        return s
    }
    func testAnAddressIsNotOneOfTheChosenHosts() async throws {
        try await start { $0.scope.includeHosts = ["other.example"] }
        var port = Data()
        port.add16(UInt16(plainPort))
        let s = try await socks(Data([1, 127, 0, 0, 1]) + port)
        try await s.write("GET /hidden HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        _ = await read(s, until: "GET /hidden")
        s.close()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(try recorded().map(\.url), [])
    }
    func testARequestOnAConnectionMadeAhead() async throws {
        let s = try await socks(Data([3, 8]) + Data("web.test".utf8) + Data([0, 80]))
        try await Task.sleep(for: .seconds(2))
        for path in ["/late", "/later"] {
            try await s.write("GET \(path) HTTP/1.1\r\nHost: web.test\r\n\r\n")
            let r = String(decoding: await read(s, until: "GET " + path), as: UTF8.self)
            XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
        }
        s.close()
        try await eventually("both are recorded") { try recorded().count == 2 }
        XCTAssertEqual(try recorded().map { "\($0.method) \($0.url)" }, ["GET http://web.test/late", "GET http://web.test/later"])
    }

    func testAFirstWordInPieces() async throws {
        let s = try await socks(Data([3, 8]) + Data("web.test".utf8) + Data([0, 80]))
        try await s.write("G")
        try await Task.sleep(for: .milliseconds(100))
        _ = try await request(s, "ET", "/pieces", until: "GET /pieces")
        s.close()
        try await eventually("it is recorded") { try !recorded().isEmpty }
        XCTAssertEqual(try recorded().map { "\($0.proto.isHTTP) \($0.method) \($0.url)" }, ["true GET http://web.test/pieces"])
    }
    func testAHostNamedInTheSecondPieceIsLeftOut() async throws {
        try await start { $0.scope.excludeHosts = ["bank.test"] }
        var port = Data()
        port.add16(UInt16(plainPort))
        let s = try await socks(Data([1, 127, 0, 0, 1]) + port)
        try await s.write("GET /secret HTTP/1.1\r\n")
        try await Task.sleep(for: .milliseconds(100))
        try await s.write("Host: bank.test\r\n\r\n")
        let r = String(decoding: await read(s, until: "GET /secret"), as: UTF8.self)
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
        s.close()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(try recorded().map(\.url), [])
    }
    func testAFailureOutsideTheScopeIsNotShown() async throws {
        try await start { $0.scope.mode = .selected }
        let s = try await connect()
        try await s.write("CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
        _ = try await s.read()
        try await s.write("hello")
        _ = await read(s, until: "never")
        s.close()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(try recorded().map(\.url), [])
    }
    func testTheSetupPageOnAConnectionInUse() async throws {
        let s = try await connect()
        _ = try await request(s, "GET", "http://web.test/first", until: "GET /first")
        try await s.write("GET http://\(SetupPage.magicHost)/ca.pem HTTP/1.1\r\nHost: \(SetupPage.magicHost)\r\n\r\n")
        let page = String(decoding: await read(s, until: "-----END CERTIFICATE-----\n"), as: UTF8.self)
        XCTAssertTrue(page.contains("BEGIN CERTIFICATE"), page)
        s.close()
    }
    func testWhatTheProxyDoesNotSpeakIsRefusedAtOnce() async throws {
        for (hello, answer) in [(Data([4, 1, 0, 80, 127, 0, 0, 1, 0]), Data([0, 0x5B, 0, 0, 0, 0, 0, 0])), (Data([0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0]), Data())] {
            let s = try await connect()
            try await s.write(hello)
            var got = Data()
            while let p = try await s.read(timeout: .seconds(3)) { got += p }
            XCTAssertEqual(got, answer)
            s.close()
        }
    }

    private func unusedPort() async throws -> Int {
        let c = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get(), port = try XCTUnwrap(c.localAddress?.port)
        try await c.close()
        return port
    }
    private func failure(_ change: (inout Profile) -> Void) async -> String {
        do { try await start([], change); return "started" } catch { return readable(error) }
    }
    func testAReversePortThatLeadsBackToItself() async throws {
        let a = try await unusedPort(), b = try await unusedPort()
        let one = await failure { $0.ingress.reversePorts = [ReversePort(localPort: a, host: "localhost", port: a)] }
        XCTAssertTrue(one.contains("leads back to itself"), one)
        let two = await failure { $0.ingress.reversePorts = [ReversePort(localPort: a, host: "127.0.0.1", port: b), ReversePort(localPort: b, host: "127.0.0.1", port: a)] }
        XCTAssertTrue(two.contains("leads back to itself"), two)
        let chain = await failure { $0.ingress.reversePorts = [ReversePort(localPort: a, host: "127.0.0.1", port: b), ReversePort(localPort: b, host: "web.test", port: b)] }
        XCTAssertEqual(chain, "started")
    }
    func testAPortThatAnotherProgramHasOnThisMacOnly() async throws {
        let other = try await ServerBootstrap(group: group).serverChannelOption(.socketOption(.so_reuseaddr), value: 1).bind(host: "127.0.0.1", port: 0).get()
        let port = try XCTUnwrap(other.localAddress?.port)
        let r = await failure { $0.ingress.proxyPort = port; $0.ingress.allowDevices = true }
        XCTAssertTrue(r.contains("in use by another program"), r)
        try await other.close()
    }
    func testManyConnectionsAreAllowed() throws {
        var old = rlimit()
        getrlimit(RLIMIT_NOFILE, &old)
        defer { setrlimit(RLIMIT_NOFILE, &old) }
        // Fewer than are open already would end the test itself.
        let next = open("/dev/null", O_RDONLY)
        close(next)
        var few = rlimit(rlim_cur: rlim_t(next) + 200, rlim_max: old.rlim_max)
        XCTAssertEqual(setrlimit(RLIMIT_NOFILE, &few), 0)
        _ = try Engine()
        getrlimit(RLIMIT_NOFILE, &few)
        XCTAssertEqual(few.rlim_cur, min(old.rlim_max, 10_240))
    }

    func testAReversePortLeadsToItsServerWhateverTheClientCallsIt() async throws {
        let probe = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get(), port = try XCTUnwrap(probe.localAddress?.port)
        try await probe.close()
        try await start { $0.ingress.reversePorts = [ReversePort(localPort: port, host: "h2.test", port: 443)] }
        let out = try await curl("https://localhost:\(port)/rev")
        XCTAssertEqual(out, "ok")
        // It is stored a moment after the answer.
        try await eventually("it is recorded") { try !recorded().isEmpty }
        XCTAssertEqual(try recorded().map(\.host), ["h2.test"])
        let byAddress = try await curl("https://127.0.0.1:\(port)/rev")
        XCTAssertEqual(byAddress, "ok")
    }

    // MARK: The way to the server

    private func curl(_ arguments: String...) async throws -> String {
        let curl = Process(), pipe = Pipe()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.arguments = ["-sS", "--max-time", "10", "--cacert", engine.authority.info.certificateURL.path] + arguments
        curl.standardOutput = pipe
        curl.standardError = pipe
        try curl.run()
        return await Task.detached { String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }.value
    }
    private func closedPort() async throws -> Int {
        let c = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get(), port = try XCTUnwrap(c.localAddress?.port)
        try await c.close()
        return port
    }

    func testTheServerIsWhereTheClientWentNotWhereItsNameLeads() async throws {
        let real = try XCTUnwrap(engine.upstream.addresses["h2.test:443"]).port, closed = try await closedPort(), proxy = "socks5://127.0.0.1:\(engine.port)"
        engine.upstream.addresses["h2.test:\(real)"] = ("127.0.0.1", closed)
        let there = try await curl("-x", proxy, "--resolve", "h2.test:\(real):127.0.0.1", "https://h2.test:\(real)/there")
        XCTAssertEqual(there, "ok")
        // Its own lookup may be wrong, though: then the name still helps.
        engine.upstream.addresses["h2.test:\(closed)"] = ("127.0.0.1", real)
        let named = try await curl("-x", proxy, "--resolve", "h2.test:\(closed):127.0.0.1", "https://h2.test:\(closed)/named")
        XCTAssertEqual(named, "ok")
        try await eventually("both are recorded") { try recorded().count == 2 }
        XCTAssertEqual(try recorded().map(\.host), ["h2.test", "h2.test"])
    }

    func testTheAddressOfTheAppHelpsOnABadNetworkToo() async throws {
        engine.upstream.addresses["gone.test:\(plainPort)"] = ("127.0.0.1", try await closedPort())
        try await start { $0.conditions.enabled = true; $0.conditions.latencyMS = 20 }
        engine.chain.enabled = true
        let s = try await connect()
        try await s.write("CONNECT gone.test:\(plainPort) HTTP/1.1\r\n\(FlowHeaders.token): \(engine.token)\r\n\(FlowHeaders.address): 127.0.0.1\r\n\r\n")
        _ = try await s.read()
        let r = try await request(s, "GET", "/x", until: "GET /x")
        XCTAssertTrue(r.hasPrefix("HTTP/1.1 200"), r)
        s.close()
    }

    /// A printer or a phone found nearby may have only a link-local address, which means something with its interface alone.
    func testAFlowToALinkLocalAddressArrives() async throws {
        let place = try SocketAddress.makeAddressResolvingHost("fe80::1%lo0", port: 0)
        let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton).childChannelInitializer { c in
            c.eventLoop.makeCompletedFuture { c.writeAndFlush(ByteBuffer(string: "220 here\r\n"), promise: nil) }
        }.bind(to: place).get()
        let port = try XCTUnwrap(server.localAddress?.port), s = try await connect()
        // As the extension sends it.
        try await s.write("CONNECT [fe80::1]:\(port) HTTP/1.1\r\n\(FlowHeaders.token): \(engine.token)\r\n\(FlowHeaders.address): \(FlowHeaders.reachable("fe80::1%lo0"))\r\n\r\n")
        var got = ""
        while !got.contains("here"), let d = try? await s.read(timeout: .seconds(10)) { got += String(decoding: d, as: UTF8.self) }
        XCTAssertTrue(got.hasSuffix("220 here\r\n"), got)
        XCTAssertEqual(FlowHeaders.reachable("10.0.0.1%en0"), "10.0.0.1")
        s.close()
        try await server.close()
    }

    /// Sends the first byte ahead of the others.
    private final class FirstByteAhead: ChannelOutboundHandler, @unchecked Sendable {
        typealias OutboundIn = ByteBuffer
        typealias OutboundOut = ByteBuffer
        private var isFirst = true
        func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
            guard isFirst else { return context.write(data, promise: promise) }
            isFirst = false
            var rest = unwrapOutboundIn(data)
            context.writeAndFlush(wrapOutboundOut(rest.readSlice(length: 1)!), promise: nil)
            let box = NIOLoopBound((context, rest), eventLoop: context.eventLoop)
            context.eventLoop.scheduleTask(in: .milliseconds(200)) { box.value.0.writeAndFlush(self.wrapOutboundOut(box.value.1), promise: promise) }
        }
    }
    /// Through the proxy to h2.test; who signed the certificate that came.
    private func issuer(_ tls: TLSConfiguration, splits: Bool = false) async throws -> String {
        let s = try await connect(), seen = Guarded("")
        defer { s.close() }
        try await s.write("CONNECT h2.test:443 HTTP/1.1\r\n\r\n")
        _ = try await s.read()
        if splits { try await s.channel.pipeline.addHandler(FirstByteAhead(), position: .first).get() }
        _ = try await s.startTLSClient(try NIOSSLContext(configuration: tls), host: "h2.test") { chain, promise in
            let c = chain.first.flatMap { try? $0.toDERBytes() }.flatMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
            seen.value = c.flatMap { SecCertificateCopyNormalizedIssuerSequence($0) as Data? }.map { String(decoding: $0, as: UTF8.self).uppercased() } ?? ""
            promise.succeed(.certificateVerified)
        }
        return seen.value
    }

    func testAHelloWhoseFirstByteComesAlone() async throws {
        var tls = TLSConfiguration.makeClientConfiguration()
        tls.applicationProtocols = ["h2"]
        let name = try await issuer(tls, splits: true)
        XCTAssertTrue(name.contains("TRAFFIC INSPECTOR CA"), name)
    }

    func testOldTLSOnlyForThoseWhoWantIt() async throws {
        var tls = TLSConfiguration.makeClientConfiguration()
        tls.minimumTLSVersion = .tlsv1
        tls.maximumTLSVersion = .tlsv11
        let name = try await issuer(tls)
        XCTAssertTrue(name.contains("TRAFFIC INSPECTOR CA"), name)

        let root = try CertificateFactory.makeRoot(commonName: "Test"), key = try CertificateFactory.makeKey()
        let leaf = try CertificateFactory.makeLeaf(host: "h2.test", publicKey: SecKeyCopyPublicKey(key)!, caCertificate: root.certificate, caKey: root.privateKey)
        var old = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(try NIOSSLCertificate(bytes: [UInt8](SecCertificateCopyData(leaf) as Data), format: .der))],
            privateKey: .privateKey(try NIOSSLPrivateKey(bytes: [UInt8](CertificateFactory.pem(privateKey: key).utf8), format: .pem)))
        old.minimumTLSVersion = .tlsv1
        old.maximumTLSVersion = .tlsv11
        let context = try NIOSSLContext(configuration: old)
        let server = try await ServerBootstrap(group: group).childChannelInitializer { ch in
            ch.eventLoop.makeCompletedFuture { try ch.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: context)) }
        }.bind(host: "127.0.0.1", port: 0).get()
        engine.upstream.addresses["h2.test:443"] = ("127.0.0.1", try XCTUnwrap(server.localAddress?.port))
        _ = try await issuer(tls)
        tls.minimumTLSVersion = .tlsv12
        tls.maximumTLSVersion = nil
        do { _ = try await issuer(tls); XCTFail("the client would not have taken this server") } catch {}
        try await eventually("the failure is recorded") { try recorded().contains { $0.error == "the TLS handshake failed: protocol version" } }
    }

    // MARK: A bad network

    func testNothingThatArrivedIsLostWhenTheConnectionBreaks() throws {
        var c = NetworkConditions()
        c.latencyMS = 1000
        let channel = EmbeddedChannel(handler: ShapingHandler(c, epoch: Date()))
        try channel.connect(to: .init(ipAddress: "127.0.0.1", port: 1)).wait()
        channel.pipeline.fireChannelRead(ByteBuffer(string: "answer"))
        channel.pipeline.fireErrorCaught(IOError(errnoCode: ECONNRESET, reason: "read"))
        XCTAssertEqual(try channel.readInbound(as: ByteBuffer.self).map { String(buffer: $0) }, "answer")
        XCTAssertThrowsError(try channel.throwIfErrorCaught())
        _ = try? channel.finish()
    }

    func testAnOutageOfAnyLength() throws {
        for (every, seconds) in [(1, Int.max), (Int.max, Int.max), (1, 10_000_000)] {
            var c = NetworkConditions()
            (c.outageEvery, c.outageSeconds) = (every, seconds)
            let channel = EmbeddedChannel(handler: ShapingHandler(c, epoch: Date().addingTimeInterval(-5)))
            try channel.connect(to: .init(ipAddress: "127.0.0.1", port: 1)).wait()
            channel.pipeline.fireChannelRead(ByteBuffer(string: "x"))
            _ = try? channel.finish()
        }
    }

    // MARK: Our authority

    func testProgramsStartingAtOnceShareOneAuthority() async throws {
        setenv("INSPECTOR_HOME", home.appendingPathComponent("new").path, 1)
        let made = try await withThrowingTaskGroup(of: String.self) { g in
            for _ in 0..<6 { g.addTask { try Authority().info.fingerprint } }
            return try await g.reduce(into: Set<String>()) { $0.insert($1) }
        }
        XCTAssertEqual(made, [try Authority().info.fingerprint])
    }

    func testCertificatesHoldForAClockThatIsBehind() throws {
        let root = try CertificateFactory.makeRoot(commonName: "Root"), key = try CertificateFactory.makeKey()
        let leaf = try CertificateFactory.makeLeaf(host: "a.test", publicKey: SecKeyCopyPublicKey(key)!, caCertificate: root.certificate, caKey: root.privateKey)
        for c in [root.certificate, leaf] { XCTAssertLessThan(try XCTUnwrap(CertificateFactory.notBefore(of: c)).timeIntervalSinceNow, -12 * 3600) }
    }
}
