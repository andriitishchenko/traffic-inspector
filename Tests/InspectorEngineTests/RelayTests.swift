import InspectorCore
@testable import InspectorEngine
import NIOCore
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
        var path = "", isOpen = false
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
                } else if h.endStream { answer(context) }
            case .data(let d): if d.endStream { answer(context) }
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
                .flatMap { ch.configureHTTP2Pipeline(mode: .server) { $0.pipeline.addHandler(App(peers)) }.map { _ in } }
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
        let s = try await connect()
        let first = try await request(s, "GET", "http://web.test/silent", until: "ok")
        XCTAssertTrue(first.hasSuffix("ok"))
        try await Task.sleep(for: .milliseconds(300))
        let second = try await request(s, "POST", "http://web.test/p", body: "abc", until: "abc")
        XCTAssertTrue(second.hasPrefix("HTTP/1.1 200"), second)
        s.close()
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

        try await start([.respond(status: 200, contentType: "text/plain", body: "STUB")])
        let head = try await request(s, "HEAD", "http://web.test/a", until: "\r\n\r\n")
        XCTAssertTrue(head.contains("Content-Length: 4"), head)
        let full = try await request(s, "GET", "http://web.test/a", until: "STUB")
        XCTAssertTrue(full.hasPrefix("HTTP/1.1 200"), full)
        s.close()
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

    func testAReversePortLeadsToItsServerWhateverTheClientCallsIt() async throws {
        let probe = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get(), port = try XCTUnwrap(probe.localAddress?.port)
        try await probe.close()
        try await start { $0.ingress.reversePorts = [ReversePort(localPort: port, host: "h2.test", port: 443)] }
        let curl = Process(), pipe = Pipe()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.arguments = ["-sS", "--max-time", "10", "--cacert", engine.authority.info.certificateURL.path, "https://localhost:\(port)/rev"]
        curl.standardOutput = pipe
        curl.standardError = pipe
        try curl.run()
        let out = await Task.detached { String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }.value
        XCTAssertEqual(out, "ok")
        // It is stored a moment after the answer.
        try await eventually("it is recorded") { try !recorded().isEmpty }
        XCTAssertEqual(try recorded().map(\.host), ["h2.test"])
    }
}
