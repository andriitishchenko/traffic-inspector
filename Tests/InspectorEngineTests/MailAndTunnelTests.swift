import InspectorCore
@testable import InspectorEngine
import NIOCore
import NIOPosix
import XCTest

private final class Seen: @unchecked Sendable {
    private let lock = NSLock()
    private var all: [UUID: Exchange] = [:]
    func add(_ e: Exchange) { lock.withLock { all[e.id] = e } }
    var list: [Exchange] { lock.withLock { all.values.sorted { $0.startedAt < $1.startedAt } } }
}

private let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)

/// A mail session between two ends that the test speaks for.
final class MailSessionTests: XCTestCase {
    private var client: ByteStream!, server: ByteStream!, seen = Seen()

    private func stream(_ fd: Int32) async throws -> ByteStream {
        final class Box: @unchecked Sendable { var stream: ByteStream? }
        let box = Box()
        _ = try await ClientBootstrap(group: group).channelOption(.allowRemoteHalfClosure, value: true).channelOption(.autoRead, value: false)
            .channelInitializer { c in c.eventLoop.makeCompletedFuture { box.stream = try ByteStream.attach(to: c) } }.withConnectedSocket(fd).get()
        return box.stream!
    }
    private func pair() async throws -> (ByteStream, ByteStream) {
        var f: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &f), 0)
        return (try await stream(f[0]), try await stream(f[1]))
    }
    private func start(_ kind: MailSession.Kind, greeting: String, rules: [Rule] = []) async throws {
        let (c, engineClient) = try await pair(), (s, engineServer) = try await pair()
        (client, server) = (c, s)
        let chain = InterceptorChain(), interceptor = RuleInterceptor(), recorder = Recorder(), seen = self.seen
        interceptor.rules = rules
        chain.interceptors = [interceptor]
        chain.enabled = true
        recorder.onExchange = { seen.add($0) }
        let session = MailSession(kind: kind, client: engineClient, server: engineServer, host: "h", port: 1, encrypted: true,
                                  context: ConnectionContext(source: TrafficSource(name: "x")), chain: chain, recorder: recorder, bodyLimit: 4 << 20,
                                  upgradeServer: {}, upgradeClient: {})
        Task { try? await session.run(); engineClient.close(); engineServer.close() }
        try await server.write(greeting)
        try await expect(client, greeting)
    }
    override func tearDown() { client?.close(); server?.close() }

    /// The next bytes that arrive, which must be these.
    private func expect(_ s: ByteStream, _ text: String, file: StaticString = #filePath, line: UInt = #line) async throws {
        var got = Data()
        do {
            while got.count < text.utf8.count, let d = try await s.read(timeout: .seconds(10)) { got += d }
        } catch is StreamBridge.TimedOut {}
        XCTAssertEqual(String(decoding: got, as: UTF8.self).suffix(400), text.suffix(400), file: file, line: line)
    }

    func testAnAnswerToAnEarlierCommandIsNotARefusal() async throws {
        try await start(.imap, greeting: "* OK hi\r\n")
        try await client.write("a1 NOOP\r\na2 APPEND Drafts {5}\r\n")
        try await expect(server, "a1 NOOP\r\n")
        try await expect(client, "+ Ready\r\n")
        try await client.write("hello\r\n")
        try await expect(server, "a2 APPEND Drafts {5}\r\n")
        try await server.write("a1 OK noop\r\n")
        try await expect(client, "a1 OK noop\r\n")
        try await server.write("+ go\r\n")
        try await expect(server, "hello\r\n")
        try await server.write("a2 OK stored\r\n")
        try await expect(client, "a2 OK stored\r\n")
    }

    func testARefusedAppendIsPassedOn() async throws {
        try await start(.imap, greeting: "* OK hi\r\n")
        try await client.write("a1 APPEND Nowhere {5}\r\n")
        try await expect(client, "+ Ready\r\n")
        try await client.write("hello\r\n")
        try await expect(server, "a1 APPEND Nowhere {5}\r\n")
        try await server.write("a1 NO no such mailbox\r\n")
        try await expect(client, "a1 NO no such mailbox\r\n")
        try await client.write("a2 NOOP\r\n")
        try await expect(server, "a2 NOOP\r\n")
    }

    func testAMailboxNameSentAsALiteralDoesNotPassByTheRules() async throws {
        try await start(.imap, greeting: "* OK hi\r\n", rules: [Rule(name: "b", actions: [.replaceInBody(find: "plan", with: "idea", regex: false)])])
        try await client.write("a1 APPEND {6}\r\n")
        try await expect(client, "+ Ready\r\n")
        try await client.write("In\"box {21}\r\n")
        try await expect(client, "+ Ready\r\n")
        try await client.write("Subject: x\r\n\r\nmy plan\r\n")
        try await expect(server, "a1 APPEND \"In\\\"box\" {21}\r\n")
        try await server.write("+ go\r\n")
        try await expect(server, "Subject: x\r\n\r\nmy idea\r\n")
    }

    func testSeveralMessagesInOneCommandAreNotOffered() async throws {
        try await start(.imap, greeting: "* OK hi\r\n")
        try await server.write("* CAPABILITY IMAP4rev1 MULTIAPPEND COMPRESS=DEFLATE IDLE\r\n")
        try await expect(client, "* CAPABILITY IMAP4rev1 IDLE\r\n")
    }

    func testALongAnswerPassesThrough() async throws {
        try await start(.imap, greeting: "* OK hi\r\n")
        try await client.write("a1 UID SEARCH ALL\r\n")
        try await expect(server, "a1 UID SEARCH ALL\r\n")
        let line = "* SEARCH" + String(repeating: " 1234567", count: 160_000) + "\r\na1 OK\r\n", server = self.server!
        Task { try? await server.write(line) }
        try await expect(client, line)
    }

    func testHeadersOfReceivedMailAreChanged() async throws {
        try await start(.pop3, greeting: "+OK\r\n", rules: [Rule(name: "h", side: .response, actions: [.setHeader(name: "Subject", value: "NEW")])])
        try await client.write("RETR 1\r\n")
        try await expect(server, "RETR 1\r\n")
        try await server.write("+OK\r\nSubject: old\r\n\r\nbody\r\n.\r\n")
        try await expect(client, "+OK\r\nSubject: NEW\r\n\r\nbody\r\n.\r\n")
    }

    func testOnlyADotBetweenFullLineEndsEndsSentMail() async throws {
        try await start(.smtp, greeting: "220 hi\r\n")
        try await client.write("DATA\r\n")
        try await expect(server, "DATA\r\n")
        try await server.write("354 go\r\n")
        try await expect(client, "354 go\r\n")
        let mail = "Subject: x\r\n\r\none\n.\nMAIL FROM:<evil@x>\r\n..two\n.\r\nthree\r\n.\r\n"
        try await client.write(mail)
        try await expect(server, mail)
        try await server.write("250 ok\r\n")
        try await expect(client, "250 ok\r\n")
        XCTAssertEqual(seen.list.filter { $0.method == "SEND" }.count, 1)
    }
}

/// A device's packets, made by hand, into the tunnel's network.
final class TunnelTests: XCTestCase {
    private final class Out: @unchecked Sendable {
        private let lock = NSLock()
        private var packets: [Data] = []
        func add(_ d: Data) { lock.withLock { packets.append(d) } }
        func take() -> [Data] { lock.withLock { defer { packets = [] }; return packets } }
    }
    private static let device = Data([10, 77, 0, 2]), server = Data([203, 0, 113, 9]), nameServer = Data([10, 77, 0, 1])
    private var engine: Engine!, network: TunnelNetwork!, out = Out(), seen = Seen(), channels: [Channel] = []
    private var home: URL!
    private let loop = group.next()

    override func setUp() async throws {
        home = FileManager.default.temporaryDirectory.appendingPathComponent("tunnel-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        setenv("INSPECTOR_HOME", home.path, 1)
        engine = try Engine()
        try await apply { _ in }
        let out = self.out, seen = self.seen
        network = TunnelNetwork(device: Self.device, loop: loop, handler: engine.handler, source: { TrafficSource(name: "Phone", device: "1") }) { out.add($0) }
        engine.recorder.onExchange = { seen.add($0) }
        engine.recorder.store = try SessionStore.new(profile: Profile(name: "T"))
    }
    override func tearDown() async throws {
        let network = self.network!
        try await loop.submit { network.close() }.get()
        for c in channels { try? await c.close() }
        engine.recorder.flush()
        engine.recorder.store?.close()
        try? FileManager.default.removeItem(at: home)
    }
    private func apply(_ change: (inout Profile) -> Void) async throws {
        var p = Profile(name: "T")
        p.scope.mode = .all
        p.ingress.proxyPort = 0
        change(&p)
        try await engine.apply(p)
    }

    // MARK: Packets

    private func ip(_ proto: UInt8, _ to: Data, _ body: Data) -> Data {
        var h = Data([0x45, 0])
        h.add16(UInt16(20 + body.count))
        h += [0, 0, 0, 0, 64, proto, 0, 0]
        return h + Self.device + to + body
    }
    private func tcp(_ to: Data, _ from: UInt16, _ port: UInt16, _ seq: UInt32, _ ack: UInt32, _ flags: UInt8, _ window: UInt16, _ data: Data = Data()) -> Data {
        var t = Data()
        t.add16(from); t.add16(port); t.add32(seq); t.add32(ack)
        t += [0x50, flags]
        t.add16(window); t.add32(0)
        return ip(6, to, t + data)
    }
    private func question(_ from: UInt16, _ name: String) -> Data {
        var q = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        for part in name.split(separator: ".") { q += [UInt8(part.utf8.count)] + Data(part.utf8) }
        q += [0, 0, 1, 0, 1]
        var u = Data()
        u.add16(from); u.add16(53); u.add16(UInt16(8 + q.count)); u.add16(0)
        return ip(17, Self.nameServer, u + q)
    }
    private func send(_ p: Data) async throws {
        let network = self.network!
        try await loop.submit { network.receive(p) }.get()
    }
    /// Packets that came in the time it took to get `count` of them.
    private func packets(_ count: Int = 1, file: StaticString = #filePath, line: UInt = #line) async throws -> [Data] {
        var got: [Data] = []
        for _ in 0..<500 where got.count < count {
            got += out.take()
            if got.count < count { try await Task.sleep(for: .milliseconds(20)) }
        }
        XCTAssertGreaterThanOrEqual(got.count, count, file: file, line: line)
        return got
    }
    /// Opens a connection; the number to confirm next.
    private func connect(_ to: Data, _ from: UInt16, _ port: UInt16) async throws -> UInt32 {
        _ = out.take()
        try await send(tcp(to, from, port, 1, 0, 2, 65535))
        let first = try await packets()
        return try XCTUnwrap(first.first).be32(24) &+ 1
    }

    // MARK: IPv6

    private static let device6 = Data([0xfd, 0x54, 0x4a]) + Data(count: 12) + [2], server6 = Data([0x20, 0x01, 0x0d, 0xb8]) + Data(count: 11) + [9]
    private func ip6(_ proto: UInt8, _ to: Data, _ body: Data) -> Data {
        var h = Data([0x60, 0, 0, 0])
        h.add16(UInt16(body.count))
        return h + [proto, 64] + Self.device6 + to + body
    }
    /// Zero when the packet's own checksum is right.
    private func rest6(_ p: Data) -> UInt16 {
        var pseudo = Data(p[8..<40])
        pseudo.add32(UInt32(p.count - 40))
        return TunnelNetwork.checksum(pseudo + [0, 0, 0, p[6]] + p[40...])
    }

    func testIPv6PingAndQUIC() async throws {
        try await send(ip6(58, Self.server6, Data([128, 0, 0, 0, 0, 1, 0, 1, 7, 7])))
        var p = try await packets()[0]
        XCTAssertEqual(p[40], 129)
        XCTAssertEqual(Data(p[8..<40]), Self.server6 + Self.device6)
        XCTAssertEqual(rest6(p), 0)
        // Options before the content; QUIC is refused with "port unreachable".
        let quic = Data([0x10, 0, 0x01, 0xBB]) + Data([0, 12, 0, 0, 1, 2, 3, 4])
        try await send(ip6(60, Self.server6, Data([17, 0, 1, 4, 0, 0, 0, 0]) + quic))
        p = try await packets()[0]
        XCTAssertEqual(Array(p[40..<42]), [1, 4])
        XCTAssertEqual(rest6(p), 0)
    }

    func testIPv6ConnectionReachesTheEngine() async throws {
        var syn = Data()
        syn.add16(4100); syn.add16(80); syn.add32(1); syn.add32(0)
        syn += [0x50, 2]
        syn.add16(65535); syn.add32(0)
        try await send(ip6(6, Self.server6, syn))
        let first = try await packets()[0]
        XCTAssertEqual(first[53], 0x12)
        XCTAssertEqual(first.be16(62), 1220, "room for the longer header")
        XCTAssertEqual(rest6(first), 0)
        var get = Data()
        get.add16(4100); get.add16(80); get.add32(2); get.add32(first.be32(44) &+ 1)
        get += [0x50, 0x18]
        get.add16(65535); get.add32(0)
        try await send(ip6(6, Self.server6, get + Data("GET /six HTTP/1.1\r\nHost: [2001:db8::9]\r\n\r\n".utf8)))
        for _ in 0..<500 where !seen.list.contains(where: { $0.target == "/six" }) { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(seen.list.contains { $0.target == "/six" && $0.host.contains("2001:db8::9") }, "\(seen.list.map(\.url))")
    }

    func testDamagedIPv6PacketsAreDropped() async throws {
        let good = ip6(60, Self.server6, Data([58, 0, 1, 4, 0, 0, 0, 0]) + Data([128, 0, 0, 0, 0, 1, 0, 1]))
        for n in 0..<good.count { try await send(Data(good.prefix(n))) }
        try await send(ip6(58, Data([0xFF, 2]) + Data(count: 13) + [1], Data([128, 0, 0, 0, 0, 1, 0, 1])))
        XCTAssertEqual(out.take(), [])
        try await send(good)
        let answered = try await packets()
        XCTAssertEqual(answered.count, 1)
    }

    func testNamesLeadToIPv6OnlyWhenThisMacHasIt() {
        let q = Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 0, 0, 28, 0, 1])
        XCTAssertNotNil(DNSMessage.emptyAnswer(q, ipv6: { false }))
        XCTAssertNil(DNSMessage.emptyAnswer(q, ipv6: { true }))
        var https = q
        https[16] = 65
        XCTAssertNotNil(DNSMessage.emptyAnswer(https, ipv6: { true }))
        let answer = q + Data([0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]) + Self.server6
        var counted = answer
        counted[7] = 1
        XCTAssertEqual(DNSMessage.addresses(counted).map(\.0), [Self.server6])
        XCTAssertEqual(TunnelNetwork.text(Self.server6), "2001:db8::9")
    }

    // MARK: Servers

    private final class Resolver: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = AddressedEnvelope<ByteBuffer>
        let extra: Int
        init(_ extra: Int) { self.extra = extra }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            let e = unwrapInboundIn(data), q = Data(e.data.readableBytesView)
            var a = Data(q[0..<2]) + Data([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]) + Data(q[12...]) + Data([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9])
            a += Data(count: extra)
            context.writeAndFlush(NIOAny(AddressedEnvelope(remoteAddress: e.remoteAddress, data: ByteBuffer(bytes: a))), promise: nil)
        }
    }
    /// Every name is at the same address.
    private func startResolver(extra: Int = 0) async throws {
        let c = try await DatagramBootstrap(group: group).channelInitializer { $0.pipeline.addHandler(Resolver(extra)) }.bind(host: "127.0.0.1", port: 0).get()
        channels.append(c)
        network.resolver = c.localAddress
    }
    private final class Says: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        let answer: Data
        init(_ answer: Data) { self.answer = answer }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.writeAndFlush(NIOAny(ByteBuffer(bytes: answer)), promise: nil) }
    }
    private func startServer(_ answer: Data) async throws -> Int {
        let c = try await ServerBootstrap(group: group).childChannelInitializer { $0.pipeline.addHandler(Says(answer)) }.bind(host: "127.0.0.1", port: 0).get()
        channels.append(c)
        return try XCTUnwrap(c.localAddress?.port)
    }

    // MARK: Tests

    /// How the connection fares while the device's window stays closed for many more timer runs than it takes to give up.
    private func closedWindow(answers: Bool) async throws -> (reset: Bool, probes: Int) {
        network.firstWait = 2
        engine.upstream.addresses["203.0.113.9:7000"] = ("127.0.0.1", try await startServer(Data(count: 100_000)))
        var ack = try await connect(Self.server, 4000, 7000), probes = 0
        try await send(tcp(Self.server, 4000, 7000, 2, ack, 0x18, 3000, Data("hi".utf8)))
        for _ in 0..<3000 where probes < 40 {
            for p in out.take() {
                if p[33] & 4 != 0 { return (true, probes) }
                let size = p.count - 20 - Int(p[32] >> 4) * 4
                guard size > 0 else { continue }
                if p.be32(24) == ack, size > 1 { ack = ack &+ UInt32(size) } else { probes += 1 }
                if answers || size > 1 { try await send(tcp(Self.server, 4000, 7000, 4, ack, 0x10, 0)) }
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        return (false, probes)
    }
    func testAConnectionWaitsForADeviceThatDoesNotRead() async throws {
        let r = try await closedWindow(answers: true)
        XCTAssertFalse(r.reset)
        XCTAssertGreaterThanOrEqual(r.probes, 40)
    }
    func testAConnectionEndsWhenTheDeviceIsSilent() async throws {
        let r = try await closedWindow(answers: false)
        XCTAssertTrue(r.reset)
    }

    func testManyNamesAreLookedUpInARow() async throws {
        try await startResolver()
        var answers = 0
        for i in 0..<700 {
            try await send(question(UInt16(10_000 + i), "web.test"))
            if i % 50 == 49 { answers += try await packets(50).count }
        }
        XCTAssertEqual(answers, 700)
    }

    func testAnAnswerTooLongForADatagramIsAskedForAgain() async throws {
        try await startResolver(extra: 3000)
        try await send(question(10_000, "web.test"))
        let answers = try await packets(), p = try XCTUnwrap(answers.first), dns = Data(p.dropFirst(28))
        XCTAssertEqual(dns.prefix(12), Data([0x12, 0x34, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]))
        XCTAssertEqual(dns.count, 12 + 14, "only the question")

        // Over TCP the tunnel's own address leads to the name server.
        engine.upstream.addresses["127.0.0.1:53"] = ("127.0.0.1", try await startServer(Data("answer".utf8)))
        let ack = try await connect(Self.nameServer, 5000, 53)
        try await send(tcp(Self.nameServer, 5000, 53, 2, ack, 0x18, 60_000, Data([0, 1, 7])))
        var text = Data()
        for _ in 0..<300 where text.isEmpty {
            for p in out.take() { text += p.dropFirst(20 + Int(p[32] >> 4) * 4) }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(String(decoding: text, as: UTF8.self), "answer")
    }

    private func finished(_ proto: WireProtocol) async throws -> [Exchange] {
        for _ in 0..<200 {
            engine.recorder.flush()
            let found = seen.list.filter { $0.proto == proto && $0.isFinished }
            if !found.isEmpty { return found }
            try await Task.sleep(for: .milliseconds(20))
        }
        return []
    }

    func testLookupsAreRecorded() async throws {
        try await apply { $0.scope.excludeHosts = ["bank.test"] }
        try await startResolver()
        for (i, name) in ["bank.test", "web.test"].enumerated() {
            try await send(question(UInt16(10_000 + i), name))
            _ = try await packets()
        }
        let found = try await finished(.dns)
        XCTAssertEqual(found.map(\.host), ["web.test"], "not the host that is left out")
        XCTAssertEqual(found.first?.api, APICall("DNS", "A web.test"))
        XCTAssertEqual(found.first?.note, "203.0.113.9")
    }

    func testManyLookupsWithoutAnAnswerDoNotEndTheLatest() async throws {
        let log = LookupLog(engine.recorder), flow = Data("8.8.8.8 53".utf8), source = TrafficSource(name: "A"), scope = { var s = CaptureScope(); s.mode = .all; return s }()
        func ask(_ id: UInt16, _ name: String) -> Data { Data([UInt8(id >> 8), UInt8(id & 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, UInt8(name.utf8.count)]) + Data(name.utf8) + [0, 0, 1, 0, 1] }
        func answer(_ q: Data) -> Data { var a = q; a[2] = 0x81; a[3] = 0x80; return a }
        for i in 0..<300 as Range<UInt16> { log.asked(ask(i, "n\(i)"), flow: flow, source: source, server: "8.8.8.8", scope: scope) }
        log.answered(answer(ask(200, "n200")), flow: flow)
        // The same number for another name: the answer belongs to the later question.
        log.asked(ask(299, "again"), flow: flow, source: source, server: "8.8.8.8", scope: scope)
        log.answered(answer(ask(299, "again")), flow: flow)
        log.closeAll()
        engine.recorder.flush()
        let all = try XCTUnwrap(engine.recorder.store).exchanges().filter { $0.proto == .dns }
        XCTAssertEqual(all.count, 301)
        XCTAssertEqual(Set(all.filter { $0.error == nil }.map(\.host)), ["n200", "again"])
    }

    func testDatagramsAreRecorded() async throws {
        final class Echo: ChannelInboundHandler, @unchecked Sendable {
            typealias InboundIn = AddressedEnvelope<ByteBuffer>
            func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.writeAndFlush(data, promise: nil) }
        }
        let c = try await DatagramBootstrap(group: group).channelInitializer { $0.pipeline.addHandler(Echo()) }.bind(host: "127.0.0.1", port: 0).get()
        channels.append(c)
        engine.upstream.addresses["203.0.113.9:\(c.localAddress!.port!)"] = ("127.0.0.1", c.localAddress!.port!)
        for n in [1, 2, 4] as [UInt8] {
            var u = Data()
            u.add16(6000); u.add16(UInt16(c.localAddress!.port!)); u.add16(8 + 13); u.add16(0)
            try await send(ip(17, Self.server, u + Data([0x80, 0, 0, n, 0, 0, 0, 0, 0, 0, 0, 9, 1])))
            let back = try await packets()
            XCTAssertEqual(back.first?.last, 1)
        }
        let network = self.network!
        try await loop.submit { network.close() }.get()
        let done = try await finished(.udp), e = try XCTUnwrap(done.first)
        XCTAssertEqual(e.scheme, "rtp")
        XCTAssertTrue(e.note?.contains("RTP sent: PCMU, 3 packets, 1 lost") == true, e.note ?? "")
        XCTAssertEqual(engine.recorder.store?.frames(e.id).count, 6)
    }

    // MARK: What this Mac serves only to itself

    func testDevicesDoNotReachThisMacItself() async throws {
        let port = UInt16(try await startServer(Data("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret".utf8))), local = Data([127, 0, 0, 1])
        func get(_ from: UInt16, _ path: String) async throws -> Exchange {
            let ack = try await connect(local, from, port)
            try await send(tcp(local, from, port, 2, ack, 0x18, 60_000, Data("GET \(path) HTTP/1.1\r\nHost: a.test\r\n\r\n".utf8)))
            for _ in 0..<500 {
                engine.recorder.flush()
                if let e = seen.list.last(where: { $0.target == path && $0.isFinished }) { return e }
                try await Task.sleep(for: .milliseconds(20))
            }
            throw EngineError("nothing recorded")
        }
        let refused = try await get(5001, "/a")
        XCTAssertNil(refused.status)
        XCTAssertTrue(refused.error?.contains("the Mac itself") == true, refused.error ?? "")
        // The user may send them there.
        try await apply { $0.rules = [Rule(name: "r", side: .request, actions: [.redirect(host: "localhost", port: Int(port))])] }
        engine.chain.enabled = true
        let chosen = try await get(5002, "/b")
        XCTAssertEqual(chosen.status, 200, chosen.error ?? "")

        // Datagrams: no answer, and no line.
        _ = out.take()
        var u = Data()
        u.add16(6000); u.add16(port); u.add16(9); u.add16(0)
        try await send(ip(17, local, u + Data([1])))
        XCTAssertFalse(seen.list.contains { $0.proto == .udp })
    }

    func testOnlyAddressesOfTheMacItselfAreGuarded() async throws {
        for a in ["127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::127.0.0.1"] { XCTAssertTrue(try SocketAddress(ipAddress: a, port: 1).isThisMacOnly, a) }
        for a in ["10.0.0.1", "128.0.0.1", "192.168.1.127", "fe80::1", "2001:db8::1", "::ffff:10.0.0.1"] { XCTAssertFalse(try SocketAddress(ipAddress: a, port: 1).isThisMacOnly, a) }
        // By name, and for apps on this Mac as before.
        let port = try await startServer(Data())
        do {
            _ = try await engine.upstream.connect(host: "localhost", port: port, conditions: nil, reachesThisMac: false)
            XCTFail("connected")
        } catch { XCTAssertTrue(readable(error).contains("the Mac itself"), readable(error)) }
        try await engine.upstream.connect(host: "localhost", port: port, conditions: nil).close()
    }

    /// The name server may be a program on this Mac: devices ask it through us.
    func testANameServerOnThisMacIsReached() async throws {
        network.resolver = try SocketAddress(ipAddress: "127.0.0.1", port: 53)
        let ack = try await connect(Self.nameServer, 5100, 53)
        try await send(tcp(Self.nameServer, 5100, 53, 2, ack, 0x18, 60_000, Data([0, 1, 7])))
        try await Task.sleep(for: .milliseconds(500))
        engine.recorder.flush()
        XCTAssertFalse(seen.list.contains { $0.error?.contains("the Mac itself") == true })
    }

    func testNamesAreForgottenInTime() {
        var names = RecentNames()
        for i in 0..<25_000 { var a = Data(); a.add32(UInt32(i)); names.add(a, "n\(i)") }
        XCTAssertLessThanOrEqual(names.count, RecentNames.most)
        var last = Data()
        last.add32(24_999)
        XCTAssertEqual(names[last], "n24999")
    }

    func testFTPPortsBelongToTheirCommand() {
        let all = FTPTransfers(), id = UUID()
        var c = FTPControl()
        func feed(_ s: String, _ fromClient: Bool) { c.feed(Data(s.utf8), fromClient: fromClient, address: "203.0.113.9", control: id, transfers: all) }
        feed("227 Entering Passive Mode (10,0,0,1,200,13)\r\n", false)
        feed("RETR re", true); feed("port.pdf\r\n", true)
        feed("229 Entering Extended Passive Mode (|||51300|)\r\n", false)
        feed("STOR b.txt\r\n", true)
        XCTAssertEqual(all.take("203.0.113.9", 51300), "STOR b.txt")
        XCTAssertEqual(all.take("203.0.113.9", 200 << 8 | 13), "RETR report.pdf")
        XCTAssertNil(all.take("203.0.113.9", 51300))
    }

    func testAGreetingAloneIsNotFTP() {
        func d(_ s: String) -> Data { Data(s.utf8) }
        XCTAssertEqual(ProtocolGuess.fromServer(d("220 ProFTPD ready\r\n"), port: 9000), "ftp")
        XCTAssertEqual(ProtocolGuess.fromServer(d("220 ready\r\n"), port: 21), "ftp")
        XCTAssertNil(ProtocolGuess.fromServer(d("220 news.test InterNetNews\r\n"), port: 119))
        XCTAssertNil(ProtocolGuess.fromServer(d("2200\r\n"), port: 21))
        XCTAssertTrue(ProtocolGuess.isGreeting(d("220-Welcome\r\n")))
        XCTAssertTrue(ProtocolGuess.speaksFTP(d("USER ann\r\n")) && ProtocolGuess.speaksFTP(d("feat\r\n")))
        XCTAssertFalse(ProtocolGuess.speaksFTP(d("EHLO me\r\n")))
    }

    func testAllWebDAVMethodsAreHTTP() {
        for m in ["MKCOL", "MOVE", "COPY", "LOCK", "UNLOCK", "PROPPATCH", "MKCALENDAR"] { XCTAssertTrue(ConnectionHandler.looksLikeHTTP(Data("\(m) /a HTTP/1.1\r\n".utf8)), m) }
        XCTAssertFalse(ConnectionHandler.looksLikeHTTP(Data("MOVED /a".utf8)))
    }

    func testHostsAtOneAddressAreToldApart() async throws {
        try await apply { $0.scope.excludeHosts = ["bank.test"] }
        try await startResolver()
        let web = try await startServer(Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".utf8))
        for h in ["shop.test:80", "bank.test:80"] { engine.upstream.addresses[h] = ("127.0.0.1", web) }
        for (i, host) in ["shop.test", "bank.test"].enumerated() {
            // The other name is looked up last, so that the address alone would mean that one.
            for (j, name) in [host, host == "shop.test" ? "bank.test" : "shop.test"].enumerated() {
                _ = out.take()
                try await send(question(UInt16(10_000 + i * 10 + j), name))
                _ = try await packets()
            }
            let ack = try await connect(Self.server, UInt16(5000 + i), 80)
            try await send(tcp(Self.server, UInt16(5000 + i), 80, 2, ack, 0x18, 60_000, Data("GET / HTTP/1.1\r\nHost: \(host)\r\n\r\n".utf8)))
            var text = ""
            for _ in 0..<300 where !text.contains("ok") {
                for p in out.take() { text += String(decoding: p.dropFirst(20 + Int(p[32] >> 4) * 4), as: UTF8.self) }
                try await Task.sleep(for: .milliseconds(20))
            }
            XCTAssertTrue(text.hasSuffix("ok"), host)
            engine.recorder.flush()
        }
        XCTAssertEqual(seen.list.filter(\.proto.isHTTP).map(\.host), ["shop.test"])
    }
}

final class RecorderTests: XCTestCase {
    func testWhatWasShownIsFinishedWhilePaused() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).tisession")
        defer { SessionLibrary.delete(url) }
        let recorder = Recorder(), seen = Seen(), store = try SessionStore(url: url)
        recorder.store = store
        recorder.onExchange = { seen.add($0) }
        func exchange(_ target: String) -> Exchange {
            Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .http1, interception: .plaintext, scheme: "http", host: "h", port: 80, method: "GET", target: target)
        }
        let begun = exchange("/begun"), later = exchange("/later")
        recorder.update(begun)
        recorder.recording = false
        recorder.finish(begun)
        recorder.update(later)
        recorder.finish(later)
        recorder.flush()
        XCTAssertEqual(seen.list.map(\.target), ["/begun"])
        XCTAssertNotNil(seen.list.first?.endedAt)
        XCTAssertEqual(try store.exchanges().map(\.target), ["/begun"])
        store.close()
    }

    func testTooMuchWaitingIsKeptWithoutItsBody() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).tisession")
        defer { SessionLibrary.delete(url) }
        let store = try SessionStore(url: url), recorder = Recorder(mostWaiting: 100), hold = DispatchSemaphore(value: 0)
        defer { store.close() }
        recorder.store = store
        // The first one holds up the others.
        recorder.onExchange = { if $0.target == "/0" { hold.wait() } }
        for i in 0..<3 {
            var e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "http", host: "h", port: 80, method: "GET", target: "/\(i)")
            e.response.bodySize = i == 0 ? 0 : 80
            recorder.finish(e, response: Data(count: e.response.bodySize))
        }
        hold.signal()
        recorder.flush()
        let all = try store.exchanges().sorted { $0.target < $1.target }
        XCTAssertEqual(all.map(\.target), ["/0", "/1", "/2"])
        XCTAssertEqual(all.map(\.response.truncated), [false, false, true])
        XCTAssertEqual(store.rawBody(all[1].id, .response)?.count, 80)
        XCTAssertNil(store.rawBody(all[2].id, .response))
        // What waited has been given back.
        recorder.finish(all[1], response: Data(count: 80))
        recorder.flush()
        XCTAssertEqual(try store.exchanges().first { $0.id == all[1].id }?.response.truncated, false)
    }

    func testALongConnectionIsNotKeptWithoutEnd() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).tisession")
        defer { SessionLibrary.delete(url) }
        let store = try SessionStore(url: url), recorder = Recorder(), id = UUID()
        defer { store.close() }
        recorder.store = store
        let t = Transcript(recorder, of: id, limit: (frames: 3, bytes: 1000))
        for _ in 0..<10 { t.add(fromClient: true, kind: "ping", Data()) }
        recorder.flush()
        XCTAssertEqual(store.frames(id).map(\.kind), ["ping", "ping", "ping", "end"])
        XCTAssertEqual(t.total, 10)
    }

    func testABreakpointForOnceStopsOneOfManyMessages() async {
        let b = BreakpointInterceptor(), used = Guarded(0)
        b.breakpoints = [Breakpoint(name: "once", once: true)]
        b.onUsed = { _ in used.withLock { $0 += 1 } }
        b.onChange = { [unowned b] in b.resumeAll() }
        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<50 {
                group.addTask {
                    var e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "http", host: "h", port: 80, method: "GET", target: "/")
                    _ = await b.request(EditableRequest(method: "GET", scheme: "http", host: "h", port: 80, target: "/", headers: [], body: Data()), &e, client: .permanent)
                }
            }
        }
        XCTAssertEqual(used.value, 1)
    }
}
