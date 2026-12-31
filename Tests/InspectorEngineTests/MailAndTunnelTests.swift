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
    private var client: ByteStream!, server: ByteStream!, seen = Seen(), limit = 4 << 20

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
    private func start(_ kind: MailSession.Kind, greeting: String, rules: [Rule] = [], store: SessionStore? = nil, encrypted: Bool = true) async throws {
        let (c, engineClient) = try await pair(), (s, engineServer) = try await pair()
        (client, server) = (c, s)
        let chain = InterceptorChain(), interceptor = RuleInterceptor(), recorder = Recorder(), seen = self.seen
        interceptor.rules = rules
        chain.interceptors = [interceptor]
        chain.enabled = true
        recorder.onExchange = { seen.add($0) }
        recorder.store = store
        let session = MailSession(kind: kind, client: engineClient, server: engineServer, host: "h", port: 1, encrypted: encrypted,
                                  context: ConnectionContext(source: TrafficSource(name: "x")), chain: chain, recorder: recorder, bodyLimit: limit,
                                  upgradeServer: {}, upgradeClient: {})
        Task { try? await session.run(); engineClient.close(); engineServer.close() }
        try await server.write(greeting)
        try await expect(client, greeting)
    }
    override func tearDown() {
        client?.close(); server?.close()
        ownStore?.close()
        if let ownStore { try? FileManager.default.removeItem(at: ownStore.url.deletingLastPathComponent()) }
    }
    private var ownStore: SessionStore?
    /// Only what is stored is reported as finished.
    private func newStore() throws -> SessionStore {
        if let ownStore { return ownStore }
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("mail-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        ownStore = try SessionStore(url: home.appendingPathComponent("a.tisession"))
        return ownStore!
    }
    private func finished(_ count: Int) async throws -> [Exchange] {
        for _ in 0..<100 where seen.list.filter(\.isFinished).count < count { try await Task.sleep(for: .milliseconds(20)) }
        return seen.list.filter(\.isFinished)
    }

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

    /// The answer may be here before anybody asks for it.
    func testAnAppendAnsweredAtOnce() async throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("mail-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        let store = try SessionStore(url: home.appendingPathComponent("a.tisession"))
        defer { store.close(); try? FileManager.default.removeItem(at: home) }
        // Only what is stored is reported as finished.
        try await start(.imap, greeting: "* OK hi\r\n", store: store)
        for n in 1...20 {
            try await client.write("a\(n) APPEND Drafts {5}\r\n")
            try await expect(client, "+ Ready\r\n")
            try await client.write("hello\r\n")
            try await expect(server, "a\(n) APPEND Drafts {5}\r\n")
            try await server.write("+ go\r\na\(n) OK stored\r\n")
            try await expect(server, "hello\r\n")
            try await expect(client, "a\(n) OK stored\r\n")
        }
        for _ in 0..<100 where seen.list.filter({ $0.statusText == "OK stored" }).count < 20 { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertEqual(seen.list.map(\.statusText), Array(repeating: "OK stored", count: 20))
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

    private func sendMail(_ text: String) async throws {
        try await client.write("DATA\r\n")
        try await expect(server, "DATA\r\n")
        try await server.write("354 go\r\n")
        try await expect(client, "354 go\r\n")
        try await client.write(text + ".\r\n")
    }

    func testAChangedHeaderLeavesTheOthersAsTheyWere() async throws {
        try await start(.smtp, greeting: "220 hi\r\n", rules: [Rule(name: "h", actions: [.replaceInBody(find: "plan", with: "idea", regex: false), .setHeader(name: "X-A", value: "1")])])
        try await client.write("DATA\r\n")
        try await expect(server, "DATA\r\n")
        try await server.write("354 go\r\n")
        try await expect(client, "354 go\r\n")
        let head = Data("References: <a@x>\r\n <b@x>\r\nX-Name: caf".utf8) + [0xE9, 0x0D, 0x0A]
        try await client.write(head + Data("Subject: plan\r\n\r\nmy plan\r\n.\r\n".utf8))
        let wanted = head + Data("Subject: idea\r\nX-A: 1\r\n\r\nmy idea\r\n.\r\n".utf8)
        var got = Data()
        while !got.suffix(5).elementsEqual(Data("\r\n.\r\n".utf8)), let d = try await server.read(timeout: .seconds(5)) { got += d }
        XCTAssertEqual(got, wanted, String(decoding: got, as: UTF8.self))
    }

    func testAMessageWithoutHeadersKeepsItsTextWhenAHeaderIsSet() async throws {
        try await start(.smtp, greeting: "220 hi\r\n", rules: [Rule(name: "h", actions: [.setHeader(name: "X-A", value: "1")])])
        try await sendMail("hello\r\n")
        try await expect(server, "X-A: 1\r\n\r\nhello\r\n.\r\n")
    }

    func testAMessageWithoutAnAnswerIsRecorded() async throws {
        try await start(.smtp, greeting: "220 hi\r\n", store: newStore())
        try await sendMail("Subject: x\r\n\r\nbody\r\n")
        try await expect(server, "Subject: x\r\n\r\nbody\r\n.\r\n")
        server.close()
        let all = try await finished(1)
        XCTAssertEqual(all.count, 1)
        XCTAssertNotNil(all.first?.error)
    }

    func testTheClientHearsThatTheServerHungUp() async throws {
        for kind in [MailSession.Kind.smtp, .pop3] {
            try await start(kind, greeting: "220 hi\r\n")
            try await server.write("421 idle too long\r\n")
            server.close()
            try await expect(client, "421 idle too long\r\n")
            let end = try await client.read(timeout: .seconds(5))
            XCTAssertNil(end)
        }
    }

    func testReceivedMailPassesByteForByte() async throws {
        try await start(.pop3, greeting: "+OK\r\n")
        try await client.write("RETR 1\r\n")
        try await expect(server, "RETR 1\r\n")
        try await server.write("+OK\r\na\n.b\r\n..c\r\n.\r\n")
        try await expect(client, "+OK\r\na\n.b\r\n..c\r\n.\r\n")
    }

    func testAMultilineAnswerToLANG() async throws {
        try await start(.pop3, greeting: "+OK\r\n")
        try await client.write("LANG\r\n")
        try await expect(server, "LANG\r\n")
        try await server.write("+OK\r\nen English\r\n.\r\n")
        try await expect(client, "+OK\r\nen English\r\n.\r\n")
    }

    func testOurAnswerDoesNotLandInsideOneOfTheServer() async throws {
        try await start(.imap, greeting: "* OK hi\r\n")
        try await client.write("a1 FETCH 1 BODY[1]\r\n")
        try await expect(server, "a1 FETCH 1 BODY[1]\r\n")
        try await server.write("* 1 FETCH (BODY[1] {10}\r\n12345")
        try await expect(client, "* 1 FETCH (BODY[1] {10}\r\n12345")
        try await client.write("a2 APPEND Drafts {5}\r\n")
        try await Task.sleep(for: .milliseconds(300))
        try await server.write("67890)\r\n")
        try await expect(client, "67890)\r\n+ Ready\r\n")
    }

    func testAWholeMessageAfterAnotherPartIsSeen() async throws {
        try await start(.imap, greeting: "* OK hi\r\n", rules: [Rule(name: "b", side: .response, actions: [.replaceInBody(find: "plan", with: "ideas", regex: false)])], store: newStore())
        try await client.write("a1 FETCH 7 (BODY[HEADER] BODY[])\r\n")
        try await server.write("* 7 FETCH (BODY[HEADER] {14}\r\nSubject: x\r\n\r\n BODY[] {18}\r\nSubject: x\r\n\r\nplan)\r\n")
        try await expect(client, "* 7 FETCH (BODY[HEADER] {14}\r\nSubject: x\r\n\r\n BODY[] {19}\r\nSubject: x\r\n\r\nideas)\r\n")
        let all = try await finished(1)
        XCTAssertEqual(all.map(\.target), ["/7"])
    }

    func testBytesBeforeAReceivedMessageStay() async throws {
        try await start(.imap, greeting: "* OK hi\r\n")
        let line = Data("* 1 FETCH (ENVELOPE (\"caf".utf8) + [0xE9] + Data("\" \"about COMPRESS=DEFLATE\") BODY[] {2}\r\nhi)\r\n".utf8), other = Data("* 2 FETCH (ENVELOPE (\"about COMPRESS=DEFLATE\"))\r\n".utf8)
        try await server.write(line + other)
        var got = Data()
        while got.count < line.count + other.count, let d = try? await client.read(timeout: .seconds(3)) { got += d }
        XCTAssertEqual(got, line + other, String(decoding: got, as: UTF8.self))
    }

    func testTheAccountOfALogin() async throws {
        try await start(.imap, greeting: "* OK hi\r\n", store: newStore())
        var n = 0
        func account(_ login: String) async throws -> String? {
            n += 1
            try await client.write(login + "\r\n")
            try await expect(server, login + "\r\n")
            try await server.write("* \(n) FETCH (BODY[] {2}\r\nhi)\r\n")
            try await expect(client, "* \(n) FETCH (BODY[] {2}\r\nhi)\r\n")
            return try await finished(n).first { $0.target == "/\(n)" }?.mail?.account
        }
        let quoted = try await account(#"a LOGIN "jo \"x\" doe" pw"#), counted = try await account("a LOGIN {2+}\r\nme pw"), plain = try await account("a LOGIN me@x pw")
        XCTAssertEqual([quoted, counted, plain], ["jo \"x\" doe", "me", "me@x"])
    }

    func testMailOverTheLimitLeavesALine() async throws {
        limit = 1000
        let body = "Subject: big\r\n\r\n" + String(repeating: "0123456789\r\n", count: 200)
        try await start(.pop3, greeting: "+OK\r\n", store: newStore())
        try await client.write("RETR 1\r\n")
        try await expect(server, "RETR 1\r\n")
        try await server.write("+OK\r\n" + body + ".\r\n")
        try await expect(client, "+OK\r\n" + body + ".\r\n")
        try await start(.imap, greeting: "* OK hi\r\n", store: newStore())
        try await server.write("* 1 FETCH (BODY[] {\(body.utf8.count)}\r\n\(body))\r\n")
        try await expect(client, "* 1 FETCH (BODY[] {\(body.utf8.count)}\r\n\(body))\r\n")
        try await client.write("a APPEND Drafts {\(body.utf8.count)+}\r\n\(body)\r\n")
        try await expect(server, "a APPEND Drafts {\(body.utf8.count)+}\r\n\(body)\r\n")
        let all = try await finished(3)
        XCTAssertEqual(all.map(\.method), ["RETR", "FETCH", "APPEND"])
        XCTAssertTrue(all.allSatisfy { $0.note?.contains("over the size limit") == true })
        XCTAssertEqual(all.map { $0.request.bodySize + $0.response.bodySize }, Array(repeating: body.utf8.count, count: 3))
    }

    func testAClientThatLeavesInAMessageOverTheLimit() async throws {
        limit = 1000
        try await start(.smtp, greeting: "220 hi\r\n", store: newStore())
        try await client.write("DATA\r\n")
        try await expect(server, "DATA\r\n")
        try await server.write("354 go\r\n")
        try await expect(client, "354 go\r\n")
        let start = "Subject: big\r\n\r\n" + String(repeating: "0123456789\r\n", count: 200)
        try await client.write(start)
        client.close()
        try await expect(server, start)
        // It hears of it, and does not wait for the rest.
        let end = try await server.read(timeout: .seconds(5))
        XCTAssertNil(end)
        let all = try await finished(1)
        XCTAssertNotNil(all.first?.error)
    }

    func testDATAWithASpaceBehindIt() async throws {
        try await start(.smtp, greeting: "220 hi\r\n")
        try await client.write("DATA \r\n")
        try await expect(server, "DATA \r\n")
        try await server.write("354 go\r\n")
        try await expect(client, "354 go\r\n")
        try await client.write("Subject: x\r\n\r\nb\r\n.\r\n")
        try await expect(server, "Subject: x\r\n\r\nb\r\n.\r\n")
    }

    func testPipelinedLoginsAreShownAndMessagesAreNot() {
        func log(_ kind: MailSession.Kind, _ parts: [(Bool, String)]) -> String {
            var out = ""
            let log = MailLog(kind) { out += String(decoding: $1, as: UTF8.self) }
            for (c, s) in parts { log.feed(fromClient: c, Data(s.utf8)) }
            return out
        }
        let smtp = log(.smtp, [(true, "EHLO x\r\nAUTH LOGIN\r\n"), (false, "250 ok\r\n"), (false, "334 VXNlcm5hbWU6\r\n"), (true, "secret\r\n"), (false, "334 UGFzc3dvcmQ6\r\n"), (true, "secret\r\n"), (false, "235 ok\r\n"), (true, "QUIT\r\n")])
        XCTAssertTrue(smtp.hasSuffix("secret\r\n235 ok\r\nQUIT\r\n"), smtp)
        let pop = log(.pop3, [(true, "CAPA\r\nAUTH PLAIN\r\n"), (false, "+OK\r\n.\r\n+ \r\n"), (true, "secret\r\nRETR 1\r\n"), (false, "+OK\r\n+OK\r\nprivate\r\n.\r\n")])
        XCTAssertTrue(pop.contains("secret\r\nRETR 1"), pop)
        XCTAssertFalse(pop.contains("private"), "the answer to a login's line is not taken for that to RETR: \(pop)")
        let retr = log(.pop3, [(true, "PASS x\r\nRETR 1\r\n"), (false, "+OK\r\n+OK\r\nprivate\r\n.\r\n")])
        XCTAssertFalse(retr.contains("private"), retr)
        let bare = log(.smtp, [(true, "DATA\r\n"), (false, "354 go\r\n"), (true, "a\n.\r\nprivate\r\n.\r\n")])
        XCTAssertFalse(bare.contains("private"), bare)
    }

    func testGreetingsThatDoNotNameTheProtocol() {
        XCTAssertEqual(ProtocolGuess.mail(Data("+OK Dovecot ready.\r\n".utf8)), .pop3)
        XCTAssertEqual(ProtocolGuess.mail(Data("* OK Dovecot ready.\r\n".utf8)), .imap)
    }

    func testAnswersAfterTheClientEndedItsSide() async throws {
        try await start(.imap, greeting: "* OK hi\r\n", encrypted: false)
        try await client.write("a SELECT x\r\nb LOGOUT\r\n")
        await client.finish()
        try await expect(server, "a SELECT x\r\nb LOGOUT\r\n")
        let end = try await server.read(timeout: .seconds(5))
        XCTAssertNil(end)
        try await server.write("* BYE\r\nb OK\r\n")
        try await expect(client, "* BYE\r\nb OK\r\n")
    }

    func testSTARTTLSAfterARefusedLogin() async throws {
        try await start(.imap, greeting: "* OK hi\r\n", encrypted: false)
        for (command, answer) in [("a LOGIN me pw", "a NO use TLS"), ("b AUTHENTICATE PLAIN", "+ "), ("AAAA", "b NO use TLS")] {
            try await client.write(command + "\r\n")
            try await expect(server, command + "\r\n")
            try await server.write(answer + "\r\n")
            try await expect(client, answer + "\r\n")
        }
        try await client.write("c STARTTLS\r\n")
        try await expect(server, "c STARTTLS\r\n")
        // Sent with the answer, so only a session that knows of STARTTLS refuses it.
        try await server.write("c OK go\r\n* injected\r\n")
        try await expect(client, "")
        let end = try await client.read(timeout: .seconds(5))
        XCTAssertNil(end)
    }

    func testTheRecordOfASessionBeginsWithTheCommandThatShowedItIsMail() async throws {
        let (app, stream) = try await pair(), seen = Guarded("")
        let log = MailLog(.imap) { fromClient, d in seen.withLock { $0 += (fromClient ? ">" : "<") + String(decoding: d, as: UTF8.self) } }
        try await app.write("a AUTHENTICATE PLAIN\r\n")
        let first = try await stream.read(timeout: .seconds(5))
        await stream.unread(try XCTUnwrap(first))
        await stream.observe { log.feed(fromClient: $0, $1) }
        _ = try await stream.read(timeout: .seconds(5))
        try await stream.write("+ \r\n")
        try await app.write("AG1lAHB3\r\n")
        _ = try await stream.read(timeout: .seconds(5))
        XCTAssertEqual(seen.value, ">a AUTHENTICATE PLAIN\r\n<+ \r\n>AG1lAHB3\r\n")
        app.close()
        stream.close()
    }

    /// What `Splice` makes of two sides that the test speaks for.
    private func splice() async throws -> Task<Splice.End, Never> {
        let (c, engineClient) = try await pair(), (s, engineServer) = try await pair()
        (client, server) = (c, s)
        let log = StreamLog(Recorder(), ConnectionContext(source: TrafficSource(name: "x")), host: "h", port: 1, client: engineClient, server: engineServer, secure: false, limit: 1000)
        return Task { await Splice(engineClient, engineServer, log, findsMail: true, findsTLS: true, findsHTTP: true).run(early: Data()) }
    }

    func testAClientGoesOnAfterTheServerEndedItsSide() async throws {
        let task = try await splice()
        try await server.write("send it\r\n")
        await server.finish()
        try await expect(client, "send it\r\n")
        let end = try await client.read(timeout: .seconds(5))
        XCTAssertNil(end)
        for _ in 0..<3 {
            try await client.write("more")
            try await expect(server, "more")
        }
        await client.finish()
        let last = try await server.read(timeout: .seconds(5))
        XCTAssertNil(last)
        server.close()
        guard case .closed = await task.value else { return XCTFail() }
    }

    /// A MySQL client does not wait between its wish for TLS and the handshake: both may come at once.
    func testTheHandshakeRightBehindAWishForTLS() async throws {
        let wish = Data([32, 0, 0, 1, 0x85, 0xAE, 0xFF, 0x19, 0, 0, 0, 1, 0xFF]) + Data(count: 23)
        let hello = Data([0x16, 3, 1, 0, 47, 1, 0, 0, 43, 3, 3]) + Data(count: 32) + [0, 0, 2, 0x13, 1, 1, 0, 0, 0]
        for (greeting, isMySQL) in [(Data([74, 0, 0, 0, 10]) + Data("8.0.36".utf8) + Data(count: 67), true), (Data("welcome".utf8), false)] {
            let task = try await splice()
            try await server.write(greeting)
            _ = try await client.read(timeout: .seconds(5))
            try await client.write(wish + hello)
            let got = try await server.read(timeout: .seconds(5))
            XCTAssertEqual(got, isMySQL ? wish : wish + hello)
            client.close()
            server.close()
            if case .tls(let found) = await task.value { XCTAssertTrue(isMySQL); XCTAssertEqual(found, hello) } else { XCTAssertFalse(isMySQL) }
        }
    }

    func testAGreetingLikeThatOfAMailServer() async throws {
        let other = try await splice()
        try await server.write("+OK game 1.0\r\n")
        try await expect(client, "+OK game 1.0\r\n")
        try await server.write("tick\r\n")
        try await expect(client, "tick\r\n")
        try await client.write("no line end")
        try await expect(server, "no line end")
        client.close()
        server.close()
        guard case .closed = await other.value else { return XCTFail() }

        for (greeting, first, kind) in [("+OK Dovecot ready.\r\n", "CAPA\r\n", MailSession.Kind.pop3), ("* OK Dovecot ready.\r\n", "1 capability\r\n", .imap)] {
            let mail = try await splice()
            try await server.write(greeting)
            try await expect(client, greeting)
            try await client.write(first)
            guard case .mail(let found, let seen) = await mail.value else { return XCTFail(greeting) }
            XCTAssertEqual(found, kind)
            XCTAssertEqual(seen, Data(greeting.utf8))
        }
    }

    /// Taken for something else, the login would be recorded with its password.
    func testAFirstCommandInPiecesAfterSuchAGreeting() async throws {
        let mail = try await splice()
        try await server.write("* OK ready.\r\n")
        try await expect(client, "* OK ready.\r\n")
        for piece in ["a", "1 LO", "GIN me pw\r\n"] {
            try await client.write(piece)
            try await Task.sleep(for: .milliseconds(100))
        }
        guard case .mail(.imap, _) = await mail.value else { return XCTFail() }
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

    /// It is compared with what was confirmed, in numbers that go around every 4 GB.
    func testTheEndOfALossStaysNearOnALongDownload() {
        XCTAssertEqual(TunnelNetwork.recovery(5000, confirmed: 3000), 5000, "not made good yet")
        var recover: UInt32 = 5000, una = recover
        for _ in 0..<40 {
            una &+= 1 << 28
            recover = TunnelNetwork.recovery(recover, confirmed: una)
            XCTAssertEqual(recover, una, "nothing is lost")
        }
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
        let answer: Data, closes: Bool
        init(_ answer: Data, closes: Bool) { self.answer = answer; self.closes = closes }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            context.writeAndFlush(NIOAny(ByteBuffer(bytes: answer)), promise: nil)
            if closes { context.close(promise: nil) }
        }
    }
    private func startServer(_ answer: Data, closes: Bool = false) async throws -> Int {
        let c = try await ServerBootstrap(group: group).childChannelInitializer { $0.pipeline.addHandler(Says(answer, closes: closes)) }.bind(host: "127.0.0.1", port: 0).get()
        channels.append(c)
        return try XCTUnwrap(c.localAddress?.port)
    }

    // MARK: Tests

    func testAKeepaliveIsAnswered() async throws {
        engine.upstream.addresses["203.0.113.9:7000"] = ("127.0.0.1", try await startServer(Data("hi".utf8)))
        let ack = try await connect(Self.server, 4001, 7000)
        try await send(tcp(Self.server, 4001, 7000, 2, ack, 0x10, 65535))
        _ = out.take()
        try await send(tcp(Self.server, 4001, 7000, 1, ack, 0x10, 65535))
        let got = try await packets(), answer = try XCTUnwrap(got.first)
        XCTAssertEqual(answer[33], 0x10)
        XCTAssertEqual(answer.be32(28), 2)
        XCTAssertEqual(answer.count, 40)
    }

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

    /// The byte that asks at a closed window is thrown away; what is left must not wait for the slow timer once there is room.
    func testAWindowThatOpensIsFilledAtOnce() async throws {
        network.firstWait = 1000
        engine.upstream.addresses["203.0.113.9:7000"] = ("127.0.0.1", try await startServer(Data(count: 3100)))
        var ack = try await connect(Self.server, 4003, 7000), asked = false
        try await send(tcp(Self.server, 4003, 7000, 2, ack, 0x18, 3000, Data("hi".utf8)))
        for _ in 0..<1000 where !asked {
            for p in out.take() where p.count > 40 && p.be32(24) == ack {
                if p.count == 41 { asked = true } else { ack = ack &+ UInt32(p.count - 40) }
                try await send(tcp(Self.server, 4003, 7000, 4, ack, 0x10, 0))
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertTrue(asked)
        _ = out.take()
        try await send(tcp(Self.server, 4003, 7000, 4, ack, 0x10, 60_000))
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(out.take().filter { $0.be32(24) == ack }.map(\.count), [140])
    }

    /// Its answers take longer than the timer: nothing is lost, so hardly anything may be sent twice.
    func testADeviceThatIsFarAway() async throws {
        network.firstWait = 60
        let size = 150_000, way = 0.12
        engine.upstream.addresses["203.0.113.9:7000"] = ("127.0.0.1", try await startServer(Data(count: size)))
        var line: [(at: Date, packet: Data)] = [], early: [UInt32: Int] = [:], next: UInt32?, got = 0, sent = 0
        let end = Date().addingTimeInterval(20)
        try await send(tcp(Self.server, 4006, 7000, 1, 0, 2, 65535))
        while got < size, Date() < end {
            line += out.take().map { (Date().addingTimeInterval(way), $0) }
            while let first = line.first, first.at <= Date() {
                let p = line.removeFirst().packet, number = p.be32(24), count = p.count - 20 - Int(p[32] >> 4) * 4
                if p[33] & 2 != 0 {
                    if next == nil { next = number &+ 1; try await send(tcp(Self.server, 4006, 7000, 2, number &+ 1, 0x18, 65535, Data("hi".utf8))) }
                    continue
                }
                guard count > 0, var n = next else { continue }
                sent += count
                early[number] = count
                while let more = early.removeValue(forKey: n) { n = n &+ UInt32(more); got += more }
                next = n
                try await send(tcp(Self.server, 4006, 7000, 4, n, 0x10, 65535))
            }
            try await Task.sleep(for: .milliseconds(2))
        }
        XCTAssertEqual(got, size)
        XCTAssertLessThan(sent, size * 3 / 2)
    }

    /// Restarted, it may use the same port again: our answer lets it reset the old connection and ask again.
    func testADeviceThatForgotAConnectionHearsOfIt() async throws {
        engine.upstream.addresses["203.0.113.9:7000"] = ("127.0.0.1", try await startServer(Data("hi".utf8)))
        let ack = try await connect(Self.server, 4004, 7000)
        try await send(tcp(Self.server, 4004, 7000, 2, ack, 0x10, 65535))
        _ = out.take()
        try await send(tcp(Self.server, 4004, 7000, 900_000, 0, 2, 65535))
        let answers = try await packets(), answer = try XCTUnwrap(answers.first)
        XCTAssertEqual(answer[33], 0x10)
        XCTAssertEqual(answer.be32(28), 2)
        try await send(tcp(Self.server, 4004, 7000, 2, 0, 4, 0))
        _ = try await connect(Self.server, 4004, 7000)
    }

    func testAConnectionTheDeviceNeverClosesIsForgotten() async throws {
        network.lastWait = .milliseconds(100)
        LastWord.patience.withLock { $0 = .milliseconds(100) }
        defer { LastWord.patience.withLock { $0 = .seconds(60) } }
        engine.upstream.addresses["203.0.113.9:7000"] = ("127.0.0.1", try await startServer(Data("bye".utf8), closes: true))
        var ack = try await connect(Self.server, 4005, 7000), ended = false
        try await send(tcp(Self.server, 4005, 7000, 2, ack, 0x18, 65535, Data("hi".utf8)))
        for _ in 0..<500 where !ended {
            for p in out.take() where p.be32(24) == ack { ack = ack &+ UInt32(p.count - 40); if p[33] & 1 != 0 { ack = ack &+ 1; ended = true } }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(ended)
        try await send(tcp(Self.server, 4005, 7000, 4, ack, 0x10, 65535))
        try await Task.sleep(for: .seconds(1))
        _ = out.take()
        try await send(tcp(Self.server, 4005, 7000, 4, ack, 0x10, 65535))
        XCTAssertEqual(out.take().map { $0[33] & 4 }, [4], "not known any more")
    }

    private func datagram(_ from: UInt16, _ port: UInt16) -> Data {
        var u = Data()
        u.add16(from); u.add16(port); u.add16(9); u.add16(0)
        return ip(17, Self.server, u + [1])
    }
    func testVeryManyDatagramFlowsLeaveRoomForNames() async throws {
        try await startResolver()
        for i in 0..<600 { engine.upstream.addresses["203.0.113.9:\(20_000 + i)"] = ("127.0.0.1", 9) }
        for i in 0..<600 as Range<UInt16> { try await send(datagram(6000, 20_000 + i)) }
        try await send(question(10_000, "web.test"))
        let answers = try await packets()
        XCTAssertEqual(answers.first?.be16(20), 53)
    }

    /// The library closes a socket that could not send once, as while the network is away. The app keeps sending from the same port.
    func testADatagramFlowOutlivesAnOutage() async throws {
        let packet = datagram(6004, UInt16(try await startEcho())), network = self.network!
        try await send(packet)
        _ = try await packets()
        func child(_ o: Any, _ name: String) -> Any? { Mirror(reflecting: o).children.first { $0.label == name }?.value }
        let flows = try XCTUnwrap(child(network, "datagrams")), flow = try XCTUnwrap(Mirror(reflecting: flows).children.first.flatMap { child($0.value, "value") })
        try await XCTUnwrap(child(flow, "channel") as? Channel).close()
        try await send(packet)
        let answers = try await packets()
        XCTAssertEqual(answers.first?.last, 1)
        XCTAssertEqual(seen.list.filter { $0.proto == .udp }.count, 1, "one conversation")
    }

    /// No socket for lack of files: once there are some again, the same two ports work.
    func testADatagramFlowWithoutASocketIsNotKept() async throws {
        let port = UInt16(try await startEcho()), network = self.network!, packet = datagram(6001, port)
        try await loop.submit {
            var old = rlimit(), files: [Int32] = []
            getrlimit(RLIMIT_NOFILE, &old)
            var few = old
            few.rlim_cur = min(old.rlim_cur, 400)
            setrlimit(RLIMIT_NOFILE, &few)
            while case let f = dup(0), f >= 0 { files.append(f) }
            network.receive(packet)
            files.forEach { Darwin.close($0) }
            setrlimit(RLIMIT_NOFILE, &old)
        }.get()
        try await Task.sleep(for: .milliseconds(100))
        try await send(packet)
        let answers = try await packets()
        XCTAssertEqual(answers.first?.last, 1)
    }

    private final class Long: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = AddressedEnvelope<ByteBuffer>
        let answer: Data
        init(_ answer: Data) { self.answer = answer }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            context.writeAndFlush(NIOAny(AddressedEnvelope(remoteAddress: unwrapInboundIn(data).remoteAddress, data: ByteBuffer(bytes: answer))), promise: nil)
        }
    }
    func testALongDatagramArrivesInPieces() async throws {
        for size in [1252, 1253, 5000] {
            let answer = Data((0..<size).map { UInt8($0 % 251) })
            let c = try await DatagramBootstrap(group: group).channelInitializer { $0.pipeline.addHandler(Long(answer)) }.bind(host: "127.0.0.1", port: 0).get()
            channels.append(c)
            let port = try XCTUnwrap(c.localAddress?.port)
            engine.upstream.addresses["203.0.113.9:\(port)"] = ("127.0.0.1", port)
            engine.upstream.addresses["2001:db8::9:\(port)"] = ("127.0.0.1", port)
            try await send(datagram(6002, UInt16(port)))
            var got = try await packets(size <= 1252 ? 1 : (size + 8 + 1255) / 1256), whole = Data()
            for (i, p) in got.enumerated() {
                XCTAssertLessThanOrEqual(p.count, TunnelNetwork.mtu)
                XCTAssertEqual(TunnelNetwork.checksum(p.prefix(20)), 0)
                XCTAssertEqual(Int(p.be16(2)), p.count)
                XCTAssertEqual(p.be16(4), got[0].be16(4))
                XCTAssertEqual(Int(p.be16(6) & 0x1FFF) * 8, whole.count)
                XCTAssertEqual(p.be16(6) & 0x2000 != 0, i < got.count - 1)
                whole += p.dropFirst(20)
            }
            XCTAssertEqual(Data(whole.dropFirst(8)), answer)
            var pseudo = Self.server + Self.device + [0, 17]
            pseudo.add16(UInt16(whole.count))
            XCTAssertEqual(TunnelNetwork.checksum(pseudo + whole), 0)

            // The same over IPv6, where the pieces have a header of their own.
            var u = Data()
            u.add16(6003); u.add16(UInt16(port)); u.add16(9); u.add16(0)
            try await send(ip6(17, Self.server6, u + [1]))
            got = try await packets((size + 8 + 1231) / 1232)
            whole = Data()
            for (i, p) in got.enumerated() {
                XCTAssertLessThanOrEqual(p.count, TunnelNetwork.mtu)
                XCTAssertEqual(Int(p.be16(4)), p.count - 40)
                XCTAssertEqual([p[6], p[40]], [44, 17])
                XCTAssertEqual(Int(p.be16(42) & 0xFFF8), whole.count)
                XCTAssertEqual(p.be16(42) & 1 != 0, i < got.count - 1)
                XCTAssertEqual(p.be32(44), got[0].be32(44))
                whole += p.dropFirst(48)
            }
            XCTAssertEqual(Data(whole.dropFirst(8)), answer)
        }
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

    private final class Echo: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = AddressedEnvelope<ByteBuffer>
        func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.writeAndFlush(data, promise: nil) }
    }
    private func startEcho() async throws -> Int {
        let c = try await DatagramBootstrap(group: group).channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: 65_536)).channelOption(.socketOption(.so_sndbuf), value: 65_536)
            .channelInitializer { $0.pipeline.addHandler(Echo()) }.bind(host: "127.0.0.1", port: 0).get()
        channels.append(c)
        let port = try XCTUnwrap(c.localAddress?.port)
        engine.upstream.addresses["203.0.113.9:\(port)"] = ("127.0.0.1", port)
        return port
    }
    /// `body` in pieces of 1200 bytes, over IPv4 or IPv6.
    private func pieces(_ body: Data, number: UInt8, six: Bool = false) -> [Data] {
        stride(from: 0, to: body.count, by: 1200).map { at in
            let part = Data(body.dropFirst(at).prefix(1200)), isLast = at + 1200 >= body.count
            if six {
                var h = Data([17, 0])
                h.add16(UInt16(at) | (isLast ? 0 : 1))
                return ip6(44, Self.server6, h + [0, 0, 0, number] + part)
            }
            var p = ip(17, Self.server, part)
            p.set16(4, UInt16(number))
            p.set16(6, UInt16(at / 8) | (isLast ? 0 : 0x2000))
            return p
        }
    }

    func testALargeDatagramOfADeviceReachesTheServer() async throws {
        let port = UInt16(try await startEcho())
        engine.upstream.addresses["\(TunnelNetwork.text(Self.server6)):\(port)"] = ("127.0.0.1", Int(port))
        for (n, (size, six)) in [(1205, false), (20_000, false), (60_000, false), (20_000, true)].enumerated() {
            let content = Data((0..<size).map { UInt8(truncatingIfNeeded: $0 / 7) })
            var u = Data()
            u.add16(6100 + UInt16(n)); u.add16(port); u.add16(UInt16(8 + size)); u.add16(0)
            // In any order, and one of them twice.
            let sent = pieces(u + content, number: UInt8(n), six: six)
            for p in sent.reversed() + sent.prefix(1) { try await send(p) }
            let head = size < 1240 ? 20 : six ? 48 : 20, most = (TunnelNetwork.mtu - head) / 8 * 8
            let back = try await packets((8 + size + most - 1) / most).map { Data($0.dropFirst(head)) }
            XCTAssertEqual(back.reduce(Data(), +).dropFirst(8), content, "\(size) bytes, IPv\(six ? 6 : 4)")
        }
        let network = self.network!
        try await loop.submit { network.close() }.get()
        let all = try await finished(.udp)
        XCTAssertEqual(all.map(\.request.bodySize).sorted(), [1205, 20_000, 20_000, 60_000])
    }

    func testPiecesOfPackets() {
        var f = Fragments()
        let id = Data([1]), eight = Data(repeating: 1, count: 8), start = NIODeadline.now()
        XCTAssertNil(f.add(id, at: 8, isLast: true, Data([2]), now: start))
        XCTAssertNil(f.add(Data([2]), at: 0, isLast: false, eight, now: start), "of another packet")
        XCTAssertEqual(f.add(id, at: 0, isLast: false, eight, now: start), eight + [2])
        // Overlapping, or beyond the end: the packet is given up.
        XCTAssertNil(f.add(id, at: 0, isLast: false, eight + eight, now: start))
        XCTAssertNil(f.add(id, at: 8, isLast: true, eight, now: start))
        XCTAssertNil(f.add(id, at: 16, isLast: true, eight, now: start))
        // Too late.
        XCTAssertNil(f.add(Data([3]), at: 0, isLast: false, eight, now: start))
        XCTAssertNil(f.add(Data([3]), at: 8, isLast: true, eight, now: start + Fragments.patience))
        // Too many at once: the oldest makes room.
        f = Fragments()
        for i in 0...Fragments.most { XCTAssertNil(f.add(Data([UInt8(i)]), at: 0, isLast: false, eight, now: start + .milliseconds(Int64(i)))) }
        XCTAssertNil(f.add(Data([0]), at: 8, isLast: true, eight, now: start + .seconds(1)))
        XCTAssertNotNil(f.add(Data([UInt8(Fragments.most)]), at: 8, isLast: true, eight, now: start + .seconds(1)))
    }

    func testDatagramsAreRecorded() async throws {
        let port = UInt16(try await startEcho())
        for n in [1, 2, 4] as [UInt8] {
            var u = Data()
            u.add16(6000); u.add16(port); u.add16(8 + 13); u.add16(0)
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
        // One looked up again a moment ago is not among the oldest.
        names = RecentNames()
        names.add(last, "often")
        for i in 0..<30_000 { var a = Data(); a.add32(UInt32(i) + 100_000); names.add(a, "n"); if i % 1000 == 0 { names.add(last, "often") } }
        XCTAssertEqual(names[last], "often")
        for i in 0..<Int(RecentNames.most) / 2 - 1 { var a = Data(); a.add32(UInt32(i)); names.add(a, "n") }
        XCTAssertLessThanOrEqual(names.count, RecentNames.most)
    }

    func testFTPPortsBelongToTheirCommand() {
        let all = FTPTransfers(), id = UUID()
        var c = FTPControl()
        func feed(_ s: String, _ fromClient: Bool) { c.feed(Data(s.utf8), fromClient: fromClient, address: "203.0.113.9", host: "ftp.example", control: id, transfers: all) }
        feed("227 Entering Passive Mode (10,0,0,1,200,13)\r\n", false)
        feed("RETR re", true); feed("port.pdf\r\n", true)
        feed("229 Entering Extended Passive Mode (|||51300|)\r\n", false)
        feed("STOR b.txt\r\n", true)
        XCTAssertTrue(all.expects("203.0.113.9", address: nil, 51300) && all.expects("ftp.test", address: "203.0.113.9", 51300) && all.expects("ftp.example", address: nil, 51300))
        XCTAssertFalse(all.expects("203.0.113.9", address: nil, 1300) || all.expects("ftp.test", address: nil, 51300))
        XCTAssertEqual(all.take("203.0.113.9", 51300), "STOR b.txt")
        XCTAssertEqual(all.take("203.0.113.9", 200 << 8 | 13), "RETR report.pdf")
        XCTAssertNil(all.take("203.0.113.9", 51300))
        XCTAssertEqual(FTPControl.port("229 Entering Extended Passive Mode (|1|10.0.0.1|6275|)"), 6275)
        feed("229 Entering Extended Passive Mode (|||51301|)\r\n", false); feed("STOR c\r\n", true)
        feed("229 Entering Extended Passive Mode (|||51302|)\r\n", false)
        all.close(id)
        XCTAssertTrue(all.expects("ftp.example", address: nil, 51301), "a file may still be on its way")
        XCTAssertFalse(all.expects("ftp.example", address: nil, 51302), "never used")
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
        XCTAssertEqual(seen.list.filter(\.proto.isHTTP).map { $0.request.headers.first("Host") }, ["shop.test"])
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

    func testWhatIsStillOpenAtTheEndIsStored() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).tisession")
        defer { SessionLibrary.delete(url) }
        let recorder = Recorder(), store = try SessionStore(url: url)
        recorder.store = store
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .http1, interception: .plaintext, scheme: "ws", host: "h", port: 80, method: "GET", target: "/ws")
        recorder.update(e)
        e.status = 101
        recorder.update(e)
        recorder.close()
        recorder.finish(e)
        recorder.flush()
        let all = try store.exchanges()
        XCTAssertEqual(all.map(\.status), [101])
        XCTAssertNotNil(all.first?.endedAt)
        XCTAssertEqual(all.first?.note, "Still open when the session ended")
        store.close()
    }

    /// Its messages must have an exchange in either file, and what is stored later belongs to the new one.
    func testAWebSocketThatOutlivesItsSession() throws {
        let urls = (0..<2).map { _ in FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).tisession") }
        defer { urls.forEach(SessionLibrary.delete) }
        let recorder = Recorder(), old = try SessionStore(url: urls[0]), new = try SessionStore(url: urls[1]), seen = Seen()
        recorder.store = old
        func exchange(_ target: String) -> Exchange {
            Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "http", host: "h", port: 80, method: "GET", target: target)
        }
        let socket = exchange("/ws"), plain = exchange("/plain"), ended = exchange("/ended")
        for e in [socket, plain, ended] { recorder.update(e) }
        recorder.frame(Frame(id: 1, fromClient: true, kind: "text", data: Data("a".utf8)), of: socket.id)
        recorder.finish(ended)
        recorder.flush()
        recorder.onExchange = { seen.add($0) }
        var marked = socket
        marked.comment = "mine"
        XCTAssertEqual(recorder.turn(to: new, shown: [marked]) { seen.list.count }, 0)
        XCTAssertEqual(Set(seen.list.map(\.target)), ["/ws", "/plain"], "they go on in the new session")
        recorder.frame(Frame(id: 2, fromClient: true, kind: "text", data: Data("b".utf8)), of: socket.id)
        recorder.finish(socket)
        recorder.finish(plain)
        recorder.close()
        let before = try old.exchanges(), after = try new.exchanges()
        XCTAssertEqual(Set(before.map(\.target)), ["/ws", "/ended"])
        let kept = before.first { $0.id == socket.id }
        XCTAssertEqual(kept?.note, "Still open when the session ended")
        XCTAssertEqual(kept?.comment, "mine")
        XCTAssertEqual(Set(after.map(\.target)), ["/ws", "/plain"])
        XCTAssertEqual(old.frames(socket.id).map(\.id), [1])
        XCTAssertEqual(new.frames(socket.id).map(\.id), [2])
        old.close()
        new.close()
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
