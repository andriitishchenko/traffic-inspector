import CryptoKit
import InspectorCore
@testable import InspectorEngine
import NIOCore
import NIOEmbedded
import NIOHTTP1
import NIOHTTP2
import NIOPosix
import NIOSSL
import Security
import XCTest

/// The whole engine between real clients (curl, Python's mail and TLS libraries) and real servers.
final class EngineTests: XCTestCase, @unchecked Sendable {
    private var engine: Engine!
    private var store: SessionStore!
    private static let servers = try? Servers()

    override func setUp() async throws {
        let servers = try XCTUnwrap(Self.servers, "the test servers did not start")
        setenv("INSPECTOR_HOME", servers.home.path, 1)
        engine = try Engine()
        store = try SessionStore.new(profile: Profile(name: "Test"))
        engine.recorder.store = store
        engine.upstream.addresses = [
            "web.test:443": ("127.0.0.1", servers.ports["https"]!), "web.test:80": ("127.0.0.1", servers.ports["http"]!),
            "other.test:443": ("127.0.0.1", servers.ports["https"]!), "h2.test:443": ("127.0.0.1", servers.http2Port),
            "raw.test:7000": ("127.0.0.1", servers.rawPort),
            "mail.test:465": ("127.0.0.1", servers.ports["smtps"]!), "mail.test:587": ("127.0.0.1", servers.ports["smtp"]!),
            "talk.test:7001": ("127.0.0.1", servers.ports["talk"]!), "pg.test:5432": ("127.0.0.1", servers.ports["postgres"]!), "mail.test:2600": ("127.0.0.1", servers.ports["smtp"]!),
            "mail.test:993": ("127.0.0.1", servers.ports["imaps"]!), "mail.test:995": ("127.0.0.1", servers.ports["pop3s"]!),
            "mail.test:25": ("127.0.0.1", servers.ports["smtps"]!), "ftp.test:21": ("127.0.0.1", servers.ports["ftp"]!),
        ]
        try await start { _ in }
    }

    override func tearDown() async throws {
        await engine?.stop()
        store?.close()
    }

    /// Starts over with the usual test profile, changed by `change`.
    private func start(_ change: (inout Profile) -> Void) async throws {
        var p = Profile(name: "Test")
        p.scope.mode = .all
        p.ingress.proxyPort = 0
        p.tls.insecureUpstreamHosts = ["*.test"]
        change(&p)
        try await engine.apply(p)
        if !engine.isRunning { try await engine.start() }
    }

    private var ca: String { engine.authority.info.certificateURL.path }

    private func run(_ tool: String, _ arguments: [String]) async throws -> (status: Int32, out: String) {
        try await withCheckedThrowingContinuation { c in
            DispatchQueue.global().async {
                let p = Process(), pipe = Pipe()
                p.executableURL = URL(fileURLWithPath: tool)
                p.arguments = arguments
                p.standardOutput = pipe
                p.standardError = pipe
                do { try p.run() } catch { return c.resume(throwing: error) }
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                c.resume(returning: (p.terminationStatus, String(decoding: data, as: UTF8.self)))
            }
        }
    }

    private func curl(_ arguments: String..., trust: String? = nil) async throws -> (status: Int32, out: String) {
        try await run("/usr/bin/curl", ["-sS", "--max-time", "20", "-x", "http://127.0.0.1:\(engine.port)", "--cacert", trust ?? ca] + arguments)
    }

    private func client(_ what: String) async throws -> [String: Any] {
        let r = try await run(Servers.python, [Servers.fixture("clients.py"), what, String(engine.port), ca])
        XCTAssertEqual(r.status, 0, r.out)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(r.out.utf8)) as? [String: Any], r.out)
    }

    /// The recorded exchanges, once there are `count` of them.
    /// Without name lookups, which the VPN's devices make before each connection.
    private func recorded(_ count: Int = 1, file: StaticString = #filePath, line: UInt = #line) async throws -> [Exchange] {
        for _ in 0..<100 {
            engine.recorder.flush()
            let all = try store.exchanges().filter { $0.proto != .dns }
            if all.count >= count { return all.sorted { $0.startedAt < $1.startedAt } }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTFail("only \(try store.exchanges().count) of \(count) exchanges recorded", file: file, line: line)
        throw EngineError("missing exchanges")
    }

    private func json(_ s: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any], s)
    }

    // MARK: HTTP

    func testDecryptsHTTPSAndNamesTheProcess() async throws {
        let r = try await curl("https://web.test/echo?a=1", "-d", "user=me&note=hi")
        XCTAssertEqual(try json(r.out)["body"] as? String, "user=me&note=hi")
        let e = try await recorded()[0]
        XCTAssertEqual(e.url, "https://web.test/echo?a=1")
        XCTAssertEqual(e.method, "POST")
        XCTAssertEqual(e.status, 200)
        XCTAssertEqual(e.interception, .decrypted)
        XCTAssertEqual(e.source.name, "curl")
        XCTAssertNotNil(e.clientTLS)
        XCTAssertNotNil(e.serverTLS)
        XCTAssertEqual(store.body(e, .request), Data("user=me&note=hi".utf8))
        XCTAssertEqual(e.response.bodySize, store.rawBody(e.id, .response)?.count)
    }

    /// The app's own proxy may be encrypted itself: then the connection to the server is TLS in TLS.
    func testATunnelThroughAnEncryptedProxyIsRead() async throws {
        for proxy in ["http://web.test:80", "https://web.test:443"] {
            let r = try await run("/usr/bin/curl", ["-sS", "--max-time", "20", "--preproxy", "socks5h://127.0.0.1:\(engine.port)", "-x", proxy, "--proxy-cacert", ca, "--cacert", ca,
                                                    "https://h2.test:\(Self.servers!.http2Port)/inside"])
            XCTAssertEqual(r.out, "GET /inside ", proxy)
        }
        let all = try await recorded(4)
        XCTAssertEqual(all.map { "\($0.method) \($0.host) \($0.interception)" }, ["CONNECT web.test plaintext", "GET h2.test decrypted", "CONNECT web.test decrypted", "GET h2.test decrypted"])
    }

    func testPlainHTTPThroughTheProxy() async throws {
        let r = try await curl("http://web.test/a", "http://web.test/b")
        XCTAssertTrue(r.out.contains("\"/a\"") && r.out.contains("\"/b\""), r.out)
        let all = try await recorded(2)
        XCTAssertEqual(all.map(\.target), ["/a", "/b"])
        XCTAssertEqual(all[0].interception, .plaintext)
    }

    func testBodiesOfEveryFraming() async throws {
        let big = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data(repeating: 0x61, count: 3_000_000).write(to: big)
        defer { try? FileManager.default.removeItem(at: big) }
        let sent = try await curl("https://web.test/echo", "-H", "Transfer-Encoding: chunked", "--data-binary", "@\(big.path)", "-o", "/dev/null", "-w", "%{http_code}")
        XCTAssertEqual(sent.out, "200")
        let expect = try await curl("https://web.test/echo", "-H", "Expect: 100-continue", "--data-binary", "@\(big.path)", "-o", "/dev/null", "-w", "%{http_code} %{size_download}")
        XCTAssertTrue(expect.out.hasPrefix("200 "), expect.out)
        let chunked = try await curl("https://web.test/chunked")
        XCTAssertEqual(chunked.out, "data: 0\n\ndata: 1\n\ndata: 2\n\n")
        let head = try await curl("-I", "https://web.test/echo")
        XCTAssertTrue(head.out.contains("200"), head.out)
        let zipped = try await curl("--compressed", "https://web.test/gzip")
        XCTAssertEqual(zipped.out, #"{"secret":"value"}"#)
        let closed = try await curl("https://web.test/close")
        XCTAssertEqual(closed.out, "bye")
        let all = try await recorded(6)
        XCTAssertEqual(all[0].request.bodySize, 3_000_000)
        XCTAssertEqual(all[1].request.bodySize, 3_000_000)
        XCTAssertEqual(store.body(all[4], .response), Data(#"{"secret":"value"}"#.utf8))
        XCTAssertNil(all.first { $0.error != nil }?.error)
    }

    func testHTTP2OnBothSides() async throws {
        let r = try await curl("https://h2.test/one", "https://h2.test/two", "-d", "payload", "-w", "[%{http_version}]")
        XCTAssertEqual(r.out, "POST /one payload[2]POST /two payload[2]")
        let trailers = try await curl("-sD", "-", "https://h2.test/trailers")
        XCTAssertTrue(trailers.out.contains("grpc-status: 0"), trailers.out)
        let all = try await recorded(3)
        XCTAssertEqual(all[0].proto, .http2)
        XCTAssertEqual(all[0].host, "h2.test")
        XCTAssertEqual(all[2].response.trailers.first("grpc-status"), "0")
        XCTAssertEqual(all[0].flowID, all[1].flowID, "one connection")
    }

    func testHTTP2SwitchedOffFallsBack() async throws {
        try await start { $0.tls.http2 = false }
        let r = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{http_version}")
        XCTAssertEqual(r.out, "1.1")
    }

    func testEventsAreNotHeldBackEvenWithInterventions() async throws {
        try await start { $0.rules = [Rule(name: "header", side: .response, actions: [.setHeader(name: "X-Seen", value: "1"), .replaceInBody(find: "a", with: "b", regex: false)])] }
        engine.chain.enabled = true
        let answer = try await client("events")
        let times = try XCTUnwrap(answer["times"] as? [Double])
        XCTAssertEqual(times.count, 3)
        XCTAssertGreaterThan(times[2] - times[0], 0.7, "arrived together: \(times)")
    }

    func testWebSocketFrames() async throws {
        let r = try await client("ws")
        XCTAssertTrue((r["status"] as? String ?? "").contains("101"))
        XCTAssertEqual(r["first"] as? String, "hello")
        XCTAssertEqual(r["second"] as? Int, 1000)
        let e = try await recorded()[0]
        XCTAssertEqual(e.proto, .websocket)
        let frames = store.frames(e.id)
        XCTAssertEqual(frames.filter { $0.kind == "text" && $0.fromClient }.map { $0.data.count }, [5, 1000])
        XCTAssertEqual(frames.first?.data, Data("hello".utf8))
    }

    func testServerClosingAKeptConnectionIsNotSeenByTheApp() async throws {
        let r = try await client("keepalive")
        XCTAssertEqual(r["statuses"] as? [Int], [200, 200, 200])
    }

    func testUnknownProtocolIsRelayedAndRecorded() async throws {
        let r = try await client("raw")
        XCTAssertEqual(r["got"] as? String, "\u{1}\u{2}\u{3}binary")
        let e = try await recorded()[0]
        XCTAssertEqual(e.proto, .stream)
        XCTAssertEqual(store.rawBody(e.id, .request), Data([1, 2, 3]) + Data("binary".utf8))
    }

    private func messages(_ e: Exchange) -> [String] { store.frames(e.id).map { ($0.fromClient ? "> " : "< ") + String(decoding: $0.data, as: UTF8.self).trimmingCharacters(in: .newlines) } }

    func testAnyProtocolIsRecordedAndDecryptedFromTheMiddle() async throws {
        let r = try await client("talk")
        let lines = ["hello from the server", "echo plain words", "go", "echo secret words"]
        XCTAssertEqual(r["lines"] as? [String], lines)
        let e = try await recorded()[0]
        XCTAssertEqual(e.proto, .stream)
        XCTAssertEqual(e.interception, .decrypted)
        XCTAssertNotNil(e.clientTLS)
        XCTAssertNil(e.error)
        XCTAssertEqual(messages(e), ["< " + lines[0], "> plain words", "< " + lines[1], "> SECURE", "< go", "> secret words", "< " + lines[3]])
    }

    func testDatabaseIsNamedAndDecrypted() async throws {
        let r = try await client("postgres")
        XCTAssertEqual(r["got"] as? String, "R\0\u{3}\0\0user\0me\0\0")
        let e = try await recorded()[0]
        XCTAssertEqual(e.scheme, "postgres")
        XCTAssertEqual(e.interception, .decrypted)
        XCTAssertNotNil(store.rawBody(e.id, .request)?.range(of: Data("user\0me".utf8)))
    }

    func testRefusalInTheMiddleIsNoticedAndThenLetThrough() async throws {
        let r = try await client("postgres-refusing")
        XCTAssertEqual(r["got"] as? String, "R\0\u{3}\0\0user\0me\0\0")
        XCTAssertEqual(r["issuer"] as? Bool, true, "the server's own certificate")
        let all = try await recorded(3)
        XCTAssertTrue(all.contains { $0.interception == .refusedByApp })
        let last = try XCTUnwrap(all.last)
        XCTAssertTrue(last.note?.contains("the app refuses our certificate") == true, last.note ?? "")
        XCTAssertEqual(last.interception, .plaintext)
        XCTAssertNil(store.rawBody(last.id, .request)?.range(of: Data("user\0me".utf8)))
    }

    func testMailOnAnUnusualPort() async throws {
        let r = try await client("odd-smtp")
        XCTAssertNotNil(r["refused"], "\(r)")
        let all = try await recorded(2)
        XCTAssertEqual(all.map(\.method), [Exchange.sessionMethod, "SEND"])
        XCTAssertEqual(all[1].mail?.subject, "Secret plan")
        XCTAssertEqual(all.map(\.interception), [.decrypted, .decrypted])
    }

    func testMailWithTLSFromTheStartOnAPlainPort() async throws {
        let r = try await client("smtps-587")
        XCTAssertNotNil(r["refused"], "\(r)")
        let all = try await recorded(2)
        XCTAssertEqual(all.map(\.method), [Exchange.sessionMethod, "SEND"])
        XCTAssertEqual(all.map(\.interception), [.decrypted, .decrypted])
    }

    func testFTPFilesThatLookLikeOtherProtocols() async throws {
        for kind in ["ftp", "ftps"] { try await files(kind) }
    }
    private func files(_ kind: String) async throws {
        let r = try await client(kind), before = kind == "ftp" ? 0 : 21
        for (name, same) in r where name != "seconds" { XCTAssertEqual(same as? Bool, true, name) }
        XCTAssertLessThan(r["seconds"] as? Double ?? 99, 8, "nobody waits to see who speaks first")
        let all = try await recorded(before + 21).dropFirst(before), files = all.filter { $0.scheme == "ftp-data" }
        XCTAssertEqual(files.map(\.method), Array(repeating: ["STOR", "RETR"], count: 10).flatMap { $0 })
        XCTAssertEqual(all.count, 21, "no refusals")
    }

    func testSOCKS() async throws {
        let r = try await client("socks")
        XCTAssertTrue((r["status"] as? String ?? "").contains("200"), "\(r)")
        let e = try await recorded()[0]
        XCTAssertEqual(e.url, "https://web.test/socks")
    }

    func testUnreachableServerIsReported() async throws {
        let r = try await curl("http://127.0.0.1:1/x", "--noproxy", "", "-w", "%{http_code}")
        XCTAssertTrue(r.out.contains("502"), r.out)
        let e = try await recorded()[0]
        XCTAssertNotNil(e.error)
    }

    func testBadServerCertificateIsRefused() async throws {
        try await start { $0.tls.insecureUpstreamHosts = [] }
        let r = try await curl("https://web.test/")
        XCTAssertNotEqual(r.status, 0)
        let e = try await recorded()[0]
        XCTAssertTrue(e.error?.contains("certificate is not valid") == true, "\(e.error ?? "nil")")
    }

    // MARK: Scope and pinning

    func testAppsOutsideTheScopeAreNotTouched() async throws {
        try await start { $0.scope.mode = .selected }
        // Trusts only the server's own authority, so it would refuse ours.
        let r = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{http_code}", trust: Self.servers!.ca)
        XCTAssertEqual(r.out, "200")
        engine.recorder.flush()
        XCTAssertEqual(try store.exchanges().count, 0)
    }

    func testRefusedCertificateIsNoticedAndThenLetThrough() async throws {
        let first = try await curl("https://web.test/echo", trust: Self.servers!.ca)
        XCTAssertNotEqual(first.status, 0)
        let e = try await recorded()[0]
        XCTAssertEqual(e.interception, .refusedByApp)
        XCTAssertTrue(engine.pinning.isBypassed(app: "curl", host: "web.test"))
        let second = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{http_code}", trust: Self.servers!.ca)
        XCTAssertEqual(second.out, "200")
        let all = try await recorded(2)
        XCTAssertEqual(all[1].interception, .tunneled)
    }

    /// Opened ahead of need: two at once that are closed soon, and one that is closed after a while.
    func testUnusedConnectionsAreNoRefusal() async throws {
        let code = """
        import socket, ssl, sys, time
        def open():
            s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=10)
            s.sendall(b'CONNECT web.test:443 HTTP/1.1\\r\\n\\r\\n'); s.recv(1000)
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
            return c.wrap_socket(s, server_hostname='web.test')
        a = [open(), open()]
        for s in a: s.close()
        time.sleep(.3)
        s = open(); time.sleep(2.5); s.close()
        """
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-c", code, String(engine.port)]
        try p.run()
        let all = try await recorded(3)
        XCTAssertEqual(all.filter { $0.interception == .refusedByApp }.count, 2)
        XCTAssertEqual(all.filter { $0.note == "The app closed the connection without using it" }.count, 1)
        XCTAssertFalse(engine.pinning.all.isEmpty)
        XCTAssertFalse(engine.pinning.all.contains(where: \.bypassed))
    }

    func testAnotherProgramIsStillReadAfterARefusal() async throws {
        let first = try await curl("https://web.test/echo", trust: Self.servers!.ca)
        XCTAssertNotEqual(first.status, 0)
        // Another set of ciphers stands for another program.
        let second = try await curl("--ciphers", "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256", "--tls-max", "1.2", "https://web.test/echo", "-o", "/dev/null", "-w", "%{http_code}")
        XCTAssertEqual(second.out, "200")
        let third = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{http_code}", trust: Self.servers!.ca)
        XCTAssertEqual(third.out, "200")
        let all = try await recorded(3)
        XCTAssertEqual(all.map(\.interception), [.refusedByApp, .decrypted, .tunneled])
    }

    func testFingerprintIsOfTheProgramNotOfTheConnection() throws {
        func hello(_ suites: [UInt16], _ extensions: [(UInt16, [UInt8])]) throws -> ClientHello {
            func two(_ v: Int) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 255)] }
            let ext = extensions.flatMap { two(Int($0.0)) + two($0.1.count) + $0.1 }
            let body = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + two(suites.count * 2) + suites.flatMap { two(Int($0)) } + [1, 0] + two(ext.count) + ext
            let message = [1, 0] + two(body.count) + body
            return try XCTUnwrap(ClientHello(Data([0x16, 3, 1] + two(message.count) + message)))
        }
        func name(_ s: String) -> (UInt16, [UInt8]) { (0, [0, UInt8(s.utf8.count + 3), 0, 0, UInt8(s.utf8.count)] + Array(s.utf8)) }
        let one = try hello([0x0a0a, 0x1301, 0xc02f], [name("a.com"), (10, [1]), (0x1a1a, []), (13, [2])])
        let same = try hello([0xfafa, 0xc02f, 0x1301], [(13, [2]), name("bb.com"), (0x2a2a, []), (10, [1]), (41, [9])])
        XCTAssertEqual(one.serverName, "a.com")
        XCTAssertEqual(one.fingerprint, same.fingerprint)
        XCTAssertNotEqual(one.fingerprint, try hello([0x1301], [name("a.com"), (10, [1]), (13, [2])]).fingerprint)
        XCTAssertNil(ClientHello(Data([0x16, 3, 1, 0, 4, 1, 0, 0, 0])))
    }

    func testCertificateTestFindsAnAppThatAcceptsAnything() async throws {
        try await start { $0.tls.certificateTest = .wrongHost }
        let strict = try await curl("https://web.test/echo")
        XCTAssertNotEqual(strict.status, 0)
        let careless = try await curl("-k", "https://web.test/echo", "-o", "/dev/null")
        XCTAssertEqual(careless.status, 0)
        let all = try await recorded(2)
        XCTAssertTrue(all[0].note?.hasPrefix("Correct") == true, all[0].note ?? "")
        XCTAssertTrue(all.contains { $0.note?.hasPrefix("VULNERABLE") == true })
    }

    func testStartsAndChangesAtTheSameTimeLeaveOneOpenPort() async throws {
        var profiles: [Profile] = []
        for _ in 0..<6 {
            var p = engine.profile
            p.ingress.proxyPort = try await Self.unusedPort()
            profiles.append(p)
        }
        let engine = self.engine!
        await withTaskGroup(of: Void.self) { g in
            for p in profiles { g.addTask { try? await engine.start() }; g.addTask { try? await engine.apply(p) } }
        }
        XCTAssertEqual(engine.port, engine.profile.ingress.proxyPort)
        let r = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{http_code}")
        XCTAssertEqual(r.out, "200")
        await engine.stop()
        XCTAssertFalse(engine.isRunning)
    }

    func testFailuresAreInWords() async throws {
        let port = try await Self.unusedPort()
        engine.upstream.addresses["down.test:443"] = ("127.0.0.1", port)
        _ = try await curl("https://down.test/")
        let e = try await recorded()[0]
        XCTAssertTrue(e.error?.hasSuffix("cannot be reached: Connection refused") == true, e.error ?? "no error")
    }

    private static func unusedPort() async throws -> Int {
        let c = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton).bind(host: "127.0.0.1", port: 0).get()
        let port = c.localAddress!.port!
        try await c.close()
        return port
    }

    func testEveryCertificateMadeIsWellFormed() throws {
        let key = try CertificateFactory.makeKey()
        let root = try CertificateFactory.makeRoot(commonName: "Root")
        // One in 256 serial numbers starts with a zero byte, one in 512 needs one taken away.
        for i in 0..<1500 {
            let leaf = try CertificateFactory.makeLeaf(host: "h\(i).test", publicKey: SecKeyCopyPublicKey(key)!, caCertificate: root.certificate, caKey: root.privateKey)
            XCTAssertNoThrow(try NIOSSLCertificate(bytes: [UInt8](SecCertificateCopyData(leaf) as Data), format: .der), "certificate \(i)")
        }
    }

    // MARK: Interventions

    func testRulesChangeRequestAndResponseAndKeepTheOriginals() async throws {
        try await start {
            $0.rules = [
                Rule(name: "out", side: .request, actions: [.setHeader(name: "X-Added", value: "yes"), .replaceInBody(find: "old", with: "new value", regex: false)]),
                Rule(name: "in", side: .response, actions: [.setStatus(418), .setJSON(path: "secret", value: "\"changed\"")]),
            ]
        }
        engine.chain.enabled = true
        let echo = try await curl("https://web.test/echo", "-d", "old", "-w", "\n%{http_code}")
        let parts = echo.out.components(separatedBy: "\n")
        XCTAssertEqual(parts.last, "418")
        XCTAssertEqual(try json(parts[0])["body"] as? String, "new value")
        XCTAssertEqual((try json(parts[0])["headers"] as? [String: String])?["X-Added"], "yes")
        let zipped = try await curl("--compressed", "https://web.test/gzip")
        XCTAssertEqual(try json(zipped.out)["secret"] as? String, "changed")

        let all = try await recorded(2)
        XCTAssertEqual(all[0].appliedRules, ["out", "in"])
        XCTAssertEqual(store.body(all[0], .request), Data("new value".utf8))
        XCTAssertEqual(store.body(all[0], .request, original: true), Data("old".utf8))
        XCTAssertNil(all[0].originalRequest?.headers.first("X-Added"))
        XCTAssertEqual(store.body(all[1], .response, original: true), Data(#"{"secret":"value"}"#.utf8))
    }

    func testARuleThatFindsNoFieldSaysSo() async throws {
        try await start {
            $0.rules = [
                Rule(name: "typo", side: .response, actions: [.setJSON(path: "**.helth", value: "100")]),
                Rule(name: "half", side: .response, actions: [.setStatus(202), .setJSON(path: "none.here", value: "1")]),
                Rule(name: "works", side: .response, actions: [.setJSON(path: "**.secret", value: "100")]),
            ]
        }
        engine.chain.enabled = true
        let r = try await curl("--compressed", "https://web.test/gzip")
        XCTAssertEqual(try json(r.out)["secret"] as? Int, 100)
        let e = try await recorded(1)[0]
        XCTAssertEqual(e.appliedRules, ["half", "works"])
        XCTAssertEqual(e.note, "Rule “typo”: no JSON field “**.helth” in the response; Rule “half”: no JSON field “none.here” in the response")
    }

    func testRulesDoNothingUntilInterventionsAreOn() async throws {
        try await start { $0.rules = [Rule(name: "stub", actions: [.respond(status: 500, contentType: "text/plain", body: "no")])] }
        let r = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{http_code}")
        XCTAssertEqual(r.out, "200")
    }

    func testStubRedirectAndBlock() async throws {
        try await start {
            $0.rules = [
                Rule(name: "stub", filter: FilterQuery.parse("path:/stub"), actions: [.respond(status: 201, contentType: "text/plain", body: "stubbed")]),
                Rule(name: "move", filter: FilterQuery.parse("host:other.test"), actions: [.redirect(host: "web.test", port: nil)]),
                Rule(name: "block", filter: FilterQuery.parse("path:/blocked"), actions: [.block(.reset)]),
            ]
        }
        engine.chain.enabled = true
        let stub = try await curl("https://web.test/stub", "-w", "%{http_code}")
        XCTAssertEqual(stub.out, "stubbed201")
        let moved = try await curl("https://other.test/moved")
        XCTAssertEqual(try json(moved.out)["path"] as? String, "/moved")
        let blocked = try await curl("https://web.test/blocked")
        XCTAssertNotEqual(blocked.status, 0)
    }

    func testBreakpointHoldsEditsAndGoesOn() async throws {
        try await start { $0.breakpoints = [Breakpoint(name: "stop", onRequest: true, onResponse: true)] }
        engine.chain.enabled = true
        let engine = self.engine!
        engine.breakpoints.onChange = {
            for p in engine.breakpoints.paused {
                if var r = p.request { r.body = Data("edited".utf8); engine.breakpoints.decide(p.id, .resume(r, nil)) }
                if var r = p.response { r.status = 299; engine.breakpoints.decide(p.id, .resume(nil, r)) }
            }
        }
        for host in ["web.test", "h2.test"] {
            let r = try await curl("https://\(host)/echo", "-d", "typed", "-w", "|%{http_code}")
            XCTAssertTrue(r.out.contains("edited") && r.out.hasSuffix("|299"), r.out)
        }
    }

    func testNetworkConditions() async throws {
        try await start {
            $0.conditions.enabled = true
            $0.conditions.latencyMS = 300
        }
        engine.chain.enabled = true
        let slow = try await curl("https://web.test/echo", "-o", "/dev/null", "-w", "%{time_total}")
        XCTAssertGreaterThan(Double(slow.out.replacingOccurrences(of: ",", with: ".")) ?? 0, 0.6)
        try await start {
            $0.conditions.enabled = true
            $0.conditions.offline = true
        }
        let offline = try await curl("https://web.test/echo")
        XCTAssertNotEqual(offline.status, 0)
    }

    // MARK: Mail

    func testAHeldMailIsDroppedWhenItsClientLeaves() async throws {
        try await start { $0.breakpoints = [Breakpoint(name: "b")] }
        let s = try await engine.upstream.connect(host: "127.0.0.1", port: engine.port, conditions: nil), subject = "held \(UUID().uuidString)"
        // One answer to each line, and the greeting after CONNECT.
        for line in ["CONNECT mail.test:587 HTTP/1.1\r\n", "", "MAIL FROM:<a@mail.test>", "RCPT TO:<b@mail.test>", "DATA"] {
            if !line.isEmpty { try await s.write(line + "\r\n") }
            _ = try await s.read(timeout: .seconds(10))
        }
        engine.chain.enabled = true
        try await s.write("Subject: \(subject)\r\n\r\nbody\r\n.\r\n")
        func waits(_ what: String, _ check: () throws -> Bool) async throws {
            for _ in 0..<200 where try !check() { try await Task.sleep(for: .milliseconds(50)) }
            XCTAssertTrue(try check(), what)
        }
        try await waits("held") { engine.breakpoints.paused.contains { $0.exchange.mail?.subject == subject } }
        s.close()
        try await waits("dropped") { engine.breakpoints.paused.isEmpty }
        try await waits("recorded") {
            engine.recorder.flush()
            return try store.exchanges().contains { $0.statusText?.contains("hung up") == true }
        }
        engine.chain.enabled = false
        let received = try await curl("http://web.test/received")
        XCTAssertEqual(received.status, 0, received.out)
        XCTAssertFalse(received.out.contains(subject), received.out)
    }

    func testMailIsReadOnEveryProtocol() async throws {
        for (what, method) in [("smtps", "SEND"), ("smtp", "SEND")] {
            let r = try await client(what)
            XCTAssertNotNil(r["refused"], "\(what): \(r)")
            let last = try await recorded().last
            let e = try XCTUnwrap(last)
            XCTAssertEqual(e.method, method)
            XCTAssertEqual(e.mail?.subject, "Secret plan")
            XCTAssertEqual(e.mail?.account, "me@example.com")
            XCTAssertEqual(e.interception, .decrypted, what)
            XCTAssertEqual(e.status, 250)
        }
        let imap = try await client("imap")
        XCTAssertEqual((imap["append"] as? [String])?.first, "OK")
        XCTAssertEqual(imap["noop"] as? String, "OK")
        XCTAssertFalse("\(imap["capabilities"] ?? "")".contains("COMPRESS"))
        XCTAssertTrue((imap["fetched"] as? String ?? "").contains("Subject: Stored"))
        let pop = try await client("pop3")
        XCTAssertEqual((pop["lines"] as? [String])?.last, ".dot")
        let all = try await recorded(9)
        XCTAssertEqual(Set(all.map(\.proto)), [.smtp, .imap, .pop3])
        XCTAssertEqual(Set(all.map(\.method)), ["SEND", "FETCH", "APPEND", "RETR", Exchange.sessionMethod])
        // The connection itself: every command and answer, logins too, but without the messages.
        let sessions = all.filter { $0.method == Exchange.sessionMethod }.map { ($0, messages($0).joined(separator: "\n")) }
        XCTAssertEqual(sessions.count, 4)
        for (e, text) in sessions {
            XCTAssertEqual(e.interception, .decrypted, text)
            XCTAssertNil(e.error)
            for part in ["The plan", "hello"] { XCTAssertFalse(text.contains(part), text) }
        }
        XCTAssertTrue(sessions[1].1.contains("> STARTTLS\n< 220 go\n> ehlo"), sessions[1].1)
        XCTAssertTrue(sessions[1].1.contains(#/> AUTH PLAIN [A-Za-z0-9+\/=]{8,}\n< 235 ok\n> mail FROM:<me@example.com>/#), sessions[1].1)
        XCTAssertTrue(sessions[1].1.contains("‹message, "), sessions[1].1)
        XCTAssertTrue(sessions[2].1.contains(#/LOGIN .*password.*\n< /#), sessions[2].1)
        XCTAssertTrue(sessions[2].1.contains("(BODY[])\n< * 1 FETCH"), sessions[2].1)
        XCTAssertTrue(sessions[3].1.contains("> PASS password\n< +OK\n> RETR 1\n< +OK"), sessions[3].1)
    }

    /// Byte by byte and all at once must give the same, whatever the client sends ahead.
    func testMailLogShowsLoginsButNotMessages() {
        func log(_ kind: MailSession.Kind, _ parts: [(Bool, String)], whole: Bool) -> String {
            var out = ""
            let log = MailLog(kind) { out += ($0 ? "" : "< ") + String(decoding: $1, as: UTF8.self) }
            for (fromClient, text) in parts { if whole { log.feed(fromClient: fromClient, Data(text.utf8)) } else { for b in text.utf8 { log.feed(fromClient: fromClient, Data([b])) } } }
            return out
        }
        for whole in [true, false] {
            let imap = log(.imap, [(false, "* OK hi\r\n"), (true, "a LOGIN {2}\r\n"), (false, "+ go\r\n"), (true, "me {6}\r\n"), (false, "+ go\r\n"), (true, "secret\r\n"),
                                   (false, "a OK in\r\n"), (true, "b AUTHENTICATE XOAUTH2 secret\r\n"), (false, "+ err\r\n"), (true, "secret\r\n"), (false, "b NO\r\n"), (true, "c NOOP\r\n")], whole: whole)
            XCTAssertTrue(imap.contains("a LOGIN {2}\r\n< + go\r\nme {6}\r\n< + go\r\nsecret\r\n"), imap)
            XCTAssertTrue(imap.contains("b AUTHENTICATE XOAUTH2 secret\r\n< + err\r\nsecret\r\n"), imap)
            let append = log(.imap, [(true, "a APPEND {5}\r\nDraft {7}\r\nprivate\r\n")], whole: whole)
            XCTAssertEqual(append, "a APPEND {5} ‹5 bytes›\r\n {7} ‹7 bytes›\r\n\r\n")
            XCTAssertTrue(imap.hasSuffix("< b NO\r\nc NOOP\r\n"), imap)
            let smtp = log(.smtp, [(false, "220 x\r\n"), (true, "AUTH LOGIN\r\n"), (false, "334 VXNlcm5hbWU6\r\n"), (true, "secret\r\n"), (false, "334 UGFzc3dvcmQ6\r\n"), (true, "secret\r\n"), (false, "235 ok\r\n"),
                                   (true, "MAIL FROM:<a>\r\nRCPT TO:<b>\r\nDATA\r\n"), (false, "250 ok\r\n550 no\r\n354 go\r\n"), (true, "AUTH private\r\n..\r\n.\r\nQUIT\r\n")], whole: whole)
            XCTAssertTrue(smtp.contains("334 VXNlcm5hbWU6\r\nsecret\r\n"), smtp)
            XCTAssertFalse(smtp.contains("private"), smtp)
            XCTAssertTrue(smtp.hasSuffix("‹message, 18 bytes›\r\n.\r\nQUIT\r\n"), smtp)
            let pop = log(.pop3, [(false, "+OK hi\r\n"), (true, "USER me\r\n"), (false, "+OK\r\n"), (true, "PASS secret\r\n"), (false, "+OK\r\n"), (true, "RETR 1\r\nQUIT\r\n"), (false, "+OK\r\nprivate\r\n.\r\n+OK bye\r\n")], whole: whole)
            XCTAssertTrue(pop.contains("PASS secret\r\n"), pop)
            XCTAssertFalse(pop.contains("private"), pop)
            XCTAssertTrue(pop.contains("‹message, 9 bytes›"), pop)
            XCTAssertTrue(pop.hasSuffix("+OK bye\r\n"), pop)
        }
    }

    func testMailIsBlockedBeforeTheServerHasIt() async throws {
        try await start { $0.rules = [Rule(name: "no plans", filter: FilterQuery.parse("subject:plan"), actions: [.block(.reset)])] }
        engine.chain.enabled = true
        let before = try await curl("http://web.test/received")
        let smtp = try await client("smtps")
        XCTAssertEqual(smtp["code"] as? Int, 554)
        let imap = try await client("imap")
        XCTAssertEqual((imap["append"] as? [String])?.first, "NO")
        XCTAssertEqual(imap["noop"] as? String, "OK", "the connection goes on")
        let after = try await curl("http://web.test/received")
        XCTAssertEqual(before.out, after.out, "the server got a blocked message")
    }

    func testMailBodyIsRewritten() async throws {
        try await start { $0.rules = [Rule(name: "soften", actions: [.replaceInBody(find: "The plan", with: "Nothing at all", regex: false)])] }
        engine.chain.enabled = true
        _ = try await client("smtp")
        _ = try await client("imap")
        let received = try await curl("http://web.test/received")
        XCTAssertEqual(received.out.components(separatedBy: "Nothing at all\\r\\n.starts with a dot").count - 1, 2, received.out)
    }

    // MARK: Devices

    func testProxyProfileForAPhone() async throws {
        func get(_ query: String) async throws -> (status: Int32, out: String) { try await run("/usr/bin/curl", ["-sSf", "http://127.0.0.1:\(engine.port)/proxy.mobileconfig\(query)"]) }
        let r = try await get("?network=Caf%C3%A9+%26+%3Cb%3E%2B1")
        let root = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(r.out.utf8), format: nil) as? [String: Any], r.out)
        let wifi = try XCTUnwrap((root["PayloadContent"] as? [[String: Any]])?.first)
        XCTAssertEqual(wifi["PayloadType"] as? String, "com.apple.wifi.managed")
        XCTAssertEqual(wifi["SSID_STR"] as? String, "Café & <b>+1")
        XCTAssertEqual(wifi["ProxyType"] as? String, "Manual")
        XCTAssertEqual(wifi["ProxyServer"] as? String, "127.0.0.1")
        XCTAssertEqual(wifi["ProxyServerPort"] as? Int, engine.port)
        XCTAssertNil(wifi["Password"])
        // The network this Mac is in stands in the form, as it is at that moment.
        engine.networkName = { "Tom \"&\" <Co>" }
        let page = try await run("/usr/bin/curl", ["-sS", "http://127.0.0.1:\(engine.port)/"])
        XCTAssertTrue(page.out.contains("value=\"Tom &quot;&amp;&quot; &lt;Co&gt;\""), page.out)
        // Its own profile: removing it keeps the certificate.
        let certificate = try await run("/usr/bin/curl", ["-sS", "http://127.0.0.1:\(engine.port)/ca.mobileconfig"])
        let other = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(certificate.out.utf8), format: nil) as? [String: Any])
        for key in ["PayloadIdentifier", "PayloadUUID"] { XCTAssertNotEqual(root[key] as? String, other[key] as? String) }
        XCTAssertNotNil(UUID(uuidString: root["PayloadUUID"] as? String ?? ""))
        for bad in ["", "?network=", "?network=" + String(repeating: "a", count: 33)] {
            let refused = try await get(bad)
            XCTAssertEqual(refused.status, 22, bad)
        }
    }

    func testSetupPage() async throws {
        let page = try await curl("http://\(SetupPage.magicHost)/")
        XCTAssertTrue(page.out.contains(engine.authority.info.fingerprint))
        let pem = try await curl("http://\(SetupPage.magicHost)/ca.pem")
        XCTAssertEqual(pem.out, engine.authority.pem)
        let direct = try await run("/usr/bin/curl", ["-sS", "http://127.0.0.1:\(engine.port)/ca.mobileconfig"])
        XCTAssertTrue(direct.out.contains("com.apple.security.root"))
        XCTAssertFalse(direct.out.contains("PRIVATE KEY"))
    }

    func testBLAKE2s() {
        XCTAssertEqual(BLAKE2s.hash(Data("abc".utf8)).map { String(format: "%02x", $0) }.joined(), "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    }

    func testReplayedPacketsAreDropped() {
        let k = SymmetricKey(size: .bits256)
        var s = WireGuardCrypto.Session(localIndex: 1, remoteIndex: 2, receiveKey: k, sendKey: k)
        XCTAssertEqual([0, 0, 5, 3, 3, 5, 100, 5, 99].map { s.accept($0) }, [true, false, true, true, false, false, true, false, true])
    }

    /// What a device got through a tunnel.
    private func checkUse(_ out: [String: Any], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(out["ping"] as? String, "abcd", file: file, line: line)
        XCTAssertEqual(out["aaaa"] as? Int, 0, file: file, line: line)
        XCTAssertEqual(out["a"] as? [Int], [203, 0, 113, 5], file: file, line: line)
        XCTAssertEqual(out["quic"] as? [Int], [1, 3, 3], file: file, line: line)
        XCTAssertEqual(out["status"] as? Int, 200, file: file, line: line)
        let whole = Data((0..<60000).map { UInt8($0 * 7 % 251) })
        XCTAssertEqual(out["sha"] as? String, SHA256.hash(data: whole).map { String(format: "%02x", $0) }.joined(), file: file, line: line)
    }

    private func throughWireGuard(loss: Int) async throws {
        try await start {
            $0.ingress.allowDevices = true
            $0.ingress.wireGuardEnabled = true
            $0.ingress.wireGuardPort = 0
            $0.conditions.enabled = loss > 0
            $0.conditions.lossPercent = Double(loss)
        }
        engine.chain.enabled = true
        engine.upstream.addresses["web.test:80"] = ("127.0.0.1", Self.servers!.ports["http"]!)
        let server = try XCTUnwrap(engine.wireGuard)
        server.network.reachesIPv6 = { false }
        server.network.resolver = try SocketAddress(ipAddress: "127.0.0.1", port: Self.servers!.ports["dns"]!)
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try XCTUnwrap(engine.wireGuardConfiguration(address: "127.0.0.1")).write(to: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: file) }
        let r = try await run(Servers.python, [Servers.fixture("wireguard.py"), file.path, String(loss)])
        XCTAssertEqual(r.status, 0, r.out)
        checkUse(try json(r.out))
        let e = try await recorded()[0]
        XCTAssertEqual(e.host, "web.test")
        XCTAssertNotNil(e.source.device)
    }

    func testWireGuard() async throws { try await throughWireGuard(loss: 0) }
    func testWireGuardLosingPackets() async throws { try await throughWireGuard(loss: 10) }

    func testWireGuardKeepsTheOldSessionUntilTheNewOneIsUsed() async throws {
        try await start { $0.ingress.allowDevices = true; $0.ingress.wireGuardEnabled = true; $0.ingress.wireGuardPort = 0 }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try XCTUnwrap(engine.wireGuardConfiguration(address: "127.0.0.1")).write(to: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: file) }
        let r = try await run(Servers.python, [Servers.fixture("wireguard_lost.py"), file.path, "0"])
        XCTAssertEqual(r.out.trimmingCharacters(in: .whitespacesAndNewlines), #"["ok", "ok", "ok"]"#)
    }

    // MARK: Handing a connection over to HTTP/2

    private final class Ends: ChannelInboundHandler { typealias InboundIn = ByteBuffer; var count = 0; func channelInactive(context: ChannelHandlerContext) { count += 1; context.fireChannelInactive() } }

    /// The end of a connection that comes at any moment around the handover reaches the new handlers once. Twice stopped the program.
    func testConnectionEndingWhileItIsHandedOver() throws {
        enum When: CaseIterable { case before, halfBefore, during, whileReplaying, after }
        final class CloseOnRead: ChannelInboundHandler { typealias InboundIn = ByteBuffer; func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.close(promise: nil) } }
        for when in When.allCases {
            for http2 in [true, false] {
                let bridge = StreamBridge(), ends = Ends(), channel = EmbeddedChannel(handler: bridge)
                try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1)).wait()
                if when == .whileReplaying { try channel.writeInbound(ByteBuffer(string: "PRI")) }
                // A real channel says it at once and removes the handlers a moment later; the embedded one does both together.
                if when == .before { channel.pipeline.fireChannelInactive() }
                if when == .halfBefore { channel.pipeline.fireUserInboundEventTriggered(ChannelEvent.inputClosed) }
                try bridge.handOver(channel) { c in
                    if http2 { try channel.pipeline.syncOperations.addHandler(NIOHTTP2Handler(mode: .server, eventLoop: c.eventLoop, connectionConfiguration: .init(), streamConfiguration: .init()) { $0.close() }) }
                    if when == .whileReplaying { try channel.pipeline.syncOperations.addHandler(CloseOnRead(), position: .after(bridge)) }
                    try channel.pipeline.syncOperations.addHandler(ends)
                    if when == .during { channel.pipeline.fireChannelInactive() }
                }
                channel.embeddedEventLoop.run()
                if when == .after { channel.close(promise: nil); channel.embeddedEventLoop.run() }
                if when != .before, when != .during { XCTAssertFalse(channel.isActive, "\(when)") }
                XCTAssertEqual(ends.count, 1, "\(when), HTTP/2: \(http2)")
            }
        }
    }

    // MARK: The built-in VPN

    private func startVPN() async throws {
        engine.vpnPorts = (0, 0)
        for d in engine.vpnDevices.all { try engine.vpnDevices.remove(d.id) }
        try await start { $0.ingress.allowDevices = true; $0.ingress.vpnEnabled = true }
        engine.upstream.addresses["web.test:80"] = ("127.0.0.1", Self.servers!.ports["http"]!)
        try XCTUnwrap(engine.vpn).reachesIPv6 = { false }
        try XCTUnwrap(engine.vpn).resolver = try SocketAddress(ipAddress: "127.0.0.1", port: Self.servers!.ports["dns"]!)
    }

    private func connect(_ d: VPNDevice, _ steps: [String], secret: String? = nil, cipher: String = "gcm", loss: Int = 0) async throws -> [String: Any] {
        let ports = try XCTUnwrap(engine.vpn).localPorts
        let c: [String: Any] = ["ike": ports.ike, "nat": ports.nat, "identity": d.identifier, "secret": secret ?? d.secret, "cipher": cipher, "loss": loss, "do": steps]
        let r = try await run(Servers.python, [Servers.fixture("ikev2.py"), String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)])
        XCTAssertEqual(r.status, 0, r.out)
        return try json(String(r.out.split(separator: "\n").last ?? ""))
    }

    func testVPNForSeveralDevicesAtOnce() async throws {
        try await startVPN()
        let phone = try engine.vpnDevices.add(name: "Phone"), vm = try engine.vpnDevices.add(name: "VM")
        async let one = connect(phone, ["use", "rekey", "use", "rekey-ike", "rekey", "use", "alive", "repeat", "six"])
        async let two = connect(vm, ["use", "leave"], cipher: "cbc")
        let (a, b) = try await (one, two)
        XCTAssertEqual(a["ping6"] as? String, "abcd", "IPv6 through the encrypted packets")
        for out in [a, b] {
            checkUse(try XCTUnwrap(out["use"] as? [String: Any]))
            XCTAssertEqual(out["same"] as? Bool, true)
            XCTAssertEqual(out["dns"] as? [Int], [10, 78, 0, 1])
            XCTAssertEqual(out["six"] as? Int, 17)
        }
        XCTAssertNotEqual(a["address"] as? [Int], b["address"] as? [Int])
        for key in ["rekeyed", "rekeyed-ike", "alive", "repeated", "moved"] { XCTAssertEqual(a[key] as? Bool, true, key) }
        XCTAssertNil(a["replayed"])
        XCTAssertEqual(b["left"] as? Bool, true)
        let all = try await recorded(4)
        XCTAssertEqual(Dictionary(grouping: all, by: \.source.name).mapValues(\.count), ["Phone": 3, "VM": 1])
        XCTAssertEqual(Set(all.map(\.source.device)), ["127.0.0.1"])
        XCTAssertEqual(engine.vpnDevices.connected, [phone.id], "the one that left is gone, the other did not say so")
    }

    func testVPNRefusesStrangers() async throws {
        try await startVPN()
        let phone = try engine.vpnDevices.add(name: "Phone")
        let wrong = try await connect(phone, ["use"], secret: "wrong")
        XCTAssertEqual(wrong["refused"] as? Bool, true)
        try engine.vpnDevices.remove(phone.id)
        let removed = try await connect(phone, ["use"])
        XCTAssertEqual(removed["refused"] as? Bool, true)
        XCTAssertTrue(engine.vpnDevices.connected.isEmpty)
    }

    func testVPNTellsDevicesThatItEnds() async throws {
        try await startVPN()
        let phone = try engine.vpnDevices.add(name: "Phone"), vm = try engine.vpnDevices.add(name: "VM")
        async let one = connect(phone, ["farewell"])
        async let two = connect(vm, ["farewell"])
        for _ in 0..<200 where engine.vpnDevices.connected.count < 2 { try await Task.sleep(for: .milliseconds(50)) }
        try await Task.sleep(for: .milliseconds(300))
        try engine.vpnDevices.remove(phone.id)
        let first = try await one
        XCTAssertEqual(first["farewell"] as? Bool, true)
        XCTAssertEqual(engine.vpnDevices.connected, [vm.id])
        await engine.stop()
        let second = try await two
        XCTAssertEqual(second["farewell"] as? Bool, true)
        XCTAssertTrue(engine.vpnDevices.connected.isEmpty)
    }

    /// One datagram that cannot leave closes a socket, as when the network is away for a moment.
    func testVPNOutlivesAnOutage() async throws {
        try await startVPN()
        engine.vpnPorts = (0, 0)
        try await start { $0.ingress.allowDevices = true; $0.ingress.vpnEnabled = true; $0.ingress.wireGuardEnabled = true; $0.ingress.wireGuardPort = 0 }
        let phone = try engine.vpnDevices.add(name: "Phone"), vm = try engine.vpnDevices.add(name: "VM"), vpn = try XCTUnwrap(engine.vpn)
        let sockets = [try XCTUnwrap(vpn.ike), try XCTUnwrap(vpn.nat), try XCTUnwrap(engine.wireGuard?.socket)], ports = sockets.map(\.number)
        // The system refuses this address to who did not ask for it: nothing leaves this Mac.
        func fail() async throws {
            for s in sockets {
                let c = try XCTUnwrap(s.channel)
                do { try await c.writeAndFlush(AddressedEnvelope(remoteAddress: SocketAddress(ipAddress: "255.255.255.255", port: 9), data: ByteBuffer(string: "x"))).get(); XCTFail("sent") } catch {}
                XCTAssertFalse(c.isActive)
            }
        }
        async let connected = connect(phone, ["farewell"])
        for _ in 0..<200 where engine.vpnDevices.connected.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
        try await Task.sleep(for: .milliseconds(300))
        try await fail()
        for _ in 0..<100 where !sockets.allSatisfy({ $0.channel?.isActive == true }) { try await Task.sleep(for: .milliseconds(50)) }
        XCTAssertEqual(sockets.map { $0.channel?.localAddress?.port }, ports)
        // The keys are still known: the device hears that it was removed.
        try engine.vpnDevices.remove(phone.id)
        let first = try await connected
        XCTAssertEqual(first["farewell"] as? Bool, true)
        let second = try await connect(vm, ["alive"])
        XCTAssertEqual(second["alive"] as? Bool, true)

        // Stopped while a socket is away: the ports stay free.
        try await fail()
        await engine.stop()
        try await Task.sleep(for: .seconds(1))
        for port in ports { try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton).bind(host: "0.0.0.0", port: port).get().close() }
    }

    func testVPNDevicesAreKeptPrivately() throws {
        let list = engine.vpnDevices
        for d in list.all { try list.remove(d.id) }
        let one = try list.add(name: " Phone "), two = try list.add(name: "VM")
        XCTAssertEqual(one.name, "Phone")
        XCTAssertNotEqual(one.address, two.address)
        XCTAssertNotEqual(one.secret, two.secret)
        for bad in ["", "  ", "Phone"] { XCTAssertThrowsError(try list.add(name: bad)) }
        XCTAssertEqual(VPNDevices().all, [one, two])
        let file = InspectorPaths.authority.appendingPathComponent("vpn.json").path
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file)[.posixPermissions] as? Int, 0o600)
        try list.remove(one.id)
        XCTAssertEqual(try list.add(name: "New").number, one.number, "a free address is used again")
        for d in list.all { try list.remove(d.id) }
    }

    /// The app and the command-line tool, both started before the other one changed the list.
    func testTwoProgramsKeepOneListOfVPNDevices() throws {
        let app = engine.vpnDevices
        for d in app.all { try app.remove(d.id) }
        let lost = try app.add(name: "Lost phone"), tool = VPNDevices()
        try app.remove(lost.id)
        let phone = try app.add(name: "Phone"), vm = try tool.add(name: "VM")
        XCTAssertEqual(VPNDevices().all, [phone, vm], "one is forgotten, or a removed one is let in again")
        XCTAssertNotEqual(phone.address, vm.address)
        XCTAssertThrowsError(try app.add(name: "VM"))
        for d in VPNDevices().all { try app.remove(d.id) }
    }

    func testNoVPNWhileNoDevicesAreAccepted() async throws {
        try await startVPN()
        engine.vpnPorts = (0, 0)
        try await start { $0.ingress.vpnEnabled = true; $0.ingress.wireGuardEnabled = true; $0.ingress.wireGuardPort = 0 }
        XCTAssertNil(engine.vpn)
        XCTAssertNil(engine.wireGuard)
    }

    func testVPNSaysWhichPortIsTaken() async throws {
        let other = try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton).bind(host: "0.0.0.0", port: 0).get()
        let port = try XCTUnwrap(other.localAddress?.port)
        engine.vpnPorts = (0, port)
        do { try await start { $0.ingress.allowDevices = true; $0.ingress.vpnEnabled = true }; XCTFail("started") } catch { XCTAssertTrue("\(error.localizedDescription)".contains("UDP port \(port)"), "\(error)") }
        try await other.close()
    }

    /// In the device's settings everything of ours must be recognisable, by the names that the pages tell.
    func testDevicesShowWhoseProfilesTheyAre() throws {
        let authority = engine.authority, device = try VPNDevices().add(name: "Names \(UUID())")
        defer { try? VPNDevices().remove(device.id) }
        XCTAssertTrue(authority.info.name.hasPrefix("Traffic Inspector"))
        func text(_ path: String) -> String { String(decoding: SetupPage.answer(target: path, authority: authority, address: "10.0.0.1", port: 1, devices: VPNDevices()), as: UTF8.self) }
        // Whatever a device's number starts with, the parts of its profile have different ones.
        for first in "0123456789ABCDEF" {
            let d = VPNDevice(id: UUID(uuidString: "\(first)0000000-0000-4000-8000-000000000000")!, name: "x", number: 9, secret: "s", token: "t")
            let root = try XCTUnwrap(PropertyListSerialization.propertyList(from: SetupPage.vpnConfig(authority, d, address: "10.0.0.1"), format: nil) as? [String: Any])
            XCTAssertEqual(Set(([root] + (root["PayloadContent"] as? [[String: Any]] ?? [])).compactMap { $0["PayloadUUID"] as? String }).count, 3)
        }
        let setup = text("/"), vpn = text(device.path)
        for (file, page) in [(SetupPage.mobileConfig(authority), setup), (SetupPage.proxyConfig(authority, network: "Home", address: "10.0.0.1", port: 1), setup), (SetupPage.vpnConfig(authority, device, address: "10.0.0.1"), vpn)] {
            let root = try XCTUnwrap(PropertyListSerialization.propertyList(from: file, format: nil) as? [String: Any]), parts = try XCTUnwrap(root["PayloadContent"] as? [[String: Any]])
            XCTAssertEqual(root["PayloadOrganization"] as? String, "Traffic Inspector")
            XCTAssertEqual(Set(([root] + parts).compactMap { $0["PayloadUUID"] as? String }).count, parts.count + 1)
            for name in ([root] + parts).map({ $0["PayloadDisplayName"] as? String ?? "" }) + parts.compactMap({ $0["UserDefinedName"] as? String }) { XCTAssertTrue(name.hasPrefix("Traffic Inspector"), name) }
            XCTAssertTrue(page.contains("<b>\(root["PayloadDisplayName"] as? String ?? "?")</b>"))
            for name in parts.compactMap({ $0["UserDefinedName"] as? String }) + [authority.info.name] { XCTAssertTrue(page.contains("<b>\(name)</b>"), name) }
        }
    }

    /// The page and the profile are only for who has the device's link.
    func testVPNPageAndProfile() async throws {
        try await start { _ in }
        for d in engine.vpnDevices.all { try engine.vpnDevices.remove(d.id) }
        let d = try engine.vpnDevices.add(name: "Tom's <Phone>"), base = "http://\(SetupPage.magicHost)"
        let page = try await curl(base + d.path)
        XCTAssertTrue(page.out.contains(d.secret) && page.out.contains(d.identifier) && page.out.contains("&lt;Phone&gt;"), page.out)
        XCTAssertFalse(page.out.contains("<Phone>"))
        for path in ["/", "/vpn/", "/vpn", "/vpn/wrong", "/vpn/wrong.mobileconfig", "/proxy.mobileconfig"] {
            let other = try await curl(base + path)
            XCTAssertFalse(other.out.contains(d.secret) || other.out.contains(d.path), path)
        }
        let file = try await curl(base + d.path + ".mobileconfig")
        let root = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(file.out.utf8), format: nil) as? [String: Any])
        let parts = try XCTUnwrap(root["PayloadContent"] as? [[String: Any]])
        XCTAssertEqual(parts.map { $0["PayloadType"] as? String }, ["com.apple.security.root", "com.apple.vpn.managed"])
        XCTAssertEqual(parts[0]["PayloadContent"] as? Data, engine.authority.der)
        let ike = try XCTUnwrap(parts[1]["IKEv2"] as? [String: Any])
        XCTAssertEqual(ike["SharedSecret"] as? String, d.secret)
        XCTAssertEqual(ike["LocalIdentifier"] as? String, d.identifier)
        XCTAssertFalse((ike["RemoteAddress"] as? String ?? "").isEmpty)
        XCTAssertEqual(Set(([root] + parts).compactMap { $0["PayloadUUID"] as? String }).count, 3)
        try engine.vpnDevices.remove(d.id)
        let gone = try await curl(base + d.path)
        XCTAssertFalse(gone.out.contains(d.secret))
    }

    /// Whatever arrives, the server must neither crash nor stop answering.
    func testVPNSurvivesGarbage() async throws {
        try await startVPN()
        let ports = try XCTUnwrap(engine.vpn).localPorts, phone = try engine.vpnDevices.add(name: "Phone")
        let group = MultiThreadedEventLoopGroup.singleton
        let socket = try await DatagramBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get()
        var random = SystemRandomNumberGenerator()
        for n in 0..<3000 {
            var d = Data((0..<Int.random(in: 0...200, using: &random)).map { _ in UInt8.random(in: 0...255, using: &random) })
            if n % 3 > 0, d.count >= 28 {
                // A right header around it, so that it gets further.
                d[16] = [33, 34, 40, 46].randomElement()!; d[17] = 0x20; d[18] = [34, 34, 35, 36, 37].randomElement()!; d[19] = 8
                d.replaceSubrange(20..<24, with: [0, 0, 0, 0]); d.replaceSubrange(24..<28, with: [0, 0, UInt8(d.count >> 8), UInt8(d.count & 255)])
            }
            let nat = n % 2 == 0
            socket.writeAndFlush(AddressedEnvelope(remoteAddress: try SocketAddress(ipAddress: "127.0.0.1", port: nat ? ports.nat : ports.ike), data: ByteBuffer(bytes: (nat && n % 3 > 0 ? Data(count: 4) : Data()) + d)), promise: nil)
        }
        try await socket.close()
        for _ in 0..<2000 { _ = try? IKEProposal.parse(Data((0..<40).map { _ in UInt8.random(in: 0...12) })) }
        let out = try await connect(phone, ["alive"])
        XCTAssertEqual(out["alive"] as? Bool, true)
    }

    func testOnlyLocalNetworkIsServed() {
        for a in ["127.0.0.1", "192.168.1.5", "10.0.0.9", "172.20.1.1", "::ffff:10.1.1.1", "fe80::1"] { XCTAssertTrue(ProxyIngress.isLocalNetwork(a), a) }
        for a in ["8.8.8.8", "172.32.0.1", "2001:db8::1", "::ffff:8.8.8.8"] { XCTAssertFalse(ProxyIngress.isLocalNetwork(a), a) }
    }

    func testCopiesOfAnAppsDatagramsAreRecorded() async throws {
        let found = try await sendCopies(recorded: true)
        let dns = try XCTUnwrap(found.first { $0.proto == .dns }), udp = try XCTUnwrap(found.first { $0.proto == .udp })
        XCTAssertEqual(dns.host, "app.test")
        XCTAssertEqual(dns.note, "203.0.113.9")
        XCTAssertEqual([udp.host, udp.remoteAddress ?? ""], ["2001:db8::9", "2001:db8::9"])
        XCTAssertEqual([udp.port, udp.request.bodySize, udp.response.bodySize], [4000, 4, 5])
    }

    /// A socket that was open when the user switched recording off still sends copies.
    func testCopiesAreNotKeptWhenSwitchedOff() async throws {
        let found = try await sendCopies(recorded: false)
        XCTAssertEqual(found.map(\.host), [])
    }

    private func sendCopies(recorded: Bool) async throws -> [Exchange] {
        try await start { $0.tls.recordsUDP = recorded }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = UInt16(engine.port).bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        XCTAssertEqual(withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }, 0)
        let query = Data([0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3]) + Data("app".utf8) + [4] + Data("test".utf8) + [0, 0, 1, 0, 1]
        var answer = query + Data([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9])
        answer[2] = 0x81; answer[3] = 0x80; answer[7] = 1
        let all = [DatagramCopy(fromApp: true, address: "10.0.0.1", port: 53, data: query), DatagramCopy(fromApp: false, address: "10.0.0.1", port: 53, data: answer),
                   DatagramCopy(fromApp: true, address: "2001:db8::9", port: 4000, data: Data("ping".utf8)), DatagramCopy(fromApp: false, address: "2001:db8::9", port: 4000, data: Data("pong!".utf8))]
        let bytes = Data("CONNECT \(FlowHeaders.datagramHost):1 HTTP/1.1\r\nHost: x\r\n\(FlowHeaders.token): \(engine.token)\r\n\(FlowHeaders.address): \r\n\r\n".utf8) + all.reduce(Data()) { $0 + $1.bytes }
        XCTAssertEqual(bytes.withUnsafeBytes { write(fd, $0.baseAddress, bytes.count) }, bytes.count)
        shutdown(fd, SHUT_WR)
        var found: [Exchange] = []
        // Closed by the engine once all is read; for nothing there is nothing else to wait for.
        var rest = [UInt8](repeating: 0, count: 256)
        await Task.detached { [rest] in var rest = rest; while read(fd, &rest, rest.count) > 0 {} }.value
        rest = []
        for _ in 0..<(recorded ? 250 : 5) where found.count < 2 {
            try await Task.sleep(for: .milliseconds(20))
            engine.recorder.flush()
            found = try XCTUnwrap(engine.recorder.store).exchanges().filter { !$0.proto.isHTTP }
        }
        return found
    }

    func testFlowWithAWrongTokenIsDropped() async throws {
        let r = try await curl("https://web.test/", "--proxy-header", "\(FlowHeaders.token): wrong")
        XCTAssertNotEqual(r.status, 0)
    }

    func testReplay() async throws {
        await engine.send(EditableRequest(method: "PUT", scheme: "https", host: "h2.test", port: 443, target: "/again", headers: [], body: Data("x".utf8)))
        let e = try await recorded()[0]
        XCTAssertEqual(e.status, 200)
        XCTAssertEqual(e.source.name, "Traffic Inspector")
        XCTAssertEqual(store.body(e, .response), Data("PUT /again x".utf8))
    }
}

/// The servers all tests share, and the certificate they show.
private final class Servers: @unchecked Sendable {
    static let python = "/usr/bin/python3"
    static func fixture(_ name: String) -> String { Bundle.module.resourceURL!.appendingPathComponent("Fixtures/\(name)").path }

    let home: URL
    let ca: String
    let ports: [String: Int]
    let http2Port: Int
    let rawPort: Int
    private let process = Process(), input = Pipe()
    private let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)

    init() throws {
        home = FileManager.default.temporaryDirectory.appendingPathComponent("inspector-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        let root = try CertificateFactory.makeRoot(commonName: "Test servers"), key = try CertificateFactory.makeKey()
        let leaf = try CertificateFactory.makeLeaf(host: "web.test", publicKey: SecKeyCopyPublicKey(key)!, caCertificate: root.certificate, caKey: root.privateKey)
        let certificate = home.appendingPathComponent("cert.pem"), keyFile = home.appendingPathComponent("key.pem")
        ca = home.appendingPathComponent("servers-ca.pem").path
        try CertificateFactory.pem(certificate: root.certificate).write(toFile: ca, atomically: true, encoding: .utf8)
        try CertificateFactory.pem(certificate: leaf).write(to: certificate, atomically: true, encoding: .utf8)
        try CertificateFactory.pem(privateKey: key).write(to: keyFile, atomically: true, encoding: .utf8)

        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: Self.python)
        process.arguments = [Self.fixture("servers.py"), certificate.path, keyFile.path]
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        ports = try JSONDecoder().decode([String: Int].self, from: output.fileHandleForReading.availableData)

        var tls = TLSConfiguration.makeServerConfiguration(certificateChain: try NIOSSLCertificate.fromPEMFile(certificate.path).map { .certificate($0) },
                                                           privateKey: .privateKey(try NIOSSLPrivateKey(file: keyFile.path, format: .pem)))
        tls.applicationProtocols = ["h2"]
        let context = try NIOSSLContext(configuration: tls)
        let http2 = try ServerBootstrap(group: group).childChannelInitializer { channel in
            do { try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: context)) } catch { return channel.eventLoop.makeFailedFuture(error) }
            return channel.configureHTTP2Pipeline(mode: .server) { stream in
                stream.eventLoop.makeCompletedFuture { try stream.pipeline.syncOperations.addHandlers([HTTP2FramePayloadToHTTP1ServerCodec(), Echo()]) }
            }.map { _ in }
        }.bind(host: "127.0.0.1", port: 0).wait()
        http2Port = http2.localAddress!.port!
        rawPort = try ServerBootstrap(group: group).childChannelInitializer { $0.pipeline.addHandler(RawEcho()) }
            .bind(host: "127.0.0.1", port: 0).wait().localAddress!.port!
    }

    /// Answers with the method, path and body; `/trailers` the way gRPC does.
    private final class Echo: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = HTTPServerRequestPart
        typealias OutboundOut = HTTPServerResponsePart
        private var head: HTTPRequestHead?, body = ByteBuffer()
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            switch unwrapInboundIn(data) {
            case .head(let h): head = h
            case .body(var b): body.writeBuffer(&b)
            case .end:
                guard let head else { return }
                let text = ByteBuffer(string: "\(head.method.rawValue) \(head.uri) \(String(buffer: body))")
                context.write(wrapOutboundOut(.head(.init(version: .http2, status: .ok, headers: ["content-type": "text/plain"]))), promise: nil)
                context.write(wrapOutboundOut(.body(.byteBuffer(text))), promise: nil)
                context.writeAndFlush(wrapOutboundOut(.end(head.uri == "/trailers" ? ["grpc-status": "0"] : nil)), promise: nil)
            }
        }
    }
    private final class RawEcho: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.writeAndFlush(data, promise: nil) }
    }
}
