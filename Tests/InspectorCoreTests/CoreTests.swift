import XCTest
@testable import InspectorCore

func makeExchange(host: String = "api.example.com", method: String = "POST", target: String = "/v1/items?token=abc&page=2",
                  proto: WireProtocol = .http1, app: String = "Chrome") -> Exchange {
    var e = Exchange(flowID: UUID(), source: TrafficSource(name: app, bundleID: "com.google.Chrome", signingID: "com.google.Chrome.helper", pid: 42),
                     proto: proto, interception: .decrypted, scheme: "https", host: host, port: 443, method: method, target: target)
    e.status = 201
    e.endedAt = e.startedAt.addingTimeInterval(0.25)
    return e
}

final class FilterTests: XCTestCase {
    private func match(_ query: String, _ e: Exchange, request: String = "", response: String = "") -> Bool {
        FilterEvaluator.matches(FilterQuery.parse(query), FilterSubject(e) { Data(($0 == .request ? request : response).utf8) })
    }

    func testQueryLanguage() {
        var e = makeExchange()
        e.request.headers = [Header("X-Api-Key", "k-123"), Header("Cookie", "sid=xyz; theme=dark")]
        e.response.bodySize = 20_000
        XCTAssertTrue(match("", e))
        XCTAssertTrue(match("host:example.com method:POST", e))
        XCTAssertFalse(match("host:ample.com", e), "a domain matches whole labels")
        XCTAssertTrue(match("status:2xx", e))
        XCTAssertTrue(match("status:>=200 status:<300", e))
        XCTAssertFalse(match("status:4xx", e))
        XCTAssertTrue(match("responseSize:>10k", e))
        XCTAssertTrue(match("header.x-api-key:123", e))
        XCTAssertFalse(match("header.x-other:123", e))
        XCTAssertTrue(match("cookie.sid:xyz", e))
        XCTAssertTrue(match("query.page:2", e))
        XCTAssertFalse(match("-app:Chrome", e))
        XCTAssertTrue(match("app:Slack OR app:Chrome", e))
        XCTAssertFalse(match("app:Slack OR app:Mail", e))
        XCTAssertTrue(match("path:/v1/", e))
        XCTAssertTrue(match("url:/items\\?token/", e))
        XCTAssertTrue(match("pid:42", e))
        XCTAssertFalse(match("pid:4", e), "numbers match whole")
    }

    func testBodyFields() {
        var e = makeExchange()
        e.request.headers = [Header("Content-Type", "application/x-www-form-urlencoded")]
        XCTAssertTrue(match("form.email:bob@", e, request: "email=bob%40example.com&x=1"))
        XCTAssertFalse(match("form.x:2", e, request: "email=bob%40example.com&x=1"))
        XCTAssertTrue(match("json.user.id:=7", e, response: #"{"user":{"id":7}}"#))
        XCTAssertTrue(match("json.id:=7", e, response: #"{"user":{"id":7}}"#), "a bare key is found at any depth")
        XCTAssertTrue(match("body:\"two words\"", e, response: "has two words here"))
        XCTAssertTrue(FilterQuery.parse("body:x").needsBody)
        XCTAssertFalse(FilterQuery.parse("requestBody:x").needsBody(.response))
    }

    func testCaptureScope() {
        var scope = CaptureScope()
        scope.apps = [AppRule(name: "Chrome", bundleID: "com.google.Chrome")]
        let helper = TrafficSource(name: "Chrome", signingID: "com.google.Chrome.helper")
        let lookalike = TrafficSource(name: "Other", signingID: "com.google.ChromeRemote")
        XCTAssertEqual(scope.decide(source: helper, host: "a.com", port: 443), .inspect)
        XCTAssertNotEqual(scope.decide(source: lookalike, host: "a.com", port: 443), .inspect)
        XCTAssertNotEqual(scope.decide(source: helper, host: "courier.push.apple.com", port: 443), .inspect)
        XCTAssertEqual(scope.decide(source: TrafficSource(name: "iPhone", device: "10.0.0.2"), host: "a.com", port: 443), .inspect)
        scope.mode = .allExcept
        XCTAssertNotEqual(scope.decide(source: helper, host: "a.com", port: 443), .inspect)
        XCTAssertEqual(scope.decide(source: lookalike, host: "a.com", port: 443), .inspect)
        scope.mode = .selected
        scope.apps = [AppRule(name: "Mail", bundleID: "com.apple.mail", hosts: ["gmail.com"], ports: [993])]
        let mail = TrafficSource(name: "Mail", signingID: "com.apple.mail")
        XCTAssertEqual(scope.decide(source: mail, host: "imap.gmail.com", port: 993), .inspect)
        XCTAssertNotEqual(scope.decide(source: mail, host: "imap.gmail.com", port: 443), .inspect)
        let tool = AppRule(name: "tools", path: "/opt/tools")
        XCTAssertTrue(tool.matches(TrafficSource(name: "x", path: "/opt/tools/bin/x")))
        XCTAssertFalse(tool.matches(TrafficSource(name: "x", path: "/opt/tools2/x")))
    }
}

final class RuleTests: XCTestCase {
    private let request = EditableRequest(method: "POST", scheme: "https", host: "prod.example.com", port: 443, target: "/a?x=1",
                                          headers: [Header("Host", "prod.example.com"), Header("Cookie", "a=1; b=2")], body: Data(#"{"user":{"role":"user"},"n":[1,2]}"#.utf8))

    func testRequestActions() throws {
        let (outcome, delay, missing) = RuleEngine.apply([
            .redirect(host: "staging.example.com", port: 8443), .setHeader(name: "X-Test", value: "1"), .setCookie(name: "b", value: "9"),
            .setQuery(name: "x", value: "5"), .setJSON(path: "user.role", value: "admin"), .setJSON(path: "n.1", value: "7"), .delay(milliseconds: 20),
        ], to: request)
        guard case .forward(let r) = outcome else { return XCTFail() }
        XCTAssertEqual(delay, 20)
        XCTAssertEqual(missing, [])
        XCTAssertEqual(r.host, "staging.example.com")
        XCTAssertEqual(r.headers.first("Host"), "staging.example.com:8443")
        XCTAssertEqual(r.headers.first("Cookie"), "a=1; b=9")
        XCTAssertEqual(r.target, "/a?x=5")
        XCTAssertEqual(JSONPath.values(r.body, key: "user.role"), ["admin"])
        XCTAssertEqual(JSONPath.values(r.body, key: "n.1"), ["7"])
    }

    func testJSONPaths() throws {
        func set(_ json: String, _ path: String, _ value: String) throws -> NSObject? {
            try JSONPath.set(Data(json.utf8), path: path, to: value).map { try JSONSerialization.jsonObject(with: $0) as! NSObject }
        }
        func check(_ json: String, _ path: String, _ value: String, _ expected: String?, line: UInt = #line) throws {
            let want = try expected.map { try JSONSerialization.jsonObject(with: Data($0.utf8)) as! NSObject }
            XCTAssertEqual(try set(json, path, value), want, path, line: line)
        }
        let game = #"{"health":1,"units":[{"hp":3,"health":5},{"name":"x"}],"me":{"health":{"health":2}}}"#
        try check(game, "units.*.hp", "9", #"{"health":1,"units":[{"hp":9,"health":5},{"name":"x"}],"me":{"health":{"health":2}}}"#)
        try check(game, "**.health", "100", #"{"health":100,"units":[{"hp":3,"health":100},{"name":"x"}],"me":{"health":100}}"#)
        try check(game, "me.**.health", "7", #"{"health":1,"units":[{"hp":3,"health":5},{"name":"x"}],"me":{"health":7}}"#)
        try check(game, "**.units.0.hp", "0", #"{"health":1,"units":[{"hp":0,"health":5},{"name":"x"}],"me":{"health":{"health":2}}}"#)
        try check("[1,2]", "*", "0", "[0,0]")
        for path in ["", "**", "units.**", "units.*.mana", "**.mana", "units.5.hp", "nobody.hp"] { try check(game, path, "1", nil) }
        try check(#"{"a":{}}"#, "a.new", "text", #"{"a":{"new":"text"}}"#)
        // Keys that look like paths.
        try check(#"{"a.b":1,"*":2,"c\\d":3}"#, #"a\.b"#, "0", #"{"a.b":0,"*":2,"c\\d":3}"#)
        try check(#"{"a.b":1,"*":2,"c\\d":3}"#, #"\*"#, "0", #"{"a.b":1,"*":0,"c\\d":3}"#)
        for key in ["a.b", "*", "**", #"c\d"#, #"end\"#, "plain"] { XCTAssertEqual(JSONPath.keys(try XCTUnwrap(JSONPath.escape(key))), [key]) }
        XCTAssertNil(JSONPath.escape(""))

        XCTAssertEqual(JSONPath.values(Data(game.utf8), key: "units.*.hp"), ["3"])
        XCTAssertEqual(JSONPath.values(Data(game.utf8), key: "health"), ["1"])
        XCTAssertEqual(JSONPath.values(Data(game.utf8), key: "hp"), ["3"])
        XCTAssertEqual(JSONPath.values(Data(game.utf8), key: "**.hp"), ["3"])
    }

    func testAnswersAndBlocks() {
        guard case .respond(let r) = RuleEngine.apply([.respond(status: 418, contentType: "text/plain", body: "tea")], to: request).0 else { return XCTFail() }
        XCTAssertEqual(r.status, 418)
        guard case .block(.hang) = RuleEngine.apply([.block(.hang)], to: request).0 else { return XCTFail() }
    }

    func testBinaryReplaceKeepsOtherBytes() {
        let body = Data([0xFF, 0x00]) + Data("abc".utf8) + Data([0xFE])
        guard case .forward(let r) = RuleEngine.apply([.replaceInBody(find: "abc", with: "z", regex: false)], to: EditableResponse(status: 200, body: body)).0 else { return XCTFail() }
        XCTAssertEqual(r.body, Data([0xFF, 0x00]) + Data("z".utf8) + Data([0xFE]))
    }

    func testSetHeaderReplacesDuplicates() {
        var h = [Header("A", "1"), Header("B", "x"), Header("a", "2"), Header("A", "3")]
        h.set("A", "3")
        XCTAssertEqual(h, [Header("A", "3"), Header("B", "x")])
    }

    private func token(_ head: String, _ body: String, _ rest: String = "c2lnbmF0dXJl") -> String {
        func code(_ s: String) -> String { Data(s.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
        return code(head) + "." + code(body) + "." + rest
    }

    func testWebTokensAreFoundAndRead() throws {
        // The example of RFC 7519, 3.1: made by others, with line breaks in its JSON.
        let rfc = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let t = try XCTUnwrap(WebToken(rfc))
        XCTAssertEqual([t.issuer, t.algorithm, t.type], ["joe", "HS256", "JWT"])
        XCTAssertEqual(t.expiresAt, Date(timeIntervalSince1970: 1_300_819_380))
        XCTAssertTrue(t.payload!.contains("\"http://example.com/is_root\" : true"), t.payload!)
        XCTAssertEqual(t.warnings(usedAt: Date(timeIntervalSince1970: 1_300_819_379)), [])
        XCTAssertEqual(t.warnings(usedAt: Date(timeIntervalSince1970: 1_300_819_380)).count, 1)

        let access = token(#"{"alg":"RS256"}"#, #"{"sub":"Jürgen ?>~","aud":["a","b"],"exp":4102444800000}"#), id = token(#"{ "alg":"none"}"#, #"{"sub":"2"}"#, "")
        let jwe = token(#"{"alg":"dir","enc":"A256GCM"}"#, "", "aXY.Y2lwaGVy.dGFn")
        var e = makeExchange(target: "/x?jwt=\(rfc)&n=1")
        e.request.headers = [Header("Authorization", "Bearer \(access)"), Header("Cookie", "a=b; sid=\(jwe); c=d")]
        e.response.headers = [Header("Content-Type", "application/json")]
        let found = WebToken.find(in: e, request: Data(), response: Data("{\"access_token\": \"\(access)\", \"id_token\":\"\(id)\", \"v\": \"eyJub3QiOjF9.a.b\"}".utf8), frames: [Frame(id: 0, fromClient: true, kind: "text", data: Data("[\"\(id)\"]".utf8))])
        XCTAssertEqual(found.map(\.raw), [rfc, access, jwe, id])
        XCTAssertEqual(found.map(\.places), [["URL parameter jwt"], ["Request header Authorization", "Response body: access_token"], ["Request cookie sid"], ["Response body: id_token", "message from the app"]])
        XCTAssertEqual(found[1].subject, "Jürgen ?>~")
        XCTAssertEqual(found[1].audience, ["a", "b"])
        XCTAssertEqual(found[1].expiresAt, Date(timeIntervalSince1970: 4_102_444_800), "milliseconds")
        XCTAssertTrue(found[2].isEncrypted && found[2].warnings(usedAt: .now).isEmpty)
        XCTAssertEqual(found[3].warnings(usedAt: .now).count, 2, "not signed, never expires")
        for no in ["", "a.b.c", "eyJub3QiOjF9.a.b", "eyJhbGciOjF9.e30.x", rfc + ".x"] { XCTAssertNil(WebToken(no), no) }
        // Form bodies, and nothing of a token is left after redacting.
        var f = makeExchange()
        f.request.headers = [Header("Content-Type", "application/x-www-form-urlencoded")]
        XCTAssertEqual(WebToken.find(in: f, request: Data("assertion=\(rfc)&x=1".utf8), response: Data()).first?.places, ["Request body: assertion"])
        for raw in [rfc, access, jwe] { XCTAssertEqual(Redactor.text("x_\(raw) y"), "x_\(Redactor.mark) y") }
    }

    /// After a crash of the program that set the system proxy, its guard puts the setting back; not when another copy took over.
    func testGuardOfTheSystemProxy() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("guard-\(UUID().uuidString)"), old = ProcessInfo.processInfo.environment["INSPECTOR_HOME"]
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        setenv("INSPECTOR_HOME", home.path, 1)
        defer { if let old { setenv("INSPECTOR_HOME", old, 1) } else { unsetenv("INSPECTOR_HOME") }; try? FileManager.default.removeItem(at: home) }
        func run(isOn: Bool, ownerIsProgram: Bool) throws -> (Int32?, TimeInterval) {
            let program = Process()
            program.executableURL = URL(fileURLWithPath: "/bin/sleep")
            program.arguments = ["1"]
            try program.run()
            let backup = home.appendingPathComponent("system-proxy-before.json")
            try? FileManager.default.removeItem(at: backup)
            if isOn { try Data("[]".utf8).write(to: backup) }
            try String(ownerIsProgram ? program.processIdentifier : 1).write(to: home.appendingPathComponent("system-proxy-owner"), atomically: true, encoding: .utf8)
            var restored: Int32?
            let start = Date()
            try SystemProxy.guardProcess(program.processIdentifier) { restored = $0 }
            return (restored.map { $0 == program.processIdentifier ? 1 : 0 }, Date().timeIntervalSince(start))
        }
        let crashed = try run(isOn: true, ownerIsProgram: true)
        XCTAssertEqual(crashed.0, 1)
        XCTAssertGreaterThan(crashed.1, 0.5, "it waits for the end")
        XCTAssertNil(try run(isOn: false, ownerIsProgram: true).0, "the program put it back itself")
        XCTAssertNil(try run(isOn: true, ownerIsProgram: false).0, "another copy owns it now")
    }

    @MainActor func testCleaningUpGoesOnAfterAFailure() async {
        struct Failed: LocalizedError { let errorDescription: String? }
        var taken: [Int] = []
        let problems = await CleanUp.run([
            { taken.append(1); throw Failed(errorDescription: "first") },
            { taken.append(2) },
            { taken.append(3); throw Failed(errorDescription: "third") },
        ])
        XCTAssertEqual(taken, [1, 2, 3])
        XCTAssertEqual(problems, ["first", "third"])
        var asked = 0
        let done = await CleanUp.wait(seconds: 60) { asked += 1; return asked == 3 }
        XCTAssertTrue(done)
        let never = await CleanUp.wait(seconds: 0.1) { false }
        XCTAssertFalse(never)
    }

    func testSecretsInFormsAndKnownTokensAreHidden() {
        let slack = "xoxc-" + "000000000000-0000000000000-abcdefabcdef"
        func part(_ head: String, _ value: String) -> String { "--B\r\nContent-Disposition: form-data; \(head)\r\n\r\n\(value)\r\n" }
        let form = part("name=\"token\"", "first\r\nsecond") + part("name=\"channel\"", "C1") + part("name=\"password\"; filename=\"p\"\r\nContent-Type: text/plain", "hunter2") + part("name=\"note\"", "see \(slack)") + "--B--\r\n"
        for type in ["multipart/form-data; boundary=B", nil] {
            let out = String(decoding: Redactor.body(Data(form.utf8), contentType: type), as: UTF8.self)
            for secret in ["first", "second", "hunter2", slack] { XCTAssertFalse(out.contains(secret), out) }
            XCTAssertTrue(out.contains("C1") && out.contains("name=\"token\"") && out.hasSuffix("--B--\r\n"), out)
        }
        for known in [slack, "ghp_" + String(repeating: "a1", count: 18), "sk-ant-" + String(repeating: "b2", count: 20), "AKIA" + "ABCDEFGHIJKLMNOP"] { XCTAssertEqual(Redactor.text("a=\(known);"), "a=\(Redactor.mark);") }
        for plain in ["task-list-of-things-to-do-today", "xoxo-hugs", "sk-short", "desk-aaaaaaaaaaaaaaaaaaaaaaaaaaa"] { XCTAssertEqual(Redactor.text(plain), plain) }
    }

    func testSwitchingProfilesKeepsDevicesConnected() {
        var now = Profile(name: "Now"), next = Profile(name: "Next")
        now.ingress.allowDevices = true
        now.ingress.vpnEnabled = true
        now.ingress.proxyPort = 9000
        next.ingress.reversePorts = [ReversePort(localPort: 1, host: "a", port: 2)]
        next.query = "x"
        let used = next.keepingConnections(of: now)
        XCTAssertTrue(used.ingress.allowDevices && used.ingress.vpnEnabled)
        XCTAssertEqual(used.ingress.proxyPort, 9000)
        XCTAssertEqual(used.ingress.reversePorts, next.ingress.reversePorts)
        XCTAssertEqual([used.name, used.query], ["Next", "x"])
        // And the other way: a profile opens nothing.
        XCTAssertFalse(now.keepingConnections(of: Profile(name: "Closed")).ingress.allowDevices)
    }

    func testDevicesAreShownByTheirNames() {
        XCTAssertEqual(TrafficSource(name: "ios32", device: "10.0.0.2").deviceLabel, "ios32")
        XCTAssertEqual(TrafficSource(name: "Device 10.0.0.2", device: "10.0.0.2").deviceLabel, "10.0.0.2")
        XCTAssertNil(TrafficSource(name: "curl").deviceLabel)
    }

    func testProfileRoundTripAndOldFile() throws {
        var p = Profile(name: "T")
        p.rules = [Rule(name: "r", filter: FilterQuery.parse("host:a.com"), actions: RuleAction.templates)]
        p.breakpoints = [Breakpoint(name: "b")]
        p.conditions = NetworkConditions.presets[0]
        XCTAssertEqual(try ProfileStore.decode(ProfileStore.encode(p)), p)
        XCTAssertEqual(try ProfileStore.decode(Data(#"{"name":"Old"}"#.utf8)).ingress.proxyPort, 8899)
        XCTAssertFalse(p.warnings(comparedTo: Profile(name: "x")).isEmpty)
    }
}

final class ContentTests: XCTestCase {
    static let mail = """
    From: =?utf-8?B?0JDQvdC00YDQtdC5?= <a@corp.com>\r
    To: Bob <bob@gmail.com>, c@corp.com\r
    Subject: =?utf-8?Q?Q4_=D0=BF=D0=BB=D0=B0=D0=BD?=\r
    MIME-Version: 1.0\r
    Content-Type: multipart/mixed; boundary="b1"\r
    \r
    --b1\r
    Content-Type: text/plain; charset=utf-8\r
    Content-Transfer-Encoding: quoted-printable\r
    \r
    Card 4111 1111 1111 1111 =\r
    end\r
    --b1\r
    Content-Type: text/plain; name="notes.txt"\r
    Content-Disposition: attachment; filename="notes.txt"\r
    Content-Transfer-Encoding: base64\r
    \r
    c2VjcmV0IG5vdGVz\r
    --b1--\r

    """

    func testMail() {
        let data = Data(Self.mail.utf8)
        let s = MIME.summary(data)
        XCTAssertEqual(s.from, "a@corp.com")
        XCTAssertEqual(s.to, ["bob@gmail.com", "c@corp.com"])
        XCTAssertEqual(s.subject, "Q4 план")
        let e = makeExchange(proto: .smtp)
        let files = FileInspector.files(in: e, side: .request, body: data)
        XCTAssertEqual(files.map(\.info.name), ["notes.txt"])
        XCTAssertEqual(files.first?.data, Data("secret notes".utf8))
        XCTAssertTrue(SearchText.body(e, side: .request, body: data).contains("Card 4111 1111 1111 1111 end"))
    }

    func testMultipartUpload() {
        var e = makeExchange()
        e.request.headers = [Header("Content-Type", "multipart/form-data; boundary=X")]
        let png = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0])
        let body = Data("--X\r\nContent-Disposition: form-data; name=\"who\"\r\n\r\nbob\r\n--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"fake.txt\"\r\nContent-Type: text/plain\r\n\r\n".utf8) + png + Data("\r\n--X--\r\n".utf8)
        let files = FileInspector.files(in: e, side: .request, body: body)
        XCTAssertEqual(files.count, 1)
        XCTAssertEqual(files[0].data, png)
        XCTAssertEqual(files[0].info.detectedType, "image/png", "the content decides, not the name")
        XCTAssertTrue(FilterEvaluator.matches(FilterQuery.parse("form.who:bob"), FilterSubject(e) { _ in body }))
    }

    func testGzipAndDeflate() {
        let text = Data(String(repeating: "hello ", count: 5000).utf8)
        let gz = Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]) + ContentCoding.deflateRaw(text) + Data(count: 8)
        XCTAssertEqual(ContentCoding.decode(gz, encoding: "gzip"), text)
        XCTAssertEqual(ContentCoding.decode(ContentCoding.deflateRaw(text), encoding: "deflate"), text)
        XCTAssertEqual(ContentCoding.decode(Data("plain".utf8), encoding: "gzip"), Data("plain".utf8))
        XCTAssertFalse(ContentCoding.decode(gz.prefix(gz.count / 2), encoding: "gzip").isEmpty, "a cut body shows what arrived")
    }

    func testSensitiveData() {
        XCTAssertEqual(SensitiveData.scan("card 4111-1111-1111-1111"), ["Credit card"])
        XCTAssertEqual(SensitiveData.scan("card 4111-1111-1111-1112"), [])
        XCTAssertEqual(SensitiveData.scan("ts 1111111111111111 id"), [])
        XCTAssertEqual(SensitiveData.scan("ssn 123-45-6789"), ["Social security number"])
    }
}

final class StoreTests: XCTestCase {
    private var dir: URL!
    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    private func store() throws -> SessionStore {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession"))
        try s.setProfile(Profile(name: "P"))
        var e = makeExchange()
        e.request.headers = [Header("Authorization", "Bearer secret-token"), Header("Content-Type", "application/json")]
        try AnalyzerRegistry.finish(&e, request: Data(#"{"password":"hunter2","city":"Kyiv"}"#.utf8), response: Data("=1+1".utf8), store: s)
        var m = makeExchange(host: "smtp.example.com", method: "SEND", target: "", proto: .smtp, app: "Mail")
        m.mail = MIME.summary(Data(ContentTests.mail.utf8))
        try AnalyzerRegistry.finish(&m, request: Data(ContentTests.mail.utf8), response: Data(), store: s)
        return s
    }

    func testSaveSearchReopen() throws {
        let s = try store()
        XCTAssertEqual(try s.exchanges().count, 2)
        s.waitForIndex()
        XCTAssertEqual(try s.search("yiv").count, 1)
        XCTAssertEqual(try s.search("secret notes").count, 1, "attachment text is searchable")
        XCTAssertEqual(try s.exchanges().last?.findings, ["Credit card"])
        s.close()
        let again = try SessionStore(url: s.url, readOnly: true)
        XCTAssertEqual(again.profile()?.name, "P")
        XCTAssertEqual(try again.exchanges().first?.files.count, 0)
        let mode = try FileManager.default.attributesOfItem(atPath: s.url.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
    }

    func testEditedBodyKeepsOriginal() throws {
        let s = try store()
        let e = try s.exchanges()[0]
        try s.record(e, [.init(side: .request, data: Data("changed".utf8), edited: true)])
        XCTAssertEqual(s.body(e, .request), Data("changed".utf8))
        XCTAssertTrue(String(decoding: s.body(e, .request, original: true), as: UTF8.self).contains("hunter2"))
    }

    func testDelete() throws {
        let s = try store()
        try s.delete([s.exchanges()[0].id])
        XCTAssertEqual(try s.exchanges().count, 1)
        XCTAssertEqual(try s.search("Kyiv").count, 0)
    }

    func testExportersRedact() throws {
        let s = try store()
        let all = try s.exchanges()
        for exporter in ExporterRegistry.all {
            let url = dir.appendingPathComponent("out-\(exporter.id)")
            try exporter.export(ExporterRegistry.items(all, from: s, redact: true), to: url)
            guard exporter.redacts else { continue }
            let text = try String(contentsOf: url, encoding: .utf8)
            for secret in ["secret-token", "hunter2", "token=abc"] { XCTAssertFalse(text.contains(secret), "\(exporter.id) leaks \(secret)") }
        }
        let har = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("out-har"))) as! [String: Any]
        XCTAssertEqual(((har["log"] as! [String: Any])["entries"] as! [Any]).count, 1, "mail is not HTTP")
        XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("out-files/notes.txt")), Data("secret notes".utf8))
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appendingPathComponent("out-eml/Q4 план.eml").path))
        let plain = dir.appendingPathComponent("plain.har")
        try HARExporter().export(ExporterRegistry.items(all, from: s, redact: false), to: plain)
        XCTAssertTrue(try String(contentsOf: plain, encoding: .utf8).contains("hunter2"))
        let into = try SessionStore(url: dir.appendingPathComponent("b.tisession"))
        XCTAssertEqual(try HARImporter.load(plain, into: into), 1)
        XCTAssertEqual(try into.exchanges()[0].url, all[0].url)
    }

    func testCSVFormulaIsDefused() { XCTAssertEqual(CSVExporter.cell("=HYPERLINK(1,2)"), "\"'=HYPERLINK(1,2)\"") }

    func testFileNamesFromTheNetworkStayInTheFolder() {
        var names = UniqueNames()
        XCTAssertEqual(names.next("../../etc/passwd"), "passwd")
        XCTAssertEqual(names.next("passwd"), "passwd 2")
        XCTAssertEqual(names.next(".."), "file")
    }

    func testEncryptedArchive() throws {
        let plain = dir.appendingPathComponent("p"), sealed = dir.appendingPathComponent("s"), back = dir.appendingPathComponent("b")
        let data = Data((0..<9_000_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try data.write(to: plain)
        try SessionArchive.encrypt(plain, to: sealed, password: "correct")
        XCTAssertTrue(SessionArchive.isEncrypted(sealed))
        try SessionArchive.decrypt(sealed, to: back, password: "correct")
        XCTAssertEqual(try Data(contentsOf: back), data)
        XCTAssertThrowsError(try SessionArchive.decrypt(sealed, to: back, password: "wrong"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: back.path))
        let whole = try Data(contentsOf: sealed)
        try whole.prefix(whole.count - 1_000_000).write(to: sealed)
        XCTAssertThrowsError(try SessionArchive.decrypt(sealed, to: back, password: "correct"), "a cut file is noticed")
    }

    func testPartialCopy() throws {
        let s = try store()
        let target = dir.appendingPathComponent("part.tisession")
        try s.copy([s.exchanges()[1]], to: target)
        try SessionStore(url: target).waitForIndex()
        let part = try SessionStore(url: target, readOnly: true)
        XCTAssertEqual(try part.exchanges().map(\.proto), [.smtp])
        XCTAssertEqual(try part.search("secret notes").count, 1)
    }
}

final class PinningTests: XCTestCase {
    private final class Clock: @unchecked Sendable { var time: TimeInterval = 1000 }

    func testOneProgramOfADeviceDoesNotDecideForTheOthers() {
        let t = PinningTracker()
        t.record(app: "Device", client: "a", host: "x.com", .refused("unknown_ca"))
        t.bypass(app: "Device", client: "a", host: "x.com", isDevice: true)
        XCTAssertTrue(t.isBypassed(app: "Device", client: "a", host: "x.com"))
        XCTAssertFalse(t.isBypassed(app: "Device", client: "b", host: "x.com"))
        t.record(app: "Device", client: "b", host: "x.com", .accepted)
        XCTAssertTrue(t.isBypassed(app: "Device", client: "a", host: "x.com"), "what b accepts says nothing about a")
        XCTAssertEqual(t.all.map(\.bypassed), [true])
        t.clear()
        XCTAssertFalse(t.isBypassed(app: "Device", host: "x.com"))
    }

    func testADeviceIsTriedAgainUntilItHasTheCertificate() {
        let clock = Clock(), t = PinningTracker { clock.time }
        func refuse() { t.record(app: "D", client: "a", host: "x.com", .refused("unknown_ca")); t.bypass(app: "D", client: "a", host: "x.com", isDevice: true) }
        for pause in [60.0, 120, 240] {
            refuse()
            clock.time += pause - 1
            XCTAssertTrue(t.isBypassed(app: "D", client: "a", host: "x.com"))
            clock.time += 1
            XCTAssertFalse(t.isBypassed(app: "D", client: "a", host: "x.com"))
        }
        for _ in 0..<2000 { t.record(app: "D", client: "a", host: "x.com", .refused("unknown_ca")) }
        refuse()
        clock.time += 3600
        XCTAssertFalse(t.isBypassed(app: "D", client: "a", host: "x.com"), "never longer than an hour")

        refuse()
        t.record(app: "D", client: "a", host: "y.com", .accepted)
        XCTAssertFalse(t.isBypassed(app: "D", client: "a", host: "x.com"), "it has the certificate now")
        // Refused by a program that trusts us: pinned, and left alone for good.
        refuse()
        clock.time += 1_000_000
        XCTAssertTrue(t.isBypassed(app: "D", client: "a", host: "x.com"))
        XCTAssertEqual(t.verdict(app: "D", host: "x.com", authorityTrusted: false), .likelyPinned)
    }

    func testAnAppOfThisMacIsLeftAloneAfterARefusal() {
        let clock = Clock(), t = PinningTracker { clock.time }
        XCTAssertFalse(t.keepsRefusing(app: "A", host: "x.com"))
        t.record(app: "A", host: "x.com", .refused("closed"))
        XCTAssertFalse(t.keepsRefusing(app: "A", host: "x.com"))
        t.record(app: "A", host: "x.com", .refused("closed"))
        XCTAssertTrue(t.keepsRefusing(app: "A", host: "x.com"))
        t.bypass(app: "A", host: "x.com")
        clock.time += 1_000_000
        t.record(app: "A", host: "y.com", .accepted)
        XCTAssertTrue(t.isBypassed(app: "A", host: "x.com"))
    }

    func testVerdicts() {
        let t = PinningTracker()
        t.record(app: "A", host: "x.com", .refused("unknown_ca"))
        XCTAssertEqual(t.verdict(app: "A", host: "x.com", authorityTrusted: false), .authorityNotTrusted)
        XCTAssertEqual(t.verdict(app: "A", host: "x.com", authorityTrusted: true), .unclear)
        t.record(app: "A", host: "y.com", .refused("unknown_ca"))
        XCTAssertEqual(t.verdict(app: "A", host: "x.com", authorityTrusted: true), .ownTrustStore)
        t.record(app: "A", host: "z.com", .accepted)
        XCTAssertEqual(t.verdict(app: "A", host: "x.com", authorityTrusted: true), .likelyPinned)
        XCTAssertEqual(t.verdict(app: "A", host: "z.com", authorityTrusted: true), .intercepted)
    }

    func testTokensInAddressesInsideHeadersAreRedacted() {
        let shown = Redactor.redact([Header("Location", "https://a.com/cb?code=c0de&state=1"), Header("Referer", "https://a.com/?access_token=t0ken"), Header("Accept", "*/*")])
        XCTAssertEqual(shown.map(\.value), ["https://a.com/cb?code=\(Redactor.mark)&state=1", "https://a.com/?access_token=\(Redactor.mark)", "*/*"])
    }

    func testSummaryCountsPerGroup() {
        func e(_ host: String, _ status: Int, _ findings: [String] = []) -> Exchange {
            var e = Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .http1, interception: .decrypted, scheme: "https", host: host, port: 443, method: "GET", target: "/")
            e.status = status
            e.findings = findings
            e.endedAt = e.startedAt.addingTimeInterval(0.2)
            return e
        }
        let list = [e("a.com", 200), e("a.com", 500, ["Credit card", "AWS key"]), e("b.com", 200)]
        let hosts = TrafficSummary.rows(list, by: .domain)
        XCTAssertEqual(hosts.map(\.key), ["a.com", "b.com"])
        XCTAssertEqual(hosts[0].failures, 1)
        XCTAssertEqual(hosts[0].milliseconds, 200)
        XCTAssertEqual(TrafficSummary.rows(list, by: .finding).map(\.key), ["AWS key", "Credit card"])
        XCTAssertTrue(TrafficSummary.rows([], by: .status).isEmpty)
    }
}
