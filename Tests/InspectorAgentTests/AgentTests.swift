@testable import InspectorAgent
@testable import InspectorCore
@testable import InspectorEngine
import InspectorModules
import XCTest

/// The tools on an engine without the app, with traffic put straight into its session or sent to a small server here.
@MainActor
final class AgentTests: XCTestCase {
    private var host: HeadlessHost!
    private var tools: AgentTools!
    private var policy = AgentPolicy(access: .full)
    private var server: Process!
    nonisolated private static let home: URL = {
        let u = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ti-agent-\(UUID().uuidString.prefix(8))")
        setenv("INSPECTOR_HOME", u.path, 1)
        return u
    }()

    override func setUp() async throws {
        _ = Self.home
        var p = Profile(name: "Test")
        p.scope.mode = .all
        p.ingress.proxyPort = 0
        host = try HeadlessHost(profile: p)
        policy = AgentPolicy(access: .full)
        tools = AgentTools(host: host) { [unowned self] in policy }
    }
    override func tearDown() async throws {
        server?.terminate()
        await host.shutdown()
    }
    override class func tearDown() { try? FileManager.default.removeItem(at: home) }

    @discardableResult
    private func call(_ tool: String, _ json: JSONValue = [:]) async throws -> JSONValue {
        let r = await tools.call(tool, json, client: "test")
        if r.isError { throw AgentError(r.text) }
        return (try? JSONValue(parsing: Data(r.text.utf8))) ?? .string(r.text)
    }
    private func refusal(_ tool: String, _ json: JSONValue = [:]) async -> String {
        let r = await tools.call(tool, json, client: "test")
        XCTAssertTrue(r.isError, "\(tool) should fail but said \(r.text)")
        return r.text
    }

    /// Answers every request with what it received, as JSON.
    private func startServer() async throws -> Int {
        let code = """
        import http.server, json
        class H(http.server.BaseHTTPRequestHandler):
            def do(self):
                b = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
                out = json.dumps({'method': self.command, 'path': self.path, 'headers': dict(self.headers), 'body': b}).encode()
                self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(out))); self.end_headers(); self.wfile.write(out)
            do_GET = do_POST = do_PUT = do
            def log_message(self, *a): pass
        s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H); print(s.server_port, flush=True); s.serve_forever()
        """
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-c", code]
        p.standardOutput = out
        try p.run()
        server = p
        let line = String(decoding: out.fileHandleForReading.availableData, as: UTF8.self)
        return try XCTUnwrap(Int(line.trimmingCharacters(in: .whitespacesAndNewlines)))
    }

    // MARK: Coding

    /// Every step the list offers is known, and an engine without the app says why it cannot ask.
    func testPermissions() async throws {
        let states = try await call("status")["permissions"]
        XCTAssertEqual(states, ["wifi_name": "unknown", "local_network": "unknown"])
        for step in ["allow_wifi_name", "allow_local_network"] {
            let answer = await refusal("setup", ["step": .string(step)])
            XCTAssertTrue(answer.contains("Only the app has permissions"), answer)
        }
    }

    func testFiltersKeepTheirMeaningOnTheWayToAnAgentAndBack() throws {
        for text in ["host:example.com status:5xx", "app:Slack OR app:Mail", "-host:a.com \"two words\"", "header.x-api-key:abc size:>=1M", "url:/items\\/\\d+/", "cookie.sid:*", "path:=/v1"] {
            let node = try FilterCoding.decode(.string(text)), shown = FilterCoding.encode(node)
            XCTAssertNotNil(shown.string, text)
            XCTAssertEqual(FilterCoding.encode(try FilterCoding.decode(shown)), shown, text)
        }
        // What the search bar cannot say stays a tree.
        let nested: JSONValue = ["any": [["all": ["host:a.com", "method:GET"]], ["not": "status:200"], ["field": "path", "op": "hasPrefix", "value": "/v1"]]]
        let node = try FilterCoding.decode(nested), shown = FilterCoding.encode(node)
        XCTAssertNotNil(shown.object)
        XCTAssertEqual(FilterCoding.encode(try FilterCoding.decode(shown)), shown)
        XCTAssertEqual(FilterCoding.encode(.everything), "")
        var quoted = FilterCondition(.path, .contains, "a\"b")
        quoted.negated = true
        XCTAssertNotNil(FilterCoding.encode(.condition(quoted)).object)
    }

    func testTypingErrorsInFiltersAreReported() {
        for bad in ["hots:example.com", "host:a.com AND method:GET", "url:/(/", "(host:a.com)"] { XCTAssertThrowsError(try FilterCoding.decode(.string(bad)), bad) }
        XCTAssertThrowsError(try FilterCoding.decode(["field": "nope", "value": "x"]))
        XCTAssertThrowsError(try FilterCoding.decode(["field": "host", "op": "like", "value": "x"]))
        XCTAssertNoThrow(try FilterCoding.decode("https://example.com/a"))
        XCTAssertNoThrow(try FilterCoding.decode(["field": "text", "value": "error:5"]))
    }

    func testEveryActionSurvivesTheRoundTrip() throws {
        let file = InspectorPaths.agentFiles.appendingPathComponent("answer.bin")
        try Data([1, 2]).write(to: file)
        for a in RuleAction.templates + [.redirect(host: "b.com", port: 8443), .block(.hang)] {
            var a = a
            if case .setJSON = a { a = .setJSON(path: "**.health", value: "100") }
            if case .setBodyFromFile = a { a = .setBodyFromFile(path: file.path) }
            if case .respondWithFile(_, let s) = a { a = .respondWithFile(path: file.path, status: s) }
            let shown = ActionCoding.encode(a, hidesSecrets: false)
            XCTAssertEqual(try ActionCoding.decode(shown, knownFiles: [file.path]), a)
            XCTAssertTrue(ActionCoding.help.contains(try XCTUnwrap(shown["type"]?.string)))
        }
        for path in ["**.password", "password.*", #"my\.app.password"#] {
            XCTAssertEqual(ActionCoding.encode(.setJSON(path: path, value: "hunter22"), hidesSecrets: true)["value"], .string(Redactor.mark), path)
        }
        XCTAssertEqual(ActionCoding.encode(.setJSON(path: "**.health", value: "100"), hidesSecrets: true)["value"], 100)
        // The text "5" is not the number 5.
        for value in ["5", 5, "a", true, ["x": [1, "2"]]] as [JSONValue] {
            let action = try ActionCoding.decode(["type": "set_json", "path": "id", "value": value], knownFiles: [])
            XCTAssertEqual(ActionCoding.encode(action, hidesSecrets: false)["value"], value)
        }
    }

    // MARK: Traffic put straight into the session

    @discardableResult
    private func put(_ target: String = "/x", type: String? = nil, _ body: String = "", headers: [Header] = [], at: Date = Date()) throws -> Exchange {
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "App"), proto: .http1, interception: .plaintext, scheme: "http", host: "h.test", port: 80, method: "POST", target: target)
        (e.startedAt, e.endedAt, e.status) = (at, at.addingTimeInterval(1), 200)
        e.request.headers = headers + (type.map { [Header("Content-Type", $0)] } ?? [])
        e.request.bodySize = body.utf8.count
        try AnalyzerRegistry.finish(&e, request: Data(body.utf8), response: Data(), store: try XCTUnwrap(host.liveStore))
        host.engine?.recorder.onExchange?(e)
        return e
    }
    private func id(_ e: Exchange) -> JSONValue { .string(e.id.uuidString) }

    func testPagesMissNothingAtTheSameMoment() async throws {
        let at = Date(timeIntervalSince1970: 1_700_000_000)
        for i in 0..<5 { try put("/p\(i)", at: at) }
        var seen: [String] = [], before: JSONValue?
        for _ in 0..<4 {
            let page = try await call("list_traffic", .object(["limit": 2].merging(before.map { ["before_id": $0] } ?? [:]) { $1 }))
            let list = page["traffic"]?.array ?? []
            seen += list.compactMap { $0["url"]?.string }
            guard let last = list.last?["id"], page["more"] != nil else { break }
            before = last
        }
        XCTAssertEqual(seen.count, 5, "\(seen)")
        XCTAssertEqual(Set(seen).count, 5)
    }

    func testFiltersDoNotGiveSecretsAway() async throws {
        try put(type: "application/json", #"{"password":"hunter2"}"#, headers: [Header("Authorization", "Bearer sesame")])
        for f in [["field": "requestHeader", "key": "Authorization", "op": "hasPrefix", "value": "Bearer s"], ["field": "json", "key": "password", "op": "matches", "value": "^hunter[0-4]$"]] as [JSONValue] {
            let r = try await call("list_traffic", ["filter": f])
            XCTAssertEqual(r["matched"], 0, f.text())
        }
    }

    func testCallsAtTheSameTimeDoNotUndoEachOther() async throws {
        host.profile.scope.mode = .selected
        host.profile.scope.apps = []
        let tools = self.tools!
        async let a = tools.call("choose_apps", ["add": [["app": "zipinfo"]]], client: "t")
        async let b = tools.call("choose_apps", ["add": [["app": "whoami"]]], client: "t")
        let (x, y) = await (a, b)
        XCTAssertFalse(x.isError || y.isError, x.text + y.text)
        XCTAssertEqual(host.profile.scope.apps.count, 2)

        for i in 0..<40 { try put(i % 2 == 0 ? "/even" : "/odd") }
        async let c = tools.call("export_traffic", ["filter": "path:/even", "name": "same"], client: "t")
        async let d = tools.call("export_traffic", ["filter": "path:/odd", "name": "same"], client: "t")
        let (p, q) = await (c, d)
        let paths = try [p, q].map { try XCTUnwrap(JSONValue(parsing: Data($0.text.utf8))["path"]?.string) }
        XCTAssertNotEqual(paths[0], paths[1])
    }

    func testArgumentsOfTheWrongKindAreRefused() async throws {
        let wrong: [(String, JSONValue)] = [
            ("save_rule", ["filter": "", "enabled": "false", "actions": [["type": "set_status", "status": 500]]]),
            ("save_rule", ["filter": "", "actions": [["type": "redirect", "host": "a", "port": "8443"]]]),
            ("save_rule", ["filter": "", "actions": [["type": "set_status", "status": 500, "stauts": 1]]]),
            ("list_traffic", ["filter": ["all": ["method:POST"], "any": ["path:/zzz"]]]),
            ("list_traffic", ["limit": "many"]),
        ]
        for (tool, a) in wrong { _ = await refusal(tool, a) }
        XCTAssertTrue(host.profile.rules.isEmpty)
        try put()
        let r = try await call("list_traffic", ["filter": ["field": "status", "value": "2xx"]])
        XCTAssertEqual(r["matched"], 1)
    }

    func testAnAnswerFromBytesKeepsItsType() async throws {
        try await call("save_rule", ["filter": "", "actions": [["type": "respond", "content_type": "image/svg+xml", "body_base64": "PHN2Zy8+"]]])
        guard case .respondWithFile(let path, let status)? = host.profile.rules.first?.actions.first else { return XCTFail() }
        let request = EditableRequest(method: "GET", scheme: "http", host: "a", port: 80, target: "/", headers: [], body: Data())
        guard case .respond(let r) = RuleEngine.apply([.respondWithFile(path: path, status: status)], to: request).0 else { return XCTFail() }
        XCTAssertEqual(r.headers.first("Content-Type"), "image/svg+xml")
        XCTAssertEqual(r.body, Data("<svg/>".utf8))
    }

    func testARequestWhileRecordingIsPausedIsRefusedAtOnce() async throws {
        host.isRecording = false
        let text = await refusal("send_request", ["url": "http://127.0.0.1:1/"])
        XCTAssertTrue(text.contains("paused"), text)
    }

    func testSecretsStayWithTheirServer() throws {
        func left(_ scheme: String, _ port: Int) -> String? {
            var r = EditableRequest(method: "GET", scheme: scheme, host: "h.test", port: port, target: "/", headers: [Header("Authorization", "Bearer x")], body: Data())
            _ = tools.leaveOutSecrets(&r, recordedFor: ("http", "h.test", 80))
            return r.headers.first("Authorization")
        }
        XCTAssertNotNil(left("http", 80))
        XCTAssertNotNil(left("https", 443))
        XCTAssertNil(left("http", 8080))
    }

    func testBracketsAroundAnAddressOfVersionSix() throws {
        var r = EditableRequest(method: "GET", scheme: "https", host: "", port: 443, target: "/", headers: [], body: Data())
        try AgentTools.setURL("http://[::1]:8080/a", &r)
        XCTAssertEqual("\(r.host) \(r.port) \(r.target)", "::1 8080 /a")
    }

    func testADifferenceFarDownIsMentioned() async throws {
        let same = (0..<6000).map { "same \($0)" }.joined(separator: "\n")
        let a = try put(type: "text/plain", same + "\nAAA"), b = try put(type: "text/plain", same + "\nBBB")
        let r = await tools.call("compare_exchanges", ["a": id(a), "b": id(b)], client: "t")
        XCTAssertFalse(r.isError, r.text)
        XCTAssertTrue(r.text.contains("differ only after line 5000"), String(r.text.suffix(300)))
    }

    func testABatchOfMessages() async throws {
        let server = MCPServer { _, _, _ in ToolResult(text: "") }
        let out = await server.answer(Data(#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#.utf8))
        XCTAssertEqual(try JSONValue(parsing: XCTUnwrap(out)).array?.compactMap { $0["id"]?.int }.sorted(), [1, 2])
    }

    func testToolDescriptionsAreComplete() async throws {
        XCTAssertEqual(Set(AgentTool.all.map(\.name)).count, AgentTool.all.count)
        for t in AgentTool.all {
            XCTAssertTrue(Set(t.required).isSubset(of: t.properties.map(\.0)), t.name)
            // Every tool on the list is known to the dispatcher.
            let r = await tools.call(t.name, ["no_such_argument": 1], client: "test")
            XCTAssertTrue(r.text.contains("has no no_such_argument"), t.name)
        }
        for word in AgentGuide.text.matches(of: #/`([a-z]+_[a-z_]+)[ `]/#).map({ String($0.1) }) where word != "to_do" { XCTAssertNotNil(AgentTool.named(word), "the guide names \(word)") }
    }

    // MARK: Modules

    func testModuleRecordsAreListedReadAndExportedWithoutSecrets() async throws {
        let log = host.modules.named("serial")!.log, secret = #"{"password":"hunter22"}"#
        log.add([ModuleRecord(kind: "data", source: "/dev/cu.x", title: "boot ok", direction: .incoming, data: Data("boot ok".utf8)),
                 ModuleRecord(kind: "data", source: "/dev/cu.x", title: secret, direction: .incoming, data: Data(secret.utf8)),
                 ModuleRecord(kind: "data", source: "/dev/cu.x", title: "wifi password: hunter22, ok", direction: .incoming, data: Data("wifi password: hunter22, ok".utf8))])
        policy.hidesSecrets = true
        let all = await tools.call("list_records", ["module": "serial"], client: "test")
        XCTAssertTrue(all.text.contains("boot ok"), all.text)
        XCTAssertFalse(all.text.contains("hunter22"), all.text)
        let next = await tools.call("list_records", ["module": "serial", "after_id": 1], client: "test")
        XCTAssertFalse(next.text.contains("boot ok"))
        // Nor can they be guessed by what a filter finds.
        for guess in ["hunter2", "-hunter2"] {
            let found = try await call("list_records", ["module": "serial", "filter": .string(guess)])
            XCTAssertEqual(found["matching"]?.int, guess.hasPrefix("-") ? 3 : 0, guess)
        }
        let one = await tools.call("get_record", ["module": "serial", "id": 2], client: "test")
        XCTAssertFalse(one.isError, one.text)
        XCTAssertFalse(one.text.contains("hunter22"), one.text)
        let file = await tools.call("export_records", ["module": "serial"], client: "test")
        let path = try XCTUnwrap(try JSONDecoder().decode(JSONValue.self, from: Data(file.text.utf8))["path"]?.string)
        let line = try XCTUnwrap(String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").last)
        XCTAssertFalse(line.contains("hunter22"))
        let text = try XCTUnwrap(try JSONDecoder().decode(JSONValue.self, from: Data(line.utf8))["data"]?.string)
        let bytes = try XCTUnwrap(Data(base64Encoded: text))
        XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains("hunter22"))
        let sent = await tools.call("send_to_module", ["module": "serial", "text": "x"], client: "test")
        XCTAssertTrue(sent.isError)
        try await call("clear_records", ["module": "serial"])
        XCTAssertTrue(log.records.isEmpty)
    }

    func testWaitingForRecordsFindsNewAndChangedOnes() async throws {
        let log = host.modules.named("wifi")!.log
        log.add([ModuleRecord(kind: "network", source: "a", title: "one", key: "a")])
        for change in [ModuleRecord(kind: "network", source: "b", title: "two", key: "b"), ModuleRecord(kind: "network", source: "a", title: "three", key: "a")] {
            _ = Task { @MainActor in
                try await Task.sleep(for: .milliseconds(300))
                log.add([change])
            }
            let r = try await call("list_records", ["module": "wifi", "filter": .string("title:" + change.title), "wait_seconds": 30])
            XCTAssertEqual(r["matching"]?.int, 1, change.title)
        }
    }

    func testModuleListNamesEveryModule() async throws {
        let r = await tools.call("list_modules", [:], client: "test")
        for m in host.modules.all { XCTAssertTrue(r.text.contains(m.info.id)) }
        let choices = AgentTool.named("start_module")!.properties.first { $0.0 == "module" }!.1["enum"]?.array
        XCTAssertEqual(choices?.compactMap(\.string), host.modules.all.map(\.info.id))
    }

    // MARK: Permission

    func testNothingIsAllowedUntilTheUserAllowsIt() async throws {
        var refused: [String] = []
        tools.onRefused = { refused.append($0) }
        policy.access = .off
        for t in AgentTool.all where t.name != "guide" {
            let text = await refusal(t.name)
            XCTAssertTrue(text.contains("not allowed"), t.name)
        }
        XCTAssertEqual(refused.count, AgentTool.all.count - 1)
        try await call("guide")

        policy.access = .read
        for t in AgentTool.all where t.effect != .reads { let text = await refusal(t.name); XCTAssertTrue(text.contains("only look"), t.name) }
        try await call("status")
        try await call("sessions", ["action": "list"])
        _ = await refusal("sessions", ["action": "new"])
        XCTAssertFalse(host.isCapturing)
    }

    func testCallsAreShownToTheUserWithoutTokens() async throws {
        var calls: [AgentTools.Call] = []
        tools.onCall = { calls.append($0) }
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk"
        try await call("list_traffic", ["filter": ["field": "text", "value": .string(token)]])
        _ = await refusal("get_exchange", ["id": "00000000"])
        XCTAssertEqual(calls.map(\.tool), ["list_traffic", "get_exchange"])
        XCTAssertFalse(calls[0].arguments.contains(token))
        XCTAssertNotNil(calls[1].error)
    }

    // MARK: Whole tasks

    func testCaptureReadChangeAndRepeat() async throws {
        let port = try await startServer(), base = "http://127.0.0.1:\(port)"
        try await call("capture", ["action": "start", "way": "manual"])
        XCTAssertTrue(host.isCapturing)

        let made = try await call("send_request", ["url": .string(base + "/login?token=abc123&page=2"), "body": "{\"user\":{\"id\":5},\"password\":\"hunter2\"}",
                                                   "set_headers": ["Authorization": "Bearer sesame", "Content-Type": "application/json"]])
        let id = try XCTUnwrap(made["id"])
        XCTAssertEqual(made["status"], 200)
        XCTAssertEqual(made["method"], "POST")
        // The server's echo holds the secrets once more, as text inside JSON: those a pattern cannot know. What was sent must be clean.
        let sent = try XCTUnwrap(made["request"]).text() + (made["url"]?.string ?? "")
        for secret in ["hunter2", "sesame", "abc123"] { XCTAssertFalse(sent.contains(secret), secret) }
        XCTAssertTrue(sent.contains(Redactor.mark))

        // Repeated with a change: the hidden secrets go along to the same server.
        let again = try await call("send_request", ["from_id": id, "set_json": ["user.id": 6], "set_query": ["page": "3"]])
        let stored = try XCTUnwrap(host.liveExchanges().first { $0.id.uuidString.hasPrefix(again["id"]?.string ?? "-") })
        let echo = String(decoding: host.liveStore!.body(stored, .response), as: UTF8.self)
        for part in ["hunter2", "Bearer sesame", "token=abc123", "page=3", #"\"id\":6"#] { XCTAssertTrue(echo.contains(part), "\(part) in \(echo)") }

        // But not to another one.
        let elsewhere = try await call("send_request", ["from_id": id, "url": .string("http://localhost:\(port)/x")])
        XCTAssertNotNil(elsewhere["note_about_secrets"])
        let other = try XCTUnwrap(host.liveExchanges().first { $0.id.uuidString.hasPrefix(elsewhere["id"]?.string ?? "-") })
        let leaked = String(decoding: host.liveStore!.body(other, .response), as: UTF8.self)
        for secret in ["hunter2", "sesame"] { XCTAssertFalse(leaked.contains(secret), secret) }

        // Writing the mark back would destroy the secret.
        let text = await refusal("send_request", ["from_id": id, "set_headers": ["Authorization": .string(Redactor.mark)]])
        XCTAssertTrue(text.contains("hidden"))

        let list = try await call("list_traffic", ["filter": "path:/login method:POST", "limit": 1])
        XCTAssertEqual(list["matched"], 2)
        XCTAssertEqual(list["traffic"]?.array?.first?["id"], again["id"])
        let older = try await call("list_traffic", ["filter": "path:/login", "before_id": again["id"]!])
        XCTAssertEqual(older["traffic"]?.array?.map { $0["id"] }, [id])
        let sum = try await call("summarize_traffic", ["by": "status"])
        XCTAssertEqual(sum["groups"]?.array?.first?["count"], 3)

        let field = try await call("get_body", ["id": id, "side": "request", "json_path": "password"])
        XCTAssertFalse(field.text().contains("hunter2"))
        let encoded = try await call("get_body", ["id": id, "side": "request", "format": "base64"])
        XCTAssertFalse(String(decoding: Data(base64Encoded: encoded["text"]?.string ?? "") ?? Data(), as: UTF8.self).contains("hunter2"))
        // Two requests that differ in a hidden password only must not be called the same.
        let changed = try await call("send_request", ["from_id": id, "set_json": ["password": "other77"]])
        let secretly = try await call("compare_exchanges", ["a": id, "b": changed["id"]!])
        XCTAssertTrue(secretly["request"]?.string?.contains("secrets") ?? false, secretly.text())
        try await call("delete_traffic", ["ids": [changed["id"]!]])

        // A web token: who issued it and when it ends, but neither the token nor whose it is.
        func code(_ s: String) -> String { Data(s.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "") }
        let jwt = code(#"{"alg":"none"}"#) + "." + code(#"{"iss":"https://id.test","email":"ann@id.test","exp":1300819380}"#) + "."
        let bearer = try await call("send_request", ["url": .string(base + "/jwt"), "set_headers": ["Authorization": .string("Bearer " + jwt)]])
        let hidden = try await call("get_exchange", ["id": bearer["id"]!])["web_tokens"]
        XCTAssertEqual(hidden?.array?.first?["issuer"], "https://id.test")
        XCTAssertEqual(hidden?.array?.first?["warnings"]?.array?.count, 2)
        XCTAssertTrue(hidden?.text().contains("email") ?? false)
        XCTAssertFalse(hidden?.text().contains("ann@id.test") ?? true)
        policy.hidesSecrets = false
        let open = try await call("get_exchange", ["id": bearer["id"]!])["web_tokens"]
        XCTAssertEqual(open?.array?.first?["claims"]?["email"], "ann@id.test")
        try await call("delete_traffic", ["ids": [bearer["id"]!]])

        let shown = try await call("get_body", ["id": id, "side": "request", "json_path": "password"])
        XCTAssertTrue(shown.text().contains("hunter2"))

        let diff = try await call("compare_exchanges", ["a": id, "b": again["id"]!])
        XCTAssertTrue(diff["request"]?.string?.contains("+     \"id\" : 6") ?? false, diff.text())
        try await call("annotate_traffic", ["ids": [id], "flagged": true, "comment": "here"])
        let flagged = try await call("list_traffic", ["filter": "flagged:yes"])
        XCTAssertEqual(flagged["traffic"]?.array?.first?["comment"], "here")
        try await call("delete_traffic", ["filter": "flagged:yes"])
        XCTAssertEqual(host.liveExchanges().count, 2)
        let nothing = await refusal("delete_traffic")
        XCTAssertTrue(nothing.contains("all: true"))
    }

    func testABadNetworkKeepsItsTargetUntilItIsRemoved() async throws {
        try await call("set_network", ["offline": true, "only_for": "host:a.test"])
        let next = try await call("set_network", ["preset": "Off", "down_kbps": 8000])["conditions"]
        XCTAssertEqual(next?["scope"], "host:a.test")
        XCTAssertEqual(next?["name"], "Custom", "it is on, so not named Off")
        XCTAssertEqual(next?["enabled"], true)
        let all = try await call("set_network", ["preset": "Off", "only_for": ""])["conditions"]
        XCTAssertEqual(all?["scope"], "")
        XCTAssertEqual(all?["enabled"], false)
        XCTAssertEqual(all?["name"], "Off")
    }

    func testAHeldWebSocketMessageIsChangedOrDropped() async throws {
        try await call("capture", ["action": "start"])
        try await call("set_interventions", ["on": true])
        try await call("save_breakpoint", ["filter": "body:hp"])
        let engine = try XCTUnwrap(host.engine), breakpoints = engine.breakpoints
        let e = Exchange(flowID: UUID(), source: .unknown, proto: .websocket, interception: .plaintext, scheme: "http", host: "web.test", port: 80, method: "GET", target: "/ws")
        func send() -> Task<MessageOutcome, Never> { Task { var e = e; return await breakpoints.message(Data(#"{"hp":1}"#.utf8), &e, .request, client: .permanent) } }
        for (change, wanted) in [(["set_json": ["hp": 5]], #"{"hp":5}"#), (["body": "new"], "new"), ([:], #"{"hp":1}"#)] as [([String: JSONValue], String)] {
            let sending = send()
            let held = try await call("list_held", ["wait_seconds": 20])
            let m = try XCTUnwrap(held["held"]?.array?.first)
            XCTAssertEqual(m["kind"], "WebSocket message")
            let refused = await refusal("resolve_held", ["id": m["id"]!, "decision": "go_on", "url": "http://x.test/"])
            XCTAssertTrue(refused.contains("only a body"), refused)
            try await call("resolve_held", .object(["id": m["id"]!, "decision": "go_on"].merging(change) { a, _ in a }))
            guard case .forward(let sent) = await sending.value else { return XCTFail("it goes on") }
            XCTAssertEqual(String(decoding: sent, as: UTF8.self), wanted)
        }
        let sending = send()
        let id = try await call("list_held", ["wait_seconds": 20])["held"]?.array?.first?["id"]
        try await call("resolve_held", ["id": XCTUnwrap(id), "decision": "abort"])
        guard case .drop = await sending.value else { return XCTFail("it is dropped") }
    }

    func testRulesAndHeldMessages() async throws {
        let port = try await startServer(), base = "http://127.0.0.1:\(port)"
        try await call("capture", ["action": "start"])
        let rule = try await call("save_rule", ["name": "Fail", "filter": "path:/pay", "actions": [["type": "respond", "status": 503, "body": "{\"e\":1}"]]])
        XCTAssertNotNil(rule["hint"], "the agent must learn that nothing happens yet")
        try await call("set_interventions", ["on": true])
        let failed = try await call("send_request", ["url": .string(base + "/pay")])
        XCTAssertEqual(failed["status"], 503)
        XCTAssertEqual(failed["rules"], ["Fail"])
        // Only what is named changes.
        let id = try XCTUnwrap(rule["rule"]?["id"])
        let changed = try await call("save_rule", ["id": id, "actions": [["type": "respond", "status": 404, "body_base64": "AAH/"]]])
        XCTAssertEqual(changed["rule"]?["name"], "Fail")
        let binary = try await call("send_request", ["url": .string(base + "/pay")])
        XCTAssertEqual(binary["status"], 404)
        XCTAssertEqual(binary["received"], 3)
        try await call("delete_rule", ["id": id])
        XCTAssertTrue(host.profile.rules.isEmpty)

        try await call("save_breakpoint", ["filter": "path:/hold", "on_response": true, "once": false])
        let tools = self.tools!
        async let sending = tools.call("send_request", ["url": .string(base + "/hold"), "body": "{\"n\":1}"], client: "test")
        let held = try await call("list_held", ["wait_seconds": 20])
        let first = try XCTUnwrap(held["held"]?.array?.first)
        XCTAssertEqual(first["side"], "request")
        try await call("resolve_held", ["id": first["id"]!, "decision": "go_on", "set_json": ["n": 2]])
        var answer: JSONValue?
        for _ in 0..<100 where answer == nil {
            answer = try await call("list_held", ["wait_seconds": 1])["held"]?.array?.first { $0["side"] == "response" }
        }
        try await call("resolve_held", ["id": try XCTUnwrap(answer?["id"]), "decision": "go_on", "status": 418])
        let end = try JSONValue(parsing: Data(await sending.text.utf8))
        XCTAssertEqual(end["status"], 418)
        XCTAssertTrue(end["response"]?["body"]?["text"]?.string?.contains(#"\"n\":2"#) ?? false, end.text())
        let gone = await refusal("resolve_held", ["id": first["id"]!, "decision": "abort"])
        XCTAssertTrue(gone.contains("list_held"))
    }

    func testRulesThatCannotWorkAreRefused() async throws {
        for (side, action) in [("response", ["type": "redirect", "host": "a.com"]), ("request", ["type": "set_status", "status": 500]), ("request", ["type": "fly"]),
                               ("response", ["type": "set_json", "path": "items.**", "value": 1]), ("response", ["type": "set_json", "path": "", "value": 1]),
                               ("request", ["type": "set_header", "name": "X"]), ("request", ["type": "replace_in_body", "find": "(", "with": "", "regex": true])] as [(String, JSONValue)] {
            _ = await refusal("save_rule", ["side": .string(side), "filter": "", "actions": [action]])
        }
        XCTAssertTrue(host.profile.rules.isEmpty)
    }

    /// Text in the traffic may talk an agent into sending a file of this Mac away.
    func testRulesReadOnlyTheAgentsFolder() async throws {
        let outside = Self.home.appendingPathComponent("secret.txt")
        try Data("s".utf8).write(to: outside)
        try FileManager.default.createSymbolicLink(at: InspectorPaths.agentFiles.appendingPathComponent("link"), withDestinationURL: outside)
        for path in [outside.path, "../secret.txt", "link", "/etc/hosts"] {
            let text = await refusal("save_rule", ["filter": "", "actions": [["type": "set_body_from_file", "path": .string(path)]]])
            XCTAssertTrue(text.contains("only from"), "\(path): \(text)")
        }
        try Data("ok".utf8).write(to: InspectorPaths.agentFiles.appendingPathComponent("mine.txt"))
        try await call("save_rule", ["filter": "", "actions": [["type": "set_body_from_file", "path": "mine.txt"]]])
        // A file the user's own rule reads may stay when an agent changes that rule.
        host.profile.rules = [Rule(name: "Mine", actions: [.respondWithFile(path: outside.path, status: 200)])]
        try await call("save_rule", ["id": .string(host.profile.rules[0].id.uuidString), "actions": [["type": "respond_with_file", "path": .string(outside.path), "status": 201]]])
    }

    func testSettingsAreChangedInPartAndChecked() async throws {
        host.profile.rules = [Rule(name: "Keep", actions: [.delay(milliseconds: 1)])]
        let id = host.profile.id
        try await call("update_settings", ["settings": ["scope": ["includeHosts": ["a.com"]], "tls": ["http2": false], "breakpointTimeout": 30,
                                                        "conditions": ["scope": "host:a.com"], "savedFilters": [["name": "Errors", "query": "status:5xx"]],
                                                        "ingress": ["reversePorts": [["localPort": 9001, "host": "db.test", "port": 443]]]]])
        let p = host.profile
        XCTAssertEqual(p.scope.includeHosts, ["a.com"])
        XCTAssertEqual(p.scope.excludeHosts, CaptureScope.defaultExclusions)
        XCTAssertEqual(p.scope.mode, .all)
        XCTAssertFalse(p.tls.http2)
        XCTAssertTrue(p.tls.blockQUIC)
        XCTAssertEqual(p.conditions.scope.conditions.first?.field, .host)
        XCTAssertEqual(p.savedFilters.first?.query, "status:5xx")
        XCTAssertEqual(p.ingress.reversePorts.first?.localPort, 9001)
        XCTAssertEqual(p.rules.first?.name, "Keep")
        XCTAssertEqual(p.id, id)
        try await call("update_settings", ["settings": ["tls": ["http2": .null], "conditions": ["scope": .null], "ingress": ["reversePorts": []]]])
        XCTAssertTrue(host.profile.tls.http2)
        XCTAssertTrue(host.profile.conditions.scope.conditions.isEmpty)

        let before = host.profile
        for bad in [["tsl": ["http2": false]], ["tls": ["htp2": false]], ["tls": ["http2": "no"]], ["ingress": ["proxyPort": 99999]], ["scope": ["mode": "some"]], ["scope": ["apps": []]],
                    ["conditions": ["scope": "path:/x"]], ["conditions": ["lossPercent": 200]], ["rules": []], "x"] as [JSONValue] {
            _ = await refusal("update_settings", ["settings": bad])
        }
        XCTAssertEqual(host.profile, before)
    }

    func testNetworkAndApps() async throws {
        try await call("set_network", ["preset": "Very lossy", "latency_ms": 10, "only_for": "host:a.com"])
        XCTAssertEqual(host.profile.conditions.lossPercent, 30)
        XCTAssertEqual(host.profile.conditions.latencyMS, 10)
        XCTAssertTrue(host.profile.conditions.enabled)
        try await call("set_network", ["preset": "Off"])
        XCTAssertFalse(host.profile.conditions.enabled)
        XCTAssertEqual(host.profile.conditions.scope.conditions.count, 1)

        let chosen = try await call("choose_apps", ["mode": "selected", "add": [["app": "/usr/bin/curl", "hosts": ["a.com"]], ["app": "TextEdit"]]])
        XCTAssertEqual(host.profile.scope.apps.map(\.path), ["/usr/bin/curl", "/System/Applications/TextEdit.app"], chosen.text())
        XCTAssertEqual(host.profile.scope.apps.last?.bundleID, "com.apple.TextEdit")
        try await call("choose_apps", ["add": [["app": "/usr/bin/curl"]], "remove": ["TextEdit"]])
        XCTAssertEqual(host.profile.scope.apps.map(\.name), ["curl"])
        XCTAssertEqual(host.profile.scope.apps[0].hosts, [])
        try await call("choose_apps", ["replace": true, "add": [["path": "/usr/bin/curl"]]])
        try await call("choose_apps", ["replace": true, "add": [["app": "zipinfo"]]])
        XCTAssertEqual(host.profile.scope.apps.map(\.path), ["/usr/bin/zipinfo"])
        _ = await refusal("choose_apps", ["add": [["app": "No Such App 123"]]])
        XCTAssertEqual(host.profile.scope.apps.count, 1)
    }

    /// Agents add VPN devices and see their state, never what lets one in.
    func testVPNDevicesWithoutSecrets() async throws {
        let engine = try XCTUnwrap(host.engine)
        engine.vpnPorts = (0, 0)
        for d in engine.vpnDevices.all { try engine.vpnDevices.remove(d.id) }
        try await call("capture", ["action": "start"])
        let none = try await call("device_setup", ["device": "vpn"]).text()
        XCTAssertTrue(none.contains("No device yet"), none)
        let answer = try await call("device_setup", ["device": "vpn", "name": "Phone"]).text()
        XCTAssertTrue(host.profile.ingress.vpnEnabled && host.profile.ingress.allowDevices)
        XCTAssertNotNil(engine.vpn, "it listens at once")
        XCTAssertTrue(answer.contains("Phone: not connected"), answer)
        let d = try XCTUnwrap(engine.vpnDevices.all.first)
        let settings = try await call("get_settings").text(), status = try await call("status").text()
        let exported = String(decoding: try JSONEncoder().encode(host.profile), as: UTF8.self)
        for text in [answer, settings, status, exported] { XCTAssertFalse(text.contains(d.secret) || text.contains(d.token)) }
        XCTAssertTrue(settings.contains("vpnEnabled"), settings)
        _ = await refusal("device_setup", ["device": "vpn", "name": "Phone"])
        try await call("profiles", ["action": "create", "name": "Other"])
        try await call("profiles", ["action": "use", "name": "Test"])
        host.use(Profile(name: "Fresh"))
        try await host.settle()
        XCTAssertTrue(host.profile.ingress.vpnEnabled && engine.vpn != nil, "another profile must not cut the devices off")
        try engine.vpnDevices.remove(d.id)
    }

    func testSessionsProfilesAndExport() async throws {
        let port = try await startServer()
        try await call("send_request", ["url": .string("http://127.0.0.1:\(port)/a"), "set_headers": ["Cookie": "sid=topsecret"]])
        let file = try await call("export_traffic", ["format": "curl", "name": "../../out"])
        let path = try XCTUnwrap(file["path"]?.string)
        XCTAssertTrue(path.hasPrefix(InspectorPaths.agentFiles.path + "/"), path)
        XCTAssertFalse(try String(contentsOfFile: path, encoding: .utf8).contains("topsecret"))
        let second = try await call("export_traffic", ["format": "curl", "name": "../../out"])
        XCTAssertNotEqual(second["path"], file["path"], "nothing is overwritten")

        let save = try await call("sessions", ["action": "save", "name": "kept"]), saved = try XCTUnwrap(save["path"])
        try await call("sessions", ["action": "new"])
        XCTAssertTrue(host.liveExchanges().isEmpty)
        let old = try await call("list_traffic", ["session": saved])
        XCTAssertEqual(old["matched"], 1)
        let listed = try await call("sessions", ["action": "list"]), list = try XCTUnwrap(listed.array)
        let current = try XCTUnwrap(list.first { $0["current"] == true }?["name"])
        _ = await refusal("sessions", ["action": "delete", "name": current])
        _ = await refusal("sessions", ["action": "delete", "name": saved])

        // A database that is not a session must not be touched.
        let foreign = Self.home.appendingPathComponent("foreign.tisession")
        try Data("not a database, only text that is long enough".utf8).write(to: foreign)
        _ = await refusal("list_traffic", ["session": .string(foreign.path)])
        XCTAssertEqual(try Data(contentsOf: foreign).count, 45)

        try await call("profiles", ["action": "create", "name": "Second"])
        XCTAssertEqual(host.profile.name, "Second")
        try await call("profiles", ["action": "use", "name": "Test"])
        try await call("profiles", ["action": "delete", "name": "Second"])
        XCTAssertFalse(host.profiles.contains { $0.name == "Second" })
    }

    func testWaitingForTraffic() async throws {
        let port = try await startServer()
        let tools = self.tools!
        async let waiting = tools.call("wait_for_traffic", ["filter": "path:/later", "timeout_seconds": 30], client: "test")
        try await Task.sleep(for: .milliseconds(300))
        try await call("send_request", ["url": .string("http://127.0.0.1:\(port)/other")])
        try await call("send_request", ["url": .string("http://127.0.0.1:\(port)/later")])
        let r = try JSONValue(parsing: Data(await waiting.text.utf8))
        XCTAssertEqual(r["matched"], 1, r.text())
        XCTAssertNil(r["timed_out"])
        let none = try await call("wait_for_traffic", ["filter": "path:/never", "timeout_seconds": 1])
        XCTAssertEqual(none["timed_out"], true)
    }

    // MARK: Ways in

    func testMCP() async throws {
        let server = MCPServer { [tools] tool, arguments, client in await tools!.call(tool, arguments, client: client) }
        func ask(_ json: JSONValue) async throws -> JSONValue? { try await server.answer(Data(json.text().utf8)).map { try JSONValue(parsing: $0) } }
        let hello = try await ask(["jsonrpc": "2.0", "id": 1, "method": "initialize", "params": ["protocolVersion": "2025-03-26", "clientInfo": ["name": "Tester"]]])
        XCTAssertEqual(hello?["result"]?["protocolVersion"], "2025-03-26")
        let future = try await ask(["jsonrpc": "2.0", "id": 1, "method": "initialize", "params": ["protocolVersion": "2099-01-01"]])
        XCTAssertEqual(future?["result"]?["protocolVersion"], "2025-11-25")
        let silent = try await ask(["jsonrpc": "2.0", "method": "notifications/initialized"])
        XCTAssertNil(silent)
        let list = try await ask(["jsonrpc": "2.0", "id": "a", "method": "tools/list"])
        XCTAssertEqual(list?["id"], "a")
        XCTAssertEqual(list?["result"]?["tools"]?.array?.count, AgentTool.all.count)
        let good = try await ask(["jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["name": "status"]])
        XCTAssertEqual(good?["result"]?["isError"], false)
        let bad = try await ask(["jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": ["name": "get_exchange", "arguments": ["id": "FFFFFFFF"]]])
        XCTAssertEqual(bad?["result"]?["isError"], true)
        let unknown = try await ask(["jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": ["name": "fly"]])
        XCTAssertEqual(unknown?["error"]?["code"], -32602)
        let method = try await ask(["jsonrpc": "2.0", "id": 5, "method": "nope"])
        XCTAssertEqual(method?["error"]?["code"], -32601)
        let broken = await server.answer(Data("{".utf8)).flatMap { try? JSONValue(parsing: $0) }
        XCTAssertEqual(broken?["error"]?["code"], -32700)
    }

    func testSocket() async throws {
        let url = Self.home.appendingPathComponent("c-\(UUID().uuidString.prefix(6)).sock")
        @Sendable func ask(_ arguments: JSONValue) async throws -> ToolResult? {
            // A blocking call: the listener in this same process needs Swift's own threads.
            try await withCheckedThrowingContinuation { c in
                Thread.detachNewThread { c.resume(with: Result { try ControlSocket.call(url, tool: "echo", arguments: arguments, client: "x") }) }
            }
        }
        let nobody = try await ask([:])
        XCTAssertNil(nobody)
        let listener = try ControlSocket.Listener(at: url) { tool, arguments, client in ToolResult(text: "\(tool) \(client) \(arguments["n"]?.text() ?? "")", isError: true) }
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int, 0o600)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for n in 0..<20 { group.addTask { let r = try await ask(["n": .int(n)]); XCTAssertEqual(r?.text, "echo x \(n)"); XCTAssertEqual(r?.isError, true) } }
            try await group.waitForAll()
        }
        let long = String(repeating: "ä", count: 500_000)
        let big = try await ask(["n": .string(long)])
        XCTAssertEqual(big?.text.count, long.count + 9)
        XCTAssertThrowsError(try ControlSocket.Listener(at: url) { _, _, _ in ToolResult(text: "") }, "a second copy must not take the socket away")
        listener.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        // Left behind by a crash: no obstacle.
        FileManager.default.createFile(atPath: url.path, contents: nil)
        try ControlSocket.Listener(at: url) { _, _, _ in ToolResult(text: "") }.stop()
    }

    // MARK: Formats and noise

    func testNoiseIsLeftOutOnlyWhenAsked() async throws {
        let query = try put("/graphql", type: "application/json", #"{"query":"query GetUser { a }"}"#)
        let stats = try put("/generate_204")
        let all = try await call("list_traffic"), quiet = try await call("list_traffic", ["hide_noise": true])
        XCTAssertEqual(all["matched"]?.int, 2)
        XCTAssertNil(all["hidden_as_noise"])
        XCTAssertEqual(quiet["matched"]?.int, 1)
        XCTAssertEqual(quiet["hidden_as_noise"]?.int, 1)
        XCTAssertEqual(quiet["traffic"]?.array?.first?["api"]?.string, "GraphQL: query GetUser")
        let sum = try await call("summarize_traffic", ["by": "noise"])
        XCTAssertEqual(Set(sum["groups"]?.array?.compactMap { $0["noise"]?.string } ?? []), ["none", "system"])
        // The profile decides.
        _ = try await call("update_settings", ["settings": ["noise": ["kinds": [], "hosts": [.string(query.host)]]]])
        let none = try await call("list_traffic", ["hide_noise": true])
        XCTAssertEqual(none["matched"]?.int, 0)
        _ = try await call("annotate_traffic", ["ids": [id(stats)], "flagged": true])
        let marked = try await call("list_traffic", ["hide_noise": true])
        XCTAssertEqual(marked["matched"]?.int, 1)
    }

    func testMessagesOfMQTTHideThePassword() throws {
        func string(_ s: String) -> Data { Data([0, UInt8(s.utf8.count)]) + Data(s.utf8) }
        let body = string("MQTT") + Data([4, 0xC2, 0, 60]) + string("phone") + string("ann") + string("hunter2")
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .stream, interception: .plaintext, scheme: "mqtt", host: "h", port: 1883, method: "STREAM", target: "")
        e.api = APICall("MQTT")
        let frames = [Frame(id: 1, fromClient: true, kind: "binary", data: Data([0x10, UInt8(body.count)]) + body)]
        XCTAssertFalse(Render(hides: true).messages(frames, of: e).contains("hunter2"))
        XCTAssertTrue(Render(hides: true).messages(frames, of: e).contains("ann"))
        XCTAssertTrue(Render(hides: false).messages(frames, of: e).contains("hunter2"))
    }

    /// In every form an agent can ask for, and not to be guessed through a filter either.
    func testAnFTPPasswordIsHiddenEverywhere() async throws {
        let sent = Data("USER ann\r\nPASS hunter2\r\nQUIT\r\n".utf8), store = try XCTUnwrap(host.liveStore)
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .stream, interception: .plaintext, scheme: "ftp", host: "ftp.test", port: 21, method: "STREAM", target: "")
        e.request.bodySize = sent.count
        try store.saveFrame(Frame(id: 1, fromClient: true, kind: "text", data: sent), of: e.id)
        try AnalyzerRegistry.finish(&e, request: sent, response: Data(), store: store)
        host.engine?.recorder.onExchange?(e)
        func seen(_ format: String) async throws -> String { try await call("get_body", ["id": id(e), "side": "request", "format": .string(format)])["text"]?.string ?? "" }
        for format in ["auto", "raw_text", "messages"] {
            let t = try await seen(format)
            XCTAssertTrue(t.contains("ann") && !t.contains("hunter2"), "\(format): \(t)")
        }
        let hex = try await seen("hex"), base64 = try await seen("base64"), whole = try await call("get_exchange", ["id": id(e)])
        XCTAssertFalse(hex.contains("68 75 6e 74") || hex.contains("hunt"), hex)
        XCTAssertFalse(String(decoding: Data(base64Encoded: base64) ?? Data(), as: UTF8.self).contains("hunter2"))
        XCTAssertFalse(whole.text().contains("hunter2"))
        let guess = try await call("list_traffic", ["filter": "hunter"]), user = try await call("list_traffic", ["filter": "ann"])
        XCTAssertEqual([guess["matched"]?.int, user["matched"]?.int], [0, 1])
        let item = try XCTUnwrap(Array(ExporterRegistry.items([e], from: store, redact: true)).first)
        XCTAssertFalse((item.request + item.frames.reduce(Data()) { $0 + $1.data }).range(of: Data("hunter2".utf8)) != nil)
        policy.hidesSecrets = false
        let open = try await seen("raw_text")
        XCTAssertTrue(open.contains("hunter2"))
    }
}
