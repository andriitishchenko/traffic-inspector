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
        // Words the search bar takes, but an agent may not write as a text.
        for word in ["localhost:8080", "AND", "(x", "a\tb"] {
            let node = FilterNode.condition(FilterCondition(.text, .contains, word)), back = try FilterCoding.decode(FilterCoding.encode(node))
            XCTAssertEqual(back.conditions.map(\.value), [word])
        }
    }

    func testAKeyOfAFilterMayBeANumberAndNullIsLeftOut() throws {
        let c = try FilterCoding.decode(["field": "json", "key": 0, "value": 5]).conditions[0]
        XCTAssertEqual([c.key, c.value], ["0", "5"])
        XCTAssertEqual(try FilterCoding.decode(["field": "host", "op": .null, "value": .null]).conditions[0].value, "")
        XCTAssertThrowsError(try FilterCoding.decode(["field": "status", "op": 5, "value": 200]))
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
            let shown = ActionCoding.encode(a)
            XCTAssertEqual(try ActionCoding.decode(shown, knownFiles: [file.path]), a)
            XCTAssertTrue(ActionCoding.help.contains(try XCTUnwrap(shown["type"]?.string)))
        }
        XCTAssertThrowsError(try ActionCoding.decode(["type": "set_json", "path": "a"], knownFiles: []))
        // The text "5" is not the number 5.
        for value in ["5", 5, "a", true, .null, ["x": [1, "2"]]] as [JSONValue] {
            let action = try ActionCoding.decode(["type": "set_json", "path": "id", "value": value], knownFiles: [])
            XCTAssertEqual(ActionCoding.encode(action).object?["value"], value)
        }
    }

    // MARK: Traffic put straight into the session

    @discardableResult
    private func put(_ target: String = "/x", type: String? = nil, _ body: String = "", headers: [Header] = [], at: Date = Date(), response: Data = Data(), as responseType: String? = nil) throws -> Exchange {
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "App"), proto: .http1, interception: .plaintext, scheme: "http", host: "h.test", port: 80, method: "POST", target: target)
        (e.startedAt, e.endedAt, e.status) = (at, at.addingTimeInterval(1), 200)
        e.request.headers = headers + (type.map { [Header("Content-Type", $0)] } ?? [])
        e.request.bodySize = body.utf8.count
        e.response.bodySize = response.count
        e.response.headers = responseType.map { [Header("Content-Type", $0)] } ?? []
        try AnalyzerRegistry.finish(&e, request: Data(body.utf8), response: response, store: try XCTUnwrap(host.liveStore))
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

    func testASessionAnotherCopyRecordsIntoIsNotDeleted() async throws {
        let other = try SessionStore.new(profile: Profile(name: "Other")), name = other.url.deletingPathExtension().lastPathComponent
        let listed = try await call("sessions", ["action": "list"]).array?.first { $0["name"] == .string(name) }
        XCTAssertEqual(listed?["recording"], true)
        let text = await refusal("sessions", ["action": "delete", "name": .string(name)])
        XCTAssertTrue(text.contains("recorded into"), text)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 0)], ofItemAtPath: other.url.path)
        _ = SessionLibrary.prune(days: 1, keeping: nil)
        XCTAssertTrue(FileManager.default.fileExists(atPath: other.url.path))
        other.close()
        try await call("sessions", ["action": "delete", "name": .string(name)])
        XCTAssertFalse(FileManager.default.fileExists(atPath: other.url.path))
    }

    func testAChangeThatCannotBeWrittenIsReported() async throws {
        let e = try put(), store = try XCTUnwrap(host.liveStore)
        store.close()
        _ = await refusal("annotate_traffic", ["ids": [id(e)], "flagged": true, "comment": "x"])
        XCTAssertEqual(host.liveExchanges().map(\.flagged), [false])
        _ = await refusal("delete_traffic", ["ids": [id(e)]])
        XCTAssertEqual(host.liveExchanges().map(\.id), [e.id])
    }

    /// Seeing it all decrypted is what the app is for: in every form, in what a filter finds, and in exports.
    func testAgentsSeePasswordsAsTheyAre() async throws {
        let json = Data(#"{"password":"hunter2","user":"ann"}"#.utf8), message = Data([0x0A, UInt8(json.count)]) + json
        let cases = [(json, "application/json", ["auto", "raw_text"]), (message, "application/x-protobuf", ["auto", "protobuf"]), (Data([0, 0, 0, 0, UInt8(message.count)]) + message, "application/grpc", ["auto", "protobuf"]),
                     (Data("data: {\"password\":\ndata: \"hunter2\"}\n\n".utf8), "text/event-stream", ["auto", "events"])]
        for (body, type, formats) in cases {
            let e = try put("/x?token=abc12345", headers: [Header("Authorization", "Bearer sesame"), Header("Cookie", "sid=topsecret")], response: body, as: type)
            let whole = try await call("get_exchange", ["id": id(e)]).text()
            for part in ["hunter2", "token=abc12345", "Bearer sesame", "sid=topsecret"] { XCTAssertTrue(whole.contains(part), "\(type), \(part): \(whole)") }
            for f in formats { let t = try await call("get_body", ["id": id(e), "format": .string(f)]).text(); XCTAssertTrue(t.contains("hunter2"), "\(type) as \(f): \(t)") }
        }
        let found = try await call("list_traffic", ["filter": "json.password:hunter2"]), listed = try await call("list_traffic", ["filter": "cookie.sid:topsecret"])
        XCTAssertEqual([found["matched"]?.int, listed["matched"]?.int], [1, 4])
        for format in ["har", "jsonl"] {
            let file = try await call("export_traffic", ["format": .string(format)]), text = try String(contentsOfFile: XCTUnwrap(file["path"]?.string), encoding: .utf8)
            for part in ["hunter2", "Bearer sesame", "sid=topsecret"] { XCTAssertTrue(text.contains(part), "\(format), \(part)") }
        }
    }

    func testDifferentPicturesOfOneSizeAreNotTheSame() async throws {
        let start = Data([0x89, 0x50, 0x4E, 0x47, 13, 10, 26, 10, 0])
        let a = try put(response: start + [1, 2], as: "image/png"), b = try put(response: start + [3, 4], as: "image/png"), c = try put(response: start + [1, 2], as: "image/png")
        let different = try await call("compare_exchanges", ["a": id(a), "b": id(b)]), same = try await call("compare_exchanges", ["a": id(a), "b": id(c)])
        XCTAssertTrue(different["response"]?.string?.contains("bytes of the bodies differ") ?? false, different.text())
        XCTAssertEqual(same["response"], "same")
    }

    func testASummaryNamesTheFirstAndTheLastMoment() async throws {
        let at = Date(timeIntervalSince1970: 1_700_000_000)
        try put(at: at.addingTimeInterval(5))
        // Began before, but was recorded only at its end.
        try put(at: at)
        let sum = try await call("summarize_traffic")
        XCTAssertEqual([sum["from"], sum["to"]], [.string(Render.time(at)), .string(Render.time(at.addingTimeInterval(5)))])
    }

    func testOnlyAWordOfItsOwnDeletesEverything() async throws {
        let a = try put("/a"), b = try put("/b")
        for empty in [["filter": ""], ["filter": "", "all": false], ["filter": ["all": []]]] as [JSONValue] { _ = await refusal("delete_traffic", empty) }
        XCTAssertEqual(host.liveExchanges().count, 2)
        // Both together narrow it down.
        try await call("delete_traffic", ["ids": [id(a), id(b)], "filter": "path:/b"])
        XCTAssertEqual(host.liveExchanges().map(\.id), [a.id])
        try await call("delete_traffic", ["filter": "", "all": true])
        XCTAssertTrue(host.liveExchanges().isEmpty)
    }

    func testASavedSessionIsReadAgainAfterItChanged() async throws {
        let e = try put()
        let saved = try await call("sessions", ["action": "save", "name": "changing"]), path = try XCTUnwrap(saved["path"]), url = URL(fileURLWithPath: path.string ?? "")
        let filter: JSONValue = ["session": path, "filter": "flagged:yes"]
        let before = try await call("list_traffic", filter)
        XCTAssertEqual(before["matched"], 0)
        // The user flags it in the window of the saved session, which stays open.
        let window = try SessionStore(url: url)
        defer { window.close() }
        var flagged = e
        flagged.flagged = true
        try window.save(flagged)
        let after = try await call("list_traffic", filter)
        XCTAssertEqual(after["matched"], 1)
    }

    func testWhatIsNoMethodIsRefused() async throws {
        for bad in ["", "GET /x HTTP/1.1\r\nA: b", "GE T"] {
            let text = await refusal("send_request", ["url": "http://127.0.0.1:1/", "method": .string(bad)])
            XCTAssertTrue(text.contains("Not a method"), text)
        }
    }

    func testOnlyWhatHasFilesCountsAsExportedFiles() async throws {
        try put()
        _ = await refusal("export_traffic", ["format": "files"])
        try put(response: Data([0x89, 0x50, 0x4E, 0x47, 13, 10, 26, 10, 0]), as: "image/png")
        let r = try await call("export_traffic", ["format": "files"])
        XCTAssertEqual(r["exported"], 1)
    }

    func testAMailConnectionIsNotCountedAsAMessage() async throws {
        let store = try XCTUnwrap(host.liveStore), message = Data("Subject: Hello\r\n\r\nbody".utf8)
        for (method, body) in [(Exchange.sessionMethod, Data()), ("SEND", message)] {
            var e = Exchange(flowID: UUID(), source: TrafficSource(name: "App"), proto: .smtp, interception: .plaintext, scheme: "smtp", host: "h.test", port: 25, method: method, target: "")
            (e.endedAt, e.request.bodySize) = (Date(), body.count)
            try AnalyzerRegistry.finish(&e, request: body, response: Data(), store: store)
            host.engine?.recorder.onExchange?(e)
        }
        let r = try await call("export_traffic", ["format": "eml"])
        XCTAssertEqual(r["exported"], 1)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: XCTUnwrap(r["path"]?.string)).count, 1)
    }

    func testACutRequestIsLeftOutOfCurlAndSaidSo() async throws {
        var cut = Exchange(flowID: UUID(), source: TrafficSource(name: "App"), proto: .http1, interception: .plaintext, scheme: "http", host: "h.test", port: 80, method: "POST", target: "/cut")
        (cut.endedAt, cut.request.bodySize, cut.request.truncated) = (Date(), 9, true)
        try AnalyzerRegistry.finish(&cut, request: Data("begin".utf8), response: Data(), store: try XCTUnwrap(host.liveStore))
        host.engine?.recorder.onExchange?(cut)
        let none = await refusal("export_traffic", ["format": "curl"])
        XCTAssertTrue(none.contains("only the beginning"), none)
        try put("/whole", "a=1")
        let r = try await call("export_traffic", ["format": "curl"])
        XCTAssertEqual(r["exported"], 1)
        XCTAssertTrue(r["hint"]?.string?.contains("1 left out") == true)
        let har = try await call("export_traffic", ["format": "har"])
        XCTAssertEqual(har["exported"], 2)
        XCTAssertNil(har["hint"])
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
        // To the disk these are one name.
        XCTAssertNotEqual(tools.newFile("other", "har").path.lowercased(), tools.newFile("Other", "har").path.lowercased())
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

    /// Hosts or ports that are not understood would let in the whole app, and arguments of another form would be none at all.
    func testWhatWouldBeLeftOutInSilenceIsRefused() async throws {
        let wrong: [JSONValue] = [["app": "zipinfo", "hosts": "a.test"], ["app": "zipinfo", "ports": 443], ["app": "zipinfo", "ports": ["443"]], ["app": "zipinfo", "host": ["a.test"]]]
        for entry in wrong { _ = await refusal("choose_apps", ["mode": "selected", "add": [entry]]) }
        XCTAssertTrue(host.profile.scope.apps.isEmpty)
        try await call("choose_apps", ["add": [["path": "/usr/bin/zipinfo", "hosts": ["a.test"], "ports": [443]], "whoami"]])
        XCTAssertEqual(host.profile.scope.apps.map(\.ports), [[443], []])
        _ = await refusal("set_network", ["loss_percent": 5, "ports": ["443"]])
        XCTAssertFalse(host.profile.conditions.enabled)
        _ = await refusal("list_traffic", "{\"limit\": 5}")
    }

    func testAMethodCannotHoldMoreThanAMethod() async throws {
        let bad: JSONValue = "GET /x HTTP/1.1\r\nX-In: 1\r\nX"
        _ = await refusal("save_rule", ["filter": "", "actions": [["type": "set_method", "method": bad]]])
        try await call("save_breakpoint", ["filter": "path:/hold"])
        try await call("set_interventions", ["on": true])
        let port = try await startServer(), tools = self.tools!
        async let sending = tools.call("send_request", ["url": .string("http://127.0.0.1:\(port)/hold")], client: "t")
        let held = try await call("list_held", ["wait_seconds": 20]), id = try XCTUnwrap(held["held"]?.array?.first?["id"])
        _ = await refusal("resolve_held", ["id": id, "decision": "go_on", "method": bad])
        try await call("resolve_held", ["id": id, "decision": "go_on", "method": "put"])
        let end = try JSONValue(parsing: Data(await sending.text.utf8))
        XCTAssertEqual(end["method"], "PUT")
    }

    /// Otherwise the Mac's proxy setting would lead to a port that is closed.
    func testAStopDuringAStart() async throws {
        let tools = self.tools!
        for _ in 0..<10 {
            async let a = tools.call("capture", ["action": "start"], client: "t")
            async let b = tools.call("capture", ["action": "stop"], client: "t")
            _ = await (a, b)
            XCTAssertEqual(host.isCapturing, host.engine?.isRunning)
        }
    }

    /// The start of the new way took a stop that came while the old one was ending for an older wish.
    func testAStopWhileTheWayIsChanged() async throws {
        try await call("capture", ["action": "start"])
        let tools = self.tools!
        let change = Task { @MainActor in await tools.call("capture", ["action": "start", "way": "transparent"], client: "t") }
        let stop = Task { @MainActor in await tools.call("capture", ["action": "stop"], client: "t") }
        let (changed, stopped) = await (change.value, stop.value)
        XCTAssertFalse(changed.isError, changed.text)
        XCTAssertFalse(stopped.isError, stopped.text)
        XCTAssertFalse(host.isCapturing)
        XCTAssertEqual(host.engine?.isRunning, false)
    }

    func testAWayThatDoesNotWorkLeavesTheOldOne() async throws {
        try await call("capture", ["action": "start"])
        _ = await refusal("capture", ["action": "start", "way": "transparent"])
        XCTAssertTrue(host.isCapturing)
        XCTAssertEqual(host.way, .manual)
        try await call("capture", ["action": "stop"])
    }

    func testAPortThatIsTakenEndsCapturing() async throws {
        let taken = try await startServer()
        try await call("capture", ["action": "start"])
        _ = await refusal("update_settings", ["settings": ["ingress": ["proxyPort": .int(taken)]]])
        XCTAssertFalse(host.isCapturing, "nothing listens any more")
        try await call("update_settings", ["settings": ["ingress": ["proxyPort": 0]]])
        try await call("capture", ["action": "start"])
        XCTAssertEqual(host.engine?.isRunning, true)
    }

    func testAnEngineStartedWithAStoredProfileHasItOnce() async throws {
        let stored = try XCTUnwrap(ProfileStore.load().first), other = try HeadlessHost(profile: stored)
        XCTAssertEqual(other.profiles.filter { $0.id == stored.id }.count, 1)
        await other.shutdown()
    }

    /// Going through it would fill the small stack of a background thread and end the program.
    func testAnswersNestedVeryDeeply() async throws {
        func deep(_ n: Int) -> String { String(repeating: "{\"a\":", count: n) + "1" + String(repeating: "}", count: n) }
        let token = [#"{"alg":"HS256"}"#, deep(300), "0123456789abcdef0123456789abcdef"].map { Data($0.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "") }.joined(separator: ".")
        let e = try put(headers: [Header("Authorization", "Bearer " + token)], response: Data(deep(500).utf8), as: "application/json")
        let shown = try await call("get_exchange", ["id": id(e)])
        XCTAssertTrue(shown["response"]?["body"]?["text"]?.string?.hasPrefix("{\"a\":") ?? false, shown.text())
        let server = MCPServer { _, _, _ in ToolResult(text: "") }
        let answer = await Task.detached { await server.answer(Data("{\"id\":1,\"method\":\"ping\",\"params\":\(deep(400))}".utf8)) }.value
        XCTAssertEqual(try JSONValue(parsing: XCTUnwrap(answer))["error"]?["code"], -32700)
        XCTAssertNoThrow(try JSONValue(parsing: Data(deep(90).utf8)))
        XCTAssertNoThrow(try JSONValue(parsing: Data(("[\"" + String(repeating: "[\\\"", count: 500) + "\"]").utf8)), "brackets in a text are no levels")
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

    func testBracketsAroundAnAddressOfVersionSix() throws {
        var r = EditableRequest(method: "GET", scheme: "https", host: "", port: 443, target: "/", headers: [], body: Data())
        try AgentTools.setURL("http://[::1]:8080/a", &r)
        XCTAssertEqual("\(r.host) \(r.port) \(r.target)", "::1 8080 /a")
    }

    func testADifferenceFarDownIsShown() async throws {
        let same = (0..<6000).map { "same \($0)" }.joined(separator: "\n")
        let a = try put(type: "text/plain", same + "\nAAA"), b = try put(type: "text/plain", same + "\nBBB")
        let r = await tools.call("compare_exchanges", ["a": id(a), "b": id(b)], client: "t")
        XCTAssertFalse(r.isError, r.text)
        XCTAssertTrue(r.text.contains("- AAA") && r.text.contains("+ BBB"), String(r.text.suffix(300)))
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

    func testModuleRecordsAreListedReadAndExported() async throws {
        let log = host.modules.named("serial")!.log, secret = #"{"password":"hunter22"}"#
        log.add([ModuleRecord(kind: "data", source: "/dev/cu.x", title: "boot ok", direction: .incoming, data: Data("boot ok".utf8)),
                 ModuleRecord(kind: "data", source: "/dev/cu.x", title: secret, direction: .incoming, data: Data(secret.utf8))])
        let all = await tools.call("list_records", ["module": "serial"], client: "test")
        XCTAssertTrue(all.text.contains("boot ok") && all.text.contains("hunter22"), all.text)
        let next = await tools.call("list_records", ["module": "serial", "after_id": 1], client: "test")
        XCTAssertFalse(next.text.contains("boot ok"))
        for (filter, count) in [("hunter2", 1), ("-hunter2", 1), ("", 2)] {
            let found = try await call("list_records", ["module": "serial", "filter": .string(filter)])
            XCTAssertEqual(found["matching"]?.int, count, filter)
        }
        let one = await tools.call("get_record", ["module": "serial", "id": 2], client: "test")
        XCTAssertFalse(one.isError, one.text)
        XCTAssertTrue(one.text.contains("hunter22"), one.text)
        let file = await tools.call("export_records", ["module": "serial"], client: "test")
        let path = try XCTUnwrap(try JSONDecoder().decode(JSONValue.self, from: Data(file.text.utf8))["path"]?.string)
        let line = try XCTUnwrap(String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").last)
        let text = try XCTUnwrap(try JSONDecoder().decode(JSONValue.self, from: Data(line.utf8))["data"]?.string)
        let bytes = try XCTUnwrap(Data(base64Encoded: text))
        XCTAssertEqual(String(decoding: bytes, as: UTF8.self), secret)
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

    func testCallsAreShownToTheUser() async throws {
        var calls: [AgentTools.Call] = []
        tools.onCall = { calls.append($0) }
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk"
        try await call("list_traffic", ["filter": ["field": "text", "value": .string(token)]])
        _ = await refusal("get_exchange", ["id": "00000000"])
        XCTAssertEqual(calls.map(\.tool), ["list_traffic", "get_exchange"])
        XCTAssertTrue(calls[0].arguments.contains(token))
        XCTAssertNotNil(calls[1].error)
    }

    // MARK: Whole tasks

    /// Stands in for `networksetup` with one service: the setting of this Mac stays as it is. Gives the port of its web proxy, nil when off.
    private func fakeNetworkSetup() throws -> () -> String? {
        let folder = Self.home.appendingPathComponent("networksetup-\(UUID().uuidString)"), tool = folder.appendingPathComponent("tool"), old = SystemProxy.tool.value
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try Data(#"""
        #!/bin/sh
        k=${1#-?et}; f="$(dirname "$0")/${k%state}"; port=0
        [ -f "$f" ] && port=$(cat "$f")
        case "$1" in
        -list*) printf 'Services\nWi-Fi\n';;
        -get*) [ $port = 0 ] && echo 'Enabled: No' || printf 'Enabled: Yes\nServer: 127.0.0.1\nPort: %s\n' $port;;
        *state) [ "$3" = on ] || echo 0 > "$f";;
        *) echo $4 > "$f";;
        esac
        """#.utf8).write(to: tool)
        chmod(tool.path, 0o700)
        SystemProxy.tool.value = tool.path
        addTeardownBlock { SystemProxy.tool.value = old }
        return { (try? String(contentsOf: folder.appendingPathComponent("webproxy"), encoding: .utf8)).map { $0.trimmingCharacters(in: .newlines) }.flatMap { $0 == "0" ? nil : $0 } }
    }

    func testTheSystemProxyNeverPointsAtAnEngineThatIsNotThere() async throws {
        let proxy = try fakeNetworkSetup()
        try await call("capture", ["action": "start", "way": "systemProxy"])
        XCTAssertEqual(proxy(), host.engine.map { String($0.port) })
        // A stop right after a start, from another call.
        try await host.setCapture(false)
        XCTAssertNil(proxy())
        let host = self.host!, start = Task { try await host.setCapture(true) }
        await Task.yield()
        try await host.setCapture(false)
        try await start.value
        XCTAssertFalse(host.isCapturing)
        XCTAssertNil(proxy())
        // The new port belongs to another program.
        try await host.setCapture(true)
        let taken = try Engine()
        var p = Profile(name: "Other")
        p.ingress.proxyPort = 0
        try await taken.apply(p)
        try await taken.start()
        host.profile.ingress.proxyPort = taken.port
        do { try await host.settle(); XCTFail("the port is taken") } catch {}
        XCTAssertNil(proxy())
        XCTAssertFalse(host.isCapturing)
        await taken.stop()
    }

    func testCaptureReadChangeAndRepeat() async throws {
        let port = try await startServer(), base = "http://127.0.0.1:\(port)"
        try await call("capture", ["action": "start", "way": "manual"])
        XCTAssertTrue(host.isCapturing)

        let made = try await call("send_request", ["url": .string(base + "/login?token=abc123&page=2"), "body": "{\"user\":{\"id\":5},\"password\":\"hunter2\"}",
                                                   "set_headers": ["Authorization": "Bearer sesame", "Content-Type": "application/json"]])
        let id = try XCTUnwrap(made["id"])
        XCTAssertEqual(made["status"], 200)
        XCTAssertEqual(made["method"], "POST")
        let sent = try XCTUnwrap(made["request"]).text() + (made["url"]?.string ?? "")
        for part in ["hunter2", "Bearer sesame", "token=abc123"] { XCTAssertTrue(sent.contains(part), part) }

        // Repeated with a change.
        let again = try await call("send_request", ["from_id": id, "set_json": ["user.id": 6], "set_query": ["page": "3"]])
        let stored = try XCTUnwrap(host.liveExchanges().first { $0.id.uuidString.hasPrefix(again["id"]?.string ?? "-") })
        let echo = String(decoding: host.liveStore!.body(stored, .response), as: UTF8.self)
        for part in ["hunter2", "Bearer sesame", "token=abc123", "page=3", #"\"id\":6"#] { XCTAssertTrue(echo.contains(part), "\(part) in \(echo)") }

        // Also to another address, whole.
        let elsewhere = try await call("send_request", ["from_id": id, "url": .string("http://localhost:\(port)/x")])
        XCTAssertTrue(elsewhere.text().contains("Bearer sesame"), elsewhere.text())

        let list = try await call("list_traffic", ["filter": "path:/login method:POST", "limit": 1])
        XCTAssertEqual(list["matched"], 2)
        XCTAssertEqual(list["traffic"]?.array?.first?["id"], again["id"])
        let older = try await call("list_traffic", ["filter": "path:/login", "before_id": again["id"]!])
        XCTAssertEqual(older["traffic"]?.array?.map { $0["id"] }, [id])
        let sum = try await call("summarize_traffic", ["by": "status"])
        XCTAssertEqual(sum["groups"]?.array?.first?["count"], 3)

        // A web token, read.
        func code(_ s: String) -> String { Data(s.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "") }
        let jwt = code(#"{"alg":"none"}"#) + "." + code(#"{"iss":"https://id.test","email":"ann@id.test","exp":1300819380}"#) + "."
        let bearer = try await call("send_request", ["url": .string(base + "/jwt"), "set_headers": ["Authorization": .string("Bearer " + jwt)]])
        let open = try await call("get_exchange", ["id": bearer["id"]!])["web_tokens"]
        XCTAssertEqual(open?.array?.first?["issuer"], "https://id.test")
        XCTAssertEqual(open?.array?.first?["warnings"]?.array?.count, 2)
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

    func testNullIsAnArgumentLeftOut() async throws {
        let lossy = try await call("set_network", ["preset": "Very lossy", "loss_percent": .null, "latency_ms": .null])["conditions"]
        XCTAssertEqual(lossy?["lossPercent"], 30)
        XCTAssertEqual(lossy?["latencyMS"], 80)
        let off = try await call("set_network", ["preset": "Off", "offline": .null])["conditions"]
        XCTAssertEqual(off?["enabled"], false)
        let all = try await call("resolve_held", ["id": "all", "decision": "go_on", "url": .null])
        XCTAssertEqual(all, "All went on")
    }

    func testAHostWithOtherLettersIsSentAsServersKnowIt() throws {
        var r = EditableRequest(method: "GET", scheme: "https", host: "", port: 443, target: "/", headers: [], body: Data())
        try AgentTools.setURL("https://bücher.example:8443/ä", &r)
        XCTAssertEqual([r.host, r.headers.first("Host"), r.target], ["xn--bcher-kva.example", "xn--bcher-kva.example:8443", "/%C3%A4"])
        try AgentTools.setURL("http://[::1]:80/", &r)
        XCTAssertEqual([r.host, r.headers.first("Host")], ["::1", "[::1]:80"])
        try AgentTools.setURL("http://Example.com/", &r)
        XCTAssertEqual(r.host, "Example.com")
    }

    func testAChangedBodyFitsItsCharset() throws {
        var headers = [Header("Content-Type", "application/json; charset=iso-8859-1")], body = Data([0x7B, 0x22, 0x6E, 0x22, 0x3A, 0x22, 0xE9, 0x22, 0x7D])
        try AgentTools.edit(&headers, &body, ["set_json": ["m": "ü"]])
        XCTAssertEqual(String(data: body, encoding: .utf8)?.contains("é"), true)
        XCTAssertEqual(headers.first("Content-Type"), "application/json; charset=utf-8")
        headers = [Header("Content-Type", "text/plain; charset=iso-8859-1")]
        try AgentTools.edit(&headers, &body, ["body_base64": "6Q=="])
        XCTAssertEqual(headers.first("Content-Type"), "text/plain; charset=iso-8859-1", "bytes are sent as they are given")
    }

    func testRulesThatCannotWorkAreRefused() async throws {
        for (side, action) in [("response", ["type": "redirect", "host": "a.com"]), ("request", ["type": "redirect", "host": "a.test:80"]), ("request", ["type": "redirect", "host": "https://a.test/"]), ("request", ["type": "set_status", "status": 500]), ("request", ["type": "fly"]),
                               ("response", ["type": "set_json", "path": "items.**", "value": 1]), ("response", ["type": "set_json", "path": "", "value": 1]),
                               ("request", ["type": "set_header", "name": "X"]), ("request", ["type": "replace_in_body", "find": "(", "with": "", "regex": true])] as [(String, JSONValue)] {
            _ = await refusal("save_rule", ["side": .string(side), "filter": "", "actions": [action]])
        }
        XCTAssertTrue(host.profile.rules.isEmpty)
    }

    /// Text in the traffic may talk an agent into sending a file of this Mac away.
    func testAConditionThatIsNotKnownInTimeIsRefused() async throws {
        let answer: JSONValue = [["type": "respond", "status": 503]]
        for (tool, rest) in [("save_rule", ["filter": "status:500", "actions": answer]), ("save_rule", ["filter": "flagged:yes", "side": "response", "actions": [["type": "set_status", "status": 500]]]), ("save_breakpoint", ["filter": "status:500"])] as [(String, JSONValue)] {
            _ = await refusal(tool, rest)
        }
        try await call("save_breakpoint", ["filter": "status:500", "on_response": true])
        try await call("save_rule", ["filter": "format:GraphQL", "actions": answer])
    }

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

    func testAProfileOfASessionMayNotReadOtherFilesEither() async throws {
        func session(_ path: String) throws -> JSONValue {
            var p = Profile(name: "Foreign")
            p.rules = [Rule(name: "r", actions: [.setBodyFromFile(path: path)])]
            let s = try SessionStore.new(profile: p)
            s.close()
            return .string(s.url.path)
        }
        let before = host.profile.id
        let text = await refusal("sessions", ["action": "use_profile", "name": try session("/etc/hosts")])
        XCTAssertTrue(text.contains("/etc/hosts"), text)
        XCTAssertEqual(host.profile.id, before)
        let mine = InspectorPaths.agentFiles.appendingPathComponent("own.txt")
        try Data("ok".utf8).write(to: mine)
        try await call("sessions", ["action": "use_profile", "name": try session(mine.path)])
        XCTAssertNotEqual(host.profile.id, before)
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

    func testNullBringsAWholeGroupBackButKeepsTheApps() throws {
        var p = Profile(name: "T")
        p.scope.apps = [AppRule(name: "Mail", bundleID: "com.apple.mail")]
        p.scope.ports = [1]
        p.conditions.scope = FilterQuery.parse("host:a.com")
        p.savedFilters = [SavedFilter(name: "s")]
        let new = try SettingsCoding.apply(["scope": .null, "conditions": .null, "savedFilters": .null], to: p)
        XCTAssertEqual(new.scope.apps, p.scope.apps)
        XCTAssertEqual(new.scope.ports, [])
        XCTAssertEqual(new.conditions, NetworkConditions())
        XCTAssertEqual(new.savedFilters, [])
        XCTAssertThrowsError(try SettingsCoding.apply(["scope": ["apps": .null]], to: p))
        XCTAssertThrowsError(try SettingsCoding.apply(["savedFilters": "x"], to: p))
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
        XCTAssertTrue(try String(contentsOfFile: path, encoding: .utf8).contains("topsecret"))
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

    func testANewSessionKeepsWhatIsStillOpen() async throws {
        let recorder = try XCTUnwrap(host.engine).recorder, first = try XCTUnwrap(host.liveStore).url
        let e = Exchange(flowID: UUID(), source: .unknown, proto: .websocket, interception: .plaintext, scheme: "http", host: "web.test", port: 80, method: "GET", target: "/ws")
        recorder.update(e)
        recorder.frame(Frame(id: 1, fromClient: true, kind: "text", data: Data("a".utf8)), of: e.id)
        try await call("annotate_traffic", ["ids": [.string(e.id.uuidString)], "comment": "mine"])
        try await call("sessions", ["action": "new"])
        XCTAssertEqual(host.liveExchanges().map(\.id), [e.id], "it goes on in the new session")
        let old = try SessionStore(url: first, readOnly: true)
        defer { old.close() }
        XCTAssertEqual(try old.exchanges().map(\.comment), ["mine"])
        XCTAssertEqual(old.frames(e.id).count, 1)
        recorder.finish(e)
        recorder.flush()
        XCTAssertEqual(try host.liveStore?.exchanges().map(\.comment), ["mine"])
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

    /// Each call was a task of its own on its way to the tools, and the later one often came first.
    func testCallsBeginInTheOrderTheyCome() async throws {
        let server = MCPServer { [tools] tool, arguments, client in await tools!.call(tool, arguments, client: client) }
        for _ in 0..<20 {
            let input = Pipe(), output = Pipe()
            for on in [true, false] {
                let line: JSONValue = ["jsonrpc": "2.0", "id": .bool(on), "method": "tools/call", "params": ["name": "set_interventions", "arguments": ["on": .bool(on)]]]
                try input.fileHandleForWriting.write(contentsOf: Data((line.text() + "\n").utf8))
            }
            try input.fileHandleForWriting.close()
            await server.serve(input.fileHandleForReading, output.fileHandleForWriting)
            XCTAssertFalse(host.interventions)
        }
    }

    func testCallsOverTheSocketBeginInOrderAndSideBySide() async throws {
        let url = Self.home.appendingPathComponent("c-\(UUID().uuidString.prefix(6)).sock"), begun = Guarded<[Int]>([])
        let listener = try ControlSocket.Listener(at: url) { _, arguments, _ in
            begun.withLock { $0.append(arguments["n"]?.int ?? -1) }
            // The first waits for the last, as send_request does for resolve_held.
            while arguments["n"] == 0, begun.value.count < 30 { try? await Task.sleep(for: .milliseconds(5)) }
            return ToolResult(text: arguments["n"]?.text() ?? "")
        }
        defer { listener.stop() }
        let start = Date()
        let answers = try await withCheckedThrowingContinuation { c in
            Thread.detachNewThread {
                c.resume(with: Result {
                    let calls = try (0..<30).map { try ControlSocket.begin(url, tool: "x", arguments: ["n": .int($0)], client: "x") }
                    return try calls.map { try $0?.finish().text }
                })
            }
        }
        XCTAssertEqual(begun.value, Array(0..<30))
        XCTAssertEqual(answers, (0..<30).map { "\($0)" })
        XCTAssertLessThan(Date().timeIntervalSince(start), 10)
    }

    /// A long message comes in parts of 16 KB. Searched from the start with each, 12 MB took 13 seconds, and all other calls waited.
    func testLongAndSplitLines() async throws {
        let pipe = Pipe(), long = Data(repeating: 0x61, count: 12 << 20), start = Date()
        let lines = MCPServer.lines(pipe.fileHandleForReading)
        Thread.detachNewThread {
            for part in [Data("a\nb".utf8), Data("c\n\nd\n".utf8), long, Data("\nend".utf8)] { try? pipe.fileHandleForWriting.write(contentsOf: part) }
            try? pipe.fileHandleForWriting.close()
        }
        var got: [Data] = []
        for await l in lines { got.append(l) }
        XCTAssertEqual(got.map(\.count), [1, 2, 0, 1, long.count, 3])
        XCTAssertEqual(got.last, Data("end".utf8))
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    /// Set but empty, it would put the private key of the certificate into whatever folder the shell is in.
    func testAnEmptyHomeIsNone() {
        setenv("INSPECTOR_HOME", "", 1)
        defer { setenv("INSPECTOR_HOME", Self.home.path, 1) }
        XCTAssertTrue(InspectorPaths.root.path.hasSuffix("/Library/Application Support/TrafficInspector"))
    }

    /// Writing to it would end the app with SIGPIPE.
    func testACallerThatHasLeft() async throws {
        let url = Self.home.appendingPathComponent("c-\(UUID().uuidString.prefix(6)).sock")
        let listener = try ControlSocket.Listener(at: url) { _, _, _ in ToolResult(text: "x") }
        defer { listener.stop() }
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: Array(url.path.utf8)) }
        for _ in 0..<100 {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            XCTAssertEqual(withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }, 0)
            let call = Data("{\"tool\":\"x\"}\0".utf8)
            _ = call.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) }
            close(fd)
        }
        let after = try await withCheckedThrowingContinuation { c in
            Thread.detachNewThread { c.resume(with: Result { try ControlSocket.call(url, tool: "x", arguments: [:], client: "x") }) }
        }
        XCTAssertEqual(after?.text, "x")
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

    func testAShortProtobufMessageIsNotTakenForText() {
        let e = Exchange(flowID: UUID(), source: TrafficSource(name: "App"), proto: .http1, interception: .decrypted, scheme: "https", host: "x.test", port: 443, method: "GET", target: "/")
        let body = Data([0x0A, 36]) + Data("550e8400-e29b-41d4-a716-446655440000".utf8)
        XCTAssertEqual(Render.bodyText(e, .response, body, type: "application/x-protobuf"), "1: \"550e8400-e29b-41d4-a716-446655440000\"")
        XCTAssertEqual(Render.bodyText(e, .response, Data("[1,\"a\"]".utf8), type: "application/json+protobuf"), "[\n  1,\n  \"a\"\n]")
    }

    func testMessagesOfMQTTShowTheLogin() throws {
        func string(_ s: String) -> Data { Data([0, UInt8(s.utf8.count)]) + Data(s.utf8) }
        let body = string("MQTT") + Data([4, 0xC2, 0, 60]) + string("phone") + string("ann") + string("hunter2")
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .stream, interception: .plaintext, scheme: "mqtt", host: "h", port: 1883, method: "STREAM", target: "")
        e.api = APICall("MQTT")
        let frames = [Frame(id: 1, fromClient: true, kind: "binary", data: Data([0x10, UInt8(body.count)]) + body)]
        XCTAssertTrue(Render.messages(frames, of: e).contains("ann"))
        XCTAssertTrue(Render.messages(frames, of: e).contains("hunter2"))
    }

    func testAnFTPPasswordIsShown() async throws {
        let sent = Data("USER ann\r\nPASS hunter2\r\nQUIT\r\n".utf8), store = try XCTUnwrap(host.liveStore)
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "A"), proto: .stream, interception: .plaintext, scheme: "ftp", host: "ftp.test", port: 21, method: "STREAM", target: "")
        e.request.bodySize = sent.count
        try store.saveFrame(Frame(id: 1, fromClient: true, kind: "text", data: sent), of: e.id)
        try AnalyzerRegistry.finish(&e, request: sent, response: Data(), store: store)
        host.engine?.recorder.onExchange?(e)
        for format in ["auto", "raw_text", "messages"] {
            let t = try await call("get_body", ["id": id(e), "side": "request", "format": .string(format)]).text()
            XCTAssertTrue(t.contains("PASS hunter2"), "\(format): \(t)")
        }
    }
}
