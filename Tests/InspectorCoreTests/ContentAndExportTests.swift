@testable import InspectorCore
import XCTest

final class RedactorGapTests: XCTestCase {
    private func body(_ s: String, _ type: String? = "application/json") -> String { String(decoding: Redactor.body(Data(s.utf8), contentType: type), as: UTF8.self) }

    func testNamesAreFoundInAnyForm() {
        for name in ["user_password", "user[password]", "user%5Bpassword%5D", "X-Amz-Signature", "client-secret", "apiKey", "refresh_token"] {
            XCTAssertFalse(body("a=1&\(name)=hunter2&b=2", "application/x-www-form-urlencoded").contains("hunter2"), name)
            XCTAssertFalse(Redactor.url("/x?a=1&\(name)=hunter2&b=2").contains("hunter2"), name)
        }
        let fields = ["X-Access-Token", "Private-Token", "X-Auth-Key", "Authorization"].map { Header($0, "hunter2") } + [Header("X-Page", "2")]
        XCTAssertEqual(Redactor.redact(fields).map(\.value), Array(repeating: Redactor.mark, count: 4) + ["2"])
        XCTAssertEqual(body("a=1&page=2", "application/x-www-form-urlencoded"), "a=1&page=2")
    }
    func testJSONValuesOfEveryKind() {
        let out = body(#"{"password":123456,"x_password":"p1","payload":"{\"password\":\"p2\",\"city\":\"Kyiv\"}","n":5}"#)
        for secret in ["123456", "p1", "p2"] { XCTAssertFalse(out.contains(secret), out) }
        XCTAssertTrue(out.contains("Kyiv") && out.contains(#""n":5"#), out)
    }
    func testALongValueDoesNotSwitchItOff() {
        for piece in ["QUJD", #"\n"#, #"a\\\""#] {
            let long = String(repeating: piece, count: 250_000)
            XCTAssertEqual(body(#"{"signature":""# + long + #"","password":"hunter2","n":1}"#), #"{"signature":"\#(Redactor.mark)","password":"\#(Redactor.mark)","n":1}"#)
        }
        let inner = body(#"{"p":"{\"signature\":\""# + String(repeating: "QUJD", count: 250_000) + #"\",\"password\":\"hunter2\"}"}"#)
        XCTAssertEqual(inner, #"{"p":"{\"signature\":\"\#(Redactor.mark)\",\"password\":\"\#(Redactor.mark)\"}"}"#)
        XCTAssertFalse(body(#"{"password":"hunt"#).contains("hunt"), "cut off")
    }
    func testAddressesInTextAndAfterAHash() {
        XCTAssertFalse(Redactor.url("https://a.com/cb#access_token=abc123&state=1").contains("abc123"))
        XCTAssertEqual(body(#"{"url":"https://h/x?access_token=abc123","n":1}"#), #"{"url":"https://h/x?access_token=\#(Redactor.mark)","n":1}"#)
        XCTAssertEqual(body(#"<a href="/x?a=1&amp;token=abc123">go</a>"#, "text/html"), #"<a href="/x?a=1&amp;token=\#(Redactor.mark)">go</a>"#)
    }
    func testBytesThatAreNotTextStay() {
        let data = Data("name=caf".utf8) + [0xE9] + Data("&password=hunter2&x=".utf8) + [0xFF]
        XCTAssertEqual(Redactor.body(data, contentType: "application/x-www-form-urlencoded"), Data("name=caf".utf8) + [0xE9] + Data("&password=\(Redactor.mark)&x=".utf8) + [0xFF])
        let clean = Data([0, 1, 0xFE, 0xFF])
        XCTAssertEqual(Redactor.body(clean, contentType: nil), clean)
    }
    func testTheCharsetIsThatOfTheNewText() {
        let sent = "city=Z\u{fc}rich&password=hunter2".data(using: .isoLatin1)!
        let m = Redactor.message([Header("Content-Type", "application/x-www-form-urlencoded; charset=iso-8859-1")], body: sent)
        XCTAssertEqual(m.headers.first("Content-Type"), "application/x-www-form-urlencoded; charset=utf-8")
        XCTAssertEqual(String(decoding: m.body, as: UTF8.self), "city=Zürich&password=\(Redactor.mark)")
    }
    func testOriginalsAndTrailers() {
        var e = makeExchange(target: "/x?token=s1")
        e.originalRequest = OriginalHead(line: "POST /x?token=s2", headers: [Header("Cookie", "s3")])
        e.response.trailers = [Header("X-Auth-Token", "s4")]
        let text = "\(Redactor.exchange(e))"
        for secret in ["s1", "s2", "s3", "s4"] { XCTAssertFalse(text.contains(secret), secret) }
    }
}

final class ChangeTests: XCTestCase {
    func testOnlyTheFieldChanges() {
        func set(_ json: String, _ path: String, _ value: String) -> String? { JSONPath.set(Data(json.utf8), path: path, to: value).map { String(decoding: $0, as: UTF8.self) } }
        XCTAssertEqual(set(#" {"z": 19.99, "a" : 1.0,"u":"\u00e9\/"} "#, "a", "2.50"), #" {"z": 19.99, "a" : 2.50,"u":"\u00e9\/"} "#)
        XCTAssertEqual(set(#"{"z":0.1}"#, "new", "a \"b\""), #"{"z":0.1,"new":"a \"b\""}"#)
        XCTAssertEqual(set("{ }", "a", "true"), #"{"a":true }"#)
        XCTAssertEqual(set(#"{"a":{"b":[1,{"c":"},]"}],"d":2}}"#, "a.b.1.c", "[]"), #"{"a":{"b":[1,{"c":[]}],"d":2}}"#)
        XCTAssertEqual(set(#"{"a\"b":1}"#, #"a"b"#, "2"), #"{"a\"b":2}"#)
        XCTAssertNil(set("{", "a", "1"))
        XCTAssertNil(set("[1]", "a", "1"))
    }

    private func query(_ target: String, _ name: String, _ value: String) -> String? {
        let r = EditableRequest(method: "GET", scheme: "http", host: "h", port: 80, target: target, headers: [], body: Data())
        guard case .forward(let out) = RuleEngine.apply([.setQuery(name: name, value: value)], to: r).0 else { return nil }
        return out.target
    }
    func testOtherParametersStayAsTheyAre() {
        XCTAssertEqual(query("/s?sig=a%2Bb%2F%3D&q=C%2B%2B", "x", "1"), "/s?sig=a%2Bb%2F%3D&q=C%2B%2B&x=1")
        XCTAssertEqual(query("/s", "phone", "+1 555&a=b#c"), "/s?phone=%2B1%20555%26a%3Db%23c")
        XCTAssertEqual(query("/s?a%20b=1&flag&c=2", "a b", "3"), "/s?flag&c=2&a%20b=3")
    }

    func testBooleansAndSpaceBeforeTheBody() {
        XCTAssertEqual(JSONPath.values(Data("\n {\"active\":true,\"off\":false,\"n\":1}".utf8), key: "active"), ["true"])
        XCTAssertEqual(JSONPath.values(Data(#"{"off":false,"n":1,"d":19.99}"#.utf8), key: "off"), ["false"])
        XCTAssertEqual(JSONPath.values(Data(#"{"n":1}"#.utf8), key: "n"), ["1"])
    }
}

final class OddContentTests: XCTestCase {
    func testABodyOfSeveralCompressedPieces() {
        func gzip(_ s: String) -> Data { Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]) + ContentCoding.deflateRaw(Data(s.utf8)) + Data(count: 8) }
        XCTAssertEqual(ContentCoding.decode(gzip("first,") + gzip("second,") + gzip("third"), encoding: "gzip"), Data("first,second,third".utf8))
        XCTAssertEqual(ContentCoding.decode(gzip("first,") + Data("rubbish at the end".utf8), encoding: "gzip"), Data("first,".utf8))
    }

    func testNamesWithCommas() {
        let mail = "From: \"Doe, Jane\" <jane@x.com>\r\nTo: \"Roe, \\\"R\\\" Rick\" <r@x.com>, plain@x.com, Bob <bob@x.com>\r\nSubject: s\r\n\r\nhi"
        let s = MIME.summary(Data(mail.utf8))
        XCTAssertEqual(s.from, "jane@x.com")
        XCTAssertEqual(s.to, ["r@x.com", "plain@x.com", "bob@x.com"])
    }

    func testABoundaryThatBeginsAnotherOne() {
        let mail = "Content-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: multipart/alternative; boundary=b12\r\n\r\n--b12\r\n\r\none\r\n--b12\r\n\r\ntwo\r\n--b12--\r\n--b1\r\n\r\nthree\r\n--b1--\r\n"
        let parts = MIME.parse(Data(mail.utf8)).children
        XCTAssertEqual(parts.count, 2)
        XCTAssertEqual(parts.first?.children.map { String(decoding: $0.body, as: UTF8.self) }, ["one", "two"])
        XCTAssertEqual(parts.last.map { String(decoding: $0.body, as: UTF8.self) }, "three")
    }

    /// Many entries, all of the same compressed data.
    private func presentation(slides: Int, text: Data) -> Data {
        var zip = Data()
        /// Little-endian numbers: 2 or 4 bytes each.
        func add(_ values: [(Int, Int)]) { for (v, size) in values { for i in 0..<size { zip.append(UInt8(v >> (8 * i) & 255)) } } }
        let packed = ContentCoding.deflateRaw(text)
        add([(0x04034B50, 4), (20, 2), (0, 2), (8, 2), (0, 4), (0, 4), (packed.count, 4), (text.count, 4), (0, 2), (0, 2)])
        zip.append(packed)
        let start = zip.count
        for i in 0..<slides {
            let name = Data("ppt/slides/slide\(i).xml".utf8)
            add([(0x02014B50, 4), (20, 2), (20, 2), (0, 2), (8, 2), (0, 4), (0, 4), (packed.count, 4), (text.count, 4), (name.count, 2)])
            add([(0, 2), (0, 2), (0, 2), (0, 2), (0, 4), (0, 4)])
            zip.append(name)
        }
        add([(0x06054B50, 4), (0, 2), (0, 2), (slides, 2), (slides, 2), (zip.count - start, 4), (start, 4), (0, 2)])
        return zip
    }
    func testAFileThatUnpacksToGigabytes() {
        let type = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        XCTAssertEqual(FileInspector.text(presentation(slides: 2, text: Data("<a:t>hi</a:t>".utf8)), type: type), "hi\nhi")
        let bomb = presentation(slides: 500, text: Data(repeating: 0x61, count: 8 << 20))
        XCTAssertLessThan(bomb.count, 200_000)
        XCTAssertLessThanOrEqual(FileInspector.text(bomb, type: type)?.utf8.count ?? 0, 17 << 20)
    }

    func testTheNameDecidesWhereTheBytesSayLittle() {
        XCTAssertEqual(FileInspector.type(of: Data("a{}".utf8), at: "/x/a.css"), "text/css")
        XCTAssertEqual(FileInspector.type(of: Data([0x89, 0x50, 0x4E, 0x47, 0, 0]), at: "/x/a.css"), "image/png")
        XCTAssertEqual(FileInspector.type(of: Data("a".utf8), at: "/x/a"), "text/plain")
    }
}

final class ExportTests: XCTestCase {
    private var dir: URL!
    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("export-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    func testCurlRepeatsTheRequestAsItWas() {
        let e = makeExchange(target: "/x?q=[abc]&r={a,b}")
        XCTAssertTrue(CurlExporter.command(e, body: Data()).hasPrefix("curl --globoff -X"))
        XCTAssertTrue(CurlExporter.command(e, body: Data([0, 0, 0, 0, 5, 0x0A, 3]) + Data("bob".utf8)).hasPrefix("echo AAAAAAUKA2JvYg== | base64 -D | curl"))
    }

    func testAddressesOfVersionSix() throws {
        let e = makeExchange(host: "::1", target: "/x")
        XCTAssertEqual(e.url, "https://[::1]/x")
        let again = try roundTrip(e, request: Data())
        XCTAssertEqual(again.exchange.host, "::1")
    }

    private func roundTrip(_ e: Exchange, request: Data) throws -> (exchange: Exchange, request: Data) {
        let a = try SessionStore(url: dir.appendingPathComponent("\(UUID()).tisession")), b = try SessionStore(url: dir.appendingPathComponent("\(UUID()).tisession"))
        var e = e
        e.request.bodySize = request.count
        try AnalyzerRegistry.finish(&e, request: request, response: Data(), store: a)
        let har = dir.appendingPathComponent("\(UUID()).har")
        try HARExporter().export(ExporterRegistry.items([e], from: a, redact: false), to: har)
        XCTAssertEqual(try HARImporter.load(har, into: b), 1)
        let out = try XCTUnwrap(b.exchanges().first)
        return (out, b.body(out, .request))
    }
    func testBytesSurviveHAR() throws {
        XCTAssertEqual(try roundTrip(makeExchange(), request: Data([0xFF, 0xFE, 1, 2])).request, Data([0xFF, 0xFE, 1, 2]))
        XCTAssertEqual(try roundTrip(makeExchange(), request: Data("//4BAg==".utf8)).request, Data("//4BAg==".utf8))
    }

    func testAnImpossibleTimeInAFile() throws {
        let har = dir.appendingPathComponent("a.har"), store = try SessionStore(url: dir.appendingPathComponent("a.tisession"))
        try Data(#"{"log":{"entries":[{"time":1e300,"request":{"method":"GET","url":"http://a.b/"},"response":{"status":200}}]}}"#.utf8).write(to: har)
        XCTAssertEqual(try HARImporter.load(har, into: store), 1)
        let e = try XCTUnwrap(store.exchanges().first)
        XCTAssertTrue(FilterEvaluator.matches(FilterQuery.parse("duration:>5"), FilterSubject(e) { _ in Data() }))
        XCTAssertEqual(Exchange.milliseconds(1e300), 1_000_000_000_000_000)
        XCTAssertEqual(Exchange.milliseconds(.nan), 0)
        XCTAssertEqual(Exchange.milliseconds(0.25), 250)
    }

    func testTheWordsOfAnExchangeAreReplacedAndRemoved() throws {
        let url = dir.appendingPathComponent("a.tisession")
        let store = try SessionStore(url: url), a = makeExchange(), b = makeExchange()
        for e in [a, b] { try store.save(e) }
        try store.index(a.id, text: "alpha words")
        try store.index(b.id, text: "beta words")
        try store.index(a.id, text: "gamma words")
        XCTAssertEqual(try store.search("alpha"), [])
        XCTAssertEqual(try store.search("words"), [a.id, b.id])
        try store.copy([a], to: dir.appendingPathComponent("b.tisession"))
        XCTAssertEqual(try SessionStore(url: dir.appendingPathComponent("b.tisession"), readOnly: true).unindexed, [a.id], "made when the copy is opened")
        try store.delete([a.id])
        XCTAssertEqual(try store.search("words"), [b.id])
        try store.deleteAll()
        XCTAssertEqual(try store.search("words"), [])
    }

    /// A file from before the table that says which words are whose.
    func testAnOlderSessionIsStillSearchedAndChanged() throws {
        let url = dir.appendingPathComponent("old.tisession"), a = makeExchange(), b = makeExchange()
        let store = try SessionStore(url: url)
        for e in [a, b] { try store.save(e); try store.index(e.id, text: "words") }
        store.close()
        _ = try Shell.run("/usr/bin/sqlite3", [url.path, "DROP TABLE search_rows"])
        let old = try SessionStore(url: url, readOnly: true)
        try old.copy([a], to: dir.appendingPathComponent("part.tisession"))
        XCTAssertEqual(try SessionStore(url: dir.appendingPathComponent("part.tisession"), readOnly: true).exchanges().map(\.id), [a.id])
        old.close()
        let again = try SessionStore(url: url)
        try again.delete([a.id])
        XCTAssertEqual(try again.search("words"), [b.id])
    }

    /// `TI_OTHER_VOLUME`: a folder on another disk, to try that too.
    func testAFileIsMovedOverAnother() throws {
        let folder = ProcessInfo.processInfo.environment["TI_OTHER_VOLUME"].map { URL(fileURLWithPath: $0) } ?? dir!
        let target = folder.appendingPathComponent("saved-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: target) }
        for text in ["one", "two"] {
            let file = dir.appendingPathComponent("new")
            try Data(text.utf8).write(to: file)
            try SessionLibrary.move(file, to: target)
            XCTAssertEqual(try String(contentsOf: target, encoding: .utf8), text)
            XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        }
    }

    func testAProxySettingOfAProgramThatRunsIsNotLeftBehind() throws {
        let old = ProcessInfo.processInfo.environment["INSPECTOR_HOME"]
        setenv("INSPECTOR_HOME", dir.path, 1)
        defer { if let old { setenv("INSPECTOR_HOME", old, 1) } else { unsetenv("INSPECTOR_HOME") } }
        XCTAssertFalse(SystemProxy.isLeftBehind)
        try Data("[]".utf8).write(to: dir.appendingPathComponent("system-proxy-before.json"))
        func owned(by pid: Int32) throws -> Bool {
            try String(pid).write(to: dir.appendingPathComponent("system-proxy-owner"), atomically: true, encoding: .utf8)
            return SystemProxy.isLeftBehind
        }
        XCTAssertFalse(try owned(by: 1))
        let program = Process()
        program.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try program.run()
        program.waitUntilExit()
        XCTAssertTrue(try owned(by: program.processIdentifier))
    }

    func testASecretIsNotFoundByGuessing() throws {
        var e = makeExchange()
        e.request.headers = [Header("Authorization", "Bearer sesame")]
        let store = try SessionStore(url: dir.appendingPathComponent("g.tisession"))
        try store.save(e)
        func found(_ hiding: Bool, _ c: FilterCondition) -> Int { TrafficSearch.filter([e], .condition(c), store, hidingSecrets: hiding).count }
        let guess = FilterCondition(.requestHeader, .hasPrefix, "Bearer s", key: "Authorization")
        XCTAssertEqual(found(false, guess), 1)
        XCTAssertEqual(found(true, guess), 0)
    }
}

/// What is recorded can be found and read before the index is made, and clearing leaves nothing behind.
final class SessionStoreTests: XCTestCase {
    private var dir: URL!
    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    private func found(_ word: String, in s: SessionStore) throws -> Set<UUID> {
        Set(TrafficSearch.filter(try s.exchanges(), FilterQuery.parse(word), s).map(\.id))
    }

    func testAnExchangeIsFoundBeforeAndAfterItIsIndexed() throws {
        // As after a crash: stored, not indexed.
        let url = dir.appendingPathComponent("a.tisession"), e = makeExchange(), other = makeExchange()
        let s = try SessionStore(url: url, indexes: false)
        try s.save(e)
        try s.save(other)
        try s.index(other.id, text: "nothing")
        s.close()
        _ = try Shell.run("/usr/bin/sqlite3", [url.path, "INSERT INTO bodies VALUES('\(e.id.uuidString)','response',0,CAST('Zaporizhzhia' AS BLOB))"])

        let reading = try SessionStore(url: url, readOnly: true)
        XCTAssertEqual(reading.unindexed, [e.id])
        XCTAssertEqual(try reading.search("zaporizh"), [])
        XCTAssertEqual(try found("zaporizh", in: reading), [e.id])
        reading.close()

        let again = try SessionStore(url: url)
        again.waitForIndex()
        XCTAssertEqual(again.unindexed, [])
        XCTAssertEqual(try again.search("zaporizh"), [e.id])
        XCTAssertEqual(try found("zaporizh", in: again), [e.id])
    }

    func testADeletedExchangeDoesNotComeBackIntoTheIndex() throws {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession")), e = makeExchange()
        try s.save(e)
        try s.delete([e.id])
        try s.index(e.id, text: "secret words")
        XCTAssertEqual(try s.search("secret"), [])
    }

    func testClearingStartsTheFileAnew() throws {
        let url = dir.appendingPathComponent("a.tisession"), s = try SessionStore(url: url)
        try s.setProfile(Profile(name: "Mine"))
        XCTAssertTrue(try s.isEmpty)
        var e = makeExchange()
        try AnalyzerRegistry.finish(&e, request: Data(), response: Data(repeating: 65, count: 3 << 20), store: s)
        XCTAssertFalse(try s.isEmpty)
        try s.deleteAll()
        s.waitForIndex()
        XCTAssertTrue(try s.isEmpty)
        XCTAssertEqual(s.unindexed, [])
        XCTAssertNil(s.rawBody(e.id, .response))
        XCTAssertEqual(s.profile()?.name, "Mine")
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.fileSizeKey])
        XCTAssertLessThan(try files.reduce(0) { $0 + (try $1.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0) }, 1 << 20)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int, 0o600)
        // Recording goes on in the new file.
        try AnalyzerRegistry.finish(&e, request: Data(), response: Data("later".utf8), store: s)
        XCTAssertEqual(try s.exchanges().count, 1)
    }

    /// Everything arrives, though writers, the index and clearing get in each other's way.
    func testRecordingGoesOnWhileTheSessionIsCleared() throws {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession")), failures = Guarded(0)
        DispatchQueue.concurrentPerform(iterations: 200) { i in
            var e = makeExchange()
            do {
                if i % 40 == 20 { try s.deleteAll() } else { try AnalyzerRegistry.finish(&e, request: Data("x\(i)".utf8), response: Data("words".utf8), store: s) }
            } catch { failures.withLock { $0 += 1 } }
        }
        XCTAssertEqual(failures.value, 0)
        s.waitForIndex()
        XCTAssertEqual(s.unindexed, [])
        XCTAssertEqual(try s.search("words").count, try s.exchanges().count)
    }

    func testTheFileOfAClosedSessionIsWholeByItself() throws {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession"))
        var e = makeExchange()
        try AnalyzerRegistry.finish(&e, request: Data("words".utf8), response: Data(), store: s)
        s.waitForIndex()
        s.close()
        for suffix in ["-wal", "-shm"] { try? FileManager.default.removeItem(atPath: s.url.path + suffix) }
        let again = try SessionStore(url: s.url, indexes: false)
        XCTAssertEqual(try again.exchanges().map(\.id), [e.id])
        XCTAssertEqual(try again.search("words"), [e.id])
    }

    /// Closed in the middle of the index, whatever got into it is whole.
    func testClosingDoesNotLeaveAPartOfAnExchangeInTheIndex() throws {
        for i in 0..<20 {
            let url = dir.appendingPathComponent("\(i).tisession"), s = try SessionStore(url: url)
            for _ in 0..<10 { var e = makeExchange(); try AnalyzerRegistry.finish(&e, request: Data("needle".utf8), response: Data(), store: s) }
            s.close()
            let again = try SessionStore(url: url, readOnly: true)
            XCTAssertEqual(try again.search("needle").count + again.unindexed.count, 10)
            again.close()
        }
    }

    func testALongTextIsIndexedWhereverItIsCut() throws {
        for shift in 0..<4 {
            let body = Data((String(repeating: "a", count: shift) + "початок " + String(repeating: "їжак€😀", count: 60_000)).utf8)
            XCTAssertGreaterThan(body.count, AnalyzerRegistry.searchable)
            XCTAssertTrue(AnalyzerRegistry.searchText(makeExchange(), Data(), body).contains("початок"), "\(shift)")
        }
    }

    func testOnlyNewMessagesAreRead() throws {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession")), id = UUID()
        for i in 0..<5 { try s.saveFrame(Frame(id: i, fromClient: true, kind: "text", data: Data()), of: id) }
        XCTAssertEqual(s.frames(id).map(\.id), [0, 1, 2, 3, 4])
        XCTAssertEqual(s.frames(id, after: 2).map(\.id), [3, 4])
    }

    func testACancelledFilterReadsNoMoreBodies() async throws {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession"))
        var e = makeExchange()
        try AnalyzerRegistry.finish(&e, request: Data("needle".utf8), response: Data(), store: s)
        let list = try s.exchanges(), node = FilterQuery.parse("body:needle")
        XCTAssertEqual(TrafficSearch.filter(list, node, s).count, 1)
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return TrafficSearch.filter(list, node, s).count
        }
        let count = await task.value
        XCTAssertEqual(count, 0)
    }

    /// An action that changes a body it did not ask for would replace it by an edit of nothing.
    func testActionsThatChangeTheBodyAskForIt() throws {
        let file = dir.appendingPathComponent("f")
        try Data("new".utf8).write(to: file)
        let actions: [RuleAction] = RuleAction.templates.map {
            switch $0 {
            case .setJSON: return .setJSON(path: "a", value: "2")
            case .replaceInBody: return .replaceInBody(find: "a", with: "b", regex: false)
            case .setBody: return .setBody("new")
            case .setBodyFromFile: return .setBodyFromFile(path: file.path)
            default: return $0
            }
        }
        for action in actions {
            let r = EditableRequest(method: "POST", scheme: "https", host: "h", port: 443, target: "/", headers: [], body: Data(#"{"a":1}"#.utf8))
            guard case .forward(let after) = RuleEngine.apply([action], to: r).0 else { continue }
            XCTAssertEqual(action.needsBody(.request), after.body != r.body, action.label)
        }
    }
}
