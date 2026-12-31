@testable import InspectorCore
import XCTest

final class ChangeTests: XCTestCase {
    func testDeepJSONInUTF16BehindATextOfBrackets() throws {
        for encoding in [String.Encoding.utf16, .utf16LittleEndian, .utf16BigEndian, .utf32LittleEndian] {
            let closed = String(repeating: "]", count: 1000), deep = String(repeating: "[", count: 400) + String(repeating: "]", count: 400)
            XCTAssertNil(JSONValue.objects(try XCTUnwrap("[\"\(closed)\",\(deep)]".data(using: encoding))), "\(encoding)")
            // Half of U+2200 is the byte of a quote, half of U+5B00 that of a bracket.
            let flat = "[\"\u{2200}\u{5B00}\",\"" + String(repeating: "[", count: 200) + "\"]"
            XCTAssertNotNil(JSONValue.objects(try XCTUnwrap(flat.data(using: encoding))), "\(encoding)")
        }
    }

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
        XCTAssertEqual(JSONPath.values(Data(#"{"n":[0.30000000000000004,1.0,59.99,-0.5]}"#.utf8), key: "n"), ["0.30000000000000004", "1", "59.99", "-0.5"])
    }

    func testJSONWithAByteOrderMarkOrInUTF16() throws {
        let json = #"{"a":5}"#, marked = Data("\u{FEFF}\(json)".utf8), wide = try XCTUnwrap("[1, 2]".data(using: .utf16LittleEndian))
        for data in [marked, try XCTUnwrap(json.data(using: .utf16))] { XCTAssertEqual(JSONPath.values(data, key: "a"), ["5"]) }
        XCTAssertEqual(JSONPath.set(marked, path: "a", to: "6"), Data("\u{FEFF}{\"a\":6}".utf8))
        XCTAssertNil(JSONPath.set(wide, path: "0", to: "6"), "one byte of the new value for two of the old would break it")
        XCTAssertEqual(JSONPath.set(Data(json.utf8), path: "a", to: "\u{FEFF}6"), Data(#"{"a":6}"#.utf8))
    }

    func testIndentedJSONKeepsItsNumbers() throws {
        let json = #"{"price":59.99,"one":1.0,"big":12345678901234567890123,"e":1E5,"list":[ ],"none":{},"é\u00e9":"\u00e9\/\n","off":false,"no":null,"in":[1.10,{"b":2}]}"#
        XCTAssertEqual(TextDecoding.pretty(Data(json.utf8)), #"""
        {
          "big" : 12345678901234567890123,
          "e" : 1E5,
          "in" : [
            1.10,
            {
              "b" : 2
            }
          ],
          "list" : [],
          "no" : null,
          "none" : {},
          "off" : false,
          "one" : 1.0,
          "price" : 59.99,
          "éé" : "é/\n"
        }
        """#)
        XCTAssertEqual(TextDecoding.pretty(Data([0xEF, 0xBB, 0xBF]) + Data("[0.1]".utf8)), "[\n  0.1\n]")
        XCTAssertEqual(TextDecoding.pretty(Data(" 59.99 ".utf8)), "59.99")
        XCTAssertEqual(TextDecoding.pretty(try XCTUnwrap(#"{"a":"b"}"#.data(using: .utf16LittleEndian)))?.contains("\"a\" : \"b\""), true)
        XCTAssertEqual(TextDecoding.pretty(Data("[1,}".utf8)), "[1,}")
    }
    func testHeaderLinesWithAnyLineEnd() {
        XCTAssertEqual(MIME.headerFields("A: 1\r\nB: 2\nC: 3\r\n x"), [Header("A", "1"), Header("B", "2"), Header("C", "3 x")])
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

    func testWordsThatShareACharacterOrLackPadding() {
        XCTAssertEqual(MIME.decodeWords("=?utf-8?B?0L/R?=\r\n =?UTF-8?B?gNC4?= x"), "при x")
        XCTAssertEqual(MIME.decodeWords("Re: =?utf-8?Q?=D0?= =?utf-8?Q?=BF?="), "Re: п")
        XCTAssertEqual(MIME.decodeWords("=?utf-8?B?SGVsbG8?= =?koi8-r?B?8NLJ18XU?="), "HelloПривет")
        XCTAssertEqual(MIME.decodeWords("=?utf-8?Q?a?= =?utf-8?Q?=D0?= b"), "a=D0 b")
    }

    func testNamesInEveryForm() {
        func name(_ s: String) -> String? { TextDecoding.parameter("filename", in: "attachment; " + s) }
        XCTAssertEqual(name(#"filename="EURO.txt"; filename*=utf-8''%e2%82%ac.txt"#), "€.txt")
        XCTAssertEqual(name("filename*=iso-8859-1'en'%A3%20rates"), "£ rates")
        XCTAssertEqual(name("filename*0*=utf-8''%D0%BF%D1; filename*1*=%80; filename*2=.txt"), "пр.txt")
        XCTAssertEqual(name(#"filename*0="long "; filename*1="name.txt""#), "long name.txt")
        XCTAssertEqual(name(#"filename="a\"b;c.txt"; size=1"#), #"a"b;c.txt"#)
        XCTAssertEqual(name(#"filename="C:\dir\f.txt""#), #"C:\dir\f.txt"#)
        XCTAssertNil(name("size=1"))
    }

    func testTheFirstEmptyLineEndsTheHead() {
        let mixed = MIME.splitHead(Data("A: 1\n\none\r\n\r\ntwo".utf8))
        XCTAssertEqual(mixed.headers, [Header("A", "1")])
        XCTAssertEqual(mixed.body, Data("one\r\n\r\ntwo".utf8))
        let parts = MIME.multipart(Data("--b\n\nhello\n--b\n\n1\n\n2\n--b--\n".utf8), contentType: "multipart/mixed; boundary=b")
        XCTAssertEqual(parts.map { String(decoding: $0.body, as: UTF8.self) }, ["hello", "1\n\n2"])
    }

    func testBase64WithoutPadding() {
        func body(_ s: String) -> String { String(decoding: MIME.parse(Data("Content-Transfer-Encoding: base64\r\n\r\n\(s)".utf8)).body, as: UTF8.self) }
        XCTAssertEqual(body("SGVs\r\nbG8\r\n"), "Hello")
        XCTAssertEqual(body("SGVsbG8gd"), "Hello ")
        XCTAssertEqual(body("not, base64"), "not, base64")
    }

    func testTextCutInsideACharacter() {
        let cut = Data("привет, это текст".utf8).dropLast()
        XCTAssertEqual(TextDecoding.pretty(cut, contentType: "text/plain; charset=utf-8"), "привет, это текс")
        XCTAssertNil(TextDecoding.pretty(Data([0x41, 0xC3])))
        var e = makeExchange(target: "/x")
        e.response.headers = [Header("Content-Type", "text/plain")]
        XCTAssertTrue(AnalyzerRegistry.searchText(e, Data(), cut).contains("привет"))
    }

    func testADocumentReadsAsItLooks() {
        let type = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        XCTAssertEqual(FileInspector.text(presentation(slides: 1, text: Data("<a:t>R&amp;D &amp;lt; &lt;x&gt;</a:t><a:br/><a:t>two</a:t>".utf8)), type: type), "R&D &lt; <x> two")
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
        XCTAssertEqual(FileInspector.type(of: Data("[hidden] { display: none }".utf8), at: "/x/a.css"), "text/css")
        XCTAssertEqual(FileInspector.type(of: Data("{ let a = 1 }".utf8), at: "/x/a.js"), "text/javascript")
        XCTAssertEqual(FileInspector.type(of: Data("{\"a\":1}".utf8), at: "/x/a.txt"), "application/json")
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

    /// A command with half of the body would send another request, and nobody would notice.
    func testACutRequestIsNoCommandAndMarkedInHAR() throws {
        let store = try SessionStore(url: dir.appendingPathComponent("cut.tisession"))
        var cut = makeExchange(target: "/cut"), whole = makeExchange(target: "/whole")
        cut.request.bodySize = 9
        cut.request.truncated = true
        try AnalyzerRegistry.finish(&cut, request: Data("begin".utf8), response: Data(), store: store)
        whole.request.bodySize = 5
        whole.response.truncated = true
        try AnalyzerRegistry.finish(&whole, request: Data("whole".utf8), response: Data(), store: store)
        let sh = dir.appendingPathComponent("cut.sh"), har = dir.appendingPathComponent("cut.har")
        try CurlExporter().export(ExporterRegistry.items([cut, whole], from: store), to: sh)
        let text = try String(contentsOf: sh, encoding: .utf8)
        XCTAssertFalse(text.contains("/cut"), text)
        XCTAssertTrue(text.contains("/whole"), "a cut answer does not matter here")
        try HARExporter().export(ExporterRegistry.items([cut, whole], from: store), to: har)
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: har)) as? [String: [String: Any]]
        let entries = try XCTUnwrap(root?["log"]?["entries"] as? [[String: Any]])
        func isMarked(_ i: Int, _ side: String) -> Bool { (entries[i][side] as? [String: Any])?["comment"] != nil }
        XCTAssertEqual([isMarked(0, "request"), isMarked(0, "response"), isMarked(1, "request"), isMarked(1, "response")], [true, false, false, true])
        let into = try SessionStore(url: dir.appendingPathComponent("again.tisession"))
        XCTAssertEqual(try HARImporter.load(har, into: into), 2)
        let again = try into.exchanges(), first = try XCTUnwrap(again.first { $0.target == "/cut" }), second = try XCTUnwrap(again.first { $0.target == "/whole" })
        XCTAssertEqual([first.request.truncated, first.response.truncated, second.request.truncated, second.response.truncated], [true, false, false, true])
        XCTAssertEqual([first.request.bodySize, second.request.bodySize], [9, 5])
        XCTAssertEqual(into.body(first, .request), Data("begin".utf8))
    }

    /// Nobody here can decode zstd: sent without the header, the server would take the packed bytes for the content.
    func testCurlSaysHowABodyThatCannotBeDecodedIsPacked() {
        var e = makeExchange()
        for (coding, isKept) in [("zstd", true), ("gzip", false)] {
            e.request.headers = [Header("Content-Encoding", coding)]
            XCTAssertEqual(CurlExporter.command(e, body: Data([0x28, 0xB5, 0x2F, 0xFD])).contains("Content-Encoding"), isKept, coding)
        }
    }

    func testCurlWithoutABodyOrAValue() {
        var e = makeExchange(target: "/x")
        e.method = "HEAD"
        e.request.headers = [Header("X-Empty", ""), Header("X-Full", "1")]
        let command = CurlExporter.command(e, body: Data())
        XCTAssertTrue(command.hasPrefix("curl --globoff --head 'https://"), command)
        XCTAssertTrue(command.contains("-H 'X-Empty;'"), command)
        XCTAssertTrue(command.contains("-H 'X-Full: 1'"), command)
    }

    /// To Swift a quote with an accent after it is another character; to the shell it is a quote.
    func testAShellRunsNothingOfTheTrafficInACurlCommand() throws {
        var e = makeExchange(target: "/x?a='\u{301}")
        let text = "'\u{301}; echo run; '\u{301}\r\n'"
        e.request.headers = [Header("X", text)]
        let out = try Shell.run("/bin/sh", ["-c", "curl() { for a; do printf '%s|' \"$a\"; done; }\n" + CurlExporter.command(e, body: Data(text.utf8))])
        XCTAssertEqual(out, ["--globoff", "-X", "POST", e.url, "-H", "X: \(text)", "-H", "Content-Type:", "--data-raw", text, "--compressed", ""].joined(separator: "|"))
    }

    func testCurlKeepsThePathTheServerNameAndEveryByte() {
        var e = makeExchange(target: "/a/../b")
        e.request.headers = [Header("Host", "other.example"), Header("Content-Type", "text/plain")]
        let command = CurlExporter.command(e, body: Data([0xEF, 0xBB, 0xBF, 0x41]))
        XCTAssertTrue(command.contains("--path-as-is") && command.contains("-H 'Host: other.example'"), command)
        XCTAssertTrue(command.hasPrefix("echo 77u/QQ== |"), "a byte order mark is not text: \(command)")
        e.request.headers = [Header("Host", "API.example.com")]
        XCTAssertFalse(CurlExporter.command(e, body: Data()).contains("Host"))
        XCTAssertTrue(CurlExporter.command(e, body: Data(repeating: 65, count: 1_200_000)).hasSuffix("--data-binary @-"), "too long for an argument")
    }

    func testQuotedPrintableTakesOnlyHexDigits() {
        XCTAssertEqual(String(decoding: MIME.quotedPrintable(Data("a=3Db =+1 =-1 =\r\nc".utf8)), as: UTF8.self), "a=b =+1 =-1 c")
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
        try HARExporter().export(ExporterRegistry.items([e], from: a), to: har)
        XCTAssertEqual(try HARImporter.load(har, into: b), 1)
        let out = try XCTUnwrap(b.exchanges().first)
        return (out, b.body(out, .request))
    }
    func testBytesSurviveHAR() throws {
        XCTAssertEqual(try roundTrip(makeExchange(), request: Data([0xFF, 0xFE, 1, 2])).request, Data([0xFF, 0xFE, 1, 2]))
        XCTAssertEqual(try roundTrip(makeExchange(), request: Data("//4BAg==".utf8)).request, Data("//4BAg==".utf8))
    }

    func testAnswersAndAddressesSurviveHAR() throws {
        let bytes = Data([0xEF, 0xBB, 0xBF, 0x41])
        XCTAssertEqual(try roundTrip(makeExchange(), request: bytes).request, bytes)
        for target in ["/x?q=[abc]&r={a,b}|c", "/%zz", "/a/../b?", "//x//"] { XCTAssertEqual(try roundTrip(makeExchange(target: target), request: Data()).exchange.target, target) }
        var e = makeExchange()
        e.status = nil
        XCTAssertNil(try roundTrip(e, request: Data()).exchange.status)
    }

    func testHARFilesOfOtherTools() throws {
        let har = dir.appendingPathComponent("a.har"), store = try SessionStore(url: dir.appendingPathComponent("a.tisession"))
        try Data(#"{"log":{"entries":[{"request":{"method":"POST","url":"ws://a.b/x y#z","postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"a","value":"1 &é"},{"name":"b"}]}},"response":{"status":200,"content":{"encoding":"base64","text":"QUJD\r\nREVG"}}}]}}"#.utf8).write(to: har)
        XCTAssertEqual(try HARImporter.load(har, into: store), 1)
        let e = try XCTUnwrap(store.exchanges().first)
        XCTAssertEqual(e.url, "http://a.b/x%20y")
        XCTAssertEqual(String(decoding: store.body(e, .request), as: UTF8.self), "a=1%20%26%C3%A9&b=")
        XCTAssertEqual(store.body(e, .response), Data("ABCDEF".utf8))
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

    /// A new session begins while the old one is being saved: its bodies must not be missing in the copy.
    func testACloseDuringACopyWaitsForItsEnd() throws {
        let s = try SessionStore(url: dir.appendingPathComponent("a.tisession")), e = makeExchange(), target = dir.appendingPathComponent("b.tisession")
        try s.record(e, [.init(side: .response, data: Data("body".utf8))])
        try s.keepOpen {
            s.close()
            XCTAssertEqual(s.rawBody(e.id, .response), Data("body".utf8))
        }
        XCTAssertNil(s.rawBody(e.id, .response), "closed at the end")
        XCTAssertThrowsError(try s.copy([e], to: target))
        XCTAssertThrowsError(try ExporterRegistry.export([e], with: "har", from: s, to: target))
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

    func testNothingIsDeletedWhileTheSessionIsBeingSaved() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ti-keep-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let store = try SessionStore(url: folder.appendingPathComponent("a.tisession")), e = makeExchange()
        defer { store.close() }
        try store.record(e, [.init(side: .response, data: Data("body".utf8))])
        try store.keepOpen {
            XCTAssertThrowsError(try store.delete([e.id]))
            XCTAssertThrowsError(try store.deleteAll())
            XCTAssertEqual(store.rawBody(e.id, .response), Data("body".utf8))
        }
        try store.deleteAll()
        XCTAssertTrue(try store.isEmpty)
        try store.record(e, [])
        try store.delete([e.id])
        XCTAssertTrue(try store.isEmpty)
        XCTAssertNoThrow(try store.keepOpen {})
    }

    func testASpareCommaIsNoJSON() {
        func set(_ value: String) -> String? { JSONPath.set(Data(#"{"x":0}"#.utf8), path: "x", to: value).map { String(decoding: $0, as: UTF8.self) } }
        XCTAssertEqual(set("[1,]"), #"{"x":"[1,]"}"#)
        XCTAssertEqual(set("{\"a\":1, }"), #"{"x":"{\"a\":1, }"}"#)
        for good in ["[1,2]", #"[",]"]"#, #"{"a":[],"b":"\",}"}"#, "[]", "5"] { XCTAssertEqual(set(good), "{\"x\":\(good)}") }
    }

    func testManyFilesOfOneName() {
        var names = UniqueNames()
        let start = Date(), all = (0..<5000).map { _ in names.next("Image.jpg") }
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
        XCTAssertEqual(Set(all).count, 5000)
        XCTAssertEqual(Array(all.prefix(3)), ["Image.jpg", "Image 2.jpg", "Image 3.jpg"])
        XCTAssertEqual(names.next("image 3.jpg"), "image 3 2.jpg")
    }

    func testDataAddressesOfAHARAreNoTraffic() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ti-har-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let har = folder.appendingPathComponent("a.har")
        let entries = ["data:image/png;base64,AAAA", "https://a.test/x"].map { "{\"request\":{\"method\":\"GET\",\"url\":\"\($0)\"},\"response\":{\"status\":200}}" }
        try Data("{\"log\":{\"entries\":[\(entries.joined(separator: ","))]}}".utf8).write(to: har)
        let store = try SessionStore(url: folder.appendingPathComponent("a.tisession"))
        defer { store.close() }
        XCTAssertEqual(try HARImporter.load(har, into: store), 1)
        XCTAssertEqual(try store.exchanges().map(\.host), ["a.test"])
    }
}
