@testable import InspectorCore
import XCTest

final class FormatTests: XCTestCase {
    private func call(_ method: String = "POST", _ target: String = "/api", type: String? = "application/json", body: String = "", answer: String = "", answerType: String = "application/json",
                      change: (inout Exchange) -> Void = { _ in }) -> Exchange {
        var e = Exchange(flowID: UUID(), source: TrafficSource(name: "App"), proto: .http1, interception: .decrypted, scheme: "https", host: "api.test", port: 443, method: method, target: target)
        e.status = 200
        if let type { e.request.headers = [Header("Content-Type", type)] }
        e.response.headers = [Header("Content-Type", answerType)]
        change(&e)
        APIAnalyzer().analyze(&e, request: Data(body.utf8), response: Data(answer.utf8))
        return e
    }

    func testPiecesOfAStreamAreOneChain() {
        func get(_ target: String, _ type: String, _ answer: String = "") -> Exchange { call("GET", target, type: nil, answer: answer, answerType: type) }
        let list = "application/vnd.apple.mpegurl"
        let master = get("/v1/film/master.m3u8", list, "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\n720p/index.m3u8\n")
        let variant = get("/v1/film/720p/index.m3u8", list, "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"/keys/film/a.key\"\nhttps://api.test/cdn/film/1.ts\n")
        let segment = get("/cdn/film/1.ts?x=1", "video/mp2t"), audio = get("/cdn/film/1.aac", "audio/aac"), key = get("/keys/film/a.key", "application/octet-stream")
        for e in [master, variant, segment, audio, key] { XCTAssertEqual(e.api?.chain, "api.test/v1/film/master.m3u8", e.target) }
        XCTAssertEqual(key.api?.format, "HLS")
        XCTAssertNil(get("/cdn/film/page.html", "text/html").api)
        XCTAssertEqual(get("/other/x.m3u8", list).api?.chain, "api.test/other/x.m3u8")
        XCTAssertEqual(TrafficGroup.build([master, variant, segment, get("/a", "text/plain")], by: .chain).map(\.count), [3, 1])

        let dash = get("/d/show.mpd", "application/dash+xml", #"<MPD><SegmentTemplate media="seg/$Number$.m4s" initialization="seg/init.mp4"/></MPD>"#)
        XCTAssertEqual(get("/d/seg/7.m4s", "video/mp4").api?.chain, dash.api?.chain)
        XCTAssertEqual(get("/d/seg/init.mp4", "video/mp4").api, { var a = APICall("DASH", "segment"); a.chain = "api.test/d/show.mpd"; return a }())
    }

    func testStepsOfASignInAreOneChain() {
        let form = "application/x-www-form-urlencoded"
        let steps = [call("GET", "/authorize?response_type=code&client_id=shop&state=s-771", type: nil), call("GET", "/callback?code=abc&state=s-771", type: nil),
                     call("POST", "/token", type: form, body: "grant_type=authorization_code&code=abc&client_id=shop"),
                     call("POST", "/token", type: form, body: "grant_type=refresh_token&refresh_token=r") { $0.request.headers.append(Header("Authorization", "Basic " + Data("shop:pw".utf8).base64EncodedString())) }]
        XCTAssertEqual(steps.map { $0.api?.chain }, Array(repeating: "Sign-in shop", count: 4))
        XCTAssertEqual(steps[1].api?.operation, "callback")
        XCTAssertNil(call("GET", "/callback?code=abc&state=unknown", type: nil).api)
        // Sessions from before have no chain.
        XCTAssertNil(try JSONDecoder().decode(APICall.self, from: Data(#"{"format":"OAuth"}"#.utf8)).chain)
    }

    func testGraphQL() {
        let named = call(body: #"{"query":"query GetUser($id: ID!) { user(id: $id) { name } }"}"#, answer: #"{"data":null,"errors":[{"message":"Not found"},{"message":"x"}]}"#)
        XCTAssertEqual(named.api, APICall("GraphQL", "query GetUser", error: "Not found (and 1 more)"))
        XCTAssertTrue(named.isFailure, "status 200, but failed")
        XCTAssertEqual(call(body: #"{"operationName":"Save","query":"query A { a } mutation Save { b }"}"#).api?.operation, "mutation Save")
        XCTAssertEqual(call(body: #"{"query":"{ viewer { id } }"}"#).api?.operation, "query {viewer}")
        XCTAssertEqual(call(body: #"[{"query":"query A { a }"},{"query":"query B { b }"}]"#).api?.operation, "query A, query B")
        XCTAssertEqual(call(body: #"{"operationName":"Feed","extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}"#).api?.operation, "Feed")
        XCTAssertEqual(call("GET", "/graphql?query=query%20Me%20%7Bme%7D", type: nil).api?.operation, "query Me")
        XCTAssertEqual(call(body: ##"{"query":"# hi\nmutation{ save { id } }"}"##).api?.operation, "mutation {save}")
        // Spaces without end must not take long.
        let start = Date()
        _ = call(body: "{\"query\":\"query\(String(repeating: " ", count: 90_000))x\(String(repeating: " # ", count: 20_000)){\"}")
        XCTAssertLessThan(Date().timeIntervalSince(start), 20)
        // A search has a query too.
        XCTAssertNil(call(body: #"{"query":"red shoes"}"#).api)
        XCTAssertNil(call("GET", "/search?query=red", type: nil).api)
    }

    func testRemoteCalls() {
        XCTAssertEqual(call(body: #"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, answer: #"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"No method"}}"#).api,
                       APICall("JSON-RPC", "tools/list", error: "-32601: No method"))
        XCTAssertEqual(call(body: #"{"jsonrpc":"2.0","id":1,"method":"x"}"#, answer: "event: message\ndata: {\"error\":{\"code\":1,\"message\":\"no\"}}\n\n", answerType: "text/event-stream").api?.error, "1: no")
        let soap = #"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetPrice xmlns:m="urn:x"/></s:Body></s:Envelope>"#
        let fault = #"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultstring>Closed</faultstring></s:Fault></s:Body></s:Envelope>"#
        XCTAssertEqual(call(type: "text/xml", body: soap, answer: fault, answerType: "text/xml").api, APICall("SOAP", "GetPrice", error: "Closed"))
        XCTAssertEqual(call(type: "text/xml", body: "<methodCall><methodName>a.b</methodName></methodCall>").api, APICall("XML-RPC", "a.b"))
        XCTAssertEqual(call("POST", "/shop.v1.Cart/Add", type: "application/grpc") { $0.response.trailers = [Header("grpc-status", "5"), Header("grpc-message", "no%20cart")] }.api,
                       APICall("gRPC", "shop.v1.Cart/Add", error: "5 no cart"))
    }

    func testOtherFormats() {
        XCTAssertEqual(call("POST", "/token", type: "application/x-www-form-urlencoded", body: "grant_type=authorization_code&code=secret1", answer: #"{"error":"invalid_grant"}"#).api,
                       APICall("OAuth", "token (authorization_code)", error: "invalid_grant"))
        XCTAssertEqual(call("GET", "/authorize?response_type=code&client_id=a", type: nil).api?.operation, "authorize")
        XCTAssertEqual(call("PROPFIND", "/files/", type: "text/xml").api, APICall("WebDAV", "PROPFIND"))
        XCTAssertEqual(call("REPORT", "/cal/", type: "text/xml", body: #"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"/>"#).api, APICall("CalDAV", "REPORT calendar-query"))
        XCTAssertEqual(call("GET", "/live/a.m3u8", type: nil, answerType: "application/vnd.apple.mpegurl").api?.operation, "playlist")
        XCTAssertEqual(call("GET", "/a", type: nil, answerType: "text/event-stream").api, APICall("SSE"))
        XCTAssertNil(call("GET", "/a", type: nil).api)
        XCTAssertEqual(call { $0.proto = .websocket; $0.response.headers = [Header("Sec-WebSocket-Protocol", "mqtt")] }.api, APICall("MQTT"))
    }

    // MARK: DNS

    private static let question = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3]) + Data("web".utf8) + Data([4]) + Data("test".utf8) + Data([0, 0, 1, 0, 1])
    private static func answer(_ code: UInt8 = 0) -> Data {
        Data([0x12, 0x34, 0x81, 0x80 | code, 0, 1, 0, 1, 0, 0, 0, 0]) + question.dropFirst(12) + Data([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9])
    }
    func testDNS() throws {
        let a = try XCTUnwrap(DNSPacket(Self.answer()))
        XCTAssertEqual(a.question, "A web.test")
        XCTAssertEqual(a.answers, [.init(name: "web.test", type: "A", ttl: 60, value: "203.0.113.9")])
        XCTAssertEqual(DNSPacket(Self.answer(3))?.failure, "No such name (NXDOMAIN)")
        // Cut anywhere, or pointing at itself: no crash.
        for n in 0..<Self.answer().count { _ = DNSPacket(Self.answer().prefix(n)) }
        XCTAssertNil(DNSPacket(Data([0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1])))

        var e = call("GET", "/dns-query?dns=" + Self.question.base64EncodedString().replacingOccurrences(of: "=", with: ""), type: nil)
        e.response.headers = [Header("Content-Type", "application/dns-message")]
        APIAnalyzer().analyze(&e, request: Data(), response: Self.answer())
        XCTAssertEqual(e.api, APICall("DoH", "A web.test"))
        XCTAssertEqual(NoiseKind.of(e), .dns)
    }

    func testAnAnswerWithoutTheQuestion() {
        let d = Data([0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0])
        XCTAssertEqual(DNSPacket(d)?.text, "The question was malformed (FORMERR)")
        XCTAssertNil(DNSPacket(Data([0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])), "nothing is asked")
    }

    // MARK: Messages

    private func mqtt(_ first: UInt8, _ body: Data) -> Data { Data([first, UInt8(body.count)]) + body }
    private func string(_ s: String) -> Data { Data([0, UInt8(s.utf8.count)]) + Data(s.utf8) }

    func testMQTT() throws {
        let connect = mqtt(0x10, string("MQTT") + Data([4, 0xC2, 0, 60]) + string("phone") + string("ann") + string("hunter2"))
        let publish = mqtt(0x32, string("home/door") + Data([0, 7]) + Data("open".utf8))
        // Two packets in one piece, and one in two.
        let all = connect + publish
        let frames = [Frame(id: 1, fromClient: true, kind: "binary", data: Data(all.prefix(5))), Frame(id: 2, fromClient: false, kind: "binary", data: mqtt(0x20, Data([0, 5]))),
                      Frame(id: 3, fromClient: true, kind: "binary", data: Data(all.dropFirst(5)))]
        var e = call()
        e.proto = .stream; e.scheme = "mqtt"
        let m = Conversation.read(frames, of: e)
        XCTAssertEqual(m.map(\.kind), ["CONNACK", "CONNECT", "PUBLISH"])
        XCTAssertEqual(m[0].summary, "refused, code 5")
        XCTAssertTrue(m[1].fields!.contains("hunter2"))
        XCTAssertEqual(m[2].summary, "home/door  open")
        XCTAssertEqual(m[2].data, Data("open".utf8))
        // Not MQTT after all: as it came.
        XCTAssertEqual(Conversation.read([Frame(id: 1, fromClient: true, kind: "binary", data: Data([0, 1, 2]))], of: e).map(\.kind), ["binary"])
    }

    func testManyMQTTPacketsInOneMessageAreQuick() {
        var e = call()
        e.proto = .stream; e.scheme = "mqtt"
        let start = Date(), pings = Data((0..<800_000).flatMap { _ in [UInt8(0xC0), 0] })
        let m = Conversation.read([Frame(id: 1, fromClient: true, kind: "binary", data: pings + [0x30]), Frame(id: 2, fromClient: true, kind: "binary", data: Data([3, 0, 1, 0x61]))], of: e)
        XCTAssertEqual(m.count, 800_001)
        XCTAssertEqual(m.last?.kind, "PUBLISH")
        XCTAssertLessThan(Date().timeIntervalSince(start), 8)
    }

    /// Mosquitto sets the highest bit of the version when it connects as a bridge.
    func testABridgeOfMQTT() {
        let connect = mqtt(0x10, string("MQTT") + Data([0x84, 0xC2, 0, 60]) + string("phone") + string("ann") + string("hunter2"))
        var e = call(); e.proto = .stream; e.scheme = "mqtt"
        XCTAssertEqual(Conversation.read([Frame(id: 1, fromClient: true, kind: "binary", data: connect)], of: e).first?.summary, "client phone, user ann")
    }

    func testAnswersOverAWebSocketNameTheirRequest() {
        var e = call()
        e.proto = .websocket
        let m = Conversation.read([Frame(id: 1, fromClient: true, kind: "text", data: Data(#"{"jsonrpc":"2.0","id":4,"method":"sum"}"#.utf8)),
                                   Frame(id: 2, fromClient: false, kind: "text", data: Data(#"{"jsonrpc":"2.0","id":4,"result":3}"#.utf8))], of: e)
        XCTAssertTrue(m[0].summary.hasPrefix("[sum]"))
        XCTAssertTrue(m[1].summary.hasPrefix("[answer to sum]"))
    }

    func testAnAnswerWithAnEmptyErrorIsNoError() {
        var e = call()
        e.proto = .websocket
        let m = Conversation.read([Frame(id: 1, fromClient: true, kind: "text", data: Data(#"{"jsonrpc":"2.0","id":4,"method":"sum"}"#.utf8)),
                                   Frame(id: 2, fromClient: false, kind: "text", data: Data(#"{"jsonrpc":"2.0","id":4,"result":3,"error":null}"#.utf8))], of: e)
        XCTAssertTrue(m[1].summary.hasPrefix("[answer to sum]"), m[1].summary)
    }

    func testAnEventStreamWithAByteOrderMarkOrAnAccentFirst() {
        XCTAssertEqual(EventStream.parse(Data("\u{FEFF}data: x\n\n".utf8)).map(\.data), ["x"])
        XCTAssertEqual(EventStream.parse(Data("data:\u{301}x\n\ndata: \u{301}y\n\ndata\n\n".utf8)).map(\.data), ["\u{301}x", "\u{301}y", ""])
    }

    func testErrorsAreShownAsTheServerWroteThem() {
        XCTAssertEqual(call("POST", "/s.C/Add", type: "application/grpc") { $0.response.trailers = [Header("grpc-status", "13"), Header("grpc-message", "disk is 95% full")] }.api?.error, "13 disk is 95% full")
        func member(_ name: String, _ value: String) -> String { "<member><name>\(name)</name><value>\(value)</value></member>" }
        let fault = "<methodResponse><fault><value><struct>\(member("faultCode", "<int>4</int>"))\(member("faultString", "Too many"))</struct></value></fault></methodResponse>"
        XCTAssertEqual(call(type: "text/xml", body: "<methodCall><methodName>a</methodName></methodCall>", answer: fault, answerType: "text/xml").api?.error, "4: Too many")
    }

    func testEventStream() {
        let d = Data("id: 1\nevent: a\ndata: x\ndata: y\n\n: comment\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\r\n\r\ndata: {\"delta\":{\"text\":\"lo\"}}".utf8)
        let events = EventStream.parse(d)
        XCTAssertEqual(events.map(\.name), ["a", "message", "message"])
        XCTAssertEqual(events[0].data, "x\ny")
        XCTAssertEqual(EventStream.written(events), "Hello")
    }

    func testXMLIsIndentedAndLoadsNothing() throws {
        XCTAssertTrue(try XCTUnwrap(XML.pretty(Data("<a><b>1</b></a>".utf8))).contains("<a>\n    <b>1</b>\n</a>"))
        XCTAssertNil(XML.pretty(Data(#"<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>"#.utf8)))
        XCTAssertNil(XML.pretty(Data("<a><b></a>".utf8)))
    }

    /// The parser of macOS ends the program on these; the indentation of the last two would be gigabytes.
    func testHostileXMLIsRefused() {
        func nested(_ n: Int, _ inner: String = "") -> Data { Data((String(repeating: "<a>", count: n) + inner + String(repeating: "</a>", count: n)).utf8) }
        XCTAssertNotNil(XML.pretty(nested(XML.deepest)))
        for n in [XML.deepest + 1, 10_000, 200_000] { XCTAssertNil(XML.pretty(nested(n)), "\(n)") }
        XCTAssertNil(XML.pretty(nested(190, String(repeating: "<b/>", count: 100_000))))
        // Ends of elements that are none do not hide the depth.
        XCTAssertNil(XML.layout(Data(String(repeating: "<a b='/>'>/><!-- </a> --><![CDATA[</a>]]><?x </a>?>", count: 1000).utf8)))
        XCTAssertEqual(XML.layout(Data("<a b='<c>' c=\"/>\"><!-- <d> --><![CDATA[<e>]]><f/></a>".utf8)), 1)
        // A DTD, also in an encoding that hides it.
        let laughs = "<!DOCTYPE l [<!ENTITY a \"lol\">]><l>&a;</l>"
        XCTAssertNil(XML.document(Data(laughs.utf8)))
        XCTAssertNil(XML.document("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\(laughs)".data(using: .utf16LittleEndian)!))
        XCTAssertNil(XML.document(Data("<?xml version=\"1.0\" encoding=\"UTF-7\"?>+ADwAIQ-DOCTYPE l [+ADwAIQ-ENTITY a \"lol\">]><l>&a;</l>".utf8)))
        XCTAssertNotNil(XML.document(Data("<?xml version='1.0' encoding='ISO-8859-1'?><l>a</l>".utf8)))
        // Through the entry: a call with such a body is only not named.
        XCTAssertNil(call(type: "text/xml", body: String(decoding: nested(10_000), as: UTF8.self)).api)
        XCTAssertNotNil(TextDecoding.pretty(nested(10_000)))
        for n in 0..<60 { _ = XML.layout(Data("<?xml version='1.0'?><a b='1'><!-- x --><![CDATA[y]]></a>".utf8.prefix(n))) }
    }

    func testDeepJSONIsNotReadInAnyEncoding() {
        // In UTF-16 one byte of ∢ (U+2222) looks like a quote.
        for (text, isRead) in [(String(repeating: "[", count: 90) + #""∢""# + String(repeating: "]", count: 90), true), (#"["∢","# + String(repeating: "[", count: 100_000), false),
                               (#"["[[[\"","# + String(repeating: "[", count: 90) + String(repeating: "]", count: 91), true)] {
            for data in [Data(text.utf8), text.data(using: .utf16)!, text.data(using: .utf16LittleEndian)!] { XCTAssertEqual(JSONValue.objects(data) != nil, isRead) }
        }
        XCTAssertNil(JSONValue.objects(Data()))
    }

    /// Each of these took from many seconds to days.
    func testLargeHostileInputIsQuick() {
        let start = Date()
        _ = call("GET", "/x/a.mpd", type: nil, answer: String(repeating: "<BaseURL ", count: 100_000), answerType: "application/dash+xml")
        var d = Data([0, 1, 0x81, 0x80, 0, 1, 0xFF, 0xFF, 0, 0, 0, 0])
        while d.count < 16_000 { d += [1, 0x61] }
        d += [0, 0, 1, 0, 1]
        for _ in 0..<4000 { d += [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0] }
        XCTAssertNil(DNSPacket(d), "a name of 16 KB")
        XCTAssertNil(DNSPacket(Self.answer() + Data(count: 65536)))
        XCTAssertLessThan(Date().timeIntervalSince(start), 20)
    }

    func testLongestNameIsRead() {
        let labels = Data((0..<3).flatMap { _ in [63] + [UInt8](repeating: 0x61, count: 63) } + [61] + [UInt8](repeating: 0x62, count: 61) + [0, 0, 1, 0, 1])
        XCTAssertEqual(DNSPacket(Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]) + labels)?.name.count, 253)
    }

    func testClientSecretIsNoName() {
        let e = call("POST", "/token", type: "application/x-www-form-urlencoded", body: "grant_type=client_credentials&client_id=shop") {
            $0.request.headers.append(Header("Authorization", "Basic " + Data(":s3cret".utf8).base64EncodedString()))
        }
        XCTAssertEqual(e.api?.chain, "Sign-in shop")
    }

    func testDamagedMQTTKeepsWhatWasRead() {
        let connect = mqtt(0x10, string("MQTT") + Data([4, 0xC2, 0, 60]) + string("phone") + string("ann") + string("hunter2"))
        var e = call(); e.proto = .stream; e.scheme = "mqtt"
        let m = Conversation.read([Frame(id: 1, fromClient: true, kind: "binary", data: connect), Frame(id: 2, fromClient: false, kind: "binary", data: Data([0, 1])),
                                   Frame(id: 3, fromClient: false, kind: "binary", data: Data([2]))], of: e)
        XCTAssertEqual(m.map(\.kind), ["CONNECT", "binary", "binary"], "what was read stays taken apart")
        // In pieces of one byte.
        XCTAssertEqual(Conversation.read(connect.enumerated().map { Frame(id: $0, fromClient: true, kind: "binary", data: Data([$1])) }, of: e).map(\.kind), ["CONNECT"])
    }

    func testUnpackedMessagesHaveALimitTogether() throws {
        let zeros = Data([0x0A]) + Data([0x80, 0x80, 0x80, 0x04]) + Data(count: 8 << 20)
        let packed = Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]) + ContentCoding.deflateRaw(zeros) + Data(count: 8)
        var one = Data([1]); one.append(contentsOf: withUnsafeBytes(of: UInt32(packed.count).bigEndian) { Data($0) }); one += packed
        let text = try XCTUnwrap(Protobuf.describeGRPC((0..<6).reduce(Data()) { d, _ in d + one }, encoding: "gzip"))
        XCTAssertTrue(text.contains("message 6 (compressed)"))
        XCTAssertFalse(text.contains("message 1 (compressed)"))
    }

    func testJitterWhenTheTimeStampStartsAgain() throws {
        var s = RTPStats(); let begin = Date()
        for n in 0..<20 {
            let time = (UInt32.max - 800) &+ UInt32(n * 160)
            s.add(Data([0x80, 0, 0, UInt8(n)]) + withUnsafeBytes(of: time.bigEndian) { Data($0) } + Data([0, 0, 0, 9, 1]), fromClient: true, at: begin.addingTimeInterval(Double(n) * 0.02))
        }
        XCTAssertTrue(try XCTUnwrap(s.text).hasSuffix("jitter 0 ms"), s.text ?? "")
    }

    func testRTP() throws {
        func rtp(_ n: Int, _ type: UInt8 = 0) -> Data { Data([0x80, type, UInt8(n >> 8 & 255), UInt8(n & 255), 0, 0, UInt8(n * 160 >> 8 & 255), UInt8(n * 160 & 255), 0, 0, 0, 9, 1, 2]) }
        var s = RTPStats()
        // Over the end of the 16 bits, with one missing.
        for n in [65534, 65535, 65537, 65538] { s.add(rtp(n), fromClient: true, at: Date()) }
        let text = try XCTUnwrap(s.text)
        XCTAssertTrue(text.contains("PCMU, 4 packets, 1 lost (20.0%)"), text)
        XCTAssertEqual(Datagram.kind(rtp(1, 200)), "rtcp")
        XCTAssertEqual(Datagram.kind(Data([0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]) + Data(count: 12)), "stun")
        XCTAssertNil(Datagram.kind(Data([0x41, 1, 2])))
    }

    // MARK: Noise

    func testNoise() {
        var n = NoiseSettings()
        let stats = call { $0.host = "region1.google-analytics.com" }, own = call { $0.host = "mygoogle-analytics.com" }
        let picture = call("GET", "/a.png", type: nil, answerType: "image/png")
        XCTAssertEqual(NoiseKind.of(stats), .telemetry)
        XCTAssertNil(NoiseKind.of(own))
        XCTAssertEqual(NoiseKind.of(picture), .assets)
        XCTAssertNil(NoiseKind.of(call("POST", "/upload", type: "image/png", answerType: "image/png")), "an upload")
        XCTAssertTrue(n.covers(stats))
        // A leak among statistics, or what the user marked, must be seen.
        var leak = stats; leak.findings = ["Credit card"]
        var marked = stats; marked.flagged = true
        XCTAssertFalse(n.covers(leak))
        XCTAssertFalse(n.covers(marked))
        XCTAssertFalse(n.covers(own))
        n.hosts = ["google-analytics.com", "api.test"]; n.kinds = []
        XCTAssertTrue(n.covers(call()))
        n.hosts = []; n.apps = ["app"]
        XCTAssertTrue(n.covers(call()))
    }

    func testFiltersAndGroups() {
        let e = call(body: #"{"query":"query GetUser { a }"}"#)
        func hits(_ q: String) -> Bool { FilterEvaluator.matches(FilterQuery.parse(q), FilterSubject(e)) }
        XCTAssertTrue(hits("format:graphql operation:GetUser -noise:*"))
        XCTAssertTrue(hits(#"operation:"=query GetUser""#))
        XCTAssertFalse(hits("noise:*"))
        XCTAssertEqual(TrafficSummary.rows([e], by: .operation).map(\.key), ["GraphQL query GetUser"])
        XCTAssertEqual(TrafficGroup.build([e], by: .format).first?.children?.first?.title, "query GetUser")
    }

    func testOlderFilesKeepLoading() throws {
        var p = try XCTUnwrap(JSONSerialization.jsonObject(with: ProfileStore.encode(Profile(name: "Old"))) as? [String: Any])
        p["noise"] = nil
        XCTAssertEqual(try ProfileStore.decode(JSONSerialization.data(withJSONObject: p)).noise, NoiseSettings())
        var e = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(call())) as? [String: Any])
        e["api"] = nil
        XCTAssertNoThrow(try JSONDecoder().decode(Exchange.self, from: JSONSerialization.data(withJSONObject: e)))
    }

    func testManySmallGRPCMessagesAreQuick() {
        let start = Date()
        XCTAssertNotNil(Protobuf.describeGRPC(Data(count: 5 * 200_000)))
        XCTAssertLessThan(Date().timeIntervalSince(start), 20)
    }

    // MARK: A plain word in a message on its way

    private func live(_ request: String = "", type: String = "", headers: [Header] = [], target: String = "/x", response: String = "", _ word: String = "ya@ili.net") -> Bool {
        var e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "https", host: "api.test", port: 443, method: "POST", target: target)
        e.request.headers = headers + (type.isEmpty ? [] : [Header("Content-Type", type)])
        return FilterEvaluator.matches(FilterQuery.parse(word), .live(e) { Data(($0 == .request ? request : response).utf8) })
    }
    private func base64URL(_ s: String) -> String {
        Data(s.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    func testAPlainWordIsFoundAnywhereInAMessage() {
        let token = base64URL(#"{"alg":"HS256"}"#) + "." + base64URL(#"{"n":1,"user":"Ya@ili.net"}"#) + ".c2ln"
        XCTAssertTrue(live(headers: [Header("Authorization", "Bearer \(token)")]))
        XCTAssertTrue(live(headers: [Header("Cookie", "a=b; sid=\(token)")]))
        XCTAssertTrue(live(target: "/x?t=\(token)"))
        XCTAssertTrue(live(#"{"token":"\#(token)"}"#, type: "application/json"))
        XCTAssertTrue(live(headers: [Header("Authorization", "Basic " + Data("ya@ili.net:secret".utf8).base64EncodedString())]))
        XCTAssertTrue(live(headers: [Header("X-User", "ya@ili.net")]))
        XCTAssertTrue(live(target: "/users/ya%40ili.net"))
        XCTAssertTrue(live(target: "/x?u=ya%40ili.net"))
        XCTAssertTrue(live("a=1&u=ya%40ili.net", type: "application/x-www-form-urlencoded"))
        XCTAssertTrue(live(#"{"u":"ya\u0040ili.net"}"#, type: "application/json"))
        XCTAssertTrue(live(response: "hello ya@ili.net"))
        XCTAssertTrue(live(String(repeating: "x", count: 5 << 20) + "ya@ili.net", type: "text/plain"), "behind what the index reads")
        let upload = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nfrom ya@ili.net\r\n--b--\r\n"
        XCTAssertTrue(live(upload, type: "multipart/form-data; boundary=b"))
        XCTAssertTrue(live(upload, type: "multipart/form-data; boundary=b", "a.txt"))

        XCTAssertTrue(live("Писав ЯНА@ili.net", type: "text/plain", "яна@ili"))
        XCTAssertTrue(live("USER=YA@ILI.NET"))
        var wide = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "https", host: "api.test", port: 443, method: "POST", target: "/")
        wide.request.headers = [Header("Content-Type", "text/plain; charset=utf-16")]
        XCTAssertTrue(FilterEvaluator.matches(FilterQuery.parse("ya@ili.net"), .live(wide) { $0 == .request ? "ya@ili.net".data(using: .utf16)! : Data() }))

        let other = base64URL(#"{"alg":"HS256"}"#) + "." + base64URL(#"{"user":"yo@ili.net"}"#) + ".c2ln"
        XCTAssertFalse(live(#"{"u":"yo\u0040ili.net"}"#, type: "application/json", headers: [Header("Authorization", "Bearer \(other)")], target: "/x?u=yo%40ili.net"))
    }

    func testAPlainWordIsUndecidedOnlyWhereTheRestAllowsIt() {
        let e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "https", host: "api.test", port: 443, method: "GET", target: "/here")
        func early(_ q: String) -> Bool? { FilterEvaluator.early(FilterQuery.parse(q), e) }
        XCTAssertNil(early("word"))
        XCTAssertNil(early("-word"))
        XCTAssertNil(early("host:api.test word"))
        XCTAssertEqual(early("here"), true)
        XCTAssertEqual(early("-here"), false)
        XCTAssertEqual(early("host:other.test word"), false)
        XCTAssertEqual(early("host:api.test OR word"), true)
        XCTAssertEqual(early("host:api.test"), true)
        XCTAssertEqual(early("host:other.test"), false)
        // Nor is the body there yet.
        for q in ["body:foo", "-body:foo", "json.a:1", "host:api.test body:foo"] { XCTAssertNil(early(q), q) }
        for q in ["host:other.test body:foo", "host:other.test -body:foo", "host:other.test OR -host:api.test body:foo"] { XCTAssertEqual(early(q), false, q) }
        XCTAssertEqual(early("host:api.test OR body:foo"), true)
        XCTAssertNil(early("host:api.test format:GraphQL"))
        XCTAssertEqual(early("host:other.test format:GraphQL"), false)
    }

    func testAPlainWordIsFoundInsideEncodings() throws {
        let plain = #"{"user":"ya@ili.net","text":"some more of it"}"#, json = Data(plain.utf8)
        let base64 = json.base64EncodedString(), hex = json.map { String(format: "%02X", $0) }.joined()
        let gzip = try XCTUnwrap(Data(base64Encoded: Self.gzipped))
        let cases: [(String, String)] = [
            ("base64", base64), ("base64url in a path", "/files/v1/" + base64URL(plain)), ("glued to a prefix", "abc" + base64), ("hex", hex.lowercased()),
            ("hex 0x", "0x" + hex), ("twice", Data(base64.utf8).base64EncodedString()), ("base64 with %", base64.replacingOccurrences(of: "=", with: "%3D")),
            ("gzip in base64", gzip.base64EncodedString()), ("percent in base64", Data("user=ya%40ili.net&x=1".utf8).base64EncodedString()),
            ("lines", (Data(repeating: 0x20, count: 200) + json).base64EncodedString(options: [.lineLength64Characters, .endLineWithCarriageReturn, .endLineWithLineFeed])),
            ("percent twice", "ya%2540ili.net"),
            ("SAML", "sylOzM0psHIsLcnIC0otLE0tLlGoyM3JK7YCS9gqlRblWeUnFmcWW+Ul5qYWW5UkWwU7+vpYGekZWBUU5ZfkJ+fnKNnZ+AElPV3sKhMdMnMy9fJSS2z0oUI2+phW2AEA"),
        ]
        for (name, value) in cases {
            XCTAssertTrue(live("{\"v\": \"\(value)\"}", type: "application/json"), name)
            XCTAssertFalse(live("{\"v\": \"\(value)\"}", type: "application/json", "yo@ili.net"), name)
        }
        XCTAssertTrue(live(headers: [Header("X-Data", base64)]))
        XCTAssertTrue(live(target: "/x?d=" + base64URL(plain)))
        var e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "https", host: "api.test", port: 443, method: "POST", target: "/")
        e.request.headers = [Header("Content-Type", "application/gzip")]
        XCTAssertTrue(FilterEvaluator.matches(FilterQuery.parse("ya@ili.net"), .live(e) { $0 == .request ? gzip : Data() }))
    }

    func testWordsInZIPAndEscapedFormsAreFound() throws {
        let zip = try XCTUnwrap(Data(base64Encoded: "UEsDBBQAAAAIAC11mF3M9rIhGgAAAGkAAAAKAAAAYS9ub3RlLnR4dMtJLSlJLVIoyVeoTHTIzMnUy0stUcihgSAAUEsBAhQDFAAAAAgALXWYXcz2siEaAAAAaQAAAAoAAAAAAAAAAAAAAIABAAAAAGEvbm90ZS50eHRQSwUGAAAAAAEAAQA4AAAAQgAAAAAA"))
        var e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "https", host: "api.test", port: 443, method: "POST", target: "/files/ya%2Bb.zip")
        e.request.headers = [Header("Content-Type", "application/zip")]
        for q in ["ya@ili.net", "content:ya@ili.net"] { XCTAssertTrue(FilterEvaluator.matches(FilterQuery.parse(q), .live(e) { $0 == .request ? zip : Data() }), q) }
        XCTAssertFalse(FilterEvaluator.matches(FilterQuery.parse("yo@ili.net"), .live(e) { $0 == .request ? zip : Data() }))
        XCTAssertTrue(AnalyzerRegistry.searchText(e, zip, Data()).contains("letter to ya@ili.net"))
        e.request.headers = [Header("Content-Type", "application/x-www-form-urlencoded")]
        let text = AnalyzerRegistry.searchText(e, Data("u=ya%40ili.net".utf8), Data())
        XCTAssertTrue(text.contains("u=ya@ili.net") && text.contains("/files/ya+b.zip"), text)
    }

    func testAnEncodedLineBeforeAnotherLineIsRead() {
        let one = "user=ya@ili.net&text=long enough for a whole line", two = "another text of the next line, which is a longer one"
        let hex = Data(one.utf8).map { String(format: "%02x", $0) }.joined(), nested = Data(("var=" + hex).utf8).base64EncodedString()
        XCTAssertFalse(nested.hasSuffix("="))
        for (s, all) in [(hex + "\nnext line", [one]), (nested + "\r\nnext", ["var=" + hex, one]), (base64URL(one) + "\n" + base64URL(two), [one, two]), (base64URL(two) + "\n" + base64URL(one), [two, one])] {
            XCTAssertEqual(Encoded.find(inMessage: Data(s.utf8)).map { String(decoding: $0.data, as: UTF8.self) }, all, s)
            XCTAssertTrue(Encoded.contains("ya@ili.net", in: Data(s.utf8)), s)
        }
        // One row in lines, written as JSON does: slashes and line ends with a backslash.
        let long = Data((String(repeating: "???>>>", count: 40) + one).utf8), lines = long.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        XCTAssertTrue(lines.contains("/"))
        let json = lines.replacingOccurrences(of: "/", with: "\\/").replacingOccurrences(of: "\n", with: "\\n")
        XCTAssertEqual(Encoded.find(inMessage: Data("{\"v\":\"\(json)\"}".utf8)).map(\.data), [long])
    }

    /// A page of 4 MB took 1.5 GB of memory and more than a minute.
    func testManyPackedPiecesHaveALimitTogether() {
        let body = (0..<12).map { n -> String in
            "\"" + (Data([0x78, 0x9C]) + ContentCoding.deflateRaw(Data("\(n) ".utf8) + Data(repeating: 0x2E, count: 12 << 20))).base64EncodedString() + "\""
        }.joined(separator: ",")
        let found = Encoded.find(inMessage: Data(body.utf8))
        XCTAssertGreaterThan(found.count, 1)
        XCTAssertLessThanOrEqual(found.reduce(0) { $0 + $1.data.count }, 65 << 20)
    }

    func testEncodedValuesInOneMessage() {
        let found = Encoded.find(inMessage: Data("{\"v\":\"\(Data("hello, plain text".utf8).base64EncodedString())\"}".utf8))
        XCTAssertEqual(found.map(\.place), ["Message: v"])
        XCTAssertEqual(found.first?.data, Data("hello, plain text".utf8))
    }

    func testTheScopeSaysWhatItLeavesOut() {
        var s = CaptureScope()
        s.mode = .all
        XCTAssertNil(s.limits)
        s.ports = [25, 465]; s.includeHosts = ["a.test"]
        XCTAssertEqual(s.limits, "Only these are read: ports 25, 465; domains a.test")
        s = CaptureScope()
        XCTAssertEqual(s.limits, "Only these are read: chosen apps, and none is chosen")
    }

    func testEncodedValuesAreListedWithTheirType() throws {
        let png = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) + Data(count: 20), inner = Data(#"{"deep":"content of it"}"#.utf8)
        let outer = Data("{\"in\":\"\(inner.base64EncodedString())\"}".utf8), token = base64URL(#"{"alg":"HS256"}"#) + "." + base64URL(#"{"user":"ya@ili.net"}"#) + ".c2ln"
        var e = Exchange(flowID: UUID(), source: .unknown, proto: .http1, interception: .plaintext, scheme: "https", host: "api.test", port: 443, method: "POST", target: "/x?d=\(base64URL("plain text here"))")
        e.request.headers = [Header("Content-Type", "application/json"), Header("Authorization", "Bearer " + token), Header("X-Request-ID", "0f8fad5bd9cb469fa16570867728950e")]
        let body = "{\"picture\":\"\(png.base64EncodedString())\",\"nested\":\"\(outer.base64EncodedString())\",\"zip\":\"\(Self.gzipped)\",\"word\":\"internationalization/configuration\"}"
        let found = Encoded.find(in: e, request: Data(body.utf8), response: Data())
        XCTAssertEqual(found.map(\.place), ["URL parameter d", "Request body: picture", "Request body: nested", "Request body: nested → in", "Request body: zip"])
        XCTAssertEqual(found.map(\.type), ["text/plain", "image/png", "application/json", "application/json", "application/json"])
        XCTAssertEqual(found.map(\.steps), [["base64"], ["base64"], ["base64"], ["base64", "base64"], ["base64", "gzip"]])
        XCTAssertEqual(found[3].data, inner)
        XCTAssertEqual(found[1].data, png)
    }
    private static let gzipped = "H4sIAAAAAAAC/6tWKi1OLVKyUqpMdMjMydTLSy1R0lEqSa0oAYoV5+emKuTmF6Uq5KcpZJYo1QIAFZL7nS4AAAA="
}
