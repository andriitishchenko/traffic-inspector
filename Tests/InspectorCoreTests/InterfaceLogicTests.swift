import XCTest
@testable import InspectorCore

final class PresentationTests: XCTestCase {
    func testARuleOnABodyInAnotherCharset() {
        func run(_ action: RuleAction, _ type: String, _ body: Data) -> (String?, Data) {
            guard case .forward(let r) = RuleEngine.apply([action], to: EditableResponse(status: 200, headers: [Header("Content-Type", type)], body: body)).0 else { return (nil, Data()) }
            return (r.headers.first("Content-Type"), r.body)
        }
        let latin = "text/html; Charset=\"iso-8859-1\"; x=1", old = "née".data(using: .isoLatin1)!
        XCTAssert(run(.replaceInBody(find: "n", with: "ü", regex: false), latin, old) == ("text/html; Charset=utf-8; x=1", Data("üée".utf8)))
        XCTAssert(run(.replaceInBody(find: "é", with: "e", regex: true), latin, old) == (latin, Data("nee".utf8)), "ASCII is the same in both")
        XCTAssert(run(.replaceInBody(find: "x", with: "ü", regex: false), latin, old) == (latin, old), "nothing found, nothing changed")
        XCTAssert(run(.setBody("ü"), latin, old) == ("text/html; Charset=utf-8; x=1", Data("ü".utf8)))
        XCTAssert(run(.setBody("ü"), "text/plain", old) == ("text/plain", Data("ü".utf8)))
        let wide = "{\"a\":1}".data(using: .utf16LittleEndian)!
        XCTAssert(run(.setJSON(path: "a", value: "2"), "application/json; charset=utf-16le", wide) == ("application/json; charset=utf-8", Data("{\"a\":2}".utf8)))
        // UTF-8 under a wrong name, which many programs read as UTF-8 all the same: not encoded twice.
        XCTAssertEqual(run(.replaceInBody(find: "n", with: "m", regex: false), latin, Data("née".utf8)).1, Data("mée".utf8))
        XCTAssertEqual(EditableRequest.asciiHost("bücher.localhost"), "xn--bcher-kva.localhost")
        XCTAssertEqual(EditableRequest.asciiHost("A_b.test"), "A_b.test")
    }

    func testGroupsByDomainWithPathsAndCountsFailures() {
        var bad = makeExchange(target: "/v2/x")
        bad.status = 500
        let list = [makeExchange(), makeExchange(), bad, makeExchange(host: "cdn.test", target: "/a.js")]
        let groups = TrafficGroup.build(list, by: .domain)
        XCTAssertEqual(groups.map(\.count).reduce(0, +), 4)
        let api = groups.first { $0.title.contains("example.com") }!
        XCTAssertEqual(api.count, 3)
        XCTAssertEqual(api.failures, 1)
        XCTAssertEqual(api.children?.map(\.count).reduce(0, +), 3)
        for grouping in Grouping.allCases {
            for g in TrafficGroup.build(list, by: grouping) {
                XCTAssertEqual(list.filter { TrafficGroup.belongs($0, to: g.id, by: grouping) }.count, g.count, "\(grouping) \(g.id)")
                for c in g.children ?? [] { XCTAssertEqual(list.filter { TrafficGroup.belongs($0, to: c.id, by: grouping) }.count, c.count, "\(grouping) \(c.id)") }
            }
        }
    }

    func testDiff() {
        let lines = TextDiff.lines("a\nb\nc", "a\nx\nc\nd")
        XCTAssertEqual(lines.filter { $0.kind == .same }.map(\.text), ["a", "c"])
        XCTAssertEqual(lines.filter { $0.kind == .removed }.map(\.text), ["b"])
        XCTAssertEqual(lines.filter { $0.kind == .added }.map(\.text), ["x", "d"])
        XCTAssertEqual(Set(lines.map(\.id)).count, lines.count)
    }

    /// A difference far down in long texts was not shown, without a word.
    func testADifferenceFarDownIsFound() {
        let long = (0..<8000).map { "line \($0)" }
        var other = long
        other[7000] = "changed"
        let lines = TextDiff.lines(long.joined(separator: "\n"), other.joined(separator: "\n"))
        XCTAssertEqual(lines.filter { $0.kind == .removed }.map(\.text), ["line 7000"])
        XCTAssertEqual(lines.filter { $0.kind == .added }.map(\.text), ["changed"])
        XCTAssertEqual(lines.filter { $0.kind == .cut }.map(\.text), ["2000 equal lines"])
        XCTAssertEqual(Set(lines.map(\.id)).count, lines.count)
        let cut = TextDiff.lines("a\nb\nc\nd\nz", "1\n2\n3\nz", limit: 2)
        XCTAssertEqual(cut.map(\.kind), [.removed, .removed, .added, .added, .cut, .same])
        XCTAssertEqual(cut[4].text, "2 more lines, which were not compared")
        XCTAssertEqual(TextDiff.lines("a\na", "a").map(\.kind), [.same, .removed])
        XCTAssertEqual(TextDiff.lines("", "").map(\.kind), [.same])
    }

    func testTheNameOfABadNetworkIsWhatIsInForce() {
        var c = NetworkConditions.presets[0]
        (c.enabled, c.scope) = (true, FilterQuery.parse("host:a.test"))
        XCTAssertEqual(c.label, "3G")
        c.latencyMS = 1
        XCTAssertEqual(c.label, "Custom")
        var own = NetworkConditions()
        (own.enabled, own.latencyMS) = (true, 5)
        XCTAssertEqual(own.label, "Custom", "not Off")
    }

    /// Typed, or from an imported profile: whatever they are, they must not end the program.
    func testNumbersWithoutMeasure() {
        let r = EditableRequest(method: "GET", scheme: "http", host: "a.test", port: 80, target: "/", headers: [], body: Data())
        XCTAssertEqual(RuleEngine.apply([.delay(milliseconds: .max), .delay(milliseconds: .max)], to: r).delay, 3_600_000)
        XCTAssertEqual(RuleEngine.apply([.delay(milliseconds: .min), .delay(milliseconds: 5), .delay(milliseconds: 6)], to: r).delay, 11)
        XCTAssertEqual(RuleEngine.apply([.delay(milliseconds: .max), .delay(milliseconds: .max)], to: EditableResponse(status: 200)).delay, 3_600_000)
        var s = StorageSettings()
        XCTAssertEqual(s.maxBody, 64 << 20)
        for (mb, bytes) in [(Int.max, 1024 << 20), (0, 1 << 20), (-5, 1 << 20)] { s.maxBodyMB = mb; XCTAssertEqual(s.maxBody, bytes) }
    }

    /// Rules are in force while a status is still being typed in.
    func testTheFirstDigitsOfAStatusDoNothing() {
        let r = EditableRequest(method: "GET", scheme: "http", host: "a.test", port: 80, target: "/", headers: [], body: Data())
        for (status, isWhole) in [(4, false), (40, false), (404, true), (4040, false), (-1, false)] {
            var answered = false
            if case .respond = RuleEngine.apply([.respond(status: status, contentType: "text/plain", body: "x")], to: r).0 { answered = true }
            XCTAssertEqual(answered, isWhole, "\(status)")
            guard case .forward(let made) = RuleEngine.apply([.setStatus(status)], to: EditableResponse(status: 200)).0 else { return XCTFail() }
            XCTAssertEqual(made.status, isWhole ? status : 200)
        }
    }

    func testANewReversePortIsNotOneOfThoseThere() {
        var i = IngressSettings()
        XCTAssertEqual(i.freeReversePort, 9000)
        i.proxyPort = 9000
        i.reversePorts = [ReversePort(localPort: 9001, host: "a.test", port: 443)]
        XCTAssertEqual(i.freeReversePort, 9002)
    }

    func testProtobufAndHex() throws {
        // { 1: 150, 2: "testing" }
        let message = Data([0x08, 0x96, 0x01, 0x12, 0x07] + Array("testing".utf8))
        let text = try XCTUnwrap(Protobuf.describe(message))
        XCTAssertTrue(text.contains("150") && text.contains("testing"), text)
        XCTAssertNil(Protobuf.describe(message.dropLast(3)), "a cut message is not a message")
        XCTAssertNil(Protobuf.describe(Data([0xFF, 0xFF, 0xFF])))
        // { 2: { 1: "550e…" } }: the length of the inner text is a printable character.
        let id = "550e8400-e29b-41d4-a716-446655440000"
        XCTAssertEqual(Protobuf.describe(Data([0x12, 38, 0x0A, 36]) + Data(id.utf8)), "2 {\n  1: \"\(id)\"\n}")
        XCTAssertEqual(Protobuf.describe(Data([0x12, 4]) + Data("\nabc".utf8)), "2: \"\nabc\"")
        let framed = Data([0, 0, 0, 0, UInt8(message.count)]) + message
        XCTAssertTrue(try XCTUnwrap(Protobuf.describeGRPC(framed)).contains("testing"))
        let cut = try XCTUnwrap(Protobuf.describeGRPC(framed + framed.dropLast()))
        XCTAssertTrue(cut.contains("testing") && cut.contains("message 2 is cut"), cut)
        XCTAssertNil(Protobuf.describeGRPC(framed.dropLast()))
        let hex = HexDump.text(Data("0123456789abcdefXYZ".utf8))
        XCTAssertEqual(hex.split(separator: "\n").count, 2)
        XCTAssertTrue(hex.contains("30 31") && hex.contains("XYZ"), hex)
        XCTAssertEqual(HexDump.text(Data("slice".utf8).dropFirst(2)), HexDump.text(Data("ice".utf8)))
    }
}

/// Stands in for `networksetup`, with its state in a folder. The setting of this Mac stays as it is.
final class FakeNetworkSetup {
    let home = FileManager.default.temporaryDirectory.appendingPathComponent("proxy-\(UUID().uuidString)")
    private let old = ProcessInfo.processInfo.environment["INSPECTOR_HOME"], oldTool = SystemProxy.tool.value
    init(services: [String]) throws {
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        try write("services", services.joined(separator: "\n") + "\n")
        try write("tool", #"""
        #!/bin/sh
        H=$(dirname "$0")
        if [ "$1" = -listallnetworkservices ]; then echo "An asterisk (*) denotes that a network service is disabled."; exec cat "$H/services"; fi
        grep -qxF -e "$2" -e "*$2" "$H/services" || { echo "$2 is not a recognized network service."; exit 4; }
        k=${1#-?et}; f="$H/$2.${k%state}"
        [ $k = autoproxystate ] && f="$H/$2.autoproxyurl"
        [ $k = proxyautodiscovery ] && { [ -f "$f" ] || printf 'Auto Proxy Discovery: Off\n' > "$f"; }
        [ -f "$f" ] || printf 'Enabled: No\nServer: \nPort: 0\n' > "$f"
        case "$1" in
        -get*) cat "$f";;
        *) if [ -f "$H/broken" ]; then echo broken; exit 1; fi
           case "$1" in
           -setproxyautodiscovery) v=Off; [ "$3" = on ] && v=On; echo "Auto Proxy Discovery: $v" > "$f";;
           -setautoproxystate) v=No; [ "$3" = on ] && v=Yes; u=$(sed -n 1p "$f"); printf '%s\nEnabled: %s\n' "$u" $v > "$f";;
           *state) v=No; [ "$3" = on ] && v=Yes; r=$(sed 1d "$f"); printf 'Enabled: %s\n%s\n' $v "$r" > "$f";;
           *) printf 'Enabled: Yes\nServer: %s\nPort: %s\n' "$3" "$4" > "$f";;
           esac;;
        esac
        """#)
        chmod(home.appendingPathComponent("tool").path, 0o700)
        SystemProxy.tool.value = home.appendingPathComponent("tool").path
        setenv("INSPECTOR_HOME", home.path, 1)
    }
    func write(_ name: String, _ text: String) throws { try Data(text.utf8).write(to: home.appendingPathComponent(name)) }
    func set(_ service: String, _ kind: String, port: Int) throws { try write("\(service).\(kind)", "Enabled: Yes\nServer: 127.0.0.1\nPort: \(port)\n") }
    /// Ports of the proxies that are on, by service.
    func on() throws -> [String: [Int]] {
        Dictionary(uniqueKeysWithValues: try SystemProxy.read().map { ($0.name, [$0.web, $0.secure, $0.socks!].filter(\.enabled).map(\.port)) }).filter { !$0.value.isEmpty }
    }
    func end() {
        SystemProxy.tool.value = oldTool
        if let old { setenv("INSPECTOR_HOME", old, 1) } else { unsetenv("INSPECTOR_HOME") }
        try? FileManager.default.removeItem(at: home)
    }
}

final class SystemSettingsTests: XCTestCase {
    func testReadsNetworksetup() {
        let s = SystemProxy.parse("Enabled: Yes\nServer: proxy.corp.test\nPort: 3128\nAuthenticated Proxy Enabled: 0\n")
        XCTAssertEqual(s, SystemProxy.Setting(enabled: true, server: "proxy.corp.test", port: 3128))
        XCTAssertEqual(SystemProxy.parse("Enabled: No\nServer: \nPort: 0\n"), SystemProxy.Setting())
        XCTAssertEqual(SystemProxy.services("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Old\nUSB 10/100 LAN\n"), ["Wi-Fi", "USB 10/100 LAN"])
    }

    func testPuttingBackAProxyThatWasOffLeavesItOff() throws {
        let old = SystemProxy.Setting(enabled: false, server: "old.test", port: 80)
        let c = SystemProxy.commands("Wi-Fi", web: old, secure: SystemProxy.Setting())
        XCTAssertEqual(c, [["-setwebproxy", "Wi-Fi", "old.test", "80"], ["-setwebproxystate", "Wi-Fi", "off"], ["-setsecurewebproxy", "Wi-Fi", "", "0"], ["-setsecurewebproxystate", "Wi-Fi", "off"]])
        // Our address left behind is forgotten; the user's own local proxy, or one that is on, is not.
        func local(_ port: Int, _ on: Bool) -> SystemProxy.Setting { SystemProxy.Setting(enabled: on, server: "127.0.0.1", port: port) }
        let cleaned = SystemProxy.Service(name: "Wi-Fi", web: local(8899, false), secure: local(8888, false), socks: local(8899, true)).without(port: 8899)
        XCTAssertEqual([cleaned.web, cleaned.secure, cleaned.socks], [SystemProxy.Setting(), local(8888, false), local(8899, true)])
        // A file saved by a version that did not know SOCKS must not switch it off.
        let service = try JSONDecoder().decode(SystemProxy.Service.self, from: Data(#"{"name":"Wi-Fi","web":{"enabled":false,"server":"","port":0},"secure":{"enabled":false,"server":"","port":0}}"#.utf8))
        XCTAssertNil(service.socks)
        let ours = SystemProxy.Setting(enabled: true, server: "127.0.0.1", port: 8899)
        XCTAssertEqual(SystemProxy.commands("Wi-Fi", web: ours, secure: ours, socks: ours).suffix(2),
                       [["-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "8899"], ["-setsocksfirewallproxystate", "Wi-Fi", "on"]])
    }

    func testTheProxySettingIsPutBack() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi", "LAN", "*Old"])
        defer { mac.end() }
        try mac.set("LAN", "webproxy", port: 3128)
        let before = try SystemProxy.read()
        try SystemProxy.turnOn(port: 8899)
        XCTAssertEqual(try mac.on(), ["Wi-Fi": [8899, 8899, 8899], "LAN": [8899, 8899, 8899]])
        try SystemProxy.turnOn(port: 8900)
        try SystemProxy.restoreOwn()
        XCTAssertEqual(try SystemProxy.read(), before)
        XCTAssertFalse(SystemProxy.isOn)
    }

    /// Apps ask a script (PAC) first, and one that answers "direct" leads them past us.
    func testAutomaticProxySettingsAreOffWhileCapturing() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi", "LAN"])
        defer { mac.end() }
        try mac.write("Wi-Fi.autoproxyurl", "URL: http://pac.test/proxy.pac\nEnabled: Yes\n")
        try mac.write("LAN.proxyautodiscovery", "Auto Proxy Discovery: On\n")
        let before = try SystemProxy.read()
        XCTAssertEqual(before.map(\.automatic), [.init(script: true), .init(discovery: true)])
        try SystemProxy.turnOn(port: 8899)
        XCTAssertEqual(try SystemProxy.read().map(\.automatic), [.init(), .init()])
        try SystemProxy.turnOn(port: 8900)
        // Something stops it from coming back: that is said, and what was there is not forgotten.
        try mac.write("broken", "")
        XCTAssertThrowsError(try SystemProxy.restoreOwn())
        XCTAssertTrue(SystemProxy.isOn)
        try FileManager.default.removeItem(at: mac.home.appendingPathComponent("broken"))
        try SystemProxy.restoreOwn()
        XCTAssertEqual(try SystemProxy.read(), before)
        XCTAssertTrue(try String(contentsOf: mac.home.appendingPathComponent("Wi-Fi.autoproxyurl"), encoding: .utf8).contains("pac.test"), "its address too")
    }

    func testAProxyThatLostItsPasswordIsReported() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi", "LAN"])
        defer { mac.end() }
        let old = "Enabled: Yes\nServer: proxy.test\nPort: 3128\nAuthenticated Proxy Enabled: 1\n"
        XCTAssertEqual(SystemProxy.parse(old).authenticated, true)
        try mac.write("LAN.webproxy", old)
        try SystemProxy.turnOn(port: 8899)
        XCTAssertThrowsError(try SystemProxy.restoreOwn()) { XCTAssertTrue($0.localizedDescription.contains("“LAN”") && !$0.localizedDescription.contains("Wi-Fi"), "\($0)") }
        XCTAssertFalse(SystemProxy.isOn, "all the rest is back")
        XCTAssertEqual(try mac.on(), ["LAN": [3128]])
        XCTAssertNoThrow(try SystemProxy.restoreOwn(), "said once")
    }

    /// The user's own local proxy must not hide that ours stayed on.
    func testAProxyThatStayedOnIsNoticedBesideAnotherLocalOne() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi"])
        defer { mac.end() }
        try mac.set("Wi-Fi", "webproxy", port: 7890)
        try SystemProxy.turnOn(port: 8899)
        try mac.write("broken", "")
        XCTAssertThrowsError(try SystemProxy.restoreOwn())
        XCTAssertTrue(SystemProxy.isOn, "the old setting is still needed")
        try FileManager.default.removeItem(at: mac.home.appendingPathComponent("broken"))
        try SystemProxy.restoreOwn()
        XCTAssertEqual(try mac.on(), ["Wi-Fi": [7890]])
    }

    func testAServiceThatCameMeanwhileMayHaveAProxyOfItsOwn() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi"])
        defer { mac.end() }
        try SystemProxy.turnOn(port: 8899)
        try mac.write("services", "Wi-Fi\nVPN\n")
        try mac.set("VPN", "webproxy", port: 7890)
        XCTAssertNoThrow(try SystemProxy.restoreOwn())
        XCTAssertFalse(SystemProxy.isOn)
        XCTAssertEqual(try mac.on(), ["VPN": [7890]])
        // One that has our address was renamed.
        try SystemProxy.turnOn(port: 8899)
        try mac.write("services", "Home\n")
        try mac.set("Home", "webproxy", port: 8899)
        XCTAssertThrowsError(try SystemProxy.restoreOwn())
    }

    func testANewPortReachesTheOtherServicesWhenOneIsGone() throws {
        let mac = try FakeNetworkSetup(services: ["USB", "Wi-Fi"])
        defer { mac.end() }
        try SystemProxy.turnOn(port: 8899)
        try mac.write("services", "Wi-Fi\n")
        XCTAssertNoThrow(try SystemProxy.turnOn(port: 8900))
        XCTAssertEqual(try mac.on(), ["Wi-Fi": [8900, 8900, 8900]])
        try SystemProxy.restoreOwn()
        XCTAssertEqual(try mac.on(), [:])
    }

    /// After a restart of the Mac the number of the crashed program belongs to another one.
    func testAnotherProgramWithTheOwnersNumberIsNotTheOwner() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi"])
        defer { mac.end() }
        try mac.write("system-proxy-before.json", "[]")
        let owner = mac.home.appendingPathComponent("system-proxy-owner")
        try mac.write("system-proxy-owner", "1")
        XCTAssertFalse(SystemProxy.isLeftBehind)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_000_000_000)], ofItemAtPath: owner.path)
        XCTAssertTrue(SystemProxy.isLeftBehind)
    }

    /// Killed, but its parent has not asked how it ended: such a program still has its number.
    func testTheGuardDoesNotWaitForTheParentOfACrashedProgram() throws {
        let mac = try FakeNetworkSetup(services: ["Wi-Fi"])
        defer { mac.end() }
        var pid: pid_t = 0
        let arguments: [UnsafeMutablePointer<CChar>?] = [strdup("/usr/bin/true"), nil]
        defer { arguments.forEach { free($0) } }
        XCTAssertEqual(posix_spawn(&pid, "/usr/bin/true", nil, nil, arguments, nil), 0)
        defer { var status: Int32 = 0; waitpid(pid, &status, 0) }
        try mac.write("system-proxy-before.json", "[]")
        try mac.write("system-proxy-owner", String(pid))
        let done = expectation(description: "put back")
        DispatchQueue.global().async { [pid] in try? SystemProxy.guardProcess(pid) { _ in done.fulfill() } }
        wait(for: [done], timeout: 3)
        XCTAssertTrue(SystemProxy.isLeftBehind)
    }

    /// Tools must not read what is meant for us, such as the messages of an MCP client.
    func testAToolDoesNotGetOurInput() throws {
        let ours = Pipe(), saved = dup(0)
        defer { dup2(saved, 0); close(saved) }
        dup2(ours.fileHandleForReading.fileDescriptor, 0)
        try ours.fileHandleForWriting.write(contentsOf: Data("message".utf8))
        try ours.fileHandleForWriting.close()
        XCTAssertEqual(try Shell.run("/bin/cat", []), "")
    }

    /// The scripts themselves, with stand-ins for the programs that change the kernel.
    func testKernelLossIsNotSaidToBeOnWhenItIsNot() throws {
        let mac = try FakeNetworkSetup(services: [])
        defer { mac.end() }
        for name in ["pfctl", "dnctl"] {
            try mac.write(name, "#!/bin/sh\necho \"\(name) $*\" >> '\(mac.home.path)/log'\n[ \"$1\" != -E ] || cat '\(mac.home.path)/answer'\nexit 0\n")
            chmod(mac.home.appendingPathComponent(name).path, 0o700)
        }
        func run(_ script: String) throws {
            let safe = script.replacingOccurrences(of: "/sbin/pfctl", with: mac.home.path + "/pfctl").replacingOccurrences(of: "/usr/sbin/dnctl", with: mac.home.path + "/dnctl")
                .replacingOccurrences(of: "/var/run/", with: mac.home.path + "/")
            XCTAssertFalse(safe.contains("/sbin/") || safe.contains("/var/run/"))
            try Shell.run("/bin/sh", ["-c", safe])
        }
        let token = mac.home.appendingPathComponent("traffic-inspector-pf.token"), on = KernelLoss.onScript(lossPercent: 5, latencyMS: 0, kbps: 0, ports: [])
        try mac.write("answer", "pf enabled\nToken : 123\n")
        try run(on)
        XCTAssertEqual(try String(contentsOf: token, encoding: .utf8), "123\n")
        try run(KernelLoss.offScript)
        XCTAssertTrue(try String(contentsOf: mac.home.appendingPathComponent("log"), encoding: .utf8).contains("pfctl -X 123"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: token.path))
        try mac.write("answer", "no\n")
        XCTAssertThrowsError(try run(on))
        XCTAssertFalse(FileManager.default.fileExists(atPath: token.path))
        try mac.write(token.lastPathComponent, "")
        try run(KernelLoss.offScript)
        XCTAssertFalse(FileManager.default.fileExists(atPath: token.path))
    }

    func testKernelLossScript() {
        let s = KernelLoss.onScript(lossPercent: 12.5, latencyMS: 100, kbps: 512, ports: [80, 443, 99999])
        XCTAssertTrue(s.contains("pipe 8899 config plr 0.1250 delay 100 bw 512Kbit/s"), s)
        XCTAssertTrue(s.contains("to any port { 80, 443 } pipe 8899"), s)
        for way in ["out", "in"] { XCTAssertTrue(s.contains("dummynet \(way) quick proto"), s) }
        XCTAssertTrue(s.contains("from any port { 80, 443 } to any pipe 8899"), s)
        XCTAssertFalse(KernelLoss.onScript(lossPercent: 500, latencyMS: 0, kbps: 0, ports: []).contains("port {"))
        XCTAssertTrue(KernelLoss.onScript(lossPercent: 500, latencyMS: 0, kbps: 0, ports: []).contains("plr 1.0000\n"))
        for script in [s, KernelLoss.offScript] { XCTAssertNoThrow(try Shell.run("/bin/sh", ["-n", "-c", script])) }
    }

    func testAnOutdatedExtensionIsUpdated() {
        XCTAssertTrue(ExtensionUpdate.isDue(bundled: "1.2", enabled: ["1.1"]))
        XCTAssertTrue(ExtensionUpdate.isDue(bundled: "1.1", enabled: ["1.2"])) // the numbers have no order
        XCTAssertFalse(ExtensionUpdate.isDue(bundled: "1.2", enabled: ["1.2"]))
        XCTAssertFalse(ExtensionUpdate.isDue(bundled: "1.2", enabled: ["1.1", "1.2"]))
        XCTAssertFalse(ExtensionUpdate.isDue(bundled: "1.2", enabled: [])) // installing is up to the user
        XCTAssertFalse(ExtensionUpdate.isDue(bundled: nil, enabled: ["1.1"]))
    }

    func testRemovingAnOlderExtensionReplacesItFirst() {
        var r = ExtensionRemoval()
        XCTAssertEqual(r.succeeded(), .none)
        XCTAssertEqual(r.failed(notFound: true), .none) // not removing: an installation failed
        XCTAssertEqual(r.begin(), .remove)
        XCTAssertEqual(r.succeeded(), .none)
        XCTAssertEqual(r.begin(), .remove)
        XCTAssertEqual(r.failed(notFound: true), .replace)
        XCTAssertEqual(r.succeeded(), .remove)
        XCTAssertEqual(r.failed(notFound: true), .none) // once
        XCTAssertEqual(r.begin(), .remove)
        XCTAssertEqual(r.failed(notFound: false), .none) // the user said no
        XCTAssertEqual(r.succeeded(), .none)
    }

    func testShellReportsFailures() {
        XCTAssertThrowsError(try Shell.run("/bin/sh", ["-c", "echo why >&2; exit 3"])) { XCTAssertEqual($0.localizedDescription, "why") }
        XCTAssertEqual(try Shell.run("/bin/cat", [], input: Data("in".utf8)), "in")
    }
}

final class ExtensionRouteTests: XCTestCase {
    private func settings(_ change: (inout CaptureScope) -> Void) -> ExtensionSettings {
        var scope = CaptureScope()
        change(&scope)
        return ExtensionSettings(port: 8899, token: "t", ownPID: 7, scope: scope, blockQUIC: true)
    }
    private func source(_ name: String, _ bundle: String, pid: Int32 = 100) -> TrafficSource { TrafficSource(name: name, bundleID: bundle, pid: pid) }

    /// Without the server right the sandbox keeps the answers from an unconnected socket, and apps whose UDP is recorded lose DNS and calls.
    func testTheExtensionMayReceiveDatagrams() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Extension/InspectorExtension.entitlements")
        let rights = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: file), format: nil) as? [String: Any])
        for right in ["client", "server"] { XCTAssertEqual(rights["com.apple.security.network.\(right)"] as? Bool, true, right) }
    }

    func testOnlyChosenAppsAreTouched() {
        let s = settings { $0.mode = .selected; $0.apps = [AppRule(name: "Mail", bundleID: "com.apple.mail")] }
        XCTAssertEqual(s.route(source: source("Mail", "com.apple.mail"), host: "imap.test", port: 993), .engine)
        XCTAssertEqual(s.route(source: source("Notes", "com.apple.Notes"), host: "imap.test", port: 993), .direct)
        XCTAssertEqual(s.route(source: source("Notes", "com.apple.Notes"), host: "17.0.0.1", port: 443), .direct)
    }

    func testOurselvesAndThisMacAlwaysGoDirect() {
        let s = settings { $0.mode = .all }
        XCTAssertEqual(s.route(source: source("Inspector", "x", pid: 7), host: "a.test", port: 443), .direct)
        for host in ["localhost", "127.0.0.1", "::1"] { XCTAssertEqual(s.route(source: source("App", "y"), host: host, port: 443), .direct) }
        XCTAssertEqual(s.route(source: source("App", "y"), host: "a.test", port: 443), .engine)
    }

    /// Another transparent proxy opens our own connections again: taking them back would never end, so the user can leave it out.
    func testAnExcludedProxyIsLeftAlone() {
        let s = settings { $0.mode = .allExcept; $0.apps = [AppRule(name: "Proxy", bundleID: "com.example.proxy")] }
        XCTAssertEqual(s.route(source: source("Proxy", "com.example.proxy"), host: "imap.test", port: 993), .direct)
        XCTAssertEqual(s.route(source: source("Mail", "com.apple.mail"), host: "imap.test", port: 993), .engine)
    }

    func testAnAddressIsPassedOnWhenTheNameDecides() {
        let s = settings { $0.mode = .all; $0.includeHosts = ["example.com"] }
        XCTAssertEqual(s.route(source: source("App", "y"), host: "api.example.com", port: 443), .engine)
        XCTAssertEqual(s.route(source: source("App", "y"), host: "other.test", port: 443), .direct)
        XCTAssertEqual(s.route(source: source("App", "y"), host: "93.184.216.34", port: 443), .engine)
        XCTAssertEqual(s.route(source: source("App", "y"), host: "2606:2800::1", port: 443), .engine)
    }

    func testSettingsSurviveTheTrip() throws {
        let s = settings { $0.excludeHosts = ["bank.test"]; $0.ports = [443] }
        XCTAssertEqual(try JSONDecoder().decode(ExtensionSettings.self, from: JSONEncoder().encode(s)), s)
    }
}

final class CompatibilityTests: XCTestCase {
    func testAProfileFromBeforeANewSettingStillLoads() throws {
        var p = Profile(name: "Old")
        p.scope.mode = .allExcept
        p.scope.apps = [AppRule(name: "Mail", bundleID: "com.apple.mail")]
        p.conditions.lossPercent = 12.5
        p.conditions.scope = .any([.condition(FilterCondition(.host, .equals, "a.test"))])
        p.ingress.proxyPort = 9000
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: ProfileStore.encode(p)) as? [String: Any])
        for (group, field) in [("scope", "devices"), ("tls", "blockQUIC"), ("ingress", "wireGuardPort"), ("storage", "maxBodyMB"), ("conditions", "dnsFailure")] {
            var g = try XCTUnwrap(json[group] as? [String: Any])
            XCTAssertNotNil(g.removeValue(forKey: field), field)
            json[group] = g
        }
        json["rules"] = nil
        XCTAssertEqual(try ProfileStore.decode(JSONSerialization.data(withJSONObject: json)), p)
    }

    func testAnUnknownValueIsAnErrorAndNotADefault() throws {
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: ProfileStore.encode(Profile(name: "New"))) as? [String: Any])
        json["scope"] = ["mode": "everythingAndMore"]
        XCTAssertThrowsError(try ProfileStore.decode(JSONSerialization.data(withJSONObject: json)))
    }

    func testOnlyServicesBelongToAnotherApp() {
        XCTAssertNil(ProcessLookup.owner(of: getpid(), path: "/usr/bin/curl"), "a program in a terminal is not the terminal")
        // Whatever browser views happen to be open now.
        for pid in (try? Shell.run("/usr/bin/pgrep", ["-f", "com.apple.WebKit.Networking$"]))?.split(separator: "\n").compactMap({ pid_t($0) }) ?? [] {
            let s = ProcessLookup.source(pid: pid)
            if ProcessLookup.owner(of: pid, path: s.path ?? "") != nil { XCTAssertNotNil(s.bundleID); XCTAssertNotEqual(s.name, "com.apple.WebKit.Networking") }
        }
        XCTAssertEqual(ProcessLookup.outermostApp("/Applications/A.app/Contents/Frameworks/B.app/Contents/MacOS/B"), "/Applications/A.app")
    }
}

final class ArchiveFilterTests: XCTestCase {
    func testFileNamesInsideAnArchiveAreFound() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("inspector-tests-\(UUID())")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("x".utf8).write(to: folder.appendingPathComponent("salaries.csv"))
        try Shell.run("/usr/bin/zip", ["-qj", folder.path + "/a.zip", folder.path + "/salaries.csv"])
        let zip = try Data(contentsOf: folder.appendingPathComponent("a.zip"))
        var e = makeExchange(target: "/upload/a.zip")
        e.request.headers = [Header("Content-Type", "application/zip")]
        e.files = FileInspector.files(in: e, side: .request, body: zip).map(\.info)
        let subject = FilterSubject(e) { $0 == .request ? zip : Data() }
        XCTAssertTrue(FilterEvaluator.matches(FilterQuery.parse("file:salaries"), subject))
        XCTAssertFalse(FilterEvaluator.matches(FilterQuery.parse("file:budget"), subject))
    }
}

final class AppUpdateTests: XCTestCase {
    private func answer(tag: String = "v1.2.0", name: String = "TrafficInspector-1.2.0.pkg", digest: String? = "sha256:AB12", scheme: String = "https") -> Data {
        let asset: [String: Any] = ["name": name, "digest": digest as Any? ?? NSNull(), "browser_download_url": "\(scheme)://example.com/\(name)"]
        return try! JSONSerialization.data(withJSONObject: ["tag_name": tag, "assets": [["name": "notes.txt", "digest": NSNull(), "browser_download_url": "https://example.com/n"], asset]])
    }

    func testReadsTheReleaseOfGitHub() throws {
        let r = try AppRelease(github: answer())
        XCTAssertEqual(r.version, "1.2.0")
        XCTAssertEqual(r.installer.absoluteString, "https://example.com/TrafficInspector-1.2.0.pkg")
        XCTAssertEqual(r.sha256, "ab12")
        XCTAssertThrowsError(try AppRelease(github: answer(digest: nil)))
        XCTAssertThrowsError(try AppRelease(github: answer(name: "Other.pkg")))
        XCTAssertThrowsError(try AppRelease(github: answer(scheme: "http")))
        XCTAssertThrowsError(try AppRelease(github: answer(tag: "v../x", name: "TrafficInspector-../x.pkg")))
        XCTAssertThrowsError(try AppRelease(github: Data("{}".utf8)))
    }

    func testComparesVersionsAsNumbers() throws {
        let r = try AppRelease(github: answer(tag: "v1.10.0", name: "TrafficInspector-1.10.0.pkg"))
        for old in ["1.9.9", "1.2", "0.99.0"] { XCTAssertTrue(r.isNewer(than: old), old) }
        for other in ["1.10.0", "1.10", "1.10.1", "2.0", "", "x"] { XCTAssertFalse(r.isNewer(than: other), other) }
    }

    func testAcceptsOnlyTheSignatureOfTheSameTeam() {
        func report(_ status: String = "signed by a developer certificate issued by Apple for distribution", _ signer: String = "Developer ID Installer: Some One (TEAM123456)") -> String {
            "Package \"a.pkg\":\n   Status: \(status)\n   Certificate Chain:\n    1. \(signer)\n       Expires: 2030-01-01\n    2. Developer ID Certification Authority\n"
        }
        XCTAssertTrue(AppRelease.isSigned(report(), by: "TEAM123456"))
        XCTAssertFalse(AppRelease.isSigned(report(), by: "OTHER12345"))
        XCTAssertFalse(AppRelease.isSigned(report(), by: ""))
        XCTAssertFalse(AppRelease.isSigned(report("signed by untrusted certificate"), by: "TEAM123456"))
        XCTAssertFalse(AppRelease.isSigned(report("no signature"), by: "TEAM123456"))
        XCTAssertFalse(AppRelease.isSigned(report("signed by a developer certificate issued by Apple for distribution", "Apple Development: Some One (TEAM123456)"), by: "TEAM123456"))
    }

    func testRefusesAFileThatIsDamagedOrUnsigned() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".pkg")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("abc".utf8).write(to: file)
        XCTAssertThrowsError(try AppRelease(github: answer()).check(file, team: "TEAM123456")) { XCTAssertTrue($0.localizedDescription.contains("checksum")) }
        let right = try AppRelease(github: answer(digest: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
        XCTAssertThrowsError(try right.check(file, team: "TEAM123456")) { XCTAssertTrue($0.localizedDescription.contains("not signed")) }
    }
}
