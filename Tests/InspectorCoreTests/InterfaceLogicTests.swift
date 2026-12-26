import XCTest
@testable import InspectorCore

final class PresentationTests: XCTestCase {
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

    func testProtobufAndHex() throws {
        // { 1: 150, 2: "testing" }
        let message = Data([0x08, 0x96, 0x01, 0x12, 0x07] + Array("testing".utf8))
        let text = try XCTUnwrap(Protobuf.describe(message))
        XCTAssertTrue(text.contains("150") && text.contains("testing"), text)
        XCTAssertNil(Protobuf.describe(message.dropLast(3)), "a cut message is not a message")
        XCTAssertNil(Protobuf.describe(Data([0xFF, 0xFF, 0xFF])))
        let framed = Data([0, 0, 0, 0, UInt8(message.count)]) + message
        XCTAssertTrue(try XCTUnwrap(Protobuf.describeGRPC(framed)).contains("testing"))
        let hex = HexDump.text(Data("0123456789abcdefXYZ".utf8))
        XCTAssertEqual(hex.split(separator: "\n").count, 2)
        XCTAssertTrue(hex.contains("30 31") && hex.contains("XYZ"), hex)
        XCTAssertEqual(HexDump.text(Data("slice".utf8).dropFirst(2)), HexDump.text(Data("ice".utf8)))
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
