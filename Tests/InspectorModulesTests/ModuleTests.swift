import Darwin
import InspectorCore
@testable import InspectorModules
import XCTest

@MainActor
final class ModuleTests: XCTestCase {
    private func little(_ n: Int, _ size: Int) -> Data { Data((0..<size).map { UInt8(n >> ($0 * 8) & 0xFF) }) }
    private func big(_ n: Int, _ size: Int) -> Data { Data(little(n, size).reversed()) }

    // MARK: Records

    func testLogKeepsOneRecordPerKeyAndDropsTheOldest() {
        let log = RecordLog(capacity: 10)
        log.add([ModuleRecord(kind: "network", source: "a", title: "old", key: "a"), ModuleRecord(kind: "network", source: "b", title: "b", key: "b")])
        log.add([ModuleRecord(kind: "network", source: "a", title: "new", key: "a")])
        XCTAssertEqual(log.records.map(\.title), ["new", "b"])
        XCTAssertEqual(log.records.map(\.id), [1, 2])
        log.add((0..<9).map { ModuleRecord(kind: "data", source: "", title: "\($0)") })
        XCTAssertEqual(log.records.count, 9)
        XCTAssertEqual(log.dropped, 2)
        // Its record is gone, so it comes as a new one.
        log.add([ModuleRecord(kind: "network", source: "a", title: "again", key: "a")])
        XCTAssertEqual(log.records.last?.title, "again")
    }

    func testFilter() {
        let r = ModuleRecord(kind: "network", source: "aa:bb", title: "Home Net", fields: [Header("signal", "-55"), Header("band", "5")])
        for q in ["", "home", "kind:network signal:>-60", "source:aa:bb", "-kind:beacon", "\"home net\"", "band:*"] { XCTAssertTrue(RecordFilter(q).matches(r), q) }
        for q in ["kind:beacon", "signal:<-60", "-home", "security:*", "home office"] { XCTAssertFalse(RecordFilter(q).matches(r), q) }
    }

    func testWordsWithAColonAreFoundInTheText() {
        let line = ModuleRecord(kind: "data", source: "", title: "I (12) wifi: connected"), network = ModuleRecord(kind: "network", source: "", title: "Home", fields: [Header("security", "WPA2")])
        for q in ["\"wifi: connected\"", "WiFi:", "-security:wep", "-security:*"] { XCTAssertTrue(RecordFilter(q).matches(line), q) }
        for q in ["\"wifi: lost\"", "-wifi:", "security:wpa2"] { XCTAssertFalse(RecordFilter(q).matches(line), q) }
        XCTAssertTrue(RecordFilter("security:wpa2").matches(network))
    }

    func testExportKeepsTheMilliseconds() throws {
        let line = String(decoding: try RecordLog.encode([ModuleRecord(kind: "a", source: "", title: "", at: Date(timeIntervalSince1970: 1000.5))]), as: UTF8.self)
        XCTAssertTrue(line.contains("1970-01-01T00:16:40.500Z"), line)
    }

    func testExportWritesALinePerMatchingRecord() throws {
        let log = RecordLog()
        log.add([ModuleRecord(kind: "a", source: "", title: "1"), ModuleRecord(kind: "b", source: "", title: "2")])
        XCTAssertEqual(try log.export().filter { $0 == 0x0A }.count, 2)
        XCTAssertEqual(try log.export(RecordFilter("kind:b")).filter { $0 == 0x0A }.count, 1)
    }

    // MARK: Serial port

    func testLinesAreCut() {
        var c = LineCutter()
        XCTAssertEqual(c.add(Data("on".utf8)), [])
        XCTAssertEqual(c.add(Data("e\r\ntwo\nth".utf8)), [Data("one\r\n".utf8), Data("two\n".utf8)])
        XCTAssertEqual(c.rest(), Data("th".utf8))
        XCTAssertNil(c.rest())
        XCTAssertEqual(c.add(Data(count: LineCutter.longest + 1)).map(\.count), [LineCutter.longest])
    }

    /// Half a character is no text, and both pieces of the line would show as numbers.
    func testLongLinesAreNotCutInsideACharacter() {
        var c = LineCutter()
        let line = Data(("x" + String(repeating: "я", count: 3000) + "\n").utf8)
        let parts = stride(from: 0, to: line.count, by: 1024).flatMap { c.add(Data(line.dropFirst($0).prefix(1024))) }
        XCTAssertEqual(parts.count, 2)
        XCTAssertEqual(parts.reduce(Data(), +), line)
        XCTAssertTrue(parts.allSatisfy { TextDecoding.string($0) != nil })
    }

    func testSerialPortReadsSendsAndSeesTheEnd() async throws {
        var master: Int32 = -1, slave: Int32 = -1
        var name = [CChar](repeating: 0, count: 128)
        XCTAssertEqual(openpty(&master, &slave, &name, nil, nil), 0)
        let path = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        close(slave)
        let m = SerialModule()
        try m.open(path, speed: 9600, format: "8N1", byLine: true)
        XCTAssertEqual(m.started, ["port": path, "speed": "9600", "format": "8N1", "show": "lines"], "an agent may have opened it: the page shows this, not its own choice")
        XCTAssertEqual(write(master, "hello\nrest", 10), 10)
        try await wait { m.log.records.count == 2 }
        XCTAssertEqual(m.log.records.map(\.title), ["hello", "rest"])
        XCTAssertEqual(m.log.records.map(\.direction), [.incoming, .incoming])
        try await m.send(Data("AT\r".utf8))
        var b = [UInt8](repeating: 0, count: 16)
        XCTAssertEqual(read(master, &b, 16), 3)
        XCTAssertEqual(m.log.records.last?.direction, .outgoing)
        close(master)
        try await wait { !m.isRunning }
        XCTAssertTrue(m.status.contains("disconnected"), m.status)
        do { try await m.send(Data("x".utf8)); XCTFail("sent to a closed port") } catch {}
    }
    /// More than the port takes at once: the rest goes when the device has read, and the module does not stand still meanwhile.
    func testSlowDeviceGetsAll() async throws {
        var master: Int32 = -1, slave: Int32 = -1
        var name = [CChar](repeating: 0, count: 128)
        XCTAssertEqual(openpty(&master, &slave, &name, nil, nil), 0)
        defer { close(master) }
        let path = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self), all = Data((0..<60_000).map { UInt8($0 % 251) })
        close(slave)
        let m = SerialModule()
        try m.open(path, speed: 9600, format: "8N1", byLine: true)
        let sending = Task { try await m.send(all) }
        try await Task.sleep(for: .milliseconds(100))
        do { try await m.send(Data("x".utf8)); XCTFail("mixed into the first") } catch {}
        var got = Data(), b = [UInt8](repeating: 0, count: 4096)
        _ = fcntl(master, F_SETFL, O_NONBLOCK)
        for _ in 0..<2000 where got.count < all.count {
            let n = read(master, &b, b.count)
            if n > 0 { got += b[0..<n] } else { try await Task.sleep(for: .milliseconds(5)) }
        }
        try await sending.value
        XCTAssertEqual(got, all)
        XCTAssertEqual(m.log.records.map(\.data.count), [60_000])
        // Closed while it still sends.
        let cut = Task { try await m.send(all) }
        try await Task.sleep(for: .milliseconds(100))
        m.stop()
        do { try await cut.value; XCTFail("sent all to a closed port") } catch { XCTAssertTrue(error.localizedDescription.contains("closed"), error.localizedDescription) }
    }

    /// The first search ends after the module was stopped and started again: it must not go on beside the second.
    func testWiFiStoppedWhileLookingStaysStopped() async throws {
        let gate = DispatchSemaphore(value: 0), calls = Guarded(0)
        let m = WiFiModule(scan: { let n = calls.withLock { $0 += 1; return $0 }; gate.wait(); return [ModuleRecord(kind: "network", source: "", title: "\(n)")] })
        let first = Task { try await m.start([:]) }
        try await wait { calls.withLock { $0 } == 1 }
        m.stop()
        let second = Task { try await m.start(["repeat": "30"]) }
        try await wait { calls.withLock { $0 } == 2 }
        gate.signal(); gate.signal()
        try await first.value
        try await second.value
        XCTAssertTrue(m.isRunning, "the end of the first does not end the second")
        XCTAssertEqual(m.log.records.map(\.title), ["2"])
        XCTAssertEqual(m.started, ["repeat": "30"])
        m.stop()
        XCTAssertFalse(m.isRunning)
    }

    func testOtherSnoopLogsAreRefused() {
        let file = Data("btsnoop\0".utf8) + big(1, 4) + big(2001, 4) + big(4, 4) + big(4, 4) + big(1, 4) + big(0, 4) + big(0, 8) + Data([4, 5, 1, 0])
        XCTAssertThrowsError(try BluetoothLog.records(file)) { XCTAssertTrue($0.localizedDescription.contains("btsnoop")) }
    }

    private func wait(_ done: () -> Bool) async throws {
        for _ in 0..<150 where !done() { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(done())
    }

    func testOnlyFilesAreImported() async throws {
        do { _ = try await WiFiModule().importFile(URL(fileURLWithPath: "/dev/zero")); XCTFail("read a device") } catch {}
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString), m = WiFiModule()
        try pcap(105, [beacon]).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        let n = try await m.importFile(file)
        XCTAssertEqual([n, m.log.records.count], [1, 1])
        let link = file.appendingPathExtension("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        defer { try? FileManager.default.removeItem(at: link) }
        let linked = try await m.importFile(link)
        XCTAssertEqual(linked, 1)
    }

    func testUnknownOptionsAreRefused() async {
        let m = WiFiModule()
        for bad in [["speed": "1"], ["repeat": "5"]] {
            do { try await m.start(bad); XCTFail("\(bad)") } catch {}
            XCTAssertFalse(m.isRunning)
        }
    }

    // MARK: Wi-Fi frames

    private var beacon: Data {
        Data([0x80, 0, 0, 0]) + Data(repeating: 0xFF, count: 6) + Data([1, 2, 3, 4, 5, 6]) + Data([1, 2, 3, 4, 5, 6]) + Data(count: 2) + Data(count: 12) + Data([0, 4]) + Data("Home".utf8)
    }
    private func pcap(_ link: Int, _ packets: [Data]) -> Data {
        packets.reduce(Data([0xD4, 0xC3, 0xB2, 0xA1]) + little(2, 2) + little(4, 2) + Data(count: 8) + little(65535, 4) + little(link, 4)) { $0 + little(1000, 4) + little(500_000, 4) + little($1.count, 4) + little($1.count, 4) + $1 }
    }

    func testFramesOfACaptureFile() throws {
        let radio = Data([0, 0, 8, 0, 0, 0, 0, 0])
        let deauth = Data([0xC0, 0, 0, 0]) + Data(repeating: 2, count: 18) + Data(count: 2) + little(7, 2)
        let r = try WiFiModule().read(pcap(127, [radio + beacon, radio + deauth, Data([0, 0, 200, 0])]))
        XCTAssertEqual(r.map(\.kind), ["beacon", "deauth", "damaged"])
        XCTAssertEqual(r[0].fields.first("ssid"), "Home")
        XCTAssertEqual(r[0].source, "01:02:03:04:05:06")
        XCTAssertEqual(r[0].at.timeIntervalSince1970, 1000.5, accuracy: 0.001)
        XCTAssertEqual(r[1].fields.first("reason"), "7")
    }

    /// With the order bit four more bytes stand before the content.
    func testFramesWithHTControl() throws {
        let deauth = Data([0xC0, 0x80, 0, 0]) + Data(repeating: 2, count: 18) + Data(count: 2) + Data([9, 9, 9, 9]) + little(7, 2)
        var hello = beacon; hello[1] = 0x80
        let r = try WiFiModule().read(pcap(105, [deauth, hello[..<24] + Data(count: 4) + hello[24...], Data([0x74, 0, 0, 0]) + Data(repeating: 2, count: 6) + Data(count: 12)]))
        XCTAssertEqual(r[0].fields.first("reason"), "7")
        XCTAssertEqual(r[1].fields.first("ssid"), "Home")
        XCTAssertNil(r[2].fields.first("from"), "a wrapped frame has no sender there")
    }

    func testPcapng() throws {
        func block(_ type: Int, _ body: Data) -> Data { let n = body.count + 12; return little(type, 4) + little(n, 4) + body + little(n, 4) }
        let padded = beacon + Data(count: (4 - beacon.count % 4) % 4)
        let file = block(0x0A0D_0D0A, little(0x1A2B_3C4D, 4) + little(1, 4) + Data(repeating: 0xFF, count: 8)) + block(1, little(105, 2) + Data(count: 2) + little(0, 4))
            + block(6, little(0, 4) + little(0, 4) + little(2_000_000, 4) + little(beacon.count, 4) + little(beacon.count, 4) + padded)
        let r = try WiFiModule().read(file)
        XCTAssertEqual(r.map(\.kind), ["beacon"])
        XCTAssertEqual(r[0].at.timeIntervalSince1970, 2, accuracy: 0.001)
    }

    /// Files come from anywhere: cut or changed ones must not end the app.
    func testDamagedFilesAreSurvived() {
        let snoop = Data("btsnoop\0".utf8) + big(1, 4) + big(1002, 4) + big(4, 4) + big(4, 4) + big(0, 4) + big(0, 4) + big(0x00DC_DDB3_0F2F_8000, 8) + Data([1, 3, 12, 0])
        for file in [pcap(105, [beacon]), pcap(127, [beacon]), snoop] {
            for n in 0..<file.count {
                _ = try? WiFiModule().read(file.prefix(n)); _ = try? BluetoothLog.records(file.prefix(n))
                for value in [0xFF, 0x80, 0x7F] as [UInt8] {
                var changed = file; changed[n] = value
                _ = try? WiFiModule().read(changed); _ = try? BluetoothLog.records(changed)
                }
            }
        }
    }

    // MARK: Bluetooth logs

    func testPacketLogger() throws {
        let write = Data([0x40, 0, 7, 0, 3, 0, 4, 0, 0x1B, 1, 2])
        func entry(_ at: Int, _ type: UInt8, _ body: Data) -> Data {
            var d = big(9 + body.count, 4)
            d += big(at, 4)
            d += big(0, 4)
            d.append(type)
            return d + body
        }
        let file = entry(100, 0, Data([3, 12, 0])) + entry(101, 3, write)
        let r = try BluetoothLog.records(file)
        XCTAssertEqual(r.map(\.kind), ["command", "acl"])
        XCTAssertEqual(r.map(\.direction), [.outgoing, .incoming])
        XCTAssertEqual(r[0].title, "Command 0x0C03")
        XCTAssertEqual(r[1].title, "ATT notification")
        XCTAssertEqual(r[1].source, "connection 64")
        XCTAssertEqual(r[1].at.timeIntervalSince1970, 101)
    }

    /// Seconds come before microseconds, or after them where both were written as one number.
    func testPacketLoggerWithTheLowByteFirst() throws {
        for (a, b) in [(1_700_000_000, 500_000), (500_000, 1_700_000_000)] {
            let r = try BluetoothLog.records(little(12, 4) + little(a, 4) + little(b, 4) + Data([0, 3, 12, 0]))
            XCTAssertEqual(r[0].at.timeIntervalSince1970, 1_700_000_000.5, accuracy: 0.001)
        }
    }

    func testSnoop() throws {
        let file = Data("btsnoop\0".utf8) + big(1, 4) + big(1002, 4) + big(4, 4) + big(4, 4) + big(1, 4) + big(0, 4) + big(0x00DC_DDB3_0F2F_8000 + 5_000_000, 8) + Data([4, 5, 1, 0])
        let r = try BluetoothLog.records(file)
        XCTAssertEqual(r.map(\.title), ["Disconnected"])
        XCTAssertEqual(r[0].at.timeIntervalSince1970, 5, accuracy: 0.001)
        XCTAssertThrowsError(try BluetoothLog.records(Data("not a log at all".utf8)))
    }
}
