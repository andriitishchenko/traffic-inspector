@preconcurrency import CoreBluetooth
import Foundation
import InspectorCore
import Observation

/// Devices that announce themselves over Bluetooth LE, and the packets in logs of the system.
@MainActor @Observable
public final class BluetoothModule: NSObject, InspectorModule, @preconcurrency CBCentralManagerDelegate {
    public let info = ModuleInfo(id: "bluetooth", name: "Bluetooth", icon: "dot.radiowaves.left.and.right",
        about: "Bluetooth LE devices around that announce themselves. Reads packets from logs: PacketLogger (.pklg) and Android's HCI log (btsnoop).",
        guide: "start_module listens until stop_module; macOS asks the user for permission the first time. One record per device, kind device, kept up to date; fields signal (dBm), company, services, connectable: `signal:>-70 -title:unnamed`. macOS shows an identifier of its own instead of the device's address. The connections of other programs cannot be seen live: for those import_records reads a .pklg made with Apple's PacketLogger, or an Android btsnoop log, at most the first 50,000 packets; kinds command, event, acl, sco.",
        imports: ["pklg", "log", "btsnoop", "cfa"])
    public let log = RecordLog()
    public private(set) var isRunning = false
    public private(set) var status = "Off"
    @ObservationIgnored private var manager: CBCentralManager?
    @ObservationIgnored private var seen: [UUID: Date] = [:]
    public override init() { super.init() }
    public var options: [ModuleOption] { [] }

    public func start(_ given: [String: String]) async throws {
        _ = try checked(given)
        guard !isRunning else { throw ModuleError("Already listening") }
        // Without its reason in the Info.plist macOS ends the program that asks.
        guard Bundle.main.object(forInfoDictionaryKey: "NSBluetoothAlwaysUsageDescription") != nil else { throw ModuleError("Bluetooth works only in the app, not in the command-line tool") }
        (isRunning, status) = (true, "Waiting for Bluetooth")
        manager = CBCentralManager(delegate: self, queue: .main, options: [CBCentralManagerOptionShowPowerAlertKey: false])
    }
    public func stop() {
        if manager?.state == .poweredOn { manager?.stopScan() }
        (manager, isRunning, status, seen) = (nil, false, "Off", [:])
    }

    public func centralManagerDidUpdateState(_ m: CBCentralManager) {
        guard m === manager else { return }
        switch m.state {
        case .poweredOn:
            status = "Listening"
            m.scanForPeripherals(withServices: nil, options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])
        case .unauthorized: stop(); status = "Not allowed: System Settings → Privacy & Security → Bluetooth"
        case .unsupported: stop(); status = "This Mac has no Bluetooth LE"
        case .poweredOff: status = "Bluetooth is off"
        default: status = "Waiting for Bluetooth"
        }
    }
    public func centralManager(_ m: CBCentralManager, didDiscover p: CBPeripheral, advertisementData a: [String: Any], rssi: NSNumber) {
        // Devices say the same several times a second.
        let now = Date()
        guard isRunning, now.timeIntervalSince(seen[p.identifier] ?? .distantPast) > 2 else { return }
        // Devices change their address, so new ones come without end.
        if seen.count > 5000 { seen = seen.filter { now.timeIntervalSince($0.value) < 60 } }
        seen[p.identifier] = now
        let maker = a[CBAdvertisementDataManufacturerDataKey] as? Data ?? Data()
        var fields = rssi.intValue == 127 ? [] : [Header("signal", rssi.stringValue)]
        if maker.count >= 2 { fields.append(Header("company", Self.company(Int(maker[maker.startIndex]) | Int(maker[maker.startIndex + 1]) << 8))) }
        if let s = a[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID], !s.isEmpty { fields.append(Header("services", s.map { "\($0)" }.joined(separator: ", "))) }
        if let c = a[CBAdvertisementDataIsConnectable] as? NSNumber { fields.append(Header("connectable", c.boolValue ? "yes" : "no")) }
        let name = a[CBAdvertisementDataLocalNameKey] as? String ?? p.name ?? "(unnamed)"
        log.add([ModuleRecord(kind: "device", source: p.identifier.uuidString, title: name, data: maker, fields: fields, key: p.identifier.uuidString)])
    }
    private static func company(_ id: Int) -> String {
        [0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0059: "Nordic Semiconductor", 0x0087: "Garmin", 0x009E: "Bose", 0x012D: "Sony", 0x02E5: "Espressif", 0x0157: "Huami"][id] ?? String(format: "0x%04X", id)
    }

    public nonisolated func read(_ file: Data) throws -> [ModuleRecord] { try BluetoothLog.records(file) }
}

enum BluetoothLog {
    static let most = 50_000

    static func records(_ d: Data) throws -> [ModuleRecord] {
        if d.starts(with: Data("btsnoop\0".utf8)) {
            // Others leave out the type of each packet, or have a layout of their own (btmon).
            guard d.count >= 16, number(d, 12, 4) == 1002 else { throw ModuleError("This btsnoop log is not of the kind that Android writes (HCI UART)") }
            return snoop(d)
        }
        // PacketLogger has written its numbers both ways round over the years.
        for big in [true, false] { if let r = packetLogger(d, big) { return r } }
        throw ModuleError("Not a PacketLogger or btsnoop file")
    }
    private static func number(_ d: Data, _ i: Int, _ size: Int, _ big: Bool = true) -> Int {
        let b = d[(d.startIndex + i)..<(d.startIndex + i + size)]
        return (big ? Array(b) : b.reversed()).reduce(0) { $0 << 8 | Int($1) }
    }

    private static func packetLogger(_ d: Data, _ big: Bool) -> [ModuleRecord]? {
        var out: [ModuleRecord] = [], i = 0
        while i + 13 <= d.count, out.count < most {
            let size = number(d, i, 4, big)
            guard size >= 9, size < 1 << 20 else { return nil }
            guard i + 4 + size <= d.count else { break }
            // Seconds and microseconds; with the low byte first also as one number, the microseconds before. Those are never a million.
            var (seconds, micros) = (number(d, i + 4, 4, big), number(d, i + 8, 4, big))
            if !big, micros >= 1_000_000 { swap(&seconds, &micros) }
            let at = Double(seconds) + Double(micros) / 1e6
            let body = Data(d.dropFirst(i + 13).prefix(size - 9)), type = number(d, i + 12, 1)
            let known: (Int, ModuleRecord.Direction)? = [0: (1, .outgoing), 1: (4, .incoming), 2: (2, .outgoing), 3: (2, .incoming), 8: (3, .outgoing), 9: (3, .incoming)][type]
            if let (kind, way) = known { out.append(packet(kind, way, body, at)) }
            else { out.append(ModuleRecord(kind: "note", source: "system", title: TextDecoding.string(body)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "type \(type)", at: Date(timeIntervalSince1970: at), data: body)) }
            i += 4 + size
        }
        return out.isEmpty ? nil : out
    }
    private static func snoop(_ d: Data) -> [ModuleRecord] {
        var out: [ModuleRecord] = [], i = 16
        while i + 24 <= d.count, out.count < most {
            let size = number(d, i + 4, 4), flags = number(d, i + 8, 4)
            guard size >= 1, i + 24 + size <= d.count else { break }
            // Microseconds since the year 0.
            let at = Double(number(d, i + 16, 8) &- 0x00DC_DDB3_0F2F_8000) / 1e6
            let body = Data(d.dropFirst(i + 24).prefix(size))
            out.append(packet(Int(body[0]), flags & 1 == 0 ? .outgoing : .incoming, Data(body.dropFirst()), at))
            i += 24 + size
        }
        return out
    }

    private static let events = [0x03: "Connection complete", 0x05: "Disconnected", 0x08: "Encryption change", 0x0E: "Command complete", 0x0F: "Command status", 0x13: "Packets completed", 0x3E: "LE event", 0xFF: "Vendor event"]
    private static let protocols = [0x0001: "L2CAP signaling", 0x0004: "ATT", 0x0005: "LE signaling", 0x0006: "SMP"]
    private static let attributes = [0x01: "error", 0x02: "MTU request", 0x03: "MTU response", 0x08: "read by type", 0x0A: "read", 0x0B: "read response", 0x10: "read by group", 0x12: "write", 0x13: "write response", 0x1B: "notification", 0x1D: "indication", 0x52: "write command"]

    /// `type` as on a serial line to the chip: 1 command, 2 ACL, 3 SCO, 4 event.
    private static func packet(_ type: Int, _ way: ModuleRecord.Direction, _ d: Data, _ at: Double) -> ModuleRecord {
        func little(_ i: Int) -> Int? { d.count >= i + 2 ? number(d, i, 2, false) : nil }
        var kind = "type_\(type)", title = "\(d.count) bytes", fields: [Header] = []
        switch type {
        case 1:
            kind = "command"
            if let op = little(0) { title = String(format: "Command 0x%04X", op); fields = [Header("opcode", String(format: "0x%04X", op))] }
        case 4:
            kind = "event"
            if let e = d.first { title = events[Int(e)] ?? String(format: "Event 0x%02X", e); fields = [Header("event", String(format: "0x%02X", e))] }
        case 2, 3:
            kind = type == 2 ? "acl" : "sco"
            if let h = little(0) { fields = [Header("handle", String(h & 0xFFF))] }
            // Only the first piece of a longer message says what it is.
            if type == 2, let h = little(0), h >> 12 & 3 != 1, let channel = little(6) {
                title = protocols[channel] ?? "channel \(channel)"
                fields.append(Header("channel", String(channel)))
                if channel == 4, d.count > 8 { title += " " + (attributes[Int(d[8])] ?? String(format: "0x%02X", d[8])) }
            }
        default: break
        }
        return ModuleRecord(kind: kind, source: fields.first("handle").map { "connection \($0)" } ?? "chip", title: title, at: Date(timeIntervalSince1970: at), direction: way, data: d, fields: fields)
    }
}
