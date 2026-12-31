import CoreWLAN
import Foundation
import InspectorCore
import Observation

/// The networks around. Looking for them does not end the Mac's own connection.
@MainActor @Observable
public final class WiFiModule: InspectorModule {
    public let info = ModuleInfo(id: "wifi", name: "Wi-Fi", icon: "wifi",
        about: "The networks around: channel, signal, security. Reads frames from capture files (pcap, pcapng). Names of networks need the permission Location Services.",
        guide: "start_module looks once, or again every 30 or 60 seconds (option repeat). One record per network, kind network, kept up to date; fields channel, band, width, signal and noise in dBm, security, bssid: `signal:>-60 band:5`. The Mac's own connection is kind connection. Without Location Services names and addresses are missing (setup allow_wifi_name). import_records reads 802.11 frames from a pcap file, at most the first 50,000: kinds beacon, probe_request, deauth, data and so on. Live frames are not captured: that would cut the Mac off its network.",
        imports: ["pcap", "pcapng", "cap"])
    public let log = RecordLog()
    public private(set) var isRunning = false
    public private(set) var status = "Off"
    public private(set) var started: [String: String] = [:]
    @ObservationIgnored private var work: Task<Void, Never>?
    /// Each start has its number: a search takes seconds, and the module may be stopped and started again meanwhile.
    @ObservationIgnored private var run = 0
    @ObservationIgnored private let scan: @Sendable () throws -> [ModuleRecord]
    public convenience init() { self.init(scan: { try Self.networks() }) }
    init(scan: @escaping @Sendable () throws -> [ModuleRecord]) { self.scan = scan }

    public var options: [ModuleOption] { [ModuleOption(id: "repeat", label: "Look again", choices: ["never", "30", "60"], standard: "never")] }

    public func start(_ given: [String: String]) async throws {
        guard !isRunning else { throw ModuleError("Already looking") }
        let o = try checked(given), pause = Int(o["repeat"]!)
        (isRunning, status, started) = (true, "Looking…", o)
        run += 1
        let mine = run
        do { try await look(mine) } catch {
            guard mine == run else { return }
            (isRunning, status) = (false, error.localizedDescription)
            throw error
        }
        guard mine == run else { return }
        guard let pause else { isRunning = false; return }
        work = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(pause))
                guard !Task.isCancelled, let self else { return }
                do { try await look(mine) } catch { if mine == run { status = error.localizedDescription } }
            }
        }
    }
    public func stop() { run += 1; work?.cancel(); work = nil; isRunning = false; status = "Off" }

    private func look(_ mine: Int) async throws {
        let found = try await Task.detached { [scan] in try scan() }.value
        guard mine == run else { return }
        log.add(found)
        let n = found.filter { $0.kind == "network" }
        status = "\(n.count) networks" + (!n.isEmpty && n.allSatisfy { $0.fields.first("bssid") == nil } ? "; allow Location Services to see their names" : "")
    }

    nonisolated private static func networks() throws -> [ModuleRecord] {
        guard let i = CWWiFiClient.shared().interface() else { throw ModuleError("This Mac has no Wi-Fi") }
        guard i.powerOn() else { throw ModuleError("Wi-Fi is off") }
        var out: [ModuleRecord] = []
        if let c = i.wlanChannel() {
            out.append(ModuleRecord(kind: "connection", source: i.interfaceName ?? "", title: i.ssid() ?? "This Mac's network", fields: fields(c, i.rssiValue(), i.noiseMeasurement(), i.bssid())
                + [Header("rate", String(Int(i.transmitRate())))], key: "connection"))
        }
        // Without the permission networks have no address; on one channel the order of their signals tells them apart well enough for a list.
        var unnamed: [Int: Int] = [:]
        for n in try i.scanForNetworks(withSSID: nil).sorted(by: { $0.rssiValue > $1.rssiValue }) {
            let channel = n.wlanChannel?.channelNumber ?? 0
            let key = n.bssid ?? { unnamed[channel, default: 0] += 1; return "\(channel) \(unnamed[channel]!)" }()
            var f = n.wlanChannel.map { fields($0, n.rssiValue, n.noiseMeasurement, n.bssid) } ?? []
            f.append(Header("security", security(n)))
            out.append(ModuleRecord(kind: "network", source: n.bssid ?? "channel \(channel)", title: n.ssid.flatMap { $0.isEmpty ? nil : $0 } ?? "(no name)", fields: f, key: key))
        }
        return out
    }
    nonisolated private static func fields(_ c: CWChannel, _ signal: Int, _ noise: Int, _ bssid: String?) -> [Header] {
        let band = [CWChannelBand.band2GHz: "2.4", .band5GHz: "5", .band6GHz: "6"][c.channelBand] ?? "", width = [CWChannelWidth.width20MHz: "20", .width40MHz: "40", .width80MHz: "80", .width160MHz: "160"][c.channelWidth] ?? ""
        return [Header("channel", String(c.channelNumber)), Header("band", band), Header("width", width), Header("signal", String(signal))]
            + (noise == 0 ? [] : [Header("noise", String(noise))]) + (bssid.map { [Header("bssid", $0)] } ?? [])
    }
    nonisolated private static func security(_ n: CWNetwork) -> String {
        let known: [(CWSecurity, String)] = [(.wpa3Personal, "WPA3"), (.wpa3Enterprise, "WPA3 Enterprise"), (.wpa3Transition, "WPA2/WPA3"), (.wpa2Personal, "WPA2"), (.wpa2Enterprise, "WPA2 Enterprise"),
                                             (.wpaPersonal, "WPA"), (.wpaEnterprise, "WPA Enterprise"), (.WEP, "WEP"), (.OWE, "Enhanced Open"), (.none, "open")]
        return known.first { n.supportsSecurity($0.0) }?.1 ?? "unknown"
    }

    public nonisolated func read(_ file: Data) throws -> [ModuleRecord] { try CaptureFile.packets(file).map(WiFiFrame.record) }
}

/// Packets of a pcap or pcapng file.
enum CaptureFile {
    struct Packet { var at: Date, link: Int, data: Data }
    static let most = 50_000

    private struct Reader {
        let d: Data, big: Bool
        func n(_ i: Int, _ size: Int) -> Int {
            let b = d[(d.startIndex + i)..<(d.startIndex + i + size)]
            return (big ? Array(b) : b.reversed()).reduce(0) { $0 << 8 | Int($1) }
        }
    }

    static func packets(_ d: Data) throws -> [Packet] {
        guard d.count >= 24 else { throw ModuleError("Not a capture file") }
        switch Array(d.prefix(4)) {
        case [0xD4, 0xC3, 0xB2, 0xA1]: return classic(Reader(d: d, big: false), 1e6)
        case [0xA1, 0xB2, 0xC3, 0xD4]: return classic(Reader(d: d, big: true), 1e6)
        case [0x4D, 0x3C, 0xB2, 0xA1]: return classic(Reader(d: d, big: false), 1e9)
        case [0xA1, 0xB2, 0x3C, 0x4D]: return classic(Reader(d: d, big: true), 1e9)
        case [0x0A, 0x0D, 0x0D, 0x0A]: return blocks(d)
        default: throw ModuleError("Not a pcap or pcapng file")
        }
    }
    private static func classic(_ r: Reader, _ unit: Double) -> [Packet] {
        let link = r.n(20, 4) & 0xFFFF
        var out: [Packet] = [], i = 24
        while i + 16 <= r.d.count, out.count < most {
            let size = r.n(i + 8, 4)
            guard i + 16 + size <= r.d.count else { break }
            let at = Double(r.n(i, 4)) + Double(r.n(i + 4, 4)) / unit
            out.append(Packet(at: Date(timeIntervalSince1970: at), link: link, data: Data(r.d.dropFirst(i + 16).prefix(size))))
            i += 16 + size
        }
        return out
    }
    private static func blocks(_ d: Data) -> [Packet] {
        var out: [Packet] = [], links: [(link: Int, unit: Double)] = [], i = 0, r = Reader(d: d, big: false)
        while i + 12 <= d.count, out.count < most {
            if r.n(i, 4) == 0x0A0D_0D0A { r = Reader(d: d, big: d[d.startIndex + i + 8] == 0x1A); links = [] }
            let type = r.n(i, 4), size = r.n(i + 4, 4)
            guard size >= 12, size % 4 == 0, i + size <= d.count else { break }
            if type == 1, size >= 20 {
                var unit = 1e6, o = i + 16
                while o + 4 <= i + size - 4 {
                    let code = r.n(o, 2), length = r.n(o + 2, 2)
                    if code == 9, length == 1, o + 5 <= i + size { let v = r.n(o + 4, 1); unit = v & 0x80 == 0 ? pow(10, Double(v)) : pow(2, Double(v & 0x7F)) }
                    if code == 0 { break }
                    o += 4 + (length + 3) / 4 * 4
                }
                links.append((r.n(i + 8, 2), unit))
            } else if type == 6, size >= 32 {
                let interface = r.n(i + 8, 4), length = r.n(i + 20, 4)
                if links.indices.contains(interface), 32 + length <= size {
                    let at = (Double(r.n(i + 12, 4)) * 4_294_967_296 + Double(r.n(i + 16, 4))) / links[interface].unit
                    out.append(Packet(at: Date(timeIntervalSince1970: at), link: links[interface].link, data: Data(d.dropFirst(i + 28).prefix(length))))
                }
            }
            i += size
        }
        return out
    }
}

/// An 802.11 frame. Its header is never encrypted, its content nearly always.
enum WiFiFrame {
    private static let management = ["association_request", "association_response", "reassociation_request", "reassociation_response", "probe_request", "probe_response", "timing", "reserved", "beacon", "atim", "disassociation", "authentication", "deauth", "action", "action", "reserved"]
    private static let control = [7: "control_wrapper", 8: "block_ack_request", 9: "block_ack", 10: "ps_poll", 11: "rts", 12: "cts", 13: "ack"]

    static func record(_ p: CaptureFile.Packet) -> ModuleRecord {
        var d = p.data
        func other(_ kind: String) -> ModuleRecord { ModuleRecord(kind: kind, source: "", title: "\(p.data.count) bytes", at: p.at, data: p.data) }
        if p.link == 127 {
            guard d.count >= 8 else { return other("damaged") }
            let n = Int(d[2]) | Int(d[3]) << 8
            guard n >= 8, n <= d.count else { return other("damaged") }
            d = Data(d.dropFirst(n))
        } else if p.link != 105 { return other("link_\(p.link)") }
        guard d.count >= 10 else { return other("damaged") }
        let type = Int(d[0] >> 2 & 3), sub = Int(d[0] >> 4), flags = d[1]
        func address(_ i: Int) -> String? { d.count >= i + 6 ? d[i..<(i + 6)].map { String(format: "%02x", $0) }.joined(separator: ":") : nil }
        let to = address(4) ?? "", from = type == 1 && [7, 12, 13].contains(sub) ? nil : address(10)
        var fields = [Header("to", to)] + (from.map { [Header("from", $0)] } ?? []), kind: String, title = "\(from ?? "?") → \(to)"
        if flags & 8 != 0 { fields.append(Header("retry", "yes")) }
        // With the order bit there are four bytes more before the content (HT Control).
        let more = flags & 0x80 != 0 ? 4 : 0
        switch type {
        case 0:
            kind = management[sub]
            if let b = address(16) { fields.append(Header("bssid", b)) }
            if let start = [0: 28, 2: 34, 4: 24, 5: 36, 8: 36][sub], flags & 0x40 == 0, let name = ssid(d, start + more) { fields.append(Header("ssid", name)); title = (name.isEmpty ? "(no name)" : name) + "  " + title }
            if [10, 12].contains(sub), d.count >= 26 + more, flags & 0x40 == 0 { let reason = Int(d[24 + more]) | Int(d[25 + more]) << 8; fields.append(Header("reason", String(reason))); title += "  reason \(reason)" }
        case 1: kind = control[sub] ?? "control"
        case 2:
            kind = sub & 4 != 0 ? "no_data" : "data"
            fields.append(Header("encrypted", flags & 0x40 != 0 ? "yes" : "no"))
        default: kind = "extension"
        }
        return ModuleRecord(kind: kind, source: from ?? to, title: title, at: p.at, data: d, fields: fields)
    }
    private static func ssid(_ d: Data, _ start: Int) -> String? {
        var i = start
        while i + 2 <= d.count {
            let n = Int(d[i + 1])
            guard i + 2 + n <= d.count else { return nil }
            if d[i] == 0 { return String(decoding: d[(i + 2)..<(i + 2 + n)], as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: "\0")) }
            i += 2 + n
        }
        return nil
    }
}
