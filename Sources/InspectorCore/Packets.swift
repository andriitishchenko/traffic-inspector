import Foundation

/// Reads numbers and never past the end.
struct ByteReader {
    let bytes: [UInt8]
    var at = 0
    init(_ d: Data) { bytes = [UInt8](d) }
    var left: Int { bytes.count - at }
    mutating func u8() -> Int? { guard left >= 1 else { return nil }; at += 1; return Int(bytes[at - 1]) }
    mutating func u16() -> Int? { guard left >= 2 else { return nil }; at += 2; return Int(bytes[at - 2]) << 8 | Int(bytes[at - 1]) }
    mutating func u32() -> Int? { guard let a = u16(), let b = u16() else { return nil }; return a << 16 | b }
    mutating func take(_ n: Int) -> Data? { guard n >= 0, left >= n else { return nil }; at += n; return Data(bytes[(at - n)..<at]) }
    /// A length of seven bits per byte, as MQTT has it.
    mutating func variable() -> Int? {
        var value = 0
        for i in 0..<4 {
            guard let b = u8() else { return nil }
            value |= (b & 0x7F) << (7 * i)
            if b & 0x80 == 0 { return value }
        }
        return nil
    }
}

// MARK: DNS

/// A DNS message, asked or answered.
public struct DNSPacket: Hashable, Sendable {
    public struct Record: Hashable, Sendable { public var name: String, type: String, ttl: Int, value: String }
    public var isAnswer = false
    public var code = 0
    public var name = ""
    public var type = ""
    public var answers: [Record] = []

    public init?(_ d: Data) {
        var r = ByteReader(d)
        guard d.count >= 12, d.count <= 65535, r.u16() != nil, let flags = r.u16(), let asked = r.u16(), let count = r.u16(), r.u32() != nil,
              // A server that could not read the question leaves it out.
              asked >= 1 || flags & 0x8000 != 0, asked < 10 else { return nil }
        isAnswer = flags & 0x8000 != 0
        code = flags & 15
        for i in 0..<asked {
            guard let n = Self.name(&r), let t = r.u16(), r.u16() != nil else { return nil }
            if i == 0 { name = n; type = Self.typeName(t) }
        }
        for _ in 0..<count {
            guard let n = Self.name(&r), let t = r.u16(), r.u16() != nil, let ttl = r.u32(), let length = r.u16(), r.left >= length else { break }
            let end = r.at + length
            answers.append(Record(name: n, type: Self.typeName(t), ttl: ttl, value: Self.value(t, length, r)))
            r.at = end
        }
    }

    public var question: String { type.isEmpty ? "" : "\(type) \(name)" }
    public var failure: String? {
        guard isAnswer, code != 0 else { return nil }
        return [1: "The question was malformed (FORMERR)", 2: "The name server failed (SERVFAIL)", 3: "No such name (NXDOMAIN)", 5: "The name server refused (REFUSED)"][code] ?? "DNS error \(code)"
    }
    public var text: String {
        let end = answers.isEmpty ? (isAnswer ? [failure ?? "No records of this type"] : []) : answers.map { "\($0.name)  \($0.type)  \($0.value)  (\($0.ttl) s)" }
        return ((type.isEmpty ? [] : [question]) + end).joined(separator: "\n")
    }

    private static func name(_ r: inout ByteReader) -> String? {
        var labels: [String] = [], i = r.at, end: Int?, jumps = 0, length = 0
        let b = r.bytes
        while i < b.count {
            let n = Int(b[i])
            if n == 0 { r.at = end ?? i + 1; return labels.isEmpty ? "." : labels.joined(separator: ".") }
            if n & 0xC0 == 0xC0 {
                guard i + 1 < b.count, jumps < 16 else { return nil }
                if end == nil { end = i + 2 }
                i = (n & 0x3F) << 8 | Int(b[i + 1])
                jumps += 1
                continue
            }
            // No name is longer (RFC 1035), or each of thousands of records could point at one as long as the message.
            length += 1 + n
            guard n < 64, length <= 255, i + 1 + n <= b.count else { return nil }
            labels.append(String(decoding: b[(i + 1)..<(i + 1 + n)], as: UTF8.self))
            i += 1 + n
        }
        return nil
    }
    private static let types = [1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"]
    private static func typeName(_ t: Int) -> String { types[t] ?? "TYPE\(t)" }
    private static func value(_ t: Int, _ length: Int, _ reader: ByteReader) -> String {
        var r = reader
        switch t {
        case 1 where length == 4: return r.take(4)!.map(String.init).joined(separator: ".")
        case 28 where length == 16:
            var a = in6_addr(), text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            _ = withUnsafeMutableBytes(of: &a) { r.take(16)!.copyBytes(to: $0) }
            return inet_ntop(AF_INET6, &a, &text, socklen_t(INET6_ADDRSTRLEN)).map { String(cString: $0) } ?? ""
        case 2, 5, 12: return name(&r) ?? ""
        case 15: return r.u16().flatMap { p in name(&r).map { "\(p) \($0)" } } ?? ""
        case 33:
            guard let p = r.u16(), let w = r.u16(), let port = r.u16(), let n = name(&r) else { return "" }
            return "\(p) \(w) \(port) \(n)"
        case 16:
            var parts: [String] = [], left = length
            while left > 0, let n = r.u8(), n < left, let d = r.take(n) { parts.append(String(decoding: d, as: UTF8.self)); left -= n + 1 }
            return parts.map { "\"\($0)\"" }.joined(separator: " ")
        default: return r.take(min(length, 64))!.map { String(format: "%02x", $0) }.joined() + (length > 64 ? "…" : "")
        }
    }
}

// MARK: Messages of a connection

/// A message of a conversation, in words. One of MQTT may have come in several pieces, or several in one.
public struct ReadMessage: Identifiable, Sendable {
    public var id: Int
    public var at: Date
    public var fromClient: Bool
    public var kind: String
    public var summary: String
    /// What it carries: the message itself, or the content of a packet.
    public var data: Data
    /// The rest of the packet, in lines of `"name": value`.
    public var fields: String?
}

public enum Conversation {
    public static func isMQTT(_ e: Exchange) -> Bool { e.api?.format == "MQTT" || e.scheme == "mqtt" }

    public static func read(_ frames: [Frame], of e: Exchange) -> [ReadMessage] {
        if isMQTT(e), let packets = MQTT.read(frames) { return packets }
        var asked: [String: String] = [:]
        return frames.map { f in
            var kind = f.kind, summary = String(decoding: f.data.prefix(200), as: UTF8.self).trimmingCharacters(in: .newlines)
            if e.proto == .udp, let what = Datagram.describe(f.data) { (kind, summary) = what }
            else if e.proto == .websocket, f.kind == "text", let call = call(f, &asked) { summary = call + "  " + summary }
            return ReadMessage(id: f.id, at: f.at, fromClient: f.fromClient, kind: kind, summary: summary, data: f.data)
        }
    }

    /// JSON-RPC over WebSocket: an answer has only the number of its request.
    private static func call(_ f: Frame, _ asked: inout [String: String]) -> String? {
        guard f.data.count < 1 << 20, f.data.range(of: Data("\"jsonrpc\"".utf8)) != nil, let o = JSONValue.objects(f.data) as? [String: Any] else { return nil }
        // Both sides number their requests.
        let id = o["id"].map { "\($0)" }
        if let method = o["method"] as? String {
            if let id { asked["\(f.fromClient)\(id)"] = method }
            return "[\(method)]"
        }
        return id.flatMap { asked["\(!f.fromClient)\($0)"] }.map { "[\(o["error"] == nil || o["error"] is NSNull ? "answer to" : "error of") \($0)]" }
    }
}

public enum MQTT {
    private static let names = ["", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP", "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH"]

    /// Nil when the bytes are not MQTT after all. What follows damaged bytes is given as it came.
    static func read(_ frames: [Frame]) -> [ReadMessage]? {
        var out: [ReadMessage] = [], rest: [Bool: Data] = [:], version = 4
        var isDamaged = false
        func damaged(_ d: Data, _ f: Frame) { isDamaged = true; out.append(ReadMessage(id: out.count + 1, at: f.at, fromClient: f.fromClient, kind: "binary", summary: "<\(d.count) bytes>", data: d)) }
        frames: for f in frames where f.kind != "end" && f.kind != "close" && f.kind != "ping" && f.kind != "pong" {
            if isDamaged { damaged(f.data, f); continue }
            // Taken out, so that a packet in many pieces is not copied for each of them.
            var data = rest.removeValue(forKey: f.fromClient) ?? Data()
            data.append(f.data)
            // The rest is copied once, not for each of thousands of small packets.
            var at = 0
            while at < data.count {
                let left = data.dropFirst(at)
                var r = ByteReader(left.prefix(5))
                guard let first = r.u8(), first >> 4 != 0 else { if out.isEmpty { return nil }; damaged(Data(left), f); continue frames }
                guard let length = r.variable() else { if left.count < 5 { break }; if out.isEmpty { return nil }; damaged(Data(left), f); continue frames }
                guard left.count >= r.at + length else { break }
                out.append(packet(first, Data(left.dropFirst(r.at).prefix(length)), &version, f, out.count + 1))
                at += r.at + length
            }
            rest[f.fromClient] = at == 0 ? data : Data(data.dropFirst(at))
        }
        if let f = frames.last(where: { $0.kind == "end" }) { out.append(ReadMessage(id: out.count + 1, at: f.at, fromClient: f.fromClient, kind: "end", summary: String(decoding: f.data, as: UTF8.self), data: f.data)) }
        return out.isEmpty ? nil : out
    }

    private static func packet(_ first: Int, _ body: Data, _ version: inout Int, _ f: Frame, _ id: Int) -> ReadMessage {
        let kind = names[first >> 4]
        var r = ByteReader(body), fields: [(String, String)] = [], content = Data(), summary = ""
        func string(_ r: inout ByteReader) -> String? { r.u16().flatMap { r.take($0) }.map { String(decoding: $0, as: UTF8.self) } }
        func skipProperties(_ r: inout ByteReader) { if version >= 5, let n = r.variable() { _ = r.take(n) } }
        switch first >> 4 {
        case 1:
            guard string(&r) != nil, let v = r.u8(), let flags = r.u8(), let alive = r.u16() else { break }
            // The highest bit marks a bridge between brokers.
            version = v & 0x7F
            skipProperties(&r)
            let client = string(&r) ?? ""
            summary = "client \(client)"
            fields = [("version", version == 5 ? "5" : version == 4 ? "3.1.1" : version == 3 ? "3.1" : String(v)), ("client", client), ("keep_alive_seconds", String(alive))]
            if flags & 4 != 0 {
                skipProperties(&r)
                let topic = string(&r) ?? "", will = r.u16().flatMap { r.take($0) } ?? Data()
                fields += [("will_topic", topic), ("will_message", String(decoding: will, as: UTF8.self))]
            }
            if flags & 0x80 != 0 { let user = string(&r) ?? ""; fields.append(("user", user)); summary += ", user \(user)" }
            if flags & 0x40 != 0 { fields.append(("password", string(&r) ?? "")) }
        case 2:
            guard r.u8() != nil, let code = r.u8() else { break }
            summary = code == 0 ? "accepted" : "refused, code \(code)"
        case 3:
            let topic = string(&r) ?? "", qos = first >> 1 & 3
            fields = [("topic", topic), ("qos", String(qos)), ("retain", first & 1 == 1 ? "true" : "false")]
            if qos > 0, let n = r.u16() { fields.append(("packet", String(n))) }
            skipProperties(&r)
            content = r.take(r.left) ?? Data()
            summary = topic + "  " + (TextDecoding.string(content.prefix(200)) ?? "<\(content.count) bytes>")
        case 8, 10:
            if let n = r.u16() { fields.append(("packet", String(n))) }
            skipProperties(&r)
            var topics: [String] = []
            while r.left > 0, let t = string(&r) { topics.append(first >> 4 == 8 ? "\(t) (qos \((r.u8() ?? 0) & 3))" : t) }
            summary = topics.joined(separator: ", ")
            fields.append(("topics", summary))
        case 4, 5, 6, 7, 9, 11: if let n = r.u16() { summary = "packet \(n)" }
        case 14: if let code = r.u8(), code != 0 { summary = "code \(code)" }
        default: break
        }
        let lines = fields.map { "\"\($0.0)\": \(JSONValue.string($0.1).text())" }.joined(separator: "\n")
        return ReadMessage(id: id, at: f.at, fromClient: f.fromClient, kind: kind, summary: summary, data: content, fields: lines.isEmpty ? nil : lines)
    }
}

// MARK: UDP

/// Tells apart what calls and games send: WebRTC mixes STUN, DTLS and RTP on one port (RFC 7983).
public enum Datagram {
    public static func kind(_ d: Data, port: Int = 0) -> String? {
        guard let first = d.first else { return nil }
        if port == 123, d.count >= 48 { return "ntp" }
        if port == 5353 { return "mdns" }
        if d.count >= 20, first < 4, d.dropFirst(4).prefix(4).elementsEqual([0x21, 0x12, 0xA4, 0x42]) { return "stun" }
        if (20...63).contains(first), d.count >= 13, d.dropFirst(1).first == 0xFE { return "dtls" }
        if (128...191).contains(first), d.count >= 12 { return isRTCP(d) ? "rtcp" : "rtp" }
        return nil
    }
    private static func isRTCP(_ d: Data) -> Bool { (192...223).contains(d[d.startIndex + 1]) }

    static func describe(_ d: Data) -> (String, String)? {
        var r = ByteReader(d.prefix(12))
        switch kind(d) {
        case "stun":
            let t = r.u16() ?? 0, method = [1: "Binding", 3: "Allocate", 4: "Refresh", 6: "Send", 7: "Data", 8: "CreatePermission", 9: "ChannelBind"][t & 0xF] ?? "method \(t & 0xF)"
            return ("STUN", method + ([0: " request", 0x10: " indication", 0x100: " success", 0x110: " error"][t & 0x110] ?? ""))
        case "dtls": return ("DTLS", [20: "change cipher", 21: "alert", 22: "handshake", 23: "data"][r.u8() ?? 0] ?? "")
        case "rtcp": return ("RTCP", [200: "sender report", 201: "receiver report", 202: "description", 203: "bye", 205: "feedback", 206: "picture feedback"][Int(d[d.startIndex + 1])] ?? "")
        case "rtp":
            guard let p = RTPHeader(d) else { return nil }
            return ("RTP", "\(p.codec), stream \(String(p.stream, radix: 16)), number \(p.number)\(p.marker ? ", marker" : "")")
        default: return nil
        }
    }
}

/// The header is readable also when sound and picture are encrypted (SRTP).
struct RTPHeader {
    var type: Int, marker: Bool, number: Int, time: Int, stream: Int
    init?(_ d: Data) {
        var r = ByteReader(d.prefix(12))
        guard let first = r.u8(), first >> 6 == 2, let second = r.u8(), let n = r.u16(), let t = r.u32(), let s = r.u32() else { return nil }
        (type, marker, number, time, stream) = (second & 0x7F, second & 0x80 != 0, n, t, s)
    }
    private static let codecs = [0: "PCMU", 3: "GSM", 8: "PCMA", 9: "G.722", 13: "comfort noise", 18: "G.729", 26: "JPEG", 31: "H.261", 34: "H.263"]
    var codec: String { Self.codecs[type] ?? "payload type \(type)" }
    /// Ticks per second. Of the numbers given out per call it is not known.
    var clock: Double? { [0, 3, 8, 9, 13, 18].contains(type) ? 8000 : [26, 31, 34].contains(type) ? 90_000 : nil }
}

/// Packets, losses and jitter (RFC 3550) of the streams in one conversation.
public struct RTPStats: Sendable {
    private struct Stream { var codec: String, first: Int, highest: Int, count = 1, jitter: Double?, last: (time: Int, at: Date) }
    private struct Key: Hashable { var fromClient: Bool, stream: Int }
    private var streams: [Key: Stream] = [:]
    public init() {}

    public mutating func add(_ d: Data, fromClient: Bool, at: Date) {
        guard Datagram.kind(d) == "rtp", let p = RTPHeader(d) else { return }
        let key = Key(fromClient: fromClient, stream: p.stream)
        guard var s = streams[key] else {
            // What only looks like RTP would make a stream per packet.
            if streams.count < 32 { streams[key] = Stream(codec: p.codec, first: p.number, highest: p.number, jitter: p.clock.map { _ in 0 }, last: (p.time, at)) }
            return
        }
        s.count += 1
        // The number has 16 bits and starts again after them.
        let step = (p.number - s.highest) & 0xFFFF
        if step < 0x8000 { s.highest += step }
        if let clock = p.clock {
            // The time stamp has 32 bits, starts anywhere and also goes round.
            let ticks = Double(Int32(truncatingIfNeeded: p.time - s.last.time))
            s.jitter = (s.jitter ?? 0) + (abs(at.timeIntervalSince(s.last.at) - ticks / clock) * 1000 - (s.jitter ?? 0)) / 16
            s.last = (p.time, at)
        }
        streams[key] = s
    }

    public var text: String? {
        let real = streams.filter { $0.value.count > 1 }.sorted { ($0.key.fromClient ? 0 : 1, $0.key.stream) < ($1.key.fromClient ? 0 : 1, $1.key.stream) }
        guard !real.isEmpty else { return nil }
        return real.map { k, s in
            let expected = s.highest - s.first + 1, lost = max(0, expected - s.count)
            return "RTP \(k.fromClient ? "sent" : "received"): \(s.codec), \(s.count) packets, \(lost) lost" + (lost > 0 ? String(format: " (%.1f%%)", Double(lost) * 100 / Double(expected)) : "")
                + (s.jitter.map { String(format: ", jitter %.0f ms", $0) } ?? "")
        }.joined(separator: "; ")
    }
}
