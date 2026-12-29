import Foundation

/// The sidebar's tree: hosts with their paths, or apps and devices with their hosts.
public struct TrafficGroup: Identifiable, Hashable, Sendable {
    public var id: String
    public var title: String
    public var count: Int
    public var failures: Int
    public var children: [TrafficGroup]?

    /// `id` is made of the keys on the way down, so a selection survives new traffic: `belongs` tells what is in it.
    public static func build(_ exchanges: [Exchange], by grouping: Grouping) -> [TrafficGroup] {
        guard grouping != .none else { return [] }
        var tree: [String: [String: (count: Int, failures: Int)]] = [:]
        for e in exchanges {
            let k = keys(e, grouping)
            var entry = tree[k.0, default: [:]][k.1] ?? (0, 0)
            entry.count += 1
            if e.isFailure { entry.failures += 1 }
            tree[k.0, default: [:]][k.1] = entry
        }
        return tree.map { top, inner in
            let children = inner.map { key, n in
                TrafficGroup(id: top + "\u{1}" + key, title: key.isEmpty ? "/" : key, count: n.count, failures: n.failures, children: nil)
            }.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
            return TrafficGroup(id: top, title: top, count: children.reduce(0) { $0 + $1.count }, failures: children.reduce(0) { $0 + $1.failures }, children: children)
        }.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    static func keys(_ e: Exchange, _ grouping: Grouping) -> (String, String) {
        switch grouping {
        case .domain, .none:
            // The first two parts of the path: enough to tell APIs apart without a line per identifier.
            return (e.host, "/" + e.path.split(separator: "/").prefix(2).joined(separator: "/"))
        case .app: return (e.source.name, e.host)
        case .format: return (e.api?.format ?? e.proto.rawValue, e.api?.operation ?? e.host)
        case .chain: return (e.api?.chain ?? "In no chain", e.api?.chain == nil ? e.host : e.api?.operation ?? e.host)
        case .device: return (e.source.deviceLabel ?? "This Mac", e.host)
        }
    }

    public static func belongs(_ e: Exchange, to id: String, by grouping: Grouping) -> Bool {
        let k = keys(e, grouping)
        return id == k.0 || id == k.0 + "\u{1}" + k.1
    }
}

extension Exchange {
    public var isFailure: Bool { error != nil || api?.error != nil || (status ?? 0) >= 400 || interception == .refusedByApp || interception == .failed }
}

/// Lines of two texts side by side, for comparing two requests or an edited message with the original.
public enum TextDiff {
    /// `cut`: says how many lines are left out here.
    public enum Kind: Sendable { case same, removed, added, cut }
    public struct Line: Identifiable, Sendable {
        public var id: Int
        public var kind: Kind
        public var text: String
    }
    /// `limit`: for the part that differs, and for the equal lines before and after it.
    public static func lines(_ a: String, _ b: String, limit: Int = 5000) -> [Line] {
        let one = a.components(separatedBy: "\n"), two = b.components(separatedBy: "\n")
        var start = 0, end = 0
        while start < one.count, start < two.count, one[start] == two[start] { start += 1 }
        while end < one.count - start, end < two.count - start, one[one.count - 1 - end] == two[two.count - 1 - end] { end += 1 }
        let old = Array(one[start..<(one.count - end)].prefix(limit)), new = Array(two[start..<(two.count - end)].prefix(limit))
        var removed = Set<Int>(), added = Set<Int>()
        for change in new.difference(from: old) {
            switch change {
            case .remove(let i, _, _): removed.insert(i)
            case .insert(let i, _, _): added.insert(i)
            }
        }
        var out: [Line] = [], i = 0, j = 0
        func add(_ kind: Kind, _ text: String) { out.append(Line(id: out.count, kind: kind, text: text)) }
        if start > limit { add(.cut, "\(start - limit) equal lines") }
        one[..<start].suffix(limit).forEach { add(.same, $0) }
        while i < old.count || j < new.count {
            if i < old.count, removed.contains(i) { add(.removed, old[i]); i += 1 }
            else if j < new.count, added.contains(j) { add(.added, new[j]); j += 1 }
            else { add(.same, i < old.count ? old[i] : new[j]); i += 1; j += 1 }
        }
        let left = max(one.count, two.count) - start - end - limit
        if left > 0 { add(.cut, "\(left) more lines, which were not compared") }
        one.suffix(end).prefix(limit).forEach { add(.same, $0) }
        if end > limit { add(.cut, "\(end - limit) equal lines") }
        return out
    }
}

/// Reads protobuf without its schema: field numbers, and the most likely meaning of each value.
public enum Protobuf {
    /// Nil when the bytes are not protobuf.
    public static func describe(_ data: Data, depth: Int = 0) -> String? {
        guard !data.isEmpty, depth < 16 else { return nil }
        let b = [UInt8](data)
        var i = 0, lines: [String] = []
        let indent = String(repeating: "  ", count: depth)
        func varint() -> UInt64? {
            var v: UInt64 = 0, shift: UInt64 = 0
            while i < b.count, shift < 64 {
                let x = b[i]
                i += 1
                v |= UInt64(x & 0x7F) << shift
                if x & 0x80 == 0 { return v }
                shift += 7
            }
            return nil
        }
        while i < b.count {
            guard let key = varint(), key >> 3 > 0, key >> 3 < 1 << 29 else { return nil }
            let field = key >> 3
            switch key & 7 {
            case 0:
                guard let v = varint() else { return nil }
                lines.append("\(indent)\(field): \(v)")
            case 1, 5:
                let n = key & 7 == 1 ? 8 : 4
                guard i + n <= b.count else { return nil }
                let bits = b[i..<(i + n)].reversed().reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
                i += n
                lines.append("\(indent)\(field): \(n == 8 ? "\(Double(bitPattern: bits))" : "\(Float(bitPattern: UInt32(bits)))") (0x\(String(bits, radix: 16)))")
            case 2:
                guard let n = varint(), n <= UInt64(b.count - i) else { return nil }
                let part = Data(b[i..<(i + Int(n))])
                i += Int(n)
                // A message with a text of 32 to 126 bytes first, an identifier say, would pass for text itself: its length is a printable character.
                let nested = part.first == 0x0A ? describe(part, depth: depth + 1) : nil
                if nested == nil, let text = String(data: part, encoding: .utf8), !text.unicodeScalars.contains(where: { $0.value < 32 && ![9, 10, 13].contains($0.value) }) {
                    lines.append("\(indent)\(field): \"\(text)\"")
                } else if let inner = nested ?? (part.first == 0x0A ? nil : describe(part, depth: depth + 1)) {
                    lines.append("\(indent)\(field) {\n\(inner)\n\(indent)}")
                } else {
                    lines.append("\(indent)\(field): <\(part.count) bytes> \(part.prefix(32).map { String(format: "%02x", $0) }.joined())")
                }
            default: return nil
            }
        }
        return lines.joined(separator: "\n")
    }

    /// gRPC puts a flag and a length before every message.
    public static func describeGRPC(_ data: Data, encoding: String? = nil) -> String? {
        // `room`: for all messages together, or many small ones could unpack to more than there is memory.
        var rest = data[...], out: [String] = [], room = 32 << 20
        while rest.count >= 5 {
            let h = [UInt8](rest.prefix(5)), n = h[1...].reduce(0) { $0 << 8 | Int($1) }
            // The body is cut at the size limit, and a call may end in the middle of a message: those before it are still worth showing.
            guard rest.count >= 5 + n else { return out.isEmpty || h[0] & 0x7E != 0 ? nil : out.joined(separator: "\n") + "\n‹message \(out.count + 1) is cut: \(rest.count - 5) of \(n) bytes›" }
            var message = Data(rest.dropFirst(5).prefix(n)), packed = h[0] == 1
            if packed, room > 0, let encoding, encoding != "identity", ContentCoding.canDecode(encoding) {
                let open = ContentCoding.decode(message, encoding: encoding, limit: min(room, 16 << 20))
                room -= open.count
                if open != message { message = open; packed = false }
            }
            out.append("message \(out.count + 1)\(packed ? " (compressed)" : "") {\n\(packed ? "<\(n) bytes>" : describe(message, depth: 1) ?? (n == 0 ? "" : "<\(n) bytes>"))\n}")
            rest = rest.dropFirst(5 + n)
        }
        return out.isEmpty ? nil : out.joined(separator: "\n") + (rest.isEmpty ? "" : "\n‹\(rest.count) more bytes›")
    }
}

public enum HexDump {
    public static func text(_ data: Data, limit: Int = 64 * 1024) -> String {
        let b = [UInt8](data.prefix(limit))
        var out = stride(from: 0, to: b.count, by: 16).map { i -> String in
            let row = b[i..<min(i + 16, b.count)]
            let hex = row.map { String(format: "%02x", $0) }.joined(separator: " ").padding(toLength: 48, withPad: " ", startingAt: 0)
            return String(format: "%08x  ", i) + hex + "  " + String(row.map { (32..<127).contains($0) ? Character(UnicodeScalar($0)) : "." })
        }
        if data.count > limit { out.append("… \(data.count - limit) more bytes") }
        return out.joined(separator: "\n")
    }
}

/// Counts per host, app, status and so on.
public enum TrafficSummary {
    public enum Key: String, CaseIterable, Sendable { case domain, app, device, path, method, status, type, proto, interception, finding, rule, error, format, operation, chain, noise }
    public struct Row: Sendable, Hashable {
        public var key: String
        public var count = 0
        public var failures = 0
        public var sent = 0
        public var received = 0
        public var milliseconds: Int?
    }

    static func keys(_ e: Exchange, _ key: Key) -> [String] {
        switch key {
        case .domain: return [e.host]
        case .app: return [e.source.name]
        case .device: return [e.source.deviceLabel ?? "This Mac"]
        case .path: return [e.host + e.path]
        case .method: return [e.method]
        case .status: return [e.status.map(String.init) ?? "none"]
        case .type: return [e.response.contentType?.split(separator: ";").first.map(String.init) ?? "none"]
        case .proto: return [e.proto.rawValue]
        case .interception: return [e.interception.rawValue]
        case .finding: return e.findings
        case .rule: return e.appliedRules
        case .error: return (e.error ?? e.api?.error).map { [$0] } ?? []
        case .format: return [e.api?.format ?? "none"]
        case .operation: return e.api.flatMap { a in a.operation.map { ["\(a.format) \($0)"] } } ?? []
        case .chain: return [e.api?.chain ?? "none"]
        case .noise: return [NoiseKind.of(e)?.rawValue ?? "none"]
        }
    }

    /// Largest groups first. An exchange may be in several (findings, rules) or in none.
    public static func rows(_ exchanges: [Exchange], by key: Key) -> [Row] {
        var rows: [String: Row] = [:], times: [String: (total: Double, n: Int)] = [:]
        for e in exchanges {
            for k in keys(e, key) {
                var r = rows[k] ?? Row(key: k)
                r.count += 1
                if e.isFailure { r.failures += 1 }
                r.sent = r.sent.capped(plus: e.request.bodySize)
                r.received = r.received.capped(plus: e.response.bodySize)
                rows[k] = r
                if let d = e.duration { let t = times[k] ?? (0, 0); times[k] = (t.total + d, t.n + 1) }
            }
        }
        return rows.values.map { r in
            var r = r
            r.milliseconds = times[r.key].map { Exchange.milliseconds($0.total / Double($0.n)) }
            return r
        }.sorted { ($1.count, $0.key) < ($0.count, $1.key) }
    }
}
