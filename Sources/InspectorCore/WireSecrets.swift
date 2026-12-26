import Foundation

/// Finds the password in what a client sends in protocols that are no HTTP and no mail, and puts asterisks over it, one for each byte: lengths
/// inside the protocol stay right, and the rest can still be read. Answers to a challenge (MySQL, SCRAM) are no passwords and stay.
enum WireSecrets {
    static func hide(_ sent: Data, scheme: String) -> Data {
        guard let find = finders[scheme] else { return sent }
        var b = [UInt8](sent)
        let ranges = find(b)
        if ranges.isEmpty { return sent }
        for r in ranges { for i in r.clamped(to: 0..<b.count) { b[i] = 0x2A } }
        return Data(b)
    }

    /// A password may be spread over several messages: looked for in all that the client sent.
    static func hide(_ frames: [Frame], scheme: String) -> [Frame] {
        guard finders[scheme] != nil else { return frames }
        func isSent(_ f: Frame) -> Bool { f.fromClient && !["end", "close", "ping", "pong"].contains(f.kind) }
        let all = frames.filter(isSent).reduce(into: Data()) { $0 += $1.data }, hidden = hide(all, scheme: scheme)
        guard hidden != all else { return frames }
        var at = 0
        return frames.map { f in
            guard isSent(f) else { return f }
            var f = f
            defer { at += f.data.count }
            f.data = Data(hidden.dropFirst(at).prefix(f.data.count))
            return f
        }
    }

    static func scheme(of e: Exchange) -> String { Conversation.isMQTT(e) ? "mqtt" : e.proto.isHTTP || e.proto.isMail ? "" : e.scheme }

    private static let finders: [String: @Sendable ([UInt8]) -> [Range<Int>]] = [
        "ftp": { text(ftp, $0) }, "redis": { text(redis, $0) + text(redisLine, $0) }, "nats": { text(nats, $0) }, "xmpp": { text(xmpp, $0) },
        "mqtt": mqtt, "postgres": postgres, "amqp": amqp,
    ]

    private static let ftp = try! NSRegularExpression(pattern: #"(?im)^(?:PASS|ACCT)[ \t]([^\r\n]+)"#)
    /// `AUTH password`, `AUTH user password`, also inside `HELLO`.
    private static let redis = try! NSRegularExpression(pattern: #"(?i)\r\n\$4\r\nAUTH\r\n\$\d{1,6}\r\n([^\r\n]*)(?:\r\n\$\d{1,6}\r\n([^\r\n]*))?"#)
    private static let redisLine = try! NSRegularExpression(pattern: #"(?im)^AUTH[ \t]([^\r\n]+)"#)
    private static let nats = try! NSRegularExpression(pattern: #"(?i)"(?:pass|auth_token|jwt)"\s*:\s*"((?:[^"\\\r\n]|\\.){0,8192})"#)
    private static let xmpp = try! NSRegularExpression(pattern: #"(?i)<(?:auth|response|password)\b[^<>]*>([^<]+)"#)

    private static func text(_ e: NSRegularExpression, _ b: [UInt8]) -> [Range<Int>] {
        // Every byte is one character, so that places in the text are places in the bytes.
        guard let s = String(bytes: b, encoding: .isoLatin1) else { return [] }
        return e.matches(in: s, range: NSRange(location: 0, length: b.count)).flatMap { m in (1..<m.numberOfRanges).compactMap { Range(m.range(at: $0)) } }
    }

    private static func number(_ b: [UInt8], _ i: Int, _ size: Int) -> Int? { i >= 0 && i + size <= b.count ? b[i..<(i + size)].reduce(0) { $0 << 8 | Int($1) } : nil }

    /// The password is the last field of the first packet, CONNECT.
    @Sendable private static func mqtt(_ b: [UInt8]) -> [Range<Int>] {
        guard b.first.map({ $0 >> 4 == 1 }) == true else { return [] }
        var i = 1
        func variable() -> Int? {
            var value = 0
            for shift in 0..<4 {
                guard i < b.count else { return nil }
                let x = Int(b[i])
                i += 1
                value |= (x & 0x7F) << (7 * shift)
                if x & 0x80 == 0 { return value }
            }
            return nil
        }
        func skip() -> Bool { guard let n = number(b, i, 2) else { return false }; i += 2 + n; return i <= b.count }
        guard let length = variable() else { return [] }
        let end = i + length
        guard skip(), i + 4 <= b.count else { return [] }
        let version = b[i], flags = b[i + 1]
        i += 4
        func properties() -> Bool { if version < 5 { return true }; guard let n = variable() else { return false }; i += n; return i <= b.count }
        guard flags & 0x40 != 0, properties(), skip() else { return [] }
        if flags & 4 != 0 { guard properties(), skip(), skip() else { return [] } }
        if flags & 0x80 != 0 { guard skip() else { return [] } }
        return i + 2 < end ? [(i + 2)..<end] : []
    }

    /// Messages have a type and a length; the first ones, for TLS and with the names, only a length.
    @Sendable private static func postgres(_ b: [UInt8]) -> [Range<Int>] {
        var i = 0, out: [Range<Int>] = []
        while let n = number(b, i, 4), n >= 8, b[i] == 0 {
            let isStart = number(b, i + 4, 4) == 0x0003_0000
            i += n
            if isStart { break }
        }
        // Several in a row when the server asks again; the first query ends it.
        while i < b.count, b[i] == 0x70, let n = number(b, i + 1, 4), n >= 4 {
            if n > 4 { out.append((i + 5)..<(i + 1 + n)) }
            i += 1 + n
        }
        return out
    }

    /// The answer of the mechanism PLAIN: nothing, user and password, each after a zero.
    @Sendable private static func amqp(_ b: [UInt8]) -> [Range<Int>] {
        let word: [UInt8] = [5] + Array("PLAIN".utf8)
        // It is in the client's first messages.
        guard let at = (0..<max(0, min(b.count, 64 * 1024) - word.count)).first(where: { b[$0] == 5 && b[$0..<($0 + word.count)].elementsEqual(word) }),
              let n = number(b, at + word.count, 4) else { return [] }
        let start = at + word.count + 4, end = min(b.count, start + n)
        guard start < end, let last = b[start..<end].lastIndex(of: 0), last + 1 < end else { return [] }
        return [(last + 1)..<end]
    }
}

extension Redactor {
    /// What a client sent in a protocol of its own, with its password under asterisks.
    public static func sent(_ d: Data, of e: Exchange) -> Data { WireSecrets.hide(d, scheme: WireSecrets.scheme(of: e)) }
    public static func frames(_ f: [Frame], of e: Exchange) -> [Frame] { WireSecrets.hide(f, scheme: WireSecrets.scheme(of: e)) }
}
