import Foundation

/// What a ClientHello says: the server name and the protocols the client offers.
struct ClientHello {
    var serverName: String?
    var protocols: [String] = []
    private var suites: [Int] = []
    private var extensions: [Int] = []
    /// Whether the client accepts TLS before 1.2. One that does not list its versions may.
    private(set) var takesOldTLS = true

    /// The same for every connection of one TLS library with one configuration, so mostly for one program.
    /// Sorted, because browsers shuffle; without what depends on the server name, on an earlier session or on chance.
    var fingerprint: String {
        func hex(_ list: [Int]) -> String { list.sorted().map { String($0, radix: 16) }.joined(separator: ".") }
        // Server name, padding, session ticket, pre-shared key, early data, cookie.
        return hex(suites) + "/" + hex(extensions.filter { ![0, 21, 35, 41, 42, 44].contains($0) })
    }
    /// Values that mean nothing, sent at random to keep servers tolerant (RFC 8701).
    private static func isGrease(_ v: Int) -> Bool { v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff }

    static func looksLikeTLS(_ d: Data) -> Bool { d.count >= 3 && d[d.startIndex] == 0x16 && d[d.startIndex + 1] == 0x03 }

    /// The handshake message may span records; nil until it is whole.
    static func handshakeBytes(_ data: Data) -> [UInt8]? {
        let d = [UInt8](data)
        var i = 0, out: [UInt8] = []
        while i + 5 <= d.count, d[i] == 0x16 {
            let n = Int(d[i + 3]) << 8 | Int(d[i + 4])
            guard i + 5 + n <= d.count else { return nil }
            out += d[(i + 5)..<(i + 5 + n)]
            i += 5 + n
            if out.count >= 4, out.count >= 4 + (Int(out[1]) << 16 | Int(out[2]) << 8 | Int(out[3])) { return out }
        }
        return nil
    }

    init?(_ data: Data) {
        guard let b = Self.handshakeBytes(data), b.first == 1 else { return nil }
        var i = 4 + 2 + 32
        func u8() -> Int? { guard i < b.count else { return nil }; defer { i += 1 }; return Int(b[i]) }
        func u16() -> Int? { guard i + 1 < b.count else { return nil }; defer { i += 2 }; return Int(b[i]) << 8 | Int(b[i + 1]) }
        guard let session = u8() else { return nil }
        i += session
        guard let length = u16(), i + length <= b.count else { return nil }
        for _ in 0..<(length / 2) { if let s = u16(), !Self.isGrease(s) { suites.append(s) } }
        i += length % 2
        guard let compression = u8() else { return nil }
        i += compression
        guard let total = u16() else { return }
        let end = min(b.count, i + total)
        while i + 4 <= end, let type = u16(), let length = u16() {
            let next = i + length
            guard next <= end else { return }
            if !Self.isGrease(type) { extensions.append(type) }
            if type == 0, length > 5 {
                let n = Int(b[i + 3]) << 8 | Int(b[i + 4])
                // No host has a longer name, and ours would not fit into a certificate.
                if b[i + 2] == 0, n <= 255, i + 5 + n <= next { serverName = String(decoding: b[(i + 5)..<(i + 5 + n)], as: UTF8.self).lowercased() }
            } else if type == 43, length > 2 {
                takesOldTLS = stride(from: i + 1, to: next - 1, by: 2).contains { [0x0301, 0x0302].contains(Int(b[$0]) << 8 | Int(b[$0 + 1])) }
            } else if type == 16 {
                var j = i + 2
                while j < next {
                    let n = Int(b[j])
                    guard j + 1 + n <= next else { break }
                    protocols.append(String(decoding: b[(j + 1)..<(j + 1 + n)], as: UTF8.self))
                    j += 1 + n
                }
            }
            i = next
        }
    }
}
