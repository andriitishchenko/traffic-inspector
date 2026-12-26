import CryptoKit
import Foundation

/// BLAKE2s (RFC 7693), which WireGuard is built on and CryptoKit does not have.
enum BLAKE2s {
    private static let iv: [UInt32] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    static func hash(_ message: Data, key: Data = Data(), length: Int = 32) -> Data {
        var h = iv
        h[0] ^= 0x01010000 ^ UInt32(key.count) << 8 ^ UInt32(length)
        var input = key.isEmpty ? [] : [UInt8](key) + [UInt8](repeating: 0, count: 64 - key.count)
        input += message
        if input.isEmpty { input = [UInt8](repeating: 0, count: 64) }
        let total = key.isEmpty ? message.count : 64 + message.count
        var offset = 0
        while offset < input.count {
            let last = offset + 64 >= input.count
            var m = [UInt32](repeating: 0, count: 16)
            for i in 0..<min(64, input.count - offset) { m[i / 4] |= UInt32(input[offset + i]) << (8 * UInt32(i % 4)) }
            offset += 64
            compress(&h, m, counter: UInt64(last ? total : offset), last: last)
        }
        return Data(h.flatMap { w in (0..<4).map { UInt8(truncatingIfNeeded: w >> (8 * UInt32($0))) } }.prefix(length))
    }

    private static func compress(_ h: inout [UInt32], _ m: [UInt32], counter: UInt64, last: Bool) {
        var v = h + iv
        v[12] ^= UInt32(truncatingIfNeeded: counter)
        v[13] ^= UInt32(truncatingIfNeeded: counter >> 32)
        if last { v[14] = ~v[14] }
        func rotate(_ x: UInt32, _ n: UInt32) -> UInt32 { x >> n | x << (32 - n) }
        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x; v[d] = rotate(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]; v[b] = rotate(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y; v[d] = rotate(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]; v[b] = rotate(v[b] ^ v[c], 7)
        }
        for s in sigma {
            g(0, 4, 8, 12, m[s[0]], m[s[1]]); g(1, 5, 9, 13, m[s[2]], m[s[3]]); g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]]); g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }

    static func hmac(key: Data, _ message: Data) -> Data {
        let k = [UInt8](key) + [UInt8](repeating: 0, count: 64 - key.count)
        return hash(Data(k.map { $0 ^ 0x5C }) + hash(Data(k.map { $0 ^ 0x36 }) + message))
    }

    /// HKDF with this hash; WireGuard's KDF1…3.
    static func kdf(_ key: Data, _ input: Data, _ count: Int) -> [Data] {
        let secret = hmac(key: key, input)
        var out: [Data] = []
        for i in 1...count { out.append(hmac(key: secret, (out.last ?? Data()) + [UInt8(i)])) }
        return out
    }
}
