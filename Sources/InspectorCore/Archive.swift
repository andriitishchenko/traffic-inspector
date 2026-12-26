import CommonCrypto
import CryptoKit
import Foundation

/// A session file encrypted with a password, for sending to someone.
/// Layout: magic, 16-byte salt, 4-byte iteration count, then AES-256-GCM chunks, each with its length. The chunk's index
/// and whether it is the last are authenticated, so chunks cannot be reordered, dropped or cut off.
public enum SessionArchive {
    static let magic = Data("TISENC1\n".utf8)
    private static let chunk = 4 * 1024 * 1024
    private static let iterations: UInt32 = 600_000

    public static func isEncrypted(_ url: URL) -> Bool {
        guard let h = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? h.close() }
        return (try? h.read(upToCount: magic.count)) == magic
    }

    public static func encrypt(_ source: URL, to target: URL, password: String) throws {
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        var salt = Data(count: 16)
        guard salt.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }) == errSecSuccess else {
            throw StoreError("No random numbers")
        }
        guard FileManager.default.createFile(atPath: target.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw StoreError("Cannot write \(target.lastPathComponent)")
        }
        let output = try FileHandle(forWritingTo: target)
        defer { try? output.close() }
        let key = try derive(password, salt, iterations)
        try output.write(contentsOf: magic + salt + bytes(iterations))
        var index: UInt32 = 0
        var next = try input.read(upToCount: chunk) ?? Data()
        while true {
            let current = next
            next = try input.read(upToCount: chunk) ?? Data()
            let sealed = try AES.GCM.seal(current, using: key, authenticating: bytes(index) + Data([next.isEmpty ? 1 : 0])).combined!
            try output.write(contentsOf: bytes(UInt32(sealed.count)) + sealed)
            index += 1
            if next.isEmpty { return }
        }
    }

    public static func decrypt(_ source: URL, to target: URL, password: String) throws {
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        guard let head = try input.read(upToCount: magic.count + 20), head.count == magic.count + 20, head.starts(with: magic) else {
            throw StoreError("Not an encrypted session")
        }
        let rounds = number(head.suffix(4))
        guard rounds >= 100_000, rounds <= 10_000_000 else { throw StoreError("Damaged file") }
        let key = try derive(password, Data(head[magic.count..<(magic.count + 16)]), rounds)
        guard FileManager.default.createFile(atPath: target.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw StoreError("Cannot write \(target.lastPathComponent)")
        }
        let output = try FileHandle(forWritingTo: target)
        defer { try? output.close() }
        do {
            var index: UInt32 = 0
            var length = try input.read(upToCount: 4) ?? Data()
            while true {
                guard length.count == 4, number(length) <= chunk + 64, let sealed = try input.read(upToCount: Int(number(length))) else {
                    throw StoreError("Damaged file")
                }
                length = try input.read(upToCount: 4) ?? Data()
                let last = length.isEmpty
                guard let plain = try? AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: key,
                                                    authenticating: bytes(index) + Data([last ? 1 : 0])) else {
                    throw StoreError(index == 0 ? "Wrong password" : "Damaged file")
                }
                try output.write(contentsOf: plain)
                index += 1
                if last { return }
            }
        } catch {
            try? FileManager.default.removeItem(at: target)
            throw error
        }
    }

    private static func derive(_ password: String, _ salt: Data, _ rounds: UInt32) throws -> SymmetricKey {
        guard !password.isEmpty else { throw StoreError("Password is empty") }
        var out = [UInt8](repeating: 0, count: 32)
        let status = salt.withUnsafeBytes {
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count, $0.bindMemory(to: UInt8.self).baseAddress!, salt.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), rounds, &out, 32)
        }
        guard status == kCCSuccess else { throw StoreError("Key derivation failed") }
        return SymmetricKey(data: out)
    }
    private static func bytes(_ v: UInt32) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
    private static func number(_ d: Data) -> UInt32 { d.reduce(0) { $0 << 8 | UInt32($1) } }
}
