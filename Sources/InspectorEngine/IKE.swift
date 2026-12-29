import CommonCrypto
import CryptoKit
import Foundation
import InspectorCore

// IKEv2 (RFC 7296) as far as the VPN clients built into iOS, macOS and Android need it. Pure: bytes in, bytes out.

/// One payload of an IKE message.
struct IKEPayload {
    enum Kind { static let sa: UInt8 = 33, ke: UInt8 = 34, idi: UInt8 = 35, idr: UInt8 = 36, auth: UInt8 = 39, nonce: UInt8 = 40, notify: UInt8 = 41, delete: UInt8 = 42,
                           tsi: UInt8 = 44, tsr: UInt8 = 45, sealed: UInt8 = 46, configuration: UInt8 = 47 }
    var kind: UInt8
    var body: Data
    var critical = false

    init(_ kind: UInt8, _ body: Data) { self.kind = kind; self.body = body }

    /// The chain of payloads that starts with `first`. Throws when lengths do not add up.
    static func parse(first: UInt8, _ d: Data) throws -> [IKEPayload] {
        let d = Data(d)
        var out: [IKEPayload] = [], kind = first, i = 0
        while kind != 0 {
            guard i + 4 <= d.count, out.count < 64 else { throw IKEError.malformed }
            let length = Int(d.be16(i + 2))
            guard length >= 4, i + length <= d.count else { throw IKEError.malformed }
            var p = IKEPayload(kind, Data(d[(i + 4)..<(i + length)]))
            p.critical = d[i + 1] & 0x80 != 0
            out.append(p)
            // What follows an encrypted payload's header is the kind of its first inner payload.
            if kind == Kind.sealed { out[out.count - 1].inner = d[i]; return out }
            kind = d[i]
            i += length
        }
        return out
    }
    /// For an encrypted payload: the kind of the first one inside.
    var inner: UInt8 = 0

    static func write(_ list: [IKEPayload]) -> Data {
        var d = Data()
        for (i, p) in list.enumerated() {
            d += [i + 1 < list.count ? list[i + 1].kind : 0, 0]
            d.add16(UInt16(4 + p.body.count))
            d += p.body
        }
        return d
    }

    static func notify(_ type: UInt16, _ data: Data = Data(), spi: Data = Data(), proto: UInt8 = 0) -> IKEPayload {
        var b = Data([proto, UInt8(spi.count)])
        b.add16(type)
        return IKEPayload(Kind.notify, b + spi + data)
    }
    /// Type, SPI and data of a notification.
    var notification: (type: UInt16, spi: Data, data: Data)? {
        guard kind == Kind.notify, body.count >= 4, body.count >= 4 + Int(body[1]) else { return nil }
        return (body.be16(2), Data(body[4..<(4 + Int(body[1]))]), Data(body[(4 + Int(body[1]))...]))
    }
}

enum IKEError: Error { case malformed, notFound, wrongKey }

enum IKENotify {
    static let unsupportedCritical: UInt16 = 1, invalidSyntax: UInt16 = 7, noProposal: UInt16 = 14, invalidKE: UInt16 = 17, authenticationFailed: UInt16 = 24, tsUnacceptable: UInt16 = 38
    static let childNotFound: UInt16 = 44, natSource: UInt16 = 16388, natDestination: UInt16 = 16389, rekey: UInt16 = 16393
}

struct IKEHeader {
    static let size = 28
    var initiator: Data, responder: Data
    var first: UInt8, exchange: UInt8, flags: UInt8
    var id: UInt32, length: Int
    var isResponse: Bool { flags & 0x20 != 0 }

    init(initiator: Data, responder: Data, exchange: UInt8, flags: UInt8, id: UInt32) {
        self.initiator = initiator; self.responder = responder; self.exchange = exchange; self.flags = flags; self.id = id
        first = 0; length = 0
    }
    init?(_ d: Data) {
        guard d.count >= Self.size, d[17] >> 4 == 2 else { return nil }
        initiator = Data(d[0..<8]); responder = Data(d[8..<16])
        first = d[16]; exchange = d[18]; flags = d[19]
        id = d.be32(20); length = Int(d.be32(24))
        guard length == d.count else { return nil }
    }
    func bytes(first: UInt8, length: Int) -> Data {
        var d = initiator + responder + [first, 0x20, exchange, flags]
        d.add32(id)
        d.add32(UInt32(length))
        return d
    }
}

/// What both sides agreed on for encryption and integrity, for the IKE messages or for the packets.
struct IKESuite: Equatable {
    enum Encryption: Equatable { case gcm, cbc }
    var encryption: Encryption
    var keyBits: Int
    var prf = IKEPRF.sha256
    var group: UInt16 = 0

    /// AES-GCM takes four bytes of the key material as salt; AES-CBC has a separate integrity key (HMAC-SHA-256).
    var keyLength: Int { keyBits / 8 + (encryption == .gcm ? 4 : 0) }
    var integrityLength: Int { encryption == .gcm ? 0 : 32 }
    var ivLength: Int { encryption == .gcm ? 8 : 16 }
    static let tagLength = 16
}

enum IKEPRF: UInt16 {
    case sha256 = 5, sha384 = 6, sha512 = 7
    var length: Int { self == .sha256 ? 32 : self == .sha384 ? 48 : 64 }

    func callAsFunction(_ key: Data, _ data: Data) -> Data {
        let k = SymmetricKey(data: key)
        switch self {
        case .sha256: return Data(HMAC<SHA256>.authenticationCode(for: data, using: k))
        case .sha384: return Data(HMAC<SHA384>.authenticationCode(for: data, using: k))
        case .sha512: return Data(HMAC<SHA512>.authenticationCode(for: data, using: k))
        }
    }
    /// prf+ (RFC 7296, 2.13).
    func expand(_ key: Data, _ seed: Data, _ count: Int) -> Data {
        var out = Data(), last = Data(), n: UInt8 = 1
        while out.count < count { last = self(key, last + seed + [n]); out += last; n += 1 }
        return Data(out.prefix(count))
    }
}

/// One direction of encryption: seals or opens with the keys it was made with.
struct IKECipher {
    let suite: IKESuite
    private let key: Data, salt: Data, integrity: Data

    init(_ suite: IKESuite, key: Data, integrity: Data) {
        self.suite = suite
        self.key = Data(key.prefix(suite.keyBits / 8))
        salt = Data(key.dropFirst(suite.keyBits / 8))
        self.integrity = integrity
    }

    /// The padding so that text, padding and `extra` more bytes fill whole blocks.
    func padding(for count: Int, extra: Int) -> Int {
        let block = suite.encryption == .gcm ? 4 : 16
        return (block - (count + extra) % block) % block
    }

    /// `head` is authenticated but not encrypted. Gives IV, ciphertext and tag. `counter` must never repeat for one key.
    func seal(_ text: Data, head: Data, counter: UInt64) throws -> Data {
        switch suite.encryption {
        case .gcm:
            let iv = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
            let box = try AES.GCM.seal(text, using: SymmetricKey(data: key), nonce: .init(data: salt + iv), authenticating: head)
            return iv + box.ciphertext + box.tag
        case .cbc:
            let iv = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
            let sealed = iv + (try cbc(CCOperation(kCCEncrypt), text, iv))
            return sealed + IKEPRF.sha256(integrity, head + sealed).prefix(IKESuite.tagLength)
        }
    }

    func open(_ d: Data, head: Data) throws -> Data {
        let d = Data(d), n = suite.ivLength
        guard d.count >= n + IKESuite.tagLength else { throw IKEError.malformed }
        let iv = Data(d[0..<n]), text = Data(d[n..<(d.count - IKESuite.tagLength)]), tag = Data(d.suffix(IKESuite.tagLength))
        switch suite.encryption {
        case .gcm: return try AES.GCM.open(.init(nonce: .init(data: salt + iv), ciphertext: text, tag: tag), using: SymmetricKey(data: key), authenticating: head)
        case .cbc:
            let ours = IKEPRF.sha256(integrity, head + iv + text).prefix(IKESuite.tagLength)
            guard zip(ours, tag).reduce(UInt8(0), { $0 | $1.0 ^ $1.1 }) == 0, text.count % 16 == 0 else { throw IKEError.wrongKey }
            return try cbc(CCOperation(kCCDecrypt), text, iv)
        }
    }

    private func cbc(_ operation: CCOperation, _ d: Data, _ iv: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: d.count), moved = 0
        let status = CCCrypt(operation, CCAlgorithm(kCCAlgorithmAES), 0, [UInt8](key), key.count, [UInt8](iv), [UInt8](d), d.count, &out, out.count, &moved)
        guard status == kCCSuccess, moved == d.count else { throw IKEError.malformed }
        return Data(out)
    }
}

/// The groups for the key agreement that CryptoKit has.
enum IKEGroup {
    static let preferred: UInt16 = 31
    static func isSupported(_ g: UInt16) -> Bool { [19, 20, 31].contains(g) }

    /// Our public value and the shared secret for theirs.
    static func agree(_ group: UInt16, _ theirs: Data) throws -> (own: Data, secret: Data) {
        switch group {
        case 19:
            let k = P256.KeyAgreement.PrivateKey()
            return (k.publicKey.rawRepresentation, try k.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: theirs)).withUnsafeBytes { Data($0) })
        case 20:
            let k = P384.KeyAgreement.PrivateKey()
            return (k.publicKey.rawRepresentation, try k.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: theirs)).withUnsafeBytes { Data($0) })
        case 31:
            let k = Curve25519.KeyAgreement.PrivateKey()
            return (k.publicKey.rawRepresentation, try k.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: theirs)).withUnsafeBytes { Data($0) })
        default: throw IKEError.notFound
        }
    }
}

/// A security association payload: what the other side offers, and our choice from it.
struct IKEProposal {
    struct Transform { var type: UInt8, id: UInt16, keyBits: Int? }
    var number: UInt8, proto: UInt8, spi: Data
    var transforms: [Transform]

    static func parse(_ b: Data) throws -> [IKEProposal] {
        var out: [IKEProposal] = [], i = 0, more = true
        while more, i < b.count {
            guard i + 8 <= b.count else { throw IKEError.malformed }
            let length = Int(b.be16(i + 2)), end = i + length, spiSize = Int(b[i + 6])
            guard length >= 8 + spiSize, end <= b.count else { throw IKEError.malformed }
            more = b[i] != 0
            var p = IKEProposal(number: b[i + 4], proto: b[i + 5], spi: Data(b[(i + 8)..<(i + 8 + spiSize)]), transforms: [])
            var j = i + 8 + spiSize
            for _ in 0..<b[i + 7] {
                guard j + 8 <= end else { throw IKEError.malformed }
                let n = Int(b.be16(j + 2))
                guard n >= 8, j + n <= end else { throw IKEError.malformed }
                // The only attribute there is: the key length, in the short form.
                let bits = n >= 12 && b.be16(j + 8) == 0x800E ? Int(b.be16(j + 10)) : nil
                p.transforms.append(Transform(type: b[j + 4], id: b.be16(j + 6), keyBits: bits))
                j += n
            }
            out.append(p)
            i = end
        }
        return out
    }

    private func has(_ type: UInt8, _ id: UInt16) -> Bool { transforms.contains { $0.type == type && $0.id == id } }

    /// The first offer we can do, reduced to one transform of each type. `needsGroup`: a key agreement comes with it.
    static func choose(_ offers: [IKEProposal], proto: UInt8, spi: Data, preferredGroup: UInt16?) -> (answer: IKEPayload, suite: IKESuite, theirs: IKEProposal)? {
        // An offer with a kind of transform we do not know, such as a second key agreement, is to be passed over (RFC 7296, 3.3.6).
        for o in offers where o.proto == proto && o.transforms.allSatisfy({ (1...5).contains($0.type) }) {
            // Integrity goes with CBC only; "none" with GCM is allowed.
            let cipher = o.transforms.first { t in
                t.type == 1 && [128, 256].contains(t.keyBits ?? 0) && (t.id == 20 || (t.id == 12 && o.has(3, 12)))
            }
            guard let cipher, let bits = cipher.keyBits else { continue }
            var suite = IKESuite(encryption: cipher.id == 20 ? .gcm : .cbc, keyBits: bits)
            var chosen = [cipher]
            if suite.encryption == .cbc { chosen.append(Transform(type: 3, id: 12, keyBits: nil)) }
            if proto == 1 {
                guard let prf = o.transforms.lazy.filter({ $0.type == 2 }).compactMap({ IKEPRF(rawValue: $0.id) }).first else { continue }
                suite.prf = prf
                chosen.append(Transform(type: 2, id: prf.rawValue, keyBits: nil))
            } else {
                guard o.has(5, 0) else { continue }
                chosen.append(Transform(type: 5, id: 0, keyBits: nil))
            }
            let groups = o.transforms.filter { $0.type == 4 }.map(\.id)
            if proto == 1 || preferredGroup != nil {
                // The one they already sent a value for saves a round trip.
                if let p = preferredGroup, IKEGroup.isSupported(p), groups.contains(p) { suite.group = p }
                else if let g = groups.contains(IKEGroup.preferred) ? IKEGroup.preferred : groups.first(where: IKEGroup.isSupported) { suite.group = g }
                else if proto == 1 || !(groups.isEmpty || groups.contains(0)) { continue }
            } else if !groups.isEmpty, !groups.contains(0) { continue }
            if suite.group != 0 { chosen.append(Transform(type: 4, id: suite.group, keyBits: nil)) }

            var body = Data([0, 0])
            var transforms = Data()
            for (i, t) in chosen.enumerated() {
                transforms += [i + 1 < chosen.count ? 3 : 0, 0]
                transforms.add16(t.keyBits == nil ? 8 : 12)
                transforms += [t.type, 0]
                transforms.add16(t.id)
                if let k = t.keyBits { transforms.add16(0x800E); transforms.add16(UInt16(k)) }
            }
            body.add16(UInt16(8 + spi.count + transforms.count))
            body += [o.number, proto, UInt8(spi.count), UInt8(chosen.count)]
            return (IKEPayload(IKEPayload.Kind.sa, body + spi + transforms), suite, o)
        }
        return nil
    }
}

/// The keys of one IKE security association and what is done with them. We are always the answering side.
struct IKEKeys {
    let suite: IKESuite
    let derive: Data
    let theirs: IKECipher, ours: IKECipher
    let theirAuth: Data, ourAuth: Data
    private(set) var counter: UInt64 = 0

    init(_ suite: IKESuite, seed: Data, nonces: Data, initiator: Data, responder: Data) {
        self.suite = suite
        let p = suite.prf.length, k = suite.keyLength, a = suite.integrityLength
        var m = suite.prf.expand(seed, nonces + initiator + responder, 3 * p + 2 * a + 2 * k)
        func take(_ n: Int) -> Data { defer { m = Data(m.dropFirst(n)) }; return Data(m.prefix(n)) }
        derive = take(p)
        let ai = take(a), ar = take(a), ei = take(k), er = take(k)
        theirAuth = take(p)
        ourAuth = take(p)
        theirs = IKECipher(suite, key: ei, integrity: ai)
        ours = IKECipher(suite, key: er, integrity: ar)
    }

    /// A whole message with everything in an encrypted payload.
    mutating func seal(_ header: IKEHeader, _ payloads: [IKEPayload]) throws -> Data {
        var text = IKEPayload.write(payloads)
        let pad = ours.padding(for: text.count, extra: 1)
        text += Data(count: pad) + [UInt8(pad)]
        let sealed = suite.ivLength + text.count + IKESuite.tagLength
        var head = header.bytes(first: IKEPayload.Kind.sealed, length: IKEHeader.size + 4 + sealed)
        head += [payloads.first?.kind ?? 0, 0]
        head.add16(UInt16(4 + sealed))
        counter += 1
        return head + (try ours.seal(text, head: head, counter: counter))
    }

    func open(_ header: IKEHeader, _ message: Data) throws -> [IKEPayload] {
        guard header.first == IKEPayload.Kind.sealed, let p = try IKEPayload.parse(first: header.first, message[IKEHeader.size...]).last,
              IKEHeader.size + 4 + p.body.count == message.count else { throw IKEError.malformed }
        let text = try theirs.open(p.body, head: Data(message.prefix(IKEHeader.size + 4)))
        guard let pad = text.last, text.count > Int(pad) else { throw IKEError.malformed }
        return try IKEPayload.parse(first: p.inner, text.dropLast(Int(pad) + 1))
    }

    /// Proof of the shared secret (RFC 7296, 2.15).
    func authentication(secret: Data, message: Data, nonce: Data, identity: Data, ours: Bool) -> Data {
        suite.prf(suite.prf(secret, Data("Key Pad for IKEv2".utf8)), message + nonce + suite.prf(ours ? ourAuth : theirAuth, identity))
    }
}

/// One pair of keys for packets (ESP in tunnel mode, RFC 4303).
struct ESPAssociation {
    let ownSPI: Data, theirSPI: Data
    private let incoming: IKECipher, outgoing: IKECipher
    private var sent: UInt32 = 0
    private var window = ReplayWindow()

    init(_ suite: IKESuite, material: Data, ownSPI: Data, theirSPI: Data) {
        self.ownSPI = ownSPI
        self.theirSPI = theirSPI
        let k = suite.keyLength, a = suite.integrityLength, m = Data(material)
        incoming = IKECipher(suite, key: Data(m[0..<k]), integrity: Data(m[k..<(k + a)]))
        outgoing = IKECipher(suite, key: Data(m[(k + a)..<(2 * k + a)]), integrity: Data(m[(2 * k + a)..<(2 * k + 2 * a)]))
    }
    static func materialLength(_ s: IKESuite) -> Int { 2 * (s.keyLength + s.integrityLength) }

    /// nil once the numbers are used up; the device renews the keys long before.
    mutating func seal(_ packet: Data) -> Data? {
        guard sent < .max else { return nil }
        sent += 1
        var head = theirSPI
        head.add32(sent)
        let pad = outgoing.padding(for: packet.count, extra: 2)
        let text = packet + Data((0..<pad).map { UInt8($0 + 1) }) + [UInt8(pad), (packet.first ?? 0) >> 4 == 6 ? 41 : 4]
        guard let sealed = try? outgoing.seal(text, head: head, counter: UInt64(sent)) else { return nil }
        return head + sealed
    }

    /// The IP packet inside; empty for a dummy, nil for a forged or repeated one.
    mutating func open(_ d: Data) -> Data? {
        guard d.count > 8, let text = try? incoming.open(Data(d[8...]), head: Data(d[0..<8])), text.count >= 2, window.accept(UInt64(d.be32(4))) else { return nil }
        let pad = Int(text[text.count - 2])
        guard text.count >= pad + 2 else { return nil }
        return [4, 41].contains(text[text.count - 1]) ? Data(text.dropLast(pad + 2)) : Data()
    }
}
