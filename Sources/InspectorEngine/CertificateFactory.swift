import CryptoKit
import Foundation
import Security

// MARK: - ASN.1/DER primitives

private func derTLV(tag: UInt8, bytes: Data) -> Data {
    var out = Data([tag])
    let len = bytes.count
    if len < 0x80 {
        out.append(UInt8(len))
    } else if len <= 0xFF {
        out.append(contentsOf: [0x81, UInt8(len)])
    } else if len <= 0xFFFF {
        out.append(contentsOf: [0x82, UInt8(len >> 8), UInt8(len & 0xFF)])
    } else {
        out.append(contentsOf: [0x83, UInt8(truncatingIfNeeded: len >> 16), UInt8(truncatingIfNeeded: len >> 8), UInt8(len & 0xFF)])
    }
    out.append(bytes)
    return out
}

private func derSeq(_ parts: Data...) -> Data  { derTLV(tag: 0x30, bytes: parts.reduce(Data(), +)) }
private func derSet(_ parts: Data...) -> Data   { derTLV(tag: 0x31, bytes: parts.reduce(Data(), +)) }
private func derOID(_ oid: [UInt8]) -> Data      { derTLV(tag: 0x06, bytes: Data(oid)) }
private func derBitString(_ bytes: Data, unusedBits: UInt8 = 0) -> Data {
    derTLV(tag: 0x03, bytes: Data([unusedBits]) + bytes)
}
private func derOctetString(_ bytes: Data) -> Data { derTLV(tag: 0x04, bytes: bytes) }
private func derBool(_ v: Bool) -> Data            { Data([0x01, 0x01, v ? 0xFF : 0x00]) }
private func derInt(_ bigEndian: [UInt8]) -> Data  {
    // DER takes the shortest form only: a needless zero in front makes the whole certificate unreadable.
    var bytes = Array(bigEndian.drop { $0 == 0 })
    if bytes.isEmpty { bytes = [0] }
    // Prepend 0x00 if high bit set (avoid negative interpretation)
    if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0x00, at: 0) }
    return derTLV(tag: 0x02, bytes: Data(bytes))
}
private func derUTF8(_ s: String) -> Data   { derTLV(tag: 0x0C, bytes: Data(s.utf8)) }
private func derContextExplicit(tag: UInt8, _ content: Data) -> Data {
    derTLV(tag: 0xA0 | tag, bytes: content)
}

// UTCTime: YYMMDDHHMMSSZ
private func derUTCTime(_ date: Date) -> Data {
    var cal = Calendar(identifier: .gregorian)
    cal.timeZone = TimeZone(identifier: "UTC")!
    let c = cal.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
    let s = String(format: "%02d%02d%02d%02d%02d%02dZ",
                   c.year! % 100, c.month!, c.day!, c.hour!, c.minute!, c.second!)
    return derTLV(tag: 0x17, bytes: Data(s.utf8))
}

// MARK: - DER parser (raw Subject of an issuer; CSR verification; SEC1 keys)

// One TLV at `pos` of a 0-indexed `d`: its tag, the range of its content and of the whole TLV, with
// `pos` advanced past it.
private func derReadTLV(_ d: Data, pos: inout Int) -> (tag: UInt8, content: Range<Int>, whole: Range<Int>)? {
    let start = pos
    guard pos + 2 <= d.count else { return nil }
    let tag = d[pos]
    let first = d[pos + 1]
    pos += 2
    var length = Int(first)
    if first & 0x80 != 0 {
        let n = Int(first & 0x7F)
        guard n > 0, n <= 4, pos + n <= d.count else { return nil }
        length = 0
        for _ in 0..<n { length = (length << 8) | Int(d[pos]); pos += 1 }
    }
    guard pos + length <= d.count else { return nil }
    let content = pos..<(pos + length)
    pos += length
    return (tag, content, start..<pos)
}

// Advance pos past a single TLV, return true on success.
private func derSkipTLV(_ d: Data, pos: inout Int) -> Bool {
    guard pos < d.count else { return false }
    pos += 1  // tag
    guard pos < d.count else { return false }
    let b = d[pos]; pos += 1
    let len: Int
    if b & 0x80 == 0 {
        len = Int(b)
    } else {
        let n = Int(b & 0x7F)
        guard n > 0, pos + n <= d.count else { return false }
        var acc = 0
        for _ in 0..<n { acc = (acc << 8) | Int(d[pos]); pos += 1 }
        len = acc
    }
    pos += len
    return pos <= d.count
}

// Advance pos past a SEQUENCE tag+length (entering its content). Returns true on success.
private func derEnterSEQ(_ d: Data, pos: inout Int) -> Bool {
    guard pos < d.count, d[pos] == 0x30 else { return false }
    pos += 1
    guard pos < d.count else { return false }
    let b = d[pos]; pos += 1
    if b & 0x80 != 0 {
        let n = Int(b & 0x7F)
        guard n > 0, pos + n <= d.count else { return false }
        pos += n  // skip multi-byte length bytes (we only need content start)
    }
    return pos <= d.count
}

// Extract the raw Subject SEQUENCE TLV from a certificate's DER encoding.
// Used so the leaf cert's Issuer field exactly matches the CA cert's Subject (all RDNs).
private func extractCertSubjectDER(_ cert: SecCertificate) -> Data? {
    let d = SecCertificateCopyData(cert) as Data
    var pos = 0
    guard derEnterSEQ(d, pos: &pos) else { return nil }  // enter Certificate
    guard derEnterSEQ(d, pos: &pos) else { return nil }  // enter TBSCertificate
    // Skip [0] EXPLICIT version (v3 certs only)
    if pos < d.count, d[pos] == 0xA0 { guard derSkipTLV(d, pos: &pos) else { return nil } }
    guard derSkipTLV(d, pos: &pos) else { return nil }   // serial
    guard derSkipTLV(d, pos: &pos) else { return nil }   // signature algorithm
    guard derSkipTLV(d, pos: &pos) else { return nil }   // issuer
    guard derSkipTLV(d, pos: &pos) else { return nil }   // validity
    let start = pos
    guard derSkipTLV(d, pos: &pos) else { return nil }   // subject ← capture this
    return d[start..<pos]
}

// MARK: - X.509 helpers

// id-ecPublicKey OID: 1.2.840.10045.2.1
private let oidECPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
// prime256v1 (secp256r1, P-256) OID: 1.2.840.10045.3.1.7
private let oidPrime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
// ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
private let oidECDSAWithSHA256: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
// commonName OID: 2.5.4.3
private let oidCN: [UInt8] = [0x55, 0x04, 0x03]
// organizationName OID: 2.5.4.10
private let oidO: [UInt8] = [0x55, 0x04, 0x0A]
// basicConstraints OID: 2.5.29.19
private let oidBasicConstraints: [UInt8] = [0x55, 0x1D, 0x13]
// subjectAltName OID: 2.5.29.17
private let oidSAN: [UInt8] = [0x55, 0x1D, 0x11]
// extKeyUsage OID: 2.5.29.37
private let oidEKU: [UInt8] = [0x55, 0x1D, 0x25]
// keyUsage OID: 2.5.29.15
private let oidKeyUsage: [UInt8] = [0x55, 0x1D, 0x0F]
// subjectKeyIdentifier OID: 2.5.29.14
private let oidSKID: [UInt8] = [0x55, 0x1D, 0x0E]
// authorityKeyIdentifier OID: 2.5.29.35
private let oidAKID: [UInt8] = [0x55, 0x1D, 0x23]
// id-kp-serverAuth OID: 1.3.6.1.5.5.7.3.1
private let oidServerAuth: [UInt8] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]

// ecdsa-with-SHA256 takes no parameters (RFC 5758 §3.2): no NULL after the OID.
private func derAlgIdECDSASHA256() -> Data {
    derSeq(derOID(oidECDSAWithSHA256))
}

private func derNameCN(_ cn: String) -> Data {
    derSeq(derSet(derSeq(derOID(oidCN), derUTF8(cn))))
}

private func derNameOrgCN(organization: String, commonName: String) -> Data {
    derSeq(
        derSet(derSeq(derOID(oidO), derUTF8(organization))),
        derSet(derSeq(derOID(oidCN), derUTF8(commonName)))
    )
}

// SubjectPublicKeyInfo for a P-256 key: the point in uncompressed X9.63 form (04 ‖ X ‖ Y, 65 bytes),
// which is what `SecKeyCopyExternalRepresentation` gives for an EC public key.
private func derSPKI(ecPoint: Data) -> Data {
    derSeq(
        derSeq(derOID(oidECPublicKey), derOID(oidPrime256v1)),
        derBitString(ecPoint)
    )
}

private func derExtension(oid: [UInt8], critical: Bool = false, value: Data) -> Data {
    var parts: [Data] = [derOID(oid)]
    if critical { parts.append(derBool(true)) }
    parts.append(derOctetString(value))
    return derSeq(parts.reduce(Data(), +))
}

private func buildSANExtension(hosts: [String]) -> Data {
    // dNSName [2] IMPLICIT IA5String
    // iPAddress [7] when the client asked for an address.
    func name(_ host: String) -> Data {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, host, &v4) == 1 { return derTLV(tag: 0x87, bytes: withUnsafeBytes(of: v4) { Data($0) }) }
        if inet_pton(AF_INET6, host, &v6) == 1 { return derTLV(tag: 0x87, bytes: withUnsafeBytes(of: v6) { Data($0) }) }
        return derTLV(tag: 0x82, bytes: Data(host.utf8))
    }
    return derExtension(oid: oidSAN, value: derSeq(hosts.map(name).reduce(Data(), +)))
}

private func buildLeafBasicConstraintsExtension() -> Data {
    derExtension(oid: oidBasicConstraints, critical: true, value: derSeq())
}

// cA = TRUE; path length 0 lets the root sign leaves and no further CA.
private func buildCABasicConstraintsExtension(pathLength: UInt8) -> Data {
    derExtension(oid: oidBasicConstraints, critical: true, value: derSeq(derBool(true), derInt([pathLength])))
}

private func buildEKUExtension() -> Data {
    let inner = derSeq(derOID(oidServerAuth))
    return derExtension(oid: oidEKU, value: inner)
}

// keyUsage: critical, bit 0 (digitalSignature). An ECDSA leaf only signs (ECDHE does the key agreement).
// BIT STRING: 7 unused bits, 0b10000000
private func buildLeafKeyUsageExtension() -> Data {
    let bits = Data([0x03, 0x02, 0x07, 0x80])  // BIT STRING, 2 bytes, 7 unused, 0x80
    // Wrap the BIT STRING itself as the OCTET STRING value
    return derExtension(oid: oidKeyUsage, critical: true, value: bits)
}

// keyUsage: critical, bit 5 (keyCertSign) + bit 6 (cRLSign)
// BIT STRING: 1 unused bit, 0b00000110
private func buildCAKeyUsageExtension() -> Data {
    let bits = Data([0x03, 0x02, 0x01, 0x06])
    return derExtension(oid: oidKeyUsage, critical: true, value: bits)
}

// Key identifier = SHA1 of the SubjectPublicKey BIT STRING content, i.e. of the EC point (not the SPKI
// wrapper). The CA's subjectKeyIdentifier and every child's authorityKeyIdentifier are both computed
// here, so the chain builder's AKID → SKID match cannot come apart.
private func keyIdentifier(ecPoint: Data) -> Data {
    Data(Insecure.SHA1.hash(data: ecPoint))
}

private func buildSKIDExtension(publicKeyDER: Data) -> Data {
    derExtension(oid: oidSKID, value: derOctetString(keyIdentifier(ecPoint: publicKeyDER)))
}

private func buildAKIDExtension(caPublicKeyDER: Data) -> Data {
    // [0] IMPLICIT OCTET STRING = 80 14 [20 bytes]
    let keyIDTagged = derTLV(tag: 0x80, bytes: keyIdentifier(ecPoint: caPublicKeyDER))
    let akidSeq = derSeq(keyIDTagged)
    return derExtension(oid: oidAKID, value: akidSeq)
}

// MARK: - Certificate builder

private func buildTBSCertificate(
    serialBytes: [UInt8],
    issuerNameDER: Data,
    subjectNameDER: Data,
    notBefore: Date,
    notAfter: Date,
    subjectPublicKeyDER: Data,
    extensions: [Data]
) -> Data {
    let version = derContextExplicit(tag: 0, derInt([0x02]))  // v3 = 2
    let serial  = derInt(serialBytes)
    let sigAlg  = derAlgIdECDSASHA256()
    let validity = derSeq(derUTCTime(notBefore), derUTCTime(notAfter))
    let spki    = derSPKI(ecPoint: subjectPublicKeyDER)
    let extensionsDER = derContextExplicit(tag: 3, derSeq(extensions.reduce(Data(), +)))
    return derSeq(version, serial, sigAlg, issuerNameDER, validity, subjectNameDER, spki, extensionsDER)
}

private func randomSerial() -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: 16)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    bytes[0] &= 0x7F  // ensure positive
    return bytes
}

private func wildcardCN(for host: String) -> String {
    let parts = host.split(separator: ".")
    guard parts.count > 2 else { return host }
    return "*." + parts.dropFirst().joined(separator: ".")
}

// MARK: - Factory

/// Builds the inspector's root certificate and the per-host leaves under it, and moves them to and from PEM.
enum CertificateFactory {

    enum FactoryError: Error {
        case keyGenerationFailed(CFError?)
        case signingFailed(CFError?)
        case malformedCertificate
    }


    static let organization = "Traffic Inspector"
    /// Ten years: the root changes only through MDM (the ERD's Stage 6 root switch).
    static let rootValidity: TimeInterval = 10 * 365 * 86400
    /// Short: leaves are made on demand.
    static let leafValidity: TimeInterval = 86400
    /// How far the clock of a device may be behind: it would find a new certificate not valid yet.
    static let clockError: TimeInterval = 86400

    /// A fresh in-memory P-256 key pair.
    static func makeKey() throws -> SecKey {
        let params: [CFString: Any] = [
            kSecAttrKeyType:       kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrIsPermanent:   false,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(params as CFDictionary, &error) else {
            throw FactoryError.keyGenerationFailed(error?.takeRetainedValue())
        }
        return key
    }

    /// A self-signed root with its own fresh key.
    static func makeRoot(commonName: String,
                         now: Date = Date()) throws -> (certificate: SecCertificate, privateKey: SecKey) {
        let key = try makeKey()
        let publicKeyDER = try publicKeyDER(of: key)
        let name = derNameOrgCN(organization: organization, commonName: commonName)
        let tbs = buildTBSCertificate(
            serialBytes: randomSerial(),
            issuerNameDER: name,
            subjectNameDER: name,
            notBefore: now.addingTimeInterval(-clockError),
            notAfter: now.addingTimeInterval(rootValidity),
            subjectPublicKeyDER: publicKeyDER,
            extensions: [
                buildCABasicConstraintsExtension(pathLength: 0),
                buildCAKeyUsageExtension(),
                buildSKIDExtension(publicKeyDER: publicKeyDER),
            ]
        )
        return (try sign(tbs: tbs, with: key), key)
    }

    /// A server certificate for `host`, and `address` when it has to hold for that too, carrying `publicKey`, signed by the root.
    static func makeLeaf(host: String, address: String? = nil, publicKey: SecKey,
                         caCertificate: SecCertificate, caKey: SecKey,
                         notAfterLimit: Date? = nil,
                         now: Date = Date()) throws -> SecCertificate {
        // The CA's raw subject, not a rebuilt one: a leaf whose issuer differs from the CA's subject
        // in any RDN does not chain.
        guard let issuerDER = extractCertSubjectDER(caCertificate) else {
            throw FactoryError.malformedCertificate
        }
        let caPublicKeyDER = try SecKeyCopyPublicKey(caKey).map { try publicKeyDER(ofPublic: $0) }
        let tbs = buildTBSCertificate(
            serialBytes: randomSerial(),
            issuerNameDER: issuerDER,
            subjectNameDER: derNameCN(wildcardCN(for: host)),
            notBefore: now.addingTimeInterval(-clockError),
            notAfter: min(now.addingTimeInterval(leafValidity), notAfterLimit ?? .distantFuture),
            subjectPublicKeyDER: try publicKeyDER(ofPublic: publicKey),
            extensions: [
                buildLeafBasicConstraintsExtension(),
                buildLeafKeyUsageExtension(),
                buildSANExtension(hosts: [host] + (address.map { [$0] } ?? [])),
                buildEKUExtension(),
            ] + (caPublicKeyDER.map { [buildAKIDExtension(caPublicKeyDER: $0)] } ?? [])
        )
        return try sign(tbs: tbs, with: caKey)
    }

    /// True when `privateKey` is the key `certificate` was issued for.
    static func keyMatches(certificate: SecCertificate, privateKey: SecKey) -> Bool {
        guard let certKey = SecCertificateCopyKey(certificate),
              let ownKey = SecKeyCopyPublicKey(privateKey),
              let a = SecKeyCopyExternalRepresentation(certKey, nil) as Data?,
              let b = SecKeyCopyExternalRepresentation(ownKey, nil) as Data? else { return false }
        return a == b
    }


    // MARK: Certificate details

    static func notBefore(of certificate: SecCertificate) -> Date? { date(kSecOIDX509V1ValidityNotBefore, of: certificate) }
    static func notAfter(of certificate: SecCertificate) -> Date? { date(kSecOIDX509V1ValidityNotAfter, of: certificate) }

    private static func date(_ oid: CFString, of certificate: SecCertificate) -> Date? {
        guard let values = SecCertificateCopyValues(certificate, [oid] as CFArray, nil) as? [CFString: Any],
              let entry = values[oid] as? [CFString: Any],
              let seconds = entry[kSecPropertyKeyValue] as? NSNumber else { return nil }
        return Date(timeIntervalSinceReferenceDate: seconds.doubleValue)
    }

    /// The first 8 bytes of the certificate's SHA-256, for logs and the UI.
    static func fingerprint(_ certificate: SecCertificate) -> String {
        SHA256.hash(data: SecCertificateCopyData(certificate) as Data).prefix(8)
            .map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    /// The whole SHA-256 of the certificate, lower-case hex: what the config's root fingerprints carry.
    static func sha256Hex(_ certificate: SecCertificate) -> String {
        SHA256.hash(data: SecCertificateCopyData(certificate) as Data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: PEM

    static func pem(certificate: SecCertificate) -> String {
        pem(der: SecCertificateCopyData(certificate) as Data, label: "CERTIFICATE")
    }

    /// SEC1 ("EC PRIVATE KEY"): ECPrivateKey { version 1, privateKey, [0] prime256v1, [1] public point },
    /// built from the X9.63 form `SecKeyCopyExternalRepresentation` gives (04 ‖ X ‖ Y ‖ d). Readable by
    /// `openssl ec`.
    static func pem(privateKey: SecKey) throws -> String {
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(privateKey, &error) as Data?, raw.count == 97 else {
            throw FactoryError.keyGenerationFailed(error?.takeRetainedValue())
        }
        let point = raw.prefix(65)
        let scalar = raw.suffix(32)
        let der = derSeq(derInt([0x01]), derOctetString(Data(scalar)),
                         derContextExplicit(tag: 0, derOID(oidPrime256v1)),
                         derContextExplicit(tag: 1, derBitString(Data(point))))
        return pem(der: der, label: "EC PRIVATE KEY")
    }

    static func certificate(pem: String) -> SecCertificate? {
        guard let der = pemBodyDER(pem) else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData)
    }

    /// Accepts the SEC1 form `pem(privateKey:)` writes. PKCS#8 is not accepted: the only producers of
    /// these keys (the backend stand-in, the egress process's software-key fallback) are this factory.
    static func privateKey(pem: String) -> SecKey? {
        guard pem.contains("BEGIN EC PRIVATE KEY"), let d = pemBodyDER(pem) else { return nil }
        var pos = 0
        guard let outer = derReadTLV(d, pos: &pos), outer.tag == 0x30 else { return nil }
        pos = outer.content.lowerBound
        guard let version = derReadTLV(d, pos: &pos), version.tag == 0x02,
              let scalar = derReadTLV(d, pos: &pos), scalar.tag == 0x04, scalar.content.count == 32,
              let params = derReadTLV(d, pos: &pos), params.tag == 0xA0,
              let pub = derReadTLV(d, pos: &pos), pub.tag == 0xA1 else { return nil }
        var pubPos = pub.content.lowerBound
        guard let bits = derReadTLV(d, pos: &pubPos), bits.tag == 0x03, bits.content.count == 66 else { return nil }
        let point = Data(d[(bits.content.lowerBound + 1)..<bits.content.upperBound])
        let attrs: [CFString: Any] = [
            kSecAttrKeyType:  kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        return SecKeyCreateWithData((point + Data(d[scalar.content])) as CFData, attrs as CFDictionary, nil)
    }

    /// A P-256 public key from its X9.63 point.
    static func publicKey(point: Data) -> SecKey? {
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        return SecKeyCreateWithData(point as CFData, attrs as CFDictionary, nil)
    }

    // MARK: Internals

    private static func sign(tbs: Data, with key: SecKey) throws -> SecCertificate {
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256,
                                              tbs as CFData, &error) as Data? else {
            throw FactoryError.signingFailed(error?.takeRetainedValue())
        }
        let certDER = derSeq(tbs, derAlgIdECDSASHA256(), derBitString(sig))
        guard let cert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw FactoryError.malformedCertificate
        }
        return cert
    }

    static func publicKeyDER(of privateKey: SecKey) throws -> Data {
        guard let pub = SecKeyCopyPublicKey(privateKey) else { throw FactoryError.keyGenerationFailed(nil) }
        return try publicKeyDER(ofPublic: pub)
    }

    /// The X9.63 point — the SubjectPublicKey BIT STRING content.
    private static func publicKeyDER(ofPublic publicKey: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?, der.count == 65 else {
            throw FactoryError.keyGenerationFailed(error?.takeRetainedValue())
        }
        return der
    }

    private static func pem(der: Data, label: String) -> String {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n"
    }

    private static func pemBodyDER(_ pem: String) -> Data? {
        let lines = pem.components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") && !$0.isEmpty }
        return Data(base64Encoded: lines.joined(), options: .ignoreUnknownCharacters)
    }
}
