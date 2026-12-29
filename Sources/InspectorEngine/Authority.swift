import Foundation
import InspectorCore
import NIOSSL
import Security

/// The inspector's own certificate authority: made on this Mac, kept in `InspectorPaths.authority`, never sent anywhere.
/// Whoever holds its key can impersonate any site to a device that trusts it, so it stays out of profiles, sessions and exports.
public final class Authority: @unchecked Sendable {
    public struct Info: Sendable, Hashable {
        public var name: String
        public var fingerprint: String
        public var notAfter: Date?
        public var certificateURL: URL
    }

    private let lock = NSLock()
    private var root: (certificate: SecCertificate, key: SecKey)
    private var untrusted: (certificate: SecCertificate, key: SecKey)?
    private var contexts: [String: (context: NIOSSLContext, made: Date)] = [:]

    private static var certificateURL: URL { InspectorPaths.authority.appendingPathComponent("traffic-inspector-ca.pem") }
    private static var keyURL: URL { InspectorPaths.authority.appendingPathComponent("traffic-inspector-ca-key.pem") }

    public init() throws { root = try Self.alone { try Self.load() ?? Self.create() } }

    /// The app and the command-line tool may start at the same time: the second one takes what the first one made.
    static func alone<T>(_ work: () throws -> T) rethrows -> T {
        let file = open(InspectorPaths.authority.appendingPathComponent(".lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        defer { if file >= 0 { close(file) } }
        if file >= 0 { flock(file, LOCK_EX) }
        return try work()
    }

    private static func load() -> (certificate: SecCertificate, key: SecKey)? {
        guard let pem = try? String(contentsOf: certificateURL, encoding: .utf8), let keyPEM = try? String(contentsOf: keyURL, encoding: .utf8),
              let certificate = CertificateFactory.certificate(pem: pem), let key = CertificateFactory.privateKey(pem: keyPEM),
              CertificateFactory.keyMatches(certificate: certificate, privateKey: key),
              (CertificateFactory.notAfter(of: certificate) ?? .distantPast) > Date() else { return nil }
        return (certificate, key)
    }

    private static func create() throws -> (certificate: SecCertificate, key: SecKey) {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm"
        let made = try CertificateFactory.makeRoot(commonName: "Traffic Inspector CA \(f.string(from: Date()))")
        let files = FileManager.default
        try? files.removeItem(at: keyURL)
        guard files.createFile(atPath: keyURL.path, contents: Data(try CertificateFactory.pem(privateKey: made.privateKey).utf8),
                               attributes: [.posixPermissions: 0o600]) else { throw EngineError("Cannot write \(keyURL.path)") }
        try Data(CertificateFactory.pem(certificate: made.certificate).utf8).write(to: certificateURL, options: .atomic)
        return (made.certificate, made.privateKey)
    }

    /// A new authority in place of the old one, whose trust is worthless from then on. Devices need the new certificate.
    public func reissue() throws {
        let made = try Self.alone { try Self.create() }
        lock.withLock { root = made; contexts.removeAll() }
    }

    public var certificate: SecCertificate { lock.withLock { root.certificate } }
    public var der: Data { SecCertificateCopyData(certificate) as Data }
    public var pem: String { CertificateFactory.pem(certificate: certificate) }
    public var info: Info {
        let c = certificate
        return Info(name: SecCertificateCopySubjectSummary(c) as String? ?? "", fingerprint: CertificateFactory.sha256Hex(c).uppercased(),
                    notAfter: CertificateFactory.notAfter(of: c), certificateURL: Self.certificateURL)
    }

    /// A line for a terminal: programs started after it use the proxy and accept the certificate.
    public func terminalEnvironment(port: Int) -> String {
        let q = "'" + info.certificateURL.path.replacingOccurrences(of: "'", with: "'\\''", options: .literal) + "'", p = "http://127.0.0.1:\(port)"
        return "export HTTPS_PROXY=\(p) HTTP_PROXY=\(p) NODE_USE_ENV_PROXY=1 NODE_EXTRA_CA_CERTS=\(q) SSL_CERT_FILE=\(q) REQUESTS_CA_BUNDLE=\(q) CURL_CA_BUNDLE=\(q) GIT_SSL_CAINFO=\(q)"
    }

    /// Whether apps on this Mac accept certificates of this authority: a leaf is evaluated the way an app would.
    public func isTrusted() -> Bool {
        let issuer = lock.withLock { root }
        guard let key = try? CertificateFactory.makeKey(), let publicKey = SecKeyCopyPublicKey(key),
              let leaf = try? CertificateFactory.makeLeaf(host: "check.example.com", publicKey: publicKey, caCertificate: issuer.certificate, caKey: issuer.key)
        else { return false }
        var trust: SecTrust?
        SecTrustCreateWithCertificates([leaf] as CFArray, SecPolicyCreateSSL(true, "check.example.com" as CFString), &trust)
        guard let trust else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        return SecTrustEvaluateWithError(trust, nil)
    }

    /// The server side of the app's TLS connection for `host` (and `address`), offering `protocols`.
    func serverContext(host: String, address: String? = nil, protocols: [String], test: CertificateTest = .none) throws -> NIOSSLContext {
        try lock.withLock {
            let id = "\(test.rawValue)|\(host)|\(address ?? "")|\(protocols.joined(separator: ","))"
            if let hit = contexts[id], hit.made.timeIntervalSinceNow > -12 * 3600 { return hit.context }
            var issuer = root
            if test == .untrustedIssuer {
                if untrusted == nil {
                    let made = try CertificateFactory.makeRoot(commonName: "Traffic Inspector certificate test (untrusted)")
                    untrusted = (made.certificate, made.privateKey)
                }
                issuer = untrusted!
            }
            let key = try CertificateFactory.makeKey()
            let leaf = try CertificateFactory.makeLeaf(host: test == .wrongHost ? "certificate-test.invalid" : host, address: test == .wrongHost ? nil : address, publicKey: SecKeyCopyPublicKey(key)!,
                                                       caCertificate: issuer.certificate, caKey: issuer.key,
                                                       now: test == .expired ? Date().addingTimeInterval(-3 * 86400) : Date())
            var config = TLSConfiguration.makeServerConfiguration(
                certificateChain: [.certificate(try NIOSSLCertificate(bytes: [UInt8](SecCertificateCopyData(leaf) as Data), format: .der))],
                privateKey: .privateKey(try NIOSSLPrivateKey(bytes: [UInt8](CertificateFactory.pem(privateKey: key).utf8), format: .pem)))
            // An old client is not to be taken for one that refuses our certificate.
            config.minimumTLSVersion = .tlsv1
            config.applicationProtocols = protocols
            let context = try NIOSSLContext(configuration: config)
            if contexts.count > 2000 { contexts.removeAll() }
            contexts[id] = (context, Date())
            return context
        }
    }
}
