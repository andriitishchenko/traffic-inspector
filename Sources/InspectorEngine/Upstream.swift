import Foundation
import InspectorCore
import NIOCore
import NIOPosix
import NIOSSL
import Security

/// Opens connections to the real servers: direct, never through the system proxy (which may be us), with the certificate
/// checked by the system the way an app would, except that our own authority is never accepted.
final class Upstream: Sendable {
    private let group: EventLoopGroup
    private let authority: Authority
    private let epoch = Date()
    private let contexts = Guarded<[String: NIOSSLContext]>([:])

    /// Where a "host:port" really is; tests put servers with well-known ports on free ones.
    var addresses: [String: (host: String, port: Int)] {
        get { places.value }
        set { places.value = newValue }
    }
    private let places = Guarded<[String: (host: String, port: Int)]>([:])

    init(group: EventLoopGroup, authority: Authority) {
        self.group = group
        self.authority = authority
    }

    /// `reachesThisMac`: false for devices, or whoever is on the network could use through us what this Mac serves only to itself.
    func connect(host: String, port: Int, conditions: NetworkConditions?, reachesThisMac: Bool = true) async throws -> ByteStream {
        if let c = conditions {
            if c.dnsFailure { throw EngineError("\(host): server not found (simulated)") }
            if c.offline { throw EngineError("network is down (simulated)") }
        }
        let set = addresses["\(host):\(port)"], place = set ?? (host, port), isGuarded = !reachesThisMac && set == nil
        // The system would say that it does not know the host.
        guard (1...65535).contains(place.port) else { throw EngineError("\(host): there is no port \(place.port)") }
        let epoch = self.epoch
        let made = Guarded<ByteStream?>(nil)
        let channel = try await ClientBootstrap(group: group)
            .connectTimeout(.seconds(20))
            .channelOption(.allowRemoteHalfClosure, value: true)
            .channelOption(.autoRead, value: false)
            .channelOption(.socketOption(.tcp_nodelay), value: 1)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    if isGuarded { try channel.pipeline.syncOperations.addHandler(LoopbackGuard()) }
                    if let conditions { try channel.pipeline.syncOperations.addHandler(ShapingHandler(conditions, epoch: epoch)) }
                    made.value = try ByteStream.attach(to: channel)
                }
            }
            .connect(host: place.host, port: place.port).get()
        _ = channel
        return made.value!
    }

    /// Starts TLS on `stream`; returns the protocol agreed on. `old`: also with a server that knows nothing newer than TLS 1.1.
    func startTLS(_ stream: ByteStream, host: String, protocols: [String], insecure: Bool, old: Bool = false) async throws -> String? {
        let failure = Guarded<String?>(nil)
        let authority = self.authority
        do {
            return try await stream.startTLSClient(try context(protocols, old: old), host: host) { certificates, promise in
                if insecure { return promise.succeed(.certificateVerified) }
                let chain = certificates.compactMap { try? $0.toDERBytes() }.compactMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
                // May fetch revocation data: not on the event loop.
                DispatchQueue.global(qos: .userInitiated).async {
                    let problem = Self.problem(chain, host: host, authority: authority)
                    failure.value = problem
                    promise.succeed(problem == nil ? .certificateVerified : .failed)
                }
            }
        } catch {
            if let reason = failure.value { throw EngineError("The server's certificate is not valid: \(reason)") }
            throw error
        }
    }

    private static func problem(_ chain: [SecCertificate], host: String, authority: Authority) -> String? {
        var trust: SecTrust?
        guard !chain.isEmpty, SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateSSL(true, host as CFString), &trust) == errSecSuccess,
              let trust else { return "no certificate" }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else { return error.map { CFErrorCopyDescription($0) as String } ?? "not trusted" }
        let anchor = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.last
        if let anchor, SecCertificateCopyData(anchor) as Data == authority.der { return "it was issued by Traffic Inspector itself" }
        return nil
    }

    private func context(_ protocols: [String], old: Bool) throws -> NIOSSLContext {
        try contexts.withLock { contexts in
            let id = "\(old)|" + protocols.joined(separator: ",")
            if let hit = contexts[id] { return hit }
            var config = TLSConfiguration.makeClientConfiguration()
            config.minimumTLSVersion = old ? .tlsv1 : .tlsv12
            // `problem` checks the name together with the chain; a second check here would also refuse the hosts the user excepted.
            config.certificateVerification = .noHostnameVerification
            config.applicationProtocols = protocols
            let made = try NIOSSLContext(configuration: config)
            contexts[id] = made
            return made
        }
    }

}

/// Sees each address a name led to, before anything is sent there.
private final class LoopbackGuard: ChannelOutboundHandler {
    typealias OutboundIn = ByteBuffer
    func connect(context: ChannelHandlerContext, to address: SocketAddress, promise: EventLoopPromise<Void>?) {
        guard !address.isThisMacOnly else {
            promise?.fail(EngineError("this address is that of the Mac itself, which devices may not use. Use the Mac's address on the network, or a rule that sends the request there"))
            return
        }
        context.connect(to: address, promise: promise)
    }
}

extension SocketAddress {
    /// Loopback, and the "any" addresses, which lead there too; also written as IPv6.
    var isThisMacOnly: Bool {
        switch self {
        case .v4(let a): return [0, 127].contains(UInt32(bigEndian: a.address.sin_addr.s_addr) >> 24)
        case .v6(let a):
            let b = withUnsafeBytes(of: a.address.sin6_addr) { Array($0) }
            guard b[0..<10].allSatisfy({ $0 == 0 }) else { return false }
            if b[10] == 0xFF, b[11] == 0xFF { return [0, 127].contains(b[12]) }
            return b[10] == 0 && b[11] == 0
        case .unixDomainSocket: return true
        }
    }
}

enum NIOSSLErrorText {
    /// "unknown_ca" from the alert the peer sent, when it sent one.
    static func alert(in error: Error) -> String? {
        let text = "\(error)"
        guard let r = text.range(of: #"ALERT_[A-Z_]+"#, options: .regularExpression) else { return nil }
        return String(text[r].dropFirst("ALERT_".count)).lowercased()
    }
}
