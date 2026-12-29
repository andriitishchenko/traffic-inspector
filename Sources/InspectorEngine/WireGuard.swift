import CryptoKit
import Foundation
import InspectorCore
import NIOCore
import NIOPosix

/// The keys of the tunnel: ours and the device's. Kept like the certificate authority's key: on this Mac, readable by the user alone.
struct WireGuardKeys: Codable {
    var server: Data
    var client: Data
    var shared: Data

    static func load() throws -> WireGuardKeys {
        let url = InspectorPaths.authority.appendingPathComponent("wireguard.json")
        if let d = try? Data(contentsOf: url), let keys = try? JSONDecoder().decode(WireGuardKeys.self, from: d) { return keys }
        let made = WireGuardKeys(server: Curve25519.KeyAgreement.PrivateKey().rawRepresentation, client: Curve25519.KeyAgreement.PrivateKey().rawRepresentation,
                                 shared: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
        guard FileManager.default.createFile(atPath: url.path, contents: try JSONEncoder().encode(made), attributes: [.posixPermissions: 0o600]) else {
            throw EngineError("Cannot write \(url.path)")
        }
        return made
    }
}

/// The answering side of the WireGuard handshake, for one known device. Pure: packets in, packets out.
struct WireGuardCrypto {
    struct Session {
        let localIndex: UInt32, remoteIndex: UInt32
        let receiveKey: SymmetricKey, sendKey: SymmetricKey
        var sendCounter: UInt64 = 0
        var window = ReplayWindow()
        mutating func accept(_ counter: UInt64) -> Bool { window.accept(counter) }
    }

    private static let construction = BLAKE2s.hash(Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8))
    private static let identifier = Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private let key: Curve25519.KeyAgreement.PrivateKey
    private let peer: Data
    private let shared: Data
    private var lastTimestamp = Data(count: 12)

    init(privateKey: Data, peer: Data, shared: Data) throws {
        key = try .init(rawRepresentation: privateKey)
        self.peer = peer
        self.shared = shared
    }

    static func nonce(_ counter: UInt64) -> ChaChaPoly.Nonce {
        var n = Data(count: 4)
        withUnsafeBytes(of: counter.littleEndian) { n.append(contentsOf: $0) }
        return try! ChaChaPoly.Nonce(data: n)
    }
    static func seal(_ key: SymmetricKey, _ counter: UInt64, _ text: Data, _ extra: Data = Data()) throws -> Data {
        let box = try ChaChaPoly.seal(text, using: key, nonce: nonce(counter), authenticating: extra)
        return box.ciphertext + box.tag
    }
    static func open(_ key: SymmetricKey, _ counter: UInt64, _ data: Data, _ extra: Data = Data()) throws -> Data {
        guard data.count >= 16 else { throw EngineError("short packet") }
        return try ChaChaPoly.open(.init(nonce: nonce(counter), ciphertext: data.dropLast(16), tag: data.suffix(16)), using: key, authenticating: extra)
    }
    static func agree(_ key: Curve25519.KeyAgreement.PrivateKey, _ other: Data) throws -> Data {
        try key.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: other)).withUnsafeBytes { Data($0) }
    }

    /// Answers an initiation (148 bytes) from our device; throws for anything else.
    mutating func answer(_ m: Data, localIndex: UInt32) throws -> (reply: Data, session: Session) {
        let m = Data(m), own = key.publicKey.rawRepresentation
        guard m.count == 148, m[0] == 1 else { throw EngineError("not an initiation") }
        guard BLAKE2s.hash(m[0..<116], key: BLAKE2s.hash(Data("mac1----".utf8) + own), length: 16) == m[116..<132] else { throw EngineError("wrong mac") }
        let remote = m[4..<8], ephemeral = Data(m[8..<40]), sealedStatic = Data(m[40..<88]), sealedTime = Data(m[88..<116])

        var c = Self.construction
        var h = BLAKE2s.hash(BLAKE2s.hash(c + Self.identifier) + own)
        c = BLAKE2s.kdf(c, ephemeral, 1)[0]
        h = BLAKE2s.hash(h + ephemeral)
        var k = BLAKE2s.kdf(c, try Self.agree(key, ephemeral), 2)
        guard try Self.open(SymmetricKey(data: k[1]), 0, sealedStatic, h) == peer else { throw EngineError("unknown device") }
        h = BLAKE2s.hash(h + sealedStatic)
        k = BLAKE2s.kdf(k[0], try Self.agree(key, peer), 2)
        let time = try Self.open(SymmetricKey(data: k[1]), 0, sealedTime, h)
        // TAI64N compares as bytes; an old one is a replay.
        guard lastTimestamp.lexicographicallyPrecedes(time) else { throw EngineError("replayed") }
        lastTimestamp = time
        h = BLAKE2s.hash(h + sealedTime)

        let own2 = Curve25519.KeyAgreement.PrivateKey(), public2 = own2.publicKey.rawRepresentation
        c = BLAKE2s.kdf(k[0], public2, 1)[0]
        h = BLAKE2s.hash(h + public2)
        c = BLAKE2s.kdf(c, try Self.agree(own2, ephemeral), 1)[0]
        c = BLAKE2s.kdf(c, try Self.agree(own2, peer), 1)[0]
        let t = BLAKE2s.kdf(c, shared, 3)
        h = BLAKE2s.hash(h + t[1])
        let empty = try Self.seal(SymmetricKey(data: t[2]), 0, Data(), h)

        var reply = Data([2, 0, 0, 0])
        withUnsafeBytes(of: localIndex.littleEndian) { reply.append(contentsOf: $0) }
        reply += remote + public2 + empty
        reply += BLAKE2s.hash(reply, key: BLAKE2s.hash(Data("mac1----".utf8) + peer), length: 16) + Data(count: 16)
        let transport = BLAKE2s.kdf(t[0], Data(), 2)
        return (reply, Session(localIndex: localIndex, remoteIndex: remote.littleEndian32, receiveKey: SymmetricKey(data: transport[0]),
                               sendKey: SymmetricKey(data: transport[1])))
    }
}

/// A WireGuard server for one device, for those whose built-in VPN cannot be used.
final class WireGuardServer: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    typealias OutboundOut = AddressedEnvelope<ByteBuffer>

    private let loop: EventLoop
    private let port: Int
    private let keys: WireGuardKeys
    private var crypto: WireGuardCrypto
    private var channel: Channel?
    /// Newest first; the previous one still receives while the device changes over.
    private var sessions: [WireGuardCrypto.Session] = []
    /// Made by the last handshake. Used only once the device has: our answer may have been lost, and it goes on with the old one.
    private var next: WireGuardCrypto.Session?
    private var device: SocketAddress?
    private(set) var network: TunnelNetwork!

    init(group: EventLoopGroup, handler: ConnectionHandler, port: Int) throws {
        loop = group.next()
        self.port = port
        keys = try WireGuardKeys.load()
        crypto = try WireGuardCrypto(privateKey: keys.server, peer: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: keys.client).publicKey.rawRepresentation,
                                     shared: keys.shared)
        network = TunnelNetwork(device: Data([10, 77, 0, 2]), loop: loop, handler: handler) { [weak self] in
            ProxyIngress.device((self?.device?.ipAddress ?? "unknown") + " (WireGuard)")
        } output: { [weak self] in self?.send($0) }
    }

    var localPort: Int { channel?.localAddress?.port ?? port }

    func start() async throws {
        guard (0...65535).contains(port) else { throw EngineError("There is no UDP port \(port). Choose one up to 65535 in Settings.") }
        do {
            channel = try await DatagramBootstrap(group: loop)
                .channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: 2048))
                .channelInitializer { $0.pipeline.addHandler(self) }
                .bind(host: "0.0.0.0", port: port).get()
        } catch let error as IOError where error.errnoCode == EADDRINUSE { throw EngineError("UDP port \(port) is in use by another program.") }
    }

    func stop() async {
        try? await channel?.close()
        try? await loop.submit {
            self.network.close()
        }.get()
    }

    /// What the device's WireGuard app needs, as a file or a QR code. Contains the device's private key.
    func clientConfiguration(endpoint: String) -> String {
        let own = (try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: keys.server).publicKey.rawRepresentation) ?? Data()
        return """
        [Interface]
        PrivateKey = \(keys.client.base64EncodedString())
        Address = 10.77.0.2/32, fd54:4a::2/128
        DNS = 10.77.0.1
        MTU = \(TunnelNetwork.mtu)

        [Peer]
        PublicKey = \(own.base64EncodedString())
        PresharedKey = \(keys.shared.base64EncodedString())
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = \(endpoint):\(localPort)
        PersistentKeepalive = 25

        """
    }

    // MARK: Packets from and to the device

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data), m = Data(envelope.data.readableBytesView)
        guard ProxyIngress.isLocalNetwork(envelope.remoteAddress.ipAddress), m.count >= 32 else { return }
        switch m[0] {
        case 1:
            let index = UInt32.random(in: 1 ... .max)
            guard let made = try? crypto.answer(m, localIndex: index) else { return }
            next = made.session
            device = envelope.remoteAddress
            transmit(made.reply)
        case 4:
            let index = Data(m[4..<8]).littleEndian32, counter = m[8..<16].reversed().reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            if var new = next, new.localIndex == index, let packet = try? WireGuardCrypto.open(new.receiveKey, counter, Data(m[16...])), new.accept(counter) {
                sessions = [new] + sessions.prefix(1)
                next = nil
                device = envelope.remoteAddress
                if !packet.isEmpty { network.receive(packet) }
                return
            }
            guard let i = sessions.firstIndex(where: { $0.localIndex == index }),
                  let packet = try? WireGuardCrypto.open(sessions[i].receiveKey, counter, Data(m[16...])), sessions[i].accept(counter) else { return }
            device = envelope.remoteAddress
            if !packet.isEmpty { network.receive(packet) }
        default: break
        }
    }

    private func transmit(_ d: Data) {
        guard let device, let channel else { return }
        channel.writeAndFlush(AddressedEnvelope(remoteAddress: device, data: ByteBuffer(bytes: d)), promise: nil)
    }

    /// One IP packet to the device.
    private func send(_ packet: Data) {
        guard !sessions.isEmpty else { return }
        let padded = packet + Data(count: (16 - packet.count % 16) % 16), counter = sessions[0].sendCounter
        sessions[0].sendCounter += 1
        var m = Data([4, 0, 0, 0])
        withUnsafeBytes(of: sessions[0].remoteIndex.littleEndian) { m.append(contentsOf: $0) }
        withUnsafeBytes(of: counter.littleEndian) { m.append(contentsOf: $0) }
        guard let sealed = try? WireGuardCrypto.seal(sessions[0].sendKey, counter, padded) else { return }
        transmit(m + sealed)
    }
}
