import Foundation
import InspectorCore
import NIOCore
import NIOPosix

/// The UDP port of a VPN server. One datagram that cannot leave, as when the network is away for a moment, makes the library close the
/// socket: it is opened again, on the same port, until `close`. Everything runs on one event loop.
final class UDPPort: @unchecked Sendable {
    /// Between closing and opening again, and between tries.
    private static let pause = TimeAmount.milliseconds(500)

    private final class Receiver: ChannelInboundHandler, Sendable {
        typealias InboundIn = AddressedEnvelope<ByteBuffer>
        let port: UDPPort
        init(_ port: UDPPort) { self.port = port }
        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            let e = unwrapInboundIn(data)
            guard ProxyIngress.isLocalNetwork(e.remoteAddress.ipAddress) else { return }
            port.receive(Data(e.data.readableBytesView), e.remoteAddress, port)
        }
    }

    private let loop: EventLoop, capacity: Int
    private let receive: @Sendable (Data, SocketAddress, UDPPort) -> Void
    /// The port that is really open, once it is.
    private(set) var number: Int
    private(set) var channel: Channel?
    private var opening: EventLoopFuture<Void>?, isClosed = false

    init(_ number: Int, loop: EventLoop, capacity: Int, receive: @escaping @Sendable (Data, SocketAddress, UDPPort) -> Void) {
        self.number = number; self.loop = loop; self.capacity = capacity; self.receive = receive
    }

    func open() async throws { try await loop.flatSubmit { self.bind() }.get() }

    private func bind() -> EventLoopFuture<Void> {
        let made = DatagramBootstrap(group: loop).channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: capacity))
            .channelInitializer { channel in channel.eventLoop.makeCompletedFuture { try channel.pipeline.syncOperations.addHandler(Receiver(self)) } }
            .bind(host: "0.0.0.0", port: number).map { c in
                self.channel = c
                if self.number == 0 { self.number = c.localAddress?.port ?? 0 }
                c.closeFuture.whenComplete { _ in self.reopen() }
            }
        opening = made
        return made
    }

    private func reopen() {
        guard !isClosed else { return }
        loop.scheduleTask(in: Self.pause) { if !self.isClosed { self.bind().whenFailure { _ in self.reopen() } } }
    }

    /// The port is free afterwards, also when it was just being opened again.
    func close() async {
        try? await loop.flatSubmit { () -> EventLoopFuture<Void> in
            self.isClosed = true
            let none = self.loop.makeSucceededVoidFuture()
            return (self.opening ?? none).flatMap { self.channel?.close() ?? none }
        }.get()
    }

    func send(_ d: Data, to address: SocketAddress) { channel?.writeAndFlush(AddressedEnvelope(remoteAddress: address, data: ByteBuffer(bytes: d)), promise: nil) }
}

/// The VPN server for the clients built into iOS, macOS and Android: IKEv2 with a secret per device, packets always inside UDP.
/// Any number of devices at a time, each with a `TunnelNetwork` of its own. Everything runs on one event loop.
final class VPNServer: @unchecked Sendable {
    /// The clients have no setting for other ports.
    static let ports = (ike: 500, nat: 4500)
    private static let halfOpenLimit = 64
    /// Longer than the pause between the "are you there?" of the clients.
    private static let silence = TimeAmount.minutes(3)

    /// One IKE security association; when the device renews its keys there are two for a moment.
    private final class Association {
        let own: Data, theirs: Data
        var keys: IKEKeys
        var expected: UInt32 = 0
        var last: (id: UInt32, reply: Data)?
        init(own: Data, theirs: Data, keys: IKEKeys) { self.own = own; self.theirs = theirs; self.keys = keys }
    }

    private final class Session: @unchecked Sendable {
        var associations: [Association]
        /// The first exchange, which the proof of the secret covers.
        let request: Data, reply: Data, theirNonce: Data, ownNonce: Data
        var address: SocketAddress, port: UDPPort
        var device: VPNDevice?
        var children: [ESPAssociation] = []
        var network: TunnelNetwork?
        var heard = NIODeadline.now()
        init(_ a: Association, request: Data, reply: Data, theirNonce: Data, ownNonce: Data, address: SocketAddress, port: UDPPort) {
            associations = [a]
            self.request = request; self.reply = reply; self.theirNonce = theirNonce; self.ownNonce = ownNonce
            self.address = address; self.port = port
        }
    }

    private let loop: EventLoop
    private let handler: ConnectionHandler
    private let devices: VPNDevices
    private let wanted: (ike: Int, nat: Int)
    private(set) var ike: UDPPort?, nat: UDPPort?
    private var watch: RepeatedTask?
    /// By our own SPI.
    private var sessions: [Data: Session] = [:]
    private var children: [Data: Session] = [:]
    /// Where DNS questions go; tests set their own.
    var resolver: SocketAddress?
    var reachesIPv6: () -> Bool = TunnelNetwork.hasIPv6

    init(group: EventLoopGroup, handler: ConnectionHandler, devices: VPNDevices, ports: (ike: Int, nat: Int)) {
        loop = group.next()
        self.handler = handler
        self.devices = devices
        wanted = ports
    }

    var localPorts: (ike: Int, nat: Int) { (ike?.number ?? 0, nat?.number ?? 0) }

    func start() async throws {
        func bind(_ port: Int, _ body: @escaping @Sendable (Data, SocketAddress, UDPPort) -> Void) async throws -> UDPPort {
            let made = UDPPort(port, loop: loop, capacity: 4096, receive: body)
            do {
                try await made.open()
                return made
            } catch let error as IOError where error.errnoCode == EADDRINUSE {
                throw EngineError("The VPN needs UDP port \(port), which another program uses, perhaps another VPN.")
            }
        }
        ike = try await bind(wanted.ike) { [weak self] d, from, port in self?.message(d, from, port) }
        do {
            nat = try await bind(wanted.nat) { [weak self] d, from, port in
                // Four zero bytes: a message about keys. One byte: only to keep the way open. Everything else is a packet.
                guard d.count >= 8 else { return }
                if d.prefix(4).allSatisfy({ $0 == 0 }) { self?.message(Data(d[4...]), from, port) } else { self?.packet(d, from) }
            }
        } catch { await ike?.close(); throw error }
        watch = loop.scheduleRepeatedTask(initialDelay: .seconds(30), delay: .seconds(30)) { [weak self] _ in self?.markSilent() }
        devices.onRemoved = { [weak self] id in
            guard let self else { return }
            loop.execute { self.sessions.values.filter { $0.device?.id == id }.forEach { self.end($0, tell: true) } }
        }
    }

    /// The devices are told, so they go back to their normal network at once.
    func stop() async {
        devices.onRemoved = nil
        watch?.cancel()
        try? await loop.submit { self.sessions.values.forEach { self.end($0, tell: true) } }.get()
        await ike?.close()
        await nat?.close()
    }

    // MARK: Messages about keys

    private func transmit(_ d: Data, _ to: SocketAddress, _ port: UDPPort) {
        port.send((port === nat ? Data(count: 4) : Data()) + d, to: to)
    }

    private func message(_ m: Data, _ from: SocketAddress, _ port: UDPPort) {
        guard let header = IKEHeader(m) else { return }
        if header.exchange == 34 {
            guard !header.isResponse, header.id == 0 else { return }
            return begin(m, header, from, port)
        }
        // Answers can only be to our farewell.
        guard !header.isResponse, let session = sessions[header.responder], let a = session.associations.first(where: { $0.own == header.responder }), a.theirs == header.initiator else { return }
        if let last = a.last, last.id == header.id {
            // Sent again, because our answer was lost, perhaps with the way to it: it goes to where the question came from (RFC 7296, 2.11).
            // Anybody could have copied the question, so the device's packets still go where they went.
            if (try? a.keys.open(header, m)) != nil { transmit(last.reply, from, port) }
            return
        }
        guard header.id == a.expected, let payloads = try? a.keys.open(header, m) else { return }
        heard(session, from, port)
        let (reply, after) = answer(session, a, header, payloads)
        let h = IKEHeader(initiator: a.theirs, responder: a.own, exchange: header.exchange, flags: 0x20, id: header.id)
        guard let sealed = try? a.keys.seal(h, reply) else { return }
        a.last = (header.id, sealed)
        a.expected += 1
        transmit(sealed, from, port)
        after?()
    }

    private static func random(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }

    /// IKE_SA_INIT: agreement on keys, with nobody known yet.
    private func begin(_ m: Data, _ header: IKEHeader, _ from: SocketAddress, _ port: UDPPort) {
        if let same = sessions.values.first(where: { $0.device == nil && $0.request == m }) { return transmit(same.reply, from, port) }
        guard sessions.values.filter({ $0.device == nil }).count < Self.halfOpenLimit, let payloads = try? IKEPayload.parse(first: header.first, Data(m[IKEHeader.size...])) else { return }
        func reply(_ own: Data, _ list: [IKEPayload]) -> Data {
            let body = IKEPayload.write(list)
            return IKEHeader(initiator: header.initiator, responder: own, exchange: 34, flags: 0x20, id: 0).bytes(first: list[0].kind, length: IKEHeader.size + body.count) + body
        }
        guard let sa = payloads.first(where: { $0.kind == IKEPayload.Kind.sa }), let ke = payloads.first(where: { $0.kind == IKEPayload.Kind.ke }), ke.body.count > 4,
              let nonce = payloads.first(where: { $0.kind == IKEPayload.Kind.nonce })?.body, (16...256).contains(nonce.count), let offers = try? IKEProposal.parse(sa.body) else { return }
        let group = ke.body.be16(0)
        guard let choice = IKEProposal.choose(offers, proto: 1, spi: Data(), preferredGroup: group) else {
            return transmit(reply(Data(count: 8), [.notify(IKENotify.noProposal)]), from, port)
        }
        guard choice.suite.group == group else {
            var wanted = Data()
            wanted.add16(choice.suite.group)
            return transmit(reply(Data(count: 8), [.notify(IKENotify.invalidKE, wanted)]), from, port)
        }
        guard let agreed = try? IKEGroup.agree(group, Data(ke.body[4...])) else { return }
        let own = Self.random(8), ownNonce = Self.random(32)
        var value = Data()
        value.add16(group)
        value.add16(0)
        // Addresses that never match: the device takes us for being behind a router and puts its packets into UDP, the only way to get them without administrator rights.
        let made = reply(own, [choice.answer, IKEPayload(IKEPayload.Kind.ke, value + agreed.own), IKEPayload(IKEPayload.Kind.nonce, ownNonce),
                               .notify(IKENotify.natSource, Self.random(20)), .notify(IKENotify.natDestination, Self.random(20))])
        let seed = choice.suite.prf(nonce + ownNonce, agreed.secret)
        let a = Association(own: own, theirs: header.initiator, keys: IKEKeys(choice.suite, seed: seed, nonces: nonce + ownNonce, initiator: header.initiator, responder: own))
        a.expected = 1
        let session = Session(a, request: m, reply: made, theirNonce: nonce, ownNonce: ownNonce, address: from, port: port)
        sessions[own] = session
        loop.scheduleTask(in: .seconds(30)) { [weak self] in if session.device == nil { self?.end(session, tell: false) } }
        transmit(made, from, port)
    }

    /// The answer to a protected message, and what to do once it is sent.
    private func answer(_ session: Session, _ a: Association, _ header: IKEHeader, _ payloads: [IKEPayload]) -> ([IKEPayload], after: (() -> Void)?) {
        if let strange = payloads.first(where: { $0.critical && !(33...48).contains($0.kind) }) { return ([.notify(IKENotify.unsupportedCritical, Data([strange.kind]))], nil) }
        switch header.exchange {
        case 35 where session.device == nil: return authenticate(session, a, payloads)
        case 36 where session.device != nil: return (renew(session, a, payloads), nil)
        case 37 where session.device != nil: return inform(session, a, payloads)
        default: return ([.notify(IKENotify.invalidSyntax)], nil)
        }
    }

    /// IKE_AUTH: which device it is, its proof, and the first keys for packets.
    private func authenticate(_ session: Session, _ a: Association, _ payloads: [IKEPayload]) -> ([IKEPayload], after: (() -> Void)?) {
        func find(_ kind: UInt8) -> Data? { payloads.first { $0.kind == kind }?.body }
        guard let identity = find(IKEPayload.Kind.idi), identity.count > 4, let proof = find(IKEPayload.Kind.auth), proof.count > 4, proof[0] == 2,
              let device = devices.device(identifier: Data(identity[4...])) else {
            return ([.notify(IKENotify.authenticationFailed)], { self.end(session, tell: false) })
        }
        let secret = Data(device.secret.utf8), sent = Data(proof[4...])
        let right = a.keys.authentication(secret: secret, message: session.request, nonce: session.ownNonce, identity: identity, ours: false)
        guard sent.count == right.count, zip(sent, right).reduce(UInt8(0), { $0 | $1.0 ^ $1.1 }) == 0 else {
            return ([.notify(IKENotify.authenticationFailed)], { self.end(session, tell: false) })
        }
        // It comes back after its network changed, or after it lost the connection.
        for old in sessions.values where old.device?.id == device.id { end(old, tell: false) }
        session.device = device
        devices.set(device.id, connected: true)
        let network = TunnelNetwork(device: device.address, loop: loop, handler: handler) { [weak session] in
            TrafficSource(name: device.name, device: session?.address.ipAddress ?? "VPN")
        } output: { [weak self, weak session] packet in if let self, let session { self.send(packet, session) } }
        network.resolver = resolver
        network.reachesIPv6 = reachesIPv6
        session.network = network

        let me = find(IKEPayload.Kind.idr) ?? Data([2, 0, 0, 0]) + Data("traffic-inspector".utf8)
        var reply = [IKEPayload(IKEPayload.Kind.idr, me),
                     IKEPayload(IKEPayload.Kind.auth, Data([2, 0, 0, 0]) + a.keys.authentication(secret: secret, message: session.reply, nonce: session.theirNonce, identity: me, ours: true))]
        if let asked = find(IKEPayload.Kind.configuration), asked.first == 1 { reply.append(configuration(device, asked)) }
        reply += child(session, a, payloads, nonces: session.theirNonce + session.ownNonce, first: true)
        return (reply, nil)
    }

    private static func address6(_ device: VPNDevice) -> Data { Data([0xfd, 0x54, 0x49]) + Data(count: 12) + [UInt8(device.number)] }

    /// Its addresses in the tunnel, and the name server, which is us.
    private func configuration(_ device: VPNDevice, _ asked: Data) -> IKEPayload {
        var body = Data([2, 0, 0, 0]), kinds: Set<UInt16> = [], i = 4
        while i + 4 <= asked.count { kinds.insert(asked.be16(i) & 0x7FFF); i += 4 + Int(asked.be16(i + 2)) }
        func add(_ kind: UInt16, _ value: Data) { body.add16(kind); body.add16(UInt16(value.count)); body += value }
        add(1, device.address)
        add(3, Data([10, 78, 0, 1]))
        // Without an address of its own IPv6 would go past the inspector.
        if kinds.contains(8) { add(8, Self.address6(device) + [128]) }
        return IKEPayload(IKEPayload.Kind.configuration, body)
    }

    /// Traffic selectors as start and end address, IPv4 and IPv6.
    private static func selectors(_ d: Data?) -> [(kind: UInt8, start: Data, end: Data, raw: Data)] {
        guard let d, d.count > 4 else { return [] }
        var out: [(UInt8, Data, Data, Data)] = [], i = 4
        while i + 8 <= d.count {
            let n = Int(d.be16(i + 2)), size = d[i] == 7 ? 4 : 16
            guard n >= 8, i + n <= d.count else { break }
            if (d[i] == 7 || d[i] == 8), n == 8 + 2 * size { out.append((d[i], Data(d[(i + 8)..<(i + 8 + size)]), Data(d[(i + 8 + size)..<(i + n)]), Data(d[i..<(i + n)]))) }
            i += n
        }
        return out
    }

    /// New keys for packets; `first` within IKE_AUTH, later with a key agreement if the device wants one.
    private func child(_ session: Session, _ a: Association, _ payloads: [IKEPayload], nonces: Data, first: Bool) -> [IKEPayload] {
        func find(_ kind: UInt8) -> Data? { payloads.first { $0.kind == kind }?.body }
        guard let device = session.device, let sa = find(IKEPayload.Kind.sa), var offers = try? IKEProposal.parse(sa) else { return [.notify(IKENotify.invalidSyntax)] }
        if first { for i in offers.indices { offers[i].transforms.removeAll { $0.type == 4 } } }
        let ke = first ? nil : find(IKEPayload.Kind.ke).flatMap { $0.count > 4 ? $0 : nil }
        let own = Self.random(4)
        // Values up to 255 are reserved, and zero would look like a message about keys.
        guard own[0] != 0, let choice = IKEProposal.choose(offers, proto: 3, spi: own, preferredGroup: ke?.be16(0)), choice.theirs.spi.count == 4 else {
            return own[0] == 0 ? child(session, a, payloads, nonces: nonces, first: first) : [.notify(IKENotify.noProposal)]
        }
        let inside = [device.address, Self.address6(device)]
        let theirs = Self.selectors(find(IKEPayload.Kind.tsi)).filter { s in
            let address = inside[s.kind == 7 ? 0 : 1]
            return !address.lexicographicallyPrecedes(s.start) && !s.end.lexicographicallyPrecedes(address)
        }
        let kinds = Set(theirs.map(\.kind)), ours = Self.selectors(find(IKEPayload.Kind.tsr)).filter { kinds.contains($0.kind) }
        guard kinds.contains(7), ours.contains(where: { $0.kind == 7 }) else { return [.notify(IKENotify.tsUnacceptable)] }

        var secret = Data(), exchange: [IKEPayload] = []
        if choice.suite.group != 0 {
            guard let ke, ke.be16(0) == choice.suite.group, let agreed = try? IKEGroup.agree(choice.suite.group, Data(ke[4...])) else {
                var wanted = Data()
                wanted.add16(choice.suite.group)
                return [.notify(IKENotify.invalidKE, wanted)]
            }
            secret = agreed.secret
            var value = Data()
            value.add16(choice.suite.group)
            value.add16(0)
            exchange = [IKEPayload(IKEPayload.Kind.ke, value + agreed.own)]
        }
        let material = a.keys.suite.prf.expand(a.keys.derive, secret + nonces, ESPAssociation.materialLength(choice.suite))
        session.children.append(ESPAssociation(choice.suite, material: material, ownSPI: own, theirSPI: choice.theirs.spi))
        children[own] = session
        // The device deletes what it replaced; one that does not must not pile them up.
        if session.children.count > 4 { children[session.children.removeFirst().ownSPI] = nil }

        func write(_ list: [Data]) -> Data { list.reduce(Data([UInt8(list.count), 0, 0, 0]), +) }
        let narrowed = kinds.sorted().map { kind -> Data in
            let address = inside[kind == 7 ? 0 : 1]
            var d = Data([kind, 0])
            d.add16(UInt16(8 + 2 * address.count))
            return d + [0, 0, 0xFF, 0xFF] + address + address
        }
        return [choice.answer] + exchange + [IKEPayload(IKEPayload.Kind.tsi, write(narrowed)), IKEPayload(IKEPayload.Kind.tsr, write(ours.map(\.raw)))]
    }

    /// CREATE_CHILD_SA: new keys for packets, or for these messages themselves.
    private func renew(_ session: Session, _ a: Association, _ payloads: [IKEPayload]) -> [IKEPayload] {
        func find(_ kind: UInt8) -> Data? { payloads.first { $0.kind == kind }?.body }
        guard let sa = find(IKEPayload.Kind.sa), let offers = try? IKEProposal.parse(sa), let nonce = find(IKEPayload.Kind.nonce), (16...256).contains(nonce.count) else { return [.notify(IKENotify.invalidSyntax)] }
        let ownNonce = Self.random(32)
        guard offers.first?.proto == 1 else {
            if let old = payloads.compactMap(\.notification).first(where: { $0.type == IKENotify.rekey }), !session.children.contains(where: { $0.theirSPI == old.spi }) {
                return [.notify(IKENotify.childNotFound, spi: old.spi, proto: 3)]
            }
            var reply = child(session, a, payloads, nonces: nonce + ownNonce, first: false)
            if reply.count > 1 { reply.insert(IKEPayload(IKEPayload.Kind.nonce, ownNonce), at: 1) }
            return reply
        }
        let own = Self.random(8)
        guard let ke = find(IKEPayload.Kind.ke), ke.count > 4, let choice = IKEProposal.choose(offers, proto: 1, spi: own, preferredGroup: ke.be16(0)), choice.theirs.spi.count == 8 else { return [.notify(IKENotify.noProposal)] }
        guard choice.suite.group == ke.be16(0), let agreed = try? IKEGroup.agree(choice.suite.group, Data(ke[4...])) else {
            var wanted = Data()
            wanted.add16(choice.suite.group)
            return [.notify(IKENotify.invalidKE, wanted)]
        }
        let seed = a.keys.suite.prf(a.keys.derive, agreed.secret + nonce + ownNonce)
        session.associations.append(Association(own: own, theirs: choice.theirs.spi, keys: IKEKeys(choice.suite, seed: seed, nonces: nonce + ownNonce, initiator: choice.theirs.spi, responder: own)))
        sessions[own] = session
        if session.associations.count > 3 { sessions[session.associations.removeFirst().own] = nil }
        var value = Data()
        value.add16(choice.suite.group)
        value.add16(0)
        return [choice.answer, IKEPayload(IKEPayload.Kind.nonce, ownNonce), IKEPayload(IKEPayload.Kind.ke, value + agreed.own)]
    }

    /// INFORMATIONAL: "are you there?", and the end of keys or of everything.
    private func inform(_ session: Session, _ a: Association, _ payloads: [IKEPayload]) -> ([IKEPayload], after: (() -> Void)?) {
        var gone = Data()
        for p in payloads where p.kind == IKEPayload.Kind.delete && p.body.count >= 4 {
            if p.body[0] == 1 {
                return ([], {
                    session.associations.removeAll { $0 === a }
                    self.sessions[a.own] = nil
                    if session.associations.isEmpty { self.end(session, tell: false) }
                })
            }
            for i in stride(from: 4, to: p.body.count - 3, by: 4) where p.body[0] == 3 && p.body[1] == 4 {
                guard let at = session.children.firstIndex(where: { $0.theirSPI == Data(p.body[i..<(i + 4)]) }) else { continue }
                gone += session.children[at].ownSPI
                children[session.children[at].ownSPI] = nil
                session.children.remove(at: at)
            }
        }
        guard !gone.isEmpty else { return ([], nil) }
        var body = Data([3, 4])
        body.add16(UInt16(gone.count / 4))
        return ([IKEPayload(IKEPayload.Kind.delete, body + gone)], nil)
    }

    private func end(_ session: Session, tell: Bool) {
        if tell, session.device != nil, let a = session.associations.last,
           let farewell = try? a.keys.seal(IKEHeader(initiator: a.theirs, responder: a.own, exchange: 37, flags: 0, id: 0), [IKEPayload(IKEPayload.Kind.delete, Data([1, 0, 0, 0]))]) {
            transmit(farewell, session.address, session.port)
        }
        for a in session.associations { sessions[a.own] = nil }
        for c in session.children { children[c.ownSPI] = nil }
        session.associations = []
        session.children = []
        session.network?.close()
        session.network = nil
        if let id = session.device?.id, !sessions.values.contains(where: { $0.device?.id == id }) { devices.set(id, connected: false) }
    }

    /// Something genuine came from the device: that is where it is now.
    private func heard(_ session: Session, _ from: SocketAddress, _ port: UDPPort) {
        session.address = from
        session.port = port
        session.heard = .now()
        if let id = session.device?.id { devices.set(id, connected: true) }
    }

    /// A device that went out of the network does not say so. Its keys stay, in case it comes back.
    private func markSilent() {
        for s in sessions.values where s.heard + Self.silence < .now() { if let id = s.device?.id { devices.set(id, connected: false) } }
    }

    // MARK: Packets

    private func packet(_ d: Data, _ from: SocketAddress) {
        guard let session = children[Data(d.prefix(4))], let i = session.children.firstIndex(where: { $0.ownSPI == d.prefix(4) }), let packet = session.children[i].open(d) else { return }
        guard let nat else { return }
        heard(session, from, nat)
        if !packet.isEmpty { session.network?.receive(packet) }
    }

    private func send(_ packet: Data, _ session: Session) {
        guard let nat, let last = session.children.indices.last, let sealed = session.children[last].seal(packet) else { return }
        nat.send(sealed, to: session.address)
    }
}
