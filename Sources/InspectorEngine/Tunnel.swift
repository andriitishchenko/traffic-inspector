import Foundation
import InspectorCore
import NIOCore
import NIOPosix

extension Data {
    var littleEndian32: UInt32 { prefix(4).reversed().reduce(0) { $0 << 8 | UInt32($1) } }
    func be16(_ i: Int) -> UInt16 { UInt16(self[startIndex + i]) << 8 | UInt16(self[startIndex + i + 1]) }
    func be32(_ i: Int) -> UInt32 { UInt32(be16(i)) << 16 | UInt32(be16(i + 2)) }
    mutating func add16(_ v: UInt16) { append(UInt8(v >> 8)); append(UInt8(v & 0xFF)) }
    mutating func add32(_ v: UInt32) { add16(UInt16(v >> 16)); add16(UInt16(truncatingIfNeeded: v)) }
    mutating func set16(_ i: Int, _ v: UInt16) { self[startIndex + i] = UInt8(v >> 8); self[startIndex + i + 1] = UInt8(v & 0xFF) }
}

/// Which packet numbers have been here: the highest and a bitmap of the 64 before it.
struct ReplayWindow {
    private var highest: UInt64 = 0, seen: UInt64 = 0, any = false

    /// False for a packet that was here before, or is too old to tell.
    mutating func accept(_ counter: UInt64) -> Bool {
        if !any { any = true; highest = counter; seen = 1; return true }
        if counter > highest {
            let shift = counter - highest
            seen = shift > 63 ? 1 : seen << shift | 1
            highest = counter
            return true
        }
        let age = highest - counter
        guard age < 64, seen & (1 << age) == 0 else { return false }
        seen |= 1 << age
        return true
    }
}

/// Packets that come in pieces, until all of a packet are here.
struct Fragments {
    /// Of packets under way, and of pieces in one: the longest there is has some fifty in a tunnel like this.
    static let most = 16, mostPieces = 128
    static let patience = TimeAmount.seconds(30)

    private struct Packet {
        var pieces: [(at: Int, data: Data)] = [], size = 0, whole: Int?
        let since: NIODeadline
    }
    private var packets: [Data: Packet] = [:]

    /// The content of the packet `id`, when this was the last piece missing.
    mutating func add(_ id: Data, at: Int, isLast: Bool, _ d: Data, now: NIODeadline = .now()) -> Data? {
        packets = packets.filter { now - $0.value.since < Self.patience }
        let end = at + d.count
        guard !d.isEmpty, isLast || d.count % 8 == 0, end <= 0xFFFF else { return nil }
        var p = packets.removeValue(forKey: id) ?? Packet(since: now)
        if !p.pieces.contains(where: { $0.at == at && $0.data.count == d.count }) {
            // Pieces that overlap or lie beyond the end are nobody's honest packet.
            guard p.pieces.count < Self.mostPieces, !p.pieces.contains(where: { $0.at < end && at < $0.at + $0.data.count }),
                  isLast ? p.whole == nil && p.pieces.allSatisfy({ $0.at < at }) : end <= p.whole ?? end else { return nil }
            p.pieces.append((at, d))
            p.size += d.count
            if isLast { p.whole = end }
            if p.size == p.whole { return p.pieces.sorted { $0.at < $1.at }.reduce(into: Data()) { $0 += $1.data } }
        }
        if packets.count >= Self.most, let oldest = packets.min(by: { $0.value.since < $1.value.since })?.key { packets[oldest] = nil }
        packets[id] = p
        return nil
    }
}

/// The network one device sees through a VPN: TCP connections go to the engine as if they had come through the proxy, DNS is answered by
/// this Mac's resolver, QUIC is refused so that apps use TCP, other UDP is passed on. Everything runs on one event loop.
/// IP packets in, IP packets out; the VPN protocols only carry them.
///
/// Because TCP itself ends here, `NetworkConditions.lossPercent` loses real packets, which both sides then retransmit.
final class TunnelNetwork: @unchecked Sendable {
    /// Until where a loss is being made good; with none it goes along: more than 2 GB behind, it would look as if it were ahead.
    static func recovery(_ recover: UInt32, confirmed una: UInt32) -> UInt32 { Int32(bitPattern: una &- recover) < 0 ? recover : una }

    static let mtu = 1280

    /// The device's addresses in the tunnel; the IPv6 one is what it writes from.
    let device: Data
    private var device6: Data?
    /// Whether names may lead the device to IPv6: only when this Mac reaches it too.
    var reachesIPv6: () -> Bool = TunnelNetwork.hasIPv6
    private let loop: EventLoop
    private let handler: ConnectionHandler
    private let source: () -> TrafficSource
    private let output: (Data) -> Void
    private var connections: [Data: TunnelTCP] = [:]
    private var datagrams: [Data: DatagramFlow] = [:]
    private let lookups: LookupLog
    private var fragments = Fragments()
    /// Names from DNS answers: what the device was looking for when it connects to an address.
    private var names = RecentNames()
    /// Where DNS questions go; tests set their own.
    var resolver: SocketAddress?

    init(device: Data, loop: EventLoop, handler: ConnectionHandler, source: @escaping () -> TrafficSource, output: @escaping (Data) -> Void) {
        self.device = device
        self.loop = loop
        self.handler = handler
        self.source = source
        self.output = output
        lookups = LookupLog(handler.services.recorder)
    }

    func close() {
        connections.values.forEach { $0.abort() }
        datagrams.values.forEach { $0.close() }
    }

    /// An IP packet around `payload`, whose own checksum field is at `checksum`; the version is that of `from`.
    func send(protocol number: UInt8, from: Data, _ payload: Data, checksum: Int) {
        if from.count == 16 { return send6(protocol: number, from: from, payload, checksum: checksum) }
        var body = payload, pseudo = from + device
        pseudo.append(contentsOf: [0, number])
        pseudo.add16(UInt16(payload.count))
        let sum = Self.checksum(number == 1 ? body : pseudo + body)
        body.set16(checksum, sum == 0 && number == 17 ? 0xFFFF : sum)
        let pieces = pieces(body, header: 20)
        for (at, piece, isLast) in pieces {
            var head = Data([0x45, 0])
            head.add16(UInt16(20 + piece.count))
            // In one piece it needs no number, and says that it is not to be taken apart.
            head.add16(pieces.count == 1 ? 0 : UInt16(truncatingIfNeeded: cut))
            head.add16(pieces.count == 1 ? 0x4000 : UInt16(at / 8) | (isLast ? 0 : 0x2000))
            head += [64, number, 0, 0]
            head += from + device
            head.set16(10, Self.checksum(head))
            output(head + piece)
        }
    }

    /// How many packets were cut into pieces: the number that keeps the pieces of one together.
    private var cut: UInt32 = 0
    /// What fits into the tunnel at a time. All pieces but the last have a length that 8 divides.
    private func pieces(_ body: Data, header: Int) -> [(at: Int, Data, isLast: Bool)] {
        guard header + body.count > Self.mtu else { return [(0, body, true)] }
        cut &+= 1
        let most = (Self.mtu - header) / 8 * 8
        return stride(from: 0, to: body.count, by: most).map { ($0, Data(body.dropFirst($0).prefix(most)), $0 + most >= body.count) }
    }

    private func send6(protocol number: UInt8, from: Data, _ payload: Data, checksum: Int) {
        guard let device6 else { return }
        var body = payload, pseudo = from + device6
        pseudo.add32(UInt32(payload.count))
        pseudo += [0, 0, 0, number]
        let sum = Self.checksum(pseudo + body)
        body.set16(checksum, sum == 0 && number == 17 ? 0xFFFF : sum)
        let whole = 40 + body.count <= Self.mtu
        for (at, piece, isLast) in pieces(body, header: whole ? 40 : 48) {
            var head = Data([0x60, 0, 0, 0]), part = Data()
            if !whole {
                part += [number, 0]
                part.add16(UInt16(at) | (isLast ? 0 : 1))
                part.add32(cut)
            }
            head.add16(UInt16(part.count + piece.count))
            head += [whole ? number : 44, 64]
            output(head + from + device6 + part + piece)
        }
    }

    /// Without the header there is less room for what is in the packet.
    static func headerSize(_ address: Data) -> Int { address.count == 16 ? 40 : 20 }

    static func text(_ address: Data) -> String {
        guard address.count == 16 else { return address.map(String.init).joined(separator: ".") }
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = Array(address).withUnsafeBytes { inet_ntop(AF_INET6, $0.baseAddress, &out, socklen_t(out.count)) }
        return String(decoding: out.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// A route to the IPv6 internet. Connecting a UDP socket only looks it up; nothing is sent.
    static func hasIPv6() -> Bool {
        let fd = socket(AF_INET6, SOCK_DGRAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var a = sockaddr_in6()
        a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        a.sin6_family = sa_family_t(AF_INET6)
        a.sin6_port = UInt16(53).bigEndian
        inet_pton(AF_INET6, "2001:4860:4860::8888", &a.sin6_addr)
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) == 0 } }
    }

    static func checksum(_ d: Data) -> UInt16 {
        var sum: UInt32 = 0
        d.withUnsafeBytes { p in
            var i = 0
            while i + 1 < p.count { sum += UInt32(p[i]) << 8 | UInt32(p[i + 1]); i += 2 }
            if i < p.count { sum += UInt32(p[i]) << 8 }
        }
        while sum >> 16 != 0 { sum = sum & 0xFFFF + sum >> 16 }
        return ~UInt16(sum)
    }

    /// Milliseconds until something unconfirmed is sent again, longer each time, and longer for a device that is far away. Tests do not want to wait that long.
    var firstWait: Int64 = 300
    /// How long a device may keep a connection that is over for the engine.
    var lastWait: TimeAmount = .seconds(30)

    /// One IP packet from the device.
    func receive(_ p: Data) {
        if let first = p.first, first >> 4 == 6 { return receive6(p) }
        guard p.count >= 20, p[0] >> 4 == 4 else { return }
        let head = Int(p[0] & 15) * 4, total = Int(p.be16(2)), piece = p.be16(6)
        guard head >= 20, total > head, total <= p.count else { return }
        if piece & 0x3FFF != 0 {
            guard let whole = fragments.add(p[4..<6] + p[9..<10] + p[12..<20], at: Int(piece & 0x1FFF) * 8, isLast: piece & 0x2000 == 0, Data(p[head..<total])),
                  head + whole.count <= 0xFFFF else { return }
            var packet = Data(p[0..<head])
            packet.set16(2, UInt16(head + whole.count))
            packet.set16(6, 0)
            return receive(packet + whole)
        }
        guard total >= head + 8 else { return }
        let target = Data(p[16..<20]), body = Data(p[head..<total])
        switch p[9] {
        case 6: tcp(target, body)
        case 17: udp(target, body, packet: Data(p[0..<min(total, head + 8)]))
        case 1 where body[0] == 8:
            // Ping: answered for every address, it shows that the tunnel works.
            var reply = body
            reply[0] = 0
            reply.set16(2, 0)
            send(protocol: 1, from: target, reply, checksum: 2)
        default: break
        }
    }

    private func receive6(_ p: Data) {
        guard p.count >= 48 else { return }
        let from = Data(p[8..<24]), target = Data(p[24..<40]), total = 40 + Int(p.be16(4))
        // Only addresses that lead somewhere: not multicast, not those of the link itself.
        guard total <= p.count, from[0] != 0xFF, from[0..<2] != Data([0xFE, 0x80]), from != Data(count: 16),
              target[0] != 0xFF, target[0..<2] != Data([0xFE, 0x80]) else { return }
        var kind = p[6], head = 40, named = 6
        // Options before the content.
        while [0, 43, 60].contains(kind) {
            guard head + 8 <= total else { return }
            (kind, named, head) = (p[head], head, head + (Int(p[head + 1]) + 1) * 8)
        }
        guard head + 8 <= total else { return }
        if kind == 44 {
            let place = p.be16(head + 2)
            guard let whole = fragments.add(p[head + 4..<head + 8] + p[8..<40], at: Int(place & 0xFFF8), isLast: place & 1 == 0, Data(p[head + 8..<total])),
                  head - 40 + whole.count <= 0xFFFF else { return }
            var packet = Data(p[0..<head])
            packet[named] = p[head]
            packet.set16(4, UInt16(head - 40 + whole.count))
            return receive6(packet + whole)
        }
        device6 = from
        let body = Data(p[head..<total])
        switch kind {
        case 6: tcp(target, body)
        // An error message must fit into the smallest packet there is.
        case 17: udp(target, body, packet: Data(p[0..<min(total, 1280 - 48)]))
        case 58 where body[0] == 128:
            var reply = body
            reply[0] = 129
            reply.set16(2, 0)
            send(protocol: 58, from: target, reply, checksum: 2)
        default: break
        }
    }

    // MARK: TCP

    private func tcp(_ target: Data, _ s: Data) {
        guard s.count >= 20 else { return }
        let id = target + s[0..<4], flags = s[13]
        if let c = connections[id] { return c.receive(s) }
        guard flags & 0x12 == 0x02 else {
            // Not for any connection here, for example one from before a restart.
            if flags & 0x04 == 0 { TunnelTCP.refuse(s, target: target, server: self) }
            return
        }
        let address = Self.text(target), port = Int(s.be16(2))
        let source = self.source()
        // The tunnel's own address: the name server that devices are given, here for answers too long for a datagram.
        if port == 53, target == Data([10, 77, 0, 1]) || target == Data([10, 78, 0, 1]), let ip = (resolver ?? Self.systemResolver())?.ipAddress {
            return open(id, s, target, source, host: ip, port: port, address: ip, guessed: false, isFixed: true)
        }
        open(id, s, target, source, host: names[target] ?? address, port: port, address: address, guessed: names[target] != nil)
    }

    private func open(_ id: Data, _ s: Data, _ target: Data, _ source: TrafficSource, host: String, port: Int, address: String, guessed: Bool, isFixed: Bool = false) {
        let loss = handler.conditions(source: source, host: host, port: port)?.lossPercent ?? 0
        do {
            let connection = try TunnelTCP(s, target: target, loss: loss, loop: loop, server: self) { [weak self] in self?.connections[id] = nil }
            connections[id] = connection
            let handler = self.handler
            connection.open { stream in await handler.handle(stream, source: source, host: host, port: port, address: address, losesPackets: true, nameIsGuess: guessed, isFixed: isFixed) }
        } catch { TunnelTCP.refuse(s, target: target, server: self) }
    }

    // MARK: UDP

    private func udp(_ target: Data, _ d: Data, packet: Data) {
        let from = d.be16(0), port = d.be16(2), payload = Data(d.dropFirst(8))
        if port == 443 {
            // QUIC cannot be read here. "Port unreachable" makes the app go on over TCP at once.
            let six = target.count == 16
            let m = Data([six ? 1 : 3, six ? 4 : 3, 0, 0, 0, 0, 0, 0]) + packet
            return send(protocol: six ? 58 : 1, from: target, m, checksum: 2)
        }
        var destination: SocketAddress?
        if port == 53 {
            if let empty = DNSMessage.emptyAnswer(payload, ipv6: reachesIPv6) { return reply(empty, target, 53, from) }
            destination = resolver ?? Self.systemResolver()
        } else {
            let place = handler.services.upstream.addresses["\(Self.text(target)):\(port)"]
            destination = try? SocketAddress(ipAddress: place?.host ?? Self.text(target), port: place?.port ?? Int(port))
            // What this Mac serves only to itself is not for devices.
            if place == nil, destination?.isThisMacOnly == true { return }
        }
        guard let destination else { return }
        let id = target + d[0..<4], address = destination.ipAddress ?? ""
        if port == 53 { lookups.asked(payload, flow: id, source: source(), server: address, scope: handler.services.settings().scope) }
        if let flow = datagrams[id] { flow.log?.add(payload, fromClient: true); return flow.send(payload) }
        // An app that speaks to very many others must not leave the device without names: the quietest makes room.
        if datagrams.count >= 512 { datagrams.values.min { $0.used < $1.used }?.close() }
        var log: DatagramLog?
        if port != 53 {
            let source = self.source(), host = names[target] ?? address
            if case .inspect = handler.services.settings().scope.decide(source: source, host: host, port: Int(port)) {
                log = DatagramLog(handler.services.recorder, source: source, host: host, address: address, port: Int(port))
            }
        }
        let flow = DatagramFlow(group: loop, destination: destination, idleSeconds: port == 53 ? 10 : 60) { [weak self] answer in
            guard let self else { return }
            guard port == 53 else {
                log?.add(answer, fromClient: false)
                return self.reply(answer, target, port, from)
            }
            lookups.answered(answer, flow: id)
            for (address, name) in DNSMessage.addresses(answer) { names.add(address, name) }
            self.reply(answer.count > Self.mtu - 8 - Self.headerSize(target) ? DNSMessage.truncated(answer) : answer, target, port, from)
            // Every question comes from a port of its own: kept, a page full of names would use up all places.
            if let flow = datagrams[id], flow.isAnswered { flow.close() }
        } onClose: { [weak self] in
            log?.finish()
            self?.lookups.closed(flow: id)
            self?.datagrams[id] = nil
        }
        flow.log = log
        log?.add(payload, fromClient: true)
        datagrams[id] = flow
        flow.send(payload)
    }

    private func reply(_ payload: Data, _ source: Data, _ from: UInt16, _ to: UInt16) {
        guard payload.count <= 0xFFFF - 8 - Self.headerSize(source) else { return }
        var d = Data()
        d.add16(from)
        d.add16(to)
        d.add16(UInt16(8 + payload.count))
        d.add16(0)
        send(protocol: 17, from: source, d + payload, checksum: 6)
    }

    static func systemResolver() -> SocketAddress? {
        let lines = ((try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8)) ?? "").split(separator: "\n")
        for line in lines where line.hasPrefix("nameserver") {
            if let address = line.split(separator: " ").dropFirst().first, let a = try? SocketAddress(ipAddress: String(address), port: 53) { return a }
        }
        return try? SocketAddress(ipAddress: "1.1.1.1", port: 53)
    }
}

/// The last names; a device that stays connected for weeks looks up any number of them.
struct RecentNames {
    static let most = 10_000
    /// The older half goes as a whole; a name looked up again is among the new ones.
    private var known: [Data: String] = [:], older: [Data: String] = [:]
    subscript(_ address: Data) -> String? { known[address] ?? older[address] }
    mutating func add(_ address: Data, _ name: String) {
        if known.count >= Self.most / 2 { (known, older) = ([:], known) }
        known[address] = name
    }
    var count: Int { known.count + older.count }
}

/// The little of DNS that is needed.
enum DNSMessage {
    private static func name(_ d: Data, _ at: Int) -> (String, end: Int)? {
        var labels: [String] = [], i = at, end: Int?, jumps = 0, length = 0
        while i < d.count {
            let n = Int(d[i])
            if n == 0 { return (labels.joined(separator: "."), end ?? i + 1) }
            if n & 0xC0 == 0xC0 {
                guard i + 1 < d.count, jumps < 16 else { return nil }
                if end == nil { end = i + 2 }
                i = (n & 0x3F) << 8 | Int(d[i + 1])
                jumps += 1
                continue
            }
            length += 1 + n
            guard length <= 255, i + 1 + n <= d.count else { return nil }
            labels.append(String(decoding: d[(i + 1)..<(i + 1 + n)], as: UTF8.self))
            i += 1 + n
        }
        return nil
    }

    /// "No such record" for IPv6 addresses when this Mac cannot reach them, and for HTTPS records, whose keys would hide the
    /// server name and which lead to QUIC. Nil for a question to pass on.
    static func emptyAnswer(_ q: Data, ipv6: () -> Bool) -> Data? {
        guard q.count > 12, q.be16(4) == 1, let (_, end) = name(q, 12), end + 4 <= q.count, [28, 64, 65].contains(q.be16(end)), q.be16(end) != 28 || !ipv6() else { return nil }
        var a = Data(q[0..<2])
        a += [0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]
        return a + q[12..<(end + 4)]
    }

    /// Only the question, marked as cut off: the device asks again over TCP.
    static func truncated(_ a: Data) -> Data {
        guard a.count > 12, let (_, end) = name(a, 12), end + 4 <= a.count else { return a }
        var out = Data(a[0..<2])
        out += [a[2] | 0x02, a[3], 0, 1, 0, 0, 0, 0, 0, 0]
        return out + a[12..<(end + 4)]
    }

    /// The addresses in an answer, with the name that was asked for.
    static func addresses(_ a: Data) -> [(Data, String)] {
        guard a.count > 12, a.be16(4) == 1, let (asked, end) = name(a, 12) else { return [] }
        var out: [(Data, String)] = [], i = end + 4
        for _ in 0..<Int(a.be16(6)) {
            guard i < a.count, let (_, after) = name(a, i), after + 10 <= a.count else { break }
            let length = Int(a.be16(after + 8)), start = after + 10
            guard start + length <= a.count else { break }
            if a.be16(after) == 1 && length == 4 || a.be16(after) == 28 && length == 16 { out.append((Data(a[start..<(start + length)]), asked.lowercased())) }
            i = start + length
        }
        return out
    }
}

/// One UDP conversation of the device, over a socket of our own; closed when nothing passed for a while.
private final class DatagramFlow: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    private let destination: SocketAddress
    private let onData: (Data) -> Void, onClose: () -> Void
    private var channel: Channel?, waiting: [Data] = [], idle: Scheduled<Void>?, closed = false, isOpening = false
    private let loop: EventLoop, idleSeconds: Int64
    private var sent = 0, received = 0
    /// Nil when it is not to be recorded.
    var log: DatagramLog?
    var isAnswered: Bool { received >= sent }

    init(group: EventLoop, destination: SocketAddress, idleSeconds: Int64, onData: @escaping (Data) -> Void, onClose: @escaping () -> Void) {
        loop = group
        self.idleSeconds = idleSeconds
        self.destination = destination
        self.onData = onData
        self.onClose = onClose
        open()
        touch()
    }
    private func open() {
        isOpening = true
        // What does not fit is cut off in silence, and a datagram may be this long.
        // Without room for it the system refuses to send one over 9 KB.
        DatagramBootstrap(group: loop).channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: 65_536)).channelOption(.socketOption(.so_sndbuf), value: 65_536).channelInitializer { $0.pipeline.addHandler(self) }
            .bind(host: destination.protocol == .inet6 ? "::" : "0.0.0.0", port: 0).whenComplete { [loop] result in
                self.isOpening = false
                // Later: without a free file this comes at once, when nobody holds the flow yet, and it would stay for good.
                guard case .success(let c) = result else { return loop.execute { self.close() } }
                // Closed before there was a channel to close.
                guard !self.closed else { return c.close(promise: nil) }
                self.channel = c
                self.waiting.forEach(self.write)
                self.waiting = []
            }
    }
    /// One datagram that cannot leave, as when the network is away for a moment, makes the library close the socket: the next one gets another.
    func channelInactive(context: ChannelHandlerContext) { channel = nil }
    private(set) var used = NIODeadline.now()
    private func touch() {
        used = .now()
        idle?.cancel()
        idle = loop.scheduleTask(in: .seconds(idleSeconds)) { self.close() }
    }
    func send(_ d: Data) {
        touch()
        sent += 1
        guard channel == nil else { return write(d) }
        if waiting.count < 32 { waiting.append(d) }
        if !isOpening { open() }
    }
    private func write(_ d: Data) { channel?.writeAndFlush(AddressedEnvelope(remoteAddress: destination, data: ByteBuffer(bytes: d)), promise: nil) }
    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let e = unwrapInboundIn(data)
        guard e.remoteAddress == destination else { return }
        touch()
        received += 1
        onData(Data(e.data.readableBytesView))
    }
    func close() {
        guard !closed else { return }
        closed = true
        idle?.cancel()
        channel?.close(promise: nil)
        onClose()
    }
}

/// The server's side of one TCP connection of the device. Its bytes go through a socket pair, whose other end is an ordinary
/// `ByteStream` for the engine, so back pressure works the same way as for a real connection.
private final class TunnelTCP: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private static let windowShift: UInt8 = 4
    private static let window = 512 * 1024
    private unowned let server: TunnelNetwork
    private let loop: EventLoop
    private let target: Data, ports: Data
    private let loss: Double
    private let onEnd: () -> Void

    // Receiving.
    private var next: UInt32
    private var early: [UInt32: Data] = [:]
    private var undelivered = 0, theirFIN: UInt32?, finished = false
    // Sending: `unacked` starts at sequence number `una`; its first `flight` bytes are on their way.
    private var una: UInt32, unacked = Data(), flight = 0
    private var peerWindow: Int, peerShift: UInt8 = 0, mss: Int
    private var congestion: Int, threshold = Int.max, duplicates = 0, recover: UInt32
    private var established = false, noMore = false, finSent = false, ended = false
    /// `silent`: how often the timer ran out since the device last answered.
    private var timer: Scheduled<Void>?, retries = 0, silent = 0
    /// How long the device takes to answer, in milliseconds: on average, and how much that varies (RFC 6298). `timed`: what is being measured.
    private var smoothed = 0.0, varies: Double?, timed: (end: UInt32, at: NIODeadline)?
    private var quickest = 0.0
    /// The timer ran out for what was sent at `doubted`. Was its answer on the way, the timer waits `atLeast` until the next measurement.
    private var doubted: NIODeadline?, atLeast = 0.0, resent: NIODeadline?
    private var channel: Channel?, reading = true
    private var engineEnd: ByteStream?

    init(_ syn: Data, target: Data, loss: Double, loop: EventLoop, server: TunnelNetwork, onEnd: @escaping () -> Void) throws {
        self.server = server
        self.loop = loop
        self.target = target
        self.loss = loss
        self.onEnd = onEnd
        ports = syn[2..<4] + syn[0..<2]
        next = syn.be32(4) &+ 1
        una = .random(in: 0 ... .max)
        recover = una
        peerWindow = Int(syn.be16(14))
        mss = 536
        var scaled = false, i = 20
        let end = min(syn.count, Int(syn[12] >> 4) * 4)
        while i < end, syn[i] != 0 {
            if syn[i] == 1 { i += 1; continue }
            guard i + 1 < end, syn[i + 1] >= 2 else { break }
            if syn[i] == 2, i + 3 < end { mss = Int(syn.be16(i + 2)) }
            if syn[i] == 3, i + 2 < end { peerShift = min(14, syn[i + 2]); scaled = true }
            i += Int(syn[i + 1])
        }
        ownShift = scaled ? Self.windowShift : 0
        mss = max(88, min(mss, TunnelNetwork.mtu - 20 - TunnelNetwork.headerSize(target)))
        congestion = 10 * mss
    }
    private let ownShift: UInt8

    /// Both ends of the pair, then the handshake; `serve` gets the engine's end.
    func open(_ serve: @escaping @Sendable (ByteStream) async -> Void) {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { return abort() }
        ClientBootstrap(group: loop).channelOption(.allowRemoteHalfClosure, value: true).channelOption(.autoRead, value: false)
            .channelInitializer { channel in channel.eventLoop.makeCompletedFuture { try channel.pipeline.syncOperations.addHandler(self) } }
            .withConnectedSocket(fds[0]).whenComplete { result in
                guard case .success(let c) = result, !self.ended else { if case .success(let c) = result { c.close(promise: nil) }; return self.abort() }
                self.channel = c
                self.sendSYN()
                self.timed = (self.una &+ 1, .now())
            }
        let box = StreamBox()
        ClientBootstrap(group: loop).channelOption(.allowRemoteHalfClosure, value: true).channelOption(.autoRead, value: false)
            .channelInitializer { channel in channel.eventLoop.makeCompletedFuture { box.stream = try ByteStream.attach(to: channel) } }
            .withConnectedSocket(fds[1]).whenSuccess { _ in
                self.engineEnd = box.stream
                // Our end alone cannot tell a closed one from one that only has no more to say.
                box.stream!.channel.closeFuture.whenComplete { _ in self.engineGone = true; self.endIfDone() }
                Task { await serve(box.stream!) }
            }
    }
    private final class StreamBox: @unchecked Sendable { var stream: ByteStream? }

    // MARK: Segments out

    private var advertised: UInt16 { UInt16(clamping: max(0, Self.window - undelivered) >> Int(ownShift)) }

    private func segment(_ flags: UInt8, sequence: UInt32, _ data: Data = Data(), options: Data = Data(), window: UInt16? = nil) {
        if loss > 0, Double.random(in: 0..<100) < loss { return }
        var s = ports
        s.add32(sequence)
        s.add32(next)
        s.append(UInt8((20 + options.count) / 4) << 4)
        s.append(flags)
        s.add16(window ?? advertised)
        s.add16(0)
        s.add16(0)
        server.send(protocol: 6, from: target, s + options + data, checksum: 16)
    }

    static func refuse(_ s: Data, target: Data, server: TunnelNetwork) {
        var r = s[2..<4] + s[0..<2]
        let length = UInt32(max(0, s.count - Int(s[12] >> 4) * 4)) + (s[13] & 0x03 != 0 ? 1 : 0)
        let acked = s[13] & 0x10 != 0
        r.add32(acked ? s.be32(8) : 0)
        r.add32(s.be32(4) &+ length)
        r += [0x50, 0x14, 0, 0, 0, 0, 0, 0]
        server.send(protocol: 6, from: target, r, checksum: 16)
    }

    private func sendSYN() {
        timed = nil
        var options = Data([2, 4])
        options.add16(UInt16(TunnelNetwork.mtu - 20 - TunnelNetwork.headerSize(target)))
        if ownShift > 0 { options += [1, 3, 3, ownShift] }
        segment(0x12, sequence: una, options: options, window: UInt16(clamping: Self.window))
        arm()
    }

    private func acknowledge() { segment(0x10, sequence: una &+ UInt32(flight) &+ (finSent ? 1 : 0)) }

    /// New data as far as both windows allow, and the end after the last of it.
    private func pump() {
        guard established, !ended else { return }
        let allowed = min(peerWindow, congestion)
        while flight < unacked.count, !finSent, flight < allowed {
            let n = min(mss, unacked.count - flight, allowed - flight), from = unacked.startIndex + flight
            segment(0x18, sequence: una &+ UInt32(flight), Data(unacked[from..<(from + n)]))
            flight += n
            if timed == nil { timed = (una &+ UInt32(flight), .now()) }
            if timer == nil { arm() }
        }
        if noMore, !finSent, flight == unacked.count {
            segment(0x11, sequence: una &+ UInt32(flight))
            finSent = true
            if timer == nil { arm() }
        }
        // A closed window is asked about by the same timer.
        if flight == 0, !unacked.isEmpty, timer == nil { arm() }
        if unacked.count < Self.window, !reading, !noMore { reading = true; channel?.read() }
    }

    private func arm() {
        timer?.cancel()
        let first = max(server.firstWait, Int64(max(smoothed + 4 * (varies ?? 0), atLeast)))
        timer = loop.scheduleTask(in: .milliseconds(min(server.firstWait * 33, first << min(retries, 6)))) { self.timeout() }
    }

    private static func since(_ t: NIODeadline) -> Double { Double((NIODeadline.now() - t).nanoseconds) / 1_000_000 }

    /// What was sent twice cannot be measured: the answer may be to either.
    private func measure(_ ack: UInt32) {
        guard let t = timed, !Self.before(ack, t.end) else {
            // Nothing is known of this device yet: rather too long than always too early.
            if varies == nil { tooEarly() }
            return
        }
        let took = Self.since(t.at)
        (timed, doubted, atLeast) = (nil, nil, 0)
        quickest = varies == nil ? took : min(quickest, took)
        if let v = varies { (varies, smoothed) = (v * 0.75 + abs(smoothed - took) / 4, smoothed * 0.875 + took / 8) } else { (varies, smoothed) = (took / 2, took) }
    }
    private func tooEarly() {
        guard let d = doubted else { return }
        doubted = nil
        atLeast = min(Self.since(d) * 1.25, Double(server.firstWait * 5))
    }

    private func timeout() {
        timer = nil
        if let t = timed { doubted = t.at }
        timed = nil
        retries += 1
        silent += 1
        guard silent < 12 else { return abort() }
        if !established { return sendSYN() }
        threshold = max(2 * mss, min(flight, congestion) / 2)
        congestion = mss
        duplicates = 0
        recover = una &+ UInt32(flight)
        // Go on from the first byte that is not confirmed; what did arrive is confirmed at once.
        if flight == 0, !unacked.isEmpty { segment(0x18, sequence: una, Data(unacked.prefix(1))); flight = 1 } else { resendFirst() }
        arm()
    }

    private func resendFirst() {
        timed = nil
        resent = .now()
        if flight > 0 {
            segment(0x18, sequence: una, Data(unacked.prefix(min(mss, flight))))
        } else if finSent { segment(0x11, sequence: una) }
    }

    // MARK: Segments in

    private static func before(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: a &- b) < 0 }

    func receive(_ s: Data) {
        guard !ended else { return }
        if loss > 0, Double.random(in: 0..<100) < loss { return }
        let flags = s[13], sequence = s.be32(4), offset = Int(s[12] >> 4) * 4
        guard offset >= 20, offset <= s.count else { return }
        if flags & 0x04 != 0 {
            // Only a reset that fits, so that a stray one cannot end the connection.
            let distance = Int(Int32(bitPattern: sequence &- next))
            if distance >= 0, distance < Self.window { abort(reset: false) }
            return
        }
        if flags & 0x02 != 0 {
            // A device that forgot this connection and uses its port again: our number makes it reset the old one, then it asks again.
            if established { acknowledge() } else if channel != nil { sendSYN() }
            return
        }
        guard flags & 0x10 != 0 else { return }
        let ack = s.be32(8)
        if !established {
            guard ack == una &+ 1 else { return }
            measure(ack)
            established = true
            una = ack
            recover = ack
            retries = 0
            silent = 0
            timer?.cancel()
            timer = nil
            channel?.read()
        }
        let body = Data(s[offset...])
        confirm(ack, window: Int(s.be16(14)) << Int(peerShift), empty: body.isEmpty && flags & 0x01 == 0)
        guard !ended else { return }
        if flags & 0x01 != 0 { theirFIN = sequence &+ UInt32(body.count) }
        if !body.isEmpty { take(body, at: sequence) }
        if let fin = theirFIN, fin == next, !finished {
            finished = true
            next = next &+ 1
            channel?.close(mode: .output, promise: nil)
        }
        // A number from before is how a quiet device asks whether we are still here (keepalive).
        if !body.isEmpty || flags & 0x01 != 0 || Self.before(sequence, next) { acknowledge() }
        pump()
        endIfDone()
    }

    private func confirm(_ ack: UInt32, window: Int, empty: Bool) {
        let end = una &+ UInt32(flight) &+ (finSent ? 1 : 0)
        guard !Self.before(ack, una), !Self.before(end, ack) else { return }
        let count = Int(ack &- una), sameWindow = window == peerWindow, reopened = peerWindow == 0 && window > 0
        peerWindow = window
        // A device that does not read for a while still answers: only silence ends the connection.
        if count > 0 || window == 0 { silent = 0 }
        if count == 0 {
            if reopened, flight <= 1 {
                // The byte that asked was thrown away, as a rule: again from there at once, not when the timer, slow by now, runs out.
                (flight, finSent, retries) = (0, false, 0)
                timer?.cancel()
                timer = nil
                return
            }
            guard empty, sameWindow, flight > 0 || finSent else { return }
            duplicates += 1
            if duplicates == 3 {
                threshold = max(2 * mss, flight / 2)
                congestion = threshold
                recover = end
                resendFirst()
                arm()
            }
            return
        }
        let bytes = min(count, flight)
        unacked = Data(unacked.dropFirst(bytes))
        flight -= bytes
        una = ack
        if count > bytes { finSent = false; finAcknowledged = true }
        retries = 0
        measure(ack)
        // Several segments of one flight were lost: the next hole is known now.
        recover = TunnelNetwork.recovery(recover, confirmed: una)
        if recover != una, flight > 0 {
            // Sooner than any answer ever came: it is to what was sent first, and nothing was lost.
            if let r = resent, Self.since(r) < quickest / 2 { tooEarly(); recover = una } else { resendFirst() }
        }
        if recover == una { doubted = nil }
        duplicates = 0
        congestion = min(4 * 1024 * 1024, congestion + (congestion < threshold ? bytes : max(1, mss * mss / congestion)))
        timer?.cancel()
        timer = nil
        if flight > 0 || finSent { arm() }
    }
    private var finAcknowledged = false { didSet { if finAcknowledged { noMore = false } } }

    private func take(_ body: Data, at sequence: UInt32) {
        guard !finished else { return }
        let distance = Int(Int32(bitPattern: sequence &- next))
        guard distance < Self.window else { return }
        if distance > 0 { if early.count < 1024 { early[sequence] = body }; return }
        guard -distance < body.count else { return }
        deliver(Data(body.dropFirst(-distance)))
        // Pieces that came before this one.
        while let (s, d) = early.first(where: { !Self.before(next, $0.key) }) {
            early[s] = nil
            let skip = Int(next &- s)
            if skip < d.count { deliver(Data(d.dropFirst(skip))) }
        }
    }

    private func deliver(_ d: Data) {
        next = next &+ UInt32(d.count)
        undelivered += d.count
        channel?.writeAndFlush(ByteBuffer(bytes: d)).whenComplete { _ in
            let wasFull = self.undelivered > Self.window / 2
            self.undelivered -= d.count
            if wasFull, self.undelivered <= Self.window / 2, !self.ended { self.acknowledge() }
        }
    }

    // MARK: The engine's side

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        unacked.append(contentsOf: unwrapInboundIn(data).readableBytesView)
        reading = false
        pump()
    }
    func channelReadComplete(context: ChannelHandlerContext) { if reading, !noMore { context.read() } }
    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case ChannelEvent.inputClosed = event { finish() }
    }
    func channelInactive(context: ChannelHandlerContext) { finish(); engineGone = true; endIfDone() }
    func errorCaught(context: ChannelHandlerContext, error: Error) { context.close(promise: nil) }
    private var engineGone = false, isEnding = false

    private func finish() {
        guard !noMore, !finAcknowledged else { return }
        noMore = true
        pump()
    }

    private func endIfDone() {
        guard !ended, finAcknowledged else { return }
        if finished { return end() }
        // The engine is done with it; the device may take a while, or never close.
        if engineGone, !isEnding { isEnding = true; loop.scheduleTask(in: server.lastWait) { self.end() } }
    }

    func abort(reset: Bool = true) {
        guard !ended else { return }
        if reset, established || channel != nil { segment(0x14, sequence: una &+ UInt32(flight)) }
        end()
    }

    private func end() {
        guard !ended else { return }
        ended = true
        timer?.cancel()
        channel?.close(promise: nil)
        onEnd()
    }
}
