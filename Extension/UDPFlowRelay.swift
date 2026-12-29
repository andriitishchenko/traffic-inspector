import Foundation
import InspectorCore
import Network
import NetworkExtension

/// Passes on the UDP of one socket of an app, over one socket of our own, so that others see one port as they would without us (calls
/// depend on it). The engine gets copies; when it is slow or gone, only copies are lost. Everything happens on `queue`.
final class UDPFlowRelay: @unchecked Sendable {
    private let flow: NEAppProxyUDPFlow
    private let queue = DispatchQueue(label: "traffic-inspector.udp")
    private let socket4: Int32, socket6: Int32
    private var sources: [DispatchSourceRead] = []
    private let engine: NWConnection, request: Data
    private var engineReady = false, waiting: [Data] = [], pending = 0, unread = 0
    private var ended = false
    private var keepAlive: UDPFlowRelay?
    private static let mostPending = 1 << 20

    static func isGroup(_ ip: String) -> Bool {
        if ip.contains(":") { return ip.lowercased().hasPrefix("ff") }
        return ip.hasSuffix(".255") || (ip.split(separator: ".").first.flatMap { Int($0) } ?? 0) >= 224
    }

    init?(_ flow: NEAppProxyUDPFlow, host: String?, source: TrafficSource, settings: ExtensionSettings) {
        func open(_ family: Int32) -> Int32 {
            let fd = socket(family, SOCK_DGRAM, 0)
            guard fd >= 0 else { return fd }
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            // The app may also call the whole network from this socket; without this the system refuses it.
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
            // The app may have allowed itself the largest datagrams; the system's default is 9216 bytes.
            var room: Int32 = 65535
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &room, socklen_t(MemoryLayout<Int32>.size))
            return fd
        }
        let (four, six) = (open(AF_INET), open(AF_INET6))
        guard four >= 0, six >= 0 else {
            // Not taken, the flow goes on without us.
            if four >= 0 { close(four) }
            if six >= 0 { close(six) }
            return nil
        }
        (socket4, socket6, self.flow) = (four, six, flow)
        engine = EngineConnection.make(port: settings.port)
        request = EngineConnection.request("\(FlowHeaders.datagramHost):1", token: settings.token, [
            (FlowHeaders.pid, String(source.pid ?? 0)), (FlowHeaders.signingID, source.signingID ?? ""), (FlowHeaders.address, host ?? ""),
        ])
    }

    func start() {
        keepAlive = self
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            queue.async { [self] in
                for fd in [socket4, socket6] {
                    let s = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                    s.setEventHandler { [self] in fromNetwork(fd) }
                    s.setCancelHandler { close(fd) }
                    s.resume()
                    sources.append(s)
                }
                if let error { return end(error) }
                connectEngine()
                // It lasts as long as the app's socket, however quiet: closed by us, the app would not get what comes later.
                fromApp()
            }
        }
    }

    // MARK: The originals

    private func fromApp() {
        flow.readDatagrams { [self] datagrams, error in
            queue.async { [self] in
                guard !ended else { return }
                if let error { return end(error) }
                // Nothing more comes from the app.
                guard let datagrams, !datagrams.isEmpty else { return end(nil) }
                for (data, endpoint) in datagrams {
                    guard case .hostPort(let host, let port) = endpoint else { continue }
                    send(data, to: "\(host)", port: port.rawValue)
                }
                fromApp()
            }
        }
    }

    private func send(_ data: Data, to address: String, port: UInt16) {
        var hints = addrinfo(), found: UnsafeMutablePointer<addrinfo>?
        hints.ai_flags = AI_NUMERICHOST
        hints.ai_socktype = SOCK_DGRAM
        guard getaddrinfo(address, String(port), &hints, &found) == 0, let a = found else { return }
        defer { freeaddrinfo(found) }
        let fd = a.pointee.ai_family == AF_INET6 ? socket6 : socket4
        // Lost when there is no room, as on any network.
        _ = data.withUnsafeBytes { sendto(fd, $0.baseAddress, data.count, 0, a.pointee.ai_addr, a.pointee.ai_addrlen) }
        copy(DatagramCopy(fromApp: true, address: Self.plain(address), port: Int(port), data: data))
    }

    private func fromNetwork(_ fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 65536)
        // Not without end: the app's own datagrams wait on the same queue.
        for _ in 0..<64 {
            var from = sockaddr_storage(), size = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &from) { p in p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &size) } }
            guard n >= 0, !ended else { return }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST)), service = [CChar](repeating: 0, count: Int(NI_MAXSERV))
            let known = withUnsafePointer(to: &from) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getnameinfo($0, size, &host, socklen_t(host.count), &service, socklen_t(service.count), NI_NUMERICHOST | NI_NUMERICSERV) }
            }
            func text(_ c: [CChar]) -> String { String(decoding: c.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) }
            // An app that does not read loses datagrams, as with a socket of its own; kept here, they would fill the memory.
            guard unread + n <= Self.mostPending else { continue }
            guard known == 0, let port = Network.NWEndpoint.Port(text(service)) else { continue }
            let data = Data(buffer[0..<n]), address = text(host)
            unread += n
            flow.writeDatagrams([(data, .hostPort(host: Network.NWEndpoint.Host(address), port: port))]) { [self] error in
                queue.async { [self] in
                    unread -= n
                    if let error { end(error) }
                }
            }
            copy(DatagramCopy(fromApp: false, address: Self.plain(address), port: Int(port.rawValue), data: data))
        }
    }
    private static func plain(_ address: String) -> String { address.split(separator: "%").first.map(String.init) ?? address }

    // MARK: The copies

    private func connectEngine() {
        engine.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                EngineConnection.handshake(engine, request) { [self] rest in
                    guard rest != nil else { return dropEngine() }
                    engineReady = true
                    waiting.forEach(transmit)
                    waiting = []
                    if ended { finishEngine() }
                }
            case .waiting, .failed: dropEngine()
            default: break
            }
        }
        engine.start(queue: queue)
    }
    private func dropEngine() {
        engineReady = false
        pending = Self.mostPending
        waiting = []
        engine.stateUpdateHandler = nil
        engine.cancel()
    }
    private func copy(_ d: DatagramCopy) {
        let bytes = d.bytes
        guard pending + bytes.count <= Self.mostPending else { return }
        pending += bytes.count
        if engineReady { transmit(bytes) } else { waiting.append(bytes) }
    }
    private func transmit(_ d: Data) {
        engine.send(content: d, completion: .contentProcessed { [self] error in if error != nil { dropEngine() } else { pending -= d.count } })
    }

    private func end(_ error: Error?) {
        guard !ended else { return }
        ended = true
        let shown = error.map { ($0 as NSError).domain == NEAppProxyErrorDomain ? $0 : NEAppProxyFlowError(.aborted) }
        flow.closeReadWithError(shown)
        flow.closeWriteWithError(shown)
        sources.forEach { $0.cancel() }
        // What is on its way to the engine still arrives, also when a short lookup was over before the engine had answered.
        if engineReady { finishEngine() } else if waiting.isEmpty { dropEngine() }
        keepAlive = nil
    }
    private func finishEngine() {
        engine.stateUpdateHandler = nil
        engine.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [engine] _ in engine.cancel() })
    }
}
