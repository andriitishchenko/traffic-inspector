import Foundation
import InspectorCore
import Network
import NetworkExtension
import os

let log = Logger(subsystem: "at.traffic-inspector", category: "extension")

/// Hands the connections of the chosen apps to the engine in the app, and leaves all others alone. It reads and stores nothing itself.
/// Whenever the engine is not there (not started, quit, crashed), every connection goes direct.
final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling, @unchecked Sendable {
    private let queue = DispatchQueue(label: "traffic-inspector.provider")
    private let state = Guarded<(settings: ExtensionSettings?, engineAlive: Bool)>((nil, false))
    /// On `queue` only.
    private var lifeline: NWConnection?

    private var active: ExtensionSettings? { state.withLock { $0.engineAlive ? $0.settings : nil } }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping @Sendable (Error?) -> Void) {
        if let data = options?["settings"] as? Data { use(try? JSONDecoder().decode(ExtensionSettings.self, from: data)) }
        applyRules(completionHandler)
    }

    /// What macOS offers to the extension. All UDP only when the user wants it recorded: then every datagram of the chosen apps goes through here.
    private func applyRules(_ done: @escaping @Sendable (Error?) -> Void) {
        let network = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        func rule(_ remote: Network.NWEndpoint?, _ proto: NENetworkRule.`Protocol`) -> NENetworkRule {
            NENetworkRule(remoteNetworkEndpoint: remote, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0, protocol: proto, direction: .outbound)
        }
        // Every address on every port is said with no endpoint: macOS refuses "0.0.0.0" with port 0, and then all the settings.
        let udp = state.withLock({ $0.settings?.recordsUDP ?? false }) ? [rule(nil, .UDP)] : [rule(.hostPort(host: "0.0.0.0", port: 443), .UDP), rule(.hostPort(host: "::", port: 443), .UDP)]
        network.includedNetworkRules = [rule(nil, .TCP)] + udp
        setTunnelNetworkSettings(network) { error in
            if let error { log.error("settings refused: \(error.localizedDescription, privacy: .public)") }
            done(error)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        use(nil)
        completionHandler()
    }

    /// New settings from the app; the answer says whether the engine is in reach.
    override func handleAppMessage(_ message: Data, completionHandler: (@Sendable (Data?) -> Void)? = nil) {
        if let new = try? JSONDecoder().decode(ExtensionSettings.self, from: message) {
            let before = state.withLock { $0.settings?.recordsUDP ?? false }
            use(new)
            if before != new.recordsUDP { applyRules { _ in } }
        }
        queue.asyncAfter(deadline: .now() + 0.3) { completionHandler?(Data((self.active != nil ? "on" : "off").utf8)) }
    }

    private func use(_ new: ExtensionSettings?) {
        let reconnect = state.withLock { s -> Bool in
            defer { s.settings = new }
            return new?.port != s.settings?.port || new?.token != s.settings?.token || !s.engineAlive
        }
        if reconnect { queue.async { self.connectLifeline() } }
    }

    /// One connection to the engine stays open; the moment it breaks, traffic goes direct.
    private func connectLifeline() {
        lifeline?.stateUpdateHandler = nil
        lifeline?.cancel()
        lifeline = nil
        guard let current = state.withLock({ $0.engineAlive = false; return $0.settings }) else { return }
        // The app has crashed: whoever takes its port now must get neither the token nor the traffic. Started again, it sends new settings.
        if kill(current.ownPID, 0) == -1, errno == ESRCH { return }
        let c = EngineConnection.make(port: current.port)
        lifeline = c
        @Sendable func lost() {
            guard lifeline === c else { return }
            state.withLock { $0.engineAlive = false }
            c.cancel()
            lifeline = nil
            queue.asyncAfter(deadline: .now() + 2) { if self.lifeline == nil { self.connectLifeline() } }
        }
        @Sendable func wait() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 1024) { _, _, end, error in if end || error != nil { lost() } else { wait() } }
        }
        c.stateUpdateHandler = { state in
            switch state {
            case .ready:
                EngineConnection.handshake(c, EngineConnection.request("\(FlowHeaders.controlHost):1", token: current.token)) { rest in
                    guard rest != nil, self.lifeline === c else { return lost() }
                    self.state.withLock { $0.engineAlive = true }
                    wait()
                }
            case .waiting, .failed, .cancelled: lost()
            default: break
            }
        }
        c.start(queue: queue)
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let settings = active, let tcp = flow as? NEAppProxyTCPFlow, case .hostPort(let address, let port) = tcp.remoteFlowEndpoint else { return false }
        let source = Self.source(flow.metaData)
        let ip = Self.text(address), host = flow.remoteHostname ?? ip
        guard settings.route(source: source, host: host, port: Int(port.rawValue)) == .engine else { return false }
        TCPFlowRelay(tcp, remote: tcp.remoteFlowEndpoint, host: host, address: FlowHeaders.reachable("\(address)"), port: Int(port.rawValue), source: source, settings: settings) { [self] in
            queue.async { if self.active != nil { self.connectLifeline() } }
        }.start()
        return true
    }

    /// QUIC cannot be read: an inspected app is refused and goes on over TCP. Other UDP comes here only when it is to be recorded.
    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remote: Network.NWEndpoint) -> Bool {
        guard let settings = active, case .hostPort(let address, let port) = remote else { return false }
        let source = Self.source(flow.metaData), ip = Self.text(address), host = flow.remoteHostname ?? ip
        guard settings.route(source: source, host: host, port: Int(port.rawValue)) == .engine else { return false }
        guard port.rawValue == 443 else {
            // Looking for devices nearby needs the app's own socket.
            guard settings.recordsUDP, !UDPFlowRelay.isGroup(ip), let relay = UDPFlowRelay(flow, host: flow.remoteHostname, source: source, settings: settings) else { return false }
            relay.start()
            return true
        }
        guard settings.blockQUIC else { return false }
        let error = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue)
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        return true
    }

    private static func text(_ host: Network.NWEndpoint.Host) -> String {
        // An interface suffix ("fe80::1%en0") belongs to the system's own endpoint only.
        "\(host)".split(separator: "%").first.map(String.init) ?? "\(host)"
    }

    private static func source(_ meta: NEFlowMetaData) -> TrafficSource {
        let pid = meta.sourceAppAuditToken.flatMap { data -> pid_t? in
            guard data.count == MemoryLayout<audit_token_t>.size else { return nil }
            return audit_token_to_pid(data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) })
        } ?? 0
        return ProcessLookup.source(pid: pid, signingID: meta.sourceAppSigningIdentifier)
    }
}

enum EngineConnection {
    static func make(port: Int) -> NWConnection {
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 5
        tcp.noDelay = true
        let p = NWParameters(tls: nil, tcp: tcp)
        p.preferNoProxies = true
        return NWConnection(host: "127.0.0.1", port: Network.NWEndpoint.Port(rawValue: UInt16(port)) ?? 1, using: p)
    }

    static func request(_ target: String, token: String, _ more: [(String, String)] = []) -> Data {
        let fields = [(FlowHeaders.token, token)] + more
        return Data(("CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\n" + fields.map { "\($0.0): \($0.1.filter { !$0.isNewline })\r\n" }.joined() + "\r\n").utf8)
    }

    /// Sends the request and reads the answer's head; gives what came after it, or nil when it was not a yes.
    /// `silent` is called first when there was no answer: a program that hangs still takes connections, and nobody may wait for it.
    static func handshake(_ c: NWConnection, _ request: Data, silent: @escaping @Sendable () -> Void = {}, _ answer: @escaping @Sendable (Data?) -> Void) {
        let answered = Guarded(false)
        @Sendable func first() -> Bool { answered.withLock { a in defer { a = true }; return !a } }
        @Sendable func done(_ rest: Data?) { if first() { answer(rest) } }
        c.queue?.asyncAfter(deadline: .now() + 5) { if first() { silent(); answer(nil) } }
        c.send(content: request, completion: .contentProcessed { error in if error != nil { done(nil) } else { read(Data()) } })
        @Sendable func read(_ got: Data) {
            c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, end, error in
                let all = got + (data ?? Data())
                if let r = all.range(of: Data("\r\n\r\n".utf8)) { return done(all.starts(with: Data("HTTP/1.1 200".utf8)) ? Data(all[r.upperBound...]) : nil) }
                if end || error != nil || all.count > 8192 { done(nil) } else { read(all) }
            }
        }
    }
}

/// One connection of an app to the engine, byte for byte; to the real server when the engine does not take it.
/// Everything happens on `queue`.
final class TCPFlowRelay: @unchecked Sendable {
    private let flow: NEAppProxyTCPFlow
    private let queue = DispatchQueue(label: "traffic-inspector.flow")
    private let remote: Network.NWEndpoint
    private let request: Data
    private let silent: @Sendable () -> Void
    private var connection: NWConnection
    private var toEngine = true, started = false, ended = false, sent = false, received = false
    private var keepAlive: TCPFlowRelay?

    /// `silent`: the engine takes connections but does not answer.
    init(_ flow: NEAppProxyTCPFlow, remote: Network.NWEndpoint, host: String, address: String, port: Int, source: TrafficSource, settings: ExtensionSettings,
         silent: @escaping @Sendable () -> Void) {
        self.silent = silent
        self.flow = flow
        self.remote = remote
        let target = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        request = EngineConnection.request(target, token: settings.token, [
            (FlowHeaders.pid, String(source.pid ?? 0)), (FlowHeaders.signingID, source.signingID ?? ""), (FlowHeaders.address, address),
        ])
        connection = EngineConnection.make(port: settings.port)
    }

    func start() {
        keepAlive = self
        connect()
    }

    private func connect() {
        connection.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                guard !started else { return }
                if toEngine {
                    let c = connection
                    EngineConnection.handshake(c, request, silent: silent) { [self] rest in
                        // Given up on meanwhile: the direct connection is on its way, and this must not end it.
                        guard connection === c else { return }
                        if let rest { open(rest) } else { goDirect() }
                    }
                } else { open(Data()) }
            case .waiting, .failed: started ? end(NEAppProxyFlowError(.aborted)) : goDirect()
            default: break
            }
        }
        connection.start(queue: queue)
    }

    private func goDirect() {
        guard !started else { return }
        guard toEngine else { return end(NEAppProxyFlowError(.refused)) }
        toEngine = false
        connection.stateUpdateHandler = nil
        connection.cancel()
        let p = NWParameters.tcp
        p.preferNoProxies = true
        connection = NWConnection(to: remote, using: p)
        connect()
    }

    private func open(_ early: Data) {
        guard !started, !ended else { return }
        started = true
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            queue.async { [self] in
                if let error { return end(error) }
                if early.isEmpty { fromServer() } else { flow.write(early) { [self] _ in queue.async { self.fromServer() } } }
                fromApp()
            }
        }
    }

    private func fromApp() {
        flow.readData { [self] data, error in
            queue.async { [self] in
                guard !ended else { return }
                if let error { return end(error) }
                guard let data, !data.isEmpty else {
                    sent = true
                    connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
                    return finish()
                }
                connection.send(content: data, completion: .contentProcessed { [self] error in if let error { end(error) } else { fromApp() } })
            }
        }
    }

    private func fromServer() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 128 * 1024) { [self] data, _, last, error in
            guard !ended else { return }
            @Sendable func next() {
                // A broken connection is also the last: the app must not take what it got for everything.
                if let error { end(error) } else if last {
                    received = true
                    flow.closeWriteWithError(nil)
                    finish()
                } else { fromServer() }
            }
            guard let data, !data.isEmpty else { return next() }
            flow.write(data) { [self] error in queue.async { [self] in if let error { end(error) } else { next() } } }
        }
    }

    private func finish() { if sent, received { end(nil) } }

    private func end(_ error: Error?) {
        guard !ended else { return }
        ended = true
        // Only errors of this domain are understood by the system.
        let shown = error.map { ($0 as NSError).domain == NEAppProxyErrorDomain ? $0 : NEAppProxyFlowError(.aborted) }
        flow.closeReadWithError(shown)
        flow.closeWriteWithError(shown)
        connection.cancel()
        keepAlive = nil
    }
}
