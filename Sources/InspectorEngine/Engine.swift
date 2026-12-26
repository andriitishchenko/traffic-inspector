import Foundation
import InspectorCore
import NIOCore
import NIOPosix

/// The proxy as a whole. The app and the command-line tool only talk to this.
public final class Engine: @unchecked Sendable {
    public let authority: Authority
    public let recorder = Recorder()
    public let chain = InterceptorChain()
    public let rules = RuleInterceptor()
    public let breakpoints = BreakpointInterceptor()
    public let pinning = PinningTracker()
    /// Proves to the engine that a flow comes from our extension. New at every start.
    public let token = (0..<4).map { _ in String(UInt64.random(in: .min ... .max), radix: 16) }.joined()

    private let group = MultiThreadedEventLoopGroup(numberOfThreads: max(2, System.coreCount / 2))
    let upstream: Upstream
    private let lock = NSLock()
    private var _profile = Profile(name: "Default")
    private var listeners: [Channel] = []
    private var listening: IngressSettings?
    private var _port = 0
    private var _networkName: (@Sendable () -> String?)?
    private(set) var wireGuard: WireGuardServer?
    private(set) var vpn: VPNServer?
    public let vpnDevices = VPNDevices()
    /// Tests cannot use the real ones.
    var vpnPorts = VPNServer.ports
    private var lastChange: Task<Void, Error>?

    public init() throws {
        authority = try Authority()
        upstream = Upstream(group: group, authority: authority)
        chain.interceptors = [rules, breakpoints]
    }

    /// Any thread.
    public func onExchange(_ body: @escaping @Sendable (Exchange) -> Void) { recorder.onExchange = body }
    public func onError(_ body: @escaping @Sendable (String) -> Void) { recorder.onError = body }

    public var profile: Profile { lock.withLock { _profile } }
    /// The port that is really open; 0 when stopped.
    public var port: Int { lock.withLock { _port } }
    public var isRunning: Bool { port != 0 }
    /// Asked for at every visit of the setup page: the Wi-Fi network that devices are in, when it is known.
    public var networkName: (@Sendable () -> String?)? {
        get { lock.withLock { _networkName } }
        set { lock.withLock { _networkName = newValue } }
    }

    var handler: ConnectionHandler {
        ConnectionHandler(services: Services(authority: authority, upstream: upstream, chain: chain, recorder: recorder, pinning: pinning,
                                             settings: { [weak self] in self?.profile ?? Profile(name: "") }))
    }

    /// Takes effect at once: filters, rules and pauses for the next message, the scope for the next connection. Ports are reopened
    /// only when they changed.
    public func apply(_ profile: Profile) async throws {
        lock.withLock { _profile = profile }
        rules.rules = profile.rules
        breakpoints.breakpoints = profile.breakpoints
        breakpoints.timeout = TimeInterval(max(5, profile.breakpointTimeout))
        try await inTurn { [self] in if isRunning, lock.withLock({ listening }) != self.profile.ingress { try await open() } }
    }

    /// Opens the ports, one caller at a time: settings may change while a start is under way.
    public func start() async throws { try await inTurn { [self] in try await open() } }

    private func inTurn(_ work: @escaping @Sendable () async throws -> Void) async throws {
        let mine = lock.withLock { () -> Task<Void, Error> in
            let before = lastChange
            let task = Task { _ = await before?.result; try await work() }
            lastChange = task
            return task
        }
        try await mine.value
    }

    private func open() async throws {
        await stopListening()
        let ingress = profile.ingress, handler = self.handler, token = self.token
        do {
            let first = try await listen(ingress.proxyPort, public: ingress.allowDevices) { [weak self] stream, port in
                await ProxyIngress(handler: handler, token: token, port: port, network: self?.networkName, devices: self?.vpnDevices).accept(stream)
            }
            lock.withLock { _port = first.localAddress?.port ?? ingress.proxyPort }
            for r in ingress.reversePorts {
                _ = try await listen(r.localPort, public: ingress.allowDevices) { stream, port in
                    await handler.handle(stream, source: ProxyIngress.source(of: stream, port: port), host: r.host, port: r.port, isFixed: true)
                }
            }
            if ingress.wireGuardEnabled {
                let server = try WireGuardServer(group: group, handler: handler, port: ingress.wireGuardPort)
                try await server.start()
                lock.withLock { wireGuard = server }
            }
            if ingress.vpnEnabled {
                let server = VPNServer(group: group, handler: handler, devices: vpnDevices, ports: vpnPorts)
                try await server.start()
                lock.withLock { vpn = server }
            }
            lock.withLock { listening = ingress }
        } catch {
            await stopListening()
            throw error
        }
    }

    /// The device side of the WireGuard tunnel, for a QR code. Nil when it is off.
    public func wireGuardConfiguration(address: String) -> String? { lock.withLock { wireGuard }?.clientConfiguration(endpoint: address) }

    private func listen(_ port: Int, public: Bool, _ accept: @escaping @Sendable (ByteStream, Int) async -> Void) async throws -> Channel {
        do {
            let channel = try await ServerBootstrap(group: group)
                .serverChannelOption(.backlog, value: 256)
                .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
                .childChannelOption(.allowRemoteHalfClosure, value: true)
                .childChannelOption(.autoRead, value: false)
                .childChannelOption(.socketOption(.tcp_nodelay), value: 1)
                .childChannelInitializer { channel in
                    channel.eventLoop.makeCompletedFuture {
                        guard ProxyIngress.isLocalNetwork(channel.remoteAddress?.ipAddress) else { throw EngineError("not on the local network") }
                        let stream = try ByteStream.attach(to: channel)
                        let own = channel.localAddress?.port ?? port
                        Task { await accept(stream, own) }
                    }
                }
                .bind(host: `public` ? "0.0.0.0" : "127.0.0.1", port: port).get()
            lock.withLock { listeners.append(channel) }
            return channel
        } catch let error as IOError where error.errnoCode == EADDRINUSE {
            throw EngineError("Port \(port) is in use by another program. Choose another one in Settings.")
        } catch let error as IOError where error.errnoCode == EACCES {
            throw EngineError("Port \(port) needs administrator rights. Choose one above 1023.")
        }
    }

    private func stopListening() async {
        let (open, wireGuard, vpn) = lock.withLock { () -> ([Channel], WireGuardServer?, VPNServer?) in
            defer { listeners = []; listening = nil; _port = 0; self.wireGuard = nil; self.vpn = nil }
            return (listeners, self.wireGuard, self.vpn)
        }
        for channel in open { try? await channel.close() }
        await wireGuard?.stop()
        await vpn?.stop()
    }

    /// Open connections finish on their own; paused messages go on.
    public func stop() async {
        try? await inTurn { [self] in await stopListening() }
        breakpoints.resumeAll()
    }

    /// Sends a request from the app, through rules and breakpoints like any other. Its exchange appears in the session, with `flowID`.
    public func send(_ request: EditableRequest, flowID: UUID = UUID()) async { await handler.send(request, flowID: flowID) }

    public func verdict(app: String, host: String, authorityTrusted: Bool) -> PinningVerdict {
        pinning.verdict(app: app, host: host, authorityTrusted: authorityTrusted)
    }

    /// Addresses of this Mac on the local network, for setting up a device.
    public static func localAddresses() -> [String] {
        ((try? System.enumerateDevices()) ?? []).filter { $0.name.hasPrefix("en") || $0.name.hasPrefix("bridge") || $0.name.hasPrefix("vmnet") }
            .compactMap(\.address?.ipAddress).filter { $0.contains(".") && !$0.hasPrefix("169.254") }
    }
}
