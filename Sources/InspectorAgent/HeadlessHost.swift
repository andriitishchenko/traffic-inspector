import Foundation
import InspectorCore
import InspectorEngine
import InspectorModules
import PDFKit

/// The engine without the app, for machines and jobs without a screen. Settings live in memory: the app's profiles are read, never changed.
@MainActor
public final class HeadlessHost: AgentHost {
    public let engine: Engine?
    public let modules = ModuleRegistry()
    public var profile: Profile { didSet { if let i = profiles.firstIndex(where: { $0.id == profile.id }) { profiles[i] = profile } else { profiles.append(profile) } } }
    public private(set) var profiles: [Profile]
    public var way = CaptureWay.manual
    public private(set) var isCapturing = false
    public var isRecording = true { didSet { engine?.recorder.recording = isRecording } }
    public var interventions = false {
        didSet {
            engine?.chain.enabled = interventions
            if !interventions { engine?.breakpoints.resumeAll() }
        }
    }
    public var kernelLoss: Bool { KernelLoss.isOn }
    public let extensionState = "Only in the app"
    public private(set) var liveStore: SessionStore?
    private let traffic = Traffic()

    /// Exchanges as the network threads report them.
    private final class Traffic: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [Exchange] = [], positions: [UUID: Int] = [:]
        /// Gives back what has marks that are not in the file yet: those made before it was finished.
        func add(_ e: Exchange) -> Exchange? {
            lock.withLock {
                guard let i = positions[e.id] else { positions[e.id] = list.count; list.append(e); return nil }
                var e = e
                let wasFinished = list[i].isFinished
                (e.comment, e.flagged) = (list[i].comment, list[i].flagged)
                list[i] = e
                return e.isFinished && !wasFinished && (e.flagged || e.comment != nil) ? e : nil
            }
        }
        /// In place: the network threads go on adding meanwhile.
        func change(_ ids: Set<UUID>, _ body: (inout Exchange) -> Void) -> [Exchange] {
            lock.withLock { ids.compactMap { positions[$0] }.map { body(&list[$0]); return list[$0] } }
        }
        func remove(_ ids: Set<UUID>) {
            lock.withLock {
                list.removeAll { ids.contains($0.id) }
                positions = Dictionary(uniqueKeysWithValues: list.enumerated().map { ($1.id, $0) })
            }
        }
        func removeAll() { lock.withLock { list = []; positions = [:] } }
        var all: [Exchange] { lock.withLock { list } }
    }

    public init(profile: Profile) throws {
        let engine = try Engine()
        self.engine = engine
        self.profile = profile
        // Started with one of them, it must not be there twice.
        profiles = ProfileStore.load().filter { $0.id != profile.id } + [profile]
        FileInspector.pdfText = { PDFDocument(data: $0)?.string }
        if SystemProxy.isLeftBehind { try SystemProxy.restore() }
        engine.onExchange { [traffic, recorder = engine.recorder] in if let marked = traffic.add($0) { try? recorder.store?.save(marked) } }
        engine.breakpoints.onUsed = { [weak self] id in
            Task { @MainActor in if let i = self?.profile.breakpoints.firstIndex(where: { $0.id == id }) { self?.profile.breakpoints[i].enabled = false } }
        }
        try startSession()
    }

    private var lastChange: Task<Void, Error>?
    /// Starts, stops and changes one after another: agents call side by side, and a proxy setting made after a stop would point at nothing.
    private func inTurn(_ work: @escaping @MainActor () async throws -> Void) async throws {
        let before = lastChange
        let mine = Task { _ = await before?.result; try await work() }
        lastChange = mine
        try await mine.value
    }

    public private(set) var stops = 0
    public func setCapture(_ on: Bool) async throws {
        if !on { stops += 1 }
        try await inTurn { [self] in try await on ? start() : stop() }
    }

    private func start() async throws {
        guard let engine, !isCapturing else { return }
        guard way != .transparent else { throw AgentError("The system extension belongs to the app. Without the app use the way systemProxy or manual.") }
        try await engine.apply(profile)
        try await engine.start()
        isCapturing = true
        guard way == .systemProxy else { return }
        // Itself, when it is the command-line tool.
        if let tool = Bundle.main.executablePath, tool.hasSuffix("/inspector") { SystemProxy.startGuard(tool: tool) }
        try await pointHere(engine.port)
    }
    private func stop() async throws {
        isCapturing = false
        var problem: Error?
        do { try await Task.detached { try SystemProxy.restoreOwn() }.value } catch { problem = error }
        await engine?.stop()
        if let problem { throw problem }
    }
    private func pointHere(_ port: Int) async throws {
        do { try await Task.detached { try SystemProxy.turnOn(port: port) }.value } catch { try? await stop(); throw error }
    }
    public func settle() async throws {
        try await inTurn { [self] in
            try? liveStore?.setProfile(profile)
            let port = engine?.port
            do { try await engine?.apply(profile) } catch {
                // The new port is taken, say: the proxy setting must not point at an engine that is not there.
                if isCapturing, engine?.isRunning != true { try? await stop() }
                throw error
            }
            if isCapturing, way == .systemProxy, let new = engine?.port, new != port { try await pointHere(new) }
        }
    }
    public func rememberView() {}
    public func applyView() {}
    public func use(_ profile: Profile) { interventions = false; self.profile = profile.keepingConnections(of: self.profile) }
    public func addProfile(named name: String) {
        var p = profile
        p.id = UUID()
        p.name = name
        use(p)
    }
    public func deleteProfile(_ id: UUID) {
        if profile.id == id, let other = profiles.first(where: { $0.id != id }) { use(other) }
        profiles.removeAll { $0.id == id }
    }

    public func liveExchanges() -> [Exchange] { traffic.all }
    public func startSession() throws {
        let old = liveStore, store = try SessionStore.new(profile: profile)
        engine?.recorder.turn(to: store, shown: traffic.all) { traffic.removeAll() }
        liveStore = store
        guard let old else { return }
        let empty = (try? old.isEmpty) ?? false
        old.close()
        if empty { SessionLibrary.delete(old.url) }
    }
    public func annotateLive(_ ids: [UUID], _ change: (inout Exchange) -> Void) throws {
        let before = Dictionary(traffic.all.map { ($0.id, ($0.comment, $0.flagged)) }) { $1 }
        for e in traffic.change(Set(ids), change) where e.isFinished {
            do { try liveStore?.save(e) } catch {
                // Not in the file, so not in the list either.
                _ = traffic.change([e.id]) { x in if let old = before[x.id] { (x.comment, x.flagged) = old } }
                throw error
            }
        }
    }
    public func deleteLive(_ ids: Set<UUID>) throws {
        try liveStore?.delete(Array(ids))
        traffic.remove(ids)
    }

    public func changeKernelLoss(_ conditions: NetworkConditions?, ports: [Int]) async throws { throw AgentError("Packet loss by the kernel needs the app") }
    public func askToTrust() throws { throw AgentError("Trusting the certificate needs the app") }
    public func askToInstallExtension() throws { throw AgentError("The system extension needs the app") }
    public func permission(_ p: AppPermission) -> PermissionState { .unknown }
    public func ask(for p: AppPermission) throws { throw AgentError("Only the app has permissions of its own; without it those of the terminal count") }
    public func openExtensionSettings() {}
    public func testRequest() async -> (Bool, String) { (false, "Only in the app") }
    public func relaunchApp(_ bundleID: String) async throws { throw AgentError("Only in the app; quit and open the app yourself") }
    public func show(page: String?, exchange: UUID?, query: String?) throws { throw AgentError("There is no window here") }

    public func shutdown() async {
        interventions = false
        try? await setCapture(false)
        engine?.recorder.close(shown: traffic.all)
        if let s = liveStore, traffic.all.isEmpty { s.close(); SessionLibrary.delete(s.url) } else { liveStore?.close() }
    }
}
