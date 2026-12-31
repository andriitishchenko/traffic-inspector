import AppKit
import Foundation
import InspectorAgent
import InspectorCore
import InspectorEngine
import InspectorModules
import Observation
import OSLog
import PDFKit
import SwiftUI

enum Page: String, Hashable { case traffic, setup, apps, rules, breakpoints, network, devices, pinning, sessions, settings, agents
    /// Named like the modules they show.
    case serial, wifi, bluetooth
}

enum Log { static let app = Logger(subsystem: "at.traffic-inspector", category: "app") }

/// The app's state, and the only place that starts, changes and stops the engine.
@MainActor @Observable
final class AppModel {
    static let shared = AppModel()

    let engine: Engine?
    let extensionControl = ExtensionControl()
    /// What is watched besides the web traffic.
    let modules = ModuleRegistry()
    private(set) var live: TrafficModel?
    var page: Page? = UserDefaults.standard.string(forKey: "page").flatMap(Page.init) ?? .traffic { didSet { UserDefaults.standard.set(page?.rawValue, forKey: "page") } }
    var alert: String? { didSet { if let alert { Log.app.error("\(alert, privacy: .private)") } } }
    /// The mark at the end says which app a visitor came from, for the statistics of the page: each app and website has its own.
    static let supportPage = URL(string: "https://ko-fi.com/W3R22DEK1W?utm_source=traffic-inspector-app")!
    /// Short-lived information at the bottom of the window.
    var notice: String?

    private(set) var profiles: [Profile] = []
    /// Every change is saved and in force a moment later.
    var profile: Profile { didSet { if profile != oldValue { profileChanged(oldValue) } } }

    /// The rule or breakpoint its page should open with.
    var focus: UUID?
    var draft = EditableRequest(method: "GET", scheme: "https", host: "", port: 443, target: "/", headers: [], body: Data())
    private(set) var draftID = UUID()
    func compose(_ r: EditableRequest) { draft = r; draftID = UUID() }

    private(set) var isCapturing = false
    private(set) var isBusy = false
    var way: CaptureWay { didSet { UserDefaults.standard.set(way.rawValue, forKey: "captureWay"); if isCapturing, way != oldValue { restart() } } }
    var startsAtLaunch = UserDefaults.standard.bool(forKey: "startsAtLaunch") { didSet { UserDefaults.standard.set(startsAtLaunch, forKey: "startsAtLaunch") } }
    var isRecording = true { didSet { engine?.recorder.recording = isRecording } }
    /// Rules, breakpoints and the bad network. Always off after a start, so nothing is changed by surprise.
    var interventions = false {
        didSet {
            engine?.chain.enabled = interventions
            if !interventions { engine?.breakpoints.resumeAll() }
        }
    }
    private(set) var paused: [PausedMessage] = []
    private(set) var isTrusted = false
    let wifi = WiFiNetwork()
    let localNetwork = LocalNetworkAccess()
    private(set) var pinning: [PinningTracker.Row] = []
    private(set) var kernelLoss = KernelLoss.isOn
    /// A saved session with settings the user may want: shown when there was a crash.
    private(set) var recovered: URL?

    /// What agents and scripts may do here. Chosen by the user only; no tool changes it.
    var agentPolicy = AgentPolicy(access: UserDefaults.standard.string(forKey: "agentAccess").flatMap(AgentAccess.init) ?? .off) {
        didSet { UserDefaults.standard.set(agentPolicy.access.rawValue, forKey: "agentAccess") }
    }
    /// The latest calls, newest first.
    var agentCalls: [AgentTools.Call] = []
    /// An agent was turned away since the page was last opened.
    var agentWaiting: String?
    var agentProblem: String?
    @ObservationIgnored var agentTools: AgentTools?
    @ObservationIgnored var agentListener: ControlSocket.Listener?

    @ObservationIgnored private var applying: Task<Void, Never>?
    @ObservationIgnored private let inbox = Inbox()
    @ObservationIgnored private var timer: Timer?

    /// Exchanges on their way from the network threads to the window, handed over a few times a second.
    private final class Inbox: @unchecked Sendable {
        private let lock = NSLock()
        private var latest: [UUID: Exchange] = [:], order: [UUID] = []
        func add(_ e: Exchange) { lock.withLock { if latest.updateValue(e, forKey: e.id) == nil { order.append(e.id) } } }
        func take() -> [Exchange] {
            lock.withLock {
                defer { latest = [:]; order = [] }
                return order.compactMap { latest[$0] }
            }
        }
    }

    private init() {
        // Read by every text view: JSON and headers typed into an editor must keep their quotes and dashes, whatever the Mac does in letters.
        for k in ["QuoteSubstitution", "DashSubstitution", "SpellingCorrection"] { UserDefaults.standard.set(false, forKey: "NSAutomatic\(k)Enabled") }
        let loaded = ProfileStore.load()
        profiles = loaded
        let last = UserDefaults.standard.string(forKey: "profile").flatMap(UUID.init)
        profile = loaded.first { $0.id == last } ?? loaded[0]
        way = UserDefaults.standard.string(forKey: "captureWay").flatMap(CaptureWay.init) ?? .systemProxy
        do { engine = try Engine() } catch {
            engine = nil
            alert = "The engine could not start: \(error.localizedDescription)"
        }
        FileInspector.pdfText = { PDFDocument(data: $0)?.string }
        try? FileManager.default.removeItem(at: Self.previews)
        let unreadable = ProfileStore.unreadable()
        if !unreadable.isEmpty { notice = "These profiles could not be read and were left as they are: " + unreadable.map(\.lastPathComponent).joined(separator: ", ") }

        // Left behind by a crash: first of all the Mac's network.
        if SystemProxy.isLeftBehind { do { try SystemProxy.restore() } catch { alert = error.localizedDescription } }
        if UserDefaults.standard.bool(forKey: "sessionOpen") { recovered = UserDefaults.standard.string(forKey: "session").flatMap(SessionLibrary.kept) }
        SessionLibrary.prune(days: profile.storage.keepSessionsDays, keeping: recovered)

        engine?.networkName = { WiFiNetwork.current() }
        engine?.onExchange { [inbox] in inbox.add($0) }
        engine?.onError { text in Task { @MainActor in AppModel.shared.notice = text } }
        engine?.breakpoints.onChange = { Task { @MainActor in AppModel.shared.pausesChanged() } }
        engine?.breakpoints.onUsed = { id in
            Task { @MainActor in
                let m = AppModel.shared
                if let i = m.profile.breakpoints.firstIndex(where: { $0.id == id }) { m.profile.breakpoints[i].enabled = false }
            }
        }
        newSession()
        refreshTrust()
        extensionControl.refreshAndUpdate()
        extensionControl.onReady = { let m = AppModel.shared; if m.startsAtLaunch, m.way == .transparent { m.start() } }
        extensionControl.onLost = {
            let m = AppModel.shared
            guard m.isCapturing, m.way == .transparent, !m.isBusy, !m.isQuitting else { return }
            m.alert = "The system extension was stopped, so nothing is captured any more. The traffic goes direct."
            m.stop()
        }
        timer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { _ in MainActor.assumeIsolated { AppModel.shared.tick() } }
        #if DEBUG
        if Screenshots.shows("interventions") || Screenshots.shows("paused") { interventions = true; engine?.chain.enabled = true }
        #endif
        listenForAgents()
        if startsAtLaunch, way != .transparent { start() }
    }

    func tick() {
        let batch = inbox.take()
        if !batch.isEmpty { live?.receive(batch) }
        if let rows = engine?.pinning.all, rows != pinning { pinning = rows }
        refreshVPN()
    }

    private(set) var vpnDevices: [VPNDevice] = []
    private(set) var vpnConnected: Set<UUID> = []

    func refreshVPN() {
        guard let list = engine?.vpnDevices else { return }
        let all = list.all, on = list.connected
        if all != vpnDevices { vpnDevices = all }
        if on != vpnConnected { vpnConnected = on }
    }

    private func pausesChanged() {
        let now = engine?.breakpoints.paused ?? []
        if now.count > paused.count, !NSApp.isActive { NSApp.requestUserAttention(.informationalRequest) }
        paused = now
    }

    // MARK: Capture

    private var extensionSettings: ExtensionSettings? {
        engine.map { ExtensionSettings(port: $0.port, token: $0.token, ownPID: getpid(), scope: profile.scope, blockQUIC: profile.tls.blockQUIC, recordsUDP: profile.tls.recordsUDP) }
    }

    func start() {
        Task {
            if way == .transparent {
                await extensionControl.settle()
                if !extensionControl.state.isReady { page = .setup }
            }
            do { try await setCapture(true) } catch { alert = error.localizedDescription }
        }
    }
    func stop() { Task { do { try await setCapture(false) } catch { alert = error.localizedDescription } } }

    /// How often the user or an agent wanted capturing to end, and how many of these wishes are done with.
    @ObservationIgnored private(set) var stops = 0
    @ObservationIgnored private var stopped = 0

    /// Returns when the traffic comes here, or goes direct again.
    func setCapture(_ on: Bool) async throws {
        guard let engine else { throw ControlError("The engine could not start.") }
        if on, isQuitting { throw ControlError("Traffic Inspector is quitting.") }
        if !on { stops += 1 }
        defer { if !on { stopped += 1 } }
        let before = stops
        if on, way == .transparent { await extensionControl.settle() }
        // A stop asked for before this start goes first, or it would end what this one is to begin.
        try await waitUntilIdle(after: on ? before : 0)
        if on, isQuitting { throw ControlError("Traffic Inspector is quitting.") }
        // Stopping always puts the network right, also when nothing seems to be captured.
        if on, isCapturing { return }
        // Switched off while this start was still waiting: the later wish counts.
        if on, stops != before { return }
        if on, way == .transparent, !extensionControl.state.isReady {
            throw ControlError("The system extension is not ready: \(extensionControl.state.label). See Setup, or choose another way there.")
        }
        isBusy = true
        defer { isBusy = false }
        guard on else { return try await directNetwork() }
        let way = self.way
        do {
            try await engine.apply(profile)
            try await engine.start()
            switch way {
            case .transparent:
                let settings = extensionSettings!
                try await extensionControl.start(settings)
                // Changed while the extension was starting, when it could not be told yet.
                if let now = extensionSettings, now != settings { extensionControl.update(now) }
            case .systemProxy:
                let port = engine.port, tool = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/inspector").path
                SystemProxy.startGuard(tool: tool)
                try await Task.detached { try SystemProxy.turnOn(port: port) }.value
            case .manual: break
            }
            isCapturing = true
            // Another way was chosen while this one was being started.
            if self.way != way { restart() }
        } catch {
            try? await directNetwork()
            throw error
        }
    }

    /// A start or stop under way is let finish, and so many stops that wait like this.
    private func waitUntilIdle(after earlier: Int = 0) async throws {
        for _ in 0..<300 where isBusy || stopped < earlier { try await Task.sleep(for: .milliseconds(100)) }
        guard !isBusy, stopped >= earlier else { throw ControlError("Capturing is still being started or stopped.") }
    }

    /// Runs `work` with the engine on. When that takes a start, nothing else may start capturing meanwhile: the stop at the end would leave
    /// the Mac's proxy setting pointing at nothing.
    func withEngineRunning<T>(_ work: (Engine) async throws -> T) async throws -> T {
        guard let engine else { throw ControlError("The engine could not start.") }
        try await waitUntilIdle()
        if isQuitting { throw ControlError("Traffic Inspector is quitting.") }
        if engine.isRunning { return try await work(engine) }
        isBusy = true
        defer { isBusy = false }
        do {
            try await engine.apply(profile)
            try await engine.start()
            let result = try await work(engine)
            await engine.stop()
            return result
        } catch {
            await engine.stop()
            throw error
        }
    }

    private func restart() {
        Task {
            do {
                let mine = stops + 1
                try await setCapture(false)
                // Stopped by the user meanwhile, or restarted once more: the later wish counts.
                if stops == mine { try await setCapture(true) }
            } catch { alert = error.localizedDescription }
        }
    }

    /// Takes the inspector out of the way, whatever state it is in: first the routes, then the engine.
    private func directNetwork() async throws {
        let problems = await CleanUp.run([
            { try await self.extensionControl.stop() },
            // Another inspector (from the command line) may be the one that set it now.
            { try await Task.detached { try SystemProxy.isLeftBehind ? SystemProxy.restore() : SystemProxy.restoreOwn() }.value },
        ])
        await engine?.stop()
        isCapturing = false
        if !problems.isEmpty { throw ControlError(problems.joined(separator: "\n")) }
    }

    func emergencyOff() {
        interventions = false
        stop()
        // Whoever set it.
        Task { do { try await Task.detached { try SystemProxy.restore() }.value } catch { alert = error.localizedDescription } }
        if kernelLoss { setKernelLoss(nil) }
    }

    /// From the wish to quit until the end, or until the user stays after all: nothing may start capturing again.
    @ObservationIgnored private(set) var isQuitting = false

    /// Takes back every change of this Mac. Returns what could not be taken back.
    func prepareToQuit() async -> [String] {
        isQuitting = true
        agentListener?.stop()
        interventions = false
        // A start or a change of the profile under way would switch the proxy on behind our back.
        applying?.cancel()
        await applying?.value
        _ = await CleanUp.wait(seconds: 30) { !self.isBusy }
        return await CleanUp.run([
            { try await self.directNetwork() },
            { if KernelLoss.isOn { try await self.changeKernelLoss(nil, ports: []) } },
        ])
    }

    func stayOpen() {
        isQuitting = false
        listenForAgents()
    }

    /// The last thing before the end.
    func closeFiles() {
        // A change made less than a moment ago has not been saved yet.
        rememberView()
        do { try ProfileStore.save(profile) } catch { Log.app.error("profile not saved: \(error.localizedDescription, privacy: .public)") }
        engine?.recorder.close(shown: live?.exchanges ?? [])
        // Marks of what has ended a moment ago.
        tick()
        if let store = live?.store {
            let empty = (try? store.isEmpty) ?? false
            store.close()
            if empty { SessionLibrary.delete(store.url) }
        }
        UserDefaults.standard.set(false, forKey: "sessionOpen")
        try? FileManager.default.removeItem(at: Self.previews)
    }

    // MARK: Profiles

    private func profileChanged(_ old: Profile) {
        if profile.id != old.id {
            UserDefaults.standard.set(profile.id.uuidString, forKey: "profile")
            // The task below, which would have saved its last changes, is about to be cancelled.
            attempt { try ProfileStore.save(old) }
        }
        if let i = profiles.firstIndex(where: { $0.id == profile.id }) { profiles[i] = profile } else { profiles.append(profile) }
        applying?.cancel()
        applying = Task {
            try? await Task.sleep(for: .milliseconds(400))
            guard !Task.isCancelled, !isQuitting else { return }
            do { try await putInForce() } catch { alert = error.localizedDescription }
        }
    }

    /// Puts the profile in force now instead of in a moment.
    func settle() async throws {
        applying?.cancel()
        try await putInForce()
    }

    private func putInForce() async throws {
        do {
            try ProfileStore.save(profile)
            try? live?.store.setProfile(profile)
            let port = engine?.port
            try await engine?.apply(profile)
            if let s = extensionSettings { extensionControl.update(s) }
            if engine?.port != port { try await followPort() }
        } catch {
            // Without this a start under way would point the Mac's proxy setting at the engine that has just failed.
            if engine?.isRunning != true { await letFinish() }
            if isCapturing, engine?.isRunning != true { try? await directNetwork() }
            throw error
        }
    }

    /// Waits for a start or stop under way. In a task of its own: the next change of the profile cancels ours, and would not see what is left to do.
    private func letFinish() async { _ = await Task { await CleanUp.wait(seconds: 30) { !self.isBusy } }.value }

    /// The engine has another port now, and the Mac's proxy setting must name it. Set after a stop has put the old setting back, it would
    /// point at nothing.
    private func followPort() async throws {
        await letFinish()
        guard isCapturing, !isBusy, !isQuitting, way == .systemProxy, let port = engine?.port, port != 0 else { return }
        isBusy = true
        defer { isBusy = false }
        do { try await Task.detached { try SystemProxy.turnOn(port: port) }.value } catch {
            try? await directNetwork()
            throw error
        }
    }

    /// The other way round: the profile's filter into the live window.
    func applyView() {
        live?.query = profile.query
        live?.filter = profile.filter
        live?.grouping = profile.grouping
        live?.noise = profile.noise
    }

    /// The live window's filter belongs to the profile.
    func rememberView() {
        guard let live else { return }
        var p = profile
        (p.query, p.filter, p.grouping, p.noise) = (live.query, live.filter, live.grouping, live.noise)
        if p != profile { profile = p }
    }

    func use(_ p: Profile) {
        interventions = false
        rememberView()
        profile = p.keepingConnections(of: profile)
        applyView()
    }

    func duplicateProfile(named name: String) {
        rememberView()
        var p = profile
        p.id = UUID()
        p.name = name
        use(p)
    }

    func deleteProfile(_ id: UUID? = nil) {
        guard profiles.count > 1, let old = profiles.first(where: { $0.id == id ?? profile.id }) else { return }
        if old.id == profile.id { use(profiles.first { $0.id != old.id }!) }
        profiles.removeAll { $0.id == old.id }
        ProfileStore.delete(old)
    }

    // MARK: Sessions

    func newSession() { do { try startSession() } catch { alert = "No session could be opened: \(error.localizedDescription)" } }

    func startSession() throws {
        rememberView()
        let store = try SessionStore.new(profile: profile)
        // What is in the old file belongs to the old list, all else to the new one.
        let last = engine?.recorder.turn(to: store, shown: live?.exchanges ?? []) { inbox.take() }
        live?.receive(last ?? [])
        let old = live?.store
        live = TrafficModel(store: store, isLive: true, title: "Current session", profile: profile)
        if let old {
            let empty = (try? old.isEmpty) ?? false
            old.close()
            if empty { SessionLibrary.delete(old.url) }
        }
        UserDefaults.standard.set(store.url.path, forKey: "session")
        UserDefaults.standard.set(true, forKey: "sessionOpen")
    }

    /// What was stored a moment ago is on its way to the list: it must not come into it after its file was emptied.
    func clear(_ t: TrafficModel) throws {
        guard t === live, let engine else { return try t.clear() }
        try engine.recorder.flush { tick(); try t.clear() }
    }

    func dismissRecovered() { recovered = nil }

    // MARK: Certificates and system

    func refreshTrust() {
        guard let engine else { return }
        Task {
            let trusted = await Task.detached { engine.authority.isTrusted() }.value
            // What was refused for lack of trust is worth another try.
            if trusted, !isTrusted { engine.pinning.clear() }
            isTrusted = trusted
        }
    }

    func attempt(_ work: () throws -> Void) { do { try work() } catch { alert = error.localizedDescription } }

    /// Nil switches it off.
    func setKernelLoss(_ c: NetworkConditions?, ports: [Int] = []) {
        Task { do { try await changeKernelLoss(c, ports: ports) } catch { alert = error.localizedDescription } }
    }
    func changeKernelLoss(_ c: NetworkConditions?, ports: [Int]) async throws {
        let script = c.map { KernelLoss.onScript(lossPercent: $0.lossPercent, latencyMS: $0.latencyMS, kbps: $0.downKbps, ports: ports) } ?? KernelLoss.offScript
        let prompt = c == nil ? "Traffic Inspector wants to stop losing packets." : "Traffic Inspector wants to lose packets of this Mac on purpose."
        defer { kernelLoss = KernelLoss.isOn }
        try await Task.detached { try Shell.runAsAdministrator(script, prompt: prompt) }.value
    }

    // MARK: Files

    static var previews: URL { InspectorPaths.root.appendingPathComponent("Previews") }

    /// The last part of a name from the network, no longer than the disk takes: the end of an address may be a long identifier.
    static func fileName(_ name: String) -> String {
        let last = (name as NSString).lastPathComponent
        guard last.utf16.count > 200 else { return last }
        let type = (last as NSString).pathExtension
        return String(last.unicodeScalars.prefix(80)) + (type.isEmpty || type.utf16.count > 20 ? "" : "." + type)
    }

    /// A copy for Quick Look, removed when the app quits.
    static func previewFile(_ data: Data, name: String) -> URL? {
        let folder = previews.appendingPathComponent(UUID().uuidString)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // A name from the network must not lead out of the folder.
        let safe = fileName(name)
        let url = folder.appendingPathComponent(safe.isEmpty || safe.hasPrefix(".") || safe == "/" ? "file" : safe)
        return (try? data.write(to: url)) == nil ? nil : url
    }
}
