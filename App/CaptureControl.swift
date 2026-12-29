import AppKit
import Foundation
import InspectorCore
@preconcurrency import NetworkExtension
import Security
import SystemExtensions

/// Installs the system extension and keeps the transparent proxy it provides.
@MainActor @Observable
final class ExtensionControl: NSObject, OSSystemExtensionRequestDelegate {
    enum State: Equatable {
        case unknown, missing, notInstalled, waitingForApproval, updating, installed(String), failed(String)
        var label: String {
            switch self {
            case .unknown: return "Checking…"
            case .missing: return "This build has no extension"
            case .notInstalled: return "Not installed"
            case .waitingForApproval: return "Waiting for your approval in System Settings → General → Login Items & Extensions → Network Extensions"
            case .updating: return "Updating…"
            case .installed(let v): return "Installed (\(v))"
            case .failed(let why): return why
            }
        }
        var isReady: Bool { if case .installed = self { return true } else { return false } }
    }
    private(set) var state = State.unknown { didSet { if state.isReady, let ready = onReady { onReady = nil; ready() } } }
    /// Called once, when the extension is known to be installed.
    @ObservationIgnored var onReady: (() -> Void)?
    private(set) var running = false
    /// Called when the extension ends without being asked: switched off in System Settings, crashed or replaced.
    @ObservationIgnored var onLost: (() -> Void)?
    @ObservationIgnored private var wanted = false
    @ObservationIgnored private var manager: NETransparentProxyManager?
    @ObservationIgnored private var observer: NSObjectProtocol?
    @ObservationIgnored private var removal = ExtensionRemoval()
    /// Set at launch: an outdated extension found by the next look is replaced. Once, so that a failure does not repeat itself.
    @ObservationIgnored private var updatesWhenFound = false
    /// The request under way is our own update. When it fails, the older extension goes on working.
    @ObservationIgnored private var isAutomatic = false
    @ObservationIgnored private var updateFailure: String?
    @ObservationIgnored private var bundled: String? {
        let folder = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions")
        return (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil))?
            .first { $0.pathExtension == "systemextension" }?.deletingPathExtension().lastPathComponent
    }

    /// Whether this copy of the app may install extensions at all: a build without the entitlement is refused by macOS.
    private var entitled: Bool {
        guard let task = SecTaskCreateFromSelf(nil) else { return false }
        return SecTaskCopyValueForEntitlement(task, "com.apple.developer.system-extension.install" as CFString, nil) as? Bool ?? false
    }

    /// The version of the extension inside this app.
    private var bundledVersion: String? {
        bundled.flatMap { Bundle(url: Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/\($0).systemextension")) }?
            .infoDictionary?["CFBundleVersion"] as? String
    }
    private var isInApplications: Bool { Bundle.main.bundlePath.hasPrefix("/Applications/") }

    /// At launch: looks, and brings an extension left by another version of the app up to date.
    func refreshAndUpdate() {
        updatesWhenFound = isInApplications
        refresh()
    }
    func refresh() {
        guard state != .updating else { return }
        guard let bundled, entitled else { state = .missing; return }
        submit(.propertiesRequest(forExtensionWithIdentifier: bundled, queue: .main))
    }
    /// Waits while the state is being found out or an update is under way.
    func settle() async {
        for _ in 0..<200 where state == .unknown || state == .updating { try? await Task.sleep(for: .milliseconds(100)) }
    }
    private func update() {
        guard let bundled else { return }
        state = .updating
        isAutomatic = true
        submit(.activationRequest(forExtensionWithIdentifier: bundled, queue: .main))
        Task {
            try? await Task.sleep(for: .seconds(15))
            if state == .updating { updateEnded("macOS did not answer") }
        }
    }
    private func updateEnded(_ failure: String?) {
        updateFailure = failure
        state = .unknown
        refresh()
    }
    func install() {
        guard let bundled, entitled else { state = .missing; return }
        guard isInApplications else {
            state = .failed("Move the app to the Applications folder and open it from there: macOS installs extensions only from it.")
            return
        }
        removal = ExtensionRemoval()
        isAutomatic = false
        updateFailure = nil
        submit(.activationRequest(forExtensionWithIdentifier: bundled, queue: .main))
    }
    func uninstall() {
        guard entitled else { return }
        removal = ExtensionRemoval()
        isAutomatic = false
        proceed(removal.begin())
    }
    /// False: nothing is left to do.
    @discardableResult private func proceed(_ step: ExtensionRemoval.Step) -> Bool {
        guard let bundled else { return false }
        switch step {
        case .remove: submit(.deactivationRequest(forExtensionWithIdentifier: bundled, queue: .main))
        case .replace: submit(.activationRequest(forExtensionWithIdentifier: bundled, queue: .main))
        case .none: return false
        }
        return true
    }
    private func submit(_ r: OSSystemExtensionRequest) {
        r.delegate = self
        OSSystemExtensionManager.shared.submitRequest(r)
    }

    nonisolated func request(_ r: OSSystemExtensionRequest, actionForReplacingExtension old: OSSystemExtensionProperties, withExtension new: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        old.bundleVersion == new.bundleVersion ? .cancel : .replace
    }
    nonisolated func requestNeedsUserApproval(_ r: OSSystemExtensionRequest) { MainActor.assumeIsolated { if isAutomatic { updateEnded("it waits for your approval in System Settings") } else { state = .waitingForApproval } } }
    nonisolated func request(_ r: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        MainActor.assumeIsolated {
            if isAutomatic {
                isAutomatic = false
                return updateEnded(result == .willCompleteAfterReboot ? "restart the Mac to finish" : nil)
            }
            if result == .willCompleteAfterReboot { state = .failed("Restart the Mac to finish.") } else if !proceed(removal.succeeded()) { refresh() }
        }
    }
    nonisolated func request(_ r: OSSystemExtensionRequest, didFailWithError error: Error) {
        MainActor.assumeIsolated {
            if isAutomatic {
                isAutomatic = false
                return updateEnded(error.localizedDescription)
            }
            let code = (error as? OSSystemExtensionError)?.code
            if proceed(removal.failed(notFound: code == .extensionNotFound)) { return }
            if code == .requestCanceled { refresh() } else { state = .failed(error.localizedDescription) }
        }
    }
    nonisolated func request(_ r: OSSystemExtensionRequest, foundProperties found: [OSSystemExtensionProperties]) {
        let enabled = found.filter(\.isEnabled).map { (short: $0.bundleShortVersion, build: $0.bundleVersion) }
        let waits = found.contains(where: \.isAwaitingUserApproval)
        MainActor.assumeIsolated {
            guard state != .updating else { return }
            let mayUpdate = updatesWhenFound, own = bundledVersion
            updatesWhenFound = false
            let isOutdated = ExtensionUpdate.isDue(bundled: own, enabled: enabled.map(\.build))
            if mayUpdate, isOutdated { return update() }
            guard let e = enabled.first(where: { $0.build == own }) ?? enabled.first else { state = waits ? .waitingForApproval : .notInstalled; return }
            let problem = isOutdated ? updateFailure.map { "; not updated: \($0)" } ?? "" : ""
            state = .installed("\(e.short), build \(e.build)\(problem)")
        }
    }

    // MARK: The proxy

    private func loadManager() async throws -> NETransparentProxyManager {
        if let manager { return manager }
        let all = try await NETransparentProxyManager.loadAllFromPreferences()
        let m = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == bundled } ?? NETransparentProxyManager()
        manager = m
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: m.connection, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.running = m.connection.status == .connected
                if self.wanted, [.disconnected, .invalid].contains(m.connection.status) { self.wanted = false; self.onLost?() }
            }
        }
        return m
    }

    func start(_ settings: ExtensionSettings) async throws {
        guard let bundled else { throw ControlError("This build has no system extension.") }
        let m = try await loadManager()
        let p = NETunnelProviderProtocol()
        p.providerBundleIdentifier = bundled
        p.serverAddress = "127.0.0.1"
        m.protocolConfiguration = p
        m.localizedDescription = "Traffic Inspector"
        m.isEnabled = true
        try await m.saveToPreferences()
        // A configuration just made cannot be started before it is read back.
        try await m.loadFromPreferences()
        guard let session = m.connection as? NETunnelProviderSession else { throw ControlError("The proxy could not be started.") }
        let data = try JSONEncoder().encode(settings)
        if m.connection.status == .connected { try session.sendProviderMessage(data) { @Sendable _ in } } else {
            try session.startTunnel(options: ["settings": data as NSData])
        }
        for _ in 0..<50 {
            if m.connection.status == .connected { running = true; wanted = true; return }
            try await Task.sleep(for: .milliseconds(200))
        }
        do { try await m.connection.fetchLastDisconnectError() } catch { throw ControlError("The system extension did not start: \(error.localizedDescription)") }
        throw ControlError("The system extension did not start. Look at its state in Setup.")
    }

    func update(_ settings: ExtensionSettings) {
        guard running, let session = manager?.connection as? NETunnelProviderSession, let data = try? JSONEncoder().encode(settings) else { return }
        try? session.sendProviderMessage(data) { @Sendable _ in }
    }

    /// Returns when the extension has let go of the connections.
    func stop() async throws {
        running = false
        wanted = false
        // One left running by a crash of the app is found only this way.
        if manager == nil, entitled, bundled != nil {
            // The system may not answer, and quitting waits for this.
            var isLoaded = false
            Task { _ = try? await loadManager(); isLoaded = true }
            _ = await CleanUp.wait(seconds: 3) { isLoaded }
        }
        guard let connection = manager?.connection, ![.disconnected, .invalid].contains(connection.status) else { return }
        connection.stopVPNTunnel()
        guard await CleanUp.wait(seconds: 5, until: { [.disconnected, .invalid].contains(connection.status) }) else {
            throw ControlError("The system extension did not stop. Turn “Traffic Inspector” off in System Settings → Network → VPN & Filters.")
        }
    }
}

struct ControlError: LocalizedError {
    var errorDescription: String?
    init(_ s: String) { errorDescription = s }
}

/// Trust in our certificate authority on this Mac, for the current user only. macOS asks for the password itself.
enum TrustControl {
    static func trust(_ certificate: SecCertificate) throws {
        let added = SecItemAdd([kSecClass: kSecClassCertificate, kSecValueRef: certificate] as CFDictionary, nil)
        guard added == errSecSuccess || added == errSecDuplicateItem else { throw error(added) }
        let settings = [[kSecTrustSettingsPolicy: SecPolicyCreateSSL(true, nil), kSecTrustSettingsResult: SecTrustSettingsResult.trustRoot.rawValue] as [CFString: Any]]
        let status = SecTrustSettingsSetTrustSettings(certificate, .user, settings as CFArray)
        guard status == errSecSuccess else { throw error(status) }
    }

    static func remove(_ certificate: SecCertificate) throws {
        let status = SecTrustSettingsRemoveTrustSettings(certificate, .user)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw error(status) }
        let deleted = SecItemDelete([kSecClass: kSecClassCertificate, kSecMatchItemList: [certificate]] as CFDictionary)
        guard deleted == errSecSuccess || deleted == errSecItemNotFound else { throw error(deleted) }
    }

    private static func error(_ status: OSStatus) -> ControlError {
        ControlError(status == errSecUserCanceled || status == errAuthorizationCanceled ? "Cancelled." : SecCopyErrorMessageString(status, nil) as String? ?? "Error \(status)")
    }
}
