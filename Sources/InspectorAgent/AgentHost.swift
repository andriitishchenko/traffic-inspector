import Foundation
import InspectorCore
import InspectorEngine
import InspectorModules

/// What the user lets agents do. Only the user changes it: no tool does.
public enum AgentAccess: String, Codable, CaseIterable, Sendable {
    case off, read, full
    public var label: String {
        switch self {
        case .off: return "Not allowed"
        case .read: return "Look at traffic and settings"
        case .full: return "Full control"
        }
    }
}

public struct AgentPolicy: Sendable, Hashable {
    public var access: AgentAccess
    /// Passwords, tokens and cookies are replaced in everything an agent is shown.
    public var hidesSecrets: Bool
    public init(access: AgentAccess, hidesSecrets: Bool = true) { self.access = access; self.hidesSecrets = hidesSecrets }
}

/// An error an agent can act on: says what to do instead.
public struct AgentError: LocalizedError {
    public var errorDescription: String?
    public init(_ message: String) { errorDescription = message }
}

/// What macOS lets the app do only after the user said yes, beside the certificate and the extension.
public enum AppPermission: String, CaseIterable, Sendable {
    case wifiName = "wifi_name", localNetwork = "local_network"
    public var purpose: String {
        switch self {
        case .wifiName: return "Location Services, only for the name of the Wi-Fi network in a phone's proxy profile"
        case .localNetwork: return "Local Network, to reach servers and devices on the user's network"
        }
    }
    public var place: String { "System Settings → Privacy & Security → " + (self == .wifiName ? "Location Services" : "Local Network") }
}

public enum PermissionState: String, Sendable {
    case allowed, denied
    case notAsked = "not_asked"
    /// macOS does not tell.
    case unknown
}

/// What the tools work on: the app, or an engine without it.
@MainActor
public protocol AgentHost: AnyObject {
    var engine: Engine? { get }
    var modules: ModuleRegistry { get }
    var profile: Profile { get set }
    var profiles: [Profile] { get }
    var way: CaptureWay { get set }
    var isCapturing: Bool { get }
    var isRecording: Bool { get set }
    var interventions: Bool { get set }
    var kernelLoss: Bool { get }
    var extensionState: String { get }

    func setCapture(_ on: Bool) async throws
    /// Puts the profile as it is now in force, and returns when it is.
    func settle() async throws
    /// The window's filter and grouping into the profile, and the other way round.
    func rememberView()
    func applyView()
    func use(_ profile: Profile)
    func addProfile(named name: String)
    func deleteProfile(_ id: UUID)

    var liveStore: SessionStore? { get }
    /// The current session with what is under way, oldest first.
    func liveExchanges() -> [Exchange]
    func startSession() throws
    func annotateLive(_ ids: [UUID], _ change: (inout Exchange) -> Void)
    func deleteLive(_ ids: Set<UUID>)

    func changeKernelLoss(_ conditions: NetworkConditions?, ports: [Int]) async throws
    /// These two only bring up the question of macOS; the user answers it.
    func askToTrust() throws
    func askToInstallExtension() throws
    func permission(_ p: AppPermission) -> PermissionState
    /// Brings up the question of macOS. After a no macOS does not ask again: then the place in System Settings where it is changed.
    func ask(for p: AppPermission) throws
    func openExtensionSettings()
    func testRequest() async -> (Bool, String)
    func relaunchApp(_ bundleID: String) async throws
    func show(page: String?, exchange: UUID?, query: String?) throws
}
