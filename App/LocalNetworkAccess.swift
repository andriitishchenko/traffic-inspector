import AppKit
import dnssd
import InspectorAgent
import Network

/// Whether this app may reach the local network. macOS has no question for it: the first look at the network brings it up, and only a no is told.
@MainActor
final class LocalNetworkAccess {
    private(set) var state = PermissionState.unknown
    private var browser: NWBrowser?

    /// `denied` is called when the user said no, now or before.
    func ask(denied: @escaping @MainActor () -> Void) {
        browser?.cancel()
        state = .unknown
        let b = NWBrowser(for: .bonjour(type: "_http._tcp", domain: nil), using: .tcp)
        browser = b
        b.stateUpdateHandler = { [weak self, weak b] new in
            let isDenied: Bool
            switch new {
            case .waiting(.dns(let code)), .failed(.dns(let code)): isDenied = Int(code) == kDNSServiceErr_PolicyDenied
            default: isDenied = false
            }
            MainActor.assumeIsolated {
                guard let self, self.browser === b, isDenied, self.state != .denied else { return }
                self.state = .denied
                denied()
            }
        }
        // Something was found: only an app that may look finds anything.
        b.browseResultsChangedHandler = { [weak self, weak b] results, _ in
            MainActor.assumeIsolated { if let self, self.browser === b, !results.isEmpty { self.state = .allowed } }
        }
        b.start(queue: .main)
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(60))
            if let self, self.browser === b { b.cancel(); self.browser = nil }
        }
    }
}

/// Pages of System Settings where the user changes what macOS does not ask twice.
enum SystemPane {
    static let extensions = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
    static let location = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocationServices"
    static let localNetwork = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocalNetwork"
    @MainActor static func open(_ address: String) { if let url = URL(string: address) { NSWorkspace.shared.open(url) } }
}
