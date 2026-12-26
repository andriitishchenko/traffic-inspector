import CoreLocation
import CoreWLAN
import InspectorEngine
import Observation

/// The name of the Wi-Fi network this Mac is in, for the proxy profile of a phone.
/// macOS gives it only to apps that may know the location, because the name tells where one is. The location itself is never asked for.
@MainActor @Observable
final class WiFiNetwork: NSObject, @preconcurrency CLLocationManagerDelegate {
    enum Access { case unasked, denied, allowed }
    private(set) var access = Access.unasked
    private(set) var name: String?
    @ObservationIgnored private let manager = CLLocationManager()

    override init() {
        super.init()
        manager.delegate = self
        refresh()
    }

    /// macOS asks the user, once.
    func ask() { manager.requestWhenInUseAuthorization() }

    func refresh() {
        switch manager.authorizationStatus {
        case .notDetermined: access = .unasked
        case .denied, .restricted: access = .denied
        default: access = .allowed
        }
        name = Self.current()
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) { refresh() }

    /// nil without permission, without Wi-Fi, and on a cable. Any thread.
    nonisolated static func current() -> String? { CWWiFiClient.shared().interface()?.ssid() }
}
