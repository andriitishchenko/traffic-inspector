import Foundation

/// What the system extension and the engine agree on. A flow arrives at the engine's proxy port as a CONNECT request with these headers.
public enum FlowHeaders {
    public static let token = "X-Inspector-Token"
    public static let pid = "X-Inspector-Pid"
    public static let signingID = "X-Inspector-Signing-Id"
    /// The address the app was connecting to, when the target is a name.
    public static let address = "X-Inspector-Address"
    /// A connection to this host stays open while the engine lives; when it breaks, the extension lets all traffic go direct.
    public static let controlHost = "inspector.control"
    /// A connection to this host carries copies of an app's UDP (`DatagramCopy`). The extension passes on the originals itself, so the engine
    /// can neither delay nor lose them.
    public static let datagramHost = "inspector.datagrams"

    /// The address as the engine can connect to it. A link-local one ("fe80::1%en0") leads nowhere without its interface; others go without.
    public static func reachable(_ address: String) -> String {
        address.lowercased().hasPrefix("fe80:") ? address : address.split(separator: "%").first.map(String.init) ?? address
    }
}

/// A datagram as the extension tells the engine about it: direction, length of the address, port, length of the data, address, data.
public struct DatagramCopy: Equatable, Sendable {
    public var fromApp: Bool
    public var address: String
    public var port: Int
    public var data: Data
    public static let headSize = 6
    public init(fromApp: Bool, address: String, port: Int, data: Data) { self.fromApp = fromApp; self.address = address; self.port = port; self.data = data }

    public var bytes: Data {
        let to = Data(address.utf8.prefix(255)), body = data.prefix(65535)
        return Data([fromApp ? 1 : 0, UInt8(to.count), UInt8(port >> 8 & 0xFF), UInt8(port & 0xFF), UInt8(body.count >> 8), UInt8(body.count & 0xFF)]) + to + body
    }
    /// How much follows a head.
    public static func rest(_ head: Data) -> Int { let h = Array(head); return Int(h[1]) + Int(h[4]) << 8 + Int(h[5]) }
    public init(head: Data, rest: Data) {
        let h = Array(head), n = Int(h[1])
        self.init(fromApp: h[0] == 1, address: String(decoding: rest.prefix(n), as: UTF8.self), port: Int(h[2]) << 8 + Int(h[3]), data: Data(rest.dropFirst(n)))
    }
}

/// Sent by the app to the extension at the start and after every change. Never saved: the token is only good for one run of the engine.
public struct ExtensionSettings: Codable, Equatable, Sendable {
    public var port: Int
    public var token: String
    /// The app itself, whose connections to the real servers must not come back to it.
    public var ownPID: Int32
    public var scope: CaptureScope
    public var blockQUIC: Bool
    /// Off: no UDP but QUIC is even offered to the extension.
    public var recordsUDP: Bool
    public init(port: Int, token: String, ownPID: Int32, scope: CaptureScope, blockQUIC: Bool, recordsUDP: Bool = false) {
        self.port = port; self.token = token; self.ownPID = ownPID; self.scope = scope; self.blockQUIC = blockQUIC; self.recordsUDP = recordsUDP
    }

    public enum Route: Equatable, Sendable { case direct, engine }

    /// Decided in the extension, before anything is read: what is not to be inspected is not even touched.
    public func route(source: TrafficSource, host: String, port: Int) -> Route {
        if source.pid == ownPID { return .direct }
        if host == "localhost" || host == "::1" || host.hasPrefix("127.") { return .direct }
        guard case .tunnel(let reason) = scope.decide(source: source, host: host, port: port) else { return .engine }
        // Only an address is known so far: the engine finds the name in the TLS handshake and decides again.
        let isAddress = host.contains(":") || host.split(separator: ".").allSatisfy { Int($0) != nil }
        return isAddress && reason.hasPrefix("host not selected") ? .engine : .direct
    }
}
