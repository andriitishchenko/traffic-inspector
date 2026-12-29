import Foundation
import InspectorCore

/// A phone, computer or virtual machine that may connect to the built-in VPN server.
public struct VPNDevice: Codable, Hashable, Sendable, Identifiable {
    public let id: UUID
    public var name: String
    /// The last part of its address in the VPN, so it keeps the address.
    let number: Int
    /// Proves both sides to each other.
    public let secret: String
    /// The address of its page, which shows the secret: nobody can guess it.
    let token: String

    /// What the device calls itself.
    public var identifier: String { "ti-" + id.uuidString.prefix(8).lowercased() }
    var address: Data { Data([10, 78, 0, UInt8(number)]) }
    public var path: String { "/vpn/" + token }
}

/// The devices and their secrets, kept like the certificate authority's key: on this Mac, readable by the user alone, never in a profile.
public final class VPNDevices: @unchecked Sendable {
    public static let limit = 200
    private let lock = NSLock()
    private var devices: [VPNDevice]
    private var online: Set<UUID> = []
    private let url: URL
    /// A device was removed: its connection ends.
    var onRemoved: (@Sendable (UUID) -> Void)? {
        get { lock.withLock { removed } }
        set { lock.withLock { removed = newValue } }
    }
    private var removed: (@Sendable (UUID) -> Void)?

    init() {
        url = InspectorPaths.authority.appendingPathComponent("vpn.json")
        devices = Self.read(url) ?? []
    }

    private static func read(_ url: URL) -> [VPNDevice]? { try? JSONDecoder().decode([VPNDevice].self, from: Data(contentsOf: url)) }

    /// The app and the command-line tool may run at the same time: a change starts from what the file has now, not from what it had at our start.
    private func change<T>(_ work: () throws -> T) throws -> T {
        try lock.withLock {
            try Authority.alone {
                devices = Self.read(url) ?? devices
                return try work()
            }
        }
    }

    public var all: [VPNDevice] { lock.withLock { devices } }
    /// Those connected now.
    public var connected: Set<UUID> { lock.withLock { online } }
    func set(_ id: UUID, connected: Bool) { lock.withLock { if connected { online.insert(id) } else { online.remove(id) } } }

    @discardableResult
    public func add(name: String) throws -> VPNDevice {
        let name = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(60))
        guard !name.isEmpty else { throw EngineError("The device needs a name.") }
        return try change {
            guard !devices.contains(where: { $0.name == name }) else { throw EngineError("There is a device “\(name)” already.") }
            guard devices.count < Self.limit, let number = (2...250).first(where: { n in !devices.contains { $0.number == n } }) else { throw EngineError("There are too many devices. Remove some.") }
            // Letters and digits that are not mistaken for one another: on Android the secret is typed.
            let letters = Array("abcdefghjkmnpqrstuvwxyz23456789")
            var random = SystemRandomNumberGenerator()
            func text(_ n: Int) -> String { String((0..<n).map { _ in letters.randomElement(using: &random)! }) }
            let made = VPNDevice(id: UUID(), name: name, number: number, secret: text(24), token: text(24))
            try save(devices + [made])
            return made
        }
    }

    public func remove(_ id: UUID) throws {
        try change { try save(devices.filter { $0.id != id }) }
        onRemoved?(id)
    }

    private func save(_ list: [VPNDevice]) throws {
        let new = url.appendingPathExtension("new")
        try? FileManager.default.removeItem(at: new)
        guard FileManager.default.createFile(atPath: new.path, contents: try JSONEncoder().encode(list), attributes: [.posixPermissions: 0o600]), rename(new.path, url.path) == 0 else {
            throw EngineError("Cannot write \(url.path)")
        }
        devices = list
    }

    func device(token: String) -> VPNDevice? { all.first { $0.token == token } }
    func device(identifier: Data) -> VPNDevice? { all.first { Data($0.identifier.utf8) == identifier } }
}
