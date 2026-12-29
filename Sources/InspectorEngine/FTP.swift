import Foundation
import InspectorCore

/// FTP sends each file and listing over a connection of its own, to a port the server names in the control connection: remembers which
/// belongs to which command.
final class FTPTransfers: Sendable {
    static let shared = FTPTransfers()
    private struct Transfer { var command: String?, control: UUID, host: String?, at = Date() }
    private let expected = Guarded<[String: Transfer]>([:])

    private static func key(_ address: String, _ port: Int) -> String { "\(address) \(port)" }

    /// A port was named; the command that uses it may come before or after the connection.
    func open(_ address: String, _ port: Int, host: String? = nil, control: UUID) {
        expected.withLock { all in
            all = all.filter { $0.value.at.timeIntervalSinceNow > -3600 }
            // The port before this one was given up without a command.
            all = all.filter { $0.value.control != control || $0.value.command != nil }
            all[Self.key(address, port)] = Transfer(command: nil, control: control, host: host)
        }
    }
    /// Whether a connection to there carries a file, which may look like anything. By the server's address, or the name the client used.
    func expects(_ host: String, address: String?, _ port: Int) -> Bool {
        expected.withLock { all in all.contains { k, t in k == Self.key(host, port) || address.map { k == Self.key($0, port) } == true || t.host == host && k.hasSuffix(" \(port)") } }
    }
    func command(_ line: String, control: UUID) {
        expected.withLock { all in
            for (k, t) in all where t.control == control && t.command == nil { all[k]?.command = line }
        }
    }
    /// A control connection is over. A port it never used may serve anything next.
    func close(_ control: UUID) { expected.withLock { all in all = all.filter { $0.value.control != control || $0.value.command != nil } } }
    func take(_ address: String, _ port: Int) -> String? { expected.withLock { $0.removeValue(forKey: Self.key(address, port))?.command } }
}

/// Reads along in a control connection.
struct FTPControl {
    private var rest: [Bool: String] = [:]
    static let transfers: Set<String> = ["RETR", "STOR", "STOU", "APPE", "LIST", "NLST", "MLSD"]

    mutating func feed(_ data: Data, fromClient: Bool, address: String?, host: String? = nil, control: UUID, transfers: FTPTransfers = .shared) {
        var text = (rest[fromClient] ?? "") + String(decoding: data, as: UTF8.self)
        while let newline = text.firstIndex(where: \.isNewline) {
            let line = String(text[..<newline])
            text = String(text[text.index(after: newline)...])
            if fromClient {
                if let verb = line.split(separator: " ").first?.uppercased(), Self.transfers.contains(verb) { transfers.command(line, control: control) }
            } else if let address, let port = Self.port(line) { transfers.open(address, port, host: host, control: control) }
        }
        rest[fromClient] = String(text.suffix(4096))
    }

    /// `227 Entering Passive Mode (10,0,0,1,200,13)` and `229 Entering Extended Passive Mode (|||51213|)`. The address in the first is often
    /// one behind a router; clients use the server's own.
    static func port(_ line: String) -> Int? {
        if line.hasPrefix("229"), let r = line.range(of: #"\|\d+\|(?=[^|]*$)"#, options: .regularExpression) { return Int(line[r].dropFirst().dropLast()) }
        guard line.hasPrefix("227"), let r = line.range(of: #"\d+(?:,\d+){5}"#, options: .regularExpression) else { return nil }
        let n = line[r].split(separator: ",").compactMap { Int($0) }
        return n.count == 6 && n[4] < 256 && n[5] < 256 ? n[4] << 8 | n[5] : nil
    }
}
