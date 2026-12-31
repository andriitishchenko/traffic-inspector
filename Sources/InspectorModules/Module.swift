import Foundation
import InspectorCore
import Observation

/// One thing a module saw: a line from a port, a network, a packet.
public struct ModuleRecord: Codable, Hashable, Identifiable, Sendable {
    public enum Direction: String, Codable, Sendable { case incoming = "in", outgoing = "out", none }
    public var id = 0
    public var at = Date()
    public var direction = Direction.none
    public var kind: String
    /// Where it came from: a port, an address.
    public var source: String
    public var title: String
    public var data = Data()
    public var fields: [Header] = []
    /// What is seen again and again (a network, a device) is one record that is kept up to date.
    public var key: String?

    public init(kind: String, source: String, title: String, at: Date = Date(), direction: Direction = .none, data: Data = Data(), fields: [Header] = [], key: String? = nil) {
        (self.kind, self.source, self.title, self.at, self.direction, self.data, self.fields, self.key) = (kind, source, title, at, direction, data, fields, key)
    }
    /// The title of bytes that are no text.
    public static func hex(_ d: Data) -> String { d.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ") }
}

/// The records of a module, oldest first. In memory; what is to stay is exported.
@MainActor @Observable
public final class RecordLog {
    public private(set) var records: [ModuleRecord] = []
    /// Older ones that had to go.
    public private(set) var dropped = 0
    /// Grows with every change.
    @ObservationIgnored public private(set) var version = 0
    @ObservationIgnored private var last = 0
    @ObservationIgnored private var keys: [String: Int] = [:]
    @ObservationIgnored let capacity: Int
    public init(capacity: Int = 50_000) { self.capacity = capacity }

    public func add(_ new: [ModuleRecord]) {
        version += 1
        for var r in new {
            if let key = r.key, let id = keys[key], let i = index(id) { r.id = id; records[i] = r; continue }
            last += 1
            r.id = last
            if let key = r.key { keys[key] = last }
            records.append(r)
        }
        // A tenth at a time, so that a full log does not move for every line.
        guard records.count > capacity else { return }
        let n = records.count - capacity + capacity / 10
        records.prefix(n).compactMap(\.key).forEach { keys[$0] = nil }
        records.removeFirst(n)
        dropped += n
    }
    public func clear() { version += 1; records = []; keys = [:]; dropped = 0 }

    /// IDs only grow.
    private func index(_ id: Int) -> Int? {
        var low = 0, high = records.count
        while low < high { let m = (low + high) / 2; if records[m].id < id { low = m + 1 } else { high = m } }
        return low < records.count && records[low].id == id ? low : nil
    }

    /// One JSON object per line.
    public func export(_ filter: RecordFilter = RecordFilter("")) throws -> Data { try Self.encode(records.filter(filter.matches)) }
    public nonisolated static func encode(_ records: [ModuleRecord]) throws -> Data {
        let e = JSONEncoder()
        // A device sends many lines a second.
        e.dateEncodingStrategy = .custom { d, to in
            var c = to.singleValueContainer()
            try c.encode(d.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
        }
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var out = Data()
        for r in records { out += try e.encode(r) + Data([0x0A]) }
        return out
    }
}

/// `kind:beacon signal:>-60 -source:aa:bb "two words"`: every condition must match. Names are `kind`, `source`, `title`, `direction`, `size` and the record's own fields.
public struct RecordFilter: Sendable {
    private struct Term { var name: String?, value: String, negated: Bool }
    private var terms: [Term] = []
    public var isEmpty: Bool { terms.isEmpty }

    public init(_ text: String) {
        for var t in FilterQuery.tokens(text) {
            let negated = t.count > 1 && t.hasPrefix("-")
            if negated { t.removeFirst() }
            if let colon = t.firstIndex(of: ":"), colon != t.startIndex, t[..<colon].allSatisfy({ $0.isLetter || $0 == "_" }) {
                terms.append(Term(name: t[..<colon].lowercased(), value: String(t[t.index(after: colon)...]).lowercased(), negated: negated))
            } else { terms.append(Term(name: nil, value: t.lowercased(), negated: negated)) }
        }
    }

    public func matches(_ r: ModuleRecord) -> Bool { terms.allSatisfy { Self.matches($0, r) != $0.negated } }

    private static func matches(_ t: Term, _ r: ModuleRecord) -> Bool {
        guard let name = t.name else {
            return says(t.value, r)
        }
        let values: [String]
        switch name {
        case "kind": values = [r.kind]
        case "source": values = [r.source]
        case "title": values = [r.title]
        case "direction": values = [r.direction.rawValue]
        case "size": values = [String(r.data.count)]
        default:
            values = r.fields.all(name)
            // Devices write `wifi: connected`: without such a field it is text to look for.
            if values.isEmpty { return says(name + ":" + t.value, r) }
        }
        if t.value.isEmpty || t.value == "*" { return values.contains { !$0.isEmpty } }
        if let sign = t.value.first, sign == ">" || sign == "<", let limit = Double(t.value.dropFirst()) {
            return values.contains { v in Double(v).map { sign == ">" ? $0 > limit : $0 < limit } ?? false }
        }
        return values.contains { $0.lowercased().contains(t.value) }
    }
    private static func says(_ text: String, _ r: ModuleRecord) -> Bool {
        ([r.kind, r.source, r.title] + r.fields.map(\.value)).contains { $0.lowercased().contains(text) }
            || !r.data.isEmpty && String(decoding: r.data, as: UTF8.self).lowercased().contains(text)
    }
}

public struct ModuleInfo: Sendable, Identifiable {
    public var id: String
    public var name: String
    public var icon: String
    public var about: String
    /// For agents: how it is used.
    public var guide: String
    /// Extensions of files it can read.
    public var imports: [String] = []
    public var canSend = false
}

/// A setting that is chosen before the start.
public struct ModuleOption: Sendable, Identifiable {
    public var id: String
    public var label: String
    public var choices: [String]
    public var standard: String
}

public struct ModuleError: LocalizedError {
    public var errorDescription: String?
    public init(_ message: String) { errorDescription = message }
}

/// A source of records beside the web traffic. It does nothing until it is started.
@MainActor
public protocol InspectorModule: AnyObject, Observable, Sendable {
    var info: ModuleInfo { get }
    var log: RecordLog { get }
    var isRunning: Bool { get }
    /// What it does now, or why it ended.
    var status: String { get }
    /// Asked anew each time: ports come and go.
    var options: [ModuleOption] { get }
    /// What it was started with, by whomever.
    var started: [String: String] { get }
    func start(_ options: [String: String]) async throws
    func stop()
    func send(_ data: Data) async throws
    /// The records in a file, read beside the main thread.
    nonisolated func read(_ file: Data) throws -> [ModuleRecord]
}

extension InspectorModule {
    public var started: [String: String] { [:] }
    public func send(_ data: Data) async throws { throw ModuleError("\(info.name) cannot send") }
    public nonisolated func read(_ file: Data) throws -> [ModuleRecord] { throw ModuleError("This module reads no files") }

    /// The number of records read.
    public func importFile(_ url: URL) async throws -> Int {
        let url = url.resolvingSymlinksInPath(), found = try await Task.detached { [self] in
            let about = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            // A pipe or a device would be read without end.
            guard about.isRegularFile == true else { throw ModuleError("Not a file") }
            guard let size = about.fileSize, size <= 512 << 20 else { throw ModuleError("The file is larger than 512 MB") }
            return try read(Data(contentsOf: url, options: .mappedIfSafe))
        }.value
        log.add(found)
        return found.count
    }

    /// The options with their defaults filled in; what is not on offer is refused.
    func checked(_ given: [String: String]) throws -> [String: String] {
        let all = options
        if let bad = given.keys.first(where: { k in !all.contains { $0.id == k } }) { throw ModuleError("\(info.name) has no option “\(bad)”. There are: \(all.map(\.id).joined(separator: ", "))") }
        var out: [String: String] = [:]
        for o in all {
            let v = given[o.id] ?? o.standard
            guard o.choices.contains(v) else { throw ModuleError(o.choices.isEmpty ? "\(o.label): nothing to choose from" : "\(o.id) is one of \(o.choices.joined(separator: ", "))") }
            out[o.id] = v
        }
        return out
    }
}

@MainActor
public final class ModuleRegistry {
    public let all: [any InspectorModule]
    public init(_ modules: [any InspectorModule]? = nil) { all = modules ?? [SerialModule(), WiFiModule(), BluetoothModule()] }
    public func named(_ id: String) -> (any InspectorModule)? { all.first { $0.info.id == id } }
}
