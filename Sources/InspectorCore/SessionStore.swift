import Foundation
import SQLite3

public struct StoreError: LocalizedError {
    public var errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

/// One connection to the file. Every call runs on its queue.
private final class Connection: @unchecked Sendable {
    enum Value { case text(String), blob(Data), int(Int), real(Double) }

    private let queue: DispatchQueue
    private var db: OpaquePointer?
    private var statements: [String: OpaquePointer] = [:]
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    init(_ name: String) { queue = DispatchQueue(label: "inspector.session-store.\(name)") }
    deinit { closeLocked() }

    func open(_ url: URL, _ flags: Int32) throws { try queue.sync { try openLocked(url, flags) } }
    private func openLocked(_ url: URL, _ flags: Int32) throws {
        closeLocked()
        guard sqlite3_open_v2(url.path, &db, flags | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK else {
            let error = StoreError("Cannot open \(url.lastPathComponent): \(message)")
            closeLocked()
            throw error
        }
        sqlite3_busy_timeout(db, 3000)
    }
    func close() { queue.sync { closeLocked() } }
    private func closeLocked() {
        statements.values.forEach { sqlite3_finalize($0) }
        statements.removeAll()
        sqlite3_close_v2(db)
        db = nil
    }

    private var message: String { db.map { String(cString: sqlite3_errmsg($0)) } ?? "Session is closed" }

    func exec(_ sql: String) throws { try queue.sync { try execLocked(sql) } }
    fileprivate func execLocked(_ sql: String) throws {
        guard db != nil, sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw StoreError(message) }
    }
    func run(_ sql: String, _ values: [Value]) throws { try queue.sync { try runLocked(sql, values) } }

    /// Nothing else comes in between what `work` does with the connection it gets.
    func alone(_ work: (Held) throws -> Void) throws { try queue.sync { try work(Held(connection: self)) } }

    func transaction(_ work: (Held) throws -> Void) throws {
        try queue.sync {
            try execLocked("BEGIN")
            do {
                try work(Held(connection: self))
                try execLocked("COMMIT")
            } catch {
                // Left open, it would take in everything recorded later and lose it at the end.
                try? execLocked("ROLLBACK")
                throw error
            }
        }
    }
    struct Held {
        fileprivate let connection: Connection
        func open(_ url: URL, _ flags: Int32) throws { try connection.openLocked(url, flags) }
        func close() { connection.closeLocked() }
        func exec(_ sql: String) throws { try connection.execLocked(sql) }
        func run(_ sql: String, _ values: [Value]) throws { try connection.runLocked(sql, values) }
        func query<T>(_ sql: String, _ values: [Value] = [], _ row: (OpaquePointer) throws -> T) throws -> [T] { try connection.queryLocked(sql, values, row) }
        var lastRow: Int { Int(sqlite3_last_insert_rowid(connection.db)) }
    }

    private func runLocked(_ sql: String, _ values: [Value]) throws {
        let s = try prepare(sql, values)
        defer { sqlite3_reset(s); sqlite3_clear_bindings(s) }
        guard sqlite3_step(s) == SQLITE_DONE else { throw StoreError(message) }
    }
    func query<T>(_ sql: String, _ values: [Value] = [], _ row: (OpaquePointer) throws -> T) throws -> [T] {
        try queue.sync { try queryLocked(sql, values, row) }
    }
    private func queryLocked<T>(_ sql: String, _ values: [Value], _ row: (OpaquePointer) throws -> T) throws -> [T] {
        let s = try prepare(sql, values)
        defer { sqlite3_reset(s); sqlite3_clear_bindings(s) }
        var out: [T] = []
        while true {
            switch sqlite3_step(s) {
            case SQLITE_ROW: out.append(try row(s))
            case SQLITE_DONE: return out
            default: throw StoreError(message)
            }
        }
    }
    private func prepare(_ sql: String, _ values: [Value]) throws -> OpaquePointer {
        guard db != nil else { throw StoreError(message) }
        var statement = statements[sql]
        if statement == nil {
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else { throw StoreError(message) }
            statements[sql] = statement
        }
        for (i, v) in values.enumerated() {
            let n = Int32(i + 1)
            switch v {
            case .text(let t): sqlite3_bind_text(statement, n, t, -1, Self.transient)
            case .blob(let d): _ = d.withUnsafeBytes { sqlite3_bind_blob64(statement, n, $0.baseAddress, UInt64(d.count), Self.transient) }
            case .int(let v): sqlite3_bind_int64(statement, n, Int64(v))
            case .real(let v): sqlite3_bind_double(statement, n, v)
            }
        }
        return statement!
    }
    static func blob(_ s: OpaquePointer, _ column: Int32) -> Data {
        guard let p = sqlite3_column_blob(s, column) else { return Data() }
        return Data(bytes: p, count: Int(sqlite3_column_bytes(s, column)))
    }
    static func id(_ s: OpaquePointer) -> UUID? { sqlite3_column_text(s, 0).flatMap { UUID(uuidString: String(cString: $0)) } }
}

private extension Result { var success: Success? { try? get() } }

/// One session: a SQLite file with the exchanges, their bodies, a full-text index and a copy of the profile it was
/// recorded with. Thread-safe. One connection writes and another reads, so that a window never waits for the recording.
///
/// The index takes many times longer than everything else, so it is made afterwards, on a queue of its own. Exchanges that are not in it
/// yet are in `unindexed`; whoever searches looks through those directly.
public final class SessionStore: @unchecked Sendable {
    public let url: URL
    private let isReadOnly: Bool
    private let writer = Connection("write"), reader = Connection("read")

    private let lock = NSLock()
    /// Not in the index yet, and those of them still to be tried, the newest last.
    private var missing: Set<UUID> = [], toIndex: [UUID] = []
    private var isIndexing = false, isClosed = false
    /// Copies and exports under way.
    private var users = 0, isDeleting = false
    private let indexer = DispatchQueue(label: "inspector.session-store.index", qos: .utility)
    private var claimed: SessionClaim?

    public static let fileExtension = "tisession"

    /// `indexes`: whether to go on with an index that was left unfinished.
    public init(url: URL, readOnly: Bool = false, indexes: Bool = true) throws {
        self.url = url
        isReadOnly = readOnly
        if !readOnly { try writer.alone(prepareFile) }
        try reader.open(url, SQLITE_OPEN_READONLY)
        // Not one of ours: say so now rather than at the first query.
        _ = try reader.query("SELECT count(*) FROM exchanges") { _ in 0 }
        // Missing only in a file from before there were any, opened for reading: its index is whole.
        guard try !(reader.query("SELECT 1 FROM sqlite_master WHERE name='search_rows'") { _ in 0 }).isEmpty else { return }
        let left = try reader.query("SELECT id FROM exchanges WHERE id NOT IN (SELECT exchange FROM search_rows) ORDER BY started") { Connection.id($0) }.compactMap { $0 }
        lock.withLock { missing = Set(left) }
        if !readOnly, indexes { left.forEach(indexLater) }
    }

    /// Opens the file for writing, and makes it when there is none.
    private func prepareFile(_ writer: Connection.Held) throws {
        if !FileManager.default.fileExists(atPath: url.path) {
            // Made by us first, so that it is never readable by others, not even briefly.
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        try writer.open(url, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
        try writer.exec("""
        PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS exchanges(id TEXT PRIMARY KEY, started REAL NOT NULL, json BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS exchanges_started ON exchanges(started);
        CREATE TABLE IF NOT EXISTS bodies(exchange TEXT NOT NULL, side TEXT NOT NULL, edited INTEGER NOT NULL, data BLOB NOT NULL,
            PRIMARY KEY(exchange, side, edited));
        CREATE TABLE IF NOT EXISTS frames(exchange TEXT NOT NULL, idx INTEGER NOT NULL, json BLOB NOT NULL, PRIMARY KEY(exchange, idx));
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
        CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(exchange UNINDEXED, content, tokenize='trigram');
        """)
        // Which row of `search` is whose: the table itself can only be searched by its words, and would be read whole for each exchange.
        if (try writer.query("SELECT 1 FROM sqlite_master WHERE name='search_rows'") { _ in 0 }).isEmpty {
            try writer.exec("""
            BEGIN;
            CREATE TABLE search_rows(exchange TEXT PRIMARY KEY, row INTEGER NOT NULL);
            INSERT OR REPLACE INTO search_rows SELECT exchange, rowid FROM search;
            COMMIT;
            """)
        }
    }

    deinit { close() }

    public static func new(profile: Profile) throws -> SessionStore {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH.mm.ss"
        let base = f.string(from: Date())
        var url = InspectorPaths.sessions.appendingPathComponent("\(base).\(fileExtension)"), n = 2
        while FileManager.default.fileExists(atPath: url.path) {
            url = InspectorPaths.sessions.appendingPathComponent("\(base) \(n).\(fileExtension)"); n += 1
        }
        let store = try SessionStore(url: url)
        store.claim()
        try store.setProfile(profile)
        return store
    }

    /// Says that traffic is recorded into this file, to every copy of the program, until it is closed: none of them deletes it then.
    public func claim() { lock.withLock { if claimed == nil { claimed = SessionClaim(url) } } }

    /// An index that is not finished goes on when the file is opened again.
    public func close() {
        if lock.withLock({ isClosed = true; toIndex = []; return users == 0 }) { closeFile() }
    }
    private func closeFile() {
        // The last to close brings everything into the one file, which a connection for reading cannot.
        reader.close()
        writer.close()
        lock.withLock { claimed = nil }
    }

    /// A close during `work` waits for its end: all bodies would be missing from then on, without an error.
    func keepOpen<T>(_ work: () throws -> T) throws -> T {
        try lock.withLock {
            if isClosed { throw StoreError("Session is closed") }
            if isDeleting { throw StoreError("Something is just being deleted from the session. Try again.") }
            users += 1
        }
        defer { if lock.withLock({ users -= 1; return isClosed && users == 0 }) { closeFile() } }
        return try work()
    }

    /// Not while the session is being saved or exported: the bodies would be missing there, without an error.
    private func deleting(_ work: () throws -> Void) throws {
        try lock.withLock {
            if users > 0 { throw StoreError("The session is being saved or exported. Delete when that is done.") }
            isDeleting = true
        }
        defer { lock.withLock { isDeleting = false } }
        try work()
    }

    // MARK: Writing

    private static let saving = "INSERT INTO exchanges(id, started, json) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET json=excluded.json"
    private static func values(_ e: Exchange) throws -> [Connection.Value] {
        [.text(e.id.uuidString), .real(e.startedAt.timeIntervalSince1970), .blob(try JSONEncoder().encode(e))]
    }

    public func save(_ exchange: Exchange) throws { try writer.run(Self.saving, Self.values(exchange)) }

    /// A body as it is stored. `edited`: as a rule or the user changed it; the original is kept beside it.
    struct Body { var side: Side, data: Data, edited = false }

    /// A finished exchange with its bodies, all or nothing. It is searchable at once and gets into the index later.
    func record(_ e: Exchange, _ bodies: [Body]) throws {
        try write(e, bodies)
        indexLater(e.id)
    }
    private func write(_ e: Exchange, _ bodies: [Body]) throws {
        let values = try Self.values(e)
        try writer.transaction { t in
            for b in bodies where b.edited || !b.data.isEmpty {
                try t.run("INSERT OR REPLACE INTO bodies(exchange, side, edited, data) VALUES(?,?,?,?)",
                          [.text(e.id.uuidString), .text(b.side.rawValue), .int(b.edited ? 1 : 0), .blob(b.data)])
            }
            try t.run(Self.saving, values)
        }
    }

    public func saveFrame(_ frame: Frame, of id: UUID) throws {
        try writer.run("INSERT OR REPLACE INTO frames(exchange, idx, json) VALUES(?,?,?)",
                       [.text(id.uuidString), .int(frame.id), .blob(try JSONEncoder().encode(frame))])
    }

    // MARK: Index

    /// Exchanges the index does not know yet.
    public var unindexed: Set<UUID> { lock.withLock { missing } }

    private func indexLater(_ id: UUID) {
        let starts = lock.withLock { () -> Bool in
            missing.insert(id)
            guard !isClosed else { return false }
            toIndex.append(id)
            defer { isIndexing = true }
            return !isIndexing
        }
        if starts { indexer.async { [weak self] in self?.indexNext() } }
    }
    /// One at a time, so that the store can go away in between.
    private func indexNext() {
        guard let id = lock.withLock({ () -> UUID? in
            if toIndex.isEmpty { isIndexing = false }
            return toIndex.popLast()
        }) else { return }
        autoreleasepool {
            // One that fails stays among the missing, where a search still finds it.
            guard let found = Result(catching: { try exchange(id) }).success else { return }
            guard let e = found else { return lock.withLock { _ = missing.remove(id) } }
            let text = AnalyzerRegistry.searchText(e, body(e, .request), body(e, .response))
            // Closed meanwhile, the bodies may have been out of reach.
            if !lock.withLock({ isClosed }) { try? index(id, text: text) }
        }
        indexer.async { [weak self] in self?.indexNext() }
    }
    /// Until everything recorded so far is in the index, or was tried.
    public func waitForIndex() { while lock.withLock({ isIndexing }) { indexer.sync {} } }

    /// Replaces what the full-text search knows about the exchange.
    func index(_ id: UUID, text: String) throws {
        try writer.transaction { t in
            try Self.unindex(id, t)
            // Deleted meanwhile: its text must not come back.
            guard try !t.query("SELECT 1 FROM exchanges WHERE id=?", [.text(id.uuidString)], { _ in 0 }).isEmpty else { return }
            try t.run("INSERT INTO search(exchange, content) VALUES(?,?)", [.text(id.uuidString), .text(text)])
            try t.run("INSERT INTO search_rows(exchange, row) VALUES(?,?)", [.text(id.uuidString), .int(t.lastRow)])
        }
        lock.withLock { _ = missing.remove(id) }
    }
    private static func unindex(_ id: UUID, _ t: Connection.Held) throws {
        try t.run("DELETE FROM search WHERE rowid=(SELECT row FROM search_rows WHERE exchange=?)", [.text(id.uuidString)])
        try t.run("DELETE FROM search_rows WHERE exchange=?", [.text(id.uuidString)])
    }

    private static let savingProfile = "INSERT OR REPLACE INTO meta(key, value) VALUES('profile',?)"
    public func setProfile(_ profile: Profile) throws {
        try writer.run(Self.savingProfile, [.blob(try ProfileStore.encode(profile))])
    }

    public func delete(_ ids: [UUID]) throws { try deleting { try deleteNow(ids) } }
    private func deleteNow(_ ids: [UUID]) throws {
        try writer.transaction { t in
            for id in ids {
                for (table, column) in [("exchanges", "id"), ("bodies", "exchange"), ("frames", "exchange")] {
                    try t.run("DELETE FROM \(table) WHERE \(column)=?", [.text(id.uuidString)])
                }
                try Self.unindex(id, t)
            }
        }
        lock.withLock { missing.subtract(ids) }
    }

    /// Starts the file anew: emptying a large one takes a minute, most of it for the index.
    public func deleteAll() throws { try deleting { try deleteAllNow() } }
    private func deleteAllNow() throws {
        guard !isReadOnly else { throw StoreError("The session is open for reading only") }
        let profile = profile()
        // What is recorded meanwhile waits, and goes into the new file.
        try writer.alone { w in
            reader.close()
            w.close()
            let removed = Result { try FileManager.default.removeItem(at: url) }
            if case .success = removed {
                SessionLibrary.deleteFiles(url)
                lock.withLock { missing = []; toIndex = [] }
            }
            try prepareFile(w)
            try reader.open(url, SQLITE_OPEN_READONLY)
            try removed.get()
            if let profile { try w.run(Self.savingProfile, [.blob(try ProfileStore.encode(profile))]) }
        }
    }

    // MARK: Reading

    public var isEmpty: Bool { get throws { try reader.query("SELECT 1 FROM exchanges LIMIT 1") { _ in 0 }.isEmpty } }

    public func exchanges() throws -> [Exchange] {
        let decoder = JSONDecoder()
        return try reader.query("SELECT json FROM exchanges ORDER BY started, rowid") { try? decoder.decode(Exchange.self, from: Connection.blob($0, 0)) }.compactMap { $0 }
    }
    private func exchange(_ id: UUID) throws -> Exchange? {
        try reader.query("SELECT json FROM exchanges WHERE id=?", [.text(id.uuidString)]) { try JSONDecoder().decode(Exchange.self, from: Connection.blob($0, 0)) }.first
    }

    /// The stored bytes, as they were on the wire; or, with `edited`, the changed body (never encoded), if there is one.
    public func rawBody(_ id: UUID, _ side: Side, edited: Bool = false) -> Data? {
        (try? reader.query("SELECT data FROM bodies WHERE exchange=? AND side=? AND edited=?",
                    [.text(id.uuidString), .text(side.rawValue), .int(edited ? 1 : 0)]) { Connection.blob($0, 0) })?.first
    }

    /// Content-decoded: what was passed on, or with `original` what the sender sent.
    public func body(_ e: Exchange, _ side: Side, original: Bool = false) -> Data {
        if !original, let edited = rawBody(e.id, side, edited: true) { return edited }
        return ContentCoding.decode(rawBody(e.id, side) ?? Data(), encoding: e.wireEncoding(side))
    }

    /// `after`: only those with a higher number.
    public func frames(_ id: UUID, after: Int = -1) -> [Frame] {
        let decoder = JSONDecoder()
        return ((try? reader.query("SELECT json FROM frames WHERE exchange=? AND idx>? ORDER BY idx", [.text(id.uuidString), .int(after)]) {
            try? decoder.decode(Frame.self, from: Connection.blob($0, 0))
        }) ?? []).compactMap { $0 }
    }

    public func profile() -> Profile? {
        (try? reader.query("SELECT value FROM meta WHERE key='profile'") { Connection.blob($0, 0) })?.first.flatMap { try? ProfileStore.decode($0) }
    }

    /// Exchanges whose headers, bodies or files contain `text`. The index needs three characters.
    public func search(_ text: String) throws -> Set<UUID> {
        guard text.count >= 3 else { return [] }
        let phrase = "\"" + text.replacingOccurrences(of: "\"", with: "\"\"", options: .literal) + "\""
        return Set(try reader.query("SELECT exchange FROM search WHERE search MATCH ?", [.text(phrase)]) { Connection.id($0) }.compactMap { $0 })
    }

    public func subject(_ e: Exchange) -> FilterSubject { FilterSubject(e) { [weak self] side in self?.body(e, side) ?? Data() } }

    /// A copy with only `exchanges`, for sharing part of a session. Its index is made when it is opened.
    public func copy(_ exchanges: [Exchange], to target: URL) throws { try keepOpen { try copyOpen(exchanges, to: target) } }
    private func copyOpen(_ exchanges: [Exchange], to target: URL) throws {
        try? FileManager.default.removeItem(at: target)
        let out = try SessionStore(url: target, indexes: false)
        defer { out.close() }
        if let profile = profile() { try out.setProfile(profile) }
        for e in exchanges {
            var bodies: [Body] = []
            for side in Side.allCases {
                for edited in [false, true] { if let data = rawBody(e.id, side, edited: edited) { bodies.append(Body(side: side, data: data, edited: edited)) } }
            }
            try out.write(e, bodies)
            for frame in frames(e.id) { try out.saveFrame(frame, of: e.id) }
        }
        // One file without companions, which only a single connection can make.
        out.reader.close()
        try out.writer.exec("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")
    }
}

/// A lock on a file beside the session: on the session itself it would get in the way of SQLite's own. It ends with the program, also in a crash.
private final class SessionClaim {
    private let file: Int32, path: String
    static func path(_ url: URL) -> String { url.resolvingSymlinksInPath().path + "-lock" }

    init?(_ url: URL) {
        path = Self.path(url)
        file = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard file >= 0 else { return nil }
        guard flock(file, LOCK_EX | LOCK_NB) == 0 else { Darwin.close(file); return nil }
    }
    deinit { unlink(path); Darwin.close(file) }

    static func isHeld(_ url: URL) -> Bool {
        let f = open(path(url), O_RDWR | O_CLOEXEC)
        guard f >= 0 else { return false }
        defer { Darwin.close(f) }
        return flock(f, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK
    }
}

public enum SessionLibrary {
    /// Whether some copy of the program records into it now.
    public static func isInUse(_ url: URL) -> Bool { SessionClaim.isHeld(url) }
    /// For sessions someone chose to delete.
    public static func remove(_ url: URL) throws {
        guard !isInUse(url) else { throw StoreError("“\(url.deletingPathExtension().lastPathComponent)” is being recorded into now, perhaps by another copy of Traffic Inspector") }
        delete(url)
    }
    public static func list() -> [URL] {
        ((try? FileManager.default.contentsOfDirectory(at: InspectorPaths.sessions, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == SessionStore.fileExtension }.sorted { $0.lastPathComponent > $1.lastPathComponent }
    }
    /// The one of `list` at a path noted earlier. The folder may be reached through a link, which `list` follows.
    public static func kept(_ path: String) -> URL? {
        let wanted = URL(fileURLWithPath: path).resolvingSymlinksInPath()
        return list().first { $0.resolvingSymlinksInPath() == wanted }
    }
    /// With what is still in SQLite's log beside it: nearly everything of a session that is open or was not closed.
    public static func size(_ url: URL) -> Int64 {
        ["", "-wal"].reduce(0) { $0 + (((try? FileManager.default.attributesOfItem(atPath: url.path + $1))?[.size] as? Int64) ?? 0) }
    }
    /// Moves a finished file to where the user wants it, in place of one that is there: also onto another disk, where files cannot simply be swapped.
    public static func move(_ file: URL, to target: URL) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: target.path) else { return try fm.moveItem(at: file, to: target) }
        let folder = try fm.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: target, create: true)
        defer { try? fm.removeItem(at: folder) }
        let near = folder.appendingPathComponent(target.lastPathComponent)
        try fm.moveItem(at: file, to: near)
        _ = try fm.replaceItemAt(target, withItemAt: near)
    }

    public static func delete(_ url: URL) { deleteFiles(url); try? FileManager.default.removeItem(atPath: url.path + "-lock") }
    fileprivate static func deleteFiles(_ url: URL) {
        for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) }
    }
    /// Deletes sessions older than `days`, except `current`. 0 keeps everything.
    @discardableResult
    public static func prune(days: Int, keeping current: URL?) -> Int {
        guard days > 0 else { return 0 }
        let limit = Date().addingTimeInterval(-Double(days) * 86400)
        let old = list().filter { url in
            url != current && !isInUse(url) && ((try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date) ?? Date()) < limit
        }
        old.forEach(delete)
        return old.count
    }
}

/// Applies a filter to a session's exchanges; plain words are also looked up in the full-text index.
/// Stops in the middle when its task is cancelled; the result is then of no use.
public enum TrafficSearch {
    public static func filter(_ list: [Exchange], _ node: FilterNode, _ store: SessionStore) -> [Exchange] {
        if node.conditions.isEmpty { return list }
        // Three letters are the least the index can find.
        let words = Set(node.conditions.filter { $0.field == .text && $0.op == .contains && $0.value.count > 2 }.map(\.value))
        // Asked for before the search: what gets into the index in between is then looked at twice, not missed.
        let unindexed = words.isEmpty ? [] : store.unindexed
        let found = Dictionary(uniqueKeysWithValues: words.map { ($0, (try? store.search($0)) ?? []) })
        return list.filter { e in
            if Task.isCancelled { return false }
            let subject = store.subject(e)
            if unindexed.contains(e.id) {
                subject.fullText = { [unowned subject] word in
                    AnalyzerRegistry.searchText(e, subject.body(.request), subject.body(.response)).range(of: word, options: .caseInsensitive) != nil
                }
            } else { subject.fullText = { found[$0]?.contains(e.id) ?? false } }
            return FilterEvaluator.matches(node, subject)
        }
    }
}
