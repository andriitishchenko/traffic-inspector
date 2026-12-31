import Foundation
import InspectorCore
import InspectorEngine

public struct ToolResult: Sendable {
    public var text: String
    public var isError: Bool
    public init(text: String, isError: Bool = false) { self.text = text; self.isError = isError }
}

/// Runs the tools on a host. One for all ways in: MCP, the command line, the app's socket.
@MainActor
public final class AgentTools {
    public struct Call: Sendable, Identifiable {
        public let id = UUID()
        public var at = Date()
        public var client: String
        public var tool: String
        public var arguments: String
        public var error: String?
    }
    unowned let host: AgentHost
    private let policy: () -> AgentPolicy
    /// After every call, for the list the user sees.
    public var onCall: ((Call) -> Void)?
    /// A call was refused because the user has not allowed it.
    public var onRefused: ((_ client: String) -> Void)?
    /// Files that calls under way have names for, but that may not exist yet.
    var writing: Set<String> = []
    private var opened: [(url: URL, stamp: [String], store: SessionStore, exchanges: [Exchange])] = []

    public init(host: AgentHost, policy: @escaping () -> AgentPolicy) { self.host = host; self.policy = policy }

    public func call(_ name: String, _ arguments: JSONValue, client: String) async -> ToolResult {
        guard let tool = AgentTool.named(name) else { return ToolResult(text: "No tool “\(name)”. There are: \(AgentTool.all.map(\.name).joined(separator: ", "))", isError: true) }
        var log = Call(client: client, tool: name, arguments: Render.cut(arguments.text(), 500).text)
        defer { onCall?(log) }
        do {
            // The manual tells nothing about the user.
            if name != "guide" { try permit(tool, arguments, client) }
            guard arguments.object != nil else { throw AgentError("\(name): the arguments are not a JSON object") }
            let unknown = Set((arguments.object ?? [:]).keys).subtracting(tool.properties.map(\.0))
            if !unknown.isEmpty { throw AgentError("\(name) has no \(unknown.sorted().joined(separator: ", ")). It takes: \(tool.properties.map(\.0).joined(separator: ", "))") }
            for (key, schema) in tool.properties { if let v = arguments[key] { try Self.check(v, schema, "\(name): \(key)") } }
            for key in tool.required where arguments[key] == nil { throw AgentError("\(name) needs “\(key)”") }
            let answer = try await run(name, arguments)
            return ToolResult(text: answer.string ?? answer.text())
        } catch {
            log.error = error.localizedDescription
            return ToolResult(text: error.localizedDescription, isError: true)
        }
    }

    private func permit(_ tool: AgentTool, _ arguments: JSONValue, _ client: String) throws {
        let access = policy().access
        // Looking at the list is all some calls of these two do.
        let looks = tool.effect == .reads || ["profiles", "sessions"].contains(tool.name) && arguments["action"]?.string == "list"
        guard access != .full, access == .off || !looks else { return }
        onRefused?(client)
        throw AgentError(access == .off
            ? "The user has not allowed agents to use Traffic Inspector. Ask them to open its page “AI agents” and choose what is allowed."
            : "The user lets agents only look, not change anything. Ask them to choose “\(AgentAccess.full.label)” on the page “AI agents” if \(tool.name) is needed.")
    }

    func engine() throws -> Engine {
        guard let e = host.engine else { throw AgentError("The engine could not start; see the app's window") }
        return e
    }

    private func run(_ name: String, _ a: JSONValue) async throws -> JSONValue {
        switch name {
        case "guide": return .string(AgentGuide.text)
        case "status": return try await status()
        case "capture": return try await capture(a)
        case "list_apps": return await listApps(a["search"]?.string ?? "")
        case "choose_apps": return try await chooseApps(a)
        case "relaunch_app":
            try await host.relaunchApp(a["bundle_id"]?.string ?? "")
            return "Relaunched"
        case "setup": return try await setup(a["step"]?.string ?? "")
        case "device_setup": return try await deviceSetup(a["device"]?.string ?? "", name: a["name"]?.string)
        case "list_traffic": return try await listTraffic(a)
        case "summarize_traffic": return try await summarize(a)
        case "get_exchange":
            let (e, store) = try find(a["id"], a), limit = try Self.limit(a["max_chars"], 6000, 100_000)
            return await Task.detached { Render.exchange(e, store, limit: limit) }.value
        case "get_body": return try await getBody(a)
        case "compare_exchanges": return try await compare(a)
        case "wait_for_traffic": return try await waitForTraffic(a)
        case "annotate_traffic":
            let ids = try find(all: a["ids"], .null).map(\.id)
            let comment = a["comment"]?.string, flagged = a["flagged"]?.bool
            try host.annotateLive(ids) { e in
                if let comment { e.comment = comment.isEmpty ? nil : comment }
                if let flagged { e.flagged = flagged }
            }
            return .string("\(ids.count) annotated")
        case "delete_traffic": return try await deleteTraffic(a)
        case "send_request": return try await sendRequest(a)
        case "export_traffic": return try await export(a)
        case "set_interventions":
            guard let on = a["on"]?.bool else { throw AgentError("on is true or false") }
            host.interventions = on
            return .string(on ? "On: rules, breakpoints and the bad network now act on traffic." : "Off: nothing is changed. Held messages went on.")
        case "list_rules": return rules()
        case "save_rule": return try await saveRule(a)
        case "save_breakpoint": return try await saveBreakpoint(a)
        case "delete_rule":
            guard let id = a["id"]?.string.flatMap(UUID.init) else { throw AgentError("id is the full ID from list_rules") }
            let before = host.profile.rules.count + host.profile.breakpoints.count
            host.profile.rules.removeAll { $0.id == id }
            host.profile.breakpoints.removeAll { $0.id == id }
            guard host.profile.rules.count + host.profile.breakpoints.count < before else { throw AgentError("There is no rule or breakpoint with this ID; see list_rules") }
            try await host.settle()
            return "Deleted"
        case "list_held": return try await listHeld(a)
        case "resolve_held": return try resolveHeld(a)
        case "set_network": return try await setNetwork(a)
        case "get_settings":
            host.rememberView()
            return try SettingsCoding.encode(host.profile)
        case "update_settings":
            host.rememberView()
            host.profile = try SettingsCoding.apply(a["settings"] ?? .null, to: host.profile)
            host.applyView()
            try await host.settle()
            return try SettingsCoding.encode(host.profile)
        case "profiles": return try await profiles(a)
        case "sessions": return try await sessions(a)
        case "pinning": return try await pinning(a)
        case "forget_refusals":
            try engine().pinning.clear()
            return "Every host is tried again from the next connection on"
        case "show_user":
            if let q = a["filter"]?.string { _ = try FilterCoding.decode(.string(q)) }
            try host.show(page: a["page"]?.string, exchange: try a["exchange_id"].map { try find($0, .null).0.id }, query: a["filter"]?.string)
            return "Shown"
        case "list_modules": return listModules()
        case "start_module": return try await startModule(a)
        case "stop_module":
            let m = try module(a)
            m.stop()
            return .string("Stopped; \(m.log.records.count) records are kept")
        case "list_records": return try await listRecords(a)
        case "get_record": return try getRecord(a)
        case "send_to_module": return try await sendToModule(a)
        case "import_records": return try await importRecords(a)
        case "export_records": return try await exportRecords(a)
        case "clear_records":
            try module(a).log.clear()
            return "Cleared"
        default: throw AgentError("No tool “\(name)”")
        }
    }

    // MARK: Arguments

    /// A value of another type would be taken for one that was not given.
    private static func check(_ v: JSONValue, _ schema: JSONValue, _ what: String) throws {
        // A body may be given as the JSON it is.
        guard let type = schema["type"]?.string, !what.hasSuffix(": body") else { return }
        let fits: Bool
        switch type {
        case "boolean": fits = v.bool != nil
        case "integer": fits = v.int != nil
        case "number": if case .double = v { fits = true } else { fits = v.int != nil }
        case "array": fits = v.array != nil
        case "object": fits = v.object != nil
        default: fits = v.string != nil
        }
        guard fits else { throw AgentError("\(what) must be of the type \(type), not \(v.text().prefix(60))") }
        // In lists too: ports given as texts would be left out, and none means all of them.
        if let item = schema["items"], item["type"] != "object" { for x in v.array ?? [] { try check(x, item, what + " (each)") } }
        if let allowed = schema["enum"]?.array, !allowed.contains(v) { throw AgentError("\(what) is one of \(allowed.compactMap(\.string).joined(separator: ", "))") }
    }

    static func limit(_ v: JSONValue?, _ standard: Int, _ most: Int) throws -> Int {
        guard let v else { return standard }
        guard let n = v.int, n > 0 else { throw AgentError("Limits are numbers above 0") }
        return min(n, most)
    }

    /// The current session, or an opened one.
    func session(_ a: JSONValue) throws -> (SessionStore, [Exchange]) {
        guard let name = a["session"]?.string, !name.isEmpty else {
            guard let store = host.liveStore else { throw AgentError("No session is open") }
            return (store, host.liveExchanges())
        }
        let url = try sessionURL(name)
        if isCurrent(url), let store = host.liveStore { return (store, host.liveExchanges()) }
        // The user may have flagged or deleted something in its window since.
        let stamp = Self.stamp(url)
        if let hit = opened.first(where: { $0.url == url }) { if hit.stamp == stamp { return (hit.store, hit.exchanges) }; forget(url) }
        guard !SessionArchive.isEncrypted(url) else { throw AgentError("This session has a password. Ask the user to open it in the app (Sessions → Open…); a readable copy then shows in the list.") }
        // Opening for writing would make tables in whatever file this is: first see that it is a session.
        let store = try SessionStore(url: url, readOnly: true)
        let all = try store.exchanges()
        opened.append((url, stamp, store, all))
        if opened.count > 3 { opened.removeFirst() }
        return (store, all)
    }

    /// Tells whether a session's file was written to. The one beside it that opening it for reading leaves behind is empty.
    private static func stamp(_ url: URL) -> [String] {
        ["", "-wal"].compactMap { suffix in
            guard let a = try? FileManager.default.attributesOfItem(atPath: url.path + suffix), let size = a[.size] as? Int, size > 0 else { return nil }
            return "\(size) \((a[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0)"
        }
    }

    func sessionURL(_ name: String) throws -> URL {
        if name.contains("/") {
            let url = URL(fileURLWithPath: (name as NSString).expandingTildeInPath)
            guard url.pathExtension == SessionStore.fileExtension, FileManager.default.fileExists(atPath: url.path) else { throw AgentError("There is no session file \(url.path)") }
            return url
        }
        guard let url = SessionLibrary.list().first(where: { $0.lastPathComponent == name || $0.deletingPathExtension().lastPathComponent == name }) else {
            throw AgentError("No session “\(name)”; see sessions with action list")
        }
        return url
    }
    /// The same file, also when one path goes through a link.
    func isCurrent(_ url: URL) -> Bool { host.liveStore?.url.resolvingSymlinksInPath().path == url.resolvingSymlinksInPath().path }
    func forget(_ url: URL) { opened.removeAll { $0.url == url } }

    func find(_ id: JSONValue?, _ a: JSONValue) throws -> (Exchange, SessionStore) {
        guard let text = id?.string?.uppercased(), text.count >= 8 else { throw AgentError("An ID has at least 8 characters, as list_traffic shows it") }
        let (store, all) = try session(a)
        let hits = all.filter { $0.id.uuidString.hasPrefix(text) }
        guard let e = hits.first else { throw AgentError("There is no exchange \(text) in \(a["session"]?.string.map { "the session \($0)" } ?? "the current session")") }
        guard hits.count == 1 else { throw AgentError("Several exchanges begin with \(text): give more of the ID") }
        return (e, store)
    }

    /// Many at once, with one pass over the session.
    func find(all ids: JSONValue?, _ a: JSONValue) throws -> [Exchange] {
        guard let list = ids?.array else { throw AgentError("ids is a list of IDs") }
        let byStart = Dictionary(grouping: try session(a).1) { String($0.id.uuidString.prefix(8)) }
        return try list.map { id in
            guard let text = id.string?.uppercased(), text.count >= 8 else { throw AgentError("An ID has at least 8 characters, as list_traffic shows it") }
            let hits = (byStart[String(text.prefix(8))] ?? []).filter { $0.id.uuidString.hasPrefix(text) }
            guard hits.count == 1 else { throw AgentError(hits.isEmpty ? "There is no exchange \(text)" : "Several exchanges begin with \(text): give more of the ID") }
            return hits[0]
        }
    }

    static func body(_ a: JSONValue) throws -> Data? {
        if let encoded = a["body_base64"]?.string {
            guard let d = Data(base64Encoded: encoded) else { throw AgentError("body_base64 is not base64") }
            return d
        }
        return a["body"].map { Data(($0.string ?? $0.text()).utf8) }
    }

    /// The changes send_request and resolve_held share.
    static func edit(_ headers: inout [Header], _ body: inout Data, _ a: JSONValue) throws {
        if let new = try Self.body(a) { if a["body_base64"] == nil { TextDecoding.replace(&body, &headers, with: new) } else { body = new } }
        for (path, v) in (a["set_json"]?.object ?? [:]).sorted(by: { $0.key < $1.key }) {
            guard let next = JSONPath.set(TextDecoding.utf8(body, headers), path: path, to: v.text()) else { throw AgentError("The body has no JSON field “\(path)”") }
            TextDecoding.replace(&body, &headers, with: next)
        }
        for name in a["remove_headers"]?.array ?? [] { headers.remove(name.string ?? "") }
        for (name, v) in (a["set_headers"]?.object ?? [:]).sorted(by: { $0.key < $1.key }) { headers.set(name, v.string ?? v.text()) }
    }

    /// Anything else would write into the first line of the request, or leave it broken.
    nonisolated static func method(_ text: String) throws -> String {
        guard text.wholeMatch(of: /[A-Za-z0-9!#$%&'*+.^_`|~-]+/) != nil else { throw AgentError("Not a method: \(text)") }
        return text.uppercased()
    }

    static func setURL(_ text: String, _ r: inout EditableRequest) throws {
        guard let u = URLComponents(string: text), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme), let shown = u.host.map(EditableRequest.asciiHost), !shown.isEmpty else {
            throw AgentError("Not a full http or https URL: \(text)")
        }
        // An IPv6 address has brackets in a URL and in the Host header only.
        let host = shown.trimmingCharacters(in: CharacterSet(charactersIn: "[]")), port = u.port ?? (scheme == "https" ? 443 : 80)
        if (host, port, scheme) != (r.host, r.port, r.scheme) { r.headers.set("Host", u.port.map { "\(shown):\($0)" } ?? shown) }
        (r.scheme, r.host, r.port) = (scheme, host, port)
        r.target = (u.percentEncodedPath.isEmpty ? "/" : u.percentEncodedPath) + (u.percentEncodedQuery.map { "?" + $0 } ?? "")
    }
}
