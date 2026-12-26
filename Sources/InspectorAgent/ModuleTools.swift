import Foundation
import InspectorCore
import InspectorModules

/// The tools for the modules beside the web traffic.
extension AgentTools {
    func module(_ a: JSONValue) throws -> any InspectorModule {
        let id = a["module"]?.string ?? ""
        guard let m = host.modules.named(id) else { throw AgentError("No module “\(id)”. There are: \(host.modules.all.map(\.info.id).joined(separator: ", "))") }
        return m
    }

    func listModules() -> JSONValue {
        .array(host.modules.all.map { m in
            ["module": .string(m.info.id), "name": .string(m.info.name), "about": .string(m.info.about), "how_to": .string(m.info.guide),
             "running": .bool(m.isRunning), "status": .string(m.status), "records": .int(m.log.records.count), "can_send": .bool(m.info.canSend),
             "imports": .array(m.info.imports.map { .string($0) }),
             "options": .object(Dictionary(uniqueKeysWithValues: m.options.map { ($0.id, ["choices": .array($0.choices.map { .string($0) }), "default": .string($0.standard)]) }))]
        })
    }

    func startModule(_ a: JSONValue) async throws -> JSONValue {
        let m = try module(a)
        try await m.start((a["options"]?.object ?? [:]).mapValues { $0.string ?? $0.text() })
        return ["running": .bool(m.isRunning), "status": .string(m.status), "records": .int(m.log.records.count)]
    }

    private nonisolated static func redacted(_ r: ModuleRecord) -> ModuleRecord {
        var r = r
        (r.title, r.fields, r.data) = (String(decoding: Redactor.console(Data(r.title.utf8)), as: UTF8.self), Redactor.redact(r.fields), Redactor.console(r.data))
        return r
    }
    /// What the agent may see, and only by that it is chosen: otherwise a hidden secret could be guessed letter by letter.
    /// `known`: up to this record nothing matched before; only those that are kept up to date may have changed. Without a filter nothing is
    /// hidden yet: what is shown goes through `shown`.
    private func visible(_ m: any InspectorModule, _ filter: RecordFilter, after: Int = 0, known: Int = 0) async -> [ModuleRecord] {
        let hides = render.hides, all = m.log.records
        if filter.isEmpty { return all.filter { $0.id > after } }
        return await Task.detached { all.filter { $0.id > after && ($0.id > known || $0.key != nil) }.map { hides ? Self.redacted($0) : $0 }.filter(filter.matches) }.value
    }
    private func shown(_ r: ModuleRecord) -> ModuleRecord { render.hides ? Self.redacted(r) : r }
    private func row(_ r: ModuleRecord) -> [String: JSONValue] {
        var o: [String: JSONValue] = ["id": .int(r.id), "at": .string(Render.time(r.at)), "kind": .string(r.kind), "source": .string(r.source), "title": .string(Render.cut(r.title, 300).text)]
        if r.direction != .none { o["direction"] = .string(r.direction.rawValue) }
        if !r.data.isEmpty { o["size"] = .int(r.data.count) }
        if !r.fields.isEmpty { o["fields"] = .object(Dictionary(r.fields.map { ($0.name, .string($0.value)) }, uniquingKeysWith: { a, _ in a })) }
        return o
    }

    func listRecords(_ a: JSONValue) async throws -> JSONValue {
        let m = try module(a), filter = RecordFilter(a["filter"]?.string ?? ""), limit = try Self.limit(a["limit"], 50, 500), after = a["after_id"]?.int
        var seen = (version: m.log.version, last: m.log.records.last?.id ?? 0), hits = await visible(m, filter, after: after ?? 0)
        if let seconds = a["wait_seconds"]?.int, seconds > 0 {
            let end = Date().addingTimeInterval(Double(min(seconds, 50)))
            while hits.isEmpty, Date() < end {
                try await Task.sleep(for: .milliseconds(200))
                guard m.log.version != seen.version else { continue }
                let known = seen.last
                seen = (m.log.version, m.log.records.last?.id ?? 0)
                hits = await visible(m, filter, after: after ?? 0, known: known)
            }
        }
        // Who reads on from an ID wants the next ones, everyone else the latest.
        let part = after == nil ? Array(hits.suffix(limit)) : Array(hits.prefix(limit))
        return ["matching": .int(hits.count), "running": .bool(m.isRunning), "status": .string(m.status), "dropped_oldest": .int(m.log.dropped),
                "records": .array(part.map { .object(row(shown($0))) })]
    }

    func getRecord(_ a: JSONValue) throws -> JSONValue {
        let m = try module(a), limit = try Self.limit(a["max_chars"], 6000, 100_000)
        guard let r = m.log.records.first(where: { $0.id == a["id"]?.int }) else { throw AgentError("No record with this ID; see list_records") }
        let shown = shown(r)
        var o = row(shown)
        o["title"] = .string(shown.title)
        if !shown.data.isEmpty {
            if let t = TextDecoding.string(shown.data) { o["text"] = .string(Render.cut(t, limit).text) }
            o["hex"] = .string(HexDump.text(shown.data, limit: limit / 4))
        }
        return .object(o)
    }

    func sendToModule(_ a: JSONValue) async throws -> JSONValue {
        let m = try module(a), data: Data
        switch (a["text"]?.string, a["base64"]?.string) {
        case (let t?, nil): data = Data((t + (["none": "", "cr": "\r", "crlf": "\r\n"][a["line_end"]?.string ?? "lf"] ?? "\n")).utf8)
        case (nil, let b?):
            guard let d = Data(base64Encoded: b) else { throw AgentError("base64 cannot be read") }
            data = d
        default: throw AgentError("Give either text or base64")
        }
        try await m.send(data)
        return ["sent_bytes": .int(data.count), "last_id": .int(m.log.records.last?.id ?? 0)]
    }

    func importRecords(_ a: JSONValue) async throws -> JSONValue {
        let m = try module(a), url = URL(fileURLWithPath: ((a["path"]?.string ?? "") as NSString).expandingTildeInPath)
        return ["imported": .int(try await m.importFile(url))]
    }

    func exportRecords(_ a: JSONValue) async throws -> JSONValue {
        let m = try module(a), filter = RecordFilter(a["filter"]?.string ?? "")
        let found = await visible(m, filter), hides = render.hides
        let records = await Task.detached { hides && filter.isEmpty ? found.map(Self.redacted) : found }.value
        guard !records.isEmpty else { throw AgentError("Nothing matches") }
        let url = newFile(a["name"]?.string ?? m.info.id, "jsonl")
        defer { writing.remove(url.path) }
        try await Task.detached { try RecordLog.encode(records).write(to: url, options: .atomic) }.value
        return ["path": .string(url.path), "exported": .int(records.count), "secrets": .string(render.hides ? "known kinds were replaced" : "written as they are")]
    }
}
