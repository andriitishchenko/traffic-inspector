import Foundation
import InspectorCore
import InspectorEngine

extension AgentTools {
    /// Filtered beside the main thread, oldest first.
    private func matching(_ a: JSONValue) async throws -> (SessionStore, [Exchange]) {
        let node = try FilterCoding.decode(a["filter"]), (store, all) = try session(a), hides = render.hides
        return (store, await Task.detached { TrafficSearch.filter(all, node, store, hidingSecrets: hides) }.value)
    }

    /// Without what the profile calls noise, when the agent asks for that, and how many were left out.
    private func quiet(_ list: [Exchange], _ a: JSONValue) -> ([Exchange], Int) {
        guard a["hide_noise"]?.bool == true else { return (list, 0) }
        // The user may have changed it in the window just now.
        host.rememberView()
        let noise = host.profile.noise, rest = list.filter { !noise.covers($0) }
        return (rest, list.count - rest.count)
    }

    func listTraffic(_ a: JSONValue) async throws -> JSONValue {
        let limit = try Self.limit(a["limit"], 50, 500), oldest = a["order"]?.string == "oldest"
        let (found, hidden) = quiet(try await matching(a).1, a)
        var list = found
        let matched = list.count
        // By time: the exchange named need not pass the filter itself.
        // Many can have the same time, as in a HAR file with whole seconds: their place in the session tells them apart.
        let places = Dictionary(try session(a).1.enumerated().map { ($1.id, $0) }) { first, _ in first }
        func isBefore(_ x: Exchange, _ y: Exchange) -> Bool { (x.startedAt, places[x.id] ?? 0) < (y.startedAt, places[y.id] ?? 0) }
        list.sort(by: isBefore)
        if let id = a["before_id"] { let e = try find(id, a).0; list = list.filter { isBefore($0, e) } }
        if let id = a["after_id"] { let e = try find(id, a).0; list = list.filter { isBefore(e, $0) } }
        let part = oldest ? Array(list.prefix(limit)) : list.suffix(limit).reversed(), r = render
        var o: [String: JSONValue] = ["matched": .int(matched), "traffic": .array(part.map(r.row))]
        if part.count < list.count, let last = part.last { o["more"] = .string("\(list.count - part.count) more: \(oldest ? "after_id" : "before_id") \(Render.id(last.id))") }
        if hidden > 0 { o["hidden_as_noise"] = .int(hidden) }
        return .object(o)
    }

    func summarize(_ a: JSONValue) async throws -> JSONValue {
        let by = a["by"]?.string ?? "domain"
        guard let key = TrafficSummary.Key(rawValue: by) else { throw AgentError("by is one of \(TrafficSummary.Key.allCases.map(\.rawValue).joined(separator: ", "))") }
        let limit = try Self.limit(a["limit"], 40, 500), (list, hidden) = quiet(try await matching(a).1, a), r = render
        let rows = await Task.detached { TrafficSummary.rows(list, by: key) }.value
        return .object(["matched": .int(list.count), "from": list.first.map { .string(Render.time($0.startedAt)) }, "to": list.last.map { .string(Render.time($0.startedAt)) },
                        "hidden_as_noise": hidden > 0 ? .int(hidden) : nil, "groups_in_all": .int(rows.count), "groups": .array(rows.prefix(limit).map { row in
                            .object([by: .string(r.url(row.key)), "count": .int(row.count), "failures": row.failures > 0 ? .int(row.failures) : nil, "sent": .int(row.sent),
                                     "received": .int(row.received), "mean_ms": row.milliseconds.map { .int($0) }].compactMapValues { $0 })
                        })].compactMapValues { $0 })
    }

    func getBody(_ a: JSONValue) async throws -> JSONValue {
        let (e, store) = try find(a["id"], a), r = render
        guard let side = Side(rawValue: a["side"]?.string ?? "response") else { throw AgentError("side is request or response") }
        let limit = try Self.limit(a["max_chars"], 20_000, 100_000), offset = max(0, a["offset"]?.int ?? 0)
        let format = a["format"]?.string ?? "auto", original = a["original"]?.bool ?? false, path = a["json_path"]?.string, file = a["file"]?.string
        return try await Task.detached {
            let type = original ? (e.original(side)?.headers ?? e.message(side).headers).first("Content-Type") : e.message(side).contentType
            let data = r.stored(e, side, store, original: original)
            let whole: String
            if let file {
                guard let info = e.files.first(where: { $0.id == file || $0.name == file }) else { throw AgentError("No file “\(file)” in this exchange; get_exchange lists them") }
                let bytes = FileInspector.files(in: e, side: info.side, body: r.stored(e, info.side, store)).first { $0.info.id == info.id }?.data ?? Data()
                switch format {
                case "base64": whole = r.body(bytes, type: info.detectedType).base64EncodedString()
                case "hex": whole = HexDump.text(r.body(bytes, type: info.detectedType), limit: 1 << 20)
                default: whole = FileInspector.text(bytes, type: info.detectedType).map { String(decoding: r.body(Data($0.utf8), type: nil), as: UTF8.self) } ?? "<\(bytes.count) bytes, \(info.detectedType)>"
                }
            } else if let path {
                let found = JSONPath.values(r.body(data, type: type), key: path)
                guard !found.isEmpty else { throw AgentError("No JSON field “\(path)” in the \(side.rawValue) body") }
                whole = JSONValue.array(found.map { .string($0) }).text()
            } else {
                switch format {
                case "auto": whole = r.bodyText(e, side, data, type: type)
                case "raw_text": whole = r.plainText(data, type: type) ?? r.bodyText(e, side, data, type: type)
                case "hex": whole = HexDump.text(r.body(data, type: type), limit: 1 << 20)
                case "base64": whole = r.body(data, type: type).base64EncodedString()
                case "protobuf":
                    guard let t = Protobuf.describeGRPC(data, encoding: e.message(side).headers.first("grpc-encoding")) ?? Protobuf.describe(data) else { throw AgentError("The body is not protobuf") }
                    whole = r.text(t)
                case "messages":
                    whole = r.messages(store.frames(e.id), of: e)
                case "events":
                    guard let t = EventStream.describe(r.body(data, type: type)) else { throw AgentError("The body is not an event stream") }
                    whole = r.text(t)
                default: throw AgentError("format is auto, raw_text, hex, base64, protobuf, messages or events")
                }
            }
            let part = Render.cut(whole, limit, from: offset)
            var o: [String: JSONValue] = ["text": .string(part.text), "characters": .int(part.total)]
            if part.more { o["next_offset"] = .int(offset + part.text.count) }
            if e.message(side).truncated, file == nil { o["not_all_recorded"] = true }
            return .object(o)
        }.value
    }

    func compare(_ a: JSONValue) async throws -> JSONValue {
        let (x, store) = try find(a["a"], a), (y, _) = try find(a["b"], a), r = render
        return await Task.detached {
            func diff(_ side: Side) -> JSONValue {
                let one = r.plain(x, side, store), other = r.plain(y, side, store), open = Render(hides: false)
                if one == other { return open.plain(x, side, store) == open.plain(y, side, store) ? "same" : "The same but for secrets that are hidden from you" }
                let changed = TextDiff.lines(one, other).filter { $0.kind != .same }.map { ($0.kind == .removed ? "- " : "+ ") + Render.cut($0.text, 500).text }
                if changed.isEmpty { return "They differ only after line 5000, where comparing ends; read on with get_body" }
                let part = Render.cut(changed.joined(separator: "\n"), 20_000)
                return .string(part.text + (part.more ? "\n… cut: \(part.total) characters in all" : ""))
            }
            return ["request": diff(.request), "response": diff(.response), "legend": "- only in a, + only in b"]
        }.value
    }

    func waitForTraffic(_ a: JSONValue) async throws -> JSONValue {
        let node = try FilterCoding.decode(a["filter"]), wanted = try Self.limit(a["count"], 1, 200)
        let end = Date().addingTimeInterval(Double(try Self.limit(a["timeout_seconds"], 30, 50)))
        let from: Date
        if let id = a["after_id"] { from = try find(id, .null).0.startedAt } else { from = Date() }
        let hides = render.hides
        var hits: [Exchange] = [], checked: [UUID: Bool] = [:]
        while true {
            let (store, all) = try session(.null)
            // Finished ones do not change any more: each is looked at once.
            let new = all.reversed().prefix { $0.startedAt > from.addingTimeInterval(-600) }.filter { $0.startedAt > from && $0.isFinished && checked[$0.id] == nil }
            if !new.isEmpty {
                let found = Set(await Task.detached { TrafficSearch.filter(Array(new), node, store, hidingSecrets: hides).map(\.id) }.value)
                for e in new { checked[e.id] = found.contains(e.id) }
            }
            hits = all.filter { checked[$0.id] == true }
            if hits.count >= wanted || Date() >= end || Task.isCancelled { break }
            try? await Task.sleep(for: .milliseconds(250))
        }
        var o: [String: JSONValue] = ["traffic": .array(hits.prefix(200).map(render.row)), "matched": .int(hits.count), "other_finished": .int(checked.values.filter { !$0 }.count)]
        if hits.count < wanted { o["timed_out"] = true }
        if hits.isEmpty, !host.isCapturing { o["hint"] = "Capturing is off" }
        return .object(o)
    }

    func deleteTraffic(_ a: JSONValue) async throws -> JSONValue {
        let ids: Set<UUID>
        if let list = a["ids"]?.array { ids = Set(try find(all: .array(list), .null).map(\.id)) }
        else if a["filter"] != nil { ids = Set(try await matching(.object(["filter": a["filter"]!])).1.map(\.id)) }
        else if a["all"]?.bool == true { ids = Set(host.liveExchanges().map(\.id)) }
        else { throw AgentError("Name ids, a filter, or all: true") }
        host.deleteLive(ids)
        return .string("\(ids.count) deleted")
    }

    func sendRequest(_ a: JSONValue) async throws -> JSONValue {
        let engine = try engine()
        guard host.isRecording else { throw AgentError("Recording is paused, so there would be no answer to show: capture resume_recording first") }
        var r: EditableRequest, note: String?
        if let id = a["from_id"] {
            let (e, store) = try find(id, a)
            guard e.proto.isHTTP else { throw AgentError("Only HTTP requests can be repeated") }
            guard !e.request.truncated || a["body"] != nil || a["body_base64"] != nil else { throw AgentError("Only the beginning of this request's body was recorded: give a body") }
            r = EditableRequest(method: e.method, scheme: e.scheme, host: e.host, port: e.port, target: e.target, headers: e.request.headers, body: store.body(e, .request))
            if let url = a["url"]?.string {
                try Self.setURL(url, &r)
                // A secret an agent may not see must not reach another server through it either.
                note = leaveOutSecrets(&r, recordedFor: (e.scheme, e.host, e.port))
            }
        } else {
            guard let url = a["url"]?.string else { throw AgentError("send_request needs a url or from_id") }
            r = EditableRequest(method: "GET", scheme: "https", host: "", port: 443, target: "/", headers: [], body: Data())
            try Self.setURL(url, &r)
            if a["body"] != nil || a["body_base64"] != nil { r.method = "POST" }
        }
        if let m = a["method"]?.string { r.method = m.uppercased() }
        for (name, v) in (a["set_query"]?.object ?? [:]).sorted(by: { $0.key < $1.key }) {
            if case (.forward(let next), _, _) = RuleEngine.apply([.setQuery(name: name, value: v.string ?? v.text())], to: r) { r = next }
        }
        try Self.edit(&r.headers, &r.body, a)
        let flow = UUID(), limit = try Self.limit(a["max_chars"], 6000, 100_000), request = r
        let sending = Task { await engine.send(request, flowID: flow) }
        // A breakpoint may hold it, or the server take its time: then the agent goes on and looks later.
        let end = Date().addingTimeInterval(45)
        var done: Exchange?
        while Date() < end {
            engine.recorder.flush()
            done = host.liveExchanges().last { $0.flowID == flow }
            if done?.isFinished == true || sending.isCancelled { break }
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard let e = done, let store = host.liveStore else { throw AgentError(host.isRecording ? "The request was sent, but nothing was recorded" : "The request was sent, but recording is paused, so there is no answer to show") }
        var out = render.exchange(e, store, limit: limit).object ?? [:]
        if let note { out["note_about_secrets"] = .string(note) }
        if !e.isFinished { out["hint"] = "Not finished yet: it may be held at a breakpoint (list_held). Look again with get_exchange." }
        return .object(out)
    }

    /// Nil when the request still goes to the server it was meant for, or nothing is hidden from agents.
    func leaveOutSecrets(_ r: inout EditableRequest, recordedFor old: (scheme: String, host: String, port: Int)) -> String? {
        // The same server with TLS where there was none is no loss.
        let same = r.host.lowercased() == old.host.lowercased()
            && ((r.scheme, r.port) == (old.scheme, old.port) || (old.scheme, old.port, r.scheme, r.port) == ("http", 80, "https", 443))
        guard render.hides, !same else { return nil }
        (r.headers, r.body) = Redactor.message(r.headers, body: r.body)
        r.headers.removeAll { $0.value.contains(Redactor.mark) }
        return "Another server than the recorded one: hidden secrets were left out"
    }

    func export(_ a: JSONValue) async throws -> JSONValue {
        let format = a["format"]?.string ?? "har"
        guard let x = ExporterRegistry.all.first(where: { $0.id == format }) else { throw AgentError("Formats: \(ExporterRegistry.all.map(\.id).joined(separator: ", "))") }
        var (store, list) = try await matching(a)
        if a["ids"] != nil { let chosen = Set(try find(all: a["ids"], a).map(\.id)); list = list.filter { chosen.contains($0.id) } }
        // What the format has no place for is not counted as written.
        let ready = list.filter { e in e.isFinished && (["har", "curl"].contains(x.id) ? e.proto.isHTTP : x.id != "eml" || e.proto.isMail) }, redact = render.hides && x.redacts
        guard !ready.isEmpty else { throw AgentError(list.isEmpty ? "Nothing matches" : "Nothing of what matches can be written as \(x.id)") }
        let url = newFile(a["name"]?.string ?? "traffic", x.fileExtension)
        defer { writing.remove(url.path) }
        try await Task.detached { [store] in try ExporterRegistry.export(ready, with: x.id, from: store, redact: redact, to: url) }.value
        return ["path": .string(url.path), "exported": .int(ready.count), "secrets": .string(redact ? "known kinds were replaced" : "written as they are")]
    }

    /// A file of this name that is not there yet, nor being written by another call: agents never overwrite. Take it out of `writing` when it is done.
    func newFile(_ name: String, _ ext: String?) -> URL {
        var base = String(name.map { "/\\:\0\n".contains($0) ? "-" : $0 }.prefix(100))
        while base.hasPrefix(".") { base.removeFirst() }
        if base.isEmpty { base = "traffic" }
        func url(_ n: Int) -> URL { InspectorPaths.agentFiles.appendingPathComponent(base + (n > 1 ? " \(n)" : "") + (ext.map { "." + $0 } ?? "")) }
        var n = 1
        while writing.contains(url(n).path) || FileManager.default.fileExists(atPath: url(n).path) { n += 1 }
        writing.insert(url(n).path)
        return url(n)
    }
}
