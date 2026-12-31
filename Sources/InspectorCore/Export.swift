import Foundation

/// An exchange as an exporter sees it: bodies decoded, everything else as it was sent.
public struct ExportItem {
    public var exchange: Exchange
    public var request: Data
    public var response: Data
    public var frames: [Frame]
}

public protocol Exporter: Sendable {
    var id: String { get }
    var name: String { get }
    /// Nil when the export is a folder.
    var fileExtension: String? { get }
    /// Whether the exchange is written: the format may have no place for it.
    func takes(_ e: Exchange) -> Bool
    func export(_ items: AnySequence<ExportItem>, to url: URL) throws
}

extension Exporter {
    public func takes(_ e: Exchange) -> Bool { true }
}

public enum ExporterRegistry {
    public static let all: [Exporter] = [HARExporter(), JSONLExporter(), CSVExporter(), EMLExporter(), FilesExporter(), CurlExporter()]

    public static func export(_ exchanges: [Exchange], with id: String, from store: SessionStore, to url: URL) throws {
        guard let x = all.first(where: { $0.id == id }) else { throw StoreError("No export format “\(id)”") }
        try store.keepOpen { try x.export(items(exchanges, from: store), to: url) }
    }

    /// Reads one exchange at a time, so a large session does not have to fit in memory.
    public static func items(_ exchanges: [Exchange], from store: SessionStore) -> AnySequence<ExportItem> {
        AnySequence(exchanges.lazy.map { ExportItem(exchange: $0, request: store.body($0, .request), response: store.body($0, .response), frames: store.frames($0.id)) })
    }
}

/// Text that gives the same bytes again: decoding drops a byte order mark.
private func exactly(_ d: Data) -> String? { String(data: d, encoding: .utf8).flatMap { $0.utf8.elementsEqual(d) ? $0 : nil } }

private func iso(_ d: Date) -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: d)
}

public struct HARExporter: Exporter {
    public let id = "har", name = "HAR (Charles, Proxyman, Burp, DevTools)", fileExtension: String? = "har"
    public init() {}
    public func takes(_ e: Exchange) -> Bool { e.proto.isHTTP }
    /// The comment of a cut message. The import knows it again.
    static let cut = "Only the beginning of the body was recorded"

    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        // Written entry by entry.
        let out = try Output(url)
        try out.write(#"{"log":{"version":"1.2","creator":{"name":"Traffic Inspector","version":"1.0"},"entries":["#)
        var first = true
        for item in items where takes(item.exchange) {
            if !first { try out.write(",") }
            first = false
            try out.write(JSONSerialization.data(withJSONObject: entry(item), options: [.withoutEscapingSlashes]))
        }
        try out.write("]}}")
    }

    private func entry(_ i: ExportItem) -> [String: Any] {
        let e = i.exchange
        func pairs(_ h: [Header]) -> [[String: Any]] { h.map { ["name": $0.name, "value": $0.value] } }
        let total = (e.duration ?? 0) * 1000
        let wait = (e.respondedAt.map { $0.timeIntervalSince(e.startedAt) } ?? e.duration ?? 0) * 1000
        var request: [String: Any] = ["method": e.method, "url": e.url, "httpVersion": e.proto.rawValue, "headers": pairs(e.request.headers),
                                      "queryString": pairs(e.queryItems), "cookies": [], "headersSize": -1, "bodySize": e.request.bodySize]
        if !i.request.isEmpty {
            let text = exactly(i.request)
            var sent: [String: Any] = ["mimeType": e.request.contentType ?? "", "text": text ?? i.request.base64EncodedString()]
            // Not in the format for requests, but the only way to tell.
            if text == nil { sent["encoding"] = "base64" }
            request["postData"] = sent
        }
        var content: [String: Any] = ["size": i.response.count, "mimeType": e.response.contentType ?? ""]
        if let text = exactly(i.response) { content["text"] = text } else {
            content["text"] = i.response.base64EncodedString()
            content["encoding"] = "base64"
        }
        var response: [String: Any] = ["status": e.status ?? 0, "statusText": e.statusText ?? "", "httpVersion": e.proto.rawValue,
                                       "headers": pairs(e.response.headers), "cookies": [], "content": content,
                                       "redirectURL": e.response.headers.first("Location") ?? "", "headersSize": -1, "bodySize": e.response.bodySize]
        if e.request.truncated { request["comment"] = Self.cut }
        if e.response.truncated { response["comment"] = Self.cut }
        return ["startedDateTime": iso(e.startedAt), "time": total, "request": request, "response": response,
                "cache": [String: Any](), "timings": ["send": 0, "wait": wait, "receive": max(0, total - wait)],
                "comment": e.note ?? "", "_app": e.source.name]
    }
}

public struct JSONLExporter: Exporter {
    public let id = "jsonl", name = "JSON Lines (every field, for scripts)", fileExtension: String? = "jsonl"
    public init() {}
    private struct Line: Encodable { var exchange: Exchange; var url: String; var requestText, requestBase64, responseText, responseBase64: String?; var frames: [Frame]? }

    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        let out = try Output(url)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.withoutEscapingSlashes, .sortedKeys]
        for i in items {
            let a = TextDecoding.string(i.request), b = TextDecoding.string(i.response)
            try out.write(encoder.encode(Line(exchange: i.exchange, url: i.exchange.url, requestText: a,
                                              requestBase64: a == nil ? i.request.base64EncodedString() : nil, responseText: b,
                                              responseBase64: b == nil ? i.response.base64EncodedString() : nil,
                                              frames: i.frames.isEmpty ? nil : i.frames)))
            try out.write("\n")
        }
    }
}

public struct CSVExporter: Exporter {
    public let id = "csv", name = "CSV (one line per request, no bodies)", fileExtension: String? = "csv"
    public init() {}
    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        let out = try Output(url)
        try out.write("time,app,pid,device,protocol,interception,method,status,host,port,url,request_bytes,response_bytes,ms,files,mail_from,mail_to,mail_subject,findings,rules,error\n")
        for i in items {
            let e = i.exchange
            let row: [String] = [iso(e.startedAt), e.source.name, e.source.pid.map(String.init) ?? "", e.source.device ?? "", e.proto.rawValue,
                                 e.interception.rawValue, e.method, e.status.map(String.init) ?? "", e.host, String(e.port), e.url,
                                 String(e.request.bodySize), String(e.response.bodySize), e.milliseconds.map(String.init) ?? "",
                                 e.files.map(\.name).joined(separator: "; "), e.mail?.from ?? "", e.mail?.to.joined(separator: "; ") ?? "",
                                 e.mail?.subject ?? "", e.findings.joined(separator: "; "), e.appliedRules.joined(separator: "; "), e.error ?? ""]
            try out.write(row.map(Self.cell).joined(separator: ",") + "\n")
        }
    }
    /// Quoted; a leading `=`, `+`, `-` or `@` is defused, since spreadsheets run it as a formula.
    static func cell(_ s: String) -> String {
        let safe = s.first.map { "=+-@\t\r".contains($0) } == true ? "'" + s : s
        // Not by characters: CR LF is a single one, and an accent after a comma or a quote makes another one of it.
        return safe.utf8.contains(where: { [44, 34, 10, 13].contains($0) }) ? "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"", options: .literal) + "\"" : safe
    }
}

public struct EMLExporter: Exporter {
    public let id = "eml", name = "Mail messages (.eml files)", fileExtension: String? = nil
    public init() {}
    /// The connection itself is listed too, and has no message.
    public func takes(_ e: Exchange) -> Bool { e.proto.isMail && e.method != Exchange.sessionMethod }
    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var names = UniqueNames()
        for i in items where takes(i.exchange) {
            for data in [i.request, i.response] where !data.isEmpty {
                try data.write(to: url.appendingPathComponent(names.next((i.exchange.mail?.subject).flatMap { $0.isEmpty ? nil : $0 } ?? "message", ext: "eml")))
            }
        }
    }
}

public struct FilesExporter: Exporter {
    public let id = "files", name = "Uploaded, downloaded and attached files", fileExtension: String? = nil
    public init() {}
    public func takes(_ e: Exchange) -> Bool { !e.files.isEmpty }
    private struct Entry: Encodable { var savedAs, name, type, sha256, url, app, direction: String; var size: Int; var at: Date }

    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var names = UniqueNames(), manifest: [Entry] = []
        for i in items where takes(i.exchange) {
            for (side, body) in [(Side.request, i.request), (.response, i.response)] {
                for f in FileInspector.files(in: i.exchange, side: side, body: body) {
                    let saved = names.next(f.info.name)
                    try f.data.write(to: url.appendingPathComponent(saved))
                    manifest.append(Entry(savedAs: saved, name: f.info.name, type: f.info.detectedType, sha256: f.info.sha256, url: i.exchange.url,
                                          app: i.exchange.source.name, direction: side == .request ? "sent" : "received", size: f.info.size, at: i.exchange.startedAt))
                }
            }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(manifest).write(to: url.appendingPathComponent("manifest.json"))
    }
}

public struct CurlExporter: Exporter {
    public let id = "curl", name = "cURL commands", fileExtension: String? = "sh"
    public init() {}
    public func takes(_ e: Exchange) -> Bool { e.proto.isHTTP && !Self.isCut(e) }
    /// Its command would send another request, and nobody would notice.
    public static func isCut(_ e: Exchange) -> Bool { e.proto.isHTTP && e.request.truncated }
    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        let out = try Output(url)
        for i in items where takes(i.exchange) { try out.write(Self.command(i.exchange, body: i.request) + "\n\n") }
    }
    public static func command(_ e: Exchange, body: Data) -> String {
        // Literal, or a quote with an accent after it would be passed over, and the shell would run what follows.
        func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''", options: .literal) + "'" }
        // Brackets and braces in the address are meant as they are.
        // With -X HEAD curl waits for a body that never comes.
        var parts = ["curl --globoff \(e.method == "HEAD" && body.isEmpty ? "--head" : "-X \(q(e.method))") \(q(e.url))"]
        if e.path.contains("/.") { parts.append("--path-as-is") }
        // A server may be asked for another name than that of its address.
        let host = EditableRequest.authority(scheme: e.scheme, host: e.host, port: e.port)
        if let other = e.request.headers.first("Host"), !other.isEmpty, other.caseInsensitiveCompare(host) != .orderedSame { parts.append("-H \(q("Host: \(other)"))") }
        var skipped: Set<String> = ["host", "content-length", "transfer-encoding", "connection", "accept-encoding"]
        // The body is given decoded, unless nobody here can decode it (zstd).
        if ContentCoding.canDecode(e.request.contentEncoding) { skipped.insert("content-encoding") }
        // "Name:" would tell curl to leave the header out; "Name;" sends it empty.
        parts += e.request.headers.filter { !skipped.contains($0.name.lowercased()) && !$0.name.hasPrefix(":") }.map { "-H \(q($0.value.isEmpty ? "\($0.name);" : "\($0.name): \($0.value)"))" }
        if !body.isEmpty {
            // curl would call it a form.
            if e.request.contentType == nil { parts.append("-H 'Content-Type:'") }
            // A shell drops zero bytes, and starts no program with an argument that is too long.
            if !body.contains(0), body.count < 100_000, let text = exactly(body) { parts.append("--data-raw \(q(text))") }
            else { return "echo \(body.base64EncodedString()) | base64 -D | " + (parts + ["--data-binary @-"]).joined(separator: " \\\n  ") }
        }
        return (parts + ["--compressed"]).joined(separator: " \\\n  ")
    }
}

/// Safe, unique file names for names that came from the network.
struct UniqueNames {
    private var used: Set<String> = ["manifest.json"]
    /// The next number of a name, which many files may share.
    private var numbers: [String: Int] = [:]
    mutating func next(_ raw: String, ext: String? = nil) -> String {
        var name = String((raw as NSString).lastPathComponent.map { "/\\:\0\n\r\r\n".contains($0) ? "_" : $0 })
        while name.hasPrefix(".") { name.removeFirst() }
        if name.isEmpty { name = "file" }
        if let ext { name += "." + ext }
        var tail = (name as NSString).pathExtension
        if tail.utf16.count > 20 { tail = "" }
        var base = tail.isEmpty ? name : (name as NSString).deletingPathExtension
        // The disk takes 255 units; one character can be many. What says the type stays.
        if name.utf16.count > 120 {
            base = String(base.prefix(120))
            while base.utf16.count > 200 { base.removeLast() }
        }
        var candidate = base + (tail.isEmpty ? "" : ".\(tail)")
        let whole = candidate.lowercased()
        var n = numbers[whole] ?? 2
        while !used.insert(candidate.lowercased()).inserted { candidate = "\(base) \(n)" + (tail.isEmpty ? "" : ".\(tail)"); n += 1 }
        numbers[whole] = n
        return candidate
    }
}

private final class Output {
    private let handle: FileHandle
    init(_ url: URL) throws {
        guard FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw StoreError("Cannot write \(url.lastPathComponent)")
        }
        handle = try FileHandle(forWritingTo: url)
    }
    deinit { try? handle.close() }
    func write(_ d: Data) throws { try handle.write(contentsOf: d) }
    func write(_ s: String) throws { try write(Data(s.utf8)) }
}

/// Reads HAR files from other tools into a session.
public enum HARImporter {
    /// A session of its own with what the file holds.
    public static func newSession(from file: URL) throws -> (url: URL, count: Int) {
        let store = try SessionStore.new(profile: Profile(name: file.deletingPathExtension().lastPathComponent))
        defer { store.close() }
        do { return (store.url, try load(file, into: store)) } catch {
            store.close()
            SessionLibrary.delete(store.url)
            throw error
        }
    }

    public static func load(_ url: URL, into store: SessionStore) throws -> Int {
        guard let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any],
              let entries = (root["log"] as? [String: Any])?["entries"] as? [[String: Any]] else { throw StoreError("Not a HAR file") }
        let f = ISO8601DateFormatter(), plain = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        func headers(_ v: Any?) -> [Header] {
            (v as? [[String: Any]] ?? []).compactMap { h in (h["name"] as? String).map { Header($0, h["value"] as? String ?? "") } }
        }
        func bytes(_ v: Any?) -> Data {
            let o = v as? [String: Any] ?? [:], text = o["text"] as? String ?? ""
            return o["encoding"] as? String == "base64" ? Data(base64Encoded: text, options: .ignoreUnknownCharacters) ?? Data() : Data(text.utf8)
        }
        func encoded(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .alphanumerics.intersection(CharacterSet(charactersIn: "\0"..."\u{7F}")).union(CharacterSet(charactersIn: "-._~"))) ?? s }
        /// As it was sent: `URLComponents` writes brackets and others differently. Only what can stand in a request line.
        func target(_ url: String) -> String? {
            guard url.utf8.allSatisfy({ $0 > 32 && $0 < 127 }), let start = url.range(of: "://"),
                  let slash = url[start.upperBound...].firstIndex(where: { "/?#".contains($0) }), url[slash] == "/" else { return nil }
            return String(url[slash...].prefix { $0 != "#" })
        }
        var count = 0
        for entry in entries {
            guard let q = entry["request"] as? [String: Any], let r = entry["response"] as? [String: Any],
                  let text = q["url"] as? String, var u = URLComponents(string: text) else { continue }
            // `data:` and the like, which browsers list too: nothing went over the network.
            guard u.host?.isEmpty == false else { continue }
            if let scheme = ["ws": "http", "wss": "https"][u.scheme] { u.scheme = scheme }
            var e = Exchange(flowID: UUID(), source: TrafficSource(name: entry["_app"] as? String ?? "Imported"),
                             proto: (q["httpVersion"] as? String ?? "").contains("2") ? .http2 : .http1,
                             interception: u.scheme == "http" ? .plaintext : .decrypted, scheme: u.scheme ?? "https", host: (u.host ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
                             port: u.port ?? (u.scheme == "http" ? 80 : 443), method: q["method"] as? String ?? "GET",
                             target: target(text) ?? (u.percentEncodedPath.isEmpty ? "/" : u.percentEncodedPath) + (u.percentEncodedQuery.map { "?" + $0 } ?? ""))
            let started = entry["startedDateTime"] as? String ?? ""
            e.startedAt = f.date(from: started) ?? plain.date(from: started) ?? Date()
            e.endedAt = e.startedAt.addingTimeInterval(min(max(0, entry["time"] as? Double ?? 0), 1e10) / 1000)
            // 0 stands for no answer.
            e.status = (r["status"] as? Int).flatMap { $0 == 0 ? nil : $0 }
            e.statusText = r["statusText"] as? String
            // Bodies in a HAR are already decoded.
            e.request.headers = headers(q["headers"]).filter { $0.name.lowercased() != "content-encoding" }
            e.response.headers = headers(r["headers"]).filter { $0.name.lowercased() != "content-encoding" }
            var sent = bytes(q["postData"])
            // The format has a form either as text or as its fields.
            if sent.isEmpty, let post = q["postData"] as? [String: Any], (post["mimeType"] as? String ?? "").lowercased().contains("x-www-form-urlencoded") {
                sent = Data(headers(post["params"]).map { "\(encoded($0.name))=\(encoded($0.value))" }.joined(separator: "&").utf8)
            }
            let got = bytes(r["content"])
            e.request.bodySize = sent.count
            e.response.bodySize = got.count
            // Or it could be sent again as if it were whole.
            if q["comment"] as? String == HARExporter.cut { (e.request.truncated, e.request.bodySize) = (true, max(sent.count, q["bodySize"] as? Int ?? 0)) }
            if r["comment"] as? String == HARExporter.cut { (e.response.truncated, e.response.bodySize) = (true, max(got.count, r["bodySize"] as? Int ?? 0)) }
            try AnalyzerRegistry.finish(&e, request: sent, response: got, store: store)
            count += 1
        }
        return count
    }
}
