import Foundation

/// Hides secrets in what leaves the app: known credential headers, cookies, tokens in URLs, and credential fields of
/// JSON and form bodies. It does not understand mail text or files.
public enum Redactor {
    public static let mark = "‹redacted›"
    private static let headers: Set<String> = ["cookie", "set-cookie"]
    private static let names = #"(?:access[-_]?|refresh[-_]?|id[-_]?|auth[-_]?|session[-_]?|csrf[-_]?|bearer[-_]?)?token|passw(?:or)?d|passwd|pwd|secret|client[-_]?secret|(?:api|auth|access|goog-api|private)[-_]?key|session[-_]?(?:id|key)|authorization|assertion|signature|sig|code_verifier"#
    /// A field may have more before the name (`user_password`), within limits, or a long word would be too much for the search, and stand in brackets (`user[password]`, also percent-encoded).
    private static let before = "(?:(?:[a-z0-9_.\\[-]|%5B){0,64}?)", after = "(?:\\]|%5D)?"
    private static let header = try! NSRegularExpression(pattern: "(?i)^\(before)(?:\(names))$")
    private static let query = try! NSRegularExpression(pattern: "(?i)((?:[?&#]|&amp;|\\\\u0026)(?:\(before)(?:\(names))\(after)|code)=)(?:[^&#\\s\"<>\\\\]|\\\\/)*")
    private static let form = try! NSRegularExpression(pattern: "(?i)((?:^|&)(?:\(before)(?:\(names))\(after)|code)=)[^&]*")
    /// A value is read up to its closing quote step by step: a repeated group needs memory for each round, and on a value of a few hundred
    /// kilobytes the whole search would give up, leaving everything readable. A value that is cut off goes to the end.
    private static let json = try! NSRegularExpression(pattern: #"(?i)("(?:[a-z0-9_-]{0,64}?)(?:"# + names + #")"\s*:\s*)(?:"[\s\S]*?(?:(?<!\\)(?:\\\\)*"|\z)|-?[0-9][0-9.e+-]*)"#)
    /// JSON inside a JSON string: every quote has backslashes before it.
    private static let quotedJSON = try! NSRegularExpression(pattern: #"(?is)((\\+)"(?:[a-z0-9_-]{0,64}?)(?:"# + names + #")\2"\s*:\s*\2")[\s\S]*?(?:(?<!\\)(?=\2")|\z)"#)
    private static let jwt = try! NSRegularExpression(pattern: WebToken.anywhere.replacingOccurrences(of: "e[wy]", with: "eyJ"))

    /// A field of a multipart form: its headers, an empty line, and the value up to the next boundary.
    private static let part = try! NSRegularExpression(pattern: "(?i)(content-disposition:[^\\r\\n]*[; ]name=\"?(?:\(before)(?:\(names))\(after)|code)\"?(?:;[^\\r\\n]*)?\\r?\\n(?:[^\\r\\n]+\\r?\\n)*\\r?\\n)[\\s\\S]*?(?=\\r?\\n--|\\z)")
    /// Tokens whose form gives them away wherever they are: Slack, GitHub, GitLab, OpenAI and Anthropic, AWS, Google, Stripe.
    private static let known = try! NSRegularExpression(pattern: #"(?<![A-Za-z0-9])(?:xox[a-z]-[A-Za-z0-9%-]{10,}|xapp-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|A[KS]IA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_-]{20,})"#)

    public static func redact(_ fields: [Header]) -> [Header] {
        fields.map { headers.contains($0.name.lowercased()) || has(header, $0.name) ? Header($0.name, mark) : Header($0.name, url($0.value)) }
    }
    public static func url(_ s: String) -> String { text(sub(query, s, "$1\(mark)")) }
    public static func text(_ s: String) -> String { sub(known, sub(jwt, s, mark), mark) }

    /// Unchanged bytes when there is nothing to hide; otherwise UTF-8, whatever `contentType` says.
    public static func body(_ data: Data, contentType: String?) -> Data {
        let type = contentType?.lowercased() ?? ""
        guard let s = TextDecoding.string(data, contentType: contentType) else {
            // Not clean text, but secrets may stand in it as text all the same. Every byte is one character here, so nothing else changes.
            let kind = FileInspector.detectType(data)
            guard !["image/", "video/", "audio/", "font/"].contains(where: kind.hasPrefix), !["application/gzip", "application/zip", "application/pdf"].contains(kind),
                  let bytes = String(data: data, encoding: .isoLatin1) else { return data }
            let out = hide(bytes, type)
            guard out != bytes else { return data }
            return Data(out.components(separatedBy: mark).map { $0.data(using: .isoLatin1) ?? Data() }.joined(separator: Data(mark.utf8)))
        }
        let out = hide(s, type)
        return out == s ? data : Data(out.utf8)
    }

    private static let setting = try! NSRegularExpression(pattern: "(?i)((?:\(names)|psk|passphrase)[ \\t]*[:=][ \\t]*)(?:\"[^\"\\r\\n]*\"?|'[^'\\r\\n]*'?|\\S+)")
    /// What a device writes on its console: also `password: abc` and `wifi_password=abc`, which are no form and no JSON.
    public static func console(_ data: Data) -> Data {
        let out = body(data, contentType: nil)
        guard let s = TextDecoding.string(out) else { return out }
        let hidden = sub(setting, s, "$1\(mark)")
        return hidden == s ? out : Data(hidden.utf8)
    }

    private static func hide(_ s: String, _ type: String) -> String {
        var out = sub(quotedJSON, sub(json, s, "$1\"\(mark)\""), "$1\(mark)")
        if type.contains("x-www-form-urlencoded") { out = sub(form, out, "$1\(mark)") }
        // Also without the header that says so: the boundary shows it.
        if type.contains("multipart/") || out.hasPrefix("--") { out = sub(part, out, "$1\(mark)") }
        // Addresses inside a text too.
        return url(out)
    }

    /// The body, and the headers with it: where secrets were replaced, the text is UTF-8 now, and the headers must say so.
    public static func message(_ fields: [Header], body data: Data) -> (headers: [Header], body: Data) {
        var fields = redact(fields)
        let type = fields.first("Content-Type"), out = body(data, contentType: type)
        if out != data, let type, let r = type.range(of: #"(?i)charset\s*=\s*("[^"]*"|[^;\s]*)"#, options: .regularExpression) {
            fields.set("Content-Type", type.replacingCharacters(in: r, with: "charset=utf-8"))
        }
        return (fields, out)
    }

    /// Everything of the exchange but its bodies.
    public static func exchange(_ e: Exchange) -> Exchange {
        var e = e
        e.target = url(e.target)
        e.request.headers = redact(e.request.headers)
        e.request.trailers = redact(e.request.trailers)
        e.response.headers = redact(e.response.headers)
        e.response.trailers = redact(e.response.trailers)
        e.originalRequest = e.originalRequest.map { OriginalHead(line: url($0.line), headers: redact($0.headers)) }
        e.originalResponse = e.originalResponse.map { OriginalHead(line: url($0.line), headers: redact($0.headers)) }
        e.api = e.api.map { a in
            var out = APICall(a.format, a.operation.map(text), error: a.error.map(text))
            out.chain = a.chain.map(text)
            return out
        }
        return e
    }

    private static func has(_ r: NSRegularExpression, _ s: String) -> Bool { r.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil }
    private static func sub(_ r: NSRegularExpression, _ s: String, _ template: String) -> String {
        r.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: template)
    }
}

/// An exchange as an exporter sees it: decoded bodies, already redacted when the user asked for it.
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
    /// Whether secrets inside what it writes can be redacted.
    var redacts: Bool { get }
    func export(_ items: AnySequence<ExportItem>, to url: URL) throws
}

public enum ExporterRegistry {
    public static let all: [Exporter] = [HARExporter(), JSONLExporter(), CSVExporter(), EMLExporter(), FilesExporter(), CurlExporter()]

    public static func export(_ exchanges: [Exchange], with id: String, from store: SessionStore, redact: Bool, to url: URL) throws {
        guard let x = all.first(where: { $0.id == id }) else { throw StoreError("No export format “\(id)”") }
        try x.export(items(exchanges, from: store, redact: redact && x.redacts), to: url)
    }

    /// Reads one exchange at a time, so a large session does not have to fit in memory.
    public static func items(_ exchanges: [Exchange], from store: SessionStore, redact: Bool) -> AnySequence<ExportItem> {
        AnySequence(exchanges.lazy.map { e in
            var item = ExportItem(exchange: e, request: store.body(e, .request), response: store.body(e, .response), frames: store.frames(e.id))
            guard redact else { return item }
            item.exchange = Redactor.exchange(e)
            if !e.proto.isMail {
                (item.exchange.request.headers, item.request) = Redactor.message(e.request.headers, body: Redactor.sent(item.request, of: e))
                (item.exchange.response.headers, item.response) = Redactor.message(e.response.headers, body: item.response)
            }
            item.frames = Redactor.frames(item.frames, of: e).map { f in
                var f = f
                f.data = Redactor.body(f.data, contentType: nil)
                return f
            }
            return item
        })
    }
}

private func iso(_ d: Date) -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: d)
}

public struct HARExporter: Exporter {
    public let id = "har", name = "HAR (Charles, Proxyman, Burp, DevTools)", fileExtension: String? = "har", redacts = true
    public init() {}

    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        // Written entry by entry.
        let out = try Output(url)
        try out.write(#"{"log":{"version":"1.2","creator":{"name":"Traffic Inspector","version":"1.0"},"entries":["#)
        var first = true
        for item in items where item.exchange.proto.isHTTP {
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
            let text = String(data: i.request, encoding: .utf8)
            var sent: [String: Any] = ["mimeType": e.request.contentType ?? "", "text": text ?? i.request.base64EncodedString()]
            // Not in the format for requests, but the only way to tell.
            if text == nil { sent["encoding"] = "base64" }
            request["postData"] = sent
        }
        var content: [String: Any] = ["size": i.response.count, "mimeType": e.response.contentType ?? ""]
        if let text = String(data: i.response, encoding: .utf8) { content["text"] = text } else {
            content["text"] = i.response.base64EncodedString()
            content["encoding"] = "base64"
        }
        return ["startedDateTime": iso(e.startedAt), "time": total, "request": request,
                "response": ["status": e.status ?? 0, "statusText": e.statusText ?? "", "httpVersion": e.proto.rawValue,
                             "headers": pairs(e.response.headers), "cookies": [], "content": content,
                             "redirectURL": e.response.headers.first("Location") ?? "", "headersSize": -1, "bodySize": e.response.bodySize],
                "cache": [String: Any](), "timings": ["send": 0, "wait": wait, "receive": max(0, total - wait)],
                "comment": e.note ?? "", "_app": e.source.name]
    }
}

public struct JSONLExporter: Exporter {
    public let id = "jsonl", name = "JSON Lines (every field, for scripts)", fileExtension: String? = "jsonl", redacts = true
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
    public let id = "csv", name = "CSV (one line per request, no bodies)", fileExtension: String? = "csv", redacts = true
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
        return safe.contains(where: { ",\"\n\r".contains($0) }) ? "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\"" : safe
    }
}

public struct EMLExporter: Exporter {
    public let id = "eml", name = "Mail messages (.eml files)", fileExtension: String? = nil, redacts = false
    public init() {}
    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var names = UniqueNames()
        for i in items where i.exchange.proto.isMail {
            for data in [i.request, i.response] where !data.isEmpty {
                try data.write(to: url.appendingPathComponent(names.next((i.exchange.mail?.subject).flatMap { $0.isEmpty ? nil : $0 } ?? "message", ext: "eml")))
            }
        }
    }
}

public struct FilesExporter: Exporter {
    public let id = "files", name = "Uploaded, downloaded and attached files", fileExtension: String? = nil, redacts = false
    public init() {}
    private struct Entry: Encodable { var savedAs, name, type, sha256, url, app, direction: String; var size: Int; var at: Date }

    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var names = UniqueNames(), manifest: [Entry] = []
        for i in items {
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
    public let id = "curl", name = "cURL commands", fileExtension: String? = "sh", redacts = true
    public init() {}
    public func export(_ items: AnySequence<ExportItem>, to url: URL) throws {
        let out = try Output(url)
        for i in items where i.exchange.proto.isHTTP { try out.write(Self.command(i.exchange, body: i.request) + "\n\n") }
    }
    public static func command(_ e: Exchange, body: Data) -> String {
        func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        // Brackets and braces in the address are meant as they are.
        var parts = ["curl --globoff -X \(q(e.method)) \(q(e.url))"]
        let skipped: Set<String> = ["host", "content-length", "transfer-encoding", "connection", "accept-encoding", "content-encoding"]
        parts += e.request.headers.filter { !skipped.contains($0.name.lowercased()) && !$0.name.hasPrefix(":") }.map { "-H \(q("\($0.name): \($0.value)"))" }
        if !body.isEmpty {
            // A shell drops zero bytes.
            if !body.contains(0), let text = String(data: body, encoding: .utf8) { parts.append("--data-raw \(q(text))") }
            else { return "echo \(body.base64EncodedString()) | base64 -D | " + (parts + ["--data-binary @-"]).joined(separator: " \\\n  ") }
        }
        return (parts + ["--compressed"]).joined(separator: " \\\n  ")
    }
}

/// Safe, unique file names for names that came from the network.
struct UniqueNames {
    private var used: Set<String> = ["manifest.json"]
    mutating func next(_ raw: String, ext: String? = nil) -> String {
        var name = String((raw as NSString).lastPathComponent.map { "/\\:\0\n\r".contains($0) ? "_" : $0 }.prefix(120))
        while name.hasPrefix(".") { name.removeFirst() }
        if name.isEmpty { name = "file" }
        if let ext { name += "." + ext }
        let base = (name as NSString).deletingPathExtension, tail = (name as NSString).pathExtension
        var candidate = name, n = 2
        while !used.insert(candidate.lowercased()).inserted { candidate = "\(base) \(n)" + (tail.isEmpty ? "" : ".\(tail)"); n += 1 }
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
            return o["encoding"] as? String == "base64" ? Data(base64Encoded: text) ?? Data() : Data(text.utf8)
        }
        var count = 0
        for entry in entries {
            guard let q = entry["request"] as? [String: Any], let r = entry["response"] as? [String: Any],
                  let text = q["url"] as? String, let u = URLComponents(string: text) else { continue }
            var e = Exchange(flowID: UUID(), source: TrafficSource(name: entry["_app"] as? String ?? "Imported"),
                             proto: (q["httpVersion"] as? String ?? "").contains("2") ? .http2 : .http1,
                             interception: u.scheme == "http" ? .plaintext : .decrypted, scheme: u.scheme ?? "https", host: (u.host ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
                             port: u.port ?? (u.scheme == "http" ? 80 : 443), method: q["method"] as? String ?? "GET",
                             target: (u.percentEncodedPath.isEmpty ? "/" : u.percentEncodedPath) + (u.percentEncodedQuery.map { "?" + $0 } ?? ""))
            let started = entry["startedDateTime"] as? String ?? ""
            e.startedAt = f.date(from: started) ?? plain.date(from: started) ?? Date()
            e.endedAt = e.startedAt.addingTimeInterval(min(max(0, entry["time"] as? Double ?? 0), 1e10) / 1000)
            e.status = r["status"] as? Int
            e.statusText = r["statusText"] as? String
            // Bodies in a HAR are already decoded.
            e.request.headers = headers(q["headers"]).filter { $0.name.lowercased() != "content-encoding" }
            e.response.headers = headers(r["headers"]).filter { $0.name.lowercased() != "content-encoding" }
            let sent = bytes(q["postData"]), got = bytes(r["content"])
            e.request.bodySize = sent.count
            e.response.bodySize = got.count
            try AnalyzerRegistry.finish(&e, request: sent, response: got, store: store)
            count += 1
        }
        return count
    }
}
