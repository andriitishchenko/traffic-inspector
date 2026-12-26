import Foundation
import InspectorCore

/// Traffic as agents see it: short, with secrets replaced when the user wants that. Everything an agent is shown of an exchange comes from here.
struct Render: Sendable {
    var hides: Bool

    /// Enough of the ID to be unique, at half its length.
    static func id(_ id: UUID) -> String { String(id.uuidString.prefix(13)) }
    static func time(_ d: Date) -> String { d.formatted(.iso8601.year().month().day().time(includingFractionalSeconds: true).timeZone(separator: .omitted)) }

    func url(_ s: String) -> String { hides ? Redactor.url(s) : s }
    func text(_ s: String) -> String { hides ? Redactor.text(s) : s }
    private func fields(_ h: [Header]) -> [Header] { hides ? Redactor.redact(h) : h }
    func headers(_ h: [Header]) -> JSONValue { .array(fields(h).map { .string("\($0.name): \($0.value)") }) }
    /// A stored body; the password of a protocol that is not HTTP is hidden here, as only the exchange tells which protocol it is.
    func stored(_ e: Exchange, _ side: Side, _ store: SessionStore, original: Bool = false) -> Data {
        let d = store.body(e, side, original: original)
        return hides && side == .request ? Redactor.sent(d, of: e) : d
    }
    func body(_ d: Data, type: String?) -> Data { hides ? Redactor.body(d, contentType: type) : d }
    /// The body, and the type to read it as: where a secret was replaced, it is UTF-8 now.
    private func readable(_ d: Data, type: String?) -> (Data, String?) {
        let shown = body(d, type: type)
        return (shown, shown == d ? type : nil)
    }
    func plainText(_ d: Data, type: String?) -> String? { let (shown, type) = readable(d, type: type); return TextDecoding.string(shown, contentType: type) }

    static func cut(_ s: String, _ limit: Int, from offset: Int = 0) -> (text: String, total: Int, more: Bool) {
        let total = s.count, part = String(s.dropFirst(offset).prefix(limit))
        return (part, total, offset + part.count < total)
    }

    func row(_ e: Exchange) -> JSONValue {
        var o: [String: JSONValue] = ["id": .string(Self.id(e.id)), "at": .string(Self.time(e.startedAt)), "app": .string(e.source.name), "method": .string(e.method),
                                      "url": .string(Self.cut(url(e.url), 300).text), "sent": .int(e.request.bodySize), "received": .int(e.response.bodySize)]
        if let s = e.status { o["status"] = .int(s) }
        if let t = e.response.contentType?.split(separator: ";").first { o["type"] = .string(String(t)) }
        if let ms = e.milliseconds { o["ms"] = .int(ms) } else { o["unfinished"] = true }
        if e.interception != .decrypted { o["interception"] = .string(e.interception.rawValue) }
        if let d = e.source.device { o["device"] = .string(d) }
        if let m = e.mail { o["mail"] = ["from": .string(m.from), "to": .array(m.to.map { .string($0) }), "subject": .string(m.subject)] }
        if let x = e.error { o["error"] = .string(x) }
        if let a = e.api {
            if let c = a.chain { o["chain"] = .string(text(c)) }
            o["api"] = .string(text([a.format, a.operation].compactMap { $0 }.joined(separator: ": ")))
            if let x = a.error { o["api_error"] = .string(text(x)) }
        }
        if let n = NoiseKind.of(e) { o["noise"] = .string(n.rawValue) }
        if !e.findings.isEmpty { o["sensitive"] = .array(e.findings.map { .string($0) }) }
        if !e.appliedRules.isEmpty { o["rules"] = .array(e.appliedRules.map { .string($0) }) }
        if e.flagged { o["flagged"] = true }
        if let c = e.comment { o["comment"] = .string(c) }
        return .object(o)
    }

    /// The body as text, and what it is when it is not text.
    func bodyText(_ e: Exchange, _ side: Side, _ data: Data, type: String?) -> String {
        if e.proto.isMail { return text(SearchText.body(e, side: side, body: data)) }
        let (shown, shownType) = readable(data, type: type)
        let kind = type?.lowercased() ?? ""
        if kind.hasPrefix("text/event-stream"), let t = EventStream.describe(shown) { return text(t) }
        if e.proto == .dns || kind.hasPrefix("application/dns-message"), let t = DNSPacket(data)?.text { return text(t) }
        if let t = TextDecoding.pretty(shown, contentType: shownType) { return t }
        if kind.contains("grpc"), let t = Protobuf.describeGRPC(data, encoding: e.message(side).headers.first("grpc-encoding")) { return text(t) }
        if kind.contains("protobuf"), let t = Protobuf.describe(data) { return text(t) }
        return "<\(data.count) bytes, \(FileInspector.detectType(data))>"
    }

    private func bodyJSON(_ e: Exchange, _ side: Side, _ store: SessionStore, _ limit: Int) -> JSONValue? {
        let data = stored(e, side, store)
        guard !data.isEmpty else { return nil }
        let part = Self.cut(bodyText(e, side, data, type: e.message(side).contentType), limit)
        var o: [String: JSONValue] = ["text": .string(part.text)]
        if part.more { o["cut"] = .string("\(part.total) characters in all; get_body has the rest") }
        if e.message(side).truncated { o["not_all_recorded"] = true }
        return .object(o)
    }

    func exchange(_ e: Exchange, _ store: SessionStore, limit: Int) -> JSONValue {
        guard case .object(var o) = row(e) else { return .null }
        o["id"] = .string(Self.id(e.id))
        o["url"] = .string(url(e.url))
        o["protocol"] = .string(e.proto.rawValue)
        o["interception"] = .string(e.interception.rawValue)
        o["process"] = .object(["pid": e.source.pid.map { .int(Int($0)) }, "bundle_id": e.source.bundleID.map { .string($0) }, "path": e.source.path.map { .string($0) }].compactMapValues { $0 })
        if let n = e.note { o["note"] = .string(n) }
        if let t = e.clientTLS { o["tls_app"] = .string(t) }
        if let t = e.serverTLS { o["tls_server"] = .string(t) }
        if let a = e.remoteAddress { o["server_address"] = .string(a) }
        for side in Side.allCases {
            let m = e.message(side)
            guard side == .request || e.status != nil || !m.headers.isEmpty || m.bodySize > 0 else { continue }
            var part: [String: JSONValue] = ["headers": headers(m.headers), "body_size": .int(m.bodySize)]
            if let b = bodyJSON(e, side, store, limit) { part["body"] = b }
            if !m.trailers.isEmpty { part["trailers"] = headers(m.trailers) }
            if let old = e.original(side) {
                part["changed_from"] = ["line": .string(url(old.line)), "headers": headers(old.headers), "body": .string("get_body with original: true")]
            }
            o[side.rawValue] = .object(part)
        }
        if !e.files.isEmpty {
            o["files"] = .array(e.files.map { f in
                .object(["id": .string(f.id), "name": .string(f.name), "type": .string(f.detectedType), "size": .int(f.size), "sha256": .string(f.sha256)]
                    .merging(f.contents.map { ["contents": .array($0.prefix(100).map { .string($0) })] } ?? [:]) { a, _ in a })
            })
        }
        let messages = store.frames(e.id), frames = messages.count
        let tokens = WebToken.find(in: e, request: store.body(e, .request), response: store.body(e, .response), frames: messages)
        if !tokens.isEmpty { o["web_tokens"] = .array(tokens.map { token($0, usedAt: e.startedAt) }) }
        // While secrets are hidden, what they were in is looked through without them.
        let shown = hides ? Redactor.exchange(e) : e
        func safe(_ side: Side) -> Data { body(stored(e, side, store), type: e.message(side).contentType) }
        let encoded = Encoded.find(in: shown, request: safe(.request), response: safe(.response))
        if !encoded.isEmpty {
            o["decoded"] = .array(encoded.prefix(20).map { v in
                var x: [String: JSONValue] = ["found_in": .string(text(v.place)), "encoding": .string(v.steps.joined(separator: ", ")), "type": .string(v.type), "size": .int(v.data.count)]
                if let t = FileInspector.text(body(v.data, type: v.type), type: v.type) { x["text"] = .string(Self.cut(text(t), 1000).text) }
                return .object(x)
            })
        }
        if frames > 0 { o["messages"] = .string("\(frames); get_body with format messages") }
        return .object(o)
    }

    /// A decoded JWT, without the token itself. While secrets are hidden, only what says nothing about the person: the other claims by name.
    private func token(_ t: WebToken, usedAt moment: Date) -> JSONValue {
        var o: [String: JSONValue] = ["found_in": .array(t.places.map { .string($0) }), "algorithm": .string(t.algorithm), "signature": "not checked: that needs the issuer's key"]
        if t.isEncrypted { o["encrypted"] = true }
        if let x = t.issuer { o["issuer"] = .string(url(x)) }
        if !t.audience.isEmpty { o["audience"] = .array(t.audience.map { .string(url($0)) }) }
        for (name, date) in [("issued", t.issuedAt), ("not_before", t.notBefore), ("expires", t.expiresAt)] { if let date { o[name] = .string(Self.time(date)) } }
        let warnings = t.warnings(usedAt: moment)
        if !warnings.isEmpty { o["warnings"] = .array(warnings.map { .string($0) }) }
        if hides { if !t.claims.isEmpty { o["claim_names"] = .array(t.claims.map { .string($0) }) } }
        else {
            o["header"] = (try? JSONValue(parsing: Data(t.header.utf8))) ?? .string(t.header)
            if let p = t.payload { o["claims"] = (try? JSONValue(parsing: Data(p.utf8))) ?? .string(p) }
        }
        return .object(o)
    }

    /// A conversation, one line a message; MQTT, STUN and RTP in words.
    func messages(_ frames: [Frame], of e: Exchange) -> String {
        Conversation.read(hides ? Redactor.frames(frames, of: e) : frames, of: e).map { m in
            let content: String
            if ["STUN", "DTLS", "RTP", "RTCP"].contains(m.kind) { content = m.summary } else {
                let data = m.data.isEmpty ? "" : plainText(m.data, type: nil) ?? HexDump.text(body(m.data, type: nil), limit: 256)
                // A packet without content says all in its fields, where secrets have names.
                let head = m.fields.map { String(decoding: body(Data($0.utf8), type: nil), as: UTF8.self).replacingOccurrences(of: "\n", with: ", ") } ?? (m.data.isEmpty ? text(m.summary) : "")
                content = [head, data].filter { !$0.isEmpty }.joined(separator: " ")
            }
            return "\(m.id) \(Self.time(m.at)) \(m.fromClient ? "app →" : "← server") \(m.kind): \(content)"
        }.joined(separator: "\n")
    }

    /// For comparing.
    func plain(_ e: Exchange, _ side: Side, _ store: SessionStore) -> String {
        let m = e.message(side)
        let first = side == .request ? "\(e.method) \(url(e.url))" : "\(e.status ?? 0) \(e.statusText ?? "")"
        return first + "\n" + fields(m.headers).map { "\($0.name): \($0.value)" }.sorted().joined(separator: "\n") + "\n\n" + bodyText(e, side, stored(e, side, store), type: m.contentType)
    }
}
