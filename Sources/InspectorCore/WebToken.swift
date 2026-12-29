import Foundation

/// A JSON Web Token (RFC 7519) found in an exchange. Its content is only encoded, so it can be read without a key; whether the
/// signature is right cannot be told without one.
public struct WebToken: Hashable, Sendable, Identifiable {
    public var id: String { raw }
    public let raw: String
    /// Where it was found: "Request header Authorization", "Response body: access_token".
    public internal(set) var places: [String]
    /// Indented JSON.
    public let header: String
    /// Indented JSON, or text; nil when it is encrypted.
    public let payload: String?
    public let algorithm: String
    public let type: String?
    public let issuer: String?, subject: String?, audience: [String]
    public let issuedAt: Date?, notBefore: Date?, expiresAt: Date?
    /// Names of everything in the payload.
    public let claims: [String]
    /// Five parts (JWE, RFC 7516): the content is really encrypted.
    public var isEncrypted: Bool { payload == nil }

    /// The start is that of `{"`.
    private static let expression = try! NSRegularExpression(pattern: #"(?<![A-Za-z0-9_-])e[wy][A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+)?"#)

    /// Nil when it only looks like one.
    public init?(_ raw: String, place: String = "") {
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 || parts.count == 5, let head = Self.decode(parts[0]), let h = JSONValue.objects(head) as? [String: Any],
              let algorithm = h["alg"] as? String else { return nil }
        var body: [String: Any] = [:]
        if parts.count == 3 {
            guard !parts[1].isEmpty, let d = Self.decode(parts[1]) else { return nil }
            body = JSONValue.objects(d) as? [String: Any] ?? [:]
            payload = TextDecoding.pretty(d) ?? HexDump.text(d, limit: 4096)
        } else { payload = nil }
        self.raw = raw
        places = place.isEmpty ? [] : [place]
        header = TextDecoding.pretty(head) ?? ""
        self.algorithm = algorithm
        type = h["typ"] as? String
        issuer = body["iss"] as? String
        subject = body["sub"] as? String
        audience = body["aud"] as? [String] ?? (body["aud"] as? String).map { [$0] } ?? []
        // Numbers only; some servers write them as text.
        func date(_ key: String) -> Date? {
            guard let n = (body[key] as? NSNumber)?.doubleValue ?? (body[key] as? String).flatMap(Double.init), n > 0, n < 1e14 else { return nil }
            // Milliseconds are a common mistake; as seconds they would be thousands of years away.
            return Date(timeIntervalSince1970: n > 1e11 ? n / 1000 : n)
        }
        issuedAt = date("iat")
        notBefore = date("nbf")
        expiresAt = date("exp")
        claims = body.keys.sorted()
    }

    private static func decode(_ s: String) -> Data? {
        let t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: t + String(repeating: "=", count: (4 - t.count % 4) % 4))
    }

    /// What is worth a look, for a token that was used at `moment`.
    public func warnings(usedAt moment: Date) -> [String] {
        var out: [String] = []
        if algorithm.lowercased() == "none" { out.append("Not signed (alg: none): anybody could have made it") }
        guard !isEncrypted else { return out }
        if let expiresAt {
            if expiresAt <= moment { out.append("Had expired when it was used") }
        } else { out.append("Never expires (no exp)") }
        // Clocks differ a little.
        if let notBefore, notBefore > moment.addingTimeInterval(60) { out.append("Not valid yet when it was used") }
        return out
    }

    /// All in one exchange, each once with every place it was in.
    public static func find(in e: Exchange, request: Data, response: Data, frames: [Frame] = []) -> [WebToken] {
        var out: [WebToken] = []
        func add(_ s: String, _ place: (String) -> String) {
            guard s.contains("."), s.contains("ey") || s.contains("ew") else { return }
            for m in expression.matches(in: s, range: NSRange(s.startIndex..., in: s)) {
                guard let r = Range(m.range, in: s) else { continue }
                let raw = String(s[r]), known = out.firstIndex { $0.raw == raw }
                if known == nil { guard out.count < 50, let t = WebToken(raw) else { continue }; out.append(t) }
                // The slow part, so only for real ones: a page may be full of what only looks like a token.
                let i = known ?? out.count - 1, name = place(field(before: s[..<r.lowerBound]) ?? "")
                if !out[i].places.contains(name) { out[i].places.append(name) }
            }
        }
        for item in e.queryItems { add(item.value) { _ in "URL parameter \(item.name)" } }
        for side in Side.allCases {
            let title = side == .request ? "Request" : "Response", m = e.message(side)
            for h in m.headers + m.trailers {
                let isCookie = ["cookie", "set-cookie"].contains(h.name.lowercased())
                add(h.value) { isCookie && !$0.isEmpty ? "\(title) cookie \($0)" : "\(title) header \(h.name)" }
            }
            let body = side == .request ? request : response
            guard !body.isEmpty else { continue }
            if m.contentType?.lowercased().contains("x-www-form-urlencoded") == true {
                for f in FormData.urlEncoded(String(decoding: body.prefix(limit), as: UTF8.self)) { add(f.value) { _ in "\(title) body: \(f.name)" } }
            } else if let s = TextDecoding.string(body.prefix(limit), contentType: m.contentType) ?? (body.count > limit ? String(decoding: body.prefix(limit), as: UTF8.self) : nil) {
                add(s) { $0.isEmpty ? "\(title) body" : "\(title) body: \($0)" }
            }
        }
        for f in frames.prefix(2000) where f.kind == "text" {
            add(String(decoding: f.data.prefix(limit), as: UTF8.self)) { ($0.isEmpty ? "" : "\($0) in ") + "message \(f.fromClient ? "from the app" : "from the server")" }
        }
        return out
    }
    private static let limit = 4 << 20

    /// The name in `"name": "` or `name=` right before a token.
    static func field(before s: Substring) -> String? {
        let near = String(s.suffix(100))
        guard let r = near.range(of: #"(?:\\?"([^"\\]{1,60})\\?"\s*:\s*\\?"|([A-Za-z0-9_.-]{1,60})=)(?:Bearer\s+)?$"#, options: [.regularExpression, .caseInsensitive]) else { return nil }
        let match = near[r]
        return match.contains(":") ? match.split(whereSeparator: { "\"\\".contains($0) }).first.map(String.init) : match.split(separator: "=").first.map(String.init)
    }
}
