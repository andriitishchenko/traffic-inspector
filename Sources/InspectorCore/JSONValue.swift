import Foundation

/// Any JSON, for reading and passing on without a type of its own.
public enum JSONValue: Codable, Hashable, Sendable {
    case null, bool(Bool), int(Int), double(Double), string(String), array([JSONValue]), object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Int.self) { self = .int(v) }
        else if let v = try? c.decode(Double.self) { self = .double(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .int(let v): try c.encode(v)
        case .double(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }

    public init(parsing data: Data) throws {
        guard !Self.isTooDeep(data) else { throw StoreError("The JSON is nested too deeply") }
        self = try JSONDecoder().decode(JSONValue.self, from: data)
    }
    /// JSON of the traffic as Foundation's own objects. Its parser too needs a stack that grows with the depth.
    public static func objects(_ data: Data, _ options: JSONSerialization.ReadingOptions = []) -> Any? {
        isTooDeep(data) ? nil : try? JSONSerialization.jsonObject(with: data, options: options)
    }
    /// Going through JSON level by level, 150 of them can fill the small stack of a background thread, and that ends the program: what a server
    /// sends must not be able to.
    private static func isTooDeep(_ data: Data) -> Bool {
        data.withUnsafeBytes { bytes in
            // UTF-16 and UTF-32: which byte of a character says it, when the others are zero. JSON begins with a mark or an ASCII character.
            let head = [UInt8](bytes.prefix(4)) + [1, 1, 1, 1], width: Int, low: Int
            switch (head[0], head[1], head[2], head[3]) {
            case (0xFF, 0xFE, 0, 0), (1..., 0, 0, 0): (width, low) = (4, 0)
            case (0, 0, 0xFE, 0xFF), (0, 0, 0, _): (width, low) = (4, 3)
            case (0xFF, 0xFE, _, _), (1..., 0, _, _): (width, low) = (2, 0)
            case (0xFE, 0xFF, _, _), (0, _, _, _): (width, low) = (2, 1)
            default: (width, low) = (1, 0)
            }
            var depth = 0, inText = false, isEscaped = false, i = 0
            while i + width <= bytes.count {
                defer { i += width }
                if isEscaped { isEscaped = false; continue }
                if width > 1, (0..<width).contains(where: { $0 != low && bytes[i + $0] != 0 }) { continue }
                switch bytes[i + low] {
                case 0x5C: isEscaped = inText
                case 0x22: inText.toggle()
                case 0x5B, 0x7B: if !inText { depth += 1; if depth > 100 { return true } }
                case 0x5D, 0x7D: if !inText { depth -= 1 }
                default: break
                }
            }
            return false
        }
    }
    /// Another type's JSON.
    public init<T: Encodable>(encoding value: T) throws { try self.init(parsing: JSONEncoder().encode(value)) }
    public func decoded<T: Decodable>(_ type: T.Type) throws -> T { try JSONDecoder().decode(type, from: JSONEncoder().encode(self)) }

    public func text(pretty: Bool = false) -> String {
        let e = JSONEncoder()
        e.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes] : [.sortedKeys, .withoutEscapingSlashes]
        return (try? e.encode(self)).map { String(decoding: $0, as: UTF8.self) } ?? "null"
    }

    public subscript(_ key: String) -> JSONValue? {
        guard case .object(let o) = self, let v = o[key], v != .null else { return nil }
        return v
    }
    public var string: String? { if case .string(let v) = self { return v } else { return nil } }
    public var bool: Bool? { if case .bool(let v) = self { return v } else { return nil } }
    public var int: Int? {
        switch self {
        case .int(let v): return v
        case .double(let v): return Int(exactly: v)
        default: return nil
        }
    }
    public var array: [JSONValue]? { if case .array(let v) = self { return v } else { return nil } }
    public var object: [String: JSONValue]? { if case .object(let v) = self { return v } else { return nil } }

    /// Changes only what `patch` names (RFC 7396); null brings back `defaults`' value.
    public func merged(with patch: JSONValue, defaults: JSONValue) -> JSONValue {
        guard case .object(let changes) = patch, case .object(var out) = self else { return patch }
        for (k, v) in changes { out[k] = v == .null ? defaults[k] : (out[k] ?? .object([:])).merged(with: v, defaults: defaults[k] ?? .null) }
        return .object(out)
    }
}

extension JSONValue: ExpressibleByStringLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral {
    public init(stringLiteral v: String) { self = .string(v) }
    public init(booleanLiteral v: Bool) { self = .bool(v) }
    public init(integerLiteral v: Int) { self = .int(v) }
    public init(arrayLiteral v: JSONValue...) { self = .array(v) }
    public init(dictionaryLiteral v: (String, JSONValue)...) { self = .object(Dictionary(v) { $1 }) }
}
