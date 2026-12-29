import Foundation
import InspectorCore
import UniformTypeIdentifiers

/// Filters as agents read and write them: the text of the search bar, or a tree for what it cannot say.
enum FilterCoding {
    static func decode(_ v: JSONValue?) throws -> FilterNode {
        guard let v else { return .everything }
        let node = try read(v)
        for c in node.conditions where c.op == .matches && RegexCache.regex(c.value) == nil { throw AgentError("Not a regular expression: \(c.value)") }
        return node
    }

    private static func read(_ v: JSONValue) throws -> FilterNode {
        if let text = v.string { return try query(text) }
        guard let o = v.object else { throw AgentError("A filter is a text such as \"host:example.com status:5xx\", or an object") }
        let keys = Set(o.keys), group = keys.intersection(["all", "any", "not"])
        let extra = group.isEmpty ? keys.subtracting(["field", "op", "value", "key", "negated"]) : keys.count > 1 ? keys : []
        guard extra.isEmpty else { throw AgentError("These do not go together in one filter object: \(keys.sorted().joined(separator: ", ")). Each of all, any and not stands alone in its object; a condition has field, op, value, key, negated.") }
        if let n = o["negated"], n != .null, n.bool == nil { throw AgentError("negated is true or false") }
        if let list = o["all"]?.array { return .all(try list.map(read)) }
        if let list = o["any"]?.array { return .any(try list.map(read)) }
        if let inner = o["not"] { return .not(try read(inner)) }
        guard let name = o["field"]?.string, let field = FilterField.allCases.first(where: { $0.rawValue.lowercased() == name.lowercased() }) else {
            throw AgentError("A filter object is {\"all\": […]}, {\"any\": […]}, {\"not\": …} or {\"field\", \"op\", \"value\", \"key\"}. Fields: \(FilterField.allCases.map(\.rawValue).joined(separator: ", "))")
        }
        // Null is as good as left out.
        func text(_ key: String) -> String? { v[key].map { $0.string ?? $0.text() } }
        let opName = text("op") ?? "contains"
        guard let op = FilterOp(rawValue: opName) else { throw AgentError("No operator “\(opName)”. There are: \(FilterOp.allCases.map(\.rawValue).joined(separator: ", "))") }
        let value = text("value") ?? ""
        // As in the search bar: 2xx is every status that begins with 2.
        if field == .status, op == .contains || op == .equals, value.range(of: "^[1-9][xX]{2}$", options: .regularExpression) != nil {
            return .condition(FilterCondition(field, .matches, "^\(value.prefix(1))", negated: o["negated"]?.bool ?? false))
        }
        return .condition(FilterCondition(field, op, value, key: text("key") ?? "", negated: o["negated"]?.bool ?? false))
    }

    /// The search bar takes anything it does not know for a word to search. A typing error of an agent must not go unnoticed like that.
    private static func query(_ text: String) throws -> FilterNode {
        let node = FilterQuery.parse(text)
        for c in node.conditions where c.field == .text {
            if ["AND", "NOT", "and", "&&", "||"].contains(c.value) || c.value.hasPrefix("(") { throw AgentError("“\(c.value)” is not part of the filter language. Conditions next to each other must all match, OR stands between two, a leading - negates. For anything nested use the object form.") }
            if let r = c.value.range(of: #"^[A-Za-z]+(\.[\w-]+)?:(?!//)"#, options: .regularExpression) {
                throw AgentError("No filter field “\(c.value[r].dropLast())”. Fields: \(FilterField.allCases.map(\.rawValue).joined(separator: ", ")). To search for this text itself use {\"field\": \"text\", \"value\": …}.")
            }
        }
        return node
    }

    static func encode(_ node: FilterNode) -> JSONValue {
        let simple = simplify(node)
        // Read as `decode` will: it refuses words that look like a typing error, such as localhost:8080.
        if let text = text(simple), let back = try? query(text), tree(simplify(back)) == tree(simple) { return .string(text) }
        return tree(simple)
    }

    private static func simplify(_ node: FilterNode) -> FilterNode {
        switch node {
        case .all(let list):
            let flat = list.map(simplify).flatMap { n -> [FilterNode] in if case .all(let inner) = n { return inner } else { return [n] } }
            return flat.count == 1 ? flat[0] : .all(flat)
        case .any(let list): return list.count == 1 ? simplify(list[0]) : .any(list.map(simplify))
        case .not(let inner): return .not(simplify(inner))
        case .condition: return node
        }
    }

    private static func tree(_ node: FilterNode) -> JSONValue {
        switch node {
        case .all(let list): return ["all": .array(list.map(tree))]
        case .any(let list): return ["any": .array(list.map(tree))]
        case .not(let inner): return ["not": tree(inner)]
        case .condition(let c):
            var o: [String: JSONValue] = ["field": .string(c.field.rawValue), "op": .string(c.op.rawValue)]
            if c.op != .exists { o["value"] = .string(c.value) }
            if !c.key.isEmpty { o["key"] = .string(c.key) }
            if c.negated { o["negated"] = true }
            return .object(o)
        }
    }

    /// Nil when the search bar has no words for it. What it cannot tell apart is found by reading the text back.
    private static func text(_ node: FilterNode) -> String? {
        switch node {
        case .condition(let c): return token(c)
        case .all(let list):
            let parts = list.map(text)
            return parts.contains { $0 == nil } ? nil : parts.compactMap { $0 }.joined(separator: " ")
        case .any(let list):
            let parts = list.map { n -> String? in if case .condition(let c) = n { return token(c) } else { return nil } }
            return parts.contains { $0 == nil } ? nil : parts.compactMap { $0 }.joined(separator: " OR ")
        case .not: return nil
        }
    }

    private static func token(_ c: FilterCondition) -> String? {
        guard !c.value.contains("\"") else { return nil }
        var out: String
        if c.field == .text { out = c.value } else {
            let value: String
            switch c.op {
            case .exists: value = "*"
            case .greater: value = ">=" + c.value
            case .less: value = "<=" + c.value
            case .matches: value = "/\(c.value)/"
            case .equals: value = c.field == .host || c.field == .method ? c.value : "=" + c.value
            case .contains: value = c.value
            case .hasPrefix, .hasSuffix: return nil
            }
            out = c.field.rawValue + (c.key.isEmpty ? "" : "." + c.key) + ":" + value
        }
        if out.contains(where: \.isWhitespace) { out = "\"\(out)\"" }
        return (c.negated ? "-" : "") + out
    }
}

/// Rule actions as flat objects: `{"type": "set_header", "name": "X-Debug", "value": "1"}`.
enum ActionCoding {
    static let help = """
    set_method{method} redirect{host,port?} replace_in_url{find,with,regex?} set_query{name,value} set_header{name,value} remove_header{name} \
    set_cookie{name,value} set_json{path,value} replace_in_body{find,with,regex?} set_body{body|body_base64} set_body_from_file{path} set_status{status} \
    respond{status?,content_type?,body|body_base64} respond_with_file{path,status?} block{how?: reset|hang} delay{milliseconds}
    """

    /// What each action takes: read from the text agents get, so that the two cannot differ.
    private static let fields: [String: [String]] = Dictionary(uniqueKeysWithValues: help.matches(of: #/(\w+)\{([^}]*)\}/#).map { m in
        (String(m.1), m.2.split(whereSeparator: { ",|".contains($0) }).compactMap { part in
            let name = part.trimmingCharacters(in: .whitespaces).prefix { $0.isLetter || $0 == "_" || $0.isNumber }
            return name.isEmpty ? nil : String(name)
        })
    })

    static func encode(_ a: RuleAction) -> JSONValue {
        func o(_ type: String, _ fields: [String: JSONValue]) -> JSONValue { .object(fields.merging(["type": .string(type)]) { a, _ in a }) }
        switch a {
        case .setMethod(let m): return o("set_method", ["method": .string(m)])
        case let .redirect(host, port): return o("redirect", ["host": .string(host)].merging(port.map { ["port": .int($0)] } ?? [:]) { a, _ in a })
        case let .replaceInURL(find, with, regex): return o("replace_in_url", ["find": .string(find), "with": .string(with), "regex": .bool(regex)])
        case let .setQuery(name, v): return o("set_query", ["name": .string(name), "value": .string(v)])
        case let .setHeader(name, v): return o("set_header", ["name": .string(name), "value": .string(v)])
        case .removeHeader(let name): return o("remove_header", ["name": .string(name)])
        case let .setCookie(name, v): return o("set_cookie", ["name": .string(name), "value": .string(v)])
        case let .setJSON(path, v):
            return o("set_json", ["path": .string(path), "value": (try? JSONValue(parsing: Data(v.utf8))) ?? .string(v)])
        case let .replaceInBody(find, with, regex): return o("replace_in_body", ["find": .string(find), "with": .string(with), "regex": .bool(regex)])
        case .setBody(let b): return o("set_body", ["body": .string(b)])
        case .setBodyFromFile(let path): return o("set_body_from_file", ["path": .string(path)])
        case .setStatus(let s): return o("set_status", ["status": .int(s)])
        case let .respond(status, type, b): return o("respond", ["status": .int(status), "content_type": .string(type), "body": .string(b)])
        case let .respondWithFile(path, status): return o("respond_with_file", ["path": .string(path), "status": .int(status)])
        case .block(let kind): return o("block", ["how": .string(kind.rawValue)])
        case .delay(let ms): return o("delay", ["milliseconds": .int(ms)])
        }
    }

    /// `known`: files the user's own rules already read.
    static func decode(_ v: JSONValue, knownFiles known: Set<String>) throws -> RuleAction {
        guard let type = v["type"]?.string else { throw AgentError("An action needs a type: \(help)") }
        guard let fields = fields[type] else { throw AgentError("No action “\(type)”. Actions: \(help)") }
        let unknown = Set((v.object ?? [:]).keys).subtracting(fields + ["type"])
        guard unknown.isEmpty else { throw AgentError("Action \(type) has no \(unknown.sorted().joined(separator: ", ")). Actions: \(help)") }
        func text(_ key: String) throws -> String {
            guard let x = v[key] else { throw AgentError("Action \(type) needs “\(key)”. Actions: \(help)") }
            return x.string ?? x.text()
        }
        func number(_ key: String, _ standard: Int? = nil) throws -> Int {
            guard let n = v[key] == nil ? standard : v[key]?.int else { throw AgentError("Action \(type) needs the number “\(key)”") }
            return n
        }
        func status(_ standard: Int? = 200) throws -> Int {
            let n = try number("status", standard)
            guard (100...999).contains(n) else { throw AgentError("Not a status code: \(n)") }
            return n
        }
        /// Bytes that are not text go into a file, which the rule reads.
        func file() throws -> String? {
            guard let encoded = v["body_base64"]?.string else { return nil }
            guard let data = Data(base64Encoded: encoded) else { throw AgentError("body_base64 is not base64") }
            var name = "body-\(UUID().uuidString)"
            // The rule tells the type from the bytes, or from the name where they say little.
            if let type = v["content_type"]?.string {
                let plain = type.split(separator: ";").first.map(String.init) ?? type
                if let ext = UTType(mimeType: plain)?.preferredFilenameExtension { name += "." + ext }
                guard FileInspector.type(of: data, at: name).caseInsensitiveCompare(plain) == .orderedSame || plain == "application/octet-stream" else {
                    throw AgentError("These bytes cannot be answered as \(plain). Give text as body, or leave content_type out.")
                }
            }
            let url = InspectorPaths.agentFiles.appendingPathComponent(name)
            try data.write(to: url)
            return url.path
        }
        if v["regex"] != nil, v["regex"]?.bool == nil { throw AgentError("regex is true or false") }
        let regex = v["regex"]?.bool ?? false
        func pattern() throws -> String {
            let p = try text("find")
            if regex, RegexCache.regex(p) == nil { throw AgentError("Not a regular expression: \(p)") }
            return p
        }
        switch type {
        case "set_method": return .setMethod(try AgentTools.method(try text("method")))
        case "redirect":
            let port = v["port"] == nil ? nil : try number("port")
            guard port.map({ (1...65535).contains($0) }) ?? true else { throw AgentError("Ports are 1 to 65535") }
            let host = try text("host")
            guard !host.contains("/"), host.filter({ $0 == ":" }).count != 1 else { throw AgentError("redirect: host is only a name or an address, such as staging.example.com; the port goes into port") }
            return .redirect(host: host, port: port)
        case "replace_in_url": return .replaceInURL(find: try pattern(), with: try text("with"), regex: regex)
        case "set_query": return .setQuery(name: try text("name"), value: try text("value"))
        case "set_header": return .setHeader(name: try text("name"), value: try text("value"))
        case "remove_header": return .removeHeader(name: try text("name"))
        case "set_cookie": return .setCookie(name: try text("name"), value: try text("value"))
        case "set_json":
            let path = try text("path")
            guard JSONPath.isSettable(path) else { throw AgentError("set_json: not a path to a field: “\(path)”. For example player.health, items.*.hp (every item) or **.health (at any depth)") }
            // null is a value here, and not the same as none.
            guard let value = v.object?["value"] else { throw AgentError("Action set_json needs “value”. Actions: \(help)") }
            // As JSON, so that the text "5" does not become the number.
            return .setJSON(path: path, value: value.text())
        case "replace_in_body": return .replaceInBody(find: try pattern(), with: try text("with"), regex: regex)
        case "set_body": return try file().map { .setBodyFromFile(path: $0) } ?? .setBody(try text("body"))
        case "set_body_from_file": return .setBodyFromFile(path: try checked(try text("path"), known))
        case "set_status": return .setStatus(try status(nil))
        case "respond":
            if let f = try file() { return .respondWithFile(path: f, status: try status()) }
            return .respond(status: try status(), contentType: v["content_type"]?.string ?? "application/json", body: v["body"] == nil ? "" : try text("body"))
        case "respond_with_file": return .respondWithFile(path: try checked(try text("path"), known), status: try status())
        case "block":
            guard let kind = BlockKind(rawValue: v["how"]?.string ?? "reset") else { throw AgentError("block: how is reset or hang") }
            return .block(kind)
        case "delay":
            let ms = try number("milliseconds")
            guard (0...600_000).contains(ms) else { throw AgentError("delay: 0 to 600000 milliseconds") }
            return .delay(milliseconds: ms)
        default: throw AgentError("No action “\(type)”. Actions: \(help)")
        }
    }

    /// Traffic can hold text that talks an agent into things. A rule that sends any file of this Mac to a server would be the worst of them.
    static func checked(_ path: String, _ known: Set<String>) throws -> String {
        if known.contains(path) { return path }
        let folder = InspectorPaths.agentFiles.resolvingSymlinksInPath().path
        let url = path.hasPrefix("/") || path.hasPrefix("~") ? URL(fileURLWithPath: (path as NSString).expandingTildeInPath) : InspectorPaths.agentFiles.appendingPathComponent(path)
        let real = url.resolvingSymlinksInPath().path
        guard real.hasPrefix(folder + "/") else { throw AgentError("Rules made by agents read files only from \(folder). Put the file there, or use body_base64.") }
        guard FileManager.default.fileExists(atPath: real) else { throw AgentError("There is no file \(real)") }
        return real
    }

    static func files(of rules: [Rule]) -> Set<String> {
        Set(rules.flatMap(\.actions).compactMap(\.file))
    }
}

/// The settings of a profile, as one object that can be changed in part.
enum SettingsCoding {
    /// Rules and breakpoints have tools of their own; so has the list of apps, which is shown but not changed here.
    private static let hidden = ["id", "rules", "breakpoints"]

    static func encode(_ p: Profile) throws -> JSONValue {
        guard var o = try JSONValue(encoding: p).object else { return .null }
        hidden.forEach { o[$0] = nil }
        o["filter"] = FilterCoding.encode(p.filter)
        if var c = o["conditions"]?.object { c["scope"] = FilterCoding.encode(p.conditions.scope); o["conditions"] = .object(c) }
        o["savedFilters"] = .array(p.savedFilters.map { ["name": .string($0.name), "query": .string($0.query), "filter": FilterCoding.encode($0.node)] })
        return .object(o)
    }

    static func apply(_ patch: JSONValue, to p: Profile) throws -> Profile {
        guard case .object = patch else { throw AgentError("settings is an object with only what is to change, for example {\"tls\": {\"http2\": false}}") }
        if patch["scope"]?.object?["apps"] != nil { throw AgentError("Use choose_apps for the list of apps") }
        let current = try encode(p), defaults = try encode(Profile(name: p.name))
        try check(patch, against: defaults, path: "")
        guard var o = current.merged(with: patch, defaults: defaults).object else { return p }
        // Back to the form the profile is stored in.
        o["filter"] = nil
        o["savedFilters"] = nil
        if var c = o["conditions"]?.object { c["scope"] = nil; o["conditions"] = .object(c) }
        if var i = o["ingress"]?.object, let ports = i["reversePorts"]?.array {
            i["reversePorts"] = .array(ports.map { r in .object((r.object ?? [:]).merging(["id": .string(UUID().uuidString)]) { a, _ in a }) })
            o["ingress"] = .object(i)
        }
        var new: Profile
        do { new = try JSONValue.object(o).decoded(Profile.self) } catch let e as DecodingError { throw AgentError(describe(e)) }
        // The apps too: `scope: null` is about the rest of the group.
        (new.id, new.rules, new.breakpoints, new.scope.apps) = (p.id, p.rules, p.breakpoints, p.scope.apps)
        func filter(_ v: JSONValue?, _ now: FilterNode) throws -> FilterNode { try v.map { try FilterCoding.decode($0 == .null ? nil : $0) } ?? now }
        new.filter = try filter(patch.object?["filter"], p.filter)
        new.conditions.scope = try filter(patch.object?["conditions"] == .null ? .null : patch["conditions"]?.object?["scope"], p.conditions.scope)
        if let bad = new.conditions.scope.conditions.first(where: { !$0.field.isConnectionLevel }) {
            throw AgentError("conditions.scope works on connections: only \(FilterField.allCases.filter(\.isConnectionLevel).map(\.rawValue).joined(separator: ", ")), not \(bad.field.rawValue)")
        }
        if let list = patch["savedFilters"], list.array == nil { throw AgentError("savedFilters is a list of {\"name\", \"query\", \"filter\"}") }
        new.savedFilters = try patch.object?["savedFilters"].map { list in
            try (list.array ?? []).map { SavedFilter(name: $0["name"]?.string ?? "Filter", query: $0["query"]?.string ?? "", node: try FilterCoding.decode($0["filter"])) }
        } ?? p.savedFilters
        try validate(new)
        return new
    }

    /// Names that do not exist would be dropped in silence.
    private static func check(_ patch: JSONValue, against known: JSONValue, path: String) throws {
        guard case .object(let changes) = patch, case .object(let there) = known else { return }
        for (k, v) in changes {
            guard let next = there[k] else { throw AgentError("No setting “\(path)\(k)”. There are: \(there.keys.sorted().map { path + $0 }.joined(separator: ", "))") }
            if k != "filter", !(k == "scope" && path == "conditions.") { try check(v, against: next, path: path + k + ".") }
        }
    }

    private static func validate(_ p: Profile) throws {
        func need(_ ok: Bool, _ message: String) throws { if !ok { throw AgentError(message) } }
        try need(!p.name.trimmingCharacters(in: .whitespaces).isEmpty, "A profile needs a name")
        let ports = [p.ingress.wireGuardPort] + p.ingress.reversePorts.flatMap { [$0.localPort, $0.port] } + p.scope.ports
        try need(ports.allSatisfy { (1...65535).contains($0) } && (0...65535).contains(p.ingress.proxyPort), "Ports are 1 to 65535")
        let c = p.conditions
        try need((0...100).contains(c.lossPercent) && (0...100).contains(c.resetPercent), "Percentages are 0 to 100")
        try need([c.latencyMS, c.jitterMS, c.downKbps, c.upKbps, c.outageEvery, c.outageSeconds, p.storage.keepSessionsDays].allSatisfy { (0...10_000_000).contains($0) }, "Numbers are 0 or more")
        try need((1...1024).contains(p.storage.maxBodyMB), "storage.maxBodyMB is 1 to 1024")
        try need((5...3600).contains(p.breakpointTimeout), "breakpointTimeout is 5 to 3600 seconds")
    }

    static func describe(_ e: DecodingError) -> String {
        let c: DecodingError.Context
        switch e {
        case .typeMismatch(_, let x), .valueNotFound(_, let x), .keyNotFound(_, let x), .dataCorrupted(let x): c = x
        @unknown default: return "Not valid"
        }
        let path = c.codingPath.map { $0.intValue.map(String.init) ?? $0.stringValue }.joined(separator: ".")
        return "\(path.isEmpty ? "" : path + ": ")\(c.debugDescription)"
    }
}
