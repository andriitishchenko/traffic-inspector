import Foundation
import InspectorCore

/// The Model Context Protocol, over any channel that carries one JSON message per line. The tools run elsewhere: `call`.
public final class MCPServer: Sendable {
    /// On the main actor, where the tools are: calls begin there in the order they came.
    public typealias Caller = @MainActor @Sendable (_ tool: String, _ arguments: JSONValue, _ client: String) async -> ToolResult
    private static let versions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
    private let call: Caller
    private let client = Guarded("MCP client")

    public init(call: @escaping Caller) { self.call = call }

    /// The answer to one message; nil when there is none to give.
    @MainActor public func answer(_ line: Data) async -> Data? {
        guard let message = try? JSONValue(parsing: line) else { return Self.failure(.null, -32700, "Not JSON, or nested too deeply") }
        // Several at once, as version 2025-03-26 allows.
        if let batch = message.array, !batch.isEmpty {
            var answers: [JSONValue] = []
            for m in batch { if let a = await answer(m), let v = try? JSONValue(parsing: a) { answers.append(v) } }
            return answers.isEmpty ? nil : Data(JSONValue.array(answers).text().utf8)
        }
        return await answer(message)
    }

    @MainActor private func answer(_ message: JSONValue) async -> Data? {
        guard let method = message["method"]?.string else {
            // Answers to requests we never make, or nonsense.
            return message.object?["result"] != nil || message.object?["error"] != nil ? nil : Self.failure(message["id"] ?? .null, -32600, "Not a request")
        }
        guard let id = message["id"] else { return nil }
        let p = message["params"] ?? [:]
        switch method {
        case "initialize":
            if let name = p["clientInfo"]?["name"]?.string { client.value = String(name.prefix(60)) }
            let asked = p["protocolVersion"]?.string ?? ""
            return Self.success(id, ["protocolVersion": .string(Self.versions.contains(asked) ? asked : Self.versions[0]), "capabilities": ["tools": [:], "resources": [:], "prompts": [:]],
                                     "serverInfo": ["name": "traffic-inspector", "title": "Traffic Inspector", "version": "1.0.0"], "instructions": .string(AgentGuide.instructions)])
        case "ping": return Self.success(id, [:])
        case "tools/list": return Self.success(id, ["tools": .array(AgentTool.all.map(\.json))])
        case "tools/call":
            guard let name = p["name"]?.string, AgentTool.named(name) != nil else { return Self.failure(id, -32602, "No such tool") }
            let r = await call(name, p["arguments"] ?? [:], client.value)
            return Self.success(id, ["content": [["type": "text", "text": .string(r.text)]], "isError": .bool(r.isError)])
        case "resources/list":
            return Self.success(id, ["resources": [["uri": "traffic-inspector://guide", "name": "guide", "title": "How to use Traffic Inspector", "mimeType": "text/markdown"]]])
        case "resources/templates/list": return Self.success(id, ["resourceTemplates": []])
        case "resources/read":
            guard let uri = p["uri"]?.string, uri == "traffic-inspector://guide" else { return Self.failure(id, -32002, "No such resource") }
            return Self.success(id, ["contents": [["uri": .string(uri), "mimeType": "text/markdown", "text": .string(AgentGuide.text)]]])
        case "prompts/list":
            return Self.success(id, ["prompts": [["name": "inspect_app", "title": "Inspect an app's traffic", "description": "Capture an app and analyse what it sends and receives",
                                                  "arguments": [["name": "app", "description": "Name, bundle ID or path", "required": true], ["name": "question", "description": "What to find out", "required": false]]]]])
        case "prompts/get":
            guard p["name"]?.string == "inspect_app", let app = p["arguments"]?["app"]?.string else { return Self.failure(id, -32602, "No such prompt, or no app named") }
            let question = p["arguments"]?["question"]?.string ?? "which servers it talks to, what it sends them, what fails, and whether sensitive data leaves the Mac"
            return Self.success(id, ["messages": [["role": "user", "content": ["type": "text", "text": .string("Use Traffic Inspector to capture the traffic of “\(app)” and find out: \(question). Read its guide first. Tell me when I have to confirm or do something. Stop capturing at the end and report with the IDs of the exchanges that show it.")]]]])
        default: return Self.failure(id, -32601, "No method \(method)")
        }
    }

    private static func success(_ id: JSONValue, _ result: JSONValue) -> Data { Data(JSONValue.object(["jsonrpc": "2.0", "id": id, "result": result]).text().utf8) }
    private static func failure(_ id: JSONValue, _ code: Int, _ message: String) -> Data {
        Data(JSONValue.object(["jsonrpc": "2.0", "id": id, "error": ["code": .int(code), "message": .string(message)]]).text().utf8)
    }

    /// Serves standard input and output until the input ends. Messages begin in the order they come and are answered side by side: a call that waits does not hold up the others.
    public func serveStandardIO() async { await serve(.standardInput, .standardOutput) }
    func serve(_ input: FileHandle, _ out: FileHandle) async {
        let output = Output(out)
        await withTaskGroup(of: Void.self) { group in
            for await line in Self.lines(input) where !line.isEmpty {
                let answering = Task { @MainActor in if let a = await self.answer(line) { output.write(a) } }
                group.addTask { await answering.value }
            }
            // Whoever started us is gone, or has said all it had to say: calls under way still get their answer.
            await group.waitForAll()
        }
    }

    private final class Output: @unchecked Sendable {
        private let lock = NSLock(), handle: FileHandle
        init(_ handle: FileHandle) { self.handle = handle }
        func write(_ d: Data) { lock.withLock { try? handle.write(contentsOf: d + [0x0A]) } }
    }

    static func lines(_ handle: FileHandle) -> AsyncStream<Data> {
        AsyncStream { c in
            Thread.detachNewThread {
                var rest = Data()
                while true {
                    let part = handle.availableData
                    if part.isEmpty { break }
                    // Only what is new is searched: a long message comes in thousands of parts.
                    var new = part[...]
                    while let end = new.firstIndex(of: 0x0A) {
                        c.yield(rest + new[..<end])
                        rest = Data()
                        new = new[(end + 1)...]
                    }
                    rest.append(new)
                }
                if !rest.isEmpty { c.yield(rest) }
                c.finish()
            }
        }
    }
}
