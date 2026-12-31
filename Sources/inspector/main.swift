import Foundation
import InspectorAgent
import InspectorCore
import InspectorEngine

// What agents, scripts and terminals start. `inspector help` lists the ways.

setvbuf(stdout, nil, _IOLBF, 0)
signal(SIGPIPE, SIG_IGN)
let arguments = Array(CommandLine.arguments.dropFirst())
func option(_ name: String) -> String? {
    guard let i = arguments.firstIndex(of: name), i + 1 < arguments.count else { return nil }
    return arguments[i + 1]
}
func warn(_ message: String) { FileHandle.standardError.write(Data("inspector: \(message)\n".utf8)) }
func fail(_ message: String) -> Never { warn(message); exit(1) }

let help = """
usage: inspector mcp                          MCP server on standard input and output; controls the app, and opens it when needed
       inspector mcp --headless [--read-only] [--profile file.json] [--port n] [--all]
                                              the same with an engine of its own, without the app
       inspector call <tool> ['{…}' | -]      one tool, its arguments as JSON (- reads them from standard input)
       inspector tools [--json]               the tools and their arguments
       inspector guide                        how to use them
       inspector run [--profile file.json] [--port n] [--all] [--interventions] [--session file.tisession]
                                              the engine alone; prints one line per request
What agents may do is chosen in the app, on the page “AI agents”.
"""

/// A mistyped --read-only would otherwise give full control.
func checkOptions(_ flags: Set<String>, values: Set<String>) {
    var i = 1
    while i < arguments.count {
        if values.contains(arguments[i]) {
            guard i + 1 < arguments.count else { fail("\(arguments[i]) needs a value") }
            i += 2
        } else if flags.contains(arguments[i]) { i += 1 } else { fail("No option “\(arguments[i])”\n\(help)") }
    }
}

func startProfile() throws -> Profile {
    var profile = Profile(name: "Command line")
    if let path = option("--profile") { profile = try ProfileStore.decode(Data(contentsOf: URL(fileURLWithPath: path))) }
    if let text = option("--port") {
        guard let port = Int(text), (0...65535).contains(port) else { fail("--port needs a number up to 65535, not “\(text)”") }
        profile.ingress.proxyPort = port
    }
    if arguments.contains("--all") { profile.scope.mode = .all }
    return profile
}

/// Ctrl-C, or a polite kill.
func interrupted() async {
    signal(SIGINT, SIG_IGN)
    signal(SIGTERM, SIG_IGN)
    let sources = [SIGINT, SIGTERM].map { DispatchSource.makeSignalSource(signal: $0, queue: .global()) }
    let stream = AsyncStream<Void> { c in sources.forEach { s in s.setEventHandler { c.yield() }; s.resume() } }
    for await _ in stream { break }
    sources.forEach { $0.cancel() }
}

/// Where calls to the app begin, one after another: each has a connection of its own, and they would overtake each other.
let beginnings = DispatchQueue(label: "calls")

/// Calls the app. Opens it when it is not running.
@MainActor @Sendable func callApp(_ tool: String, _ arguments: JSONValue, _ client: String) async -> ToolResult {
    // Known here already, and useful before the app is there.
    if tool == "guide" { return ToolResult(text: AgentGuide.text) }
    let socket = InspectorPaths.controlSocket
    return await withCheckedContinuation { c in
        beginnings.async {
            func begin() throws -> ControlSocket.Pending {
                if let p = try ControlSocket.begin(socket, tool: tool, arguments: arguments, client: client) { return p }
                try openApp()
                for _ in 0..<80 {
                    usleep(250_000)
                    if let p = try ControlSocket.begin(socket, tool: tool, arguments: arguments, client: client) { return p }
                }
                throw AgentError("Traffic Inspector was opened but does not answer. Ask the user to look at it.")
            }
            let begun = Result { try begin() }
            Thread.detachNewThread {
                do { c.resume(returning: try begun.get().finish()) } catch { c.resume(returning: ToolResult(text: error.localizedDescription, isError: true)) }
            }
        }
    }
}

@Sendable func openApp() throws {
    guard let own = Bundle.main.executableURL?.resolvingSymlinksInPath().path, let app = ProcessLookup.outermostApp(own) else {
        throw AgentError("Traffic Inspector is not running. Ask the user to open it, or use “inspector mcp --headless”.")
    }
    let home = ProcessInfo.processInfo.environment["INSPECTOR_HOME"].map { ["--env", "INSPECTOR_HOME=\($0)"] } ?? []
    try Shell.run("/usr/bin/open", ["-g"] + home + [app])
}

@MainActor func serveHeadless() async throws {
    let host = try HeadlessHost(profile: try startProfile())
    let policy = AgentPolicy(access: arguments.contains("--read-only") ? .read : .full)
    let tools = AgentTools(host: host) { policy }
    if policy.access == .read { do { try await host.setCapture(true) } catch { await host.shutdown(); throw error } }
    let server = MCPServer { tool, arguments, client in await tools.call(tool, arguments, client: client) }
    await withTaskGroup(of: Void.self) { group in
        group.addTask { await server.serveStandardIO() }
        group.addTask { await interrupted() }
        await group.next()
        // Whatever ended it: the Mac's network first.
        await host.shutdown()
        exit(0)
    }
}

func runEngine() async throws {
    let profile = try startProfile()
    let engine = try Engine()
    let store = try option("--session").map { try SessionStore(url: URL(fileURLWithPath: $0)) } ?? SessionStore.new(profile: profile)
    store.claim()
    engine.recorder.store = store
    defer {
        engine.recorder.close()
        // A file it made itself, with nothing in it.
        let empty = option("--session") == nil && (try? store.isEmpty) ?? false
        store.close()
        if empty { SessionLibrary.delete(store.url) }
    }
    engine.chain.enabled = arguments.contains("--interventions")
    engine.onError { FileHandle.standardError.write(Data("\($0)\n".utf8)) }
    engine.onExchange { e in
        guard e.isFinished else { return }
        print("\(e.source.name)\t\(e.proto.rawValue)\t\(e.method)\t\(e.status.map(String.init) ?? "-")\t\(e.url)\t\(e.request.bodySize)/\(e.response.bodySize)\t\(e.error ?? e.note ?? "")")
    }
    try await engine.apply(profile)
    try await engine.start()
    print("proxy on port \(engine.port); certificate \(engine.authority.info.certificateURL.path); session \(store.url.path)")
    await interrupted()
    await engine.stop()
}

do {
    switch arguments.first {
    case "mcp":
        if arguments.contains("--headless") { checkOptions(["--headless", "--read-only", "--all"], values: ["--profile", "--port"]) } else { checkOptions([], values: []) }
        if arguments.contains("--headless") { try await serveHeadless() } else { await MCPServer(call: callApp).serveStandardIO() }
    case "call":
        guard arguments.count > 1 else { fail("Name a tool; “inspector tools” lists them") }
        let raw = arguments.count > 2 ? arguments[2] : "{}"
        let data = raw == "-" ? FileHandle.standardInput.readDataToEndOfFile() : Data(raw.utf8)
        guard let json = try? JSONValue(parsing: data), json.object != nil else { fail("The arguments are not a JSON object") }
        guard AgentTool.named(arguments[1]) != nil else { fail("No tool “\(arguments[1])”; “inspector tools” lists them") }
        let r = await callApp(arguments[1], json, "Command line")
        if r.isError { fail(r.text) }
        // The guide is text for reading; everything else is JSON.
        print((try? JSONValue(parsing: Data(r.text.utf8)))?.string ?? r.text)
    case "tools":
        if arguments.contains("--json") { print(JSONValue.array(AgentTool.all.map(\.json)).text(pretty: true)) } else {
            for t in AgentTool.all { print("\(t.name)  \(t.about)\n    \(t.arguments.isEmpty ? "no arguments" : t.arguments)\n") }
        }
    case "guide": print(AgentGuide.text)
    case "run":
        checkOptions(["--all", "--interventions"], values: ["--profile", "--port", "--session"])
        try await runEngine()
    case "guard-proxy": // Started by the app and by this tool for themselves; not in the help.
        guard arguments.count == 2, let pid = Int32(arguments[1]), pid > 1 else { fail("guard-proxy needs a process") }
        try SystemProxy.guardProcess(pid)
    case let name? where AgentTool.named(name) != nil: fail("“\(name)” is a tool: inspector call \(name) '{…}'")
    case nil, "help", "--help", "-h": print(help)
    default: fail("No command “\(arguments[0])”\n\(help)")
    }
} catch { fail(error.localizedDescription) }
