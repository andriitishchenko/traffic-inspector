import AppKit
import InspectorAgent
import InspectorCore
import InspectorEngine
import SwiftUI

/// What the agents' tools need of the app.
extension AppModel: AgentHost {
    var extensionState: String { extensionControl.state.label }
    var liveStore: SessionStore? { live?.store }
    func liveExchanges() -> [Exchange] { tick(); return live?.exchanges ?? [] }
    func annotateLive(_ ids: [UUID], _ change: (inout Exchange) -> Void) { live?.annotate(ids, change) }
    func deleteLive(_ ids: Set<UUID>) { live?.delete(ids) }
    func addProfile(named name: String) { duplicateProfile(named: name) }
    func deleteProfile(_ id: UUID) { deleteProfile(Optional(id)) }
    func testRequest() async -> (Bool, String) { await selfTest() }

    func askToTrust() throws {
        guard let certificate = engine?.authority.certificate else { return }
        NSApp.activate()
        // The question of macOS stays open for as long as the user likes.
        DispatchQueue.global().async {
            do { try TrustControl.trust(certificate) } catch { let text = error.localizedDescription; Task { @MainActor in AppModel.shared.notice = text } }
            Task { @MainActor in AppModel.shared.refreshTrust() }
        }
    }
    func askToInstallExtension() throws {
        way = .transparent
        page = .setup
        extensionControl.install()
    }

    func permission(_ p: AppPermission) -> PermissionState {
        switch p {
        case .wifiName:
            wifi.refresh()
            switch wifi.access { case .allowed: return .allowed; case .denied: return .denied; case .unasked: return .notAsked }
        case .localNetwork: return localNetwork.state
        }
    }
    func ask(for p: AppPermission) throws {
        NSApp.activate()
        switch p {
        case .wifiName: if permission(p) == .denied { SystemPane.open(SystemPane.location) } else { wifi.ask() }
        case .localNetwork: localNetwork.ask { SystemPane.open(SystemPane.localNetwork) }
        }
    }
    func openExtensionSettings() { SystemPane.open(SystemPane.extensions) }

    func show(page name: String?, exchange: UUID?, query: String?) throws {
        if let name {
            guard let wanted = Page(rawValue: name) else { throw AgentError("No page “\(name)”") }
            page = wanted
        }
        if let query { page = .traffic; live?.group = nil; live?.filter = .everything; live?.query = query }
        if let exchange {
            page = .traffic
            guard let live else { return }
            // A filter or group that hides it would show nothing.
            if query == nil, !live.visible.contains(where: { $0.id == exchange }) { live.group = nil; live.query = ""; live.filter = .everything; live.noise.hides = false }
            live.selection = [exchange]
        }
        NSApp.activate()
        NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true }?.makeKeyAndOrderFront(nil)
    }

    func listenForAgents() {
        let tools = AgentTools(host: self) { [unowned self] in agentPolicy }
        tools.onCall = { [unowned self] call in
            agentCalls.insert(call, at: 0)
            if agentCalls.count > 200 { agentCalls.removeLast(agentCalls.count - 200) }
        }
        tools.onRefused = { [unowned self] name in
            if agentWaiting == nil, !NSApp.isActive { NSApp.requestUserAttention(.informationalRequest) }
            agentWaiting = name
        }
        agentTools = tools
        do {
            agentListener = try ControlSocket.Listener(at: InspectorPaths.controlSocket) { tool, arguments, client in await tools.call(tool, arguments, client: client) }
        } catch { agentProblem = error.localizedDescription }
    }
}

/// How each program is told about the MCP server.
private enum AgentClient: String, CaseIterable, Identifiable {
    case claudeCode = "Claude Code", claudeDesktop = "Claude Desktop", cursor = "Cursor", vsCode = "VS Code", codex = "Codex", other = "Others", shell = "Without MCP"
    var id: String { rawValue }

    static var tool: String { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/inspector").path }
    private static var quoted: String { "'" + tool.replacingOccurrences(of: "'", with: "'\\''") + "'" }
    private static func json(_ key: String) -> String { (JSONValue.object([key: ["traffic-inspector": ["command": .string(tool), "args": ["mcp"]]]])).text(pretty: true) }

    var how: String {
        switch self {
        case .claudeCode: return "Run once in a terminal:"
        case .claudeDesktop: return "Settings → Developer → Edit Config; add this and restart it:"
        case .cursor: return "Add to ~/.cursor/mcp.json:"
        case .vsCode: return "Add to .vscode/mcp.json of a project, or run “MCP: Open User Configuration”:"
        case .codex: return "Add to ~/.codex/config.toml:"
        case .other: return "Any program with MCP over standard input and output. Most take this form:"
        case .shell: return "An agent that can only run commands: put this into its instructions."
        }
    }
    var text: String {
        switch self {
        case .claudeCode: return "claude mcp add --scope user traffic-inspector -- \(Self.quoted) mcp"
        case .vsCode: return Self.json("servers")
        case .codex: return "[mcp_servers.traffic-inspector]\ncommand = \(JSONValue.string(Self.tool).text())\nargs = [\"mcp\"]"
        case .claudeDesktop, .cursor, .other: return Self.json("mcpServers")
        case .shell: return "To see or change network traffic on this Mac use Traffic Inspector: \(Self.quoted) guide explains it, \(Self.quoted) tools lists the tools, \(Self.quoted) call <tool> '<JSON>' runs one."
        }
    }
}

struct AgentsView: View {
    @Environment(AppModel.self) private var model
    @AppStorage("agentClient") private var client = AgentClient.claudeCode

    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "AI agents", about: "Let an AI agent capture, read and change traffic for you. It uses the same settings, session and window as you, so you see all it does.") {
            Section("Allowed") {
                if let name = model.agentWaiting { Label("“\(name)” was turned away. Choose what agents may do, then ask it to try again.", systemImage: "exclamationmark.circle").foregroundStyle(.orange) }
                if let problem = model.agentProblem { Label(problem, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
                Picker("Agents may", selection: $model.agentPolicy.access) { ForEach(AgentAccess.allCases, id: \.self) { Text($0.label).tag($0) } }.pickerStyle(.radioGroup)
                if model.agentPolicy.access == .full {
                    Text("They can start and stop capturing, choose and relaunch apps, change traffic, send requests in your name, and delete recordings. Trusting the certificate and installing the extension still need your confirmation in macOS.").font(.callout).foregroundStyle(.secondary)
                }
                Toggle("Hide passwords, tokens and cookies from agents", isOn: $model.agentPolicy.hidesSecrets)
                Text("What an agent reads goes to the company behind it. Known kinds of secrets are replaced; mail, files and free text are not. An agent that can run commands on this Mac can also open the session files themselves.")
                    .font(.callout).foregroundStyle(model.agentPolicy.hidesSecrets ? Color.secondary : .orange)
            }
            Section("Connect") {
                Picker("Program", selection: $client) { ForEach(AgentClient.allCases) { Text($0.rawValue).tag($0) } }
                Text(client.how).font(.callout)
                CopyLine(text: client.text)
                Text("Then ask, for example: “Look at what Slack sends while I open a channel, and tell me what fails.” The agent opens this app when it needs it.").font(.callout).foregroundStyle(.secondary)
                if !Bundle.main.bundlePath.hasPrefix("/Applications/") { Text("The path is the one of this copy. When you move the app, connect again.").font(.callout).foregroundStyle(.orange) }
            }
            Section("Latest calls") {
                if model.agentCalls.isEmpty { Text("None since the app was opened.").foregroundStyle(.secondary) }
                ForEach(model.agentCalls.prefix(50)) { c in
                    HStack(alignment: .firstTextBaseline) {
                        Image(systemName: c.error == nil ? "checkmark.circle" : "xmark.circle").foregroundStyle(c.error == nil ? .green : .red)
                        VStack(alignment: .leading) {
                            Text(c.tool + (c.arguments == "{}" ? "" : " " + c.arguments)).font(.system(.callout, design: .monospaced)).lineLimit(2).textSelection(.enabled)
                            if let e = c.error { Text(e).font(.caption).foregroundStyle(.secondary).lineLimit(3) }
                        }
                        Spacer()
                        Text("\(c.client), \(c.at.formatted(date: .omitted, time: .standard))").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .onAppear { model.agentWaiting = nil }
        .onChange(of: model.agentPolicy) { model.agentWaiting = nil }
    }
}
