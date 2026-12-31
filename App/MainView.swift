import InspectorCore
import SwiftUI

struct MainView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @State private var newProfile = false
    @State private var profileName = ""
    @State private var deletesProfile = false
    @State private var isNarrow = false

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            Sidebar().navigationSplitViewColumnWidth(min: 210, ideal: 250)
        } detail: {
            VStack(spacing: 0) {
                if let url = model.recovered { recovery(url) }
                if let name = model.agentWaiting, model.page != .agents { agentAsks(name) }
                if !model.paused.isEmpty { PausedBar() }
                page
                if let notice = model.notice {
                    HStack { Label(notice, systemImage: "info.circle").lineLimit(2); Spacer(); Button("OK") { model.notice = nil } }.padding(8).background(.bar)
                }
            }
        }
        .onGeometryChange(for: Bool.self) { $0.size.width < 960 } action: { isNarrow = $0 }
        .toolbar { toolbar }
        // Nothing can stand right behind the window's own title, so the toolbar shows it.
        .toolbar(removing: .title)
        #if DEBUG
        .onAppear { if Screenshots.shows("session"), let path = UserDefaults.standard.string(forKey: "file") { openWindow(id: "session", value: URL(fileURLWithPath: path)) } }
        #endif
        .alert("Traffic Inspector", isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })) { Button("OK") {} } message: { Text(model.alert ?? "") }
        .alert("Save the settings as a new profile", isPresented: $newProfile) {
            TextField("Name", text: $profileName)
            Button("Save") { if !profileName.isEmpty { model.duplicateProfile(named: profileName) } }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Delete the profile “\(model.profile.name)”?", isPresented: $deletesProfile) {
            Button("Delete", role: .destructive) { model.deleteProfile() }
        } message: { Text("Its rules, breakpoints, saved filters and settings go with it. This cannot be undone.") }
    }

    private func recovery(_ url: URL) -> some View {
        HStack {
            Label("The app did not quit properly last time. The session it recorded is kept.", systemImage: "arrow.counterclockwise.circle")
            Spacer()
            Button("Open It") { openWindow(id: "session", value: url); model.dismissRecovered() }
            Button("Dismiss") { model.dismissRecovered() }
        }.padding(8).background(.yellow.opacity(0.15))
    }

    private func agentAsks(_ name: String) -> some View {
        HStack {
            Label("“\(name)” wants to do something here that you have not allowed.", systemImage: "sparkles")
            Spacer()
            Button("Decide…") { model.page = .agents }
            Button("Dismiss") { model.agentWaiting = nil }
        }.padding(8).background(.yellow.opacity(0.15))
    }

    @ViewBuilder private var page: some View {
        switch model.page ?? .traffic {
        case .traffic: if let live = model.live { TrafficView(traffic: live).id(live.id) }
        case .setup: SetupView()
        case .apps: ScopeView()
        case .rules: RulesView()
        case .breakpoints: BreakpointsView()
        case .network: NetworkView()
        case .devices: DevicesView()
        case .pinning: PinningView()
        case .sessions: SessionsView()
        case .settings: SettingsView()
        case .agents: AgentsView()
        case .serial, .wifi, .bluetooth: if let id = model.page?.rawValue, let m = model.modules.named(id) { ModuleView(module: m).id(id) }
        }
    }

    private var title: some View { Text("Traffic Inspector").font(.headline).padding(.leading, 6).padding(.trailing, 20) }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        @Bindable var model = model
        ToolbarItemGroup(placement: .navigation) {
            Button { model.isCapturing ? model.stop() : model.start() } label: {
                Label(model.isCapturing ? "Stop" : "Start", systemImage: model.isCapturing ? "stop.fill" : "play.fill")
            }
            .disabled(model.isBusy || model.engine == nil).help(model.isCapturing ? "Stop capturing; the network goes direct" : "Start capturing (\(model.way.label.lowercased()))")
            Toggle(isOn: Binding(get: { !model.isRecording }, set: { model.isRecording = !$0 })) { Label("Pause recording", systemImage: "pause") }
                .help("Traffic goes on, but is not recorded")
        }
        if #available(macOS 26, *) {
            ToolbarItem(placement: .navigation) { title }.sharedBackgroundVisibility(.hidden)
        } else {
            ToolbarItem(placement: .navigation) { title }
        }
        ToolbarItem(placement: .navigation) {
            Button { NSWorkspace.shared.open(AppModel.supportPage) } label: {
                let label = Label("Support the Project", systemImage: "cup.and.saucer.fill")
                // The words would push "Everything off" out of a narrow toolbar.
                if isNarrow { label.labelStyle(.iconOnly) } else { label.labelStyle(.titleAndIcon).padding(.horizontal, 10) }
            }
            .help("Opens the page of the project on Ko-fi")
        }
        // Keeps the rest at the right edge, which a flexible ToolbarSpacer does not do here.
        if #available(macOS 26, *) {
            ToolbarItem(placement: .principal) { Spacer() }.sharedBackgroundVisibility(.hidden)
        } else {
            ToolbarItem(placement: .principal) { Spacer() }
        }
        ToolbarItemGroup {
            Menu {
                ForEach(model.profiles) { p in
                    Toggle(p.name, isOn: Binding(get: { model.profile.id == p.id }, set: { if $0 { model.use(p) } }))
                }
                Divider()
                Button("Save as New Profile…") { profileName = model.profile.name + " copy"; newProfile = true }
                Button("Export Profile…") { SessionFiles.exportProfile(model) }
                Button("Import Profile…") { SessionFiles.importProfile(model) }
                Button("Delete This Profile…") { deletesProfile = true }.disabled(model.profiles.count < 2)
            } label: { Label(model.profile.name, systemImage: "person.crop.rectangle.stack").labelStyle(.titleAndIcon) }
            .help("Profile: all settings, filters, rules and breakpoints together")

            Toggle(isOn: $model.interventions) { Label("Interventions", systemImage: "wand.and.stars") }
                .tint(.orange).help("Rules, breakpoints and the bad network. Off after every start of the app")
            Button { model.emergencyOff() } label: { Label("Everything off", systemImage: "network.slash") }
                .help("Everything off: the Mac's network goes direct")
        }
    }
}

private struct Sidebar: View {
    @Environment(AppModel.self) private var model

    private struct Row: Hashable { var page: Page; var group: String? }

    var body: some View {
        List(selection: Binding(get: { Row(page: model.page ?? .traffic, group: model.page == .traffic ? model.live?.group : nil) },
                                set: { (row: Row?) in
                                    guard let row else { return }
                                    model.page = row.page
                                    if row.page == .traffic { model.live?.group = row.group }
                                })) {
            Section("Traffic") {
                Label("All traffic", systemImage: "list.bullet").badge(model.live?.filtered.count ?? 0).tag(Row(page: .traffic))
                if let live = model.live {
                    ForEach(live.groups) { g in
                        DisclosureGroup {
                            ForEach(g.children ?? []) { c in line(c, "chevron.right.circle").tag(Row(page: .traffic, group: c.id)) }
                        } label: { line(g, icon(live.grouping)) }
                            .tag(Row(page: .traffic, group: g.id))
                    }
                }
            }
            Section("Set up") {
                item(.setup, "Setup", "checklist", model.isTrusted ? nil : "!")
                item(.apps, "Apps and hosts", "app.badge.checkmark")
                item(.devices, "Phones, emulators, VMs", "iphone.gen3")
            }
            Section("Change traffic") {
                item(.rules, "Rules", "arrow.triangle.branch", count(model.profile.rules.filter(\.enabled).count))
                item(.breakpoints, "Breakpoints", "pause.circle", count(model.profile.breakpoints.filter(\.enabled).count))
                item(.network, "Bad network", "wifi.exclamationmark", model.kernelLoss ? "kernel" : model.profile.conditions.enabled ? model.profile.conditions.label : nil)
            }
            Section("Other sources") {
                ForEach(model.modules.all, id: \.info.id) { m in
                    if let page = Page(rawValue: m.info.id) { item(page, m.info.name, m.info.icon, m.isRunning ? "on" : nil) }
                }
            }
            Section("Tools") {
                item(.pinning, "SSL pinning", "lock.shield", count(model.pinning.filter { $0.accepted == 0 && $0.refused > 0 }.count))
                item(.sessions, "Sessions", "archivebox")
                item(.agents, "AI agents", "sparkles", model.agentWaiting == nil ? nil : "!")
                item(.settings, "Settings", "gearshape")
            }
        }
    }

    private func count(_ n: Int) -> String? { n > 0 ? String(n) : nil }
    private func icon(_ g: Grouping) -> String { g == .domain ? "globe" : g == .app ? "app" : "desktopcomputer" }
    private func line(_ g: TrafficGroup, _ icon: String) -> some View {
        Label(g.title, systemImage: icon).lineLimit(1).truncationMode(.middle).foregroundStyle(g.failures == g.count ? .red : .primary).badge(g.count).help(g.title)
    }
    private func item(_ page: Page, _ title: String, _ icon: String, _ badge: String? = nil) -> some View {
        Label(title, systemImage: icon).badge(badge.map { Text($0) }).tag(Row(page: page))
    }
}

/// A page of settings: title, what it is for, content.
struct SettingsPage<Content: View>: View {
    var title: String
    var about: String
    @ViewBuilder var content: Content
    var body: some View {
        Form {
            Section { } header: {
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.title2.bold()).foregroundStyle(.primary)
                    Text(about).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }.textCase(nil)
            }
            content
        }
        .formStyle(.grouped)
    }
}

/// A comma-separated list in a text field, taken over when editing ends.
struct ListField<Value: Equatable>: View {
    var title: String
    var prompt: String
    @Binding var values: [Value]
    var parse: (String) -> Value?
    @Environment(AppModel.self) private var model
    /// What is in the field, and what the list gave it: only what was typed since goes back.
    @State private var text = ""
    @State private var taken = ""
    @FocusState private var focused: Bool

    private var shown: String { values.map { "\($0)" }.joined(separator: ", ") }
    private func show() { text = shown; taken = text }
    private func commit() {
        if text != taken { values = text.split(whereSeparator: { ",\n ".contains($0) }).compactMap { parse(String($0)) } }
        show()
    }

    var body: some View {
        TextField(title, text: $text, prompt: Text(prompt), axis: .vertical).lineLimit(1...6).focused($focused)
            .onAppear(perform: show)
            .onChange(of: values) { if !focused || text == taken { show() } }
            // What was typed for one profile does not belong into the next.
            .onChange(of: model.profile.id) { show() }
            .onChange(of: focused) { if !focused { commit() } }
            .onSubmit(commit)
            .onDisappear { if focused { commit() } }
    }
}
extension ListField where Value == String {
    init(_ title: String, prompt: String, values: Binding<[String]>) { self.init(title: title, prompt: prompt, values: values) { $0 } }
}
extension ListField where Value == Int {
    init(_ title: String, prompt: String, ports: Binding<[Int]>) { self.init(title: title, prompt: prompt, values: ports) { Int($0).flatMap { (1...65535).contains($0) ? $0 : nil } } }
}

struct CopyLine: View {
    var text: String
    var body: some View {
        HStack(alignment: .top) {
            Text(text).font(.system(.callout, design: .monospaced)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button { Pasteboard.copy(text) } label: { Image(systemName: "doc.on.doc") }.buttonStyle(.borderless).help("Copy")
        }
    }
}

enum Pasteboard {
    static func copy(_ s: String) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(s, forType: .string) }
}

/// A port the engine listens on. While it does, the number counts when it is finished: half of it is another port.
struct PortField: View {
    var title: String
    @Binding var port: Int
    @Environment(AppModel.self) private var model
    @State private var text = ""
    @FocusState private var focused: Bool

    private var typed: Int? { Int(text.trimmingCharacters(in: .whitespaces)) }
    private func show() { text = String(port) }
    private func commit() {
        if let typed, typed != port { port = typed }
        show()
    }

    var body: some View {
        TextField(title, text: $text).focused($focused)
            .onAppear(perform: show)
            .onChange(of: text) { if focused, !model.isCapturing, !model.isBusy, let typed, typed != port { port = typed } }
            .onChange(of: port) { if !focused || typed != port { show() } }
            // What was typed for one profile does not belong into the next.
            .onChange(of: model.profile.id) { show() }
            .onChange(of: focused) { if !focused { commit() } }
            .onSubmit(commit)
            .onDisappear { if focused { commit() } }
    }
}
