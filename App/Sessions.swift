import AppKit
import InspectorCore
import SwiftUI
import UniformTypeIdentifiers

struct SessionsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @State private var files: [URL] = []
    @State private var toDelete: URL?

    var body: some View {
        SettingsPage(title: "Sessions", about: "Recorded traffic with a copy of the settings it was recorded with. An opened session does not disturb the capture. \(model.profile.storage.keepSessionsDays > 0 ? "Those kept here are deleted after \(model.profile.storage.keepSessionsDays) days (Settings); save the ones you need elsewhere." : "")") {
            Section {
                HStack {
                    Button("New Session") { model.newSession(); refresh() }
                    Button("Save Current Session…") { if let live = model.live { SessionFiles.saveSession(live, model: model) } }
                    Button("Open…") { SessionFiles.open { openWindow(id: "session", value: $0); refresh() } }
                    Button("Import HAR…") { SessionFiles.importHAR(model) { openWindow(id: "session", value: $0); refresh() } }
                }
            }
            Section("On this Mac") {
                ForEach(files, id: \.self) { u in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(u.deletingPathExtension().lastPathComponent)
                            Text(SessionLibrary.size(u).formatted(.byteCount(style: .file))).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if u == model.live?.store.url { Text("current").foregroundStyle(.secondary) } else {
                            Button("Open") { openWindow(id: "session", value: u) }
                            Button("Delete…") { toDelete = u }
                        }
                    }
                }
            }
        }
        .onAppear(perform: refresh)
        .confirmationDialog("Delete the session “\(toDelete?.deletingPathExtension().lastPathComponent ?? "")”?", isPresented: Binding(get: { toDelete != nil }, set: { if !$0 { toDelete = nil } })) {
            Button("Delete", role: .destructive) { if let u = toDelete { model.attempt { try SessionLibrary.remove(u) } }; refresh() }
        } message: { Text("This cannot be undone.") }
    }
    private func refresh() { files = SessionLibrary.list() }
}

/// A session from a file, in its own window.
struct SavedSessionView: View {
    @Environment(AppModel.self) private var model
    var url: URL
    @State private var traffic: TrafficModel?
    @State private var problem: String?

    var body: some View {
        Group {
            if let traffic {
                NavigationSplitView {
                    List(selection: Binding(get: { traffic.group ?? "" }, set: { traffic.group = $0 == "" ? nil : $0 })) {
                        Text("All traffic").badge(traffic.filtered.count).tag("")
                        OutlineGroup(traffic.groups, children: \.children) { g in Text(g.title).lineLimit(1).truncationMode(.middle).badge(g.count).tag(g.id) }
                    }.navigationSplitViewColumnWidth(min: 180, ideal: 230)
                } detail: { TrafficView(traffic: traffic) }
                    .toolbar { Button("Use Its Profile") { useProfile(traffic) }.disabled(traffic.store.profile() == nil).help("Takes over the filters, rules and settings this session was recorded with, as a new profile") }
            } else if let problem { ContentUnavailableView("The session cannot be opened", systemImage: "exclamationmark.triangle", description: Text(problem)) } else { ProgressView() }
        }
        .navigationTitle(url.deletingPathExtension().lastPathComponent)
        .task {
            guard traffic == nil else { return }
            do {
                let url = url
                let (store, all, profile) = try await Task.detached { let s = try SessionStore(url: url); return (s, try s.exchanges(), s.profile()) }.value
                traffic = TrafficModel(store: store, exchanges: all, isLive: false, title: url.lastPathComponent, profile: profile)
            } catch { problem = error.localizedDescription }
        }
    }
    private func useProfile(_ t: TrafficModel) { if let p = t.store.profile() { SessionFiles.adopt(p, model: model, suffix: " (from session)") } }
}

struct ExportMenu: View {
    @Environment(AppModel.self) private var model
    var traffic: TrafficModel
    @State private var exporting = false

    var body: some View {
        Button { exporting = true } label: { Image(systemName: "square.and.arrow.up") }.help("Export").disabled(traffic.exchanges.isEmpty)
            #if DEBUG
            .onChange(of: traffic.visible.count) { if Screenshots.shows("export"), traffic.visible.count >= Screenshots.row { exporting = true } }
            #endif
            .sheet(isPresented: $exporting) { ExportSheet(traffic: traffic) }
    }
}

private struct ExportSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var traffic: TrafficModel
    @State private var what = What.visible
    @State private var format = "har"
    @State private var working = false
    @State private var problem: String?
    enum What { case visible, selected, all }

    private var chosen: [Exchange] {
        (what == .visible ? traffic.visible : what == .selected ? traffic.selectedExchanges : traffic.exchanges).filter(\.isFinished)
    }
    private var writable: [Exchange] { chosen.filter(exporter.takes) }
    private var exporter: Exporter { ExporterRegistry.all.first { $0.id == format } ?? ExporterRegistry.all[0] }

    var body: some View {
        Form {
            Picker("Export", selection: $what) {
                Text("What the filter shows (\(traffic.visible.count))").tag(What.visible)
                if !traffic.selection.isEmpty { Text("The selection (\(traffic.selection.count))").tag(What.selected) }
                Text("The whole session (\(traffic.exchanges.count))").tag(What.all)
            }.pickerStyle(.radioGroup)
            Picker("Format", selection: $format) { ForEach(ExporterRegistry.all, id: \.id) { Text($0.name).tag($0.id) } }
            Text("Everything is written as it was sent, passwords and session cookies too.").font(.callout).foregroundStyle(.secondary)
            let cut = format == "curl" ? chosen.filter(CurlExporter.isCut).count : 0
            if cut > 0 { Text("\(cut) left out: only the beginning of the request's body was recorded").font(.callout).foregroundStyle(.secondary) }
            if let problem { Text(problem).foregroundStyle(.red) }
            HStack {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                let count = writable.count
                Button("Cancel") { dismiss() }
                Button("Export \(count)…") { export() }.keyboardShortcut(.defaultAction).disabled(count == 0 || working)
            }
        }.formStyle(.grouped).frame(width: 520)
    }

    private func export() {
        let x = exporter
        guard let url = SessionFiles.destination(name: "traffic" + (x.fileExtension.map { ".\($0)" } ?? "")) else { return }
        let list = writable, store = traffic.store
        working = true
        Task {
            do {
                try await Task.detached { try ExporterRegistry.export(list, with: x.id, from: store, to: url) }.value
                NSWorkspace.shared.activateFileViewerSelecting([url])
                dismiss()
            } catch { problem = error.localizedDescription }
            working = false
        }
    }
}

/// Open and save panels, and what is done with the files.
@MainActor
enum SessionFiles {
    private static var sessionType: UTType { UTType(filenameExtension: SessionStore.fileExtension) ?? .data }

    static func destination(name: String) -> URL? {
        let p = NSSavePanel()
        p.nameFieldStringValue = name
        return p.runModal() == .OK ? p.url : nil
    }
    static func save(_ data: Data, name: String) {
        guard let u = destination(name: AppModel.fileName(name)) else { return }
        AppModel.shared.attempt { try data.write(to: u, options: .atomic) }
    }
    static func choose(_ types: [UTType] = []) -> URL? {
        let p = NSOpenPanel()
        p.allowedContentTypes = types
        return p.runModal() == .OK ? p.url : nil
    }
    static func chooseApps() -> [URL] {
        let p = NSOpenPanel()
        p.directoryURL = URL(fileURLWithPath: "/Applications")
        p.allowsMultipleSelection = true
        p.allowedContentTypes = [.application, .unixExecutable]
        return p.runModal() == .OK ? p.urls : []
    }

    /// `isNew`: it is typed twice, because nobody sees a mistake in it.
    private static func password(_ message: String, _ info: String, isNew: Bool = false) -> String? {
        let a = NSAlert(), fields = (0..<(isNew ? 2 : 1)).map { NSSecureTextField(frame: NSRect(x: 0, y: isNew ? 32 - 32 * $0 : 0, width: 260, height: 24)) }
        a.messageText = message
        a.informativeText = info
        if isNew {
            let both = NSView(frame: NSRect(x: 0, y: 0, width: 260, height: 56))
            (fields[0].placeholderString, fields[1].placeholderString) = ("Password", "Repeat the password")
            fields.forEach(both.addSubview)
            fields[0].nextKeyView = fields[1]
            a.accessoryView = both
        } else { a.accessoryView = fields[0] }
        a.addButton(withTitle: "OK")
        a.addButton(withTitle: "Cancel")
        a.window.initialFirstResponder = fields[0]
        while a.runModal() == .alertFirstButtonReturn {
            if fields.allSatisfy({ $0.stringValue == fields[0].stringValue }) { return fields[0].stringValue }
            a.informativeText = "The two passwords are not the same. Type them again.\n\n" + info
            fields.forEach { $0.stringValue = "" }
            a.window.makeFirstResponder(fields[0])
        }
        return nil
    }

    static func open(_ show: @escaping (URL) -> Void) {
        guard let u = choose([sessionType]) else { return }
        AppModel.shared.attempt {
            guard SessionArchive.isEncrypted(u) else { return show(u) }
            guard let word = password("“\(u.lastPathComponent)” is encrypted", "Enter its password. A readable copy is kept with the other sessions until you delete it.") else { return }
            var copy = InspectorPaths.sessions.appendingPathComponent(u.lastPathComponent), n = 2
            while FileManager.default.fileExists(atPath: copy.path) {
                copy = InspectorPaths.sessions.appendingPathComponent("\(u.deletingPathExtension().lastPathComponent) \(n).\(SessionStore.fileExtension)"); n += 1
            }
            do { try SessionArchive.decrypt(u, to: copy, password: word) } catch { SessionLibrary.delete(copy); throw error }
            show(copy)
        }
    }

    static func saveSession(_ t: TrafficModel, model: AppModel) {
        guard let u = destination(name: "session.\(SessionStore.fileExtension)"),
              let word = password("Protect the file with a password?", "The session holds everything that was recorded, passwords included. Leave empty for a file that anybody can open.", isNew: true) else { return }
        model.engine?.recorder.flush()
        // While the panels were open nothing came into the list.
        model.tick()
        model.rememberView()
        let store = t.store, list = t.exchanges.filter(\.isFinished), profile = model.profile
        Task {
            do {
                try await Task.detached {
                    let plain = InspectorPaths.sessions.appendingPathComponent(".saving-\(UUID().uuidString)")
                    defer { SessionLibrary.delete(plain) }
                    try? store.setProfile(profile)
                    try store.copy(list, to: plain)
                    let ready = word.isEmpty ? plain : InspectorPaths.sessions.appendingPathComponent(".sealed-\(UUID().uuidString)")
                    // Still there only when it could not be moved.
                    defer { SessionLibrary.delete(ready) }
                    if !word.isEmpty { try SessionArchive.encrypt(plain, to: ready, password: word) }
                    // The save panel has already asked about replacing.
                    try SessionLibrary.move(ready, to: u)
                }.value
                model.notice = "Session saved: \(u.lastPathComponent)"
            } catch { model.alert = error.localizedDescription }
        }
    }

    static func importHAR(_ model: AppModel, _ show: @escaping (URL) -> Void) {
        guard let u = choose([UTType(filenameExtension: "har") ?? .json, .json]) else { return }
        model.notice = "Importing \(u.lastPathComponent)…"
        Task {
            do {
                let made = try await Task.detached { try HARImporter.newSession(from: u).url }.value
                model.notice = nil
                show(made)
            } catch {
                model.notice = nil
                model.alert = error.localizedDescription
            }
        }
    }

    static func exportProfile(_ model: AppModel) {
        model.rememberView()
        model.attempt { save(try ProfileStore.encode(model.profile), name: "\(model.profile.name).json") }
    }
    static func importProfile(_ model: AppModel) {
        guard let u = choose([.json]) else { return }
        model.attempt { adopt(try ProfileStore.decode(Data(contentsOf: u)), model: model, suffix: "") }
    }

    /// Settings from elsewhere become a profile of their own, after the user has seen what they open up.
    static func adopt(_ p: Profile, model: AppModel, suffix: String) {
        let warnings = p.warnings(comparedTo: model.profile)
        if !warnings.isEmpty {
            let a = NSAlert()
            a.messageText = "Use the profile “\(p.name)”?"
            a.informativeText = warnings.map { "• " + $0 }.joined(separator: "\n")
            a.addButton(withTitle: "Use It")
            a.addButton(withTitle: "Cancel")
            guard a.runModal() == .alertFirstButtonReturn else { return }
        }
        var new = p
        new.id = UUID()
        new.name += suffix
        model.use(new)
    }
}
