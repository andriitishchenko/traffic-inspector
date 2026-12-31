import AppKit
import InspectorCore
import InspectorModules
import SwiftUI
import UniformTypeIdentifiers

/// The page of a module beside the web traffic: the same for all, filled from what the module says about itself.
struct ModuleView: View {
    @Environment(AppModel.self) private var model
    var module: any InspectorModule
    @State private var options: [ModuleOption] = []
    @State private var chosen: [String: String] = [:]
    @State private var query = ""
    @State private var matching: [ModuleRecord] = []
    @State private var selection: Int?
    @State private var follows = true
    @State private var isBusy = false
    @State private var line = ""
    @State private var lineEnd = "\n"
    /// A table of all of them would be compared row by row at each new line.
    private static let mostRows = 5000

    var body: some View {
        let filter = RecordFilter(query), records = Array(matching.suffix(Self.mostRows))
        VStack(spacing: 0) {
            Text(module.info.about).font(.callout).foregroundStyle(.secondary).lineLimit(3).frame(maxWidth: .infinity, alignment: .leading).padding([.horizontal, .top], 12)
            bar(filter)
            Divider()
            VSplitView {
                table(records).frame(minHeight: 160, maxHeight: .infinity)
                if let r = records.first(where: { $0.id == selection }) { RecordDetail(record: r).frame(minHeight: 120, idealHeight: 220) }
            }
            if module.info.canSend { Divider(); sender }
            Divider()
            HStack {
                Circle().fill(module.isRunning ? .green : .secondary).frame(width: 8, height: 8)
                Text(module.status).lineLimit(1).help(module.status)
                Spacer()
                Text(matching.count == module.log.records.count ? "\(matching.count)" : "\(matching.count) of \(module.log.records.count)").monospacedDigit()
                if matching.count > records.count { Text("the latest \(records.count) are shown") }
                if module.log.dropped > 0 { Text("\(module.log.dropped) oldest dropped") }
            }
            .font(.caption).foregroundStyle(.secondary).padding(.horizontal, 12).padding(.vertical, 5)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .navigationTitle(module.info.name)
        .onAppear(perform: refresh)
        // Ten times a second at most, and beside the main thread: going through a full log takes longer than a line of a talkative device.
        .task(id: query) {
            var seen = -1
            while !Task.isCancelled {
                if module.log.version != seen {
                    seen = module.log.version
                    let all = module.log.records, filter = RecordFilter(query)
                    let found = await Task.detached { all.filter(filter.matches) }.value
                    if Task.isCancelled { return }
                    matching = found
                }
                try? await Task.sleep(for: .milliseconds(100))
            }
        }
    }

    private func bar(_ filter: RecordFilter) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button(module.isRunning ? "Stop" : "Start", systemImage: module.isRunning ? "stop.fill" : "play.fill") { toggle() }
                    .disabled(isBusy || !module.isRunning && options.contains { $0.choices.isEmpty })
                ForEach(options) { o in
                    Picker(o.label, selection: Binding(get: { (module.isRunning ? module.started[o.id] : nil) ?? chosen[o.id] ?? o.standard }, set: { chosen[o.id] = $0 })) {
                        ForEach(o.choices, id: \.self) { Text($0.replacingOccurrences(of: "/dev/cu.", with: "")).tag($0) }
                    }.fixedSize().disabled(module.isRunning)
                }
                if module.info.canSend { Button("Look for ports", systemImage: "arrow.clockwise", action: refresh).labelStyle(.iconOnly).help("Look for ports again").disabled(module.isRunning) }
                Spacer()
            }
            HStack {
                TextField("Filter", text: $query, prompt: Text("Words, or kind:… source:… signal:>-60")).textFieldStyle(.roundedBorder).labelsHidden()
                if module.info.canSend { Toggle("Follow", isOn: $follows).help("Stay at the newest line") }
                if !module.info.imports.isEmpty { Button("Import…") { importFile() }.disabled(isBusy) }
                Button("Export…") { model.attempt { SessionFiles.save(try module.log.export(filter), name: module.info.id + ".jsonl") } }.disabled(module.log.records.isEmpty)
                Button("Clear") { selection = nil; module.log.clear() }.disabled(module.log.records.isEmpty)
            }
        }
        .padding(12)
    }

    private func table(_ records: [ModuleRecord]) -> some View {
        ScrollViewReader { proxy in
            Table(records, selection: $selection) {
                TableColumn("Time") { Text($0.at.formatted(.dateTime.hour().minute().second().secondFraction(.fractional(3)))).monospacedDigit() }.width(min: 80, ideal: 130, max: 160)
                TableColumn("") { r in
                    if r.direction != .none { Image(systemName: r.direction == .incoming ? "arrow.down" : "arrow.up").foregroundStyle(r.direction == .incoming ? .blue : .orange).help(r.direction == .incoming ? "Received" : "Sent") }
                }.width(18)
                TableColumn("Kind", value: \.kind).width(min: 60, ideal: 90, max: 160)
                TableColumn("Source", value: \.source).width(min: 80, ideal: 150, max: 300)
                TableColumn("Content") { Text($0.title).lineLimit(1).font(module.info.canSend ? .system(.body, design: .monospaced) : .body) }.width(min: 160, ideal: 360)
                TableColumn("Details") { Text($0.fields.map { "\($0.name) \($0.value)" }.joined(separator: " · ")).lineLimit(1).foregroundStyle(.secondary) }.width(min: 80, ideal: 300)
            }
            .onChange(of: records.last?.id) { if module.info.canSend, follows, let last = records.last { proxy.scrollTo(last.id) } }
        }
    }

    private var sender: some View {
        HStack {
            TextField("Send", text: $line, prompt: Text("Send to the device")).textFieldStyle(.roundedBorder).labelsHidden().font(.system(.body, design: .monospaced)).onSubmit(send)
            Picker("Line end", selection: $lineEnd) { Text("LF").tag("\n"); Text("CR").tag("\r"); Text("CR LF").tag("\r\n"); Text("None").tag("") }.labelsHidden().fixedSize()
            Button("Send", action: send)
        }
        .disabled(!module.isRunning).padding(8)
    }
    private func send() {
        guard !(line + lineEnd).isEmpty else { return }
        let text = line
        // Not busy meanwhile: a slow device takes long, and the port can be closed.
        Task { do { try await module.send(Data((text + lineEnd).utf8)); if line == text { line = "" } } catch { model.attempt { throw error } } }
    }

    private func refresh() {
        options = module.options
        for o in options where !o.choices.contains(chosen[o.id] ?? "") { chosen[o.id] = o.standard }
    }
    private func toggle() {
        if module.isRunning { return module.stop() }
        run { try await module.start(chosen) }
    }
    private func importFile() {
        guard let u = SessionFiles.choose(module.info.imports.compactMap { UTType(filenameExtension: $0) }) else { return }
        run { _ = try await module.importFile(u) }
    }
    private func run(_ work: @escaping () async throws -> Void) {
        isBusy = true
        Task {
            defer { isBusy = false }
            do { try await work() } catch { model.attempt { throw error } }
        }
    }
}

private struct RecordDetail: View {
    var record: ModuleRecord
    @State private var hex = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(record.title).font(.headline).lineLimit(1).textSelection(.enabled)
                Spacer()
                if !record.data.isEmpty { Picker("Show as", selection: $hex) { Text("Text").tag(false); Text("Hex").tag(true) }.pickerStyle(.segmented).labelsHidden().fixedSize() }
            }.padding(10)
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 3) {
                        ForEach(Array(record.fields.enumerated()), id: \.offset) { _, f in GridRow { Text(f.name).foregroundStyle(.secondary); Text(f.value).textSelection(.enabled) } }
                    }
                    if !record.data.isEmpty {
                        Text(hex ? HexDump.text(record.data, limit: 64 * 1024) : TextDecoding.string(record.data) ?? HexDump.text(record.data, limit: 64 * 1024))
                            .font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding([.horizontal, .bottom], 10)
            }
        }
    }
}
