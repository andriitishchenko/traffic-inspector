import InspectorCore
import SwiftUI

/// The list with its filter bar, and the chosen exchange beside or below it. Used for the live capture and for opened sessions.
struct TrafficView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Bindable var traffic: TrafficModel
    @AppStorage("detailBeside") private var beside = false
    @State private var showsFilter = false
    @State private var savingFilter = false
    @State private var filterName = ""
    @State private var comparison: Comparison?
    @State private var commenting: UUID?
    @State private var comment = ""
    @State private var confirmsClear = false

    struct Comparison: Identifiable { let id = UUID(); var a: Exchange; var b: Exchange }

    var body: some View {
        VStack(spacing: 0) {
            bar
            Divider()
            if beside {
                HSplitView {
                    table.frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
                    detail.frame(minWidth: 380, idealWidth: 560, maxWidth: .infinity, maxHeight: .infinity)
                }
            } else {
                VSplitView {
                    table.frame(maxWidth: .infinity, minHeight: 140, idealHeight: 320, maxHeight: .infinity)
                    detail.frame(maxWidth: .infinity, minHeight: 200, idealHeight: 420, maxHeight: .infinity)
                }
            }
        }
        #if DEBUG
        .onChange(of: traffic.visible.count) {
            let n = Screenshots.row
            guard n > 0, traffic.visible.count >= n else { return }
            traffic.selection = [traffic.visible[n - 1].id]
            if Screenshots.shows("filter") { showsFilter = true; traffic.filter = .any([.condition(FilterCondition(.host, .contains, "example")), .not(.condition(FilterCondition(.method, .equals, "GET")))]) }
            if Screenshots.shows("compare"), n > 1 { comparison = Comparison(a: traffic.visible[0], b: traffic.visible[n - 1]) }
            if Screenshots.shows("compose") { model.compose(model.editable(traffic.visible[n - 1], body: traffic.store.body(traffic.visible[n - 1], .request))); openWindow(id: "compose") }
        }
        #endif
        .onDisappear { if traffic.isLive { model.rememberView() } }
        .sheet(item: $comparison) { CompareView(a: $0.a, b: $0.b, store: traffic.store) }
        .alert("Save filter", isPresented: $savingFilter) {
            TextField("Name", text: $filterName)
            Button("Save") { if !filterName.isEmpty { model.profile.savedFilters.append(SavedFilter(name: filterName, query: traffic.query, node: traffic.filter)) } }
            Button("Cancel", role: .cancel) {}
        }
        .alert("Comment", isPresented: Binding(get: { commenting != nil }, set: { if !$0 { commenting = nil } })) {
            // A field that was empty the last time would stay empty without a new identity.
            TextField("Comment", text: $comment).id(commenting)
            Button("Save") { if let id = commenting { model.attempt { try traffic.annotate(id) { $0.comment = comment.isEmpty ? nil : comment } } } }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Delete all \(traffic.exchanges.count) recorded exchanges of this session?", isPresented: $confirmsClear) {
            Button("Delete All", role: .destructive) { model.attempt { try model.clear(traffic) } }
        } message: { Text("This cannot be undone. Choose New Session instead to keep them.") }
    }

    @ViewBuilder private var detail: some View {
        if let e = traffic.selected { DetailView(exchange: e, store: traffic.store) } else {
            ContentUnavailableView(traffic.selection.count > 1 ? "\(traffic.selection.count) selected" : "Nothing selected", systemImage: "doc.text.magnifyingglass")
        }
    }

    // MARK: Filter bar

    private var bar: some View {
        VStack(spacing: 6) {
            HStack {
                Image(systemName: "line.3.horizontal.decrease.circle").foregroundStyle(.secondary)
                TextField("Words, or host:example.com method:POST status:4xx header.x-api-key:abc file:pdf -app:Chrome", text: $traffic.query).textFieldStyle(.roundedBorder)
                if traffic.isFiltering { ProgressView().controlSize(.small) }
                Toggle(isOn: $showsFilter) { Label(traffic.filter.conditions.isEmpty ? "Conditions" : "Conditions (\(traffic.filter.conditions.count))", systemImage: "slider.horizontal.3") }
                    .toggleStyle(.button)
                Menu {
                    ForEach(model.profile.savedFilters) { f in Button(f.name) { traffic.query = f.query; traffic.filter = f.node } }
                    if !model.profile.savedFilters.isEmpty {
                        Divider()
                        Menu("Delete") { ForEach(model.profile.savedFilters) { f in Button(f.name) { model.profile.savedFilters.removeAll { $0.id == f.id } } } }
                    }
                    Button("Save Current Filter…") { filterName = ""; savingFilter = true }.disabled(traffic.query.isEmpty && traffic.filter.conditions.isEmpty)
                } label: { Label("Saved", systemImage: "bookmark") }.fixedSize()
                if !traffic.query.isEmpty || !traffic.filter.conditions.isEmpty {
                    Button("Clear") { traffic.query = ""; traffic.filter = .everything }
                }
                NoiseMenu(traffic: traffic)
                Divider().frame(height: 18)
                Picker("Group by", selection: $traffic.grouping) { ForEach(Grouping.allCases, id: \.self) { Text($0.label).tag($0) } }.labelsHidden().fixedSize()
                    .help("How the sidebar groups the traffic")
                Button { beside.toggle() } label: { Image(systemName: beside ? "rectangle.split.1x2" : "rectangle.split.2x1") }.help(beside ? "Details below the list" : "Details beside the list")
                ExportMenu(traffic: traffic)
                Button { confirmsClear = true } label: { Image(systemName: "trash") }.help("Delete everything recorded in this session").disabled(traffic.exchanges.isEmpty)
            }
            if showsFilter { ScrollView { FilterEditor(node: $traffic.filter).padding(.horizontal, 4) }.frame(maxHeight: 220).fixedSize(horizontal: false, vertical: true) }
        }.padding(8)
    }

    // MARK: Table

    private var table: some View {
        Table(traffic.visible, selection: $traffic.selection, sortOrder: $traffic.sort) {
            TableColumn("") { StateIcon(exchange: $0) }.width(20)
            TableColumn("Time", value: \.startedAt) { Text($0.startedAt, format: .dateTime.hour().minute().second()).monospacedDigit() }.width(min: 60, ideal: 90)
            TableColumn("App", value: \.source.name) { Text($0.source.name) }.width(min: 60, ideal: 100)
            TableColumn("Method", value: \.method) { Text($0.method).fontWeight(.medium) }.width(min: 44, ideal: 60)
            TableColumn("Status", value: \.sortStatus) { e in Text(e.status.map(String.init) ?? (e.isFinished ? "–" : "…")).foregroundStyle(e.isFailure ? .red : .primary).monospacedDigit() }.width(min: 40, ideal: 48)
            TableColumn("Host", value: \.host) { Text($0.host).truncationMode(.head).lineLimit(1) }.width(min: 80, ideal: 170)
            TableColumn("Path or subject", value: \.shownTarget) { Text($0.shownTarget).lineLimit(1).truncationMode(.middle).help($0.url) }.width(min: 100, ideal: 260)
            TableColumn("Type", value: \.shownType) { Text($0.shownType).foregroundStyle(.secondary) }.width(min: 40, ideal: 80)
            TableColumn("Size", value: \.totalSize) { Text(Int64($0.totalSize), format: .byteCount(style: .file)).monospacedDigit() }.width(min: 50, ideal: 64)
            TableColumn("ms", value: \.sortDuration) { Text($0.milliseconds.map(String.init) ?? "").monospacedDigit() }.width(min: 36, ideal: 48)
        }
        .contextMenu(forSelectionType: UUID.self) { menu($0) }
        // Not what the filter hides: it may still be selected.
        .onDeleteCommand {
            let ids = traffic.selection.intersection(traffic.visible.map(\.id))
            if !ids.isEmpty { model.attempt { try traffic.delete(ids) } }
        }
        .overlay {
            if traffic.exchanges.isEmpty {
                ContentUnavailableView {
                    Label(traffic.isLive ? (model.isCapturing ? "Waiting for traffic" : "Not capturing") : "Empty session", systemImage: "antenna.radiowaves.left.and.right")
                } description: {
                    if traffic.isLive { Text(model.isCapturing ? "Use one of the chosen apps. Apps that were already open may need a restart." : "Finish the setup once, then press Start.") }
                } actions: { if traffic.isLive, !model.isCapturing { Button("Open Setup") { model.page = .setup } } }
            } else if traffic.visible.isEmpty {
                ContentUnavailableView {
                    Label("Nothing matches the filter", systemImage: "line.3.horizontal.decrease.circle")
                } description: { if traffic.hiddenNoise > 0 { Text("\(traffic.hiddenNoise) hidden as noise.") } } actions: {
                    if traffic.hiddenNoise > 0 { Button("Show Noise") { traffic.noise.hides = false } }
                }
            }
        }
    }

    @ViewBuilder private func menu(_ ids: Set<UUID>) -> some View {
        let chosen = traffic.exchanges.filter { ids.contains($0.id) }
        if chosen.count == 1, let e = chosen.first {
            Button("Copy URL") { Pasteboard.copy(e.url) }
            if e.proto.isHTTP {
                // Sent again it would be another request, and nobody would notice.
                let isCut = e.request.truncated
                if isCut { Text("Cannot be sent again: only the beginning of its body was recorded") }
                Button("Copy as cURL") { Pasteboard.copy(CurlExporter.command(e, body: traffic.store.body(e, .request))) }.disabled(isCut)
                Button("Send Again") { model.replay(e, body: traffic.store.body(e, .request)) }.disabled(isCut || model.engine == nil)
                Button("Edit and Send…") { model.compose(model.editable(e, body: traffic.store.body(e, .request))); openWindow(id: "compose") }.disabled(isCut)
            }
            Divider()
            Menu("Filter") {
                Button("Only this host") { traffic.query = "host:\(e.host)" }
                Button("Only this app") { traffic.query = "app:\"\(e.source.name)\"" }
                Button("Hide this host") { traffic.query += " -host:\(e.host)" }
                Button("Hide this app") { traffic.query += " -app:\"\(e.source.name)\"" }
                if let api = e.api {
                    Divider()
                    Button("Only \(api.format)") { traffic.query = "format:\"\(api.format)\"" }
                    if let c = api.chain { Button("All of this \(api.format == "OAuth" ? "sign-in" : "stream")") { traffic.query = "chain:\"=\(c.replacingOccurrences(of: "\"", with: "", options: .literal))\"" } }
                    if let op = api.operation { Button("Only this operation") { traffic.query = "operation:\"=\(op.replacingOccurrences(of: "\"", with: "", options: .literal))\"" } }
                }
                Divider()
                Button("This host is noise") { if !traffic.noise.hosts.contains(e.host) { traffic.noise.hosts.append(e.host) }; traffic.noise.hides = true }
                Button("This app is noise") { let app = e.source.bundleID ?? e.source.name; if !traffic.noise.apps.contains(app) { traffic.noise.apps.append(app) }; traffic.noise.hides = true }
            }
            Menu("Capture") {
                Button("Capture this app") { model.addApp(e.source, include: true) }
                Button("Do not capture this app") { model.addApp(e.source, include: false) }
                Button("Do not capture this host") { if !model.profile.scope.excludeHosts.contains(e.host) { model.profile.scope.excludeHosts.append(e.host) } }
            }
            Menu("Change") {
                Button("Always answer with this response") { model.makeRule(.answer, from: e, store: traffic.store) }.disabled(!e.proto.isHTTP || e.status == nil || e.response.truncated)
                Button("Change requests like this…") { model.makeRule(.request, from: e, store: traffic.store) }
                Button("Change responses like this…") { model.makeRule(.response, from: e, store: traffic.store) }
                Button("Block requests like this") { model.makeRule(.block, from: e, store: traffic.store) }
                Button("Stop at requests like this") { model.makeBreakpoint(from: e) }
            }
            Divider()
            Button("Comment…") { comment = e.comment ?? ""; commenting = e.id }
        }
        if chosen.count == 2 { Button("Compare") { comparison = Comparison(a: chosen[0], b: chosen[1]) } }
        if !chosen.isEmpty {
            Button(chosen.allSatisfy(\.flagged) ? "Remove Flag" : "Flag") { let on = !chosen.allSatisfy(\.flagged); model.attempt { try traffic.annotate(chosen.map(\.id)) { $0.flagged = on } } }
            Button("Delete", role: .destructive) { model.attempt { try traffic.delete(ids) } }
        }
    }
}

/// Switches the noise filter and says what counts as noise.
private struct NoiseMenu: View {
    @Bindable var traffic: TrafficModel

    var body: some View {
        Menu {
            Toggle("Hide Noise", isOn: $traffic.noise.hides)
            Divider()
            ForEach(NoiseKind.allCases, id: \.self) { k in
                Toggle(k.label, isOn: Binding(get: { traffic.noise.kinds.contains(k) }, set: { on in
                    traffic.noise.kinds.removeAll { $0 == k }
                    if on { traffic.noise.kinds.append(k) }
                }))
            }
            if !traffic.noise.hosts.isEmpty || !traffic.noise.apps.isEmpty {
                Divider()
                Menu("No Longer Noise") {
                    ForEach(traffic.noise.hosts, id: \.self) { h in Button(h) { traffic.noise.hosts.removeAll { $0 == h } } }
                    ForEach(traffic.noise.apps, id: \.self) { a in Button(a) { traffic.noise.apps.removeAll { $0 == a } } }
                }
            }
        } label: { Label(traffic.noise.hides ? "Noise (\(traffic.hiddenNoise) hidden)" : "Noise", systemImage: traffic.noise.hides ? "speaker.slash.fill" : "speaker.wave.2") }
        primaryAction: { traffic.noise.hides.toggle() }
        .fixedSize()
        .help("Hides analytics, pictures, system checks and the like. They are still recorded. What is flagged, changed, commented or has sensitive data stays in the list.")
    }
}

extension Exchange {
    var sortStatus: Int { status ?? 0 }
    var totalSize: Int { request.bodySize.capped(plus: response.bodySize) }
    var sortDuration: Double { duration ?? 0 }
    var shownTarget: String { mail.map { $0.subject.isEmpty ? "(no subject)" : $0.subject } ?? api?.operation.map { proto == .dns || target.isEmpty ? $0 : "\($0)  ·  \(target)" } ?? target }
    var shownType: String {
        if let api { return api.format }
        if proto != .http1 && proto != .http2 { return proto.rawValue }
        let type = (response.contentType ?? request.contentType ?? "").split(separator: ";").first.map(String.init) ?? ""
        return type.split(separator: "/").last.map(String.init) ?? ""
    }
}

struct StateIcon: View {
    var exchange: Exchange
    var body: some View {
        let (icon, color, text): (String, Color, String) = {
            if exchange.flagged { return ("flag.fill", .orange, "Flagged") }
            if !exchange.isFinished { return ("ellipsis.circle", .secondary, "In progress") }
            switch exchange.interception {
            case .refusedByApp: return ("lock.trianglebadge.exclamationmark.fill", .red, exchange.interception.label)
            case .failed: return ("xmark.octagon.fill", .red, exchange.error ?? "Failed")
            case .tunneled: return ("lock.fill", .secondary, exchange.note ?? exchange.interception.label)
            default: break
            }
            if !exchange.appliedRules.isEmpty || exchange.originalRequest != nil || exchange.originalResponse != nil { return ("wand.and.stars", .orange, "Changed") }
            if !exchange.findings.isEmpty { return ("exclamationmark.shield.fill", .yellow, "Sensitive data: " + exchange.findings.joined(separator: ", ")) }
            if exchange.interception == .plaintext { return ("lock.open", .orange, exchange.interception.label) }
            return ("lock.open.fill", .green, exchange.interception.label)
        }()
        Image(systemName: icon).foregroundStyle(color).help(text)
    }
}

struct CompareView: View {
    @Environment(\.dismiss) private var dismiss
    var a: Exchange, b: Exchange
    var store: SessionStore
    @State private var side = Side.request
    @State private var onlyChanges = false

    nonisolated private static func text(_ e: Exchange, _ side: Side, _ store: SessionStore) -> String {
        let m = e.message(side)
        let first = side == .request ? "\(e.method) \(e.url)" : "\(e.status ?? 0) \(e.statusText ?? "")"
        return first + "\n" + m.headers.map { "\($0.name): \($0.value)" }.sorted().joined(separator: "\n") + "\n\n" + BodyFormat.pretty(store.body(e, side), type: m.contentType)
    }

    var body: some View {
        VStack {
            HStack {
                Picker("", selection: $side) { Text("Request").tag(Side.request); Text("Response").tag(Side.response) }.pickerStyle(.segmented).fixedSize()
                Toggle("Only differences", isOn: $onlyChanges)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            DiffText(onlyChanges: onlyChanges) { [a, b, side, store] in TextDiff.lines(Self.text(a, side, store), Self.text(b, side, store)) }.id(side)
        }.padding().frame(minWidth: 800, minHeight: 560)
    }
}

struct DiffText: View {
    var onlyChanges = false
    var make: @Sendable () -> [TextDiff.Line]
    @State private var made: [TextDiff.Line]?
    init(onlyChanges: Bool = false, make: @escaping @Sendable () -> [TextDiff.Line]) { self.onlyChanges = onlyChanges; self.make = make }

    var body: some View {
        if let made { list(made.filter { !onlyChanges || $0.kind != .same }) } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity).task { let make = make; made = await Task.detached { make() }.value }
        }
    }
    private func list(_ lines: [TextDiff.Line]) -> some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(lines) { l in
                    Text((l.kind == .same ? "  " : l.kind == .added ? "+ " : l.kind == .removed ? "− " : "… ") + l.text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(l.kind == .added ? Color.green.opacity(0.18) : l.kind == .removed ? .red.opacity(0.18) : .clear)
                }
            }
        }.background(.background)
    }
}
