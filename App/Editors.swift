import InspectorCore
import InspectorEngine
import SwiftUI

/// Conditions joined by "all" or "any", nested as deep as needed.
struct FilterEditor: View {
    @Binding var node: FilterNode
    var fields = FilterField.allCases
    var remove: (() -> Void)?

    private var children: [FilterNode] {
        switch node {
        case .all(let n), .any(let n): return n
        case .not(let n): return [n]
        case .condition: return [node]
        }
    }
    private var isAny: Bool { if case .any = node { return true } else { return false } }
    private var isNot: Bool { if case .not = node { return true } else { return false } }
    private func set(_ list: [FilterNode], any: Bool? = nil) { node = any ?? isAny ? .any(list) : .all(list) }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                if isNot { Text("None of this:") } else {
                    Picker("", selection: Binding(get: { isAny }, set: { set(children, any: $0) })) { Text("All of").tag(false); Text("Any of").tag(true) }.labelsHidden().fixedSize()
                    Button { set(children + [.condition(FilterCondition(fields.contains(.host) ? .host : fields[0]))]) } label: { Label("Condition", systemImage: "plus") }
                    Button { set(children + [.any([])]) } label: { Label("Group", systemImage: "plus.square.on.square") }
                }
                if let remove { Button(action: remove) { Image(systemName: "minus.circle") } }
            }.buttonStyle(.borderless)
            ForEach(Array(children.enumerated()), id: \.offset) { i, child in
                if case .condition(let c) = child {
                    ConditionRow(condition: Binding(get: { c }, set: { replace(i, .condition($0)) }), fields: fields) { drop(i) }
                } else {
                    FilterEditor(node: Binding(get: { i < children.count ? children[i] : .everything }, set: { replace(i, $0) }), fields: fields) { drop(i) }.padding(.leading, 18)
                }
            }
        }
    }
    private func replace(_ i: Int, _ n: FilterNode) {
        var list = children
        guard i < list.count else { return }
        list[i] = n
        if isNot { node = .not(n) } else { set(list) }
    }
    private func drop(_ i: Int) {
        var list = children
        guard i < list.count else { return }
        list.remove(at: i)
        node = isAny ? .any(list) : .all(list)
    }
}

private struct ConditionRow: View {
    @Binding var condition: FilterCondition
    var fields: [FilterField]
    var remove: () -> Void

    var body: some View {
        HStack {
            Picker("", selection: $condition.negated) { Text("").tag(false); Text("not").tag(true) }.labelsHidden().frame(width: 60)
            Picker("", selection: $condition.field) { ForEach(fields.contains(condition.field) ? fields : fields + [condition.field], id: \.self) { Text($0.label).tag($0) } }.labelsHidden().frame(width: 170)
            if !fields.contains(condition.field) { Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange).help("Not known at that moment: this condition finds nothing") }
            if condition.field.takesKey { TextField("", text: $condition.key, prompt: Text("name")).labelsHidden().frame(width: 120) }
            Picker("", selection: $condition.op) { ForEach(FilterOp.allCases, id: \.self) { Text($0.label).tag($0) } }.labelsHidden().frame(width: 130)
            if condition.op != .exists { TextField("", text: $condition.value, prompt: Text("value")).labelsHidden().frame(minWidth: 120) }
            if condition.op == .matches, !condition.value.isEmpty, RegexCache.regex(condition.value) == nil { Image(systemName: "exclamationmark.triangle").foregroundStyle(.red).help("Not a valid regular expression") }
            Button(action: remove) { Image(systemName: "minus.circle") }.buttonStyle(.borderless)
        }.textFieldStyle(.roundedBorder)
    }
}

// MARK: Rules

struct RulesView: View {
    @Environment(\.undoManager) private var undo
    @Environment(AppModel.self) private var model
    @State private var selected: UUID?

    var body: some View {
        @Bindable var model = model
        HSplitView {
            VStack(spacing: 0) {
                OffNotice()
                ScopeNotice()
                List(selection: $selected) {
                    ForEach($model.profile.rules) { $r in
                        HStack {
                            Toggle("", isOn: $r.enabled).labelsHidden()
                            VStack(alignment: .leading) { Text(r.name); Text("\(r.side == .request ? "Request" : "Response"): \(r.actions.map(\.label).joined(separator: ", "))").font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                        }.tag(r.id)
                    }.onMove { model.profile.rules.move(fromOffsets: $0, toOffset: $1) }
                }
                ListButtons(canRemove: selected != nil) {
                    let r = Rule(name: "New rule", filter: .all([.condition(FilterCondition(.host, .equals, ""))]), actions: [.setHeader(name: "", value: "")])
                    model.profile.rules.append(r)
                    selected = r.id
                } remove: { model.remove(selected, from: \.profile.rules, "Delete Rule", undo: undo) }
            }.frame(minWidth: 240, idealWidth: 300, maxWidth: 420)
            if let i = model.profile.rules.firstIndex(where: { $0.id == selected }) {
                RuleEditor(rule: Binding(get: { i < model.profile.rules.count ? model.profile.rules[i] : Rule(name: "") }, set: { if i < model.profile.rules.count { model.profile.rules[i] = $0 } })).id(selected)
            } else {
                ContentUnavailableView("Rules change requests and responses", systemImage: "arrow.triangle.branch",
                                       description: Text("They run from top to bottom while interventions are on. The quickest way to one: right-click a request → Change."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear(perform: choose)
        // Made in the window of a session while this page is open.
        .onChange(of: model.focus) { if model.focus != nil { choose() } }
    }
    private func choose() {
        selected = model.focus ?? selected ?? model.profile.rules.first?.id
        model.focus = nil
    }
}

struct OffNotice: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        if !model.interventions {
            HStack { Label("Interventions are off: nothing here has an effect.", systemImage: "wand.and.stars").font(.callout); Spacer(); Button("Turn On") { model.interventions = true } }
                .padding(8).background(.orange.opacity(0.15))
        }
    }
}

/// Says what rules and breakpoints cannot see.
private struct ScopeNotice: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        if let limits = model.profile.scope.limits {
            HStack { Label(limits + ".", systemImage: "scope").font(.callout).lineLimit(4); Spacer(); Button("Change…") { model.page = .apps } }
                .padding(8).background(.quaternary)
        }
    }
}

extension AppModel {
    /// Takes one out of a list of the profile; Undo puts it back where it was.
    func remove<T: Identifiable>(_ id: T.ID?, from list: ReferenceWritableKeyPath<AppModel, [T]>, _ name: String, undo: UndoManager?) {
        guard let i = self[keyPath: list].firstIndex(where: { $0.id == id }) else { return }
        let item = self[keyPath: list].remove(at: i), profileID = profile.id
        undo?.registerUndo(withTarget: self) { m in
            MainActor.assumeIsolated {
                // Another profile may be in use by now.
                guard m.profile.id == profileID, !m[keyPath: list].contains(where: { $0.id == item.id }) else { return }
                m[keyPath: list].insert(item, at: min(i, m[keyPath: list].count))
                undo?.registerUndo(withTarget: m) { m in MainActor.assumeIsolated { m.remove(item.id, from: list, name, undo: undo) } }
                undo?.setActionName(name)
            }
        }
        undo?.setActionName(name)
    }
}

struct ListButtons: View {
    var canRemove: Bool
    var add: () -> Void
    var remove: () -> Void
    var body: some View {
        HStack { Button(action: add) { Image(systemName: "plus") }.accessibilityLabel("Add"); Button(action: remove) { Image(systemName: "minus") }.accessibilityLabel("Delete").disabled(!canRemove); Spacer() }.padding(8).background(.bar)
    }
}

private struct RuleEditor: View {
    @Binding var rule: Rule
    var body: some View {
        Form {
            Section {
                TextField("Name", text: $rule.name)
                Picker("Changes the", selection: $rule.side) { Text("Request").tag(Side.request); Text("Response").tag(Side.response) }.pickerStyle(.segmented)
            }
            Section("When") {
                FilterEditor(node: $rule.filter, fields: FilterField.allCases.filter { $0.isKnown(at: rule.side) })
                if rule.filter.conditions.isEmpty { Text("No conditions: applies to everything.").foregroundStyle(.orange) }
            }
            Section("Do, in this order") {
                ForEach(Array(rule.actions.enumerated()), id: \.offset) { i, _ in
                    HStack(alignment: .top) {
                        ActionEditor(action: Binding(get: { i < rule.actions.count ? rule.actions[i] : .delay(milliseconds: 0) }, set: { if i < rule.actions.count { rule.actions[i] = $0 } }))
                        Button { rule.actions.remove(at: i) } label: { Image(systemName: "minus.circle") }.buttonStyle(.borderless)
                    }
                }
                Menu("Add action") { ForEach(RuleAction.templates.filter { $0.applies(to: rule.side) }, id: \.label) { a in Button(a.label) { rule.actions.append(a) } } }.fixedSize()
                if rule.actions.contains(where: { !$0.applies(to: rule.side) }) { Label("Some actions do not work on a \(rule.side.rawValue).", systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
            }
            Section { Text("For mail, a blocked message is refused with an error the mail app shows; the server never gets it. Header and body actions change the message itself.").font(.callout).foregroundStyle(.secondary) }
        }.formStyle(.grouped)
    }
}

extension RuleAction {
    func applies(to side: Side) -> Bool {
        switch self {
        case .setMethod, .replaceInURL, .setQuery, .redirect: return side == .request
        case .setStatus: return side == .response
        case .setHeader, .removeHeader, .setCookie, .setJSON, .replaceInBody, .setBody, .setBodyFromFile, .respond, .respondWithFile, .block, .delay: return true
        }
    }
}

private struct ActionEditor: View {
    @Binding var action: RuleAction

    private func text(_ title: String, _ value: String, _ make: @escaping (String) -> RuleAction) -> some View {
        TextField(title, text: Binding(get: { value }, set: { action = make($0) }), prompt: Text(title)).labelsHidden()
    }
    private func number(_ title: String, _ value: Int, _ make: @escaping (Int) -> RuleAction) -> some View {
        TextField(title, value: Binding(get: { value }, set: { action = make($0) }), format: .number.grouping(.never)).labelsHidden().frame(width: 80)
    }
    private func long(_ value: String, _ make: @escaping (String) -> RuleAction) -> some View {
        TextEditor(text: Binding(get: { value }, set: { action = make($0) })).font(.system(.callout, design: .monospaced)).frame(height: 140).border(.separator)
    }
    private func file(_ path: String, _ make: @escaping (String) -> RuleAction) -> some View {
        HStack { Text(path.isEmpty ? "No file" : path).lineLimit(1).truncationMode(.head); Button("Choose…") { if let u = SessionFiles.choose() { action = make(u.path) } } }
    }

    var body: some View {
        VStack(alignment: .leading) {
            Text(action.label).fontWeight(.medium)
            fields.textFieldStyle(.roundedBorder)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder private var fields: some View {
        switch action {
        case .setMethod(let m): text("GET", m) { .setMethod($0) }
        case let .redirect(host, port):
            HStack {
                text("host", host) { .redirect(host: $0, port: port) }
                TextField("port", text: Binding(get: { port.map(String.init) ?? "" }, set: { action = .redirect(host: host, port: Int($0)) }), prompt: Text("same port")).labelsHidden().frame(width: 90)
            }
        case let .replaceInURL(find, with, regex): replace(find, with, regex) { .replaceInURL(find: $0, with: $1, regex: $2) }
        case let .replaceInBody(find, with, regex): replace(find, with, regex) { .replaceInBody(find: $0, with: $1, regex: $2) }
        case let .setQuery(n, v): pair(n, v) { .setQuery(name: $0, value: $1) }
        case let .setHeader(n, v): pair(n, v) { .setHeader(name: $0, value: $1) }
        case let .setCookie(n, v): pair(n, v) { .setCookie(name: $0, value: $1) }
        case let .setJSON(p, v): HStack { text("path: player.health, items.*.hp or **.health", p) { .setJSON(path: $0, value: v) }; text("value (JSON or text)", v) { .setJSON(path: p, value: $0) } }
        case .removeHeader(let n): text("name", n) { .removeHeader(name: $0) }
        case .setBody(let b): long(b) { .setBody($0) }
        case .setBodyFromFile(let p): file(p) { .setBodyFromFile(path: $0) }
        case .setStatus(let s): number("status", s) { .setStatus($0) }
        case let .respond(status, type, body):
            HStack { number("status", status) { .respond(status: $0, contentType: type, body: body) }; text("content type", type) { .respond(status: status, contentType: $0, body: body) } }
            long(body) { .respond(status: status, contentType: type, body: $0) }
        case let .respondWithFile(path, status):
            HStack { number("status", status) { .respondWithFile(path: path, status: $0) }; file(path) { .respondWithFile(path: $0, status: status) } }
        case .block(let kind): Picker("", selection: Binding(get: { kind }, set: { action = .block($0) })) { ForEach(BlockKind.allCases, id: \.self) { Text($0.label).tag($0) } }.labelsHidden().fixedSize()
        case .delay(let ms): HStack { number("ms", ms) { .delay(milliseconds: $0) }; Text("milliseconds") }
        }
    }
    private func pair(_ n: String, _ v: String, _ make: @escaping (String, String) -> RuleAction) -> some View {
        HStack { text("name", n) { make($0, v) }; text("value", v) { make(n, $0) } }
    }
    private func replace(_ f: String, _ w: String, _ r: Bool, _ make: @escaping (String, String, Bool) -> RuleAction) -> some View {
        HStack { text("find", f) { make($0, w, r) }; text("replace with", w) { make(f, $0, r) }; Toggle("regex", isOn: Binding(get: { r }, set: { action = make(f, w, $0) })) }
    }
}

// MARK: Breakpoints

struct BreakpointsView: View {
    @Environment(\.undoManager) private var undo
    @Environment(AppModel.self) private var model
    @State private var selected: UUID?

    var body: some View {
        @Bindable var model = model
        HSplitView {
            VStack(spacing: 0) {
                OffNotice()
                ScopeNotice()
                List(selection: $selected) {
                    ForEach($model.profile.breakpoints) { $b in HStack { Toggle("", isOn: $b.enabled).labelsHidden(); Text(b.name) }.tag(b.id) }
                }
                ListButtons(canRemove: selected != nil) {
                    let b = Breakpoint(name: "New breakpoint", filter: .all([.condition(FilterCondition(.host, .equals, ""))]))
                    model.profile.breakpoints.append(b)
                    selected = b.id
                } remove: { model.remove(selected, from: \.profile.breakpoints, "Delete Breakpoint", undo: undo) }
            }.frame(minWidth: 240, idealWidth: 300, maxWidth: 420)
            Form {
                if let i = model.profile.breakpoints.firstIndex(where: { $0.id == selected }) {
                    let b = Binding(get: { i < model.profile.breakpoints.count ? model.profile.breakpoints[i] : Breakpoint(name: "") }, set: { if i < model.profile.breakpoints.count { model.profile.breakpoints[i] = $0 } })
                    Section { TextField("Name", text: b.name) }
                    Section("Stop") {
                        Toggle("Before the request goes to the server", isOn: b.onRequest)
                        Toggle("Before the response goes to the app", isOn: b.onResponse)
                        Toggle("Only once", isOn: b.once)
                    }
                    Section("When") {
                        FilterEditor(node: b.filter, fields: FilterField.allCases.filter { f in b.wrappedValue.onRequest && f.isKnown(at: .request) || b.wrappedValue.onResponse && f.isKnown(at: .response) })
                        Text("“Anything contains” looks everywhere: URL, headers, tokens (JWT), body and files, also in base64 or hex. With it, or with a condition on the body, the messages of open WebSockets are stopped too.").font(.callout).foregroundStyle(.secondary)
                    }
                } else {
                    Section { Text("A breakpoint holds a message until you let it go on, as it is or changed. The held ones appear above every page.") }
                }
                Section("All breakpoints") {
                    TextField("Go on by itself after (seconds)", value: $model.profile.breakpointTimeout, format: .number.grouping(.never))
                    Text("Most apps give up after 60 seconds or less.").font(.callout).foregroundStyle(.secondary)
                }
            }.formStyle(.grouped).frame(maxWidth: .infinity)
        }
        .onAppear(perform: choose)
        .onChange(of: model.focus) { if model.focus != nil { choose() } }
    }
    private func choose() { selected = model.focus ?? selected ?? model.profile.breakpoints.first?.id; model.focus = nil }
}

struct PausedBar: View {
    @Environment(AppModel.self) private var model
    @State private var editing: PausedMessageBox?
    struct PausedMessageBox: Identifiable { var id: UUID; var message: InspectorEngine.PausedMessage }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Label("\(model.paused.count) held at breakpoints", systemImage: "pause.circle.fill").fontWeight(.semibold)
                Spacer()
                Button("Let All Go On") { model.engine?.breakpoints.resumeAll() }
            }
            ScrollView {
                ForEach(model.paused) { p in
                    HStack {
                        Text(p.message != nil ? "Message \(p.side == .request ? "to" : "from") the server" : p.side == .request ? "Request" : "Response").foregroundStyle(.secondary)
                        Text("\(p.exchange.method) \(p.exchange.url)").lineLimit(1).truncationMode(.middle)
                        Spacer()
                        TimeLeft(message: p).foregroundStyle(.secondary)
                        Button("More Time") { model.engine?.breakpoints.giveTime(p.id) }.help("The time limit starts again. The app itself may give up earlier")
                        Button("Edit…") { editing = PausedMessageBox(id: p.id, message: p) }
                        Button("Go On") { model.engine?.breakpoints.decide(p.id, .resume(nil, nil)) }
                        Button("Abort") { model.engine?.breakpoints.decide(p.id, .abort) }
                    }
                }
            }.frame(maxHeight: 110).fixedSize(horizontal: false, vertical: true)
        }
        .padding(8).background(.orange.opacity(0.18))
        #if DEBUG
        .onAppear { if Screenshots.shows("paused"), let p = model.paused.first { editing = PausedMessageBox(id: p.id, message: p) } }
        #endif
        .sheet(item: $editing) { PausedEditor(message: $0.message) }
    }
}

private struct TimeLeft: View {
    var message: InspectorEngine.PausedMessage
    var body: some View {
        if message.isKept { Text("being edited") } else { Text(message.deadline, style: .timer).monospacedDigit() }
    }
}

/// Text for the body when it is text; anything else can only be replaced by a file.
struct BodyEditor: View {
    @Binding var data: Data
    @State private var text: String?
    init(data: Binding<Data>) { _data = data; _text = State(initialValue: data.wrappedValue.isEmpty ? "" : TextDecoding.string(data.wrappedValue)) }

    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                Text("Body (\(Int64(data.count).formatted(.byteCount(style: .file))))").fontWeight(.medium)
                Spacer()
                Button("Pretty JSON") { text = BodyFormat.pretty(data, type: "application/json"); data = Data(text!.utf8) }.disabled(text?.isEmpty ?? true)
                Button("From File…") { if let u = SessionFiles.choose(), let d = try? Data(contentsOf: u) { data = d; text = TextDecoding.string(d) } }
            }
            if let t = text {
                TextEditor(text: Binding(get: { t }, set: { text = $0; data = Data($0.utf8) })).font(.system(.callout, design: .monospaced)).border(.separator)
            } else { CodeText(text: HexDump.text(data)).border(.separator) }
        }.frame(minHeight: 180)
    }
}

private struct HeadersEditor: View {
    @Binding var headers: [Header]
    @State private var text = ""
    var body: some View {
        VStack(alignment: .leading) {
            Text("Headers").fontWeight(.medium)
            TextEditor(text: $text).font(.system(.callout, design: .monospaced)).frame(minHeight: 110).border(.separator)
                .onAppear { text = headers.map { "\($0.name): \($0.value)" }.joined(separator: "\n") }
                .onChange(of: text) { headers = MIME.headerFields(text) }
        }
    }
}

private struct PausedEditor: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var message: InspectorEngine.PausedMessage
    @State private var request: EditableRequest
    @State private var response: EditableResponse
    @State private var answers: Bool
    @State private var text: Data

    init(message: InspectorEngine.PausedMessage) {
        self.message = message
        _request = State(initialValue: message.request ?? EditableRequest(method: "", scheme: "", host: "", port: 0, target: "", headers: [], body: Data()))
        _response = State(initialValue: message.response ?? EditableResponse(status: 200, headers: [Header("Content-Type", "application/json")], body: Data("{}".utf8)))
        _answers = State(initialValue: message.request == nil)
        _text = State(initialValue: message.message ?? Data())
    }
    private var stillThere: Bool { model.paused.contains { $0.id == message.id } }
    /// A client would wait for the rest of an answer that has no proper status.
    private var isSendable: Bool { message.message != nil || !answers || (100...999).contains(response.status) }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(message.message != nil ? "WebSocket message \(message.side == .request ? "to" : "from") \(message.exchange.host)" : message.request == nil ? "Response to \(message.exchange.url)" : "Request").font(.headline).lineLimit(1)
                Spacer()
                if stillThere { Text("Waits while you edit").foregroundStyle(.secondary) } else { Text("It is no longer held").foregroundStyle(.red) }
            }
            if message.request != nil {
                Picker("", selection: $answers) { Text("Send this request").tag(false); Text("Answer here instead").tag(true) }.pickerStyle(.segmented).labelsHidden()
            }
            if message.message != nil { BodyEditor(data: $text) } else if answers { ResponseFields(response: $response) } else { RequestFields(request: $request) }
            HStack {
                Button(message.message != nil ? "Drop" : "Abort", role: .destructive) { decide(.abort) }.disabled(!stillThere)
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Go On Unchanged") { decide(.resume(nil, nil)) }.disabled(!stillThere)
                Button("Go On with Changes") { decide(message.message != nil ? .message(text) : message.request == nil ? .resume(nil, response) : answers ? .respond(response) : .resume(changed, nil)) }.keyboardShortcut(.defaultAction).disabled(!stillThere || !isSendable)
            }
        }.padding().frame(minWidth: 720, minHeight: 600)
        .onAppear { model.engine?.breakpoints.keep(message.id) }
        .onDisappear { model.engine?.breakpoints.giveTime(message.id) }
    }
    private var changed: EditableRequest {
        var r = request
        r.host = EditableRequest.asciiHost(r.host)
        return r
    }
    private func decide(_ d: InspectorEngine.PauseDecision) { model.engine?.breakpoints.decide(message.id, d); dismiss() }
}

struct RequestFields: View {
    @Binding var request: EditableRequest
    var body: some View {
        HStack {
            TextField("Method", text: $request.method).frame(width: 80)
            Picker("", selection: $request.scheme) { Text("https").tag("https"); Text("http").tag("http"); if !["http", "https"].contains(request.scheme) { Text(request.scheme).tag(request.scheme) } }.labelsHidden().fixedSize()
            TextField("Host", text: $request.host)
            TextField("Port", value: $request.port, format: .number.grouping(.never)).frame(width: 70)
        }.textFieldStyle(.roundedBorder)
        TextField("Path and query", text: $request.target).textFieldStyle(.roundedBorder)
        HeadersEditor(headers: $request.headers)
        BodyEditor(data: $request.body)
    }
}

private struct ResponseFields: View {
    @Binding var response: EditableResponse
    var body: some View {
        HStack { Text("Status"); TextField("Status", value: Binding(get: { response.status }, set: { if $0 != response.status { response.status = $0; response.reason = "" } }), format: .number.grouping(.never)).frame(width: 80) }.textFieldStyle(.roundedBorder)
        HeadersEditor(headers: $response.headers)
        BodyEditor(data: $response.body)
    }
}

struct ComposeView: View {
    @Environment(AppModel.self) private var model
    @State private var sending = false
    var body: some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: 10) {
            RequestFields(request: $model.draft).id(model.draftID)
            HStack {
                Text("Goes through the rules and breakpoints like any other. The result appears in the current session as “Traffic Inspector”.").font(.callout).foregroundStyle(.secondary)
                Spacer()
                if sending { ProgressView().controlSize(.small) }
                Button("Send") { sending = true; Task {
                    var r = model.draft
                    r.host = EditableRequest.asciiHost(r.host)
                    await model.engine?.send(r)
                    sending = false
                } }.keyboardShortcut(.defaultAction).disabled(sending || model.draft.host.isEmpty || model.engine == nil)
            }
        }.padding()
    }
}
