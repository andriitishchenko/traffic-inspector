import InspectorCore
import PDFKit
import QuickLook
import SwiftUI
import UniformTypeIdentifiers

struct DetailView: View {
    var exchange: Exchange
    var store: SessionStore
    @State private var tab = Tab.initial
    @State private var tokens: [WebToken] = []
    @State private var encoded: [EncodedValue] = []
    enum Tab: String, Hashable { case overview, request, response, tokens, decoded, frames, files, changes
        static var initial: Tab {
            #if DEBUG
            return Screenshots.tab.flatMap(Tab.init) ?? .overview
            #else
            return .overview
            #endif
        }
    }

    private var tabs: [(Tab, String)] {
        var t: [(Tab, String)] = [(.overview, "Overview"), (.request, "Request"), (.response, "Response")]
        if !tokens.isEmpty { t.append((.tokens, "Tokens (\(tokens.count))")) }
        if !encoded.isEmpty { t.append((.decoded, "Decoded (\(encoded.count))")) }
        if exchange.hasMessages { t.append((.frames, "Messages")) }
        if !exchange.files.isEmpty { t.append((.files, "Files (\(exchange.files.count))")) }
        if exchange.originalRequest != nil || exchange.originalResponse != nil { t.append((.changes, "Changes")) }
        return t
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) { ForEach(tabs, id: \.0) { Text($0.1).tag($0.0) } }.pickerStyle(.segmented).labelsHidden().padding(8)
            Divider()
            switch tabs.contains(where: { $0.0 == tab }) ? tab : .overview {
            case .overview: Overview(e: exchange)
            case .request: MessageView(exchange: exchange, side: .request, store: store)
            case .response: MessageView(exchange: exchange, side: .response, store: store)
            case .tokens: TokensView(tokens: tokens, usedAt: exchange.startedAt)
            case .decoded: DecodedView(values: encoded).id(exchange.id)
            case .frames: FramesView(exchange: exchange, store: store).id(exchange.id)
            case .files: FilesView(exchange: exchange, store: store)
            case .changes: ChangesView(exchange: exchange, store: store)
            }
        }
        .task(id: "\(exchange.id)\(exchange.isFinished)") {
            let (e, store) = (exchange, store)
            let found = await Task.detached {
                let request = store.body(e, .request), response = store.body(e, .response)
                return (WebToken.find(in: e, request: request, response: response, frames: e.hasMessages ? store.frames(e.id) : []),
                        Encoded.find(in: e, request: request, response: response))
            }.value
            if !Task.isCancelled { (tokens, encoded) = found }
        }
        .onChange(of: exchange.id) { (tokens, encoded) = ([], []) }
    }
}

/// What was written in base64, hex or compressed inside the exchange, each shown as what it is.
private struct DecodedView: View {
    var values: [EncodedValue]
    @State private var chosen = 0

    var body: some View {
        VSplitView {
            List(values, selection: Binding(get: { chosen }, set: { chosen = $0 ?? 0 })) { v in
                HStack {
                    Text(v.place).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text("\(v.steps.joined(separator: " → ")) → \(v.type) · \(Int64(v.data.count).formatted(.byteCount(style: .file)))").font(.callout).foregroundStyle(.secondary).lineLimit(1)
                }.tag(v.id)
            }.frame(minHeight: 80, idealHeight: 140)
            if let v = values.first(where: { $0.id == chosen }) ?? values.first {
                BodyView(data: v.data, type: v.type, name: "decoded").id(v.id).frame(minHeight: 160)
            }
        }
    }
}

/// Every JWT of the exchange, readable.
private struct TokensView: View {
    var tokens: [WebToken]
    var usedAt: Date

    var body: some View {
        Form {
            ForEach(tokens) { t in
                Section {
                    ForEach(t.warnings(usedAt: usedAt), id: \.self) { Label($0, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
                    row("Found in", t.places.joined(separator: "\n"))
                    row("Issuer", t.issuer)
                    row("Subject", t.subject)
                    row("Audience", t.audience.joined(separator: ", "))
                    row("Issued", t.issuedAt.map(Self.time))
                    row("Valid from", t.notBefore.map(Self.time))
                    row("Expires", t.expiresAt.map { Self.time($0) + ($0 > .now ? "" : " (over now)") })
                    row("Algorithm", t.algorithm)
                    if let p = t.payload { json("Content", p) } else { Text("The content is encrypted (JWE): only the server can read it.").foregroundStyle(.secondary) }
                    json("Header", t.header)
                    HStack {
                        Button("Copy Content") { copy(t.payload ?? t.header) }
                        Button("Copy Token") { copy(t.raw) }
                        Spacer()
                        Text(t.isEncrypted ? "" : "The signature was not checked: that needs the issuer's key.").font(.callout).foregroundStyle(.secondary)
                    }
                } header: { Text(t.type.map { "Token (\($0))" } ?? "Token") }
            }
        }.formStyle(.grouped)
    }

    private static func time(_ d: Date) -> String { d.formatted(date: .abbreviated, time: .standard) }
    private func copy(_ s: String) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(s, forType: .string) }
    @ViewBuilder private func row(_ name: String, _ value: String?) -> some View {
        if let value, !value.isEmpty { LabeledContent(name) { Text(value).textSelection(.enabled).multilineTextAlignment(.trailing) } }
    }
    private func json(_ name: String, _ s: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(name).foregroundStyle(.secondary)
            Text(s.prefix(100_000)).font(.system(.callout, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct Overview: View {
    var e: Exchange
    var body: some View {
        Form {
            Section {
                row("URL", e.url)
                row("Result", [e.status.map(String.init), e.statusText].compactMap { $0 }.joined(separator: " "))
                row("Part of", e.api?.chain)
                row("API", e.api.map { [$0.format, $0.operation].compactMap { $0 }.joined(separator: ": ") })
                row("API error", e.api?.error)
                row("Error", e.error)
                row("Note", e.note)
                row("Comment", e.comment)
                row("Sensitive data", e.findings.isEmpty ? nil : e.findings.joined(separator: ", "))
                row("Changed by rules", e.appliedRules.isEmpty ? nil : e.appliedRules.joined(separator: ", "))
            }
            if let m = e.mail {
                Section("Mail") {
                    row("Account", m.account)
                    row("From", m.from)
                    row("To", m.to.joined(separator: ", "))
                    row("Subject", m.subject)
                }
            }
            Section("Source") {
                row("App", e.source.name)
                row("Bundle ID", e.source.bundleID)
                row("Signing ID", e.source.signingID)
                row("Process", e.source.pid.map(String.init))
                row("Executable", e.source.path)
                row("Device", e.source.device)
            }
            Section("Connection") {
                row("Interception", e.interception.label)
                row("Protocol", e.proto.rawValue)
                row("Server address", e.remoteAddress.map { "\($0):\(e.port)" })
                row("App ↔ inspector", e.clientTLS)
                row("Inspector ↔ server", e.serverTLS)
            }
            Section("Timing and size") {
                row("Started", e.startedAt.formatted(date: .abbreviated, time: .standard))
                row("First byte after", e.respondedAt.map { "\(Exchange.milliseconds($0.timeIntervalSince(e.startedAt))) ms" })
                row("Finished after", e.milliseconds.map { "\($0) ms" })
                row("Request body", Int64(e.request.bodySize).formatted(.byteCount(style: .file)))
                row("Response body", Int64(e.response.bodySize).formatted(.byteCount(style: .file)))
            }
        }.formStyle(.grouped)
    }
    @ViewBuilder private func row(_ name: String, _ value: String?) -> some View {
        if let value, !value.isEmpty { LabeledContent(name) { Text(value).textSelection(.enabled).multilineTextAlignment(.trailing) } }
    }
}

private struct FieldTable: View {
    var fields: [Header]
    var body: some View {
        Grid(alignment: .topLeading, horizontalSpacing: 12, verticalSpacing: 3) {
            ForEach(Array(fields.enumerated()), id: \.offset) { _, f in
                GridRow {
                    Text(f.name).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
                    Text(f.value).frame(maxWidth: .infinity, alignment: .leading)
                }.font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            }
        }
    }
}

private struct MessageView: View {
    var exchange: Exchange
    var side: Side
    var store: SessionStore
    @Environment(AppModel.self) private var model
    @State private var content: (of: String, data: Data)?
    @State private var headersOpen = true

    private var info: MessageInfo { exchange.message(side) }
    private var key: String { "\(exchange.id)\(side)\(exchange.isFinished)" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text(side == .request ? "\(exchange.method) \(exchange.target)" : exchange.status.map { "\($0) \(exchange.statusText ?? "")" } ?? "No answer")
                        .font(.system(.body, design: .monospaced)).fontWeight(.semibold).textSelection(.enabled)
                    DisclosureGroup("Headers (\(info.headers.count))", isExpanded: $headersOpen) { FieldTable(fields: info.headers) }
                    if side == .request, !exchange.queryItems.isEmpty { DisclosureGroup("Query (\(exchange.queryItems.count))") { FieldTable(fields: exchange.queryItems) } }
                    if side == .request, !Cookies.parse(exchange).isEmpty { DisclosureGroup("Cookies") { FieldTable(fields: Cookies.parse(exchange)) } }
                    if !info.trailers.isEmpty { DisclosureGroup("Trailers") { FieldTable(fields: info.trailers) } }
                }.padding(10).frame(maxWidth: .infinity, alignment: .leading)
            }.frame(maxHeight: headersOpen ? 260 : 130)
            Divider()
            if info.truncated { Label("Only the beginning was recorded (limit in Settings).", systemImage: "scissors").font(.callout).padding(6) }
            // Not that of the exchange chosen before.
            if let content = content.flatMap({ $0.of == key ? $0.data : nil }) {
                if content.isEmpty { ContentUnavailableView("No body", systemImage: "doc").frame(maxWidth: .infinity, maxHeight: .infinity) } else {
                    BodyView(data: content, type: exchange.proto == .dns ? "application/dns-message" : info.contentType, name: exchange.path, isMail: exchange.proto.isMail, encoding: info.headers.first("grpc-encoding"), setField: exchange.proto.isHTTP ? { model.makeRule(setting: $0, to: $1, in: side, from: exchange) } : nil).id("\(exchange.id)\(side)\(content.count)")
                }
            } else { ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity) }
        }
        .task(id: key) {
            let (e, side, store, key) = (exchange, side, store, key)
            let loaded = await Task.detached { store.body(e, side) }.value
            // Another exchange may have been chosen meanwhile, and be shown already.
            if !Task.isCancelled { content = (key, loaded) }
        }
    }
}

enum BodyFormat: String, CaseIterable, Identifiable {
    case json = "JSON", tree = "Tree", events = "Events", xml = "XML", dns = "DNS", form = "Form", parts = "Parts", image = "Image", pdf = "PDF", protobuf = "Protobuf", text = "Text", hex = "Hex"
    var id: String { rawValue }

    /// The ways this body can be shown, the best one first.
    static func available(_ d: Data, type: String?, isMail: Bool) -> [BodyFormat] {
        let type = type?.lowercased() ?? "", found = FileInspector.detectType(d)
        var out: [BodyFormat] = []
        if isMail || type.hasPrefix("multipart/") { out.append(.parts) }
        if type.contains("x-www-form-urlencoded") { out.append(.form) }
        if let first = d.first(where: { ![0x20, 0x0A, 0x0D, 0x09].contains($0) }), first == 0x7B || first == 0x5B, JSONValue.objects(d) != nil { out += d.count < 5 << 20 ? [.json, .tree] : [.json] }
        if type.hasPrefix("text/event-stream"), d.count < 16 << 20 { out.append(.events) }
        if !type.contains("html"), !type.hasPrefix("image/"), XML.pretty(d) != nil { out.append(.xml) }
        if type == "application/dns-message" { out.append(.dns) }
        if found.hasPrefix("image/") || type.hasPrefix("image/") { out.append(.image) }
        if found == "application/pdf" { out.append(.pdf) }
        if type.contains("protobuf") || type.contains("grpc") { out.append(.protobuf) }
        let isText = TextDecoding.isText(d, contentType: type, limit: 64 * 1024)
        out += isText ? [.text, .hex] : [.hex, .text]
        if !isText, !out.contains(.protobuf), d.count < 1 << 20, Protobuf.describe(d) != nil { out.append(.protobuf) }
        return out
    }

    static func pretty(_ d: Data, type: String?) -> String { TextDecoding.pretty(d, contentType: type) ?? HexDump.text(d, limit: 16 * 1024) }
}

struct BodyView: View {
    var data: Data
    var type: String?
    var name: String
    var isMail = false
    /// How gRPC messages are compressed.
    var encoding: String?
    /// Makes a rule from a path and a JSON value. Nil where rules cannot change the content.
    var setField: ((String, String) -> Void)?
    @State private var chosen: BodyFormat?
    @State private var preview: URL?
    @State private var formats: [BodyFormat] = []

    var body: some View {
        if formats.isEmpty {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                .task { let (d, t, m) = (data, type, isMail); formats = await Task.detached { BodyFormat.available(d, type: t, isMail: m) }.value }
        } else { content }
    }

    @ViewBuilder private var content: some View {
        let format = chosen.flatMap { formats.contains($0) ? $0 : nil } ?? formats[0]
        VStack(spacing: 0) {
            HStack {
                Picker("", selection: Binding(get: { format }, set: { chosen = $0 })) { ForEach(formats) { Text($0.rawValue).tag($0) } }.pickerStyle(.segmented).labelsHidden().fixedSize()
                Spacer()
                Text("\(FileInspector.detectType(data)) · \(Int64(data.count).formatted(.byteCount(style: .file)))").font(.callout).foregroundStyle(.secondary).lineLimit(1)
                Button { preview = AppModel.previewFile(data, name: fileName) } label: { Image(systemName: "eye") }.help("Quick Look")
                Button { SessionFiles.save(data, name: fileName) } label: { Image(systemName: "square.and.arrow.down") }.help("Save to a file")
            }.buttonStyle(.borderless).padding(6)
            Divider()
            show(format).frame(maxWidth: .infinity, maxHeight: .infinity)
        }.quickLookPreview($preview)
    }

    private var fileName: String {
        let last = (name as NSString).lastPathComponent
        if !(last as NSString).pathExtension.isEmpty { return last }
        let ext = UTType(mimeType: FileInspector.detectType(data))?.preferredFilenameExtension ?? "txt"
        return (isMail ? "message" : last.isEmpty || last == "/" ? "body" : last) + "." + (isMail ? "eml" : ext)
    }

    @ViewBuilder private func show(_ f: BodyFormat) -> some View {
        switch f {
        case .json: LazyText { [data, type] in BodyFormat.pretty(data, type: type) }.id(f)
        case .events: LazyText { [data] in EventStream.describe(data) ?? "No events yet" }.id(f)
        case .xml: LazyText { [data] in XML.pretty(data) ?? "Not XML" }.id(f)
        case .dns: LazyText { [data] in DNSPacket(data)?.text ?? "Not a DNS message" }.id(f)
        case .tree: JSONTree(data: data, setField: setField)
        case .form: ScrollView { FieldTable(fields: FormData.urlEncoded(String(decoding: data, as: UTF8.self))).padding(10) }
        case .parts: PartsView(data: data, type: type, isMail: isMail)
        case .image: if let i = NSImage(data: data) { Image(nsImage: i).resizable().scaledToFit().frame(maxWidth: i.size.width, maxHeight: i.size.height).padding() } else { ContentUnavailableView("This image cannot be shown", systemImage: "photo") }
        case .pdf: PDFPreview(data: data)
        case .protobuf: LazyText { [data, type, encoding] in (type?.lowercased().contains("grpc") == true ? Protobuf.describeGRPC(data, encoding: encoding) : nil) ?? Protobuf.describe(data) ?? "Not protobuf" }.id(f)
        case .text: LazyText { [data, type] in TextDecoding.string(data, contentType: type) ?? String(decoding: data, as: UTF8.self) }.id(f)
        case .hex: LazyText { [data] in HexDump.text(data, limit: 512 * 1024) }.id(f)
        }
    }
}

private struct PartsView: View {
    var data: Data
    var type: String?
    var isMail: Bool
    @State private var preview: URL?

    var body: some View {
        let parts = isMail ? MIME.parse(data).leaves : MIME.multipart(data, contentType: type)
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                ForEach(Array(parts.enumerated()), id: \.offset) { _, p in
                    GroupBox {
                        if let text = p.fileName == nil && !p.contentType.contains("html") ? TextDecoding.string(p.body, contentType: p.contentType) : nil {
                            Text(text.prefix(100_000)).font(.system(.callout, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                        } else if FileInspector.detectType(p.body).hasPrefix("image/"), let i = NSImage(data: p.body) {
                            Image(nsImage: i).resizable().scaledToFit().frame(maxHeight: 240)
                        } else {
                            HStack {
                                Text("\(FileInspector.detectType(p.body)) · \(Int64(p.body.count).formatted(.byteCount(style: .file)))")
                                Spacer()
                                Button("Quick Look") { preview = AppModel.previewFile(p.body, name: p.fileName ?? "part.html") }
                                Button("Save…") { SessionFiles.save(p.body, name: p.fileName ?? "part") }
                            }
                        }
                    } label: { Text([p.fieldName, p.fileName, p.contentType].compactMap { $0 }.joined(separator: " · ")) }
                }
            }.padding(10)
        }.quickLookPreview($preview)
    }
}

private struct JSONTree: View {
    var data: Data
    var setField: ((String, String) -> Void)?

    @State private var nodes: [Node]?

    private struct Node: Identifiable, Sendable {
        var id: String; var name: String; var value: String
        /// Nil below an empty key, which paths cannot name.
        var path: String?
        /// The same with `*` for each place in a list, and the last key at any depth. Nil when they would say nothing else.
        var everyItem: String?, anywhere: String?
        var children: [Node]?
    }

    nonisolated private static func node(_ name: String, _ v: Any, _ id: String, _ path: String?, _ every: String?, inList: Bool = false) -> Node {
        func below(_ p: String?, _ step: String?) -> String? { p.flatMap { p in step.map { p.isEmpty ? $0 : p + "." + $0 } } }
        var n = Node(id: id, name: name, value: "\(v)", path: path, everyItem: every == path ? nil : every, anywhere: inList ? nil : JSONPath.escape(name).map { "**." + $0 })
        if let d = v as? [String: Any] {
            n.value = "{\(d.count)}"
            n.children = d.keys.sorted().map { node($0, d[$0]!, id + "\u{1}" + $0, below(path, JSONPath.escape($0)), below(every, JSONPath.escape($0))) }
        } else if let a = v as? [Any] {
            n.value = "[\(a.count)]"
            n.children = a.prefix(2000).enumerated().map { node("\($0)", $1, id + "\u{1}\($0)", below(path, "\($0)"), below(every, "*"), inList: true) }
        } else if let b = v as? NSNumber, CFGetTypeID(b) == CFBooleanGetTypeID() { n.value = b.boolValue ? "true" : "false" }
        else if v is NSNull { n.value = "null" }
        else if let s = v as? String { n.value = (try? JSONSerialization.data(withJSONObject: s, options: [.fragmentsAllowed, .withoutEscapingSlashes])).map { String(decoding: $0, as: UTF8.self) } ?? "\"\(s)\"" }
        return n
    }

    /// An object or a list as JSON: the row itself only says how much is in it.
    private static func json(_ id: String, in data: Data) -> String? {
        var v = JSONValue.objects(data)
        for step in id.components(separatedBy: "\u{1}").dropFirst() {
            if let a = v as? [Any] { v = Int(step).flatMap { a.indices.contains($0) ? a[$0] : nil } } else { v = (v as? [String: Any])?[step] }
        }
        return v.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]) }.map { String(decoding: $0, as: UTF8.self) }
    }

    var body: some View {
        // Beside the main thread: a few megabytes take seconds.
        if nodes == nil {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity).task {
                let data = data
                nodes = await Task.detached { JSONValue.objects(data).flatMap { Self.node("root", $0, "$", "", "").children } ?? [] }.value
            }
        } else {
            List(nodes ?? [], children: \.children) { n in
                HStack(alignment: .top) { Text(n.name).foregroundStyle(.secondary); Text(n.value).textSelection(.enabled).lineLimit(6) }.font(.system(.callout, design: .monospaced))
                    .contextMenu {
                        Button("Copy Value") { Pasteboard.copy(n.children == nil ? n.value : Self.json(n.id, in: data) ?? n.value) }
                        if let path = n.path { Button("Copy Path") { Pasteboard.copy(path) } }
                        if let setField, n.children == nil, let path = n.path {
                            Divider()
                            Button("Always Set This Field…") { setField(path, n.value) }
                            if let every = n.everyItem { Button("Always Set It in Every Item…") { setField(every, n.value) } }
                            if let anywhere = n.anywhere { Button("Always Set “\(n.name)” Wherever It Appears…") { setField(anywhere, n.value) } }
                        }
                    }
            }
        }
    }
}

private struct FilesView: View {
    var exchange: Exchange
    var store: SessionStore
    @State private var preview: URL?

    private func data(_ f: FileInfo) -> Data? {
        FileInspector.files(in: exchange, side: f.side, body: store.body(exchange, f.side)).first { $0.info.id == f.id }?.data
    }
    var body: some View {
        Form {
            ForEach(exchange.files) { f in
                Section(f.name) {
                    LabeledContent("Direction", value: f.side == .request ? "Sent" : "Received")
                    LabeledContent("Content", value: f.detectedType)
                    if let d = f.declaredType, d != f.detectedType { LabeledContent("Declared as", value: d) }
                    LabeledContent("Size", value: Int64(f.size).formatted(.byteCount(style: .file)))
                    LabeledContent("SHA-256") { Text(f.sha256).font(.system(.caption, design: .monospaced)).textSelection(.enabled) }
                    if let inside = f.contents { DisclosureGroup("Contains \(inside.count) file(s)") { Text(inside.prefix(500).joined(separator: "\n")).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) } }
                    HStack {
                        Button("Quick Look") { preview = data(f).flatMap { AppModel.previewFile($0, name: f.name) } }
                        Button("Save…") { if let d = data(f) { SessionFiles.save(d, name: f.name) } }
                    }
                }
            }
        }.formStyle(.grouped).quickLookPreview($preview)
    }
}

private struct FramesView: View {
    var exchange: Exchange
    var store: SessionStore
    @State private var frames: [Frame] = []
    @State private var messages: [ReadMessage] = []
    @State private var word = ""
    @State private var selected: Int?
    @State private var decoded: [EncodedValue] = []

    private var shown: [ReadMessage] {
        word.isEmpty ? messages : messages.filter { m in [m.kind, m.summary, String(decoding: m.data.prefix(64 * 1024), as: UTF8.self)].contains { $0.localizedCaseInsensitiveContains(word) } }
    }

    var body: some View {
        TextField("Only messages with…", text: $word).textFieldStyle(.roundedBorder).padding(6)
        VSplitView {
            Table(shown, selection: $selected) {
                TableColumn("") { Image(systemName: $0.fromClient ? "arrow.up" : "arrow.down").foregroundStyle($0.fromClient ? .orange : .blue) }.width(20)
                TableColumn("Time") { Text($0.at, format: .dateTime.hour().minute().second(.twoDigits)) }.width(70)
                TableColumn("Kind") { Text($0.kind) }.width(80)
                TableColumn("Size") { Text("\($0.data.count)") }.width(60)
                TableColumn("Content") { Text($0.summary).lineLimit(1) }
            }.frame(minHeight: 160)
            if let m = messages.first(where: { $0.id == selected }), !m.data.isEmpty || m.fields != nil {
                VStack(alignment: .leading, spacing: 0) {
                    if let fields = m.fields { Text(fields).font(.system(.callout, design: .monospaced)).textSelection(.enabled).padding(8) }
                    if !m.data.isEmpty { BodyView(data: m.data, type: nil, name: "message").id(m.id) }
                    if !decoded.isEmpty { DecodedView(values: decoded).id("decoded \(m.id)") }
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
        .task(id: selected) {
            decoded = []
            guard let data = messages.first(where: { $0.id == selected })?.data, !data.isEmpty else { return }
            let found = await Task.detached { Encoded.find(inMessage: data) }.value
            if !Task.isCancelled { decoded = found }
        }
        // An open connection goes on: look again now and then.
        .task(id: "\(exchange.id)\(exchange.isFinished)") {
            (frames, messages) = ([], [])
            while !Task.isCancelled {
                let (store, id, last) = (store, exchange.id, frames.last?.id ?? -1)
                let new = await Task.detached { store.frames(id, after: last) }.value
                if Task.isCancelled { return }
                if !new.isEmpty {
                    frames += new
                    let (all, e) = (frames, exchange)
                    messages = await Task.detached { Conversation.read(all, of: e) }.value
                    if Task.isCancelled { return }
                }
                if exchange.isFinished { return }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}

private struct ChangesView: View {
    var exchange: Exchange
    var store: SessionStore

    nonisolated private static func text(_ exchange: Exchange, _ store: SessionStore, _ side: Side, original: Bool) -> String {
        let old = exchange.original(side)
        let head = side == .request ? "\(exchange.method) \(exchange.url)" : "\(exchange.status ?? 0) \(exchange.statusText ?? "")"
        let line = original ? old?.line ?? head : head
        let headers = original ? old?.headers ?? [] : exchange.message(side).headers
        return line + "\n" + headers.map { "\($0.name): \($0.value)" }.joined(separator: "\n") + "\n\n"
            + BodyFormat.pretty(store.body(exchange, side, original: original), type: headers.first("Content-Type"))
    }
    var body: some View {
        VStack(alignment: .leading) {
            ForEach(Side.allCases.filter { exchange.original($0) != nil }, id: \.self) { side in
                Text(side == .request ? "Request: sent by the app (−), passed on (+)" : "Response: from the server (−), passed on (+)").font(.headline).padding([.top, .horizontal], 8)
                DiffText { [exchange, store] in TextDiff.lines(Self.text(exchange, store, side, original: true), Self.text(exchange, store, side, original: false)) }.id("\(exchange.id)\(side)\(exchange.isFinished)")
            }
        }
    }
}

struct PDFPreview: NSViewRepresentable {
    var data: Data
    func makeNSView(context: Context) -> PDFView { let v = PDFView(); v.autoScales = true; return v }
    func updateNSView(_ v: PDFView, context: Context) { if v.document?.dataRepresentation() != data { v.document = PDFDocument(data: data) } }
}

/// Text that takes work to make, made beside the main thread. What a text view cannot show smoothly is cut; saving gives all of it.
struct LazyText: View {
    var make: @Sendable () -> String
    @State private var text: String?
    nonisolated private static let limit = 4_000_000
    var body: some View {
        if let text { CodeText(text: text) } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity).task {
                let make = make
                text = await Task.detached {
                    let all = make()
                    return all.utf8.count > Self.limit ? String(decoding: all.utf8.prefix(Self.limit), as: UTF8.self) + "\n\n… cut here. Save the body to see all of it." : all
                }.value
            }
        }
    }
}

/// Read-only text with the system's find bar; fast for large texts too.
struct CodeText: NSViewRepresentable {
    var text: String
    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView(), v = scroll.documentView as! NSTextView
        v.isEditable = false
        v.usesFindBar = true
        v.isIncrementalSearchingEnabled = true
        v.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        v.textContainerInset = NSSize(width: 6, height: 6)
        v.string = text
        return scroll
    }
    func updateNSView(_ scroll: NSScrollView, context: Context) {
        if let v = scroll.documentView as? NSTextView, v.string != text { v.string = text }
    }
}
