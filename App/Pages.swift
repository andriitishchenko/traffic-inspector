import CoreImage.CIFilterBuiltins
import InspectorCore
import InspectorEngine
import SwiftUI

// MARK: Setup

struct SetupView: View {
    @Environment(AppModel.self) private var model
    @State private var check: String?
    @State private var checkPassed = false
    @State private var checking = false
    @State private var confirmsReissue = false

    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "Setup", about: "Once, from top to bottom. Every step shows whether it is done.") {
            Section {
                step(1, "Certificate authority", done: model.engine != nil, detail: model.engine.map { "\($0.authority.info.name), made on this Mac. Valid until \($0.authority.info.notAfter?.formatted(date: .abbreviated, time: .omitted) ?? "?")." } ?? "Missing")
                step(2, "Apps on this Mac trust it", done: model.isTrusted, detail: model.isTrusted ? "Trusted for your user account only." : "Needed to read encrypted traffic. macOS asks for your password.")
                HStack {
                    if model.isTrusted { Button("Remove Trust") { trust { try TrustControl.remove($0) } } } else { Button("Trust…") { trust { try TrustControl.trust($0) } }.buttonStyle(.borderedProminent) }
                    Button("Show the File") { if let u = model.engine?.authority.info.certificateURL { NSWorkspace.shared.activateFileViewerSelecting([u]) } }
                    Button("Make a New One…") { confirmsReissue = true }
                    Button("Check Again") { model.refreshTrust() }
                }
            }
            Section {
                step(3, "How traffic gets here", done: model.way != .transparent || model.extensionControl.state.isReady, detail: model.way.explanation)
                Picker("Way", selection: $model.way) { ForEach(CaptureWay.allCases) { Text($0.label).tag($0) } }.pickerStyle(.radioGroup)
                if model.way == .transparent {
                    LabeledContent("Extension", value: model.extensionControl.state.label)
                    HStack {
                        Button("Install…") { model.extensionControl.install() }.disabled(model.extensionControl.state == .missing)
                        Button("Uninstall") { model.stop(); model.extensionControl.uninstall() }.disabled(!model.extensionControl.state.isReady)
                        Button("Open System Settings") { SystemPane.open(SystemPane.extensions) }
                        Button("Check Again") { model.extensionControl.refresh() }
                    }
                }
            }
            Section {
                step(4, "What to capture", done: model.profile.scope.mode != .selected || model.profile.scope.apps.contains(where: \.enabled), detail: model.profile.scope.mode.label + (model.profile.scope.mode == .selected ? ": \(model.profile.scope.apps.filter(\.enabled).count) chosen" : ""))
                Button("Choose Apps…") { model.page = .apps }
            }
            Section {
                step(5, "Try it", done: checkPassed, detail: check ?? "Sends one request to https://example.com through the inspector and looks whether it can be read.")
                HStack { Button("Test") { test() }.disabled(checking || model.engine == nil); if checking { ProgressView().controlSize(.small) } }
            }
            Section("Programs with their own certificate store") {
                Text("Node.js, Python, Ruby, curl from Homebrew and others do not ask macOS. Run them in a terminal after this line:").font(.callout)
                if let e = model.engine { CopyLine(text: e.authority.terminalEnvironment(port: model.profile.ingress.proxyPort)) }
                Text("Firefox: Settings → Privacy & Security → View Certificates → Authorities → Import. Java: keytool -importcert into the runtime's cacerts.").font(.callout).foregroundStyle(.secondary)
            }
        }
        .onAppear { model.refreshTrust(); model.extensionControl.refresh() }
        .confirmationDialog("Make a new certificate authority?", isPresented: $confirmsReissue) {
            Button("Make a New One", role: .destructive) {
                guard let a = model.engine?.authority else { return }
                try? TrustControl.remove(a.certificate)
                model.attempt { try a.reissue() }
                model.refreshTrust()
            }
        } message: { Text("The old one stops working everywhere. This Mac and every device must trust the new one.") }
    }

    private func step(_ n: Int, _ title: String, done: Bool, detail: String) -> some View {
        HStack(alignment: .top) {
            Image(systemName: done ? "checkmark.circle.fill" : "\(n).circle").font(.title2).foregroundStyle(done ? .green : .secondary)
            VStack(alignment: .leading) { Text(title).font(.headline); Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
    }

    private func trust(_ work: (SecCertificate) throws -> Void) {
        guard let c = model.engine?.authority.certificate else { return }
        model.attempt { try work(c) }
        model.refreshTrust()
    }

    private func test() {
        checking = true
        Task {
            (checkPassed, check) = await model.selfTest()
            checking = false
        }
    }
}

// MARK: Apps

struct ScopeView: View {
    @Environment(AppModel.self) private var model
    @State private var picks = false
    @State private var selected: UUID?

    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "Apps and hosts", about: "What is decrypted and recorded. Everything else passes untouched.") {
            Section { Picker("Capture", selection: $model.profile.scope.mode) { ForEach(CaptureMode.allCases, id: \.self) { Text($0.label).tag($0) } }.pickerStyle(.radioGroup) }
            if model.profile.scope.mode != .all {
                Section(model.profile.scope.mode == .selected ? "These apps" : "Not these apps") {
                    ForEach(model.profile.scope.apps) { a in AppRow(rule: entry(a)) { model.profile.scope.apps.removeAll { $0.id == a.id } } }
                    HStack {
                        Button("Running Apps and Processes…") { picks = true }
                        Button("From the Applications Folder…") {
                            for u in SessionFiles.chooseApps() {
                                model.profile.scope.apps.append(AppRule(name: u.deletingPathExtension().lastPathComponent, bundleID: Bundle(url: u)?.bundleIdentifier, path: u.path))
                            }
                        }
                    }
                }
            }
            Section("Hosts and ports") {
                ListField("Only these hosts", prompt: "empty: all. example.com also means its subdomains", values: $model.profile.scope.includeHosts)
                ListField("Never these hosts", prompt: "none", values: $model.profile.scope.excludeHosts)
                ListField("Only these ports", prompt: "empty: all", ports: $model.profile.scope.ports)
            }
            Section {
                Toggle("Devices, emulators and virtual machines", isOn: $model.profile.scope.devices)
                Text("A running app keeps its old connections. Restart it from the list to capture everything.").font(.callout).foregroundStyle(.secondary)
            }
        }.sheet(isPresented: $picks) { ProcessPicker() }
    }
    /// By its ID, not its place: a field in it hands over what was typed when it goes away, and the row may be off the list by then.
    private func entry(_ a: AppRule) -> Binding<AppRule> {
        Binding(get: { model.profile.scope.apps.first { $0.id == a.id } ?? a },
                set: { new in if let i = model.profile.scope.apps.firstIndex(where: { $0.id == a.id }) { model.profile.scope.apps[i] = new } })
    }
}

private struct AppRow: View {
    @Binding var rule: AppRule
    var remove: () -> Void
    @Environment(AppModel.self) private var model

    var body: some View {
        DisclosureGroup {
            ListField("Only these hosts of the app", prompt: "all", values: $rule.hosts)
            ListField("Only these ports of the app", prompt: "all", ports: $rule.ports)
        } label: {
            HStack {
                Toggle("", isOn: $rule.enabled).labelsHidden()
                if let p = rule.path { Image(nsImage: NSWorkspace.shared.icon(forFile: p)).resizable().frame(width: 20, height: 20) }
                VStack(alignment: .leading) { Text(rule.name); Text(rule.pid.map { "process \($0), until it ends" } ?? rule.bundleID ?? rule.path ?? "").font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                Spacer()
                if let id = rule.bundleID, !NSRunningApplication.runningApplications(withBundleIdentifier: id).isEmpty { Button("Restart App") { model.relaunch(id) } }
                Button(action: remove) { Image(systemName: "minus.circle") }.buttonStyle(.borderless)
            }
        }
    }
}

private struct ProcessPicker: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var all: [TrafficSource] = []
    @State private var search = ""
    @State private var onlyThisProcess = false

    private var shown: [TrafficSource] { search.isEmpty ? all : all.filter { ($0.name + ($0.path ?? "") + String($0.pid ?? 0)).localizedCaseInsensitiveContains(search) } }
    private func rule(_ s: TrafficSource) -> Int? { model.profile.scope.apps.firstIndex { $0.pid == nil ? $0.matches(s) : $0.pid == s.pid } }

    var body: some View {
        VStack {
            HStack { TextField("Name, path or process ID", text: $search).textFieldStyle(.roundedBorder); Toggle("Only the one process", isOn: $onlyThisProcess).help("By process ID instead of the whole app; ends with the process") }
            List(shown, id: \.self) { s in
                HStack {
                    Toggle("", isOn: Binding(get: { rule(s) != nil }, set: { on in
                        if on { model.addApp(s, include: model.profile.scope.mode == .selected, onlyProcess: onlyThisProcess, keepMode: true) } else if let i = rule(s) { model.profile.scope.apps.remove(at: i) }
                    })).labelsHidden()
                    Image(nsImage: NSWorkspace.shared.icon(forFile: s.path.map { ProcessLookup.outermostApp($0) ?? $0 } ?? "/")).resizable().frame(width: 18, height: 18)
                    Text(s.name)
                    Text(s.path ?? "").font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text("\(s.pid ?? 0)").font(.caption).monospacedDigit().foregroundStyle(.secondary)
                }
            }
            HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
        }.padding().frame(width: 720, height: 560).task { all = await Task.detached { ProcessLookup.running() }.value }
    }
}

// MARK: Network

struct NetworkView: View {
    @Environment(AppModel.self) private var model
    @State private var kernelPorts = [80, 443]

    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "Bad network", about: "Slows down, breaks or loses the connections of captured apps to their servers.") {
            Section { OffNotice(); Toggle("Bad network on", isOn: $model.profile.conditions.enabled) }
            Section("Presets") {
                HStack { ForEach(NetworkConditions.presets, id: \.name) { p in Button(p.name) { var c = p; c.enabled = true; c.scope = model.profile.conditions.scope; model.profile.conditions = c } } }
            }
            Section("Conditions") {
                number("Packet loss, %", $model.profile.conditions.lossPercent)
                number("Latency (round trip), ms", $model.profile.conditions.latencyMS)
                number("Random extra latency, ms", $model.profile.conditions.jitterMS)
                number("Download, kbit/s (0: no limit)", $model.profile.conditions.downKbps)
                number("Upload, kbit/s (0: no limit)", $model.profile.conditions.upKbps)
                number("Connections broken off, %", $model.profile.conditions.resetPercent)
                number("Network gone every … seconds (0: never)", $model.profile.conditions.outageEvery)
                number("… for seconds", $model.profile.conditions.outageSeconds)
                Toggle("No network", isOn: $model.profile.conditions.offline)
                Toggle("Server names are not found", isOn: $model.profile.conditions.dnsFailure)
            }
            Section("Only for") {
                FilterEditor(node: $model.profile.conditions.scope, fields: FilterField.allCases.filter(\.isConnectionLevel))
                if model.profile.conditions.scope.conditions.isEmpty { Text("No conditions: every captured connection.").foregroundStyle(.secondary) }
            }
            Section("About packet loss") {
                Text("Devices connected with WireGuard lose real packets. For this Mac's apps a proxy cannot lose TCP packets, so the pauses that loss causes are imitated.").font(.callout).foregroundStyle(.secondary)
                Text("The kernel can lose real packets, with the loss, latency and download speed from above, but for all programs on this Mac:").font(.callout).foregroundStyle(.secondary)
                ListField("Ports", prompt: "empty: all, also DNS", ports: $kernelPorts)
                HStack {
                    Button("Lose Real Packets…") { model.setKernelLoss(model.profile.conditions, ports: kernelPorts) }.disabled(model.profile.conditions.lossPercent == 0 && model.profile.conditions.latencyMS == 0)
                    Button("Stop") { model.setKernelLoss(nil) }.disabled(!model.kernelLoss)
                    if model.kernelLoss { Label("On for the whole Mac", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
                }
                Text("Asks for an administrator. Independent of the switches above; ends with Stop, “Everything off” or a restart of the Mac.").font(.callout).foregroundStyle(.secondary)
            }
        }
    }
    private func number(_ title: String, _ value: Binding<Int>) -> some View { TextField(title, value: Binding(get: { value.wrappedValue }, set: { value.wrappedValue = max(0, $0) }), format: .number.grouping(.never)) }
    private func number(_ title: String, _ value: Binding<Double>) -> some View { TextField(title, value: Binding(get: { value.wrappedValue }, set: { value.wrappedValue = min(100, max(0, $0)) }), format: .number) }
}

// MARK: Devices

struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var addresses: [String] = []
    @State private var address = ""
    @State private var output: String?

    private var port: Int { model.profile.ingress.proxyPort }
    private var ca: String { model.engine?.authority.info.certificateURL.path ?? "" }

    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "Phones, emulators, virtual machines", about: "Two steps on every device: send its traffic here, and trust the certificate. Only on devices of your own.") {
            Section {
                Toggle("Accept devices from the local network", isOn: $model.profile.ingress.allowDevices)
                if model.profile.ingress.allowDevices {
                    Text("Anybody on this network can use the proxy while it runs. Turn this off when you are done.").font(.callout).foregroundStyle(.orange)
                    if addresses.count > 1 { Picker("This Mac's address", selection: $address) { ForEach(addresses, id: \.self) { Text($0) } } }
                }
                if !model.isCapturing { Label("Press Start first: nothing listens now.", systemImage: "play.circle").foregroundStyle(.orange) }
            }
            if model.profile.ingress.allowDevices {
                Section("iPhone, iPad, Android") {
                    HStack(alignment: .top, spacing: 20) {
                        QRCode(text: "http://\(address):\(port)/").frame(width: 150, height: 150)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("1. Scan the code and follow the page. It gives the certificate and, for iPhone and iPad, a profile that sets the proxy.")
                            Text("2. Android, or by hand: Wi-Fi settings of this network → Proxy → Manual: server **\(address)**, port **\(String(port))**.")
                            Text("3. iOS needs one more switch: Settings → General → About → Certificate Trust Settings.")
                            Text("Android apps accept added certificates only if they were built that way; browsers do. Undo both steps when done.").foregroundStyle(.secondary)
                        }.fixedSize(horizontal: false, vertical: true)
                    }
                    CopyLine(text: "http://\(address):\(port)/")
                    switch (model.wifi.access, model.wifi.name) {
                    case (_, let name?): Label("The proxy profile is for the Wi-Fi network “\(name)”.", systemImage: "wifi").font(.callout)
                    case (.unasked, _):
                        LabeledContent {
                            Button("Allow…") { model.wifi.ask() }
                        } label: {
                            Text("Fill in the Wi-Fi network's name by itself")
                            Text("macOS counts the name as a location, so it asks you about Location Services. The location is not used.").font(.callout).foregroundStyle(.secondary)
                        }
                    case (.denied, _): Text("The name of the Wi-Fi network is typed on the phone. To have it filled in, allow this app in System Settings → Privacy & Security → Location Services.").font(.callout).foregroundStyle(.secondary)
                    case (.allowed, _): Text("This Mac is not in a Wi-Fi network: type the phone's network on the page.").font(.callout).foregroundStyle(.secondary)
                    }
                }
                VPNSection(address: address, port: port)
                Section("WireGuard, for a device whose own VPN does not work") {
                    Toggle("WireGuard server", isOn: $model.profile.ingress.wireGuardEnabled)
                    Text("Needs the WireGuard app on the device, which scans the code. One device at a time.").font(.callout).foregroundStyle(.secondary)
                    if model.profile.ingress.wireGuardEnabled {
                        PortField(title: "UDP port", port: $model.profile.ingress.wireGuardPort)
                        if model.isCapturing, let c = model.engine?.wireGuardConfiguration(address: address) {
                            HStack(alignment: .top) {
                                QRCode(text: c).frame(width: 200, height: 200)
                                VStack(alignment: .leading) {
                                    Button("Save as a File…") { SessionFiles.save(Data(c.utf8), name: "traffic-inspector.conf") }
                                    Text("Holds the device's private key: do not pass it on.").font(.callout).foregroundStyle(.orange)
                                }
                            }
                        }
                    }
                }
            }
            Section("iOS Simulator") {
                Text("Uses this Mac's network, so its apps are captured like Mac apps. It only needs the certificate; it is added to all simulators that run now.").font(.callout)
                Button("Add the Certificate to Running Simulators") { run { [ca] in try DeviceCommands.trustInSimulators(ca) } }
            }
            Section("Android emulator") {
                if DeviceCommands.adb != nil {
                    HStack {
                        Button("Send Its Traffic Here") { run { [port] in try DeviceCommands.androidProxy(port: port) } }
                        Button("Undo") { run { try DeviceCommands.androidProxy(port: nil) } }
                        Button("Copy the Certificate to It") { run { [ca] in try DeviceCommands.androidCertificate(ca) } }
                    }
                    Text("Then in the emulator: Settings → search “CA certificate” → install it from Downloads.").font(.callout).foregroundStyle(.secondary)
                } else { Text("adb was not found. In the emulator set the proxy 10.0.2.2, port \(String(port)), and open http://10.0.2.2:\(String(port))/ for the certificate.").textSelection(.enabled) }
            }
            Section("Virtual machines, other computers, Docker") {
                Text("Set the HTTP and HTTPS proxy (or SOCKS5) to this Mac's address and port, and open the page above for the certificate. Docker reaches this Mac as host.docker.internal.").font(.callout)
                CopyLine(text: "docker run -e HTTPS_PROXY=http://host.docker.internal:\(port) -v '\(ca)':/ca.pem -e SSL_CERT_FILE=/ca.pem -e NODE_EXTRA_CA_CERTS=/ca.pem IMAGE")
            }
            Section("Programs without a proxy setting") {
                Text("A port on this Mac that stands for a server: point the program at 127.0.0.1 and this port instead of the server.").font(.callout).foregroundStyle(.secondary)
                ForEach($model.profile.ingress.reversePorts) { $r in
                    HStack {
                        PortField(title: "local port", port: localPort(r)).labelsHidden().frame(width: 80)
                        Text("→")
                        TextField("host", text: $r.host).labelsHidden()
                        TextField("port", value: $r.port, format: .number.grouping(.never)).labelsHidden().frame(width: 80)
                        Button { model.profile.ingress.reversePorts.removeAll { $0.id == r.id } } label: { Image(systemName: "minus.circle") }.buttonStyle(.borderless)
                    }.textFieldStyle(.roundedBorder)
                }
                Button("Add a Port") { model.profile.ingress.reversePorts.append(ReversePort(localPort: model.profile.ingress.freeReversePort, host: "example.com", port: 443)) }
            }
            if let output { Section("Result") { Text(output).font(.system(.callout, design: .monospaced)).textSelection(.enabled) } }
        }
        .onAppear { addresses = Engine.localAddresses(); address = addresses.first ?? "127.0.0.1"; model.wifi.refresh() }
    }

    /// By its ID: a field may still commit what was typed when its row has just been removed.
    private func localPort(_ r: ReversePort) -> Binding<Int> {
        Binding(get: { model.profile.ingress.reversePorts.first { $0.id == r.id }?.localPort ?? r.localPort },
                set: { new in if let i = model.profile.ingress.reversePorts.firstIndex(where: { $0.id == r.id }) { model.profile.ingress.reversePorts[i].localPort = new } })
    }

    private func run(_ command: @escaping @Sendable () throws -> String) {
        output = "…"
        Task { output = await Task.detached { do { let s = try command(); return s.isEmpty ? "Done." : s } catch { return error.localizedDescription } }.value }
    }
}

/// The built-in VPN: any number of devices, each with its own link.
private struct VPNSection: View {
    @Environment(AppModel.self) private var model
    var address: String, port: Int
    @State private var name = ""
    @State private var shown: UUID?
    @State private var removing: VPNDevice?

    var body: some View {
        @Bindable var model = model
        Section("VPN: all apps of any number of devices") {
            Toggle("VPN server", isOn: $model.profile.ingress.vpnEnabled)
            Text("Uses the VPN that iOS, macOS and Android have built in; nothing to install but a profile. Also for apps that ignore a proxy, for mail, and for real packet loss.").font(.callout).foregroundStyle(.secondary)
            if model.profile.ingress.vpnEnabled {
                ForEach(model.vpnDevices) { d in
                    let on = model.vpnConnected.contains(d.id)
                    HStack {
                        Image(systemName: "circle.fill").font(.caption2).foregroundStyle(on ? .green : .secondary)
                        Text(d.name)
                        Text(on ? "connected" : "not connected").font(.callout).foregroundStyle(.secondary)
                        Spacer()
                        Button(shown == d.id ? "Hide" : "Set Up…") { shown = shown == d.id ? nil : d.id }
                        Button { removing = d } label: { Image(systemName: "minus.circle") }.buttonStyle(.borderless).help("Remove \(d.name)").accessibilityLabel("Remove \(d.name)")
                    }
                    if shown == d.id {
                        let link = "http://\(address):\(port)\(d.path)"
                        HStack(alignment: .top, spacing: 20) {
                            QRCode(text: link).frame(width: 170, height: 170)
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Open this link on \(d.name), in the same network, and follow the page.")
                                CopyLine(text: link)
                                Text("The link leads to this device's secret: do not pass it on.").font(.callout).foregroundStyle(.orange)
                                if !model.isCapturing { Text("Press Start first: nothing listens now.").font(.callout).foregroundStyle(.orange) }
                            }.fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                HStack {
                    TextField("Name of a new device", text: $name, prompt: Text("Name of a new device, for example iPhone")).labelsHidden().textFieldStyle(.roundedBorder).onSubmit(add)
                    Button("Add Device", action: add).disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .confirmationDialog("Remove “\(removing?.name ?? "")”?", isPresented: Binding { removing != nil } set: { if !$0 { removing = nil } }, presenting: removing) { d in
            Button("Remove", role: .destructive) { model.attempt { try model.engine?.vpnDevices.remove(d.id) }; model.refreshVPN() }
        } message: { _ in Text("Its VPN stops working. Remove the profile on the device too.") }
        .onAppear { model.refreshVPN() }
    }

    private func add() {
        model.attempt { if let d = try model.engine?.vpnDevices.add(name: name) { name = ""; shown = d.id } }
        model.refreshVPN()
    }
}

struct QRCode: View {
    var text: String
    var body: some View {
        let f = CIFilter.qrCodeGenerator()
        let _ = f.message = Data(text.utf8)
        if let image = f.outputImage, let cg = CIContext().createCGImage(image, from: image.extent) {
            Image(decorative: cg, scale: 1).interpolation(.none).resizable().scaledToFit().padding(8).background(.white)
        }
    }
}

// MARK: Pinning

struct PinningView: View {
    @Environment(AppModel.self) private var model
    @State private var report: (name: String, result: PinningScan.Report)?
    @State private var scanning = false

    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "SSL pinning", about: "Which apps refuse the inspector's certificate, and why. The inspector does not get around pinning; it finds it and keeps the app working.") {
            Section("Seen in traffic") {
                if model.pinning.isEmpty { Text("Nothing yet. Capture an app and use it.").foregroundStyle(.secondary) }
                ForEach(model.pinning) { row in
                    let v = model.engine?.verdict(app: row.app, host: row.host, authorityTrusted: model.isTrusted) ?? .unclear
                    HStack(alignment: .top) {
                        Image(systemName: v == .intercepted ? "checkmark.circle.fill" : v == .likelyPinned ? "lock.fill" : "questionmark.circle").foregroundStyle(v == .intercepted ? .green : v == .likelyPinned ? .red : .orange)
                        VStack(alignment: .leading) {
                            Text("\(row.app) → \(row.host)")
                            Text(v.label + (v == .intercepted ? "" : ". " + v.advice)).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer()
                        VStack(alignment: .trailing) {
                            Text("accepted \(row.accepted), refused \(row.refused)").font(.caption)
                            if let a = row.lastAlert { Text(a.replacingOccurrences(of: "_", with: " ")).font(.caption).foregroundStyle(.secondary) }
                            if row.bypassed { Text("passes untouched now").font(.caption).foregroundStyle(.orange) }
                        }
                    }
                }
                Button("Forget and Try Again") { model.engine?.pinning.clear() }.disabled(model.pinning.isEmpty).help("After installing the certificate or restarting the app. Devices are also tried again by themselves, at first after a minute.")
            }
            Section("Look into an app's files") {
                Text("Finds signs of pinning without running the app. A sign is a hint, not a proof; no sign proves nothing.").font(.callout).foregroundStyle(.secondary)
                HStack {
                    Button("Choose an App…") {
                        guard let u = SessionFiles.chooseApps().first else { return }
                        scanning = true
                        Task { let r = await Task.detached { PinningScan.scan(app: u) }.value; report = (u.deletingPathExtension().lastPathComponent, r); scanning = false }
                    }
                    if scanning { ProgressView().controlSize(.small) }
                }
                if let report {
                    Text(report.name).fontWeight(.medium)
                    ForEach(report.result.signs + report.result.ownStore, id: \.self) { Label($0, systemImage: "exclamationmark.magnifyingglass") }
                    if report.result.signs.isEmpty, report.result.ownStore.isEmpty { Text("No signs found.") }
                }
            }
            Section("Does an app check certificates at all?") {
                Picker("Show apps a bad certificate", selection: $model.profile.tls.certificateTest) { ForEach(CertificateTest.allCases, id: \.self) { Text($0.label).tag($0) } }
                Text("A correct app refuses it, so its connections fail while this is on. One that goes on is marked VULNERABLE in the list.").font(.callout).foregroundStyle(model.profile.tls.certificateTest == .none ? Color.secondary : .orange)
            }
            Section { Toggle("Let a host pass untouched after the app refused our certificate", isOn: $model.profile.tls.bypassAfterRefusal) }
        }
    }
}

// MARK: Settings

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        SettingsPage(title: "Settings", about: "All of this belongs to the profile “\(model.profile.name)”.") {
            Section { TextField("Profile name", text: $model.profile.name) }
            Section("App") { Toggle("Start capturing when the app opens (for all profiles)", isOn: $model.startsAtLaunch) }
            Section("Proxy") {
                PortField(title: "Port (HTTP and SOCKS5)", port: $model.profile.ingress.proxyPort)
                Toggle("HTTP/2", isOn: $model.profile.tls.http2)
                Toggle("Refuse QUIC (HTTP/3) of captured apps, so that they use HTTP/2", isOn: $model.profile.tls.blockQUIC)
                Toggle("Record DNS and other UDP of apps on this Mac (experimental)", isOn: $model.profile.tls.recordsUDP)
                    .help("Only with the system extension. It then passes on all UDP of the captured apps, calls too.")
                ListField("Do not check the certificates of these servers", prompt: "none; for your own test servers", values: $model.profile.tls.insecureUpstreamHosts)
            }
            Section("Storage") {
                TextField("Largest body kept, MB", value: Binding(get: { model.profile.storage.maxBodyMB }, set: { model.profile.storage.maxBodyMB = min(1024, max(1, $0)) }), format: .number.grouping(.never))
                Text("Larger bodies pass in full, but only their beginning is recorded, and rules do not change them.").font(.callout).foregroundStyle(.secondary)
                TextField("Delete sessions after days (0: never)", value: Binding(get: { model.profile.storage.keepSessionsDays }, set: { model.profile.storage.keepSessionsDays = max(0, $0) }), format: .number.grouping(.never))
                Text("Sessions hold passwords, cookies and private messages in readable form, in files only your account can open.").font(.callout).foregroundStyle(.secondary)
                Button("Show in Finder") { NSWorkspace.shared.open(InspectorPaths.root) }
            }
        }
    }
}
