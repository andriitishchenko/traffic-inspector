import Foundation
import InspectorCore
import InspectorEngine

extension AgentTools {
    // MARK: State

    func status() async throws -> JSONValue {
        let engine = try engine(), trusted = await Task.detached { engine.authority.isTrusted() }.value
        let p = host.profile, all = host.liveExchanges(), held = engine.breakpoints.paused.count
        var todo: [String] = []
        if !trusted { todo.append("The certificate is not trusted on this Mac, so apps refuse it: setup trust_certificate, and the user confirms. Not needed for terminal programs: they take the certificate from the line of setup certificate.") }
        if host.way == .transparent, !host.extensionState.hasPrefix("Installed") { todo.append("The way is transparent, but the system extension is not ready (\(host.extensionState)): setup install_extension, or another way with capture.") }
        if p.scope.mode == .selected, !p.scope.apps.contains(where: \.enabled) { todo.append("No app is chosen: choose_apps.") }
        if !host.isCapturing { todo.append("Not capturing: capture start.") }
        if !host.interventions, p.conditions.enabled || p.rules.contains(where: \.enabled) || p.breakpoints.contains(where: \.enabled) { todo.append("Rules, breakpoints or a bad network are set up but switched off: set_interventions.") }
        if p.rules.contains(where: \.enabled) || p.breakpoints.contains(where: \.enabled), let limits = p.scope.limits { todo.append("\(limits). Rules and breakpoints do not see the rest: update_settings scope.") }
        if held > 0 { todo.append("\(held) message(s) are held: list_held.") }
        var o: [String: JSONValue] = [
            "capturing": .bool(host.isCapturing), "recording": .bool(host.isRecording), "way": .string(host.way.rawValue), "profile": .string(p.name),
            "certificate_trusted": .bool(trusted), "system_extension": .string(host.extensionState), "interventions": .bool(host.interventions), "held": .int(held),
            "exchanges": .int(all.count), "failures": .int(all.filter(\.isFailure).count), "agent_files": .string(InspectorPaths.agentFiles.path),
        ]
        o["scope"] = ["mode": .string(p.scope.mode.rawValue), "apps": .array(p.scope.apps.filter(\.enabled).map { .string($0.name) })]
        o["permissions"] = .object(Dictionary(uniqueKeysWithValues: AppPermission.allCases.map { ($0.rawValue, .string(host.permission($0).rawValue)) }))
        if host.isCapturing { o["proxy_port"] = .int(engine.port) }
        if p.conditions.enabled { o["bad_network"] = .string(p.conditions.label) }
        if host.kernelLoss { o["kernel_packet_loss"] = true }
        if let s = host.liveStore { o["session"] = .string(s.url.deletingPathExtension().lastPathComponent) }
        if let last = all.last { o["last_id"] = .string(Render.id(last.id)) }
        if !todo.isEmpty { o["to_do"] = .array(todo.map { .string($0) }) }
        return .object(o)
    }

    func capture(_ a: JSONValue) async throws -> JSONValue {
        switch a["action"]?.string {
        case "start":
            let before = (way: host.way, on: host.isCapturing)
            var stops = host.stops
            if let w = a["way"]?.string {
                guard let way = CaptureWay(rawValue: w) else { throw AgentError("way is one of \(CaptureWay.allCases.map(\.rawValue).joined(separator: ", "))") }
                if way != host.way {
                    if host.isCapturing {
                        stops += 1
                        try await host.setCapture(false)
                    }
                    host.way = way
                }
            }
            // Stopped by somebody else while the way was being changed: the later wish counts.
            if !host.isCapturing, host.stops == stops {
                do { try await host.setCapture(true) } catch {
                    // The new way does not work: go on with the one that did.
                    if host.way != before.way { host.way = before.way; if before.on, host.stops == stops { try? await host.setCapture(true) } }
                    throw error
                }
            }
        case "stop": try await host.setCapture(false)
        case "all_off":
            host.interventions = false
            try await host.setCapture(false)
            if host.kernelLoss { try await host.changeKernelLoss(nil, ports: []) }
        case "pause_recording": host.isRecording = false
        case "resume_recording": host.isRecording = true
        default: throw AgentError("action is start, stop, all_off, pause_recording or resume_recording")
        }
        return try await status()
    }

    // MARK: Apps

    func listApps(_ search: String) async -> JSONValue {
        let scope = host.profile.scope, word = search.lowercased()
        let list = await Task.detached { ProcessLookup.running() }.value.filter { s in
            word.isEmpty || [s.name, s.bundleID ?? "", s.path ?? ""].contains { $0.lowercased().contains(word) }
        }
        // Without a search only apps: the daemons of the system are hundreds.
        let shown = word.isEmpty ? list.filter { $0.bundleID != nil } : list
        var o: [String: JSONValue] = ["apps": .array(shown.prefix(200).map { s in
            .object(["name": .string(s.name), "bundle_id": s.bundleID.map { .string($0) }, "pid": s.pid.map { .int(Int($0)) }, "path": s.path.map { .string(ProcessLookup.outermostApp($0) ?? $0) },
                     "captured": .bool(scope.covers(s))].compactMapValues { $0 })
        })]
        if shown.count < list.count { o["others"] = .string("\(list.count - shown.count) processes without an app; use search") }
        return .object(o)
    }

    func chooseApps(_ a: JSONValue) async throws -> JSONValue {
        var notes: [String] = [], added: [AppRule] = []
        // Looking an app up takes a moment. Only then is the list read, so that calls side by side do not undo each other.
        for item in a["add"]?.array ?? [] {
            // Hosts or ports that are not understood would let in the whole app.
            for (key, v) in item.object ?? [:] where v != .null {
                let fits: Bool
                switch key {
                case "hosts": fits = v.array?.allSatisfy { $0.string != nil } ?? false
                case "ports": fits = v.array?.allSatisfy { $0.int != nil } ?? false
                default: fits = ["app", "path", "bundle_id", "name", "pid"].contains(key)
                }
                guard fits else { throw AgentError("An entry of add takes app or pid, hosts (a list of texts) and ports (a list of numbers), not \(key): \(v.text().prefix(60))") }
            }
            var (rule, runs) = try await resolve(item)
            rule.hosts = item["hosts"]?.array?.compactMap(\.string) ?? []
            rule.ports = item["ports"]?.array?.compactMap(\.int) ?? []
            guard rule.ports.allSatisfy({ (1...65535).contains($0) }) else { throw AgentError("Ports are 1 to 65535") }
            added.append(rule)
            if runs { notes.append("\(rule.name) runs already: its open connections are not captured until it is relaunched\(rule.bundleID.map { " (relaunch_app \($0))" } ?? "").") }
        }
        var scope = host.profile.scope
        if let m = a["mode"]?.string {
            guard let mode = CaptureMode(rawValue: m) else { throw AgentError("mode is selected, allExcept or all") }
            scope.mode = mode
        }
        if a["replace"]?.bool == true { scope.apps = [] }
        for name in a["remove"]?.array?.compactMap(\.string) ?? [] {
            let before = scope.apps.count
            scope.apps.removeAll { r in [r.name, r.bundleID, r.path].contains { $0?.caseInsensitiveCompare(name) == .orderedSame } }
            if scope.apps.count == before { throw AgentError("“\(name)” is not on the list. On it: \(scope.apps.map(\.name).joined(separator: ", "))") }
        }
        for rule in added {
            scope.apps.removeAll { ($0.bundleID, $0.path, $0.pid) == (rule.bundleID, rule.path, rule.pid) }
            scope.apps.append(rule)
        }
        if scope.mode == .all, !scope.apps.isEmpty { notes.append("The mode is all: the list has no effect.") }
        host.profile.scope = scope
        try await host.settle()
        return .object(["mode": .string(scope.mode.rawValue), "apps": .array(scope.apps.map { r in
            .object(["name": .string(r.name), "bundle_id": r.bundleID.map { .string($0) }, "path": r.path.map { .string($0) }, "pid": r.pid.map { .int(Int($0)) }, "enabled": .bool(r.enabled),
                     "hosts": r.hosts.isEmpty ? nil : .array(r.hosts.map { .string($0) }), "ports": r.ports.isEmpty ? nil : .array(r.ports.map { .int($0) })].compactMapValues { $0 })
        }), "notes": notes.isEmpty ? nil : .array(notes.map { .string($0) })].compactMapValues { $0 })
    }

    /// A name, bundle ID or path becomes one line of the list; and whether it runs now.
    private func resolve(_ item: JSONValue) async throws -> (AppRule, Bool) {
        if let pid = item["pid"]?.int {
            guard let pid = Int32(exactly: pid), ProcessLookup.path(pid) != nil else { throw AgentError("No process \(pid)") }
            return (AppRule(name: ProcessLookup.source(pid: pid).name, pid: pid), true)
        }
        guard let word = ["app", "path", "bundle_id", "name"].compactMap({ item[$0]?.string }).first ?? item.string, !word.isEmpty else { throw AgentError("Each entry of add is {\"app\": name, bundle ID or path} or {\"pid\": number}") }
        let running = await Task.detached { ProcessLookup.running() }.value
        func rule(_ s: TrafficSource) -> AppRule {
            let app = s.path.flatMap(ProcessLookup.outermostApp)
            return AppRule(name: s.name, bundleID: s.bundleID, path: app ?? (s.bundleID == nil ? s.path : nil))
        }
        func installed(_ path: String) -> AppRule? {
            guard let b = Bundle(path: path), let id = b.bundleIdentifier else { return nil }
            return AppRule(name: ((path as NSString).lastPathComponent as NSString).deletingPathExtension, bundleID: id, path: path)
        }
        if word.hasPrefix("/") || word.hasPrefix("~") {
            let path = (word as NSString).expandingTildeInPath
            guard FileManager.default.fileExists(atPath: path) else { throw AgentError("There is nothing at \(path)") }
            let runs = running.contains { AppRule(name: "", path: path).matches($0) }
            return (installed(path) ?? AppRule(name: (path as NSString).lastPathComponent, path: path), runs)
        }
        let exact = running.filter { s in [s.name, s.bundleID, s.path.map { ($0 as NSString).lastPathComponent }].contains { $0?.caseInsensitiveCompare(word) == .orderedSame } }
        if exact.count == 1 { return (rule(exact[0]), true) }
        if exact.isEmpty {
            for folder in ["/Applications", NSHomeDirectory() + "/Applications", "/System/Applications", "/Applications/Utilities", "/System/Applications/Utilities"] {
                if let r = installed("\(folder)/\(word).app") { return (r, false) }
            }
            // A command as one types it in a terminal.
            for folder in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] where !word.contains("/") {
                let path = URL(fileURLWithPath: "\(folder)/\(word)").resolvingSymlinksInPath().path
                if FileManager.default.isExecutableFile(atPath: path) { return (AppRule(name: word, path: path), false) }
            }
        }
        let near = exact.isEmpty ? running.filter { s in [s.name, s.bundleID ?? ""].contains { $0.localizedCaseInsensitiveContains(word) } } : exact
        if near.count == 1 { return (rule(near[0]), true) }
        if near.isEmpty, word.range(of: #"^[\w-]+(\.[\w-]+)+$"#, options: .regularExpression) != nil { return (AppRule(name: word, bundleID: word), false) }
        throw AgentError(near.isEmpty ? "No app “\(word)” runs or is installed. Give its path, its bundle ID, or see list_apps."
            : "“\(word)” may be: \(near.prefix(15).map { "\($0.name) (\($0.bundleID ?? $0.path ?? ""))" }.joined(separator: ", ")). Give the bundle ID or path.")
    }

    // MARK: Setup

    func setup(_ step: String) async throws -> JSONValue {
        let engine = try engine()
        switch step {
        case "trust_certificate":
            if engine.authority.isTrusted() { return "Trusted already" }
            try host.askToTrust()
            for _ in 0..<80 {
                try? await Task.sleep(for: .milliseconds(500))
                if await Task.detached(operation: { engine.authority.isTrusted() }).value { return "Trusted now. Apps that refused it before need a restart; forget_refusals tries their hosts again." }
            }
            return "macOS asks the user for their password now. Tell them, then look at status."
        case "install_extension":
            try host.askToInstallExtension()
            try? await Task.sleep(for: .seconds(3))
            if host.extensionState.hasPrefix("Waiting") { host.openExtensionSettings() }
            return .string("Extension: \(host.extensionState). If it waits for approval, the user allows it in System Settings → General → Login Items & Extensions → Network Extensions.")
        case "allow_wifi_name": return try await ask(for: .wifiName)
        case "allow_local_network": return try await ask(for: .localNetwork)
        case "test":
            let (passed, text) = await host.testRequest()
            return ["passed": .bool(passed), "result": .string(text)]
        case "certificate":
            let i = engine.authority.info
            return .object(["name": .string(i.name), "file": .string(i.certificateURL.path), "sha256": .string(i.fingerprint), "valid_until": i.notAfter.map { .string(Render.time($0)) },
                            "trusted_on_this_mac": .bool(engine.authority.isTrusted()), "terminal": .string(engine.authority.terminalEnvironment(port: engine.isRunning ? engine.port : host.profile.ingress.proxyPort)),
                            "note": "The terminal line works for programs started after it in the same shell, while capturing."].compactMapValues { $0 })
        default: throw AgentError("step is trust_certificate, install_extension, allow_wifi_name, allow_local_network, test or certificate")
        }
    }

    private func ask(for p: AppPermission) async throws -> JSONValue {
        if host.permission(p) == .allowed { return "Allowed already" }
        try host.ask(for: p)
        for _ in 0..<40 {
            try? await Task.sleep(for: .milliseconds(500))
            switch host.permission(p) {
            case .allowed: return "Allowed now"
            case .denied: return .string("The user has denied it, and macOS does not ask twice. \(p.place) is open on their screen: they switch Traffic Inspector on there. It is for \(p.purpose).")
            case .notAsked, .unknown: continue
            }
        }
        return .string("The question of macOS is on the user's screen, unless it was answered before. It is for \(p.purpose). Tell them; it can be changed in \(p.place).")
    }

    func deviceSetup(_ device: String, name: String?) async throws -> JSONValue {
        let engine = try engine(), certificate = engine.authority.info.certificateURL.path, port = engine.isRunning ? engine.port : host.profile.ingress.proxyPort
        let address = Engine.localAddresses().first ?? "this Mac's address"
        func open(vpn: Bool = false, wireGuard: Bool = false) async throws {
            host.profile.ingress.allowDevices = true
            if vpn { host.profile.ingress.vpnEnabled = true }
            if wireGuard { host.profile.ingress.wireGuardEnabled = true }
            try await host.settle()
            try? host.show(page: "devices", exchange: nil, query: nil)
        }
        var steps: [String]
        switch device {
        case "phone":
            try await open()
            steps = ["On the device, in the same Wi-Fi: open http://\(address):\(port)/ and follow the page. It gives the certificate and, for iOS, a profile that sets the proxy.", "Android, or by hand: Wi-Fi settings of this network → Proxy → Manual: server \(address), port \(port). The certificate alone sends no traffic here.",
                     "iOS: Settings → General → About → Certificate Trust Settings: switch the certificate on.", "Android: only browsers and apps built to accept added certificates can be read.",
                     "Afterwards: undo both on the device, and update_settings {\"ingress\": {\"allowDevices\": false}}."]
        case "vpn":
            // A name adds a device; without one, the list.
            if let name { try engine.vpnDevices.add(name: name) }
            try await open(vpn: true)
            let on = engine.vpnDevices.connected, all = engine.vpnDevices.all
            steps = all.map { "\($0.name): \(on.contains($0.id) ? "connected" : "not connected")" }
            steps.append(all.isEmpty ? "No device yet: call again with name." : "To set one up, the user presses Set Up next to it on the page “Phones, emulators, VMs” in the app and opens the link on the device. The link leads to a secret, so it is not shown to you.")
            steps.append("Any number of devices at a time; each is a source of its own, under its name. The user removes devices in the app.")
        case "wireguard":
            try await open(wireGuard: true)
            steps = ["The page “Phones, emulators, VMs” in the app shows a QR code: the user scans it with the WireGuard app on the device. It holds a private key, so it is not shown to you.",
                     "The certificate: with the tunnel on, open http://\(address):\(port)/ on the device.", "One device at a time."]
        case "ios_simulator":
            let out = try await Task.detached { try DeviceCommands.trustInSimulators(certificate) }.value
            steps = ["The certificate was added to all running simulators. \(out)", "Simulator apps are captured like Mac apps: choose them by bundle ID, or use mode all."]
        case "android_emulator":
            let out = try await Task.detached { try DeviceCommands.androidProxy(port: port) + DeviceCommands.androidCertificate(certificate) }.value
            steps = ["The emulator sends its traffic here, and the certificate is in its Downloads. \(out)", "In the emulator: Settings → search “CA certificate” → install it from Downloads."]
        case "android_emulator_undo":
            _ = try await Task.detached { try DeviceCommands.androidProxy(port: nil) }.value
            steps = ["The emulator connects directly again."]
        case "docker":
            steps = ["docker run -e HTTPS_PROXY=http://host.docker.internal:\(port) -v '\(certificate)':/ca.pem -e SSL_CERT_FILE=/ca.pem -e NODE_EXTRA_CA_CERTS=/ca.pem IMAGE"]
        default: throw AgentError("device is phone, vpn, wireguard, ios_simulator, android_emulator, android_emulator_undo or docker")
        }
        if !host.isCapturing { steps.append("Capturing is off: capture start.") }
        return .array(steps.map { .string($0) })
    }

    // MARK: Rules and breakpoints

    private func json(_ r: Rule) -> JSONValue {
        ["id": .string(r.id.uuidString), "name": .string(r.name), "enabled": .bool(r.enabled), "side": .string(r.side.rawValue), "filter": FilterCoding.encode(r.filter),
                "actions": .array(r.actions.map { ActionCoding.encode($0) })]
    }
    private func json(_ b: Breakpoint) -> JSONValue {
        ["id": .string(b.id.uuidString), "name": .string(b.name), "enabled": .bool(b.enabled), "filter": FilterCoding.encode(b.filter), "on_request": .bool(b.onRequest), "on_response": .bool(b.onResponse), "once": .bool(b.once)]
    }
    private var offHint: String? { host.interventions ? nil : "Interventions are off: nothing happens until set_interventions." }

    func rules() -> JSONValue {
        .object(["interventions": .bool(host.interventions), "rules": .array(host.profile.rules.map(json)), "breakpoints": .array(host.profile.breakpoints.map(json)),
                 "breakpoint_seconds": .int(host.profile.breakpointTimeout), "hint": offHint.map { .string($0) }].compactMapValues { $0 })
    }

    func saveRule(_ a: JSONValue) async throws -> JSONValue {
        var list = host.profile.rules, r: Rule
        let old = try a["id"].map { id -> Int in
            guard let i = list.firstIndex(where: { $0.id.uuidString == id.string?.uppercased() }) else { throw AgentError("No rule with this ID; see list_rules") }
            return i
        }
        if let old { r = list.remove(at: old) } else {
            guard a["filter"] != nil, a["actions"] != nil else { throw AgentError("A new rule needs a filter and actions. For all traffic give an empty filter: \"\"") }
            r = Rule(name: "Rule by an agent")
        }
        if let n = a["name"]?.string { r.name = n }
        if let e = a["enabled"]?.bool { r.enabled = e }
        if let s = a["side"]?.string {
            guard let side = Side(rawValue: s) else { throw AgentError("side is request or response") }
            r.side = side
        }
        if let f = a["filter"] { r.filter = try FilterCoding.decode(f) }
        if let actions = a["actions"] {
            guard let array = actions.array, !array.isEmpty else { throw AgentError("actions is a list of objects: \(ActionCoding.help)") }
            let known = ActionCoding.files(of: host.profile.rules)
            r.actions = try array.map { try ActionCoding.decode($0, knownFiles: known) }
        }
        try Self.check(r)
        list.insert(r, at: min(max(0, a["position"]?.int ?? old ?? list.count), list.count))
        host.profile.rules = list
        try await host.settle()
        return .object(["rule": json(r), "hint": offHint.map { .string($0) }].compactMapValues { $0 })
    }

    /// Actions that the other side ignores would make a rule that silently does nothing.
    private static func check(_ r: Rule) throws {
        try check(r.filter, [r.side])
        for a in r.actions {
            switch a {
            case .setMethod, .redirect, .replaceInURL, .setQuery: if r.side == .response { throw AgentError("“\(a.label)” works only on requests: side request") }
            case .setStatus: if r.side == .request { throw AgentError("“\(a.label)” works only on responses: side response") }
            default: break
            }
        }
    }

    /// A condition on what is not known yet would never match.
    private static func check(_ filter: FilterNode, _ sides: [Side]) throws {
        guard let c = filter.conditions.first(where: { c in !sides.contains { c.field.isKnown(at: $0) } }) else { return }
        throw AgentError(c.field == .flagged ? "Flags are set after the traffic has passed: a rule or breakpoint cannot ask for them" : "“\(c.field.rawValue)” is not known at the request: use it for the response")
    }

    func saveBreakpoint(_ a: JSONValue) async throws -> JSONValue {
        var list = host.profile.breakpoints
        let old = try a["id"].map { id -> Int in
            guard let i = list.firstIndex(where: { $0.id.uuidString == id.string?.uppercased() }) else { throw AgentError("No breakpoint with this ID; see list_rules") }
            return i
        }
        if old == nil, a["filter"] == nil { throw AgentError("A new breakpoint needs a filter. For all traffic give an empty one: \"\"") }
        var b = old.map { list[$0] } ?? Breakpoint(name: "Breakpoint by an agent")
        if let n = a["name"]?.string { b.name = n }
        if let e = a["enabled"]?.bool { b.enabled = e }
        if let f = a["filter"] { b.filter = try FilterCoding.decode(f) }
        if let v = a["on_request"]?.bool { b.onRequest = v }
        if let v = a["on_response"]?.bool { b.onResponse = v }
        if let v = a["once"]?.bool { b.once = v }
        guard b.onRequest || b.onResponse else { throw AgentError("Either on_request or on_response must be true") }
        try Self.check(b.filter, (b.onRequest ? [.request] : []) + (b.onResponse ? [.response] : []))
        if let old { list[old] = b } else { list.append(b) }
        host.profile.breakpoints = list
        try await host.settle()
        return .object(["breakpoint": json(b), "goes_on_by_itself_after_seconds": .int(host.profile.breakpointTimeout), "read_only": host.profile.scope.limits.map { .string($0 + ". Nothing else is stopped: update_settings scope.") }, "hint": offHint.map { .string($0) }].compactMapValues { $0 })
    }

    func listHeld(_ a: JSONValue) async throws -> JSONValue {
        let engine = try engine(), limit = try Self.limit(a["max_chars"], 6000, 100_000)
        let end = Date().addingTimeInterval(Double(min(50, max(0, a["wait_seconds"]?.int ?? 0))))
        while engine.breakpoints.paused.isEmpty, Date() < end, !Task.isCancelled { try? await Task.sleep(for: .milliseconds(200)) }
        let held = engine.breakpoints.paused.map { m -> JSONValue in
            let headers = m.request?.headers ?? m.response?.headers ?? [], body = m.request?.body ?? m.response?.body ?? m.message ?? Data()
            let part = Render.cut(Render.bodyText(m.exchange, m.side, body, type: headers.first("Content-Type")), limit)
            return .object(["id": .string(m.id.uuidString), "side": .string(m.side.rawValue), "kind": m.message != nil ? "WebSocket message" : nil, "breakpoint": .string(m.breakpoint), "app": .string(m.exchange.source.name), "method": .string(m.exchange.method),
                            "url": .string(m.exchange.url), "status": m.response.map { .int($0.status) }, "headers": Render.headers(headers), "body": body.isEmpty ? nil : .string(part.text),
                            "body_cut": part.more ? true : nil, "seconds_left": m.isKept ? nil : .int(max(0, Int(m.deadline.timeIntervalSinceNow))), "note": m.isKept ? "The user is editing it: leave it to them." : nil].compactMapValues { $0 })
        }
        return .object(["held": .array(held), "hint": held.isEmpty ? offHint.map { .string($0) } : nil].compactMapValues { $0 })
    }

    func resolveHeld(_ given: JSONValue) throws -> JSONValue {
        let a = Self.withoutNulls(given)
        let engine = try engine(), decision = a["decision"]?.string
        let changes = Set((a.object ?? [:]).keys).subtracting(["id", "decision"])
        if a["id"]?.string?.lowercased() == "all" {
            guard decision == "go_on", changes.isEmpty else { throw AgentError("“all” only goes on unchanged") }
            engine.breakpoints.resumeAll()
            return "All went on"
        }
        guard let m = engine.breakpoints.paused.first(where: { $0.id.uuidString == a["id"]?.string?.uppercased() }) else { throw AgentError("No held message with this ID: its time may be over; see list_held") }
        switch decision {
        case "abort": engine.breakpoints.decide(m.id, .abort)
        case "answer":
            guard m.message == nil else { throw AgentError("A WebSocket message goes on, with another body if given, or is dropped with abort") }
            var r = m.response ?? EditableResponse(status: 200)
            if let s = a["status"]?.int { r.status = s; r.reason = "" }
            guard a["url"] == nil, a["method"] == nil else { throw AgentError("An answer has a status, headers and a body") }
            try Self.edit(&r.headers, &r.body, a)
            if r.headers.first("Content-Type") == nil, !r.body.isEmpty { r.headers.append(Header("Content-Type", [0x7B, 0x5B].contains(r.body.first) ? "application/json" : "text/plain")) }
            guard (100...999).contains(r.status) else { throw AgentError("Not a status code: \(r.status)") }
            engine.breakpoints.decide(m.id, .respond(r))
        case "go_on":
            if changes.isEmpty { engine.breakpoints.decide(m.id, .resume(nil, nil)); break }
            if var body = m.message {
                guard changes.isSubset(of: ["body", "body_base64", "set_json"]) else { throw AgentError("A WebSocket message has only a body: body, body_base64 or set_json") }
                var none: [Header] = []
                try Self.edit(&none, &body, a)
                engine.breakpoints.decide(m.id, .message(body))
            } else if var r = m.request {
                guard a["status"] == nil else { throw AgentError("This is a request: to answer it here use decision answer") }
                if let u = a["url"]?.string { try Self.setURL(u, &r) }
                if let v = a["method"]?.string { r.method = try Self.method(v) }
                try Self.edit(&r.headers, &r.body, a)
                engine.breakpoints.decide(m.id, .resume(r, nil))
            } else if var r = m.response {
                guard a["url"] == nil, a["method"] == nil else { throw AgentError("This is a response: it has a status, headers and a body") }
                if let s = a["status"]?.int {
                    guard (100...999).contains(s) else { throw AgentError("Not a status code: \(s)") }
                    r.status = s
                    r.reason = ""
                }
                try Self.edit(&r.headers, &r.body, a)
                engine.breakpoints.decide(m.id, .resume(nil, r))
            }
        default: throw AgentError("decision is go_on, answer or abort")
        }
        return "Done"
    }

    // MARK: Network

    /// For those that look at which arguments there are: null means left out.
    private static func withoutNulls(_ a: JSONValue) -> JSONValue { .object((a.object ?? [:]).filter { $0.value != .null }) }

    func setNetwork(_ given: JSONValue) async throws -> JSONValue {
        let a = Self.withoutNulls(given)
        var c = host.profile.conditions
        if let name = a["preset"]?.string {
            let scope = c.scope
            if name == "Off" { c = NetworkConditions() } else {
                guard let p = NetworkConditions.presets.first(where: { $0.name == name }) else { throw AgentError("Presets: \(NetworkConditions.presets.map(\.name).joined(separator: ", ")), Off") }
                c = p
                c.enabled = true
            }
            c.scope = scope
        }
        let names = ["loss_percent": "lossPercent", "latency_ms": "latencyMS", "jitter_ms": "jitterMS", "down_kbps": "downKbps", "up_kbps": "upKbps",
                     "reset_percent": "resetPercent", "offline": "offline", "dns_failure": "dnsFailure", "only_for": "scope"]
        var patch: [String: JSONValue] = [:]
        for (key, v) in a.object ?? [:] { if let name = names[key] { patch[name] = v } }
        if patch.keys.contains(where: { $0 != "scope" }) { c.enabled = true; if a["preset"] == nil || a["preset"] == "Off" { c.name = "Custom" } }
        var p = host.profile
        p.conditions = c
        if !patch.isEmpty { p = try SettingsCoding.apply(["conditions": .object(patch)], to: p) }
        host.profile = p
        try await host.settle()
        if let real = a["real_packets"]?.bool {
            let ports = a["ports"]?.array?.compactMap(\.int) ?? []
            guard !real || p.conditions.lossPercent > 0 || p.conditions.latencyMS > 0 else { throw AgentError("real_packets needs loss_percent or latency_ms") }
            try await host.changeKernelLoss(real ? p.conditions : nil, ports: ports)
        }
        return .object(["conditions": try SettingsCoding.encode(p)["conditions"] ?? .null, "kernel_packet_loss": .bool(host.kernelLoss), "hint": p.conditions.enabled ? offHint.map { .string($0) } : nil].compactMapValues { $0 })
    }

    // MARK: Profiles, sessions, pinning

    func profiles(_ a: JSONValue) async throws -> JSONValue {
        let name = a["name"]?.string ?? ""
        func named() throws -> Profile {
            let hits = host.profiles.filter { $0.id.uuidString == name.uppercased() || $0.name.caseInsensitiveCompare(name) == .orderedSame }
            guard hits.count == 1 else { throw AgentError(hits.isEmpty ? "No profile “\(name)”" : "Several profiles have this name: give the ID") }
            return hits[0]
        }
        switch a["action"]?.string {
        case "list": break
        case "use": host.use(try named()); try await host.settle()
        case "create":
            guard !name.isEmpty else { throw AgentError("create needs a name") }
            host.addProfile(named: name)
            try await host.settle()
        case "delete":
            let p = try named()
            guard host.profiles.count > 1 else { throw AgentError("The last profile stays") }
            host.deleteProfile(p.id)
            try await host.settle()
        default: throw AgentError("action is list, use, create or delete")
        }
        return .array(host.profiles.map { p in
            ["name": .string(p.name), "id": .string(p.id.uuidString), "current": .bool(p.id == host.profile.id), "rules": .int(p.rules.count), "breakpoints": .int(p.breakpoints.count), "mode": .string(p.scope.mode.rawValue)]
        })
    }

    func sessions(_ a: JSONValue) async throws -> JSONValue {
        let name = a["name"]?.string ?? ""
        switch a["action"]?.string {
        case "list":
            return .array(SessionLibrary.list().map { u in
                ["name": .string(u.deletingPathExtension().lastPathComponent), "bytes": .int((try? FileManager.default.attributesOfItem(atPath: u.path)[.size] as? Int) ?? 0), "current": .bool(isCurrent(u)), "recording": .bool(SessionLibrary.isInUse(u))]
            })
        case "new":
            try host.startSession()
            return .string("New session: \(host.liveStore?.url.deletingPathExtension().lastPathComponent ?? "")")
        case "save":
            try engine().recorder.flush()
            let (store, all) = try session(.null), list = all.filter(\.isFinished), profile = host.profile
            let url = newFile(name.isEmpty ? "session" : name, SessionStore.fileExtension)
            defer { writing.remove(url.path) }
            try await Task.detached { try? store.setProfile(profile); try store.copy(list, to: url) }.value
            return ["path": .string(url.path), "exchanges": .int(list.count), "note": "Holds everything in readable form, passwords too."]
        case "delete":
            guard !name.contains("/") else { throw AgentError("Only sessions of the list can be deleted") }
            let url = try sessionURL(name)
            guard !isCurrent(url) else { throw AgentError("This is the current session: begin a new one first") }
            forget(url)
            try SessionLibrary.remove(url)
            return "Deleted"
        case "import_har":
            guard let path = a["path"]?.string else { throw AgentError("import_har needs a path") }
            let file = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
            let (made, count) = try await Task.detached { try HARImporter.newSession(from: file) }.value
            return ["session": .string(made.deletingPathExtension().lastPathComponent), "exchanges": .int(count)]
        case "use_profile":
            guard !name.isEmpty, var p = try session(["session": .string(name)]).0.profile() else { throw AgentError("Name a session that has settings") }
            // A session's file may come from anywhere, so its rules may read no more than an agent's own.
            let known = ActionCoding.files(of: host.profile.rules + host.profiles.flatMap(\.rules))
            if let file = ActionCoding.files(of: p.rules).sorted().first(where: { (try? ActionCoding.checked($0, known)) == nil }) {
                throw AgentError("A rule of this session reads the file \(file). Only the user can take over such settings: in the window of the session, with “Use Its Profile”.")
            }
            let opens = p.warnings(comparedTo: host.profile)
            p.id = UUID()
            p.name += " (from session)"
            host.use(p)
            try await host.settle()
            return ["profile": .string(p.name), "tell_the_user": .array(opens.map { .string($0) })]
        default: throw AgentError("action is list, new, save, delete, import_har or use_profile")
        }
    }

    func pinning(_ a: JSONValue) async throws -> JSONValue {
        let engine = try engine()
        var o: [String: JSONValue] = [:]
        if let path = a["scan_app"]?.string {
            let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
            guard FileManager.default.fileExists(atPath: url.path) else { throw AgentError("There is no app at \(url.path)") }
            let r = await Task.detached { PinningScan.scan(app: url) }.value
            o["files"] = ["signs": .array(r.signs.map { .string($0) }), "own_certificate_store": .array(r.ownStore.map { .string($0) }), "note": "A sign is a hint, not a proof; no sign proves nothing."]
        }
        let trusted = engine.authority.isTrusted(), refused = a["only_refused"]?.bool ?? true
        o["seen"] = .array(engine.pinning.all.filter { !refused || $0.refused > 0 }.map { row in
            let v = engine.verdict(app: row.app, host: row.host, authorityTrusted: trusted)
            return .object(["app": .string(row.app), "host": .string(row.host), "verdict": .string(v.label), "advice": .string(v.advice), "accepted": .int(row.accepted), "refused": .int(row.refused),
                            "alert": row.lastAlert.map { .string($0) }, "passes_untouched": .bool(row.bypassed)].compactMapValues { $0 })
        })
        return .object(o)
    }
}
