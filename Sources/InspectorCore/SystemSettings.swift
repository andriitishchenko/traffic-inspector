import Foundation

/// How this Mac's traffic gets to the engine.
public enum CaptureWay: String, CaseIterable, Identifiable, Sendable {
    case transparent, systemProxy, manual
    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .transparent: return "System extension"
        case .systemProxy: return "System proxy setting"
        case .manual: return "Only what is pointed here"
        }
    }
    public var explanation: String {
        switch self {
        case .transparent: return "Every connection of the chosen apps, also of those that ignore proxy settings, and mail. Needs a one-time approval in System Settings."
        case .systemProxy: return "Apps that follow the Mac's proxy setting: web traffic, and mail and other protocols of apps that also use its SOCKS setting. Nothing to install; the old setting is put back on stop."
        case .manual: return "Devices, simulators and programs that you set up to use this proxy."
        }
    }
}

/// The Mac's proxy setting, changed with `networksetup`: a way in that needs no extension. What was there before is kept in a file
/// until it is back, so that a crash cannot leave the Mac without a network.
public enum SystemProxy {
    public struct Setting: Codable, Hashable, Sendable {
        public var enabled = false
        public var server = ""
        public var port = 0
        /// It asks for a name and password. Nil when not, as in a file of an older version.
        public var authenticated: Bool?
        func leads(to s: Setting) -> Bool { (enabled, server, port) == (s.enabled, s.server, s.port) }
    }
    public struct Automatic: Codable, Hashable, Sendable {
        /// A script tells the proxy (PAC).
        public var script = false
        /// The network tells where that script is.
        public var discovery = false
    }
    public struct Service: Codable, Hashable, Sendable {
        public var name: String
        public var web: Setting
        public var secure: Setting
        /// Everything that is not web traffic. Nil in a file of an older version, which did not change it.
        public var socks: Setting?
        /// The automatic settings that were on: apps ask them first, and a script that answers "direct" leads past us. Nil in a file of an older version.
        public var automatic: Automatic?
        /// The port we put there, to know our setting by. Nil in a file of an older version.
        public var ours: Int?
        /// Our own address, switched off, is what an earlier version left behind, not a wish of the user.
        func without(port: Int) -> Service {
            func clean(_ s: Setting) -> Setting { !s.enabled && s.server == "127.0.0.1" && s.port == port ? Setting() : s }
            var s = self
            (s.web, s.secure, s.socks) = (clean(web), clean(secure), socks.map(clean))
            return s
        }
        var all: [Setting] { [web, secure] + (socks.map { [$0] } ?? []) }
    }

    static func parse(_ text: String) -> Setting {
        var s = Setting()
        for line in text.split(separator: "\n") {
            let p = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard p.count == 2 else { continue }
            switch p[0] {
            case "Enabled": s.enabled = p[1] == "Yes"
            case "Server": s.server = p[1]
            case "Port": s.port = Int(p[1]) ?? 0
            case "Authenticated Proxy Enabled": s.authenticated = ["1", "Yes"].contains(p[1]) ? true : nil
            default: break
            }
        }
        return s
    }
    /// The first line of the list is an explanation; services with a star are off.
    static func services(_ text: String) -> [String] { text.split(separator: "\n").dropFirst().map(String.init).filter { !$0.hasPrefix("*") } }

    /// Tests put another program here: the setting of the Mac they run on is not theirs.
    static let tool = Guarded("/usr/sbin/networksetup")
    private static func run(_ arguments: [String]) throws -> String { try Shell.run(tool.value, arguments) }

    public static func read() throws -> [Service] {
        try services(run(["-listallnetworkservices"])).map { name in
            Service(name: name, web: parse(try run(["-getwebproxy", name])),
                    secure: parse(try run(["-getsecurewebproxy", name])), socks: try readSOCKS(name), automatic: try readAutomatic(name))
        }
    }

    private static func readSOCKS(_ name: String) throws -> Setting { parse(try run(["-getsocksfirewallproxy", name])) }

    private static func readAutomatic(_ name: String) throws -> Automatic {
        Automatic(script: parse(try run(["-getautoproxyurl", name])).enabled, discovery: try run(["-getproxyautodiscovery", name]).contains(": On"))
    }
    /// Only what was on is touched.
    static func commands(_ name: String, automatic: Automatic?, on: Bool) -> [[String]] {
        (automatic?.script == true ? [["-setautoproxystate", name, on ? "on" : "off"]] : []) + (automatic?.discovery == true ? [["-setproxyautodiscovery", name, on ? "on" : "off"]] : [])
    }

    static func commands(_ name: String, web: Setting, secure: Setting, socks: Setting? = nil) -> [[String]] {
        var out: [[String]] = []
        for (kind, s) in [("webproxy", web), ("securewebproxy", secure)] + (socks.map { [("socksfirewallproxy", $0)] } ?? []) {
            // No server is set too, or our address would stay in the field. Setting a server also switches the proxy on.
            out.append(["-set\(kind)", name, s.server, String(s.port)])
            out.append(["-set\(kind)state", name, s.enabled ? "on" : "off"])
        }
        return out
    }

    private static var backup: URL { InspectorPaths.root.appendingPathComponent("system-proxy-before.json") }
    public static var isOn: Bool { FileManager.default.fileExists(atPath: backup.path) }

    /// One change of the setting at a time, also between the app and its guard.
    private static func alone<T>(_ body: () throws -> T) throws -> T {
        try FileManager.default.createDirectory(at: InspectorPaths.root, withIntermediateDirectories: true)
        let fd = open(InspectorPaths.root.appendingPathComponent("system-proxy.lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        defer { if fd >= 0 { close(fd) } }
        if fd >= 0 { flock(fd, LOCK_EX) }
        return try body()
    }

    /// Who switched it on. The guard acts only for its own program: another copy may have taken over meanwhile.
    private static var ownerFile: URL { InspectorPaths.root.appendingPathComponent("system-proxy-owner") }
    /// Set by a program that has ended without putting it back. One that still runs needs it.
    public static var isLeftBehind: Bool {
        guard isOn else { return false }
        guard let owner, owner > 0, owner != getpid(), let start = startOfProgram(owner) else { return true }
        // Started after the note was written, it is another program with the same number: after a restart of the Mac that is likely.
        let noted = (try? FileManager.default.attributesOfItem(atPath: ownerFile.path))?[.modificationDate] as? Date
        return noted.map { start > $0.addingTimeInterval(5) } ?? false
    }
    /// Nil when it has ended, also when its parent has not taken note of that yet: `kill` finds such a program still.
    private static func startOfProgram(_ pid: Int32) -> Date? {
        guard kill(pid, 0) == 0 || errno == EPERM else { return nil }
        var info = kinfo_proc(), size = MemoryLayout<kinfo_proc>.stride, name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&name, 4, &info, &size, nil, 0) == 0 else { return .distantPast }
        guard size > 0, Int32(info.kp_proc.p_stat) != SZOMB else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(info.kp_proc.p_starttime.tv_sec))
    }
    static var owner: Int32? { (try? String(contentsOf: ownerFile, encoding: .utf8)).flatMap { Int32($0) } }
    private static let hasGuard = Guarded(false)

    /// Starts `tool guard-proxy` beside this program: should it crash or be killed, the Mac would be left with a proxy that is not there, so without internet.
    public static func startGuard(tool: String) {
        hasGuard.withLock { hasGuard in
            guard !hasGuard, FileManager.default.isExecutableFile(atPath: tool) else { return }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: tool)
            p.arguments = ["guard-proxy", String(getpid())]
            p.standardInput = FileHandle.nullDevice
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            hasGuard = (try? p.run()) != nil
        }
    }

    /// The guard: waits for the end of `pid`, then puts the setting back if that program did not.
    public static func guardProcess(_ pid: Int32, restore: ((Int32) throws -> Void)? = nil) throws {
        // What ends the program from a terminal must not end its guard.
        for s in [SIGINT, SIGHUP, SIGTERM] { signal(s, SIG_IGN) }
        while startOfProgram(pid) != nil { usleep(300_000) }
        guard isOn, owner == pid else { return }
        if let restore { try restore(pid) } else { try SystemProxy.restore(onlyOf: pid) }
    }

    public static func turnOn(port: Int) throws {
        try alone { try change(port: port) }
    }
    private static func change(port: Int) throws {
        try String(getpid()).write(to: ownerFile, atomically: true, encoding: .utf8)
        if !isOn {
            try FileManager.default.createDirectory(at: InspectorPaths.root, withIntermediateDirectories: true)
            try JSONEncoder().encode(read().map { $0.without(port: port) }).write(to: backup, options: .atomic)
        }
        var saved = try JSONDecoder().decode([Service].self, from: Data(contentsOf: backup))
        // One that was removed meanwhile must not keep the others from getting the new port.
        let there = Set(try run(["-listallnetworkservices"]).split(separator: "\n").dropFirst().map { String($0.hasPrefix("*") ? $0.dropFirst() : $0) })
        for i in saved.indices {
            if saved[i].socks == nil, there.contains(saved[i].name) { saved[i].socks = try readSOCKS(saved[i].name) }
            if saved[i].automatic == nil, there.contains(saved[i].name) { saved[i].automatic = try readAutomatic(saved[i].name) }
            saved[i].ours = port
        }
        try JSONEncoder().encode(saved).write(to: backup, options: .atomic)
        let ours = Setting(enabled: true, server: "127.0.0.1", port: port)
        for s in saved where there.contains(s.name) {
            for c in commands(s.name, web: ours, secure: ours, socks: ours) + commands(s.name, automatic: s.automatic, on: false) { _ = try run(c) }
        }
    }

    /// Puts back what was there. Does nothing when we did not change anything.
    public static func restore() throws { try restore(onlyOf: nil) }
    /// Only when this program set it: another one that captures keeps its setting.
    public static func restoreOwn() throws { try restore(onlyOf: getpid()) }
    static func restore(onlyOf pid: Int32?) throws {
        try alone { if pid == nil || owner == pid { try putBack() } }
    }
    private static func putBack() throws {
        guard isOn else { return }
        let saved = try JSONDecoder().decode([Service].self, from: Data(contentsOf: backup))
        for s in saved {
            // A service may have been removed meanwhile.
            for c in commands(s.name, web: s.web, secure: s.secure, socks: s.socks) + commands(s.name, automatic: s.automatic, on: true) { _ = try? run(c) }
        }
        // Another local proxy may be there: one the user had before, or one of a service that came meanwhile.
        let current = try read()
        let left = current.first { now in
            let before = saved.first { $0.name == now.name }
            return now.all.contains { s in isLocal(s) && (before.map { !$0.all.contains(where: s.leads) } ?? saved.first?.ours.map { $0 == s.port } ?? true) }
        }
        if let left { throw StoreError("The proxy setting of “\(left.name)” could not be put back. Turn it off in System Settings → Network → Details → Proxies.") }
        let notAutomatic = current.first { now in
            guard let was = saved.first(where: { $0.name == now.name })?.automatic, let now = now.automatic else { return false }
            return was.script && !now.script || was.discovery && !now.discovery
        }
        if let notAutomatic { throw StoreError("The automatic proxy setting of “\(notAutomatic.name)” could not be put back. Turn it on in System Settings → Network → Details → Proxies.") }
        try FileManager.default.removeItem(at: backup)
        // The password cannot be read, so it cannot be put back: whether macOS has kept it shows only now.
        let locked = saved.filter { s in
            current.first { $0.name == s.name }.map { now in zip(s.all, now.all).contains { $0.enabled && $0.authenticated == true && $1.authenticated != true } } ?? false
        }
        if !locked.isEmpty {
            throw StoreError("The proxy setting is back, but the name and password for it are not. Enter them again for \(locked.map { "“\($0.name)”" }.joined(separator: ", ")) in System Settings → Network → Details → Proxies.")
        }
    }
    private static func isLocal(_ s: Setting) -> Bool { s.enabled && s.server == "127.0.0.1" }
}

/// Packet loss made by the kernel (dummynet), for all traffic of this Mac to the chosen ports. Needs an administrator.
public enum KernelLoss {
    public static let anchor = "com.apple/traffic-inspector"
    static let pipe = 8899
    private static let tokenFile = "/var/run/traffic-inspector-pf.token"

    /// "quick" is needed: inside an anchor pf counts a packet for a rule without it, but does not send it through the pipe.
    public static func onScript(lossPercent: Double, latencyMS: Int, kbps: Int, ports: [Int]) -> String {
        var pipeConfig = String(format: "plr %.4f", locale: Locale(identifier: "en_US_POSIX"), min(100, max(0, lossPercent)) / 100)
        if latencyMS > 0 { pipeConfig += " delay \(latencyMS)" }
        if kbps > 0 { pipeConfig += " bw \(kbps)Kbit/s" }
        let list = ports.filter { (1...65535).contains($0) }.map(String.init).joined(separator: ", ")
        let port = list.isEmpty ? "" : " port { \(list) }"
        return """
        set -e
        /usr/sbin/dnctl pipe \(pipe) config \(pipeConfig)
        printf '%s\\n' 'dummynet out quick proto { tcp udp } from any to any\(port) pipe \(pipe)' 'dummynet in quick proto { tcp udp } from any\(port) to any pipe \(pipe)' | /sbin/pfctl -a '\(anchor)' -f - 2>/dev/null
        if [ ! -s \(tokenFile) ]; then /sbin/pfctl -E 2>&1 | /usr/bin/sed -n 's/^Token : //p' > \(tokenFile); fi
        if [ ! -s \(tokenFile) ]; then /bin/rm -f \(tokenFile); /sbin/pfctl -a '\(anchor)' -F all 2>/dev/null; echo 'The packet filter could not be switched on.' >&2; exit 1; fi
        """
    }
    public static let offScript = """
    /sbin/pfctl -a '\(anchor)' -F all 2>/dev/null
    /usr/sbin/dnctl -q pipe \(pipe) delete 2>/dev/null
    if [ -s \(tokenFile) ]; then /sbin/pfctl -X "$(/bin/cat \(tokenFile))" 2>/dev/null; fi
    /bin/rm -f \(tokenFile)
    exit 0
    """
    /// Exists while the kernel loses packets for us, even after a crash of the app.
    public static var isOn: Bool { FileManager.default.fileExists(atPath: tokenFile) }
}

/// Whether the extension that macOS runs should give way to the one in the app.
public enum ExtensionUpdate {
    /// Builds are named after their sources, so any other build is an outdated one. One that is not installed, or that the user switched off, stays so.
    public static func isDue(bundled: String?, enabled: [String]) -> Bool {
        guard let bundled, !enabled.isEmpty else { return false }
        return !enabled.contains(bundled)
    }
}

/// The steps of removing the system extension. macOS removes only the very build that the app carries. After an update of the app the
/// installed one is older and is "not found", so the app's own build takes its place first and is removed then.
public struct ExtensionRemoval: Sendable {
    public enum Step: Sendable { case remove, replace, none }
    private var current = Step.none
    private var replaced = false
    public init() {}

    public mutating func begin() -> Step { replaced = false; current = .remove; return current }
    /// What to do after a request that succeeded.
    public mutating func succeeded() -> Step { current = current == .replace ? .remove : .none; return current }
    /// What to do after a request that failed; none: tell the user.
    public mutating func failed(notFound: Bool) -> Step {
        current = current == .remove && notFound && !replaced ? .replace : .none
        if current == .replace { replaced = true }
        return current
    }
}

/// Commands that prepare simulators and emulators running on this Mac.
public enum DeviceCommands {
    public static let adb = ["/opt/homebrew/bin/adb", "/usr/local/bin/adb", NSHomeDirectory() + "/Library/Android/sdk/platform-tools/adb"]
        .first { FileManager.default.isExecutableFile(atPath: $0) }
    /// All simulators that run now.
    public static func trustInSimulators(_ certificate: String) throws -> String { try Shell.run("/usr/bin/xcrun", ["simctl", "keychain", "booted", "add-root-cert", certificate]) }
    /// Port nil: direct again.
    public static func androidProxy(port: Int?) throws -> String { try android(["shell", "settings", "put", "global", "http_proxy", port.map { "10.0.2.2:\($0)" } ?? ":0"]) }
    public static func androidCertificate(_ certificate: String) throws -> String { try android(["push", certificate, "/sdcard/Download/traffic-inspector-ca.crt"]) }
    private static func android(_ arguments: [String]) throws -> String {
        guard let adb else { throw StoreError("adb was not found. Install the Android SDK platform tools.") }
        return try Shell.run(adb, ["-e"] + arguments)
    }
}

public enum Shell {
    @discardableResult
    public static func run(_ tool: String, _ arguments: [String], input: Data? = nil) throws -> String {
        let p = Process(), out = Pipe(), inPipe = Pipe()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = arguments
        p.standardOutput = out
        p.standardError = out
        // Never our own input: adb would read the messages of an MCP client from it.
        p.standardInput = input == nil ? FileHandle.nullDevice : inPipe
        try p.run()
        if let input { inPipe.fileHandleForWriting.write(input); try? inPipe.fileHandleForWriting.close() }
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw StoreError(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "\((tool as NSString).lastPathComponent) failed (\(p.terminationStatus))" : text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return text
    }

    /// Asks for an administrator with the system's own dialog; the password never comes here.
    public static func runAsAdministrator(_ script: String, prompt: String) throws {
        func quoted(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\", options: .literal).replacingOccurrences(of: "\"", with: "\\\"", options: .literal) + "\"" }
        try run("/usr/bin/osascript", ["-e", "do shell script \(quoted(script)) with prompt \(quoted(prompt)) with administrator privileges"])
    }
}
