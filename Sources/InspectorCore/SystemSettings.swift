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
    }
    public struct Service: Codable, Hashable, Sendable {
        public var name: String
        public var web: Setting
        public var secure: Setting
        /// Everything that is not web traffic. Nil in a file of an older version, which did not change it.
        public var socks: Setting?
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
            default: break
            }
        }
        return s
    }
    /// The first line of the list is an explanation; services with a star are off.
    static func services(_ text: String) -> [String] { text.split(separator: "\n").dropFirst().map(String.init).filter { !$0.hasPrefix("*") } }

    public static func read() throws -> [Service] {
        try services(Shell.run("/usr/sbin/networksetup", ["-listallnetworkservices"])).map { name in
            Service(name: name, web: parse(try Shell.run("/usr/sbin/networksetup", ["-getwebproxy", name])),
                    secure: parse(try Shell.run("/usr/sbin/networksetup", ["-getsecurewebproxy", name])), socks: try readSOCKS(name))
        }
    }

    private static func readSOCKS(_ name: String) throws -> Setting { parse(try Shell.run("/usr/sbin/networksetup", ["-getsocksfirewallproxy", name])) }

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
    public static var isLeftBehind: Bool { isOn && !(owner.map { $0 > 0 && $0 != getpid() && (kill($0, 0) == 0 || errno == EPERM) } ?? false) }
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
        while kill(pid, 0) == 0 || errno == EPERM { usleep(300_000) }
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
        if saved.contains(where: { $0.socks == nil }) {
            for i in saved.indices where saved[i].socks == nil { saved[i].socks = try readSOCKS(saved[i].name) }
            try JSONEncoder().encode(saved).write(to: backup, options: .atomic)
        }
        let ours = Setting(enabled: true, server: "127.0.0.1", port: port)
        for s in saved {
            for c in commands(s.name, web: ours, secure: ours, socks: ours) { _ = try Shell.run("/usr/sbin/networksetup", c) }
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
        for s in try JSONDecoder().decode([Service].self, from: Data(contentsOf: backup)) {
            // A service may have been removed meanwhile.
            for c in commands(s.name, web: s.web, secure: s.secure, socks: s.socks) { _ = try? Shell.run("/usr/sbin/networksetup", c) }
        }
        let now = try read()
        if let left = now.first(where: { $0.all.contains(where: isLocal) && !before($0.name) }) {
            throw StoreError("The proxy setting of “\(left.name)” could not be put back. Turn it off in System Settings → Network → Details → Proxies.")
        }
        try FileManager.default.removeItem(at: backup)
    }
    private static func before(_ name: String) -> Bool {
        let saved = (try? JSONDecoder().decode([Service].self, from: Data(contentsOf: backup))) ?? []
        return saved.first { $0.name == name }.map { $0.all.contains(where: isLocal) } ?? false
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
        """
    }
    public static let offScript = """
    /sbin/pfctl -a '\(anchor)' -F all 2>/dev/null
    /usr/sbin/dnctl -q pipe \(pipe) delete 2>/dev/null
    if [ -s \(tokenFile) ]; then /sbin/pfctl -X "$(/bin/cat \(tokenFile))" 2>/dev/null; /bin/rm -f \(tokenFile); fi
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
        if input != nil { p.standardInput = inPipe }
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
        func quoted(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
        try run("/usr/bin/osascript", ["-e", "do shell script \(quoted(script)) with prompt \(quoted(prompt)) with administrator privileges"])
    }
}
