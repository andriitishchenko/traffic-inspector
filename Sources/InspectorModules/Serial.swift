import Darwin
import Foundation
import InspectorCore
import Observation

/// Cuts what a port sends into lines. A line without an end is given out when nothing more comes for a moment, by `rest`.
struct LineCutter {
    var byLine = true
    private var buffer = Data()
    static let longest = 4096
    init(byLine: Bool = true) { self.byLine = byLine }

    mutating func add(_ d: Data) -> [Data] {
        guard byLine else { return d.isEmpty ? [] : [d] }
        buffer += d
        var out: [Data] = []
        while let n = buffer.firstIndex(of: 0x0A) {
            out.append(Data(buffer[buffer.startIndex...n]))
            buffer = Data(buffer[(n + 1)...])
        }
        while buffer.count > Self.longest {
            // Not inside a character of UTF-8: neither half would be text.
            let n = (Self.longest - 3...Self.longest).last { buffer[buffer.startIndex + $0] & 0xC0 != 0x80 } ?? Self.longest
            out.append(Data(buffer.prefix(n)))
            buffer = Data(buffer.dropFirst(n))
        }
        return out
    }
    mutating func rest() -> Data? { defer { buffer = Data() }; return buffer.isEmpty ? nil : buffer }
}

@MainActor @Observable
public final class SerialModule: InspectorModule {
    public let info = ModuleInfo(id: "serial", name: "Serial port", icon: "cable.connector",
        about: "Shows what a device on a serial port sends, and sends to it. Only one program can have a port open.",
        guide: "start_module with options port, speed (default 115200), format (8N1), show (lines, raw). Opening a port restarts many boards (Arduino, ESP32). send_to_module sends to the device: ask the user first unless they told you to. Everything read and sent is a record of kind data with direction in or out.",
        canSend: true)
    public let log = RecordLog()
    public private(set) var isRunning = false
    public private(set) var status = "Not open"
    public private(set) var started: [String: String] = [:]
    @ObservationIgnored private var descriptor: Int32 = -1
    @ObservationIgnored private var source: DispatchSourceRead?
    @ObservationIgnored private var port = ""
    @ObservationIgnored private var cutter = LineCutter()
    @ObservationIgnored private var pause: Task<Void, Never>?
    @ObservationIgnored private var isSending = false
    /// Which opening of a port this is.
    @ObservationIgnored private var opening = 0

    public init() {}

    public static func ports() -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []).filter { $0.hasPrefix("cu.") && $0 != "cu.debug-console" }.sorted().map { "/dev/" + $0 }
    }
    public var options: [ModuleOption] {
        let ports = Self.ports()
        return [ModuleOption(id: "port", label: "Port", choices: ports, standard: ports.first { !$0.contains("Bluetooth") } ?? ports.first ?? ""),
                ModuleOption(id: "speed", label: "Speed", choices: ["300", "1200", "2400", "4800", "9600", "19200", "38400", "57600", "74880", "115200", "230400", "460800", "921600", "1000000", "2000000"], standard: "115200"),
                ModuleOption(id: "format", label: "Format", choices: ["8N1", "8E1", "8O1", "8N2", "7E1", "7O1"], standard: "8N1"),
                ModuleOption(id: "show", label: "Show", choices: ["lines", "raw"], standard: "lines")]
    }

    public func start(_ given: [String: String]) async throws {
        guard !isRunning else { throw ModuleError("\(port) is open; stop first") }
        let o = try checked(given)
        try open(o["port"]!, speed: Int(o["speed"]!)!, format: o["format"]!, byLine: o["show"] == "lines")
    }

    func open(_ path: String, speed: Int, format: String, byLine: Bool) throws {
        let fd = Darwin.open(path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw ModuleError(errno == EBUSY ? "\(path) is in use by another program" : "\(path): \(String(cString: strerror(errno)))") }
        do {
            guard ioctl(fd, TIOCEXCL) == 0 else { throw ModuleError("\(path) cannot be had alone: \(String(cString: strerror(errno)))") }
            try Self.configure(fd, speed: speed, format: Array(format))
        } catch { close(fd); throw error }
        (descriptor, port, cutter, isRunning, status) = (fd, path, LineCutter(byLine: byLine), true, "\(path), \(speed) \(format)")
        started = ["port": path, "speed": String(speed), "format": format, "show": byLine ? "lines" : "raw"]
        let s = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        s.setEventHandler { [weak self] in MainActor.assumeIsolated { self?.readable() } }
        // Only now nobody waits on the number any more, and it may be given to another file.
        s.setCancelHandler { close(fd) }
        source = s
        opening += 1
        s.resume()
    }

    private static func configure(_ fd: Int32, speed: Int, format: [Character]) throws {
        var t = termios()
        guard tcgetattr(fd, &t) == 0 else { throw ModuleError("Not a serial port") }
        cfmakeraw(&t)
        t.c_cflag |= tcflag_t(CLOCAL | CREAD)
        t.c_cflag &= ~tcflag_t(CSIZE | PARENB | PARODD | CSTOPB)
        t.c_cflag |= tcflag_t(format[0] == "7" ? CS7 : CS8)
        if format[1] != "N" { t.c_cflag |= tcflag_t(PARENB) }
        if format[1] == "O" { t.c_cflag |= tcflag_t(PARODD) }
        if format[2] == "2" { t.c_cflag |= tcflag_t(CSTOPB) }
        // Speeds that termios does not know are set by the driver's own call (IOSSIOSPEED).
        let known = speed <= 230_400 && speed != 74_880
        cfsetspeed(&t, speed_t(known ? speed : 9600))
        guard tcsetattr(fd, TCSANOW, &t) == 0 else { throw ModuleError("The port refused these settings: \(String(cString: strerror(errno)))") }
        if !known {
            var s = speed_t(speed)
            guard ioctl(fd, 0x8008_5402, &s) == 0 else { throw ModuleError("The port refused the speed \(speed)") }
        }
    }

    private func readable() {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        let n = Darwin.read(descriptor, &buffer, buffer.count)
        if n < 0, errno == EAGAIN || errno == EINTR { return }
        guard n > 0 else { return end("\(port) was disconnected") }
        add(cutter.add(Data(buffer[0..<n])))
        pause?.cancel()
        pause = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(200))
            if !Task.isCancelled, let self, let d = cutter.rest() { add([d]) }
        }
    }
    /// A talkative device sends hundreds of lines a second; the window follows ten times a second.
    @ObservationIgnored private var unshown: [ModuleRecord] = []
    private func add(_ parts: [Data]) {
        guard !parts.isEmpty else { return }
        if unshown.isEmpty { Task { [weak self] in try? await Task.sleep(for: .milliseconds(100)); self?.show() } }
        unshown += parts.map { record($0, .incoming) }
    }
    private func show() {
        guard !unshown.isEmpty else { return }
        log.add(unshown)
        unshown = []
    }
    private func record(_ d: Data, _ direction: ModuleRecord.Direction) -> ModuleRecord {
        let text = TextDecoding.string(d)?.trimmingCharacters(in: .newlines) ?? ModuleRecord.hex(d)
        return ModuleRecord(kind: "data", source: port, title: text, direction: direction, data: d)
    }

    /// Waits while the device is slow, up to a minute and a half.
    public func send(_ data: Data) async throws {
        guard isRunning else { throw ModuleError("No port is open") }
        guard data.count <= 64 * 1024 else { throw ModuleError("At most 64 KB at a time") }
        guard !isSending else { throw ModuleError("Still sending what came before") }
        isSending = true
        defer { isSending = false }
        // What came before it is before it in the list.
        show()
        let clock = ContinuousClock(), began = clock.now, mine = opening
        var sent = 0, moved = began, failure: String?
        while sent < data.count, failure == nil {
            // The number may belong to another file after a pause.
            guard isRunning, opening == mine else { failure = "The port was closed"; break }
            let n = data.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress! + sent, data.count - sent) }, code = errno
            if n > 0 { sent += n; moved = clock.now; continue }
            if n < 0, code != EAGAIN, code != EINTR { failure = "Sending failed: \(String(cString: strerror(code)))" }
            else if clock.now - moved > .seconds(2) || clock.now - began > .seconds(90) { failure = "The device takes no more" }
            else { do { try await Task.sleep(for: .milliseconds(5)) } catch { failure = "Stopped" } }
        }
        if sent > 0 { log.add([record(Data(data.prefix(sent)), .outgoing)]) }
        if let failure { throw ModuleError("\(failure): \(sent) of \(data.count) bytes were sent") }
    }

    public func stop() { if isRunning { end("Not open") } }
    private func end(_ why: String) {
        pause?.cancel()
        if let d = cutter.rest() { add([d]) }
        show()
        source?.cancel()
        (source, descriptor, isRunning, status) = (nil, -1, false, why)
    }
}
