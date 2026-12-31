import Darwin
import Foundation
import InspectorCore

/// How the command-line tool reaches the running app: a socket file that only this user can open. One call per connection:
/// a JSON object in, a JSON object out, and before it a space as soon as the call has begun. What agents may do is decided in the app, at every call.
public enum ControlSocket {
    private static let limit = 128 * 1024 * 1024

    private static func address(_ url: URL) throws -> sockaddr_un {
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        let path = Array(url.path.utf8)
        guard path.count < MemoryLayout.size(ofValue: a.sun_path) else { throw AgentError("The path is too long for a socket: \(url.path)") }
        withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: path) }
        return a
    }

    private static func with<T>(_ a: sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var a = a
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    }

    private static func isOurUser(_ fd: Int32) -> Bool {
        var uid = uid_t.max, gid = gid_t.max
        return getpeereid(fd, &uid, &gid) == 0 && uid == getuid()
    }

    /// False when the other side has left already: then macOS sets nothing, and writing an answer would end the whole app with SIGPIPE.
    private static func prepare(_ fd: Int32, timeout seconds: Int) -> Bool {
        var on: Int32 = 1, t = timeval(tv_sec: seconds, tv_usec: 0)
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else { return false }
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        return true
    }

    /// Up to a zero byte, which JSON never has, or the other side's end. The end alone is not enough: on a busy Mac the reader
    /// sometimes does not learn of it after a long message. Nil on an error, a timeout or too much.
    private static func readAll(_ fd: Int32) -> Data? {
        var out = Data(), buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = read(fd, &buffer, buffer.count)
            if n == 0 { return out }
            if n < 0 { if errno == EINTR { continue }; return nil }
            if buffer[n - 1] == 0 { return out + buffer[0..<(n - 1)] }
            out.append(contentsOf: buffer[0..<n])
            if out.count > limit { return nil }
        }
    }
    private static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        write(fd, data + [0])
    }
    private static func write(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = Darwin.write(fd, raw.baseAddress! + sent, raw.count - sent)
                if n < 0 { if errno == EINTR { continue }; return false }
                sent += n
            }
            return true
        }
    }

    // MARK: The app's side

    public final class Listener: @unchecked Sendable {
        private let fd: Int32
        private let url: URL
        private let own: ino_t
        private let slots = DispatchSemaphore(value: 32)

        /// Fails when another copy of the app listens there.
        public init(at url: URL, call: @escaping MCPServer.Caller) throws {
            let a = try ControlSocket.address(url)
            let probe = socket(AF_UNIX, SOCK_STREAM, 0)
            let taken = ControlSocket.with(a) { connect(probe, $0, $1) } == 0
            close(probe)
            if taken { throw AgentError("Another copy of Traffic Inspector is open: agents reach that one.") }
            unlink(url.path)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0, ControlSocket.with(a, { bind(fd, $0, $1) }) == 0, chmod(url.path, 0o600) == 0, listen(fd, 128) == 0 else {
                let why = String(cString: strerror(errno))
                if fd >= 0 { close(fd) }
                throw AgentError("Agents cannot connect: \(why)")
            }
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            self.fd = fd
            self.url = url
            var info = stat()
            own = stat(url.path, &info) == 0 ? info.st_ino : 0
            Thread.detachNewThread { [slots] in
                while true {
                    let c = accept(fd, nil, nil)
                    if c < 0 { if errno == EINTR || errno == ECONNABORTED { continue }; if errno == EMFILE || errno == ENFILE { sleep(1); continue }; return }
                    guard ControlSocket.isOurUser(c) else { close(c); continue }
                    slots.wait()
                    DispatchQueue.global().async {
                        guard ControlSocket.prepare(c, timeout: 10), let data = ControlSocket.readAll(c), let q = try? JSONValue(parsing: data), let tool = q["tool"]?.string else { close(c); slots.signal(); return }
                        Task {
                            let work = Task { @MainActor in await call(tool, q["arguments"] ?? [:], q["client"]?.string ?? "Command line") }
                            // Its turn comes after that of the call, which has begun then. A reader of JSON passes over the space.
                            await Task { @MainActor in }.value
                            _ = ControlSocket.write(c, Data([0x20]))
                            let r = await work.value
                            _ = ControlSocket.writeAll(c, Data(JSONValue.object(["text": .string(r.text), "error": .bool(r.isError)]).text().utf8))
                            close(c)
                            slots.signal()
                        }
                    }
                }
            }
        }

        public func stop() {
            // Only our own file: another copy may have taken the place.
            var info = stat()
            if stat(url.path, &info) == 0, info.st_ino == own { unlink(url.path) }
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }
    }

    // MARK: The tool's side

    /// Nil when nobody listens there.
    public static func call(_ url: URL, tool: String, arguments: JSONValue, client: String) throws -> ToolResult? {
        try begin(url, tool: tool, arguments: arguments, client: client)?.finish()
    }

    /// Nil when nobody listens there. Returns when the app has begun with the call, so that the next one comes after it.
    public static func begin(_ url: URL, tool: String, arguments: JSONValue, client: String) throws -> Pending? {
        let a = try address(url), fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentError("No socket: \(String(cString: strerror(errno)))") }
        let pending = Pending(fd)
        _ = prepare(fd, timeout: 180)
        guard with(a, { connect(fd, $0, $1) }) == 0, isOurUser(fd) else { return nil }
        guard writeAll(fd, Data(JSONValue.object(["tool": .string(tool), "arguments": arguments, "client": .string(client)]).text().utf8)), shutdown(fd, SHUT_WR) == 0 else { throw Pending.noAnswer }
        // No longer than this: an app of an older version says nothing before its answer.
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        _ = poll(&p, 1, 1000)
        return pending
    }

    /// A call the app is working on.
    public final class Pending: Sendable {
        fileprivate static let noAnswer = AgentError("Traffic Inspector did not answer; it may have quit")
        private let fd: Int32
        fileprivate init(_ fd: Int32) { self.fd = fd }
        deinit { close(fd) }

        public func finish() throws -> ToolResult {
            // Its end closes the connection.
            defer { withExtendedLifetime(self) {} }
            guard let data = readAll(fd), let r = try? JSONValue(parsing: data), let text = r["text"]?.string else { throw Self.noAnswer }
            return ToolResult(text: text, isError: r["error"]?.bool ?? false)
        }
    }
}
