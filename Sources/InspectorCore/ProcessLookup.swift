import Darwin
import Foundation

/// Who opened a connection. The app a helper belongs to is found by its path, so all of an app's processes show as that app.
public enum ProcessLookup {
    private static let bundles = Guarded<[String: (name: String, id: String?)]>([:])

    public static func path(_ pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        return proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(decoding: buffer.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self) : nil
    }

    public static func source(pid: pid_t, signingID: String? = nil) -> TrafficSource {
        let path = path(pid)
        var s = TrafficSource(name: path.map { ($0 as NSString).lastPathComponent } ?? signingID ?? "pid \(pid)", signingID: signingID, pid: pid, path: path)
        if let path, let app = outermostApp(path) ?? owner(of: pid, path: path) {
            let info = bundleInfo(app)
            s.name = info.name
            s.bundleID = info.id
        }
        return s
    }

    /// WebKit and other system services connect for an app from a process of their own (Safari's and Mail's web traffic): macOS knows for which.
    /// Only for such services: a program started in a terminal is itself, not the terminal.
    static func owner(of pid: pid_t, path: String) -> String? {
        guard path.contains(".xpc/"), let responsible else { return nil }
        let other = responsible(pid)
        return other > 0 && other != pid ? self.path(other).flatMap(outermostApp) : nil
    }
    private static let responsible: (@convention(c) (pid_t) -> pid_t)? = {
        // Not in the public headers, so it is looked up and may be missing.
        guard let f = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid") else { return nil }
        return unsafeBitCast(f, to: (@convention(c) (pid_t) -> pid_t).self)
    }()

    /// `/Applications/Chrome.app/Contents/…/Helper.app/…` belongs to Chrome.app.
    public static func outermostApp(_ path: String) -> String? {
        guard let r = path.range(of: ".app/") else { return nil }
        return String(path[..<path.index(before: r.upperBound)])
    }

    private static func bundleInfo(_ path: String) -> (name: String, id: String?) {
        if let hit = bundles.value[path] { return hit }
        let bundle = Bundle(path: path)
        let name = (path as NSString).lastPathComponent
        let made = (name: name.hasSuffix(".app") ? String(name.dropLast(4)) : name, id: bundle?.bundleIdentifier)
        bundles.withLock { $0[path] = made }
        return made
    }

    /// The process on this Mac whose TCP connection to us comes from `localPort`.
    public static func pid(localPort: Int, to serverPort: Int) -> pid_t? {
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return nil }
        var pids = [pid_t](repeating: 0, count: Int(count) + 64)
        let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        let own = getpid()
        for pid in pids.prefix(Int(max(0, n))) where pid > 0 && pid != own {
            let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard size > 0 else { continue }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.size)
            let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, size)
            for fd in fds.prefix(Int(max(0, got)) / MemoryLayout<proc_fdinfo>.size) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                var info = socket_fdinfo()
                let length = Int32(MemoryLayout<socket_fdinfo>.size)
                guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, length) == length, info.psi.soi_kind == Int32(SOCKINFO_TCP) else { continue }
                let tcp = info.psi.soi_proto.pri_tcp.tcpsi_ini
                if Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.insi_lport))) == localPort,
                   Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.insi_fport))) == serverPort { return pid }
            }
        }
        return nil
    }

    /// Processes that run now, one line per executable, apps first. For choosing what to capture.
    public static func running() -> [TrafficSource] {
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(count) + 64)
        let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        var seen = Set<String>()
        return pids.prefix(Int(max(0, n))).filter { $0 > 0 && $0 != getpid() }.sorted().map { source(pid: $0) }
            .filter { s in s.path.map { seen.insert(s.bundleID ?? outermostApp($0) ?? $0).inserted } ?? false }
            .sorted { ($0.bundleID == nil ? 1 : 0, $0.name.lowercased()) < ($1.bundleID == nil ? 1 : 0, $1.name.lowercased()) }
    }
}
