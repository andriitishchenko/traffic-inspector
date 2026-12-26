import Foundation
import InspectorCore

/// What is spoken on a connection, told from its first bytes. Only a name for the list: the bytes are recorded whatever it is.
enum ProtocolGuess {
    static func fromClient(_ d: Data) -> String? {
        let b = [UInt8](d.prefix(16)), text = String(decoding: d.prefix(64), as: UTF8.self)
        func big(_ i: Int) -> Int { b[i..<(i + 4)].reduce(0) { $0 << 8 | Int($1) } }
        if text.hasPrefix("SSH-") { return "ssh" }
        if text.hasPrefix("PRI * HTTP/2") { return "h2c" }
        if text.hasPrefix("AMQP") { return "amqp" }
        if b.first == 0x10, text.contains("MQTT") || text.contains("MQIsdp") { return "mqtt" }
        if text.contains("<stream:stream") || text.hasPrefix("<?xml") { return "xmpp" }
        if text.range(of: #"^\*\d+\r\n\$\d+\r\n"#, options: .regularExpression) != nil { return "redis" }
        // The first message of PostgreSQL has a length, then version 3.0 or the wish for TLS.
        if b.count >= 8, [0x0003_0000, 80_877_103].contains(big(4)), big(0) >= 8 { return "postgres" }
        if b.count == 16, b[12...].elementsEqual([0xDD, 0x07, 0, 0]) || b[12...].elementsEqual([0xD4, 0x07, 0, 0]) { return "mongodb" }
        if b.count >= 8, b[0] == 0x12, b[1] == 0x01 { return "tds" }
        return nil
    }

    /// A client of FTP after a greeting that does not say FTP.
    static func speaksFTP(_ d: Data) -> Bool {
        ["USER", "FEAT", "OPTS", "SYST", "HOST", "CLNT"].contains(String(decoding: d.prefix(16).prefix { $0 > 0x20 }, as: UTF8.self).uppercased())
    }

    static func fromServer(_ d: Data, port: Int = 0) -> String? {
        let b = [UInt8](d.prefix(8)), text = String(decoding: d.prefix(200), as: UTF8.self)
        if text.hasPrefix("SSH-") { return "ssh" }
        if text.hasPrefix("RFB ") { return "vnc" }
        if isGreeting(d), port == 21 || text.uppercased().contains("FTP") { return "ftp" }
        if text.hasPrefix("INFO {") { return "nats" }
        if b.count >= 5, b[3] == 0, b[4] == 0x0A { return "mysql" }
        return nil
    }

    /// "Ready", which servers of many kinds say; 220 with a dash has more lines.
    static func isGreeting(_ d: Data) -> Bool { d.starts(with: Data("220 ".utf8)) || d.starts(with: Data("220-".utf8)) }

    /// The greeting of a mail server on a port that is not known for mail.
    static func mail(_ greeting: Data) -> MailSession.Kind? {
        let text = String(decoding: greeting.prefix(500), as: UTF8.self).uppercased()
        if text.hasPrefix("220"), text.contains("SMTP") { return .smtp }
        if text.hasPrefix("* OK"), text.contains("IMAP") { return .imap }
        if text.hasPrefix("+OK"), text.contains("POP") { return .pop3 }
        return nil
    }
}

/// The messages of one connection, both ways in the order they passed. Ends after `limit`: a connection may go on for days.
final class Transcript: @unchecked Sendable {
    private let recorder: Recorder, id: UUID
    private let lock = NSLock()
    private var count = 0, bytes = 0
    typealias Limit = (frames: Int, bytes: Int)
    /// Bytes nobody takes apart are kept as the two bodies too.
    static let forBytes: Limit = (5000, 4 << 20)
    static let forWebSocket: Limit = (20_000, 64 << 20)
    private let limit: Limit

    init(_ recorder: Recorder, of id: UUID, limit: Limit = forBytes) { self.recorder = recorder; self.id = id; self.limit = limit }

    /// All that passed, kept or not.
    var total: Int { lock.withLock { count } }

    func add(fromClient: Bool, _ data: Data) {
        guard !data.isEmpty else { return }
        add(fromClient: fromClient, kind: String(data: data, encoding: .utf8).map { !$0.contains("\0") } ?? false ? "text" : "binary", data)
    }
    func add(fromClient: Bool, kind: String, _ data: Data) {
        lock.withLock {
            let wasOver = count > limit.frames || bytes > limit.bytes
            count += 1
            guard !wasOver else { return }
            bytes += data.count
            let isLast = count > limit.frames || bytes > limit.bytes
            recorder.frame(isLast ? Frame(id: count, fromClient: fromClient, kind: "end", data: Data("The rest of this connection was not kept.".utf8))
                                  : Frame(id: count, fromClient: fromClient, kind: kind, data: data), of: id)
        }
    }
}

/// Records a connection whose protocol is not taken apart: everything sent and received, and message by message.
final class StreamLog: @unchecked Sendable {
    private let recorder: Recorder, transcript: Transcript
    private let sent: Tap, received: Tap
    private let lock = NSLock()
    private var e: Exchange
    private var known = false, shown = false
    private var ftp = FTPControl(), greeted = false

    init(_ recorder: Recorder, _ context: ConnectionContext, host: String, port: Int, client: ByteStream, server: ByteStream, secure: Bool, limit: Int) {
        self.recorder = recorder
        e = Exchange(flowID: context.flowID, source: context.source, proto: .stream, interception: .plaintext, scheme: "tcp", host: host, port: port, method: "STREAM", target: "")
        e.remoteAddress = server.remoteAddress
        transcript = Transcript(recorder, of: e.id)
        sent = Tap(limit: limit)
        received = Tap(limit: limit)
        if secure { decrypted(client, server) }
    }

    /// Both sides are TLS from now on, and read.
    func decrypted(_ client: ByteStream, _ server: ByteStream) {
        lock.withLock {
            e.interception = .decrypted
            if e.scheme == "tcp" { e.scheme = "tls" }
            e.clientTLS = client.tlsDescription
            e.serverTLS = server.tlsDescription
        }
    }

    func note(_ text: String) { lock.withLock { e.note = text } }

    func add(fromClient: Bool, _ data: Data) {
        (fromClient ? sent : received).add(data)
        transcript.add(fromClient: fromClient, data)
        lock.withLock {
            var changed = !shown
            shown = true
            if !fromClient, received.total == data.count { greeted = ProtocolGuess.isGreeting(data) }
            if !known, let name = fromClient ? greeted && ProtocolGuess.speaksFTP(data) ? "ftp" : ProtocolGuess.fromClient(data) : ProtocolGuess.fromServer(data, port: e.port) { e.scheme = name; known = true; changed = true }
            if e.scheme == "ftp" { ftp.feed(data, fromClient: fromClient, address: e.remoteAddress, control: e.id) }
            if changed { recorder.update(e) }
        }
    }

    func finish(_ error: Error? = nil) {
        var e = lock.withLock { self.e }
        if let error { e.error = readable(error) }
        if let address = e.remoteAddress, let command = FTPTransfers.shared.take(address, e.port) {
            let words = command.split(separator: " ", maxSplits: 1).map(String.init)
            e.scheme = "ftp-data"
            e.method = words[0].uppercased()
            e.target = words.count > 1 ? (words[1].hasPrefix("/") ? "" : "/") + words[1] : "/"
            e.api = APICall("FTP", command)
        } else if e.scheme == "ftp" { e.api = APICall("FTP", "control") }
        else if e.scheme == "mqtt" { e.api = APICall("MQTT") }
        e.request.bodySize = sent.total
        e.request.truncated = sent.truncated
        e.response.bodySize = received.total
        e.response.truncated = received.truncated
        e.endedAt = Date()
        recorder.finish(e, request: sent.bytes, response: received.bytes)
    }
}

/// Passes bytes both ways until the connection ends or turns into something that is read in another way.
final class Splice: @unchecked Sendable {
    enum End { case closed, mail(MailSession.Kind), tls(Data), http(Data) }
    private let client: ByteStream, server: ByteStream
    private let log: StreamLog
    /// Look for a mail server's greeting; for a TLS handshake after a plain beginning (STARTTLS and its like).
    private let findsMail: Bool, findsTLS: Bool
    /// A request on a connection that was made ahead and lay idle.
    private let findsHTTP: Bool
    private let lock = NSLock()
    private var end: End?, clientSpoke = false, serverSpoke = false

    init(_ client: ByteStream, _ server: ByteStream, _ log: StreamLog, findsMail: Bool, findsTLS: Bool, findsHTTP: Bool) {
        self.client = client; self.server = server; self.log = log; self.findsMail = findsMail; self.findsTLS = findsTLS; self.findsHTTP = findsHTTP
    }

    private var isOver: Bool { lock.withLock { end != nil } }

    /// The next bytes, or nil when this side is done: at its end (`atEnd`), or because the other side found something.
    private func next(_ s: ByteStream) async throws -> (data: Data?, atEnd: Bool) {
        while !isOver {
            do {
                guard let d = try await s.read() else { return (nil, true) }
                return (d, false)
            } catch is StreamBridge.TimedOut {}
        }
        return (nil, false)
    }

    func run(early: Data) async -> End {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await self.fromClient(early) }
            group.addTask { await self.fromServer() }
        }
        // A side that had already stopped never saw its interruption.
        await client.clearInterrupt()
        await server.clearInterrupt()
        return lock.withLock { end } ?? .closed
    }

    private func fromClient(_ early: Data) async {
        do {
            var data: Data? = early.isEmpty ? nil : early
            while true {
                if data == nil {
                    let n = try await next(client)
                    if n.atEnd { break }
                    guard let d = n.data else { return }
                    data = d
                }
                guard var d = data else { return }
                data = nil
                // Whoever comes first decides: a client that has spoken is not one that waits for a mail server.
                let goesOn = lock.withLock { () -> Bool in
                    guard end == nil else { return false }
                    if findsHTTP, !clientSpoke, !serverSpoke, ConnectionHandler.looksLikeHTTP(d) { end = .http(d) }
                    clientSpoke = true
                    return true
                }
                guard goesOn else { return await client.unread(d) }
                if isOver { return await server.interrupt() }
                if findsTLS, ClientHello.looksLikeTLS(d) {
                    d = try await wholeHello(d)
                    if ClientHello(d) != nil {
                        lock.withLock { end = .tls(d) }
                        return await server.interrupt()
                    }
                }
                log.add(fromClient: true, d)
                try await server.write(d)
            }
            // A TLS side cannot be half-closed: nothing more can come of it.
            if server.isTLS { server.close() } else { await server.finish() }
        } catch { server.close(); client.close() }
    }

    private func wholeHello(_ start: Data) async throws -> Data {
        var d = start
        while ClientHello.handshakeBytes(d) == nil, d.count < 128 * 1024 {
            do {
                guard let more = try await client.read(timeout: .seconds(5)) else { break }
                d.append(more)
            } catch is StreamBridge.TimedOut { break }
        }
        return d
    }

    private func fromServer() async {
        do {
            while true {
                let n = try await next(server)
                if n.atEnd { break }
                guard let d = n.data else { return }
                if findsMail, !(lock.withLock { serverSpoke }), let kind = ProtocolGuess.mail(d) {
                    let isMail = lock.withLock { () -> Bool in
                        guard !clientSpoke, end == nil else { return false }
                        end = .mail(kind)
                        return true
                    }
                    if isMail {
                        await server.unread(d)
                        return await client.interrupt()
                    }
                }
                let goesOn = lock.withLock { () -> Bool in
                    // Before a request there is nothing to answer: it belongs to what comes next.
                    if case .http? = end { return false }
                    serverSpoke = true
                    return true
                }
                guard goesOn else { return await server.unread(d) }
                log.add(fromClient: false, d)
                try await client.write(d)
            }
        } catch {}
        client.close()
        server.close()
    }
}

/// The commands and answers of a mail connection as the app sees them, decrypted. Secrets are left out, and of messages and other
/// counted data only the size is told: the messages are exchanges of their own.
final class MailLog: @unchecked Sendable {
    static let hidden = "‹hidden›"
    private let kind: MailSession.Kind
    private let write: (Bool, Data) -> Void
    private let lock = NSLock()

    private struct Way {
        var buffer = Data()
        /// Counted bytes still to come, and whether a dot ends what comes.
        var counted = 0, untilDot = false, size = 0
    }
    private var client = Way(), server = Way()
    /// A login goes on until the server's final answer; `tag` is IMAP's name for it.
    private var login = false, tag = ""
    private var sendsData = false
    /// POP3: for each command without an answer yet, whether a message follows it.
    private var expected: [Bool] = []
    /// Set by an answer: the client sends a message now; the server does.
    private var dataFollows = false, messageFollows = false

    init(_ kind: MailSession.Kind, write: @escaping (Bool, Data) -> Void) { self.kind = kind; self.write = write }

    func feed(fromClient: Bool, _ data: Data) {
        lock.withLock {
            var way = fromClient ? client : server, out = ""
            way.buffer.append(data)
            var i = way.buffer.startIndex
            while i < way.buffer.endIndex {
                if way.counted > 0 {
                    let n = min(way.counted, way.buffer.endIndex - i)
                    way.counted -= n
                    i += n
                    continue
                }
                guard let newline = way.buffer[i...].firstIndex(of: 0x0A) else { break }
                let line = way.buffer[i...newline]
                i = newline + 1
                if way.untilDot {
                    if line.elementsEqual(Data(".\r\n".utf8)) || line.elementsEqual(Data(".\n".utf8)) {
                        way.untilDot = false
                        out += "‹message, \(way.size) bytes›\r\n.\r\n"
                    } else { way.size += line.count }
                    continue
                }
                let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .newlines)
                out += String((fromClient ? command(text) : answer(text)).prefix(2000))
                if kind == .imap, let n = MailSession.literal(text)?.size { way.counted = n; out += " ‹\(n) bytes›" }
                out += "\r\n"
                if messageFollows { messageFollows = false; way.untilDot = true; way.size = 0 }
            }
            way.buffer = Data(way.buffer[i...])
            // Not lines at all.
            if way.buffer.count > 1 << 20 { way.buffer = Data() }
            // The answer may have said that the client's message comes next.
            if fromClient { client = way } else {
                server = way
                if dataFollows { dataFollows = false; client.untilDot = true; client.size = 0 }
            }
            if !out.isEmpty { write(fromClient, Data(out.utf8)) }
        }
    }

    private func command(_ text: String) -> String {
        if login { return Self.hidden }
        let words = text.split(separator: " ", omittingEmptySubsequences: true).map(String.init), at = kind == .imap ? 1 : 0
        let verb = words.count > at ? words[at].uppercased() : ""
        sendsData = kind == .smtp && verb == "DATA"
        if kind == .pop3 { expected.append(verb == "RETR" || verb == "TOP") }
        let shown: Int
        switch verb {
        case "AUTH", "AUTHENTICATE": shown = at + 2
        case "LOGIN", "PASS", "APOP": shown = at + 1
        default: return text
        }
        login = true
        tag = words[0]
        return words.prefix(shown).joined(separator: " ") + (words.count > shown ? " " + Self.hidden : "")
    }

    private func answer(_ text: String) -> String {
        switch kind {
        case .smtp:
            let code = text.prefix(3)
            if login, code != "334", !text.dropFirst(3).hasPrefix("-") { login = false }
            if sendsData, code == "354" { sendsData = false; dataFollows = true }
        case .imap: if login, text.hasPrefix(tag + " ") { login = false }
        case .pop3:
            guard text.hasPrefix("+OK") || text.hasPrefix("-ERR") else { break }
            login = false
            if !expected.isEmpty, expected.removeFirst(), text.hasPrefix("+OK") { messageFollows = true }
        }
        return text
    }
}
