import Foundation
import InspectorCore
import NIOCore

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

    /// How long a MySQL client's wish for TLS is, when the handshake follows it at once: it does not wait for an answer.
    static func tlsRequestOfMySQL(_ d: Data) -> Int? {
        let b = [UInt8](d.prefix(36))
        // A packet of 32 bytes, the second of the connection, with the flag for TLS.
        return b.count == 36 && b[0..<4].elementsEqual([32, 0, 0, 1]) && b[5] & 0x08 != 0 && ClientHello.looksLikeTLS(d.dropFirst(36)) ? 36 : nil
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
        // No others begin like this, and not every server says its name.
        if text.hasPrefix("* OK ") { return .imap }
        if text.hasPrefix("+OK") { return .pop3 }
        return nil
    }

    /// Whether the greeting says which protocol it is. "+OK" alone may be anything: then the client's first words decide.
    static func namesMail(_ greeting: Data) -> Bool {
        let text = String(decoding: greeting.prefix(500), as: UTF8.self).uppercased()
        return ["SMTP", "IMAP", "POP"].contains { text.contains($0) }
    }

    /// A client of mail after such a greeting. SMTP always gives its name.
    static func speaksMail(_ kind: MailSession.Kind, _ d: Data) -> Bool {
        let line = String(decoding: d.prefix(200).prefix { $0 != 0x0D && $0 != 0x0A }, as: UTF8.self).uppercased(), words = line.split(separator: " ")
        switch kind {
        case .smtp: return false
        case .pop3: return words.first.map { ["USER", "APOP", "CAPA", "AUTH", "STLS", "UTF8", "LANG", "NOOP", "QUIT"].contains($0) } ?? false
        case .imap: return words.count > 1 && ["CAPABILITY", "LOGIN", "AUTHENTICATE", "STARTTLS", "ID", "ENABLE", "NAMESPACE", "NOOP", "LOGOUT"].contains(words[1])
        }
    }
}

/// A server that ends its side first may go on listening, and the client goes on sending. Whether it only listens or is gone cannot be told
/// before something is written, so a client that is silent from then on is not waited for without end.
final class LastWord: Sendable {
    /// Tests do not want to wait that long.
    static let patience = Guarded(TimeAmount.seconds(60))
    private let isSaid = Guarded(false)

    /// The server's end passed on to the client. False when the connection cannot be half open: TLS, or closed altogether.
    func pass(_ server: ByteStream, to client: ByteStream) async -> Bool {
        guard !client.isTLS, !server.isTLS, server.channel.isActive else { return false }
        isSaid.withLock { $0 = true }
        await client.finish()
        // It may be read already, without a limit.
        await client.interrupt()
        return true
    }

    /// Throws `TimedOut` when interrupted.
    func read(_ client: ByteStream) async throws -> Data? {
        guard isSaid.value else { return try await client.read() }
        let start = NIODeadline.now(), patience = Self.patience.value
        do { return try await client.read(timeout: patience) } catch is StreamBridge.TimedOut where NIODeadline.now() - start >= patience { return nil }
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

    var isMySQL: Bool { lock.withLock { e.scheme == "mysql" } }

    func note(_ text: String) { lock.withLock { e.note = text } }

    func add(fromClient: Bool, _ data: Data) {
        (fromClient ? sent : received).add(data)
        transcript.add(fromClient: fromClient, data)
        lock.withLock {
            var changed = !shown
            shown = true
            if !fromClient, received.total == data.count { greeted = ProtocolGuess.isGreeting(data) }
            if !known, let name = fromClient ? greeted && ProtocolGuess.speaksFTP(data) ? "ftp" : ProtocolGuess.fromClient(data) : ProtocolGuess.fromServer(data, port: e.port) { e.scheme = name; known = true; changed = true }
            if e.scheme == "ftp" { ftp.feed(data, fromClient: fromClient, address: e.remoteAddress, host: e.host, control: e.id) }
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
        } else if e.scheme == "ftp" {
            e.api = APICall("FTP", "control")
            FTPTransfers.shared.close(e.id)
        }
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
    /// `mail`: with the greeting when the client has it already.
    enum End { case closed, mail(MailSession.Kind, greeting: Data?), tls(Data), http(Data) }
    private let client: ByteStream, server: ByteStream
    private let log: StreamLog
    /// Look for a mail server's greeting; for a TLS handshake after a plain beginning (STARTTLS and its like).
    private let findsMail: Bool, findsTLS: Bool
    /// A request on a connection that was made ahead and lay idle.
    private let findsHTTP: Bool
    private let lock = NSLock()
    private var end: End?, clientSpoke = false, serverSpoke = false
    /// A greeting that may be one of a mail server: the client has it, but it is not recorded yet.
    private var greeting: (kind: MailSession.Kind, data: Data)?
    private let last = LastWord()

    init(_ client: ByteStream, _ server: ByteStream, _ log: StreamLog, findsMail: Bool, findsTLS: Bool, findsHTTP: Bool) {
        self.client = client; self.server = server; self.log = log; self.findsMail = findsMail; self.findsTLS = findsTLS; self.findsHTTP = findsHTTP
    }

    private var isOver: Bool { lock.withLock { end != nil } }

    /// The next bytes, or nil when this side is done: at its end (`atEnd`), or because the other side found something.
    private func next(_ s: ByteStream) async throws -> (data: Data?, atEnd: Bool) {
        while !isOver {
            do {
                guard let d = try await s === client ? last.read(s) : s.read() else { return (nil, true) }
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
        noMail()
        guard let end = lock.withLock({ end }) else {
            client.close()
            server.close()
            return .closed
        }
        return end
    }

    /// The greeting was not one of a mail server: it belongs to the record like all else.
    private func noMail() { lock.withLock { if let g = greeting { greeting = nil; log.add(fromClient: false, g.data) } } }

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
                if let kind = lock.withLock({ greeting?.kind }) { d = await firstLine(d, kind) }
                // Whoever comes first decides: a client that has spoken is not one that waits for a mail server.
                let goesOn = lock.withLock { () -> Bool in
                    guard end == nil else { return false }
                    if findsHTTP, !clientSpoke, !serverSpoke, ConnectionHandler.looksLikeHTTP(d) { end = .http(d) }
                    clientSpoke = true
                    if let g = greeting, ProtocolGuess.speaksMail(g.kind, d) { (end, greeting) = (.mail(g.kind, greeting: g.data), nil); return false }
                    return true
                }
                guard goesOn else {
                    await client.unread(d)
                    return await server.interrupt()
                }
                if isOver { return await server.interrupt() }
                noMail()
                if findsTLS, log.isMySQL, let n = ProtocolGuess.tlsRequestOfMySQL(d) {
                    log.add(fromClient: true, Data(d.prefix(n)))
                    try await server.write(Data(d.prefix(n)))
                    d = Data(d.dropFirst(n))
                }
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

    /// The client's first words after a greeting that may be one of a mail server. Some send even those in pieces, and a login that is not
    /// taken for one would be recorded with its password.
    private func firstLine(_ start: Data, _ kind: MailSession.Kind) async -> Data {
        var d = start
        while d.count < 200, !ProtocolGuess.speaksMail(kind, d), d.allSatisfy({ (0x20...0x7E).contains($0) }),
              let more = try? await client.read(timeout: .milliseconds(500)) { d.append(more) }
        return d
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
                    let isNamed = ProtocolGuess.namesMail(d)
                    let isMail = lock.withLock { () -> Bool in
                        guard !clientSpoke, end == nil else { return false }
                        if isNamed { end = .mail(kind, greeting: nil) } else { (greeting, serverSpoke) = ((kind, d), true) }
                        return true
                    }
                    if isMail, !isNamed {
                        try await client.write(d)
                        continue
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
                noMail()
                log.add(fromClient: false, d)
                try await client.write(d)
            }
            // A request that comes now must not go to another server: here nobody would have answered it.
            lock.withLock { serverSpoke = true }
            if await last.pass(server, to: client) { return }
        } catch {}
        client.close()
        server.close()
    }
}

/// The commands and answers of a mail connection as the app sees them, decrypted, logins too. Of messages only the size
/// is told: they are exchanges of their own.
final class MailLog: @unchecked Sendable {
    private let kind: MailSession.Kind
    private let write: (Bool, Data) -> Void
    private let lock = NSLock()

    private struct Way {
        var buffer = Data()
        /// Counted bytes still to come, whether they are short enough to be shown (a name, a password), and whether a dot ends what comes.
        var counted = 0, shows = false, untilDot = false, size = 0
        /// The last line of a message being sent ended with a bare LF: a dot after it ends nothing.
        var bare = false
        /// IMAP: the line goes on after the counted bytes; and it is one that stores a message.
        var goesOn = false, appends = false
    }
    private var client = Way(), server = Way()
    private var sendsData = false
    /// POP3: for each command without an answer yet, whether a message follows it.
    private var expected: [Bool] = []
    /// POP3: the server asked for more of a login, so the next line is no command and has no answer of its own.
    private var goesOn = false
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
                    if way.shows {
                        guard way.buffer.endIndex - i >= way.counted else { break }
                        out += String(decoding: way.buffer[i..<(i + way.counted)], as: UTF8.self)
                    }
                    let n = min(way.counted, way.buffer.endIndex - i)
                    way.counted -= n
                    i += n
                    continue
                }
                guard let newline = way.buffer[i...].firstIndex(of: 0x0A) else { break }
                let line = way.buffer[i...newline]
                i = newline + 1
                if way.untilDot {
                    let ends = !way.bare && (line.elementsEqual(Data(".\r\n".utf8)) || !fromClient && line.elementsEqual(Data(".\n".utf8)))
                    way.bare = fromClient && !line.suffix(2).elementsEqual([0x0D, 0x0A])
                    if ends {
                        way.untilDot = false
                        out += "‹message, \(way.size) bytes›\r\n.\r\n"
                    } else { way.size += line.count }
                    continue
                }
                let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .newlines)
                out += String((fromClient ? command(text) : answer(text)).prefix(1 << 16))
                if kind == .imap {
                    if !way.goesOn { way.appends = text.split(separator: " ").dropFirst().first?.uppercased() == "APPEND" }
                    let n = MailSession.literal(text)?.size
                    way.goesOn = n != nil
                    if let n {
                        (way.counted, way.shows) = (n, n <= 1000 && fromClient && !way.appends)
                        if !way.shows { out += " ‹\(n) bytes›" }
                    }
                }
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
        if goesOn { goesOn = false; return text }
        let verb = text.split(separator: " ").first?.uppercased() ?? ""
        sendsData = kind == .smtp && verb == "DATA"
        if kind == .pop3 { expected.append(verb == "RETR" || verb == "TOP") }
        return text
    }

    private func answer(_ text: String) -> String {
        switch kind {
        case .smtp:
            if sendsData, text.hasPrefix("354") { sendsData = false; dataFollows = true }
        case .imap: break
        case .pop3:
            if text == "+" || text.hasPrefix("+ ") { goesOn = true }
            guard text.hasPrefix("+OK") || text.hasPrefix("-ERR") else { break }
            goesOn = false
            if !expected.isEmpty, expected.removeFirst(), text.hasPrefix("+OK") { messageFollows = true }
        }
        return text
    }
}
