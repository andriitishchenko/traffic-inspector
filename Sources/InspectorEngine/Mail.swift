import Foundation
import InspectorCore

/// Relays SMTP, IMAP and POP3, upgrading STARTTLS on both sides. A message being sent is held until it is complete, goes through the
/// interceptors as an exchange whose request body is the MIME message, and only then reaches the server. Received messages are
/// passed through the interceptors as responses.
final class MailSession: @unchecked Sendable {
    enum Kind { case smtp, imap, pop3
        /// The protocol of a well-known mail port, and whether it starts in plain text.
        static func of(port: Int) -> (kind: Kind, plain: Bool)? {
            switch port {
            case 465: return (.smtp, false)
            case 25, 587, 2525: return (.smtp, true)
            case 993: return (.imap, false)
            case 143: return (.imap, true)
            case 995: return (.pop3, false)
            case 110: return (.pop3, true)
            default: return nil
            }
        }
        var proto: WireProtocol { self == .smtp ? .smtp : self == .imap ? .imap : .pop3 }
    }

    private let kind: Kind
    private let client: StreamReader, server: StreamReader
    private let host: String, port: Int
    private var context: ConnectionContext
    private let chain: InterceptorChain, recorder: Recorder, bodyLimit: Int
    /// Turns both sides to TLS: the server first, so that a bad server certificate is found before the client sees ours.
    private let upgradeServer: () async throws -> Void
    private let upgradeClient: () async throws -> Void
    private var account: String?
    private var encrypted: Bool

    init(kind: Kind, client: ByteStream, server: ByteStream, host: String, port: Int, encrypted: Bool, context: ConnectionContext, chain: InterceptorChain,
         recorder: Recorder, bodyLimit: Int, upgradeServer: @escaping () async throws -> Void, upgradeClient: @escaping () async throws -> Void) {
        self.kind = kind
        self.client = StreamReader(client)
        self.server = StreamReader(server)
        self.host = host
        self.port = port
        self.encrypted = encrypted
        self.context = context
        self.chain = chain
        self.recorder = recorder
        self.bodyLimit = bodyLimit
        self.upgradeServer = upgradeServer
        self.upgradeClient = upgradeClient
    }

    /// `isGreeted`: the client has the server's greeting already.
    func run(isGreeted: Bool = false) async throws {
        switch kind {
        case .smtp: try await smtp()
        case .imap: try await imap(isGreeted)
        case .pop3: try await pop3(isGreeted)
        }
    }

    // MARK: Messages

    func exchange(_ method: String, target: String = "") -> Exchange {
        var e = Exchange(flowID: context.flowID, source: context.source, proto: kind.proto, interception: encrypted ? .decrypted : .plaintext,
                         scheme: "\(kind.proto.rawValue.lowercased())\(encrypted ? "s" : "")", host: host, port: port, method: method, target: target)
        e.clientTLS = client.stream.tlsDescription
        e.serverTLS = server.stream.tlsDescription
        e.remoteAddress = server.stream.remoteAddress
        return e
    }

    private struct Held { var exchange: Exchange; var original: Data; var message: Data; var refusal: String? }

    /// An outgoing message through the interceptors. `refusal` is set when it must not be sent.
    private func hold(_ message: Data, method: String, target: String = "", from: String? = nil, to: [String]? = nil) async -> Held {
        var e = exchange(method, target: target)
        e.request.headers = MIME.splitHead(message).headers
        e.mail = MIME.summary(message, account: account, from: from, to: to)
        e.request.bodySize = message.count
        recorder.update(e)
        guard chain.wants(e, .request) else { return Held(exchange: e, original: message, message: message) }
        let before = EditableRequest(method: method, scheme: e.scheme, host: host, port: port, target: target, headers: e.request.headers, body: message)
        switch await chain.request(before, &e, client: client.stream.link) {
        case .forward(let after):
            let changed = Self.message(after.body, headers: after.headers, before: before.headers)
            if changed != message {
                e.originalRequest = OriginalHead(line: method, headers: before.headers)
                e.request.headers = MIME.splitHead(changed).headers
                e.mail = MIME.summary(changed, account: account, from: from, to: to)
            }
            return Held(exchange: e, original: message, message: changed)
        case .respond(let r):
            return Held(exchange: e, original: message, message: message, refusal: String(decoding: r.body, as: UTF8.self))
        case .block:
            return Held(exchange: e, original: message, message: message, refusal: "Message blocked by Traffic Inspector")
        case .clientLeft:
            return Held(exchange: e, original: message, message: message, refusal: "The client hung up while the message was held")
        }
    }

    /// A header action works on the message's own headers. Those it leaves alone keep their bytes: line breaks inside, letters that are not UTF-8.
    private static func message(_ message: Data, headers: [Header], before: [Header]) -> Data {
        guard headers != before else { return message }
        let (own, body) = MIME.splitHead(message)
        // Text without any headers is all body.
        if own.isEmpty, before.isEmpty { return Data(headers.map { "\($0.name): \($0.value)\r\n" }.joined().utf8) + (body.isEmpty ? Data("\r\n".utf8) + message : Data("\r\n".utf8) + body) }
        var fields: [Data] = []
        for line in message.dropLast(body.count).split(separator: 0x0A, omittingEmptySubsequences: false) where !line.isEmpty && line != Data([0x0D]) {
            let whole = line + (line.last == 0x0D ? [0x0A] : [0x0D, 0x0A])
            if line.first == 0x20 || line.first == 0x09, !fields.isEmpty { fields[fields.count - 1] += whole } else if line.contains(0x3A) { fields.append(whole) }
        }
        // Each is found by what it was before the rules; the body action may have changed its text since.
        var kept = Array(zip(before.count == fields.count ? before : own, fields)), out = Data()
        for h in headers {
            if let i = kept.firstIndex(where: { $0.0 == h }) { out += kept.remove(at: i).1 } else { out += Data("\(h.name): \(h.value)\r\n".utf8) }
        }
        return out + Data("\r\n".utf8) + body
    }

    private func record(_ held: Held, status: Int?, text: String?, error: Error? = nil) {
        var e = held.exchange
        if let error { e.error = readable(error) }
        e.respondedAt = Date()
        e.status = status
        e.statusText = text
        if held.refusal != nil { e.note = "Blocked, not sent to the server" }
        recorder.finish(e, request: Data(held.original.prefix(bodyLimit)), editedRequest: held.message == held.original ? nil : held.message)
    }

    /// A message that is too big to hold and passed as it came: at least a line for it. `start` is what is kept of it.
    private func passed(_ method: String, target: String, _ side: Side, size: Int, start: Data = Data()) {
        var e = exchange(method, target: target), m = MessageInfo()
        e.mail = MIME.summary(start, account: account)
        m.headers = MIME.splitHead(start).headers
        m.bodySize = size
        m.truncated = true
        if side == .request { e.request = m } else { e.response = m }
        e.respondedAt = Date()
        e.note = Self.tooBig
        recorder.finish(e, request: side == .request ? start : Data(), response: side == .response ? start : Data())
    }
    private static let tooBig = "Message over the size limit: rules and breakpoints were skipped"

    /// A received message through the interceptors; returns what the client should get.
    private func received(_ message: Data, method: String, target: String) async -> Data {
        var e = exchange(method, target: target)
        e.response.headers = MIME.splitHead(message).headers
        e.mail = MIME.summary(message, account: account)
        e.respondedAt = Date()
        e.response.bodySize = message.count
        var out = message
        if chain.wants(e, .response) {
            let before = EditableResponse(status: 0, headers: e.response.headers, body: message)
            switch await chain.response(before, &e, request: Data(), client: client.stream.link) {
            case .forward(let after): out = Self.message(after.body, headers: after.headers, before: before.headers)
            case .block: out = Data("Subject: [blocked]\r\n\r\nThis message was blocked by Traffic Inspector.\r\n".utf8)
            case .clientLeft: break
            }
            if out != message {
                e.originalResponse = OriginalHead(line: method, headers: before.headers)
                e.response.headers = MIME.splitHead(out).headers
            }
        }
        recorder.finish(e, response: Data(message.prefix(bodyLimit)), editedResponse: out == message ? nil : out)
        return out
    }

    private static func oneLine(_ s: String) -> String {
        String(s.map { $0.isNewline ? " " : $0 }.prefix(300)).trimmingCharacters(in: .whitespaces)
    }

    private static func text(_ d: Data) -> String { String(decoding: d, as: UTF8.self).trimmingCharacters(in: .newlines) }

    /// The user name in a SASL PLAIN or XOAUTH2 answer.
    private static func saslUser(_ base64: String) -> String? {
        guard let d = Data(base64Encoded: base64.trimmingCharacters(in: .whitespaces)) else { return nil }
        let s = String(decoding: d, as: UTF8.self)
        if s.hasPrefix("user=") { return s.dropFirst(5).split(separator: "\u{1}").first.map(String.init) }
        if s.hasPrefix("n,a=") { return s.dropFirst(4).split(separator: ",").first.map(String.init) }
        let parts = s.split(separator: "\0", omittingEmptySubsequences: false)
        return parts.count == 3 ? String(parts[1]) : nil
    }

    /// The next command. While the app has nothing to say the server may hang up, often with a last word: the app must hear of it.
    private func nextCommand() async throws -> Data? {
        let endWatch = server.stream.whenEnded { [client] in Task { await client.stream.interrupt() } }
        defer { endWatch() }
        do { return try await client.readLine() } catch is StreamBridge.TimedOut {
            while let last = try await server.readSome() { try await client.stream.write(last) }
            return nil
        }
    }

    // MARK: Dot-terminated text (SMTP DATA, POP3 answers)

    /// Reads up to the line with a single dot; returns the text without it and without dot-stuffing. Nil when over the limit: what was
    /// read so far is then in `overflow`, still stuffed.
    /// `strict`, for mail that is sent: only a dot between two CRLF ends it. Taking a bare LF for a line's end as well would make the rest of
    /// the message into commands to the server.
    private func readDotted(_ reader: StreamReader, strict: Bool = false) async throws -> (text: Data, raw: Data, complete: Bool) {
        var text = Data(), raw = Data(), startsLine = true
        while true {
            guard let line = try await reader.readLine(limit: bodyLimit) else { throw EngineError("connection closed in the middle of a message") }
            if startsLine, line == Data(".\r\n".utf8) || !strict && line == Data(".\n".utf8) { return (text, raw, true) }
            raw.append(line)
            text.append(startsLine && line.first == 0x2E ? line.dropFirst() : line)
            startsLine = !strict || line.suffix(2).elementsEqual([0x0D, 0x0A])
            if raw.count > bodyLimit { return (text, raw, false) }
        }
    }

    static func stuff(_ message: Data) -> Data {
        var out = Data(capacity: message.count + 16), lineStart = true
        for b in message {
            if lineStart, b == 0x2E { out.append(0x2E) }
            out.append(b)
            lineStart = b == 0x0A
        }
        if !message.isEmpty, !out.suffix(2).elementsEqual([0x0D, 0x0A]) { out.append(contentsOf: [0x0D, 0x0A]) }
        out.append(contentsOf: [0x2E, 0x0D, 0x0A])
        return out
    }

    // MARK: SMTP

    /// A whole reply: `250-…` lines and the last `250 …`.
    private func smtpReply() async throws -> (code: Int, lines: [Data]) {
        var lines: [Data] = []
        while let line = try await server.readLine() {
            lines.append(line)
            if line.count < 4 || line[line.startIndex + 3] != 0x2D { return (Int(String(decoding: line.prefix(3), as: UTF8.self)) ?? 0, lines) }
        }
        throw EngineError("the server closed the connection")
    }

    private func smtp() async throws {
        try await client.stream.write(smtpReply().lines.reduce(Data(), +))
        var from = "", to: [String] = []
        while let line = try await nextCommand() {
            let command = Self.text(line).trimmingCharacters(in: .whitespaces), upper = command.uppercased()
            if upper == "DATA" {
                try await server.stream.write(line)
                let go = try await smtpReply()
                try await client.stream.write(go.lines.reduce(Data(), +))
                guard go.code == 354 else { continue }
                let (message, raw, complete) = try await readDotted(client, strict: true)
                if !complete {
                    // Too big to hold: goes on as it comes.
                    var e = exchange("SEND")
                    e.mail = MIME.summary(message, account: account, from: from, to: to)
                    e.request.bodySize = message.count
                    e.request.truncated = true
                    recorder.update(e)
                    e.note = Self.tooBig
                    let reply: (code: Int, lines: [Data])
                    do {
                        try await server.stream.write(raw)
                        var startsLine = raw.suffix(2).elementsEqual([0x0D, 0x0A])
                        while true {
                            guard let l = try await client.readLine(limit: bodyLimit) else { throw EngineError("connection closed in the middle of a message") }
                            try await server.stream.write(l)
                            if startsLine, l == Data(".\r\n".utf8) { break }
                            e.request.bodySize += l.count
                            startsLine = l.suffix(2).elementsEqual([0x0D, 0x0A])
                        }
                        reply = try await smtpReply()
                    } catch {
                        e.error = readable(error)
                        recorder.finish(e, request: message)
                        throw error
                    }
                    e.status = reply.code
                    e.statusText = Self.text(reply.lines.last!)
                    recorder.finish(e, request: message)
                    try await client.stream.write(reply.lines.reduce(Data(), +))
                    continue
                }
                let held = await hold(message, method: "SEND", from: from, to: to)
                if let refusal = held.refusal {
                    // The server waits for a message it must not get: that connection ends here, unfinished.
                    server.stream.close()
                    let text = "554 5.7.1 \(Self.oneLine(refusal))"
                    record(held, status: 554, text: text)
                    try await client.stream.write(text + "\r\n")
                    guard let next = try await client.readLine() else { return }
                    return try await client.stream.write(Self.text(next).uppercased() == "QUIT" ? "221 2.0.0 Bye\r\n" : "421 4.3.0 Closing connection\r\n")
                }
                let reply: (code: Int, lines: [Data])
                do {
                    try await server.stream.write(held.message == message ? raw + Data(".\r\n".utf8) : Self.stuff(held.message))
                    reply = try await smtpReply()
                } catch {
                    // It may have arrived all the same.
                    record(held, status: nil, text: nil, error: error)
                    throw error
                }
                record(held, status: reply.code, text: Self.text(reply.lines.last!))
                try await client.stream.write(reply.lines.reduce(Data(), +))
                (from, to) = ("", [])
                continue
            }

            try await server.stream.write(line)
            var reply = try await smtpReply()
            if upper.hasPrefix("EHLO") {
                // Without these the client sends a message with DATA, the one way that is parsed here.
                var kept = reply.lines.filter { l in
                    let word = Self.text(l).dropFirst(4).uppercased()
                    return !word.hasPrefix("CHUNKING") && !word.hasPrefix("BINARYMIME")
                }
                if let last = kept.indices.last, kept[last].count > 3 { kept[last][kept[last].startIndex + 3] = 0x20 }
                reply.lines = kept
            } else if upper.hasPrefix("MAIL FROM:"), reply.code == 250 {
                from = MIME.address(String(command.dropFirst(10)).components(separatedBy: " SIZE=")[0])
                to = []
            } else if upper.hasPrefix("RCPT TO:"), reply.code == 250 || reply.code == 251 {
                to.append(MIME.address(String(command.dropFirst(8))))
            } else if upper == "RSET" {
                (from, to) = ("", [])
            } else if upper.hasPrefix("AUTH ") {
                let parts = command.split(separator: " ").map(String.init)
                account = nil
                if parts.count > 2 { account = Self.saslUser(parts[2]) ?? (parts[1].uppercased() == "LOGIN" ? Self.decode(parts[2]) : nil) }
                let login = parts.count == 2 && parts[1].uppercased() == "LOGIN"
                var step = 0
                while reply.code == 334 {
                    try await client.stream.write(reply.lines.reduce(Data(), +))
                    guard let answer = try await client.readLine() else { return }
                    if step == 0, account == nil { account = login ? Self.decode(Self.text(answer)) : Self.saslUser(Self.text(answer)) }
                    step += 1
                    try await server.stream.write(answer)
                    reply = try await smtpReply()
                }
            } else if upper == "STARTTLS", reply.code == 220 {
                try await startTLS(reply.lines.reduce(Data(), +))
                continue
            }
            try await client.stream.write(reply.lines.reduce(Data(), +))
        }
    }

    private static func decode(_ base64: String) -> String? { Data(base64Encoded: base64).flatMap { String(data: $0, encoding: .utf8) } }

    private func startTLS(_ goAhead: Data) async throws {
        // Anything already sent in plain text after the command would be taken as if it had come encrypted.
        guard client.buffered == 0, server.buffered == 0, await !server.stream.hasUnread() else { throw EngineError("data after STARTTLS") }
        try await upgradeServer()
        try await client.stream.write(goAhead)
        try await upgradeClient()
        encrypted = true
    }

    // MARK: POP3

    private func pop3(_ isGreeted: Bool) async throws {
        if !isGreeted {
            guard let greeting = try await server.readLine() else { return }
            try await client.stream.write(greeting)
        }
        while let line = try await nextCommand() {
            let command = Self.text(line), parts = command.split(separator: " ").map { $0.uppercased() }
            let verb = parts.first ?? ""
            try await server.stream.write(line)
            guard var status = try await server.readLine() else { return }
            if verb == "USER" { account = command.split(separator: " ").dropFirst().first.map(String.init) }
            if verb == "AUTH", parts.count > 1 {
                account = nil
                if parts.count > 2 { account = Self.saslUser(String(command.split(separator: " ")[2])) }
                while status.starts(with: Data("+ ".utf8)) {
                    try await client.stream.write(status)
                    guard let answer = try await client.readLine() else { return }
                    if account == nil { account = Self.saslUser(Self.text(answer)) }
                    try await server.stream.write(answer)
                    guard let next = try await server.readLine() else { return }
                    status = next
                }
            }
            let ok = status.starts(with: Data("+OK".utf8))
            if verb == "STLS", ok { try await startTLS(status); continue }
            try await client.stream.write(status)
            let multiline = ["RETR", "TOP", "CAPA"].contains(verb) || (["LIST", "UIDL", "LANG"].contains(verb) && parts.count == 1) || (verb == "AUTH" && parts.count == 1)
            guard ok, multiline else { continue }
            let (text, raw, complete) = try await readDotted(server), target = "/" + (parts.dropFirst().first ?? "")
            if verb == "RETR", complete {
                let out = await received(text, method: "RETR", target: target)
                try await client.stream.write(out == text ? raw + Data(".\r\n".utf8) : Self.stuff(out))
            } else {
                try await client.stream.write(raw)
                if complete { try await client.stream.write(".\r\n") } else {
                    var size = raw.count
                    defer { if verb == "RETR" { passed("RETR", target: target, .response, size: size, start: text) } }
                    while let l = try await server.readLine(limit: bodyLimit) {
                        try await client.stream.write(l)
                        if l == Data(".\r\n".utf8) || l == Data(".\n".utf8) { break }
                        size += l.count
                    }
                }
            }
        }
    }

    // MARK: IMAP

    /// Replies the server sends to commands made here, waited for by tag, or the next `+`.
    private actor Waiting {
        private var swallow = false
        private var awaited = ""
        private var ready: CheckedContinuation<Bool, Never>?
        private var tags: [String: CheckedContinuation<String?, Never>] = [:]
        /// Commands whose answer somebody will ask for, and answers that came before that.
        private var expected: Set<String> = [], answers: [String: String] = [:]
        private var early: Bool?
        private var closed = false

        func expectReady(tag: String) { swallow = true; awaited = tag; early = nil; expected.insert(tag) }
        func waitReady() async -> Bool {
            if let early { return early }
            if closed { return false }
            return await withCheckedContinuation { ready = $0 }
        }
        /// Whether the line belongs to us and must not reach the client.
        func plus() -> Bool {
            guard swallow else { return false }
            swallow = false
            if let r = ready { ready = nil; r.resume(returning: true) } else { early = true }
            return true
        }
        func result(tag: String) async -> String? {
            if let answer = answers.removeValue(forKey: tag) { return answer }
            if closed { return nil }
            return await withCheckedContinuation { tags[tag] = $0 }
        }
        func tagged(_ tag: String, _ line: String) {
            // An answer instead of `+`: the server refused the command before the literal. Answers to earlier commands may still come before it.
            let isAsked = expected.remove(tag) != nil
            if swallow, tag == awaited { swallow = false; if let r = ready { ready = nil; r.resume(returning: false) } else { early = false }; return }
            if let c = tags.removeValue(forKey: tag) { c.resume(returning: line) } else if isAsked { answers[tag] = line }
        }
        func close() {
            closed = true
            ready?.resume(returning: false)
            ready = nil
            tags.values.forEach { $0.resume(returning: nil) }
            tags = [:]
        }
    }

    /// One answer at a time on the way to the client: one of ours must not land inside a message that the server is sending.
    private actor Turn {
        private var taken = false, waiting: [CheckedContinuation<Void, Never>] = []
        func take() async {
            if !taken { taken = true; return }
            await withCheckedContinuation { waiting.append($0) }
        }
        func give() { if waiting.isEmpty { taken = false } else { waiting.removeFirst().resume() } }
    }

    /// `{123}` or `{123+}` at the end of a line.
    static func literal(_ line: String) -> (size: Int, sync: Bool)? {
        guard line.hasSuffix("}"), let open = line.lastIndex(of: "{") else { return nil }
        var text = line[line.index(after: open)...].dropLast()
        let sync = !text.hasSuffix("+")
        if !sync { text = text.dropLast() }
        return Int(text).flatMap { $0 >= 0 ? ($0, sync) : nil }
    }

    /// The first argument, without its quotes.
    private static func argument(_ rest: String) -> String {
        guard rest.hasPrefix("\"") else { return String(rest.prefix { $0 != " " }) }
        var out = "", escaped = false
        for c in rest.dropFirst() {
            if !escaped, c == "\"" { break }
            escaped = !escaped && c == "\\"
            if !escaped { out.append(c) }
        }
        return out
    }

    private func imap(_ isGreeted: Bool) async throws {
        if !isGreeted {
            guard let greeting = try await server.readLine() else { return }
            try await client.stream.write(Self.hideExtensions(greeting))
        }
        if !encrypted, try await imapUntilTLS() == false { return }

        let waiting = Waiting(), turn = Turn()
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                try? await self.imapServerToClient(waiting, turn)
                await waiting.close()
                self.client.stream.close()
                self.server.stream.close()
                await turn.give()
            }
            group.addTask {
                // The app may end its side and still wait for the answers. TLS has no such half end.
                if (try? await self.imapClientToServer(waiting, turn)) != nil, !self.server.stream.isTLS { return await self.server.stream.finish() }
                self.client.stream.close()
                self.server.stream.close()
            }
        }
    }

    /// Plain-text commands one at a time, up to STARTTLS or a login without it; a server may refuse a login and then get STARTTLS. False when the connection ended.
    private func imapUntilTLS() async throws -> Bool {
        while let line = try await nextCommand() {
            let parts = Self.text(line).split(separator: " ", maxSplits: 2).map(String.init)
            let verb = parts.count > 1 ? parts[1].uppercased() : ""
            guard ["STARTTLS", "CAPABILITY", "NOOP", "ID", "LOGOUT", "LOGIN", "AUTHENTICATE", "NAMESPACE", "ENABLE"].contains(verb), Self.literal(Self.text(line)) == nil else {
                await client.stream.unread(line + client.takeBuffered())
                return true
            }
            if verb == "LOGIN" { account = Self.argument(parts.count > 2 ? parts[2] : "") }
            if verb == "AUTHENTICATE" { account = parts.count > 2 ? parts[2].split(separator: " ").dropFirst().first.flatMap { Self.saslUser(String($0)) } : nil }
            try await server.stream.write(line)
            while true {
                guard let reply = try await server.readLine() else { return false }
                let done = Self.text(reply).hasPrefix((parts.first ?? "") + " "), ok = done && Self.text(reply).split(separator: " ").dropFirst().first?.uppercased() == "OK"
                if verb == "AUTHENTICATE", !done, reply.first == 0x2B {
                    try await client.stream.write(reply)
                    guard let answer = try await nextCommand() else { return false }
                    if account == nil { account = Self.saslUser(Self.text(answer)) }
                    try await server.stream.write(answer)
                    continue
                }
                if ok, verb == "STARTTLS" {
                    try await startTLS(reply)
                    return true
                }
                try await client.stream.write(Self.hideExtensions(reply))
                if ok, verb == "LOGIN" || verb == "AUTHENTICATE" { return true }
                if done { break }
            }
        }
        return false
    }

    /// Compression would make the rest of the session unreadable; several messages in one APPEND would pass by the rules.
    private static func hideExtensions(_ line: Data) -> Data {
        var line = line
        // Not a subject that speaks of it.
        guard line.starts(with: Data("* CAPABILITY ".utf8)) || line.range(of: Data("[CAPABILITY ".utf8)) != nil else { return line }
        if let r = line.range(of: Data(" COMPRESS=DEFLATE".utf8)) { line.removeSubrange(r) }
        if let r = line.range(of: Data(" MULTIAPPEND".utf8)) { line.removeSubrange(r) }
        return line
    }

    private func imapClientToServer(_ waiting: Waiting, _ turn: Turn) async throws {
        func say(_ text: String) async throws {
            await turn.take()
            let result: Result<Void, Error>
            do { result = .success(try await client.stream.write(text)) } catch { result = .failure(error) }
            await turn.give()
            try result.get()
        }
        while let line = try await client.readLine() {
            var line = line, text = Self.text(line)
            let parts = text.split(separator: " ", maxSplits: 2).map(String.init)
            let tag = parts.first ?? "", verb = parts.count > 1 ? parts[1].uppercased() : ""
            var rest = parts.count > 2 ? parts[2] : ""
            if verb == "APPEND", rest.hasPrefix("{"), let name = Self.literal(rest), name.size <= 4096 {
                // The mailbox's name comes as a literal of its own, before that of the message: from here on it stands in quotes.
                if name.sync { try await say("+ Ready\r\n") }
                let quoted = String(decoding: try await client.readExactly(name.size), as: UTF8.self)
                    .replacingOccurrences(of: "\\", with: "\\\\", options: .literal).replacingOccurrences(of: "\"", with: "\\\"", options: .literal)
                rest = "\"\(quoted)\"" + Self.text(try await client.readLine() ?? Data())
                text = "\(tag) \(parts[1]) \(rest)"
                line = Data((text + "\r\n").utf8)
            }
            if verb == "LOGIN" { account = Self.argument(rest) }
            if verb == "AUTHENTICATE" { account = rest.split(separator: " ").dropFirst().first.flatMap { Self.saslUser(String($0)) } }
            if account == nil, parts.count == 1, text.count > 8 { account = Self.saslUser(text) }

            guard verb == "APPEND", let literal = Self.literal(text), literal.size <= bodyLimit else {
                try await server.stream.write(line)
                // Another command's literal (LOGIN, SEARCH): passes as is, once the server allows it.
                if let l = Self.literal(text) {
                    var left = l.size
                    if verb == "LOGIN", rest.hasPrefix("{"), left <= 4096 {
                        let name = try await client.readExactly(left)
                        account = String(decoding: name, as: UTF8.self)
                        try await server.stream.write(name)
                        left = 0
                    }
                    let isMessage = verb == "APPEND" && l.size > bodyLimit
                    defer { if isMessage { passed("APPEND", target: "/" + Self.argument(rest), .request, size: l.size) } }
                    while left > 0 {
                        guard let d = try await client.readSome(max: left) else { return }
                        left -= d.count
                        try await server.stream.write(d)
                    }
                }
                continue
            }
            // The server hears of the message only when it may be stored.
            if literal.sync { try await say("+ Ready\r\n") }
            let message = try await client.readExactly(literal.size)
            let end = try await client.readLine() ?? Data("\r\n".utf8)
            let held = await hold(message, method: "APPEND", target: "/" + Self.argument(rest))
            if let refusal = held.refusal {
                let answer = "NO [ALERT] \(Self.oneLine(refusal))"
                record(held, status: nil, text: answer)
                try await say("\(tag) \(answer)\r\n")
                continue
            }
            let head = line[..<line.lastIndex(of: 0x7B)!]
            await waiting.expectReady(tag: tag)
            do { try await server.stream.write(head + Data("{\(held.message.count)}\r\n".utf8)) } catch {
                record(held, status: nil, text: nil, error: error)
                throw error
            }
            if await waiting.waitReady() {
                do { try await server.stream.write(held.message + end) } catch {
                    record(held, status: nil, text: nil, error: error)
                    throw error
                }
                Task { self.record(held, status: nil, text: await waiting.result(tag: tag) ?? "no answer") }
            } else {
                record(held, status: nil, text: "refused by the server")
            }
        }
    }

    private func imapServerToClient(_ waiting: Waiting, _ turn: Turn) async throws {
        /// Inside an answer of several pieces, each behind a literal; and the number of the message it is about.
        var goesOn = false, number: String?
        // The answer to a search of a large mailbox is one line of several megabytes.
        while let line = try await server.readLine(limit: max(1 << 20, bodyLimit)) {
            let text = Self.text(line)
            if !goesOn, text.hasPrefix("+"), await waiting.plus() { continue }
            guard let literal = Self.literal(text) else {
                if !goesOn, !text.hasPrefix("*"), !text.hasPrefix("+"), let tag = text.split(separator: " ").first {
                    await waiting.tagged(String(tag), String(text.dropFirst(tag.count + 1)))
                }
                if !goesOn { await turn.take() }
                try await client.stream.write(goesOn ? line : Self.hideExtensions(line))
                (goesOn, number) = (false, nil)
                await turn.give()
                continue
            }
            let head = line[..<line.lastIndex(of: 0x7B)!], before = String(decoding: head.last == 0x7E ? head.dropLast() : head, as: UTF8.self).uppercased()
            if !goesOn, before.contains(" FETCH ") { number = text.split(separator: " ").dropFirst().first.map(String.init) }
            // `BODY[]` and `RFC822` are whole messages; parts and headers alone pass by.
            let isWhole = number != nil && literal.size > 0 && ["BODY[] ", "RFC822 ", "BINARY[] "].contains { before.hasSuffix($0) }
            if isWhole, literal.size <= bodyLimit {
                let out = await received(try await server.readExactly(literal.size), method: "FETCH", target: "/" + (number ?? ""))
                if !goesOn { await turn.take(); goesOn = true }
                try await client.stream.write(head + Data("{\(out.count)}\r\n".utf8) + out)
            } else {
                if !goesOn { await turn.take(); goesOn = true }
                defer { if isWhole { passed("FETCH", target: "/" + (number ?? ""), .response, size: literal.size) } }
                try await client.stream.write(line)
                var left = literal.size
                while left > 0 {
                    guard let d = try await server.readSome(max: left) else { return }
                    left -= d.count
                    try await client.stream.write(d)
                }
            }
        }
    }
}
