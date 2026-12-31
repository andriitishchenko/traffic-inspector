import Foundation
import InspectorCore
import NIOCore

/// Everything a connection needs from the engine.
struct Services: Sendable {
    let authority: Authority
    let upstream: Upstream
    let chain: InterceptorChain
    let recorder: Recorder
    let pinning: PinningTracker
    let settings: @Sendable () -> Profile
}

/// One connection to a server, whichever way it came in: decides whether to look inside, finds out the protocol and runs its relay.
struct ConnectionHandler: Sendable {
    let services: Services

    /// `client` is positioned at the first byte meant for the server. `nameIsGuess`: the last name looked up for this address, which others may
    /// share. `isFixed`: the server is the user's choice, whatever the client asks for. Returns when the connection is over.
    func handle(_ client: ByteStream, source: TrafficSource, host: String, port: Int, address: String? = nil, losesPackets: Bool = false,
                nameIsGuess: Bool = false, isFixed: Bool = false, through: (@Sendable () async throws -> ByteStream)? = nil) async {
        defer { client.close() }
        let byName = isFixed || !nameIsGuess && host.contains(where: \.isLetter) && !host.contains(":")
        var context = ConnectionContext(source: source, losesPackets: losesPackets, byName: byName, isFixed: isFixed, address: address, through: through)
        do {
            // Decided for the process alone: nothing is read, so nothing can break.
            let first = services.settings().scope.decide(source: source, host: host, port: port)
            if case .tunnel(let reason) = first, byName || !Self.dependsOnHost(reason) {
                return try await tunnel(client, context, host, port, address, early: Data(), record: false, reason: reason)
            }
            if let mail = MailSession.Kind.of(port: port), mail.plain {
                if case .tunnel(let reason) = first, nameIsGuess { return try await tunnel(client, context, host, port, address, early: Data(), record: false, reason: reason) }
                return try await self.mail(client, context, mail.kind, host, port, address, tls: nil)
            }

            // A file of FTP is passed as it is, whatever it looks like, and nobody waits to see who speaks first.
            if FTPTransfers.shared.expects(host, address: address, port) {
                if case .tunnel(let reason) = first, nameIsGuess { return try await tunnel(client, context, host, port, address, early: Data(), record: false, reason: reason) }
                return try await converse(client, context, host, port, address, early: Data(), isFile: true)
            }

            // Mail ports aside, the client mostly speaks first; when it does not, the server's first words tell more.
            var hello: Data
            do { hello = try await client.read(timeout: port == 443 ? .seconds(20) : .milliseconds(1500)) ?? Data() } catch is StreamBridge.TimedOut {
                if case .tunnel(let reason) = first, nameIsGuess { return try await tunnel(client, context, host, port, address, early: Data(), record: false, reason: reason) }
                return try await converse(client, context, host, port, address, early: Data())
            }
            guard !hello.isEmpty else { return }
            hello = await Self.recognizable(hello, from: client)
            guard ClientHello.looksLikeTLS(hello) else {
                // The request says which host is meant. In other protocols nothing does, and the last name looked up has to do.
                let isHTTP = Self.looksLikeHTTP(hello)
                if isHTTP, !byName { hello = await Self.head(hello, from: client) }
                let named = isHTTP ? Self.hostHeader(hello) : nil
                if !byName, isHTTP || nameIsGuess, case .tunnel(let reason) = services.settings().scope.decide(source: source, host: named ?? host, port: port) {
                    // To where the app connected: the name it sends only decides whether we look.
                    return try await tunnel(client, context, host, port, address, early: hello, record: false, reason: reason)
                }
                if isHTTP {
                    await client.unread(hello)
                    return try await http(client, context, scheme: "http", host: nameIsGuess ? named ?? host : host, port: port, address: address, seed: nil, http2: false)
                }
                return try await converse(client, context, host, port, address, early: hello)
            }
            while ClientHello.handshakeBytes(hello) == nil, hello.count < 128 * 1024 {
                guard let more = try await client.read(timeout: .seconds(20)) else { return }
                hello.append(more)
            }
            let parsed = ClientHello(hello)
            let name = isFixed ? host : parsed?.serverName ?? host
            if address == nil, !isFixed, name != host.lowercased() { context.asked = (name, host) }
            context.takesOldTLS = parsed?.takesOldTLS ?? false
            let settings = services.settings()
            if case .tunnel(let reason) = settings.scope.decide(source: source, host: name, port: port) {
                return try await tunnel(client, context, name, port, address, early: hello, record: false, reason: reason)
            }
            if services.pinning.isBypassed(app: source.name, client: parsed?.fingerprint ?? "", host: name) {
                return try await tunnel(client, context, name, port, address, early: hello, record: true, reason: "the app refuses our certificate for this host")
            }
            if let mail = MailSession.Kind.of(port: port) {
                return try await self.mail(client, context, mail.kind, name, port, address, tls: hello)
            }
            try await inspectTLS(client, context, hello: hello, offered: parsed?.protocols ?? [], host: name, port: port, address: address, settings: settings)
        } catch {
            var e = Exchange(flowID: context.flowID, source: source, proto: .tunnel, interception: .failed, scheme: "tcp", host: host, port: port,
                             method: "CONNECT", target: "")
            e.error = readable(error)
            services.recorder.finish(e)
        }
    }

    private static func dependsOnHost(_ reason: String) -> Bool { reason.hasPrefix("host") }

    private static let methods = ["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT",
                                  "PROPFIND", "PROPPATCH", "REPORT", "MKCOL", "MKCALENDAR", "COPY", "MOVE", "LOCK", "UNLOCK", "ACL", "SEARCH"]

    /// Some clients send even the first word in pieces. Too few bytes to tell what is spoken are not enough to decide.
    private static func recognizable(_ first: Data, from client: ByteStream) async -> Data {
        var d = first
        while d.elementsEqual([0x16]) || d.elementsEqual([0x16, 3]) || methods.contains(where: { $0.utf8.count > d.count && $0.utf8.starts(with: d) }),
              let more = try? await client.read(timeout: .milliseconds(500)) { d.append(more) }
        return d
    }

    /// Up to the end of the request's head, which names the host, when it comes soon.
    private static func head(_ first: Data, from client: ByteStream) async -> Data {
        var d = first
        while d.count < 64 * 1024, d.range(of: Data("\r\n\r\n".utf8)) == nil, d.range(of: Data("\n\n".utf8)) == nil,
              let more = try? await client.read(timeout: .milliseconds(500)) { d.append(more) }
        return d
    }

    static func looksLikeHTTP(_ d: Data) -> Bool {
        let word = d.prefix(12).prefix { $0 != 0x20 }
        return methods.contains(String(decoding: word, as: UTF8.self))
    }

    /// The name in the Host header, without its port; nil when it is not in these first bytes.
    private static func hostHeader(_ d: Data) -> String? {
        let head = String(decoding: d, as: UTF8.self)
        // By line, not by "\n": to a String "\r\n" is one character, in which "\n" is never found.
        guard let r = head.range(of: #"(?im)^host:[ \t]*[^\s:/]+"#, options: .regularExpression) else { return nil }
        let name = head[r].drop { $0 != ":" }.dropFirst().trimmingCharacters(in: .whitespaces)
        return name.contains(where: \.isLetter) ? name.lowercased() : nil
    }

    // MARK: Server side

    /// The bad network that applies to a connection, if any.
    func conditions(source: TrafficSource, host: String, port: Int) -> NetworkConditions? {
        let c = services.settings().conditions
        guard services.chain.enabled, c.enabled else { return nil }
        let e = Exchange(flowID: UUID(), source: source, proto: .tunnel, interception: .tunneled, scheme: "tcp", host: host, port: port, method: "", target: "")
        return FilterEvaluator.matches(c.scope, FilterSubject(e)) ? c : nil
    }

    /// `chosen`: a rule or the user's edit leads there, not the client. By name, and when that does not resolve, at the address the app had.
    private func dial(_ context: ConnectionContext, _ host: String, _ port: Int, _ address: String?, chosen: Bool = false) async throws -> ByteStream {
        if !chosen, let through = context.through { return try await through() }
        var conditions = conditions(source: context.source, host: host, port: port)
        let mayUseMac = context.source.device == nil || context.isFixed
        if context.losesPackets { conditions?.lossPercent = 0 }
        var failure: Error?
        if !chosen, let asked = context.asked, asked.name == host {
            do { return try await services.upstream.connect(host: asked.host, port: port, conditions: conditions, reachesThisMac: mayUseMac) } catch { failure = error }
        }
        do { return try await services.upstream.connect(host: host, port: port, conditions: conditions, reachesThisMac: mayUseMac || chosen) } catch {
            guard let address, address != host, conditions.map({ !$0.dnsFailure && !$0.offline }) ?? true else { throw failure ?? error }
            return try await services.upstream.connect(host: address, port: port, conditions: conditions, reachesThisMac: mayUseMac)
        }
    }

    private func isInsecure(_ host: String) -> Bool {
        services.settings().tls.insecureUpstreamHosts.contains { HostPattern.matches(host, $0) }
    }

    // MARK: TLS

    private func inspectTLS(_ client: ByteStream, _ context: ConnectionContext, hello: Data, offered: [String], host: String, port: Int, address: String?,
                            settings: Profile) async throws {
        // Both sides speak one protocol: what the client offers and we read is offered on, and the server chooses.
        let readable = settings.tls.http2 ? ["h2", "http/1.1"] : ["http/1.1"]
        let web = offered.filter(readable.contains)
        // Names of other protocols (MQTT, XMPP, …) go on as they are: their servers may insist on them.
        let protocols = web.isEmpty && !offered.contains("h2") ? offered : web
        let server = try await dial(context, host, port, address)
        var kept = false
        defer { if !kept { server.close() } }
        let negotiated = try await services.upstream.startTLS(server, host: host, protocols: protocols, insecure: isInsecure(host), old: context.takesOldTLS)
        guard try await answer(client, context, hello: hello, host: host, port: port, protocols: negotiated.map { [$0] } ?? [], settings: settings) else { return }
        var context = context
        context.clientTLS = client.tlsDescription

        if negotiated.map({ !readable.contains($0) }) ?? true {
            // No HTTP agreed on: look at what is really spoken.
            let first: Data?
            do { first = try await client.read(timeout: .seconds(2)) } catch is StreamBridge.TimedOut { first = Data() }
            guard var first else { return }
            if !first.isEmpty { first = await Self.recognizable(first, from: client) }
            await client.unread(first)
            if !Self.looksLikeHTTP(first) {
                return try await converse(client, server, context, host, port, secure: true, early: Data())
            }
        }
        kept = true
        try await http(client, context, scheme: "https", host: host, port: port, address: address, seed: (server, negotiated), http2: negotiated == "h2")
    }

    /// Our certificate to the app. False when the app would not have it, which is recorded.
    /// `clientFirst`: the client is expected to speak next. Many apps check the certificate only after the handshake and then hang up
    /// without a word, so the first bytes are the proof that it was accepted.
    private func answer(_ client: ByteStream, _ context: ConnectionContext, hello: Data, host: String, port: Int, protocols: [String], settings: Profile,
                        clientFirst: Bool = true) async throws -> Bool {
        let test = settings.tls.certificateTest, app = context.source.name, program = ClientHello(hello)?.fingerprint ?? ""
        let named = ClientHello(hello)?.serverName, shown = context.isFixed ? named ?? host : host
        // A client that names no server called the port by its address, and looks for that.
        let address = context.isFixed && named == nil ? client.channel.localAddress?.ipAddress : nil
        let tls = try services.authority.serverContext(host: shown, address: address, protocols: protocols, test: test)
        let began = services.pinning.time
        var alert: String?, ready: ContinuousClock.Instant?
        do {
            _ = try await client.startTLSServer(tls, clientHello: hello)
            ready = .now
            guard clientFirst else {
                if test == .none { services.pinning.record(app: app, client: program, host: host, .accepted) }
                return true
            }
            // Where only the client can speak first there is time for a slow check. Elsewhere the server may have to start.
            let patient = test != .none || port == 443 || !protocols.isEmpty
            do {
                if let first = try await client.read(timeout: patient ? .seconds(10) : .milliseconds(1500)) {
                    await client.unread(first)
                    if test == .none { services.pinning.record(app: app, client: program, host: host, .accepted) } else { reportAccepted(context, host, port, test) }
                    return true
                }
            } catch is StreamBridge.TimedOut { return true }
        } catch { alert = NIOSSLErrorText.alert(in: error) }

        var e = Exchange(flowID: context.flowID, source: context.source, proto: .tunnel, interception: .refusedByApp, scheme: "tls", host: host, port: port,
                         method: "CONNECT", target: "")
        if test != .none {
            e.note = "Correct: the app refused a bad certificate (\(test.label.lowercased()))"
        } else if alert == nil, let ready, ready.duration(to: .now) > .seconds(2) {
            // Whoever refuses a certificate does so at once: this one was opened ahead of need.
            e.interception = .decrypted
            e.note = "The app closed the connection without using it"
        } else {
            services.pinning.record(app: app, client: program, host: host, began: began, .refused(alert ?? "closed"))
            // Hanging up without an alert may be anything: only when it keeps happening.
            if settings.tls.bypassAfterRefusal, alert != nil || services.pinning.keepsRefusing(app: app, client: program, host: host) {
                services.pinning.bypass(app: app, client: program, host: host, isDevice: context.source.device != nil)
            }
            e.error = "The app refused our certificate" + (alert.map { " (\($0.replacingOccurrences(of: "_", with: " ")))" } ?? " (it closed the connection)")
        }
        services.recorder.finish(e)
        return false
    }

    private func reportAccepted(_ context: ConnectionContext, _ host: String, _ port: Int, _ test: CertificateTest) {
        var e = Exchange(flowID: context.flowID, source: context.source, proto: .tunnel, interception: .decrypted, scheme: "tls", host: host, port: port,
                         method: "CONNECT", target: "")
        e.note = "VULNERABLE: the app accepted a bad certificate (\(test.label.lowercased()))"
        e.findings = ["Accepts bad certificates"]
        services.recorder.finish(e)
    }

    // MARK: Protocols

    private func http(_ client: ByteStream, _ context: ConnectionContext, scheme: String, host: String, port: Int, address: String?,
                      seed: (ByteStream, String?)?, http2: Bool) async throws {
        let pool = pool(context, host: host, address: address)
        defer { pool.close() }
        if let seed { try await pool.seed(seed.0, negotiated: seed.1, scheme: scheme, host: host, port: port) }
        let relay = relay(context, pool)
        if http2 { return try await HTTP2ClientSession(stream: client, scheme: scheme, host: host, port: port).run(relay: relay) }
        try await http1(HTTP1ClientSession(stream: client, scheme: scheme, host: host, port: port, isFixed: context.isFixed), relay)
    }

    private func http1(_ session: HTTP1ClientSession, _ relay: HTTPExchangeRelay) async throws {
        try await session.run(relay: relay) { client, server, exchange, recorder, chain in
            if exchange.method == "CONNECT" {
                recorder.finish(exchange)
                return await tunnel(client, server, exchange, relay)
            }
            await WebSocketRelay.run(client: client, server: server, exchange: exchange, recorder: recorder, chain: chain)
        }
    }

    /// Inside a tunnel through the app's own proxy goes a connection like any other. Whatever has to be opened again goes through that proxy too.
    private func tunnel(_ client: ByteStream, _ server: HTTP1Server, _ e: Exchange, _ relay: HTTPExchangeRelay) async {
        guard let (host, port) = ProxyIngress.hostPort(e.target) else { return server.cancel() }
        await server.stream.unread(server.reader.takeBuffered())
        let first = Guarded<ByteStream?>(server.stream)
        defer { first.value?.close() }
        await handle(client, source: relay.context.source, host: host, port: port, losesPackets: relay.context.losesPackets, through: {
            if let open = first.withLock({ f in defer { f = nil }; return f }) { return open }
            let next = try await relay.pool.acquire(scheme: e.scheme, host: e.host, port: e.port, fresh: true, upgrades: true)
            guard let next = next as? HTTP1Server else { throw EngineError("the app's proxy did not open the tunnel") }
            do {
                try await next.send(RequestHead(method: e.method, target: e.target, headers: e.request.headers), scheme: e.scheme, authority: e.target, length: nil, hasBody: false)
                guard HTTP1.opensTunnel(e.method, try await next.response { _ in }.0.status) else { throw EngineError("the app's proxy did not open the tunnel") }
            } catch { next.cancel(); throw error }
            await next.stream.unread(next.reader.takeBuffered())
            return next.stream
        })
    }

    private func pool(_ context: ConnectionContext, host: String?, address: String?) -> ServerPool {
        @Sendable func open(_ scheme: String, _ target: String, _ port: Int, _ chosen: Bool, _ http2: Bool) async throws -> (ByteStream, String?) {
            let stream = try await dial(context, target, port, target == host ? address : nil, chosen: chosen)
            guard scheme == "https" else { return (stream, nil) }
            do {
                return (stream, try await services.upstream.startTLS(stream, host: target, protocols: http2 ? ["h2", "http/1.1"] : ["http/1.1"], insecure: isInsecure(target), old: context.takesOldTLS))
            } catch { stream.close(); throw error }
        }
        return ServerPool(forUpgrade: { try await open($0, $1, $2, $3, false) }) { try await open($0, $1, $2, $3, services.settings().tls.http2) }
    }

    private func relay(_ context: ConnectionContext, _ pool: ServerPool) -> HTTPExchangeRelay {
        HTTPExchangeRelay(context: context, pool: pool, chain: services.chain, recorder: services.recorder,
                          bodyLimit: services.settings().storage.maxBody)
    }

    /// A request to a proxy with an absolute URL (`GET http://…`), and the ones after it on the same connection.
    func handleProxyRequests(_ client: ByteStream, source: TrafficSource, setup: ((String) -> Data)? = nil) async {
        defer { client.close() }
        let context = ConnectionContext(source: source), pool = pool(context, host: "", address: nil)
        defer { pool.close() }
        try? await http1(HTTP1ClientSession(stream: client, scheme: "http", host: "", port: 80, isProxy: true, tunnel: { host, port in
            // What the requests before it used is of no use any more.
            pool.close()
            try await client.write("HTTP/1.1 200 Connection established\r\n\r\n")
            await handle(client, source: source, host: host, port: port)
        }, isCaptured: { host, port in
            services.settings().scope.decide(source: source, host: host, port: port) == .inspect
        }, setup: setup), relay(context, pool))
    }

    /// A request made in the app: replayed or composed.
    func send(_ r: EditableRequest, flowID: UUID) async {
        let context = ConnectionContext(flowID: flowID, source: TrafficSource(name: "Traffic Inspector"))
        let pool = pool(context, host: nil, address: nil)
        defer { pool.close() }
        var headers = r.headers
        if headers.first("Host") == nil { headers.insert(Header("Host", EditableRequest.authority(scheme: r.scheme, host: r.host, port: r.port)), at: 0) }
        // The body is given decoded, unless nobody here can decode it (zstd).
        if ContentCoding.canDecode(headers.first("Content-Encoding")) { headers.remove("Content-Encoding") }
        let result = try? await relay(context, pool).run(RequestHead(method: r.method, target: r.target, headers: headers), scheme: r.scheme, host: r.host, port: r.port,
                                                body: DataBody(r.body), length: r.body.count, hasBody: !r.body.isEmpty, proto: .http1, responder: CollectingResponder())
        // A WebSocket: there is nobody here to talk on it, and left open it would never be recorded.
        if case .upgraded(let server, var e)? = result {
            server.cancel()
            e.note = [e.note, "The server agreed to open the connection, which was then closed: no messages were sent"].compactMap { $0 }.joined(separator: "; ")
            services.recorder.finish(e)
        }
    }

    private func mail(_ client: ByteStream, _ context: ConnectionContext, _ kind: MailSession.Kind, _ host: String, _ port: Int, _ address: String?, tls hello: Data?) async throws {
        let settings = services.settings()
        var hello = hello, host = host
        // Seen before to refuse us, on the TLS port: the caller checks. With STARTTLS the name is known now.
        if hello == nil, services.pinning.isBypassed(app: context.source.name, client: "", host: host) {
            return try await tunnel(client, context, host, port, address, early: Data(), record: true, reason: "the app refuses our certificate for this host")
        }
        let server = try await dial(context, host, port, address)
        defer { server.close() }
        // A server that wants TLS from the start on this port waits for the client: then the client must be heard before a greeting comes.
        while hello == nil {
            do {
                if let greeting = try await server.read(timeout: .seconds(1)) { await server.unread(greeting) }
                break
            } catch is StreamBridge.TimedOut {}
            do {
                guard var first = try await client.read(timeout: .milliseconds(20)) else { return }
                guard ClientHello.looksLikeTLS(first) else { await client.unread(first); break }
                while ClientHello.handshakeBytes(first) == nil, first.count < 128 * 1024 {
                    guard let more = try await client.read(timeout: .seconds(20)) else { return }
                    first.append(more)
                }
                let parsed = ClientHello(first)
                if !context.isFixed { host = parsed?.serverName ?? host }
                var reason: String?, isPinned = false
                if case .tunnel(let why) = settings.scope.decide(source: context.source, host: host, port: port) { reason = why }
                else if services.pinning.isBypassed(app: context.source.name, client: parsed?.fingerprint ?? "", host: host) { (reason, isPinned) = ("the app refuses our certificate for this host", true) }
                if let reason { return try await tunnel(client, context, host, port, address, early: first, record: isPinned, reason: reason) }
                hello = first
            } catch is StreamBridge.TimedOut {}
        }
        if let hello {
            _ = try await services.upstream.startTLS(server, host: host, protocols: [], insecure: isInsecure(host), old: context.takesOldTLS)
            guard try await answer(client, context, hello: hello, host: host, port: port, protocols: [], settings: settings, clientFirst: false) else { return }
        }
        let result: Result<Void, Error>
        do { result = .success(try await self.mail(client, server, context, kind, host, port, encrypted: hello != nil)) } catch { result = .failure(error) }
        if hello != nil, settings.tls.certificateTest != .none, await client.hasReceived() { reportAccepted(context, host, port, settings.tls.certificateTest) }
        try result.get()
    }

    /// Two connected sides, before the server's greeting was read, or with the `greeting` that the client has already. The session itself is recorded too, beside its messages.
    private func mail(_ client: ByteStream, _ server: ByteStream, _ context: ConnectionContext, _ kind: MailSession.Kind, _ host: String, _ port: Int, encrypted: Bool, greeting: Data? = nil) async throws {
        let settings = services.settings()
        let session = MailSession(kind: kind, client: client, server: server, host: host, port: port, encrypted: encrypted, context: context, chain: services.chain,
                                  recorder: services.recorder, bodyLimit: settings.storage.maxBody) {
            _ = try await services.upstream.startTLS(server, host: host, protocols: [], insecure: isInsecure(host))
        } upgradeClient: {
            guard try await answer(client, context, hello: Data(), host: host, port: port, protocols: [], settings: settings) else {
                throw EngineError("the app refused our certificate")
            }
        }
        var e = session.exchange(Exchange.sessionMethod)
        services.recorder.update(e)
        let transcript = Transcript(services.recorder, of: e.id), log = MailLog(kind) { transcript.add(fromClient: $0, $1) }
        if let greeting { log.feed(fromClient: false, greeting) }
        await client.observe { log.feed(fromClient: $0, $1) }
        do { try await session.run(isGreeted: greeting != nil) } catch { e.error = readable(error) }
        let end = session.exchange(Exchange.sessionMethod)
        (e.interception, e.scheme, e.clientTLS, e.serverTLS) = (end.interception, end.scheme, end.clientTLS, end.serverTLS)
        services.recorder.finish(e)
    }

    // MARK: Bytes

    private func converse(_ client: ByteStream, _ context: ConnectionContext, _ host: String, _ port: Int, _ address: String?, early: Data, isFile: Bool = false) async throws {
        let server = try await dial(context, host, port, address)
        defer { server.close() }
        try await converse(client, server, context, host, port, secure: false, early: early, isFile: isFile)
    }

    /// Any protocol that is not HTTP or mail on its usual port: relayed as it comes and recorded message by message. When it turns to
    /// TLS after a plain beginning, as databases, chat and directory servers do, both sides are decrypted from there on.
    private func converse(_ client: ByteStream, _ server: ByteStream, _ context: ConnectionContext, _ host: String, _ port: Int, secure: Bool, early: Data, isFile: Bool = false) async throws {
        let limit = min(8 << 20, services.settings().storage.maxBody)
        let log = StreamLog(services.recorder, context, host: host, port: port, client: client, server: server, secure: secure, limit: limit)
        var early = early, findsMail = early.isEmpty && !isFile, findsTLS = !secure, findsHTTP = early.isEmpty && !isFile
        do {
            while true {
                switch await Splice(client, server, log, findsMail: findsMail, findsTLS: findsTLS, findsHTTP: findsHTTP).run(early: early) {
                case .closed: return log.finish()
                case .mail(let kind, let greeting): return try await mail(client, server, context, kind, host, port, encrypted: secure, greeting: greeting)
                case .http(let start):
                    if !context.byName, !secure {
                        let name = Self.hostHeader(start) ?? host
                        if case .tunnel(let reason) = services.settings().scope.decide(source: context.source, host: name, port: port) {
                            server.close()
                            return try await tunnel(client, context, host, port, context.address, early: start, record: false, reason: reason)
                        }
                    }
                    await client.unread(start)
                    return try await http(client, context, scheme: secure ? "https" : "http", host: host, port: port, address: context.address, seed: (server, nil), http2: false)
                case .tls(let hello):
                    (findsMail, findsTLS, findsHTTP) = (false, false, false)
                    let parsed = ClientHello(hello), name = context.isFixed ? host : parsed?.serverName ?? host, settings = services.settings()
                    var reason: String?
                    if case .tunnel(let why) = settings.scope.decide(source: context.source, host: name, port: port) { reason = why }
                    if services.pinning.isBypassed(app: context.source.name, client: parsed?.fingerprint ?? "", host: name) { reason = "the app refuses our certificate for this host" }
                    if let reason {
                        log.note("Encrypted from the TLS handshake on, not inspected: \(reason)")
                        early = hello
                        continue
                    }
                    // An empty file is sent by hanging up without a word: that is no refusal.
                    let agreed = try await services.upstream.startTLS(server, host: name, protocols: parsed?.protocols ?? [], insecure: isInsecure(name), old: parsed?.takesOldTLS ?? false)
                    guard try await answer(client, context, hello: hello, host: name, port: port, protocols: agreed.map { [$0] } ?? [], settings: settings, clientFirst: !isFile) else { return log.finish() }
                    log.decrypted(client, server)
                    early = Data()
                }
            }
        } catch {
            log.finish(error)
        }
    }

    /// Relayed untouched. `record`: the user would expect to see inside, so a line says why not.
    private func tunnel(_ client: ByteStream, _ context: ConnectionContext, _ host: String, _ port: Int, _ address: String?, early: Data, record: Bool, reason: String) async throws {
        let server: ByteStream
        // Failures of what the user did not choose to see are not shown either.
        do { server = try await dial(context, host, port, address) } catch { if record { throw error } else { return } }
        let sent = Tap(limit: 0), received = Tap(limit: 0)
        await Self.splice(client, server, early: early, sent: sent, received: received)
        guard record else { return }
        var e = Exchange(flowID: context.flowID, source: context.source, proto: .tunnel, interception: .tunneled, scheme: "tcp", host: host, port: port, method: "CONNECT", target: "")
        e.note = "Not inspected: \(reason)"
        e.request.bodySize = sent.total
        e.response.bodySize = received.total
        services.recorder.finish(e)
    }

    private static func splice(_ client: ByteStream, _ server: ByteStream, early: Data, sent: Tap, received: Tap) async {
        let last = LastWord()
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                do {
                    if !early.isEmpty { sent.add(early); try await server.write(early) }
                    while true {
                        do {
                            guard let d = try await last.read(client) else { break }
                            sent.add(d)
                            try await server.write(d)
                        } catch is StreamBridge.TimedOut {}
                    }
                    // A TLS side cannot be half-closed: nothing more can come of it.
                    if server.isTLS { server.close() } else { await server.finish() }
                } catch { server.close(); client.close() }
            }
            group.addTask {
                do {
                    while let d = try await server.read() { received.add(d); try await client.write(d) }
                    if await last.pass(server, to: client) { return }
                } catch {}
                client.close()
                server.close()
            }
        }
        client.close()
        server.close()
    }
}
