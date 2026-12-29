import AppKit
import Foundation
import InspectorCore
import InspectorEngine
import UniformTypeIdentifiers

/// What the menus of the traffic list and the pages do.
extension AppModel {
    func editable(_ e: Exchange, body: Data) -> EditableRequest {
        EditableRequest(method: e.method, scheme: e.scheme, host: e.host, port: e.port, target: e.target, headers: e.request.headers, body: body)
    }
    func replay(_ e: Exchange, body: Data) {
        let r = editable(e, body: body)
        Task { await engine?.send(r) }
        page = .traffic
    }

    /// `include`: the app is to be captured. Works out what that means for the current mode.
    func addApp(_ s: TrafficSource, include: Bool, onlyProcess: Bool = false, keepMode: Bool = false) {
        guard s.device == nil, s.path != nil || s.bundleID != nil else { return }
        let app = s.path.flatMap(ProcessLookup.outermostApp)
        let rule = onlyProcess ? AppRule(name: s.name, pid: s.pid) : AppRule(name: s.name, bundleID: s.bundleID, path: app ?? (s.bundleID == nil ? s.path : nil))
        var scope = profile.scope
        let listed = scope.apps.firstIndex { $0.matches(s) }
        switch (scope.mode, include) {
        case (.all, true): break
        case (.all, false): scope.mode = .allExcept; scope.apps = [rule]
        case (.allExcept, false):
            // All of it, also when only some of its hosts or ports were left out.
            if let listed { scope.apps[listed].enabled = true; scope.apps[listed].hosts = []; scope.apps[listed].ports = [] } else { scope.apps.append(rule) }
        case (.selected, true):
            // The same the other way round.
            if let listed { scope.apps[listed].enabled = true; scope.apps[listed].hosts = []; scope.apps[listed].ports = [] } else { scope.apps.append(rule) }
        case (.selected, false), (.allExcept, true):
            if keepMode { scope.apps.append(rule) } else { scope.apps.removeAll { $0.matches(s) } }
        }
        profile.scope = scope
    }

    func relaunch(_ bundleID: String) { Task { do { try await relaunchApp(bundleID) } catch { notice = error.localizedDescription } } }

    func relaunchApp(_ bundleID: String) async throws {
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        guard let url = running.first?.bundleURL else { throw ControlError("No app with the bundle ID \(bundleID) is running.") }
        guard !running.contains(.current) else { throw ControlError("Traffic Inspector does not restart itself.") }
        running.forEach { $0.terminate() }
        // An app may ask about unsaved work: it is given time and never forced.
        for _ in 0..<100 where running.contains(where: { !$0.isTerminated }) { try? await Task.sleep(for: .milliseconds(200)) }
        guard running.allSatisfy(\.isTerminated) else { throw ControlError("\(url.deletingPathExtension().lastPathComponent) did not quit; restart it yourself.") }
        _ = try await NSWorkspace.shared.openApplication(at: url, configuration: .init())
    }

    enum RuleKind { case answer, request, response, block }

    private func like(_ e: Exchange) -> FilterNode {
        // Nothing contains an empty text.
        if let mail = e.mail { return .all([.condition(FilterCondition(.host, .equals, e.host)), .condition(FilterCondition(.mailSubject, mail.subject.isEmpty ? .equals : .contains, mail.subject))]) }
        return .all([.condition(FilterCondition(.host, .equals, e.host)), .condition(FilterCondition(.path, .equals, e.path)), .condition(FilterCondition(.method, .equals, e.method))])
    }

    func makeRule(_ kind: RuleKind, from e: Exchange, store: SessionStore) {
        let place = e.mail?.subject ?? e.path
        var r: Rule
        switch kind {
        case .answer:
            let body = store.body(e, .response), status = e.status ?? 200
            let type = e.response.contentType ?? "application/octet-stream"
            if let text = TextDecoding.string(body, contentType: type) ?? (body.isEmpty ? "" : nil) {
                // The rule sends UTF-8, whatever the server used.
                let sent = type.range(of: "charset", options: .caseInsensitive) == nil ? type : (type.split(separator: ";").first.map(String.init) ?? type) + "; charset=utf-8"
                r = Rule(name: "Answer \(place)", filter: like(e), actions: [.respond(status: status, contentType: sent, body: text)])
            } else {
                // Not text: the answer goes to a file that the rule reads.
                let folder = InspectorPaths.root.appendingPathComponent("Answers")
                // The rule takes the type from the name where the bytes do not tell it.
                let plain = type.split(separator: ";").first.map(String.init) ?? type
                let file = folder.appendingPathComponent(UUID().uuidString + "." + (UTType(mimeType: plain)?.preferredFilenameExtension ?? "bin"))
                do {
                    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                    try body.write(to: file)
                } catch { alert = error.localizedDescription; return }
                r = Rule(name: "Answer \(place)", filter: like(e), actions: [.respondWithFile(path: file.path, status: status)])
            }
        case .request: r = Rule(name: "Change \(place)", filter: like(e), actions: [.setHeader(name: "", value: "")])
        case .response: r = Rule(name: "Change answer of \(place)", side: .response, filter: like(e), actions: [.setStatus(e.status ?? 200)])
        case .block: r = Rule(name: "Block \(place)", filter: like(e), actions: [.block(.reset)])
        }
        profile.rules.insert(r, at: 0)
        focus = r.id
        page = .rules
    }

    /// A rule that puts `value`, a JSON text, at `path` of every message like this one.
    func makeRule(setting path: String, to value: String, in side: Side, from e: Exchange) {
        let r = Rule(name: "Set \(path) in \(e.path)", side: side, filter: like(e), actions: [.setJSON(path: path, value: value)])
        profile.rules.insert(r, at: 0)
        focus = r.id
        page = .rules
    }

    func makeBreakpoint(from e: Exchange) {
        let b = Breakpoint(name: "Stop at \(e.mail?.subject ?? e.path)", filter: like(e))
        profile.breakpoints.append(b)
        focus = b.id
        page = .breakpoints
    }

    /// One real request through the proxy, checked the way an app checks it.
    func selfTest() async -> (Bool, String) {
        do {
            return try await withEngineRunning { engine in
                let c = URLSessionConfiguration.ephemeral
                c.timeoutIntervalForRequest = 20
                c.connectionProxyDictionary = ["HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": engine.port]
                let judge = IssuerCheck()
                let session = URLSession(configuration: c, delegate: judge, delegateQueue: nil)
                defer { session.finishTasksAndInvalidate() }
                let (_, answer) = try await session.data(from: URL(string: "https://example.com/")!)
                let status = (answer as? HTTPURLResponse)?.statusCode ?? 0
                guard judge.issuer == engine.authority.info.name else {
                    return (false, "The request passed, but untouched (status \(status)): this app itself is not among the captured ones. That is right when only chosen apps are captured; use one of them to see traffic.")
                }
                return (true, "Read and answered with status \(status).")
            }
        } catch {
            return (false, isTrusted || error is ControlError ? "Failed: \(error.localizedDescription)" : "Failed, because the certificate is not trusted yet (step 2).")
        }
    }

    private final class IssuerCheck: NSObject, URLSessionDelegate, Sendable {
        private let found = Guarded<String?>(nil)
        var issuer: String? { found.value }
        func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
            if let trust = challenge.protectionSpace.serverTrust {
                _ = SecTrustEvaluateWithError(trust, nil)
                found.value = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.last.flatMap { SecCertificateCopySubjectSummary($0) as String? }
            }
            return (.performDefaultHandling, nil)
        }
    }
}
