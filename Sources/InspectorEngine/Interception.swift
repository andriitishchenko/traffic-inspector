import Foundation
import InspectorCore

/// Tells when the client hangs up, for whoever holds its message.
public struct ClientLink: Sendable {
    /// Calls its argument once the client has hung up, at once if it already has. Returns what ends the watch.
    let whenGone: @Sendable (@escaping @Sendable () -> Void) -> @Sendable () -> Void
    /// A client that never leaves: the app itself.
    public static let permanent = ClientLink { _ in {} }
}

/// Something that can change traffic. A message goes through the interceptors in order; the first answer or block ends it.
/// Ask for a body only when needed: the message is then held until it has all arrived.
public protocol Interceptor: AnyObject, Sendable {
    func needsBody(_ exchange: Exchange, _ side: Side) -> Bool
    /// Whether it wants to see this side at all, body or not.
    func wants(_ exchange: Exchange, _ side: Side) -> Bool
    /// What it will make of the head, when it does not need the body. Nil when the message goes no further.
    func foresee(_ exchange: Exchange, _ side: Side) -> Exchange?
    func request(_ request: EditableRequest, _ exchange: inout Exchange, client: ClientLink) async -> RequestOutcome
    func response(_ response: EditableResponse, _ exchange: inout Exchange, request: Data, client: ClientLink) async -> ResponseOutcome
    /// The same for the messages of a WebSocket, once it is open.
    func wantsMessages(_ exchange: Exchange, _ side: Side) -> Bool
    func message(_ data: Data, _ exchange: inout Exchange, _ side: Side, client: ClientLink) async -> MessageOutcome
}

public enum MessageOutcome: Sendable {
    case forward(Data)
    /// Not passed on. The connection stays.
    case drop
    case clientLeft
}

public extension Interceptor {
    func foresee(_ exchange: Exchange, _ side: Side) -> Exchange? { exchange }
    func wantsMessages(_ exchange: Exchange, _ side: Side) -> Bool { false }
    func message(_ data: Data, _ exchange: inout Exchange, _ side: Side, client: ClientLink) async -> MessageOutcome { .forward(data) }
}

/// The interceptors as one. Off as a whole until the user switches interventions on, and after every start.
public final class InterceptorChain: Sendable {
    private let state = Guarded<(interceptors: [Interceptor], enabled: Bool)>(([], false))

    public var interceptors: [Interceptor] {
        get { state.value.interceptors }
        set { state.withLock { $0.interceptors = newValue } }
    }
    public var enabled: Bool {
        get { state.value.enabled }
        set { state.withLock { $0.enabled = newValue } }
    }
    private var active: [Interceptor] { state.withLock { $0.enabled ? $0.interceptors : [] } }

    func wants(_ e: Exchange, _ side: Side) -> Bool { active.contains { $0.wants(e, side) } }
    /// One that waits for what an earlier one makes of the message (a status set by a rule, say) gets its body too.
    func needsBody(_ e: Exchange, _ side: Side) -> Bool {
        var now = e
        for i in active where i.wants(now, side) {
            if i.needsBody(now, side) { return true }
            guard let next = i.foresee(now, side) else { return false }
            now = next
        }
        return false
    }

    func wantsMessages(_ e: Exchange, _ side: Side) -> Bool { active.contains { $0.wantsMessages(e, side) } }
    func message(_ data: Data, _ e: inout Exchange, _ side: Side, client: ClientLink) async -> MessageOutcome {
        var current = data
        for i in active where i.wantsMessages(e, side) {
            switch await i.message(current, &e, side, client: client) {
            case .forward(let next): current = next
            case let other: return other
            }
        }
        return .forward(current)
    }

    func request(_ request: EditableRequest, _ e: inout Exchange, client: ClientLink) async -> RequestOutcome {
        var current = request
        for i in active where i.wants(e.with(current), .request) {
            switch await i.request(current, &e, client: client) {
            case .forward(let next): current = next
            case let other: return other
            }
        }
        return .forward(current)
    }

    func response(_ response: EditableResponse, _ e: inout Exchange, request: Data, client: ClientLink) async -> ResponseOutcome {
        var current = response
        for i in active where i.wants(e.with(current), .response) {
            switch await i.response(current, &e, request: request, client: client) {
            case .forward(let next): current = next
            case let other: return other
            }
        }
        return .forward(current)
    }
}

private extension Exchange {
    /// The exchange as filters should see it while the message is still being decided on.
    func with(_ r: EditableRequest) -> Exchange {
        var e = self
        e.method = r.method; e.scheme = r.scheme; e.host = r.host; e.port = r.port; e.target = r.target
        e.request.headers = r.headers
        return e
    }
    func with(_ r: EditableResponse) -> Exchange {
        var e = self
        e.status = r.status
        e.response.headers = r.headers
        return e
    }
}

extension Exchange {
    /// A rule that found nothing to change must not look as if it had worked.
    mutating func record(_ rule: Rule, _ missing: [String], _ side: Side) {
        if missing.count < rule.actions.count { appliedRules.append(rule.name) }
        guard !missing.isEmpty else { return }
        let text = "Rule “\(rule.name)”: no \(missing.joined(separator: ", no ")) in the \(side.rawValue)"
        note = [note, text].compactMap { $0 }.joined(separator: "; ")
    }
}

/// Decides without the body when the filter allows it: true may turn into "no match" once the body is there.
private func mayMatch(_ filter: FilterNode, _ e: Exchange) -> Bool {
    FilterEvaluator.early(filter, e) != false
}

public final class RuleInterceptor: Interceptor {
    private let current = Guarded<[Rule]>([])
    public var rules: [Rule] {
        get { current.value }
        set { current.value = newValue }
    }
    public init() {}

    private func candidates(_ e: Exchange, _ side: Side) -> [Rule] {
        rules.filter { $0.enabled && $0.side == side && !$0.actions.isEmpty && mayMatch($0.filter, e) }
    }
    private func inOrder(_ side: Side) -> [Rule] { rules.filter { $0.enabled && $0.side == side && !$0.actions.isEmpty } }
    public func wants(_ e: Exchange, _ side: Side) -> Bool { !candidates(e, side).isEmpty }
    public func needsBody(_ e: Exchange, _ side: Side) -> Bool { walk(e, side).needsBody }
    public func foresee(_ e: Exchange, _ side: Side) -> Exchange? { walk(e, side).after }

    /// The rules one after another on the head alone, up to the first that needs the body: each sees what those before it made.
    private func walk(_ e: Exchange, _ side: Side) -> (needsBody: Bool, after: Exchange?) {
        var now = e
        for rule in inOrder(side) where mayMatch(rule.filter, now) {
            if FilterEvaluator.early(rule.filter, now) == nil || rule.actions.contains(where: { $0.needsBody(side) }) { return (true, now) }
            if rule.actions.contains(where: \.endsMessage) { return (false, nil) }
            if side == .request {
                let r = EditableRequest(method: now.method, scheme: now.scheme, host: now.host, port: now.port, target: now.target, headers: now.request.headers, body: Data())
                if case .forward(let next) = RuleEngine.apply(rule.actions, to: r).0 { now = now.with(next) }
            } else {
                let r = EditableResponse(status: now.status ?? 0, headers: now.response.headers)
                if case .forward(let next) = RuleEngine.apply(rule.actions, to: r).0 { now = now.with(next) }
            }
        }
        return (false, now)
    }

    public func request(_ request: EditableRequest, _ e: inout Exchange, client: ClientLink) async -> RequestOutcome {
        var r = request
        for rule in inOrder(.request) {
            let body = r.body
            guard FilterEvaluator.matches(rule.filter, FilterSubject.live(e.with(r)) { $0 == .request ? body : Data() }) else { continue }
            let (outcome, delay, missing) = RuleEngine.apply(rule.actions, to: r)
            e.record(rule, missing, .request)
            if delay > 0 { try? await Task.sleep(for: .milliseconds(delay)) }
            guard case .forward(let next) = outcome else { return outcome }
            r = next
        }
        return .forward(r)
    }

    public func response(_ response: EditableResponse, _ e: inout Exchange, request: Data, client: ClientLink) async -> ResponseOutcome {
        var r = response
        for rule in inOrder(.response) {
            let body = r.body
            guard FilterEvaluator.matches(rule.filter, FilterSubject.live(e.with(r)) { $0 == .request ? request : body }) else { continue }
            let (outcome, delay, missing) = RuleEngine.apply(rule.actions, to: r)
            e.record(rule, missing, .response)
            if delay > 0 { try? await Task.sleep(for: .milliseconds(delay)) }
            guard case .forward(let next) = outcome else { return outcome }
            r = next
        }
        return .forward(r)
    }
}

extension RuleInterceptor {
    private func forMessages(_ e: Exchange, _ side: Side) -> [Rule] {
        rules.filter { $0.enabled && $0.side == side && $0.actions.contains(where: RuleEngine.worksOnMessages) && FilterEvaluator.mayMatchMessages($0.filter, of: e) }
    }
    public func wantsMessages(_ e: Exchange, _ side: Side) -> Bool { !forMessages(e, side).isEmpty }

    public func message(_ data: Data, _ e: inout Exchange, _ side: Side, client: ClientLink) async -> MessageOutcome {
        var data = data
        for rule in forMessages(e, side) where FilterEvaluator.matches(rule.filter, message: data, side, of: e) {
            let actions = rule.actions.filter(RuleEngine.worksOnMessages)
            let (outcome, delay, missing) = RuleEngine.apply(actions, to: EditableResponse(status: 200, body: data))
            if missing.count < actions.count, !e.appliedRules.contains(rule.name) { e.appliedRules.append(rule.name) }
            if delay > 0 { try? await Task.sleep(for: .milliseconds(delay)) }
            guard case .forward(let next) = outcome else { return .drop }
            data = next.body
        }
        return .forward(data)
    }
}

/// A message stopped at a breakpoint, waiting for the user.
public struct PausedMessage: Identifiable, Sendable {
    public let id = UUID()
    public var exchange: Exchange
    public var side: Side
    public var breakpoint: String
    public var request: EditableRequest?
    public var response: EditableResponse?
    /// One message of an open WebSocket, when it is that and not a request or response.
    public var message: Data?
    public var deadline: Date
    /// Being edited: it waits without a limit.
    public var isKept: Bool { deadline == .distantFuture }
}

public enum PauseDecision: Sendable {
    /// Goes on, as it came or as edited.
    case resume(EditableRequest?, EditableResponse?)
    /// Answered here instead of by the server.
    case respond(EditableResponse)
    /// The message of a WebSocket, edited.
    case message(Data)
    case abort
    /// The client hung up meanwhile.
    case clientLeft
}

public final class BreakpointInterceptor: Interceptor {
    private struct State {
        var breakpoints: [Breakpoint] = []
        var waiting: [UUID: (message: PausedMessage, resume: CheckedContinuation<PauseDecision, Never>)] = [:]
        var timeout: TimeInterval = 120
        var onChange: (@Sendable () -> Void)?, onUsed: (@Sendable (UUID) -> Void)?
    }
    private let state = Guarded(State())

    public init() {}
    public var timeout: TimeInterval {
        get { state.withLock { $0.timeout } }
        set { state.withLock { $0.timeout = newValue } }
    }
    /// Called, on any thread, when the list of paused messages changes.
    public var onChange: (@Sendable () -> Void)? {
        get { state.withLock { $0.onChange } }
        set { state.withLock { $0.onChange = newValue } }
    }
    /// A `once` breakpoint was used up.
    public var onUsed: (@Sendable (UUID) -> Void)? {
        get { state.withLock { $0.onUsed } }
        set { state.withLock { $0.onUsed = newValue } }
    }
    public var breakpoints: [Breakpoint] {
        get { state.withLock { $0.breakpoints } }
        set { state.withLock { $0.breakpoints = newValue } }
    }
    public var paused: [PausedMessage] { state.withLock { $0.waiting.values.map(\.message) }.sorted { $0.deadline < $1.deadline } }

    private func candidates(_ e: Exchange, _ side: Side) -> [Breakpoint] {
        breakpoints.filter { $0.enabled && (side == .request ? $0.onRequest : $0.onResponse) && mayMatch($0.filter, e) }
    }
    public func wants(_ e: Exchange, _ side: Side) -> Bool { !candidates(e, side).isEmpty }
    /// The user wants to see, and may edit, the whole message.
    public func needsBody(_ e: Exchange, _ side: Side) -> Bool { true }

    public func request(_ request: EditableRequest, _ e: inout Exchange, client: ClientLink) async -> RequestOutcome {
        guard let hit = hit(e.with(request), .request, request.body, Data()) else { return .forward(request) }
        switch await pause(PausedMessage(exchange: e.with(request), side: .request, breakpoint: hit.name, request: request, response: nil,
                                         deadline: Date().addingTimeInterval(timeout)), client) {
        case .resume(let edited, _): return .forward(edited ?? request)
        case .message: return .forward(request)
        case .respond(let answer): return .respond(answer)
        case .abort: return .block(.reset)
        case .clientLeft: return .clientLeft
        }
    }

    public func response(_ response: EditableResponse, _ e: inout Exchange, request: Data, client: ClientLink) async -> ResponseOutcome {
        guard let hit = hit(e.with(response), .response, request, response.body) else { return .forward(response) }
        switch await pause(PausedMessage(exchange: e.with(response), side: .response, breakpoint: hit.name, request: nil, response: response,
                                         deadline: Date().addingTimeInterval(timeout)), client) {
        case .resume(_, let edited): return .forward(edited ?? response)
        case .message: return .forward(response)
        case .respond(let answer): return .forward(answer)
        case .abort: return .block(.reset)
        case .clientLeft: return .clientLeft
        }
    }

    private func hit(_ e: Exchange, _ side: Side, _ request: Data, _ response: Data) -> Breakpoint? {
        let subject = FilterSubject.live(e) { $0 == .request ? request : response }
        return use { candidates(e, side).first { FilterEvaluator.matches($0.filter, subject) } }
    }

    private func forMessages(_ e: Exchange, _ side: Side) -> [Breakpoint] {
        breakpoints.filter { $0.enabled && (side == .request ? $0.onRequest : $0.onResponse) && FilterEvaluator.mayMatchMessages($0.filter, of: e) }
    }
    public func wantsMessages(_ e: Exchange, _ side: Side) -> Bool { !forMessages(e, side).isEmpty }
    public func message(_ data: Data, _ e: inout Exchange, _ side: Side, client: ClientLink) async -> MessageOutcome {
        let seen = e
        guard let hit = use({ forMessages(seen, side).first { FilterEvaluator.matches($0.filter, message: data, side, of: seen) } }) else { return .forward(data) }
        switch await pause(PausedMessage(exchange: seen, side: side, breakpoint: hit.name, message: data, deadline: Date().addingTimeInterval(timeout)), client) {
        case .message(let edited): return .forward(edited)
        case .resume, .respond: return .forward(data)
        case .abort: return .drop
        case .clientLeft: return .clientLeft
        }
    }

    /// The breakpoint that `find` gives, used up if it is for once.
    private func use(_ find: () -> Breakpoint?) -> Breakpoint? {
        guard let b = find() else { return nil }
        if b.once {
            // Of two messages at the same time only one is the first.
            let isFirst = state.withLock { s -> Bool in
                guard let i = s.breakpoints.firstIndex(where: { $0.id == b.id }), s.breakpoints[i].enabled else { return false }
                s.breakpoints[i].enabled = false
                return true
            }
            guard isFirst else { return use(find) }
            onUsed?(b.id)
        }
        return b
    }

    private func pause(_ message: PausedMessage, _ client: ClientLink) async -> PauseDecision {
        let endWatch = Guarded<(@Sendable () -> Void)?>(nil)
        let timer = Guarded<Task<Void, Error>?>(nil)
        defer { timer.value?.cancel(); endWatch.value?() }
        return await withCheckedContinuation { c in
            state.withLock { $0.waiting[message.id] = (message, c) }
            // Only now: it reads the deadline from there, as that may be moved meanwhile.
            timer.value = Task { [weak self] in
                while let left = self?.deadline(message.id)?.timeIntervalSinceNow, left > 0 { try await Task.sleep(for: .seconds(min(1, left))) }
                try Task.checkCancellation()
                self?.decide(message.id, .resume(nil, nil))
            }
            onChange?()
            // Last: it may have left already, and that decides at once.
            endWatch.value = client.whenGone { [weak self] in self?.decide(message.id, .clientLeft) }
        }
    }

    private func deadline(_ id: UUID) -> Date? { state.withLock { $0.waiting[id]?.message.deadline } }
    private func setDeadline(_ id: UUID, _ date: Date) {
        if state.withLock({ s in s.waiting[id]?.message.deadline = date; return s.waiting[id] != nil }) { onChange?() }
    }
    /// Does not go on by itself: the user is editing it. `giveTime` ends that.
    public func keep(_ id: UUID) { setDeadline(id, .distantFuture) }
    /// The whole time limit once more, from now.
    public func giveTime(_ id: UUID) { setDeadline(id, Date().addingTimeInterval(timeout)) }

    public func decide(_ id: UUID, _ decision: PauseDecision) {
        guard let entry = state.withLock({ $0.waiting.removeValue(forKey: id) }) else { return }
        entry.resume.resume(returning: decision)
        onChange?()
    }

    /// Lets everything go on unchanged.
    public func resumeAll() { paused.forEach { decide($0.id, .resume(nil, nil)) } }
}
