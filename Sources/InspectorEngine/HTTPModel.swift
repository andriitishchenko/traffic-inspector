import Foundation
import InspectorCore

/// A request or response head, as either HTTP version carries it. Pseudo-headers are not in `headers`.
struct RequestHead {
    var method: String
    var target: String
    var headers: [Header]
    var version = "HTTP/1.1"
    /// It held bytes that are not UTF-8, which go on as they came.
    var isLatin1 = false
}

struct ResponseHead {
    var status: Int
    var reason = ""
    var headers: [Header]
    var version = "HTTP/1.1"
    /// It held bytes that are not UTF-8, which go on as they came.
    var isLatin1 = false
}

/// The body of an incoming message, piece by piece.
protocol BodySource: AnyObject, Sendable {
    /// Nil at the end; `trailers` are known then.
    func next() async throws -> Data?
    var trailers: [Header] { get }
    /// Nothing more to come; true from the start for a message without a body.
    var ended: Bool { get }
}

/// A body that is already here.
final class DataBody: BodySource {
    let trailers: [Header] = []
    private let data: Guarded<Data?>
    init(_ data: Data = Data()) { self.data = Guarded(data.isEmpty ? nil : data) }
    var ended: Bool { data.value == nil }
    func next() async throws -> Data? { data.withLock { defer { $0 = nil }; return $0 } }
}

/// A body whose end may never come: whoever does not want to wait for the next piece leaves it to the next reader. Read by one task at a time.
final class PatientBody: BodySource {
    private let body: BodySource
    private let coming = Guarded<Task<Data?, Error>?>(nil)
    init(_ body: BodySource) { self.body = body }
    var trailers: [Header] { body.trailers }
    var ended: Bool { coming.value == nil && body.ended }
    /// The next piece is left too when the task that waits for it is cancelled.
    func next() async throws -> Data? {
        guard await isReady(by: nil) else { throw CancellationError() }
        guard let piece = coming.withLock({ c in defer { c = nil }; return c }) else { return try await body.next() }
        return try await piece.value
    }
    /// Whether `next` has something, or the end, before `deadline` and before the task is cancelled.
    func isReady(by deadline: ContinuousClock.Instant?) async -> Bool {
        let piece = coming.withLock { c in
            let task = c ?? Task { [body] in try await body.next() }
            c = task
            return task
        }
        let first = Guarded<CheckedContinuation<Bool, Never>?>(nil)
        let say: @Sendable (Bool) -> Void = { ready in first.withLock { f in defer { f = nil }; return f }?.resume(returning: ready) }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { c in
                first.value = c
                let limit = deadline.map { d in Task { try await Task.sleep(until: d, clock: .continuous); say(false) } }
                Task { _ = await piece.result; limit?.cancel(); say(true) }
                if Task.isCancelled { say(false) }
            }
        } onCancel: { say(false) }
    }
}

/// The client's side of one exchange: where the answer goes.
protocol Responder: AnyObject, Sendable {
    /// 100 Continue and other interim answers.
    func interim(_ head: ResponseHead) async throws
    /// `length` nil: not known in advance.
    func head(_ head: ResponseHead, length: Int?, hasBody: Bool) async throws
    func body(_ data: Data) async throws
    func end(trailers: [Header]) async throws
    /// Ends the exchange without a proper answer.
    func abort()
    /// Calls `f` once nobody waits for the answer any more, where that can be told without writing.
    func whenGone(_ f: @escaping @Sendable () -> Void)
    /// For an answer without end, of which `passed` tells how much was written: calls `f` once the client has left, unless `whenGone` tells it. Returns what takes it back.
    func whenLeft(_ passed: @escaping @Sendable () -> Int, _ f: @escaping @Sendable () -> Void) -> @Sendable () -> Void
    /// For a message held at a breakpoint. Unlike `whenGone`, the end of what an HTTP/1.1 client sends counts as leaving.
    var client: ClientLink { get }
    /// The task that reads the request's body while it is passed on. It may go on after the answer.
    func isRead(by task: Task<Void, Error>)
}
extension Responder {
    func isRead(by task: Task<Void, Error>) {}
    func whenGone(_ f: @escaping @Sendable () -> Void) {}
    func whenLeft(_ passed: @escaping @Sendable () -> Int, _ f: @escaping @Sendable () -> Void) -> @Sendable () -> Void { {} }
    var client: ClientLink { .permanent }
}

/// The server's side of one exchange.
protocol ServerExchange: AnyObject, Sendable {
    var proto: WireProtocol { get }
    var tls: String? { get }
    var remoteAddress: String? { get }
    func send(_ head: RequestHead, scheme: String, authority: String, length: Int?, hasBody: Bool) async throws
    func body(_ data: Data) async throws
    func end(trailers: [Header]) async throws
    /// The final answer; interim ones go to `interim`.
    func response(interim: @Sendable (ResponseHead) async throws -> Void) async throws -> (ResponseHead, BodySource)
    /// Done: the connection may be used again when the exchange ended properly.
    func finish(reusable: Bool)
    func cancel()
}

/// Keeps a copy of what passes, up to a limit.
final class Tap: Sendable {
    private let limit: Int
    private let state = Guarded<(data: Data, count: Int)>((Data(), 0))
    init(limit: Int) { self.limit = limit }
    func add(_ d: Data) {
        state.withLock { s in
            s.count += d.count
            if s.data.count < limit { s.data.append(d.prefix(limit - s.data.count)) }
        }
    }
    var bytes: Data { state.value.data }
    var total: Int { state.value.count }
    var truncated: Bool { state.withLock { $0.count > $0.data.count } }
}

enum HopHeaders {
    static let names: Set<String> = ["connection", "proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization"]
}
