import Foundation
import InspectorCore

/// Records one UDP conversation of a device. Used on the tunnel's event loop only.
final class DatagramLog {
    private let recorder: Recorder, transcript: Transcript
    private var e: Exchange, stats = RTPStats(), shown = false, kinds: Set<String> = []

    init(_ recorder: Recorder, source: TrafficSource, host: String, address: String, port: Int) {
        self.recorder = recorder
        e = Exchange(flowID: UUID(), source: source, proto: .udp, interception: .plaintext, scheme: "udp", host: host, port: port, method: "UDP", target: "")
        e.remoteAddress = address
        transcript = Transcript(recorder, of: e.id)
    }

    func add(_ d: Data, fromClient: Bool) {
        if fromClient { e.request.bodySize += d.count } else { e.response.bodySize += d.count }
        stats.add(d, fromClient: fromClient, at: Date())
        var changed = !shown
        shown = true
        // A call begins with STUN; what it is about is the sound that follows.
        if let kind = Datagram.kind(d, port: e.port), kinds.insert(kind).inserted {
            e.scheme = ["rtp", "dtls", "stun", "rtcp", "ntp", "mdns"].first(where: kinds.contains) ?? "udp"
            changed = true
        }
        // The list knows the exchange before its messages come.
        if changed { recorder.update(e) }
        transcript.add(fromClient: fromClient, d)
    }

    func finish() {
        guard shown else { return }
        e.note = stats.text
        e.endedAt = Date()
        recorder.finish(e)
    }
}

/// Name lookups of a device, each an exchange of its own. Used on the tunnel's event loop only.
final class LookupLog {
    private var open: [Data: (exchange: Exchange, question: Data)] = [:]
    private let recorder: Recorder
    init(_ recorder: Recorder) { self.recorder = recorder }

    /// `flow` and the number in the question tell lookups apart; one asked again is the same.
    func asked(_ d: Data, flow: Data, source: TrafficSource, server: String, scope: CaptureScope) {
        let key = flow + d.prefix(2)
        // The number was used before for another question, which stayed without an answer.
        if let old = open[key], old.question != d { unanswered(key) }
        guard open[key] == nil, let q = DNSPacket(d), !q.isAnswer, case .inspect = scope.decide(source: source, host: q.name, port: 53) else { return }
        var e = Exchange(flowID: UUID(), source: source, proto: .dns, interception: .plaintext, scheme: "dns", host: q.name, port: 53, method: "QUERY", target: "/" + q.type)
        e.remoteAddress = server
        e.request.bodySize = d.count
        e.api = APICall("DNS", q.question)
        // One socket may ask for hours, and some questions are never answered.
        if open.count >= 256, let oldest = open.min(by: { $0.value.exchange.startedAt < $1.value.exchange.startedAt }) { unanswered(oldest.key) }
        open[key] = (e, d)
    }

    func answered(_ d: Data, flow: Data) {
        guard let (exchange, question) = open.removeValue(forKey: flow + d.prefix(2)) else { return }
        var e = exchange
        let a = DNSPacket(d)
        e.respondedAt = Date()
        e.endedAt = e.respondedAt
        e.response.bodySize = d.count
        e.api?.error = a?.failure
        if let found = a?.answers, !found.isEmpty { e.note = found.prefix(8).map(\.value).joined(separator: ", ") }
        recorder.finish(e, request: question, response: d)
    }

    func closeAll() { closed(flow: Data()) }
    func closed(flow: Data) {
        for key in open.keys where key.starts(with: flow) { unanswered(key) }
    }
    private func unanswered(_ key: Data) {
        guard let (exchange, question) = open.removeValue(forKey: key) else { return }
        var e = exchange
        e.error = "The name server did not answer"
        recorder.finish(e, request: question)
    }
}
