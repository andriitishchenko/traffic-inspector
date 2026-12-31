import Foundation
import InspectorCore
import Observation

/// One session as the window shows it: its exchanges, the view filter and the selection. The live capture and every opened file have their own.
@MainActor @Observable
final class TrafficModel: Identifiable {
    nonisolated let id = UUID()
    @ObservationIgnored nonisolated let store: SessionStore
    let isLive: Bool
    let title: String

    private(set) var exchanges: [Exchange] = []
    @ObservationIgnored private var positions: [UUID: Int] = [:]
    @ObservationIgnored private var matched: Set<UUID> = []
    /// What passes the filter, before the sidebar's choice.
    private(set) var filtered: [Exchange] = []
    private(set) var visible: [Exchange] = []
    private(set) var groups: [TrafficGroup] = []
    private(set) var isFiltering = false
    /// How many the noise filter leaves out now.
    private(set) var hiddenNoise = 0

    var query = "" { didSet { if query != oldValue { refilter(delay: true) } } }
    var filter = FilterNode.everything { didSet { if filter != oldValue { refilter(delay: true) } } }
    var grouping = Grouping.domain { didSet { if grouping != oldValue { group = nil; rebuild() } } }
    var noise = NoiseSettings() { didSet { if noise != oldValue { rebuild() } } }
    var group: String? { didSet { if group != oldValue { rebuild() } } }
    var sort = [KeyPathComparator(\Exchange.startedAt)] { didSet { rebuild() } }
    var selection = Set<UUID>()
    @ObservationIgnored private var work: Task<Void, Never>?
    @ObservationIgnored private var generation = 0

    init(store: SessionStore, exchanges: [Exchange] = [], isLive: Bool, title: String, profile: Profile?) {
        self.store = store
        self.isLive = isLive
        self.title = title
        if let profile { query = profile.query; filter = profile.filter; grouping = profile.grouping; noise = profile.noise }
        self.exchanges = exchanges
        for (i, e) in exchanges.enumerated() { positions[e.id] = i }
        refilter()
    }

    var selected: Exchange? { selection.count == 1 ? selection.first.flatMap(exchange) : nil }
    var selectedExchanges: [Exchange] { exchanges.filter { selection.contains($0.id) } }
    func exchange(_ id: UUID) -> Exchange? { positions[id].map { exchanges[$0] } }
    private var node: FilterNode { .all([FilterQuery.parse(query), filter]) }

    /// New and changed exchanges from the engine.
    func receive(_ batch: [Exchange]) {
        for e in batch {
            if let i = positions[e.id] {
                // The user's marks are made here, not in the engine.
                var e = e
                let wasFinished = exchanges[i].isFinished
                e.comment = exchanges[i].comment
                e.flagged = exchanges[i].flagged
                exchanges[i] = e
                // Marks made while it was still open are not in the file yet.
                if e.isFinished, !wasFinished, e.flagged || e.comment != nil {
                    do { try store.save(e) } catch { AppModel.shared.notice = "The flag or comment could not be stored: \(error.localizedDescription)" }
                }
            } else {
                positions[e.id] = exchanges.count
                exchanges.append(e)
            }
        }
        look(at: batch.map(\.id))
    }

    /// Whether these pass the filter now.
    private func look(at ids: [UUID]) {
        let node = self.node, store = self.store, current = generation, changed = ids.compactMap(exchange)
        let previous = work
        work = Task {
            // What stops this one also stops the one it waits for, which may be going through every body.
            await withTaskCancellationHandler { await previous?.value } onCancel: { previous?.cancel() }
            let hits = await Self.evaluate(node, changed, store)
            guard current == self.generation else { return }
            for e in changed { if hits.contains(e.id) { matched.insert(e.id) } else { matched.remove(e.id) } }
            rebuild()
        }
    }

    private func refilter(delay: Bool = false) {
        generation += 1
        work?.cancel()
        isFiltering = true
        let current = generation, node = self.node, store = self.store
        work = Task {
            if delay { try? await Task.sleep(for: .milliseconds(200)) }
            guard current == self.generation else { return }
            let hits = await Self.evaluate(node, exchanges, store)
            guard current == self.generation else { return }
            matched = hits
            isFiltering = false
            rebuild()
        }
    }

    nonisolated private static func evaluate(_ node: FilterNode, _ list: [Exchange], _ store: SessionStore) async -> Set<UUID> {
        Set(TrafficSearch.filter(list, node, store).map(\.id))
    }

    @ObservationIgnored private var rebuilding = false
    @ObservationIgnored private var again = false

    /// Sorting and grouping a large session takes a while: done beside the main thread, one run at a time, so new traffic cannot pile runs up.
    private func rebuild() {
        if rebuilding { again = true; return }
        rebuilding = true
        let (all, matched, grouping, group, sort, noise) = (exchanges, matched, grouping, group, sort, noise)
        Task {
            let made = await Task.detached {
                let found = all.filter { matched.contains($0.id) }, filtered = noise.hides ? found.filter { !noise.covers($0) } : found
                let chosen = group.map { g in filtered.filter { TrafficGroup.belongs($0, to: g, by: grouping) } } ?? filtered
                return (filtered, TrafficGroup.build(filtered, by: grouping), chosen.sorted(using: sort), found.count - filtered.count)
            }.value
            (filtered, groups, visible, hiddenNoise) = made
            rebuilding = false
            if again { again = false; rebuild() }
        }
    }

    func clear() throws {
        try store.deleteAll()
        exchanges = []
        positions = [:]
        matched = []
        selection = []
        refilter()
    }

    func delete(_ ids: Set<UUID>) throws {
        try store.delete(Array(ids))
        exchanges.removeAll { ids.contains($0.id) }
        // A damaged file may have one twice.
        positions = Dictionary(exchanges.enumerated().map { ($1.id, $0) }) { $1 }
        selection.subtract(ids)
        rebuild()
    }

    func annotate(_ id: UUID, _ change: (inout Exchange) -> Void) throws { try annotate([id], change) }
    func annotate(_ ids: [UUID], _ change: (inout Exchange) -> Void) throws {
        defer {
            rebuild()
            // The filter may ask for comments and flags.
            look(at: ids)
        }
        for i in ids.compactMap({ positions[$0] }) {
            var e = exchanges[i]
            change(&e)
            // First into the file: what is shown must still be there at the next opening.
            if e.isFinished { try store.save(e) }
            exchanges[i] = e
        }
    }
}
