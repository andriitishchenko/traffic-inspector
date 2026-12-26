import Foundation

/// Putting the Mac back in order: every step is taken, whatever became of those before it.
public enum CleanUp {
    public typealias Step = @MainActor () async throws -> Void

    /// What went wrong, in words for the user. Empty: all is as it was.
    @MainActor public static func run(_ steps: [Step]) async -> [String] {
        var problems: [String] = []
        for step in steps { do { try await step() } catch { problems.append(error.localizedDescription) } }
        return problems
    }

    /// Waits until `done`; false when that took longer than `seconds`.
    @MainActor public static func wait(seconds: Double, until done: @MainActor () -> Bool) async -> Bool {
        let end = Date().addingTimeInterval(seconds)
        while !done() {
            guard Date() < end else { return false }
            try? await Task.sleep(for: .milliseconds(50))
        }
        return true
    }
}
