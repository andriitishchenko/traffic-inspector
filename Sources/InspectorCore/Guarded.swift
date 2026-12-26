import Synchronization

/// A value that several threads use. The compiler lets nobody get to it without the lock, unlike a lock kept beside a variable.
/// Types whose whole state is in such values are `Sendable` without a promise of ours.
public final class Guarded<Value: Sendable>: Sendable {
    private let state: Mutex<Value>
    public init(_ value: Value) { state = Mutex(value) }

    /// One look or one change; to change what was read before, use `withLock`.
    public var value: Value {
        get { state.withLock { $0 } }
        set { state.withLock { $0 = newValue } }
    }
    /// Not to be called again from inside.
    public func withLock<T: Sendable>(_ body: (inout Value) throws -> T) rethrows -> T { try state.withLock { try body(&$0) } }
}
