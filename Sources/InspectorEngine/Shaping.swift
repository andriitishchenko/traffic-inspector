import Foundation
import InspectorCore
import NIOCore

/// The bad network, on the connection to the server: under TLS, so it slows down real bytes of every protocol.
/// Bytes stay in order; each piece is delivered later than it came.
final class ShapingHandler: ChannelDuplexHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let c: NetworkConditions
    private let epoch: Date
    private var inboundAt = NIODeadline.now(), outboundAt = NIODeadline.now()
    private var held = 0, readWanted = false
    /// The pieces that make up `held`.
    private var pieces: [ByteBuffer] = []
    private var resetTask: Scheduled<Void>?
    private static let window = 512 * 1024
    private static let piece = 16 * 1024

    init(_ conditions: NetworkConditions, epoch: Date) {
        var conditions = conditions
        // In nanoseconds a longer time would be more than there are numbers.
        conditions.latencyMS = min(10_000_000, conditions.latencyMS)
        conditions.jitterMS = min(10_000_000, conditions.jitterMS)
        c = conditions
        self.epoch = epoch
    }

    func channelActive(context: ChannelHandlerContext) {
        if Double.random(in: 0..<100) < c.resetPercent {
            let box = NIOLoopBound(context, eventLoop: context.eventLoop)
            resetTask = context.eventLoop.scheduleTask(in: .milliseconds(.random(in: 50...5000))) {
                self.pieces = []
                box.value.fireErrorCaught(EngineError("connection reset (simulated)"))
                box.value.close(promise: nil)
            }
        }
        context.fireChannelActive()
    }

    func channelInactive(context: ChannelHandlerContext) {
        resetTask?.cancel()
        deliverAll(context)
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        deliverAll(context)
        context.fireErrorCaught(error)
    }

    /// The connection is over, and nothing can be delivered after its end: what had arrived comes at once instead of never.
    private func deliverAll(_ context: ChannelHandlerContext) {
        guard !pieces.isEmpty else { return }
        let all = pieces
        (pieces, held) = ([], 0)
        for p in all { context.fireChannelRead(wrapInboundOut(p)) }
        context.fireChannelReadComplete()
    }

    /// When a piece of `bytes` gets through, after everything before it.
    private func arrival(_ bytes: Int, kbps: Int, after last: inout NIODeadline) -> NIODeadline {
        let now = NIODeadline.now()
        let transmit = kbps > 0 ? Int64(Double(bytes) * 8 / Double(kbps) * 1_000_000) : 0
        // Latency delays a piece without holding up the line; the rate limit does hold it up.
        var at = max(now + .milliseconds(Int64(c.latencyMS / 2)) + .milliseconds(Int64.random(in: 0...Int64(max(0, c.jitterMS)))), last)
            + .nanoseconds(transmit)
        if Double.random(in: 0..<100) < c.lossPercent { at = at + .milliseconds(.random(in: 200...1000)) }
        if c.outageEvery > 0, c.outageSeconds > 0 {
            let period = Double(c.outageEvery) + Double(c.outageSeconds)
            let phase = Date().timeIntervalSince(epoch).truncatingRemainder(dividingBy: period)
            if phase > Double(c.outageEvery) { at = max(at, now + .milliseconds(Int64(min(period - phase, 1e9) * 1000))) }
        }
        last = at
        return at
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        let box = NIOLoopBound(context, eventLoop: context.eventLoop)
        while let part = buffer.readSlice(length: min(Self.piece, buffer.readableBytes)), part.readableBytes > 0 {
            held += part.readableBytes
            pieces.append(part)
            let at = arrival(part.readableBytes, kbps: c.downKbps, after: &inboundAt)
            context.eventLoop.scheduleTask(deadline: at) {
                guard !self.pieces.isEmpty else { return }
                self.pieces.removeFirst()
                self.held -= part.readableBytes
                box.value.fireChannelRead(self.wrapInboundOut(part))
                box.value.fireChannelReadComplete()
                if self.readWanted, self.held < Self.window { self.readWanted = false; box.value.read() }
            }
        }
    }

    // Sent with each delayed piece instead.
    func channelReadComplete(context: ChannelHandlerContext) { if held == 0 { context.fireChannelReadComplete() } }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        // The end of the stream comes after the data still on its way.
        guard case ChannelEvent.inputClosed = event, held > 0 else { return context.fireUserInboundEventTriggered(event) }
        let box = NIOLoopBound(context, eventLoop: context.eventLoop)
        context.eventLoop.scheduleTask(deadline: inboundAt + .milliseconds(1)) { box.value.fireUserInboundEventTriggered(ChannelEvent.inputClosed) }
    }

    func read(context: ChannelHandlerContext) {
        if held < Self.window { context.read() } else { readWanted = true }
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let buffer = unwrapOutboundIn(data)
        let at = arrival(buffer.readableBytes, kbps: c.upKbps, after: &outboundAt)
        let box = NIOLoopBound(context, eventLoop: context.eventLoop)
        context.eventLoop.scheduleTask(deadline: at) { box.value.writeAndFlush(self.wrapOutboundOut(buffer), promise: promise) }
    }
}

extension ShapingHandler: @unchecked Sendable {}
