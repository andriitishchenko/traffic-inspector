import InspectorCore
import SwiftUI

@main
struct InspectorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = AppModel.shared
    @Environment(\.openWindow) private var openWindow

    /// The size wanted, or what a small screen has: a larger window opens with both sides outside it.
    private func fitting(_ width: CGFloat, _ height: CGFloat, _ context: WindowPlacementContext) -> WindowPlacement {
        let screen = context.defaultDisplay.visibleRect.size
        return WindowPlacement(size: CGSize(width: min(width, screen.width), height: min(height, screen.height)))
    }

    var body: some Scene {
        Window("Traffic Inspector", id: "main") {
            MainView().environment(model)
        }
        .defaultWindowPlacement { _, context in fitting(1360, 820, context) }
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { Updates.shared.check() }.disabled(Updates.shared.isBusy)
            }
            CommandGroup(replacing: .newItem) {
                Button("New Session") { model.newSession() }.keyboardShortcut("n")
                Button("Open Session…") { SessionFiles.open { openWindow(id: "session", value: $0) } }.keyboardShortcut("o")
                Button("Compose Request…") { openWindow(id: "compose") }.keyboardShortcut("k")
            }
            // Without an item in the menu nothing opens the find bar of a body.
            CommandGroup(after: .pasteboard) {
                Button("Find in Text…") {
                    let item = NSMenuItem()
                    item.tag = NSTextFinder.Action.showFindInterface.rawValue
                    NSApp.sendAction(#selector(NSResponder.performTextFinderAction(_:)), to: nil, from: item)
                }.keyboardShortcut("f")
            }
            CommandMenu("Capture") {
                Button(model.isCapturing ? "Stop" : "Start") { model.isCapturing ? model.stop() : model.start() }.keyboardShortcut("r")
                Toggle("Rules, Breakpoints and Bad Network", isOn: $model.interventions).keyboardShortcut("i", modifiers: [.command, .shift])
                Button("Let All Paused Messages Go On") { model.engine?.breakpoints.resumeAll() }.keyboardShortcut("g", modifiers: [.command, .shift])
                Divider()
                Button("Everything Off, Direct Network") { model.emergencyOff() }.keyboardShortcut(".", modifiers: [.command, .shift])
            }
        }

        WindowGroup("Session", id: "session", for: URL.self) { $url in
            if let url { SavedSessionView(url: url).environment(model) }
        }
        .defaultWindowPlacement { _, context in fitting(1200, 760, context) }
        // Files are opened again by the user, not by the system.
        .restorationBehavior(.disabled)

        Window("Compose Request", id: "compose") { ComposeView().environment(model) }
            .defaultSize(width: 720, height: 620)
            .restorationBehavior(.disabled)

        MenuBarExtra {
            MenuBarContent().environment(model)
        } label: {
            Image(systemName: !model.paused.isEmpty ? "pause.circle.fill" : model.interventions ? "wand.and.stars" : model.isCapturing ? "eye.fill" : "eye")
        }
    }
}

private struct MenuBarContent: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        @Bindable var model = model
        Text(model.isCapturing ? "Capturing: \(model.profile.name)" : "Not capturing")
        Button(model.isCapturing ? "Stop" : "Start") { model.isCapturing ? model.stop() : model.start() }.disabled(model.isBusy)
        Toggle("Rules, Breakpoints and Bad Network", isOn: $model.interventions)
        if !model.paused.isEmpty { Button("Let \(model.paused.count) Paused Go On") { model.engine?.breakpoints.resumeAll() } }
        Divider()
        Menu("Profile") {
            ForEach(model.profiles) { p in
                Toggle(p.name, isOn: Binding(get: { model.profile.id == p.id }, set: { if $0 { model.use(p) } }))
            }
        }
        Divider()
        Button("Everything Off, Direct Network") { model.emergencyOff() }
        Button("Open Window") { openWindow(id: "main"); NSApp.activate() }
        Button("Quit") { NSApp.terminate(nil) }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var quitSignal: DispatchSourceSignal?

    func applicationDidFinishLaunching(_ notification: Notification) {
        quitWhenTold()
        Updates.shared.checkAtLaunch()
    }
    /// The installer of an update sends SIGTERM (scripts/pkg/preinstall), which would end the app without its cleaning up.
    private func quitWhenTold() {
        // Not SIG_IGN: programs started from here would inherit that.
        signal(SIGTERM) { _ in }
        let source = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        // From the run loop: quitting waits for tasks of the main thread, which cannot run inside a block of its queue.
        source.setEventHandler {
            MainActor.assumeIsolated { Self.dismissQuestions() }
            RunLoop.main.perform { MainActor.assumeIsolated { NSApp.terminate(nil) } }
        }
        source.resume()
        quitSignal = source
    }
    /// macOS ends no app that has a sheet open, and nothing runs in the run loop's usual mode while a panel or an alert waits.
    @MainActor private static func dismissQuestions() {
        for w in NSApp.windows { w.attachedSheet?.preventsApplicationTerminationWhenModal = false }
        guard let modal = NSApp.modalWindow else { return }
        if let panel = modal as? NSSavePanel { return panel.cancel(nil) }
        NSApp.stopModal(withCode: .cancel)
        // It looks whether it was stopped only after an event.
        if let e = NSEvent.otherEvent(with: .applicationDefined, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0) { NSApp.postEvent(e, atStart: true) }
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let model = AppModel.shared
        // Asked a second time while the first is being worked on.
        guard !model.isQuitting else { return .terminateCancel }
        Task { @MainActor in
            let problems = await model.prepareToQuit()
            let quits = problems.isEmpty || Self.quitsAnyway(problems)
            if quits { model.closeFiles() } else { model.stayOpen() }
            sender.reply(toApplicationShouldTerminate: quits)
        }
        return .terminateLater
    }
    @MainActor private static func quitsAnyway(_ problems: [String]) -> Bool {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "Not all settings of this Mac could be put back"
        a.informativeText = problems.joined(separator: "\n\n")
        a.addButton(withTitle: "Stay Open")
        a.addButton(withTitle: "Quit Anyway")
        NSApp.activate()
        return a.runModal() == .alertSecondButtonReturn
    }
    /// Capturing goes on in the menu bar.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
