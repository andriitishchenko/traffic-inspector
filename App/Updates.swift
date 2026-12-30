import AppKit
import InspectorCore
import Security

/// Looks for a newer release when the app opens and when the user asks, and hands its installer to macOS.
@MainActor @Observable
final class Updates {
    static let shared = Updates()
    private(set) var isBusy = false

    /// Says something only when there is a newer release.
    func checkAtLaunch() {
        let model = AppModel.shared
        Task {
            // A start of capturing changes the Mac's proxy setting: the request must know which one counts.
            _ = await CleanUp.wait(seconds: 30) { !model.isBusy }
            check(atLaunch: true)
        }
    }

    func check(atLaunch: Bool = false) {
        guard !isBusy else { return }
        isBusy = true
        Task {
            defer { isBusy = false }
            do { try await run(atLaunch: atLaunch) } catch { await Self.ask("The update did not work", error.localizedDescription, ["OK"]) }
        }
    }

    private func run(atLaunch: Bool) async throws {
        let installed = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        let session = Self.session()
        defer { session.finishTasksAndInvalidate() }

        let team: String, release: AppRelease
        do { (team, release) = try await Self.latest(session) } catch {
            guard atLaunch else { throw error }
            Log.app.info("no check for updates: \(error.localizedDescription, privacy: .public)")
            return
        }
        guard release.isNewer(than: installed) else {
            if !atLaunch { await Self.ask("No update available", "The latest release is \(release.version). You have \(installed).", ["OK"]) }
            return
        }
        guard await Self.ask("Traffic Inspector \(release.version) is available", "You have \(installed). The Installer opens after the download. It closes Traffic Inspector and opens it again when it has finished.", ["Download", "Cancel"]) else { return }

        let model = AppModel.shared, notice = "Downloading Traffic Inspector \(release.version)…"
        model.notice = notice
        defer { if model.notice == notice { model.notice = nil } }
        let (download, downloaded) = try await session.download(from: release.installer)
        defer { try? FileManager.default.removeItem(at: download) }
        try Self.expectSuccess(downloaded)
        // Not in the app's own folders: the Installer still needs it after the app has quit. macOS empties this one.
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("TrafficInspectorUpdate")
        try? FileManager.default.removeItem(at: folder)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let file = folder.appendingPathComponent("TrafficInspector-\(release.version).pkg")
        try FileManager.default.moveItem(at: download, to: file)
        do { try await Task.detached { try release.check(file, team: team) }.value } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
        guard NSWorkspace.shared.open(file) else { throw ControlError("The Installer could not be opened. The file is \(file.path).") }
    }

    private static func latest(_ session: URLSession) async throws -> (team: String, release: AppRelease) {
        // Without it nothing tells whether an installer comes from the same developer.
        guard let team else { throw ControlError("This copy of the app is not signed by a developer, so it cannot check where an update comes from.") }
        let (answer, response) = try await session.data(from: AppRelease.latest)
        try expectSuccess(response)
        return (team, try AppRelease(github: answer))
    }

    private static func session() -> URLSession {
        let c = URLSessionConfiguration.ephemeral
        // While the Mac's proxy setting leads to our own engine, the app's request would be recorded as traffic, or refused without the trusted certificate.
        if AppModel.shared.isCapturing, AppModel.shared.way == .systemProxy { c.connectionProxyDictionary = [:] }
        return URLSession(configuration: c)
    }

    private static func expectSuccess(_ response: URLResponse) throws {
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else { throw ControlError("GitHub answered with status \(status).") }
    }

    /// Who signed this copy of the app.
    private static var team: String? {
        var code: SecCode?, file: SecStaticCode?, info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code, SecCodeCopyStaticCode(code, [], &file) == errSecSuccess, let file,
              SecCodeCopySigningInformation(file, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [CFString: Any])?[kSecCodeInfoTeamIdentifier] as? String
    }

    /// True for the first button. Shown from the run loop: inside a task it would hold up all others of the main thread, and its own window with them.
    @discardableResult private static func ask(_ title: String, _ text: String, _ buttons: [String]) async -> Bool {
        await withCheckedContinuation { answer in
            RunLoop.main.perform {
                MainActor.assumeIsolated {
                    let a = NSAlert()
                    a.messageText = title
                    a.informativeText = text
                    for b in buttons { a.addButton(withTitle: b) }
                    NSApp.activate()
                    answer.resume(returning: a.runModal() == .alertFirstButtonReturn)
                }
            }
        }
    }
}
