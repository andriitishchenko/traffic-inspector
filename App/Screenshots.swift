#if DEBUG
import Foundation

/// Arguments that bring the app into a state worth a picture, for checking the interface without a hand on the mouse:
/// `-row 2` selects a row, `-tab request` a tab of the details, `-show export` opens a sheet or window.
enum Screenshots {
    static var row: Int { UserDefaults.standard.integer(forKey: "row") }
    static var tab: String? { UserDefaults.standard.string(forKey: "tab") }
    static func shows(_ what: String) -> Bool { UserDefaults.standard.string(forKey: "show") == what }
}
#endif
