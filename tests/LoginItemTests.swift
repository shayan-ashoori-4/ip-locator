import Foundation

func runLoginItemTests() {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ipguard-login-\(UUID().uuidString)")
    let url = dir.appendingPathComponent("Library/LaunchAgents/local.ipguard.plist")
    defer { try? FileManager.default.removeItem(at: dir) }
    checkEqual(loginAgentURL(home: "/Users/someone").path, "/Users/someone/Library/LaunchAgents/local.ipguard.plist", "where the agent lives")
    checkEqual(loginAgentExecutable(at: url), nil, "off: no agent")

    // On: a plist macOS can read, starting this program at login and after a crash, not after Quit.
    let exe = "/Users/someone/Applications/R&D <test>/IP Guard.app/Contents/MacOS/IPGuard"
    check(setOpenAtLogin(true, executable: exe, at: url), "turned on (folders made as needed)")
    checkEqual(loginAgentExecutable(at: url), exe, "the program, with characters XML must escape")
    let plist = (try? PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil)) as? [String: Any]
    checkEqual(plist?["Label"] as? String, "local.ipguard", "label")
    checkEqual(plist?["RunAtLoad"] as? Bool, true, "starts at login")
    checkEqual((plist?["KeepAlive"] as? [String: Any])?["SuccessfulExit"] as? Bool, false, "restarts after a crash only")

    // The app moved: turning it on again points at the new place.
    check(setOpenAtLogin(true, executable: "/Applications/IP Guard.app/Contents/MacOS/IPGuard", at: url), "on again")
    checkEqual(loginAgentExecutable(at: url), "/Applications/IP Guard.app/Contents/MacOS/IPGuard", "new place")

    check(setOpenAtLogin(false, executable: exe, at: url), "turned off")
    checkEqual(loginAgentExecutable(at: url), nil, "agent removed")
    check(setOpenAtLogin(false, executable: exe, at: url), "off when already off")
}
