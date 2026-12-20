// Settings → General → "Open at login": a LaunchAgent in ~/Library/LaunchAgents, the same one `build.sh --login`
// installs. macOS starts the app from it at login, and again if it crashes (not after Quit).
import Foundation

let loginAgentLabel = "local.ipguard"

func loginAgentURL(home: String = NSHomeDirectory()) -> URL {
    URL(fileURLWithPath: home).appendingPathComponent("Library/LaunchAgents/\(loginAgentLabel).plist")
}

/// The LaunchAgent that starts `executable` (the app's binary) at login.
func loginAgentPlist(executable: String) -> String {
    let path = executable.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;")
    return """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0"><dict>
      <key>Label</key><string>\(loginAgentLabel)</string>
      <key>ProgramArguments</key><array><string>\(path)</string></array>
      <key>RunAtLoad</key><true/>
      <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
    </dict></plist>

    """
}

/// The program an installed LaunchAgent starts, or nil when there is none (or it cannot be read).
func loginAgentExecutable(at url: URL) -> String? {
    guard let data = try? Data(contentsOf: url),
          let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] else { return nil }
    return (plist["ProgramArguments"] as? [String])?.first
}

/// Turns opening at login on (writes the agent for `executable`) or off (removes it). False when it could not.
@discardableResult
func setOpenAtLogin(_ on: Bool, executable: String, at url: URL = loginAgentURL()) -> Bool {
    let fm = FileManager.default
    guard on else {
        try? fm.removeItem(at: url)
        return !fm.fileExists(atPath: url.path)
    }
    do {
        try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(loginAgentPlist(executable: executable).utf8).write(to: url, options: .atomic)
        return true
    } catch {
        return false
    }
}
