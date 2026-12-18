// Rules (Settings → Rules): addresses blocked always, or blocked unless the Mac is on the trusted network
// (the company VPN, or the company Wi-Fi). The firewall helper decides and blocks (firewall.sh, rules-run);
// this is what the app hands it and how it reads the answer.
import Foundation

struct BlockRule: Codable, Equatable {
    var name: String
    var enabled: Bool
    /// true: blocked on every network. false: blocked unless the Mac is on the trusted network.
    var always: Bool
    /// Host names, IP addresses and CIDRs, separated by spaces, commas or new lines.
    var targets: String
}

/// How the helper recognizes the trusted network. A VPN: the default route leaves through a tunnel whose
/// address starts with `vpnPrefix`. A Wi-Fi or Ethernet: its DHCP lease has the domain `dhcpDomain`, from a
/// DHCP server whose address starts with `dhcpServerPrefix` (whichever of the two is filled in must match).
struct TrustedNetwork: Equatable {
    var vpnPrefix = ""
    var dhcpDomain = ""
    var dhcpServerPrefix = ""

    var isSet: Bool { !vpnPrefix.isEmpty || !dhcpDomain.isEmpty || !dhcpServerPrefix.isEmpty }
}

struct TrustedInterface: Equatable {
    var name: String
    /// "VPN" or "Wi-Fi"
    var kind: String
}

/// A ready-made rule: Claude and Anthropic's own address ranges and sites.
let claudePresetTargets = """
160.79.104.0/21 2607:6bc0::/48
anthropic.com api.anthropic.com www.anthropic.com console.anthropic.com statsig.anthropic.com
mcp-proxy.anthropic.com claude.ai www.claude.ai claude.com www.claude.com platform.claude.com
code.claude.com docs.claude.com support.claude.com
"""

/// What a rule's text names: host names (lower case, without "https://", a path, a port or a leading "*."),
/// IP addresses and CIDRs. Each once, in order.
func ruleTargets(_ text: String) -> [String] {
    var out: [String] = []
    for raw in text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace }) {
        var t = raw.lowercased()
        if let scheme = t.range(of: "://") { t = String(t[scheme.upperBound...]) }
        let isAddress = t.contains(":") && !t.contains(".") || t.split(separator: ":").count > 2  // IPv6
            || t.split(separator: "/").first.map { $0.allSatisfy { $0.isNumber || $0 == "." } } == true
        if !isAddress {
            if let slash = t.firstIndex(of: "/") { t = String(t[..<slash]) }
            if let colon = t.firstIndex(of: ":") { t = String(t[..<colon]) }
            while t.hasPrefix("*") || t.hasPrefix(".") { t.removeFirst() }
            guard t.range(of: #"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$"#, options: .regularExpression) != nil else { continue }
        }
        if !t.isEmpty, !out.contains(t) { out.append(t) }
    }
    return out
}

/// The rules in force as the firewall helper reads them (`rules-set`, on stdin): the trusted network, then one
/// line per address of every rule that is on. Sorted, so the same rules always give the same text.
func rulesConfig(rules: [BlockRule], network: TrustedNetwork) -> String {
    func fits(_ s: String, _ pattern: String) -> Bool { s.range(of: pattern, options: .regularExpression) != nil }
    var lines: [String] = []
    if fits(network.vpnPrefix, #"^[0-9A-Fa-f.:]{1,40}$"#) { lines.append("vpn \(network.vpnPrefix)") }
    if fits(network.dhcpDomain, #"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$"#) { lines.append("domain \(network.dhcpDomain)") }
    if fits(network.dhcpServerPrefix, #"^[0-9A-Fa-f.:]{1,40}$"#) { lines.append("server \(network.dhcpServerPrefix)") }
    let on = rules.filter(\.enabled)
    let always = Set(on.filter(\.always).flatMap { ruleTargets($0.targets) })
    let guarded = Set(on.filter { !$0.always }.flatMap { ruleTargets($0.targets) }).subtracting(always)
    lines += always.sorted().map { "always \($0)" } + guarded.sorted().map { "guarded \($0)" }
    return lines.joined(separator: "\n") + "\n"
}

/// What the helper last decided (its state file): "trusted VPN utun6" or "untrusted".
func parseRulesState(_ text: String) -> TrustedInterface? {
    let parts = text.split(whereSeparator: \.isWhitespace).map(String.init)
    guard parts.count == 3, parts[0] == "trusted" else { return nil }
    return TrustedInterface(name: parts[2], kind: parts[1])
}

/// One line for Settings and the menu: what the rules are doing now.
func rulesSummary(rules: [BlockRule], network: TrustedNetwork, trusted: TrustedInterface?) -> String {
    let on = rules.filter(\.enabled)
    guard !on.isEmpty else { return "No rules are on." }
    let guarded = on.filter { !$0.always }.map(\.name), always = on.filter(\.always).map(\.name)
    var parts: [String] = []
    if !guarded.isEmpty {
        let names = guarded.joined(separator: ", ")
        if let t = trusted {
            parts.append("\(names): allowed (\(t.kind), \(t.name))")
        } else {
            parts.append("\(names): blocked (\(network.isSet ? "not on the trusted network" : "no trusted network set"))")
        }
    }
    if !always.isEmpty { parts.append("\(always.joined(separator: ", ")): always blocked") }
    return parts.joined(separator: " · ")
}
