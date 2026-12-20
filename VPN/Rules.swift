// Rules (Settings → Rules): addresses blocked always, blocked unless the Mac is on the trusted network (the
// company VPN, or the company Wi-Fi), or sent direct, around the VPN. The firewall helper decides, blocks and
// routes (firewall.sh, rules-run); this is what the app hands it and how it reads the answer.
import Foundation

struct BlockRule: Codable, Equatable {
    var name: String
    var enabled: Bool
    /// true: blocked on every network. false: blocked unless the Mac is on the trusted network.
    var always: Bool
    /// Host names, IP addresses and CIDRs, separated by spaces, commas or new lines.
    var targets: String
    /// true: not blocked but sent direct, around the VPN (`always` then means nothing). Rules saved before
    /// this existed have none.
    var direct: Bool? = nil

    var isDirect: Bool { direct == true }
}

/// What the helper last did for the direct rules: the Wi-Fi or Ethernet the addresses leave through and how
/// many are routed there. nil while no VPN carries the traffic (everything is direct already).
struct DirectState: Equatable {
    var interface: String
    var count: Int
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

/// Where a country's address ranges are asked for: RIPE's list of what is registered there.
func countryRangesURL(_ country: String) -> URL {
    URL(string: "https://stat.ripe.net/data/country-resource-list/data.json?v4_format=prefix&resource=" + country)!
}

/// The IPv4 and IPv6 ranges in RIPE's answer; nothing when it is not such an answer.
func countryRanges(fromRIPE data: Data) -> [String] {
    struct Answer: Decodable {
        struct Body: Decodable {
            struct Resources: Decodable { var ipv4: [String]; var ipv6: [String] }
            var resources: Resources
        }
        var data: Body
    }
    guard let a = try? JSONDecoder().decode(Answer.self, from: data) else { return [] }
    let cidr = #"^([0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}|[0-9a-f:]*:[0-9a-f:]*/[0-9]{1,3})$"#
    return (a.data.resources.ipv4 + a.data.resources.ipv6).filter { $0.range(of: cidr, options: .regularExpression) != nil }
}

/// What a rule's text names: host names (lower case, without "https://", a path, a port or a leading "*."),
/// IP addresses and CIDRs. Each once, in order.
func ruleTargets(_ text: String) -> [String] {
    var out: [String] = []
    for raw in text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace }) {
        var t = raw.lowercased()
        if let scheme = t.range(of: "://") { t = String(t[scheme.upperBound...]) }
        let isAddress = t.contains(":") && !t.contains(".") || t.split(separator: ":").count > 2  // IPv6
            || t.split(separator: "/").first.map { $0.allSatisfy { $0.isNumber || $0 == "." } } == true
        if isAddress {
            guard isWellFormedAddress(t) else { continue }
        } else {
            if let slash = t.firstIndex(of: "/") { t = String(t[..<slash]) }
            if let colon = t.firstIndex(of: ":") { t = String(t[..<colon]) }
            while t.hasPrefix("*") || t.hasPrefix(".") { t.removeFirst() }
            guard t.range(of: #"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$"#, options: .regularExpression) != nil else { continue }
        }
        if !t.isEmpty, !out.contains(t) { out.append(t) }
    }
    return out
}

/// What a direct rule names. `exact`: host names, IP addresses and CIDRs, as `ruleTargets`. `suffixes`: what
/// was written as "*.example.com" or ".ir", every name under that domain (and the domain itself).
func directTargets(_ text: String) -> (exact: [String], suffixes: [String]) {
    var exact: [String] = [], suffixes: [String] = []
    for raw in text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace }) {
        guard let t = ruleTargets(String(raw)).first else { continue }
        var name = raw.lowercased()
        if let scheme = name.range(of: "://") { name = String(name[scheme.upperBound...]) }
        let isName = t.range(of: #"^[a-z0-9.-]*[a-z][a-z0-9.-]*$"#, options: .regularExpression) != nil
        if isName, name.hasPrefix("*") || name.hasPrefix(".") {
            if !suffixes.contains(t) { suffixes.append(t) }
        } else if !exact.contains(t) {
            exact.append(t)
        }
    }
    return (exact, suffixes)
}

/// A rule's addresses as they are kept and shown: one each, suffixes of a direct rule as "*.example.com".
func ruleTargetList(_ text: String, direct: Bool) -> [String] {
    guard direct else { return ruleTargets(text) }
    let d = directTargets(text)
    return d.exact + d.suffixes.map { "*." + $0 }
}

/// An IPv4 or IPv6 address, or a range of one, that pf takes: one that is not (300.1.1.1, 1.2.3.4/40) would make
/// the helper's whole table fail to load, and not one rule would be in force.
func isWellFormedAddress(_ t: String) -> Bool {
    let parts = t.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
    var v4 = in_addr(), v6 = in6_addr()
    let isV4 = inet_pton(AF_INET, parts[0], &v4) == 1
        && !parts[0].split(separator: ".").contains { $0.count > 1 && $0.hasPrefix("0") }  // as the helper: no 010
    guard isV4 || !parts[0].contains(".") && inet_pton(AF_INET6, parts[0], &v6) == 1 else { return false }
    guard parts.count == 2 else { return true }
    guard (1...3).contains(parts[1].count), parts[1].allSatisfy(\.isASCII), parts[1].allSatisfy(\.isNumber),
          let len = Int(parts[1]) else { return false }
    return len <= (isV4 ? 32 : 128)
}

/// The rules in force as the firewall helper reads them (`rules-set`, on stdin): the trusted network, then one
/// line per address of every rule that is on. Sorted, so the same rules always give the same text.
func rulesConfig(rules: [BlockRule], network: TrustedNetwork) -> String {
    func fits(_ s: String, _ pattern: String) -> Bool { s.range(of: pattern, options: .regularExpression) != nil }
    var lines: [String] = []
    if fits(network.vpnPrefix, #"^[0-9A-Fa-f.:]{1,40}$"#) { lines.append("vpn \(network.vpnPrefix)") }
    if fits(network.dhcpDomain, #"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$"#) { lines.append("domain \(network.dhcpDomain)") }
    if fits(network.dhcpServerPrefix, #"^[0-9A-Fa-f.:]{1,40}$"#) { lines.append("server \(network.dhcpServerPrefix)") }
    let on = rules.filter(\.enabled), blocking = on.filter { !$0.isDirect }
    let always = Set(blocking.filter(\.always).flatMap { ruleTargets($0.targets) })
    let guarded = Set(blocking.filter { !$0.always }.flatMap { ruleTargets($0.targets) }).subtracting(always)
    lines += always.sorted().map { "always \($0)" } + guarded.sorted().map { "guarded \($0)" }
    let direct = on.filter(\.isDirect).map { directTargets($0.targets) }
    lines += Set(direct.flatMap(\.exact)).sorted().map { "direct \($0)" }
    lines += Set(direct.flatMap(\.suffixes)).sorted().map { "suffix \($0)" }
    return lines.joined(separator: "\n") + "\n"
}

/// What the helper last decided (its state file): "trusted VPN utun6" or "untrusted".
func parseRulesState(_ text: String) -> TrustedInterface? {
    let parts = text.split(whereSeparator: \.isWhitespace).map(String.init)
    guard parts.count == 3, parts[0] == "trusted" else { return nil }
    return TrustedInterface(name: parts[2], kind: parts[1])
}

/// What the helper last did for the direct rules (its direct-state file): "on en0 12" or "idle".
func parseDirectState(_ text: String) -> DirectState? {
    let parts = text.split(whereSeparator: \.isWhitespace).map(String.init)
    guard parts.count == 3, parts[0] == "on", let n = Int(parts[2]) else { return nil }
    return DirectState(interface: parts[1], count: n)
}

/// One line for Settings and the menu: what the rules are doing now.
func rulesSummary(rules: [BlockRule], network: TrustedNetwork, trusted: TrustedInterface?, direct: DirectState? = nil) -> String {
    let on = rules.filter(\.enabled)
    guard !on.isEmpty else { return "No rules are on." }
    let blocking = on.filter { !$0.isDirect }
    let guarded = blocking.filter { !$0.always }.map(\.name), always = blocking.filter(\.always).map(\.name)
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
    let directNames = on.filter(\.isDirect).map(\.name).joined(separator: ", ")
    if !directNames.isEmpty {
        if let d = direct {
            parts.append("\(directNames): direct (\(d.count) address\(d.count == 1 ? "" : "es") around the VPN, \(d.interface))")
        } else {
            parts.append("\(directNames): direct once a VPN is up")
        }
    }
    return parts.joined(separator: " · ")
}
