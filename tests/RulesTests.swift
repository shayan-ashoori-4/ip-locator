import Foundation

func runRulesTests() {
    let net = TrustedNetwork(vpnPrefix: "10.8.", dhcpDomain: "corp.example.com", dhcpServerPrefix: "172.20.")

    // What a rule names.
    checkEqual(ruleTargets("Example.com, https://api.example.com/v1  *.Sub.example.com\n.dot.example.com host.example.com:8443"),
               ["example.com", "api.example.com", "sub.example.com", "dot.example.com", "host.example.com"], "host names")
    checkEqual(ruleTargets("203.0.113.0/24 203.0.113.7 2001:db8::/48 2001:db8::1"),
               ["203.0.113.0/24", "203.0.113.7", "2001:db8::/48", "2001:db8::1"], "addresses and ranges as they are")
    checkEqual(ruleTargets("a.example.com a.example.com"), ["a.example.com"], "each once")
    checkEqual(ruleTargets("bad_name! $(rm) ; --flag"), [], "nothing that is not a host name")
    checkEqual(ruleTargets(""), [], "empty")
    check(ruleTargets(claudePresetTargets).contains("api.anthropic.com"), "the preset has host names")
    check(ruleTargets(claudePresetTargets).contains("160.79.104.0/21"), "the preset has ranges")

    // What the helper is handed.
    let api = BlockRule(name: "API", enabled: true, always: false, targets: "b.example.com 203.0.113.0/24\na.example.com")
    let ads = BlockRule(name: "Ads", enabled: true, always: true, targets: "ads.example.com a.example.com")
    let offRule = BlockRule(name: "Off", enabled: false, always: true, targets: "off.example.com")
    checkEqual(rulesConfig(rules: [api, ads, offRule], network: net),
               "vpn 10.8.\ndomain corp.example.com\nserver 172.20.\nalways a.example.com\nalways ads.example.com\n"
               + "guarded 203.0.113.0/24\nguarded b.example.com\n", "sorted; always wins; rules that are off left out")
    checkEqual(rulesConfig(rules: [offRule], network: net), "vpn 10.8.\ndomain corp.example.com\nserver 172.20.\n",
               "no rule on: no addresses (the helper then removes the rules)")
    checkEqual(rulesConfig(rules: [ads], network: TrustedNetwork(vpnPrefix: "10.8. x", dhcpDomain: "bad domain", dhcpServerPrefix: "")),
               "always a.example.com\nalways ads.example.com\n", "a trusted network that is not well formed is left out")

    // What the helper answers.
    checkEqual(parseRulesState("trusted VPN utun6\n"), TrustedInterface(name: "utun6", kind: "VPN"), "trusted")
    checkEqual(parseRulesState("trusted Wi-Fi en0"), TrustedInterface(name: "en0", kind: "Wi-Fi"), "trusted Wi-Fi")
    checkEqual(parseRulesState("untrusted\n"), nil, "untrusted")
    checkEqual(parseRulesState(""), nil, "no state yet")

    // The status line.
    let claude = BlockRule(name: "Claude", enabled: true, always: false, targets: "claude.ai")
    let trace = BlockRule(name: "Trace", enabled: true, always: true, targets: "t.example.com")
    checkEqual(rulesSummary(rules: [claude, trace], network: net, trusted: TrustedInterface(name: "utun6", kind: "VPN")),
               "Claude: allowed (VPN, utun6) · Trace: always blocked", "trusted")
    checkEqual(rulesSummary(rules: [claude], network: net, trusted: nil), "Claude: blocked (not on the trusted network)", "not trusted")
    checkEqual(rulesSummary(rules: [claude], network: TrustedNetwork(), trusted: nil), "Claude: blocked (no trusted network set)",
               "nothing set")
    var off = claude
    off.enabled = false
    checkEqual(rulesSummary(rules: [off], network: net, trusted: nil), "No rules are on.", "all off")
}
