import Foundation

func runRulesTests() {
    let net = TrustedNetwork(vpnPrefix: "10.8.", dhcpDomain: "corp.example.com", dhcpServerPrefix: "172.20.")

    // What a rule names.
    checkEqual(ruleTargets("Example.com, https://api.example.com/v1  *.Sub.example.com\n.dot.example.com host.example.com:8443"),
               ["example.com", "api.example.com", "sub.example.com", "dot.example.com", "host.example.com"], "host names")
    checkEqual(ruleTargets("203.0.113.0/24 203.0.113.7 2001:db8::/48 2001:db8::1"),
               ["203.0.113.0/24", "203.0.113.7", "2001:db8::/48", "2001:db8::1"], "addresses and ranges as they are")
    checkEqual(ruleTargets("a.example.com a.example.com"), ["a.example.com"], "each once")
    checkEqual(ruleTargets("300.1.1.1 1.2.3.4/40 1.2.3 dead:beef 2001:db8::/129 010.1.1.1 203.0.113.9/32 ::1"),
               ["203.0.113.9/32", "::1"], "addresses pf would refuse are left out")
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

    // Direct rules: around the VPN.
    let d = directTargets("*.ir .Example.org https://*.shop.example.com/x site.example.com 203.0.113.0/24 2001:db8::1 *.ir")
    checkEqual(d.exact, ["site.example.com", "203.0.113.0/24", "2001:db8::1"], "direct: names and addresses")
    checkEqual(d.suffixes, ["ir", "example.org", "shop.example.com"], "direct: suffixes, each once")
    checkEqual(directTargets("*.203.0.113.7 * . *.").suffixes, [], "an address or nothing is not a suffix")
    checkEqual(ruleTargetList("*.ir a.example.com", direct: true), ["a.example.com", "*.ir"], "kept with the star")
    checkEqual(ruleTargetList("*.ir a.example.com", direct: false), ["ir", "a.example.com"], "a blocking rule has no suffixes")
    let iran = BlockRule(name: "Iran", enabled: true, always: false, targets: "*.ir\nsite.example.com 203.0.113.0/24", direct: true)
    checkEqual(rulesConfig(rules: [ads, iran], network: TrustedNetwork()),
               "always a.example.com\nalways ads.example.com\ndirect 203.0.113.0/24\ndirect site.example.com\nsuffix ir\n",
               "direct rules are not blocked")
    var iranOff = iran
    iranOff.enabled = false
    checkEqual(rulesConfig(rules: [iranOff], network: TrustedNetwork()), "\n", "a direct rule that is off")
    let old = try? JSONDecoder().decode([BlockRule].self, from: Data(#"[{"name":"A","enabled":true,"always":true,"targets":"a.example.com"}]"#.utf8))
    checkEqual(old?.first?.isDirect, false, "rules saved before direct existed still load")
    let ripe = #"{"data":{"resources":{"asn":["1"],"ipv4":["203.0.113.0/24","198.51.100.0-198.51.100.9","x; rm"],"ipv6":["2001:db8::/32"]}}}"#
    checkEqual(countryRanges(fromRIPE: Data(ripe.utf8)), ["203.0.113.0/24", "2001:db8::/32"], "a country's ranges, only well formed ones")
    checkEqual(countryRanges(fromRIPE: Data("<html>".utf8)), [], "not an answer")
    checkEqual(parseDirectState("on en0 12\n"), DirectState(interface: "en0", count: 12), "direct state")
    checkEqual(parseDirectState("idle\n"), nil, "no VPN up")
    checkEqual(rulesSummary(rules: [trace, iran], network: net, trusted: nil, direct: DirectState(interface: "en0", count: 1)),
               "Trace: always blocked · Iran: direct (1 address around the VPN, en0)", "direct in the status line")
    checkEqual(rulesSummary(rules: [iran], network: net, trusted: nil), "Iran: direct once a VPN is up", "direct without a VPN")
}
