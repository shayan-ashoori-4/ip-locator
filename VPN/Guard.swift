import Foundation

/// What IP Guard does with a check's answer.
enum GuardAction: Equatable {
    case open        // let everything out
    case block       // the exit IP is in Iran: block the internet
    case vpnOnly     // an Iranian network with a VPN up: keep the block, only VPN traffic gets out
    case closeApps   // the exit IP is in Iran: close the chosen apps
}

/// `exitCountry` is where traffic comes out (through the VPN or proxy, if one is on); `directCountry` is
/// where the network itself is, without them (nil when not known). On an Iranian network the block stays
/// on even while a VPN works: then a VPN that drops, or a connection opened before it came up, cannot leak.
func guardAction(mode: String, exitCountry: String, directCountry: String?) -> GuardAction {
    let exitIran = exitCountry.uppercased() == "IR"
    if mode == "apps" { return exitIran ? .closeApps : .open }
    if exitIran { return .block }
    return directCountry?.uppercased() == "IR" ? .vpnOnly : .open
}

/// The network itself from a networkSignature(): its Wi-Fi and Ethernet interfaces (en*), without tunnels or
/// proxy settings, so it is the same with the VPN on or off.
func physicalNetworkKey(_ signature: String) -> String {
    signature.split(separator: ";").filter { part in
        guard let name = part.split(separator: "=").first, name.hasPrefix("en") else { return false }
        return name.dropFirst(2).allSatisfy(\.isNumber)
    }.joined(separator: ";")
}

/// Whether an interface's address belongs in a networkSignature(). Virtual machine and container networks
/// (bridge*, vmenet*: OrbStack, Docker, UTM, Parallels, Internet Sharing) and Apple's local-only links
/// (AirDrop awdl*/llw*, ap*, anpi*) only reach this Mac's own VMs and nearby devices: they never change the
/// public IP, and some come and go every few seconds, which would pause the internet each time.
func countsForNetworkSignature(_ interface: String) -> Bool {
    let local = ["lo", "bridge", "vmenet", "awdl", "llw", "ap", "anpi"]
    return !local.contains { interface.hasPrefix($0) && interface.dropFirst($0.count).allSatisfy(\.isNumber) }
}

/// Addresses a VPN sends around its tunnel: host routes (`netstat -rn -f inet`) through the router of the
/// Wi-Fi or Ethernet default route. They have to stay open, or the VPN's own excluded services break.
func vpnExcludedHosts(routes: String) -> [String] {
    let rows = routes.split(separator: "\n").map { $0.split(whereSeparator: \.isWhitespace).map(String.init) }
    guard let router = rows.first(where: { $0.count >= 4 && $0[0] == "default" && $0[3].hasPrefix("en") })?[1] else { return [] }
    var hosts: [String] = []
    for r in rows where r.count >= 4 && r[0] != "default" && r[1] == router {
        let dest = r[0].hasSuffix("/32") ? String(r[0].dropLast(3)) : r[0]
        guard r[0].hasSuffix("/32") || (!r[0].contains("/") && r[2].contains("H")) else { continue }
        let octets = dest.split(separator: ".")
        guard octets.count == 4, octets.allSatisfy({ UInt8($0) != nil }) else { continue }
        if !hosts.contains(dest) { hosts.append(dest) }
    }
    return hosts
}

/// The JSON of a raw HTTP reply from ip-api.com, when it is a 200 with status "success".
func ipAPIFields(httpResponse data: Data) -> [String: Any]? {
    let text = String(decoding: data, as: UTF8.self)
    guard let statusLine = text.split(separator: "\r\n", maxSplits: 1).first,
          statusLine.hasPrefix("HTTP/"), statusLine.split(separator: " ").dropFirst().first == "200",
          let head = text.range(of: "\r\n\r\n") else { return nil }
    let body = Data(text[head.upperBound...].utf8)
    guard let j = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
          (j["status"] as? String) == "success" else { return nil }
    return j
}

/// The Mac's own IPv4 address on the local network (Wi-Fi or Ethernet, en0 first), from a networkSignature():
/// never a VPN tunnel's address, nor a self-assigned 169.254.x.x one.
func localIPv4(signature: String) -> String? {
    let entries = physicalNetworkKey(signature).split(separator: ";").compactMap { part -> (String, String)? in
        let kv = part.split(separator: "=", maxSplits: 1).map(String.init)
        return kv.count == 2 && !kv[1].hasPrefix("169.254.") ? (kv[0], kv[1]) : nil
    }
    return (entries.first { $0.0 == "en0" } ?? entries.first)?.1
}

// MARK: - VPN programs and their servers

/// Proxy and tunnel VPN cores known by name: the start of the program's file name, as `lsof -c` matches
/// (v2rayN runs xray, or sing-box for its TUN mode).
let vpnCores = ["xray", "v2ray", "sing-box", "mihomo", "clash", "hysteria", "tuic", "naive", "trojan",
                "sslocal", "ss-local", "brook", "tun2socks", "Hiddify", "HiddifyCli", "v2box", "openvpn", "wireguard-go"]

/// The Network Extension kinds that carry VPN traffic to a server: packet tunnels (most VPN apps: V2Box, Happ,
/// WireGuard, Outline, …) and app proxies. Content filters and DNS proxies are not VPNs.
let vpnProviderTypes: Set<String> = ["com.apple.networkextension.packet-tunnel", "com.apple.networkextension.app-proxy"]

/// The extension bundle a program runs from (`…/X.appex` or `…/X.systemextension`), or nil.
func extensionBundle(ofExecutable path: String) -> String? {
    for ext in [".appex/", ".systemextension/"] {
        if let r = path.range(of: ext, options: .backwards) { return String(path[..<r.upperBound].dropLast()) }
    }
    return nil
}

/// Whether an extension's Info.plist makes it a VPN: an app extension at a VPN extension point, or a system
/// extension that provides a VPN class.
func isVPNExtension(infoPlist p: [String: Any]) -> Bool {
    if let point = (p["NSExtension"] as? [String: Any])?["NSExtensionPointIdentifier"] as? String {
        return vpnProviderTypes.contains(point)
    }
    let classes = ((p["NetworkExtension"] as? [String: Any])?["NEProviderClasses"] as? [String: Any])?.keys
    return classes?.contains { vpnProviderTypes.contains($0) } ?? false
}

/// Whether a program is a VPN core known by name.
func isVPNCore(executable path: String) -> Bool {
    let name = (path as NSString).lastPathComponent
    return vpnCores.contains { name.hasPrefix($0) }
}

/// Remote addresses in `lsof -F n` output: "n10.0.0.2:5000->1.2.3.4:443" gives 1.2.3.4. Loopback and
/// link-local addresses are left out, and each address comes once.
func lsofRemoteAddresses(_ out: String) -> [String] {
    var addrs: [String] = []
    for line in out.split(separator: "\n") where line.hasPrefix("n") && line.contains("->") {
        guard let remote = line.components(separatedBy: "->").last else { continue }  // "1.2.3.4:443" or "[::1]:443"
        var host = remote
        if host.hasPrefix("["), let end = host.firstIndex(of: "]") {
            host = String(host[host.index(after: host.startIndex)..<end])
        } else if let colon = host.lastIndex(of: ":") {
            host = String(host[..<colon])
        }
        var a4 = in_addr(), a6 = in6_addr()
        guard inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1,
              !host.hasPrefix("127."), host != "::1", !host.lowercased().hasPrefix("fe80") else { continue }
        if !addrs.contains(host) { addrs.append(host) }
    }
    return addrs
}

/// How many addresses IP Guard remembers for one host name.
let maxRememberedAddresses = 16

/// The addresses to keep for a host name: the ones it resolved to now first, then those it had before, each once,
/// at most `limit`. A name can resolve differently on each network (a sign-in page behind a CDN answers one set
/// on one Wi-Fi and another set through the VPN), and a lookup right after a network change often fails or comes
/// from the network before. Keeping every recent answer open means the sign-in reaches its page on the first try.
func rememberedAddresses(now: [String], before: [String], limit: Int = maxRememberedAddresses) -> [String] {
    var out: [String] = []
    for a in now + before where !out.contains(a) { out.append(a) }
    return Array(out.prefix(limit))
}
