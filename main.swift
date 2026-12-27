// IP Guard: keeps the Mac from going online with an Iranian IP, connects the VPN, and shows the public IP.
import Cocoa
import Network
import LocalAuthentication
import UserNotifications

struct Geo {
    var ip: String
    var countryCode: String
    var country: String
    var city: String
    var isp: String
}

// MARK: - Network helpers

/// A fresh ephemeral session per check, so a VPN/proxy switch is never hidden by a reused connection.
func fetchJSON(_ urlString: String, timeout: TimeInterval = 6) async -> [String: Any]? {
    guard let data = await fetchData(urlString, timeout: timeout) else { return nil }
    return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
}

func fetchData(_ urlString: String, timeout: TimeInterval = 6) async -> Data? {
    guard let url = URL(string: urlString) else { return nil }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.timeoutIntervalForRequest = timeout
    cfg.timeoutIntervalForResource = timeout
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    let session = URLSession(configuration: cfg)
    defer { session.invalidateAndCancel() }
    guard let (data, resp) = try? await session.data(from: url),
          let http = resp as? HTTPURLResponse, http.statusCode == 200 else { return nil }
    return data
}

/// While blocked: the IP, and the location when the service gives it, from the services the block leaves
/// open (the others can hang until they time out). ip-api.com first: it answers both in one request and
/// allows the most (45 a minute); the others limit free use and stop answering when asked too often.
func fetchOwnIPOpen() async -> (ip: String, geo: Geo?)? {
    if let j = await fetchJSON("http://ip-api.com/json/?fields=status,query,countryCode,country,city,isp", timeout: 4),
       (j["status"] as? String) == "success", let ip = j["query"] as? String, let code = j["countryCode"] as? String {
        return (ip, Geo(ip: ip, countryCode: code, country: j["country"] as? String ?? countryName(code),
                        city: j["city"] as? String ?? "", isp: j["isp"] as? String ?? ""))
    }
    if let d = await fetchData("https://ifconfig.me/ip", timeout: 4),
       let ip = String(data: d, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), isIPLiteral(ip) {
        return (ip, nil)
    }
    if let j = await fetchJSON("https://api.ipapi.is/", timeout: 4), let ip = j["ip"] as? String {
        let name = j["country"] as? String ?? ""
        return (ip, countryCode(name).map { Geo(ip: ip, countryCode: $0, country: name, city: j["city"] as? String ?? "", isp: "") })
    }
    return nil
}

/// Where the network itself is: ip-api.com asked over Wi-Fi or Ethernet directly, around any VPN tunnel and
/// the system proxy. IP Guard leaves ip-api.com open, so this works while it blocks, too.
func fetchDirectGeo() async -> Geo? {
    for type in [NWInterface.InterfaceType.wifi, .wiredEthernet] {
        if let g = await directGeo(over: type) { return g }
    }
    return nil
}

private func directGeo(over type: NWInterface.InterfaceType) async -> Geo? {
    let params = NWParameters.tcp
    params.requiredInterfaceType = type
    params.preferNoProxies = true
    let conn = NWConnection(host: "ip-api.com", port: 80, using: params)
    let q = DispatchQueue(label: "direct-geo")
    return await withCheckedContinuation { (cont: CheckedContinuation<Geo?, Never>) in
        var done = false
        var got = Data()
        func finish(_ g: Geo?) {
            guard !done else { return }
            done = true
            conn.cancel()
            cont.resume(returning: g)
        }
        func receive() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { data, _, complete, error in
                if let data { got.append(data) }
                if complete || error != nil {
                    guard let j = ipAPIFields(httpResponse: got), let ip = j["query"] as? String,
                          let code = j["countryCode"] as? String else { finish(nil); return }
                    finish(Geo(ip: ip, countryCode: code, country: j["country"] as? String ?? countryName(code),
                               city: j["city"] as? String ?? "", isp: j["isp"] as? String ?? ""))
                } else {
                    receive()
                }
            }
        }
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let req = "GET /json/?fields=status,query,countryCode,country,city,isp HTTP/1.1\r\nHost: ip-api.com\r\n"
                    + "User-Agent: IPGuard\r\nConnection: close\r\n\r\n"
                conn.send(content: Data(req.utf8), completion: .contentProcessed { _ in })
                receive()
            case .failed, .waiting, .cancelled: finish(nil)  // waiting: no interface of this type
            default: break
            }
        }
        q.asyncAfter(deadline: .now() + 5) { finish(nil) }
        conn.start(queue: q)
    }
}

/// `netstat -rn -f inet`, for the addresses a VPN sends around its tunnel.
func routeTable() -> String {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/netstat")
    p.arguments = ["-rn", "-f", "inet"]
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return "" }
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return String(decoding: data, as: UTF8.self)
}

func fetchPublicIP() async -> String? {
    for u in ["https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"] {
        if let d = await fetchData(u, timeout: 5),
           let s = String(data: d, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !s.isEmpty, s.count < 46 {
            return s
        }
    }
    return nil
}

func countryName(_ code: String) -> String {
    Locale(identifier: "en_US").localizedString(forRegionCode: code) ?? code
}

func fetchGeo(ip: String, onlyOpen: Bool = false) async -> Geo? {
    if !onlyOpen, let j = await fetchJSON("https://ipwho.is/\(ip)"), (j["success"] as? Bool) == true {
        let conn = j["connection"] as? [String: Any]
        let code = j["country_code"] as? String ?? ""
        return Geo(ip: ip, countryCode: code,
                   country: j["country"] as? String ?? countryName(code),
                   city: j["city"] as? String ?? "",
                   isp: (conn?["isp"] as? String) ?? (conn?["org"] as? String) ?? "")
    }
    if let j = await fetchJSON("https://ipinfo.io/\(ip)/json"), let code = j["country"] as? String {
        var org = j["org"] as? String ?? ""
        if org.hasPrefix("AS"), let sp = org.firstIndex(of: " ") { org = String(org[org.index(after: sp)...]) }
        return Geo(ip: ip, countryCode: code, country: countryName(code),
                   city: j["city"] as? String ?? "", isp: org)
    }
    // These two have addresses of their own, so they also answer while the internet is blocked.
    if let j = await fetchJSON("https://api.ipapi.is/?q=\(ip)"), let name = j["country"] as? String,
       let code = countryCode(name) {
        var asn = j["asn"] as? String ?? ""
        if asn.hasPrefix("AS"), let sp = asn.firstIndex(of: " ") { asn = String(asn[asn.index(after: sp)...]) }
        return Geo(ip: ip, countryCode: code, country: name, city: j["city"] as? String ?? "", isp: asn)
    }
    if let j = await fetchJSON("http://ip-api.com/json/\(ip)?fields=status,countryCode,country,city,isp"),
       (j["status"] as? String) == "success", let code = j["countryCode"] as? String {
        return Geo(ip: ip, countryCode: code, country: j["country"] as? String ?? countryName(code),
                   city: j["city"] as? String ?? "", isp: j["isp"] as? String ?? "")
    }
    return nil
}

/// "United Kingdom" → "GB". Any name with "Iran" in it is IR, whatever the service calls it.
func countryCode(_ name: String) -> String? {
    if name.lowercased().contains("iran") { return "IR" }
    let en = Locale(identifier: "en_US")
    return Locale.Region.isoRegions.first { en.localizedString(forRegionCode: $0.identifier) == name }?.identifier
}

/// Iran's filter answers DNS queries for blocked sites with its own addresses (10.10.34.x). DNS stays
/// open while the internet is blocked, so this tells an Iranian network apart even when nothing else answers.
func iranianDNSFilter() -> Bool {
    ["facebook.com", "twitter.com", "youtube.com"].contains { host in
        resolveAddresses(host).contains { $0.hasPrefix("10.10.34.") }
    }
}

/// The country of every IP seen in the last day. Going back to a network seen before (the office
/// Wi-Fi) decides at once, without asking a lookup service that may be blocked or rate limited.
func cachedGeo(_ ip: String) -> Geo? {
    guard let e = (UserDefaults.standard.dictionary(forKey: "geoCache") as? [String: [String: Any]])?[ip],
          let t = e["time"] as? Double, Date().timeIntervalSince1970 - t < 86400,
          let code = e["code"] as? String else { return nil }
    return Geo(ip: ip, countryCode: code, country: e["country"] as? String ?? countryName(code),
               city: e["city"] as? String ?? "", isp: e["isp"] as? String ?? "")
}

func cacheGeo(_ g: Geo) {
    let d = UserDefaults.standard
    var c = d.dictionary(forKey: "geoCache") as? [String: [String: Any]] ?? [:]
    let now = Date().timeIntervalSince1970
    c = c.filter { now - (($0.value["time"] as? Double) ?? 0) < 86400 }
    c[g.ip] = ["code": g.countryCode, "country": g.country, "city": g.city, "isp": g.isp, "time": now]
    d.set(c, forKey: "geoCache")
}

func flag(_ code: String) -> String {
    guard code.count == 2 else { return "🌐" }
    return code.uppercased().unicodeScalars
        .compactMap { UnicodeScalar(127397 + $0.value) }
        .map { String($0) }.joined()
}

/// A tunnel interface (utun/ppp/ipsec/tun) with an IPv4 address usually means a VPN is up.
func vpnInterfaceUp() -> Bool {
    var ifap: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifap) == 0, let first = ifap else { return false }
    defer { freeifaddrs(ifap) }
    var p: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = p {
        let name = String(cString: cur.pointee.ifa_name)
        let flags = Int32(cur.pointee.ifa_flags)
        if let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET),
           flags & IFF_UP != 0,
           ["utun", "ppp", "ipsec", "tun", "tap"].contains(where: { name.hasPrefix($0) }) {
            return true
        }
        p = cur.pointee.ifa_next
    }
    return false
}

func systemProxyOn() -> Bool {
    guard let s = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else { return false }
    return ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable"]
        .contains { (s[$0] as? Int) == 1 }
}

/// Download and upload speed on the real network interfaces (Wi-Fi, Ethernet, USB tethering: en*).
/// VPN tunnels are skipped: their traffic is already counted on the interface it leaves through.
final class Throughput {
    private var last: [String: (rx: UInt32, tx: UInt32)] = [:]
    private var lastTime = Date()
    private(set) var down: Double = 0  // bytes per second
    private(set) var up: Double = 0
    private(set) var ready = false

    func sample() {
        var now: [String: (rx: UInt32, tx: UInt32)] = [:]
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return }
        defer { freeifaddrs(ifap) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            let name = String(cString: cur.pointee.ifa_name)
            if name.hasPrefix("en"), let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK),
               let data = cur.pointee.ifa_data {
                let d = data.assumingMemoryBound(to: if_data.self).pointee
                now[name] = (d.ifi_ibytes, d.ifi_obytes)
            }
            p = cur.pointee.ifa_next
        }
        let t = Date()
        let dt = t.timeIntervalSince(lastTime)
        if !last.isEmpty, dt > 0.2 {
            var rx: UInt64 = 0, tx: UInt64 = 0
            for (name, v) in now {
                guard let o = last[name] else { continue }
                rx += UInt64(v.rx &- o.rx)  // the counters are 32-bit and wrap around
                tx += UInt64(v.tx &- o.tx)
            }
            down = Double(rx) / dt
            up = Double(tx) / dt
            ready = true
        }
        last = now
        lastTime = t
    }
}


// MARK: - Network changes and VPN servers

/// Address-lookup services that have addresses of their own (not shared CDN addresses). They stay
/// reachable while the internet is blocked, so the guard can still see which IP the Mac has.
let lookupHosts = "ifconfig.me ipinfo.io api.ipapi.is ip-api.com"

/// Whether each extension bundle seen is a VPN (its Info.plist read once).
private var vpnBundleCache: [String: Bool] = [:]
private let vpnBundleLock = NSLock()

/// Programs running now that are VPN clients, by process id: any app's VPN extension (macOS Network
/// Extension: packet tunnel or app proxy, as an app extension or a system extension), or a VPN core known
/// by name. Their servers stay reachable while the internet is blocked, so any VPN can connect.
func vpnProcessIDs() -> [Int32] {
    var pids = [Int32](repeating: 0, count: Int(proc_listallpids(nil, 0)) + 256)
    let count = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size)))
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    var out: [Int32] = []
    for pid in pids.prefix(max(0, min(count, pids.count))) where pid > 0 {
        guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { continue }
        let exe = String(cString: path)
        if isVPNCore(executable: exe) { out.append(pid); continue }
        guard let bundle = extensionBundle(ofExecutable: exe) else { continue }
        vpnBundleLock.lock()
        let known = vpnBundleCache[bundle]
        vpnBundleLock.unlock()
        let isVPN = known ?? {
            let plist = NSDictionary(contentsOfFile: bundle + "/Contents/Info.plist") as? [String: Any] ?? [:]
            let v = isVPNExtension(infoPlist: plist)
            vpnBundleLock.lock(); vpnBundleCache[bundle] = v; vpnBundleLock.unlock()
            return v
        }()
        if isVPN { out.append(pid) }
    }
    return out
}

/// Remote addresses those programs are connected (or connecting) to right now. Through the firewall helper,
/// as root, when it is installed: VPN extensions and TUN-mode cores often run as root, and lsof shows a user
/// only their own processes. Otherwise lsof as this user.
func vpnServerAddresses(pids: [Int32]) -> [String] {
    guard !pids.isEmpty else { return [] }
    let ids = pids.map(String.init)
    if helperUpToDate() {
        let r = runHelper(["connections"] + ids)
        if r.ok { return lsofRemoteAddresses(r.out) }
    }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
    p.arguments = ["-nP", "-i", "-a", "-p", ids.joined(separator: ","), "-F", "n"]
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return [] }
    let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    return lsofRemoteAddresses(out)
}

/// How the Mac is connected right now: interfaces with their IPv4 addresses, and the system proxy.
/// When this changes, traffic may be leaving another way (Wi-Fi switch, VPN or its proxy on or off).
func networkSignature() -> String {
    var parts: [String] = []
    var ifap: UnsafeMutablePointer<ifaddrs>?
    if getifaddrs(&ifap) == 0, let first = ifap {
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            let name = String(cString: cur.pointee.ifa_name)
            if let a = cur.pointee.ifa_addr, a.pointee.sa_family == UInt8(AF_INET),
               Int32(cur.pointee.ifa_flags) & IFF_UP != 0, countsForNetworkSignature(name) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                getnameinfo(a, socklen_t(a.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
                parts.append("\(name)=\(String(cString: host))")
            }
            p = cur.pointee.ifa_next
        }
        freeifaddrs(ifap)
    }
    if let s = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
        for k in ["HTTPEnable", "HTTPProxy", "HTTPPort", "HTTPSEnable", "HTTPSProxy", "HTTPSPort",
                  "SOCKSEnable", "SOCKSProxy", "SOCKSPort", "ProxyAutoConfigEnable", "ProxyAutoConfigURLString"] {
            if let v = s[k] { parts.append("\(k)=\(v)") }
        }
    }
    return parts.sorted().joined(separator: ";")
}

// MARK: - Apps to close while the IP is in Iran

struct AppInfo {
    let id: String
    let name: String
    let url: URL
}

/// Apps in the usual folders, plus any app running now, sorted by name.
func installedApps() -> [AppInfo] {
    let fm = FileManager.default
    var dirs = ["/Applications", "/System/Applications", "/System/Applications/Utilities",
                NSHomeDirectory() + "/Applications"]
    // One level of plain folders inside /Applications (Utilities, vendor folders).
    for d in (try? fm.contentsOfDirectory(atPath: "/Applications")) ?? [] where !d.hasSuffix(".app") && !d.hasPrefix(".") {
        dirs.append("/Applications/" + d)
    }
    var seen = Set<String>()
    var out: [AppInfo] = []
    func add(_ url: URL) {
        guard let id = Bundle(url: url)?.bundleIdentifier, !seen.contains(id),
              id != Bundle.main.bundleIdentifier else { return }
        seen.insert(id)
        var name = fm.displayName(atPath: url.path)
        if name.hasSuffix(".app") { name.removeLast(4) }
        out.append(AppInfo(id: id, name: name, url: url))
    }
    for d in dirs {
        for f in (try? fm.contentsOfDirectory(atPath: d)) ?? [] where f.hasSuffix(".app") {
            add(URL(fileURLWithPath: d).appendingPathComponent(f))
        }
    }
    for r in NSWorkspace.shared.runningApplications where r.activationPolicy == .regular {
        if let u = r.bundleURL { add(u) }
    }
    return out.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
}

/// The checklist of apps in Settings, with a search field. Chosen apps are listed first.
final class AppListController: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    let all: [AppInfo]
    var shown: [AppInfo]
    var chosen: Set<String>
    let onChange: (Set<String>) -> Void
    let table = NSTableView()

    init(chosen: Set<String>, onChange: @escaping (Set<String>) -> Void) {
        let apps = installedApps()
        all = apps.filter { chosen.contains($0.id) } + apps.filter { !chosen.contains($0.id) }
        shown = all
        self.chosen = chosen
        self.onChange = onChange
        super.init()
        let col = NSTableColumn(identifier: .init("app"))
        col.resizingMask = .autoresizingMask
        table.addTableColumn(col)
        table.headerView = nil
        table.rowHeight = 26
        table.usesAlternatingRowBackgroundColors = true
        table.selectionHighlightStyle = .none
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.action = #selector(rowClicked)  // clicking the name ticks the box too
    }

    func controlTextDidChange(_ n: Notification) {
        guard let q = (n.object as? NSSearchField)?.stringValue else { return }
        shown = q.isEmpty ? all : all.filter { $0.name.localizedCaseInsensitiveContains(q) }
        table.reloadData()
    }

    func numberOfRows(in tableView: NSTableView) -> Int { shown.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let app = shown[row]
        let box = NSButton(checkboxWithTitle: "", target: self, action: #selector(boxClicked(_:)))
        box.state = chosen.contains(app.id) ? .on : .off
        box.tag = row
        let img = NSWorkspace.shared.icon(forFile: app.url.path)
        img.size = NSSize(width: 18, height: 18)
        let icon = NSImageView(image: img)
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.widthAnchor.constraint(equalToConstant: 18).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 18).isActive = true
        let name = NSTextField(labelWithString: app.name)
        name.lineBreakMode = .byTruncatingTail
        let cell = NSStackView(views: [box, icon, name])
        cell.spacing = 6
        cell.edgeInsets = NSEdgeInsets(top: 0, left: 6, bottom: 0, right: 6)
        return cell
    }

    @objc func boxClicked(_ b: NSButton) { set(row: b.tag, on: b.state == .on) }

    @objc func rowClicked() {
        let row = table.clickedRow
        guard row >= 0, row < shown.count else { return }
        set(row: row, on: !chosen.contains(shown[row].id))
        table.reloadData(forRowIndexes: [row], columnIndexes: [0])
    }

    func set(row: Int, on: Bool) {
        let id = shown[row].id
        if on { chosen.insert(id) } else { chosen.remove(id) }
        onChange(chosen)
    }
}

func notify(_ text: String) {
    guard Bundle.main.bundleIdentifier != nil else { return }
    let center = UNUserNotificationCenter.current()
    center.requestAuthorization(options: [.alert]) { ok, _ in
        guard ok else { return }
        let c = UNMutableNotificationContent()
        c.title = "IP Guard"
        c.body = text
        center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
    }
}

// MARK: - Processes

let shellPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

@discardableResult
func run(_ path: String, _ args: [String], env: [String: String]? = nil) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    if let env { p.environment = env }
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return -1 }
    p.waitUntilExit()
    return p.terminationStatus
}

func processRunning(_ name: String, user: String? = nil) -> Bool {
    run("/usr/bin/pgrep", (user.map { ["-u", $0] } ?? []) + ["-x", name]) == 0
}

/// All processes below `root` in the process tree, with their command names.
func descendants(of root: pid_t) -> [(pid: pid_t, name: String)] {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/ps")
    p.arguments = ["-axo", "pid=,ppid=,comm="]
    let pipe = Pipe()
    p.standardOutput = pipe
    guard (try? p.run()) != nil else { return [] }
    let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    p.waitUntilExit()
    var children: [pid_t: [(pid_t, String)]] = [:]
    for line in out.split(separator: "\n") {
        let f = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard f.count == 3, let pid = pid_t(f[0]), let ppid = pid_t(f[1]) else { continue }
        children[ppid, default: []].append((pid, (String(f[2]) as NSString).lastPathComponent))
    }
    var result: [(pid: pid_t, name: String)] = []
    var stack = [root]
    while let cur = stack.popLast() {
        for (pid, name) in children[cur] ?? [] { result.append((pid, name)); stack.append(pid) }
    }
    return result
}

/// Asks for the admin password once and runs the bundled `iplocator-vpn-root install`: it copies openconnect to a
/// root-owned folder, pins `host`, and installs the helper and its sudoers rule.
/// Returns nil on success, "" if the user cancelled, or an error message.
func installDKHelper(host: String) -> String? {
    let helper = DKPaths.bundled.appendingPathComponent("iplocator-vpn-root").path
    guard FileManager.default.isExecutableFile(atPath: helper) else { return "The VPN files are missing from the app." }
    func lit(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
    let src = """
    do shell script quoted form of \(lit(helper)) & " install " & quoted form of \(lit(NSUserName())) \
    & " " & quoted form of \(lit(host)) \
    with prompt "IP Guard needs your password once, to install the VPN for \(host)." with administrator privileges
    """
    var err: NSDictionary?
    NSAppleScript(source: src)?.executeAndReturnError(&err)
    if let err {
        if (err[NSAppleScript.errorNumber] as? Int) == -128 { return "" }
        return err[NSAppleScript.errorMessage] as? String ?? "Could not install the VPN helper."
    }
    return nil
}

/// Touch ID (or the Mac password), handing back the context it passed: the Secure Enclave key then takes it
/// without asking again.
func touchIDContext(_ reason: String, then done: @escaping (LAContext?, String) -> Void) {
    NSApp.activate(ignoringOtherApps: true)
    let ctx = LAContext()
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
        done(nil, "Touch ID unavailable: \(err?.localizedDescription ?? "unknown")")
        return
    }
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, e in
        DispatchQueue.main.async { done(ok ? ctx : nil, e?.localizedDescription ?? "") }
    }
}

/// Ask for Touch ID (or the Mac password if Touch ID is not available).
func touchID(_ reason: String, then done: @escaping (Bool, String) -> Void) {
    // A menu-bar-only app must be active, or macOS may not show the prompt.
    NSApp.activate(ignoringOtherApps: true)
    let ctx = LAContext()
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
        done(false, "Touch ID unavailable: \(err?.localizedDescription ?? "unknown")")
        return
    }
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, e in
        DispatchQueue.main.async { done(ok, e?.localizedDescription ?? "") }
    }
}


// MARK: - Firewall: block the internet while the IP is in Iran

/// Root-owned copy of firewall.sh, runnable through sudo without a password (see firewall.sh).
/// The app's bundle id before it was renamed IP Guard (settings move over once, and Reset removes them too).
let oldBundleID = "local.iplocator"
let helperPath = "/Library/PrivilegedHelperTools/iplocator-firewall"
let sudoersPath = "/etc/sudoers.d/iplocator"
/// Where the helper keeps the rules of Settings → Rules, and what it decided ("state").
let rulesStateDir = "/var/db/iplocator-rules"

@discardableResult
func runHelper(_ args: [String], input: String? = nil) -> (ok: Bool, out: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
    p.arguments = ["-n", helperPath] + args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    let stdin = input.map { _ in Pipe() }
    if let stdin { p.standardInput = stdin }
    do { try p.run() } catch { return (false, "\(error)") }
    if let stdin, let input {
        // sudo can exit without reading (no sudoers rule): the write must fail, not kill the app with SIGPIPE.
        signal(SIGPIPE, SIG_IGN)
        try? stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
        try? stdin.fileHandleForWriting.close()
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus == 0,
            String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
}

/// The installed helper is the one this build ships, and sudo is allowed to run it.
func helperUpToDate() -> Bool {
    guard let bundled = Bundle.main.url(forResource: "iplocator-firewall", withExtension: nil),
          let a = try? Data(contentsOf: bundled),
          let b = FileManager.default.contents(atPath: helperPath) else { return false }
    return a == b && FileManager.default.fileExists(atPath: sudoersPath)
}

/// Asks for the admin password once and installs the helper and its sudoers rule.
/// Returns nil on success, "" if the user cancelled, or an error message.
func installHelper() -> String? {
    guard let bundled = Bundle.main.path(forResource: "iplocator-firewall", ofType: nil) else {
        return "The firewall helper is missing from the app. Rebuild it with build.sh."
    }
    func lit(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
    let src = """
    do shell script "/bin/bash " & quoted form of \(lit(bundled)) & " install " & quoted form of \(lit(NSUserName())) \
    with prompt "IP Guard needs your password once, so it can block the internet while your IP is in Iran." \
    with administrator privileges
    """
    var err: NSDictionary?
    NSAppleScript(source: src)?.executeAndReturnError(&err)
    if let err {
        if (err[NSAppleScript.errorNumber] as? Int) == -128 { return "" }
        return err[NSAppleScript.errorMessage] as? String ?? "Could not install the firewall helper."
    }
    return helperUpToDate() ? nil : "Could not install the firewall helper."
}

func isIPLiteral(_ s: String) -> Bool {
    var a4 = in_addr(), a6 = in6_addr()
    return inet_pton(AF_INET, s, &a4) == 1 || inet_pton(AF_INET6, s, &a6) == 1
}

/// What IP Guard decides and why, for when something goes wrong: ~/Library/Logs/IP Guard.log.
/// Only in debug mode (Settings → General): a check every few seconds would otherwise keep writing to the disk.
let guardLog = NSHomeDirectory() + "/Library/Logs/IP Guard.log"
func glog(_ line: String) {
    guard UserDefaults.standard.bool(forKey: "debugLog") else { return }
    let stamp = ISO8601DateFormatter().string(from: Date())
    guard let data = "[\(stamp)] \(line)\n".data(using: .utf8) else { return }
    let fm = FileManager.default
    if let size = (try? fm.attributesOfItem(atPath: guardLog))?[.size] as? Int, size > 2_000_000 {
        try? fm.removeItem(atPath: guardLog)  // keep it small
    }
    if !fm.fileExists(atPath: guardLog) { fm.createFile(atPath: guardLog, contents: nil) }
    if let h = FileHandle(forWritingAtPath: guardLog) { h.seekToEndOfFile(); h.write(data); h.closeFile() }
}

/// Like resolveAddresses, but a host name keeps the addresses it had before as well (see rememberedAddresses), and
/// one that does not resolve right now (a new Wi-Fi without DNS yet) still gets those, so it is never silently
/// left out of the block.
func resolveWithCache(_ text: String, wait: TimeInterval = 1.5) -> [String] {
    let d = UserDefaults.standard
    var cache = d.dictionary(forKey: "resolvedHosts") as? [String: [String]] ?? [:]
    let items = text.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
    func isName(_ item: String) -> Bool { !(item.contains("/") || isIPLiteral(item)) }
    // All names at once, waiting `wait` at most: a VPN tunnel that is up but not yet through (its server still
    // blocked) swallows DNS, and the block must not wait for every lookup to time out one after another.
    var answers: [String: [String]] = [:]
    let lock = NSLock(), group = DispatchGroup()
    for name in Set(items.filter(isName)) {
        group.enter()
        DispatchQueue.global().async {
            let addrs = resolveAddresses(name)
            lock.lock(); answers[name] = addrs; lock.unlock()
            group.leave()
        }
    }
    _ = group.wait(timeout: .now() + wait)
    lock.lock(); let got = answers; lock.unlock()
    var out: [String] = []
    for item in items {
        var addrs = isName(item) ? got[item] ?? [] : [item]
        if isName(item) {
            let before = cache[item] ?? []
            if addrs.isEmpty {
                addrs = before
                glog("resolve \(item): \(got[item] == nil ? "no answer in time" : "failed"), using cached \(addrs)")
            } else {
                // Earlier answers stay open too: the same name can resolve to other addresses on another
                // network or through the VPN, and the sign-in may look it up there.
                addrs = rememberedAddresses(now: addrs, before: before)
                cache[item] = addrs
            }
        }
        for a in addrs where !out.contains(a) { out.append(a) }
    }
    d.set(cache, forKey: "resolvedHosts")
    return out
}

/// IPs, CIDRs and host names (resolved now) to keep reachable while blocked.
func resolveAddresses(_ text: String) -> [String] {
    var out: [String] = []
    for item in text.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init) {
        if item.contains("/") || isIPLiteral(item) { out.append(item); continue }
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(item, nil, &hints, &res) == 0, let first = res else { continue }
        defer { freeaddrinfo(res) }
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let cur = p {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(cur.pointee.ai_addr, cur.pointee.ai_addrlen, &host, socklen_t(host.count),
                           nil, 0, NI_NUMERICHOST) == 0 {
                let s = String(cString: host)
                if !s.contains("%"), !out.contains(s) { out.append(s) }
            }
            p = cur.pointee.ai_next
        }
    }
    return out
}

// MARK: - Window

// Window colors, light and dark: they follow the app's appearance (Settings → Appearance).
func dyn(_ dark: NSColor, _ light: NSColor) -> NSColor {
    NSColor(name: nil) { $0.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light }
}
let fgColor = dyn(.white, .black)
let fgSub = dyn(NSColor.white.withAlphaComponent(0.8), NSColor.black.withAlphaComponent(0.7))
let fgDim = dyn(NSColor.white.withAlphaComponent(0.55), NSColor.black.withAlphaComponent(0.45))
let bgColor = dyn(NSColor(white: 0.07, alpha: 0.94), NSColor(white: 0.97, alpha: 0.96))
let borderColor = dyn(NSColor.white.withAlphaComponent(0.12), NSColor.black.withAlphaComponent(0.12))
let chipColor = dyn(NSColor.white.withAlphaComponent(0.12), NSColor.black.withAlphaComponent(0.07))

final class DragView: NSView {
    var onAppearanceChange: (() -> Void)?
    override func mouseDown(with event: NSEvent) { window?.performDrag(with: event) }
    override func viewDidChangeEffectiveAppearance() { onAppearanceChange?() }
}

func iconButton(_ symbol: String, _ tip: String, _ target: AnyObject, _ action: Selector,
                size: CGFloat = 10) -> NSButton {
    let img = NSImage(systemSymbolName: symbol, accessibilityDescription: tip)!
        .withSymbolConfiguration(.init(pointSize: size, weight: .bold))!
    let b = NSButton(image: img, target: target, action: action)
    b.isBordered = false
    b.contentTintColor = fgDim
    b.toolTip = tip
    b.translatesAutoresizingMaskIntoConstraints = false
    b.widthAnchor.constraint(equalToConstant: max(16, size + 6)).isActive = true
    b.heightAnchor.constraint(equalToConstant: max(16, size + 6)).isActive = true
    return b
}

/// An eye button for a password field: shows what is typed (in a plain field in its place) or hides it again.
/// The secure field stays the one the rest of the code reads; typing in either keeps both the same.
final class SecretReveal: NSObject, NSTextFieldDelegate {
    let secure: NSSecureTextField
    let plain = NSTextField()
    let eye = NSButton()
    let view = NSStackView()

    init(_ secure: NSSecureTextField, width: CGFloat) {
        self.secure = secure
        super.init()
        for f in [secure, plain] as [NSTextField] {
            f.translatesAutoresizingMaskIntoConstraints = false
            f.widthAnchor.constraint(equalToConstant: width).isActive = true
            f.delegate = self
        }
        plain.isHidden = true
        eye.isBordered = false
        eye.bezelStyle = .regularSquare
        eye.target = self
        eye.action = #selector(toggle)
        view.orientation = .horizontal
        view.spacing = 6
        for v in [secure, plain, eye] as [NSView] { view.addArrangedSubview(v) }
        setShown(false)
    }

    var isEnabled: Bool {
        get { secure.isEnabled }
        set { secure.isEnabled = newValue; plain.isEnabled = newValue; eye.isEnabled = newValue }
    }

    @objc func toggle() { setShown(plain.isHidden) }

    func setShown(_ on: Bool) {
        if on { refresh() } else { secure.stringValue = plain.stringValue }
        let wasEditing = (on ? secure : plain).currentEditor() != nil
        plain.isHidden = !on
        secure.isHidden = on
        eye.image = NSImage(systemSymbolName: on ? "eye.slash" : "eye", accessibilityDescription: on ? "Hide" : "Show")
        eye.toolTip = on ? "Hide" : "Show what you typed"
        if wasEditing { view.window?.makeFirstResponder(on ? plain : secure) }
    }

    /// After code set the secure field's text or placeholder.
    func refresh() {
        plain.stringValue = secure.stringValue
        plain.placeholderString = secure.placeholderString
    }

    func controlTextDidChange(_ n: Notification) {
        if (n.object as? NSTextField) === plain { secure.stringValue = plain.stringValue } else { plain.stringValue = secure.stringValue }
    }
}

// MARK: - Rules (Settings → Rules)

final class RulesListController: NSObject, NSTableViewDataSource, NSTableViewDelegate {
    var rules: [BlockRule]
    let onChange: ([BlockRule]) -> Void
    let table = NSTableView()
    private var editName: NSTextField?
    private var editTargets: NSTextView?
    private var editWhen: NSPopUpButton?
    private var editHint: NSTextField?

    init(rules: [BlockRule], onChange: @escaping ([BlockRule]) -> Void) {
        self.rules = rules
        self.onChange = onChange
        super.init()
        let col = NSTableColumn(identifier: .init("rule"))
        col.resizingMask = .autoresizingMask
        table.addTableColumn(col)
        table.headerView = nil
        table.rowHeight = 26
        table.usesAlternatingRowBackgroundColors = true
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.doubleAction = #selector(editSelected)
    }

    func numberOfRows(in tableView: NSTableView) -> Int { rules.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let rule = rules[row]
        let box = NSButton(checkboxWithTitle: "", target: self, action: #selector(boxClicked(_:)))
        box.state = rule.enabled ? .on : .off
        box.tag = row
        let name = NSTextField(labelWithString: rule.name)
        name.font = .systemFont(ofSize: 13, weight: .medium)
        name.lineBreakMode = .byTruncatingTail
        let count = ruleTargetList(rule.targets, direct: rule.isDirect).count
        let detail = NSTextField(labelWithString:
            (rule.isDirect ? "direct, around the VPN" : rule.always ? "always blocked" : "blocked off the trusted network")
            + " · \(count) address\(count == 1 ? "" : "es")")
        detail.font = .systemFont(ofSize: 11)
        detail.textColor = .secondaryLabelColor
        detail.lineBreakMode = .byTruncatingTail
        let cell = NSStackView(views: [box, name, detail])
        cell.spacing = 6
        cell.edgeInsets = NSEdgeInsets(top: 0, left: 6, bottom: 0, right: 6)
        return cell
    }

    @objc func boxClicked(_ b: NSButton) {
        guard b.tag < rules.count else { return }
        rules[b.tag].enabled = b.state == .on
        onChange(rules)
    }

    @objc func add() { edit(nil) }

    @objc func remove() {
        let row = table.selectedRow
        guard row >= 0, row < rules.count else { return }
        rules.remove(at: row)
        table.reloadData()
        onChange(rules)
    }

    @objc func editSelected() {
        let row = table.clickedRow >= 0 ? table.clickedRow : table.selectedRow
        if row >= 0, row < rules.count { edit(row) }
    }

    /// Iran's address ranges, for a direct rule: sites in Iran then see your own IP, not the VPN's.
    @objc func fillIran() {
        var req = URLRequest(url: countryRangesURL("IR"))
        req.timeoutInterval = 20
        let done = DispatchSemaphore(value: 0)
        var ranges: [String] = []
        URLSession.shared.dataTask(with: req) { data, _, _ in
            if let data { ranges = countryRanges(fromRIPE: data) }
            done.signal()
        }.resume()
        done.wait()
        guard !ranges.isEmpty else {
            editHint?.stringValue = "Could not get Iran's address ranges from stat.ripe.net. Try again."
            editHint?.textColor = .systemRed
            return
        }
        editTargets?.string = ranges.joined(separator: "\n")
        editWhen?.selectItem(at: 2)
        if editName?.stringValue.isEmpty == true { editName?.stringValue = "Iran" }
    }

    @objc func fillClaude() {
        editTargets?.string = claudePresetTargets
        if editName?.stringValue.isEmpty == true { editName?.stringValue = "Claude" }
    }

    func edit(_ index: Int?) {
        let rule = index.map { rules[$0] } ?? BlockRule(name: "", enabled: true, always: false, targets: "")
        let name = NSTextField(string: rule.name)
        name.placeholderString = "Name, like Claude"
        let when = NSPopUpButton()
        when.addItems(withTitles: ["Block unless on the trusted network", "Always block", "Go direct, around the VPN"])
        when.selectItem(at: rule.isDirect ? 2 : rule.always ? 1 : 0)
        let text = NSTextView(frame: NSRect(x: 0, y: 0, width: 380, height: 120))
        text.string = rule.targets
        text.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        text.isRichText = false
        text.isAutomaticQuoteSubstitutionEnabled = false
        text.isAutomaticDashSubstitutionEnabled = false
        text.isVerticallyResizable = true
        text.autoresizingMask = [.width]
        text.textContainer?.widthTracksTextView = true
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 380, height: 120))
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        let hint = NSTextField(wrappingLabelWithString:
            "Host names, IP addresses or ranges (203.0.113.0/24), one per line or separated by spaces. "
            + "A host name does not cover its subdomains: list each one. "
            + "In a direct rule, *.example.com or *.ir covers every name under it.")
        hint.font = .systemFont(ofSize: 11)
        hint.textColor = .secondaryLabelColor
        hint.preferredMaxLayoutWidth = 380
        let preset = NSButton(title: "Fill In Claude / Anthropic", target: self, action: #selector(fillClaude))
        let iran = NSButton(title: "Fill In Iran's Address Ranges (direct)", target: self, action: #selector(fillIran))
        editName = name
        editTargets = text
        editWhen = when
        editHint = hint
        let presets = NSStackView(views: [preset, iran])
        presets.spacing = 8
        let stack = NSStackView(views: [name, when, scroll, hint, presets])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        for v in [name, scroll] as [NSView] {
            v.translatesAutoresizingMaskIntoConstraints = false
            v.widthAnchor.constraint(equalToConstant: 380).isActive = true
        }
        scroll.heightAnchor.constraint(equalToConstant: 120).isActive = true
        stack.setFrameSize(stack.fittingSize)

        let a = NSAlert()
        a.messageText = index == nil ? "New rule" : "Edit rule"
        a.accessoryView = stack
        a.addButton(withTitle: "Save")
        a.addButton(withTitle: "Cancel")
        a.window.level = NSWindow.Level(rawValue: NSWindow.Level.statusBar.rawValue + 1)  // above Settings
        a.window.initialFirstResponder = name
        NSApp.activate(ignoringOtherApps: true)
        let answer = a.runModal()
        editName = nil
        editTargets = nil
        editWhen = nil
        editHint = nil
        guard answer == .alertFirstButtonReturn else { return }
        let direct = when.indexOfSelectedItem == 2
        let targets = ruleTargetList(text.string, direct: direct)
        guard !targets.isEmpty else { return }
        var new = rule
        let typed = name.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        new.name = typed.isEmpty ? targets[0] : typed
        new.always = when.indexOfSelectedItem == 1
        new.direct = direct ? true : nil
        new.targets = targets.joined(separator: "\n")
        if let index { rules[index] = new } else { rules.append(new) }
        table.reloadData()
        onChange(rules)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, NSTabViewDelegate {
    var panel: NSPanel!
    let dot = NSView()
    let flagLabel = NSTextField(labelWithString: "🌐")
    let title = NSTextField(labelWithString: "Checking…")
    let sub = NSTextField(labelWithString: "")
    var texts: NSStackView!
    var buttons: NSStackView!
    // The menu that opens from the menu bar icon: the window's details at the top, then the actions.
    let statusMenu = NSMenu()
    let menuFlag = NSTextField(labelWithString: "🌐")
    let menuTitle = NSTextField(labelWithString: "")
    let menuSub = NSTextField(labelWithString: "")
    let menuRates = NSTextField(labelWithString: "")
    var menuInfo: NSStackView!
    let throughput = Throughput()
    var rateTimer: Timer?
    let dkButton = NSButton(title: "", target: nil, action: nil)
    let dkSpinner = NSProgressIndicator()
    var dkState: DKState = .off
    var dkProcess: Process?
    var dkError = ""
    var dkTimer: Timer?
    /// The user connected the VPN and has not disconnected it since: if it drops, reconnect.
    var dkWantUp = false
    var dkRetries = 0
    var dkRetryTimer: Timer?
    var dkPolledOnce = false
    /// Settings → VPN: the username (not a secret); the password and 2FA secret are sealed to the Secure Enclave
    /// (SecretStore.swift) and unlocked with the Touch ID of a connect, then kept in memory until the app quits.
    var vpnUsername: String {
        get { defaults.string(forKey: "vpnUsername") ?? "" }
        set { defaults.set(newValue, forKey: "vpnUsername") }
    }
    let secretsDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("IP Guard/VPN")
    var secretFiles: SecretFiles { SecretFiles(dir: secretsDir) }
    var vpnUnlocked: (password: String, totp: String?)?
    /// Settings → VPN: reconnect by itself when the VPN drops (on unless turned off).
    var vpnAutoReconnect: Bool {
        get { defaults.object(forKey: "vpnAutoReconnect") as? Bool ?? true }
        set { defaults.set(newValue, forKey: "vpnAutoReconnect") }
    }
    let dkLog = NSHomeDirectory() + "/Library/Logs/IP Guard - VPN.log"
    /// With debug mode off, the VPN log is not written: the last sign-in's output stays here instead,
    /// for the error shown on the button.
    var dkMemLog = ""
    /// VPN server ("host", "host:port" or a URL), the button's name, and whether it uses 2FA (Settings → VPN).
    var vpnServer: String {
        get { defaults.string(forKey: "vpnServer") ?? "" }
        set { defaults.set(newValue, forKey: "vpnServer") }
    }
    var vpnName: String {
        get { (defaults.string(forKey: "vpnName")).flatMap { $0.isEmpty ? nil : $0 } ?? "VPN" }
        set { defaults.set(newValue, forKey: "vpnName") }
    }
    var vpnTwoFactor: Bool {
        get { defaults.bool(forKey: "vpnTwoFactor") }
        set { defaults.set(newValue, forKey: "vpnTwoFactor") }
    }
    var dkHelperCurrent: Bool {
        dkHelperUpToDate(bundled: DKPaths.bundled, installedDir: DKPaths.installed, helper: DKPaths.helper,
                         sudoers: DKPaths.sudoers, host: serverHost(vpnServer))
    }
    var statusItem: NSStatusItem?
    let monitor = NWPathMonitor()
    var lastIP: String?
    var geo: Geo?
    var color: NSColor = .systemGray
    var checking = false
    var timer: Timer?

    let defaults = UserDefaults.standard
    /// Exit country that means "not tunneled out" (orange dot). Defaults to the Mac's region.
    /// Change: defaults write local.ipguard homeCountry DE
    var homeCountry: String {
        defaults.string(forKey: "homeCountry")?.uppercased() ?? Locale.current.region?.identifier ?? ""
    }
    var inMenuBar: Bool {
        get { defaults.bool(forKey: "inMenuBar") }
        set { defaults.set(newValue, forKey: "inMenuBar") }
    }
    /// Settings: how the app opens ("last", "window", "menuBar").
    var startMode: String {
        get { defaults.string(forKey: "startMode") ?? "last" }
        set { defaults.set(newValue, forKey: "startMode") }
    }
    /// Settings: keep the menu bar icon also while the window is open.
    /// Settings → General: off shows the app only in the menu bar (no Dock icon).
    var showInDock: Bool {
        get { defaults.object(forKey: "showInDock") as? Bool ?? true }
        set { defaults.set(newValue, forKey: "showInDock") }
    }
    /// Debug mode: write ~/Library/Logs/IP Guard.log (Guard's decisions) and IP Guard - VPN.log (the VPN's output).
    /// Off by default, to spare the disk.
    var debugCheckbox: NSButton?
    var debugLog: Bool {
        get { defaults.bool(forKey: "debugLog") }
        set { defaults.set(newValue, forKey: "debugLog") }
    }

    var alwaysShowIcon: Bool {
        get { defaults.bool(forKey: "alwaysShowIcon") }
        set { defaults.set(newValue, forKey: "alwaysShowIcon") }
    }
    /// Settings: "system", "light" or "dark" (the default: the original look).
    var theme: String {
        get { defaults.string(forKey: "theme") ?? "dark" }
        set { defaults.set(newValue, forKey: "theme") }
    }
    var settingsWindow: NSWindow?
    var appList: AppListController?
    var settingsTabs: NSTabView?
    // Settings → Rules: addresses blocked always, or unless the Mac is on the trusted network (VPN/Rules.swift).
    var rules: [BlockRule] {
        get {
            (defaults.string(forKey: "rules")?.data(using: .utf8))
                .flatMap { try? JSONDecoder().decode([BlockRule].self, from: $0) } ?? []
        }
        set { defaults.set((try? JSONEncoder().encode(newValue)).map { String(decoding: $0, as: UTF8.self) }, forKey: "rules") }
    }
    var trustedNetwork: TrustedNetwork {
        get {
            TrustedNetwork(vpnPrefix: defaults.string(forKey: "trustedVPNPrefix") ?? "",
                           dhcpDomain: defaults.string(forKey: "trustedDHCPDomain") ?? "",
                           dhcpServerPrefix: defaults.string(forKey: "trustedDHCPServerPrefix") ?? "")
        }
        set {
            defaults.set(newValue.vpnPrefix, forKey: "trustedVPNPrefix")
            defaults.set(newValue.dhcpDomain, forKey: "trustedDHCPDomain")
            defaults.set(newValue.dhcpServerPrefix, forKey: "trustedDHCPServerPrefix")
        }
    }
    /// Settings → Rules: keep the rules in force after the app quits and after a restart (a LaunchDaemon runs
    /// them). Off: they last while the app is open.
    var rulesKeep: Bool {
        get { defaults.bool(forKey: "rulesKeep") }
        set { defaults.set(newValue, forKey: "rulesKeep") }
    }
    /// The helper has this app's rules loaded.
    var rulesLoaded = false
    var rulesTrusted: TrustedInterface?
    var rulesDirect: DirectState?
    let rulesKeepBox = NSButton(checkboxWithTitle: "Keep the rules in force after IP Guard quits and after a restart",
                                target: nil, action: nil)
    var rulesBusy = false
    var rulesAgain = false
    var rulesProblem = ""
    var rulesList: RulesListController?
    let rulesStatus = NSTextField(wrappingLabelWithString: "")
    let trustVPNField = NSTextField()
    let trustDomainField = NSTextField()
    let trustServerField = NSTextField()
    // Settings → VPN
    let vpnNameField = NSTextField()
    let vpnServerField = NSTextField()
    let vpnUserField = NSTextField()
    let vpnPasswordField = NSSecureTextField()
    let vpnTwoFactorBox = NSButton(checkboxWithTitle: "The server asks for a 6-digit code (2FA)", target: nil, action: nil)
    let vpnAutoBox = NSButton(checkboxWithTitle: "Reconnect by itself when the VPN drops", target: nil, action: nil)
    let vpnSecretField = NSSecureTextField()
    lazy var passwordReveal = SecretReveal(vpnPasswordField, width: 270)
    lazy var secretReveal = SecretReveal(vpnSecretField, width: 270)
    let vpnCodeLabel = NSTextField(labelWithString: "")
    let vpnStatus = NSTextField(wrappingLabelWithString: "")
    var vpnPendingSecret: OTPAccount?   // from a scan or an image, until Save
    var vpnSavedSecret: OTPAccount?     // read once when the VPN tab opens, for "Code now"
    var vpnCodeTimer: Timer?
    var cameraScanner: QRCameraScanner?
    var modePopup: NSPopUpButton?
    var animating = false  // no resizing while the window flies to or from the menu bar
    /// What IP Guard does while the IP is in Iran: "all" (the default) blocks the whole Mac, "apps" closes the chosen apps.
    var blockMode: String {
        get { defaults.string(forKey: "blockMode") ?? "all" }
        set { defaults.set(newValue, forKey: "blockMode") }
    }
    /// Bundle ids of the apps to close.
    var blockedApps: Set<String> {
        get { Set(defaults.stringArray(forKey: "blockedApps") ?? []) }
        set { defaults.set(Array(newValue).sorted(), forKey: "blockedApps") }
    }
    var appsBlocked = false
    /// The internet is paused because the network changed, until the new IP is known.
    var holding = false
    var helperChain: Task<Bool, Never>?
    var lastApplied = Date.distantPast
    var netGen = 0  // counts network changes, to drop answers about a network that is already gone
    var lastSignature = ""
    /// Iranian network with a VPN up: the block stays on and only VPN traffic gets out.
    var vpnOnly = false
    /// The country of the network itself (without VPN or proxy): per network, kept across launches.
    var directKey = ""
    var directCountry: String?
    var directCheckedAt = Date.distantPast
    var directCountries: [String: String] {
        get { defaults.dictionary(forKey: "directCountries") as? [String: String] ?? [:] }
        set { defaults.set(newValue, forKey: "directCountries") }
    }
    var sawFirstPath = false
    var learnTick = 0
    /// Servers the VPN client was seen talking to: kept reachable while blocked.
    var learnedServers: [String] {
        get { defaults.stringArray(forKey: "learnedServers") ?? [] }
        set { defaults.set(newValue, forKey: "learnedServers") }
    }
    var closedApps: [URL] = []  // reopened once the IP is outside Iran again
    var appsObservation: NSKeyValueObservation?

    /// The shield button: block all outgoing traffic whenever the public IP is in Iran.
    var blockInIran: Bool {
        get { defaults.bool(forKey: "blockInIran") }
        set { defaults.set(newValue, forKey: "blockInIran") }
    }
    /// Kept reachable while blocked (VPN servers), so the VPN can reconnect.
    var allowedAddresses: String {
        get { defaults.string(forKey: "allowedAddresses") ?? "" }
        set { defaults.set(newValue, forKey: "allowedAddresses") }
    }
    var blocked = false
    var needsReapply = false
    /// The block drops new connections (a VPN program is running) instead of refusing them.
    var blockDrops = false
    /// "IP Guard": a pill button like the VPN one, turns protection while the IP is in Iran on and off.
    let guardButton = NSButton(title: "", target: nil, action: nil)

    func applicationDidFinishLaunching(_ n: Notification) {
        // Only one copy at a time (login agent + opening it by hand).
        // If two start together, the newer one (higher pid) quits.
        let me = ProcessInfo.processInfo.processIdentifier
        if let id = Bundle.main.bundleIdentifier,
           NSRunningApplication.runningApplications(withBundleIdentifier: id)
               .contains(where: { $0.processIdentifier != me && $0.processIdentifier < me }) {
            NSApp.terminate(nil)
            return
        }
        // Opening at login, after the app was moved: point the agent at where the app is now.
        if let exe = Bundle.main.executablePath, let agent = loginAgentExecutable(at: loginAgentURL()), agent != exe {
            setOpenAtLogin(true, executable: exe)
        }
        // A block left on by an earlier run (crash, rebuild) is kept only if the option is still on.
        if FileManager.default.fileExists(atPath: helperPath), runHelper(["status"]).out == "on" {
            if blockInIran { blocked = true; holding = true } else { runHelper(["unblock"]) }
        }
        // While apps are being kept closed, any of them that starts is closed again at once.
        appsObservation = NSWorkspace.shared.observe(\.runningApplications) { [weak self] _, _ in
            DispatchQueue.main.async { if self?.appsBlocked == true { self?.quitBlockedApps() } }
        }
        applyTheme()
        switch startMode {
        case "window": inMenuBar = false
        case "menuBar": inMenuBar = true
        default: break  // as it was when the app last quit
        }
        buildPanel()
        applyMode()
        refresh(force: true)
        // An update brought a newer firewall helper (new rules or commands): install it now, once, rather
        // than blocking with the old one until the shield is turned off and on.
        let rulesOn = rules.contains(where: \.enabled)
        if (blockInIran && blockMode == "all") || rulesOn, FileManager.default.fileExists(atPath: helperPath), !helperUpToDate() {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                glog("firewall helper out of date: installing this version's")
                if let err = installHelper(), !err.isEmpty { self.alert("Could not update the firewall helper", err) }
                self.needsReapply = true
                self.refresh(force: true)
                self.applyRules()
            }
        }
        // Rules left loaded by an earlier run are replaced by what is set now (or removed, when none is on).
        applyRules()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.refresh() }
        lastSignature = networkSignature()
        // The path monitor only asks for a fresh check. It must not pause the internet: turning the
        // firewall on or off makes it report a change too, and the pause would trigger itself forever.
        // Pausing goes by networkSignature() (interfaces, addresses, proxy), which the firewall leaves alone.
        monitor.pathUpdateHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self else { return }
                if !self.sawFirstPath { self.sawFirstPath = true; return }  // the first call is the current state
                if networkSignature() != self.lastSignature { self.networkChanged(); return }
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.refresh(force: true) }
            }
        }
        monitor.start(queue: .global())
        dkPoll()
        dkTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.dkPoll() }
        // Speed is sampled every second; .common keeps it ticking while the menu is open.
        throughput.sample()
        let rt = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.throughput.sample()
            self.updateMenuInfo()
            // Changes the path monitor does not report, like a VPN app switching the system proxy.
            let sig = networkSignature()
            if sig != self.lastSignature { self.networkChanged() }
            // Learn the VPN servers: every second while blocked (a VPN connecting waits on it), else every 15 s.
            self.learnTick += 1
            // Rules: the trusted network and the addresses behind the names are checked again every 10 s.
            if self.learnTick % 10 == 0 { self.rulesTick() }
            if self.blockInIran, self.blocked || self.learnTick % 15 == 0 { self.learnServers() }
        }
        RunLoop.main.add(rt, forMode: .common)
        rateTimer = rt
        if let dir = ProcessInfo.processInfo.environment["IPL_SNAPSHOT"] { snapshotAndExit(dir) }
    }

    /// Clicking the Dock icon shows the window, also when it was minimized to the menu bar.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showWindow()
        return true
    }

    /// Minimize to the Dock, like any window (click the app or the window in the Dock to bring it back).
    /// To the Dock, or to the menu bar when the app has no Dock icon.
    @objc func minimizeToDock() { showInDock ? panel.miniaturize(nil) : toMenuBar() }

    /// Brings the window back from the Dock or from the menu bar.
    @objc func showWindow() {
        if panel.isMiniaturized { panel.deminiaturize(nil) }
        if inMenuBar { fromMenuBar() } else { panel.orderFrontRegardless() }
    }

    /// Quitting gives the internet back: the block only lasts while the app is watching.
    func applicationWillTerminate(_ n: Notification) {
        if blocked { runHelper(["unblock"]) }
        if rulesLoaded, !rulesKeep { runHelper(["rules-off"]) }
    }

    /// Debug: write PNGs of the window and of the menu bar menu's details, then quit.
    /// For the README screenshots: IPL_SNAPSHOT=<dir> writes PNGs of the window, the menu's details and Settings,
    /// all with made-up sample data (never this Mac's own IP), then quits.
    func snapshotAndExit(_ dir: String) {
        timer?.invalidate()
        monitor.cancel()
        inMenuBar = false; applyMode()
        let sample = { self.show(.systemGreen, flag: flag("DE"), title: "Germany · Frankfurt am Main",
                                 sub: "203.0.113.42 · Example Hosting GmbH · VPN") }
        sample()
        func snap(_ name: String) {
            let v = panel.contentView!
            v.layoutSubtreeIfNeeded()
            let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds)!
            v.cacheDisplay(in: v.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(dir)/\(name).png"))
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            sample()
            snap("full")
            self.dkState = .connecting; self.renderDK(); snap("busy")
            self.updateMenuInfo()
            let v = self.menuInfo!
            v.appearance = NSAppearance(named: .aqua)
            v.wantsLayer = true
            v.layer?.backgroundColor = NSColor.white.cgColor
            v.layoutSubtreeIfNeeded()
            let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds)!
            v.cacheDisplay(in: v.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(dir)/menu.png"))
            self.openSettings()
            RunLoop.main.run(until: Date().addingTimeInterval(2))  // app icons load in the background
            if let sv = self.settingsWindow?.contentView {
                sv.layoutSubtreeIfNeeded()
                let r = sv.bitmapImageRepForCachingDisplay(in: sv.bounds)!
                sv.cacheDisplay(in: sv.bounds, to: r)
                try? r.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(dir)/settings.png"))
            }
            self.settingsTabs?.selectTabViewItem(withIdentifier: "VPN")
            self.vpnServerField.stringValue = "vpn.example.com:443"
            self.vpnCodeLabel.stringValue = "123 456   (17 s)"
            RunLoop.main.run(until: Date().addingTimeInterval(0.5))
            if let sv = self.settingsWindow?.contentView {
                sv.layoutSubtreeIfNeeded()
                let r = sv.bitmapImageRepForCachingDisplay(in: sv.bounds)!
                sv.cacheDisplay(in: sv.bounds, to: r)
                try? r.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(dir)/settings-vpn.png"))
            }
            NSApp.terminate(nil)
        }
    }

    func buildPanel() {
        panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 240, height: 52),
                        styleMask: [.borderless, .nonactivatingPanel, .miniaturizable],  // can minimize to the Dock
                        backing: .buffered, defer: false)
        panel.level = .statusBar
        // Shown on the desktop you are on, never by switching to the desktop it was last on.
        panel.collectionBehavior = [.moveToActiveSpace, .ignoresCycle]
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hasShadow = true

        // Solid dark background: readable over any wallpaper or window.
        let bg = DragView()
        bg.wantsLayer = true
        bg.layer?.cornerRadius = 12
        bg.layer?.borderWidth = 1
        bg.onAppearanceChange = { [weak self] in self?.applyLayerColors() }
        panel.contentView = bg

        dot.wantsLayer = true
        dot.layer?.cornerRadius = 5
        dot.layer?.backgroundColor = color.cgColor
        dot.translatesAutoresizingMaskIntoConstraints = false

        flagLabel.font = .systemFont(ofSize: 20)
        title.font = .systemFont(ofSize: 14, weight: .semibold)
        title.textColor = fgColor
        sub.font = .monospacedSystemFont(ofSize: 11, weight: .medium)
        sub.textColor = fgSub
        for l in [flagLabel, title, sub] { l.lineBreakMode = .byTruncatingTail; l.isSelectable = false }

        // Long text (a long ISP name) is cut with "…" instead of widening the window past its limit:
        // a forced-wider window used to creep to the right on every refresh.
        for v in [title, sub] { v.setContentCompressionResistancePriority(.defaultLow, for: .horizontal) }
        texts = NSStackView(views: [title, sub])
        texts.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        texts.orientation = .vertical
        texts.alignment = .leading
        texts.spacing = 1

        guardButton.target = self
        guardButton.action = #selector(toggleBlock)
        guardButton.isBordered = false
        guardButton.wantsLayer = true
        guardButton.layer?.cornerRadius = 8
        guardButton.translatesAutoresizingMaskIntoConstraints = false
        guardButton.heightAnchor.constraint(equalToConstant: 22).isActive = true
        buttons = NSStackView(views: [
            iconButton("ellipsis.circle.fill", "More: VPN, Guard, settings…", self, #selector(showMenuFromWindow(_:)), size: 13),
            iconButton("minus", "Minimize to the Dock", self, #selector(minimizeToDock)),
            iconButton("xmark", "Quit IP Guard", NSApp, #selector(NSApplication.terminate(_:))),
        ])
        buttons.orientation = .horizontal
        buttons.spacing = 2

        dkButton.target = self
        dkButton.action = #selector(dkToggle)
        dkButton.isBordered = false
        dkButton.wantsLayer = true
        dkButton.layer?.cornerRadius = 8
        dkButton.translatesAutoresizingMaskIntoConstraints = false
        dkButton.heightAnchor.constraint(equalToConstant: 22).isActive = true
        dkSpinner.style = .spinning
        dkSpinner.controlSize = .small
        dkSpinner.isDisplayedWhenStopped = false
        dkSpinner.translatesAutoresizingMaskIntoConstraints = false
        dkSpinner.widthAnchor.constraint(equalToConstant: 14).isActive = true
        dkSpinner.heightAnchor.constraint(equalToConstant: 14).isActive = true
        renderDK()

        let row = NSStackView(views: [dot, flagLabel, texts, guardButton, dkButton, dkSpinner, buttons])
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 8
        row.setCustomSpacing(14, after: texts)
        row.setCustomSpacing(6, after: guardButton)
        row.setCustomSpacing(6, after: dkButton)
        row.setCustomSpacing(10, after: dkSpinner)
        row.translatesAutoresizingMaskIntoConstraints = false
        bg.addSubview(row)
        NSLayoutConstraint.activate([
            dot.widthAnchor.constraint(equalToConstant: 10),
            dot.heightAnchor.constraint(equalToConstant: 10),
            row.leadingAnchor.constraint(equalTo: bg.leadingAnchor, constant: 12),
            row.trailingAnchor.constraint(equalTo: bg.trailingAnchor, constant: -10),
            row.topAnchor.constraint(equalTo: bg.topAnchor, constant: 8),
            row.bottomAnchor.constraint(equalTo: bg.bottomAnchor, constant: -8),
        ])
        bg.menu = statusMenu  // right-click: the same menu as the menu bar icon

        // Details shown at the top of the menu bar menu, kept in step with the window by updateMenuInfo().
        menuFlag.font = .systemFont(ofSize: 24)
        menuTitle.font = .systemFont(ofSize: 13, weight: .semibold)
        menuSub.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        menuSub.textColor = .secondaryLabelColor
        menuRates.font = .monospacedSystemFont(ofSize: 11, weight: .medium)
        for l in [menuFlag, menuTitle, menuSub, menuRates] { l.isSelectable = false; l.lineBreakMode = .byTruncatingTail }
        let menuTexts = NSStackView(views: [menuTitle, menuSub, menuRates])
        menuTexts.orientation = .vertical
        menuTexts.alignment = .leading
        menuTexts.spacing = 2
        menuInfo = NSStackView(views: [menuFlag, menuTexts])
        menuInfo.orientation = .horizontal
        menuInfo.alignment = .centerY
        menuInfo.spacing = 10
        menuInfo.edgeInsets = NSEdgeInsets(top: 6, left: 14, bottom: 8, right: 14)
        statusMenu.delegate = self
        statusMenu.autoenablesItems = false

        panel.setFrameAutosaveName("IPLocatorPanel")
        if !panel.setFrameUsingName("IPLocatorPanel"), let screen = NSScreen.main {
            let v = screen.visibleFrame
            panel.setFrameOrigin(NSPoint(x: v.maxX - 300, y: v.maxY - 70))
        }
        applyLayerColors()
    }

    /// A light/dark color resolved for the window's current appearance (layers need a fixed color).
    func cg(_ c: NSColor) -> CGColor {
        var out = c.cgColor
        (panel?.effectiveAppearance ?? NSApp.effectiveAppearance).performAsCurrentDrawingAppearance { out = c.cgColor }
        return out
    }

    func applyLayerColors() {
        guard let bg = panel?.contentView else { return }
        bg.layer?.backgroundColor = cg(bgColor)
        bg.layer?.borderColor = cg(borderColor)
        renderDK()
        renderGuard()
    }

    func applyTheme() {
        switch theme {
        case "light": NSApp.appearance = NSAppearance(named: .aqua)
        case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
        default: NSApp.appearance = nil  // follow macOS
        }
        applyLayerColors()
    }

    /// The chevron button in the window opens the menu bar icon's menu right below it.
    @objc func showMenuFromWindow(_ sender: NSButton) {
        statusMenu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
    }

    /// The menu bar icon's menu is rebuilt each time it opens, so every item is current.
    func menuNeedsUpdate(_ menu: NSMenu) {
        guard menu === statusMenu else { return }
        menu.removeAllItems()
        updateMenuInfo()
        let info = NSMenuItem()
        info.view = menuInfo
        menu.addItem(info)
        menu.addItem(.separator())
        // With "always show the icon", the window can be open too: then this item moves it to the menu bar.
        let show = inMenuBar || panel.isMiniaturized
            ? menu.addItem(withTitle: "Show Window", action: #selector(showWindow), keyEquivalent: "")
            : menu.addItem(withTitle: "Move to Menu Bar", action: #selector(toMenuBar), keyEquivalent: "")
        show.target = self
        show.image = NSImage(systemSymbolName: "macwindow", accessibilityDescription: nil)
        let local = localIPv4(signature: networkSignature())
        for (t, a) in [("Refresh", #selector(menuRefresh)), ("Copy IP", #selector(copyIP)),
                       (local.map { "Copy Local IP (\($0))" } ?? "Copy Local IP", #selector(copyLocalIP)),
                       ("Settings…", #selector(openSettings))] {
            menu.addItem(withTitle: t, action: a, keyEquivalent: "").target = self
        }
        addActions(to: menu)
    }

    /// Shows the same details as the window, plus the current download and upload speed.
    func updateMenuInfo() {
        guard menuInfo != nil else { return }
        menuFlag.stringValue = flagLabel.stringValue
        menuTitle.stringValue = title.stringValue
        menuSub.stringValue = sub.stringValue
        menuRates.stringValue = throughput.ready
            ? "↓ \(speed(throughput.down))    ↑ \(speed(throughput.up))" : "↓ …    ↑ …"
        let fit = menuInfo.fittingSize
        menuInfo.setFrameSize(NSSize(width: min(max(fit.width, 280), 460), height: fit.height))
    }

    /// VPN, blocking and Quit: the same in both menus.
    func addActions(to menu: NSMenu) {
        menu.addItem(.separator())
        let dk = menu.addItem(withTitle: dkMenuTitle, action: #selector(dkToggle), keyEquivalent: "")
        dk.target = self
        dk.isEnabled = dkState != .disconnecting
        menu.addItem(withTitle: "Show VPN Log", action: #selector(dkShowLog), keyEquivalent: "").target = self
        if rules.contains(where: \.enabled) {
            menu.addItem(.separator())
            let state = menu.addItem(withTitle: "Rules: " + rulesText, action: nil, keyEquivalent: "")
            state.isEnabled = false
            menu.addItem(withTitle: "Rules…", action: #selector(openRulesSettings), keyEquivalent: "").target = self
        }
        menu.addItem(.separator())
        let block = menu.addItem(withTitle: "Protect While IP Is in Iran", action: #selector(toggleBlock), keyEquivalent: "")
        block.target = self
        block.state = blockInIran ? .on : .off
        for (t, m) in [("Close the Chosen Apps", "apps"), ("Block the Whole Internet", "all")] {
            let item = menu.addItem(withTitle: t, action: #selector(blockModeMenu(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = m
            item.state = blockMode == m ? .on : .off
            item.indentationLevel = 1
        }
        let extra = blockMode == "all"
            ? menu.addItem(withTitle: "VPN Servers to Keep Open…", action: #selector(editAllowed), keyEquivalent: "")
            : menu.addItem(withTitle: "Choose Apps…", action: #selector(openSettings), keyEquivalent: "")
        extra.target = self
        extra.indentationLevel = 1
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit IP Guard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    }

    // MARK: Modes

    /// The menu bar icon is there in menu bar mode, with "always show the icon", and while IP Guard is on.
    func syncStatusItem() {
        if inMenuBar || alwaysShowIcon || blockInIran || !showInDock {
            if statusItem == nil {
                // Any click on the icon opens the menu; "Show Window" in it brings the window back.
                let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
                item.menu = statusMenu
                statusItem = item
            }
        } else if let item = statusItem {
            NSStatusBar.system.removeStatusItem(item)
            statusItem = nil
        }
    }

    func applyMode() {
        syncStatusItem()
        if inMenuBar {
            panel.orderOut(nil)
        } else {
            renderDK()
            resizePanel()
            panel.orderFrontRegardless()
        }
        render()
    }

    /// Where the menu bar icon is on screen, once it has been laid out.
    var statusItemFrame: NSRect? {
        guard let f = statusItem?.button?.window?.frame, f.width > 0 else { return nil }
        return f
    }

    /// The window flies up into its menu bar icon and fades out.
    @objc func toMenuBar() {
        guard !animating else { return }
        animating = true
        let saved = panel.frame
        inMenuBar = true
        applyMode()
        panel.orderFrontRegardless()  // applyMode hid it; keep it on screen for the animation
        // The new icon is laid out on the next pass; fall back to the top edge of the screen.
        DispatchQueue.main.async {
            let top = (self.panel.screen ?? NSScreen.main)?.frame.maxY ?? saved.maxY + 100
            let target = self.statusItemFrame.map { NSPoint(x: $0.midX, y: $0.midY) }
                ?? NSPoint(x: saved.midX, y: top)
            NSAnimationContext.runAnimationGroup({ ctx in
                ctx.duration = 0.3
                ctx.timingFunction = CAMediaTimingFunction(name: .easeIn)
                self.panel.animator().setFrameOrigin(NSPoint(x: target.x - saved.width / 2, y: target.y - saved.height / 2))
                self.panel.animator().alphaValue = 0
            }, completionHandler: {
                self.panel.orderOut(nil)
                self.panel.setFrame(saved, display: false)  // reopen where it was
                self.panel.alphaValue = 1
                self.animating = false
            })
        }
    }

    /// The reverse: the window comes down out of the menu bar icon to where it was.
    /// The window fades in where it was, on the current desktop.
    @objc func fromMenuBar() {
        panel.alphaValue = 0
        inMenuBar = false
        applyMode()
        NSAnimationContext.runAnimationGroup { ctx in
            ctx.duration = 0.2
            panel.animator().alphaValue = 1
        }
    }

    // MARK: Settings

    let startModes = ["last", "window", "menuBar"]
    let themes = ["system", "light", "dark"]

    @objc func openSettings() {
        if settingsWindow == nil {
            func label(_ s: String) -> NSTextField {
                let l = NSTextField(labelWithString: s)
                l.alignment = .right
                return l
            }
            let start = NSPopUpButton()
            start.addItems(withTitles: ["As it was when it last quit", "Window", "Menu bar icon only"])
            start.selectItem(at: startModes.firstIndex(of: startMode) ?? 0)
            start.target = self
            start.action = #selector(startModeChanged(_:))

            let icon = NSButton(checkboxWithTitle: "Always show the menu bar icon, also while the window is open",
                                target: self, action: #selector(alwaysIconChanged(_:)))
            icon.state = alwaysShowIcon ? .on : .off

            let dock = NSButton(checkboxWithTitle: "Show in the Dock (off: only the menu bar icon)",
                                target: self, action: #selector(showInDockChanged(_:)))
            dock.state = showInDock ? .on : .off

            let login = NSButton(checkboxWithTitle: "Open IP Guard when you log in to this Mac",
                                 target: self, action: #selector(openAtLoginChanged(_:)))
            login.state = loginAgentExecutable(at: loginAgentURL()) != nil ? .on : .off

            let debug = NSButton(checkboxWithTitle: "Debug mode: write the Guard and VPN logs to the Logs folder",
                                 target: self, action: #selector(debugLogChanged(_:)))
            debug.state = debugLog ? .on : .off
            debugCheckbox = debug

            let reset = NSButton(title: "Reset Everything…", target: self, action: #selector(resetEverything))

            let look = NSSegmentedControl(labels: ["System", "Light", "Dark"], trackingMode: .selectOne,
                                          target: self, action: #selector(themeChanged(_:)))
            look.selectedSegment = themes.firstIndex(of: theme) ?? 2

            let mode = NSPopUpButton()
            modePopup = mode
            mode.addItems(withTitles: ["Close the apps chosen below", "Block the internet for the whole Mac"])
            mode.selectItem(at: blockMode == "all" ? 1 : 0)
            mode.target = self
            mode.action = #selector(blockModeChanged(_:))

            let list = AppListController(chosen: blockedApps) { [weak self] chosen in self?.blockedApps = chosen }
            appList = list
            let search = NSSearchField()
            search.placeholderString = "Search apps"
            search.delegate = list
            let scroll = NSScrollView()
            scroll.documentView = list.table
            scroll.hasVerticalScroller = true
            scroll.borderType = .bezelBorder
            scroll.translatesAutoresizingMaskIntoConstraints = false
            scroll.widthAnchor.constraint(equalToConstant: 400).isActive = true
            scroll.heightAnchor.constraint(equalToConstant: 260).isActive = true

            let note = NSTextField(wrappingLabelWithString:
                "Turn this on with the shield button. When your IP shows Iran, the checked apps are closed at once "
                + "(unsaved work in them is lost) and closed again if opened. When your IP is outside Iran again, "
                + "they reopen by themselves.")
            note.font = .systemFont(ofSize: 11)
            note.textColor = .secondaryLabelColor
            note.preferredMaxLayoutWidth = 400

            let sep = NSBox()
            sep.boxType = .separator

            _ = sep
            func makeGrid(_ rows: [[NSView]]) -> NSGridView {
                let g = NSGridView(views: rows)
                g.column(at: 0).xPlacement = .trailing
                g.rowAlignment = .firstBaseline
                g.rowSpacing = 16
                g.columnSpacing = 10
                return g
            }
            let general = makeGrid([
                [label("At login:"), login],
                [label("Open at launch:"), start],
                [label("Dock:"), dock],
                [label("Menu bar:"), icon],
                [label("Appearance:"), look],
                [label("Log:"), debug],
                [label("Start over:"), reset],
            ])
            let guardGrid = makeGrid([
                [label("While IP is in Iran:"), mode],
                [NSGridCell.emptyContentView, search],
                [NSGridCell.emptyContentView, scroll],
                [NSGridCell.emptyContentView, note],
            ])
            guardGrid.row(at: 1).bottomPadding = -8  // search sits close above the list
            guardGrid.row(at: 2).rowAlignment = .none
            guardGrid.row(at: 2).yPlacement = .top

            let tabs = NSTabView()
            tabs.delegate = self
            for (title, grid) in [("General", general), ("Guard", guardGrid), ("VPN", makeVPNGrid(label)),
                                  ("Rules", makeRulesGrid(label))] {
                let pane = NSView()
                grid.translatesAutoresizingMaskIntoConstraints = false
                pane.addSubview(grid)
                NSLayoutConstraint.activate([
                    grid.leadingAnchor.constraint(equalTo: pane.leadingAnchor, constant: 20),
                    grid.trailingAnchor.constraint(lessThanOrEqualTo: pane.trailingAnchor, constant: -20),
                    grid.topAnchor.constraint(equalTo: pane.topAnchor, constant: 18),
                    grid.bottomAnchor.constraint(lessThanOrEqualTo: pane.bottomAnchor, constant: -18),
                ])
                let item = NSTabViewItem(identifier: title)
                item.label = title
                item.view = pane
                tabs.addTabViewItem(item)
            }
            settingsTabs = tabs
            tabs.translatesAutoresizingMaskIntoConstraints = false
            let content = NSView()
            content.addSubview(tabs)
            NSLayoutConstraint.activate([
                tabs.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 12),
                tabs.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -12),
                tabs.topAnchor.constraint(equalTo: content.topAnchor, constant: 12),
                tabs.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -12),
                tabs.widthAnchor.constraint(greaterThanOrEqualToConstant: 560),
                tabs.heightAnchor.constraint(greaterThanOrEqualToConstant: 470),
            ])
            let w = NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
            w.title = "IP Guard Settings"
            w.contentView = content
            w.isReleasedWhenClosed = false
            w.level = .statusBar  // not hidden behind the floating window
            w.collectionBehavior = [.moveToActiveSpace]
            w.center()
            settingsWindow = w
        }
        NSApp.activate(ignoringOtherApps: true)
        settingsWindow?.makeKeyAndOrderFront(nil)
    }

    // MARK: Settings → Rules

    @objc func openRulesSettings() {
        openSettings()
        settingsTabs?.selectTabViewItem(withIdentifier: "Rules")
    }

    func makeRulesGrid(_ label: (String) -> NSTextField) -> NSGridView {
        let list = RulesListController(rules: rules) { [weak self] new in
            self?.rules = new
            self?.rulesApplyFromSettings()
        }
        rulesList = list
        let scroll = NSScrollView()
        scroll.documentView = list.table
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.widthAnchor.constraint(equalToConstant: 400).isActive = true
        scroll.heightAnchor.constraint(equalToConstant: 130).isActive = true
        let add = NSButton(title: "Add…", target: list, action: #selector(RulesListController.add))
        let edit = NSButton(title: "Edit…", target: list, action: #selector(RulesListController.editSelected))
        let remove = NSButton(title: "Remove", target: list, action: #selector(RulesListController.remove))
        let buttons = NSStackView(views: [add, edit, remove])
        buttons.spacing = 8

        trustVPNField.placeholderString = "its address starts with, like 10.8."
        trustDomainField.placeholderString = "DHCP domain, like corp.example.com"
        trustServerField.placeholderString = "DHCP server starts with, like 172.20."
        for f in [trustVPNField, trustDomainField, trustServerField] {
            f.translatesAutoresizingMaskIntoConstraints = false
            f.widthAnchor.constraint(equalToConstant: 400).isActive = true
        }
        rulesKeepBox.target = self
        rulesKeepBox.action = #selector(rulesSave)
        let apply = NSButton(title: "Apply", target: self, action: #selector(rulesSave))
        apply.keyEquivalent = "\r"
        rulesStatus.preferredMaxLayoutWidth = 400
        rulesStatus.font = .systemFont(ofSize: 12, weight: .medium)
        let note = NSTextField(wrappingLabelWithString:
            "The trusted network is the VPN whose tunnel address starts as given (and carries all traffic), or the "
            + "Wi-Fi or Ethernet whose DHCP lease matches. Blocking and direct routes go by IP address. "
            + "Traffic through a proxy-mode VPN is not seen.")
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        note.preferredMaxLayoutWidth = 400

        let g = NSGridView(views: [
            [label("Rules:"), scroll],
            [NSGridCell.emptyContentView, buttons],
            [label("Trusted VPN:"), trustVPNField],
            [label("Trusted Wi-Fi:"), trustDomainField],
            [NSGridCell.emptyContentView, trustServerField],
            [NSGridCell.emptyContentView, rulesKeepBox],
            [NSGridCell.emptyContentView, apply],
            [label("Now:"), rulesStatus],
            [NSGridCell.emptyContentView, note],
        ])
        g.column(at: 0).xPlacement = .trailing
        g.rowAlignment = .firstBaseline
        g.rowSpacing = 12
        g.columnSpacing = 10
        g.row(at: 0).rowAlignment = .none
        g.row(at: 0).yPlacement = .top
        rulesLoad()
        return g
    }

    func rulesLoad() {
        let n = trustedNetwork
        trustVPNField.stringValue = n.vpnPrefix
        trustDomainField.stringValue = n.dhcpDomain
        trustServerField.stringValue = n.dhcpServerPrefix
        rulesKeepBox.state = rulesKeep ? .on : .off
        rulesList?.rules = rules
        rulesList?.table.reloadData()
        rulesRender()
    }

    var rulesText: String {
        if !rulesProblem.isEmpty { return rulesProblem }
        if rules.contains(where: \.enabled), !rulesLoaded { return rulesBusy ? "Loading the rules…" : "The rules are not in force." }
        return rulesSummary(rules: rules, network: trustedNetwork, trusted: rulesTrusted, direct: rulesDirect)
            + (rulesLoaded && rulesKeep ? " · kept after quitting" : "")
    }

    func rulesRender() {
        rulesStatus.stringValue = rulesText
        rulesStatus.textColor = rulesProblem.isEmpty ? .labelColor : .systemRed
    }

    @objc func rulesSave() {
        func field(_ f: NSTextField) -> String { f.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) }
        trustedNetwork = TrustedNetwork(vpnPrefix: field(trustVPNField), dhcpDomain: field(trustDomainField),
                                        dhcpServerPrefix: field(trustServerField))
        rulesKeep = rulesKeepBox.state == .on
        rulesApplyFromSettings()
    }

    /// After a change in Settings: installs the firewall helper if a rule needs it (one password prompt), then applies.
    func rulesApplyFromSettings() {
        rulesProblem = ""
        if rules.contains(where: \.enabled), !helperUpToDate() {
            if let err = installHelper() {
                rulesProblem = err.isEmpty ? "The rules are not in force: the firewall helper was not installed." : err
                rulesRender()
                return
            }
        }
        applyRules()
    }

    /// Hands the rules to the firewall helper, which loads them for the network the Mac is on (and, when they are
    /// to be kept, installs the LaunchDaemon that goes on doing so without the app). No rule on: removes them.
    func applyRules() {
        let active = rules.contains(where: \.enabled)
        if !active, !FileManager.default.fileExists(atPath: rulesStateDir) {
            rulesLoaded = false
            rulesRender()
            return
        }
        guard helperUpToDate() else {
            if active {
                rulesProblem = "The rules are not in force: click Apply in Settings → Rules to install the firewall helper."
                rulesRender()
            }
            return
        }
        if rulesBusy { rulesAgain = true; return }
        rulesBusy = true
        rulesRender()
        let config = rulesConfig(rules: rules, network: trustedNetwork), keep = rulesKeep
        Task.detached {
            let r = runHelper(["rules-set"] + (keep ? ["--keep"] : []), input: config)
            glog("rules: set keep=\(keep) active=\(active) ok=\(r.ok)" + (r.out.isEmpty ? "" : " | \(r.out)"))
            await MainActor.run {
                self.rulesBusy = false
                self.rulesLoaded = r.ok && active
                self.rulesProblem = r.ok ? "" : "The firewall helper could not load the rules: \(r.out)"
                self.rulesReadState()
                if self.rulesAgain { self.rulesAgain = false; self.applyRules() }
            }
        }
    }

    /// Every 10 seconds and on a network change. Rules that are kept are run by their LaunchDaemon: only their
    /// state is read. Otherwise the app has the helper decide again for the network the Mac is on now.
    func rulesTick() {
        guard rulesLoaded else { return }
        if rulesKeep { rulesReadState(); return }
        guard !rulesBusy else { return }
        rulesBusy = true
        Task.detached {
            let r = runHelper(["rules-run"])
            if !r.ok { glog("rules: run failed | \(r.out)") }
            await MainActor.run {
                self.rulesBusy = false
                self.rulesReadState()
                if self.rulesAgain { self.rulesAgain = false; self.applyRules() }
            }
        }
    }

    /// What the helper last decided: on the trusted network or not.
    func rulesReadState() {
        rulesTrusted = parseRulesState((try? String(contentsOfFile: rulesStateDir + "/state", encoding: .utf8)) ?? "")
        rulesDirect = parseDirectState((try? String(contentsOfFile: rulesStateDir + "/direct-state", encoding: .utf8)) ?? "")
        rulesRender()
    }

    // MARK: Settings → VPN

    @objc func openVPNSettings() {
        openSettings()
        settingsTabs?.selectTabViewItem(withIdentifier: "VPN")
    }

    func makeVPNGrid(_ label: (String) -> NSTextField) -> NSGridView {
        for f in [vpnNameField, vpnServerField, vpnUserField] as [NSTextField] {
            f.translatesAutoresizingMaskIntoConstraints = false
            f.widthAnchor.constraint(equalToConstant: 300).isActive = true
        }
        vpnNameField.placeholderString = "VPN"
        vpnServerField.placeholderString = "vpn.example.com or vpn.example.com:443"
        vpnUserField.placeholderString = "name@company.com"
        vpnTwoFactorBox.target = self
        vpnTwoFactorBox.action = #selector(vpnTwoFactorChanged)
        vpnAutoBox.target = self
        vpnAutoBox.action = #selector(vpnAutoChanged)
        let scan = NSButton(title: "Scan with Camera…", target: self, action: #selector(vpnScanCamera))
        let image = NSButton(title: "From Image…", target: self, action: #selector(vpnScanImage))
        let secretButtons = NSStackView(views: [scan, image])
        vpnCodeLabel.font = .monospacedDigitSystemFont(ofSize: 13, weight: .semibold)
        let note = NSTextField(wrappingLabelWithString:
            "Google Authenticator: ⋮ → Transfer accounts → Export accounts, then scan its QR code with the camera. "
            + "Compare the code shown here with your phone before saving. Everything is kept in your Mac's Keychain.")
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        note.preferredMaxLayoutWidth = 390
        vpnStatus.font = .systemFont(ofSize: 12, weight: .medium)
        vpnStatus.preferredMaxLayoutWidth = 390
        let save = NSButton(title: "Save", target: self, action: #selector(vpnSave))
        save.keyEquivalent = "\r"
        let g = NSGridView(views: [
            [label("Name:"), vpnNameField],
            [label("Server:"), vpnServerField],
            [label("Username:"), vpnUserField],
            [label("Password:"), passwordReveal.view],
            [label("2FA:"), vpnTwoFactorBox],
            [label("2FA secret:"), secretReveal.view],
            [NSGridCell.emptyContentView, secretButtons],
            [label("Code now:"), vpnCodeLabel],
            [NSGridCell.emptyContentView, note],
            [label("Reconnect:"), vpnAutoBox],
            [NSGridCell.emptyContentView, save],
            [NSGridCell.emptyContentView, vpnStatus],
        ])
        g.column(at: 0).xPlacement = .trailing
        g.rowAlignment = .firstBaseline
        g.rowSpacing = 12
        g.columnSpacing = 10
        g.row(at: 6).topPadding = -6
        return g
    }

    func tabView(_ tabView: NSTabView, didSelect item: NSTabViewItem?) {
        if (item?.identifier as? String) == "VPN" { vpnLoad() }
        if (item?.identifier as? String) == "Rules" { rulesLoad() }
    }

    /// Fills the VPN tab. Saved password and secret are never shown, only that they are there.
    func vpnLoad() {
        passwordReveal.setShown(false)
        secretReveal.setShown(false)
        vpnNameField.stringValue = defaults.string(forKey: "vpnName") ?? ""
        vpnServerField.stringValue = vpnServer
        // Password and 2FA secret only say whether they are saved; reading them needs Touch ID.
        vpnUserField.stringValue = vpnUsername
        vpnPasswordField.stringValue = ""
        vpnPasswordField.placeholderString = !vpnHasSecret("password") ? "Password" : "Saved, locked by Touch ID (leave empty to keep)"
        vpnTwoFactorBox.state = vpnTwoFactor ? .on : .off
        vpnAutoBox.state = vpnAutoReconnect ? .on : .off
        vpnSecretField.stringValue = ""
        vpnPendingSecret = nil
        // The saved secret's code shows only once a connect has unlocked it.
        vpnSavedSecret = vpnTwoFactor ? vpnUnlocked?.totp.flatMap(base32Decode).map {
            OTPAccount(name: "", issuer: "", secret: $0, algorithm: .sha1, digits: 6) } : nil
        vpnSecretField.placeholderString = !vpnHasSecret("totp") ? "Scan the QR code, or paste the secret" : "Saved, locked by Touch ID (leave empty to keep)"
        vpnStatus.stringValue = ""
        passwordReveal.refresh()
        secretReveal.refresh()
        vpnTwoFactorChanged()
        vpnCodeTimer?.invalidate()
        let t = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.vpnShowCode() }
        RunLoop.main.add(t, forMode: .common)
        vpnCodeTimer = t
        vpnShowCode()
    }

    /// Takes effect at once; turning it off also stops a reconnect that is waiting.
    @objc func vpnAutoChanged() {
        vpnAutoReconnect = vpnAutoBox.state == .on
        if !vpnAutoReconnect, dkRetryTimer != nil { dkStopReconnecting() }
    }

    @objc func vpnTwoFactorChanged() {
        let on = vpnTwoFactorBox.state == .on
        secretReveal.isEnabled = on
        vpnCodeLabel.textColor = on ? .labelColor : .tertiaryLabelColor
        vpnShowCode()
    }

    /// The secret being set up: a new one (scanned, from an image, or typed) or else the saved one.
    func vpnCurrentSecret() -> OTPAccount? {
        if let p = vpnPendingSecret { return p }
        let typed = vpnSecretField.stringValue
        if !typed.isEmpty { return parseOTPText(typed).first }
        return vpnSavedSecret
    }

    func vpnShowCode() {
        guard settingsWindow?.isVisible == true else { vpnCodeTimer?.invalidate(); return }
        guard vpnTwoFactorBox.state == .on, let a = vpnCurrentSecret() else { vpnCodeLabel.stringValue = "—"; return }
        let left = 30 - Int(Date().timeIntervalSince1970) % 30
        vpnCodeLabel.stringValue = "\(formatCode(totp(secret: a.secret, digits: a.digits, algorithm: a.algorithm)))   (\(left) s)"
    }

    /// Takes the text of a QR code: one account, or a pick when an export holds several.
    func vpnTakeQR(_ texts: [String]) {
        let accounts = texts.flatMap(parseOTPText)
        guard !accounts.isEmpty else { vpnSay("No QR code with a 2FA secret was found.", error: true); return }
        var chosen = accounts[0]
        if accounts.count > 1 {
            let a = NSAlert()
            a.messageText = "Which account is the VPN's?"
            a.informativeText = "The QR code holds \(accounts.count) accounts."
            let pop = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 320, height: 26))
            pop.addItems(withTitles: accounts.map(accountLabel))
            pop.selectItem(at: defaultAccountIndex(accounts, serverHost: serverHost(vpnServerField.stringValue),
                                                   username: vpnUserField.stringValue))
            a.accessoryView = pop
            a.addButton(withTitle: "Use This Account")
            a.addButton(withTitle: "Cancel")
            guard a.runModal() == .alertFirstButtonReturn else { return }
            chosen = accounts[max(0, pop.indexOfSelectedItem)]
        }
        vpnPendingSecret = chosen
        vpnSecretField.stringValue = ""
        vpnSecretField.placeholderString = "From QR: \(accountLabel(chosen))"
        secretReveal.refresh()
        vpnTwoFactorBox.state = .on
        vpnTwoFactorChanged()
        vpnSay("Secret read. Compare the code with your phone, then Save.", error: false)
    }

    @objc func vpnScanCamera() {
        let scanner = QRCameraScanner()
        cameraScanner = scanner
        scanner.start(onFound: { [weak self] text in self?.vpnTakeQR([text]) },
                      onError: { [weak self] msg in self?.vpnSay(msg, error: true) })
    }

    @objc func vpnScanImage() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.message = "Choose a screenshot or photo of the QR code"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        vpnTakeQR(readQRTexts(imageAt: url))
    }

    func vpnSay(_ text: String, error: Bool) {
        vpnStatus.stringValue = text
        vpnStatus.textColor = error ? .systemRed : .systemGreen
    }

    @objc func vpnSave() {
        let server = vpnServerField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = vpnUserField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard serverHost(server) != nil else { vpnSay("Enter the server, like vpn.example.com:443.", error: true); return }
        guard !user.isEmpty else { vpnSay("Enter the username.", error: true); return }
        let password = vpnPasswordField.stringValue
        guard !password.isEmpty || vpnHasSecret("password") else { vpnSay("Enter the password.", error: true); return }
        let twoFactor = vpnTwoFactorBox.state == .on
        var newSecret: OTPAccount?
        if twoFactor {
            newSecret = vpnPendingSecret ?? (vpnSecretField.stringValue.isEmpty ? nil : parseOTPText(vpnSecretField.stringValue).first)
            if !vpnSecretField.stringValue.isEmpty, newSecret == nil { vpnSay("That is not a 2FA secret.", error: true); return }
            guard newSecret != nil || vpnHasSecret("totp") else {
                vpnSay("Scan the 2FA QR code, or paste the secret.", error: true); return
            }
            if let a = newSecret, a.algorithm != .sha1 || a.digits != 6 {
                vpnSay("This account uses \(a.digits)-digit codes with \(a.algorithm); only the usual 6-digit codes work.", error: true); return
            }
        }
        // Sealing needs only the public key: no Touch ID to save.
        do {
            if !password.isEmpty || newSecret != nil {
                let key = try EnclaveKey.load(dir: secretsDir)
                if !password.isEmpty {
                    try secretFiles.save("password", password, to: key.publicKey)
                    if vpnUnlocked != nil { vpnUnlocked?.password = password }
                }
                if let a = newSecret {
                    let b32 = base32Encode(a.secret)
                    try secretFiles.save("totp", b32, to: key.publicKey)
                    if vpnUnlocked != nil { vpnUnlocked?.totp = b32 }
                }
            }
        } catch {
            vpnSay("Could not save: \(error.localizedDescription)", error: true); return
        }
        vpnUsername = user
        vpnServer = server
        vpnName = vpnNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        vpnTwoFactor = twoFactor
        vpnAutoReconnect = vpnAutoBox.state == .on
        vpnLoad()
        vpnSay("Saved. Click \(vpnName) to connect.", error: false)
        renderDK()
        render()
    }

    @objc func blockModeChanged(_ p: NSPopUpButton) { setBlockMode(p.indexOfSelectedItem == 1 ? "all" : "apps") }
    @objc func blockModeMenu(_ item: NSMenuItem) { setBlockMode(item.representedObject as? String ?? "apps") }

    func setBlockMode(_ wanted: String) {
        var new = wanted
        // Blocking the whole Mac needs the firewall helper: install it now if the shield is on.
        if new == "all", blockInIran, !helperUpToDate() {
            if let err = installHelper() {
                if !err.isEmpty { alert("Could not switch to blocking the internet", err) }
                new = "apps"
            }
        }
        blockMode = new
        modePopup?.selectItem(at: new == "all" ? 1 : 0)  // keep Settings in step with the menu
        render()
        refresh(force: true)
    }

    @objc func startModeChanged(_ s: NSPopUpButton) { startMode = startModes[max(0, s.indexOfSelectedItem)] }
    @objc func alwaysIconChanged(_ b: NSButton) { alwaysShowIcon = b.state == .on; applyMode() }
    @objc func debugLogChanged(_ b: NSButton) {
        debugLog = b.state == .on
        if debugLog { glog("debug mode on") }
    }

    /// Settings → General: open at login. Only the LaunchAgent file is written or removed: macOS reads it at the
    /// next login, and the app that is running now is left alone.
    @objc func openAtLoginChanged(_ b: NSButton) {
        let on = b.state == .on
        guard let exe = Bundle.main.executablePath, setOpenAtLogin(on, executable: exe) else {
            b.state = on ? .off : .on
            alert("Could not change opening at login", "The file \(loginAgentURL().path) could not be \(on ? "written" : "removed").")
            return
        }
        glog("open at login: \(on)")
    }

    /// Removes everything IP Guard keeps: settings, the VPN's secrets, logs, and the helpers it installed (as root,
    /// so macOS asks for the password). The VPN disconnects, the internet is unblocked, and the app quits: like
    /// before it was ever installed, for a clean test.
    @objc func resetEverything() {
        let a = NSAlert()
        a.messageText = "Reset everything?"
        a.informativeText = "IP Guard forgets all its settings and the VPN's server, username, password and 2FA secret, "
            + "and removes the helpers it installed (your Mac password is asked for that). The VPN disconnects, "
            + "the internet is unblocked, and IP Guard quits. To finish, move the app to the Trash."
        a.alertStyle = .warning
        a.addButton(withTitle: "Reset and Quit")
        a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        guard a.runModal() == .alertFirstButtonReturn else { return }
        dkWantUp = false
        dkRetryTimer?.invalidate()
        // VPN off and internet back while the helpers are still there.
        if processRunning("openconnect", user: "root") {
            _ = run("/bin/sh", ["-c", "/usr/bin/sudo -n \"$0\" disconnect", DKPaths.helper])
        }
        if blocked { _ = runHelper(["unblock"]) }
        // The helpers and their sudoers rules, as root.
        var root = "if [ -x '\(helperPath)' ]; then '\(helperPath)' uninstall; fi; "
        root += "/bin/rm -rf " + [DKPaths.installed, DKPaths.helper, DKPaths.sudoers, helperPath, sudoersPath]
            .map { "'\($0)'" }.joined(separator: " ")
        var err: NSDictionary?
        NSAppleScript(source: "do shell script \"\(root)\" with administrator privileges with prompt "
                      + "\"IP Guard needs your password to remove its helpers.\"")?.executeAndReturnError(&err)
        if err != nil { glog("reset: helpers not removed (no password)") }
        // The VPN's secrets (and any left in the Keychain from before), settings and logs.
        try? FileManager.default.removeItem(at: secretsDir.deletingLastPathComponent())
        for item in [DKKeychain.username, DKKeychain.password, DKKeychain.totp] where DKKeychain.has(item) { DKKeychain.delete(item) }
        for d in [Bundle.main.bundleIdentifier, oldBundleID].compactMap({ $0 }) { defaults.removePersistentDomain(forName: d) }
        defaults.synchronize()
        for f in [guardLog, dkLog, loginAgentURL().path] { try? FileManager.default.removeItem(atPath: f) }
        exit(0)  // not NSApp.terminate: that would save the window's place again
    }

    @objc func showInDockChanged(_ b: NSButton) {
        showInDock = b.state == .on
        applyMode()  // without a Dock icon the menu bar icon is always there
        NSApp.setActivationPolicy(showInDock ? .regular : .accessory)
        // Switching hides the app's windows for a moment: bring Settings back.
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            self.settingsWindow?.makeKeyAndOrderFront(nil)
        }
    }
    @objc func themeChanged(_ c: NSSegmentedControl) { theme = themes[max(0, c.selectedSegment)]; applyTheme() }

    @objc func menuRefresh() { refresh(force: true) }
    @objc func copyLocalIP() {
        guard let ip = localIPv4(signature: networkSignature()) else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ip, forType: .string)
    }

    @objc func copyIP() {
        guard let ip = lastIP else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ip, forType: .string)
    }

    // MARK: VPN

    var dkMenuTitle: String {
        if dkRetryTimer != nil { return "Stop Reconnecting \(vpnName)" }
        switch dkState {
        case .off, .failed: return "Connect \(vpnName)"
        case .connecting: return "Cancel \(vpnName)"
        case .connected: return "Disconnect \(vpnName)"
        case .disconnecting: return "Disconnecting \(vpnName)…"
        }
    }

    /// A secret saved: sealed, or still in the Keychain from before (moved on the next connect).
    func vpnHasSecret(_ name: String) -> Bool {
        secretFiles.has(name) || DKKeychain.has(name == "password" ? DKKeychain.password : DKKeychain.totp)
    }

    /// Settings → VPN has everything it needs, checked without reading any secret.
    var vpnLooksSetUp: Bool {
        serverHost(vpnServer) != nil && (!vpnUsername.isEmpty || DKKeychain.has(DKKeychain.username))
            && vpnHasSecret("password") && (!vpnTwoFactor || vpnHasSecret("totp"))
    }

    /// Unlocks the sealed secrets with the Touch ID just given (no second prompt) and keeps them in memory.
    /// Secrets still in the Keychain from before are moved first, once. Returns an error message, or nil.
    func vpnUnlock(context: LAContext) -> String? {
        do {
            let key = try EnclaveKey.load(dir: secretsDir, context: context)
            if vpnUsername.isEmpty, let u = DKKeychain.get(DKKeychain.username) { vpnUsername = u }
            for (name, item) in [("password", DKKeychain.password), ("totp", DKKeychain.totp)]
            where !secretFiles.has(name) && DKKeychain.has(item) {
                guard let v = DKKeychain.get(item) else { return "Could not read the \(name) from the Keychain." }
                try secretFiles.save(name, v, to: key.publicKey)
                DKKeychain.delete(item)
            }
            if secretFiles.has("password") { DKKeychain.delete(DKKeychain.username) }
            let password = try secretFiles.open("password", with: key)
            let totp = secretFiles.has("totp") ? try secretFiles.open("totp", with: key) : nil
            vpnUnlocked = (password, totp)
            return nil
        } catch {
            return "Could not unlock the VPN password: \(error.localizedDescription)"
        }
    }

    /// The server and credentials, or nil when something is missing or not unlocked yet.
    func vpnSetup() -> (server: String, user: String, password: String, secret: String?)? {
        guard serverHost(vpnServer) != nil, !vpnUsername.isEmpty, let u = vpnUnlocked, !u.password.isEmpty else { return nil }
        guard vpnTwoFactor else { return (vpnServer, vpnUsername, u.password, nil) }
        guard let secret = u.totp, base32Decode(secret) != nil else { return nil }
        return (vpnServer, vpnUsername, u.password, secret)
    }

    @objc func dkToggle() {
        // Waiting to reconnect: a click stops it.
        if dkRetryTimer != nil { dkStopReconnecting(); return }
        if dkState == .off || dkState == .failed, !vpnSupported() {
            alert("The VPN needs a newer Mac", "It runs on Macs with Apple Silicon and macOS 15 or later.")
            return
        }
        if dkState == .off || dkState == .failed {
            // Not set up yet: Settings → VPN instead of an error.
            guard vpnLooksSetUp, let host = serverHost(vpnServer) else { openVPNSettings(); return }
            if !dkHelperCurrent {
                NSApp.activate(ignoringOtherApps: true)
                if let err = installDKHelper(host: host) {
                    if !err.isEmpty { dkError = err; setDK(.failed); renderDK() }
                    return
                }
                guard dkHelperCurrent else { dkError = "The VPN helper did not install."; setDK(.failed); renderDK(); return }
            }
        }
        switch dkState {
        case .off, .failed:
            touchIDContext("connect to \(vpnName)") { ctx, why in
                guard let ctx else { self.dkAuthFailed(why); return }
                if let err = self.vpnUnlock(context: ctx) { self.dkError = err; self.setDK(.failed); self.renderDK(); return }
                self.dkWantUp = true
                self.dkRetries = 0
                self.dkConnect()
            }
        case .connected:
            touchID("disconnect \(vpnName)") { ok, why in
                guard ok else { self.dkAuthFailed(why); return }
                self.dkWantUp = false
                self.dkDisconnect()
            }
        case .connecting:
            dkWantUp = false
            dkDisconnect()
        case .disconnecting: break
        }
    }

    func dkAuthFailed(_ why: String) {
        dkLogLine("Touch ID: \(why)")
        // Cancelling is not an error; anything else is shown on the button.
        if why.localizedCaseInsensitiveContains("cancel") { return }
        dkError = why
        setDK(.failed)
        renderDK()
    }

    func dkLogLine(_ line: String) {
        let stamp = ISO8601DateFormatter().string(from: Date())
        let entry = "[\(stamp)] \(line)\n"
        guard debugLog else { dkMemLog += entry; return }
        guard let data = entry.data(using: .utf8) else { return }
        if !FileManager.default.fileExists(atPath: dkLog) { FileManager.default.createFile(atPath: dkLog, contents: nil) }
        if let h = FileHandle(forWritingAtPath: dkLog) { h.seekToEndOfFile(); h.write(data); h.closeFile() }
    }

    @objc func dkShowLog() {
        guard debugLog else {
            let a = NSAlert()
            a.messageText = "The VPN log is off"
            a.informativeText = "Logs are written only in debug mode. Turn it on, then connect again: "
                + "the VPN's output goes to IP Guard - VPN.log in your Logs folder."
            a.addButton(withTitle: "Turn On Debug Mode")
            a.addButton(withTitle: "Cancel")
            NSApp.activate(ignoringOtherApps: true)
            if a.runModal() == .alertFirstButtonReturn { debugLog = true; debugCheckbox?.state = .on; glog("debug mode on") }
            return
        }
        if !FileManager.default.fileExists(atPath: dkLog) { FileManager.default.createFile(atPath: dkLog, contents: nil) }
        NSWorkspace.shared.open(URL(fileURLWithPath: dkLog))
    }

    /// Two steps: the bundled openconnect signs in as the user (ADFS through vpn-sso, or username, password
    /// and 2FA code itself), then the root helper connects the root-owned copy with the session cookie.
    /// `freshLog` false (a reconnect) keeps the log, so it still shows why the VPN dropped.
    func dkConnect(freshLog: Bool = true) {
        guard let setup = vpnSetup() else { openVPNSettings(); return }
        if freshLog { dkMemLog = "" }
        // Debug mode: the sign-in's output goes to the VPN log. Otherwise it is read into memory, never to the disk.
        var log: Any = FileHandle.nullDevice
        var memOutput: Pipe?
        if debugLog {
            if freshLog || !FileManager.default.fileExists(atPath: dkLog) { FileManager.default.createFile(atPath: dkLog, contents: nil) }
            let fd = open(dkLog, O_WRONLY | O_APPEND)  // openconnect (as root) appends to the same log
            if fd >= 0 { log = FileHandle(fileDescriptor: fd, closeOnDealloc: true) }
        } else {
            let pipe = Pipe()
            memOutput = pipe
            log = pipe
        }
        // Read it while the sign-in runs, so a full pipe never stalls openconnect.
        let memRead = DispatchSemaphore(value: 0)
        var memText = ""
        if let memOutput {
            DispatchQueue.global().async {
                memText = String(decoding: memOutput.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                memRead.signal()
            }
        }
        // The 2FA secret goes to openconnect in a file only this user can read, gone when it exits.
        var tokenFile: String?
        if let secret = setup.secret {
            let path = NSTemporaryDirectory() + "vpn-totp-\(UUID().uuidString)"
            FileManager.default.createFile(atPath: path, contents: Data("base32:\(secret)".utf8),
                                           attributes: [.posixPermissions: 0o600])
            tokenFile = path
        }
        // vpn-sso (run by openconnect) reads the credentials from a file only this user can read, deleted below.
        let credentials = try? writeVPNCredentials(user: setup.user, password: setup.password, totp: setup.secret)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: DKPaths.signInOpenconnect)
        if let credentials {
            p.environment = ProcessInfo.processInfo.environment.merging(["IPL_VPN_CREDENTIALS": credentials]) { _, new in new }
        }
        p.arguments = authenticateArguments(ssoBrowser: DKPaths.bundled.appendingPathComponent("vpn-sso"),
                                            server: setup.server, user: setup.user, tokenFile: tokenFile)
        let input = Pipe(), output = Pipe()
        p.standardInput = input
        p.standardOutput = output
        p.standardError = log
        p.terminationHandler = { [weak self] proc in
            if let tokenFile { try? FileManager.default.removeItem(atPath: tokenFile) }
            if let credentials { try? FileManager.default.removeItem(atPath: credentials) }
            let out = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            if memOutput != nil { _ = memRead.wait(timeout: .now() + 2) }
            let mem = memText
            DispatchQueue.main.async {
                self?.dkMemLog += mem
                self?.dkAuthenticated(proc, out)
            }
        }
        do { try p.run() } catch {
            try? memOutput?.fileHandleForWriting.close()  // ends the reader above
            if let tokenFile { try? FileManager.default.removeItem(atPath: tokenFile) }
            if let credentials { try? FileManager.default.removeItem(atPath: credentials) }
            dkError = "Cannot run openconnect: \(error.localizedDescription)"
            setDK(.failed)
            return
        }
        input.fileHandleForWriting.write(Data((setup.password + "\n").utf8))
        try? input.fileHandleForWriting.close()
        dkLogLine("signing in to \(setup.server) as \(setup.user)")
        dkProcess = p
        setDK(.connecting)
    }

    /// Signed in (or not): hand the cookie to the root helper, which starts openconnect and returns once it
    /// has connected and detached.
    func dkAuthenticated(_ p: Process, _ out: String) {
        guard p === dkProcess else { return }
        dkProcess = nil
        if dkState == .disconnecting { setDK(.off); return }
        guard p.terminationStatus == 0, let auth = parseAuthenticateOutput(out) else {
            dkFailedFromLog("sign-in failed (openconnect exit \(p.terminationStatus))")
            return
        }
        let c = Process()
        c.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        c.arguments = ["-n", DKPaths.helper, "connect", auth.fingerprint, auth.connectURL] + (auth.resolve.map { [$0] } ?? [])
        let input = Pipe()
        // openconnect keeps this after it detaches, for as long as the VPN runs: the log file in debug mode,
        // otherwise nothing (never a pipe, which would break once the app quits).
        let fd = debugLog ? open(dkLog, O_WRONLY | O_APPEND) : -1
        let log = fd >= 0 ? FileHandle(fileDescriptor: fd, closeOnDealloc: true) : FileHandle.nullDevice
        c.standardInput = input
        c.standardOutput = log
        c.standardError = log
        c.terminationHandler = { [weak self] proc in DispatchQueue.main.async { self?.dkExited(proc) } }
        do { try c.run() } catch {
            dkError = "Cannot run the VPN helper: \(error.localizedDescription)"
            setDK(.failed)
            return
        }
        input.fileHandleForWriting.write(Data((auth.cookie + "\n").utf8))
        try? input.fileHandleForWriting.close()
        dkProcess = c
    }

    func dkExited(_ p: Process) {
        guard p === dkProcess else { return }
        dkProcess = nil
        if dkState == .disconnecting { setDK(.off); return }
        if p.terminationStatus == 0 {
            // The helper returns once openconnect has detached and runs on its own.
            let rootOC = processRunning("openconnect", user: "root")
            setDK(rootOC ? (vpnInterfaceUp() ? .connected : .connecting) : .off)
            return
        }
        dkFailedFromLog("the VPN helper exited with code \(p.terminationStatus)", signIn: false)
    }

    /// The most useful error from the log, shown on the button.
    /// Without debug mode only the sign-in's output is known: a failure after it says how to see more.
    func dkFailedFromLog(_ fallback: String, signIn: Bool = true) {
        guard debugLog || signIn else {
            dkError = fallback + ". Turn on debug mode (Settings → General) and connect again to log why"
            setDK(.failed)
            return
        }
        let text = debugLog ? (try? String(contentsOfFile: dkLog, encoding: .utf8)) ?? "" : dkMemLog
        dkError = signInFailureMessage(log: lastSignInAttempt(text), fallback: fallback)
        setDK(.failed)
    }

    func dkDisconnect() {
        let child = dkProcess.flatMap { $0.isRunning ? $0.processIdentifier : nil }
        setDK(.disconnecting)
        DispatchQueue.global().async {
            if let pid = child {
                // Still logging in: nothing runs as root yet, stop the sign-in and its helpers.
                for t in descendants(of: pid).reversed() { kill(t.pid, SIGTERM) }
                kill(pid, SIGTERM)
                return
            }
            // openconnect runs as root: the helper stops it (Touch ID was already asked).
            let rc = run("/bin/sh", ["-c", "/usr/bin/sudo -n \"$0\" disconnect >>\"$1\" 2>&1", DKPaths.helper,
                                     self.debugLog ? self.dkLog : "/dev/null"])
            let still = processRunning("openconnect", user: "root")
            DispatchQueue.main.async {
                self.dkLogLine("disconnect: helper exit \(rc)\(still ? ", openconnect still running" : "")")
                if still {
                    self.dkError = "Could not disconnect (helper exit \(rc))." + (self.debugLog ? " See the log." : "")
                    self.dkState = .connected
                    self.setDK(.failed)
                    self.renderDK()
                }
            }
        }
    }

    func dkPoll() {
        let rootOC = processRunning("openconnect", user: "root")
        let child = dkProcess?.isRunning == true
        let up: DKState = rootOC ? (vpnInterfaceUp() ? .connected : .connecting) : (child ? .connecting : .off)
        // The app started while the VPN was up (a relaunch or an update): keep it up as well.
        if !dkPolledOnce { dkPolledOnce = true; if rootOC { dkWantUp = true } }
        switch dkState {
        case .disconnecting: if !rootOC && !child { setDK(.off) }
        case .failed: if rootOC { setDK(up) }
        default: setDK(up)
        }
    }

    func setDK(_ s: DKState) {
        if s != dkState, s != .failed { dkError = "" }
        let was = dkState
        let changed = s != dkState
        dkState = s
        if s == .connected { dkRetries = 0 }
        if changed { dkMaybeReconnect(from: was, to: s); renderDK() }
    }

    /// The VPN went off or failed: reconnect it if the user still wants it up (see reconnectDecision).
    func dkMaybeReconnect(from was: DKState, to s: DKState) {
        switch reconnectDecision(enabled: vpnAutoReconnect, wantUp: dkWantUp, from: was, to: s,
                                 attempts: dkRetries, error: dkError) {
        case .nothing: return
        case .giveUp(let why):
            dkWantUp = false
            dkRetries = 0
            dkError = why
            dkState = .failed
            dkLogLine("auto-reconnect: \(why)")
        case .retry(let attempt, let after):
            dkRetries = attempt
            dkLogLine("auto-reconnect: \(was == .connected ? "the VPN dropped; " : "")try \(attempt) of \(maxReconnectAttempts) in \(Int(after)) s")
            dkRetryTimer?.invalidate()
            dkRetryTimer = Timer.scheduledTimer(withTimeInterval: after, repeats: false) { [weak self] _ in self?.dkAutoConnect() }
            // IP Guard is blocking: apply its rules again now, so a sign-in page the last try could not
            // reach (and has just been added) is open for the next one.
            if blocked { Task { @MainActor in await self.setBlocked(true) } }
        }
    }

    /// A reconnect: no Touch ID (the user already approved this connection), and the log is kept.
    func dkAutoConnect() {
        dkRetryTimer = nil
        guard dkWantUp, dkState == .off || dkState == .failed else { renderDK(); return }
        // After the app restarted, the secrets are locked until a Touch ID: ask for a click instead.
        if vpnUnlocked == nil {
            dkWantUp = false
            dkRetries = 0
            dkError = "The VPN dropped. Click to reconnect (Touch ID)."
            dkState = .failed
            notify("\(vpnName) dropped. Click it to reconnect (Touch ID).")
            renderDK()
            return
        }
        guard vpnLooksSetUp, dkHelperCurrent else {
            dkWantUp = false
            dkRetries = 0
            dkError = "Stopped reconnecting: the VPN needs setting up again. Click to connect."
            dkState = .failed
            renderDK()
            return
        }
        dkConnect(freshLog: false)
    }

    func dkStopReconnecting() {
        dkWantUp = false
        dkRetries = 0
        dkRetryTimer?.invalidate()
        dkRetryTimer = nil
        dkLogLine("auto-reconnect: stopped by the user")
        renderDK()
    }

    /// Grey when off, green when on and watching, yellow while the internet is paused for a network
    /// change, red while it is blocking (the internet, or the chosen apps).
    /// Grey off, green on and watching, yellow paused for a network change, red blocking.
    var guardColor: NSColor {
        holding ? .systemYellow : (blocked && !vpnOnly) || appsBlocked ? .systemRed : blockInIran ? .systemBlue : .systemGray
    }

    /// The shield: ✓ inside while it protects, ✗ while it blocks, plain while paused, an outline when off.
    var guardSymbol: String {
        holding ? "shield.fill" : (blocked && !vpnOnly) || appsBlocked ? "xmark.shield.fill"
            : blockInIran ? "checkmark.shield.fill" : "shield"
    }

    /// The shield as an image in its color, with the ✓ or ✗ in white.
    func guardShield(pointSize: CGFloat) -> NSImage? {
        let colors: [NSColor] = guardSymbol.contains("mark") ? [.white, guardColor] : [guardColor]
        return NSImage(systemSymbolName: guardSymbol, accessibilityDescription: "Guard")?
            .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: pointSize, weight: .bold)
                .applying(NSImage.SymbolConfiguration(paletteColors: colors)))
    }

    func renderGuard() {
        let what = blockMode == "all" ? "the internet is blocked" : "the chosen apps are closed"
        let c = guardColor
        let tip = holding ? "Network changed: the internet is paused until the new IP is known."
            : vpnOnly ? "Iranian network: only VPN traffic gets out, so a VPN that drops cannot leak. Click to turn off (Touch ID)."
            : blocked || appsBlocked ? "Your IP is in Iran: \(what). Click to turn off (Touch ID)."
            : blockInIran ? "On: \(what) whenever your IP is in Iran. Click to turn off (Touch ID)."
            : "Off: click so that \(what) whenever your IP is in Iran (Touch ID). Choose in Settings."
        let t = NSMutableAttributedString(string: "  ")
        if let img = guardShield(pointSize: 12) {
            let a = NSTextAttachment()
            a.image = img
            a.bounds = NSRect(x: 0, y: -2, width: img.size.width, height: img.size.height)
            t.append(NSAttributedString(attachment: a))
        }
        t.append(NSAttributedString(string: " Guard  ", attributes: [
            .foregroundColor: fgColor, .font: NSFont.systemFont(ofSize: 11, weight: .semibold),
        ]))
        guardButton.attributedTitle = t
        guardButton.toolTip = tip
        let on = blocked || appsBlocked || holding
        guardButton.layer?.backgroundColor = cg(on ? c.withAlphaComponent(0.28)
                                                : blockInIran ? NSColor.systemBlue.withAlphaComponent(0.25) : chipColor)
    }

    func renderDK() {
        let (c, label, tip): (NSColor, String, String) = {
            if dkRetryTimer != nil {
                return (.systemYellow, vpnName, "The VPN dropped. Reconnecting (try \(dkRetries) of \(maxReconnectAttempts))… click to stop")
            }
            switch dkState {
            case .off: return (.systemGray, vpnName, !vpnLooksSetUp ? "Set up the VPN in Settings" : "Connect to \(vpnName)")
            case .connecting: return (.systemYellow, vpnName, "Connecting… click to cancel")
            case .connected: return (.systemGreen, vpnName, "Connected. Click to disconnect")
            case .disconnecting: return (.systemYellow, vpnName, "Disconnecting…")
            case .failed: return (.systemRed, vpnName, "Failed: \(dkError)\nClick to retry. Right-click → Show VPN Log")
            }
        }()
        let t = NSMutableAttributedString(string: "  ●", attributes: [.foregroundColor: c, .font: NSFont.systemFont(ofSize: 9)])
        t.append(NSAttributedString(string: " \(label)  ", attributes: [
            .foregroundColor: fgColor, .font: NSFont.systemFont(ofSize: 11, weight: .semibold),
        ]))
        dkButton.attributedTitle = t
        // Spinner only while connecting or disconnecting, and only when the button is visible.
        let busy = (dkState == .connecting || dkState == .disconnecting || dkRetryTimer != nil) && !dkButton.isHidden
        dkSpinner.isHidden = !busy
        if busy { dkSpinner.startAnimation(nil) } else { dkSpinner.stopAnimation(nil) }
        dkButton.toolTip = tip
        dkButton.layer?.backgroundColor = cg(dkState == .connected ? NSColor.systemGreen.withAlphaComponent(0.25) : chipColor)
        renderStatusItem()
        if panel != nil, !inMenuBar { resizePanel() }
    }

    // MARK: Block in Iran

    /// Turning it on or off asks for Touch ID (or the Mac password) first.
    @objc func toggleBlock() {
        let turningOn = !blockInIran
        touchID(turningOn ? "turn on protection while your IP is in Iran" : "turn off protection while your IP is in Iran") { ok, _ in
            guard ok else { return }  // cancelled or failed: nothing changes
            turningOn ? self.blockOn() : self.blockOff()
        }
    }

    func blockOn() {
        if !helperUpToDate() {
            if let err = installHelper() {
                if !err.isEmpty { alert("Could not turn on blocking", err) }
                return
            }
        }
        blockInIran = true
        render()
        refresh(force: true)
    }

    func blockOff() {
        blockInIran = false
        Task { @MainActor in
            if blocked { await setBlocked(false) }
            holding = false
            if appsBlocked { setAppsBlocked(false) }
            render()
            refresh(force: true)
        }
    }

    @objc func editAllowed() {
        let a = NSAlert()
        a.messageText = "VPN servers to keep open"
        a.informativeText = """
        While the internet is blocked, only these addresses stay reachable, so your VPN can reconnect. \
        Use IP addresses or host names, separated by spaces or commas. The VPN from Settings is always kept open.
        """
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        field.stringValue = allowedAddresses
        field.placeholderString = "vpn.example.com 203.0.113.7"
        a.accessoryView = field
        a.addButton(withTitle: "Save")
        a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        a.window.initialFirstResponder = field
        guard a.runModal() == .alertFirstButtonReturn else { return }
        allowedAddresses = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        needsReapply = true
        refresh(force: true)
    }

    func alert(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        NSApp.activate(ignoringOtherApps: true)
        a.runModal()
    }

    /// Turns the block on (or applies it again with the current interfaces and addresses) or off.
    @MainActor @discardableResult
    func setBlocked(_ on: Bool) async -> Bool {
        if on && !blockInIran { return false }
        // One at a time, in order: a slow "block" must never land after a later "unblock".
        let previous = helperChain
        let vpnHosts = vpnHostsToKeepOpen(server: vpnServer, signInHost: defaults.string(forKey: "vpnSignInHost"))
        let learnedAtStart = learnedServers
        let allow = [vpnHosts, lookupHosts, allowedAddresses, learnedAtStart.joined(separator: " ")].joined(separator: " ")
        let job = Task.detached { () -> (Bool, [String], [String], Bool) in
            _ = await previous?.value
            guard on else { return (runHelper(["unblock"]).ok, [], [], false) }
            let vpns = vpnProcessIDs()
            let now = vpnServerAddresses(pids: vpns)
            let addrs = resolveWithCache(allow) + now + vpnExcludedHosts(routes: routeTable())
            // While a VPN program runs, new connections are dropped instead of refused: a VPN connecting to a
            // server not yet known waits (SYN sent) long enough to be seen, and its next try gets through.
            let drop = !vpns.isEmpty && helperUpToDate()  // an older helper has no --drop
            return (runHelper(["block"] + (drop ? ["--drop"] : []) + addrs).ok, now, addrs, drop)
        }
        helperChain = Task { await job.value.0 }
        let (ok, seen, addrs, drop) = await job.value
        glog(on ? "block ok=\(ok)\(drop ? " drop" : "") open=\(addrs)" : "unblock ok=\(ok)")
        remember(seen)
        if ok { blocked = on; blockDrops = on && drop; needsReapply = false; lastApplied = Date(); if !on { vpnOnly = false } }
        // Servers learned (and opened) while this block was being built are not in it: open them again.
        let missed = learnedServers.filter { !learnedAtStart.contains($0) && !addrs.contains($0) }
        if ok, on, !missed.isEmpty { openNow(missed) }
        render()
        return ok
    }

    /// Something about the connection changed: pause the internet at once (if the shield is on),
    /// and decide again as soon as the new IP is known.
    func networkChanged() {
        glog("network changed: \(networkSignature())")
        lastSignature = networkSignature()
        // Rules: decide again at once, and once more when the new route and DHCP lease have settled.
        rulesTick()
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self.rulesTick() }
        netGen += 1
        vpnOnly = false  // decided again by the next check
        needsReapply = true  // new interfaces must be covered by the block
        guard blockInIran else { DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.refresh(force: true) }; return }
        if !blocked { holding = true }
        Task { @MainActor in
            await setBlocked(true)
            if holding { showHolding() }
            try? await Task.sleep(nanoseconds: 1_000_000_000)  // let the new connection settle
            refresh(force: true)
        }
    }

    func learnServers() {
        DispatchQueue.global().async {
            let vpns = vpnProcessIDs()
            let found = vpnServerAddresses(pids: vpns)
            let wantDrop = !vpns.isEmpty && helperUpToDate()  // as setBlocked decides
            DispatchQueue.main.async {
                self.remember(found)
                // A VPN app started or quit while blocked: apply the block again, dropping or refusing.
                if self.blocked, self.blockDrops != wantDrop {
                    self.needsReapply = true
                    self.refresh(force: true)
                }
            }
        }
    }

    func remember(_ found: [String]) {
        var list = learnedServers
        let new = found.filter { !list.contains($0) }
        guard !new.isEmpty else { return }
        list.append(contentsOf: new)
        if list.count > 100 { list.removeFirst(list.count - 100) }
        learnedServers = list
        if blocked { openNow(new) }
    }

    /// Opens VPN servers in the running block at once: added to its table, without rebuilding the rules
    /// (no DNS, open connections kept), so a VPN app connecting while blocked gets through on its next try.
    func openNow(_ addrs: [String]) {
        guard helperUpToDate() else { needsReapply = true; refresh(force: true); return }
        DispatchQueue.global().async {
            let r = runHelper(["allow"] + addrs)
            glog("allow ok=\(r.ok) \(addrs)")
            if !r.ok { DispatchQueue.main.async { self.needsReapply = true; self.refresh(force: true) } }
        }
    }

    func retrySoon() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { self.refresh(force: true) }
    }

    func showHolding() {
        show(.systemYellow, flag: "⏸", title: "Internet paused · network changed",
             sub: "Checking the new IP before letting anything out")
    }

    /// Closes the chosen apps now and keeps closing them, or stops and reopens the apps it closed.
    func setAppsBlocked(_ on: Bool) {
        appsBlocked = on
        if on {
            quitBlockedApps()
        } else {
            let urls = closedApps
            closedApps = []
            let cfg = NSWorkspace.OpenConfiguration()
            cfg.activates = false
            for u in urls { NSWorkspace.shared.openApplication(at: u, configuration: cfg) }
            if !urls.isEmpty { notify("Your IP is outside Iran again: reopened the apps that were closed.") }
        }
        render()
    }

    /// Force-quits every chosen app that is running. Not a normal quit: a "Save changes?" dialog
    /// would keep the app running, and online.
    func quitBlockedApps() {
        let ids = blockedApps
        var names: [String] = []
        for app in NSWorkspace.shared.runningApplications {
            guard let id = app.bundleIdentifier, ids.contains(id), !app.isTerminated else { continue }
            if app.forceTerminate() {
                names.append(app.localizedName ?? id)
                if let u = app.bundleURL, !closedApps.contains(u) { closedApps.append(u) }
            }
        }
        if !names.isEmpty { notify("Your IP is in Iran: closed \(names.joined(separator: ", ")).") }
    }

    /// Blocked. "Iran IP" only with an IP this check found: a check that got no IP (the connection is down,
    /// or only Iran's DNS filter answered) says what it knows, never an old IP.
    func showBlocked(ip: String?, iranNetwork: Bool) {
        if let ip {
            show(.systemRed, flag: "⛔", title: "Internet blocked · Iran IP", sub: "Turn on your VPN · \(ip)")
        } else if iranNetwork {
            show(.systemRed, flag: "⛔", title: "Internet blocked · Iranian network", sub: "No IP found · turn on your VPN")
        } else {
            show(.systemRed, flag: "⛔", title: "Internet blocked · no answer", sub: "No connection, or the VPN is not through yet")
        }
    }

    // MARK: Data

    func refresh(force: Bool = false) {
        if checking || ProcessInfo.processInfo.environment["IPL_SNAPSHOT"] != nil { return }
        checking = true
        let gen = netGen
        Task { @MainActor in
            defer { checking = false }
            // Turned off, or switched to closing apps: lift a block that no longer applies.
            if blocked && (!blockInIran || (blockMode == "apps" && !holding)) {
                if await setBlocked(false) { holding = false }
            }
            if appsBlocked && (!blockInIran || blockMode != "apps") { setAppsBlocked(false) }
            let closedNote = " · chosen apps closed"
            let tunnel = vpnInterfaceUp() ? "VPN" : (systemProxyOn() ? "Proxy" : "Direct")
            var foundIP: String?
            if blocked, let own = await fetchOwnIPOpen() {
                foundIP = own.ip
                if let g = own.geo { cacheGeo(g) }
            } else if !blocked {
                foundIP = await fetchPublicIP()
            }
            if let ip = foundIP {
                if let c = cachedGeo(ip) {
                    lastIP = ip
                    geo = c
                } else if ip != lastIP || geo == nil || force {
                    if ip != lastIP, !blocked { show(.systemYellow, flag: "🌐", title: "Locating…", sub: "\(ip) · \(tunnel)") }
                    lastIP = ip
                    geo = await fetchGeo(ip: ip, onlyOpen: blocked)
                    if let g = geo, g.ip == ip { cacheGeo(g) }
                }
            } else if !blocked {
                lastIP = nil; geo = nil
            }
            var answer = foundIP == nil ? nil : geo
            // The lookup services are filtered in Iran, so on an Iranian network without a VPN nothing answers.
            // Then look for Iran's DNS filter: filtered sites resolve to its own 10.10.34.x addresses. Only with a
            // Wi-Fi or Ethernet network: without one, an answer the Mac still has cached is not about any network.
            // It tells where the network is, not the IP: with no IP found, the window says so instead of "Iran IP".
            let noIP = foundIP == nil
            var iranNetwork = false
            if answer == nil, !physicalNetworkKey(networkSignature()).isEmpty,
               await Task.detached(operation: { iranianDNSFilter() }).value {
                iranNetwork = true
                glog("lookups failed, Iran's DNS filter seen: the network is in Iran")
                answer = Geo(ip: foundIP ?? "IP unknown", countryCode: "IR", country: "Iran", city: "", isp: "filtered network")
            }
            guard let g = answer else {
                // While blocked, a failed check is expected: stay blocked until a check shows another country.
                if blocked {
                    glog("check failed while blocked (holding=\(holding))")
                    if needsReapply || Date().timeIntervalSince(lastApplied) > 10 { await setBlocked(true) }
                    if holding { showHolding(); retrySoon() } else { showBlocked(ip: nil, iranNetwork: false) }
                    return
                }
                if appsBlocked { quitBlockedApps() }  // no answer is not proof of leaving Iran
                if let ip = foundIP {
                    show(.systemYellow, flag: "🌐", title: "Location unknown", sub: "\(ip) · \(tunnel)" + (appsBlocked ? closedNote : ""))
                } else {
                    show(.systemRed, flag: "🌐", title: "No internet", sub: tunnel + (appsBlocked ? closedNote : ""))
                }
                return
            }
            glog("check: \(g.ip) \(g.countryCode) blocked=\(blocked) holding=\(holding) gen=\(gen)/\(netGen)")
            // The network changed again while checking: this answer may be about the old one.
            if gen != netGen { retrySoon(); return }
            let place = g.city.isEmpty ? g.country : "\(g.country) · \(g.city)"
            let isp = g.isp.isEmpty ? "" : " · \(g.isp)"
            // The network itself: known from this check when nothing tunnels, otherwise asked directly
            // (on a new network, then every 5 minutes), and remembered per network.
            let phys = physicalNetworkKey(networkSignature())
            if phys != directKey { directKey = phys; directCountry = directCountries[phys]; directCheckedAt = .distantPast }
            if tunnel == "Direct" {
                directCountry = g.countryCode
                directCheckedAt = Date()
            } else if blockInIran && blockMode == "all" && Date().timeIntervalSince(directCheckedAt) > 300 {
                directCheckedAt = Date()
                if let d = await fetchDirectGeo() {
                    directCountry = d.countryCode
                    glog("direct check: \(d.ip) \(d.countryCode)")
                }
            }
            if let c = directCountry, !phys.isEmpty, directCountries[phys] != c { directCountries[phys] = c }
            let action = blockInIran ? guardAction(mode: blockMode, exitCountry: g.countryCode, directCountry: directCountry) : .open
            if action == .vpnOnly {
                holding = false
                vpnOnly = true
                if !blocked || needsReapply || Date().timeIntervalSince(lastApplied) > 30 {
                    guard await setBlocked(true) else {
                        show(.systemRed, flag: flag(g.countryCode), title: "Could not block the internet",
                             sub: "\(g.ip) · turn the shield off and on again")
                        return
                    }
                    vpnOnly = true
                }
                if appsBlocked { setAppsBlocked(false) }
                show(.systemGreen, flag: flag(g.countryCode), title: place, sub: "\(g.ip)\(isp) · only \(tunnel) traffic")
                return
            }
            vpnOnly = false
            if blockInIran && blockMode == "apps" && g.countryCode.uppercased() == "IR" {
                // Close the apps first, then let the rest of the Mac back online.
                if appsBlocked { quitBlockedApps() } else { setAppsBlocked(true) }
                if blocked, await setBlocked(false) { holding = false }
                if noIP {
                    show(.systemRed, flag: "🌐", title: "No internet · Iranian network", sub: "\(tunnel)\(closedNote)")
                } else {
                    show(.systemRed, flag: flag(g.countryCode), title: place, sub: "\(g.ip)\(isp) · \(tunnel)\(closedNote)")
                }
                return
            }
            if blockInIran && blockMode == "all" && g.countryCode.uppercased() == "IR" {
                holding = false  // confirmed: stays blocked until the IP is outside Iran
                if !blocked || needsReapply {
                    guard await setBlocked(true) else {
                        show(.systemRed, flag: flag(g.countryCode), title: "Could not block the internet",
                             sub: "\(g.ip) · turn the shield off and on again")
                        return
                    }
                }
                showBlocked(ip: noIP ? nil : g.ip, iranNetwork: iranNetwork)
                return
            }
            if blocked, await setBlocked(false) { holding = false }
            if appsBlocked { setAppsBlocked(false) }
            // Orange when traffic exits in your home country (not tunneled out), green otherwise.
            if noIP {
                show(.systemRed, flag: "🌐", title: "No internet", sub: "\(tunnel) · Iranian network")
                return
            }
            let c: NSColor = g.countryCode.uppercased() == homeCountry ? .systemOrange : .systemGreen
            show(c, flag: flag(g.countryCode), title: place, sub: "\(g.ip)\(isp) · \(tunnel)")
        }
    }

    func show(_ c: NSColor, flag f: String, title t: String, sub s: String) {
        color = c
        flagLabel.stringValue = f
        title.stringValue = t
        sub.stringValue = s
        render()
    }

    func render() {
        dot.layer?.backgroundColor = color.cgColor
        renderGuard()
        updateMenuInfo()
        if panel != nil { syncStatusItem() }
        renderStatusItem()
        if !inMenuBar { resizePanel() }
    }

    /// The VPN from Settings in the menu bar: a green lock while connected, yellow while connecting or reconnecting.
    var vpnBadgeColor: NSColor? {
        if dkRetryTimer != nil { return .systemYellow }
        switch dkState {
        case .connected: return .systemGreen
        case .connecting, .disconnecting: return .systemYellow
        case .off, .failed: return nil
        }
    }

    func renderStatusItem() {
        if let button = statusItem?.button {
            let str = NSMutableAttributedString()
            // While IP Guard is on, its shield takes the dot's place, in its color:
            // green watching, yellow paused, red blocking.
            if blockInIran, let img = guardShield(pointSize: 12) {
                let a = NSTextAttachment()
                a.image = img
                a.bounds = NSRect(x: 0, y: -1.5, width: img.size.width, height: img.size.height)
                str.append(NSAttributedString(attachment: a))
            } else {
                str.append(NSAttributedString(string: "●", attributes: [
                    .foregroundColor: color, .font: NSFont.systemFont(ofSize: 11), .baselineOffset: 1,
                ]))
            }
            if let c = vpnBadgeColor,
               let img = NSImage(systemSymbolName: "lock.fill", accessibilityDescription: "VPN")?
                   .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 10, weight: .bold)
                       .applying(NSImage.SymbolConfiguration(paletteColors: [c]))) {
                let a = NSTextAttachment()
                a.image = img
                a.bounds = NSRect(x: 0, y: -0.5, width: img.size.width, height: img.size.height)
                str.append(NSAttributedString(string: " "))
                str.append(NSAttributedString(attachment: a))
            }
            str.append(NSAttributedString(string: " \(flagLabel.stringValue)", attributes: [
                .font: NSFont.systemFont(ofSize: 14),
            ]))
            button.attributedTitle = str
            let vpn = dkRetryTimer != nil ? "\n\(vpnName): reconnecting"
                : dkState == .connected ? "\n\(vpnName): connected"
                : dkState == .connecting ? "\n\(vpnName): connecting" : ""
            button.toolTip = "\(title.stringValue)\n\(sub.stringValue)" + (blockInIran ? "\nGuard on" : "") + vpn
        }
    }

    func resizePanel() {
        guard !animating, !inMenuBar, !panel.isMiniaturized else { return }
        // Fit the content, keeping the top-right corner where the user put it.
        let fit = panel.contentView!.fittingSize
        let w = min(max(fit.width, 180), 660)
        let old = panel.frame
        var f = NSRect(x: old.maxX - w, y: old.maxY - fit.height, width: w, height: fit.height)
        // Never off screen.
        if let v = (panel.screen ?? NSScreen.main)?.visibleFrame {
            f.origin.x = min(max(f.minX, v.minX), v.maxX - f.width)
            f.origin.y = min(max(f.minY, v.minY), v.maxY - f.height)
        }
        panel.setFrame(f, display: true)
    }
}

// The app was called IP Locator until 2026-12-13: its settings move over on the first launch under the new name.
migrateSettings(from: oldBundleID, to: .standard)

// openconnect --authenticate runs vpn-sso, which runs this binary as `IPGuard --vpn-sso <url>`: sign in to
// ADFS with the credentials from Settings → VPN, hand the token to openconnect, and exit. No window.
if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--vpn-sso" {
    func fail(_ message: String) -> Never {
        FileHandle.standardError.write(Data("vpn-sso: \(message)\n".utf8))
        // openconnect waits for the token on its listener with no timeout: stop it, so the app sees the
        // failure and shows this message. Only when the parent really is openconnect.
        var name = [CChar](repeating: 0, count: 256)
        if proc_name(getppid(), &name, UInt32(name.count)) > 0, String(cString: name) == "openconnect" {
            kill(getppid(), SIGTERM)
        }
        exit(1)
    }
    guard let ssoURL = URL(string: CommandLine.arguments[2]) else { fail("bad sign-in URL") }
    // From the app, in a file only this user can read (writeVPNCredentials); the app deletes it afterwards.
    guard let path = ProcessInfo.processInfo.environment["IPL_VPN_CREDENTIALS"], let creds = readVPNCredentials(path) else {
        fail("no username or password in Settings → VPN")
    }
    let user = creds.user, password = creds.password
    // ADFS always asks for the code; without a 2FA secret it fails there with a clear message.
    let secret = creds.totp.flatMap(base32Decode) ?? Data()
    let signIn = ADFSSignIn(credentials: DKCredentials(username: user, password: password, totpSecret: secret))
    let done = DispatchSemaphore(value: 0)
    var failure: String?
    Task {
        do { try await signIn.run(ssoURL: ssoURL) } catch { failure = (error as? ADFSError)?.description ?? "\(error.localizedDescription)" }
        // IP Guard keeps the sign-in page reachable while it blocks, so the VPN can sign in again: the page
        // seen, or the one it could not reach (blocked), which is then opened for the next try.
        let d = UserDefaults.standard
        if let hosts = addSignInHost(d.string(forKey: "vpnSignInHost"), signIn.signInHost ?? signIn.unreachableHost,
                                     server: d.string(forKey: "vpnServer") ?? "") {
            d.set(hosts, forKey: "vpnSignInHost")
        }
        done.signal()
    }
    done.wait()
    if let failure { fail(failure) }
    exit(0)
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(UserDefaults.standard.object(forKey: "showInDock") as? Bool ?? true ? .regular : .accessory)  // shows in the Dock; clicking the Dock icon brings the window back

// App menu (top of the screen while IP Guard is active): Hide and Quit with their usual shortcuts.
let mainMenu = NSMenu()
let appMenuItem = NSMenuItem()
mainMenu.addItem(appMenuItem)
let appMenu = NSMenu()
appMenu.addItem(withTitle: "Settings…", action: #selector(AppDelegate.openSettings), keyEquivalent: ",").target = delegate
appMenu.addItem(.separator())
appMenu.addItem(withTitle: "Hide IP Guard", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
appMenu.addItem(.separator())
appMenu.addItem(withTitle: "Quit IP Guard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
appMenuItem.submenu = appMenu
let editMenuItem = NSMenuItem()
mainMenu.addItem(editMenuItem)
let editMenu = NSMenu(title: "Edit")
editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
editMenu.addItem(.separator())
editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
editMenuItem.submenu = editMenu
app.mainMenu = mainMenu
app.run()
