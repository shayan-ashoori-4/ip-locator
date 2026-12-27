<p align="center"><img src="icon.png" width="128" alt="IP Guard icon"></p>

# IP Guard

*Formerly IP Locator. Updating keeps your settings.*

A small macOS app that keeps your Mac from going online with an Iranian IP (**Guard**), connects to a Cisco AnyConnect VPN with Microsoft ADFS sign-in and 2FA in one click and reconnects it by itself (**VPN**), and shows your public IP address and where it appears to be from. It floats above your windows or sits in the menu bar.

![Window](docs/full.png)

## Features

- Country flag, country and city, IP address, ISP and connection type: `VPN` (a tunnel is up), `Proxy` (a system proxy is on) or `Direct`.
- Status dot: green when traffic leaves from another country than your own, orange when it leaves from your home country, red when there is no internet.
- Updates every 5 seconds and right away when the network changes.
- Stays on top of other windows, on the desktop you are on. Drag it anywhere; it remembers its position.
- Minimize it to the Dock (`–`), or move it to the menu bar (⋯ → **Move to Menu Bar**). The menu bar icon's menu shows the same details plus live download and upload speed. A lock beside the icon shows the app's own VPN: green while connected, yellow while it connects or reconnects.
- **Guard**: while your IP is in Iran, block the whole internet or close the apps you choose (see below).
- **VPN**: Cisco AnyConnect servers, with Microsoft ADFS sign-in and 2FA codes filled in for you (see below).
- **Rules**: block the addresses you choose, always or whenever the Mac is not on a network you trust, such as your company's VPN or Wi-Fi; or send addresses direct, around the VPN (see below).
- Settings (`⌘,`): **Reset Everything…** (start over as if never installed), debug mode (the Guard and VPN logs, off by default), whether the app opens when you log in, how it opens, whether it shows in the Dock (off: menu bar only), whether the menu bar icon is always there, and light, dark or system appearance.

## Install

Needs macOS 13 or later; runs on Apple Silicon and Intel Macs. The VPN needs Apple Silicon and macOS 15 or later.

### Download

1. Download `IP-Guard-<version>.dmg` from the [latest release](https://github.com/shayan-ashoori-4/ip-locator/releases/latest) and open it. (A `.zip` is there too.)
2. Drag `IP Guard.app` onto the Applications shortcut.
3. The app is not notarized by Apple, so macOS blocks it the first time. Do one of these:
   - Open it once, then go to **System Settings → Privacy & Security** and click **Open Anyway**.
   - Or run: `xattr -dr com.apple.quarantine "/Applications/IP Guard.app"`

### Build from source

You need the Xcode Command Line Tools (`xcode-select --install`). Building also needs [Homebrew](https://brew.sh) with `openconnect` installed (`brew install openconnect`): the build bundles openconnect from Homebrew's ready-made builds, and takes `vpnc-script` and the certificate list from your Homebrew.

```bash
git clone https://github.com/shayan-ashoori-4/ip-locator.git
cd ip-locator
./build.sh            # builds and opens ~/Applications/IP Guard.app
./build.sh --login    # same, and starts it at login
./build.sh --dist     # only makes dist/IP-Guard-<version>.dmg and .zip
tests/run.sh          # unit tests
```

## Use

| Action | How |
| --- | --- |
| Menu: refresh, copy IP, copy local IP, VPN, Guard, settings, quit | ⋯ on the window, right-click the window, or click the menu bar icon |
| Minimize to the Dock | `–` on the window |
| Move to the menu bar / bring the window back | ⋯ → **Move to Menu Bar** / **Show Window**, or click the Dock icon |
| Guard on / off | The **Guard** button (Touch ID) |
| Connect / disconnect the VPN | The **VPN** button (Touch ID) |
| Settings | `⌘,` or ⋯ → **Settings…** |

![Menu](docs/menu.png)

### Home country

The dot turns orange when your traffic exits in your home country, meaning it is not going through a VPN or proxy abroad. The home country defaults to your Mac's region. To set it yourself, use a two-letter country code:

```bash
defaults write local.ipguard homeCountry DE
```

## Guard

Click **Guard** (Touch ID turns it on and off). While it is on and your public IP is in Iran, for example because your VPN dropped, it does one of two things (⋯ menu, or Settings → Guard):

- **Block the whole internet** (the default): the macOS firewall (`pf`) stops all outgoing traffic, so no app reaches the internet from an Iranian IP. When your IP is outside Iran again, traffic flows again by itself.
- **Close the chosen apps**: the apps you tick in Settings → Guard are closed at once (unsaved work in them is lost) and closed again if opened; they reopen by themselves when your IP is outside Iran again. Everything else stays online.

**On an Iranian network the block stays on, even while your VPN works** (whole-internet mode). The app checks where the network itself is, around any VPN or proxy (it asks ip-api.com over Wi-Fi or Ethernet directly, on a new network and then every 5 minutes). If that is Iran, only VPN traffic gets out: tunnels, VPN and proxy servers, your local network, and the addresses your VPN itself sends around its tunnel. Anything else leaving directly is blocked, so a VPN that drops, or a connection an app opened before the tunnel came up, cannot leak your Iranian IP. The window then says "only VPN traffic". Apps that ignore the system proxy have no internet while you use a proxy-mode VPN client (they would otherwise go out with your Iranian IP); in TUN mode everything works.

The button shows a shield: an outline when off, blue with ✓ while it protects, yellow while paused for a network change, red with ✗ while it is blocking. While it is on, the same shield shows in the menu bar. (Green is only ever the VPN's "connected".)

- **Every network change pauses the internet** (Wi-Fi switch, VPN or its proxy on or off) until the new IP is known, usually 1–2 seconds, so nothing slips out in between.
- **What stays open while blocked**: VPN tunnels, your local network (router, printers, AirDrop), DNS and DHCP, a few IP lookup services (so the app sees when your IP leaves Iran), and your VPN servers. The servers your VPN apps connect to are learned by themselves, so you can turn a VPN on while blocked: any app built on macOS's VPN framework (V2Box, Happ, WireGuard, Outline, Hiddify and the like: anything with a packet tunnel or app proxy extension) and the usual cores (V2Ray/Xray, sing-box, Clash/mihomo, Hysteria, OpenVPN and similar). While one of them runs, a new connection to a closed address waits instead of failing at once; when it is a VPN app connecting, its server is opened within a second or two and the next try gets through. Add more under ⋯ → **VPN Servers to Keep Open…**. The VPN from Settings and its sign-in pages stay open too, so it can reconnect while blocked: a sign-in page the VPN sends you to is opened as soon as a sign-in tries to reach it. The app remembers the last 16 addresses each of these names had, so a sign-in page that has other addresses on another network (or through the VPN) is still open there, and the first sign-in gets through.
- **On an Iranian network** the IP lookup services are filtered and do not answer. The app then recognizes Iran by its DNS filter (filtered sites resolve to `10.10.34.x`). That says where the network is, not your IP: when no IP is found (the connection is down), the window shows "No internet" or "Internet blocked · Iranian network", never "Iran IP".
- The first time, macOS asks for your password once: the app installs a small helper, `/Library/PrivilegedHelperTools/iplocator-firewall`, and a sudoers rule, `/etc/sudoers.d/iplocator`.
- Quitting the app or restarting the Mac lifts the block. With **Debug mode** on (Settings → General), what it decided and why is written to `~/Library/Logs/IP Guard.log`; it is off by default, so the app does not keep writing to the disk.

If you ever need the internet back by hand:

```bash
sudo pfctl -a com.apple/iplocator -F all
```

To remove the helper:

```bash
sudo /Library/PrivilegedHelperTools/iplocator-firewall uninstall
```

## VPN

For Cisco AnyConnect servers (as openconnect speaks it). Sign-in works two ways: if the server sends you to **Microsoft ADFS**, the app fills in your username, password and 2FA code there; if the server asks for them itself, openconnect sends them. Other sign-in pages (Okta and the like) are not supported.

![VPN settings](docs/settings-vpn.png)

1. Settings → **VPN**: a name for the button, the server (`vpn.example.com` or `vpn.example.com:443`), your username and password.
2. If the server asks for a 6-digit code, tick **2FA** and give the app the secret behind your authenticator: **Scan with Camera…** (hold your phone up to the Mac) or **From Image…**. In Google Authenticator: ⋮ → **Transfer accounts** → **Export accounts**; if the export holds several accounts, pick the VPN's. Compare **Code now** with your phone, then **Save**.
3. Click the VPN button. The first time, macOS asks for your password once to install the VPN helper; after that, Touch ID.

If the VPN drops on its own (the server ends the session, the network goes away), it reconnects by itself, without Touch ID: after 5, 15 and 30 seconds, then every minute, up to 10 tries. It never reconnects after you disconnect it, and it stops at once if the server refuses your password or 2FA code, so retries cannot lock your account. Click the button while it waits to stop it, or untick **Reconnect** in Settings → VPN.

Your password and 2FA secret are locked with Touch ID: they are encrypted with a key kept in your Mac's Secure Enclave, which only your fingerprint (or Mac password) unlocks, so no other program can read them and macOS never asks for your Keychain password. The Touch ID you give to connect is the only prompt; after that they stay in memory until the app quits, so the VPN can reconnect by itself. After the app restarts, a dropped VPN waits for your click (Touch ID). Secrets saved by an older version move over by themselves the first time you connect. With **Debug mode** on (Settings → General), the VPN's output is written to `~/Library/Logs/IP Guard - VPN.log` (⋯ → **Show VPN Log**). It is off by default: then nothing is written to the disk, and a failed sign-in still shows why on the button.

How it is put together:

- openconnect 9.21 and its libraries are inside the app, taken from Homebrew's builds for macOS 15 (`arm64_sequoia`). Every Homebrew path compiled into them is pointed at `/var/empty/xx`, so they never load modules, settings or translations from a folder your user can write to.
- Installing copies them to `/Library/PrivilegedHelperTools/iplocator-vpn` (owned by root) and installs the helper `/Library/PrivilegedHelperTools/iplocator-vpn-root` with the sudoers rule `/etc/sudoers.d/iplocator-vpn`. The helper only ever runs that root-owned copy, with a clean environment, and only to the server pinned at install time; changing the server asks for your password again. When the app's copy changes (an update), it is installed again.
- The sign-in runs as you, not as root. For ADFS, openconnect starts the app in its command-line mode (`--vpn-sso`) as its "browser".

To remove the VPN helper:

```bash
sudo rm -rf /Library/PrivilegedHelperTools/iplocator-vpn /Library/PrivilegedHelperTools/iplocator-vpn-root /etc/sudoers.d/iplocator-vpn
```

## Rules

Settings → **Rules** blocks addresses of your choice, or sends them around the VPN, apart from Guard and whatever your IP is. Each rule has a name, a list of host names, IP addresses or ranges (`203.0.113.0/24`), and one of three modes:

- **Block unless on the trusted network**: reachable only while the Mac is on the network you trust, and only through it. For example, a service you may use from the company network but not from home.
- **Always block**: never reachable.
- **Go direct, around the VPN**: while a VPN carries the Mac's traffic, these addresses leave through the Wi-Fi or Ethernet below it instead (see "Direct rules").

The **trusted network** is set once, below the list:

- **Trusted VPN**: how the tunnel's address starts, like `10.8.`. The VPN counts while it carries all traffic (it is the default route).
- **Trusted Wi-Fi**: the DHCP domain the network hands out, like `corp.example.com`, and how its DHCP server's address starts, like `172.20.`. Fill in one or both; what is filled in must match. Ethernet counts the same way.

**Add…** has a ready-made list for Claude and Anthropic. The **Now** line and the menu show what the rules are doing: `allowed (VPN, utun6)`, `blocked (not on the trusted network)` or `always blocked`.

- Rules last while IP Guard is open. Tick **Keep the rules in force after IP Guard quits and after a restart** and a LaunchDaemon (`/Library/LaunchDaemons/local.ipguard.rules.plist`) runs them instead: every 10 seconds and when the network changes, with or without the app. Untick it, or turn every rule off, and it is removed.
- Blocking goes by IP address: a host name is looked up (every 10 seconds) and the addresses it ever answered with are blocked. A host name does not cover its subdomains; list each one. Other sites on the same address are blocked with it.
- A blocked connection is refused at once: besides the `pf` rules, each blocked address gets a reject route. (Through some VPN tunnels the firewall's own refusal never arrives, and the connection would hang until it times out.)
- Traffic that goes through a proxy-mode VPN is not seen: the rules only see the proxy's address.
- The first time, macOS asks for your password once, for the same firewall helper Guard uses. The rules are kept in `/var/db/iplocator-rules`.

### Direct rules

A direct rule takes the same host names, addresses and ranges, and also **every name under a domain**: `*.example.com`, or `*.ir` for a whole top-level domain.

- **Add…** can fill in Iran's address ranges (asked of RIPE, stat.ripe.net, when you click; about 2,500 ranges): sites in Iran then see your own IP while everything else stays in the VPN. The list is as of that day; fill it in again to refresh it. A service that only accepts the VPN's address and sits in such a range stops working: leave it out, or turn the rule off.
- While a VPN tunnel is the default route, each address gets a route to the router of the Wi-Fi or Ethernet below, so it does not enter the tunnel. With no VPN up the routes are taken away. The site sees your real IP, not the VPN's.
- Names under a `*.` domain cannot be looked up ahead. A second LaunchDaemon (`local.ipguard.direct`, only while such a rule is on) reads the DNS answers that arrive from the Mac's own DNS servers and routes the addresses of matching names at once; they are remembered in `/var/db/iplocator-rules/learned`. The very first connection to a name can still go through the VPN (it starts before the route is there): try again. Names resolved by a browser's own secure DNS (DNS over HTTPS), or still in the DNS cache from before, are not seen.
- Only public addresses are routed: a name that the VPN's DNS answers with a private address stays inside the VPN.
- IPv6: when the VPN carries IPv6 and the network below has none, the direct addresses' IPv6 is refused, so programs use IPv4, which is direct.
- An address that a blocking rule blocks stays blocked.
- With Guard on, on an Iranian network, the direct addresses are let out as well: you chose them to go out with your own IP.
- The DNS question itself still goes to the VPN's DNS server.

To remove the rules by hand:

```bash
sudo /Library/PrivilegedHelperTools/iplocator-firewall rules-off
```

## How it works

- Public IP: [ipify](https://www.ipify.org), with [icanhazip](https://icanhazip.com) and [ifconfig.me](https://ifconfig.me) as fallbacks.
- Location: [ipwho.is](https://ipwho.is), with [ipinfo.io](https://ipinfo.io), [ipapi.is](https://ipapi.is) and [ip-api.com](https://ip-api.com) as fallbacks. Only your public IP is sent. The country of each IP is remembered for a day. While the internet is blocked, only ip-api.com, ifconfig.me and ipapi.is are asked, since they are the ones left open.
- Requests use the system proxy settings, so the app shows the IP your browser sees.

## Files

- `main.swift`: the app.
- `VPN/Rules.swift`, `VPN/LoginItem.swift`: the rules handed to the firewall helper, and the LaunchAgent for opening at login.
- `VPN/`: TOTP codes, 2FA import (text, `otpauth://`, Google Authenticator export QR, camera), the Secure Enclave secret store, ADFS sign-in, openconnect output.
- `keychain/`: `IPGuardKeychain`, used only to move VPN secrets saved by older versions out of the Keychain.
- `firewall.sh`: the firewall helper, for Guard and for Rules (`rules-set`, `rules-run`, `rules-show`, `rules-off`, `direct-watch`).
- `iplocator-vpn-root`: the VPN helper.
- `bundle-openconnect.sh`: puts openconnect and its libraries into the app.
- `build.sh`: builds the app, its icon, the optional login item and the release files.
- `.github/workflows/release.yml`: tests, builds and publishes a release on every merge to `main`. The patch number goes up by itself; label the pull request `minor` or `major` for a bigger step.
- `tests/`: `run.sh` (unit tests), `check-bundle.sh`, `check-helper.sh`, `check-sso-fail.sh`, and `vpn-drop-test.sh`: cuts the connected VPN the way a server does, times the automatic reconnect and counts any request that got out without the tunnel.

## License

MIT
