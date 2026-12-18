#!/bin/bash
# IP Locator firewall helper: blocks outgoing traffic on the Mac's real network
# interfaces with pf, leaving VPN tunnels, the local network, DNS/DHCP and the
# addresses you allow (your VPN servers) open.
#
# The app installs a copy, owned by root, at /Library/PrivilegedHelperTools/iplocator-firewall
# and lets your user run it with sudo without a password (/etc/sudoers.d/iplocator).
#
#   iplocator-firewall block [--drop] [address...]   block; addresses are IPs or CIDRs to keep open;
#                                           --drop: new TCP connections wait instead of failing at once
#   iplocator-firewall unblock
#   iplocator-firewall status               prints "on" or "off"
#   iplocator-firewall allow address...     open addresses in the running block at once
#   iplocator-firewall rules-set [--keep]   Settings → Rules: reads the rules on stdin ("always <address>",
#                                           "guarded <address>", "vpn <prefix>", "domain <name>", "server <prefix>")
#                                           and keeps them in /var/db/iplocator-rules. --keep: also installs a
#                                           LaunchDaemon that runs rules-run, so they stay in force without the
#                                           app and after a restart. No "always" or "guarded" line: rules-off
#   iplocator-firewall rules-run            one pass: "always" addresses are blocked; "guarded" ones are blocked
#                                           unless the default route is the trusted network (a VPN tunnel whose
#                                           address starts with <vpn>, or Wi-Fi/Ethernet whose DHCP lease has
#                                           <domain> from a server starting with <server>)
#   iplocator-firewall rules-show           (no root) what rules-run would decide now
#   iplocator-firewall rules-off            remove the rules and the LaunchDaemon
#   iplocator-firewall connections PID...   the processes' internet connections (lsof -F n), to learn VPN servers
#   firewall.sh install <user>              (as root) install the helper and the sudoers rule
#   iplocator-firewall uninstall            (as root) unblock and remove both
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

DEST=/Library/PrivilegedHelperTools/iplocator-firewall
SUDOERS=/etc/sudoers.d/iplocator
ANCHOR=com.apple/iplocator
TOKEN=/var/run/iplocator.pftoken
RULES_ANCHOR=com.apple/iplocator-rules
RULES_TOKEN=/var/run/iplocator-rules.pftoken
RULES_DIR=/var/db/iplocator-rules
RULES_CONF=$RULES_DIR/config
RULES_CACHE=$RULES_DIR/resolved
RULES_STATE=$RULES_DIR/state
RULES_ROUTES=$RULES_DIR/routes
RULES_LABEL=local.ipguard.rules
RULES_PLIST=/Library/LaunchDaemons/$RULES_LABEL.plist
# Local network, link-local, multicast and broadcast: the router, printers and AirDrop keep working.
LOCAL="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 fe80::/10 ff00::/8 fc00::/7"

# Real interfaces: everything except loopback and tunnels (VPN traffic leaves through tunnels).
physical_ifaces() {
  local i
  for i in $(ifconfig -l); do
    case $i in lo*|utun*|ppp*|ipsec*|tun*|tap*|gif*|stf*) ;; *) printf '%s ' "$i" ;; esac
  done
}

ip_ok() {  # an IPv4 or IPv6 address or CIDR, nothing else
  [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ || $1 =~ ^[0-9a-fA-F:]*:[0-9a-fA-F:]*(/[0-9]{1,3})?$ ]]
}

ensure_anchor_point() {
  # pf only evaluates our anchor if the main ruleset has the com.apple/* anchor (from /etc/pf.conf).
  pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -q -f /etc/pf.conf 2>/dev/null
}

unblock() {
  pfctl -q -a "$ANCHOR" -F all 2>/dev/null
  if [[ -f $TOKEN ]]; then
    pfctl -q -X "$(cat "$TOKEN")" 2>/dev/null
    rm -f "$TOKEN"
  fi
  return 0
}

# ---- Rules (Settings → Rules) ----

host_ok() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; }
prefix_ok() { [[ $1 =~ ^[0-9A-Fa-f.:]{1,40}$ ]]; }

# Public addresses only. A filtering DNS answers with private ones (10.10.34.x in Iran); blocking those
# would block the local network or the VPN's own range.
is_public() {
  case $1 in
    *:*) case $1 in [fF][cCdD]*|[fF][eE]8*|::1|::|::[fF][fF][fF][fF]:*) return 1 ;; esac; return 0 ;;
    10.*|127.*|0.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 1 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|198.1[89].*) return 1 ;;
    22[4-9].*|2[3-5][0-9].*) return 1 ;;
  esac
  return 0
}

# The values of the config's "<key> <value>" lines.
conf_values() { awk -v k="$1" '$1 == k && NF == 2 { print $2 }' "$RULES_CONF" 2>/dev/null; }

# "<interface> <kind>" when the default route is the trusted network, else nothing.
rules_trusted_if() {
  local vpn dom srv ifc addr pkt d s
  vpn=$(conf_values vpn | head -1); dom=$(conf_values domain | head -1); srv=$(conf_values server | head -1)
  ifc=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2; exit }')
  case $ifc in
    utun*|ppp*|ipsec*|tun*|tap*)
      [[ -n $vpn ]] || return 0
      for addr in $(ifconfig "$ifc" 2>/dev/null | awk '$1 == "inet" { print $2 }'); do
        if [[ $addr == "$vpn"* ]]; then echo "$ifc VPN"; return 0; fi
      done ;;
    en*)
      [[ -n $dom || -n $srv ]] || return 0
      pkt=$(ipconfig getpacket "$ifc" 2>/dev/null) || return 0
      d=$(echo "$pkt" | awk -F': ' '/^domain_name \(string\)/ { print tolower($2); exit }')
      s=$(echo "$pkt" | awk -F': ' '/^server_identifier \(ip\)/ { print $2; exit }')
      [[ -z $dom || $d == "$(echo "$dom" | tr '[:upper:]' '[:lower:]')" ]] || return 0
      [[ -z $srv || $s == "$srv"* ]] || return 0
      echo "$ifc Wi-Fi" ;;
  esac
  return 0
}

# The addresses of the "always" or "guarded" lines: IPs and ranges as they are, host names as last looked up.
rules_list() {
  local t
  for t in $(conf_values "$1"); do
    if ip_ok "$t"; then echo "$t"; else awk -v n="$t" '$1 == n { print $2 }' "$RULES_CACHE" 2>/dev/null; fi
  done | sort -u
}

# Looks every host name up, all at once, and adds the answers to the ones seen before: a failed lookup, or a
# name that answers differently each time, never takes an address out of the block. True when something is new.
rules_resolve() {
  local tmp t i=0 before ip
  tmp=$(mktemp -d) || return 1
  for t in $(conf_values always; conf_values guarded); do
    ip_ok "$t" && continue
    host_ok "$t" || continue
    i=$((i + 1))
    (
      for ip in $(dig +short +time=2 +tries=1 A "$t" 2>/dev/null; dig +short +time=2 +tries=1 AAAA "$t" 2>/dev/null); do
        ip_ok "$ip" && is_public "$ip" && echo "$t $ip"
      done > "$tmp/$i"
    ) &
  done
  wait
  before=""
  [[ -f $RULES_CACHE ]] && before=$(cksum < "$RULES_CACHE")
  cat "$RULES_CACHE" "$tmp"/* 2>/dev/null | sort -u | tail -n 4000 > "$RULES_CACHE.tmp"
  mv "$RULES_CACHE.tmp" "$RULES_CACHE"
  chmod 644 "$RULES_CACHE"
  rm -rf "$tmp"
  [[ $before != "$(cksum < "$RULES_CACHE")" ]]
}

# The pf rules for the network the Mac is on now. $1: the trusted interface, or empty.
rules_text() {
  local always guarded
  always=$(rules_list always | tr '\n' ' '); guarded=$(rules_list guarded | tr '\n' ' ')
  echo "table <ipl_rules_always> persist { $always}"
  echo "table <ipl_rules_guarded> persist { $guarded}"
  echo "block return out quick from any to <ipl_rules_always>"
  # if-bound: a connection passed on the trusted interface cannot carry on over another one.
  [[ -n $1 ]] && echo "pass out quick on $1 from any to <ipl_rules_guarded> keep state (if-bound)"
  echo "block return out quick from any to <ipl_rules_guarded>"
}

# pf's "return" answers a blocked connection with a reset addressed to the Mac's own address. Through a VPN
# tunnel whose own address is routed into the tunnel (openconnect, AnyConnect: "inet A --> A") that answer is
# lost, and the connection hangs until it times out. A reject route makes the kernel refuse the connection at
# once. pf still does the blocking: a program bound to one interface is not caught by a route.
rules_route() {  # $1 = add or delete, $2 = an address or a range
  local fam="" kind=-host gw=127.0.0.1
  if [[ $2 == *:* ]]; then fam=-inet6; gw=::1; fi
  [[ $2 == */* ]] && kind=-net
  if [[ $1 == add ]]; then
    route -qn add $fam $kind "$2" "$gw" -reject >/dev/null 2>&1
  else
    route -qn delete $fam $kind "$2" "$gw" >/dev/null 2>&1
  fi
  return 0
}

# Sets the reject routes to exactly the addresses given: the ones set before and no longer wanted are removed,
# the wanted ones are set again every time (a VPN going up or down can take routes away).
rules_routes() {
  local want a
  want=$(printf '%s\n' "$@" | sed '/^$/d' | sort -u)
  for a in $(cat "$RULES_ROUTES" 2>/dev/null); do
    ip_ok "$a" || continue
    echo "$want" | grep -qxF "$a" || rules_route delete "$a"
  done
  for a in $want; do rules_route add "$a"; done
  echo "$want" > "$RULES_ROUTES"
  chmod 644 "$RULES_ROUTES"
}

# Loads the rules. Connections already open to blocked addresses are cut when the trusted network came or
# went, or with $1 = flush (the rules changed). On the trusted network the guarded addresses are allowed, so
# their connections are left alone.
rules_load() {
  local tif kind state a
  read -r tif kind <<< "$(rules_trusted_if)"
  [[ $tif =~ ^[a-z]{2,8}[0-9]{1,3}$ ]] || tif=""
  ensure_anchor_point
  rules_text "$tif" | pfctl -q -a "$RULES_ANCHOR" -f - 2>/dev/null || return 1
  # pf must be on: keep a reference of our own, and turn it back on if something turned it off.
  if [[ ! -f $RULES_TOKEN ]] || ! pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; then
    a=$(pfctl -E 2>&1 | awk '/Token/ { print $3 }')
    [[ -n $a ]] && echo "$a" > "$RULES_TOKEN"
  fi
  # On the trusted network the guarded addresses must stay reachable: only the "always" ones are refused.
  if [[ -n $tif ]]; then rules_routes $(rules_list always); else rules_routes $(rules_list always; rules_list guarded); fi
  if [[ -n $tif ]]; then state="trusted $kind $tif"; else state="untrusted"; fi
  if [[ ${1:-} == flush || $state != "$(cat "$RULES_STATE" 2>/dev/null)" ]]; then
    echo "$state" > "$RULES_STATE"
    chmod 644 "$RULES_STATE"
    for a in $(rules_list always; [[ -z $tif ]] && rules_list guarded); do
      if [[ $a == *:* ]]; then pfctl -q -k ::/0 -k "$a" 2>/dev/null; else pfctl -q -k 0.0.0.0/0 -k "$a" 2>/dev/null; fi
    done
  fi
  return 0
}

rules_off() {
  launchctl bootout "system/$RULES_LABEL" 2>/dev/null
  rm -f "$RULES_PLIST"
  rules_routes
  pfctl -q -a "$RULES_ANCHOR" -F all 2>/dev/null
  if [[ -f $RULES_TOKEN ]]; then
    pfctl -q -X "$(cat "$RULES_TOKEN")" 2>/dev/null
    rm -f "$RULES_TOKEN"
  fi
  rm -rf "$RULES_DIR"
  return 0
}

cmd=${1:-}
[[ $# -gt 0 ]] && shift

case $cmd in
block)
  # --drop (while a VPN app runs): a VPN connecting to a server not yet known keeps trying (SYN sent) instead of
  # being refused at once, so the app sees where it goes and opens it; the next try gets through.
  drop=""
  if [[ ${1:-} == --drop ]]; then drop=1; shift; fi
  allow=""
  for a in "$@"; do
    if ip_ok "$a"; then
      allow+="$a "
    else
      echo "skipping, not an IP address: $a" >&2  # never let a bad entry stop the block
    fi
  done
  ifs=$(physical_ifaces)
  [[ -n $ifs ]] || exit 0
  ensure_anchor_point
  droptcp=""
  [[ -n $drop ]] && droptcp="block drop out quick on { $ifs} proto tcp all"
  rules=$(cat <<EOF
table <ipl_allow> { $LOCAL $allow}
pass out quick on { $ifs} proto tcp from any to <ipl_allow> flags any keep state
pass out quick on { $ifs} from any to <ipl_allow> keep state
pass out quick on { $ifs} proto tcp from any to any port 53 flags any keep state
pass out quick on { $ifs} proto udp from any to any port 53 keep state
pass out quick on { $ifs} proto udp from any port 68 to any port 67 keep state
$droptcp
# "return" makes blocked connections fail at once instead of hanging until they time out.
block return out quick on { $ifs} all
EOF
)
  echo "$rules" | pfctl -q -a "$ANCHOR" -f - || exit 1
  if [[ ! -f $TOKEN ]]; then
    tok=$(pfctl -E 2>&1 | awk '/Token/ {print $3}')
    [[ -n $tok ]] && echo "$tok" > "$TOKEN"
  fi
  # Connections opened before the block must not carry on through old pf state.
  pfctl -q -F states 2>/dev/null
  exit 0
  ;;
unblock)
  unblock
  ;;
allow)
  # Opens addresses in the running block at once (a VPN server just learned): no rule reload, no state flush.
  add=()
  for a in "$@"; do
    if ip_ok "$a"; then add+=("$a"); else echo "skipping, not an IP address: $a" >&2; fi
  done
  [[ ${#add[@]} -gt 0 ]] || exit 0
  pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q '^block' || exit 0  # not blocking: nothing to open
  pfctl -q -a "$ANCHOR" -t ipl_allow -T add "${add[@]}"
  ;;
rules-set)
  [[ $(id -u) -eq 0 ]] || { echo "run as root" >&2; exit 1; }
  keep=""
  [[ ${1:-} == --keep ]] && keep=1
  tmp=$(mktemp) || exit 1
  # Only lines that are exactly "<key> <value>" with a value of the right shape are kept.
  while read -r key value extra; do
    [[ -n $value && -z $extra ]] || continue
    case $key in
      vpn|server) prefix_ok "$value" ;;
      domain) host_ok "$value" ;;
      always|guarded) ip_ok "$value" || host_ok "$value" ;;
      *) false ;;
    esac && echo "$key $value" >> "$tmp"
  done
  if ! grep -qE '^(always|guarded) ' "$tmp"; then rm -f "$tmp"; rules_off; exit 0; fi
  mkdir -p "$RULES_DIR"
  chmod 755 "$RULES_DIR"
  # The same rules as before (the app starting again): nothing open is cut.
  flush=flush
  cmp -s "$tmp" "$RULES_CONF" && flush=""
  install -o root -g wheel -m 644 "$tmp" "$RULES_CONF"
  rm -f "$tmp"
  # Addresses of names no longer in the rules are forgotten.
  if [[ -f $RULES_CACHE ]]; then
    awk 'NR == FNR { if ($1 == "always" || $1 == "guarded") keep[$2] = 1; next } keep[$1]' "$RULES_CONF" "$RULES_CACHE" > "$RULES_CACHE.tmp"
    mv "$RULES_CACHE.tmp" "$RULES_CACHE"
  fi
  launchctl bootout "system/$RULES_LABEL" 2>/dev/null
  rules_load $flush || { echo "could not load the rules into pf" >&2; exit 1; }
  if rules_resolve; then rules_load $flush; fi
  # Without --keep the app itself runs rules-run while it is open, and rules-off when it quits.
  if [[ -z $keep ]]; then rm -f "$RULES_PLIST"; exit 0; fi
  cat > "$RULES_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$RULES_LABEL</string>
  <key>ProgramArguments</key><array><string>$DEST</string><string>rules-run</string></array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>10</integer>
  <!-- also at once when the network changes (a VPN going up or down rewrites resolv.conf) -->
  <key>WatchPaths</key><array><string>/private/var/run/resolv.conf</string></array>
</dict></plist>
PLIST
  chown root:wheel "$RULES_PLIST"
  chmod 644 "$RULES_PLIST"
  launchctl bootstrap system "$RULES_PLIST" || { echo "could not start the rules daemon" >&2; exit 1; }
  exit 0
  ;;
rules-run)
  [[ -r $RULES_CONF ]] || exit 0
  [[ $(id -u) -eq 0 ]] || { echo "run as root" >&2; exit 1; }
  # First with the addresses already known (at once), then again if a lookup found new ones.
  rules_load
  if rules_resolve; then rules_load; fi
  exit 0
  ;;
rules-show)
  [[ -r $RULES_CONF ]] || { echo "no rules"; exit 0; }
  read -r tif kind <<< "$(rules_trusted_if)"
  if [[ -n $tif ]]; then echo "trusted $kind $tif"; else echo "untrusted"; fi
  rules_text "$tif"
  ;;
rules-off)
  rules_off
  ;;
connections)
  # Only process ids; lsof as root also sees VPN programs that run as root (system extensions, TUN-mode cores).
  pids=""
  for p in "$@"; do
    [[ $p =~ ^[0-9]{1,7}$ ]] || { echo "not a process id: $p" >&2; exit 2; }
    pids+="${pids:+,}$p"
  done
  [[ -n $pids ]] && lsof -nP -i -a -p "$pids" -F n 2>/dev/null
  exit 0
  ;;
status)
  if pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q '^block'; then echo on; else echo off; fi
  ;;
install)
  user=${1:-}
  [[ $(id -u) -eq 0 ]] || { echo "run as root" >&2; exit 1; }
  [[ $user =~ ^[A-Za-z0-9._-]+$ ]] || { echo "bad user name" >&2; exit 2; }
  mkdir -p "$(dirname "$DEST")"
  install -o root -g wheel -m 755 "$0" "$DEST"
  tmp=$(mktemp)
  echo "$user ALL=(root) NOPASSWD: $DEST" > "$tmp"
  visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; exit 1; }
  install -o root -g wheel -m 440 "$tmp" "$SUDOERS"
  rm -f "$tmp"
  ;;
uninstall)
  [[ $(id -u) -eq 0 ]] || { echo "run as root" >&2; exit 1; }
  unblock
  rules_off
  rm -f "$SUDOERS" "$DEST"
  ;;
*)
  echo "usage: $(basename "$0") block [--drop] [address...] | unblock | allow address... | status | rules-set | rules-run | rules-show | rules-off | connections PID... | install <user> | uninstall" >&2
  exit 2
  ;;
esac
