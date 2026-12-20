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
#                                           "direct <address>" and "suffix <domain>" lines: while a VPN carries
#                                           the traffic, these addresses get a route to the Wi-Fi/Ethernet router
#                                           instead, around the tunnel; "suffix" covers every name under a domain
#                                           (the addresses are learned from DNS answers, see direct-watch)
#   iplocator-firewall rules-show           (no root) what rules-run would decide now
#   iplocator-firewall rules-off            remove the rules and the LaunchDaemon
#   iplocator-firewall direct-watch         (as root, run by a LaunchDaemon while "suffix" lines exist) watches the
#                                           DNS answers for names under the "suffix" domains and routes their
#                                           addresses around the VPN at once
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
RULES_DIRECT=$RULES_DIR/direct          # the direct routes set: "<address> <gateway, or reject>"
RULES_LEARNED=$RULES_DIR/learned        # "<name> <address>": DNS answers seen for the "suffix" lines
RULES_DSTATE=$RULES_DIR/direct-state    # "on <interface> <count>" or "idle" (no VPN carries the traffic)
WATCH_LABEL=local.ipguard.direct
WATCH_PLIST=/Library/LaunchDaemons/$WATCH_LABEL.plist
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

# An address or range pf will take: ip_ok lets 300.1.1.1, 1.2.3.4/40 or dead:beef through, and pf then refuses
# the whole table, so not one rule would be in force.
addr_ok() {
  local a=${1%/*} len="" o max=32 h='[0-9a-fA-F]{1,4}' l r n
  if [[ $1 == */* ]]; then len=${1##*/}; [[ $len =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1; fi
  if [[ $a =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]]; then
    for o in ${a//./ }; do (( o <= 255 )) || return 1; done
  else
    max=128
    if [[ $a == *::* ]]; then l=${a%%::*}; r=${a#*::}; else l=$a; r=""; fi
    [[ $l =~ ^($h(:$h)*)?$ && $r =~ ^($h(:$h)*)?$ ]] || return 1
    n=$(( ${#l} ? $(tr -cd : <<< "$l" | wc -c) + 1 : 0 ))
    n=$(( n + (${#r} ? $(tr -cd : <<< "$r" | wc -c) + 1 : 0) ))
    if [[ $a == *::* ]]; then (( n <= 7 )) || return 1; else (( n == 8 )) || return 1; fi
  fi
  [[ -z $len ]] || (( len <= max ))
}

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

# Looks every host name up, all at once, and adds the answers to the ones seen before ("<name> <ip> <last seen>"):
# a failed lookup, or a name that answers differently each time, never takes an address out of the block. An
# address a name that did answer has not given for a day is forgotten, so names on a shared CDN do not pile up
# other sites' addresses. True when the addresses changed.
RESOLVE_EVERY=300
RESOLVE_KEEP=86400
rules_resolve() {
  local tmp t i=0 before ip
  tmp=$(mktemp -d) || return 1
  for t in $(conf_values always; conf_values guarded; conf_values direct); do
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
  touch "$RULES_CACHE"
  before=$(awk '{ print $1, $2 }' "$RULES_CACHE" | sort -u | cksum)
  cat "$tmp"/[0-9]* 2>/dev/null > "$tmp/new"
  awk -v now="$(date +%s)" -v keep="$RESOLVE_KEEP" '
    FILENAME == ARGV[1] { seen[$1 " " $2] = 1; answered[$1] = 1; next }
    ($1 " " $2) in seen { next }
    !($1 in answered) || $3 + keep > now { print $1, $2, $3 + 0 }
    END { for (k in seen) print k, now }' "$tmp/new" "$RULES_CACHE" | sort -k3,3n | tail -n 4000 | sort > "$RULES_CACHE.tmp"
  mv "$RULES_CACHE.tmp" "$RULES_CACHE"
  chmod 644 "$RULES_CACHE"
  rm -rf "$tmp"
  [[ $before != "$(awk '{ print $1, $2 }' "$RULES_CACHE" | sort -u | cksum)" ]]
}

# Looking the names up every 10 s would be some 240,000 DNS queries a day for the Claude preset: only every
# RESOLVE_EVERY seconds, and at once when the network's DNS changed (a VPN going up or down rewrites resolv.conf).
rules_resolve_due() {
  [[ -f $RULES_CACHE && ! /var/run/resolv.conf -nt $RULES_CACHE ]] || return 0
  (( $(date +%s) - $(stat -f %m "$RULES_CACHE") >= RESOLVE_EVERY ))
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
    # Only a reject route is ours: when the add found a route already there (a VPN's), it set nothing, and the
    # delete, which does not look at the gateway, would take that route away.
    route -n get $fam $kind "$2" 2>/dev/null | grep -q 'flags:.*REJECT' || return 0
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

# ---- Direct (rules that send addresses around the VPN) ----

route_if() { route -n get "$@" 2>/dev/null | awk '/interface:/ { print $2; exit }'; }
is_tunnel() { case $1 in utun*|ppp*|ipsec*|tun*|tap*) return 0 ;; esac; return 1; }
gw_ok() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || $1 =~ ^[0-9a-fA-F:]*:[0-9a-fA-F:]*(%en[0-9]{1,3})?$ ]]; }

# "<interface> <IPv4 router> <IPv6 router, reject or ->": the Wi-Fi or Ethernet under the VPN. Nothing when
# no VPN tunnel carries the traffic (then everything is direct already). IPv6: "reject" when the tunnel carries
# IPv6 and the network below has none (the address is refused, and programs fall back to IPv4, which is
# direct); "-" when there is nothing to do.
direct_via() {
  local t="" t6="" ifc="" gw="" gw6="" i
  # The default route, or a VPN that covers it with two halves (0/1 and 128/1).
  for i in default 192.0.2.1 11.255.255.254; do
    t=$(route_if "$i")
    is_tunnel "$t" && break
    t=""
  done
  [[ -n $t ]] || return 0
  # Some VPNs leave the old default route in place (scoped to its interface); openconnect's script removes
  # it, and the router is then asked of the DHCP lease, or read from where that script noted it.
  read -r gw ifc <<< "$(netstat -rnf inet 2>/dev/null | awk '$1 == "default" && $4 ~ /^en[0-9]+$/ { print $2, $4; exit }')"
  if ! gw_ok "$gw" || [[ $gw == *:* ]]; then
    gw=""
    for i in $(physical_ifaces); do
      [[ $i =~ ^en[0-9]{1,3}$ ]] || continue
      gw=$(ipconfig getoption "$i" router 2>/dev/null)
      if [[ -n $gw ]]; then ifc=$i; break; fi
    done
  fi
  if [[ -z $gw && -r /var/run/vpnc/defaultroute ]]; then
    gw=$(head -1 /var/run/vpnc/defaultroute)
    gw_ok "$gw" && ifc=$(route_if "$gw")
  fi
  gw_ok "$gw" && [[ $gw != *:* && $ifc =~ ^en[0-9]{1,3}$ ]] || return 0
  gw6=$(netstat -rnf inet6 2>/dev/null | awk -v i="$ifc" '$1 == "default" && $4 == i { print $2; exit }')
  [[ -n $gw6 ]] || gw6=$(ndp -rn 2>/dev/null | awk -v i="if=$ifc," '$2 == i { print $1; exit }')
  if ! gw_ok "$gw6" || [[ $gw6 != *:* ]]; then
    gw6=-
    for i in default 2001:db8::1; do
      t6=$(route_if -inet6 "$i")
      if is_tunnel "$t6"; then gw6=reject; break; fi
    done
  fi
  echo "$ifc $gw $gw6"
}

direct_route() {  # $1 = add or delete, $2 = an address or a range, $3 = the router, or "reject"
  local fam="" kind=-host gw=$3 flag=""
  [[ $2 == *:* ]] && fam=-inet6
  [[ $2 == */* ]] && kind=-net
  if [[ $gw == reject ]]; then gw=::1; flag=-reject; fi
  if [[ $1 == add ]]; then
    route -qn add $fam $kind "$2" "$gw" $flag >/dev/null 2>&1
  else
    route -qn delete $fam $kind "$2" "$gw" >/dev/null 2>&1
  fi
  return 0
}

guard_on() { pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q '^block'; }

# Sets the direct routes to exactly the "<address> <router>" lines given. Routes set before and no longer
# wanted (or wanted through another router: the Mac moved to another network) are removed; wanted ones that
# are not in the routing table are added (a network change takes routes away).
direct_apply() {
  local tmp a g
  tmp=$(mktemp -d) || return 1
  LC_ALL=C sort -u "$RULES_DIRECT" 2>/dev/null > "$tmp/old"
  printf '%s\n' "$1" | sed '/^$/d' | LC_ALL=C sort -u > "$tmp/want"
  LC_ALL=C comm -23 "$tmp/old" "$tmp/want" | while read -r a g; do
    ip_ok "$a" && { gw_ok "$g" || [[ $g == reject ]]; } && direct_route delete "$a" "$g"
  done
  # The routing table writes 203.0.113.7/32 for a host and 203.0.113/24 for a range.
  netstat -rn 2>/dev/null | awk '{
      d = $1
      if (d !~ /:/ && d ~ /^[0-9.]+\/[0-9]+$/) {
        split(d, p, "/"); n = split(p[1], o, ".")
        while (n < 4) { p[1] = p[1] ".0"; n++ }
        d = (p[2] == 32) ? p[1] : p[1] "/" p[2]
      }
      sub(/\/128$/, "", d)
      print d
    }' | LC_ALL=C sort -u > "$tmp/have"
  awk -v f="$tmp/have" 'BEGIN { while ((getline l < f) > 0) have[l] = 1 } !($1 in have)' "$tmp/want" | while read -r a g; do
    direct_route add "$a" "$g"
  done
  # Guard (whole-internet block on an Iranian network) lets the direct addresses out as well.
  if [[ -s $tmp/want ]] && guard_on; then
    awk '$2 != "reject" { print $1 }' "$tmp/want" | xargs -n 200 pfctl -q -a "$ANCHOR" -t ipl_allow -T add 2>/dev/null
  fi
  if [[ -d $RULES_DIR ]]; then
    install -m 644 "$tmp/want" "$RULES_DIRECT"
  fi
  rm -rf "$tmp"
  return 0
}

# One pass: the direct addresses (given, looked up, and learned from DNS answers) are routed around the VPN
# while one is up; without a VPN the routes are taken away. A blocked address stays blocked.
direct_load() {
  local ifc gw gw6 want
  if ! grep -qE '^(direct|suffix) ' "$RULES_CONF" 2>/dev/null; then
    [[ -s $RULES_DIRECT ]] && direct_apply ""
    rm -f "$RULES_DSTATE"
    return 0
  fi
  read -r ifc gw gw6 <<< "$(direct_via)"
  if [[ -z $ifc ]]; then
    direct_apply ""
    echo idle > "$RULES_DSTATE"
  else
    if [[ $(cat "$RULES_LEARNED" 2>/dev/null | wc -l) -gt 3000 ]]; then
      tail -n 2500 "$RULES_LEARNED" > "$RULES_LEARNED.tmp" && mv "$RULES_LEARNED.tmp" "$RULES_LEARNED"
    fi
    want=$({ rules_list direct; awk '{ print $2 }' "$RULES_LEARNED" 2>/dev/null; } | LC_ALL=C sort -u |
      awk -v f="$RULES_ROUTES" -v gw="$gw" -v gw6="$gw6" '
        BEGIN { while ((getline l < f) > 0) blocked[l] = 1 }
        $1 in blocked || $1 !~ /^[0-9a-fA-F.:\/]+$/ { next }
        $1 ~ /:/ { if (gw6 != "-") print $1, gw6; next }
        { print $1, gw }')
    direct_apply "$want"
    echo "on $ifc $(printf '%s\n' "$want" | sed '/^$/d' | wc -l | tr -d ' ')" > "$RULES_DSTATE"
  fi
  chmod 644 "$RULES_DSTATE"
  return 0
}

# What the watcher depends on: "<IPv4 router> <IPv6 router> <interfaces the DNS answers arrive on, with commas>
# <the DNS servers, with commas> <the suffixes, with commas>". Empty: nothing to watch.
direct_watch_sig() {
  local ifc gw gw6 r i ifs="" servers="" suf
  suf=$(conf_values suffix | tr '\n' ',')
  [[ -n $suf ]] || return 0
  read -r ifc gw gw6 <<< "$(direct_via)"
  [[ -n $ifc ]] || return 0
  for r in $(scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\] :/ { print $3 }' | sort -u | head -8); do
    gw_ok "$r" && [[ $r != *%* ]] || continue
    if [[ $r == *:* ]]; then i=$(route_if -inet6 "$r"); else i=$(route_if "$r"); fi
    [[ $i =~ ^[a-z]{2,8}[0-9]{1,3}$ ]] || continue
    servers+="$r,"
    [[ ,$ifs == *,$i,* ]] || ifs+="$i,"
  done
  [[ -n $servers ]] || return 0
  echo "$gw $gw6 $ifs $servers $suf"
}

# Reads the DNS answers (only those from the Mac's own DNS servers, on the interface that leads to them: an
# answer forged by someone on the Wi-Fi does not arrive through the tunnel) and routes the addresses of names
# under a suffix around the VPN. $1..$5: the parts of direct_watch_sig.
direct_watch_run() {
  set +m
  local gw=$1 gw6=$2 ifs=${3//,/ } filter="" r i name ip g
  for r in ${4//,/ }; do filter+="${filter:+ or }src host $r"; done
  ( for i in $ifs; do tcpdump -l -n -v --immediate-mode -i "$i" "udp and src port 53 and ($filter)" 2>/dev/null & done; wait ) |
  awk -v suf="$5" '
    BEGIN { n = split(suf, s, ",") }
    {
      q = ""
      for (i = 1; i < NF; i++) if ($i ~ /^[0-9]+\/[0-9]+\/[0-9]+$/) { q = tolower($(i + 1)); sub(/\.$/, "", q); break }
      if (q == "") next
      ok = 0
      for (j = 1; j <= n; j++) {
        if (s[j] == "") continue
        if (q == s[j] || (length(q) > length(s[j]) && substr(q, length(q) - length(s[j])) == "." s[j])) ok = 1
      }
      if (!ok) next
      for (i++; i < NF; i++) if ($i == "A" || $i == "AAAA") { ip = $(i + 1); sub(/,$/, "", ip); print q, ip }
      fflush()
    }' |
  while read -r name ip; do
    host_ok "$name" && ip_ok "$ip" && [[ $ip != */* ]] && is_public "$ip" || continue
    grep -qxF "$name $ip" "$RULES_LEARNED" 2>/dev/null && continue
    echo "$name $ip" >> "$RULES_LEARNED"
    grep -qxF "$ip" "$RULES_ROUTES" 2>/dev/null && continue
    g=$gw
    [[ $ip == *:* ]] && g=$gw6
    [[ $g == - ]] && continue
    direct_route add "$ip" "$g"
    echo "$ip $g" >> "$RULES_DIRECT"
    [[ $g != reject ]] && guard_on && pfctl -q -a "$ANCHOR" -t ipl_allow -T add "$ip" 2>/dev/null
  done
}

watch_off() {
  launchctl bootout "system/$WATCH_LABEL" 2>/dev/null
  rm -f "$WATCH_PLIST"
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
  direct_load
  return 0
}

rules_off() {
  launchctl bootout "system/$RULES_LABEL" 2>/dev/null
  rm -f "$RULES_PLIST"
  watch_off
  [[ -s $RULES_DIRECT ]] && direct_apply ""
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
  # Addresses the rules send around the VPN (Settings → Rules, "direct") stay open too.
  for a in $(awk '$2 != "reject" { print $1 }' "$RULES_DIRECT" 2>/dev/null); do
    ip_ok "$a" && allow+="$a "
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
      always|guarded|direct) if ip_ok "$value" || [[ $value =~ ^[0-9.]+$ ]]; then addr_ok "$value"; else host_ok "$value"; fi ;;
      suffix) host_ok "$value" ;;
      *) false ;;
    esac && echo "$key $value" >> "$tmp"
  done
  if ! grep -qE '^(always|guarded|direct|suffix) ' "$tmp"; then rm -f "$tmp"; rules_off; exit 0; fi
  mkdir -p "$RULES_DIR"
  chmod 755 "$RULES_DIR"
  # The same rules as before (the app starting again): nothing open is cut.
  flush=flush
  cmp -s "$tmp" "$RULES_CONF" && flush=""
  install -o root -g wheel -m 644 "$tmp" "$RULES_CONF"
  rm -f "$tmp"
  # Addresses of names no longer in the rules are forgotten.
  if [[ -f $RULES_CACHE ]]; then
    awk 'NR == FNR { if ($1 == "always" || $1 == "guarded" || $1 == "direct") keep[$2] = 1; next } keep[$1]' "$RULES_CONF" "$RULES_CACHE" > "$RULES_CACHE.tmp"
    mv "$RULES_CACHE.tmp" "$RULES_CACHE"
  fi
  # So are the addresses learned for suffixes no longer in the rules.
  if [[ -f $RULES_LEARNED ]]; then
    awk 'NR == FNR { if ($1 == "suffix") suf[$2] = 1; next }
         { for (s in suf) if ($1 == s || (length($1) > length(s) && substr($1, length($1) - length(s)) == "." s)) { print; next } }' \
      "$RULES_CONF" "$RULES_LEARNED" > "$RULES_LEARNED.tmp"
    mv "$RULES_LEARNED.tmp" "$RULES_LEARNED"
  fi
  watch_off
  launchctl bootout "system/$RULES_LABEL" 2>/dev/null
  rules_load $flush || { echo "could not load the rules into pf" >&2; exit 1; }
  if rules_resolve; then rules_load $flush; fi
  # Names under a suffix cannot be looked up ahead: a daemon watches the DNS answers while the rules are loaded.
  if grep -q '^suffix ' "$RULES_CONF"; then
    cat > "$WATCH_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$WATCH_LABEL</string>
  <key>ProgramArguments</key><array><string>$DEST</string><string>direct-watch</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
PLIST
    chown root:wheel "$WATCH_PLIST"
    chmod 644 "$WATCH_PLIST"
    launchctl bootstrap system "$WATCH_PLIST" || echo "could not start the DNS watcher" >&2
  fi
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
  if rules_resolve_due && rules_resolve; then rules_load; fi
  exit 0
  ;;
rules-show)
  [[ -r $RULES_CONF ]] || { echo "no rules"; exit 0; }
  read -r tif kind <<< "$(rules_trusted_if)"
  if [[ -n $tif ]]; then echo "trusted $kind $tif"; else echo "untrusted"; fi
  rules_text "$tif"
  if grep -qE '^(direct|suffix) ' "$RULES_CONF"; then
    via=$(direct_via)
    echo "direct: ${via:-no VPN carries the traffic}"
  fi
  ;;
direct-watch)
  [[ $(id -u) -eq 0 ]] || { echo "run as root" >&2; exit 1; }
  # Job control: the watcher below runs in a process group of its own, so all of it can be stopped at once.
  set -m
  pg=""
  sig=""
  trap '[[ -n $pg ]] && kill -- "-$pg" 2>/dev/null; exit 0' TERM INT
  while [[ -r $RULES_CONF ]]; do
    new=$(direct_watch_sig)
    if [[ $new != "$sig" ]] || { [[ -n $pg ]] && ! kill -0 "$pg" 2>/dev/null; }; then
      [[ -n $pg ]] && kill -- "-$pg" 2>/dev/null
      pg=""
      sig=$new
      if [[ -n $sig ]]; then
        direct_watch_run $sig &
        pg=$!
      fi
    fi
    sleep 5
  done
  [[ -n $pg ]] && kill -- "-$pg" 2>/dev/null
  exit 0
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
  echo "usage: $(basename "$0") block [--drop] [address...] | unblock | allow address... | status | rules-set | rules-run | rules-show | rules-off | direct-watch | connections PID... | install <user> | uninstall" >&2
  exit 2
  ;;
esac
