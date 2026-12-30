#!/usr/bin/env bash
# lib/apps/dns-dhcp.sh - name servers and DHCP servers: Unbound (also FreeBSD's own local_unbound), ISC dhcpd, Kea, the PowerDNS
# authoritative server, Knot Resolver, dnsdist. (BIND, NSD, dnsmasq and the PowerDNS Recursor are done in 50-services.sh.)
# Common to all: a list that lets the whole internet in becomes the private networks and the networks this machine is
# in, or the README's list; remote control and web pages stay on this machine; not root; a log; passwords private.
# Left with a REPORT: whatever may belong to the README (forwarders, hook scripts, passwords other programs use).
# UNBOUND_FIX, DHCPD_FIX, KEA_FIX, PDNS_AUTH_FIX, KRESD_FIX, DNSDIST_FIX: "no" only reports.

app_opt UNBOUND_ALLOW_FROM ""       # networks that may ask, "192.0.2.0/24 2001:db8::/32"; "0.0.0.0/0 ::/0" = really everyone
app_opt UNBOUND_REMOTE_CONTROL "no" # yes: unbound-control is used from other machines
app_opt UNBOUND_DNSSEC "yes"        # no: the README wants answers without DNSSEC checks
app_opt DHCPD_OMAPI "no"            # yes: the README needs dhcpd's control port (OMAPI) although it has no key
app_opt KEA_API_NETWORK "no"        # yes: Kea's control API is used from other machines
app_opt PDNS_AUTH_AXFR ""           # secondary name servers that copy zones, "192.0.2.53, 2001:db8::53"
app_opt PDNS_AUTH_UPDATE_FROM ""    # who may send dynamic updates
app_opt PDNS_AUTH_WEB_FROM ""       # who may open the web page and the API
app_opt KRESD_ALLOW_FROM ""         # like UNBOUND_ALLOW_FROM
app_opt KRESD_WEB_NETWORK "no"      # yes: other machines read Knot Resolver's status page
app_opt KRESD_DNSSEC "yes"
app_opt DNSDIST_ALLOW_FROM ""       # like UNBOUND_ALLOW_FROM
app_opt DNSDIST_WEB_FROM ""         # who may open dnsdist's web page and API
app_opt DNSDIST_KEEP_SPOOF "no"     # yes: the README wants dnsdist to answer some names itself

app_register unbound "Unbound" have="unbound" unit="unbound" rc="unbound"
app_register local-unbound "Unbound of the base system" have="/usr/sbin/local-unbound" rc="local_unbound" names="local_unbound unbound" switch=UNBOUND_FIX run=unbound_local_harden os=freebsd
app_register isc-dhcp-server "ISC DHCP server" have="dhcpd" unit="isc-dhcp-server isc-dhcp-server6" rc="isc-dhcpd isc-dhcpd6" names="dhcpd isc-dhcpd isc-dhcp isc-dhcp44-server dhcp-server dhcp" switch=DHCPD_FIX run=dhcpd_harden
app_register kea "Kea DHCP" have="kea-dhcp4 kea-dhcp6 kea-ctrl-agent" unit="kea-dhcp4-server kea-dhcp6-server kea-dhcp-ddns-server kea-ctrl-agent" rc="kea" names="kea-dhcp4 kea-dhcp6 kea-dhcp"
app_register pdns "PowerDNS authoritative server" have="pdns_server" unit="pdns" rc="pdns" names="powerdns pdns-server pdns_server pdns-auth powerdns-authoritative" switch=PDNS_AUTH_FIX
app_register knot-resolver "Knot Resolver" have="kresd" unit="kresd@*" rc="kresd" names="kresd kresd@1 knot-resolver5 knot-resolver6" switch=KRESD_FIX run=kresd_harden
app_register dnsdist "dnsdist" have="dnsdist" unit="dnsdist" rc="dnsdist" always=yes

# ---------- shared ----------
# A network so wide that it means everyone: 0.0.0.0/0, ::/0, and also halves of it such as 128.0.0.0/1 or 2000::/3.
DNS_DHCP_WILD='(^|[^0-9a-f:.])([0-9.]+/[0-7]|[0-9a-f:]*:[0-9a-f:]*/[0-6])([^0-9]|$)'
DNS_DHCP_PRIVATE="127.0.0.0/8 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 ::1/128 fc00::/7 fe80::/10"

dns_dhcp_wild() { [[ ${1,,} =~ $DNS_DHCP_WILD ]]; }
dns_dhcp_rc() { local v=""; [[ $APP_OS == freebsd ]] && v=$(sh_get /etc/rc.conf "$1" 2>/dev/null); echo "${v:-$2}"; }   # rc.conf variable, default
dns_dhcp_nets() { # the README's list -> networks that may ask, one blank between; without a list the private ones and those this machine is in
  local n=${1//,/ } c
  if [[ -z ${n// /} ]]; then
    n=$DNS_DHCP_PRIVATE
    if [[ $APP_OS == freebsd ]]; then
      c=$(ifconfig -a 2>/dev/null | awk '$1 == "inet" { m = ""; for (i = 2; i < NF; i++) if ($i == "netmask") m = tolower($(i + 1)); sub(/^0x/, "", m); b = 0
            for (i = 1; i <= length(m); i++) { c = substr(m, i, 1); b += (c == "f") ? 4 : (c == "e") ? 3 : (c == "c") ? 2 : (c == "8") ? 1 : 0 } if (b) print $2 "/" b }
          $1 == "inet6" { for (i = 2; i < NF; i++) if ($i == "prefixlen") print $2 "/" $(i + 1) }')
    else c=$(ip -o addr show 2>/dev/null | awk '$3 ~ /^inet6?$/ { print $4 }'); fi
    c=$(grep / <<<"$c" | grep -vE '%|^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1/|f[cd][0-9a-f][0-9a-f]:|fe80:)')
    n+=" $c"
  fi
  # shellcheck disable=SC2086
  set -f; echo $n; set +f
}
dns_dhcp_unwild() { # list networks... -> the list without entries that mean everyone, with the networks, ", " between
  local x o=() l=${1//,/ }; shift
  set -f; for x in $l; do dns_dhcp_wild "$x" || in_list "$x" "${o[@]}" || o+=("$x"); done
  for x in $*; do x=${x//,/}; in_list "$x" "${o[@]}" || o+=("$x"); done; set +f
  printf '%s, ' "${o[@]}" | sed 's/, $//'; echo
}
dns_dhcp_public() { [[ $1 =~ ^[0-9a-fA-F.:]+$ && $1 == *[.:]* ]] && ! [[ ${1,,} =~ ^(0\.|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::|f[cd]|fe80) ]]; }   # an address outside
dns_dhcp_local() { [[ ${1,,} =~ ^(127\.|\[?::1(\]|%|@|#|$)|localhost|/|\./|net\.lo) ]]; }   # this machine only
dns_dhcp_conf() { # option FILE:VAR|- path... : the settings file: the one the service's command line names, else the first path that exists
  local v o=$1 w=$2; shift 2
  if [[ $APP_OS == linux ]]; then for w in unit "$w"; do [[ $w != - ]] && v=$(app_arg_get "$w" "$o") && [[ $v == /* && -f $v ]] && { echo "$v"; return 0; }; done; fi
  app_file "$@"
}
dns_dhcp_others() { # files... : settings of further instances
  local f; for f; do [[ -f $f ]] && report "$APP_TITLE: $f belongs to another instance and was not looked at - compare it with the main one"; done; return 0; }

dns_dhcp_ask() { # name address port -> "RCODE recursion(0/1)"; nothing without an answer
  local o="" t=""; command -v timeout >/dev/null && t="timeout 6"
  if command -v dig >/dev/null; then o=$($t dig +time=3 +tries=1 -p "$3" "@$2" "$1" SOA 2>/dev/null)
  elif command -v drill >/dev/null; then o=$($t drill -p "$3" "$1" "@$2" SOA 2>/dev/null)
  elif command -v python3 >/dev/null; then o=$($t python3 -I - "$@" 2>/dev/null <<'PY'
import socket, struct, sys
name, addr, port = sys.argv[1:]
q = struct.pack(">HHHHHH", 77, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0" + struct.pack(">HH", 6, 1)
s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(q, (addr, int(port))); r = s.recv(4096)
codes = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
print("status: %s,\n;; flags: qr %s;" % (codes.get(r[3] & 15, "OTHER"), "ra" if r[3] & 128 else ""))
PY
  ); fi
  awk 'match($0, /(status|rcode): [A-Z]+/) { r = substr($0, RSTART, RLENGTH); sub(/.* /, "", r) } /^;; flags:/ { f = $0; sub(/;[^;]*$/, "", f); a = (f " " ~ / ra[ ;]/) } END { if (r != "") print r, a + 0 }' <<<"$o"
}
dns_dhcp_answers() { local n a=$1 p=$2; shift 2; for n; do [[ $(dns_dhcp_ask "$n" "$a" "$p") == N* ]] || return 1; done; }   # address port names: all are answered (a "no such name" is an answer)
# DNS_DHCP_PROBE: the test for app_commit: names the server answers now must be answered afterwards too.
DNS_DHCP_PROBE=""
dns_dhcp_probe() { # address port names...
  local a=$1 p=$2 n k=0 l=""; shift 2; DNS_DHCP_PROBE=""; is_apply || return 0
  for n; do (( k++ < 8 )) || break; [[ $n =~ ^[A-Za-z0-9._-]+$ ]] || continue; dns_dhcp_answers "$a" "$p" "$n" && l+=" $n"; done
  [[ -n $l ]] && DNS_DHCP_PROBE="dns_dhcp_answers $a $p$l"; return 0
}

# These servers send from UDP ports they pick at random (questions to other servers, DNS updates), anywhere above 1024 and
# others after each start, and a list of open ports shows them. The loader would miss them after the restart and put
# everything back. So a high UDP port only counts when the settings name it. Every hardener has a shell of its own, so
# this changes the loader's function for this program alone.
DNS_DHCP_FILES=()
dns_dhcp_ports() { # settings files...
  DNS_DHCP_FILES=("$@")
  declare -F dns_dhcp_ports_lib >/dev/null || eval "dns_dhcp_ports_lib$(declare -f _app_ports | sed '1s/^_app_ports//')"
  _app_ports() { local p; dns_dhcp_ports_lib "$@" | while IFS= read -r p; do
    [[ $p == udp* ]] && (( ${p#*/} >= 1024 )) && ! cat "${DNS_DHCP_FILES[@]}" 2>/dev/null | grep -w -- "${p#*/}" >/dev/null && continue
    echo "$p"; done; }
}

# A program a settings file starts: true when no honest hook looks like that (a shell with a command line, a network tool,
# a file in a folder for temporary files or a home, a hidden one). One that ordinary users can change may still be the
# README's: dns_dhcp_own closes it instead.
dns_dhcp_shady() { # program [arguments...]
  local p=$1 b o; b=${p##*/}; shift
  case $b in
    sh|bash|dash|ash|csh|tcsh|zsh|ksh|env|python*|perl*|ruby*|php*|lua*|busybox|sudo|nohup)
      for o; do [[ $o == -[a-z]*[cei] || $o == -[cei] ]] && return 0; [[ $o == /* ]] && { dns_dhcp_shady "$o"; return; }; done; return 0 ;;
    nc|ncat|netcat|nc.*|socat|telnet|curl|wget|fetch) return 0 ;;
  esac
  [[ $p == */.* || $p == /tmp/* || $p == /var/tmp/* || $p == /dev/shm/* || $p == /home/* || $p == /usr/home/* ]] && return 0
  return 1
}

dns_dhcp_own() { # file "why": a program the server runs, only for root to change
  local m f; [[ -f $1 ]] || return 0; is_pkg_file "$1" || app_nowrite "$1" "$2"
  f=$(_app_real "$1"); m=$(_app_fmode "${f%/*}")   # /bin is a link on newer systems, and a link's own mode says nothing
  (( 8#${m:-0} & 8#002 && ! (8#${m:-0} & 8#1000) )) && report "$APP_TITLE: every user can replace $1, because its folder is open to all (mode $m)"
  return 0
}

dns_dhcp_as() { # account test-option path: may the account read (-r), write (-w) or enter (-x) it?
  if command -v runuser >/dev/null; then runuser -u "$1" -- test "$2" "$3"; else su -m "$1" -c "test $2 '$3'" >/dev/null 2>&1; fi; }
dns_dhcp_letread() { chgrp "$2" "$1" && chmod g+r "$1"; }        # file group mode owner:group
dns_dhcp_letread_undo() { chown "$4" "$1" && chmod "$3" "$1"; }
# Somebody made the unit run as root: back to its account, together with the right to read its settings. Without that the
# service would not start, or, like dnsdist, start without its settings and answer nobody. A stopped one would not even be missed.
dns_dhcp_user() { # account "why" "folders of its own" files it reads itself...
  local a=$1 why=$2 own=$3 v f m need=(); shift 3
  if [[ $APP_OS == linux && -n $APP_UNIT ]] && id "$a" >/dev/null 2>&1 && v=$(_app_prop_get "$APP_UNIT" "[Service]User") && [[ -n $v && $v != "$a" ]]; then
    for f; do
      f=$(_app_real "$f"); [[ -f $f ]] && ! in_list "$f" "${need[@]}" && ! dns_dhcp_as "$a" -r "$f" || continue
      m=$(_app_fmode "$f")
      if [[ $(_app_fgroup "$f") == root ]] && dns_dhcp_as "$a" -x "${f%/*}"; then need+=("$f")
      else report "$APP_TITLE: it runs as $v, and its own account $a cannot read $f ($(_app_fowner "$f"):$(_app_fgroup "$f") $m): let $a read it, then set User=$a in the unit"; return 0; fi
    done
  fi
  (( ${#need[@]} )) || { app_user "$a" "$why" own="$own"; return; }
  v=$_APP_TOG; (( v )) || app_together
  for f in "${need[@]}"; do app_do "$f can be read by the account $a" dns_dhcp_letread dns_dhcp_letread_undo "$f" "$(id -gn "$a")" "$(_app_fmode "$f")" "$(_app_fowner "$f"):$(_app_fgroup "$f")"; done
  app_user "$a" "$why" own="$own"; (( v )) || app_apart
}
dns_dhcp_key() { # file account folder "why": a private key. One outside of the program's own folder may be shared with a web or mail server.
  local g m; g=$(_app_fgroup "$1"); m=$(_app_fmode "$1")
  if [[ $1 == "$3"/* ]] || ! (( 8#${m:-0} & 7 )); then app_secret "$1" "$2" "$4"
  elif [[ $g != "$(id -gn "$2" 2>/dev/null)" && $g != root && $g != wheel ]] || grep -rlsF -- "$1" "$APP_ETC" 2>/dev/null | grep -v "^$3/" | grep -q .; then
    report "$APP_TITLE: everyone can read the private key $1 (mode $m). Another program uses it too, so it is left: close it (chmod o=) and see that both still can read it"
  else app_secret "$1" "$2" "$4"; fi
}

# Lua settings (Knot Resolver, dnsdist). Works on whole calls "name(...)", "name{...}" or "name'...'" outside of other calls,
# over several lines too; comments and strings are understood. list: each call on one line. cut CALL: comments it out.
# put CALL NEW: writes NEW in its place. Exit 3: the call is part of a longer statement and cannot simply go.
dns_dhcp_lua() { # file list|cut|put [CALL] [NEW]
  _DO=$2 _DC=${3:-} _DN=${4:-} LC_ALL=C awk '
    function skip(i,   c, e, q) {   # index behind the string or comment that starts at i, or i when none does
      c = substr(S, i, 1)
      if (c == "-" && substr(S, i, 2) == "--") {
        if (substr(S, i + 2, 2) == "[[") { e = index(substr(S, i), "]]"); return e ? i + e + 1 : N + 1 }
        e = index(substr(S, i), "\n"); return e ? i + e - 1 : N + 1 }
      if (c == "[" && substr(S, i, 2) == "[[") { e = index(substr(S, i), "]]"); return e ? i + e + 1 : N + 1 }
      if (c == "\"" || c == "\047") { for (e = i + 1; e <= N; e++) { q = substr(S, e, 1); if (q == "\\") { e++; continue } if (q == c || q == "\n") return e + 1 } return N + 1 }
      return i }
    function finish(i,   d, c, j) {   # i: an opening bracket or a string -> index of the last character of the call; T: its text without comments
      T = ""; j = i; d = 0
      while (j <= N) { c = skip(j)
        if (c > j) { if (substr(S, j, 2) != "--") T = T substr(S, j, c - j); j = c; if (!d) return j - 1; continue }
        c = substr(S, j, 1); T = T c
        if (c ~ /[({\[]/) d++; else if (c ~ /[)}\]]/) { d--; if (!d) return j }
        j++ }
      return N }
    { S = S $0 "\n" }
    END {
      N = length(S); OFF = "-- disabled by cp scripts: "; i = 1; cur = ""; last = ""; d = 0; op = ENVIRON["_DO"]; want = ENVIRON["_DC"]; new = ENVIRON["_DN"]
      while (i <= N) {
        k = skip(i); if (k > i) { t = substr(S, i, k - i); out = out t; cur = (match(t, /\n[^\n]*$/)) ? substr(t, RSTART + 1) : cur t; last = ""; i = k; continue }
        c = substr(S, i, 1)
        if (!d && c ~ /[A-Za-z_]/ && substr(S, i > 1 ? i - 1 : 1, 1) !~ (i > 1 ? "[A-Za-z0-9_.:]" : "^$")) {
          match(substr(S, i), /^[A-Za-z0-9_.:]+/); w = substr(S, i, RLENGTH); j = i + RLENGTH; while (substr(S, j, 1) ~ /[ \t]/) j++
          c = substr(S, j, 1)
          if ((c ~ /[({"\047]/ || substr(S, j, 2) == "[[") && last != "function" && w !~ /^(return|and|or|not|in|do|then|else|if|elseif|while|until|local|end|function|repeat|for)$/) {
            e = finish(j); text = w T; gsub(/[ \t\r\n]+/, " ", text)
            if (op == "list") print text
            else if (text == want && op == "put") { out = out new; cur = cur new; i = e + 1; last = ""; continue }
            else if (text == want) {
              r = substr(S, e + 1); nl = index(r, "\n"); r = substr(r, 1, nl - 1)
              if (cur !~ /^[ \t]*$/ || r !~ /^[ \t\r;]*(--.*)?$/ || r ~ /^[ \t;]*--\[\[/) exit 3
              t = substr(S, i, e - i + 1); gsub(/\n/, "\n" OFF, t); out = out OFF t; cur = OFF; i = e + 1; continue }
            t = substr(S, i, e - i + 1); out = out t; cur = cur t; i = e + 1; last = ""; continue }
          last = w; out = out substr(S, i, j - i); cur = cur substr(S, i, j - i); i = j; continue }
        if (c ~ /[({\[]/) d++; else if (c ~ /[)}\]]/ && d) d--
        out = out c; cur = (c == "\n") ? "" : cur c; if (c !~ /[ \t\r\n]/) last = ""; i++ }
      if (op != "list") printf "%s", out }' "$1"
}
dns_dhcp_lua_append() { cat "$1"; printf '%s\n' "$2"; }   # file text
dns_dhcp_lua_literal() { # call WEB-NETWORKS -> the call with each quoted address list that means everyone replaced by these networks
  _DW=$DNS_DHCP_WILD _DL=$2 LC_ALL=C awk '{ s = $0; o = ""
    while (match(s, /"[^"]*"|\047[^\047]*\047/)) { t = substr(s, RSTART, RLENGTH); o = o substr(s, 1, RSTART - 1); s = substr(s, RSTART + RLENGTH); q = substr(t, 1, 1)
      if (tolower(substr(t, 2, length(t) - 2)) ~ ENVIRON["_DW"]) t = q ENVIRON["_DL"] q
      o = o t }
    print o s }' <<<"$1"
}
dns_dhcp_lua_shell() { # file calls: Lua lines that start other programs or run Lua code from another file
  local f=$1 c p a
  while IFS= read -r c; do
    [[ $c =~ ^(os\.execute|io\.popen|dofile|loadfile) ]] || continue
    p=${c#*[\"\']}; p=${p%[\"\']*}; read -r -a a <<<"$p"
    if dns_dhcp_shady "${a[@]:-sh}"; then app_edit "$f" "starts another program" dns_dhcp_lua cut "$c"
    elif [[ $c == *file* ]]; then is_pkg_file "${a[0]}" || { report "$APP_TITLE: $f runs the Lua code in ${a[0]} - look at that file"; dns_dhcp_own "${a[0]}" "code the server runs"; }
    else report "$APP_TITLE: $f starts ${a[0]} - look at that program; when the README does not name it, take the line out"; for p in "${a[@]}"; do [[ $p == /* ]] && dns_dhcp_own "$p" "a program the server runs"; done; fi
  done <<<"$2"
}

# ---------- Unbound (unbound.conf(5)) ----------
unbound_files() { # main file -> it and the files it includes, in that order
  local f i d n=0 q=("$1") seen=()
  while (( ${#q[@]} && n++ < 60 )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f ]] && ! in_list "$f" "${seen[@]}" || continue
    seen+=("$f"); echo "$f"
    while IFS= read -r i; do d=$i; [[ $i == /* ]] || d=${1%/*}/$i; for d in $d; do q+=("$d"); done
    done < <(unbound_split "$(_app_now "$f")" | tr "'" '"' | sed -nE 's/^[[:space:]]*include(-toplevel)?:[[:space:]]*"?([^"#]*[^"#[:space:]])"?.*$/\2/p')
  done
}
# Unbound cares for words, not for lines: "server: port: 53 hide-version: no" is legal, and so is a value on the next line.
# The editors work on lines, so such a file gets one setting on each. Other files come out as they are.
unbound_split() { # file
  LC_ALL=C awk '
    function key(t) { return t ~ /^[a-z][a-z0-9-]*:$/ || t ~ /^[a-z]+(-[a-z0-9]+)+:/ }
    { raw = $0; m = length(raw); i = 1; k = 0; a = 1; first = ""; com = 0; match(raw, /^[ \t]*/); ind = substr(raw, 1, RLENGTH)
      while (i <= m) { c = substr(raw, i, 1)
        if (c ~ /[ \t\r]/) { i++; continue }
        if (c == "#") { com = 1; if (first == "") first = "#"; break }
        b = i
        if (c == "\"" || c == "\047") { for (i++; i <= m && substr(raw, i, 1) != c; i++) if (substr(raw, i, 1) == "\\") i++; i++; t = "" }
        else { while (i <= m && substr(raw, i, 1) !~ /[ \t\r"\047]/) i++; t = substr(raw, b, i - b) }
        if (first == "") first = (key(t) || t ~ /^[a-z][a-z0-9-]*:/) ? "k" : "v"
        else if (key(t)) { P[++k] = substr(raw, a, b - a); a = b } }
      P[++k] = substr(raw, a)
      if (first == "v" && last && L[last] !~ /#/) { sub(/[ \t\r]*$/, "", L[last]); sub(/^[ \t]*/, "", P[1]); L[last] = L[last] " " P[1]; j = 2 } else j = 1
      for (; j <= k; j++) { t = P[j]; if (j < k) sub(/[ \t]*$/, "", t); L[++n] = (j > 1 ? ind : "") t; if (first != "" && first != "#") last = n } }
    END { for (j = 1; j <= n; j++) print L[j] }' "$1"
}
unbound_all() { local f; for f in "${_APP_LAYERS[@]}"; do _DK=$1 awk '{ t = $0; sub(/^[ \t]+/, "", t); if (index(t, ENVIRON["_DK"] ":") != 1) next; t = substr(t, length(ENVIRON["_DK"]) + 2); sub(/[ \t]+#.*$/, "", t); gsub(/["\047\r]/, "", t); sub(/^[ \t]+/, "", t); sub(/[ \t]+$/, "", t); print t }' "$(_app_now "$f")"; done; }   # key -> every value of it
unbound_server_stream() { # file line... : lines into its first server: clause, or into a new one at the end
  local f=$1; shift
  _DL=$(printf '    %s\n' "$@") awk '{ print } !d && /^[ \t]*server:[ \t\r]*(#.*)?$/ { print ENVIRON["_DL"]; d = 1 } END { if (!d) print "server:\n" ENVIRON["_DL"] }' "$f"
}
unbound_want() { # key value why : in effect in the server clause, added when no file sets it
  if app_get colon @ "$1" >/dev/null; then app_set colon @ "$1" "$2" "$3"; else app_edit "${_APP_LAYERS[0]}" "$1: $2 ($3)" unbound_server_stream "$1: $2"; fi; }
unbound_acl_stream() { # file networks: "allow" for a network that means everyone goes, "allow" for NETWORKS comes in its place
  _DW=$DNS_DHCP_WILD _DL=$2 awk '{ t = tolower($0); sub(/^[ \t]+/, "", t); gsub(/["\047]/, "", t)
    if (t !~ /^access-control:/) { print; next } sub(/^access-control:[ \t]*/, "", t); split(t, a, /[ \t]+/)
    if (a[1] !~ ENVIRON["_DW"] || a[2] !~ /^allow/) { print; next }
    print "# disabled by cp scripts: " $0; if (d++) next
    ind = $0; sub(/[^ \t].*$/, "", ind); n = split(ENVIRON["_DL"], w, " "); for (i = 1; i <= n; i++) print ind "access-control: " w[i] " allow" }' "$1"
}
unbound_chown() { local a=$1 f; shift; for f; do [[ -e $f ]] && chown -h "$a" "$f"; done; return 0; }
unbound_anchor() { # account: the key file of the root zone and its folder, when ACCOUNT does not own them. Unbound ends when it cannot write there.
  local f; f=$(app_get colon @ auto-trust-anchor-file); [[ $f == /*/* && -e $f ]] || return 0
  [[ $(_app_fowner "$f") == "$1" && $(_app_fowner "${f%/*}") == "$1" ]] || printf '%s\n' "$f" "${f%/*}"
}
unbound_check() { # checkconf main-file: the settings are read without a mistake
  # Debian's unit makes this file before each start; without it the test fails on a server that never ran.
  local h; [[ $APP_OS == linux && ! -e /var/lib/unbound/root.key ]] && for h in /usr/libexec/unbound-helper /usr/lib/unbound/package-helper; do [[ -x $h ]] && "$h" root_trust_anchor_update; done
  timeout 60 "$1" "$2"
}
unbound_local_harden() { [[ -f /var/unbound/unbound.conf ]] && { svc_enabled local_unbound || svc_running local_unbound; } || return 0; unbound_harden /var/unbound/unbound.conf local-unbound; }
unbound_harden() { # [main file] [prefix of its programs]
  local conf=${1:-} bin=${2:-unbound} acct=unbound f v x a p nets nets2 files=() names=() add=() own=() own2=() net=0 key dir ta="" n k
  [[ -n $conf ]] || conf=$(dns_dhcp_conf -c /etc/default/unbound:DAEMON_OPTS "$(dns_dhcp_rc unbound_config "$APP_ETC/unbound/unbound.conf")") || { report "$APP_TITLE: no settings file found"; return 0; }
  # an include: line of the main file that reads a file or folder from no package the README does not name (lib/common.sh)
  include_lines "$APP_TITLE" "unbound|local-unbound|local_unbound" "$conf" unbound "" '^(access-control:[ \t]*"?(0[.]0[.]0[.]0/0|::0?/0)"?[ \t]+allow|interface:[ \t]*"?(0[.]0[.]0[.]0|::0?)"?[ \t]*$|hide-(identity|version):[ \t]*no|harden-[a-z-]+:[ \t]*no|control-interface:[ \t]*"?(0[.]0[.]0[.]0|::0?)"?|control-use-cert:[ \t]*no|username:[ \t]*""|module-config:|python-script:)'
  dir=${conf%/*}; mapfile -t files < <(unbound_files "$conf"); app_layers "${files[@]}"; dns_dhcp_ports "${files[@]}"
  for f in "${files[@]}"; do awk 1 "$f" | cmp -s - <(unbound_split "$f") || app_edit "$f" "one setting on each line, or the script overlooks some" unbound_split; done

  # ---- who may ask ----
  if ! dns_dhcp_wild "${UNBOUND_ALLOW_FROM//,/ }"; then
    nets=""; v=$(unbound_all access-control | awk '{ print tolower($1) }')
    for x in $(dns_dhcp_nets "$UNBOUND_ALLOW_FROM"); do grep -qxF -- "${x,,}" <<<"$v" || nets+=" $x"; done
    app_together; x=0; nets2=$nets
    for f in "${files[@]}"; do
      v=$(awk '{ gsub(/["\047]/, ""); sub(/^[ \t]*access-control:/, "& ") } $1 == "access-control:" && $3 ~ /^allow/ { print $2 }' "$(_app_now "$f")"); dns_dhcp_wild "$v" || continue
      app_edit "$f" "everyone may ask -> only the networks here or in UNBOUND_ALLOW_FROM" unbound_acl_stream "$nets2"; nets2=""; x=1
    done; app_apart
    # The README's networks also when nothing allows them yet.
    if [[ $x == 0 && -n $UNBOUND_ALLOW_FROM && -n ${nets// /} ]]; then add=(); for v in $nets; do add+=("access-control: $v allow"); done; app_edit "$conf" "the networks in UNBOUND_ALLOW_FROM may ask" unbound_server_stream "${add[@]}"; fi
  else   # the README wants everyone: without a rule Unbound answers this machine only
    v=$(unbound_all access-control | awk '{ print tolower($1) }'); add=()
    for x in $(dns_dhcp_nets "$UNBOUND_ALLOW_FROM"); do grep -qxF -- "${x,,}" <<<"$v" || add+=("access-control: $x allow"); done
    (( ${#add[@]} )) && app_edit "$conf" "everyone may ask (UNBOUND_ALLOW_FROM)" unbound_server_stream "${add[@]}"
    unbound_all access-control | grep -qE '^(0\.0\.0\.0|::0?)/0 +(deny|refuse)' && report "$APP_TITLE: UNBOUND_ALLOW_FROM is everyone, but a rule turns everyone away (access-control: 0.0.0.0/0 or ::/0) - compare them"
  fi
  while read -r x v; do [[ $v == allow_snoop* && ! $x =~ ^(127\.|::1|.*/(32|128)$) ]] && report "$APP_TITLE: $x may look into the cache (allow_snoop): 'allow' is enough for clients"; done < <(unbound_all access-control)

  while read -r x v; do [[ $v == allow* ]] && ! dns_dhcp_local "$x" && report "$APP_TITLE: whoever reaches interface $x may ask (interface-action: $v) - right only when no other network reaches it"; done < <(unbound_all interface-action)

  # ---- its own account ----
  if v=$(app_get colon @ username) && [[ -z $v || $v == root || $v == 0 ]] && id "$acct" >/dev/null 2>&1; then
    app_together
    app_set colon @ username "$acct" "gives up root after the start"
    v=$(app_get colon @ logfile); mapfile -t own < <(unbound_anchor "$acct"; [[ -f $v && $(_app_fowner "$v") == root && $v != /dev/* ]] && echo "$v")
    (( ${#own[@]} )) && app_do "files it wrote as root go to $acct: ${own[*]}" unbound_chown - "$acct" "${own[@]}"
    app_apart; fi
  app_user "$acct" "the name server gives up root" own="/var/lib/unbound"

  # ---- unbound-control ----
  if [[ $(app_get colon @ control-enable) == [Yy]* ]]; then
    p=$(app_get colon @ control-port) || p=8953
    while read -r x; do [[ -z $x ]] || dns_dhcp_local "$x" || net=1; done < <(unbound_all control-interface)
    if (( net )) && [[ ${UNBOUND_REMOTE_CONTROL,,} != yes ]]; then
      app_drop colon @ control-interface "remote control only from this machine" if='^([^/1:]|1[^2]|12[^7]|:[^:]|::([^1]|1.|$))'
    elif (( net )); then info "$APP_TITLE: unbound-control may be used from other machines (UNBOUND_REMOTE_CONTROL=yes)"; fi
    # Without certificates every user of this machine (or of the network) can give it orders. A unix socket has file rights instead.
    if [[ $(app_get colon @ control-use-cert) == [Nn]* ]] && { ! v=$(app_get colon @ control-interface) || [[ $v != /* ]]; }; then
      app_together; app_set colon @ control-use-cert yes "remote control only with the certificate"
      key=$(app_get colon @ control-key-file) || key=$dir/unbound_control.key
      [[ -e $key ]] || app_do "keys for unbound-control ($bin-control-setup)" unbound_keys unbound_keys_undo "$bin-control-setup" "$dir"
      app_apart
    fi
  fi
  for x in server-key-file control-key-file tls-service-key; do
    v=$(app_get colon @ $x) || { case $x in server*) v=$dir/unbound_server.key ;; control*) v=$dir/unbound_control.key ;; *) v="" ;; esac; }
    [[ -n $v && $v != /* ]] && v=$dir/$v
    [[ -f $v ]] && dns_dhcp_key "$v" "$acct" "$dir" "a private key"
  done
  app_drop colon @ tls-ciphers "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|enull|null|anull|export|exp|low|rc4|des|3des|md5)'

  # ---- answers are checked (DNSSEC) ----
  mapfile -t names < <(awk '/^[ \t]*(forward|stub)-zone:/ { z = 1; next } /^[ \t]*[a-z-]+:[ \t\r]*(#.*)?$/ { z = 0 } { sub(/^[ \t]*name:/, "& ") } z && $1 == "name:" { gsub(/["\047\r]/, "", $2); print $2 }' <(for f in "${files[@]}"; do unbound_split "$f"; done) | sort -u)
  if [[ ${UNBOUND_DNSSEC,,} != no ]]; then
    app_together; x=${#_APP_OP[@]}
    v=$(app_get colon @ module-config) && [[ $v == *iterator* && $v != *validator* ]] && app_set colon @ module-config "\"${v/iterator/validator iterator}\"" "answers are checked with DNSSEC"
    app_set colon @ val-permissive-mode no "forged answers are not passed on" unset=ok
    app_set colon @ harden-dnssec-stripped yes "missing signatures count as forged" unset=ok
    app_drop colon @ domain-insecure "no name is checked" if='^[.]$'
    app_drop colon @ val-override-date "a debugging switch: old signatures count" if='[^0]'
    if ! { unbound_all auto-trust-anchor-file; unbound_all trust-anchor-file; unbound_all trust-anchor; unbound_all trusted-keys-file; } | grep -q .; then
      case $APP_OS:$dir in linux:*) ta=$(app_file /var/lib/unbound/root.key) ;; *) ta=$(app_file "$dir/root.key") ;; esac
      if [[ -n $ta ]]; then app_edit "$conf" "the key of the root zone, or nothing is checked" unbound_server_stream "auto-trust-anchor-file: \"$ta\""
      else report "$APP_TITLE: no trust anchor is set, so answers are not checked (auto-trust-anchor-file; unbound-anchor makes the file)"; fi
    fi
    # Internal zones are not signed: the check that is new must not cost them.
    if (( ${#_APP_OP[@]} > x )); then add=()
      for v in "${names[@]}"; do [[ $v == . ]] || unbound_all domain-insecure | grep -qxF -e "$v" -e "${v%.}" -e "$v." || add+=("domain-insecure: \"$v\""); done
      (( ${#add[@]} )) && app_edit "$conf" "forwarded zones go on working without signatures" unbound_server_stream "${add[@]}"
    fi
    mapfile -t own2 < <(unbound_anchor "$acct"); (( ${#own2[@]} && ! ${#own[@]} )) && app_do "$acct keeps the root zone's key up to date: ${own2[*]}" unbound_chown - "$acct" "${own2[@]}"
    app_apart
  fi
  app_set colon @ harden-glue yes "only believes a server about its own names" unset=ok
  app_set colon @ harden-below-nxdomain yes "believes a signed answer that a name does not exist" unset=ok
  app_set colon @ harden-short-bufsize yes "ignores tiny buffer sizes, used in attacks" unset=ok
  app_set colon @ qname-minimisation yes "other servers see only the part of a name they need" unset=ok
  v=$(unbound_all outgoing-port-avoid | awk -F- '{ n += ($2 == "" ? $1 : $2) - $1 + 1 } END { print n + 0 }')
  (( v > 60000 )) && report "$APP_TITLE: questions leave from a few ports only (outgoing-port-avoid): answers are easy to forge. Right only when a firewall in the README asks for it"

  # ---- what it tells, what it logs ----
  unbound_want hide-identity yes "does not tell its host name"
  unbound_want hide-version yes "does not tell its version"
  app_drop colon @ logfile "logging goes nowhere" if='^/dev/(null|zero)$'
  app_set colon @ verbosity 1 "errors and starts are logged, not every query" ok='~^[12]$' unset=ok
  v=$(app_get colon @ logfile); [[ -z $v || $v == /dev/null ]] && app_set colon @ use-syslog yes "a log is kept" unset=ok

  for f in "${files[@]}"; do app_nowrite "$f" "only root changes the name server"; done
  # Code it loads. The module and its file go together, and only when every file of that module is one nobody honest uses.
  for k in python:python-script dynlib:dynlib-file; do
    n=0; mapfile -t add < <(unbound_all "${k#*:}" | grep .); (( ${#add[@]} )) || continue
    for x in "${add[@]}"; do dns_dhcp_shady "$x" && n=$((n+1)); done
    if (( n == ${#add[@]} )); then app_together
      v=$(app_get colon @ module-config) && [[ " $v " == *" ${k%:*} "* ]] && { v=" $v "; while [[ $v == *" ${k%:*} "* ]]; do v=${v/ ${k%:*} / }; done; v=${v# }; app_set colon @ module-config "\"${v% }\"" "runs no code from ${add[*]}"; }
      app_drop colon @ "${k#*:}" "code that does not belong to the server"; app_apart
    else for x in "${add[@]}"; do report "$APP_TITLE: it runs code from $x (${k%:*} module) - look at it; when the README does not name it, take it out"; dns_dhcp_own "$x" "code the name server runs"; done; fi
  done
  while read -r x; do x=${x%%[@#]*}; dns_dhcp_public "$x" && report "$APP_TITLE: names are looked up at $x, a server outside (forward-addr/stub-addr) - right only when the README says so"; done < <(unbound_all forward-addr; unbound_all stub-addr)
  if unbound_all forward-tls-upstream | grep -qi '^yes'; then v=$(unbound_all forward-addr | grep -vF '#' | paste -sd' ' -); [[ -n $v ]] && report "$APP_TITLE: forwards over TLS without checking who answers ($v): write forward-addr: ADDRESS@853#NAME"; fi

  a=127.0.0.1; p=$(app_get colon @ port) || p=53
  v=$(unbound_all interface | head -1); if [[ -n $v ]]; then [[ $v == *@* ]] && p=${v#*@}; v=${v%%@*}; [[ $v =~ ^[0-9.]+$ && $v != 0.0.0.0 || $v == *:* && ! $v =~ ^(::|::0)$ ]] && a=$v; fi
  dns_dhcp_probe "$a" "$p" localhost . "${names[@]}"
  app_commit check="unbound_check $bin-checkconf $conf" probe="$DNS_DHCP_PROBE" closes="$( (( net )) && app_get colon @ control-port || echo 8953)" done="known networks only, own account, DNSSEC, local control, no version"
}
unbound_keys() { "$1" -d "$2"; }
unbound_keys_undo() { rm -f -- "$2"/unbound_control.key "$2"/unbound_control.pem "$2"/unbound_server.key "$2"/unbound_server.pem; }

# ---------- ISC dhcpd (dhcpd.conf(5)) ----------
# Statements end with ";" and may cover several lines. list: each statement on one line, a block's head with " {".
# cut STATEMENT: comments it out (all of them that read the same).
dhcpd_stream() { # file list|cut [STATEMENT]
  _DO=$2 _DC=${3:-} LC_ALL=C awk '
    { S = S $0 "\n" }
    END { N = length(S); OFF = "# disabled by cp scripts: "; op = ENVIRON["_DO"]; want = ENVIRON["_DC"]; i = 1; st = 0; d = 0; T = ""
      while (i <= N) { c = substr(S, i, 1); e = i
        if (c == "#") { e = i + index(substr(S, i), "\n") - 2; i = e + 1; continue }
        if (c == "\"") { for (e = i + 1; e <= N; e++) { q = substr(S, e, 1); if (q == "\\") e++; else if (q == "\"") break } if (!st) st = i; T = T substr(S, i, e - i + 1); i = e + 1; continue }
        if (c ~ /[ \t\r\n]/) { if (st && T !~ / $/) T = T " "; i++; continue }
        if (c == "(") d++; else if (c == ")") d--
        if (!d && c ~ /[;{}]/) { sub(/ $/, "", T)
          if (op == "list" && T != "") print T (c == "{" ? " {" : "")
          if (op == "cut" && c == ";" && T == want) { A[++n] = st; B[n] = i; X[n] = T }
          st = 0; T = ""; i++; continue }
        if (!st) st = i; T = T c; i++ }
      if (op == "list") exit
      p = 1
      for (k = 1; k <= n; k++) {
        out = out substr(S, p, A[k] - p); r = substr(S, B[k] + 1); r = substr(r, 1, index(r, "\n") - 1); l = out; sub(/^.*\n/, "", l)
        if (l ~ /^[ \t]*$/ && r ~ /^[ \t\r]*(#.*)?$/) { t = substr(S, A[k], B[k] - A[k] + 1); gsub(/\n/, "\n" OFF, t); out = out OFF t }
        else out = substr(out, 1, length(out) - length(l)) OFF X[k] ";\n" l   # other statements on that line stay
        p = B[k] + 1 }
      printf "%s", out substr(S, p) }' "$1"
}
dhcpd_files() { # main file -> it and its includes
  local f i n=0 q=("$1") seen=()
  while (( ${#q[@]} && n++ < 40 )); do f=${q[0]}; q=("${q[@]:1}"); [[ -f $f ]] && ! in_list "$f" "${seen[@]}" || continue
    seen+=("$f"); echo "$f"; while IFS= read -r i; do [[ $i == /* ]] || i=${1%/*}/$i; q+=("$i"); done < <(dhcpd_stream "$f" list | sed -nE 's/^include "([^"]+)"$/\1/Ip'); done
}
dhcpd_leases() { # NAME: the leases it wrote as root move to where it looks for them with its own account
  local o=/var/db/$1.leases d=/var/db/$1; [[ -s $o ]] || return 0
  [[ -d $d ]] || { mkdir -p "$d" && chown dhcpd:dhcpd "$d"; }
  if [[ ! -s $d/$1.leases || $o -nt $d/$1.leases ]]; then cp "$o" "$d/$1.leases" && chown dhcpd:dhcpd "$d/$1.leases"; fi
}
dhcpd_harden() {
  local n u f s l v files acct=root unit=("${APP_UNITS[@]}") one conf args
  id dhcpd >/dev/null 2>&1 && acct=dhcpd
  for n in dhcpd dhcpd6; do   # IPv4 and IPv6 are two servers with a file each
    if [[ $APP_OS == freebsd ]]; then u=isc-$n; conf=$(dns_dhcp_rc "${n}_conf" "$APP_ETC/$n.conf")
    else
      u=isc-dhcp-server${n#dhcpd}; conf=$(app_file /etc/ltsp/$n.conf "/etc/dhcp/$n.conf")
      # Debian's start script (no unit file of its own) takes another path from here; Ubuntu's unit does not look.
      v=DHCPDv4_CONF; [[ $n == dhcpd6 ]] && v=DHCPDv6_CONF
      [[ -z $(_app_unit_main isc-dhcp-server) ]] && v=$(app_get sh /etc/default/isc-dhcp-server $v) && [[ -f $v ]] && conf=$v
    fi
    [[ -f $conf ]] || { [[ $n == dhcpd ]] && report "$APP_TITLE: no settings file found"; continue; }
    APP_UNITS=(); for one in "${unit[@]}"; do [[ $one == "$u" ]] && APP_UNITS=("$one"); done; APP_UNIT=${APP_UNITS[0]:-}
    # Debian starts both servers from one script.
    [[ $APP_OS == linux && $n == dhcpd6 && -z $APP_UNIT ]] && { APP_UNITS=("${unit[@]}"); APP_UNIT=${unit[0]:-}; }
    mapfile -t files < <(dhcpd_files "$conf"); dns_dhcp_ports "${files[@]}"; l=$(for f in "${files[@]}"; do dhcpd_stream "$f" list; done)

    # Everyone who reaches this port can read and change leases and hosts when no key is asked for.
    if v=$(grep -iE '^omapi-port ' <<<"$l" | sort -u) && [[ -n $v ]]; then
      if grep -qiE '^omapi-key ' <<<"$l"; then info "$APP_TITLE: ${v//$'\n'/, } is open with a key (OMAPI)"
      elif [[ ${DHCPD_OMAPI,,} == yes ]]; then report "$APP_TITLE: ${v//$'\n'/, } without omapi-key: whoever reaches the port controls the server (kept, DHCPD_OMAPI=yes)"
      else while IFS= read -r s; do for f in "${files[@]}"; do app_edit "$f" "remote control without a key" dhcpd_stream cut "$s"; done; done <<<"$v"; fi
    fi
    while IFS= read -r s; do
      case ${s,,} in
        "allow leasequery") for f in "${files[@]}"; do app_edit "$f" "tells anyone who has which address" dhcpd_stream cut "$s"; done ;;
        "ping-check false"|"ping-check off") for f in "${files[@]}"; do app_edit "$f" "an address in use is not given out twice" dhcpd_stream cut "$s"; done ;;
        "update-conflict-detection false"|"update-conflict-detection off") report "$APP_TITLE: $s: a client can take over another machine's DNS name" ;;
        "default-lease-time "*|"max-lease-time "*|"min-lease-time "*) v=${s##* }; [[ $v == -* || $v == infinite ]] || (( ${#v} > 7 )) && report "$APP_TITLE: $s: such leases never end and use up the addresses" ;;
        "secret "*) v=${s#* }; v=${v//\"/}; (( ${#v} < 20 )) && report "$APP_TITLE: a key (secret) is only ${#v} characters long - make a new one with tsig-keygen, here and in the program that uses it" ;;
        "algorithm hmac-md5"*) report "$APP_TITLE: a key uses HMAC-MD5 - change it to hmac-sha256 here and in the DNS server together" ;;
        *"domain-name-servers "*|*"routers "*|"next-server "*|*"tftp-server-name "*) for v in ${s//[,\"]/ }; do dns_dhcp_public "$v" && report "$APP_TITLE: clients are sent to $v outside ($s) - compare it with the README"; done ;;
      esac
      if [[ ${s,,} == *execute\ \(* || ${s,,} == *execute\(* ]]; then
        v=${s,,}; v=${v%%execute*}; v=${s:${#v}+7}; mapfile -t args < <(grep -oE '"([^"\\]|\\.)*"' <<<"$v" | sed 's/^"//; s/"$//')
        # Only a statement of its own can go; "if execute(...)" is for a person to judge.
        if dns_dhcp_shady "${args[@]:-sh}" && [[ ${s,,} == execute* ]]; then for f in "${files[@]}"; do app_edit "$f" "runs a program for every client" dhcpd_stream cut "$s"; done
        else report "$APP_TITLE: runs ${args[0]:-a program} when a client gets an address - look at that program; when the README does not name it, take it out"; for v in "${args[@]}"; do [[ $v == /* ]] && dns_dhcp_own "$v" "a program dhcpd runs"; done; fi
      fi
    done < <(sort -u <<<"$l")
    [[ ${l,,} == *"ddns-update-style "* && ${l,,} != *"ddns-update-style none"* ]] && grep -qi '^zone .* {$' <<<"$l" && ! grep -qiE '^key [^{]*$' <<<"$l" && report "$APP_TITLE: it changes DNS zones without a key: use a TSIG key here and in the DNS server"

    for f in "${files[@]}"; do
      if ! grep -qiE '^secret ' < <(dhcpd_stream "$f" list); then app_nowrite "$f" "only root changes the DHCP server"
      elif [[ $f == "${conf%/*}"/* ]]; then app_secret "$f" "$acct" "it holds a DNS or OMAPI key"
      else v=$(_app_fmode "$f"); (( 8#${v:-0} & 7 )) && report "$APP_TITLE: everyone can read the key in $f; it belongs to another program, so its owner and mode are left"; fi   # BIND's rndc.key, say
    done

    if [[ $APP_OS == freebsd ]]; then
      app_together
      # rc.d/isc-dhcpd: without this it runs as root, and keeps its leases elsewhere.
      v=$(dns_dhcp_rc "${n}_chuser_enable" yes); app_rc "${n}_chuser_enable" YES "gives up root" unset=ok
      [[ $v == [Nn]* ]] && app_do "its leases move with it" dhcpd_leases - "$n"
      app_rc "${n}_withuser" dhcpd "its own account" ok='!~^(root|toor|0)?$' unset=ok; app_rc "${n}_withgroup" dhcpd "its own group" ok='!~^(root|wheel|0)?$' unset=ok
      app_apart
    elif [[ -n $APP_UNIT ]]; then
      f=$(_app_unit_main "$APP_UNIT"); v=$(_app_prop_get "$APP_UNIT" "[Service]ExecStart")
      [[ -n $f && $v != *"-user dhcpd"* ]] && grep -q -- '-user dhcpd' "$f" && report "$APP_TITLE: a drop-in starts it without '-user dhcpd', so it stays root: systemctl cat $APP_UNIT"
    fi
    app_commit check="timeout 60 dhcpd -t $([[ $n == dhcpd6 ]] && echo -6) -q -cf $conf" closes="$(sed -nE 's/^omapi-port //Ip' <<<"$l")" done="${conf##*/}: no open control port, no foreign programs, keys private"
  done
}

# ---------- Kea (kea.readthedocs.io, "Kea Security") ----------
kea_check() { # PROGRAM:settings-file... : each is read without a mistake; as the service's account, so that no log or lock file of root's is left
  local f b rc=0 as=(); id _kea >/dev/null 2>&1 && command -v runuser >/dev/null && as=(runuser -u _kea --)
  for f; do b=${f%%:*}; f=${f#*:}; command -v "$b" >/dev/null || continue
    # Settings only root can read (it was made to run as root): that is no mistake in them.
    if (( ${#as[@]} )) && dns_dhcp_as _kea -r "$f"; then timeout 60 "${as[@]}" "$b" -t "$f" || rc=1; else timeout 60 "$b" -t "$f" || rc=1; fi
  done; return $rc
}
kea_count() { local n=0; while app_get json "$1" "$2/$n" >/dev/null; do n=$((n+1)); done; echo "$n"; }   # file list -> how many entries
kea_api() { # file path address-key: an HTTP door to the control commands
  local f=$1 p=$2 k=$3 a u; a=$(app_get json "$f" "$p/$k") || return 0
  local n i c w d; n=$(kea_count "$f" "$p/authentication/clients"); u=""; (( n )) && u=yes
  d=$(app_get json "$f" "$p/authentication/directory") || d=""
  for (( i = 0; i < n; i++ )); do c=$p/authentication/clients/$i
    if w=$(app_get json "$f" "$c/password-file"); then
      [[ $w == /* || -z $d ]] || w=$d/$w; [[ -f $w ]] || continue
      app_secret "$w" "$acct" "the password of the control API"; w=$(head -n 1 "$w")
    else w=$(app_get json "$f" "$c/password") || w=""; fi   # none given: Kea takes an empty one
    app_weak_password "$w" "$(app_get json "$f" "$c/user")" && report "$APP_TITLE: a user of the control API has a weak password ($f) - change it here and in the program that uses it"
  done
  dns_dhcp_local "$a" && return 0
  if [[ -n $u ]]; then app_get json "$f" "$p/key-file" >/dev/null || info "$APP_TITLE: the control API listens on $a with a password but without TLS ($f)"
  elif [[ ${KEA_API_NETWORK,,} == yes ]]; then report "$APP_TITLE: the control API on $a asks for no password ($f): add \"authentication\" (kept, KEA_API_NETWORK=yes)"
  elif grep -qs 'high-availability' "${f%/*}"/*.conf; then report "$APP_TITLE: the control API on $a asks for no password ($f); the second server of the pair may use it, so it is left - add \"authentication\" on both"
  # its port open in the config: it stays (listen_stays)
  elif listen_stays "$APP_TITLE control API" "$(app_get json "$f" "$p/${k%-*}-port" || echo 8000)" "$k" "$f"; then :
  else app_set json "$f" "$p/$k" '"127.0.0.1"' "the control API asks for no password, so only for this machine"; fi
}
kea_file() { # file section: the settings of one of its programs
  local f=$1 s=$2 n i j v o acct=root a l
  id _kea >/dev/null 2>&1 && acct=_kea
  app_get json "$f" "$s" >/dev/null || { report "$APP_TITLE: $f could not be read - look at it by hand"; return 0; }
  # A part of the settings may come from another file.
  while IFS= read -r v; do [[ -n $v ]] || continue; [[ $v == /* ]] || v=${f%/*}/$v
    report "$APP_TITLE: $f takes a part of its settings from $v, which was not looked at - compare it by hand (hooks, passwords, addresses)"
    if grep -qsE '"(password|secret|basic-auth-password)"' "$v"; then app_secret "$v" "$acct" "it holds a password or key"; else app_nowrite "$v" "only root changes the DHCP server"; fi
  done < <(grep -oE '<\?include[[:space:]]*"[^"]+"' "$f" | sed -E 's/^[^"]*"//; s/"$//' | sort -u)
  # The agent has one door, newer servers a list of them.
  kea_api "$f" "$s" http-host
  kea_api "$f" "$s/control-socket" socket-address
  n=$(kea_count "$f" "$s/control-sockets"); for (( i = 0; i < n; i++ )); do [[ $(app_get json "$f" "$s/control-sockets/$i/socket-type") == http* ]] && kea_api "$f" "$s/control-sockets/$i" socket-address; done
  for o in "$s" "$s/control-socket" $(for (( i = 0; i < n; i++ )); do echo "$s/control-sockets/$i"; done); do v=$(app_get json "$f" "$o/key-file") && [[ -f $v ]] && dns_dhcp_key "$v" "$acct" "${f%/*}" "a private key"; done
  n=$(kea_count "$f" "$s/tsig-keys"); for (( i = 0; i < n; i++ )); do v=$(app_get json "$f" "$s/tsig-keys/$i/secret-file") && [[ -f $v ]] && app_secret "$v" "$acct" "a DNS key"; done
  [[ $(app_get json "$f" "$s/cert-required") == false ]] && report "$APP_TITLE: cert-required is false in $f: clients of the API need no certificate"
  # The DNS updater believes whoever reaches it.
  if [[ $s == DhcpDdns ]]; then v=$(app_get json "$f" "$s/ip-address") && ! dns_dhcp_local "$v" && {
    a=$(app_get json "${f%/*}/kea-dhcp4.conf" Dhcp4/dhcp-ddns/server-ip || app_get json "${f%/*}/kea-dhcp6.conf" Dhcp6/dhcp-ddns/server-ip)
    if { [[ -z $a ]] || dns_dhcp_local "$a"; } && listen_stays "$APP_TITLE DNS updater" "$(app_get json "$f" "$s/port" || echo 53001)/udp" ip-address "$f"; then :
    elif [[ -z $a ]] || dns_dhcp_local "$a"; then app_set json "$f" "$s/ip-address" '"127.0.0.1"' "takes DNS changes from anyone, without a key"
    else report "$APP_TITLE: $f: the DNS updater listens on $v and asks for no key; only the DHCP server may reach it"; fi; }; fi
  # Libraries it loads and the script one of them runs. From the last to the first: a removal renumbers those behind it.
  n=$(kea_count "$f" "$s/hooks-libraries")
  for (( i = n - 1; i >= 0; i-- )); do
    v=$(app_get json "$f" "$s/hooks-libraries/$i/library"); o=$(app_get json "$f" "$s/hooks-libraries/$i/parameters/name")
    if [[ $v == /* ]] && ! is_pkg_file "$v"; then
      if is_pkg_file "$(command -v kea-dhcp4 || command -v kea-dhcp6)"; then app_drop json "$f" "$s/hooks-libraries/$i" "loads $v, which no package brought"
      else report "$APP_TITLE: $f loads $v - the script cannot tell which package it is from"; fi
    elif [[ $v == *run_script* && -n $o ]]; then
      if dns_dhcp_shady "$o"; then app_drop json "$f" "$s/hooks-libraries/$i" "runs $o for every client"
      else report "$APP_TITLE: runs $o for every client - look at that script; when the README does not name it, take the hook out of $f"; dns_dhcp_own "$o" "a script Kea runs"; fi
    fi
  done
  app_set json "$f" "$s/lease-database/persist" true "leases outlive a restart, or an address is given out twice" unset=ok
  a=("$s/lease-database" "$s/hosts-database")
  for o in hosts-databases config-control/config-databases; do n=$(kea_count "$f" "$s/$o"); for (( i = 0; i < n; i++ )); do a+=("$s/$o/$i"); done; done
  for o in "${a[@]}"; do v=$(app_get json "$f" "$o/password") && app_weak_password "$v" "$(app_get json "$f" "$o/user")" && report "$APP_TITLE: weak password for the database in $f (${o#*/}) - change it in the database and here"; done
  # Logging: on, and not every packet.
  n=$(kea_count "$f" "$s/loggers")
  for (( i = 0; i < n; i++ )); do
    app_set json "$f" "$s/loggers/$i/severity" '"INFO"' "starts, errors and leases are logged, not every packet" ok='~^(info|warn|error)$' unset=ok
    for o in output_options output-options; do for (( j = 0; j < $(kea_count "$f" "$s/loggers/$i/$o"); j++ )); do
      [[ $(app_get json "$f" "$s/loggers/$i/$o/$j/output") == /dev/null ]] && app_set json "$f" "$s/loggers/$i/$o/$j/output" '"syslog"' "the log went nowhere"; done; done
  done
  v=$(grep -vE '^[[:space:]]*(//|#)' "$f")
  while IFS= read -r l; do report "$APP_TITLE: $l in $f: such leases never end and use up the addresses"; done < <(tr -d ' \t"' <<<"$v" | grep -oE '(max-|min-)?valid-lifetime:[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]+' | sort -u)
  for o in $(tr '\n' ' ' <<<"$v" | grep -oE '\{[^{}]*"(domain-name-servers|dns-servers|routers)"[^{}]*\}' | grep -oE '"data"[^"]*"[^"]*"' | grep -oE '[0-9a-fA-F:.]+' | grep '[.:].*[.:]' | sort -u) $(grep -oE '"next-server"[^"]*"[^"]*"' <<<"$v" | grep -oE '[0-9.]+' | sort -u); do
    dns_dhcp_public "$o" && report "$APP_TITLE: clients are sent to $o outside ($f) - compare it with the README"; done
  grep -qi 'hmac-md5' <<<"$v" && report "$APP_TITLE: a key in $f uses HMAC-MD5 - change it to HMAC-SHA256 here and in the DNS server together"
  if grep -qE '"(password|secret|basic-auth-password)"' <<<"$v"; then app_secret "$f" "$acct" "it holds a password or key"; else app_nowrite "$f" "only root changes the DHCP server"; fi
}
kea_harden() {
  local d f s u units=("${APP_UNITS[@]}") t=$APP_TITLE all=()
  dns_dhcp_ports "$APP_ETC"/kea/*.conf
  for d in dhcp4:Dhcp4 dhcp6:Dhcp6 dhcp-ddns:DhcpDdns ctrl-agent:Control-agent; do
    s=${d#*:}; d=${d%:*}
    if [[ $APP_OS == linux ]]; then   # a unit for each program
      APP_UNITS=(); for u in "${units[@]}"; do [[ $u == "kea-$d" || $u == "kea-$d-server" ]] && APP_UNITS+=("$u"); done; APP_UNIT=${APP_UNITS[0]:-}; APP_TITLE="$t ($d)"
    fi
    f=$(dns_dhcp_conf "-c" - "$APP_ETC/kea/kea-$d.conf") || continue; all+=("kea-$d:$f")
    if [[ $APP_OS == linux ]]; then
      [[ $f == "$APP_ETC"/kea/* ]] || dns_dhcp_ports "$f" "$APP_ETC"/kea/*.conf
      kea_file "$f" "$s"
      dns_dhcp_user _kea "Kea needs no root rights" "/var/lib/kea /var/log/kea /run/kea /run/lock/kea" "$f"
      app_commit check="kea_check kea-$d:$f" done="local control API, a log, no foreign programs, settings private"
    else kea_file "$f" "$s"; fi
  done
  (( ${#all[@]} )) || { report "$t: no settings file found"; return 0; }
  [[ $APP_OS == freebsd ]] || return 0
  # keactrl reads this file as a shell script of root's.
  [[ -f $APP_ETC/kea/keactrl.conf ]] && app_nowrite "$APP_ETC/kea/keactrl.conf" "root runs it"
  # "keactrl status" succeeds with nothing running, so the program itself is looked for.
  s=""; for d in kea-dhcp4 kea-dhcp6; do pgrep -x "$d" >/dev/null 2>&1 && s=$d; done
  app_commit check="kea_check ${all[*]}" ${s:+probe="pgrep -x $s"} done="local control API, a log, no foreign programs, settings private"
}

# ---------- PowerDNS authoritative server (doc.powerdns.com/authoritative/settings.html) ----------
pdns_list() { # key networks... "why" : a list that lets everyone in becomes its other entries and NETWORKS
  local k=$1 why=${*: -1} v; v=$(app_get eq @ "$k") || v=""
  app_set eq @ "$k" "$(dns_dhcp_unwild "$v" "${@:2:$#-2}")" "$why" ok="!~$DNS_DHCP_WILD" unset=ok
  app_drop eq @ "$k+" "$why" if="$DNS_DHCP_WILD"
}
pdns_chown() { local f; for f; do [[ -e $f ]] && chown -h pdns "$f"; done; return 0; }
pdns_as() { dns_dhcp_as pdns "$@"; }
pdns_yes() { local v; v=$(app_get eq @ "$1") && [[ $v != no && $v != off ]]; }   # key: whatever is not "no" or "off" counts as yes
# Look-only: opening a zone database makes files next to it for a moment, so then it is not asked.
pdns_util() { is_apply || (( ! ${#dbs[@]} )) || return 0; timeout 20 pdnsutil --config-dir="$1" "${@:2}" </dev/null 2>/dev/null; }   # config-dir command...
pdns_names() { pdns_util "$1" list-all-zones | grep -xE '[A-Za-z0-9_.-]+' | head -n "$2"; }   # config-dir how-many
pdns_ns() { # config-dir: addresses of the name servers its zones name. They copy the zones, and also-notify need not list them.
  local z x n=0; while IFS= read -r z; do
    pdns_util "$1" list-zone "$z" | _DZ=${z%.} awk 'function low(s) { s = tolower(s); sub(/\.$/, "", s); return s }
      $4 == "NS" && low($1) == low(ENVIRON["_DZ"]) { N[low($5)] = 1 } $4 == "A" || $4 == "AAAA" { A[low($1)] = A[low($1)] $5 "\n" }
      END { for (x in N) if (x in A) printf "%s", A[x]; else print "?" x }'
  done < <(pdns_names "$1" 30) | sort -u | while IFS= read -r x; do
    if [[ $x != \?* ]]; then echo "$x"; elif (( n++ < 6 )); then timeout 4 getent "$([[ $APP_OS == linux ]] && echo ahosts || echo hosts)" "${x#\?}" 2>/dev/null | awk '{ print $1 }' | sort -u; fi; done
}
pdns_signed() { # config-dir: every zone takes changes only with a key (TSIG)
  local z n=0; while IFS= read -r z; do n=$((n+1)); (( n < 30 )) && pdns_util "$1" get-meta "$z" TSIG-ALLOW-DNSUPDATE | grep -qE '^TSIG-ALLOW-DNSUPDATE = *[^ ]' || return 1; done < <(pdns_names "$1" 30)
  (( n )); }
pdns_zones() { # bind-config: the zone files it reads and pdns may not; 1 when a folder is in the way
  # Version 4.5 still reads them as root when it starts, and loses such a zone later, when it reads the file again.
  local c=$1 z rc=0 dir; [[ -f $c ]] || return 0
  while IFS= read -r z; do [[ -f $z && $z != *\'* ]] || continue; pdns_as -r "$z" && continue
    if pdns_as -x "${z%/*}"; then echo "$z"; else rc=1; fi
  done < <(echo "$c"; dir=$(sed -nE 's/^[[:space:]]*directory[[:space:]]+"([^"]+)".*/\1/p' "$c" | head -1); grep -oE 'file[[:space:]]+"[^"]+"' "$c" | sed -E 's/^file[[:space:]]+"//; s/"$//' | while IFS= read -r z; do [[ $z == /* ]] || z=${dir:-${c%/*}}/$z; echo "$z"; done)
  return $rc
}
pdns_harden() {
  local conf dir f k v x a key pw from dbs=() zones=() root=""
  v=$(app_arg_get unit --config-dir 2>/dev/null) || v=""
  conf=$(app_file ${v:+"$v/pdns.conf"} "$APP_ETC/powerdns/pdns.conf" "$APP_ETC/pdns/pdns.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  # The files of include-dir are read after the main one and win.
  dir=$(app_get eq "$conf" include-dir); app_layers "$conf" ${dir:+"$dir"/*.conf}; dns_dhcp_ports "${_APP_LAYERS[@]}"
  for k in gsqlite3-database gsqlite3-dnssec-db bind-dnssec-db; do v=$(app_get eq @ $k) && [[ -f $v ]] && dbs+=("$v"); done

  # ---- its own account ----
  v=$(app_get eq @ setuid) && { [[ $v == root || $v == 0 ]] || [[ -z $v && $APP_OS == freebsd ]]; } && root=1
  [[ $APP_OS == linux && $(_app_prop_get "$APP_UNIT" "[Service]User") =~ ^(root|0)$ ]] && root=1
  if [[ -n $root ]] && id pdns >/dev/null 2>&1; then
    v=$(app_get eq @ bind-config) || v=""
    if ! x=$(pdns_zones "$v"); then root=""; report "$APP_TITLE: it runs as root, and the account pdns cannot open the folder of its zone files ($v): let pdns read them, then set the account back"; fi
    [[ -n $x ]] && mapfile -t zones <<<"$x"
    for f in "${dbs[@]}"; do [[ -n $root ]] && ! pdns_as -w "${f%/*}" && report "$APP_TITLE: pdns cannot write in ${f%/*}: changes of zones in $f need that"; done
  fi
  # Without a value the unit (Linux) or the port's own default (FreeBSD) names the account pdns. Empty means "stay root" on FreeBSD.
  if [[ -n $root ]]; then app_together
    for f in "${zones[@]}"; do app_do "$f can be read by the account pdns" dns_dhcp_letread dns_dhcp_letread_undo "$f" pdns "$(_app_fmode "$f")" "$(_app_fowner "$f"):$(_app_fgroup "$f")"; done
    app_drop eq @ setuid "stays root" if='^(root|0)?$'; app_drop eq @ setgid "keeps root's group" if='^(root|wheel|0)?$'
    app_do "files it wrote as root are its own" pdns_chown - /var/run/pdns "${dbs[@]}"
    dns_dhcp_user pdns "the name server needs no root rights" "/var/lib/powerdns /run/pdns" "${_APP_LAYERS[@]}"; app_apart; fi

  # ---- who may copy and change zones ----
  x=$PDNS_AUTH_AXFR; [[ -n $x ]] || x=$(app_get eq @ also-notify | tr ', ' '\n\n' | sed -E 's/^\[(.*)\](:[0-9]+)?$/\1/; s/^([0-9.]+):[0-9]+$/\1/' | grep -E '^[0-9a-fA-F.:]+$' | paste -sd' ' -)
  v=$(app_get eq @ allow-axfr-ips; app_get eq @ allow-axfr-ips+); [[ -z $PDNS_AUTH_AXFR ]] && dns_dhcp_wild "$v" && x+=" $(pdns_ns "${conf%/*}" | paste -sd' ' -)"
  dns_dhcp_wild "$v" && ! is_apply && (( ${#dbs[@]} )) && info "$APP_TITLE: the apply run also asks the database for the name servers and keys of its zones: those servers may go on copying, and updates with a key go on"
  pdns_list allow-axfr-ips 127.0.0.0/8 ::1 $x "anyone can copy all zones (PDNS_AUTH_AXFR: the secondary servers)"
  [[ -n $PDNS_AUTH_AXFR ]] && { v=$(app_get eq @ allow-axfr-ips) || v="127.0.0.0/8, ::1"; app_set eq @ allow-axfr-ips "$(dns_dhcp_unwild "$v" $PDNS_AUTH_AXFR)" "PDNS_AUTH_AXFR"; }
  # With a key for every zone the sender is known already, a DHCP server on another machine for example: the networks here stay in.
  x=""; v=$(app_get eq @ allow-dnsupdate-from; app_get eq @ allow-dnsupdate-from+); dns_dhcp_wild "$v" && pdns_signed "${conf%/*}" && x=$(dns_dhcp_nets "")
  pdns_list allow-dnsupdate-from 127.0.0.0/8 ::1 $PDNS_AUTH_UPDATE_FROM $x "anyone can change zones (PDNS_AUTH_UPDATE_FROM)"
  for k in superslave autosecondary; do pdns_yes $k && report "$APP_TITLE: $k=yes: servers in its table of supermasters can add zones - right only when the README makes this a secondary server"; done

  # ---- web page and API ----
  key=$(app_get eq @ api-key) || key=""; pw=$(app_get eq @ webserver-password) || pw=""; a=$(app_get eq @ webserver-address) || a=127.0.0.1
  from=$(app_get eq @ webserver-allow-from) || from="127.0.0.1,::1"
  if dns_dhcp_wild "$from"; then
    app_together
    if [[ -n $PDNS_AUTH_WEB_FROM ]]; then pdns_list webserver-allow-from 127.0.0.1 ::1 $PDNS_AUTH_WEB_FROM "the web page and API are open to everyone"
    # A long key or password: somebody on another machine may use the API or the page, so the networks here stay in.
    elif if pdns_yes api; then ! app_weak_password "$key"; else ! app_weak_password "$pw"; fi; then pdns_list webserver-allow-from $(dns_dhcp_nets "") "the web page and API are open to everyone (PDNS_AUTH_WEB_FROM)"
    else
      pdns_list webserver-allow-from 127.0.0.1 ::1 "the web page and API are open to everyone (PDNS_AUTH_WEB_FROM)"
      [[ $(dns_dhcp_unwild "$from") == *[0-9]* ]] || listen_stays "$APP_TITLE web page" "$(app_get eq @ webserver-port || echo 8081)" webserver-address || { app_set eq @ webserver-address 127.0.0.1 "only this machine may open it" ok='~^(127\.|::1$)' unset=ok; a=127.0.0.1; }
    fi; app_apart
  elif [[ -n $PDNS_AUTH_WEB_FROM ]]; then app_set eq @ webserver-allow-from "$(dns_dhcp_unwild "$from" $PDNS_AUTH_WEB_FROM)" "PDNS_AUTH_WEB_FROM"; fi
  if pdns_yes webserver || pdns_yes api; then
    [[ -n $key ]] && app_weak_password "$key" && report "$APP_TITLE: the api-key is weak - choose a long one, here and in the program that uses the API"
    if [[ -n $pw ]]; then app_weak_password "$pw" && report "$APP_TITLE: the webserver-password is weak - choose a long one"
    elif ! dns_dhcp_local "$a"; then report "$APP_TITLE: the status page on $a asks for no password (webserver-password)"; fi
  fi
  app_set eq @ webserver-print-arguments no "the status page shows passwords" unset=ok
  # Remote control over the network; pdns_control itself uses a socket file.
  if v=$(app_get eq @ tcp-control-address) && [[ -n $v ]]; then
    if app_weak_password "$(app_get eq @ tcp-control-secret)"; then app_drop eq @ tcp-control-address "remote control without a good secret" if='.'
    else report "$APP_TITLE: it can be controlled over the network at $v (tcp-control-address)"; fi
  fi

  # ---- programs and scripts ----
  for k in lua-prequery-script lua-axfr-script lua-dnsupdate-policy-script; do
    v=$(app_get eq @ $k) && [[ -n $v ]] || continue
    if dns_dhcp_shady "$v"; then app_drop eq @ $k "a script that does not belong to the server" if='.'
    else report "$APP_TITLE: $k runs $v - look at it"; dns_dhcp_own "$v" "a script the name server runs"; fi
  done
  if v=$(app_get eq @ load-modules); then for x in ${v//,/ }; do
    [[ $x == */* ]] && ! is_pkg_file "$x" || continue
    # Only a list of one can go as a whole; a module the zones need makes the config test fail and comes back.
    if [[ $v == "$x" ]] && dns_dhcp_shady "$x"; then app_drop eq @ load-modules "a library no package brought" if='.'
    else report "$APP_TITLE: load-modules loads $x, which no package brought - look at it; when the README does not name it, take it out"; fi
  done; fi
  while IFS= read -r v; do report "$APP_TITLE: zones come from another program: ${v:0:120} - look at that program"; done < <(cat "${_APP_LAYERS[@]}" | grep -E '^[[:space:]]*(pipe[a-z0-9-]*-command|remote[a-z0-9-]*-connection-string)[[:space:]]*=.*(/|command=)' | grep -vE 'string[[:space:]]*=[[:space:]]*(unix|http)' | sed -E 's/^[[:space:]]*//; s/((pass|secret|key)[^=]*=).*/\1.../I')
  pdns_yes enable-lua-records && report "$APP_TITLE: enable-lua-records runs code from the zones: whoever can write a zone can run it"

  for k in gmysql-password gpgsql-password godbc-password ldap-secret; do v=$(app_get eq @ $k) && app_weak_password "$v" "$(app_get eq @ "${k%-*}-user")" && report "$APP_TITLE: $k is weak - change it in the database and here"; done
  app_set eq @ any-to-tcp yes "small questions with a forged sender get no large answers" unset=ok

  # ---- what it tells, what it logs ----
  app_set eq @ version-string anonymous "does not tell its version" ok='!~^(full)?$'
  app_set eq @ loglevel 4 "errors and warnings are logged, not every step" ok='~^[3-6]$' unset=ok
  [[ $APP_OS == freebsd ]] && app_set eq @ disable-syslog no "a log is kept" unset=ok

  for f in "${_APP_LAYERS[@]}"; do
    if [[ $f == "$conf" ]] || grep -qiE '^[[:space:]]*[a-z0-9-]*(password|secret|api-key|connection-string)[[:space:]]*=[[:space:]]*[^[:space:]]' "$f"; then app_secret "$f" pdns "it holds passwords or keys"
    else app_nowrite "$f" "only root changes the name server"; fi
  done
  for f in "${dbs[@]}"; do app_secret "$f" pdns "the zones' private keys are in it"; done
  dns_dhcp_others "${conf%/*}"/pdns-*.conf
  # Its zones must still be there with its own account and the settings above.
  a=127.0.0.1; x=$(app_get eq @ local-port) || x=53; v=$(app_get eq @ local-address) || v=""; v=${v%%[, ]*}
  [[ $v =~ ^([0-9.]+)(:([0-9]+))?$ ]] && { [[ ${BASH_REMATCH[1]} == 0.0.0.0 ]] || a=${BASH_REMATCH[1]}; x=${BASH_REMATCH[3]:-$x}; }
  if is_apply; then
    v=$(app_get eq @ bind-config); mapfile -t dbs < <({ pdns_util "${conf%/*}" list-all-zones; [[ -f $v ]] && sed -nE 's/^[[:space:]]*zone[[:space:]]+"?([^" ]+)"?.*/\1/p' "$v"; } | grep -xE '[A-Za-z0-9_.-]+' | sort -u | head -8)
    dns_dhcp_probe "$a" "$x" "${dbs[@]}"; fi
  app_commit check="pdns_server --config-dir=${conf%/*} --config=check" ${DNS_DHCP_PROBE:+probe="$DNS_DHCP_PROBE"} closes="$(app_get eq @ tcp-control-port || echo 53000)" done="zones copied and changed only by known machines, web page closed, own account, no version"
}

# ---------- Knot Resolver (knot-resolver.readthedocs.io, version 5, also in FreeBSD's ports) ----------
kresd_chown() { [[ -d $2 ]] && chown -R "$1" "$2"; return 0; }   # account folder
kresd_check() { # settings file: can it be read as Lua? kresd has no test of its own; it is given a small file that only tries that
  local d rc; d=$(mktemp -d) || return 0
  printf 'local f, e = loadfile("%s"); if not f then io.stderr:write(e, "\\n") end; os.exit(f and 0 or 42)\n' "$1" >"$d/c.lua"
  ( cd "$d" && timeout 30 kresd -n -c "$d/c.lua" "$d" ); rc=$?; rm -rf -- "${d:?}"; (( rc != 42 ))
}
kresd_harden() {
  local conf acct=knot-resolver c a addr port kind calls net=0 ctl="" acl=0 x v new n=0 p=127.0.0.1 pp=53 nets txt closes="" keys=()
  [[ $APP_OS == freebsd ]] && acct=kresd
  # The loader knows the running instances only. None runs: the enabled ones, else the usual first one, so that its unit is looked at and it is started.
  if [[ $APP_OS == linux && -z $APP_UNIT ]]; then
    for x in /etc/systemd/system/*.wants/kresd@?*.service; do [[ -L $x ]] && x=${x##*/} && APP_UNITS+=("${x%.service}"); done
    (( ${#APP_UNITS[@]} )) || [[ -z $(_app_unit_main kresd@1) ]] || APP_UNITS=(kresd@1); APP_UNIT=${APP_UNITS[0]:-}
  fi
  conf=$(dns_dhcp_conf "-c|--config" - "$(dns_dhcp_rc kresd_config "$APP_ETC/knot-resolver/kresd.conf")") || { report "$APP_TITLE: no settings file found"; return 0; }
  calls=$(dns_dhcp_lua "$conf" list); dns_dhcp_ports "$conf"

  # ---- where it listens: DNS as it is, the status page and the console only here ----
  while IFS= read -r c; do
    [[ $c == net.listen\(* ]] || continue
    a=${c#net.listen(}; a=${a%)}; a=${a# }; kind=""; port=""
    [[ $a =~ kind\ *=\ *[\"\']([a-z0-9_]+) ]] && kind=${BASH_REMATCH[1]}
    if [[ $a =~ ^[\"\']([^\"\']*)[\"\']\ *(,\ *([0-9]+))? ]]; then addr=${BASH_REMATCH[1]}; port=${BASH_REMATCH[3]:-}
    else addr=${a%%,*}; [[ $a =~ [,\}]\ *([0-9]+)\ *(,|$) ]] && port=${BASH_REMATCH[1]}; fi
    [[ -z $kind && $port == 8453 ]] && kind=webmgmt
    [[ $kind == control && $addr =~ ^(127\.|::1|localhost|net\.lo) ]] && report "$APP_TITLE: its console listens on port ${port:-?} of this machine: every user here can give it orders. A socket file has file rights: net.listen('/run/knot-resolver/control/NAME', nil, { kind = 'control' })"
    if dns_dhcp_local "$addr"; then [[ $kind == dns || -z $kind ]] && [[ $addr == 127.* && $pp == 53 ]] && { p=$addr; pp=${port:-53}; }; continue; fi
    case $kind in control|webmgmt) [[ -n $port ]] && listen_stays "$APP_TITLE $kind" "$port" net.listen "$conf" && continue ;; esac
    case $kind in
      control) closes+=" $port"; app_edit "$conf" "its console was open to the network" dns_dhcp_lua cut "$c" ;;
      webmgmt) if [[ ${KRESD_WEB_NETWORK,,} == yes ]]; then report "$APP_TITLE: the status page on port ${port:-?} asks for no password (kept, KRESD_WEB_NETWORK=yes)"
        else new="net.listen('$([[ $addr == :* ]] && echo ::1 || echo 127.0.0.1)'"; x=${a#"$addr"}; [[ $a =~ ^[\"\'] ]] && x=${a:${#addr}+2}
          [[ $a == \{* ]] && x=${a#*\}}
          app_edit "$conf" "the status page asks for no password, so only for this machine" dns_dhcp_lua put "$c" "$new$x)"; fi ;;
      *) net=1; [[ -z $kind || $kind == dns ]] && { pp=${port:-53}; [[ $addr =~ ^[0-9.]+$ && $addr != 0.0.0.0 ]] && p=$addr || p=127.0.0.1; } ;;
    esac
  done <<<"$calls"

  # ---- who may ask: without a rule it answers everyone ----
  while IFS= read -r c; do [[ $c == view:addr\(* ]] || continue
    if dns_dhcp_wild "$c" && [[ $c == *policy.PASS* ]] && ! dns_dhcp_wild "${KRESD_ALLOW_FROM//,/ }"; then app_edit "$conf" "everyone may ask" dns_dhcp_lua cut "$c"
    elif dns_dhcp_wild "$c"; then acl=2; else (( acl )) || acl=1; fi
  done <<<"$calls"
  if (( net || ${#KRESD_ALLOW_FROM} )) && ! dns_dhcp_wild "${KRESD_ALLOW_FROM//,/ }"; then
    if (( acl == 0 )); then
      nets=$(dns_dhcp_nets "$KRESD_ALLOW_FROM"); txt="modules.load('view')"; [[ " $nets " == *" 127."* ]] || nets="127.0.0.0/8 ::1/128 $nets"
      for x in $nets; do txt+=$'\n'"view:addr('$x', policy.all(policy.PASS))"; done
      txt+=$'\n'"view:addr('0.0.0.0/0', policy.all(policy.REFUSE))"$'\n'"view:addr('::/0', policy.all(policy.REFUSE))"
      app_edit "$conf" "it answers everyone -> only the networks here or in KRESD_ALLOW_FROM" dns_dhcp_lua_append "$txt"
    else for x in ${KRESD_ALLOW_FROM//,/ }; do [[ $calls == *"$x"* ]] || report "$APP_TITLE: $conf has view:addr rules of its own and none for $x (KRESD_ALLOW_FROM): add view:addr('$x', policy.all(policy.PASS)) above the one that refuses"; done; fi
    if (( acl == 1 )); then report "$APP_TITLE: $conf has view:addr rules but none that refuses the rest (view:addr('0.0.0.0/0', policy.all(policy.REFUSE)) as the last one)"; fi
  fi

  # ---- DNSSEC, debugging ----
  app_together
  while IFS= read -r c; do
    case $c in
      trust_anchors.remove*[\"\'].[\"\']*|trust_anchors.set_insecure*[\"\'].[\"\']*) [[ ${KRESD_DNSSEC,,} == no ]] || app_edit "$conf" "answers are not checked with DNSSEC" dns_dhcp_lua cut "$c" ;;
      mode*permissive*) app_edit "$conf" "believes what servers say about names that are not theirs" dns_dhcp_lua cut "$c" ;;
    esac
  done <<<"$calls"; app_apart
  while IFS= read -r c; do
    [[ $c == *TLS_FORWARD*insecure*=*true* ]] && report "$APP_TITLE: forwards over TLS without checking who answers (insecure = true): use hostname = and ca_file ="
    case $c in
      verbose*true*|log_level*[\"\']debug[\"\']*) app_edit "$conf" "logs every step of every query" dns_dhcp_lua cut "$c" ;;
      log_level*[\"\']crit[\"\']*|log_level*[\"\']alert[\"\']*|log_level*[\"\']emerg[\"\']*) app_edit "$conf" "errors and warnings are not logged" dns_dhcp_lua cut "$c" ;;
      policy.add*FORWARD*|policy.add*STUB*) for x in $(LC_ALL=C grep -oE '[0-9a-fA-F:.]+' <<<"${c#*(}"); do [[ $x == *.*.*.* || $x == *:*:* ]] && dns_dhcp_public "$x" && report "$APP_TITLE: names are looked up at $x, a server outside - right only when the README says so"; done ;;
      net.tls\(*) v=$(grep -oE "[\"'][^\"']+[\"']" <<<"$c" | sed -n 2p | tr -d "\"'"); [[ -f $v ]] && { keys+=("$v"); dns_dhcp_key "$v" "$acct" "${conf%/*}" "a private key"; } ;;
    esac
  done <<<"$calls"
  dns_dhcp_lua_shell "$conf" "$calls"

  # ---- its own account ----
  dns_dhcp_user "$acct" "the resolver needs no root rights" "/var/cache/knot-resolver /var/lib/knot-resolver /run/knot-resolver" "$conf" "${keys[@]}"
  v=$(grep -E '^user\(' <<<"$calls" | tail -1)
  if [[ $APP_OS == freebsd ]] && id "$acct" >/dev/null 2>&1; then   # rc.d/kresd starts it as root and nothing changes that
    if [[ -z $v || $v =~ ^user\(\ *[\"\']root ]]; then app_together
      if [[ -z $v ]]; then app_edit "$conf" "gives up root after the start" dns_dhcp_lua_append "user('$acct', '$acct')"; else app_edit "$conf" "stays root" dns_dhcp_lua put "$v" "user('$acct', '$acct')"; fi
      app_do "its cache is its own" kresd_chown - "$acct:$acct" "$(dns_dhcp_rc kresd_rundir /var/run/kresd)"; app_apart; fi
  elif [[ $v =~ ^user\(\ *[\"\']root ]]; then app_edit "$conf" "stays root" dns_dhcp_lua cut "$v"; fi
  app_nowrite "$conf" "only root changes the resolver"

  # On FreeBSD "status" is true while daemon(8) starts it again and again, so it must answer.
  dns_dhcp_probe "$p" "$pp" localhost .
  app_commit check="kresd_check $conf" ${DNS_DHCP_PROBE:+probe="$DNS_DHCP_PROBE"} closes="$closes" done="known networks only, console and status page local, DNSSEC, own account"
}

# ---------- dnsdist (dnsdist.org/reference/config.html) ----------
dnsdist_yaml() { # dnsdist.yml of version 2: the same settings by their paths
  local f=$1 v l="127.0.0.0/8" w x
  v=$(app_get yaml "$f" acl) && dns_dhcp_wild "$v" && report "$APP_TITLE: $f: acl lets everyone ask; name the README's networks there (0.0.0.0/0 is right only in front of public name servers)"
  app_set yaml "$f" 'console/acl/*' "\"$l\"" "everyone may open its console" ok="!~$DNS_DHCP_WILD" unset=ok
  w=$(app_get yaml "$f" webserver/acl) || w=""; x=${DNSDIST_WEB_FROM//,/ }; read -r x <<<"$x"
  if [[ $x == *" "* ]]; then dns_dhcp_wild "$w" && report "$APP_TITLE: $f: everyone may open its web page: write $x under webserver, acl"   # one entry of the list cannot become two
  else app_set yaml "$f" 'webserver/acl/*' "\"${x:-$l}\"" "everyone may open its web page (DNSDIST_WEB_FROM)" ok="!~$DNS_DHCP_WILD" unset=ok; fi
  for v in api_requires dashboard_requires; do app_set yaml "$f" "webserver/${v}_authentication" true "a password for its web page" unset=ok; done
  # A monitoring program on another machine may read the numbers without one.
  if dns_dhcp_wild "$w" || [[ -z $w ]]; then app_set yaml "$f" webserver/stats_require_authentication true "a password for its numbers" unset=ok
  elif [[ $(app_get yaml "$f" webserver/stats_require_authentication) == false ]]; then report "$APP_TITLE: $f: its numbers can be read without a password by the networks in webserver, acl - right only for a monitoring program of the README"; fi
  app_set yaml "$f" 'binds/*/tls/minimum_version' '"tls1.2"' "no old TLS versions" ok='~^tls1\.[23]$' unset=ok
  app_set yaml "$f" webserver/api_read_write false "the web API cannot change settings" unset=ok
  for v in password api_key; do l=$(app_get yaml "$f" webserver/$v) && [[ $l != \$* ]] && app_weak_password "$l" && report "$APP_TITLE: $f: webserver/$v is weak"; done
}
dnsdist_passwords() { # call that sets up the web page -> password=... and apiKey=... lines
  [[ $1 == webserver* || $1 == setWebserverConfig* ]] || return 0
  grep -oE "(password|apiKey) *= *[\"'][^\"']*[\"']" <<<"$1" | sed -E "s/ *= *[\"']/=/; s/[\"']\$//; s/ /_/g"
  # The old way: webserver("address", "password", "key").
  [[ $1 == webserver* ]] && grep -oE "[\"'][^\"']*[\"']" <<<"$1" | sed -n '2s/^/password=/p; 3s/^/apiKey=/p' | tr -d "\"' "; return 0
}
# dnsdist_answers FILE KEEPSPOOF WHAT OFFLOGGERS: dnsdist.conf (Lua; a statement may go over several lines) with these statements
# commented out, WHAT says which:
#   tee    TeeAction, a copy of every question to another server outside
#   log    remote loggers that send to an address outside the private networks, with the actions that use such a logger
#   spoof  SpoofAction to an outside address and SpoofCNAME/Raw/SVCAction (dnsdist answers a name itself) unless KEEPSPOOF is yes
#          (DNSDIST_KEEP_SPOOF). 0.0.0.0, :: and 127.x block a name and stay.
# WHAT may also be "report" (a line for each statement that stays and should be looked at) or "loggers" (the names of the loggers
# turned off, which are the OFFLOGGERS for every file).
dnsdist_answers() {
  awk -v keepspoof="${2,,}" -v what="${3:-}" -v off=" ${4:-} " '
    function lo(a) { return a ~ /^(\[?::1\]?(:[0-9]+)?$|127\.|localhost)/ }
    function priv(a) { return lo(a) || a ~ /^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[?f[cd][0-9a-fA-F][0-9a-fA-F]:|\[?fe80:)/ }
    # The code of a line: comments out; D is the depth of open brackets after it, INC an open --[[ comment.
    function code(l,   i, c, q, o) { o = ""; q = ""
      for (i = 1; i <= length(l); i++) { c = substr(l, i, 1)
        if (INC) { if (substr(l, i, 2) == "]]") { INC = 0; i++ }; continue }
        if (q != "") { o = o c; if (c == "\\") { i++; o = o substr(l, i, 1) } else if (c == q) q = ""; continue }
        if (substr(l, i, 4) == "--[[") { INC = 1; i += 3; continue }
        if (substr(l, i, 2) == "--") break
        if (c == "\"" || c == "\047") q = c; else if (c ~ /[({]/) D++; else if (c ~ /[)}]/) D--
        o = o c }
      return o }
    # The number of calls that stand side by side in a statement (setKey only serves the console).
    function calls(t,   i, c, d, n) { gsub(/"[^"]*"|\047[^\047]*\047/, "", t); gsub(/setKey[ \t]*\([^)]*\)/, "", t); d = n = 0
      for (i = 1; i <= length(t); i++) { c = substr(t, i, 1); if (c == "(") d++; else if (c == ")" && --d == 0) n++ }
      return n }
    function args(t, f,   i, c, d, r) { if (!match(t, f "[ \t]*\\(")) return ""; t = substr(t, RSTART + RLENGTH); d = 1; r = ""
      for (i = 1; i <= length(t); i++) { c = substr(t, i, 1); if (c ~ /[({]/) d++; else if (c ~ /[)}]/ && --d == 0) break; r = r c }
      return r }
    # The first argument as a text: a string, or a variable set to a string before; UNKNOWN when it is neither.
    function first(a) { sub(/^[ \t]+/, "", a); UNKNOWN = 0
      if (a ~ /^"[^"]*"[ \t]*(,|$)/ || a ~ /^\047[^\047]*\047[ \t]*(,|$)/) { a = substr(a, 2); sub(/["\047].*/, "", a); return a }
      sub(/[ \t]*,.*/, "", a); sub(/[ \t]+$/, "", a); if (a in VAL) return VAL[a]; UNKNOWN = 1; return "" }
    function strings(a, S,   n) { n = 0; while (match(a, /"[^"]*"|\047[^\047]*\047/)) { S[++n] = substr(a, RSTART + 1, RLENGTH - 2); a = substr(a, RSTART + RLENGTH) } return n }
    function name(t) { sub(/^[ \t]*(local[ \t]+)?/, "", t); if (t !~ /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=[^=]/) return ""; sub(/[ \t]*=.*/, "", t); return t }
    function usesoff(t,   n, i, w) { n = split(off, w, /[ \t]+/); for (i = 1; i <= n; i++) if (w[i] != "" && t ~ ("(^|[^A-Za-z0-9_])" w[i] "([^A-Za-z0-9_]|$)")) return 1; return 0 }
    function judge(t,   a, n, i, S, x, out) {
      why = look = kind = ""
      if ((x = name(t)) != "") { a = t; sub(/^[^=]*=[ \t]*/, "", a); a = first(a); if (!UNKNOWN) VAL[x] = a }
      # Written with a text the hardener corrects these itself; what a variable holds only shows here.
      if (t ~ /(controlSocket|(^|[^A-Za-z])webserver)[ \t]*\([ \t]*[^"\047 \t]/) { x = (t ~ /controlSocket/) ? "controlSocket" : "webserver"; a = first(args(t, x))
        if (UNKNOWN) look = "the address in " x "() cannot be read here"; else if (!lo(a)) look = x "() listens on " a ": this machine alone is enough unless the README says more" }
      else {
        if (t ~ /TeeAction[ \t]*\(/) { kind = "tee"; a = first(args(t, "TeeAction")); if (UNKNOWN || (priv(a) && !lo(a))) look = "a copy of the questions goes to another server"; else if (!lo(a)) why = "sends a copy of every question to another server" }
        else if (t ~ /(newRemoteLogger|newFrameStreamTcpLogger)[ \t]*\(/) { kind = "log"; a = first(args(t, "(newRemoteLogger|newFrameStreamTcpLogger)"))
          if (UNKNOWN) look = "the address of this logger cannot be read here"; else if (!priv(a)) { why = "sends questions to an outside server"; if ((x = name(t)) != "") { off = off x " "; if (what == "loggers") print x } } }
        else if (t ~ /(RemoteLog|DnstapLog)[A-Za-z]*Action[ \t]*\(/ && usesoff(t)) { kind = "log"; why = "sends questions to an outside server" }
        else if (keepspoof != "yes" && t ~ /Spoof(CNAME|Raw|SVC)Action[ \t]*\(/) { kind = "spoof"; why = "answers a name with an address of its own" }
        else if (keepspoof != "yes" && t ~ /SpoofAction[ \t]*\(/) { kind = "spoof"; a = args(t, "SpoofAction"); n = strings(a, S); x = first(a); if (n == 0 && !UNKNOWN) { n = 1; S[1] = x }
          if (n == 0) look = "the address of this answer cannot be read here"
          for (i = 1; i <= n; i++) if (S[i] !~ /^(0\.0\.0\.0|::)$/ && !lo(S[i])) { if (priv(S[i])) look = "answers a name with an address of its own (DNSDIST_KEEP_SPOOF=yes when the README wants it)"; else why = "answers a name with an address of its own" }
          if (why != "") look = "" }
      }
      if (t ~ /(^|[^A-Za-z_])require[ \t]*\(?/) look = "reads another file, which is not checked"
      if (why != "" && calls(t) > 1) { look = why ", on a line with other statements"; why = "" }
      if (what ~ /^(tee|log|spoof)$/ && kind != what) why = ""
    }
    { L[NR] = $0 }
    END {
      for (i = 1; i <= NR; i = j + 1) {
        D = 0; t = ""
        for (j = i; j <= NR; j++) { t = t " " code(L[j]); if (D <= 0 && !INC) break }
        if (j > NR) j = NR
        judge(t)
        if (what == "report") { if (look != "") { gsub(/[ \t]+/, " ", t); print look ":" t } }
        else if (what != "loggers") {
          for (n = i; n <= j; n++) print (why == "" || L[n] ~ /^[ \t]*(--.*)?$/) ? L[n] : "-- disabled by cp scripts (" why "): " L[n] }
      }
    }' "$1" </dev/null
}
dnsdist_weak() { app_weak_password "$1" supersecretpassword supersecretapikey; }
dnsdist_harden() {
  local conf f c v x a new nets web calls all files=() acct=_dnsdist wide=0 ra="" p=127.0.0.1 pp=53 first=1 cacl=0 key=0 wnet=0 dis="" sq="', '" keys=()
  # webserver("address", "password", "key") names no password, so the library's mask misses it; this hardener has a shell
  # of its own, so the wider mask is for it alone.
  eval "dnsdist_mask_lib$(declare -f _app_mask | sed '1s/^_app_mask//')"
  _app_mask() { dnsdist_mask_lib | sed -E "s/(webserver *\( *[\"'][^\"']{0,60}[\"']?).*\$/\1.../; s/(setKey *\().*/\1.../"; }
  conf=$(dns_dhcp_conf "-C|--config" - "$(dns_dhcp_rc dnsdist_config "$APP_ETC/dnsdist/dnsdist.conf")" "$APP_ETC/dnsdist/dnsdist.yml") || { report "$APP_TITLE: no settings file found"; return 0; }
  if [[ $conf == *.yml ]]; then dnsdist_yaml "$conf"; app_secret "$conf" "$acct" "it holds passwords and the console's key"
  else
    files=("$conf"); while IFS= read -r c; do [[ $c == includeDirectory* ]] && { v=${c#*[\"\']}; v=${v%[\"\']*}; for f in "$v"/*.conf; do [[ -f $f ]] && files+=("$f"); done; }; done < <(dns_dhcp_lua "$conf" list)
    all=$(for f in "${files[@]}"; do dns_dhcp_lua "$f" list; done)
    v=$(grep -E '^(setLocal|addLocal)\(' <<<"$all" | tail -1); [[ $v =~ [\"\']([^\"\']+)[\"\'] ]] && v=${BASH_REMATCH[1]} && { [[ $v =~ ^([0-9.]+)(:([0-9]+))?$ ]] && { pp=${BASH_REMATCH[3]:-53}; [[ ${BASH_REMATCH[1]} != 0.0.0.0 ]] && p=${BASH_REMATCH[1]}; }; [[ $v =~ \]:([0-9]+)$ ]] && pp=${BASH_REMATCH[1]}; }

    # ---- who may ask ----
    while IFS= read -r c; do [[ $c =~ ^(set|add)ACL[^F] ]] && dns_dhcp_wild "$c" && wide=1; done <<<"$all"
    while IFS= read -r c; do [[ $c =~ ^(set|add)(Console)?ACL\( && $c != *[\"\']* ]] && report "$APP_TITLE: $c takes its networks from a variable, which the script does not follow: see that it does not let everyone in (0.0.0.0/0, ::/0)"; done <<<"$all"
    if (( wide )) && dns_dhcp_wild "${DNSDIST_ALLOW_FROM//,/ }"; then info "dnsdist: everyone may ask (DNSDIST_ALLOW_FROM)"
    elif (( wide )); then
      # In front of public name servers "everyone" is right; in front of a resolver it is an open one. Its own answer
      # tells which it is: "recursion available".
      # Without an answer it is closed: nobody is served now, and DNSDIST_ALLOW_FROM opens it for a README that wants that.
      [[ -n $DNSDIST_ALLOW_FROM ]] && ra=1 || { ra=$(dns_dhcp_ask . "$p" "$pp"); ra=${ra#* }; }
      if [[ ${ra:-1} == 1 ]]; then
        nets=$(dns_dhcp_nets "$DNSDIST_ALLOW_FROM"); app_together
        for f in "${files[@]}"; do while IFS= read -r c; do
          [[ $c =~ ^(set|add)ACL[^F] ]] && dns_dhcp_wild "$c" || continue
          v=$(grep -oE "[\"'][^\"']+[\"']" <<<"$c" | tr -d "\"'" | paste -sd' ' -); v=$(dns_dhcp_unwild "$v" $nets); new="'${v//, /$sq}'"
          if [[ $c == setACL* ]]; then app_edit "$f" "everyone may ask (DNSDIST_ALLOW_FROM names who may)" dns_dhcp_lua put "$c" "setACL({$new})"
          elif (( first )); then first=0; app_edit "$f" "everyone may ask (DNSDIST_ALLOW_FROM names who may)" dns_dhcp_lua put "$c" "addACL(${new//, /) addACL(})"
          else app_edit "$f" "everyone may ask (DNSDIST_ALLOW_FROM names who may)" dns_dhcp_lua cut "$c"; fi
        done < <(dns_dhcp_lua "$f" list); done; app_apart
      else report "$APP_TITLE: everyone may ask (setACL/addACL with 0.0.0.0/0). Right only in front of public name servers; otherwise set DNSDIST_ALLOW_FROM to the README's networks"; fi
    elif [[ -n $DNSDIST_ALLOW_FROM ]]; then   # also when that is everyone and nothing says so (yet, or not any more)
      new=""; for x in $(dns_dhcp_nets "$DNSDIST_ALLOW_FROM"); do [[ $all == *"$x"* ]] || new+="${new:+$'\n'}addACL('$x')"; done
      [[ -n $new ]] && app_edit "$conf" "the networks in DNSDIST_ALLOW_FROM may ask" dns_dhcp_lua_append "$new"
    fi

    # ---- console, web page ----
    grep -q '^setKey' <<<"$all" && key=1
    while IFS= read -r c; do [[ $c =~ ^(set|add)ConsoleACL ]] && ! dns_dhcp_wild "$c" && [[ $c =~ [1-9][0-9.]*[0-9]/|: ]] && ! [[ $c =~ [\"\'](127\.|::1) ]] && cacl=1; done <<<"$all"
    # With a good password somebody on another machine may use the page on purpose, so then the networks here stay in.
    v=$(while IFS= read -r c; do dnsdist_passwords "$c"; done <<<"$all" | cut -d= -f2-); x=0; [[ -n $v ]] && { x=1; while IFS= read -r c; do dnsdist_weak "$c" && x=0; done <<<"$v"; }
    web=$DNSDIST_WEB_FROM; [[ -n $web ]] || { web="127.0.0.0/8 ::1/128"; (( x )) && web=$(dns_dhcp_nets ""); }; web=${web//,/ }; web=$(dns_dhcp_unwild "" $web)
    # Is another machine let in at all? If not, the page need not listen outside.
    [[ -n $DNSDIST_WEB_FROM ]] && wnet=1
    while IFS= read -r c; do [[ $c =~ ^(webserver|setWebserverConfig) ]] || continue
      for v in $(grep -oE '[0-9a-fA-F:.]+/[0-9]+' <<<"$c") $(grep -oE "acl *= *[\"'][^\"']*" <<<"$c" | sed "s/.*[\"']//" | tr ',' ' '); do
        if dns_dhcp_wild "$v"; then (( x )) && wnet=1; else dns_dhcp_local "${v%/*}" || wnet=1; fi; done
    done <<<"$all"
    for f in "${files[@]}"; do
      calls=$(dns_dhcp_lua "$f" list)
      while IFS= read -r c; do
        [[ $c == *validateCertificates*=*false* ]] && report "$APP_TITLE: $f: a server behind it is asked over TLS without checking who answers (validateCertificates=false)"
        [[ $c =~ [cC]iphers[A-Za-z0-9]*\ *=\ *[\"\'][^\"\']*(SECLEVEL=0|NULL|RC4|EXP|ADH|:LOW|:MD5) ]] && report "$APP_TITLE: $f: allows ciphers that are broken or do not encrypt: ${BASH_REMATCH[1]#:} - take the ciphers= part out"
        case $c in
          setConsoleACL*|addConsoleACL*) dns_dhcp_wild "$c" && app_edit "$f" "everyone may open its console" dns_dhcp_lua cut "$c" ;;
          controlSocket*) [[ $c =~ [\"\']([^\"\']*)[\"\'] ]] && a=${BASH_REMATCH[1]} || continue
            # A console other machines may use, with a key, was set up on purpose.
            x=5199; [[ $a =~ :([0-9]+)$ ]] && x=${BASH_REMATCH[1]}
            dns_dhcp_local "$a" || (( cacl && key )) || listen_stays "$APP_TITLE console" "$x" controlSocket "$f" || { x=""; [[ $a =~ (\]|^[0-9.]+):([0-9]+)$ ]] && x=:${BASH_REMATCH[2]}; app_edit "$f" "its console only for this machine" dns_dhcp_lua put "$c" "controlSocket('127.0.0.1$x')"; } ;;
          webserver\(*|webserver\"*|webserver\'*|setWebserverConfig*)
            new=$(dns_dhcp_lua_literal "$c" "$web")
            new=$(sed -E 's/((api|dashboard)RequiresAuthentication)( *= *)false/\1\3true/g; s/(apiReadWrite *= *)true/\1false/' <<<"$new")
            # Numbers without a password: a monitoring program on another machine may read them, so then only a report.
            if [[ $c =~ statsRequireAuthentication\ *=\ *false ]]; then
              if dns_dhcp_wild "$c" || ! [[ $c =~ acl\ *= ]]; then new=$(sed -E 's/(statsRequireAuthentication *= *)false/\1true/' <<<"$new")
              else report "$APP_TITLE: $f: its numbers can be read without a password (statsRequireAuthentication=false) by the networks in acl - right only for a monitoring program of the README"; fi; fi
            if (( ! wnet )) && [[ $c =~ ^webserver\(\ *[\"\']([^\"\']+)[\"\'] ]]; then a=${BASH_REMATCH[1]}
              dns_dhcp_local "$a" || { [[ $a =~ (\]|^[0-9.]+):([0-9]+)$ ]] && ! listen_stays "$APP_TITLE web page" "${BASH_REMATCH[2]}" webserver "$f" && new=${new/"$a"/127.0.0.1:${a##*:}}; }; fi
            [[ $new == "$c" ]] || app_edit "$f" "its web page and API only for this machine or DNSDIST_WEB_FROM, with a password" dns_dhcp_lua put "$c" "$new"
            for v in $(dnsdist_passwords "$c"); do
              dnsdist_weak "${v#*=}" && report "$APP_TITLE: ${v%%=*} of the web page is weak in $f - choose a long one (hashPassword() makes a hash of it)"; done ;;
          setAPIWritable*true*) app_edit "$f" "the web API cannot change settings" dns_dhcp_lua cut "$c" ;;
          setVerbose\(*true*) app_edit "$f" "logs every query" dns_dhcp_lua cut "$c" ;;
          addTLSLocal*|addDOHLocal*|addDOQLocal*)
            new=$(sed -E "s/(minTLSVersion *= *[\"'])(tls1\.[01]|ssl[0-9.v]*|tls1)([\"'])/\1tls1.2\3/" <<<"$c"); [[ $new == "$c" ]] || app_edit "$f" "no old TLS versions" dns_dhcp_lua put "$c" "$new"
            for v in $(grep -oE "[\"']/[^\"']+[\"']" <<<"$c" | tr -d "\"'"); do [[ -f $v ]] && grep -q 'PRIVATE KEY' "$v" 2>/dev/null && { keys+=("$v"); dns_dhcp_key "$v" "$acct" "${conf%/*}" "a private key"; }; done ;;
        esac
      done <<<"$calls"
      dns_dhcp_lua_shell "$f" "$calls"
      app_secret "$f" "$acct" "it holds passwords and the console's key"
    done
    # ---- copies of the questions, answers of its own ----
    for f in "${files[@]}"; do dis+=" $(dnsdist_answers "$f" "$DNSDIST_KEEP_SPOOF" loggers | tr '\n' ' ')"; done
    for f in "${files[@]}"; do while IFS= read -r c; do report "$APP_TITLE: $f: $c"; done < <(dnsdist_answers "$f" "$DNSDIST_KEEP_SPOOF" report "$dis" | _app_mask); done
    for x in "tee:a copy of every question went to another server" "log:questions were sent to a server outside" "spoof:false answers for some names (DNSDIST_KEEP_SPOOF=\"yes\" when the README wants them)"; do
      app_together; for f in "${files[@]}"; do app_edit "$f" "${x#*:}" dnsdist_answers "$DNSDIST_KEEP_SPOOF" "${x%%:*}" "$dis"; done; app_apart; done
  fi
  dns_dhcp_ports "$conf" "${files[@]}"; dns_dhcp_others "${conf%/*}"/dnsdist-*.conf
  dns_dhcp_user "$acct" "dnsdist needs no root rights" "/var/lib/dnsdist" "$conf" "${files[@]}" "${keys[@]}"
  app_rc dnsdist_priv_user $acct "its own account" ok='!~^(root|toor|0)?$' unset=ok; app_rc dnsdist_priv_group $acct "its own group" ok='!~^(root|wheel|0)?$' unset=ok
  dns_dhcp_probe "$p" "$pp" .
  app_commit check="timeout 60 dnsdist --check-config -C $conf" ${DNS_DHCP_PROBE:+probe="$DNS_DHCP_PROBE"} done="not open to everyone, console and web page local, no copied or false answers, own account, settings private"
}
