#!/usr/bin/env bash
# lib/apps/web-proxy.sh - web servers, load balancers and proxies: HAProxy, Caddy, Privoxy, Dante (danted, sockd), sslh, H2O.
# Changed: root as the account, admin interfaces open to the network, a statistics page without a login, old TLS and weak
# ciphers, debug output, logging switched off, settings with passwords and private keys readable by everyone.
# Who may use a proxy depends on the README: an open proxy is reported, and closed when PRIVOXY_CLIENTS, DANTED_CLIENTS or
# DANTED_METHOD carry the README's values. HAPROXY_FIX, CADDY_FIX, PRIVOXY_FIX, DANTED_FIX, SSLH_FIX, H2O_FIX="no" only report.

app_opt HAPROXY_STATS_LOGIN yes      # "no": the statistics page stays open to everyone
app_opt HAPROXY_STATS_PASSWORD ""    # password for the statistics page (user admin) when it has none; empty: a new one
app_opt HAPROXY_REMOTE_SOCKET no     # "yes": the admin socket on a TCP port stays open to other computers
app_opt HAPROXY_EXTRA_CONF ""        # settings files outside its own folder the README lets it start with (full paths, blanks between)
app_opt HAPROXY_STATS_PAGE ""        # "no": the README wants no statistics page; its stats lines are taken out
app_opt HAPROXY_NETWORKS ""          # the README's networks (e.g. "10.0.0.0/8"): backend servers outside them, and an allow rule ahead of a deny, go
app_opt CADDY_REMOTE_ADMIN no        # "yes": the admin API stays open to other computers
app_opt CADDY_LISTING yes            # "no": file_server shows no folder listings
app_opt_list PRIVOXY_CLIENTS         # networks that may use Privoxy
app_opt_list UFW_ALLOW; app_opt_list FW_ALLOW   # the firewall's open ports; each system has only one of the two
app_opt_list DANTED_CLIENTS          # networks that may use the SOCKS server
app_opt DANTED_METHOD ""             # login the SOCKS server asks for: username, pam.username, bsdauth or gssapi
app_opt DANTED_LOCAL no              # "yes": clients may reach services that only listen on this computer
app_opt H2O_STATUS no                # "yes": the status page stays
app_opt H2O_LISTING yes              # "no": no folder listings

app_register haproxy "HAProxy" have="haproxy" unit="haproxy" rc="haproxy"
app_register caddy "Caddy" have="caddy" unit="caddy caddy-api" rc="caddy"
app_register privoxy "Privoxy" have="privoxy" unit="privoxy" rc="privoxy"
app_register danted "Dante SOCKS server" have="danted sockd" unit="danted sockd" rc="sockd" names="dante dante-server sockd"
app_register sslh "sslh" have="sslh sslh-fork sslh-select sslh-ev" unit="sslh" rc="sslh"
app_register h2o "H2O" have="h2o" unit="h2o" rc="h2o"

# ---------- shared ----------
# The cipher list Debian and Ubuntu ship for HAProxy (Mozilla's "intermediate"): works with RSA and with ECDSA certificates.
web_proxy_ciphers=ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384
# weak(list): an OpenSSL cipher list that lets in ciphers without encryption, without a certificate, or broken ones
# shellcheck disable=SC2016
web_proxy_awk='
  function weak(s,   a, n, i, c, anon) {
    s = tolower(s); gsub(/["\047]/, "", s); n = split(s, a, /[:, ]+/)
    anon = (s !~ /!anull/)
    for (i = 1; i <= n; i++) { c = a[i]; if (c == "" || c ~ /^[!-]/) continue
      sub(/^\+/, "", c)
      if (c ~ /^(all|complementofall)/ && anon) return 1
      if (c ~ /null|^exp|^low$|rc4|rc2|^adh|^aecdh|^3?des$|des-cbc|^md5$|-md5$|^seed$|^idea$|^complementofdefault$|^sslv2$|seclevel=0/) return 1 }
    return 0 }
  function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
  function indent(s) { sub(/[^ \t].*$/, "", s); return s }
  BEGIN { OFF = "# disabled by cp scripts: " }
'
web_proxy_active() { sed -E 's/^[[:space:]]*#.*//; s/[[:space:]]#.*//' "$1" 2>/dev/null; }   # a file without its comments
web_proxy_rc() { [[ $APP_OS == freebsd ]] && _app_rc_get "$1"; }                              # a variable of rc.conf, rc.conf.local or rc.conf.d
web_proxy_unit_env() { # NAME -> its value from an administrator's drop-in of the service
  [[ $APP_OS == linux && -n $APP_UNIT ]] || return 1
  cat "/etc/systemd/system/$APP_UNIT.service" "/etc/systemd/system/$APP_UNIT.service.d"/*.conf 2>/dev/null |
    awk -v k="$1" '/^[ \t]*Environment=/ { s = $0; sub(/^[ \t]*Environment=/, "", s); n = split(s, a, /[ \t]+/)
      for (i = 1; i <= n; i++) { x = a[i]; gsub(/["\047]/, "", x); if (index(x, k "=") == 1) { v = substr(x, length(k) + 2); f = 1 } } } END { if (f) print v; exit !f }'
}
web_proxy_key() { # file: a private key that everybody can read. The programs here read their keys as root unless an account is given
  local f=$1 acct=${2:-root}
  [[ -f $f ]] && grep -q 'PRIVATE KEY' "$f" 2>/dev/null || return 0
  [[ -n $(find -L "$f" -prune -perm -004 2>/dev/null) ]] && app_secret "$f" "$acct" "a private key everyone could read"
  return 0
}
web_proxy_base() { # path: part of FreeBSD itself, installed without packages: in its folders and not newer than the rest
  [[ $APP_OS == freebsd ]] && in_base_tree "$1" && ! is_pkgbase || return 1
  local a b; a=$(file_mtime "$1") && b=$(base_ref_mtime) && (( a <= b ))
}
web_proxy_program() { # path "what runs it": a program started from the settings that belongs to no package
  local p=$1; [[ -n $p && $p != *\$* ]] || return 0
  [[ $p == /* ]] || p=$(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin command -v "$p") || return 0
  [[ $p == /* ]] || return 0
  is_pkg_file "$p" || web_proxy_base "$p" || report "$APP_TITLE: $2 runs $p, which is in no package - look at that file; remove the line when the README does not need it"
  [[ -f $p ]] && app_nowrite "$p" "$APP_TITLE runs it"
  return 0
}
web_proxy_open_dir() { [[ -z ${1%/} || ${1%/} =~ ^(/etc(/.*)?|/root(/.*)?|/home|/var|/var/log|/usr|/usr/home|/usr/local|/usr/local/etc|/boot|/tmp|/proc|/sys|/dev)$ ]]; }   # never a website

# ---------- HAProxy (configuration.txt of 2.4, 2.6 and 3.x) ----------
# Sections start with a keyword in the first word; everything up to the next one belongs to them.
# shellcheck disable=SC2016
haproxy_awk='
  function head(w) { return w ~ /^(global|defaults|frontend|backend|listen|userlist|peers|resolvers|mailers|program|cache|http-errors|ring|log-forward|log-profile|fcgi-app|crt-store|crt-list|acme|traces)$/ }
  { L[NR] = $0; t = trim($0); sub(/^#.*/, "", t); sub(/[ \t]#.*/, "", t); T[NR] = trim(t); split(T[NR], w, /[ \t]+/); W1[NR] = w[1]; W2[NR] = w[2]; W3[NR] = w[3]
    if (head(w[1])) { s++; KIND[s] = w[1]; NAME[s] = w[2]; HEAD[s] = NR } S[NR] = s; if (s && T[NR] != "") LAST[s] = NR }
  # local(a): only this computer reaches the address
  function lo(a) { sub(/^(ipv4|ipv6|quic4|quic6)@/, "", a); return a ~ /^(127\.|localhost:|\[::1\]:|::1:|\/|unix@|abns@|fd@|sockpair@)/ }
  # state(s): "" no statistics page, open, rules (it may be limited), local, login
  function state(s,   i, on, auth, rules, binds, loc, a, n, j) {
    for (i = HEAD[s] + 1; i <= NR && S[i] == s; i++) {
      if (W1[i] == "stats") { on = 1; if (W2[i] == "auth" || W2[i] == "http-request") auth = 1 }
      if (T[i] ~ /^(http-request|tcp-request (connection|content|session)) +(deny|reject|auth|silent-drop|tarpit)/) rules = 1
      if (W1[i] == "bind") { n = split(W2[i], a, ","); for (j = 1; j <= n; j++) { binds++; if (lo(a[j])) loc++ } } }
    if (!on) return ""; if (auth) return "login"; if (binds && binds == loc) return "local"; return rules ? "rules" : "open" }
'
haproxy_global() { # FILES... KEY -> its value in the global section(s)
  local k=${*: -1}; cat "${@:1:$#-1}" 2>/dev/null | awk -v k="$k" "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) if (KIND[S[i]] == "global" && W1[i] == k) { v = W2[i]; f = 1 } if (f) print v; exit !f }'
}
haproxy_set_global() { # FILE KEY VALUE: KEY in its global section; a new line goes under "global", and that to the top when there is none
  K=$2 V=$3 awk "$web_proxy_awk$haproxy_awk"'END {
    k = ENVIRON["K"]; v = ENVIRON["V"]; for (i = 1; i <= NR; i++) { if (KIND[S[i]] == "global") g = g ? g : HEAD[S[i]]; if (KIND[S[i]] == "global" && W1[i] == k) at = i }
    if (!g) { print "global"; print "    " k " " v; print "" }
    for (i = 1; i <= NR; i++) { if (i == at) print indent(L[i]) k " " v; else print L[i]
      if (g && !at && i == g) print (indent(L[i + 1]) == "" ? "    " : indent(L[i + 1])) k " " v } }' "$1"
}
haproxy_drop_line() { # FILE REGEX [SECTION-KIND]: active lines comment out
  R=$2 awk -v kind="${3:-}" "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) print ((kind == "" || KIND[S[i]] == kind) && T[i] != "" && T[i] ~ ENVIRON["R"] ? OFF : "") L[i] }' "$1"
}
haproxy_socket() { # FILE remote|mode: the admin socket: this computer only, and for its owner and group only
  awk -v what="$2" "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) { l = L[i]
      if (T[i] ~ /^stats[ \t]+socket[ \t]/) { a = W3[i]
        if (what == "remote" && !lo(a) && a !~ /\$/ && match(a, /:[0-9]+$/)) { p = substr(a, RSTART); j = index(l, a); l = substr(l, 1, j - 1) "127.0.0.1" p substr(l, j + length(a)) }
        if (what == "mode" && match(l, /[ \t]mode[ \t]+[0-7]+/)) { m = substr(l, RSTART, RLENGTH); if (m ~ /[1-7]$/) l = substr(l, 1, RSTART - 1) " mode 660" substr(l, RSTART + RLENGTH) } }
      print l } }' "$1"
}
haproxy_tls() { # FILE versions|ciphers
  C=$web_proxy_ciphers awk -v what="$2" "$web_proxy_awk$haproxy_awk"'
    function cut(re) { while (match(l " ", re "[ \t]")) l = substr(l, 1, RSTART - 1) substr(l, RSTART + RLENGTH - 1) }
    END { for (i = 1; i <= NR; i++) { l = L[i]; bind = (W1[i] == "bind"); def = (W1[i] == "ssl-default-bind-options")
      if (what == "versions" && (bind || def) && T[i] != "") {
        if (match(l, /[ \t]ssl-min-ver[ \t]+(SSLv3|TLSv1\.0|TLSv1\.1)/)) { l = substr(l, 1, RSTART) "ssl-min-ver TLSv1.2" substr(l, RSTART + RLENGTH); old = 1 } else old = 0
        if (l ~ /[ \t]force-(sslv3|tlsv10|tlsv11)/) { cut("[ \t]+force-(sslv3|tlsv10|tlsv11)"); old = 1 }
        if (l ~ /[ \t]ssl-max-ver[ \t]+(SSLv3|TLSv1\.0|TLSv1\.1)/) { cut("[ \t]+ssl-max-ver[ \t]+(SSLv3|TLSv1\\.0|TLSv1\\.1)"); old = 1 }
        if (old) { cut("[ \t]+no-tlsv12"); cut("[ \t]+no-tlsv13") }
        if (def && trim(l) == "ssl-default-bind-options") l = OFF L[i] }
      if (what == "ciphers" && (bind || W1[i] == "ssl-default-bind-ciphers") && match(l, /[ \t](ssl-default-bind-)?ciphers[ \t]+[^ \t]+/) || (what == "ciphers" && match(l, /^ssl-default-bind-ciphers[ \t]+[^ \t]+/))) {
        c = substr(l, RSTART, RLENGTH); a = RSTART; b = RLENGTH; v = c; sub(/^.*ciphers[ \t]+/, "", v)
        if (T[i] != "" && weak(v)) l = substr(l, 1, a - 1) substr(c, 1, length(c) - length(v)) ENVIRON["C"] substr(l, a + b) }
      print l } }' "$1"
}
haproxy_log_global() { # FILE: the log lines of the global section count for every service: in the defaults, else in each service
  awk "$web_proxy_awk$haproxy_awk"'END { for (x = 1; x <= s; x++) if (KIND[x] == "defaults") d = 1
    for (i = 1; i <= NR; i++) { print L[i]; if (HEAD[S[i]] == i && (d ? KIND[S[i]] == "defaults" : KIND[S[i]] ~ /^(frontend|listen)$/)) print "    log global" } }' "$1"
}
haproxy_pages() { cat "$1" | awk "$web_proxy_awk$haproxy_awk"'END { for (x = 1; x <= s; x++) if (KIND[x] ~ /^(defaults|frontend|backend|listen)$/ && (st = state(x)) != "") print KIND[x] "\t" (NAME[x] == "" ? "-" : NAME[x]) "\t" st }'; }
haproxy_page_admin() { # FILE: a page without a login must not switch servers off
  awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) print (W1[i] == "stats" && W2[i] == "admin" && state(S[i]) ~ /^(open|rules)$/ ? OFF : "") L[i] }' "$1"
}
haproxy_page_version() { # FILE: no version number on the page
  awk "$web_proxy_awk$haproxy_awk"'END { for (x = 1; x <= s; x++) if (KIND[x] ~ /^(defaults|frontend|backend|listen)$/ && state(x) != "") { need[x] = 1; for (i = HEAD[x]; i <= NR && S[i] == x; i++) { if (W1[i] == "stats") at[x] = i; if (T[i] ~ /^stats[ \t]+hide-version/) need[x] = 0 } }
    for (i = 1; i <= NR; i++) { print L[i]; if (need[S[i]] && at[S[i]] == i) print indent(L[i]) "stats hide-version" } }' "$1"
}
haproxy_page_login() { # FILE yes|no HASH PASSWORD: a login for each open page. yes: this file gets the list of users too
  # The password itself is only an argument so that the loader knows it was used and keeps it for the player.
  H=${3:-} awk -v list="$2" "$web_proxy_awk$haproxy_awk"'END { for (x = 1; x <= s; x++) if (KIND[x] ~ /^(frontend|backend|listen)$/ && state(x) == "open") { need[x] = 1; any = 1; for (i = HEAD[x]; i <= NR && S[i] == x; i++) if (W1[i] == "stats") at[x] = i }
    for (i = 1; i <= NR; i++) { print L[i]; if (need[S[i]] && at[S[i]] == i) print indent(L[i]) "stats http-request auth realm Statistics unless { http_auth(cp-stats) }" }
    if (any && list == "yes") { print ""; print "userlist cp-stats"; print "    user admin password " ENVIRON["H"] } }' "$1"
}
haproxy_page_password() { # FILE HASH PASSWORD: the config names another password than an earlier run did
  H=$2 awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) print (KIND[S[i]] == "userlist" && NAME[S[i]] == "cp-stats" && T[i] ~ /^user[ \t]+admin[ \t]/ ? "    user admin password " ENVIRON["H"] : L[i]) }' "$1"
}
haproxy_hash() { printf %s "$1" | openssl passwd -5 -salt cpstats -stdin 2>/dev/null; }   # always the same salt, or every run would change the file
haproxy_check() { local s; for s in "${haproxy_sets[@]}"; do
  # shellcheck disable=SC2086
  haproxy -c -q $s || return 1; done; }

# haproxy_f_words "WORDS": the files of its -f options, one a line.
haproxy_f_words() { local w=($1) i; for (( i = 0; i < ${#w[@]}; i++ )); do [[ ${w[i]} == -f && -n ${w[i+1]:-} ]] && printf '%s\n' "${w[i+1]}"; [[ ${w[i]} == -f?* ]] && printf '%s\n' "${w[i]#-f}"; done; return 0; }
# haproxy_f_drop "WORDS" FILE: the words without "-f FILE"
haproxy_f_drop() { local w=($1) i o=(); for (( i = 0; i < ${#w[@]}; i++ )); do
    if [[ ${w[i]} == -f && ${w[i+1]:-} == "$2" ]]; then i=$((i+1)); elif [[ ${w[i]} != "-f$2" ]]; then o+=("${w[i]}"); fi; done; echo "${o[*]}"; }
# haproxy_own_conf FILE: does it lie in HAProxy's own settings folder (a conf.d many set-ups use)? Others run only when named.
haproxy_own_conf() { [[ $1 == /etc/haproxy/* || $1 == "$APP_ETC"/haproxy* || $1 == "$APP_ETC"/haproxy/* ]] && [[ $1 != *..* ]]; }
haproxy_bind_ports() { [[ -f $1 ]] && sed -nE 's/^[[:space:]]*bind[[:space:]]+[^[:space:]]*:([0-9]+)([[:space:]].*)?$/\1/p' "$1" | sort -u | tr '\n' ' '; }
# haproxy_in_nets ADDRESS NETWORKS...: is the IPv4 address in one of them? A name or an IPv6 address counts as inside.
haproxy_in_nets() {
  local a=$1 n m b i ai bi; shift; [[ $a =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 0
  ai=$(( (BASH_REMATCH[1] << 24) + (BASH_REMATCH[2] << 16) + (BASH_REMATCH[3] << 8) + BASH_REMATCH[4] ))
  for n; do m=32; [[ $n == */* ]] && m=${n#*/}; b=${n%/*}; [[ $b =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || continue
    bi=$(( (BASH_REMATCH[1] << 24) + (BASH_REMATCH[2] << 16) + (BASH_REMATCH[3] << 8) + BASH_REMATCH[4] ))
    (( m == 0 )) && return 0; i=$(( (0xFFFFFFFF << (32 - m)) & 0xFFFFFFFF )); (( (ai & i) == (bi & i) )) && return 0; done; return 1
}
# haproxy_servers FILE -> the address of each server line in a backend or listen section
haproxy_servers() { awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) if (KIND[S[i]] ~ /^(backend|listen)$/ && W1[i] == "server") { a = W3[i]; sub(/^(ipv4|ipv6)@/, "", a); sub(/:[0-9]*$/, "", a); print a } }' "$1"; }
haproxy_drop_servers() { # FILE "ADDRESS...": server lines to those addresses comment out
  A=" $2 " awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) { a = W3[i]; sub(/^(ipv4|ipv6)@/, "", a); sub(/:[0-9]*$/, "", a)
      print (KIND[S[i]] ~ /^(backend|listen)$/ && W1[i] == "server" && index(ENVIRON["A"], " " a " ") ? OFF : "") L[i] } }' "$1"; }
# An "http-request allow if COND" that a later "http-request deny if COND ..." of the same section repeats lets everybody
# past that deny. haproxy_allow_first FILE -> how many; haproxy_drop_allow FILE: they comment out.
haproxy_allow_awk='function first(i,   c, j) { if (T[i] !~ /^http-request[ \t]+allow[ \t]+(if|unless)[ \t]/) return 0; c = T[i]; sub(/^http-request[ \t]+allow[ \t]+/, "", c)
    for (j = i + 1; j <= NR && S[j] == S[i]; j++) if (T[j] ~ /^http-request[ \t]+(deny|reject|tarpit)[ \t]/ && index(T[j], c)) return 1; return 0 }'
haproxy_allow_first() { awk "$web_proxy_awk$haproxy_awk$haproxy_allow_awk"'END { for (i = 1; i <= NR; i++) n += first(i); print n + 0 }' "$1"; }
haproxy_drop_allow() { awk "$web_proxy_awk$haproxy_awk$haproxy_allow_awk"'END { for (i = 1; i <= NR; i++) print (first(i) ? OFF : "") L[i] }' "$1"; }
haproxy_stats_off() { # FILE: the statistics page lines go (not the admin socket of the global section)
  awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) print (KIND[S[i]] ~ /^(defaults|frontend|backend|listen)$/ && W1[i] == "stats" ? OFF : "") L[i] }' "$1"; }
# haproxy_port_wanted PORT: does the config let it in? A port in FW_ALLOW/UFW_ALLOW, or the usual port of another
# required service: a second settings file that listens on such a port is likely what the README needs.
haproxy_port_wanted() {
  local r p s
  [[ $1 =~ ^[0-9]+$ ]] || return 1
  for r in ${FW_ALLOW[@]+"${FW_ALLOW[@]}"} ${UFW_ALLOW[@]+"${UFW_ALLOW[@]}"}; do r=${r#allow }; r=${r%% *}; p=${r%%/*}
    [[ $p == "$1" ]] && return 0
    [[ $p =~ ^([0-9]+):([0-9]+)$ ]] && (( $1 >= BASH_REMATCH[1] && $1 <= BASH_REMATCH[2] )) && return 0; done
  for s in ${REQUIRED_SERVICES[@]+"${REQUIRED_SERVICES[@]}"}; do [[ $s == haproxy ]] && continue
    for r in $( { declare -F svc_usual >/dev/null && svc_usual "$s"; declare -F usual_ports >/dev/null && usual_ports "$s"; } 2>/dev/null); do
      [[ ${r%%/*} == "$1" ]] && return 0; done; done
  return 1
}
haproxy_extra_wanted() { local p; for p in $(haproxy_bind_ports "$1" 2>/dev/null); do haproxy_port_wanted "$p" && { echo "$p"; return 0; }; done; return 1; }
haproxy_harden() {
  local conf="" x f acct grp kind name st u p pw hash list=yes files=() all words c text low extra=() closes="" n bad kept=()
  haproxy_sets=()   # one "-f A -f B" for each process
  if [[ $APP_OS == linux ]]; then
    conf=$(web_proxy_unit_env CONFIG) || conf=$(app_get sh /etc/default/haproxy CONFIG); x=$(app_arg_get unit -f)
    [[ -n $x && $x != *\$* ]] && conf=$x
    [[ -n $conf ]] || conf=/etc/haproxy/haproxy.cfg
    all=("$conf"); words=$(app_get sh /etc/default/haproxy EXTRAOPTS) || words=""
    for f in $(haproxy_f_words "$words"); do
      if in_list "$f" $HAPROXY_EXTRA_CONF || haproxy_own_conf "$f"; then all+=("$f")
      elif n=$(haproxy_extra_wanted "$f"); then all+=("$f"); kept+=("$f:$n")
      else extra+=("$f"); words=$(haproxy_f_drop "$words" "$f"); fi; done
    (( ${#extra[@]} )) && app_set sh /etc/default/haproxy EXTRAOPTS "$words" "it starts with no settings file but its own (${extra[*]}; HAPROXY_EXTRA_CONF names the ones the README wants)"
    u=""; for f in "${all[@]}"; do
      u+="-f $f "; if [[ -d $f ]]; then for p in "$f"/*.cfg; do [[ -f $p ]] && files+=("$p"); done; elif [[ -f $f ]]; then files+=("$f"); fi; done
    haproxy_sets=("$u")
  else
    x=$(web_proxy_rc haproxy_profiles)
    if [[ -n $x ]]; then for p in $x; do f=$(web_proxy_rc "haproxy_${p}_config") || f=$APP_ETC/haproxy-$p.conf; [[ -f $f ]] && { files+=("$f"); haproxy_sets+=("-f $f"); }; done
    else
      # The rc script starts it with -f haproxy_config, and haproxy_flags may name more files: the first is its own, or the
      # one that is haproxy_config; another one runs only when HAPROXY_EXTRA_CONF names it.
      f=$(web_proxy_rc haproxy_config) || f=$APP_ETC/haproxy.conf; words=$(web_proxy_rc haproxy_flags) || words=""
      mapfile -t all < <(haproxy_f_words "$words"); all=("${all[@]//\"/}")
      if (( ${#all[@]} )) && ! in_list "$f" "${all[@]}"; then [[ ${all[0]} == *\$* ]] || f=${all[0]}; fi
      u="-f $f"; [[ -d $f ]] && { for p in "$f"/*.cfg; do [[ -f $p ]] && files+=("$p"); done; } || { [[ -f $f ]] && files=("$f"); }
      for x in "${all[@]}"; do [[ $x == "$f" || $x == *\$* ]] && continue
        n=""; if in_list "$x" $HAPROXY_EXTRA_CONF || haproxy_own_conf "$x" || n=$(haproxy_extra_wanted "$x"); then
          if [[ -d $x ]]; then for p in "$x"/*.cfg; do [[ -f $p ]] && files+=("$p"); done; elif [[ -f $x ]]; then files+=("$x"); fi; u+=" -f $x"
          [[ -n $n ]] && kept+=("$x:$n")
        else extra+=("$x"); words=$(haproxy_f_drop "$words" "$x"); fi; done
      (( ${#extra[@]} )) && app_rc haproxy_flags "$words" "it starts with no settings file but its own (${extra[*]}; HAPROXY_EXTRA_CONF names the ones the README wants)"
      haproxy_sets=("$u")
    fi
  fi
  (( ${#files[@]} )) || { report "$APP_TITLE: no settings file found"; return 0; }
  for x in "${kept[@]}"; do report "$APP_TITLE: it is started with a second settings file, ${x%:*}, which listens on port ${x##*:} that the firewall settings let in - kept and hardened like its own; name it in HAPROXY_EXTRA_CONF when the README wants it, or take it out of the start options by hand"; done
  for x in "${extra[@]}"; do closes+=" $(haproxy_bind_ports "$x")"; report "$APP_TITLE: it was started with a second settings file, $x - it is no longer used; look at what it set up"; done

  # It starts as root to open its ports and files, then changes to this account.
  acct=haproxy; id "$acct" >/dev/null 2>&1 || acct=www; id "$acct" >/dev/null 2>&1 || acct=nobody
  for c in "${haproxy_sets[@]}"; do   # each process has its own global section
    all=(); for f in "${files[@]}"; do [[ $APP_OS == linux || " $c " == *" -f $f "* || -d ${c#-f } ]] && all+=("$f"); done
    f=${all[0]}; for x in "${all[@]}"; do grep -qE '^[[:space:]]*global([[:space:]]|$)' "$x" && { f=$x; break; }; done
    app_together
    u=$(haproxy_global "${all[@]}" user) || u=$(haproxy_global "${all[@]}" uid) || u=""
    if [[ -z $u || $u == root || $u == 0 ]]; then
      for x in "${all[@]}"; do app_edit "$x" "not as root" haproxy_drop_line '^uid[ \t]+0$' global; haproxy_global "$x" user >/dev/null && app_edit "$x" "runs as $acct, not as root" haproxy_set_global user "$acct"; done
      haproxy_global "${all[@]}" user >/dev/null || app_edit "$f" "runs as $acct, not as root" haproxy_set_global user "$acct"
      u=$acct
    fi
    p=$(haproxy_global "${all[@]}" group) || p=$(haproxy_global "${all[@]}" gid) || p=""
    if [[ -z $p || $p == root || $p == wheel || $p == 0 ]]; then
      grp=$(id -gn "$u" 2>/dev/null) || grp=$(id -gn "$acct")
      for x in "${all[@]}"; do app_edit "$x" "not in root's group" haproxy_drop_line '^gid[ \t]+0$' global; haproxy_global "$x" group >/dev/null && app_edit "$x" "gives up root's group" haproxy_set_global group "$grp"; done
      haproxy_global "${all[@]}" group >/dev/null || app_edit "$f" "gives up root's group" haproxy_set_global group "$grp"
    fi
    app_apart
    text=$(for x in "${all[@]}"; do web_proxy_active "$x"; echo; done)
    # The Debian and Ubuntu package locks it into this folder. Servers on local sockets, checks and scripts need the real files.
    if [[ $APP_OS == linux && -d /var/lib/haproxy ]] && ! haproxy_global "${all[@]}" chroot >/dev/null &&
       ! grep -qE 'unix@|^[[:space:]]*server[[:space:]]+[^[:space:]]+[[:space:]]+/|external-check|lua-load|^[[:space:]]*program[[:space:]]|resolv-conf' <<<"$text"; then
      app_edit "$f" "locked into an empty folder, as the package ships it" haproxy_set_global chroot /var/lib/haproxy; fi
    if ! haproxy_global "${all[@]}" log >/dev/null; then
      # In a chroot the system log's socket is only there when the package arranged it.
      if [[ $APP_OS == linux ]]; then app_edit "$f" "logging was off" haproxy_set_global log "/dev/log local0"
      elif ! haproxy_global "${all[@]}" chroot >/dev/null; then app_edit "$f" "logging was off" haproxy_set_global log "/var/run/log local0"
      else report "$APP_TITLE: no log line in the global section of $f - add one that works inside its chroot, for example: log 127.0.0.1 local0"; fi
    fi
    if ! grep -qE '^[[:space:]]+log[[:space:]]+global' <<<"$text" && ! grep -qE '^[[:space:]]+log[[:space:]]+(/|[0-9a-z.:@]+[[:space:]])' <<<"$(awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) if (KIND[S[i]] ~ /^(defaults|frontend|backend|listen)$/) print L[i] }' <<<"$text")"; then
      for x in "${all[@]}"; do app_edit "$x" "requests are written to the log" haproxy_log_global; done; fi
    grep -qE '^[[:space:]]*(option[[:space:]]+external-check|program[[:space:]])' <<<"$text" ||
      for x in "${all[@]}"; do app_edit "$x" "it may start programs, and nothing here needs that" haproxy_drop_line '^insecure-(fork|setuid)-wanted' global; done
  done

  # The user list of an earlier run: HAProxy ignores a second one of that name, so a page opened since then uses this one.
  grep -qE '^[[:space:]]*userlist[[:space:]]+cp-stats([[:space:]]|$)' "${files[@]}" && list=no
  for f in "${files[@]}"; do
    # Profiles on FreeBSD are processes of their own: each needs the list in its own file.
    (( ${#haproxy_sets[@]} > 1 )) && { list=yes; grep -qE '^[[:space:]]*userlist[[:space:]]+cp-stats([[:space:]]|$)' "$f" && list=no; }
    [[ $list == no && -n $HAPROXY_STATS_PASSWORD ]] && hash=$(haproxy_hash "$HAPROXY_STATS_PASSWORD") && [[ $hash == \$5\$* ]] &&
      app_edit "$f" "the statistics page asks for HAPROXY_STATS_PASSWORD" haproxy_page_password "$hash" "$HAPROXY_STATS_PASSWORD"
    # a socket port the config opens stays (listen_stays)
    [[ $HAPROXY_REMOTE_SOCKET == [Yy]* ]] || listen_stays "$APP_TITLE admin socket" "$(grep -E '^[[:space:]]*stats[[:space:]]+socket[[:space:]]' "$f" | awk '{ print $3 }' | grep -oE ':[0-9]+$' | tr -d : | paste -sd' ' -)" "" "$f" || app_edit "$f" "the admin socket has no password: this computer only" haproxy_socket remote
    app_edit "$f" "the admin socket is for its owner and group" haproxy_socket mode
    app_edit "$f" "no old TLS versions" haproxy_tls versions
    app_edit "$f" "no weak ciphers" haproxy_tls ciphers
    app_edit "$f" "requests are written to the log" haproxy_drop_line '^(no[ \t]+log$|option[ \t]+dontlog-normal)'
    app_edit "$f" "broken requests are refused, they can smuggle others past the rules" haproxy_drop_line '^option[ \t]+accept-(invalid-http|unsafe-violations-in-http)-(request|response)'
    x=$(haproxy_global "$f" tune.ssl.default-dh-param) && [[ $x =~ ^[0-9]+$ ]] && (( x < 2048 )) && app_edit "$f" "a longer key for the key exchange" haproxy_set_global tune.ssl.default-dh-param 2048
    app_edit "$f" "nobody switches servers off without a login" haproxy_page_admin
    app_edit "$f" "no version number on the statistics page" haproxy_page_version
    [[ $HAPROXY_STATS_PAGE == [Nn]* ]] && grep -qE '^[[:space:]]*stats[[:space:]]+(enable|uri|realm|auth|admin|show|refresh|scope|hide)' "$f" &&
      app_edit "$f" "no statistics page (HAPROXY_STATS_PAGE=no)" haproxy_stats_off
    bad=""; while read -r x; do [[ -n $HAPROXY_NETWORKS ]] && ! haproxy_in_nets "$x" $HAPROXY_NETWORKS && bad+=" $x"
      [[ -z $HAPROXY_NETWORKS && $x =~ ^[0-9.]+$ ]] && ! haproxy_in_nets "$x" 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 &&
        report "$APP_TITLE: $f sends requests to $x, outside the private networks - if that server is not the README's, set HAPROXY_NETWORKS to the README's networks"
    done < <(haproxy_servers "$f" | sort -u)
    [[ -n $bad ]] && app_edit "$f" "it sends requests only to servers in HAPROXY_NETWORKS ($HAPROXY_NETWORKS), not to$bad" haproxy_drop_servers "$bad"
    n=$(haproxy_allow_first "$f")
    if (( n )) && [[ -n $HAPROXY_NETWORKS ]]; then app_edit "$f" "an allow rule ahead of a deny with the same condition let everybody past that deny" haproxy_drop_allow
    elif (( n )); then report "$APP_TITLE: in $f an 'http-request allow' comes before a deny with the same condition, so the deny never acts - remove it, or set HAPROXY_NETWORKS"; fi

    while IFS=$'\t' read -r kind name st; do
      case $kind:$st in
        *:login|*:local) ;;
        defaults:*) report "$APP_TITLE: the defaults in $f switch the statistics page on for every service without a login - move the stats lines to one 'listen' section of its own" ;;
        *:rules) report "$APP_TITLE: the statistics page in '$kind $name' ($f) has no login; its deny rules may limit it - check them, or add: stats auth USER:PASSWORD" ;;
        *) if [[ $HAPROXY_STATS_LOGIN == [Nn]* ]]; then report "$APP_TITLE: anyone can read the statistics page in '$kind $name' ($f; HAPROXY_STATS_LOGIN=no)"; continue; fi
          if [[ $list == no ]]; then app_edit "$f" "the statistics page asks for a login (the user list cp-stats)" haproxy_page_login no; continue; fi
          pw=$HAPROXY_STATS_PASSWORD; [[ -n $pw ]] || pw=$(app_password "haproxy statistics page, user admin")
          hash=$(haproxy_hash "$pw"); [[ $hash == \$5\$* ]] || { report "$APP_TITLE: anyone can read the statistics page in '$kind $name' ($f) - add: stats auth USER:PASSWORD"; continue; }
          app_edit "$f" "the statistics page asks for a login (user admin)" haproxy_page_login yes "$hash" "$pw"; list=no ;;
      esac
    done < <(haproxy_pages "$f")

    text=$(web_proxy_active "$f"); low=0
    while read -r _ _ x; do
      x=${x//\"/}; [[ $x == *\$* || $x != *:* ]] && continue; low=1
      app_weak_password "${x#*:}" "${x%%:*}" && report "$APP_TITLE: the statistics page has a weak password for '${x%%:*}' in $f - choose a long one (stats auth)"
    done < <(grep -E '^[[:space:]]*stats[[:space:]]+auth[[:space:]]' <<<"$text")
    while read -r _ u kind x _; do
      low=1; [[ $kind == insecure-password ]] && app_weak_password "${x//\"/}" "$u" && report "$APP_TITLE: user '$u' in a userlist of $f has a weak password"
    done < <(grep -E '^[[:space:]]*user[[:space:]]+[^[:space:]]+[[:space:]]+(insecure-)?password[[:space:]]' <<<"$text")
    # Read before root is given up, so nobody else needs to see them.
    if (( low )) || [[ $list == no ]]; then app_secret "$f" root "passwords are in it"; else app_nowrite "$f" "only root changes the settings"; fi
    st=$(haproxy_global "${files[@]}" crt-base) || st=${f%/*}
    for x in $(grep -oE '[[:space:]](crt|ca-sign-file)[[:space:]]+[^[:space:]]+' <<<"$text" | awk '{print $2}' | sort -u); do
      [[ $x == /* ]] || x=$st/$x
      if [[ -d $x ]]; then for p in "$x"/*.pem "$x"/*.key; do [[ $x == /etc/ssl* ]] || web_proxy_key "$p"; done; else web_proxy_key "$x"; [[ -f $x.key ]] && web_proxy_key "$x.key"; fi; done
    while read -r x; do web_proxy_program "$x" "'external-check command' in $f"; done < <(sed -nE 's/^[[:space:]]*external-check[[:space:]]+command[[:space:]]+([^[:space:]]+).*/\1/p' <<<"$text")
    while read -r x; do web_proxy_program "$x" "a 'program' section in $f"; done < <(awk "$web_proxy_awk$haproxy_awk"'END { for (i = 1; i <= NR; i++) if (KIND[S[i]] == "program" && W1[i] == "command") print W2[i] }' <<<"$text")
    while read -r x; do web_proxy_program "$x" "'lua-load' in $f"; done < <(sed -nE 's/^[[:space:]]*lua-load(-per-thread)?[[:space:]]+([^[:space:]]+).*/\2/p' <<<"$text")
    grep -qE '^[[:space:]]*option[[:space:]]+http_proxy' <<<"$text" && end_warn "$APP_TITLE: 'option http_proxy' in $f makes it an open proxy to any address - remove it unless the README asks for that"
    grep -qE '^[[:space:]]*(ssl-server-verify[[:space:]]+none|(default-)?server[[:space:]].*[[:space:]]verify[[:space:]]+none)' <<<"$text" && report "$APP_TITLE: certificates of the servers behind it are not checked ('verify none' in $f) - set 'verify required ca-file FILE' when you have their CA certificate"
    grep -q 'prometheus-exporter' <<<"$text" && report "$APP_TITLE: $f offers its numbers to Prometheus (prometheus-exporter), which has no login - check that a rule limits who may ask"
  done
  if [[ $APP_OS == linux ]]; then   # the master's command line: the same rights as the admin socket
    for x in /etc/default/haproxy:EXTRAOPTS unit; do app_arg $x -S /run/haproxy-master.sock "the command line of the master process: this computer only" ok='~^(unix@)?/' ok='~[$]' ok='~^(ipv4@)?(127\.|localhost:)' unset=ok; done
    app_arg_drop /etc/default/haproxy:EXTRAOPTS -d "debug output shows every request, passwords included"
  fi
  app_commit check="haproxy_check" closes="${closes# }" done="own account, admin socket local, statistics page with a login, no old TLS, logging on"
}

# ---------- Caddy (caddyserver.com/docs, 2.6 and later) ----------
# A Caddyfile: words, with { and } as words of their own. The first block without a name holds the global options.
# shellcheck disable=SC2016
caddy_awk='
  { L[NR] = $0; t = $0; sub(/^[ \t]*#.*/, "", t); sub(/[ \t]#.*/, "", t); n = split(trim(t), w, /[ \t]+/); T[NR] = trim(t); W1[NR] = w[1]; W2[NR] = w[2]
    if (n && !first) { first = 1; if (w[1] == "{" && n == 1) glob = 1 }
    if (w[1] == "}") { depth--; if (!depth) glob = 0 }
    D[NR] = depth; G[NR] = glob; B[NR] = BLOCK[depth]
    for (i = 1; i <= n; i++) if (w[i] == "{") { depth++; BLOCK[depth] = (w[1] == "{") ? "" : w[1] } else if (w[i] == "}" && i > 1) depth-- }
  function here(a) { sub(/^tcp[46]?\//, "", a); return a ~ /^(127\.|localhost|\[::1\]|unix)/ || a == "off" || a ~ /[{$]/ }
'
caddy_edit() { # FILE admin|debug|discard|listing
  awk -v what="$2" "$web_proxy_awk$caddy_awk"'END { for (i = 1; i <= NR; i++) { l = L[i]
    if (what == "admin" && G[i] && D[i] == 1 && W1[i] == "admin" && W2[i] != "" && W2[i] != "{" && !here(W2[i])) { a = W2[i]; p = match(a, /:[0-9]+$/) ? substr(a, RSTART) : ":2019"; j = index(l, a); l = substr(l, 1, j - 1) "localhost" p substr(l, j + length(a)) }
    if (what == "debug" && (G[i] && D[i] == 1 && T[i] == "debug" || B[i] == "log" && tolower(T[i]) ~ /^level[ \t]+debug$/)) l = OFF l
    if (what == "discard" && T[i] ~ /^output[ \t]+discard$/) l = OFF l
    if (what == "listing") { if (W1[i] == "file_server") sub(/[ \t]+browse([ \t]+[^ \t{]+)?/, "", l); else if (W1[i] == "browse" && B[i] == "file_server" && T[i] !~ /[{]$/) l = OFF l }
    print l } }' "$1"
}
caddy_find() { # FILE admin|metrics|listing|root|ondemand
  awk -v what="$2" "$web_proxy_awk$caddy_awk"'END { for (i = 1; i <= NR; i++) {
    if (what == "admin" && G[i] && D[i] == 1 && W1[i] == "admin") print W2[i]
    if (what == "metrics" && !G[i] && W1[i] == "metrics") print i
    if (what == "listing" && (W1[i] == "file_server" && T[i] ~ /[ \t]browse([ \t]|$)/ || W1[i] == "browse" && B[i] == "file_server")) print i
    if (what == "root" && W1[i] == "root") { n = split(T[i], w, /[ \t]+/); print w[n] } } }' "$1"
}
caddy_account() { # the account the service runs under
  local a; if [[ $APP_OS == freebsd ]]; then a=$(web_proxy_rc caddy_user) || a=root; else a=$(systemctl show -p User --value "${APP_UNIT:-caddy}" 2>/dev/null); fi; echo "${a:-root}"; }
caddy_check() { # as the service's own account: as root it would create log files the service cannot open afterwards
  local a c; a=$(caddy_account); [[ $a == root ]] && id caddy >/dev/null 2>&1 && a=caddy; id "$a" >/dev/null 2>&1 || a=root
  c="caddy validate --config '$caddy_conf'"; [[ $caddy_conf == *.json ]] || c+=" --adapter caddyfile"
  if [[ $a == root ]]; then XDG_DATA_HOME=/var/db/caddy/data XDG_CONFIG_HOME=/var/db/caddy/config sh -c "$c"
  elif command -v runuser >/dev/null; then runuser -u "$a" -- env HOME=/var/lib/caddy sh -c "$c"; else su -m "$a" -c "env HOME=/var/db/caddy XDG_DATA_HOME=/var/db/caddy/data XDG_CONFIG_HOME=/var/db/caddy/config $c"; fi
}
caddy_own() { local d; for d in /var/db/caddy /var/log/caddy /var/run/caddy; do [[ -d $d ]] && chown -R "$1" "$d"; done; return 0; }

caddy_harden() {
  local f x acct text d=/var/lib/caddy/.config/caddy/autosave.json api=no
  if [[ $APP_OS == linux ]]; then
    app_user caddy "the web server needs no root rights" own="/var/lib/caddy /var/log/caddy"
    caddy_conf=$(app_arg_get unit "-c|--config") || caddy_conf=""; [[ -n $caddy_conf && $caddy_conf != *\$* ]] || caddy_conf=/etc/caddy/Caddyfile
    acct=caddy; id caddy >/dev/null 2>&1 || acct=$(caddy_account)
    # caddy-api keeps what it was told over the API in this file instead of a Caddyfile.
    systemctl is-active --quiet caddy-api 2>/dev/null && ! systemctl is-active --quiet caddy 2>/dev/null && [[ -f $d ]] && { caddy_conf=$d; api=yes; }
  else
    caddy_conf=$(web_proxy_rc caddy_config) || caddy_conf=$APP_ETC/caddy/Caddyfile; acct=$(caddy_account)
  fi
  [[ -f $caddy_conf ]] || { report "$APP_TITLE: no settings file $caddy_conf"; return 0; }
  if [[ $APP_OS == freebsd && $acct == root ]]; then
    # An ordinary account may open ports below 1024 only when mac_portacl or this kernel setting allows it.
    if id www >/dev/null 2>&1 && { [[ $(web_proxy_rc portacl_users) == *www* ]] || [[ $(sysctl -n net.inet.ip.portrange.reservedhigh 2>/dev/null) == 0 ]]; }; then
      acct=www; app_together; app_rc caddy_user www "the web server needs no root rights"; app_rc caddy_group www "nor root's group"; app_do "its folders go to www" caddy_own caddy_disown www:www; app_apart
    else report "$APP_TITLE: it runs as root. To change that: install portacl-rc, then sysrc portacl_users+=www portacl_user_www_tcp=\"http https\" portacl_user_www_udp=https caddy_user=www caddy_group=www; service portacl enable; service portacl start - and run this script again"; fi
  fi
  app_layers "$caddy_conf"
  if [[ $caddy_conf == *.json ]]; then
    [[ $CADDY_REMOTE_ADMIN == [Yy]* ]] || { x=$(app_get json "$caddy_conf" admin/listen); x=${x##*:}; [[ $x =~ ^[0-9]+$ ]] || x=2019
      app_set json "$caddy_conf" admin/listen "\"localhost:$x\"" "the admin API has no login: this computer only" ok='~^(tcp/)?(localhost|127\.|\[::1\]|unix)' unset=ok; }
    app_set json "$caddy_conf" logging/logs/default/level '"INFO"' "no debug output" ok='!~^debug$' unset=ok
  else
    while read -r _ x _; do   # imported files; a name without a file is a snippet
      [[ $x == /* ]] || x=${caddy_conf%/*}/$x
      # shellcheck disable=SC2086
      for f in $x; do [[ -f $f ]] && ! in_list "$f" "${_APP_LAYERS[@]}" && _APP_LAYERS+=("$f"); done
    done < <(web_proxy_active "$caddy_conf" | grep -E '^[[:space:]]*import[[:space:]]')
    [[ $CADDY_REMOTE_ADMIN == [Yy]* ]] || app_edit "$caddy_conf" "the admin API has no login: this computer only" caddy_edit admin
    app_edit @ "no debug output" caddy_edit debug
    app_edit @ "the log was thrown away" caddy_edit discard
    [[ $CADDY_LISTING == [Nn]* ]] && app_edit @ "no folder listings" caddy_edit listing
  fi
  if [[ $CADDY_REMOTE_ADMIN != [Yy]* ]]; then
    app_rc caddy_admin "unix//var/run/caddy/caddy.sock" "the admin API has no login: this computer only" ok='~^(unix|localhost|127\.|\[::1\]|off)' unset=ok
    x=$(web_proxy_unit_env CADDY_ADMIN) && [[ ! $x =~ ^(unix|localhost|127\.|\[::1\]|off) ]] && end_warn "$APP_TITLE: CADDY_ADMIN=$x in the service's unit opens the admin API, which has no login - remove it from /etc/systemd/system/$APP_UNIT.service.d"
  fi

  for f in "${_APP_LAYERS[@]}"; do
    text=$(web_proxy_active "$f")
    if [[ $api == yes ]]; then :
    elif grep -qiE 'basic_?auth|token|secret|password|api_?key|"hash"' <<<"$text"; then app_secret "$f" "$acct" "passwords or keys are in it"; else app_nowrite "$f" "only root changes the settings"; fi
    grep -E 'reverse_proxy|^[[:space:]]*to[[:space:]]|"dial"' <<<"$text" | grep -qE '(localhost|127\.0\.0\.1|\[::1\]|[[:space:]]):2019|caddy\.sock' &&
      end_warn "$APP_TITLE: $f passes requests on to Caddy's own admin API, which has no login - remove that reverse_proxy"
    grep -q 'tls_insecure_skip_verify\|insecure_skip_verify' <<<"$text" && report "$APP_TITLE: certificates of the servers behind it are not checked (tls_insecure_skip_verify in $f) - use tls_trusted_ca_certs when you have their CA certificate"
    grep -qE '^[[:space:]]*auto_https[[:space:]]+off' <<<"$text" && report "$APP_TITLE: encryption is not set up by itself (auto_https off in $f) - remove the line when the README wants https and does not need this"
    grep -E 'trusted_proxies|"ranges"' <<<"$text" | grep -qE '(0\.0\.0\.0|::)/0' && report "$APP_TITLE: every client may claim another address (trusted_proxies with /0 in $f) - name only the proxy in front of this server"
    grep -qE '^[[:space:]]*(on_demand|on_demand_tls)' <<<"$text" && ! grep -qE '^[[:space:]]*(ask|permission)[[:space:]]' <<<"$text" && report "$APP_TITLE: on_demand certificates without an 'ask' address ($f): anyone can make it request certificates for any name"
    grep -qE '^[[:space:]]*forward_proxy' <<<"$text" && ! grep -qE '^[[:space:]]*basic_?auth' <<<"$text" && end_warn "$APP_TITLE: forward_proxy without a login in $f - an open proxy"
    [[ $f == *.json ]] && continue
    [[ -n $(caddy_find "$f" metrics) ]] && report "$APP_TITLE: 'metrics' in $f shows the server's numbers to everyone who can reach that site - remove it or limit it with 'remote_ip'"
    [[ $CADDY_LISTING == [Nn]* ]] || { [[ -n $(caddy_find "$f" listing) ]] && report "$APP_TITLE: folder listings are on (file_server browse in $f) - set CADDY_LISTING=\"no\" when the README does not want them"; }
    while read -r x; do web_proxy_open_dir "$x" && end_warn "$APP_TITLE: a website in $f shows the folder $x of the system - set root to the website's own folder"; done < <(caddy_find "$f" root)
    for x in $(sed -nE 's/^[[:space:]]*tls[[:space:]]+(\/[^[:space:]]+)[[:space:]]+(\/[^[:space:]]+).*/\1 \2/p' <<<"$text"); do web_proxy_key "$x" "$acct"; done
  done
  [[ $APP_OS == linux ]] && for f in /etc/caddy/*.env /etc/caddy/.env /etc/default/caddy; do [[ -f $f ]] && app_secret "$f" "$acct" "passwords and keys for the web server"; done

  app_commit check="caddy_check" done="$([[ $acct == root ]] || echo "own account, ")admin API local, no debug output, settings private"
}
caddy_disown() { caddy_own root:wheel; }

# ---------- Privoxy (config of 3.0.33, 3.0.34 and 4.x) ----------
privoxy_clients() { # FILE NETWORK...: exactly these may use it, and this computer
  local f=$1; shift
  N="127.0.0.1 [::1] $*" awk "$web_proxy_awk"'BEGIN { n = split(ENVIRON["N"], a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1 }
    { t = trim($0); split(t, w, /[ \t]+/); L[NR] = $0
      if (tolower(w[1]) == "permit-access") { at = NR; if ((w[2] in want) && w[3] == "" && !(w[2] in have)) have[w[2]] = 1; else L[NR] = OFF $0 }
      else if (t ~ /^#[ \t]*permit-access/ && !at) at = NR }
    END { if (!at) at = NR; for (i = 1; i <= NR; i++) { print L[i]; if (i == at) for (j = 1; j <= n; j++) if (!(a[j] in have)) { print "permit-access  " a[j]; have[a[j]] = 1 } } }' "$f"
}
# privoxy_actions FILE...: what its action files do that only the README can judge, one line each: KIND<tab>FILE<tab>what.
# unblock: a section that turns blocking off (-block, also through an alias); forward: +forward-override to a proxy elsewhere;
# connect: +limit-connect that lets CONNECT reach every port; xff: +change-x-forwarded-for{add} hands the client's address to
# every website.
privoxy_actions() { awk '
# privoxy action files -> one line per finding: KIND<tab>FILE<tab>detail
function trim(x) { sub(/^[ \t]+/, "", x); sub(/[ \t]+$/, "", x); return x }
FNR == 1 { inalias = 0; acts = ""; F = FILENAME; delete AL }
/^[ \t]*#/ || /^[ \t]*$/ { next }
{ line = $0; sub(/[ \t]+#.*$/, "", line); line = trim(line) }
line ~ /^\{\{/ { inalias = (tolower(line) ~ /^\{\{[ \t]*alias[ \t]*\}\}/); acts = ""; next }
inalias && index(line, "=") { n = trim(substr(line, 1, index(line, "=") - 1)); AL[tolower(n)] = trim(substr(line, index(line, "=") + 1)); next }
line ~ /^\{/ { inalias = 0; a = line; sub(/^\{/, "", a); sub(/\}[ \t]*$/, "", a); acts = expand(a, 0); next }
inalias { next }
acts != "" { pat = line
  if (acts ~ /(^|[ \t])-block([ \t{]|$)/) print "unblock\t" F "\t" pat
  if (match(acts, /\+forward-override\{[^}]*\}/)) { f = substr(acts, RSTART + 18, RLENGTH - 19); if (f !~ /^forward[ \t]+\.?$/ && f !~ /(127\.[0-9.]+|localhost|\[::1\])(:[0-9]+)?([ \t]|$)/) print "forward\t" F "\t" pat " -> " f }
  if (match(acts, /\+limit-connect\{[^}]*\}/)) { f = substr(acts, RSTART + 15, RLENGTH - 16); if (f ~ /(^|,)[ \t]*-?[ \t]*1?-[ \t]*(,|$)/ || f ~ /(^|,)[ \t]*(0|1)-65535/ || f ~ /(^|,)-$/) print "connect\t" F "\t" pat " (" f ")" }
  if (acts ~ /\+change-x-forwarded-for\{add\}/) print "xff\t" F "\t" pat
}
function expand(a, depth,   n, w, i, out, k) { n = split(a, w, /[ \t\\]+/); out = ""
  for (i = 1; i <= n; i++) { k = tolower(w[i]); if (k == "") continue
    if ((k in AL) && depth < 5) out = out " " expand(AL[k], depth + 1); else out = out " " w[i] }
  return out " " }
' "$@"; }
privoxy_owner() { sed -E '/^[[:space:]]*Environment=/s/(OWNER=)(root|0)(["[:space:]]|$)/\1privoxy\3/' "$1"; }
privoxy_debug() { # FILE: 8, 16 and 32768 write the contents of requests, logins included, to the log
  awk "$web_proxy_awk"'{ t = trim($0); split(t, w, /[ \t]+/); v = w[2] + 0
    if (w[1] == "debug" && (int(v / 8) % 2 || int(v / 16) % 2 || int(v / 32768) % 2)) print OFF $0; else print }' "$1"
}
# privoxy_check: the settings test, as its own account, on a copy whose log goes to a new folder: a log file that cannot be
# opened again (a folder in its place, a file of another account) is not a fault in the settings and stops no other fix.
privoxy_check() {
  local d t rc; d=$(mktemp -d /tmp/cp-privoxy.XXXXXX) || return 1; t=$d/config   # in /tmp: its account must reach it
  awk -v d="$d" 'tolower($1) == "logdir" { next } tolower($1) == "logfile" { next } { print } END { print "logdir " d; print "logfile logfile" }' "$privoxy_conf" >"$t"
  grep -qiE '^[[:space:]]*confdir[[:space:]]' "$t" || printf 'confdir %s\n' "${privoxy_conf%/*}" >>"$t"
  id privoxy >/dev/null 2>&1 && chown privoxy "$d"
  privoxy --config-test --user privoxy "$t"; rc=$?; rm -rf "$d"; return $rc
}
privoxy_own() { [[ -d /var/log/privoxy ]] && chown -R privoxy /var/log/privoxy; return 0; }

privoxy_harden() {
  local x f dir text a n=0 open=no; dir=$APP_ETC/privoxy; privoxy_conf=$dir/config
  if [[ $APP_OS == linux ]]; then x=$(web_proxy_unit_env CONFIGFILE) && privoxy_conf=$x; else x=$(web_proxy_rc privoxy_config) && privoxy_conf=$x; fi
  [[ -f $privoxy_conf ]] || { report "$APP_TITLE: no settings file $privoxy_conf"; return 0; }

  if id privoxy >/dev/null 2>&1; then
    app_together
    if [[ $APP_OS == linux ]]; then
      for f in /etc/systemd/system/privoxy.service /etc/systemd/system/privoxy.service.d/*.conf; do
        [[ -f $f ]] && grep -qE '^[[:space:]]*Environment=.*OWNER=(root|0)(["[:space:]]|$)' "$f" && { app_edit "$f" "not as root" privoxy_owner; n=1; }; done
      x=$(app_arg_get unit --user) && [[ $x =~ ^(root|0)(\.|$) ]] && n=1
      # A unit that already starts it under an account cannot change it once more.
      [[ -n $(systemctl show -p User --value privoxy 2>/dev/null) ]] || app_arg unit --user privoxy "gives up root after the start" ok='!~^(root|0)([.]|$)'
    else x=$(web_proxy_rc privoxy_user) && [[ $x == root ]] && n=1; app_user privoxy "the proxy needs no root rights"; fi
    (( n )) && app_do "its log files go to its own account" privoxy_own
    app_apart
  fi

  app_set sp "$privoxy_conf" enable-remote-toggle 0 "nobody switches the filters off over the web" unset=ok
  app_set sp "$privoxy_conf" enable-remote-http-toggle 0 "nobody switches the filters off with a header" unset=ok
  app_set sp "$privoxy_conf" enable-edit-actions 0 "nobody edits the filter rules over the web" unset=ok
  app_set sp "$privoxy_conf" allow-cgi-request-crunching 0 "its own pages cannot be blocked" unset=ok
  app_drop sp "$privoxy_conf" cors-allowed-origin "any website could read its pages" if='[*]'
  app_edit "$privoxy_conf" "requests are not written to the log with their contents" privoxy_debug
  app_set sp "$privoxy_conf" logdir /var/log/privoxy "logging was off" ok='~.'
  app_set sp "$privoxy_conf" logfile logfile "logging was off" ok='~.'

  text=$(web_proxy_active "$privoxy_conf")
  # Passing a login on is only right when another proxy behind this one asks for it.
  if grep -qE '^[[:space:]]*forward(-[a-z0-9]+)?[[:space:]]+[^[:space:]]+[[:space:]]+[^.[:space:]]' <<<"$text"; then
    [[ $(app_get sp "$privoxy_conf" enable-proxy-authentication-forwarding) == 1 ]] && info "$APP_TITLE: logins are passed on to the next proxy (enable-proxy-authentication-forwarding) - right only when that one asks for them"
  else app_set sp "$privoxy_conf" enable-proxy-authentication-forwarding 0 "logins are not passed on to websites" unset=ok; fi
  [[ $(app_get sp "$privoxy_conf" accept-intercepted-requests) == 1 ]] && report "$APP_TITLE: accept-intercepted-requests is on: right only when a firewall sends web traffic here (a transparent proxy); otherwise set it to 0 in $privoxy_conf"

  [[ $(app_get sp "$privoxy_conf" toggle) == 0 ]] && report "$APP_TITLE: it starts with its filters switched off (toggle 0 in $privoxy_conf) - set toggle 1 when the README wants it to filter"

  if (( ${#PRIVOXY_CLIENTS[@]} )); then app_edit "$privoxy_conf" "only PRIVOXY_CLIENTS may use it" privoxy_clients "${PRIVOXY_CLIENTS[@]}"
  else
    while read -r _ a _; do [[ $a =~ ^(127\.|localhost:|\[::1\]) ]] || open=yes; done < <(grep -iE '^[[:space:]]*listen-address[[:space:]]' <<<"$text")
    grep -iE '^[[:space:]]*permit-access[[:space:]]' <<<"$text" | grep -qvE '[[:space:]](0\.0\.0\.0|\[::\])?/0([[:space:]]|$)' && ! grep -iE '^[[:space:]]*permit-access[[:space:]]' <<<"$text" | grep -qE '[[:space:]](0\.0\.0\.0|\[::\])/0([[:space:]]|$)' && open=no
    [[ $open == yes ]] && end_warn "$APP_TITLE: an open proxy: everyone who can reach this computer may use it. Set PRIVOXY_CLIENTS=(\"NETWORK/BITS\") to the README's networks, or listen on 127.0.0.1 only"
  fi

  # Its own account must read the settings and, for the certificates it makes itself, the CA key.
  if [[ -n $(app_get sp "$privoxy_conf" ca-password) ]]; then app_secret "$privoxy_conf" privoxy "the password of its CA key is in it"; else app_nowrite "$privoxy_conf" "only its owner changes the settings"; fi
  x=$(app_get sp "$privoxy_conf" ca-directory) || x=$dir/CA; a=$(app_get sp "$privoxy_conf" ca-key-file) || a=cakey.pem; web_proxy_key "$x/$a" privoxy
  for f in "$dir"/*.action "$dir"/*.filter "$dir"/trust; do
    [[ -f $f ]] || continue; app_nowrite "$f" "only its owner changes the rules"
    if [[ $f == *.action ]]; then
      while IFS=$'\t' read -r k _ x; do
        case $k in
          # the package's action files turn blocking off for many sites on purpose; user.action is the one for local rules
          unblock) [[ ${f##*/} != user.action ]] && is_pkg_file "$f" || report "$APP_TITLE: $f turns blocking off (-block) for $x - keep it only when the README wants that site let through" ;;
          forward) report "$APP_TITLE: $f sends requests for $x - another proxy sees them; keep it only when the README names it" ;;
          connect) report "$APP_TITLE: $f lets clients tunnel to any port (+limit-connect for $x) - only 443 unless the README wants more" ;;
          xff) report "$APP_TITLE: $f tells websites the client's address (+change-x-forwarded-for{add} for $x) - block unless the README wants it" ;;
        esac
      done < <(privoxy_actions "$f")
    fi
    [[ $f == *.action ]] && web_proxy_active "$f" | grep -qE '\+ignore-certificate-errors' && report "$APP_TITLE: certificates of websites are not checked (+ignore-certificate-errors in $f)"
    # A filter can be a command that gets every page.
    [[ $f == *.action ]] && web_proxy_active "$f" | grep -qE '\+external-filter[[:space:]]*\{' && report "$APP_TITLE: $f sends pages through an external program (+external-filter) - look at the EXTERNAL-FILTER commands in $dir/*.filter"
  done
  app_commit check="privoxy_check" done="own account, no changes over the web, logging on"
}

# ---------- Dante (danted.conf(5), sockd.conf(5), 1.4) ----------
# Settings come before the rules; a rule is "client pass { ... }" or "socks block { ... }", on one line or on several.
# shellcheck disable=SC2016
danted_awk='
  { L[NR] = $0; t = $0; sub(/#.*/, "", t); T[NR] = trim(t)
    if (!inr && T[NR] ~ /^(client|socks)?[ \t]*(pass|block)[ \t]*\{/ || !inr && T[NR] ~ /^((client|socks)[ \t]+)?(pass|block)$/) { inr = 1; r++; START[r] = NR; if (!FIRST) FIRST = NR
      KIND[r] = (T[NR] ~ /^client/) ? "client" : "socks"; PASS[r] = (T[NR] ~ /pass/) }
    if (!inr && T[NR] ~ /^route[ \t]*\{/) { if (!FIRST) FIRST = NR }
    R[NR] = inr ? r : 0; if (inr) { BODY[r] = BODY[r] " " T[NR]; STOP[r] = NR; if (T[NR] ~ /\}/) inr = 0 } }
  function wide(b) { return b ~ /from:[ \t]*(0\.0\.0\.0\/0|0\/0|::\/0)/ }
  function val(b, k,   s) { if (!match(b, "(^|[ \t{])" k ":[ \t]*")) return ""; s = substr(b, RSTART + RLENGTH); sub(/[ \t]*[a-z.]+:.*/, "", s); sub(/[ \t]*\}.*/, "", s); return trim(s) }
'
danted_set() { # FILE KEY VALUE: replaced where it is set, else in front of the rules
  K=$2 V=$3 awk "$web_proxy_awk$danted_awk"'END { k = ENVIRON["K"]; v = ENVIRON["V"]
    for (i = 1; i <= NR; i++) if (!R[i] && index(T[i], k) == 1 && substr(T[i], length(k) + 1) ~ /^[ \t]*:/) at = i
    for (i = 1; i <= NR; i++) { if (!at && i == FIRST) print k ": " v
      if (i == at) print k ": " v; else if (!R[i] && index(T[i], k) == 1 && substr(T[i], length(k) + 1) ~ /^[ \t]*:/) print OFF L[i]; else print L[i] }
    if (!at && !FIRST) print k ": " v }' "$1"
}
danted_get() { K=$2 awk "$web_proxy_awk$danted_awk"'END { k = ENVIRON["K"]; for (i = 1; i <= NR; i++) if (!R[i] && index(T[i], k) == 1 && substr(T[i], length(k) + 1) ~ /^[ \t]*:/) { v = substr(T[i], length(k) + 1); sub(/^[ \t]*:[ \t]*/, "", v); f = 1 } if (f) print v; exit !f }' "$1"; }
danted_facts() { # FILE -> "open": any address may connect; "anonymous": without a login; "loop": clients reach this computer's own services
  awk "$web_proxy_awk$danted_awk"'END { for (i = 1; i <= NR; i++) if (!R[i] && T[i] ~ /^(socks)?method[ \t]*:/) { g = T[i]; sub(/^[^:]*:/, "", g) }
    for (x = 1; x <= r; x++) { b = BODY[x]
      if (KIND[x] == "client" && PASS[x] && wide(b)) open = 1
      if (KIND[x] == "socks" && PASS[x] && val(b, "command") !~ /^((bind|udp)reply[ \t]*)+$/) { m = val(b, "socksmethod"); if (m == "") m = val(b, "method"); if (m == "") m = g; if (m ~ /(^|[ \t])none([ \t]|$)/) anon = 1; if (!guard && b ~ /to:[ \t]*(0\.0\.0\.0\/0|0\/0)/) loop = 1 }
      if (KIND[x] == "socks" && !PASS[x] && b ~ /to:[ \t]*(127\.|lo[0-9]?([ \t]|$)|localhost)/) guard = 1 }
    if (open) print "open"; if (anon) print "anonymous"; if (loop) print "loop" }' "$1"
}
danted_guard() { # FILE: a rule in front of the first socks rule. Answers to a client on this computer still pass
  awk "$web_proxy_awk$danted_awk"'END { for (x = r; x >= 1; x--) if (KIND[x] == "socks") at = START[x]
    for (i = 1; i <= NR; i++) { if (i == at) print "socks block {\n    from: 0.0.0.0/0 to: 127.0.0.0/8\n    command: connect udpassociate\n    log: connect error\n}"; print L[i] } }' "$1"
}
danted_login() { # FILE METHOD: "none" is no longer accepted, neither for all nor in a rule
  M=$2 awk "$web_proxy_awk$danted_awk"'END { m = ENVIRON["M"]; for (i = 1; i <= NR; i++) { l = L[i]
      if (T[i] ~ /(^|[ \t{])(socks)?method[ \t]*:[^:}]*none/ && !(R[i] && KIND[R[i]] == "client")) { match(l, /(socks)?method[ \t]*:[ \t]*/); p = substr(l, 1, RSTART + RLENGTH - 1); q = substr(l, RSTART + RLENGTH); while (match(q, /^(bsdauth|gssapi|none|rfc931|username|pam\.[a-z]+)[ \t]*/)) q = substr(q, RLENGTH + 1); l = p m (q == "" ? "" : " " q) }
      print l } }' "$1"
}
danted_nets() { # FILE NETWORK...: a client rule for any address becomes one for each network
  local f=$1; shift
  N="$*" awk "$web_proxy_awk$danted_awk"'END { n = split(ENVIRON["N"], a, " ")
    for (i = 1; i <= NR; i++) { x = R[i]; if (x && KIND[x] == "client" && PASS[x] && wide(BODY[x])) { if (i == START[x]) for (j = 1; j <= n; j++) for (k = i; k <= STOP[x]; k++) { l = L[k]; sub(/from:[ \t]*(0\.0\.0\.0\/0|0\/0|::\/0)/, "from: " a[j], l); print l } } else print L[i] } }' "$f"
}
danted_check() { "$danted_prog" -V -f "$danted_conf"; }

danted_harden() {
  local x k facts text port
  if [[ $APP_OS == linux ]]; then danted_conf=/etc/danted.conf; danted_prog=danted; x=$(app_arg_get unit -f) && [[ $x == /* ]] && danted_conf=$x
  else danted_conf=$APP_ETC/sockd.conf; danted_prog=sockd; x=$(app_arg_get rc:sockd_flags -f) && [[ $x == /* ]] && danted_conf=$x; fi
  command -v $danted_prog >/dev/null || { [[ $danted_prog == danted ]] && danted_prog=sockd || danted_prog=danted; }
  [[ -f $danted_conf ]] || danted_conf=$(app_file /etc/sockd.conf "$APP_ETC/sockd.conf" "$APP_ETC/danted.conf") || { report "$APP_TITLE: no settings file found"; return 0; }

  # Without this key it keeps the rights it was started with, those of root.
  k=user.unprivileged; x=$(danted_get "$danted_conf" $k) || { x=$(danted_get "$danted_conf" user.notprivileged) && k=user.notprivileged; } || x=root   # the older name
  [[ $x == root || $x == 0 ]] && app_edit "$danted_conf" "handles the clients without root rights" danted_set $k nobody
  x=$(danted_get "$danted_conf" user.libwrap) && [[ $x == root || $x == 0 ]] && app_edit "$danted_conf" "commands of hosts.allow do not run as root" danted_set user.libwrap nobody
  text=$(web_proxy_active "$danted_conf")
  # The Debian package gives "proxy" here. Checking passwords and ports below 1024 need root, so then it stays.
  if [[ $APP_OS == linux && -z $DANTED_METHOD ]] && id proxy >/dev/null 2>&1; then
    x=$(danted_get "$danted_conf" user.privileged) || x=root; port=$(sed -nE 's/^[[:space:]]*internal:.*port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' <<<"$text" | sort -n | head -1)
    if [[ $x == root || $x == 0 ]] && (( ${port:-1080} >= 1024 )) && ! grep -qE 'username|pam\.|bsdauth|gssapi|rfc931|sameport|rotation' <<<"$text"; then
      app_edit "$danted_conf" "no root rights when no passwords are checked" danted_set user.privileged proxy; fi
  fi
  x=$(danted_get "$danted_conf" logoutput) || x=""
  [[ -z $x || $x == /dev/null ]] && app_edit "$danted_conf" "logging was off" danted_set logoutput "$([[ $APP_OS == linux ]] && echo stderr || echo syslog)"
  x=$(danted_get "$danted_conf" debug) && [[ $x == [1-9]* ]] && app_edit "$danted_conf" "no debug output" danted_set debug 0
  x=$(danted_get "$danted_conf" timeout.negotiate) && [[ $x == 0 ]] && app_edit "$danted_conf" "a client that never logs in is dropped" danted_set timeout.negotiate 30
  app_drop colon "$danted_conf" compatibility "clients get no ports that belong to root" if='^sameport$'

  facts=" $(danted_facts "$danted_conf" | tr '\n' ' ')"
  [[ $facts == *" loop "* && $DANTED_LOCAL != [Yy]* ]] && app_edit "$danted_conf" "clients do not reach services that only listen on this computer" danted_guard
  if [[ -n $DANTED_METHOD ]]; then
    if [[ $DANTED_METHOD =~ ^(username|pam\.username|bsdauth|gssapi)$ ]]; then
      app_together
      app_edit "$danted_conf" "clients log in (DANTED_METHOD)" danted_login "$DANTED_METHOD"
      danted_get "$danted_conf" socksmethod >/dev/null || danted_get "$danted_conf" method >/dev/null || app_edit "$danted_conf" "clients log in (DANTED_METHOD)" danted_set socksmethod "$DANTED_METHOD"
      # Only root can compare a password with the system's.
      app_edit "$danted_conf" "checking passwords needs root in that one process" danted_set user.privileged root
      app_apart
    else report "$APP_TITLE: DANTED_METHOD=\"$DANTED_METHOD\" is not one of username, pam.username, bsdauth, gssapi"; fi
  fi
  (( ${#DANTED_CLIENTS[@]} )) && app_edit "$danted_conf" "only DANTED_CLIENTS may connect" danted_nets "${DANTED_CLIENTS[@]}"
  if [[ -z $DANTED_METHOD && $facts == *" anonymous "* ]]; then
    if [[ $facts == *" open "* ]] && (( ! ${#DANTED_CLIENTS[@]} )); then
      end_warn "$APP_TITLE: an open proxy: any address may use it without a login ($danted_conf). Set DANTED_CLIENTS=(\"NETWORK/BITS\") or DANTED_METHOD=\"username\" (accounts of this computer) to what the README says"
    else report "$APP_TITLE: clients need no login (socksmethod none) - set DANTED_METHOD=\"username\" when the README wants one"; fi
  fi
  app_nowrite "$danted_conf" "only root changes the settings"
  app_commit check="danted_check" done="no root rights for clients' traffic, logging on, local services out of reach"
}

# ---------- sslh (sslh(8); 1.20 takes options, 2.x mostly a file) ----------
sslh_user() { # FILE ACCOUNT: "user:" at the top level of a libconfig file
  A=$2 awk "$web_proxy_awk"'{ L[NR] = $0; t = trim($0); sub(/^(#|\/\/).*/, "", t); if (!d && t ~ /^user[ \t]*[:=]/) at = NR; n = gsub(/[({]/, "&", t); m = gsub(/[)}]/, "&", t); d += n - m; if (!first && t != "") first = NR }
    END { for (i = 1; i <= NR; i++) { if (!at && i == first) print "user: \"" ENVIRON["A"] "\";"
      if (i == at) { l = L[i]; match(l, /user[ \t]*[:=][ \t]*/); p = substr(l, 1, RSTART + RLENGTH - 1); q = substr(l, RSTART + RLENGTH); sub(/^"[^"]*"/, "\"" ENVIRON["A"] "\"", q); print p q } else print L[i] } }' "$1"
}
sslh_syslog() { sed -E 's/^([[:space:]]*syslog_facility[[:space:]]*[:=][[:space:]]*)"none"/\1"auth"/' "$1"; }

sslh_harden() {
  local conf="" acct=sslh x opts="" text="" t
  id sslh >/dev/null 2>&1 || acct=nobody
  if [[ $APP_OS == linux ]]; then
    opts=$(app_get sh /etc/default/sslh DAEMON_OPTS) || opts=$(app_get sh /etc/conf.d/sslh DAEMON_OPTS) || opts=""
    [[ -n $opts ]] || opts=$(app_arg_get unit -F 2>/dev/null)
    x=$(sed -nE 's/.*(^|[[:space:]])(-F|--config[= ])[[:space:]]*(\/[^[:space:]"]+).*/\3/p' <<<"$opts"); [[ -n $x ]] && conf=$x
    [[ -z $opts && -z $conf ]] && conf=$(app_file /etc/sslh/sslh.cfg /etc/sslh.cfg)
  else conf=$APP_ETC/sslh.conf; fi
  if [[ -n $conf && -f $conf ]]; then
    text=$(sed -E 's,^[[:space:]]*(#|//).*,,' "$conf")
    x=$(sed -nE 's/^[[:space:]]*user[[:space:]]*[:=][[:space:]]*"([^"]*)".*/\1/p' <<<"$text" | head -1)
  elif [[ -n $opts ]]; then
    text=$(tr ' ' '\n' <<<"$opts"); x=$(app_arg_get /etc/default/sslh:DAEMON_OPTS "-u|--user") || x=""
  else report "$APP_TITLE: no settings found"; return 0; fi

  if [[ -z $x || $x == root || $x == 0 ]]; then
    if grep -qE -- '^--transparent|^[[:space:]]*transparent[[:space:]]*[:=][[:space:]]*true' <<<"$text"; then
      report "$APP_TITLE: it runs as root and passes the clients' addresses on (transparent), which needs extra rights - try --user $acct by hand"
    elif [[ -n $conf ]]; then app_edit "$conf" "gives up root after the start" sslh_user "$acct"
    else app_arg /etc/default/sslh:DAEMON_OPTS "-u|--user" "$acct" "gives up root after the start"; fi
  fi
  if [[ -n $conf ]]; then
    app_edit "$conf" "logging was off" sslh_syslog
    app_nowrite "$conf" "only root changes the settings"
  fi
  # Where it sends connections: another computer means it is a way into the network behind.
  while read -r t; do
    [[ -n $t ]] && report "$APP_TITLE: it passes connections on to another computer ($t) - check that the README asks for it"
  done < <({ if [[ -n $conf ]]; then grep -vE '^[[:space:]]*(listen|user)' <<<"$text" | sed -nE '/name:/s/.*host:[[:space:]]*"([^"]+)".*port:[[:space:]]*"([^"]+)".*/\1:\2/p'
    else sed -nE 'N;s/^--(ssh|tls|ssl|http|openvpn|tinc|xmpp|adb|socks5|anyprot)[=\n]([^\n]+).*/\2/p;D' <<<"$text"; fi; } | grep -vE '^(localhost|127\.|\[?::1|ip6-localhost|0\.0\.0\.0:)' | sort -u)
  grep -qiE -- '^--ssh|name:[[:space:]]*"ssh"' <<<"$text" && info "$APP_TITLE: SSH is reachable through its port too, and sshd sees those logins as coming from this computer: address rules in sshd_config and fail2ban do not catch them"
  app_commit done="own account, settings protected"
}

# ---------- H2O (h2o.examp1e.net/configure, 2.2 and the FreeBSD port's newer one) ----------
# The settings are YAML with keys that may come twice (listen), so these edits go by lines and indentation.
h2o_tls() { # FILE versions|ciphers
  C=$web_proxy_ciphers awk -v what="$2" "$web_proxy_awk"'
    function lead(s) { match(s, /^[ ]*/); return RLENGTH }
    { L[NR] = $0; t = $0; sub(/^[ \t]*#.*/, "", t); sub(/[ \t]#.*/, "", t); T[NR] = trim(t) }
    END { for (i = 1; i <= NR; i++) { if (T[i] == "") continue
        d = lead(L[i]); if (T[i] ~ /^- /) { k = T[i]; sub(/^-[ ]+/, "", k); d += length(T[i]) - length(k) } else k = T[i]
        if (in_ssl && d <= base) in_ssl = 0
        if (in_ssl && !(in_ssl in child)) { child[in_ssl] = i; at[i] = in_ssl }
        if (k ~ /^ssl:[ \t]*(&[^ \t]+)?$/) { in_ssl = i; base = d; continue }
        if (!in_ssl) continue
        if (k ~ /^(minimum-version|min-version)[ \t]*:/) { has[in_ssl] = 1; v = k; sub(/^[^:]*:[ \t]*/, "", v); gsub(/["\047]/, "", v)
          if (what == "versions" && v ~ /^(SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)$/) { j = index(L[i], ":"); r = substr(L[i], j + 1); sub(/[^ \t#]+/, "TLSv1.2", r); L[i] = substr(L[i], 1, j) r } }
        if (k ~ /^(maximum-version|max-version)[ \t]*:[ \t]*["\047]?(SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)["\047]?$/ && what == "versions") L[i] = OFF L[i]
        if (k ~ /^cipher-suite[ \t]*:/) { v = k; sub(/^[^:]*:[ \t]*/, "", v); if (what == "ciphers" && weak(v)) { p = L[i]; p = substr(p, 1, index(p, "cipher-suite") - 1); L[i] = p "cipher-suite: \"" ENVIRON["C"] "\"" } }
        if (k ~ /^(key-file|certificate-file|identity)[ \t]*:/) key[in_ssl] = 1
        if (k ~ /^<<[ \t]*:/) has[in_ssl] = 1 }   # it takes over the settings of another block
      for (i = 1; i <= NR; i++) { if (what == "versions" && (i in at) && (at[i] in key) && !has[at[i]]) { p = L[i]; sub(/[^ ].*$/, "", p); print p "minimum-version: TLSv1.2" } print L[i] } }' "$1"
}
h2o_status() { # FILE: a path that only shows the status page goes; one with a login or a handler in front stays
  awk "$web_proxy_awk"'function lead(s) { match(s, /^[ ]*/); return RLENGTH }
    { L[NR] = $0; t = $0; sub(/^[ \t]*#.*/, "", t); sub(/[ \t]#.*/, "", t); T[NR] = trim(t) }
    END { for (i = 1; i <= NR; i++) if (tolower(T[i]) ~ /^(- )?status[ \t]*:[ \t]*["\047]?on["\047]?$/) {
        d = lead(L[i]); a = i; while (a > 1 && (T[a] == "" || lead(L[a]) >= d)) a--
        b = i; while (b < NR && (T[b + 1] == "" || lead(L[b + 1]) >= d)) b++
        n = 0; for (j = a + 1; j <= b; j++) if (T[j] != "") n++
        if (T[a] ~ /^["\047]?\/.*:$/ && n == 1) { off[a] = 1; off[i] = 1 } }
      for (i = 1; i <= NR; i++) print (i in off ? OFF : "") L[i] }' "$1"
}
h2o_line() { # FILE REGEX NEW|-: every active line whose text matches gets the value NEW; "-": it is commented out
  R=$2 V=$3 awk "$web_proxy_awk"'{ t = trim($0); if (t !~ /^#/ && tolower(t) ~ ENVIRON["R"]) { if (ENVIRON["V"] == "-") print OFF $0; else { j = index($0, ":"); print substr($0, 1, j) " " ENVIRON["V"] } } else print }' "$1"
}

h2o_harden() {
  local conf x p text acct dir=/var/log/h2o
  if [[ $APP_OS == linux ]]; then conf=$(app_get sh /etc/default/h2o CONFIG) || conf=$(web_proxy_unit_env CONFIG) || conf=/etc/h2o/h2o.conf; acct=debian-h2o
  else conf=$(web_proxy_rc h2o_config) || conf=$APP_ETC/h2o/h2o.conf; acct=www; fi
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return 0; }
  id "$acct" >/dev/null 2>&1 || acct=nobody; text=$(web_proxy_active "$conf"); h2o_conf=$conf

  # Without the key it changes to nobody by itself.
  app_edit "$conf" "gives up root after the start" h2o_line '^user[ \t]*:[ \t]*["\047]?(root|0)["\047]?$' "$acct"
  app_edit "$conf" "no old TLS versions" h2o_tls versions
  app_edit "$conf" "no weak ciphers" h2o_tls ciphers
  [[ $H2O_STATUS == [Yy]* ]] || app_edit "$conf" "everyone could see the status page" h2o_status
  app_edit "$conf" "no debug page" h2o_line '^(- )?http2-debug-state[ \t]*:' -
  app_edit "$conf" "nobody watches other people's requests over the web" h2o_line '^(- )?h2olog[ \t]*:[ \t]*["\047]?(on|appdata)' OFF
  app_edit "$conf" "private keys stay in a process of their own" h2o_line '^neverbleed[ \t]*:[ \t]*["\047]?off' -
  [[ $H2O_LISTING == [Nn]* ]] && app_edit "$conf" "no folder listings" h2o_line '^(- )?file\.dirlisting[ \t]*:[ \t]*["\047]?on' OFF
  if [[ -d $dir ]]; then
    app_edit "$conf" "logging was off" h2o_line '^access-log[ \t]*:[ \t]*["\047]?/dev/null' "$dir/access.log"
    app_edit "$conf" "logging was off" h2o_line '^error-log[ \t]*:[ \t]*["\047]?/dev/null' "$dir/error.log"
    grep -qE '^[[:space:]-]*access-log[[:space:]]*:' <<<"$text" || app_set yaml "$conf" access-log "$dir/access.log" "logging was off"
  elif ! grep -qE '^[[:space:]-]*access-log[[:space:]]*:[[:space:]]*[^/[:space:]]|access-log[[:space:]]*:[[:space:]]*/[^d]' <<<"$text"; then report "$APP_TITLE: no requests are logged - make $dir and add to $conf: access-log: $dir/access.log"; fi

  grep -qE '\{.*(minimum-version|min-version)[[:space:]]*:[[:space:]]*"?(SSLv|TLSv1(\.[01])?"?[[:space:],}])' <<<"$text" && report "$APP_TITLE: an ssl setting written in one line in $conf allows old TLS versions - set minimum-version: TLSv1.2 there"
  [[ $H2O_LISTING != [Nn]* ]] && grep -qiE '^[[:space:]-]*file\.dirlisting[[:space:]]*:[[:space:]]*"?on' <<<"$text" && report "$APP_TITLE: folder listings are on (file.dirlisting in $conf) - set H2O_LISTING=\"no\" when the README does not want them"
  while read -r x; do web_proxy_open_dir "$x" && end_warn "$APP_TITLE: $conf shows the folder $x of the system on the web (file.dir) - set it to the website's own folder"; done < <(sed -nE "s/^[[:space:]-]*file\.dir[[:space:]]*:[[:space:]]*[\"']?([^\"'[:space:]]+).*/\1/p" <<<"$text")
  grep -qiE '^[[:space:]-]*reproxy[[:space:]]*:[[:space:]]*"?on' <<<"$text" && report "$APP_TITLE: 'reproxy: ON' in $conf: the programs behind it can send it to any address - turn it off when the README's application does not use X-Reproxy-URL"
  grep -qiE '^[[:space:]-]*proxy\.ssl\.verify-peer[[:space:]]*:[[:space:]]*"?off' <<<"$text" && report "$APP_TITLE: certificates of the servers behind it are not checked (proxy.ssl.verify-peer: OFF in $conf)"
  if grep -qE '^[[:space:]-]*proxy\.connect[[:space:]]*:' <<<"$text" && grep -qE '"\+\*|\+0\.0\.0\.0/0' <<<"$text"; then end_warn "$APP_TITLE: proxy.connect in $conf lets everyone use it as a proxy to any address"; fi
  # Commands: a log piped into a program, programs behind fastcgi.spawn, Ruby files.
  while read -r x; do web_proxy_program "$x" "a log setting in $conf"; done < <(sed -nE "s/^[[:space:]-]*(access|error)-log[[:space:]]*:[[:space:]]*[\"']?\|[[:space:]]*([^[:space:]\"']+).*/\2/p" <<<"$text" | sort -u)
  while read -r x; do for p in $x; do [[ $p == *=* || $p == exec ]] && continue; web_proxy_program "$p" "fastcgi.spawn in $conf"; break; done; done < <(sed -nE "s/^[[:space:]-]*(fastcgi\.spawn|command)[[:space:]]*:[[:space:]]*[\"']?([^\"']+).*/\2/p" <<<"$text" | sort -u)
  while read -r x; do web_proxy_program "$x" "mruby.handler-file in $conf"; done < <(sed -nE "s/^[[:space:]-]*mruby\.handler-file[[:space:]]*:[[:space:]]*[\"']?([^\"'[:space:]]+).*/\1/p" <<<"$text" | sort -u)
  while read -r x; do web_proxy_key "$x"; done < <(sed -nE "s/^[[:space:]-]*key-file[[:space:]]*:[[:space:]]*[\"']?([^\"'[:space:]]+).*/\1/p" <<<"$text" | sort -u)
  app_nowrite "$conf" "only root changes the settings"
  app_commit check="h2o -t -c $conf" done="own account, no old TLS, no status page, logging on"
}
