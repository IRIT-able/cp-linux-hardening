#!/usr/bin/env bash
# lib/apps/bsd-dns.sh - time, name and console servers. On FreeBSD: chrony, NSD, BIND, dnsmasq, the PowerDNS Recursor (on
# Linux its version 5 too) and Tor, which 50-services.sh and 110-apps-desktop.sh do on Linux; the rules are the same ones (chrony_stream, nsd_conf_stream,
# dnsmasq_stream, pdns_recursor_stream and torrc_stream of lib/common.sh) and so are the options. On both systems: vnStat,
# dnscrypt-proxy and conserver.
# Common to all: not root, control ports and status pages on this machine only, a server that answers everyone answers
# the private networks or the README's, no version, logging on, settings and their folder not writable by others,
# passwords and keys private. Left with a REPORT: forwarders and other servers the README has to name, scripts.
# CHRONY_FIX, NSD_FIX, BIND_HARDEN, DNSMASQ_FIX, PDNS_FIX, TOR_FIX, VNSTAT_FIX, DNSCRYPT_PROXY_FIX, CONSERVER_FIX: "no" only reports.

app_opt_list CHRONY_ALLOW; app_opt_list CHRONY_SERVERS; app_opt CHRONY_LOCAL_KEEP "no"

app_opt_list NSD_SECONDARIES         # the README's other name servers: only they may copy the zones (provide-xfr)
app_opt NSD_REMOTE_CONTROL "no"      # yes: nsd-control is used from other machines
app_opt NSD_DNSTAP "no"              # yes: the README sends a copy of every query to a collector (dnstap)
app_opt_list BIND_ZONES_KEEP
app_opt BIND_RECURSION ""            # "no": the README's name server only answers for its own zones
app_opt_list BIND_RECURSION_ALLOW    # networks that may ask it about everything else (empty: the private ones, when it was open to all)
app_opt_list BIND_FORWARDERS         # the README's forwarders: the ones in options { }
app_opt BIND_RATE_LIMIT ""           # the README's answers a second for one client (rate-limit, responses-per-second)
app_opt BIND_REMOTE_CONTROL "no"     # yes: rndc is used from other machines
app_opt DNSMASQ_TFTP_ROOT ""; app_opt_list DNSMASQ_SERVERS
app_opt DNSMASQ_LOCAL_SERVICE "yes"  # no: the README lets machines outside this server's own networks ask it (only matters without interface= and listen-address=)
app_opt PDNS_ALLOW_FROM ""; app_opt PDNS_WEBSERVER "no"; app_opt_list PDNS_FORWARD_KEEP; app_opt PDNS_DNSSEC ""
app_opt PDNS_MAX_TCP_CLIENTS ""; app_opt PDNS_MAX_CACHE_TTL ""; app_opt PDNS_MAX_NEGATIVE_TTL ""; app_opt PDNS_UDP_TRUNCATION ""; app_opt PDNS_SPOOF_NEARMISS ""
app_opt DNSCRYPT_UI_PASSWORD ""      # password of dnscrypt-proxy's status page when it has none or a well-known one (empty: a new one)
app_opt_list CONSERVER_TRUSTED       # hosts and networks that reach conserver's consoles without a password (empty: this machine)
app_opt_list TOR_SOCKS_ALLOW; app_opt TOR_HTTP_TUNNEL "no"; app_opt TOR_BRIDGES "no"; app_opt TOR_SAFESOCKS "yes"
app_opt TOR_EXIT "no"                # yes: the README wants this relay to be a way out of the Tor network (ExitPolicy accept)

app_register chrony "chrony" have="chronyd" rc="chronyd" names="chronyd" os=freebsd
app_register nsd "NSD" have="nsd" rc="nsd" os=freebsd
app_register named "BIND" have="named /usr/local/sbin/named" rc="named" names="bind bind9 bind9[0-9]* bind9-server" switch=BIND_HARDEN os=freebsd
app_register dnsmasq "dnsmasq" have="dnsmasq" rc="dnsmasq" os=freebsd
# Linux: only the YAML settings of version 5; 50-services.sh does the key=value ones.
pdns_recursor_os=freebsd; [[ $APP_OS == linux ]] && command -v pdns_recursor >/dev/null && recursor_yml /etc/powerdns >/dev/null && pdns_recursor_os=linux
app_register pdns-recursor "PowerDNS Recursor" have="pdns_recursor" rc="pdns_recursor" unit="pdns-recursor" names="powerdns-recursor pdns_recursor recursor" switch=PDNS_FIX os=$pdns_recursor_os
app_register vnstat "vnStat" have="vnstatd" unit="vnstat" rc="vnstat" names="vnstatd"
app_register dnscrypt-proxy "dnscrypt-proxy" have="dnscrypt-proxy" unit="dnscrypt-proxy" rc="dnscrypt-proxy" names="dnscrypt-proxy2 dnscrypt"
app_register conserver "conserver" have="conserver /usr/local/sbin/conserver" unit="conserver-server" rc="conserver" names="conserver-com conserver-server"
app_register tor "Tor" have="tor" rc="tor" always=yes os=freebsd

# ---------- shared ----------
bsd_dns_rc() { local v=""; [[ $APP_OS == freebsd ]] && v=$(_app_rc_get "$1" 2>/dev/null); echo "${v:-$2}"; }   # variable of rc.conf, its default
bsd_dns_chmod() { chmod "$2" "$1"; }
bsd_dns_unchmod() { chmod "$3" "$1"; }
BSD_DNS_SET=()   # folders whose rights a step of its own has set already
# A folder of the program: the rights in MASK go away (app_nowrite and app_secret are for files). Where root owns it
# and the group is the service's own, the group keeps its rights.
bsd_dns_dir() { # folder mask account "why"
  local k=$2 d; d=$(_app_real "$1"); in_list "$d" "${BSD_DNS_SET[@]}" && return 0; [[ -d $d ]] && ! is_protected_path "$d" && ! _app_shared "$d" || return 0
  [[ -n $3 && $(_app_fowner "$d") != "$3" ]] && ! in_list "$1" "${BSD_DNS_GIVEN[@]}" && [[ $(_app_fgroup "$d") == "$(id -gn "$3" 2>/dev/null)" ]] && k=$(printf '%o' $(( 8#$k & 8#707 )))
  bsd_dns_mode "$d" "$k" "$4"
}
bsd_dns_mode() { # path mask "why": also for a database the program is writing to, which app_nowrite would copy
  local m n; m=$(_app_fmode "$1"); (( 8#${m:-0} & 8#$2 )) || return 0
  n=$(printf '%o' $(( 8#$m & ~8#$2 ))); app_do "$1: mode $m -> $n ($3)" bsd_dns_chmod bsd_dns_unchmod "$1" "$n" "$m"
}
bsd_dns_as() { # account test-option path: may the account read (-r), write (-w) or enter (-x) it?
  if command -v runuser >/dev/null; then runuser -u "$1" -- test "$2" "$3"; else su -m "$1" -c "test $2 '$3'" >/dev/null 2>&1; fi; }
bsd_dns_root() { [[ $1 == root || $1 == toor || $1 == 0 || $1 == root[:.]* || $1 == 0[:.]* ]]; }   # an account that is root
bsd_dns_wide() { [[ $1 =~ ^(0(\.0)*/[0-7]|0\.0\.0\.0|[0-9a-fA-F:]*::/[0-6]|any|all|\*)$ ]]; }   # a network that means everyone
bsd_dns_public() { [[ $1 =~ ^[0-9a-fA-F.:]+$ && $1 == *[.:]* ]] && ! [[ ${1,,} =~ ^(0\.|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1?$|f[cd]|fe[89ab]) ]]; }   # an address outside
# A private key, readable for ACCOUNT. One outside of the program's own folder may be shared with a web or mail server.
bsd_dns_key() { # file account folder "why"
  [[ -f $1 ]] || return 0
  if [[ $1 == "$3"/* ]]; then app_secret "$1" "$2" "$4"
  elif (( 8#$(_app_fmode "$1") & 7 )); then report "$APP_TITLE: everyone can read the private key $1. Another program may use it too, so it is left: close it (chmod o=) and see that both still can read it"; fi
}
# Files the program could read as root and its own account cannot: opened for the account's group.
bsd_dns_letread() { chgrp "$2" "$1" && chmod g+r "$1"; }   # file group mode owner:group
bsd_dns_letread_undo() { chown "$4" "$1" && chmod "$3" "$1"; }
bsd_dns_letwrite() { chgrp "$2" "$1" && chmod "$3" "$1"; }   # folder group new-mode mode owner:group
bsd_dns_letwrite_undo() { chown "$5" "$1" && chmod "$4" "$1"; }
bsd_dns_readable() { # account file... ; 1 when a folder is in the way (with a report)
  local a=$1 f bad=0; shift
  for f; do
    f=$(_app_real "$f"); [[ -f $f ]] && ! bsd_dns_as "$a" -r "$f" || continue
    if bsd_dns_as "$a" -x "${f%/*}"; then app_do "$f can be read by the account $a" bsd_dns_letread bsd_dns_letread_undo "$f" "$(id -gn "$a")" "$(_app_fmode "$f")" "$(_app_fowner "$f"):$(_app_fgroup "$f")"
    else report "$APP_TITLE: its own account $a cannot get to $f - let it into ${f%/*}, then run this again"; bad=1; fi
  done; return $bad
}
# From root to an account of its own: what root wrote there goes to ACCOUNT. The service is stopped before the restart, because
# many write their state as they end, once more as root. Exactly those files go back when it does not come up.
BSD_DNS_GIVEN=()
bsd_dns_own() { BSD_DNS_GIVEN+=("${@:2}"); app_do "what it wrote as root belongs to $1" bsd_dns_give bsd_dns_give_undo "$@"; }   # account folder|file...
bsd_dns_roots() { # folder|file... : what root owns there, in a list for the way back
  local d; for d; do [[ -e $d ]] && ! { [[ -d $d ]] && _app_shared "$d"; } && find -H "$d" -user root -print0; done >>"$_APP_T/given"; return 0; }
bsd_dns_give() { # account folder|file...
  local p q i; : >"$_APP_T/given"
  # Settings its own test refuses all go back without a restart: a server that still runs with what it read before somebody
  # broke the file must not have been stopped here.
  bsd_dns_roots "${@:2}"; _app_chown "$@"
  if [[ -n $_APP_CHECK ]]; then _app_try "$_APP_CHECK"; q=$?; (( q == 0 || q == 127 )) || return 0; fi
  p=$(_app_pids "${APP_UNITS[@]}" | tr '\n' ' ')
  for i in "${APP_UNITS[@]}"; do _app_running "$i" && _app_limit service "$i" onestop; done
  # shellcheck disable=SC2086
  for i in 1 2 3 4 5 6 7 8 9 10; do q=""; for q in $p; do kill -0 "$q" 2>/dev/null && break; q=""; done; [[ -z $q ]] && break; (( i == 5 )) && kill $p 2>/dev/null; sleep 1; done
  bsd_dns_roots "${@:2}"; _app_chown "$@"
}
bsd_dns_give_undo() { if [[ -s $_APP_T/given ]]; then xargs -0 chown -h root <"$_APP_T/given"; fi; return 0; }
bsd_dns_add() { awk '{ print }' "$1"; printf '%s\n' "${@:2}"; }   # file line... ; awk ends a last line that has no line end
# A question to the running server: 0 when it answers without an error. As app_commit's probe it only counts when the
# server answered before, and when the machine has a program to ask with.
bsd_dns_ask() { # address port name type
  local o=""
  if command -v dig >/dev/null; then o=$(dig +time=3 +tries=1 -p "$2" "@$1" "$3" "$4" 2>/dev/null)
  elif command -v drill >/dev/null; then o=$(timeout 6 drill -p "$2" "$3" "@$1" "$4" 2>/dev/null)
  else return 1; fi
  grep -qE '(status|rcode): NOERROR' <<<"$o"
}
# These servers send their questions from UDP ports they pick at random, 1024 and up. The loader would miss those after the
# restart and put everything back, so a high UDP port only counts when the settings name it (with BSD_DNS_TCP, a high TCP port
# too). Every hardener has a shell of its own: this changes the loader's function for this program alone.
BSD_DNS_FILES=()
bsd_dns_ports() { # settings files...
  BSD_DNS_FILES=("$@"); declare -F bsd_dns_ports_lib >/dev/null || eval "bsd_dns_ports_lib$(declare -f _app_ports | sed '1s/^_app_ports//')"
  _app_ports() { local p; bsd_dns_ports_lib "$@" | while IFS= read -r p; do
    [[ $p == udp* || -n ${BSD_DNS_TCP:-} ]] && (( ${p#*/} >= 1024 )) && ! cat "${BSD_DNS_FILES[@]}" 2>/dev/null | grep -w -- "${p#*/}" >/dev/null && continue
    echo "$p"; done; }
}

# Settings made of statements, "word ... { ... };": named.conf and conserver.cf. Works on words, so comments, quotes,
# blocks on one line or over many, and everything it does not change stay as they are.
# bsd_dns_block KIND(named|conserver) FILE dump                 -> "path<TAB>value" for each statement. A path has the first word of
#                                                                  every statement around it, blocks with their name: options>recursion,
#                                                                  zone corp.test>type, options>allow-query>any
#   set PATH-REGEX VALUE            the words behind the first one become VALUE
#   first PATH-REGEX VALUE          only the word behind the first one
#   text PATH-REGEX TEXT VALUE      the whole statement with exactly this value becomes TEXT
#   swap PATH-REGEX WORDS           entries of a list become WORDS ("a; b"), once for each list; WORDS "none": only when nothing
#                                   else is in the list, otherwise the entry just goes
#   del PATH-REGEX VALUE-REGEX WHY  statement commented out
#   into PATH-REGEX TEXT            TEXT as the first statement of the first such block; a missing "options" block is made
# _BX=PATH: the file is included inside that block, and every path in it starts there.
bsd_dns_block() {
  _BO=$3 _BP=${4:-} _BV=${5:-} _BW=${6:-} LC_ALL=C awk '
    function tok(t, c) { T[++N] = t; if (c) { X[++M] = N; ATX[N] = M } }
    function bare(t) { gsub(/"/, "", t); return t }
    { line = $0
      while (line != "") {
        if (inc) { p = index(line, "*/"); if (!p) { tok(line, 0); line = "" } else { tok(substr(line, 1, p + 1), 0); line = substr(line, p + 2); inc = 0 } continue }
        if (match(line, /^[ \t\r]+/)) { tok(substr(line, 1, RLENGTH), 0); line = substr(line, RLENGTH + 1); continue }
        c = substr(line, 1, 1); d = substr(line, 1, 2)
        if (c == "#" || (named && d == "//")) { tok(line, 0); break }
        if (named && d == "/*") { tok(d, 0); line = substr(line, 3); inc = 1; continue }
        if (c == "{" || c == "}" || c == ";") { tok(c, 1); line = substr(line, 2); continue }
        if (c == "\"") { for (i = 2; i <= length(line); i++) { d = substr(line, i, 1); if (d == "\\") i++; else if (d == "\"") break } n = i }
        else { for (n = 1; n < length(line); n++) { d = substr(line, n + 1, 1); if (d == "\\" && !named) { n++; continue } if (d ~ /[ \t\r{};"#]/) break; if (named && substr(line, n + 1, 2) ~ /^\/[\/*]$/) break } }
        tok(substr(line, 1, n), 1); line = substr(line, n + 1) }
      tok("\n", 0) }
    BEGIN { PX = ENVIRON["_BX"]; OP = ENVIRON["_BO"]; RE = ENVIRON["_BP"]; V = ENVIRON["_BV"]; W = ENVIRON["_BW"] }
    function new(j) { cur = ++NS; SB[cur] = j; UP[cur] = top; KEY[cur] = T[X[j]] == "{" ? "{" : bare(T[X[j]]); if (UP[cur] == 0 || KEY[cur] ~ /^[A-Za-z-]+$/) KEY[cur] = tolower(KEY[cur]) }
    # "forwarders port 53 { ... }": those words belong to the list, they are no name
    function comp(s,   n) { n = NAME[s]; if (!BO[s] || n == "" || (named && n ~ /^(port|transport|source|source-v6|tls|dscp)( |$)/)) return KEY[s]; if (named) sub(/ .*/, "", n); return KEY[s] " " n }
    function path(s) { return UP[s] ? path(UP[s]) ">" comp(s) : (PX == "" ? comp(s) : PX ">" comp(s)) }
    function last(s) { return SE[s] ? SE[s] : M }
    function val(s,   j, v, e) { e = last(s); if (T[X[e]] == ";") e--; for (j = SB[s] + 1; j <= e; j++) v = v (v == "" ? "" : " ") T[X[j]]; return v }
    function wipe(a, b,   i) { for (i = a; i <= b; i++) { if (T[i] == "\n") continue; T[i] = "" } }
    END {
      top = 0; cur = 0
      for (j = 1; j <= M; j++) { t = T[X[j]]
        if (t == "{") { if (!cur) new(j); if (!BO[cur]) BO[cur] = j; ST[++sp] = cur; top = cur; cur = 0 }
        else if (t == "}") { if (cur) SE[cur] = j - 1; if (!sp) continue; cur = ST[sp--]; top = sp ? ST[sp] : 0; if (!BC[cur]) BC[cur] = j; if (!named) { SE[cur] = j; cur = 0 } }
        else if (t == ";") { if (cur) SE[cur] = j; cur = 0 }
        else if (!cur) new(j)
        else if (!BO[cur]) NAME[cur] = NAME[cur] (NAME[cur] == "" ? "" : " ") bare(t) }
      if (OP == "dump") { for (s = 1; s <= NS; s++) if (KEY[s] != "{") print path(s) "\t" val(s); exit 0 }
      if (OP == "into") {
        for (s = 1; s <= NS; s++) if (BO[s] && path(s) ~ RE) break
        if (s <= NS) { i = X[BO[s]]; T[i] = T[i] "\n\t" V }
        else if (named) tail = "\noptions {\n\t" V "\n};\n" }
      else for (s = 1; s <= NS; s++) { if (path(s) !~ RE) continue
        a = X[SB[s]]; e = last(s); b = X[e]
        if (OP == "text") { if (val(s) != W) continue; if (T[b] == ";") b = X[e - 1]; for (i = a; i <= b; i++) T[i] = ""; T[a] = V }
        else if (OP == "set" || OP == "first") {
          if (T[b] == ";") b = X[e - 1]; if (OP == "first") b = X[SB[s] + 1]
          if (b > a) { wipe(a + 1, b); for (i = a + 1; i <= b; i++) if (T[i] == "\n") T[i] = "" }
          T[a] = T[a] " " V }
        else if (OP == "swap") {
          if (BO[s]) continue; u = UP[s]
          if (!(u in REST)) { REST[u] = 0; for (q = 1; q <= NS; q++) if (UP[q] == u && path(q) !~ RE) REST[u]++ }
          if (DONE[u]++ || (V == "none" && REST[u])) wipe(a, b); else T[a] = V }
        else if (OP == "del") {
          v = val(s); if (V != "" && tolower(v) !~ V) continue
          note = KEY[s] " " v; if (T[b] == ";") note = note ";"
          wipe(a, b); for (i = a; i <= b; i++) if (T[i] == "\n") T[i] = ""
          for (i = b + 1; i < N && T[i] != "\n"; i++) ; T[i] = "\n# disabled by cp scripts (" W "): " note T[i] } }
      for (i = 1; i <= N; i++) printf "%s", T[i]
      printf "%s", tail }
  ' named=$([[ $1 == named ]] && echo 1 || echo 0) "$2"
}
# bsd_dns_facts KIND: "file<TAB>path<TAB>value" of every file, with the changes collected so far
declare -A NAMED_IN=()   # file -> the block of named.conf it is included in ("options"), for those that are
bsd_dns_facts() { local f; for f in "${_APP_LAYERS[@]}"; do _BX=${NAMED_IN[$f]:-} bsd_dns_block "$1" "$(_app_now "$f")" dump | F=$f awk '{ print ENVIRON["F"] "\t" $0 }'; done; }

# ---------- chrony (chrony.conf(5)) ----------
# The files chronyd reads: the main one and what its include, confdir and sourcedir lines name.
chrony_files() { # file
  local q=("$1") f k v seen=" "
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while read -r k v; do
      case $k in
        include) for k in $v; do q+=("$k"); done ;;
        confdir) for k in $v; do for k in "$k"/*.conf; do q+=("$k"); done; done ;;
        sourcedir) for k in $v; do for k in "$k"/*.sources; do q+=("$k"); done; done ;;
      esac
    done < <(awk '{ k = tolower($1) } k == "include" || k == "confdir" || k == "sourcedir" { $1 = k; print }' "$f")
  done
}
chrony_words() { awk -v k="$1" 'tolower($1) == k { $1 = ""; sub(/^ /, ""); print }' "${_APP_LAYERS[@]}"; }   # directive -> its values in every file
chrony_harden() {
  local conf f x a=ntpd k h open allow miss=() v flags
  conf=$(bsd_dns_rc chronyd_config "$APP_ETC/chrony.conf"); [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  id chronyd >/dev/null 2>&1 && a=chronyd   # the port's account; built without its USER option it is the base system's ntpd
  mapfile -t k < <(chrony_files "$conf"); app_layers "${k[@]}"

  # Every "allow" line, and those that mean every address ("allow", "allow all", "allow 0/0").
  read -r allow open < <(awk 'tolower($1) == "allow" { n++; a = $2; if (tolower(a) == "all") a = NF > 2 ? $3 : ""; if (a == "" || a ~ /^0(\.0)*\/[0-7]$/ || a ~ /^::0?\/[0-6]$/) o++ } END { print n + 0, o + 0 }' "${_APP_LAYERS[@]}")
  if (( open && ! ${#CHRONY_ALLOW[@]} )); then report "$APP_TITLE: it answers every address (allow all) - set CHRONY_ALLOW to the README's networks"; fi
  if (( ${#CHRONY_SERVERS[@]} == 0 )); then
    for k in server pool peer; do while read -r h _; do [[ $h != *pool.ntp.org ]] && { bsd_dns_public "$h" || [[ $h == *[g-zG-Z]*.* ]]; } && report "$APP_TITLE: $k $h - if the README does not name it, list the README's servers in CHRONY_SERVERS"; done < <(chrony_words $k); done
  fi
  # The README's own servers that no file names yet: without them, taking the others out would leave no source.
  for h in "${CHRONY_SERVERS[@]}"; do awk -v h="$h" 'tolower($1) ~ /^(server|pool|peer)$/ && $2 == h { f = 1 } END { exit !f }' "${_APP_LAYERS[@]}" || miss+=("$([[ $h == *pool.ntp.org ]] && echo pool || echo server) $h iburst"); done
  app_together
  x=$(app_arg_get rc:chronyd_flags -u) || x=$(chrony_words user | tail -1)
  # another account that is not root was somebody's choice, and owns the state: it stays
  if [[ -n $x ]] && ! bsd_dns_root "$x" && id "$x" >/dev/null 2>&1; then a=$x; fi
  bsd_dns_root "${x:-$a}" && bsd_dns_own "$a" /var/db/chrony /var/run/chrony $({ chrony_words driftfile; chrony_words logdir; chrony_words dumpdir; chrony_words ntsdumpdir; } | sort -u)
  app_arg_drop rc:chronyd_flags -u "chronyd gives up root" value if='^(root|toor|0)$'
  for f in "${_APP_LAYERS[@]}"; do
    app_edit "$f" "own account, chronyc from here only, no local clock, clients recorded, README networks and servers" chrony_stream "$a"
    if [[ $f == "$conf" ]] && (( ${#miss[@]} )); then app_edit "$f" "the README's time servers" bsd_dns_add "${miss[@]}"; fi
  done
  app_apart
  for f in "${_APP_LAYERS[@]}"; do app_nowrite "$f" "it decides which clock is believed"; done
  # Without a limit an NTP server sends an answer to every packet, also to a forged address.
  if (( allow )) && [[ -z $(awk 'tolower($1) == "ratelimit"' "${_APP_LAYERS[@]}") ]]; then
    app_edit "$conf" "a client that asks too often gets fewer answers" bsd_dns_add "ratelimit interval 1 burst 16"; fi
  while read -r k; do
    [[ -f $k ]] || continue
    app_secret "$k" "$a" "it holds the keys of the time servers"
    while read -r h v; do app_weak_password "$v" && report "$APP_TITLE: key $h in $k is weak - choose a long one on both sides"; done < <(awk '!/^[ \t]*[#;!%]/ && NF > 1 { v = $NF; sub(/^(ASCII|HEX):/, "", v); print $1, v }' "$k")
  done < <(chrony_words keyfile)
  bsd_dns_dir "${conf%/*}" 022 "" "others could change the settings"
  while read -r k; do [[ -f $k ]] && k=${k%/*}; bsd_dns_dir "$k" 022 "$a" "others could change its state or its log"; done < <({ echo /var/db/chrony; chrony_words driftfile | sed 's,/[^/]*$,,'; chrony_words logdir; chrony_words dumpdir; chrony_words ntsdumpdir; } | sort -u)
  flags=$(_app_rc_get chronyd_flags 2>/dev/null)
  [[ " $flags " == *" -x "* ]] && report "$APP_TITLE: chronyd_flags has -x: it does not set the clock of this machine"
  app_commit check="chronyd -p -f $conf" done="own account, chronyc only from here, no local clock, no allow-all, settings only root changes"
}

# ---------- NSD (nsd.conf(5)) ----------
# nsd_wrap FILE "SECONDARIES" REMOTE: what nsd_conf_stream does not know, then nsd_conf_stream.
#  - with the README's secondaries, provide-xfr lines for everybody
#    become theirs and those for others go;
#  - remote control on this machine only, unless REMOTE is yes; a logfile that is /dev/null and a rate limit of 0 go;
#  - "verifier:" programs that no package installed (BAD) go;
#  - dnstap (a copy of every query to another program) off unless DNSTAP is yes;
#  - an include: of a file outside DIR (its own folder: a data folder its account may write, a home) goes.
nsd_wrap() {
  # the control port (control-port, 8952) open in the config: control-interface stays (listen_stays)
  local nr=$3 np; np=$(nsd_lines "$1" | sed -nE 's/^[[:space:]]*control-port:[[:space:]]*"?([0-9]+).*/\1/p' | tail -1)
  [[ $nr == yes ]] || ! grep -qE '^[[:space:]]*control-interface:' "$1" || ! STDERR=1 listen_stays "NSD remote control" "${np:-8952}" control-interface || nr=yes
  nsd_lines "$1" | _NS=$2 _NR=$nr _NB=" $4 " _ND=$5 _NE=$6 awk '
    function every(a) { return a ~ /^(0\.0\.0\.0|::0?)(\/0|&0\.0\.0\.0)$/ || a == "0.0.0.0-255.255.255.255" }
    function off(why) { print "# disabled by cp scripts (" why "): " $0 }
    BEGIN { ns = split(ENVIRON["_NS"], S, " "); for (i = 1; i <= ns; i++) IS[S[i]] = 1 }
    /^[ \t]*(#|$)/ { print; next }
    { k = $0; sub(/:.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v); gsub(/^"|"?[ \t\r]*$/, "", v); ind = $0; sub(/[^ \t].*/, "", ind) }
    /^[ \t]*[a-z-]+[ \t]*:[ \t]*(#.*)?$/ && k ~ /^(server|zone|pattern|key|remote-control|verify|tls-auth|dnstap|cookie)$/ { if (k == "zone" || k == "pattern") delete PUT; print; next }
    k == "logfile" && v == "/dev/null" { off("nothing was logged"); next }
    (k == "rrl-ratelimit" || k == "rrl-whitelist-ratelimit") && v ~ /^0+$/ { off("no limit at all"); next }
    k == "control-interface" && ENVIRON["_NR"] != "yes" && v !~ /^(127\.|::1(@|$)|\/|lo[0-9]*$)/ { p = ""; if (match(v, /@[0-9]+$/)) p = substr(v, RSTART); off("remote control from this machine only"); if (!ctl++) print ind "control-interface: 127.0.0.1" p; next }
    k == "verifier" { p = v; sub(/[ \t].*/, "", p); gsub(/"/, "", p); if (index(ENVIRON["_NB"], " " p " ")) { off("a program from no package"); next } }
    k == "dnstap-enable" && tolower(v) == "yes" && ENVIRON["_ND"] != "yes" { off("a copy of every query went to another program"); print ind "dnstap-enable: no"; next }
    k == "include" && ENVIRON["_NE"] != "" && v ~ /^\// && index(v, ENVIRON["_NE"] "/") != 1 { off("settings from outside " ENVIRON["_NE"]); next }
    # "provide-xfr: [AXFR|UDP] address key|NOKEY|BLOCKED [tls-auth]"; a range may have had the wanted servers in it
    k == "provide-xfr" && ns { n = split(v, a, /[ \t]+/); i = (a[1] == "AXFR" || a[1] == "UDP") ? 2 : 1; q = a[i]; sub(/[@].*/, "", q); w = a[i + 1]; for (i += 2; i <= n; i++) w = w " " a[i]
      if (w != "BLOCKED" && !(q in IS) && q !~ /^(127\.|::1$)/) { off("the README names who may copy the zones")
        if (every(q) || q ~ /[\/&]/ || q ~ /[0-9a-f]-[0-9a-f]/) for (i = 1; i <= ns; i++) if (!((S[i], w) in PUT)) { PUT[S[i], w] = 1; print ind "provide-xfr: " S[i] " " w }
        next } }
    { print }' >"$_APP_T/nsd.wrap" && nsd_conf_stream "$_APP_T/nsd.wrap"
}
NSD_READ=()   # the files as nsd_lines has them, to read values from
nsd_value() { # key -> its values in every file, one a line
  awk -v k="$1" '/^[ \t]*#/ { next } { t = $0; sub(/^[ \t]*(server[ \t]*:[ \t]*)?/, "", t); if (index(t, k ":") != 1) next; sub(/^[^:]*:[ \t]*/, "", t); sub(/[ \t]+#.*$/, "", t); gsub(/^"|"?[ \t\r]*$/, "", t); print t }' "${NSD_READ[@]}"; }
nsd_harden() {
  local conf p v f x bad="" srv="" add=() zones=() zd flagroot=0
  x=$(app_arg_get rc:nsd_flags -u) && bsd_dns_root "$x" && flagroot=1
  # Each profile of rc.conf is a server of its own.
  for p in "" $(bsd_dns_rc nsd_profiles ""); do
    if [[ -z $p ]]; then conf=$(bsd_dns_rc nsd_config "$APP_ETC/nsd/nsd.conf"); else conf=$(bsd_dns_rc "nsd_${p//-/_}_config" "$APP_ETC/nsd/nsd-$p.conf"); fi
    [[ -f $conf ]] || { [[ -n $p ]] || (( $(bsd_dns_rc nsd_profiles "" | wc -w) )) || report "$APP_TITLE: no settings file $conf"; continue; }
    bad=""; srv=""; add=(); zones=()
    mapfile -t x < <(nsd_conf_files "$conf"); app_layers "${x[@]}"
    NSD_READ=(); for x in "${_APP_LAYERS[@]}"; do NSD_READ+=("$_APP_T/nsd.${#NSD_READ[@]}"); nsd_lines "$x" >"${NSD_READ[${#NSD_READ[@]}-1]}"; done
    while read -r x _; do [[ $x == /* ]] && ! is_pkg_file "$x" && bad+="$x "; done < <(nsd_value verifier)
    # It wrote its state as root, and may be the only one who can read the zones: with its own account it would not start
    # or answer SERVFAIL, so both are looked at first.
    x=$(nsd_value username | tail -1); [[ -z $x && -n $(grep -hE '^[[:space:]]*username[[:space:]]*:' "${NSD_READ[@]}") ]] && x=root
    (( flagroot )) && x=root   # the command line overrules the file
    app_together
    if bsd_dns_root "$x"; then
      zd=$(nsd_value zonesdir | tail -1); zd=${zd:-$APP_ETC/nsd}
      while IFS= read -r x; do [[ $x == /* ]] || x=$zd/$x; zones+=("$x"); done < <(nsd_zone_files "${NSD_READ[@]}")
      if ! bsd_dns_readable nsd "${zones[@]}"; then app_apart; continue; fi
      x=(/var/db/nsd /var/run/nsd); while IFS= read -r f; do [[ -n $f ]] && x+=("$f"); done < <(nsd_value xfrdfile; nsd_value zonelistfile; nsd_value database; nsd_value logfile; nsd_value cookie-secret-file)
      bsd_dns_own nsd "${x[@]}"
      app_arg_drop rc:nsd_flags -u "nsd gives up root" value if='^(root|toor|0)([.:].*)?$'
    fi
    # -n (TCP connections) and -N (server processes) on the command line overrule tcp-count and server-count of nsd.conf.
    app_arg_drop rc:nsd_flags -n "nsd.conf decides how many TCP connections (tcp-count)" value
    app_arg_drop rc:nsd_flags -N "nsd.conf decides how many server processes (server-count)" value
    for f in "${_APP_LAYERS[@]}"; do
      app_edit "$f" "own account, no zone copies or changes from everyone, control from here only, limits and log on" nsd_wrap "${NSD_SECONDARIES[*]}" "${NSD_REMOTE_CONTROL,,}" "$bad" "${NSD_DNSTAP,,}" "${conf%/*}"
      [[ -z $srv ]] && grep -qE '^[[:space:]]*server[[:space:]]*:' "$f" && srv=$f
    done
    app_apart
    for x in hide-version hide-identity refuse-any; do [[ -n $(nsd_value $x) ]] || add+=("$x"); done
    if (( ${#add[@]} )); then
      if [[ -n $srv ]]; then app_edit "$srv" "${add[*]}: yes (no version or name given out, no answers to ANY)" nsd_add_stream "${add[@]}"
      else report "$APP_TITLE: ${add[*]} not set, and no server: section to put them in - add one to $conf"; fi
    fi
    while read -r x v _; do [[ ${x} == AXFR || $x == UDP ]] && x=$v; bsd_dns_public "${x%%@*}" && report "$APP_TITLE: $x (outside the local networks) copies or changes zones - when the README does not name it, take the line out${NSD_SECONDARIES[0]:+ (NSD_SECONDARIES names ${NSD_SECONDARIES[*]})}"; done < <({ nsd_value provide-xfr; nsd_value request-xfr; nsd_value allow-notify; nsd_value notify; } | sort -u)
    for f in "${_APP_LAYERS[@]}"; do
      if grep -qE '^[[:space:]]*secret[[:space:]]*:' "$f"; then app_secret "$f" nsd "it holds the key for zone copies"; else app_nowrite "$f" "it decides what the names stand for"; fi
      bsd_dns_dir "${f%/*}" 022 nsd "others could change the settings"
    done
    while IFS= read -r x; do [[ $x == /* ]] || x=${conf%/*}/$x; bsd_dns_key "$x" nsd "${conf%/*}" "a private key"; done < <(nsd_value tls-service-key; nsd_value server-key-file; nsd_value control-key-file; [[ -n $(nsd_value control-enable) ]] && printf '%s\n' "${conf%/*}/nsd_server.key" "${conf%/*}/nsd_control.key")
    while IFS= read -r x; do [[ $x == /* ]] || x=${zd:-$APP_ETC/nsd}/$x; [[ -f $x ]] && app_nowrite "$x" "it holds the names of a zone"; done < <(nsd_zone_files "${NSD_READ[@]}")
    bsd_dns_dir /var/db/nsd 022 nsd "others could change its state"
    x=$(awk '/^[ \t]*name:/ { v = $2; gsub(/"/, "", v); print v; exit }' <(awk '/^[ \t]*zone[ \t]*:/ { z = 1; next } /^[ \t]*(server|key|pattern|remote-control|verify)[ \t]*:/ { z = 0 } z' "${NSD_READ[@]}"))
    app_commit check="nsd-checkconf $conf" ${x:+probe="bsd_dns_ask 127.0.0.1 53 $x SOA"} done="own account, version and identity hidden, ANY refused, no open zone transfer or notify, control from here only"
  done
}

# ---------- BIND (the reference manual of 9.18 and 9.20) ----------
named_any='(any|0(\.0)*/0|::0?/0)'   # an entry of a list that means everyone
named_files() { # main file -> "file<TAB>block it is included in", for it and what its include lines name
  local f x k d q=("$1"$'\t') seen=" "
  # named goes to the folder of "directory" as soon as it reads that line, so included files are looked for there
  d=$(bsd_dns_block named "$1" dump | awk -F'\t' '$1 == "options>directory" { print $2 }' | tail -1); d=${d//\"/}; d=${d:-/}
  while (( ${#q[@]} )); do
    IFS=$'\t' read -r f k <<<"${q[0]}"; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; printf '%s\t%s\n' "$f" "$k"
    while IFS=$'\t' read -r k x; do x=${x//\"/}; k=${k%include}; k=${k%>}
      if [[ $x != /* ]]; then if compgen -G "$d/$x" >/dev/null; then x=$d/$x; else x=${1%/*}/$x; fi; fi
      for x in $x; do q+=("$x"$'\t'"$k"); done; done < <(_BX=$k bsd_dns_block named "$f" dump | awk -F'\t' '$1 ~ /(^|>)include$/')
  done
}
named_get() { P=$1 awk -F'\t' 'BEGIN { p = ENVIRON["P"] } $2 ~ p { v = $3; f = 1 } END { if (f) print v; exit !f }' <<<"$named_facts"; }   # path-regex -> the last value; 1 when not set
named_re() { sed 's/[][\.*^$+?(){}|]/\\&/g' <<<"$1"; }   # a path as a pattern that matches only itself
named_all() { P=$1 awk -F'\t' 'BEGIN { p = ENVIRON["P"] } $2 ~ p { print $2 "\t" $3 }' <<<"$named_facts"; }
named_do() { # "why" op path-regex args... : in every file
  local f; app_together
  for f in "${_APP_LAYERS[@]}"; do [[ $2 == into && $f != "$named_opts" ]] || app_edit "$f" "$1" named_edit "${NAMED_IN[$f]:-}" "${@:2}"; done
  app_apart; named_facts=$(bsd_dns_facts named)
}
named_edit() { _BX=$2 bsd_dns_block named "$1" "${@:3}"; }   # file block-it-is-in op...
# An option of options { }: VALUE where it is set to something else, or a new line.
named_opt() { if named_get "^options>$1\$" >/dev/null; then named_do "$3" set "^options>$1\$" "$2"; else named_do "$3" into '^options$' "$1 $2;"; fi; }
# The other name servers of a zone, from its NS records: "peer ADDRESS", or "unknown NAME" when the zone has no address for it.
named_ns() { # zone file "own addresses"
  awk -v z="$1" -v own=" $3 " 'function ab(n) { n = tolower(n); if (n == "@") return org; return n ~ /\.$/ ? n : (org == "." ? n "." : n "." org) }
    BEGIN { org = tolower(z); sub(/\.$/, "", org); org = org "."; who = org }
    { sub(/;.*/, "") } $1 ~ /^[$]ORIGIN$/ { org = ab($2); next } /^\$/ || NF == 0 { next }
    { s = 1; if ($0 !~ /^[ \t]/) { who = ab($1); s = 2 }
      for (i = s; i < NF; i++) { t = toupper($i)
        if (t == "SOA") { first = ab($(i + 1)); break } if (t == "NS") { NS[++n] = ab($(i + 1)); break }
        if (t == "A" || t == "AAAA") { A[who] = A[who] " " $(i + 1); break }
        if (t != "IN" && $i !~ /^[0-9]+[smhdwSMHDW]?$/) break } }
    END { for (i = 1; i <= n; i++) { if (NS[i] == first || NS[i] == "localhost.") continue
            m = split(A[NS[i]], a, " "); here = 0; for (j = 1; j <= m; j++) if (index(own, " " a[j] " ") || a[j] ~ /^127\./ || a[j] == "::1") here = 1
            if (here) continue
            if (!m) { x = NS[i]; sub(/\.$/, "", x); print "unknown " x } for (j = 1; j <= m; j++) print "peer " a[j] } }' "$2" 2>/dev/null
}
named_probe() { # zone 0|1: it still answers for its zone, and with 1 still finds names outside
  if [[ -n $1 ]]; then bsd_dns_ask 127.0.0.1 53 "$1" SOA || return 1; fi
  if (( $2 )); then bsd_dns_ask 127.0.0.1 53 . NS; else [[ -n $1 ]]; fi; }
# Names a local server has no business to answer for itself: its clients would land somewhere else.
named_known='(^|\.)(ubuntu|debian|linuxmint|freebsd|mozilla|google|microsoft|windowsupdate|apple|cloudflare|github|uscyberpatriot)\.(com|org|net)$'
named_harden() {
  local conf dir uid own ch v x f p t nets rec z zf bad="" peers=" " unknown="" open=0 dflt=0 zones=() closes="" n root=0 zprobe="" keep up=0
  local named_facts named_opts priv="localhost; localnets; 10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16; fc00::/7; fe80::/10"
  conf=$(bsd_dns_rc named_conf "$APP_ETC/namedb/named.conf"); [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  x=(); while IFS=$'\t' read -r f p; do x+=("$f"); NAMED_IN[$f]=$p; done < <(named_files "$conf"); app_layers "${x[@]}"; named_facts=$(bsd_dns_facts named)
  named_opts=$(awk -F'\t' '$2 == "options" { print $1; exit }' <<<"$named_facts"); named_opts=${named_opts:-$conf}
  dir=$(named_get '^options>directory$') || dir=${conf%/*}/working; dir=${dir//\"/}
  own=$( { ifconfig -a 2>/dev/null | awk '$1 ~ /^inet6?$/ { sub(/%.*/, "", $2); print $2 }'; hostname -I 2>/dev/null; } | tr '\n' ' ')

  # ---- its account ----
  ch=$(bsd_dns_rc named_chrootdir ""); uid=$(bsd_dns_rc named_uid bind); bsd_dns_root "$uid" && { root=1; uid=bind; }
  x=$(app_arg_get rc:named_flags -u) && bsd_dns_root "$x" && root=1
  if (( root )); then
    while IFS=$'\t' read -r _ zf; do zf=${zf//\"/}; [[ $zf == /* ]] || zf=$dir/$zf; zones+=("$zf"); done < <(named_all '^(view [^>]*>)?zone [^>]*>file$')
    app_together
    if bsd_dns_readable bind "${_APP_LAYERS[@]}" "${zones[@]}"; then
      app_rc named_uid bind "the name server needs no root rights" ok='!~^(root|toor|0)?$' unset=ok
      app_arg_drop rc:named_flags -u "named_uid names its account" value
      # With the settings folder as working folder, only what named wrote there itself. It does not start when it cannot write
      # into that folder, so the group of its account may.
      x=("$dir"); [[ $(_app_real "$dir") == "$(_app_real "${conf%/*}")" ]] && x=("$dir"/*.jnl "$dir"/*.jbk "$dir"/managed-keys.bind* "$dir"/*.mkeys* "$dir"/named.run)
      if (( ${#x[@]} > 1 )); then
        f=$(_app_real "$dir"); BSD_DNS_SET+=("$f"); v=$(_app_fmode "$f")
        app_do "$f: named can write into its working folder" bsd_dns_letwrite bsd_dns_letwrite_undo "$f" "$(id -gn bind)" "$(printf '%o' $(( 8#$v & 8#755 | 8#070 )))" "$v" "$(_app_fowner "$f"):$(_app_fgroup "$f")"; fi
      bsd_dns_own bind "${x[@]}" "${conf%/*}/dynamic" "${conf%/*}/secondary" "$ch/var/run/named" "$ch/var/dump" "$ch/var/stats"
    fi
    app_apart
  fi
  app_arg_drop rc:named_flags -d "no debug output" value

  # ---- who may ask, and what it tells about itself ----
  x=$(named_get '^options>version$') || x="(unset)"
  [[ $x == none || $x == '"none"' ]] || { [[ $x == \"*\" && ! $x =~ [0-9] && ${x,,} != *bind* ]]; } || named_opt version none "it told everyone its version"
  nets=$priv; (( ${#BIND_RECURSION_ALLOW[@]} )) && nets="localhost; $(printf '%s; ' "${BIND_RECURSION_ALLOW[@]}" | sed 's/; $//')"
  for x in "${BIND_RECURSION_ALLOW[@]}"; do bsd_dns_wide "$x" && nets=any; done
  rec=$(named_get '^options>recursion$') || rec=yes
  if [[ ${BIND_RECURSION,,} == no ]]; then
    named_do "it only answers for its own zones (BIND_RECURSION)" set '^(options|view [^>]*)>recursion$' no
    named_get '^options>recursion$' >/dev/null || named_opt recursion no "it only answers for its own zones (BIND_RECURSION)"
  else
    [[ $nets == any ]] || for x in allow-recursion allow-query-cache; do named_do "it looked up names for everyone" swap "^(options|view [^>]*)>$x>$named_any\$" "$nets"; done
    if [[ $nets == any ]]; then info "$APP_TITLE: it looks up names for everyone (BIND_RECURSION_ALLOW)"
    elif (( ${#BIND_RECURSION_ALLOW[@]} )); then named_opt allow-recursion "{ $nets; }" "the README's networks (BIND_RECURSION_ALLOW)"
    elif [[ $rec != [Nn][Oo] && $rec != false && $rec != 0 ]] && named_all "^options>allow-query>$named_any\$" | grep -q . && ! named_get '^options>allow-(recursion|query-cache)$' >/dev/null; then
      named_opt allow-recursion "{ $nets; }" "allow-query let everyone look up names here"; fi
  fi
  if [[ $BIND_RATE_LIMIT =~ ^[1-9][0-9]*$ ]]; then
    if named_get '^options>rate-limit$' >/dev/null; then
      if named_get '^options>rate-limit>responses-per-second$' >/dev/null; then named_do "the README's rate limit" set '^options>rate-limit>responses-per-second$' "$BIND_RATE_LIMIT"; else named_do "the README's rate limit" into '^options>rate-limit$' "responses-per-second $BIND_RATE_LIMIT;"; fi
    else named_opt rate-limit "{ responses-per-second $BIND_RATE_LIMIT; }" "the README's rate limit"; fi
  fi
  while IFS=$'\t' read -r p x; do [[ $x == unlimited || $x == 0 ]] && named_do "the cache had no limit" set "^$(named_re "$p")\$" 90%; done < <(named_all '^(options|view [^>]*)>max-cache-size$')

  # ---- zones: copies and changes ----
  # Without an allow-transfer line anyone may copy a zone, up to BIND 9.18.
  v=$(named -v 2>/dev/null | sed -nE 's/^BIND 9\.([0-9]+).*/\1/p'); [[ -n $v ]] && (( v < 20 )) && dflt=1
  while IFS=$'\t' read -r p t; do
    [[ $t == master || $t == primary || $t == slave || $t == secondary ]] || continue
    z=${p%>type}; x=${z##*zone }; v=${z%zone *}; zf=$(named_all "^" | awk -F'\t' -v p="$z>file" '$1 == p { print $2; exit }'); zf=${zf//\"/}; [[ -n $zf && $zf != /* ]] && zf=$dir/$zf
    # the nearest allow-transfer counts: the zone's, its view's, the one of options
    t=$(named_all '>allow-transfer$' | awk -F'\t' -v a="$z>allow-transfer" -v b="${v}allow-transfer" '$1 == a { x = $2 } $1 == b { y = $2 } $1 == "options>allow-transfer" { w = $2 } END { print (x != "" ? x : (y != "" ? y : w)) }')
    [[ -z $zprobe ]] && [[ -f $zf ]] && zprobe=$x
    if [[ " ${t//\"/} " =~ \ $named_any\  ]] || { [[ -z $t ]] && (( dflt )); }; then
      open=$((open+1)); bad+="$x "
      for v in $(named_all '>also-notify>[^>]*$' | sed 's/\t.*//; s/.*>//'); do [[ $v =~ ^[0-9a-fA-F.:]+$ && $v == *[.:]* && $peers != *" $v "* ]] && peers+="$v "; done
      [[ -f $zf ]] && while read -r v n; do if [[ $v == peer ]]; then [[ $peers == *" $n "* ]] || peers+="$n "; else unknown+="$n "; fi; done < <(named_ns "$x" "$zf" "$own")
    fi
  done < <(named_all '^(view [^>]*>)?zone [^>]*>type$')
  if (( open )); then
    x=${peers# }; x=${x% }; [[ -n $x ]] && x=${x// /; } || x=none
    named_do "anyone could copy the zones ($bad)" swap "(^|>)allow-transfer>$named_any\$" "$x"
    if (( dflt )) && ! named_get '^options>allow-transfer$' >/dev/null; then
      if [[ -n $unknown ]]; then end_warn "$APP_TITLE: another name server's address is not in the zone (${unknown% }): transfers were left open - set allow-transfer to its address"
      else named_opt allow-transfer "{ $x; }" "anyone could copy the zones ($bad)"; fi
    elif [[ -n $unknown ]]; then end_warn "$APP_TITLE: another name server's address is not in the zone (${unknown% }): add it to allow-transfer if it copies the zone"; fi
    [[ $x == none ]] || end_warn "$APP_TITLE: zone transfers stay open for the zones' other servers: $x - compare them with the README"
  fi
  named_do "anyone could change the zones" swap "(^|>)allow-(update|update-forwarding|notify)>$named_any\$" none
  while IFS=$'\t' read -r p t; do
    [[ $t == master || $t == primary ]] || continue
    z=${p%>type}; x=${z##*zone }; v=${x,,}; keep=0; for t in "${BIND_ZONES_KEEP[@]}"; do t=${t,,}; [[ ${t%.} == "${v%.}" ]] && keep=1; done; (( keep )) && continue
    zf=$(named_all "^" | awk -F'\t' -v p="$z>file" '$1 == p { print $2; exit }'); zf=${zf//\"/}; [[ $zf == /* ]] || zf=$dir/$zf
    [[ -f $zf ]] && ! is_pkg_file "$zf" || continue
    v=$(bind_zone_public "$zf" | tr '\n' ' '); [[ -n $v ]] || continue
    # The README's own zone may well have public addresses: it only goes when the README's list leaves it out, or the name is somebody else's.
    if (( ${#BIND_ZONES_KEEP[@]} )) || [[ ${x%.} =~ $named_known ]]; then named_do "zone $x answers with public addresses ($v)" del "^$(named_re "$z")\$" "" "a zone the README does not name, with public addresses"
    else report "$APP_TITLE: zone $x ($zf) points names at public addresses: $v- when the README does not name this zone, list its zones in BIND_ZONES_KEEP"; fi
  done < <(named_all '^(view [^>]*>)?zone [^>]*>type$')
  while IFS=$'\t' read -r p _; do report "$APP_TITLE: ${p%%>*} stands for every address - see where it is used"; done < <(named_all "^acl [^>]*>$named_any\$")

  # ---- other servers, DNSSEC, log ----
  if (( ${#BIND_FORWARDERS[@]} )); then named_opt forwarders "{ $(printf '%s; ' "${BIND_FORWARDERS[@]}")}" "the README's forwarders"
  else while IFS=$'\t' read -r p _; do x=${p##*>}; bsd_dns_public "$x" && report "$APP_TITLE: ${p%%>*} sends questions to $x - when the README names other forwarders, set BIND_FORWARDERS"; done < <(named_all '>forwarders>[^>]*$'); fi
  if x=$(named_get '^(options|view [^>]*)>dnssec-validation$') && [[ $x == no ]]; then
    # names only a server inside knows have no signatures, and would no longer be found
    if { named_all '>forwarders>[^>]*$'; named_all '^(view [^>]*>)?zone [^>]*>type$' | grep -E 'stub$'; } | grep -q .; then report "$APP_TITLE: DNSSEC is not checked (dnssec-validation no); the servers it passes questions to may need that - set it to auto and see that names are still found"
    else named_do "DNSSEC was not checked" set '^(options|view [^>]*)>dnssec-validation$' auto
      bsd_dns_ask 127.0.0.1 53 . NS && up=1; fi   # it reaches the Internet now, and has to afterwards
  fi
  named_do "old signatures were accepted" set '^(options|view [^>]*)>dnssec-accept-expired$' no
  for x in default general security config update update-security; do
    [[ $(named_get "^logging>category $x\$") == *"{ null ; }"* ]] && named_do "$x messages were thrown away" set "^logging>category $x\$" "$x { default_syslog; }"; done

  # ---- control channel and status page: this machine only ----
  if [[ ${BIND_REMOTE_CONTROL,,} != yes ]]; then
    # a control port the config opens (953 unless the line says "port N") stays (listen_stays)
    while IFS=$'\t' read -r p x; do v=953; [[ $x =~ port\ ([0-9]+) ]] && v=${BASH_REMATCH[1]}; [[ $x == 127.* || $x == "::1 "* ]] || listen_stays "$APP_TITLE rndc" "$v" controls || named_do "rndc from this machine only (BIND_REMOTE_CONTROL)" first "^$(named_re "$p")\$" 127.0.0.1; done < <(named_all '^controls>inet [^>]*$')
    listen_port_allowed 953 || named_do "rndc from this machine only (BIND_REMOTE_CONTROL)" swap "^controls>inet [^>]*>$named_any\$" localhost
  fi
  while IFS=$'\t' read -r p x; do
    [[ $x == 127.* || $x == "::1 "* ]] && continue
    [[ $x != *allow* || ${x//\"/} =~ \ $named_any\  ]] || { info "$APP_TITLE: its status page answers ${x#*allow } - compare it with the README"; continue; }
    v=80; [[ $x =~ port\ ([0-9]+) ]] && v=${BASH_REMATCH[1]}; listen_stays "$APP_TITLE status page" "$v" statistics-channels && continue; closes+="$v "
    named_do "the status page from this machine only" first "^$(named_re "$p")\$" 127.0.0.1
  done < <(named_all '^statistics-channels>inet( [^>]*)?$')   # without an allow list it has no name, and answers everyone
  named_do "the status page from this machine only" swap "^statistics-channels>inet [^>]*>$named_any\$" localhost

  # ---- files ----
  while IFS=$'\t' read -r p x; do [[ ${x,,} == *hmac-md5* ]] && report "$APP_TITLE: ${p%%>*} uses hmac-md5 - make a new one with tsig-keygen, on both sides"; done < <(named_all '^(view [^>]*>)?key [^>]*>algorithm$')
  for f in "${_APP_LAYERS[@]}"; do
    if bsd_dns_block named "$(_app_now "$f")" dump | grep -qE '(^|>)key [^	]*>secret	'; then app_secret "$f" "$uid" "it holds a key"; else app_nowrite "$f" "it decides what the names stand for"; fi
    bsd_dns_dir "${f%/*}" 022 "$uid" "others could change the settings"
  done
  for x in "${conf%/*}"/*.key "${conf%/*}/rndc.conf" "${conf%/*}"/K*.private "$dir"/K*.private "${conf%/*}"/keys/K*.private; do [[ -f $x ]] && [[ $x != */K*.key ]] && app_secret "$x" "$uid" "a key"; done
  while IFS=$'\t' read -r _ x; do x=${x//\"/}; [[ $x == /* ]] || x=$dir/$x; [[ -f $x ]] && app_nowrite "$x" "it holds the names of a zone"; done < <(named_all '^(view [^>]*>)?zone [^>]*>file$')
  for x in "$dir" "${conf%/*}/primary" "${conf%/*}/dynamic" "${conf%/*}/secondary" "$ch/var/run/named" "$ch/var/stats" "$ch/var/dump"; do bsd_dns_dir "$x" 022 "$uid" "others could change its files"; done
  bsd_dns_ports "${_APP_LAYERS[@]}"
  x=named-checkconf; [[ -x /usr/local/bin/named-checkconf ]] && x=/usr/local/bin/named-checkconf
  app_commit check="$x $conf" ${closes:+closes="$closes"} probe="named_probe '$zprobe' $up" done="runs as $uid, no version, no look-ups or zone copies for everyone, control from here only, log on, keys private"
}

# ---------- dnsmasq (dnsmasq(8)) ----------
# The port keeps dnsmasq's own default account, nobody; there is no account dnsmasq as on Debian.
dnsmasq_files() { # main file -> it, its conf-file lines and what is in its conf-dir folders
  local f k v d q=("$1") seen=" " e ok
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while IFS='=' read -r k v; do
      if [[ $k == conf-file ]]; then q+=("$v"); continue; fi
      # "folder,*.conf": files with that ending; "folder,.bak": all but those
      d=${v%%,*}; v=${v#"$d"}; v=${v#,}
      for f in "$d"/*; do
        [[ -f $f && $f != *~ && $f != */\#*\# ]] || continue; ok=1; [[ $v == \** || $v == *,\** ]] && ok=0
        while IFS= read -r e; do [[ -n $e ]] || continue; if [[ $e == \** ]]; then [[ $f == *"${e#\*}" ]] && ok=1; elif [[ $f == *"$e" ]]; then ok=0; fi; done < <(tr ',' '\n' <<<"$v")
        (( ok )) && q+=("$f")
      done
    done < <(sed -nE 's/^[[:space:]]*(conf-file|conf-dir)[[:space:]]*=[[:space:]]*([^#[:space:]]+).*/\1=\2/p' "$(_app_now "$f")")
  done
}
dnsmasq_get() { awk -v k="$1" '/^[ \t]*#/ { next } { t = $0; sub(/[ \t]+#.*$/, "", t); n = t; sub(/=.*/, "", n); gsub(/[ \t]/, "", n); if (n != k) next; if (index(t, "=")) { sub(/^[^=]*=[ \t]*/, "", t); sub(/[ \t\r]+$/, "", t) } else t = "yes"; gsub(/"/, "", t); print t }' "${_APP_LAYERS[@]}"; }   # key -> its values in every file
dnsmasq_harden() {
  local conf f x p own bad port flags
  conf=$(bsd_dns_rc dnsmasq_conf "$APP_ETC/dnsmasq.conf"); [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  # a conf-file or conf-dir line that reads a file or folder from no package the README does not name (lib/common.sh)
  include_lines "$APP_TITLE" "dnsmasq" "$conf" dnsmasq "" "$DNSMASQ_WEAK_RE"
  mapfile -t x < <(dnsmasq_files "$conf"); app_layers "${x[@]}"; flags=" $(_app_rc_get dnsmasq_flags 2>/dev/null) "
  own=$( { ifconfig -a 2>/dev/null | awk '$1 ~ /^inet6?$/ { sub(/%.*/, "", $2); print $2 }'; hostname -I 2>/dev/null; } | tr '\n' ' ')
  for f in "${_APP_LAYERS[@]}"; do
    bad=""; while IFS= read -r p; do [[ -n $p ]] && ! is_pkg_file "${p//\"/}" && bad+="$p "; done < <(dnsmasq_progs "$f")
    app_edit "$f" "not root, a log, no script from no package, no answer to an outside address" dnsmasq_stream "$bad" "$own" nobody
    app_nowrite "$f" "it decides what the names stand for"; bsd_dns_dir "${f%/*}" 022 "" "others could change the settings"
  done
  app_arg_drop rc:dnsmasq_flags "-u|--user" "dnsmasq gives up root" value if='^(root|toor|0)$'
  app_arg_drop rc:dnsmasq_flags "-g|--group" "not the group of root" value if='^(root|wheel|0)$'
  app_arg_drop rc:dnsmasq_flags "-8|--log-facility" "nothing was logged" value if='^/dev/null$'
  # Debian starts it with --local-service; the port does not, and then it looks up names for everyone.
  port=$(dnsmasq_get port | tail -1); port=${port:-53}
  if [[ $port != 0 && -z $(dnsmasq_get interface; dnsmasq_get except-interface; dnsmasq_get listen-address; dnsmasq_get auth-server; dnsmasq_get local-service) ]] && ! [[ $flags =~ \ (-i|-I|-a|--interface|--except-interface|--listen-address|--auth-server|--local-service) ]]; then
    if [[ ${DNSMASQ_LOCAL_SERVICE,,} == no ]]; then info "$APP_TITLE: it answers every address (DNSMASQ_LOCAL_SERVICE=no)"
    else app_edit "$conf" "only machines in this server's own networks may ask (DNSMASQ_LOCAL_SERVICE)" bsd_dns_add local-service; fi
  fi
  while IFS= read -r x; do
    x=${x%%,*}
    if [[ $x == / && -z $DNSMASQ_TFTP_ROOT ]]; then report "$APP_TITLE: it serves TFTP from / (the whole disk) - set DNSMASQ_TFTP_ROOT to the README's folder"
    else bsd_dns_dir "$x" 022 "" "others could change the files it hands out"; fi
  done < <(dnsmasq_get tftp-root)
  if (( ${#DNSMASQ_SERVERS[@]} == 0 )); then while IFS= read -r x; do p=${x##*/}; p=${p%%[#@]*}; bsd_dns_public "$p" && report "$APP_TITLE: server=$x sends questions outside - when the README names other servers, list them in DNSMASQ_SERVERS"; done < <(dnsmasq_get server); fi
  # The clients take these for granted: their name server, their way out, where they look for a proxy.
  while IFS= read -r x; do [[ $x =~ (^|,)(3|6|252|option:router|option:dns-server|option:proxy|option:proxy-autoconf)(,|$) ]] || continue
    for p in ${x//,/ }; do bsd_dns_public "$p" && report "$APP_TITLE: dhcp-option=$x sends the clients to $p - compare it with the README"; done; done < <(dnsmasq_get dhcp-option; dnsmasq_get dhcp-option-force)
  while IFS= read -r x; do [[ -f $x ]] && app_nowrite "$x" "it decides what the names stand for"; [[ -d $x ]] && bsd_dns_dir "$x" 022 "" "others could add names"; done < <(for x in addn-hosts hostsdir servers-file resolv-file dhcp-hostsfile dhcp-hostsdir dhcp-optsfile dhcp-optsdir dhcp-leasefile; do dnsmasq_get $x; done; echo /var/db/dnsmasq.leases)
  bsd_dns_ports "${_APP_LAYERS[@]}"
  app_commit check="dnsmasq --test -C $conf" probe="bsd_dns_ask 127.0.0.1 $port localhost A" done="not root, a log, no outside answers, no script from no package, only its own networks may ask"
}

# ---------- PowerDNS Recursor (doc.powerdns.com/recursor/yamlsettings.html) ----------
# Version 5 reads YAML (recursor.yml, or recursor.conf with YAML in it); older settings are "key=value" and go through
# pdns_recursor_stream. The port sets no account, so without setuid the Recursor stays root.
recursor_nets="127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 192.168.0.0/16, 172.16.0.0/12, ::1/128, fc00::/7, fe80::/10"
recursor_list() { # section key -> the entries of that list in every file, one a line; "[]" for one that is there and empty
  awk -v s="$1" -v k="$2" 'function out(t,  n, a, i, c) { sub(/^\[/, "", t); sub(/\].*/, "", t); n = split(t, a, ","); for (i = 1; i <= n; i++) { gsub(/^[ \t]+|[ \t]+$|["\047]/, "", a[i]); if (a[i] != "") { print a[i]; c++ } } if (!c) print "[]" }
    FNR == 1 { sec = lst = 0 } { t = $0; sub(/^[ \t]*#.*/, "", t); sub(/[ \t]+#.*/, "", t); sub(/[ \t\r]+$/, "", t); if (t == "") next }
    inl != "" { inl = inl " " t; if (t ~ /\]/) { out(inl); inl = "" } next }
    t ~ /^[^ \t-]/ { sec = (t == s ":"); lst = 0; next }
    !sec { next } { match(t, /^[ \t]*/); ind = RLENGTH; u = substr(t, ind + 1) }
    lst && ind >= at && u ~ /^-([ \t]|$)/ { sub(/^-[ \t]*/, "", u); gsub(/["\047]/, "", u); print u; next }
    lst && ind <= at { lst = 0 }
    index(u, k ":") == 1 { u = substr(u, length(k) + 2); sub(/^[ \t]+/, "", u); sub(/^!override[ \t]*/, "", u)
      if (u ~ /^\[/) { if (u ~ /\]/) out(u); else inl = u } else if (u == "") { lst = 1; at = ind } else { gsub(/["\047]/, "", u); print u } }' "${@:3}"
}
# recursor_forward FILE KEY "ZONES TO KEEP": an entry of that list that sends its zone to an address outside the local networks goes
recursor_forward() {
  _RK=$3 awk -v k="$2" 'function private(t) { gsub(/["\047\[\] \t]/, "", t); if (t !~ /:.*:/) sub(/:[0-9]+$/, "", t)
      return t == "" || t ~ /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/ || t ~ /^(::1|[fF][cCdD]|[fF][eE]80:)/ || t ~ /^[a-zA-Z-]+$/ }
    function flush(  i, x, t, zone, pub, fw, n, a, j) {
      for (i = 1; i <= m; i++) { t = B[i]; if (t ~ /^[ \t]*#/) continue; sub(/[ \t]+#.*/, "", t); sub(/^[ \t]*(-[ \t]+)?/, "", t)
        if (t ~ /^zone:/) { zone = t; sub(/^zone:[ \t]*/, "", zone); gsub(/["\047]/, "", zone); sub(/[ \t\r]+$/, "", zone); if (zone != ".") sub(/\.$/, "", zone); fw = 0; continue }
        if (t ~ /^forwarders:/) { fw = 1; sub(/^forwarders:/, "", t) } else if (t ~ /^[a-z_]+:/) { fw = 0; continue }
        if (fw) { sub(/[\r]$/, "", t); n = split(t, a, ","); for (j = 1; j <= n; j++) if (!private(a[j])) pub = 1 } }
      for (i = 1; i <= m; i++) print (pub && !index(ENVIRON["_RK"], " " zone " ") ? "# disabled by cp scripts (sent to a name server outside the local networks): " : "") B[i]
      m = 0 }
    { t = $0; match(t, /^[ \t]*/); ind = RLENGTH; u = substr(t, ind + 1) }
    lst && (u == "" || u ~ /^#/) { if (m) B[++m] = $0; else print; next }
    lst && (ind > at || (ind == at && u ~ /^-/)) { if (u ~ /^-/ && (!m || ind <= dash)) { flush(); dash = ind } B[++m] = $0; next }
    lst { flush(); lst = 0 }
    { print } ind > 0 && u ~ ("^" k ":[ \t\r]*(#.*)?$") { lst = 1; at = ind; dash = 0 }
    END { flush() }' "$1"
}
recursor_check() { # folder: the program says what it thinks of the settings, but ends without an error either way
  local o; o=$(timeout 30 pdns_recursor --config=check --config-dir="$1" 2>&1 </dev/null) || { echo "$o"; return 1; }
  grep -v '^#' <<<"$o" | grep -iE 'error occurred|unable to|exception|unknown|fatal' && return 1; return 0
}
recursor_quoted() { local x o=""; for x in ${1//,/ }; do o+="${o:+, }'$x'"; done; echo "[$o]"; }
recursor_limit() { # section/key README-VALUE: at most that; 0 is no limit
  local v; [[ $2 =~ ^[1-9][0-9]*$ ]] || { [[ -z $2 ]] || report "$APP_TITLE: '$2' for $1 is not a whole number from 1 - not used"; return 0; }
  v=$(app_get yaml @ "$1") && [[ $v =~ ^[1-9][0-9]*$ ]] && (( v <= $2 )) && return 0
  app_set yaml @ "$1" "$2" "the README's limit"
}
recursor_yaml() { # main file
  local x v k f sec wide items
  for f in "${_APP_LAYERS[@]}"; do while IFS= read -r x; do report "$APP_TITLE: $x in $f is written on one line and not reviewed - put its settings on lines of their own, then run this again"; done < <(sed -nE 's/^(incoming|outgoing|recursor|webservice|logging|dnssec|recordcache):[[:space:]]*[{].*/\1/p' "$f"); done
  for sec in incoming webservice; do
    wide=0; items=""
    while IFS= read -r x; do if [[ $x == "[]" && $sec == incoming ]] || bsd_dns_wide "$x"; then wide=1; elif [[ $x != "[]" ]]; then items+=" $x"; fi; done < <(recursor_list $sec allow_from "${_APP_LAYERS[@]}")
    (( wide )) || { [[ $sec == incoming && -n $PDNS_ALLOW_FROM ]] && [[ -n $(comm -3 <(tr ',' '\n' <<<"${PDNS_ALLOW_FROM// /}" | sort -u) <(recursor_list $sec allow_from "${_APP_LAYERS[@]}" | sort -u)) ]]; } || continue
    if [[ $sec == webservice ]]; then v="127.0.0.1 ::1"; else v=${PDNS_ALLOW_FROM:-$recursor_nets$items}; fi
    for f in "${_APP_LAYERS[@]}"; do [[ -n $(recursor_list $sec allow_from "$f") || $f == "$1" ]] && app_set yaml "$f" $sec/allow_from "$(recursor_quoted "$v")" "$([[ $sec == incoming ]] && echo "it answered every address, or not the README's" || echo "everyone could open its status page")"; done
  done
  for x in $(recursor_list incoming allow_from "${_APP_LAYERS[@]}"); do bsd_dns_public "${x%/*}" && ! bsd_dns_wide "$x" && [[ " ${PDNS_ALLOW_FROM//,/ } " != *" $x "* ]] && end_warn "$APP_TITLE: allow_from still lets $x ask - compare it with the README"; done
  app_set yaml @ dnssec/validation process "DNSSEC was not checked" ok='!~^off$' unset=ok
  if [[ $PDNS_DNSSEC == validate || $PDNS_DNSSEC == log-fail ]]; then app_set yaml @ dnssec/validation "$PDNS_DNSSEC" "the README wants DNSSEC checked" ok='~^(validate|log-fail)$'; fi
  app_set yaml @ logging/quiet true "every name looked up was logged" unset=ok
  app_set yaml @ logging/disable_syslog false "nothing was logged (daemon(8) throws its output away)" unset=ok
  app_set yaml @ logging/loglevel 6 "errors and warnings are logged" ok='>=3' unset=ok
  app_set yaml @ logging/trace '"no"' "no debug output" ok='~^(no|false|fail)$' unset=ok
  app_set yaml @ recursor/version_string anonymous "it told everyone its version" ok='!~[0-9]' unset=ok
  if v=$(app_get yaml @ recursor/socket_mode) && [[ $v =~ [1-7]$ ]]; then app_set yaml @ recursor/socket_mode '"0660"' "everyone on this machine could control it"; fi
  # the status page's port (webservice/port, 8082) open in the config: it stays on, on its address (listen_stays)
  local wp; wp=$(app_get yaml @ webservice/port) || wp=8082
  if [[ $(app_get yaml @ webservice/webserver) == true ]] && listen_stays "$APP_TITLE status page" "$wp" "webservice/address|webservice/webserver"; then :
  elif [[ ${PDNS_WEBSERVER,,} != yes ]]; then app_set yaml @ webservice/webserver false "no status page (PDNS_WEBSERVER)" unset=ok
  elif [[ $(app_get yaml @ webservice/webserver) == true ]]; then
    for k in password api_key; do v=$(app_get yaml @ webservice/$k) && [[ $v != \$scrypt* ]] && app_weak_password "$v" && report "$APP_TITLE: webservice/$k is weak - choose a long one"; done
    grep -qE '^[[:space:]]+-?[[:space:]]*addresses:' "${_APP_LAYERS[@]}" && info "$APP_TITLE: webservice/listen names the addresses of its status page - keep it to this machine"
  fi
  listen_port_allowed "$wp" || app_set yaml @ webservice/address 127.0.0.1 "the status page from this machine only" ok='~^(127[.]|::1$)' unset=ok
  recursor_limit incoming/max_tcp_clients "$PDNS_MAX_TCP_CLIENTS"; recursor_limit incoming/udp_truncation_threshold "$PDNS_UDP_TRUNCATION"
  recursor_limit recordcache/max_ttl "$PDNS_MAX_CACHE_TTL"; recursor_limit recordcache/max_negative_ttl "$PDNS_MAX_NEGATIVE_TTL"; recursor_limit recursor/spoof_nearmiss_max "$PDNS_SPOOF_NEARMISS"
  app_set yaml @ recursor/setuid "$recursor_acct" "gives up root after the start" ok='!~^(root|toor|0)?$' $recursor_unset
  app_set yaml @ recursor/setgid "$recursor_group" "gives up root's group too" ok='!~^(root|wheel|0)?$' $recursor_unset
  for f in "${_APP_LAYERS[@]}"; do for k in forward_zones forward_zones_recurse; do
    app_edit "$f" "a zone sent to a name server outside the local networks (PDNS_FORWARD_KEEP keeps it)" recursor_forward "$k" " ${PDNS_FORWARD_KEEP[*]} "
    grep -E "^[[:space:]]+$k:[[:space:]]*\[.*[0-9]" "$f" >/dev/null && report "$APP_TITLE: $k in $f is written on one line - see that it names no server the README does not"; done; done
}
pdns_recursor_harden() {
  local conf dir f x v yml=0 files=() port closes="" recursor_acct=pdns_recursor recursor_group=pdns recursor_unset=""
  dir=""; [[ $APP_OS == freebsd ]] && dir=$(app_arg_get rc:pdns_recursor_flags --config-dir); x=$(bsd_dns_rc pdns_recursor_conf "$APP_ETC/pdns/recursor.yml"); 
  # rc.d only looks whether pdns_recursor_conf is there; the program reads the folder it was built with
  if [[ $APP_OS == linux ]]; then dir=/etc/powerdns   # the unit names the account, so none in the settings is fine
    recursor_acct=pdns; id pdns-recursor >/dev/null 2>&1 && recursor_acct=pdns-recursor; recursor_group=$(id -gn "$recursor_acct" 2>/dev/null); recursor_unset="unset=ok"
  elif [[ -z $dir ]]; then dir=$APP_ETC/pdns; app_file "$dir"/recursor.{yml,conf} >/dev/null || dir=${x%/*}; fi
  conf=$(app_file "$dir/recursor.yml" "$dir/recursor.conf") || { report "$APP_TITLE: no settings file in $dir"; return; }
  recursor_yml "$dir" >/dev/null && yml=1
  # The port of the status page goes with it, or with its address.
  if (( yml )); then
    x=$(app_get yaml "$conf" recursor/include_dir); app_layers "$conf" ${x:+"$x"/*.yml}
    [[ $(app_get yaml @ webservice/webserver) == true ]] && { closes=$(app_get yaml @ webservice/port) || closes=8082; }
    recursor_yaml "$conf"
  else
    x=$(app_get eq "$conf" include-dir); app_layers "$conf" ${x:+"$x"/*.conf}
    [[ $(app_get eq @ webserver) == yes ]] && { closes=$(app_get eq @ webserver-port) || closes=8082; }
    for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "private networks only, DNSSEC, quiet, no version, web page off or local, no outside forward" pdns_recursor_stream "$([[ $f == "$conf" ]] && echo main || echo -)"; done
    app_set eq @ setuid pdns_recursor "gives up root after the start" ok='!~^(root|toor|0)?$'
    app_set eq @ setgid pdns "gives up root's group too" ok='!~^(root|wheel|0)?$'
  fi
  app_arg_drop rc:pdns_recursor_flags --setuid "it gives up root" if='^(root|toor|0)$'
  app_arg_drop rc:pdns_recursor_flags --setgid "it gives up root's group" if='^(root|wheel|0)$'
  for f in "${_APP_LAYERS[@]}"; do
    if grep -qE '^[[:space:]]*(api_key|password|api-key|webserver-password)[[:space:]]*[:=][[:space:]]*[^[:space:]]' "$f"; then app_secret "$f" "$recursor_acct" "it holds the password of the status page"; else app_nowrite "$f" "it decides who may ask and where names are looked up"; fi
    bsd_dns_dir "${f%/*}" 022 "" "others could change the settings"; done
  for x in lua_config_file lua_dns_script lua_start_stop_script forward_zones_file allow_from_file; do
    if (( yml )); then v=$(app_get yaml @ "$([[ $x == allow_* ]] && echo incoming || echo recursor)/$x"); else v=$(app_get eq @ "${x//_/-}"); fi; [[ $v == /* && -f $v ]] || continue
    app_nowrite "$v" "the Recursor follows it"; files+=("$v")
    [[ $x == lua_* ]] && ! is_pkg_file "$v" && report "$APP_TITLE: $x runs $v, which is in no package - read it, and take the line out when the README does not need it"
    [[ $x == forward_* ]] && while IFS= read -r v; do bsd_dns_public "$v" && report "$APP_TITLE: ${files[-1]} sends zones to $v - compare it with the README"; done < <(grep -vE '^[[:space:]]*#' "${files[-1]}" | grep -oE '([0-9]+\.){3}[0-9]+' | sort -u)
    if [[ $x == allow_* ]]; then while read -r v _; do bsd_dns_wide "$v" && report "$APP_TITLE: ${files[-1]} lets everyone ask ($v)"; done < <(sed 's/^[[:space:]]*-[[:space:]]*//; s/#.*//' "${files[-1]}"); fi
  done
  bsd_dns_dir /var/run/pdns-recursor 022 "$recursor_acct" "others could take the place of its control socket"
  if (( yml )); then port=$(app_get yaml @ incoming/port); else port=$(app_get eq @ local-port); fi
  bsd_dns_ports "${_APP_LAYERS[@]}"
  app_commit check="recursor_check $dir" ${closes:+closes="$closes"} probe="bsd_dns_ask 127.0.0.1 ${port:-53} localhost A" done="own account, private networks only, DNSSEC, quiet, no version, web page off or local, no outside forward"
}

# ---------- vnStat (vnstat.conf(5)) ----------
# It only counts and opens no port. What matters: its own account, its log, a check for a full disk, and files others cannot write.
vnstat_harden() {
  local conf db log x a=vnstat w
  if [[ $APP_OS == freebsd ]]; then conf=$(bsd_dns_rc vnstat_config "$APP_ETC/vnstat.conf"); w=rc:vnstat_flags; else w=unit; conf=$(app_arg_get unit --config) || conf=/etc/vnstat.conf; fi
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  db=$(app_get sp "$conf" DatabaseDir) || db=/var/lib/vnstat
  log=$(app_get sp "$conf" LogFile) || log=/var/log/vnstat/vnstat.log
  app_user "$a" "counting traffic needs no root rights" own="$db $log ${log%/*} /var/run/vnstat /run/vnstat"
  app_rc vnstat_group vnstat "not the group of root" ok='!~^(root|wheel|0)$' unset=ok
  app_arg_drop $w "-u|--user" "its own account" value if='^(root|toor|0)$'
  app_arg_drop $w "-g|--group" "not the group of root" value if='^(root|wheel|0)$'
  app_drop sp "$conf" DaemonUser "its own account" if='^(root|toor|0)$'
  app_drop sp "$conf" DaemonGroup "not the group of root" if='^(root|wheel|0)$'
  if [[ $log == /dev/null ]]; then app_drop sp "$conf" LogFile "nothing was logged"; app_set sp "$conf" UseLogging 2 "it logs through syslog" unset=ok
  else app_set sp "$conf" UseLogging 2 "it logs through syslog" ok='~^[12]$' unset=ok; fi
  app_set sp "$conf" CheckDiskSpace 1 "it stops writing before the disk is full" unset=ok
  app_set sp "$conf" UpdateFileOwner 1 "its files stay its own" ok='~^[1-9]$' unset=ok
  for x in 5MinuteHours HourlyDays DailyDays MonthlyMonths; do [[ $(app_get sp "$conf" $x) == -1 ]] && info "$APP_TITLE: $x -1 keeps this list for ever; a smaller number deletes what is older, so it is left to you"; done
  app_nowrite "$conf" "it names the files and the account"
  bsd_dns_dir "$db" 022 "" "others could change the counts"
  for x in "$db"/*; do [[ -f $x && ! -L $x ]] && ! is_protected_path "$x" && bsd_dns_mode "$x" 022 "others could change the counts"; done
  bsd_dns_dir "${log%/*}" 022 "" "others could change its log"
  app_commit check="vnstat --config $conf --showconfig" done="own account, log on, database and settings not writable by others"
}

# ---------- dnscrypt-proxy (example-dnscrypt-proxy.toml of 2.0 and 2.1) ----------
# -check also fetches the lists of servers: without a network that fails, and says nothing about the settings. It opens the
# log as well, so it runs as the account of the service: a log of root's would keep the service from starting.
dnscrypt_check() { # settings-file account
  local o rc c="$(command -v dnscrypt-proxy) -config '$1' -check"
  if ! id "$2" >/dev/null 2>&1; then o=$(timeout 80 dnscrypt-proxy -config "$1" -check 2>&1)
  elif command -v runuser >/dev/null; then o=$(timeout 80 runuser -u "$2" -- sh -c "$c" 2>&1); else o=$(timeout 80 su -m "$2" -c "$c" 2>&1); fi; rc=$?
  echo "$o"; (( rc == 0 || rc == 124 )) && return 0
  grep -qiE 'retrieve source|source \[|configured sources|no servers|lookup|network|connection' <<<"$o" && ! grep -qiE 'unsupported key|toml|unable to load the configuration|syntax|permission denied' <<<"$o"
}
dnscrypt_sections() { sed -nE "s/^[[:space:]]*\[[[:space:]]*$1[.]([^]]+)\].*/\1/p" "$2"; }   # sources|static file -> the names, as written
dnscrypt_proxy_harden() {
  local conf dir a=_dnscrypt-proxy v x k root=0 ports low=0 closes="" own p
  if [[ $APP_OS == freebsd ]]; then conf=$(bsd_dns_rc dnscrypt_proxy_conf "$APP_ETC/dnscrypt-proxy/dnscrypt-proxy.toml"); a=$(bsd_dns_rc dnscrypt_proxy_uid $a); bsd_dns_root "$a" && { root=1; a=_dnscrypt-proxy; }
  else conf=$(app_arg_get unit "-config|--config") && [[ $conf == /* ]] || conf=/etc/dnscrypt-proxy/dnscrypt-proxy.toml; fi
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  dir=${conf%/*}; app_layers "$conf"
  v=$(app_get ini @ listen_addresses) || v=""; ports=$(grep -oE ':[0-9]+' <<<"$v" | tr -d ':'); for x in $ports; do (( x < 1024 )) && low=1; done
  grep -qE "['\"](0\.0\.0\.0|\[::\])?:[0-9]" <<<"$v" && report "$APP_TITLE: it answers other machines (listen_addresses = $v) and cannot tell them apart - keep the README's addresses there, and see that the firewall lets in only the README's networks"

  own="$dir"; for k in log_file "[query_log]file" "[nx_log]file"; do x=$(app_get ini @ "$k") && [[ $x == /* ]] && own+=" $x"; done
  if [[ $APP_OS == freebsd ]]; then
    yes_value "$(bsd_dns_rc dnscrypt_proxy_suexec NO)" && root=1
    if (( root && low )) && ! yes_value "$(bsd_dns_rc dnscrypt_proxy_mac_portacl_enable NO)"; then
      report "$APP_TITLE: it runs as root for a port below 1024. Its own account needs dnscrypt_proxy_mac_portacl_enable=\"YES\" in rc.conf for that; then set dnscrypt_proxy_suexec=\"NO\""
    elif (( root )); then
      app_together
      app_rc dnscrypt_proxy_suexec NO "it needs no root rights" ok='~^(no|false|off|0)$' unset=ok
      app_rc dnscrypt_proxy_uid "$a" "its own account" ok='!~^(root|toor|0)$' unset=ok
      # shellcheck disable=SC2086
      bsd_dns_own "$a" $own
      app_apart
    fi
  else app_user "$a" "it needs no root rights" own="${own#"$dir"} /var/cache/dnscrypt-proxy /var/log/dnscrypt-proxy"; fi
  app_drop ini @ user_name "its own account, given when it is started" if='^(root|toor|0)$'

  # ---- log ----
  x=$(app_get ini @ log_file) || x=""; [[ $x == /dev/null ]] && { app_drop ini @ log_file "nothing was logged"; x=""; }
  app_set ini @ log_level 2 "errors and warnings are logged" ok='~^[0-3]$' unset=ok
  # daemon(8) throws away what the program prints.
  if [[ $APP_OS == freebsd && -z $x ]]; then app_set ini @ use_syslog true "nothing was logged"; fi
  app_set ini @ log_files_max_size 10 "log files without a limit" ok='~^[1-9]' unset=ok
  app_drop ini @ tls_key_log_file "it wrote the keys of its encrypted connections to a file"
  app_set ini @ cert_ignore_timestamp false "certificates that ran out were accepted" unset=ok
  app_get ini @ server_names >/dev/null || app_set ini @ require_nolog true "only servers that say they keep no log" unset=ok

  # ---- status page (2.1.13 and later) ----
  if [[ $(app_get ini @ "[monitoring_ui]enabled") == true ]]; then
    v=$(app_get ini @ "[monitoring_ui]listen_address") || v=""
    if [[ -n $v ]] && ! [[ $v =~ ^(127\.|localhost:|\[::1\]:) ]] && ! listen_stays "$APP_TITLE status page" "${v##*:}" listen_address; then closes=${v##*:}; app_set ini @ "[monitoring_ui]listen_address" "\"127.0.0.1:${v##*:}\"" "the status page from this machine only"; fi
    app_set ini @ "[monitoring_ui]username" '"admin"' "the status page asked for no login" ok='~.' unset=ok
    v=$(app_get ini @ "[monitoring_ui]password") || v=""
    if app_weak_password "$v" admin; then
      p=$DNSCRYPT_UI_PASSWORD; [[ -n $p ]] && app_weak_password "$p" && { report "$APP_TITLE: DNSCRYPT_UI_PASSWORD is weak - not used"; p=""; }
      p=${p//\\/\\\\}; p=${p//\"/\\\"}   # as TOML writes them
      app_set ini @ "[monitoring_ui]password" "\"${p:-$(app_password dnscrypt-proxy-ui)}\"" "no password, or the well-known one" secret
    fi
  fi

  # ---- whom it believes ----
  for x in $(dnscrypt_sections sources "$conf"); do
    while IFS= read -r v; do [[ $v =~ ^https://(raw\.githubusercontent\.com/DNSCrypt/|download\.dnscrypt\.(info|net)/|ipv6\.download\.dnscrypt\.info/|cdn\.jsdelivr\.net/gh/DNSCrypt/|dnsr\.evilvibes\.com/) ]] || report "$APP_TITLE: the list of servers $x comes from $v - compare it with the README"; done < <({ app_get ini @ "[sources.$x]url"; app_get ini @ "[sources.$x]urls"; } | grep -oE "https?://[^'\", ]+")
  done
  for x in $(dnscrypt_sections static "$conf"); do report "$APP_TITLE: $x is a server written into the settings by hand - when the README does not name it, take its section out"; done
  for x in proxy http_proxy; do v=$(app_get ini @ $x) && [[ -n $v ]] && report "$APP_TITLE: all its questions pass through $v ($x) - compare it with the README"; done
  for k in forwarding_rules cloaking_rules "[captive_portals]map_file" "[blocked_names]blocked_names_file" "[blocked_ips]blocked_ips_file" "[allowed_names]allowed_names_file" "[allowed_ips]allowed_ips_file"; do
    x=$(app_get ini @ "$k") && [[ -n $x ]] || continue; [[ $x == /* ]] || x=$dir/$x; [[ -f $x ]] || continue
    app_nowrite "$x" "it decides which names are found, and where"
    [[ $k == *_rules ]] && while read -r p v; do bsd_dns_public "$v" && report "$APP_TITLE: $x sends $p to $v - compare it with the README"; done < <(awk '!/^[ \t]*#/ && NF > 1 { n = split($2, a, ","); for (i = 1; i <= n; i++) print $1, a[i] }' "$x")
  done

  # ---- files ----
  if [[ -n $(app_get ini @ "[monitoring_ui]password") ]]; then app_secret "$conf" "$a" "it holds the password of the status page"; else app_nowrite "$conf" "it decides whom the names are asked"; fi
  for k in "[local_doh]cert_key_file" "[monitoring_ui]tls_key"; do x=$(app_get ini @ "$k") && [[ -n $x ]] && { [[ $x == /* ]] || x=$dir/$x; bsd_dns_key "$x" "$a" "$dir" "a private key"; }; done
  bsd_dns_dir "$dir" 022 "" "others could change the settings"
  for x in $own; do [[ $x == "$dir" ]] || bsd_dns_dir "${x%/*}" 027 "" "which names were looked up is nobody's business"; done
  app_commit check="dnscrypt_check $conf $a" ${closes:+closes="$closes"} wait=40 done="own account, log on, status page local and with a password, settings not writable by others"
}

# ---------- conserver (conserver.cf(5), conserver.passwd(5)) ----------
conserver_files() { # main file -> it and what its "#include" lines name
  local f x q=("$1") seen=" "
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while IFS= read -r x; do [[ $x == /* ]] || x=${1%/*}/$x; q+=("$x"); done < <(sed -nE 's/^[[:space:]]*#include[[:space:]]+([^[:space:]]+).*/\1/p' "$f")
  done
}
conserver_edit() { bsd_dns_block conserver "$1" "${@:2}"; }
conserver_passwd() { # file 0|1: with 1 (only root can check logins of this machine), a user without a password gets the one of his login on this machine; one who has no login here stays (reported)
  local l u; while IFS= read -r l || [[ -n $l ]]; do
    if (( $2 )) && [[ $l =~ ^[[:space:]]*([^#:[:space:]]+)[[:space:]]*:[[:space:]]*$ ]]; then u=${BASH_REMATCH[1]}; if [[ $u == '*any*' ]] || id "$u" >/dev/null 2>&1; then l="$u:*passwd*"; fi; fi
    printf '%s\n' "$l"
  done <"$1"
}
conserver_check() { # settings-file: a file without any console is no mistake of ours
  local o rc; o=$(timeout 30 conserver -S -C "$1" 2>&1); rc=$?; echo "$o"; (( rc == 0 )) && return 0
  ! grep -E 'ERROR' <<<"$o" | grep -v 'no consoles found' | grep -q . && grep -q 'no consoles found' <<<"$o"
}
conserver_harden() {
  local conf w wh=() pw a=root x v p f facts keep move logs=() nouser=1 exe login=1 why
  if [[ $APP_OS == freebsd ]]; then wh=(rc:conserver_flags); conf=$APP_ETC/conserver.cf; pw=$APP_ETC/conserver.passwd
  else for x in /etc/conserver/server.conf /etc/conserver/server.local; do [[ -f $x ]] && wh+=("$x:OPTS"); done; conf=/etc/conserver/conserver.cf; pw=/etc/conserver/conserver.passwd; id conservr >/dev/null 2>&1 && a=conservr; fi
  for w in "${wh[@]}"; do x=$(app_arg_get "$w" -C) && [[ $x == /* ]] && conf=$x; x=$(app_arg_get "$w" -P) && [[ $x == /* ]] && pw=$x; done
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  mapfile -t x < <(conserver_files "$conf"); app_layers "${x[@]}"; facts=$(bsd_dns_facts conserver)
  x=$(awk -F'\t' '$2 ~ /^config [^>]*>passwdfile$/ { v = $3 } END { print v }' <<<"$facts"); x=${x//\"/}; [[ $x == /* ]] && pw=$x

  # ---- command line ----
  for w in "${wh[@]}"; do
    app_arg_drop "$w" "-DD|-DDD|-D" "no debug output"
    app_arg_drop "$w" -E "connections without encryption were accepted"
    app_arg_drop "$w" -L "nothing was logged" value if='^/dev/null$'
  done

  # ---- who gets to the consoles without a password ----
  # "*passwd*", and every user when there is no such file, means the password of the login on this machine, which only a server
  # that runs as root can check. Debian's has an account of its own: with such users it would let nobody in.
  if [[ $a != root ]]; then
    x=$(_app_prop_get "$APP_UNIT" "[Service]User"); v=0; [[ ! -f $pw ]] || grep -qE '^[^#]*:[[:space:]]*\*passwd\*' "$pw" && v=1
    if [[ $x == root || $x == 0 ]] && (( v )); then a=root; report "$APP_TITLE: it runs as root ($APP_UNIT.service) and its users have the passwords of their logins here, which only root can check - give them passwords of their own in $pw (openssl passwd -6), then set User=conservr"
    else login=0; fi
  fi
  if [[ -f $pw ]]; then
    grep -E '^[[:space:]]*[^#:[:space:]]+[[:space:]]*:' "$pw" | { (( login )) && cat || grep -vE ':[[:space:]]*\*passwd\*'; } | grep -q . && nouser=0
    app_edit "$pw" "users without a password use the one of their login here" conserver_passwd $login
    while IFS= read -r x; do report "$APP_TITLE: $x needs no password in $pw, $( (( login )) && echo "and has no login on this machine" || echo "and the server's own account cannot check the one of a login here") - give that line a password (openssl passwd -6)"; done < <(conserver_passwd "$pw" $login | sed -nE 's/^[[:space:]]*([^#:[:space:]]+)[[:space:]]*:[[:space:]]*$/\1/p')
    app_secret "$pw" "$a" "it holds the passwords"
  elif (( login )); then nouser=0; fi
  why="names no user yet"; (( login )) || why="names no user whose password it can check (it cannot check logins of this machine)"
  for w in "${wh[@]}"; do
    x=$(app_arg_get "$w" -a) && [[ $x == t* ]] || continue
    if (( nouser )); then report "$APP_TITLE: every address gets to the consoles without a password (-a $x in ${w#rc:}). $pw $why: add them, then run this again"
    else app_arg "$w" -a a "every address came in without a password"; fi
  done
  app_together
  while IFS=$'\t' read -r f p v; do
    keep=""; move=""
    for x in ${v//,/ }; do x=${x//\"/}; if [[ $x == 127.* || $x == localhost || $x == ::1 ]] || in_list "$x" "${CONSERVER_TRUSTED[@]}"; then keep+="${keep:+, }$x"; else move+="${move:+, }$x"; fi; done
    [[ -n $move ]] || continue
    if (( nouser )); then report "$APP_TITLE: $move get(s) to the consoles without a password (trusted). $pw $why: add them, then run this again"; continue; fi
    app_edit "$f" "$move: with a password only (CONSERVER_TRUSTED keeps hosts as they are)" conserver_edit text "^$(sed 's/[][\.*^$+?(){}|]/\\&/g' <<<"$p")\$" "${keep:+trusted $keep; }allowed $move" "$v"
  done < <(awk -F'\t' '$2 ~ /^access [^>]*>trusted$/' <<<"$facts")
  for f in "${_APP_LAYERS[@]}"; do
    (( nouser )) || app_edit "$f" "unknown addresses came in without a password" conserver_edit text '^config [^>]*>defaultaccess$' "defaultaccess allowed" trusted
    for v in no false off; do app_edit "$f" "connections without encryption were accepted" conserver_edit text '^config [^>]*>sslrequired$' "sslrequired yes" $v; done
    app_edit "$f" "nothing was logged" conserver_edit del '^config [^>]*>logfile$' '^"?/dev/null"?$' "nothing was logged"
  done
  app_apart
  grep -qE $'\taccess [^>]*>admin\t(.*[ ,])?\*' <<<"$facts" && report "$APP_TITLE: every user may stop the server and disconnect others (admin *) - name the README's administrators there"

  # ---- programs behind consoles ----
  while IFS=$'\t' read -r f p v; do
    x=${v//\"/}; exe=${x%%[[:space:]]*}
    if [[ -z $exe ]]; then
      [[ $p == *'>exec' && $a == root ]] && ! awk -F'\t' -v p="${p%>exec}>execrunas" '$2 == p { f = 1 } END { exit !f }' <<<"$facts" && report "$APP_TITLE: ${p%>*} is a shell of root for everyone who may open it - take it out, or give it an execrunas line, unless the README wants that"
      continue; fi
    [[ $exe == /* && -f $exe ]] || continue
    if ! is_pkg_file "$exe"; then app_nowrite "$exe" "$APP_TITLE runs it"; report "$APP_TITLE: ${p%>*} runs $exe, which is in no package - read it, and take it out when the README does not need it"; fi
  done < <(awk -F'\t' '$2 ~ /^(console|default) [^>]*>(exec|initcmd)$/' <<<"$facts")

  # ---- files ----
  for f in "${_APP_LAYERS[@]}"; do
    if grep -qE '^[[:space:]]*(password|kg)[[:space:]]' "$f"; then app_secret "$f" "$a" "it holds passwords"; else app_nowrite "$f" "it decides who gets to the consoles"; fi; bsd_dns_dir "${f%/*}" 022 "" "others could change the settings"; done
  x=$(awk -F'\t' '$2 ~ /^config [^>]*>sslcredentials$/ { v = $3 } END { print v }' <<<"$facts"); x=${x//\"/}; [[ -f $x ]] && app_secret "$x" "$a" "a private key"
  # What people type at a console ends up in its log.
  while IFS= read -r x; do x=${x//\"/}; [[ $x == /*/* && $x != /dev/* ]] && logs+=("${x%/*}"); done < <(awk -F'\t' '$2 ~ />(logfile|unifiedlog)$/ { print $3 }' <<<"$facts" | sort -u)
  [[ $APP_OS == linux ]] && logs+=(/var/log/conserver)
  while IFS= read -r x; do bsd_dns_dir "$x" 027 "" "what is typed at the consoles is in there"; done < <(printf '%s\n' "${logs[@]}" | sort -u)
  [[ $a == root ]] || app_user "$a" "the console server has an account of its own" own="/var/log/conserver /run/conserver"
  # Each of its child processes listens on a TCP port the system picks; only the port of the parent stays the same.
  BSD_DNS_TCP=1; w=(); for x in "${wh[@]}"; do [[ $x == rc:* ]] && w+=(/etc/rc.conf /etc/rc.conf.local) || w+=("${x%:*}"); done; bsd_dns_ports "${_APP_LAYERS[@]}" "${w[@]}"
  app_commit check="conserver_check $conf" done="a password for everyone but this machine, encrypted, logs and settings private"
}

# ---------- Tor (tor(1)) ----------
# torrc with the rules Linux has (torrc_stream), whether the README names Tor or not (always=yes); and what those rules leave:
# the variables of rc.conf, further instances and included files, the log, the way out, programs, folders.
tor_files() { # torrc -> it and what its %include lines name
  local f x q=("$1") seen=" "
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while IFS= read -r x; do x=${x//\"/}; [[ -d $x ]] && x+="/*"; for x in $x; do q+=("$x"); done; done < <(sed -nE 's/^[[:space:]]*%include[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1/p' "$(_app_now "$f")")
  done
}
tor_get() { awk -v k="$1" '/^[ \t]*#/ { next } tolower($1) == k { v = $0; sub(/^[ \t]*[^ \t]+[ \t]*/, "", v); sub(/[ \t]+#.*/, "", v); sub(/[ \t\r]+$/, "", v); print v }' "${_APP_LAYERS[@]}"; }   # keyword in lower case -> its values in every file
# tor_wrap FILE AUTH "PROGRAMS": torrc_stream, told by AUTH that another file sets the control port's password; then what it does not know.
tor_wrap() {
  local n=0; : >"$_APP_T/tor.wrap"
  if (( $2 )); then printf 'HashedControlPassword x\nSafeSocks 1\n' >"$_APP_T/tor.wrap"; n=2; fi
  cat "$1" >>"$_APP_T/tor.wrap"
  torrc_stream "$_APP_T/tor.wrap" | tail -n +$((n + 1)) | _TB=" $3 " _TE=${TOR_EXIT,,} awk '
    function off(why) { print "# disabled by cp scripts (" why "): " $0 }
    /^[ \t]*(#|$)/ { print; next }
    { k = tolower($1); v = $2 }
    k == "user" && v ~ /^(root|toor|0)$/ { off("tor_user in rc.conf names its account"); next }
    k == "log" && tolower(v) ~ /^(debug|info)(-|$)/ { off("writes down what its users do"); next }
    k == "log" && $0 ~ /\/dev\/null/ { off("nothing was logged"); next }
    (k == "clienttransportplugin" || k == "servertransportplugin") { for (i = 3; i <= NF; i++) if ($i ~ /^\// && index(ENVIRON["_TB"], " " $i " ")) { off("a program from no package"); next } }
    k == "exitrelay" && v == "1" && ENVIRON["_TE"] != "yes" { print "ExitRelay 0"; next }
    { print }'
}
# As the account rc.conf names at that moment (before and after the change): Tor refuses a data folder that is somebody else's.
tor_check() { # torrc data-folder
  local u; u=$(rc_get tor_user); u=${u:-_tor}; bsd_dns_root "$u" && u=""
  tor --verify-config -f "$1" --DataDirectory "$2" ${u:+--User "$u"}
}
tor_harden() {
  local base a=_tor root=0 x v f i name conf data bad auth low=0 logd=/var/log/tor first=1 flags onion=()
  base=$(bsd_dns_rc tor_conf "$APP_ETC/tor/torrc"); x=$(bsd_dns_rc tor_user _tor); bsd_dns_root "$x" && root=1 || a=$x
  id "$a" >/dev/null 2>&1 || { report "$APP_TITLE: there is no account $a"; return; }
  # a %include line that reads a file or folder from no package the README does not name (lib/common.sh)
  include_lines "$APP_TITLE" "tor" "$base" tor "" "$TOR_WEAK_RE"

  # Tor does not start, and fails its own test, while others can look into the folder of an onion service: that comes first.
  for i in "$base" "$base"@*; do
    [[ -f $i ]] || continue; mapfile -t x < <(tor_files "$i"); app_layers "${x[@]}"
    while read -r x; do [[ -n $x ]] && onion+=("$x"); done < <(tor_get hiddenservicedir)
  done
  for x in "${onion[@]}"; do bsd_dns_dir "$x" 077 "" "the keys of an onion service"; done
  (( ${#_APP_OP[@]} )) && app_commit

  # ---- command line: it overrules torrc ----
  flags=$(_app_rc_get tor_flags 2>/dev/null)
  app_arg_drop rc:tor_flags "--SafeLogging|--safelogging|-SafeLogging" "Tor keeps addresses out of its log" value if='^0$'
  app_arg_drop rc:tor_flags "--DisableDebuggerAttachment|--disabledebuggerattachment" "no debugger may attach to it" value if='^0$'
  app_arg_drop rc:tor_flags "--ConnectionPadding|--connectionpadding" "padding against traffic analysis" value if='^0$'
  app_arg_drop rc:tor_flags "--User|--user" "its own account" value if='^(root|toor|0)$'
  app_arg_drop rc:tor_flags "--Log|--log" "nothing was logged" value if='/dev/null'
  [[ ${TOR_HTTP_TUNNEL,,} == yes ]] || app_arg_drop rc:tor_flags "--HTTPTunnelPort|--httptunnelport" "a web proxy for any program (TOR_HTTP_TUNNEL)" value
  app_arg_drop rc:tor_flags "--ControlPort|--controlport" "a control port open to other machines" value if='^([1-9][0-9.]*|\[?[0-9a-f:]*\]?):[0-9]+$'
  grep -qiE -- '--(ControlPort|ControlSocket|SocksPort|SocksPolicy|UseBridges|Bridge|ExitPolicy|ORPort)' <<<"$flags" && report "$APP_TITLE: tor_flags in rc.conf overrules torrc ($flags) - keep such settings in torrc"

  # ---- the default instance and those of tor_instances ----
  for i in main $(bsd_dns_rc tor_instances ""); do
    name=${i%%:*}; conf=$base; data=$(bsd_dns_rc tor_datadir /var/db/tor)
    if [[ $i == *:* ]]; then IFS=: read -r _ conf x _ _ data <<<"$i"; bsd_dns_root "$x" && report "$APP_TITLE: the instance $name runs as $x (tor_instances in rc.conf) - name an account of its own there"
    elif [[ $i != main ]]; then conf=$base@$name; data=$data/instance@$name; fi
    if [[ ! -f $conf ]]; then [[ $i == main ]] || report "$APP_TITLE: no settings file $conf for the instance $name"; continue; fi
    mapfile -t x < <(tor_files "$conf"); app_layers "${x[@]}"
    # A port below 1024 is only open to root: rc.d can start it as root and let Tor change the account itself.
    if (( first )); then
      for x in socksport controlport orport dirport dnsport transport natdport httptunnelport extorport; do while read -r v _; do v=${v##*:}; [[ $v =~ ^[0-9]+$ ]] && (( v > 0 && v < 1024 )) && low=1; done < <(tor_get $x); done
      if (( root )); then
        app_together
        app_rc tor_user "$a" "it needs no root rights"; app_rc tor_group "$(id -gn "$a")" "not the group of root" ok='!~^(wheel|root|0)$' unset=ok
        (( low )) && app_rc tor_setuid YES "root only opens the port below 1024"
        bsd_dns_own "$a" "$data" $logd /var/run/tor "${onion[@]}"
        app_apart
      fi
      first=0
    fi
    bad=""; for x in $( { tor_get clienttransportplugin; tor_get servertransportplugin; } | grep -oE '(^|[[:space:]])/[^[:space:]]+'); do [[ $bad == *"$x "* ]] || is_pkg_file "$x" || bad+="$x "; done
    auth=0; { [[ -n $(tor_get hashedcontrolpassword) ]] || [[ $(tor_get cookieauthentication | tail -1) == 1 ]]; } && auth=1
    app_together
    for f in "${_APP_LAYERS[@]}"; do
      # an included file gets no SafeSocks line of its own
      v=$auth; [[ $f == "$conf" ]] && v=0; [[ $f == "$conf" && $auth == 1 && -z $(awk 'tolower($1) == "hashedcontrolpassword" || tolower($1) == "cookieauthentication"' "$f") ]] && v=1
      app_edit "$f" "safe log, no open control port, no tunnel or bridge the README did not choose, no program from no package" tor_wrap "$v" "$bad"
      app_nowrite "$f" "it decides who may use Tor, and how"; bsd_dns_dir "${f%/*}" 022 "" "others could change the settings"
    done
    app_apart
    if [[ ${TOR_EXIT,,} != yes ]] && [[ -n $(tor_get orport | grep -v '^0') && -z $(tor_get exitrelay) ]] && { tor_get exitpolicy; tor_get reducedexitpolicy | sed 's/^1/accept a short list/'; } | grep -qiE '^accept6?[[:space:]]'; then
      app_edit "$conf" "strangers reached the Internet from this machine (TOR_EXIT)" bsd_dns_add "ExitRelay 0"; fi
    # rc.d starts it as a daemon: without a Log line it then writes nothing at all.
    if [[ -z $(tor_get log | grep -viE '^(debug|info)|/dev/null|[[:space:]]std(out|err)$') && $flags != *--[Ll]og* ]]; then
      if [[ -d $logd && ( $(_app_fowner $logd) == "$a" || $root == 1 ) ]]; then v="Log notice file $logd/notices$([[ $i == main ]] || echo "-$name").log"; else v="Log notice syslog"; fi
      app_edit "$conf" "it logged nothing" bsd_dns_add "$v"; fi
    # ---- what stays to be looked at ----
    if (( ! ${#TOR_SOCKS_ALLOW[@]} )) && ! tor_get sockspolicy | grep -qE 'reject[[:space:]]+\*' && tor_get socksport | grep -vE '^(127\.|localhost|\[::1\]|unix:|0([[:space:]]|$)|auto|[0-9]+([[:space:]]|$))' | grep -q .; then
      report "$APP_TITLE: the SocksPort of $conf is open to the network and no SocksPolicy rejects the rest - set TOR_SOCKS_ALLOW to the README's networks"; fi
    for x in httpproxy httpsproxy socks4proxy socks5proxy; do v=$(tor_get $x | tail -1); [[ -n $v ]] && report "$APP_TITLE: all its connections pass through $v ($x) - compare it with the README"; done
    [[ $(tor_get hiddenservicenonanonymousmode | tail -1) == 1 ]] && report "$APP_TITLE: HiddenServiceNonAnonymousMode 1: its onion services hide nobody - take it out unless the README wants that"
    bsd_dns_dir "$data" 077 "" "its keys and state"; bsd_dns_dir $logd 027 "" "its log is nobody's business"; bsd_dns_dir /var/run/tor 022 "" "others could take the place of its socket"
    app_commit check="tor_check $conf $data" done="$([[ $i == main ]] || echo "instance $name: ")own account, a log, no way out for strangers, folders private"
  done
}
