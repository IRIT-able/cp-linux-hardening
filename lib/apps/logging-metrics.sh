#!/usr/bin/env bash
# lib/apps/logging-metrics.sh - programs that collect logs and measurements: syslog-ng, Telegraf, collectd, Kibana,
# Graphite carbon and Grafana Loki (Linux and FreeBSD).
# Changed: programs no package installed that the settings start, log files everyone can read, debug and profiling, root as the
# account, old TLS versions and weak ciphers, protection against foreign pages switched off (Kibana), pickle data that runs
# code (carbon), limits set to none, settings with passwords readable by all.
# Reported only: ports open to everyone without a password, because the machines that send their data here are not known.
# SYSLOG_NG_FIX, TELEGRAF_FIX, COLLECTD_FIX, KIBANA_FIX, GRAPHITE_CARBON_FIX, LOKI_FIX="no" only report.

app_opt_list LOGGING_PROGRAMS_KEEP    # programs of the README that syslog-ng, Telegraf or collectd may start although no package brought them
app_opt_list COLLECTD_SERVERS         # hosts the README says collectd sends to; other servers outside this network go (empty: only reported)
app_opt COLLECTD_SECURITY_LEVEL ""    # the README's level for received readings, "Sign" or "Encrypt" (empty: Sign)
app_opt COLLECTD_FORWARD "no"         # "yes": the README wants collectd to pass on what it receives
app_opt KIBANA_LISTEN ""              # the address the README gives; empty: only reported
app_opt KIBANA_ANONYMOUS ""           # "no": nobody may use Kibana without signing in
app_opt GRAPHITE_CARBON_LISTEN ""
app_opt LOKI_LISTEN ""

app_register syslog-ng "syslog-ng" have="syslog-ng" unit="syslog-ng" rc="syslog-ng syslog_ng" names="syslogng syslog-ng-core"
app_register telegraf "Telegraf" have="telegraf" unit="telegraf" rc="telegraf"
app_register collectd "collectd" have="collectd" unit="collectd" rc="collectd" names="collectd5 collectd-core" always=yes
app_register kibana "Kibana" have="/usr/share/kibana/bin/kibana /usr/local/www/kibana[0-9]*" unit="kibana" rc="kibana" names="kibana[0-9]*"
app_register graphite-carbon "Graphite carbon" have="carbon-cache carbon-cache.py /opt/graphite/bin/carbon-cache.py" unit="carbon-cache carbon-relay@* carbon-aggregator@*" names="carbon graphite carbon-relay carbon-aggregator" os=linux   # FreeBSD 15 has no package of it
# Debian has another "loki" (a genetics program without a service), so the settings file or the FreeBSD program decides.
app_register loki "Grafana Loki" have="/etc/loki/*.y*ml /usr/local/bin/loki" unit="loki" rc="loki" names="grafana-loki grafana-loki[0-9]"

# ---------- shared ----------
logging_metrics_prog_bad() { # command line: true when it starts a program or script that no package installed, or a network shell
  local w p first=1 runner=0 c=$1
  while [[ $c =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+(.*)$ ]]; do c=${BASH_REMATCH[1]}; done   # VAR=value in front
  [[ $c =~ /dev/(tcp|udp)/|(curl|wget)[^|]*\|[[:space:]]*(/[a-z/]*/)?(ba|da|z|k)?sh([^[:alnum:]_.-]|$) ]] && return 0
  [[ $c =~ (python|perl|ruby|php)[0-9.]*[[:space:]].*-[a-z]*[cer][[:space:]].*(socket|pty\.spawn|fsockopen|b64decode|base64) ]] && return 0
  # netcat may ask a service on this machine for its numbers or try a port (-z); listening, starting a program or talking to others is no measurement
  if [[ $c =~ (^|[^[:alnum:]_.-])(nc|ncat|netcat|socat)([[:space:]]|$) ]]; then
    [[ $c =~ (nc|ncat|netcat|socat)[[:space:]]([^\|\;]*[[:space:]])?-[a-z]*[ecl]([[:space:]]|$)|--(exec|sh-exec|listen)|(exec|system|listen):|-listen ]] && return 0
    [[ $c =~ localhost|127\.0\.0\.1|::1|unix|[[:space:]]-[a-z]*z ]] || return 0
  fi
  while IFS= read -r w; do
    [[ -n $w ]] || continue
    p=$w; [[ $p == /* ]] || { (( first )) && p=$(PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin type -P "$w"); }
    if (( first )); then
      first=0; [[ -n $p ]] || return 1   # a name that is nowhere cannot run
      case ${p##*/} in sh|bash|dash|zsh|csh|tcsh|ksh|python*|perl*|ruby*|php*|node|lua*|env|sudo|doas|nohup|timeout|nice|setsid|xargs) runner=1 ;; esac
    elif [[ $p == /* ]] && [[ -f $p || ! -e $p ]] && [[ $p != /dev/* && $p != /proc/* && $p != /sys/* ]]; then
      # behind a shell or an interpreter: a script, not a data file it reads
      [[ -x $p || $p =~ \.(sh|py|pl|rb|php|lua|js)$ ]] || [[ $(head -c 2 "$p" 2>/dev/null) == '#!' ]] || continue
    else continue; fi
    in_list "$p" "${LOGGING_PROGRAMS_KEEP[@]}" && continue
    declare -F is_protected_path >/dev/null && is_protected_path "$p" && continue
    is_pkg_file "$p" || return 0
    (( runner )) || return 1
  done < <(tr "\"'\`;|&()<>,= " '\n' <<<"$c")
  return 1
}
logging_metrics_open() { [[ -n $(find -L "$1" -prune \( -perm -004 -o -perm -002 \) 2>/dev/null) ]]; }   # others can read or change it
logging_metrics_no_login() { sed -E 's,//[^/@[:space:]]*@,//,g' <<<"${1%%\?*}"; }   # an address without the name and password in it
logging_metrics_has_secret() { grep -qiE '^[^#;]*(passw|passphrase|secret|token|api_?key|access_key|community)' "$1" 2>/dev/null; }
logging_metrics_https_ok() { # URL [CA-FILE] -> 0 when its certificate is one this machine trusts
  command -v curl >/dev/null || return 1
  curl -sS -m 6 ${2:+--cacert "$2"} -o /dev/null "$1" >/dev/null 2>&1
}
logging_metrics_local() { [[ $1 =~ ^(tcp|udp|http|https)?(://)?(127\.|localhost|\[?::1|unix) || $1 == unix* || $1 == /* ]]; }   # an address only this machine reaches

logging_metrics_unit() { [[ $APP_OS == linux && -n $APP_UNIT ]] && app_arg_get unit "$1"; }   # an option in ExecStart of the systemd unit
logging_metrics_rc() { [[ $APP_OS == freebsd ]] && declare -F rc_get >/dev/null && rc_get "$1" 2>/dev/null; }   # a variable of rc.conf: the rc.d scripts take the path of the settings from there

logging_metrics_files() { # folder -> the *.conf files in it and in the folders below, sorted
  [[ -d $1 ]] && find -L "$1" -type f -name '*.conf' 2>/dev/null | LC_ALL=C sort
}
logging_metrics_data() { # folder of a settings file -> the folder, when it can only be the program's own; 1 for one it shares with the system
  local d; [[ $1 == /* && -d $1 ]] || return 1; d=$(readlink -f "$1") || return 1
  case $d in *[[:space:]]*|/etc|/etc/*|/usr|/usr/*|/bin*|/sbin*|/lib*|/boot*|/dev*|/proc*|/sys*|/root*|/home*) return 1 ;; esac
  [[ $d == /*/* ]] && { [[ $d != /var/* && $d != /private/* ]] || [[ $d == /*/*/* ]]; } && echo "$d"
}
logging_metrics_chown() { local a=$1 d; shift; for d; do [[ -e $d ]] && find "$d" -user root -exec chown -h "$a" {} +; done; return 0; }   # what a program wrote as root

# ---------- syslog-ng ----------
# syslog-ng.conf is made of statements in braces that may run over several lines, so it is read character by character.
# _SO=scan prints what is there, a tab between the fields:
#   P block command | N source driver port plain|tls | D destination driver host plain|tls | F destination file
#   R destination (used in a log path) | S source (this machine's own messages) | T filter
# _SO=fix prints the corrected text; _SW says what: "programs" (_SP holds the commands of program() to switch off, one a line),
# "modes" or "tls".
syslog_ng_text() { # file
  # shellcheck disable=SC2016
  LC_ALL=C awk 'function low(s) { s = tolower(s); gsub(/_/, "-", s); return s }
    function trim(s) { sub(/^[ \t\r\n]+/, "", s); sub(/[ \t\r\n]+$/, "", s); return s }
    function z(s) { return s == "" ? "-" : s }   # an empty field would vanish in "read"
    function arg1(s,   q, k) { s = trim(s); q = substr(s, 1, 1)   # the first argument, without quotes
      if (q == "\"" || q == "\047") { s = substr(s, 2); for (k = 1; k <= length(s); k++) { if (q == "\"" && substr(s, k, 1) == "\\") { k++; continue } if (substr(s, k, 1) == q) break } s = substr(s, 1, k - 1); gsub(/\\"/, "\"", s); return s }
      sub(/[ \t\r\n(].*$/, "", s); return s }
    function blk(   d) { for (d = bd; d > 0; d--) if (BT[d] ~ /^(source|destination|options|log|filter|parser|rewrite|template|block)$/) return BT[d]; return "" }
    function octal(x,   o) { if (x ~ /^0/) return x; x += 0; o = ""; while (x > 0) { o = (x % 8) o; x = int(x / 8) } while (length(o) < 3) o = "0" o; return o }   # perm(438) is 0666: without a 0 in front it is a decimal number
    function rep(a, b, t) { RA[++nr] = a; RB[nr] = b; RX[nr] = t }
    function off(a, b,   t, l, r, k) {   # the text from a to b becomes a comment on lines of its own
      k = b + 1; while (substr(S, k, 1) ~ /[ \t]/) k++; if (substr(S, k, 1) == ";") b = k
      t = substr(S, a, b - a + 1); gsub(/\n/, "\n" OFF, t); t = OFF t
      for (k = a - 1; k > 0 && substr(S, k, 1) ~ /[ \t]/; k--); if (k > 0 && substr(S, k, 1) != "\n") t = "\n" t
      for (k = b + 1; k <= len && substr(S, k, 1) ~ /[ \t\r]/; k++); if (substr(S, k, 1) != "\n") t = t "\n"
      rep(a, b, t) }
    function call(n, a, o, c, par, b,   v, t, k, m, x) {   # name( at a, ( at o, ) at c, inside the call par, in a block b
      v = trim(substr(S, o + 1, c - o - 1)); t = low(v); gsub(/[\n\t]/, " ", t)
      if (OP == "scan") {
        if (n == "program" && (b == "source" || b == "destination")) { x = arg1(v); gsub(/[\n\t]/, " ", x); print "P\t" b "\t" x }
        if (par == "" && n ~ /^(network|syslog|tcp6?|udp6?|syslog-tcp|syslog-udp|default-network-drivers)$/) {
          x = match(t, /port *\( *"?[0-9]+/) ? substr(t, RSTART, RLENGTH) : ""; gsub(/[^0-9]/, "", x)
          m = (t ~ /(^|[^a-z-])tls *\(/) ? "tls" : "plain"
          if (b == "source") { k = match(t, /(^|[^a-z-])(localip|ip) *\( *"?[^") ]+/) ? substr(t, RSTART, RLENGTH) : ""; sub(/^.*\( *"?/, "", k); print "N\t" z(TN) "\t" n "\t" (x == "" ? "-" : x) "\t" m "\t" k }
          if (b == "destination") print "D\t" z(TN) "\t" n "\t" z(arg1(v)) "\t" m }
        if (par == "" && b == "source" && n ~ /^(system|unix-stream|unix-dgram|sun-streams|systemd-journal)$/) print "S\t" TN
        if (par == "" && b == "destination" && n == "file" && bd == 1) print "F\t" TN "\t" arg1(v)
        if (par == "" && n == "destination") print "R\t" arg1(v)
        if (n == "peer-verify" && b == "destination" && t ~ /no|untrusted/) print "V\t" z(TN)
        return }
      if (n == "program" && (b == "source" || b == "destination")) { if (OW != "programs") return; x = arg1(v); gsub(/[\n\t]/, " ", x); if (index("\n" ENVIRON["_SP"] "\n", "\n" x "\n")) off(a, c); return }
      # Log files are for their owner and group. Sockets and pipes keep their own mode: other programs use them.
      if ((n == "perm" || n == "dir-perm") && (b == "options" || b == "destination") && par !~ /^(unix-|usertty|pipe)/) {
        x = v; gsub(/"/, "", x); if (OW != "modes" || x !~ /^[0-9]+$/) return
        x = octal(x); if (x !~ /^[0-7]+$/ || length(x) < 3) return
        x = substr(x, length(x) - 2); k = substr(x, 1, 1); m = substr(x, 2, 1); t = substr(x, 3, 1)
        if (n == "perm") { if (t + 0 == 0 && m % 4 < 2) return; rep(o + 1, c - 1, "06" (m + 0 >= 4 ? 4 : 0) "0") }
        else { if (t % 4 < 2 && m % 4 < 2) return; rep(o + 1, c - 1, "0" k (m % 4 < 2 ? m : m - 2) (t % 4 < 2 ? t : t - 2)) }
        return }
      if (par != "tls" || OW != "tls") return
      if (n == "ssl-options") { x = v; for (k = 1; k <= 3; k++) { m = k == 1 ? "no-sslv3" : k == 2 ? "no-tlsv1" : "no-tlsv11"; if ((" " t " ") !~ ("[ ,\"]" m "[ ,\"]")) x = x (x == "" ? "" : (v ~ /,/ ? ", " : " ")) m } if (x != v) rep(o + 1, c - 1, x) }
      if (n == "cipher-suite" || n == "ciphers") { k = split(t, CW, /[:," ()]+/); for (m = 1; m <= k; m++) if (CW[m] ~ /^[+]?(all|complementofdefault|e?null|anull|adh|aecdh|exp(ort)?|low|rc4|des|3des|md5)$|(^|-)(rc4|null|des-cbc3?|md5|exp|adh|aecdh)(-|$)/) { off(a, c); break } }
      if (n == "allow-compress" && t ~ /yes|on|true|1/) rep(o + 1, c - 1, "no") }
    { S = S $0 "\n" }
    END {
      OP = ENVIRON["_SO"]; OW = ENVIRON["_SW"]; OFF = "# disabled by cp scripts: "; len = length(S); bd = pd = nw = inw = nr = 0; LW = ""; nl = 1
      for (i = 1; i <= len; i++) {
        c = substr(S, i, 1)
        if (c ~ /[A-Za-z0-9_.-]/) { if (!inw) { inw = 1; LS = i } nl = 0; continue }
        if (inw) { inw = 0; LW = low(substr(S, LS, i - LS)); if (!bd && !pd) W[++nw] = substr(S, LS, i - LS) }
        if (c == "\n") { nl = 1; continue }
        if (c ~ /[ \t\r]/) continue
        if (c == "#") { while (i <= len && substr(S, i, 1) != "\n") i++; nl = 1; continue }
        if (c == "@" && nl && !pd) { while (i <= len && substr(S, i, 1) != "\n") i++; nw = 0; continue }
        nl = 0
        if (c == "\"" || c == "\047") { a = i + 1; for (i++; i <= len; i++) { x = substr(S, i, 1); if (x == "\\" && c == "\"") { i++; continue } if (x == c) break } if (!bd && !pd) W[++nw] = substr(S, a, i - a); LW = ""; continue }   # a name may have quotes
        if (c == "(") { PN[++pd] = LW; PA[pd] = LS; PO[pd] = i; LW = ""; continue }
        if (c == ")") { if (pd > 0) { x = PN[pd]; a = PA[pd]; o = PO[pd]; pd--; if (x != "") call(x, a, o, i, pd ? PN[pd] : "", blk()) } LW = ""; continue }
        if (c == "{") { if (!bd) { BT[++bd] = low(W[1]); TN = W[2]; if (OP == "scan" && BT[1] == "filter") print "T\t" TN
                          if (BT[1] == "python") { while (i <= len && !(substr(S, i, 1) == "\n" && substr(S, i + 1, 1) == "}")) i++ } }
                        else BT[++bd] = LW
                        LW = ""; continue }
        if (c == "}") { if (bd) bd--; if (!bd) nw = 0; LW = ""; continue }
        if (c == ";" && !bd && !pd) nw = 0
        LW = "" }
      if (OP == "scan") exit 0
      for (i = 2; i <= nr; i++) for (k = i; k > 1 && RA[k] < RA[k - 1]; k--) { x = RA[k]; RA[k] = RA[k-1]; RA[k-1] = x; x = RB[k]; RB[k] = RB[k-1]; RB[k-1] = x; x = RX[k]; RX[k] = RX[k-1]; RX[k-1] = x }
      p = 1; for (i = 1; i <= nr; i++) { if (RA[i] < p) continue; printf "%s%s", substr(S, p, RA[i] - p), RX[i]; p = RB[i] + 1 }
      printf "%s", substr(S, p) }' "$1"
}
syslog_ng_scan() { _SO=scan syslog_ng_text "$1"; }
syslog_ng_fix() { _SO=fix _SW=$2 _SP=${3:-} syslog_ng_text "$1"; }   # file programs|modes|tls commands-to-switch-off
syslog_ng_uncomment() { # file destination: its log path was commented out; active again
  _D=$2 awk 'BEGIN { d = ENVIRON["_D"] } !done && /^[ \t]*#+.*[^a-z]log[ \t]*[{].*;[ \t]*[}][ \t]*;[ \t\r]*$/ || !done && /^#+log[ \t]*[{].*;[ \t]*[}][ \t]*;[ \t\r]*$/ {
      if (match($0, /destination[ \t]*[(][^)]*[)]/)) { x = substr($0, RSTART, RLENGTH); gsub(/^[^(]*[(][ \t]*|[ \t]*[)]$/, "", x); if (x == d) { sub(/^.*log[ \t]*[{]/, "log {"); done = 1 } } }
    { print }' "$1"
}
syslog_ng_append() { cat "$1"; printf '%s\n' "$2"; }
syslog_ng_harden() {
  local conf f x k a b c d scan bad="" src="" flt args dir open="" acct
  args=/etc/default/syslog-ng:SYSLOGNG_OPTS; [[ $APP_OS == freebsd ]] && args=rc:syslog_ng_flags
  # FreeBSD keeps it in /usr/local/etc itself; a folder syslog-ng there may be left from an old version.
  conf=$(app_arg_get $args "-f|--cfgfile" || logging_metrics_rc syslog_ng_config); [[ -f $conf ]] || conf=$(app_file "$APP_ETC/syslog-ng.conf" "$APP_ETC/syslog-ng/syslog-ng.conf") || { report "$APP_TITLE: no settings file found"; return; }
  dir=${conf%/*}; local -a inc=("$conf"); local i
  # The files it includes, and those they include (the package's own library, scl.conf, is left alone).
  for (( i = 0; i < ${#inc[@]} && i < 200; i++ )); do
    while IFS= read -r x; do
      [[ $x == /* ]] || x=$dir/$x; [[ -d $x ]] && x+="/*.conf"   # of a folder it reads only these
      for f in $x; do [[ -f $f && ${f##*/} != scl.conf && $f != */scl/* ]] && ! in_list "$f" "${inc[@]}" && inc+=("$f"); done
    done < <(sed -nE "s/^[[:space:]]*@include[[:space:]]+[\"']?([^\"'[:space:]]+)[\"']?.*/\1/p" "${inc[i]}")
  done
  app_layers "${inc[@]}"
  # With --user (or User= in the unit) it reads its settings and keys as that account.
  acct=$(app_arg_get $args "-u|--user") || { acct=""; [[ $APP_OS == linux && -n $APP_UNIT ]] && { acct=$(logging_metrics_unit "-u|--user") || acct=$(_app_prop_get "$APP_UNIT" "[Service]User"); }; }
  [[ -n $acct ]] && id "$acct" >/dev/null 2>&1 || acct=root

  scan=$(for f in "${_APP_LAYERS[@]}"; do syslog_ng_scan "$f"; done)
  while IFS=$'\t' read -r k a b c d x; do
    case $k in
      P) logging_metrics_prog_bad "$b" && { bad+="$b"$'\n'; info "$APP_TITLE: a $a starts a program that no package installed: ${b%% *} (LOGGING_PROGRAMS_KEEP=(...) keeps one the README names)"; } ;;
      N) logging_metrics_local "$x" || open+=" $a($b${c:+ port $c}, $d)" ;;
      D) logging_metrics_local "$c" || report "$APP_TITLE: destination $a sends messages to $c ($([[ $d == tls ]] && echo encrypted || echo not encrypted)) - right only when the README names that machine" ;;
      V) report "$APP_TITLE: destination $a does not check the certificate of the machine it sends to (peer-verify) - set it to required-trusted when its CA is known" ;;
    esac
  done <<<"$scan"
  [[ -n $open ]] && report "$APP_TITLE takes messages from the network from any sender:$open - let only the README's machines in (40-firewall.sh), or take the source out when the README has no log server"
  bad=${bad%$'\n'}
  # Three changes and not one: what one version refuses must not cost the others.
  app_edit @ "programs that no package installed" syslog_ng_fix programs "$bad"
  app_edit @ "log files not for everyone" syslog_ng_fix modes
  app_edit @ "TLS 1.2 with strong ciphers" syslog_ng_fix tls

  while IFS=$'\t' read -r k a b; do
    [[ $k == F && $b == /dev/null ]] && grep -qxF $'R\t'"$a" <<<"$scan" && report "$APP_TITLE: destination $a throws its messages away (/dev/null) - give it a file in /var/log when it should keep them"
  done <<<"$scan"
  # Sign-ins and system messages must reach a file: a destination that is defined but in no log path gets nothing.
  src=$(awk -F'\t' '$1 == "S" && $2 != "" { print $2; exit }' <<<"$scan")
  while IFS=$'\t' read -r k a b; do
    # only this machine's own files: one below a folder, with the sender in its name, is for what others send
    [[ $k == F && -n $a ]] && [[ $b =~ ^/var/log/(auth|authlog|secure|security|syslog|messages)(\.log)?$ ]] || continue
    grep -qxF $'R\t'"$a" <<<"$scan" && continue
    for f in "${_APP_LAYERS[@]}"; do
      grep -qE "^[[:space:]]*#.*log[[:space:]]*\{.*destination[[:space:]]*\([[:space:]]*${a}[[:space:]]*\)" "$f" && { app_edit "$f" "$b is written again" syslog_ng_uncomment "$a"; continue 2; }
    done
    x=f_${a#d_}; [[ ${b##*/} == auth* || ${b##*/} == secure* ]] && x=f_auth
    flt=$(awk -F'\t' -v n="$x" '$1 == "T" && ($2 == n || $2 == n "3") { print $2; exit }' <<<"$scan")
    if [[ -n $src && ( -n $flt || ${b##*/} == syslog ) ]]; then
      app_edit "$conf" "$b is written again" syslog_ng_append "log { source($src); ${flt:+filter($flt); }destination($a); };"
    else report "$APP_TITLE: $b is defined but no log path writes to it"; fi
  done <<<"$scan"
  awk -F'\t' '$1 == "R" { used[$2] = 1 } $1 == "D" { ok = 1 } $1 == "F" { f = $3; sub(/^.*\//, "", f)
      if ($3 ~ /^\/var\/log\// && f ~ /^(auth|secur|messages|syslog)/) ok = 1; else if ($3 != "/dev/null") other[$2] = 1 }
    END { for (d in other) if (d in used) ok = 1; exit !ok }' <<<"$scan" ||
    report "$APP_TITLE: no destination is a file for sign-ins and system messages (auth.log, syslog or messages in /var/log)"
  [[ -n $src ]] || report "$APP_TITLE: no source takes this machine's own messages (system() or /dev/log)"
  grep -hE '^[[:space:]]*@module[[:space:]]+confgen' "${_APP_LAYERS[@]}" 2>/dev/null | sed -nE 's/.*exec\("([^"]+)".*/\1/p' | while IFS= read -r x; do
    [[ $x == *'`'* ]] || echo "$x"; done >"$_APP_T/confgen"
  while IFS= read -r x; do logging_metrics_prog_bad "$x" && report "$APP_TITLE runs $x, which no package installed, each time it reads its settings (@module confgen) - take that line and the block that uses it out"; done <"$_APP_T/confgen"
  grep -qhE '^[[:space:]]*python[[:space:]]*\{' "${_APP_LAYERS[@]}" && report "$APP_TITLE: there is Python code in the settings - read it, it runs as root"

  app_arg_drop $args "-d|--debug" "writes the content of every message to its own log"
  app_arg_drop $args "-t|--trace" "writes the content of every message to its own log"
  for f in "${_APP_LAYERS[@]}"; do
    app_nowrite "$f" "who can change it can run programs as root"
    logging_metrics_has_secret "$f" && app_secret "$f" "$acct" "there is a password in it"
  done
  while IFS= read -r f; do [[ -f $f ]] && app_secret "$f" "$acct" "private key"; done < <(sed -nE 's/^[^#]*key-file[[:space:]]*\([[:space:]]*"?([^")]+)"?[[:space:]]*\).*/\1/p' "${_APP_LAYERS[@]}" | sort -u)
  app_commit check="syslog-ng -s -f $conf" done="log files private, no unknown programs, sign-ins are logged"
}

# ---------- Telegraf ----------
# The settings are TOML: [[inputs.exec]] is one use of a plugin, and it ends at the next header that is not part of it.
# _TO=scan prints, a tab between the fields:
#   P plugin command | O plugin address (a listener without a password) | W plugin password | K plugin urls CA-file (certificate not checked)
# _TO=fix prints the corrected text. _TP: commands to switch off, one a line. _TK: addresses whose certificate can be checked.
# _TV=tls: old TLS versions and ciphers.
telegraf_text() { # file
  # shellcheck disable=SC2016
  LC_ALL=C awk 'function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
    # strs(t): the quoted strings of t in ST[1..NS]; BAL: more [ than ] outside strings; a comment ends the line
    function strs(t,   k, c, q, w) { NS = 0; BAL = 0
      for (k = 1; k <= length(t); k++) { c = substr(t, k, 1)
        if (c == "#") { while (k <= length(t) && substr(t, k, 1) != "\n") k++; continue }
        if (c == "[") BAL++; if (c == "]") BAL--
        if (c != "\"" && c != "\047") continue
        q = c; w = ""; for (k++; k <= length(t); k++) { c = substr(t, k, 1); if (c == "\\" && q == "\"") { k++; w = w substr(t, k, 1); continue } if (c == q) break; w = w c }
        ST[++NS] = w } }
    function bad(x) { return index("\n" ENVIRON["_TP"] "\n", "\n" x "\n") }
    { L[++n] = $0 }
    END { OP = ENVIRON["_TO"]; OFF = "# disabled by cp scripts: "; nt = 0
      for (i = 1; i <= n; i++) {
        t = trim(L[i]); if (t == "" || t ~ /^#/) continue
        if (t ~ /^\[/) { h = t; sub(/[ \t]*#.*$/, "", h); gsub(/^\[+|\]+$/, "", h); gsub(/[ \t"]/, "", h)
          if (nt && TN[nt] ~ /[.]/ && index(h, TN[nt] ".") == 1) { TE[nt] = i; sub_ = 1; continue }
          TN[++nt] = h; TS[nt] = i; TE[nt] = i; sub_ = 0; continue }
        if (!nt) continue
        TE[nt] = i; p = index(t, "="); if (!p) continue
        k = trim(substr(t, 1, p - 1)); v = substr(t, p + 1); a = i
        strs(v); while (BAL > 0 && i < n) { i++; v = v "\n" L[i]; strs(v) } TE[nt] = i
        if (sub_) continue
        x = trim(v); sub(/^["\047]/, "", x); sub(/["\047]([ \t]*#.*)?$/, "", x); V[nt, k] = x; H[nt, k] = 1; KA[nt, k] = a; KE[nt, k] = i
        if (k ~ /^(urls?|servers|endpoint|address)$/) for (j = 1; j <= NS; j++) if (ST[j] ~ /^https:/) URL[nt] = URL[nt] (URL[nt] == "" ? "" : " ") ST[j]
        if (TN[nt] ~ /^(inputs|outputs|processors)\.execd?$/ && (k == "commands" || k == "command")) {
          CA[nt] = a; CE[nt] = i; CK[nt] = k; NC[nt] = 0
          if (TN[nt] ~ /execd$|^outputs/) { x = ""; for (j = 1; j <= NS; j++) x = x (j > 1 ? " " : "") ST[j]; NC[nt] = 1; CM[nt, 1] = x }
          else for (j = 1; j <= NS; j++) CM[nt, ++NC[nt]] = ST[j] }
        else if (k ~ /^(binary|bin_path|path_smartctl|path_nvme|path_sensors)$/ && v ~ /\//) { BA[++nb] = a; BK[nb] = ST[1]; BT[nb] = TN[nt] } }
      for (t = 1; t <= nt; t++) {
        if (OP == "scan") {
          for (j = 1; j <= NC[t]; j++) print "P\t" TN[t] "\t" CM[t, j]
          x = V[t, "service_address"]; if (x == "") x = V[t, "listen"]; if (x == "" && TN[t] == "inputs.syslog") x = V[t, "server"]
          if (TN[t] ~ /^(inputs\.(http_listener|http_listener_v2|influxdb_listener|influxdb_v2_listener|socket_listener|statsd|webhooks|syslog|snmp_trap|opentelemetry)|outputs\.(prometheus_client|health))$/ &&
              V[t, "basic_username"] V[t, "token"] == "" && !H[t, "tls_allowed_cacerts"]) print "O\t" TN[t] "\t" (x == "" ? "its standard port" : x)
          for (j = 1; j <= 2; j++) { k = j == 1 ? "basic_password" : "password"; if (H[t, k] && V[t, k] !~ /[$]|^@[{]/) print "W\t" TN[t] "\t" V[t, k] }
          if (V[t, "insecure_skip_verify"] ~ /^true/ && URL[t] != "") print "K\t" TN[t] "\t" URL[t] "\t" V[t, "tls_ca"]
          continue }
        if (NC[t]) { left = 0; hit = 0; x = ""; for (j = 1; j <= NC[t]; j++) if (bad(CM[t, j])) hit = 1; else { left++; y = CM[t, j]; gsub(/\\/, "&&", y); gsub(/"/, "\\\"", y); x = x (x == "" ? "" : ", ") "\"" y "\"" }
          if (hit && !left) for (i = TS[t]; i <= TE[t]; i++) CUT[i] = 1
          else if (hit) { for (i = CA[t]; i <= CE[t]; i++) CUT[i] = 1; y = L[CA[t]]; sub(/[^ \t].*$/, "", y); NEW[CA[t]] = y CK[t] " = [" x "]" } }
        if (V[t, "insecure_skip_verify"] ~ /^true/ && URL[t] != "" && index("\n" ENVIRON["_TK"] "\n", "\n" URL[t] "\n")) sub(/=.*/, "= false", L[KA[t, "insecure_skip_verify"]])
        if (ENVIRON["_TV"] != "tls") continue
        if (tolower(V[t, "tls_min_version"]) ~ /^(tls|version|ssl)*v?_?1[._]?[01]?$/) sub(/=.*/, "= \"TLS12\"", L[KA[t, "tls_min_version"]])
        if (V[t, "tls_cipher_suites"] ~ /RC4|3DES|NULL/) for (i = KA[t, "tls_cipher_suites"]; i <= KE[t, "tls_cipher_suites"]; i++) CUT[i] = 1 }
      if (OP == "scan") { for (j = 1; j <= nb; j++) print "P\t" BT[j] "\t" BK[j]; exit 0 }
      for (j = 1; j <= nb; j++) if (bad(BK[j])) CUT[BA[j]] = 1
      for (i = 1; i <= n; i++) { if (NEW[i] != "") print NEW[i]; t = trim(L[i]); print (CUT[i] && t != "" && t !~ /^#/) ? OFF L[i] : L[i] } }' "$1"
}
telegraf_scan() { _TO=scan telegraf_text "$1"; }
telegraf_fix() { _TO=fix _TP=${2:-} _TK=${3:-} _TV=${4:-} telegraf_text "$1"; }   # file commands-to-switch-off addresses-to-check tls
telegraf_check() { # folder settings-file...: the program reads its settings and takes one sample
  # As the account the unit names at this moment: while somebody's User=root is in force, files only root can read are no fault.
  local out rc l v u="" e=() a=(telegraf --test) d=$1; shift; for l; do a+=(--config "$l"); done; [[ -d $d ]] && a+=(--config-directory "$d")
  while IFS= read -r l; do [[ $l =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || continue; v=${l#*=}; [[ $v == \"*\" || $v == \'*\' ]] && v=${v:1:${#v}-2}; e+=("${l%%=*}=$v"); done < <(cat /etc/default/telegraf 2>/dev/null)
  # Newer versions only read the settings for this; older ones have to take a sample.
  telegraf config --help 2>&1 </dev/null | grep -qE '^[[:space:]]+check([[:space:]]|$)' && a=(telegraf config check "${a[@]:2}")
  [[ $APP_OS == linux ]] && u=$(systemctl show -p User --value "${APP_UNIT:-telegraf}" 2>/dev/null)
  if [[ -n $u && $u != root ]] && id "$u" >/dev/null 2>&1 && command -v runuser >/dev/null; then a=(runuser -u "$u" -- "${a[@]}"); fi
  out=$(env "${e[@]}" timeout 60 "${a[@]}" 2>&1 >/dev/null </dev/null); rc=$?
  # Neither a plugin that found nothing to measure nor a port the running service holds is a mistake in the settings.
  if (( rc )) && [[ $out == *"input plugins recorded"* || $out == *"address already in use"* ]]; then rc=0; fi
  (( rc == 124 )) && rc=0
  (( rc )) && tail -3 <<<"$out"
  return $rc
}
telegraf_harden() {
  local conf dir acct f k a b c bad="" can="" args=(/etc/default/telegraf:TELEGRAF_OPTS unit) closes="" p x w ok_; local -a more=() inc=()
  [[ $APP_OS == freebsd ]] && args=(rc:telegraf_flags rc:telegraf_options)
  conf=$(logging_metrics_rc telegraf_conf); [[ -f $conf ]] || conf=$(logging_metrics_unit "--config|-config"); [[ -f $conf ]] || conf=$(app_file "$APP_ETC/telegraf/telegraf.conf" "$APP_ETC/telegraf.conf") || { report "$APP_TITLE: no settings file found"; return; }
  dir=$APP_ETC/telegraf/telegraf.d; [[ $APP_OS == freebsd ]] && dir=$(logging_metrics_rc telegraf_confdir)   # FreeBSD reads no folder unless rc.conf names one
  for acct in _telegraf telegraf; do id "$acct" >/dev/null 2>&1 && break; done   # Ubuntu's package has the first, the maker's and FreeBSD the second
  # More files and folders can stand on the command line; of a folder it also reads the folders below.
  for w in "${args[@]}"; do
    p=$(app_arg_get "$w" "--config|-config") && { [[ -f $p && $p != "$conf" ]] && ! in_list "$p" "${more[@]}" && more+=("$p"); [[ $p == http://* ]] && report "$APP_TITLE loads its settings over plain HTTP ($(logging_metrics_no_login "$p")) - whoever is on the way can put programs into them"; }
    p=$(app_arg_get "$w" "--config-directory|-config-directory") && [[ -d $p ]] && dir=$p
  done
  mapfile -t inc < <(logging_metrics_files "$dir"); app_layers "$conf" "${more[@]}" "${inc[@]}"
  for f in "${_APP_LAYERS[@]}"; do
    while IFS=$'\t' read -r k a b c; do
      case $k in
        P) logging_metrics_prog_bad "$b" && { bad+="$b"$'\n'; info "$APP_TITLE: $a starts a program that no package installed: ${b%% *} (LOGGING_PROGRAMS_KEEP=(...) keeps one the README names)"; } ;;
        O) logging_metrics_local "$b" || report "$APP_TITLE: $a listens on $b and asks for no password - set basic_username and basic_password (or a token) with the README's senders, or let only them in (40-firewall.sh)" ;;
        W) app_weak_password "$b" && report "$APP_TITLE: $a has a weak password in $f - choose a long one, there and with whoever uses it" ;;
        K) # the option counts for all the addresses of the plugin, so each of them must stand the check
           ok_=1; for x in $b; do logging_metrics_https_ok "$x" "$c" || { ok_=0; b=$x; break; }; done
           if (( ok_ )); then can+="$b"$'\n'
           else report "$APP_TITLE: $a does not check the certificate of $(logging_metrics_no_login "$b") (insecure_skip_verify) - set tls_ca to its CA file and take the line out"; fi ;;
      esac
    done < <(telegraf_scan "$f")
  done
  app_edit @ "programs that no package installed" telegraf_fix "${bad%$'\n'}"
  app_edit @ "certificates are checked" telegraf_fix "" "${can%$'\n'}"
  app_edit @ "TLS 1.2" telegraf_fix "" "" tls
  app_set ini @ '[agent]debug' false "debug output shows what the plugins send and get" unset=ok
  # The profiler answers everybody and shows the memory of the program, the passwords in it included.
  for w in "${args[@]}"; do
    p=$(app_arg_get "$w" "--pprof-addr|-pprof-addr") && closes+=" ${p##*:}"
    app_arg_drop "$w" "--pprof-addr|-pprof-addr" "profiling page without a password" value
    app_arg_drop "$w" "--debug|-debug" "debug output"
    p=$(app_arg_get "$w" "--plugin-directory|-plugin-directory") && ! is_pkg_file "$p" && report "$APP_TITLE loads program libraries from $p (--plugin-directory) - take the option out unless the README names them"
  done
  app_user "$acct" "it needs no root rights" own="/var/log/telegraf"
  for f in "${_APP_LAYERS[@]}"; do app_secret "$f" "$acct" "passwords and tokens of the databases are in it"; done
  logging_metrics_has_secret /etc/default/telegraf && app_secret /etc/default/telegraf root "there is a token in it"
  printf -v p '%q ' "$dir" "$conf" "${more[@]}"
  app_commit check="telegraf_check $p" closes="$closes" done="own account, no unknown programs, no profiling page, settings private"
}

# ---------- collectd ----------
# <Plugin exec> ... </Plugin> blocks with "Key value" lines. _CO=scan prints, a tab between the fields:
#   P plugin command | N address port level (a network listener) | A file (its passwords) | W plugin password | V plugin | I file (Include) | M folder module (Python)
#   H address (write_prometheus) | L folder (PluginDir) | S plugin (Perl, Lua or Java code)
# _CO=fix prints the corrected text; _CW says what: "programs" (_CP: commands to switch off, one a line), "socket" or "logging".
# A backslash at the end of a line carries it on.
collectd_text() { # file
  # shellcheck disable=SC2016
  LC_ALL=C awk 'function words(t,   k, c, w, on) { NW = 0; w = ""; on = 0   # WD[1..NW], quotes gone, a comment ends the line
      for (k = 1; k <= length(t); k++) { c = substr(t, k, 1)
        if (c == "\"") { on = 1; for (k++; k <= length(t); k++) { c = substr(t, k, 1); if (c == "\\") { k++; w = w substr(t, k, 1); continue } if (c == "\"") break; w = w c } continue }
        if (c == "#") break
        if (c ~ /[ \t\r>]/) { if (on) WD[++NW] = w; w = ""; on = 0; continue }
        w = w c; on = 1 }
      if (on) WD[++NW] = w }
    function put(v,   x) { x = $0; sub(/^[ \t]*[^ \t]+[ \t]+/, "", x); sub(/[ \t\r]*$/, "", x); $0 = substr($0, 1, index($0, x) - 1) v }
    function out(off,   k) { if (off) { for (k = 1; k <= NB; k++) print OFF B[k] } else if ($0 != J) print; else for (k = 1; k <= NB; k++) print B[k]; NB = 0 }
    BEGIN { OP = ENVIRON["_CO"]; OW = ENVIRON["_CW"]; OFF = "# disabled by cp scripts: "; NB = 0 }
    { B[++NB] = $0; if (NB > 1) $0 = H $0
      if ($0 !~ /^[ \t]*#/ && $0 ~ /\\[\r]?$/) { H = $0; sub(/\\[\r]?$/, " ", H); next }
      J = $0; if (OP != "fix") NB = 0 }
    { t = $0; sub(/^[ \t]+/, "", t); if (t == "" || t ~ /^#/) { if (OP == "fix") out(0); next }
      if (t ~ /^<\//) { if (d) d--; if (tolower(t) ~ /^<\/plugin/) pl = ""; if (tolower(t) ~ /^<\/listen/ && OP == "scan" && pl == "network") print "N\t" la "\t" lp "\t" (af && lv == "none" && (hl || ENVIRON["COLLECTD_SECURITY_LEVEL"] != "") ? "raised" : lv); if (OP == "fix") out(0); next }
      if (t ~ /^</) { words(substr(t, 2)); d++; k = tolower(WD[1]); if (k == "plugin") pl = tolower(WD[2]); if (k == "listen") { la = WD[2]; lp = NW > 2 ? WD[3] : 25826; lv = "none"; af = hl = 0 } if (OP == "fix") out(0); next }
      words(t); k = tolower(WD[1]); v = WD[2]
      if (pl == "exec" && (k == "exec" || k == "notificationexec")) { x = ""; for (i = 3; i <= NW; i++) x = x (i > 3 ? " " : "") WD[i]
        if (OP == "scan") print "P\t" pl "\t" x; else if (OW == "programs" && index("\n" ENVIRON["_CP"] "\n", "\n" x "\n")) { out(1); next } }
      if (OP == "scan") {
        if (pl == "network" && k == "listen") print "N\t" v "\t" (NW > 2 ? WD[3] : 25826) "\tnone"
        if (pl == "network" && k == "securitylevel") { lv = tolower(v); hl = 1 }
        if (pl == "network" && k == "authfile") af = 1
        if (k == "authfile" || k == "passwordfile") print "A\t" v
        if (k ~ /^(password|connect_password|authpassphrase)$/) print "W\t" (pl == "" ? "-" : pl) "\t" v
        if (k ~ /^verify(peer|host)$/ && tolower(v) == "false") print "V\t" pl
        if (k == "include" || (k == "<include")) print "I\t" v
        if (pl == "write_prometheus" && k == "host") print "H\t" v
        if (pl == "" && k == "plugindir") print "L\t" v
        if ((pl == "perl" && k == "loadplugin") || (pl == "lua" && k == "script") || (pl == "java" && k == "loadplugin")) print "S\t" pl "\t" v
        if (pl == "python" && k == "modulepath") mp = mp (mp == "" ? "" : ":") v
        if (pl == "python" && k == "import") print "M\t" (mp == "" ? "-" : mp) "\t" v
        next }
      if (OW == "socket" && pl == "unixsock" && k == "socketperms" && v ~ /^[0-7]+$/ && substr(v, length(v)) != "0") put("\"0660\"")
      if (OW == "logging" && (pl == "syslog" || pl == "logfile" || pl == "log_logstash") && k == "loglevel" && tolower(v) == "err") put("\"info\"")
      if (OW == "programs" && pl == "python" && k == "import" && index("\n" ENVIRON["_CP"] "\n", "\nimport " v "\n")) { out(1); next }
      out(0) }
    END { if (NB && OP == "fix") { $0 = J = ""; out(0) } }' "$1"
}
# collectd_network FILE SERVERS LEVEL RELAY: the file with, in <Plugin network>, Forward false (RELAY yes: left); a Server (line or
# block) outside this network commented out when SERVERS (the README's, blanks between) is set and does not name it; and, in a
# <Listen> block with an AuthFile, SecurityLevel None raised to LEVEL (Sign when empty), or a lower or missing level to the README's
# LEVEL. Without an AuthFile collectd would not open the port at all with a level, so such a block is only reported.
COLLECTD_AWK='
    function unq(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); gsub(/"/, "", x); return x }
    function private(h) {
      h = tolower(h)
      if (h ~ /:/) return h ~ /^(::1$|f[cdf]|fe[89ab])/                      # loopback, private, multicast, link-local
      if (h ~ /^(127\.|10\.|192\.168\.|169\.254\.|2(2[4-9]|3[0-9])\.)/ || h ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) return 1
      return h ~ /\.(lan|local|internal|home\.arpa|localdomain)$/ || h !~ /\./ }
    function named(h,   i, n, S) { n = split(srv, S, /[ \t]+/); for (i = 1; i <= n; i++) if (S[i] != "" && tolower(S[i]) == tolower(h)) return 1; return 0 }
    function outside(h) { return !private(h) && !named(h) }
    function arg(l, n,   a, i) { sub(/^[ \t]*<?/, "", l); sub(/>[ \t]*$/, "", l); split(l, a, /[ \t]+/); return unq(a[n]) }
    function key(l) { if (l ~ /^[ \t]*#/) return ""; sub(/^[ \t]*/, "", l); sub(/[ \t>].*$/, "", l); return tolower(l) }
    function set(l, v,   p) { p = l; sub(/[^ \t].*$/, "", p); sub(/^[ \t]*/, "", l); sub(/[ \t].*$/, "", l); return p l " " v }
    function yes(v) { return tolower(v) ~ /^(true|yes|on)$/ }
    function track(l) { k = key(l); if (k == "<plugin") plug = tolower(arg(l, 2)); else if (k == "</plugin") plug = "" }'
collectd_network() {
  LC_ALL=C awk -v srv="${2:-}" -v lvl="${3:-}" -v relay="${4:-}" "$COLLECTD_AWK"'
    function rank(v) { v = tolower(v); return v == "encrypt" ? 2 : v == "sign" ? 1 : 0 }
    { lines[++N] = $0 }
    END {
      for (i = 1; i <= N; i++) {
        l = lines[i]; track(l)
        if (k == "") { print l; continue }
        if (plug == "network") {
          if (inserver) { print "# disabled by cp scripts: " l; if (k == "</server") inserver = 0; continue }
          if ((k == "server" || k == "<server") && srv != "" && outside(arg(l, 2))) { print "# disabled by cp scripts (sends every reading to a server outside): " l; inserver = (k == "<server"); continue }
          if (relay != "yes" && k == "forward" && yes(arg(l, 2))) { print set(l, "false"); continue }
          if (k == "<listen") { hasauth = haslevel = 0
            for (j = i + 1; j <= N && key(lines[j]) != "</listen"; j++) { if (key(lines[j]) == "authfile") hasauth = 1; if (key(lines[j]) == "securitylevel") haslevel = 1 }
            print l; if (hasauth && !haslevel && lvl != "") print "    SecurityLevel " lvl; inlisten = 1; continue }
          if (k == "</listen") inlisten = 0
          if (inlisten && hasauth && k == "securitylevel") { want = (lvl == "") ? "Sign" : lvl
            if (rank(arg(l, 2)) < rank(want) && (lvl != "" || rank(arg(l, 2)) == 0)) { print set(l, want); continue } }
        }
        print l
      }
    }' "$1" </dev/null
}
# collectd_outside SERVERS FILE...: the active Server lines whose host is outside this network and not named.
collectd_outside() { local s=$1; shift; LC_ALL=C awk -v srv="$s" "$COLLECTD_AWK"' { track($0) } plug == "network" && (k == "server" || k == "<server") && outside(arg($0, 2)) { print FILENAME ": " $0 }' "$@" </dev/null; }
collectd_scan() { _CO=scan COLLECTD_SECURITY_LEVEL=$COLLECTD_SECURITY_LEVEL collectd_text "$1"; }
collectd_fix() { _CO=fix _CW=$2 _CP=${3:-} collectd_text "$1"; }   # file programs|socket|logging commands-to-switch-off
collectd_conf_files() { # path-or-pattern Filter depth -> the settings files collectd reads there, with those they include
  # Of a folder it reads every file and the folders below, unless a Filter says which names; names with a dot in front are left out.
  local p x f
  for p in $1; do
    if [[ -d $p ]]; then (( $3 < 8 )) && for x in "$p"/*; do collectd_conf_files "$x" "$2" $(( $3 + 1 )); done
    elif [[ -f $p ]]; then
      # shellcheck disable=SC2053
      [[ -z $2 || ${p##*/} == $2 ]] || continue
      echo "$p"; (( $3 < 8 )) && while IFS=$'\t' read -r x f; do collectd_conf_files "$x" "$f" $(( $3 + 1 )); done < <(collectd_conf_includes "$p")
    fi
  done
}
collectd_conf_includes() { # file -> "path TAB Filter" of each Include in it
  awk 'function str(t) { if (!match(t, /"[^"]*"/)) return ""; return substr(t, RSTART + 1, RLENGTH - 2) }
    { l = tolower($0); sub(/^[ \t]+/, "", l) }
    l ~ /^include[ \t"]/ { print str($0) "\t" } l ~ /^<include[ \t"]/ { x = str($0); flt = ""; on = 1 }
    on && l ~ /^filter[ \t"]/ { flt = str($0) } on && l ~ /^<\/include/ { print x "\t" flt; on = 0 }' "$1"
}
collectd_check() { # are the files (app_layers) well formed? "collectd -t" of 5.12 says yes to every file, even one that is not there,
  # so a copy that loads no plugin is read with -T: nothing is measured, no port is opened.
  local d f out; d=$(mktemp -d) || return 1
  for f in "${_APP_LAYERS[@]}"; do
    awk '{ l = tolower($0); sub(/^[ \t]+/, "", l) } l ~ /^<(loadplugin|include)/ { skip = 1 } { if (skip || l ~ /^(loadplugin|include|autoloadplugin|pidfile)[ \t"]/) print ""; else print } l ~ /^<\/(loadplugin|include)/ { skip = 0 }' "$f"
  done >"$d/conf"
  out=$(timeout 30 collectd -f -T -C "$d/conf" -P "$d/pid" 2>&1 </dev/null); rm -rf -- "${d:?}"
  ! grep -iE 'parse error|syntax error|config file failed' <<<"$out"
}
collectd_harden() {
  local conf f x k a b c bad="" prom="" acct=""; local -a files=()
  # FreeBSD can also run it under collectdmon, which starts it again by itself: then that is the service to restart.
  if [[ $APP_OS == freebsd ]] && _app_exists collectdmon && _app_running collectdmon; then APP_UNITS=(collectdmon); APP_UNIT=collectdmon; fi
  conf=$(logging_metrics_unit "-C" || { [[ $APP_OS == freebsd ]] && app_arg_get rc:collectd_flags "-C"; })
  [[ -f $conf ]] || conf=$(app_file "$APP_ETC/collectd/collectd.conf" "$APP_ETC/collectd.conf") || { report "$APP_TITLE: no settings file found"; return; }
  while IFS= read -r f; do in_list "$f" "${files[@]}" || files+=("$f"); done < <(collectd_conf_files "$conf" "" 0)
  app_layers "${files[@]}"
  # It runs as root unless somebody gave it an account; that one must still read its files.
  if [[ $APP_OS == freebsd ]]; then acct=$(logging_metrics_rc collectd_user); elif [[ -n $APP_UNIT ]]; then acct=$(_app_prop_get "$APP_UNIT" "[Service]User"); fi
  [[ -n $acct ]] && id "$acct" >/dev/null 2>&1 || acct=root
  for f in "${_APP_LAYERS[@]}"; do
    while IFS=$'\t' read -r k a b c; do
      case $k in
        P) logging_metrics_prog_bad "$b" && { bad+="$b"$'\n'; info "$APP_TITLE: the exec plugin starts a program that no package installed: ${b%% *} (LOGGING_PROGRAMS_KEEP=(...) keeps one the README names)"; } ;;
        N) logging_metrics_local "$a" || case $c in none) report "$APP_TITLE takes measurements from any machine on $a port $b (network plugin, SecurityLevel None) - set SecurityLevel Sign and an AuthFile with the README's senders, or let only them in (40-firewall.sh)" ;; esac ;;
        A) [[ -f $a ]] && app_secret "$a" "$acct" "the passwords of the senders are in it" ;;
        W) app_weak_password "$b" && report "$APP_TITLE: the $a plugin has a weak password in $f" ;;
        V) report "$APP_TITLE: the $a plugin does not check the certificate of the server it asks (VerifyPeer or VerifyHost false)" ;;
        H) prom=$a ;;
        L) is_pkg_file "$a/syslog.so" || is_pkg_file "$a/cpu.so" || report "$APP_TITLE loads its plugins from $a, which belongs to no package (PluginDir) - take the line out unless the README names it" ;;
        S) report "$APP_TITLE runs $a code from its settings ($b) - read it" ;;
        M) x=""; IFS=: read -ra files <<<"$a"   # the first folder that has the module counts
           for k in "${files[@]}"; do for c in "$k/$b.py" "$k/$b/__init__.py"; do [[ -f $c ]] && { x=$c; break 2; }; done; done
           [[ -n $x ]] || continue; is_pkg_file "$x" && continue; in_list "$x" "${LOGGING_PROGRAMS_KEEP[@]}" && continue
           # Python code runs inside collectd, as root. A folder everyone can write to is no place for it.
           if [[ $x == /tmp/* || $x == /var/tmp/* || $x == /dev/shm/* ]]; then bad+="import $b"$'\n'; info "$APP_TITLE: the python plugin loads $x, from a folder everyone can write to"
           else app_nowrite "$x" "it runs inside $APP_TITLE"; report "$APP_TITLE loads $x, which no package installed - read it"; fi ;;
      esac
    done < <(collectd_scan "$f")
  done
  app_edit @ "programs that no package installed" collectd_fix programs "${bad%$'\n'}"
  app_edit @ "the control socket is only for its group" collectd_fix socket
  app_edit @ "normal logging, not errors only" collectd_fix logging
  x="${COLLECTD_SERVERS[*]}"
  app_edit @ "no readings for other servers, none passed on, senders checked where there is an AuthFile" collectd_network "$x" "$COLLECTD_SECURITY_LEVEL" "${COLLECTD_FORWARD,,}"
  [[ -n $x ]] || while IFS= read -r k; do report "$APP_TITLE sends its readings to a server outside this network: $k - if the README does not name it, take the line out; COLLECTD_SERVERS lists the ones to keep"; done < <(collectd_outside "" "${_APP_LAYERS[@]}")
  grep -qE '^[[:space:]]*<?LoadPlugin[[:space:]]+"?write_prometheus' "${_APP_LAYERS[@]}" && ! logging_metrics_local "${prom:-0.0.0.0}" && report "$APP_TITLE shows its measurements to everybody (write_prometheus, port 9103) - let only the README's machine in (40-firewall.sh)"
  for f in "${_APP_LAYERS[@]}"; do
    app_nowrite "$f" "who can change it can run programs"
    logging_metrics_has_secret "$f" && app_secret "$f" "$acct" "there is a password in it"
  done
  app_commit check="collectd_check" done="no unknown programs, control socket and passwords private"
}

# ---------- Kibana ----------
kibana_key() { # file server.ssl.enabled -> how the file writes it ("server.ssl.enabled", "server/ssl/enabled", "server.ssl/enabled"); 1 when it does not
  local a n m i p; IFS=. read -ra a <<<"$2"; n=${#a[@]}
  for (( m = 0; m < 1 << (n - 1); m++ )); do
    p=${a[0]}; for (( i = 1; i < n; i++ )); do if (( m >> (i - 1) & 1 )); then p+=/; else p+=.; fi; p+=${a[i]}; done
    app_get yaml "$1" "$p" >/dev/null && { echo "$p"; return 0; }
  done; return 1
}
kibana_get() { local p; p=$(kibana_key "$1" "$2") && app_get yaml "$1" "$p"; }
kibana_set() { local p; p=$(kibana_key "$1" "$2") || p=$2; app_set yaml "$1" "$p" "${@:3}"; }                # file key value why options...
kibana_drop() { local p; p=$(kibana_key "$1" "$2") || return 0; app_drop yaml "$1" "$p" "${@:3}"; }          # file key why options...
kibana_check() { # file: does Kibana's own reader accept it? 127 when that reader is not there (the restart is the test then)
  local n d x
  for x in /usr/share/kibana/node/bin/node /usr/share/kibana/node/*/bin/node /usr/local/bin/node; do [[ -x $x ]] && { n=$x; break; }; done
  for x in /usr/share/kibana/node_modules/js-yaml /usr/local/www/kibana[0-9]*/node_modules/js-yaml; do [[ -d $x ]] && { d=$x; break; }; done
  [[ -n ${n:-} && -n ${d:-} ]] || return 127
  # The value of a broken line may be a password, so only the place is printed.
  "$n" -e 'const y = require(process.argv[1]); try { y.load(require("fs").readFileSync(process.argv[2], "utf8")) } catch (e) { console.log(e.reason || "not readable", "line", e.mark ? e.mark.line + 1 : "?"); process.exit(1) }' "$d" "$1"
}
kibana_harden() {
  local conf acct=kibana v k f port url opts ver protos closes="" own
  conf=$(logging_metrics_rc kibana_config); [[ -f $conf ]] || { v=$(app_get sh /etc/default/kibana KBN_PATH_CONF) && [[ -f $v/kibana.yml ]] && conf=$v/kibana.yml; }; [[ -f $conf ]] || conf=$(app_file "$APP_ETC/kibana/kibana.yml") || { report "$APP_TITLE: no settings file found"; return; }
  [[ $APP_OS == freebsd ]] && { acct=www; id kibana >/dev/null 2>&1 && acct=kibana; }
  ver=$(sed -nE 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"([0-9]+).*/\1/p' /usr/share/kibana/package.json /usr/local/www/kibana[0-9]*/package.json 2>/dev/null | head -1)
  protos='["TLSv1.2", "TLSv1.3"]'; [[ -n $ver ]] && (( ver < 8 )) && protos='["TLSv1.2"]'   # version 7 does not start with a name it does not know
  kibana_drop "$conf" logging.dest "it would log nothing" if='^/dev/null$'
  for k in logging.silent logging.quiet; do kibana_drop "$conf" "$k" "it would log nothing" if='^true$'; done
  kibana_drop "$conf" logging.root.level "it would log nothing" if='^(off|fatal)$'
  kibana_set "$conf" status.allowAnonymous false "the state of the server is shown without signing in" unset=ok
  kibana_set "$conf" server.xsrf.disableProtection false "a foreign page could use the session of whoever visits it" unset=ok
  v=$(kibana_get "$conf" server.cors.allowOrigin); [[ $v == *'*'* ]] && kibana_set "$conf" server.cors.enabled false "pages of every other site could read the data" unset=ok
  kibana_set "$conf" csp.strict true "browsers without protection against injected scripts stay out" unset=ok
  [[ $(kibana_get "$conf" xpack.security.enabled) == [Ff]alse ]] && report "$APP_TITLE asks nobody to sign in (xpack.security.enabled: false) - take the line out once Elasticsearch has its security on and the README's people have accounts"
  for k in idleTimeout lifespan; do kibana_drop "$conf" "xpack.security.session.$k" "sessions would never end; the program's own limit counts" if='^0[a-z]*$'; done
  kibana_drop "$conf" xpack.security.secureCookies "the sign-in cookie would also go over plain HTTP" if='^false$'
  for k in xpack.reporting.capture.browser.chromium.disableSandbox xpack.screenshotting.browser.chromium.disableSandbox; do kibana_drop "$conf" "$k" "the report browser runs without its sandbox" if='^true$'; done
  for k in xpack.reporting.capture.networkPolicy.enabled xpack.screenshotting.networkPolicy.enabled; do kibana_drop "$conf" "$k" "the report browser may open every address" if='^false$'; done
  if [[ $(kibana_get "$conf" server.ssl.enabled) == [Tt]rue ]]; then
    v=$(kibana_get "$conf" server.ssl.supportedProtocols) || { v="TLSv1.1"; [[ -n $ver ]] && (( ver >= 9 )) && v=""; }   # without the key 7 and 8 offer 1.1
    [[ $v =~ TLSv1(\.1)?([^.0-9]|$) ]] && { k=$(kibana_key "$conf" server.ssl.supportedProtocols) || { k=$(kibana_key "$conf" server.ssl.enabled); k=${k%enabled}supportedProtocols; }; app_set yaml "$conf" "$k" "$protos" "old TLS versions"; }
    # Tested here, because the editor would drop a list over several lines whatever is in it.
    v=$(kibana_get "$conf" server.ssl.cipherSuites) && [[ ${v,,} =~ (^|[^!a-z0-9_-])(rc4|null|3des|des|export|exp|low|adh|anull|enull|all|md5)([^a-z0-9]|$)|(-|_)(rc4|null|des|md5) ]] && kibana_drop "$conf" server.ssl.cipherSuites "weak ciphers"
  fi
  # A key from a manual is known to everybody; without it the program makes a new one at each start.
  v=$(kibana_get "$conf" xpack.security.encryptionKey) && [[ ${v,,} =~ something|changeme|password|secret|example|abcdefgh|12345678|aaaaaaaa ]] && kibana_drop "$conf" xpack.security.encryptionKey "a well known key: anyone could make a valid session" secret
  for k in xpack.encryptedSavedObjects.encryptionKey xpack.reporting.encryptionKey; do
    v=$(kibana_get "$conf" "$k") && [[ ${v,,} =~ something|changeme|password|secret|example|abcdefgh|12345678|aaaaaaaa ]] && report "$APP_TITLE: $k is a well known text - make a new one (kibana-encryption-keys generate); what was saved with the old one needs it in decryptionOnly.keys"
  done
  # KIBANA_LISTEN on this machine while the config opens its port: the config says both (listen_stays, in red)
  [[ -n $KIBANA_LISTEN ]] && logging_metrics_local "$KIBANA_LISTEN" && { v=$(kibana_get "$conf" server.port) || v=5601; listen_stays "$APP_TITLE" "$v" "" "" "KIBANA_LISTEN=\"$KIBANA_LISTEN\""; }
  [[ -n $KIBANA_LISTEN ]] && kibana_set "$conf" server.host "\"$KIBANA_LISTEN\"" "KIBANA_LISTEN"
  v=$(kibana_get "$conf" server.host) || v=localhost
  logging_metrics_local "$v" || { [[ $(kibana_get "$conf" server.ssl.enabled) == [Tt]rue ]] || report "$APP_TITLE answers on $v without encryption - set server.ssl.* with a certificate, or KIBANA_LISTEN=127.0.0.1 when a web server on this machine passes the visitors on"; }
  if grep -qE '^[^#]*anonymous' "$conf"; then
    if [[ $KIBANA_ANONYMOUS == [Nn][Oo] ]]; then
      app_off "$conf" '^[[:space:]]*xpack\.security\.authc\.providers\.anonymous\.' "nobody signs in without an account (KIBANA_ANONYMOUS)"
      while IFS= read -r v; do kibana_drop "$conf" "xpack.security.authc.providers.anonymous${v:+.$v}" "nobody signs in without an account (KIBANA_ANONYMOUS)"
      done < <(echo; sed -nE 's/^[^#]*anonymous\.([A-Za-z0-9_-]+).*/\1/p' "$conf" | sort -u)
    else report "$APP_TITLE lets visitors in without signing in (an anonymous provider in $conf) - set KIBANA_ANONYMOUS=no unless the README wants it"; fi
  fi
  v=$(kibana_get "$conf" elasticsearch.ssl.verificationMode) && [[ ${v,,} == none ]] && report "$APP_TITLE does not check the certificate of Elasticsearch (elasticsearch.ssl.verificationMode none) - set elasticsearch.ssl.certificateAuthorities and take the line out"
  v=$(kibana_get "$conf" elasticsearch.password) && app_weak_password "$v" "$(kibana_get "$conf" elasticsearch.username)" && report "$APP_TITLE signs in to Elasticsearch with a weak password - change it there and in $conf"
  [[ $(kibana_get "$conf" elasticsearch.username) == elastic ]] && report "$APP_TITLE signs in to Elasticsearch as elastic, who may do everything - use kibana_system"
  v=$(kibana_get "$conf" server.xsrf.allowlist) || v=$(kibana_get "$conf" server.xsrf.whitelist); [[ -n ${v//[][ ]/} ]] && report "$APP_TITLE: these paths have no protection against foreign pages (server.xsrf): $v"

  # node.options: the debugger of Node.js runs whatever it is sent.
  opts=${conf%/*}/node.options
  if [[ -f $opts ]]; then
    v=$(sed -nE 's/^[[:space:]]*--inspect[^=]*=([^[:space:]]+).*/\1/p' "$opts" | tail -1); grep -qE '^[[:space:]]*--inspect' "$opts" && closes=$([[ $v =~ ([0-9]+)$ ]] && echo "${BASH_REMATCH[1]}" || echo 9229)
    app_off "$opts" '^[[:space:]]*--inspect' "debugger port: whoever reaches it runs code"
  fi
  for f in /etc/default/kibana /etc/sysconfig/kibana; do for k in --inspect --inspect-brk --inspect-port --debug-port; do
    v=$(app_arg_get "$f:NODE_OPTIONS" "$k") || continue
    closes+=" $([[ $v =~ ([0-9]+)$ ]] && echo "${BASH_REMATCH[1]}" || echo 9229)"
    app_arg_drop "$f:NODE_OPTIONS" "$k" "debugger port: whoever reaches it runs code"
  done; done
  [[ $(logging_metrics_rc kibana_env) == *--inspect* ]] && report "$APP_TITLE: kibana_env in rc.conf opens the debugger port of Node.js (--inspect), where anyone runs code - take that option out"
  own="/var/log/kibana /var/lib/kibana /var/db/kibana"; v=$(kibana_get "$conf" path.data) && v=$(logging_metrics_data "$v") && own+=" $v"
  if [[ $APP_OS == freebsd && $(logging_metrics_rc kibana_user) == root ]]; then
    # The rc.d script made its log and the folder of its process number for root; www could not write them.
    v=$(logging_metrics_rc kibana_log); app_together
    app_user "$acct" "it needs no root rights" own="$own /var/run/kibana"
    app_do "its log goes to $acct" logging_metrics_chown - "$acct" "${v:-/var/log/kibana.log}"; app_apart
  else app_user "$acct" "it needs no root rights" own="$own"; fi
  for f in "$conf" "${conf%/*}/kibana.keystore"; do [[ -f $f ]] && logging_metrics_open "$f" && app_secret "$f" "$acct" "the password for Elasticsearch is in it"; done
  port=$(kibana_get "$conf" server.port) || port=5601
  v=$(kibana_get "$conf" server.host) || v=127.0.0.1; [[ $v == 0.0.0.0 || $v == localhost || $v == '::' || $v == 0 ]] && v=127.0.0.1
  url=http; [[ $(kibana_get "$conf" server.ssl.enabled) == [Tt]rue ]] && url=https; url+=://$v:$port/api/status
  printf -v v '%q' "$conf"
  app_commit check="kibana_check $v" wait=150 closes="$closes" probe="app_http_ok $url" done="page protections on, no debugger, own account, settings private"
}

# ---------- Graphite carbon ----------
graphite_carbon_on() { [[ $(app_get ini "$1" "$2") =~ ^([Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]|1)$ ]]; }   # file key: carbon takes all of these for True
graphite_carbon_text() { # file: "KEY: value", which carbon reads as well, as "KEY = value" (the editors only know that one)
  awk '/^[A-Za-z_]+[ \t]*:/ { sub(/[ \t]*:[ \t]*/, " = ") } { print }' "$1"
}
graphite_carbon_check() { # file: carbon has no test of its own; this reads the file the way carbon does. 127 without Python.
  local py; py=$(command -v python3) || return 127
  "$py" -I - "$1" <<'PY'
import configparser, sys
p = configparser.ConfigParser()
try:
    if not p.read(sys.argv[1]): sys.exit("cannot be read")
    for s in p.sections():
        for k, v in p.items(s):
            if k.upper().startswith(("ENABLE_", "USE_", "LOG_")) and k.upper() != "LOG_DIR": p.getboolean(s, k)
except (configparser.Error, ValueError, UnicodeError) as e: sys.exit("%s" % e)
PY
}
graphite_carbon_harden() {
  local conf acct s v f k run was=0 closes="" keep=""; local -a o dirs=(/var/lib/graphite /var/log/carbon)
  for acct in _graphite graphite carbon; do id "$acct" >/dev/null 2>&1 && break; done   # Debian's package has the first, an installation by hand the others
  conf=$(logging_metrics_unit "--config"); [[ -f $conf ]] || conf=$(app_file "$APP_ETC/carbon/carbon.conf" "$APP_ETC/graphite/carbon.conf" /opt/graphite/conf/carbon.conf) || { report "$APP_TITLE: no settings file found"; return; }
  run=$(systemctl show -p User --value "${APP_UNIT:-carbon-cache}" 2>/dev/null)   # the unit may name the account instead of the file
  grep -qE '^[A-Za-z_]+[[:space:]]*:' "$conf" && app_edit "$conf" "written with = so that it can be checked" graphite_carbon_text
  # The folders it writes to: what root wrote there must change hands when it leaves root. A folder it shares with the system,
  # or one we cannot tell, is not touched; when root owns that one, the account stays, or its data would be lost without a word.
  while IFS= read -r f; do
    [[ -d $f ]] || continue
    if v=$(logging_metrics_data "$f"); then in_list "$v" "${dirs[@]}" || dirs+=("$v")
    elif [[ $(_app_fowner "$f") == root ]]; then keep=$f; fi
  done < <(sed -nE 's/^[[:space:]]*(STORAGE_DIR|LOCAL_DATA_DIR|LOG_DIR)[[:space:]]*[:=][[:space:]]*(\/[^[:space:]]*).*/\2/Ip' "$conf")
  # Each program reads its own section ([cache], [relay], [aggregator]); an instance has one more ([cache:b]).
  while IFS= read -r s; do
    # A pickle that is not checked runs any code its sender puts into it.
    app_set ini "$conf" "[$s]USE_INSECURE_UNPICKLER" False "whoever sends measurements could run code" unset=ok
    # a console port the config opens stays (listen_stays)
    v=$(app_get ini "$conf" "[$s]MANHOLE_PORT") || v=7222
    if graphite_carbon_on "$conf" "[$s]ENABLE_MANHOLE" && listen_stays "$APP_TITLE [$s] console" "$v" ENABLE_MANHOLE "$conf"; then :
    else graphite_carbon_on "$conf" "[$s]ENABLE_MANHOLE" && closes+=" $v"
      app_set ini "$conf" "[$s]ENABLE_MANHOLE" False "a console into the running program" unset=ok; fi
    # Without the line the cache makes as many files as it is asked for; the other programs write none. 0 is no missing limit: nothing new is stored then.
    o=(unset=ok); [[ $s == cache ]] && o=()
    app_set ini "$conf" "[$s]MAX_CREATES_PER_MINUTE" 50 "invented names could fill the disk with files" ok='!~^[+]?inf' "${o[@]}"
    v=$(app_get ini "$conf" "[$s]MAX_CREATES_PER_MINUTE") && [[ $v == 0 ]] && report "$APP_TITLE: MAX_CREATES_PER_MINUTE = 0 in [$s]: measurements with a new name are thrown away - 50 is the package's value"
    # Without a USER it runs as whoever starts it, root. The package gives [relay] and [aggregator] none, so there one is
    # only added when such a program runs. The files it wrote as root must change hands with it, or it could not start.
    o=(unset=ok); k=""; for v in "${APP_UNITS[@]}"; do [[ $v == carbon-"$s"@* || ( $s == cache && $v == carbon-cache ) ]] && k=1; done; [[ -n $k ]] && o=()
    if [[ -z $run || $run == root ]] && id "$acct" >/dev/null 2>&1 && [[ -z $keep ]]; then
      v=$(app_get ini "$conf" "[$s]USER") || { v=other; [[ -n $k ]] && v=""; }
      if [[ $v == root || $v == 0 || -z $v ]]; then
        app_together
        app_set ini "$conf" "[$s]USER" "$acct" "it needs no root rights" ok='!~^(root|0)?$' "${o[@]}" && (( ! was )) && { was=1; app_do "what it wrote as root goes to $acct" logging_metrics_chown - "$acct" "${dirs[@]}"; }
        app_apart
      fi
    fi
    if [[ -n $GRAPHITE_CARBON_LISTEN ]]; then
      logging_metrics_local "$GRAPHITE_CARBON_LISTEN" && { v=$(app_get ini "$conf" "[$s]LINE_RECEIVER_PORT") || v=2003; listen_stays "$APP_TITLE [$s]" "$v" "" "" "GRAPHITE_CARBON_LISTEN=\"$GRAPHITE_CARBON_LISTEN\""; }
      for v in LINE_RECEIVER PICKLE_RECEIVER CACHE_QUERY UDP_RECEIVER PROTOBUF_RECEIVER; do
        # With an address of the network, what asks at 127.0.0.1 (Graphite's web part, a relay on this machine) must still get through.
        if ! logging_metrics_local "$GRAPHITE_CARBON_LISTEN"; then
          [[ $v == CACHE_QUERY ]] && continue
          [[ $s == cache* && " ${APP_UNITS[*]}" == *" carbon-"[ra]*@* ]] && continue
        fi
        o=(unset=ok); [[ $s =~ ^(cache|relay|aggregator)$ && $v =~ ^(LINE|PICKLE) || $s == cache && $v == CACHE* ]] && o=()   # without the line these answer everybody
        app_set ini "$conf" "[$s]${v}_INTERFACE" "$GRAPHITE_CARBON_LISTEN" "GRAPHITE_CARBON_LISTEN" "${o[@]}"; done
    fi
    graphite_carbon_on "$conf" "[$s]ENABLE_AMQP" && v=$(app_get ini "$conf" "[$s]AMQP_PASSWORD") && app_weak_password "$v" "$(app_get ini "$conf" "[$s]AMQP_USER")" && report "$APP_TITLE: AMQP_PASSWORD in [$s] is weak - change it on the message server and here"
    graphite_carbon_on "$conf" "[$s]ENABLE_UDP_LISTENER" && report "$APP_TITLE: [$s] also takes measurements over UDP, where the sender's address can be forged - ENABLE_UDP_LISTENER = False when no sender of the README uses it"
  done < <(sed -nE 's/^[[:space:]]*\[([^]]+)\].*/\1/p' "$conf" | sort -u)
  v=$(app_get ini "$conf" '[cache]LINE_RECEIVER_INTERFACE') || v=0.0.0.0; s=$(app_get ini "$conf" '[cache]CACHE_QUERY_INTERFACE') || s=0.0.0.0
  if ! logging_metrics_local "$v" || ! logging_metrics_local "$s"; then report "$APP_TITLE takes and shows measurements without a password on $v (receivers) and $s (cache queries) - set GRAPHITE_CARBON_LISTEN=127.0.0.1 when only this machine uses it, else let only the README's machines in (40-firewall.sh)"; fi
  if [[ -z $keep ]]; then app_user "$acct" "it needs no root rights" own="${dirs[*]}"
  elif [[ $run == root ]] || ! v=$(app_get ini "$conf" '[cache]USER') || [[ -z $v || $v == root || $v == 0 ]]; then report "$APP_TITLE runs as root and stores in $keep, which belongs to root - give it a folder of its own that belongs to $acct, then set USER = $acct"; fi
  for f in "$conf" "${conf%/*}"/*.conf; do [[ -f $f ]] && app_nowrite "$f" "who can change it decides what is stored"; done
  grep -qE '^[[:space:]]*AMQP_PASSWORD' "$conf" && app_secret "$conf" "$acct" "AMQP_PASSWORD is in it"
  printf -v v '%q' "$conf"
  app_commit check="graphite_carbon_check $v" closes="$closes" done="checked pickles only, no console port, own account"
}

# ---------- Grafana Loki ----------
loki_harden() {
  local conf acct=loki v k port sch=http chk own="/var/lib/loki /tmp/loki /var/db/loki /var/log/loki /var/run/loki"
  conf=$(logging_metrics_rc loki_config); [[ -f $conf ]] || conf=$(logging_metrics_unit "-config.file|--config.file")
  [[ -f $conf ]] || conf=$(app_file "$APP_ETC"/loki/config.y*ml "$APP_ETC"/loki/loki*.y*ml "$APP_ETC"/loki*.y*ml "$APP_ETC"/loki/*.y*ml) || { report "$APP_TITLE: no settings file found"; return; }
  # FreeBSD's rc.d script gives the level on the command line, which counts more than the file (its sample file says debug).
  [[ $APP_OS == linux ]] && app_set yaml "$conf" server/log_level info "debug output has the queries and what they return in it" ok='~^(info|warn|error)$' unset=ok
  for v in unit rc:loki_args; do app_arg "$v" "-log.level|--log.level" info "debug output has the queries and what they return in it" ok='~^(info|warn|error)$' unset=ok; done   # counts more than the file
  app_rc loki_loglevel warn "debug output has the queries and what they return in it" ok='~^(info|warn|error)$' unset=ok
  app_set yaml "$conf" server/log_request_headers false "sign-in headers would be in the log" unset=ok
  app_set yaml "$conf" server/tls_min_version VersionTLS12 "old TLS versions" ok='~^versiontls1[23]$' unset=ok
  app_drop yaml "$conf" server/tls_cipher_suites "weak ciphers" if='rc4|3des|null'
  # 0 means "no limit"; without the line the program's own limit counts.
  for k in max_global_streams_per_user max_entries_limit_per_query max_query_length max_query_series; do app_drop yaml "$conf" "limits_config/$k" "one sender or query could use up the machine" if='^0[a-z]*$'; done
  if [[ -n $LOKI_LISTEN ]]; then
    logging_metrics_local "$LOKI_LISTEN" && { v=$(app_get yaml "$conf" server/http_listen_port) || v=3100; listen_stays "$APP_TITLE" "$v" "" "" "LOKI_LISTEN=\"$LOKI_LISTEN\""; }
    app_set yaml "$conf" server/http_listen_address "$LOKI_LISTEN" "LOKI_LISTEN"
    # Its parts call each other on the grpc port, at instance_addr or else at the address of the first network card. When the
    # port moves without that address, Loki runs and answers but stores nothing.
    if grep -qE '^[^#]*(memberlist|join_members|store:[[:space:]]*"?(consul|etcd))' "$conf"; then
      report "$APP_TITLE works together with other machines ($conf): its grpc port stays on its address - let only those machines in (40-firewall.sh)"
    else
      app_together; app_set yaml "$conf" server/grpc_listen_address "$LOKI_LISTEN" "LOKI_LISTEN"
      if [[ ! $LOKI_LISTEN =~ ^(0\.0\.0\.0|::|\[::\])$ ]]; then
        app_set yaml "$conf" common/instance_addr "$LOKI_LISTEN" "its own parts must find each other there"
        for k in common/ring/instance_addr ingester/lifecycler/address; do app_set yaml "$conf" "$k" "$LOKI_LISTEN" "its own parts must find each other there" unset=ok; done
      fi; app_apart
    fi
  fi
  v=$(app_get yaml "$conf" server/http_listen_address) || v=0.0.0.0
  if ! logging_metrics_local "$v"; then
    report "$APP_TITLE asks nobody for a password and answers on ${v:-every address} (logs, settings and /debug/pprof) - set LOKI_LISTEN=127.0.0.1 when only this machine uses it, else let only the README's machines in (40-firewall.sh)"
    [[ $(app_get yaml "$conf" ruler/enable_api) == true ]] && report "$APP_TITLE: ruler: enable_api: true lets everybody who reaches it change the alarm rules"
  fi
  v=$(app_get yaml "$conf" common/path_prefix) && [[ $v == /tmp/* || $v == /tmp ]] && info "$APP_TITLE keeps its data in $v, which is emptied at a restart of the machine (the package's own choice)"
  grep -qE '^[^#]*insecure_skip_verify:[[:space:]]*true' "$conf" && report "$APP_TITLE does not check the certificate of a server it uses (insecure_skip_verify: true) - give it the CA file instead"
  # Every folder of its own the file names: what root wrote there it could not read as $acct.
  while IFS= read -r v; do v=$(logging_metrics_data "$v") && [[ " $own " != *" $v "* ]] && own+=" $v"; done < <(
    sed -nE "s/^[[:space:]]*[a-z_]*(directory|dir|prefix|path|location|folder):[[:space:]]*[\"']?(\/[^\"'[:space:]]+).*/\2/p" "$conf")
  app_user $acct "it needs no root rights" own="$own"
  app_nowrite "$conf" "who can change it decides where the logs go"
  logging_metrics_has_secret "$conf" && app_secret "$conf" $acct "the key of the storage is in it"
  port=$(app_get yaml "$conf" server/http_listen_port) || port=3100
  v=$(app_get yaml "$conf" server/http_listen_address) || v=127.0.0.1; [[ -z $v || $v == 0.0.0.0 || $v == localhost || $v == '::' ]] && v=127.0.0.1
  app_get yaml "$conf" server/http_tls_config/cert_file >/dev/null && sch=https
  chk="loki -verify-config -config.file=$conf"; [[ $(logging_metrics_rc loki_args) == *config.expand-env* ]] && chk+=" -config.expand-env=true"
  logging_metrics_unit "-config.expand-env|--config.expand-env" >/dev/null && chk+=" -config.expand-env=true"
  app_commit check="$chk" wait=60 probe="app_http_ok $sch://$v:$port/loki/api/v1/labels" done="limits on, normal logging, TLS 1.2, own account"
}
