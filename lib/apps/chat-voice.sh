#!/usr/bin/env bash
# lib/apps/chat-voice.sh - chat and voice servers: InspIRCd, ircd-hybrid, ZNC (IRC), ejabberd (XMPP), Asterisk (telephony)
# and coturn (TURN relay). Each part starts with what it changes; what depends on the README is reported, or done when an
# option below says so. KEY_FIX="no" (INSPIRCD_FIX, IRCD_HYBRID_FIX, ZNC_FIX, EJABBERD_FIX, ASTERISK_FIX, COTURN_FIX) only reports.

app_opt INSPIRCD_PASSWORD ""            # password every chat user must give, only when the README asks for one
app_opt INSPIRCD_OPER_PASSWORD ""       # new password for IRC operators whose password is weak
app_opt EJABBERD_REGISTRATION no        # yes: people may create accounts from their chat program
app_opt EJABBERD_ANONYMOUS no           # yes: guests without an account may log in
app_opt ASTERISK_GUESTS no              # yes: calls from callers without an account are wanted
app_opt ASTERISK_ADMIN_LOCAL ""         # yes: manager, ARI and web server only on this machine, manager accounts too
app_opt ASTERISK_HTTP ""                # yes: the web server stays, no: it goes; empty: it goes when nothing in the settings uses it
app_opt ASTERISK_TRANSFERS ""           # no: nobody passes a call on (allowtransfer=no)
app_opt ASTERISK_MANAGER_RIGHTS ""      # what manager accounts that may run commands may write instead, "call,reporting"
app_opt ASTERISK_MANAGER_PASSWORD ""    # new secret for manager accounts whose secret is weak
app_opt COTURN_REALM ""                 # realm of the TURN logins
app_opt_list COTURN_USERS               # "name:password" of the TURN logins the README names

app_register inspircd "InspIRCd" have="inspircd" unit="inspircd" rc="inspircd" names="irc ircd"
app_register ircd-hybrid "ircd-hybrid" have="ircd-hybrid /usr/local/etc/ircd-hybrid" unit="ircd-hybrid" rc="ircd-hybrid" names="irc ircd hybrid"
app_register znc "ZNC" have="znc" unit="znc" rc="znc" names="bouncer irc-bouncer"
app_register ejabberd "ejabberd" have="ejabberdctl" unit="ejabberd" rc="ejabberd" names="xmpp jabber"
app_register asterisk "Asterisk" have="asterisk" unit="asterisk" rc="asterisk" names="pbx voip sip asterisk18 asterisk20 asterisk22"
app_register coturn "coturn" have="turnserver" unit="coturn" rc="turnserver" names="turnserver turn stun"

# ---------- shared ----------
# A program the settings start: true when it is in no package and lies where anybody could have put it. Other programs that
# are in no package are only reported: many sites have scripts of their own.
chat_voice_odd_program() {
  local p m; p=${1%%[ $'\t']*}; p=${p//\"/}
  [[ $p == /* ]] || return 1
  is_pkg_file "$p" && return 1
  case $p in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/usr/home/*|/root/*|*/.[!.]*) return 0 ;; esac
  m=$(_app_fmode "$p") && [[ -n $m ]] && (( 8#$m & 8#002 ))
}
chat_voice_conf() { # RC-VARIABLE OPTION FILE... : the settings file rc.conf or the unit names, else the first FILE that exists
  local v; if [[ $APP_OS == freebsd ]]; then v=$(_app_rc_get "$1") || v=""; else v=$(app_arg_get unit "$2") || v=""; fi
  if [[ $v == /* && -f $v ]]; then echo "$v"; else app_file "${@:3}"; fi
}
chat_voice_user() { # ACCOUNT why own-folders : like app_user, and also when somebody took the package's User= away altogether
  local f v; app_user "$1" "$2" own="$3"
  [[ $APP_OS == linux && -n $APP_UNIT && -z $(_app_prop_get "$APP_UNIT" "[Service]User") ]] && id "$1" >/dev/null 2>&1 || return 0
  f=$(app_file /lib/systemd/system/"$APP_UNIT".service /usr/lib/systemd/system/"$APP_UNIT".service) && v=$(app_get unit "$f" "[Service]User") && [[ $v == "$1" ]] || return 0
  app_together; app_dropin User "$1" "$2"; app_dropin Group "$(id -gn "$1")" "$2"
  # shellcheck disable=SC2086
  app_do "files it wrote as root go to $1" chat_voice_own - "$1" $3; app_apart
}
chat_voice_own() { local d; for d in "${@:2}"; do [[ -d $d ]] && find "$d" -user root -exec chown -h "$1" {} +; done; return 0; }
chat_voice_end() { [[ -z $(tail -c 1 "$1") ]] && echo 1 || echo 0; }   # does the file end with a line end
# Ciphers without encryption, without a server key, or broken ones, that are switched on (a "!" or "-" before the name is good).
CHAT_VOICE_WEAK='(^|[:, +])(all|complementofdefault|null|enull|anull|anon|adh|aecdh|exp|export|low|medium|rc4|des|3des|md5|arcfour)([-:, +@]|$)'
CHAT_VOICE_CIPHERS='HIGH:!aNULL:!eNULL:!3DES:!RC4:!MD5'

# ---------- InspIRCd (inspircd.conf: <tag name="value">) ----------
# Changes: not root, connection limits and flood protection, no TLS 1.0/1.1 and weak ciphers, the settings not readable over
# HTTP, no raw log (it holds passwords), weak DIE/RESTART passwords, programs from odd places that write settings, private files.
# Reported: weak operator and link passwords, operators from any address, web gateways from anywhere, the status page.
inspircd_ed() { # list FILE | check FILE | set FILE TAG ATTR REGEX VALUE [add] | cut FILE TAG ATTR REGEX   (REGEX against the value in lower case, or "=text")
  # Values are seen with their variables (&name; from <define>, collected in inspircd_vars) filled in. check: 1 when a tag has no end.
  # shellcheck disable=SC2016
  _ID=${inspircd_vars:-} _IO=$1 _IT=${3:-} _IA=${4:-} _IR=${5:-} _IV=${6:-} _IM=${7:-} _IN=$(chat_voice_end "$2") LC_ALL=C awk '
    function take(n,   s) { s = substr(S, 1, n); S = substr(S, n + 1); return s }
    function plain(v,   o, k, c) { o = ""
      while (++c < 200 && match(v, /&[^&;]+;/)) { k = substr(v, RSTART + 1, RLENGTH - 2); o = o substr(v, 1, RSTART - 1)
        if (k in E) { o = o E[k]; v = substr(v, RSTART + RLENGTH) } else if (k in D) v = D[k] substr(v, RSTART + RLENGTH)
        else { o = o "&" k ";"; v = substr(v, RSTART + RLENGTH) } }
      return o v }
    BEGIN { E["quot"] = "\""; E["amp"] = "&"; E["lt"] = "<"; E["gt"] = ">"; E["apos"] = "\047"; E["nl"] = E["newline"] = " "
      n = split(ENVIRON["_ID"], DL, "\n"); for (i = 1; i <= n; i++) if (p = index(DL[i], "\t")) D[substr(DL[i], 1, p - 1)] = substr(DL[i], p + 1) }
    { S = S $0 "\n" }
    END {
      op = ENVIRON["_IO"]; tag = ENVIRON["_IT"]; at = ENVIRON["_IA"]; re = ENVIRON["_IR"]; val = ENVIRON["_IV"]; add = ENVIRON["_IM"]; out = ""
      if (ENVIRON["_IN"] == 0) S = substr(S, 1, length(S) - 1)
      while (S != "") {
        if (!match(S, /[#<]/)) { if (op == "check" && S ~ /[^ \t\r\n]/) exit 1; out = out S; break }
        if (op == "check" && substr(S, 1, RSTART - 1) ~ /[^ \t\r\n]/) exit 1
        if (RSTART > 1) out = out take(RSTART - 1)
        if (S ~ /^#/) { n = index(S, "\n"); out = out take(n ? n : length(S)); continue }
        match(S, /^<[ \t\r\n]*[^ \t\r\n>"#=]*/); raw = take(RLENGTH); name = tolower(raw); sub(/^<[ \t\r\n]*/, "", name)
        T++; seen = 0; hit = 0; deny = 0; done = 0
        while (S != "") {
          if (match(S, /^[ \t\r\n]+/)) { raw = raw take(RLENGTH); continue }
          if (S ~ /^#/) { n = index(S, "\n"); raw = raw take(n ? n : length(S)); continue }
          if (S ~ /^>/) { take(1); done = 1
            if (op == "set" && name == tag && !seen && !deny && add == "add") raw = raw (raw ~ /[ \t\r\n]$/ ? "" : " ") at "=\"" val "\""
            raw = raw ">"; break }
          if (match(S, /^[^ \t\r\n=>"#]+[ \t\r\n]*=[ \t\r\n]*"[^"]*"/)) {
            a = take(RLENGTH); k = a; sub(/[ \t\r\n]*=.*/, "", k); k = tolower(k); v = a; sub(/^[^"]*"/, "", v); v = substr(v, 1, length(v) - 1); pv = plain(v)
            if (op == "list") { w = (name == "define" ? v : pv); gsub(/[\t\r\n]/, " ", w); print T "\t" name "\t" k "\t" w }
            else if (name == tag && k == at) { seen = 1
              if (re ~ /^=/ ? pv == substr(re, 2) : tolower(pv) ~ re) { hit = 1; if (op == "set") { a = substr(a, 1, length(a) - length(v) - 1) val "\"" } } }
            if (k == "deny") deny = 1   # <connect deny=...> takes no password
            raw = raw a; continue }
          raw = raw take(1) }
        if (op == "check" && !done) exit 1
        # A comment needs its line end, also as the last line of the file: without it the program does not start.
        if (op == "cut" && hit) { gsub(/\n/, "\n# ", raw); raw = "# disabled by cp scripts: " raw; if (out != "" && out !~ /\n$/) raw = "\n" raw; if (S !~ /^[ \t\r]*\n/) raw = raw "\n" }
        out = out raw }
      if (op != "list" && op != "check") printf "%s", out }' "$2"
}
inspircd_check() { local f; for f in "${inspircd_all_files[@]}"; do inspircd_ed check "$f" || { echo "$f: a tag has no end"; return 1; }; done; }   # the program has no test of its own
inspircd_unknown() { [[ $1 == *'&'*';'* ]]; }   # a variable the script cannot fill in: its value is not known, so nothing is said about it
inspircd_set()  { inspircd_ed set "$@"; }    # for app_edit: COPY TAG ATTR REGEX VALUE [add]
inspircd_cut()  { inspircd_ed cut "$@"; }
inspircd_val()  { awk -F'\t' -v n="$1" -v a="$2" '$1 == n && $3 == a { print $4; exit }'; }   # list on stdin: NUMBER ATTR
inspircd_files() { # main file -> it and the files it includes (names are taken from the folder of the main one)
  local dir=${1%/*} f x k v i=0 all=("$1")
  while (( i < ${#all[@]} && i < 200 )); do
    f=${all[i]}; i=$((i+1)); [[ -f $f ]] || continue; printf '%s\n' "$f"
    while IFS=$'\t' read -r _ x k v; do
      [[ $x == include && -n $v ]] || continue; v=${v/#"&dir.config;"/$dir}; [[ $v == /* ]] || v=$dir/$v
      case $k in file) in_list "$v" "${all[@]}" || all+=("$v") ;;
        directory) for x in "$v"/*.conf; do [[ -f $x ]] && { in_list "$x" "${all[@]}" || all+=("$x"); }; done ;; esac
    done < <(inspircd_ed list "$f")
  done
}
inspircd_harden() {
  local conf acct f t tag k v l name host hash pw files=() opers="" lvl=default
  conf=$(chat_voice_conf inspircd_config "-c|--config" "$APP_ETC/inspircd/inspircd.conf" "$APP_ETC/inspircd.conf") || { report "$APP_TITLE: no settings file found"; return; }
  mapfile -t files < <(inspircd_files "$conf"); app_layers "${files[@]}"
  local inspircd_all_files=("${files[@]}") inspircd_vars; inspircd_vars=$(for f in "${files[@]}"; do inspircd_ed list "$f"; done | awk -F'\t' '$2 != "define" { next } $1 != t { n = v = ""; t = $1 } $3 == "name" { n = $4 } $3 == "value" { v = $4 } n != "" && v != "" { print n "\t" v; n = v = "" }')
  acct=irc; [[ $APP_OS == freebsd ]] && id ircd >/dev/null 2>&1 && acct=ircd
  inspircd --version 2>/dev/null | grep -qiE 'inspircd-?v?[4-9]' && lvl=normal   # the ordinary log level has another name since version 4

  chat_voice_user "$acct" "the chat server needs no root rights" "/run/inspircd /var/run/inspircd /var/lib/inspircd /var/db/inspircd /var/log/inspircd"
  app_arg_drop unit --runasroot "the chat server needs no root rights"
  app_arg_drop rc:inspircd_flags --runasroot "the chat server needs no root rights"
  app_edit @ "gives up root after the start" inspircd_set security runasuser '^(root|0)$' "$acct"
  # The group can only be changed by root: started with the account already, the server ends with any value here.
  v=$(id -gn "$acct" 2>/dev/null || echo "$acct"); k=$(_app_prop_get "$APP_UNIT" "[Service]User")
  [[ $APP_OS == freebsd ]] && { k=$(_app_rc_get inspircd_user || _app_rcd_default inspircd_user) || k=""; }
  [[ -n $k && $k != root ]] && v=""
  app_edit @ "gives up root's group too" inspircd_set security runasgroup '^(root|wheel|0)$' "$v"

  # 0 means "no limit", thousands are as good as none. 100 leaves room for an office or a web gateway behind one address.
  app_edit @ "one address cannot take every connection" inspircd_set connect localmax '^(0*|[0-9][0-9][0-9][0-9]+)$' 100
  app_edit @ "one address cannot take every connection" inspircd_set connect globalmax '^(0*|[0-9][0-9][0-9][0-9]+)$' 100
  app_edit @ "a flood of commands is slowed down" inspircd_set connect fakelag '^(no|false|off|0)$' yes
  app_edit @ "/STATS shows users only what is harmless" inspircd_set security userstats '[^pu ]' Pu
  app_edit @ "the settings, passwords included, could be read over HTTP" inspircd_cut module name '^(m_)?httpd_config([.]so)?$'
  app_edit @ "a raw or debug log holds passwords and private messages" inspircd_set log level '^(rawio|debug)$' "$lvl"
  for t in sslv3 tlsv1 tlsv11; do app_edit @ "old, broken encryption" inspircd_set sslprofile $t '^(yes|true|on|1)$' no; done
  for t in compression renegotiation; do app_edit @ "insecure in TLS" inspircd_set sslprofile $t '^(yes|true|on|1)$' no; done
  app_edit @ "allows ciphers without encryption or with broken ones" inspircd_set sslprofile ciphers "$CHAT_VOICE_WEAK" "$CHAT_VOICE_CIPHERS"
  app_edit @ "allows old TLS versions or ciphers without encryption" inspircd_set sslprofile priority '[+](anon|null|arcfour|vers-ssl|vers-tls1[.][01]|vers-all|vers-tls-all)|^(none|export|legacy|performance)|%unsafe' "NORMAL:-VERS-ALL:+VERS-TLS1.2:+VERS-TLS1.3"
  local inspircd_all; inspircd_all=$(for f in "${files[@]}"; do inspircd_ed list "$f"; done)
  [[ -n $INSPIRCD_PASSWORD ]] && inspircd_user_password

  for f in "${files[@]}"; do
    app_secret "$f" "$acct" "operator and link passwords are in it"
    l=$(inspircd_ed list "$f")
    while IFS=$'\t' read -r t tag; do
      name=$(inspircd_val "$t" name <<<"$l")
      case $tag in
        power) hash=$(inspircd_val "$t" hash <<<"$l"); [[ -z $hash || $hash == plaintext ]] || continue
          for k in diepass restartpass; do v=$(inspircd_val "$t" $k <<<"$l"); [[ -n $v ]] && ! inspircd_unknown "$v" && app_weak_password "$v" && { pw=$(app_password "InspIRCd $k"); inspircd_new_password "$f" power "$k" "$v" "$pw" "a guessable password stops the server"; }; done ;;
        oper) opers+="$name "; hash=$(inspircd_val "$t" hash <<<"$l"); v=$(inspircd_val "$t" password <<<"$l"); host=$(inspircd_val "$t" host <<<"$l")
          if [[ -z $hash || $hash == plaintext ]] && [[ -n $v ]] && ! inspircd_unknown "$v" && app_weak_password "$v" "$name"; then
            if [[ -n $INSPIRCD_OPER_PASSWORD ]]; then inspircd_new_password "$f" oper password "$v" "$INSPIRCD_OPER_PASSWORD" "INSPIRCD_OPER_PASSWORD"
            else report "$APP_TITLE: operator '$name' has a weak password in $f - set INSPIRCD_OPER_PASSWORD in the config (and tell the operator), or remove the <oper> block when the README names no such operator"; fi
          fi
          [[ " $host " == *' *@* '* || " $host " == *' * '* ]] && report "$APP_TITLE: operator '$name' may log in from any address (host in $f) - limit it to the addresses the operators use" ;;
        link) for k in sendpass recvpass; do v=$(inspircd_val "$t" $k <<<"$l"); [[ -n $v ]] && ! inspircd_unknown "$v" && app_weak_password "$v" && { report "$APP_TITLE: the link to server '$name' has a weak password in $f - change it on both servers"; break; }; done ;;
        cgihost|gateway) v=$(inspircd_val "$t" mask <<<"$l"); [[ $v == '*' || $v == '*@*' || $v == 0.0.0.0/0 ]] && report "$APP_TITLE: any address may act as a web gateway and give false addresses for its users (<$tag mask=\"$v\"> in $f) - name the gateway's address" ;;
        module) [[ $name =~ ^(m_)?httpd_stats ]] && report "$APP_TITLE: the status page (module httpd_stats in $f) shows users and channels to everyone who reaches its port - remove the module when the README does not ask for it" ;;
        include) v=$(inspircd_val "$t" executable <<<"$l"); [[ -n $v ]] || continue
          if chat_voice_odd_program "$v"; then app_edit "$f" "runs a program that is in no package as part of the settings" inspircd_cut include executable "=$v"
          else report "$APP_TITLE: $f takes settings from a program: $v - check that it belongs here"; fi ;;
        execfiles) report "$APP_TITLE: $f takes the text of files from programs (<execfiles>): $(awk -F'\t' -v n="$t" '$1 == n { printf "%s ", $4 }' <<<"$l")- check that they belong here" ;;
      esac
    done < <(cut -f1,2 <<<"$l" | uniq)
  done
  [[ -n $opers ]] && info "$APP_TITLE: operators: $opers- compare them with the README"
  [[ -n $INSPIRCD_PASSWORD ]] || grep -q $'\tconnect\tpassword\t.' <<<"$inspircd_all" || info "$APP_TITLE: anyone may connect; when the README wants a password, set INSPIRCD_PASSWORD"
  grep -q $'\tlog\t' <<<"$inspircd_all" || info "$APP_TITLE: no <log> tag; the start and errors go to the system log only"
  app_commit check=inspircd_check done="own account, limits for each address, no weak encryption, settings private"
}
inspircd_new_password() { # file tag attr old new why
  app_edit "$1" "$2 $3: weak password -> new one ($6)" inspircd_set "$2" "$3" "=$4" "$(inspircd_text "$5")"; }
inspircd_text() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/"/\&quot;/g'; }   # as the settings file wants it
inspircd_user_password() {
  if grep -qE $'\tconnect\thash\t.' <<<"$inspircd_all"; then report "$APP_TITLE: INSPIRCD_PASSWORD not set: the <connect> tags use hashed passwords - set it by hand"; return; fi
  app_edit @ "every user must give a password (INSPIRCD_PASSWORD)" inspircd_set connect password '' "$(inspircd_text "$INSPIRCD_PASSWORD")" add
}

# ---------- ircd-hybrid (ircd.conf: block { key = value; };) ----------
# Changes: connection and flood limits that are switched off, exceptions for everybody (auth {} for *@*), operator lists and
# their addresses shown to operators only, logging on, no weak ciphers, private files. The program itself refuses to run as root.
# Reported: weak operator and link passwords, operators from any address, bans from any server, modules from odd places.
ircd_hybrid_ed() { # list FILE | set FILE BLOCK KEY REGEX VALUE | exempt FILE     (REGEX against the value in lower case)
  # shellcheck disable=SC2016
  _IO=$1 _IT=${3:-} _IA=${4:-} _IR=${5:-} _IV=${6:-} LC_ALL=C awk '
    function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
    { L[++n] = $0 }
    END {
      op = ENVIRON["_IO"]; blk = ENVIRON["_IT"]; key = ENVIRON["_IA"]; re = ENVIRON["_IR"]; val = ENVIRON["_IV"]
      # M: the text without comments, and with strings blanked, so that braces and semicolons in them do not count
      for (i = 1; i <= n; i++) { line = L[i]; len = length(line); m = ""; q = 0
        for (j = 1; j <= len; j++) { c = substr(line, j, 1); two = substr(line, j, 2)
          if (inc) { if (two == "*/") { inc = 0; j++; m = m "  " } else m = m " "; continue }
          if (q) { if (c == "\\") { j++; m = m "xx" } else if (c == "\"") { q = 0; m = m "\"" } else m = m "x"; continue }
          if (two == "/*") { inc = 1; j++; m = m "  "; continue }
          if (c == "#" || two == "//") break
          if (c == "\"") q = 1
          m = m (c == "\t" || c == "\r" ? " " : c) }
        M[i] = m }
      # statements: SB block, SK key, SV value, SL SC line and column of "=", EL EC of the ";"
      buf = ""; val1 = ""; eq = 0
      for (i = 1; i <= n; i++) { len = length(M[i])
        for (j = 1; j <= len; j++) { c = substr(M[i], j, 1)
          if (c == "{") { d++; B++; ST[d] = B; NM[B] = (d > 1 ? NM[ST[d - 1]] "/" : "") tolower(trim(buf)); buf = ""; eq = 0; continue }
          if (c == "}") { if (d) d--; buf = ""; eq = 0; continue }
          if (c == ";") { if (eq && d) { N++; SB[N] = ST[d]; SK[N] = tolower(trim(buf)); SV[N] = trim(val1); SL[N] = el; SC[N] = ec; EL[N] = i; EC[N] = j }
            buf = ""; val1 = ""; eq = 0; continue }
          if (c == "=" && !eq) { eq = 1; el = i; ec = j; val1 = ""; continue }
          if (eq) val1 = val1 (c == " " ? " " : substr(L[i], j, 1)); else buf = buf c }
        if (eq) val1 = val1 " "; else buf = buf " " }
      if (op == "list") { for (k = 1; k <= N; k++) { v = SV[k]; gsub(/[ \t]+/, " ", v); gsub(/^"|"$/, "", v); print SB[k] "\t" NM[SB[k]] "\t" SK[k] "\t" v } exit }
      for (k = 1; k <= N; k++) if (NM[SB[k]] == "auth" && SK[k] == "user" && SV[k] ~ /^"((\*!)?\*@)?(\*|0[.]0[.]0[.]0\/0)"$/) ANY[SB[k]] = 1
      for (k = N; k >= 1; k--) { v = SV[k]; b = tolower(v); gsub(/^"|"$/, "", b); new = ""
        if (op == "set" && NM[SB[k]] == blk && SK[k] == key && b ~ re) new = val
        if (op == "exempt" && ANY[SB[k]] && SK[k] == "flags") { cnt = split(v, w, /[ \t]*,[ \t]*/); hit = 0
          for (x = 1; x <= cnt; x++) { if (tolower(w[x]) ~ /^(can_flood|exceed_limit|kline_exempt|xline_exempt|resv_exempt)$/) hit = 1; else new = new (new == "" ? "" : ", ") w[x] }
          if (!hit) new = ""; else if (new == "") { # nothing left: the whole statement goes
            if (SL[k] == EL[k]) { s = substr(L[SL[k]], 1, SC[k] - 1); r = substr(L[EL[k]], EC[k] + 1); sub(/[A-Za-z_]+[ \t]*$/, "", s); L[SL[k]] = s "/* disabled by cp scripts: flags = " v "; */" r; continue }
            new = "need_password" } }   # over several lines: the harmless default flag instead
        if (new == "") continue
        L[SL[k]] = substr(L[SL[k]], 1, SC[k]) " " new substr(L[EL[k]], EC[k]); for (x = SL[k] + 1; x <= EL[k]; x++) DEL[x] = 1 }
      for (i = 1; i <= n; i++) if (!DEL[i]) print L[i] }' "$2"
}
ircd_hybrid_set()    { ircd_hybrid_ed set "$@"; }    # for app_edit: COPY BLOCK KEY REGEX VALUE
ircd_hybrid_exempt() { ircd_hybrid_ed exempt "$1"; }
ircd_hybrid_val()    { awk -F'\t' -v n="$1" -v a="$2" '$1 == n && $3 == a { print $4 }'; }
ircd_hybrid_want() { # why BLOCK KEY REGEX VALUE : in each file that has such a line (reading the list first is much faster)
  local f; for f in "${files[@]}"; do
    awk -F'\t' -v b="$2" -v k="$3" -v r="$4" '$2 == b && $3 == k && tolower($4) ~ r { f = 1 } END { exit !f }' <<<"${ircd_hybrid_l[$f]}" && app_edit "$f" "$1" ircd_hybrid_set "${@:2}"
  done; return 0
}
ircd_hybrid_harden() {
  local conf dir acct f x k v l b t name user files=() opers="" i=0
  [[ $APP_OS == freebsd ]] && conf=$(app_arg_get rc:ircd_hybrid_flags -configfile) && [[ -f $conf ]] || conf=$(app_file "$APP_ETC/ircd-hybrid/ircd.conf" "$APP_ETC/ircd-hybrid.conf") || { report "$APP_TITLE: no settings file found"; return; }
  dir=${conf%/*}; files=("$conf")
  while (( i < ${#files[@]} && i < 100 )); do   # .include "file" or <file>
    f=${files[i]}; i=$((i+1))
    while IFS= read -r x; do [[ $x == /* ]] || x=$dir/$x; [[ -f $x ]] && ! in_list "$x" "${files[@]}" && files+=("$x"); done \
      < <(sed -n -E 's/^[[:space:]]*\.include[[:space:]]*["<]([^">]+)[">].*/\1/p' "$f")
  done
  app_layers "${files[@]}"
  local -A ircd_hybrid_l=(); for f in "${files[@]}"; do ircd_hybrid_l[$f]=$(ircd_hybrid_ed list "$f"); done
  acct=irc; [[ $APP_OS == freebsd ]] && id ircd >/dev/null 2>&1 && acct=ircd
  chat_voice_user "$acct" "the chat server needs no root rights" "/var/run/ircd /var/log/ircd /var/cache/ircd-hybrid /var/lib/ircd-hybrid /var/db/ircd-hybrid"

  # 0 switches these limits off. 100 leaves room for an office behind one address.
  ircd_hybrid_want "one address cannot take every connection" class number_per_ip_local '^0*$' 100
  ircd_hybrid_want "one address cannot take every connection" class number_per_ip_global '^0*$' 100
  ircd_hybrid_want "one address cannot take every connection" class number_per_ip '^0*$' 100
  ircd_hybrid_want "slows down who connects again and again" general throttle_time '^0+( |$)' "2 seconds"
  ircd_hybrid_want "slows down floods of messages" general default_floodcount '^0+$' 10
  ircd_hybrid_want "slows down floods of names" general anti_nick_flood '^(no|false|off)$' yes
  ircd_hybrid_want "one message cannot go to everybody" general max_targets '^[0-9][0-9][0-9]+$' 4
  ircd_hybrid_want "operators see attempts to guess their password" general failed_oper_notice '^(no|false|off)$' yes
  for k in stats_o_oper_only stats_i_oper_only stats_k_oper_only stats_p_oper_only stats_m_oper_only; do
    ircd_hybrid_want "$k: names of operators, addresses and rules are not for everybody" general $k '^(no|false|off)$' yes; done
  ircd_hybrid_want "logging" log use_logging '^(no|false|off)$' yes
  app_edit @ "exceptions from bans and limits are not for everybody (*@*)" ircd_hybrid_exempt
  ircd_hybrid_want "allows ciphers without encryption or with broken ones" serverinfo tls_cipher_list "$CHAT_VOICE_WEAK" "\"$CHAT_VOICE_CIPHERS\""
  ircd_hybrid_want "allows ciphers without encryption or with broken ones" serverinfo ssl_cipher_list "$CHAT_VOICE_WEAK" "\"$CHAT_VOICE_CIPHERS\""

  for f in "${files[@]}"; do
    app_secret "$f" "$acct" "operator and link passwords are in it"
    l=${ircd_hybrid_l[$f]}
    x=$(awk -F'\t' '$2 == "serverinfo" && $3 == "rsa_private_key_file" { print $4; exit }' <<<"$l"); [[ $x == /* && -f $x ]] && app_secret "$x" "$acct" "the server's private key"
    while IFS=$'\t' read -r b t; do
      name=$(ircd_hybrid_val "$b" name <<<"$l" | head -1); user=" $(ircd_hybrid_val "$b" user <<<"$l" | tr '\n' ' ') "
      case $t in
        operator) opers+="$name "; v=$(ircd_hybrid_val "$b" password <<<"$l" | head -1); k=$(ircd_hybrid_val "$b" encrypted <<<"$l" | head -1)
          [[ -n $v && $v != '$'* ]] && { [[ ${k,,} == no ]] || (( ${#v} < 13 )); } && app_weak_password "$v" "$name" && report "$APP_TITLE: operator '$name' has a weak password in $f - set a long one (mkpasswd -m sha-512 makes the encrypted form) and tell the operator"
          [[ $user == *' *@* '* || $user == *' * '* ]] && report "$APP_TITLE: operator '$name' may log in from any address (user in $f) - limit it to the addresses the operators use" ;;
        connect) for k in send_password accept_password; do v=$(ircd_hybrid_val "$b" $k <<<"$l" | head -1); [[ -n $v && $v != '$'* ]] && app_weak_password "$v" && { report "$APP_TITLE: the link to server '$name' has a weak password in $f - change it on both servers"; break; }; done ;;
        shared) { [[ $user == *' *@* '* || ${user// } == "" ]] && [[ -z $name || $name == '*' ]]; } && report "$APP_TITLE: operators of every server may set bans here (shared {} in $f) - name the server and the operator" ;;
        modules) while IFS= read -r v; do chat_voice_odd_program "$v" && report "$APP_TITLE: modules are loaded from $v ($f) - it belongs to no package; remove it when the README does not name it"; done < <(ircd_hybrid_val "$b" path <<<"$l"; ircd_hybrid_val "$b" module <<<"$l") ;;
      esac
    done < <(cut -f1,2 <<<"$l" | uniq)
  done
  [[ -n $opers ]] && info "$APP_TITLE: operators: $opers- compare them with the README"
  app_commit done="limits on, exceptions not for everybody, logging on, settings private"
}

# ---------- ZNC (znc.conf in its data folder; ZNC writes that file itself) ----------
# Changes: not root, no "shell" module (commands on the server from chat), a limit of connections before login, no trust in
# anybody's claimed address, sessions tied to the address, no old TLS, private files. Reported: well-known passwords, passwords
# without encryption, scripts and modules from no package.
znc_users() { # file -> user METHOD hash salt (tab separated) of each account
  awk 'function out() { if (u != "" && h != "") print u "\t" m "\t" h "\t" s; h = s = ""; m = "" }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); l = tolower(t) }
    l ~ /^<user / { u = t; sub(/^<[^ \t]+[ \t]+/, "", u); sub(/>$/, "", u); next }
    l ~ /^<\/pass>/ { out(); p = 0; next } l ~ /^<\/user>/ { u = ""; next } l ~ /^<pass / { p = 1; next }
    { v = t; sub(/^[^=]*=[ \t]*/, "", v); k = l; sub(/[ \t]*=.*/, "", k) }
    p && k == "method" { m = tolower(v) } p && k == "hash" { h = v } p && k == "salt" { s = v }
    !p && k == "pass" { n = split(v, a, "#"); if (n >= 2) { m = tolower(a[1]); h = a[2]; s = a[3]; if (m == "plain") { h = substr(v, 7) } } else { m = "plain"; h = v } out() }' "$1"
}
znc_known_password() { # user method hash salt : true when it is empty, short or well known
  local w x n=${1,,}; [[ $2 == plain ]] && { app_weak_password "$3" "$1"; return; }
  [[ $2 == md5 || $2 == sha256 ]] || return 1; command -v openssl >/dev/null || return 1
  for w in "" "$1" "$n" "${n}123" "${n}1" "${n}2024" "${n}2025" "${n}2026" znc admin admin123 password Password password1 Password1 password123 Password123 'P@ssw0rd' changeme letmein welcome secret test 123456 12345678 qwerty; do
    x=$(printf '%s%s' "$w" "$4" | openssl dgst "-$2" 2>/dev/null); [[ ${x##* } == "${3,,}" ]] && return 0
  done; return 1
}
znc_check() { # FILE : 1 when a tag has no end or a line is neither tag nor "key = value"; ZNC does not start with such a file
  awk '{ t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) } c { if (t ~ /\*\/$/) c = 0; next } t == "" || t ~ /^(#|\/\/)/ { next } t ~ /^\/\*/ { if (t !~ /\*\/$/) c = 1; next }
    t ~ /^<\// { t = tolower(t); sub(/^<\/[ \t]*/, "", t); sub(/[ \t]*>$/, "", t); if (!d || S[d--] != t) { bad = NR; exit } next }
    t ~ /^</ { if (t !~ />$/) { bad = NR; exit } t = tolower(t); sub(/^<[ \t]*/, "", t); sub(/[ \t>].*$/, "", t); S[++d] = t; next }
    !index(t, "=") { bad = NR; exit } END { if (bad || d || c) { print FILENAME ": not as ZNC wants it" (bad ? ", line " bad : ": a tag or comment has no end"); exit 1 } }' "$1"
}
znc_harden() {
  local dir="" conf acct f n m h s x
  if [[ $APP_OS == freebsd ]]; then dir=$(_app_rc_get znc_conf_dir) || dir=""; [[ -n $dir ]] || dir=/usr/local/etc/znc; acct=znc
  else dir=$(app_arg_get unit "-d|--datadir") || dir=""; [[ -n $dir ]] || dir=/var/lib/znc; acct=_znc; id _znc >/dev/null 2>&1 || acct=znc; fi
  conf=$dir/configs/znc.conf
  chat_voice_user "$acct" "the bouncer needs no root rights" "$dir"
  app_arg_drop unit "-r|--allow-root" "the bouncer needs no root rights"
  app_arg_drop rc:znc_flags "-r|--allow-root" "the bouncer needs no root rights"
  if [[ ! -f $conf ]]; then report "$APP_TITLE: no settings file $conf - when people run their own ZNC, look at .znc/configs/znc.conf in their homes"; app_commit; return; fi

  app_off "$conf" '^[ \t]*loadmodule[ \t]*=[ \t]*shell([ \t\r]|$)' "the module shell runs commands on the server from chat"
  # 0 means "no limit".
  app_set eq "$conf" AnonIPLimit 10 "limits connections before the login" ok='~^([1-9]|[1-4][0-9]|50)$' unset=ok
  app_set eq "$conf" ProtectWebSessions true "a stolen web session does not work from another address" unset=ok
  app_set eq "$conf" HideVersion true "the version is not for everybody" unset=ok
  app_drop eq "$conf" TrustedProxy "anybody could claim another address" if='(^|[ ,])([*]|0[.]0[.]0[.]0(/0)?|::/0|[*][.][*][.][*][.][*])($|[ ,])'
  app_set eq "$conf" SSLProtocols "-SSLv2 -SSLv3 -TLSv1 -TLSv1.1" "old, broken encryption" ok='~-tlsv1( .*)? ?-tlsv1[.]1' ok='~^(tlsv1[.][23] ?)+$' unset=ok
  app_drop eq "$conf" SSLCiphers "allows ciphers without encryption or with broken ones" if="$CHAT_VOICE_WEAK"

  # ZNC saves its settings itself, so the file must stay its own.
  if [[ $(_app_fowner "$conf") != "$acct" ]] && id "$acct" >/dev/null 2>&1; then app_do "$conf goes to $acct, who writes it" znc_own znc_disown "$acct" "$conf" "$(_app_fowner "$conf")"; fi
  app_secret "$conf" "$acct" "account passwords are in it"
  [[ -f $dir/znc.pem ]] && app_secret "$dir/znc.pem" "$acct" "the server's private key"

  while IFS=$'\t' read -r n m h s; do
    znc_known_password "$n" "$m" "$h" "$s" && report "$APP_TITLE: account '$n' has a well-known or short password ($conf) - set a new one with \"znc --makepass\" or in the web page, and tell the user"
    [[ $m == plain ]] && report "$APP_TITLE: the password of '$n' is stored as plain text in $conf - store it as a hash (znc --makepass)"
  done < <(znc_users "$conf")
  x=$(awk '{ l = tolower($0); t = $0; gsub(/[ \t\r]/, "", l) } l ~ /^<user/ { sub(/^[ \t]*<[^ \t]+[ \t]+/, "", t); sub(/>[ \t\r]*$/, "", t); u = t } l == "admin=true" && u != "" { print u; u = "" }' "$conf" | tr '\n' ' ')
  [[ $x == *' '*' ' ]] && info "$APP_TITLE: administrators of the bouncer: $x- compare them with the README ($conf)"
  if awk '{ l = tolower($0); gsub(/[ \t\r]/, "", l) } l ~ /^<listener/ { ssl = 0; host = "" } l ~ /^ssl=true/ { ssl = 1 } l ~ /^host=/ { host = l } l ~ /^<\/listener/ { if (!ssl && host !~ /^host=(127[.]|::1|localhost)/) bad = 1 } END { exit !bad }' "$conf"; then
    report "$APP_TITLE: a listener without SSL takes passwords unencrypted ($conf) - set SSL = true when the users' programs can do it"; fi
  while IFS= read -r x; do [[ -n $x ]] && report "$APP_TITLE: the module file $x comes from no package - check that it belongs here"; done \
    < <(find "$dir/modules" "$dir"/users/*/modules -type f \( -name '*.so' -o -name '*.py' -o -name '*.pm' -o -name '*.cpp' -o -name '*.tcl' \) 2>/dev/null)
  app_commit check="znc_check $(printf %q "$conf")" done="own account, no shell module, limits, settings private"
}
znc_own()    { chown "$1" "$2"; }
znc_disown() { chown "$3" "$2"; }

# ---------- coturn (turnserver.conf: key=value and words that switch something on) ----------
# Changes: anonymous relaying off when there are logins, no relaying to the server itself, no management console with a weak
# password or for the network, web administration only on this machine, no TLS 1.0/1.1, not root, private files. Reported: a relay
# without any login (COTURN_USERS creates them), weak passwords, open statistics, relaying into the internal network.
coturn_on() { # COPY WORD : switched on once (key=0 and key=false switch it off)
  # shellcheck disable=SC2016
  _K=$2 LC_ALL=C awk '{ L[++n] = $0; t = tolower($0); sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); k = ENVIRON["_K"]
      if (t == k || t ~ "^" k "[ \t]*(=|[ \t])[ \t]*(1|true|on|yes)?$") have = 1; else if (t ~ "^" k "[ \t=]") bad[n] = 1; else if (t == "#" k) ex = n }
    END { for (i = 1; i <= n; i++) { print (bad[i] ? "# disabled by cp scripts: " : "") L[i]; if (!have && i == ex) print k } if (!have && !ex) print k }' "$1"
}
coturn_off() { # COPY WORD [REGEX] : the word away; with REGEX only when its value matches
  # shellcheck disable=SC2016
  _K=$2 _R=${3:-} LC_ALL=C awk '{ t = tolower($0); sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); k = ENVIRON["_K"]; v = t; sub("^" k "[ \t=]*", "", v)
      hit = (t == k || t ~ "^" k "[ \t=]") && (ENVIRON["_R"] == "" ? v !~ /^(0|false|off|no)$/ : v ~ ENVIRON["_R"]); print (hit ? "# disabled by cp scripts: " : "") $0 }' "$1"
}
coturn_is() { local v; v=$(app_get eq "$1" "$2") || { grep -qiE "^[[:space:]]*$2([[:space:]]+(1|true|on|yes))?[[:space:]]*\$" "$(_app_now "$1")"; return; }; [[ ${v,,} != @(0|false|off|no) ]]; }   # FILE WORD
coturn_equals() { # COPY : "key value" becomes "key=value", for the keys read here. Both mean the same to the program. Not "user":
  # changed lines are shown, and the log does not know that a password follows.
  sed -E 's/^([[:space:]]*(realm|userdb|static-auth-secret|(psql|mysql|mongo|redis)-userdb|cli-ip|cli-port|cli-password|web-admin-ip|stale-nonce|proc-user|proc-group|cert|pkey|cipher-list|log-file|prometheus-address))[[:space:]]+([^[:space:]=])/\1=\4/' "$1"; }
coturn_key() { # name:password REALM -> the key the program computes from them
  local k; k=$(printf '%s:%s:%s' "${1%%:*}" "$2" "${1#*:}" | if command -v openssl >/dev/null; then openssl dgst -md5; elif command -v md5sum >/dev/null; then md5sum; else md5 -q; fi 2>/dev/null)
  k=${k##*= }; k=${k%% *}; [[ ${#k} == 32 ]] && echo "$k"
}
coturn_users() { sed -n -E 's/^[[:space:]]*user([[:space:]]*=|[[:space:]])[[:space:]]*"?([^"]*[^"[:space:]]).*$/\2/p' "$(_app_now "$1")"; }   # FILE -> name:password of each login
coturn_adduser() { # COPY REALM : the COTURN_USERS that are not there yet, with the key made from name, realm and password: no plain text
  local u k; cat "$1"; (( $(chat_voice_end "$1") )) || echo
  for u in "${COTURN_USERS[@]}"; do
    [[ $u == ?*:?* ]] || continue
    coturn_users "$1" | _U=${u%%:*} awk 'index($0, ENVIRON["_U"] ":") == 1 { f = 1 } END { exit !f }' && continue
    k=$(coturn_key "$u" "$2") || return 1
    printf 'user=%s:0x%s\n' "${u%%:*}" "$k"
  done
}
coturn_db_login() { # user database (SQLite) : true when it holds a login or a secret. Not with turnadmin: it writes log files, also in an audit
  local n=""
  if command -v python3 >/dev/null; then n=$(python3 -I -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
print(sum(c.execute("select count(*) from " + t).fetchone()[0] for t in ("turnusers_lt", "turn_secret")))' "$1" 2>/dev/null)
  elif command -v sqlite3 >/dev/null; then n=$(sqlite3 -readonly "$1" 'select (select count(*) from turnusers_lt) + (select count(*) from turn_secret)' 2>/dev/null); fi
  [[ $n =~ ^[0-9]+$ ]] && (( n > 0 ))
}
coturn_harden() {
  local conf acct u v x k db dbs login=0 help cliport=""
  conf=$(chat_voice_conf turnserver_config "-c" "$APP_ETC/turnserver.conf" "$APP_ETC/turnserver/turnserver.conf" "$APP_ETC/coturn/turnserver.conf") || { report "$APP_TITLE: no settings file found"; return; }
  acct=turnserver; [[ $APP_OS == freebsd ]] && acct=_turnserver
  help=$(turnserver -h 2>&1 </dev/null)
  chat_voice_user "$acct" "the relay needs no root rights" "/var/lib/turn /var/db/turn /var/log/turnserver /var/log/coturn"
  app_set eq "$conf" proc-user "$acct" "gives up root after the start" ok='!~^(root|0)$' unset=ok
  app_set eq "$conf" proc-group "$(id -gn "$acct" 2>/dev/null || echo "$acct")" "gives up root's group too" ok='!~^(root|wheel|0)$' unset=ok

  app_edit "$conf" "written with =, as the rest" coturn_equals

  # Who may use the relay. Without any login the program lets everybody relay, which hides where attacks come from.
  v=$COTURN_REALM; [[ -n $v ]] || v=$(app_get eq "$conf" realm) || v=""
  if (( ${#COTURN_USERS[@]} )); then
    [[ -n $v ]] || v=$(hostname 2>/dev/null) || v=turn.local
    for u in "${COTURN_USERS[@]}"; do
      [[ $u == ?*:?* ]] || { report "$APP_TITLE: an entry of COTURN_USERS is not \"name:password\" and was left out (${u%%:*})"; continue; }
      x=$(coturn_users "$conf" | _U=${u%%:*} awk 'index($0, ENVIRON["_U"] ":") == 1' | head -1)
      [[ -z $x || $x == "$u" || $x == "${u%%:*}:0x$(coturn_key "$u" "$v")" ]] || report "$APP_TITLE: TURN login '${u%%:*}' is in $conf with another password than in COTURN_USERS - remove its line there and run this again when the one in COTURN_USERS is right"
    done
    app_edit "$conf" "the logins of COTURN_USERS" coturn_adduser "$v"
  fi
  [[ -n $v ]] && app_set eq "$conf" realm "$v" "logins belong to a realm"
  { [[ -n $(coturn_users "$conf") ]] || grep -qiE '^[[:space:]]*(static-auth-secret|psql-userdb|mysql-userdb|mongo-userdb|redis-userdb)[[:space:]]*=' "$(_app_now "$conf")"; } && login=1
  # The database the settings name, else the place each package uses.
  db=$(app_get eq "$conf" userdb) && dbs=("${db//\"/}") || dbs=(/var/lib/turn/turndb /var/db/turndb /usr/local/var/db/turndb)
  for db in "${dbs[@]}"; do
    [[ -s $db ]] || continue; app_secret "$db" "$acct" "the relay's logins are in it"
    coturn_db_login "$db" && login=1; break
  done
  if ! coturn_is "$conf" stun-only; then
    if (( login )); then
      k=lt-cred-mech; { coturn_is "$conf" use-auth-secret || { app_get eq "$conf" static-auth-secret >/dev/null && [[ -z $(coturn_users "$conf") ]]; }; } && k=use-auth-secret
      app_together
      app_edit "$conf" "nobody relays without a login" coturn_off no-auth
      app_edit "$conf" "relaying needs a login" coturn_on "$k"
      app_arg_drop unit "-z|--no-auth" "nobody relays without a login"; app_arg_drop rc:turnserver_flags "-z|--no-auth" "nobody relays without a login"
      app_apart
    elif ! coturn_is "$conf" no-auth && { coturn_is "$conf" lt-cred-mech || coturn_is "$conf" use-auth-secret; }; then
      info "$APP_TITLE: relaying needs a login, but the script finds none in $conf or its database - put the README's TURN logins into COTURN_USERS (name:password)"
    else report "$APP_TITLE: everybody may relay traffic through this server: there is no login in $conf (nor, as far as the script can read it, in its database) - put the README's TURN logins into COTURN_USERS (name:password)"; fi
  fi

  app_edit "$conf" "users could reach services that only listen on this machine" coturn_off allow-loopback-peers
  app_edit "$conf" "takes packets from everybody without a permission" coturn_off server-relay
  app_edit "$conf" "no relaying to multicast addresses" coturn_on no-multicast-peers
  app_set eq "$conf" stale-nonce 600 "a login check does not stay valid for ever" ok='~^[1-9]' unset=ok
  # The console (telnet, port 5766) and the web pages administer the server.
  if ! coturn_is "$conf" no-cli; then
    v=$(app_get eq "$conf" cli-password) || v=""
    if [[ -n $v && $v != '$5$'* ]] && app_weak_password "$v" qwerty || [[ $v == '$5$79a316b350311570$'* ]]; then
      cliport=$(app_get eq "$conf" cli-port) || cliport=5766
      # Newer versions have the console off, and complain about "no-cli".
      { [[ -z $help ]] || grep -q -- '--no-cli' <<<"$help"; } && app_edit "$conf" "the management console has a weak password" coturn_on no-cli
      grep -qE -- '--cli([^-a-z]|$)' <<<"$help" && app_edit "$conf" "the management console has a weak password" coturn_off cli
    fi
    v=$(app_get eq "$conf" cli-port) || v=5766
    listen_stays "$APP_TITLE console" "$v" cli-ip "$conf" || app_set eq "$conf" cli-ip 127.0.0.1 "the management console is unencrypted" ok='~^(127[.]|::1)' unset=ok
  fi
  # a port the config opens keeps its address (listen_stays)
  v=$(app_get eq "$conf" web-admin-port) || v=8080
  listen_stays "$APP_TITLE administration page" "$v" web-admin-ip "$conf" || app_set eq "$conf" web-admin-ip 127.0.0.1 "the administration page is not for the network" ok='~^(127[.]|::1)' unset=ok
  app_edit "$conf" "the administration page is not for the network" coturn_off web-admin-listen-on-workers
  # Since 4.7 the old TLS versions are off unless asked for; before, they had to be switched off.
  for k in tlsv1 tlsv1_1; do
    if grep -qE -- "--no-$k([^_0-9]|\$)" <<<"$help"; then app_get eq "$conf" cert >/dev/null && app_edit "$conf" "old, broken encryption" coturn_on "no-$k"
    elif grep -qE -- "--$k([^_0-9]|\$)" <<<"$help"; then app_edit "$conf" "old, broken encryption" coturn_off "$k"; fi
  done
  app_drop eq "$conf" cipher-list "allows ciphers without encryption or with broken ones" if="$CHAT_VOICE_WEAK"
  app_edit "$conf" "logging" coturn_off log-file '^"?/dev/null"?$'

  coturn_is "$conf" prometheus && ! { v=$(app_get eq "$conf" prometheus-address) && [[ $v == 127.* || $v == ::1 ]]; } && report "$APP_TITLE: statistics (port 9641) are open to everybody - remove \"prometheus\" from $conf when the README does not ask for it, or allow only the monitoring server in the firewall"
  while IFS= read -r u; do v=${u#*:}; [[ $u == *:* && $v != 0x* ]] && app_weak_password "$v" "${u%%:*}" && report "$APP_TITLE: TURN login '${u%%:*}' has a weak password in $conf - change it here and in the programs that use it"; done \
    < <(coturn_users "$conf")
  v=$(app_get eq "$conf" static-auth-secret) && { app_weak_password "$v" north; } && report "$APP_TITLE: static-auth-secret is weak in $conf - change it here and in the program that hands out the logins"
  grep -qiE '^[[:space:]]*denied-peer-ip[[:space:]]*=' "$conf" || info "$APP_TITLE: users may relay to every address this server reaches; when only outside calls are wanted, add denied-peer-ip lines for the internal networks to $conf"
  app_secret "$conf" "$acct" "logins are in it"
  v=$(app_get eq "$conf" pkey) && [[ $v == /* && -f $v ]] && app_secret "$v" "$acct" "the server's private key"
  app_commit closes="$cliport" done="relaying needs a login, no console or admin page for the network, settings private"
}

# ---------- ejabberd (ejabberd.yml) ----------
# Changes: no accounts from chat programs, no guests beside real accounts, administration and the HTTP API not for everybody,
# passwords stored as hashes, encryption for clients, no old TLS, logging on, the Erlang port only on this machine, private files.
# Reported: guests as the only login, the web page without encryption, weak component passwords, outside login programs, and what
# is written inside inline maps {a: {b: c}}, which app_set cannot edit.
ejabberd_paths() { # file -> "path<TAB>value" for every key and list item, paths as app_set yaml wants them; inline maps and lists too
  # shellcheck disable=SC2016
  LC_ALL=C awk '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
    function val(s) { s = trim(s); if (s ~ /^"/) { s = substr(s, 2); sub(/".*/, "", s) } else if (s ~ /^\047/) { s = substr(s, 2); sub(/\047.*/, "", s) } else { sub(/^#.*/, "", s); sub(/[ \t]+#.*/, "", s) } return trim(s) }
    function key(t) { # "key: value" -> K and R
      if (t ~ /^[\[{|>#&]/) return 0
      if (match(t, /^("[^"]*"|\047[^\047]*\047)[ ]*:( |$)/)) { K = substr(t, 1, RLENGTH); R = substr(t, RLENGTH + 1); sub(/[ ]*:[ ]?$/, "", K); K = substr(K, 2, length(K) - 2); return 1 }
      if (t ~ /^["\047]/ || !match(t, /:( |$)/)) return 0
      K = substr(t, 1, RSTART - 1); R = substr(t, RSTART + 1); return 1 }
    function skip() { while (FP <= length(F) && substr(F, FP, 1) ~ /[ \t,]/) FP++ }
    function word(   c, e, v) { c = substr(F, FP, 1)   # a key or a value inside {} or []
      if (c == "\"" || c == "\047") { e = index(substr(F, FP + 1), c); if (!e) e = length(F); v = substr(F, FP + 1, e - 1); FP += e + 1; return v }
      for (e = FP; e <= length(F); e++) { c = substr(F, e, 1); if (c ~ /[],}{[]/ || (c == ":" && substr(F, e + 1, 1) ~ /^[ ]?$/)) break }
      if (e == FP) e++
      v = trim(substr(F, FP, e - FP)); FP = e; return v }
    function flow(q,   c, k, i) { skip(); c = substr(F, FP, 1)
      if (c == "[") { print q "\t"; FP++; for (i = 0; ; i++) { skip(); if (FP > length(F)) return; if (substr(F, FP, 1) == "]") { FP++; return } flow(q "/" i) } }
      if (c == "{") { print q "\t"; FP++; while (1) { skip(); if (FP > length(F)) return; if (substr(F, FP, 1) == "}") { FP++; return }
          k = word(); skip(); if (substr(F, FP, 1) == ":") { FP++; flow(q "/" k) } else print q "/" k "\t" } }
      k = word(); if (substr(F, FP, 1) == ":") { FP++; print q "\t"; flow(q "/" k) } else print q "\t" k }
    function whole(s,   i, c, k, n) { # up to its last bracket; 0 when that comes on a later line
      for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
        if (k != "") { if (c == k) k = ""; continue }
        if (c == "\"" || c == "\047") k = c; else if (c == "#" && substr(s, i - 1, 1) == " ") { CUT = substr(s, 1, i - 1); return 0 }
        else if (c ~ /[[{]/) n++; else if (c ~ /[]}]/ && !--n) { CUT = substr(s, 1, i); return 1 } }
      CUT = s; return 0 }
    function put(q, s) { s = trim(s); if (s !~ /^[[{]/) { print q "\t" val(s); return }
      if (whole(s)) { F = CUT; FP = 1; flow(q) } else { OPEN = 1; PQ = q; PB = CUT } }
    function up(c, item) { while (d && (I[d] > c || (I[d] == c && (!item || IT[d])))) d-- }
    /^[ \t]*(#|$)/ || /^(---|%)/ { next }
    OPEN { t = $0; sub(/\r$/, "", t); PB = PB " " trim(t); if (whole(PB)) { OPEN = 0; F = CUT; FP = 1; flow(PQ) } else PB = CUT; next }
    { line = $0; sub(/\r$/, "", line); t = line; sub(/^ */, "", t); c = length(line) - length(t)
      while (t ~ /^-( |$)/) { up(c, 1); p = d ? P[d] : ""; q = (p == "" ? "" : p "/") (C[p] + 0); C[p]++; d++; I[d] = c; IT[d] = 1; P[d] = q
        r = substr(t, 2); n = length(r); sub(/^ +/, "", r); c += 1 + n - length(r); t = r
        if (t !~ /^-( |$)/ && !key(t)) { put(q, t); t = "" } }
      if (t == "" || !key(t)) next
      up(c, 0); p = d ? P[d] : ""; q = (p == "" ? "" : p "/") K; d++; I[d] = c; IT[d] = 0; P[d] = q; put(q, R) }' "$1"
}
ejabberd_check() { # the running server reads the file itself and says no without harm; when it is not running nothing can be said
  ejabberdctl status >/dev/null 2>&1 || return 0; ejabberdctl reload_config; }
ejabberd_set() { # PATH VALUE why unset=ok [ok=RULE] : a value inside an inline map, which app_set does not see, is not "not set"
  local v; if v=$(ejabberd_get "$1") && ! app_get yaml "$conf" "$1" >/dev/null; then
    _app_opts "${@:4}"; _app_good "$v" "$2" || app_set yaml "$conf" "${@:1:3}"
  else app_set yaml "$conf" "$@"; fi
}
ejabberd_get() { awk -F'\t' -v p="$1" '$1 == p { print $2; f = 1; exit } END { exit !f }' <<<"$ejabberd_l"; }     # PATH -> value, 1 when not there
ejabberd_has() { grep -qE "^($1)"$'\t'"($2)\$" <<<"$ejabberd_l"; }                                             # PATTERN VALUE-PATTERN
ejabberd_under() { awk -F'\t' -v p="$1/" 'index($1, p) == 1 && substr($1, length(p) + 1) !~ /\// { print $2 }' <<<"$ejabberd_l"; }   # values of a list
ejabberd_open() { # rule name : true when an access rule lets everybody in
  [[ $1 == all ]] || ejabberd_has "access_rules/$1(/[0-9]+)?(/allow)?" 'all|\[?\{? *allow: *all *\}?\]?' || ejabberd_has "access_rules/$1(/[0-9]+)?/allow/[0-9]+" all; }
ejabberd_rule() { # rule new-acl why : "allow: all" in an access rule becomes "allow: ACL", also in the rules of one host
  local p q
  while IFS= read -r p; do q=${p%/allow}
    if ! app_get yaml "$conf" "$p" >/dev/null && [[ $(app_get yaml "$conf" "$q") =~ ^\{\ *allow:\ *all\ *\}$ ]]; then app_set yaml "$conf" "$q" "{allow: $2}" "$3"
    else app_set yaml "$conf" "$p" "$2" "$3"; fi
  done < <(grep -E "^((append_)?host_config/[^/]+/)?access_rules/$1(/[0-9]+)?/allow(/[0-9]+)?"$'\t'"all\$" <<<"$ejabberd_l" | cut -f1)
}
ejabberd_hosts() { # PATH : "" and each host_config/NAME/ whose own settings have PATH
  echo; cut -f1 <<<"$ejabberd_l" | sed -n -E "s,^((append_)?host_config/[^/]+/)$1(/.*)?\$,\1,p" | sort -u; }
ejabberd_tls_list() { # PATH : a list of protocol options without the old versions
  local v o add=""; v=" $(ejabberd_under "$1" | tr '\n' ' ') "
  [[ $v == "  " ]] && { v=$(ejabberd_get "$1") || return 0; [[ $v == \[*\] ]] || return 0; v=${v//[\[\]\",]/ }; v=" $v "; }
  for o in no_sslv3 no_tlsv1 no_tlsv1_1; do [[ $v == *" $o "* ]] || add+="$o, "; done
  [[ -n $add ]] || return 0
  v=$(echo $v); app_set yaml "$conf" "$1" "[$add${v// /, }]" "old, broken encryption"
}
ejabberd_harden() {
  local conf acct=ejabberd ctl p v n x i ip web="" cert="" ejabberd_l
  conf=$(app_file "$APP_ETC/ejabberd/ejabberd.yml" /opt/ejabberd/conf/ejabberd.yml) || { report "$APP_TITLE: no settings file found"; return; }
  ejabberd_l=$(ejabberd_paths "$conf")
  chat_voice_user "$acct" "the chat server needs no root rights" "/var/lib/ejabberd /var/log/ejabberd /run/ejabberd /var/spool/ejabberd"

  # Who may administer. The rules configure and announce are for the administrators in acl/admin.
  if ejabberd_has 'acl/admin(/.*)?' '.*'; then
    ejabberd_rule configure admin "everybody could change the server's settings"
    ejabberd_rule announce admin "everybody could write to all users"
    for p in $(grep -E $'^modules/mod_muc/access_admin(/[0-9]+)?/allow\tall$' <<<"$ejabberd_l" | cut -f1); do app_set yaml "$conf" "$p" admin "everybody would be administrator of all chat rooms"; done
    while IFS= read -r x; do for p in modules/mod_muc/access_admin modules/mod_announce/access; do
      v=announce; [[ $p == *admin ]] && v=configure; ejabberd_has "$x$p" all && ejabberd_has "access_rules/$v(/.*)?" '.*' && app_set yaml "$conf" "$x$p" $v "not for everybody"; done
    done < <(ejabberd_hosts 'modules/mod_(muc|announce)')
  fi
  if ejabberd_has 'acl/admin(/[0-9]+)?/user_regexp(/[0-9]+)?' '(\.\*|\^)?' || ejabberd_has 'acl/admin' 'all'; then
    report "$APP_TITLE: every user is an administrator (acl: admin: in $conf matches every name) - name the README's administrators there: user: [name@host]"; fi
  v=$(grep -E '^acl/admin(/[0-9]+)?/user(/[0-9]+)?'$'\t.' <<<"$ejabberd_l" | cut -f2 | tr -d '][",' | tr '\n' ' ')
  [[ -n ${v// } ]] && info "$APP_TITLE: administrators: $v- compare them with the README ($conf)"
  if ejabberd_has 'acl/loopback/ip(/[0-9]+)?' '(0\.0\.0\.0|::)/0|.*(0\.0\.0\.0|[^0-9a-f:]::)/0.*'; then app_set yaml "$conf" acl/loopback/ip '[127.0.0.0/8, "::1/128"]' "every address counted as this machine"; fi
  # The package's settings give accounts to trusted_network, so a README that wants registration needs it as it is.
  [[ ${EJABBERD_REGISTRATION,,} != yes ]] && ejabberd_has 'acl/loopback(/.*)?' '.*' && ejabberd_rule trusted_network loopback "every address was trusted and could create accounts (EJABBERD_REGISTRATION=\"yes\" when the README wants that)"
  if ejabberd_has 'acl/local(/.*)?' '.*'; then
    ejabberd_rule muc_create local "strangers from other servers could open chat rooms here"
    ejabberd_rule pubsub_createnode local "strangers from other servers could store data here"
    ejabberd_has 'access_rules/local(/.*)?' '.*' && ejabberd_has modules/mod_proxy65/access all && app_set yaml "$conf" modules/mod_proxy65/access local "relays files only for the own users"
  fi
  # The HTTP API: a permission for everybody, except the ones for ejabberdctl (from: ejabberd_ctl).
  x='{ip: 127.0.0.1/8}'; ejabberd_has 'acl/admin(/.*)?' '.*' && x='[{acl: admin}, {ip: 127.0.0.1/8}]'   # administrators who log in keep it
  while IFS= read -r n; do
    v=$(ejabberd_get "api_permissions/$n/from") || v=""; v="$v $(ejabberd_under "api_permissions/$n/from" | tr '\n' ' ')"; v=${v//[\[\],\"]/ }
    [[ -n ${v// } ]] && ! grep -qvE '^(ejabberd_ctl|mod_cron)?$' < <(tr -s ' ' '\n' <<<"$v") && continue
    ejabberd_has "api_permissions/$(ejabberd_re "$n")/who(/[0-9]+|/access(/[0-9]+)?/allow(/[0-9]+)?|(/[0-9]+)?/acl)?" 'all|\[? *all *\]?' || continue
    if [[ $n == */* ]]; then report "$APP_TITLE: api_permissions \"$n\" in $conf lets everybody run commands - limit \"who\""
    else app_set yaml "$conf" "api_permissions/$n/who" "$x" "everybody could run administration commands over HTTP"; fi
  done < <(awk -F'\t' 'index($1, "api_permissions/") == 1 { split(substr($1, 17), a, "/"); print a[1] }' <<<"$ejabberd_l" | uniq)

  ejabberd_has trusted_proxies all && app_set yaml "$conf" trusted_proxies '["127.0.0.1", "::1"]' "anybody could claim another address, this machine's own included"
  v=$(ejabberd_get modules/mod_http_fileserver/docroot) && [[ $v =~ ^/((etc|root|home|usr|var|var/lib|var/log|var/spool)(/.*)?)?$ && $v != /var/lib/ejabberd/?* ]] &&
    report "$APP_TITLE: the web server gives out the files below $v (mod_http_fileserver in $conf) - name a folder that holds only what is meant for everybody"
  v=$(ejabberd_get include_config_file) && report "$APP_TITLE: $conf takes in other settings files (include_config_file${v:+: $v}), which the script does not review"

  # Accounts and logins.
  [[ ${EJABBERD_REGISTRATION,,} == yes ]] || while IFS= read -r x; do p=${x}modules/mod_register
    ejabberd_has "$p(/.*)?" '.*' || continue
    v=$(ejabberd_get "$p/access") || v=all; [[ -n $v ]] || v=limited
    n=$(ejabberd_get "$p/ip_access") || n=all; [[ -n $n ]] || n=limited; ejabberd_has "$p/ip_access(/[0-9]+)?/allow" all && n=all
    if ejabberd_open "$v" && { [[ $n == all ]] || { [[ $n != trusted_network ]] && ejabberd_open "$n"; }; }; then
      v=none; ejabberd_has 'access_rules/trusted_network(/.*)?' '.*' && ejabberd_has 'acl/loopback(/.*)?' '.*' && v=trusted_network
      app_set yaml "$conf" "$p/ip_access" $v "strangers could create accounts (EJABBERD_REGISTRATION=\"yes\" when the README wants that)"
    fi
  done < <(ejabberd_hosts modules/mod_register)
  if [[ ${EJABBERD_ANONYMOUS,,} != yes ]]; then
    while IFS= read -r p; do
      v=$(ejabberd_get "$p"); v="${v//[\[\],\"]/ } $(ejabberd_under "$p" | tr '\n' ' ')"; [[ " $v " == *" anonymous "* ]] || continue
      n=""; for i in $v; do [[ $i == anonymous ]] || n+="${n:+, }$i"; done
      if [[ -n $n ]]; then app_set yaml "$conf" "$p" "[$n]" "guests could log in without an account (EJABBERD_ANONYMOUS=\"yes\" when the README wants that)"
      else report "$APP_TITLE: anybody may log in without a password ($p: anonymous in $conf) - set it to internal and create the README's accounts (ejabberdctl register), or set EJABBERD_ANONYMOUS=\"yes\" when guests are wanted"; fi
    done < <(cut -f1 <<<"$ejabberd_l" | grep -E '^((append_)?host_config/[^/]+/)?auth_method$')
  fi
  # The versions of Debian and Ubuntu convert the passwords of their own database at the start; newer ones store a hash when a
  # password is set the next time, and accept the old one until then. In SQL nothing is converted, so nothing is changed there.
  if ! ejabberd_has '(.*/)?(auth_method|default_db)(/[0-9]+)?' '.*sql.*'; then app_set yaml "$conf" auth_password_format scram "passwords were stored as plain text"
    [[ $APP_OS == freebsd ]] && ! ejabberd_has auth_password_format scram && info "$APP_TITLE: a password that was stored as plain text becomes a hash when it is set again (ejabberdctl change_password)"
  elif ! ejabberd_has auth_password_format scram; then report "$APP_TITLE: passwords are stored as plain text in the SQL database (auth_password_format in $conf) - see \"ejabberdctl convert_to_scram\" before changing it"; fi
  ejabberd_has 'auth_stored_password_types(/[0-9]+)?' '.*plain.*' && report "$APP_TITLE: passwords are stored as plain text too (auth_stored_password_types in $conf) - take \"plain\" out of the list"
  ejabberd_set modules/mod_fail2ban/c2s_max_auth_failures 20 "stops password guessing" ok='<=100' unset=ok

  # Encryption. Clients must use it when the server has a certificate.
  # A name without a file is no certificate: clients that must encrypt could then not log in at all.
  while IFS= read -r v; do for n in $v; do [[ -f $n ]] && cert=1; done; done \
    < <(grep -E '^(.*/)?(certfiles|certfile|domain_certfile|c2s_certfile)(/[0-9]+)?'$'\t' <<<"$ejabberd_l" | cut -f2 | tr -d '][",')
  i=0; while v=$(ejabberd_get "listen/$i/module") || ejabberd_has "listen/$i(/.*)?" '.*'; do
    p=$(ejabberd_get "listen/$i/port") || p="?"; ip=$(ejabberd_get "listen/$i/ip") || ip=0.0.0.0
    case $v in
      ejabberd_c2s) if [[ $ip != 127.* && $ip != ::1 ]] && ! ejabberd_has "listen/$i/tls" 'true|yes|on' && ! ejabberd_has "listen/$i/starttls_required" 'true|yes|on'; then
          if [[ -n $cert ]]; then app_together; ejabberd_set "listen/$i/starttls" true "client logins are encrypted" unset=ok; app_set yaml "$conf" "listen/$i/starttls_required" true "client logins are encrypted"; app_apart
          else report "$APP_TITLE: logins on port $p are not encrypted and $conf names no certificate that is there - add certfiles and starttls_required: true"; fi; fi ;;
      ejabberd_http) web=$(grep -E "^listen/$i/request_handlers/" <<<"$ejabberd_l" | cut -f2 | tr '\n' ' '); ejabberd_has "listen/$i/web_admin" true && web+=" ejabberd_web_admin"
          if [[ $ip != 127.* && $ip != ::1 ]]; then
            [[ $web == *ejabberd_web_admin* ]] && ! ejabberd_has "listen/$i/tls" 'true|yes|on' && report "$APP_TITLE: the administration page on port $p takes passwords unencrypted ($conf) - set tls: true, or ip: 127.0.0.1 when nobody needs it from outside"
            [[ $web == *mod_register_web* && ${EJABBERD_REGISTRATION,,} != yes ]] && report "$APP_TITLE: a web page on port $p creates accounts (mod_register_web in $conf) - remove it when the README does not ask for it"
          fi ;;
      ejabberd_xmlrpc) [[ $ip != 127.* && $ip != ::1 ]] && report "$APP_TITLE: the XML-RPC interface on port $p runs administration commands ($conf) - set ip: 127.0.0.1 when the README names no program that uses it from outside" ;;
      ejabberd_stun) [[ ${EJABBERD_ANONYMOUS,,} != yes ]] && ejabberd_has "listen/$i/use_turn" 'true|yes|on' && ejabberd_set "listen/$i/auth_type" user "strangers could relay traffic through this server" unset=ok ;;
      ejabberd_service) while IFS= read -r v; do app_weak_password "$v" && report "$APP_TITLE: the component on port $p has a weak password in $conf - change it here and in the component"; done < <(grep -E "^listen/$i/(.*/)?password"$'\t' <<<"$ejabberd_l" | cut -f2) ;;
    esac
    ejabberd_tls_list "listen/$i/protocol_options"; i=$((i+1))
  done
  app_set yaml "$conf" s2s_use_starttls optional "links to other servers are encrypted when they can be" ok='~^(optional|required|required_trusted|true)$' unset=ok
  for p in c2s_protocol_options s2s_protocol_options $(cut -f1 <<<"$ejabberd_l" | sed -n -E 's,^(define_macro/[^/ ]*(TLS|SSL|PROTO)[^/ ]*OPT[^/ ]*)(/0)?$,\1,p' | sort -u); do ejabberd_tls_list "$p"; done
  while IFS=$'\t' read -r p v; do
    [[ ${v,,} =~ $CHAT_VOICE_WEAK ]] && app_set yaml "$conf" "$p" "\"$CHAT_VOICE_CIPHERS\"" "allows ciphers without encryption or with broken ones"
  done < <(grep -E '^(.*_ciphers|define_macro/[^/ ]*CIPHER[^/ ]*|listen/[0-9]+/ciphers)'$'\t' <<<"$ejabberd_l")

  app_set yaml "$conf" loglevel info "logins and errors are logged, passwords are not" ok='~^(error|warning|notice|info|2|3|4)$' unset=ok
  for p in captcha_cmd extauth_program; do
    v=$(ejabberd_get $p) && [[ -n $v ]] || continue; is_pkg_file "${v%% *}" && continue
    if [[ $p == captcha_cmd ]] && chat_voice_odd_program "$v"; then app_drop yaml "$conf" $p "starts a program that is in no package"
    else report "$APP_TITLE: $p in $conf starts $v, which is in no package - check that it belongs here"; fi
  done

  # The Erlang port runs any command for whoever knows the cookie. A server on its own needs it on this machine only.
  ctl=$(app_file "$APP_ETC/default/ejabberd" "$APP_ETC/ejabberd/ejabberdctl.cfg" "${conf%/*}/ejabberdctl.cfg") || ctl=""
  # The FreeBSD port only installs a sample; ejabberdctl reads the real file when there is one.
  [[ -z $ctl && $APP_OS == freebsd ]] && ctl=${conf%/*}/ejabberdctl.cfg
  if [[ -n $ctl ]]; then
    v=$(app_get sh "$ctl" ERLANG_NODE) || v=ejabberd@localhost; [[ $APP_OS == freebsd ]] && { n=$(_app_rc_get ejabberd_node) && [[ -n $n ]] && v=$n; }
    if [[ $v == *@localhost ]] && listen_stays "$APP_TITLE Erlang port" 4369 "INET_DIST_INTERFACE|ERL_EPMD_ADDRESS" "$ctl"; then :
    elif [[ $v == *@localhost ]]; then
      app_set sh "$ctl" INET_DIST_INTERFACE 127.0.0.1 "the Erlang port, which can run any command, only on this machine" ok='~^(127[.]|::1)' create
      app_set sh "$ctl" ERL_EPMD_ADDRESS 127.0.0.1 "the list of Erlang ports only on this machine" ok='~^(127[.]|::1)' unset=ok
      app_rc ejabberd_epmd_address 127.0.0.1 "the list of Erlang ports only on this machine" ok='~^(127[.]|::1)' unset=ok
    else info "$APP_TITLE: Erlang node $v: the Erlang port stays open for other machines ($ctl)"; fi
    grep -qsE '^[^#]*-setcookie' "$ctl" && report "$APP_TITLE: $ctl sets the Erlang cookie on the command line, where every user can see it - remove -setcookie, ejabberd then uses its own"
    app_nowrite "$ctl" "it is run as a script"
  fi
  [[ $APP_OS == linux ]] && systemctl is-active --quiet epmd.socket 2>/dev/null && ! grep -qsE '^ListenStream=(127[.]|\[::1\])' /etc/systemd/system/epmd.socket.d/*.conf /etc/systemd/system/epmd.socket &&
    info "$APP_TITLE: epmd (port 4369) tells the network which Erlang programs run here - keep the port closed in the firewall when this server is on its own"
  app_secret "$conf" "$acct" "passwords are in it"
  while IFS= read -r v; do [[ $v == /* && $v != *'*'* && -f $v ]] && grep -q 'PRIVATE KEY' "$v" && app_secret "$v" "$acct" "the server's private key"; done < <(grep -E '^(.*/)?(certfiles/[0-9]+|certfile|domain_certfile)'$'\t' <<<"$ejabberd_l" | cut -f2)
  for v in /var/lib/ejabberd/.erlang.cookie /var/spool/ejabberd/.erlang.cookie; do [[ -f $v ]] && app_secret "$v" "$acct" "whoever knows it controls the server"; done
  app_commit check=ejabberd_check wait=90 done="no open registration, no guests, administration only for administrators, encryption, settings private"
}
ejabberd_re() { sed 's/[][\.*^$+?(){}|/]/\\&/g' <<<"$1"; }
# ---------- Asterisk (/etc/asterisk/*.conf: [section](template) with key = value, ";" starts a comment) ----------
# Changes: calls and registrations without an account off, no dangerous dialplan functions from outside, not root, control socket
# and settings private, no status page, no web server nothing uses, no old TLS, media only from the caller, logging on. Reported:
# weak passwords, manager and web access open to the network, managers who may run commands, commands and calls abroad in the
# dialplan, programs the settings start.
asterisk_ed() { # list FILE | set FILE SECTION KEY REGEX VALUE [add] | off FILE SECTION KEY REGEX | guest FILE SECTION TYPE
  # "#" starts a directive in these files, so what goes is commented out with ";". SECTION is a pattern; guest: a section of
  # that name (and type) which asks for no password goes as a whole. When others are built on it, [101](guest), it becomes a
  # template instead, [guest](!): without it Asterisk would refuse the whole file, every telephone in it included.
  # shellcheck disable=SC2016
  _IO=$1 _IT=${3:-} _IA=${4:-} _IR=${5:-} _IV=${6:-} _IM=${7:-} LC_ALL=C awk '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
    function cut(s,   i) { for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ";" && (i == 1 || substr(s, i - 1, 1) != "\\")) { REST = substr(s, i); return substr(s, 1, i - 1) } REST = ""; return s }
    { L[++n] = $0 }
    END {
      op = ENVIRON["_IO"]; sec = "^(" tolower(ENVIRON["_IT"]) ")$"; key = tolower(ENVIRON["_IA"]); re = ENVIRON["_IR"]; val = ENVIRON["_IV"]; add = ENVIRON["_IM"]
      for (i = 1; i <= n; i++) {
        t = L[i]
        if (inc) { if (index(t, "--;")) inc = 0; continue }
        if (trim(t) ~ /^;--([^-]|$)/) { if (!index(t, "--;")) inc = 1; continue }
        t = trim(cut(t)); if (t == "" || t ~ /^#/) continue
        if (t ~ /^\[/) { S++; nm = t; sub(/^\[/, "", nm); sub(/\].*/, "", nm); NM[S] = tolower(nm); TP[S] = ""; if (match(t, /\(.*\)/)) TP[S] = substr(t, RSTART + 1, RLENGTH - 2); LAST[S] = i; IN[i] = S; HEAD[S] = i; continue }
        if (!S) continue
        IN[i] = S; LAST[S] = i; p = index(t, "="); if (!p) continue
        k = tolower(trim(substr(t, 1, p - 1))); v = substr(t, p + 1); sub(/^>/, "", v); v = trim(v); K[i] = k; V[i] = v; HAS[S, k] = 1; if (k == "type") TY[S] = tolower(v) }
      # what a section takes over from its templates: [102](phone)
      for (s = 1; s <= S; s++) { m = split(tolower(TP[s]), w, /[ \t]*,[ \t]*/); for (x = 1; x <= m; x++) for (u = 1; u < s; u++) if (NM[u] == w[x]) { BASE[u] = 1; if (TY[s] == "") TY[s] = TY[u]
        for (y = split("secret auth inkeys dbsecret permit outbound_auth", q, " "); y >= 1; y--) if ((u, q[y]) in HAS) HAS[s, q[y]] = 1 } }
      if (op == "list") { for (i = 1; i <= n; i++) if (i in K) print IN[i] "\t" NM[IN[i]] "\t" (TP[IN[i]] == "" ? "-" : TP[IN[i]]) "\t" K[i] "\t" V[i] "\t" TY[IN[i]]; exit }
      for (s = 1; s <= S; s++) if (NM[s] ~ sec) { found = s
        if (op == "guest" && TP[s] !~ /!/ && (key == "" || TY[s] == key) && !((s, "secret") in HAS) && !((s, "auth") in HAS) && !((s, "inkeys") in HAS) && !((s, "dbsecret") in HAS) && !((s, "permit") in HAS) && !((s, "outbound_auth") in HAS)) { if (BASE[s]) { i = HEAD[s]; e = index(L[i], "]"); r = substr(L[i], e + 1); L[i] = substr(L[i], 1, e) (r ~ /^[ \t]*\(/ ? "(!," substr(r, index(r, "(") + 1) : "(!)" r) } else GONE[s] = 1 }
        if ((s, key) in HAS) seen = 1 }
      for (i = 1; i <= n; i++) {
        s = IN[i]
        if (s && GONE[s]) { print "; disabled by cp scripts: " L[i]; continue }
        if (op != "guest" && s && (i in K) && K[i] == key && NM[s] ~ sec && tolower(V[i]) ~ re) {
          if (op == "off") { print "; disabled by cp scripts: " L[i]; continue }
          if (op == "set") { x = cut(L[i]); r = REST; e = index(x, "="); pre = substr(x, 1, e); post = substr(x, e + 1); if (post ~ /^>/) { pre = pre ">"; post = substr(post, 2) }
            match(post, /^[ \t]*/); pre = pre substr(post, 1, RLENGTH); print pre val (r == "" ? "" : "  " r) } }
        else print L[i]
        if (op == "set" && add == "add" && !seen && found && i == LAST[found]) print key " = " val }
      if (op == "set" && add == "add" && !found) print "\n[" ENVIRON["_IT"] "]\n" key " = " val }' "$2"
}
asterisk_set()   { asterisk_ed set "$@"; }     # for app_edit: COPY SECTION KEY REGEX VALUE [add]
asterisk_off()   { asterisk_ed off "$@"; }
asterisk_guest() { asterisk_ed guest "$@"; }
asterisk_files() { # NAME... : these files of the settings folder and what they include
  local all=() f x g i=0; for f; do [[ -f $asterisk_dir/$f ]] && all+=("$asterisk_dir/$f"); done
  while (( i < ${#all[@]} && i < 200 )); do f=${all[i]}; i=$((i+1)); printf '%s\n' "$f"
    while IFS= read -r x; do [[ $x == /* ]] || x=$asterisk_dir/$x
      # shellcheck disable=SC2231
      for g in $x; do [[ -f $g ]] && ! in_list "$g" "${all[@]}" && all+=("$g"); done
    done < <(sed -n -E 's/^[[:space:]]*#(try)?include[[:space:]]+["<]?([^">;]+)[">]?.*/\2/p' "$f" | sed 's/[[:space:]]*$//')
  done
}
asterisk_read() { local f; while IFS= read -r f; do asterisk_ed list "$f"; done < <(asterisk_files "$1"); }
asterisk_read_now() { local f; for f; do asterisk_ed list "$(_app_now "$f")"; done; }   # with the changes collected so far
asterisk_all() { printf '%s\n' "${asterisk_l[$1]:-}"; }   # NAME : its settings, as they were at the start, one a line
asterisk_val() { asterisk_all "$1" | awk -F'\t' -v s="$2" -v k="$3" '$2 == s && $4 == k { v = $5; f = 1 } END { if (f) print v; exit !f }'; }   # FILE SECTION KEY
asterisk_yes() { local v; v=$(asterisk_val "$@") && [[ ${v,,} == @(yes|true|on|1|y|t) ]]; }
asterisk_name() { sed 's/[^A-Za-z0-9 _-]/./g' <<<"$1"; }   # a section's name as a pattern
asterisk_http_used() { # does anything in the settings need the built-in web server?
  asterisk_yes manager.conf general webenabled || asterisk_yes prometheus.conf general enabled && return 0
  asterisk_yes http.conf general enablestatic || asterisk_yes http.conf general enable_static || asterisk_val http.conf general redirect >/dev/null && return 0
  { asterisk_all ari.conf | awk -F'\t' '$2 == "general" && $4 == "enabled" && tolower($5) ~ /^(no|false|off|0)$/ { no = 1 } $2 != "general" && $4 == "type" && tolower($5) == "user" { f = 1 } END { exit !(f && !no) }'
  } || { asterisk_all sip.conf; asterisk_all pjsip.conf; asterisk_all pjsip_wizard.conf; asterisk_all http.conf; asterisk_all users.conf; asterisk_all phoneprov.conf; } |
    awk -F'\t' '$4 ~ /^(transport|protocol)$/ && tolower($5) ~ /(^|[^a-z])wss?($|[^a-z])/ { f = 1 } $2 == "post_mappings" { f = 1 } $4 == "autoprov" && tolower($5) ~ /^(yes|true|on|1)$/ { f = 1 }
      $4 == "mac" || ($2 != "general" && $4 == "type" && $5 == "phoneprov") { f = 1 } END { exit !f }' && return 0
  asterisk_files extensions.conf | tr '\n' '\0' | xargs -0 grep -qiE '^[^;]*websocket/' 2>/dev/null
}
asterisk_abroad() { # dialplan file -> the lines that dial out for a number that starts like one abroad, or for any number through a trunk
  LC_ALL=C awk '{ l = $0; sub(/^[ \t]+/, "", l); if (l ~ /^;/) next; low = tolower(l) }
    low ~ /^\[/ { ext = "" }
    low ~ /^exten[ \t]*=/ { ext = l; sub(/^[^=]*=>?[ \t]*/, "", ext); sub(/[ \t]*,.*/, "", ext) }
    low ~ /^(exten|same)[ \t]*=/ && low ~ /[^a-z]dial\(/ && ext ~ /^_/ { t = low; sub(/^.*[^a-z]dial\(/, "", t)
      if (ext ~ /^_[0-9]?([+]|00|011)/ || (ext ~ /^_[0-9]?[XZNxzn]*[.!]$/ && t ~ /^[^,]*[{]exten[^,]*@|^[^,]*(trunk|dahdi|provider)[^,]*[{]exten/)) print NR }' "$1"
}
asterisk_near() { [[ $1 == 127.* || $1 == ::1* || $1 == '[::1]'* || $1 == localhost* ]]; }
asterisk_weak() { # FILE KEY SECTION-TYPE : names of the accounts with a weak password
  local s v; asterisk_all "$1" | awk -F'\t' -v k="$2" -v t="$3" '$4 == k && $2 != "general" && $5 != "" && $6 ~ t { print $2 "\t" $5 }' |
    while IFS=$'\t' read -r s v; do app_weak_password "$v" "$s" && echo "$s"; done | sort -u | head -40 | tr '\n' ' '; }
asterisk_harden() {
  local asterisk_dir=$APP_ETC/asterisk acct=asterisk f k v n x y='^(yes|true|on|1|y|t)$' no='^(no|false|off|0|n|f)$'
  local sip=() iax=() pj=() man=() web=() status=() closes="" webon=1 p
  [[ -f $asterisk_dir/asterisk.conf || -f $asterisk_dir/extensions.conf ]] || { report "$APP_TITLE: no settings in $asterisk_dir"; return; }
  local main=$asterisk_dir/asterisk.conf; local -A asterisk_l=()
  for k in asterisk http manager ari sip iax pjsip pjsip_wizard users voicemail prometheus logger phoneprov; do asterisk_l[$k.conf]=$(asterisk_read $k.conf); done
  mapfile -t sip < <(asterisk_files sip.conf); mapfile -t iax < <(asterisk_files iax.conf); mapfile -t pj < <(asterisk_files pjsip.conf)
  mapfile -t man < <(asterisk_files manager.conf); mapfile -t web < <(asterisk_files http.conf)

  # The account: the unit gives it with -U, asterisk.conf may name one too.
  app_user "$acct" "the telephone server needs no root rights" own="/var/lib/asterisk /var/log/asterisk /var/spool/asterisk /run/asterisk /var/run/asterisk /var/db/asterisk"
  if id "$acct" >/dev/null 2>&1; then
    v=$(app_arg_get unit "-U") || v=""
    # Named nowhere (-U, User=, runuser) it runs as root as well.
    [[ -z $v && -n $APP_UNIT && -z $(_app_prop_get "$APP_UNIT" "[Service]User") ]] && ! asterisk_val asterisk.conf options runuser >/dev/null && v=root
    if [[ $APP_OS == linux && ( $v == root || $v == 0 ) ]]; then app_together; app_arg unit "-U" "$acct" "the telephone server needs no root rights"
      app_do "files Asterisk wrote as root go to $acct" chat_voice_own - "$acct" /var/lib/asterisk /var/log/asterisk /var/spool/asterisk /var/run/asterisk; app_apart; fi
    app_edit "$main" "gives up root after the start" asterisk_set options runuser '^(root|0)$' "$acct"
    app_edit "$main" "gives up root's group too" asterisk_set options rungroup '^(root|wheel|0)$' "$(id -gn "$acct")"
  fi
  app_edit "$main" "a caller or manager could run commands through dialplan functions" asterisk_set options live_dangerously "$y" no
  app_edit "$main" "every user of this machine could control the telephone server" asterisk_set files astctlpermissions '^0?[0-7][0-7][1-7]$' 0660
  x=$(grep -hE '^[[:space:]]*#exec' "$asterisk_dir"/*.conf "$asterisk_dir"/*/*.conf 2>/dev/null | sed 's/^[[:space:]]*//' | sort -u)
  if [[ -z $x ]]; then app_edit "$main" "settings cannot start programs" asterisk_set options execincludes "$y" no
  elif asterisk_yes asterisk.conf options execincludes; then while IFS= read -r v; do report "$APP_TITLE: a settings file starts a program: $v - check that it belongs here"; done <<<"$x"; fi

  # SIP (chan_sip, up to version 20), IAX2 and PJSIP: callers without an account.
  if [[ ${ASTERISK_GUESTS,,} != yes ]]; then
    if (( ${#sip[@]} )); then app_edit "${sip[0]}" "strangers could call through this server (ASTERISK_GUESTS=\"yes\" when the README wants that)" asterisk_set general allowguest "$y" no add
      for f in "${sip[@]:1}"; do app_edit "$f" "strangers could call through this server" asterisk_set general allowguest "$y" no; done; fi
    for f in "${iax[@]}"; do app_edit "$f" "strangers could call through this server ([guest] without a password)" asterisk_guest guest; done
    # Allowed addresses alone forbid nothing: an address list without deny lets every other address in as well.
    asterisk_val iax.conf guest permit >/dev/null && ! asterisk_val iax.conf guest deny >/dev/null && ! asterisk_val iax.conf guest secret >/dev/null &&
      report "$APP_TITLE: [guest] in iax.conf names allowed addresses (permit) but forbids none, so everybody may call - put deny=0.0.0.0/0.0.0.0 above the permit line"
    for f in "${pj[@]}"; do app_edit "$f" "strangers could call through this server (endpoint anonymous)" asterisk_guest 'anonymous(@.*)?' endpoint; done
  fi
  for f in "${sip[@]}"; do
    app_edit "$f" "telephones could register without an account" asterisk_set general autocreatepeer "$y|^(persist|volatile)$" no
    app_edit "$f" "the answer would tell which accounts exist" asterisk_set general alwaysauthreject "$no" yes
    app_edit "$f" "debug output holds logins" asterisk_set general sipdebug "$y" no
    app_edit "$f" "the server would answer half a number, which helps to guess the others" asterisk_set general allowoverlap "$y" no
    for k in limitonpeers counteronpeer; do app_edit "$f" "the call limit of a telephone counts for all of its calls" asterisk_set general $k "$no" yes; done
    for k in maxexpiry maxexpirey defaultexpiry defaultexpirey; do   # a telephone that is gone stays registered as long as this
      app_edit "$f" "a registration ends after an hour" asterisk_set general $k '^(3[7-9][0-9][0-9]|36[1-9][0-9]|360[1-9]|[4-9][0-9][0-9][0-9]|[1-9][0-9][0-9][0-9][0-9]+)$' 3600; done
    [[ ${ASTERISK_TRANSFERS,,} == no ]] && app_edit "$f" "nobody passes a call on (ASTERISK_TRANSFERS)" asterisk_set general allowtransfer "$y" no
    app_edit "$f" "old, broken encryption" asterisk_off general '(tls|ssl)clientmethod' '^(sslv2|sslv3|tlsv1)$'
    app_edit "$f" "allows ciphers without encryption or with broken ones" asterisk_off general tlscipher "$CHAT_VOICE_WEAK"
  done
  if (( ${#sip[@]} )); then
    if [[ ${ASTERISK_TRANSFERS,,} == no ]]; then asterisk_val sip.conf general allowtransfer >/dev/null || app_edit "${sip[0]}" "nobody passes a call on (ASTERISK_TRANSFERS)" asterisk_set general allowtransfer '^$' no add
    elif asterisk_yes sip.conf general allowtransfer; then report "$APP_TITLE: callers may pass a call on to any number (allowtransfer=yes in sip.conf) - set ASTERISK_TRANSFERS=\"no\" when the README does not want that"; fi
    # Only read when the server has a list of its own domains; with one, telephones that dial its address would be cut off.
    if asterisk_yes sip.conf general allowexternaldomains; then
      if asterisk_val sip.conf general domain >/dev/null || asterisk_yes sip.conf general autodomain; then report "$APP_TITLE: calls for other domains are taken (allowexternaldomains=yes in sip.conf) - set it to no when the domain= lines name every address the telephones use"
      else for f in "${sip[@]}"; do app_edit "$f" "no calls for other domains" asterisk_set general allowexternaldomains "$y" no; done; fi; fi
    # allowexternalinvites=yes takes a call another server hands over (a REFER or an INVITE meant for a domain elsewhere)
    if asterisk_yes sip.conf general allowexternalinvites; then
      if asterisk_val sip.conf general domain >/dev/null || asterisk_yes sip.conf general autodomain; then report "$APP_TITLE: calls handed over from other servers are taken (allowexternalinvites=yes in sip.conf, domains are set) - set it to no when the README does not need that"
      else for f in "${sip[@]}"; do app_edit "$f" "no calls handed over from other servers" asterisk_set general allowexternalinvites "$y" no; done; fi; fi
  fi
  for f in "${iax[@]}"; do
    app_edit "$f" "packets with false sender addresses use up the call numbers" asterisk_set '.*' requirecalltoken "$no" auto
    # Written with one line for the whole Internet, the exception for old telephones is no exception.
    app_edit "$f" "packets with false sender addresses use up the call numbers" asterisk_off general calltokenoptional '^(0[.]0[.]0[.]0(/(0|0[.]0[.]0[.]0))?|::/0)$'
    app_edit "$f" "slows down password guessing" asterisk_set general delayreject "$no" yes
  done
  for f in "${pj[@]}"; do
    app_edit "$f" "debug output holds logins" asterisk_set global debug "$y" no
    app_edit "$f" "answers strangers" asterisk_set '.*' allow_unauthenticated_options "$y" no
    app_edit "$f" "old, broken encryption" asterisk_set '.*' method '^(sslv2|sslv3|sslv23|tlsv1|tlsv1_1)$' tlsv1_2
    app_edit "$f" "allows ciphers without encryption or with broken ones" asterisk_off '.*' cipher "$CHAT_VOICE_WEAK"
  done
  app_edit "$asterisk_dir/rtp.conf" "strangers could speak into a call" asterisk_set general strictrtp "$no" yes

  # Administration: manager (AMI), web server with ARI.
  if asterisk_yes http.conf general enabled && [[ ${ASTERISK_HTTP,,} != yes ]]; then
    if [[ ${ASTERISK_HTTP,,} == no ]] || ! asterisk_http_used; then webon=0
      closes="$(asterisk_val http.conf general bindport || echo 8088)"; v=$(asterisk_val http.conf general tlsbindaddr) && [[ $v =~ :([0-9]+)$ ]] && closes+=" ${BASH_REMATCH[1]}"; closes+=" 8089"
      for f in "${web[@]}"; do app_edit "$f" "nothing in the settings uses the web server (ASTERISK_HTTP=\"yes\" keeps it)" asterisk_set general enabled "$y" no; done; fi
  fi
  for f in "${web[@]}"; do
    status=(); [[ $f == */http.conf ]] && asterisk_yes http.conf general enabled && (( webon )) && status=(add)
    # On unless switched off in older versions (18), so it is written down when the web server runs.
    app_edit "$f" "status page of the web server" asterisk_set general enable_status "$y" no "${status[@]}"
    for k in tlsdisablev1 tlsdisablev11; do app_edit "$f" "old, broken encryption" asterisk_set general $k "$no" yes; done
    app_edit "$f" "allows ciphers without encryption or with broken ones" asterisk_off general tlscipher "$CHAT_VOICE_WEAK"
  done
  for f in "${man[@]}"; do
    app_edit "$f" "debug output holds logins" asterisk_set general debug "$y" no
    for k in tlsdisablev1 tlsdisablev11; do app_edit "$f" "old, broken encryption" asterisk_set general $k "$no" yes; done
  done
  for n in manager http; do
    if ! asterisk_yes $n.conf general enabled || { [[ $n == http ]] && (( ! webon )); }; then
      # switched off: an address on the network still waits for the day somebody switches it on again
      [[ ${ASTERISK_ADMIN_LOCAL,,} == yes ]] && v=$(asterisk_val $n.conf general bindaddr) && ! asterisk_near "$v" &&
        while IFS= read -r f; do app_edit "$f" "only on this machine once switched on (ASTERISK_ADMIN_LOCAL)" asterisk_set general bindaddr '^' 127.0.0.1
        done < <(asterisk_files $n.conf)
      continue; fi
    v=$(asterisk_val $n.conf general bindaddr) || { v=0.0.0.0; [[ $n == http ]] && continue; }
    asterisk_near "$v" && continue
    p=$(asterisk_val $n.conf general bindport) || { [[ $n == http ]] && p=8088 || p=5038; }
    if [[ ${ASTERISK_ADMIN_LOCAL,,} == yes ]]; then listen_stays "$APP_TITLE $n" "$p" bindaddr "" 'ASTERISK_ADMIN_LOCAL="yes"'
      app_edit "$asterisk_dir/$n.conf" "only on this machine (ASTERISK_ADMIN_LOCAL)" asterisk_set general bindaddr '^' 127.0.0.1 add
      while IFS= read -r f; do app_edit "$f" "only on this machine (ASTERISK_ADMIN_LOCAL)" asterisk_set general bindaddr '^' 127.0.0.1
        app_edit "$f" "only on this machine (ASTERISK_ADMIN_LOCAL)" asterisk_set general tlsbindaddr '^(0[.]0[.]0[.]0|\[?::\]?)(:8089)?$' "$([[ $n == http ]] && echo 127.0.0.1:8089 || echo 127.0.0.1:5039)"; done < <(asterisk_files $n.conf)
    elif listen_stays "$APP_TITLE $n" "$p" bindaddr "$asterisk_dir/$n.conf"; then :
    else report "$APP_TITLE: $([[ $n == http ]] && echo "the web server (ARI, manager pages)" || echo "the manager interface (port 5038, unencrypted)") listens on the network (bindaddr in $asterisk_dir/$n.conf) - set ASTERISK_ADMIN_LOCAL=\"yes\" when the README names no program that uses it from another machine"; fi
  done
  # Manager accounts. A list that allows everybody becomes this machine; one without any list gets it, when the port is local.
  if [[ ${ASTERISK_ADMIN_LOCAL,,} == yes ]]; then
    for f in "${man[@]}"; do
      while IFS= read -r n; do n=$(asterisk_name "$n"); app_together
        app_edit "$f" "manager account $n only from this machine (ASTERISK_ADMIN_LOCAL)" asterisk_set "$n" deny '^$' 0.0.0.0/0.0.0.0 add
        app_edit "$f" "manager account $n only from this machine (ASTERISK_ADMIN_LOCAL)" asterisk_set "$n" permit '^$' 127.0.0.1/255.255.255.255 add; app_apart
      done < <(asterisk_ed list "$f" | awk -F'\t' '$2 == "general" { next } $3 == "-" { N[$2] = 1 } $4 ~ /^(deny|permit|acl)$/ { D[$2] = 1 } END { for (n in N) if (!(n in D)) print n }' | sort)
      app_edit "$f" "manager accounts only from this machine (ASTERISK_ADMIN_LOCAL)" asterisk_set '.*' permit '^(0[.]0[.]0[.]0/(0|0[.]0[.]0[.]0)|::/0)$' 127.0.0.1/255.255.255.255
    done; fi
  [[ -n $ASTERISK_MANAGER_RIGHTS ]] && for f in "${man[@]}"; do app_edit "$f" "manager accounts no longer run commands (ASTERISK_MANAGER_RIGHTS)" asterisk_set '.*' write '(^|,)[ \t]*(all|system|command|config|originate)[ \t]*(,|$)' "$ASTERISK_MANAGER_RIGHTS"; done
  if [[ -n $ASTERISK_MANAGER_PASSWORD ]]; then for n in $(asterisk_weak manager.conf secret ""); do for f in "${man[@]}"; do
    app_edit "$f" "a new secret for the manager account $n (ASTERISK_MANAGER_PASSWORD)" asterisk_set "$(asterisk_name "$n")" secret '' "$ASTERISK_MANAGER_PASSWORD"; done; done; fi
  # What is left after this is reported.
  asterisk_l[manager.conf]=$(asterisk_read_now "${man[@]}")
  while IFS= read -r n; do report "$APP_TITLE: manager account '$n' may log in from any address and run commands (read/write in manager.conf) - give it deny=0.0.0.0/0.0.0.0, permit=<the program's address> and only the classes its program needs (ASTERISK_ADMIN_LOCAL, ASTERISK_MANAGER_RIGHTS)"; done \
    < <(asterisk_all manager.conf | awk -F'\t' '$2 == "general" { next } { N[$2] = tolower($3) } $4 == "write" && tolower($5) ~ /(all|system|command|config|originate)/ { W[$2] = 1 } $4 == "deny" || $4 == "acl" { D[$2] = 1 }
      $4 == "permit" && $5 ~ /^(0[.]0[.]0[.]0(\/(0|0[.]0[.]0[.]0))?|::\/0)$/ { P[$2] = 1 }
      END { for (n in N) { if (N[n] ~ /!/) continue; m = split(N[n], w, /[ \t]*,[ \t]*/); for (i = 1; i <= m; i++) { if (w[i] in W) W[n] = 1; if (w[i] in D) D[n] = 1; if (w[i] in P) P[n] = 1 } if ((n in W) && (!(n in D) || (n in P))) print n } }' | sort)
  x=$(asterisk_weak manager.conf secret "");  [[ -n $x ]] && report "$APP_TITLE: manager accounts with a weak secret: $x(manager.conf) - change it here and in the program that uses it (ASTERISK_MANAGER_PASSWORD)"
  x=$(asterisk_weak ari.conf password "");    [[ -n $x ]] && report "$APP_TITLE: ARI accounts with a weak password: $x(ari.conf) - change it here and in the program that uses it"
  x=$(asterisk_weak sip.conf secret "");      [[ -n $x ]] && report "$APP_TITLE: telephones with a weak secret: $x(sip.conf) - change it here and in the telephones"
  x=$(asterisk_weak users.conf secret "");    [[ -n $x ]] && report "$APP_TITLE: users with a weak secret: $x(users.conf) - change it here and in the telephones"
  x=$(asterisk_weak iax.conf secret "");      [[ -n $x ]] && report "$APP_TITLE: IAX2 accounts with a weak secret: $x(iax.conf) - change it here and on the other side"
  x=$(asterisk_weak pjsip.conf password auth); [[ -n $x ]] && report "$APP_TITLE: telephones with a weak password: $x(pjsip.conf) - change it here and in the telephones"
  x=$(asterisk_weak pjsip_wizard.conf inbound_auth/password ""); [[ -n $x ]] && report "$APP_TITLE: telephones with a weak password: $x(pjsip_wizard.conf) - change it here and in the telephones"
  x=$(asterisk_all voicemail.conf | awk -F'\t' '$2 !~ /^(general|zonemessages)$/ && $4 ~ /^[0-9]+$/ { p = $5; sub(/,.*/, "", p); sub(/^-/, "", p); gsub(/[ \t]/, "", p); if (p == $4 || length(p) < 4 || p ~ /^(1234|0000|1111|2222|3333|4444|5555|6666|7777|8888|9999|12345|123456)$/) print $4 }' | sort -u | head -40 | tr '\n' ' ')
  [[ -n $x ]] && report "$APP_TITLE: voice mailboxes with a guessable PIN: $x(voicemail.conf) - the owners must choose another"
  x=$(asterisk_all sip.conf | awk -F'\t' '$2 == "general" { next } { T[$2] = tolower($3) } $4 == "insecure" { I[$2] = (tolower($5) ~ /(very|invite|yes)/) } $4 == "host" { H[$2] = (tolower($5) == "dynamic") }
    END { for (n in T) { if (T[n] ~ /!/) continue; m = split(T[n], w, /[ \t]*,[ \t]*/); a = (n in I) ? I[n] : 0; b = (n in H) ? H[n] : 0; for (i = 1; i <= m; i++) { if (!(n in I) && I[w[i]]) a = 1; if (!(n in H) && H[w[i]]) b = 1 } if (a && b) print n } }' | sort | tr '\n' ' ')
  [[ -n $x ]] && report "$APP_TITLE: telephones that may call without their password (insecure=invite, host=dynamic): $x(sip.conf) - remove \"insecure\""
  # An endpoint that asks for no login: fine for a provider that is recognised by its address (type=identify), not for a telephone.
  x=$(asterisk_all pjsip.conf | awk -F'\t' '{ s = $1 SUBSEP $2; N[s] = $2; T[s] = $3 } $4 == "type" { Y[s] = tolower($5) } $4 == "auth" { A[s] = 1; AN[$2] = 1 } $4 == "endpoint" { split(tolower($5), w, /[ ,]+/); for (i in w) ID[w[i]] = 1 }
    $4 == "type" && $3 ~ /!/ { TY[$2] = tolower($5) }
    END { for (s in N) { m = split(T[s], w, /[ ,]+/); tm = 0; for (i = 1; i <= m; i++) { if (w[i] == "!") tm = 1; if (tolower(w[i]) in AN) A[s] = 1; if (Y[s] == "" && TY[tolower(w[i])] != "") Y[s] = TY[tolower(w[i])] } if (Y[s] == "endpoint" && !tm && !A[s] && !ID[N[s]] && N[s] !~ /^anonymous/) print N[s] } }' | sort -u | head -40 | tr '\n' ' ')
  [[ -n $x ]] && report "$APP_TITLE: PJSIP endpoints that ask for no password: $x(pjsip.conf) - give each an auth section, or a type=identify with the provider's address"
  if asterisk_yes prometheus.conf general enabled && ! asterisk_val prometheus.conf general auth_username >/dev/null; then
    report "$APP_TITLE: the statistics page for Prometheus asks for no password (prometheus.conf) - set auth_username and auth_password when the web server is open to the network"; fi

  # Programs that the settings or the dialplan start.
  for k in externnotify externpass externpasscheck externpassnotify mailcmd; do
    v=$(asterisk_val voicemail.conf general $k) && [[ $v == /* ]] || continue; is_pkg_file "${v%% *}" && continue
    if chat_voice_odd_program "$v"; then app_edit "$asterisk_dir/voicemail.conf" "$k starts a program that is in no package" asterisk_off general $k '^/'
    else report "$APP_TITLE: voicemail.conf: $k starts ${v%% *}, which is in no package - check that it belongs here"; fi
  done
  while IFS= read -r f; do
    x=$(grep -nEi '^[[:space:]]*(exten|same)[[:space:]]*=>?.*[^a-z](try)?system\(|^[^;]*\$\{shell\(' "$f" | cut -d: -f1 | head -10 | tr '\n' ' ')
    [[ -n $x ]] && report "$APP_TITLE: the dialplan runs commands of the system ($f, line $x) - check that they belong here and take nothing from the caller"
    x=$(grep -nEi '^[^;]*[^a-z]disa\([[:space:]]*no-password' "$f" | cut -d: -f1 | head -10 | tr '\n' ' ')
    [[ -n $x ]] && report "$APP_TITLE: callers get a line for calls of their own without a password (DISA in $f, line $x) - put a number code in place of no-password, or remove it"
    x=$(asterisk_abroad "$f" | head -10 | tr '\n' ' ')
    [[ -n $x ]] && report "$APP_TITLE: the dialplan lets callers dial numbers abroad or any number at all ($f, line $x) - take those lines out when the README does not want such calls"
  done < <(asterisk_files extensions.conf)

  # Logging: at least one file with warnings.
  if [[ -f $asterisk_dir/logger.conf ]] && ! asterisk_all logger.conf | awk -F'\t' '$2 == "logfiles" && $4 != "console" && $5 != "" { f = 1 } END { exit !f }'; then
    app_edit "$asterisk_dir/logger.conf" "nothing was logged" asterisk_set logfiles messages '^$' "notice,warning,error,security" add; fi

  app_edit "$asterisk_dir/cdr.conf" "calls are recorded" asterisk_set general enable "$no" yes

  while IFS= read -r f; do app_secret "$f" "$acct" "passwords and the dialplan are in it"; done \
    < <(asterisk_files manager.conf ari.conf http.conf sip.conf iax.conf pjsip.conf pjsip_wizard.conf users.conf voicemail.conf extensions.conf extensions.ael res_odbc.conf res_pgsql.conf res_config_mysql.conf cdr_mysql.conf cdr_pgsql.conf res_ldap.conf xmpp.conf prometheus.conf asterisk.conf)
  for v in "$(asterisk_val http.conf general tlsprivatekey)" "$(asterisk_val http.conf general tlscertfile)"; do [[ $v == /* && -f $v ]] && grep -q 'PRIVATE KEY' "$v" && app_secret "$v" "$acct" "the server's private key"; done
  app_commit wait=60 closes="$closes" done="no strangers' calls, no dangerous functions, own account, logging on, settings private"
}
