#!/usr/bin/env bash
# lib/apps/files-sync.sh - programs that hand out files: ProFTPD, Pure-FTPd (Debian and Ubuntu: one file for each option in
# /etc/pure-ftpd/conf), Syncthing, Nextcloud, SFTPGo and MinIO. Every program has its own switch:
# PROFTPD_FIX PUREFTPD_FIX SYNCTHING_FIX NEXTCLOUD_FIX SFTPGO_FIX MINIO_FIX ("no" only reports).
# Pure-FTPd on FreeBSD has one settings file and is done in freebsd/50-services.sh, with the same options.

app_opt FTP_MODE ""                # "anonymous-only": the README's FTP users log in as anonymous (shared with vsftpd)
app_opt FTP_CHROOT yes             # "no": FTP users must reach folders outside their home
app_opt PROFTPD_ANONYMOUS no       # "yes": the README keeps anonymous FTP (read only)
app_opt PROFTPD_ANON_UPLOAD no     # "yes": anonymous may upload too
app_opt PROFTPD_MAX_CLIENTS ""     # the README's MaxClients: a higher one (or none) comes down to it
app_opt PROFTPD_MAX_CLIENTS_PER_HOST ""   # the README's MaxClientsPerHost
app_opt PROFTPD_TIMEOUT_IDLE ""    # the README's TimeoutIdle in seconds (5 minutes = 300)
app_opt PROFTPD_ALLOW_OVERWRITE "" # "no": the README says files already there may not be replaced (AllowOverwrite off)
app_opt PROFTPD_REQUIRE_SHELL ""   # "yes": the README says only users with a real login shell may use FTP (RequireValidShell on)
app_opt PUREFTPD_ANONYMOUS no
app_opt PUREFTPD_ANON_UPLOAD no
app_opt SYNCTHING_GUI_USER ""      # login for the web page; empty: only a page open to the network gets one, with a new password
app_opt SYNCTHING_GUI_PASSWORD ""
app_opt SFTPGO_ADMIN_PASSWORD ""   # empty: only the well-known default of "admin" is replaced, by a new one
app_opt MINIO_ROOT_PASSWORD ""     # empty: only the well-known default is replaced; "keep": never
app_opt MINIO_PUBLIC_METRICS no    # "yes": the README's monitoring reads the metrics without a token

app_register proftpd "ProFTPD" have="proftpd" unit="proftpd" rc="proftpd" names="proftpd-core proftpd-basic ftp"
app_register pure-ftpd "Pure-FTPd" have="/etc/pure-ftpd/conf" unit="pure-ftpd pure-ftpd-mysql pure-ftpd-postgresql pure-ftpd-ldap" names="pureftpd pure-ftpd-common ftp" switch=PUREFTPD_FIX os=linux
app_register syncthing "Syncthing" have="syncthing" unit="syncthing@* syncthing" rc="syncthing"
app_register nextcloud "Nextcloud" have="/var/www/nextcloud/occ /var/www/*/occ /var/www/*/nextcloud/occ /srv/nextcloud/occ /srv/www/nextcloud/occ /opt/nextcloud/occ /usr/share/nextcloud/occ /usr/local/www/nextcloud/occ" web=yes names="nextcloud-php* owncloud"
app_register sftpgo "SFTPGo" have="sftpgo" unit="sftpgo" rc="sftpgo"
app_register minio "MinIO" have="minio" unit="minio" rc="minio"

# ---------- shared ----------
# No empty branch in a pattern, as in "(|x)": the regular expressions of FreeBSD refuse the whole pattern then.
files_sync_yes() { [[ ${1,,} =~ ^(yes|true|on|1)$ ]]; }
_files_sync_mode() { chmod "$2" "$1"; }        # DIR NEW OLD
_files_sync_mode_back() { chmod "$3" "$1"; }   # DIR NEW OLD
files_sync_no() { [[ ${1,,} =~ ^(no|false|off|0)$ ]]; }

# files_sync_put FILE TEXT "what (why)": the whole text of a small file; made when it is missing, which app_edit does not do.
files_sync_put() {
  local t; _app_stage "$1" || return 1
  t=$(mktemp "$_APP_T/x.XXXXXX") || return 1; printf '%s\n' "$2" >"$t"
  cmp -s "$t" "$REPLY" && { rm -f "$t"; return 0; }
  put_back "$t" "$REPLY" || return 1
  _app_rec "$1: $3" files_sync_put "$@"
}

# Links in the users' homes that lead to a folder somewhere else. Locked into their home, they could not follow them any more.
files_sync_links_out() {
  local u uid h real l t
  while IFS=: read -r u _ uid _ _ h _; do
    [[ $uid =~ ^[0-9]+$ ]] && (( uid >= ${UID_MIN:-1000} && uid < 60000 )) && [[ -d $h && $h != / ]] || continue
    real=$(readlink -f "$h")
    while IFS= read -r l; do
      t=$(readlink -f "$l"); [[ -d $t && $t != "$real" && $t != "$real"/* ]] && echo "$l"
    done < <(find "$real" -maxdepth 2 -not -path '*/.*' -type l 2>/dev/null)
  done </etc/passwd
}

# Transfers in a server's own log that lie outside the home of who made them: a lock into the home would end those.
files_sync_transfers_out() { # log ... -> paths
  local f; for f; do [[ -f $f ]] && cat "$f"; done | awk 'FILENAME == "/etc/passwd" { split($0, a, ":"); if (a[3] + 0 >= 1000 && a[3] + 0 < 60000 && a[6] != "/") H[a[1]] = a[6]; next }
    { u = p = ""
      if (match($0, /"(GET|PUT) .*" [0-9]+ [0-9]+ *$/)) { u = $3; p = substr($0, RSTART + 5, RLENGTH - 5); sub(/" [0-9]+ [0-9]+ *$/, "", p) }   # clf
      else if (NF > 12 && $(NF - 5) ~ /^[agr]$/ && $9 ~ /^\//) { if ($(NF - 5) != "r") next; u = $(NF - 4); p = $9 }                                  # xferlog
      if (p == "" || !(u in H) || p ~ /\/\.\.?(\/|$)/ || index(p "/", H[u] "/") == 1) next
      sub(/\/[^\/]*$/, "", p); if (p ~ /^\/(etc|root|proc|sys|dev|boot|bin|sbin|lib|lib64|run)(\/|$)/) next   # nobody needs those: that is what the lock is for
      if (p != "" && !S[p]++ && ++n <= 3) print p }' /etc/passwd -
}

# A program somebody installed by hand often has a unit without an account: then it runs as root all the time.
files_sync_rootless() {
  local v; [[ $APP_OS == linux && -n $APP_UNIT && $APP_UNIT != *@* ]] || return 0
  v=$(_app_prop_get "$APP_UNIT" "[Service]User"); [[ -z $v || $v == root ]] && [[ $(_app_prop_get "$APP_UNIT" "[Service]DynamicUser") != yes ]] &&
    report "$APP_TITLE: the unit $APP_UNIT.service names no account (User=), so it runs as root - give it one of its own and hand it its folders"
  return 0
}

# A path that is a program from no package (hooks of these servers).
files_sync_foreign() { [[ $1 == /* ]] || return 1; [[ ! -e $1 ]] && return 0; ! is_pkg_file "$1"; }

# files_sync_user ACCOUNT "why" "DIR ..." LOGFILE: app_user, and on FreeBSD what goes with it: the group in rc.conf, and the log file
# the rc.d script made while it ran as root. The program could not open that one as ACCOUNT and would not start.
files_sync_give()     { chown "$2" "$1"; }   # file new-owner old-owner
files_sync_giveback() { chown "$3" "$1"; }
files_sync_user() {
  local v="${APP_UNIT//-/_}" log=$4
  [[ $APP_OS == freebsd && -n $APP_UNIT ]] && id "$1" >/dev/null 2>&1 || { app_user "$1" "$2" own="$3"; return; }
  app_together
  if [[ $(_app_rc_get "${v}_user") == root && -f $log && $(_app_fowner "$log") == root ]]; then app_do "$log: root -> $1 (written while it ran as root)" files_sync_give files_sync_giveback "$log" "$1" root; fi
  app_user "$1" "$2" own="$3"
  app_rc "${v}_group" "$(id -gn "$1")" "it needs no rights of root's group" ok='!~^(wheel|0)$' unset=ok
  app_apart
}

# ---------- ProFTPD ----------
# proftpd.conf has blocks (<VirtualHost>, <Anonymous>, <Directory>, <Limit>), so "the last line wins" is not true there.
# proftpd_line_stream corrects every line of a directive whose value is bad, in the blocks it is asked for.
# main: outside <Anonymous>, <Directory> and <Limit>; anon: inside <Anonymous>; any. Value "-": the line is commented out.
# get and servers skip an <IfModule> whose module is not loaded (PROFTPD_MODS; empty: every module counts as loaded).
proftpd_awk() { # get|servers|set|words|prog FILE DIRECTIVE CONTEXT [VALUE] [BAD-REGEX] [GOOD-REGEX]
  # shellcheck disable=SC2016
  _O=$1 _K=${3,,} _C=$4 _V=${5:-} _B=${6:-} _G=${7:-} _M=${PROFTPD_MODS:-} LC_ALL=C awk '
    function off(   i) { for (i = 1; i <= np; i++) print "# disabled by cp scripts: " P[i] }
    function same(   i) { for (i = 1; i <= np; i++) print P[i] }
    BEGIN { O = ENVIRON["_O"]; K = ENVIRON["_K"]; C = ENVIRON["_C"]; V = ENVIRON["_V"]; B = ENVIRON["_B"]; G = ENVIRON["_G"]; M = ENVIRON["_M"]; get = (O == "get" || O == "servers"); srv = "main" }
    { np = 1; P[1] = $0; t = $0; sub(/\r$/, "", t); sub(/^[ \t]+/, "", t)
      if (t ~ /^#/ || t == "") { if (!get) print; next }
      while (t ~ /\\[ \t]*$/ && (getline more) > 0) { P[++np] = more; sub(/[ \t]*\\[ \t]*$/, "", t); sub(/\r$/, "", more); sub(/^[ \t]+/, "", more); t = t " " more }
      sub(/[ \t]+$/, "", t); low = tolower(t)
      if (get && low ~ /^<ifmodule[ \t]/) { x = low; sub(/^<ifmodule[ \t]+/, "", x); gsub(/["\047> \t]/, "", x); neg = sub(/^!/, "", x); sub(/\.c$/, "", x)
        im++; skip[im] = skip[im - 1] || (M != "" && ((index(M, " " x " ") > 0) == neg)); next }
      if (get && low ~ /^<\/ifmodule>/) { if (im) im--; next }
      if (get && skip[im + 0]) next
      if (O == "servers") {   # "is NAME" for each server, "has NAME" where the directive is set; global: <Global>
        if (low ~ /^<virtualhost[ \t]/) { srv = "vhost" (++nv); print "is " srv } else if (low ~ /^<global>/) srv = "global"; else if (low ~ /^<\/(virtualhost|global)>/) srv = "main" }
      if (low ~ /^<(anonymous|directory|limit|class)[ \t>]/) { d++; if (low ~ /^<anon/) anon = d }
      else if (low ~ /^<\/(anonymous|directory|limit|class)>/) { if (anon == d) anon = 0; d-- }
      k = t; sub(/[ \t].*$/, "", k); v = t; if (!sub(/^[^ \t]+[ \t]+/, "", v)) v = ""
      here = (C == "any") || (C == "main" && !d) || (C == "anon" && anon)
      n = low; if (!sub(/^[^ \t]+[ \t]+/, "", n)) n = ""; gsub(/["\047]/, "", n); gsub(/[ \t]+/, " ", n)
      if (O == "prog") {   # lines that run or load a file named in V
        if (tolower(k) ~ /^(exec(on|before)[a-z]+|loadfile|loadmodule)$/) { m = split(v, w, /[ \t]+/); for (i = 1; i <= m; i++) { x = w[i]; gsub(/["\047]/, "", x); if (x != "" && index(V, " " x " ")) { off(); next } } }
        same(); next }
      if (tolower(k) != K || !here) { if (!get) same(); next }
      if (O == "servers") { print "has " srv; next }
      if (get) { gsub(/["\047]/, "", v); print v; next }
      if (O == "words") {  # take the words that match B out of the list
        m = split(v, w, /[ \t]+/); out = ""; hit = 0
        for (i = 1; i <= m; i++) { x = tolower(w[i]); gsub(/["\047]/, "", x); if (x ~ B) hit = 1; else out = out " " w[i] }
        if (!hit) same(); else if (out == "") off(); else { ind = P[1]; sub(/[^ \t].*$/, "", ind); print ind k out }
        next }
      if (n !~ B || (G != "" && n ~ G)) { same(); next }
      if (V == "-") { off(); next }
      ind = P[1]; sub(/[^ \t].*$/, "", ind); print ind k " " V }' "$2"
}
proftpd_set_stream()   { proftpd_awk set "$@"; }
proftpd_words_stream() { proftpd_awk words "$1" "$2" any "" "$3"; }
proftpd_prog_stream()  { proftpd_awk prog "$1" - any "$2"; }
proftpd_add_stream()   { awk 1 "$1"; printf '%s\n' "$2"; }
proftpd_vals() { local f; for f in "${_APP_LAYERS[@]}"; do proftpd_awk get "$(_app_now "$f")" "$1" "$2"; done; }   # directive context -> its values
# A setting beside the <VirtualHost> blocks does not count inside them, one of a <VirtualHost> only there; <Global> is for all.
proftpd_gap() { # directive -> 0 when a server has no line of it
  local f n=0; for f in "${_APP_LAYERS[@]}"; do n=$((n + 1)); proftpd_awk servers "$(_app_now "$f")" "$1" main | sed "s/vhost/f${n}v/"; done |
    awk 'BEGIN { S["main"] } $1 == "is" { S[$2] } $1 == "has" { H[$2] } END { if ("global" in H) exit 1; for (x in S) if (!(x in H)) exit 0; exit 1 }'
}
proftpd_on() { files_sync_yes "$(proftpd_vals "$1" "${2:-main}" | tail -1)"; }

proftpd_want() { # directive context value "why" bad-regex good-regex|"" [add|global]: add: set it too when no file does
  local f x="$1 $3"
  app_together
  for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "$1: ${3/#-/off} ($4)" proftpd_set_stream "$1" "$2" "$3" "$5" "$6"; done
  if { [[ ${7:-} == add ]] && [[ -z $(proftpd_vals "$1" main) ]]; } || { [[ ${7:-} == global ]] && proftpd_gap "$1"; }; then
    # In <Global> it is for every server that has no line of its own.
    [[ $7 == global && -n $PROFTPD_VHOSTS ]] && x=$'<Global>\n  '"$x"$'\n</Global>'
    app_edit "${_APP_LAYERS[0]}" "$1: (not set${PROFTPD_VHOSTS:+ for every server}) -> $3 ($4)" proftpd_add_stream "$x"
  fi
  app_apart
}
proftpd_le() { local r; r=$(app_upto "$1") || return 1; r=${r#\~}; echo "${r%\$}( |\$)"; }   # N -> the values 1 to N (N at most APP_UPTO_MAX)
proftpd_words() { local f; for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "$1: $3" proftpd_words_stream "$1" "$2"; done; }   # directive regex "why"

proftpd_files() { # file depth -> the files it reads, itself first
  local f x; echo "$1"; (( $2 > 3 )) && return 0
  while IFS= read -r x; do
    [[ $x == /* ]] || continue
    if [[ -d $x ]]; then x=${x%/}/\*; fi
    for f in $x; do [[ -f $f ]] && proftpd_files "$f" $(($2 + 1)); done
  done < <(proftpd_awk get "$1" Include any)
}

# <Anonymous> blocks. off: commented out. read: they stay, without the right to write. Blocks that ask for a real password
# (AnonRequirePassword on) are guest accounts, not anonymous ones: left alone.
proftpd_anon_stream() { # file off|read|list
  # shellcheck disable=SC2016
  _M=$2 LC_ALL=C awk '
    function low(s) { sub(/\r$/, "", s); sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return tolower(s) }
    function flush(   i, j, l, w, m, list, d, allow, deny, whole, ind) {
      guest = 0; for (i = 1; i <= n; i++) if (low(B[i]) ~ /^anonrequirepassword[ \t]+(on|yes|true)/) guest = 1
      if (M == "list") { if (!guest) print B[1]; return }
      if (guest) { for (i = 1; i <= n; i++) print B[i]; return }
      if (M == "off") { for (i = 1; i <= n; i++) print (low(B[i]) == "" || low(B[i]) ~ /^#/) ? B[i] : "# disabled by cp scripts: " B[i]; return }
      whole = 0; d = 0
      for (i = 2; i < n; i++) { l = low(B[i])
        if (l ~ /^<directory[ \t]/) { d++; dn[d] = l; continue }
        if (l ~ /^<\/directory>/) { d--; continue }
        if (l !~ /^<limit[ \t]/) continue
        allow = deny = 0; for (j = i + 1; j < n && low(B[j]) !~ /^<\/limit>/; j++) { if (low(B[j]) ~ /^allow/) allow = 1; if (low(B[j]) ~ /^deny *all/ || low(B[j]) ~ /^deny +from +all/) deny = 1 }
        list = l; sub(/^<limit[ \t]+/, "", list); sub(/>.*$/, "", list)
        if (!allow) { if (deny && (" " list " ") ~ / (write|all) / && (!d || (d == 1 && dn[1] ~ /^<directory[ \t]+"?(\/?\*|\/)"?[ \t]*>/))) whole = 1; continue }
        m = split(list, w, /[ \t,]+/); list = ""
        for (k = 1; k <= m; k++) if (w[k] == "all") list = list " READ DIRS LOGIN"; else if (w[k] !~ /^(write|stor|stou|appe|dele|mkd|xmkd|rmd|xrmd|rnfr|rnto|mff|mfmt|site.*)$/) list = list " " toupper(w[k])
        ind = B[i]; sub(/[^ \t].*$/, "", ind)
        if (list == "") { for (k = i; k <= j; k++) if (low(B[k]) != "" && low(B[k]) !~ /^#/) B[k] = "# disabled by cp scripts: " B[k] }
        else if (tolower(list) != " " substr(l, 8, index(l, ">") - 8)) { gsub(/[ \t]+/, " ", list); B[i] = ind "<Limit" list ">" } }
      for (i = 1; i < n; i++) print B[i]
      if (!whole) { ind = B[1]; sub(/[^ \t].*$/, "", ind); print ind "  <Limit WRITE>\n" ind "    DenyAll\n" ind "  </Limit>" }
      print B[n] }
    BEGIN { M = ENVIRON["_M"] }
    !inb && low($0) ~ /^<anonymous[ \t>]/ { inb = 1; n = 0 }
    inb { B[++n] = $0; if (low($0) ~ /^<\/anonymous>/) { inb = 0; flush() } next }
    M != "list" { print }
    END { if (inb) { if (M == "list") print B[1]; else for (i = 1; i <= n; i++) print B[i] } }' "$1"
}
proftpd_anon() { local f; for f in "${_APP_LAYERS[@]}"; do proftpd_anon_stream "$(_app_now "$f")" list; done; }

proftpd_harden() {
  local conf acct f x k le bad="" modules seen logs
  if [[ $APP_OS == linux ]]; then conf=$(app_get sh /etc/default/proftpd CONFIG_FILE); modules=/usr/lib/proftpd
  else conf=$(_app_rc_get proftpd_config); modules=/usr/local/libexec/proftpd; fi
  conf=$(app_file "${conf:-/nonexistent}" "$APP_ETC/proftpd/proftpd.conf" "$APP_ETC/proftpd.conf") || { report "$APP_TITLE: no settings file found"; return; }
  PROFTPD_MODS=""; mapfile -t seen < <(proftpd_files "$conf" 1 | awk '!s[$0]++'); app_layers "${seen[@]}"
  # The modules built in and the ones loaded, " mod_a mod_b ": what stands in <IfModule> of another one has no effect.
  x=$(proftpd -l 2>/dev/null | grep -oE 'mod_[A-Za-z0-9_]+'); [[ -n $x ]] && PROFTPD_MODS=" $( { echo "$x"; proftpd_vals LoadModule any | sed 's/\.c$//'; } | tr 'A-Z\n' 'a-z ')"
  PROFTPD_VHOSTS=$(cat "${_APP_LAYERS[@]}" | grep -iE '^[[:space:]]*<VirtualHost[[:space:]]' | head -1)

  acct=nobody; [[ $APP_OS == linux ]] && id proftpd >/dev/null 2>&1 && acct=proftpd
  proftpd_want User main "$acct" "sessions need no root rights" '^(root|toor|0)$' "" add
  proftpd_want Group main nogroup "sessions need no root group" '^(root|wheel|0)$' "" add
  proftpd_want User anon ftp "anonymous files as root" '^(root|toor|0)$' ""
  proftpd_want RootLogin any off "root over FTP" '^(on|yes|true|1)$' ""
  proftpd_want AllowForeignAddress any off "the server could be used to scan or copy to other machines (FXP)" '^(on|yes|true|1)$' ""
  proftpd_want DelayEngine any on "answers would tell which accounts exist" '^(off|no|false|0)$' ""
  proftpd_want ServerIdent any off "the greeting tells the version" '%\{version\}|proftpd[ /]*v?[0-9]' ""
  proftpd_want Umask any 022 "new files writable by everyone (one mask: folders take the same)" '(^| )[0-7]*[0145]( |$)' ""
  proftpd_want MaxInstances main 30 "a flood of connections cannot use up the server" '^(none|0+)$' "" add
  proftpd_want MaxLoginAttempts any 3 "guessing passwords over one connection" '^(none|0|[0-9][0-9]+)$' ""
  proftpd_want TimeoutLogin any 300 "connections that never log in stay open" '^0$' ""
  proftpd_want TimeoutIdle any 600 "idle connections stay open for ever" '^0$' ""
  # The README's own limits: a value from 1 to its number stays, any other (none, 0, higher) becomes its number.
  for x in "MaxClients:$PROFTPD_MAX_CLIENTS" "MaxClientsPerHost:$PROFTPD_MAX_CLIENTS_PER_HOST" "TimeoutIdle:$PROFTPD_TIMEOUT_IDLE"; do
    k=${x%%:*}; f=${x#*:}; [[ -n $f ]] || continue
    if ! le=$(proftpd_le "$f"); then
      report "ProFTPD: '$f' for $k is not a whole number from 1 to $(app_upto_max) - not used (set it by hand)"; continue
    fi
    proftpd_want "$k" any "$f" "the README's limit" . "$le" add
  done
  files_sync_no "$PROFTPD_ALLOW_OVERWRITE" && proftpd_want AllowOverwrite any off "the README says a file already there may not be replaced" '^(on|yes|true|1)$' ""
  proftpd_want AllowLogSymlinks any off "a link in place of the log would let it write over any file" '^(on|yes|true|1)$' ""
  proftpd_want DebugLevel any 0 "debug output in the log" '^([1-9]|10)$' ""
  proftpd_want Trace any - "trace output holds what clients send" . "^[a-z]+:0$"
  app_arg_drop /etc/default/proftpd:OPTIONS "-d|--debug" "debug output in the log" value
  app_arg_drop rc:proftpd_flags "-d|--debug" "debug output in the log" value

  # Logging. Without a line of its own the program uses the file it was built with.
  if [[ -d /var/log/proftpd ]]; then
    proftpd_want TransferLog main /var/log/proftpd/xferlog "transfers are not logged" '^(none|/dev/null)$' ""
    proftpd_want SystemLog main /var/log/proftpd/proftpd.log "logins are not logged" '^(none|/dev/null)$' ""
  else
    proftpd_want TransferLog main - "transfers are not logged" '^(none|/dev/null)$' ""
    proftpd_want SystemLog main - "logins are not logged" '^(none|/dev/null)$' ""
  fi
  proftpd_want TransferLog anon - "anonymous transfers are not logged" '^(none|/dev/null)$' ""
  # The log folder: a folder is not copied like a settings file, so its mode is a step of its own, with its undo.
  x=$(_app_real /var/log/proftpd)
  if [[ -d $x ]] && ! is_protected_path "$x" && f=$(_app_fmode "$x") && (( 8#$f & 8#022 )); then
    k=$(printf '%o' $(( 8#$f & ~8#022 )))
    app_do "$x: $f -> $k (others could change or remove the FTP logs, and ProFTPD will not start with it world-writable)" _files_sync_mode _files_sync_mode_back "$x" "$k" "$f"
  fi
  proftpd_want WtmpLog any on "logins are not recorded" '^(off|no|none|false|0)$' ""
  proftpd_want SyslogLevel main notice "failed logins are not logged" '^(emerg|alert|crit|error)$' ""

  # /etc/ftpusers names the accounts that may not use FTP.
  if [[ -n $(proftpd_vals UseFtpUsers any | grep -iE '^(off|no|false|0)$') ]]; then
    bad=$(awk 'NR == FNR { sub(/[ \t#].*/, ""); if ($0 != "") A[$0] = 1; next } { split($0, u, ":"); if ((u[1] in A) && u[3] + 0 >= 1000 && u[3] + 0 < 60000) print u[1] }' FS=: /etc/ftpusers /etc/passwd 2>/dev/null | tr '\n' ' ')
    if [[ -n $bad ]]; then report "$APP_TITLE: UseFtpUsers is off, and /etc/ftpusers names people's accounts (${bad% }) - take those the README wants out of it, then set UseFtpUsers on"
    else proftpd_want UseFtpUsers any on "/etc/ftpusers keeps system accounts out" '^(off|no|false|0)$' ""; fi
  fi

  # Web and virtual accounts often have no login shell on purpose, so this is only told, unless the README asks for it.
  if files_sync_yes "$PROFTPD_REQUIRE_SHELL"; then proftpd_want RequireValidShell any on "the README says only users with a real login shell may use FTP" '^(off|no|false|0)$' ""
  else proftpd_vals RequireValidShell main | grep -qiE '^(off|no|false|0)$' && report "$APP_TITLE: accounts whose login shell is switched off (nologin) may still use FTP (RequireValidShell off) - set it on when the README's FTP users all have a shell"
  fi

  # Anonymous logins.
  if [[ -n $(proftpd_anon) ]]; then
    if [[ ${FTP_MODE,,} == anonymous-only ]] || files_sync_yes "$PROFTPD_ANONYMOUS"; then
      files_sync_yes "$PROFTPD_ANON_UPLOAD" || for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "anonymous users may only read (PROFTPD_ANON_UPLOAD)" proftpd_anon_stream read; done
    else
      end_warn "$APP_TITLE: anonymous FTP is switched off here - when the README keeps it, set PROFTPD_ANONYMOUS=\"yes\" and run this again (after an apply: take the '# disabled by cp scripts:' marks off the <Anonymous> block)"
      for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "no anonymous logins (PROFTPD_ANONYMOUS)" proftpd_anon_stream off; done
    fi
  fi
  # Some programs log in as anonymous without any password, so only without anonymous logins.
  if [[ -z $(proftpd_anon) ]]; then proftpd_want AllowEmptyPasswords any off "accounts without a password could log in" '^(on|yes|true|1)$' "" global; fi

  # Users locked into their home.
  if files_sync_yes "$FTP_CHROOT"; then
    mapfile -t logs < <(proftpd_vals TransferLog any | grep '^/')
    x=$( { files_sync_links_out | head -3; files_sync_transfers_out /var/log/proftpd/xferlog /var/log/xferlog "${logs[@]}"; } | sort -u | paste -sd' ' -)
    k=$(cat "${_APP_LAYERS[@]}" | sed -nE 's/^[[:space:]]*<[Dd]irectory[[:space:]]+"?(\/[^*">[:space:]]+).*/\1/p' | grep -vE '^/home(/|$)|^/usr/home(/|$)' | head -3 | paste -sd' ' -)
    if [[ -n $x$k ]] && { proftpd_gap DefaultRoot || proftpd_vals DefaultRoot main | grep -qx /; }; then
      report "$APP_TITLE: users can walk through the whole system (no DefaultRoot), but folders outside their homes are in use ($x${x:+ }$k) - set 'DefaultRoot ~' by hand when the README's users do not need those"
    else proftpd_want DefaultRoot main "~" "users can walk through the whole system" '^/$' "" global; fi
  fi

  # Encryption.
  proftpd_want TLSProtocol any "TLSv1.2 TLSv1.3" "old TLS versions" '(^| )(sslv[0-9]+|tlsv1|tlsv1\.1)( |$)|\+(sslv|tlsv1( |$|\.1))|^all( |$)' '^all .*-tlsv1( .*-tlsv1\.1|\.1.*-tlsv1( |$))' "$(proftpd_on TLSEngine && echo global)"
  proftpd_want TLSCipherSuite any "HIGH:!aNULL:!MD5:!3DES" "allows ciphers that are broken or encrypt nothing" '(^|[:+ ])(anull|enull|null|adh|aecdh|exp[0-9a-z]*|low|rc4|md5|des|3des|rc2|seed|idea)([:+]|$)' ""
  proftpd_want TLSCipherSuite any "HIGH:!aNULL:!MD5:!3DES" "allows ciphers without a login" '(^|[:+ ])all(:|$)' '!(anull|adh)'
  proftpd_words TLSOptions '^(allowclientrenegotiations|allowweakdh|allowweaksecurity|enablediags)$' "options that weaken TLS out"
  proftpd_words SFTPOptions '^(allowinsecurelogin|allowweakdh)$' "options that weaken SFTP out"
  proftpd_words SFTPCiphers '^(none|arcfour.*|rc4.*|.*-cbc|3des-ctr|blowfish.*|cast128.*)$' "broken ciphers out"
  proftpd_words SFTPDigests '^(none|hmac-md5.*|hmac-ripemd.*|hmac-sha1-96.*|umac-64.*)$' "broken checksums out"
  proftpd_words SFTPKeyExchanges '^(diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|rsa1024-sha1)$' "broken key exchanges out"
  if ! proftpd_on TLSEngine && ! proftpd_on SFTPEngine; then
    report "$APP_TITLE: passwords travel unencrypted (TLSEngine is not on) - set up mod_tls when the README asks for FTPS"
  elif proftpd_on TLSEngine && [[ $(proftpd_vals TLSRequired main | tail -1) =~ ^([Oo][Ff][Ff])?$ ]]; then
    report "$APP_TITLE: encryption is offered but not demanded - set 'TLSRequired on' when every client of the README can do FTPS"
  fi

  # Accounts of its own, and who may control the daemon with ftpdctl.
  proftpd_words AuthFileOptions '^insecureperms$' "the check for readable password files on again"
  x=$(proftpd_vals SQLAuthTypes any)
  if [[ ${x,,} =~ (^|[[:space:]])empty([[:space:]]|$) ]]; then
    if [[ -z $(tr -s ' \t' '\n' <<<"${x,,}" | grep -vxE '(empty)?') ]]; then report "$APP_TITLE: SQLAuthTypes Empty: an account with an empty password in the database takes any password - choose Crypt or OpenSSL"
    else proftpd_words SQLAuthTypes '^empty$' "an empty password in the database lets everyone in"; fi
  fi
  [[ ${x,,} == *plaintext* ]] && report "$APP_TITLE: the database holds passwords in clear text (SQLAuthTypes Plaintext)"
  for k in AdminControlsACLs ControlsACLs ControlsSocketACL BanControlsACLs; do proftpd_want "$k" any - "every local user could control the server" 'allow (user|group) (.*,)?\*' ""; done
  proftpd_want ModuleControlsACLs any - "every local user could load modules" '^([a-z,]*,)?(insmod|rmmod|all)[a-z,]* allow (user|group) (.*,)?\*' ""

  # Programs it runs and modules it loads that come from no package.
  bad=""
  for k in ExecOnConnect ExecOnExit ExecOnRestart ExecOnEvent ExecOnCommand ExecBeforeCommand ExecOnError LoadFile; do
    while IFS= read -r x; do x=$(grep -oE '(^|[[:space:]])/[^[:space:]]+' <<<"$x" | head -1); x=${x//[[:space:]]/}; [[ -n $x ]] && files_sync_foreign "$x" && bad+=" $x"; done < <(PROFTPD_MODS="" proftpd_vals "$k" any)
  done
  while IFS= read -r x; do f=$modules/${x%.c}.so; [[ -f $f ]] && files_sync_foreign "$f" && bad+=" $x"; done < <(proftpd_vals LoadModule any)
  [[ -n $bad ]] && for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "runs or loads files from no package:$bad" proftpd_prog_stream "$bad "; done

  # These hand out the password of a private key; without them the server might not start, so they are only told.
  for k in TLSPassPhraseProvider SFTPPassPhraseProvider; do
    while IFS= read -r x; do x=${x%% *}; [[ $x == /* ]] && files_sync_foreign "$x" && report "$APP_TITLE: $k runs $x as root, which is in no package - read it"; done < <(proftpd_vals "$k" any)
  done

  # Files with secrets. The daemon reads them as root.
  while IFS= read -r x; do x=${x%% *}; [[ -f $x ]] && app_secret "$x" root "password hashes or a private key"; done < <(
    for k in AuthUserFile AuthGroupFile TLSRSACertificateKeyFile TLSDSACertificateKeyFile TLSECCertificateKeyFile TLSPKCS12File SFTPHostKey; do PROFTPD_MODS="" proftpd_vals "$k" any; done)
  for f in "${_APP_LAYERS[@]}"; do
    if grep -qiE '^[[:space:]]*(SQLConnectInfo|SQLNamedConnectInfo|LDAPBindDN|RadiusServer|RadiusAcctServer|UserPassword|GroupPassword)[[:space:]]' "$f"; then app_secret "$f" root "a password is in it"
    else app_nowrite "$f" "others could change the settings"; fi
  done

  app_commit check="proftpd -t -c $conf" done="no root logins, no anonymous writing, connection limits, transfers logged"
}

# ---------- Pure-FTPd, Debian and Ubuntu ----------
# /etc/pure-ftpd/conf/OPTION holds one value; pure-ftpd-wrapper turns the files into command-line options. A yes/no file
# with several lines counts as yes when one of them says so; elsewhere the first line counts.
pure_ftpd_val() { # option -> its value; 1 when it is not set
  local f; f=$(_app_now "/etc/pure-ftpd/conf/$1"); [[ -f $f ]] || return 1
  awk '{ sub(/\r$/, ""); gsub(/^[ \t]+|[ \t]+$/, "") } $0 == "" || /^#/ { next } { if (a == "") a = $0; if (tolower($0) ~ /^(yes|on|1)$/) { a = $0; exit } } END { print a; exit a == "" }' "$f"
}
pure_ftpd_on() { files_sync_yes "$(pure_ftpd_val "$1")"; }
pure_ftpd_want() { # option value "why" accepted-regex [unset=ok]
  local f=/etc/pure-ftpd/conf/$1 old t
  if old=$(pure_ftpd_val "$1"); then [[ ${old,,} =~ $4 ]] && return 0
  else [[ ${5:-} == unset=ok ]] && return 0; old="(not set)"; fi
  t=$(grep -E '^[[:space:]]*#' "$(_app_now "$f")" 2>/dev/null)
  files_sync_put "$f" "${t:+$t$'\n'}$2" "$old -> $2 ($3)"
}

pure_ftpd_harden() {
  local d=/etc/pure-ftpd x f k yes='^(yes|on|1)$' no='^(no|off|0)$' anon=0
  # Only anonymous logins are allowed here: a server made for that. Switching anonymous off would leave nobody.
  if [[ ${FTP_MODE,,} == anonymous-only ]] || files_sync_yes "$PUREFTPD_ANONYMOUS"; then anon=1
  elif pure_ftpd_on AnonymousOnly && ! pure_ftpd_on NoAnonymous; then anon=1; report "$APP_TITLE: it takes anonymous logins only (AnonymousOnly) - left, because nobody could log in without them; when the README does not want that, set AnonymousOnly to no in $d/conf"; fi
  if (( anon )); then
    [[ ${FTP_MODE,,} == anonymous-only || $PUREFTPD_ANONYMOUS != [Nn][Oo] ]] && pure_ftpd_on NoAnonymous && report "$APP_TITLE: the config keeps anonymous FTP, but $d/conf/NoAnonymous forbids it - set it to no when the README wants anonymous logins"
    if ! files_sync_yes "$PUREFTPD_ANON_UPLOAD"; then
      pure_ftpd_want AnonymousCantUpload yes "anonymous users may only read (PUREFTPD_ANON_UPLOAD)" "$yes"
      pure_ftpd_want AnonymousCanCreateDirs no "anonymous users may only read (PUREFTPD_ANON_UPLOAD)" "$no" unset=ok
    fi
  else
    pure_ftpd_on NoAnonymous || end_warn "$APP_TITLE: anonymous FTP is switched off here - when the README keeps it, set PUREFTPD_ANONYMOUS=\"yes\" and put no into $d/conf/NoAnonymous"
    pure_ftpd_want NoAnonymous yes "no anonymous logins (PUREFTPD_ANONYMOUS)" "$yes"
    pure_ftpd_want AnonymousCanCreateDirs no "no rights for anonymous users" "$no" unset=ok
    pure_ftpd_want AnonymousCantUpload yes "no rights for anonymous users" "$yes" unset=ok
  fi
  pure_ftpd_want AllowAnonymousFXP no "the server could be used to scan or copy to other machines (FXP)" "$no" unset=ok
  pure_ftpd_want AllowUserFXP no "the server could be used to scan or copy to other machines (FXP)" "$no" unset=ok
  pure_ftpd_want AllowDotFiles no "anonymous users could read hidden files" "$no" unset=ok
  pure_ftpd_want AntiWarez yes "files strangers uploaded could be fetched by others" "$yes" unset=ok
  # .htaccess and the like are part of a web site, so not where Apache is needed.
  _app_required apache2 || pure_ftpd_want ProhibitDotFilesWrite yes "users cannot put hidden files such as .rhosts or .bashrc in place" "$yes"

  if files_sync_yes "$FTP_CHROOT" && ! pure_ftpd_on ChrootEveryone; then
    x=$( { files_sync_links_out | head -3; k=$(pure_ftpd_val AltLog); files_sync_transfers_out /var/log/pure-ftpd/transfer.log "${k#*:}"; } | sort -u | paste -sd' ' -)
    if [[ -n $x ]]; then report "$APP_TITLE: users can walk through the whole system, but folders outside their homes are in use ($x) - put yes into $d/conf/ChrootEveryone when the README's users do not need those folders"
    else pure_ftpd_want ChrootEveryone yes "users can walk through the whole system (FTP_CHROOT)" "$yes"; fi
  fi

  x=$(pure_ftpd_val TrustedGID) && [[ $x != 0 ]] && report "$APP_TITLE: members of the group with the number $x are not locked into their home (TrustedGID) - keep it only when the README wants that"

  # Virtual users (pure-pw) are often mapped to a system account; a higher MinUID would lock those out.
  x=$(pure_ftpd_val MinUID) || x=0
  if [[ $x =~ ^[0-9]+$ ]] && (( x < 1000 )); then
    f=$(awk -F: '$3 ~ /^[0-9]+$/ && $3 > 0 && $3 < 1000 { print $1 }' "$d/pureftpd.passwd" 2>/dev/null | head -3 | paste -sd' ' -)
    # Accounts of the system with a password and a login shell are somebody's: a program does not need those.
    k=$(awk -F: -v min="$x" 'FILENAME == "/etc/shells" { S[$0]; next } FILENAME == "/etc/shadow" { if ($2 ~ /^[^!*]/) P[$1]; next }
      ($1 in P) && ($7 in S) && $3 + 0 > 0 && $3 + 0 >= min + 0 && $3 + 0 < 1000 { print $1 }' /etc/shells /etc/shadow /etc/passwd 2>/dev/null | head -3 | paste -sd' ' -)
    if [[ -n $f ]] || compgen -G "$d/auth/*mysql*" >/dev/null || compgen -G "$d/auth/*pgsql*" >/dev/null || compgen -G "$d/auth/*ldap*" >/dev/null ||
      { [[ ! -f $d/pureftpd.passwd ]] && compgen -G "$d/auth/*[pP]ure*" >/dev/null; }; then
      report "$APP_TITLE: MinUID is $x, so system accounts may log in; not raised because virtual users ${f:+($f) }may belong to a system account"
    elif [[ -n $k ]]; then
      (( x )) || pure_ftpd_want MinUID 1 "root could log in" '^[1-9]'
      report "$APP_TITLE: accounts below number 1000 with a password may log in ($k) - put 1000 into $d/conf/MinUID when the README does not want them"
    else pure_ftpd_want MinUID 1000 "system accounts could log in" '^[1-9][0-9][0-9][0-9]+$'; fi
  fi
  pure_ftpd_want Umask "133 022" "new files writable by everyone" '^[0-7]*[2367][[:space:]]+[0-7]*[2367]$' unset=ok
  pure_ftpd_want LimitRecursion "10000 8" "a listing without end could use up the server" '^[1-9][0-9]*[[:space:]]+[1-9][0-9]*$' unset=ok
  # With 0 the server does not even start; thousands are no limit.
  pure_ftpd_want MaxClientsNumber 50 "no usable limit on connections" '^[1-9][0-9]?[0-9]?[0-9]?$' unset=ok
  pure_ftpd_want MaxClientsPerIP 10 "one address could take every connection" '^[1-9][0-9]?[0-9]?$' unset=ok
  pure_ftpd_want MaxIdleTime 15 "idle connections stay open for ever" '^[1-9]' unset=ok
  pure_ftpd_want SyslogFacility ftp "logins are not logged" '^[^n]|^n[^o]|^no[^n]' unset=ok
  [[ -d /var/log/pure-ftpd ]] && pure_ftpd_want AltLog clf:/var/log/pure-ftpd/transfer.log "transfers are not logged" '^[a-z0-9]+:/([^d]|d[^e]|de[^v])'

  # Encryption. "1" takes both kinds of clients, so nobody is cut off; it needs the certificate to be there.
  x=$(pure_ftpd_val TLSCipherSuite); x=${x,,}
  if tr ':' '\n' <<<"$x" | grep -qE '^\+?(anull|enull|null|adh|aecdh|exp.*|low|rc4.*|md5|des|3des|rc2|seed|idea)$' || { [[ :$x: == *:all:* && ! $x =~ \!(anull|adh) ]]; }; then
    pure_ftpd_want TLSCipherSuite HIGH "allows ciphers that are broken or encrypt nothing" '^high$'; fi
  x=$(pure_ftpd_val TLS) || x=0
  if [[ $x == 0 ]]; then
    if [[ -s /etc/ssl/private/pure-ftpd.pem ]]; then pure_ftpd_want TLS 1 "encryption is off although the certificate is there" '^[123]$'
    else report "$APP_TITLE: passwords travel unencrypted - with a certificate in /etc/ssl/private/pure-ftpd.pem, put 1 (or 2 to demand it) into $d/conf/TLS when the README asks for FTPS"; fi
  elif [[ $x == 1 ]]; then report "$APP_TITLE: encryption is offered but not demanded - put 2 into $d/conf/TLS when every client of the README can do FTPS"; fi
  pure_ftpd_on UnixAuthentication && report "$APP_TITLE: UnixAuthentication reads /etc/shadow past PAM, so account locks and password rules do not count - set it to no when PAMAuthentication is enough"

  # Other ways in: a login program of its own, and the accounts of a database.
  x=$(pure_ftpd_val ExtAuth) && report "$APP_TITLE: logins are decided by a program behind $x (ExtAuth, pure-authd) - keep it only when the README knows it"
  for f in "$d"/db/*.conf; do
    [[ -f $f ]] || continue
    x=$(sed -nE 's/^[[:space:]]*(MYSQLCrypt|PGSQLCrypt)[[:space:]]+([A-Za-z0-9]+).*/\2/p' "$f" | tail -1)
    [[ ${x,,} =~ ^(cleartext|any)$ ]] && report "$APP_TITLE: $f takes passwords stored in clear text (Crypt $x) - choose crypt when the database holds hashes"
    x=$(sed -nE 's/^[[:space:]]*(MYSQLDefaultUID|PGSQLDefaultUID|LDAPDefaultUID)[[:space:]]+([0-9]+).*/\2/p' "$f" | tail -1)
    [[ $x == 0 ]] && report "$APP_TITLE: $f gives its users the rights of root (DefaultUID 0)"
  done

  # A program that is started for every upload.
  x=$(app_get sh /etc/default/pure-ftpd-common UPLOADSCRIPT); x=${x%% *}
  if [[ -n $x ]] && files_sync_foreign "$x"; then
    app_together
    app_set sh /etc/default/pure-ftpd-common UPLOADSCRIPT "" "runs $x, which is in no package, for every upload"
    pure_ftpd_want CallUploadScript no "no script for uploads" "$no" unset=ok
    app_apart
  fi

  for f in "$d"/db/*.conf "$d"/pureftpd.passwd "$d"/pureftpd.pdb /etc/ssl/private/pure-ftpd.pem; do [[ -f $f ]] && app_secret "$f" root "passwords or a private key are in it"; done
  for f in "$d"/conf/*; do [[ -f $f ]] && app_nowrite "$f" "others could change the settings"; done
  app_commit check="/usr/sbin/pure-ftpd-wrapper --show-options" done="no anonymous logins, users locked into their home, transfers logged"
}

# ---------- Syncthing ----------
# config.xml belongs to the user whose files are synchronised; there is one for each user.
syncthing_configs() { # -> "account<TAB>config.xml"
  local u h f x
  if [[ $APP_OS == freebsd ]]; then
    x=$(_app_rc_get syncthing_home) || x=/usr/local/etc/syncthing; u=$(_app_rc_get syncthing_user) || u=syncthing
    [[ $u == root ]] && id syncthing >/dev/null 2>&1 && u=syncthing   # the account it goes back to, see files_sync_user below
    [[ -f $x/config.xml ]] && printf '%s\t%s\n' "$u" "$x/config.xml"
  fi
  while IFS=: read -r u _ _ _ _ h _; do
    [[ -n $h && $h != / ]] || continue
    # Not the owner when that is root: an administrator may have edited the file.
    for f in "$h/.config/syncthing/config.xml" "$h/.local/state/syncthing/config.xml" "$h/syncthing/config.xml" "$h/config.xml"; do
      [[ $f == "$h/config.xml" && $h != *syncthing* ]] && continue
      [[ -f $f ]] || continue
      x=$(_app_fowner "$f"); [[ $x == root ]] && x=$u; printf '%s\t%s\n' "$x" "$f"
    done
  done </etc/passwd
}
# External versioning hands every replaced file to a program. When that is in no package, the old files go to the
# folder's own trash can instead: nothing is lost and no foreign program runs.
syncthing_versioning_stream() { # file "PROGRAM ..."
  # shellcheck disable=SC2016
  _P=" $2 " LC_ALL=C awk '
    { b = b $0 "\n" }
    END { while (match(b, /<versioning[^>]*type="external"[^>]*>/)) {
        head = substr(b, 1, RSTART - 1); tag = substr(b, RSTART, RLENGTH); b = substr(b, RSTART + RLENGTH)
        e = index(b, "</versioning>"); if (!e) e = length(b) + 1; body = substr(b, 1, e - 1); b = substr(b, e); hit = 0
        c = body; if (match(c, /key="command"[^>]*val="[^"]*"/)) { c = substr(c, RSTART, RLENGTH); sub(/^.*val="/, "", c); sub(/"$/, "", c); gsub(/&(quot|#34);/, "", c); split(c, w, " "); hit = index(ENVIRON["_P"], " " w[1] " ") }
        if (hit) { sub(/type="external"/, "type=\"trashcan\"", tag); gsub(/[ \t]*<param key="command"[^>]*(\/>|>[ \t]*<\/param>)[ \t]*\n?/, "", body) }
        printf "%s%s%s", head, tag, body }
      printf "%s", b }' "$1"
}
syncthing_commands() { # file -> the programs of external versioning
  LC_ALL=C awk '{ b = b $0 " " }
    END { while (match(b, /<versioning[^>]*type="external"[^>]*>/)) {
        b = substr(b, RSTART + RLENGTH); e = index(b, "</versioning>"); c = e ? substr(b, 1, e - 1) : b
        if (match(c, /key="command"[^>]*val="[^"]*"/)) { c = substr(c, RSTART, RLENGTH); sub(/^.*val="/, "", c); sub(/"$/, "", c); gsub(/&(quot|#34);/, "", c); if (split(c, w, " ")) print w[1] } } }' "$1" | sort -u
}
syncthing_hash() { # password -> its bcrypt hash, made by syncthing itself in a folder that is thrown away; the 1.18 of Ubuntu 22.04
  # cannot do that, but there perl (part of every Debian and Ubuntu) makes the same kind of hash with the system's own library
  local d=$_APP_T/st-hash h; rm -rf "$d"; mkdir -p "$d"
  printf '%s\n' "$1" | HOME=$d timeout 60 syncthing generate --home="$d/c" --gui-user=x --gui-password=- >/dev/null 2>&1
  h=$(app_get xml "$d/c/config.xml" configuration/gui/password 2>/dev/null); rm -rf "$d"
  [[ $h == \$2* ]] || h=$(printf '%s' "$1" | perl -e 'local $/; $p = <STDIN>; open(R, "<", "/dev/urandom") or exit 1; read(R, $b, 22) == 22 or exit 1;
    @c = (".", "/", "A".."Z", "a".."z", 0..9); @e = (".", "O", "e", "u"); $s = join "", map { $c[ord($_) % 64] } split //, substr($b, 0, 21); $s .= $e[ord(substr($b, 21)) % 4];
    print crypt($p, "\$2a\$10\$$s")' 2>/dev/null)
  [[ ${#h} == 60 && $h == \$2* ]] && printf '%s\n' "$h"
}
syncthing_login() { # account file "why"
  local u=${SYNCTHING_GUI_USER:-$1} p=$SYNCTHING_GUI_PASSWORD h
  [[ -n $p ]] || p=$(app_password "Syncthing web page of $1, user $u")
  if is_apply; then h=$(syncthing_hash "$p"); else h="(a new hash)"; fi
  [[ -n $h ]] || { report "$APP_TITLE: $2: $3 - this version cannot make a password from here; set one in the web page (Actions, Settings, GUI)"; return; }
  app_together
  app_set xml "$2" configuration/gui/user "$u" "$3"
  app_set xml "$2" configuration/gui/password "$h" "$3" secret
  app_apart
  # The file holds only the hash, so the password itself is noted down once the hash is accepted.
  [[ -n $SYNCTHING_GUI_PASSWORD ]] || FILES_SYNC_PW+=("$2"$'\t'"$h"$'\t'"$p")
}

syncthing_restart_own() { # account: the instance of "systemctl --user", which the system's service manager does not show
  local id; id=$(id -u "$1") || return 1
  runuser -u "$1" -- env XDG_RUNTIME_DIR="/run/user/$id" systemctl --user restart syncthing.service </dev/null || return 1
  sleep "$APP_SETTLE"; runuser -u "$1" -- env XDG_RUNTIME_DIR="/run/user/$id" systemctl --user is-active --quiet syncthing.service </dev/null
}
syncthing_has_own() { [[ $APP_OS == linux ]] && command -v runuser >/dev/null && [[ -d /run/user/$(id -u "$1" 2>/dev/null) ]] && runuser -u "$1" -- env XDG_RUNTIME_DIR="/run/user/$(id -u "$1")" systemctl --user is-active --quiet syncthing.service </dev/null 2>/dev/null; }

syncthing_env() { # NAME -> its value from the units, or from syncthing_env in rc.conf; these win over config.xml
  local u; if [[ $APP_OS == freebsd ]]; then _app_rc_get syncthing_env | tr ' ' '\n' | sed -n "s/^$1=//p" | tail -1; return; fi
  for u in "${APP_UNITS[@]}"; do { _app_unit_main "$u"; _app_unit_drops "$u"; } | while IFS= read -r u; do [[ -f $u ]] && grep -E '^[[:space:]]*Environment=' "$u"; done; done | grep -oE "\\b$1=[^\"' ]+" | tail -1 | cut -d= -f2-
}
# A web server in front that speaks plain HTTP to the page: with encryption on, its visitors would only get a redirect.
syncthing_proxied() { # port
  grep -rhsE "http://[^[:space:];\"]*:$1([^0-9]|\$)" /etc/nginx /etc/apache2 /etc/lighttpd /etc/caddy /usr/local/etc/nginx /usr/local/etc/apache24 /usr/local/etc/lighttpd /usr/local/etc/caddy 2>/dev/null | grep -qvE '^[[:space:]]*#' && return 0
  grep -hsE "^[[:space:]]*server[[:space:]].*:$1([^0-9]|\$)" /etc/haproxy/haproxy.cfg /usr/local/etc/haproxy.conf | grep -qvE '[[:space:]]ssl([[:space:]]|$)'
}

syncthing_harden() {
  local a f x p host open bad n0 list l t line where=unit own=()
  [[ $APP_OS == freebsd ]] && where=rc:syncthing_args
  FILES_SYNC_PW=(); SYNCTHING_FILES=()
  list=$(syncthing_configs | awk -F'\t' '!s[$2]++')
  [[ -n $list ]] || { report "$APP_TITLE: no config.xml found - it is written at the first start"; return; }
  app_arg_drop $where "--debug-profiler-listen|-profiler-listen" "the profiler answers the network without a login" value
  x=$(syncthing_env STPROFILER); [[ -n $x ]] && report "$APP_TITLE: STPROFILER=$x in the service's environment opens the profiler without a login - take it out"
  while IFS=$'\t' read -r a f <&3; do
    app_get xml "$f" configuration/gui/address >/dev/null || { report "$APP_TITLE: $f has no readable part for the web page (damaged or cut off) - not reviewed; repair it, or move it away and let the program write a new one"; continue; }
    SYNCTHING_FILES+=("$f"); n0=${#_APP_OP[@]}
    x=$(app_get xml "$f" configuration/gui/address)
    p=$(app_arg_get $where "--gui-address|-gui-address" 2>/dev/null) || p=$(syncthing_env STGUIADDRESS)
    host=${p:-$x}; host=${host#http://}; host=${host#https://}
    open=0; [[ $host =~ ^(127\.|localhost[:/]|localhost$|\[::1\]|/|unix:) || -z $host ]] || open=1
    [[ $(app_get xml "$f" configuration/gui@enabled) == false ]] && open=0

    app_set xml "$f" configuration/gui/insecureAdminAccess false "the web page would administer without a login" unset=ok
    app_set xml "$f" configuration/gui/insecureAllowFrameLoading false "other web sites could frame the web page" unset=ok
    app_set xml "$f" configuration/gui@debugging false "debug and profiling pages" unset=ok
    app_set xml "$f" configuration/gui/metricsWithoutAuth false "metrics without a login" unset=ok
    if [[ $(app_get xml "$f" configuration/gui/insecureSkipHostcheck) == true ]]; then
      if (( ! open )) && _app_required apache2 nginx lighttpd haproxy caddy; then report "$APP_TITLE: $f: insecureSkipHostcheck is on; a web server in front of the page may need it, otherwise switch it off"
      else app_set xml "$f" configuration/gui/insecureSkipHostcheck false "a web site could reach the page through the browser" unset=ok; fi
    fi
    if (( open )); then
      if [[ $(app_get xml "$f" configuration/gui@tls) != true ]] && syncthing_proxied "${host##*:}"; then report "$APP_TITLE: $f: the web page is open to the network ($host), and a web server here passes it on - set its address to 127.0.0.1:${host##*:} when people only use the web server"
      else app_set xml "$f" configuration/gui@tls true "the web page is open to the network ($host) without encryption"; fi
    fi
    if [[ $(app_get xml "$f" configuration/gui/authMode) != ldap ]]; then
      if [[ -n $SYNCTHING_GUI_PASSWORD ]]; then
        # A hash cannot be compared with the config's password here, so it is only written where the login is not that one.
        [[ -n $(app_get xml "$f" configuration/gui/password) && $(app_get xml "$f" configuration/gui/user) == "${SYNCTHING_GUI_USER:-$a}" ]] || syncthing_login "$a" "$f" "SYNCTHING_GUI_PASSWORD"
      elif [[ -z $(app_get xml "$f" configuration/gui/user) || -z $(app_get xml "$f" configuration/gui/password) ]]; then
        if (( open )); then
          end_warn "$APP_TITLE: the web page of $a is open to the network ($host) without a login; it gets the user ${SYNCTHING_GUI_USER:-$a} and a new password (generated-passwords.txt, or set SYNCTHING_GUI_PASSWORD)"
          syncthing_login "$a" "$f" "anyone on the network could administer it"
        else report "$APP_TITLE: $f: the web page has no login; every account of this machine can administer it - set SYNCTHING_GUI_PASSWORD when the README allows a login"; fi
      fi
    elif [[ $(app_get xml "$f" configuration/ldap/insecureSkipVerify) == true ]]; then report "$APP_TITLE: $f: the LDAP server's certificate is not checked (insecureSkipVerify)"; fi
    x=$(app_get xml "$f" configuration/gui/apikey); (( ${#x} > 0 && ${#x} < 16 )) && report "$APP_TITLE: $f: the API key is short; it gives full control - make a new one in the web page and give it to the programs that use it"

    app_set xml "$f" configuration/options/insecureAllowOldTLSVersions false "old TLS versions between devices" unset=ok
    app_set xml "$f" configuration/device/autoAcceptFolders false "another device could create folders here unasked" unset=ok
    app_set xml "$f" configuration/defaults/device/autoAcceptFolders false "another device could create folders here unasked" unset=ok
    [[ $(tr '\n' ' ' <"$f" | grep -cE '<device [^>]*introducer="true"') != 0 ]] && report "$APP_TITLE: $f: a device marked as introducer may add other devices - right only when the README trusts it"
    while IFS= read -r x; do
      x=${x/#\~/$(awk -F: -v u="$a" '$1 == u { print $6 }' /etc/passwd)}
      [[ ${x%/} =~ ^(/(etc|root|home|var|usr|boot|bin|lib|usr/home|usr/local/etc))?$|/\.ssh$ ]] && report "$APP_TITLE: $f: the folder '$x' is shared with other devices - that gives away system files"
    done < <(sed -nE 's/.*<folder [^>]*[[:space:]]path="([^"]+)".*/\1/p' "$f")
    bad=""; while IFS= read -r x; do [[ -n $x ]] && files_sync_foreign "$x" && bad+=" $x"; done < <(syncthing_commands "$f")
    [[ -n $bad ]] && app_edit "$f" "replaced files go to the folder's trash can, not to a program from no package (${bad# })" syncthing_versioning_stream "${bad# }"

    for t in "$f" "${f%/*}/key.pem" "${f%/*}/https-key.pem"; do [[ -f $t ]] && app_secret "$t" "$a" "keys and the login are in it"; done
    if [[ $a == root ]]; then report "$APP_TITLE: it runs as root ($f) - set it up again for the README's own account"; fi
    if (( ${#_APP_OP[@]} > n0 )) && syncthing_has_own "$a"; then own+=("$a"); app_do "restart the Syncthing that $a runs" syncthing_restart_own - "$a"; fi
  done 3<<<"$list"

  if [[ $APP_OS == freebsd ]]; then
    # What it wrote as root must go to its own account first, the synchronised folders included.
    x=$(_app_rc_get syncthing_home) || x=/usr/local/etc/syncthing; l=$x
    [[ -f $x/config.xml ]] && l+=" $(sed -nE 's/.*<folder [^>]*[[:space:]]path="(\/[^" ]+)".*/\1/p' "$x/config.xml" | grep -vE '^/(etc|root|home|var|usr|boot|bin|lib|usr/home|usr/local|usr/local/etc|usr/local/www|var/db)?/?$' | tr '\n' ' ')"
    x=$(_app_rc_get syncthing_log_file) || x=/var/log/syncthing.log
    files_sync_user syncthing "synchronising files needs no root rights" "$l" "$x"
  fi
  (( ${#SYNCTHING_FILES[@]} + ${#_APP_OP[@]} )) || return 0
  app_commit check=syncthing_check done="web page with a login or local only, no debug pages, no folders accepted unasked, keys private"
  for a in "${own[@]}"; do syncthing_has_own "$a" || syncthing_restart_own "$a" || err "$APP_TITLE: the Syncthing of $a does not run - start it with: systemctl --user start syncthing (as $a)"; done
  if is_apply; then
    for line in "${FILES_SYNC_PW[@]}"; do IFS=$'\t' read -r f x p <<<"$line"; [[ $(app_get xml "$f" configuration/gui/password) == "$x" ]] && files_sync_save "$p" "Syncthing web page ($f)"; done
  fi
  # An instance started another way still has the old settings, and writes them back when somebody uses its web page.
  if is_apply; then
    while read -r x; do
      ! _app_running "syncthing@$x" && ! _app_running syncthing && ! syncthing_has_own "$x" && report "$APP_TITLE: $x runs it outside the service manager - stop and start that one, or it keeps the old settings"
    done < <(ps -axo user=,comm= 2>/dev/null | awk '$2 == "syncthing" { print $1 }' | sort -u)
  fi
  return 0
}
syncthing_check() { # there is no config test: at least well-formed, with its main parts
  local f; for f in "${SYNCTHING_FILES[@]}"; do _app_x xml get "$f" configuration/gui/address >/dev/null || return 1; done; return 0; }
files_sync_save() { # password label
  local d=$CP_STATE_DIR/cp-state
  ( umask 077; mkdir -p "$d"; printf '%s  %s:%s\n' "$(date '+%F %T')" "$2" "$1" >>"$d/generated-passwords.txt" ); info "new password for $2: see $d/generated-passwords.txt"
}

# ---------- Nextcloud ----------
nextcloud_roots() {
  local d; for d in /var/www/nextcloud /var/www/* /var/www/*/nextcloud /srv/nextcloud /srv/www/nextcloud /opt/nextcloud /usr/share/nextcloud /usr/local/www/nextcloud; do
    [[ -f $d/occ && -f $d/version.php ]] && readlink -f "$d"; done | sort -u
}
nextcloud_own() { chown "$2" "$1" && chmod "$3" "$1"; }          # file owner mode
nextcloud_unown() { [[ -n ${4:-} ]] && chown "$4" "$1" && chmod "$5" "$1"; }
nextcloud_chmod() { chmod "$2" "$1"; }                            # folder mode old-mode
nextcloud_unchmod() { chmod "$3" "$1"; }

nextcloud_occ() { # root arguments... : occ as the account that owns the settings; never as root, or its files would belong to root
  local o; o=$(_app_fowner "$1/config/config.php"); [[ -n $o && $o != root ]] && command -v php >/dev/null || return 1
  if [[ $APP_OS == linux ]]; then timeout 60 runuser -u "$o" -- php -d apc.enable_cli=1 "$1/occ" --no-ansi --no-interaction "${@:2}" </dev/null 2>/dev/null
  else timeout 60 su -m "$o" -c "php -d apc.enable_cli=1 $1/occ --no-ansi --no-interaction ${*:2}" </dev/null 2>/dev/null; fi
}
nextcloud_alive() { nextcloud_occ "$1" status >/dev/null; }
nextcloud_array() { cat "${_APP_LAYERS[@]}" | grep -vE '^[[:space:]]*(//|#|\*)' | tr '\n' ' ' | sed -nE "s/.*'$1'[[:space:]]*=>[[:space:]]*(array[[:space:]]*\(|\[)([^])]*).*/=\2/p"; }   # key -> "=" and the words of a list; nothing when it is not set

nextcloud_harden() {
  local root conf f x k data web m o dir n=0
  while IFS= read -r root <&3; do
    dir=$root/config; [[ -d $dir ]] || dir=/etc/nextcloud
    conf=$dir/config.php; n=$((n + 1))
    if [[ ! -s $conf ]] || [[ $(app_get php "$conf" '=>installed') != true ]]; then
      report "$APP_TITLE: $root is not installed yet - whoever opens it first becomes its administrator; finish the installation or take it off the web"; [[ -s $conf ]] || continue
    fi
    app_layers "$conf" "$dir"/*.config.php
    data=$(app_get php @ '=>datadirectory'); data=${data:-$root/data}; data=${data//\\\//\/}
    # The account PHP runs as: whoever owns what it writes. Only when all of that is root's, the system's usual one.
    web=root; for x in "$dir" "$conf" "$data" "$data"/*/; do [[ $web == root && -e $x ]] && web=$(_app_fowner "$x"); done
    [[ $web == root ]] && { web=www-data; [[ $APP_OS == freebsd ]] && web=www; }

    app_set php @ '=>debug' false "debug output for every visitor" unset=ok
    app_set php @ '=>auth.bruteforce.protection.enabled' true "guessing passwords is not slowed down" unset=ok
    app_set php @ '=>auth.bruteforce.protection.testing' false "guessing passwords is not slowed down" unset=ok
    app_set php @ '=>ratelimit.protection.enabled' true "no limit on requests" unset=ok
    app_set php @ '=>csrf.disabled' false "other web sites could act for a logged-in user" unset=ok
    app_set php @ '=>integrity.check.disabled' false "changed program files are not noticed" unset=ok
    app_set php @ '=>check_for_working_htaccess' true "the check whether the data folder is reachable is off" unset=ok
    app_set php @ '=>loglevel' 2 "failed logins are not logged, or everything is" 'ok=~^[12]$' unset=ok
    app_set php @ '=>mail_smtpdebug' false "mail passwords in the log" unset=ok
    app_set php @ '=>filelocking.debug' false "debug output" unset=ok
    app_set php @ '=>localstorage.umask' 0022 "new files writable by everyone" 'ok=!~[0145]$' unset=ok
    app_set php @ '=>configfilemode' 0640 "the settings with their passwords would become readable by everyone" 'ok=~0$' unset=ok
    app_set php @ '=>logfilemode' 0640 "the log would become readable by everyone" 'ok=~0$' unset=ok
    for k in logfile logfile_audit; do app_drop php @ "=>$k" "nothing is logged" 'if=^/dev/null$'; done
    app_set php @ '=>log_query' false "every query, passwords included, goes to the log" unset=ok
    for k in profiler profiling.request profiling.sample; do app_set php @ "=>$k" false "profiling writes what users do to files" unset=ok; done
    app_set php @ '=>hashingCost' 10 "password hashes too cheap to guess" 'ok=>=10' unset=ok
    for k in query_log_file redis_log_file ldap_log_file; do app_drop php @ "=>$k" "writes every query, passwords included, to a file" 'if=.'; done
    app_set php @ '=>auth.bruteforce.max-attempts' 10 "guessing passwords" 'ok=<=20' unset=ok
    # Programs that are run on what users upload.
    for k in preview_libreoffice_path preview_office_path preview_ffmpeg_path preview_ffprobe_path; do
      x=$(app_get php @ "=>$k") && files_sync_foreign "$x" && app_drop php @ "=>$k" "runs $x, which is in no package, on uploaded files"; done

    if [[ $(app_get php @ '=>localstorage.allowsymlinks') == true ]]; then
      if [[ -d $data && -n $(find "$data" -maxdepth 4 -type l -print -quit 2>/dev/null) ]]; then report "$APP_TITLE: links in the data folder are followed (localstorage.allowsymlinks) and there are some - switch it off when the README does not need them"
      else app_set php @ '=>localstorage.allowsymlinks' false "a link in the data folder could show any file of the server"; fi
    fi
    if [[ -d $data ]]; then
      m=$(_app_fmode "$data")
      # Nextcloud itself refuses to work with a data folder others can read, unless that check is switched off.
      app_together
      if (( 8#${m:-750} & 7 )); then
        k=$(printf '%o' $(( 8#$m & 8#770 ))); o=$(_app_fowner "$data"); x=$(_app_fgroup "$data")
        # PHP must still get in when "everyone" no longer does.
        if [[ $o == "$web" ]] || { (( (8#$m & 8#070) == 8#070 )) && [[ " $(id -Gn "$web" 2>/dev/null) " == *" $x "* ]]; }; then app_do "$data: $m -> $k (everyone's files)" nextcloud_chmod nextcloud_unchmod "$data" "$k" "$m"
        elif [[ $o == root ]] && id "$web" >/dev/null 2>&1; then app_do "$data: $o $m -> $web 750 (everyone's files)" nextcloud_own nextcloud_unown "$data" "$web:$(id -gn "$web")" 750 "$o:$x" "$m"
        else report "$APP_TITLE: the data folder $data ($o:$x, $m) is open to every account - give it to the account PHP runs as, with mode 750"; fi
      fi
      app_set php @ '=>check_data_directory_permissions' true "a data folder open to others is not noticed" unset=ok
      app_apart
      if [[ $data == "$root"/* || $data == /var/www/html/* ]]; then
        # Apache keeps visitors out with the .htaccess files, other web servers only with a rule of their own.
        if _app_required apache2; then for x in "$data" "$dir"; do [[ -d $x && ! -e $x/.htaccess ]] && files_sync_put "$x/.htaccess" $'# Section for Apache 2.4 to 2.6\n<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Order Allow,Deny\n  Deny from all\n</IfModule>\nIndexIgnore *' "made again (the web server would hand out everyone's files)"; done; fi
        report "$APP_TITLE: the data folder $data is inside the web folder - make sure http://SERVER${data#"${root%/*}"}/ answers 403 or 404"
      fi
    fi

    x=$(nextcloud_array trusted_domains)
    [[ $x =~ \'(\*|\*\.\*)\' ]] && report "$APP_TITLE: trusted_domains has '*', so any host name is accepted (forged password-reset links) - name only the README's addresses"
    x=$(nextcloud_array trusted_proxies)
    [[ $x =~ (0\.0\.0\.0|::)/0 ]] && report "$APP_TITLE: trusted_proxies takes everyone, so visitors can fake their address and pass the limits - name only the README's proxy"
    x=$(nextcloud_array allowed_no_password_confirmation_ranges)
    [[ $x =~ (0\.0\.0\.0|::)/0 ]] && report "$APP_TITLE: allowed_no_password_confirmation_ranges takes everyone, so nobody is asked for the password before risky steps - name only the README's networks"
    for k in forbidden_filenames blacklisted_files; do x=$(nextcloud_array $k); [[ -n $x && $x != *.htaccess* ]] && report "$APP_TITLE: users may upload .htaccess files ($k is set without it) - add '.htaccess' or take the line out"; done
    [[ $(app_get php @ '=>sharing.federation.allowSelfSignedCertificates') == true ]] && report "$APP_TITLE: certificates of other Nextcloud servers are not checked (sharing.federation.allowSelfSignedCertificates)"
    cat "${_APP_LAYERS[@]}" | grep -vE '^[[:space:]]*(//|#|\*)' | grep -qE "'verify_peer(_name)?'[[:space:]]*=>[[:space:]]*(false|0)" && report "$APP_TITLE: a server's certificate is not checked ('verify_peer' in $conf)"
    [[ $(app_get php @ '=>updatechecker') == false ]] && report "$APP_TITLE: nobody is told about new versions (updatechecker) - look for updates by hand or take the line out"
    [[ $(app_get php @ '=>allow_local_remote_servers') == true ]] && report "$APP_TITLE: users can make the server fetch pages of the internal network (allow_local_remote_servers) - switch it off unless the README's office or calendar server is internal"
    files_sync_yes "$(app_get php @ '=>maintenance')" && report "$APP_TITLE: maintenance mode is on, users see no files - switch it off with: occ maintenance:mode --off"
    # The built-in updater and the app store unpack what these addresses hand out.
    for k in updater.server.url appstoreurl; do x=$(app_get php @ "=>$k") && [[ -n $x && ! $x =~ ^https://([a-z0-9-]+\.)*nextcloud\.com(/|$) ]] && report "$APP_TITLE: $k is $x - updates or apps would come from there; take the line out unless the README names that server"; done
    x=$(app_get php @ '=>dbpassword'); [[ $(app_get php @ '=>dbtype') != sqlite* ]] && app_weak_password "$x" && report "$APP_TITLE: the database password in $conf is weak - change it in the database and here together"
    [[ $(app_get php @ '=>dbuser') == root ]] && report "$APP_TITLE: it uses the database as root - give it an account of its own"
    x=$(app_get php @ '=>secret'); [[ $(app_get php @ '=>installed') == true ]] && (( ${#x} < 20 )) && report "$APP_TITLE: 'secret' in $conf is missing or short; logins and stored passwords rest on it"
    [[ $(app_get php @ '=>overwriteprotocol') == http ]] && report "$APP_TITLE: links are made with http:// (overwriteprotocol) - set https when the web server has a certificate"

    # The web account writes config.php itself and Nextcloud stops working when it cannot, so it must own the file.
    for f in "${_APP_LAYERS[@]}"; do
      o=$(_app_fowner "$f"); m=$(_app_fmode "$f")
      if [[ $o == "$web" || $f != "$conf" ]] || files_sync_yes "$(app_get php @ '=>config_is_read_only')"; then app_secret "$f" "$web" "database password and secrets"
      elif (( 8#$m & 7 )) && id "$web" >/dev/null 2>&1; then app_do "$f: $o $m -> $web 640 (database password and secrets)" nextcloud_own nextcloud_unown "$f" "$web:$(id -gn "$web")" 640 "$o:$(_app_fgroup "$f")" "$m"; fi
    done
    # PHP may keep compiled files and never look at them again.
    (( ${#_APP_OP[@]} )) && grep -qsE '^[[:space:]]*opcache\.validate_timestamps[[:space:]]*=[[:space:]]*"?(0|[Oo]ff|[Nn]o|[Ff]alse)' /etc/php/*/{fpm,apache2}/php.ini /etc/php/*/{fpm,apache2}/conf.d/*.ini /usr/local/etc/php.ini /usr/local/etc/php/*.ini &&
      end_warn "$APP_TITLE: PHP does not notice changed files here (opcache.validate_timestamps=0) - restart PHP-FPM or Apache after an apply, or $conf keeps its old settings"
    app_commit how=none check="nextcloud_check $(printf '%q ' "${_APP_LAYERS[@]}")" probe="nextcloud_alive $(printf %q "$root")" done="$root: no debug output, protection against guessing on, settings private"
    # Two settings that are in the database, asked last: with an open data folder Nextcloud does not answer.
    if [[ $dir == "$root/config" ]]; then
      nextcloud_occ "$root" config:list bruteForce | tr -d '\\' | grep -qE '"whitelist_[0-9]+": *"(0\.0\.0\.0|::)/0"' && report "$APP_TITLE: the list of addresses that may guess passwords without a limit takes everyone - empty it under Administration, Security"
      [[ $(nextcloud_occ "$root" config:app:get password_policy enabled) == no ]] && report "$APP_TITLE: the app password_policy is off, users can choose any password - switch it on with: occ app:enable password_policy"
    fi
  done 3< <(nextcloud_roots)
  (( n )) || report "$APP_TITLE: no folder with occ and version.php found"
}
nextcloud_check() { local f; command -v php >/dev/null || return 0; for f; do php -n -l "$f" >/dev/null 2>&1 || return 1; done; }

# ---------- SFTPGo ----------
sftpgo_list() { app_get json "$1" "$2" | tr -d '[]"' | tr ',' ' ' | xargs -n1 2>/dev/null; }   # a list of plain words, one on a line
sftpgo_filter() { # file path "why" regex: the words that match out of a list; an empty list means the program's own choice
  local w out="" hit=0
  while IFS= read -r w; do [[ -n $w ]] || continue; if [[ $w =~ $4 ]]; then hit=1; else out+="${out:+, }\"$w\""; fi; done < <(sftpgo_list "$1" "$2")
  (( hit )) && app_set json "$1" "$2" "[$out]" "$3"
}
# The built-in administrator. Passwords go to curl over standard input, so that no process list shows them.
sftpgo_quote() { local v=${1//\\/\\\\}; printf '%s' "${v//\"/\\\"}"; }
sftpgo_token() { # address account password -> a token; 1 when the password is not right or the server does not answer
  command -v curl >/dev/null || return 1
  printf 'user = "%s:%s"\n' "$(sftpgo_quote "$2")" "$(sftpgo_quote "$3")" | curl -ksS -m 10 -K - "$1/api/v2/token" 2>/dev/null | sed -nE 's/.*"access_token" *: *"([^"]+)".*/\1/p' | grep .
}
sftpgo_setpw() { # address account old new
  local t; t=$(sftpgo_token "$1" "$2" "$3") || return 1
  printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\nrequest = "PUT"\ndata = "%s"\n' "$t" \
    "$(sftpgo_quote "{\"current_password\":\"$(sftpgo_quote "$3")\",\"new_password\":\"$(sftpgo_quote "$4")\"}")" | curl -ksS -m 10 -o /dev/null -w '%{http_code}' -K - "$1/api/v2/admin/changepwd" 2>/dev/null | grep -q '^2'
}
sftpgo_newpw() { echo "${SFTPGO_ADMIN_PASSWORD:-$(app_password "SFTPGo $1")}"; }
sftpgo_admin() { # address account old: the new password is written down at once; the server has it from here on
  local p; p=$(sftpgo_newpw "$2"); sftpgo_setpw "$1" "$2" "$3" "$p" || return 1
  [[ -n $SFTPGO_ADMIN_PASSWORD ]] || files_sync_save "$p" "SFTPGo $2"
}
sftpgo_unadmin() { # address account old
  local p f=$CP_STATE_DIR/cp-state/generated-passwords.txt; p=$(sftpgo_newpw "$2")
  sftpgo_setpw "$1" "$2" "$p" "$3" || return 1
  [[ -z $SFTPGO_ADMIN_PASSWORD && -f $f ]] && files_sync_save "(put back, the password before is valid again)" "SFTPGo $2"; return 0
}

# Folders of its users that belong to root and are not its own: as another account it could not write there any more.
sftpgo_root_homes() { # settings-file folder "OWN-FOLDER ..." -> up to three of them; 1 when the accounts cannot be read from here
  local db t=$_APP_T/sg-db x o py; py=$(command -v python3) && [[ $(app_get json "$1" data_provider/driver) == sqlite ]] || return 1
  db=$(app_get json "$1" data_provider/name); [[ $db == /* ]] || db=$2/$db; [[ -f $db ]] || return 1
  # On a copy: opening the database of a server that runs could leave files behind.
  rm -rf "$t"; mkdir "$t" && cp "$db" "$t/db" || return 1; [[ -f $db-wal ]] && cp "$db-wal" "$t/db-wal"
  x=$("$py" -I -c 'import sqlite3, sys
for r in sqlite3.connect(sys.argv[1]).execute("select distinct home_dir from \"%s\"" % (sys.argv[2] + "users")): print(r[0])' "$t/db" "$(app_get json "$1" data_provider/sql_tables_prefix)" 2>/dev/null) || { rm -rf "$t"; return 1; }
  rm -rf "$t"
  while IFS= read -r db; do
    [[ -d $db && $(_app_fowner "$db") == root ]] || continue
    for o in $3; do [[ $db/ == "$o"/* ]] && continue 2; done; echo "$db"
  done <<<"$x" | head -3
}

sftpgo_harden() {
  local conf dir f i x k s low="" web="" own
  if [[ $APP_OS == freebsd ]]; then
    conf=$(_app_rc_get sftpgo_config) || conf=/usr/local/etc/sftpgo.json; dir=$(_app_rc_get sftpgo_configdir) || dir=/var/db/sftpgo
  else dir=/etc/sftpgo; conf=$dir/sftpgo.json; fi
  if [[ ! -f $conf ]]; then
    x=$(compgen -G "$dir/sftpgo.*" | grep -E '\.(ya?ml|toml|hcl|properties)$' | head -1)
    report "$APP_TITLE: ${x:+the settings are in $x; }the script reads only sftpgo.json - check the web admin page, hooks and TLS versions by hand"; return
  fi

  # Bindings are lists: every one of them.
  for s in ftpd webdavd httpd; do
    for (( i = 0; i < 20; i++ )); do
      app_get json "$conf" "$s/bindings/$i" >/dev/null || break
      k=$s/bindings/$i; x=$(app_get json "$conf" "$k/port"); [[ $x =~ ^[0-9]+$ ]] && (( x > 0 && x < 1024 )) && low+=" $x"
      app_set json "$conf" "$k/min_tls_version" 12 "old TLS versions" "ok=>=12" unset=ok
      [[ $x =~ ^[1-9] ]] || continue
      if [[ $s == httpd && -z $web ]]; then
        web=$(app_get json "$conf" "$k/address"); [[ $web =~ ^(0\.0\.0\.0|::)?$ ]] && web=127.0.0.1; [[ $web == *:* ]] && web="[$web]"
        if [[ $web == /* ]]; then web=""; else web="$([[ $(app_get json "$conf" "$k/enable_https") == true ]] && echo https || echo http)://$web:$x$(app_get json "$conf" httpd/web_root)"; fi
      fi
      case $s in
        ftpd) [[ $(app_get json "$conf" "$k/tls_mode") =~ ^[12]$ ]] || report "$APP_TITLE: FTP on port $x takes passwords unencrypted - set $k/tls_mode to 1 when every client of the README can do FTPS" ;;
        *) [[ $(app_get json "$conf" "$k/enable_https") == true || $(app_get json "$conf" "$k/address") =~ ^(127\.|localhost|::1|/) || -n $(app_get json "$conf" "$k/proxy_allowed" | tr -d '[] ') ]] || report "$APP_TITLE: port $x ($s) is open to the network without HTTPS - set $k/enable_https with a certificate when the README asks for it" ;;
      esac
    done
  done
  for (( i = 0; i < 20; i++ )); do
    k=ftpd/bindings/$i; app_get json "$conf" "$k" >/dev/null || break
    app_set json "$conf" "$k/debug" false "every FTP command in the log" unset=ok
    # A proxy in front changes the addresses; only then is it right not to compare them.
    if [[ $(app_get json "$conf" common/proxy_protocol) =~ ^0?$ ]]; then
      app_set json "$conf" "$k/passive_connections_security" 0 "somebody else could take over a transfer" unset=ok
      app_set json "$conf" "$k/active_connections_security" 0 "the server could be used to scan other machines" unset=ok; fi
  done
  for (( i = 0; i < 20; i++ )); do
    k=httpd/bindings/$i; app_get json "$conf" "$k" >/dev/null || break
    app_set json "$conf" "$k/oidc/insecure_skip_signature_check" false "forged logins would be taken" unset=ok
    app_set json "$conf" "$k/oidc/debug" false "login tokens in the log" unset=ok
  done
  for s in httpd webdavd; do
    [[ $(app_get json "$conf" $s/cors/enabled) == true && $(app_get json "$conf" $s/cors/allowed_origins) == *'"*"'* ]] && {
      app_set json "$conf" $s/cors/allow_credentials false "every web site could act for a logged-in user" unset=ok; report "$APP_TITLE: $s/cors allows every web site - name only the README's"; }
  done

  # SSH side.
  app_set json "$conf" sftpd/max_auth_tries 6 "guessing passwords over one connection" 'ok=~^[0-9]$|^10$' unset=ok
  sftpgo_filter "$conf" sftpd/ciphers "broken ciphers out" '^(arcfour.*|3des-cbc|.*-cbc)$'
  sftpgo_filter "$conf" sftpd/macs "broken checksums out" '^(hmac-sha1|hmac-sha1-96|hmac-md5.*)$'
  sftpgo_filter "$conf" sftpd/kex_algorithms "broken key exchanges out" '^(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)$'

  # Programs it starts. A web address as a hook stays: it may be the README's own login service. A program that decides
  # who may log in stays too: the accounts may exist only there, and without it nobody would get in.
  for k in data_provider/external_auth_hook data_provider/pre_login_hook data_provider/check_password_hook sftpd/keyboard_interactive_auth_hook sftpd/opkssh_path; do
    x=$(app_get json "$conf" "$k") || continue
    if [[ $x == http* ]] || files_sync_foreign "$x"; then report "$APP_TITLE: logins are decided by $x ($k) - a back door unless the README knows it; when the users are in SFTPGo itself, empty that setting"; fi
  done
  for k in common/actions/hook common/startup_hook common/post_connect_hook common/post_disconnect_hook common/data_retention_hook data_provider/actions/hook data_provider/post_login_hook; do
    x=$(app_get json "$conf" "$k") || continue
    if files_sync_foreign "$x"; then app_set json "$conf" "$k" '""' "runs $x, which is in no package"; elif [[ $x == http* ]]; then report "$APP_TITLE: $k is $x - keep it only when the README knows this address"; fi
  done
  x=""; while IFS= read -r k; do [[ -n $k ]] && { files_sync_foreign "$k" || [[ ${k##*/} =~ ^(sh|bash|dash|zsh|csh|ksh|tcsh|env|python.*|perl.*|ruby.*|php.*|lua.*|node|nc|ncat|netcat|socat|find|tar|rsync|awk|gawk|mawk|sudo|doas|su|curl|wget|fetch)$ ]]; } && x+=${x:+|}$(sed 's/[][\.*^$()+?{}|]/\\&/g' <<<"$k"); done < <(sftpgo_list "$conf" common/event_manager/enabled_commands)
  [[ -n $x ]] && sftpgo_filter "$conf" common/event_manager/enabled_commands "administrators of the web page could run any program" "^($x)\$"
  for (( i = 0; i < 20; i++ )); do x=$(app_get json "$conf" "plugins/$i/cmd") || break; files_sync_foreign "$x" && report "$APP_TITLE: the plugin $x is in no package - remove it from 'plugins' unless the README names it"; done

  # Accounts and secrets.
  app_set json "$conf" data_provider/password_validation/admins/min_entropy 50 "administrators could choose any password" "ok=>=50"
  app_set json "$conf" data_provider/password_validation/users/min_entropy 50 "users could choose any password" "ok=>=50"
  app_set json "$conf" data_provider/password_hashing/bcrypt_options/cost 10 "password hashes too cheap to guess" "ok=>=10" unset=ok
  # Old versions made admin/password by themselves; newer ones take both from these variables at the first start.
  x=$(cat "$dir"/sftpgo.env "$dir"/env.d/*.env 2>/dev/null | sed -nE "s/^[[:space:]]*(export[[:space:]]+)?(SFTPGO_DEFAULT_ADMIN_[A-Z]+)=[\"']?([^\"']*)[\"']?[[:space:]]*\$/\2=\3/p")
  k=$(sed -n 's/^SFTPGO_DEFAULT_ADMIN_USERNAME=//p' <<<"$x" | tail -1); k=${k:-admin}; x=$(sed -n 's/^SFTPGO_DEFAULT_ADMIN_PASSWORD=//p' <<<"$x" | tail -1)
  if [[ -n $web ]]; then
    f=""; for i in password "$k"; do sftpgo_token "$web" "$k" "$i" >/dev/null && { f=$i; break; }; done
    if [[ -n $f ]]; then
      end_warn "$APP_TITLE: the administrator '$k' has a well-known password; it gets a new one (generated-passwords.txt) - give it to the README's administrators, or set SFTPGO_ADMIN_PASSWORD"
      app_do "the administrator '$k': well-known password -> (hidden)" sftpgo_admin sftpgo_unadmin "$web" "$k" "$f"
    elif [[ -n $x ]] && app_weak_password "$x" "$k" && sftpgo_token "$web" "$k" "$x" >/dev/null; then report "$APP_TITLE: the administrator '$k' still has the weak password from the settings (SFTPGO_DEFAULT_ADMIN_PASSWORD) - choose a new one in the web page"
    fi
  fi
  if [[ -n $web && -z $(app_get json "$conf" httpd/setup/installation_code) ]] && command -v curl >/dev/null && [[ $(curl -ksS -m 10 -o /dev/null -w '%{redirect_url}' "$web/web/admin/login" 2>/dev/null) == */setup ]]; then
    report "$APP_TITLE: there is no administrator yet - whoever opens $web/web/admin/setup first becomes it; do that now"; fi
  x=$(app_get json "$conf" common/umask); [[ $x =~ ^[0-7]*[0145]$ ]] && app_set json "$conf" common/umask '"022"' "new files writable by everyone"
  app_set json "$conf" smtp/debug 0 "mail passwords in the log" unset=ok
  [[ $(app_get json "$conf" http/skip_tls_verify) == true ]] && report "$APP_TITLE: certificates of the hooks' servers are not checked (http/skip_tls_verify)"
  app_set json "$conf" telemetry/enable_profiler false "profiling pages show the program's memory" unset=ok
  app_set json "$conf" telemetry/min_tls_version 12 "old TLS versions" "ok=>=12" unset=ok
  x=$(app_get json "$conf" telemetry/bind_port)
  if [[ $x =~ ^[1-9] && ! $(app_get json "$conf" telemetry/bind_address) =~ ^(127\.|localhost|::1|/) && -z $(app_get json "$conf" telemetry/auth_user_file) ]]; then
    report "$APP_TITLE: the metrics on port $x are open to the network without a login - set telemetry/bind_address to 127.0.0.1 unless the README's monitoring reads them from outside"; fi
  [[ $(app_get json "$conf" common/defender/enabled) == true ]] || info "$APP_TITLE: nobody is locked out after many wrong passwords (common/defender/enabled is off, as delivered)"

  # Variables win over the file.
  for f in "$dir"/sftpgo.env "$dir"/env.d/*.env; do
    [[ -f $f ]] || continue
    x=$(grep -oE '^[[:space:]]*(export[[:space:]]+)?SFTPGO_[A-Z0-9_]+' "$f" | sed 's/.*SFTPGO/SFTPGO/' | sort -u | paste -sd' ' -)
    [[ -n $x ]] && info "$APP_TITLE: $f also sets: $x (these win over sftpgo.json)"
    x=$(tr ' ' '\n' <<<"$x" | grep -E '_(HOOK|ENABLED_COMMANDS|MIN_TLS_VERSION|ENABLE_PROFILER|DEBUG|CIPHERS|MACS|KEX_ALGORITHMS|MIN_ENTROPY|UMASK|INSECURE_SKIP_SIGNATURE_CHECK|MAX_AUTH_TRIES)$' | paste -sd' ' -)
    [[ -n $x ]] && report "$APP_TITLE: these lines of $f win over the settings above, so check them by hand or take them out: $x"
    app_secret "$f" sftpgo "passwords may be in it"
  done
  app_secret "$conf" sftpgo "passwords and keys are in it"
  for f in "$dir"/sftpgo.db "$dir"/id_rsa "$dir"/id_ecdsa "$dir"/id_ed25519 /var/lib/sftpgo/sftpgo.db; do [[ -f $f ]] && app_secret "$f" sftpgo "accounts or a private key are in it"; done

  # Ports below 1024 need root on FreeBSD; the unit of the Linux package has the right for them.
  if [[ $APP_OS == freebsd && -n $low ]]; then x=$(_app_rc_get sftpgo_user) && [[ $x == root ]] && report "$APP_TITLE: it runs as root and uses the port(s)$low - move those above 1023 before it can run as sftpgo"
  else
    own="$dir /var/db/sftpgo /var/lib/sftpgo /var/log/sftpgo /srv/sftpgo"; k=""
    if [[ $APP_OS == freebsd ]]; then x=$(_app_rc_get sftpgo_user); else x=$([[ -n $APP_UNIT ]] && _app_prop_get "$APP_UNIT" "[Service]User"); fi
    if [[ $x == root ]]; then
      k=$(sftpgo_root_homes "$conf" "$dir" "$own") || end_warn "$APP_TITLE: it ran as root and gets its own account sftpgo; folders of its users outside /srv/sftpgo must belong to that account, or nobody can upload there"
      k=$(paste -sd' ' - <<<"$k"); fi
    if [[ -n $k ]]; then report "$APP_TITLE: it runs as root, and folders of its users belong to root ($k) - give those to sftpgo (chown -R), then let it run as sftpgo"
    else files_sync_user sftpgo "it needs no root rights" "$own" ""; fi
  fi
  files_sync_rootless
  app_commit wait=30 done="no foreign hooks, TLS 1.2 or newer, no debug pages, password rules, settings private"
}

# ---------- MinIO ----------
# Linux: MINIO_X in /etc/default/minio, and in the file MINIO_CONFIG_ENV_FILE names, which wins (app_layers). FreeBSD: minio_x in rc.conf, everything else in minio_env="MINIO_X=1 MINIO_Y=2".
minio_get() { # MINIO_NAME -> its value
  local w v="" rc=1
  if [[ $APP_OS == linux ]]; then app_get sh @ "$1"; return; fi
  _app_words "$(_app_rc_get minio_env)"; for w in "${APP_W[@]}"; do [[ $w == "$1="* ]] && { v=${w#*=}; rc=0; }; done; v=${v//[\"\']/}; echo "$v"; return $rc
}
minio_unit_env() { # MINIO_NAME -> what the unit itself sets it to
  [[ $APP_OS == linux && -n $APP_UNIT ]] || return 0
  { _app_unit_main "$APP_UNIT"; _app_unit_drops "$APP_UNIT"; } | while IFS= read -r k; do grep -E '^[[:space:]]*Environment=' "$k" 2>/dev/null; done | grep -oE "$1=[^\"' ]+" | tail -1 | cut -d= -f2-
}
# A value can stand in a file of its own (MINIO_NAME_FILE). That wins over MINIO_NAME, but not over the file of MINIO_CONFIG_ENV_FILE.
minio_secretfile() { # MINIO_NAME... -> that file
  local n v; for n; do
    [[ -n $cfg ]] && app_get sh "$cfg" "$n" >/dev/null && continue
    if [[ $APP_OS == linux ]]; then v=$(app_get sh "$MINIO_FILE" "${n}_FILE") || v=$(minio_unit_env "${n}_FILE"); else v=$(minio_get "${n}_FILE"); fi
    [[ -n $v ]] || continue
    [[ -f /run/secrets/$v ]] && v=/run/secrets/$v; [[ -f $v ]] && { echo "$v"; return 0; }; done; return 1
}
minio_unset() { # MINIO_NAME "why"
  local w out=""
  if [[ $APP_OS == linux ]]; then app_drop sh @ "$1" "$2"; return; fi
  _app_words "$(_app_rc_get minio_env)"; for w in "${APP_W[@]}"; do [[ $w == "$1="* ]] || out+="${out:+ }$w"; done
  app_rc minio_env "$out" "$2" secret
}
# Monitoring of this machine that reads the metrics without a token.
minio_scrapers() { local f; grep -rlsE '/minio/(v[23]/|prometheus/)?metrics' /etc/prometheus /etc/telegraf /etc/victoriametrics /usr/local/etc/prometheus.yml /usr/local/etc/prometheus /usr/local/etc/telegraf.conf /usr/local/etc/telegraf.d |
  while IFS= read -r f; do grep -qE '^[^#]*(bearer_token|credentials|authorization)' "$f" || echo "$f"; done | head -3 | paste -sd' ' -; }
minio_nopw_stream() { grep -vE '^[[:space:]]*minio_root_password=' "$1"; [[ $? -lt 2 ]]; }
# Who else knows the default login: another program's settings that would stop working with a new password.
# Its own data folders are left out, they may be large and hold anything.
minio_used_by() { # data-folder ...
  local d x=(); for d; do [[ $d == /* ]] && x+=(-path "${d%/}" -prune -o); done
  timeout 60 find /etc /usr/local/etc /var/www /usr/local/www /opt /srv "${x[@]}" -name .minio.sys -prune -o -type f -size -1024k -exec grep -lsF -e minioadmin {} + 2>/dev/null | grep -vxFf <(printf '%s\n' "${_APP_LAYERS[@]}") | grep -vE '^(/etc/default/minio|/etc/rc\.conf.*|/usr/local/etc/rc\.(conf|d).*|/etc/systemd/.*|/usr/local/etc/bash_completion.*)([-.~].*)?$' | head -3; }
# Settings of the command-line clients (mc, aws, s3cmd, rclone) in people's homes with the default login.
minio_clients() { awk -F: '$6 ~ /^\/./ { print $6 }' /etc/passwd | sort -u | while IFS= read -r h; do grep -rlsF -e minioadmin "$h/.mc/config.json" "$h/.aws/credentials" "$h/.s3cfg" "$h/.config/rclone/rclone.conf"; done | head -5; }

minio_harden() {
  local f=/etc/default/minio cfg="" pwfile="" inunit="" user pw new="" x k disks addr port url vol=() named=""
  if [[ $APP_OS == linux ]]; then
    # A unit written by hand may read another file, or hold the password itself.
    [[ -f $f || -z $APP_UNIT ]] || { x=$(_app_prop_get "$APP_UNIT" "[Service]EnvironmentFile"); x=${x#-}; [[ -f $x ]] && f=$x; }
    cfg=$(app_get sh "$f" MINIO_CONFIG_ENV_FILE) || cfg=$(minio_unit_env MINIO_CONFIG_ENV_FILE); [[ -f $cfg ]] || cfg=""
    [[ -f $f || -z $cfg ]] || f=$cfg
    MINIO_FILE=$f; app_layers "$f" ${cfg:+"$cfg"}; [[ $cfg == "$f" ]] && app_layers "$f"
    if [[ -n $APP_UNIT ]]; then inunit=$({ _app_unit_main "$APP_UNIT"; _app_unit_drops "$APP_UNIT"; } | while IFS= read -r k; do grep -lE '^[[:space:]]*Environment=.*MINIO_(ROOT_PASSWORD|SECRET_KEY)=' "$k" 2>/dev/null; done | paste -sd' ' -)
      [[ -n $inunit ]] && report "$APP_TITLE: the administrator's password is in $inunit, which every account can read - move it to $f (mode 600) and choose a new one when it is weak"; fi
    [[ -f $f ]] || { report "$APP_TITLE: no $f found - check by hand how it is started and that its password is not minioadmin"; return; }
    user=$(minio_get MINIO_ROOT_USER) || user=$(minio_get MINIO_ACCESS_KEY) || {
      # The unit may name the account while the file holds only its password.
      named=$(minio_unit_env MINIO_ROOT_USER); user=${named:-minioadmin}; }
    pw=$(minio_get MINIO_ROOT_PASSWORD) || pw=$(minio_get MINIO_SECRET_KEY) || pw=minioadmin
    disks=$(minio_get MINIO_VOLUMES); addr=$(minio_get MINIO_OPTS)
  else
    f=/etc/rc.conf.d/minio; MINIO_FILE=$f; app_layers "$f"; user=$(_app_rc_get minio_root_user) || user=minioadmin; pw=$(_app_rc_get minio_root_password) || pw=minioadmin
    disks=$(_app_rc_get minio_disks) || disks=/var/db/minio; addr=$(_app_rc_get minio_address)
  fi
  x=$(minio_secretfile MINIO_ROOT_USER MINIO_ACCESS_KEY) && user=$(head -1 "$x")
  pwfile=$(minio_secretfile MINIO_ROOT_PASSWORD MINIO_SECRET_KEY) && pw=$(head -1 "$pwfile")

  read -ra vol <<<"$disks"
  if [[ -n $pwfile ]]; then
    if [[ $MINIO_ROOT_PASSWORD == keep ]]; then :
    elif app_weak_password "$pw" "$user" minioadmin; then report "$APP_TITLE: the password of '$user' is well known or weak - write a new one into $pwfile, tell the programs that use it, and restart MinIO"
    elif [[ -n $MINIO_ROOT_PASSWORD && $pw != "$MINIO_ROOT_PASSWORD" ]]; then report "$APP_TITLE: the password of '$user' is in $pwfile and is not MINIO_ROOT_PASSWORD - write it there by hand"; fi
  elif [[ $APP_OS == linux && -n $inunit ]] && ! minio_get MINIO_ROOT_PASSWORD >/dev/null; then :
  elif [[ $APP_OS == freebsd ]] && minio_get MINIO_ROOT_PASSWORD >/dev/null; then
    report "$APP_TITLE: the password of '$user' is in minio_env, which wins over minio_root_password and which everyone can read - move it to $f (minio_root_password, mode 600) and choose a new one when it is weak"
  elif [[ $MINIO_ROOT_PASSWORD == keep ]]; then :
  elif [[ -n $MINIO_ROOT_PASSWORD ]]; then
    if (( ${#MINIO_ROOT_PASSWORD} < 8 )); then report "$APP_TITLE: MINIO_ROOT_PASSWORD is shorter than the 8 characters MinIO demands - not used"
    elif [[ $pw != "$MINIO_ROOT_PASSWORD" ]]; then new=$MINIO_ROOT_PASSWORD; fi
  elif [[ ${pw,,} == minioadmin ]]; then
    x=$(minio_used_by "${vol[@]}" | paste -sd' ' -)
    if [[ -n $x ]]; then report "$APP_TITLE: '$user' still has the well-known password, and these settings use it: $x - change it there and in MinIO together (MINIO_ROOT_PASSWORD)"
    else
      # A client's own settings are no reason to keep a password the whole world knows, but the client has to be told.
      x=$(minio_clients | paste -sd' ' -); [[ -n $x ]] && end_warn "$APP_TITLE: these clients still log in with the old default password, give them the new one: $x"
      new=$(app_password "MinIO $user"); end_warn "$APP_TITLE: '$user' has the well-known default password; it gets a new one (generated-passwords.txt) - give it to the README's administrators, or set MINIO_ROOT_PASSWORD"; fi
  elif app_weak_password "$pw" "$user"; then report "$APP_TITLE: the password of '$user' is weak - set MINIO_ROOT_PASSWORD and tell the programs that use it"; fi
  if [[ $APP_OS == linux ]]; then
    if [[ -n $new ]]; then k=MINIO_ROOT_PASSWORD; minio_get MINIO_ROOT_PASSWORD >/dev/null || { minio_get MINIO_SECRET_KEY >/dev/null && k=MINIO_SECRET_KEY; }
      app_together
      # With a password but no name MinIO does not start.
      [[ $k == MINIO_ROOT_PASSWORD && -z $named ]] && ! minio_get MINIO_ROOT_USER >/dev/null && ! minio_secretfile MINIO_ROOT_USER >/dev/null && app_set sh @ MINIO_ROOT_USER "$user" "MinIO demands the name beside the password"
      app_set sh @ $k "$new" "the well-known default password, or the one of the config" secret
      app_apart; fi
    [[ $f == "$cfg" ]] || app_secret $f root "the administrator's password is in it"
  else
    # Everyone reads rc.conf. A file of its own can be private, and rc.d reads it last.
    x=0; for k in /etc/rc.conf /etc/rc.conf.local; do [[ -f $k ]] && app_get sh "$k" minio_root_password >/dev/null && x=1; done
    if [[ -n $new ]] || (( x )); then
      app_together
      app_set sh $f minio_root_password "${new:-$pw}" "in a file only root can read" create secret
      app_secret $f root "the administrator's password is in it"
      for k in /etc/rc.conf /etc/rc.conf.local; do [[ -f $k ]] && app_get sh "$k" minio_root_password >/dev/null && app_edit "$k" "minio_root_password moves to $f" minio_nopw_stream; done
      app_apart
    elif [[ -f $f ]]; then app_secret $f root "the administrator's password is in it"; fi
  fi

  x=$(minio_get MINIO_PROMETHEUS_AUTH_TYPE) && [[ ${x,,} == public ]] && ! files_sync_yes "$MINIO_PUBLIC_METRICS" && {
    x=$(minio_scrapers); if [[ -n $x ]]; then report "$APP_TITLE: everyone can read its metrics, and the monitoring here does so without a token ($x) - give it one (mc admin prometheus generate), then take MINIO_PROMETHEUS_AUTH_TYPE out"
    else minio_unset MINIO_PROMETHEUS_AUTH_TYPE "metrics for everyone (MINIO_PUBLIC_METRICS)"; fi; }
  x=$(minio_get MINIO_IDENTITY_TLS_SKIP_VERIFY) && files_sync_yes "$x" && minio_unset MINIO_IDENTITY_TLS_SKIP_VERIFY "certificates are not checked at the login"
  # With an LDAP server that made its own certificate nobody could log in any more.
  x=$(minio_get MINIO_IDENTITY_LDAP_TLS_SKIP_VERIFY) && files_sync_yes "$x" && report "$APP_TITLE: the LDAP server's certificate is not checked (MINIO_IDENTITY_LDAP_TLS_SKIP_VERIFY) - put the certificate of its authority into certs/CAs, then take the line out"
  x=$(minio_get MINIO_IDENTITY_LDAP_SERVER_INSECURE) && files_sync_yes "$x" && report "$APP_TITLE: MINIO_IDENTITY_LDAP_SERVER_INSECURE is on: passwords go to the LDAP server unencrypted"
  x=$(minio_get MINIO_HTTP_TRACE) && [[ -n $x ]] && minio_unset MINIO_HTTP_TRACE "every request, keys included, goes to a file"

  # Its data belongs to its own account; a folder on a bare "/" or a system folder is not handed over.
  # shellcheck disable=SC2086
  x=$(set -f; for k in $disks; do [[ $k == /*/* && ! ${k%/} =~ ^/(usr|var|etc|home)/[a-z]+$|^/usr/local/[a-z]+$ ]] && echo "$k"; done | tr '\n' ' ')
  [[ $APP_OS == freebsd ]] && x+=" /usr/local/etc/minio"; k=minio-user; [[ $APP_OS == freebsd ]] && k=minio
  id "$k" >/dev/null 2>&1 || k=minio
  new=""; [[ $APP_OS == freebsd ]] && { new=$(_app_rc_get minio_logfile) || new=/var/log/minio.log; }
  # Started as root it takes its certificates from root's home. As another account it would go on without them, in clear text.
  if [[ $APP_OS == linux && -n $APP_UNIT && $(_app_prop_get "$APP_UNIT" "[Service]User") == root && -f /root/.minio/certs/public.crt && ! "$addr $(_app_prop_get "$APP_UNIT" "[Service]ExecStart")" =~ (^|[[:space:]])(-S|--certs-dir)[=[:space:]] ]]; then
    report "$APP_TITLE: it runs as root and has its certificates in /root/.minio/certs - copy them to .minio/certs in the home of $k, readable by $k, then take User=root out of its unit"
  else files_sync_user "$k" "it needs no root rights" "$x" "$new"; fi
  files_sync_rootless
  # MinIO itself reads these, not the service manager.
  [[ -n $cfg ]] && app_secret "$cfg" "$k" "the administrator's password is in it"
  [[ -n $pwfile && $pwfile != /run/* ]] && app_secret "$pwfile" "$k" "the administrator's password"

  # Buckets a stranger can list: the policies are not in a settings file, so ask the server.
  port=$(grep -oE -- '--address[= ]"?[^" ]+' <<<"$addr" | grep -oE '[0-9]+$'); [[ $APP_OS == freebsd ]] && port=$(grep -oE '[0-9]+$' <<<"$addr"); port=${port:-9000}
  url=https://127.0.0.1:$port; [[ $(app_http "$url/minio/health/live") == 000 ]] && url=http://127.0.0.1:$port
  if app_http_ok "$url/minio/health/live"; then
    # shellcheck disable=SC2086
    for x in $(set -f; for k in $disks; do [[ -d $k ]] && find "$k" -mindepth 1 -maxdepth 1 -type d -not -name '.*' 2>/dev/null; done | sed 's,.*/,,' | sort -u | head -50); do
      [[ $(app_http "$url/$x/") == 200 ]] && report "$APP_TITLE: everyone can list the bucket '$x' without a login - unless the README wants that: mc anonymous set none ALIAS/$x"
    done
    [[ $url == http:* ]] && info "$APP_TITLE: keys and files travel unencrypted; with public.crt and private.key in its certs folder it uses HTTPS"
  fi
  app_commit wait=30 done="no default password, settings private, metrics need a token"
}
