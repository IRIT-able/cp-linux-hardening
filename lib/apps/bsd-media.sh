#!/usr/bin/env bash
# lib/apps/bsd-media.sh - chat, voice, media, sharing and proxy servers. On FreeBSD the ones 50-services.sh looks after on
# Linux, with the same rules (the streams of lib/common.sh) and the same options; on both systems those no module had.
# Paths, accounts and rc.d names are those of the FreeBSD ports. Each program starts with what it changes; what depends
# on the README is reported, or done when an option says so. NAME_FIX="no" only reports.

app_opt_list MEDIA_PROGRAMS_KEEP         # programs in no package that the README wants these servers to start (full paths)

# ---------- shared ----------
bsd_media_rc() { [[ $APP_OS == freebsd ]] && _app_rc_get "$1" 2>/dev/null; }   # a variable of rc.conf, as rc.subr reads it
bsd_media_local() { [[ $1 =~ ^(127\.[0-9.]+|localhost|::1|\[::1\])$ ]]; }
bsd_media_root() { [[ $1 == root || $1 == 0 || $1 == toor ]]; }
# bsd_media_foreign "COMMAND LINE": 0, and the program in REPLY, when the settings start something that is in no package,
# that others can change, or that opens a shell or a listener. A bare name is looked up among the system's own programs.
bsd_media_foreign() {
  local k m; REPLY=$(cmd_program "$1")
  for k in "${MEDIA_PROGRAMS_KEEP[@]}"; do [[ -n $REPLY && $REPLY == "$k" ]] && return 1; done
  [[ -n $(prog_bad_why "" "$1") ]] && return 0
  [[ $REPLY == /* ]] || return 1
  [[ -e $REPLY ]] || return 0
  m=$(_app_fmode "$(_app_real "$REPLY")"); (( 8#$m & 8#002 )) && return 0
  is_pkg_file "$REPLY" && return 1
  [[ $APP_OS == freebsd && $REPLY =~ ^/(usr/)?(bin|sbin|libexec)/ ]] && return 1   # a base system from sets is in no package list
  return 0
}
# app_edit for lines with passwords in them: it does not show what was there.
bsd_media_edit() { # FILE "why" FUNCTION [ARGS]
  local w t; [[ -e $1 ]] || return 0
  _app_stage "$1" || return 1; w=$REPLY; t=$(mktemp "$_APP_T/x.XXXXXX") || return 1
  "$3" "$w" "${@:4}" >"$t" 2>>"$CP_LOG" && [[ -s $t ]] || { rm -f "$t"; _app_cannot "$1: $2"; return 1; }
  _app_same "$t" "$w" && { rm -f "$t"; return 0; }
  put_back "$t" "$w" || { _app_cannot "$1: $2"; return 1; }
  _app_rec "$1: $2" bsd_media_edit "$@"
}

# Rights of folders and files the program itself writes: only the bits that are too many go, owner and group stay.
bsd_media_chmod() { chmod "$2" "$1"; }
bsd_media_unchmod() { chmod "${2//-/+}" "$1"; }
bsd_media_mode() { # PATH MASK "why": MASK 022 (nobody else writes) or 007 / 077 (others stay out)
  local p m b s="" n=""; p=$(_app_real "$1"); [[ -e $p ]] || return 0
  is_protected_path "$p" && return 0
  [[ -d $p ]] && _app_shared "$p" && return 0
  m=$(_app_fmode "$p"); b=$(( 8#$m & 8#$2 )); (( b )) || return 0
  (( b & 8#040 )) && n+=r; (( b & 8#020 )) && n+=w; (( b & 8#010 )) && n+=x; [[ -n $n ]] && s="g-$n"; n=""
  (( b & 4 )) && n+=r; (( b & 2 )) && n+=w; (( b & 1 )) && n+=x; [[ -n $n ]] && s+="${s:+,}o-$n"
  app_do "$p: mode $m, $s ($3)" bsd_media_chmod bsd_media_unchmod "$p" "$s"
}
bsd_media_may() { # ACCOUNT 4|2|1 PATH: may it read, write or enter it as root, owner, group or because everybody may?
  local m p; bsd_media_root "$1" && return 0; p=$(_app_real "$3"); m=$(_app_fmode "$p")
  [[ $(_app_fowner "$p") == "$1" ]] && { (( 8#$m & $2 * 64 )); return; }
  [[ " $(id -nG "$1" 2>/dev/null) " == *" $(_app_fgroup "$p") "* ]] && { (( 8#$m & $2 * 8 )); return; }
  (( 8#$m & $2 ))
}
bsd_media_reads() { bsd_media_may "$1" 4 "$2"; }   # ACCOUNT FILE
bsd_media_reach() { # ACCOUNT PATH [4|2]: 0 when it may enter every folder on the way and read (write) PATH; else what is in the way in REPLY
  local p d; bsd_media_root "$1" && return 0; p=$(_app_real "$2"); d=${p%/*}
  while [[ -n $d ]]; do bsd_media_may "$1" 1 "$d" || { REPLY=$d; return 1; }; d=${d%/*}; done
  REPLY=$p; [[ -d $p ]] && ! bsd_media_may "$1" 1 "$p" && return 1
  [[ -z ${3-4} ]] || bsd_media_may "$1" "${3-4}" "$p"
}
# A folder the service writes to: others lose their rights (MASK as in bsd_media_mode), the service keeps its own. One that
# belongs to its group stays open to that group; one of root's that it can only use because everybody may becomes its own.
bsd_media_writes() { # FOLDER|FILE ACCOUNT MASK "why"
  local p m=$3; p=$(_app_real "$1"); [[ -e $p ]] || return 0
  if ! bsd_media_root "$2" && id "$2" >/dev/null 2>&1 && [[ $(_app_fowner "$p") != "$2" && " ${_APP_DO[*]} " != *" _app_chown $2 "*"$p "* ]]; then
    if [[ " $(id -nG "$2") " == *" $(_app_fgroup "$p") "* ]]; then m=00${3: -1}
    elif (( 8#$(_app_fmode "$p") & 2 )); then
      [[ $(_app_fowner "$p") == root ]] || { _app_shared "$p" || report "$APP_TITLE: everybody may write to $p, which is $(_app_fowner "$p")'s - give it to $2 and take that right away"; return 0; }
      bsd_media_own "$2" "$p"
    else m=022; fi   # it reads there like everybody
  fi
  bsd_media_mode "$p" "$m" "$4"
}
bsd_media_state() { bsd_media_writes "$1" "$2" 027 "$3"; }   # FOLDER ACCOUNT "why"
bsd_media_grant() { chgrp "$2" "$3" && chmod g+r "$3"; }                 # mode group file old-group
bsd_media_ungrant() { chgrp "$4" "$3"; chmod "$1" "$3"; }
bsd_media_read() { # FILE ACCOUNT "why": the account's group may read it, when the account cannot
  local f; f=$(_app_real "$1"); [[ -f $f ]] && ! bsd_media_reads "$2" "$f" || return 0
  app_do "$f: group $(id -gn "$2") may read it ($3)" bsd_media_grant bsd_media_ungrant "$(_app_fmode "$f")" "$(id -gn "$2")" "$f" "$(_app_fgroup "$f")"
}
bsd_media_own() { # ACCOUNT PATH...: what root wrote there while the service ran as root goes to ACCOUNT
  local a=$1 d l=(); shift; id "$a" >/dev/null 2>&1 || return 0
  for d; do [[ -e $d ]] || continue; [[ -d $d ]] && _app_shared "$d" && continue
    [[ -n $(find -H "$d" -user root 2>/dev/null | head -1) ]] && l+=("$d"); done
  (( ${#l[@]} )) && app_do "root's files in ${l[*]} go to $a" _app_chown - "$a" "${l[@]}"; return 0
}
bsd_media_conf() { # FILE ACCOUNT "why": a settings file with passwords, and its folder
  app_secret "$1" "$2" "$3"; bsd_media_mode "${1%/*}" 022 "only its owner puts settings there"
}
# The settings of another service that name FILE and are not in this program's FOLDER. Those that read their keys as root do not count.
bsd_media_users_of() { # FOLDER FILE...
  local d=$1 f x a=(); shift; for x; do a+=(-e "$x"); done
  while IFS= read -r f; do
    case $f in "$d"/*|*.sample|*.orig|*.bak|*~|*/nginx/*|*/apache2[0-9]*/*|*/apache2/*|*/postfix/*|*/dovecot/*|*/lighttpd/*|*/stunnel/*|*/haproxy*|*/letsencrypt/*) continue ;; esac
    grep -F "${a[@]}" "$f" | grep -qvE '^[[:space:]]*(#|;|--|//)' && { echo "$f"; return 0; }
  done < <(grep -rsFlI "${a[@]}" "$APP_ETC" 2>/dev/null)
}
bsd_media_confdir() { # FOLDER ACCOUNT FILE...: the folder of the settings; when the service writes one of FILE there, it keeps its right to
  local d=$1 a=$2 f g=022; shift 2
  for f; do [[ $f == "$d"/* ]] || continue
    if ! bsd_media_may "$a" 2 "$d" || bsd_media_root "$a" || [[ $(_app_fowner "$(_app_real "$d")") == "$a" ]]; then continue
    elif [[ " $(id -nG "$a" 2>/dev/null) " == *" $(_app_fgroup "$(_app_real "$d")") "* ]]; then g=002
    else report "$APP_TITLE: everybody may write to $d, and the service needs that for $f - move that file to a folder of the service, then make $d mode 755"; return 0; fi
  done
  bsd_media_mode "$d" "$g" "only its owner puts settings there"
}
# A private key. When another service reads it through a group of its own, that group stays; when one reads it because
# everybody may, closing it would stop that one.
bsd_media_key() { # FILE ACCOUNT FOLDER-OF-ITS-SETTINGS
  local f m o g x; f=$(_app_real "$1"); [[ -f $f ]] || return 0
  read -r m o g <<<"$(_app_perm_now "$f")"; (( 8#$m & 8#027 )) || return 0
  if (( 8#$m & 4 )) && x=$(bsd_media_users_of "$3" "$1" "$f") && [[ -n $x ]]; then
    report "$APP_TITLE: everybody can read the private key $f, and $x uses it too - put the accounts of both into one group, give the key to that group and make it mode 640"; return 0; fi
  if [[ $g == @(root|wheel|operator|staff|users|nogroup|nobody) || " $(id -nG "$2" 2>/dev/null) " == *" $g "* ]] || bsd_media_root "$2"; then
    app_secret "$f" "$2" "a private key"
  elif (( 8#$m & 8#007 )); then
    if [[ $o == "$2" ]]; then bsd_media_mode "$f" 027 "a private key"
    else report "$APP_TITLE: everybody can read the private key $f, and group $g is not $2's - make it mode 640 and put $2 into that group"; fi
  fi
}

# app_commit for a program whose port has no rc.d script: nobody restarts it, so the settings only count after the next start.
bsd_media_commit() { # PROGRAM [app_commit options]
  local n=${#_APP_OP[@]} p=$1; shift
  app_commit "$@" || return; (( n )) && is_apply && [[ -z $APP_UNIT && ${!APP_SWITCH:-yes} != [Nn][Oo] ]] && pgrep -x "$p" >/dev/null 2>&1 &&
    end_warn "$APP_TITLE is running, but no rc.d script starts it: end $p and start it again the way it was started, or the new settings do not count"
  return 0
}

# ---------- Prosody (XMPP) ----------
# prosody.cfg.lua and the files it includes. Changes: what prosody_stream does on Linux (no accounts made from a chat
# client, encrypted links to clients and servers, no password over an open link); no login module that lets everybody in or
# stores passwords as text (stored ones keep working, they are hashed at the next login), TLS 1.2, not root, a log, a rate
# limit when there is none, no open console port, keys and stored accounts closed to others.
# Reported: servers whose certificate is not checked, weak component passwords, module folders others can write to.
app_opt PROSODY_REGISTRATION "no"        # "yes": people may create their own accounts from a chat client
app_opt PROSODY_ANONYMOUS "no"           # "yes": guests without an account may log in (authentication = "anonymous")
app_register prosody "Prosody" have="prosody /usr/local/bin/prosody" rc="prosody" names="xmpp jabber" os=freebsd

prosody_files() { # FILE -> it and the files of its Include lines
  local p f; echo "$1"
  while IFS= read -r p; do [[ $p == /* ]] || p=${1%/*}/$p; for f in $p; do [[ -f $f ]] && echo "$f"; done
  done < <(prosody_active "$1" | sed -nE 's/^[[:space:]]*Include[[:space:]]*\(?[[:space:]]*"([^"]+)".*/\1/p')
}
prosody_val() { prosody_active "${prosody_all[@]}" | sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*(.*)/\1/p" | sed -E 's/[[:space:];]+$//' | tail -1; }
prosody_more() { # FILE main|part GUESTS-KEEP LIMITS(yes: module and numbers, block: the numbers) LOG(yes: add one)
  awk -v main="$2" -v guests="$3" -v limits="$4" -v addlog="$5" '
    function out(s) { L2[++m] = s }
    function host(l) { return l ~ /^[ \t]*(VirtualHost|Component)[ \t(]/ }
    { L[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) {
        l = L[i]
        if (blk) { if (l ~ /\]\]/) blk = 0; out(l); continue }
        if (l ~ /^[ \t]*--\[\[/) { if (l !~ /\]\]/) blk = 1; out(l); continue }
        if (l ~ /^[ \t]*--/) { out(l); continue }
        if (!first && host(l)) { first = 1; out("\001") }
        if (l ~ /^[ \t]*authentication[ \t]*=[ \t]*["\047](insecure|internal_plain)["\047]/ || (guests != "yes" && l ~ /^[ \t]*authentication[ \t]*=[ \t]*["\047]anonymous["\047]/)) sub(/["\047][a-z_]+["\047]/, "\"internal_hashed\"", l)
        if (l ~ /^[ \t]*run_as_root[ \t]*=[ \t]*true/) sub(/true/, "false", l)
        if (l ~ /(^|[^A-Za-z_])protocol[ \t]*=[ \t]*["\047](sslv2|sslv3|sslv23|tlsv1|tlsv1_1)[+]?["\047]/) sub(/["\047](sslv2|sslv3|sslv23|tlsv1|tlsv1_1)[+]?["\047]/, "\"tlsv1_2+\"", l)
        if (l ~ /^[ \t]*tls_profile[ \t]*=[ \t]*["\047](old|legacy)["\047]/) sub(/["\047](old|legacy)["\047]/, "\"intermediate\"", l)
        if (l ~ /^[ \t]*console_interfaces?[ \t]*=/) { t = l; sub(/--.*/, "", t); gsub(/["\047](127\.0\.0\.1|::1|localhost|loopback)["\047]/, "", t)
          if (t ~ /["\047]/ && (t !~ /[{]/ || t ~ /[}]/)) { out("-- disabled by cp scripts (a console without a password, open to the network): " l); continue } }
        if (l ~ /^[ \t]*(openmetrics|statistics)_allow_cidrs?[ \t]*=.*\/0["\047]/ && (l !~ /[{]/ || l ~ /[}]/)) { out("-- disabled by cp scripts (figures for every address): " l); continue }
        if (l ~ /^[ \t]*log[ \t]*=/) {
          r = l; sub(/^[^=]*=[ \t]*/, "", r)
          if (r ~ /^(nil|["\047]\/dev\/null["\047]|[{][ \t]*[}])[ \t]*;?[ \t]*(--.*)?$/) { ind = l; sub(/[^ \t].*$/, "", ind); out(ind "-- cp scripts: logging was off"); l = ind "log = \"*syslog\";" }
          else if (r ~ /^[{]/ && r !~ /[}]/) { e = 0; for (j = i + 1; j <= NR && L[j] !~ /^[ \t]*[}]/; j++) if (L[j] !~ /^[ \t]*(--|$)/) e = 1
            if (!e && r ~ /^[{][ \t]*(--.*)?$/) { out(l); out("\t-- cp scripts: logging was off"); l = "\tinfo = \"*syslog\";" }
            inlog = 1 }
          gsub(/["\047]\/dev\/null["\047]/, "\"*syslog\"", l) }
        else if (inlog) { if (l ~ /^[ \t]*[}]/) inlog = 0; else gsub(/["\047]\/dev\/null["\047]/, "\"*syslog\"", l) }
        if (limits == "yes" && !mod && !first && l ~ /^[ \t]*modules_enabled[ \t]*=[ \t]*[{]/) { mod = 1; sub(/[{]/, "{\n\t\t-- cp scripts: added\n\t\t\"limits\";\n", l); sub(/\n$/, "", l) }
        out(l) }
      add = ""
      if (main == "main" && addlog == "yes") add = add "-- cp scripts: added\nlog = \"*syslog\";\n"
      if (main == "main" && (limits == "block" || mod)) add = add "-- cp scripts: added\nlimits = { c2s = { rate = \"10kb/s\"; }; s2sin = { rate = \"30kb/s\"; }; }\n"
      for (i = 1; i <= m; i++) { if (L2[i] == "\001") { printf "%s", add; add = "" } else print L2[i] }
      printf "%s", add }' "$1"
}
# prosodyctl also ends with an error for advice about DNS; only settings it cannot read count.
prosody_loads() { command -v prosodyctl >/dev/null || return 0; ! prosodyctl --config "$prosody_conf" check config 2>&1 | grep -iE "couldn't load|syntax error|unexpected symbol|error loading|expected near"; }

prosody_harden() {
  local f k v acct=prosody text lim=no log=no kind guests=${PROSODY_ANONYMOUS,,} dir cert=yes jitsi=""
  prosody_conf=$(app_file "$APP_ETC/prosody/prosody.cfg.lua" "$APP_ETC/prosody.cfg.lua") || { report "$APP_TITLE: no settings file found"; return 0; }
  mapfile -t prosody_all < <(prosody_files "$prosody_conf" | awk '!s[$0]++')
  text=$(prosody_active "${prosody_all[@]}")
  v=$(bsd_media_rc prosody_user) && ! bsd_media_root "$v" && [[ -n $v ]] && id "$v" >/dev/null 2>&1 && acct=$v
  app_user "$acct" "the chat server needs no root rights" own="/var/db/prosody /var/run/prosody /var/log/prosody"
  # Jitsi Meet lets its guests in this way on purpose, and passes much through a few connections.
  grep -qiE 'jitsi|jicofo|"focus[.@]' <<<"$text" && jitsi=1
  if [[ -n $jitsi && $guests != yes ]] && grep -qE '"anonymous"' <<<"$text"; then guests=yes; report "$APP_TITLE: guests need no account (authentication = \"anonymous\"), kept because Jitsi Meet is set up here - check the README"; fi
  grep -qE '^[[:space:]]*limits[[:space:]]*=' <<<"$text" || lim=yes
  [[ $lim == yes ]] && grep -qE '"limits"' <<<"$text" && lim=block   # the module is on, but has nothing to go by
  [[ -n $jitsi ]] && lim=no
  if grep -qE '^[[:space:]]*[cs]2s_require_encryption[[:space:]]*=[[:space:]]*false' <<<"$text" && ! prosody_cert "$prosody_conf" "${prosody_all[@]}"; then
    cert=no; report "$APP_TITLE: links may stay unencrypted (c2s_require_encryption, s2s_require_encryption), because there is no certificate yet and nobody could log in - get one ('prosodyctl cert generate NAME' makes one), then run this again"; fi
  grep -qE '^[[:space:]]*authentication[[:space:]]*=[[:space:]]*"insecure"' <<<"$text" && end_warn "$APP_TITLE let everybody in with any password (authentication = \"insecure\"): people without a password of their own need one now (prosodyctl passwd NAME@HOST)"
  grep -qE '^[[:space:]]*log[[:space:]]*=' <<<"$text" || log=yes
  for f in "${prosody_all[@]}"; do
    kind=""; [[ $f == "$prosody_conf" ]] && kind=main
    app_edit "$f" "no sign-up from a client, encrypted links, no plain-text passwords (PROSODY_REGISTRATION)" prosody_stream "$kind" "$cert"
    app_edit "$f" "accounts with hashed passwords, TLS 1.2, not root, a log, a rate limit, no open console" prosody_more "${kind:-part}" "$guests" "$lim" "$log"
    bsd_media_conf "$f" "$acct" "it can hold passwords of components and databases"
  done
  dir=${prosody_conf%/*}
  while IFS= read -r k; do [[ $k == /* ]] || k=$dir/$k; bsd_media_key "$k" "$acct" "$dir"
  done < <({ grep -oE '(^|[^A-Za-z_])key[[:space:]]*=[[:space:]]*"[^"]+"' <<<"$text" | sed -E 's/.*"([^"]+)".*/\1/'; ls "$dir"/certs/*.key 2>/dev/null; } | sort -u)
  v=$(prosody_val data_path); v=${v#\"}; v=${v%%\"*}; bsd_media_state "${v:-/var/db/prosody}" "$acct" "the accounts and messages are in it"
  bsd_media_writes /var/log/prosody "$acct" 022 "only the server writes its log"
  [[ $(prosody_val s2s_secure_auth) == false* ]] && report "$APP_TITLE: s2s_secure_auth = false: other chat servers are believed without a valid certificate - set it to true when the README does not name one with a certificate of its own making"
  while IFS= read -r v; do app_weak_password "$v" prosody secret && report "$APP_TITLE: a component_secret is weak - change it here and in the component"; done < <(sed -nE 's/^[[:space:]]*component_secret[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' <<<"$text")
  while IFS= read -r v; do [[ -d $v ]] || continue; (( 8#$(_app_fmode "$v") & 8#022 )) && bsd_media_mode "$v" 022 "modules are loaded from it"
    is_pkg_file "$(ls -d "$v"/mod_* 2>/dev/null | head -1)" || info "$APP_TITLE loads modules from $v, which no package made - look at them"
  done < <(grep -E '^[[:space:]]*plugin_paths[[:space:]]*=' <<<"$text" | grep -oE '"[^"]+"' | tr -d '"')
  v=$(grep -E '^[[:space:]]*admins[[:space:]]*=' <<<"$text" | grep -oE '"[^"]+@[^"]+"' | tr -d '"' | paste -sd' ' -); [[ -n $v ]] && info "$APP_TITLE administrators: $v - only those the README names should be there"
  app_commit check="prosody_loads" done="no sign-up from clients, encrypted links, hashed passwords, own account, a log, keys private"
}

# ---------- Murmur (Mumble server) ----------
# The port mumble-server: /usr/local/etc/mumble/mumble-server.ini, rc.d mumble_server, account mumble-server; the older port
# murmur: murmur.ini, murmur, murmur. Changes: what murmur_stream does on Linux (no ping answers, user and message limits,
# the control interface on this machine with a write secret, no public listing, repeated failures banned); no version
# sent to clients, no unlimited messages or channels, no weak ciphers or old password hashes, its own account, a log, settings
# (they hold passwords) and data closed to others. Reported: no server password, a D-Bus control interface.
app_opt MURMUR_USERS ""                  # the most users at a time the README allows
app_opt MURMUR_REGISTER "no"             # "yes": the README wants the server on Mumble's public list
app_register murmur "Murmur (Mumble server)" have="mumble-server murmurd /usr/local/bin/mumble-server /usr/local/sbin/murmurd" rc="mumble_server murmur" names="mumble mumble-server mumble_server murmurd" os=freebsd

murmur_harden() {
  local conf acct db log secret v
  conf=$(app_file "$APP_ETC/mumble/mumble-server.ini" "$APP_ETC/mumble-server.ini" "$APP_ETC/murmur.ini" "$APP_ETC/murmur/murmur.ini") || { report "$APP_TITLE: no settings file found"; return 0; }
  acct=mumble-server; [[ $conf == */murmur.ini ]] && acct=murmur
  id "$acct" >/dev/null 2>&1 || acct=$([[ $acct == murmur ]] && echo mumble-server || echo murmur)
  db=/var/db/$acct; log=/var/log/$acct
  app_user "$acct" "the voice server needs no root rights" own="$db $log /var/run/$acct"
  secret=$(app_get ini "$conf" icesecretwrite) || secret=""
  [[ -z $secret ]] && app_get ini "$conf" ice >/dev/null && secret=$(app_password "Mumble control interface (icesecretwrite)")
  app_edit "$conf" "no ping answers, limits, control interface local with a secret, no public listing, bans on (MURMUR_USERS, MURMUR_REGISTER)" murmur_stream "$secret"
  app_set ini "$conf" uname "$acct" "gives up root" ok='!~^(root|0|toor)$' unset=ok
  app_set ini "$conf" sendversion false "clients are not told the version and the operating system"
  app_set ini "$conf" textmessagelength 5000 "no messages without a limit" ok='~^[1-9]' unset=ok
  app_set ini "$conf" imagemessagelength 131072 "no pictures without a limit" ok='~^[1-9]' unset=ok
  app_set ini "$conf" channelcountlimit 1000 "nobody fills the server with channels" ok='~^[1-9]' unset=ok
  app_set ini "$conf" channelnestinglimit 10 "nobody fills the server with channels" ok='~^[1-9]' unset=ok
  app_set ini "$conf" legacypasswordhash false "passwords are stored with a strong hash" unset=ok
  app_set ini "$conf" logdays 31 "the log of the server is kept" ok='!~^-' unset=ok
  app_set ini "$conf" logfile "$log/$acct.log" "logging was off" ok='~^[^/]|^/[^d]|^/d[^e]' unset=ok
  app_drop ini "$conf" sslCiphers "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|complementofall|null|enull|anull|adh|aecdh|export|exp|low|rc4|des|3des|md5)(:|$|[+])|(rc4|des-cbc|null)-'
  [[ -n $(app_get ini "$conf" dbus) ]] && report "$APP_TITLE: dbus= gives programs on this machine the control interface without a secret - comment it out in $conf when nothing uses it"
  v=$(app_get ini "$conf" serverpassword) || v=""
  if [[ -z $v ]]; then info "$APP_TITLE: anybody who can reach it may join (serverpassword is empty) - set it when the README asks for a password"
  elif app_weak_password "$v" mumble murmur; then report "$APP_TITLE: the server password (serverpassword) is weak - every user has to be told a new one"; fi
  bsd_media_conf "$conf" "$acct" "it holds the server password and the control secret"
  bsd_media_state "$db" "$acct" "accounts and certificates are in it"; bsd_media_writes "$log" "$acct" 022 "only the server writes its log"
  v=$(app_get ini "$conf" sslKey) && [[ $v == /* ]] && bsd_media_key "$v" "$acct" "${conf%/*}"
  app_commit done="no ping answers or version, limits, control interface local, own account, settings private"
}

# ---------- BitlBee (chat gateway) ----------
# /usr/local/etc/bitlbee/bitlbee.conf, accounts in /var/db/bitlbee. Changes: what bitlbee_stream does on Linux (own account, no
# operator password as plain text, no Proxy unless BITLBEE_PROXY="yes", AuthMode Open replaced by BITLBEE_AUTHMODE), quiet
# clients are dropped again, settings and saved accounts closed to others. Reported: AuthMode Open, a weak AuthPassword.
app_opt BITLBEE_AUTHMODE ""              # the README's AuthMode: Registered or Closed; replaces Open
app_opt BITLBEE_PROXY "no"               # "yes": the README wants the gateway to use its Proxy
app_register bitlbee "BitlBee" have="bitlbee /usr/local/sbin/bitlbee" rc="bitlbee" names="irc-gateway" os=freebsd

bitlbee_harden() {
  local conf v acct=bitlbee dir f
  conf=$(bsd_media_rc bitlbee_config) || conf=""; [[ -f $conf ]] || conf=$(app_file "$APP_ETC/bitlbee/bitlbee.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  v=$(bsd_media_rc bitlbee_user) && [[ -n $v ]] && ! bsd_media_root "$v" && id "$v" >/dev/null 2>&1 && acct=$v
  dir=$(app_get ini "$conf" '[settings]ConfigDir') || dir=/var/db/bitlbee
  app_user "$acct" "the gateway needs no root rights" own="$dir"
  v=$BITLBEE_AUTHMODE; [[ -z $v || ${v,,} == @(registered|closed) ]] || { report "$APP_TITLE: BITLBEE_AUTHMODE=\"$v\" is not Registered or Closed - not used"; v=""; }
  app_edit "$conf" "own account, no operator password as plain text, no Proxy (BITLBEE_PROXY), AuthMode (BITLBEE_AUTHMODE)" bitlbee_stream "$(id "$acct" >/dev/null 2>&1 && echo "$acct")" "$v" "${BITLBEE_PROXY,,}"
  app_set ini "$conf" '[settings]PingInterval' 180 "a client that is gone is noticed" ok='~^[1-9]' unset=ok
  app_set ini "$conf" '[settings]PingTimeOut' 300 "a client that is gone is dropped" ok='~^[1-9]' unset=ok
  v=$(app_get ini "$conf" '[settings]AuthMode') || v=Open
  [[ ${v,,} == open ]] && report "$APP_TITLE: AuthMode = Open lets everybody who reaches it use the gateway - set BITLBEE_AUTHMODE (Registered or Closed) to what the README says"
  v=$(app_get ini "$conf" '[settings]AuthPassword') && [[ -n $v && $v != md5:* ]] && app_weak_password "$v" bitlbee itllbebitlbee && report "$APP_TITLE: AuthPassword is weak - users have to be told a new one (bitlbee -x hash PASSWORD makes the md5: form)"
  bsd_media_conf "$conf" "$acct" "it can hold passwords"
  # The port makes no such folder; one of root's that everybody may use must become the gateway's before it is closed.
  bsd_media_own "$acct" "$dir"
  bsd_media_writes "$dir" "$acct" 077 "saved chat accounts"
  for f in "$dir"/*.xml; do [[ -f $f && $(_app_fowner "$f") == @("$acct"|root) ]] && bsd_media_mode "$f" 077 "saved chat accounts"; done
  app_commit done="own account, no plain operator password, no proxy, settings and saved accounts private"
}

# ---------- uhub (ADC chat hub) ----------
# uhub.conf, its account list and its plugins. Changes: no version and system in the banner, limits against floods and for the
# number of users when there are none, TLS 1.2, no plugin from no package (MEDIA_PROGRAMS_KEEP), no figures page without a token,
# its own account and a log on FreeBSD's command line, settings and passwords closed to others.
# Reported: guests, TLS that is not required, weak passwords of operators, links to other hubs, root as the account on Linux.
app_register uhub "uhub (ADC hub)" have="uhub" unit="uhub" rc="uhub" names="adc adc-hub dc-hub"

uhub_plugins() { # FILE BAD-PLUGIN...: their lines off
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") bad[b[i]] = 1 }
    tolower($1) == "plugin" { p = $2; gsub(/"/, "", p); if (p in bad) { print "# disabled by cp scripts (a plugin from no package): " $0; next } } { print }' "$f"
}
uhub_weak() { # FILE: accounts with a weak password; "user_op name:password" in the hub's own list, "op name password" in mod_auth_simple's
  local k n p; while IFS=$'\t' read -r k n p; do app_weak_password "$p" "$n" && report "$APP_TITLE: $k '$n' has a weak password in $1"
  done < <(awk 'tolower($1) ~ /^(user_|bot|ubot|opbot|opubot|link)/ && (i = index($2, ":")) { print $1 "\t" substr($2, 1, i - 1) "\t" substr($2, i + 1); next }
    tolower($1) ~ /^(admin|super|op|operator|user|reg)$/ && NF > 2 { gsub(/"/, ""); print $1 "\t" $2 "\t" $3 }' "$1"); return 0
}
uhub_harden() {
  local conf acct=root v f p bad=() dbs=()
  conf=$(app_arg_get "$([[ $APP_OS == freebsd ]] && echo rc:uhub_flags || echo unit)" -c) && [[ -f $conf ]] || conf=$(app_file "$APP_ETC/uhub/uhub.conf" "$APP_ETC/uhub.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  id uhub >/dev/null 2>&1 && acct=uhub
  if [[ $APP_OS == freebsd && $acct == uhub && -n $(bsd_media_rc uhub_flags) ]]; then   # set by hand: without the options of the rc.d script it is root's and logs nowhere
    v=$(app_arg_get rc:uhub_flags -u) || v=root
    if bsd_media_root "$v"; then
      app_together
      app_arg rc:uhub_flags -u uhub "the hub needs no root rights"; app_arg rc:uhub_flags -g uhub "the hub needs no rights of root's group"
      app_apart
    fi
    app_arg_get rc:uhub_flags -L >/dev/null || app_arg_get rc:uhub_flags -l >/dev/null || app_arg rc:uhub_flags -L - "logging was off"
    app_arg_drop rc:uhub_flags -q "logging was off"
  elif [[ $APP_OS == linux ]]; then
    [[ $acct == uhub ]] && app_user uhub "the hub needs no root rights" own="/var/log/uhub /var/run/uhub"
    v=""; [[ -n $APP_UNIT ]] && { v=$(app_arg_get unit -u) || v=$(_app_prop_get "$APP_UNIT" "[Service]User"); }
    if [[ -n $v ]] && ! bsd_media_root "$v"; then acct=$v; else acct=root; report "$APP_TITLE runs as root: Debian's start script names no account - a systemd unit with User= (or uhub -u ACCOUNT -g GROUP) and an account of its own fix that"; fi
  fi
  app_set eq "$conf" show_banner 0 "the version is not sent to everybody" ok='~^(no|false|off)$'
  app_set eq "$conf" show_banner_sys_info 0 "the operating system is not sent to everybody" ok='~^(no|false|off)$'
  app_set eq "$conf" max_users 500 "no number of users without a limit" ok='~^[1-9]' unset=ok
  app_together   # the numbers only count with an interval
  app_set eq "$conf" flood_ctl_interval 5 "limits against floods" ok='~^[1-9]'
  for v in chat:3 connect:20 search:1 update:2 extras:5; do app_set eq "$conf" "flood_ctl_${v%:*}" "${v#*:}" "limits against floods" ok='~^[1-9]'; done
  app_apart
  app_set eq "$conf" tls_version 1.2 "no old TLS versions" ok='~^1[.][23]$' unset=ok
  app_drop eq "$conf" tls_ciphersuite "allows ciphers without encryption or with broken ones" if='(^|:)"?[+]?(all|null|enull|anull|adh|aecdh|export|exp|low|rc4|des|md5)(:|$|"|[+])'
  v=$(app_get eq "$conf" metrics_token) || v=""
  [[ -z $v ]] && app_set eq "$conf" metrics_enable 0 "figures for everybody (set metrics_token when the README wants them)" ok='~^(no|false|off)$' unset=ok
  [[ $(app_get eq "$conf" tls_enable) == @(1|yes|true|on) && $(app_get eq "$conf" tls_require) != @(1|yes|true|on) ]] && report "$APP_TITLE: TLS is offered but not required - set tls_require=1 when every client can use adcs://"
  [[ $(app_get eq "$conf" registered_users_only) == @(1|yes|true|on) ]] || info "$APP_TITLE: guests without an account may enter (registered_users_only) - set it to 1 when the README names registered users only"
  v=$(app_get eq "$conf" link_peer) && [[ -n $v ]] && report "$APP_TITLE: it is linked to another hub ($v) - take link_peer out when the README does not name it"
  v=$(app_get eq "$conf" tls_private_key) && [[ -n $v ]] && bsd_media_key "$v" "$acct" "${conf%/*}"
  f=$(app_get eq "$conf" file_acl) || f=""
  if [[ -n $f && -f $f ]]; then
    uhub_weak "$f"
    app_secret "$f" "$acct" "passwords of the hub's users"
  fi
  f=$(app_get eq "$conf" file_plugins) || f=""
  if [[ -n $f && -f $f ]]; then
    while IFS= read -r p; do bsd_media_foreign "$p" && bad+=("$p"); done < <(awk 'tolower($1) == "plugin" { gsub(/"/, "", $2); print $2 }' "$f")
    (( ${#bad[@]} )) && app_edit "$f" "plugins from no package: ${bad[*]}" uhub_plugins "${bad[@]}"
    while IFS= read -r p; do [[ -f $p ]] || continue; [[ $p == *.db ]] || uhub_weak "$p"
      # The hub writes new accounts into its database itself.
      if [[ $(_app_fowner "$p") == "$acct" || $p == *.db ]] && bsd_media_may "$acct" 2 "$p"; then dbs+=("$p"); bsd_media_writes "$p" "$acct" 077 "passwords of the hub's users"; else app_secret "$p" "$acct" "passwords of the hub's users"; fi
    done < <(grep -E '^[[:space:]]*plugin[[:space:]].*mod_auth' "$f" | sed -nE 's/.*[" ]file=([^" ]+).*/\1/p')
    app_nowrite "$f" "programs are loaded from it"
  fi
  app_secret "$conf" "$acct" "it can hold passwords"; bsd_media_confdir "${conf%/*}" "$acct" "${dbs[@]}"
  app_commit check="uhub -C -c $conf" done="no version in the banner, limits, TLS 1.2, plugins from packages, settings private"
}

# ---------- MPD (Music Player Daemon, the port musicpd) ----------
# /usr/local/etc/musicpd.conf, account mpd, state in /var/mpd. Changes: what mpd_conf_stream does on Linux (no files outside the
# music folder through links, no announcement on the network, a connection limit, own account, read-only rights without the
# password), a log, no sound output that is piped into a program from no package, settings closed to others.
# Reported: everybody may control it, weak passwords.
app_opt MPD_MAX_CONNECTIONS ""           # the README's connection limit; empty: only a limit above 100 comes down
app_opt MPD_DEFAULT_PERMISSIONS ""       # rights of clients without the password; empty: read
app_register mpd "MPD (musicpd)" have="musicpd /usr/local/bin/musicpd /usr/local/bin/mpd" rc="musicpd" names="musicpd mpd music-player-daemon" os=freebsd

mpd_files() { # FILE -> it and the files of its include lines
  local p f; echo "$1"
  while IFS= read -r p; do [[ $p == /* ]] || p=${1%/*}/$p; for f in $p; do [[ -f $f ]] && echo "$f"; done
  done < <(sed -nE 's/^[[:space:]]*include(_optional)?[[:space:]]+"([^"]+)".*/\2/p' "$1")
}
mpd_top() { # FILE...: the active lines outside of blocks (an output has a "user" and a "password" of its own)
  awk 'FNR == 1 { b = 0 } /^[ \t]*(#|$)/ { next } b { if ($0 ~ /^[ \t]*\}/) b = 0; next } /^[ \t]*[a-z_]+[ \t]*\{/ { b = 1; next } { sub(/^[ \t]+/, ""); print }' "$@"
}
mpd_vals() { sed -nE "s/^$1[[:space:]]+\"([^\"]*)\".*/\1/p"; }   # KEY: its values in the lines of mpd_top
mpd_more() { # FILE BAD-COMMAND...: logging on; an audio_output block with one of the commands off
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") bad[b[i]] = 1 }
    function val(l) { return match(l, /"[^"]*"/) ? substr(l, RSTART + 1, RLENGTH - 2) : "" }
    function put(  i) { for (i = 1; i <= nb; i++) print ((off && B[i] !~ /^[ \t]*(#|$)/) ? "# disabled by cp scripts (sound goes into a program from no package): " : "") B[i]; nb = off = 0 }
    inb { B[++nb] = $0; if ($0 ~ /^[ \t]*command[ \t]/ && (val($0) in bad)) off = 1; if ($0 ~ /^[ \t]*\}/) { inb = 0; put() } next }
    /^[ \t]*[a-z_]+[ \t]*\{[ \t]*(#.*)?$/ { inb = 1; B[++nb] = $0; next }
    /^[ \t]*log_file[ \t]+"(\/dev\/null)?"/ { print "log_file \"syslog\""; next }
    { print } END { put() }' "$f"
}
# MPD has no test of its own. This is what its parser wants of a line; one it refuses would keep a running server from coming back.
mpd_loads() {
  local f; for f in "${mpd_all[@]}"; do
    awk '/^[ \t\r]*(#|$)/ { next } /^[ \t]*\}[ \t\r]*(#.*)?$/ { if (--b < 0) exit; next } /^[ \t]*[A-Za-z0-9_]+[ \t]*\{[ \t\r]*(#.*)?$/ { if (++b > 1) exit; next }
      /^[ \t]*[A-Za-z0-9_]+[ \t]+"([^"\\]|\\.)*"[ \t\r]*(#.*)?$/ { next } { b = -1; exit } END { exit b != 0 }' "$f" || { echo "$f: a line MPD cannot read"; return 1; }
  done
}
mpd_harden() {
  local conf acct l v dir bad=() open=0 f top root=0
  conf=$(app_file "$APP_ETC/musicpd.conf" "$APP_ETC/mpd.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  mapfile -t mpd_all < <(mpd_files "$conf" | awk '!s[$0]++'); top=$(mpd_top "${mpd_all[@]}")
  acct=$(mpd_vals user <<<"$top" | tail -1); v=$(bsd_media_rc musicpd_user) && [[ -n $v ]] && ! bsd_media_root "$v" && acct=$v
  if [[ -z $acct ]] || bsd_media_root "$acct"; then   # no name: it stays root, the rc.d script gives none
    root=1; acct=mpd; v=$(mpd_vals music_directory <<<"$top" | tail -1)
    if ! id mpd >/dev/null 2>&1; then acct=""; report "$APP_TITLE runs as root, there is no account mpd"
    elif [[ $v == /* && -d $v ]] && ! bsd_media_reach mpd "$v"; then acct=""; report "$APP_TITLE runs as root and stays so: its account mpd cannot read $REPLY, which the music needs - give it that right, then set user \"mpd\""; fi
  fi
  app_edit "$conf" "no links out of the music folder, no announcement, connection limit (MPD_MAX_CONNECTIONS), own account, read-only without the password (MPD_DEFAULT_PERMISSIONS)" mpd_conf_stream "$acct" "$root"
  while IFS= read -r l; do bsd_media_foreign "$l" && { bad+=("$l"); info "$APP_TITLE: an output runs $l"; }
  done < <(grep -hE '^[[:space:]]*command[[:space:]]+"' "${mpd_all[@]}" | sed -E 's/^[^"]*"([^"]*)".*/\1/')
  for f in "${mpd_all[@]}"; do app_edit "$f" "a log, no output into a program from no package (MEDIA_PROGRAMS_KEEP)" mpd_more "${bad[@]}"; done
  if ! grep -qE '^password[[:space:]]' <<<"$top"; then
    grep -qE '^bind_to_address[[:space:]]' <<<"$top" || open=1
    while read -r v; do [[ $v == /* || $v == "~"* || $v == @* ]] || bsd_media_local "$v" || open=1; done < <(mpd_vals bind_to_address <<<"$top")
    (( open )) && report "$APP_TITLE: everybody who reaches it may control it, no password is set - add password \"SECRET@read,add,control,admin\" and default_permissions \"read\" when the README names who may, or bind_to_address \"127.0.0.1\""
  else
    while IFS= read -r v; do l=${v##*@}; [[ $v == *@* ]] || l="(none named)"; app_weak_password "${v%@*}" mpd musicpd && report "$APP_TITLE: a password line with the rights '$l' has a weak password"; done < <(mpd_vals password <<<"$top")
    # The rule that adds default_permissions looks for the password in the main file.
    ! mpd_top "$conf" | grep -qE '^password[[:space:]]' && ! grep -qE '^default_permissions[[:space:]]' <<<"$top" && report "$APP_TITLE: clients without the password may do everything - add default_permissions \"read\" to $conf"
  fi
  for l in db_file log_file pid_file state_file sticker_file; do
    [[ -n $acct ]] || break
    v=$(mpd_vals "$l" <<<"$top" | tail -1); dir=${v%/*}; [[ $v == /* && -d $dir ]] || continue
    (( root )) && bsd_media_own "$acct" "$dir"   # it makes new files there, no longer as root
    bsd_media_own "$acct" "$v"; [[ $l == db_file ]] && bsd_media_writes "$dir" "$acct" 022 "only the server writes its state"
  done
  for f in "${mpd_all[@]}"; do app_secret "$f" "${acct:-root}" "it can hold passwords"; done
  app_commit check="mpd_loads" done="no links out of the music folder, no announcement, limits, own account, settings private"
}

# ---------- MiniDLNA ----------
# /usr/local/etc/minidlna.conf, account dlna (minidlna_uid in rc.conf), state in /var/db/minidlna. Changes: what minidlna_stream does
# on Linux (no links out of the media folders, not root, only the README's folders), a log, settings only root changes.
# Reported: folders that belong to the system or to people, when MINIDLNA_MEDIA_DIRS does not say which ones are wanted.
app_opt_list MINIDLNA_MEDIA_DIRS         # the folders the README lets MiniDLNA serve
app_register minidlna "MiniDLNA" have="minidlnad /usr/local/sbin/minidlnad" rc="minidlna" names="minidlnad dlna readymedia" os=freebsd

minidlna_nodir() { # FILE FOLDER...: their media_dir lines off
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") bad[b[i]] = 1 }
    /^[ \t]*media_dir[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); if (v in bad) { print "# disabled by cp scripts (a folder of the system): " $0; next } } { print }' "$f"
}
minidlna_harden() {
  local conf acct=dlna v k d db named=0 bad=() good=0
  conf=$(app_file "$APP_ETC/minidlna.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  id dlna >/dev/null 2>&1 || { acct=nobody; id minidlna >/dev/null 2>&1 && acct=minidlna; }
  db=$(app_get eq "$conf" db_dir) || db=/var/db/minidlna
  if v=$(bsd_media_rc minidlna_uid) && bsd_media_root "$v"; then
    v=""; while IFS= read -r d; do d=${d#[AVPavp],}; d=${d#[AVPavp][AVPavp],}; [[ -d $d ]] && ! bsd_media_reach "$acct" "$d" && v+=" $REPLY"
    done < <(sed -nE 's/^[[:space:]]*media_dir[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\1/p' "$conf")
    if [[ -n $v ]]; then report "$APP_TITLE runs as root (minidlna_uid) and stays so, because $acct cannot read$v - give $acct the right to read it, then run this again"
    else app_rc minidlna_uid "$acct" "the media server needs no root rights"; bsd_media_own "$acct" "$db" /var/log/minidlna.log; fi
  fi
  app_edit "$conf" "no links out of the media folders, own account, only the README's folders (MINIDLNA_MEDIA_DIRS)" minidlna_stream "$acct"
  while IFS= read -r v; do d=${v#[AVPavp],}; d=${d#[AVPavp][AVPavp],}; [[ $d == / ]] || d=${d%/}
    for k in "${MINIDLNA_MEDIA_DIRS[@]}"; do [[ $d == "${k%/}" || $d == "${k%/}"/* ]] && named=1; done
    if [[ $d =~ ^/(usr|var|home|usr/home|usr/local|var/(db|log|spool|backups))?$ || $d =~ ^/(etc|root|boot|dev|usr/local/etc|var/mail)(/.*)?$ ]]; then bad+=("$v"); else good=1; fi
  done < <(sed -nE 's/^[[:space:]]*media_dir[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\1/p' "$conf")
  if (( ${#MINIDLNA_MEDIA_DIRS[@]} )); then
    (( named )) || end_warn "$APP_TITLE: no media_dir in $conf is one of MINIDLNA_MEDIA_DIRS (${MINIDLNA_MEDIA_DIRS[*]}), so all were left - check both"
  elif (( ${#bad[@]} )); then
    if (( good )); then app_edit "$conf" "folders of the system are not handed out: ${bad[*]}" minidlna_nodir "${bad[@]}"
    else report "$APP_TITLE hands out ${bad[*]} to everybody on the network - set MINIDLNA_MEDIA_DIRS or media_dir to the README's folders"; fi
  fi
  v=$(app_get eq "$conf" log_level) && [[ ${v,,} =~ (^|=)(off|fatal)$ || ${v,,} =~ =off, ]] && app_set eq "$conf" log_level "general,artwork,database,inotify,scanner,metadata,http,ssdp,tivo=warn" "logging was off"
  app_nowrite "$conf" "it says which folders everybody may read"
  v=$(bsd_media_rc minidlna_uid) || v=$acct; bsd_media_writes "$db" "${v:-$acct}" 022 "only the server writes its state"
  app_commit done="no links out of the media folders, own account, a log"
}

# ---------- motion (camera recorder) ----------
# /usr/local/etc/motion/motion.conf and its camera files. The port has no account of its own. Changes: what motion_stream does on
# Linux (control page only on this machine and without settings, no cross-site header, digest login for the stream, no
# event program from no package, no hidden camera file), the same for the program movies are piped into, a log, no setup mode,
# settings closed to others. Reported: a live stream without a login, root as the account.
app_register motion "motion" have="motion /usr/local/bin/motion" rc="motion" os=freebsd

motion_bsd() { # FILE: motion_stream, but programs of MEDIA_PROGRAMS_KEEP stay
  local l r t p="# disabled by cp scripts (runs a program from no package): "
  t=$(mktemp "$_APP_T/motion.XXXXXX") && motion_plain "$1" >"$t" || return 1
  motion_stream "$t" | while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l == "$p"* ]]; then r=${l#"$p"}; bsd_media_foreign "$(sed -E 's/^[[:space:]]*[^[:space:]]+[[:space:]]*//' <<<"$r")" || l=$r
    elif [[ $l =~ ^[[:space:]]*(movie_)?extpipe[[:space:]=]+(.+)$ ]] && bsd_media_foreign "${BASH_REMATCH[2]}"; then l=$p$l
    elif [[ $l =~ ^[[:space:]]*(setup_mode)[[:space:]=]+(on|yes|1)[[:space:]]*$ ]]; then l="setup_mode off"
    elif [[ $l =~ ^[[:space:]]*log_level[[:space:]=]+[0-3][[:space:]]*$ ]]; then l="log_level 6"
    elif [[ $l =~ ^[[:space:]]*(log_file|logfile)[[:space:]=]+/dev/null[[:space:]]*$ ]]; then l="# disabled by cp scripts (logging was off): $l"; fi
    printf '%s\n' "$l"
  done
  rm -f "$t"
}
motion_val() { motion_plain "${motion_all[@]}" | awk -v k="$1" '!/^[ \t]*[#;]/ { l = $0; sub(/^[ \t]+/, "", l); n = l; sub(/[ \t=].*/, "", n); if (tolower(n) == k) { sub(/^[^ \t=]+[ \t=]+/, "", l); sub(/[ \t\r]+$/, "", l); v = l } } END { print v }'; }
motion_harden() {
  local conf acct=root f v d
  conf=$(app_file "$APP_ETC/motion/motion.conf" "$APP_ETC/motion.conf") || { report "$APP_TITLE: no settings file found (the port brings motion-dist.conf only)"; return 0; }
  motion_all=("$conf")
  while read -r d v; do
    if [[ $d == camera ]]; then [[ -f $v ]] && motion_all+=("$v"); else for f in "${v%/}"/*.conf; do [[ -f $f ]] && motion_all+=("$f"); done; fi
  done < <(awk '{ k = tolower($1) } k == "camera" || k == "camera_dir" || k == "thread" { print (k == "thread" ? "camera" : k), $2 }' <(motion_plain "$conf"); echo "camera_dir ${conf%/*}/conf.d")
  mapfile -t motion_all < <(printf '%s\n' "${motion_all[@]}" | awk '!s[$0]++')
  v=$(bsd_media_rc motion_user) || v=""
  if [[ -n $v ]] && ! bsd_media_root "$v" && id "$v" >/dev/null 2>&1; then acct=$v; else report "$APP_TITLE runs as root: the port has no account for it - give it one that may read the camera and write target_dir (motion_user in rc.conf)"; fi
  for f in "${motion_all[@]}"; do
    app_edit "$f" "control page local and without settings, digest login, no program from no package (MEDIA_PROGRAMS_KEEP), a log" motion_bsd
    app_secret "$f" "$acct" "it can hold the login of the camera and the stream"
  done
  bsd_media_mode "${conf%/*}" 022 "only its owner puts settings there"
  v=$(motion_val stream_localhost); [[ ${v,,} == @(off|no|0) && -z $(motion_val stream_authentication) ]] && report "$APP_TITLE: everybody who reaches port $(motion_val stream_port) sees the camera without a login - set stream_auth_method 2 and stream_authentication NAME:PASSWORD (the README's), or stream_localhost on"
  for v in "$(motion_val stream_authentication)" "$(motion_val webcontrol_authentication)"; do [[ $v == *:* ]] && app_weak_password "${v#*:}" "${v%%:*}" motion && report "$APP_TITLE: the login '${v%%:*}' for the stream or the control page has a weak password"; done
  v=$(motion_val target_dir); bsd_media_writes "$v" "$acct" 002 "only the recorder writes recordings"
  # A hidden camera file that is no longer read takes its stream's port with it.
  v=$(for f in "${motion_all[@]}"; do [[ ${f##*/} == .* && $f != "$conf" ]] && sed -nE 's/^[[:space:]]*(stream|webcontrol)_port[[:space:]=]+"?([0-9]+).*/\2/p' "$f"; done | sort -u | paste -sd' ' -)
  app_commit closes="$v" done="control page local and without settings, digest login, no unknown program, settings private"
}

# ---------- Snapcast server ----------
# /usr/local/etc/snapserver.conf. The port has neither an rc.d script nor an account. Changes: what snapserver_conf_stream does on
# Linux (control port only on this machine unless SNAPSERVER_CONTROL_ANY="yes", web pages from the package, no source that
# runs a program or takes sound from any machine), also for the [tcp-control] section of version 0.32 and later; no
# control script from no package, a log, settings only root changes. Reported: the web control page is open, root as the account.
app_opt SNAPSERVER_CONTROL_ANY "no"      # "yes": the README says other machines use the control port (1705)
app_register snapserver "Snapcast server" have="snapserver /usr/local/bin/snapserver" rc="snapserver snapcast" names="snapcast snapcast-server" os=freebsd

snapserver_more() { # FILE SCRIPT...: log on, control scripts from no package off
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n") }
    /^[ \t]*\[/ { sec = tolower($0); gsub(/[ \t\[\]]/, "", sec) }
    sec == "logging" && /^[ \t]*sink[ \t]*=[ \t]*(null|file:\/dev\/null)[ \t]*$/ { print "sink = system"; next }
    sec == "stream" && /^[ \t]*(source|stream)[ \t]*=/ { for (i = 1; i <= n; i++) if (b[i] != "" && (p = index($0, "controlscript=" b[i]))) { e = p + length("controlscript=" b[i]); $0 = substr($0, 1, p - 1) substr($0, e); gsub(/[&][&]+/, "\\&"); sub(/[?][&]/, "?"); sub(/[?&][ \t]*$/, "") } }
    { print }' "$f"
}
snapserver_ports() { sed -nE 's/^[[:space:]]*(source|stream)[[:space:]]*=[[:space:]]*tcp:\/\/([^?[:space:]]*).*/\2/p' "$1" | awk '{ print /:[0-9]+$/ ? substr($0, match($0, /[0-9]+$/)) : 4953 }' | sort -u; }
snapserver_harden() {
  local conf new=no v s bad=() dir any=${SNAPSERVER_CONTROL_ANY,,} before
  conf=$(app_file "$APP_ETC/snapserver.conf" "$APP_ETC/snapcast/snapserver.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  grep -qsE '^[[:space:]]*\[tcp-control\]' "$conf" "$conf.sample" && new=yes
  # the config opens the control port: it stays open (listen_stays, asked again by snapserver_conf_stream)
  if [[ $any != yes ]]; then v=$(app_get ini "$conf" "[$([[ $new == yes ]] && echo tcp-control || echo tcp)]port") || v=1705; listen_port_allowed "$v" && any=yes; fi
  before=${#_APP_OP[@]}
  app_edit "$conf" "control port local (SNAPSERVER_CONTROL_ANY), web pages of the package, no program or open tcp:// source" snapserver_conf_stream "$new"
  dir=$(app_get ini "$conf" '[stream]plugin_dir') || dir=/usr/local/share/snapserver/plug-ins
  while IFS= read -r s; do [[ -n $s ]] || continue; v=$s; [[ $v == /* ]] || v=$dir/$v; bsd_media_foreign "$v" && bad+=("$s")
  done < <(grep -E '^[[:space:]]*(source|stream)[[:space:]]*=' "$conf" | grep -oE 'controlscript=[^&[:space:]]+' | cut -d= -f2)
  app_edit "$conf" "a log, no control script from no package (MEDIA_PROGRAMS_KEEP)" snapserver_more "${bad[@]}"
  while IFS= read -r s; do bsd_media_foreign "$s" && report "$APP_TITLE: a source starts $s, a program from no package - look at it"
  done < <(grep -E '^[[:space:]]*(source|stream)[[:space:]]*=[[:space:]]*(librespot|airplay)://' "$conf" | sed -E 's,^[^/]*//([^?]*).*,\1,')
  v=$(app_get ini "$conf" '[server]user') || v=""; if bsd_media_root "$v"; then
    if id snapserver >/dev/null 2>&1; then app_set ini "$conf" '[server]user' snapserver "the server needs no root rights"; app_set ini "$conf" '[server]group' "$(id -gn snapserver)" "the server needs no root rights"
    else report "$APP_TITLE runs as root (user in [server]) - make an account for it and name it there"; fi; fi
  v=$(app_get ini "$conf" '[http]bind_to_address') || v=::
  [[ $any != yes && ! $(app_get ini "$conf" '[http]enabled') == @(false|no|0) ]] && ! bsd_media_local "$v" && info "$APP_TITLE: its web player (port 1780) carries the same control for every address - set bind_to_address in [http] to 127.0.0.1 when nobody uses it from other machines"
  app_nowrite "$conf" "only its owner changes the settings"
  # The control port moves to this machine, and a source that went takes its port (4953 when it names none) with it.
  v=""; if (( ${#_APP_OP[@]} > before )); then [[ $any != yes ]] && v=1705
    v+=" $(comm -23 <(snapserver_ports "$conf") <(snapserver_ports "$(_app_now "$conf")") | paste -sd' ' -)"; fi
  bsd_media_commit snapserver closes="${v# }" done="control port local, web pages of the package, no program or open tcp:// source, a log"
}

# ---------- nbd-server (network block device) ----------
# /usr/local/etc/nbd-server/config. The port has neither an rc.d script nor an account. Changes: what nbd_stream does on Linux (no
# list of exports for every client, no export of a system folder, the README's read-only ones read-only), no program from
# no package before and after a connection, no authfile line for every address, TLS 1.2, own account when there is one named nbd
# and it can use the exports, key and images closed to others. Reported: exports open to every address, root as the account.
app_opt_list NBD_READONLY_EXPORTS        # exports the README says are handed out read-only
app_register nbd "nbd-server" have="nbd-server /usr/local/bin/nbd-server" rc="nbd-server nbd_server nbd" names="nbd-server network-block-device" os=freebsd

nbd_programs() { # FILE COMMAND...: prerun and postrun lines with one of these off
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") bad[b[i]] = 1 }
    /^[ \t]*(prerun|postrun)[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v); if (v in bad) { print "# disabled by cp scripts (a program from no package): " $0; next } } { print }' "$f"
}
nbd_reach() { # ACCOUNT: why it cannot take over the exports (nothing: it can); nbd_give: root's images it must be given
  local ro e a n d; nbd_give=()
  while IFS=$'\t' read -r ro e a n; do
    # A list of clients the server cannot read counts as no list: everybody would get in.
    [[ -f $a ]] && ! bsd_media_reach "$1" "$(dirname "$(_app_real "$a")")" "" && { nbd_why="$1 cannot enter $REPLY, where $a is"; return; }
    [[ -b $e || -c $e ]] && { nbd_why="$e is a device"; return; }
    [[ -f $e ]] || continue
    bsd_media_reach "$1" "$(dirname "$(_app_real "$e")")" "" || { nbd_why="$1 cannot enter $REPLY"; return; }
    [[ $(_app_fowner "$e") == "$1" ]] && continue
    [[ $(_app_fowner "$e") == root ]] && { nbd_give+=("$e"); continue; }
    nbd_why="$e belongs to $(_app_fowner "$e")"; return
  done; nbd_why=""
}
nbd_list() { # FILE EXPORT: the list of clients without a line for every address, when others are in it (an empty list lets nobody in)
  if ! nbd_only_all "$1"; then app_edit "$1" "no line for every address" nbd_allow_stream
  elif [[ -n $2 ]]; then report "$APP_TITLE: every address may use the export '$2', $1 names no other - write the README's machines there instead"; fi
}
nbd_harden() {
  local conf dir f l v kind acct=root ro e a n files bad=() copies=() all=no
  conf=$(app_file "$APP_ETC/nbd-server/config" "$APP_ETC/nbd-server.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  files=("$conf"); dir=$(app_get ini "$conf" '[generic]includedir') || dir=""
  [[ -d $dir ]] && for f in "${dir%/}"/*.conf; do [[ -f $f ]] && files+=("$f"); done
  while IFS= read -r l; do bsd_media_foreign "$l" && bad+=("$l"); done < <(sed -nE 's/^[[:space:]]*(prerun|postrun)[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\2/p' "${files[@]}")
  # The server ends at once when nothing is left to hand out.
  if [[ -n $(nbd_exports "${files[@]}") && -z $(for f in "${files[@]}"; do nbd_stream "$f" part "" "" "${NBD_READONLY_EXPORTS[*]}" | nbd_exports /dev/stdin; done) ]]; then
    all=yes; report "$APP_TITLE: it hands out nothing but folders of the system ($(nbd_exports "${files[@]}" | cut -f2 | paste -sd' ' -)) - write the README's image into $conf, or switch the server off"; fi
  for f in "${files[@]}"; do kind=part; [[ $f == "$conf" ]] && kind=main
    (( ${#bad[@]} )) && app_edit "$f" "no program from no package around a connection (MEDIA_PROGRAMS_KEEP)" nbd_programs "${bad[@]}"
    app_edit "$f" "no list of exports for everybody, no system folder handed out, read-only ones (NBD_READONLY_EXPORTS)" nbd_stream "$kind" "" "" "${NBD_READONLY_EXPORTS[*]}" "$all"
    app_nowrite "$f" "it says what is handed out"; copies+=("$(_app_now "$f")")
  done
  v=$(app_get ini "$conf" '[generic]user') || v=root
  if bsd_media_root "$v"; then
    if ! id nbd >/dev/null 2>&1; then report "$APP_TITLE runs as root: the port has no account for it - make one (nbd) that owns the images, and set user = nbd and group = nbd in $conf"
    else
      nbd_reach nbd < <(nbd_exports "${copies[@]}")
      if [[ -n $nbd_why ]]; then report "$APP_TITLE runs as root and stays so: $nbd_why"
      else acct=nbd; app_together
        app_set ini "$conf" '[generic]user' nbd "the server needs no root rights"; app_set ini "$conf" '[generic]group' "$(id -gn nbd)" "the server needs no root rights"
        (( ${#nbd_give[@]} )) && bsd_media_own nbd "${nbd_give[@]}"
        app_apart; fi
    fi
  else acct=$v; fi
  app_drop ini "$conf" '[generic]tlsprio' "allows old TLS versions or no encryption" if='[+](vers-)?(ssl3\.0|tls1\.[01]|tls-all|null|anon|arcfour|export)'
  v=$(app_get ini "$conf" '[generic]keyfile') && [[ -n $v ]] && { bsd_media_key "$v" "$acct" "${conf%/*}"; bsd_media_read "$v" "$acct" "it opens the key for each client, as its own account"; }
  while IFS=$'\t' read -r ro e a n; do
    if [[ $a == - ]]; then report "$APP_TITLE: every address may use the export '$n' ($e) - name the README's machines in a file and set authfile = FILE in [$n]"
    elif [[ ! -f $a ]]; then report "$APP_TITLE: the authfile $a of the export '$n' is not there, so every address may use it"
    else nbd_list "$a" "$n"; app_nowrite "$a" "it says who may use the exports"
      if bsd_media_reach "$acct" "$(dirname "$(_app_real "$a")")" ""; then bsd_media_read "$a" "$acct" "a list it cannot read lets everybody in"
      else report "$APP_TITLE: $acct cannot read $a (see $REPLY), so everybody may use the export '$n' - move that file to where it can"; fi
    fi
    [[ -f $e ]] || continue
    if [[ $(_app_fgroup "$e") == "$(id -gn "$acct" 2>/dev/null)" ]]; then bsd_media_mode "$e" 002 "only the server writes the image"; else bsd_media_mode "$e" 022 "only the server writes the image"; fi
  done < <(nbd_exports "${copies[@]}")
  [[ -f ${conf%/*}/allow ]] && nbd_list "${conf%/*}/allow" ""
  bsd_media_commit nbd-server done="no list of exports, no system folder, no unknown program, images only the server writes"
}

# ---------- Netatalk (AFP file sharing) ----------
# /usr/local/etc/afp.conf (ports netatalk3 and netatalk4). It has to run as root, it becomes each user. Changes: what
# afp_conf_stream does on Linux (no guest or plain-text login, no saved passwords, no links out of a volume, no admin group
# but NETATALK_ADMIN_GROUP, no whole-disk volume, NETATALK_HOSTS_ALLOW), no program from no package when a volume is opened, the
# database of file ids only on this machine, a log, settings only root changes. Reported: old login methods, no hosts allow.
app_opt NETATALK_HOSTS_ALLOW ""          # the README's networks for "hosts allow"
app_opt NETATALK_ADMIN_GROUP ""          # the "admin group" the README keeps
app_register netatalk "Netatalk (AFP)" have="netatalk /usr/local/sbin/netatalk" rc="netatalk" names="afp afpd netatalk3 netatalk4" os=freebsd

netatalk_more() { # FILE COMMAND...: programs of no package, an open id server and switched off logging out
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") bad[b[i]] = 1 }
    /^[ \t]*[#;]/ || !/=/ { print; next }
    { k = tolower($0); sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v) }
    k ~ /^((root )?(preexec|postexec)|fce notify script)$/ && (v in bad) { print "# disabled by cp scripts (a program from no package): " $0; next }
    k == "cnid listen" && v !~ /^(127\.|localhost|::1|\[::1\])/ { print "# disabled by cp scripts (only this machine needs it): " $0; next }
    k == "log file" && v == "/dev/null" { print "# disabled by cp scripts (logging was off): " $0; next }
    k == "log level" && tolower(v) ~ /^(default:)?none$/ { print "# disabled by cp scripts (logging was off): " $0; next }
    { print }' "$f"
}
netatalk_harden() {
  local conf l v bad=()
  conf=$(app_file "$APP_ETC/afp.conf" "$APP_ETC/netatalk/afp.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  app_edit "$conf" "no guest or plain-text login, saved passwords, links, admin group or whole-disk volume (NETATALK_HOSTS_ALLOW, NETATALK_ADMIN_GROUP)" afp_conf_stream
  while IFS= read -r l; do bsd_media_foreign "$l" && bad+=("$l"); done < <(sed -nE 's/^[[:space:]]*((root )?(preexec|postexec)|fce notify script)[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\4/p' "$conf")
  app_edit "$conf" "no program from no package (MEDIA_PROGRAMS_KEEP), id database local, a log" netatalk_more "${bad[@]}"
  v=$(app_get ini "$conf" '[Global]uam list') || v=""; [[ $v =~ uams_(dhx|randnum)(\.so)?([[:space:],]|$) ]] && report "$APP_TITLE: 'uam list' offers an old login method ($v) - only uams_dhx2.so is wanted unless the README has Macs older than 2003"
  v=$(app_get ini "$conf" '[Global]uam path') && [[ -d $v ]] && ! is_pkg_file "${v%/}/uams_dhx2.so" && report "$APP_TITLE: login modules come from $v, which belongs to no package"
  [[ -z $NETATALK_HOSTS_ALLOW ]] && ! app_get ini "$conf" '[Global]hosts allow' >/dev/null && info "$APP_TITLE: every address may connect - set NETATALK_HOSTS_ALLOW to the README's networks"
  if grep -qiE '^[[:space:]]*(password|cnid mysql pw|ldap auth pw)[[:space:]]*=' "$conf"; then app_secret "$conf" root "it holds passwords"; else app_nowrite "$conf" "it says what is shared"; fi
  v=$(app_get ini "$conf" '[Global]passwd file') || v=$APP_ETC/afppasswd; [[ -f $v ]] && app_secret "$v" root "passwords of the old login method"
  app_commit done="no guest or plain-text login, no links out of a volume, no unknown program, a log"
}

# ---------- xrdp (remote desktop) ----------
# /usr/local/etc/xrdp/xrdp.ini and sesman.ini; account _xrdp in version 0.10.7 and later. Changes: the settings 50-services.sh makes
# on Linux (TLS, high encryption, TLS 1.2 and 1.3, session manager only on this machine, no root login, three tries,
# abandoned sessions end within an hour, XRDP_GROUP), no secrets of the encryption in a debug log, no X server without access
# control, a log, its own account when somebody made it root, keys private, start scripts only root changes.
app_opt XRDP_GROUP ""                    # the README's remote desktop group: only its members get a session
app_register xrdp "xrdp" have="xrdp /usr/local/sbin/xrdp" rc="xrdp-sesman xrdp" names="rdp xrdp-sesman remote-desktop" os=freebsd

xrdp_ini() { local CP_INI_CI=1; ini_set_stream "$@"; }   # section and key names in any case, as xrdp reads them
xrdp_get() { ini_get_ci "$(_app_now "$1")" "$2" "$3"; }
xrdp_set() { app_edit "$1" "$3 = $4 ($5)" xrdp_ini "$2|$3|$4"; }   # FILE SECTION KEY VALUE "why"
xrdp_yes() { [[ ${1,,} =~ ^(true|yes|on|0*[1-9][0-9]*)$ ]]; }
xrdp_more() { # FILE: the lines that must go
  awk '/^[ \t]*tls_pms_log_file[ \t]*=/ { print "# disabled by cp scripts (secrets of the encryption in a file): " $0; next }
    tolower($0) ~ /^[ \t]*param[ \t]*=[ \t]*"?-ac"?[ \t]*$/ { print "# disabled by cp scripts (an X server everybody may use): " $0; next } { print }' "$1"
}
xrdp_harden() {
  local xi="" si="" v p key acct=root f d
  d=$APP_ETC/xrdp; [[ -f $d/xrdp.ini ]] && xi=$d/xrdp.ini; [[ -f $d/sesman.ini ]] && si=$d/sesman.ini
  [[ -n $xi$si ]] || { report "$APP_TITLE: no settings file found"; return 0; }
  if [[ -n $xi ]]; then
    key=$(xrdp_get "$xi" Globals key_file); [[ -n $key ]] || key=$d/key.pem
    v=$(xrdp_get "$xi" Globals runtime_user); [[ -n $v ]] && acct=$v
    if bsd_media_root "$acct" && id _xrdp >/dev/null 2>&1; then
      if [[ -n $v ]]; then   # the key is there and says root: somebody changed it
        acct=_xrdp; app_together
        xrdp_set "$xi" Globals runtime_user _xrdp "it needs no root rights"; xrdp_set "$xi" Globals runtime_group _xrdp "it needs no root rights"
        [[ -n $si ]] && xrdp_set "$si" Security SessionSockdirGroup _xrdp "goes with runtime_group"
        for f in "$key" "$d/rsakeys.ini"; do bsd_media_read "$f" _xrdp "goes with runtime_user"; done
        app_apart
      elif grep -qsE '^[[:space:]]*runtime_user=_xrdp' "$xi.sample"; then report "$APP_TITLE runs as root: this version can use the account _xrdp - copy runtime_user and runtime_group from $xi.sample and SessionSockdirGroup from sesman.ini.sample, then look at $APP_ETC/../share/xrdp/xrdp-chkpriv"; fi
    fi
    v=$(xrdp_get "$xi" Globals security_layer)
    if [[ ${v,,} == rdp ]]; then
      if [[ -f $key ]] && { [[ " ${_APP_NOTE[*]} " == *": group _xrdp may read it"* ]] || bsd_media_reads "$acct" "$key"; }; then xrdp_set "$xi" Globals security_layer tls "connections are encrypted with TLS"
      else xrdp_set "$xi" Globals security_layer negotiate "TLS when the client offers it"; report "$APP_TITLE: $acct cannot read the TLS key $key, so security_layer becomes negotiate, not tls"; fi
    fi
    v=$(xrdp_get "$xi" Globals crypt_level); [[ ${v,,} == @(none|low|medium|client) ]] && xrdp_set "$xi" Globals crypt_level high "strong encryption"
    v=$(xrdp_get "$xi" Globals ssl_protocols); [[ $v =~ (SSLv[23]|TLSv1(,|$|[[:space:]]|\.1)) ]] && xrdp_set "$xi" Globals ssl_protocols "TLSv1.2, TLSv1.3" "no old TLS versions"
    v=$(xrdp_get "$xi" Globals tls_ciphers); [[ ${v^^} =~ (^|[:,])[+]?(ALL|NULL|ENULL|ANULL|ADH|AECDH|EXPORT|EXP|LOW|RC4|DES|MD5)(:|,|$|[+]) ]] && xrdp_set "$xi" Globals tls_ciphers HIGH "no weak ciphers"
    app_edit "$xi" "no secrets of the encryption in a file" xrdp_more
    for f in "$key" "$d/rsakeys.ini"; do bsd_media_key "$f" "$acct" "$d"; done
    v=$(awk '!/^[ \t]*[#;]/ && /^[ \t]*password[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); if (v != "" && tolower(v) !~ /^(ask|[{]base64[}])/) print "x" }' "$xi" | head -1)
    [[ -n $v ]] && report "$APP_TITLE: a session type in $xi has a password written into it - put password=ask there"
  fi
  if [[ -n $si ]]; then
    # its port (ListenPort, 3350) open in the config: the address stays (listen_stays)
    v=$(xrdp_get "$si" Globals ListenAddress); [[ -n $v ]] && ! bsd_media_local "$v" && ! { p=$(xrdp_get "$si" Globals ListenPort); listen_stays "$APP_TITLE session manager" "${p:-3350}" ListenAddress "$si"; } && xrdp_set "$si" Globals ListenAddress 127.0.0.1 "only xrdp on this machine talks to it"
    xrdp_yes "$(xrdp_get "$si" Security AllowRootLogin)" && xrdp_set "$si" Security AllowRootLogin false "root does not log in over the network"
    v=$(xrdp_get "$si" Security MaxLoginRetry); [[ $v =~ ^[0-9]+$ ]] && (( 10#$v == 0 || 10#$v > 3 )) && xrdp_set "$si" Security MaxLoginRetry 3 "three tries"
    if [[ -n $XRDP_GROUP ]]; then
      app_together
      [[ $(xrdp_get "$si" Security TerminalServerUsers) == "$XRDP_GROUP" ]] || xrdp_set "$si" Security TerminalServerUsers "$XRDP_GROUP" "XRDP_GROUP"
      xrdp_yes "$(xrdp_get "$si" Security AlwaysGroupCheck)" || xrdp_set "$si" Security AlwaysGroupCheck true "only members of that group"
      app_apart
      getent group "$XRDP_GROUP" >/dev/null || report "XRDP_GROUP $XRDP_GROUP does not exist yet (GROUPS_CREATE makes it in 10-users.sh)"
    else info "XRDP_GROUP is not set - if the README names who may start remote desktop sessions, set it (TerminalServerUsers)"; fi
    v=$(xrdp_get "$si" Sessions DisconnectedTimeLimit); [[ $v =~ ^[0-9]+$ ]] && (( 10#$v == 0 || 10#$v > 3600 )) && xrdp_set "$si" Sessions DisconnectedTimeLimit 3600 "abandoned sessions end within an hour, when KillDisconnected is on"
    v=$(xrdp_get "$si" Sessions MaxSessions); [[ $v =~ ^0+$ ]] && xrdp_set "$si" Sessions MaxSessions 50 "no number of sessions without a limit"
    app_edit "$si" "the X servers check who may use them" xrdp_more
  fi
  for f in "$xi" "$si"; do [[ -n $f ]] || continue
    v=$(xrdp_get "$f" Logging LogLevel); [[ ${v,,} == @(core|0|none) ]] && xrdp_set "$f" Logging LogLevel INFO "logging was off"
    app_nowrite "$f" "only root changes the settings"; done
  for f in startwm.sh reconnectwm.sh; do [[ -f $d/$f ]] && app_nowrite "$d/$f" "it runs in every session"; done
  app_commit done="TLS 1.2 and later, high encryption, no root login, at most 3 tries, keys private"
}

# ---------- SANE (scanner sharing, saned) ----------
# /usr/local/etc/sane.d, account saned (saned_uid in rc.conf). Changes: what the streams do on Linux (saned.conf without "+" and
# lines for every address, net.conf without scanner hosts that are not in SANE_NET_KEEP), driver lists in dll.d from no
# package, own account, settings only root changes.
app_opt_list SANE_NET_KEEP               # scanner hosts the README lets this machine use
app_register sane "SANE scanner sharing" have="saned /usr/local/sbin/saned" rc="saned" names="saned sane-backends sane-utils" always=yes os=freebsd

sane_packaged() { # FILE: every driver it names comes from a package, so the list only switches on what the packages brought
  local n l any=1; while read -r n _ || [[ -n $n ]]; do [[ -n $n && $n != \#* ]] || continue; any=0
    for l in /usr/local/lib/sane/libsane-"$n".so*; do [[ -e $l ]] && is_pkg_file "$l" || return 1; done; done <"$1"; return $any
}
sane_nolist() { awk '/^[ \t]*(#|$)/ { print; next } { print "# disabled by cp scripts (a driver list from no package): " $0 }' "$1"; }
sane_harden() {
  local d=$APP_ETC/sane.d f v
  [[ -d $d ]] || { report "$APP_TITLE: no folder $d"; return 0; }
  v=$(bsd_media_rc saned_uid) && bsd_media_root "$v" && id saned >/dev/null 2>&1 && app_rc saned_uid saned "the scanner service needs no root rights"
  app_edit "$d/saned.conf" "not every address may scan" saned_conf_stream
  app_edit "$d/net.conf" "only scanner hosts the README names (SANE_NET_KEEP)" sane_net_stream
  for f in "$d"/dll.d/*; do
    [[ -f $f && $f != *.sample ]] && ! is_protected_path "$f" && ! is_pkg_file "$f" || continue
    cmp -s "$f" "$f.sample" && continue; sane_packaged "$f" && continue
    app_edit "$f" "a driver list from no package makes every scan program load that driver" sane_nolist
  done
  for f in "$d/saned.conf" "$d/net.conf" "$d/dll.conf"; do [[ -f $f ]] && app_nowrite "$f" "only its owner changes the settings"; done
  bsd_media_mode "$d" 022 "only its owner puts settings there"; [[ -d $d/dll.d ]] && bsd_media_mode "$d/dll.d" 022 "drivers are loaded from it"
  app_commit done="only named hosts, drivers of packages, own account"
}

# ---------- aria2 (download server) ----------
# aria2.conf of the service: /usr/local/etc/aria2.conf (aria2_config in rc.conf, account nobody), on Linux the file named in the unit
# (no package brings a service). The same options on the command line win over the file and are looked at too.
# Changes: the control interface (RPC) is not open to the network without a secret, ARIA2_RPC_SECRET sets one, certificates are checked,
# TLS 1.2, no program from no package after a download (MEDIA_PROGRAMS_KEEP), not root, settings closed to others.
# Reported: a weak secret, an outside proxy, web pages of other sites that may use the interface.
app_opt ARIA2_RPC_SECRET ""              # the README's secret for the control interface (tell its users)
app_register aria2 "aria2" have="aria2c /usr/local/bin/aria2c" unit="aria2 aria2c aria2d" rc="aria2" names="aria2c aria2d"

aria2_val() { # KEY: the value in effect, from the command line or the file
  local v; if v=$(app_arg_get "$aria2_args" "--$1"); then echo "${v:-true}"; else app_get eq "$aria2_conf" "$1"; fi 2>/dev/null; }
aria2_set() { # KEY VALUE "why" [ok=...]: right in the file; an option of the command line that says otherwise goes
  local v; _app_opts "${@:4}"; v=$(app_arg_get "$aria2_args" "--$1") && ! _app_good "${v:-true}" "$2" && app_arg_drop "$aria2_args" "--$1" "$3"
  [[ -f $aria2_conf ]] && app_set eq "$aria2_conf" "$1" "$2" "$3" unset=ok "${@:4}"; return 0
}
aria2_loads() { # aria2c ends with 28 when it cannot read its settings, and with 1 when it only lacks something to download
  local t rc; command -v aria2c >/dev/null && [[ -f $aria2_conf ]] || return 0
  t=$(mktemp "$_APP_T/aria2.XXXXXX") || return 0
  grep -vE '^[[:space:]]*(input-file|save-session|load-cookies|daemon|dir|log|on-[a-z-]+)[[:space:]]*=' "$aria2_conf" >"$t"
  timeout 20 aria2c --conf-path="$t" --enable-rpc=false </dev/null; rc=$?; rm -f "$t"; (( rc != 28 ))
}
aria2_nobody() { # FOLDER: can nobody save downloads there, once it owns what is root's in it?
  local d; [[ -d $1 ]] || return 0; d=$(_app_real "$1")
  if [[ $(_app_fowner "$d") == root ]] && ! _app_shared "$d"; then bsd_media_reach nobody "$(dirname "$d")" ""; else bsd_media_reach nobody "$d" 2; fi
}
aria2_harden() {
  local acct v k why sec="" dir
  aria2_args=$([[ $APP_OS == freebsd ]] && echo rc:aria2_flags || echo unit)
  aria2_conf=$(bsd_media_rc aria2_config) || aria2_conf=""
  [[ -n $aria2_conf ]] || aria2_conf=$(app_arg_get "$aria2_args" --conf-path) || aria2_conf=""
  [[ -f $aria2_conf ]] || aria2_conf=$(app_file "$APP_ETC/aria2.conf" "$APP_ETC/aria2/aria2.conf") || aria2_conf=""
  [[ -n $aria2_conf || -n $APP_UNIT ]] || { info "$APP_TITLE: no service and no settings file on this machine, nothing to review"; return 0; }
  dir=$(aria2_val dir) || dir=""
  if [[ $APP_OS == freebsd ]]; then acct=$(bsd_media_rc aria2_user) || acct=nobody
    if bsd_media_root "$acct"; then
      if ! aria2_nobody "$dir"; then acct=root; report "$APP_TITLE runs as root (aria2_user) and stays so, because the account nobody could not write to $dir - give aria2 an account that can"
      else acct=nobody; app_user nobody "downloads need no root rights" own="$dir"; app_rc aria2_group nobody "downloads need no root rights" ok='!~^(wheel|root|0)$' unset=ok; fi; fi
  else acct=$(_app_prop_get "$APP_UNIT" "[Service]User"); [[ -n $acct ]] || acct=root
    bsd_media_root "$acct" && [[ -n $APP_UNIT ]] && report "$APP_TITLE runs as root - give $APP_UNIT.service an account (User=) that owns the download folder"; fi

  if [[ $(aria2_val enable-rpc) == true ]]; then
    v=$(aria2_val rpc-secret) || v=""; [[ -n $v ]] && sec=$v
    if [[ -n $ARIA2_RPC_SECRET ]]; then
      if app_weak_password "$ARIA2_RPC_SECRET" aria2 secret; then report "$APP_TITLE: ARIA2_RPC_SECRET is weak - not used"
      elif [[ $sec != "$ARIA2_RPC_SECRET" && -f $aria2_conf ]]; then app_arg_drop "$aria2_args" --rpc-secret "it belongs into the settings file (ARIA2_RPC_SECRET)" secret; app_set eq "$aria2_conf" rpc-secret "$ARIA2_RPC_SECRET" "ARIA2_RPC_SECRET" secret; sec=$ARIA2_RPC_SECRET; fi
    fi
    # The older login with a name and a password still counts.
    [[ -z $sec ]] && v=$(aria2_val rpc-passwd) && [[ -n $v && -n $(aria2_val rpc-user) ]] && sec=$v
    if [[ -z $sec ]]; then
      [[ $(aria2_val rpc-listen-all) == true ]] && end_warn "$APP_TITLE: its control interface is open to the network without a secret, so it is closed to other machines - set ARIA2_RPC_SECRET and rpc-listen-all=true when the README has other machines use it"
      aria2_set rpc-listen-all false "everybody on the network could add downloads and choose where they are written (ARIA2_RPC_SECRET)"
      aria2_set rpc-allow-origin-all false "any web page could use the control interface through a browser here (ARIA2_RPC_SECRET)"
    else
      app_weak_password "$sec" aria2 secret token && report "$APP_TITLE: the secret of the control interface is weak - set ARIA2_RPC_SECRET"
      [[ $(aria2_val rpc-allow-origin-all) == true ]] && info "$APP_TITLE: web pages of other addresses may use the control interface when they know the secret (rpc-allow-origin-all, web front ends need it)"
    fi
  fi
  aria2_set check-certificate true "downloads come from the server they claim to"
  aria2_set min-tls-version TLSv1.2 "no old TLS versions" ok='~^tlsv1[.][23]$'
  for k in on-download-complete on-download-error on-download-pause on-download-start on-download-stop on-bt-download-complete; do
    v=$(app_get eq "$aria2_conf" "$k" 2>/dev/null) && [[ -n $v ]] && bsd_media_foreign "$v" && app_drop eq "$aria2_conf" "$k" "runs a program from no package ($REPLY)"
    v=$(app_arg_get "$aria2_args" "--$k") && [[ -n $v ]] && bsd_media_foreign "$v" && app_arg_drop "$aria2_args" "--$k" "runs a program from no package ($REPLY)"
  done
  for k in all-proxy http-proxy https-proxy ftp-proxy; do v=$(aria2_val "$k") && [[ -n $v ]] && report "$APP_TITLE: downloads go through another server ($k) - take it out when the README does not name it"; done
  [[ $dir =~ ^/(etc|root|boot|bin|sbin|usr(/(bin|sbin|lib|local(/etc)?))?|var)?$ ]] && report "$APP_TITLE: downloads are written to $dir, a folder of the system - set dir to a folder of their own"
  if [[ -n $aria2_conf ]]; then
    why="it holds the secret of the control interface"
    if [[ -n $sec ]]; then app_secret "$aria2_conf" "$acct" "$why"; else app_nowrite "$aria2_conf" "only its owner changes the settings"; fi
    bsd_media_confdir "${aria2_conf%/*}" "$acct" "$(aria2_val save-session)" "$(aria2_val dht-file-path)"
  fi
  app_commit check="aria2_loads" done="control interface not open without a secret, certificates checked, TLS 1.2, no unknown program"
}

# ---------- i2pd (I2P router) ----------
# i2pd.conf and the tunnels in tunnels.conf and tunnels.d; account _i2pd on FreeBSD, i2pd on Debian. Changes: the web console without
# a login and the control ports (SAM, BOB, I2CP, I2PControl) answer only this machine, I2PControl does not keep the password it
# is shipped with, the console checks the host name, first contact data is verified, a log, own account, settings private.
# Reported: proxies other machines can use (I2PD_PROXY_LOCAL closes them), tunnels that hand out a service of this machine (only
# those in I2PD_TUNNELS_KEEP stay when it is set).
app_opt I2PD_PROXY_LOCAL ""              # "yes": the HTTP and SOCKS proxies answer only this machine
app_opt_list I2PD_TUNNELS_KEEP           # names of the tunnels the README wants; when set, the others go
app_register i2pd "i2pd (I2P router)" have="i2pd /usr/local/bin/i2pd" unit="i2pd" rc="i2pd" names="i2p"

# The command line wins over the file, which knows two spellings.
i2pd_get() { local v; v=$(app_arg_get "$i2pd_args" "--$1.$2") && { echo "$v"; return; }; app_get ini "$i2pd_conf" "[$1]$2" || app_get ini "$i2pd_conf" "$1.$2"; }
i2pd_set() { # SECTION KEY VALUE "why" [options]
  local v; _app_opts "${@:5}"; v=$(app_arg_get "$i2pd_args" "--$1.$2") && ! _app_good "$v" "$3" && app_arg_drop "$i2pd_args" "--$1.$2" "$4"
  if app_get ini "$i2pd_conf" "$1.$2" >/dev/null; then app_set ini "$i2pd_conf" "$1.$2" "${@:3}"; else app_set ini "$i2pd_conf" "[$1]$2" "${@:3}"; fi; }
i2pd_tunnels() { # FILE...: "name<US>type<US>address<US>host<US>port"
  awk 'function put() { if (s != "") printf "%s\037%s\037%s\037%s\037%s\n", s, V["type"], V["address"], V["host"], V["port"]; split("", V); s = "" }
    FNR == 1 { put() } /^[ \t]*[#;]/ { next } /^[ \t]*\[/ { put(); s = $0; gsub(/^[ \t]*\[|\][ \t\r]*$/, "", s); next }
    /=/ { k = tolower($0); sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); V[k] = v } END { put() }' "$@"
}
i2pd_keep() { # FILE NAME...: tunnels of other names off
  local f=$1; shift
  KEEP=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["KEEP"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") keep[b[i]] = 1 }
    /^[ \t]*\[/ { s = $0; gsub(/^[ \t]*\[|\][ \t\r]*$/, "", s); off = !(s in keep) } { print (off && $0 !~ /^[ \t]*([#;]|$)/ ? "# disabled by cp scripts (a tunnel the README does not name): " : "") $0 }' "$f"
}
i2pd_harden() {
  local acct v p s n t a h f d tun=() closes=""
  i2pd_conf=$(bsd_media_rc i2pd_config) || i2pd_conf=""; i2pd_args=$([[ $APP_OS == freebsd ]] && echo rc:i2pd_flags || echo unit)
  [[ -f $i2pd_conf ]] || i2pd_conf=$(app_file "$APP_ETC/i2pd/i2pd.conf" "$APP_ETC/i2pd.conf" /var/lib/i2pd/i2pd.conf) || { report "$APP_TITLE: no settings file found"; return 0; }
  acct=_i2pd; id _i2pd >/dev/null 2>&1 || acct=i2pd
  app_user "$acct" "the router needs no root rights" own="/var/db/i2pd /var/lib/i2pd /var/log/i2pd /var/run/i2pd"
  a=$(i2pd_get http address) || a=127.0.0.1; v=$(i2pd_get http auth) || v=false; p=$(i2pd_get http pass) || p=""
  if [[ ${v,,} == @(true|1|yes|on) ]]; then
    [[ -n $p ]] && app_weak_password "$p" i2pd i2p && if bsd_media_local "$a"; then info "$APP_TITLE: the password of the web console (pass in [http]) is weak"
    else report "$APP_TITLE: the web console is open to the network with a weak password (pass in [http])"; fi
  elif ! bsd_media_local "$a" && ! listen_stays "$APP_TITLE web console" "$(i2pd_get http port || echo 7070)" address "$i2pd_conf"; then i2pd_set http address 127.0.0.1 "the web console was open to the network without a login"; fi
  # With it the console answers only to its own address as a name: right for this machine, but over the network it would refuse people with a login.
  if bsd_media_local "$(i2pd_get http address || echo 127.0.0.1)"; then i2pd_set http strictheaders true "other web pages cannot use the console through a browser" unset=ok; fi
  # a control port the config opens keeps its address (listen_stays); the ports are those i2pd uses by default
  for s in sam:7656 bob:2827 i2cp:7654 i2pcontrol:7650; do p=${s#*:}; s=${s%:*}; v=$(i2pd_get "$s" port) && p=$v
    listen_stays "$APP_TITLE [$s]" "$p" "" "$i2pd_conf" && continue
    i2pd_set "$s" address 127.0.0.1 "a control port only for programs on this machine" ok='~^(127\.|localhost|::1)' unset=ok; done
  if [[ $(i2pd_get i2pcontrol enabled) == @(true|1|yes|on) ]]; then v=$(i2pd_get i2pcontrol password) || v=itoopie
    [[ $v == itoopie || -z $v ]] && i2pd_set i2pcontrol password "$(app_password "i2pd I2PControl")" "it was the password every i2pd is shipped with" secret; fi
  for s in httpproxy socksproxy; do
    a=$(i2pd_get "$s" address) || a=127.0.0.1; v=$(i2pd_get "$s" enabled) || v=true
    bsd_media_local "$a" || [[ ${v,,} == @(false|0|no|off) ]] && continue
    p=$(i2pd_get "$s" port) || { [[ $s == httpproxy ]] && p=4444 || p=4447; }
    if [[ ${I2PD_PROXY_LOCAL,,} == yes ]]; then listen_stays "$APP_TITLE [$s]" "$p" "" "" 'I2PD_PROXY_LOCAL="yes"'; i2pd_set "$s" address 127.0.0.1 "only this machine uses the proxy (I2PD_PROXY_LOCAL)"
    elif listen_stays "$APP_TITLE [$s]" "$p"; then end_warn "$APP_TITLE: an open proxy: everybody who reaches it may use [$s] on $a, and the config opens its port - let only the README's networks in with the firewall"
    else end_warn "$APP_TITLE: an open proxy: everybody who reaches it may use [$s] on $a - set I2PD_PROXY_LOCAL=\"yes\" when the README has no other machine use it, or let only its networks in with the firewall"; fi
  done
  i2pd_set reseed verify true "the first contacts come from signed lists"   # off when nothing is said
  app_set ini "$i2pd_conf" loglevel warn "logging was off" ok='!~^(none|critical)$' unset=ok
  app_drop ini "$i2pd_conf" logfile "logging was off" if='^/dev/null$'
  v=$(i2pd_get reseed urls) && [[ $v == *http://* ]] && report "$APP_TITLE: it asks for first contacts over an unencrypted link (urls in [reseed])"
  [[ $(i2pd_get upnp enabled) == @(true|1|yes|on) ]] && report "$APP_TITLE: it opens ports on the router by itself ([upnp] enabled) - set it to false when the README does not want that"

  f=$(app_get ini "$i2pd_conf" tunconf) || f=${i2pd_conf%/*}/tunnels.conf; [[ -f $f ]] && tun+=("$f")
  d=$(app_get ini "$i2pd_conf" tunnelsdir) || { d=${i2pd_conf%/*}/tunnels.d; [[ -d $d ]] || d=${i2pd_conf%/*}/tunnels.conf.d; }
  for f in "${d%/}"/*.conf; do [[ -f $f ]] && tun+=("$f"); done
  if (( ${#tun[@]} )); then
    if (( ${#I2PD_TUNNELS_KEEP[@]} )); then
      for f in "${tun[@]}"; do app_edit "$f" "only the README's tunnels (I2PD_TUNNELS_KEEP)" i2pd_keep "${I2PD_TUNNELS_KEEP[@]}"; done
      # A tunnel that goes takes its port on this machine with it.
      closes=$(while IFS=$'\037' read -r n t a h p; do in_list "$n" "${I2PD_TUNNELS_KEEP[@]}" || echo "$p"; done < <(i2pd_tunnels "${tun[@]}") | grep -E '^[0-9]+$' | sort -u | paste -sd' ' -)
    else
      while IFS=$'\037' read -r n t a h p; do
        case ${t,,} in
          server|http|irc|udpserver) report "$APP_TITLE: the tunnel [$n] lets everybody in the I2P network reach port ${p:-?} of ${h:-this machine} - keep it only when the README asks for that service (I2PD_TUNNELS_KEEP)" ;;
          *) [[ -n $a ]] && ! bsd_media_local "$a" && report "$APP_TITLE: the tunnel [$n] answers other machines on $a:${p:-?} - set address = 127.0.0.1 when the README does not want that" ;;
        esac
      done < <(i2pd_tunnels "${tun[@]}")
    fi
    for f in "${tun[@]}"; do app_nowrite "$f" "it says what is handed out"; done
  fi
  if [[ -n $(i2pd_get http pass) || -n $(i2pd_get i2pcontrol password) ]]; then app_secret "$i2pd_conf" "$acct" "it holds passwords"; else app_nowrite "$i2pd_conf" "only its owner changes the settings"; fi
  [[ ${i2pd_conf%/*} == /var/lib/i2pd ]] || bsd_media_mode "${i2pd_conf%/*}" 022 "only its owner puts settings there"
  for d in /var/db/i2pd /var/lib/i2pd /var/log/i2pd; do bsd_media_writes "$d" "$acct" 022 "only the router writes there"; done
  # It opens its ports only after it has looked for first contacts.
  app_commit closes="$closes" wait="$(( APP_WAIT > 5 ? 60 : APP_WAIT ))" done="console and control ports local, no shipped password, a log, own account"
}

# ---------- 3proxy ----------
# 3proxy.cfg is a list of commands: a service (proxy, socks, admin ...) starts with the login (auth) and the access list
# (allow, deny) in force on its line. FreeBSD: /usr/local/etc/3proxy.cfg, rc.d 3proxy with the variables threeproxy_*.
# Changes: THREEPROXY_CLIENTS closes proxies that need no login to all but the README's networks; the administration page is
# not open to the network without a login and cannot rewrite the settings; the two logins of the sample file get new passwords; a log;
# a limit for connections; no program or plug-in from no package (MEDIA_PROGRAMS_KEEP); no root rights once the services
# have started, when no port is below 1024; settings private. Reported: open proxies, weak passwords, other proxies everything is passed on to.
app_opt_list THREEPROXY_CLIENTS          # networks that may use proxies without a login: 192.0.2.0/24
app_register threeproxy "3proxy" have="3proxy /usr/local/bin/3proxy" unit="3proxy" rc="3proxy" names="3proxy" switch=THREEPROXY_FIX

# For each service: state open (no login, any address), login or closed; local: it listens on this machine only.
threeproxy_awk='
  function wide(l,   w, n) { n = split(l, w, /[ \t]+/); return (n < 2 || w[2] == "*") && (n < 3 || w[3] == "*" || w[3] ~ /(^|,)(0\.0\.0\.0(\/0|-255\.255\.255\.255)|::\/0)(,|$)/) }
  function service(w) { return w ~ /^(proxy|socks|auto|ftppr|pop3p|smtpp|tlspr|admin|dnspr|tcppm|udppm)$/ }
  function isopen(   i, w, n) {
    if (auth == "none") return 1
    if (auth != "iponly") return 0
    for (i = 1; i <= na; i++) { if (A[i] ~ /^allow/ && wide(A[i])) return 1; n = split(A[i], w, /[ \t]+/); if (A[i] ~ /^deny/ && wide(A[i]) && (n < 4 || w[4] == "*")) return 0 }
    return na == 0 }
  function here(l) { if (match(l, /[ \t]-i[^ \t]+/)) return substr(l, RSTART + 3, RLENGTH - 3) ~ /^(127\.|::1|localhost)/; return inner ~ /^(127\.|::1|localhost)/ }
  function port(l,   n, w, i) { if (match(l, /[ \t]-p[0-9]+/)) return substr(l, RSTART + 3, RLENGTH - 3) + 0
    n = split(l, w, /[ \t]+/); if (w[1] ~ /^(tcppm|udppm)$/) { for (i = 2; i <= n; i++) if (w[i] ~ /^[0-9]+$/) return w[i] + 0; return 0 }
    return w[1] == "proxy" ? 3128 : w[1] == "socks" ? 1080 : w[1] == "auto" ? 8080 : w[1] == "tlspr" ? 1443 : 0 }   # the others: below 1024
  BEGIN { auth = "iponly" }
  { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); w1 = t; sub(/[ \t].*/, "", w1); kind = "" }
  w1 == "auth" { auth = t; sub(/^auth[ \t]+/, "", auth); full = auth; if (auth ~ /(^|[ \t])none([ \t]|$)/) auth = "none"; else if (auth !~ /^iponly$/) auth = "login" }
  w1 == "flush" { na = 0 } w1 == "allow" || w1 == "deny" || w1 == "parent" { A[++na] = t }
  w1 == "internal" { inner = $2 }
  service(w1) { kind = w1; state = isopen() ? "open" : auth == "login" ? "login" : "closed" }'
threeproxy_low() { awk "$threeproxy_awk"' kind != "" && port(t) < 1024 { print kind; exit }' "$1"; }   # a service on a port only root can take
threeproxy_facts() { awk "$threeproxy_awk"' kind != "" { print kind "\t" state "\t" (here(t) ? "local" : "net") "\t" t }' "$1"; }
threeproxy_close() { # FILE NETWORK...: an open proxy asks for the client's address; what follows it starts as it was
  local f=$1; shift
  NETS=$(IFS=,; echo "$*") awk "$threeproxy_awk"'
    kind ~ /^(proxy|socks|auto|ftppr|pop3p|smtpp|tlspr|dnspr)$/ && state == "open" && !here(t) {
      print "auth iponly"; print "flush"
      if (auth == "none" || na == 0) print "allow * " ENVIRON["NETS"]
      else for (i = 1; i <= na; i++) { if (A[i] !~ /^allow/ || !wide(A[i])) { print A[i]; continue }
        n = split(A[i], w, /[ \t]+/); l = "allow * " ENVIRON["NETS"]; for (j = 4; j <= n; j++) l = l " " w[j]; print l }
      print; print "auth " (full == "" ? "iponly" : full); print "flush"; for (i = 1; i <= na; i++) print A[i]; next }
    { print }' "$f"
}
threeproxy_more() { # FILE ADDLOG(yes) BAD...: what is not a matter of taste
  local f=$1 log=$2; shift 2
  BAD=$(printf '%s\n' "$@") awk -v addlog="$log" "$threeproxy_awk"'
    BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") bad[b[i]] = 1 }
    t in bad { print "# disabled by cp scripts (a program from no package): " $0; next }
    w1 == "writable" { print "# disabled by cp scripts (the administration page could rewrite the settings): " $0; next }
    w1 == "log" && (t == "log" || $2 == "/dev/null") { print "log @3proxy"; next }
    w1 == "maxconn" && $2 + 0 <= 0 { print "maxconn 100"; next }
    kind != "" && addlog == "yes" { print "log @3proxy"; addlog = "" }
    kind == "admin" && state == "open" && !here(t) { gsub(/[ \t]-i[^ \t]+/, ""); print $0 " -i127.0.0.1"; next }
    { print }' "$f"
}
threeproxy_users() { # FILE PASSWORD PASSWORD: the two accounts every sample file has
  P1=$2 P2=$3 awk '/^[ \t]*users[ \t]/ { if (i = index($0, "3APA3A:CL:3apa3a")) $0 = substr($0, 1, i - 1) "3APA3A:CL:" ENVIRON["P1"] substr($0, i + 16)
      if (i = index($0, "test:CR:\0441\044qwer\044CHFTUFGqkjue9HyhcMHEe1")) $0 = substr($0, 1, i - 1) "test:CL:" ENVIRON["P2"] substr($0, i + 38) } { print }' "$1"
}
threeproxy_noroot() { cat "$1"; printf '# the services have their ports now\nsetgid 65534\nsetuid 65534\n'; }

threeproxy_harden() {
  local conf acct=root v k s w l n p bad=() log=yes text logf dir
  conf=$(bsd_media_rc threeproxy_flags) || conf=""; [[ -f $conf ]] || conf=$(app_file "$APP_ETC/3proxy.cfg" "$APP_ETC/3proxy/3proxy.cfg" "$APP_ETC/3proxy/conf/3proxy.cfg") || { report "$APP_TITLE: no settings file found"; return 0; }
  text=$(grep -vE '^[[:space:]]*(#|$)' "$conf")
  while IFS= read -r l; do
    case $l in
      system\ *|dialer\ *) v=${l#* }; v=${v#\"}; v=${v%\"} ;; plugin\ *) v=${l#* }; v=${v%% *} ;; archiver\ *) v=$(awk '{ $1 = $2 = ""; sub(/^ +/, ""); print }' <<<"$l") ;; *) continue ;; esac
    bsd_media_foreign "$v" && bad+=("$l")
  done < <(sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' <<<"$text")
  grep -qE '^[[:space:]]*log([[:space:]]|$)' <<<"$text" && log=no
  app_edit "$conf" "a log, a connection limit, administration page not open, no program from no package (MEDIA_PROGRAMS_KEEP)" threeproxy_more "$log" "${bad[@]}"
  if grep -qE '^[[:space:]]*users[[:space:]].*(3APA3A:CL:3apa3a|test:CR:[$]1[$]qwer[$]CHFTUFGqkjue9HyhcMHEe1)' <<<"$text"; then
    bsd_media_edit "$conf" "logins of the sample file, which everybody knows, get new passwords" threeproxy_users "$(app_password "3proxy 3APA3A")" "$(app_password "3proxy test")"; fi
  while IFS= read -r v; do n=${v%%:*}; p=${v#*:CL:}; app_weak_password "$p" "$n" 3proxy && report "$APP_TITLE: the user '$n' has a weak password in $conf"
  done < <(sed -E 's/^[[:space:]]+//' "$(_app_now "$conf")" | awk '$1 == "users" { for (i = 2; i <= NF; i++) { gsub(/"/, "", $i); if ($i ~ /^[^:]+:CL:/) print $i } }')
  (( ${#THREEPROXY_CLIENTS[@]} )) && app_edit "$conf" "proxies without a login only for THREEPROXY_CLIENTS" threeproxy_close "${THREEPROXY_CLIENTS[@]}"
  while IFS=$'\t' read -r k s w l; do
    [[ $s == open && $w == net ]] || { [[ $k == admin && $w == net ]] && report "$APP_TITLE: the administration page can be reached over the network, the password goes over an open link - 'internal 127.0.0.1' in front of it closes that"; continue; }
    case $k in proxy|socks|auto|ftppr|pop3p|smtpp|tlspr) end_warn "$APP_TITLE: an open proxy: every address may use '$l' without a login - set THREEPROXY_CLIENTS=(\"NETWORK/BITS\") to what the README says, or 'auth strong' with users in $conf" ;;
      dnspr) report "$APP_TITLE: it answers name questions of every address (dnspr) - THREEPROXY_CLIENTS limits that" ;; esac
  done < <(threeproxy_facts "$(_app_now "$conf")")
  while IFS= read -r l; do report "$APP_TITLE passes requests on to another proxy ('$l') - take the line out when the README does not name it"; done < <(grep -E '^[[:space:]]*parent[[:space:]]' <<<"$text" | awk '{ print $1, $2, $3, $4, $5 }')

  grep -qE '^[[:space:]]*auth[[:space:]]+([a-z]+[[:space:]]+)*(useronly|dnsname)([[:space:]]|$)' <<<"$text" && report "$APP_TITLE: 'auth useronly' and 'auth dnsname' ask for no password, only for a name - 'auth strong' does"
  # It starts as root and stays so unless the last lines or rc.conf say otherwise.
  v=$(bsd_media_rc threeproxy_user) || v=""; [[ $APP_OS == linux && -n $APP_UNIT ]] && v=$(_app_prop_get "$APP_UNIT" "[Service]User")
  if [[ -n $v ]] && ! bsd_media_root "$v"; then acct=$v
  elif v=$(sed -nE 's/^[[:space:]]*setuid[[:space:]]+([^[:space:]]+).*/\1/p' <<<"$text" | tail -1); [[ -n $v ]] && ! bsd_media_root "$v"; then acct=$v
  else
    logf=$(sed -nE 's/^[[:space:]]*log[[:space:]]+"?([^[:space:]"]+).*/\1/p' "$(_app_now "$conf")" | tail -1); dir=${logf%/*}
    if [[ $logf == /* ]] && _app_shared "$dir"; then report "$APP_TITLE runs as root: its log lies in $dir, where another account cannot make a new one - give it a folder of its own, then add 'setgid 65534' and 'setuid 65534' as the last lines of $conf"
    elif grep -qE '^[[:space:]]*(setuid|end|include|config|monitor|chroot)([[:space:]]|$)' <<<"$text"; then report "$APP_TITLE runs as root - 'setgid 65534' and 'setuid 65534' behind the last service in $conf take that away"
    # A service takes its port a moment after its line was read, so root may not be gone by then.
    elif v=$(threeproxy_low "$conf"); [[ -n $v ]]; then report "$APP_TITLE runs as root because '$v' takes a port below 1024 - with ports above it, 'setgid 65534' and 'setuid 65534' as the last lines of $conf take that away"
    else acct=nobody; app_together
      app_edit "$conf" "no root rights once the services have started" threeproxy_noroot
      [[ $logf == /* && -d $dir ]] && bsd_media_own nobody "$dir"
      app_apart; fi
  fi
  app_secret "$conf" "$(bsd_media_root "$acct" && echo root || { [[ $acct =~ ^[0-9]+$ ]] && echo root || echo "$acct"; })" "it holds the users' passwords"
  [[ $conf == "$APP_ETC"/3proxy/* ]] && bsd_media_mode "${conf%/*}" 022 "only its owner puts settings there"
  bsd_media_writes /var/log/3proxy "$(id -un "$acct" 2>/dev/null || echo "$acct")" 022 "only the proxy writes its log"
  app_commit done="no known passwords, administration page not open, a log, no root rights, settings private"
}

# ---------- sniproxy ----------
# sniproxy.conf: listeners, and tables that say which host name goes to which server. Changes: not root, a log,
# settings only root changes; SNIPROXY_ANY_HOST="no" takes out entries that connect clients to any server they name.
# Reported: such an entry when the option does not say, logs in folders everybody writes to.
app_opt SNIPROXY_ANY_HOST ""             # "no": no entry that lets clients reach every host name; "yes": the README wants that
app_register sniproxy "sniproxy" have="sniproxy /usr/local/sbin/sniproxy" unit="sniproxy" rc="sniproxy" names="sni-proxy"

# An entry whose pattern takes every name and whose target is "*" (what the client asked for).
sniproxy_awk='{ t = $0; gsub(/"/, "", t);   # a word may stand in quotes
    sub(/^[ \t]+/, "", t); sub(/[ \t\r]*(#.*)?$/, "", t) }
  { any = 0; if (intable && t != "" && t !~ /^[#}]/) { split(t, w, /[ \t]+/); any = (w[1] ~ /^\^?\(?\.[*+]?\)?[$]?$/ && w[2] ~ /^\*(:[0-9]+)?$/); if (!any) others++ } }
  t ~ /^table([ \t].*)?[{]$/ { intable = 1 } t ~ /^[}]/ { intable = 0 }'
sniproxy_facts() { awk "$sniproxy_awk"' any { n++ } END { print n + 0, others + 0 }' "$1"; }
sniproxy_edit() { # FILE ACCOUNT ANYHOST(no: those entries off)
  awk -v acct="$2" -v off="$3" "$sniproxy_awk"'
    any && off == "no" { print "# disabled by cp scripts (clients could reach every host through it): " $0; next }
    !depth && t ~ /^(username|usernam|userna|usern|user)[ \t]+(root|0|toor)$/ { sub(/"?(root|0|toor)"?[ \t\r]*(#.*)?$/, acct); print; next }
    !depth && t ~ /^group(name)?[ \t]+(root|wheel|0)$/ { print "# disabled by cp scripts (the group of its account is right): " $0; next }
    t ~ /^filename[ \t]+\/dev\/null$/ { sub(/filename.*/, "syslog daemon"); print; next }
    { if (t !~ /^#/) { if (t ~ /[{]$/) depth++; if (t ~ /^[}]/) depth-- } print }' "$1"
}
sniproxy_harden() {
  local conf acct any others off=${SNIPROXY_ANY_HOST,,} v root=0
  conf=$(bsd_media_rc sniproxy_conf) || conf=""; [[ $APP_OS == linux ]] && { conf=$(app_arg_get unit -c) || conf=""; }
  [[ -f $conf ]] || conf=$(app_file "$APP_ETC/sniproxy.conf" "$APP_ETC/sniproxy/sniproxy.conf") || { report "$APP_TITLE: no settings file found"; return 0; }
  acct=nobody; [[ $APP_OS == linux ]] && acct=daemon
  grep -qE '^[[:space:]]*user[a-z]*[[:space:]]+"?(root|0|toor)"?[[:space:]]*(#.*)?$' "$conf" && root=1
  # "source client" passes the client's own address on; that needs root.
  (( root )) && grep -qE '^[[:space:]]*source[[:space:]]+client' "$conf" && { acct=root; root=0; report "$APP_TITLE runs as root because of 'source client' (transparent proxy) - take both out when the README does not ask for it"; }
  read -r any others < <(sniproxy_facts "$conf")
  if (( any )) && [[ $off != yes ]]; then
    if [[ $off != no ]]; then end_warn "$APP_TITLE: a table entry in $conf (\".* *\") connects every client to whatever server it names, an open proxy - set SNIPROXY_ANY_HOST=\"no\" unless the README wants that"
    elif (( ! others )); then off=""; report "$APP_TITLE: the only table entry connects clients to every server they name; without it nothing would work - write the README's host names into the table of $conf"; fi
  fi
  app_together
  app_edit "$conf" "no root rights, a log, only named hosts (SNIPROXY_ANY_HOST)" sniproxy_edit "$acct" "$off"
  (( root )) && while IFS= read -r v; do [[ -e $v ]] && bsd_media_own "$acct" "$v"; done < <(sed -nE 's/^[[:space:]]*filename[[:space:]]+(\/[^[:space:]]+).*/\1/p' "$conf" | sort -u)
  app_apart
  while IFS= read -r v; do case $v in /tmp/*|/var/tmp/*) report "$APP_TITLE: a log lies in ${v%/*}, where everybody can put a file or a link of that name - move it to /var/log ($v)" ;; esac
  done < <(sed -nE 's/^[[:space:]]*filename[[:space:]]+(\/[^[:space:]]+).*/\1/p' "$conf" | sort -u)
  app_nowrite "$conf" "it says where connections go"
  v=$(sed -nE 's/^[[:space:]]*user[a-z]*[[:space:]]+"?([^"[:space:]#]+).*/\1/p' "$conf" | tail -1); bsd_media_writes /var/log/sniproxy "$( (( root )) && echo "$acct" || echo "${v:-daemon}")" 022 "only the proxy writes its log"
  app_commit done="no root rights, a log, settings only root changes"
}
