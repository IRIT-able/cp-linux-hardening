#!/usr/bin/env bash
# lib/apps/mail.sh - programs around mail: Cyrus IMAP, Courier IMAP/POP3, Rspamd, ClamAV (clamd, freshclam), Amavis, OpenDMARC.
# Each has its own switch (CYRUS_IMAPD_FIX, COURIER_IMAP_FIX, RSPAMD_FIX, CLAMAV_DAEMON_FIX, AMAVIS_FIX, OPENDMARC_FIX; "no" only
# reports). Listen addresses, ports, accounts and people's passwords are never changed, only reported.
#   MAIL_REQUIRE_TLS="yes"    IMAP and POP3 take no password over an unencrypted connection (when there is a certificate)
#   MAIL_KEEP_PROGRAMS=(...)  own programs the README wants these services to run (full paths); others from no package go
#   CLAMAV_TCP_ADDR="..."     the address clamd's TCP port listens on, when it has one
#   AMAVIS_NETWORKS=(...)     other mail servers that hand mail to Amavis over the network
#   OPENDMARC_REJECT="yes"    mail that fails DMARC is refused as its domain asks

app_opt MAIL_REQUIRE_TLS "no"
app_opt_list MAIL_KEEP_PROGRAMS
app_opt CLAMAV_TCP_ADDR ""
app_opt_list AMAVIS_NETWORKS
app_opt OPENDMARC_REJECT "no"

app_register cyrus-imapd "Cyrus IMAP" have="/usr/sbin/cyrmaster /usr/lib/cyrus/bin/master /usr/local/cyrus/libexec/master" unit="cyrus-imapd" rc="cyrus_imapd imapd" names="imap pop3 cyrus cyrus-imap cyrus-pop3d cyrus-common cyrus-imapd2* cyrus-imapd3*"
app_register courier-imap "Courier IMAP and POP3" have="/etc/courier/imapd /etc/courier/pop3d /usr/local/etc/courier-imap/imapd /usr/local/etc/courier-imap/pop3d" \
  unit="courier-authdaemon courier-imap courier-imap-ssl courier-pop courier-pop-ssl" rc="courier-authdaemond courier-imap-imapd courier-imap-imapd-ssl courier-imap-pop3d courier-imap-pop3d-ssl" names="imap pop3 courier courier-imapd courier-pop3 courier-pop3d"
app_register rspamd "Rspamd" have="rspamd" unit="rspamd" rc="rspamd"
app_register clamav-daemon "ClamAV" have="clamd freshclam" unit="clamav-daemon clamav-freshclam" rc="clamav_clamd clamav_freshclam" names="clamav clamd freshclam"
app_register amavis "Amavis" have="amavisd amavisd-new" unit="amavis" rc="amavisd" names="amavisd-new amavis-new"
app_register opendmarc "OpenDMARC" have="opendmarc" unit="opendmarc" rc="opendmarc"

# ---------- shared ----------
mail_on() { [[ ${1,,} =~ ^(1|y|t|on) ]]; }
mail_rc_arg() { [[ $APP_OS == freebsd ]] && app_arg_get rc:"$1" "$2"; }   # rc.conf is only read on FreeBSD
mail_own_program() { # path -> 0 when it is in no package and the README did not name it
  in_list "$1" "${MAIL_KEEP_PROGRAMS[@]}" && return 1
  # FreeBSD's base system may be installed without packages; then nobody knows its files either.
  if [[ $APP_OS == freebsd && $1 =~ ^/(usr/)?(bin|sbin|libexec)/ ]]; then is_pkg_file /bin/sh || return 1; fi
  ! is_pkg_file "$1"
}
# mail_alien "COMMAND LINE": 0 when it runs a program that is in no package (REPLY names it). A script handed to a shell or
# run-parts counts, and so does netcat, which no mail service needs.
mail_alien() {
  local s=$1 w n=0 first="" f words=(); REPLY=""
  s=${s//[\"\'\`;|&<>()]/ }; read -ra words <<<"$s"
  for w in "${words[@]}"; do
    (( n == 0 )) && [[ $w == [A-Za-z_]*=* ]] && continue
    n=$((n+1)); (( n == 1 )) && first=${w##*/}
    case ${w##*/} in nc|nc.*|ncat|netcat|socat) in_list "$w" "${MAIL_KEEP_PROGRAMS[@]}" || { REPLY=$w; return 0; }; continue ;; esac
    [[ $w == /dev/tcp/* || $w == /dev/udp/* ]] && { REPLY=$w; return 0; }
    [[ $w == /* ]] || continue
    if (( n == 1 )); then mail_own_program "$w" && { REPLY=$w; return 0; }; continue; fi
    case $first in
      run-parts) for f in "$w"/*; do [[ -f $f && -x $f ]] && mail_own_program "$f" && { REPLY=$f; return 0; }; done ;;
      sh|bash|dash|ksh|zsh|csh|tcsh|env|sudo|su|nohup|setsid|timeout|nice|perl*|python*|php*|ruby*)
        [[ -f $w ]] && { [[ -x $w || $w == *.sh || $w == *.pl || $w == *.py || $w == *.php || $w == /tmp/* || $w == /var/tmp/* || $w == /dev/shm/* || $w == /home/* ]]; } && mail_own_program "$w" && { REPLY=$w; return 0; } ;;
    esac
  done
  return 1
}
# mail_private FILE ACCOUNT "why": others cannot read it. A group that ACCOUNT is in keeps its right (ssl-cert, sasl), because
# other services read the file through it; app_secret would hand the file to ACCOUNT's own group.
# A key that the settings of another program name is only reported: exim, a database or a broker reads it as its own account.
mail_private() {
  local f m n g; f=$(readlink -f "$1" 2>/dev/null) || return 0; [[ -f $f ]] || return 0
  m=$(_app_fmode "$f"); g=$(_app_fgroup "$f"); (( 8#$m & 8#007 )) || return 0
  if (( 8#$m & 8#004 )) && { mail_shared "$f" || { [[ $1 != "$f" ]] && mail_shared "$1"; }; }; then
    report "$APP_TITLE: every account can read $f ($3), but $REPLY names it too and that program may read it as its own account - give the file a group that both accounts are in, then chmod 640"; return 0; fi
  if (( 8#$m & 8#040 )) && [[ " $(id -Gn "$2" 2>/dev/null) " == *" $g "* ]]; then
    n=$(printf '%o' $(( 8#$m & ~8#007 ))); app_do "$f: mode $m -> $n ($3)" mail_chmod mail_chmod_back "$f" "$m" "$n"
  else app_secret "$f" "$2" "$3"; fi
}
mail_shared() { # KEY -> 0 when another program's settings name it (REPLY: that file)
  local d a=(); declare -F key_other_config >/dev/null || return 1
  for d in /etc/* /usr/local/etc/*; do
    # These programs open their key as root; the rest are the mail services this file is about.
    case ${d##*/} in ssl|ssh|nginx|apache2|apache24|httpd|lighttpd|postfix|dovecot|letsencrypt|haproxy|stunnel|openvpn|imapd*|cyrus*|courier*|authlib|rspamd*) ;; *) [[ -e $d ]] && a+=("$d") ;; esac; done
  REPLY=$(key_other_config "$1" "${a[@]}"); [[ -n $REPLY ]]
}
mail_as() { if [[ $APP_OS == freebsd ]]; then su -m "$1" -c "$2"; else su -s /bin/sh "$1" -c "$2"; fi; }   # ACCOUNT "COMMAND"
# mail_key_fits CERTIFICATE KEY [ACCOUNT]: 0 when they belong together and ACCOUNT can read the key. Without that nobody gets an
# encrypted connection, and refusing the others would lock everybody out.
mail_key_fits() {
  local c k; [[ -f $1 && -f $2 ]] || return 1
  if command -v openssl >/dev/null; then
    c=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null </dev/null); k=$(openssl pkey -in "$2" -passin pass: -pubout 2>/dev/null </dev/null)
    [[ -n $c && $c == "$k" ]] || return 1
  fi
  [[ -z ${3:-} ]] || mail_as "$3" "test -r '$2'" >/dev/null 2>&1 </dev/null
}
mail_chmod() { chmod "$3" "$1"; }
mail_chmod_back() { chmod "$2" "$1"; }
# mail_take ACCOUNT DIR...: what root wrote in the service's own folders while it ran as root goes back to ACCOUNT. Only folders
# of its own (never /var/log itself), as the paths come from the settings file.
mail_take() {
  local a=$1 d dirs=(); shift
  for d; do d=${d%/}
    [[ $d =~ ^(/var|/run|/srv)/[^/] && $d != *..* && $d != *//* ]] || continue
    # The system's own folders below /var hold the files of every service.
    [[ $d =~ ^/var/(at|backups|cache|crash|cron|db|empty|games|lib|local|lock|log|mail|msgs|opt|run|spool|tmp|unbound|yp|spool/(cron|mail)(/.*)?)$ ]] && continue
    # A socket may lie in the folder of another service (/var/spool/postfix): that one keeps its files.
    [[ -d $d && -n $(find "$d" -xdev ! -user root ! -user "$a" -print 2>/dev/null | head -1) ]] && continue
    [[ -d $d && ! -L $d && -n $(find "$d" -xdev -user root -print 2>/dev/null | head -1) ]] && dirs+=("$d")
  done
  (( ${#dirs[@]} )) && app_do "files root wrote in ${dirs[*]} belong to $a again" mail_chown - "$a" "${dirs[@]}"
  return 0
}
mail_chown() { local a=$1; shift; find "$@" -xdev -user root -exec chown -h "$a" {} +; }
# mail_greets PORT...: prints the ports that greet like a mail server, 1 when one does not. The programs behind a port only read
# the settings when somebody connects, so a running master proves little.
mail_greets() {
  local p l rc=0
  for p; do
    l=""; case $p in
      993|995) command -v openssl >/dev/null && IFS= read -r -t 8 l < <(timeout 8 openssl s_client -quiet -connect "127.0.0.1:$p" 2>/dev/null </dev/null) ;;
      *) l=$( { exec 3<>"/dev/tcp/127.0.0.1/$p" && IFS= read -r -t 8 l <&3 && echo "$l"; } 2>/dev/null ) ;; esac
    if [[ $l == "* OK"* || $l == "+OK"* ]]; then echo "$p"; else rc=1; fi
  done
  return $rc
}
# mail_words "LIST" REGEX: the words of LIST that do not match (in lower case)
mail_words() { local w out="" l=(); read -ra l <<<"$1"; for w in "${l[@]}"; do [[ ${w,,} =~ $2 ]] || out+=" $w"; done; echo "${out# }"; }
# mail_values FILE KEY: every active "KEY value" line's value (keys that may be repeated)
mail_values() { _AK=$2 awk 'tolower($1) == tolower(ENVIRON["_AK"]) { sub(/^[ \t]*[^ \t]+[ \t]+/, ""); sub(/[ \t\r]+$/, ""); print }' "$1" 2>/dev/null; }
# mail_nets_stream FILE KEYS perl|ucl NETWORK...: in the lists named KEYS ("a|b") an entry that means "every address" becomes
# NETWORK... (first of all this machine, which was in the old entry too). The rest of each list stays.
mail_nets_stream() {
  local f=$1; local -x _AK=$2 _AF=$3; shift 3
  _AV="$*" awk 'BEGIN { style = ENVIRON["_AF"]; m = split(ENVIRON["_AV"], N, " "); chars = "[0-9A-Za-z.:/" (style == "perl" ? "\\[\\]" : "*") "]" }
    function wild(t) { t = tolower(t); gsub(/[\[\]]/, "", t)
      return t ~ /^[0-9]+(\.[0-9]+)*\/[0-7]$/ || t == "0.0.0.0/0.0.0.0" || t ~ /^[0-9a-f]*:[0-9a-f:]*\/[0-3]$/ || t == "*" }
    function nets(q, all,   i, o) { o = N[1]; if (!all) return o
      for (i = 2; i <= m; i++) o = o (q != "" ? q ", " q N[i] : style == "ucl" ? ", \"" N[i] "\"" : " " N[i]); return o }
    function fix(s, all,   i, c, tok, out, before, k) { out = ""; tok = ""; before = ""; k = length(s)
      for (i = 1; i <= k + 1; i++) { c = (i <= k) ? substr(s, i, 1) : ""
        if (c != "" && c ~ chars) { tok = tok c; continue }
        if (tok != "") { if (wild(tok)) tok = nets(before == "\"" || before == "\047" ? before : "", all); out = out tok; tok = "" }
        out = out c; before = c }
      return out }
    { t = $0; sub(/^[ \t]+/, "", t); if (t ~ /^#/) { print; next }
      if (!inside) {
        # push(@inet_acl, ...) adds to a list; UCL needs no "=" between key and value.
        if (!match($0, "(^|[{;, \t@])(" ENVIRON["_AK"] ")[ \t]*(\\+?=|:|\\[" (style == "perl" ? "|," : "|[ \t][\"0-9*]") ")")) { print; next }
        head = substr($0, 1, RSTART + RLENGTH - 1); if (head ~ /[\["0-9*]$/) head = substr(head, 1, length(head) - 1); rest = substr($0, length(head) + 1)
        if (style == "ucl") { list = (rest ~ /^[^;]*\[/); stop = list ? "]" : ";" } else { list = 1; stop = "" }
        inside = 1 } else { head = ""; rest = $0 }
      if (style == "perl") { tail = ""; if (match(rest, /(^|[ \t])#/)) { tail = substr(rest, RSTART); rest = substr(rest, 1, RSTART - 1) } if (rest ~ /[;)]/) inside = 0 }
      else { p = index(rest, stop); tail = ""; if (p) { tail = substr(rest, p); rest = substr(rest, 1, p - 1); inside = 0 } else if (!list) inside = 0 }
      print head fix(rest, list) tail }' "$f"
}

# mail_same COPY FUNCTION [ARGS]: what FUNCTION prints, or COPY byte for byte when no line is different. awk ends the last line
# with a line end; a stock file without one must not count as changed.
mail_same() {
  local t; t=$("$2" "$1" "${@:3}") || return 1
  if [[ $t == "$(cat "$1")" ]]; then cat "$1"; else printf '%s\n' "$t"; fi
}

# ---------- Cyrus IMAP (imapd.conf(5), cyrus.conf(5)) ----------
cyrus_imapd_parts() { # cyrus.conf -> "SECTION<US>name<US>command<US>listen" for each entry
  awk 'function val(l, k) { if (!match(l, k "[ \t]*=[ \t]*(\"[^\"]*\"|[^ \t\"]+)")) return ""; l = substr(l, RSTART, RLENGTH); sub(/^[^=]*=[ \t]*/, "", l); gsub(/"/, "", l); return l }
    { l = $0; sub(/^[ \t]+/, "", l) } l ~ /^#/ || l == "" { next }
    l ~ /^[A-Za-z]+[ \t]*\{/ { s = l; sub(/[ \t]*\{.*/, "", s); next } l ~ /^\}/ { s = ""; next }
    s != "" { n = l; sub(/[ \t].*/, "", n); printf "%s\037%s\037%s\037%s\n", toupper(s), n, val(l, "cmd"), val(l, "listen") }' "$1"
}
cyrus_imapd_off() { # cyrus.conf COMMAND: entries that run COMMAND commented out
  _AV=$2 awk '/^[ \t]*#/ { print; next } index($0, "cmd=\"" ENVIRON["_AV"] "\"") || index($0, "cmd=" ENVIRON["_AV"] " ") { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}
cyrus_imapd_acl() { # "who rights who rights": without changing and administering rights for everybody
  local w=() out="" i r; read -ra w <<<"$1"
  for (( i = 0; i + 1 < ${#w[@]}; i += 2 )); do r=${w[i+1]}
    case ${w[i],,} in anonymous) continue ;; anyone) case ${r,,} in none|read|post|append) ;; write|all) r=lrs ;; *) r=${r//[wkxteacd]/}; r=${r:-lrs} ;; esac ;; esac
    out+=" ${w[i]} $r"; done
  echo "${out# }"
}
# A setting may also be given for one service only, as SERVICE_key, and wins there.
cyrus_imapd_set() { local s; app_set colon @ "$@"; for s in $cy_names; do app_get colon @ "${s}_$1" >/dev/null && app_set colon @ "${s}_$1" "${@:2}"; done; return 0; }
cyrus_imapd_drop() { local s; app_drop colon @ "$@"; for s in $cy_names; do app_get colon @ "${s}_$1" >/dev/null && app_drop colon @ "${s}_$1" "${@:2}"; done; return 0; }
cyrus_imapd_words() { # KEY REGEX "why": the matching words out of a list
  local s k v n; for s in "" $cy_names; do k=${s:+${s}_}$1; v=$(app_get colon @ "$k") || continue; n=$(mail_words "$v" "$2"); [[ $n == "$(mail_words "$v" '^$')" ]] && continue
    if [[ -n $n ]]; then app_set colon @ "$k" "$n" "$3"; else app_drop colon @ "$k" "$3"; fi; done; return 0; }
cyrus_imapd_sasldb() { # FILE ACCOUNT: Postfix may check passwords in the same file, as its own account
  local f=$1 g p=$APP_ETC/postfix/main.cf t; [[ -f $f ]] || return 0
  g=$(_app_fgroup "$f"); [[ " $(id -Gn "$2" 2>/dev/null) " == *" $g "* ]] || g=$(id -gn "$2" 2>/dev/null)
  if (( 8#$(_app_fmode "$f") & 8#004 )) && id postfix >/dev/null 2>&1 && grep -qsE '^[[:space:]]*smtpd_sasl_auth_enable[[:space:]]*=[[:space:]]*yes' "$p" && [[ " $(id -Gn postfix) " != *" $g "* ]]; then
    t=sasl; getent group sasl >/dev/null 2>&1 || t=$g
    report "$APP_TITLE: every account can read $f (passwords in clear text), but Postfix may need it too - put postfix and $2 into the group $t, then chgrp $t and chmod 640"; return 0; fi
  mail_private "$f" "$2" "passwords in clear text"
}
cyrus_imapd_harden() {
  local conf mconf acct=cyrus x v s n c l d built="" info="" bin="" closes="" cert=0 ports cy_names="" off='~^(0|n|f|of)' dirs=() incs=()
  conf=$(app_get sh /etc/default/cyrus-imapd CONF) || conf=$(mail_rc_arg cyrus_imapd_flags -C) || conf=$APP_ETC/imapd.conf
  mconf=$(app_get sh /etc/default/cyrus-imapd MASTERCONF) || mconf=$(mail_rc_arg cyrus_imapd_flags -M) || mconf=$APP_ETC/cyrus.conf
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  incs=("$conf")   # an included file may include others
  for (( x = 0; x < ${#incs[@]} && x < 20; x++ )); do
    while IFS= read -r v; do in_list "$v" "${incs[@]}" || incs+=("$v"); done < <(sed -n -E 's/^[[:space:]]*@[Ii][Nn][Cc][Ll][Uu][Dd][Ee]:[[:space:]]*([^[:space:]]+).*/\1/p' "${incs[x]}" 2>/dev/null); done
  app_layers "${incs[@]}"
  [[ -f $mconf ]] && while IFS=$'\x1f' read -r s n c l; do [[ $s == SERVICES ]] && cy_names+=" $n"; done < <(cyrus_imapd_parts "$mconf")

  cyrus_imapd_set allowanonymouslogin no "anyone could log in without a password" ok="$off" unset=ok
  cyrus_imapd_words sasl_mech_list '^anonymous$' "a login method without a password"
  if v=$(app_get colon @ sasl_pwcheck_method) && [[ ${v,,} == *alwaystrue* ]]; then
    n=$(mail_words "$v" '^alwaystrue$'); [[ -z $n ]] && { n=auxprop; for x in /run/saslauthd/mux /var/run/saslauthd/mux /var/state/saslauthd/mux; do [[ -S $x ]] && n=saslauthd; done; }
    app_set colon @ sasl_pwcheck_method "$n" "\"alwaystrue\" accepts every password"
  fi
  cyrus_imapd_words admins '^(anonymous|anyone)$' "everybody administered all mailboxes"
  cyrus_imapd_words proxyservers '^(anonymous|anyone)$' "everybody could log in as any user"
  v=$(app_get colon @ defaultacl) && n=$(cyrus_imapd_acl "$v") && [[ $n != "$(mail_words "$v" '^$')" ]] && app_set colon @ defaultacl "${n:-anyone lrs}" "everybody could change or delete new shared mailboxes"
  cyrus_imapd_set failedloginpause 3 "guessing passwords without a pause" ok='!~^0+[smhd]?$' unset=ok
  cyrus_imapd_set umask 077 "mail files readable by every account" ok='~7$' unset=ok
  cyrus_imapd_set httpallowtrace no "TRACE shows a visitor's login data to scripts" ok="$off" unset=ok
  cyrus_imapd_drop httpallowcors "any web site could use a visitor's calendar login" if='^[*]$'
  cyrus_imapd_set prometheus_need_auth admin "statistics open to everyone" ok='!~^none$' unset=ok
  cyrus_imapd_set debug no "debug output" ok="$off" unset=ok
  cyrus_imapd_set sasl_log_level 2 "level 7 writes passwords to the log" ok='<=6' unset=ok
  cyrus_imapd_drop debug_command "a program run for every connection"
  app_set sh /etc/default/cyrus-imapd CYRUS_VERBOSE 0 "debug output" unset=ok

  # TLS 1.0 and 1.1 are in the program's own default.
  v=$(app_get colon @ tls_server_cert || app_get colon @ tls_cert_file); [[ -n $v && $v != disabled && -f $v ]] && cert=1
  x=unset=ok; (( cert )) && x=ok='~^$'
  cyrus_imapd_set tls_versions "tls1_2 tls1_3" "old TLS versions" ok='!~ssl|tls1_0|tls1_1' "$x"
  cyrus_imapd_drop tls_ciphers "allows ciphers without encryption or with broken ones" if='(^|[:, ])[+]?(all|enull|anull|null|export|exp|low|rc4|des|3des|adh|aecdh|md5)([:+, ]|$)|seclevel=0'
  for x in "" $cy_names; do for n in tls_server_key tls_key_file; do v=$(app_get colon @ "${x:+${x}_}$n") && mail_private "$v" "$acct" "the TLS key"; done; done
  if mail_on "$(app_get colon @ allowplaintext)"; then
    if [[ ${MAIL_REQUIRE_TLS,,} != yes ]]; then report "$APP_TITLE: passwords may cross the network unencrypted (allowplaintext in $conf); when every mail program can use TLS, set MAIL_REQUIRE_TLS=\"yes\""
    elif (( cert )) && mail_key_fits "$(app_get colon @ tls_server_cert || app_get colon @ tls_cert_file)" "$(app_get colon @ tls_server_key || app_get colon @ tls_key_file)" "$acct"; then
      cyrus_imapd_set allowplaintext no "MAIL_REQUIRE_TLS: no password without TLS" ok="$off"
    else report "$APP_TITLE: MAIL_REQUIRE_TLS needs a certificate and its key first, which the account $acct can read (tls_server_cert and tls_server_key in $conf)"; fi
  fi

  # The master starts as root and gives that up for this account.
  for x in configdirectory sievedir proc_path mboxname_lockpath; do v=$(app_get colon @ $x) && dirs+=("$v"); done
  while read -r v; do [[ -n $v ]] && dirs+=("$v"); done < <(awk -F: '/^partition-[^:]*:/ { sub(/^[^:]*:[ \t]*/, ""); print }' "$conf")
  if [[ $(app_get colon @ cyrus_user) =~ ^(root|toor|0)$ || $(app_get sh /etc/default/cyrus-imapd CYRUS_USER) =~ ^(root|toor|0)$ ]]; then
    app_together
    app_drop colon @ cyrus_user "every mail process ran as root" if='^(root|toor|0)$'
    app_drop sh /etc/default/cyrus-imapd CYRUS_USER "every mail process ran as root" if='^(root|toor|0)$'
    mail_take "$acct" "${dirs[@]}"
    app_apart
  fi

  for x in "${_APP_LAYERS[@]}"; do
    if grep -qiE '^[^#]*(pass|passwd|password|secret|key_id)[a-z_]*:[[:space:]]*[^[:space:]]' "$x"; then app_secret "$x" "$acct" "a password is in it"; else app_nowrite "$x" "only root changes the settings"; fi
  done
  v=$(app_get colon @ sasl_sasldb_path) || v=$(app_file /etc/sasldb2 /usr/local/etc/sasldb2 /usr/local/etc/sasldb2.db) && cyrus_imapd_sasldb "$v" "$acct"

  if [[ -f $mconf ]]; then
    app_nowrite "$mconf" "it names programs to run"
    # Built from source, the server's own programs are in no package either.
    [[ -x /usr/local/cyrus/libexec/master ]] && ! is_pkg_file /usr/local/cyrus/libexec/master && built=1
    while IFS=$'\x1f' read -r s n c l; do
      if [[ $c == /* ]] && mail_alien "$c" && ! [[ -n $built && $REPLY == /usr/local/cyrus/* ]]; then
        # People read their mail through these: without the line there is no IMAP, POP3 or delivery at all.
        if [[ $s == SERVICES && ( $l == /* || ${l##*:} =~ ^(imaps?|pop3s?|sieve|nntps?|https?|lmtp|csync|mupdate|24|80|110|119|143|443|563|993|995|2003|3905|4190|8008|8080|8443)$ ) ]]; then
          report "$APP_TITLE: service $n in $mconf ($l) runs $REPLY, which is in no package - put the server's own program there (imapd, pop3d, lmtpd ...), unless the README names this one"; continue; fi
        app_edit "$mconf" "$n runs $REPLY, which is in no package (MAIL_KEEP_PROGRAMS keeps it)" mail_same cyrus_imapd_off "$c"; [[ ${l##*:} =~ ^[0-9]+$ ]] && closes+=" ${l##*:}"; continue; fi
      [[ $s == SERVICES ]] || continue
      info+=" $n(${l:-?})"
      [[ $c == lmtpd*" -a"* && $l != /* && $l != localhost:* && $l != 127.0.0.1:* ]] && report "$APP_TITLE: service $n in $mconf takes mail from any machine without a login (lmtpd -a on $l) - bind it to localhost or use the socket, when the mail server is on this machine"
      [[ $c == *" -p "* ]] && report "$APP_TITLE: service $n in $mconf treats every connection as encrypted already (-p) - take that out unless a TLS proxy is in front"
      x=0; for d in /usr/lib/cyrus/bin /usr/local/cyrus/libexec /usr/local/cyrus/sbin /usr/local/cyrus/bin; do [[ -d $d ]] && { (( x == 0 )) && x=1; [[ -e $d/${c%% *} ]] && x=2; }; done
      (( x == 1 )) && [[ $c != /* ]] && report "$APP_TITLE: service $n in $mconf needs ${c%% *}, which is not installed; the server does not start with that line"
    done < <(cyrus_imapd_parts "$mconf")
    info "$APP_TITLE: services in $mconf:$info - take out what the README does not ask for"
  fi
  v=$(app_get colon @ admins) && [[ -n $v ]] && info "$APP_TITLE: administrators of all mailboxes: $v (admins in $conf)"
  v=$(app_get colon @ proxyservers) && [[ -n $v ]] && report "$APP_TITLE: these accounts can log in as any other user: $v (proxyservers in $conf) - only for a cluster of mail servers"
  mail_on "$(app_get colon @ loginuseacl)" && report "$APP_TITLE: whoever has the right \"a\" on somebody's inbox can log in as that user (loginuseacl in $conf)"
  v=$(app_get colon @ notify_external) && mail_alien "$v" && app_drop colon @ notify_external "notices run $REPLY, which is in no package"

  for x in /usr/lib/cyrus/bin/cyr_info /usr/local/cyrus/sbin/cyr_info /usr/local/cyrus/bin/cyr_info; do [[ -x $x ]] && bin=$x; done
  ports=$(is_apply && mail_greets 143 110 | tr '\n' ' ')
  app_commit ${bin:+check="$bin -C $conf conf >/dev/null"} closes="$closes" ${ports:+probe="mail_greets $ports"} done="no logins without a password, no root, no old TLS, no foreign programs"
}

# ---------- Courier IMAP and POP3, courier-authlib (imapd(8), authdaemonrc) ----------
courier_imap_check() { local f; for f; do [[ ! -f $f ]] || sh -n "$f" || return 1; done; }
courier_imap_order() { # file: 0 when a TLS_PROTOCOL without old versions stands above TLS_STARTTLS_PROTOCOL
  awk '/^[ \t]*TLS_PROTOCOL=/ { ok = ($0 ~ /=["\047]?TLSv?1[._][23]/) } /^[ \t]*TLS_STARTTLS_PROTOCOL=/ { good = ok } END { exit !good }' "$1"
}
courier_imap_harden() {
  local dir=/etc/courier auth=/etc/courier acct=courier f p x v s up files=() ports tls gnutls=0
  [[ $APP_OS == freebsd ]] && { dir=$APP_ETC/courier-imap; auth=$APP_ETC/authlib; }
  x=$(PATH=$PATH:/usr/local/bin command -v couriertls) && ldd "$x" 2>/dev/null | grep -q gnutls && gnutls=1

  f=$auth/authdaemonrc
  app_set sh "$f" DEBUG_LOGIN 0 "level 2 writes passwords to the log" unset=ok
  [[ " $(app_get sh "$f" authmodulelist) " == *" authpipe "* ]] && report "$APP_TITLE: logins are also checked by an own program (authpipe in authmodulelist, $f) - look at it, or take the word out"
  for f in "$auth"/auth*rc "$auth"/userdb*; do [[ -f $f ]] && app_secret "$f" "$acct" "passwords of accounts or of the database are in it"; done
  for f in /run/courier/authdaemon /var/run/courier/authdaemon /var/run/authdaemond; do
    [[ -d $f && ! -L ${f%/*} ]] && (( 8#$(_app_fmode "$f") & 8#001 )) && info "$APP_TITLE: every local account can ask the login service about others ($f is open; the package makes it at each start)"; done

  for p in imapd pop3d; do
    f=$dir/$p; s=$f-ssl; [[ -f $f ]] || continue; files+=("$f"); [[ -f $s ]] && files+=("$s")
    up=IMAP; [[ $p == pop3d ]] && up=POP3
    # The start script reads both files, so a key counts in either of them.
    if [[ -f $s ]]; then app_layers "$s" "$f"; else app_layers "$f"; fi
    app_drop sh @ IMAPDEBUGFILE "every session, passwords included, is written to a file"
    app_set sh @ IMAP_UMASK 022 "mail others may write to" ok='~^0*[0-7]?[2367][2367]$' unset=ok
    v=$(app_get sh @ TLS_CERTFILE)
    if [[ -n $v && -f $v ]]; then
      if [[ $p == imapd ]]; then app_set sh @ IMAPDSTARTTLS YES "encryption offered on the normal port" unset=ok; else app_set sh @ POP3_STARTTLS YES "encryption offered on the normal port" unset=ok; fi
      tls=${up}_TLS_REQUIRED
      if [[ ${MAIL_REQUIRE_TLS,,} == yes ]] && ! mail_key_fits "$v" "$(app_get sh @ TLS_PRIVATE_KEYFILE || echo "$v")"; then report "$APP_TITLE: MAIL_REQUIRE_TLS needs a certificate with its key first ($up: TLS_CERTFILE and TLS_PRIVATE_KEYFILE in $s)"
      elif [[ ${MAIL_REQUIRE_TLS,,} == yes ]]; then app_set sh @ "$tls" 1 "MAIL_REQUIRE_TLS: no password without TLS"
      elif ! mail_on "$(app_get sh @ "$tls")"; then report "$APP_TITLE: $up passwords may cross the network unencrypted ($tls in $s); when every mail program can use TLS, set MAIL_REQUIRE_TLS=\"yes\""; fi
      # A file with the certificate alone is public, and other programs may read it.
      grep -qs 'PRIVATE KEY' "$v" && mail_private "$v" "$acct" "the TLS key is in it"
    else report "$APP_TITLE: $up has no certificate (${v:-TLS_CERTFILE in $s}), so passwords cross the network unencrypted; mk${p}cert makes one"; fi
    x=$(app_get sh @ TLS_PRIVATE_KEYFILE) && mail_private "$x" "$acct" "the TLS key"
    if [[ -f $s ]]; then
      # GnuTLS builds (Debian, Ubuntu) read TLS_PRIORITY, OpenSSL builds (FreeBSD) TLS_PROTOCOL. Both allow TLS 1.0 by default.
      if (( gnutls )); then
        # An own choice of ciphers stays and only loses the old versions, unless it adds something broken itself.
        v=$(app_get sh @ TLS_PRIORITY); x=NORMAL; [[ -n $v && ! ${v,,} =~ [+](vers-(tls1\.[01]|ssl)|null|arcfour|rc4|des|3des|md5|anon)|export|vers-ssl|%unsafe ]] && x=$v
        [[ $x == "$v" && ${v,,} =~ -vers-tls1\.0(:|$) && ${v,,} =~ -vers-tls1\.1(:|$) || ${v,,} =~ ^(suiteb|@system)[^+]*$ || ( $x == "$v" && ${v,,} =~ -vers-(tls-)?all ) ]] \
          || app_set sh @ TLS_PRIORITY "$x:-VERS-TLS1.0:-VERS-TLS1.1" "old TLS versions"
      else
        app_set sh @ TLS_PROTOCOL TLSv1.2 "old TLS versions" ok='~^tlsv?1[._][23]'
        # The sample's TLS_STARTTLS_PROTOCOL="$TLS_PROTOCOL" only helps when TLS_PROTOCOL is set above it; the sample does not set
        # it at all, and empty means TLS 1.0. The start script has no other source for the normal port.
        if courier_imap_order "$(_app_now "$s")"; then x=ok='~^[$][{]?tls_protocol'; else x=ok='~^tlsv?1[._][23]'; fi
        app_set sh @ TLS_STARTTLS_PROTOCOL TLSv1.2 "old TLS versions on the normal port" ok='~^tlsv?1[._][23]' "$x"
        app_drop sh @ TLS_CIPHER_LIST "allows ciphers without encryption or with broken ones" if='(^|[:, ])[+]?(all|enull|anull|null|export|exp|low|rc4|des|3des|adh|aecdh|md5)([:+, ]|$)|seclevel=0'
      fi
    fi
    for x in "${_APP_LAYERS[@]}"; do
      app_nowrite "$x" "root's start script runs this file"
      # These files are shell scripts that root runs; settings are all they should hold.
      v=$(awk '/^[ \t]*(#|$)/ { next } more { more = ($0 ~ /\\$/); next } !/^[ \t]*(export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*=("[^"`]*"|\047[^\047]*\047|[^ \t;&|<>()`"\047]*)[ \t]*(#.*)?$/ || /\$\(/ { print NR; } { more = ($0 ~ /\\$/) }' "$x" | tr '\n' ' ')
      [[ -n $v ]] && report "$APP_TITLE: $x is run by root's start script and has more than settings in line $v- look at it"
    done
    x=$(app_get sh @ SENDMAIL) && mail_alien "$x" && app_set sh @ SENDMAIL /usr/sbin/sendmail "mail sent from the outbox went through $REPLY, which is in no package"
  done
  ports=$(is_apply && mail_greets 143 110 993 995 | tr '\n' ' ')
  app_commit check="courier_imap_check ${files[*]}" ${ports:+probe="mail_greets $ports"} done="no passwords in logs, no old TLS, password files private"
}

# ---------- Rspamd (rspamd.com/doc/workers/controller, /configuration) ----------
# UCL files: PART.inc of the package, then local.d/PART.inc, then override.d/PART.inc. The last one that has a key wins.
# A key may be written "key = value;", "key: value" or "key value;", several in one line, in quotes, or in a section of
# rspamd.conf.local. rspamd_ucl reads and changes all of these.
rspamd_ucl() { # get|set|add FILE SECTION KEY [VALUE REGEX]. SECTION: "worker controller"; empty for the .inc files, which are inside one already
  # get prints every value (each item of a list). set gives VALUE to the ones that match REGEX (in lower case).
  # add puts KEY at the start of each SECTION that has none of the keys REGEX names; have prints how many such sections there are.
  _AO=$1 _AS=$3 _AK=$4 _AV=${5:-} _AR=${6:-} awk '
    function str(s,   i, c) { for (i = 2; i <= length(s); i++) { c = substr(s, i, 1); if (c == "\\") { i++; continue } if (c == "\"") return i } return length(s) }
    function bare(v) { return v ~ /^".*"$/ ? substr(v, 2, length(v) - 2) : v }
    function here(   i, h) { h = ""; for (i = 1; i <= dp; i++) h = h (i > 1 ? "/" : "") ST[i]; return h == ENVIRON["_AS"] }
    function put(n) { out = out substr(L, 1, n); L = substr(L, n + 1) }
    function word(   n) { if (L ~ /^"/) return str(L); if (lst) match(L, /^[^ \t\r,\[\]"#]+/); else match(L, /^[^ \t\r;,{}\[\]"=:#]+/); n = RLENGTH; return n > 0 ? n : 1 }
    BEGIN { op = ENVIRON["_AO"]; get = (op == "get" || op == "have"); K = ENVIRON["_AK"] }
    { L = $0; out = ""
      if (hd != "") { if (L == hd) hd = ""; if (!get) print; next }   # a text over several lines (<<EOD)
      tag = ""; if (match(L, /<<[A-Z]+[ \t\r]*$/)) { tag = substr(L, RSTART + 2); sub(/[ \t\r]+$/, "", tag) }
      if (!lst) { st = 1; if (hdr != "") old = hdr; hdr = "" }
      while (L != "") {
        c = substr(L, 1, 1)
        if (cm) { n = index(L, "*/"); if (n) { put(n + 1); cm = 0 } else put(length(L)); continue }
        if (substr(L, 1, 2) == "/*") { cm = 1; put(2); continue }
        if (c == "#") { put(length(L)); continue }
        if (c ~ /[ \t\r]/) { put(1); continue }
        if (lst) { if (c == "[") lst++; else if (c == "]") { if (!--lst) mine = 0 } else if (c != ",") { n = word(); if (mine && get) { print bare(substr(L, 1, n)); found = 1 } put(n); continue } put(1); continue }
        if (c == ";" || c == ",") { st = 1; old = hdr = ""; put(1); continue }
        if (c == "{") { ST[++dp] = (hdr != "" ? hdr : old); st = 1; old = hdr = ""; put(1)
          if ((op == "add" || op == "have") && here()) { sec++; has[sec] = 0; if (op == "add") out = out "\001" sec "\001" } continue }
        if (c == "}") { if (dp) dp--; st = 1; old = hdr = ""; put(1); continue }
        if (c == "[") { lst = 1; put(1); continue }
        if (c == "=" || c == ":") { put(1); continue }
        n = word(); w = bare(substr(L, 1, n)); put(n)
        if (!st) { hdr = hdr " " w; continue }
        st = 0; hdr = w; if (op == "add" || op == "have") { if (here() && w ~ ENVIRON["_AR"]) has[sec] = 1; continue }
        if (w != K || !here()) continue
        match(L, /^[ \t]*(\+?[=:])?[ \t]*/); if (RLENGTH < 1) continue
        put(RLENGTH); if (L ~ /^\{/) continue
        if (L ~ /^\[/) { mine = 1; continue }
        if (L ~ /^"/) n = str(L); else { match(L, /^[^;,}#]*/); v = substr(L, 1, RLENGTH); sub(/[ \t\r]+$/, "", v); n = length(v) }
        v = bare(substr(L, 1, n))
        if (get) { print v; found = 1 } else if (tolower(v) ~ ENVIRON["_AR"]) { out = out ENVIRON["_AV"]; L = substr(L, n + 1); continue }
        put(n) }
      hd = tag; if (op == "add") all[++rows] = out; else if (!get) print out }
    END { if (op == "get") exit !found
      if (op == "have") { for (i = 1; i <= sec; i++) if (!has[i]) found++; print found + 0 }
      if (op == "add") for (i = 1; i <= rows; i++) { for (n = 1; n <= sec; n++) sub("\001" n "\001", has[n] ? "" : " " K " = " ENVIRON["_AV"] ";", all[i]); print all[i] } }' "$2"
}
rspamd_section() { # PART FILE -> the section of FILE that PART's settings stand in
  [[ $2 == */rspamd.conf* ]] || return 0
  case $1 in worker-proxy.inc) echo "worker rspamd_proxy" ;; worker-*) local w=${1#worker-}; echo "worker ${w%.inc}" ;; *) echo "${1%.*}" ;; esac
}
rspamd_places() { local f; for f in "$rsdir/rspamd.conf" "$rsdir/$1" "$rsdir/local.d/$1" "$rsdir"/rspamd.conf.local "$rsdir/override.d/$1" "$rsdir"/rspamd.conf{.local.override,.override}; do [[ -f $f ]] && echo "$f"; done; return 0; }
rspamd_get() { # PART KEY -> REPLY: the file whose value counts, RSVAL: the value, RSVALS: all of them, when it is a list
  local f v rc=1; while IFS= read -r f; do v=$(rspamd_ucl get "$(_app_now "$f")" "$(rspamd_section "$1" "$f")" "$2") && { rc=0; REPLY=$f; RSVALS=$v; RSVAL=${v##*$'\n'}; }; done < <(rspamd_places "$1"); return $rc
}
rspamd_put() { rspamd_ucl set "$1" "$2" "$3" "$4" "$5"; }   # FILE SECTION KEY VALUE REGEX
rspamd_pw_stream() { # FILE SECTION KEY PASSWORD [add|REGEX]: an empty password (or one that matches) becomes this one, stored as a hash
  # Not in an audit, and not as root: rspamadm leaves a cache file in the service's folder.
  local h=""; is_apply && h=$(mail_as "$acct" "$(PATH=$PATH:/usr/local/bin command -v rspamadm) pw --encrypt --quiet --password '$4'" 2>/dev/null </dev/null | tr -d '[:space:]'); [[ $h == \$* ]] || h=$4
  if [[ ${5:-} == add ]]; then rspamd_ucl add "$1" "$2" "$3" "\"$h\"" "$RSOPEN"; else rspamd_ucl set "$1" "$2" "$3" "\"$h\"" "${5:-^$}"; fi
}
rspamd_far() { grep -vE '^(localhost|127\.|\[?::1|/|systemd:|\{=)' <<<"$1" | paste -sd' ' -; }   # the addresses other machines reach ({= =}: FreeBSD's default, localhost)
RSOPEN='^(password|secure_ip)$|^[.]include$'   # a web page section with none of these lets everyone in, enable_password or not
rspamd_sock_stream() { # control_socket without rights for others
  awk '/^[ \t]*#/ { print; next } /control_socket/ && match($0, /mode[ \t]*=[ \t]*[0-7]+/) { m = substr($0, RSTART, RLENGTH); if (m ~ /[1-7]$/) { $0 = substr($0, 1, RSTART - 1) "mode=0600" substr($0, RSTART + RLENGTH) } } { print }' "$1"
}
rspamd_check() { # as the service's own account: run by root, the test leaves cache files of root in the service's folder
  local a=$1 b=$2 c=$3
  if [[ $APP_OS == freebsd ]]; then su -m "$a" -c "$b configtest -c $c"; else su -s /bin/sh "$a" -c "$b configtest -c $c"; fi
}
rspamd_harden() {
  local rsdir=$APP_ETC/rspamd acct=_rspamd f p k v x bin files=() RSVAL="" RSVALS="" open=0
  [[ $APP_OS == freebsd ]] && acct=rspamd
  [[ -f $rsdir/rspamd.conf ]] || { report "$APP_TITLE: no settings file $rsdir/rspamd.conf"; return; }
  x=""; [[ $APP_OS == freebsd ]] && x=$(_app_rc_get rspamd_worker_user)
  app_together
  app_user "$acct" "a mail filter needs no root rights" own="/var/lib/rspamd /var/log/rspamd /run/rspamd"
  # With -i the processes that read the mail stay root, whatever -u says; without it the program refuses to run them as root.
  for p in unit rc:rspamd_flags; do
    app_arg_drop $p "-i|--insecure" "it lets every process stay root"
    app_arg_drop $p "-d|--debug" "debug output with parts of the mails"
  done
  app_rc rspamd_worker_user "$acct" "a mail filter needs no root rights" ok='!~^(root|toor|0)$' unset=ok
  app_rc rspamd_worker_group "$acct" "nor root's group" ok='!~^(root|wheel|0)$' unset=ok
  # The start script does not hand the files over that the workers wrote as root.
  [[ $x =~ ^(root|toor|0)$ ]] && mail_take "$acct" /var/db/rspamd /var/log/rspamd /var/run/rspamd
  app_apart

  for f in "$rsdir"/{,local.d/,override.d/}{worker-controller.inc,worker-fuzzy.inc,worker-normal.inc,worker-proxy.inc,options.inc} "$rsdir"/rspamd.conf{,.local,.local.override,.override}; do [[ -f $f ]] && files+=("$f"); done
  rspamd_get worker-controller.inc secure_ip && grep -qE '(^|[^0-9])0(\.0)*/0|::/0|^[*]' <<<"$RSVALS" && open=1
  for f in "${files[@]}"; do
    app_edit "$f" "secure_ip: everyone administered the filter without a password" mail_same mail_nets_stream secure_ip ucl 127.0.0.1 ::1
    app_edit "$f" "allow_update: everyone could change the fuzzy hashes" mail_same mail_nets_stream allow_update ucl 127.0.0.1 ::1
    app_edit "$f" "local networks: mail from everywhere passed as our own, without the usual checks" mail_same mail_nets_stream 'local_addrs|local_networks' ucl 127.0.0.1 ::1
    app_edit "$f" "control_socket: any local account controlled the filter" mail_same rspamd_sock_stream
    app_nowrite "$f" "only root changes the settings"
  done

  # Without a password and without secure_ip everyone gets in; an empty one works for whoever sends an empty one.
  if ! rspamd_get worker-controller.inc password; then
    f=$rsdir/local.d/worker-controller.inc; x=$(grep -lsE '^([^#]*[;{"[:space:]])?(password|\.include)' "$rsdir"/{worker-controller.inc,{local,override}.d/worker-controller.inc,rspamd.conf.*} 2>/dev/null | head -1)
    if [[ -n $x ]]; then report "$APP_TITLE: no password for the web page was found, but $x names one or includes other files - look whether it has one"
    else app_together
      app_set eq "$f" password '"";' "the web page had no password: a new one" create
      app_edit "$f" "password: stored as a hash" mail_same rspamd_pw_stream "" password "$(app_password rspamd-web)"; app_secret "$f" "$acct" "a password is in it"; app_apart; fi
  # Whoever used the page over the network without a password needs one now, and the program refuses its default "q1" from there.
  elif [[ $open == 1 && $RSVAL == q1 ]]; then
    f=$REPLY; if rspamd_get worker-controller.inc bind_socket && [[ -n $(rspamd_far "$RSVALS") ]]; then
      app_together
      [[ $f == "$rsdir"/worker-controller.inc || $f == "$rsdir/rspamd.conf" ]] && { f=$rsdir/local.d/worker-controller.inc; app_set eq "$f" password '"q1";' "a password for the network" create; }
      app_edit "$f" "password: the default one does not work over the network, a new one" mail_same rspamd_pw_stream "$(rspamd_section worker-controller.inc "$f")" password "$(app_password rspamd-web)" '^q1$'
      app_secret "$f" "$acct" "a password is in it"; app_apart; fi
  fi
  for f in "$rsdir"/rspamd.conf.*; do
    [[ -f $f && $(rspamd_ucl have "$f" "worker controller" password "" "$RSOPEN") != 0 ]] || continue
    app_edit "$f" "the web page had no password: a new one" mail_same rspamd_pw_stream "worker controller" password "$(app_password rspamd-web)" add; app_secret "$f" "$acct" "a password is in it"; done
  for k in password enable_password; do
    x=""; rspamd_get worker-controller.inc $k && x=$REPLY
    while IFS= read -r f; do
      # Each worker section of rspamd.conf.local stands for itself; of the other files only the last one counts.
      [[ $f == "$x" || $f == */rspamd.conf.* ]] || continue
      p=$(rspamd_section worker-controller.inc "$f"); v=$(rspamd_ucl get "$(_app_now "$f")" "$p" $k) || continue
      if grep -qx '' <<<"$v"; then app_edit "$f" "$k was empty: a new one" mail_same rspamd_pw_stream "$p" $k "$(app_password rspamd-web)"; app_secret "$f" "$acct" "a password is in it"
      # The program itself refuses its default "q1" from other machines, so that one is only for this machine.
      elif v=${v##*$'\n'}; [[ $v != q1 && $v != \$* ]] && app_weak_password "$v"; then report "$APP_TITLE: the web page's $k in $f is weak - put the output of \"rspamadm pw\" there and tell those who use it"; fi
    done < <(rspamd_places worker-controller.inc)
  done
  if rspamd_get worker-controller.inc secure_ip; then
    v=$(mail_words "$(tr ',;\n' '   ' <<<"$RSVALS")" '^(127\.[0-9./]+|::1(/128)?|localhost)$')
    [[ -n $v ]] && report "$APP_TITLE: these machines administer the filter without a password: $v (secure_ip in $REPLY) - only the ones the README names"
  fi
  for p in worker-controller:"web page and administration" worker-normal:"mail scanner" worker-proxy:"mail scanner for mail servers"; do
    rspamd_get "${p%%:*}.inc" bind_socket || continue
    v=$(rspamd_far "$RSVALS")
    [[ -z $v ]] || report "$APP_TITLE: ${p#*:} listens on $v ($REPLY) - localhost when only this machine uses it"
  done
  for f in spf dkim dmarc phishing; do rspamd_get $f.conf enabled && ! mail_on "$RSVAL" && report "$APP_TITLE: the $f check is switched off (enabled = $RSVAL in $REPLY)"; done
  if rspamd_get actions.conf reject && { v=${RSVAL%%[!0-9]*}; [[ $RSVAL == null ]] || (( 10#${v:-0} >= 100 )); }; then report "$APP_TITLE: hardly any spam is refused (reject = $RSVAL in $REPLY; the program's own value is 15)"; fi
  while IFS= read -r f; do
    p=$(rspamd_section logging.inc "$f")
    app_edit "$f" "level: too little, or everything with parts of the mails, in the log" mail_same rspamd_put "$p" level '"info"' '^(silent|error|critical|debug.*)$'
    app_edit "$f" "filename: nothing was logged" mail_same rspamd_put "$p" filename '"$'"LOGDIR/rspamd.log\"" '^/dev/null$'
  done < <(rspamd_places logging.inc)

  while IFS= read -r f; do app_secret "$f" "$acct" "a password is in it"; done < <(grep -lE '^[^#]*(password|secret|token|api_?key)[a-z_]*[[:space:]]*[=:]' "$rsdir"/local.d/* "$rsdir"/override.d/* "$rsdir"/rspamd.conf.* 2>/dev/null | grep -vE '\.(example|sample|dist)$')
  for f in /var/lib/rspamd/dkim/*.key /var/db/rspamd/dkim/*.key; do [[ -f $f ]] && mail_private "$f" "$acct" "a DKIM key: who has it can sign mail for the domain"; done
  while IFS= read -r f; do report "$APP_TITLE: $f runs commands (os.execute or io.popen) for the mails it sees - look at it"; done \
    < <(grep -lE '^[^-]*(os\.execute|io\.popen)' "$rsdir"/rspamd.local.lua "$rsdir"/lua.local.d/*.lua "$rsdir"/plugins.d/*.lua "$rsdir"/plugins.d/*/*.lua 2>/dev/null)

  bin=$(PATH=$PATH:/usr/local/bin command -v rspamadm)
  app_commit ${bin:+check="rspamd_check $acct $bin $rsdir/rspamd.conf"} wait=60 done="administration needs a password or this machine, own account, log on"
}

# ---------- ClamAV: clamd.conf(5), freshclam.conf(5) ----------
clamav_daemon_check() { # both programs read their file before they print the version, and fail when it is wrong
  { [[ ! -f $1 ]] || ! command -v clamd >/dev/null || clamd --version --config-file="$1"; } && { [[ ! -f $2 ]] || ! command -v freshclam >/dev/null || freshclam --version --config-file="$2"; }
}
clamav_daemon_join()  { if [[ $APP_OS == freebsd ]]; then pw groupmod "$1" -m "$2"; else usermod -aG "$1" "$2"; fi; }
clamav_daemon_leave() { if [[ $APP_OS == freebsd ]]; then pw groupmod "$1" -d "$2"; else gpasswd -d "$2" "$1"; fi; }
clamav_daemon_enabled() { if [[ $APP_OS == freebsd ]]; then svc_enabled "$1"; else systemctl is-enabled --quiet "$1" 2>/dev/null; fi; }
clamav_daemon_harden() {
  local conf fresh acct=clamav k v f db x dirs=()
  PATH=$PATH:/usr/local/sbin:/usr/local/bin
  conf=$(app_file "$APP_ETC/clamav/clamd.conf" "$APP_ETC/clamd.conf") || conf=$APP_ETC/clamav/clamd.conf
  fresh=$(app_file "$APP_ETC/clamav/freshclam.conf" "$APP_ETC/freshclam.conf") || fresh=$APP_ETC/clamav/freshclam.conf
  # The first line of a repeated key counts in both files.
  if [[ -f $conf ]]; then
    for k in DatabaseDirectory LogFile LocalSocket PidFile; do v=$(app_get sp "$conf" $k first) || continue; [[ $k == DatabaseDirectory ]] || v=${v%/*}; in_list "$v" "${dirs[@]}" || dirs+=("$v"); done
    x=$(app_get sp "$conf" User first)
    if [[ -z $x || $x =~ ^(root|toor|0)$ ]] && id "$acct" >/dev/null 2>&1; then
      app_together; app_set sp "$conf" User "$acct" "a program that opens every hostile file must not be root" first; mail_take "$acct" "${dirs[@]}"
      # Amavis unpacks mail into a folder of its own group. Without that group the scanner reads nothing there and mail stops.
      _app_have amavisd amavisd-new && for x in amavis vscan; do
        id "$x" >/dev/null 2>&1 && v=$(id -gn "$x") && [[ $v != root && $v != wheel && " $(id -Gn "$acct") " != *" $v "* ]] && app_do "$acct joins the group $v, to read the mails Amavis unpacks" clamav_daemon_join clamav_daemon_leave "$v" "$acct"; done
      app_apart
    fi
    if v=$(app_get sp "$conf" VirusEvent first) && mail_alien "$v"; then app_drop sp "$conf" VirusEvent "it runs $REPLY, which is in no package (MAIL_KEEP_PROGRAMS keeps it)"; fi
    app_set sp "$conf" Debug no "debug output" first unset=ok
    app_set sp "$conf" LeaveTemporaryFiles no "copies of scanned files stayed in the temporary folder" first unset=ok
    app_set sp "$conf" BytecodeUnsigned no "programs in signatures that nobody signed" first unset=ok
    # Without these the scanner calls such files clean.
    for k in ScanMail ScanArchive ScanPE ScanELF ScanOLE2 ScanPDF ScanHTML ScanSWF ScanXMLDOCS ScanHWP3 ScanOneNote ScanImage; do app_set sp "$conf" $k yes "files of this kind were not looked into" first unset=ok; done
    for k in Bytecode PhishingSignatures PhishingScanURLs HeuristicAlerts AlgorithmicDetection; do app_set sp "$conf" $k yes "a part of the detection was off" first unset=ok; done
    app_set sp "$conf" MaxScanSize 400M "0 means no limit: one file can fill the machine" first ok='!~^0+[kmg]?$' unset=ok
    app_set sp "$conf" MaxFileSize 100M "0 means no limit" first ok='!~^0+[kmg]?$' unset=ok
    app_set sp "$conf" MaxRecursion 17 "0 means no limit: an archive in itself never ends" first ok='!~^0+$' unset=ok
    app_set sp "$conf" MaxFiles 10000 "0 means no limit" first ok='!~^0+$' unset=ok
    app_set sp "$conf" MaxScanTime 120000 "0 means no limit" first ok='!~^0+$' unset=ok
    app_set sp "$conf" SelfCheck 600 "0: new signatures were never read" first ok='!~^0+$' unset=ok
    app_drop sp "$conf" LogFile "nothing was logged" if='^/dev/null$'
    app_get sp "$conf" LogFile first >/dev/null || app_set sp "$conf" LogSyslog yes "nothing was logged" first
    # Every account may talk to the socket, and this command ends the scanner. Older versions do not know the setting.
    clamconf -g clamd.conf 2>/dev/null | grep -q EnableShutdownCommand && app_set sp "$conf" EnableShutdownCommand no "whoever reaches the socket could stop the scanner" first
    if v=$(app_get sp "$conf" TCPSocket first); then
      x=$(mail_values "$(_app_now "$conf")" TCPAddr | tr '\n' ' ')
      if [[ -n $CLAMAV_TCP_ADDR ]]; then [[ -z $(mail_words "$CLAMAV_TCP_ADDR" '^(localhost|127\..*|::1)$') ]] && listen_stays "$APP_TITLE" "$v" TCPAddr "" "CLAMAV_TCP_ADDR=\"$CLAMAV_TCP_ADDR\""
        app_set sp "$conf" TCPAddr "$CLAMAV_TCP_ADDR" "CLAMAV_TCP_ADDR" first
      elif [[ -z $(mail_words "$x" '^(localhost|127\..*|::1)$') && -n $x ]]; then :
      elif listen_stays "$APP_TITLE" "$v" TCPAddr "$conf"; then :
      else report "$APP_TITLE: clamd takes orders from the network without a login (TCPSocket $v on ${x:-every address }in $conf); when only this machine uses it, set CLAMAV_TCP_ADDR=\"127.0.0.1\""; fi
    fi
    for k in ExcludePath OnAccessExcludePath OnAccessExcludeUname; do while IFS= read -r v; do
      [[ $v =~ ^\^?/(proc|sys|dev|run)(/|\$|$) || $v == "$acct" ]] || report "$APP_TITLE: never scanned: $k $v ($conf) - take the line out unless the README has a reason"; done < <(mail_values "$conf" $k); done
    app_nowrite "$conf" "only root changes the settings"
  fi
  if [[ $APP_OS == linux ]]; then
    # systemd opens the socket, so its unit decides about the network, not clamd.conf.
    for f in /etc/systemd/system/clamav-daemon.socket /etc/systemd/system/clamav-daemon.socket.d/*.conf; do [[ -f $f ]] || continue
      while IFS= read -r v; do [[ -z $v || $v == /* || $v == 127.* || $v == '[::1]'* ]] || report "$APP_TITLE: clamd takes orders from the network without a login (ListenStream=$v in $f) - 127.0.0.1:${v##*:} when only this machine uses it"; done < <(sed -n -E 's/^[[:space:]]*ListenStream[[:space:]]*=[[:space:]]*//p' "$f")
    done
  fi

  db=/var/lib/clamav; [[ $APP_OS == freebsd ]] && db=/var/db/clamav
  if [[ -f $fresh ]]; then
    v=$(app_get sp "$fresh" DatabaseDirectory first) && db=$v
    if [[ $(app_get sp "$fresh" DatabaseOwner first) =~ ^(root|toor|0)$ ]] && id "$acct" >/dev/null 2>&1; then
      app_together; app_set sp "$fresh" DatabaseOwner "$acct" "a download from the internet needs no root rights" first; mail_take "$acct" "$db" /var/log/clamav; app_apart
    fi
    for k in OnUpdateExecute OnErrorExecute OnOutdatedExecute; do
      v=$(app_get sp "$fresh" $k first) && mail_alien "$v" && app_drop sp "$fresh" $k "it runs $REPLY, which is in no package (MAIL_KEEP_PROGRAMS keeps it)"; done
    app_set sp "$fresh" Checks 12 "never looked for new signatures" first ok='>=1' unset=ok
    app_set sp "$fresh" TestDatabases yes "a broken download would stop the scanner" first unset=ok
    app_set sp "$fresh" Bytecode yes "a part of the signatures was never fetched" first unset=ok
    app_set sp "$fresh" Debug no "debug output" first unset=ok
    app_drop sp "$fresh" UpdateLogFile "nothing was logged" if='^/dev/null$'
    app_get sp "$fresh" UpdateLogFile first >/dev/null || app_set sp "$fresh" LogSyslog yes "nothing was logged" first
    for k in DatabaseMirror PrivateMirror DatabaseCustomURL; do while IFS= read -r v; do
      [[ $k == DatabaseMirror && $v =~ ^(https?://)?[A-Za-z0-9.-]*\.clamav\.net/?$ ]] || report "$APP_TITLE: signatures come from $v ($k in $fresh) - the maker's server is database.clamav.net"; done < <(mail_values "$fresh" $k); done
    while IFS= read -r v; do report "$APP_TITLE: signatures left out: $v (ExcludeDatabase in $fresh) - take the line out unless the README has a reason"; done < <(mail_values "$fresh" ExcludeDatabase)
    v=$(app_get sp "$fresh" HTTPProxyServer first) && info "$APP_TITLE: updates go through the proxy $v ($fresh)"
    if app_get sp "$fresh" HTTPProxyPassword first >/dev/null; then app_secret "$fresh" "$acct" "the proxy's password is in it"; else app_nowrite "$fresh" "only its owner changes the settings"; fi
  fi
  if [[ -d $db ]]; then
    x=$(find "$db"/ -name 'daily.c[lv]d' 2>/dev/null | head -1)
    if [[ -z $x ]]; then report "$APP_TITLE: no signatures in $db - start freshclam (it needs the internet)"
    elif [[ -n $(find "$x" -mtime +7 2>/dev/null) ]]; then report "$APP_TITLE: the signatures in $db are older than a week - is freshclam running?"; fi
  fi
  # A stopped updater that starts at boot is started below; one that is switched off stays off, as a cron job may do its work.
  for x in "${APP_UNITS[@]}"; do [[ $x == *freshclam* ]] && ! _app_running "$x" && ! clamav_daemon_enabled "$x" && report "$APP_TITLE: $x is switched off, so no new signatures arrive - enable it, unless a cron job runs freshclam"; done
  # It answers only after it has read all signatures, which can take a minute.
  x=""; pgrep -x clamd >/dev/null 2>&1 && command -v clamdscan >/dev/null && x="clamdscan --config-file=$conf --ping 1"
  app_commit check="clamav_daemon_check $conf $fresh" ${x:+probe="$x"} wait=180 done="own account, all file kinds scanned, limits, log on, no foreign programs"
}

# ---------- Amavis (amavisd.conf is Perl; the package's conf.d files are read in order) ----------
# Several statements may stand in one line. _AO=set: NAME's value becomes _AV when it matches _AR; _AO=get: prints the last one.
amavis_awk() {
  awk 'BEGIN { k = ENVIRON["_AK"]; if (k !~ /^@/) k = "$" k; get = (ENVIRON["_AO"] == "get") }
    { s = $0; out = ""
      while (1) { match(s, /^[ \t]*/); t = substr(s, RLENGTH + 1); out = out substr(s, 1, RLENGTH); if (t == "" || t ~ /^#/) { out = out t; break }
        p = index(t, ";"); r = substr(t, length(k) + 1)
        if (index(t, k) == 1 && match(r, /^[ \t]*=[ \t]*/) && substr(r, RLENGTH + 1, 1) !~ /[=~]/ && (p || get)) {
          eq = substr(r, 1, RLENGTH); v = substr(r, RLENGTH + 1); q = index(v, ";"); if (q) v = substr(v, 1, q - 1)
          w = v; gsub(/["\047]/, "", w); sub(/[ \t]+$/, "", w); last = w; found = 1; w = tolower(w); gsub(/[ \t()]/, "", w)
          if (!get && w ~ ENVIRON["_AR"]) { out = out k eq ENVIRON["_AV"]; s = substr(t, length(k) + length(eq) + length(v) + 1); continue } }
        if (!p) { out = out t; break }
        out = out substr(t, 1, p); s = substr(t, p + 1) }
      if (!get) print out }
    END { if (get) { if (found) print last; exit !found } }' "$@"
}
amavis_scalar() { _AO=set _AK=$2 _AV=$3 _AR=$4 amavis_awk "$1"; }   # FILE NAME (a list: @NAME) VALUE REGEX (in lower case)
amavis_get() { _AO=get _AK=$1 amavis_awk "${_APP_LAYERS[@]}"; }      # NAME -> the last value, without quotes
amavis_harden() {
  local conf acct=amavis bin f v port nets=(127.0.0.1 '[::1]') local_mta=0 x
  if [[ $APP_OS == freebsd ]]; then acct=vscan; conf=$(app_file "$APP_ETC/amavisd.conf") || { report "$APP_TITLE: no settings file $APP_ETC/amavisd.conf"; return; }; app_layers "$conf"
    # The port installs this one too, but it only counts when the settings or the command line name it.
    grep -qsE '^[^#]*amavisd-custom\.conf' "$conf" /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/amavisd && app_layers "$conf" "$APP_ETC/amavisd-custom.conf"
  else
    # Read with run-parts, so a name with a dot (50-user.bak) does not count.
    set --; for f in /etc/amavis/conf.d/*; do [[ -f $f && ${f##*/} =~ ^[A-Za-z0-9_-]+$ ]] && set -- "$@" "$f"; done; [[ -f ${1:-} ]] || { report "$APP_TITLE: no settings files in /etc/amavis/conf.d"; return; }
    app_layers "$@"; fi
  bin=$(PATH=$PATH:/usr/sbin:/usr/local/sbin; command -v amavisd || command -v amavisd-new)

  app_together
  app_user "$acct" "a program that unpacks hostile files must not be root" own="/var/lib/amavis /run/amavis /var/run/amavis /var/amavis /var/virusmails"
  # The program ends at once when it is still root, so this also makes it start again.
  app_edit @ "daemon_user: not root" mail_same amavis_scalar daemon_user "'$acct'" '^(root|toor|0)$'
  for v in daemon_group @daemon_groups; do app_edit @ "$v: not root's group" mail_same amavis_scalar "$v" "'$(id -gn "$acct" 2>/dev/null || echo "$acct")'" '^(root|wheel|0)$'; done
  app_apart

  # Whoever may hand mail in gets it passed on as checked. A mail server on this machine needs only this machine.
  port=$(amavis_get inet_socket_port); port=${port//[!0-9]/ }; read -r port _ <<<"$port"; port=${port:-10024}
  grep -rqsE "(127\.0\.0\.1|localhost|::1)\]?:+$port" /etc/postfix/main.cf /etc/postfix/master.cf /etc/exim4 /etc/mail "$APP_ETC/postfix/main.cf" "$APP_ETC/postfix/master.cf" "$APP_ETC/exim" && local_mta=1
  if (( local_mta || ${#AMAVIS_NETWORKS[@]} )); then
    app_edit @ "inet_acl: every machine could hand in mail as checked" mail_same mail_nets_stream inet_acl perl "${nets[@]}" "${AMAVIS_NETWORKS[@]}"
  else
    for f in "${_APP_LAYERS[@]}"; do mail_same "$f" mail_nets_stream inet_acl perl "${nets[@]}" | cmp -s - "$f" || report "$APP_TITLE: every machine may hand in mail, which goes on as checked (inet_acl in $f) - name the mail servers in AMAVIS_NETWORKS"; done
  fi
  app_edit @ "mynetworks: mail from everywhere passed as our own" mail_same mail_nets_stream mynetworks perl 127.0.0.0/8 '[::1]'
  if v=$(amavis_get inet_socket_bind); then
    [[ $v =~ (^|[^0-9])127\.|localhost ]] || report "$APP_TITLE: it listens on ${v/#undef/every address} (inet_socket_bind) - '127.0.0.1' when the mail server is on this machine"
  fi

  app_edit @ "final_virus_destiny: mail with a virus was delivered" mail_same amavis_scalar final_virus_destiny D_DISCARD '^d_pass$'
  v=$(amavis_get final_banned_destiny) && [[ $v == *D_PASS* ]] && report "$APP_TITLE: mail with forbidden attachments is delivered (final_banned_destiny = D_PASS)"
  for x in virus spam banned; do
    f=$(grep -lE "^[[:space:]]*@bypass_${x}_checks_maps[[:space:]]*=[[:space:]]*(\(|qw\()?[[:space:]]*\[?['\"]?1['\"]?\]?[[:space:]]*\)?;" "${_APP_LAYERS[@]}" | tail -1); [[ -n $f ]] && report "$APP_TITLE: no $x checks for anyone (@bypass_${x}_checks_maps in $f)"; done
  if [[ $APP_OS == linux ]] && ! grep -qE '^[[:space:]]*@bypass_virus_checks_maps' "${_APP_LAYERS[@]}"; then
    info "$APP_TITLE: virus checks are off until the lines in /etc/amavis/conf.d/15-content_filter_mode are active (they need clamav-daemon)"; fi
  f=$(grep -lE "^[[:space:]]*@whitelist_sender_(acl|maps)[[:space:]]*=.*[('\"[:space:]]\.[)'\"[:space:]]" "${_APP_LAYERS[@]}" | tail -1); [[ -n $f ]] && report "$APP_TITLE: every sender is trusted (\".\" in a whitelist in $f)"

  app_edit @ "log_level: debug output with parts of the mails" mail_same amavis_scalar log_level 2 '^([4-9]|[1-9][0-9]+)$'
  app_edit @ "sa_debug: debug output" mail_same amavis_scalar sa_debug 0 '^(1|all)$'
  if [[ -z $(amavis_get LOGFILE || amavis_get logfile) || $(amavis_get LOGFILE || amavis_get logfile) == @(undef|/dev/null) ]]; then
    for v in DO_SYSLOG do_syslog; do app_edit @ "$v: nothing was logged" mail_same amavis_scalar "$v" 1 '^(0|undef)$'; done; fi
  app_edit @ "MAXLEVELS: an archive in itself never ended" mail_same amavis_scalar MAXLEVELS 14 '^(0|undef)$'
  app_edit @ "MAXFILES: no limit for files in an archive" mail_same amavis_scalar MAXFILES 3000 '^(0|undef)$'
  app_edit @ "MAX_EXPANSION_QUOTA: a small archive could fill the disk" mail_same amavis_scalar MAX_EXPANSION_QUOTA '500*1024*1024' '^(0|undef)$'
  app_edit @ "bypass_decode_parts: archives and attachments were not looked into" mail_same amavis_scalar bypass_decode_parts 0 '^1$'
  app_edit @ "unix_socket_mode: any local account could release mail from quarantine" mail_same amavis_scalar unix_socket_mode 0660 '^0?[0-7][0-7][1-7]$'

  for f in "${_APP_LAYERS[@]}"; do
    # The two commands in the package's own files read the machine's name.
    v=$(grep -nE '^[^#]*(`|qx[^A-Za-z0-9_]|(system|exec)[[:space:]]*\()' "$f" | grep -vE '`(head -n 1 /etc/mailname|hostname( --fqdn)?)`' | cut -d: -f1 | tr '\n' ' ')
    [[ -n $v ]] && report "$APP_TITLE: $f runs a command in line $v- look at it"
    if grep -qE '^[^#]*(DBI:|sql_dsn[[:space:]]*=|bind_password|secret)' "$f" && grep -qE "^[^#]*(DBI:|bind_password[[:space:]]*=>)" "$f"; then app_secret "$f" "$acct" "a database password is in it"; else app_nowrite "$f" "it is a program the service runs"; fi
  done
  app_commit ${bin:+check="$bin${conf:+ -c $conf} test-config"} wait=60 done="not root, not open to every machine, viruses held back, limits, log on"
}

# ---------- OpenDMARC (opendmarc.conf(5)) ----------
opendmarc_open() { # socket: "inet:port", "inet:port@host" -> 0 when every machine reaches it
  [[ $1 =~ ^inet6?:[0-9]+(@(.*))?$ ]] || return 1; case ${BASH_REMATCH[2]} in ''|0|0.0.0.0|'*'|::|'[::]') return 0 ;; esac; return 1
}
opendmarc_hosts() { # list of hosts to ignore: "everybody" becomes this machine
  awk '{ t = tolower($0); sub(/#.*/, "", t); gsub(/[ \t\r]/, "", t) } t ~ /^([0-9]+(\.[0-9]+)*\/[0-7]|0\.0\.0\.0\/0\.0\.0\.0|\[?[0-9a-f]*::\]?\/[0-3]|\*|\.)$/ { if (!d++) print "127.0.0.1\n::1"; next } { print }' "$1"
}
opendmarc_harden() {
  local conf acct=opendmarc bin v k f x
  conf=$(app_file "$APP_ETC/mail/opendmarc.conf" "$APP_ETC/opendmarc.conf") || { report "$APP_TITLE: no settings file"; return; }
  [[ $APP_OS == freebsd ]] && { x=$(mail_rc_arg opendmarc_flags -c) || x=$(_app_rc_get opendmarc_cfgfile); [[ -f $x ]] && conf=$x; }
  [[ $APP_OS == freebsd ]] && acct=mailnull
  bin=$(PATH=$PATH:/usr/sbin:/usr/local/sbin command -v opendmarc)

  # Unit and settings may both name root: one without the other does not start, nor does it with a socket folder of root.
  app_together
  app_user "$acct" "a mail filter needs no root rights" own="/run/opendmarc /var/run/opendmarc"
  if [[ $(app_get sp "$conf" UserID) =~ ^(root|toor|0)(:|$) ]]; then
    app_set sp "$conf" UserID "$acct" "a mail filter needs no root rights"
    v=$(app_arg_get unit -p) || v=$(app_get sp "$conf" Socket); v=${v#*:}; x=$(app_get sp "$conf" PidFile)
    [[ $v == /* ]] && mail_take "$acct" "${v%/*}"; [[ $x == /* ]] && mail_take "$acct" "${x%/*}"
  fi
  app_apart
  app_rc opendmarc_runas "$acct:$acct" "a mail filter needs no root rights" ok='!~^(root|toor|0)(:|$)' unset=ok
  # An own command line comes before the settings file.
  for x in unit rc:opendmarc_flags; do app_arg "$x" -u "$acct" "a mail filter needs no root rights" ok='!~^(root|toor|0)(:|$)' unset=ok; done
  # Off is the program's default; FreeBSD's start script switches it on with -l.
  if [[ $APP_OS == linux ]]; then app_set sp "$conf" Syslog true "nothing was logged"; else app_set sp "$conf" Syslog true "nothing was logged" unset=ok; fi
  app_set sp "$conf" MilterDebug 0 "debug output" unset=ok
  app_set sp "$conf" EnableCoredumps false "memory with mails written to the disk" unset=ok
  v=$(app_get sp "$conf" ReportCommand) && mail_alien "$v" && app_drop sp "$conf" ReportCommand "reports went through $REPLY, which is in no package (MAIL_KEEP_PROGRAMS keeps it)"
  if v=$(app_get sp "$conf" IgnoreHosts) && [[ -f $v ]]; then
    app_edit "$v" "mail from every machine was let through unchecked" mail_same opendmarc_hosts; app_nowrite "$v" "who is in it is not checked"; fi

  if [[ $APP_OS == freebsd ]]; then v=$(mail_rc_arg opendmarc_flags -p) || v=$(_app_rc_get opendmarc_socketspec) || v=inet:8893@localhost; else v=$(app_arg_get unit -p) || v=$(app_get sp "$conf" Socket); fi
  opendmarc_open "$v" && report "$APP_TITLE: every machine reaches the filter (socket $v) - add @localhost when the mail server is on this machine"
  [[ $v != inet* && $(app_get sp "$conf" UMask) =~ ^0*0?[0-7]?[0145]$ ]] && report "$APP_TITLE: every local account can use the filter's socket (UMask in $conf); 0002 is enough when the mail server's account is in the group $acct"
  if [[ ${OPENDMARC_REJECT,,} == yes ]]; then app_set sp "$conf" RejectFailures true "OPENDMARC_REJECT: forged mail is refused as its domain asks"
  elif ! mail_on "$(app_get sp "$conf" RejectFailures)"; then info "$APP_TITLE: forged mail is only marked, not refused; when the README asks for more, set OPENDMARC_REJECT=\"yes\""; fi
  for k in IgnoreMailFrom DomainWhitelist DomainWhitelistFile; do v=$(app_get sp "$conf" $k) && report "$APP_TITLE: not checked: $k $v ($conf) - anyone can write such a sender"; done
  for k in CopyFailuresTo FailureReportsBcc; do v=$(app_get sp "$conf" $k) && report "$APP_TITLE: copies go to $v ($k in $conf) - is that yours?"; done
  v=$(app_get sp "$conf" TrustedAuthservIDs) && [[ $v != HOSTNAME && $v != "$(hostname 2>/dev/null)" ]] && report "$APP_TITLE: it believes SPF and DKIM results written by $v (TrustedAuthservIDs in $conf) - only for your own mail servers"
  app_nowrite "$conf" "only root changes the settings"
  app_commit ${bin:+check="$bin -n -c $conf"} done="not root, log on, nobody skipped by a list of everyone"
}
