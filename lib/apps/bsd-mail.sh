#!/usr/bin/env bash
# lib/apps/bsd-mail.sh - on FreeBSD the settings that 50-services.sh and 110-apps-desktop.sh look after on Linux: Exim, Postfix,
# OpenDKIM, SpamAssassin with spamd, Radicale, uWSGI, RabbitMQ, Mosquitto, PostgreSQL; and stunnel on both systems.
# The rules are the ones of lib/common.sh where it has them, and so are the options.
# Listen addresses, ports, networks and accounts people use are never changed without an option, only reported.
#   MAIL_REQUIRE_TLS="yes"      Exim, Postfix: no password over an unencrypted connection (when there is a certificate)
#   MAIL_KEEP_PROGRAMS=(...)    own programs the README wants these services to run (full paths)
#   POSTFIX_MYNETWORKS="..."    the networks that may send mail without a password
#   OPENDKIM_INTERNAL="..."     the networks whose mail OpenDKIM signs
#   SPAMD_ALLOWED_IPS=(...)     the machines that may ask spamd
#   RADICALE_RIGHTS, RADICALE_WEB, RADICALE_MAX_CONNECTIONS, RADICALE_MAX_CONTENT_LENGTH, RADICALE_TIMEOUT   as on Linux
#   RABBITMQ_MGMT_REMOTE="yes"  other machines need RabbitMQ's management page
#   STUNNEL_KEEP=(...)          the stunnel tunnels (the [name] of the section) the README needs, also when they lead out of here
#   PG_NETWORK="yes"            other machines connect to PostgreSQL
#   PG_LOCAL_TRUST="no"         no password-less logins over PostgreSQL's socket either: the account postgres comes in as itself, the
#                               others need their password (only when every one of them has one)

app_opt MAIL_REQUIRE_TLS "no"
app_opt_list MAIL_KEEP_PROGRAMS
app_opt POSTFIX_MYNETWORKS "127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"
app_opt OPENDKIM_INTERNAL ""
app_opt_list SPAMD_ALLOWED_IPS
app_opt RABBITMQ_MGMT_REMOTE "no"
app_opt_list STUNNEL_KEEP
app_opt_list UFW_ALLOW; app_opt_list FW_ALLOW   # a port the README opens keeps its tunnel
app_opt PG_NETWORK "no"
app_opt PG_LOCAL_TRUST "yes"

app_register exim "Exim" have="/usr/local/sbin/exim exim" rc="exim" names="exim4" os=freebsd
app_register postfix "Postfix" have="/usr/local/sbin/postconf postconf" rc="postfix" switch=POSTFIX_HARDEN os=freebsd
app_register opendkim "OpenDKIM" have="/usr/local/sbin/opendkim opendkim" rc="milter-opendkim" names="milteropendkim dkim" os=freebsd
app_register spamassassin "SpamAssassin" have="/usr/local/bin/spamd spamd" rc="sa-spamd" names="spamd" os=freebsd
app_register radicale "Radicale" have="/usr/local/bin/radicale radicale" rc="radicale" names="radicale3 caldav carddav" os=freebsd
app_register stunnel "stunnel" have="stunnel stunnel4" unit="stunnel4 stunnel@*" rc="stunnel" names="stunnel4 stunnel5"
app_register uwsgi "uWSGI" have="/usr/local/bin/uwsgi* uwsgi" rc="uwsgi" names="uwsgi-*" os=freebsd
app_register rabbitmq "RabbitMQ" have="/usr/local/sbin/rabbitmq-server rabbitmq-server" rc="rabbitmq" names="rabbitmq-server amqp" os=freebsd
app_register mosquitto "Mosquitto" have="/usr/local/sbin/mosquitto mosquitto" rc="mosquitto" names="mqtt" switch=MOSQUITTO_HARDEN os=freebsd
app_register postgresql "PostgreSQL" have="/usr/local/bin/postgres postgres" rc="postgresql" names="postgres pgsql postgresql*-server" switch=PG_HARDEN os=freebsd

# ---------- shared ----------
bsd_mail_bin() { PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin command -v "$1"; }   # a cron job's PATH has no /usr/local
bsd_mail_yes() { [[ ${1,,} =~ ^(yes|true|on|1)$ ]]; }
# bsd_mail_dir DIR u|g|o-BITS "why" [ACCOUNT]: a folder loses these rights (chmod's own spelling: "go-w", "g-w,o-rwx"), and goes to
# ACCOUNT (root) when an ordinary user owns it. ACCOUNT works in there: when it came in by the rights that go, the folder becomes its own,
# as the port makes it. Folders that other programs use too are left alone.
bsd_mail_dir() {
  local d m k=022 o; d=$(_app_real "$1"); [[ -d $d ]] && ! _app_shared "$d" && ! is_protected_path "$d" || return 0
  [[ $2 == *o-rwx* ]] && k=027
  m=$(bsd_mail_mode "$d"); o=$(_app_fowner "$d")
  if [[ -n ${4:-} && $o != "$4" && $o != root ]] && _app_system_owner "$o" && (( 8#$m & 8#$k )); then
    report "$APP_TITLE: $d belongs to $o and has mode $m ($3) - see who needs it, then close it for the others"; return 0; fi
  if ! _app_system_owner "$o" || { [[ -n ${4:-} && $o != "$4" ]] && (( 8#$m & 8#$k )); }; then app_do "$d: $o -> ${4:-root} ($3)" bsd_mail_chown bsd_mail_chown_back "$d" "${4:-root}" "$o"; fi
  (( 8#$m & 8#$k )) && app_do "$d: mode $m, now $2 ($3)" bsd_mail_chmod bsd_mail_chmod_back "$d" "$2" "$m"
  return 0
}
bsd_mail_roots() { # ACCOUNT DIR...: what root wrote there while it was the program's account, or the program could not go on writing it
  local a=$1 d l=(); shift
  for d; do [[ -d $d ]] && ! _app_shared "$d" && [[ -n $(find -H "$d" -user root 2>/dev/null | head -1) ]] && l+=("$d"); done
  (( ${#l[@]} )) && app_do "root's files in ${l[*]} -> $a" _app_chown - "$a" "${l[@]}"; return 0
}
bsd_mail_mode() { local m; m=$(stat -c %a "$1" 2>/dev/null) || m=$(stat -f %Mp%Lp "$1" 2>/dev/null); m=${m//[!0-7]/}; echo "${m:-755}"; }   # with the sticky and setgid bits
bsd_mail_log() { # FILE...: a log only its owner can change. Not with app_nowrite, whose way back would write an old copy over it
  local f m; for f; do [[ -f $f ]] && m=$(bsd_mail_mode "$f") && (( 8#$m & 8#022 )) && app_do "$f: mode $m, now go-w (nobody else changes the log)" bsd_mail_chmod bsd_mail_chmod_back "$f" go-w "$m"; done; return 0; }
bsd_mail_chmod() { chmod "$2" "$1"; }
bsd_mail_chmod_back() { chmod "$3" "$1"; }
bsd_mail_chown() { chown "$2" "$1"; }
bsd_mail_chown_back() { chown "$3" "$1"; }
# bsd_mail_secret DIR FILE ACCOUNT "why" [GROUP]: a file with passwords or a key, private when it lies in the program's own folder DIR.
# Elsewhere another program may read it as its own account, so that is only reported.
bsd_mail_secret() {
  local f; [[ -f $2 ]] || return 0; f=$(_app_real "$2")
  if [[ $f == "$(_app_real "$1")"/* ]]; then if [[ -n ${5:-} ]]; then bsd_mail_private "$f" "$3" "$5" "$4"; else app_secret "$f" "$3" "$4"; fi
  elif (( 8#$(_app_fmode "$f") & 8#004 )); then report "$APP_TITLE: every account can read $f ($4) - chmod 640 and the group of the programs that need it"; fi
  return 0
}
# bsd_mail_private FILE ACCOUNT GROUP "why": app_secret for a program that does not run with its account's own group (Exim on FreeBSD:
# account mailnull, group mail; a file for the group mailnull would be closed to it, and so would logins and encryption).
bsd_mail_private() {
  local f m o g no ng nm; f=$(_app_real "$1"); m=$(_app_perm_now "$f") || return 0
  read -r m o g <<<"$m"; no=$o; ng=$g; nm=$m
  _app_system_owner "$o" || [[ $o == "$2" ]] || no=root
  if (( 8#$m & 8#027 )) || [[ $no != "$o" ]]; then
    nm=$(printf '%o' $(( 8#$m & 8#640 | 8#400 )))
    [[ $no == "$2" ]] || { ng=$3; nm=$(printf '%o' $(( 8#$nm | 8#040 ))); }
  fi
  _app_perm "$f" "$m" "$o" "$g" "$nm" "$no" "$ng" "$4" bsd_mail_private "$@"
}
# bsd_mail_alien "COMMAND LINE": 0 when it starts a program from no package that MAIL_KEEP_PROGRAMS does not name. REPLY: the program,
# BSDM_WHY: why it looks like a backdoor (empty: it may be the business's own).
bsd_mail_alien() {
  local s=$1 w b words=(); REPLY=""; BSDM_WHY=""
  s=${s//[\"\'\`;|&<>()\{\}]/ }; read -ra words <<<"$s"
  for w in "${words[@]}"; do
    [[ $w == -* || $w == [A-Za-z_]*=* ]] && continue
    b=${w##*/}
    if [[ $b =~ ^(nc|ncat|netcat|socat)$ ]]; then in_list "$w" "${MAIL_KEEP_PROGRAMS[@]}" && return 1; REPLY=$w; BSDM_WHY="it opens a connection of its own"; return 0; fi
    [[ $b =~ ^(sh|bash|dash|ksh|zsh|csh|tcsh|env|exec|nohup|timeout|nice|sudo|perl|ruby|python[0-9.]*|php[0-9.]*)$ ]] && continue
    [[ $w == /* ]] || return 1
    in_list "$w" "${MAIL_KEEP_PROGRAMS[@]}" && return 1
    is_protected_path "$w" && return 1
    # The base system may be installed without packages: nobody lists its files then.
    [[ $w =~ ^/(usr/)?(bin|sbin|libexec)/ ]] && ! is_pkg_file /bin/sh && return 1
    [[ -e $w ]] && ! is_pkg_file "$w" || return 1   # sample files name programs that are not installed
    REPLY=$w; BSDM_WHY=$(prog_bad_why "$w" "$1"); return 0
  done; return 1
}
# bsd_mail_words "LIST" REGEX: the words of LIST that do not match (in lower case); a comma parts them as well
bsd_mail_words() { local w out="" l=(); read -ra l <<<"${1//,/ }"; for w in "${l[@]}"; do [[ ${w,,} =~ $2 ]] || out+=" $w"; done; echo "${out# }"; }
bsd_mail_any='^(0(\.0\.0\.0)?|\[?::0?\]?)/0$|^\[::/0\]$|^(\*|any|all)$|^\[?[0-9a-f.:]+\]?/[0-7]$'   # a network that is (nearly) every address
# bsd_mail_rc_vars REGEX: the variables of rc.conf (and rc.conf.d) whose name matches: a script with profiles has them once for each
bsd_mail_rc_vars() { cat /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /usr/local/etc/rc.conf.d/* 2>/dev/null | grep -oE "^[[:space:]]*$1=" | tr -d ' \t=' | sort -u; }
bsd_mail_greets() { # PORT WORD: a server there starts its greeting with WORD
  local l; l=$( { exec 3<>"/dev/tcp/127.0.0.1/$1" && IFS= read -r -t 8 l <&3 && echo "$l"; } 2>/dev/null ); [[ $l == "$2"* ]]
}
# Ciphers without encryption, without a certificate or long broken, when a list switches them on ("!NULL" switches off).
bsd_mail_weak_ciphers() { local w l=${1^^}; for w in ${l//[:,]/ }; do [[ ${w#+} =~ ^(ALL|COMPLEMENTOFALL|E?NULL.*|ANULL|ADH.*|AECDH.*|EXP.*|LOW|RC4.*|DES|DES-CBC.*|3DES|MD5|SSLV[23])$ ]] && { [[ $l == *'!ANULL'* && $w =~ ^(ALL)$ ]] || return 0; }; done; return 1; }

# ---------- Exim (mail/exim: one file, /usr/local/etc/exim/configure; the account mailnull) ----------
# exim's main section, everything above the first "begin". A setting may go on behind a backslash at the end of a line. KEY: an option, or
# "hostlist NAME". get prints the last value; set changes each line of KEY (a new one goes above "begin"); without VALUE it comments out.
bsd_mail_exim() {
  _AO=$1 _AK=$3 _AV=${4:-} awk '
    function name(s,  n) { n = s; sub(/[ \t]*=.*/, "", n); sub(/^hide[ \t]+/, "", n); gsub(/[ \t]+/, " ", n); sub(/ $/, "", n); return n }
    function out(a, b, p,   k) { for (k = a; k <= b; k++) print p L[k] }
    { sub(/\r$/, ""); L[NR] = $0 }
    END { K = ENVIRON["_AK"]; V = ENVIRON["_AV"]; get = (ENVIRON["_AO"] == "get"); main = 1
      for (i = 1; i <= NR; i = j + 1) {
        j = i; s = L[i]; sub(/^[ \t]+/, "", s)
        if (s !~ /^#/) { more = (s ~ /\\[ \t]*$/); sub(/\\[ \t]*$/, "", s)
          while (more && j < NR) { j++; t = L[j]; sub(/^[ \t]+/, "", t); if (t ~ /^#/) continue; more = (t ~ /\\[ \t]*$/); sub(/\\[ \t]*$/, "", t); s = s t } }
        if (main && tolower(s) ~ /^begin[ \t]/) { main = 0; if (!get && !hit && V != "") { print K " = " V; hit = 1 } }
        n = (main && s !~ /^[#.]/) ? name(s) : ""; v = ""
        if (n != "" && s ~ /=/) { v = s; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) }
        else if (n == "no_" K || n == "not_" K) { n = K; v = "false" } else if (n == K) v = "true"
        if (n != K) { if (!get) out(i, j, ""); continue }
        val = v; hit = 1; if (get) continue
        if (v == V) { out(i, j, ""); continue }
        out(i, j, "# disabled by cp scripts: "); if (V != "") print K " = " V }
      if (get) { if (hit) print val; exit !hit }
      if (main && !hit && V != "") print K " = " V }' "$2"
}
bsd_mail_exim_set() { bsd_mail_exim set "$1" "$2" "${3:-}"; }
bsd_mail_exim_get() { local f v rc=1; for f in "${EXF[@]}"; do v=$(bsd_mail_exim get "$(_app_now "$f")" "$1") && { rc=0; REPLY=$v; }; done; return $rc; }   # KEY -> REPLY
bsd_mail_exim_want() { # KEY VALUE|"" BAD-REGEX add|keep "why": wrong where a file sets it to something that matches; add: also when no file does
  local f v any=0
  for f in "${EXF[@]}"; do v=$(bsd_mail_exim get "$(_app_now "$f")" "$1") || continue; any=1; [[ ${v,,} =~ $3 ]] && app_edit "$f" "$1 -> ${2:-(off)}: $5" bsd_mail_exim_set "$1" "$2"; done
  [[ $4 == add ]] && (( ! any )) && app_edit "${EXF[0]}" "$1 = $2: $5" bsd_mail_exim_set "$1" "$2"
  return 0
}
bsd_mail_exim_tls() { # openssl_options, which an Exim built with GnuTLS does not know, for TLS 1.2 and up
  if bsd_mail_exim get "$1" openssl_options >/dev/null; then bsd_mail_exim set "$1" openssl_options "$2"
  else awk -v v="$2" 'function put() { print ".ifdef _HAVE_OPENSSL"; print "openssl_options = " v; print ".endif"; d = 1 }
    !d && tolower($0) ~ /^[ \t]*begin[ \t]/ { put() } { print } END { if (!d) put() }' "$1"; fi
}
# bsd_mail_exim_acl FILE ACL list|fix [REPLACEMENT]: "accept" statements of the ACL that take mail for every address from everybody. list:
# "hosts LINE" (hosts = * is its only condition) or "bare LINE" (no condition at all, and nothing above it asks for our own domains, a
# login or known hosts); "gated LINE": something above asks for that, but only in some cases. fix: the list behind "hosts =" becomes
# REPLACEMENT.
bsd_mail_exim_acl() {
  _AK=$2 _AO=$3 _AV=${4:-} awk '
    function every(v,   n, a, k, x) { sub(/^<[^A-Za-z0-9 \t]/, "", v); n = split(v, a, /[ \t]*[:;][ \t]*/); for (k = 1; k <= n; k++) { x = a[k]; gsub(/[ \t]/, "", x); if (x ~ /^!/) return 0; if (x == "*" || x ~ /^[0.]+\/0$/) return 1 } return 0 }
    function flush() {
      if (verb == "accept" && !other && !barrier && (!hline || every(hval))) {
        if (op == "list") print (gate ? "gated " vline : hline ? "hosts " hline : "bare " vline); else if (hline && !gate) FIX[hline] = 1 }
      if ((verb == "require" && dom != "") || (verb == "deny" && dom ~ /!/)) barrier = 1
      if (asks) { if (asks == conds) barrier = 1; else gate = 1 }
      verb = ""; other = 0; hline = 0; dom = ""; asks = conds = 0 }
    function cond(s, ln,   k, v) { if (s == "" || s == "endpass") return
      k = s; sub(/[ \t]*=.*/, "", k); v = s; sub(/^[^=]*=[ \t]*/, "", v); k = tolower(k)
      if (k ~ /^!?(control|logwrite|log_message|log_reject_target|message|delay|set[ \t].*|add_header|remove_header|continue)$/) return
      conds++
      if (verb == "require" ? (k == "authenticated" || k == "hosts" && !every(v)) : (verb ~ /^(deny|drop|defer)$/ && (k == "!authenticated" || k == "!hosts" || k == "hosts" && v ~ /^!/))) asks++
      if (k == "hosts" && !hline) { hline = ln; hval = v; return }
      if (k == "domains") dom = v; else if (k == "!domains") dom = "!" v
      other = 1 }
    BEGIN { op = ENVIRON["_AO"]; A = ENVIRON["_AK"] }
    { L[NR] = $0; t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t)
      if (cont) { cont = (t ~ /\\$/ || t ~ /^#/); next }
      if (t == "" || t ~ /^[#.]/) next
      cont = (t ~ /\\$/); low = tolower(t)
      if (low ~ /^begin[ \t]/) { flush(); inacl = (low ~ /^begin[ \t]+acl$/); on = 0; next }
      if (inacl && t ~ /^[A-Za-z0-9_]+[ \t]*:$/) { flush(); x = t; sub(/[ \t]*:$/, "", x); on = (x == A); barrier = gate = 0; next }
      if (!on) next
      if (match(low, /^(accept|deny|require|defer|warn|discard|drop)([ \t]|$)/)) { flush(); verb = low; sub(/[ \t].*/, "", verb); vline = NR; sub(/^[A-Za-z]+[ \t]*/, "", t) }
      cond(t, NR) }
    END { flush(); if (op == "list") exit
      for (i = 1; i <= NR; i++) { if (i in FIX) { print "# disabled by cp scripts (relays for everyone): " L[i]; l = L[i]; sub(/hosts[ \t]*=.*/, "hosts = ", l); print l ENVIRON["_AV"] } else print L[i] } }' "$1"
}
bsd_mail_exim_acl_fix() { bsd_mail_exim_acl "$1" "$2" fix "$3"; }
bsd_mail_exim_auths() { # FILE: the ways to log in whose password can cross the network unencrypted, "NAME" each; "open NAME": any password is right
  awk 'function out() { if (n != "" && plain && !tls) print n; if (n != "" && open) print "open " n; n = ""; plain = tls = open = 0 }
    /^[ \t]*#/ { next } tolower($1) == "begin" { out(); on = (tolower($2) == "authenticators"); next } !on { next }
    /^[ \t]*[A-Za-z0-9_]+[ \t]*:[ \t]*$/ { out(); n = $0; gsub(/[ \t:]/, "", n); next }
    /^[ \t]*driver[ \t]*=[ \t]*(plaintext|dovecot|cyrus_sasl|heimdal_gssapi)/ { plain = 1 } /^[ \t]*server_advertise_condition[ \t]*=.*tls/ { tls = 1 }
    /^[ \t]*server_condition[ \t]*=[ \t]*"?(true|yes|1)"?[ \t]*$/ { open = 1 } END { out() }' "$1"
}
exim_harden() {
  local bin conf acct=mailnull grp=mail f v k x l acl cert=0 EXF=() dir
  bin=$(bsd_mail_bin exim || bsd_mail_bin exim4) || return 0
  conf=$(app_arg_get rc:exim_flags -C) && [[ -f $conf ]] || conf=$APP_ETC/exim/configure
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  dir=${conf%/*}
  EXF=("$conf"); while IFS= read -r f; do for f in $f; do [[ -f $f ]] && EXF+=("$f"); done; done < <(awk 'tolower($1) ~ /^\.include(_if_exists)?$/ { print $2 }' "$conf")
  # The account and group of the settings, else the ones it was built with.
  : >"$_APP_T/none.conf"
  for f in "$_APP_T/none.conf" "$conf"; do
    v=$("$bin" -C "$f" -bP exim_user 2>/dev/null </dev/null | sed -n 's/^exim_user = //p'); [[ -n $v && ! $v =~ ^(root|toor|0)$ ]] && id "$v" >/dev/null 2>&1 && acct=$v
    v=$("$bin" -C "$f" -bP exim_group 2>/dev/null </dev/null | sed -n 's/^exim_group = //p'); [[ -n $v && ! $v =~ ^(root|wheel|0)$ ]] && getent group "$v" >/dev/null 2>&1 && grp=$v; done

  # Who may send mail through it.
  for f in "${EXF[@]}"; do
    while read -r k x; do
      v=$(bsd_mail_exim get "$(_app_now "$f")" "$k $x") || continue; l=$(exim_list_close "$v")
      if [[ $l == "$v" && $v =~ [A-Z] ]]; then   # there may be a macro in it, and only Exim itself knows what that stands for
        v=$("$bin" -C "$conf" -bP "+$x" 2>/dev/null </dev/null | sed -n "s/^$k $x = //p"); l=$(exim_list_close "$v"); fi
      [[ $l == "$v" ]] && continue
      case $k:${x,,} in
        hostlist:*relay*) app_edit "$f" "$k $x: relays mail for everyone" bsd_mail_exim_set "$k $x" "${l:-localhost}"
          [[ -n $l ]] || end_warn "$APP_TITLE: from now on only this machine sends mail without a password ($x in $f) - add the README's network there" ;;
        domainlist:*relay*) app_edit "$f" "$k $x: strangers could send to every domain" bsd_mail_exim_relay_domains "$x" "$l" ;;
        hostlist:*) report "$APP_TITLE: $f: the list $x stands for every address ($v) - see what it allows" ;;
        domainlist:local*) report "$APP_TITLE: $f: every domain counts as our own ($x = $v)" ;; esac
    done < <(awk '/^[ \t]*(hostlist|domainlist)[ \t]/ { n = $2; sub(/=.*/, "", n); print $1, n }' "$f")
  done
  if bsd_mail_exim_get acl_smtp_rcpt; then acl=$REPLY
    [[ ${acl,,} == accept ]] && report "$APP_TITLE: it takes mail for every address from everybody (acl_smtp_rcpt = accept in $conf) - an open relay; the sample file has a safe acl_check_rcpt"
    x="localhost"; bsd_mail_exim_get "hostlist relay_from_hosts" && x="+relay_from_hosts"
    for f in "${EXF[@]}"; do while read -r k l; do
      if [[ $k == hosts ]]; then app_edit "$f" "$acl: an accept for every host made it an open relay" bsd_mail_exim_acl_fix "$acl" "$x"
      elif [[ $k == gated ]]; then report "$APP_TITLE: $f, line $l takes mail for every address; a rule above it asks for a login or known hosts, but not in every case - see that strangers do not get through"
      else report "$APP_TITLE: $f, line $l has an accept without a condition, and nothing above it asks for our own domains - an open relay"; fi
    done < <(bsd_mail_exim_acl "$f" "$acl" list); done
  fi
  bsd_mail_exim_want never_users root '^$' keep "no delivery as root"
  app_together
  bsd_mail_exim_get exim_user && [[ $REPLY =~ ^(root|toor|0)$ ]] && bsd_mail_roots "$acct" /var/log/exim /var/spool/exim
  for k in exim_user exim_group; do bsd_mail_exim_want $k "" '^(root|toor|wheel|0)$' keep "the mail server's own account, not root"; done
  app_apart
  bsd_mail_exim_get untrusted_set_sender && [[ $REPLY == '*' ]] && report "$APP_TITLE: every local account can send mail as somebody else (untrusted_set_sender = *) - a web application may need it"
  bsd_mail_exim_get trusted_users && x=$(bsd_mail_words "${REPLY//:/ }" '^(root|mailnull|exim|www|mailman)$') && [[ -n $x ]] && report "$APP_TITLE: these accounts may write as anybody (trusted_users): $x"

  # Passwords and encryption.
  bsd_mail_exim_get tls_certificate && [[ -n $REPLY ]] && cert=1
  x=""; for f in "${EXF[@]}"; do while read -r k l; do if [[ $k == open ]]; then report "$APP_TITLE: $f: the login $l takes every password (server_condition) - and whoever is logged in may send everywhere"; else x+=" $k"; fi; done < <(bsd_mail_exim_auths "$f"); done
  if [[ -n $x ]] && ! { bsd_mail_exim_get auth_advertise_hosts && [[ $REPLY == *tls* || -z $REPLY ]]; }; then
    if (( cert )) && [[ ${MAIL_REQUIRE_TLS,,} == yes ]]; then bsd_mail_exim_want auth_advertise_hosts '${if eq{$tls_in_cipher}{}{}{*}}' . add "MAIL_REQUIRE_TLS: a login only over an encrypted connection"
    else report "$APP_TITLE: passwords can cross the network unencrypted (login$x)$( (( cert )) && echo ' - MAIL_REQUIRE_TLS="yes" asks for encryption first' || echo ' - it has no certificate (tls_certificate)')"; fi
  fi
  if (( cert )); then
    x='+no_sslv2 +no_sslv3 +no_tlsv1 +no_tlsv1_1'
    if bsd_mail_exim_get openssl_options; then
      v=$(bsd_mail_words "$REPLY" '^[+-]no_(sslv2|sslv3|tlsv1|tlsv1_1)$'); for k in $x; do [[ " $REPLY " == *" $k "* ]] || { app_edit "$conf" "openssl_options: TLS 1.2 or newer" bsd_mail_exim_tls "$x${v:+ $v}"; break; }; done
    else app_edit "$conf" "openssl_options: TLS 1.2 or newer" bsd_mail_exim_tls "$x +single_dh_use +no_ticket +no_renegotiation"; fi
    bsd_mail_exim_get tls_require_ciphers && bsd_mail_weak_ciphers "$REPLY" && bsd_mail_exim_want tls_require_ciphers "" . keep "ciphers without encryption or long broken"
    bsd_mail_exim_get tls_advertise_hosts && [[ -z $REPLY ]] && report "$APP_TITLE: there is a certificate, but encryption is offered to nobody (tls_advertise_hosts is empty in $conf)"
  fi

  # Version, limits, log.
  bsd_mail_exim_want smtp_banner '$smtp_active_hostname ESMTP $tod_full' 'version_number|exim' add "its version was in the greeting"
  app_together   # a limit for one address needs one for all
  bsd_mail_exim_want smtp_accept_max 100 '^0$' keep "no limit for connections"
  bsd_mail_exim_want smtp_accept_max_per_host 10 '^0$' add "one address could take every connection"
  app_apart
  bsd_mail_exim_want smtp_accept_max_per_connection 1000 '^0$' keep "no limit for mails in one connection"
  bsd_mail_exim_want message_size_limit 50M '^0[kmg]?$' keep "no limit for the size of a mail"
  bsd_mail_exim_want recipients_max 1000 '^0$' keep "no limit for recipients"
  bsd_mail_exim_want smtp_receive_timeout 5m '^0[smhdw]?$' keep "a silent client held its connection for ever"
  bsd_mail_exim_want smtp_enforce_sync true '^(false|no)$' keep "a client that does not wait for answers is a spam program"
  if bsd_mail_exim_get log_selector && [[ " $REPLY " == *" -all "* ]]; then bsd_mail_exim_want log_selector "$(bsd_mail_words "$REPLY" '^-all$')" '(^|[[:space:]])-all([[:space:]]|$)' keep "hardly anything was logged"; fi
  bsd_mail_exim_want log_file_path "" '/dev/null' keep "nothing was logged"

  # Programs and copies.
  for f in "${EXF[@]}"; do
    if v=$(bsd_mail_exim get "$(_app_now "$f")" system_filter) && [[ -n $v ]] && ! in_list "$v" "${MAIL_KEEP_PROGRAMS[@]}" && ! is_pkg_file "$v"; then
      app_edit "$f" "system_filter: $v is in no package and could copy or divert every mail (MAIL_KEEP_PROGRAMS keeps it)" bsd_mail_exim_set system_filter ""; fi
    while IFS= read -r l; do bsd_mail_alien "$l" && report "$APP_TITLE: $f runs $REPLY, which is in no package${BSDM_WHY:+: $BSDM_WHY}"; done < <(sed -nE 's/^[[:space:]]*(command|perl_startup)[[:space:]]*=[[:space:]]*//p; s/^[^#]*\$\{run[^{]*\{([^}]*)\}.*/\1/p' "$f")
    grep -qE '^[[:space:]]*unseen([[:space:]]*(=[[:space:]]*(true|yes))?[[:space:]]*)$' "$f" && report "$APP_TITLE: $f has a router with \"unseen\": it sends a copy of the mail it handles - is that yours?"
  done

  for f in "${EXF[@]}"; do
    if grep -qE '^[^#]*(client_send|(mysql|pgsql)_servers|\$auth[123]\}\{[^$}]|client_(password|secret))' "$f"; then bsd_mail_private "$f" "$acct" "$grp" "passwords are in it"; else app_nowrite "$f" "Exim refuses settings others can write"; fi
  done
  while IFS= read -r x; do [[ ${x##*/} =~ (pass|auth|secret|cred|user) ]] && bsd_mail_secret "$dir" "$x" "$acct" "passwords are in it" "$grp"; done < <(grep -hvE '^[[:space:]]*#' "${EXF[@]}" | grep -oE 'search[*@;]*\{/[^}$]*\}' | sed -E 's/.*\{(.*)\}/\1/' | sort -u)
  while IFS= read -r x; do bsd_mail_secret "$dir" "$x" "$acct" "a private key" "$grp"; done < <(sed -nE 's/^[[:space:]]*(tls_privatekey|dkim_private_key)[[:space:]]*=[[:space:]]*(\/[^$[:space:]]*).*/\2/p' "${EXF[@]}" | sort -u)
  bsd_mail_dir "$dir" go-w "the settings are in it"
  bsd_mail_dir /var/spool/exim g-w,o-rwx "waiting mail" "$acct"; bsd_mail_dir /var/log/exim g-w,o-rwx "who writes to whom" "$acct"
  app_commit check="$bin -C $conf -bV" done="no open relay, not root, limits, no version in the greeting, log on"
}
bsd_mail_exim_relay_domains() { # COPY NAME LIST: an empty list is written as such ("domainlist x =")
  if [[ -n $3 ]]; then bsd_mail_exim set "$1" "domainlist $2" "$3"; else bsd_mail_exim set "$1" "domainlist $2" "@@none" | sed -E "s/^(domainlist $2 =) @@none\$/\1/"; fi
}

# ---------- Postfix (mail/postfix: /usr/local/etc/postfix) ----------
# postconf itself reads and writes the files, in a copy of the folder.
bsd_mail_pf() { "$PFC" -c "$PFD" -hx "$1" 2>/dev/null; }        # KEY -> its value, $names filled in
bsd_mail_pf_set() { # COPY main|master "KEY = VALUE"|-KEY ...: the file after postconf wrote these (-KEY: without that line)
  local t rc=0 k w=$2 f=$1; shift 2; t=$(mktemp -d) || return 1
  cat "$(_app_now "$PFD/main.cf")" >"$t/main.cf"; cat "$(_app_now "$PFD/master.cf")" >"$t/master.cf" 2>/dev/null; cat "$f" >"$t/$w.cf"
  for k; do
    case $w:$k in main:-*) "$PFC" -c "$t" -X "${k#-}" ;; main:*) "$PFC" -c "$t" -e "$k" ;; master:-*) "$PFC" -c "$t" -PX "${k#-}" ;; *) "$PFC" -c "$t" -P "$k" ;; esac || rc=1; done >&2
  (( rc )) || cat "$t/$w.cf"; rm -rf -- "$t"; return $rc
}
bsd_mail_pf_want() { local k=$1; app_edit "$PFD/main.cf" "$k = $2: $3" bsd_mail_pf_set main "$k = $2"; }   # KEY VALUE "why"
bsd_mail_pf_drop() { app_edit "$PFD/main.cf" "$1: $2" bsd_mail_pf_set main "-$1"; }                       # KEY "why"
bsd_mail_pf_table() { # COPY plain|cidr: entries for every address out of a file mynetworks names
  local l n o
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*(#|$) ]]; then printf '%s\n' "$l"; continue; fi
    if [[ $2 == cidr ]]; then read -r n _ <<<"$l"; [[ ${n,,} =~ $bsd_mail_any ]] && l="# disabled by cp scripts: $l"
    else o=$(bsd_mail_words "$l" "$bsd_mail_any"); if [[ -z $o ]]; then l="# disabled by cp scripts: $l"; elif (( $(wc -w <<<"$o") != $(wc -w <<<"${l//,/ }") )); then l=$o; fi; fi
    printf '%s\n' "$l"
  done <"$1"
}
bsd_mail_pf_noverbose() { # COPY: "-v" off every smtpd, also on the lines that go on with one
  awk '/^[ \t]*(#|$)/ { print; next } /^[^ \t]/ { on = ($8 == "smtpd") }
    on && /[ \t]-v+([ \t]|$)/ { while (match($0, /[ \t]+-v+([ \t]|$)/)) $0 = substr($0, 1, RSTART - 1) " " substr($0, RSTART + RLENGTH); sub(/[ \t]+$/, ""); if ($0 == "") next } { print }' "$1"; }
bsd_mail_pf_relay_safe() { # "RESTRICTIONS": something refuses mail for other domains before a plain "permit"
  local w l c; read -ra l <<<"${1//,/ }"; c=" $(bsd_mail_pf smtpd_restriction_classes) "; c=${c//,/ }
  for w in "${l[@]}"; do case ${w,,} in reject_unauth_destination|defer_unauth_destination|reject|defer) return 0 ;; permit) return 1 ;; esac
    [[ $c == *" $w "* ]] && bsd_mail_pf_relay_safe "$(bsd_mail_pf "$w")" && return 0; done; return 1   # a list with a name of its own
}
bsd_mail_pf_oldtls() { # "PROTOCOLS": it lets versions before TLS 1.2 through
  local v=" ${1//[,:]/ } "; v=${v^^}
  [[ $v == *">=TLSV1.2 "* || $v == *">=TLSV1.3 "* || $v == *">=0303"* || $v == *">=0304"* ]] && return 1
  [[ $v == *" !TLSV1 "* && $v == *" !TLSV1.1 "* ]] && return 1
  [[ $v != *'!'* && $v != *'>'* && $v != *'<'* && -n ${v// } && $v != *" TLSV1 "* && $v != *" TLSV1.1 "* && $v != *" SSLV3 "* && $v != *" SSLV2 "* ]] && return 1
  return 0
}
postfix_harden() {
  local PFD=$APP_ETC/postfix PFC v k x n f nets want kept="" tls=0 probe=""
  PFC=$(bsd_mail_bin postconf) || return 0
  [[ -f $PFD/main.cf ]] || { report "$APP_TITLE: no settings file $PFD/main.cf"; return; }

  # Who may send mail through it without a password: the same rule and option as on Linux.
  want=${POSTFIX_MYNETWORKS:-"127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"}; nets=$(bsd_mail_pf mynetworks); nets=${nets//,/ }
  local -a list; read -ra list <<<"$nets"; x=0
  for n in "${list[@]}"; do case $n in
    cidr:/*) app_edit "${n#cidr:}" "mail from everywhere passed as our own" bsd_mail_pf_table cidr; kept+="$n " ;;
    /*) app_edit "$n" "mail from everywhere passed as our own" bsd_mail_pf_table plain; kept+="$n " ;;
    *) if [[ ${n,,} =~ $bsd_mail_any ]]; then x=1; elif [[ " $want " != *" $n "* ]]; then kept+="$n "; fi ;; esac; done
  if (( x )); then bsd_mail_pf_want mynetworks "$want${kept:+ ${kept% }}" "it relayed mail for the whole Internet (POSTFIX_MYNETWORKS)"
    [[ -n $kept ]] && end_warn "$APP_TITLE: these networks may still send mail without a password: ${kept% } - compare them with the README"; fi
  [[ $("$PFC" -c "$PFD" -nh mynetworks 2>/dev/null) == "" && $(bsd_mail_pf mynetworks_style) == class ]] && report "$APP_TITLE: mynetworks_style = class trusts a whole class A, B or C network - set mynetworks to the README's network (POSTFIX_MYNETWORKS is only used when mynetworks is open)"
  while read -r k v; do k=${k%%=*}; v=${v#=}; x=$(bsd_mail_words "$v" "$bsd_mail_any"); (( $(wc -w <<<"$x") == $(wc -w <<<"${v//,/ }") )) && continue
    app_edit "$PFD/master.cf" "$k: mail from everywhere passed as our own" bsd_mail_pf_set master "$([[ -n $x ]] && echo "$k=${x// /,}" || echo "-$k")"
  done < <("$PFC" -c "$PFD" -P 2>/dev/null | grep -E '^[^ ]+/mynetworks[ =]')
  if ! bsd_mail_pf_relay_safe "$(bsd_mail_pf smtpd_relay_restrictions)" && ! bsd_mail_pf_relay_safe "$(bsd_mail_pf smtpd_recipient_restrictions)"; then
    bsd_mail_pf_want smtpd_relay_restrictions "permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination" "it took mail for every domain from everybody"; fi
  # A service of master.cf with rules of its own: the ones it does not name are main.cf's, which are safe by now.
  while read -r k; do v=$("$PFC" -c "$PFD" -Px "$k" 2>/dev/null); v=${v#*=}
    x=$("$PFC" -c "$PFD" -Px "${k%/*}/smtpd_recipient_restrictions" 2>/dev/null) && x=${x#*=} || x=$(bsd_mail_pf smtpd_recipient_restrictions)
    bsd_mail_pf_relay_safe "$v" || bsd_mail_pf_relay_safe "$x" || app_edit "$PFD/master.cf" "$k =$v: it took mail for every domain from everybody" bsd_mail_pf_set master "-$k"
  done < <("$PFC" -c "$PFD" -P 2>/dev/null | sed -nE 's,^([^ ]+/smtpd_relay_restrictions)[ =].*,\1,p')
  v=$(bsd_mail_pf relay_domains); x=$(bsd_mail_words "$v" '^static:')   # a "static:" table says yes to every domain
  if (( $(wc -w <<<"$x") != $(wc -w <<<"${v//,/ }") )); then bsd_mail_pf_want relay_domains "$x" "strangers could send to every domain"; fi
  [[ " $x " =~ [[:space:]](regexp|pcre): ]] && report "$APP_TITLE: relay_domains = $x - see that it does not stand for every domain"
  v=$("$PFC" -c "$PFD" -n local_recipient_maps 2>/dev/null); [[ $v =~ ^local_recipient_maps[[:space:]]*=[[:space:]]*$ ]] && report "$APP_TITLE: mail to users that do not exist is taken (local_recipient_maps is empty) and bounced later, to people who never wrote"

  [[ $(bsd_mail_pf smtpd_helo_required) == yes ]] || bsd_mail_pf_want smtpd_helo_required yes "a client has to say who it is"
  [[ $(bsd_mail_pf disable_vrfy_command) == yes ]] || bsd_mail_pf_want disable_vrfy_command yes "VRFY told strangers which mailboxes exist"
  for k in always_bcc sender_bcc_maps recipient_bcc_maps; do v=$("$PFC" -c "$PFD" -nh $k 2>/dev/null); [[ -n $v ]] && bsd_mail_pf_drop $k "a hidden copy of the mail went to $v"; done
  "$PFC" -c "$PFD" -nh smtpd_banner 2>/dev/null | grep -q 'mail_version' && bsd_mail_pf_want smtpd_banner '$myhostname ESMTP' "its version was in the greeting"
  v=$(bsd_mail_pf default_privs); [[ $v =~ ^(root|toor|0)$ ]] && bsd_mail_pf_want default_privs nobody "programs for incoming mail ran as root"

  # Encryption and passwords.
  v=$(bsd_mail_pf smtpd_tls_security_level); x="$(bsd_mail_pf smtpd_tls_cert_file)$(bsd_mail_pf smtpd_tls_chain_files)"; [[ $x == none ]] && x=""
  if [[ $v =~ ^(none)?$ && $(bsd_mail_pf smtpd_use_tls) != yes ]]; then [[ -n $x && -f ${x%%[, ]*} ]] && { bsd_mail_pf_want smtpd_tls_security_level may "there is a certificate, but encryption was not offered"; tls=1; }; else tls=1; fi
  for k in smtpd_tls_mandatory_protocols smtpd_tls_protocols smtp_tls_mandatory_protocols smtp_tls_protocols; do
    [[ $k == smtpd_* ]] && (( tls )) || [[ -n $("$PFC" -c "$PFD" -nh $k 2>/dev/null) ]] || continue
    bsd_mail_pf_oldtls "$(bsd_mail_pf $k)" && bsd_mail_pf_want $k "$([[ $("$PFC" -c "$PFD" -dh $k 2>/dev/null) == '>='* ]] && echo '>=TLSv1.2' || echo '!SSLv2, !SSLv3, !TLSv1, !TLSv1.1')" "TLS 1.2 or newer"; done
  for k in smtpd_tls_mandatory_ciphers smtpd_tls_ciphers; do [[ $(bsd_mail_pf $k) =~ ^(export|low|null)$ ]] && bsd_mail_pf_want $k medium "ciphers long broken"; done
  if bsd_mail_yes "$(bsd_mail_pf smtpd_sasl_auth_enable)"; then
    [[ $(bsd_mail_pf smtpd_sasl_security_options) == *noanonymous* ]] || bsd_mail_pf_want smtpd_sasl_security_options noanonymous "an anonymous login counted as one"
    if ! bsd_mail_yes "$(bsd_mail_pf smtpd_tls_auth_only)"; then
      if (( tls )) && [[ ${MAIL_REQUIRE_TLS,,} == yes ]]; then bsd_mail_pf_want smtpd_tls_auth_only yes "MAIL_REQUIRE_TLS: a login only over an encrypted connection"
      else report "$APP_TITLE: passwords can cross the network unencrypted (smtpd_tls_auth_only)$( (( tls )) && echo ' - MAIL_REQUIRE_TLS="yes" asks for encryption first' || echo ' - it has no certificate')"; fi; fi
  fi

  # Limits, log, programs.
  [[ $(bsd_mail_pf smtpd_client_connection_count_limit) == 0 ]] && bsd_mail_pf_want smtpd_client_connection_count_limit 50 "one address could take every connection"
  [[ $(bsd_mail_pf smtpd_client_connection_rate_limit) == 0 ]] && bsd_mail_pf_want smtpd_client_connection_rate_limit 100 "no limit for connections a minute (the networks in mynetworks are exempt)"
  [[ $(bsd_mail_pf smtpd_client_message_rate_limit) == 0 ]] && bsd_mail_pf_want smtpd_client_message_rate_limit 200 "no limit for mails a minute (the networks in mynetworks are exempt)"
  [[ $(bsd_mail_pf message_size_limit) == 0 ]] && { v=$(bsd_mail_pf mailbox_size_limit); (( ${v:-0} == 0 || ${v:-0} >= 51200000 )) && v=51200000; bsd_mail_pf_want message_size_limit "$v" "no limit for the size of a mail"; }
  [[ $(bsd_mail_pf smtpd_timeout) =~ ^0[smhdw]?$ ]] && bsd_mail_pf_drop smtpd_timeout "a silent client held its connection for ever"
  [[ -n $("$PFC" -c "$PFD" -nh debug_peer_list 2>/dev/null) ]] && bsd_mail_pf_drop debug_peer_list "whole conversations, passwords included, in the log"
  [[ $(bsd_mail_pf maillog_file) == /dev/null ]] && bsd_mail_pf_drop maillog_file "nothing was logged"
  for k in smtpd_tls_loglevel smtp_tls_loglevel; do [[ $(bsd_mail_pf $k) =~ ^[3-9]$ ]] && bsd_mail_pf_want $k 1 "encrypted conversations in the log"; done
  bsd_mail_yes "$(bsd_mail_pf soft_bounce)" && report "$APP_TITLE: soft_bounce = yes: refused mail comes again and again (only for tests)"
  if [[ -f $PFD/master.cf ]]; then
    app_edit "$PFD/master.cf" "smtpd -v: whole conversations, passwords included, in the log" bsd_mail_pf_noverbose
    while IFS= read -r x; do bsd_mail_alien "$x" && report "$APP_TITLE: $PFD/master.cf runs $REPLY, which is in no package${BSDM_WHY:+: $BSDM_WHY}"; done < <(sed -nE '/^[[:space:]]*#/d; s/.*[[:space:]]argv=(.*)/\1/p; s/^[^[:space:]]+.*[[:space:]]spawn[[:space:]].*argv=(.*)/\1/p' "$PFD/master.cf")
    app_nowrite "$PFD/master.cf" "it names programs that run"
  fi
  for k in mailbox_command mailbox_transport fallback_transport content_filter local_transport; do v=$("$PFC" -c "$PFD" -nhx $k 2>/dev/null); [[ -n $v ]] || continue
    if [[ $k == mailbox_command ]]; then bsd_mail_alien "$v" || continue
      if [[ -n $BSDM_WHY ]]; then bsd_mail_pf_drop $k "it ran $REPLY for every mail: $BSDM_WHY"; else report "$APP_TITLE: $k runs $REPLY, which is in no package"; fi
    elif [[ $k == content_filter ]]; then report "$APP_TITLE: every mail goes through $v (content_filter) - is that yours?"; fi; done
  for k in header_checks body_checks smtpd_client_restrictions; do for x in $(bsd_mail_pf $k); do x=${x%,}; [[ $x == *:/* && -f ${x#*:} ]] && grep -qE '^[^#]*[[:space:]](BCC|REDIRECT|FILTER)[[:space:]]' "${x#*:}" && report "$APP_TITLE: ${x#*:} ($k) copies or diverts mail: $(grep -E '^[^#]*[[:space:]](BCC|REDIRECT|FILTER)[[:space:]]' "${x#*:}" | head -2 | paste -sd';' -)"; done; done

  # Files: the tables are opened as root, so passwords need no other reader.
  for k in smtp_sasl_password_maps; do for x in $(bsd_mail_pf $k); do x=${x%,}; for f in "${x#*:}" "${x#*:}.db" "${x#*:}.lmdb"; do [[ $f == /* ]] && bsd_mail_secret "$PFD" "$f" root "passwords for other mail servers"; done; done; done
  x=$(bsd_mail_pf smtpd_tls_key_file); [[ $x == /* ]] && bsd_mail_secret "$PFD" "$x" root "a private key"
  app_nowrite "$PFD/main.cf" "only root changes the settings"; bsd_mail_dir "$PFD" go-w "the settings are in it"
  bsd_mail_dir /var/spool/postfix go-w "waiting mail"; bsd_mail_dir /var/db/postfix g-w,o-rwx "its data" postfix
  bsd_mail_greets 25 220 && probe="bsd_mail_greets 25 220"
  x=$(bsd_mail_bin postfix) || x=""
  app_commit how=reload ${x:+check="$x -c $PFD check"} ${probe:+probe="$probe"} done="no open relay, HELO required, no VRFY, no hidden copies, limits, log on"
}

# ---------- OpenDKIM (mail/opendkim: rc.d/milter-opendkim, variables milteropendkim_*, the account mailnull) ----------
bsd_mail_dkim_hosts() { # COPY: a list of hosts, one a line, without its entries for every address; this machine when nothing is left
  _AR=$bsd_mail_any awk 'BEGIN { re = ENVIRON["_AR"] } { t = tolower($0); sub(/#.*/, "", t); gsub(/[ \t\r]/, "", t) } t != "" && t ~ re { print "# disabled by cp scripts: " $0; next } t != "" { n++ } { print } END { if (!n) print "127.0.0.1" }' "$1"
}
opendkim_harden() {
  local bin conf confs=() acct=mailnull v k f x rest keys=() keep=0
  bin=$(bsd_mail_bin opendkim) || return 0
  read -ra confs <<<"${OPENDKIM_INTERNAL//,/ }"; OPENDKIM_INTERNAL="${confs[*]}"; OPENDKIM_INTERNAL=${OPENDKIM_INTERNAL// /,}; confs=()   # a value ends at a blank
  for k in milteropendkim_cfgfile $(bsd_mail_rc_vars 'milteropendkim_[A-Za-z0-9_]+_cfgfile'); do v=$(_app_rc_get "$k"); v=${v#-x }; [[ -n $v ]] && ! in_list "$v" "${confs[@]}" && confs+=("$v"); done
  f=$(bsd_mail_rc_vars 'milteropendkim_cfgfile'); [[ -n $f ]] || in_list "$APP_ETC/mail/opendkim.conf" "${confs[@]}" || confs=("$APP_ETC/mail/opendkim.conf" "${confs[@]}")
  for k in $(bsd_mail_rc_vars 'milteropendkim_([A-Za-z0-9_]+_)?uid'); do app_rc "$k" "$acct" "a mail filter needs no root rights" ok='!~^(root|toor|0)(:|$)'; done
  for k in $(bsd_mail_rc_vars 'milteropendkim_([A-Za-z0-9_]+_)?gid'); do app_rc "$k" "$acct" "nor root's group" ok='!~^(root|wheel|0)$'; done
  milter_by_others "$acct" "$APP_ETC" && keep=1
  for k in $(bsd_mail_rc_vars 'milteropendkim_([A-Za-z0-9_]+_)?socket_perms'); do
    if (( keep )); then v=$(_app_rc_get "$k"); [[ $v =~ [2367]$ ]] && report "$APP_TITLE: every local account can use the filter's socket (rc.conf: $k=$v); Postfix comes in that way too, so it stays - pw groupmod $acct -m postfix, then 0770"; continue; fi
    app_rc "$k" 0770 "every local account could use the filter's socket" ok='!~[2367]$'; done
  for k in $(bsd_mail_rc_vars 'milteropendkim_([A-Za-z0-9_]+_)?key'); do v=$(_app_rc_get "$k"); keys+=("$v"); done
  x=$(for k in $(bsd_mail_rc_vars 'milteropendkim_([A-Za-z0-9_]+_)?socket'); do _app_rc_get "$k"; done)
  for conf in "${confs[@]}"; do
    [[ -f $conf ]] || { info "$APP_TITLE: no settings file $conf"; continue; }
    app_edit "$conf" "own account, UMask, rsa-sha256, keys of 1024 bits, safe keys, no version in the mail" opendkim_stream "$acct" "$OPENDKIM_INTERNAL" "$keep"
    (( keep )) && v=$(app_get sp "$conf" UMask) && [[ $v =~ [0145]$ ]] && report "$APP_TITLE: every local account can use the filter's socket (UMask $v in $conf); Postfix comes in that way too, so it stays - pw groupmod $acct -m postfix, then UMask 007"
    app_set sp "$conf" Syslog true "nothing was logged" unset=ok
    app_set sp "$conf" MilterDebug 0 "debug output" unset=ok
    app_set sp "$conf" EnableCoredumps false "memory with keys written to the disk" unset=ok
    app_set sp "$conf" KeepTemporaryFiles false "copies of the mail stayed in the temporary folder" unset=ok
    app_set sp "$conf" AllowSHA1Only false "signatures with SHA-1 can be forged" unset=ok
    # The networks whose mail is signed: a list, or a file with one.
    for k in InternalHosts PeerList ExternalIgnoreList; do v=$(app_get sp "$conf" $k) || continue
      f=${v#refile:}; f=${f#file:}
      if [[ $f == /* && -f $f ]]; then grep -vE '^[[:space:]]*#' "$f" | tr -d ' \t' | grep -qiE "$bsd_mail_any" || continue
        if [[ $k == InternalHosts && -n $OPENDKIM_INTERNAL ]]; then app_edit "$f" "everybody's mail was signed (OPENDKIM_INTERNAL)" bsd_mail_dkim_nets "$OPENDKIM_INTERNAL"
        elif [[ $k == InternalHosts ]] && [[ -z $(bsd_mail_dkim_hosts "$f" | grep -vE '^[[:space:]]*(#|$)' | grep -vxE '127\.0\.0\.1|localhost|::1') ]]; then report "$APP_TITLE: $f lets every address have its mail signed - set OPENDKIM_INTERNAL to the README's network"
        else app_edit "$f" "$k: every address was on the list" bsd_mail_dkim_hosts; fi
        continue; fi
      rest=$(bsd_mail_words "$v" "$bsd_mail_any"); [[ $(wc -w <<<"$rest") -eq $(wc -w <<<"${v//,/ }") ]] && continue
      if [[ $k == InternalHosts && -n $OPENDKIM_INTERNAL ]]; then app_set sp "$conf" $k "$OPENDKIM_INTERNAL" "everybody's mail was signed (OPENDKIM_INTERNAL)"
      elif [[ -n $rest ]]; then app_set sp "$conf" $k "${rest// /,}" "every address was on the list"
      elif [[ $k == InternalHosts ]]; then report "$APP_TITLE: $conf: InternalHosts lets every address have its mail signed - set OPENDKIM_INTERNAL to the README's network"
      else app_drop sp "$conf" $k "every address was on the list, so no mail was checked"; fi; done
    for k in SetupPolicyScript ScreenPolicyScript StatisticsPolicyScript FinalPolicyScript MTACommand; do v=$(app_get sp "$conf" $k) && bsd_mail_alien "$v" && app_drop sp "$conf" $k "it ran $REPLY, which is in no package (MAIL_KEEP_PROGRAMS keeps it)"; done
    for k in ReportBccAddress RedirectFailuresTo DiagnosticDirectory; do v=$(app_get sp "$conf" $k) && report "$APP_TITLE: copies go to $v ($k in $conf) - is that yours?"; done
    v=$(app_get sp "$conf" Mode) && [[ ${v,,} != *v* ]] && report "$APP_TITLE: the signatures of incoming mail are not checked (Mode $v in $conf)"
    v=$(app_get sp "$conf" Socket) && x+=$'\n'$v
    v=$(app_get sp "$conf" KeyFile) && keys+=("$v")
    v=$(app_get sp "$conf" KeyTable) && { v=${v#refile:}; v=${v#file:}; [[ -f $v ]] && { mapfile -O "${#keys[@]}" -t keys < <(awk '!/^[ \t]*#/ { n = split($2, a, ":"); if (n >= 3) print a[3] }' "$v"); app_nowrite "$v" "it says who signs with which key"; }; }
    v=$(app_get sp "$conf" SigningTable) && { v=${v#refile:}; v=${v#file:}; app_nowrite "$v" "it says whose mail is signed"; }
    app_nowrite "$conf" "only root changes the settings"
  done
  while IFS= read -r v; do [[ $v =~ ^inet6?:[0-9]+(@(0|0\.0\.0\.0|\*|::|\[::\]))?$ ]] && report "$APP_TITLE: every machine reaches the filter and can have mail signed (socket $v) - add @localhost when the mail server is on this machine"; done <<<"$x"
  for f in "${keys[@]}" /var/db/dkim/*.private "$APP_ETC"/mail/{dkim,keys,opendkim}/*.private; do [[ -f $f ]] || continue
    app_secret "$f" "$acct" "a private key: who has it can sign mail for the domain"; f=${f%/*}; [[ $f == "$APP_ETC"/mail ]] || bsd_mail_dir "$f" go-w "keys are in it"; done
  app_commit ${confs[0]:+check="bsd_mail_dkim_check $bin ${confs[*]}"} done="own account, safe keys, rsa-sha256, only the known networks are signed, log on"
}
bsd_mail_dkim_nets() { # COPY "NETWORK,...": the first entry for every address becomes these networks, the others go
  bsd_mail_dkim_hosts "$1" | awk -v nets="$2" '/^# disabled by cp scripts/ && !d { d = 1; print; n = split(nets, a, /[ ,]+/); for (i = 1; i <= n; i++) if (a[i] != "") print a[i]; next } { print }'; }
bsd_mail_dkim_check() { local b=$1 c rc=0; shift; for c; do [[ -f $c ]] || continue; "$b" -n -x "$c" || rc=1; done; return $rc; }

# ---------- SpamAssassin and spamd (mail/spamassassin: rc.d/sa-spamd, spamd_flags, the account spamd) ----------
# A plugin from no package would run as root here, so there is no test while one is still loaded.
bsd_mail_sa_check() { # FOLDER
  local h rc bin; bin=$(bsd_mail_bin spamassassin) || return 0; [[ -z $(bsd_mail_sa_plugins "$1") ]] || return 0
  h=$(mktemp -d) || return 0; HOME=$h timeout 60 "$bin" -x --siteconfigpath="$1" --lint; rc=$?; rm -rf -- "$h"; return $rc
}
bsd_mail_sa_plugins() { # FOLDER: the plugin files it loads from no package
  local p; while read -r p; do [[ -n $p ]] || continue; in_list "$p" "${MAIL_KEEP_PROGRAMS[@]}" && continue; is_protected_path "$p" && continue
    [[ $p == /* ]] || p=$1/$p; [[ -e $p ]] && is_pkg_file "$p" && continue; echo "$p"; done < <(cat "$1"/*.cf "$1"/*.pre 2>/dev/null | awk '!/^[ \t]*#/ && tolower($1) == "loadplugin" && NF >= 3 { print $3 }' | sort -u); }
spamassassin_harden() {
  local dir=$APP_ETC/mail/spamassassin acct=spamd f v x k files=() bad rules al="" fl=rc:spamd_flags open='(^|,)(0(\.0\.0\.0)?|::)/0(,|$)'
  [[ -d $dir ]] || { report "$APP_TITLE: no folder $dir"; return; }
  for f in "$dir"/*.cf "$dir"/*.pre; do [[ -f $f ]] && files+=("$f"); done
  bad=$(bsd_mail_sa_plugins "$dir" | tr '\n' ' '); rules=$(sa_plugin_rules "$bad" "${files[@]}")
  # sa_cf_stream knows a plugin by the name the settings give it.
  for x in $bad; do [[ $x == "$dir"/* ]] && bad+="${x##*/} "; done
  app_together
  for f in "${files[@]}"; do app_edit "$f" "spam limit, trusted networks, user rules, forgeable welcome lists, plugins from no package (MAIL_KEEP_PROGRAMS keeps one)" sa_cf_stream "$bad" "$rules"; done
  app_apart
  for f in "${files[@]}"; do
    if grep -qiE '^[[:space:]]*[a-z_]*sql_password[[:space:]]+[^[:space:]]' "$f"; then
      # Other programs (amavisd, the mail server) read these files as their own account.
      if [[ -e $APP_ETC/amavisd.conf ]] || (( ! (8#$(_app_fmode "$f") & 8#004) )); then app_nowrite "$f" "it decides what is spam"; (( 8#$(_app_fmode "$f") & 8#004 )) && report "$APP_TITLE: every account can read $f, a database password is in it - chmod 640 and a group for spamd and the mail server"
      else app_secret "$f" "$acct" "a database password is in it"; fi
    else app_nowrite "$f" "it decides what is spam"; fi; done
  bsd_mail_dir "$dir" go-w "it decides what is spam"; bsd_mail_dir /var/db/spamassassin go-w "the rules are in it"; bsd_mail_dir /var/spool/spamd g-w,o-rwx "what it learned from the mails" "$acct"

  # spamd's own command line.
  for k in --allow-tell -l; do app_arg_drop $fl $k "anyone who may ask could teach it what is spam"; done
  # (what to debug may stand behind it, and must not stay as a word of its own)
  for k in -D --debug; do v=$(app_arg_get $fl $k) && app_arg_drop $fl $k "debug output with parts of the mails" ${v:+value}; done
  app_arg_drop $fl "-s|--syslog" "nothing was logged" value if='^(null|/dev/null)$'
  v=$(app_arg_get $fl "-u|--username") && [[ $v =~ ^(root|toor|0)$ ]] && bsd_mail_roots "$acct" /var/spool/spamd /var/run/spamd
  app_arg $fl "-u|--username" "$acct" "reading strangers' mail needs no root rights" ok='!~^(root|toor|0)$' unset=ok
  app_arg $fl "-m|--max-children" 5 "no limit for its processes" ok='~^([1-9]|[1-4][0-9]|50)$' unset=ok
  app_arg $fl "--timeout-child" 300 "one mail could keep a process for ever" ok='!~^0$' unset=ok
  if (( ${#SPAMD_ALLOWED_IPS[@]} )); then al=127.0.0.1; for v in "${SPAMD_ALLOWED_IPS[@]}"; do [[ $v == 127.0.0.1 ]] || al+=",$v"; done
    app_arg $fl "-A|--allowed-ips" "$al" "every machine could ask it (SPAMD_ALLOWED_IPS)" ok="!~$open" unset=ok
  elif v=$(app_arg_get $fl "-A|--allowed-ips") && [[ $v =~ $open ]]; then report "$APP_TITLE: spamd answers every address (-A $v in spamd_flags) - set SPAMD_ALLOWED_IPS to the mail servers from the README"; fi
  app_arg_get $fl "-u|--username" >/dev/null || report "$APP_TITLE: spamd starts as root and changes to the account of whoever asks (no -u in spamd_flags) - add -u $acct -H /var/spool/spamd when no user has settings of his own"
  app_commit check="bsd_mail_sa_check $dir" wait=60 done="spam limit, no trusted Internet, no user rules, no unknown plugins, nobody teaches spamd"
}

# ---------- Radicale (www/radicale: /usr/local/etc/radicale/config, data in /usr/local/share/radicale) ----------
bsd_mail_rad_get() { awk -v s="$2" -v k="$3" '/^[ \t]*\[/ { c = tolower($0); gsub(/^[ \t]*\[|\][ \t\r]*$/, "", c); next } /^[ \t]*[#;]/ || !/[=:]/ { next } c == s { n = $0; sub(/[=:].*/, "", n); gsub(/[ \t]/, "", n); if (tolower(n) == k) { v = $0; sub(/^[^=:]*[=:][ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); r = v; f = 1 } } END { if (f) print r }' "$1"; }   # as it is written, not in lower case
bsd_mail_rad_open() { # CONFIG BINARY: why anyone can read the calendars, or nothing
  local t h; t=$(radicale_get "$1" auth type); h=$(radicale_get "$1" server hosts); h=${h:-localhost:5232}
  if [[ -z $t ]]; then [[ $("$2" --version 2>/dev/null </dev/null) =~ (^|[^0-9.])(3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.) ]] && t=denyall || t=none; fi   # 3.5 lets nobody in when no type is set
  case $t in none) echo "no password is asked (auth type none), and $1 names no password file to use" ;;
    remote_user|http_x_remote_user|http_remote_user) tr ',' '\n' <<<"$h" | grep -qvE '^[[:space:]]*(127\.|localhost:|\[::1\]|/)' && echo "auth type $t believes any sender, and it listens on $h - bind it to 127.0.0.1 behind the web server that checks the passwords" ;; esac
}
bsd_mail_rad_answers() { # URL: a wrong login gets an answer, not an error (users file that it cannot read: 500)
  local c; c=$(app_http "$1"); [[ $c == [234]* ]]; }
radicale_harden() {
  local bin conf dir users kind="" share="" data d v h url ssl
  bin=$(bsd_mail_bin radicale) || return 0
  conf=$(_app_rc_get radicale_config) && [[ -f $conf ]] || conf=$APP_ETC/radicale/config
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  dir=${conf%/*}
  users=$(bsd_mail_rad_get "$conf" auth htpasswd_filename); [[ -n $users ]] || users=$dir/users; [[ -s $users ]] || users=""
  [[ -n $users ]] && kind=$(radicale_users_kind "$users")
  data=$(bsd_mail_rad_get "$conf" storage filesystem_folder); data=${data:-/usr/local/share/radicale/collections}
  # Everyone who logs in shares everything: that stays when there are calendars that are nobody's own.
  if [[ $(radicale_get "$conf" rights type) == authenticated && -n $users ]]; then
    for d in "$data"/collection-root/*/; do [[ -d $d ]] || continue; d=${d%/}; cut -d: -f1 "$users" | grep -qxF -- "${d##*/}" || { share=yes; break; }; done
    [[ -n $share ]] && report "$APP_TITLE: rights type authenticated stays, there are shared calendars in $data - if the README wants private ones only, set type = owner_only by hand (RADICALE_RIGHTS)"
  fi
  app_user radicale "a calendar server needs no root rights" own="/usr/local/share/radicale /var/run/radicale $data"
  app_edit "$conf" "passwords, rights, limits, no command after each change, no passwords in the log, no other web sites" radicale_stream "$users" "${RADICALE_RIGHTS:-}" "$kind" "$share"
  app_drop ini "$conf" '[server]protocol' "encryption before TLS 1.2" if='(^|[^!-])(all|ssl ?v?[23]|tls ?v?1([.][01])?([^.0-9]|$))'
  bsd_mail_weak_ciphers "$(bsd_mail_rad_get "$conf" server ciphersuite)" && app_drop ini "$conf" '[server]ciphersuite' "ciphers without encryption or long broken"
  for v in request_header_on_debug request_content_on_debug response_content_on_debug; do app_set ini "$conf" "[logging]$v" False "calendars and logins in the log" unset=ok; done
  v=$(bsd_mail_rad_open "$conf" "$bin"); [[ -n $v ]] && ! { [[ -n $users && $v == "no password"* ]]; } && report "$APP_TITLE: $v"
  [[ $kind == plain ]] && report "$APP_TITLE: the passwords in $users are stored as they are typed - htpasswd -B writes hashes (htpasswd_encryption = bcrypt)"
  h=$(radicale_get "$conf" server hosts); h=${h:-localhost:5232}; ssl=$(radicale_get "$conf" server ssl)
  if ! bsd_mail_yes "$ssl" && tr ',' '\n' <<<"$h" | grep -qvE '^[[:space:]]*(127\.|localhost:|\[::1\]|/)'; then report "$APP_TITLE: passwords cross the network unencrypted (hosts = $h, no ssl)"; fi
  v=$(radicale_get "$conf" hook type); [[ -n $v && $v != none ]] && report "$APP_TITLE: every change is passed on ([hook] type = $v) - is that yours?"
  if grep -qiE '^[[:space:]]*(ldap_secret|smtp_password|[a-z_]*client_secret)[[:space:]]*[=:][[:space:]]*[^[:space:]]' "$conf"; then app_secret "$conf" radicale "a password is in it"; else app_nowrite "$conf" "only root changes the settings"; fi
  [[ -n $users ]] && bsd_mail_secret "$dir" "$users" radicale "the passwords are in it"
  v=$(bsd_mail_rad_get "$conf" rights file); [[ -f ${v:-$dir/rights} ]] && app_nowrite "${v:-$dir/rights}" "it says who may read what"
  v=$(bsd_mail_rad_get "$conf" server key); [[ -n $v ]] && bsd_mail_secret "$dir" "$v" radicale "a private key"
  bsd_mail_dir "$dir" go-w "the settings are in it"; bsd_mail_dir "$data" g-w,o-rwx "everyone's calendars" radicale
  h=${h%%,*}; h=${h// }; h=${h/0.0.0.0/127.0.0.1}; h=${h/\[::\]/[::1]}; url=http; bsd_mail_yes "$ssl" && url=https
  app_commit probe="bsd_mail_rad_answers $url://cp-check:cp-check@$h/cp-check/" done="passwords asked, private calendars, no hook, limits, nothing secret in the log"
}

# ---------- stunnel (Debian: every /etc/stunnel/*.conf is a server of its own, account stunnel4; FreeBSD: stunnel.conf and what it
# includes, account stunnel) ----------
bsd_mail_stunnel_sections() { awk '/^[ \t]*\[[^]]*\]/ { s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*/, "", s); print s }' "$1"; }
bsd_mail_stunnel_off() { # COPY SECTION: the whole section off; a section without a program or an address to connect to does not start
  _AS=$2 awk '/^[ \t]*\[/ { s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*/, "", s); on = (s == ENVIRON["_AS"]) } on && !/^[ \t]*([;#]|$)/ { print "; disabled by cp scripts: " $0; next } { print }' "$1"; }
bsd_mail_stunnel_false() { # COPY SECTION: its program is one that does nothing. For the last section of all: stunnel does not start without any
  _AS=$2 awk '/^[ \t]*\[/ { s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*/, "", s); on = (s == ENVIRON["_AS"]) } on && tolower($0) ~ /^[ \t]*(exec|execargs|pty)[ \t]*=/ {
    print "; disabled by cp scripts: " $0; if (tolower($0) ~ /^[ \t]*exec[ \t]*=/) print "exec = /usr/bin/false"; next } { print }' "$1"; }
bsd_mail_stunnel_left() { # SECTION CONF...: another section is still in use
  local s=$1 f; shift; for f; do bsd_mail_stunnel_sections "$(_app_now "$f")" | grep -qvxF -- "$s" && awk '/^[ \t]*\[/ { n = 0 } /^[ \t]*(accept|connect|exec)[ \t]*=/ { n++ } n > 0 { f++ } END { exit f < 1 }' <(bsd_mail_stunnel_off "$(_app_now "$f")" "$s") && return 0; done; return 1; }
bsd_mail_mkdir() { mkdir -p "$1" && chown "$2" "$1"; }
bsd_mail_newfile() { [[ -e $1 ]] || ( umask 027; : >"$1" ) && chown "$2" "$1"; }
bsd_mail_stunnel_pid() { # CONF OLD-PID-FILE NEW-PID-FILE: Debian's start script looks for the running one where the new settings say
  local p=""; [[ -n $2 && -s $2 ]] && p=$(cat "$2"); [[ -n $p ]] || p=$(pgrep -o -f "stunnel[0-9]* $1( |\$)"); [[ -z $p ]] || echo "$p" >"$3"; }
bsd_mail_stunnel_unit() { local u; u=stunnel@$(basename "$1" .conf); in_list "$u" "${APP_UNITS[@]}" && echo "$u"; }   # CONF: the systemd unit it has for itself
# CONF and the folder it includes, for "@": FreeBSD's port sets account and pid file in conf.d/00-daemon.conf
bsd_mail_stunnel_layers() { local d; d=$(app_get ini "$1" include) || d=""; if [[ -d $d ]]; then app_layers "$1" "$d"/*.conf; else app_layers "$1"; fi; }
bsd_mail_stunnel_nopid() { # CONF ACCOUNT: without a pid file Debian's start script starts a second one beside the old, which then fails
  local p; bsd_mail_stunnel_layers "$1"; [[ $APP_OS == linux && -z $(bsd_mail_stunnel_unit "$1") && -z $(app_get ini @ pid) ]] || return 0
  p=/run/stunnel4/$(basename "$1" .conf).pid; app_together
  app_set ini "$1" pid "$p" "the start script could not find or stop it"
  [[ -d ${p%/*} ]] || app_do "${p%/*} belongs to $2" bsd_mail_mkdir - "${p%/*}" "$2"
  app_do "the running one is found there" bsd_mail_stunnel_pid - "$1" "" "$p"; app_apart
}
bsd_mail_stunnel_shell() { # "PROGRAM ARGUMENTS": a bare shell, nothing in it that could be somebody's own script
  local w a=() b n=0; read -ra a <<<"$1"; b=${a[0]##*/}; [[ $b =~ ^(sh|bash|dash|ksh|zsh|csh|tcsh|busybox)$ ]] || return 1
  for w in "${a[@]:1}"; do n=$((n+1)); [[ $w == -[A-Za-z]* && $w != -*c* ]] && continue; [[ ${w##*/} =~ ^-?(sh|bash|dash|ksh|zsh|csh|tcsh)$ && $n -le 1 ]] && continue; return 1; done
  REPLY=${a[0]}; BSDM_WHY="a shell"; return 0
}
bsd_mail_stunnel_root() { # CONF ACCOUNT: gives up root once its ports are open
  local f=$1 a=$2 v p d x u="" old; [[ $(id -u "$a" 2>/dev/null || echo 0) != 0 ]] || return 0
  bsd_mail_stunnel_layers "$f"; v=$(app_get ini @ setuid) || v=""
  if [[ -n $v && ! $v =~ ^(root|toor|0)$ ]]; then
    x=$(id -gn "$v" 2>/dev/null) && [[ -n $x && $x != @(root|wheel) ]] && app_set ini @ setgid "$x" "nor root's group" ok='!~^(root|wheel|0)$' unset=ok
    return 0; fi
  [[ $APP_OS == linux ]] && u=$(bsd_mail_stunnel_unit "$f")
  [[ -n $u ]] && v=$(_app_prop_get "$u" "[Service]User") && [[ -n $v && $v != root ]] && return 0
  if for x in "${_APP_LAYERS[@]}"; do cat "$(_app_now "$x")"; done | grep -iE '^[[:space:]]*exec[[:space:]]*=' | grep -qvE '=[[:space:]]*/usr/bin/false[[:space:]]*$'; then report "$APP_TITLE: $f runs as root, and so do the programs it starts (exec) - set setuid and setgid to $a if they need no root rights"; return; fi
  v=$(app_get ini @ chroot) && [[ -n $v ]] && { report "$APP_TITLE: $f runs as root (in $v) - set setuid and setgid to $a, with a pid file it may write in there"; return; }
  app_together
  app_set ini @ setuid "$a" "strangers talk to it: it needs no root rights"; app_set ini @ setgid "$(id -gn "$a")" "nor root's group"
  # It writes these after it gave up root. A folder of the system's own stays root's, so the file moves to the service's own.
  p=$(app_get ini @ pid) || p=""; d=${p%/*}; old=$p
  if [[ -n $u ]]; then   # systemd watches it itself, and nobody would make the folder again after the next boot
    [[ -n $p && ! ( -d $d && $(_app_fowner "$d") == "$a" ) ]] && app_drop ini @ pid "its own account cannot write there, and systemd needs no pid file"
  elif { [[ -z $p ]] || _app_shared "${d:-/}" || [[ -d $d && $(_app_fowner "$d") != "$a" ]]; }; then
    if [[ $APP_OS == freebsd ]]; then p=$(_app_rc_get stunnel_pidfile) || p=/var/run/stunnel/stunnel.pid; else p=/run/stunnel4/$(basename "$f" .conf).pid; fi
    app_set ini @ pid "$p" "where its own account may write, and the start script looks"; d=${p%/*}
    _app_shared "$d" || { [[ -d $d && $(_app_fowner "$d") == "$a" ]] || app_do "$d belongs to $a" bsd_mail_mkdir - "$d" "$a"; }
    [[ $APP_OS == linux ]] && app_do "the running one is found there" bsd_mail_stunnel_pid - "$f" "$old" "$p"
  fi
  if v=$(app_get ini @ output) && [[ $v == /* && $v != /dev/* ]]; then
    if [[ -e $v ]]; then x=$(_app_fowner "$v"); [[ $x == "$a" ]] || app_do "$v: $x -> $a" bsd_mail_chown bsd_mail_chown_back "$v" "$a" "$x"
    else app_do "the log $v belongs to $a" bsd_mail_newfile - "$v" "$a"; fi
  fi
  app_apart
}
# A tunnel nobody asked for: it takes connections from every machine and passes them on out of the private networks. It is switched
# off when it takes TLS off on the way out and the address is certain. One that puts TLS on (client = yes, the usual way to a mail
# provider) is only reported until STUNNEL_KEEP says which tunnels the README needs.
bsd_mail_stunnel_kept() { # SECTION PORT: STUNNEL_KEEP names it, or the firewall list its port
  local x; for x in "${STUNNEL_KEEP[@]}"; do [[ $x == "$1" || " $x " == *" $1 "* ]] && return 0; done
  [[ $2 =~ ^[0-9]+$ ]] || return 1
  for x in "${UFW_ALLOW[@]}" "${FW_ALLOW[@]}"; do
    [[ $x =~ (^|[^0-9.])$2([^0-9.]|$) ]] && return 0
    [[ $x =~ ([0-9]+):([0-9]+) ]] && (( 10#$2 >= 10#${BASH_REMATCH[1]} && 10#$2 <= 10#${BASH_REMATCH[2]} )) && return 0
  done; return 1
}
bsd_mail_stunnel_outside() { # "HOST:PORT" of connect: 0 a public address, 1 this machine or a private network, 2 a name nobody can resolve here
  local h=$1; [[ $h == *:* && $h != /* ]] || return 1; h=${h%:*}; h=${h#[}; h=${h%]}; h=${h,,}
  [[ -z $h || $h == localhost || $h == *.localhost ]] && return 1
  [[ $h =~ ^[0-9.]+$ || $h == *:* ]] || { h=$(getent hosts "$h" 2>/dev/null | awk '{ print $1; exit }'); [[ -n $h ]] || return 2; }
  h=${h#::ffff:}
  [[ $h =~ ^(0\.|127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) || $h =~ ^(::1$|f[cd]|fe[89ab]) ]] && return 1
  return 0
}
bsd_mail_stunnel_vals() { # COPY SECTION KEY: every value of the key in that section, one a line
  _AS=$2 _AK=$3 awk '/^[ \t]*\[/ { s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*/, "", s); on = (s == ENVIRON["_AS"]); next }
    on && !/^[ \t]*[;#]/ && index($0, "=") { k = v = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]*/, "", k); sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]*$/, "", v); if (tolower(k) == tolower(ENVIRON["_AK"])) print v }' "$1"; }
bsd_mail_stunnel_aside() { # CONF: Debian starts one stunnel for each *.conf, and its start script no longer finds the one of this file
  local p; p=$(pgrep -f "stunnel[0-9]* $1( |\$)"); mv -f -- "$1" "$1.disabled-by-cp" || return 1
  # shellcheck disable=SC2086
  [[ -z $p ]] || kill $p 2>/dev/null; return 0; }
bsd_mail_stunnel_unaside() { [[ -e $1.disabled-by-cp ]] && mv -f -- "$1.disabled-by-cp" "$1"; return 0; }
# CONF...: looks at every tunnel first -> BSDM_OFF ("FILE<tab>SECTION<tab>why"), BSDM_ASIDE (whole files), BSDM_CLOSES (their ports).
# Nothing is switched off when no other tunnel would be left: the README asks for stunnel, so one of them is wanted.
bsd_mail_stunnel_relays() {
  local c f s a p x rc why left=0 cleft odd off=() cand; BSDM_OFF=(); BSDM_ASIDE=(); BSDM_CLOSES=""; local -A lft=() oddc=()
  for c; do
    cleft=0; odd=0; bsd_mail_stunnel_layers "$c"
    for f in "${_APP_LAYERS[@]}"; do while IFS= read -r s; do
      [[ -n $s && $s != *[][]* ]] || continue
      [[ -z $(bsd_mail_stunnel_vals "$f" "$s" exec) ]] || { odd=1; continue; }   # looked at on its own
      why=""; cand=0
      while IFS= read -r x; do bsd_mail_stunnel_outside "$x"; rc=$?; (( rc == 1 )) || { why=$x; (( rc == 0 )) && cand=1; }; done < <(bsd_mail_stunnel_vals "$f" "$s" connect)
      a=$(bsd_mail_stunnel_vals "$f" "$s" accept | tail -1); p=${a##*:}; [[ -n $a && $a =~ ^((0\.0\.0\.0|\*|::|\[::\])?:)?[0-9]+$ ]] || why=""
      if [[ -z $why ]]; then [[ -z $a ]] || cleft=$((cleft+1)); continue; fi
      why="takes connections from every machine (port $p) and passes them on to $why, outside the private networks"
      if bsd_mail_stunnel_kept "$s" "$p"; then info "$APP_TITLE: [$s] in $f is kept (STUNNEL_KEEP or the firewall list): it $why"; cleft=$((cleft+1)); continue; fi
      x=$(bsd_mail_stunnel_vals "$f" "$s" client | tail -1); [[ -n $x ]] || x=$(app_get ini "$c" client) || x=no
      if (( ! cand )) || { bsd_mail_yes "$x" && (( ! ${#STUNNEL_KEEP[@]} )); }; then
        report "$APP_TITLE: [$s] in $f $why - left on; if the README does not ask for it, put ; before its lines, or name the wanted tunnels in STUNNEL_KEEP"; cleft=$((cleft+1)); continue; fi
      off+=("$c"$'\t'"$f"$'\t'"$s"$'\t'"$p"$'\t'"$why")
    done < <(bsd_mail_stunnel_sections "$f"); done
    lft[x$c]=$cleft; oddc[x$c]=$odd; left=$((left+cleft))
  done
  for x in "${off[@]}"; do
    IFS=$'\t' read -r c f s p why <<<"$x"
    if (( ! left )); then report "$APP_TITLE: [$s] in $f $why - left on, because no other tunnel would be left; STUNNEL_KEEP says which ones the README needs"; continue; fi
    if (( ! ${lft[x$c]} )); then   # nothing else in this file: stunnel does not start with it
      if (( ${oddc[x$c]} )) || [[ $APP_OS != linux || -n $(bsd_mail_stunnel_unit "$c") ]]; then report "$APP_TITLE: [$s] in $f $why - the last tunnel of this file, so it is left on: switch the whole stunnel off when the README does not ask for it"; continue; fi
      in_list "$c" "${BSDM_ASIDE[@]}" || BSDM_ASIDE+=("$c")
    else BSDM_OFF+=("$f"$'\t'"$s"$'\t'"$why"); fi
    BSDM_CLOSES+=" $p"
    report "$APP_TITLE: [$s] in $f is switched off: it $why (STUNNEL_KEEP=($s) keeps it when the README needs it)"
  done
}
stunnel_harden() {
  local acct=stunnel4 dir=$APP_ETC/stunnel confs=() files=() own=() all=() f s k v x t how=restart closes="" weak='(^|:)[+]?(all|e?null|anull|adh|aecdh|exp[a-z0-9]*|low|rc4|des|3des|md5)(:|$)'
  if [[ $APP_OS == freebsd ]]; then acct=stunnel; v=$(_app_rc_get stunnel_config) || v=$dir/stunnel.conf; [[ -f $v ]] && confs=("$v")
  else for f in "$dir"/*.conf; do [[ -f $f ]] && confs+=("$f"); done; fi
  (( ${#confs[@]} )) || { report "$APP_TITLE: no settings file in $dir"; return; }
  bsd_mail_stunnel_relays "${confs[@]}"; closes=$BSDM_CLOSES
  if (( ${#BSDM_ASIDE[@]} )); then all=("${confs[@]}"); confs=(); for f in "${all[@]}"; do in_list "$f" "${BSDM_ASIDE[@]}" || confs+=("$f"); done; fi
  files=("${confs[@]}")
  for f in "${confs[@]}"; do bsd_mail_stunnel_nopid "$f" "$acct"; done   # first: every restart needs it
  for f in "${confs[@]}"; do bsd_mail_stunnel_layers "$f"; files+=("${_APP_LAYERS[@]:1}"); done
  for v in "${BSDM_OFF[@]}"; do IFS=$'\t' read -r f s x <<<"$v"; app_edit "$f" "[$s] off: it $x" bsd_mail_stunnel_off "$s"; done
  for f in "${BSDM_ASIDE[@]}"; do app_do "$f is now $f.disabled-by-cp: every tunnel in it leads out of here" bsd_mail_stunnel_aside bsd_mail_stunnel_unaside "$f"; done
  for f in "${files[@]}"; do
    own=("$f"); for x in "${confs[@]}"; do bsd_mail_stunnel_layers "$x"; in_list "$f" "${_APP_LAYERS[@]}" && { own=("${_APP_LAYERS[@]}"); break; }; done   # what one stunnel reads
    v=$(app_get ini "$f" debug) || v=""; x=notice; [[ $v == *.* ]] && x=${v%.*}.notice   # "daemon.7": the facility stays
    app_set ini "$f" debug "$x" "too little in the log, or whole conversations" ok='~(^|[.])(4|5|6|warning|notice|info)$' unset=ok
    app_drop ini "$f" output "nothing was logged" if='^/dev/null$'
    app_get ini "$f" output >/dev/null || app_set ini "$f" syslog yes "nothing was logged" unset=ok
    v=$(app_get ini "$f" output) && bsd_mail_log "$v"
    app_drop ini "$f" compression "compressed encryption gives secrets away" if='^(zlib|deflate|rle)$'
    while IFS= read -r s; do
      k=${s:+[$s]}; [[ $s == *[][]* ]] && continue
      v=$(app_get ini "$f" "${k}exec") && { x=$(app_get ini "$f" "${k}execArgs") || x=""; v+=" $x"
        if bsd_mail_stunnel_shell "$v" || bsd_mail_alien "$v"; then
        if [[ -n $BSDM_WHY ]] && bsd_mail_stunnel_kept "$s" ""; then report "$APP_TITLE: [$s] in $f runs $REPLY for whoever connects: $BSDM_WHY - left on, because STUNNEL_KEEP names it; see that this is what the README means"
        else
        if [[ -n $BSDM_WHY && $REPLY != /usr/bin/false ]] && ! bsd_mail_stunnel_left "$s" "${own[@]}"; then app_edit "$f" "[$s] ran $REPLY for whoever connects: $BSDM_WHY (now it runs nothing: the last tunnel, stunnel does not start without one)" bsd_mail_stunnel_false "$s"; continue; fi
        if [[ -n $BSDM_WHY ]]; then x=$(app_get ini "$f" "${k}accept") && closes+=" ${x##*:}"   # its port goes with it
          app_edit "$f" "[$s] ran $REPLY for whoever connects: $BSDM_WHY" bsd_mail_stunnel_off "$s"; continue; fi
        report "$APP_TITLE: [$s] in $f runs $REPLY for whoever connects, a program from no package"; fi; fi; }
      app_together
      v=$(app_get ini "$f" "${k}sslVersion") && [[ ${v,,} =~ ^(all|sslv[23]|tlsv1([.]1)?)$ ]] && { app_drop ini "$f" "${k}sslVersion" "encryption before TLS 1.2"; app_set ini "$f" "${k}sslVersionMin" TLSv1.2 "encryption before TLS 1.2" ok='~^tlsv1[.][23]$'; }
      app_set ini "$f" "${k}sslVersionMin" TLSv1.2 "encryption before TLS 1.2" ok='~^tlsv1[.][23]$' unset=ok
      app_drop ini "$f" "${k}sslVersionMax" "encryption before TLS 1.2" if='^(sslv[23]|tlsv1([.]1)?)$'
      app_apart
      app_drop ini "$f" "${k}options" "switches a protection off" if='^(-no_(sslv[23]|tlsv1([.]1)?)|allow_unsafe_legacy_renegotiation)$'
      app_drop ini "$f" "${k}ciphers" "ciphers without encryption or long broken" if="$weak"
      app_set ini "$f" "${k}securityLevel" 2 "short keys and broken ciphers" ok='>=2' unset=ok
      app_set ini "$f" "${k}TIMEOUTidle" 43200 "a dead connection stayed for ever" ok='!~^0$' unset=ok
      app_set ini "$f" "${k}TIMEOUTidle" 43200 "a dead connection stayed for days" ok='<=43200' unset=ok
      app_set ini "$f" "${k}TIMEOUTbusy" 300 "a silent client held its connection" ok='<=300' unset=ok
      app_set ini "$f" "${k}sessionCacheTimeout" 300 "old session keys stayed usable" ok='<=300' unset=ok
      app_set ini "$f" "${k}renegotiation" no "clients could make it work for nothing" ok='~^(no|false|0)$' unset=ok
      [[ -n $s ]] || continue
      t=$(app_get ini "$f" "${k}client" || app_get ini "$f" client) || t=no
      if bsd_mail_yes "$t"; then
        x=$(app_get ini "$f" "${k}connect") || x=""
        v=""; for t in verifyChain verifyPeer verify; do v+=" $(app_get ini "$f" "$k$t" || app_get ini "$f" $t)"; done
        [[ $x =~ ^(127\.|localhost:|/|[0-9]+$) || $v =~ (yes|[234]) ]] || report "$APP_TITLE: [$s] in $f does not check who answers at ${x:-the other end} (no verifyChain and checkHost)"
        x=$(app_get ini "$f" "${k}accept") && [[ ! $x =~ ^(127\.|localhost:|::1:|\[::1\]|/) ]] && report "$APP_TITLE: [$s] in $f takes unencrypted connections from every machine (accept = $x) - 127.0.0.1:${x##*:} when only this machine uses it"
      fi
    done < <(echo; bsd_mail_stunnel_sections "$f")
    while IFS= read -r v; do [[ -f $v ]] || continue; if [[ $v == *secret* ]] || grep -qs 'PRIVATE KEY' "$v"; then bsd_mail_secret "$dir" "$v" "$acct" "a private key"; fi; done < <(sed -nE 's/^[[:space:]]*(key|cert)[[:space:]]*=[[:space:]]*(\/.*[^[:space:]])[[:space:]]*$/\2/p' "$f" | sort -u)
    while IFS= read -r v; do bsd_mail_secret "$dir" "$v" "$acct" "shared keys"; done < <(sed -nE 's/^[[:space:]]*PSKsecrets[[:space:]]*=[[:space:]]*(\/.*[^[:space:]])[[:space:]]*$/\1/p' "$f" | sort -u)
    while IFS= read -r v; do [[ $v == /* ]] && bsd_mail_alien "$v" && report "$APP_TITLE: $f loads $v, which is in no package"; done < <(sed -nE 's/^[[:space:]]*(engine|provider|engineCtrl)[[:space:]]*=[[:space:]]*(MODULE_PATH:|SO_PATH:)?//p' "$f")
    if grep -qE '^[[:space:]]*(protocolPassword|engineCtrl[[:space:]]*=[[:space:]]*PIN)' "$f"; then app_secret "$f" "$acct" "a password is in it"; else app_nowrite "$f" "it says who is connected to whom"; fi
  done
  for f in "${confs[@]}"; do bsd_mail_stunnel_root "$f" "$acct"; done   # last: a program that just went needs no root any more
  bsd_mail_dir "$dir" go-w "settings and keys are in it"
  if [[ $APP_OS == freebsd ]] && ! _app_running stunnel && pgrep -x stunnel >/dev/null 2>&1; then
    how=none; (( ${#_APP_OP[@]} )) && end_warn "$APP_TITLE: the start script does not find the running stunnel (it wrote no pid file) - new settings count after: pkill -x stunnel; service stunnel start"; fi
  app_commit how=$how ${closes:+closes="${closes# }"} done="not root, TLS 1.2 or newer, log on, keys private"
}

# ---------- uWSGI (www/uwsgi: uwsgi_* in rc.conf, /usr/local/etc/uwsgi/uwsgi.ini and vassals/, the account uwsgi) ----------
bsd_mail_uw_ports() { # the ports of the programs uWSGI started, not of uWSGI itself
  listeners | awk -F'\t' -v p=" $(_app_pids uwsgi | tr '\n' ' ')" 'index(p, " " $4 " ") { n = $2; sub(/^.*[:.]/, "", n); if (tolower($3) ~ /uwsgi/) U[n] = 1; else O[n] = 1 } END { for (n in O) if (!(n in U)) print n }'; }
uwsgi_harden() {
  local dir=$APP_ETC/uwsgi acct=uwsgi files=() k v f p q x why closes="" bp="" bd="" kp="" pre='uwsgi_([A-Za-z0-9_]+_)?' url=""
  for k in uwsgi_configfile $(bsd_mail_rc_vars 'uwsgi_[A-Za-z0-9_]+_configfile'); do v=$(_app_rc_get "$k") || v=""; [[ -f $v ]] && files+=("$v"); done
  [[ -f $dir/uwsgi.ini ]] && ! in_list "$dir/uwsgi.ini" "${files[@]}" && files+=("$dir/uwsgi.ini")
  for k in uwsgi_vassals_dir $(bsd_mail_rc_vars 'uwsgi_[A-Za-z0-9_]+_vassals_dir'); do v=$(_app_rc_get "$k") || v=$dir/vassals; for f in "$v"/*; do case $f in
    *.ini) [[ -f $f ]] && ! in_list "$f" "${files[@]}" && files+=("$f") ;; *.xml|*.yaml|*.yml|*.json) report "$APP_TITLE: $f is not checked (only .ini files are) - look for uid root, an open stats server or socket, and programs it starts" ;; esac; done; done

  # The account, the socket and the options in rc.conf.
  for k in uid gid; do for v in $(bsd_mail_rc_vars "$pre$k"); do app_rc "$v" "$acct" "a web application needs no root rights" ok='!~^(root|wheel|toor|0)$'; done; done
  for v in $(bsd_mail_rc_vars "${pre}socket_mode"); do x=$(_app_rc_get "$v"); [[ $x =~ [2367]$ ]] && report "$APP_TITLE: every local account can hand programs to the app (rc.conf: $v=$x) - 660 when the web server is in the socket's group"; done
  for v in $(bsd_mail_rc_vars "${pre}socket"); do x=$(_app_rc_get "$v"); [[ $x =~ :[0-9]+$ && ! $x =~ ^(127\.|localhost:|\[::1\]) ]] && report "$APP_TITLE: other machines reach uWSGI's raw protocol, which runs what it is told (rc.conf: $v=$x) - 127.0.0.1:${x##*:} when the web server is on this machine"; done
  for v in uwsgi_flags $(bsd_mail_rc_vars 'uwsgi_[A-Za-z0-9_]+_flags'); do
    app_arg_drop "rc:$v" "-L|--disable-logging" "requests were not logged"
    for k in --uid --gid; do app_arg "rc:$v" $k "$acct" "a web application needs no root rights" ok='!~^(root|wheel|toor|0)$' unset=ok; done
    x=$(app_arg_get "rc:$v" "--stats|--stats-server") && ! { [[ $x == *:* ]] && listen_stays "$APP_TITLE statistics" "${x##*:}" "stats|stats-server"; } && app_arg "rc:$v" "--stats|--stats-server" "127.0.0.1:${x##*:}" "the statistics page was open to everyone" ok='~^(127[.]|localhost:|/|[^:]*$)'
  done

  if (( ${#files[@]} )); then
    while read -r p; do case $p in /tmp|/tmp/*|/var/tmp|/var/tmp/*) bd+="$p " ;; *) [[ -d $p ]] && (( 8#$(bsd_mail_mode "$p") & 8#002 )) && bd+="$p " ;; esac; done < <(awk "$UWSGI_AWK"' kv($0) && K ~ /^(pythonpath|python-path|pp)$/ { print V }' "${files[@]}" </dev/null)
    while IFS=$'\t' read -r p v; do q=$p; [[ $q == */* ]] || q=$(bsd_mail_bin "$q") || q=$p
      is_protected_path "$v" && continue; in_list "$q" "${MAIL_KEEP_PROGRAMS[@]}" && continue; why=$(prog_bad_why "$q" "$v")
      if [[ -n $why ]]; then bp+="$v"$'\n'; info "$APP_TITLE starts $q: $why"; elif [[ -e $q ]] && ! is_pkg_file "$q" && ! { [[ $q =~ ^/(usr/)?s?bin/ ]] && ! is_pkg_file /bin/sh; }; then report "$APP_TITLE starts $q, from no package - read it; it stays (it may be the app's own)"; fi
    done < <(uwsgi_programs "${files[@]}")
    # A web server here may reach the raw socket by this machine's own address: that port must keep listening there.
    while IFS=$'\t' read -r f p; do grep -rhosE "[][A-Za-z0-9_.:-]*:$p([^0-9]|\$)" "$APP_ETC"/nginx "$APP_ETC"/apache24 "$APP_ETC"/lighttpd "$APP_ETC"/haproxy* "$APP_ETC"/caddy 2>/dev/null | grep -qvE '^(127\.|localhost:|\[::1\])' && kp+="$p "; done < <(uwsgi_raw_ports "${files[@]}")
  fi
  for f in "${files[@]}"; do
    app_edit "$f" "own account, raw socket and statistics only here, log on, no folder or program of strangers" uwsgi_ini_stream "$acct" "$bp" "$bd" "$kp"
    app_set ini "$f" '[uwsgi]catch-exceptions' false "visitors saw the insides of the app" unset=ok
    while IFS=$'\t' read -r _ p; do report "$APP_TITLE: $f: other machines can reach uWSGI's raw protocol on TCP port $p, and it may be how a web server reaches the app - bind it to 127.0.0.1 or a unix socket by hand if no other machine needs it"; done < <(uwsgi_raw_ports "$(_app_now "$f")")
    awk "$UWSGI_AWK"' kv($0) && K ~ /^(py|python)-auto-?reload$/ && V !~ /^0*$/ { f = 1 } END { exit !f }' "$f" && report "$APP_TITLE: $f loads changed program files by itself (py-autoreload) - only for development"
    awk "$UWSGI_AWK"' kv($0) && K ~ /^(harakiri|http-harakiri)$/ { f = 1 } END { exit f }' "$f" && info "$APP_TITLE: $f has no time limit for a request (harakiri = SECONDS)"
    if grep -qiE '^[[:space:]]*(env|set-placeholder|set-ph)[[:space:]]*=[[:space:]]*[a-z0-9_]*(pass|secret|token|key)[a-z0-9_]*=' "$f"; then app_secret "$f" "$acct" "a password is in it"; else app_nowrite "$f" "it says what runs"; fi
    bsd_mail_dir "${f%/*}" go-w "the settings are in it"
    while read -r p; do [[ -f $p ]] && p=${p%/*}; [[ -d $p ]] && (( 8#$(bsd_mail_mode "$p") & 8#002 )) && bsd_mail_dir "$p" o-w "the app's own programs"; done < <(awk "$UWSGI_AWK"' kv($0) && K ~ /^(wsgi-file|module-file|wsgi|chdir)$/ && V ~ /^\// { print V }' "$f")
    [[ -n $url ]] || url=$(awk "$UWSGI_AWK"' kv($0) && K ~ /^http(-socket)?$/ && V ~ /:[0-9]+$/ { print port(V); exit }' "$f")
  done
  bsd_mail_log /var/log/uwsgi*.log
  [[ -n $bp ]] && _app_running uwsgi && closes=$(bsd_mail_uw_ports | paste -sd' ' -)   # a backdoor that goes takes its port with it
  app_commit ${closes:+closes="$closes"} ${url:+probe="app_http_ok http://127.0.0.1:$url/"} done="own account, no raw socket or statistics for other machines, requests logged"
}

# ---------- RabbitMQ (net/rabbitmq: /usr/local/etc/rabbitmq, data in /var/db/rabbitmq, the account rabbitmq) ----------
rabbitmq_harden() {
  local dir=$APP_ETC/rabbitmq acct=rabbitmq f p v k bad="" files=() on=0
  for f in "$dir"/rabbitmq.conf "$dir"/conf.d/*.conf "$dir"/advanced.config "$dir"/rabbitmq.config; do [[ -f $f ]] && files+=("$f"); done
  app_user "$acct" "a message broker needs no root rights" own="/var/db/rabbitmq /var/log/rabbitmq /var/run/rabbitmq"
  while read -r p; do [[ -n $p ]] || continue; { [[ -e $p ]] && is_pkg_file "$p"; } || in_list "$p" "${MAIL_KEEP_PROGRAMS[@]}" && continue; bad+="$p"$'\n'
    info "$APP_TITLE loads definitions (users, permissions) from $p at every start, from no package - MAIL_KEEP_PROGRAMS keeps it"; done < <(awk -F= '!/^[ \t]*#/ { k = $1; gsub(/[ \t]/, "", k); if (k == "load_definitions") { v = $2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v } }' "${files[@]}" /dev/null </dev/null)
  for f in "${files[@]}"; do
    if [[ $f == *.config ]]; then app_edit "$f" "guest only from this machine" rabbitmq_erl_stream
      tr -d ' \t\n' <"$(_app_now "$f")" | grep -q '{loopback_users,\[\]}' && report "$APP_TITLE: $f lets guest in from anywhere (loopback_users is empty) - put <<\"guest\">> in the list by hand"
    else
      app_edit "$f" "guest only from this machine, management here (RABBITMQ_MGMT_REMOTE), no other web sites, no unknown definitions, log on" rabbitmq_stream "${RABBITMQ_MGMT_REMOTE:-no}" "$bad"
      while read -r k; do app_drop eq "$f" "$k" "a login without an account" if='^anonymous$'; done < <(sed -nE 's/^[[:space:]]*(auth_mechanisms\.[A-Za-z0-9_]+)[[:space:]]*=.*/\1/p' "$f")
      while read -r k; do app_drop eq "$f" "$k" "encryption before TLS 1.2" if='^(sslv3|tlsv1([.]1)?)$'; done < <(sed -nE 's/^[[:space:]]*([a-z_.]*versions\.[A-Za-z0-9_]+)[[:space:]]*=.*/\1/p' "$f")
      while read -r k; do app_set eq "$f" "$k" info "nothing was logged" ok='!~^none$' unset=ok; done < <(sed -nE 's/^[[:space:]]*(log\.[a-z_]+\.level)[[:space:]]*=.*/\1/p' "$f")
      grep -qE '^[[:space:]]*log\.(console|syslog|exchange|journald)[[:space:]]*=[[:space:]]*(true|on)' "${files[@]}" || app_drop eq "$f" log.file "nothing was logged" if='^false$'
      app_set eq "$f" mqtt.allow_anonymous false "a login without an account" unset=ok
      app_set eq "$f" anonymous_login_user none "a login without an account" ok='~^(none|guest)$' unset=ok
      app_drop eq "$f" stomp.default_user "a login without an account"; app_drop eq "$f" stomp.default_pass "a login without an account"
      app_drop eq "$f" password_hashing_module "passwords stored so that they can be found out" if='md5'
      app_set eq "$f" heartbeat 60 "a dead connection stayed for ever" ok='!~^0$' unset=ok
      for k in channel_max max_channels_per_connection; do app_set eq "$f" $k 2047 "no limit for channels" ok='!~^0$' unset=ok; done
      v=$(app_get eq "$f" default_pass) && app_weak_password "$v" "$(app_get eq "$f" default_user)" && report "$APP_TITLE: default_pass in $f is a weak password for $(app_get eq "$f" default_user || echo guest) - change it there and in the broker (rabbitmqctl change_password), and tell whoever uses it"
      v=$(app_get eq "$f" definitions.local.path) && { [[ ! -e $v ]] || ! is_pkg_file "$v"; } && ! in_list "$v" "${MAIL_KEEP_PROGRAMS[@]}" && report "$APP_TITLE: $f takes users and permissions from $v at every start - is that yours?"
      app_get eq "$f" management.tcp.ip >/dev/null && on=1
    fi
    if grep -qE '^[^#%]*(default_pass|password)' "$f"; then app_secret "$f" "$acct" "a password is in it"; else app_nowrite "$f" "it decides who may log in"; fi
  done
  grep -qs rabbitmq_management "$dir/enabled_plugins" && (( ! on )) && [[ ${RABBITMQ_MGMT_REMOTE,,} != yes ]] && ! listen_port_allowed 15672 && report "$APP_TITLE: other machines reach the management page (port 15672) - management.tcp.ip = 127.0.0.1 in $dir/rabbitmq.conf when the README does not need that"
  for f in "$dir"/rabbitmq-env.conf "$dir"/enabled_plugins; do [[ -f $f ]] && app_nowrite "$f" "it is read when the broker starts"; done
  f=/var/db/rabbitmq/.erlang.cookie   # Erlang refuses one that its group can read
  [[ -f $f ]] && v=$(bsd_mail_mode "$f") && (( 8#$v & 8#077 )) && app_do "$f: mode $v, now go-rwx (who has it controls the broker)" bsd_mail_chmod bsd_mail_chmod_back "$f" go-rwx "$v"
  bsd_mail_dir "$dir" g-w,o-rwx "the settings are in it" "$acct"; bsd_mail_dir /var/db/rabbitmq g-w,o-rwx "its data" "$acct"; bsd_mail_dir /var/log/rabbitmq g-w,o-rwx "its log" "$acct"
  # The account every broker starts with. It works only from this machine, but any program here can use it.
  k=$(bsd_mail_bin rabbitmqctl) && _app_running rabbitmq && ( cd / && timeout 60 su -m "$acct" -c "env HOME=/var/db/rabbitmq $k authenticate_user guest guest" ) >/dev/null 2>&1 </dev/null &&
    report "$APP_TITLE: the account guest still has the password guest - rabbitmqctl delete_user guest once the programs here use an account of their own"
  app_commit wait=90 done="guest only from this machine, no login without an account, TLS 1.2 or newer, log on"
}

# ---------- Mosquitto (net/mosquitto: /usr/local/etc/mosquitto/mosquitto.conf, the account nobody) ----------
bsd_mail_mq_anon() { # COPY "EMPTY-FILE<newline>...": with per_listener_settings each listener has its accounts: no anonymous clients where there are some
  _AE="$2" awk 'function some(l) { if ($1 != "password_file") return 1; sub(/^[ \t]*password_file[ \t]+/, "", l); sub(/[ \t]+$/, "", l); return !index("\n" ENVIRON["_AE"] "\n", "\n" l "\n") }
    NR == FNR { if ($0 ~ /^[ \t]*#/) next; if ($1 == "listener") n++; if ($1 ~ /^(password_file|auth_plugin|plugin)$/ && some($0)) H[n + 0] = 1; next }
    /^[ \t]*#/ { print; next } $1 == "listener" { m++ } $1 == "allow_anonymous" && $2 == "true" && ((m + 0) in H) { print "allow_anonymous false"; next } { print }' "$1" "$1"; }
bsd_mail_mq_zero() { # COPY: "allow_zero_length_clientid false" in each listener
  awk -v k=allow_zero_length_clientid 'NR == FNR { if ($0 ~ /^[ \t]*#/) next; if ($1 == "listener") n++; if ($1 == k) H[n + 0] = 1; next } /^[ \t]*#/ { print; next }
    $1 == "listener" { m++; print; if (!(m in H)) print k " false"; next } $1 == k { print k " false"; next } { print }' "$1" "$1"; }
bsd_mail_mq_bridge() { # COPY ADDRESS: the bridges to ADDRESS off; only their own options, as accounts may follow them
  local a b n ad r=""; while IFS=$'\t' read -r a b n ad; do [[ $ad == "$2" ]] && r+="$a-$b "; done < <(mqtt_bridges "$1")
  awk -v r="$r" 'BEGIN { n = split(r, x, " "); for (i = 1; i <= n; i++) { split(x[i], y, "-"); A[i] = y[1]; B[i] = y[2] } }
    { h = 0; for (i = 1; i <= n; i++) if (NR >= A[i] + 0 && NR <= B[i] + 0) h = 1 }
    h && $1 ~ /^(connection|address(es)?|topic|bridge_.*|remote_.*|local_.*|try_private|cleansession|clientid|username|password|notifications(_local_only)?|notification_topic|start_type|restart_timeout|idle_timeout|keepalive_interval|round_robin|threshold)$/ { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}
mosquitto_harden() {
  local conf dir acct=nobody f v x k auth=0 per=0 files=() inc none weak='(^|:)[+]?(all|e?null|anull|adh|aecdh|exp[a-z0-9]*|low|rc4|des|3des|md5)(:|$)'
  conf=$(_app_rc_get mosquitto_config) && [[ -f $conf ]] || conf=$APP_ETC/mosquitto/mosquitto.conf
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  # an include_dir line that reads a folder from no package the README does not name (lib/common.sh)
  include_lines "$APP_TITLE" "mosquitto|mqtt" "$conf" mosquitto "" "$MQTT_WEAK_RE"
  dir=${conf%/*}; inc=$(app_get sp "$conf" include_dir) || inc=""; files=("$conf"); [[ -n $inc ]] && for f in "$inc"/*.conf; do [[ -f $f ]] && files+=("$f"); done
  app_layers "${files[@]}"
  v=$(_app_rc_get mosquitto_user) && [[ -n $v && ! $v =~ ^(root|toor|0)$ ]] && acct=$v
  v=$(app_get sp @ persistence_location) || v=""; x=$(app_get sp @ log_dest) && [[ $x == file\ /* && $x != 'file /dev/'* ]] && v+=" ${x#file }"
  app_user "$acct" "a message broker needs no root rights" own="/var/db/mosquitto /var/log/mosquitto $v"
  app_set sp @ user "$acct" "a message broker needs no root rights" ok='!~^(root|toor|0)$' unset=ok
  none=$(mqtt_empty_pwfiles "${files[@]}")
  cat "${files[@]}" | grep -qE '^[[:space:]]*(auth_plugin|plugin|global_plugin)[[:space:]]' && auth=1
  (( $(cat "${files[@]}" | grep -E '^[[:space:]]*password_file[[:space:]]' | sort -u | wc -l) > $(grep -c . <<<"$none") )) && auth=1
  while IFS= read -r x; do [[ -n $x ]] && end_warn "$APP_TITLE: there is no account in $x - add them first (mosquitto_passwd $x NAME), then run this again"; done <<<"$none"
  bsd_mail_yes "$(app_get sp @ per_listener_settings)" && per=1

  # Clients without an account. With no accounts at all that is only reported: every client would be shut out.
  if (( per )); then
    for f in "${files[@]}"; do app_edit "$f" "allow_anonymous: a listener with accounts let everyone in" bsd_mail_mq_anon "$none"
      app_edit "$f" "allow_zero_length_clientid: clients say who they are" bsd_mail_mq_zero
      while read -r x; do end_warn "$APP_TITLE: the listener on port $x lets clients in without an account and has no password_file - add accounts for it first (mosquitto_passwd)"; done < <(awk '/^[ \t]*#/ { next } BEGIN { P[0] = 1883 } $1 == "listener" { n++; P[n] = $2 } $1 == "allow_anonymous" { A[n + 0] = ($2 == "true") } $1 ~ /^(password_file|auth_plugin|plugin)$/ { H[n + 0] = 1 } END { for (i = 0; i <= n; i++) if (A[i] && !(i in H)) print P[i] }' "$f"); done
  else
    v=$(app_get sp @ allow_anonymous) || v=""
    if (( auth )); then app_set sp @ allow_anonymous false "clients came in without an account"
    elif bsd_mail_yes "$v"; then end_warn "$APP_TITLE: clients come in without an account (allow_anonymous true), and there $([[ -n $none ]] && echo "are no accounts" || echo "is no password_file") - add accounts first (mosquitto_passwd)"; fi
    app_set sp @ allow_zero_length_clientid false "clients say who they are"
  fi
  app_set sp @ connection_messages true "connections were not logged" unset=ok
  for k in log_type log_dest; do app_drop sp @ $k "nothing was logged" if='^none$'; done
  app_drop sp @ log_dest "nothing was logged" if='^file /dev/null$'
  app_set sp @ message_size_limit 10485760 "no limit for the size of a message" ok='!~^0$' unset=ok
  app_set sp @ max_inflight_messages 20 "no limit for messages under way" ok='!~^0$' unset=ok
  app_set sp @ max_queued_messages 1000 "no limit for waiting messages" ok='!~^0$' unset=ok
  app_set sp @ auth_plugin_deny_special_chars true "names with wildcards pass the access lists" unset=ok
  app_drop sp @ tls_version "encryption before TLS 1.2" if='^tlsv1([.]1)?$'; app_drop sp @ ciphers "ciphers without encryption or long broken" if="$weak"
  app_drop sp @ bridge_insecure "a bridge that does not check who answers" if='^true$'

  for f in "${files[@]}"; do
    while IFS=$'\t' read -r _ _ x v; do [[ -n $v ]] && mqtt_outside "$v" && app_edit "$f" "the bridge $x copied messages to $v" bsd_mail_mq_bridge "$v"; done < <(mqtt_bridges "$f")
    while read -r k v; do [[ $v == /* ]] && bsd_mail_alien "$v" && report "$APP_TITLE: $k $v in $f is in no package - it sees every login and message"; done < <(grep -E '^[[:space:]]*(global_)?(auth_)?plugin[[:space:]]' "$f")
    if grep -qE '^[[:space:]]*(remote_password|password|bridge_psk|auth_opt_[a-z_]*pass[a-z]*)[[:space:]]' "$f"; then app_secret "$f" "$acct" "a password is in it"; else app_nowrite "$f" "it decides who may log in"; fi
    while read -r k v; do [[ -f $v ]] || continue; bsd_mail_secret "$dir" "$v" "$acct" "the accounts or a key"
      [[ $k == password_file ]] || continue
      grep -vE '^[[:space:]]*(#|$)' "$v" | grep -qvE '^[^:]*:\$[0-9a-z]+\$' && report "$APP_TITLE: passwords in $v are stored as they were typed - mosquitto_passwd -U $v turns them into hashes"
      x=$(grep -vE '^[[:space:]]*(#|$)' "$v" | grep -Fxf <(grep -vE '^[[:space:]]*(#|$)' "$dir/pwfile.sample" 2>/dev/null) | cut -d: -f1 | tr '\n' ' '); [[ -n $x ]] && report "$APP_TITLE: $v has the accounts of the sample file, whose passwords everyone can look up: $x- mosquitto_passwd -D $v NAME"
    done < <(sed -nE 's/^[[:space:]]*(password_file|psk_file|keyfile|bridge_keyfile)[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1 \2/p' "$f")
    while read -r _ v; do app_nowrite "$v" "it says who may read what"; done < <(grep -E '^[[:space:]]*acl_file[[:space:]]' "$f")
  done
  (( auth )) && ! cat "${files[@]}" | grep -qE '^[[:space:]]*(acl_file|plugin|auth_plugin|global_plugin)[[:space:]]' && info "$APP_TITLE: every account may read and write every topic (no acl_file)"
  bsd_mail_dir "$dir" go-w "the settings are in it"; [[ -n $inc ]] && bsd_mail_dir "$inc" go-w "the settings are in it"
  v=$(app_get sp @ log_dest) && [[ $v == file\ /* ]] && bsd_mail_log "${v#file }"
  v=$(app_get sp @ persistence_location) && bsd_mail_dir "$v" g-w,o-rwx "kept messages" "$acct"
  x=$(bsd_mail_bin mosquitto); [[ -n $x ]] && "$x" -h 2>&1 </dev/null | grep -q -- '--test-config' && x="$x -c $conf --test-config" || x=""
  app_commit ${x:+check="$x"} done="accounts needed, client names needed, connections logged, no bridge to the outside"
}

# ---------- PostgreSQL (databases/postgresqlNN-server: data and settings in /var/db/postgres/dataNN, the account postgres) ----------
bsd_mail_pg_files() { # DATA: the files with settings, postgresql.auto.conf (ALTER SYSTEM), which wins, last
  local d=$1 k v f; echo "$d/postgresql.conf"
  while read -r k v; do v=$(sed -E "s/^=?[[:space:]]*'?//; s/'?[[:space:]]*(#.*)?\$//" <<<"$v"); [[ $v == /* ]] || v=$d/$v
    if [[ ${k,,} == include_dir ]]; then for f in "$v"/*.conf; do [[ -f $f ]] && echo "$f"; done; elif [[ -f $v ]]; then echo "$v"; fi
  done < <(grep -Ei '^[[:space:]]*include(_dir|_if_exists)?[[:space:]=]' "$d/postgresql.conf" | sed -E 's/^([[:space:]]*[a-zA-Z_]+)=/\1 =/')
  [[ -f $d/postgresql.auto.conf ]] && echo "$d/postgresql.auto.conf"; return 0
}
bsd_mail_pg_set() { # COPY KEY VALUE add|keep: each active line of KEY; add: at the end when there is none
  _AK=$2 _AV=$3 awk -v add="$4" '{ l = $0; sub(/^[ \t]+/, "", l); k = tolower(l); sub(/[ \t=].*/, "", k) } k == ENVIRON["_AK"] { print ENVIRON["_AK"] " = " ENVIRON["_AV"]; d = 1; next } { print } END { if (!d && add == "add") print ENVIRON["_AK"] " = " ENVIRON["_AV"] }' "$1"; }
bsd_mail_pg_off() { _AK=$2 awk '{ l = $0; sub(/^[ \t]+/, "", l); k = tolower(l); sub(/[ \t=].*/, "", k) } k == ENVIRON["_AK"] { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
bsd_mail_pg_want() { # KEY VALUE BAD-REGEX add|keep "why" FILE...: wrong where a file sets it to something that matches
  local k=$1 v=$2 re=$3 add=$4 why=$5 f x any=0; shift 5
  app_together
  for f; do x=$(pg_conf_get "$(_app_now "$f")" "$k"); [[ -n $x ]] || continue; any=1; [[ ${x,,} =~ $re ]] && app_edit "$f" "$k = $v: $why" bsd_mail_pg_set "$k" "$v" keep; done
  (( any )) || [[ $add != add ]] || app_edit "$1" "$k = $v: $why" bsd_mail_pg_set "$k" "$v" add
  app_apart
}
bsd_mail_pg_hba() { # COPY METHOD yes|"": network clients without a password get METHOD (yes: not the lines for this machine); clear passwords too
  pg_hba_scan "$1" "$3" "$2" | awk -v m="$2" '{ c = $0; sub(/#.*/, "", c); n = split(c, a, /[ \t]+/); o = (a[1] == "") } a[1 + o] ~ /^host/ && n >= 5 + o { i = 5; if (a[5 + o] ~ /^[0-9a-fA-F:.]+$/ && a[5 + o] ~ /[.:]/) i = 6
    if (a[i + o] == "password") { r = $0; p = ""; for (j = 1; j < i; j++) { match(r, /^[ \t]*[^ \t]+/); p = p substr(r, 1, RLENGTH); r = substr(r, RLENGTH + 1) } sub(/password/, m, r); print p r; next } } { print }'; }
bsd_mail_pg_local() { # COPY METHOD OWNER: "local ... trust" (everybody on this machine is anybody) -> METHOD, the owner by its own account first
  # ("all" as the database does not stand for replication, which the owner's backups use)
  awk -v m="$2" -v o="$3" 'function own(db) { if (!(db in D)) printf "local   %-15s %-39s peer\n", db, o; D[db] = 1 }
    /^[ \t]*local[ \t]/ && $4 ~ /^"?trust"?$/ { own($2 == "replication" ? $2 : "all"); if ($3 == o) next; sub(/"?trust"?/, m) } { print }' "$1"; }
bsd_mail_pg_logins() { # SOCKET-DIR PORT OWNER: "none|md5|scram NAME" for each role that may log in
  local b; b=$(bsd_mail_bin psql) || return 1; ( cd / && timeout 20 su -m "$3" -c "$b -h '$1' -p '$2' -d postgres -AtXqc \"SELECT CASE WHEN rolpassword IS NULL THEN 'none ' WHEN rolpassword LIKE 'md5%' THEN 'md5 ' ELSE 'scram ' END || rolname FROM pg_authid WHERE rolcanlogin ORDER BY 1\"" ) 2>/dev/null </dev/null; }
bsd_mail_pg_check() { # BINARY OWNER DATA...: the settings can be read
  local b=$1 o=$2 d rc=0; shift 2; for d; do ( cd / && su -m "$o" -c "$b -D '$d' -C port" ) || rc=1; done; return $rc; }
postgresql_harden() {
  local own=postgres d dirs=() files=() hba f k v x lg="" meth loop port sock bin nopw others
  v=$(_app_rc_get postgresql_user) && [[ -n $v && $v != root ]] && own=$v; id "$own" >/dev/null 2>&1 || { report "$APP_TITLE: no account $own"; return; }
  for k in postgresql_data $(bsd_mail_rc_vars 'postgresql_[A-Za-z0-9_]+_data'); do v=$(_app_rc_get "$k") && [[ -f $v/postgresql.conf ]] && ! in_list "$v" "${dirs[@]}" && dirs+=("$v"); done
  (( ${#dirs[@]} )) || for d in /var/db/postgres/data*; do [[ -f $d/postgresql.conf ]] && dirs+=("$d"); done
  (( ${#dirs[@]} )) || { report "$APP_TITLE: no data folder with postgresql.conf below /var/db/postgres (service postgresql initdb makes one)"; return; }
  bin=$(bsd_mail_bin postgres)
  for d in "${dirs[@]}"; do
    mapfile -t files < <(bsd_mail_pg_files "$d"); hba=$d/pg_hba.conf; port=5432; sock=/tmp
    for f in "${files[@]}"; do v=$(pg_conf_get "$f" hba_file); [[ -n $v ]] && hba=$v; done; [[ $hba == /* ]] || hba=$d/$hba
    for f in "${files[@]}"; do v=$(pg_conf_get "$f" port); [[ -n $v ]] && port=$v; v=$(pg_conf_get "$f" unix_socket_directories); [[ -n $v ]] && sock=${v%%,*}; done
    x=""; for f in "${files[@]}"; do x+=$(bsd_mail_words "$(pg_conf_get "$f" listen_addresses)" '^(localhost|127\..*|::1)$'); done
    # the config opens the server's port, or the README names the setting: listen_addresses stays (listen_stays)
    [[ -z $x || ${PG_NETWORK,,} == yes ]] || listen_stays "$APP_TITLE" "$port" listen_addresses "${files[0]}" || bsd_mail_pg_want listen_addresses "'localhost'" . keep "only the programs on this machine use it (PG_NETWORK)" "${files[@]}"
    bsd_mail_pg_want password_encryption scram-sha-256 '^(md5|on|off|plain)$' keep "passwords stored so that they can be found out" "${files[@]}"
    bsd_mail_pg_want log_connections on '^(off|no|false|0)?$' add "connections were not logged" "${files[@]}"
    for k in log_min_messages log_min_error_statement; do bsd_mail_pg_want $k "$([[ $k == log_min_messages ]] && echo warning || echo error)" '^(fatal|panic)$' keep "hardly anything was logged" "${files[@]}"; done
    bsd_mail_pg_want ssl_min_protocol_version "'TLSv1.2'" '^(sslv.*|tlsv1|tlsv1\.1)$' keep "encryption before TLS 1.2" "${files[@]}"
    bsd_mail_pg_want log_file_mode 0600 '[1-7]$|[2367][0-7]$' keep "everyone could read the log" "${files[@]}"
    for k in fsync full_page_writes; do bsd_mail_pg_want $k on '^(off|no|false|0)$' keep "a power cut destroyed the database" "${files[@]}"; done
    for f in "${files[@]}"; do
      v=$(pg_conf_get "$f" ssl_ciphers); [[ -n $v ]] && bsd_mail_weak_ciphers "$v" && app_edit "$f" "ssl_ciphers: ciphers without encryption or long broken" bsd_mail_pg_off ssl_ciphers
      for k in archive_command restore_command archive_cleanup_command recovery_end_command ssl_passphrase_command; do v=$(pg_conf_get "$f" $k); [[ -n $v ]] && bsd_mail_alien "$v" && app_edit "$f" "$k ran $REPLY, which is in no package (MAIL_KEEP_PROGRAMS keeps it)" bsd_mail_pg_off $k; done
      for k in shared_preload_libraries session_preload_libraries local_preload_libraries; do v=$(pg_conf_get "$f" $k); [[ $v == *[/.]* ]] && report "$APP_TITLE: $f loads $v ($k) - see that it comes from a package"; done
      app_secret "$f" "$own" "who may do what in the database"
    done

    # Who comes in without a password. A role that has none would be shut out: then the lines for this machine stay.
    if [[ -f $hba ]]; then
      app_secret "$hba" "$own" "it decides who may log in"
      grep -qE '^[[:space:]]*(include[a-z_]*[[:space:]]|[^#]*[[:space:]]@)' "$hba" && report "$APP_TITLE: $hba takes lines or names from other files (include, @) - look for trust there, too"
      if grep -qE '^[[:space:]]*(host[a-z]*|local)[[:space:]].*[[:space:]]"?(trust|password)"?([[:space:]]|$)' "$hba"; then
        meth=scram-sha-256; loop=""; nopw=""; others=""
        if lg=$(bsd_mail_pg_logins "$sock" "$port" "$own") && [[ -n $lg ]]; then
          grep -q '^md5 ' <<<"$lg" && { meth=md5; report "$APP_TITLE: the passwords of $(sed -n 's/^md5 //p' <<<"$lg" | paste -sd' ' -) are stored as md5, so pg_hba.conf gets md5 (it takes both kinds) - set those passwords again, then change it to scram-sha-256"; }
          nopw=$(sed -n 's/^none //p' <<<"$lg" | grep -vxF "$own" | paste -sd' ' -); others=$(sed -E 's/^[a-z0-9]+ //' <<<"$lg" | grep -vxF "$own" | head -1)
          # Nobody but the owner: the programs here may well log in as that one, without a password.
          [[ -z $others ]] && grep -qxF "none $own" <<<"$lg" && nopw=$own
          [[ -n $nopw ]] && { loop=yes; [[ -n $(pg_hba_trust_lines "$hba") ]] && report "$APP_TITLE: no password is set for $nopw: they keep logging in from this machine without one (trust lines for 127.0.0.1 and ::1 in $hba stay) - give them passwords, then change those lines to scram-sha-256"; }
        else meth=md5; loop=yes; report "$APP_TITLE: port $port does not answer, so nobody can see how the passwords in $d are stored: only other machines need one from now on (md5, which takes every kind)"; fi
        app_edit "$hba" "network clients without a password, or one that crosses the network as it is" bsd_mail_pg_hba "$meth" "$loop"
        if grep -qE '^[[:space:]]*local[[:space:]].*[[:space:]]"?trust"?([[:space:]]|$)' "$hba"; then
          if [[ ${PG_LOCAL_TRUST,,} == no && -n $lg && -z $nopw ]]; then app_edit "$hba" "PG_LOCAL_TRUST: every local account could log in as anybody" bsd_mail_pg_local "$meth" "$own"
          else report "$APP_TITLE: every account on this machine can log in as anybody, $own too (local ... trust in $hba, as FreeBSD sets it up) - PG_LOCAL_TRUST=\"no\" changes that once every login has a password"; fi; fi
      fi
      [[ ${PG_NETWORK,,} == yes ]] && grep -qE '^[[:space:]]*host[a-z]*[[:space:]].*[[:space:]](0\.0\.0\.0/0|::/0|all)[[:space:]]+[a-z]' "$hba" && report "$APP_TITLE: $hba lets every address try to log in - name the README's network"
    fi
    app_nowrite "$d/pg_ident.conf" "it says who may be whom"; bsd_mail_dir "$d" g-w,o-rwx "the databases" "$own"
  done
  app_commit ${bin:+check="bsd_mail_pg_check $bin $own ${dirs[*]}"} wait=60 done="only this machine, SCRAM passwords, no network client without one, connections logged"
}
