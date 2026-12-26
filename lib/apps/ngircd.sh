#!/usr/bin/env bash
# lib/apps/ngircd.sh - ngIRCd, a small IRC chat server (ngircd.conf(5)). Also the example for docs/apps-hardeners.md.
# Changes: not root, limits for each address and in total, no remote operators, PAM logins not optional, no weak TLS
# ciphers, settings (they hold the operators' passwords) not readable by others. Reported: weak operator passwords.
# NGIRCD_FIX="no" only reports. NGIRCD_PASSWORD: the password every user must give, when the README asks for one.

app_opt NGIRCD_PASSWORD ""
app_opt NGIRCD_MAX_CONNECTIONS ""     # the README's limits (empty: 500, 10 for one address, 10 channels; nothing for the timeouts)
app_opt NGIRCD_MAX_CONNECTIONS_IP ""
app_opt NGIRCD_MAX_JOINS ""
app_opt NGIRCD_PING_TIMEOUT ""        # seconds before a quiet client is pinged
app_opt NGIRCD_PONG_TIMEOUT ""        # seconds a pinged client has to answer
app_opt NGIRCD_AUTH_PING ""           # "yes": a client must answer a ping before it is accepted
app_opt NGIRCD_PREDEF_ONLY ""         # "yes": users may only join the channels in the settings
app_opt NGIRCD_OPER_PASSWORD ""       # replaces operator passwords that are weak or shorter than 12 (tell the operators)
app_opt NGIRCD_OPER_MASK ""           # Mask for operators that may log in from any host, e.g. "*!*@10.20.30.*"
app_register ngircd "ngIRCd" have="ngircd" unit="ngircd" rc="ngircd" names="irc ircd"

ngircd_opers() { # file -> "name<TAB>password<TAB>mask" for each [Operator] section
  awk 'function out() { if (op && (n != "" || p != "")) print n "\t" p "\t" m; n = p = m = "" }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) }
    t ~ /^\[/ { out(); op = (tolower(t) ~ /^\[operator\]/); next }
    !op || t ~ /^[#;]/ || !index(t, "=") { next }
    { k = tolower(t); sub(/[ \t]*=.*/, "", k); v = t; sub(/^[^=]*=[ \t]*/, "", v); if (k == "name") n = v; if (k == "password") p = v; if (k == "mask") m = v }
    END { out() }' "$1"
}

ngircd_oper_fix() { # working-copy weak-passwords(one a line) new-password mask: weak operator passwords and open masks replaced
  NW=$2 NP=$3 NM=$4 awk 'BEGIN { n = split(ENVIRON["NW"], w, "\n"); for (i = 1; i <= n; i++) if (w[i] != "") weak[w[i]] = 1 }
    function out() { if (op && real && !mask && ENVIRON["NM"] != "") print "\tMask = " ENVIRON["NM"]; op = mask = real = 0 }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) }
    t ~ /^\[/ { out(); op = (tolower(t) ~ /^\[operator\]/); print; next }
    op && t !~ /^[#;]/ && index(t, "=") {
      k = tolower(t); sub(/[ \t]*=.*/, "", k); v = t; sub(/^[^=]*=[ \t]*/, "", v); ind = $0; sub(/[^ \t].*/, "", ind)
      if (k == "name" || k == "password") real = 1   # a section of commented examples only is no operator
      if (k == "password" && ENVIRON["NP"] != "" && (v in weak)) { print ind "Password = " ENVIRON["NP"]; next }
      if (k == "mask") { mask = 1; if (ENVIRON["NM"] != "" && (v == "" || v == "*" || v == "*!*@*")) { print ind "Mask = " ENVIRON["NM"]; next } }
    }
    { print }
    END { out() }' "$1"
}

ngircd_limit() { # KEY README-VALUE "why" DEFAULT DEFAULT-OK: the README's number (at most it, never 0), else the default
  local ok
  if ok=$(app_upto "$2"); then
    app_set ini @ "$1" "$2" "the README's limit: $3" ok="$ok"
  else
    [[ -n $2 ]] && report "$APP_TITLE: '$2' for ${1#*]} is not a whole number from 1 to $(app_upto_max) - not used (set it by hand)"
    [[ -n $4 ]] && app_set ini @ "$1" "$4" "$3" ok="$5" unset=ok
  fi
  return 0
}

ngircd_harden() {
  local conf dir acct n p m f
  conf=$(app_file "$APP_ETC/ngircd/ngircd.conf" "$APP_ETC/ngircd.conf") || { report "$APP_TITLE: no settings file found"; return; }
  # The files of IncludeDir are read after the main one and win.
  dir=$(app_get ini "$conf" '[Options]IncludeDir') || dir=${conf%/*}/ngircd.conf.d
  app_layers "$conf" "$dir"/*.conf

  acct=$(app_get ini @ '[Global]ServerUID'); [[ -z $acct || $acct == root || $acct == 0 ]] && { acct=nobody; id irc >/dev/null 2>&1 && acct=irc; }
  app_user "$acct" "the chat server needs no root rights" own="/var/run/ngircd /run/ngircd"
  app_set ini @ '[Global]ServerUID' "$acct" "gives up root after the start" ok='!~^(root|0)$' unset=ok
  app_set ini @ '[Global]ServerGID' "$(id -gn "$acct" 2>/dev/null || echo "$acct")" "gives up root's group too" ok='!~^(root|wheel|0)$' unset=ok

  # 0 means "no limit" for these; a README number wins, and a missing key is then written.
  ngircd_limit '[Limits]MaxConnections' "$NGIRCD_MAX_CONNECTIONS" "a flood of connections cannot use up the server" 500 '~^[1-9]'
  ngircd_limit '[Limits]MaxConnectionsIP' "$NGIRCD_MAX_CONNECTIONS_IP" "one address cannot take every connection" 10 '~^([1-9]|[1-4][0-9]|50)$'
  ngircd_limit '[Limits]MaxJoins' "$NGIRCD_MAX_JOINS" "one user cannot join every channel" 10 '~^[1-9]'
  ngircd_limit '[Limits]PingTimeout' "$NGIRCD_PING_TIMEOUT" "a quiet client is pinged in time" "" ""
  ngircd_limit '[Limits]PongTimeout' "$NGIRCD_PONG_TIMEOUT" "a client that does not answer is dropped" "" ""
  [[ ${NGIRCD_AUTH_PING,,} == yes ]] && app_set ini @ '[Options]RequireAuthPing' yes "NGIRCD_AUTH_PING: a client answers a ping before it is accepted"
  [[ ${NGIRCD_PREDEF_ONLY,,} == yes ]] && app_set ini @ '[Options]PredefChannelsOnly' yes "NGIRCD_PREDEF_ONLY: only the channels in the settings"
  app_set ini @ '[Options]AllowRemoteOper' no "operators of other servers do not control this one" unset=ok
  [[ $(app_get ini @ '[Options]PAM') == [Yy1Tt]* ]] && app_set ini @ '[Options]PAMIsOptional' no "a login that is checked cannot be skipped" unset=ok
  app_drop ini @ '[SSL]CipherList' "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|null|enull|anull|export|exp|low|rc4|des|anon-|arcfour|vers-ssl)'
  [[ -n $NGIRCD_PASSWORD ]] && app_set ini @ '[Global]Password' "$NGIRCD_PASSWORD" "NGIRCD_PASSWORD" secret

  local np=$NGIRCD_OPER_PASSWORD weak
  [[ -n $np ]] && { app_weak_password "$np" || (( ${#np} < 12 )); } && { report "$APP_TITLE: NGIRCD_OPER_PASSWORD is weak or shorter than 12 - not used"; np=""; }
  for f in "${_APP_LAYERS[@]}"; do
    app_secret "$f" "$acct" "operator passwords are in it"
    weak=""
    while IFS=$'\t' read -r n p m; do
      if [[ -n $p ]] && { app_weak_password "$p" "$n" || (( ${#p} < 12 )); }; then
        if [[ -n $np ]]; then weak+="$p"$'\n'; else report "$APP_TITLE: operator '$n' has a weak password in $f - set NGIRCD_OPER_PASSWORD (tell the operators)"; fi
      fi
      [[ -z $m || $m == '*' || $m == '*!*@*' ]] && [[ -z $NGIRCD_OPER_MASK ]] && info "$APP_TITLE: operator '$n' may log in from any address (Mask in $f; NGIRCD_OPER_MASK sets one)"
    done < <(ngircd_opers "$f")
    if [[ -n $weak || -n $NGIRCD_OPER_MASK ]]; then
      app_edit "$f" "operators: README password for weak ones, a mask for open ones" ngircd_oper_fix "$weak" "$np" "$NGIRCD_OPER_MASK"
    fi
  done
  app_get ini @ '[Global]Password' >/dev/null || info "$APP_TITLE: anyone may connect; when the README wants a password, set NGIRCD_PASSWORD"

  app_commit check="ngircd --configtest -f $conf" done="own account, connection limits, no remote operators, settings private"
}
