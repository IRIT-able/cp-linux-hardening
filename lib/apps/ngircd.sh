#!/usr/bin/env bash
# lib/apps/ngircd.sh - ngIRCd, a small IRC chat server (ngircd.conf(5)). Also the example for docs/apps-hardeners.md.
# Changes: not root, limits for each address and in total, no remote operators, PAM logins not optional, no weak TLS
# ciphers, settings (they hold the operators' passwords) not readable by others. Reported: weak operator passwords.
# NGIRCD_FIX="no" only reports. NGIRCD_PASSWORD: the password every user must give, when the README asks for one.

app_opt NGIRCD_PASSWORD ""
app_register ngircd "ngIRCd" have="ngircd" unit="ngircd" rc="ngircd" names="irc ircd"

ngircd_opers() { # file -> "name<TAB>password<TAB>mask" for each [Operator] section
  awk 'function out() { if (op && (n != "" || p != "")) print n "\t" p "\t" m; n = p = m = "" }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) }
    t ~ /^\[/ { out(); op = (tolower(t) ~ /^\[operator\]/); next }
    !op || t ~ /^[#;]/ || !index(t, "=") { next }
    { k = tolower(t); sub(/[ \t]*=.*/, "", k); v = t; sub(/^[^=]*=[ \t]*/, "", v); if (k == "name") n = v; if (k == "password") p = v; if (k == "mask") m = v }
    END { out() }' "$1"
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

  # 0 means "no limit" for these.
  app_set ini @ '[Limits]MaxConnections' 500 "a flood of connections cannot use up the server" ok='~^[1-9]' unset=ok
  app_set ini @ '[Limits]MaxConnectionsIP' 10 "one address cannot take every connection" ok='~^([1-9]|[1-4][0-9]|50)$' unset=ok
  app_set ini @ '[Options]AllowRemoteOper' no "operators of other servers do not control this one" unset=ok
  [[ $(app_get ini @ '[Options]PAM') == [Yy1Tt]* ]] && app_set ini @ '[Options]PAMIsOptional' no "a login that is checked cannot be skipped" unset=ok
  app_drop ini @ '[SSL]CipherList' "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|null|enull|anull|export|exp|low|rc4|des|anon-|arcfour|vers-ssl)'
  [[ -n $NGIRCD_PASSWORD ]] && app_set ini @ '[Global]Password' "$NGIRCD_PASSWORD" "NGIRCD_PASSWORD" secret

  for f in "${_APP_LAYERS[@]}"; do
    app_secret "$f" "$acct" "operator passwords are in it"
    while IFS=$'\t' read -r n p m; do
      app_weak_password "$p" "$n" && report "$APP_TITLE: operator '$n' has a weak password in $f - choose a long one (tell the operators)"
      [[ -z $m || $m == '*' || $m == '*!*@*' ]] && info "$APP_TITLE: operator '$n' may log in from any address (Mask in $f)"
    done < <(ngircd_opers "$f")
  done
  app_get ini @ '[Global]Password' >/dev/null || info "$APP_TITLE: anyone may connect; when the README wants a password, set NGIRCD_PASSWORD"

  app_commit check="ngircd --configtest -f $conf" done="own account, connection limits, no remote operators, settings private"
}
