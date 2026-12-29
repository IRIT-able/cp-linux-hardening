#!/usr/bin/env bash
# lib/apps/vpn.sh - VPN servers: OpenVPN, WireGuard (wg-quick), strongSwan, ocserv, xl2tpd, pptpd, tinc.
# A VPN has two ends. What the clients would have to change too (a cipher both sides name, a shared password) is reported;
# what the server decides alone is changed. One switch each: OPENVPN_FIX, WIREGUARD_FIX, STRONGSWAN_FIX, OCSERV_FIX,
# XL2TPD_FIX, PPTPD_FIX, TINC_FIX ("no" only reports).
# OPENVPN_CLIENT_CERT="yes": every client must show a certificate. OPENVPN_DUPLICATE_CN="no": one connection a certificate.
# STRONGSWAN_OLD_CLIENTS="no": weak proposals and aggressive mode go even where a connection has nothing else.

app_opt OPENVPN_CLIENT_CERT ""
app_opt OPENVPN_DUPLICATE_CN ""
app_opt STRONGSWAN_OLD_CLIENTS ""
app_register openvpn "OpenVPN server" have="openvpn" unit="openvpn-server@* openvpn@*" rc="openvpn"
app_register wireguard "WireGuard (wg-quick)" have="wg-quick" unit="wg-quick@*" rc="wireguard" names="wg wireguard-tools wg-quick"
app_register strongswan "strongSwan" have="/usr/lib/ipsec/charon /usr/sbin/charon-systemd /usr/local/libexec/ipsec/charon" unit="strongswan-starter strongswan" rc="strongswan" names="ipsec swanctl strongswan-swanctl charon-systemd charon"
app_register ocserv "OpenConnect server (ocserv)" have="ocserv" unit="ocserv" rc="ocserv" names="openconnect"
app_register xl2tpd "xl2tpd (L2TP)" have="xl2tpd" unit="xl2tpd" rc="xl2tpd" names="l2tp l2tpd" os=linux
app_register pptpd "pptpd (PPTP)" have="pptpd" unit="pptpd" rc="pptpd" names="pptp poptop" os=linux
app_register tinc "tinc" have="tincd" unit="tinc@*" rc="tincd" names="tincd" run=vpn_tinc_harden

# ---------- shared ----------
# Fields are parted by the byte US (0x1f) below: "read" would skip an empty field between tabs, and print a password as a name.
# vpn_private FILE "why": only root reads it. These daemons read keys and passwords as root before they give it up. A system
# account that owns the file, or a system group that may read it (a web interface), keeps that.
vpn_private() {
  local f m o g no ng nm gid rg; f=$(_app_real "$1"); m=$(_app_perm_now "$f") || return 0; [[ -f $f ]] || return 0
  read -r m o g <<<"$m"; no=$o; ng=$g; rg=$(id -gn root)
  _app_system_owner "$o" || no=root
  gid=$(getent group "$g" 2>/dev/null | cut -d: -f3)
  [[ -z $gid || $gid == 100 ]] || (( gid >= 1000 )) && (( 8#$m & 8#040 )) && ng=$rg
  (( 8#$m & 8#037 )) || [[ "$no $ng" != "$o $g" ]] || return 0
  nm=$(( 8#$m & 8#740 | 8#400 )); [[ $ng == "$rg" ]] && nm=$(( nm & 8#700 ))
  _app_perm "$f" "$m" "$o" "$g" "$(printf %o "$nm")" "$no" "$ng" "$2" vpn_private "$@"
}
vpn_trim() { local s=$1; s=${s#"${s%%[![:space:]]*}"}; s=${s%"${s##*[![:space:]]}"}; printf '%s\n' "$s"; }
vpn_abs() { case $2 in /*) echo "$2" ;; *) echo "$1/$2" ;; esac; }   # folder path
# vpn_off_line COPY TEXT: the active line TEXT commented out
vpn_off_line() { _VT=$2 LC_ALL=C awk '{ t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) } t == ENVIRON["_VT"] { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
# vpn_flag COPY LINE: LINE (an option without a value, or a whole line) is there: behind its commented example, else at the end
vpn_flag() {
  _VT=$2 LC_ALL=C awk '{ L[++n] = $0; t = $0; sub(/[ \t\r]+$/, "", t); sub(/^[ \t]+/, "", t); sub(/[ \t]+[#;].*$/, "", t); if (t == ENVIRON["_VT"]) has = 1
      if (t ~ /^[#;]/) { sub(/^[#;]+[ \t]*/, "", t); if (t == ENVIRON["_VT"]) ex = n } }
    END { for (i = 1; i <= n; i++) { print L[i]; if (!has && i == ex) print ENVIRON["_VT"] } if (!has && !ex) print ENVIRON["_VT"] }' "$1"
}
# vpn_hook "COMMAND" FOLDER -> REPLY: bad (looks planted), own (a program from no package) or empty. VPN_PROG: that program
vpn_hook() {
  local c=$1 d=$2 seg w p i a; REPLY=""; VPN_PROG=""
  [[ -n $(script_kind <(printf '%s\n' "$c")) ]] && { REPLY=bad; VPN_PROG="a shell or a download from the network"; return; }
  while IFS= read -r seg; do
    read -ra a <<<"$seg"
    for (( i = 0; i < ${#a[@]}; i++ )); do
      w=${a[i]//[\"\'\`\(\)]/}; case ${w##*/} in ''|-*|sh|bash|dash|exec|env|sudo|nohup|setsid|python*|perl|*=*) continue ;; esac; break; done
    (( i < ${#a[@]} )) || continue
    case $w in /*) p=$w ;; */*) p=$d/${w#./} ;; *) p=$d/$w; [[ -f $p ]] || continue ;; esac
    readme_kept_say "$p" && continue
    case $p in /tmp/*|/var/tmp/*|/dev/shm/*|*/.[!./]*) REPLY=bad; VPN_PROG=$p; return ;; esac
    [[ -f $p ]] || continue
    is_pkg_file "$p" && continue
    if (( $(wc -c <"$p") < 262144 )) && LC_ALL=C grep -Iq . "$p" && [[ $(script_kind "$p") == backdoor ]]; then REPLY=bad; VPN_PROG=$p; return; fi
    REPLY=own; VPN_PROG=$p
  done < <(tr ';&|' '\n\n\n' <<<"$c")
}
# vpn_hooks FILE FOLDER [KEYS]: stdin "key<US>command<US>whole line". Planted ones go out of FILE; KEYS (regex) decide who may
# log in and stay, because without them more people could.
vpn_hooks() {
  local f=$1 d=$2 keep=${3:-^\$} k c l
  while IFS=$'\x1f' read -r k c l; do
    [[ -n $c ]] || continue; vpn_hook "$c" "$d"
    if [[ $REPLY == bad && ${k,,} =~ $keep ]]; then report "$APP_TITLE: $k in $f runs $VPN_PROG, which looks planted. It decides who may log in, so it was not removed - replace it by hand"
    elif [[ $REPLY == bad ]]; then app_edit "$f" "$k off, it runs $VPN_PROG" vpn_off_line "$l"
    elif [[ $REPLY == own ]]; then
      report "$APP_TITLE: $k in $f runs $VPN_PROG as root, which no package installed - read it, and take the line out when the README does not need it"
      app_nowrite "$VPN_PROG" "the VPN runs it as root"
    fi
  done
}
vpn_open() { # path -> 0 when every account can read it, its folders included
  local p m; p=$(_app_real "$1"); [[ -e $p ]] || return 1
  m=$(_app_fmode "$p"); if [[ -d $p ]]; then (( (8#$m & 5) == 5 )) || return 1; else (( 8#$m & 4 )) || return 1; fi
  while [[ $p == /*/* ]]; do p=${p%/*}; m=$(_app_fmode "$p"); (( 8#$m & 1 )) || return 1; done
  return 0
}
vpn_bits() { openssl "$1" -in "$2" -noout -text 2>/dev/null </dev/null | sed -n 's/.*[( ]\([0-9][0-9]*\) bit.*/\1/p' | head -1; }   # dhparam|rsa file
# vpn_ppp_accounts: pppd's accounts, "file<US>account<US>server<US>password", quotes taken off
vpn_ppp_accounts() {
  local f; for f in "$APP_ETC"/ppp/chap-secrets "$APP_ETC"/ppp/pap-secrets; do [[ -f $f ]] || continue
    _VF=$f awk 'function word(  q, i, w) { sub(/^[ \t]+/, "", s); q = substr(s, 1, 1)
        if (q == "\"" || q == "\047") { i = index(substr(s, 2), q); if (i) { w = substr(s, 2, i - 1); s = substr(s, i + 2); return w } }
        i = match(s, /[ \t]/); if (!i) { w = s; s = ""; return w } w = substr(s, 1, i - 1); s = substr(s, i); return w }
      /^[ \t]*(#|$)/ { next } { sub(/\r$/, ""); s = $0; a = word(); b = word(); c = word(); print ENVIRON["_VF"] "\037" a "\037" b "\037" c }' "$f"; done
}
vpn_ppp_logins() { vpn_ppp_accounts | awk -F'\037' '$1 ~ /chap-secrets$/ && $4 != "" { n++ } END { print n + 0 }'; }   # accounts that can log in with CHAP
# vpn_ppp FILE pptp|l2tp: pppd's options for the callers: a password is asked for, with MS-CHAPv2 (every client has it),
# and PPTP must encrypt with 128 bits because nothing else does.
vpn_ppp() {
  local f=$1 kind=$2 n a s p x
  for x in "$APP_ETC/ppp/chap-secrets" "$APP_ETC/ppp/pap-secrets"; do vpn_private "$x" "VPN passwords are in it"; done
  while IFS=$'\x1f' read -r x a s p; do
    # Debian's pap-secrets has "* hostname "" *" for system accounts (option "login"); only the same for every server is planted.
    if [[ $a == '*' && -z $p && ( $s == '*' || $x == */chap-secrets ) ]]; then app_edit "$x" "nobody logs in without an account and a password" vpn_ppp_nopass "${x##*/}"
    elif [[ $s != hostname ]] && app_weak_password "$p" "$a" && [[ $p != @* ]]; then report "$APP_TITLE: VPN account '$a' in $x has an empty or weak password - set a long one and tell its user"; fi
  done < <(vpn_ppp_accounts)
  [[ -f $f ]] || { report "$APP_TITLE: its PPP options file $f is missing - nothing in it could be checked"; return; }
  app_nowrite "$f" "root's pppd reads it"
  vpn_hooks "$f" / < <(awk '$1 ~ /^(connect|disconnect|init|pty|welcome|plugin)$/ { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); c = t; sub(/^[^ \t]+[ \t]+/, "", c); print $1 "\037" c "\037" t }' "$f")
  app_off "$f" '^[ \t]*(debug|dump|show-password|kdebug[ \t].*)[ \t]*$' "passwords and packets do not go to the log"
  n=$(vpn_ppp_logins)
  if grep -qE '^[[:space:]]*(login|plugin[[:space:]])' "$f"; then
    grep -qE '^[[:space:]]*(noauth|require-(pap|chap|mschap))([[:space:]]|$)' "$f" && report "$APP_TITLE: $f takes passwords in a weak way (noauth, require-pap or require-chap), but they come from system accounts or a plugin that may need it - check by hand"
  elif (( n )); then
    app_together; app_off "$f" '^[ \t]*noauth[ \t]*$' "callers must give a password"
    if grep -qE '^[[:space:]]*noauth[[:space:]]*$' "$f"; then app_edit "$f" "callers must give a password" vpn_flag auth; fi
    if grep -qE '^[[:space:]]*(require-(pap|chap|mschap)|refuse-mschap-v2|[+](pap|chap))([[:space:]]|$)' "$f" || { [[ $kind == pptp ]] && ! grep -qE '^[[:space:]]*require-(mschap-v2|eap)' "$f"; }; then
      app_off "$f" '^[ \t]*(require-(pap|chap|mschap)|refuse-mschap-v2|[+](pap|chap))[ \t]*$' "passwords do not cross the line readable or weakly hashed"
      app_edit "$f" "passwords with MS-CHAPv2" vpn_flag require-mschap-v2
    fi
    if [[ $kind == pptp ]]; then
      app_off "$f" '^[ \t]*(nomppe(-40|-56|-128)?|require-mppe-(40|56)|mppe-stateful)[ \t]*$' "no weak or missing encryption"
      app_edit "$f" "PPTP must encrypt" vpn_flag require-mppe-128
    fi
    app_apart
  elif grep -qE '^[[:space:]]*noauth[[:space:]]*$' "$f"; then report "$APP_TITLE: anyone may connect (noauth in $f) and chap-secrets has no account - add the README's VPN users to $APP_ETC/ppp/chap-secrets, then run this again"
  fi
}
vpn_ppp_nopass() { _VF=$2 awk '/^[ \t]*#/ { print; next } { a = $1; s = $2; p = $3; gsub(/["\047]/, "", a) } a == "*" && NF >= 3 && (p == "\"\"" || p == "\047\047") && (s ~ /^["\047]?[*]["\047]?$/ || ENVIRON["_VF"] ~ /^chap/) { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
vpn_ppp_check() { ! pppd file "$1" dryrun notty </dev/null 2>&1 | grep -q '^pppd: In file'; }   # an option pppd does not know

# ---------- OpenVPN ----------
OPENVPN_WEAK='(none|null|bf-|blowfish|des-|desx|3des|cast5|rc2|rc4|idea|seed-)'
# openvpn_vals FILE KEY...: "key<US>rest<US>whole line" of each active line, outside <inline> blocks
openvpn_vals() {
  local f; f=$(_app_now "$1"); shift   # with the changes collected so far
  _VK=" $* " awk '/^[ \t]*<\// { b = 0; next } /^[ \t]*</ { b = 1; next } b || /^[ \t]*[#;]/ { next }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); k = t; sub(/[ \t].*$/, "", k); if (k == "" || !index(ENVIRON["_VK"], " " k " ")) next
      r = substr(t, length(k) + 1); sub(/^[ \t]+/, "", r); sub(/[ \t]+[#;].*$/, "", r); print k "\037" r "\037" t }' "$f"
}
openvpn_has() { local f; for f in "${_APP_LAYERS[@]}"; do [[ -n $(openvpn_vals "$f" "$@") ]] && return 0; done; return 1; }
openvpn_file() { # folder "rest of the line" -> the path that is its first word
  local v=$2; case $v in \"*) v=${v#\"}; v=${v%%\"*} ;; \'*) v=${v#\'}; v=${v%%\'*} ;; *) v=${v%%[[:space:]]*} ;; esac
  [[ -n $v && $v != "[inline]" ]] && vpn_abs "$1" "$v"; }
openvpn_strong() { # a cipher list without the broken ones
  local c out=""; local IFS=:; for c in $1; do [[ ${c,,} =~ ^\??$OPENVPN_WEAK ]] || out+=:$c; done; echo "${out:-:AES-256-GCM:AES-128-GCM}" | cut -c2-; }
openvpn_tls_weak() { # tls-cipher list -> 0 when it lets a broken one in ("!RC4" keeps it out)
  tr ': ' '\n\n' <<<"${1,,}" | grep -v '^[!-]' | grep -qE '(^|[+-])(e?null|a?null|exp|export[0-9]*|rc4|md5|des|3des|adh|aecdh|low|anon|rc2|complementofall|all)([+-]|$)|seclevel=[01]'; }
openvpn_harden() {
  local f u n d x any=0 seen=" " list=()
  if [[ $APP_OS == freebsd ]]; then
    # Another server is a link to the rc.d script; its name is also the prefix of its rc.conf variables.
    for f in /usr/local/etc/rc.d/*; do
      n=${f##*/}; [[ $n == openvpn || $(_app_real "$f") == */openvpn ]] || continue
      x=$(_app_rc_get "${n}_configfile") || x=/usr/local/etc/openvpn/$n.conf; d=$(_app_rc_get "${n}_dir") || d=/usr/local/etc/openvpn
      list+=("$x"$'\x1f'"$d"$'\x1f'"$n")
    done
  else
    for f in /etc/openvpn/server/*.conf; do n=${f##*/}; list+=("$f"$'\x1f'"/etc/openvpn/server"$'\x1f'"openvpn-server@${n%.conf}"); done
    for f in /etc/openvpn/*.conf; do n=${f##*/}; list+=("$f"$'\x1f'"/etc/openvpn"$'\x1f'"openvpn@${n%.conf}"); done
    for f in /etc/openvpn/client/*.conf; do n=${f##*/}; list+=("$f"$'\x1f'"/etc/openvpn/client"$'\x1f'"openvpn-client@${n%.conf}"); done
    for f in /etc/systemd/system/*.service; do   # a unit of its own with the path on the command line
      [[ -f $f && $f != *@.service ]] && x=$(grep -E '^ExecStart=.*openvpn .*--config ' "$f" | tail -1) && [[ -n $x ]] || continue
      d=$(sed -n 's/^WorkingDirectory=//p' "$f" | tail -1); [[ $x =~ --cd[[:space:]]+([^[:space:]]+) ]] && d=${BASH_REMATCH[1]}
      x=${x#*--config }; x=${x%% *}; n=${f##*/}; [[ $x == *%* ]] || list+=("$(vpn_abs "${d:-/}" "$x")"$'\x1f'"${d:-/}"$'\x1f'"${n%.service}")
    done
  fi
  for x in "${list[@]}"; do
    IFS=$'\x1f' read -r f d u <<<"$x"; [[ -f $f ]] || continue
    # The same file can be reached twice (a link): the unit that runs comes first.
    n=$(_app_real "$f"); [[ $seen == *" $n "* ]] && continue
    if [[ $APP_OS == linux ]] && ! _app_running "$u"; then
      for n in "${list[@]}"; do [[ $n != "$x" && $(_app_real "${n%%$'\x1f'*}") == "$(_app_real "$f")" ]] && _app_running "${n##*$'\x1f'}" && { IFS=$'\x1f' read -r f d u <<<"$n"; break; }; done; fi
    seen+="$(_app_real "$f") "; any=1; openvpn_conf "$f" "$d" "$u"
  done
  (( any )) || report "$APP_TITLE: no settings file found"
  # Keys nothing above names: the certificate authority's, and client profiles with a key inside.
  APP_UNITS=(); APP_UNIT=""
  while IFS= read -r f; do vpn_private "$f" "a private key"; done < <(find "$APP_ETC/openvpn" -type f \( -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.ovpn' -o -path '*/private/*' \) 2>/dev/null)
  app_commit how=none done="every key under $APP_ETC/openvpn is private"
}
openvpn_conf() { # file folder unit
  local f=$1 d=$2 u=$3 inc=() k v l x n server=0 static=0 acct=nobody why ports="" old gone chk
  APP_UNIT=$u; APP_UNITS=("$u")
  while IFS=$'\x1f' read -r k v l; do inc+=("$(openvpn_file "$d" "$v")"); done < <(openvpn_vals "$f" config)
  app_layers "$f" "${inc[@]}"
  openvpn_has server server-bridge server-ipv6 tls-server mode dh && server=1
  id openvpn >/dev/null 2>&1 && acct=openvpn

  # ---- files ----
  for x in "${_APP_LAYERS[@]}"; do
    if grep -qE '^[[:space:]]*<(key|tls-auth|tls-crypt|tls-crypt-v2|secret|pkcs12|auth-user-pass)>' "$x"; then vpn_private "$x" "keys are in it"; else app_nowrite "$x" "root's OpenVPN reads it"; fi
    while IFS=$'\x1f' read -r k v l; do v=$(openvpn_file "$d" "$v") && vpn_private "$v" "a private key or password"; done < <(openvpn_vals "$x" key tls-auth tls-crypt tls-crypt-v2 secret pkcs12 askpass auth-user-pass auth-gen-token-secret)
    while IFS=$'\x1f' read -r k v l; do v=$(openvpn_file "$d" "$v") || continue
      if [[ -d $v ]]; then for n in "$v"/*; do [[ -f $n ]] && app_nowrite "$n" "settings for one client"; done; else app_nowrite "$v" "decides who may connect"; fi
    done < <(openvpn_vals "$x" ca cert crl-verify client-config-dir extra-certs)
    # ---- programs it runs ----
    vpn_hooks "$x" "$d" '^(auth-user-pass-verify|tls-verify|tls-crypt-v2-verify|client-crresponse|plugin)$' < <(openvpn_vals "$x" up down route-up route-pre-down ipchange client-connect client-disconnect learn-address iproute auth-user-pass-verify tls-verify tls-crypt-v2-verify client-crresponse | openvpn_unquote)
    while IFS=$'\x1f' read -r k v l; do n=$(openvpn_file "" "$v"); [[ $v == /* ]] || continue
      is_pkg_file "$n" || { report "$APP_TITLE: plugin $n in $x comes from no package - check it, it runs as root"; [[ -e $n ]] && app_nowrite "$n" "it runs as root"; }; done < <(openvpn_vals "$x" plugin)
    while IFS=$'\x1f' read -r k v l; do v=$(openvpn_file "$d" "$v")
      [[ $v == */bin/true ]] || { [[ -f $v ]] && ! grep -vE '^[[:space:]]*(#|$|exit 0[[:space:]]*;?$|true$|:$)' "$v" | grep -q .; } && report "$APP_TITLE: auth-user-pass-verify in $x runs $v, which accepts every password - put the README's real check there"
    done < <(openvpn_vals "$x" auth-user-pass-verify)
  done
  # via-env hands the password to the script in its environment and needs level 3.
  if openvpn_has up down route-up route-pre-down ipchange client-connect client-disconnect learn-address auth-user-pass-verify tls-verify tls-crypt-v2-verify client-crresponse tls-export-cert; then
    if openvpn_vals_all auth-user-pass-verify | grep -q 'via-env'; then report "$APP_TITLE: $f gives passwords to a script in its environment (via-env); \"via-file\" with script-security 2 is safer - the script must be changed with it"
    else app_set sp @ script-security 2 "scripts do not get passwords" ok='<=2' unset=ok; fi
  else app_set sp @ script-security 1 "it runs no scripts" ok='<=1' unset=ok; fi

  # ---- the admin interface ----
  while IFS=$'\x1f' read -r k v l; do read -r v n x <<<"$v"
    case $v in 127.*|localhost|::1) [[ -n $x ]] || info "$APP_TITLE: the management port $n has no password; accounts on this machine can control the server"; continue ;; esac
    [[ $n == unix ]] && continue
    if [[ -n $x ]]; then report "$APP_TITLE: the management interface listens on $v:$n (with a password, but unencrypted) - use 127.0.0.1 unless the README needs it from elsewhere"
    elif listen_stays "$APP_TITLE management interface" "$n" management "$f"; then :
    else app_set sp @ management "127.0.0.1 $n" "anyone on the network could control the server" ok='~^(127\.|localhost |::1 |[^ ]+ unix)'; fi
  done < <(openvpn_vals_all management)

  # ---- log ----
  x=""; app_set sp @ verb 3 "a useful log, without packet dumps" ok='~^[1-6]$' unset=ok
  for k in log log-append; do app_drop sp @ $k "the log was thrown away" if='^/dev/null'; done
  (( server )) || x=unset=ok
  app_set sp @ tls-version-min 1.2 "old TLS versions are broken" ok='~^1\.[23]' ${x:+"$x"}
  app_drop sp @ tls-version-max "it kept TLS 1.2 and newer out" if='^1\.[01]'
  for k in tls-cipher tls-ciphersuites; do v=$(app_get sp @ $k) && openvpn_tls_weak "$v" && app_drop sp @ $k "it allows broken ciphers; the built-in list is good"; done

  # Two machines with one key: there is no "server" line, and both ends must name the same cipher, so nothing is changed.
  if openvpn_has secret || grep -qE '^[[:space:]]*<secret>' "${_APP_LAYERS[@]}"; then
    static=1; report "$APP_TITLE: $f uses one static key (secret): who gets it can read all old traffic, and new versions refuse it - move both ends to certificates"
    for k in cipher auth; do v=$(app_get sp @ $k) && [[ ${v,,} =~ ^($OPENVPN_WEAK|md[245]) ]] && report "$APP_TITLE: $k $v in $f protects little or nothing - change it on both ends together (cipher AES-256-CBC, auth SHA256)"; done
  fi
  (( server )) && openvpn_server
  printf -v chk 'openvpn_check %q %q' "$d" "$f"
  app_commit check="$chk" done="$f: not root, TLS 1.2 or newer, strong ciphers, keys private"
}
# OpenVPN has no test of its own. It reads the whole file before it does what a --show option asks, and fails on a line it does not know.
openvpn_check() { local o rc; o=$(openvpn --cd "$1" --config "$2" --show-ciphers 2>&1 </dev/null); rc=$?; (( rc )) && printf '%s\n' "$o" | head -5; return $rc; }
openvpn_unquote() { awk -F'\037' -v OFS='\037' '{ gsub(/["\047]/, " ", $2); sub(/^ +/, "", $2); print }'; }
openvpn_vals_all() { local f; for f in "${_APP_LAYERS[@]}"; do openvpn_vals "$f" "$@"; done; }
openvpn_server() { # the rest, for a server; uses the variables of openvpn_conf
  local bad=""

  # ---- not root ----
  v=$(app_get sp @ user); if [[ -z $v || $v == root || $v == 0 ]]; then
    # These run while clients come and go, after root was given up; what they need cannot be told from here.
    for k in down route-pre-down client-connect client-disconnect learn-address auth-user-pass-verify tls-verify tls-crypt-v2-verify client-crresponse tls-export-cert; do openvpn_has $k && bad+=" $k"; done
    while IFS=$'\x1f' read -r k x l; do x=$(openvpn_file "$d" "$x") && [[ -e $x ]] && ! vpn_open "$x" && bad+=" $k($x is not readable for $acct)"; done < <(openvpn_vals_all crl-verify client-config-dir)
    if [[ -n $bad ]]; then report "$APP_TITLE: $f runs as root. \"user $acct\" was not set because of:$bad - check that these work without root, then set user and group by hand"
    else
      app_together
      app_set sp @ user "$acct" "gives up root after the start"; app_set sp @ group "$(id -gn $acct)" "gives up root's group too" ok='!~^(root|wheel|0)$'
      for k in persist-key persist-tun; do openvpn_has $k || app_edit "$f" "$k, needed without root" vpn_flag $k; done
      app_apart
    fi
  fi

  # ---- ciphers ---- the clients take what the server picks (version 2.4 and newer), so these are the server's choice
  if (( ! static )); then
    app_set sp @ cipher AES-256-GCM "no or a broken encryption" ok="!~^$OPENVPN_WEAK" unset=ok
    app_set sp @ data-ciphers-fallback AES-256-CBC "no or a broken encryption" ok="!~^$OPENVPN_WEAK" unset=ok
    for k in data-ciphers ncp-ciphers; do v=$(app_get sp @ $k) && [[ $(openvpn_strong "$v") != "$v" ]] && app_set sp @ $k "$(openvpn_strong "$v")" "without the broken ones"; done
    app_off @ '^[ \t]*(ncp-disable|no-replay|no-iv)[ \t]*$' "clients may use strong ciphers, and old packets cannot be sent again"
    v=$(app_get sp @ auth)
    if [[ ${v,,} =~ ^(none|md[245]) ]]; then
      if openvpn_has tls-auth || grep -qE '^[[:space:]]*<tls-auth>' "${_APP_LAYERS[@]}"; then report "$APP_TITLE: auth $v in $f is weak, but with tls-auth every client must name the same one - change it to SHA256 on the server and all clients together"
      else app_set sp @ auth SHA256 "packets were not or weakly checked" ok='!~^(none|md[245])'; fi
    fi
  fi
  if v=$(app_get sp @ dh) && [[ $v != none ]]; then n=$(vpn_bits dhparam "$(openvpn_file "$d" "$v")"); [[ -n $n ]] && (( n < 2048 )) && app_set sp @ dh none "a $n bit group is too small; elliptic curves are used"; fi
  for k in tls-cert-profile compat-mode providers; do v=$(app_get sp @ $k) && [[ $k:${v,,} =~ ^(tls-cert-profile:(insecure|legacy)|compat-mode:|providers:.*legacy) ]] &&
    report "$APP_TITLE: $k $v in $f lets old, weak clients or certificates in - take it out when the README names no old client"; done

  # ---- compression ---- it leaks what is inside (VORACLE). Clients that have it in their own file still connect: "migrate"
  # (2.6) or the empty form of the same option (2.5) keeps the format of the packets.
  x=0; v=$(app_get sp @ comp-lzo) && [[ ${v,,} != no ]] && x=1; n=0; v=$(app_get sp @ compress) && [[ -n $v && ! ${v,,} =~ ^(stub|migrate) ]] && n=1
  app_together
  app_off @ '^[ \t]*push[ \t]+["\047]?(comp-lzo([ \t]+(yes|adaptive))?["\047 \t]*$|compress[ \t]+(lzo|lz4))' "clients are not told to compress"
  app_set sp @ allow-compression no "compressed traffic can be guessed" ok='~^(no|asym)$' unset=ok
  if (( x || n )); then
    if openvpn --compress migrate --show-ciphers >/dev/null 2>&1 </dev/null; then
      app_off @ '^[ \t]*comp-lzo([ \t]|$)' "compressed traffic can be guessed"; app_set sp @ compress migrate "clients that ask for compression are moved away from it"
    else
      (( x )) && { app_set sp @ comp-lzo no "compressed traffic can be guessed"; app_edit "$f" "clients stop compressing" vpn_flag 'push "comp-lzo no"'; }
      (( n )) && { app_set sp @ compress stub-v2 "compressed traffic can be guessed"; app_edit "$f" "clients stop compressing" vpn_flag 'push "compress stub-v2"'; }
    fi
  fi
  app_apart

  # ---- who may connect ----
  if v=$(app_get sp @ verify-client-cert) && [[ ${v,,} != require* ]]; then
    if [[ $OPENVPN_CLIENT_CERT == [Yy]* ]]; then app_drop sp @ verify-client-cert "OPENVPN_CLIENT_CERT: every client shows a certificate"; app_off @ '^[ \t]*auth-user-pass-optional[ \t]*$' "no login without a password"
    else
      report "$APP_TITLE: $f lets clients in without a certificate (verify-client-cert $v). Set OPENVPN_CLIENT_CERT=yes when the README's clients have certificates"
      app_off @ '^[ \t]*auth-user-pass-optional[ \t]*$' "no login without certificate and password"
    fi
  fi
  if openvpn_has duplicate-cn; then
    if [[ $OPENVPN_DUPLICATE_CN == [Nn]* ]]; then app_off @ '^[ \t]*duplicate-cn[ \t]*$' "OPENVPN_DUPLICATE_CN: one connection a certificate"
    else report "$APP_TITLE: $f lets several clients share one certificate (duplicate-cn). Set OPENVPN_DUPLICATE_CN=no when each client has its own"; fi
  fi
  if [[ $(app_get sp @ reneg-sec) == 0 ]]; then
    if openvpn_has auth-user-pass-verify plugin; then info "$APP_TITLE: reneg-sec 0 in $f: keys are never renewed; needed only for one-time passwords"; else app_drop sp @ reneg-sec "keys are renewed every hour" if='^0$'; fi
  fi
  if ! openvpn_has crl-verify; then
    x=$(find "$APP_ETC/openvpn" -name 'crl*.pem' -type f 2>/dev/null | head -1)
    [[ -n $x ]] && report "$APP_TITLE: $x lists revoked certificates, but $f does not use it, so revoked clients still get in: put \"crl-verify\" with a copy every account can read in, after checking that the list has not expired"
  fi
  openvpn_has tls-auth tls-crypt tls-crypt-v2 || grep -qE '^[[:space:]]*<tls-(auth|crypt)' "${_APP_LAYERS[@]}" || info "$APP_TITLE: $f has no tls-crypt key; adding one hides the server from strangers, but every client needs it too"
  openvpn_has client-to-client && info "$APP_TITLE: $f lets clients reach each other (client-to-client)"
  return 0
}

# ---------- WireGuard ----------
# On FreeBSD wg-quick looks in /etc/wireguard before /usr/local/etc/wireguard: a file there with the name of a tunnel of
# /usr/local/etc/wireguard is the one that comes up, with its own peers and commands. It is moved aside (NAME.conf.disabled-by-cp).
wireguard_aside() { mv -f -- "$1" "$1.disabled-by-cp"; }
wireguard_unaside() { [[ -e $1.disabled-by-cp ]] && mv -f -- "$1.disabled-by-cp" "$1"; return 0; }
wireguard_harden() {
  local dir=$APP_ETC/wireguard first=/etc/wireguard f n x k c l any=0
  if [[ $APP_OS == freebsd && -d $dir && $first != "$dir" ]]; then
    for f in "$first"/*.conf; do
      [[ -f $f && -f $dir/${f##*/} ]] || continue
      n=$(grep -ciE '^[[:space:]]*\[peer\]' "$f")
      if is_protected_path "$f"; then report "$APP_TITLE: $f comes up in place of $dir/${f##*/} (wg-quick reads $first first; $n peer(s)) - kept, the README names it"; continue; fi
      app_do "$f is now ${f##*/}.disabled-by-cp: wg-quick read it in place of $dir/${f##*/} ($n peer(s)); bring the tunnel down and up again to use the real one" wireguard_aside wireguard_unaside "$f"
    done
  fi
  [[ $APP_OS == freebsd && ! -d $dir ]] && dir=$first   # wg-quick looks in both
  # Only files with a key in them: a script somebody else runs from here keeps its mode.
  while IFS= read -r f; do vpn_private "$f" "private keys are in it"; done < <(find "$dir" -type f -exec grep -lE '(^|[[:space:]=])[A-Za-z0-9+/]{42}[A-Za-z0-9+/=]=' {} + 2>/dev/null | sort)
  for f in "$dir"/*.conf; do
    [[ -f $f ]] || continue; any=1
    vpn_hooks "$f" "$dir" < <(awk '/^[ \t]*#/ || !/=/ { next } { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); k = tolower(t); sub(/[ \t]*=.*/, "", k); c = t; sub(/^[^=]*=[ \t]*/, "", c) }
      k ~ /^(pre|post)(up|down)$/ { p = t; sub(/[ \t]*=.*/, "", p); print p "\037" c "\037" t }' "$f")
    # A server that gives one peer every address sends everybody's traffic to that peer.
    while IFS=$'\x1f' read -r k x; do report "$APP_TITLE: peer $k in $f may use every address (AllowedIPs = $x) - a server gives each peer only its own"; done < <(awk '
      function out() { if (peer && wide != "" && !ep) print key "\037" wide; key = wide = ""; ep = 0 }
      { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t]*(#.*)?\r?$/, "", t) } t ~ /^\[/ { out(); peer = (tolower(t) == "[peer]"); next }
      t == "" { next } { k = tolower(t); sub(/[ \t]*=.*/, "", k); v = t; sub(/^[^=]*=[ \t]*/, "", v)
        if (!peer && k == "listenport") srv = 1; if (k == "publickey") key = v; if (k == "endpoint") ep = 1; if (k == "allowedips" && v ~ /(^|[ ,])(0\.0\.0\.0|::)\/[01]([ ,]|$)/) wide = v } END { out() }' "$f")
    n=$(grep -ciE '^[[:space:]]*\[peer\]' "$f"); info "$APP_TITLE: $f has $n peer(s); each may connect - take out the ones the README does not know"
    grep -qiE '^[[:space:]]*saveconfig[[:space:]]*=[[:space:]]*true' "$f" && info "$APP_TITLE: SaveConfig is on in $f: change peers with \"wg set\", an edit of the file is lost when the tunnel goes down"
  done
  (( any )) || report "$APP_TITLE: no settings file found in $dir"
  # Nothing here changes a tunnel that is up, and taking it down would run its commands and cut everybody off.
  app_commit how=none check="wireguard_check $dir" done="keys private, no planted commands"
}
wireguard_check() { local f; for f in "$1"/*.conf; do [[ -f $f ]] || continue; wg-quick strip "$f" >/dev/null || return 1; done; return 0; }

# ---------- strongSwan ----------
# A proposal is broken with one of these in it. modp1024 is weak too, but Windows' own IKEv2 and L2TP client offers nothing better
# until a registry value is set, so that one goes only with STRONGSWAN_OLD_CLIENTS=no.
# strongswan_props COPY no|"" : ike, esp, ah and *proposals without broken entries. strongswan_props FILE list: lines with nothing else
strongswan_props() {
  _VM=$2 LC_ALL=C awk 'BEGIN { m = ENVIRON["_VM"] }
    function broken(p,   a, n, i) { n = split(tolower(p), a, "-"); for (i = 1; i <= n; i++) { if (a[i] ~ /^(null|des|3des|blowfish.*|cast128|md5.*|modp768|modpnull)$/) return 1; if (m == "no" && a[i] ~ /^modp1024/) return 1 } return 0 }
    /^[ \t]*(ike|esp|ah|proposals|esp_proposals|ah_proposals)[ \t]*=/ {
      match($0, /^[ \t]*[a-z_]+[ \t]*=[ \t]*/); h = substr($0, 1, RLENGTH); v = substr($0, RLENGTH + 1); k = h; gsub(/[ \t=]/, "", k)
      t = ""; if (match(v, /[ \t]*[#}\r].*$/)) { t = substr(v, RSTART); v = substr(v, 1, RSTART - 1) } sub(/[ \t]+$/, "", v)
      q = ""; if (v ~ /^".*"$/) { q = "\""; v = substr(v, 2, length(v) - 2) } b = ""; if (v ~ /!$/) { b = "!"; sub(/!$/, "", v) }
      n = split(v, P, /[ \t]*,[ \t]*/); o = ""; bad = 0; for (i = 1; i <= n; i++) if (broken(P[i])) bad++; else o = o (o == "" ? "" : ",") P[i]
      if (m == "list") { if (bad && o == "") print k " = " v; next }
      if (bad && o == "" && m == "no") o = (k ~ /^ah/) ? "sha256" : (k ~ /^esp/) ? "aes256-sha256" : "aes256-sha256-modp2048,aes256-sha256-ecp256"
      if (bad && o != "") { print h q o b q t; next } }
    m != "list" { print }' "$1"
}
# strongswan_set COPY SECTIONS KEY VALUE NEW: in strongswan.conf, KEY = VALUE (regular expressions, lower case) inside SECTIONS
# ("charon.plugins.vici") becomes NEW; "-" comments it out
strongswan_set() {
  _VP=$2 _VK=$3 _VV=$4 _VN=$5 LC_ALL=C awk '
    { c = $0; sub(/^[ \t]+/, "", c); sub(/[ \t]*#.*$/, "", c); sub(/[ \t\r]+$/, "", c) }
    c ~ /^[^ \t={}]+[ \t]*=/ {
      k = tolower(c); sub(/[ \t]*=.*/, "", k); v = tolower(c); sub(/^[^=]*=[ \t]*/, "", v); gsub(/\$\{[^}]*\}/, "", v); up = gsub(/}/, "", v); sub(/[ \t]+$/, "", v); gsub(/"/, "", v)
      p = ""; for (i = 1; i <= n; i++) p = p (i > 1 ? "." : "") S[i]
      if (!up && p ~ ENVIRON["_VP"] && k ~ ENVIRON["_VK"] && v ~ ENVIRON["_VV"]) {
        if (ENVIRON["_VN"] == "-") print "# disabled by cp scripts: " $0; else { h = $0; sub(/=.*/, "= ", h); print h ENVIRON["_VN"] } }
      else print
      n -= up; if (n < 0) n = 0; next }
    { print; while (match(c, /[{}]/)) { ch = substr(c, RSTART, 1); s = substr(c, 1, RSTART - 1); c = substr(c, RSTART + 1)
        if (ch == "{") { gsub(/^[ \t]+|[ \t]+$/, "", s); sub(/[ \t]*:.*$/, "", s); S[++n] = tolower(s) } else if (n) n-- } }' "$1"
}
strongswan_debug() { awk '/^[ \t]*charondebug[ \t]*=/ { h = $0; r = ""; while (match(h, /[ ,"][a-z]+[ \t]+4/)) { r = r substr(h, 1, RSTART + RLENGTH - 2) "2"; h = substr(h, RSTART + RLENGTH) } print r h; next } { print }' "$1"; }
strongswan_noaggr() { sed -E 's/^([[:space:]]*aggressive[[:space:]]*=[[:space:]]*)(yes|1|true|on)/\1no/' "$1"; }
strongswan_ports() { sed -nE 's,^[[:space:]]*socket[[:space:]]*=[[:space:]]*"?tcp://.*:([0-9]+).*,\1,p' "$@" /dev/null 2>/dev/null | sort -u | tr '\n' ' '; }
strongswan_files() { # file: it and what it includes
  local x p; [[ -f $1 ]] || return 0; echo "$1"
  while read -r p; do p=${p//\"/}; [[ $p == /* ]] || p=${1%/*}/$p; for x in $p; do [[ -f $x && $x != "$1" ]] && strongswan_files "$x"; done; done < <(sed -nE 's/^[[:space:]]*include[[:space:]]+([^#]*[^#[:space:]]).*/\1/p' "$1")
}
# The connections charon has loaded: the first call notes them, later ones fail when one of them is gone.
strongswan_loaded() {
  local n=$_APP_T/strongswan.conns l
  l=$({ swanctl --list-conns 2>/dev/null | sed -n 's/^\([^ :][^:]*\): .*/\1/p'; ipsec statusall 2>/dev/null | sed -n '/^Connections:/,/^Security/s/^ *\([^ ]*\):  .*\.\.\..*/\1/p'; } | sort -u)
  if [[ ! -f $n ]]; then [[ -n $l ]] || return 1; printf '%s\n' "$l" >"$n"; return 0; fi
  [[ -z $(comm -23 "$n" <(printf '%s\n' "$l")) ]]
}
strongswan_harden() {
  local conns main sec f l id t p old=${STRONGSWAN_OLD_CLIENTS,,} mode="" aggr=0 ports=""
  mapfile -t conns < <(strongswan_files "$APP_ETC/ipsec.conf"; strongswan_files "$APP_ETC/swanctl/swanctl.conf")
  mapfile -t main < <(strongswan_files "$APP_ETC/strongswan.conf")
  mapfile -t sec < <(strongswan_files "$APP_ETC/ipsec.secrets")
  [[ $old == no ]] && mode=no

  # ---- keys and passwords ----
  for f in "${sec[@]}"; do vpn_private "$f" "shared keys and passwords are in it"; done
  while IFS= read -r f; do vpn_private "$f" "a private key"; done < <(find "$APP_ETC"/ipsec.d/private "$APP_ETC"/swanctl/{private,rsa,ecdsa,bliss,pkcs8,pkcs12} -type f 2>/dev/null)
  for f in "${conns[@]}" "${main[@]}"; do if grep -qE '^[[:space:]]*secret[A-Za-z0-9_-]*[[:space:]]*=' "$f"; then vpn_private "$f" "shared keys or passwords are in it"; else app_nowrite "$f" "root's IPsec service reads it"; fi; done
  while IFS=$'\x1f' read -r id t p; do
    app_weak_password "$p" && report "$APP_TITLE: the ${t^^} password for '${id:-everyone}' is weak - agree a long one with the other side (openssl rand -base64 32)"
  done < <(cat /dev/null "${sec[@]}" | awk '/^[ \t]*#/ { next } match($0, /:[ \t]*(PSK|EAP|XAUTH|NTLM)[ \t]+/) { i = substr($0, 1, RSTART - 1); gsub(/^[ \t]+|[ \t]+$/, "", i); t = substr($0, RSTART + 1, RLENGTH - 1); gsub(/[ \t]/, "", t); s = substr($0, RSTART + RLENGTH); if (s ~ /^"/) { s = substr(s, 2); sub(/".*/, "", s) } else sub(/[ \t].*/, "", s); print i "\037" t "\037" s }'
    cat /dev/null "${conns[@]}" | awk '/^[ \t]*#/ { next } /^[ \t]*[A-Za-z0-9_-]+[ \t]*[{]/ { n = $1; sub(/[{].*/, "", n) } /^[ \t]*secret[ \t]*=/ { s = $0; sub(/^[^=]*=[ \t]*/, "", s); if (s ~ /^"/) { s = substr(s, 2); sub(/".*/, "", s) } else sub(/[ \t}].*/, "", s); t = n; sub(/-.*/, "", t); print n "\037" t "\037" s }')

  # ---- connections ----
  for f in "${conns[@]}"; do
    if [[ $old != yes ]]; then
      app_edit "$f" "proposals without broken algorithms" strongswan_props "$mode"
      [[ -z $mode ]] && while IFS= read -r l; do report "$APP_TITLE: $f: \"$l\" has only broken algorithms or no encryption. The other side must offer better ones (aes256-sha256-modp2048) first; then set STRONGSWAN_OLD_CLIENTS=no"; done < <(strongswan_props "$f" list)
      if grep -qE '^[[:space:]]*aggressive[[:space:]]*=[[:space:]]*(yes|1|true|on)' "$f"; then
        if [[ $mode == no ]]; then app_edit "$f" "no aggressive mode, it gives the shared key's hash away" strongswan_noaggr
        else aggr=1; report "$APP_TITLE: $f uses aggressive mode, which gives the shared key's hash to anyone who asks - set STRONGSWAN_OLD_CLIENTS=no unless the README names clients with a group name"; fi
      fi
    fi
    app_edit "$f" "keys do not go to the log (level 4)" strongswan_debug
    # "ipsec _updown iptables" is strongSwan's own script.
    vpn_hooks "$f" "${f%/*}" < <(awk '/^[ \t]*(left|right)?updown[ \t]*=/ { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); k = t; sub(/[ \t]*=.*/, "", k); c = t; sub(/^[^=]*=[ \t]*/, "", c); gsub(/"/, "", c); if (c !~ /^ipsec[ \t]/) print k "\037" c "\037" t }' "$f")
  done

  # ---- the daemon ----
  # The package has a file for each of its 60 plugins; only those that set something looked at here are worth the time.
  (( ${#main[@]} )) && mapfile -t main < <(grep -liE '^[[:space:]]*(socket|i_dont_care_[a-z_]*|enable|accept_unencrypted_[a-z_]*|dos_protection|enforce_critical|[a-z]+[[:space:]]*=[[:space:]]*4([[:space:]#]|$)|(start|stop)-scripts[[:space:]]*[{])' "${main[@]}")
  ports=$(strongswan_ports "${main[@]}")
  app_together   # the control socket and the tool that looks for it
  for f in "${main[@]}"; do
    app_edit "$f" "the control interface has no password: only the local socket" strongswan_set '(^|\.)(vici|stroke|duplicheck|error-notify|whitelist|lookip|load-tester|ha|swanctl)$' '^socket$' '^tcp://' -; done
  app_apart
  for f in "${main[@]}"; do
    (( aggr )) || [[ $old == yes ]] || app_edit "$f" "no aggressive mode with shared keys" strongswan_set . '^i_dont_care_about_security' '^(yes|1|true|on)$' no
    app_edit "$f" "no test clients with a known password" strongswan_set '(^|\.)load-tester$' '^enable$' '^(yes|1|true|on)$' no
    app_edit "$f" "unencrypted messages are refused" strongswan_set . '^accept_unencrypted_mainmode_messages$' '^(yes|1|true|on)$' no
    app_edit "$f" "protection against floods is on" strongswan_set . '^dos_protection$' '^(no|0|false|off)$' yes
    app_edit "$f" "certificates with unknown critical limits are refused" strongswan_set . '^enforce_critical$' '^(no|0|false|off)$' yes
    app_edit "$f" "keys do not go to the log (level 4)" strongswan_set '(^|\.)(filelog|syslog|journal)(\.|$)' '^(default|dmn|mgr|ike|chd|job|cfg|knl|net|asn|enc|lib|esp|tls|tnc|imc|imv|pts|app)$' '^4$' 2
    vpn_hooks "$f" / < <(awk '{ t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) } t ~ /^#/ { next } t ~ /^(start|stop)-scripts[ \t]*[{]/ { s = 1; next } s && t ~ /^}/ { s = 0 } s && t ~ /=/ { c = t; sub(/^[^=]*=[ \t]*/, "", c); gsub(/"/, "", c); k = t; sub(/[ \t]*=.*/, "", k); print "start or stop script " k "\037" c "\037" t }' "$f")
  done
  app_commit probe=strongswan_loaded closes="$ports" done="no broken algorithms, control socket local, keys private"
}

# ---------- ocserv ----------
ocserv_tls() { # priority string -> the same without old versions and broken ciphers
  local t out="" up=${1^^}; local IFS=:
  for t in $1; do case ${t^^} in
    LEGACY|LEGACY:*|EXPORT) t=NORMAL ;; +VERS-SSL*|+VERS-TLS1.0|+VERS-TLS1.1|+VERS-ALL|+VERS-TLS-ALL|+*NULL*|+*ANON*|+ARCFOUR*|+*3DES*|+*DES-CBC*|+MD5|+SIGN-RSA-MD5|+SIGN-ALL|+*EXPORT*|%UNSAFE_RENEGOTIATION|%DISABLE_SAFE_RENEGOTIATION|%VERIFY_ALLOW*|-VERS-TLS1.2) continue ;; esac; out+=:$t; done
  # "-VERS-ALL:+VERS-TLS1.2" names what is allowed, so there is nothing left to take away.
  if [[ $up != *-VERS-ALL* && $up != *-VERS-TLS-ALL* && $up != NONE* && $up != @* ]]; then for t in SSL3.0 TLS1.0 TLS1.1; do [[ ${out^^} == *:-VERS-$t* ]] || out+=:-VERS-$t; done
  elif [[ $up == *-VERS-* && ${out^^} != *+VERS-TLS1.[23]* ]]; then out+=:+VERS-TLS1.2; fi
  echo "${out#:}"
}
ocserv_pam() { sed -E 's/^([[:space:]]*(enable-)?auth[[:space:]]*=[[:space:]]*"?)pam("?[[:space:]]*(#.*)?)$/\1pam[gid-min=1000]\3/' "$1"; }
ocserv_harden() {
  local f s v n x acct=ocserv secs=("") k l url
  f=$(app_file "$APP_ETC/ocserv/ocserv.conf" /etc/ocserv/ocserv.conf) || { report "$APP_TITLE: no settings file found"; return; }
  while IFS= read -r s; do secs+=("[$s]"); done < <(sed -nE 's/^[[:space:]]*\[(vhost:[^]]*)\].*/\1/p' "$f")
  for x in ocserv _ocserv nobody; do id $x >/dev/null 2>&1 && { acct=$x; break; }; done
  app_together
  app_set ini "$f" run-as-user "$acct" "the part that talks to clients needs no root rights" ok='!~^(root|0)$'
  app_set ini "$f" run-as-group "$(id -gn "$acct")" "nor root's group" ok='!~^(root|wheel|0)$'
  app_apart
  n=$(app_get ini "$f" tcp-port) || n=443; k=$(app_get ini "$f" listen-host) || k=127.0.0.1; [[ $k == 0.0.0.0 || $k == '*' ]] && k=127.0.0.1
  url=https://$k:$n/
  # Linux only (seccomp). Version 1.1.3 with Ubuntu 22.04's C library runs with it but answers nobody any more, and trying it on
  # every run would restart the server for nothing. Where the server cannot be asked (it is down, or wants a certificate
  # first) nobody would notice either, so both are left to the player.
  if [[ $APP_OS == linux && $(app_get ini "$f" isolate-workers) != [Tt]rue ]]; then
    x=$(ocserv --version 2>&1 | grep -oE '[0-9]+[.][0-9]+[.][0-9]+' | head -1)
    if [[ $(printf '%s\n' 1.1.6 "${x:-0}" | sort -V | head -1) != 1.1.6 ]]; then info "$APP_TITLE: isolate-workers is off in $f; with version ${x:-unknown} it can keep every client out, so it stays off"
    elif app_http_ok "$url"; then app_set ini "$f" isolate-workers true "a broken into connection stays locked in"
    else report "$APP_TITLE: isolate-workers is off in $f. $url gave no answer, so it could not be tried: set it to true, restart, and check that a client still connects"; fi
  fi
  for s in "${secs[@]}"; do
    # The defaults of an old version still have TLS 1.0, so the main part always gets a line.
    v=$(app_get ini "$f" "${s}tls-priorities") || { [[ -z $s ]] && v="NORMAL:%SERVER_PRECEDENCE:%COMPAT"; }
    [[ -n $v ]] && { x=$(ocserv_tls "$v"); app_set ini "$f" "${s}tls-priorities" "\"$x\"" "TLS 1.2 or newer, no broken ciphers"; }
    # 0 means "no limit" or "off" for these.
    app_set ini "$f" "${s}max-same-clients" 5 "one stolen password is not a service for many" ok='~^[1-9]' unset=ok
    app_set ini "$f" "${s}compression" false "compressed traffic can be guessed" unset=ok
    app_set ini "$f" "${s}cookie-timeout" 300 "a stolen session ends" ok='~^[1-9][0-9]?[0-9]?[0-9]?[0-9]?$' unset=ok
  done
  app_set ini "$f" max-clients 128 "a flood of connections cannot use up the server" ok='~^[1-9]' unset=ok
  app_set ini "$f" rate-limit-ms 100 "slows a flood down" ok='~^[1-9]' unset=ok
  app_set ini "$f" max-ban-score 80 "addresses that guess passwords are banned" ok='~^[1-9]' unset=ok
  app_set ini "$f" log-level 1 "logins are logged, session secrets are not" ok='~^[1-4]$' unset=ok
  app_get ini "$f" listen-clear-file >/dev/null && report "$APP_TITLE: listen-clear-file in $f takes connections without TLS - right only behind a proxy the README names"

  # ---- accounts ----
  if grep -qE '^[[:space:]]*(enable-)?auth[[:space:]]*=[[:space:]]*"?pam"?[[:space:]]*(#.*)?$' "$f"; then
    if [[ $APP_OS == linux ]] && ! awk -F: '$3 >= 1000 && $3 < 60000 && $4 < 1000 && $7 !~ /(nologin|false)$/ { f = 1 } END { exit !f }' /etc/passwd; then app_edit "$f" "root and service accounts cannot log in to the VPN" ocserv_pam
    else report "$APP_TITLE: every system account, root too, may log in to the VPN (auth = pam in $f) - use pam[gid-min=1000] when the users' groups allow it"; fi
  fi
  while IFS= read -r x; do
    [[ -f $x ]] || continue; vpn_private "$x" "password hashes are in it"
    [[ $x == *sample* ]] && report "$APP_TITLE: $f takes its accounts from the example file $x - use a file with the README's users only"
    while IFS=: read -r n l k; do [[ -n $n ]] || continue
      case $k in '') report "$APP_TITLE: VPN account '$n' in $x has no password - set one with ocpasswd" ;; '$'[256y]*|'!'*|'*'*|'$argon'*) ;; *) report "$APP_TITLE: the password of VPN account '$n' in $x has an old, weak hash - set it again with ocpasswd" ;; esac; done <"$x"
  done < <(grep -E '^[[:space:]]*(enable-)?auth[[:space:]]*=' "$f" | grep -oE '(passwd|otp|config)=[^],"]+' | cut -d= -f2- | sort -u)
  while IFS= read -r x; do vpn_private "$x" "the server's private key"; done < <(sed -nE 's/^[[:space:]]*(server-key|dh-params|key-pin-file|srk-pin-file)[[:space:]]*=[[:space:]]*"?(\/[^"#]*[^"#[:space:]]).*/\2/p' "$f" | sort -u)
  if grep -qE '^[[:space:]]*(key-pin|srk-pin|camouflage_secret)[[:space:]]*=' "$f"; then vpn_private "$f" "a password is in it"; else app_nowrite "$f" "root's ocserv reads it"; fi
  vpn_hooks "$f" "${f%/*}" < <(awk '/^[ \t]*(connect-script|disconnect-script|host-update-script)[ \t]*=/ { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); k = t; sub(/[ \t]*=.*/, "", k); c = t; sub(/^[^=]*=[ \t]*/, "", c); gsub(/"/, "", c); print k "\037" c "\037" t }' "$f")
  printf -v x 'ocserv -t -c %q' "$f"
  app_commit check="$x" probe="app_http_ok $url" done="own account, TLS 1.2 or newer, limits on, keys private"
}

# ---------- L2TP ----------
# xl2tpd_set COPY SECTIONS KEY VALUE [add]: KEY in each section whose name matches; a line it does not want twice, or VALUE "-", is
# commented out. xl2tpd takes only ";" for a comment and does not start with a "#", so the common editor cannot be used.
xl2tpd_set() {
  _VS=$2 _VK=$3 _VV=$4 _VA=${5:-} LC_ALL=C awk '
    function b(v) { v = tolower(v); return v ~ /^(yes|1|true)$/ ? "yes" : v ~ /^(no|0|false)$/ ? "no" : v }
    { L[++n] = $0; t = $0; sub(/^[ \t]+/, "", t); if (t ~ /^\[/) { s = t; sub(/^\[[ \t]*/, "", s); sub(/[ \t]*\].*/, "", s); in_ = (tolower(s) ~ ENVIRON["_VS"]); if (in_) { cur = n; H[cur] = n } next }
      if (!in_) next
      if (t ~ /^;/) { c = t; sub(/^;+[ \t]*/, "", c); k = c; sub(/[ \t]*=.*/, "", k); if (index(c, "=") && tolower(k) == ENVIRON["_VK"]) H[cur] = n; next }
      if (!index(t, "=")) next; k = t; sub(/[ \t]*=.*/, "", k); if (tolower(k) == ENVIRON["_VK"]) { if (E[cur]) O[E[cur]] = 1; E[cur] = n } }
    END { for (i = 1; i <= n; i++) if (i in H) { if (!E[i] && ENVIRON["_VA"] != "" && ENVIRON["_VV"] != "-") A[H[i]] = 1
            if (E[i]) W[E[i]] = 1 }
      for (i = 1; i <= n; i++) { l = L[i]
        if (W[i]) { v = l; sub(/^[^=]*=[ \t]*/, "", v); e = ""; if (match(v, /[ \t]*;.*$/)) { e = substr(v, RSTART); v = substr(v, 1, RSTART - 1) } sub(/[ \t\r]+$/, "", v)
          if (ENVIRON["_VV"] == "-") { if (b(v) == "yes") l = "; disabled by cp scripts: " l }
          else if (b(v) != ENVIRON["_VV"]) { h = l; sub(/=.*/, "= ", h); l = h ENVIRON["_VV"] e } }
        else if (O[i]) l = "; disabled by cp scripts: " l
        print l; if (A[i]) print ENVIRON["_VK"] " = " ENVIRON["_VV"] } }' "$1"
}
xl2tpd_get() { awk -v k="$2" '/^[ \t]*;/ || !/=/ { next } { t = $0; sub(/^[ \t]+/, "", t); a = tolower(t); sub(/[ \t]*=.*/, "", a); if (a != k) next; sub(/^[^=]*=[ \t]*/, "", t); sub(/[ \t\r]*(;.*)?$/, "", t); print t }' "$1"; }   # every value
xl2tpd_harden() {
  local f=$APP_ETC/xl2tpd/xl2tpd.conf k o x opts=()
  [[ -f $f ]] || { report "$APP_TITLE: no settings file found"; return; }
  app_nowrite "$f" "root's xl2tpd reads it"
  x=$(xl2tpd_get "$f" "auth file" | tail -1); vpn_private "${x:-$APP_ETC/xl2tpd/l2tp-secrets}" "tunnel passwords are in it"
  for k in avp network packet state tunnel; do app_edit "$f" "debug $k off, it logs what is sent" xl2tpd_set '^global$' "debug $k" no; done
  app_edit "$f" "PPP debug off, it logs logins" xl2tpd_set '^(lns|lac)' "ppp debug" no
  mapfile -t opts < <(xl2tpd_get "$f" pppoptfile | sort -u)
  if xl2tpd_get "$f" "unix authentication" | grep -qiE '^(yes|1|true)$'; then report "$APP_TITLE: $f takes the passwords of system accounts, which cross the line readable (PAP) - keep it only behind IPsec, and only when the README wants it"
  elif (( $(vpn_ppp_logins) )) || { (( ${#opts[@]} )) && grep -qsE '^[[:space:]]*plugin[[:space:]]' "${opts[@]}"; }; then
    app_together
    app_edit "$f" "callers must log in" xl2tpd_set '^lns' "refuse authentication" -
    app_edit "$f" "callers must log in" xl2tpd_set '^lns' "require authentication" yes add
    app_edit "$f" "passwords do not cross the line readable" xl2tpd_set '^lns' "require pap" -
    app_edit "$f" "passwords do not cross the line readable" xl2tpd_set '^lns' "refuse pap" yes add
    app_apart
  else report "$APP_TITLE: no VPN account in $APP_ETC/ppp/chap-secrets; the login settings were left as they are - add the README's users, then run this again"; fi
  for o in "${opts[@]}"; do vpn_ppp "$o" l2tp; done
  (( ${#opts[@]} )) || { [[ -f $APP_ETC/ppp/options ]] && vpn_ppp "$APP_ETC/ppp/options" l2tp; }
  _app_have /usr/lib/ipsec/charon /usr/sbin/charon-systemd /usr/libexec/ipsec/pluto /usr/lib/ipsec/pluto || report "$APP_TITLE: L2TP does not encrypt, and no IPsec service (strongSwan, Libreswan) is installed - without one all traffic is readable"
  x=""; for o in "${opts[@]}"; do [[ -f $o ]] && x+=" $o"; done
  app_commit check="xl2tpd_check$x" done="callers log in, no readable passwords, no debug output"
}
xl2tpd_check() { local o; for o; do vpn_ppp_check "$o" || return 1; done; return 0; }   # xl2tpd itself has no test; a bad file ends it at the start

# ---------- PPTP ----------
pptpd_harden() {
  local f=$APP_ETC/pptpd.conf o p x
  [[ -f $f ]] || { report "$APP_TITLE: no settings file found"; return; }
  app_nowrite "$f" "root's pptpd reads it"
  o=$(app_arg_get "$APP_ETC/default/pptpd:DAEMON_OPTS" "-o|--option") || o=$(app_get sp "$f" option) || o=$APP_ETC/ppp/options
  app_off "$f" '^[ \t]*debug[ \t]*$' "logins do not go to the log"
  app_arg_drop "$APP_ETC/default/pptpd:DAEMON_OPTS" "-d|--debug" "logins do not go to the log"
  # Every call starts this program as root.
  if p=$(app_get sp "$f" ppp) && ! is_pkg_file "$p"; then vpn_hook "$p" /
    if [[ $REPLY == bad || ! -x $p ]]; then app_drop sp "$f" ppp "every call ran $p; the system's pppd is used"; else report "$APP_TITLE: each call runs $p as root (ppp in $f), which no package installed - take the line out when the README does not need it"; app_nowrite "$p" "it runs as root"; fi; fi
  vpn_ppp "$o" pptp
  info "$APP_TITLE: PPTP can be broken even with every setting right; when the README allows another VPN, use that"
  printf -v x 'vpn_ppp_check %q' "$o"
  app_commit check="$x" done="callers log in with MS-CHAPv2, 128 bit encryption, no debug output"
}

# ---------- tinc ----------
# 50-services.sh has gone over every network before (tinc_harden in lib/common.sh, same switch): how long keys live, StrictSubnets,
# Cipher and Digest "none", the README's nodes (TINC_NODES), programs from no package in the scripts. Here is only what it leaves.
vpn_tinc_harden() {
  local w f d net me x n l c=() all=("${APP_UNITS[@]}") any=0
  if [[ $APP_OS == freebsd ]]; then w=rc:tincd_flags; else w=/etc/default/tinc:EXTRA; fi
  app_arg_drop "$w" --bypass-security "it switched encryption and logins off"
  app_commit done="no switches that turn protection off"
  for f in "$APP_ETC"/tinc/tinc.conf "$APP_ETC"/tinc/*/tinc.conf; do
    [[ -f $f ]] || continue; any=1; d=${f%/*}; net=${d##*/}
    [[ $APP_OS == linux ]] && { APP_UNIT=tinc@$net; APP_UNITS=("$APP_UNIT"); app_arg_drop unit --bypass-security "it switched encryption and logins off"; }
    # This machine's own hosts file is read too. A node tells the others how to encrypt what they send to it, so it can choose alone.
    c=("$f"); for n in "$d"/conf.d/*.conf; do [[ -f $n ]] && c+=("$n"); done
    me=$(tinc_name "${c[@]}")
    app_layers "$f" "$d"/conf.d/*.conf ${me:+"$d/hosts/$me"}
    app_set eq @ Cipher aes-256-cbc "no or a broken encryption" ok='!~^(none|null|bf|blowfish|des|rc2|rc4|cast|idea|seed)' unset=ok
    app_set eq @ Digest sha256 "packets were not or weakly checked" ok='!~^(none|null|md[245])' unset=ok
    app_set eq @ MACLength 4 "packets were not checked" ok='>=4' unset=ok
    vpn_hooks "$f" "$d" < <(awk '/^[ \t]*[Pp][Rr][Oo][Xx][Yy][ \t=]+exec[ \t]/ { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); c = t; sub(/^.*exec[ \t]+/, "", c); print "Proxy\037" c "\037" t }' "$f")
    if grep -qiE '^[[:space:]]*PrivateKey[[:space:]=]' "$f"; then vpn_private "$f" "the private key is in it"; else app_nowrite "$f" "root's tinc reads it"; fi
    x=$(app_get eq "$f" PrivateKeyFile) && x=$(vpn_abs "$d" "$x") || x=$d/rsa_key.priv
    for n in "$x" "$d"/*.priv; do [[ -f $n ]] && vpn_private "$n" "this machine's private key"; done
    n=$([[ -f $x ]] && vpn_bits rsa "$x"); [[ -n $n ]] && (( n < 2048 )) && report "$APP_TITLE: the key $x has only $n bits - make a new one (tincd -n $net -K4096) and give the new hosts file to every other node"
    for n in "$d"/hosts/*; do [[ -f $n ]] && app_nowrite "$n" "decides who may connect"; done
    # Scripts run as root: one that anybody can change, or a planted line in it.
    for n in "$d"/{tinc,host,subnet}-{up,down} "$d"/hosts/*-{up,down}; do
      [[ -f $n ]] || continue; app_nowrite "$n" "tinc runs it as root"
      while IFS= read -r l; do l=$(vpn_trim "$l"); [[ -z $l || $l == \#* ]] && continue; vpn_hook "$l" "$d"
        [[ $REPLY == bad ]] && app_edit "$n" "a line that runs $VPN_PROG is off" vpn_off_line "$l"; done <"$n"
    done
    app_commit done="$f: packets encrypted and checked, keys private"
  done
  APP_UNITS=("${all[@]}")
  (( any )) || report "$APP_TITLE: no settings file found"
}
