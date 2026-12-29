#!/usr/bin/env bash
# lib/apps/bsd-net.sh - server programs that 50-services.sh and 110-apps-desktop.sh harden on Linux only, here for FreeBSD
# with the same rules (the ..._stream functions of lib/common.sh) and the same options; and two that had nothing yet on
# either system (nsca, nghttpx). Paths, accounts and rc.conf names are those of the FreeBSD ports.
#   munin-node  sysutils/munin-node     MUNIN_FIX, MUNIN_ALLOW, MUNIN_TIMEOUT ...
#   netdata     net-mgmt/netdata        NETDATA_FIX, NETDATA_ALLOW, NETDATA_STREAM_KEYS
#   nrpe        net-mgmt/nrpe           NRPE_FIX, NRPE_ALLOWED_HOSTS, NRPE_ARGS
#   nsca        net-mgmt/nsca           NSCA_FIX, NSCA_PASSWORD, NSCA_DECRYPTION (Linux too)
#   freeradius  net/freeradius3         RADIUS_FIX, RADIUS_CLIENT_SECRETS
#   tac_plus    net/tac_plus4           TACPLUS_FIX: its account and logs (freebsd/50-services.sh corrects tac_plus.conf)
#   fail2ban    security/py-fail2ban    F2B_FIX, F2B_IGNOREIP, F2B_DESTEMAIL, F2B_IGNORECOMMAND
#   ser2net     comms/ser2net           SER2NET_FIX, SER2NET_PORTS
#   hitch       security/hitch          HITCH_FIX
#   nghttpx     www/nghttp2             NGHTTPX_FIX, NGHTTPX_PROXY, NGHTTPX_API_REMOTE (Linux too)
#   firebird    databases/firebird*     FIREBIRD_FIX, FIREBIRD_DB_DIRS, FIREBIRD_SYSDBA_PASSWORD
#   vsftpd      ftp/vsftpd              VSFTPD_HARDEN, VSFTPD_USER_ROOTS: what freebsd/110-apps-desktop.sh leaves

# ---------- shared by all of them ----------
bsdnet_rc() { # VAR DEFAULT -> what rc.conf gives VAR, else DEFAULT
  local v=""; [[ $APP_OS == freebsd ]] && v=$(_app_rc_get "$1" 2>/dev/null); printf '%s\n' "${v:-$2}"; }

# bsdnet_close PATH BITS "why": takes the permission BITS (octal) away from a folder, a log or a database. app_secret is for
# settings files only: it copies the file, and putting back an old copy would undo what a running server wrote since.
bsdnet_bits() { # BITS SIGN -> the words chmod wants: 26 - gives "g-w,o-rw"
  local n=$((8#$1)) w=""
  (( n & 8#070 )) && { w+="g$2"; (( n & 8#040 )) && w+=r; (( n & 8#020 )) && w+=w; (( n & 8#010 )) && w+=x; w+=,; }
  (( n & 8#007 )) && { w+="o$2"; (( n & 4 )) && w+=r; (( n & 2 )) && w+=w; (( n & 1 )) && w+=x; }
  echo "${w%,}"
}
bsdnet_shut()   { chmod "$(bsdnet_bits "$2" -)" "$1"; }
bsdnet_reopen() { chmod "$(bsdnet_bits "$2" +)" "$1"; }
bsdnet_close() {
  local r m b; r=$(_app_real "$1"); [[ -e $r ]] && ! is_protected_path "$r" || return 0
  [[ -d $r ]] && _app_shared "$r" && return 0
  m=$(_app_fmode "$r"); b=$(( 8#${m:-0} & 8#$2 )); (( b )) || return 0
  app_do "$r: mode $m, $(bsdnet_bits "$(printf %o $b)" -) ($3)" bsdnet_shut bsdnet_reopen "$r" "$(printf %o $b)"
}
# bsdnet_home DIR ACCOUNT "why" [1: root's files go to ACCOUNT in this run]: others out of a folder, but only when ACCOUNT gets
# in as its owner or through its group.
bsdnet_home() {
  local r; r=$(_app_real "$1"); [[ -d $r ]] || return 0
  if [[ $(_app_fowner "$r") == "$2" || ( ${4:-0} == 1 && $(_app_fowner "$r") == root ) || $(_app_fgroup "$r") == "$(id -gn "$2" 2>/dev/null)" ]]; then bsdnet_close "$r" 27 "$3"; else bsdnet_close "$r" 22 "$3"; fi
}

# bsdnet_gone FILE "why": a file or link away (a copy stays in the backup folder); back again when the service does not come up.
bsdnet_take() { backup_file "$1" || return 1; [[ -L $1 ]] && echo "$1 was a link to $(readlink "$1")"; mv "$1" "$2"; }
bsdnet_give() { [[ -e $2 || -L $2 ]] && mv "$2" "$1"; return 0; }
bsdnet_gone() { is_protected_path "$1" || app_do "$1 taken out ($2)" bsdnet_take bsdnet_give "$1" "$_APP_T/gone$(tr / _ <<<"$1")"; }
# bsdnet_bad FILE [COMMAND]: why a program from no package looks like a backdoor. That others can change it is none: it may be the
# business's own, and app_nowrite closes it.
bsdnet_bad() {
  local w; w=$(prog_bad_why "$@")
  if [[ $w == "others can write to it" ]]; then w=""; LC_ALL=C grep -Iq . "$1" && grep -Eq "$LISTEN_RE|$DECSH_SURE_RE" "$1" && w="it opens a listener or a shell, or runs decoded text"; fi
  printf '%s' "$w"
}
# bsdnet_helper FILE "what it is": a program from no package that the server starts. One that looks like a backdoor goes; any
# other may be the business's own, so it is named, and only root may change it.
bsdnet_helper() {
  local why; [[ -f $1 ]] && ! is_protected_path "$(_app_real "$1")" || return 0
  is_pkg_file "$(_app_real "$1")" && return 0
  why=$(bsdnet_bad "$1"); if [[ -n $why ]]; then bsdnet_gone "$1" "$2 from no package: $why"; return 0; fi
  report "$APP_TITLE: $1 is $2 from no package - read it, and take it out unless the README wants it"
  app_nowrite "$1" "the server runs it"
}

# bsdnet_key FILE ACCOUNT MINE...: a private key closed to everybody but ACCOUNT (root: the server opens it while it is still
# root), unless another program's settings (outside of MINE, this program's own files and folders) name it too.
bsdnet_key() {
  local f=$1 a=$2 m o x dirs=(); shift 2; [[ -f $f ]] || return 0
  m=$(_app_fmode "$(_app_real "$f")"); (( 8#${m:-0} & 8#027 )) || return 0
  for x in /etc/* "$APP_ETC"/*; do in_list "$x" "$@" || dirs+=("$x"); done
  o=$(key_other_config "$f" "${dirs[@]}"); [[ -n $o || ! -L $f ]] || o=$(key_other_config "$(_app_real "$f")" "${dirs[@]}")
  if [[ -n $o ]]; then report "$APP_TITLE: $f (private key) is mode $m; $o uses it too - close it by hand (chmod 640) once that program can still read it"
  else app_secret "$f" "$a" "a private key"; fi
}

# bsdnet_kv_ok FILE...: a settings file these programs can read: every line "name=value", neither part empty. They stop at any
# other line, so without this test a service that still runs with older settings would be restarted into a broken file.
bsdnet_kv_ok() { ! LC_ALL=C grep -nvE '^[[:space:]]*(#|$)|^[[:space:]]*[^=[:space:]][^=]*=.*[^[:space:]]' "$@" /dev/null; }

# ---------- munin-node ----------
# The port's paths: sysutils/munin-node pkg-plist and munin-common/munin.mk (/usr/local/etc/munin, plugin-conf.d, state in /var/munin).
# MUNIN_ALLOW: the README's munin server(s); any other allow line than theirs and this machine's goes, theirs are added.
app_opt_list MUNIN_ALLOW
app_opt MUNIN_TIMEOUT "60"
app_opt MUNIN_GLOBAL_TIMEOUT "900"
app_opt MUNIN_LOG_LEVEL "4"
app_opt MUNIN_DF_WARNING "92"
app_opt MUNIN_DF_CRITICAL "98"
app_register munin-node "munin-node" have="munin-node" rc="munin-node" names="munin" switch=MUNIN_FIX run=bsdnet_munin os=freebsd

bsdnet_munin_ok() { # file: read by munin itself (true when its Perl modules cannot be loaded)
  perl -MMunin::Node::Config -e 1 >/dev/null 2>&1 || return 0
  perl -MMunin::Node::Config -e 'Munin::Node::Config->instance->parse_config_from_file(shift)' "$1"
}
bsdnet_munin() {
  local conf d f t
  munin_allow_valid "$APP_TITLE"
  conf=$(app_file "$(bsdnet_rc munin_node_config "$APP_ETC/munin/munin-node.conf")" "$APP_ETC/munin/munin-node.conf") || { report "$APP_TITLE: no settings file found"; return; }
  d=${conf%/*}
  app_edit "$conf" "only known addresses may ask, the package's (or the README's) time limits" munin_node_conf_stream
  if ! grep -q '^cidr_allow 10\.0\.0\.0/8' "$conf" && grep -q '^cidr_allow 10\.0\.0\.0/8' "$(_app_now "$conf")"; then
    end_warn "$APP_TITLE: it answered every address; now this machine and the private networks - set MUNIN_ALLOW to the README's munin server"
  elif (( ${#MUNIN_ALLOW[@]} == 0 )); then info "$APP_TITLE: MUNIN_ALLOW names the README's munin server(s); now: $(grep -E '^[[:space:]]*(cidr_)?allow[[:space:]]' "$(_app_now "$conf")" | awk '{ $1 = ""; print }' | paste -sd, -)"; fi
  app_set sp "$conf" log_file /var/log/munin/munin-node.log "nothing was logged" ok='!~^/dev/null$' unset=ok
  app_nowrite "$conf" "it says who may ask"
  for f in "$d"/plugin-conf.d/*; do
    [[ -f $f ]] || continue
    app_edit "$f" "not every plugin as root, no program from no package in front of one, disk warnings in time" munin_plugin_conf_stream
    app_secret "$f" munin "plugin settings can hold database passwords"
  done
  for f in "$d"/plugins/*; do   # what is there is run, as root when its settings say so, each time the server asks
    [[ -e $f || -L $f ]] || continue
    readme_kept_say "$f" && continue   # the README names the plug-in (a README_SETTINGS FILE, a keep list): it stays
    t=$(readlink -f "$f" 2>/dev/null); [[ -n $t && -e $t ]] && is_pkg_file "$t" && continue
    bsdnet_gone "$f" "a plugin from no package$([[ -L $f ]] && echo ", a link to $(readlink "$f")")"
  done
  bsdnet_close "$d" 22 "only root adds settings"; bsdnet_close "$d/plugins" 22 "only root adds plugins"; bsdnet_close "$d/plugin-conf.d" 27 "passwords can be in it"
  for f in /var/munin /var/munin/plugin-state /var/spool/munin /var/log/munin; do bsdnet_close "$f" 2 "only the monitoring writes there"; done
  app_commit check="bsdnet_munin_ok $(printf %q "$conf")" done="known addresses only, packaged plugins, not all as root, plugin settings private"
}

# ---------- netdata ----------
# net-mgmt/netdata: settings in /usr/local/etc/netdata, the package's own ones in /usr/local/lib/netdata/conf.d (read when the
# first has no such file), plugins in /usr/local/libexec/netdata/plugins.d, account netdata.
app_opt NETDATA_ALLOW ""
app_opt_list NETDATA_STREAM_KEYS
app_register netdata "netdata" have="netdata" rc="netdata" run=bsdnet_netdata os=freebsd

bsdnet_netdata() {
  local d=$APP_ETC/netdata s=/usr/local/lib/netdata/conf.d conf f k n own=0 dirs=(/var/cache/netdata /var/db/netdata /var/log/netdata)
  conf=$(app_file "$(bsdnet_rc netdata_conf "$d/netdata.conf")" "$d/netdata.conf") || { report "$APP_TITLE: no settings file found"; return; }
  app_together
  if [[ $(app_get ini "$conf" '[global]run as user') == root || $(app_get ini "$conf" '[web]run as user') == root ]]; then
    own=1; app_do "files root wrote in ${dirs[*]} go to netdata" _app_chown - netdata "${dirs[@]}"; fi
  app_edit "$conf" "own account, not open to every address, management from this machine only, the package's plugin folders" netdata_conf_stream
  app_apart
  [[ $(bsdnet_rc netdata_user netdata) == root ]] && own=1
  app_user netdata "a monitor needs no root rights" own="${dirs[*]}"
  for n in logs global; do
    for k in access health daemon collector error 'access log' 'health log' 'error log'; do app_drop ini "$conf" "[$n]$k" "nothing was logged" if='^(none|off|/dev/null)$'; done
    app_drop ini "$conf" "[$n]debug flags" "no debug log" if='[1-9a-f]'
  done
  app_set ini "$conf" '[web]tls version' 1.3 "it names the newest version offered: only old TLS was" ok='~^1[.][23]$' unset=ok
  app_drop ini "$conf" '[web]tls ciphers' "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|enull|null|anull|adh|exp|export|low|rc4|des|3des|md5)(:|$)|seclevel=0'
  f=$(app_get ini "$conf" '[web]ssl key') || f=$d/ssl/key.pem; bsdnet_key "$f" netdata "$d"
  for f in "$d"/health.d/*.conf; do app_edit "$f" "no alarm program from no package" netdata_health_stream; done
  app_secret "$conf" netdata "only for the monitor"
  for n in "stream.conf netdata_stream_stream" "health_alarm_notify.conf netdata_notify_stream" "exporting.conf cat"; do
    for f in "$d/${n% *}" "$s/${n% *}"; do
      [[ -f $f ]] || continue
      [[ $n == *cat ]] || app_edit "$f" "$([[ $n == stream* ]] && echo "no metrics from strangers (NETDATA_STREAM_KEYS)" || echo "no alert program from no package")" "${n#* }"
      app_secret "$f" netdata "keys and passwords can be in it"
    done
  done
  f=$(app_file "$d/stream.conf" "$s/stream.conf") && [[ $(app_get ini "$f" '[stream]enabled') == yes ]] && report "$APP_TITLE: it sends its metrics to $(app_get ini "$f" '[stream]destination') ($f) - right only when the README names that server"
  f=$(app_file "$d/exporting.conf" "$s/exporting.conf") && [[ $(app_get ini "$f" '[exporting:global]enabled') == yes ]] && report "$APP_TITLE: it exports its metrics ($f) - right only when the README names that server"
  [[ $(app_get ini "$conf" '[registry]enabled') == yes ]] && report "$APP_TITLE: it keeps the registry for other machines ([registry] in $conf) - right only when the README says so"
  [[ -s /var/db/netdata/cloud.d/claimed_id ]] && report "$APP_TITLE: this machine is connected to Netdata Cloud (/var/db/netdata/cloud.d) - right only when the README says so"
  for f in "$d"/custom-plugins.d/* /usr/local/libexec/netdata/plugins.d/*; do bsdnet_helper "$f" "a netdata plugin"; done
  bsdnet_home "$d" netdata "only root and the monitor"; bsdnet_home "$d/custom-plugins.d" netdata "what is put there is run"; bsdnet_close "$s" 22 "only root changes settings"
  for f in "${dirs[@]}"; do bsdnet_home "$f" netdata "only the monitor" $own; done
  app_commit wait=40 done="own account, not open to every address, management local, stock plugins, no streams from strangers"
}

# ---------- NRPE ----------
# net-mgmt/nrpe: /usr/local/etc/nrpe.cfg (nrpe_configfile in rc.conf), account nagios, plugins in /usr/local/libexec/nagios.
app_opt_list NRPE_ALLOWED_HOSTS
app_opt NRPE_ARGS "no"
app_register nrpe "NRPE" have="nrpe" rc="nrpe nrpe3 nrpe2" names="nagios-nrpe-server nagios-nrpe nrpe-server nrpe4 nagios-remote-plugin-executor" run=bsdnet_nrpe os=freebsd

bsdnet_nrpe_files() { # main file -> it and the files it includes
  local q=("$1") f x seen=" "
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue; seen+="$f "; echo "$f"
    while IFS= read -r x; do if [[ -d $x ]]; then while IFS= read -r x; do q+=("$x"); done < <(find -L "$x" -type f -name '*.cfg' | LC_ALL=C sort); else q+=("$x"); fi
    done < <(sed -nE 's/^[[:space:]]*include(_file|_dir)?[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\2/p' "$f")
  done
}
bsdnet_nrpe() {
  local conf f k v w why bad="" own="" files=()
  conf=$(app_file "$(bsdnet_rc nrpe_configfile "$APP_ETC/nrpe.cfg")" "$APP_ETC/nrpe.cfg" "$APP_ETC/nagios/nrpe.cfg") || { report "$APP_TITLE: no settings file found"; return; }
  mapfile -t files < <(bsdnet_nrpe_files "$conf"); app_layers "${files[@]}"
  while IFS=$'\t' read -r k v; do
    why=$(prog_bad_why /nonexistent "$v"); f=""
    for w in $v; do [[ $w == /* && -f $w ]] || continue; is_pkg_file "$w" && continue; f=$w; [[ -n $why ]] || why=$(bsdnet_bad "$w" "$v"); done
    if [[ -n $why ]]; then bad+="$k"$'\n'; elif [[ -n $f ]]; then own+=" $k: $f;"; app_nowrite "$f" "NRPE runs it"; fi
  done < <(sed -nE 's/^[[:space:]]*(command\[[^]]*\])[[:space:]]*=[[:space:]]*(.*)$/\1'$'\t''\2/p' "${files[@]}")
  [[ -n $own ]] && report "$APP_TITLE: these commands run programs from no package - read them:${own%;}"
  if grep -hsE '^[[:space:]]*allowed_hosts[[:space:]]*=' "${files[@]}" | grep -qE '(=|,)[[:space:]]*(0\.0\.0\.0|::0?|\*)?(/0+)?[[:space:]]*(,|$)' || ! app_get eq @ allowed_hosts >/dev/null; then
    (( ${#NRPE_ALLOWED_HOSTS[@]} )) || end_warn "$APP_TITLE: it answered every address; now this machine and the private networks (10/8, 172.16/12, 192.168/16) - set NRPE_ALLOWED_HOSTS to the README's monitoring server"
  elif (( ${#NRPE_ALLOWED_HOSTS[@]} == 0 )); then report "$APP_TITLE: it answers $(app_get eq @ allowed_hosts); set NRPE_ALLOWED_HOSTS to the README's monitoring server(s)"; fi
  if ! app_get eq @ allowed_hosts >/dev/null; then v="${NRPE_ALLOWED_HOSTS[*]:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}"; app_set eq "$conf" allowed_hosts "127.0.0.1,::1,${v// /,}" "without this line every address may ask"; fi
  for f in "${files[@]}"; do
    app_edit "$f" "no caller arguments, no \$(...), TLS 1.2 and newer, only the monitoring server, not root, logged" nrpe_cfg_stream "$([[ $f == "$conf" ]] && echo 1 || echo 0)" yes "$bad"
    # a check's own password on its command line
    if grep -qiE '^[^#]*(password|passwd|--pass)[ =]' "$f"; then app_secret "$f" nagios "a check's password is in it"; else app_nowrite "$f" "it says what is run for others"; fi
    [[ $f == "$conf" || ${f%/*} == "${conf%/*}" ]] || bsdnet_close "${f%/*}" 22 "each file there is read"
  done
  # Without these lines it would be root, and NRPE does not start as root.
  if id nagios >/dev/null 2>&1 && [[ $(bsdnet_rc nrpe_user root) == root ]]; then
    app_get eq @ nrpe_user >/dev/null || app_set eq "$conf" nrpe_user nagios "without an account NRPE does not start"
    app_get eq @ nrpe_group >/dev/null || app_set eq "$conf" nrpe_group "$(id -gn nagios)" "nor with root's group"; fi
  app_drop eq @ log_file "the log went nowhere" if='^/dev/null$'
  app_drop eq @ nasty_metachars "a caller's words could hold signs the shell obeys" if='^[^|]*$|^[^;]*$|^[^&]*$|^[^`]*$'
  v=$(app_get eq @ ssl_privatekey_file) && bsdnet_key "$v" nagios "${files[@]}"
  # A cipher list with ADH stays: without a certificate of its own NRPE has nothing else to encrypt with.
  app_drop eq @ ssl_cipher_list "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(enull|null|exp|export|low|rc4|des)(:|$)'
  [[ -n $(app_get eq @ command_prefix) ]] && report "$APP_TITLE: every command runs through '$(app_get eq @ command_prefix)' (command_prefix) - with sudo that means as root; take it out unless the checks need it"
  app_user nagios "the checks need no root rights"
  app_arg_drop rc:nrpe_flags "-n|--no-ssl" "answers without encryption"
  app_commit check="bsdnet_kv_ok$(printf ' %q' "${files[@]}")" done="no caller arguments, TLS 1.2 and newer, only listed hosts, not root, files closed to others"
}

# ---------- NSCA ----------
# net-mgmt/nsca: /usr/local/etc/nagios/nsca.cfg (nsca_configfile in rc.conf); Debian and Ubuntu: /etc/nsca.cfg. Password and
# method must be the same in every client's send_nsca.cfg, so they only change to the README's values.
app_opt NSCA_PASSWORD ""
app_opt NSCA_DECRYPTION ""     # number of the method, e.g. 16 (AES-256 sized Rijndael) or 3 (3DES)
app_register nsca "NSCA" have="nsca" unit="nsca" rc="nsca" names="nagios-nsca nsca-server" run=bsdnet_nsca

# NSCA takes the value with the blanks in front of it: "nsca_user = nagios" is no account, and it does not start.
bsdnet_nsca_conf() { # file keys("a|b")
  sed -E "s/^[[:space:]]*($2)[[:space:]]*=[[:space:]]*([^[:space:]])/\\1=\\2/" "$1"; }
bsdnet_nsca() {
  local conf f v acct=nagios
  conf=$(app_file "$(bsdnet_rc nsca_configfile "$APP_ETC/nagios/nsca.cfg")" "$APP_ETC/nagios/nsca.cfg" "$APP_ETC/nsca.cfg") || { report "$APP_TITLE: no settings file found"; return; }
  if id "$acct" >/dev/null 2>&1; then
    app_set eq "$conf" nsca_user "$acct" "takes results from the network, so not as root" ok='!~^(root|0)?$'
    app_set eq "$conf" nsca_group "$(id -gn "$acct")" "nor in root's group" ok='!~^(root|wheel|0)?$'
    app_user "$acct" "takes results from the network, so not as root"
    app_secret "$conf" "$acct" "the password is in it"
  else report "$APP_TITLE: there is no account $acct here - make one and name it as nsca_user in $conf"; app_secret "$conf" root "the password is in it"; fi
  v="nsca_user|nsca_group|debug|max_packet_age|append_to_file"; [[ -n $NSCA_PASSWORD ]] && v+="|password"
  app_edit "$conf" "a blank behind the = belongs to the value" bsdnet_nsca_conf "$v"
  app_set eq "$conf" debug 0 "no debug output" unset=ok
  app_set eq "$conf" max_packet_age 30 "a recorded message cannot be sent again later" ok='~^0*[1-9]' unset=ok
  app_set eq "$conf" append_to_file 0 "it writes to Nagios's pipe only" unset=ok
  if [[ -n $NSCA_PASSWORD ]]; then app_set eq "$conf" password "$NSCA_PASSWORD" "NSCA_PASSWORD (the clients need the same one)" secret
  else v=$(app_get eq "$conf" password) || v=""
    app_weak_password "$v" nsca nagios && report "$APP_TITLE: ${v:+a weak password}$([[ -n $v ]] || echo "no password") in $conf - anybody can report results; set NSCA_PASSWORD and the same one in each client's send_nsca.cfg"; fi
  v=$(app_get eq "$conf" decryption_method) || v=1
  if [[ $NSCA_DECRYPTION =~ ^([2-9]|1[0-9]|2[0-6])$ ]]; then app_set eq "$conf" decryption_method "$NSCA_DECRYPTION" "NSCA_DECRYPTION (the clients need the same one)"
  else
    [[ -n $NSCA_DECRYPTION ]] && report "$APP_TITLE: NSCA_DECRYPTION '$NSCA_DECRYPTION' is not a number from 2 to 26 - not used"
    [[ $v =~ ^0*[01]$ ]] && report "$APP_TITLE: decryption_method $v in $conf hides nothing (0 none, 1 XOR) - set NSCA_DECRYPTION (16 is the strongest) and the same method in each client's send_nsca.cfg"
  fi
  [[ -n $(app_get eq "$conf" server_address) ]] || info "$APP_TITLE: it listens on every address (server_address in $conf); let only the README's clients through the firewall"
  for f in "$APP_ETC/nagios/send_nsca.cfg" "$APP_ETC/send_nsca.cfg"; do [[ -f $f ]] && (( 8#$(_app_fmode "$f") & 8#004 )) && ! app_weak_password "$(app_get eq "$f" password)" &&
    report "$APP_TITLE: everyone on this machine can read the password in $f - chmod 640, with the group of the account that runs send_nsca"; done
  app_commit check="bsdnet_kv_ok $(printf %q "$conf")" done="not root, settings private, old messages refused, no debug output"
}

# ---------- FreeRADIUS ----------
# net/freeradius3: /usr/local/etc/raddb (or -d in radiusd_flags), account freeradius (pkg-install gives it the folder), log
# /var/log/radius.log, /var/log/radacct. RADIUS_CLIENT_SECRETS: the README's secrets, "client-name=secret", as in clients.conf.
app_opt_list RADIUS_CLIENT_SECRETS
app_register freeradius "FreeRADIUS" have="radiusd" rc="radiusd" names="radiusd radius freeradius3" switch=RADIUS_FIX run=bsdnet_radius os=freebsd

bsdnet_radius_conf() { # file account: on top of radiusd_conf_stream not as root, no memory dumps, no name lookups
  radiusd_conf_stream "$1" | WHO=$2 awk '
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]*(#.*)?$/, "", v); gsub(/"/, "", v); i = $0; sub(/[^ \t].*/, "", i) }
    k ~ /^(user|group)$/ && v ~ /^(root|wheel|0)$/ { print i k " = " ENVIRON["WHO"]; next }
    k ~ /^(allow_core_dumps|hostname_lookups)$/ && v ~ /^(yes|on|true|1)$/ { print i k " = no"; next }
    { print }'
}
bsdnet_radius_eap() { # file: with radius_eap_stream the highest TLS version must not be below the lowest
  radius_eap_stream "$1" | awk '
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]*(#.*)?$/, "", v); gsub(/"/, "", v); i = $0; sub(/[^ \t].*/, "", i) }
    k == "tls_max_version" && v ~ /^1(\.[01])?$/ { print i "tls_max_version = \"1.2\""; next }
    k ~ /^disable_tlsv1(_1)?$/ && v == "no" { print i k " = yes"; next }
    k == "cipher_list" && toupper(v) ~ /(^|:)[+]?(ALL|ENULL|NULL|ANULL|ADH|EXP|EXPORT|LOW|RC4|DES)(:|$)|SECLEVEL=0/ { print i "cipher_list = \"DEFAULT\""; next }
    { print }'
}
bsdnet_radius_clients() { # file -> "name<TAB>address<TAB>secret<TAB>require_message_authenticator" for each client block
  awk 'function val(l,   q, i, c, o) { sub(/^[^=]*=[ \t]*/, "", l); q = substr(l, 1, 1)
      if (q != "\"" && q != "\047") { sub(/[ \t\r]*(#.*)?$/, "", l); return l }
      for (i = 2; i <= length(l); i++) { c = substr(l, i, 1); if (c == q) break; if (c == "\\" && substr(l, i + 1, 1) == q) { i++; c = q } o = o c } return o }
    { t = $0; sub(/^[ \t]+/, "", t) } t ~ /^#/ { next }
    !c && t ~ /^client[ \t]+[^ \t{]+/ { c = 1; d = 0; n = t; sub(/^client[ \t]+/, "", n); sub(/[ \t{].*/, "", n); gsub(/"/, "", n); a = n; s = m = "" }
    c { if (d == 1 && t ~ /^(ipaddr|ipv4addr|ipv6addr)[ \t]*=/) a = val(t); if (d == 1 && t ~ /^secret[ \t]*=/) s = val(t); if (d == 1 && t ~ /^require_message_authenticator[ \t]*=/) m = val(t)
        o = t; if (o ~ /^secret[ \t]*=/) o = ""; x = gsub(/{/, "", o); y = gsub(/}/, "", o); d += x - y; if (y && d <= 0) { print n "\t" a "\t" s "\t" m; c = 0 } }' "$1"
}
bsdnet_radius_secret() { # file name secret: the secret of one client block
  # radiusd reads "${x}" between double quotes as a setting of that name, and nothing between single ones
  local w=\"${3//\"/\\\"}\"; [[ $3 == *[\"\$]* && $3 != *\'* ]] && w=\'$3\'
  WN=$2 WS=$w awk '{ t = $0; sub(/^[ \t]+/, "", t) } t ~ /^#/ { print; next }
    !c && t ~ /^client[ \t]+[^ \t{]+/ { n = t; sub(/^client[ \t]+/, "", n); sub(/[ \t{].*/, "", n); gsub(/"/, "", n); c = 1; d = 0 }
    c { if (d == 1 && n == ENVIRON["WN"] && t ~ /^secret[ \t]*=/) { i = $0; sub(/=.*/, "= ", i); $0 = i ENVIRON["WS"] }
        o = $0; if (o ~ /^[ \t]*secret[ \t]*=/) o = ""; gsub(/"[^"]*"/, "", o); x = gsub(/{/, "", o); y = gsub(/}/, "", o); d += x - y; if (y && d <= 0) c = 0 }
    { print }' "$1"
}
bsdnet_radius_off() { BAD=$'\n'"$2"$'\n' awk '{ t = $0; sub(/^[ \t]+/, "", t) } index(ENVIRON["BAD"], "\n" t "\n") { print "# disabled by cp scripts (looks like a backdoor): " $0; next } { print }' "$1"; }
bsdnet_radius() {
  local d acct=freeradius f n a s m w l e why bad own=0 users=() dirs=() weak="" plain="" chk
  d=$(app_arg_get rc:radiusd_flags -d) || d=""; [[ -f $d/radiusd.conf ]] || d=$APP_ETC/raddb
  [[ -f $d/radiusd.conf ]] || { report "$APP_TITLE: no radiusd.conf in $d"; return; }
  # The account the settings name is right when it is one of its own, and it must go on reading its files.
  s=$(app_get eq "$d/radiusd.conf" user) || s=""; if [[ -n $s && $s != root && $s != 0 ]] && id "$s" >/dev/null 2>&1; then acct=$s; fi
  id "$acct" >/dev/null 2>&1 || acct=""
  if [[ -z $acct || $acct == root ]]; then report "$APP_TITLE: there is no account freeradius for it here - make one, give it $d and name it as user and group in $d/radiusd.conf"; acct=root; fi
  dirs=("$d" /var/log/radacct /var/run/radiusd /var/log/radius.log /var/log/radutmp /var/log/radwtmp)
  if [[ $acct != root ]] && s=$(app_get eq "$d/radiusd.conf" user) && [[ $s == root || $s == 0 ]]; then own=1; app_together; app_do "files root owns in $d and its logs go to $acct" _app_chown - "$acct" "${dirs[@]}"; fi
  [[ $acct != root && $(bsdnet_rc radiusd_user "$acct") == root ]] && own=1
  [[ $acct != root ]] && ! app_get eq "$d/radiusd.conf" user >/dev/null && ! bsdnet_rc radiusd_user "" | grep -q . &&
    report "$APP_TITLE: no user line in $d/radiusd.conf, so it runs as root - set user = $acct and group = $acct in its security { } part and give that account $d"
  app_edit "$d/radiusd.conf" "not root, log-ins recorded without their passwords, a pause after a wrong one, limits kept" bsdnet_radius_conf "$acct"
  app_apart
  app_user "$acct" "not as root" own="${dirs[*]}"
  for f in "$d/mods-enabled/eap" "$d/mods-available/eap"; do app_edit "$f" "TLS 1.2 or newer, strong ciphers" bsdnet_radius_eap; done

  mapfile -t users < <(for f in "$d/users" "$d/mods-config/files/authorize"; do [[ -f $f ]] && radius_users_files "$f"; done | sort -u)
  for f in "${users[@]}"; do app_edit "$f" "nobody gets in without a password" radius_users_stream; app_secret "$f" "$acct" "passwords are in it"; done
  while IFS= read -r l; do report "$APP_TITLE: this lets in without a password: $l - it stays; check the condition against the README"; done < <(radius_users_open "${users[@]}")
  while IFS= read -r l; do [[ -n $l ]] && plain+=" $l"; done < <(cat "${users[@]}" /dev/null | awk '/^[^# \t]/ && /Cleartext-Password/ { print $1 }')
  [[ -n $plain ]] && report "$APP_TITLE: accounts with their password in the users list (check them against the README):$plain"

  while IFS=$'\t' read -r n a s m; do
    for e in "${RADIUS_CLIENT_SECRETS[@]}"; do [[ ${e%%=*} == "$n" && $s != "${e#*=}" ]] || continue
      s=${e#*=}; app_edit "$d/clients.conf" "RADIUS_CLIENT_SECRETS: the README's secret for '$n' (the device needs the same one)" bsdnet_radius_secret "$n" "$s"; done
    app_weak_password "$s" "$n" testing123 radius && weak+=" $n ($a)"
    case $a in '*'|0.0.0.0/0|0.0.0.0|::/0|::) report "$APP_TITLE: client '$n' in $d/clients.conf stands for every address - name the README's devices or their network" ;; esac
    [[ $a == 127.* || $a == ::1 || $a == localhost || $m == yes ]] || info "$APP_TITLE: client '$n': require_message_authenticator = yes protects against forged answers, when the device sends that attribute"
  done < <(bsdnet_radius_clients "$d/clients.conf" 2>/dev/null)
  for e in "${RADIUS_CLIENT_SECRETS[@]}"; do bsdnet_radius_clients "$d/clients.conf" 2>/dev/null | cut -f1 | grep -qxF -- "${e%%=*}" ||
    report "$APP_TITLE: RADIUS_CLIENT_SECRETS names '${e%%=*}', but $d/clients.conf has no client of that name - its secret was not set"; done
  [[ -n $weak ]] && report "$APP_TITLE: clients with a default or short secret:$weak - set RADIUS_CLIENT_SECRETS=(\"name=secret\") and the same secret in the device"

  while IFS= read -r l; do a=${l##* }; [[ $a == 127.* || $a == ::1 || $a == localhost ]] || report "$APP_TITLE: it hands requests on to $a ($d/proxy.conf) - right only when the README names that server"
  done < <(awk '/^[ \t]*#/ { next } /^[ \t]*home_server[ \t]+[^ \t]+[ \t]*{/ { h = 1 } h && /^[ \t]*(ipaddr|ipv4addr|ipv6addr)[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*(#.*)?$/, "", v); print "to " v; h = 0 }' "$d/proxy.conf" 2>/dev/null)
  for f in "$d"/sites-enabled/*; do
    [[ -f $f ]] || continue
    grep -qE '^[[:space:]]*mode[[:space:]]*=[[:space:]]*rw' "$f" && report "$APP_TITLE: $f lets radmin change the running server (mode = rw) - ro is enough to look"
    grep -qE '^[[:space:]]*type[[:space:]]*=[[:space:]]*(control|status)' "$f" && grep -qE '^[[:space:]]*ip(v[46])?addr[[:space:]]*=[[:space:]]*("?\*|0\.0\.0\.0|::[[:space:]]*$)' "$f" && report "$APP_TITLE: $f answers status or control requests on every address - set its ipaddr to 127.0.0.1"
  done
  # Programs the modules start for each request.
  for f in "$d"/mods-enabled/* "$d"/sites-enabled/*; do
    [[ -f $f ]] || continue; bad=""
    while IFS= read -r l; do
      l=${l#"${l%%[![:space:]]*}"}; w=${l#*=}; w=${w#"${w%%[![:space:]]*}"}; w=${w#[\"\'\`]}; a=${w%%[[:space:]\"\'\`]*}
      why=$(bsdnet_bad /nonexistent "$w"); if [[ $a == /* && -f $a ]] && ! is_pkg_file "$a"; then [[ -n $why ]] || why=$(bsdnet_bad "$a" "$w"); [[ -n $why ]] || report "$APP_TITLE: $f runs $a, which is from no package - read it"; fi
      [[ -n $why ]] && bad+="$l"$'\n'
    done < <(grep -E '^[[:space:]]*(program|ntlm_auth)[[:space:]]*=' "$f")
    [[ -n $bad ]] && app_edit "$f" "a program that looks like a backdoor" bsdnet_radius_off "${bad%$'\n'}"
  done
  for f in "$d"/{radiusd,clients,proxy}.conf "$d"/mods-enabled/* "$d"/sites-enabled/* "$d"/certs/*.{key,pem,p12}; do [[ -f $f ]] && app_secret "$f" "$acct" "secrets and passwords can be in it"; done
  bsdnet_home "$d" "$acct" "secrets are in it" $own; bsdnet_home "$d/certs" "$acct" "keys are in it" $own; bsdnet_home /var/log/radacct "$acct" "who was logged in where" $own
  for f in /var/log/radius.log /var/log/radutmp /var/log/radwtmp; do bsdnet_close "$f" 27 "names, and passwords typed as names, are in it"; done
  while IFS= read -r f; do [[ -f $f && $f != "$d"/* ]] && (( 8#$(_app_fmode "$(_app_real "$f")") & 8#007 )) && report "$APP_TITLE: everyone on this machine can read the private key $f - chmod 640, with a group that $acct is in"; done < <(
    sed -nE 's/^[[:space:]]*private_key_file[[:space:]]*=[[:space:]]*"?(\/[^"[:space:]]+).*/\1/p' "$d"/mods-enabled/* "$d"/sites-enabled/* 2>/dev/null | sort -u)
  app_arg_drop rc:radiusd_flags "-X|-xx|-x" "debug output shows passwords"
  chk=$(app_file "$APP_ETC/../sbin/radiusd") || chk=radiusd
  app_commit check="$chk -C -d $(printf %q "$d")" wait=30 done="not root, log-ins recorded without passwords, TLS 1.2, nobody in without a password, secrets closed"
}

# ---------- tac_plus ----------
# net/tac_plus4: the program gives up root for tacacs by itself, unless tac_plus_flags says -U root. freebsd/50-services.sh has
# the rules for tac_plus.conf (tacplus_harden) and takes -d out of the flags; here is what it leaves.
app_register tac-plus "tac_plus" have="tac_plus" rc="tac_plus" names="tac_plus tacacs tacacs+ tacplus" switch=TACPLUS_FIX run=bsdnet_tacplus os=freebsd
bsdnet_tacplus() {
  local conf f v acct=() logs=()
  conf=$(app_file "$(bsdnet_rc tac_plus_configfile "$APP_ETC/tac_plus.conf")" "$APP_ETC/tac_plus.conf") || { report "$APP_TITLE: no settings file found"; return; }
  v=$(bsdnet_rc tac_plus_profiles ""); [[ -n $v ]] && report "$APP_TITLE: it runs with several settings files (tac_plus_profiles: $v); only $conf is reviewed - look at each tac_plus_NAME_configfile and tac_plus_NAME_flags in rc.conf"
  mapfile -t acct < <(sed -nE 's/^[[:space:]]*accounting[[:space:]]+file[[:space:]]*=[[:space:]]*"?([^"[:space:]]+).*/\1/p' "$conf")
  logs=(/var/log/tac_plus.log); v=$(app_arg_get rc:tac_plus_flags -l) && [[ $v == /* ]] && logs+=("$v")
  v=$(app_arg_get rc:tac_plus_flags -U) || v=""
  if [[ $v == root || $v == 0 ]] && id tacacs >/dev/null 2>&1; then
    app_together
    app_arg rc:tac_plus_flags -U tacacs "decides who gets into the network devices, needs no root rights"
    app_do "its logs that belong to root go to tacacs" _app_chown - tacacs "${acct[@]}" "${logs[@]}"
    app_apart
  fi
  for f in "${acct[@]}" "${logs[@]}"; do [[ -f $f ]] && bsdnet_close "$f" 37 "what was done on the devices, by whom"; done
  (( ${#acct[@]} )) || grep -qE '^[[:space:]]*accounting[[:space:]]+(syslog|=)' "$conf" || report "$APP_TITLE: what is done on the devices is not recorded - add a line like: accounting file = /var/log/tac_plus.acct (tacacs must be able to write it)"
  while IFS= read -r v; do app_weak_password "$v" tacacs cisco && { report "$APP_TITLE: a default or short key in $conf - choose a long one, the same in each device"; break; }
  done < <(sed -nE 's/^[^#]*([^[:alnum:]_]|^)key[[:space:]]*=[[:space:]]*("([^"]*)"|([^"[:space:]}]+)).*/\3\4/p' "$conf")
  grep -qE '^[^#]*(login|enable|pap|chap)[[:space:]]*=[[:space:]]*nopassword' "$conf" && report "$APP_TITLE: a user in $conf gets in without a password (nopassword) - give it a \"login = des\" one (tac_pwd)"
  grep -qE '^[[:space:]]*default[[:space:]]+authorization[[:space:]]*=[[:space:]]*permit' "$conf" && report "$APP_TITLE: users who are not in $conf may do everything (default authorization = permit) - take that line out unless the README wants it"
  app_commit check="$(app_file "$APP_ETC/../sbin/tac_plus" || echo tac_plus) -P -C $(printf %q "$conf")" done="not as root, its records closed to others"
}

# ---------- fail2ban ----------
# security/py-fail2ban: /usr/local/etc/fail2ban, database in /var/db/fail2ban, log /var/log/fail2ban.log. The rules are
# those of fail2ban_harden (lib/common.sh), which works with systemd and dpkg only; its streams do the work here too. A weak
# value in the package's own jail.conf or fail2ban.conf is overruled in jail.d or fail2ban.d, as the port asks.
app_opt_list F2B_IGNOREIP
app_opt F2B_DESTEMAIL ""
app_opt F2B_IGNORECOMMAND ""
app_register fail2ban "fail2ban" have="fail2ban-client" rc="fail2ban" names="py-fail2ban py3*-fail2ban" switch=F2B_FIX run=bsdnet_fail2ban os=freebsd

bsdnet_f2b_jails() { # the jails that run now must run afterwards too
  local l=$_APP_T/jails now j; now=$(f2b_live | sort)
  [[ -f $l ]] || { [[ -n $now ]] || return 1; printf '%s\n' "$now" >"$l"; return 0; }
  while IFS= read -r j; do [[ -z $j ]] || grep -qxF -- "$j" <<<"$now" || return 1; done <"$l"
}
bsdnet_fail2ban() {
  local d=$APP_ETC/fail2ban files=() f x k v t l sec new ssh=no stock opts sshj badc="" all why unk toks a o n lf=""
  [[ -f $d/jail.conf ]] || { report "$APP_TITLE: no settings in $d"; return; }
  is_protected_service sshd && ssh=yes
  for f in "$d"/jail.local "$d"/jail.d/*.{conf,local} "$d"/fail2ban.local "$d"/fail2ban.d/*.{conf,local}; do [[ -f $f ]] && files+=("$f"); done
  stock=$(mktemp "$_APP_T/f.XXXXXX") || return 1; f2b_opts "$d/jail.conf" >"$stock"
  opts=$(for f in "$d"/jail.conf "$d"/jail.d/*.conf "$d"/jail.local "$d"/jail.d/*.local; do [[ -f $f ]] && f2b_opts "$f"; done)
  sshj="sshd $(awk -F'\t' '$2 == "filter" { v[$1] = $3 } END { for (s in v) if (s != "DEFAULT" && v[s] ~ /^(bsd-)?sshd(-session)?([[]|$)/) printf "%s ", s }' <<<"$opts")"
  for f in "${files[@]}" "$d/jail.conf"; do
    while IFS=$'\t' read -r sec k v; do case $k in
      ignoreip) (( ${#F2B_IGNOREIP[@]} )) || for a in ${v//,/ }; do [[ $a =~ /[0-7]$ || $a =~ ^(127\.|::1$|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|fe80:|f[cd]|localhost$) ]] || report "$APP_TITLE: $f [$sec] spares $a (ignoreip) - an outside address? set F2B_IGNOREIP to the README's list"; done ;;
      destemail) l=${v//[[:space:]]/}; [[ -z $F2B_DESTEMAIL && $l == *@* && $l != *@localhost && $l != *@localhost.localdomain ]] && report "$APP_TITLE: $f [$sec] sends its reports to $l (destemail) - set F2B_DESTEMAIL to the README's address" ;;
      ignorecommand)
        v=${v//"%(fail2ban_confpath)s"/$d}; v=${v//"%(ignorecommands_dir)s"/$d/filter.d/ignorecommands}; unk=""; why=$(prog_bad_why /nonexistent "$v")
        read -ra toks <<<"$v"; for t in "${toks[@]}"; do [[ $t == /* ]] || continue; is_pkg_file "$t" && continue; unk=$t; [[ -n $why ]] || why=$(prog_bad_why "$t" "$v"); done
        if [[ -n $why ]]; then badc+="$sec"$'\n'
        elif [[ -n $unk && $F2B_IGNORECOMMAND == remove ]]; then badc+="$sec"$'\n'
        elif [[ -n $unk ]]; then report "$APP_TITLE: $f [$sec] asks $unk (from no package) whom to spare (ignorecommand) - read it; it may be the business's own, so it stays (F2B_IGNORECOMMAND=remove takes it out)"; fi ;;
    esac; done < <(f2b_opts "$f")
  done
  for f in "${files[@]}"; do
    app_edit "$f" "blocked for 10 minutes or more after 5 tries or fewer, only known addresses spared, bans kept over a restart" fail2ban_conf_stream "${F2B_IGNOREIP[*]}" "$F2B_DESTEMAIL" "$ssh" "$badc" "$stock" "ignoreip limits command destemail dbfile sshd" "$sshj"
    app_nowrite "$f" "it says whom to block, and with which command"
  done
  # The package's own files, where nothing else sets the value.
  for x in jail fail2ban; do
    all=$(for f in "${files[@]}"; do [[ $f == "$d/$x".* ]] && f2b_opts "$f"; done); o=$d/$x.d/zz-cp-hardening.local; new=$(mktemp "$_APP_T/f.XXXXXX") || return 1
    [[ -f $d/$x.conf ]] || continue; fail2ban_conf_stream "$d/$x.conf" "${F2B_IGNOREIP[*]}" "$F2B_DESTEMAIL" "$ssh" "$badc" "$stock" "ignoreip limits command destemail dbfile sshd" "$sshj" >"$new"
    while IFS=$'\t' read -r sec k v; do
      grep -qF -- "$sec"$'\t'"$k"$'\t' <<<"$all" && continue
      v=$(f2b_opts "$new" | awk -F'\t' -v s="$sec" -v k="$k" '$1 == s && $2 == k { v = $3 } END { print v }')
      app_set ini "$o" "[$sec]$k" "$v" "$d/$x.conf has a weaker value" create
    done < <(diff <(f2b_opts "$d/$x.conf") <(f2b_opts "$new") | sed -n 's/^< //p')
  done
  o=$d/jail.d/zz-cp-hardening.local
  (( ${#F2B_IGNOREIP[@]} )) && ! grep -q $'^DEFAULT\tignoreip\t' <<<"$opts" && app_set ini "$o" '[DEFAULT]ignoreip' "${F2B_IGNOREIP[*]}" "F2B_IGNOREIP" create
  # a jail with its own high maxretry that counts over [DEFAULT]'s short findtime keeps that time when [DEFAULT]'s goes up
  while IFS=$'\t' read -r sec v; do [[ -n $sec ]] && app_set ini "$o" "[$sec]findtime" "$v" "that jail's own limit on all visits stays as it was" create
  done < <(awk -F'\t' -v sshj=" $sshj " "$F2B_AWK"' $2 == "findtime" { ft[$1] = $3 } $2 == "maxretry" { mr[$1] = $3 }
    END { t = secs(ft["DEFAULT"]); if (t >= 0 && t < 600) for (s in mr) if (s != "DEFAULT" && !(s in ft) && mr[s] + 0 > 5 && !index(sshj, " " s " ")) print s "\t" ft["DEFAULT"] }' <<<"$opts")
  if [[ $ssh == yes ]] && ! grep -qiE $'^(sshd|DEFAULT)\tenabled\t(true|yes|1|on)$' <<<"$opts" && ! grep -q $'^sshd\tenabled\t' <<<"$opts"; then
    app_set ini "$o" '[sshd]enabled' true "SSH is a required service, and nobody was blocked there" create; fi

  # What it did must be in its log: bans are notices.
  for k in loglevel logtarget; do
    v=""; for f in "$d"/fail2ban.conf "$d"/fail2ban.d/*.conf "$d"/fail2ban.local "$d"/fail2ban.d/*.local; do
      [[ -f $f ]] || continue; while IFS=$'\t' read -r sec x t; do [[ $x == "$k" ]] && { v=$t; lf=$f; n=$sec; }; done < <(f2b_opts "$f"); done
    [[ $k == loglevel && ${v,,} =~ ^(critical|error|warning|debug|heavydebug|tracedebug)$ ]] && t=INFO || t=""
    [[ $k == logtarget && ( ${v,,} == /dev/null || ${v,,} == none ) ]] && t=/var/log/fail2ban.log
    [[ -n $t ]] || continue
    [[ $lf == "$d/fail2ban.conf" ]] && lf=$d/fail2ban.d/zz-cp-hardening.local
    app_set ini "$lf" "[$n]$k" "$t" "bans are in the log" create
  done
  # The package's jail.conf blocks with iptables, which FreeBSD does not have.
  v=$(awk -F'\t' '$1 == "DEFAULT" && $2 == "banaction" { v = $3 } END { print v }' <<<"$opts")
  if [[ $v =~ ^(iptables|nftables|ufw|firewallcmd|firewalld|shorewall) ]]; then
    if [[ $(bsdnet_rc pf_enable NO) == [Yy][Ee][Ss] ]] && grep -qE '^[[:space:]]*anchor[[:space:]]+"?f2b/\*' "$(bsdnet_rc pf_rules /etc/pf.conf)" 2>/dev/null; then
      app_together; app_set ini "$o" '[DEFAULT]banaction' pf "FreeBSD has no ${v%%[-_[]*}, so nobody was really blocked" create
      app_set ini "$o" '[DEFAULT]banaction_allports' 'pf[actiontype=<allports>]' "the same for jails that block every port" create; app_apart
    else end_warn "$APP_TITLE: it blocks with ${v%%[-_[]*} (banaction), which FreeBSD does not have, so nobody is really blocked - put the line  anchor \"f2b/*\"  into /etc/pf.conf (before the pass rules), run pfctl -f /etc/pf.conf, then this step again"; fi
  fi
  for f in "$d"/action.d/*.{conf,local} "$d"/filter.d/*.{conf,local}; do
    [[ -f $f ]] && ! is_pkg_file "$f" || continue
    why=$(bsdnet_bad "$f"); report "$APP_TITLE: $f is from no package${why:+ and looks like a backdoor ($why)} - fail2ban runs what an action says as root, and a filter decides what counts: read it"; app_nowrite "$f" "only root changes settings"; done
  bsdnet_close "$d" 22 "only root adds settings"; for f in jail.d fail2ban.d action.d filter.d; do bsdnet_close "$d/$f" 22 "only root adds settings"; done
  bsdnet_close /var/db/fail2ban 22 "only root changes who is blocked"; bsdnet_close /var/log/fail2ban.log 22 "only fail2ban writes it"
  app_commit check="fail2ban-client -t" probe="bsdnet_f2b_jails" wait=30 done="blocks long enough after few tries, only known addresses spared, the sshd jail is on"
}

# ---------- ser2net ----------
# comms/ser2net: /usr/local/etc/ser2net/ser2net.yaml, or -c in ser2net_flags. SER2NET_PORTS: the README's ports.
app_opt_list SER2NET_PORTS
app_register ser2net "ser2net" have="ser2net" rc="ser2net" run=bsdnet_ser2net os=freebsd
bsdnet_ser2net() {
  local conf l; conf=$(app_arg_get rc:ser2net_flags -c) || conf=""
  conf=$(app_file ${conf:+"$conf"} "$APP_ETC/ser2net/ser2net.yaml" "$APP_ETC/ser2net.yaml") || { report "$APP_TITLE: no settings file found"; return; }
  while IFS= read -r l; do [[ $l == *" - commented out" || $l == *" - taken out" ]] || report "$APP_TITLE: $l"; done < <(ser2net_conf_stream "$conf" report "${SER2NET_PORTS[*]}")
  app_edit "$conf" "no copies of what goes over the serial lines, no control port for the network, only the README's ports" ser2net_conf_stream fix "${SER2NET_PORTS[*]}"
  app_nowrite "$conf" "it says who reaches the serial lines"; [[ ${conf%/*} == "$APP_ETC" ]] || bsdnet_close "${conf%/*}" 22 "only root changes settings"
  app_commit done="no trace files, no open control port, connections as the README wants"
}

# ---------- hitch ----------
# security/hitch: /usr/local/etc/hitch.conf (hitch_config in rc.conf); hitch_huser and hitch_hgroup become -u and -g, account hitch.
app_register hitch "hitch" have="hitch" rc="hitch" run=bsdnet_hitch os=freebsd
bsdnet_hitch() {
  local conf f b; conf=$(app_file "$(bsdnet_rc hitch_config "$APP_ETC/hitch.conf")" "$APP_ETC/hitch.conf") || { report "$APP_TITLE: no settings file found"; return; }
  app_edit "$conf" "TLS 1.2 or newer, strong ciphers in the server's order, a log" hitch_conf_stream
  if id hitch >/dev/null 2>&1; then
    app_rc hitch_huser hitch "needs no root rights once it has the keys" ok='!~^(root|0)?$' unset=ok; app_rc hitch_hgroup hitch "nor root's group" ok='!~^(root|wheel|0)?$' unset=ok
    app_set eq "$conf" user '"hitch"' "needs no root rights once it has the keys" ok='!~^(root|0)$' unset=ok; app_set eq "$conf" group '"hitch"' "nor root's group" ok='!~^(root|wheel|0)$' unset=ok
  fi
  grep -Ev '^[[:space:]]*#' "$(_app_now "$conf")" | grep -Eq 'tls-protos.*(SSLv3|TLSv1\.[01]([^0-9]|$))' && report "$APP_TITLE: $conf still allows old TLS versions in a line the script cannot edit - set tls-protos = \"TLSv1.2 TLSv1.3\" by hand"
  grep -Eq '^[^#]*sni-nomatch-abort[[:space:]]*=[[:space:]]*"?(off|false|no|0)' "$conf" && report "$APP_TITLE: $conf: sni-nomatch-abort is off: a client asking for an unknown name gets the first certificate. On would refuse clients that use another name (localhost, a short name) - left"
  b=$(app_get eq "$conf" backend) && [[ -n $b && ! $b =~ ^\[?(127\.|localhost|::1|/) ]] && report "$APP_TITLE: it sends the decrypted traffic to $b, another machine - right only when the README says so"
  if [[ $(bsdnet_rc hitch_user root) == root ]]; then while IFS= read -r f; do bsdnet_key "$f" root "$conf"; done < <(hitch_key_files "$conf"); fi
  app_nowrite "$conf" "it says where the keys are"; bsdnet_close /var/cache/hitch 22 "only hitch writes there"
  app_commit check="hitch --test --config=$(printf %q "$conf")" done="TLS 1.2 and newer, strong ciphers, not root, a log, keys closed"
}

# ---------- nghttpx ----------
# www/nghttp2: /usr/local/etc/nghttpx/nghttpx.conf (nghttpx_configfile in rc.conf); Debian and Ubuntu: nghttp2-proxy,
# /etc/nghttpx/nghttpx.conf. Neither names an account, so it answers the network as root.
app_opt NGHTTPX_PROXY ""          # "no": it only stands in front of its own servers (http2-proxy off); "yes": the README wants the forward proxy
app_opt NGHTTPX_API_REMOTE "no"   # "yes" only when the README has the API frontend used from other machines
app_register nghttpx "nghttpx" have="nghttpx" unit="nghttpx" rc="nghttpx" names="nghttp2-proxy nghttp2" run=bsdnet_nghttpx

bsdnet_nghttpx_files() { # main file -> it and the files it includes
  local q=("$1") f x seen=" "; while (( ${#q[@]} )); do f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue; seen+="$f "; echo "$f"
    while IFS= read -r x; do q+=("$x"); done < <(sed -n 's/^include=//p' "$f"); done; }
bsdnet_nghttpx_ok() { ! LC_ALL=C grep -nvE '^(#|$)|^[^=[:space:]]+=' "$@" /dev/null; }   # it does not start with any other line
bsdnet_nghttpx_api() { # file: who reaches the API can point the proxy at other servers
  awk '/^frontend=/ && !/^frontend=(unix:|127\.|localhost,|::1,|\[::1\],)/ { n = split($0, p, ";"); for (i = 2; i <= n; i++) if (tolower(p[i]) == "api") { sub(/^frontend=[^,]*,/, "frontend=127.0.0.1,"); break } } { print }' "$1"
}
bsdnet_nghttpx_api_ports() { awk '/^frontend=/ && tolower($0) ~ /;api(;|$)/ && !/^frontend=(unix:|127\.|localhost,|::1,|\[::1\],)/ { sub(/^[^,]*,/, ""); sub(/;.*/, ""); print }' "$@"; }
bsdnet_nghttpx() {
  local conf f k v u files=() probe="" closes=""
  conf=$(app_file "$(bsdnet_rc nghttpx_configfile "$APP_ETC/nghttpx/nghttpx.conf")" "$APP_ETC/nghttpx/nghttpx.conf") || { report "$APP_TITLE: no settings file found"; return; }
  mapfile -t files < <(bsdnet_nghttpx_files "$conf"); app_layers "${files[@]}"
  u=www-data; [[ $APP_OS == freebsd ]] && u=www
  v=$(app_get eq @ user) || v=""; [[ $APP_OS == freebsd ]] && k=$(app_arg_get rc:nghttpx_flags --user) && v=$k
  if [[ -z $v || $v == root || $v == 0 ]]; then
    if cat "${files[@]}" | grep -q '^backend=unix:'; then report "$APP_TITLE: it answers the network as root, and its backend is a socket file - set user=$u in $conf when that account may open the socket"
    elif [[ $APP_OS == linux && -n $APP_UNIT && ! $(_app_prop_get "$APP_UNIT" '[Service]User') =~ ^(root|0)?$ ]]; then :   # the unit names an account
    elif id "$u" >/dev/null 2>&1; then app_together; app_set eq @ user "$u" "it answers the network, so not as root (keys and logs are opened before)"; app_arg_drop rc:nghttpx_flags --user "as root" if='^(root|0)$'; app_apart; fi
  fi
  app_set eq @ tls-min-proto-version TLSv1.2 "no old TLS" ok='~^tlsv1[.][23]$' unset=ok
  app_set eq @ tls-max-proto-version TLSv1.3 "no old TLS" ok='~^tlsv1[.][23]$' unset=ok
  app_drop eq @ tls-proto-list "names old TLS versions, and is out of use" if='sslv|tlsv1([.][01])?(,|$)'
  for k in ciphers client-ciphers; do app_drop eq @ $k "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|enull|null|anull|adh|aecdh|exp|export|low|rc4|des|3des|md5)(:|$)|seclevel=[01]'; done
  for k in no-http2-cipher-black-list no-http2-cipher-block-list client-no-http2-cipher-black-list client-no-http2-cipher-block-list; do app_drop eq @ $k "HTTP/2 with ciphers it forbids" if='^yes$'; done
  # an API port the config opens stays (listen_stays)
  if [[ ${NGHTTPX_API_REMOTE,,} != yes ]] && ! listen_stays "$APP_TITLE API" "$(bsdnet_nghttpx_api_ports "${files[@]}" | sed 's/.*,//' | paste -sd' ' -)" frontend "$conf"; then
    closes=$(bsdnet_nghttpx_api_ports "${files[@]}" | paste -sd' ' -)
    app_edit @ "the API can point the proxy at other servers: this machine only (NGHTTPX_API_REMOTE)" bsdnet_nghttpx_api
  fi
  if [[ $(app_get eq @ http2-proxy) == yes ]]; then
    if [[ ${NGHTTPX_PROXY,,} == no ]]; then app_set eq @ http2-proxy no "NGHTTPX_PROXY=no: not a proxy to everywhere for whoever asks"
    elif [[ ${NGHTTPX_PROXY,,} != yes ]]; then end_warn "$APP_TITLE: it is a forward proxy to everywhere for everybody who reaches it (http2-proxy=yes) - set NGHTTPX_PROXY=\"no\" when the README only wants it in front of its web server, \"yes\" when the proxy is wanted (then let only the README's clients through the firewall)"; fi
  fi
  [[ $(app_get eq @ insecure) == yes ]] && report "$APP_TITLE: it does not check its backend's certificate (insecure=yes) - give it the right CA with cacert= and take that line out"
  for k in frontend-read-timeout frontend-write-timeout frontend-keep-alive-timeout frontend-http2-read-timeout frontend-http2-idle-timeout frontend-http3-read-timeout frontend-http3-idle-timeout; do app_drop eq @ $k "a silent client kept its connection for ever" if='^0+(us|ms|s|m|h)?$'; done
  app_set eq @ worker-frontend-connections 10000 "a flood of connections cannot use up the server" ok='~^0*[1-9]' unset=ok
  app_set eq @ log-level NOTICE "what goes wrong is in the log" ok='~^(info|notice|warn)$' unset=ok
  for k in accesslog errorlog; do
    [[ $(app_get eq @ $k-syslog) == yes ]] && continue
    v=$(app_get eq @ $k-file) || v=""; [[ $v == /dev/null || ( -z $v && $k == accesslog ) ]] || continue
    if [[ $APP_OS == linux ]]; then app_set eq @ $k-syslog yes "its requests and errors are recorded"; else app_set eq @ $k-file "/var/log/nghttpx-${k%log}.log" "its requests and errors are recorded"; fi
  done
  while IFS= read -r f; do bsdnet_key "$f" root "${conf%/*}"; done < <(sed -nE 's/^(private-key-file|client-private-key-file|private-key-passwd-file|tls-ticket-key-file)=//p; s/^subcert=([^:;]+).*/\1/p' "${files[@]}" | sort -u)
  for f in "${files[@]}"; do app_nowrite "$f" "it says where requests go"; done
  v=$(app_get eq @ mruby-file) || v=""; v+=" $(grep -hE '^backend=' "${files[@]}" | sed -nE 's/.*;mruby=([^;]+).*/\1/p' | paste -sd' ' -)"
  for f in $v; do [[ -f $f ]] || continue; report "$APP_TITLE: the script $f looks at every request (mruby) - read it"; app_nowrite "$f" "nghttpx runs it"; done
  [[ ${conf%/*} == "$APP_ETC" ]] || bsdnet_close "${conf%/*}" 22 "only root changes settings"
  v=$(grep -hE '^frontend=' "${files[@]}" | grep -vE '^frontend=unix:|;(api|healthmon|quic|proxyproto)(;|$)' | head -1); v=${v#frontend=}
  if [[ -n $v ]]; then k=${v#*,}; probe="http$([[ $v == *";no-tls"* ]] || echo s)://127.0.0.1:${k%%;*}/"; [[ $v =~ ^[0-9]+\.[0-9.]+, && $v != 0.0.0.0,* ]] && probe=${probe/127.0.0.1/${v%%,*}}; fi
  app_commit check="bsdnet_nghttpx_ok$(printf ' %q' "${files[@]}")" ${probe:+probe="app_http_ok $probe"} closes="$closes" done="not root, TLS 1.2 and newer, no API for the network, limits and timeouts, a log"
}

# ---------- Firebird ----------
# databases/firebird30-server, firebird40-server: /usr/local/etc/firebird, account firebird (the rc.d script sets it), users, log and
# often the databases in /var/db/firebird. A new installation knows SYSDBA with the password "masterkey".
app_opt FIREBIRD_DB_DIRS ""
app_opt FIREBIRD_SYSDBA_PASSWORD ""   # the README's, or a new one for SYSDBA while its password still is "masterkey" (tell the programs that use it)
app_register firebird "Firebird" have="firebird /usr/local/etc/firebird/firebird.conf" rc="firebird" names="firebird*-server firebird3.0 fbserver" run=bsdnet_firebird os=freebsd

bsdnet_fb_ask() { # password: does SYSDBA get in with it, over the network as a program would?
  ISC_USER=SYSDBA ISC_PASSWORD=$1 timeout 20 fbsvcmgr "$bsdnet_fb_at:service_mgr" info_server_version >/dev/null 2>&1 </dev/null
}
bsdnet_fb_change() { # old new
  ISC_USER=SYSDBA ISC_PASSWORD=$1 timeout 20 fbsvcmgr "$bsdnet_fb_at:service_mgr" action_modify_user dbname security.db sec_username SYSDBA sec_password "$2" </dev/null
}
bsdnet_fb_new()  { bsdnet_fb_change masterkey "$FIREBIRD_SYSDBA_PASSWORD"; }   # without arguments: a failed step is shown with its arguments
bsdnet_fb_undo() { bsdnet_fb_change "$FIREBIRD_SYSDBA_PASSWORD" masterkey; }
bsdnet_firebird() {
  local d=$APP_ETC/firebird conf dirs f v bsdnet_fb_at=localhost
  conf=$d/firebird.conf; [[ -f $conf ]] || { report "$APP_TITLE: no $conf"; return; }
  dirs=$(firebird_db_dirs "$d/databases.conf")
  v=$(app_get eq "$conf" AuthServer first) && [[ $v == *Legacy_Auth* ]] && report "$APP_TITLE: AuthServer let in log-ins that are as good as in clear text (Legacy_Auth). Programs with a Firebird 2.5 client, and users only Legacy_UserManager knows, need a newer client or a new password (CREATE USER ... USING PLUGIN Srp)"
  app_edit "$conf" "no log-ins as good as in clear text, encrypted connections, no outside programs or files, databases only in $dirs" firebird_conf_stream "$dirs"
  [[ -n $FIREBIRD_DB_DIRS ]] && app_set eq "$conf" DatabaseAccess "Restrict $FIREBIRD_DB_DIRS" "FIREBIRD_DB_DIRS" first
  app_edit "$d/databases.conf" "the list of users is not a database for the network" firebird_dbconf_stream
  for f in "$conf" "$d"/{databases,plugins,udr_engine,replication}.conf; do app_nowrite "$f" "only root changes settings"; done
  bsdnet_close "$d" 22 "only root changes settings"; bsdnet_close /var/db/firebird 22 "only the server writes there"; bsdnet_close /var/db/firebird/firebird.log 22 "only the server writes it"
  while IFS= read -r f; do
    if [[ $(_app_fowner "$f") == firebird || $(_app_fgroup "$f") == firebird ]]; then bsdnet_close "$f" 7 "only through the server"
    elif (( 8#$(_app_fmode "$f") & 8#007 )); then report "$APP_TITLE: everyone on this machine can open $f, and it does not belong to firebird - chown firebird:firebird it and close it (chmod 660)"; fi
  done < <(printf '%s\n' /var/db/firebird/security*.fdb | grep -v '\*'; firebird_db_files)
  v=$(app_get eq "$conf" RemoteBindAddress first) && [[ -n $v && $v != 0.0.0.0 && $v != :: ]] && bsdnet_fb_at=$v
  v=$(app_get eq "$conf" RemoteServicePort first) && [[ $v =~ ^[0-9]+$ ]] && bsdnet_fb_at+=/$v
  if [[ -n $APP_UNIT ]] && _app_running "$APP_UNIT" && bsdnet_fb_ask masterkey; then
    if [[ -z $FIREBIRD_SYSDBA_PASSWORD ]] || app_weak_password "$FIREBIRD_SYSDBA_PASSWORD" sysdba masterkey; then
      report "$APP_TITLE: the administrator SYSDBA still has the password every Firebird begins with - set FIREBIRD_SYSDBA_PASSWORD (a long one), and tell the programs that log in as SYSDBA"
    else app_do "SYSDBA gets the password FIREBIRD_SYSDBA_PASSWORD (it was the one every Firebird begins with)" bsdnet_fb_new bsdnet_fb_undo; fi
  fi
  app_commit wait=30 done="no legacy log-ins, encrypted, no outside programs or files, databases only in $dirs"
}

# ---------- vsftpd ----------
# ftp/vsftpd: /usr/local/etc/vsftpd.conf (vsftpd_config in rc.conf), the program in /usr/local/libexec. freebsd/110-apps-desktop.sh
# decides who may log in and upload and who is locked into his home; the rest of what Linux corrects is here.
app_opt_list VSFTPD_USER_ROOTS
app_register vsftpd "vsftpd" have="/usr/local/libexec/vsftpd" rc="vsftpd vsftpd6" names="ftp vsftpd-ssl vsftpd-ext" switch=VSFTPD_HARDEN run=bsdnet_vsftpd os=freebsd

# vsftpd does not start with a line it does not know: another word, a blank before the "=", a switch that is neither YES nor NO.
bsdnet_vsftpd_ok() { # file...
  local f k rc=0
  for f; do
    LC_ALL=C grep -nvE '^[[:space:]]*(#|$)|^[[:space:]]*[a-z0-9_]+=' "$f" && rc=1
    grep -nE '^[[:space:]]*[a-z0-9_]+_enable=' "$f" | grep -vE '=([Yy][Ee][Ss]|[Tt][Rr][Uu][Ee]|1|[Nn][Oo]|[Ff][Aa][Ll][Ss][Ee]|0)[[:space:]]*$' && rc=1
    while IFS= read -r k; do grep -aqF -- "$k" /usr/local/libexec/vsftpd || { echo "$f: vsftpd does not know $k"; rc=1; }; done < <(sed -nE 's/^[[:space:]]*([a-z0-9_]+)=.*/\1/p' "$f" | sort -u)
  done; return $rc
}
bsdnet_vsftpd_one() { # settings file
  local c=$1 k v ssl f u m
  local on='^(yes|true|1)$'   # as vsftpd reads it
  app_set eq "$c" xferlog_enable YES "who fetched and sent what is recorded"
  for k in xferlog_file vsftpd_log_file; do app_drop eq "$c" $k "the record went nowhere" if='^/dev/null$'; done
  v=$(app_get eq "$c" anonymous_enable) || v=YES
  if [[ ${v,,} =~ $on ]]; then
    app_set eq "$c" anon_world_readable_only YES "visitors only get what everybody may read" unset=ok
    [[ $(app_get eq "$c" anon_root) == / ]] && report "$APP_TITLE: visitors without an account see the whole disk (anon_root=/ in $c) - name the README's folder"
  fi
  app_set eq "$c" nopriv_user nobody "the part without rights was root" ok='!~^(root|0)$' unset=ok
  if v=$(app_get eq "$c" ftp_username) && [[ $v == root || $v == 0 ]]; then
    if id ftp >/dev/null 2>&1; then app_set eq "$c" ftp_username ftp "visitors without an account were root"
    else report "$APP_TITLE: visitors without an account work as root (ftp_username in $c), and there is no account ftp - name one that owns nothing"; fi; fi
  app_set eq "$c" max_login_fails 3 "three tries, then the connection ends" ok='~^0*[1-3]$' unset=ok
  app_set eq "$c" delay_failed_login 1 "a pause after a wrong password" ok='~^0*[1-9]' unset=ok
  for k in local_umask anon_umask; do app_set eq "$c" $k 022 "not everybody on the machine may change uploads" ok='~^[0-7]*[2367]$' unset=ok; done
  for k in ls_recurse_enable pasv_promiscuous port_promiscuous async_abor_enable debug_ssl run_as_launching_user; do
    case $k in ls*) v="a listing of everything loads the server" ;; *_promiscuous) v="data only goes to the client itself" ;; async*) v="rarely needed and badly made" ;; debug*) v="no debug output" ;; *) v="gives up vsftpd's own protection" ;; esac
    app_set eq "$c" $k NO "$v" unset=ok; done
  app_set eq "$c" idle_session_timeout 300 "a silent client does not stay for ever" ok='~^0*[1-9]' unset=ok; app_set eq "$c" data_connection_timeout 300 "a stuck transfer does not stay for ever" ok='~^0*[1-9]' unset=ok
  app_set eq "$c" max_clients 2000 "no limit at all (vsftpd's own is 2000)" ok='~^0*[1-9]' unset=ok; app_set eq "$c" max_per_ip 50 "no limit at all (vsftpd's own is 50)" ok='~^0*[1-9]' unset=ok
  app_get eq "$c" banner_file >/dev/null || app_set eq "$c" ftpd_banner "FTP server ready." "does not say which program and version answers" ok='!~vsftpd|[0-9][.][0-9]'
  ssl=$(app_get eq "$c" ssl_enable) || ssl=NO
  if [[ ${ssl,,} =~ $on ]]; then
    for k in ssl_sslv2 ssl_sslv3; do app_set eq "$c" $k NO "broken" unset=ok; done
    # Version 3.0.5 has a switch for each TLS version. In older ones ssl_tlsv1 stands for all of them.
    if grep -aq ssl_tlsv12 /usr/local/libexec/vsftpd; then
      for k in ssl_tlsv1 ssl_tlsv11; do app_set eq "$c" $k NO "old TLS" unset=ok; done
      app_set eq "$c" ssl_tlsv12 YES "clients need one of the new versions" unset=ok; fi
    app_drop eq "$c" ssl_ciphers "allows ciphers without encryption or with broken ones" if='(^|:)[+]?(all|enull|null|anull|adh|exp|export|low|rc4|des|3des|md5)(:|$)|seclevel=0'
    for k in force_local_logins_ssl force_local_data_ssl; do v=$(app_get eq "$c" $k) && [[ ! ${v,,} =~ $on ]] && report "$APP_TITLE: $k=$v in $c: passwords or files may cross the network readable for all - YES, once every client speaks TLS"; done
    # without a private_key_file the key is in the certificate's file
    for k in rsa_private_key_file dsa_private_key_file rsa_cert_file dsa_cert_file; do v=$(app_get eq "$c" $k) && [[ -f $v ]] && grep -q 'PRIVATE KEY' "$v" && bsdnet_key "$v" root "$c"; done
  else report "$APP_TITLE: passwords and files cross the network readable for all (ssl_enable in $c) - when the README wants FTPS: ssl_enable=YES with rsa_cert_file and rsa_private_key_file"; fi
  v=$(app_get eq "$c" guest_username) && [[ $v == root ]] && report "$APP_TITLE: guests work as root (guest_username in $c) - name an account that only owns their folder"
  app_nowrite "$c" "it says who gets in"
  for k in userlist_file chroot_list_file banned_email_file; do v=$(app_get eq "$c" $k) && [[ -f $v ]] && app_nowrite "$v" "it says who gets in"; done
  # Settings of single accounts: a local_root of / or a system folder hands that account the whole disk.
  v=$(app_get eq "$c" user_config_dir) && [[ -d $v ]] || return 0
  bsdnet_close "$v" 22 "settings of single accounts are in it"
  for f in "$v"/*; do
    [[ -f $f ]] || continue; u=${f##*/}; m=""
    for k in "${VSFTPD_USER_ROOTS[@]}"; do [[ ${k%%=*} == "$u" ]] && m=${k#*=}; done
    if [[ -n $m ]]; then app_set eq "$f" local_root "$m" "VSFTPD_USER_ROOTS"
    elif [[ $(app_get eq "$f" local_root) =~ ^/(etc|root|boot|usr|var|bin|sbin|lib|home|usr/home|usr/local|usr/local/etc)?/?$ ]]; then end_warn "$APP_TITLE: $f gives $u the folder $(app_get eq "$f" local_root) (the whole disk or a system folder) - set the README's in VSFTPD_USER_ROOTS (\"$u=/folder\")"; fi
    app_set eq "$f" local_umask 022 "not everybody on the machine may change uploads" ok='~^[0-7]*[2367]$' unset=ok
    app_nowrite "$f" "it says what $u may do"
  done
}
bsdnet_vsftpd() {
  local conf v files; conf=$(app_file "$(bsdnet_rc vsftpd_config "$APP_ETC/vsftpd.conf")" "$APP_ETC/vsftpd.conf") || { report "$APP_TITLE: no settings file found"; return; }
  files=("$conf"); bsdnet_vsftpd_one "$conf"
  v=$(bsdnet_rc vsftpd_flags ""); [[ $v == *-o* ]] && report "$APP_TITLE: vsftpd_flags in rc.conf ($v) overrules $conf - take out what the README does not name"
  # Each installation has vsftpd6.conf; it only counts when that service is in use.
  [[ -f $APP_ETC/vsftpd6.conf ]] && in_list vsftpd6 "${APP_UNITS[@]}" && { svc_enabled vsftpd6 || svc_running vsftpd6; } && { files+=("$APP_ETC/vsftpd6.conf"); bsdnet_vsftpd_one "$APP_ETC/vsftpd6.conf"; }
  bsdnet_close /usr/local/share/vsftpd/empty 22 "it must stay empty"
  app_commit check="bsdnet_vsftpd_ok$(printf ' %q' "${files[@]}")" done="transfers recorded, few tries, no data to third addresses, limits, no version shown, uploads not for everybody to change"
}
