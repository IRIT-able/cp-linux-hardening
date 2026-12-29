#!/usr/bin/env bash
# lib/apps/time-iot.sh - time servers, network discovery, UPS daemons and home automation: NTPsec and the classic ntpd
# (FreeBSD's base ntpd too), OpenNTPD, Avahi, Network UPS Tools, apcupsd, openHAB. Each has its own NAME_FIX switch.
# What each one changes and reports stands above its function. Listen addresses, ports and people's accounts are only
# changed when a config option carries the README's value.

app_opt_list NTP_SERVERS                 # the README's time servers: other server/pool/peer lines go (ntpd, NTPsec, OpenNTPD)
app_opt AVAHI_REFLECTOR ""               # "no": mDNS is not passed on between networks
app_opt_list NUT_LISTEN                  # the README's upsd addresses, e.g. (127.0.0.1): replace every LISTEN line
app_opt APCUPSD_NISIP "127.0.0.1"        # the address of the status port; "0.0.0.0" when other machines read this UPS
[[ -n $APCUPSD_NISIP ]] || APCUPSD_NISIP=127.0.0.1
app_opt APCUPSD_BATTERYLEVEL ""; app_opt APCUPSD_MINUTES ""   # the README's limits: shut down at N per cent, or with N minutes left
app_opt OPENHAB_LOGIN ""                 # "yes": nobody sees or switches items without signing in
app_opt OPENHAB_CORS "no"                # "yes": the README has a web page on another host that uses the REST API
app_opt OPENHAB_CONSOLE_REMOTE "no"      # "yes": the README wants the console (port 8101) from other machines
app_opt_list UFW_ALLOW; app_opt_list FW_ALLOW   # the firewall's open ports; each system has only one of the two

# Debian names ntpsec.service also ntp.service and ntpd.service; one name is enough, or it would be restarted three times.
_ntpu="ntp ntpd"; [[ -f /lib/systemd/system/ntpsec.service || -f /usr/lib/systemd/system/ntpsec.service ]] && _ntpu=ntpsec
app_register ntpsec "NTP server (ntpd)" have="ntpq" unit="$_ntpu" rc="ntpd" names="ntp ntpd ntpsec ntp-server"
app_register openntpd "OpenNTPD" have="ntpctl" unit="openntpd" rc="openntpd" names="ntp ntpd"
app_register avahi-daemon "Avahi" have="avahi-daemon" unit="avahi-daemon" rc="avahi-daemon" names="avahi avahi_daemon avahi-app"
app_register nut "Network UPS Tools" have="upsd upsmon" unit="nut-server nut-monitor" rc="nut nut_upsmon" names="nut-client upsd upsmon"
app_register apcupsd "apcupsd" have="apcupsd" unit="apcupsd" rc="apcupsd" always=yes
app_register openhab "openHAB" have="/usr/share/openhab/start.sh /usr/local/libexec/openhab/start.sh" unit="openhab" rc="openhab" names="openhab2 openhab3"

# ---------- shared ----------
time_iot_rc() { # service variable default -> the variable's value on FreeBSD, else the default
  local f v out=$3
  [[ $APP_OS == freebsd ]] && for f in /etc/rc.conf /etc/rc.conf.local "/etc/rc.conf.d/$1" "/usr/local/etc/rc.conf.d/$1"; do v=$(app_get sh "$f" "$2") && out=$v; done
  printf '%s\n' "$out"
}
time_iot_unknown() { # "PROGRAM ARGS" -> 0 and the program in REPLY when it is a file that no package installed
  REPLY=${1%%[[:space:]]*}; [[ $REPLY == /* ]] || return 1
  [[ $APP_OS == freebsd && $REPLY =~ ^/(usr/)?s?bin/ ]] && return 1   # the base system is in no package list
  ! is_pkg_file "$REPLY"
}
time_iot_loopback() { [[ $1 =~ ^(127\.[0-9.]+|localhost|::1|\[::1\])$ ]]; }
time_iot_known_time() { [[ $1 =~ (^|\.)(pool\.ntp\.org|ntp\.ubuntu\.com|time\.cloudflare\.com)$ ]]; }
time_iot_reads() { # account mode owner group : may the account read it as owner or through a group? (rights of others do not count)
  [[ $3 == "$1" ]] || { (( 8#$2 & 8#040 )) && [[ " $(id -nG "$1" 2>/dev/null) " == *" $4 "* ]]; }
}
time_iot_others_off() { # list account PATH... : the list keeps what was there, for the way back
  local l=$_APP_T/$1 a=$2 f m o g; shift 2; : >"$l"
  for f; do
    m=$(_app_fmode "$f"); o=$(_app_fowner "$f"); g=$(_app_fgroup "$f"); printf '%s\t%s\t%s\n' "$m" "$g" "$f" >>"$l"
    time_iot_reads "$a" "$m" "$o" "$g" || { chgrp "$(id -gn "$a")" "$f" && chmod g+rX "$f"; } || return 1
    chmod o-rwx "$f" || return 1
  done
}
time_iot_others_on() { local m g f; while IFS=$'\t' read -r m g f; do chgrp "$g" "$f"; chmod "$m" "$f"; done <"$_APP_T/$1"; }
time_iot_private() { # account "why" PATH... : others lose their rights; owner, group and their rights stay (the program rewrites these)
  local a=$1 why=$2 p m o g l=(); shift 2
  for p; do
    [[ -e $p ]] || continue; p=$(_app_real "$p"); m=$(_app_fmode "$p"); (( 8#$m & 7 )) || continue; o=$(_app_fowner "$p"); g=$(_app_fgroup "$p")
    # A file root made is only readable for the service because everybody may read it: its group becomes the service's.
    # When people of another group work with it, that would take it from them.
    if ! time_iot_reads "$a" "$m" "$o" "$g" && [[ $g != root && $g != wheel ]]; then report "$APP_TITLE: everybody can read $p ($why) - it belongs to group $g; give it to group $(id -gn "$a" 2>/dev/null) with mode 640 when nobody else needs it"; continue; fi
    l+=("$p")
  done
  (( ${#l[@]} )) && app_do "${l[*]}: no rights for others ($why)" time_iot_others_off time_iot_others_on "rights.$RANDOM" "$a" "${l[@]}"
}
time_iot_bin() { PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin command -v "$1"; }

# The server/pool/peer lines of ntp.conf or OpenNTPD's ntpd.conf: only those of NTP_SERVERS stay, a missing one is added.
time_iot_servers() { # file kind(ntp|open) add(0|1) names...
  local f=$1 kind=$2 add=$3; shift 3
  awk -v kind="$kind" -v add="$add" -v want="$*" '
    BEGIN { n = split(tolower(want), W, " "); for (i = 1; i <= n; i++) ok[W[i]] = 1 }
    { L[NR] = $0; k = tolower($1)
      if (k ~ /^(server|servers|pool|peer)$/) {
        h = ($2 ~ /^-[46]$/) ? $3 : $2; gsub(/["\r]/, "", h); h = tolower(h); if (h !~ /:.*:/) sub(/:[0-9]+$/, "", h); last = NR
        if (h ~ /^127\.127\./) next     # a clock that is plugged in, not a server
        if (h in ok) seen[h] = 1; else L[NR] = "# disabled by cp scripts: " $0 } }
    function rest(   i, p) { for (i = 1; i <= n; i++) if (!(W[i] in seen)) { p = (W[i] ~ /pool\.ntp\.org$/)
        print (kind == "open") ? (p ? "servers " : "server ") W[i] : (p ? "pool " : "server ") W[i] " iburst"; seen[W[i]] = 1 } }
    END { for (i = 1; i <= NR; i++) { print L[i]; if (add && i == last) rest() } if (add && !last) rest() }' "$f"
}
time_iot_server_names() { awk 'tolower($1) ~ /^(server|servers|pool|peer)$/ { h = ($2 ~ /^-[46]$/) ? $3 : $2; gsub(/["\r]/, "", h); if (h !~ /:.*:/) sub(/:[0-9]+$/, "", h); if (h !~ /^127\.127\./) print h }' "$@"; }
time_iot_do_servers() { # kind : over the layers; the first file gets what is missing
  local f add=1 h have own l=()
  if (( ${#NTP_SERVERS[@]} )); then
    have=" $(time_iot_server_names "${_APP_LAYERS[@]}" | tr '[:upper:]\n' '[:lower:] ') "
    own=" $(time_iot_server_names "${_APP_LAYERS[0]}" | tr '[:upper:]\n' '[:lower:] ') "
    # A server that only a later file names stays there and is not added a second time.
    for h in "${NTP_SERVERS[@]}"; do [[ $have == *" ${h,,} "* && $own != *" ${h,,} "* ]] || l+=("$h"); done
    app_together
    for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "only the README's time servers (NTP_SERVERS)" time_iot_servers "$1" $add "${l[@]}"; add=0; l=("${NTP_SERVERS[@]}"); done
    app_apart
  else
    while IFS= read -r h; do
      time_iot_known_time "$h" || report "$APP_TITLE takes the time from $h - when the README does not name it, list the README's servers in NTP_SERVERS"
    done < <(time_iot_server_names "${_APP_LAYERS[@]}" | sort -u)
  fi
}

# ---------- NTPsec and the classic ntpd ----------
# ntp.conf(5). Changes: "restrict default" (missing, or without its flags) lets everybody ask for the time and nothing else,
# networks may not change the running server, no mode 7 (monlist, used to flood others), "disable auth" and a log to
# /dev/null go, key files private, the daemon's own account. NTP_SERVERS: only the README's time servers.
# When DHCP names time servers, Debian's and Ubuntu's start script runs a copy of ntp.conf with those: it is corrected
# too, and NTP_SERVERS turns it off where the package can (IGNORE_DHCP).
# Reported: unnamed servers, weak keys, Autokey, no limit for time jumps, servers whose certificate is not checked.
ntpsec_files() { # file depth -> the file and what it includes; NTPsec also takes a folder
  local f x; printf '%s\n' "$1"; (( $2 > 4 )) && return
  while IFS= read -r x; do
    [[ $x == /* ]] || x=${1%/*}/$x
    if [[ -d $x ]]; then for f in "${x%/}"/*.conf; do [[ -f $f ]] && ntpsec_files "$f" $(( $2 + 1 )); done
    elif [[ -f $x ]]; then ntpsec_files "$x" $(( $2 + 1 )); fi
  done < <(awk 'tolower($1) == "includefile" { gsub(/["\r]/, "", $2); print $2 }' "$1")
}
# The classic ntpd throws a whole restrict line away for one word it does not know, and then everybody may do everything.
# (NTPsec does too, but keeps its built-in protection.) odd(from, to): is there such a word in W[from..to]?
_NTPSEC_WORDS='function odd(from, to,   i, w) { if (kind != "classic") return 0
  for (i = from; i <= to; i++) { w = tolower(W[i]); if (w == "") continue; if (w == "mask" || w == "ippeerlimit") { i++; continue }
    if (w !~ /^(flake|ignore|kod|limited|lowpriotrap|mssntp|nomodify|nomrulist|noepeer|nopeer|noquery|noserve|notrap|notrust|ntpport|version)$/) return 1 } return 0 }'
ntpsec_facts() { # kind files -> words: what is there already
  local kind=$1; shift; (( ${#NTP_SERVERS[@]} )) && printf 'want '
  awk -v kind="$kind" "$_NTPSEC_WORDS"'
    { sub(/#.*/, ""); sub(/\r$/, "") } NF == 0 { next } { k = tolower($1); n = split($0, W, /[ \t]+/) }
    k == "pool" { print "pool" } k ~ /^(broadcastclient|multicastclient|manycastclient)$/ { print "bcast" }
    k == "enable" && tolower($0) ~ /[ \t]bclient([ \t]|$)/ { print "bcast" }
    k == "restrict" { v = ""; i = 2; if ($2 ~ /^-[46]$/) { v = substr($2, 2); i = 3 } a = tolower($i)
      if (odd(i + 1 + (W[1] == ""), n)) next
      if (a == "source") print "source"
      if (a == "default" && tolower($0) ~ /[ \t]ignore([ \t]|$)/) print "ign"
      if (a == "default") { if (v != 6) print "def4"; if (v != 4) print "def6" }
      if ((a == "0.0.0.0" && $(i + 1) == "mask" && $(i + 2) == "0.0.0.0") || a == "0.0.0.0/0") print "def4"
      if (a == "::/0" || (a == "::" && $(i + 1) == "mask" && $(i + 2) == "::")) print "def6"
      if (a ~ /^127\./ || a == "localhost") print "lo4"; if (a == "::1") print "lo6" }' "$@" | sort -u | tr '\n' ' '
}
ntpsec_stream() { # file kind(sec|classic) facts main(0|1)
  awk -v kind="$2" -v facts=" $3 " -v main="$4" "$_NTPSEC_WORDS"'
    function has(w) { return index(facts, " " w " ") }
    function need(f) { if (!((" " f) in F)) { body = body " " f; F[" " f] = 1; did = 1 } }
    function out(s) { print s }
    # An unsigned broadcast server is one of the things nopeer refuses.
    BEGIN { off = "# disabled by cp scripts: "; notrap = (kind == "classic"); nopeer = !has("bcast") }
    { cr = sub(/\r$/, "") ? "\r" : ""; body = $0; tail = ""
      if (match(body, /[ \t]*#/)) { tail = substr(body, RSTART); body = substr(body, 1, RSTART - 1) } sub(/[ \t]+$/, "", body)
      m = split(body, T, /[ \t]+/); s = (T[1] == "") ? 2 : 1; k = tolower(T[s]) }
    body == "" { out($0 cr); next }
    k == "unrestrict" { i = s + 1; if (T[i] ~ /^-[46]$/) i++; if (tolower(T[i]) == "default") { out(off $0 cr); next } }
    k == "logfile" && T[s + 1] ~ /^"?\/dev\/null"?$/ { out(off $0 cr); next }
    k == "enable" || k == "disable" {
      bad = (k == "enable") ? "mode7" : (has("bcast") ? "" : "auth"); new = ""; hit = 0
      for (i = s + 1; i <= m; i++) if (tolower(T[i]) == bad) hit = 1; else if (T[i] != "") new = new " " T[i]
      if (hit) { if (new == "") out(off $0 cr); else out(T[s] new tail cr); next } }
    k == "restrict" {
      split("", F); did = 0; i = s + 1; if (T[i] ~ /^-[46]$/) i++; a = tolower(T[i]); mask = ""
      for (j = i + 1; j <= m; j++) { if (tolower(T[j]) == "mask") mask = tolower(T[j + 1]); F[" " tolower(T[j])] = 1 }
      split(body, W, /[ \t]+/)
      if (a == "default" && odd(i + 1, m)) { out(off $0 cr); next }
      if ((" ignore") in F) { out($0 cr); next }
      if (a == "default" || a == "0.0.0.0/0" || a == "::/0" || (a == "0.0.0.0" && mask == "0.0.0.0") || (a == "::" && mask == "::")) {
        need("kod"); need("limited"); need("nomodify"); if (notrap) need("notrap"); if (nopeer) need("nopeer"); need("noquery") }
      else if (a !~ /^(127\.|::1|localhost|source)/ && ((mask != "" && mask != "255.255.255.255" && mask !~ /^ffff(:ffff)+$/) || (a ~ /\// && a !~ /\/(32|128)$/))) {
        need("nomodify"); if (notrap) need("notrap") }
      if (did) { out(body tail cr); next } }
    { out($0 cr) }
    END { if (main) {
      fl = "kod limited nomodify " (notrap ? "notrap " : "") (nopeer ? "nopeer " : "") "noquery"
      if (!has("def4") && !has("def6")) print "restrict default " fl
      else if (!has("def4")) print "restrict -4 default " fl
      else if (!has("def6")) print "restrict -6 default " fl
      # noquery holds for this machine too unless it is named, and nopeer stops the classic ntpd from using pool servers.
      if (!has("lo4")) print "restrict 127.0.0.1"; if (!has("lo6")) print "restrict ::1"
      # "ignore" for everybody also throws away what a server added by NTP_SERVERS answers.
      if (!has("source") && ((notrap && has("pool")) || (has("ign") && has("want")))) print "restrict source nomodify " (notrap ? "notrap " : "") "noquery" } }' "$1"
}
ntpsec_answers() { ntpq -c rv 127.0.0.1 2>&1 | grep -q 'associd='; }   # ntpq exits 0 without an answer too
ntpsec_harden() {
  local conf kind=classic acct=ntp f d facts main=1 id type key rest w direct="" dflt=/etc/default/ntp copy=/run/ntp.conf.dhcp
  "$(time_iot_rc ntpd ntpd_program /usr/sbin/ntpd)" --version 2>&1 | grep -qi ntpsec && kind=sec
  if [[ $APP_OS == freebsd ]]; then conf=$(time_iot_rc ntpd ntpd_config /etc/ntp.conf); acct=ntpd
  else
    [[ $kind == sec ]] && { acct=ntpsec; dflt=/etc/default/ntpsec; copy=/run/ntpsec/ntp.conf.dhcp; }
    conf=$(app_file /etc/ntpsec/ntp.conf /etc/ntp.conf)
    direct=$(systemctl cat "$APP_UNIT" 2>/dev/null | grep '^ExecStart=.*/ntpd\( \|$\)')   # a unit without the package's start script
    if [[ -n $direct ]]; then w=unit; copy=""; else w=$dflt:NTPD_OPTS; fi
    f=$(app_arg_get "$w" "-c|--configfile") && [[ -f $f ]] && conf=$f
  fi
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file found"; return; }
  local files=(); mapfile -t files < <(ntpsec_files "$conf" 0; [[ $kind == sec ]] && for f in "${conf%/*}"/ntp.d/*.conf; do [[ -f $f ]] && ntpsec_files "$f" 0; done)
  app_layers "${files[@]}"
  time_iot_do_servers ntp
  [[ $APP_OS == linux ]] || copy=""
  if [[ $kind == sec && -n $copy ]]; then
    (( ${#NTP_SERVERS[@]} )) && app_set sh "$dflt" IGNORE_DHCP yes "the README's time servers, not those of the network (NTP_SERVERS)"
    [[ $(app_get sh "$dflt" IGNORE_DHCP) == yes ]] && copy=""
  fi
  if [[ -n $copy && -f $copy ]]; then
    d=$(time_iot_server_names "$copy" | sort -u | paste -sd' ' -)
    if (( ${#NTP_SERVERS[@]} )); then
      app_edit "$copy" "only the README's time servers (NTP_SERVERS)" time_iot_servers ntp 1 "${NTP_SERVERS[@]}"
      report "$APP_TITLE: DHCP names time servers on this network and brings them back with its next lease ($copy) - take ntp-servers out of the request in /etc/dhcp/dhclient.conf"
    else info "$APP_TITLE runs with the time servers DHCP names: $d ($copy)"; fi
    facts=$(ntpsec_facts "$kind" "$copy"); [[ $kind == classic && ${NTP_SERVERS[*]} == *pool.ntp.org* ]] && facts+=" pool"
    app_edit "$copy" "others may ask for the time and nothing else (the copy that runs while DHCP names time servers)" ntpsec_stream "$kind" "$facts" 1
    app_nowrite "$copy" "only root changes the time settings"
  fi
  facts=$(ntpsec_facts "$kind" "${_APP_LAYERS[@]}")
  [[ $kind == classic && ${NTP_SERVERS[*]} == *pool.ntp.org* ]] && facts+=" pool"
  app_together
  for f in "${_APP_LAYERS[@]}"; do app_edit "$f" "others may ask for the time and nothing else; no mode 7, checks and log on" ntpsec_stream "$kind" "$facts" "$main"; main=0; done
  app_apart
  [[ $facts == *bcast* ]] && grep -qiE '^[[:space:]]*disable[[:space:]].*auth' "${_APP_LAYERS[@]}" &&
    report "$APP_TITLE believes any time that is broadcast on the network (disable auth) - use keys or a server line when the README does not ask for this"
  for f in "${_APP_LAYERS[@]}"; do
    app_nowrite "$f" "only root changes the time settings"
    grep -qiE '^[[:space:]]*crypto([[:space:]]|$)' "$f" && report "$APP_TITLE: $f uses Autokey (crypto), which is broken - symmetric keys or NTS are the way now"
    grep -qiE '^[[:space:]]*tinker[[:space:]].*panic[[:space:]]+0' "$f" && report "$APP_TITLE: $f lets a time server move the clock by any amount (tinker panic 0)"
    while read -r _ d _; do report "$APP_TITLE: the certificate of $d is not checked (noval in $f)"; done < <(grep -iE '^[[:space:]]*(server|pool)[[:space:]].*[[:space:]]noval([[:space:]]|$)' "$f")
    while IFS= read -r d; do [[ -f $d ]] && app_secret "$d" "$acct" "a private key"; done < <(awk 'tolower($1) == "nts" { for (i = 2; i < NF; i++) if (tolower($i) == "key") { gsub(/"/, "", $(i + 1)); print $(i + 1) } }' "$f")
  done
  while IFS= read -r f; do
    [[ -f $f ]] || continue
    app_secret "$f" "$acct" "the keys of the time service"
    # shellcheck disable=SC2034
    while read -r id type key rest; do
      [[ $id =~ ^[0-9]+$ && -n $key ]] || continue
      app_weak_password "$key" && report "$APP_TITLE: key $id in $f is short or well known - agree on a new one with the machines that use it"
    done <"$f"
  done < <(awk 'tolower($1) == "keys" { gsub(/"/, "", $2); print $2 }' "${_APP_LAYERS[@]}" | sort -u)

  if [[ $APP_OS == freebsd ]]; then
    # rc.d/ntpd picks the ntpd account by itself, and gives it the right to set the clock, only when ntpd_user is not set.
    app_together
    for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/ntpd; do app_drop sh "$f" ntpd_user "the time server needs no root account" if='^(root|0)$'; done
    app_apart
    app_arg_drop rc:ntpd_flags "-u|--user" "the time server needs no root account" value if='^(root|0)'
    app_arg_drop rc:ntpd_flags "-l|--logfile" "its messages were thrown away" value if='^/dev/null$'
    w=$(grep -hoiE '^[[:space:]]*(crypto|driftfile|keys?|logfile|statsdir)' "${_APP_LAYERS[0]}" | grep -vi '^[[:space:]]*logfile' | tr -s ' \t\n' ' ')
    [[ -n ${w// /} ]] && info "$APP_TITLE runs as root because $conf names files of its own ($w); without these lines rc.d/ntpd uses the ntpd account"
  else
    app_arg_drop "$w" "-l|--logfile" "its messages were thrown away" value if='^/dev/null$'
    # The package's start script gives the account; a unit that starts ntpd itself has to.
    # When systemd gives it one (User=), ntpd is not root and could not use -u.
    [[ -n $direct && $(systemctl show -p User --value "$APP_UNIT" 2>/dev/null) =~ ^(root|0)?$ ]] && id "$acct" >/dev/null 2>&1 && app_arg unit "--user|-u" "$acct:$acct" "gives up root after the start" ok='!~^(root|0)'
  fi
  app_commit probe=ntpsec_answers done="others may only ask for the time, keys private, own account"
}

# ---------- OpenNTPD ----------
# ntpd.conf(5) of OpenNTPD. It has no remote control and always gives up root. Changes: NTP_SERVERS, settings only
# writable for root. Reported: it answers every address (the default is none), unnamed servers, unchecked ones.
openntpd_check() { local p=/usr/sbin/ntpd; [[ $APP_OS == freebsd && -x /usr/local/sbin/ntpd ]] && p=/usr/local/sbin/ntpd; "$p" -n -f "$1"; }
openntpd_harden() {
  local conf l
  if [[ $APP_OS == freebsd ]]; then conf=$(time_iot_rc openntpd openntpd_config /usr/local/etc/ntpd.conf); else conf=$(app_arg_get /etc/default/openntpd:DAEMON_OPTS -f) || conf=/etc/openntpd/ntpd.conf; fi
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file found"; return; }
  app_layers "$conf"
  time_iot_do_servers open
  l=$(awk 'tolower($1) == "listen" && $3 ~ /^"?(\*|0\.0\.0\.0|::)"?$/ { print $3; exit }' "$conf")
  [[ -n $l ]] && report "$APP_TITLE gives the time to every network (listen on $l) - right for a time server; when the README only wants the clock set, take the line out"
  grep -qiE '^[[:space:]]*constraints?[[:space:]]' "$conf" && grep -qiE '^[[:space:]]*servers?[[:space:]].*[[:space:]]trusted([[:space:]]|$)' "$conf" &&
    report "$APP_TITLE: a server marked \"trusted\" in $conf is not checked against the constraints"
  app_nowrite "$conf" "only root changes the time settings"
  app_commit check="openntpd_check $conf" done="no remote control, settings only writable for root"
}

# ---------- Avahi ----------
# avahi-daemon.conf(5). Changes: does not announce hardware, system or a workstation entry, wide-area lookups off (their
# answers can be forged) unless browse-domains uses them, packet limit on, gives up root and stays in its chroot.
# Reported: reflector (AVAHI_REFLECTOR="no" turns it off), point-to-point links, announced DNS servers, avahi-dnsconfd,
# services announced by files of no package.
avahi_daemon_check() { # file : avahi-daemon has no config test, and with one word it does not know it does not start
  local b k; b=$(time_iot_bin avahi-daemon) || return 127
  while IFS= read -r k; do
    [[ $k == !* ]] && { echo "$1: ${k#!}"; return 1; }
    grep -qaF -- "$k" "$b" || { echo "$1: avahi-daemon does not know $k"; return 1; }
  done < <(awk '{ t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) } t == "" || t ~ /^[#;%]/ { next }
    t ~ /^\[/ { gsub(/^\[|\].*$/, "", t); print tolower(t); next } !index(t, "=") { print "!no value: " t; next }
    { k = tolower(t); sub(/[ \t]*=.*/, "", k); v = t; sub(/^[^=]*=[ \t]*/, "", v); print k
      if (k ~ /^(ratelimit-.*|.*-max)$/ && v !~ /^[0-9]+$/) print "!no number: " k }' "$1")
}
avahi_daemon_harden() {
  local c=$APP_ETC/avahi/avahi-daemon.conf f w=unit o v; [[ $APP_OS == freebsd ]] && w=rc:avahi_daemon_flags
  f=$(app_arg_get $w "-f|--file") && [[ -f $f ]] && c=$f
  [[ -f $c ]] || { report "$APP_TITLE: no settings file found"; return; }
  app_set ini $c '[publish]publish-hinfo' no "tells the network processor and system" unset=ok
  app_set ini $c '[publish]publish-workstation' no "tells the network this machine's hardware address" unset=ok
  if v=$(app_get ini $c '[server]browse-domains') && [[ -n $v ]]; then info "$APP_TITLE looks up other domains ($v): wide-area left as it is"
  else app_set ini $c '[wide-area]enable-wide-area' no "answers from outside the network can be forged" unset=ok; fi
  # Without these two lines there is no limit at all.
  app_set ini $c '[server]ratelimit-interval-usec' 1000000 "a flood of packets is held back" ok='~^[1-9]'
  app_set ini $c '[server]ratelimit-burst' 1000 "a flood of packets is held back" ok='~^[1-9]'
  if [[ $(app_get ini $c '[reflector]enable-reflector') == [Yy1Tt]* ]]; then
    if [[ ${AVAHI_REFLECTOR,,} == no ]]; then app_set ini $c '[reflector]enable-reflector' no "AVAHI_REFLECTOR"
    elif [[ ${AVAHI_REFLECTOR,,} != yes ]]; then report "$APP_TITLE passes announcements on between networks (enable-reflector) - set AVAHI_REFLECTOR=\"no\" when the README does not ask for it"; fi
  fi
  [[ $(app_get ini $c '[server]allow-point-to-point') == [Yy1Tt]* ]] && report "$APP_TITLE also answers on point-to-point links (allow-point-to-point in $c) - only right for a VPN the README names"
  v=$(app_get ini $c '[publish]publish-dns-servers'); [[ -n $v ]] && report "$APP_TITLE announces DNS servers to the network: $v (publish-dns-servers in $c)"
  app_nowrite $c "only root changes the settings"; app_nowrite "$APP_ETC/avahi/hosts" "it gives names to addresses"
  for f in "$APP_ETC"/avahi/services/*.service; do
    [[ -f $f ]] || continue; app_nowrite "$f" "it announces a service"
    is_pkg_file "$f" || report "$APP_TITLE announces $(sed -n 's,.*<type>[[:space:]]*\([^<]*\)</type>.*,\1,p' "$f" | paste -sd' ' -) from $f (no package installed it) - keep it only when the service is wanted"
  done
  for o in --no-drop-root --no-chroot --no-rlimits --debug; do app_arg_drop $w $o "the protection the package comes with"; done
  # It takes the DNS servers that anybody on the network announces.
  if [[ $APP_OS == linux ]]; then systemctl is-enabled --quiet avahi-dnsconfd 2>/dev/null; else [[ $(time_iot_rc avahi_dnsconfd avahi_dnsconfd_enable NO) == [Yy]* ]]; fi &&
    report "avahi-dnsconfd is on: this machine uses the DNS servers anybody announces on the network - turn it off when the README does not ask for it"
  app_commit check="avahi_daemon_check $c" done="announces no hardware, no wide-area lookups, packet limit on, own account"
}

# ---------- Network UPS Tools ----------
# upsd.conf(5), upsd.users(5), upsmon.conf(5). Changes: files with passwords private, upsmon and upsd not root, debug
# output off, old TLS off when there is a certificate, power events that were ignored are logged, a weak password that
# only this machine's own upsmon uses gets replaced in both files. NUT_LISTEN: the README's addresses.
# Reported: open to every network, other weak passwords, commands from no package, drivers as root, upsset.cgi.
nut_users() { # upsd.users -> name<TAB>password<TAB>rights
  awk 'function out() { if (n != "") print n "\t" p "\t" r; n = p = r = "" }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) } t == "" || t ~ /^#/ { next }
    t ~ /^\[/ { out(); n = t; sub(/^\[/, "", n); sub(/\].*/, "", n); next }
    { k = tolower(t); sub(/[ \t]*[= \t].*/, "", k); v = t; sub(/^[^= \t]+[ \t]*=?[ \t]*/, "", v)
      if (k == "password") { if (v ~ /^"/) { v = substr(v, 2); sub(/".*/, "", v) } else sub(/[ \t]+#.*/, "", v); p = v }
      if (k == "actions" || k == "instcmds") r = r (r == "" ? "" : ", ") v }
    END { out() }' "$1"
}
nut_monitors() { # upsmon.conf -> user<TAB>host for each MONITOR line
  awk 'toupper($1) == "MONITOR" { h = $2; gsub(/"/, "", h); if (!sub(/^[^@]*@/, "", h)) h = "localhost"; if (h !~ /^\[/) sub(/:[0-9]+$/, "", h); else sub(/\]:[0-9]+$/, "]", h); u = $4; gsub(/"/, "", u); print u "\t" h }' "$1"
}
nut_listen_stream() { # file addresses... : LISTEN only on these; an address that is there keeps its port
  local f=$1; shift
  awk -v want="$*" 'BEGIN { n = split(want, W, " "); for (i = 1; i <= n; i++) ok[W[i]] = 1 }
    { L[NR] = $0 } toupper($1) == "LISTEN" { last = NR; if ($3 != "" && $3 !~ /^#/) port = " " $3; if ($2 in ok) seen[$2] = 1; else L[NR] = "# disabled by cp scripts: " $0 }
    function rest(   i) { for (i = 1; i <= n; i++) if (!(W[i] in seen)) print "LISTEN " W[i] port }
    END { for (i = 1; i <= NR; i++) { print L[i]; if (i == last) rest() } if (!last) rest() }' "$f"
}
nut_flag_stream() { awk 'toupper($1) == "NOTIFYFLAG" && toupper($3) ~ /^"?IGNORE"?$/ { sub(/"?[Ii][Gg][Nn][Oo][Rr][Ee]"?/, "SYSLOG") } { print }' "$1"; }
nut_user_pw() { # upsd.users user : a new password. "upsmon primary" below it has no "=": the ini editor takes that for a part of the value
  P=$(app_password "nut-$2") awk -v u="$2" '{ t = $0; sub(/^[ \t]+/, "", t) } t ~ /^\[/ { n = t; sub(/^\[/, "", n); sub(/\].*/, "", n) }
    n == u && tolower(t) ~ /^password[ \t]*=/ { p = $0; sub(/=.*/, "", p); print p "= " ENVIRON["P"]; next } { print }' "$1"
}
nut_monitor_pw() { # dir user : the MONITOR lines of this user get the password that upsd.users has now. A step and not an
  # edit, because an edit's lines go to the log and the masking there does not know the words of a MONITOR line.
  local d=$1 u=$2 p t; p=$(nut_users "$d/upsd.users" | awk -F'\t' -v u="$u" '$1 == u { print $2; exit }'); [[ -n $p ]] || return 1
  [[ -f $CP_BACKUP$d/upsmon.conf ]] || backup_file "$d/upsmon.conf"; t=$(mktemp) || return 1; cp -p "$d/upsmon.conf" "$_APP_T/upsmon.$u" || return 1
  P=$p awk -v u="$u" 'toupper($1) == "MONITOR" { x = $4; gsub(/"/, "", x); if (x == u) { r = $0
      if (match(r, /^[ \t]*[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/)) { a = substr(r, 1, RLENGTH); b = substr(r, RLENGTH + 1)
        if (b ~ /^"/) { b = substr(b, 2); sub(/^[^"]*"/, "", b) } else sub(/^[^ \t]+/, "", b); print a ENVIRON["P"] b; next } } } { print }' "$d/upsmon.conf" >"$t" || return 1
  cat "$t" >"$d/upsmon.conf"; rm -f "$t"
}
nut_monitor_pw_undo() { [[ -f $_APP_T/upsmon.$2 ]] && cat "$_APP_T/upsmon.$2" >"$1/upsmon.conf"; }
nut_check() { # folder : neither has a config test. A running one keeps what it read; started again with such files it ends
  if pgrep -x upsd >/dev/null && ! grep -qE '^[[:space:]]*\[[^]]+\]' "$1/ups.conf"; then echo "$1/ups.conf names no UPS"; return 1; fi
  if pgrep -x upsmon >/dev/null && ! awk 'BEGIN { need = 1 } toupper($1) == "MINSUPPLIES" { need = $2 + 0 } toupper($1) == "MONITOR" && NF > 5 { have += $3 } END { exit have < need }' "$1/upsmon.conf"; then echo "$1/upsmon.conf: its MONITOR lines give less than MINSUPPLIES"; return 1; fi
}
nut_harden() {
  local d=$APP_ETC/nut f u p r h local_=1 only w v ver ask=127.0.0.1 listen=("${NUT_LISTEN[@]}")
  [[ -d $d ]] || { report "$APP_TITLE: no settings folder found"; return; }
  # Only Debian's and Ubuntu's start scripts read MODE.
  [[ $APP_OS == linux && $(app_get sh $d/nut.conf MODE) == none ]] && report "$APP_TITLE: MODE=none in $d/nut.conf, so neither upsd nor upsmon starts - set standalone, netserver or netclient as the README says"

  if [[ -f $d/upsd.conf ]]; then
    if (( ${#listen[@]} )); then
      ask=""; for h in "${listen[@]}"; do [[ $h =~ ^(0\.0\.0\.0|::|\*)$ ]] || time_iot_loopback "$h" && ask=127.0.0.1; done
      # This machine's own upsmon asks at localhost: without that address it would lose the UPS.
      if [[ -z $ask && -f $d/upsmon.conf ]]; then
        while IFS=$'\t' read -r _ h; do time_iot_loopback "$h" && ask=127.0.0.1; done < <(nut_monitors $d/upsmon.conf)
        [[ -n $ask ]] && listen+=(127.0.0.1)
      fi
      if [[ -z $ask ]]; then ask=${listen[0]}; [[ $ask == *:* && $ask != \[* ]] && ask="[$ask]"; fi
      # only this machine, while the config opens upsd's port (3493): the config says both (listen_stays, in red)
      only=1; for h in "${NUT_LISTEN[@]}"; do time_iot_loopback "$h" || only=0; done
      (( only )) && listen_stays "$APP_TITLE" 3493 "" "" "NUT_LISTEN=(${NUT_LISTEN[*]})"
      app_edit $d/upsd.conf "listens only where the README says (NUT_LISTEN)" nut_listen_stream "${listen[@]}"
    fi
    while read -r _ h _; do
      (( ${#listen[@]} )) && ! in_list "$h" "${listen[@]}" && continue
      time_iot_loopback "$h" && continue; local_=0
      [[ $h =~ ^(0\.0\.0\.0|::|\*)$ ]] && ! listen_stays "$APP_TITLE" 3493 LISTEN "$d/upsd.conf" && report "$APP_TITLE: upsd answers every network (LISTEN $h) - set NUT_LISTEN=(127.0.0.1) when the README names no other machine that watches the UPS"
    done < <(awk 'toupper($1) == "LISTEN"' $d/upsd.conf)
    for h in "${NUT_LISTEN[@]}"; do time_iot_loopback "$h" || local_=0; done
    ver=$(upsc -V 2>&1 | grep -oE '[0-9]+\.[0-9]+' | head -1)
    # 2.7 does not know this one.
    if [[ $(printf '%s\n' 2.8 "${ver:-0}" | sort -V | head -1) == 2.8 ]] && { app_get sp $d/upsd.conf CERTFILE || app_get sp $d/upsd.conf CERTPATH; } >/dev/null; then
      app_set sp $d/upsd.conf DISABLE_WEAK_SSL true "only TLS 1.2 and newer"; fi
  fi
  for f in $d/upsd.conf $d/upsmon.conf; do [[ -f $f ]] && app_set sp $f DEBUG_MIN 0 "no debug output" unset=ok; done

  if [[ -f $d/upsd.users ]]; then
    while IFS=$'\t' read -r u p r; do
      app_weak_password "$p" "$u" || continue
      # Without a password line a user cannot sign in at all, so there is nothing to replace. One that may control the UPS
      # (upscmd, upsrw) can be a person's.
      only=0
      if (( local_ )) && [[ -n $p && -z $r ]] && [[ -f $d/upsmon.conf ]] && nut_monitors $d/upsmon.conf | cut -f1 | grep -qxF -- "$u"; then
        only=1; while IFS=$'\t' read -r w h; do [[ $w == "$u" ]] && ! time_iot_loopback "$h" && only=0; done < <(nut_monitors $d/upsmon.conf)
        # A script beside the settings that signs in with it would stop working.
        grep -rwF --exclude=upsd.users --exclude=upsmon.conf -- "$p" $d 2>/dev/null | grep -qvE '^[^:]*:[[:space:]]*#' && only=0
      fi
      if (( only )); then
        app_together
        app_edit $d/upsd.users "a new password for $u, whose weak one only this machine's upsmon uses" nut_user_pw "$u"
        app_do "$d/upsmon.conf: the same new password for $u" nut_monitor_pw nut_monitor_pw_undo $d "$u"
        app_apart
      else report "$APP_TITLE: user '$u' in $d/upsd.users has a weak password${r:+ and may use the UPS ($r)} - set a long one, also in upsmon.conf of each machine that uses it"; fi
    done < <(nut_users $d/upsd.users)
  fi

  if [[ -f $d/upsmon.conf ]]; then
    app_drop sp $d/upsmon.conf RUN_AS_USER "the part that talks to the network needs no root rights" if='^(root|0)$'
    app_edit $d/upsmon.conf "power events are logged" nut_flag_stream
    for w in SHUTDOWNCMD NOTIFYCMD; do v=$(app_get sp $d/upsmon.conf $w) || continue
      if time_iot_unknown "$v"; then h=$REPLY; app_nowrite "$h" "upsmon runs it"; report "$APP_TITLE runs $h ($w in $d/upsmon.conf), from no package - look at what it does"; fi; done
    v=$(app_get sp $d/upsmon.conf SHUTDOWNCMD); [[ $v =~ ^(/usr)?(/s?bin/)?(true|:|echo|logger)([[:space:]]|$) ]] && report "$APP_TITLE does not shut this machine down when the battery is empty (SHUTDOWNCMD \"$v\")"
  fi
  v=$(app_get sp $d/upssched.conf CMDSCRIPT) && time_iot_unknown "$v" && { h=$REPLY; app_nowrite "$h" "upssched runs it"; report "$APP_TITLE runs $h (CMDSCRIPT in $d/upssched.conf), from no package - look at what it does"; }
  [[ -f $d/ups.conf ]] && grep -qiE '^[[:space:]]*user[[:space:]]*=[[:space:]]*"?(root|0)"?[[:space:]]*$' $d/ups.conf && report "$APP_TITLE: a driver runs as root (user = root in $d/ups.conf) - take it out when the driver also starts as nut"
  grep -qE '^[[:space:]]*I_HAVE_SECURED_MY_CGI_DIRECTORY' $d/upsset.conf 2>/dev/null && report "$APP_TITLE: upsset.cgi is on, a web page that controls the UPS ($d/upsset.conf) - only right when the web server asks for a login there"

  for f in upsd.conf upsd.users upsmon.conf ups.conf; do app_secret $d/$f nut "passwords and access rules are in it"; done
  # upsd gives up root before it reads these; while it ran as root nobody noticed that nut cannot.
  if id nut >/dev/null 2>&1; then
    for f in upsd.conf upsd.users ups.conf; do
      [[ -f $d/$f ]] && read -r v h w <<<"$(_app_perm_now "$(_app_real $d/$f)")" && ! time_iot_reads nut "$v" "$h" "$w" && app_do "$d/$f: upsd's own account can read it" time_iot_others_off time_iot_others_on "rights.$f" nut "$d/$f"
    done
  fi
  if [[ $APP_OS == freebsd ]]; then for w in nut_flags nut_upsmon_flags; do app_arg_drop rc:$w -u "needs no root rights" value if='^(root|0)$'; done
  else
    app_arg_drop unit -u "needs no root rights" value if='^(root|0)$'
    [[ $APP_UNIT != nut-monitor && $(systemctl cat nut-monitor 2>/dev/null | grep '^ExecStart=.*/upsmon' | tail -1) =~ [[:space:]]-u[[:space:]]*(root|0)([[:space:]]|$) ]] &&
      report "$APP_TITLE: the unit nut-monitor starts upsmon with -u root - take that out, the part that talks to the network needs no root rights"
  fi
  app_commit check="nut_check $d" probe="upsc -l $ask" done="own account, no debug output, power events logged, settings private"
}

# ---------- apcupsd ----------
# apcupsd.conf(5). It must be root (it shuts the machine down); its network port only reads, and nobody has to sign in there.
# Changes: event log on, log and status file not in a folder of others, scripts from its own folder, status port on this machine or
# APCUPSD_NISIP, settings and event scripts only for root (apcaccess asks the port, so users can still see the state). Limits: at
# least APCUPSD_BATTERYLEVEL and APCUPSD_MINUTES; without them a limit below the package's own (5 per cent, 3 minutes) goes up to
# 10 and 5. Reported: scripts of no package, a weak community or password.
apcupsd_limit() { # conf KEY option-value package's-value ours
  if [[ -n $3 ]]; then app_set sp "$1" "$2" "$3" "APCUPSD_$2: the README's value" ok=">=$3"
  else app_set sp "$1" "$2" "$5" "this machine would go down with an empty battery" ok=">=$4" unset=ok; fi
}
apcupsd_conf() { # apcupsd.conf folder-of-the-package
  local c=$1 d=$2 s t v p k
  app_set sp "$c" EVENTSFILE /var/log/apcupsd.events "power events are kept, where only root writes" ok='!~^(/dev/null|(/usr)?/home/.*|/tmp/.*|/var/tmp/.*|/dev/shm/.*)?$'
  app_set sp "$c" STATFILE /var/log/apcupsd.status "root writes it, so not into a folder of others" ok='!~^((/usr)?/home|/tmp|/var/tmp|/dev/shm)/' unset=ok
  app_set sp "$c" ONBATTERYDELAY 6 "a power failure is noticed in time" ok='<=10' unset=ok
  # Without the line it listens on every address.
  if [[ $(app_get sp "$c" NETSERVER) != [Oo][Ff][Ff] ]]; then
    # A status port moved from the network to this machine: the firewall's rule for it has to go as well.
    v=$(app_get sp "$c" NISIP) || v=0.0.0.0
    p=$(app_get sp "$c" NISPORT) || p=3551; [[ $p =~ ^[0-9]+$ ]] || p=3551
    # APCUPSD_NISIP is 127.0.0.1 unless the config says otherwise: a status port the config opens stays where it is (listen_stays)
    if [[ $v != 127.* && $APCUPSD_NISIP == 127.* ]] && listen_stays "$APP_TITLE status port" "$p" NISIP "$c"; then :
    else
      [[ $v != 127.* && $APCUPSD_NISIP == 127.* ]] && apcupsd_closes+=" $p"
      app_set sp "$c" NISIP "$APCUPSD_NISIP" "the state of the UPS only for this machine or APCUPSD_NISIP"
    fi
  fi
  s=$(app_get sp "$c" SCRIPTDIR) || s=$d
  if [[ ${s%/} != "$d" && -x $d/apccontrol ]]; then app_set sp "$c" SCRIPTDIR "$d" "root runs every script in that folder"; s=$d; fi
  [[ ${s%/} == "$d" ]] || { report "$APP_TITLE runs its scripts from $s and not from $d - look at them"; apcupsd_scripts "${s%/}"; }
  apcupsd_limit "$c" BATTERYLEVEL "$APCUPSD_BATTERYLEVEL" 5 10
  apcupsd_limit "$c" MINUTES "$APCUPSD_MINUTES" 3 5

  t=$(app_get sp "$c" UPSTYPE); v=$(app_get sp "$c" DEVICE); p=""
  case ${t,,} in snmp|netsnmp) p=${v##*:} ;; pcnet) p=$(cut -d: -f3 <<<"$v") ;; esac
  if [[ -n $p ]]; then
    app_weak_password "$p" private public && report "$APP_TITLE: the ${t,,} password or community in DEVICE is short or well known - change it on the UPS and in $c"
  fi
  app_secret "$c" root "it decides what runs on a power failure and can hold the password of a UPS"
}
apcupsd_scripts() { # folder: any program here that is named like an event is run as root when it happens
  local f
  app_nowrite "$1/config" "apccontrol reads it as root"
  for f in "$1"/*; do
    [[ -f $f && -x $f ]] || continue; app_nowrite "$f" "root runs it on a power event"
    [[ ${f##*/} == apccontrol || $f == *.sample ]] && continue
    if [[ -f $f.sample ]]; then cmp -s "$f" "$f.sample" || report "$APP_TITLE runs $f on a power event, which is not as the package has it ($f.sample) - look at what was changed"; continue; fi
    time_iot_unknown "$f" || continue
    if ! is_protected_path "$f" && [[ $(script_kind "$f") == backdoor ]]; then app_do "$f, which hands out a shell, no longer runs on a power event" apcupsd_x_off apcupsd_x_on "$f"; continue; fi
    report "$APP_TITLE runs $f on a power event, from no package - look at what it does"
  done
}
apcupsd_x_off() { chmod a-x "$1"; }
apcupsd_x_on() { chmod 755 "$1"; }
apcupsd_check() { # files : apcupsd has no config test, and with one line it does not know it does not start
  local b f k; b=$(time_iot_bin apcupsd) || return 127
  for f; do
    [[ -f $f ]] || continue
    while IFS= read -r k; do
      [[ $k == !* ]] && { echo "$f: ${k#!} needs a number"; return 1; }
      grep -qaF -- "$k" "$b" || { echo "$f: apcupsd does not know $k"; return 1; }
    done < <(awk '{ sub(/\r$/, "") } /^[ \t]*(#|$)/ { next } { k = toupper($1); print k }
      k ~ /^(BATTERYLEVEL|MINUTES|TIMEOUT|ONBATTERYDELAY|ANNOY|ANNOYDELAY|KILLDELAY|NISPORT|EVENTSFILEMAX|STATTIME|DATATIME|NETTIME)$/ && $2 !~ /^-?[0-9]/ { print "!" k }' "$f")
  done
}
apcupsd_harden() {
  local d=$APP_ETC/apcupsd l c n=0
  local apcupsd_closes=""
  l=$(time_iot_rc apcupsd apcupsd_configs "")   # rc.d/apcupsd can run one daemon for each of several files
  if [[ -z $l ]]; then l=$d/apcupsd.conf; [[ $APP_OS == linux ]] && c=$(app_arg_get unit -f) && l=$c; fi
  for c in $l; do [[ -f $c ]] && { apcupsd_conf "$c" "$d"; n=1; }; done
  (( n )) || { report "$APP_TITLE: no settings file found"; return; }
  apcupsd_scripts "$d"   # apccontrol looks for them here, wherever SCRIPTDIR points
  # It answers on its port only after it tried to reach the UPS; one on the network can take a while.
  app_commit check="apcupsd_check $l" wait=60 closes="${apcupsd_closes# }" done="limits, event log, its own scripts, status port on $APCUPSD_NISIP, settings only for root"
}

# ---------- openHAB ----------
# runtime.cfg (its comments), openhab.org/docs/administration/console.html, Karaf's users.properties. Changes: the console
# only on this machine (or OPENHAB_CONSOLE_REMOTE="yes"), its well-known default password replaced, no Java debug port,
# other web pages may not use the REST API (OPENHAB_CORS="yes" keeps it), own account, passwords and accounts private,
# log on, no untested add-ons. OPENHAB_LOGIN="yes": items only after signing in. Reported: items open to all,
# basic authentication, administrators, extra console users and keys, foreign add-on lists, commands for the exec add-on.
openhab_saved() { # data-folder pid key -> what openHAB remembers from the web page or an earlier start
  sed -n "s/^$3=[A-Z]*\"\\(.*\\)\"\$/\\1/p" "$1/config/${2//.//}.config" 2>/dev/null | tail -1; }
openhab_own() { # pid -> the files of this service alone, where its keys are short: named after it (cors.cfg), or "pid:NAME" in the first line
  local f b l; for f in "$OH_ETC"/services/*.cfg; do
    [[ -f $f ]] || continue; b=${f##*/}; b=${b%.cfg}; [[ $b == *.* ]] || b=org.openhab.$b
    IFS= read -r l <"$f"; [[ $l =~ ^pid:[[:space:]]*([^[:space:]]+) ]] && b=${BASH_REMATCH[1]}
    [[ $b == "$1" ]] && printf '%s\n' "$f"
  done; }
openhab_get() { # pid key -> its value: in the service's own file, in any other one, or what openHAB remembers
  local f; while IFS= read -r f; do app_get eq "$f" "$2" && return; done < <(openhab_own "$1")
  app_get eq @ "$1:$2" || openhab_saved "$OH_DATA" "$1" "$2"; }
openhab_cfg() { # pid key value why : a setting of runtime.cfg; set there too when only openHAB's memory has it wrong
  local k="$1:$2" s f o=unset=ok own=0
  while IFS= read -r f; do app_get eq "$f" "$2" >/dev/null && { own=1; app_set eq "$f" "$2" "$3" "$4"; }; done < <(openhab_own "$1")
  (( own )) && { app_get eq @ "$k" >/dev/null && app_set eq @ "$k" "$3" "$4"; return 0; }
  s=$(openhab_saved "$OH_DATA" "$1" "$2"); [[ -n $s && ${s,,} != "$3" ]] && o=ok="~^$3\$"
  app_set eq @ "$k" "$3" "$4" "$o"
}
openhab_jdwp_stream() { # file variable : Java's debug agent out of the options
  awk -v k="$2" '{ t = $0; sub(/^[ \t]*(export[ \t]+)?/, "", t)
    if (index(t, k "=") == 1) { gsub(/-(agentlib:|X?run)jdwp[^ \t"\047]*[ \t]*/, ""); gsub(/-Xdebug[ \t]*/, "") } print }' "$1"; }
openhab_names() { awk -F= '/^[ \t]*[#!]/ || !/=/ { next } { k = $1; gsub(/[ \t]/, "", k); if (k !~ /^_g_/) print k }' "$1"; }   # users.properties, keys.properties -> the users
openhab_admins() { # users.json -> the names of those with the role administrator
  awk '/"name":/ { n = $0; sub(/.*"name":[ \t]*"/, "", n); sub(/".*/, "", n) } /"roles":/ { r = 1 } r && /"administrator"/ { print n } r && /\]/ { r = 0 }' "$1"; }
openhab_harden() {
  local priv=() etc=$APP_ETC/openhab data=/var/lib/openhab def=/etc/default/openhab port=8080 ip=127.0.0.1 f k="" v w debug="" OH_DATA OH_ETC k1
  if [[ $APP_OS == freebsd ]]; then
    data=$(time_iot_rc openhab openhab_userdata_dir /var/db/openhab/userdata); etc=$(time_iot_rc openhab openhab_conf_dir $etc)
    port=$(time_iot_rc openhab openhab_http_port 8080); ip=$(time_iot_rc openhab openhab_listen_address 127.0.0.1)
  else
    data=$(app_get sh $def OPENHAB_USERDATA || echo $data); etc=$(app_get sh $def OPENHAB_CONF || echo "$etc")
    port=$(app_get sh $def OPENHAB_HTTP_PORT || echo 8080); ip=$(app_get sh $def OPENHAB_HTTP_ADDRESS || echo 127.0.0.1)
  fi
  [[ $ip == 0.0.0.0 ]] && ip=127.0.0.1
  OH_DATA=$data; OH_ETC=$etc; [[ -d $etc ]] || { report "$APP_TITLE: no settings folder found"; return; }
  local cfg=$etc/services/runtime.cfg; local more=(); for f in "$etc"/services/*.cfg; do [[ $f == "$cfg" ]] || more+=("$f"); done
  app_layers "$cfg" "${more[@]}"
  [[ -f $cfg ]] || info "$APP_TITLE: there is no $cfg"

  app_user openhab "the home server needs no root rights" own="$data $etc /var/log/openhab"

  # ----- who may use it -----
  if [[ ${OPENHAB_LOGIN,,} == yes ]]; then
    while IFS= read -r f; do
      app_get eq "$f" implicitUserRole >/dev/null && { k=own; app_set eq "$f" implicitUserRole false "OPENHAB_LOGIN"; }
      app_drop eq "$f" trustedNetworks "these networks needed no login" if='(0\.0\.0\.0|::)/0'
    done < <(openhab_own org.openhab.restauth)
    if [[ $k != own ]] || app_get eq @ org.openhab.restauth:implicitUserRole >/dev/null; then app_set eq @ org.openhab.restauth:implicitUserRole false "OPENHAB_LOGIN"; fi
    app_drop eq @ org.openhab.restauth:trustedNetworks "these networks needed no login" if='(0\.0\.0\.0|::)/0'
  else
    v=$(openhab_get org.openhab.restauth implicitUserRole)
    if [[ ${v,,} != false ]]; then report "$APP_TITLE: everybody who reaches port $port can see and switch items without signing in (its default) - set OPENHAB_LOGIN=\"yes\" when the README wants a login"
    elif [[ $(openhab_get org.openhab.restauth trustedNetworks) =~ (0\.0\.0\.0|::)/0 ]]; then report "$APP_TITLE: trustedNetworks lets every address in without signing in - name the README's networks, or set OPENHAB_LOGIN=\"yes\""; fi
  fi
  v=$(openhab_get org.openhab.restauth allowBasicAuth)
  [[ ${v,,} == true ]] && report "$APP_TITLE takes user name and password with each request (allowBasicAuth) - API tokens are safer; turn it off when no program needs it"
  if [[ ${OPENHAB_CORS,,} != yes ]]; then openhab_cfg org.openhab.cors enable false "any web page a user opens could switch items"; fi
  openhab_cfg org.openhab.marketplace showUnpublished false "add-ons that nobody has checked"
  openhab_cfg org.openhab.jsonaddonservice showUnstable false "add-ons that nobody has tested"
  v=$(openhab_get org.openhab.jsonaddonservice urls); [[ -n $v ]] && report "$APP_TITLE offers add-ons from another source: $v (jsonaddonservice:urls) - they run with all its rights"
  v=$(openhab_get org.openhab.inbox autoApprove); [[ ${v,,} == true ]] && report "$APP_TITLE adds every device it finds without asking (inbox:autoApprove)"

  # ----- the console -----
  k1=$data/etc/org.apache.karaf.shell.cfg
  # What openHAB remembers can be older than this file of the console.
  w=$(openhab_get org.apache.karaf.shell sshHost); v=$(app_get eq "$k1" sshHost) && { [[ -z $w ]] || time_iot_loopback "$w"; } && w=$v
  if [[ -n $w ]] && ! time_iot_loopback "$w"; then
    if [[ ${OPENHAB_CONSOLE_REMOTE,,} == yes ]]; then info "$APP_TITLE: the console listens on $w (the config asks for it)"
    elif listen_stays "$APP_TITLE console" 8101 sshHost "$k1"; then :
    else
      app_together; openhab_cfg org.apache.karaf.shell sshHost 127.0.0.1 "the console controls everything"; app_set eq "$k1" sshHost 127.0.0.1 "the console controls everything" unset=ok; app_apart
    fi
  fi
  f=$data/etc/users.properties
  if [[ -f $f ]]; then
    v=$(app_get eq "$f" openhab)
    # The password every openHAB starts with, as text or as the SHA-256 it becomes at the first login.
    if [[ $v =~ ^(habopen|\{CRYPT\}4[Ff]61[Aa]0[Ff][Dd]056[Bb][Cc]0[Ff][Dd]8231899[0-9A-Fa-f]+\{CRYPT\})(,.*)?$ ]]; then
      app_set eq "$f" openhab "$(app_password openhab-console)${BASH_REMATCH[2]}" "the console's default password is known to everybody" secret
    elif [[ -n $v && $v != "{CRYPT}"* ]] && app_weak_password "${v%%,*}" habopen; then report "$APP_TITLE: the console password in $f is weak"; fi
    while IFS= read -r v; do [[ $v == openhab ]] || report "$APP_TITLE: the console has another user, '$v' ($f)"; done < <(openhab_names "$f")
  fi
  while IFS= read -r v; do report "$APP_TITLE: a key opens the console for '$v' ($data/etc/keys.properties)"; done < <(openhab_names "$data/etc/keys.properties" 2>/dev/null)
  v=$(openhab_admins "$data/jsondb/users.json" 2>/dev/null | paste -sd' ' -); [[ -n $v ]] && report "$APP_TITLE: administrators of the web page: $v - each one should be in the README"

  # ----- how it is started -----
  if [[ $APP_OS == freebsd ]]; then
    v=$(time_iot_rc openhab openhab_java_opts "")
    [[ $v == *jdwp* ]] && for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/openhab; do app_edit "$f" "no Java debug port, it runs any code" openhab_jdwp_stream openhab_java_opts; done
  else
    v=$(app_get sh $def EXTRA_JAVA_OPTS)
    [[ $v == *jdwp* ]] && app_edit $def "no Java debug port, it runs any code" openhab_jdwp_stream EXTRA_JAVA_OPTS
    [[ $(app_get sh $def OPENHAB_STARTMODE) == *debug* ]] && debug+=" $(app_get sh $def JAVA_DEBUG_PORT || echo 5005)"
    app_drop sh $def OPENHAB_STARTMODE "no Java debug port, it runs any code" if='debug'
    [[ -n $(app_get sh $def KARAF_DEBUG) ]] && debug+=" $(app_get sh $def JAVA_DEBUG_PORT || echo 5005)"
    app_drop sh $def KARAF_DEBUG "no Java debug port, it runs any code"
    app_nowrite $def "it decides how openHAB starts"
  fi
  [[ $v =~ address=([^,[:space:]]*:)?([0-9]+) ]] && debug+=" ${BASH_REMATCH[2]}"
  [[ $v == *jmxremote.authenticate=false* ]] && report "$APP_TITLE: Java's management port has no login (jmxremote.authenticate=false in its Java options)"
  [[ -f $data/etc/log4j2.xml ]] && app_set xml "$data/etc/log4j2.xml" Configuration/Loggers/Root@level WARN "its log was off" ok='!~^off$'

  # ----- files -----
  mapfile -t priv < <(grep -lriE '^[^#/]*(password|passwd|secret|token|api_?key)[a-z]*[[:space:]]*=[[:space:]]*[^[:space:]]' "$etc/services" "$etc/things" "$etc/persistence" 2>/dev/null)
  time_iot_private openhab "accounts, tokens and passwords are in it" "$data/etc/users.properties" "$data/etc/keys.properties" "$data/jsondb" "$data/secrets" "${priv[@]}"
  while IFS= read -r v; do [[ -n $v && $v != \#* ]] || continue
    time_iot_unknown "$v" && { f=$REPLY; app_nowrite "$f" "openHAB runs it"; report "$APP_TITLE may run $f ($etc/misc/exec.whitelist), from no package - look at what it does"; }
  done < <(cat "$etc/misc/exec.whitelist" 2>/dev/null)
  app_commit wait=120 closes="$debug" probe="app_http_ok http://$ip:$port/rest/" done="console on this machine only, no default password, no debug port, passwords private"
}
