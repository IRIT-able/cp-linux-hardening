#!/usr/bin/env bash
# Offline: the CUPS helpers of lib/common.sh (cups_kv_get, cups_kv_stream, cups_want). Run: bash tests/sh/test-cups.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for fn in cups_kv_get cups_kv_stream cups_want _cups_in_group cups_group_admins cups_backend_stock cups_alias_stream cups_convs_bad; do
  eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\)" {on=1} on {print} on && (/^}/ || /^[a-z_]+\(\) \{.*\}; *$/) {exit}' "$REPO/lib/common.sh")"
done
cat >"$T/cupsd.conf" <<'C'
LogLevel none
# ServerTokens Full
serverTokens Full
Port 631
DefaultEncryption Never
<Location />
  Order allow,deny
</Location>
C
eq "get is case-blind" "Full" "$(cups_kv_get "$T/cupsd.conf" ServerTokens)"
eq "get unset" "" "$(cups_kv_get "$T/cupsd.conf" WebInterface)"
eq "want tokens" "ProductOnly" "$(cups_want ServerTokens Full)"
eq "want tokens unset" "ProductOnly" "$(cups_want ServerTokens '')"
eq "tokens fine" "" "$(cups_want ServerTokens Major)"
eq "loglevel none" "warn" "$(cups_want LogLevel none)"
eq "loglevel unset" "warn" "$(cups_want LogLevel '')"
eq "loglevel fine" "" "$(cups_want LogLevel info)"
eq "encryption never" "IfRequested" "$(cups_want DefaultEncryption Never)"
eq "encryption fine" "" "$(cups_want DefaultEncryption Required)"
eq "filedevice yes" "No" "$(cups_want FileDevice Yes)"
eq "filedevice fine" "" "$(cups_want FileDevice No)"
eq "sysgroup extra" "lpadmin" "$(cups_want SystemGroup 'lpadmin users')"
eq "sysgroup only stranger" "lpadmin" "$(cups_want SystemGroup 'printdesk')"
eq "sysgroup fine" "" "$(cups_want SystemGroup 'lpadmin root')"
eq "browsed cups dnssd" "dnssd" "$(cups_want BrowseRemoteProtocols 'dnssd cups')"
eq "browsed cups only" "dnssd" "$(cups_want BrowseRemoteProtocols 'cups')"
eq "browsed fine" "" "$(cups_want BrowseRemoteProtocols 'dnssd')"
cups_kv_stream "$T/cupsd.conf" ServerTokens ProductOnly >"$T/o1"
eq "set replaces the active line once" "ServerTokens ProductOnly" "$(grep -i '^servertokens' "$T/o1")"
eq "set keeps the comment" "# ServerTokens Full" "$(grep '^#' "$T/o1")"
eq "set keeps the rest" "8" "$(wc -l <"$T/o1" | tr -d ' ')"
cups_kv_stream "$T/cupsd.conf" WebInterface No >"$T/o2"
eq "set appends a missing key" "WebInterface No" "$(tail -1 "$T/o2")"
# Stock backends: a hard link or copy of backend-available/<name> is stock even when dpkg does not list it.
is_pkg_file() { [[ $(basename "$1") == ipp ]]; }
mkdir -p "$T/cups/backend" "$T/cups/backend-available"
printf '#!/bin/sh\n# usb\n' >"$T/cups/backend-available/usb"; ln "$T/cups/backend-available/usb" "$T/cups/backend/usb"
printf '#!/bin/sh\n# lpd\n' >"$T/cups/backend-available/lpd"; cp "$T/cups/backend-available/lpd" "$T/cups/backend/lpd"
printf '#!/bin/sh\n# changed\n' >"$T/cups/backend-available/socket"; printf '#!/bin/sh\n# planted\n' >"$T/cups/backend/socket"
printf '#!/bin/sh\n' >"$T/cups/backend/ipp"; printf '#!/bin/sh\n' >"$T/cups/backend/oddsync"
ln "$T/cups/backend-available/usb" "$T/cups/backend/usbalias"
for b in usb lpd socket ipp oddsync usbalias; do cups_backend_stock "$T/cups/backend/$b" && r=stock || r=foreign; eq "backend $b" \
  "$(case $b in usb|lpd|ipp|usbalias) echo stock;; *) echo foreign;; esac)" "$r"; done

# access log, sandbox, file permissions; ServerAlias; conversion filters from no package
eq "AccessLogLevel none" actions "$(cups_want AccessLogLevel none)"
eq "AccessLogLevel actions kept" "" "$(cups_want AccessLogLevel actions)"
eq "Sandboxing relaxed" strict "$(cups_want Sandboxing Relaxed)"
eq "Sandboxing strict kept" "" "$(cups_want Sandboxing strict)"
eq "LogFilePerm 0666" 0640 "$(cups_want LogFilePerm 0666)"
eq "LogFilePerm 0644 (others read)" 0640 "$(cups_want LogFilePerm 0644)"
eq "LogFilePerm 0600 kept" "" "$(cups_want LogFilePerm 0600)"
CUPS_SYSGROUP_DEFAULT=wheel; eq "sysgroup FreeBSD extra" "wheel" "$(cups_want SystemGroup "wheel nogroup")"; eq "sysgroup FreeBSD stranger only" "wheel" "$(cups_want SystemGroup "printdesk")"; unset CUPS_SYSGROUP_DEFAULT
getent() { case $1:$2 in group:printdesk) echo "printdesk:x:2001:zorvat,brannoch" ;; group:techs) echo "techs:x:2002:" ;; group:lpadmin) echo "lpadmin:x:120:ada" ;;
  group:wheel) echo "wheel:x:0:root,ada" ;; group:operator) echo "operator:x:5:root,ada" ;; passwd:ada) echo "ada:x:1007:1007::/home/ada:/bin/sh" ;;
  passwd:brannoch) echo "brannoch:x:1005:1005::/home/brannoch:/bin/sh" ;; passwd:tefka) echo "tefka:x:1006:2002::/home/tefka:/bin/sh" ;; *) return 2 ;; esac; }
AUTHORIZED_ADMINS=(brannoch tefka)
eq "sysgroup keeps a group with an admin as member" "" "$(cups_want SystemGroup "lpadmin printdesk")"
eq "sysgroup keeps a group that is an admin's primary group" "" "$(cups_want SystemGroup "lpadmin techs")"
eq "which admins" "brannoch" "$(cups_group_admins printdesk)"
AUTHORIZED_ADMINS=(zorvat2); eq "no admin in it: dropped" "lpadmin" "$(cups_want SystemGroup "lpadmin printdesk")"
AUTHORIZED_ADMINS=(ada); eq "an admin who is in lpadmin keeps no other group" "lpadmin" "$(cups_want SystemGroup "lpadmin operator")"
CUPS_SYSGROUP_DEFAULT=wheel; eq "FreeBSD: an admin in wheel keeps no other group" "wheel" "$(cups_want SystemGroup "wheel operator")"; unset CUPS_SYSGROUP_DEFAULT
unset -f getent; AUTHORIZED_ADMINS=()
eq "LogFilePerm 0640 kept" "" "$(cups_want LogFilePerm 0640)"
eq "ConfigFilePerm 0644" 0640 "$(cups_want ConfigFilePerm 0644)"
eq "ConfigFilePerm 0640 kept" "" "$(cups_want ConfigFilePerm 0640)"
printf 'Port 631\nServerAlias *\nServerAlias print.local\n' >"$T/alias.conf"
eq "ServerAlias * commented" "Port 631|# disabled by cp scripts: ServerAlias *|ServerAlias print.local" "$(cups_alias_stream "$T/alias.conf" "" | paste -sd'|' -)"
eq "every ServerAlias commented with no" 2 "$(cups_alias_stream "$T/alias.conf" no | grep -c '^# disabled')"
mkdir -p "$T/lf"; printf '#!/bin/sh\n' >"$T/lf/stash"; chmod 755 "$T/lf/stash"
is_pkg_file() { [[ $1 != "$T/lf/stash" ]]; }
printf '# local rules\napplication/pdf application/vnd.cups-pdf 66 pdftopdf\napplication/postscript\tapplication/vnd.cups-postscript  0  %s\n' "$T/lf/stash" >"$T/local.convs"
eq "convs filter from no package" "application/postscript application/vnd.cups-postscript 0 $T/lf/stash" "$(cups_convs_bad "$T/local.convs")"
printf 'application/postscript application/vnd.cups-postscript 0 %s' "$T/lf/stash" >"$T/nonl.convs"   # no final newline
eq "convs: a last line without a newline is read" 1 "$(cups_convs_bad "$T/nonl.convs" | grep -c stash)"

echo "cups: $pass passed, $fail failed"; (( fail == 0 ))
