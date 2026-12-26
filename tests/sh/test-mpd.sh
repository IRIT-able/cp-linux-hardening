#!/usr/bin/env bash
# mpd_conf_stream (lib/common.sh), used by 50-services.sh. With mpd installed, the stock mpd.conf only gains
# follow_outside_symlinks and zeroconf_enabled lines, and the real mpd reads the result (mpd --no-daemon checks it).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^mpd_conf_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' 'music_directory "/srv/qa/music"' 'user "root"' 'bind_to_address "any"' 'port "6600"' \
  'password "qa-staff@read,add,control"' 'default_permissions "read,add,control,admin"' 'follow_outside_symlinks "yes"' \
  'zeroconf_enabled "yes"' 'max_connections "500"' 'audio_output {' '  type "null"' '  name "x"' '  user "root"' '}' >"$T/mpd.conf"
g() { awk -v k="$1" '$1==k {v=$0; sub(/^[^"]*"/,"",v); sub(/".*/,"",v); print v; exit}' "$2"; }
MPD_MAX_CONNECTIONS=20; mpd_conf_stream "$T/mpd.conf" >"$T/o"
eq "no files outside the music folder" no "$(g follow_outside_symlinks "$T/o")"
eq "no zeroconf" no "$(g zeroconf_enabled "$T/o")"
eq "connection limit from the README" 20 "$(g max_connections "$T/o")"
eq "guests only read" read "$(g default_permissions "$T/o")"
eq "port, address and password kept" "6600 any qa-staff@read,add,control" "$(g port "$T/o") $(g bind_to_address "$T/o") $(g password "$T/o")"
eq "a user line inside audio_output is left" 1 "$(grep -cx '  user "root"' "$T/o")"
if id mpd >/dev/null 2>&1; then eq "runs as mpd" mpd "$(g user "$T/o")"; else eq "no mpd account: user left" root "$(g user "$T/o")"; fi
mpd_conf_stream "$T/o" >"$T/o2"; eq "a hardened file is unchanged" 1 "$(cmp -s "$T/o" "$T/o2" && echo 1)"
MPD_MAX_CONNECTIONS=""; printf 'max_connections "40"\n' >"$T/m.conf"
eq "a limit under 100 is kept" 40 "$(mpd_conf_stream "$T/m.conf" | g max_connections /dev/stdin)"
eq "no password: default_permissions not added" 0 "$(mpd_conf_stream "$T/m.conf" | grep -c default_permissions)"
eq "missing lines added" "no no" "$(mpd_conf_stream "$T/m.conf" | g follow_outside_symlinks /dev/stdin) $(mpd_conf_stream "$T/m.conf" | g zeroconf_enabled /dev/stdin)"
printf '%s\n' 'user "root"' 'audio_output { # the hall' '  type "httpd"' '  password "x"' '}' 'default_permissions "read,add"' 'filesystem_charset "{" # {' >"$T/c.conf"; MPD_MAX_CONNECTIONS="" mpd_conf_stream "$T/c.conf" player >"$T/c1"
eq "a block with a comment behind the brace: its password is not the server's" 'read,add 1' "$(g default_permissions "$T/c1") $(grep -c '^  password "x"' "$T/c1")"
eq "the account that is asked for, or root stays" "player root" "$(g user "$T/c1") $(mpd_conf_stream "$T/c.conf" "" | g user /dev/stdin)"
if [[ -f /etc/mpd.conf ]] && command -v mpd >/dev/null 2>&1; then
  eq "stock mpd.conf: two lines added, none changed" "2 0" "$(diff <(mpd_conf_stream /etc/mpd.conf) /etc/mpd.conf | grep -c '^<') $(diff <(mpd_conf_stream /etc/mpd.conf) /etc/mpd.conf | grep -c '^>')"
  mkdir -p "$T/music" "$T/pl"; sed -e "s|/srv/qa/music|$T/music|" "$T/o" | grep -v '^user ' >"$T/run.conf"
  printf 'playlist_directory "%s/pl"\ndb_file "%s/db"\nstate_file "%s/state"\npid_file "%s/pid"\nlog_file "%s/log"\n' "$T" "$T" "$T" "$T" "$T" >>"$T/run.conf"
  sed -i 's/^port "6600"/port "16600"/; s/^bind_to_address "any"/bind_to_address "127.0.0.1"/' "$T/run.conf"
  timeout 5 mpd --no-daemon "$T/run.conf" >"$T/mpd.out" 2>&1; rc=$?
  eq "the real mpd accepts the result (runs until stopped)" 124 "$rc"
fi
echo "mpd: $pass passed, $fail failed"; (( fail == 0 ))
