#!/usr/bin/env bash
# 110-apps-desktop.sh, Samba: names and values in any case and every legal spelling, no server that speaks SMB1 at most, the
# README's guest share kept whatever its case, and what stays in force through an include is named. testparm and smbclient
# judge the result when they are installed. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-samba: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/samba; REAL=0; command -v testparm >/dev/null && REAL=1
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
# prints the settings, included files too
(( REAL )) || printf '#!/bin/bash\nf=${!#}; while IFS= read -r l; do if [[ $l == *include\\ =* ]]; then cat "${l##*= }"; else echo "$l"; fi; done <"$f"\n' >"$W/stub/testparm"
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
F=/etc/samba/smb.conf; [[ -f $F ]] && cp -a $F "$W/orig"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(smbd)\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
get() { awk -F' *= *' -v s="[$1]" -v k="$2" '/^\[/ {on = ($0 == s); next} on { x = $1; sub(/^[ \t]+/, "", x); if (x == k) v = $2 } END {print v}' $F; }
cat >$F <<'C'
[global]
   server min protocol = nt1
   server max protocol = NT1
   lanman auth = on
[Public]
   path = /srv/qa-pub
   guest ok = yes
   force create mode = 0666
   force directory mode = 0777
[desk]
   path = /srv/qa-desk
   guest ok = on
   wide links = on
   force user = root
C
run q1 'SAMBA_GUEST_SHARES=(public)'
eq "lowest and highest protocol" "SMB2 SMB3" "$(get global 'server min protocol') $(get global 'server max protocol')"
eq "\"on\" is yes" "no no no" "$(get global 'lanman auth') $(get desk 'guest ok') $(get desk 'wide links')"
eq "the README's guest share in another case" yes "$(get Public 'guest ok')"
eq "forced modes without write for others" "0664 0775" "$(get Public 'force create mode') $(get Public 'force directory mode')"
eq "force user = root stays, named at the end of the run" "root 1" "$(get desk 'force user') $(grep -c '\[desk\] force user = root' "$W/st/cp-warn-q1.txt")"
s=$(cat $F); run q2 'SAMBA_GUEST_SHARES=(public)'; eq "second run changes nothing" "$s 0" "$(cat $F) $(grep -c 'CHANGED\] samba' "$W/out")"
printf '[global]\n   min protocol = LANMAN1\n   protocol = NT1\n   include = /etc/samba/qa-shares.conf\n' >$F; printf '[yard]\n   path = /srv/qa-desk\n   guest ok = yes\n' >/etc/samba/qa-shares.conf
run q3 'SAMBA_GUEST_SHARES=(dropbox)'
eq "older names of the settings" "SMB2 SMB3" "$(get global 'server min protocol') $(get global 'server max protocol')"
eq "a guest share in an included file is named" 1 "$(grep -c '\[yard\] guest ok = yes' "$W/st/cp-warn-q3.txt")"
eq "a share name the file does not have is reported" 1 "$(grep -c 'has no share \[dropbox\]' "$W/out")"
run q4 'SAMBA_GUEST_SHARES=(dropbox)'; eq "no OK while something is left" 0 "$(grep -c 'OK\] samba: no SMB1' "$W/out")"
if (( REAL )) && command -v smbd >/dev/null && command -v smbclient >/dev/null; then
  mkdir -p /srv/qa-pub /run/samba; echo a >/srv/qa-pub/a.txt
  printf '[global]\n   server min protocol = NT1\n   server max protocol = NT1\n   map to guest = bad user\n[Public]\n   path = /srv/qa-pub\n   guest ok = yes\n' >$F
  run q5 'SAMBA_GUEST_SHARES=(public)'; smbd -D; sleep 3
  eq "a guest can still open the share" 1 "$(smbclient -N //127.0.0.1/public -c 'ls a.txt' 2>&1 | grep -c 'a.txt')"; pkill -x smbd
fi
rm -f $F /etc/samba/qa-shares.conf; [[ -f $W/orig ]] && mv "$W/orig" $F
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-samba: $pass passed, $fail failed"; (( fail == 0 ))
