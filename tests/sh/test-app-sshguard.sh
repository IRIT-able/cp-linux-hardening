#!/usr/bin/env bash
# lib/apps/sshguard.sh with the real sshguard package's settings file on a stand-in Linux and FreeBSD: weak limits are
# raised, a POST_PARSER and a friends-list entry for every address go, FreeBSD's overruling start-up flags go; the file
# still reads as a shell file, a good file and a README's own numbers are left alone.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need sshguard sshguard
STOCK=$(dpkg -L sshguard 2>/dev/null | grep -m1 '/sshguard.conf$'); [[ -f $STOCK ]] || STOCK=/etc/sshguard/sshguard.conf
cp "$STOCK" "$HW/stock.conf"
mkdir -p /opt/sample/bin; printf '#!/bin/sh\nexec cat\n' >/opt/sample/bin/reader; chmod 755 /opt/sample/bin/reader
weak() { # conf friends-file
  { grep -vE '^[[:space:]]*(THRESHOLD|BLOCK_TIME|DETECTION_TIME|IPV4_SUBNET|IPV6_SUBNET|WHITELIST_FILE|POST_PARSER|LOGREADER)=' "$HW/stock.conf"
    printf 'THRESHOLD=400\nBLOCK_TIME=30\nDETECTION_TIME=60\nIPV4_SUBNET=8\nIPV6_SUBNET=16\n'
    printf 'WHITELIST_FILE=%s\nPOST_PARSER="grep -v 192.0.2.7"\nLOGREADER="LANG=C /opt/sample/bin/reader"\n' "$2"; } >"$1"
  printf '# the office\n10.20.30.0/24\n0.0.0.0/0\n' >"$2"; chmod 666 "$1" "$2"; }
reads() { sh -c ". '$1' && [ -n \"\$THRESHOLD\" ]" >/dev/null 2>&1 && echo yes || echo no; }   # sshguard sources it
for sys in linux freebsd; do
  apps_env $sys sshguard; apps_conf 'REQUIRED_SERVICES=(sshguard)'
  if [[ $sys == linux ]]; then C=/etc/sshguard/sshguard.conf; W=/etc/sshguard/whitelist; F=""
  else C=/usr/local/etc/sshguard.conf; W=/usr/local/etc/sshguard.whitelist; F=/etc/rc.conf
    printf 'sshguard_enable="YES"\nsshguard_flags="-a 400 -p 30 -w 0.0.0.0/0 -w 10.20.30.0/24"\nsshguard_danger_thresh="400"\nsshguard_release_interval="30"\n' >$F; fi
  mkdir -p ${C%/*}; weak $C $W
  svc sshguard; svc_hook sshguard "sh -c '. $C && [ -n \"\$THRESHOLD\" ]'"
  app_cycle $C $W $F
  eq "$sys: limits raised to the defaults" "30 120 1800" "$(. $C; echo $THRESHOLD $BLOCK_TIME $DETECTION_TIME)"
  eq "$sys: a block covers a sensible network" "32 128" "$(. $C; echo $IPV4_SUBNET $IPV6_SUBNET)"
  eq "$sys: POST_PARSER commented out" "0 1" "$(grep -c '^POST_PARSER=' $C) $(grep -c 'POST_PARSER=.*192.0.2.7' $C)"
  eq "$sys: the friends-list entry for every address goes, the office stays" "0 1" "$(grep -c '^0.0.0.0/0' $W) $(grep -cx '10.20.30.0/24' $W)"
  eq "$sys: a log reader from no package is named" 1 "$(has 'LOGREADER runs /opt/sample/bin/reader, a program from no package')"
  eq "$sys: only root changes the settings and the friends list" "644 644" "$(mode $C | cut -d' ' -f1) $(mode $W | cut -d' ' -f1)"
  eq "$sys: the settings still read as a shell file" yes "$(reads $C)"
  if [[ $sys == freebsd ]]; then
    eq "freebsd: overruling flags and -w for everyone go, -w for the office stays" "-w 10.20.30.0/24" "$(. $F; echo $sshguard_flags)"
    eq "freebsd: rc.conf limits meet the same numbers" "30 120" "$(. $F; echo $sshguard_danger_thresh $sshguard_release_interval)"
  fi
  apps_stop
done

# The README's numbers; a kept POST_PARSER; a good file is left alone
apps_env linux sshguard; apps_conf 'REQUIRED_SERVICES=(sshguard)' 'SSHGUARD_THRESHOLD="40"' 'SSHGUARD_BLOCK_TIME="600"' 'SSHGUARD_POST_PARSER_KEEP="yes"'
C=/etc/sshguard/sshguard.conf; W=/etc/sshguard/whitelist; weak $C $W; svc sshguard; app_run --apply
eq "README numbers: at most 40 points, at least 600 seconds" "40 600" "$(. $C; echo $THRESHOLD $BLOCK_TIME)"
eq "SSHGUARD_POST_PARSER_KEEP=yes keeps it and names it" "1 1" "$(grep -c '^POST_PARSER=' $C) $(has 'kept: SSHGUARD_POST_PARSER_KEEP')"
{ grep -vE '^[[:space:]]*(THRESHOLD|BLOCK_TIME|WHITELIST_FILE|POST_PARSER|LOGREADER)=' "$HW/stock.conf"; printf 'THRESHOLD=20\nBLOCK_TIME=900\nWHITELIST_FILE=%s\n' $W; } >$C
printf '10.20.30.0/24\n' >$W; chmod 644 $C $W; cp $C "$HW/good"; cp $W "$HW/goodw"
apps_conf 'REQUIRED_SERVICES=(sshguard)'; app_run --apply
eq "a good file stays as it is (stricter numbers too)" "" "$(diff "$HW/good" $C; diff "$HW/goodw" $W)"
apps_env linux sshguard; app_run --audit; eq "not required: not reviewed" 1 "$(has 'sshguard is installed but not in REQUIRED_SERVICES')"
apps_end
