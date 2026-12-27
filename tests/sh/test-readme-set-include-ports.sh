#!/usr/bin/env bash
# README_SETTINGS drops an include line, and the up-check after it (lib/apps.sh _app_bounce), as Linux and as FreeBSD: what the dropped
# file served may stop listening; after a put-back a program that runs again is not "dead" when a port stays away for a reason
# outside these settings (this run took away the program behind it).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_ERR_OK='NOT_SET'
APPS_DIR=$HW/apps; export APPS_DIR; mkdir -p "$APPS_DIR"
F=/etc/qa
for sys in linux freebsd; do
  apps_env $sys ""; rm -rf $F; mkdir -p $F/.extra; rm -f "${APPS_DIR:?}"/*.sh
  printf 'max_items=100;\n.include "%s/.extra/side.inc"\n' $F >$F/opts.inc; printf 'port=4617;\n' >$F/.extra/side.inc
  printf '#!/bin/sh\nexit 0\n' >$F/side-prog; chmod 755 $F/side-prog
  # it listens on 1300, and on 4617 while its settings read the side file and the program for it is there; "max_items=1;" breaks it
  svc qa-inc 1300
  svc_hook qa-inc "grep -q '^max_items=1;' $F/opts.inc && exit 1; p=1300; grep -q '^\\.include' $F/opts.inc && [ -x $F/side-prog ] && p=\"1300 4617\"; echo \"\$p\" >$SD/listen/qa-inc; exit 0"
  bash "$SD/hook/qa-inc"; eq "$sys: before: both ports" "1300 4617" "$(cat $SD/listen/qa-inc)"
  apps_conf 'REQUIRED_SERVICES=(qa-inc)' "README_SETTINGS=('qa-inc | $F/opts.inc | - .include | \"$F/.extra/side.inc\" | eq')"
  app_run --apply
  eq "$sys: the include line is gone" "max_items=100;" "$(cat $F/opts.inc)"
  eq "$sys: ... and its port with it, as said before" 1 "$(has 'may stop listening with this change')"
  eq "$sys: no put-back" 0 "$(has 'refused and put back')"
  eq "$sys: now one port" "1300" "$(cat $SD/listen/qa-inc)"

  # a value that breaks it, while the program behind the second port went earlier in the run: the put-back brings it up on one port
  apps_env $sys ""; rm -f "${APPS_DIR:?}"/*.sh
  printf 'max_items=100;\n.include "%s/.extra/side.inc"\n' $F >$F/opts.inc; [ -x $F/side-prog ] || { printf '#!/bin/sh\nexit 0\n' >$F/side-prog; chmod 755 $F/side-prog; }
  svc qa-inc 1300
  svc_hook qa-inc "grep -q '^max_items=1;' $F/opts.inc && exit 1; p=1300; grep -q '^\\.include' $F/opts.inc && [ -x $F/side-prog ] && p=\"1300 4617\"; echo \"\$p\" >$SD/listen/qa-inc; exit 0"
  bash "$SD/hook/qa-inc"; rm -f $F/side-prog
  apps_conf 'REQUIRED_SERVICES=(qa-inc)' "README_SETTINGS=('qa-inc | $F/opts.inc | max_items | 1; | eq')"
  app_run --apply
  eq "$sys: the breaking value went back" "max_items=100;" "$(head -n 1 $F/opts.inc)"
  eq "$sys: ... said so" 1 "$(has 'everything is back as it was')"
  eq "$sys: ... and it is not called dead" 0 "$(has 'does not come up again, although')"
  eq "$sys: it runs" 0 "$(bash "$FAKE/svc-do" status qa-inc; echo $?)"

  # a mode that listens on raw sockets: every ordinary port goes, which "closes *" says beforehand
  apps_env $sys ""; rm -f "${APPS_DIR:?}"/*.sh
  printf 'MODE="tcp"\n' >$F/mode
  svc qa-raw 1300
  svc_hook qa-raw "if grep -q '^MODE=\"stcp\"' $F/mode; then : >$SD/listen/qa-raw; else echo '1300 1301' >$SD/listen/qa-raw; fi; exit 0"
  bash "$SD/hook/qa-raw"
  apps_conf 'REQUIRED_SERVICES=(qa-raw)' "README_SETTINGS=('qa-raw | $F/mode | MODE | stcp | sh' 'qa-raw | - | closes *')"
  app_run --apply
  eq "$sys: the stealth mode is in" 'MODE="stcp"' "$(cat $F/mode)"
  eq "$sys: ... said beforehand" 1 "$(has 'any of its ports may close with these changes')"
  eq "$sys: ... and kept" 0 "$(has 'everything is back as it was')"
  apps_env $sys ""; rm -f "${APPS_DIR:?}"/*.sh; printf 'MODE="tcp"\n' >$F/mode; svc qa-raw 1300
  svc_hook qa-raw "if grep -q '^MODE=\"stcp\"' $F/mode; then : >$SD/listen/qa-raw; else echo '1300 1301' >$SD/listen/qa-raw; fi; exit 0"
  bash "$SD/hook/qa-raw"
  apps_conf 'REQUIRED_SERVICES=(qa-raw)' "README_SETTINGS=('qa-raw | $F/mode | MODE | stcp | sh')"
  app_run --apply
  eq "$sys: without it the ports going is still a reason to put it back" 'MODE="tcp"' "$(cat $F/mode)"

  # "closes *" by hand does not cover a port the firewall list lets in: that one must still listen
  apps_env $sys ""; rm -f "${APPS_DIR:?}"/*.sh; printf 'MODE="tcp"\n' >$F/mode; svc qa-raw 1300
  svc_hook qa-raw "if grep -q '^MODE=\"stcp\"' $F/mode; then : >$SD/listen/qa-raw; else echo '1300 1301' >$SD/listen/qa-raw; fi; exit 0"
  bash "$SD/hook/qa-raw"
  apps_conf 'REQUIRED_SERVICES=(qa-raw)' 'UFW_ALLOW=("1300/tcp")' 'FW_ALLOW=("1300/tcp")' "README_SETTINGS=('qa-raw | $F/mode | MODE | stcp | sh' 'qa-raw | - | closes *')"
  app_run --apply
  eq "$sys: closes * and the allowed port gone: put back" 'MODE="tcp"' "$(cat $F/mode)"
  eq "$sys: ... said so" 1 "$(has 'everything is back as it was')"

  # a dropped include and, in the same batch, a value that takes the allowed main port away: the batch goes back, then one at a time
  # the include goes and the value does not
  apps_env $sys ""; rm -f "${APPS_DIR:?}"/*.sh
  printf 'max_items=100;\nlisten_off=0;\n.include "%s/.extra/side.inc"\n' $F >$F/opts.inc; [ -x $F/side-prog ] || { printf '#!/bin/sh\nexit 0\n' >$F/side-prog; chmod 755 $F/side-prog; }
  svc qa-inc 1300
  svc_hook qa-inc "p=1300; grep -q '^listen_off=1;' $F/opts.inc && p=''; grep -q '^\\.include' $F/opts.inc && [ -x $F/side-prog ] && p=\"\$p 4617\"; echo \$p >$SD/listen/qa-inc; exit 0"
  bash "$SD/hook/qa-inc"; eq "$sys: before: both ports (2)" "1300 4617" "$(cat $SD/listen/qa-inc)"
  apps_conf 'REQUIRED_SERVICES=(qa-inc)' 'UFW_ALLOW=("1300")' 'FW_ALLOW=("1300")' "README_SETTINGS=('qa-inc | $F/opts.inc | - .include | \"$F/.extra/side.inc\" | eq' 'qa-inc | $F/opts.inc | listen_off | 1; | eq')"
  app_run --apply
  eq "$sys: the include went" 0 "$(grep -c '^\.include' $F/opts.inc)"
  eq "$sys: the value that took the allowed port did not" 1 "$(grep -c '^listen_off=0;' $F/opts.inc)"
  eq "$sys: ... refused" 1 "$(has 'refused and put back')"
  eq "$sys: 1300 listens" "1300" "$(cat $SD/listen/qa-inc)"

  # after a put-back, an allowed port that stays away means the program counts as dead (end warning); a port not allowed does not
  apps_env $sys ""; rm -f "${APPS_DIR:?}"/*.sh
  printf 'max_items=100;\n.include "%s/.extra/side.inc"\n' $F >$F/opts.inc; [ -x $F/side-prog ] || { printf '#!/bin/sh\nexit 0\n' >$F/side-prog; chmod 755 $F/side-prog; }
  svc qa-inc 1300
  svc_hook qa-inc "grep -q '^max_items=1;' $F/opts.inc && exit 1; p=1300; grep -q '^\\.include' $F/opts.inc && [ -x $F/side-prog ] && p=\"1300 4617\"; echo \"\$p\" >$SD/listen/qa-inc; exit 0"
  bash "$SD/hook/qa-inc"; rm -f $F/side-prog
  apps_conf 'REQUIRED_SERVICES=(qa-inc)' 'UFW_ALLOW=("4617/tcp")' 'FW_ALLOW=("4617/tcp")' "README_SETTINGS=('qa-inc | $F/opts.inc | max_items | 1; | eq')"
  app_run --apply
  eq "$sys: allowed port gone after the put-back: dead" 1 "$(has 'does not come up again, although')"
  eq "$sys: ... and no 'it runs' note for it" 0 "$(has 'it runs, but nothing listens on')"
done
rm -rf $F; apps_end
