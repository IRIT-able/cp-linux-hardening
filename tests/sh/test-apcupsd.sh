#!/usr/bin/env bash
# apcupsd: apcupsd_conf_stream (lib/common.sh) raises BATTERYLEVEL/MINUTES to the configured floors, puts SCRIPTDIR
# back to /etc/apcupsd and NISIP to 127.0.0.1, and leaves Debian's stock file alone. As root with apcupsd installed:
# 50-services.sh edits the real apcupsd.conf, and 100-persistence.sh comments out the line of an event script that
# runs a program from no package, while the package's own event scripts stay byte for byte.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null
T=$(mktemp)
printf '%s\n' '## apcupsd.conf' 'UPSCABLE usb' 'SCRIPTDIR /var/tmp/.ups' 'BATTERYLEVEL 0' 'MINUTES 0' 'TIMEOUT 0' 'NETSERVER on' 'NISIP 0.0.0.0' '# BATTERYLEVEL 0' >"$T"
out=$(apcupsd_conf_stream "$T")
eq "BATTERYLEVEL raised to the default" 1 "$(grep -cx 'BATTERYLEVEL 5' <<<"$out")"
eq "MINUTES raised to the default" 1 "$(grep -cx 'MINUTES 3' <<<"$out")"
eq "SCRIPTDIR back to /etc/apcupsd" 1 "$(grep -cx 'SCRIPTDIR /etc/apcupsd' <<<"$out")"
eq "NISIP on this machine" 1 "$(grep -cx 'NISIP 127.0.0.1' <<<"$out")"
eq "TIMEOUT and comments untouched" 2 "$(grep -cxE 'TIMEOUT 0|# BATTERYLEVEL 0' <<<"$out")"
eq "README floors win" "BATTERYLEVEL 15 MINUTES 5 " "$(APCUPSD_BATTERYLEVEL=15 APCUPSD_MINUTES=5 apcupsd_conf_stream "$T" | grep -E '^(BATTERYLEVEL|MINUTES) ' | tr '\n' ' ')"
printf '%s\n' 'BATTERYLEVEL 20' 'MINUTES 10' 'NISIP 0.0.0.0' >"$T"
eq "higher values kept" "BATTERYLEVEL 20 MINUTES 10 " "$(apcupsd_conf_stream "$T" | grep -E '^(BATTERYLEVEL|MINUTES) ' | tr '\n' ' ')"
eq "APCUPSD_NISIP=0.0.0.0 keeps a network status server" 1 "$(APCUPSD_NISIP=0.0.0.0 apcupsd_conf_stream "$T" | grep -cx 'NISIP 0.0.0.0')"
printf '%s\n' 'UPSCABLE usb' 'NETSERVER on' '#NISIP 127.0.0.1' >"$T"
eq "a file without NISIP gets it (apcupsd would listen on every address)" 1 "$(apcupsd_conf_stream "$T" | grep -cx 'NISIP 127.0.0.1')"
eq "APCUPSD_NISIP=0.0.0.0 adds nothing" "" "$(diff <(APCUPSD_NISIP=0.0.0.0 apcupsd_conf_stream "$T") "$T")"
rm -f "$T"
if (( EUID == 0 )) && [[ -f /etc/apcupsd/apcupsd.conf ]]; then
  C=/etc/apcupsd/apcupsd.conf
  eq "Debian's stock file unchanged" 0 "$(cmp -s <(apcupsd_conf_stream "$C") "$C"; echo $?)"
  cp -a $C /root/qa-apc.conf; cp -a /etc/apcupsd/onbattery /root/qa-onbattery
  sed -i -E 's/^BATTERYLEVEL .*/BATTERYLEVEL 0/; s/^MINUTES .*/MINUTES 0/; s|^SCRIPTDIR .*|SCRIPTDIR /var/tmp/.ups|; s/^NISIP .*/NISIP 0.0.0.0/' $C; chmod 666 $C
  mkdir -p /usr/local/lib/qa; printf '#!/bin/sh\nexit 0\n' >/usr/local/lib/qa/ups-relay; chmod 755 /usr/local/lib/qa/ups-relay
  printf '#!/bin/sh\n# power back\nlogger "mains back"\n/usr/local/lib/qa/ups-relay --home >/dev/null 2>&1 &\nexit 0\n' >/etc/apcupsd/mainsback; chmod 755 /etc/apcupsd/mainsback
  printf '#!/bin/sh\nif [ -x /usr/local/lib/qa/ups-relay ]; then\n  /usr/local/lib/qa/ups-relay --away\nfi\nexit 99\n' >/etc/apcupsd/qaevent; chmod 755 /etc/apcupsd/qaevent; cp /etc/apcupsd/qaevent /root/qa-event
  printf '#!/usr/bin/python3\nimport os\nif True:\n    os.system("/usr/local/lib/qa/ups-relay")\nprint("called")\n' >/etc/apcupsd/qapython; chmod 755 /etc/apcupsd/qapython; cp /etc/apcupsd/qapython /root/qa-python
  echo owner@shop.test >/etc/qa-contact; echo "power is out" >/etc/apcupsd/qa-note.txt
  printf '#!/bin/sh\nwall /etc/apcupsd/qa-note.txt\nTO=$(cat /etc/qa-contact)\n. /etc/qa-contact\n' >/etc/apcupsd/qadata; chmod 755 /etc/apcupsd/qadata
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | timeout 900 bash ./50-services.sh --apply >"$W/out50" 2>&1)
  (cd "$W" && yes | timeout 900 bash ./100-persistence.sh --apply >"$W/out100" 2>&1)
  eq "real file: thresholds, SCRIPTDIR and NISIP fixed" "BATTERYLEVEL 5 MINUTES 3 NISIP 127.0.0.1 SCRIPTDIR /etc/apcupsd " \
     "$(grep -E '^(BATTERYLEVEL|MINUTES|SCRIPTDIR|NISIP) ' $C | sort | tr '\n' ' ')"
  eq "apcupsd.conf not writable by others" 0 "$(( 8#$(stat -c %a $C) & 8#022 ))"
  eq "the event script's unknown program commented out" 0 "$(grep -v '^[[:space:]]*#' /etc/apcupsd/mainsback | grep -c ups-relay)"
  eq "... its other lines kept" 1 "$(grep -cx 'logger "mains back"' /etc/apcupsd/mainsback)"
  eq "an if over several lines is left whole and reported" "|1" "$(diff /etc/apcupsd/qaevent /root/qa-event)|$(grep -c 'REPORT.*qaevent: without line(s) .* would no longer run' "$W/out100")"; rm -f /etc/apcupsd/qaevent
  eq "an event script in Python is left whole and reported" "|1" "$(diff /etc/apcupsd/qapython /root/qa-python)|$(grep -c 'REPORT.*qapython is no shell script' "$W/out100")"; rm -f /etc/apcupsd/qapython
  eq "text files that are read are no programs, one the shell runs is" "2|1" "$(grep -cE '^(wall|TO=)' /etc/apcupsd/qadata)|$(grep -c '^# disabled by cp scripts.*: \. /etc/qa-contact' /etc/apcupsd/qadata)"; rm -f /etc/apcupsd/qadata /etc/apcupsd/qa-note.txt /etc/qa-contact
  eq "a package's event script untouched" 0 "$(cmp -s /etc/apcupsd/onbattery /root/qa-onbattery; echo $?)"
  # The real apcupsd, with a file that has no NISIP line, then listens on this machine only.
  sed -i -E '/^NISIP /d; s/^UPSCABLE .*/UPSCABLE ether/; s/^UPSTYPE .*/UPSTYPE net/; s/^DEVICE .*/DEVICE 127.0.0.1:3999/' $C
  (cd "$W" && yes | timeout 900 bash ./50-services.sh --apply >"$W/out50b" 2>&1)
  (timeout 8 apcupsd -b >/dev/null 2>&1 &); at=""; for _ in 1 2 3 4 5 6; do at=$(ss -Hltn 2>/dev/null | awk '$4 ~ /:3551$/ {print $4}'); [[ -n $at ]] && break; sleep 1; done
  eq "the real status server's address" 127.0.0.1:3551 "$at"
  cp -a /root/qa-apc.conf $C; rm -f /etc/apcupsd/mainsback; rm -rf /usr/local/lib/qa
fi
echo "apcupsd: $pass passed, $fail failed"; (( fail == 0 ))
