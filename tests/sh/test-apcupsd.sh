#!/usr/bin/env bash
# apcupsd with the modules themselves: 110-apps-desktop.sh (lib/apps/time-iot.sh) edits the real apcupsd.conf although the README
# does not name it, and 100-persistence.sh comments out the line of an event script that runs a program from no package,
# while the package's own event scripts stay byte for byte. tests/sh/test-app-time-iot-ups.sh has the settings one by one.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
if (( EUID != 0 )) || [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "apcupsd: only as root in a container"; exit 0; fi
[[ -f /etc/apcupsd/apcupsd.conf ]] || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apcupsd iproute2; } >/dev/null 2>&1 </dev/null
[[ -f /etc/apcupsd/apcupsd.conf ]] || { echo "SKIP apcupsd could not be installed"; exit 0; }
  C=/etc/apcupsd/apcupsd.conf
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
  (cd "$W" && yes | timeout 900 bash ./110-apps-desktop.sh --apply >"$W/out110" 2>&1)
  (cd "$W" && yes | timeout 900 bash ./100-persistence.sh --apply >"$W/out100" 2>&1)
  eq "real file: thresholds, SCRIPTDIR and NISIP fixed" "BATTERYLEVEL 10 MINUTES 5 NISIP 127.0.0.1 SCRIPTDIR /etc/apcupsd " \
     "$(grep -E '^(BATTERYLEVEL|MINUTES|SCRIPTDIR|NISIP) ' $C | sort | tr '\n' ' ')"
  eq "apcupsd.conf only for root" 0 "$(( 8#$(stat -c %a $C) & 8#027 ))"
  eq "the event script's unknown program commented out" 0 "$(grep -v '^[[:space:]]*#' /etc/apcupsd/mainsback | grep -c ups-relay)"
  eq "... its other lines kept" 1 "$(grep -cx 'logger "mains back"' /etc/apcupsd/mainsback)"
  eq "an if over several lines is left whole and reported" "|1" "$(diff /etc/apcupsd/qaevent /root/qa-event)|$(grep -c 'REPORT.*qaevent: without line(s) .* would no longer run' "$W/out100")"; rm -f /etc/apcupsd/qaevent
  eq "an event script in Python is left whole and reported" "|1" "$(diff /etc/apcupsd/qapython /root/qa-python)|$(grep -c 'REPORT.*qapython is no shell script' "$W/out100")"; rm -f /etc/apcupsd/qapython
  eq "text files that are read are no programs, one the shell runs is" "2|1" "$(grep -cE '^(wall|TO=)' /etc/apcupsd/qadata)|$(grep -c '^# disabled by cp scripts.*: \. /etc/qa-contact' /etc/apcupsd/qadata)"; rm -f /etc/apcupsd/qadata /etc/apcupsd/qa-note.txt /etc/qa-contact
  eq "a package's event script untouched" 0 "$(cmp -s /etc/apcupsd/onbattery /root/qa-onbattery; echo $?)"
  # The real apcupsd, with a file that has no NISIP line, then listens on this machine only.
  sed -i -E '/^NISIP /d; s/^UPSCABLE .*/UPSCABLE ether/; s/^UPSTYPE .*/UPSTYPE net/; s/^DEVICE .*/DEVICE 127.0.0.1:3999/' $C
  (cd "$W" && yes | timeout 900 bash ./110-apps-desktop.sh --apply >"$W/out110b" 2>&1)
  (timeout 8 apcupsd -b >/dev/null 2>&1 &); at=""; for _ in 1 2 3 4 5 6; do at=$(ss -Hltn 2>/dev/null | awk '$4 ~ /:3551$/ {print $4}'); [[ -n $at ]] && break; sleep 1; done
  eq "the real status server's address" 127.0.0.1:3551 "$at"
  cp -a /root/qa-apc.conf $C; rm -f /etc/apcupsd/mainsback; rm -rf /usr/local/lib/qa
echo "apcupsd: $pass passed, $fail failed"; (( fail == 0 ))
