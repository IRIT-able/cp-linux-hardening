#!/usr/bin/env bash
# 50-services.sh: logging, auditing, AppArmor, time service, debug shell and Ctrl-Alt-Del. systemctl, apt-get and augenrules
# are stand-ins; packages are entries in dpkg's status file. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "logging: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir "$W/fake" "$W/units"
sed 's/^REQUIRED_SERVICES=.*/REQUIRED_SERVICES=()/; s/^INSTALL_PACKAGES=.*/INSTALL_PACKAGES=()/' "$REPO/config.conf.example" >"$W/config.conf"
cp /var/lib/dpkg/status "$W/status"
addpkg() { grep -qx "Package: $1" /var/lib/dpkg/status || printf 'Package: %s\nStatus: install ok installed\nPriority: optional\nSection: admin\nMaintainer: qa\nArchitecture: all\nVersion: 1\nDescription: qa\n\n' "$1" >>/var/lib/dpkg/status; }
addpkg rsyslog; addpkg apparmor
for u in rsyslog=masked apparmor=disabled systemd-timesyncd=disabled debug-shell=enabled ctrl-alt-del.target=disabled ssh=enabled; do echo "${u#*=}" >"$W/units/${u%%=*}"; done
cat >"$W/fake/systemctl" <<E
#!/bin/bash
D=$W/units; echo "\$*" >>$W/sc.log; c=\$1; shift
while [[ \$1 == --* ]]; do shift; done; u=\${1%.service}
case \$c in
  cat) [[ -e \$D/\$u ]] ;;
  is-enabled) [[ -e \$D/\$u ]] || exit 1; cat "\$D/\$u"; grep -q enabled "\$D/\$u" ;;
  is-active) [[ -e \$D/\$u ]] && grep -q enabled "\$D/\$u" && echo active ;;
  enable) echo enabled >"\$D/\$u" ;; disable|unmask) echo disabled >"\$D/\$u" ;; mask) echo masked >"\$D/\$u" ;;
  *) exit 0 ;;
esac
E
cat >"$W/fake/apt-get" <<E
#!/bin/bash
echo "\$*" >>$W/apt.log
case "\$*" in *'install -y auditd'*) printf 'Package: auditd\nStatus: install ok installed\nPriority: optional\nSection: admin\nMaintainer: qa\nArchitecture: all\nVersion: 1\nDescription: qa\n\n' >>/var/lib/dpkg/status; mkdir -p /etc/audit/rules.d; echo enabled >$W/units/auditd ;; esac
exit 0
E
printf '#!/bin/sh\necho "$@" >>%s/aug.log\n' "$W" >"$W/fake/augenrules"; chmod 755 "$W"/fake/*; : >"$W/apt.log"
mkdir -p /etc/systemd/journald.conf.d /etc/audit/rules.d; [[ -f /etc/systemd/journald.conf ]] || echo '[Journal]' >/etc/systemd/journald.conf
printf '[Journal]\nStorage=none\nMaxLevelStore=crit\nSystemMaxUse=50M\n' >/etc/systemd/journald.conf.d/qa.conf
printf -- '-D\n-a never,task\n-w /srv/keep -p wa -k keep\n-e 0\n' >/etc/audit/rules.d/10-qa.rules
AUDITD_BEFORE=0; dpkg-query -W -f='${Status}' auditd 2>/dev/null | grep -q "ok installed" && AUDITD_BEFORE=1
run() { (cd "$W" && PATH="$W/fake:$PATH" bash ./50-services.sh "$1" >"$W/$2" 2>&1); }
state() { cat "$W"/units/*; find /etc/audit /etc/systemd/journald.conf* -type f -exec md5sum {} + | sort; }
state >"$W/s"; run --audit audit; eq "audit changes nothing" "" "$(state | diff "$W/s" -)"; eq "audit installs nothing" 0 "$(grep -c 'install -y' "$W/apt.log")"
run --apply out
eq "rsyslog on" enabled "$(cat "$W/units/rsyslog")"; eq "apparmor on" enabled "$(cat "$W/units/apparmor")"; eq "time service on" enabled "$(cat "$W/units/systemd-timesyncd")"
eq "debug shell masked" masked "$(cat "$W/units/debug-shell")"; eq "Ctrl-Alt-Del masked" masked "$(cat "$W/units/ctrl-alt-del.target")"
J=/etc/systemd/journald.conf.d/qa.conf
eq "journal kept on disk" 1 "$(grep -cx 'Storage=persistent' $J)"; eq "no level filter" 0 "$(grep -c '^MaxLevelStore' $J)"; eq "other journald settings kept" 1 "$(grep -cx 'SystemMaxUse=50M' $J)"
# the test image may already have auditd (other tests need it): then nothing is installed for it
if (( AUDITD_BEFORE )); then eq "auditd already there: not installed again" 0 "$(grep -c 'install -y auditd' "$W/apt.log")"
else eq "auditd installed" 1 "$(grep -c 'install -y auditd' "$W/apt.log")"; fi
A=/etc/audit/rules.d/60-cp.rules
eq "rules for the account files" 1 "$(grep -cx -- '-w /etc/shadow -p wa -k identity' $A)"; eq "rules for sudo" 1 "$(grep -c -- '-w /etc/sudoers -p wa' $A)"
eq "rules loaded" 1 "$(grep -c load "$W/aug.log")"
eq "auditing no longer switched off" 0 "$(grep -cE '^-e 0|^-a never,task' /etc/audit/rules.d/10-qa.rules)"; eq "other rule kept" 1 "$(grep -c '^-w /srv/keep' /etc/audit/rules.d/10-qa.rules)"
run --apply out2; eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out2")"
echo disabled >"$W/units/rsyslog"; sed -i 's/^DISABLE_SERVICES=.*/DISABLE_SERVICES=(rsyslog)/; s/^CTRL_ALT_DEL_OFF=.*/CTRL_ALT_DEL_OFF="no"/' "$W/config.conf"; echo disabled >"$W/units/ctrl-alt-del.target"
run --apply out3; eq "DISABLE_SERVICES wins" disabled "$(cat "$W/units/rsyslog")"; eq "CTRL_ALT_DEL_OFF=no" disabled "$(cat "$W/units/ctrl-alt-del.target")"
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" "$W/out2" | head -40
cp "$W/status" /var/lib/dpkg/status; rm -f /etc/systemd/journald.conf.d/qa.conf /etc/audit/rules.d/10-qa.rules /etc/audit/rules.d/60-cp.rules
echo "logging: $pass passed, $fail failed"; (( fail == 0 ))
