#!/usr/bin/env bash
# 100-persistence.sh: an unpackaged unit or drop-in under /etc/systemd/system whose Environment= sets LD_PRELOAD or
# LD_AUDIT loses that one assignment, the line's others stay. Only reported: LD_LIBRARY_PATH, a packaged library, a
# required service. The scoring engine's units stay as they are. A service that does not come back gets its file back.
# Runs as root in a container (it writes /etc/systemd/system).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) || { echo "unit-ld: needs root (container), skipped"; exit 0; }
D=/etc/systemd/system; mkdir -p $D/qa-web.service.d
printf '[Service]\nEnvironment="LD_PRELOAD=/usr/local/lib/libqa.so"\nEnvironment=QA_MODE=live\n' >$D/qa-web.service.d/override.conf
printf '[Service]\nExecStart=/bin/true\nEnvironment="PORT=8080" "LD_PRELOAD=/opt/qa/a.so /opt/qa/b.so" "NAME=qa shop" LD_LIBRARY_PATH=/opt/qa/lib\n' >$D/qa-job.service
printf '[Service]\nExecStart=/opt/qa/run\nEnvironment="PORT=8080" "LD_LIBRARY_PATH=/opt/qa/lib" "DB=/srv/db"\n' >$D/qa-shop.service
printf '[Service]\nExecStart=/opt/qa/run\nEnvironment=LD_PRELOAD=/opt/qa/a.so PORT=1\n' | tee $D/qa-need.service >$D/qa-back.service
printf '[Service]\nExecStart=/bin/true\nEnvironment=LD_PRELOAD=/usr/lib/os-release\n' >$D/qa-pkg.service
printf '[Service]\nExecStart=/opt/CyberPatriot/agent\nEnvironment=LD_PRELOAD=/opt/qa/a.so\n' >$D/qa-engine.service
printf '[Service]\nExecStart=/bin/true\nEnvironment=A=1 \\\n  LD_PRELOAD=/opt/qa/a.so\n' >$D/qa-cont.service
mkdir -p $D/lightdm.service.d $D/service.d
printf '[Service]\nEnvironment=LD_PRELOAD=/opt/qa/a.so\n' | tee $D/lightdm.service.d/o.conf $D/service.d/o.conf >/dev/null
echo 'LD_PRELOAD=/opt/qa/a.so' >/etc/default/qa-env; printf '[Service]\nEnvironmentFile=-/etc/default/qa-env\nExecStart=/bin/true\n' >$D/qa-envfile.service
printf '[Service]\nExecStart=/usr/bin/env LD_PRELOAD=/opt/qa/a.so /bin/true\n' >$D/qa-envcmd.service
S=$(mktemp -d); for u in shop need back pkg engine cont; do cp $D/qa-$u.service "$S/"; done
W=$(mktemp -d); cp -r "$REPO"/. "$W"/; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(qa-need)\n' >>"$W/config.conf"
mkdir -p "$W/fake"
cat >"$W/fake/systemctl" <<'X'
#!/bin/sh
echo "$*" >>/tmp/qa-units.log
case "$*" in "is-active --quiet lightdm.service"|"is-active --quiet qa-job.service") exit 0 ;; "is-active --quiet qa-back.service") grep -q '^Environment=LD_PRELOAD' /etc/systemd/system/qa-back.service ;; "is-active"*) exit 3 ;; *) exit 0 ;; esac
X
chmod 755 "$W/fake/systemctl"
# active before the edit, gone after it
sed -i 's/^  if systemctl is-active --quiet "\$u" 2>\/dev\/null; then$/  if systemctl is-active --quiet "$u" 2>\/dev\/null || [[ $u == qa-back.service ]]; then/' "$W/100-persistence.sh"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
run() { (cd "$W" && PATH="$W/fake:$PATH" CP_ASSUME_YES=1 bash ./100-persistence.sh "$1" >"$W/$2" 2>&1); }
cp $D/qa-job.service "$S/job"; run --audit out0; eq "audit changes nothing" "" "$(diff $D/qa-job.service "$S/job")"
run --apply out
eq "drop-in LD_PRELOAD commented" 1 "$(grep -c '^# disabled by cp scripts (loads a library into the service): Environment="LD_PRELOAD' $D/qa-web.service.d/override.conf)"
eq "other Environment line kept" 1 "$(grep -cx 'Environment=QA_MODE=live' $D/qa-web.service.d/override.conf)"
eq "only that assignment goes, its neighbours stay" 1 "$(grep -cx 'Environment="PORT=8080" "NAME=qa shop" LD_LIBRARY_PATH=/opt/qa/lib' $D/qa-job.service)"
eq "LD_LIBRARY_PATH alone is reported and stays" "|1" "$(diff $D/qa-shop.service "$S/qa-shop.service")|$(grep -c 'REPORT.*qa-shop.service load libraries' "$W/out")"
eq "a required service is reported and stays" "|1" "$(diff $D/qa-need.service "$S/qa-need.service")|$(grep -c 'REPORT.*qa-need.service load libraries' "$W/out")"
eq "a packaged library stays" "" "$(diff $D/qa-pkg.service "$S/qa-pkg.service")"
eq "the scoring engine's unit is not touched" "|0" "$(diff $D/qa-engine.service "$S/qa-engine.service")|$(grep -c 'qa-engine.service: LD_' "$W/out")"
eq "a value over two lines is reported and stays" "|1" "$(diff $D/qa-cont.service "$S/qa-cont.service")|$(grep -c 'REPORT.*qa-cont.service load libraries' "$W/out")"
eq "a service that does not come back gets its file back" "|1" "$(diff $D/qa-back.service "$S/qa-back.service")|$(grep -c 'FAILED.*qa-back.service' "$W/out")"
eq "the login screen's drop-in is cleaned, lightdm is not restarted" "0|0|1" "$(grep -c '^Environment' $D/lightdm.service.d/o.conf)|$(grep -c 'restart lightdm' /tmp/qa-units.log)|$(grep -c 'CHANGED.*lightdm.service.d/o.conf.*next start of the machine' "$W/out")"
eq "another service that runs is restarted" 1 "$(grep -c 'restart qa-job.service' /tmp/qa-units.log)"
eq "service.d, which holds for every service, is cleaned too" "0|1" "$(grep -c '^Environment' $D/service.d/o.conf)|$(grep -c 'REPORT.*makes every service load libraries' "$W/out")"
eq "a file named by EnvironmentFile= and env in an Exec line are reported" "1|1" "$(grep -c 'REPORT.*/etc/default/qa-env makes the service of .*qa-envfile.service load' "$W/out")|$(grep -c 'REPORT.*qa-envcmd.service starts its program with a library' "$W/out")"
rm -rf "$W" "$S" $D/lightdm.service.d $D/service.d $D/qa-envfile.service $D/qa-envcmd.service /etc/default/qa-env /tmp/qa-units.log $D/qa-web.service.d $D/qa-{job,shop,need,back,pkg,engine,cont}.service
echo "unit-ld: $pass passed, $fail failed"; (( fail == 0 ))
