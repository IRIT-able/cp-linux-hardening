#!/usr/bin/env bash
# 100-persistence.sh as root in a container: a program that root runs from a cron line (also a script a run-parts folder of
# that line holds), a unit or an APT hook, and that group or others may write, loses group and other write; its content and
# owner stay. A job of another account, a unit that runs as another account and a data file the job only names stay as
# they are. PROG_WRITE_FIX=no only reports. A second run changes nothing.
if (( EUID != 0 )); then echo "prog-write: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
mkdir -p /srv/shop/bin /srv/shop/jobs /srv/shop/data /etc/cron.d /etc/systemd/system /etc/apt/apt.conf.d /opt/shop
sc() { printf '#!/bin/sh\necho %s\n' "$2" >"$1"; chmod "$3" "$1"; }
sc /srv/shop/bin/nightly.sh nightly 777
sc /srv/shop/bin/report.sh report 775
sc /srv/shop/jobs/clean clean 757
sc /srv/shop/bin/alice-job.sh alice 777
sc /opt/shop/start shop 766
sc /opt/shop/as-alice alice 777
sc /opt/shop/apt-hook hook 777
printf 'a,b\n' >/srv/shop/data/list.csv; chmod 666 /srv/shop/data/list.csv
cat >/etc/cron.d/shop <<'C'
SHELL=/bin/sh
15 2 * * * root /srv/shop/bin/nightly.sh >/srv/shop/data/list.csv 2>&1
@daily root sh /srv/shop/bin/report.sh
30 3 * * * root run-parts /srv/shop/jobs
0 4 * * * alice /srv/shop/bin/alice-job.sh
C
printf '[Unit]\nDescription=shop\n[Service]\nExecStart=/opt/shop/start --port 8080\n[Install]\nWantedBy=multi-user.target\n' >/etc/systemd/system/shop-app.service
printf '[Service]\nUser=alice\nExecStart=/opt/shop/as-alice\n' >/etc/systemd/system/shop-alice.service
printf 'DPkg::Post-Invoke { "/opt/shop/apt-hook || true"; };\n' >/etc/apt/apt.conf.d/99shop
W=$(mktemp -d); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nHOOK_FIX="no"\nPERSIST_FIX="no"\nPERSIST_UNIT_FIX="no"\nREQUIRED_SERVICES=(shop-app)\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
modes() { stat -c '%a' /srv/shop/bin/nightly.sh /srv/shop/bin/report.sh /srv/shop/jobs/clean /opt/shop/start /opt/shop/apt-hook /srv/shop/bin/alice-job.sh /opt/shop/as-alice /srv/shop/data/list.csv | paste -sd' '; }
run() { (cd "$W" && yes | bash ./100-persistence.sh "$1" >"$W/$2" 2>&1); }
cfg 'PROG_WRITE_FIX="no"'; run --apply out0
eq "with the option off nothing changes" "777 775 757 766 777 777 777 666" "$(modes)"
eq "with the option off each is reported" 5 "$(grep -c 'which group or others may change' "$W/out0")"
cfg; run --audit audit
eq "audit changes nothing" "777 775 757 766 777 777 777 666" "$(modes)"
eq "audit names the five" 5 "$(grep 'WOULD CHANGE' "$W/audit" | grep -c 'root runs it from a cron job')"
run --apply out
eq "root's programs lose group and other write; alice's job, alice's unit and the data file stay" "755 755 755 744 755 777 777 666" "$(modes)"
eq "the content stays" "#!/bin/sh|echo nightly" "$(paste -sd'|' /srv/shop/bin/nightly.sh)"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/out")"
run --apply out2
eq "the second run changes nothing" 0 "$(grep -c 'CHANGED.*chmod go-w /\(srv\|opt\)/shop' "$W/out2")"
chown alice /srv/shop/bin/nightly.sh; run --audit audit2
eq "a program of another account is named" 1 "$(grep -c 'root runs /srv/shop/bin/nightly.sh, which belongs to alice' "$W/audit2")"
rm -rf "$W" /srv/shop /opt/shop /etc/cron.d/shop /etc/systemd/system/shop-app.service /etc/systemd/system/shop-alice.service /etc/apt/apt.conf.d/99shop
echo "prog-write: $pass passed, $fail failed"; (( fail == 0 ))
