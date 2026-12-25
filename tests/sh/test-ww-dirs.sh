#!/usr/bin/env bash
# World-writable folders (80-permissions.sh, WW_DIR_FIX / WW_DIR_KEEP, upload folders the config allows, system folders
# with the sticky bit). Runs as root in a container
# (tests/run-tests.sh): it makes folders under /srv and /opt.
if (( EUID != 0 )); then echo "ww-dirs: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /srv/wwt/parts /srv/wwt/drop/in /opt/wwt /srv/wwt/sticky /var/lib/wwt
chmod 777 /srv/wwt/parts /srv/wwt/drop /srv/wwt/drop/in /opt/wwt /var/lib/wwt; chmod 1777 /srv/wwt/sticky
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
sed -i 's|^WW_DIR_KEEP=.*|WW_DIR_KEEP=("/srv/wwt/drop")|' "$W/config.conf"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "share folder loses others-write" 775 "$(stat -c %a /srv/wwt/parts)"
eq "/opt folder too" 775 "$(stat -c %a /opt/wwt)"
eq "WW_DIR_KEEP folder kept" 777 "$(stat -c %a /srv/wwt/drop)"
eq "folder inside WW_DIR_KEEP kept" 777 "$(stat -c %a /srv/wwt/drop/in)"
eq "sticky folder not touched" 1777 "$(stat -c %a /srv/wwt/sticky)"
eq "outside data trees only reported" 777 "$(stat -c %a /var/lib/wwt)"
chmod 777 /srv/wwt/parts; sed -i 's|^WW_DIR_FIX=.*|WW_DIR_FIX="no"|' "$W/config.conf"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "WW_DIR_FIX=no only reports" 777 "$(stat -c %a /srv/wwt/parts)"
# uploads the config allows stay possible; a folder a service writes to is closed, with a warning at the end of the run
mkdir -p /srv/wwf/incoming /srv/wwtftp /srv/wwt/bill; chmod 777 /srv/wwf /srv/wwf/incoming /srv/wwtftp /srv/wwt/bill /srv/wwt/parts
useradd -r -s /usr/sbin/nologin qa-bill 2>/dev/null; echo x >/srv/wwt/bill/log; chown qa-bill /srv/wwt/bill/log
[[ -e /etc/default/tftpd-hpa ]] && mv /etc/default/tftpd-hpa "$W/tftpd-hpa"; echo 'TFTP_DIRECTORY="/srv/wwtftp"' >/etc/default/tftpd-hpa
chmod 1777 /etc/cron.daily /etc/profile.d /usr/local/bin; cb=$(stat -c %a /var/spool/cron/crontabs 2>/dev/null)
printf 'WW_DIR_FIX="yes"\nVSFTPD_ANON_UPLOAD="yes"\nTFTP_UPLOADS="yes"\nFTP_ROOT="/srv/wwf"\n' >>"$W/config.conf"; mkdir -p "$W/st"
(cd "$W" && CP_STATE_DIR="$W/st" CP_TS=qa bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "FTP upload folder stays, the root itself does not" "777 775" "$(stat -c %a /srv/wwf/incoming) $(stat -c %a /srv/wwf)"
eq "TFTP folder stays" 777 "$(stat -c %a /srv/wwtftp)"
eq "service's folder closed, warned" "775 1" "$(stat -c %a /srv/wwt/bill) $(grep -c '/srv/wwt/bill loses.*chgrp qa-bill' "$W/st/cp-warn-qa.txt")"
eq "no warning for an empty folder" 0 "$(grep -c '/srv/wwt/parts loses' "$W/out")"
eq "sticky system folders closed" "755 755 0" "$(stat -c %a /etc/cron.daily) $(stat -c %a /etc/profile.d) $(( 0$(stat -c %a /usr/local/bin) & 8#1002 ))"
eq "crontabs folder as shipped" "$cb" "$(stat -c %a /var/spool/cron/crontabs 2>/dev/null)"
sed -i 's/^VSFTPD_ANON_UPLOAD=.*/VSFTPD_ANON_UPLOAD="no"/; s/^TFTP_UPLOADS=.*/TFTP_UPLOADS="no"/' "$W/config.conf"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "without the upload keys both are closed" "775 775" "$(stat -c %a /srv/wwf/incoming) $(stat -c %a /srv/wwtftp)"
rm -f /etc/default/tftpd-hpa; [[ -e $W/tftpd-hpa ]] && mv "$W/tftpd-hpa" /etc/default/; userdel qa-bill 2>/dev/null; rm -rf /srv/wwf /srv/wwtftp
rm -rf /srv/wwt /opt/wwt /var/lib/wwt "$W"
echo "ww-dirs: $pass passed, $fail failed"; (( fail == 0 ))
