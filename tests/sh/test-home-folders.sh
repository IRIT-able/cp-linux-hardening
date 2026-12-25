#!/usr/bin/env bash
# 80-permissions.sh: homes are closed, folders under /home that only hold homes or are shared or served stay usable,
# homes outside /home are named, and access lists (setfacl) that give people rights on system files and homes go.
# Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "home-folders: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
m() { stat -c %a "$1"; }
as() { local u=$1; shift; setpriv --reuid="$u" --regid="$(id -g "$u")" --clear-groups "$@" >/dev/null 2>&1 && echo yes || echo no; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'WW_DIR_KEEP=("/home/shared")\nFTP_ROOT="/home/qaftp"\nVSFTPD_USER_ROOTS=("qavs=/home/qavs/app")\nREQUIRED_SERVICES=(samba)\n' >>"$W/config.conf"
mkdir -p /home/staff /home/shared/in /home/qaftp/pub /home/other /home/gone /srv/people /etc/nginx/sites-enabled
useradd -m qabob 2>/dev/null; useradd -m qaweb 2>/dev/null; useradd -m -d /home/staff/qaalice qaalice 2>/dev/null; useradd -m -d /srv/people/qacarol qacarol 2>/dev/null; useradd -m -d /home/.sys qahid 2>/dev/null
# homes another account's service or a Samba share needs to pass through, and two that need nothing
for u in qarun qasmb qaown qagrp qavs; do useradd -m $u 2>/dev/null; mkdir -p /home/$u/app; echo hi >/home/$u/app/f; chmod 755 /home/$u /home/$u/app; done
useradd -r -s /usr/sbin/nologin qasvc 2>/dev/null; useradd -r -s /usr/sbin/nologin -G qagrp qasvc2 2>/dev/null
unit() { printf '[Service]\nUser=%s\nWorkingDirectory=%s\nExecStart=/usr/bin/python3 %s/f\n' "$2" "$3" "$3" >"/etc/systemd/system/$1.service"; }
mkdir -p /etc/systemd/system /etc/samba; unit qa-run qasvc /home/qarun/app; unit qa-own qaown /home/qaown/app; unit qa-grp qasvc2 /home/qagrp/app
[[ -e /etc/samba/smb.conf ]] && cp -p /etc/samba/smb.conf "$W/smb.conf"
printf '[parts]\n path = /home/qasmb/app\n[whole]\n path = /home/qabob\n' >/etc/samba/smb.conf
echo hi >/home/qaftp/pub/readme; chown 4321 /home/gone; mkdir -p /home/qaweb/site; echo hi >/home/qaweb/site/index.html
echo 'server { root /home/qaweb/site; }' >/etc/nginx/sites-enabled/qa
chmod 777 /home/shared /home/shared/in; chmod 755 /home/staff /home/qaftp /home/qaftp/pub /home/other /home/gone /home/qabob /home/qaweb /home/qaweb/site /home/staff/qaalice; chmod 775 /srv/people/qacarol /home/.sys
export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
acl=0; echo x >/usr/local/sbin/qa-nightly; echo x >/home/shared/plan
if setfacl -m u:qabob:r /etc/shadow 2>/dev/null; then acl=1
  setfacl -m u:qabob:rwx,g:users:rwx /etc/cron.d; setfacl -m u:qabob:rw /usr/local/sbin/qa-nightly; setfacl -m u:qabob:rwx,u:www-data:x /home/qaweb; setfacl -m u:qabob:rx /home/qaown; setfacl -m u:qabob:rwx /srv/people/qacarol; echo x >/usr/local/bin/qa-tool; chmod 750 /usr/local/bin/qa-tool; setfacl -m u:qabob:rx /usr/local/bin/qa-tool; setfacl -d -m u:qabob:rwx /etc/cron.d; setfacl -m u:qabob:rw /home/shared/plan
  eq "before: the list opens shadow and cron.d" "yes yes" "$(as qabob head -1 /etc/shadow) $(as qabob touch /etc/cron.d/qa-x)"; rm -f /etc/cron.d/qa-x
fi
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --audit >"$W/audit" 2>&1); eq "audit changes nothing" "755 755" "$(m /home/qabob) $(m /home/staff)"
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "a person's home" 750 "$(m /home/qabob)"; eq "home below another folder" "750 yes" "$(m /home/staff/qaalice) $(as qaalice ls /home/staff/qaalice)"
eq "folder of homes: pass through, not list" 751 "$(m /home/staff)"
eq "WW_DIR_KEEP folder" "777 yes" "$(m /home/shared) $(as qabob touch /home/shared/in/b)"
eq "FTP_ROOT readable" "755 yes" "$(m /home/qaftp) $(as qabob cat /home/qaftp/pub/readme)"
eq "home with a web site below it" "no yes" "$(as nobody ls /home/qaweb) $(as nobody cat /home/qaweb/site/index.html)"
eq "home with another account's service below it" "751 yes no" "$(m /home/qarun) $(as qasvc cat /home/qarun/app/f) $(as qasvc ls /home/qarun)"
eq "home with its own user's FTP folder below it: closed" 750 "$(m /home/qavs)"
eq "home with a share below it" "751 yes" "$(m /home/qasmb) $(as qaown cat /home/qasmb/app/f)"
eq "service of the home's owner or group: closed" "750 750 yes" "$(m /home/qaown) $(m /home/qagrp) $(setpriv --reuid=qasvc2 --regid=qasvc2 --init-groups cat /home/qagrp/app/f 2>/dev/null | grep -q hi && echo yes)"
eq "other folder only reported" "755 1" "$(m /home/other) $(grep -c "REPORT.*/home/other .*is no account's home" "$W/out")"
eq "home of a deleted account closed" 750 "$(m /home/gone)"; eq "hidden home closed" 750 "$(m /home/.sys)"
eq "home outside /home only reported" "775 1" "$(m /srv/people/qacarol) $(grep -c 'REPORT.*/srv/people/qacarol, the home of qacarol, is mode 775' "$W/out")"
if (( acl )); then
  eq "after: neither" "no no" "$(as qabob head -1 /etc/shadow) $(as qabob touch /etc/cron.d/qa-x)"
  eq "lists gone from system files" "" "$(getfacl -s -cp /etc/shadow /etc/cron.d /usr/local/sbin/qa-nightly 2>/dev/null)"
  eq "home: the person's entry goes, the service's stays" "0 1" "$(getfacl -cp /home/qaweb | grep -c qabob) $(getfacl -cp /home/qaweb | grep -c '^user:www-data')"
  eq "reading rights on a home: only reported" "1 1" "$(getfacl -cp /home/qaown | grep -c '^user:qabob:r-x') $(grep -c 'REPORT.*access list on /home/qaown: user:qabob' "$W/out")"
  eq "a program one person may run, a home outside /home: only reported" "yes 1 1 1" "$(as qabob cat /usr/local/bin/qa-tool) $(grep -c 'REPORT.*access list on /usr/local/bin/qa-tool: user:qabob' "$W/out") $(getfacl -cp /srv/people/qacarol | grep -c '^user:qabob:rwx') $(grep -c 'REPORT.*access list on /srv/people/qacarol: user:qabob' "$W/out")"
  eq "shared folder's list stays" 1 "$(getfacl -cp /home/shared/plan | grep -c qabob)"
  eq "old lists kept" 1 "$(grep -c 'file: /etc/shadow$' "$CP_STATE_DIR/cp-backup/qa/access-lists.txt")"
else echo "home-folders: setfacl does not work here, access lists not tested"; fi
(cd "$W" && CP_TS=qa2 bash ./80-permissions.sh --apply >"$W/out2" 2>&1); eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out2")"
(( fail )) && grep -hE 'home|people|access list|ERROR|line [0-9]' "$W/out" "$W/out2" | cut -c1-200
rm -f /etc/cron.d/qa-x /usr/local/sbin/qa-nightly /usr/local/bin/qa-tool /etc/nginx/sites-enabled/qa; rm -f /etc/systemd/system/qa-{run,own,grp}.service /etc/samba/smb.conf; [[ -e $W/smb.conf ]] && mv "$W/smb.conf" /etc/samba/
for u in qasvc2 qasvc qarun qasmb qaown qagrp qavs qabob qaweb qaalice qacarol qahid; do userdel -r $u 2>/dev/null; done
rm -rf "$W" /home/staff /home/shared /home/qaftp /home/other /home/gone /srv/people
echo "home-folders: $pass passed, $fail failed"; (( fail == 0 ))
