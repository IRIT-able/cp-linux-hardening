#!/usr/bin/env bash
# 70-media.sh: which files count as a plaintext password list or a file of personal information. Lists in documents go
# (UTF-16 and *pwd* ones too), program source, settings, a program's own log-ins and files a service
# reads stay. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "media-passwords: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0; shopt -s lastpipe   # so that "... | l FILE" can add to the arrays
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; echo 'FORENSICS_DONE="yes"' >>"$W/config.conf"
H=/home/qa1; useradd -m qa1 2>/dev/null; useradd -m -d /srv/people/qa2 qa2 2>/dev/null; mkdir -p /srv/people/qa2; sed -i 's|^MEDIA_KEEP_PATHS=.*|MEDIA_KEEP_PATHS=(/var/www)|' "$W/config.conf"
mkdir -p $H/{portal/templates,portal/static,project,Documents,.config/x,.local/share/keyrings,.aws,mount,run/app}
L=(); S=(); R=()
l() { cat >"$1"; L+=("$1"); }   # a list: deleted
s() { cat >"$1"; S+=("$1"); }   # stays
r() { cat >"$1"; S+=("$1"); R+=("$1"); }   # stays, and a REPORT line names it
printf 'bob:hunter22\nal:hunter33\n' | l $H/pwds.txt
printf 'shop admin page    : root / hunter22\nrouter page   : admin / x1\n' | l $H/Documents/logins
printf 'mail = hunter22\nbank = hunter33\n' | l $H/Documents/passwords.old
printf 'bob: hunter22\r\nal: hunter33\r\n' | iconv -t UTF-16 | l $H/logins16.txt
printf 'bob: hunter22\nal: hunter33\n' | l /root/.passwords
printf '<form action="/login" method="post">\n<input type="text" name="user">\n<input type="password" name="p">\n' | s $H/portal/templates/login.html
printf '.a {\n color: red;\n margin: 10px;\n}\n' | s $H/portal/static/login.css
printf 'class LoginPage {\n int a = 100;\n String password = "x";\n String login = "y";\n}\n' | r $H/project/LoginPage.java
printf 'login: https\npassword: abcdef\n' | r $H/project/login.yml
printf '{"user":"bob","password":"hunter22"},\n{"user":"al","password":"hunter33"}\n' | r $H/passwords.json
printf 'Password: at least 12 characters\nLogin: five tries, then locked\n' | r $H/Documents/password-policy.txt
printf 'bob:hunter22\nal:hunter33\n' | r $H/users.txt
printf 'db1:5432:app:app:hunter22\ndb2:5432:app:app:hunter33\n' | r $H/.pgpass
printf '[default]\naws_access_key_id = AAAABBBB\naws_secret_access_key = CCCCDDDD\n' | r $H/.aws/credentials; chmod 644 $H/.aws/credentials
printf 'media:AKIA1234:hunter2222\nlogs:AKIA5678:hunter3333\n' | r $H/.passwd-s3fs
printf 'username=svc\npassword=hunter22\ndomain=lab\n' | r /root/.smbcredentials; echo "//files/share /mnt/x cifs credentials=/root/.smbcredentials 0 0" >>/etc/fstab
printf 'u1:$2y$05$abcdefgh\nu2:$2y$05$abcdefgh\n' | s $H/portal/passwd
printf 'root:x:0:0:root:/root:/bin/sh\nftp:x:14:50:ftp:/srv:/bin/false\n' | s $H/portal/etc-passwd
printf 'host = db1.lab\nlogin = hunter22\n' | r $H/run/app/credentials.txt; printf '[Service]\nWorkingDirectory=%s\nExecStart=/usr/bin/python3 app.py\n' $H/run/app >/etc/systemd/system/qa-app.service
printf 'DB_HOST=db1\nDB_LOGIN=hunter22\n' | r $H/.backup_secret; printf '#!/bin/sh\n. %s\n' $H/.backup_secret >/usr/local/sbin/qa-backup
printf 'host = db2\nlogin = hunter22\n' | r $H/job-credentials; mkdir -p /var/spool/cron/crontabs; echo "0 3 * * * curl -K $H/job-credentials https://db2/" >/var/spool/cron/crontabs/qa1
printf 'bob:hunter22\nal:hunter33\n' | r /srv/people/qa2/passwords.txt
printf 'Name,SSN\nA B,111-22-3333\n' | l $H/staff.csv
printf 'Item,Packed\npassport,yes\n' | r $H/packing.csv
printf 'Date,Kind,Amount\n1/2,credit card,50\n' | r $H/budget.csv
printf 'shop admin page  : root9 stuff\nbackup server  : other thing\n' | l $H/passwords.2024
printf 'shop admin page  : root9 stuff\nbackup server  : other thing\n' | l $H/passwords.dat
printf 'id,phone,email\n1,555,a@b\n' | l $H/.config/x/people.csv
printf 'first_name,last_name,phone\nA,B,555\n' | r $H/clients.csv
printf 'hostname,ip address\npc1,10.0.0.1\n' | s $H/hosts.csv
printf 'Name,IP address\npc1,10.0.0.1\n' | s $H/devices.csv
printf 'item,classname\nx,y\n' | s $H/items.csv
printf 'id,phone,email\n1,555,a@b\n' | r /srv/people/qa2/people.csv
export CP_STATE_DIR="$W/state" CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR"
(cd "$W" && CP_TS=qa bash ./70-media.sh --apply >"$W/out" 2>&1 </dev/null)
for f in "${L[@]}"; do eq "$f deleted, copy kept" "no yes" "$([[ -e $f ]] && echo yes || echo no) $([[ -e $CP_STATE_DIR/cp-backup/qa$f ]] && echo yes || echo no)"; done
for f in "${S[@]}"; do eq "$f stays" yes "$([[ -e $f ]] && echo yes || echo no)"; done
for f in "${R[@]}"; do eq "$f reported" 1 "$(grep -cF "human decision] " <(grep -F " $f " "$W/out"))"; done
eq "log-ins of a program closed" "600" "$(stat -c %a $H/.aws/credentials)"
# without file(1) the lists are still found
P=$(command -v file); mv "$P" "$P.qa"; printf 'bob:hunter22\nal:hunter33\n' >$H/passwords.txt
(cd "$W" && CP_TS=qa2 bash ./70-media.sh --audit >"$W/out2" 2>&1 </dev/null); mv "$P.qa" "$P"
eq "found without file(1)" 1 "$(grep -c "WOULD CHANGE.*$H/passwords.txt" "$W/out2")"
# no room for the copy: the list stays and the run says so
if mkdir -p "$W/small" && unshare -Urm true 2>/dev/null; then
  { cat $H/passwords.txt; yes 'filler line without a value' | head -c 60000; } >$H/passwords-big.txt
  unshare -Urm bash -c 'mount -t tmpfs -o size=16k tmpfs "$1/small" || exit 0; cd "$1" && CP_STATE_DIR="$1/small" CP_TS=qa3 bash ./70-media.sh --apply >"$1/out3" 2>&1 </dev/null' _ "$W"
  if grep -q passwords-big "$W/out3" 2>/dev/null; then eq "not deleted without a good copy" "yes 1" "$([[ -e $H/passwords-big.txt ]] && echo yes || echo no) $(grep -c 'ERROR.*passwords-big' "$W/out3")"; fi
fi
(( fail )) && grep -E 'REPORT|CHANGED|ERROR|line ' "$W/out" | cut -c1-200
rm -rf "$W" /srv/people /etc/systemd/system/qa-app.service /root/.passwords /root/.smbcredentials /usr/local/sbin/qa-backup /var/spool/cron/crontabs/qa1; sed -i '/smbcredentials/d' /etc/fstab; userdel -r qa1 2>/dev/null; userdel qa2 2>/dev/null
echo "media-passwords: $pass passed, $fail failed"; (( fail == 0 ))
