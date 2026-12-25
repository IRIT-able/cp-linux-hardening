#!/usr/bin/env bash
# 80-permissions.sh and 10-users.sh: shared temporary folders, world-writable system folders and logs, system files owned
# by a user account, private keys, /root, sudoers.d modes, and files locked with chattr. Runs as root in a container
# (tests/run-tests.sh): it changes the machine's files. lsattr/chattr are stand-ins: a container may not set the flags.
if (( EUID != 0 )); then echo "system-perms: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
m() { stat -c %a "$1"; }
useradd -m -s /bin/bash qaperm 2>/dev/null
chmod 777 /tmp /var/tmp; mkdir -p /etc/cron.daily /etc/systemd/system /etc/ssl/private /etc/nginx /srv/drop /opt/qa-app
chmod 777 /etc/cron.daily /etc/systemd/system /var/log /srv/drop
echo '#!/bin/sh' >/etc/cron.daily/qa-job; chown qaperm: /etc/cron.daily/qa-job; chmod 755 /etc/cron.daily/qa-job
echo app >/etc/qa-app.conf; chown qaperm: /etc/qa-app.conf
echo x >/var/log/auth.log; chmod 666 /var/log/auth.log; echo x >/var/log/qa.log; chmod 666 /var/log/qa.log
echo data >/opt/qa-app/data; chmod 666 /opt/qa-app/data
chmod 666 /home/qaperm/.bashrc; chmod 755 /root
echo KEY >/etc/ssl/private/qa.key; chmod 644 /etc/ssl/private/qa.key; chmod 755 /etc/ssl/private
# a key a service reads as its own account (it is named in that service's config): closing it would stop the service
mkdir -p /etc/ssl/qa /etc/qa-broker; printf -- '-----BEGIN PRIVATE KEY-----\nx\n' | tee /etc/ssl/qa/broker.key >/etc/ssl/qa/plain.key; chmod 644 /etc/ssl/qa/*.key
echo 'keyfile /etc/ssl/qa/broker.key' >/etc/qa-broker/broker.conf; echo 'ssl_certificate_key /etc/ssl/qa/plain.key;' >/etc/nginx/qa-site.conf
printf -- '-----BEGIN PRIVATE KEY-----\nx\n' >/etc/nginx/qa.key; chmod 644 /etc/nginx/qa.key
printf -- '-----BEGIN CERTIFICATE-----\nx\n' >/etc/nginx/qa.pem; chmod 644 /etc/nginx/qa.pem
mkdir -p /home/qaperm/.ssh; printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nx\n' >/home/qaperm/.ssh/id_qa; chmod 644 /home/qaperm/.ssh/id_qa; chmod 777 /home/qaperm/.ssh; chown -R qaperm: /home/qaperm/.ssh
mkdir -p /etc/sudoers.d; echo 'Defaults lecture=always' >/etc/sudoers.d/qa; chmod 666 /etc/sudoers.d/qa; chown qaperm: /etc/sudoers.d/qa
# not a person's account by number, group write for a user's own group, a service's account, a folder of users' ssh keys
useradd -r qaservice 2>/dev/null; for j in n g s; do echo '#!/bin/sh' >/etc/cron.daily/qa-$j; chmod 755 /etc/cron.daily/qa-$j; done
chown nobody /etc/cron.daily/qa-n; chgrp qaperm /etc/cron.daily/qa-g; chmod 775 /etc/cron.daily/qa-g; chown qaservice /etc/cron.daily/qa-s
echo app >/usr/local/bin/qa-own; chown qaservice /usr/local/bin/qa-own; chmod 700 /usr/local/bin/qa-own
mkdir -p /etc/ssh/keys; echo key >/etc/ssh/keys/qaperm; chown qaperm /etc/ssh/keys/qaperm; chmod 600 /etc/ssh/keys/qaperm; echo x >/etc/ssh/sshd_config.qa; chown qaperm /etc/ssh/sshd_config.qa
mkdir -p /etc/cron.d; echo '0 3 * * * root /bin/true' >/etc/cron.d/qa-own; chown qaperm /etc/cron.d/qa-own; chmod 644 /etc/cron.d/qa-own
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
sed 's/^WW_DIR_KEEP=.*/WW_DIR_KEEP=(\/srv\/drop)/; s/^IMMUTABLE_KEEP=.*/IMMUTABLE_KEEP=(\/etc\/motd)/; s/^FORENSICS_DONE=.*/FORENSICS_DONE="yes"/' "$REPO/config.conf.example" >"$W/config.conf"
mkdir "$W/fake"
cat >"$W/fake/lsattr" <<'E'
#!/bin/sh
case "$*" in *-R*) printf '%s\n' '----i---------e------- /etc/passwd' '-----a--------e------- /etc/crontab' '----i---------e------- /etc/resolv.conf' '----i---------e------- /etc/motd' '--------------e------- /etc/hosts' ;; esac
E
printf '#!/bin/sh\necho "$@" >>%s/chattr.log\n' "$W" >"$W/fake/chattr"; chmod 755 "$W"/fake/*
modes() { { find /tmp /var/tmp -maxdepth 0 -printf '%p %m %u\n'; find /etc /var/log /home/qaperm /root -maxdepth 1 -printf '%p %m %u\n'; } | grep -vE '/root/qa\.|/var/log/cp-|/cp-(log|state|backup)' | sort; }
modes >"$W/modes"
(cd "$W" && PATH="$W/fake:$PATH" bash ./80-permissions.sh --audit >"$W/audit" 2>&1; PATH="$W/fake:$PATH" bash ./10-users.sh --audit >>"$W/audit" 2>&1)
eq "audit changes nothing" "" "$(modes | diff "$W/modes" -)"
eq "audit clears no flag" no "$([[ -e $W/chattr.log ]] && echo yes || echo no)"
(cd "$W" && PATH="$W/fake:$PATH" bash ./10-users.sh --apply >"$W/out10" 2>&1; PATH="$W/fake:$PATH" bash ./80-permissions.sh --apply >"$W/out80" 2>&1)
eq "/tmp" 1777 "$(m /tmp)"; eq "/var/tmp" 1777 "$(m /var/tmp)"
eq "cron.daily" 755 "$(m /etc/cron.daily)"; eq "systemd units folder" 755 "$(m /etc/systemd/system)"; eq "/var/log" 775 "$(m /var/log)"
eq "key of a service with its own account only reported" "644 1" "$(m /etc/ssl/qa/broker.key) $(grep -c "REPORT.*broker.key.*qa-broker/broker.conf" "$W/out80")"; eq "key only nginx (root) opens" 640 "$(m /etc/ssl/qa/plain.key)"
eq "README drop box kept" 777 "$(m /srv/drop)"
eq "cron job back to root" root:root "$(stat -c %U:%G /etc/cron.daily/qa-job)"
eq "cron jobs of nobody and of a service's account" "root root" "$(stat -c %U /etc/cron.daily/qa-n) $(stat -c %U /etc/cron.daily/qa-s)"
eq "cron job a user's group could write" 755 "$(m /etc/cron.daily/qa-g)"
eq "service's own program only reported" "qaservice 1" "$(stat -c %U /usr/local/bin/qa-own) $(grep -c 'REPORT.*local/bin/qa-own is owned by qaservice' "$W/out80")"
eq "ssh keys folder: only reported, sshd's settings back to root" "qaperm 1 root" "$(stat -c %U /etc/ssh/keys/qaperm) $(grep -c 'REPORT.*ssh/keys/qaperm is owned' "$W/out80") $(stat -c %U /etc/ssh/sshd_config.qa)"
eq "unknown program's settings only reported" qaperm "$(stat -c %U /etc/qa-app.conf)"
eq "... and the report names it" 1 "$(grep -c 'REPORT.*qa-app.conf is owned by qaperm' "$W/out80")"
eq "auth.log" 660 "$(m /var/log/auth.log)"; eq "other log" 664 "$(m /var/log/qa.log)"
eq "program data only reported" 666 "$(m /opt/qa-app/data)"
eq "home start-up file" 664 "$(m /home/qaperm/.bashrc)"; eq "/root" 700 "$(m /root)"
eq "key folder" 710 "$(m /etc/ssl/private)"; eq "key" 640 "$(m /etc/ssl/private/qa.key)"; eq "key beside the web server" 640 "$(m /etc/nginx/qa.key)"
eq "certificate stays readable" 644 "$(m /etc/nginx/qa.pem)"
eq "own ssh key" 600 "$(m /home/qaperm/.ssh/id_qa)"; eq ".ssh" 755 "$(m /home/qaperm/.ssh)"
eq "sudoers.d file" "440 root:root" "$(stat -c '%a %U:%G' /etc/sudoers.d/qa)"
eq "no sudoers syntax error is claimed" 0 "$(grep -c 'visudo -c reports a syntax error' "$W/out10")"
eq "immutable flag cleared" 1 "$(grep -cx -- '-i -a /etc/passwd' "$W/chattr.log")"; eq "append-only flag cleared" 1 "$(grep -cx -- '-i -a /etc/crontab' "$W/chattr.log")"
eq "resolv.conf and IMMUTABLE_KEEP left" 0 "$(grep -cE 'resolv.conf|motd|hosts' "$W/chattr.log")"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out2" 2>&1)
eq "file in cron.d back to root, with a note that its jobs may run now" "root 1" "$(stat -c %U /etc/cron.d/qa-own) $(grep -c 'REPORT.*/etc/cron.d/qa-own: cron skips' "$W/out80")"
# sudo ignores a rule file of another owner: giving it to root would make its rules count
echo 'qaperm ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/qa-own; chown qaservice /etc/sudoers.d/qa-own; chmod 440 /etc/sudoers.d/qa-own
eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out2")"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out3" 2>&1); eq "sudo rule file of another owner is not brought into use" "qaservice 1" "$(stat -c %U /etc/sudoers.d/qa-own) $(grep -c 'REPORT.*sudoers.d/qa-own is owned by qaservice' "$W/out3")"
rm -f /etc/sudoers.d/qa-own /etc/cron.d/qa-own
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out10" "$W/out80" "$W/out2" | head -40
rm -rf /etc/cron.daily/qa-[ngs] /usr/local/bin/qa-own /etc/ssh/keys /etc/ssh/sshd_config.qa; userdel qaservice 2>/dev/null
rm -rf "$W" /etc/cron.daily/qa-job /etc/qa-app.conf /var/log/qa.log /opt/qa-app /srv/drop /etc/ssl/private/qa.key /etc/nginx/qa.* /etc/sudoers.d/qa; userdel -r qaperm 2>/dev/null
echo "system-perms: $pass passed, $fail failed"; (( fail == 0 ))
