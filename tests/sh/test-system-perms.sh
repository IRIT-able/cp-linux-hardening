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
eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out2")"
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out10" "$W/out80" "$W/out2" | head -40
rm -rf "$W" /etc/cron.daily/qa-job /etc/qa-app.conf /var/log/qa.log /opt/qa-app /srv/drop /etc/ssl/private/qa.key /etc/nginx/qa.* /etc/sudoers.d/qa; userdel -r qaperm 2>/dev/null
echo "system-perms: $pass passed, $fail failed"; (( fail == 0 ))
