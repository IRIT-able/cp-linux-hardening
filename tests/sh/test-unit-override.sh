#!/usr/bin/env bash
# 110-apps-desktop.sh: a systemd drop-in from no package that starts a service with another settings file (named -c FILE, vsftpd FILE)
# gets that file checked, and command-line options that switch a protection off (vsftpd -oKEY=VALUE, named without -u) go while the
# drop-in's other lines stay. lib/common.sh unit_exec reads the command line in effect. Runs as root in a container.
if (( EUID != 0 )); then echo "unit-override: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
PATH=$PATH:/usr/sbin:/sbin
if ! command -v named-checkconf >/dev/null; then
  { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bind9 bind9-utils; } >/dev/null 2>&1 </dev/null
  command -v named-checkconf >/dev/null || { echo "SKIP unit-override: bind9 could not be installed"; exit 0; }
fi
command -v vsftpd >/dev/null || { echo "SKIP unit-override: vsftpd is not installed"; exit 0; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(named vsftpd)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
. "$REPO/lib/common.sh"; set +eu

# unit_exec: the last ExecStart, variables from the environment file filled in
D=/etc/systemd/system/named.service.d; mkdir -p $D /etc/qa-dns /var/cache/bind
printf 'RESOLVCONF=no\nOPTIONS="-u bind"\n' >/etc/default/named
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/named -f -u bind \\\n  -c /etc/qa-dns/named.conf\nLimitNOFILE=4096\n' >$D/qa.conf
eq "unit_exec: the drop-in's line, joined" $'/etc/systemd/system/named.service.d/qa.conf\t/usr/sbin/named -f -u bind -c /etc/qa-dns/named.conf' "$(unit_exec named)"
rm -f $D/qa.conf; printf 'RESOLVCONF=no\nOPTIONS="-u bind -c /etc/qa-dns/named.conf"\n' >/etc/default/named
eq "unit_exec: OPTIONS from the environment file" "-c /etc/qa-dns/named.conf" "$(unit_exec named | grep -o -- '-c [^ ]*')"

# BIND: the file named -c names is the one checked
printf 'options {\n\tdirectory "/var/cache/bind";\n\tallow-transfer { any; };\n};\nzone "hall.test" { type master; file "/etc/qa-dns/db.hall"; };\n' >/etc/qa-dns/named.conf
printf '$TTL 60\n@ IN SOA ns1 host 1 60 60 60 60\n@ NS ns1\nns1 A 127.0.0.1\n' >/etc/qa-dns/db.hall
run b1
eq "OPTIONS -c: transfers closed in that file" 1 "$(grep -c 'allow-transfer { none; }' /etc/qa-dns/named.conf)"
eq "named accepts it" 0 "$(named-checkconf /etc/qa-dns/named.conf >/dev/null 2>&1; echo $?)"
printf 'options {\n\tdirectory "/var/cache/bind";\n\tallow-transfer { any; };\n};\nzone "hall.test" { type master; file "/etc/qa-dns/db.hall"; };\n' >/etc/qa-dns/named.conf
printf 'RESOLVCONF=no\nOPTIONS="-u bind"\n' >/etc/default/named
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/named -f -c /etc/qa-dns/named.conf\nLimitNOFILE=4096\n' >$D/qa.conf
run b2
eq "drop-in -c: transfers closed in that file" 1 "$(grep -c 'allow-transfer { none; }' /etc/qa-dns/named.conf)"
eq "drop-in without -u: named runs as bind, the rest stays" "ExecStart= ExecStart=/usr/sbin/named -u bind -f -c /etc/qa-dns/named.conf LimitNOFILE=4096" "$(grep -v '^\[' $D/qa.conf | paste -sd' ')"
s=$(cat /etc/qa-dns/named.conf $D/qa.conf); run b3; eq "second run changes nothing" "$s" "$(cat /etc/qa-dns/named.conf $D/qa.conf)"
rm -rf $D /etc/qa-dns

# vsftpd: its file from the drop-in, and the -o options that switch protections off go
V=/etc/systemd/system/vsftpd.service.d; mkdir -p $V
printf 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nls_recurse_enable=YES\nxferlog_enable=YES\n' >/etc/qa-ftp.conf
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/vsftpd /etc/qa-ftp.conf -oforce_local_logins_ssl=NO -oxferlog_enable=NO -olisten_port=2121\nLimitNOFILE=4096\n' >$V/qa.conf
run v1
eq "the file the drop-in names is checked" NO "$(sed -n 's/^ls_recurse_enable=//p' /etc/qa-ftp.conf)"
eq "weak -o options out, the rest stays" "ExecStart= ExecStart=/usr/sbin/vsftpd /etc/qa-ftp.conf -olisten_port=2121 LimitNOFILE=4096" "$(grep -v '^\[' $V/qa.conf | paste -sd' ')"
s=$(cat /etc/qa-ftp.conf $V/qa.conf); run v2; eq "second run changes nothing" "$s" "$(cat /etc/qa-ftp.conf $V/qa.conf)"
rm -rf $V /etc/qa-ftp.conf
(( fail )) && grep -E 'ERROR|command not found|Traceback' "$W/out"
echo "unit-override: $pass passed, $fail failed"; (( fail == 0 ))
