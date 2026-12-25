#!/usr/bin/env bash
# 50-services.sh: which units are kept and which are turned off. A required service named by an alias, by its package or
# with a helper unit (nmbd, rpcbind) is not offered for disabling, and neither is one from INSTALL_PACKAGES or
# REQUIRED_PACKAGES; a masked one is unmasked; ssh behind a dead socket, a PostgreSQL cluster and Tor that are down are
# started; DISABLE_SERVICES takes aliases, NAME.service and sockets, and reports a wrong name.
# Runs as root in a container (systemctl is tests/sh/stand-in-systemctl).
if (( EUID != 0 )); then echo "required-units: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
U=/lib/systemd/system; mkdir -p $U
mk() { local n; for n; do [[ -e $U/$n ]] || printf '[Unit]\nDescription=%s\n[Service]\nExecStart=/bin/true\n' "$n" >$U/"$n"; done; }
mk nfs-server.service redis-server.service smbd.service nmbd.service rpcbind.service named.service vsftpd.service qa-sock.socket ssh.service ssh.socket \
   mosquitto.service unbound.service postgresql.service postgresql@.service tor.service tor@default.service prosody.service pdns-recursor.service php8.1-fpm.service php8.1-fpm.socket memcached.service xrdp.service
ln -sf nfs-server.service $U/nfs-kernel-server.service; ln -sf redis-server.service $U/redis.service; ln -sf named.service $U/bind9.service
run() { # NAME CONFIG-LINES: sets W, out; units "on" are $ON, "enabled" $EN, "masked" $MA
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nAUDITD_INSTALL="no"\n%s\n' "$2" >>"$W/config.conf"
  export QA_SYS="$W/sys" CP_STATE_DIR="$W/state" CP_TS=$1; mkdir -p "$CP_STATE_DIR" "$W/stub" "$QA_SYS"/{on,enabled,masked}
  local u; for u in $ON; do : >"$QA_SYS/on/$u"; done; for u in $EN; do : >"$QA_SYS/enabled/$u"; done; for u in $MA; do : >"$QA_SYS/masked/$u"; done
  cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; cp /tmp/qa-pg "$W/stub/pg_lsclusters" 2>/dev/null
  out=$(cd "$W" && PATH="$W/stub:$PATH" CP_ASSUME_YES=1 bash ./50-services.sh "${3:---apply}" 2>&1 </dev/null); }
st() { local u r=""; for u; do r+="$([[ -e $QA_SYS/on/$u ]] && echo on || echo off)/$([[ -e $QA_SYS/enabled/$u ]] && echo en || echo dis) "; done; echo "${r% }"; }
ALL="nfs-server redis-server smbd nmbd rpcbind named vsftpd mosquitto unbound memcached xrdp qa-sock.socket prosody pdns-recursor php8.1-fpm php8.1-fpm.socket"
ON=$ALL EN=$ALL MA=""
run alias 'REQUIRED_SERVICES=(nfs-kernel-server redis samba)
INSTALL_PACKAGES=()
REQUIRED_PACKAGES=(memcached)
DISABLE_SERVICES=(bind9 vsftpd.service qa-sock.socket notthere php8.1-fpm)'
eq "required by alias: on and enabled" "on/en on/en on/en" "$(st nfs-server redis-server smbd)"
eq "helpers of a required service" "on/en on/en" "$(st nmbd rpcbind)"
eq "a package the README asks for keeps its service" on/en "$(st memcached)"
eq "and the log says why" 1 "$(grep -c 'memcached is active/enabled and stays: the README asks for' <<<"$out")"
eq "DISABLE_SERVICES: an alias, NAME.service, a socket" "off/dis off/dis off/dis" "$(st named vsftpd qa-sock.socket)"
eq "DISABLE_SERVICES: listed, so not asked" 3 "$(grep -cE 'disable and stop (named|vsftpd|qa-sock.socket) \(listed in DISABLE_SERVICES\)' <<<"$out")"
eq "DISABLE_SERVICES: a wrong name is reported" 1 "$(grep -c 'there is no unit notthere' <<<"$out")"
eq "a server the module has settings for is asked about" off/dis "$(st prosody)"
eq "a dot in a name is no suffix: the socket goes too" "off/dis off/dis" "$(st php8.1-fpm php8.1-fpm.socket)"
eq "name look-ups and a broker are only reported" "on/en on/en" "$(st pdns-recursor mosquitto)"
eq "one others may stand on is only reported" "on/en 1" "$(st unbound) $(grep -c 'unbound is active/enabled and not required. If nothing' <<<"$out")"
eq "an unneeded service still goes with yes" off/dis "$(st xrdp)"
run both 'REQUIRED_SERVICES=(redis)
DISABLE_SERVICES=(redis-server nmbd)' --audit
eq "the same service in both lists, by two names" 1 "$(grep -c 'redis-server is in both' <<<"$out")"
# a packaged unit behind an open port that no list names is reported (here cron, by stand-ins for ss and ps)
if [[ -e /lib/systemd/system/cron.service ]]; then
  printf '#!/bin/sh\nprintf "tcp LISTEN 0 5 0.0.0.0:7777 0.0.0.0:* users:((x,pid=4242,fd=3))\\ntcp LISTEN 0 5 127.0.0.1:7778 0.0.0.0:* users:((y,pid=4243,fd=3))\\n"\n' >"$W/stub/ss"
  printf '#!/bin/sh\ncase "$*" in *4242*) echo cron.service ;; *4243*) echo local.service ;; esac\n' >"$W/stub/ps"; chmod +x "$W/stub/ss" "$W/stub/ps"
  eq "a unit on an open port that no list names" 1 "$(cd "$W" && PATH="$W/stub:$PATH" bash ./50-services.sh --audit 2>&1 </dev/null | grep -cE '(cron|local) answers other machines and is not required')"
fi
ON="ssh.socket" EN="ssh.socket" MA="memcached"
run mask 'REQUIRED_SERVICES=(memcached sshd)'
eq "a masked required service is unmasked and started" "on/en" "$(st memcached)"
eq "ssh behind its running socket is left" 1 "$(grep -c 'ssh is socket-activated' <<<"$out")"
ON="" EN="ssh.socket" MA="ssh"
run ssh 'REQUIRED_SERVICES=(sshd)'
eq "masked ssh with a stopped socket: unmasked, the socket runs" "on 0" "$([[ -e $QA_SYS/on/ssh.socket ]] && echo on) $(ls "$QA_SYS/masked" | grep -c '^ssh$')"
mkdir -p /etc/postgresql/99/qa; echo manual >/etc/postgresql/99/qa/start.conf
cat >/tmp/qa-pg <<'S'
#!/bin/bash
[[ -e $QA_SYS/on/postgresql@99-qa ]] && echo "99 qa 5499 online postgres /x /y" || echo "99 qa 5499 down postgres /x /y"
S
chmod +x /tmp/qa-pg
ON="postgresql tor" EN="postgresql tor" MA=""
run pg 'REQUIRED_SERVICES=(postgresql tor)'
eq "the PostgreSQL cluster that is down is started" 1 "$([[ -e $QA_SYS/on/postgresql@99-qa ]] && echo 1)"
eq "and starts by itself from now on" auto "$(cat /etc/postgresql/99/qa/start.conf)"
eq "the real Tor unit is started" 1 "$([[ -e $QA_SYS/on/tor@default ]] && echo 1)"
rm -rf /etc/postgresql/99 /tmp/qa-pg
echo "required-units: $pass passed, $fail failed"; (( fail == 0 ))
