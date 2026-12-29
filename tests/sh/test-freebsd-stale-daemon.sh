#!/usr/bin/env bash
# FreeBSD: a service restart goes through rc's pid file. When the program also runs as a process that file does not name
# (started by hand, or before the pid file was made), rc's stop leaves it, it keeps the port, and every new start dies, so a
# required service stays down. _app_restart now stops such a process of the same program and starts the service once more.
# Needs root in a throwaway container (it writes /usr/local/etc/rc.d). Run: bash tests/sh/test-freebsd-stale-daemon.sh
[[ ${CP_TEST_SANDBOX:-} == 1 && $EUID == 0 ]] || { echo "skip: needs CP_TEST_SANDBOX=1 and root"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'pkill -f "^/usr/local/sbin/cpt-broker" 2>/dev/null; rm -rf -- "${T:?}"' EXIT; pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /usr/local/etc/rc.d /usr/local/sbin "$T/bin"; cp "$(command -v sleep)" /usr/local/sbin/cpt-broker
printf '%s\n' '#!/bin/sh' 'name=cptbroker' 'command="/usr/local/sbin/cpt-broker"' 'pidfile="/var/run/${name}.pid"' >/usr/local/etc/rc.d/cptbroker
# rc's view: it knows only the process it started itself; a start fails while another one holds the port
cat >"$T/bin/service" <<E
#!/bin/bash
case \$2 in
  onestatus) [[ -f $T/started ]] ;;
  onerestart|onereload) rm -f $T/started; pgrep -f '^/usr/local/sbin/cpt-broker' >/dev/null && exit 1; touch $T/started ;;
  onestart) pgrep -f '^/usr/local/sbin/cpt-broker' >/dev/null && exit 1; touch $T/started ;;
esac
E
chmod 755 "$T/bin/service"; export PATH="$T/bin:$PATH"
run() { bash -c '. "$1/lib/common.sh" 2>/dev/null; . "$1/lib/apps.sh" >/dev/null 2>&1; set +u; APP_OS=freebsd; APP_START_MAX=5; _APP_WAIT=5; _APP_HOW=restart
  _app_restart "$2"; echo "rc=$?"' _ "$REPO" "$1" 2>&1; }
/usr/local/sbin/cpt-broker 300 & sleep 0.3
out=$(run cptbroker)
eq "the stale process is named" 1 "$(grep -c 'still ran as process .*rc.s pid file does not name' <<<"$out")"
eq "it is gone" "" "$(pgrep -f '^/usr/local/sbin/cpt-broker')"
eq "the service runs afterwards" yes "$([[ -f $T/started ]] && echo yes)"
rm -f "$T/started"
out=$(run cptbroker)
eq "without a stale process nothing is stopped" 0 "$(grep -c 'still ran as process' <<<"$out")"
eq "and the restart works as before" yes "$([[ -f $T/started ]] && echo yes)"
# a unit whose rc file names no program by path is left alone
printf '%s\n' '#!/bin/sh' 'name=cptother' 'command="${cptother_program}"' >/usr/local/etc/rc.d/cptother
/usr/local/sbin/cpt-broker 301 & sleep 0.3
out=$(run cptother)
eq "a program it cannot name is not stopped" 1 "$(pgrep -fc '^/usr/local/sbin/cpt-broker 301')"
echo "$pass passed, $fail failed"; (( fail == 0 ))
