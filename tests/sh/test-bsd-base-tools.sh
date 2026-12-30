#!/usr/bin/env bash
# FreeBSD stand-in: a replaced ps that hides a running daemon. rc's status, like rc.subr's check_pidfile, asks ps about the
# pid in the pid file; with the lie a restart left the old process, started a second copy that died on the busy port and
# removed the pid file, so the service counted as stopped and kept its old settings. lib/base-tools.sh puts ps back from its
# package when the run starts; when that cannot be done it says so in red and reads processes from procstat; a start that
# fails because the address is in use stops an old copy of the service's own program and starts it again, and a port held
# by another program is reported, not stopped. Root in a throwaway container: bash tests/sh/test-bsd-base-tools.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=tests/sh/fake-freebsd.inc
. "$REPO/tests/sh/fake-freebsd.inc"
W=$(mktemp -d /root/bt.XXXXXX); T=$W/t; mkdir -p "$T/pk/sbin"
trap 'for p in $(pgrep -f "^/usr/local/(sbin/cptwebd|bin/cpt-other)"); do kill -9 "$p"; done 2>/dev/null; rm -rf -- "${W:?}"' EXIT
cp -r "$REPO/." "$W/r"; C=$W/r/freebsd/config.conf
grep -v '^CURRENT_USER=\|^FORENSICS_DONE=' "$REPO/freebsd/config.conf.example" >"$C"
printf 'CURRENT_USER="root"\nFORENSICS_DONE="yes"\nREQUIRED_SERVICES=(cptwebd)\n' >>"$C"

# ---------- stand-ins that read the container's real processes and sockets ----------
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"/sbin/$1"; chmod 755 "/sbin/$1"; }
sh_ ps 'exec /usr/bin/ps "$@"'; cp -p /sbin/ps "$T/ps.good"; cp -p /sbin/ps "$T/pk/sbin/ps"
printf '#!/bin/bash\n/usr/bin/ps "$@" | grep -v cptwebd\n' >"$T/ps.liar"; chmod 755 "$T/ps.liar"
SUM=$(sha256sum "$T/ps.good" | cut -d' ' -f1)
cat >/sbin/procstat <<'P'
#!/bin/bash
# procstat -hb PID, -h -a (PID PPID PGID SID TSID THR LOGIN WCHAN EMUL COMM), -h -a -s (credentials), -h -a -c (arguments), from /proc
row() { local d=/proc/$1 s c r e; s=$(cat "$d/stat" 2>/dev/null) || return 0; c=$(cat "$d/comm"); r=${s##*) }; set -- $r
  case $M in
    b) echo "${d#/proc/} $2 0 0 0 1 root - FreeBSD $c" ;;
    s) echo "${d#/proc/} $c $(awk '/^Uid:/ { print $2 }' "$d/status") 0 0 0 0 0 022 - 0" ;;
    c) echo "${d#/proc/} $c $(tr '\0' ' ' <"$d/cmdline")" ;;
    x) e=$(readlink "$d/exe") && echo "${d#/proc/} $c 1500000 ${e% (deleted)}" ;;
  esac; }
case "$*" in "-hb "*) M=x; row "$2"; exit 0 ;; "-h -a") M=b ;; "-h -a -s") M=s ;; "-h -a -c") M=c ;; "-hab"|"-h -a -b") M=x ;; *) exit 0 ;; esac
for d in /proc/[0-9]*; do row "${d#/proc/}"; done; exit 0
P
cat >/sbin/sockstat <<'P'
#!/bin/bash
# sockstat -46l rows (USER COMMAND PID FD PROTO LOCAL FOREIGN) from ss
ss -H -ltnp 2>/dev/null | awk '{ c = $0; sub(/.*\(\("/, "", c); n = c; sub(/".*/, "", n); p = c; sub(/.*pid=/, "", p); sub(/,.*/, "", p); print "root", n, p, 3, "tcp4", $4, "*:*" }'
P
chmod 755 /sbin/procstat /sbin/sockstat
sh_ sha256 'sha256sum "${@: -1}" | cut -d" " -f1'
sh_ pkg 'T='"$T"'
case $1 in
  query) case "$*" in "query -g %n FreeBSD-"*) echo FreeBSD-runtime ;; *"%Fp %Fs"*) echo "/sbin/ps 1\$'"$SUM"'" ;; esac ;;
  which) case ${@: -1} in /sbin/ps|/usr/sbin/ps) echo FreeBSD-runtime-15.0 ;; /usr/local/sbin/cptwebd) echo cptwebd-1.0 ;; *) exit 1 ;; esac ;;
  check) cmp -s /sbin/ps $T/ps.good || echo "FreeBSD-runtime-15.0: checksum mismatch for /sbin/ps" ;;
  fetch) [[ -e $T/nonet ]] && exit 1; o=; while (( $# )); do [[ $1 == -o ]] && { o=$2; shift; }; shift; done; mkdir -p "$o/All"; tar -cf "$o/All/FreeBSD-runtime-15.0.pkg" -C $T/pk sbin/ps ;;
  info) exit 1 ;;
esac; exit 0'
sh_ service 'n=$1; s=/usr/local/etc/rc.d/$n; [[ $n != -* && -f $s ]] || exit 0; exec /bin/sh "$s" "$2"'

# ---------- the daemon: perl under another name, on 127.0.0.1:8099, keeping the settings it began with ----------
mkdir -p /usr/local/sbin /usr/local/libexec /usr/local/etc/rc.d /usr/local/bin /var/run
cp /usr/bin/perl /usr/local/sbin/cptwebd; cp /usr/bin/perl /usr/local/bin/cpt-other
cat >/usr/local/libexec/cptwebd.pl <<'P'
use IO::Socket::INET; use POSIX ();
my $pf = "/var/run/cptwebd.pid";
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8099, Listen => 5, ReuseAddr => 1)
  or do { print STDERR "(network.c.540) bind() 127.0.0.1:8099: Address already in use\n"; unlink $pf; exit 1 };
open(my $c, "<", "/usr/local/etc/cptwebd.conf"); my $g = <$c>; chomp $g;
exit 0 if fork; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">/dev/null";
open(my $p, ">", $pf); print $p "$$\n"; close $p; open(my $l, ">>", "/tmp/cptwebd.gen"); print $l "$$ $g\n"; close $l;
sleep 1 while 1;
P
cat >/usr/local/etc/rc.d/cptwebd <<'R'
#!/bin/sh
name=cptwebd
command="/usr/local/sbin/${name}"
command_args="/usr/local/libexec/cptwebd.pl"
pidfile="/var/run/${name}.pid"
# as rc.subr's check_pidfile: the pid in the file counts when ps shows it running the command
running() { [ -f "$pidfile" ] && ps -ww -o args= -p "$(cat "$pidfile")" 2>/dev/null | grep -q "^$command"; }
case $1 in
  rcvar) echo "cptwebd_enable" ;;
  enabled) exit 0 ;;
  *status) if running; then echo "$name is running as pid $(cat "$pidfile")."; else echo "$name is not running."; exit 1; fi ;;
  *stop) if running; then kill "$(cat "$pidfile")"; sleep 0.5; rm -f "$pidfile"; else echo "$name not running?"; fi ;;
  *restart) /bin/sh "$0" onestop; /bin/sh "$0" onestart ;;
  *start) if running; then echo "$name already running?"; exit 1; fi; $command $command_args ;;
esac
R
chmod 755 /usr/local/etc/rc.d/cptwebd; echo 'cptwebd_enable="YES"' >>/etc/rc.conf

webd() { pgrep -f '^/usr/local/sbin/cptwebd' | sort -n | tr '\n' ' ' | sed 's/ $//'; }
gen() { local p; p=$(webd); [[ -n $p && $p != *' '* ]] && awk -v p="$p" '$1 == p { print $2 }' /tmp/cptwebd.gen; }
pidfile_ok() { [[ -f /var/run/cptwebd.pid && $(cat /var/run/cptwebd.pid) == "$(webd)" ]] && echo yes || echo no; }
fresh() { for p in $(pgrep -f '^/usr/local/(sbin/cptwebd|bin/cpt-other)'); do kill -9 "$p"; done 2>/dev/null; sleep 0.3
  rm -f /var/run/cptwebd.pid /tmp/cptwebd.gen "$T/nonet"; cp -p "$T/ps.good" /sbin/ps; echo gen1 >/usr/local/etc/cptwebd.conf
  /bin/sh /usr/local/etc/rc.d/cptwebd onestart; sleep 0.5; echo gen2 >/usr/local/etc/cptwebd.conf; }
# what a hardener does after cp_init: it restarts the service it changed; then the scripts ask whether it runs
run() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM CP_ASSUME_YES=1 timeout 120 bash -c '. lib/common.sh; cp_init TEST "$1" --config "$2"
  service cptwebd restart; echo "restart rc=$?"; svc_running cptwebd && echo "svc_running: yes"; echo "ps is a $(type -t ps)"
  ps -axww -o pid=,args= | grep -c "^ *[0-9]* /usr/local/sbin/cptwebd" | sed "s/^/ps sees: /"' _ "$1" "$C" </dev/null 2>&1); }

# 1. ps replaced, its package at hand: it comes back first, and the restart is an ordinary one
fresh; cp "$T/ps.liar" /sbin/ps
eq "the replaced ps hides the running daemon" "" "$(/sbin/ps -ww -o args= -p "$(cat /var/run/cptwebd.pid)")"
out=$(run --apply)
eq "ps is put back from its package at the start" yes "$(cmp -s /sbin/ps "$T/ps.good" && echo yes || echo no)"
eq "and named" 1 "$(grep -c 'CHANGED.*/sbin/ps: the package.s own copy put back from FreeBSD-runtime before any step' <<<"$out")"
eq "one daemon runs after the restart" 1 "$(webd | wc -w)"
eq "its pid file names it" yes "$(pidfile_ok)"
eq "it runs with the new settings" gen2 "$(gen)"
eq "the service counts as running" 1 "$(grep -c '^svc_running: yes' <<<"$out")"

# 2. ps replaced and its package out of reach: a red line, procstat stands in for ps, the busy port is freed
fresh; cp "$T/ps.liar" /sbin/ps; touch "$T/nonet"
out=$(run --apply)
eq "the ps that cannot come back is an ERROR line" 1 "$(grep -c 'ERROR.*/sbin/ps differs from its package FreeBSD-runtime and could not be put back now' <<<"$out")"
eq "and the run says how it reads processes instead" 1 "$(grep -c 'ERROR.*still replaced: ps - ps, pgrep and pkill are read from procstat' <<<"$out")"
eq "ps is a function of the scripts then" 1 "$(grep -c '^ps is a function' <<<"$out")"
eq "it sees the daemon the replaced ps hides" "ps sees: 1" "$(grep '^ps sees:' <<<"$out")"
eq "the old copy on the busy port is stopped and the service started again" 1 "$(grep -c 'INFO.*cptwebd could not start: an old copy of /usr/local/sbin/cptwebd (process [0-9]*) still held port(s) 8099' <<<"$out")"
eq "one daemon runs" 1 "$(webd | wc -w)"
eq "its pid file names it" yes "$(pidfile_ok)"
eq "with the new settings" gen2 "$(gen)"
eq "the service counts as running though rc's ps says no" 1 "$(grep -c '^svc_running: yes' <<<"$out")"
eq "the replaced ps stays as it was" yes "$(cmp -s /sbin/ps "$T/ps.liar" && echo yes || echo no)"

# 3. audit: nothing is put back
fresh; cp "$T/ps.liar" /sbin/ps
out=$( (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM bash -c '. lib/common.sh; cp_init TEST --audit --config "$1"' _ "$C" </dev/null 2>&1) )
eq "audit names what it would put back" 1 "$(grep -c 'WOULD CHANGE.*put /sbin/ps back from its package FreeBSD-runtime' <<<"$out")"
eq "and changes nothing" yes "$(cmp -s /sbin/ps "$T/ps.liar" && echo yes || echo no)"

# 4. an honest ps, an old copy that lost its pid file: the same program on the port is stopped, the service starts
fresh; rm -f /var/run/cptwebd.pid
out=$(run --apply)
eq "an old copy without a pid file is stopped" 1 "$(grep -c 'an old copy of /usr/local/sbin/cptwebd' <<<"$out")"
eq "one daemon runs" 1 "$(webd | wc -w)"
eq "its pid file names it" yes "$(pidfile_ok)"
eq "with the new settings" gen2 "$(gen)"

# 5. another program holds the port: it is named and keeps running
fresh; for p in $(webd); do kill -9 "$p"; done; sleep 0.3; rm -f /var/run/cptwebd.pid
/usr/local/bin/cpt-other -MIO::Socket::INET -e '$s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8099, Listen => 5, ReuseAddr => 1) or die; sleep 300' &
sleep 0.5
out=$(run --apply)
eq "another program on the port is reported" 1 "$(grep -c 'REPORT.*cptwebd could not start: port 8099 is held by /usr/local/bin/cpt-other (process [0-9]*), not by /usr/local/sbin/cptwebd' <<<"$out")"
eq "and not stopped" 1 "$(pgrep -fc '^/usr/local/bin/cpt-other')"
eq "the service stays down" 0 "$(webd | wc -w)"

echo "bsd-base-tools: $pass passed, $fail failed"; (( fail == 0 ))
