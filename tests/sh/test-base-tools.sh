#!/usr/bin/env bash
# lib/base-tools.sh on Linux: a replaced ps is compared with dpkg's checksums when the run starts and put back from its
# package before any step; when that cannot be done it is an ERROR line and ps, pgrep and pkill read /proc instead. A
# systemctl restart that fails because the address is in use stops an old copy of the unit's own packaged program and
# starts the unit again; a port held by another program is reported, not stopped.
# Root in a throwaway container (systemctl is tests/sh/stand-in-systemctl): bash tests/sh/test-base-tools.sh
if (( EUID != 0 )); then echo "base-tools: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v dpkg-deb >/dev/null && command -v ss >/dev/null && command -v perl >/dev/null || { echo "base-tools: dpkg-deb, ss or perl missing - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/bt.XXXXXX); T=$W/t; mkdir -p "$T" "$W/stub"
PS=$(readlink -f "$(type -P ps)"); cp -p "$PS" "$T/ps.good"
trap 'for p in $(pgrep -f "^/usr/(sbin/cptwebd|local/bin/cpt-other)"); do kill -9 "$p"; done 2>/dev/null; cp -p "$T/ps.good" "$PS"; rm -rf -- "${W:?}"' EXIT
cp -r "$REPO/." "$W/r"; C=$W/r/config.conf
grep -v '^CURRENT_USER=\|^FORENSICS_DONE=' "$REPO/config.conf.example" >"$C"
printf 'CURRENT_USER="root"\nFORENSICS_DONE="yes"\nREQUIRED_SERVICES=(cptwebd)\n' >>"$C"
export QA_SYS=$W/sys PATH="$W/stub:$PATH"
cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"

# the package ps came from: apt-get download hands out a .deb with the original file, or fails while $T/nonet is there
MS=$(grep -l -E '^[0-9a-f]{32}  (usr/)?bin/ps$' /var/lib/dpkg/info/*.md5sums | head -n 1); PK=${MS##*/}; PK=${PK%.md5sums}; PK=${PK%%:*}
REL=$(grep -E '^[0-9a-f]{32}  (usr/)?bin/ps$' "$MS" | head -n 1 | cut -c35-)
mkdir -p "$T/deb/DEBIAN" "$T/deb/$(dirname "$REL")"; cp -p "$T/ps.good" "$T/deb/$REL"
printf 'Package: %s\nVersion: 1\nArchitecture: all\nMaintainer: test <test@example.invalid>\nDescription: test\n' "$PK" >"$T/deb/DEBIAN/control"
dpkg-deb --build "$T/deb" "$T/pk.deb" >/dev/null
printf '#!/bin/bash\n[[ $1 == download || " $* " == *" download "* ]] || exec /usr/bin/apt-get "$@"\n[[ -e %s/nonet ]] && exit 100\ncp %s/pk.deb "./%s_1_all.deb"\n' "$T" "$T" "$PK" >"$W/stub/apt-get"
chmod 755 "$W/stub/apt-get"
printf '#!/bin/bash\n%s "$@" | grep -v cptwebd\n' "$T/ps.good" >"$T/ps.liar"; chmod 755 "$T/ps.liar"

# ---------- the daemon: perl under another name, packaged, on 127.0.0.1:8099, keeping the settings it began with ----------
mkdir -p "$T/wd/DEBIAN" "$T/wd/usr/sbin" "$T/wd/usr/lib/cptwebd" /etc/systemd/system "$QA_SYS"
cp /usr/bin/perl "$T/wd/usr/sbin/cptwebd"; mkdir -p /usr/local/bin; cp /usr/bin/perl /usr/local/bin/cpt-other
cat >"$T/wd/usr/lib/cptwebd/cptwebd.pl" <<'P'
use IO::Socket::INET; use POSIX ();
my $pf = "/run/cptwebd.pid";
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8099, Listen => 5, ReuseAddr => 1)
  or do { print STDERR "bind() 127.0.0.1:8099: Address already in use\n"; unlink $pf; exit 1 };
open(my $c, "<", "/etc/cptwebd.conf"); my $g = <$c>; chomp $g;
exit 0 if fork; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">/dev/null";
open(my $p, ">", $pf); print $p "$$\n"; close $p; open(my $l, ">>", "/tmp/cptwebd.gen"); print $l "$$ $g\n"; close $l;
sleep 1 while 1;
P
printf 'Package: cptwebd\nVersion: 1\nArchitecture: all\nMaintainer: test <test@example.invalid>\nDescription: test\n' >"$T/wd/DEBIAN/control"
dpkg-deb --build "$T/wd" "$T/wd.deb" >/dev/null && dpkg -i "$T/wd.deb" >/dev/null 2>&1
trap 'for p in $(pgrep -f "^/usr/(sbin/cptwebd|local/bin/cpt-other)"); do kill -9 "$p"; done 2>/dev/null; cp -p "$T/ps.good" "$PS"; dpkg -r cptwebd >/dev/null 2>&1; rm -f /etc/systemd/system/cptwebd.service; rm -rf -- "${W:?}"' EXIT
printf '[Service]\nType=forking\nPIDFile=/run/cptwebd.pid\nExecStart=/usr/sbin/cptwebd /usr/lib/cptwebd/cptwebd.pl\n' >/etc/systemd/system/cptwebd.service
printf '#!/bin/bash\nexec /usr/sbin/cptwebd /usr/lib/cptwebd/cptwebd.pl\n' >"$QA_SYS/start-cptwebd"
printf '#!/bin/bash\n[[ -f /run/cptwebd.pid ]] && kill "$(cat /run/cptwebd.pid)"; sleep 0.5; rm -f /run/cptwebd.pid\n' >"$QA_SYS/stop-cptwebd"
chmod 755 "$QA_SYS/start-cptwebd" "$QA_SYS/stop-cptwebd"

webd() { pgrep -f '^/usr/sbin/cptwebd' | sort -n | tr '\n' ' ' | sed 's/ $//'; }
gen() { local p; p=$(webd); [[ -n $p && $p != *' '* ]] && awk -v p="$p" '$1 == p { print $2 }' /tmp/cptwebd.gen; }
pidfile_ok() { [[ -f /run/cptwebd.pid && $(cat /run/cptwebd.pid) == "$(webd)" ]] && echo yes || echo no; }
# an old copy systemd does not know of: it runs with the first settings, the unit counts as stopped
fresh() { for p in $(pgrep -f '^/usr/(sbin/cptwebd|local/bin/cpt-other)'); do kill -9 "$p"; done 2>/dev/null; sleep 0.3
  rm -f /run/cptwebd.pid /tmp/cptwebd.gen "$T/nonet" "$QA_SYS/on/cptwebd"; cp -p "$T/ps.good" "$PS"; echo gen1 >/etc/cptwebd.conf
  /usr/sbin/cptwebd /usr/lib/cptwebd/cptwebd.pl; sleep 0.5; rm -f /run/cptwebd.pid; echo gen2 >/etc/cptwebd.conf; }
# what a hardener does after cp_init: it restarts the unit it changed; then the scripts ask whether it runs
run() { (cd "$W/r" && CP_TS=$RANDOM$RANDOM CP_ASSUME_YES=1 timeout 120 bash -c '. lib/common.sh; cp_init TEST "$1" --config "$2"
  systemctl restart cptwebd; echo "restart rc=$?"; systemctl is-active --quiet cptwebd && echo "unit: active"; echo "ps is a $(type -t ps)"
  ps -eww -o pid=,args= | grep -c "^ *[0-9]* /usr/sbin/cptwebd" | sed "s/^/ps sees: /"' _ "$1" "$C" </dev/null 2>&1); }

# 1. ps replaced, its package at hand: it comes back first
fresh; cp "$T/ps.liar" "$PS"
eq "the replaced ps hides the running daemon" 0 "$(ps -eww -o args= | grep -c '^/usr/sbin/cptwebd')"
out=$(run --apply)
eq "ps is put back from its package at the start" yes "$(cmp -s "$PS" "$T/ps.good" && echo yes || echo no)"
eq "and named" 1 "$(grep -c "CHANGED.*/$REL: the package.s own copy put back from $PK before any step" <<<"$out")"
eq "ps is the program again" "ps is a file" "$(grep '^ps is a' <<<"$out")"

# 2. ps replaced and its package out of reach: a red line, /proc stands in for ps
fresh; cp "$T/ps.liar" "$PS"; touch "$T/nonet"
out=$(run --apply)
eq "the ps that cannot come back is an ERROR line" 1 "$(grep -c "ERROR.*/$REL differs from its package $PK and could not be put back now" <<<"$out")"
eq "and the run says how it reads processes instead" 1 "$(grep -c 'ERROR.*still replaced: ps - ps, pgrep and pkill are read from /proc' <<<"$out")"
eq "ps is a function of the scripts then" 1 "$(grep -c '^ps is a function' <<<"$out")"
eq "it sees the daemon the replaced ps hides" "ps sees: 1" "$(grep '^ps sees:' <<<"$out")"
eq "the replaced ps stays as it was" yes "$(cmp -s "$PS" "$T/ps.liar" && echo yes || echo no)"

# 3. audit: nothing is put back
fresh; cp "$T/ps.liar" "$PS"
out=$( (cd "$W/r" && CP_TS=$RANDOM$RANDOM bash -c '. lib/common.sh; cp_init TEST --audit --config "$1"' _ "$C" </dev/null 2>&1) )
eq "audit names what it would put back" 1 "$(grep -c "WOULD CHANGE.*put /$REL back from its package $PK" <<<"$out")"
eq "and changes nothing" yes "$(cmp -s "$PS" "$T/ps.liar" && echo yes || echo no)"

# 4. an old copy of the unit's own program holds the port: it is stopped and the unit started
fresh
out=$(run --apply)
eq "the old copy on the busy port is stopped and the unit started again" 1 "$(grep -c 'INFO.*cptwebd could not start: an old copy of /usr/sbin/cptwebd (process [0-9]*) still held port(s) 8099' <<<"$out")"
eq "the restart succeeds" 1 "$(grep -c '^restart rc=0' <<<"$out")"
eq "one daemon runs" 1 "$(webd | wc -w)"
eq "its pid file names it" yes "$(pidfile_ok)"
eq "with the new settings" gen2 "$(gen)"
eq "the unit counts as running" 1 "$(grep -c '^unit: active' <<<"$out")"

# 5. another program holds the port: it is named and keeps running
fresh; for p in $(webd); do kill -9 "$p"; done; sleep 0.3
/usr/local/bin/cpt-other -MIO::Socket::INET -e '$s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8099, Listen => 5, ReuseAddr => 1) or die; sleep 300' 2>/dev/null &
sleep 0.5
out=$(run --apply)
eq "another program on the port is reported" 1 "$(grep -c 'REPORT.*cptwebd could not start: port 8099 is held by /usr/local/bin/cpt-other (process [0-9]*), not by /usr/sbin/cptwebd' <<<"$out")"
eq "and not stopped" 1 "$(pgrep -fc '^/usr/local/bin/cpt-other')"
eq "the unit stays down" 0 "$(webd | wc -w)"

echo "base-tools: $pass passed, $fail failed"; (( fail == 0 ))
