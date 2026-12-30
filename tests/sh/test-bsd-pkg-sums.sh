#!/usr/bin/env bash
# The package checksums of a FreeBSD round (freebsd/lib/pkgsums.sh): the full "pkg check -s" runs once per boot and
# package database, and the dry run, the deep audit and the real run read its kept answer. It runs again after a
# package change (the toolkit's own reinstall too), a new boot time or a damaged kept file, and the same files are
# reported as before. A stand-in FreeBSD in a throwaway container; the stand-in pkg counts its checks.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=fake-freebsd.inc
. "$REPO/tests/sh/fake-freebsd.inc"
W=$(mktemp -d /root/cp-sums.XXXXXX); trap 'rm -rf -- "${W:?}"' EXIT
mkdir -p "$W/r"; (cd "$REPO" && tar --exclude=.git -cf - .) | tar -C "$W/r" -xf -
SUMS=/var/db/cp-linux/pkg-sums CALLS=/tmp/.pkgcheck.calls

# the stand-in pkg writes down every "pkg check"; sysctl gives the boot time of /tmp/.boottime
for d in /sbin /usr/sbin; do
  [[ -f $d/pkg && ! -f $d/pkg.inner ]] || continue
  mv "$d/pkg" "$d/pkg.inner"
  printf '#!/bin/bash\n[[ $1 == check ]] && echo "$*" >>%s\nexec %s/pkg.inner "$@"\n' "$CALLS" "$d" >"$d/pkg"
  printf '#!/bin/bash\n[[ $* == "-n kern.boottime" ]] && cat /tmp/.boottime\nexit 0\n' >"$d/sysctl"
  chmod 755 "$d/pkg" "$d/sysctl"
done
echo '{ sec = 1767000000, usec = 52000 } Mon Dec 29 10:20:00 2025' >/tmp/.boottime
mkdir -p /var/db/pkg; head -c 8192 /dev/zero >/var/db/pkg/local.sqlite; touch -d '2025-12-29 10:00' /var/db/pkg/local.sqlite
printf '%s\n' FreeBSD-runtime sudo bash >/tmp/.pkgs
# every file of the image belongs to a package, as on a stock system: the deep audit has little else to say
find / -xdev \( -path /proc -o -path /sys -o -path /tmp -o -path /root -o -path "$REPO" \) -prune -o -type f -print >/tmp/.pkgfiles
cat >/tmp/.pkgcheck <<'E'
Checking all packages: 100%
FreeBSD-runtime-15.0: checksum mismatch for /usr/bin/w
sudo-1.9.16p2: checksum mismatch for /usr/local/bin/sudo
pkg: bash-5.2.37: missing file /usr/local/share/doc/bash/FAQ
E
useradd -m -s /bin/sh anna 2>/dev/null; usermod -aG wheel anna
printf 'anna:*:1501:1501::0:0:Anna:/home/anna:/bin/sh\n' >>/etc/master.passwd
{ grep -v '^CURRENT_USER=\|^FORENSICS_DONE=\|^AUTHORIZED_' "$REPO/freebsd/config.conf.example"
  printf 'CURRENT_USER="anna"\nFORENSICS_DONE="yes"\nAUTHORIZED_ADMINS=(anna)\nAUTHORIZED_USERS=()\n'; } >"$W/r/freebsd/config.conf"

full() { grep -cE '^check -s -(a|x)' "$CALLS" 2>/dev/null || true; }
# without the short look at the system tools' own package at the start of every run (lib/base-tools.sh; "somepkg" on this stand-in)
checks() { grep '^check' "$CALLS" 2>/dev/null | grep -vcx 'check -s somepkg' || true; }
mod() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM PKG_WAIT=0 CP_ASSUME_YES=1 timeout 300 bash "./$1.sh" "$2" </dev/null) >"$W/$3" 2>&1; sed 's/\x1b\[[0-9;]*m//g' -i "$W/$3"; }
deep() { (cd "$W/r/freebsd" && rm -f /root/cp-full-audit-*; timeout 300 bash ./full-audit.sh --no-net </dev/null) >"$W/$1" 2>&1; sed 's/\x1b\[[0-9;]*m//g' -i "$W/$1"; }
has() { grep -E '^\[[A-Z]+\] \[' "$W/$1" | grep -cE "$2" || true; }   # the toolkit's own lines, not the files the audit shows
trojans() { grep -E '^\[[A-Z]+\] \[' "$W/$1" | grep -oE '/usr/bin/w differs from its package [^ ]+|/usr/local/bin/sudo differs from its package' | sort -u | tr '\n' ';'; }
WANT='/usr/bin/w differs from its package FreeBSD-runtime;'

# ---------- a round: dry run, deep audit, the security packages, real run ----------
mod 100-persistence --audit dry
eq "the dry run checks every package once" 1 "$(full)"
eq "... and says the list was made" 1 "$(has dry 'package checksums: the list was made now.*kept in /var/db/cp-linux/pkg-sums')"
eq "the base program that differs is named (as before)" "$WANT" "$(trojans dry)"
eq "the list file is root's and mode 600" "root wheel 600" "$(/usr/bin/stat -c '%U %G %a' "$SUMS" 2>/dev/null)"
eq "its folder is root's and mode 700" "root 700" "$(/usr/bin/stat -c '%U %a' "${SUMS%/*}" 2>/dev/null)"
deep audit
eq "the deep audit checks nothing again" 1 "$(full)"
eq "... it says the list was used again and its age" 1 "$(has audit 'package checksums: the list made [0-9]+ min ago .* is used again.*3 file')"
eq "the deep audit names the changed program (as before)" 1 "$(has audit 'P1\] packaged program or library was changed: sudo-1.9.16p2: checksum mismatch for /usr/local/bin/sudo')"
eq "... the base one" 1 "$(has audit 'P1\] packaged program or library was changed: FreeBSD-runtime-15.0: checksum mismatch for /usr/bin/w')"
eq "... and the missing file" 1 "$(has audit 'P3\] pkg: bash-5.2.37: missing file /usr/local/share/doc/bash/FAQ')"
n=$(checks); t=$(grep -cx 'check -s somepkg' "$CALLS" || true); mod 60-software --audit soft
eq "the security packages are read from the list: no check at all" "$n" "$(checks)"
eq "... and the look at the system tools at its start takes the kept list too" "$t" "$(grep -cx 'check -s somepkg' "$CALLS" || true)"
eq "... the changed sudo is reported" 1 "$(has soft 'pkg check: sudo-1.9.16p2: checksum mismatch for /usr/local/bin/sudo')"
eq "... and a package outside the security ones is not" 0 "$(has soft 'pkg check: FreeBSD-runtime')"
mod 100-persistence --apply real
eq "the real run checks nothing again" 1 "$(full)"
eq "the real run names the same program" "$WANT" "$(trojans real)"
eq "... and reinstalls its package (as before)" 1 "$(has real 'CHANGED.*reinstall FreeBSD-runtime')"
eq "the toolkit's reinstall drops the list" no "$([[ -e $SUMS ]] && echo yes || echo no)"
mod 100-persistence --audit after
eq "the next caller makes the list again" 2 "$(full)"
eq "... with the same program" "$WANT" "$(trojans after)"

# ---------- what makes the list again ----------
head -c 4096 /dev/zero >>/var/db/pkg/local.sqlite
mod 100-persistence --audit db
eq "a changed package database makes it again" 3 "$(full)"
eq "... and says why" 1 "$(has db 'made now.*a package changed since')"
touch -d '2025-12-29 11:00' /var/db/pkg/local.sqlite
mod 100-persistence --audit db2; eq "a newer package database time makes it again" 4 "$(full)"
echo '{ sec = 1767100000, usec = 1 } Tue Dec 30 14:06:40 2025' >/tmp/.boottime
mod 100-persistence --audit boot
eq "a new boot time makes it again" 5 "$(full)"
eq "... and says why" 1 "$(has boot 'made now.*the machine started again since')"
mod 100-persistence --audit same; eq "the same boot and database: used again" 5 "$(full)"
sed -i '$d' "$SUMS"
mod 100-persistence --audit cut
eq "a list cut short makes it again" 6 "$(full)"
eq "... and says it was damaged" 1 "$(has cut 'made now.*the kept list was damaged')"
eq "... with the same program" "$WANT" "$(trojans cut)"
sed -i '6i /usr/bin/w is fine' "$SUMS"; sed -i 's/^lines 3$/lines 4/' "$SUMS"
mod 100-persistence --audit junk; eq "a line that is no finding makes it again" 7 "$(full)"
printf 'cp-pkg-sums 1\nboot \377\001\n' >"$SUMS"
mod 100-persistence --audit bin; eq "an unreadable header makes it again" 8 "$(full)"
eq "... and no stranger line is trusted" "$WANT" "$(trojans bin)"
chmod 644 "$SUMS"
mod 100-persistence --audit mode; eq "a list others can read makes it again" 9 "$(full)"
eq "... and it is mode 600 again" 600 "$(/usr/bin/stat -c %a "$SUMS")"
chown 1501 "$SUMS"
mod 100-persistence --audit owner; eq "a list of another owner makes it again" 10 "$(full)"
eq "... and it is root's again" root "$(/usr/bin/stat -c %U "$SUMS")"
rm -f "$SUMS"; ln -s /tmp/.pkgcheck "$SUMS"
mod 100-persistence --audit link; eq "a link in its place makes it again" 11 "$(full)"
eq "... and the link's target is not written" 4 "$(wc -l </tmp/.pkgcheck)"

# ---------- the library on its own ----------
lib() { (cd "$W/r/freebsd" && CP_LOG=/dev/null bash -c '. lib/common.sh; set +u; '"$1") 2>&1; }
rm -f "$SUMS"; n=$(full)
lib 'pkg_sums_load >/dev/null' >/dev/null
eq "a file put back from its package leaves the list" "sudo-1.9.16p2: checksum mismatch for /usr/local/bin/sudo|" \
  "$(lib 'pkg_sums_load >/dev/null; pkg_sums_drop /usr/bin/w /usr/local/share/doc/bash/FAQ; pkg_sums_load >/dev/null; printf "%s|" "$PKG_SUMS"')"
eq "... and the list is not made again for it" $((n + 1)) "$(full)"
eq "... the kept file holds one line" "lines 1" "$(sed -n 5p "$SUMS")"
lib 'pkg_install sometool >/dev/null'; eq "a package the toolkit installs drops the list" no "$([[ -e $SUMS ]] && echo yes || echo no)"
lib 'pkg_sums_load >/dev/null'; lib 'pkg_delete sometool >/dev/null'
eq "... and one it deletes" no "$([[ -e $SUMS ]] && echo yes || echo no)"
eq "the base packages only" "FreeBSD-runtime-15.0: checksum mismatch for /usr/bin/w" "$(lib 'pkg_sums_load >/dev/null; pkg_sums_of -x "^FreeBSD-"')"
eq "named packages only" "pkg: bash-5.2.37: missing file /usr/local/share/doc/bash/FAQ" "$(lib 'pkg_sums_load >/dev/null; pkg_sums_of bash doas')"
eq "--kept-only runs nothing without a list" "1 $(full)" "$(rm -f "$SUMS"; lib 'pkg_sums_load --kept-only; echo $?') $(full)"
cp /tmp/.pkgcheck "$W/pc"; echo 'pkg: Cannot get an advisory lock on a database, it is locked by another process' >>/tmp/.pkgcheck
eq "a check pkg could not finish is not kept" "not kept" "$(lib 'pkg_sums_load' | grep -o 'not kept')"
eq "... no file" no "$([[ -e $SUMS ]] && echo yes || echo no)"
cp "$W/pc" /tmp/.pkgcheck
eq "without a boot time nothing is kept" "not kept" "$(: >/tmp/.boottime; lib 'pkg_sums_load' | grep -o 'not kept')"
echo "bsd-pkg-sums: $pass passed, $fail failed"; [[ $fail == 0 ]]
