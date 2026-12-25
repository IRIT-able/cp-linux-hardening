#!/usr/bin/env bash
# 120-updates.sh, pins, holds and the upgrade itself, with the real apt and a small package source on this disk: every
# pin form that keeps an installed package from its update goes, a pin that shields a program from another source stays,
# a README package keeps pin and hold in every spelling, one package apt cannot solve does not stop the others, and a
# source of another release installs nothing. Runs as root in a container (tests/run-tests.sh). systemctl is a stand-in.
if (( EUID != 0 )); then echo "update-pins: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v dpkg-deb >/dev/null && [[ -d /etc/apt/apt.conf.d ]] || { echo "update-pins: no apt - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(grep -E '^(VERSION_CODENAME|ID)=' /etc/os-release)"; C=$VERSION_CODENAME; ORG=Ubuntu; O=noble; [[ $ID == debian ]] && ORG=Debian && O=trixie
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir -p "$W/fake" "$W/state" "$W/keep" "$W/build" /srv/qa-repo
cp -a /etc/apt "$W/keep/"
deb() { # name version folder [Depends]
  local d="$W/build/$1-$2"; mkdir -p "$d/DEBIAN" "$3"
  printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: qa <qa@example.invalid>\nDescription: qa\n%s' "$1" "$2" "${4:+Depends: $4
}" >"$d/DEBIAN/control"; dpkg-deb -b "$d" "$3" >/dev/null; }
index() { # folder origin suite codename
  (cd "$1" && for f in *.deb; do dpkg-deb -f "$f"; printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"; done >Packages
   printf 'Origin: %s\nLabel: %s\nSuite: %s\nCodename: %s\nDate: %s\nSHA256:\n %s %s Packages\n' "$2" "$2" "$3" "$4" "$(LC_ALL=C date -uR)" "$(sha256sum Packages | cut -d' ' -f1)" "$(stat -c %s Packages)" >Release); chmod -R a+rX "$1"; }
R=/srv/qa-repo/main; I=$W/build/installed; Q=(qa-low qa-ver qa-now qa-re1 qa-case qa-sp qa-neg)
for p in "${Q[@]}"; do deb $p 1 "$I"; deb $p 2 $R; done
for v in 1.18.0-6 1.18.0-6.25; do
  d=$R; [[ $v == 1.18.0-6 ]] && d=$I
  deb nginx-common $v $d; deb nginx $v $d "nginx-common (= $v)"; deb libnginx-mod-stream $v $d
done
deb chromium-browser 139.0 "$I"; deb chromium-browser 1:85.0-0ubuntu2 $R snapd      # the stand-in's version does not say snap
deb firefox 140.0+build1-0ubuntu0.22.04.1~mt1 "$I"; deb firefox 1:1snap1-0ubuntu2 $R snapd; deb snapd 2.78 $R
deb postgresql-14 14.1 "$I"; deb postgresql-14 14.9 $R
index $R $ORG $C-security $C
dpkg -i "$I"/*.deb >/dev/null 2>&1 || { echo "update-pins: the sample packages could not be installed"; exit 1; }
printf '#!/bin/sh\ncase "$*" in *is-enabled*|*is-active*) exit 1 ;; esac\nexit 0\n' >"$W/fake/systemctl"; chmod 755 "$W/fake/systemctl"
rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/* /etc/apt/preferences.d/*
echo "deb [trusted=yes] file:$R ./" >/etc/apt/sources.list.d/qa.list
apt-get update >/dev/null 2>&1
conf() { printf 'FORENSICS_DONE="yes"\nPERSIST_FIX="no"\nAPT_SAFE_FIX="no"\nAUTO_UPDATES_INSTALL="no"\nREQUIRED_SERVICES=()\nUPGRADE_MODE="none"\n%s\n' "$1" | cat "$REPO/config.conf.example" - >"$W/config.conf"; }
run() { (cd "$W" && CP_STATE_DIR="$W/state" PATH="$W/fake:$PATH" bash ./120-updates.sh "$1" >"$W/$2" 2>&1); }
cand() { apt-cache policy "$1" | awk '/Candidate:/ { print $2 }'; }
ver() { dpkg-query -W -f='${Version}' "$1"; }
P=/etc/apt/preferences.d/qa
eq "sample source works" 2 "$(cand qa-low)"

# --- every form that blocks
cat >$P <<E
Package: qa-low
Pin: release a=$C-security
Pin-Priority: 50

Package: qa-ver
Pin: version 1
Pin-Priority: 600

Package: qa-now
Pin: release a=now
Pin-Priority: 1001

Package: /^qa-re/
Pin: version 1*
Pin-Priority: 1001

package: qa-case
pin: release *
pin-priority: -1

# a note
Package: qa-sp
Pin: version 1
E
printf 'Pin-Priority: 1001 \n\nPackage: qa-neg\nPin: release o=%s\nPin-Priority: -1' $ORG >>$P
printf 'Package: *\nPin: release a=%s-backports\nPin-Priority: 50\n\nPackage: *\nPin: origin other.example.invalid\nPin-Priority: -10\n\nPackage: qa-*\nPin: release a=testing\nPin-Priority: 90\n' $C >/etc/apt/preferences.d/fine
printf 'Package: qa-low\nPin: release a=%s\nPin-Priority: 500' $C >/etc/apt/preferences.d/nonl
cp /etc/apt/preferences.d/fine "$W/fine"; cp $P "$W/pins"
for p in "${Q[@]}"; do eq "$p is blocked before" yes "$([[ $(cand $p) != 2 ]] && echo yes)"; done
conf ''; run --audit audit; eq "audit changes nothing" "" "$(diff "$W/pins" $P)"
run --apply out
for p in "${Q[@]}"; do eq "$p gets its update" 2 "$(cand $p)"; done
eq "normal low pins stay" "" "$(diff "$W/fine" /etc/apt/preferences.d/fine)"
eq "a positive pin without a last newline is not a finding" 0 "$(grep -c nonl "$W/out")"
cp $P "$W/pins"; run --apply out; eq "second run changes nothing" "" "$(diff "$W/pins" $P)$(grep -E 'CHANGED|blocks updates' "$W/out")"
printf 'Package: *\nPin: release a=%s-security\nPin-Priority: 50\n' $C >$P; run --apply out; eq "a low pin on the whole security source" 2 "$(cand qa-low)"
printf 'Package: *\nPin: release a=now\nPin-Priority: 1001\n' >$P; run --apply out; eq "every package held at the installed version" 2 "$(cand qa-low)"
printf 'Package: qa-neg\nPin: release *\nPin-Priority: -1\n' >$P; echo $P >/var/lib/dpkg/info/qa-pref.list; run --apply out
eq "a package's own preferences file is only reported" "3 1" "$(grep -vc '^#' $P) $(grep -c "REPORT.*$P (from a package)" "$W/out")"; rm -f /var/lib/dpkg/info/qa-pref.list
printf 'Package: ?*\nPin: release a=%s-security\nPin-Priority: -1\n' $C >$P; s=$SECONDS; run --apply out
eq "a pin on every package by a pattern" "2 fast" "$(cand qa-low) $( (( SECONDS - s < 60 )) && echo fast || echo slow)"
printf 'Package: unattended-upgrades\nPin: release *\nPin-Priority: -1\n\nPackage: qa-other\nPin: release *\nPin-Priority: -1\n' >$P; run --apply out
eq "a pin that keeps a needed program from being installed goes, another one stays" "3 1" "$(grep -c '^#' $P) $(grep -c 'REPORT.*lines 5-7.*qa-other' "$W/out")"
# On a release that has moved on, a= names of the next one are not this release's own.
if [[ $ID == debian ]]; then
  G=$(sed -n '/^OWN_A=/,/| sort -u)$/p; /^pin_is()/,/^}/p; /^pin_own()/,/^}/p' "$REPO/120-updates.sh")
  own() { ( CODES=($C); IS_MINT=0 OS_ID=debian APT_OFFICIAL=x; apt-cache() { printf ' 500 http://x %s/main amd64 Packages\n     release v=12,o=Debian,a=oldstable,n=%s,l=Debian\n' $C $C; }; eval "$G"; pin_own "$1" && echo own || echo other ); }
  eq "a=stable, a=oldstable, n=" "other own own" "$(own 'release a=stable') $(own 'release a=oldstable') $(own "release n=$C")"
fi

# --- a pin that shields a program, README packages in other spellings, a hold on a service's package
if [[ $ID != debian ]]; then
  printf 'Package: firefox*\nPin: release o=Ubuntu*\nPin-Priority: -1\n' >$P
  conf $'REQUIRED_PACKAGES=(firefox)\nUPGRADE_MODE="targeted"'; run --apply out
  eq "the real firefox and its pin stay" "yes 0" "$([[ $(ver firefox) == 140* ]] && echo yes) $(grep -c '^#' $P)"
  conf 'UPGRADE_MODE="targeted"'; run --apply out
  eq "... not named in the README" "yes 0" "$([[ $(ver firefox) == 140* ]] && echo yes) $(grep -c '^#' $P)"
fi
rm -f $P
apt-mark hold nginx nginx-common libnginx-mod-stream postgresql-14 qa-low qa-ver qa-now qa-re1 qa-case qa-sp >/dev/null
conf $'UPGRADE_MODE="full"\nAPT_HOLD_FIX="no"'; (export CP_ASSUME_YES=1; run --apply out)
eq "a full upgrade never swaps the deb for the snap" "yes 2 139.0" "$([[ $(ver firefox) == 140* ]] && echo yes) $(ver qa-neg) $(ver chromium-browser)"
apt-mark unhold nginx nginx-common libnginx-mod-stream qa-low qa-ver qa-now qa-re1 qa-case qa-sp >/dev/null
conf $'REQUIRED_SERVICES=(postgresql)'; run --apply out
eq "the hold on postgresql-14 stays for the service postgresql" "postgresql-14 1" "$(apt-mark showhold) $(grep -c 'REPORT.*postgresql-14 is on hold and the README requires it' "$W/out")"
printf 'Package: nginx*\nPin: version 1.18.0-6\nPin-Priority: 1001\n' >$P
conf $'REQUIRED_SERVICES=(nginx)\nUPGRADE_MODE="targeted"'; dpkg -i --force-downgrade "$I"/*nginx*.deb >/dev/null 2>&1; run --apply out
eq "a glob pin on a README package stays, no upgrade" "0 1.18.0-6" "$(grep -c '^#' $P) $(ver nginx)"
printf 'Package: libnginx-mod-stream nginx-common nginx\nPin: version 1.18.0-6\nPin-Priority: 1001\n' >$P; run --apply out
eq "a list with a README package stays, no upgrade" "0 1.18.0-6" "$(grep -c '^#' $P) $(ver nginx)"
rm -f $P

# --- apt cannot solve one package
apt-mark hold nginx-common >/dev/null
conf $'REQUIRED_SERVICES=(nginx)\nUPGRADE_MODE="targeted"\nUPGRADE_PACKAGES=(qa-low qa-ver)'
run --apply out
eq "the others are upgraded" "2 2 1.18.0-6" "$(ver qa-low) $(ver qa-ver) $(ver nginx)"
eq "... and the one that cannot is reported" 1 "$(grep -c 'REPORT.*cannot check or upgrade nginx:.*on hold: nginx-common' "$W/out")"
eq "... not called up to date" 0 "$(grep -c 'are up to date' "$W/out")"
run --apply out; eq "again: still not called up to date" 0 "$(grep -c 'are up to date' "$W/out")"
apt-mark unhold nginx-common postgresql-14 >/dev/null
deb qa-broken 1 "$W/build/b" qa-not-there; dpkg --force-depends -i "$W"/build/b/*.deb >/dev/null 2>&1
conf $'UPGRADE_MODE="targeted"\nUPGRADE_PACKAGES=(qa-now)'; run --apply out
eq "a broken package: reported, no OK" "1 0" "$(grep -c 'REPORT.*cannot check or upgrade.*fix-broken' "$W/out") $(grep -c 'are up to date' "$W/out")"
conf 'UPGRADE_MODE="full"'; run --apply out; eq "... in full mode too" "1 0" "$(grep -c 'REPORT.*cannot work out the updates' "$W/out") $(grep -c 'OK\] no pending' "$W/out")"
dpkg --purge --force-all qa-broken >/dev/null 2>&1

# --- a source of another release: the suites come from the file, the index from this disk
F=$(sed -n '/^base_foreign()/,/^fi$/p' "$REPO/120-updates.sh")
foreign_run() { ( prio=$1; WRONG_SUITES=($O); mode=$2; UPGRADE_MODE=$2; end_warn() { echo "WARN"; }; CODES=($C); apt-cache() { echo " $prio http://deb.example.invalid/x ${3:-$O}/main amd64 Packages"; [[ -z ${rel:-} ]] || echo "     release v=1,o=$ORG,a=stable,n=$rel,c=main"; }; eval "$F"; echo "$mode" ) | xargs; }
eq "active source of another release: no upgrade" "WARN skip" "$(foreign_run 500 targeted)"
eq "one pinned low enough does no harm" full "$(foreign_run 100 full)"
O2=$O; O=stable
eq "a source called stable that is another release by now" "WARN skip" "$(rel=$O2 foreign_run 500 targeted)"
O=other; eq "a source called stable that is this release" "full" "$(rel=$C; F=${F/foreign=\"\"/WRONG_SUITES=(); foreign=\"\"}; O=stable foreign_run 500 full)"
O=$O2
# Mint's point releases on one Ubuntu base are the same release; the next base is not.
M=$(sed -n '/^APT_OFFICIAL=/p; /^APT_KNOWN=/p; /^WRONG_SUITES=/,/^done$/p' "$REPO/120-updates.sh")
eq "Mint 21.1 with the 21.3 source, and with one of Mint 22" "wilma" "$( . "$REPO/lib/common.sh" >/dev/null 2>&1; report() { :; }; CODES=(vera jammy)
  SRC=($'http://packages.linuxmint.com\tvirginia\tm.list' $'http://packages.linuxmint.com\twilma\tm.list' $'http://archive.ubuntu.com/ubuntu\tjammy-updates\tm.list'); eval "$M"; echo "${WRONG_SUITES[*]}")"

(( fail )) && grep -hE 'CHANGED|ERROR|REPORT' "$W/out" | cut -c1-250 | head -40
apt-mark unhold "${Q[@]}" >/dev/null 2>&1
dpkg --purge --force-all "${Q[@]}" nginx nginx-common libnginx-mod-stream firefox chromium-browser postgresql-14 >/dev/null 2>&1
rm -rf /etc/apt /srv/qa-repo; cp -a "$W/keep/apt" /etc/apt; rm -rf "$W"
echo "update-pins: $pass passed, $fail failed"; (( fail == 0 ))
