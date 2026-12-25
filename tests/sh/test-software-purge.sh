#!/usr/bin/env bash
# 60-software.sh: a held package and one of another architecture are really purged, REMOVE_PACKAGES takes patterns, the
# package behind a required unit stays (tigervncserver@:1, tor@default), and Flatpak and snap applications are listed.
# Runs as root in a container; small packages are built here, so nothing is downloaded (flatpak and snap are stubs).
if (( EUID != 0 )); then echo "software-purge: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v dpkg-deb >/dev/null || { echo "software-purge: no dpkg - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); other=i386; [[ $(dpkg --print-architecture) == i386 ]] && other=amd64
dpkg --add-architecture $other
pkg() { # NAME ARCH [UNIT]
  local d="$T/$1-$2"; mkdir -p "$d/DEBIAN" "$d/usr/share/$1-$2"; echo x >"$d/usr/share/$1-$2/x"; chmod 755 "$d" "$d/DEBIAN"
  printf 'Package: %s\nVersion: 1.0\nArchitecture: %s\nMaintainer: qa <qa@example.test>\nDescription: qa\n' "$1" "$2" >"$d/DEBIAN/control"
  [[ -n ${3:-} ]] && { mkdir -p "$d/lib/systemd/system"; printf '[Service]\nExecStart=/bin/true\n' >"$d/lib/systemd/system/$3"; }
  dpkg-deb -b "$d" "$T/$1-$2.deb" >/dev/null && dpkg -i "$T/$1-$2.deb" >/dev/null 2>&1
}
A=$(dpkg --print-architecture)
dpkg -P tor nmap hydra >/dev/null 2>&1
pkg hydra "$A"; pkg nmap $other; pkg wireshark-qa all; pkg nikto all; pkg tigervnc-standalone-server all tigervncserver@.service; pkg tor all tor@default.service
apt-mark hold hydra >/dev/null
have() { local p r=""; for p; do r+="$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -c ' ok installed') "; done; echo "${r% }"; }
eq "the packages are there" "1 1 1 1 1 1" "$(have hydra nmap:$other wireshark-qa nikto tigervnc-standalone-server tor)"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=("tigervncserver@:1" "tor@default")\nREMOVE_PACKAGES=(hydra nmap "wireshark*" org.qa.Torrent qa-snap)\nREQUIRED_PACKAGES=(org.qa.Editor)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR" "$W/stub"
cat >"$W/stub/flatpak" <<S
#!/bin/sh
echo "\$*" >>$W/calls
case "\$1" in list) printf 'org.qa.SuperTux2\tsystem\norg.qa.Torrent\tsystem\norg.qa.Editor\tsystem\n' ;; esac
S
cat >"$W/stub/snap" <<S
#!/bin/sh
echo "snap \$*" >>$W/calls
[ "\$1" = list ] && [ -z "\$2" ] && printf 'Name Version\ncore20 1\nsqlmap 1.7\nqa-snap 1\n'; [ -z "\$2" ]
S
chmod +x "$W/stub/"*; export PATH="$W/stub:$PATH"
id qa-player >/dev/null 2>&1 || useradd -m qa-player; mkdir -p /home/qa-player/.local/share/flatpak/app/org.qa.Openarena
(cd "$W" && bash ./60-software.sh --audit >"$W/audit" 2>&1 </dev/null)
eq "audit: the pattern covers its package" "1 0" "$(grep -c 'purge wireshark-qa (hacking tool; listed in REMOVE_PACKAGES)' "$W/audit") $(grep -c 'wireshark-qa.*add it to REMOVE_PACKAGES' "$W/audit")"
eq "audit: Flatpak and snap applications by their list" "1 1 1" "$(grep -c 'Flatpak application org.qa.SuperTux2 (game)' "$W/audit") $(grep -c 'installed by qa-player) org.qa.Openarena (game)' "$W/audit") $(grep -c 'snap sqlmap (hacking tool)' "$W/audit")"
eq "audit removes nothing" 0 "$(grep -cE 'uninstall|remove' "$W/calls")"
(cd "$W" && CP_TS=qa1 bash ./60-software.sh --apply >"$W/out" 2>&1 </dev/null)
eq "held, other architecture, pattern: all gone" "0 0 0" "$(have hydra nmap:$other wireshark-qa)"
eq "one that is not listed waits for an answer" 1 "$(have nikto)"
eq "listed Flatpak and snap applications go" "1 1" "$(grep -c '^uninstall --system.*org.qa.Torrent' "$W/calls") $(grep -c '^snap remove qa-snap' "$W/calls")"
eq "a required Flatpak application and unlisted ones stay" 0 "$(grep -cE 'uninstall.*(Editor|SuperTux2)|remove sqlmap' "$W/calls")"
(cd "$W" && CP_TS=qa2 CP_ASSUME_YES=1 bash ./60-software.sh --apply >"$W/out2" 2>&1 </dev/null)
eq "yes to all: the packages of the required units stay" "1 1" "$(have tigervnc-standalone-server tor)"
eq "yes to all: the others go" 0 "$(have nikto)"
dpkg -P tigervnc-standalone-server tor >/dev/null 2>&1; dpkg --remove-architecture $other 2>/dev/null; rm -rf "$T"; userdel -r qa-player 2>/dev/null
echo "software-purge: $pass passed, $fail failed"; (( fail == 0 ))
