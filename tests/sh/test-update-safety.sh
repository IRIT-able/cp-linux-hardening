#!/usr/bin/env bash
# 120-updates.sh: apt options that accept unsigned packages, Trusted: yes sources, holds, pins and blacklists that keep
# packages from updating, switched-off timers, missing unattended-upgrades. Runs as root in a container
# (tests/run-tests.sh): it changes the apt settings. apt-get and systemctl are stand-ins: no network, no systemd there.
if (( EUID != 0 )); then echo "update-safety: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
dump() { apt-config dump | grep -i "$1" | sed -E 's/.*"(.*)".*/\1/' | sort -u | tr '\n' ' '; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
sed 's/^APT_HOLDS_KEEP=.*/APT_HOLDS_KEEP=(tar); APT_PIN_KEEP=(tar not-installed-here)/; s/^REQUIRED_PACKAGES=.*/REQUIRED_PACKAGES=(hostname)/; s/^UPGRADE_MODE=.*/UPGRADE_MODE="none"/; s/^FORENSICS_DONE=.*/FORENSICS_DONE="yes"/' "$REPO/config.conf.example" >"$W/config.conf"
cat >/etc/apt/apt.conf.d/95-qa <<'E'
// APT::Get::AllowUnauthenticated "true"; a comment stays
APT::Get::AllowUnauthenticated "true";
Acquire { AllowInsecureRepositories "1"; };
Acquire::AllowDowngradeToInsecureRepositories "yes";
Acquire::https::Verify-Peer "false";
APT::Periodic::Enable "0";
E
cat >/etc/apt/sources.list.d/qa.sources <<'E'
Types: deb
URIs: http://packages.example.invalid/debian
Suites: stable
Components: main
Trusted: yes

Types: deb
URIs: http://deb.debian.org/debian
Suites: qa-one
Components: main
Trusted: yes
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://mirror.example.invalid/ok
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/x.gpg
E
printf 'deb [arch=amd64 trusted=yes] http://deb.debian.org/debian qa-two main\ndeb [trusted=yes] http://security.debian.org/debian-security qa-three main\ndeb [trusted=yes] http://debian.org.example.invalid/x stable main\n' >/etc/apt/sources.list.d/qa.list
cat >/etc/apt/preferences.d/00-qa <<'E'
Package: bash
Pin: release *
Pin-Priority: -1

Package: tar
Pin: release *
Pin-Priority: -1

Package: not-installed-here
Pin: release *
Pin-Priority: -1

Package: *
Pin: origin packages.example.invalid
Pin-Priority: -10

Package: sed grep
Pin: version 1.0*
Pin-Priority: 1001

Package: hostname
Pin: version 3.*
Pin-Priority: 1001

Package: hostname
Pin: origin old.example.invalid
Pin-Priority: -1
E
apt-mark hold gzip tar hostname >/dev/null
printf 'Unattended-Upgrade::Package-Blacklist {\n    "bash";\n    "hostname";\n    "tar";\n    // "x";\n};\n' >/etc/apt/apt.conf.d/50unattended-upgrades
mkdir "$W/fake" "$W/dpkg"
cat >"$W/fake/apt-get" <<E
#!/bin/sh
echo "\$*" >>$W/apt.log
case "\$*" in *"install -y unattended-upgrades"*) printf 'Package: unattended-upgrades\nStatus: install ok installed\nPriority: optional\nSection: admin\nMaintainer: qa\nArchitecture: all\nVersion: 1\nDescription: qa\n\n' >>/var/lib/dpkg/status ;; esac
exit 0
E
cat >"$W/fake/systemctl" <<E
#!/bin/sh
echo "\$*" >>$W/sc.log
case "\$*" in "is-enabled apt-daily.timer") echo masked; exit 1 ;; "is-enabled apt-daily-upgrade.timer") echo enabled ;; *is-enabled*|*is-active*) exit 1 ;; esac
exit 0
E
chmod 755 "$W"/fake/*
run() { (cd "$W" && PATH="$W/fake:$PATH" bash ./120-updates.sh "$1" >"$W/$2" 2>&1); }
state() { find /etc/apt -type f -exec md5sum {} + | sort; apt-mark showhold; }
state >"$W/state"; run --audit audit
eq "audit changes nothing" "" "$(state | diff "$W/state" -)"
eq "audit installs nothing" 0 "$(grep -c 'install -y' "$W/apt.log" 2>/dev/null)"
run --apply out
eq "unsigned packages refused" 0 "$(dump '^APT::Get::AllowUnauthenticated' | grep -c true)"
eq "insecure repositories refused (block form)" "false " "$(dump '^Acquire::AllowInsecureRepositories')"
eq "downgrade refused" 0 "$(dump '^Acquire::AllowDowngradeToInsecure' | grep -c true)"
eq "certificates checked" "true " "$(dump '^Acquire::https::Verify-Peer')"
eq "comment kept" 1 "$(grep -c 'a comment stays' /etc/apt/apt.conf.d/95-qa)"
eq "periodic jobs on" "1 " "$(dump '^APT::Periodic::Enable')"
S=/etc/apt/sources.list.d/qa.sources
eq "no source is trusted blindly" 0 "$(grep -c '^Trusted' $S)"
eq "unknown source off, others on" 1 "$(grep -c '^Enabled: no' $S)"
eq "... the unknown one" "Enabled: no" "$(awk 'NR<=7' $S | grep '^Enabled')"
eq "official .list source kept, checked" 2 "$(grep -cE '^deb (\[arch=amd64\] )?http://(deb|security)\.debian\.org' /etc/apt/sources.list.d/qa.list)"
eq "look-alike host switched off" 1 "$(grep -c '^# disabled by cp scripts: deb \[trusted=yes\] http://debian.org.example' /etc/apt/sources.list.d/qa.list)"
eq "gzip off hold; tar (APT_HOLDS_KEEP) and the README's hostname kept" "hostname tar" "$(apt-mark showhold | tr '\n' ' ' | sed 's/ $//')"
P=/etc/apt/preferences.d/00-qa
eq "blocking pin gone" 0 "$(grep -cE '^Package: bash' $P)"; eq "version pin gone" 0 "$(grep -c '^Package: sed grep' $P)"
eq "pins in APT_PIN_KEEP kept" 2 "$(grep -cE '^Package: (tar|not-installed-here)' $P)"
eq "pins on a README package stay, and are reported" "2 yes" "$(grep -c '^Package: hostname' $P) $(grep -q 'REPORT.*hostname.*README requires' "$W/out" && echo yes)"
eq "a held package is not asked for in the upgrade" "sudo" "$(eval "$(sed -n '/^upg_candidates() {/,/^}/p' "$REPO/120-updates.sh")"; UPGRADE_CORE=(bash sudo); REQUIRED_PACKAGES=(); UPGRADE_PACKAGES=(); apt-mark() { echo bash; }; dpkg-query() { echo 'install ok installed'; }; apt-get() { shift 3; for p; do echo "Inst $p"; done; }; upg_candidates)"
eq "apt still reads the file" 0 "$(apt-cache policy 2>&1 | grep -c '^E:')"
eq "timer switched on" 1 "$(grep -c '^enable --now apt-daily.timer' "$W/sc.log")"; eq "enabled timer left" 0 "$(grep -c '^enable --now apt-daily-upgrade.timer' "$W/sc.log")"
eq "unattended-upgrades installed" 1 "$(grep -c 'install -y unattended-upgrades' "$W/apt.log")"
eq "blacklist cleared but for APT_HOLDS_KEEP and README packages" "hostname tar" "$(apt-config dump | sed -nE 's/^Unattended-Upgrade::Package-Blacklist:: "(.*)".*/\1/p' | tr '\n' ' ' | sed 's/ $//')"
eq "security source set" 1 "$(apt-config dump | grep -ciE '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)::.*security')"
state >"$W/state"; run --apply out2
eq "second run changes no file" "" "$(state | diff "$W/state" -)"
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" "$W/out2" | head -40
rm -rf "$W" /etc/apt/apt.conf.d/{95-qa,50unattended-upgrades,52cp-security-updates} /etc/apt/sources.list.d/qa.* /etc/apt/preferences.d/00-qa
echo "update-safety: $pass passed, $fail failed"; (( fail == 0 ))
