#!/usr/bin/env bash
# 120-updates.sh, settings files: periodic values in a { } block or in /etc/apt/apt.conf, apt's other words for yes and
# no, .sources stanzas with folded values, look-alike hosts, a source of another release, masked update services, and
# the unattended-upgrades lists in every legal layout. Runs as root in a container (tests/run-tests.sh). apt-get and
# systemctl are stand-ins; apt-config is the real one.
if (( EUID != 0 )); then echo "update-conf: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -d /etc/apt/apt.conf.d ]] || { echo "update-conf: no apt - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
dump() { apt-config dump | grep -iE "^$1 " | sed -E 's/.*"(.*)".*/\1/' | tr '\n' ' ' | sed 's/ $//'; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir -p "$W/fake" "$W/state" "$W/keep"
cp -a /etc/apt "$W/keep/"; cp -a /var/lib/dpkg/status "$W/keep/status"
printf 'UPGRADE_MODE="none"\nFORENSICS_DONE="yes"\nAPT_HOLDS_KEEP=(tar)\nREQUIRED_PACKAGES=(hostname)\n' | cat "$REPO/config.conf.example" - >"$W/config.conf"
printf '#!/bin/sh\nexit 0\n' >"$W/fake/apt-get"
cat >"$W/fake/systemctl" <<E
#!/bin/sh
echo "\$*" >>$W/sc.log
case "\$*" in "is-enabled apt-daily.service") cat $W/svc; exit 1 ;; "is-enabled apt-daily"*.timer) echo enabled ;; "is-enabled apt-daily"*) echo static ;;
 "unmask apt-daily.timer apt-daily.service") echo static >$W/svc ;; *is-enabled*|*is-active*) exit 1 ;; esac
exit 0
E
chmod 755 "$W"/fake/*; echo masked >"$W/svc"
pkg() { grep -q "^Package: $1\$" /var/lib/dpkg/status || printf 'Package: %s\nStatus: install ok installed\nPriority: optional\nSection: admin\nMaintainer: qa\nArchitecture: all\nVersion: 1\nDescription: qa\n\n' "$1" >>/var/lib/dpkg/status; }
pkg unattended-upgrades
run() { (cd "$W" && CP_STATE_DIR="$W/state" PATH="$W/fake:$PATH" bash ./120-updates.sh "$1" >"$W/$2" 2>&1); }
state() { find /etc/apt -type f -exec md5sum {} + | sort; }
clean() { rm -rf /etc/apt/sources.list /etc/apt/apt.conf /etc/apt/sources.list.d/* /etc/apt/preferences.d/* /etc/apt/apt.conf.d/{20auto-upgrades,5*,9*,docker-disable*}; }
eval "$(grep -E '^(VERSION_CODENAME|ID)=' /etc/os-release)"; C=$VERSION_CODENAME
if [[ $ID == debian ]]; then H=http://deb.debian.org/debian; O=trixie; SEC=Debian-Security; else H=http://archive.ubuntu.com/ubuntu; O=noble; SEC="$C-security"; fi
L=${H%/*}.example.invalid/x      # a host that only starts like the official one

# --- periodic values, words for yes and no, sources
clean
cat >/etc/apt/apt.conf.d/95-site <<'E'
APT::Periodic { Update-Package-Lists "0"; Unattended-Upgrade "0"; };
QA { Enable "0"; };
E
echo 'APT::Periodic::Enable "0"; QA::Other "7";' >/etc/apt/apt.conf
cat >/etc/apt/apt.conf.d/96-site <<'E'
APT::Get::AllowUnauthenticated "enable";
Acquire::AllowInsecureRepositories "with"; QA::Third "3";
Acquire { AllowWeakRepositories "without"; };
Acquire::https::Verify-Peer "disable";
E
cat >/etc/apt/sources.list.d/a.list <<E
deb [trusted=true] $H $C main
deb [ arch=amd64 allow-weak=1 Trusted=on ] $H $C-updates main
deb [trusted=1] http://pkg.example.invalid/x stable main
deb [arch=amd64 allow-weak=yes] http://weak.example.invalid/x stable main
deb [trusted=no] http://good.example.invalid/x stable main
deb $L stable main
deb http://pkg2.example.invalid/${H#http://} stable main
deb $H $O main
E
printf 'Types: deb\nURIs:\n %s\nSuites: %s\nComponents: main\nTrusted:\n yes\n\nTypes: deb\nURIs: %s http://both.example.invalid/x\nSuites: qa\nComponents: main\ntrusted: True\n' "$H" "$C" "$H" >/etc/apt/sources.list.d/b.sources
printf 'Types: deb\nuris: http://lower.example.invalid/x\nSuites: %s-security\nComponents: main\nEnabled: no\n\ntypes: deb\nuris: http://lower2.example.invalid/x\nsuites: stable\ncomponents: main' "$C" >/etc/apt/sources.list.d/c.sources
state >"$W/s"; run --audit audit; eq "audit changes nothing" "" "$(state | diff "$W/s" -)"
eq "audit names the masked service" 1 "$(grep -c 'WOULD CHANGE.*unmask apt-daily.service (was masked' "$W/audit")"
eq "a clean .sources file without a last newline is not a finding" 0 "$(grep -c 'WOULD CHANGE.*c.sources' "$W/audit")"
eq "a security stanza that is off is missed" 1 "$(grep -c "no '-security' source" "$W/audit")"
for h in "$L" http://pkg2.example.invalid http://lower2.example.invalid; do eq "third-party report: $h" 1 "$(grep -c "third-party package source.*$h" "$W/audit")"; done
eq "no report for a stanza that is off" 0 "$(grep -c 'lower.example' "$W/audit")"
eq "no report for the official address" 0 "$(grep -c "third-party.*: $H " "$W/audit")"
eq "a source of another release" 1 "$(grep -c "$O is for another release" "$W/audit")"
eq "this release is not reported" 0 "$(grep -c " $C is for another release" "$W/audit")"
run --apply out
for k in Update-Package-Lists Unattended-Upgrade Enable; do eq "periodic $k" 1 "$(dump "APT::Periodic::$k")"; done
eq "another block's Enable, and the rest of a line, stay" "0 7 3" "$(dump QA::Enable) $(dump QA::Other) $(dump QA::Third)"
eq "unsigned packages, insecure repositories" " false" "$(dump APT::Get::AllowUnauthenticated) $(dump Acquire::AllowInsecureRepositories)"
eq "a value that means no stays" without "$(dump Acquire::AllowWeakRepositories)"
eq "certificates checked" true "$(dump Acquire::https::Verify-Peer)"
A=/etc/apt/sources.list.d/a.list
eq "official lines keep their other options only" "deb $H $C main|deb [ arch=amd64 ] $H $C-updates main" "$(grep "^deb.* $H $C" $A | sed 's/\[arch/[ arch/; s/64\]/64 ]/' | paste -sd'|')"
eq "third-party lines with a check off" 2 "$(grep -c '^# disabled by cp scripts: deb \[.*http://\(pkg\|weak\).example' $A)"
eq "trusted=no and plain lines stay" 4 "$(grep -c "^deb .*\(good\|pkg2\|$O main\|$L\)" $A)"
B=/etc/apt/sources.list.d/b.sources
eq "folded official stanza stays on, checked" "0 2" "$(head -7 $B | grep -c '^Enabled') $(head -7 $B | grep -c '^# disabled')"
eq "a stanza with one foreign address goes off" 1 "$(tail -6 $B | grep -c '^Enabled: no')"
eq "service unmasked" static "$(cat "$W/svc")"
state >"$W/s"; run --apply out2; eq "second run changes no file" "" "$(state | diff "$W/s" -)"
eq "second run: nothing to change" 0 "$(grep -c 'CHANGED' "$W/out2")"

# --- unattended-upgrades: lists in other layouts
list() { apt-config dump | sed -nE "s/^Unattended-Upgrade::$1::[^ ]* \"(.*)\";/\1/p" | tr '\n' ' ' | sed 's/ $//'; }
U=/etc/apt/apt.conf.d/50unattended-upgrades
org='Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
    "${distro_id}:${distro_codename}";
};'
[[ $ID == debian ]] && org=${org/\"\$\{distro_id\}:\$\{distro_codename\}-security\"/\"origin=Debian,label=Debian-Security\"}
[[ $ID == debian ]] && org=${org/Allowed-Origins/Origins-Pattern}
orgs() { apt-config dump | grep -cE '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)::'; }
clean; printf '%s\nUnattended-Upgrade::Package-Blacklist {\n  // a comment\n  "bash";\n  "sudo"; };\nUnattended-Upgrade::Mail "root";\n' "$org" >$U
run --apply out
eq "brace on the last entry's line" "| root 2" "$(list Package-Blacklist)| $(dump Unattended-Upgrade::Mail) $(orgs)"
eq "comment kept" 1 "$(grep -c '^  // a comment' $U)"
clean; printf 'Unattended-Upgrade::Package-Blacklist {};\n%s\n' "$org" >$U; run --apply out
eq "empty list above the origins" "2 0" "$(orgs) $(grep -c '^// disabled' $U)"
clean; printf '%s\nUnattended-Upgrade::Package-Blacklist { "openssl"; "tar"; "hostname"; "sudo"; };' "$org" >$U
printf 'Unattended-Upgrade::Package-Blacklist:: "curl"; QA::Fourth "4";\n' >/etc/apt/apt.conf.d/51x
printf 'Unattended-Upgrade\n{\n  Package-Blacklist\n  {\n    ".*";\n  };\n  Package-Whitelist { "nano"; };\n  Package-Whitelist-Strict "true";\n};\n' >/etc/apt/apt.conf
state >"$W/s"; run --audit audit; eq "audit changes nothing (lists)" "" "$(state | diff "$W/s" -)"
run --apply out
eq "one line, other files, nested blocks: only the kept names stay" "tar hostname" "$(list Package-Blacklist)"
eq "whitelist empty, other settings stay" " true 4 2" "$(list Package-Whitelist) $(dump Unattended-Upgrade::Package-Whitelist-Strict) $(dump QA::Fourth) $(orgs)"
eq "a README package on the list is reported" 1 "$(grep -c 'REPORT.*leaves out hostname' "$W/out")"
state >"$W/s"; run --apply out2; eq "second run changes no file (lists)" "" "$(state | diff "$W/s" -)"
clean; printf '%s\nUnattended-Upgrade::Package-Blacklist { qa "bash"; };\n' "$org" >$U; run --apply out
eq "a form the edit does not know is cleared last" "" "$(list Package-Blacklist)"

# --- the security source
clean; printf 'Unattended-Upgrade::Allowed-Origins {\n  "${distro_id}:${distro_codename}";\n  "${distro_id}ESMApps:${distro_codename}-apps-security";\n  "${distro_id}ESM:${distro_codename}-infra-security";\n};\n' >$U
run --apply out
eq "ESM lines are not the security source" 1 "$(apt-config dump | grep -E '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)::' | grep -c "$SEC")"
clean; printf '%s\n' "$org" >$U; run --apply out
eq "the stock line is" "1 no" "$(grep -c 'OK\] unattended-upgrades installs from the security source' "$W/out") $([[ -e /etc/apt/apt.conf.d/52cp-security-updates ]] && echo yes || echo no)"

(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" | cut -c1-250 | head -40
rm -rf /etc/apt; cp -a "$W/keep/apt" /etc/apt; cp -a "$W/keep/status" /var/lib/dpkg/status; rm -rf "$W"
echo "update-conf: $pass passed, $fail failed"; (( fail == 0 ))
