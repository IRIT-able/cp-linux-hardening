#!/usr/bin/env bash
# 40-firewall.sh on a system without ufw: Debian's ufw makes apt remove iptables-persistent. A package the config protects is
# never removed for it, and any other one is named. apt-get and systemctl are stand-ins. Runs as root in a container.
if (( EUID != 0 )); then echo "ufw-install: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v ufw >/dev/null && { echo "ufw-install: ufw is already installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX) || exit 1; cp -r "$REPO/." "$W/"; mkdir "$W/fake"
cat >"$W/fake/apt-get" <<S
#!/bin/bash
echo "\$*" >>$W/apt.log
case " \$* " in *" -s "*) echo 'Remv iptables-persistent [1.0.20]'; echo 'Inst ufw (0.36)' ;; *" install "*) printf '#!/bin/sh\nexit 0\n' >$W/fake/ufw; chmod 755 $W/fake/ufw ;; esac
S
printf '#!/bin/sh\nexit 1\n' >"$W/fake/systemctl"; chmod 755 "$W"/fake/*
run() { # NAME MODE CONFIG-LINE
  : >"$W/apt.log"; rm -f "$W/fake/ufw"; { cat "$REPO/config.conf.example"; echo "$3"; } >"$W/config.conf"
  (cd "$W" && CP_TS="$1" PATH="$W/fake:$PATH" bash ./40-firewall.sh "$2" >"$W/$1" 2>&1)
}
real() { grep -v -- ' -s ' "$W/apt.log" | grep -c ' *install .*ufw'; }
run au --audit 'REQUIRED_PACKAGES=()'
eq "audit names what apt removes" 1 "$(grep -c 'WOULD CHANGE.*install ufw.*iptables-persistent' "$W/au")"; eq "audit installs nothing" 0 "$(real)"
run keep --apply 'REQUIRED_PACKAGES=(iptables-persistent)'
eq "a protected package: ufw is not installed" 0 "$(real)"; eq "... and that is said" 1 "$(grep -c 'REPORT.*no firewall was set up' "$W/keep")"
run gone --apply 'REQUIRED_PACKAGES=()'
eq "otherwise it is installed" 1 "$(real)"; eq "... the removed package is in the end summary" 1 "$(grep -c 'removed iptables-persistent' /root/cp-warn-gone.txt)"
echo "ufw-install: $pass passed, $fail failed"; (( fail == 0 ))
