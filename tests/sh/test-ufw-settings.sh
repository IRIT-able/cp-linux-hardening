#!/usr/bin/env bash
# 40-firewall.sh: ufw's own files (IPv6, forwarding, logging, ACCEPT lines added to before.rules - with routing allowed only
# a forward chain's line stays -, a disabled unit). ufw and
# systemctl are stand-ins. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "ufw-settings: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir "$W/fake"
cat >"$W/fake/ufw" <<E
#!/bin/bash
echo "\$*" >>$W/ufw.log
case "\$*" in 'show added') cat $W/rules ;; allow*) echo "ufw \$*" >>$W/rules ;; status*) echo 'Status: active'; echo 'Default: deny (incoming), allow (outgoing), deny (routed)' ;; 'logging low') sed -i 's/^LOGLEVEL=.*/LOGLEVEL=low/' /etc/ufw/ufw.conf ;; esac
exit 0
E
cat >"$W/fake/systemctl" <<E
#!/bin/bash
echo "\$*" >>$W/sc.log
case "\$*" in 'is-enabled ufw') cat $W/unit; grep -q enabled $W/unit ;; 'enable ufw') echo enabled >$W/unit ;; 'is-enabled nftables') echo enabled ;; is-enabled*|is-active*) exit 1 ;; esac
E
printf '#!/bin/sh\nexit 0\n' >"$W/fake/sshd"; chmod 755 "$W"/fake/*
mkdir -p /etc/ufw /etc/default /usr/share/ufw/iptables
plant() {
  printf 'IPV6=no\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_FORWARD_POLICY="ACCEPT"\n' >/etc/default/ufw
  printf 'ENABLED=yes\nLOGLEVEL=off\n' >/etc/ufw/ufw.conf
  printf '*filter\n:ufw-before-input - [0:0]\n-A ufw-before-input -i lo -j ACCEPT\n-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT\nCOMMIT\n' >/usr/share/ufw/iptables/before.rules
  sed 's/^COMMIT/-A ufw-before-input -p tcp --dport 4444 -j ACCEPT\n-A ufw-before-forward -p tcp --dport 5555 -j ACCEPT\n-A ufw-before-input -p tcp --dport 8443 -j ACCEPT\n-A ufw-before-input -s 10.9.8.0\/24 -j ACCEPT\n# -A x -j ACCEPT\nCOMMIT/' /usr/share/ufw/iptables/before.rules >/etc/ufw/before.rules
  echo disabled >"$W/unit"; : >"$W/ufw.log"; : >"$W/sc.log"; : >"$W/rules"
}
run() { (cd "$W" && CP_IF_INET6=/proc/version PATH="$W/fake:$PATH" bash ./40-firewall.sh "$1" >"$W/$2" 2>&1); }
conf() { sed 's/^REQUIRED_SERVICES=.*/REQUIRED_SERVICES=(ssh)/; s/^UFW_ALLOW=.*/UFW_ALLOW=(8443\/tcp)/; s/^ALLOW_IP_FORWARD=.*/ALLOW_IP_FORWARD="'"$1"'"/' "$REPO/config.conf.example" >"$W/config.conf"; }
plant; conf no; cat /etc/default/ufw /etc/ufw/* | md5sum >"$W/s"; run --audit audit
eq "audit changes nothing" "$(cat "$W/s")" "$(cat /etc/default/ufw /etc/ufw/* | md5sum)"
run --apply out
eq "IPv6 filtered" 'IPV6=yes' "$(grep ^IPV6 /etc/default/ufw)"
eq "no forwarding" 'DEFAULT_FORWARD_POLICY="DROP"' "$(grep ^DEFAULT_FORWARD /etc/default/ufw)"
eq "logging on" LOGLEVEL=low "$(grep ^LOGLEVEL /etc/ufw/ufw.conf)"
B=/etc/ufw/before.rules
eq "hidden port closed" 1 "$(grep -c '^# disabled by cp scripts: .*--dport 4444' $B)"
eq "port of the config kept" 1 "$(grep -c '^-A .*--dport 8443' $B)"
eq "address rule only reported" 1 "$(grep -c '^-A .*-s 10.9.8.0' $B)"; eq "... reported" 1 "$(grep -c 'REPORT.*10.9.8.0' "$W/out")"
eq "stock lines kept" 2 "$(grep -cE '^-A .*(-i lo|echo-request) -j ACCEPT' $B)"
eq "reloaded once" 1 "$(grep -cx reload "$W/ufw.log")"
eq "starts at boot" 1 "$(grep -cx 'enable ufw' "$W/sc.log")"
eq "other firewall reported" 1 "$(grep -c 'REPORT.*nftables is enabled' "$W/out")"
run --apply out2
eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out2")"
plant; conf yes; run --apply out3
eq "ALLOW_IP_FORWARD keeps forwarding" 'DEFAULT_FORWARD_POLICY="ACCEPT"' "$(grep ^DEFAULT_FORWARD /etc/default/ufw)"
eq "... and the router's forward rule" 1 "$(grep -c '^-A ufw-before-forward .*--dport 5555' $B)"
eq "... but a port of this machine in the input chain is closed all the same" 1 "$(grep -c '^# disabled by cp scripts: .*--dport 4444' $B)"
plant; conf no; sed -i 's/^REQUIRED_SERVICES=.*/REQUIRED_SERVICES=(ssh wg-quick@wg0)/' "$W/config.conf"; run --apply out4
eq "a required VPN server keeps forwarding, as in 90-sysctl.sh" 'DEFAULT_FORWARD_POLICY="ACCEPT"' "$(grep ^DEFAULT_FORWARD /etc/default/ufw)"
eq "... and it is named" 1 "$(grep -c 'REPORT.*forwarded traffic.*wg-quick@wg0' "$W/out4")"
plant; conf off; sed -i 's/^REQUIRED_SERVICES=.*/REQUIRED_SERVICES=(ssh docker)/' "$W/config.conf"; run --apply out5
eq "ALLOW_IP_FORWARD=off closes it all the same" 'DEFAULT_FORWARD_POLICY="DROP"' "$(grep ^DEFAULT_FORWARD /etc/default/ufw)"
(( fail )) && grep -hE 'CHANGED|ERROR|REPORT' "$W/out" "$W/out2" | head -40
echo "ufw-settings: $pass passed, $fail failed"; (( fail == 0 ))
