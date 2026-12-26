#!/usr/bin/env bash
# 50-services.sh: nsd through nsd_conf_stream - username nsd, hide-version, hide-identity, refuse-any, no provide-xfr
# or allow-notify for every address without a key, key file 640 - with ip-address, the zone and a keyed transfer
# kept, nsd-checkconf accepting the result, and the old files put back when it does not.
# Runs as root in a container with nsd installed (systemctl is a stub).
if (( EUID != 0 )); then echo "nsd: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v nsd-checkconf >/dev/null || { echo "nsd: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cp -a /etc/nsd /root/qa-nsd; mkdir -p /etc/nsd/nsd.conf.d /etc/nsd/zones
grep -q 'include: "/etc/nsd/nsd.conf.d/\*.conf"' /etc/nsd/nsd.conf || echo 'include: "/etc/nsd/nsd.conf.d/*.conf"' >>/etc/nsd/nsd.conf
printf 'server:\n\tip-address: 0.0.0.0\n\tusername: root\n\thide-version: no\n\tzonesdir: "/etc/nsd/zones"\n' >/etc/nsd/nsd.conf.d/00-qa.conf
printf 'key:\n\tname: "qa-sec"\n\talgorithm: hmac-sha256\n\tsecret: "cWEtc2VjcmV0LWtleS0xMjM0NTY3ODkw"\n' >/etc/nsd/nsd.conf.d/qa-key.conf; chmod 644 /etc/nsd/nsd.conf.d/qa-key.conf
printf 'zone:\n\tname: quill.lan\n\tzonefile: quill.lan.zone\n\tprovide-xfr: 0.0.0.0/0 NOKEY\n\tallow-notify: ::0/0 NOKEY\n\tprovide-xfr: 10.47.0.3 qa-sec\n\trequest-xfr: 10.47.0.3 qa-sec\n' >/etc/nsd/nsd.conf.d/zones.conf
printf '$ORIGIN quill.lan.\n$TTL 3600\n@ IN SOA ns1 hostmaster 1 3600 900 604800 3600\n@ IN NS ns1\nns1 IN A 10.47.0.2\n' >/etc/nsd/zones/quill.lan.zone
eq "nsd-checkconf accepts the planted set-up" 0 "$(nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; echo $?)"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(nsd)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
g() { nsd-checkconf -o "$1" /etc/nsd/nsd.conf 2>/dev/null; }
eq "username nsd" nsd "$(g username)"
eq "hide-version yes" yes "$(g hide-version)"
eq "hide-identity added: yes" yes "$(g hide-identity)"
eq "refuse-any added: yes" yes "$(g refuse-any)"
eq "ip-address kept" 1 "$(grep -c 'ip-address: 0.0.0.0' /etc/nsd/nsd.conf.d/00-qa.conf)"
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
eq "provide-xfr to everyone commented" 0 "$(act /etc/nsd/nsd.conf.d/zones.conf | grep -c 'provide-xfr: 0.0.0.0/0')"
eq "allow-notify from everyone commented" 0 "$(act /etc/nsd/nsd.conf.d/zones.conf | grep -c 'allow-notify: ::0/0')"
eq "keyed transfer kept" 1 "$(act /etc/nsd/nsd.conf.d/zones.conf | grep -c 'provide-xfr: 10.47.0.3 qa-sec')"
eq "key file 640" 640 "$(stat -c %a /etc/nsd/nsd.conf.d/qa-key.conf)"
eq "nsd-checkconf accepts the result" 0 "$(nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; echo $?)"
eq "the secret is not printed" 0 "$(grep -c cWEtc2VjcmV0 "$W/out")"
eq "a second run: nothing left" 1 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'nsd: own account, version and identity hidden')"
printf '\thide-version: no\n\tbogus-option-qa: 1\n' >>/etc/nsd/nsd.conf.d/00-qa.conf; cp -a /etc/nsd/nsd.conf.d/00-qa.conf $W/before
(cd "$W" && CP_TS=qa2 yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when nsd-checkconf refuses" 1 "$(cmp -s /etc/nsd/nsd.conf.d/00-qa.conf $W/before && echo 1)"
# nsd that really ran as root: its database, state file and zones are root's. With its own account it still answers.
export QA_SYS="$W/sys" CP_ASSUME_YES=1; mkdir -p "$QA_SYS"/{on,enabled,masked}; cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"
cat >"$QA_SYS/start-nsd" <<'S'
#!/bin/bash
pkill '^nsd'; sleep 1; [[ -e $QA_SYS/only-root ]] && ! grep -q 'username: root' /etc/nsd/site/a.conf && exit 1
mkdir -p /run/nsd; chown nsd:nsd /run/nsd; nsd -c /etc/nsd/nsd.conf >/dev/null 2>&1 </dev/null; sleep 1; pgrep '^nsd' >/dev/null
S
chmod +x "$QA_SYS/start-nsd"
ask() { python3 - "$1" "$2" <<'P'
import socket,struct,sys
n=b"".join(bytes([len(x)])+x.encode() for x in sys.argv[1].split("."))+b"\0"
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
try: s.sendto(struct.pack(">6H",7,0,1,0,0,0)+n+struct.pack(">2H",1,1),("127.0.0.1",5399)); r=s.recv(512); print(r[3]&15, struct.unpack(">H",r[6:8])[0])
except OSError: print("no answer")
P
}
plant() { # DATABASE
  rm -rf /etc/nsd /srv/qa-dns; mkdir -p /etc/nsd/site /srv/qa-etc /srv/qa-dns; chmod 700 /srv/qa-dns
  printf '$ORIGIN quill.lan.\n$TTL 3600\n@ IN SOA ns1 hostmaster 1 3600 900 604800 3600\n@ IN NS ns1\nns1 IN A 10.47.0.2\n' >/srv/qa-dns/quill.zone; chmod 600 /srv/qa-dns/quill.zone
  printf 'include: "/etc/nsd/site/*.conf"\n' >/srv/qa-etc/nsd.conf; ln -s /srv/qa-etc/nsd.conf /etc/nsd/nsd.conf
  printf 'server:\n\tip-address: 127.0.0.1\n\tport: 5399\n\tusername: root\n\thide-version: no # for the helpdesk\n\tdatabase: "%s"\n\tzonesdir: "/srv/qa-dns"\n' "$1" >/etc/nsd/site/a.conf
  printf 'remote-control:\n\tcontrol-enable: no\n' >/etc/nsd/site/c.conf
  printf 'pattern:\n\tname: "own"\n\tzonefile: "quill.zone"\nzone:\n\tname: quill.lan\n\tinclude-pattern: "own"\n\tprovide-xfr: 0.0.0.0-255.255.255.255 NOKEY\n' >/etc/nsd/site/z.conf
}
rm -f /var/lib/nsd/*; plant /var/lib/nsd/nsd.db; chown root:root /var/lib/nsd; chmod 755 /var/lib/nsd
systemctl start nsd; systemctl enable nsd; eq "as root: answers" "0 1" "$(ask ns1.quill.lan 1)"
(cd "$W" && CP_TS=qa3 bash ./50-services.sh --apply >"$W/out3" 2>&1 </dev/null)
eq "with its own account: answers" "0 1" "$(ask ns1.quill.lan 1)"
eq "runs as nsd" 1 "$(pgrep -u nsd '^nsd' | grep -q . && echo 1)"
eq "a value with a comment, in a folder of its own" "yes yes yes" "$(g hide-version) $(g hide-identity) $(g refuse-any)"
eq "transfer to every address as a range" 0 "$(act /etc/nsd/site/z.conf | grep -c provide-xfr)"
eq "nsd.conf stays a symlink" /srv/qa-etc/nsd.conf "$(readlink /etc/nsd/nsd.conf)"
eq "zones: nothing for others" 0 "$(( 8#$(stat -c %a /srv/qa-dns) & 7 ))"
cat /etc/nsd/site/*.conf >"$W/one"; (cd "$W" && CP_TS=qa4 bash ./50-services.sh --apply >"$W/out4" 2>&1 </dev/null)
eq "a second run changes nothing" "0 " "$(grep -c 'CHANGED.*nsd' "$W/out4") $(cat /etc/nsd/site/*.conf | diff - "$W/one")"
# It does not come back: files, owners and modes as they were, and it runs.
plant ""; systemctl restart nsd; : >"$QA_SYS/only-root"
(cd "$W" && CP_TS=qa5 bash ./50-services.sh --apply >"$W/out5" 2>&1 </dev/null)
eq "does not come back: old settings" 1 "$(grep -c 'username: root' /etc/nsd/site/a.conf)"
eq "does not come back: zone folder and file as before" "root 700 root 600" "$(stat -c '%G %a' /srv/qa-dns /srv/qa-dns/quill.zone | paste -sd' ')"
eq "does not come back: answers again" "0 1" "$(ask ns1.quill.lan 1)"
pkill '^nsd'; rm -rf /srv/qa-dns /srv/qa-etc "$QA_SYS/only-root" "$QA_SYS"/on/*
# An empty account name keeps root, and one line may hold several settings.
for u in 'server: username: "" hide-version: no # both' 'server: hide-version: no username: 0'; do
  rm -rf /etc/nsd; mkdir -p /etc/nsd; printf '%s\n\tzonesdir: "/etc/nsd"\n' "$u" >/etc/nsd/nsd.conf
  eq "nsd accepts: $u" 0 "$(nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; echo $?)"
  (cd "$W" && CP_TS=qa6 bash ./50-services.sh --apply >"$W/out6" 2>&1 </dev/null)
  eq "... own account, no version" "nsd yes yes 0" "$(g username) $(g hide-version) $(g hide-identity) $(nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; echo $?)"
  cp /etc/nsd/nsd.conf "$W/one"; (cd "$W" && CP_TS=qa7 bash ./50-services.sh --apply >"$W/out7" 2>&1 </dev/null); eq "... a second run changes nothing" "" "$(diff "$W/one" /etc/nsd/nsd.conf)"
done
rm -rf /etc/nsd; cp -a /root/qa-nsd /etc/nsd
echo "nsd: $pass passed, $fail failed"; (( fail == 0 ))
