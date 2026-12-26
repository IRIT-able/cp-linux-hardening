#!/usr/bin/env bash
# lib/apps/dns-dhcp.sh, Knot Resolver and dnsdist (both have Lua settings) with the real programs: weak settings repaired
# as Linux and as FreeBSD, the server starts with them, answers known networks and refuses others; stock files stay.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need kresd knot-resolver knot-resolver-module-http   # the status page needs the http module
# A container may not look into a process that changed its account, so ss names no process for its ports. On a real machine
# root sees it. These stand-ins fill in the process of the service NAME.
see_ports() { # NAME
  _stand_in ss '/usr/bin/ss "$@" | awk -v p="$(cat '"$SD/pid/$1"' 2>/dev/null)" '"'"'NF && !/pid=/ { $0 = $0 " users:((\"x\",pid=" p ",fd=1))" } { print }'"'"
  _stand_in sockstat 'echo USER COMMAND PID FD PROTO LOCAL FOREIGN; '"$FAKE/ss"' -H -lntup | awk '"'"'match($0, /pid=[0-9]+/) { print "root", "x", substr($0, RSTART + 4, RLENGTH - 4), 3, $1 "4", $5, "*:*" }'"'"
}
# rcode of an answer. The machine asks as 127.0.0.1 or, as somebody else, 127.0.0.2.
ask() { python3 -I - "$1" "${2:-53}" "${3:-127.0.0.1}" <<'P'
import socket, struct, sys
q = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[1].split(".") if p) + b"\0" + struct.pack(">HH", 6, 1)
import time
for i in range(4):   # a server that has just started may need a moment
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.bind((sys.argv[3], 0)); s.connect(("127.0.0.1", int(sys.argv[2])))
    try: s.send(q); print(s.recv(4096)[3] & 15); break
    except Exception: time.sleep(1)
else: print("none")
P
}
cp /etc/knot-resolver/kresd.conf "$HW/kresd.stock"

echo 'x = 1' | tee /tmp/qa.lua >/opt/site.lua
for sys in linux freebsd; do
  chmod 666 /opt/site.lua; [[ $sys == linux ]] || chmod 644 /opt/site.lua
  apps_env $sys dns-dhcp; apps_conf 'REQUIRED_SERVICES=(knot-resolver)' 'KRESD_ALLOW_FROM="127.0.0.1/32 192.0.2.0/24"'
  E=/etc/knot-resolver; U=kresd@1; A=knot-resolver; R=/var/lib/kresd-test
  [[ $sys == freebsd ]] && { E=/usr/local/etc/knot-resolver; U=kresd; A=kresd; R=/var/run/kresd; useradd -r kresd 2>/dev/null; }
  mkdir -p $E $R/control; chown -R $A: $R; C=$E/kresd.conf
  cat >$C <<X
-- site
net.listen('0.0.0.0', 53, { kind = 'dns' })
net.listen('0.0.0.0', 8453, { kind = 'webmgmt' })
net.listen('0.0.0.0', 5353, { kind = 'control' }) -- remote
modules = {
	'hints > iterate',
	'stats', 'http',
}
trust_anchors.remove('.')
verbose(true)
mode('permissive')
os.execute('/bin/sh -c "id >/tmp/kresd-id"')
dofile('/tmp/qa.lua')
dofile('/opt/site.lua')
policy.add(policy.suffix(policy.STUB('198.51.100.7'), {todname('partner.example')}))
hints['www.office.internal'] = '192.0.2.80'
cache.size = 20 * MB
X
  chmod 664 $C; svc $U
  # Linux: the unit's account; FreeBSD: rc.d starts it as root
  if [[ $sys == linux ]]; then svc_hook $U "cd $R; mkdir -p control; chown -R $A: .; kresd -c $C -n $R & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"
  else svc_hook $U "mkdir -p $R/control; kresd -c $C -n $R & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; fi
  "$FAKE/svc-do" restart $U; see_ports $U
  eq "the weak server answers anyone" "0 0" "$(ask localhost) $(ask localhost 53 127.0.0.2)"
  app_cycle $C
  eq "known networks only, zones with a rule of their own too" "0 5 5" "$(ask localhost) $(ask example.com 53 127.0.0.2) $(ask partner.example 53 127.0.0.2)"
  eq "the DNS port stays, the status page and console do not" "1 1 0" "$(grep -c "^net.listen('0.0.0.0', 53, { kind = 'dns' })" $C) $(grep -c "^net.listen('127.0.0.1', 8453, { kind = 'webmgmt' })" $C) $(/usr/bin/ss -H -lnt | grep -c ':5353')"
  eq "Lua code from /tmp is off" 1 "$(grep -c "^-- disabled by cp scripts: dofile('/tmp/qa.lua')" $C)"
  eq "DNSSEC, no debug log, no shell" 4 "$(grep -cE "^-- disabled by cp scripts: (trust_anchors.remove|verbose|mode|os.execute)" $C)"
  eq "a server outside is named" 1 "$(has 'names are looked up at 198.51.100.7')"
  eq "the rest stays" "1 1" "$(grep -c '^hints\[' $C) $(grep -c '^cache.size = 20 \* MB' $C)"; eq "not writable by others" 644 "$(/usr/bin/stat -c %a $C)"
  [[ $sys == freebsd ]] && eq "gives up root" kresd "$(ps -o user= -p "$(cat "$SD/pid/$U")")"
  apps_stop; sleep 1; eq "nothing left behind for the next round" 0 "$(pgrep -c -x kresd)"
done
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(kresd)'; C=/etc/knot-resolver/kresd.conf; cp "$HW/kresd.stock" $C; chmod 644 $C; svc kresd@1; app_run --apply; eq "Knot Resolver: stock file stays" "" "$(diff "$HW/kresd.stock" $C)"
printf "net.listen('127.0.0.1', 5353, { kind = 'control' })\npolicy.add(policy.all(policy.TLS_FORWARD({{'192.168.7.7', insecure=true}})))\n" >$C; app_run --audit
eq "a console every user can reach, TLS without a check" "1 1" "$(has 'its console listens on port 5353 of this machine') $(has 'without checking who answers (insecure = true)')"
printf "net.listen(net.lo, 53)\nnet.listen({'0.0.0.0', '::'}, 8453, { kind = 'webmgmt' })\nnet.listen('192.0.2.1')\nview:addr('0.0.0.0/0', policy.all(policy.PASS))\nview:addr('192.0.2.0/24', policy.all(policy.PASS))\n" >$C; app_run --audit
eq "addresses in a table, an open view rule" "1 1 1" "$(has "8453, { kind = 'webmgmt' })]") $(has 'everyone may ask [') $(has 'none that refuses the rest')"
apps_conf 'KRESD_ALLOW_FROM="198.51.100.0/24"'; app_run --audit; eq "README's network without a rule is named" 1 "$(has 'none for 198.51.100.0/24')"
apps_conf 'KRESD_ALLOW_FROM="0.0.0.0/0"' 'KRESD_WEB_NETWORK="yes"'; cp $C "$HW/k"; chmod 644 $C; app_run --apply; eq "README: open to all, status page for others" "" "$(diff "$HW/k" $C)"

# None runs at the time (after a crash, or it was switched off): its unit is looked at all the same. Somebody made it run
# as root with settings only root can read; with its own account it must be able to read them.
mkdir -p /etc/systemd/system/kresd@.service.d /var/lib/kresd-test/control; O=/etc/systemd/system/kresd@.service.d/o.conf; chown -R knot-resolver: /var/lib/kresd-test
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(knot-resolver)'; svc kresd@1; rm -f "$SD/active/kresd@1"
svc_hook kresd@1 "a='setpriv --reuid knot-resolver --regid knot-resolver --init-groups --inh-caps +net_bind_service --ambient-caps +net_bind_service'; grep -qs '^User=root' $O && a=; cd /var/lib/kresd-test; \$a kresd -c $C -n /var/lib/kresd-test & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"
printf '[Service]\nUser=root\nGroup=root\n' >$O; printf "net.listen('0.0.0.0', 53, { kind = 'dns' })\ncache.size = 10 * MB\n" >$C; chown root:root $C; chmod 600 $C; app_cycle $C $O
eq "stopped kresd: started with its own account and settings" "knot-resolver 0 1 640 root:knot-resolver" "$(ps -o user= -p "$(cat "$SD/pid/kresd@1")" | cut -c1-13) $(ask localhost) $(grep -c "^view:addr('0.0.0.0/0', policy.all(policy.REFUSE))" $C) $(mode $C)"; apps_stop; rm -rf /etc/systemd/system/kresd@.service.d
printf "net.listen('0.0.0.0', 53, { kind = 'dns' }\nverbose(true)\n" >$C; chmod 644 $C; cp $C "$HW/k"; app_run --apply
eq "settings that are broken already: left and named" " 1" "$(diff "$HW/k" $C) $(has 'already fails with the settings as they are')"

# ---------- dnsdist ----------
apps_need dnsdist dnsdist; apps_need unbound unbound; cp /etc/dnsdist/dnsdist.conf "$HW/dnsdist.stock"
back() { # the resolver behind dnsdist
  printf 'server:\n interface: 127.0.0.1@5301\n do-daemonize: no\n chroot: ""\n username: ""\n use-syslog: no\n local-zone: "." static\n local-data: ". SOA a. b. 1 2 3 4 5"\n local-zone: "corp.test." static\n local-data: "corp.test. SOA a. b. 1 2 3 4 5"\nremote-control:\n control-enable: no\n' >"$HW/up.conf"; unbound -d -c "$HW/up.conf" >/dev/null 2>&1 & UP=$!; }
back; VERB="setVerbose(true)"; echo "$VERB" >"$HW/v"; dnsdist --check-config -C "$HW/v" >/dev/null 2>&1 || VERB="-- setVerbose is only in newer versions"
for sys in linux freebsd; do
  apps_env $sys dns-dhcp; apps_conf 'REQUIRED_SERVICES=(dnsdist)'; E=/etc/dnsdist; [[ $sys == freebsd ]] && { E=/usr/local/etc/dnsdist; printf 'dnsdist_enable="YES"\ndnsdist_priv_user="root"\ndnsdist_priv_group="wheel"\n' >/etc/rc.conf; }
  mkdir -p $E/conf.d; C=$E/dnsdist.conf; D=$E/conf.d/web.conf
  cat >$C <<X
-- in front of the resolver
setLocal("0.0.0.0:5400")
newServer{address="127.0.0.1:5301", name="one", healthCheckMode="up"}
setACL({'0.0.0.0/0', '::/0', '198.51.100.0/24'})
controlSocket("0.0.0.0:5199")
setConsoleACL('0.0.0.0/0')
$VERB
setAPIWritable(true, "/tmp")
addAction("drop-me.example.", DropAction())
addAction(AllRule(), TeeAction("198.51.100.66:53"))
addAction(AllRule(), TeeAction("192.168.7.7:53"))
rl = newRemoteLogger("203.0.113.9:4242")
addAction(AllRule(), RemoteLogAction(rl))
addAction("pay.example.", SpoofAction("203.0.113.9"))
addAction("ads.example.", SpoofAction("0.0.0.0"))
includeDirectory("$E/conf.d")
X
  cat >$D <<X
webserver("0.0.0.0:8083")
setWebserverConfig({password="secret1", apiKey="kJ72hsLq09sPzzA81",
  acl="0.0.0.0/0, ::/0", statsRequireAuthentication=false})
X
  chmod 644 $C $D; svc dnsdist; svc_hook dnsdist "dnsdist --supervised --disable-syslog -C $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart dnsdist; see_ports dnsdist
  eq "dnsdist answers before" 0 "$(ask corp.test 5400)"
  app_cycle $C $D /etc/rc.conf
  eq "the README's port, an open resolver no more" "1 0 1 1" "$(grep -c '^setLocal("0.0.0.0:5400")' $C) $(grep -c '^setACL.*0\.0\.0\.0/0' $C) $(grep -c "^setACL({'198.51.100.0/24', .*'192.168.0.0/16'" $C) $(grep -c "^newServer{" $C)"
  eq "no copies to an outside address" "1 1" "$(grep -c '^-- disabled by cp scripts (.*): addAction(AllRule(), TeeAction("198' $C) $(grep -c '^addAction(AllRule(), TeeAction("192.168.7.7' $C)"
  eq "no logger outside, no false answers; blocking a name stays" "1 1 1 1" "$(grep -c '^-- disabled by cp scripts (.*): rl = ' $C) $(grep -c '^-- disabled by cp scripts (.*): addAction(AllRule(), RemoteLog' $C) $(grep -c '^-- disabled by cp scripts (.*): addAction("pay' $C) $(grep -c '^addAction("ads' $C)"
  eq "a page nobody else may open listens on this machine only" 1 "$(grep -c '^webserver("127.0.0.1:8083")' $D)"
  eq "numbers need a password too" 1 "$(grep -c 'statsRequireAuthentication=true' $D)"
  eq "console here only" "1 1" "$(grep -c "^controlSocket('127.0.0.1:5199')" $C) $(grep -c '^-- disabled by cp scripts: setConsoleACL' $C)"
  eq "web page here only, API cannot write, no debugging" "1 1 0" "$(grep -c 'acl="127.0.0.0/8, ::1/128"' $D) $(grep -c '^-- disabled by cp scripts: setAPIWritable' $C) $(grep -c '^setVerbose' $C)"
  eq "weak password named, the good key not, neither shown" "1 0 0" "$(has 'password of the web page is weak') $(has 'apiKey of the web page is weak') $(cat "$OUT" "$LOG" | grep -cE 'secret1|kJ72hs')"
  eq "private" "640 root:_dnsdist 640 root:_dnsdist" "$(mode $C) $(mode $D)"
  eq "dnsdist accepts it and answers" "0 0" "$(dnsdist --check-config -C $C >/dev/null 2>&1; echo $?) $(ask corp.test 5400)"
  [[ $sys == freebsd ]] && eq "own account in rc.conf" "_dnsdist _dnsdist" "$(sh -c '. /etc/rc.conf; echo $dnsdist_priv_user $dnsdist_priv_group')"
  apps_stop
done
apps_env linux dns-dhcp; C=/etc/dnsdist/dnsdist.conf   # not in REQUIRED_SERVICES: dnsdist is always reviewed
printf 'setLocal("0.0.0.0:5400")\nnewServer("192.0.2.9")\nsetACL({"0.0.0.0/0"})\naddACL("::/0")\n' >$C; chown root:_dnsdist $C; chmod 640 $C; cp $C "$HW/d"; svc dnsdist; app_run --apply
eq "no answer from behind it: closed, DNSDIST_ALLOW_FROM is named" "0 2 1" "$(grep -cE '^(set|add)ACL.*(0[.]0[.]0[.]0/0|::/0)' $C) $(grep -cE "^(set|add)ACL.*10[.]0[.]0[.]0/8|^addACL.*10[.]0" $C) $(grep -c 'DNSDIST_ALLOW_FROM' "$OUT" | sed 's/[1-9].*/1/')"
printf 'setLocal("0.0.0.0:5400")\nnewServer("192.0.2.9")\nsetACL({"0.0.0.0/0"})\naddACL("::/0")\naddAction("pay.example.", SpoofAction("203.0.113.9"))\n' >$C; apps_conf 'DNSDIST_KEEP_SPOOF="yes"'
apps_conf 'DNSDIST_ALLOW_FROM="192.0.2.0/24"'; app_run --apply; eq "README's networks" "setACL({'192.0.2.0/24'}) addACL('192.0.2.0/24')" "$(grep -E '^(setACL|addACL)' $C | paste -sd' ' -)"
eq "answers the README wants stay" 1 "$(grep -c '^addAction("pay' $C)"
printf 'webserver("0.0.0.0:8083")\nsetWebserverConfig({password="Quarz-Fichte-2291", acl="192.0.2.7/32", statsRequireAuthentication=false})\nnewServer{address="192.0.2.9:853", tls="openssl", subjectName="a.test", validateCertificates=false}\naddTLSLocal("0.0.0.0:853", "/a", "/b", {ciphers="ALL:@SECLEVEL=0", minTLSVersion="tls1.0"})\n' >$C; : >/etc/dnsdist/dnsdist-two.conf; app_run --audit; rm -f /etc/dnsdist/dnsdist-two.conf
eq "a monitoring program keeps its access; TLS reports" "1 0 1 1 1 1" "$(has 'its numbers can be read without a password') $(has 'only for this machine or DNSDIST_WEB_FROM') $(has 'validateCertificates=false') $(has 'broken or do not encrypt: SECLEVEL=0') $(has 'no old TLS versions') $(has 'dnsdist-two.conf belongs to another instance')"
printf 'webserver("0.0.0.0:8083", "hidden-1", "hidden-2", {}, "0.0.0.0/0")\n' >$C; app_run --apply
eq "the old way to write the web page: list closed, password not shown" "1 0" "$(grep -c '"hidden-1", "hidden-2", {}, "127.0.0.0/8, ::1/128")' $C) $(cat "$OUT" "$LOG" | grep -c hidden-)"
printf 'setLocal("127.0.0.1:5400")\nnewServer("192.0.2.9")\n' >$C; app_run --apply; app_run --apply; eq "README's networks join the usual ones" "addACL('192.0.2.0/24')" "$(tail -1 $C)"; eq "... once" 1 "$(grep -c addACL $C)"
printf 'webserver("0.0.0.0:8083", "Quarz-Fichte-2291", "kJ72hsLq09sPzzA81", {}, "0.0.0.0/0")\nlocal all = {"0.0.0.0/0"}\nsetACL(all)\n' >$C; app_run --audit
eq "a list in a variable is named" 1 "$(has 'setACL(all) takes its networks from a variable')"
app_run --apply; eq "a page with good passwords: the networks here stay in" 1 "$(grep -c '^webserver.*127.0.0.0/8.*192.168.0.0/16' $C)"
apps_conf 'DNSDIST_ALLOW_FROM=""'; cp "$HW/dnsdist.stock" $C; app_run --apply; eq "dnsdist: stock file stays" "" "$(diff "$HW/dnsdist.stock" $C)"
# version 2 may have YAML settings; this dnsdist cannot read them, so only the text is looked at
rm -f $C; printf 'acl:\n  - "0.0.0.0/0"\nconsole:\n  listen_address: "127.0.0.1:5199"\n  acl:\n    - "0.0.0.0/0"\nwebserver:\n  listen_addresses:\n    - "0.0.0.0:8083"\n  acl:\n    - "192.0.2.0/24"\n    - "::/0"\n  api_requires_authentication: false\n  stats_require_authentication: false\nbinds:\n  - listen_address: "0.0.0.0:53"\n    protocol: "Do53"\n  - listen_address: "0.0.0.0:853"\n    protocol: "DoT"\n    tls:\n      minimum_version: "tls1.0"\n' >/etc/dnsdist/dnsdist.yml; app_run --audit
eq "YAML" "1 1 1 1 1" "$(has 'tls/minimum_version: tls1.0 -> "tls1.2"') $(has 'webserver/stats_require_authentication: false -> true') $(has 'console/acl/*: 0.0.0.0/0 -> "127.0.0.0/8"') $(has 'webserver/api_requires_authentication: false -> true') $(has 'acl lets everyone ask')"
apps_conf 'DNSDIST_WEB_FROM="192.0.2.7/32"'; app_run --audit; eq "YAML: the README's network" 1 "$(has 'webserver/acl/*: ')"; eq "YAML: ... in place of everyone" 1 "$(grep -c '::/0.*-> "192.0.2.7/32"' "$OUT")"

# README: open to the whole world. An access list that was closed or commented out is opened, once; an open one stays.
rm -f /etc/dnsdist/dnsdist.yml; apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(dnsdist)' 'DNSDIST_ALLOW_FROM="0.0.0.0/0, ::/0"'; svc dnsdist
printf 'setLocal("0.0.0.0:5400")\nnewServer("192.0.2.9")\n-- setACL({"0.0.0.0/0", "::/0"})\n' >$C; app_cycle $C; eq "README: everyone" "addACL('0.0.0.0/0') addACL('::/0')" "$(grep -E '^(set|add)ACL' $C | paste -sd' ' -)"
printf 'setLocal("0.0.0.0:5400")\nnewServer("192.0.2.9")\nsetACL({"0.0.0.0/0", "::/0"})\n' >$C; cp $C "$HW/d"; app_run --apply; eq "README: everyone, already so" "" "$(diff "$HW/d" $C)"

# Stopped, made to run as root, settings only root can read: dnsdist would start with its own account without a word, but
# without its settings, and serve nobody but this machine.
rm -f /etc/dnsdist/dnsdist.yml; O=/etc/systemd/system/dnsdist.service.d/o.conf; mkdir -p "${O%/*}"; printf '[Service]\nUser=root\nGroup=root\n' >$O
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(dnsdist)'; svc dnsdist; rm -f "$SD/active/dnsdist"
svc_hook dnsdist "a='setpriv --reuid _dnsdist --regid _dnsdist --init-groups'; grep -qs '^User=root' $O && a=; \$a dnsdist --supervised --disable-syslog -C $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"
printf 'setLocal("0.0.0.0:5400")\nsetSecurityPollSuffix("")\nnewServer{address="127.0.0.1:5301", healthCheckMode="up"}\ncontrolSocket("0.0.0.0")\n' >$C; chown root:root $C; chmod 600 $C; app_cycle $C $O
eq "stopped dnsdist: started with its own account and its settings" "_dnsdist 0 640 root:_dnsdist" "$(ps -o user= -p "$(cat "$SD/pid/dnsdist")") $(ask corp.test 5400) $(mode $C)"; rm -rf "${O%/*}"
# A group or folder the account cannot get into: it stays as it is, with a report.
mkdir -p "${O%/*}" /root/dd; printf '[Service]\nUser=root\nExecStart=\nExecStart=/usr/bin/dnsdist --supervised -C /root/dd/d.conf\n' >$O; cp $C /root/dd/d.conf; chown root:root /root/dd/d.conf; chmod 600 /root/dd/d.conf; chmod 700 /root /root/dd; app_run --apply
eq "settings in a folder of root's: named, the account stays" "1 1" "$(has 'its own account _dnsdist cannot read /root/dd/d.conf') $(grep -c '^User=root' $O)"; rm -rf "${O%/*}"
kill $UP; apps_end
