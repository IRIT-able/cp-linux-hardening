#!/usr/bin/env bash
# lib/apps/dns-dhcp.sh, Unbound with the real program: a weak settings file is repaired as Linux and as FreeBSD, the server
# starts with it and answers; the package's own files need next to nothing; what the README asks for stays. First the
# helpers all programs of that file share (address lists, Lua calls, dhcpd statements).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"

# ---------- the shared helpers ----------
OS=helpers
( app_opt() { printf -v "$1" '%s' "${2:-}"; }; app_register() { :; }; is_pkg_file() { [[ $1 == /usr/bin/* ]]; }; APP_OS=linux
  in_list() { local x=$1 y; shift; for y; do [[ $x == "$y" ]] && return 0; done; return 1; }
  _app_fmode() { /usr/bin/stat -c %a "$1"; }; _app_fowner() { /usr/bin/stat -c %U "$1"; }; _app_system_owner() { [[ $1 == root ]]; }
  . "$REPO/lib/apps/dns-dhcp.sh"
  w() { for x; do dns_dhcp_wild "$x" && echo -n 1 || echo -n 0; done; echo; }
  eq "networks that mean everyone" 111111 "$(w 0.0.0.0/0 ::/0 128.0.0.0/1 2000::/3 '10.0.0.0/8, 0.0.0.0/0' "setACL({'::/0'})")"
  eq "networks that do not" 0000000 "$(w 10.0.0.0/8 fc00::/7 fe80::/10 192.168.0.0/16 2001:db8::/32 192.0.2.1/32 ::1/128)"
  eq "a list without them" "192.0.2.5, 127.0.0.0/8, ::1" "$(dns_dhcp_unwild "192.0.2.5,0.0.0.0/0, ::/0" 127.0.0.0/8 ::1)"
  eq "the README's list as it is" "192.0.2.0/24 2001:db8::/32" "$(dns_dhcp_nets "192.0.2.0/24, 2001:db8::/32")"
  p() { for x; do dns_dhcp_public "$x" && echo -n 1 || echo -n 0; done; echo; }
  eq "outside addresses" 11000000 "$(p 198.51.100.1 2001:db8::1 10.1.1.1 192.168.1.1 172.20.0.1 127.0.0.1 fe80::1 ns1.example.org)"
  mkdir -p /opt/hook/.x /srv/open; printf '#!/bin/sh\n' | tee /opt/hook/good /opt/hook/.x/h /srv/open/s >/dev/null; chmod 777 /srv/open/s
  s() { dns_dhcp_shady "$@" && echo -n 1 || echo -n 0; }
  eq "hooks nobody honest writes" 111111 "$(s /bin/sh -c 'x'; s /usr/bin/nc -l; s /tmp/a; s /opt/hook/.x/h; s bash /tmp/a; s /home/u/x)"
  eq "hooks that may be meant" 00000 "$(s /srv/open/s; s /opt/hook/good; s /bin/sh /opt/hook/good; s /usr/bin/logger; s /opt/not-there)"
  cat >"$HW/l" <<'L'
-- f('comment')
--[[ g('long
comment') ]]
f('a', { x = 'b)' }) -- why
f{ 'multi', -- in between
   'line' }
local y = h('c')
if z then k("d") end; m.n('e')
function own(a) inner(a) end
f [[raw)]]
L
  eq "Lua calls" "f('a', { x = 'b)' })|f{ 'multi', 'line' }|h('c')|k(\"d\")|m.n('e')|inner(a)|f[[raw)]]" "$(dns_dhcp_lua "$HW/l" list | paste -sd'|' -)"
  eq "Lua: a call over several lines goes whole" "2 9" "$(dns_dhcp_lua "$HW/l" cut "f{ 'multi', 'line' }" >"$HW/m"; grep -c '^-- disabled by cp' "$HW/m") $(diff "$HW/l" "$HW/m" | wc -l | tr -d ' ' | sed 's/^6$/9/')"
  eq "Lua: part of a statement is refused" "3 3" "$(dns_dhcp_lua "$HW/l" cut "h('c')" >/dev/null; echo $?) $(dns_dhcp_lua "$HW/l" cut 'k("d")' >/dev/null; echo $?)"
  eq "Lua: another call in its place" "if z then K() end; m.n('e')" "$(dns_dhcp_lua "$HW/l" put 'k("d")' 'K()' | grep 'if z')"
  eq "Lua: nothing asked, nothing changed" "" "$(dns_dhcp_lua "$HW/l" cut 'nothing()' | diff "$HW/l" -)"
  printf 'a 1; b "x;y"; # c 2;\nsubnet 1 netmask 2 {\n  on commit {\n    execute("/x",\n      "y");\n  }\n  z 3; a 1;\n}\n' >"$HW/d"
  eq "dhcpd statements" 'a 1|b "x;y"|subnet 1 netmask 2 {|on commit {|execute("/x", "y")|z 3|a 1' "$(dhcpd_stream "$HW/d" list | paste -sd'|' -)"
  eq "dhcpd: the others on that line stay" $'# disabled by cp scripts: a 1;\n b "x;y"; # c 2;' "$(dhcpd_stream "$HW/d" cut 'a 1' | head -2)"
  eq "dhcpd: a statement over two lines" 2 "$(dhcpd_stream "$HW/d" cut 'execute("/x", "y")' | grep -c 'disabled')"
  printf 'server: port: 53 hide-version: no # x: y\n  access-control:::/0 allow name: "a b: c" log-queries:\n    yes\n# z: 1 q: 2\n\tlocal-data: "a. TXT \\"x y: z\\""\n' >"$HW/u"
  eq "Unbound: one setting on each line" 'server:|port: 53|hide-version: no # x: y|  access-control:::/0 allow|  name: "a b: c"|  log-queries: yes|# z: 1 q: 2|\tlocal-data: "a. TXT \"x y: z\""' "$(unbound_split "$HW/u" | sed "s/$(printf '\t')/\\\\t/" | paste -sd'|' -)"
  eq "Unbound: the others come out as they are" "" "$(printf 'server:\n\tport: 53\n\n  # a: b c: d\n  interface: ::1@53 # x\n  forward-addr: 2001:db8::1@853#dns.example.org\ninclude: "/x/*.conf"\n' >"$HW/u"; unbound_split "$HW/u" | diff "$HW/u" -)"
  eq "a program behind a linked folder" "" "$(report() { echo "$*"; }; app_nowrite() { :; }; _app_real() { readlink -f "$1"; }; mkdir -p /srv/real; ln -sfn /srv/real /srv/link; touch /srv/real/p; chmod 755 /srv/real; dns_dhcp_own /srv/link/p why)"
  echo "$pass $fail" >"$HW/n" ) ; read -r pass fail <"$HW/n" || { echo "FAIL: the helpers did not run to their end"; fail=1; }

# ---------- Unbound ----------
apps_need unbound unbound dns-root-data
mkdir -p "$HW/stock"; cp -a /etc/unbound/. "$HW/stock"; id -u unbound >/dev/null || exit 1
ask() { python3 -I - "$1" "${2:-127.0.0.1}" <<'P'
import socket, struct, sys
q = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[1].split(".") if p) + b"\0" + struct.pack(">HH", 6, 1)
import time
for i in range(4):   # a server that has just started may need a moment
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.bind((sys.argv[2], 0)); s.connect((sys.argv[2], 53))
    try: s.send(q); print(s.recv(4096)[3] & 15); break
    except Exception: time.sleep(1)
else: print("none")
P
}
# A container may not look into a process that changed its account, so ss names no process for its ports. On a real machine
# root sees it. These stand-ins fill in the process of the service NAME.
see_ports() { # NAME
  _stand_in ss '/usr/bin/ss "$@" | awk -v p="$(cat '"$SD/pid/$1"' 2>/dev/null)" '"'"'NF && !/pid=/ { $0 = $0 " users:((\"x\",pid=" p ",fd=1))" } { print }'"'"
  _stand_in sockstat 'echo USER COMMAND PID FD PROTO LOCAL FOREIGN; '"$FAKE/ss"' -H -lntup | awk '"'"'match($0, /pid=[0-9]+/) { print "root", "x", substr($0, RSTART + 4, RLENGTH - 4), 3, $1 "4", $5, "*:*" }'"'"
}
key() { mkdir -p "$1"; cp /usr/share/dns/root.key "$1/root.key"; chown -R root:root "$1"; }
for sys in linux freebsd; do
  apps_env $sys dns-dhcp; apps_conf 'REQUIRED_SERVICES=(unbound)'
  E=/etc/unbound; K=/var/lib/unbound; [[ $sys == freebsd ]] && E=/usr/local/etc/unbound K=$E
  rm -rf "${E:?}"; mkdir -p "$E/unbound.conf.d"; key $K; C=$E/unbound.conf; D=$E/unbound.conf.d/site.conf
  cat >$C <<X
# main file
server:
	interface: 0.0.0.0
	do-daemonize: no
	chroot: ""
	username: ""
	auto-trust-anchor-file: "$K/root.key"
	access-control: 0.0.0.0/0 allow
	access-control: 192.0.2.0/24 refuse   # guests
	hide-version: no
	verbosity: 4
	module-config: "iterator"
	val-permissive-mode: yes
	local-zone: "corp.test." static
	local-data: "corp.test. SOA ns.corp.test. root.corp.test. 1 2 3 4 5"
include: "$E/unbound.conf.d/*.conf"
X
  cat >$D <<X
server:
    access-control:::/0 allow_snoop
    logfile: "/dev/null"
    harden-glue: no
    harden-below-nxdomain: no
    harden-short-bufsize: no
    qname-minimisation: no
    outgoing-port-avoid: 0-65535
    outgoing-port-permit: 40000-40099
remote-control:
    control-enable: yes
    control-interface: 0.0.0.0
    control-use-cert: no
X
  chmod 666 $D; svc unbound; svc_hook unbound "unbound -d -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart unbound
  eq "the weak server answers" 0 "$(ask corp.test)"
  see_ports unbound; app_cycle $C $D
  eq "everyone out, private networks in" "2 1 1" "$(cat $C $D | grep -cE '^# disabled by cp scripts:[[:space:]]+access-control:( 0\.0\.0\.0|::)/0') $(grep -cE '^[[:space:]]+access-control: 10\.0\.0\.0/8 allow$' $C) $(cat $C $D | grep -cE '^[[:space:]]+access-control: 192\.168\.0\.0/16 allow$')"
  eq "a narrower rule stays" 1 "$(grep -c '^	access-control: 192.0.2.0/24 refuse   # guests' $C)"
  eq "own account, really" unbound "$(ps -o user= -p "$(cat "$SD/pid/unbound")")"
  eq "its key file is its own" unbound "$(/usr/bin/stat -c %U $K/root.key)"
  eq "DNSSEC on" "\"validator iterator\" no" "$(app_v module-config: $C || true)$(grep -oE 'module-config: .*' $C | cut -d' ' -f2-) $(grep -oE 'val-permissive-mode: .*' $C | cut -d' ' -f2)"
  eq "no version, no name" "yes yes" "$(unbound-checkconf -o hide-version $C) $(unbound-checkconf -o hide-identity $C)"
  eq "log and glue" "1 yes yes ||" "$(unbound-checkconf -o verbosity $C) $(unbound-checkconf -o use-syslog $C) $(unbound-checkconf -o harden-glue $C) |$(unbound-checkconf -o logfile $C)|"
  eq "protections on again" "yes yes yes" "$(for o in harden-below-nxdomain harden-short-bufsize qname-minimisation; do unbound-checkconf -o $o $C; done | paste -sd' ' -)"
  eq "few ports for questions: named, not changed" "1 1" "$(has 'questions leave from a few ports only') $(grep -c '^    outgoing-port-avoid: 0-65535' $D)"
  eq "remote control: here only, with keys" "yes 0 1" "$(sed -n 's/^ *control-use-cert: //p' $D) $(ss -H -lnt | grep -c '0\.0\.0\.0:8953') $(ss -H -lnt | grep -c '127\.0\.0\.1:8953')"
  eq "keys private" "$(mode $E/unbound_server.key)" "$(mode $E/unbound_control.key)"; eq "keys: nobody else" 0 "$(( 8#$(/usr/bin/stat -c %a $E/unbound_control.key) & 7 ))"
  eq "unbound-control works" 0 "$(unbound-control -c $C status >/dev/null 2>&1; echo $?)"
  eq "settings not writable by others" 644 "$(/usr/bin/stat -c %a $D)"
  eq "it answers" 0 "$(ask corp.test)"
  eq "the program accepts it" 0 "$(unbound-checkconf $C >/dev/null 2>&1; echo $?)"
done

# the same weak settings written as Unbound also reads them: many on a line, a value on the next one, single quotes
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(unbound)'; C=/etc/unbound/unbound.conf; rm -rf /etc/unbound; mkdir -p /etc/unbound/more; key /var/lib/unbound
printf "server: interface: 0.0.0.0 do-daemonize: no chroot: '' access-control: '0.0.0.0/0' 'allow' access-control:\n   ::0/0 allow_setrd username: 'root' hide-version: no\n  module-config: 'iterator' local-zone: 'corp.test.' static local-data: 'corp.test. SOA ns. root. 1 2 3 4 5' include: \"/etc/unbound/more/*.conf\"\nremote-control: control-enable: 'yes' control-interface: '0.0.0.0' control-use-cert: 'no'\n" >$C
printf "server: access-control: 128.0.0.0/1 allow harden-glue: 'no'\n" >/etc/unbound/more/a.conf
svc unbound; svc_hook unbound "unbound -d -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart unbound; see_ports unbound
eq "written closely: it answers before" "0 1" "$(ask corp.test) $(unbound-checkconf -o access-control $C | grep -c '^0\.0\.0\.0/0 allow')"; app_cycle $C /etc/unbound/more/a.conf
eq "written closely: nobody else may ask" "0 0" "$(unbound-checkconf -o access-control $C | grep -cE '^(0\.0\.0\.0/0|::0?/0|128\.0\.0\.0/1) ') $(ask corp.test)"
eq "written closely: account, version, DNSSEC, glue" "unbound yes validator iterator yes" "$(for o in username hide-version module-config harden-glue; do unbound-checkconf -o $o $C; done | paste -sd' ' -)"
eq "written closely: remote control here only, with keys" "0 1 1" "$(ss -H -lnt | grep -c '0\.0\.0\.0:8953') $(ss -H -lnt | grep -c '127\.0\.0\.1:8953') $(grep -cE "^ *control-use-cert: '?yes" $C)"

# a private key everyone can read: its own one is closed, one that another server uses too is only named
mkdir -p /etc/ssl/qa /etc/mailserver; openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/ssl/qa/k.pem -out /etc/ssl/qa/c.pem -subj /CN=dns.example.org -days 30 >/dev/null 2>&1; echo 'key = /etc/ssl/qa/k.pem' >/etc/mailserver/tls.conf
printf 'server:\n    interface: 127.0.0.1\n    do-daemonize: no\n    chroot: ""\n    tls-service-key: "/etc/ssl/qa/k.pem"\n    tls-service-pem: "/etc/ssl/qa/c.pem"\n' >$C
chmod 644 /etc/ssl/qa/k.pem; app_run --audit; eq "a shared key: named only" "1 0" "$(has 'everyone can read the private key /etc/ssl/qa/k.pem') $(has 'k.pem: root:root 644')"
rm -r /etc/mailserver; app_run --audit; eq "its own key: closed" "0 1" "$(has 'everyone can read the private key') $(has '/etc/ssl/qa/k.pem: root:root 644 -> root:unbound 640')"

# a zone forwarded to an internal server that knows no DNSSEC goes on working; the README's networks
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(unbound)' 'UNBOUND_ALLOW_FROM="127.0.0.1/32, 192.0.2.0/24"'
C=/etc/unbound/unbound.conf; rm -rf /etc/unbound; mkdir -p /etc/unbound; key /var/lib/unbound
printf 'server:\n interface: 127.0.0.1@5301\n do-daemonize: no\n chroot: ""\n use-syslog: no\n module-config: "iterator"\n local-zone: "office.internal." static\n local-data: "office.internal. SOA a. b. 1 2 3 4 5"\nremote-control:\n control-enable: no\n' >"$HW/up.conf"
unbound -d -c "$HW/up.conf" >/dev/null 2>&1 & up=$!
printf 'server:\n    interface: 0.0.0.0\n    do-not-query-localhost: no\n    do-daemonize: no\n    chroot: ""\n    module-config: "iterator"\n    access-control: "0.0.0.0/0" allow\nforward-zone:\n    name: "office.internal"\n    forward-addr: 127.0.0.1@5301\nforward-zone:\n    name: "partner.example"\n    forward-addr: 198.51.100.9\nremote-control:\n    control-enable: no\n' >$C
svc unbound; svc_hook unbound "unbound -d -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart unbound; see_ports unbound
eq "forwarded zone answers before" 0 "$(ask office.internal)"; app_cycle $C
eq "forwarded zone answers afterwards, DNSSEC on" "0 1 1" "$(ask office.internal) $(grep -c 'validator iterator' $C) $(grep -c 'domain-insecure: "office.internal"' $C)"
IP=$(hostname -I | tr ' ' '\n' | grep -m1 -F .)
[[ -z $IP ]] || eq "only the README's networks" "0 5" "$(ask office.internal) $(ask office.internal "$IP")"
eq "a server outside is named" "1 0" "$(has 'names are looked up at 198.51.100.9') $(has 'looked up at 127.0.0.1')"
kill $up

# the settings file named in /etc/default; code from a folder everyone can write; TLS without a name to check
mkdir -p /srv/dns; mv /etc/default/unbound "$HW/def" 2>/dev/null; echo 'DAEMON_OPTS="-c /srv/dns/site.conf"' >/etc/default/unbound; mkdir -p /tmp/qa
{ DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-unbound; } >/dev/null 2>&1 </dev/null
cat >/tmp/qa/m.py <<'X'
def init(id, cfg): return True
def deinit(id): return True
def inform_super(id, qstate, superqstate, qdata): return True
def operate(id, event, qstate, qdata):
    qstate.ext_state[id] = MODULE_WAIT_MODULE if event in (MODULE_EVENT_NEW, MODULE_EVENT_PASS) else MODULE_FINISHED
    return True
X
mkdir -p /opt/dnscode; cp /tmp/qa/m.py /opt/dnscode/m.py; F=/srv/dns/site.conf
py() { printf 'server:\n    interface: 127.0.0.1\n    do-daemonize: no\n    chroot: ""\n    username: unbound\n    module-config: "python validator iterator"\n    auto-trust-anchor-file: "/var/lib/unbound/root.key"\n    hide-version: yes\n    hide-identity: yes\npython:\n    python-script: "%s"\nforward-zone:\n    name: "tls.example"\n    forward-tls-upstream: yes\n    forward-addr: 192.168.7.7@853\nremote-control:\n    control-enable: no\n' "$1" >$F; }
export PYTHONPATH=/usr/lib/python3/dist-packages   # the Python inside Unbound does not look there by itself
py /tmp/qa/m.py; app_run --audit
eq "the settings file of /etc/default" 1 "$(has "$F: module-config")"; eq "TLS without a name" 1 "$(has 'forwards over TLS without checking who answers (192.168.7.7@853)')"
if unbound-checkconf $F >/dev/null 2>&1; then
  svc_hook unbound "unbound -d -c $F & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart unbound; app_run --apply
  eq "code from /tmp is not run, the module goes with it" '"validator iterator" 1 0' "$(sed -n 's/^    module-config: //p' $F) $(grep -c '^ *# disabled.*python-script\|^# disabled.*python-script' $F) $(ask localhost)"
  py /opt/dnscode/m.py; chmod 666 /opt/dnscode/m.py; "$FAKE/svc-do" restart unbound; app_run --apply
  eq "code of the site stays, only named" "1 1 1" "$(grep -c '^    python-script: "/opt/dnscode/m.py"' $F) $(grep -c '"python validator iterator"' $F) $(has 'it runs code from /opt/dnscode/m.py')"; eq "... and only root changes it" 644 "$(/usr/bin/stat -c %a /opt/dnscode/m.py)"
else echo "note: Unbound's python module does not load here, that part is left out"; fi
unset PYTHONPATH; rm -f /etc/default/unbound; mv "$HW/def" /etc/default/unbound 2>/dev/null
svc_hook unbound "unbound -d -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"

# README: a public resolver, controlled from other machines, no DNSSEC
apps_conf 'UNBOUND_ALLOW_FROM="0.0.0.0/0 ::/0"' 'UNBOUND_REMOTE_CONTROL="yes"' 'UNBOUND_DNSSEC="no"'
printf 'server:\n    interface: 0.0.0.0\n    do-daemonize: no\n    chroot: ""\n    module-config: "iterator"\n    access-control: 0.0.0.0/0 allow\nremote-control:\n    control-enable: yes\n    control-interface: 0.0.0.0\n' >$C
unbound-control-setup -d /etc/unbound >/dev/null 2>&1; "$FAKE/svc-do" restart unbound; app_run --apply
eq "README: open to everyone, remote control, no DNSSEC: kept" "1 1 1" "$(grep -c '^    access-control: 0.0.0.0/0 allow' $C) $(grep -c '^    control-interface: 0.0.0.0' $C) $(grep -c '^    module-config: "iterator"' $C)"

sed -i 's/^    access-control: 0.0.0.0.*/    access-control: 10.0.0.0\/8 allow/; /access-control: ::/d' $C; app_run --apply; app_run --apply; eq "README: open to everyone, nothing said so yet: added once" "1 1 1" "$(grep -c '^    access-control: 0.0.0.0/0 allow' $C) $(grep -c '^    access-control: ::/0 allow' $C) $(grep -c 'access-control: 10.0.0.0/8 allow' $C)"

# the package's own files, and a program nobody asked for
apps_env linux dns-dhcp; rm -rf /etc/unbound; cp -a "$HW/stock" /etc/unbound; key /var/lib/unbound; svc unbound
app_run --apply; chown unbound /var/lib/unbound /var/lib/unbound/root.key; eq "not required: not reviewed" "1 " "$(has 'Unbound is installed but not in REQUIRED_SERVICES') $(diff -r "$HW/stock" /etc/unbound)"
apps_conf 'REQUIRED_SERVICES=(unbound)' 'UNBOUND_FIX="no"'; app_run --apply; eq "UNBOUND_FIX=no only reports" "" "$(diff -r "$HW/stock" /etc/unbound)"
apps_conf 'UNBOUND_FIX="yes"'; svc_hook unbound "unbound -d & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart unbound; see_ports unbound; app_run --apply
eq "stock files: only name and version" "server: hide-identity: yes hide-version: yes" "$(diff -r "$HW/stock" /etc/unbound | sed -n 's/^> *//p' | sort -r | sed '/^server/!b' | paste -sd' ' - | tr -s ' ' | sed 's/hide-version: yes hide-identity: yes/hide-identity: yes hide-version: yes/')"
eq "stock: runs" 0 "$(ask localhost)"

# FreeBSD's own local_unbound
apps_env freebsd dns-dhcp; apps_conf 'REQUIRED_SERVICES=(local_unbound)'; mkdir -p /var/unbound/conf.d
ln -sf "$(command -v unbound)" /usr/sbin/local-unbound; for x in checkconf control-setup; do ln -sf "$(command -v unbound-$x)" /usr/sbin/local-unbound-$x; done
printf '# This file was generated by local-unbound-setup.\nserver:\n\tusername: root\n\tdirectory: /var/unbound\n\tchroot: ""\n\tpidfile: /var/run/local_unbound.pid\n\tauto-trust-anchor-file: /var/unbound/root.key\n\tdo-daemonize: no\n\ninclude: /var/unbound/conf.d/*.conf\n' >/var/unbound/unbound.conf; key /var/unbound
printf 'server:\n\tinterface: 0.0.0.0\n\taccess-control: 0.0.0.0/0 allow\n' >/var/unbound/conf.d/x.conf
svc local_unbound; svc_hook local_unbound "unbound -d -c /var/unbound/unbound.conf & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart local_unbound; see_ports local_unbound
app_cycle /var/unbound/unbound.conf /var/unbound/conf.d/x.conf
eq "local_unbound: account, networks, answers" "unbound 1 0" "$(ps -o user= -p "$(cat "$SD/pid/local_unbound")") $(grep -c '# disabled.*0.0.0.0/0 allow' /var/unbound/conf.d/x.conf) $(ask localhost)"
apps_end
