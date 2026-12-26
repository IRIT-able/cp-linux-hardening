#!/usr/bin/env bash
# lib/apps/web-proxy.sh, HAProxy's settings files with the real program on a stand-in FreeBSD: the file it starts with is
# the one it hardens, a second -f file from outside its own folder is no longer used (HAPROXY_EXTRA_CONF keeps one), the
# admin socket on a TCP port goes to this machine, and with HAPROXY_NETWORKS and HAPROXY_STATS_PAGE the README's limits:
# backend servers outside those networks and an allow rule ahead of a deny go, and so does the statistics page.
# freebsd/40-firewall.sh leaves the admin socket's port out of pf.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need haproxy haproxy curl
id haproxy >/dev/null 2>&1 || useradd -r haproxy
ports_of() { _stand_in sockstat "echo USER COMMAND PID FD PROTO LOCAL FOREIGN; /usr/bin/ss -H -lnt 2>/dev/null | awk -v p=\$(cat $SD/pid/$1) '{ print \"root x\", p, \"3 tcp4\", \$4, \"*:*\" }'"; }
line() { grep -E "^[[:space:]]*$1" "$2" | sed -E 's/^[[:space:]]+//'; }
C=/usr/local/etc/haproxy.conf; X=/var/tmp/.relay/extra.cfg; R=/etc/rc.conf.d/haproxy
setup() {
  mkdir -p /usr/local/etc /etc/rc.conf.d "${X%/*}"
  cat >$C <<'X'
global
    user haproxy
    group haproxy
    log 127.0.0.1 local0
    stats socket ipv4@0.0.0.0:9999 level admin
defaults
    mode http
    log global
    option httplog
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend shop
    bind :8080
    acl deskrange src 10.20.30.0/24
    http-request allow if { path_beg /ops-panel }
    http-request deny if { path_beg /ops-panel } !deskrange
    stats uri /lb-stats
    default_backend web
backend web
    server one 10.20.30.21:8081 check
    server two 10.20.30.22:8081 check
    server copy 192.0.2.64:80
X
  chmod 666 $C
  printf 'listen side\n    bind 127.0.0.1:2222\n    mode tcp\n    timeout client 1h\n    timeout server 1h\n    timeout connect 5s\n    server out 192.0.2.188:22\n' >$X
  printf 'haproxy_enable="YES"\n' >/etc/rc.conf
  printf 'haproxy_flags="-q -f %s -f %s -p /var/run/haproxy.pid"\n' $C $X >$R
}
start() { svc haproxy; svc_hook haproxy ". $R; haproxy -db \$haproxy_flags & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!"; ports_of haproxy; "$FAKE/svc-do" restart haproxy; }

# ---- options at their defaults
apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)'; setup; start
eq "before: it listens on the relay port and the socket port" "2 1" "$(ss -H -lnt | grep -cE ':(2222|9999) ') $(ss -H -lnt | grep -c '0.0.0.0:9999 ')"
x=$(cat $X); app_cycle $C $R
eq "the second file is no longer started" 0 "$(grep -c "$X" $R)"
eq "... its own file still is" 1 "$(grep -c -- "-f $C" $R)"
eq "the second file itself stays (it is evidence)" "$x" "$(cat $X)"
eq "the admin socket is on this machine" "stats socket 127.0.0.1:9999 level admin" "$(line 'stats socket' $C)"
eq "its own file is the one hardened: only root changes it" "644" "$(stat -c %a $C)"
eq "the relay port is gone, the shop still answers" "0 1" "$(ss -H -lnt | grep -c ':2222 ') $(ss -H -lnt | grep -c ':8080 ')"
eq "without networks: the outside server and the allow rule are only named" "1 1 1 1" \
  "$(has 'sends requests to 192.0.2.64') $(has "an 'http-request allow'") $(grep -c '^ *server copy 192.0.2.64:80' $C) $(grep -c '^ *http-request allow if { path_beg /ops-panel }' $C)"
eq "the second file is named" 1 "$(has "a second settings file, $X")"
eq "haproxy accepts it" 0 "$(haproxy -c -q -f $C >/dev/null 2>&1; echo $?)"

# ---- the README's networks and no statistics page
apps_stop; apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)' 'HAPROXY_NETWORKS="10.20.30.0/24"' 'HAPROXY_STATS_PAGE="no"'; setup; start
app_cycle $C $R
eq "outside server and the allow rule ahead of the deny are out; the company's servers and the deny stay" "0 2 0 1" \
  "$(grep -c '^ *server copy' $C) $(grep -c '^ *server \(one\|two\) ' $C) $(grep -c '^ *http-request allow' $C) $(grep -c '^ *http-request deny' $C)"
eq "no statistics page, the admin socket line stays" "0 1" "$(grep -c '^ *stats uri' $C) $(grep -c '^ *stats socket' $C)"
eq "haproxy accepts it" 0 "$(haproxy -c -q -f $C >/dev/null 2>&1; echo $?)"

# ---- HAPROXY_EXTRA_CONF keeps a second file the README names; one in its own folder is kept without it
apps_stop; apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)' "HAPROXY_EXTRA_CONF=\"$X\""; setup; start
app_run --apply; eq "a named second file stays" "1 1" "$(grep -c "$X" $R) $(ss -H -lnt | grep -c ':2222 ')"
# ---- a second file listening on a port the firewall settings let in stays, hardened and named
apps_stop; apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)' 'FW_ALLOW=("2222/tcp")'; setup; chmod 666 $X; start
app_run --apply; eq "a second file on an allowed port stays and still listens" "1 1" "$(grep -c "$X" $R) $(ss -H -lnt | grep -c ':2222 ')"
eq "... it is hardened like its own: only root changes it, its outside server is named" "644 1" "$(stat -c %a $X) $(has 'sends requests to 192.0.2.188')"
eq "... and named with the way to decide" 1 "$(has "a second settings file, $X, which listens on port 2222 that the firewall settings let in - kept and hardened like its own; name it in HAPROXY_EXTRA_CONF")"
apps_stop; apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)'; setup; mkdir -p /usr/local/etc/haproxy; mv $X /usr/local/etc/haproxy/side.cfg
sed -i "s|$X|/usr/local/etc/haproxy/side.cfg|" $R; start
app_run --apply; eq "a second file in its own folder stays" "1 1" "$(grep -c 'side.cfg' $R) $(ss -H -lnt | grep -c ':2222 ')"
apps_stop; rm -rf /usr/local/etc/haproxy

# ---- freebsd/40-firewall.sh: the socket's port is not let in
if [[ -f $REPO/freebsd/40-firewall.sh ]]; then
  eval "$(sed -n '/^haproxy_socket_ports() {/,/^}/p' "$REPO/freebsd/40-firewall.sh")"
  rc_get() { (. $R 2>/dev/null; . /etc/rc.conf 2>/dev/null; eval "printf '%s' \"\${$1:-}\""); }
  setup; eq "firewall: the socket's port" "9999 " "$(haproxy_socket_ports)"
  sed -i 's/0.0.0.0:9999/127.0.0.1:9999/' $C; eq "firewall: a local socket has none" "" "$(haproxy_socket_ports)"
fi
apps_end
