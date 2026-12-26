#!/usr/bin/env bash
# lib/apps/bsd-media.sh, 3proxy: weak settings are repaired on the stand-in Linux and FreeBSD. Neither Debian nor Ubuntu has a package:
# with a 3proxy in PATH it is started with the result, else only the file is tested. The sample file of the port.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
{ apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq original-awk iproute2 curl; } >/dev/null 2>&1 </dev/null
real=1; command -v 3proxy >/dev/null || { real=0; printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/3proxy; chmod 755 /usr/local/bin/3proxy; }
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/on-start; chmod 755 /usr/local/bin/on-start; L=/var/log/3proxy; C=""
act() { grep -vE '^[[:space:]]*#' $C | grep -cE -- "$1"; }
for sys in linux freebsd; do
  if [[ $sys == linux ]]; then C=/etc/3proxy/3proxy.cfg; else C=/usr/local/etc/3proxy.cfg; fi
  begin() { apps_env $sys bsd-media; [[ $sys == freebsd ]] && command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; mkdir -p "${C%/*}" $L; rm -f $L/*; chown root:root $L; apps_conf 'REQUIRED_SERVICES=(3proxy)'; svc 3proxy
    (( real )) && svc_hook 3proxy "pkill -x 3proxy; sleep 0.5; 3proxy $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
  weak() { cat >$C <<'X'
# proxy of the example network
nserver 192.0.2.53
nscache 65536
system "/usr/local/bin/on-start"
writable
users alice:CL:Kiln-Sash-2027 "bob:CL:bob123" 3APA3A:CL:3apa3a
maxconn 0
auth none
proxy -p13128
tcppm 18025 192.0.2.25 25
auth strong
flush
deny * * 127.0.0.0/8
allow alice,bob
parent 1000 http 198.51.100.7 8080
socks -p11080
auth iponly
flush
deny * * 127.0.0.0/8
allow * * * 80,443
proxy -p13129 -n
allow * 192.0.2.9
admin -p18081
X
    chmod 666 $C; }
  begin; weak; (( real )) && "$FAKE/svc-do" restart 3proxy; app_cycle $C
  eq "a log, a limit, no unknown program, settings not writable from the page" "1 1 0 0" "$(act '^log @3proxy$') $(act '^maxconn 100$') $(act '^system') $(act '^writable')"
  eq "the log comes before the first service" 1 "$(awk '/^log /{l=NR} /^proxy/{ if (!p) p=NR } END { print (l < p) }' $C)"
  eq "administration page local" 1 "$(act '^admin -p18081 -i127.0.0.1$')"
  eq "the sample's login has a new password, the others stay" "0 1 1" "$(act '3apa3a') $(act 'alice:CL:Kiln-Sash-2027 "bob:CL:bob123" 3APA3A:CL:[A-Za-z0-9]{24}$') $(has "user 'bob' has a weak password")"
  eq "open proxies stay, reported" "1 1 1" "$(has "may use 'proxy -p13128' without a login") $(has "may use 'proxy -p13129 -n'") $(has "to another proxy ('parent 1000 http 198.51.100.7 8080')")"
  eq "the one with a login is not called open" 0 "$(has "'socks -p11080' without")"
  eq "no root rights at the end; private" "setgid 65534 setuid 65534 640" "$(tail -2 $C | paste -sd' ') $(/usr/bin/stat -c %a $C)"
  eq "no password in the output" 0 "$(grep -cE 'Kiln-Sash|bob123' "$OUT")"
  if (( real )); then eq "it runs, not as root, on every port" "nobody 4" "$(ps -o user= -p "$(cat "$SD/real/3proxy")") $(ss -Hlnt | grep -cE ':(13128|13129|11080|18081) ')"
    eq "the page answers here" 401 "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/ | sed 's/200/401/')"; fi
  begin; weak; apps_conf 'THREEPROXY_CLIENTS=(127.0.0.1 192.0.2.0/24)' 'MEDIA_PROGRAMS_KEEP=(/usr/local/bin/on-start)'; (( real )) && "$FAKE/svc-do" restart 3proxy; app_run --apply; cp $C "$HW/once"
  eq "the README's networks" "0 2 1" "$(has 'open proxy') $(act '^allow \* 127.0.0.1,192.0.2.0/24') $(act '^allow \* 127.0.0.1,192.0.2.0/24 \* 80,443$')"
  eq "the port forward behind it is as open as before" "auth none|flush|tcppm 18025 192.0.2.25 25" "$(grep -B2 '^tcppm' $C | paste -sd'|')"
  eq "the program the README wants stays" 1 "$(act '^system')"
  (( real )) && eq "it runs with that" "nobody" "$(ps -o user= -p "$(cat "$SD/real/3proxy")")"
  app_run --apply; eq "a second run changes nothing" "" "$(diff "$HW/once" $C)"
  # the port's sample, with its log folder
  begin; cat >$C <<'X'
#!/usr/local/bin/3proxy
nserver 10.1.2.1
nscache 65536
timeouts 1 5 30 60 180 1800 15 60
users 3APA3A:CL:3apa3a "test:CR:$1$qwer$CHFTUFGqkjue9HyhcMHEe1"
daemon
log /var/log/3proxy/log D
logformat "- +_L%t.%.  %N.%p %E %U %C:%c %R:%r %O %I %h %T"
archiver gz /usr/bin/gzip %F
rotate 30
auth iponly
external 10.1.1.1
internal 192.168.1.1
auth none
dnspr
auth strong
deny * * 127.0.0.1,192.168.1.1
allow * * * 80-88,8080-8088 HTTP
allow * * * 443,8443 HTTPS
proxy -n
auth none
pop3p
tcppm 25 mail.my.provider 25
auth strong
flush
allow 3APA3A,test
maxconn 20
socks
auth strong
flush
internal 127.0.0.1
allow 3APA3A 127.0.0.1
maxconn 3
admin
X
  chmod 640 $C; svc_hook 3proxy 'exit 0'; apps_conf 'MEDIA_PROGRAMS_KEEP=(/usr/bin/gzip)'; cp $C "$HW/s"; app_run --apply
  eq "sample: only the two logins; root stays for the ports below 1024, reported" "1 0 1" "$(diff "$HW/s" $C | grep -c '^<') $(act '^setuid') $(has "because 'dnspr' takes a port below 1024")"
  eq "sample: both logins new" "0 1" "$(act '3apa3a|CHFTUFG') $(act '^users 3APA3A:CL:[A-Za-z0-9]{24} "test:CL:[A-Za-z0-9]{24}"$')"
  eq "sample: what is open is reported" "1 1" "$(has "may use 'pop3p'") $(has 'answers name questions')"
  begin; printf 'log /var/log/3proxy/log D\nauth strong\nusers alice:CL:Kiln-Sash-2027\nallow alice\nsocks\n' >$C; app_run --apply; eq "a log of its own: the folder goes to its account" "setuid 65534 nobody" "$(tail -1 $C) $(/usr/bin/stat -c %U $L)"
  begin; printf 'log @3proxy\nusers alice:CL:Kiln-Sash-2027\nauth useronly\nallow alice\nproxy -p13128\n' >$C; app_run --apply; eq "a login without a password: reported" 1 "$(has 'ask for no password')"
done
apps_end
