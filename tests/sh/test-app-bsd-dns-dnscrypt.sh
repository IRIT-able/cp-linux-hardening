#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, dnscrypt-proxy on Linux and as FreeBSD's port has it (/usr/local/etc/dnscrypt-proxy/dnscrypt-proxy.toml,
# account _dnscrypt-proxy, dnscrypt_proxy_* in rc.conf). Ubuntu 22.04 has a package of 2.0: there the real program checks the
# result and starts with it. The status page came with 2.1 and is only read back; Debian 12 has no package, so a stand-in is used.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
if ! command -v dnscrypt-proxy >/dev/null; then apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnscrypt-proxy >/dev/null 2>&1 </dev/null; hash -r; fi
real=0; command -v dnscrypt-proxy >/dev/null && real=1
(( real )) || { mkdir -p /usr/local/bin; printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/dnscrypt-proxy; chmod 755 /usr/local/bin/dnscrypt-proxy; }
id _dnscrypt-proxy >/dev/null 2>&1 || useradd -r _dnscrypt-proxy
U=/etc/systemd/system/dnscrypt-proxy.service.d; A="'127.0.0.1:5353'"
start() { svc dnscrypt-proxy; (( real )) && svc_hook dnscrypt-proxy "u=_dnscrypt-proxy; grep -qs '^User=root' $U/*.conf && [[ $sys == linux ]] && u=root; grep -qs 'suexec=.YES' /etc/rc.conf && [[ $sys == freebsd ]] && u=root; runuser -u \$u -- dnscrypt-proxy -config $C & sleep 1; pgrep -n dnscrypt-proxy >\$PIDFILE; kill -0 \$(cat \$PIDFILE)"; "$FAKE/svc-do" restart dnscrypt-proxy; }
run_as() { (( real )) && ps -o user:20= -p "$(cat "$SD/pid/dnscrypt-proxy")" || echo _dnscrypt-proxy; }
fresh() { # system
  sys=$1; apps_env $sys bsd-dns; apps_conf 'REQUIRED_SERVICES=(dnscrypt-proxy)'; rm -rf $U
  E=/etc/dnscrypt-proxy; [[ $sys == freebsd ]] && E=/usr/local/etc/dnscrypt-proxy; C=$E/dnscrypt-proxy.toml; rm -rf "${E:?}" /var/log/dnscrypt-proxy /var/cache/dnscrypt-proxy; mkdir -p $E /var/log/dnscrypt-proxy /var/cache/dnscrypt-proxy
  chown _dnscrypt-proxy $E /var/log/dnscrypt-proxy /var/cache/dnscrypt-proxy; printf 'dnscrypt_proxy_enable="YES"\n' >/etc/rc.conf; }

for s in linux freebsd; do
  fresh $s
  cat >$C <<X
# names, asked in private
listen_addresses = ['127.0.0.1:5353', '192.0.2.1:5353']
server_names = ['room']
max_clients = 250
user_name = 'root'
log_level = 6
log_file = '/dev/null'
log_files_max_size = 0
offline_mode = false
forwarding_rules = 'forward.txt'
cloaking_rules = 'cloak.txt'

[query_log]
  file = '/var/log/dnscrypt-proxy/query.log'

[sources]
[static]
  [static.'room']
  stamp = 'sdns://AQcAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA'
X
  sed -i "s/, '192.0.2.1:5353'//" $C; (( real )) || printf '[monitoring_ui]\nenabled = true\nlisten_address = "0.0.0.0:8080"\nusername = ""\npassword = "changeme"\n' >>$C
  printf '# rules\ncorp.test 192.168.4.2\nbank.example.org 203.0.113.66:53\n' >$E/forward.txt; printf 'www.example.org 192.168.4.80\n' >$E/cloak.txt; chmod 666 $C $E/*.txt; chmod 777 $E /var/log/dnscrypt-proxy
  : >/var/log/dnscrypt-proxy/query.log; chown root /var/log/dnscrypt-proxy/query.log
  if [[ $sys == linux ]]; then mkdir -p $U; printf '[Service]\nUser=root\n' >$U/x.conf; else printf 'dnscrypt_proxy_suexec="YES"\n' >>/etc/rc.conf; fi
  start; app_cycle $C $E/forward.txt $U/x.conf /etc/rc.conf
  eq "log" "2 10 1 0" "$(app_v log_level $C) $(app_v log_files_max_size $C) $(grep -c '^# disabled by cp scripts: log_file ' $C) $(grep -c '^user_name' $C)"
  eq "syslog on FreeBSD, where its output is thrown away" "$([[ $sys == linux ]] || echo true)" "$(app_v use_syslog $C)"
  if [[ $sys == linux ]]; then eq "unit" 0 "$(cat $U/*.conf | grep -c '^User=root')"; else eq "rc.conf" 1 "$(grep -c '^dnscrypt_proxy_suexec="NO"' /etc/rc.conf)"; fi
  eq "its account, its files" "_dnscrypt-proxy _dnscrypt-proxy" "$(run_as) $(/usr/bin/stat -c %U /var/log/dnscrypt-proxy/query.log)"
  eq "modes" "644 755 750" "$(/usr/bin/stat -c %a $E/forward.txt) $(/usr/bin/stat -c %a $E) $(/usr/bin/stat -c %a /var/log/dnscrypt-proxy)"
  eq "named: an outside forward, a server by hand; not the inside ones" "1 1 0 0" "$(has 'sends bank.example.org to 203.0.113.66') $(has 'is a server written into the settings by hand') $(has 'sends corp.test') $(has 'sends www.example.org')"
  eq "addresses stay" "[$A]" "$(app_v listen_addresses $C)"
  if (( real )); then eq "the program accepts it" 0 "$(runuser -u _dnscrypt-proxy -- dnscrypt-proxy -config $C -check >/dev/null 2>&1; echo $?)"; eq "settings" 644 "$(/usr/bin/stat -c %a $C)"
  else
    eq "status page: here only, with a login" '"127.0.0.1:8080" "admin" 26 0' "$(app_v listen_address $C) $(app_v username $C) $(app_v password $C | tr -d '\n' | wc -c) $(grep -c changeme $C)"
    eq "the new password is kept for the player and not shown" "1 0" "$(grep -cF "dnscrypt-proxy-ui:$(app_v password $C | tr -d '"')" "$HW/state/cp-state/generated-passwords.txt") $(cat "$OUT" "$LOG" | grep -cF "$(app_v password $C | tr -d '"')")"
    eq "settings private" 640 "$(/usr/bin/stat -c %a $C)"
  fi
done

# the README's password with signs TOML gives a meaning to
fresh freebsd; printf "listen_addresses = ['127.0.0.1:5353']\nuse_syslog = true\n[monitoring_ui]\nenabled = true\nlisten_address = '127.0.0.1:8080'\nusername = 'admin'\npassword = ''\n" >$C; svc dnscrypt-proxy; mv $C "$HW/k"
if ! (( real )); then mv "$HW/k" $C; apps_conf "DNSCRYPT_UI_PASSWORD='Wald\"See\\Berg/7&x#1'"; app_cycle $C; eq "signs in the password" '"Wald\"See\\Berg/7&x#1"' "$(sed -n 's/^password = //p' $C)"; fi

# root for port 53 without the kernel module that lets others open it: named, left running
fresh freebsd; printf "listen_addresses = ['0.0.0.0:53']\nuse_syslog = true\n" >$C; printf 'dnscrypt_proxy_suexec="YES"\n' >>/etc/rc.conf; svc dnscrypt-proxy; cp /etc/rc.conf "$HW/rc"
app_run --apply; eq "port 53 as root stays, named" " 1 1" "$(diff "$HW/rc" /etc/rc.conf) $(has 'dnscrypt_proxy_mac_portacl_enable') $(has 'answers other machines')"
# the port's sample: a log is all it lacks
fresh freebsd; cat >$C <<'X'
listen_addresses = ['127.0.0.1:5353']
max_clients = 250
require_dnssec = false
require_nolog = true
require_nofilter = true
# log_level = 2
# log_file = 'dnscrypt-proxy.log'
# use_syslog = true
log_files_max_size = 10
[query_log]
format = 'tsv'
[sources]
[sources.public-resolvers]
urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md', 'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md']
cache_file = 'public-resolvers.md'
minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
refresh_delay = 73
prefix = ''
X
cp $C "$HW/s"; svc dnscrypt-proxy; app_cycle $C; eq "the sample gets a log" "> use_syslog = true" "$(diff "$HW/s" $C | grep '^[<>]')"; eq "... and nothing to report" 0 "$(grep -c 'REPORT.*dnscrypt' "$OUT")"
apps_end
