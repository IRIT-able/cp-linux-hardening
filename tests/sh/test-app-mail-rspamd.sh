#!/usr/bin/env bash
# lib/apps/mail.sh, Rspamd with the real program: a web page that everyone may administer, no log and root as the account are
# repaired on a stand-in Linux and a stand-in FreeBSD; Rspamd starts, still listens, and asks other machines for a password.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30   # seconds; a busy machine starts the real program slowly
apps_need rspamd rspamd curl; cp -a /etc/rspamd "$HW/rspamd"; id rspamd >/dev/null 2>&1 || useradd -r rspamd
IP=$(hostname -I | cut -d' ' -f1)
login() { curl -s -m 8 "http://$1:${3:-11334}/auth$([[ -n ${2:-} ]] && echo "?password=$2")" | grep -c '"auth":"ok"'; }   # ADDRESS [PASSWORD [PORT]]

for sys in linux freebsd; do
  apps_env $sys mail; rm -rf /etc/rspamd; cp -a "$HW/rspamd" /etc/rspamd; R=/etc/rspamd A=_rspamd
  if [[ $sys == freebsd ]]; then R=/usr/local/etc/rspamd A=rspamd; mkdir -p /usr/local/etc; ln -sfn /etc/rspamd $R; fi   # the program only knows Debian's folder
  apps_conf 'REQUIRED_SERVICES=(rspamd)'; O=$R/local.d
  printf '# ours\nbind_socket = "*:11334";\nsecure_ip = ["0.0.0.0/0", "192.0.2.0/24"];\npassword = "";\nenable_password = "admin123";\n' >$O/worker-controller.inc
  printf 'local_addrs = [ "0.0.0.0/0", "::/0", "192.0.2.0/24" ];\ncontrol_socket = "$DBDIR/rspamd.sock mode=0666";\n' >$O/options.inc
  printf 'reject = 999;\n' >$O/actions.conf
  printf 'level = "silent";\n' >$O/logging.inc; printf 'servers = "127.0.0.1";\npassword = "hidden-word-77";\n' >$O/redis.conf
  printf 'password = "xxx";\n' >$O/antivirus.conf.example; chmod 644 $O/antivirus.conf.example
  printf 'enabled = false;\n' >$O/dkim.conf
  printf 'worker "fuzzy" {\n  bind_socket = "127.0.0.1:11335";\n  count = -1;\n  allow_update = [\n    "192.0.2.5",\n    "0.0.0.0/0"\n  ];\n}\n' >$R/rspamd.conf.local
  printf 'os.execute("true")\n' >$R/rspamd.local.lua; chmod 666 $O/options.inc; mkdir -p /var/lib/rspamd/dkim /run/rspamd; echo key >/var/lib/rspamd/dkim/x.key; chmod 644 /var/lib/rspamd/dkim/x.key
  chown -R $A /var/lib/rspamd /var/log/rspamd; chown root /var/lib/rspamd /var/log/rspamd /run/rspamd
  # FreeBSD's data folder; the program only knows Debian's
  [[ $sys == freebsd ]] && { rm -rf /var/db/rspamd; mkdir -p /var/db; mv /var/lib/rspamd /var/db/rspamd; ln -s /var/db/rspamd /var/lib/rspamd; }
  if [[ $sys == linux ]]; then mkdir -p /etc/systemd/system/rspamd.service.d; printf '[Service]\nUser=root\nExecStart=\nExecStart=/usr/bin/rspamd -c /etc/rspamd/rspamd.conf -f -i\n' >/etc/systemd/system/rspamd.service.d/override.conf
    RUN="u=\$(cat /lib/systemd/system/rspamd.service /etc/systemd/system/rspamd.service.d/*.conf | sed -n 's/^User=//p' | tail -1); chown \$u /run/rspamd; i=; grep -q ' -i' /etc/systemd/system/rspamd.service.d/override.conf && i=-i; setsid su -s /bin/sh \$u -c \"exec rspamd -c /etc/rspamd/rspamd.conf -f \$i\""
  else printf 'rspamd_enable="YES"\nrspamd_worker_user="root"\nrspamd_worker_group="wheel"\nrspamd_flags="-c /etc/rspamd/rspamd.conf --insecure"\n' >/etc/rc.conf; groupadd -f wheel
    RUN=". /etc/rc.conf; setsid rspamd \$rspamd_flags -f -u \$rspamd_worker_user -g \$rspamd_worker_group"; fi
  svc rspamd 11332 11333 11334   # in a container ss sees the ports of root's processes only
  svc_hook rspamd "for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':11334 ' || break; sleep 0.25; done; $RUN & echo \$! >\$PIDFILE; for i in \$(seq 160); do /usr/bin/ss -H -lnt | grep -q ':11334 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"; "$FAKE/svc-do" restart rspamd
  eq "the weak filter lets everyone administer it" 1 "$(login "$IP")"
  [[ $sys == freebsd ]] && touch /var/db/rspamd/written-by-root
  app_cycle $O/worker-controller.inc $O/options.inc $O/logging.inc $O/redis.conf $R/rspamd.conf.local $R/worker-controller.inc /etc/rc.conf /etc/systemd/system/rspamd.service.d/override.conf
  eq "only this machine without a password" 'secure_ip = ["127.0.0.1", "::1", "192.0.2.0/24"];' "$(grep '^secure_ip' $O/worker-controller.inc)"
  eq "own networks" 'local_addrs = [ "127.0.0.1", "::1", "127.0.0.1", "::1", "192.0.2.0/24" ];' "$(grep '^local_addrs' $O/options.inc)"
  eq "list over several lines" '"192.0.2.5", "127.0.0.1", "::1"' "$(grep -E '^ +"' $R/rspamd.conf.local | tr -d '\n' | sed 's/^ *//; s/  */ /g')"
  eq "control socket, log" "1 1" "$(grep -c 'mode=0600"' $O/options.inc) $(grep -c '^level = "info";' $O/logging.inc)"
  eq "secret files private, others not writable" "640 root:$(id -gn $A) 640 root:$(id -gn $A) 644 root:root" "$(mode $O/redis.conf) $(mode $O/worker-controller.inc) $(mode $O/options.inc)"
  eq "an example file is left alone" 644 "$(/usr/bin/stat -c %a $O/antivirus.conf.example)"
  eq "DKIM key private" 640 "$(/usr/bin/stat -c %a /var/lib/rspamd/dkim/x.key)"
  pw=$(sed -n 's/.*rspamd-web://p' "$HW/state/cp-state/generated-passwords.txt" | tail -1)
  eq "a new password instead of none, as a hash" "24 1" "${#pw} $(grep -c '^password = "\$2\$' $O/worker-controller.inc)"
  eq "not shown" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -cE "$pw|hidden-word|admin123")"
  eq "reported: weak second password, open page, commands" "1 1 1" "$(grep -c 'REPORT.*enable_password in .* is weak' "$OUT") $(grep -c 'REPORT.*web page and administration listens on \*:11334' "$OUT") $(grep -c 'REPORT.*rspamd.local.lua runs commands' "$OUT")"
  eq "reported and left: machines without a password, spam never refused" "1 1" "$(grep -c 'REPORT.*without a password: 192.0.2.0/24 (secure_ip in ' "$OUT") $(grep -c 'REPORT.*reject = 999' "$OUT")"
  eq "the page still listens, wants the password from others, not from here" "0 1 1" "$(login "$IP") $(login "$IP" "$pw") $(login 127.0.0.1)"
  eq "a check that is off is reported" 1 "$(grep -c 'REPORT.*the dkim check is switched off' "$OUT")"
  [[ $sys == freebsd ]] && eq "files written as root" rspamd "$(/usr/bin/stat -c %U /var/db/rspamd/written-by-root)"
  [[ $sys == freebsd ]] && eq "rc.conf" "rspamd rspamd" "$(app_v rspamd_worker_user /etc/rc.conf | tr -d '"') $(app_v rspamd_worker_group /etc/rc.conf | tr -d '"')"
  # on FreeBSD the main process stays root, as the port starts it
  eq "the processes that read mail run as the account" "$A" "$(ps -eo user:20,args | awk '/rspamd: (controller|normal|rspamd_proxy)/ { print $1 }' | sort -u | paste -sd' ' -)"
  eq "not started with -i" 0 "$(if [[ $sys == linux ]]; then sed '/^#/d' /etc/systemd/system/rspamd.service.d/*.conf; else sed '/^#/d' /etc/rc.conf; fi | grep -cE -- ' (-i|--insecure)')"
done

rm -f /var/lib/rspamd; mv /var/db/rspamd /var/lib/rspamd; chown -R _rspamd /var/lib/rspamd /var/log/rspamd

# the same settings written in the other ways the program accepts, and in a section of rspamd.conf.local
stock() { apps_stop; pkill -x rspamd; rm -rf /etc/rspamd /etc/systemd/system/rspamd.service.d; cp -a "$HW/rspamd" /etc/rspamd; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(rspamd)'; svc rspamd; O=/etc/rspamd/local.d; }
run() { # PASSWORD [PORT]...: the program as the service runs it; does somebody get in over the network without a password, and with this one
  mkdir -p /run/rspamd; chown _rspamd /run/rspamd; for i in $(seq 80); do /usr/bin/ss -H -lnt | grep -q ':11334 ' || break; sleep 0.25; done
  setsid su -s /bin/sh _rspamd -c 'exec rspamd -c /etc/rspamd/rspamd.conf -f -i' >/dev/null 2>&1 & for i in $(seq 160); do /usr/bin/ss -H -lnt | grep -q ':11334 ' && break; sleep 0.25; done
  sleep 1; local w=$1 p; shift; for p in "${@:-11334}"; do echo "$(login "$IP" "" "$p") $(login "$IP" "$w" "$p")"; done | paste -sd' ' -; pkill -x rspamd; }
newpw() { sed -n 's/.*rspamd-web://p' "$HW/state/cp-state/generated-passwords.txt" | tail -1; }
stock; ls -lAR /var/lib/rspamd >"$HW/before"; printf 'password = "";\n' >$O/worker-controller.inc; app_run --audit; eq "an audit leaves the service's folder alone" "" "$(ls -lAR /var/lib/rspamd | diff "$HW/before" -)"
find /var/lib/rspamd -name '*.hs*' -delete; app_run --apply; eq "nor does an apply leave files of root there" "" "$(find /var/lib/rspamd -user root)"
stock; printf 'bind_socket: "*:11334"; password: ""; enable_password "abc";\nsecure_ip "0.0.0.0/0";\n' >$O/worker-controller.inc; printf 'level: "silent"; filename "/dev/null";\n' >$O/logging.inc
eq "colon and blank: open" "1 1" "$(run x)"; app_cycle $O/worker-controller.inc $O/logging.inc
eq "colon and blank: repaired" "0 1" "$(run "$(newpw)")"; eq "... log" 'level: "info"; filename "$LOGDIR/rspamd.log";' "$(cat $O/logging.inc)"
eq "... address and weak password reported, values not shown" "1 1 0" "$(grep -c 'REPORT.*administration listens on \*:11334 (' "$OUT") $(grep -c 'REPORT.*enable_password in .* is weak' "$OUT") $(cat "$OUT" "$LOG" | grep -cE 'abc"|\$2\$')"
stock; printf 'worker "controller" {\n  bind_socket = ["*:11444"];\n}\nworker "controller" {\n  bind_socket = "*:11445";\n  enable_password = "";\n}\nlogging { level = "silent"; }\n' >/etc/rspamd/rspamd.conf.local
eq "in a section: open" "1 1" "$(run x 11444 11445 | tr -d ' ' | sed 's/\(.\).\(.\)./\1 \2/')"; app_cycle /etc/rspamd/rspamd.conf.local; eq "in a section: repaired" "0 1 0 1" "$(run "$(newpw)" 11444 11445)"
eq "... log and mode" "1 640 root:_rspamd" "$(grep -c 'level = "info"' /etc/rspamd/rspamd.conf.local) $(mode /etc/rspamd/rspamd.conf.local)"
# open to every machine with the package's password, which only works from here: whoever used the page needs one that does
for l in 'secure_ip = "0.0.0.0/0";' 'password = "q1"; secure_ip = ["192.0.2.1", "0.0.0.0/0"];'; do
  stock; printf 'bind_socket = "*:11334";\n%s\n' "$l" >$O/worker-controller.inc; app_cycle $O/worker-controller.inc; eq "a password that works over the network" "0 1" "$(run "$(newpw)")"; done
stock; printf 'secure_ip = "0.0.0.0/0";\n' >$O/worker-controller.inc; app_run --apply; eq "a page only this machine reaches needs none" 'secure_ip = "127.0.0.1";' "$(cat $O/worker-controller.inc)"
# FreeBSD's rspamd.conf has templates as addresses
stock; sed -i "s/\"localhost:11334\"/\"{= env.LOCAL_ADDR|default('localhost') =}:11334\"/" /etc/rspamd/rspamd.conf; app_run --audit; eq "a template is no open address" 0 "$(has 'administration listens on')"
# a password that people use must stay, however it is written
stock; sed -i '/^password/d' /etc/rspamd/worker-controller.inc; H=$(rspamadm pw --encrypt --quiet --password Tree-Lamp-52x); printf 'bind_socket = "*:11334";\npassword: "%s";\n' "$H" >$O/worker-controller.inc; cp $O/worker-controller.inc "$HW/own"
app_run --apply; eq "an own password stays" "" "$(diff "$HW/own" $O/worker-controller.inc)"; eq "... and works" "0 1" "$(run Tree-Lamp-52x)"
stock; sed -i '/^password/d' /etc/rspamd/worker-controller.inc; echo '.include "/etc/rspamd/own.inc"' >$O/worker-controller.inc; app_run --apply; eq "it may be in an included file: only a report" "1 1" "$(grep -c 'REPORT.*no password for the web page was found' "$OUT") $(wc -l <$O/worker-controller.inc)"
apps_stop; pkill -x rspamd

# no password anywhere, not even the package's
apps_stop; rm -rf /etc/rspamd /etc/systemd/system/rspamd.service.d; cp -a "$HW/rspamd" /etc/rspamd; sed -i '/^password/d' /etc/rspamd/worker-controller.inc; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(rspamd)'; svc rspamd
app_cycle /etc/rspamd/local.d/worker-controller.inc; eq "a password where there was none" "1 640 root:_rspamd" "$(grep -cE '^password *= *"\$2\$' /etc/rspamd/local.d/worker-controller.inc) $(mode /etc/rspamd/local.d/worker-controller.inc)"

apps_stop; rm -rf /etc/rspamd /etc/systemd/system/rspamd.service.d; cp -a "$HW/rspamd" /etc/rspamd; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(rspamd)'; svc rspamd
app_run --apply; eq "stock files: nothing changed" "" "$(diff -r "$HW/rspamd" /etc/rspamd; svc_calls)"
# the package's password "q1" is left, because the program takes it from this machine only
printf 'bind_socket = "*:11334";\n' >/etc/rspamd/local.d/worker-controller.inc; mkdir -p /run/rspamd; chown _rspamd /run/rspamd
setsid su -s /bin/sh _rspamd -c 'exec rspamd -c /etc/rspamd/rspamd.conf -f -i' >/dev/null 2>&1 & for i in $(seq 160); do /usr/bin/ss -H -lnt | grep -q ':11334 ' && break; sleep 0.25; done
eq "the package's password does not work from other machines" "0 1" "$(login "$IP" q1) $(login 127.0.0.1)"; pkill -x rspamd
apps_env linux mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Rspamd is installed but not in REQUIRED_SERVICES')"
apps_end
