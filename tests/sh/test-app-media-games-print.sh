#!/usr/bin/env bash
# lib/apps/media-games.sh, print servers: LPRng and p910nd with the real programs, FreeBSD's lpd on its settings files only
# (the program is not here).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
really_stops() { # the harness only notes a stop and waits 0.3 s at a restart; a real program must have ended, as with systemd
  sed -i -e 's#^SD=.*#&\nended() { local p; p=$(cat "$SD/real/$1" 2>/dev/null); [[ -n $p ]] || return 0; kill "$p" 2>/dev/null; for i in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; kill -9 "$p" 2>/dev/null; rm -f "$SD/real/$1"; }#' \
    -e 's#\[\[ -s $SD/real/$n \]\] \&\& kill .*sleep 0.3#ended "$n"#' -e 's#stop) rm -f .*;;#stop) rm -f "$SD/active/$n"; ended "$n" ;;#' "$FAKE/svc-do"
  eq "the stand-in waits" 2 "$(grep -c 'ended "\$n"' "$FAKE/svc-do")"; }
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] || continue; p=$(cat "$p"); kill "$p" 2>/dev/null; for _ in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; done; return 0; }
apps_need /usr/sbin/lpd lprng; apps_need p910nd p910nd
cp /etc/lprng/lpd.perms "$HW/perms"; cp /etc/lprng/lpd.conf "$HW/conf"; cp /etc/default/p910nd "$HW/p910"
active() { grep -vE '^[[:space:]]*(#|$)' "$1" | sed 's/[[:space:]]*$//'; }
printf '#!/bin/sh\ncat\n' >/usr/local/bin/my-filter; chmod 755 /usr/local/bin/my-filter; mkdir -p /var/spool/lpd/office /run/lprng; chown -R daemon:daemon /var/spool/lpd /run/lprng
printf 'office:\\\n :lp=/dev/null:\\\n :sd=/var/spool/lpd/office:\\\n :if=/usr/local/bin/my-filter:\\\n :mx=0:\n' >/etc/printcap

for sys in linux freebsd; do
  E=/etc/lprng; [[ $sys == freebsd ]] && E=/usr/local/etc
  setup() { apps_env $sys media-games; really_stops; mkdir -p $E; printf 'lprng_enable="YES"\n' >/etc/rc.conf; cat >$E/lpd.perms; cp "$HW/conf" $E/lpd.conf; chmod 666 $E/lpd.perms; chmod 664 /etc/printcap; svc lprng; apps_conf 'REQUIRED_SERVICES=(lprng)'; }
  # ---- everyone controls the server and removes other people's jobs ----
  setup <<'P'
# our rules
ACCEPT SERVICE=C
ACCEPT SERVICE=M,P REMOTEHOST=*
ACCEPT SERVICE=C SERVER REMOTEUSER=root
REJECT SERVICE=P REMOTEUSER=guest
DEFAULT ACCEPT
P
  printf 'user=root\ngroup=root\nlpd_listen_port=515\nallow_getenv\n' >>$E/lpd.conf
  app_cycle $E/lpd.perms $E/lpd.conf /etc/printcap
  eq "rules" "ACCEPT SERVICE=P
ACCEPT SERVICE=C SERVER REMOTEUSER=root
REJECT SERVICE=P REMOTEUSER=guest
ACCEPT SERVICE=C SERVER REMOTEUSER=root
ACCEPT SERVICE=C LPC=lpd,status,printcap
REJECT SERVICE=C
ACCEPT SERVICE=M SAMEHOST SAMEUSER
ACCEPT SERVICE=M SERVER REMOTEUSER=root
REJECT SERVICE=M
DEFAULT ACCEPT" "$(active $E/lpd.perms)"
  eq "not root, no settings from users" "daemon $([[ $sys == linux ]] && echo lp || echo daemon) 0 515" "$(app_v user $E/lpd.conf) $(app_v group $E/lpd.conf) $(grep -c '^allow_getenv' $E/lpd.conf) $(app_v lpd_listen_port $E/lpd.conf)"
  eq "only root writes" "644 644" "$(/usr/bin/stat -c %a $E/lpd.perms) $(/usr/bin/stat -c %a /etc/printcap)"
  eq "foreign filter and open network reported" "1 1" "$(has '/usr/local/bin/my-filter for print jobs') $(has 'every address may print')"
  eq "the printer stays" 1 "$(grep -c ':if=/usr/local/bin/my-filter' /etc/printcap)"
  # ---- DEFAULT first, several services in one rule, an administrator's own rule ----
  setup <<<$'DEFAULT ACCEPT\nACCEPT SERVICE=R,C,P\nACCEPT SERVICE=C REMOTEUSER=anna SERVER'; app_run --apply
  eq "our rules come behind the administrator's" "DEFAULT ACCEPT|ACCEPT SERVICE=R,P|ACCEPT SERVICE=C REMOTEUSER=anna SERVER|ACCEPT SERVICE=C SERVER REMOTEUSER=root" "$(active $E/lpd.perms | head -4 | paste -sd'|' -)"
  a=$(_state $E/lpd.perms); app_run --apply; eq "again: no change" "$a" "$(_state $E/lpd.perms)"
  # ---- the README's network ----
  apps_conf 'LPRNG_ALLOW=(192.0.2.0/24 198.51.100.7/32)'; app_run --apply; eq "network in front" "REJECT SERVICE=X NOT SERVER NOT REMOTEIP=192.0.2.0/24,198.51.100.7/32" "$(active $E/lpd.perms | grep -v ^DEFAULT | head -1)"
  a=$(_state $E/lpd.perms); app_run --apply; eq "again: no change" "$a" "$(_state $E/lpd.perms)"
  apps_conf 'LPRNG_ALLOW=(203.0.113.0/24)'; app_run --apply; eq "another network replaces it" 1 "$(active $E/lpd.perms | grep -c REMOTEIP)"
  # ---- the package's own rules ----
  setup <"$HW/perms"; chmod 644 $E/lpd.perms /etc/printcap; app_run --apply; eq "stock: untouched" "" "$(diff "$HW/perms" $E/lpd.perms)"
done
# the real lpd: root's rights from this machine, nobody else's, and it prints
sys=linux; E=/etc/lprng
lpdhook() { svc_hook lprng "lpd -F >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 50); do ss -Hlnt | grep -q ':515 ' && exit 0; sleep 0.1; done; exit 1"; }
printf 'ACCEPT SERVICE=C\nDEFAULT ACCEPT\n' >"$HW/open"; setup <"$HW/open"; echo lpd_listen_port=515 >>$E/lpd.conf; svc lprng 515; lpdhook; "$FAKE/svc-do" restart lprng
control() { su -s /bin/sh games -c "lpc -Poffice@127.0.0.1 $1" 2>&1; }
eq "weak: lpd runs, a user stops the queue" "1 0" "$(ss -Hlnt | grep -c ':515 ') $(control stop | grep -c 'no perm')"
app_run --apply; eq "no user stops it any more" 1 "$(( $(control stop | grep -c 'no perm') > 0 ))"
prints() { echo hello | su -s /bin/sh games -c 'lpr -Poffice@127.0.0.1' >/dev/null 2>&1; echo $?; }
eq "status and printing still work" "1 0" "$(( $(control status | grep -c office) > 0 )) $(prints)"
apps_conf 'LPRNG_ALLOW=(192.0.2.0/24)'; app_run --apply; eq "with the README's network this machine still prints" 0 "$(prints)"
sed -i 's/ NOT SERVER//' $E/lpd.perms; "$FAKE/svc-do" restart lprng; eq "an address outside it does not" 1 "$(( $(prints) != 0 ))"

# ---- p910nd ----
for sys in linux freebsd; do
  apps_env $sys media-games; svc p910nd 9100; D=/etc/default/p910nd; cp "$HW/p910" $D; : >/etc/hosts.allow; : >/etc/hosts.deny
  if [[ $sys == linux ]]; then sed -i 's/^P910ND_NUM=.*/P910ND_NUM="0"/; s/^P910ND_START=.*/P910ND_START=1/; s#^P910ND_OPTS=.*#P910ND_OPTS="-b -d -f /etc/motd"#' $D; else printf 'p910nd_enable="YES"\np910nd_flags="-b -d -f /etc/motd 0"\n' >/etc/rc.conf; D=/etc/rc.conf; fi
  apps_conf 'REQUIRED_SERVICES=(p910nd)'; app_cycle $D
  eq "p910nd: no debug, the rest stays" 1 "$(grep -cE '="-b -f /etc/motd( 0)?"' $D)"; eq "p910nd: no printer, open to all: reported" "1 1" "$(has 'into /etc/motd, which is no printer device') $(has 'every address may print')"
done
sys=linux; apps_env linux media-games; printf 'P910ND_NUM="0"\nP910ND_OPTS="-f /dev/null"\nP910ND_START=1\n' >/etc/default/p910nd; mkdir -p /var/lock/p910nd; svc p910nd 9100
svc_hook p910nd 'p910nd -d -f /dev/null 0 >/dev/null 2>&1 & echo $! >$PIDFILE; sleep 0.5; kill -0 $!'; "$FAKE/svc-do" restart p910nd; apps_conf 'REQUIRED_SERVICES=(p910nd)' 'P910ND_ALLOW=(192.0.2.0/24)'
app_cycle /etc/hosts.allow /etc/hosts.deny /etc/default/p910nd
eq "p910nd: the README's network" "p910nd: 127.0.0.1 [::1] 192.0.2.0/24 p910nd: ALL" "$(cat /etc/hosts.allow) $(cat /etc/hosts.deny)"
taken() { timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/9100; echo job >&3; read -t 1 -u 3 x; (( \$? > 128 )) && echo open || echo closed" 2>/dev/null; }
eq "p910nd: this machine prints" open "$(taken)"; sed -i 's/127.0.0.1/192.0.2.1/' /etc/hosts.allow; eq "p910nd: another address does not" closed "$(taken)"
: >/etc/hosts.allow; : >/etc/hosts.deny

# ---- FreeBSD's lpd ----
OS=freebsd; apps_env freebsd media-games; [[ -x /etc/rc.d/lpd ]] || { printf '#!/bin/sh\n' >/etc/rc.d/lpd; chmod 755 /etc/rc.d/lpd; }; svc lpd 515; printf 'lpd_enable="YES"\nlpd_flags="-W"\n' >/etc/rc.conf; printf '+\nprinthost\n' >/etc/hosts.lpd; chmod 666 /etc/hosts.lpd
mv /usr/local/etc/lpd.perms "$HW/away"; apps_conf 'REQUIRED_SERVICES=(lpd)'; app_cycle /etc/rc.conf /etc/hosts.lpd
eq "lpd: logs; open rules reported" "1 1 1" "$(grep -c '^lpd_flags="-W -l"' /etc/rc.conf) $(has '-W in lpd_flags') $(has '+ in /etc/hosts.lpd')"; eq "lpd: hosts kept, only root writes" "+ printhost 644" "$(paste -sd' ' /etc/hosts.lpd) $(/usr/bin/stat -c %a /etc/hosts.lpd)"
apps_conf 'LPD_ALLOW=(printhost office2)'; app_run --apply; eq "lpd: only the README's hosts" "printhost office2" "$(active /etc/hosts.lpd | paste -sd' ' -)"
a=$(_state /etc/hosts.lpd); app_run --apply; eq "lpd: again no change" "$a" "$(_state /etc/hosts.lpd)"; rm -f /etc/hosts.lpd
apps_end
