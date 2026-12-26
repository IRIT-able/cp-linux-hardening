#!/usr/bin/env bash
# lib/apps/chat-voice.sh, ircd-hybrid with the real program: weak settings repaired as Linux and as FreeBSD, it starts with the
# result and listens on the same port; the package's own file stays as it is.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need ircd-hybrid ircd-hybrid
id ircd >/dev/null 2>&1 || useradd -r -M ircd
listens() { ss -H -lnt | grep -c "0.0.0.0:$1 "; }
runs_as() { ps -o user= -p "$(cat "$SD/pid/$1")"; }

H=/etc/ircd-hybrid/ircd.conf; cp $H "$HW/hstock"
hweak() { # file
  sed -E 's/^([[:space:]]*number_per_ip_local) = 2;/\1 = 0;/; s/^([[:space:]]*throttle_time) = .*/\1 = 0;/; s/^([[:space:]]*default_floodcount) = .*/\1 = 0; # none/; s/^([[:space:]]*(anti_nick_flood|failed_oper_notice|stats_o_oper_only|use_logging)) = yes;/\1 = no;/; s/^([[:space:]]*)flags = need_ident;/\1flags = can_flood,\n\t\t\tkline_exempt, no_tilde;/; s/^([[:space:]]*max_targets) = 4;/\1 = 999;/; s/^#?([[:space:]]*)(port = 6665).*/\1port = 6667;/; s/^(.*)path = "\/usr\/lib\/ircd-hybrid\/modules";/\1path = "\/tmp\/mods"; path = "\/usr\/lib\/ircd-hybrid\/modules";/' "$HW/hstock" >"$1"
  cat >>"$1" <<'E'
operator { name = "boss"; user = "*@*"; password = "boss123"; encrypted = no; class = "opers"; umodes = locops, servnotice; flags = admin; };
operator {
	name = "anna"; /* "quoted; { comment" */
	user = "anna@192.0.2.7"; password = "$6$abcdefgh$abcdefghijklmnopqrstuvwxyz"; class = "opers";
	flags = kill, kline;
};
auth { user = "*@192.0.2.0/24"; class = "opers"; flags = can_flood; };
auth { user = "*"; class = "users"; flags = can_flood; };
E
  chmod 644 "$1"; }
for sys in linux freebsd; do
  apps_env $sys chat-voice; apps_conf 'REQUIRED_SERVICES=(ircd-hybrid)'; sleep 1   # it does not start beside the one that ends
  U=irc C=$H; [[ $sys == freebsd ]] && { U=ircd C=/usr/local/etc/ircd-hybrid/ircd.conf; }
  mkdir -p "${C%/*}" /var/run/ircd /var/log/ircd /var/cache/ircd-hybrid /tmp/mods; hweak $C
  [[ $sys == freebsd ]] && { cp -r /etc/ircd-hybrid/key "${C%/*}/"; sed -i "s,\"/etc/ircd-hybrid/key/,\"${C%/*}/key/," $C; }   # the other account cannot enter /etc/ircd-hybrid
  chmod 644 "${C%/*}/key/ircd.key"; chown -R $U /var/run/ircd /var/log/ircd /var/cache/ircd-hybrid "${C%/*}/key/ircd.key" $C
  svc ircd-hybrid; svc_hook ircd-hybrid "setpriv --reuid=$U --regid=$U --clear-groups ircd-hybrid -foreground -configfile $C -pidfile /var/run/ircd/t.pid & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart ircd-hybrid
  eq "hybrid: the weak server runs" 1 "$(listens 6667)"
  app_cycle $C
  eq "hybrid: limits" "1 1 1 1" "$(grep -cE 'number_per_ip_local = 100;' $C) $(grep -cE 'throttle_time = 2 seconds;' $C) $(grep -cE 'default_floodcount = 10; # none' $C) $(grep -cE 'max_targets = 4;' $C)"
  eq "hybrid: switches" "yes yes yes yes" "$(for k in anti_nick_flood failed_oper_notice stats_o_oper_only use_logging; do sed -n -E "s/^[[:space:]]*$k = (.*);.*/\1/p" $C; done | paste -sd' ')"
  eq "hybrid: exceptions not for everybody, others stay" "1 0 1 1" "$(grep -cE '^[[:space:]]*flags = no_tilde;' $C) $(grep -cE '^[[:space:]]*kline_exempt, no_tilde' $C) $(grep -c 'user = "\*@192.0.2.0/24"; class = "opers"; flags = can_flood;' $C) $(grep -c 'user = "\*"; class = "users"; /\* disabled by cp scripts: flags = can_flood; \*/ };' $C)"
  eq "hybrid: the local exception of the package stays" 1 "$(grep -c 'flags = need_password, exceed_limit, kline_exempt' $C)"
  eq "hybrid: reported" "1 1 0 1" "$(has "operator 'boss' has a weak password") $(has "operator 'boss' may log in from any") $(has "operator 'anna'") $(has 'modules are loaded from /tmp/mods')"
  eq "hybrid: no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -c 'boss123')"
  eq "hybrid: operators named" 1 "$(has 'boss anna - compare')"
  eq "hybrid: private, the key too" "640 $U 640 $U" "$(mode $C | cut -d: -f1) $(mode "${C%/*}/key/ircd.key" | cut -d: -f1)"
  eq "hybrid: runs and listens as before" "$U 1" "$(runs_as ircd-hybrid) $(listens 6667)"
done
apps_stop
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ircd-hybrid)'; cp "$HW/hstock" $H; chown root:irc $H; chmod 640 $H; svc ircd-hybrid; app_run --apply
eq "hybrid: stock file untouched" "" "$(diff "$HW/hstock" $H)"
# FreeBSD: rc.conf names another settings file
apps_env freebsd chat-voice; apps_conf 'REQUIRED_SERVICES=(ircd-hybrid)'; N=/usr/local/etc/ircd-site.conf; hweak $N; cp $N /usr/local/etc/ircd-hybrid/ircd.conf
printf 'ircd_hybrid_flags="-pidfile /var/run/ircd/ircd.pid -configfile %s"\n' $N >/etc/rc.conf; svc ircd-hybrid; app_cycle $N /usr/local/etc/ircd-hybrid/ircd.conf
eq "hybrid: the file rc.conf names, not the other one" "1 0" "$(grep -c 'throttle_time = 2 seconds;' $N) $(grep -c 'throttle_time = 2 seconds;' /usr/local/etc/ircd-hybrid/ircd.conf)"; rm -f /etc/rc.conf
apps_end
