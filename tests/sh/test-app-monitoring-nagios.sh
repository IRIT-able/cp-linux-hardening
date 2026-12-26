#!/usr/bin/env bash
# lib/apps/monitoring.sh: Nagios Core 4 with the real daemon. Weak nagios.cfg, cgi.cfg and file modes are repaired; the login of the web
# pages is only switched on in cgi.cfg when the web server already asks for one; the package's own files stay nearly as they are.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60   # a busy machine starts these programs slowly; a failed start is still noticed at once
apps_need nagios4 nagios4-core nagios4-cgi monitoring-plugins-basic openssl
S=$HW/stock; cp -a /etc/nagios4 "$S"; AP=/etc/apache2/conf-enabled/nagios4-cgi.conf; mkdir -p ${AP%/*}; cp -L /etc/apache2/conf-available/nagios4-cgi.conf "$HW/apache"
mkdir -p /run/nagios4 /var/spool/nagios; chown nagios: /run/nagios4 /var/spool/nagios
login() { sed 's/^\( *\)Require ip.*/\1AuthType Digest\n\1AuthName "Nagios4"\n\1AuthUserFile "\/etc\/nagios4\/htdigest.users"\n\1Require valid-user/; s/Require all.*granted/Require valid-user/' "$HW/apache"; }
digest() { printf '%s:Nagios4:%s\n' "$1" "$(printf '%s:Nagios4:%s' "$1" "$2" | openssl dgst -md5 | sed 's/^.*[= ]//')"; }
for sys in linux freebsd; do
  apps_env $sys monitoring; apps_conf 'REQUIRED_SERVICES=(nagios)'
  if [[ $sys == linux ]]; then E=/etc/nagios4; N=nagios4; W=www-data; else E=/usr/local/etc/nagios; N=nagios; W=www; getent group www >/dev/null || useradd -r www; fi
  rm -rf $E; mkdir -p ${E%/*}; cp -a "$S" $E; sed -i "s,/etc/nagios4/,$E/," $E/*.cfg; mkdir -p $E/conf.d
  sed -i -E "s/^nagios_user=.*/nagios_user=root/; s/^nagios_group=.*/nagios_group=root/; s/^illegal_macro_output_chars=.*/illegal_macro_output_chars=/; s/^daemon_dumps_core=.*/daemon_dumps_core=1/; s/^debug_level=.*/debug_level=-1/; s,^log_file=.*,log_file=/dev/null,; s/^(log_(notifications|external_commands))=.*/\1=0/" $E/nagios.cfg
  sed -i -E 's/^escape_html_tags=.*/escape_html_tags=0/; s/^(authorized_for_(system_commands|all_host_commands))=.*/\1=*/; s/^(authorized_for_all_service_commands)=.*/\1=anna, */; s/^(use_authentication)=.*/\1=0/' $E/cgi.cfg; echo 'default_user_name=guest' >>$E/cgi.cfg
  printf '$USER1$=/usr/lib/nagios/plugins\n$USER3$=Truhe-Wolke-88\n' >$E/resource.cfg; chmod 666 $E/resource.cfg $E/objects/commands.cfg
  printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/check_own; chmod 755 /usr/local/bin/check_own; printf 'define command {\n  command_name  check_own\n  command_line  /usr/local/bin/check_own -H $HOSTADDRESS$\n}\n' >$E/conf.d/own.cfg
  { digest nagiosadmin nagiosadmin; digest anna j4-Truhe-Wolke; } >/etc/nagios4/htdigest.users 2>/dev/null || { mkdir -p /etc/nagios4; { digest nagiosadmin nagiosadmin; digest anna j4-Truhe-Wolke; } >/etc/nagios4/htdigest.users; }
  chmod 644 /etc/nagios4/htdigest.users; cp "$HW/apache" $AP; touch /var/lib/nagios4/retention.dat; chown root: /var/lib/nagios4/retention.dat
  svc $N; svc_hook $N "nagios4 $E/nagios.cfg >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart $N
  app_cycle $E/nagios.cfg $E/cgi.cfg $E/resource.cfg $E/objects/commands.cfg $E/conf.d/own.cfg /etc/nagios4/htdigest.users
  eq "own account" "nagios nagios nagios" "$(app_v nagios_user $E/nagios.cfg) $(app_v nagios_group $E/nagios.cfg) $(stat -c %U /var/lib/nagios4/retention.dat)"
  eq "it runs as nagios" nagios "$(ps -o user= -p "$(cat "$SD/pid/$N")")"
  eq "macros safe, as shipped" "$(grep ^illegal_macro_output "$S/nagios.cfg")" "$(grep ^illegal_macro_output $E/nagios.cfg)"
  eq "a log is kept" "$([[ $sys == linux ]] && echo /var/log/nagios4/nagios.log || echo /var/spool/nagios/nagios.log)" "$(app_v log_file $E/nagios.cfg)"
  eq "no dumps, no debug, events logged" "0 0 1 1" "$(app_v daemon_dumps_core $E/nagios.cfg) $(app_v debug_level $E/nagios.cfg) $(app_v log_notifications $E/nagios.cfg) $(app_v log_external_commands $E/nagios.cfg)"
  eq "commands only for administrators" "nagiosadmin nagiosadmin anna" "$(app_v authorized_for_system_commands $E/cgi.cfg) $(app_v authorized_for_all_host_commands $E/cgi.cfg) $(app_v authorized_for_all_service_commands $E/cgi.cfg)"
  eq "no scripts in the browser" 1 "$(app_v escape_html_tags $E/cgi.cfg)"
  eq "without a login of the web server nobody is locked out, but told" "0 guest 1 1" "$(app_v use_authentication $E/cgi.cfg) $(app_v default_user_name $E/cgi.cfg) $(has 'use_authentication=0, every visitor') $(has 'default_user_name=guest')"
  eq "modes" "640 root:nagios 644 640 $W" "$(mode $E/resource.cfg) $(mode $E/objects/commands.cfg | cut -d' ' -f1) $(mode /etc/nagios4/htdigest.users | sed 's/ .*:/ /')"
  eq "a program from no package is named" "$([[ $sys == linux ]] && echo 1)" "$([[ $sys == linux ]] && has 'runs /usr/local/bin/check_own')"
  eq "weak login reported, the good one not" 1 "$(grep -c 'well-known password in .* for: nagiosadmin -' "$OUT")"
  eq "no password shown" 0 "$(cat "$OUT" "$LOG" | grep -c 'Truhe')"
  eq "nagios accepts it" 0 "$(nagios4 -v $E/nagios.cfg >/dev/null 2>&1; echo $?)"
  # the web server asks for a login on every page: now cgi.cfg may look at it
  login >$AP; app_run --apply; eq "login on, no guest" "1 " "$(app_v use_authentication $E/cgi.cfg) $(app_v default_user_name $E/cgi.cfg)"
  app_run --apply; eq "nothing the second time" "" "$(grep -E '\[(CHANGED|ERROR)\]' "$OUT")"
done
OS=broken; cp $E/nagios.cfg "$HW/x"; echo 'no_such_setting=1' >>"$HW/x"; eq "its test refuses a wrong file" 1 "$(( $(nagios4 -v "$HW/x" >/dev/null 2>&1; echo $?) != 0 ))"

apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(nagios4)'; rm -rf /etc/nagios4; cp -a "$S" /etc/nagios4; cp "$HW/apache" $AP; svc nagios4; app_run --apply
eq "stock: untouched" "" "$(diff -r "$S" /etc/nagios4)"; eq "stock: no error" "" "$(grep ERROR "$OUT")"
apps_env linux monitoring; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Nagios Core is installed but not in REQUIRED_SERVICES')"
apps_end
