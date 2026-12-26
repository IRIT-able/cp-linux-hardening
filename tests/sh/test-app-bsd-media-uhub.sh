#!/usr/bin/env bash
# lib/apps/bsd-media.sh, uhub: a weak uhub.conf is repaired on the stand-in Linux and FreeBSD, the real hub takes it and starts.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need uhub uhub
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
cp -r /etc/uhub "$HW/stock"; useradd -r uhub 2>/dev/null; L=$(dirname "$(dpkg -L uhub | grep mod_welcome.so)"); cp "$L/mod_welcome.so" /opt/mod_extra.so
for sys in linux freebsd; do
  apps_env $sys bsd-media; [[ $sys == freebsd ]] && command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"
  E=/etc; [[ $sys == freebsd ]] && E=/usr/local/etc; D=$E/uhub; C=$D/uhub.conf; : >/etc/rc.conf
  setup() { rm -rf $D; cp -r "$HW/stock" $D; sed -i "s,/etc/uhub,$D,; s,/var/log/uhub.log,/var/log/uhub-chat.log," $D/*.conf; echo hello >$D/motd.txt; printf 'user_admin boss:boss123\nuser_op anna:Kiln-Sash-2027\n' >$D/users.conf; printf 'op "carl" carl12\nuser dora Kiln-Sash-2027\n' >$D/logins.conf; sed -i '/mod_auth_sqlite/d' $D/plugins.conf; echo "plugin $L/mod_auth_simple.so \"file=$D/logins.conf\"" >>$D/plugins.conf; : >/var/log/uhub-chat.log; chmod 666 /var/log/uhub-chat.log; chown -R root:root $D; }
  setup; sed -i -E 's/^max_users=.*/max_users=0/; s/^(flood_ctl_[a-z]*) ?= ?.*/\1=0/; s/^server_port=.*/server_port=1599/' $C; echo 'plugin /opt/mod_extra.so' >>$D/plugins.conf; chmod 644 $D/*
  apps_conf 'REQUIRED_SERVICES=(uhub)'
  # the package's plugins are packaged; the stand-in FreeBSD has no package list, so the README names them there
  chmod 777 $D
  [[ $sys == freebsd ]] && { apps_conf "MEDIA_PROGRAMS_KEEP=($L/mod_logging.so $L/mod_welcome.so $L/mod_chat_history.so $L/mod_auth_simple.so)"; printf 'uhub_enable="YES"\nuhub_flags="-u root"\n' >/etc/rc.conf; }
  svc uhub; as=""; [[ $sys == freebsd ]] && as="-u uhub -g uhub"; svc_hook uhub "uhub $as -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"
  app_cycle $C $D/plugins.conf $D/users.conf $D/logins.conf /etc/rc.conf
  eq "no version, limits" "0 0 500 5 3 20 1 2 5" "$(for k in show_banner show_banner_sys_info max_users flood_ctl_interval flood_ctl_chat flood_ctl_connect flood_ctl_search flood_ctl_update flood_ctl_extras; do app_v $k $C; done | paste -sd' ')"
  eq "the plugin from no package is off, the others stay" "0 4" "$(grep -c '^plugin /opt' $D/plugins.conf) $(grep -c '^plugin' $D/plugins.conf)"
  eq "passwords: the weak one reported, not shown" "1 1 0 0" "$(has "user_admin 'boss' has a weak password") $(has "op 'carl' has a weak password") $(has "'anna' has a weak") $(grep -cE "boss123|carl12" "$OUT")"
  if [[ $sys == freebsd ]]; then eq "closed, for its account" "640 root:uhub 640 root:uhub 755 root:root" "$(mode $C) $(mode $D/users.conf) $(mode $D)"; eq "own account, a log" 'uhub_flags="-u uhub -g uhub -L"' "$(tail -1 /etc/rc.conf)"
  else eq "closed" "640 root:root 755 root:root" "$(mode $C) $(mode $D)"; eq "root is reported" 1 "$(has 'names no account')"; fi
  eq "the hub takes it" 0 "$(uhub -C -c $C >/dev/null 2>&1; echo $?)"; eq "the hub runs" "$([[ $sys == freebsd ]] && echo uhub || echo root)" "$(ps -o user= -p "$(cat "$SD/real/uhub")")"
  if [[ $sys == linux ]]; then   # a unit of the administrator's own that names the account
    mkdir -p /etc/systemd/system; printf '[Service]\nExecStart=/usr/bin/uhub -u uhub -g uhub -c /etc/uhub/uhub.conf\n' >/etc/systemd/system/uhub.service
    setup; "$FAKE/svc-do" stop uhub; sleep 0.5; svc_hook uhub "uhub -u uhub -g uhub -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart uhub; app_run --apply; eq "a unit with an account: it can read its settings" "640 root:uhub 0" "$(mode $C) $(has 'runs as root')"; rm /etc/systemd/system/uhub.service; fi
  setup; chmod 640 $D/*; chgrp uhub $D/*; [[ $sys == freebsd ]] && : >/etc/rc.conf; cp $C "$HW/s"; app_run --apply
  eq "stock file: only the banner" "show_banner=0 show_banner_sys_info=0" "$(diff "$HW/s" $C | grep '^>' | cut -c3- | paste -sd' ')"
  eq "stock file: rc.conf untouched" "" "$([[ $sys == freebsd ]] && cat /etc/rc.conf)"
  if [[ $sys == freebsd ]]; then   # accounts in a database beside the settings: the hub has to write both the file and the folder
    apps_env $sys bsd-media; ln -sf "$(command -v original-awk || command -v awk)" "$FAKE/awk"; apps_conf 'REQUIRED_SERVICES=(uhub)' "MEDIA_PROGRAMS_KEEP=($L/mod_auth_sqlite.so $L/mod_logging.so $L/mod_welcome.so $L/mod_chat_history.so $L/mod_auth_simple.so)"
    setup; echo "plugin $L/mod_auth_sqlite.so \"file=$D/users.db\"" >>$D/plugins.conf; : >$D/users.db; chown root:uhub $D $D/users.db; chmod 777 $D; chmod 666 $D/users.db; svc uhub; app_cycle $C $D/users.db
    eq "the hub can still write its database, others cannot" "660 root:uhub 775 root:uhub" "$(mode $D/users.db) $(mode $D)"; fi
done
apps_end
