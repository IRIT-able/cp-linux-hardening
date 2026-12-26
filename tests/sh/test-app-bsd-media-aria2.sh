#!/usr/bin/env bash
# lib/apps/bsd-media.sh, aria2: a weak aria2.conf and weak options on the command line are repaired on the stand-in Linux and
# FreeBSD, the real aria2c takes the file.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need aria2c aria2 curl procps
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/after-get; cp /usr/local/bin/after-get /usr/local/bin/sort-films; chmod 755 /usr/local/bin/{after-get,sort-films}; mkdir -p /srv/get /etc/systemd/system; id fetcher >/dev/null 2>&1 || useradd -r fetcher
rpc() { curl -s -m 5 -d "{\"jsonrpc\":\"2.0\",\"id\":\"q\",\"method\":\"aria2.getVersion\",\"params\":[$1]}" http://127.0.0.1:16800/jsonrpc | grep -o '"version":"[0-9]*' | cut -c1-11; }
for sys in linux freebsd; do
  if [[ $sys == linux ]]; then C=/etc/aria2/aria2.conf; A=fetcher; else C=/usr/local/etc/aria2.conf; A=nobody; fi
  begin() { apps_env $sys bsd-media; [[ $sys == freebsd ]] && command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; mkdir -p "${C%/*}"; chown $A /srv/get; apps_conf 'REQUIRED_SERVICES=(aria2)'
    rm -rf /etc/systemd/system/aria2.service*; : >/etc/rc.conf
    if [[ $sys == linux ]]; then printf '[Service]\nUser=fetcher\nExecStart=/usr/bin/aria2c --conf-path=%s%s\n' $C "$1" >/etc/systemd/system/aria2.service; else printf 'aria2_enable="YES"\naria2_flags="%s"\n%s\n' "${1# }" "$2" >/etc/rc.conf; fi
    svc aria2; svc_hook aria2 "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do pgrep -x aria2c >/dev/null || break; sleep 0.5; done; setpriv --reuid=$A --regid=\$(id -g $A) --clear-groups aria2c --conf-path=$C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
  weak() { printf '# downloads\ndir=/srv/get\nenable-rpc=true\nrpc-listen-all=true\nrpc-allow-origin-all=true\nrpc-listen-port=16800\ncheck-certificate=false\nmin-tls-version=TLSv1.1\non-download-complete=/usr/local/bin/after-get\non-download-stop=/usr/local/bin/sort-films\nseed-time=0\n' >$C; chmod 666 $C; chown root:root $C; }
  begin " --rpc-listen-all=true --max-concurrent-downloads=3" 'aria2_user="root"'; weak; echo x >/srv/get/part; "$FAKE/svc-do" restart aria2; apps_conf 'MEDIA_PROGRAMS_KEEP=(/usr/local/bin/sort-films)'
  app_cycle $C /etc/rc.conf
  eq "closed to the network without a secret, and it says so" "false false 1" "$(app_v rpc-listen-all $C) $(app_v rpc-allow-origin-all $C) $(has 'open to the network without a secret')"
  eq "certificates, TLS 1.2" "true TLSv1.2" "$(app_v check-certificate $C) $(app_v min-tls-version $C)"
  eq "unknown program off, the README's stays" " /usr/local/bin/sort-films" "$(app_v on-download-complete $C) $(app_v on-download-stop $C)"
  eq "the command line does not open it again, the rest of it stays" "0 1" "$(cat /etc/rc.conf /etc/systemd/system/aria2.service /etc/systemd/system/aria2.service.d/*.conf 2>/dev/null | grep -c listen-all) $(cat /etc/rc.conf /etc/systemd/system/aria2.service /etc/systemd/system/aria2.service.d/*.conf 2>/dev/null | grep -c 'max-concurrent-downloads=3')"
  [[ $sys == freebsd ]] && eq "not root, what it fetched too" 'aria2_user="nobody" nobody' "$(grep user /etc/rc.conf) $(/usr/bin/stat -c %U /srv/get/part)"
  eq "it runs and answers here" '"version":"' "$(rpc '')"
  begin "" ""; weak; svc aria2; apps_conf 'ARIA2_RPC_SECRET="Kiln-Sash-2027"'; app_run --apply; cp $C "$HW/once"
  eq "the README's secret: stays open, not shown, closed file" "true Kiln-Sash-2027 0 640" "$(app_v rpc-listen-all $C) $(app_v rpc-secret $C) $(cat "$OUT" | grep -c Kiln-Sash) $(/usr/bin/stat -c %a $C)"
  "$FAKE/svc-do" restart aria2; eq "only with the secret" ' "version":"' "$(rpc '') $(rpc '"token:Kiln-Sash-2027"')"; app_run --apply; eq "a second run changes nothing" "" "$(diff "$HW/once" $C)"
  begin "" ""; printf 'dir=/srv/get\nenable-rpc=false\n' >$C; chmod 644 $C; cp $C "$HW/s"; app_run --apply; eq "a plain file: untouched" "" "$(diff "$HW/s" $C)$(grep CHANGED "$OUT")"
  if [[ $sys == freebsd ]]; then
    begin "" 'aria2_user="root"'; weak; chown fetcher /srv/get; chmod 755 /srv/get; app_run --apply; eq "a download folder nobody cannot write to: root stays, reported" 'aria2_user="root" 1' "$(grep user /etc/rc.conf) $(has 'could not write to /srv/get')"; fi
  begin "" ""; weak; echo 'max-tries=many' >>$C; cp $C "$HW/s"; : >"$SD/calls"; app_run --apply; eq "settings it could not read before: left, not restarted, reported" " 1" "$(diff "$HW/s" $C)$(svc_calls) $(has 'already fails')"
  if [[ $sys == linux ]]; then begin "" ""; weak; echo "save-session=${C%/*}/aria2.session" >>$C; chown root:fetcher ${C%/*}; chmod 777 ${C%/*}; app_run --apply; eq "it can still save its session beside the settings" "775 root:fetcher" "$(mode ${C%/*})"; chown root:root ${C%/*}; chmod 755 ${C%/*}; fi
done
apps_end
