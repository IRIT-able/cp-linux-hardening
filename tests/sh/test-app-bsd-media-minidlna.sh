#!/usr/bin/env bash
# lib/apps/bsd-media.sh, MiniDLNA: a weak minidlna.conf on the stand-in FreeBSD is repaired, the real server starts with it.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need minidlnad minidlna
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
userdel minidlna 2>/dev/null; useradd -r dlna 2>/dev/null
C=/usr/local/etc/minidlna.conf; S=/var/db/minidlna; cp /etc/minidlna.conf "$HW/debian"
sed -E 's,^media_dir=.*,media_dir=/opt,; s,^#?db_dir=.*,#db_dir=/var/db/minidlna,; s,^log_dir=.*,#&,; s,^#?user=.*,#user=jmaggard,' "$HW/debian" >"$HW/stock"
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $S; mkdir -p $S /var/run/minidlna /srv/media /srv/films; chown dlna $S /var/run/minidlna; apps_conf 'REQUIRED_SERVICES=(minidlna)'; }
weak() { sed -E 's,^media_dir=.*,media_dir=/srv/media\nmedia_dir=V\,/srv/films\nmedia_dir=/\nmedia_dir=/root/private,; s,^#?wide_links=.*,wide_links=yes,; s,^#user=.*,user=root,; s,^port=.*,port=18200,' "$HW/stock" >$C; grep -q ^wide_links $C || echo wide_links=yes >>$C; echo log_level=off >>$C; echo "db_dir=$S" >>$C; echo "log_dir=$S" >>$C; chmod 666 $C; }
act() { grep -c "^$1\$" $C; }
bsd; weak; printf 'minidlna_enable="YES"\nminidlna_uid="root"\n' >/etc/rc.conf; : >$S/files.db; svc minidlna
svc_hook minidlna "minidlnad -S -P /var/run/minidlna/minidlna.pid -u \$(sed -n 's/^minidlna_uid=\"\\(.*\\)\"/\\1/p' /etc/rc.conf) -f $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart minidlna
app_cycle $C /etc/rc.conf
eq "no links, own account" "1 1 minidlna_uid=\"dlna\"" "$(act wide_links=no) $(act user=dlna) $(tail -1 /etc/rc.conf)"
eq "the system's folders go, the media stays" "1 1 0 0" "$(act media_dir=/srv/media) $(act media_dir=V,/srv/films) $(act media_dir=/) $(act media_dir=/root/private)"
eq "a log, only root changes the settings" "1 644 root:root" "$(grep -c '^log_level=general' $C) $(mode $C)"
eq "state for its account" dlna "$(/usr/bin/stat -c %U $S/files.db)"
eq "the server runs as its own account and listens" "dlna 1" "$(ps -o user= -p "$(cat "$SD/real/minidlna")") $(ss -Hlnt | grep -c ':18200 ')"
bsd; weak; svc minidlna; apps_conf 'MINIDLNA_MEDIA_DIRS=(/srv/films)'; app_run --apply; eq "only the README's folder" "0 1 0" "$(act media_dir=/srv/media) $(act media_dir=V,/srv/films) $(act media_dir=/)"
bsd; weak; svc minidlna; apps_conf 'MINIDLNA_MEDIA_DIRS=(/data)'; app_run --apply; eq "none of the README's is there: all stay" "1 1 1" "$(act media_dir=/srv/media) $(act media_dir=/) $(has 'so all were left')"
bsd; weak; sed -i '/srv/d; /private/d' $C; svc minidlna; app_run --apply; eq "nothing but the whole disk: reported" "1 1" "$(act media_dir=/) $(has 'hands out /')"
bsd; cp "$HW/stock" $C; chown root:root $C; chmod 644 $C; svc minidlna; app_run --apply; eq "stock file: untouched" "" "$(diff "$HW/stock" $C)"
# a media folder only root can read
bsd; weak; svc minidlna; printf 'minidlna_uid="root"\n' >/etc/rc.conf; for d in $(sed -n 's/^media_dir=\([AVP]*,\)*//p' $C); do [[ $d == /srv/* || $d == /media/* ]] && mkdir -p $d && chmod 700 $d && chown root:root $d; done; app_run --apply
eq "media the account cannot read: root stays, reported" "1 1" "$(grep -c 'minidlna_uid="root"' /etc/rc.conf) $(has 'stays so, because dlna cannot read')"
apps_end
