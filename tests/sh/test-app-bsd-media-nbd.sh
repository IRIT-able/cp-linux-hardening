#!/usr/bin/env bash
# lib/apps/bsd-media.sh, nbd-server: a weak config on the stand-in FreeBSD is repaired, the real server starts with it; root stays
# where another account could not use an export.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need nbd-server nbd-server openssl procps
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D; mkdir -p $D/conf.d /var/db/images /srv/nbd; apps_conf 'REQUIRED_SERVICES=(nbd-server)'; }
D=/usr/local/etc/nbd-server; C=$D/config; id nbd >/dev/null 2>&1 || useradd -r nbd
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/count-clients; chmod 755 /usr/local/bin/count-clients
weak() {
  cat >$C <<X
[generic]
	user = root
	group = root
	allowlist = true
	port = 11809
	includedir = $D/conf.d
	tlsprio = NORMAL:+VERS-TLS1.0
[room]
	exportname = /srv/nbd/room.img
	authfile = $D/allow
	prerun = /usr/local/bin/count-clients
[library]
	exportname = /var/db/images/library.img
	authfile = $D/allow-library
[system]
	exportname = /usr/local/etc/rc.d
[database]
	exportname = /var/db/mysql/ibdata1
X
  printf '[lent]\n\texportname = /srv/nbd/lent.img\n' >$D/conf.d/lent.conf; printf '192.0.2.0/24\n0.0.0.0/0\n' >$D/allow; printf '192.0.2.7\n' >$D/allow-library
  for f in /srv/nbd/room.img /srv/nbd/lent.img /var/db/images/library.img; do head -c 65536 /dev/zero >$f; chown root:root $f; chmod 666 $f; done; chmod 666 $C $D/allow; }
act() { grep -vE '^[[:space:]]*#' "${2:-$C}" | grep -cE -- "$1"; }
bsd; weak; svc nbd-server; svc_hook nbd-server "nbd-server -d -C $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart nbd-server; apps_conf 'NBD_READONLY_EXPORTS=(library)'
app_cycle $C $D/conf.d/lent.conf $D/allow /srv/nbd/room.img
eq "own account, no list, TLS 1.2" "1 1 1 0" "$(act 'user = nbd') $(act 'group = nbd') $(act 'allowlist = false') $(act tlsprio)"
eq "no export of the system, the images stay" "0 0 1 1" "$(act 'exportname = /usr/local/etc') $(act 'exportname = /var/db/mysql') $(act 'exportname = /srv/nbd/room.img') $(act 'exportname = /var/db/images/library.img')"
eq "read-only as the README says" 1 "$(act 'readonly = true')"
eq "no unknown program, no line for every address" "0 192.0.2.0/24" "$(act prerun) $(grep -v '^#' $D/allow)"
eq "images: the server's own" "644 nbd:root 644 nbd:root" "$(mode /srv/nbd/room.img) $(mode /srv/nbd/lent.img)"
eq "settings only root's" "644 root:root 644 root:root" "$(mode $C) $(mode $D/allow)"
eq "an open export is reported, the others not" "1 0" "$(has "every address may use the export 'lent'") $(has "the export 'room'")"
eq "the server runs as its own account and listens" "nbd 1" "$(ps -o user= -p "$(cat "$SD/real/nbd-server")") $(ss -Hlnt | grep -c ':11809 ' | sed 's/[2-9]/1/')"
bsd; weak; svc nbd-server; chown 1500 /srv/nbd/lent.img; apps_conf 'MEDIA_PROGRAMS_KEEP=(/usr/local/bin/count-clients)'; app_run --apply
eq "an image of somebody else: root stays, reported; the README's program stays" "1 1 1" "$(act 'user = root') $(has 'stays so: /srv/nbd/lent.img belongs to') $(act prerun)"
bsd; printf '[generic]\n\tuser = nbd\n\tgroup = nbd\n[room]\n\texportname = /srv/nbd/room.img\n\tauthfile = %s/allow\n' $D >$C; echo 192.0.2.0/24 >$D/allow; chmod 644 /srv/nbd/room.img; cp $C "$HW/s"; svc nbd-server; app_run --apply; eq "a good file: untouched" "" "$(diff "$HW/s" $C)$(grep CHANGED "$OUT")"
# a list and a key only root can read: the server would let everybody in, or nobody
bsd; weak; svc nbd-server; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=nbd -keyout $D/key.pem -out $D/cert.pem -days 2 2>/dev/null; chmod 600 $D/key.pem $D/allow $D/allow-library; sed -i "s,^\[generic\],&\n\tcertfile = $D/cert.pem\n\tkeyfile = $D/key.pem\n\tcacertfile = $D/cert.pem," $C; app_cycle $C $D/allow $D/key.pem
eq "its account reads the lists and the key" "1 640 root:nbd 640 root:nbd 640 root:nbd" "$(act 'user = nbd') $(mode $D/allow) $(mode $D/allow-library) $(mode $D/key.pem)"
bsd; weak; svc nbd-server; mkdir -p /root/lists; chmod 700 /root/lists; mv $D/allow /root/lists/allow; sed -i "s,$D/allow\$,/root/lists/allow," $C; app_run --apply; eq "a list in a closed folder: root stays, reported" "1 1" "$(act 'user = root') $(has 'nbd cannot enter /root')"; rm -r /root/lists
# a list with nothing but every address; nothing to hand out but the system
bsd; weak; svc nbd-server; echo 0.0.0.0/0 >$D/allow; app_run --apply; eq "the only line of a list stays, reported" "0.0.0.0/0 1" "$(cat $D/allow) $(has "every address may use the export 'room'")"
bsd; svc nbd-server; printf '[generic]\n\tuser = nbd\n[system]\n\texportname = /usr/local/etc/rc.d\n' >$C; app_run --apply; eq "the last export stays, reported" "1 1" "$(act 'exportname = /usr/local/etc/rc.d') $(has 'nothing but folders of the system')"
# the port has no rc.d script: a server started by hand keeps its old settings until it is started again
bsd; weak; sed -i 's/user = root/user = nbd/; s/group = root/group = nbd/' $C; nbd-server -d -C $C & p=$!; sleep 1; rm -f /usr/local/etc/rc.d/nbd*; app_run --apply; eq "started by hand: said" 1 "$(has 'or the new settings do not count')"; kill $p
apps_end
