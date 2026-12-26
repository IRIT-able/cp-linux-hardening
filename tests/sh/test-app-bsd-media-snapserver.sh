#!/usr/bin/env bash
# lib/apps/bsd-media.sh, Snapcast: a weak snapserver.conf on the stand-in FreeBSD is repaired, the real server starts with it; the
# sections of version 0.32 and later (the port has 0.35).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need snapserver snapserver
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
C=/usr/local/etc/snapserver.conf; mkdir -p /usr/local/share/snapserver/snapweb /usr/local/share/snapserver/plug-ins; echo hi >/usr/local/share/snapserver/snapweb/index.html
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -f $C $C.sample; apps_conf 'REQUIRED_SERVICES=(snapcast)'; }
printf '#!/bin/sh\nsleep 9\n' >/usr/local/share/snapserver/plug-ins/meta_extra.py; chmod 755 /usr/local/share/snapserver/plug-ins/meta_extra.py
weak() { cat >$C <<X
[server]
datadir = /var/db/snapserver
[http]
port = 11780
doc_root = /etc
$2
[$1]
bind_to_address = 0.0.0.0
port = 11705
[stream]
port = 11704
source = pipe:///tmp/snapfifo?name=default
source = process:///usr/bin/yes?name=noise
source = tcp://0.0.0.0:4953?name=anyone
source = pipe:///tmp/snapfifo2?name=radio&controlscript=meta_extra.py&codec=flac
[logging]
sink = null
X
  chmod 666 $C; }
sec() { awk -v s="[$1]" -v k="$2" '/^\[/ { in_ = ($0 == s); next } in_ && index($0, k " =") == 1 { sub(/^[^=]*= */, ""); print }' $C | paste -sd,; }
mkdir -p /var/db/snapserver; bsd; weak tcp; svc snapserver; svc_hook snapserver "snapserver -c $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart snapserver
app_cycle $C
eq "control port local" "127.0.0.1 11705" "$(sec tcp bind_to_address) $(sec tcp port)"
eq "web pages of the package, a log" "/usr/local/share/snapserver/snapweb system" "$(sec http doc_root) $(sec logging sink)"
eq "no program, no open source, no unknown control script" "pipe:///tmp/snapfifo?name=default,pipe:///tmp/snapfifo2?name=radio&codec=flac" "$(sec stream source)"
eq "the port of the source that went is closed" 0 "$(ss -Hlnt | grep -c ':4953 ')"
eq "only root changes it" "644 root:root" "$(mode $C)"
eq "the server runs, control port on this machine" "0 127.0.0.1:11705" "$(kill -0 "$(cat "$SD/real/snapserver")"; echo $?) $(ss -Hlnt | awk '{ print $4 }' | grep ':11705$')"
bsd; weak tcp; svc snapserver; apps_conf 'SNAPSERVER_CONTROL_ANY="yes"' 'MEDIA_PROGRAMS_KEEP=(/usr/local/share/snapserver/plug-ins/meta_extra.py)'; app_run --apply
eq "the README's control port and script stay" "0.0.0.0 1" "$(sec tcp bind_to_address) $(sec stream source | grep -c meta_extra)"
# the port's version: other section names, nothing of the old ones is added
bsd; weak tcp-control; svc snapserver; app_cycle $C
eq "new sections: control port local, no old section" "127.0.0.1 0" "$(sec tcp-control bind_to_address) $(grep -c '^\[tcp\]' $C)"
bsd; printf '[http]\ndoc_root = /usr/local/share/snapserver/snapweb\n\n[tcp-control]\n#enabled = true\n#bind_to_address = ::\n\n[tcp-streaming]\n#port = 1704\n\n[stream]\nsource = pipe:///tmp/snapfifo?name=default\n\n[logging]\n#sink =\n' >$C; cp $C "$HW/stock"; svc snapserver; app_run --apply
eq "the port's own file: only the control port" "bind_to_address = 127.0.0.1" "$(diff "$HW/stock" $C | grep '^[<>]' | cut -c3-)"
eq "... in its section" 127.0.0.1 "$(sec tcp-control bind_to_address)"
# the port has no rc.d script: a server started by hand keeps its old settings until it is started again
bsd; weak tcp; rm -f /usr/local/etc/rc.d/snap*; ln -sf "$(command -v sleep)" "$HW/snapserver"; "$HW/snapserver" 60 & p=$!; sleep 0.3; app_run --apply; eq "started by hand: said" 1 "$(has 'or the new settings do not count')"; kill $p
apps_end
