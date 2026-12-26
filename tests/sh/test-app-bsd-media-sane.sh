#!/usr/bin/env bash
# lib/apps/bsd-media.sh, SANE: weak saned.conf, net.conf and driver lists on the stand-in FreeBSD are repaired; the real saned and
# scanimage take the folder.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need saned sane-utils
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D; mkdir -p $D; cp -r /etc/sane.d/. $D; rm -f $D/dll.d/*; mkdir -p $D/dll.d; }
D=/usr/local/etc/sane.d; id saned >/dev/null 2>&1 || useradd -r saned
act() { grep -vE '^[[:space:]]*(#|$)' "$1" | paste -sd' '; }
bsd; apps_conf 'REQUIRED_SERVICES=(saned)' 'SANE_NET_KEEP=(scan.example.org)'; printf '+\n0.0.0.0/0\n192.0.2.0/24\ndata_portrange = 10000 - 10100\n' >$D/saned.conf; printf 'connect_timeout = 5\nscan.example.org\n198.51.100.9\n' >$D/net.conf; echo extra >$D/dll.d/extra; echo hp >$D/dll.d/hplip; echo hp >$D/dll.d/hplip.sample; chmod 666 $D/saned.conf; printf 'saned_enable="YES"\nsaned_uid="root"\n' >/etc/rc.conf; svc saned 6566
app_cycle $D/saned.conf $D/net.conf $D/dll.d/extra $D/dll.d/hplip /etc/rc.conf
eq "only the README's network scans" "192.0.2.0/24 data_portrange = 10000 - 10100" "$(act $D/saned.conf)"
eq "only the README's scanner host" "connect_timeout = 5 scan.example.org" "$(act $D/net.conf)"
eq "unknown driver list off, the package's stays" " hp" "$(act $D/dll.d/extra) $(act $D/dll.d/hplip)"
eq "own account, only root changes it" "saned_uid=\"saned\" 644 root:root" "$(tail -1 /etc/rc.conf) $(mode $D/saned.conf)"
eq "scanimage reads the folder" 0 "$(SANE_CONFIG_DIR=$D scanimage -L >/dev/null 2>&1; echo $?)"
bsd; cp -r $D "$HW/s"; app_run --apply; eq "stock folder: untouched, also when nothing asks for it" "" "$(diff -r "$HW/s" $D)$(grep CHANGED "$OUT")"
# a driver list made by hand for a driver a package brought
bsd; _stand_in pkg 'echo /usr/local/lib/sane/libsane-test.so.1'; mkdir -p /usr/local/lib/sane; ln -sf "$(ls -d /usr/lib/*/sane/libsane-test.so* | head -1)" /usr/local/lib/sane/libsane-test.so.1; echo test >$D/dll.d/test-scanner; echo spy >$D/dll.d/spy; app_run --apply
eq "a list of a package's driver stays, another goes" "1 0" "$(grep -c '^test' $D/dll.d/test-scanner) $(grep -c '^spy' $D/dll.d/spy)"
apps_end
