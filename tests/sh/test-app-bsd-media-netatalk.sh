#!/usr/bin/env bash
# lib/apps/bsd-media.sh, Netatalk: a weak afp.conf on the stand-in FreeBSD is repaired; the real server starts with it where there
# is a package (Ubuntu), else the settings alone are tested.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
{ apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq original-awk iproute2; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq netatalk; } >/dev/null 2>&1 </dev/null
real=1; command -v netatalk >/dev/null || { real=0; printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/netatalk; chmod 755 /usr/local/sbin/netatalk; }
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(netatalk)'; }
C=/usr/local/etc/afp.conf; mkdir -p /srv/share; for p in mount-note mount-log; do printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/$p; chmod 755 /usr/local/bin/$p; done
weak() { cat >$C <<'X'
;
; Netatalk 4.x configuration file
;
[Global]
uam list = uams_guest.so uams_clrtxt.so uams_dhx2.so
save password = yes
admin group = staff
hosts allow = 0.0.0.0/0
log file = /dev/null
cnid listen = 0.0.0.0:4700
fce notify script = /usr/local/bin/mount-note
[Homes]
basedir regex = /home
[Share]
path = /srv/share
follow symlinks = yes
root preexec = /usr/local/bin/mount-note $u
postexec = /usr/local/bin/mount-log
[Disk]
path = /
X
  chmod 666 $C; }
act() { grep -vE '^[[:space:]]*[#;]' $C | grep -cE -- "$1"; }
bsd; weak; svc netatalk; (( real )) && svc_hook netatalk "netatalk -d -F $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!" && "$FAKE/svc-do" restart netatalk
apps_conf 'NETATALK_HOSTS_ALLOW="192.0.2.0/24"' 'MEDIA_PROGRAMS_KEEP=(/usr/local/bin/mount-log)'; app_cycle $C
eq "no guests, no plain-text login, no saved passwords" "1 1" "$(act '^uam list = uams_dhx2.so$') $(act '^save password = no$')"
eq "no admin group, the README's network, no links" "0 1 1" "$(act '^admin group') $(act '^hosts allow = 192.0.2.0/24$') $(act '^follow symlinks = no$')"
eq "the whole disk is not shared, the share is" "0 1" "$(act '^path = /$') $(act '^path = /srv/share$')"
eq "unknown programs off, the README's stays; id database local; a log" "0 1 0 0" "$(act mount-note) $(act mount-log) $(act '^cnid listen') $(act '^log file')"
eq "only root changes it" "644 root:root" "$(mode $C)"
(( real )) && eq "the server runs with it" 0 "$(kill -0 "$(cat "$SD/real/netatalk")" 2>/dev/null; echo $?)"
bsd; weak; echo 'password = Kiln-Sash' >>$C; svc netatalk; apps_conf 'NETATALK_ADMIN_GROUP="staff"'; app_run --apply; eq "the README's admin group stays; passwords closed" "1 640 root:root" "$(act '^admin group = staff$') $(mode $C)"
bsd; printf ';\n; Netatalk 4.x configuration file\n;\n\n[Global]\n; Global server settings\n\n[Homes]\nbasedir regex = /usr/home\n\n; [my volume]\n; path = /path/to/volume\n' >$C; chmod 644 $C; cp $C "$HW/s"; svc netatalk; app_run --apply; eq "the port's own file: untouched" "" "$(diff "$HW/s" $C)$(grep CHANGED "$OUT")"
apps_end
