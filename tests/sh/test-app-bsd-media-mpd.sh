#!/usr/bin/env bash
# lib/apps/bsd-media.sh, MPD: a weak musicpd.conf on the stand-in FreeBSD is repaired, the real daemon starts with it; the port's
# own file (the sample with the port's changes).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need mpd mpd
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
ln -sf "$(command -v mpd)" /usr/local/bin/musicpd
C=/usr/local/etc/musicpd.conf; S=/var/mpd
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $S; mkdir -p $S/music $S/.mpd/playlists; chown -R mpd $S; apps_conf 'REQUIRED_SERVICES=(musicpd)'; }
printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/bin/tap-sound; printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/bin/hall-amp; chmod 755 /usr/local/bin/{tap-sound,hall-amp}
weak() { cat >$C <<'X'
music_directory		"/var/mpd/music"
playlist_directory	"/var/mpd/.mpd/playlists"
db_file			"/var/mpd/.mpd/database"
pid_file		"/var/mpd/.mpd/pid"
state_file		"/var/mpd/.mpd/state"
log_file		"/dev/null"
user			"root"
bind_to_address		"0.0.0.0"
port			"16600"
max_connections		"5000"
follow_outside_symlinks	"yes"
zeroconf_enabled	"yes"
password		"music@read,add,control,admin"
password		"Kiln-Sash-2027@read"
default_permissions	"read,add,control,admin"
audio_output {
	type		"null"
	name		"Hall"
}
audio_output {
	type		"pipe"
	name		"Copy"
	command		"/usr/local/bin/tap-sound --all"
}
audio_output {
	type		"pipe"
	name		"Amp"
	command		"/usr/local/bin/hall-amp"
}
X
  chmod 644 $C; chown root:root $C; echo x >$S/.mpd/state; chown root $S/.mpd/state; chmod 777 $S/.mpd; }
v() { sed -nE "s/^$1[[:space:]]+\"([^\"]*)\".*/\1/p" $C | tail -1; }
bsd; weak; svc musicpd; svc_hook musicpd "musicpd --no-daemon $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart musicpd
apps_conf 'MEDIA_PROGRAMS_KEEP=(/usr/local/bin/hall-amp)' 'MPD_MAX_CONNECTIONS="20"'
app_cycle $C
eq "own account, limit, no links, no announcement, read-only, a log" "mpd 20 no no read syslog" "$(v user) $(v max_connections) $(v follow_outside_symlinks) $(v zeroconf_enabled) $(v default_permissions) $(v log_file)"
eq "the output into an unknown program is off, the README's and the plain one stay" "2 1 0" "$(grep -c '^audio_output' $C) $(grep -c '^.command.*hall-amp' $C) $(grep -c '^[[:space:]]*command.*tap-sound' $C)"
eq "weak password reported, none shown" "1 0" "$(has "'read,add,control,admin' has a weak password") $(cat "$OUT" | grep -cE 'music@|Kiln')"
eq "closed, state for its account" "640 root:audio mpd 755" "$(mode $C) $(/usr/bin/stat -c %U $S/.mpd/state) $(/usr/bin/stat -c %a $S/.mpd)"
eq "port and address stay" "16600 0.0.0.0" "$(v port) $(v bind_to_address)"
eq "the daemon runs as its own account and listens" "mpd 1" "$(ps -o user= -p "$(cat "$SD/real/musicpd")") $(ss -Hlnt | grep -c ':16600 ')"
# nobody has set a password and it listens everywhere: reported only
bsd; weak; sed -i '/^password/d; /^default_perm/d' $C; svc musicpd; app_run --apply; eq "no password: reported" 1 "$(has 'everybody who reaches it may control it')"
# the port's file: the sample, with the port's paths and the unix socket
bsd; sed -E 's,^#?(music_directory|playlist_directory|db_file|log_file|pid_file|state_file|sticker_file)[[:space:]]+"[^"$]*/([^"/]*)",\1\t\t"/var/mpd/.mpd/\2",; s,^#?user[[:space:]].*,user "mpd",; s,^#?bind_to_address.*,bind_to_address "/var/mpd/.mpd/socket",' /etc/mpd.conf >$C; cp $C "$HW/stock"; svc musicpd; app_run --apply
eq "stock file: the two lines it does not say, nothing taken away" "0 follow_outside_symlinks \"no\" zeroconf_enabled \"no\"" "$(diff "$HW/stock" $C | grep '^<' | grep -vcE 'zeroconf|follow') $(diff "$HW/stock" $C | grep '^>' | cut -c3- | paste -sd' ')"
eq "stock file: no report about control" 0 "$(has 'may control it')"
# an output with a login of its own, a comment behind the bracket, settings in a second file, no account named
bsd; weak; svc musicpd; sed -i '/^password/d; /^default_perm/d; /^user/d' $C; printf 'audio_output { # the hall\n\ttype "shout"\n\tpassword "hackme77"\n\tuser "source"\n}\ninclude "musicpd.d/*.conf"\n' >>$C
mkdir -p /usr/local/etc/musicpd.d; printf 'audio_output {\n\ttype "pipe"\n\tname "Copy2"\n\tcommand "/usr/local/bin/tap-sound"\n}\n' >/usr/local/etc/musicpd.d/more.conf; chmod 644 /usr/local/etc/musicpd.d/more.conf; I=/usr/local/etc/musicpd.d/more.conf; app_cycle $C $I
eq "the login of an output is no password of the server" "1 0 0" "$(has 'everybody who reaches it may control it') $(grep -c '^default_permissions' $C) $(grep -c 'hackme77' "$OUT")"
eq "no account named: mpd, not root" "mpd" "$(v user)"
eq "the second file is looked at too" "0 640" "$(grep -c '^audio_output' $I) $(/usr/bin/stat -c %a $I)"
bsd; weak; svc musicpd; sed -i '/^password/d' $C; echo 'include "musicpd.d/more.conf"' >>$C; printf 'password "music@read,add,control,admin"\n' >$I; app_run --apply; eq "a password in the second file counts" "0 1" "$(has 'no password is set') $(has "a weak password")"; rm -r /usr/local/etc/musicpd.d
bsd; weak; svc musicpd; chown root:root $S/music; chmod 700 $S/music; app_cycle $C; eq "music only root can read: root stays, reported" "root 1 100" "$(v user) $(has 'cannot read /var/mpd/music') $(v max_connections)"
# a line it cannot read, written after it was started: left alone and not restarted, it would not come back
bsd; weak; svc musicpd; echo 'port 16601' >>$C; cp $C "$HW/s"; app_run --apply; eq "a broken file: left, not restarted, reported" " 1" "$(diff "$HW/s" $C)$(svc_calls) $(has 'already fails')"
eq "MPD refuses that line too" 1 "$(timeout 5 musicpd --no-daemon $C 2>&1 | grep -c 'line [0-9]')"
apps_end
