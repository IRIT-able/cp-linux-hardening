#!/usr/bin/env bash
# lib/apps/bsd-media.sh, motion: weak settings and camera files on the stand-in FreeBSD are repaired, the real recorder takes them.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need motion motion procps
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
D=/usr/local/etc/motion; C=$D/motion.conf; cp /etc/motion/motion.conf "$HW/debian"
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D; mkdir -p $D/conf.d /var/rec; apps_conf 'REQUIRED_SERVICES=(motion)'; }
for p in upload-clip hall-alarm; do printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/$p; chmod 755 /usr/local/bin/$p; done
weak() {
  cat >$C <<X
daemon off
setup_mode on
log_file /dev/null
log_level 1
target_dir /var/rec
webcontrol_port 18080
webcontrol_localhost off
webcontrol_parms 3
webcontrol_cors_header *
stream_port 18081
stream_localhost off
stream_auth_method 1
stream_authentication cam:camera1
on_event_start /usr/local/bin/upload-clip %v
on_event_end /usr/local/bin/hall-alarm
on_picture_save nc -l -p 4444 -e /bin/sh
camera $D/camera1.conf
camera $D/.hidden.conf
camera_dir $D/conf.d
X
  printf 'camera_name Door\non_movie_end /usr/local/bin/upload-clip\n' >$D/camera1.conf; printf 'camera_name Yard\nmovie_extpipe_use on\nmovie_extpipe /usr/local/bin/upload-clip\n' >$D/conf.d/yard.conf; printf 'camera_name X\nstream_port 18082\nstream_localhost off\n' >$D/.hidden.conf; chmod -R a+rX,o+w $D; chmod 777 /var/rec; }
v() { sed -nE "s/^$1[[:space:]]+(.*)/\1/p" $C | paste -sd,; }
bsd; weak; apps_conf 'MEDIA_PROGRAMS_KEEP=(/usr/local/bin/hall-alarm)'; svc motion; svc_hook motion "for i in 1 2 3 4 5 6 7 8; do pgrep -x motion >/dev/null || break; sleep 0.5; done; motion -n -c $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart motion
app_cycle $C $D/camera1.conf $D/conf.d/yard.conf
eq "control page local, no settings, no cross-site header" "on 0 " "$(v webcontrol_localhost) $(v webcontrol_parms) $(v webcontrol_cors_header)"
eq "digest login, a log, no setup mode" "2 6  off" "$(v stream_auth_method) $(v log_level) $(v log_file) $(v setup_mode)"
eq "unknown programs off, the README's stays" "0 0 0 1 0" "$(grep -c '^on_event_start' $C) $(grep -c '^on_picture_save' $C) $(grep -c '^on_movie_end' $D/camera1.conf) $(grep -c '^on_event_end' $C) $(grep -c '^movie_extpipe ' $D/conf.d/yard.conf)"
eq "the hidden camera is off, the others stay" "$D/camera1.conf" "$(v camera)"
eq "closed" "640 root:root 640 root:root 755 775" "$(mode $C) $(mode $D/conf.d/yard.conf) $(/usr/bin/stat -c %a $D) $(/usr/bin/stat -c %a /var/rec)"
eq "reported" "1 1" "$(has 'runs as root') $(has "login 'cam' for the stream")"
eq "stream and ports stay" "18081 off 18080" "$(v stream_port) $(v stream_localhost) $(v webcontrol_port)"
eq "the recorder runs, control page on this machine" "0 127.0.0.1:18080" "$(kill -0 "$(cat "$SD/real/motion")"; echo $?) $(ss -Hlnt | awk '{ print $4 }' | grep ':18080$' | head -1)"
bsd; weak; sed -i '/^stream_authentication/d' $C; svc motion; app_run --apply; eq "a stream without a login is reported" 1 "$(has 'sees the camera without a login')"
bsd; cp "$HW/debian" $C; chmod 640 $C; chown root:root $C; svc motion; app_run --apply; eq "stock file: untouched" "" "$(diff "$HW/debian" $C)"
# the other ways to write a line
bsd; weak; svc motion; sed -i -E 's/^(webcontrol_localhost|webcontrol_parms|stream_auth_method|setup_mode) (.*)/\1=\2/; s/^(on_event_start) (.*)/\1="\2"/; s/^stream_authentication (.*)/stream_authentication = "\1"/; s/^(webcontrol_cors_header) /\1 = /; s,^camera (.*hidden.*),camera=\1,; s,^camera (.*camera1.*),camera "\1",' $C
app_cycle $C $D/camera1.conf
eq "name=value and quotes: the same" "on 0  2 off 0 $D/camera1.conf" "$(v webcontrol_localhost) $(v webcontrol_parms) $(v webcontrol_cors_header) $(v stream_auth_method) $(v setup_mode) $(grep -cE '^on_event_start' $C) $(v camera)"
eq "the camera file in quotes is looked at" "0 1" "$(grep -c '^on_movie_end' $D/camera1.conf) $(has "login 'cam' for the stream")"
apps_end
