#!/usr/bin/env bash
# 110-apps-desktop.sh: LightDM settings go into a [Seat] section and nowhere else (the real lightdm reads the result when it
# is installed), and every spelling of an auto-login is found: GDM's timed login and value 1, LightDM's guest and
# /etc/xdg, agetty -aUSER and continued lines, consoles that start a shell. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-login: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
# LightDM reads its files with GLib: a key above the first section stops it
command -v lightdm >/dev/null || cat >"$W/stub/lightdm" <<'S'
#!/bin/sh
[ -z "$QA_REFUSE" ] || { grep -q '^greeter-hide-users=true' /etc/lightdm/lightdm.conf && exit 1; }
awk '/^[ \t]*\[/ {s=1} !s && /^[ \t]*[^# \t]/ {bad=1} END {exit bad}' /etc/lightdm/lightdm.conf
S
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
{ cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nCURRENT_USER="perry"\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
run() { (cd "$W" && CP_TS=$2 bash ./110-apps-desktop.sh "$1" </dev/null >"$W/out" 2>&1); }
L=/etc/lightdm/lightdm.conf; X=/etc/xdg/lightdm/lightdm.conf.d; mkdir -p /etc/lightdm "$X" /etc/gdm3 /etc/systemd/system/getty@tty{2,3,4,5}.service.d
sec() { awk -v k="$1" '/^\[/ {s=$0} index($0, k "=") == 1 {printf "%s%s ", s, $0}' "$L"; }

cat >$L <<'C'
# allow-guest=true would show a guest session
# xserver-allow-tcp = True if TCP/IP connections are allowed
[LightDM]
# greeter-hide-users = True to hide the user list
#log-directory=/var/log/lightdm
[Seat:*]
#greeter-hide-users=false
user-session=xfce
allow-guest=true
C
printf '[Seat:*]\nautologin-guest=true\nautologin-user=quill\n' >$X/50-kiosk.conf
printf '[daemon]\nAutomaticLoginEnable=1\nAutomaticLogin=root\nTimedLoginEnable = true\nTimedLogin = quill\nTimedLoginDelay = 1\n' >/etc/gdm3/custom.conf
g=/etc/systemd/system/getty@tty
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty -aroot --noclear %%I $TERM\n' >${g}2.service.d/a.conf
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty \\\n  --autologin root \\\n  --noclear %%I $TERM\n' >${g}3.service.d/a.conf
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --skip-login --login-program /bin/bash %%I $TERM\n' >${g}4.service.d/a.conf
printf "[Service]\nExecStart=\nExecStart=-/sbin/agetty -o '-p -- \\\\\\\\u' --noclear %%I \$TERM\n" >${g}5.service.d/a.conf
c5=$(cat ${g}5.service.d/a.conf)
run --apply q1
lightdm --show-config >/dev/null 2>&1; eq "LightDM still reads its settings" 0 $?
eq "guest line changed where it is" "[Seat:*]allow-guest=false " "$(sec allow-guest)"
eq "commented key used in the seat section" "[Seat:*]greeter-hide-users=true " "$(sec greeter-hide-users)"
eq "missing key added to the seat section" "[Seat:*]xserver-allow-tcp=false " "$(sec xserver-allow-tcp)"
eq "documentation left alone" 4 "$(grep -cE '^# ?(allow-guest=true would|xserver-allow-tcp = True|greeter-hide-users = True|log-directory)|^#log-directory' $L)"
eq "guest auto-login off everywhere" "autologin-guest=false" "$(cat $X/50-kiosk.conf | grep '^autologin')"
eq "auto-login of another account in /etc/xdg" 1 "$(grep -c '^# disabled by cp scripts: autologin-user=quill' $X/50-kiosk.conf)"
eq "GDM: value 1 and the timed login" "AutomaticLoginEnable=false TimedLoginEnable=false " "$(grep LoginEnable /etc/gdm3/custom.conf | tr '\n' ' ')"
eq "agetty -aUSER" 'ExecStart=-/sbin/agetty --noclear %I $TERM' "$(tail -1 ${g}2.service.d/a.conf)"
eq "continued line: option gone, the rest kept" "0 1" "$(grep -c autologin ${g}3.service.d/a.conf) $(grep -c -- '--noclear %I' ${g}3.service.d/a.conf)"
eq "a shell instead of login is named at the end of the run" 1 "$(grep -c 'getty@tty4.service.d/a.conf.*without asking for a password' "$W/st/cp-warn-q1.txt")"
eq "the stock options are not" 0 "$(grep -c 'tty5' "$W/st/cp-warn-q1.txt")"
eq "a normal console is left alone" "$c5" "$(cat ${g}5.service.d/a.conf)"
s=$(cat $L $X/* /etc/gdm3/* ${g}*/a.conf); run --apply q2
eq "second run changes nothing" "$s" "$(cat $L $X/* /etc/gdm3/* ${g}*/a.conf)"
eq "second run reports no change" 0 "$(grep -cE 'CHANGED\] .*(LightDM|GDM|console|auto-login)' "$W/out")"
printf '#[Seat:*]\n#allow-guest=true\n#greeter-hide-users=true\n' >$L; run --apply q3
lightdm --show-config >/dev/null 2>&1; eq "a file that is all comments gets its own section" "0 [Seat:*]allow-guest=false " "$? $(sec allow-guest)"
if [[ -e $W/stub/lightdm ]]; then
  printf '[Seat:*]\nuser-session=xfce\n' >$L; QA_REFUSE=1 run --apply q4
  eq "a setting LightDM refuses is taken back, the others stay" "0 1" "$(grep -c '^greeter-hide-users' $L) $(grep -c '^allow-guest=false' $L)"
fi
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-login: $pass passed, $fail failed"; (( fail == 0 ))
