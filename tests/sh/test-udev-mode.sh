#!/usr/bin/env bash
# 80-permissions.sh: a udev rule from no package that gives every user a device loses the "other" bits of its MODE
# (0666 -> 0660); comments, stricter modes and packaged rules stay.
REPO=$(cd "$(dirname "$0")/../.." && pwd); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
eval "$(sed -n '/^udev_mode_stream() {/,/^}/p' "$REPO/80-permissions.sh")"
printf '%s\n' '# KERNEL=="ttyS3", MODE="0666"' 'SUBSYSTEM=="tty", KERNEL=="ttyS[0-9]*", GROUP="dialout", MODE="0666"' \
  'KERNEL=="mem", MODE:="0644"' 'KERNEL=="sd*", MODE="0640"' 'KERNEL=="a", MODE="666", OPTIONS+="x", MODE="0602"' >"$T/r"
o=$(udev_mode_stream "$T/r")
eq "a comment stays" '# KERNEL=="ttyS3", MODE="0666"' "$(sed -n 1p <<<"$o")"
eq "0666 on the serial ports -> 0660, group kept" 'SUBSYSTEM=="tty", KERNEL=="ttyS[0-9]*", GROUP="dialout", MODE="0660"' "$(sed -n 2p <<<"$o")"
eq ":= with 0644 -> 0640" 'KERNEL=="mem", MODE:="0640"' "$(sed -n 3p <<<"$o")"
eq "a stricter mode stays" 'KERNEL=="sd*", MODE="0640"' "$(sed -n 4p <<<"$o")"
eq "both MODEs of one line, short form too" 'KERNEL=="a", MODE="660", OPTIONS+="x", MODE="0600"' "$(sed -n 5p <<<"$o")"
if (( EUID == 0 )); then
  mkdir -p /etc/udev/rules.d; R=/etc/udev/rules.d/60-zz-qa-serial.rules
  printf 'SUBSYSTEM=="tty", KERNEL=="ttyS[0-9]*", MODE="0666"\n' >"$R"
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nCURRENT_USER="root"\n' >>"$W/config.conf"
  (cd "$W" && yes | bash ./80-permissions.sh --apply >"$W/out" 2>&1)
  eq "--apply: the planted rule now 0660" 'SUBSYSTEM=="tty", KERNEL=="ttyS[0-9]*", MODE="0660"' "$(cat "$R")"
  eq "--apply: the change is in the log" 1 "$(grep -c "60-zz-qa-serial.rules: take the other bits out of MODE" "$W/out")"
  pk=$(dpkg -S /lib/udev/rules.d 2>/dev/null | head -1)
  f=$(ls /lib/udev/rules.d/*.rules 2>/dev/null | head -1)
  [[ -n $f ]] && eq "a packaged rule is untouched" 0 "$(grep -c "$f: take the other bits" "$W/out")"
  rm -f "$R"
  # a node the rule matches, held open by a user that is not root: only reported, the file stays; nobody: fixed.
  # A rootless container may not read another user's /proc/PID/fd, so a stand-in process tree (CP_PROC) holds it.
  R=/etc/udev/rules.d/61-zz-qa-dev.rules; N=/dev/zero; FP=$(mktemp -d)
  printf 'KERNEL=="zero", MODE="0666"\n' >"$R"
  mkdir -p "$FP/4242/fd"; ln -s "$N" "$FP/4242/fd/3"; echo upsmond >"$FP/4242/comm"; chown -R nobody "$FP/4242"
  (cd "$W" && yes | CP_PROC=$FP bash ./80-permissions.sh --apply >"$W/out2" 2>&1)
  eq "held by a non-root process: the rule is unchanged" 'KERNEL=="zero", MODE="0666"' "$(cat "$R")"
  eq "held by a non-root process: reported with the process" 1 "$(grep -c "61-zz-qa-dev.rules gives every user a device, but a service may reach it only that way.*$N is held open by upsmond (pid 4242, user nobody)" "$W/out2")"
  rm -rf "$FP/4242"
  (cd "$W" && yes | CP_PROC=$FP bash ./80-permissions.sh --apply >"$W/out3" 2>&1)
  eq "nobody holds it: the rule is fixed" 'KERNEL=="zero", MODE="0660"' "$(cat "$R")"
  rm -rf "$FP"
  rm -f "$R"; rm -rf "$W"
fi
rm -rf "$T"
echo "udev-mode: $pass passed, $fail failed"; (( fail == 0 ))
