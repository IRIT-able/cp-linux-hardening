#!/usr/bin/env bash
# 80-permissions.sh: an /etc/fstab line that mounts /dev/shm with exec, suid or dev (or defaults alone) gets
# noexec,nosuid,nodev, and /dev/shm is remounted with them; a line that has them, other mounts and comments stay.
# SYSDIR_PERM_FIX="no" only reports. Runs as root in a container (mount and mountpoint are stand-ins).
if (( EUID != 0 )); then echo "shm-mount: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -a /etc/fstab "$W/fstab.orig" 2>/dev/null
trap 'if [[ -f $W/fstab.orig ]]; then cp -a "$W/fstab.orig" /etc/fstab; else rm -f /etc/fstab; fi; rm -rf "$W"' EXIT
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/state"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/mountpoint"
printf '#!/bin/sh\necho "$*" >>%s/mounts\n' "$W" >"$W/stub/mount"; chmod 755 "$W/stub/"*
export PATH="$W/stub:$PATH"
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$1 CP_ASSUME_YES=1 bash ./80-permissions.sh "${2:---apply}" </dev/null >"$W/out" 2>&1); }
plant() { cat >/etc/fstab <<'E'
# /etc/fstab: static file system information.
UUID=0f1e-office /               ext4    errors=remount-ro 0       1
tmpfs		/dev/shm	tmpfs	defaults,exec,suid,size=512m	0	0
# tmpfs /dev/shm tmpfs exec 0 0
tmpfs /var/shop/cache tmpfs rw,size=64m 0 0
E
}
conf; plant; s=$(cat /etc/fstab); run a1 --audit
eq "audit names the line" 1 "$(grep -c "REPORT.*/etc/fstab mounts /dev/shm with 'defaults,exec,suid,size=512m'" "$W/out")"
eq "audit changes nothing" "$s 0" "$(cat /etc/fstab) $(cat "$W/mounts" 2>/dev/null | wc -l)"
run p1
eq "exec and suid go, noexec,nosuid,nodev come, the layout stays" "$(printf 'tmpfs\t\t/dev/shm\ttmpfs\tdefaults,size=512m,noexec,nosuid,nodev\t0\t0')" "$(grep -E '^tmpfs[[:space:]]+/dev/shm' /etc/fstab)"
eq "the other lines stay" "$(grep -v '^tmpfs[[:space:]]*/dev/shm' <<<"$s")" "$(grep -v '^tmpfs[[:space:]]*/dev/shm' /etc/fstab)"
eq "/dev/shm is remounted with them" "-o remount,noexec,nosuid,nodev /dev/shm" "$(cat "$W/mounts")"
eq "a copy of fstab is kept" 1 "$(ls "$W"/state/cp-backup/*/etc/fstab 2>/dev/null | wc -l)"
: >"$W/mounts"; run p2
eq "second run: nothing to do" "0 1 0" "$(grep -c 'CHANGED.*fstab' "$W/out") $(grep -c 'OK.*no /dev/shm line without noexec,nosuid,nodev' "$W/out") $(wc -l <"$W/mounts")"
# A line that already has the options (any order, /run/shm), and one with defaults after them, which undoes them.
printf 'tmpfs /run/shm tmpfs rw,nosuid,nodev,noexec 0 0\n' >/etc/fstab; s=$(cat /etc/fstab); run c1
eq "a line with all three stays" "$s" "$(cat /etc/fstab)"
printf 'tmpfs /dev/shm tmpfs noexec,nosuid,nodev,defaults 0 0\n' >/etc/fstab; run c2
eq "defaults after them: the three come last" "tmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0" "$(cat /etc/fstab)"
# The config says to leave it.
plant; conf 'SYSDIR_PERM_FIX="no"'; s=$(cat /etc/fstab); : >"$W/mounts"; run k1
eq "SYSDIR_PERM_FIX=no: reported, left" "$s 1 0" "$(cat /etc/fstab) $(grep -c 'fstab /dev/shm options left (SYSDIR_PERM_FIX=no)' "$W/out") $(wc -l <"$W/mounts")"
(( fail )) && grep -B2 -A6 'fstab' "$W/out" | head -30
echo "shm-mount: $pass passed, $fail failed"; (( fail == 0 ))
