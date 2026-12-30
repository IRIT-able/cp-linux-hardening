#!/usr/bin/env bash
# README_SETTINGS for kernel settings (lib/readme-set.sh): an entry for /etc/sysctl.conf or a file of /etc/sysctl.d (FreeBSD:
# /etc/sysctl.conf) never fails only because the file lacks the key. The key is asked of the kernel (sysctl -n): one it knows
# goes into the file and is set live, a file read later at boot that sets it otherwise is named and corrected, one it does
# not know is refused with that reason; FreeBSD allow_wx=0 waits while an nxstack reads 0. The config check (lib/config-check.sh) says the same offline by the name alone,
# proposes the line for a README sentence that names a kernel setting with its value in brackets, and takes no kernel
# setting for a port (net.inet.ip.check_interface).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
K=$HW/kernel   # the stand-in kernel: one file a key, its running value inside
kernel() { # KEY=VALUE ...: the keys this kernel knows; a stand-in sysctl in front of the real one
  rm -rf "$K"; mkdir -p "$K"; local x; for x; do printf '%s\n' "${x#*=}" >"$K/${x%%=*}"; done
  printf '#!/bin/bash\nK=%s\n%s\n' "$K" 'n=0; [[ $1 == -n ]] && { n=1; shift; }; [[ $1 == -w ]] && shift
case $1 in
  *=*) k=${1%%=*}; [[ -f $K/$k ]] || { echo "sysctl: cannot stat $k: No such file or directory" >&2; exit 255; }; printf "%s\n" "${1#*=}" >"$K/$k"; echo "$k = ${1#*=}" ;;
  ?*) [[ -f $K/$1 ]] || { echo "sysctl: cannot stat $1: No such file or directory" >&2; exit 255; }; if (( n )); then cat "$K/$1"; else echo "$1 = $(cat "$K/$1")"; fi ;;
esac' >"$FAKE/sysctl"; chmod 755 "$FAKE/sysctl"
}
live() { cat "$K/$1" 2>/dev/null; }
S=/etc/sysctl.conf; SDD=/etc/sysctl.d
keep=$HW/keep; mkdir -p "$keep"; [[ -e $S ]] && cp -a $S "$keep/"; [[ -d $SDD ]] && cp -a $SDD "$keep/"
restore() { rm -rf $S $SDD; [[ -e $keep/sysctl.conf ]] && cp -a "$keep/sysctl.conf" $S; [[ -d $keep/sysctl.d ]] && cp -a "$keep/sysctl.d" $SDD; return 0; }
trap 'restore; apps_stop; rm -rf "$HW"' EXIT

# ---------- Linux: a key the file does not hold yet ----------
apps_env linux ""; restore; rm -rf $SDD; mkdir -p $SDD
printf '# kernel settings\n#net.ipv4.ip_forward=1\nkernel.kptr_restrict=1\n' >$S
kernel fs.protected_fifos=0 net.ipv4.ip_forward=0 kernel.kptr_restrict=1
apps_conf "README_SETTINGS=('- | $S | fs.protected_fifos | 2' '- | $S | net.ipv4.ip_forward | 0')"
app_cycle $S
eq "missing key: it is added to the file" "fs.protected_fifos=2" "$(grep '^fs.protected_fifos' $S)"
eq "missing key: the file's other lines stay" "kernel.kptr_restrict=1" "$(grep '^kernel' $S)"
eq "missing key: it is set live" 2 "$(live fs.protected_fifos)"
eq "missing key: never refused" 0 "$(grep -c 'nothing done for it\|has no fs.protected_fifos\|refused' "$OUT")"
eq "a key already right in the kernel and missing in the file: written, not set live again" "1 0" "$(grep -c '^net.ipv4.ip_forward=0' $S) $(grep -c 'net.ipv4.ip_forward: running' "$OUT")"
# a file of /etc/sysctl.d that is not there yet
rm -f $SDD/60-readme.conf; kernel kernel.dmesg_restrict=0
: >"$CONF"; apps_conf "README_SETTINGS=('- | $SDD/60-readme.conf | kernel.dmesg_restrict | 1')"
app_cycle $SDD/60-readme.conf
eq "new sysctl.d file: made with the key" "kernel.dmesg_restrict=1" "$(cat $SDD/60-readme.conf 2>/dev/null)"
eq "new sysctl.d file: set live" 1 "$(live kernel.dmesg_restrict)"

# ---------- Linux: a later file sets it otherwise ----------
apps_env linux ""; restore; rm -rf $SDD; mkdir -p $SDD
printf 'vm.swappiness = 30\n' >$SDD/10-early.conf
printf '# local\nkernel.randomize_va_space = 0\nvm.swappiness = 60\n' >$SDD/90-local.conf
printf '# kernel settings\n' >$S
kernel kernel.randomize_va_space=0 vm.swappiness=60
apps_conf "README_SETTINGS=('- | $SDD/50-readme.conf | kernel.randomize_va_space | 2')"
app_cycle $SDD/50-readme.conf $SDD/90-local.conf $SDD/10-early.conf
eq "later file: the README's file has it" "kernel.randomize_va_space=2" "$(cat $SDD/50-readme.conf 2>/dev/null)"
eq "later file: it is named" 1 "$(has "$SDD/90-local.conf sets kernel.randomize_va_space = 0 and is read after $SDD/50-readme.conf")"
eq "later file: corrected there, its other lines stay" "kernel.randomize_va_space = 2|vm.swappiness = 60" "$(grep -v '^#' $SDD/90-local.conf | paste -sd'|' -)"
eq "later file: set live" 2 "$(live kernel.randomize_va_space)"
eq "an earlier file is left alone" "vm.swappiness = 30" "$(cat $SDD/10-early.conf)"

# ---------- Linux: a key the kernel does not know ----------
apps_env linux ""; restore; printf '# kernel settings\n' >$S
kernel kernel.kptr_restrict=1
apps_conf "README_SETTINGS=('- | $S | net.ipv4.tcp_bogus_thing | 1')"
app_cycle $S
eq "unknown key: refused with the reason" 1 "$(has "the running kernel has no setting net.ipv4.tcp_bogus_thing")"
eq "unknown key: the file stays as it was" "# kernel settings" "$(cat $S)"
restore

# ---------- FreeBSD ----------
apps_env freebsd ""; restore; printf 'security.bsd.see_other_uids=0\n' >$S; printf 'net.inet.ip.check_interface=0\n' >$S.local
kernel net.inet.ip.check_interface=0 security.bsd.see_other_uids=0 net.inet.tcp.blackhole=0
apps_conf "README_SETTINGS=('- | $S | net.inet.ip.check_interface | 1' '- | $S | net.inet.tcp.blackhole | 2' '- | $S | kern.no_such_oid | 1')"
app_cycle $S $S.local
eq "FreeBSD: the missing keys go into sysctl.conf, key=value" "security.bsd.see_other_uids=0|net.inet.ip.check_interface=1|net.inet.tcp.blackhole=2" "$(paste -sd'|' $S)"
eq "FreeBSD: set live" "1 2" "$(live net.inet.ip.check_interface) $(live net.inet.tcp.blackhole)"
eq "FreeBSD: sysctl.conf.local, read later, named and corrected" "1 1" "$(has "$S.local sets net.inet.ip.check_interface = 0") $(grep -c '^net.inet.ip.check_interface=1$' $S.local)"
eq "FreeBSD: an unknown key is refused" 1 "$(has "the running kernel has no setting kern.no_such_oid")"
eq "FreeBSD: check_interface opens no port" 0 "$(grep -c 'port 1\b\|listens on port' "$OUT")"
rm -f $S.local
# allow_wx=0 while an nxstack reads 0 would stop every new process: neither written nor set live, and named; with nxstack 1 it is made
apps_env freebsd ""; printf 'security.bsd.see_other_uids=0\n' >$S
kernel kern.elf64.allow_wx=1 kern.elf32.allow_wx=1 kern.elf64.nxstack=0 kern.elf32.nxstack=1
apps_conf "README_SETTINGS=('- | $S | kern.elf64.allow_wx | 0')"
app_cycle $S
eq "FreeBSD wx, nxstack 0: not in the file" 0 "$(grep -c allow_wx $S)"
eq "FreeBSD wx, nxstack 0: not set live" 1 "$(live kern.elf64.allow_wx)"
eq "FreeBSD wx, nxstack 0: named" 1 "$(has "kern.elf64.allow_wx=0 is not made while kern.elf64.nxstack reads 0")"
kernel kern.elf64.allow_wx=1 kern.elf32.allow_wx=1 kern.elf64.nxstack=1 kern.elf32.nxstack=1
app_cycle $S
eq "FreeBSD wx, nxstack 1: in the file and live" "1 0" "$(grep -c '^kern.elf64.allow_wx=0$' $S) $(live kern.elf64.allow_wx)"
restore

# ---------- the config check, offline ----------
CC="$REPO/lib/config-check.sh"; W=$HW/cc; mkdir -p "$W"
cat >"$W/README.html" <<'EOF'
<html><body><h1>Tamarind Clinic</h1>
<p>The kernel must keep processes from writing into FIFOs of other users in sticky folders (fs.protected_fifos [2]).</p>
<p>Kernel pointers must stay hidden from ordinary users (kernel.kptr_restrict (1)).</p>
<h2>Authorized Administrators</h2><ul><li>orla (you)</li></ul>
<h2>Authorized Users</h2><ul><li>pim</li></ul>
</body></html>
EOF
ccconf() { # os entries...: the config
  local os=$1 ex=$REPO/config.conf.example; shift; [[ $os == freebsd ]] && ex=$REPO/freebsd/config.conf.example
  cp "$ex" "$W/config.conf"; printf 'AUTHORIZED_ADMINS=(orla)\nAUTHORIZED_USERS=(pim)\nCURRENT_USER="orla"\nGROUP_ADD=()\n' >>"$W/config.conf"
  { echo "README_SETTINGS=("; printf "  '%s'\n" "$@"; echo ")"; } >>"$W/config.conf"
}
ccrun() { ccconf "$@"; bash "$CC" --offline --os "$1" --config "$W/config.conf" --readme "$W/README.html" </dev/null 2>&1; }   # os entries... -> the check's output, offline
ccon() { ccconf "$@"; PATH=$FAKE:$PATH bash "$CC" --os "$1" --config "$W/config.conf" --readme "$W/README.html" </dev/null 2>&1; }   # ... on this machine
part3() { sed -n '/^3\./,/^4\./p' <<<"$1"; }
o=$(ccrun linux "- | $S | fs.protected_fifos | 2" "- | $SDD/60-readme.conf | kernel.kptr_restrict | 1")
eq "check: a known kernel setting the file lacks is no problem" "  none" "$(part3 "$o" | sed -n 2p)"
eq "check: README sentences covered by the lines" 0 "$(grep -c 'not in the config: .*fs.protected_fifos\|not in the config: .*kernel.kptr_restrict' <<<"$o")"
o=$(ccrun linux "- | $S | kernel.kptr_restrict | 1")
eq "check: the README sentence's line is proposed" 1 "$(grep -cF "could go in: README_SETTINGS('- | /etc/sysctl.conf | fs.protected_fifos | 2')" <<<"$o")"
o=$(ccrun linux "- | $S | kernl.kptr_restrict | 1" "- | $S | fs.protected_fifos | 2")
eq "check: a name that is no kernel setting is named" 1 "$(grep -c 'kernl.kptr_restrict is no name of a kernel setting' <<<"$o")"
o=$(ccrun freebsd "- | $S | net.inet.ip.check_interface | 1" "- | $S | fs.protected_fifos | 2" "- | $S | kernel.kptr_restrict | 1")
eq "check, FreeBSD: check_interface opens no port" 0 "$(grep -c 'opens port\|FW_ALLOW' <<<"$(part3 "$o")")"
eq "check, FreeBSD: nothing in part 3" "  none" "$(part3 "$o" | sed -n 2p)"
# on the machine itself: the kernel is asked; for another system's config (--os freebsd here) the name tells it
apps_env linux ""; restore; printf '# kernel settings\n' >$S; kernel fs.protected_fifos=0 kernel.kptr_restrict=1
o=$(ccon linux "- | $S | fs.protected_fifos | 2" "- | $S | kernel.kptr_restrict | 1")
eq "check here: a key the kernel knows and the file lacks is no problem" "  none" "$(part3 "$o" | sed -n 2p)"
o=$(ccon linux "- | $S | net.ipv4.tcp_bogus_thing | 1" "- | $S | fs.protected_fifos | 2" "- | $S | kernel.kptr_restrict | 1")
eq "check here: a key the kernel does not know is named" 1 "$(grep -c 'the running kernel has no setting net.ipv4.tcp_bogus_thing' <<<"$(part3 "$o")")"
o=$(ccon freebsd "- | $S | net.inet.ip.check_interface | 1" "- | $S | fs.protected_fifos | 2" "- | $S | kernel.kptr_restrict | 1")
eq "check, FreeBSD config: check_interface opens no port and may be missing from the file" "  none" "$(part3 "$o" | sed -n 2p)"
restore
apps_end
