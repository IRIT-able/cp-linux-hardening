#!/usr/bin/env bash
# 90-sysctl.sh: the values are right at the next boot too. Files in /usr/local/lib/sysctl.d, linked files and "-key"
# or slash lines count; 99-sysctl.conf is a link to sysctl.conf again; a masked systemd-sysctl.service comes back; a
# required VPN keeps its forwarding; a crash handler run by an interpreter; IPv6 per interface; a GRUB file without a
# last newline. Runs as root in a container (tests/run-tests.sh). sysctl and systemctl are stand-ins with set answers.
if (( EUID != 0 )); then echo "sysctl-boot: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -x /lib/systemd/systemd-sysctl ]] || { echo "sysctl-boot: no systemd-sysctl here - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir -p "$W/fake" "$W/state" /usr/local/lib/sysctl.d /etc/sysctl.d /etc/default
cp -a /etc/sysctl.conf "$W/sysctl.conf.orig" 2>/dev/null
SL=/etc/sysctl.d/99-sysctl.conf
grep -qxF "$SL" /var/lib/dpkg/info/*.list || echo "$SL" >/var/lib/dpkg/info/qa-boot.list
echo /etc/sysctl.d/zz-vendor.conf >/var/lib/dpkg/info/qa-vendor.list
conf() { cp "$REPO/config.conf.example" "$W/config.conf"; printf 'MODULES_OFF=()\n%s\n' "$1" >>"$W/config.conf"; }
cat >"$W/fake/sysctl" <<E
#!/bin/sh
[ "\$1" = -n ] && exec awk -v k="\$2" '\$1 == k { sub(/^[^ ]+ /, ""); print; f = 1 } END { exit !f }' $W/vals
exit 0
E
cat >"$W/fake/systemctl" <<E
#!/bin/sh
echo "\$*" >>$W/sc.log
case "\$*" in "is-enabled systemd-sysctl.service") cat $W/unit ;; "unmask systemd-sysctl.service") echo static >$W/unit ;; *is-enabled*|*is-active*) exit 1 ;; esac
exit 0
E
printf '#!/bin/sh\necho ran >>%s/grub.log\n' "$W" >"$W/fake/update-grub"; chmod 755 "$W"/fake/*
echo static >"$W/unit"
run() { (cd "$W" && CP_STATE_DIR="$W/state" CP_PROC_NET="$W/net" CP_CMDLINE=/dev/null PATH="$W/fake:$PATH" bash ./90-sysctl.sh "$1" >"$W/$2" 2>&1); }
boot() { /lib/systemd/systemd-sysctl --cat-config | grep -E "^[[:space:]]*-?${1//./[./]}[[:space:]]*=" | tail -1 | cut -d= -f2 | tr -d ' '; }
vals() { printf '%s\n' "$@" >"$W/vals"; }

# --- files that sort after sysctl.conf, and other spellings
conf ''
vals "net.ipv4.tcp_syncookies 1" "kernel.randomize_va_space 2" "net.ipv4.ip_forward 0" "net.ipv4.tcp_rfc1337 1" "kernel.kptr_restrict 2" "net.ipv4.conf.all.accept_redirects 0" "fs.suid_dumpable 0"
echo 'net.ipv4.ip_forward = 1' >/usr/local/lib/sysctl.d/zza.conf
printf 'fs.file-max = 70000\n-net.ipv4.tcp_syncookies = 0\n' >/etc/sysctl.d/zz-dash.conf
echo 'kernel.randomize_va_space = 0' >"$W/elsewhere"; ln -s "$W/elsewhere" /etc/sysctl.d/zzz.conf
echo 'fs.suid_dumpable = 1' >/etc/sysctl.d/zz-vendor.conf
printf 'net/ipv4/tcp_rfc1337 = 0\nnet/ipv4/conf/all/accept_redirects = 1' >>/etc/sysctl.conf
run --apply out
eq "/usr/local/lib/sysctl.d: right at boot" 0 "$(boot net.ipv4.ip_forward)"
eq "-key line: right at boot" 1 "$(boot net.ipv4.tcp_syncookies)"
eq "other lines of that file kept" 1 "$(grep -c '^fs.file-max = 70000' /etc/sysctl.d/zz-dash.conf)"
eq "linked file: right at boot, still a link" "2 yes" "$(boot kernel.randomize_va_space) $([[ -L /etc/sysctl.d/zzz.conf ]] && echo yes)"
eq "slash line in sysctl.conf" 1 "$(boot net.ipv4.tcp_rfc1337)"
eq "slash line of a key that is only checked" 0 "$(boot net.ipv4.conf.all.accept_redirects)"
eq "a package's late file is reported on the screen" 1 "$(grep -c 'REPORT.*zz-vendor.conf.*fs.suid_dumpable = 1' "$W/out")"
eq "... and not called changed" 0 "$(grep -c 'CHANGED.*zz-vendor.conf' "$W/out")"
eq "the applied unit is ok" 1 "$(grep -c 'OK\] the sysctl files are applied at boot' "$W/out")"
find /etc/sysctl.conf /etc/sysctl.d /usr/local/lib/sysctl.d -type f -exec md5sum {} + | sort >"$W/s"; run --apply out2
eq "second run changes no file" "" "$(find /etc/sysctl.conf /etc/sysctl.d /usr/local/lib/sysctl.d -type f -exec md5sum {} + | sort | diff "$W/s" -)"
rm -f /usr/local/lib/sysctl.d/zza.conf /etc/sysctl.d/zz-dash.conf /etc/sysctl.d/zzz.conf /etc/sysctl.d/zz-vendor.conf

# --- 99-sysctl.conf is not the link; the unit is masked
rm -f "$SL"; printf 'net.ipv4.ip_forward = 1\nfs.file-max = 70001\n' >"$SL"; echo masked >"$W/unit"
run --audit audit
eq "audit names the file" 1 "$(grep -c "WOULD CHANGE.*$SL -> ../sysctl.conf" "$W/audit")"
eq "audit names the masked unit" 1 "$(grep -c 'WOULD CHANGE.*systemd-sysctl.service.*masked' "$W/audit")"
eq "audit changes nothing" "no masked" "$([[ -L $SL ]] && echo yes || echo no) $(cat "$W/unit")"
run --apply out
eq "the link is back" ../sysctl.conf "$(readlink "$SL")"
eq "forwarding off at boot" 0 "$(boot net.ipv4.ip_forward)"
eq "the file's other setting stays" 70001 "$(boot fs.file-max)"
eq "sysctl.conf is read at boot" 2 "$(boot kernel.randomize_va_space)"
eq "unit unmasked" static "$(cat "$W/unit")"
rm -f /etc/sysctl.d/98-sysctl-kept.conf "$SL"; ln -s /dev/null "$SL"; run --apply out
eq "a link to /dev/null goes back" ../sysctl.conf "$(readlink "$SL")"
eq "nothing kept of it" 0 "$(ls /etc/sysctl.d | grep -c kept)"

# --- forwarding for a required VPN
vals "net.ipv4.ip_forward 1" "net.ipv4.conf.all.forwarding 1" "net.ipv4.conf.default.forwarding 1"
sed -i '/ip_forward\|forwarding/d' /etc/sysctl.conf; echo 'net.ipv4.ip_forward = 1' >/etc/sysctl.d/99-openvpn.conf
conf 'REQUIRED_SERVICES=(openvpn)'; run --apply out
eq "required VPN: its file stays" 'net.ipv4.ip_forward = 1' "$(cat /etc/sysctl.d/99-openvpn.conf)"
eq "... nothing written" 0 "$(grep -c '^net.ipv4.*forward' /etc/sysctl.conf)"
eq "... and reported" 1 "$(grep -c 'REPORT.*README requires openvpn' "$W/out")"
conf $'REQUIRED_SERVICES=(openvpn)\nALLOW_IP_FORWARD="off"'; run --audit out
eq "ALLOW_IP_FORWARD=off switches it off" 1 "$(grep -c 'WOULD CHANGE.*net.ipv4.ip_forward = 0' "$W/out")"
conf 'REQUIRED_SERVICES=(openvpn-client@office)'; run --audit out
eq "a VPN client needs no forwarding" 1 "$(grep -c 'WOULD CHANGE.*net.ipv4.ip_forward = 0' "$W/out")"
conf 'REQUIRED_SERVICES=(ssh)'; run --apply out
eq "no VPN required: off" 0 "$(boot net.ipv4.ip_forward)"
rm -f /etc/sysctl.d/99-openvpn.conf

# --- crash handlers
printf '#!/bin/sh\n' >"$W/h.sh"; H=/lib/systemd/systemd-sysctl   # any program of a package
for c in "|/bin/sh $W/h.sh %p" "|/usr/bin/env python3 $W/h.sh" "|$W/h.sh %p" "|$H $W/h.sh"; do
  vals "kernel.core_pattern $c"; run --audit out; eq "core_pattern $c" 1 "$(grep -c 'WOULD CHANGE.*core_pattern = core' "$W/out")"
done
vals "kernel.core_pattern |$H %P %u"; run --audit out; eq "a packaged handler stays" 0 "$(grep -c core_pattern "$W/out")"

# --- IPv6 values of each interface, and the boot script
for i in lo eth0; do for v in ipv4 ipv6; do mkdir -p "$W/net/$v/conf/$i"; for k in accept_redirects accept_ra; do echo 1 >"$W/net/$v/conf/$i/$k"; done; done; done
rm -f /etc/systemd/system/cp-sysctl-interfaces.service; vals "x 1"; run --apply out
eq "IPv6 redirects off on each interface" "0 0" "$(cat "$W"/net/ipv6/conf/*/accept_redirects | xargs)"
eq "IPv6 router advertisements off on each interface" "0 0" "$(cat "$W"/net/ipv6/conf/*/accept_ra | xargs)"
eq "IPv4 as before" "0 0" "$(cat "$W"/net/ipv4/conf/*/accept_redirects | xargs)"
run --apply out; eq "second run: ok" 1 "$(grep -c 'OK\] every interface has' "$W/out")"
printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/cp-sysctl-interfaces; run --audit out
eq "an older boot script is written again" 1 "$(grep -c 'WOULD CHANGE.*on every interface now' "$W/out")"
echo 1 >"$W/net/ipv6/conf/eth0/accept_ra"; conf 'SYSCTL_ACCEPT_RA="yes"'; run --apply out
eq "SYSCTL_ACCEPT_RA=yes leaves them" 1 "$(cat "$W/net/ipv6/conf/eth0/accept_ra")"
# The only default route comes from a router advertisement
printf '#!/bin/sh\ncase "$*" in "-6 route show default") echo "default via fe80::1 dev eth0 proto ra metric 1024" ;; "-4 route show default") cat %s/v4 ;; esac\n' "$W" >"$W/fake/ip"; chmod 755 "$W/fake/ip"
: >"$W/v4"; conf ''; vals "net.ipv6.conf.default.accept_ra 1"; run --apply out
eq "the only default route is from an advertisement: left on, reported" "1 0 1" "$(cat "$W/net/ipv6/conf/eth0/accept_ra") $(grep -c '^net.ipv6.*accept_ra' /etc/sysctl.conf) $(grep -c 'REPORT.*router advertisements left on' "$W/out")"
echo 'default via 192.0.2.1 dev eth0' >"$W/v4"; run --apply out; eq "with an IPv4 route: off" 0 "$(cat "$W/net/ipv6/conf/eth0/accept_ra")"

# --- sysctl.conf as a link: a commented default is set in the file it names
cp /etc/sysctl.conf "$W/keep.conf"; echo '#net.ipv4.tcp_syncookies=1' >"$W/real.conf"; ln -sfn "$W/real.conf" /etc/sysctl.conf
vals "net.ipv4.tcp_syncookies 0"; run --apply out
eq "a linked sysctl.conf stays a link" "yes 1" "$([[ -L /etc/sysctl.conf ]] && echo yes) $(grep -c '^net.ipv4.tcp_syncookies=1' "$W/real.conf")"
rm -f /etc/sysctl.conf; cp "$W/keep.conf" /etc/sysctl.conf

# --- GRUB file without a last newline
printf 'GRUB_CMDLINE_LINUX=""' >/etc/default/grub; rm -f "$W/grub.log"; run --apply out
eq "clean GRUB file: nothing to do" "1 no" "$(grep -c 'OK\] no kernel option' "$W/out") $([[ -e $W/grub.log ]] && echo yes || echo no)"

(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" | head -40
cat "$W/sysctl.conf.orig" >/etc/sysctl.conf 2>/dev/null
rm -rf "$W" /var/lib/dpkg/info/qa-boot.list /var/lib/dpkg/info/qa-vendor.list /etc/default/grub /etc/systemd/system/cp-sysctl-interfaces.service /usr/local/sbin/cp-sysctl-interfaces
echo "sysctl-boot: $pass passed, $fail failed"; (( fail == 0 ))
