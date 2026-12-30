#!/usr/bin/env bash
# 90-sysctl.sh - kernel security settings on FreeBSD: sysctls (/etc/sysctl.conf and the running kernel), boot loader
# tunables (/boot/loader.conf) and rc.conf switches. Catalog: "Kernel / sysctl".
# /etc/sysctl.conf lines are written "key=value" with no blanks (rc.d/sysctl splits on them). Every value is also
# set in the running kernel at once, so nothing waits for a reboot (loader tunables do: they apply at next boot).
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/services.sh"
. "$CP_BSD/lib/kernel.sh"
cp_init "SYSCTL" "$@"

F=$SYSCTL_F
sysctl_both() { sysctl_boot_set "$1" "$2" && sysctl "$1=$2"; }
# value_ok expect current: "N" exact, "!N" anything but N
value_ok() { if [[ $1 == '!'* ]]; then [[ -n $2 && $2 != "${1#!}" ]]; else [[ $2 == "$1" ]]; fi; }

want() { # key value(to write) source [expect for the running value, default = value]
  local k=$1 v=$2 src=$3 exp=${4:-$2} cur fv g ov
  cur=$(sysctl -n "$k" 2>/dev/null)
  if [[ -z $cur ]]; then info "$k does not exist on this kernel - skipped"; return; fi
  fv=$(sysctl_boot_get "$k")   # sysctl.conf.local is read last
  for g in /etc/sysctl.kld.d/*.conf; do   # read when that kernel module is loaded
    ov=$(kv_eq_get "$g" "$k"); [[ -n $ov ]] && ! value_ok "$exp" "$ov" && report "$g sets $k=$ov again when its module is loaded (want $v)"
  done
  if value_ok "$exp" "$cur" && [[ -n $fv ]] && value_ok "$exp" "$fv"; then ok "$k = $cur (and in $F)"; return; fi
  fix "$k=$v in $F and now (file: ${fv:-not set}, running: $cur) [$src]" sysctl_both "$k" "$v"
  return 0
}

section "security.bsd: what users can see and do to other users' processes"
if [[ ${SYSCTL_FIX,,} == no ]]; then
  skip "sysctl settings not changed (SYSCTL_FIX=no); running values:"
  for k in security.bsd.see_other_uids security.bsd.see_other_gids security.bsd.unprivileged_proc_debug net.inet.tcp.blackhole; do info "$k = $(sysctl -n $k 2>/dev/null)"; done
else
  S="FreeBSD security(7) / bsdinstall hardening menu"
  want security.bsd.see_other_uids 0 "$S; scored on the practice images"
  want security.bsd.see_other_gids 0 "$S"
  want security.bsd.see_jail_proc 0 "$S"
  want security.bsd.unprivileged_read_msgbuf 0 "$S"
  want security.bsd.unprivileged_proc_debug 0 "$S"
  want security.bsd.unprivileged_idprio 0 "FreeBSD default; 1 lets any user give a process idle priority (idprio(1)), which can starve a lock holder"
  want security.bsd.hardlink_check_uid 1 "$S"
  want vfs.usermount 0 "FreeBSD default; 1 lets ordinary users mount file systems"
  want security.bsd.map_at_zero 0 "FreeBSD default; mapping page zero turns kernel NULL-pointer bugs into exploits"
  want security.bsd.unprivileged_chroot 0 "FreeBSD default; 1 lets any user chroot(2) with set-UID programs disabled"
  want security.bsd.hardlink_check_gid 1 "$S"
  want kern.sugid_coredump 0 "$S (set-id programs write no core dumps holding their secrets)"
  want kern.geom.debugflags 0 "geom(4): 16 lets root write straight to a disk that is in use, under a mounted file system"

  section "Network stack"
  want net.inet.tcp.blackhole 2 "$S (closed ports answer nothing)"
  want net.inet.udp.blackhole 1 "$S"
  want net.inet.icmp.drop_redirect 1 "$S"
  want net.inet.icmp.bmcastecho 0 "$S (no replies to broadcast pings)"
  want net.inet.ip.redirect 0 "$S (send no ICMP redirects)"
  want net.inet6.ip6.redirect 0 "$S"
  want net.inet.ip.sourceroute 0 "$S"
  want net.inet.ip.accept_sourceroute 0 "$S"
  want net.inet.ip.process_options 0 "ip(4): IP options are ignored (source routes, record route)"
  want net.inet6.icmp6.rediraccept 0 "$S"
  want net.inet.tcp.drop_synfin 1 "$S"
  want net.inet.tcp.syncookies 1 "FreeBSD default"
  want net.inet.ip.portrange.reservedhigh 1023 "FreeBSD default (ports below 1024 stay root's; 0 lets any user bind them)"
  want net.inet.icmp.maskrepl 0 "FreeBSD default (no answers to ICMP address mask requests)"
  want net.inet.ip.portrange.randomized 1 "random source ports for outgoing connections (the FreeBSD default; 0 makes them guessable)"
  want net.inet.ip.check_interface 1 "packets are accepted only on the interface they are addressed to (no spoofing of a local address from another network, security(7))"
  want net.inet.icmp.tstamprepl 0 "no answers to ICMP timestamp requests (they give away the clock, a fingerprint)"
  # A connection attempt to a port where nothing listens is logged: scans and probes show up in the messages log.
  want net.inet.tcp.log_in_vain 1 "log TCP connection attempts to closed ports" "!0"
  want net.inet.udp.log_in_vain 1 "log UDP packets to closed ports" "!0"
  # rc.d/netoptions sets both again at boot from rc.conf's log_in_vain, so the switch is set there as well.
  liv=$(rc_get log_in_vain)
  if [[ ! $liv =~ ^[12]$ ]]; then
    if [[ ${RC_HARDEN,,} == no ]]; then report "rc.conf log_in_vain=${liv:-0}: connections to closed ports are not logged from rc.conf (set it to 1)"
    else fix "rc.conf: log_in_vain=1 (was ${liv:-not set}; connections to closed ports are logged after a reboot too)" rc_set log_in_vain 1; fi
  fi
  # Strong end system model (RFC 1122): a packet is accepted only on the interface that owns its address, so a host
  # on one network cannot reach services bound to this machine's address on another.
  want net.inet.ip.rfc1122_strong_es 1 "RFC 1122 strong end system (packets only for the receiving interface's address)"
  # Router advertisements give a host addresses and routes from any router on the link; a server takes neither
  # (SYSCTL_ACCEPT_RA="yes" when the README says it gets its IPv6 set-up that way).
  if [[ ${SYSCTL_ACCEPT_RA:-no} != [Yy][Ee][Ss] ]]; then
    want net.inet6.ip6.accept_rtadv 0 "no IPv6 router advertisements on interfaces set up from now on"
    while IFS= read -r l; do
      report "an interface still takes IPv6 addresses and routes from any router on its network ($l). It may be the machine's only IPv6 set-up, so by hand: take accept_rtadv out of that rc.conf line (now: ifconfig IF inet6 -accept_rtadv), or set SYSCTL_ACCEPT_RA=\"yes\""
    done < <(ra_interfaces)
  fi
  if [[ ${ALLOW_IP_FORWARD,,} == yes ]]; then
    skip "IP forwarding left alone (ALLOW_IP_FORWARD=yes)"
  elif [[ ${ALLOW_IP_FORWARD,,} != off ]] && svc=$(fwd_service) && fwd_on; then
    end_warn "IP forwarding is on and left on: the README requires $svc, whose clients may need it. If they only reach this machine itself, set ALLOW_IP_FORWARD=\"off\" and run 90-sysctl.sh again; if it routes for them, \"yes\""
  else
    # 40-firewall.sh keeps the address translation of a pf.conf, which does nothing without forwarding.
    pfc=$(rc_get pf_rules 2>/dev/null); pfc=${pfc:-/etc/pf.conf}
    fwd_on && grep -Eqs '^[[:space:]]*(nat|binat)[[:space:]]|^[[:space:]]*(match|pass)[[:space:]].*nat-to[[:space:]]' "$pfc" &&
      end_warn "IP forwarding goes off, and $pfc translates addresses for other machines, jails or virtual machines: if the README needs them, set ALLOW_IP_FORWARD=\"yes\", then: sysrc gateway_enable=YES; sysctl net.inet.ip.forwarding=1"
    want net.inet.ip.forwarding 0 "not a router"
    want net.inet6.ip6.forwarding 0 "not a router"
    for k in gateway_enable ipv6_gateway_enable; do
      v=$(rc_get_for routing "$k")
      if yes_value "$v"; then
        if [[ ${RC_HARDEN,,} == no ]]; then report "rc.conf $k=$v turns forwarding back on at boot"
        else fix "rc.conf: $k=NO (was $v; this machine is not a router)" rc_set_for routing "$k" NO; fi
      fi
    done
  fi
fi

# wx_on elf64|elf32: W^X for programs of that kind. With nxstack=0 the kernel gives every program a stack that is writable
# and executable, which W^X forbids: every program started from then on is killed (signal 6), sh and sysctl too, and after a
# restart nothing starts either. So W^X goes on only where nxstack is 1 in the running kernel and in what is read at boot.
wx_on() {
  local n; n=$(sysctl -n "kern.$1.nxstack" 2>/dev/null)
  if is_apply && [[ $n == 0 || $(sysctl_boot_get "kern.$1.nxstack") == 0 ]]; then
    report "W^X (kern.$1.allow_wx=0) not switched on: kern.$1.nxstack is still 0, and with both no program could start any more. Set kern.$1.nxstack=1 (sysctl and $F), then run 90-sysctl.sh again"
    return
  fi
  want "kern.$1.allow_wx" 0 "W^X (HardenedBSD, OpenBSD default)"
}

section "Address space layout randomisation and random PIDs (SYSCTL_EXTRA)"
if [[ ${SYSCTL_EXTRA,,} == yes && ${SYSCTL_FIX,,} != no ]]; then
  S="FreeBSD ASLR (14+ default on for 64-bit)"
  want kern.elf64.aslr.enable 1 "$S"
  want kern.elf64.aslr.pie_enable 1 "$S"
  want kern.elf32.aslr.enable 1 "$S"
  want kern.elf64.aslr.stack 1 "$S (random stack address)"
  want kern.coredump 0 "FreeBSD benchmark: a core dump holds the memory of the crashed program, passwords included"
  # kern.randompid: writing 1 makes the kernel pick a random modulus, so the running value reads back as that number.
  want kern.randompid 1 "bsdinstall hardening menu (random PIDs)" '!0'
  want net.inet.ip.random_id 1 "random IP ids"
  # Before W^X below, which needs it (see wx_on).
  want kern.elf64.nxstack 1 "FreeBSD default (no code runs from the stack)"
  want kern.elf32.nxstack 1 "FreeBSD default (no code runs from the stack)"
  # W^X: no mapping both writable and executable (a JIT that needs one fails; SYSCTL_WX="no" keeps the default 1).
  # The running program survives the change and fails at its next start, so nothing would show here.
  if [[ ${SYSCTL_WX:-yes} == [Nn][Oo] ]]; then skip "W^X left as it is (SYSCTL_WX=no)"
  elif wx=$(wx_needed); then report "W^X (kern.elf64.allow_wx=0) left as it is, now $(sysctl -n kern.elf64.allow_wx 2>/dev/null): $wx, and it cannot start with W^X on - 1 is right here; set SYSCTL_WX=\"no\""
  else
    for p in java node dotnet mono; do [[ -x /usr/local/bin/$p ]] && report "$p is installed and cannot start with W^X on (kern.elf64.allow_wx=0) - set SYSCTL_WX=\"no\" if the README needs it"; done
    wx_on elf64; wx_on elf32
  fi
else
  skip "ASLR/randompid not changed (SYSCTL_EXTRA is not yes)"
fi

# ---------- loader.conf ----------
section "Boot loader tunables (/boot/loader.conf; apply at next boot)"
lwant() { # key value source
  local k=$1 v=$2 cur; cur=$(ldr_get "$k")
  if [[ $cur == "$v" ]]; then ok "loader: $k=$v"; return; fi
  if [[ ${LOADER_FIX,,} == no ]]; then report "loader: $k=${cur:-unset} (want $v) [$3]"
  else fix "loader.conf: $k=\"$v\" (was ${cur:-unset}) [$3]" ldr_set "$k" "$v"; fi
}
lwant security.bsd.allow_destructive_dtrace 0 "bsdinstall hardening menu"
# hw.mds_disable: 0 leaves the CPU's Microarchitectural Data Sampling flaws open; 3 lets the kernel pick the
# mitigation the CPU needs (security(7)). A value already 1-3 is kept.
[[ $(ldr_get hw.mds_disable) =~ ^[1-3]$ ]] || lwant hw.mds_disable 3 "MDS protection on (security(7))"
# hw.ibrs_disable=1 switches off the CPU's IBRS protection against Spectre v2 (the kernel default is 0, on).
[[ $(ldr_get hw.ibrs_disable) =~ ^[1-9] ]] && lwant hw.ibrs_disable 0 "Spectre v2 protection (IBRS) on"
# vm.pmap.pti=0 switches off kernel page-table isolation, the Meltdown protection; unset, the kernel turns it on where the
# CPU needs it. Only a 0 is changed.
[[ $(ldr_get vm.pmap.pti) == 0 ]] && lwant vm.pmap.pti 1 "kernel page-table isolation (Meltdown protection) on"
[[ $(sysctl -n security.bsd.allow_destructive_dtrace 2>/dev/null) == 1 ]] && report "the running kernel still allows destructive DTrace (a reboot applies the loader setting)"
ad=$(ldr_get autoboot_delay); [[ $ad == -1 || ${ad,,} == no ]] && info "loader: autoboot_delay=$ad (the boot menu waits / is skipped)"
bd=$(ldr_get beastie_disable); [[ -n $bd ]] && info "loader: beastie_disable=$bd"
# A loader.conf tunable is set before sysctl.conf runs and some (ASLR) only take effect from it: a weak one there wins.
for kv in kern.elf64.aslr.enable=1 kern.elf32.aslr.enable=1 kern.elf64.aslr.pie_enable=1 kern.elf32.aslr.pie_enable=1 security.bsd.see_other_uids=0 \
          security.bsd.see_other_gids=0 security.bsd.unprivileged_proc_debug=0 security.bsd.hardlink_check_uid=1 security.bsd.hardlink_check_gid=1 \
          kern.elf64.nxstack=1 kern.elf32.nxstack=1 kern.elf64.aslr.stack=1 kern.elf32.aslr.stack=1; do
  k=${kv%%=*}; v=${kv#*=}
  cur=$(ldr_get "$k") && [[ -n $cur && $cur != "$v" ]] && lwant "$k" "$v" "loader.conf set a weak value"
done
for k in kern.securelevel security.bsd.see_other_uids security.bsd.unprivileged_proc_debug; do
  v=$(ldr_get "$k") && [[ -n $v ]] && info "loader.conf also sets $k=$v"
done
while IFS= read -r l; do report "loader.conf loads: $l (100-persistence.sh handles KLD_REMOVE modules)"; done < <(
  grep -hE '^[[:space:]]*[A-Za-z0-9_]+_load[[:space:]]*=[[:space:]]*"?[Yy][Ee][Ss]' /boot/loader.conf /boot/loader.conf.local /boot/loader.conf.d/*.conf 2>/dev/null)

# ---------- rc.conf ----------
section "rc.conf security switches"
rwant() { # key value source
  local k=$1 v=$2 cur; cur=$(rc_get "$k")
  if [[ ${cur^^} == "${v^^}" ]]; then ok "rc.conf: $k=$cur"; return; fi
  if [[ ${RC_HARDEN,,} == no ]]; then report "rc.conf: $k=${cur:-unset} (want $v) [$3]"
  else fix "rc.conf: $k=$v (was ${cur:-unset}) [$3]" rc_set "$k" "$v"; fi
}
rwant clear_tmp_enable YES "bsdinstall hardening menu (clean /tmp at boot)"
rwant icmp_drop_redirect YES "rc.conf(5)"
rwant icmp_log_redirect YES "rc.conf(5)"
rwant dumpdev NO "bsdinstall hardening menu (no crash dumps: they hold passwords and keys)"
# The security audit daemon (audit(4)) records logins, privilege use and file access; GENERIC kernels have it.
[[ ${AUDITD_ENABLE:-yes} == [Nn][Oo] ]] || rwant auditd_enable YES "audit(4): security event log"
# blocklistd(8) (blacklistd before FreeBSD 15) can block an address that keeps failing to log in. The daemon alone blocks
# nobody: sshd must report to it and pf needs its anchor. Both are left to a person, because the stock rule shuts an
# address out for 24 hours after three failures, which can cut off a required SSH service.
if [[ ${BLACKLISTD_ENABLE:-yes} != [Nn][Oo] ]]; then
  bl=blacklistd; svc_script blocklistd >/dev/null && bl=blocklistd
  rwant ${bl}_enable YES "$bl(8): the daemon that can block addresses after failed log-ins"
  miss=""
  grep -Eqis '^[[:space:]]*UseBl(ack|ock)list[[:space:]]+yes' /etc/ssh/sshd_config || miss="sshd_config has no \"$([[ $bl == blocklistd ]] && echo UseBlocklist || echo UseBlacklist) yes\""
  grep -Eqs "^[[:space:]]*anchor[[:space:]]+\"?$bl/" /etc/pf.conf || miss+="${miss:+; }/etc/pf.conf has no line: anchor \"$bl/*\" in"
  [[ -n $miss ]] && report "$bl blocks nobody yet: $miss. Add them only if the README asks for it (three wrong passwords shut an address out for 24 hours)"
fi
dd=$(rc_get dumpdev); [[ -n $dd && ${dd^^} != NO ]] && info "rc.conf: dumpdev=$dd (crash dumps can hold passwords; the hardening menu sets dumpdev=NO - change only if the README allows)"
sl=$(rc_get kern_securelevel_enable); slv=$(rc_get kern_securelevel)
info "rc.conf: kern_securelevel_enable=${sl:-unset} kern_securelevel=${slv:-unset}; running kern.securelevel=$(sysctl -n kern.securelevel 2>/dev/null)"
# SECURELEVEL_BOOT (the README's level, e.g. 1): kern_securelevel_enable=YES and kern_securelevel=N in rc.conf, for the
# next boot only (raising it now would lock files and settings that later steps still change). A higher level that is set
# already stays. Not set: nothing changes, and a level set at boot is only reported.
want_sl=${SECURELEVEL_BOOT:-}
if [[ -n $want_sl && ! $want_sl =~ ^[0-3]$ ]]; then report "SECURELEVEL_BOOT=\"$want_sl\" is not a level from 0 to 3: left as it is"; want_sl=""; fi
if [[ -n $want_sl ]]; then
  if yes_value "$sl" && [[ $slv =~ ^[0-9]+$ ]] && (( slv >= want_sl )); then ok "securelevel $slv is set at boot (the README asks for at least $want_sl)"
  else
    sl_boot() { rc_set kern_securelevel_enable YES && rc_set kern_securelevel "$want_sl" && [[ $(rc_get kern_securelevel) == "$want_sl" ]] && yes_value "$(rc_get kern_securelevel_enable)"; }
    fix "kern_securelevel_enable=YES, kern_securelevel=$want_sl in rc.conf (was ${sl:-unset}/${slv:-unset}; from the next boot on)" sl_boot
    is_apply && report "securelevel $want_sl from the next boot on: system flags (schg, sappnd) and some settings can then be changed only after a reboot with kern_securelevel_enable=NO"
  fi
elif yes_value "$sl" && [[ $slv =~ ^[0-9]+$ ]] && (( slv > 0 )); then report "securelevel $slv is set at boot: schg/sappnd flags, pf rules and some sysctls cannot be changed after boot - set kern_securelevel_enable=NO and reboot if a fix is blocked"; fi

section "Settings in $F that are not in the list above (read them)"
grep -Ev '^[[:space:]]*(#|$)' "$F" 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
cp_done
