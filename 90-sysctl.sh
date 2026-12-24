#!/usr/bin/env bash
# 90-sysctl.sh - kernel network and memory settings. Catalog: "Kernel / sysctl".
# Edits /etc/sysctl.conf (the file the keys edit; it is applied last, so it wins) and runs "sysctl --system".
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "SYSCTL" "$@"

F=/etc/sysctl.conf
[[ -f $F ]] || { is_apply && touch "$F"; }
NEED_LOAD=0

# Files that systemd-sysctl applies AFTER /etc/sysctl.conf (99-sysctl.conf): any *.conf in /etc, /run, /usr/lib,
# /lib sysctl.d whose name sorts after it. One that sets a key to another value wins at every boot (practice images
# planted zz-*.conf). Lines in such files from no package are commented out (backup first).
# A file from no package that sets the key to another value counts too, whatever its name: sysctl.conf wins at boot,
# but the wrong line stays where anyone who reads that file finds it, and a later package update or a sysctl --system
# run with another order can bring it back (sysctl.d(5)).
late_files() { # key -> files that set it: any whose name sorts after 99-sysctl.conf, and any from no package
  local k=$1 f
  for f in /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf; do
    [[ -f $f && ! -L $f ]] || continue
    [[ $(basename "$f") > 99-sysctl.conf ]] || ! is_pkg_file "$f" || continue
    grep -Eq "^[[:space:]]*${k//./[./]}[[:space:]]*=" "$f" && echo "$f"
  done | sort -u
}
late_fix() { # key value
  local k=$1 v=$2 f t
  while read -r f; do
    [[ $(grep -E "^[[:space:]]*${k//./[./]}[[:space:]]*=" "$f" | tail -1 | cut -d= -f2 | tr -d '[:space:]') == "$v" ]] && continue
    if is_pkg_file "$f"; then report "$f (package $(pkg_owner "$f")) sets $k after sysctl.conf - check it by hand"; continue; fi
    backup_file "$f"; t=$(mktemp) || return 1
    # The old line is kept as a comment and the right value follows it, so the file itself says the right thing to
    # anyone who reads it, not only the running kernel (and a reordered sysctl --system still gives the right value).
    sed -E "s|^([[:space:]]*${k//./[./]}[[:space:]]*=.*)$|# disabled by cp scripts: \1\n$k = $v|" "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    echo "set $k = $v in $f (old line commented; the file was applied after sysctl.conf or is from no package)"
  done < <(late_files "$k")
}
want() { # key value source [explicit]
  # "explicit" (the three settings the keys scored) also writes the line when the running value is already
  # right but the file does not say so, because the scorer may read the file. Extras are left alone in that case.
  local k=$1 v=$2 src=$3 explicit=${4:-} cur fv
  cur=$(sysctl -n "$k" 2>/dev/null)
  if [[ -z $cur ]]; then info "$k does not exist on this kernel (e.g. IPv6 disabled) - skipped"; return; fi
  fv=$(kv_eq_get "$F" "$k")
  local late lf lv; late=""
  while read -r lf; do
    lv=$(grep -E "^[[:space:]]*${k//./[./]}[[:space:]]*=" "$lf" | tail -1 | cut -d= -f2 | tr -d '[:space:]')
    [[ -n $lf && $lv != "$v" ]] && late+="$lf=$lv "
  done < <(late_files "$k")
  [[ -n $late ]] && { fix "$k: set $v in file(s) from no package or applied after sysctl.conf: $late" late_fix "$k" "$v" && is_apply && NEED_LOAD=1; }
  if [[ $cur == "$v" && ( $fv == "$v" || ( -z $fv && -z $explicit ) ) ]]; then ok "$k = $v"; return; fi
  fix "$k = $v in $F (file: ${fv:-not set}, running: $cur) [$src]" kv_eq_set "$F" "$k" "$v" && is_apply && NEED_LOAD=1
  local other
  other=$(grep -El "^[[:space:]]*${k//./\\.}[[:space:]]*=" /etc/sysctl.d/*.conf 2>/dev/null | grep -v '99-sysctl.conf' | tr '\n' ' ')
  [[ -n $other ]] && info "$k is also set in: $other(sysctl.conf is applied last and wins)"
  local uv
  uv=$(grep -E "^[[:space:]]*${k//.//}[[:space:]]*=" /etc/ufw/sysctl.conf 2>/dev/null | tail -1 | cut -d= -f2 | tr -d '[:space:]')
  if [[ -n $uv && $uv != "$v" ]]; then
    report "$k is set to $uv in /etc/ufw/sysctl.conf, which ufw applies when it starts - change that line to ${k//.//}=$v"
  fi
}

section "Settings scored in the answer keys"
want net.ipv4.tcp_syncookies 1 "answer keys" explicit
want kernel.randomize_va_space 2 "answer key" explicit
want net.ipv4.icmp_ignore_bogus_error_responses 1 "CIS (bogus ICMP error replies ignored)" explicit
want net.ipv4.tcp_rfc1337 1 "answer key (CP19 Mint Training 2: TIME-WAIT assassination protection)" explicit
# SYSCTL_SYSRQ: the magic SysRq key ("0" = off: a console user cannot kill processes or reboot; "" leaves it; a README may name a mask).
[[ -n ${SYSCTL_SYSRQ:-} ]] && want kernel.sysrq "$SYSCTL_SYSRQ" "magic SysRq key (SYSCTL_SYSRQ; KSPP recommends 0)" explicit
# Without SYSCTL_SYSRQ, a planted 1 (every SysRq function, kill and reboot from the console included) goes back to 176,
# the Ubuntu default (sync, remount read-only, reboot; no kill or memory dump). Any other value stays.
if [[ -z ${SYSCTL_SYSRQ:-} ]] && { [[ $(sysctl -n kernel.sysrq 2>/dev/null) == 1 ]] ||
     grep -Eqs '^[[:space:]]*kernel\.sysrq[[:space:]]*=[[:space:]]*1[[:space:]]*$' /etc/sysctl.conf /etc/sysctl.d/*.conf; }; then
  want kernel.sysrq 176 "every magic SysRq function was allowed (1); 176 keeps sync, read-only remount and reboot" explicit
fi
# SYSCTL_TCP_TIMESTAMPS: "0" when the README says the machine must not reveal its uptime through TCP timestamps
# ("" leaves the kernel default 1, which high-speed links use).
[[ -n ${SYSCTL_TCP_TIMESTAMPS:-} ]] && want net.ipv4.tcp_timestamps "$SYSCTL_TCP_TIMESTAMPS" "TCP timestamps (SYSCTL_TCP_TIMESTAMPS; 0 hides the uptime)" explicit
if [[ ${ALLOW_IP_FORWARD,,} == yes ]]; then
  skip "IP forwarding left alone (ALLOW_IP_FORWARD=yes)"
else
  want net.ipv4.ip_forward 0 "answer key" explicit
  # ip_forward sets every interface's forwarding now; the default.* value is what a new interface (a VPN or USB
  # network device) starts with, so it is held at 0 too.
  want net.ipv4.conf.all.forwarding 0 "no IPv4 forwarding on any interface" explicit
  want net.ipv4.conf.default.forwarding 0 "no IPv4 forwarding on new interfaces" explicit
  command -v docker >/dev/null && report "docker is installed; it needs IP forwarding - if the README requires docker set ALLOW_IP_FORWARD=\"yes\""
fi

section "Extra hardening suggested in Ubuntu's stock /etc/sysctl.conf (not in the keys; untested for score)"
if [[ ${SYSCTL_EXTRA,,} == yes ]]; then
  S="Ubuntu sysctl.conf comments"
  [[ ${ALLOW_IP_FORWARD,,} == yes ]] || { want net.ipv6.conf.all.forwarding 0 "$S"; want net.ipv6.conf.default.forwarding 0 "$S" explicit; }
  want net.ipv4.conf.all.rp_filter 1 "$S"
  want net.ipv4.conf.default.rp_filter 1 "$S"
  want net.ipv4.conf.all.accept_redirects 0 "$S"
  want net.ipv4.conf.default.accept_redirects 0 "$S"
  want net.ipv6.conf.all.accept_redirects 0 "$S"
  want net.ipv6.conf.default.accept_redirects 0 "$S (CIS: new interfaces too)"
  want net.ipv4.conf.all.send_redirects 0 "$S"
  want net.ipv4.conf.all.accept_source_route 0 "$S"
  want net.ipv6.conf.all.accept_source_route 0 "$S"
  want net.ipv6.conf.default.accept_source_route 0 "$S (CIS: new interfaces too)"
  want net.ipv4.conf.all.log_martians 1 "$S"
  want net.ipv4.icmp_echo_ignore_broadcasts 1 "$S (no smurf amplification)"
  # Kernel-side hardening (CIS / KSPP). Practice images plant the weak value in sysctl.conf, so these are explicit.
  K="CIS/KSPP kernel hardening; scored on a practice image"
  want kernel.kptr_restrict 2 "$K" explicit
  want fs.suid_dumpable 0 "$K" explicit
  want kernel.dmesg_restrict 1 "$K"
  want fs.protected_hardlinks 1 "$K"
  want fs.protected_symlinks 1 "$K"
  want fs.protected_regular 2 "$K" explicit
  want fs.protected_fifos 1 "$K (no writing to FIFOs others own in sticky directories)" explicit
  # Packets from the network to 127.0.0.0/8 services (route_localnet), answering ARP for other hosts (proxy_arp) and
  # accepting packets that claim one of this host's own addresses (accept_local): all off in the kernel default.
  N="network hardening (kernel default 0; 1 weakens it)"
  for k in route_localnet proxy_arp accept_local; do
    want net.ipv4.conf.all.$k 0 "$N" explicit
    want net.ipv4.conf.default.$k 0 "$N" explicit
  done
  # ARP: answer only for an address on the interface asked (arp_ignore 1) and announce the best local address
  # (arp_announce 2), so the machine does not reveal or answer for addresses of its other networks.
  for k in all default; do
    want net.ipv4.conf.$k.arp_ignore 1 "ARP only for the interface's own address" explicit
    want net.ipv4.conf.$k.arp_announce 2 "ARP announces the best local address" explicit
    # Unsolicited (gratuitous) ARP replies can rewrite this machine's neighbour table (ARP spoofing).
    want net.ipv4.conf.$k.drop_gratuitous_arp 1 "drop gratuitous ARP" explicit
    # bootp_relay 1 makes the host accept DHCP/BOOTP packets addressed to another network, as a relay would.
    want net.ipv4.conf.$k.bootp_relay 0 "no DHCP/BOOTP relaying" explicit
  done
  # IPv6 router advertisements (CIS 3.3.9): a host that is not told to use them takes no route or address from any
  # router on the link. SYSCTL_ACCEPT_RA="yes" when the README says the machine gets its IPv6 set-up that way.
  if [[ ${SYSCTL_ACCEPT_RA:-no} != [Yy][Ee][Ss] ]]; then
    want net.ipv6.conf.all.accept_ra 0 "CIS: no router advertisements" explicit
    want net.ipv6.conf.default.accept_ra 0 "CIS: no router advertisements on new interfaces" explicit
    # A prefix in a router advertisement makes the host configure an address from it (SLAAC): off with RA.
    want net.ipv6.conf.all.accept_ra_pinfo 0 "no address prefixes from router advertisements" explicit
    want net.ipv6.conf.default.accept_ra_pinfo 0 "no address prefixes from router advertisements on new interfaces" explicit
    # A router advertisement also installs a default route (accept_ra_defrtr): off with RA.
    want net.ipv6.conf.all.accept_ra_defrtr 0 "no default route from router advertisements" explicit
    want net.ipv6.conf.default.accept_ra_defrtr 0 "no default route from router advertisements on new interfaces" explicit
  fi
  # IPv6 privacy addresses (RFC 4941): 2 prefers a temporary address for outgoing connections, so the hardware
  # address in a stable IPv6 address does not follow the machine around (RFC 8981; 0 turns it off).
  want net.ipv6.conf.all.use_tempaddr 2 "$N (IPv6 privacy addresses)" explicit
  want net.ipv6.conf.default.use_tempaddr 2 "$N (IPv6 privacy addresses, new interfaces)" explicit
  # The ICMP error rate limit (ms between replies; kernel default 1000). Below 100 the host can be used to flood with
  # ICMP errors: back to the default.
  irl=$(sysctl -n net.ipv4.icmp_ratelimit 2>/dev/null)
  if [[ $irl =~ ^[0-9]+$ ]] && (( irl >= 100 )) &&
     ! grep -Eq '^[[:space:]]*net[./]ipv4[./]icmp_ratelimit[[:space:]]*=[[:space:]]*[0-9]{1,2}[[:space:]]*$' "$F" /etc/sysctl.d/*.conf 2>/dev/null; then
    ok "net.ipv4.icmp_ratelimit = $irl"
  elif [[ -n $irl ]]; then want net.ipv4.icmp_ratelimit 1000 "$N (ICMP error rate limit, kernel default)" explicit; fi
  want vm.mmap_min_addr 65536 "$K (KSPP: no mapping page zero, so a kernel NULL dereference cannot run user code)" explicit
  want dev.tty.ldisc_autoload 0 "$K (no terminal line discipline loaded on demand)" explicit
  want net.core.bpf_jit_harden 2 "$K (BPF JIT hardened for every user)" explicit
  want vm.unprivileged_userfaultfd 0 "$K (userfaultfd only for privileged users)" explicit
  # core_pattern "|program": the kernel runs that program as root for every crash. One from no package (apport and
  # systemd-coredump are packaged) goes back to the kernel default "core".
  cpat=$(sysctl -n kernel.core_pattern 2>/dev/null); cprog=${cpat#|}; cprog=${cprog%% *}
  if [[ $cpat == '|'* && -n $cprog ]] && ! is_pkg_file "$cprog"; then
    want kernel.core_pattern core "$K (crash handler $cprog is from no package)" explicit
  fi
  # kexec_load_disabled cannot be switched back off until a reboot (KSPP): a desktop or small server loads no new kernel.
  # Crash dumps (kdump) load their capture kernel with kexec: with kdump-tools or kexec-tools installed and named
  # in REQUIRED_SERVICES the setting is left alone.
  kx=""; for p in kdump-tools kexec-tools; do
    dpkg -s "$p" >/dev/null 2>&1 && { in_list "$p" "${REQUIRED_SERVICES[@]}" || in_list kdump "${REQUIRED_SERVICES[@]}" ||
                                      in_list kexec "${REQUIRED_SERVICES[@]}"; } && kx=$p
  done
  if [[ -n $kx ]]; then info "kernel.kexec_load_disabled left alone: $kx is installed and the README needs it (crash dumps use kexec)"
  else want kernel.kexec_load_disabled 1 "$K (no loading a new kernel with kexec)" explicit; fi
  # Unprivileged BPF: at least 1. Never lowered when the kernel already has 2.
  bpf=$(sysctl -n kernel.unprivileged_bpf_disabled 2>/dev/null)
  if [[ -n $bpf ]]; then
    if [[ $bpf =~ ^[0-9]+$ ]] && (( bpf >= 1 )) &&
       ! grep -Eq '^[[:space:]]*kernel[./]unprivileged_bpf_disabled[[:space:]]*=[[:space:]]*0[[:space:]]*$' "$F" /etc/sysctl.d/*.conf 2>/dev/null; then
      ok "kernel.unprivileged_bpf_disabled = $bpf"
    else want kernel.unprivileged_bpf_disabled "$( [[ $bpf =~ ^[0-9]+$ ]] && (( bpf > 1 )) && echo "$bpf" || echo 1)" "$K" explicit; fi
  fi
  # ASLR entropy for mmap (vm.mmap_rnd_bits, and mmap_rnd_compat_bits for 32-bit programs): a lowered value makes
  # addresses easier to guess (KSPP). Raised to the kernel's x86_64 maximum (32 and 16) when below the stock 28 and 8+;
  # other architectures have other ranges, so there it is only reported.
  if [[ $(uname -m) == x86_64 ]]; then
    for kb in "vm.mmap_rnd_bits 28 32" "vm.mmap_rnd_compat_bits 16 16"; do
      read -r k lo hi <<<"$kb"; cur=$(sysctl -n "$k" 2>/dev/null) || continue
      if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= lo )) &&
         ! grep -Eq "^[[:space:]]*${k//./[./]}[[:space:]]*=[[:space:]]*([0-9]|1[0-9]|2[0-7])[[:space:]]*\$" "$F" /etc/sysctl.d/*.conf 2>/dev/null; then
        ok "$k = $cur"
      else want "$k" "$hi" "$K (KSPP: full address randomisation strength)" explicit; fi
    done
  else
    for k in vm.mmap_rnd_bits vm.mmap_rnd_compat_bits; do info "$k = $(sysctl -n $k 2>/dev/null) (not x86_64: not changed)"; done
  fi
  # yama ptrace_scope: at least 1 (one process may not read another's memory); never lowered (2/3 stay).
  pt=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null)
  if [[ -n $pt ]]; then
    if [[ $pt =~ ^[0-9]+$ ]] && (( pt >= 1 )) && [[ -z $(late_files kernel.yama.ptrace_scope | xargs -r grep -hE '^[[:space:]]*kernel[./]yama[./]ptrace_scope[[:space:]]*=[[:space:]]*0[[:space:]]*$' 2>/dev/null) ]] &&
       ! grep -Eq '^[[:space:]]*kernel[./]yama[./]ptrace_scope[[:space:]]*=[[:space:]]*0[[:space:]]*$' "$F" 2>/dev/null; then
      ok "kernel.yama.ptrace_scope = $pt"
    else want kernel.yama.ptrace_scope "$( [[ $pt =~ ^[0-9]+$ ]] && (( pt > 1 )) && echo "$pt" || echo 1)" "$K" explicit; fi
  fi
  # perf_event_paranoid: at least 2 (Debian ships 3, Ubuntu 4 - never lowered).
  pe=$(sysctl -n kernel.perf_event_paranoid 2>/dev/null)
  if [[ $pe =~ ^-?[0-9]+$ ]] && (( pe >= 2 )) && [[ -z $(late_files kernel.perf_event_paranoid | xargs -r grep -hE '^[[:space:]]*kernel[./]perf_event_paranoid[[:space:]]*=[[:space:]]*(-1|0|1)[[:space:]]*$') ]] &&
     ! grep -Eq '^[[:space:]]*kernel[./]perf_event_paranoid[[:space:]]*=[[:space:]]*(-1|0|1)[[:space:]]*$' "$F" 2>/dev/null; then
    ok "kernel.perf_event_paranoid = $pe"
  else want kernel.perf_event_paranoid "$( [[ $pe =~ ^[0-9]+$ ]] && (( pe > 3 )) && echo "$pe" || echo 3)" "$K" explicit; fi
else
  skip "extras not applied (SYSCTL_EXTRA is not yes)"
fi

# Per-interface copies. net.ipv4.conf.all/default do not change interfaces that already exist (lo, ens18 keep the
# kernel default), and a scorer that reads every /proc/sys/net/ipv4/conf/*/ entry sees them. On a State-round Mint
# image send_redirects only scored once every interface was 0, and it fell back after a reboot until a boot-time
# unit set each interface after the network was up. So: the running values, a oneshot unit, and ufw's sysctl.conf.
section "Per-interface settings (every /proc/sys/net/ipv4/conf/*)"
IFACE_KEYS=(send_redirects=0 accept_redirects=0 secure_redirects=0 accept_source_route=0 log_martians=1)
[[ ${SYSCTL_EXTRA,,} == yes ]] && IFACE_KEYS+=(rp_filter=1)
if [[ ${SYSCTL_PER_INTERFACE,,} != no ]]; then
  bad=()
  for d in /proc/sys/net/ipv4/conf/*/; do
    i=$(basename "$d")
    for kv in "${IFACE_KEYS[@]}"; do
      [[ -f $d${kv%%=*} ]] || continue
      [[ $(cat "$d${kv%%=*}") == "${kv#*=}" ]] || bad+=("$i/${kv%%=*}")
    done
  done
  UNIT=/etc/systemd/system/cp-sysctl-interfaces.service
  SCRIPT=/usr/local/sbin/cp-sysctl-interfaces
  write_iface_unit() {
    {
      echo '#!/bin/sh'
      echo '# Written by cp-linux-hardening 90-sysctl.sh: the per-interface values sysctl.conf cannot reach.'
      echo 'for d in /proc/sys/net/ipv4/conf/*/; do'
      for kv in "${IFACE_KEYS[@]}"; do echo "  [ -w \"\${d}${kv%%=*}\" ] && echo ${kv#*=} > \"\${d}${kv%%=*}\""; done
      echo 'done'; echo 'exit 0'
    } >"$SCRIPT" && chmod 755 "$SCRIPT"
    printf '[Unit]\nDescription=Per-interface IPv4 hardening (cp-linux-hardening)\nAfter=network-online.target ufw.service\nWants=network-online.target\n\n[Service]\nType=oneshot\nExecStart=%s\nRemainAfterExit=yes\n\n[Install]\nWantedBy=multi-user.target\n' "$SCRIPT" >"$UNIT"
    systemctl daemon-reload && systemctl enable cp-sysctl-interfaces.service && "$SCRIPT"
  }
  if (( ${#bad[@]} )) || [[ ! -f $UNIT ]]; then
    fix "set ${IFACE_KEYS[*]} on every interface now and at every boot ($UNIT) [State-round Mint]; was off: ${bad[*]:-none}" write_iface_unit
  else ok "every interface has ${IFACE_KEYS[*]}, and $UNIT keeps it after a reboot"; fi
  for kv in "${IFACE_KEYS[@]}"; do want "net.ipv4.conf.all.${kv%%=*}" "${kv#*=}" "per-interface" explicit; want "net.ipv4.conf.default.${kv%%=*}" "${kv#*=}" "per-interface" explicit; done
  U=/etc/ufw/sysctl.conf
  if [[ -f $U ]]; then
    for kv in "${IFACE_KEYS[@]}"; do
      for scope in all default; do
        k="net/ipv4/conf/$scope/${kv%%=*}"; cur=$(grep -E "^[[:space:]]*${k}[[:space:]]*=" "$U" | tail -1 | cut -d= -f2 | tr -d '[:space:]')
        [[ $cur == "${kv#*=}" ]] && continue
        fix "$k=${kv#*=} in $U (ufw re-applies this file when it starts; was ${cur:-unset})" kv_eq_set "$U" "$k" "${kv#*=}"
      done
    done
  fi
fi

# Kernel command line: options that switch protections off at every boot, whatever sysctl says. Option GRUB_FIX.
section "Kernel command line (GRUB_FIX)"
GRUB_BAD='mitigations=off|nopti|k?pti=(off|0)|nokaslr|nospectre_v[12]|nospec_store_bypass_disable|spectre_v2(_user)?=off|spec_store_bypass_disable=off|l1tf=off|mds=off|tsx_async_abort=off|mmio_stale_data=off|retbleed=off|apparmor=0|selinux=0|audit=0|noexec(32)?=off|nosmep|nosmap|init=/(usr/)?bin/[a-z]*sh|systemd[.]debug[-_]shell(=(1|yes|on))?'
grub_stream() {
  awk -v bad="^($GRUB_BAD)\$" '
    /^[ \t]*GRUB_CMDLINE_LINUX[A-Z_]*=/ {
      i = index($0, "="); h = substr($0, 1, i); v = substr($0, i + 1); q = substr(v, 1, 1); tail = ""
      if (q == "\"" || q == "\047") { v = substr(v, 2); e = index(v, q); if (!e) { print; next } tail = substr(v, e + 1); v = substr(v, 1, e - 1) } else q = ""
      n = split(v, t, /[ \t]+/); out = ""; hit = 0
      for (j = 1; j <= n; j++) { if (t[j] == "") continue; if (t[j] ~ bad) { hit = 1; continue } out = out (out == "" ? "" : " ") t[j] }
      if (hit) { print h q out q tail; next }
    }
    { print }' "$1"
}
grub_files=(); for f in /etc/default/grub /etc/default/grub.d/*.cfg; do [[ -f $f && -n $(grub_stream "$f" | diff - "$f") ]] && grub_files+=("$f"); done
grub_fix() {
  local f; for f in "${grub_files[@]}"; do edit_file_with "$f" grub_stream "$f" || return 1; done
  if command -v update-grub >/dev/null; then update-grub; else echo "update-grub is not installed; the files are changed"; fi
}
if (( ${#grub_files[@]} == 0 )); then ok "no kernel option in GRUB's settings switches a protection off"
else
  l=$(grep -hoE "(^|[[:space:]\"'])($GRUB_BAD)([[:space:]\"']|\$)" "${grub_files[@]}" | tr -d "\"' \t" | sort -u | tr '\n' ' ')
  if [[ ${GRUB_FIX,,} == no ]]; then report "${grub_files[*]}: kernel options that switch protections off: $l(GRUB_FIX=no)"
  else fix "${grub_files[*]}: kernel options that switch protections off taken out ($l), then update-grub; they stop at the next restart" grub_fix; fi
fi
l=$(tr ' ' '\n' <"${CP_CMDLINE:-/proc/cmdline}" 2>/dev/null | grep -xE "$GRUB_BAD" | tr '\n' ' ')
[[ -n $l ]] && report "the running kernel was started with: $l- gone after a restart"

# A core dump holds the memory of a crashed program, passwords included (CIS).
section "Core dumps"
CL=/etc/security/limits.d/60-cp-core.conf
core_weak() { grep -E '^[[:space:]]*[^#[:space:]]+[[:space:]]+(soft|hard|-)[[:space:]]+core[[:space:]]+' "$1" 2>/dev/null | awk '$4 != "0"'; }
core_files=(); for f in /etc/security/limits.conf /etc/security/limits.d/*.conf; do [[ -f $f && -n $(core_weak "$f") ]] && core_files+=("$f"); done
core_stream() { awk '!/^[ \t]*#/ && NF >= 4 && $2 ~ /^(soft|hard|-)$/ && $3 == "core" && $4 != "0" { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
core_fix() {
  local f; for f in "${core_files[@]}"; do edit_file_with "$f" core_stream "$f" || return 1; done
  mkdir -p "${CL%/*}"; printf '# cp-linux-hardening: no core dumps (they hold the memory of the crashed program)\n* hard core 0\n' >"$CL"
}
if [[ ${SYSCTL_EXTRA,,} != yes ]]; then skip "core dump limit not set (SYSCTL_EXTRA is not yes)"
elif (( ${#core_files[@]} == 0 )) && grep -hqsE '^[[:space:]]*\*[[:space:]]+(hard|-)[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf /etc/security/limits.d/*.conf; then ok "core dumps are limited to 0"
else fix "no core dumps ($CL: * hard core 0${core_files[*]:+; lines that allowed them commented out in ${core_files[*]}}) [CIS]" core_fix; fi

# File systems and network protocols no desktop or small server uses; each has had holes any user could reach (CIS).
section "Kernel modules nobody needs (MODULES_OFF)"
MB=/etc/modprobe.d/cp-modules-off.conf; mod_new=()
for x in "${MODULES_OFF[@]}"; do
  grep -rqsE "^[[:space:]]*install[[:space:]]+$x[[:space:]]+/(usr/)?bin/(true|false)" /etc/modprobe.d /usr/lib/modprobe.d && continue
  if grep -qsE "^${x//-/_} " "${CP_MODULES:-/proc/modules}"; then report "kernel module $x is loaded, so something uses it - not switched off"; continue; fi
  mod_new+=("$x")
done
mod_off() { local x; [[ -f $MB ]] || echo '# cp-linux-hardening: modules nobody needs (MODULES_OFF in config.conf)' >"$MB"; for x in "${mod_new[@]}"; do printf 'install %s /bin/false\nblacklist %s\n' "$x" "$x" >>"$MB"; done; }
if (( ${#mod_new[@]} == 0 )); then ok "the modules in MODULES_OFF cannot be loaded"
else fix "$MB: ${mod_new[*]} cannot be loaded any more [CIS]" mod_off; fi

if (( NEED_LOAD )); then
  fix "load the settings (sysctl --system)" sysctl --system
  for k in net.ipv4.tcp_syncookies kernel.randomize_va_space net.ipv4.ip_forward; do info "now running: $k = $(sysctl -n $k 2>/dev/null)"; done
fi
cp_done
