#!/usr/bin/env bash
# 120-updates.sh - automatic update settings and installing updates. Catalog: "Updates & auto-updates".
# Runs last: the full upgrade takes a long time. The keys give these settings as GUI steps only, so the
# file-level equivalents used here are standard Ubuntu configuration that has NOT been checked against the scorer.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "UPDATES" "$@"

AUTO=/etc/apt/apt.conf.d/20auto-upgrades
periodic_get() { apt-config dump 2>/dev/null | awk -F'"' -v k="APT::Periodic::$1 " 'index($0,k)==1 {print $2}'; }
periodic_set() { # key value
  local k="APT::Periodic::$1" v=$2 f hit=0
  for f in /etc/apt/apt.conf.d/*; do
    [[ -f $f ]] || continue
    if grep -Eq "^[[:space:]]*${k}[[:space:]]" "$f"; then
      backup_file "$f"; sed -E -i "s|^[[:space:]]*${k}[[:space:]].*|${k} \"${v}\";|" "$f"; hit=1
    fi
  done
  if (( ! hit )) || ! grep -q "^${k} " "$AUTO" 2>/dev/null; then
    backup_file "$AUTO"; nl_end "$AUTO"; printf '%s "%s";\n' "$k" "$v" >>"$AUTO"
  fi
}
want_periodic() { # key source
  local cur; cur=$(periodic_get "$1")
  if [[ $cur == 1 ]]; then ok "APT::Periodic::$1 = 1 (daily)"
  else fix "APT::Periodic::$1 \"1\" (was ${cur:-not set}) [$2]" periodic_set "$1" 1; fi
}

section "Automatic update checks (apt)"
want_periodic Update-Package-Lists "file behind 'check for updates: Daily'; needs testing against the scorer"
want_periodic Unattended-Upgrade "Ubuntu documentation; not in the keys"
# "APT::Periodic::Enable 0" switches every periodic job off, whatever the two values above say.
cur=$(periodic_get Enable)
if [[ $cur =~ ^(0|false|no|off)$ ]]; then fix "APT::Periodic::Enable \"1\" (was $cur: no automatic update job runs at all) [apt.systemd.daily]" periodic_set Enable 1; fi
# The two timers that start those jobs.
apt_timer_on() { systemctl unmask "$1" "${1%.timer}.service"; systemctl enable --now "$1"; }
for t in apt-daily.timer apt-daily-upgrade.timer; do
  st=$(systemctl is-enabled "$t" 2>/dev/null | head -1)
  case $st in
    disabled|masked|masked-runtime) fix "systemctl enable --now $t (was $st: automatic updates never start)" apt_timer_on "$t" ;;
    enabled) ok "$t is enabled" ;;
  esac
done

if (( IS_MINT )); then
  section "Linux Mint Update Manager (phase 2 - untested)"
  if systemctl is-enabled --quiet mintupdate-automation-upgrade.timer 2>/dev/null; then
    ok "Update Manager automatic upgrades are enabled"
  elif command -v mintupdate-automation >/dev/null; then
    fix "mintupdate-automation upgrade enable [command behind 'Apply updates automatically'; UNTESTED]" mintupdate-automation upgrade enable
  else
    report "do this by hand: Update Manager > Edit > Preferences > Automation > Apply updates automatically"
  fi
  report "also by hand: Update Manager > Edit > Preferences > Options/Automation > 'Refresh the list of updates automatically' (one key scored this by name)"
  report "if Update Manager says 'Your APT configuration is corrupt': click OK, Restore the default settings, OK - needed before any update can score"
fi

section "Package sources"
fix_os_sources
mapfile -t SRC < <(grep -rhE '^[[:space:]]*deb[[:space:]]' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null; grep -rhE '^(URIs|Suites):' /etc/apt/sources.list.d/*.sources 2>/dev/null)
(( ${#SRC[@]} )) || report "no active package sources found at all - updates cannot work; restore them in Software & Updates / Software Sources"
printf '%s\n' "${SRC[@]}" | grep -q -- '-security' || report "no '-security' source is enabled - turn on 'Important security updates' in Software & Updates"
printf '%s\n' "${SRC[@]}" | grep -q -- '-updates'  || report "no '-updates' source is enabled - turn on 'Recommended updates' in Software & Updates (Debian: add the bookworm-updates suite)"
[[ $OS_ID == debian ]] && grep -rqE '^[[:space:]]*deb[[:space:]]+cdrom:' /etc/apt/sources.list 2>/dev/null && report "/etc/apt/sources.list still has the installer's 'deb cdrom:' line - comment it out or apt-get update fails"
for l in "${SRC[@]}"; do
  case $l in
    *ubuntu.com*|*linuxmint.com*|*debian.org*|*launchpad*|*canonical.com*|*mozilla*|*google.com*|Suites:*) ;;
    *) report "third-party package source (is it in the README?): $l" ;;
  esac
done
# apt settings that accept unsigned packages, repositories without a signature or any https certificate: whoever sits
# on the network path can then install anything. Turned back in every file that sets them. Option APT_SAFE_FIX.
APT_OFFICIAL='https?://([a-z0-9.-]+[.])?(debian[.]org|ubuntu[.]com|linuxmint[.]com)(/|[[:space:]]|$)'
# trusted=yes on an official mirror: only the option goes, the source stays (its key is installed with the system).
list_untrust() { backup_file "$1"; sed -E -i "\\~^[[:space:]]*deb.*$APT_OFFICIAL~ { s/(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)=yes[[:space:]]*//g; s/\\[[[:space:]]*\\][[:space:]]*//; s/[[:space:]]+\\]/]/ }" "$1"; }
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
  [[ -f $f ]] || continue
  grep -E '^[[:space:]]*deb.*\[[^]]*(trusted|allow-insecure|allow-weak)=yes' "$f" | grep -Eq "$APT_OFFICIAL" || continue
  if [[ ${APT_SAFE_FIX,,} == no ]]; then report "$f: an official source with apt's checks turned off (trusted=yes)"
  else fix "$f: take trusted=yes off the official source (apt checks its signature again)" list_untrust "$f"; fi
done
# The same in the newer .sources format (Trusted: yes): an official source loses the option, any other is switched off.
deb822_stream() {
  awk -v off="$APT_OFFICIAL" '
    function flush(   i, bad, official, en) {
      bad = official = en = 0
      for (i = 1; i <= n; i++) {
        if (tolower(L[i]) ~ /^(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure):[ \t]*yes/) bad = 1
        if (tolower(L[i]) ~ /^uris:/ && tolower(L[i]) ~ off) official = 1
        if (tolower(L[i]) ~ /^enabled:[ \t]*no/) en = 1
      }
      for (i = 1; i <= n; i++) {
        if (bad && !en && tolower(L[i]) ~ /^(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure):[ \t]*yes/) {
          print "# disabled by cp scripts: " L[i]
          if (!official && !done) { print "Enabled: no"; done = 1 }
          continue
        }
        if (bad && !official && tolower(L[i]) ~ /^enabled:/) continue
        print L[i]
      }
      n = 0; done = 0
    }
    /^[ \t]*$/ { flush(); print; next }
    { L[++n] = $0 }
    END { flush() }' "$1"
}
for f in /etc/apt/sources.list.d/*.sources; do
  [[ -f $f ]] || continue
  [[ -n $(deb822_stream "$f" | diff - "$f") ]] || continue
  if [[ ${APT_SAFE_FIX,,} == no ]]; then report "$f: package source with apt's checks turned off (Trusted: yes)"
  else fix "$f: package source with apt's checks turned off (Trusted: yes; an unknown source is switched off, an official one is checked again)" edit_file_with "$f" deb822_stream "$f"; fi
done
# A source that switches off apt's signature check (trusted=yes / allow-insecure) and is not an official mirror:
# commented out. It lets anyone who controls that host install packages. Option PERSIST_FIX.
while IFS= read -r -d '' f; do
  grep -E '^[[:space:]]*deb.*\[[^]]*(trusted=yes|allow-insecure=yes)' "$f" | grep -Evq "$APT_OFFICIAL" || continue   # official mirrors: above
  if [[ ${PERSIST_FIX,,} == no ]]; then report "$f: package source with apt's checks turned off"; continue; fi
  src_off() { backup_file "$1"; sed -E -i "\\~$APT_OFFICIAL~! s/^([[:space:]]*deb.*\\[[^]]*(trusted=yes|allow-insecure=yes).*)\$/# disabled by cp scripts: \\1/" "$1"; }
  fix "$f: comment out the package source with apt's signature checks turned off (trusted=yes)" src_off "$f"
done < <(find /etc/apt/sources.list /etc/apt/sources.list.d -maxdepth 1 -type f -name '*.list' -print0 2>/dev/null)
# apt.conf settings that switch the signature checks off for every source: APT::Get::AllowUnauthenticated installs
# packages apt cannot authenticate, Acquire::AllowInsecureRepositories / AllowDowngradeToInsecureRepositories use
# repositories without a valid signature, and Acquire::Check-Valid-Until "false" accepts a replayed old index.
# A "true" (or "false" for Check-Valid-Until) is commented out with //; apt's default is the safe value.
APT_UNSAFE_RE='^[[:space:]]*(APT::Get::AllowUnauthenticated|Acquire::AllowInsecureRepositories|Acquire::AllowDowngradeToInsecureRepositories|Acquire::AllowWeakRepositories)[[:space:]]+"?(1|true|yes|on)"?[[:space:]]*;'
for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
  [[ -f $f ]] || continue
  grep -Eqi "$APT_UNSAFE_RE" "$f" || continue
  if [[ ${PERSIST_FIX,,} == no ]]; then report "$f: apt setting that turns signature checks off: $(grep -Ei "$APT_UNSAFE_RE" "$f" | head -1)"; continue; fi
  aconf_off() { backup_file "$1"; sed -E -i "/$APT_UNSAFE_RE/I s|^|// disabled by cp scripts (signature checks): |" "$1"; }
  fix "$f: comment out the apt setting that turns signature checks off ($(grep -Eio 'Allow[A-Za-z]+' <(grep -Ei "$APT_UNSAFE_RE" "$f") | sort -u | tr '\n' ' '))" aconf_off "$f"
done

# The same options inside a { } block, and certificate checks switched off (Verify-Peer, Verify-Host). Option APT_SAFE_FIX.
APT_OPEN='(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|AllowWeakRepositories)("?[[:space:]]+"?)(true|1|yes|on)("?)'
APT_NOVERIFY='(Verify-Peer|Verify-Host)("?[[:space:]]+"?)(false|0|no|off)("?)'
apt_conf_files() { local f; for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do [[ -f $f ]] && ! is_protected_path "$f" && echo "$f"; done; }
apt_opts_safe() { backup_file "$1"; sed -E -i "/^[[:space:]]*(\\/\\/|#)/! { s/$APT_OPEN/\\1\\2false\\4/Ig; s/$APT_NOVERIFY/\\1\\2true\\4/Ig }" "$1"; }
nopt=0
while IFS= read -r f; do
  l=$(grep -Ev '^[[:space:]]*(//|#)' "$f" | grep -Eiv "$APT_UNSAFE_RE" | grep -Eio "$APT_OPEN|$APT_NOVERIFY" | tr '\n' ';')
  [[ -n $l ]] || continue
  nopt=$((nopt+1))
  if [[ ${APT_SAFE_FIX,,} == no ]]; then report "$f turns off apt's checks: $l"
  else fix "$f: apt's signature and certificate checks back on (was: $l)" apt_opts_safe "$f"; fi
done < <(apt_conf_files)
(( nopt )) || ok "no apt setting accepts unsigned packages or unverified servers"
while IFS= read -r l; do report "apt setting to check: $l"; done < <(apt-config dump 2>/dev/null | grep -Ei '^Acquire::(https?::(.*::)?Proxy|Check-Valid-Until) ' | grep -Evi '""|Check-Valid-Until "(true|1|yes)"')

# APT pins with a negative Pin-Priority keep a package from ever being installed or updated, which is how an intruder
# stops security fixes. Such stanzas are commented out unless the README keeps the pin for
# every package it names (APT_PIN_KEEP). apt-mark holds: next section.
# A package the README requires (or that provides a required service) keeps its hold or pin: somebody may have fixed its
# version on purpose, and releasing it would upgrade it in this same run. It is reported.
readme_pkg() { [[ $1 != sudo ]] && is_protected_pkg "$1"; }
pin_keep() { # FILE: the packages in it whose pins stay
  local p; for p in $(sed -nE 's/^[[:space:]]*Package:[[:space:]]*//p' "$1"); do { in_list "$p" "${APT_PIN_KEEP[@]}" "${APT_HOLDS_KEEP[@]}" || readme_pkg "$p"; } && printf '%s ' "$p"; done; }
for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
  [[ -f $f ]] || continue
  pk=$(pin_keep "$f"); for p in $pk; do in_list "$p" "${APT_PIN_KEEP[@]}" "${APT_HOLDS_KEEP[@]}" || report "$f pins $p, which the README requires - left as it is; if the README does not fix its version, remove the pin"; done
  cmp -s <(apt_pref_stream "$f" "$pk") "$f" && continue
  report "$f blocks updates (negative Pin-Priority): $(grep -E '^[[:space:]]*Package:' "$f" | head -3 | tr '\n' ' ')"
  if [[ ${APT_PIN_FIX:-yes} == [Nn][Oo] ]]; then continue; fi
  if ! is_apply; then would "$f: comment out the negative pins"
  else fix "$f: comment out the pins that block updates" edit_file_with "$f" apt_pref_stream "$f" "$pk"; fi
done

# A package kept from updating keeps its known holes: apt-mark hold, or a preferences entry that refuses every newer
# version of an installed package. APT_HOLDS_KEEP names packages the README wants kept at their version.
section "Packages kept from updating (holds, pins)"
nh=0
while IFS= read -r p; do
  [[ -n $p ]] || continue
  in_list "${p%%:*}" "${APT_HOLDS_KEEP[@]}" && { info "$p stays on hold (APT_HOLDS_KEEP)"; continue; }
  nh=$((nh+1))
  if readme_pkg "${p%%:*}"; then report "$p is on hold and the README requires it - left on hold; if the README does not fix its version: apt-mark unhold $p"; continue; fi
  if [[ ${APT_HOLD_FIX,,} == no ]]; then report "$p is on hold: it gets no updates (apt-mark unhold $p)"
  else fix "apt-mark unhold $p (it was kept from getting updates; APT_HOLDS_KEEP keeps a hold the README asks for)" apt-mark unhold "$p"; fi
done < <(apt-mark showhold 2>/dev/null)
pins_blocking() { # FILE -> "start end package" of each stanza that keeps an installed package from its updates
  local s e pk pin pr p
  while IFS=$'\t' read -r s e pk pin pr; do
    [[ $pr =~ ^-?[0-9]+$ ]] || continue
    for p in $pk; do
      [[ $p == '*' ]] || pkg_installed "$p" || continue
      in_list "$p" "${APT_HOLDS_KEEP[@]}" "${APT_PIN_KEEP[@]}" && continue
      readme_pkg "$p" && continue            # reported above
      # a negative priority is dealt with above
      if (( pr >= 1000 )) && [[ $p != '*' && $pin == version* && $pin != 'version *' ]]; then echo "$s $e $p"; break; fi
    done
  done < <(awk '
    function out() { if (p != "") printf "%d\t%d\t%s\t%s\t%s\n", s, last, p, pin, pr; p = pin = pr = ""; s = 0 }
    /^[ \t]*$/ { out(); next } /^#/ { next }
    { if (!s) s = NR; last = NR; v = $0; sub(/^[^:]*:[ \t]*/, "", v); k = tolower($0)
      if (k ~ /^package:/) p = v; else if (k ~ /^pin:/) pin = v; else if (k ~ /^pin-priority:/) pr = v }
    END { out() }' "$1")
}
pin_off() { # FILE START END
  local t; t=$(mktemp) || return 1; backup_file "$1"; cp "$1" "$t"
  sed -i "$2,$3s/^/# disabled by cp scripts: /" "$1"
  if apt-cache policy 2>&1 | grep -q '^E:'; then put_back "$t" "$1"; echo "apt cannot read the edited $1; restored"; return 1; fi
  rm -f "$t"
}
for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
  [[ -f $f ]] && ! is_pkg_file "$f" || continue
  while read -r s e p; do
    nh=$((nh+1))
    if [[ ${APT_HOLD_FIX,,} == no ]]; then report "$f lines $s-$e keep $p from getting updates"
    else fix "$f: comment out lines $s-$e, which keep $p from getting updates" pin_off "$f" "$s" "$e"; fi
  done < <(pins_blocking "$f")
done
(( nh )) || ok "no package is kept from updating"

section "Install updates (UPGRADE_MODE=${UPGRADE_MODE:-targeted})"
# targeted (default): only the packages a README or scoring asks about - the security-sensitive programs below, the
#   README's REQUIRED_PACKAGES and UPGRADE_PACKAGES - with apt-get install --only-upgrade. Minutes, not an hour.
# full: apt-get full-upgrade of everything (an old Mint image: ~600 packages, 60-90 minutes).
# none: report only.
UPGRADE_CORE=(firefox firefox-esr thunderbird openssh-server openssh-client sudo bash openssl libssl3 libssl1.1 ca-certificates
              policykit-1 polkitd pkexec libpolkit-gobject-1-0 apt dpkg login passwd libpam-modules libc6 libc-bin tzdata
              samba apache2 nginx vsftpd postfix bind9 mariadb-server mysql-server php libreoffice-core curl wget git
              openvpn xrdp cups)
upg_candidates() { # installed packages from the lists that have an update
  local p want=() seen=" " held; held=" $(apt-mark showhold 2>/dev/null | sed 's/:.*//' | tr '\n' ' ')"   # apt refuses the whole call for one held package
  for p in "${UPGRADE_CORE[@]}" "${REQUIRED_PACKAGES[@]}" "${UPGRADE_PACKAGES[@]}"; do
    [[ $seen == *" $p "* || $held == *" $p "* ]] && continue; seen+="$p "
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' && want+=("$p")
  done
  (( ${#want[@]} )) || return 0
  apt-get -s install --only-upgrade "${want[@]}" 2>/dev/null | awk '/^Inst /{print $2}' | sort -u
}
mode=${UPGRADE_MODE:-targeted}
if is_apply; then apt-get update >>"$CP_LOG" 2>&1 || report "apt-get update reported errors (see log) - fix the sources first"; fi
nall=$(apt-get -s full-upgrade 2>/dev/null | grep -c '^Inst ')
case ${mode,,} in
  full)
    if (( nall == 0 )); then ok "no pending package updates"
    elif ! is_apply; then would "install $nall pending package update(s) with apt-get full-upgrade (UPGRADE_MODE=full; can take an hour)"
    elif ! apt_safe full-upgrade; then err "full-upgrade would remove a required package - not run; upgrade packages one at a time by hand"
    elif confirm "Install $nall package update(s) now? It can take an hour on an old image; do it last."; then
      info "running apt-get full-upgrade, keeping your current config files (--force-confold)..."
      apt_upf() { apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade 2>&1 | tee -a "$CP_LOG" | grep -E '^(Setting up|E:|W:)'; return "${PIPESTATUS[0]}"; }
      apt_upf || { apt-get update >>"$CP_LOG" 2>&1; apt_upf; }
      if (( $? == 0 )); then changed "installed $nall package update(s)"; else err "apt-get full-upgrade failed (see log)"; fi
    fi ;;
  none)
    (( nall )) && report "$nall package update(s) pending (UPGRADE_MODE=none)" || ok "no pending package updates" ;;
  *)
    mapfile -t cand < <(upg_candidates)
    if (( ${#cand[@]} == 0 )); then ok "the security-sensitive and README packages are up to date ($nall other update(s) pending; UPGRADE_MODE=full installs everything)"
    elif ! is_apply; then would "upgrade ${#cand[@]} package(s): ${cand[*]}"
    elif ! apt_safe install --only-upgrade "${cand[@]}"; then err "upgrading ${cand[*]} would remove a required package - not run"
    else
      info "upgrading ${#cand[@]} package(s) and their dependencies: ${cand[*]}"
      apt_up() { apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" 2>&1 | tee -a "$CP_LOG" | grep -E '^(Setting up|E:|W:)'; return "${PIPESTATUS[0]}"; }
      # A mirror that moved on since the last apt-get update answers 404: refresh the index and try once more.
      apt_up install --only-upgrade "${cand[@]}" || { apt-get update >>"$CP_LOG" 2>&1; apt_up install --only-upgrade "${cand[@]}"; }
      if (( $? == 0 )); then changed "upgraded ${cand[*]}"; else err "apt-get install --only-upgrade failed (see log)"; fi
      left=$(apt-get -s full-upgrade 2>/dev/null | grep -c '^Inst ')
      (( left )) && report "$left other package update(s) left for later (UPGRADE_MODE=full, or apt-get full-upgrade after the round's fixes)"
    fi ;;
esac
# unattended-upgrades does the installing. On Mint the Update Manager's own automation does it (handled above).
section "Automatic installation of security updates"
if pkg_installed unattended-upgrades; then ok "unattended-upgrades is installed"
elif (( IS_MINT )); then report "unattended-upgrades is not installed; on Mint the Update Manager installs updates (Preferences > Automation)"
elif [[ ${AUTO_UPDATES_INSTALL,,} == no ]]; then report "unattended-upgrades is not installed, so updates are checked but not installed automatically (AUTO_UPDATES_INSTALL=no)"
elif ! is_apply; then would "install unattended-upgrades (security updates install by themselves)"
elif apt_safe install unattended-upgrades; then fix "install unattended-upgrades (security updates install by themselves)" apt-get install -y unattended-upgrades; fi
if pkg_installed unattended-upgrades; then
  UU=/etc/apt/apt.conf.d/50unattended-upgrades; UX=/etc/apt/apt.conf.d/52cp-security-updates
  if apt-config dump 2>/dev/null | grep -Ei '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern):' | grep -qi security; then ok "unattended-upgrades installs from the security source"
  else
    uu_origin() {
      if [[ $OS_ID == debian ]]; then printf 'Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"; };\n' >"$UX"
      else printf 'Unattended-Upgrade::Allowed-Origins { "Ubuntu:%s-security"; };\n' "$(. /etc/os-release; echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")" >"$UX"; fi
    }
    fix "$UX: unattended-upgrades installs from the security source (no security source was listed)" uu_origin
  fi
  uu_keep=" ${APT_HOLDS_KEEP[*]} "; for p in $(sed -nE 's/^[[:space:]]*"([A-Za-z0-9.+-]+)\$?".*/\1/p' "$UU" 2>/dev/null); do readme_pkg "$p" && uu_keep+="$p "; done
  uu_black() { awk -v keep="$uu_keep" '
    /^[ \t]*Unattended-Upgrade::Package-Blacklist/ { b = 1; print; next }
    b && /^[ \t]*}/ { b = 0 }
    b && /^[ \t]*"/ { n = $0; gsub(/^[ \t]*"|\$?".*$/, "", n); if (index(keep, " " n " ") == 0) { print "// disabled by cp scripts: " $0; next } }
    { print }' "$1"; }
  if [[ -f $UU && -n $(uu_black "$UU" | diff - "$UU") ]]; then
    if [[ ${APT_HOLD_FIX,,} == no ]]; then report "$UU has packages on its blacklist (they get no automatic updates)"
    else fix "$UU: comment out the packages on the blacklist (they got no automatic updates)" edit_file_with "$UU" uu_black "$UU"; fi
  fi
fi
if is_apply && command -v sshd >/dev/null && { is_protected_service ssh || systemctl is-enabled --quiet ssh 2>/dev/null; }; then
  sshd -t 2>>"$CP_LOG" || err "sshd -t fails after the upgrade - check /etc/ssh/sshd_config"
fi
if command -v snap >/dev/null; then
  pend=$(snap refresh --list 2>/dev/null | tail -n +2 | awk '{print $1}' | tr '\n' ' ')
  [[ -n $pend ]] && report "snap packages with updates: $pend- update with: snap refresh"
fi
[[ -f /var/run/reboot-required ]] && report "a reboot is required to finish updates - reboot only when the team agrees (scoring continues after reboot)"
cp_done
