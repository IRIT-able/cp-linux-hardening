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
    backup_file "$AUTO"; printf '%s "%s";\n' "$k" "$v" >>"$AUTO"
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
pkg_installed unattended-upgrades || report "unattended-upgrades is not installed, so updates are checked but not installed automatically (apt install unattended-upgrades)"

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
# A source that switches off apt's signature check (trusted=yes / allow-insecure) and is not an official mirror:
# commented out. It lets anyone who controls that host install packages. Option PERSIST_FIX.
while IFS= read -r -d '' f; do
  grep -Eq '^[[:space:]]*deb.*\[[^]]*(trusted=yes|allow-insecure=yes)' "$f" || continue
  grep -E '^[[:space:]]*deb.*\[[^]]*(trusted=yes|allow-insecure=yes)' "$f" | grep -Eq 'debian\.org|ubuntu\.com|linuxmint\.com' && continue
  if [[ ${PERSIST_FIX,,} == no ]]; then report "$f: package source with apt's checks turned off"; continue; fi
  src_off() { backup_file "$1"; sed -E -i 's/^([[:space:]]*deb.*\[[^]]*(trusted=yes|allow-insecure=yes).*)$/# disabled by cp scripts: \1/' "$1"; }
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

# APT pins with a negative Pin-Priority keep a package from ever being installed or updated, which is how a practice
# image (or an attacker) stops security fixes. Such stanzas are commented out unless the README keeps the pin for
# every package it names (APT_PIN_KEEP). apt-mark holds do the same and are reported.
for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
  [[ -f $f ]] || continue
  cmp -s <(apt_pref_stream "$f" "${APT_PIN_KEEP[*]}") "$f" && continue
  report "$f blocks updates (negative Pin-Priority): $(grep -E '^[[:space:]]*Package:' "$f" | head -3 | tr '\n' ' ')"
  if [[ ${APT_PIN_FIX:-yes} == [Nn][Oo] ]]; then continue; fi
  if ! is_apply; then would "$f: comment out the negative pins"
  else fix "$f: comment out the pins that block updates" edit_file_with "$f" apt_pref_stream "$f" "${APT_PIN_KEEP[*]}"; fi
done
h=$(apt-mark showhold 2>/dev/null | tr '\n' ' ')
[[ -n ${h// /} ]] && report "packages on hold (apt-mark showhold), not updated: $h - if the README does not keep them: apt-mark unhold $h"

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
  local p want=() seen=" "
  for p in "${UPGRADE_CORE[@]}" "${REQUIRED_PACKAGES[@]}" "${UPGRADE_PACKAGES[@]}"; do
    [[ $seen == *" $p "* ]] && continue; seen+="$p "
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
if is_apply && command -v sshd >/dev/null && { is_protected_service ssh || systemctl is-enabled --quiet ssh 2>/dev/null; }; then
  sshd -t 2>>"$CP_LOG" || err "sshd -t fails after the upgrade - check /etc/ssh/sshd_config"
fi
if command -v snap >/dev/null; then
  pend=$(snap refresh --list 2>/dev/null | tail -n +2 | awk '{print $1}' | tr '\n' ' ')
  [[ -n $pend ]] && report "snap packages with updates: $pend- update with: snap refresh"
fi
[[ -f /var/run/reboot-required ]] && report "a reboot is required to finish updates - reboot only when the team agrees (scoring continues after reboot)"
cp_done
