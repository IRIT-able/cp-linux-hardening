#!/usr/bin/env bash
# 60-software.sh - prohibited software on FreeBSD: hacking tools, games (and the whole ports "games" category),
# file sharing, insecure remote access; packages installed by hand after setup; pkg checksum mismatches; programs
# outside the package manager. Catalog: "Unauthorized software & hacking tools".
# Nothing in REQUIRED_PACKAGES / INSTALL_PACKAGES / required services, and nothing the desktop needs, is removed.
# Every "pkg delete" is simulated first (pkg delete -n) and refused if it would take a protected package with it
# (pkg delete also removes the packages that depend on the one named). "pkg autoremove" is never run.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/owned.sh"
. "$CP_BSD/lib/services.sh"
cp_init "SOFTWARE" "$@"

# pkg globs. Names are the FreeBSD package names (pkg query -g).
HACKING=(hydra 'hydra-*' xhydra john 'john-*' nmap zenmap wireshark 'wireshark-*' tshark 'tshark-*' aircrack-ng
         nikto sqlmap 'py3*-sqlmap' metasploit hashcat ophcrack kismet ettercap netcat gnu-netcat medusa ncrack
         hping hping3 dsniff p0f masscan 'py3*-impacket' responder 'py3*-scapy' fcrackzip pdfcrack rarcrack crunch
         cewl nbtscan arp-scan yersinia reaver pixiewps bettercap dirb gobuster 'py3*-wfuzz' wfuzz proxychains-ng
         proxychains tor chntpw sslstrip weevely 'thc-*' netsniff-ng ngrep driftnet cowpatty mdk3 mdk4 bully
         wifite 'py3*-pwntools' beef sipcrack lcrack sucrack
         patator ffuf feroxbuster dirsearch 'py3*-recon-ng' theharvester enum4linux smbmap wpscan onesixtyone dnsenum dnsmap
         dnsrecon fierce ike-scan sipvicious sslsplit whatweb wapiti skipfish iodine ptunnel dns2tcp udptunnel httptunnel
         slowhttptest siege t50 zmap unicornscan pnscan knocker macchanger 'py3*-mitmproxy' mitmproxy hcxtools hcxdumptool
         crack samdump2 crackmapexec netsed sendip nemesis packit 'xmrig*' cpuminer)
GAMES=(xmahjongg gnome-games aisleriot xboard gnuchess 'freeciv*' wesnoth 'nethack*' angband 'supertux*' openarena
       0ad xonotic teeworlds frozen-bubble neverball hedgewars 'minetest*' 'luanti*' freebsd-games bsdgames nsnake
       ninvaders moon-buggy greed xpat2 kpat kmines gnome-mines gnome-sudoku gnome-chess quadrapassel iagno
       lightsoff swell-foop tali four-in-a-row five-or-more hitori dosbox 'dosbox-*' mame retroarch warzone2100 armagetronad 'steam*' 'linux-steam*' pacman4console)
SHARING=('transmission*' 'qbittorrent*' 'deluge*' 'amule*' 'rtorrent*' ktorrent nicotine-plus frostwire 'gtk-gnutella*'
         mldonkey eiskaltdcpp gnunet)
REMOTE=(x11vnc tightvnc tigervnc-server 'tigervnc-*server' xrdp 'xrdp-*' freebsd-telnetd netkit-telnet 'rsh*' vino anydesk rustdesk teamviewer)
# Tools that can be legitimate admin aids: reported, never offered for removal.
REPORT_ONLY=(socat ncat)

sha_of() { sha256 -q "$1" 2>/dev/null || sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

section "Required software is present"
for p in "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do
  if [[ -n $(pkgs_matching "$p") ]]; then ok "required package $p is installed ($(pkgs_matching "$p" | tr '\n' ' '))"
  elif in_list "$p" "${INSTALL_PACKAGES[@]}"; then info "$p is in INSTALL_PACKAGES and not installed yet - 50-services.sh installs it"
  else report "REQUIRED_PACKAGES entry '$p' is not an installed package - wrong name? Find it with: pkg info | grep -i $p"; fi
done

# The package of a required service often has another name (telnetd: freebsd-telnetd, transmission: transmission-daemon).
required_expand; keep_service_pkgs
pkg_files_ready || report "the package database cannot be read (another pkg running, or a damaged database): the lists below are not complete - run this module again"

handle() { # label, package names...
  local label=$1 p x; shift
  for p in "$@"; do
    [[ -z $p ]] && continue
    if is_protected_pkg "$p"; then info "$p ($label) is installed but required by the config - kept"; continue; fi
    # a package a required service needs (directly or through another) goes nowhere: pkg delete would take the service along
    x=$(pkg_takes_kept "$p" | paste -sd' ' -)
    if [[ -n $x ]]; then report "$p ($label) stays: deleting it would also remove $x, which a required service or the README needs"; continue; fi
    if in_list "$p" "${REMOVE_PACKAGES[@]}"; then
      if ! is_apply; then would "pkg delete $p ($label; listed in REMOVE_PACKAGES)"; continue; fi
      forensics_gate "pkg delete $p" || continue
      pkg_installed "$p" || { ok "$p is already gone"; continue; }
      pkg_safe "$p" || continue
      fix "pkg delete $p ($label)" pkg_delete "$p"
    elif [[ ${PKG_REMOVE_PROHIBITED,,} == no ]]; then
      report "$p ($label) is installed (PKG_REMOVE_PROHIBITED=no). Remove it with: pkg delete $p - unless the README needs it"
    elif ! is_apply; then
      local extra; extra=$(pkg_would_remove "$p" | grep -vx "$p" | tr '\n' ' ')
      would "pkg delete $p ($label: $(pkg_comment "$p"))${extra:+ - also removes: $extra}(asks first)"
    else
      forensics_gate "pkg delete $p" || continue
      pkg_installed "$p" || { ok "$p is already gone (removed with another package)"; continue; }
      confirm "pkg delete $p ($label: $(pkg_comment "$p"))?" || continue
      pkg_safe "$p" || continue
      fix "pkg delete $p ($label)" pkg_delete "$p"
    fi
  done
}

section "Prohibited software found"
HANDLED=()
for kind in "hacking tool:HACKING" "game:GAMES" "file sharing:SHARING" "insecure remote access:REMOTE"; do
  declare -n LIST=${kind#*:}
  mapfile -t L < <(pkgs_matching "${LIST[@]}")
  handle "${kind%:*}" "${L[@]}"
  HANDLED+=("${L[@]}")
  unset -n LIST
done
while read -r p; do
  [[ -z $p ]] && continue
  is_protected_pkg "$p" && continue
  report "$p is installed ($(pkg_comment "$p")) - a dual-use tool; remove it (pkg delete $p) unless the README needs it"
done < <(pkgs_matching "${REPORT_ONLY[@]}")

# Games the lists above do not name: every package whose origin is in the ports "games" category.
section "Packages from the ports games category"
mapfile -t secgames < <(pkg query -a '%n\t%o' 2>/dev/null | awk -F'\t' '$2 ~ /^games\// {print $1}' | sort -u)
filtered=()
for p in "${secgames[@]}"; do
  case $p in *-data|*-music|*-sounds|*-fonts) continue ;; esac   # data packages leave with their game
  in_list "$p" "${HANDLED[@]}" && continue
  filtered+=("$p")
done
if (( ${#filtered[@]} == 0 )); then ok "no package from the games category"
elif [[ ${PURGE_GAMES_SECTION,,} != no ]]; then handle "game (ports category games)" "${filtered[@]}"
else for p in "${filtered[@]}"; do report "game from the games category: $p (PURGE_GAMES_SECTION=no)"; done; fi

extra=()
for p in "${REMOVE_PACKAGES[@]}"; do pkg_installed "$p" && extra+=("$p"); done
(( ${#extra[@]} )) && { section "Packages listed in REMOVE_PACKAGES"; handle "listed in REMOVE_PACKAGES" "${extra[@]}"; }

# ---------- installed by hand after setup ----------
section "Packages installed by hand after setup (report only)"
inst=0
[[ -f /var/log/bsdinstall_log ]] && inst=$(file_mtime /var/log/bsdinstall_log)
if [[ ! $inst =~ ^[0-9]+$ ]] || (( inst == 0 )); then inst=$(stat -f %B / 2>/dev/null); fi
[[ $inst =~ ^[0-9]+$ && $inst -gt 0 ]] || inst=$(base_ref_mtime)
# The desktop's own packages (sudo, Xorg, Xfce, LightDM, Firefox ...) arrive in one batch after the base install.
# Setup ends with the newest of those; anything asked for by name more than an hour later was added by hand
# (a practice image's planted tools came 7 hours after setup, inside the old one-day window).
setup_end=0
for sp in xfce lightdm lightdm-gtk-greeter firefox xorg sudo bash qemu-guest-agent python3 dbus; do
  t=$(pkg query '%t' "$sp" 2>/dev/null | head -1); [[ $t =~ ^[0-9]+$ ]] && (( t > setup_end )) && setup_end=$t
done
(( setup_end > inst )) && inst=$setup_end
info "setup ended about $(date -r "${inst:-0}" '+%F %T' 2>/dev/null) - packages asked for by name (not pulled in as dependencies), newest last:"
n=0
while IFS=$'\t' read -r t p o; do
  [[ -z $p ]] && continue
  is_protected_pkg "$p" && continue
  [[ $p == FreeBSD-* ]] && continue   # pkgbase
  when=$(date -r "$t" '+%F %T' 2>/dev/null)
  if (( t > inst + 3600 )); then
    report "installed by hand after setup ($when): $p [$o] - $(pkg_comment "$p")"; n=$((n+1))
  else
    printf '      %s  %s [%s]\n' "$when" "$p" "$o" >>"$CP_LOG"
  fi
done < <(pkg query -e '%a = 0' '%t\t%n\t%o' 2>/dev/null | sort -n)
(( n )) || ok "no package was asked for by name after setup (full list in the log)"

# Checksumming every package (Xorg, Xfce, Firefox) takes over 20 minutes: here only the packages that guard logins
# and privileges, at most 3 minutes, unless full-audit.sh or 100-persistence.sh kept the answer for all of them this boot.
section "Package files that differ from their package (security packages; report only)"
mapfile -t ckp < <(for sp in sudo doas bash openssh-portable lightdm lightdm-gtk-greeter pam_mkhomedir qemu-guest-agent; do pkg info -e "$sp" 2>/dev/null && echo "$sp"; done)
chk=""
if (( ${#ckp[@]} )) && pkg_sums_load --kept-only; then chk=$(pkg_sums_of "${ckp[@]}" | grep -iE 'checksum mismatch|missing' | head -60)
elif (( ${#ckp[@]} )); then chk=$(timeout 180 pkg check -s "${ckp[@]}" 2>&1 | grep -iE 'checksum mismatch|missing' | head -60); fi
if [[ -z $chk ]]; then ok "every package file matches its recorded checksum"
else while IFS= read -r l; do
  is_protected_path "$l" && continue
  report "pkg check: $l - a replaced program or an edited file"
done <<<"$chk"; fi

# ---------- files listed for removal ----------
section "Files listed in REMOVE_FILES"
for f in "${REMOVE_FILES[@]}"; do
  [[ $f == /* ]] || { err "REMOVE_FILES: '$f' is not an absolute path"; continue; }
  if is_protected_path "$f" || pkg_listed "$f"; then err "REMOVE_FILES: $f is protected or belongs to a package - not removed"; continue; fi
  if in_base_tree "$f"; then err "REMOVE_FILES: $f is in a base system directory - remove it by hand if you are sure"; continue; fi
  if under_folder "$f" "${MEDIA_KEEP_PATHS[@]}"; then err "REMOVE_FILES: $f is in a MEDIA_KEEP_PATHS folder (${MEDIA_KEEP_PATHS[*]}) - not removed"; continue; fi
  if [[ ! -e $f ]]; then ok "$f is already gone"; continue; fi
  [[ -f $f ]] || { err "REMOVE_FILES: $f is not a regular file - remove it by hand"; continue; }
  if ! is_apply; then would "delete $f (listed in REMOVE_FILES)"; continue; fi
  forensics_gate "delete $f" || continue
  has_immutable_flag "$f" && clear_flags "$f" 2>>"$CP_LOG"
  printf 'deleting %s (%s bytes, sha256 %s)\n' "$f" "$(stat -f %z "$f")" "$(sha_of "$f")" >>"$CP_LOG"
  fix "delete $f (listed in REMOVE_FILES)" rm -f -- "$f"
done

section "Leftovers (report only)"
auto=$(pkg autoremove -n 2>/dev/null | pkg_delete_parse | tr '\n' ' ')
if [[ -n $auto ]]; then
  bad=""
  for p in $auto; do is_protected_pkg "$p" && bad+="$p "; done
  if [[ -n $bad ]]; then report "DO NOT run 'pkg autoremove': it would remove required package(s): $bad"
  else info "'pkg autoremove' would remove: $auto(not run automatically)"; fi
fi

# ---------- programs outside the package manager ----------
section "Hunting: programs no package installed, and archives in odd places (report only)"
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  is_pkg_file "$f" || report "not installed by any package: $f ($(stat -f '%Sp %Su %Sm' "$f" 2>/dev/null))"
done < <(find /usr/local/bin /usr/local/sbin /usr/local/games /usr/local/libexec /usr/games -xdev -type f -print0 2>/dev/null)
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  is_pkg_file "$f" || report "executable in /opt from no package: $f"
done < <(find /opt -xdev -type f -perm -u+x -print0 2>/dev/null)
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  report "archive or installer: $f  ($(du -h "$f" 2>/dev/null | cut -f1))"
done < <(find -H /home /root /opt /usr/local/games /tmp /var/tmp /srv /usr/local/www -xdev \
           \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.thunderbird' -o -path '*/.config/chromium' \) -prune -o \
           -type f \( -iname '*.zip' -o -iname '*.tar' -o -iname '*.tar.*' -o -iname '*.tgz' -o -iname '*.txz' -o -iname '*.tbz' \
           -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.pkg' -o -iname '*.deb' -o -iname '*.rpm' -o -iname '*.AppImage' \
           -o -iname '*.run' -o -iname '*.exe' -o -iname '*.jar' \) -print0 2>/dev/null)
for d in /opt/*; do
  [[ -e $d ]] || continue
  is_protected_path "$d" && continue
  report "in /opt: $d (third-party software lives here; is it in the README?)"
done
cp_done
