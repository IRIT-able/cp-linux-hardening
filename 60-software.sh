#!/usr/bin/env bash
# 60-software.sh - prohibited software: hacking tools, games, file sharing, insecure remote access, TFTP servers and port forwarders.
# Catalog: "Unauthorized software & hacking tools".
# Nothing in REQUIRED_PACKAGES / INSTALL_PACKAGES / required services is ever removed. Every purge is
# simulated first and refused if apt would take a protected package with it. "apt autoremove" is never run.
# Flatpak and snap applications are matched with the same lists.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "SOFTWARE" "$@"

# dpkg glob patterns. The first block of each list is what the answer keys scored.
HACKING=(wireshark 'wireshark-*' tshark ophcrack 'ophcrack-*' doona xprobe netcat-traditional
         john john-data hydra hydra-gtk nmap zenmap ncat ndiff aircrack-ng nikto sqlmap kismet 'kismet-*'
         'ettercap-*' medusa hashcat 'hashcat-*' fcrackzip pdfcrack rarcrack sucrack lcrack dsniff p0f
         yersinia reaver pixiewps crunch cewl metasploit-framework nbtscan masscan hping3 rfdump wifite
         bettercap beef-xss burpsuite dirb gobuster wfuzz responder driftnet sslstrip weevely chntpw
         cmospwd 'bruteforce-*' mdk3 mdk4 arp-scan netdiscover armitage 'proxychains*' tor
         torbrowser-launcher logkeys cupp cupp3 hunt sipcrack sniffit netcat-openbsd netcat ncat
         ophcrack-cli rainbowcrack 'thc-*' netsniff-ng ettercap-common whatweb wapiti skipfish wpscan joomscan)
GAMES=(aisleriot zangband
       gnome-mines gnome-sudoku gnome-mahjongg gnome-chess gnome-robots gnome-tetravex gnome-klotski
       gnome-nibbles gnome-taquin quadrapassel four-in-a-row hitori iagno lightsoff swell-foop tali
       five-or-more kpat kmines 'freeciv*' 'wesnoth*' 'nethack*' angband crawl moria 'minetest*'
       'supertux*' 'openarena*' '0ad*' endless-sky pysolfc xonotic teeworlds frozen-bubble
       extremetuxracer neverball hedgewars widelands 'steam*' lutris manaplus 'manaplus-*'
       pacman4console ninvaders bsdgames nsnake greed moon-buggy)
SHARING=('transmission-*' qbittorrent 'deluge*' vuze frostwire 'amule*' ktorrent rtorrent nicotine)
REMOTE=(telnetd inetutils-telnetd rsh-server rsh-redone-server nis x11vnc tightvncserver vnc4server
        'tigervnc-*server' rsh-client)

HACKING+=(ncrack patator ffuf dirsearch feroxbuster recon-ng theharvester exploitdb enum4linux enum4linux-ng smbmap wpscan
          onesixtyone braa dnsenum dnsmap dnsrecon fierce ike-scan sipvicious sslsplit sslscan whatweb wapiti skipfish sqlninja commix
          iodine ptunnel ptunnel-ng dns2tcp udptunnel httptunnel slowhttptest siege t50 zmap unicornscan pnscan knocker nmapsi4
          macchanger mitmproxy cowpatty bully mfoc hcxtools hcxdumptool weplab airgeddon fern-wifi-cracker wifiphisher changeme
          crack crack-common samdump2 stegcracker routersploit crackmapexec netexec evil-winrm etherape ngrep darkstat tcpflow
          tcpreplay netsed sendip nemesis packit 'xmrig*')
GAMES+=(dosbox mame retroarch)
SHARING+=(azureus 'eiskaltdcpp-*' mldonkey-server gnunet nicotine-plus tixati)
REMOTE+=(teamviewer anydesk rustdesk)
# Servers nobody needs unless the README says so: TFTP hands out files to anyone without a password, and a port forwarder
# passes a port of this machine on to another one (around the firewall). A required service keeps its package.
SERVERS=(tftpd-hpa atftpd tftpd rinetd redir)

section "Required software is present"
for p in "${REQUIRED_PACKAGES[@]}"; do
  if [[ -n $(pkgs_matching "$p") ]]; then ok "required package $p is installed"
  elif command -v snap >/dev/null && snap list "$p" >/dev/null 2>&1; then ok "required software $p is installed as a snap (check the README: some require the apt version)"
  else report "REQUIRED_PACKAGES entry '$p' is not an installed package - wrong name? Find it with: dpkg -l | grep -i $p"; fi
done

# The package behind each required service, by its unit file or the program it starts: tigervncserver@:1 comes from
# tigervnc-standalone-server, tor@default from tor. They are protected like REQUIRED_PACKAGES.
req_unit_pkg() { # SERVICE -> package, or nothing
  local n=$1 d f x; [[ $n == *.service || $n == *.socket ]] || n+=.service
  for x in "$n" "${n%%@*}@.${n##*.}"; do
    for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
      [[ -e $d/$x ]] || continue
      f=$(readlink -f "$d/$x"); pkg_owner "$f" && return
      f=$(sed -nE 's/^ExecStart=[-@:+!]*("?)(\/[^[:space:]"]+).*/\2/p' "$f" 2>/dev/null | head -1)
      [[ -n $f && -e $f ]] && ! [[ $f =~ /(sh|bash|env|python[0-9.]*|perl)$ ]] && { pkg_owner "$f" || pkg_owner "$(readlink -f "$f")"; } && return
    done
  done
}
for s in "${REQUIRED_SERVICES[@]}"; do
  p=$(req_unit_pkg "$s"); [[ -n $p ]] && ! in_list "$p" "${REQUIRED_PACKAGES[@]}" && REQUIRED_PACKAGES+=("$p")
done

# REMOVE_PACKAGES may hold patterns ("wireshark*"), as the lists above do.
# shellcheck disable=SC2053
in_remove() { local e; for e in "${REMOVE_PACKAGES[@]}"; do [[ $1 == $e ]] && return 0; done; return 1; }
# Every installed architecture by its full name ("apt-get purge nmap" leaves nmap:i386), and a hold is no reason to stay.
pkg_full() { dpkg-query -W -f='${binary:Package}\t${Status}\n' "$1" 2>/dev/null | awk -F'\t' '$2 ~ / ok installed/ { print $1 }'; }
purge_safe() { local n; mapfile -t n < <(pkg_full "$1"); apt_safe purge --allow-change-held-packages "${n[@]}"; }
purge_one() {
  local n; mapfile -t n < <(pkg_full "$1")
  apt-get purge -y --allow-change-held-packages "${n[@]}" || return 1
  [[ -z $(pkg_full "$1") ]] || { echo "$1 is still installed"; return 1; }
}
handle() { # label, patterns...
  local label=$1 p x; shift
  while read -r p; do
    [[ -z $p ]] && continue
    if is_protected_pkg "$p"; then info "$p ($label) is installed but required by the config - kept"; continue; fi
    # a package a required service needs (directly or through another) goes nowhere: apt would take the service with it
    x=$(purge_takes_kept "$p" | sort -u | paste -sd' ' -)
    if [[ -n $x ]]; then report "$p ($label) stays: purging it would also remove $x, which a required service or the README needs"; continue; fi
    if in_remove "$p"; then
      if ! is_apply; then would "purge $p ($label; listed in REMOVE_PACKAGES)"; continue; fi
      forensics_gate "purge $p" || continue
      purge_safe "$p" || continue
      fix "purge $p ($label)" purge_one "$p"
    elif ! is_apply; then
      report "$p ($label) is installed. Unless the README needs it, add it to REMOVE_PACKAGES (or answer yes in --apply)"
    else
      forensics_gate "purge $p" || continue
      confirm "Purge $p ($label)?" || continue
      purge_safe "$p" || continue
      fix "purge $p ($label)" purge_one "$p"
    fi
  done < <(pkgs_matching "$@")
}

section "Prohibited software found"
handle "hacking tool" "${HACKING[@]}"
handle "game" "${GAMES[@]}"
handle "file sharing" "${SHARING[@]}"
handle "insecure remote access" "${REMOTE[@]}"
handle "TFTP server or port forwarder" "${SERVERS[@]}"
# Games the lists above do not name: the archive files them in Section games, whatever the package is called.
# On a State-round Debian image the scorer counted a game installed under a name no list had.
mapfile -t secgames < <(dpkg-query -W -f='${Package}\t${Section}\t${Status}\n' 2>/dev/null |
  awk -F'\t' '$3 ~ /ok installed/ && ($2 == "games" || $2 ~ /\/games$/) {print $1}' | sort -u)
filtered=()
for p in "${secgames[@]}"; do
  case $p in *-data|*-common|*-music|*-sounds|*-fonts) continue ;; esac   # data packages leave with the game
  filtered+=("$p")
done
if (( ${#filtered[@]} )) && [[ ${PURGE_GAMES_SECTION,,} != no ]]; then handle "game (Debian section games)" "${filtered[@]}"; fi

# Flatpak and snap applications: dpkg does not know them. One on a list above, or in REMOVE_PACKAGES, is offered for
# removal; other Flatpaks are reported (Mint ships Flatpak, so games and torrent programs often come that way).
app_label() { # NAME... (an application id and its last part) -> what list it is on
  local n e pair l; shopt -s nocasematch
  for n; do
    # shellcheck disable=SC2053
    for pair in "hacking tool:HACKING" "game:GAMES" "file sharing:SHARING" "insecure remote access:REMOTE" "TFTP server or port forwarder:SERVERS"; do
      local -n l="${pair#*:}"; for e in "${l[@]}"; do [[ $n == $e ]] && { shopt -u nocasematch; echo "${pair%%:*}"; return; }; done
    done
  done
  shopt -u nocasematch
}
app_handle() { # KIND ID SHORT-NAME LABEL COMMAND...
  local kind=$1 id=$2 short=$3 label=$4; shift 4
  if is_protected_pkg "$id" || is_protected_pkg "$short" || is_protected_pkg "${short,,}"; then info "$kind $id is required by the config - kept"; return; fi
  if in_remove "$id" || in_remove "$short" || in_remove "${short,,}"; then
    if ! is_apply; then would "remove the $kind $id (listed in REMOVE_PACKAGES)"; return; fi
    forensics_gate "remove the $kind $id" && fix "remove the $kind $id (listed in REMOVE_PACKAGES)" "$@"
  elif [[ -n $label ]]; then
    if ! is_apply; then report "$kind $id ($label) is installed. Unless the README needs it, add it to REMOVE_PACKAGES (or answer yes in --apply)"; return; fi
    forensics_gate "remove the $kind $id" && confirm "Remove the $kind $id ($label)?" && fix "remove the $kind $id ($label)" "$@"
  else report "$kind $id is installed - if the README does not allow it, add it to REMOVE_PACKAGES"; fi
}
if command -v flatpak >/dev/null; then
  while read -r id where; do
    [[ $id == *.* ]] || continue
    app_handle "Flatpak application" "$id" "${id##*.}" "$(app_label "$id" "${id##*.}")" flatpak uninstall "$([[ ${where:-system} == system ]] && echo --system || echo "--installation=$where")" -y --noninteractive "$id" </dev/null
  done < <(flatpak list --system --app --columns=application,installation 2>/dev/null)
  while IFS= read -r u; do
    h=$(getent passwd "$u" | cut -d: -f6)
    for d in "$h"/.local/share/flatpak/app/*/; do
      [[ -d $d ]] || continue; id=$(basename "$d")
      app_handle "Flatpak application (installed by $u)" "$id" "${id##*.}" "$(app_label "$id" "${id##*.}")" runuser -u "$u" -- env HOME="$h" flatpak uninstall --user -y --noninteractive "$id"
    done
  done < <(human_users)
fi
if command -v snap >/dev/null; then
  while read -r id _; do
    [[ -n $id && $id != Name ]] || continue
    l=$(app_label "$id"); [[ -n $l ]] || in_remove "$id" || continue
    app_handle "snap" "$id" "$id" "$l" snap remove "$id"
  done < <(snap list 2>/dev/null)
fi

section "Packages installed by hand (report only: anything here not in the README is a candidate)"
# apt-mark showmanual minus what the installer put there. /var/log/installer is the installer's own record.
inst=""
for f in /var/log/installer/initial-status.gz /var/log/installer/status; do
  [[ -f $f ]] || continue
  inst=$( { zcat -f "$f" 2>/dev/null; } | awk '/^Package: /{print $2}' | sort -u); break
done
if [[ -n $inst ]]; then
  comm -13 <(echo "$inst") <(apt-mark showmanual 2>/dev/null | sort -u) | while read -r p; do
    is_protected_pkg "$p" && continue
    report "installed by hand after setup: $p - $(dpkg-query -W -f='${Section}: ${binary:Summary}' "$p" 2>/dev/null)"
  done
else
  boot=$(stat -c %W / 2>/dev/null); [[ $boot =~ ^[0-9]+$ && $boot -gt 0 ]] || boot=$(stat -c %Y /var/lib/dpkg/info/base-files.list)
  for f in /var/lib/dpkg/info/*.list; do
    (( $(stat -c %Y "$f") > boot + 86400 )) || continue
    p=$(basename "$f" .list); p=${p%%:*}
    apt-mark showmanual "$p" 2>/dev/null | grep -qx "$p" || continue
    is_protected_pkg "$p" && continue
    report "installed by hand more than a day after setup: $p - $(dpkg-query -W -f='${Section}: ${binary:Summary}' "$p" 2>/dev/null)"
  done
fi

# Packages the team listed that are not on the built-in lists.
extra=()
for p in "${REMOVE_PACKAGES[@]}"; do [[ -n $(pkgs_matching "$p") ]] && extra+=("$p"); done
(( ${#extra[@]} )) && handle "listed in REMOVE_PACKAGES" "${extra[@]}"

section "Files listed in REMOVE_FILES"
for f in "${REMOVE_FILES[@]}"; do
  [[ $f == /* ]] || { err "REMOVE_FILES: '$f' is not an absolute path"; continue; }
  if is_protected_path "$f" || pkg_listed "$f"; then err "REMOVE_FILES: $f is protected or belongs to a package - not removed"; continue; fi
  for k in "${MEDIA_KEEP_PATHS[@]}"; do k=${k%/}; [[ -n $k && ( $f == "$k" || $f == "$k"/* ) ]] && { err "REMOVE_FILES: $f is under $k (kept path) - not removed"; continue 2; }; done
  if [[ ! -e $f ]]; then ok "$f is already gone"; continue; fi
  [[ -f $f ]] || { err "REMOVE_FILES: $f is not a regular file - remove it by hand"; continue; }
  if ! is_apply; then would "delete $f (listed in REMOVE_FILES)"; continue; fi
  forensics_gate "delete $f" || continue
  printf 'deleting %s (%s bytes, sha256 %s)\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)" >>"$CP_LOG"
  fix "delete $f (listed in REMOVE_FILES)" rm -f -- "$f"
done

section "Leftovers (report only)"
auto=$(apt_would_remove autoremove | tr '\n' ' ')
if [[ -n $auto ]]; then
  bad=""
  for p in $auto; do is_protected_pkg "$p" && bad+="$p "; done
  if [[ -n $bad ]]; then report "DO NOT run 'apt autoremove': it would remove required package(s): $bad"
  else info "'apt autoremove' would remove: $auto(not run automatically; none of them are in the config)"; fi
fi
if command -v snap >/dev/null; then
  info "snap packages (remove a prohibited one with: snap remove NAME):"
  snap list 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
fi

section "Hunting: files no package owns, and archives in odd places (report only)"
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  is_pkg_file "$f" || report "not owned by any package: $f"
done < <(find /usr/games /usr/local/bin /usr/local/sbin /usr/local/games -xdev -type f -print0 2>/dev/null)
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  report "archive or installer: $f  ($(du -h "$f" 2>/dev/null | cut -f1))"
done < <(find /home /root /opt /usr/games /usr/local /tmp /var/tmp /srv -xdev \
           \( -path '*/.cache' -o -path '*/snap' -o -path '*/.mozilla' -o -path '*/.config/mozilla' -o -path '*/.thunderbird' \) -prune -o \
           -type f \( -iname '*.zip' -o -iname '*.tar' -o -iname '*.tar.*' -o -iname '*.tgz' -o -iname '*.7z' \
           -o -iname '*.rar' -o -iname '*.deb' -o -iname '*.rpm' -o -iname '*.AppImage' -o -iname '*.run' \) -print0 2>/dev/null)
for d in /opt/*; do
  [[ -e $d ]] || continue
  is_protected_path "$d" && continue
  report "in /opt: $d (third-party software lives here; is it in the README?)"
done
cp_done
