#!/usr/bin/env bash
# 80-permissions.sh - permissions and ownership. Catalog: "File permissions & ownership".
# Auto-fixes only: the account database files, and world-writable regular files under /etc, /usr, /boot.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "PERMISSIONS" "$@"

check_file() { # path max-mode owner group source
  local p=$1 max=$2 o=$3 g=$4 src=$5 cur own
  [[ -e $p ]] || return 0
  cur=$(stat -c %a "$p"); own=$(stat -c %U:%G "$p")
  if (( (8#$cur & ~8#$max) != 0 )); then fix "chmod $max $p (was $cur) [$src]" chmod "$max" "$p"
  else ok "$p mode $cur"; fi
  [[ $own == "$o:$g" ]] || fix "chown $o:$g $p (was $own) [$src]" chown "$o:$g" "$p"
}

section "Account database and key system files"
STD="Ubuntu default; not in the keys"
check_file /etc/shadow   640 root shadow "answer key"
check_file /etc/gshadow  640 root shadow "$STD"
check_file /etc/passwd   644 root root   "$STD"
check_file /etc/group    644 root root   "$STD"
check_file /etc/shadow-  640 root shadow "$STD"
check_file /etc/gshadow- 640 root shadow "$STD"
check_file /etc/passwd-  644 root root   "$STD"
check_file /etc/group-   644 root root   "$STD"
check_file /etc/sudoers  440 root root   "$STD"
check_file /etc/crontab  644 root root   "$STD"
[[ -f /etc/ssh/sshd_config ]] && check_file /etc/ssh/sshd_config 644 root root "$STD"
for k in /etc/ssh/ssh_host_*_key; do [[ -f $k ]] && check_file "$k" 600 root root "$STD"; done

section "Readable copies of the password hashes"
# A copy of /etc/shadow left where any user can read it (a backup, a cache file): every hash can be cracked offline.
# Searched in the usual hiding places; the real /etc/shadow, gshadow and their - backups are handled above.
nsc=0
while IFS= read -r -d '' f; do
  case $f in /etc/shadow|/etc/shadow-|/etc/gshadow|/etc/gshadow-) continue ;; esac
  is_protected_path "$f" && continue
  (( $(grep -cE '^[a-z_][a-z0-9_.-]*:\$(1|2[aby]|5|6|y|gy|7)\$' "$f" 2>/dev/null) >= 2 )) || continue
  nsc=$((nsc+1))
  if [[ ${SHADOW_COPY_FIX,,} == no ]]; then report "world-readable copy of the password hashes: $f ($(stat -c %A "$f"))"; continue; fi
  if ! is_apply; then would "delete the world-readable copy of the password hashes $f ($(stat -c %A "$f"))"
  elif forensics_gate "delete $f"; then backup_file "$f"; fix "delete the world-readable copy of the password hashes $f (copy in the backup folder, root-only)" rm -f -- "$f"; fi
done < <(timeout 300 find /etc /home /root /tmp /var/tmp /var/backups /var/cache /var/lib /var/www /srv /opt /usr/local /var/mail /var/spool -xdev \
          -type f -perm -004 -size -1024k ! -path '/var/lib/dpkg/*' ! -path '/var/cache/apt/*' -print0 2>/dev/null)
(( nsc )) || ok "no readable copy of the password hashes found"

section "World-writable files in system directories"
ww_keep() { local k; for k in "${WW_DIR_KEEP[@]}"; do k=${k%/}; [[ -n $k && ( $1 == "$k" || $1 == "$k"/* ) ]] && return 0; done; return 1; }
n=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  n=$((n+1))
  # group write goes too: a config file left 664 still failed a "no more than 644" check on a practice image
  fix "chmod go-w $f (was $(stat -c %a "$f"), world-writable)" chmod go-w "$f"
done < <(find /etc /usr /boot -xdev -type f -perm -0002 -print0 2>/dev/null)
(( n )) || ok "no world-writable files under /etc, /usr, /boot"
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  report "world-writable: $f ($(stat -c '%a %U' "$f")) - fix by hand if it is not meant to be: chmod o-w"
done < <(find /opt /srv /var /home /root -xdev \( -path /var/tmp -o -path /var/crash -o -path /var/lib/php/sessions -o -path '*/.cache' \) -prune -o -type f -perm -0002 -print0 2>/dev/null)
while IFS= read -r -d '' d; do
  is_protected_path "$d" && continue
  [[ $d == /tmp/mintUpdate ]] && continue   # created like this by Mint's Update Manager
  # Data folders (/srv, /opt, /var/www, /home): others lose write (WW_DIR_FIX), so nobody but the owner and group can
  # plant or replace files there (a share folder left 777 was scored on a practice image). WW_DIR_KEEP lists folders
  # the README keeps writable for everyone (a public drop box); a folder under one of those is left too.
  if [[ $d == /srv/* || $d == /opt/* || $d == /var/www/* || $d == /var/www || $d == /home/* ]] && [[ ${WW_DIR_FIX,,} != no ]] && ! ww_keep "$d"; then
    fix "chmod o-w $d (was $(stat -c %a "$d"), world-writable data folder without the sticky bit; WW_DIR_FIX, WW_DIR_KEEP)" chmod o-w "$d"
  else report "world-writable directory without the sticky bit: $d ($(stat -c %a "$d"))"; fi
done < <(find / -xdev -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null)

section "SUID / SGID programs outside the usual set"
# Usual set for Ubuntu 22.04/24.04 and Mint 21 desktops. NOT verified against a clean image: expect a few false alarms.
USUAL=" /usr/bin/sudo /usr/bin/su /usr/bin/passwd /usr/bin/chsh /usr/bin/chfn /usr/bin/gpasswd /usr/bin/newgrp
 /usr/bin/mount /usr/bin/umount /usr/bin/fusermount /usr/bin/fusermount3 /usr/bin/pkexec /usr/bin/chage /usr/bin/expiry
 /usr/bin/crontab /usr/bin/ssh-agent /usr/bin/wall /usr/bin/write /usr/bin/write.ul /usr/bin/bsd-write /usr/bin/dotlockfile
 /usr/bin/at /usr/bin/ntfs-3g /usr/bin/vmware-user-suid-wrapper /usr/bin/plocate /usr/bin/mlocate /usr/bin/dotlock.mailutils
 /usr/sbin/pppd /usr/sbin/unix_chkpwd /usr/sbin/pam_extrausers_chkpwd /usr/sbin/mount.nfs /usr/sbin/mount.cifs
 /usr/sbin/postdrop /usr/sbin/postqueue /usr/sbin/exim4 /usr/sbin/pam-tmpdir-helper
 /usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/lib/openssh/ssh-keysign /usr/lib/policykit-1/polkit-agent-helper-1
 /usr/lib/polkit-1/polkit-agent-helper-1 /usr/libexec/polkit-agent-helper-1 /usr/lib/eject/dmcrypt-get-device /usr/lib/snapd/snap-confine /usr/lib/xorg/Xorg.wrap
 /usr/lib/mysql/plugin/auth_pam_tool_dir/auth_pam_tool
 /usr/lib/x86_64-linux-gnu/utempter/utempter /usr/libexec/camel-lock-helper-1.2 /usr/lib/evolution/camel-lock-helper-1.2
 /usr/lib/chromium/chrome-sandbox /usr/sbin/mount.ecryptfs_private /usr/lib/chromium-browser/chrome-sandbox /opt/google/chrome/chrome-sandbox /usr/lib/x86_64-linux-gnu/libexec/kf5/kio/kdesud "
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  [[ $USUAL == *" $f "* || $USUAL == *" $f"$'\n'* ]] && continue
  owner=$(pkg_owner "$f")
  case $(basename "$f") in
    bash|sh|dash|zsh|find|vim*|vi|nano|less|more|python*|perl*|ruby*|awk|gawk|mawk|sed|cp|mv|cat|tar|nmap|nc*|env|tee|dd|systemctl|docker)
      if [[ ${SUID_FIX,,} != no ]]; then fix "remove SUID/SGID from $f ($(stat -c %A "$f")): a shell or tool with root rights" chmod u-s,g-s "$f"
      else report "DANGEROUS SUID/SGID: $f ($(stat -c %A "$f")) - remove the bit: chmod u-s,g-s $f"; fi ;;
    *)
      # Not in the usual set: a packaged tool given SUID (taskset, and the same class) is removed too.
      if [[ ${SUID_FIX,,} != no ]]; then fix "remove SUID/SGID from $f ($(stat -c %A "$f"); not in the usual set, package: ${owner:-none})" chmod u-s,g-s "$f"
      else report "unusual SUID/SGID: $f ($(stat -c %A "$f"), package: ${owner:-NONE}) - if it should not have it: chmod u-s,g-s $f"; fi ;;
  esac
done < <(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -print0 2>/dev/null)

section "File capabilities that can become root"
# ping keeps cap_net_raw. cap_setuid and the same class let any user become root, including on a packaged python.
if command -v getcap >/dev/null 2>&1; then
  while IFS= read -r line; do
    [[ $line == *cap_setuid* || $line == *cap_setgid* || $line == *cap_sys_admin* || $line == *cap_dac_override* || $line == *cap_dac_read_search* || $line == *cap_sys_ptrace* || $line == *cap_setfcap* ]] || continue
    capfile=${line%% *}
    [[ -f $capfile ]] || continue
    is_protected_path "$capfile" && continue
    # snapd ships snap-confine with these capabilities instead of SUID. Without them no snap starts (Ubuntu's Firefox is one).
    [[ $capfile == /usr/lib/snapd/snap-confine ]] && is_pkg_file "$capfile" && continue
    report "file capability that can become root: $line"
    [[ ${SUID_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove the file capability on $capfile"
    elif forensics_gate "setcap -r $capfile"; then fix "remove the file capability on $capfile" setcap -r "$capfile"; fi
  done < <(getcap -r /usr /bin /sbin /opt /home 2>/dev/null || true)
fi

section "Files with no owner (report only)"
# -prune: report the top of an ownerless tree once, not every file inside it.
while IFS= read -r f; do
  case $f in
    /home/*) report "no valid owner: $f - usually the home of an account that was deleted without its files. After forensics: rm -r $f" ;;
    *) report "no valid owner or group: $f" ;;
  esac
done < <(find /etc /home /opt /srv /var /usr/local -xdev \( -nouser -o -nogroup \) -print -prune 2>/dev/null | head -40)

# A home directory others can read, enter or write: CIS and the practice images want 750 or stricter. Only the
# group-write and "other" bits are removed, so a stricter mode (700) stays. Option HOME_PERM_FIX.
section "Home directories"
for h in /home/*; do
  [[ -d $h && ! -L $h ]] || continue
  u=$(basename "$h"); own=$(stat -c %U "$h"); m=$(stat -c %a "$h")
  [[ $own == "$u" || $own == root || $own == UNKNOWN ]] || report "$h is owned by $own"
  (( 8#$m & 8#027 )) || continue
  if [[ ${HOME_PERM_FIX,,} == no ]]; then report "$h is mode $m (others can get in; 750 or stricter expected)"
  elif ! is_apply; then would "chmod g-w,o-rwx $h (was $m)"
  else fix "chmod g-w,o-rwx $h (was $m)" chmod g-w,o-rwx "$h"; fi
done
cp_done
