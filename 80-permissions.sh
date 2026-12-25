#!/usr/bin/env bash
# 80-permissions.sh - permissions and ownership. Catalog: "File permissions & ownership".
# Auto-fixes: the account database files, world-writable files and folders of the system, shared temporary folders,
# system files owned by a user account, private keys, home folders, SUID/SGID and file capabilities.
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
check_file /etc/security/opasswd 600 root root "CIS: old password hashes"
check_file /boot/grub/grub.cfg 600 root root "CIS: boot loader settings"
for f in /var/log/auth.log /var/log/btmp /var/log/audit/audit.log; do   # who logged in, and failed log-ins (which can hold passwords)
  [[ -f $f ]] || continue; m=$(stat -c %a "$f")
  if (( 8#$m & 8#007 )); then fix "chmod o-rwx $f (was $m: every user can read or change the log-in records) [CIS]" chmod o-rwx "$f"
  else ok "$f mode $m"; fi
done

# The shared temporary folders: without the sticky bit any user can delete or swap another user's files (CIS).
# Option SYSDIR_PERM_FIX, also for the system folders below.
section "Shared temporary folders"
for d in /tmp /var/tmp /dev/shm; do
  [[ -d $d && ! -L $d ]] || continue
  m=$(stat -c %a "$d")
  if [[ $m == 1777 ]]; then ok "$d mode 1777"
  elif [[ ${SYSDIR_PERM_FIX,,} == no ]]; then report "$d is mode $m, not 1777 (SYSDIR_PERM_FIX=no)"
  else fix "chmod 1777 $d (was $m: the sticky bit keeps users from deleting each other's files) [CIS]" chmod 1777 "$d"; fi
  [[ $(stat -c %u "$d") == 0 ]] || fix "chown root:root $d (was $(stat -c %U:%G "$d"))" chown root:root "$d"
done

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
# Folders only root should add files to: a cron job, a unit, a program or a log written there by any user is run or
# trusted by root.
sysdir() {
  case $1 in
    /|/etc|/etc/*|/usr|/usr/*|/boot|/boot/*|/root|/root/*|/home|/opt|/srv|/var|/var/log|/var/log/*|/var/backups|/var/backups/*|\
    /var/cache|/var/cache/apt|/var/cache/apt/*|/var/lib|/var/lib/dpkg|/var/lib/dpkg/*|/var/lib/apt|/var/lib/apt/*|\
    /var/lib/systemd|/var/lib/systemd/*|/var/spool|/var/spool/cron|/var/spool/cron/*) return 0 ;;
  esac; return 1
}
n=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  n=$((n+1))
  # group write goes too: a config file left 664 still failed a "no more than 644" check on a practice image
  fix "chmod go-w $f (was $(stat -c %a "$f"), world-writable)" chmod go-w "$f"
done < <(find /etc /usr /boot -xdev -type f -perm -0002 -print0 2>/dev/null)
(( n )) || ok "no world-writable files under /etc, /usr, /boot"
# Under /var/lib and /var/spool a root-owned file anyone may write is a service's state or generated settings (exim's
# config.autogenerated, a queue file): no service needs other users to write those, and some refuse to start while
# they can (exim also refuses group write, whatever the group: its stock mode is 644). They lose group and other
# write; files other accounts own there, and everything elsewhere, are only reported.
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  fix "chmod go-w $f (was $(stat -c %a "$f"), root-owned and world-writable service file)" chmod go-w "$f"
done < <(find /var/lib /var/spool -xdev \( -path /var/lib/php/sessions -o -path '*/.cache' \) -prune -o -type f -user root -perm -0002 -print0 2>/dev/null)
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  [[ $f == /var/lib/* || $f == /var/spool/* ]] && [[ $(stat -c %U "$f") == root ]] && continue
  # Logs, root's files and the start-up files of a home (.bashrc, .profile, .ssh/...): whoever can write them can hide
  # traces or run commands as that account. Data files elsewhere stay a report: a program may need them.
  if [[ ${SYSDIR_PERM_FIX,,} != no && ( $f == /var/log/* || $f == /var/backups/* || $f == /var/spool/cron/* || $f == /root/* || $f =~ ^/home/[^/]+/\.[^/]+$ || $f =~ ^/home/[^/]+/\.ssh/ ) ]]; then
    fix "chmod o-w $f (was $(stat -c %a "$f"), world-writable)" chmod o-w "$f"; continue
  fi
  report "world-writable: $f ($(stat -c '%a %U' "$f")) - fix by hand if it is not meant to be: chmod o-w"
done < <(find /opt /srv /var /home /root -xdev \( -path /var/tmp -o -path /var/crash -o -path /var/lib/php/sessions -o -path '*/.cache' \) -prune -o -type f -perm -0002 -print0 2>/dev/null)
while IFS= read -r -d '' d; do
  is_protected_path "$d" && continue
  [[ $d == /tmp/mintUpdate ]] && continue   # created like this by Mint's Update Manager
  # Data folders (/srv, /opt, /var/www, /home): others lose write (WW_DIR_FIX), so nobody but the owner and group can
  # plant or replace files there (CIS: no world-writable data folders outside /tmp). WW_DIR_KEEP lists folders
  # the README keeps writable for everyone (a public drop box); a folder under one of those is left too.
  if [[ $d == /srv/* || $d == /opt/* || $d == /var/www/* || $d == /var/www || $d == /home/* ]] && [[ ${WW_DIR_FIX,,} != no ]] && ! ww_keep "$d"; then
    fix "chmod o-w $d (was $(stat -c %a "$d"), world-writable data folder without the sticky bit; WW_DIR_FIX, WW_DIR_KEEP)" chmod o-w "$d"
  elif [[ ${SYSDIR_PERM_FIX,,} != no ]] && sysdir "$d" && ! ww_keep "$d"; then
    if [[ $d == /etc || $d == /etc/* || $d == /root* ]]; then fix "chmod go-w $d (was $(stat -c %a "$d"), world-writable system folder)" chmod go-w "$d"
    else fix "chmod o-w $d (was $(stat -c %a "$d"), world-writable system folder)" chmod o-w "$d"; fi
  else report "world-writable directory without the sticky bit: $d ($(stat -c %a "$d"))"; fi
done < <(find / -xdev -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null)

# A system file that belongs to a person's account can be changed by that person at any time, whatever its mode says.
# Packaged files and the folders root runs things from go back to root; anything else is reported.
section "System files owned by a user account"
nown=0
own_root() { local g; g=$(stat -c %g "$1"); if (( g >= UID_MIN && g < 60000 )); then chown -h root:root "$1"; else chown -h root "$1"; fi; }
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  nown=$((nown+1)); o=$(stat -c '%U %a' "$f")
  case $f in
    /etc/cron*|/etc/systemd*|/etc/init.d*|/etc/sudoers*|/etc/pam.d*|/etc/profile*|/etc/apt*|/etc/ssh*|/etc/security*|/etc/ld.so*|/etc/sysctl*|/etc/udev*|/etc/rc.local|/usr/lib/systemd/*|/etc|/usr|/usr/bin|/usr/sbin|/usr/local/bin|/usr/local/sbin|/boot) hit=1 ;;
    *) is_pkg_file "$f" && hit=1 || hit=0 ;;
  esac
  if (( hit )) && [[ ${SYSDIR_PERM_FIX,,} != no ]]; then fix "chown root $f (was owned by ${o% *}, who could change it)" own_root "$f"
  else report "$f is owned by ${o% *} (mode ${o#* }) - chown root it unless a program of the README needs that"; fi
done < <(find /etc /usr /boot -xdev \( -type f -o -type d \) -uid +$((UID_MIN-1)) -uid -60000 -print0 2>/dev/null)
(( nown )) || ok "no file under /etc, /usr or /boot belongs to a user account"

# Private keys of certificates: whoever reads one can pose as this server. Servers read them as root before they drop
# their rights, so no other account needs access; group access (Debian's ssl-cert) is kept. Option KEY_PERM_FIX.
section "Private keys"
nkey=0
key_mode() { # file-or-folder, bits (octal) nobody but owner/group may have
  local m; m=$(stat -c %a "$1"); (( 8#$m & 8#$2 )) || return 0
  nkey=$((nkey+1))
  if [[ -f $1 && $1 != */.ssh/* ]] && (( 8#$m & 8#004 )) && kc=$(key_other_config "$1" /etc) && [[ -n $kc ]]; then
    report "private key $1 is mode $m (every user can read it), but $kc uses it and that service may run as its own account: chgrp the key to that account's group, then chmod 640"; return 0
  fi
  if [[ ${KEY_PERM_FIX,,} == no ]]; then report "$1 is mode $m - a private key only root (and group ssl-cert) should read"
  else fix "chmod $3 $1 (was $m: $([[ -d $1 ]] && echo 'folder of private keys' || echo 'private key'))" chmod "$3" "$1"; fi
}
# The folder closes too (710, as Debian ships it), unless a service reads an open key in it as its own account.
kc=""; while IFS= read -r -d '' f; do kc=$(key_other_config "$f" /etc); [[ -n $kc ]] && break; done < <(find /etc/ssl/private -xdev -type f -perm -0004 -print0 2>/dev/null)
if [[ -d /etc/ssl/private && -z $kc ]]; then key_mode /etc/ssl/private 067 g-rw,o-rwx; fi
while IFS= read -r -d '' f; do is_protected_path "$f" || key_mode "$f" 037 g-wx,o-rwx; done < <(find /etc/ssl/private -xdev -type f -print0 2>/dev/null)
while IFS= read -r f; do
  [[ $f == /etc/ssl/private/* ]] && continue
  is_protected_path "$f" && continue
  if [[ $(stat -c %u "$f") == 0 ]]; then key_mode "$f" 037 g-wx,o-rwx
  elif (( 8#$(stat -c %a "$f") & 8#007 )); then nkey=$((nkey+1)); report "$f holds a private key other users can use ($(stat -c '%a %U:%G' "$f"))"; fi
done < <(grep -rlsI --include='*.key' --include='*.pem' -- '-----BEGIN .*PRIVATE KEY-----' /etc/ssl /etc/apache2 /etc/nginx /etc/lighttpd /etc/letsencrypt /etc/postfix /etc/dovecot /etc/exim4 /etc/ldap 2>/dev/null | sort -u)
for h in /root /home/*; do   # a user's own SSH keys: sshd ignores a .ssh others can write, ssh refuses a key others can read
  [[ -d $h/.ssh && ! -L $h/.ssh ]] || continue
  key_mode "$h/.ssh" 022 go-w
  for f in "$h"/.ssh/*; do [[ -f $f && ! -L $f ]] && head -c 200 "$f" 2>/dev/null | grep -q 'BEGIN .*PRIVATE KEY' && key_mode "$f" 077 go-rwx; done
done
(( nkey )) || ok "no private key is open to other users"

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
pkg_cache_load   # pkg_owner runs in $(...) in this loop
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
if [[ -d /root && ! -L /root ]]; then
  m=$(stat -c %a /root)
  if (( (8#$m & 8#077) == 0 )); then ok "/root mode $m"
  elif [[ ${HOME_PERM_FIX,,} == no ]]; then report "/root is mode $m (only root should get in)"
  else fix "chmod go-rwx /root (was $m)" chmod go-rwx /root; fi
fi
for h in /home/*; do
  [[ -d $h && ! -L $h ]] || continue
  u=$(basename "$h"); own=$(stat -c %U "$h"); m=$(stat -c %a "$h")
  [[ $own == "$u" || $own == root || $own == UNKNOWN ]] || report "$h is owned by $own"
  (( 8#$m & 8#027 )) || continue
  if [[ ${HOME_PERM_FIX,,} == no ]]; then report "$h is mode $m (others can get in; 750 or stricter expected)"
  elif ! is_apply; then would "chmod g-w,o-rwx $h (was $m)"
  else fix "chmod g-w,o-rwx $h (was $m)" chmod g-w,o-rwx "$h"; fi
done
# A udev rule from no package that gives every user a device (MODE="0666" on the serial ports, a disk, /dev/mem)
# lets anyone read or drive it. The "other" bits come out of the MODE (0666 -> 0660; the GROUP the rule names keeps
# its access), then udev reloads its rules and applies them again to that subsystem. Option UDEV_MODE_FIX.
section "Device modes in udev rules"
udev_mode_stream() { # file: the active MODE= values with the "other" bits taken out
  awk '/^[ \t]*#/ { print; next }
    { out = ""; rest = $0
      while (match(rest, /MODE[ \t]*:?=[ \t]*"0?[0-7][0-7][0-7]"/)) {
        m = substr(rest, RSTART, RLENGTH); sub(/[0-7]"$/, "0\"", m)
        out = out substr(rest, 1, RSTART - 1) m; rest = substr(rest, RSTART + RLENGTH) }
      print out rest }' "$1"
}
udev_mode_fix() { # file
  local f=$1 t sub; t=$(mktemp) || return 1
  udev_mode_stream "$f" >"$t"
  if [[ ! -s $t ]] || cmp -s "$t" "$f"; then rm -f "$t"; return 1; fi
  backup_file "$f"; put_back "$t" "$f" || return 1
  if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules 2>/dev/null
    for sub in $(grep -v '^[[:space:]]*#' "$f" | grep -oE 'SUBSYSTEM[[:space:]]*==[[:space:]]*"[a-z0-9_-]+"' | grep -oE '"[a-z0-9_-]+"' | tr -d '"' | sort -u); do
      udevadm trigger --action=change --subsystem-match="$sub" 2>/dev/null
    done
    grep -v '^[[:space:]]*#' "$f" | grep -qE 'KERNEL[[:space:]]*==[[:space:]]*"tty' && udevadm trigger --action=change --subsystem-match=tty 2>/dev/null
  fi
  return 0
}
n=0
for f in /etc/udev/rules.d/*.rules /lib/udev/rules.d/*.rules /usr/lib/udev/rules.d/*.rules; do
  [[ -f $f && ! -L $f ]] || continue
  is_pkg_file "$f" && continue
  is_protected_path "$f" && continue
  bad=$(grep -v '^[[:space:]]*#' "$f" | grep -E 'MODE[[:space:]]*:?=[[:space:]]*"0?[0-7][0-7][1-7]"' | head -3)
  [[ -n $bad ]] || continue
  n=$((n + 1))
  if [[ ${UDEV_MODE_FIX,,} == no ]]; then report "$f gives every user a device (other bits in MODE): $bad"
  else fix "$f: take the other bits out of MODE (every user could use the device): $bad" udev_mode_fix "$f"; fi
done
(( n == 0 )) && ok "no udev rule from a package-less file gives every user a device"

cp_done
