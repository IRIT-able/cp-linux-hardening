#!/usr/bin/env bash
# 80-permissions.sh - permissions, ownership and file flags on FreeBSD. Catalog: "File permissions & ownership".
# Fixes: the account databases and key config files (PERM_FIX), world-writable files under system trees
# (WORLD_WRITABLE_FIX), SUID/SGID on shells and on files neither base nor a package installed (SUID_FIX), and
# immutable/append-only flags (chflags schg/sappnd/uchg/uappnd) on config and start-up files (CHFLAGS_FIX).
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/owned.sh"
cp_init "PERMISSIONS" "$@"

SECURELEVEL=$(sysctl -n kern.securelevel 2>/dev/null || echo -1)

check_file() { # path max-mode owner group source
  local p=$1 max=$2 o=$3 g=$4 src=$5 cur own
  [[ -e $p ]] || return 0
  cur=$(file_mode "$p"); own=$(stat -f '%Su:%Sg' "$p" 2>/dev/null)
  if (( (8#$cur & ~8#$max) != 0 )); then
    if [[ ${PERM_FIX,,} == no ]]; then report "$p is mode $cur (want $max or stricter) [$src]"
    else fix "chmod $max $p (was $cur) [$src]" chmod "$max" "$p"; fi
  else ok "$p mode $cur"; fi
  if [[ $own != "$o:$g" ]]; then
    if [[ ${PERM_FIX,,} == no ]]; then report "$p is owned by $own (want $o:$g) [$src]"
    else fix "chown $o:$g $p (was $own) [$src]" chown "$o:$g" "$p"; fi
  fi
}

section "Account databases and key system files"
STD="FreeBSD default"
check_file /etc/master.passwd 600 root wheel "$STD; scored on the practice images"
check_file /etc/spwd.db       600 root wheel "$STD"
check_file /etc/passwd        644 root wheel "$STD"
check_file /etc/pwd.db        644 root wheel "$STD"
check_file /etc/group         644 root wheel "$STD"
check_file /etc/login.conf    644 root wheel "$STD"
check_file /etc/login.conf.db 644 root wheel "$STD"
check_file /etc/crontab       644 root wheel "$STD"
check_file /etc/rc.conf       644 root wheel "$STD"
check_file /etc/sysctl.conf   644 root wheel "$STD"
check_file /etc/fstab         644 root wheel "$STD"
check_file /etc/hosts         644 root wheel "$STD"
check_file /etc/exports       644 root wheel "$STD (mountd reads it; others must not add exports)"
check_file /etc/syslog.conf   644 root wheel "$STD"
check_file /etc/newsyslog.conf 644 root wheel "$STD"
check_file /boot/loader.conf  644 root wheel "$STD"
check_file /etc/pf.conf       600 root wheel "firewall rules readable only by root"
check_file /root              750 root wheel "$STD (root's home)"
check_file /var/cron/tabs     700 root wheel "$STD"
for f in /var/cron/tabs/*; do [[ -f $f ]] && check_file "$f" 600 root wheel "cron table of ${f##*/}"; done
check_file /usr/local/etc/sudoers 440 root wheel "sudo default"
for f in /usr/local/etc/sudoers.d/*; do [[ -f $f ]] && check_file "$f" 440 root wheel "sudo default"; done
check_file "$DOAS_CONF" 640 root wheel "doas refuses a doas.conf others can write"
for f in /etc/pam.d/*; do [[ -f $f ]] && check_file "$f" 644 root wheel "$STD"; done
if [[ -f /etc/ssh/sshd_config ]]; then check_file /etc/ssh/sshd_config 644 root wheel "$STD"; fi
for k in /etc/ssh/ssh_host_*_key /usr/local/etc/ssh/ssh_host_*_key; do [[ -f $k ]] && check_file "$k" 600 root wheel "$STD"; done

for f in /var/log/auth.log /var/log/security /var/log/cron /var/log/userlog; do check_file "$f" 600 root wheel "$STD (newsyslog.conf)"; done

# ---------- shared temporary folders ----------
# Without the sticky bit any user can delete or replace another user's files there.
section "Shared temporary folders (1777)"
for d in /tmp /var/tmp; do
  [[ -d $d && ! -L $d ]] || continue
  m=$(file_mode "$d")
  if [[ -k $d ]]; then ok "$d has the sticky bit"            # stat -f %Lp prints no sticky bit
  elif [[ ${WORLD_WRITABLE_FIX,,} == no ]]; then report "$d has no sticky bit ($m)"
  else fix "chmod 1777 $d (was $m)" chmod 1777 "$d"; fi
done

# ---------- private keys ----------
section "Private keys others can read (KEY_PERM_FIX)"
nk=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  grep -Eqs -m1 -- '-----BEGIN ([A-Z]+ )*PRIVATE KEY-----' "$f" || continue
  is_pkg_file "$f" && continue                         # an example key a package ships
  nk=$((nk+1)); m=$(file_mode "$f")
  kc=$(key_other_config "$f" /etc /usr/local/etc)
  if [[ -n $kc ]]; then report "private key $f is mode $m, but $kc uses it and that service may run as its own account: chgrp the key to that account's group, then chmod 640"
  elif [[ ${KEY_PERM_FIX,,} == no ]]; then report "private key $f is mode $m"
  else fix "chmod o-rwx,g-w $f (private key, was $m)" chmod o-rwx,g-w "$f"; fi
done < <(find /etc/ssl /usr/local/etc /usr/local/www /root -xdev -type f \( -name '*.key' -o -name '*.pem' -o -name '*_rsa' -o -name '*_ed25519' -o -name '*_ecdsa' \) -perm -0004 -print0 2>/dev/null)
(( nk )) || ok "no private key is readable by everyone"

# ---------- world-writable ----------
section "World-writable files in system directories"
n=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  n=$((n+1))
  if [[ ${WORLD_WRITABLE_FIX,,} == no ]]; then report "world-writable: $f ($(file_mode "$f"))"
  else fix "chmod o-w $f (was $(file_mode "$f"), world-writable)" chmod o-w "$f"; fi
done < <(find /etc /usr /boot /root /var/cron -xdev -type f -perm -0002 -print0 2>/dev/null)
(( n )) || ok "no world-writable files under /etc, /usr, /boot, /root, /var/cron"
# find -xdev stays on one file system: on a ZFS install /home, /var/log, /var/mail and others are their own, so each one
# is given to find as well (with_mounts and local_mounts in lib/owned.sh).
mapfile -t WWROOTS < <(with_mounts /opt /srv /var /home); mapfile -t MOUNTS < <(local_mounts)
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  report "world-writable: $f ($(stat -f '%Lp %Su' "$f")) - fix by hand if it is not meant to be: chmod o-w"
done < <(find -H "${WWROOTS[@]}" -xdev \( -path /var/tmp -o -path /var/cron -o -path '*/.cache' \) -prune -o -type f -perm -0002 -print0 2>/dev/null)
while IFS= read -r -d '' d; do
  is_protected_path "$d" && continue
  case $d in
    /tmp|/var/tmp) continue ;;
    # Whoever can write to these folders can add a job, a service or a program root runs.
    /etc|/etc/*|/boot|/boot/*|/bin|/sbin|/lib|/libexec|/usr/bin|/usr/sbin|/usr/lib|/usr/libexec|/usr/local/bin|/usr/local/sbin|/usr/local/lib|/usr/local/libexec|/usr/local/etc|/usr/local/etc/*|/root|/root/*|/var/cron|/var/cron/*|/var/log|/var/at|/var/at/*|/var/db|/var/audit|/usr/share/skel)
      if [[ ${SYSDIR_PERM_FIX,,} != no ]]; then fix "chmod o-w $d (system folder, was $(file_mode "$d"))" chmod o-w "$d"; continue; fi ;;
  esac
  report "world-writable directory without the sticky bit: $d ($(file_mode "$d"))"
done < <(find "${MOUNTS[@]}" -xdev -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null)

# ---------- SUID / SGID ----------
section "SUID / SGID programs"
# Usual set on FreeBSD 14/15 with Xfce, sudo and doas. Anything else is checked against base and pkg.
USUAL=" /usr/bin/su /usr/bin/passwd /usr/bin/yppasswd /usr/bin/chpass /usr/bin/chfn /usr/bin/chsh /usr/bin/ypchpass
 /usr/bin/ypchfn /usr/bin/ypchsh /usr/bin/login /usr/bin/crontab /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch
 /usr/bin/lock /usr/bin/opieinfo /usr/bin/opiepasswd /usr/bin/quota /usr/bin/wall /usr/bin/write /usr/bin/newgrp
 /usr/bin/lpq /usr/bin/lpr /usr/bin/lprm /usr/bin/btsockstat /usr/bin/netstat /usr/bin/fstat
 /sbin/ping /sbin/ping6 /sbin/shutdown /sbin/poweroff /sbin/mksnap_ffs /usr/sbin/traceroute /usr/sbin/traceroute6
 /usr/sbin/timedc /usr/sbin/trpt /usr/sbin/authpf /usr/sbin/authpf-noip /usr/sbin/ppp /usr/sbin/lpc
 /usr/libexec/ssh-keysign /usr/libexec/dma /usr/libexec/dma-mbox-create /usr/libexec/sendmail/sendmail /usr/libexec/ulog-helper
 /usr/local/bin/sudo /usr/local/bin/sudoedit /usr/local/bin/doas /usr/local/libexec/Xorg.wrap /usr/local/bin/Xorg
 /usr/local/libexec/dbus-daemon-launch-helper /usr/local/lib/polkit-1/polkit-agent-helper-1 /usr/local/bin/pkexec
 /usr/local/share/chromium/chrome-sandbox /usr/local/bin/fusermount /usr/local/bin/fusermount3 /usr/local/sbin/lightdm-guest-account
 /usr/local/libexec/xscreensaver/xscreensaver-auth /usr/local/bin/xscreensaver "
REF=$(base_ref_mtime); REF=${REF:-0}
# With no package list every packaged program (sudo, doas) would look planted: then nothing loses its bit here.
pkgs_known=1
pkg_files_ready || { pkgs_known=0; report "the package database cannot be read (another pkg running, or a damaged database): SUID/SGID files are only reported in this run - run this module again afterwards"; }
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  mode=$(stat -f %Sp "$f")
  if other_root "$f"; then report "SUID/SGID program of another system root (a jail?): $f ($mode)"; continue; fi
  case ${f##*/} in
    sh|csh|tcsh|bash|zsh|ksh*|mksh|dash|fish|find|vi|vim*|nvi|ex|nano|ee|less|more|python*|perl*|ruby*|lua*|php*|awk|nawk|gawk|sed|\
    cp|mv|cat|tar|bsdtar|nmap|nc|ncat|socat|env|tee|dd|node|tclsh*|wish*|expect|install|chmod|chown|rsync|gdb|lldb|git|nohup|xargs|script)
      if [[ ${SUID_FIX,,} != no ]]; then fix "remove SUID/SGID from $f ($mode): a shell or tool with root rights" chmod u-s,g-s "$f"
      else report "DANGEROUS SUID/SGID: $f ($mode) - remove the bit: chmod u-s,g-s $f"; fi
      continue ;;
  esac
  if (( ! pkgs_known )); then
    [[ $USUAL == *" $f "* || $USUAL == *" $f"$'\n'* ]] || report "SUID/SGID: $f ($mode) - from a package or not? If not: chmod u-s,g-s $f"
    continue
  fi
  owner=""; is_pkg_file "$f" && owner=$(pkg_owner "$f")
  if [[ -n $owner ]] || from_base "$f"; then
    [[ $USUAL == *" $f "* || $USUAL == *" $f"$'\n'* ]] && continue
    # A base-system program outside the usual list whose inode changed after the install (chmod sets the ctime,
    # not the mtime) had the bit added after the install, which turns a harmless tool into a way to read any file.
    if [[ ${owner:-FreeBSD-} == FreeBSD-* && ${SUID_FIX,,} != no ]] && (( $(stat -f %c "$f") > REF + 86400 )) &&
      ! pkg_set_it "$owner" "$(stat -f %c "$f")"; then
      fix "remove SUID/SGID from $f ($mode; a base program that does not ship with it, mode changed $(stat -f %Sc "$f"))" chmod u-s,g-s "$f"
      continue
    fi
    report "unusual SUID/SGID: $f ($mode, from ${owner:-base}) - if it should not have it: chmod u-s,g-s $f"
  elif [[ ( $USUAL == *" $f "* || $USUAL == *" $f"$'\n'* ) && $f != /usr/local/* ]]; then
    # su, passwd, login: without the bit nobody could log in or become root. An update can leave one with a newer date.
    report "SUID/SGID: $f ($mode) is a program the base system ships with this bit, but this file is newer than the base system - replaced or updated? Compare: freebsd-update IDS"
  elif [[ ${SUID_FIX,,} != no ]]; then
    # A SUID/SGID file neither base nor a package installed is a planted root shell or helper.
    fix "remove SUID/SGID from $f ($mode; from no package and not base, changed $(stat -f %Sm "$f"))" chmod u-s,g-s "$f"
  else
    report "SUID/SGID file from no package and not base: $f ($mode) - chmod u-s,g-s $f"
  fi
done < <(find "${MOUNTS[@]}" -xdev \( -perm -4000 -o -perm -2000 \) -type f -print0 2>/dev/null)

# ---------- chflags ----------
section "Immutable and append-only files (chflags)"
info "kern.securelevel = $SECURELEVEL (above 0 the system flags schg/sappnd cannot be cleared until a reboot with kern_securelevel_enable=NO)"
EXPECTED_FLAGGED=" /var/empty "
nf=0
while IFS= read -r -d '' f; do
  [[ $EXPECTED_FLAGGED == *" $f "* ]] && continue
  is_protected_path "$f" && continue
  fl=$(file_flags "$f"); nf=$((nf+1))
  case $f in
    /var/log/*) report "$f has flags $fl (append-only logs can be deliberate hardening; clear with chflags nosappnd if it blocks the README)"; continue ;;
  esac
  sysflag=0; [[ $fl =~ (^|,)(schg|schange|simmutable|sappnd|sappend|sunlnk)(,|$) ]] && sysflag=1
  if [[ ${CHFLAGS_FIX,,} == no ]]; then report "$f has flags $fl - nobody can change it until cleared: chflags noschg,nosappnd,nouchg,nouappnd $f"
  elif (( sysflag && SECURELEVEL > 0 )); then report "$f has system flags $fl and securelevel is $SECURELEVEL - clear after a reboot with kern_securelevel_enable=NO"
  else fix "clear flags $fl on $f (stops it from being edited or deleted)" clear_flags "$f"; fi
done < <(find -H /etc /usr/local/etc /usr/local/bin /usr/local/sbin /usr/share/skel /usr/home /root /boot /var/cron /var/spool /var/log /opt /srv /tmp /var/tmp /home -xdev \
           \( -path '/boot/kernel*' -o -path '*/.cache' \) -prune -o \
           -flags +schg,sappnd,uchg,uappnd,sunlnk,uunlnk -print0 2>/dev/null)
(( nf )) || ok "no file in /etc, /usr/local, /root, /boot, cron, logs, /opt, /tmp or /home has an immutable or append-only flag"

# ---------- devfs ----------
section "Device permissions (devfs.conf, devfs.rules)"
# bpf (packet capture), mem/kmem/io (all memory, raw I/O) and pf are root's (mode 0600 by default). A devfs.conf
# "perm" line or a devfs.rules "mode" that opens them to other users lets anyone read the network traffic or memory.
DEVFS_RE='^[[:space:]]*perm[[:space:]]+(bpf[0-9*]*|mem|kmem|io|pf|klog|devstat)[[:space:]]+0?[0-7][0-7][1-7]([[:space:]]|$)|^[[:space:]]*add[[:space:]].*path[[:space:]]+["'"'"']?(bpf[0-9*]*|mem|kmem|io|pf)["'"'"']?[[:space:]].*mode[[:space:]]+0?[0-7]{2}[1-7]([[:space:]]|$)'
nd=0
for f in /etc/devfs.conf /etc/devfs.rules; do
  [[ -f $f ]] || continue
  grep -Eq "$DEVFS_RE" "$f" || continue
  nd=$((nd+1))
  report "$f opens a root-only device to other users: $(grep -E "$DEVFS_RE" "$f" | head -2 | tr '\n' ' ')"
  if [[ ${DEVFS_FIX:-yes} == [Nn][Oo] ]]; then continue; fi
  devfs_off() { local t; t=$(mktemp) || return 1
    CP_RE=$DEVFS_RE awk '$0 !~ /^[[:space:]]*#/ && $0 ~ ENVIRON["CP_RE"] { print "# disabled by cp scripts: " $0; next } { print }' "$1" >"$t" &&
      { backup_file "$1"; put_back "$t" "$1"; }; local rc=$?; rm -f "$t"; return $rc; }
  fix "$f: comment out the lines that open bpf/mem/kmem/pf to other users" devfs_off "$f"
done
for d in /dev/bpf /dev/bpf[0-9]* /dev/mem /dev/kmem /dev/io /dev/pf; do
  [[ -e $d && ! -L $d ]] || continue   # /dev/bpf0 is a link to /dev/bpf: its own mode means nothing
  m=$(stat -f %Lp "$d" 2>/dev/null) || continue
  if (( 8#$m & 8#007 )); then nd=$((nd+1)); fix "chmod 600 $d (was $m: other users could read it)" chmod 600 "$d"; fi
done
(( nd )) || ok "bpf, mem, kmem, io and pf are root's only"

# ---------- unowned ----------
section "Files with no owner (report only)"
# -prune: report the top of an ownerless tree once, not every file inside it.
mapfile -t NOROOTS < <(with_mounts /etc /home /opt /srv /var /usr/local /root)
while IFS= read -r f; do
  case $f in
    /home/*|/usr/home/*) report "no valid owner: $f - usually the home of an account that was deleted without its files. After forensics: rm -r $f" ;;
    *) report "no valid owner or group: $f" ;;
  esac
done < <(find -H "${NOROOTS[@]}" -xdev \( -nouser -o -nogroup \) -print -prune 2>/dev/null | head -40)

# A home that others can read, enter or write, or its group can write: 750 or stricter, as on Linux (HOME_PERM_FIX).
# Only a person's home is closed: a folder that belongs to an account with a UID of a person and is named after it or is
# its home. /home/ftp, a root-owned chroot folder for SFTP or a shared folder must stay open to the accounts that use it.
personal_home() { # folder owner
  awk -F: -v h="$1" -v o="$2" -v n="${1##*/}" -v min="$UID_MIN" '$1 == o && $3 >= min && $3 < 60000 && (n == o || $6 == h || $6 == "/usr" h) { f = 1 } END { exit !f }' /etc/passwd
}
section "Home directories"
mapfile -t SERVED < <(served_in_home)      # a web site or a share below a home: others need the way through (as on Linux)
for h in /home/*; do
  [[ -d $h && ! -L $h ]] || continue
  u=${h##*/}; own=$(file_owner "$h"); m=$(file_mode "$h")
  [[ $own == "$u" || $own == root ]] || report "$h is owned by $own"
  if ! personal_home "$h" "$own"; then
    (( 8#$m & 8#007 )) || continue
    if (( 8#$m & 8#002 )) && [[ ! -k $h ]] && on HOME_PERM_FIX; then fix "chmod o-w $h (was $m; not a person's home, so others keep their way in)" chmod o-w "$h"
    else report "$h is mode $m and owned by $own, not a person's home (FTP, SFTP or shared folder?) - close it only when no service or group uses it: chmod o-rwx $h"; fi
    continue
  fi
  why=""
  case $(home_use "$h" "${SERVED[@]}") in
    read) bad=022 ch=g-w,o-w why="; others may still read it: a server hands it out" ;;
    pass) bad=026 ch=g-w,o-rw why="; others may still pass through it: a server hands out a folder below" ;;
    *) bad=027 ch=g-w,o-rwx ;;
  esac
  if (( 8#$m & 8#$bad )); then
    if ! on HOME_PERM_FIX; then report "$h is mode $m (others can get in; 750 or stricter expected$why)"
    elif ! is_apply; then would "chmod $ch $h (was $m$why)"
    else fix "chmod $ch $h (was $m$why)" chmod "$ch" "$h"; fi
  fi
  for r in .profile .shrc .cshrc .login .ssh .ssh/authorized_keys; do
    [[ -e $h/$r ]] || continue
    rm_=$(file_mode "$h/$r"); ro=$(file_owner "$h/$r")
    (( 8#$rm_ & 8#022 )) && report "$h/$r is writable by others ($rm_) - anyone could plant commands in it"
    [[ $ro == "$u" || $ro == root ]] || report "$h/$r is owned by $ro"
  done
done
cp_done
