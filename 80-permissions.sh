#!/usr/bin/env bash
# 80-permissions.sh - permissions and ownership. Catalog: "File permissions & ownership".
# Auto-fixes: the account database files, world-writable files and folders of the system, shared temporary folders,
# system files owned by a user account, private keys, home folders, SUID/SGID and file capabilities.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "PERMISSIONS" "$@"

# Homes of people outside /home (/srv/people/ann).
OUT_HOMES=()
while IFS=: read -r _ _ uid _ _ h _; do
  (( uid >= UID_MIN && uid < 60000 )) && [[ -d $h ]] && h=$(readlink -f -- "$h") || continue
  case $h in /|/home|/home/*|/root|/root/*|/usr|/usr/*|/etc|/etc/*|/var|/var/www|/var/lib|/srv|/opt|/tmp|/var/tmp|/run|/run/*|/dev|/dev/*|/proc|/proc/*|/mnt|/media) continue ;; esac
  in_list "$h" "${OUT_HOMES[@]}" || OUT_HOMES+=("$h")
done </etc/passwd
# Which folder is whose home: a folder under /home need not be one (/home/staff with the homes below it, /home/shared).
declare -A HOME_OF=()
while IFS=: read -r u _ uid _ _ h _; do (( uid >= UID_MIN && uid < 60000 )) && [[ $h == /* && $h != / ]] && HOME_OF[${h%/}]=$u; done </etc/passwd
# conf_web_roots: the folders the enabled web sites serve, as real paths (the same function is in 70-media.sh).
conf_web_roots() {
  local p
  { grep -RhsiE '^[[:space:]]*(DocumentRoot|Alias)[[:space:]]' /etc/apache2/apache2.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled |
      sed -E 's/^[[:space:]]*//; s/^alias[[:space:]]+("[^"]*"|[^[:space:]]+)[[:space:]]+//I; s/^documentroot[[:space:]]+//I'
    sed -s 's/#.*//' /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf 2>/dev/null |
      grep -oE '(^|[;{[:space:]])(root|alias)[[:space:]]+[^;]+' | sed -E 's/^[;{[:space:]]*(root|alias)[[:space:]]+//'
    grep -RhsE '^[[:space:]]*server\.document-root[[:space:]]*=' /etc/lighttpd/lighttpd.conf /etc/lighttpd/conf-enabled | sed -E 's/^[^=]*=[[:space:]]*//'
  } | sed -E "s/^\"([^\"]*)\".*/\1/; t; s/^'([^']*)'.*/\1/; t; s/[[:space:]].*//" | while IFS= read -r p; do
    [[ $p == /* ]] && p=$(readlink -f -- "$p") && [[ -d $p ]] && printf '%s\n' "$p"
  done | sort -u
}
# The toolkit's own files: its backups hold copies of the account files on purpose.
own_file() { case $1 in "$CP_ROOT"/*|"$CP_STATE_DIR"/cp-state/*|"$CP_STATE_DIR"/cp-backup/*|/root/cp-state/*|/root/cp-backup/*) return 0 ;; esac; return 1; }
# Every local file system: "find / -xdev" alone stops at a separate /home or /var. Containers' and snapshots' own trees
# are not this system.
FSROOTS=(/)
user_layer() { case $1 in */.local/share/containers/storage/*|*/.local/share/docker/*) return 0 ;; esac; return 1; }   # containers a user runs without root
other_tree() { case $1 in /var/lib/docker|/var/lib/docker/*|/var/lib/containers|/var/lib/containers/*|/var/lib/lxc|/var/lib/lxc/*|/var/lib/lxd|/var/lib/lxd/*|/var/lib/machines|/var/lib/machines/*|/timeshift|/timeshift/*|*/timeshift/snapshots|*/timeshift/snapshots/*|/.snapshots|/.snapshots/*) return 0 ;; esac; return 1; }
OTHER_TREES=(\( -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/lxc -o -path /var/lib/lxd -o -path /var/lib/machines -o -path /timeshift -o -path '*/timeshift/snapshots' -o -path /.snapshots \) -prune -o)
while IFS= read -r d; do
  d=$(printf '%b' "$d"); [[ $d != / && -d $d ]] && ! other_tree "$d" || continue   # findmnt writes a space as \x20
  case $d in /sys|/sys/*|/proc|/proc/*|/run|/run/*|/dev|/snap|/snap/*) ;; *) FSROOTS+=("$d") ;; esac
done < <(findmnt -rn -O rw -o TARGET -t ext2,ext3,ext4,xfs,btrfs,f2fs,jfs,zfs,tmpfs 2>/dev/null | sort -u)

check_file() { # path max-mode owner group source
  local p=$1 max=$2 o=$3 g=$4 src=$5 cur own
  [[ -e $p ]] || return 0
  cur=$(stat -c %a "$p"); own=$(stat -c %U:%G "$p")
  if (( (8#$cur & ~8#$max) != 0 )); then fix "chmod $max $p (was $cur) [$src]" chmod "$max" "$p"
  elif [[ $(LC_ALL=C ls -ld -- "$p") == ??????????+* ]]; then report "$p mode $cur, but an access list gives more accounts rights on it: getfacl $p"
  else ok "$p mode $cur"; fi
  [[ $own == "$o:$g" ]] || fix "chown $o:$g $p (was $own) [$src]" chown "$o:$g" "$p"
}

# root_path FILE: root runs it or reads it as settings, and nobody else has to own it. Under /etc/ssh only sshd's and ssh's
# own files: a folder of users' keys (AuthorizedKeysFile /etc/ssh/keys/%u) is read with that user's rights.
root_path() {
  case $1 in /etc/cron*|/etc/systemd*|/etc/init.d*|/etc/sudoers*|/etc/pam.d*|/etc/profile*|/etc/apt*|/etc/ssh|/etc/ssh/sshd_config*|/etc/ssh/ssh_config*|/etc/ssh/ssh_host_*|/etc/ssh/moduli|\
    /etc/security*|/etc/ld.so*|/etc/sysctl*|/etc/udev*|/etc/rc.local|/usr/lib/systemd/*|/etc|/usr|/usr/bin|/usr/sbin|/usr/local/bin|/usr/local/sbin|/boot) return 0 ;; esac; return 1
}
# setfacl entries: a user can read /etc/shadow or write to /etc/cron.d while the mode looks right. Entries for people go
# from the account and system files and from homes; those of a service's account (libvirt-qemu on a home, www-data) are
# what that service runs with, so they are only reported. Options SYSDIR_PERM_FIX, HOME_PERM_FIX, WW_DIR_KEEP.
ww_keep() { local k; for k in "${WW_DIR_KEEP[@]}"; do k=${k%/}; [[ -n $k && ( $1 == "$k" || $1 == "$k"/* ) ]] && return 0; done; return 1; }
acl_split() { # FILE -> ACL_P (entries of people, as setfacl -x takes them; ACL_W=1: one gives write access), ACL_S (of services)
  local e d kind who id own perm; ACL_P=(); ACL_S=(); ACL_W=0; own=$(stat -c %U "$1")
  while IFS= read -r e; do
    d=""; [[ $e == default:* ]] && { d=d:; e=${e#default:}; }
    IFS=: read -r kind who perm <<<"$e"; [[ -n $who && $who != "$own" ]] || continue
    if [[ $kind == user ]]; then id=$(id -u -- "$who" 2>/dev/null || echo "$who"); else id=$(getent group "$who" | cut -d: -f3); id=${id:-$who}; [[ $who == users ]] && id=$UID_MIN; fi
    if [[ $id =~ ^[0-9]+$ ]] && (( id >= UID_MIN )); then ACL_P+=("$d$kind:$who"); [[ ${perm:0:3} == *w* ]] && ACL_W=1; else ACL_S+=("$d$kind:$who"); fi
  done < <(getfacl -cp -- "$1" 2>/dev/null | grep -E '^(default:)?(user|group):[^:]+:[r-][w-][x-]' | grep -vE ':---')
}
acl_drop() { # FILE ENTRY...: the whole list is kept in the backup folder (setfacl --restore puts it back)
  local f=$1; shift
  mkdir -p "$CP_BACKUP" && getfacl -p -- "$f" >>"$CP_BACKUP/access-lists.txt" || return 1
  setfacl -n -x "$(IFS=,; echo "$*")" -- "$f" || return 1
  getfacl -cp -- "$f" | grep -qE '^(default:)?(user|group):[^:]+:' || setfacl -b -- "$f"
}
acl_place() { # sys, home, or nothing for a place where a list may be meant
  case $1 in
    /etc/passwd*|/etc/shadow*|/etc/group*|/etc/gshadow*|/etc/crontab|/etc/environment|/etc/bash.bashrc|/etc/shells|/etc/ssh/ssh*|/root|/root/*|/boot|/boot/*|/usr/bin/*|/usr/sbin/*|/usr/local|/usr/local/bin/*|/usr/local/sbin/*|/var/spool/cron*) echo sys ;;
    /etc/ssh/*) ;;
    *) if [[ $1 == /home/* && -n ${HOME_OF[$1]:-} || $1 =~ ^/home/[^/]+/\.(ssh(/.*)?|[^/]*(rc|profile|login|logout|aliases))$ ]]; then echo home; elif root_path "$1"; then echo sys; fi ;;
  esac
}
section "Access lists (setfacl)"
nacl=0
if command -v getfacl >/dev/null 2>&1; then
  while IFS= read -r f; do
    f=$(printf '%b' "$f"); [[ -e $f ]] || continue
    is_protected_path "$f" || own_file "$f" || ww_keep "$f" && continue
    acl_split "$f"; (( ${#ACL_P[@]} + ${#ACL_S[@]} )) || continue
    nacl=$((nacl+1)); w=$(acl_place "$f")
    # The right to read a home itself may be a share the README asks for, the right to run a program a way to give it to
    # one person; only the right to write goes there.
    [[ ( $w == home && -n ${HOME_OF[$f]:-} ) || $f == /usr/* ]] && (( ! ACL_W )) && w=""
    (( ${#ACL_S[@]} )) && report "access list on $f: ${ACL_S[*]} - of a service or system account; setfacl -x it if no program needs it"
    (( ${#ACL_P[@]} )) || continue
    if [[ ( $w == sys && ${SYSDIR_PERM_FIX,,} != no ) || ( $w == home && ${HOME_PERM_FIX,,} != no ) ]] && command -v setfacl >/dev/null; then
      fix "remove the access list entries ${ACL_P[*]} from $f (they give rights the mode does not show)" acl_drop "$f" "${ACL_P[@]}"
    else report "access list on $f: ${ACL_P[*]} - setfacl -x it unless the README shares this"; fi
  done < <(getfacl -R -P -s -p /etc /root /home /boot /usr/local /usr/bin /usr/sbin /var/spool/cron "${OUT_HOMES[@]}" 2>/dev/null | sed -n 's/^# file: //p')
fi
(( nacl )) || ok "no access list gives another account rights on system files or homes"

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
# An /etc/fstab line for /dev/shm (or /run/shm) that lets programs run from it or keeps setuid and device files there
# (exec, suid, dev, defaults): its options get noexec,nosuid,nodev, exec/suid/dev go, and the folder is remounted with
# them. The other fields and lines stay as they are. SYSDIR_PERM_FIX="no" only reports.
shm_opts() { # OPTIONS -> the same with exec, suid and dev out and noexec, nosuid, nodev in, in their order
  local o out=() x; IFS=, read -ra o <<<"$1"
  for x in "${o[@]}"; do case $x in exec|suid|dev|noexec|nosuid|nodev|'') ;; *) out+=("$x") ;; esac; done
  (IFS=,; echo "${out[*]}${out[*]:+,}noexec,nosuid,nodev")
}
shm_ok() { # OPTIONS: noexec, nosuid and nodev hold (none of exec, suid, dev, and no defaults after them)
  local o x i d=-1 n=0; IFS=, read -ra o <<<"$1"
  for i in "${!o[@]}"; do case ${o[i]} in exec|suid|dev) return 1 ;; defaults) d=$i ;; esac; done
  for x in noexec nosuid nodev; do for i in "${!o[@]}"; do [[ ${o[i]} == "$x" ]] && (( i > d )) && { n=$((n+1)); break; }; done; done
  (( n == 3 ))
}
shm_stream() { # fstab -> stdout, the /dev/shm lines with shm_opts
  local l pre opt rest re='^([[:space:]]*[^#[:space:]][^[:space:]]*[[:space:]]+(/dev/shm|/run/shm)/?[[:space:]]+[^[:space:]]+[[:space:]]+)([^[:space:]]+)(.*)$'
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ $re ]] && ! shm_ok "${BASH_REMATCH[3]}"; then pre=${BASH_REMATCH[1]} opt=${BASH_REMATCH[3]} rest=${BASH_REMATCH[4]}; printf '%s%s%s\n' "$pre" "$(shm_opts "$opt")" "$rest"
    else printf '%s\n' "$l"; fi
  done <"$1"
}
shm_fix() {
  edit_file_with /etc/fstab shm_stream /etc/fstab || return 1
  local m; for m in "${shm_bad[@]}"; do
    if mountpoint -q "$m" 2>/dev/null; then mount -o remount,noexec,nosuid,nodev "$m" || echo "remount of $m failed: it takes the new options at the next boot"; fi
  done
  return 0
}
shm_bad=()
if [[ -f /etc/fstab ]]; then
  while IFS= read -r l; do
    read -r _ m _ o _ <<<"$l"; m=${m%/}
    shm_ok "$o" && continue
    shm_bad+=("$m"); report "/etc/fstab mounts $m with '$o': programs may run from it, or setuid and device files count there"
  done < <(grep -E '^[[:space:]]*[^#[:space:]]+[[:space:]]+(/dev/shm|/run/shm)/?[[:space:]]' /etc/fstab)
  if (( ${#shm_bad[@]} == 0 )); then ok "/etc/fstab: no /dev/shm line without noexec,nosuid,nodev"
  elif [[ ${SYSDIR_PERM_FIX,,} == no ]]; then report "/etc/fstab /dev/shm options left (SYSDIR_PERM_FIX=no)"
  else fix "/etc/fstab: ${shm_bad[*]} gets noexec,nosuid,nodev (copy in the backup folder) and is remounted" shm_fix; fi
fi

# The folders root finds its commands in: the stock list, the run's own PATH and the one in /etc/environment, a link
# taken as the folder it ends at. Each is mode 755 or stricter and owned by root; whoever else may write there can put in a
# program that root starts by its name. Group write goes too, whatever the group (/usr/local/sbin 2775 root:staff).
# A home or temporary folder in the list is no system folder: 10-users.sh names it (secure_path_bad). SYSDIR_PERM_FIX.
section "Folders of root's search path"
rp_dirs() {
  { printf '%s\n' /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; tr ':' '\n' <<<"$PATH"
    sed -nE 's/^[[:space:]]*PATH[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\1/p' /etc/environment 2>/dev/null | tr ':' '\n'; } |
    while IFS= read -r d; do [[ $d == /* && -d $d ]] && readlink -f -- "$d"; done | awk '!s[$0]++'
}
nrp=0
while IFS= read -r d; do
  case $d in /home/*|/root|/root/*|/tmp|/tmp/*|/var/tmp*|/dev/shm*|/run/user/*) continue ;; esac
  is_protected_path "$d" || ww_keep "$d" && continue
  read -r m o g gi < <(stat -c '%a %U %G %g' "$d")
  (( 8#$m & 8#7022 )) || [[ $o != root ]] || (( gi >= UID_MIN )) || continue
  nrp=$((nrp+1))
  if [[ ${SYSDIR_PERM_FIX,,} == no ]]; then report "$d (root's search path) is mode $m, owner $o:$g - others can put programs there (SYSDIR_PERM_FIX=no)"; continue; fi
  (( 8#$m & 8#7022 )) && fix "chmod go-w,ug-s,-t $d (was $m; root looks up commands there: no write for others, no special bits)" chmod u-s,g-s,go-w,-t "$d"
  if [[ $o != root ]] || (( gi >= UID_MIN )); then
    if (( gi >= UID_MIN )); then fix "chown root:root $d (was $o:$g; root looks up commands there)" chown root:root "$d"
    else fix "chown root $d (was owned by $o; root looks up commands there)" chown root "$d"; fi
  fi
done < <(rp_dirs)
(( nrp )) || ok "the folders of root's search path are 755 or stricter and root's"

section "Readable copies of the password hashes"
# A copy of /etc/shadow left where any user can read it (a backup, a cache file), or that belongs to a user: every hash
# can be cracked offline. The real /etc/shadow, gshadow and their - backups are handled above.
# The password file of a service (htpasswd, mosquitto_passwd) looks alike: "name:$6$...". Only a file with the nine
# fields of /etc/shadow, or with a hash this machine's accounts have, is a copy; any other one is reported.
HASH_RE='^[a-z_][a-z0-9_.-]*:\$(1|2[aby]|5|6|y|gy|7)\$'
shadow_copy() {
  (( $(grep -cE '^[a-z_][a-z0-9_.-]*:[^:]*:[0-9]*:[0-9]*:[0-9]*:[0-9]*:[0-9]*:[0-9]*:[^:]*$' "$1") >= 2 )) && return 0
  cut -d: -f2 -- "$1" | grep -E '^\$' | grep -qxFf - <(cut -s -d: -f2 /etc/shadow /etc/shadow- "$CP_BACKUP/etc/shadow" 2>/dev/null) || return 1
  ! grep -rqsIF --exclude-dir='cron*' -- "$1" /etc   # made from the accounts' hashes for a service that names it
}
# Who can read it: everyone, its owner (a user account), or a group of people.
READABLE=(\( -perm -004 -o -uid +$((UID_MIN-1)) -o \( -perm -040 ! -group root ! -group shadow \) \))
hash_files() { # files that may be a copy; those of packages under /usr, /boot are left out by their name (too many to read)
  {
    find /etc /home /root /tmp /srv /opt /usr/local /var /var/tmp /dev/shm /mnt /media "${OUT_HOMES[@]}" -xdev \( -path /var/lib/docker -o -path /var/lib/containers \) -prune -o \
      -type f "${READABLE[@]}" -size -1024k ! -path '/var/lib/dpkg/*' ! -path '/var/cache/apt/*' -print0
    find /usr/share /usr/lib /boot -xdev -type f "${READABLE[@]}" -size -64k -print | awk 'FILENAME != "-" { p[$0] = 1; next } !($0 in p)' /var/lib/dpkg/info/*.list - | tr '\n' '\0'
  } 2>/dev/null | xargs -0r grep -lsIZE -- "$HASH_RE" | sort -zu
}
nsc=0
while IFS= read -r -d '' f; do
  case $f in /etc/shadow|/etc/shadow-|/etc/gshadow|/etc/gshadow-) continue ;; esac
  is_protected_path "$f" || own_file "$f" || other_tree "$f" && continue
  (( $(grep -cE "$HASH_RE" "$f" 2>/dev/null) >= 2 )) || shadow_copy "$f" || continue
  is_pkg_file "$f" && continue
  nsc=$((nsc+1)); o=$(stat -c '%A %U:%G' "$f")
  # The account file of a container or chroot: an unprivileged one belongs to a user account or a number above 60000.
  if [[ $f == */etc/shadow || $f == */etc/shadow- ]] && { user_layer "$f" || [[ -f ${f%/*}/passwd && -d ${f%/etc/*}/usr/bin ]]; }; then report "$f ($o) is the account file of another system's files (a container or chroot) - left alone; delete the whole folder if nothing uses it"; continue; fi
  if ! shadow_copy "$f"; then report "$f ($o) holds password hashes - if it is the password file of a service, chgrp it to that service's group and chmod 640; if nothing uses it, delete it"; continue; fi
  if [[ ${SHADOW_COPY_FIX,,} == no || $f == /mnt/* || $f == /media/* ]]; then report "readable copy of the password hashes: $f ($o)"; continue; fi
  if ! is_apply; then would "delete the readable copy of the password hashes $f ($o)"
  elif forensics_gate "delete $f"; then fix "delete the readable copy of the password hashes $f (copy in the backup folder, root-only)" remove_kept "$f"; fi
done < <(timeout 300 bash -c "$(declare -p READABLE OUT_HOMES HASH_RE); $(declare -f hash_files); hash_files")
(( nsc )) || ok "no readable copy of the password hashes found"

section "World-writable files in system directories"
# cron skips a file in cron.d that root does not own or that others can write: put right, its job starts to run.
cron_note() { [[ $1 == /etc/cron.d/?* && -f $1 ]] && end_warn "$1: cron skips such a file until its owner and mode are right, so its jobs may start to run now - read it, delete it if the README does not need it"; return 0; }
# Folders the config lets visitors upload to: below the FTP root with VSFTPD_ANON_UPLOAD, the TFTP folder with TFTP_UPLOADS.
UPLOADS=()
if [[ ${VSFTPD_ANON_UPLOAD,,} == yes ]]; then for d in "$FTP_ROOT" "$FTP_ANON_ROOT"; do d=$(readlink -f -- "${d:-/}") && [[ $d =~ ^/[^/]+/. ]] && UPLOADS+=("$d/"); done; fi
if [[ ${TFTP_UPLOADS,,} == yes ]]; then
  d=$(sed -nE 's/^[[:space:]]*TFTP_DIRECTORY[[:space:]]*=[[:space:]]*"?([^"[:space:]]+).*/\1/p' /etc/default/tftpd-hpa 2>/dev/null | tail -1)
  d=$(readlink -f -- "${d:-/srv/tftp}") && [[ $d =~ ^/[^/]+/. ]] && UPLOADS+=("$d" "$d/")
fi
upload_dir() { local u; for u in "${UPLOADS[@]}"; do [[ $1 == "$u" || ( $u == */ && $1 == "$u"* ) ]] && return 0; done; return 1; }
# service_writer FOLDER: an account no person logs in with that owns files right in it, and that would lose write access
# with the "other" bits: a service writes there.
service_writer() {
  local u o g m; read -r o g m < <(stat -c '%U %G %a' "$1")
  while IFS= read -r u; do
    [[ $u == root || $u == "$o" ]] && continue
    [[ $(getent passwd "$u" | cut -d: -f7) =~ (nologin|false)$ ]] || continue
    (( 8#$m & 8#020 )) && id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qxF -- "$g" && continue
    echo "$u"; return 0
  done < <(find "$1" -mindepth 1 -maxdepth 1 -printf '%u\n' 2>/dev/null | sort -u); return 1
}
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
  fix "chmod go-w $f (was $(stat -c %a "$f"), world-writable)" chmod go-w "$f"; cron_note "$f"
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
sw_note() { [[ -z $sw ]] || end_warn "$d loses write access for everyone, and $sw has files in it: if a service of the README writes there as $sw, run: chgrp $(id -gn "$sw" 2>/dev/null || echo "$sw") $d && chmod g+w $d"; }
while IFS= read -r -d '' d; do
  is_protected_path "$d" && continue
  [[ $d == /tmp/mintUpdate ]] && continue   # created like this by Mint's Update Manager
  if upload_dir "$d"; then report "$d is open to everyone ($(stat -c %a "$d")) - left so: the config allows uploads there (VSFTPD_ANON_UPLOAD, TFTP_UPLOADS)"; continue; fi
  sw=$(service_writer "$d")
  # Data folders (/srv, /opt, /var/www, /home): others lose write (WW_DIR_FIX), so nobody but the owner and group can
  # plant or replace files there (CIS: no world-writable data folders outside /tmp). WW_DIR_KEEP lists folders
  # the README keeps writable for everyone (a public drop box); a folder under one of those is left too.
  if [[ $d == /srv/* || $d == /opt/* || $d == /var/www/* || $d == /var/www || $d == /home/* ]] && [[ ${WW_DIR_FIX,,} != no ]] && ! ww_keep "$d"; then
    fix "chmod o-w $d (was $(stat -c %a "$d"), world-writable data folder without the sticky bit; WW_DIR_FIX, WW_DIR_KEEP)" chmod o-w "$d"; sw_note
  elif [[ ${SYSDIR_PERM_FIX,,} != no ]] && sysdir "$d" && ! ww_keep "$d"; then
    if [[ $d == /etc || $d == /etc/* || $d == /root* ]]; then fix "chmod go-w $d (was $(stat -c %a "$d"), world-writable system folder)" chmod go-w "$d"
    else fix "chmod o-w $d (was $(stat -c %a "$d"), world-writable system folder)" chmod o-w "$d"; fi; sw_note
  else report "world-writable directory without the sticky bit: $d ($(stat -c %a "$d"))"; fi
done < <(find "${FSROOTS[@]}" -xdev "${OTHER_TREES[@]}" -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null)
# With the sticky bit too: it only keeps users from deleting each other's files, anyone can still add a cron job, a log-in
# script or a program that root runs.
while IFS= read -r -d '' d; do
  is_protected_path "$d" || ww_keep "$d" && continue
  if [[ ${SYSDIR_PERM_FIX,,} == no ]]; then report "system folder open to everyone: $d ($(stat -c %a "$d"))"
  elif [[ $d == /var/spool/cron/crontabs ]]; then fix "chmod 1730 $d (was $(stat -c %a "$d"), open to everyone)" chmod 1730 "$d"
  elif [[ $d == /usr/local* && $(stat -c %G "$d") == staff ]]; then fix "chmod o-w,-t $d (was $(stat -c %a "$d"), system folder open to everyone)" chmod o-w,-t "$d"
  else fix "chmod go-w,-t $d (was $(stat -c %a "$d"), system folder open to everyone)" chmod go-w,-t "$d"; fi
done < <(find /etc /usr /boot /root /var/spool/cron /var/backups -xdev -type d -perm -1002 -print0 2>/dev/null)

# A system file that belongs to a person's account can be changed by that person at any time, whatever its mode says.
# Packaged files and the folders root runs things from go back to root; anything else is reported.
section "System files owned by a user account"
nown=0
# sudo ignores a rule file that root does not own. Given to root, a rule its owner wrote would count: 10-users.sh does that
# and checks the rules in the same step.
sudo_file() { [[ $1 == /etc/sudoers.d/* ]] || return 1; report "$1 is owned by $(stat -c %U "$1"), so sudo ignores it - 10-users.sh gives it to root and checks its rules; read it, delete it if the README does not need it"; }
own_root() { local g; g=$(stat -c %g "$1"); if (( g >= UID_MIN )); then chown -h root:root "$1"; else chown -h root "$1"; fi; }
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  nown=$((nown+1)); o=$(stat -c '%U %a' "$f")
  [[ -f $f ]] && sudo_file "$f" && continue
  if { root_path "$f" || pkg_listed "$f"; } && [[ ${SYSDIR_PERM_FIX,,} != no ]]; then fix "chown root $f (was owned by ${o% *}, who could change it)" own_root "$f"; cron_note "$f"
  else report "$f is owned by ${o% *} (mode ${o#* }) - chown root it unless a program of the README needs that"; fi
done < <(find /etc /usr /boot -xdev \( -type f -o -type d \) -uid +$((UID_MIN-1)) -print0 2>/dev/null)
# The same for a service's account (www-data) where root runs things from. Packages own a few programs that way (at, uucp).
while IFS= read -r -d '' f; do
  is_protected_path "$f" || is_pkg_file "$f" && continue
  nown=$((nown+1)); o=$(stat -c '%U %a' "$f")
  [[ -f $f ]] && sudo_file "$f" && continue
  # a program only its owner may run must stay the service's
  if [[ ${SYSDIR_PERM_FIX,,} != no ]] && root_path "$f" && { [[ $f == /etc/* ]] || (( (8#${o#* } & 5) == 5 )); }; then fix "chown root $f (was owned by ${o% *}, who could change it)" own_root "$f"; cron_note "$f"
  else report "$f is owned by ${o% *} (mode ${o#* }) - chown root it unless a program of the README needs that"; fi
done < <(find /etc/cron* /etc/systemd /etc/profile /etc/profile.d /etc/init.d /etc/sudoers.d /etc/pam.d /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev \( -type f -o -type d \) -uid +0 -uid -"$UID_MIN" -print0 2>/dev/null)
# Group write for a group of people (a user's own group, "users") is the same as owning it.
while IFS= read -r -d '' f; do
  is_protected_path "$f" || ww_keep "$f" && continue
  nown=$((nown+1)); o=$(stat -c '%G %a' "$f")
  if root_path "$f" && [[ ${SYSDIR_PERM_FIX,,} != no ]]; then fix "chmod g-w $f (was ${o#* }: group ${o% *} could change it)" chmod g-w "$f"; cron_note "$f"
  else report "$f can be changed by group ${o% *} (mode ${o#* }) - chmod g-w it unless a program of the README needs that"; fi
done < <(find /etc /usr /boot -xdev \( -type f -o -type d \) -perm -0020 \( -gid +$((UID_MIN-1)) -o -group users \) -print0 2>/dev/null)
(( nown )) || ok "no file under /etc, /usr or /boot belongs to a user account or can be changed by one"

# Private keys of certificates: whoever reads one can pose as this server. Servers read them as root before they drop
# their rights, so no other account needs access; group access (Debian's ssl-cert) is kept. Option KEY_PERM_FIX.
section "Private keys"
nkey=0
# A config often names a link, not the file (/etc/letsencrypt/live/x/privkey.pem -> archive/x/privkey1.pem).
declare -A KEY_LINKS=()
while IFS= read -r -d '' l; do
  f=$(readlink -f -- "$l") && [[ -f $f ]] && KEY_LINKS[$f]+="$l"$'\n'
done < <(find /etc -xdev -type l ! -path '/etc/ssl/certs/*' ! -path '/etc/rc?.d/*' ! -path '/etc/alternatives/*' ! -path '/etc/systemd/*' -print0 2>/dev/null)
key_config() { # key_other_config for the key and every link to it
  local n c
  while IFS= read -r n; do [[ -n $n ]] && c=$(key_other_config "$n" /etc) && [[ -n $c ]] && { echo "$c"; return 0; }; done <<<"$1"$'\n'"${KEY_LINKS[$1]:-}"
  return 1
}
key_mode() { # file-or-folder, bits (octal) nobody but owner/group may have
  local m; m=$(stat -c %a "$1"); (( 8#$m & 8#$2 )) || return 0
  nkey=$((nkey+1))
  if [[ -f $1 && $1 != */.ssh/* ]] && (( 8#$m & 8#004 )) && kc=$(key_config "$1"); then
    report "private key $1 is mode $m (every user can read it), but $kc uses it and that service may run as its own account: chgrp the key to that account's group, then chmod 640"; return 0
  fi
  if [[ ${KEY_PERM_FIX,,} == no ]]; then report "$1 is mode $m - a private key only root (and group ssl-cert) should read"
  else fix "chmod $3 $1 (was $m: $([[ -d $1 ]] && echo 'folder of private keys' || echo 'private key'))" chmod "$3" "$1"; fi
}
# The folder closes too (710, as Debian ships it), unless a service gets at a key in it as its own account: an open key a
# config names, or a key that belongs to that account. Then others may pass through it but not list it (711).
kc=""; dg=$(stat -c %G /etc/ssl/private 2>/dev/null)
while IFS= read -r -d '' f; do
  read -r o g m < <(stat -c '%U %G %a' "$f")
  if [[ $o != root || ( $g != root && $g != ssl-cert ) ]]; then kc="$f belongs to $o:$g"; break; fi
  [[ $g == ssl-cert && $dg != ssl-cert ]] && { kc="$f is for group ssl-cert, the folder is not"; break; }
  (( 8#$m & 4 )) && kc=$(key_config "$f") && { kc="$kc uses $f"; break; }
done < <(find /etc/ssl/private -xdev -type f -print0 2>/dev/null)
if [[ -d /etc/ssl/private && -z $kc ]]; then key_mode /etc/ssl/private 067 g-rw,o-rwx
elif [[ -d /etc/ssl/private ]]; then
  key_mode /etc/ssl/private 066 g-rw,o-rw
  (( 8#$(stat -c %a /etc/ssl/private) & 1 )) && report "/etc/ssl/private stays open to pass through: $kc, and that service may run as its own account - with its account in group ssl-cert, chmod 710 is possible"
fi
while IFS= read -r -d '' f; do is_protected_path "$f" || key_mode "$f" 037 g-wx,o-rwx; done < <(find /etc/ssl/private -xdev -type f -print0 2>/dev/null)
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  o=$(stat -c %u "$f"); m=$(stat -c %a "$f")
  [[ $f == /etc/exim4/* && $(stat -c %g "$f") == 0 ]] && o=exim   # exim reads its key as its own account, exim.key also when no setting names it
  # Programs known to open their key as root. Any other program may read it as its own account from settings outside
  # /etc, so its key is only reported.
  case $f in
    /etc/ssl/*|/etc/apache2/*|/etc/nginx/*|/etc/lighttpd/*|/etc/letsencrypt/*|/etc/postfix/*|/etc/dovecot/*|/etc/exim4/*|/etc/ldap/*|/etc/openvpn/*|/etc/ipsec.d/*|/etc/swanctl/*|/etc/strongswan*|/etc/stunnel/*|/etc/haproxy/*|/etc/cups/*)
      [[ $o == 0 ]] && { key_mode "$f" 037 g-wx,o-rwx; continue; } ;;
    *) is_pkg_file "$f" && continue ;;
  esac
  if (( 8#$m & 8#007 )); then nkey=$((nkey+1)); report "$f holds a private key other users can use ($(stat -c '%a %U:%G' "$f")) - chgrp it to the group of the program that reads it, then chmod 640"; fi
done < <(find /etc -xdev \( -path /etc/ssl/private -o -path /etc/ssh \) -prune -o -type f -size -64k -print0 2>/dev/null | xargs -0r grep -lsIZE -- '-----BEGIN .*PRIVATE KEY-----' | sort -zu)
for h in /root /home/* /home/.[!.]* "${OUT_HOMES[@]}"; do   # a user's own SSH keys: sshd ignores a .ssh others can write, ssh refuses a key others can read
  [[ -d $h/.ssh && ! -L $h/.ssh ]] || continue
  key_mode "$h/.ssh" 022 go-w
  for f in "$h"/.ssh/*; do [[ -f $f && ! -L $f ]] && head -c 200 "$f" 2>/dev/null | grep -q 'BEGIN .*PRIVATE KEY' && key_mode "$f" 077 go-rwx; done
done
(( nkey )) || ok "no private key is open to other users"

section "SUID / SGID programs outside the usual set"
# Programs that Debian 12, Ubuntu 22.04/24.04 and Mint 21 packages ship with the bit (SUID, or both), and those that ship
# with SGID only: SUID on one of the second list was added by hand.
USUAL=" /usr/bin/sudo /usr/bin/su /usr/bin/passwd /usr/bin/chsh /usr/bin/chfn /usr/bin/gpasswd /usr/bin/newgrp
 /usr/bin/mount /usr/bin/umount /usr/bin/fusermount /usr/bin/fusermount3 /usr/bin/pkexec
 /usr/bin/at /usr/bin/ntfs-3g /usr/bin/vmware-user-suid-wrapper
 /usr/sbin/pppd /usr/sbin/mount.nfs /usr/sbin/mount.cifs /usr/sbin/exim4 /usr/sbin/pam-tmpdir-helper
 /usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/lib/openssh/ssh-keysign /usr/lib/policykit-1/polkit-agent-helper-1
 /usr/lib/polkit-1/polkit-agent-helper-1 /usr/libexec/polkit-agent-helper-1 /usr/lib/eject/dmcrypt-get-device /usr/lib/snapd/snap-confine /usr/lib/xorg/Xorg.wrap
 /usr/lib/mysql/plugin/auth_pam_tool_dir/auth_pam_tool
 /usr/lib/chromium/chrome-sandbox /usr/sbin/mount.ecryptfs_private /usr/lib/chromium-browser/chrome-sandbox /opt/google/chrome/chrome-sandbox
 /usr/bin/newuidmap /usr/bin/newgidmap /usr/lib/apache2/suexec-pristine /usr/lib/apache2/suexec-custom /usr/lib/cockpit/cockpit-session /usr/libexec/cockpit-session
 /usr/lib/x86_64-linux-gnu/opensmtpd/mail.local /usr/bin/procmail /usr/bin/maildrop /usr/bin/lockmail /usr/bin/firejail /usr/lib/news/bin/innbind /usr/lib/news/bin/rnews /usr/bin/pmount /usr/bin/pumount
 /usr/lib/sm.bin/sendmail /usr/lib/sm.bin/mail.local /usr/libexec/sendmail/sendmail /usr/lib/dma/dma-mbox-create /usr/sbin/nullmailer-queue /usr/bin/mailq
 /usr/lib/qemu/qemu-bridge-helper /usr/libexec/spice-client-glib-usb-acl-helper /usr/lib/spice-gtk/spice-client-glib-usb-acl-helper
 /usr/lib/virtualbox/VBoxHeadless /usr/lib/virtualbox/VBoxNetAdpCtl /usr/lib/virtualbox/VBoxNetDHCP /usr/lib/virtualbox/VBoxNetNAT /usr/lib/virtualbox/VBoxSDL /usr/lib/virtualbox/VBoxVolInfo /usr/lib/virtualbox/VirtualBoxVM "
SGID_ONLY=" /usr/bin/chage /usr/bin/expiry /usr/bin/crontab /usr/bin/ssh-agent /usr/bin/wall /usr/bin/write /usr/bin/write.ul /usr/bin/bsd-write
 /usr/bin/dotlockfile /usr/bin/plocate /usr/bin/mlocate /usr/bin/dotlock.mailutils /usr/bin/mutt_dotlock /usr/bin/lockfile /usr/bin/mail-lock /usr/bin/mail-unlock /usr/bin/mail-touchlock
 /usr/sbin/unix_chkpwd /usr/sbin/pam_extrausers_chkpwd /usr/sbin/postdrop /usr/sbin/postqueue /usr/sbin/smtpctl /usr/sbin/dma /usr/sbin/ssmtp /usr/bin/screen
 /usr/lib/x86_64-linux-gnu/utempter/utempter /usr/libexec/camel-lock-helper-1.2 /usr/lib/evolution/camel-lock-helper-1.2
 /usr/lib/x2go/libx2go-server-db-sqlite3-wrapper /usr/bin/rnews /usr/lib/x86_64-linux-gnu/libexec/kf5/kio/kdesud "
USUAL=${USUAL//$'\n'/ }; SGID_ONLY=${SGID_ONLY//$'\n'/ }
is_tool() { # name of a shell or of a program that gives its user a shell or any file
  case $1 in bash|sh|dash|zsh|ksh*|csh|tcsh|fish|busybox|find|vim*|vi|ed|nano|less|more|python*|perl*|ruby*|php*|lua*|node|nodejs|awk|gawk|mawk|sed|cp|mv|ln|install|chmod|chown|\
    cat|head|tail|cut|base64|xxd|tar|zip|unzip|cpio|rsync|curl|wget|git|ssh|scp|nmap|nc|nc.*|ncat|netcat*|socat|env|nice|timeout|taskset|xargs|setpriv|unshare|nsenter|start-stop-daemon|\
    strace|gdb|make|tee|dd|openssl|systemctl|journalctl|docker) return 0 ;; esac; return 1
}
pkg_needed() { # package the README needs, or one of its parts (cockpit-ws of cockpit)
  local e; is_protected_pkg "$1" && return 0
  for e in "${REQUIRED_SERVICES[@]}"; do [[ $1 == "$(svc_key "$e")"-* ]] && return 0; done; return 1
}
pkg_same() { # FILE PACKAGE: the content is the package's (true when the package lists no checksum for it)
  local c want
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do
    want=$(cat /var/lib/dpkg/info/"$2".md5sums /var/lib/dpkg/info/"$2":*.md5sums 2>/dev/null | awk -v f="${c#/}" '{ h = $1; sub(/^[^ ]+ +/, "") } $0 == f { print h; exit }')
    [[ -n $want ]] && { [[ $(md5sum <"$1") == "$want "* ]]; return; }
  done; return 0
}
# suid_judge FILE MODE: what to do about the SUID/SGID bits in MODE: V = ok, strip, strip-suid or report; WHY says the reason.
suid_judge() {
  local f=$1 o usual=0
  o=$(pkg_owner "$f"); V=strip
  [[ $USUAL == *" $f "* || $SGID_ONLY == *" $f "* ]] && usual=1
  if (( usual )) && [[ -z $o ]] && (( ${#_DPKG_FILES[@]} )); then   # the path alone proves nothing: a shell can be copied there
    case $f in /usr/bin/sudo|/usr/bin/su|/usr/bin/passwd|/usr/bin/mount|/usr/bin/umount|/usr/bin/pkexec|/usr/bin/vmware-user-suid-wrapper) V=report; WHY="no package installed it: check that it is the real program"; return ;; esac
    WHY="at the path of a usual program, but from no package"; return
  fi
  if (( usual )); then
    if [[ $SGID_ONLY == *" $f "* ]] && (( 8#$2 & 8#4000 )); then V=strip-suid; WHY="it ships with SGID only"
    elif ! pkg_same "$f" "$o"; then V=report; WHY="its content is not what package $o installed; 100-persistence.sh puts it back"
    else V=ok; fi; return
  fi
  if is_tool "${f##*/}"; then WHY="a shell or tool with root rights"; return; fi
  if [[ -n $o && $o != sudo ]] && pkg_needed "$o"; then V=report; WHY="package $o is needed by the README and may ship it like this"; return; fi
  if [[ -n $o ]] && cat /var/lib/dpkg/info/"$o".postinst /var/lib/dpkg/info/"$o":*.postinst 2>/dev/null | grep -F -- "${f##*/}" | grep -Eq '(^|[^0-9])0?[246]7[0-7][0-7]([^0-9]|$)'; then V=report; WHY="package $o sets the bit itself"; return; fi
  WHY="not in the usual set, package: ${o:-none}"
}
# suid_strip FILE BITS: also drops a dpkg-statoverride that would bring the bit back when the package is upgraded.
suid_strip() {
  local c m want=8#6000; [[ $2 == u-s ]] && want=8#4000
  chmod "$2" "$1" || return 1
  command -v dpkg-statoverride >/dev/null || return 0
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do
    m=$(dpkg-statoverride --list "$c" 2>/dev/null | awk '{print $3; exit}')
    [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & want )) && { dpkg-statoverride --remove "$c" || return 1; }
  done; return 0
}
root_tree() { # FILE inside another system's files (a chroot, a container, a copy): prints that tree's top folder
  local d=${1%/*}
  while [[ -n $d ]]; do [[ -f $d/etc/passwd && -d $d/usr/bin && $(stat -c %u%u "$d" "$d/etc/passwd" 2>/dev/null) == $'00\n00' ]] && { echo "$d"; return 0; }; d=${d%/*}; done; return 1
}
pkg_cache_load   # pkg_owner runs in $(...) in this loop
declare -A TREES=()
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  t=$(root_tree "$f") && { TREES[$t]=$(( ${TREES[$t]:-0} + 1 )); continue; }
  m=$(stat -c %a "$f"); suid_judge "$f" "$m"
  [[ $V == ok ]] && continue
  [[ $f == /mnt/* || $f == /media/* ]] && V=report && WHY="on another disk; $WHY"
  bits=u-s,g-s; [[ $V == strip-suid ]] && bits=u-s
  if [[ $V == report || ${SUID_FIX,,} == no ]]; then report "unusual SUID/SGID: $f ($(stat -c '%A %U:%G' "$f")): $WHY - if it should not have it: chmod $bits $f"
  else fix "remove $([[ $bits == u-s ]] && echo SUID || echo SUID/SGID) from $f ($(stat -c %A "$f")): $WHY" suid_strip "$f" "$bits"; fi
done < <(find "${FSROOTS[@]}" -xdev "${OTHER_TREES[@]}" \( -perm -4000 -o -perm -2000 \) -type f -print0 2>/dev/null)
for t in "${!TREES[@]}"; do report "$t holds another system's files (a chroot or container) with ${TREES[$t]} SUID/SGID programs - left alone; delete the folder if nothing uses it"; done
# An override whose bit is not set now would set it at the next upgrade.
while read -r _ _ m f; do
  [[ $m =~ ^[0-7]+$ && -f $f ]] && (( 8#$m & 8#6000 )) && (( ! (8#$(stat -c %a "$f") & 8#6000) )) || continue
  suid_judge "$f" "$m"
  if [[ $V != strip* ]]; then continue
  elif [[ ${SUID_FIX,,} == no ]]; then report "dpkg-statoverride gives $f mode $m at the next upgrade: $WHY - dpkg-statoverride --remove $f"
  else fix "remove the dpkg-statoverride that gives $f mode $m at the next upgrade: $WHY" dpkg-statoverride --remove "$f"; fi
done < <(dpkg-statoverride --list 2>/dev/null)

section "File capabilities that can become root"
# ping keeps cap_net_raw. cap_setuid and the same class let any user become root, including on a packaged python;
# "=ep" or "all=ep" is every capability at once.
pkg_sets_cap() { # FILE PACKAGE CAPS: the package's own set-up gives the file these capabilities (netdata's plugins). ip's are off by default.
  local l c; [[ $2 != iproute2 ]] || return 1
  l=$(cat /var/lib/dpkg/info/"$2".postinst /var/lib/dpkg/info/"$2":*.postinst 2>/dev/null | grep -E '^[^#]*setcap[[:space:]]' | grep -F -- "$1"); [[ -n $l && $3 == *cap_* ]] || return 1
  for c in $(grep -oE 'cap_[a-z_]+' <<<"$3"); do grep -qw -- "$c" <<<"$l" || return 1; done
}
if command -v getcap >/dev/null 2>&1; then
  while IFS= read -r line; do
    cap_split "$line" || continue
    [[ " $CAPS" =~ \ (all)?[=+][ip]*[ep] || $CAPS =~ cap_(setuid|setgid|setfcap|sys_admin|sys_ptrace|sys_module|sys_rawio|dac_override|dac_read_search|chown|fowner|mknod) ]] || continue
    is_protected_path "$CAPF" || other_tree "$CAPF" || root_tree "$CAPF" >/dev/null && continue
    # snapd ships snap-confine with these capabilities instead of SUID. Without them no snap starts (Ubuntu's Firefox is
    # one); newuidmap and newgidmap (rootless containers) are the same on some releases.
    case $CAPF in /usr/lib/snapd/snap-confine|/usr/bin/newuidmap|/usr/bin/newgidmap) is_pkg_file "$CAPF" && continue ;; esac
    o=$(pkg_owner "$CAPF")
    if [[ -n $o ]] && ! is_tool "${CAPF##*/}" && pkg_needed "$o"; then report "file capability that can become root: $line - package $o is needed by the README and may ship it like this"; continue; fi
    if [[ -n $o ]] && pkg_sets_cap "$CAPF" "$o" "$CAPS"; then report "file capability that can become root: $line - package $o sets it itself; purge the package if the README does not need it"; continue; fi
    report "file capability that can become root: $line"
    [[ ${SUID_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove the file capability on $CAPF"
    elif forensics_gate "setcap -r $CAPF"; then fix "remove the file capability on $CAPF" setcap -r "$CAPF"; fi
  done < <(getcap -r /usr /bin /sbin /opt /home /etc /root /srv /tmp /var /boot /dev/shm "${FSROOTS[@]:1}" 2>/dev/null | sort -u)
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
# What a server hands out under /home must stay reachable for it: enabled web sites and the folders of config.conf.
SERVED=()
while IFS= read -r d; do SERVED+=("$d"); done < <(conf_web_roots)
for d in "$FTP_ROOT" "$FTP_ANON_ROOT" "${VSFTPD_USER_ROOTS[@]}" "${MINIDLNA_MEDIA_DIRS[@]}"; do
  u=""; [[ $d == *=/* ]] && u=${d%%=*} && d=${d#*=}; d=${d#[AVP]*,}; d=${d%/}
  if [[ -n $u ]]; then for k in "${!HOME_OF[@]}"; do [[ ${HOME_OF[$k]} == "$u" && ( $d == "$k" || $d == "$k"/* ) ]] && continue 2; done; fi   # vsftpd serves it as its owner
  [[ $d == /home/* ]] && SERVED+=("$d")
done
# A share of a required Samba below a person's home, and a unit that runs from one as another account (User=www-data).
if is_protected_service smbd; then
  while IFS= read -r d; do d=${d%/}; [[ $d == /home/* && -d $d && -z ${HOME_OF[$d]:-} ]] && SERVED+=("$d"); done < <(sed -nE 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*"?([^"]*[^"[:space:]])"?[[:space:]]*$/\1/p' /etc/samba/smb.conf 2>/dev/null)
fi
for f in /etc/systemd/system/*.service; do
  [[ -f $f ]] || continue; u=$(sed -nE 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$f" | tail -1)
  [[ -n $u && $u != root ]] && id -u -- "$u" >/dev/null 2>&1 || continue
  while IFS= read -r d; do
    d=${d%/}; [[ -e $d ]] || continue; h=${d#/home/}; h=/home/${h%%/*}
    # its own home, or one its group gets into: it needs no rights for others there
    for k in "${!HOME_OF[@]}"; do [[ ${HOME_OF[$k]} == "$u" && ( $d == "$k" || $d == "$k"/* ) ]] && continue 2; done
    id -nG -- "$u" | tr ' ' '\n' | grep -qxF -- "$(stat -c %G "$h")" || SERVED+=("$d")
  done < <(grep -E '^[[:space:]]*(WorkingDirectory|RootDirectory|Exec[A-Za-z]*)[[:space:]]*=' "$f" | grep -oE "/home/[^][:space:]\"';:,=]+" | sort -u)
done
for h in /home/*/public_html; do [[ -d $h && -e /etc/apache2/mods-enabled/userdir.load ]] && SERVED+=("$h"); done
home_use() { # what others need of FOLDER: "read" (it is served itself), "pass" (a served folder or someone's home is below), or nothing
  local d r=""
  for d in "${SERVED[@]}"; do [[ $d == "$1" ]] && { echo read; return; }; [[ $d == "$1"/* ]] && r=pass; done
  for d in "${!HOME_OF[@]}"; do [[ $d == "$1"/* && -d $d ]] && r=pass; done
  echo "$r"
}
mapfile -t HOMES < <({ for h in /home/* /home/.[!.]* "${!HOME_OF[@]}"; do [[ $h == /home/* && -d $h && ! -L $h ]] && echo "$h"; done; } | sort -u)
for h in "${HOMES[@]}"; do
  ww_keep "$h" && continue   # the README keeps it open
  u=${HOME_OF[$h]:-${h##*/}}; own=$(stat -c %U "$h"); m=$(stat -c %a "$h"); use=$(home_use "$h")
  uid=$(id -u -- "$u" 2>/dev/null)
  if [[ -n ${HOME_OF[$h]:-} || $own == UNKNOWN || ( -n $uid && $uid -ge $UID_MIN ) ]]; then   # a person's home, or one left behind by a deleted account
    [[ $own == "$u" || $own == root || $own == UNKNOWN ]] || report "$h is owned by $own"
    case $use in read) bad=022 ch=g-w,o-w ;; pass) bad=026 ch=g-w,o-rw ;; *) bad=027 ch=g-w,o-rwx ;; esac
  elif [[ $use == pass ]]; then bad=006 ch=o-rw
  else
    [[ $use != read ]] && (( 8#$m & 8#007 )) && report "$h (mode $m) is no account's home - others can get in: chmod o-rwx it unless the README shares it or a service serves it"
    continue
  fi
  (( 8#$m & 8#$bad )) || continue
  why=""; [[ -n $use ]] && why="; others may still $use$([[ $use == pass ]] && echo " through") it, a served folder or another home needs that"
  if [[ ${HOME_PERM_FIX,,} == no ]]; then report "$h is mode $m (others can get in; 750 or stricter expected$why)"
  elif ! is_apply; then would "chmod $ch $h (was $m$why)"
  else fix "chmod $ch $h (was $m$why)" chmod "$ch" "$h"; fi
done
for h in "${OUT_HOMES[@]}"; do
  m=$(stat -c %a "$h"); (( 8#$m & 8#027 )) && report "$h, the home of ${HOME_OF[$h]:-an account}, is mode $m (others can get in) - outside /home, so not changed: a service may use it; else chmod 750"
done
# A udev rule from no package that gives every user a device (MODE="0666" on the serial ports, a disk, /dev/mem)
# lets anyone read or drive it. The "other" bits come out of the MODE (0666 -> 0660; the GROUP the rule names keeps
# its access), then udev reloads its rules and applies them again to that subsystem. Option UDEV_MODE_FIX.
# A MODE like that can be the only way a service with its own user reaches its device (a UPS on USB, a serial line):
# when a process that is not root holds one of the nodes the rule matches, or a required service that is not running now
# (so nobody can see what it opens) has a user that is neither the node's owner nor in its group, the rule is only reported.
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
udev_rule_nodes() { # rule file: the device nodes in /dev its active lines with an open MODE can match
  local line k s pats p n d D=${CP_DEV:-/dev}   # CP_DEV: a test's stand-in for /dev
  while IFS= read -r line; do
    [[ $line =~ MODE[[:space:]]*:?=[[:space:]]*\"0?[0-7][0-7][1-7]\" ]] || continue
    k=$(grep -oE 'KERNEL[[:space:]]*==[[:space:]]*"[^"]+"' <<<"$line" | head -1 | sed -E 's/.*"([^"]+)"$/\1/')
    if [[ -n $k ]]; then
      IFS='|' read -ra pats <<<"$k"
      for n in /dev/* /dev/*/*; do
        [[ -c $n || -b $n ]] || continue
        for p in "${pats[@]}"; do [[ ${n##*/} == $p ]] && { echo "$n"; break; }; done
      done
    else
      s=$(grep -oE 'SUBSYSTEM[[:space:]]*==[[:space:]]*"[a-z0-9_-]+"' <<<"$line" | head -1 | sed -E 's/.*"([^"]+)"$/\1/')
      [[ -n $s ]] || continue
      # A USB device (a UPS) is a node under /dev/bus/usb; "usb" is a bus, not a class.
      [[ $s == usb ]] && for d in "$D"/bus/usb/*/*; do [[ -e $d ]] && echo "$d"; done
      for d in /sys/class/"$s"/*; do [[ -e /dev/${d##*/} ]] && echo "/dev/${d##*/}"; done
    fi
  done < <(grep -v '^[[:space:]]*#' "$1") | sort -u
}
udev_node_needs() { # node...: why taking the other bits out could cut off a service (one line each), nothing if none
  local fd t pid u n su g own grp P=${CP_PROC:-/proc}   # CP_PROC: a test's stand-in for /proc
  declare -A want=(); for n in "$@"; do want[$n]=1; done
  for fd in "$P"/[0-9]*/fd/*; do
    t=$(readlink "$fd" 2>/dev/null) || continue
    [[ -n ${want[$t]:-} ]] || continue
    pid=${fd#"$P"/}; pid=${pid%%/*}
    u=$(stat -c %U "$P/$pid" 2>/dev/null); [[ -z $u || $u == root ]] && continue
    echo "$t is held open by $(cat "$P/$pid/comm" 2>/dev/null) (pid $pid, user $u)"
  done | sort -u
  for su in "${REQUIRED_SERVICES[@]}"; do
    u=$(systemctl show -p User --value "$(svc_key "$su").service" 2>/dev/null)
    [[ -z $u || $u == root ]] && continue
    systemctl is-active --quiet "$(svc_key "$su").service" 2>/dev/null && continue   # it runs: what it holds was looked at above
    id "$u" >/dev/null 2>&1 || continue
    g=" $(id -nG "$u" 2>/dev/null) "
    for n in "$@"; do
      read -r own grp < <(stat -c '%U %G' "$n" 2>/dev/null) || continue
      [[ $own == "$u" || $g == *" $grp "* ]] && continue
      echo "the required service $su runs as $u, which is neither the owner nor in the group of $n"
    done
  done
}
n=0
for f in /etc/udev/rules.d/*.rules /lib/udev/rules.d/*.rules /usr/lib/udev/rules.d/*.rules; do
  [[ -f $f && ! -L $f ]] || continue
  is_pkg_file "$f" && continue
  is_protected_path "$f" && continue
  bad=$(grep -v '^[[:space:]]*#' "$f" | grep -E 'MODE[[:space:]]*:?=[[:space:]]*"0?[0-7][0-7][1-7]"' | head -3)
  [[ -n $bad ]] || continue
  n=$((n + 1))
  if [[ ${UDEV_MODE_FIX,,} == no ]]; then report "$f gives every user a device (other bits in MODE): $bad"; continue; fi
  mapfile -t nodes < <(udev_rule_nodes "$f")
  need=""; (( ${#nodes[@]} )) && need=$(udev_node_needs "${nodes[@]}")
  if [[ -n $need ]]; then
    report "$f gives every user a device, but a service may reach it only that way, so it is not changed: $bad; $(paste -sd ';' <<<"$need" | sed 's/;/; /g') - give the device the service's GROUP in the rule, then take the other bits out"
  else fix "$f: take the other bits out of MODE (every user could use the device): $bad" udev_mode_fix "$f"; fi
done
(( n == 0 )) && ok "no udev rule from a package-less file gives every user a device"

cp_done
