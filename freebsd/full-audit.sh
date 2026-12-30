#!/bin/sh
# FreeBSD keeps bash, sudo and python3 in /usr/local/bin, which a short PATH (PATH=/usr/bin:/bin) lacks: the next
# two lines are plain sh, so the script still starts there, and then go on in bash.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:$PATH; export PATH
{ [ -n "${BASH_VERSION:-}" ] && ! shopt -oq posix; } 2>/dev/null || exec bash "$0" "$@"
# freebsd/full-audit.sh - READ-ONLY, thorough audit of a FreeBSD 14/15 CyberPatriot-style image. Changes nothing.
# Takes 10-20 minutes: it reads every file on the local (ufs, zfs, tmpfs) filesystems once, checks package checksums, reads
# every log including the rotated and compressed ones, and compares /etc and the base directories with the stock
# release. It ends with a prioritised findings list (P1 likely scored or dangerous, P2 probably, P3 look at it).
# The only writes outside its own report and temp dir are caches of read-only tools: "pkg audit -F" refreshes
# /var/db/pkg/vuln.xml and "freebsd-update IDS" fetches release hashes into /var/db/freebsd-update. Neither changes
# a setting, a package or a file that is scored. Use --no-net to skip both. The "pkg check -s -a" answer is kept in
# /var/db/cp-linux/pkg-sums (root only) for the modules of the same boot.
# Usage: sudo ./full-audit.sh [--config FILE] [--no-net]
# Output: the terminal and /root/cp-full-audit-<time>.txt
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/lib/common.sh"
. "$HERE/lib/audit.sh"
. "$HERE/lib/persist.sh"
. "$HERE/lib/owned.sh"      # under_folder
. "$HERE/lib/services.sh"   # required_expand, from_inetd
. "$HERE/lib/kernel.sh"     # sysctl_boot_get, fwd_service
. "$HERE/lib/pf.sh"         # svc_ports, sshd_ports
. "$HERE/../lib/audit-steps.sh"   # the twelve steps of the hand check: README, organisation name, effective settings
. "$HERE/../lib/inventory.sh" 2>/dev/null || inv_group() { awk -F'\t' '{printf "  %3d  P%s  %s\n", ++i, $1, $2}' "$1"; }
NONET=0; args=()
for a in "$@"; do [[ $a == --no-net ]] && NONET=1 || args+=("$a"); done
CP_LOG=$CP_STATE_DIR/cp-full-audit-$(date +%Y%m%d-%H%M%S).txt
cp_init "AUDIT" --audit "${args[@]}"
MODE=audit   # never apply, whatever was passed
if [[ -f ${CP_CONFIG:-} && -f $HERE/config.conf.example ]] && cmp -s "$CP_CONFIG" "$HERE/config.conf.example"; then
  AUTHORIZED_ADMINS=(); AUTHORIZED_USERS=(); CURRENT_USER=""; SELF_USER=$INVOKER
  REQUIRED_SERVICES=(); REQUIRED_PACKAGES=()
  info "config.conf is still the example: accounts are listed, not judged against a README"
fi
T0=$(date +%s)
TMPD=$(mktemp -d "$CP_STATE_DIR/.cp-audit.XXXXXX"); : >"$TMPD/.t0"; trap 'rm -rf "$TMPD"' EXIT
# Every section is timed; a section that is skipped or fails says so here and again in the final summary.
SEC_T=$T0; SEC_N=""
# sec TITLE STEP: a section, and the step of the hand check (docs/hunt-checklist.md) it belongs to.
SEC_STEP=0
sec() { local now; now=$(date +%s); [[ -n $SEC_N ]] && printf '%s\t%s\n' "$SEC_N" $((now - SEC_T)) >>"$TMPD/times"; SEC_N=$1; SEC_T=$now
  SEC_STEP=${2:-0}; printf '%s\n' "$SEC_STEP" >>"$TMPD/stepsran"; section "$1${2:+ (step $2)}"; }
looked() { local i; for (( i = 0; i < ${1:-1}; i++ )); do printf '%s\n' "$SEC_STEP" >>"$TMPD/looked"; done; }
not_run() { local st=$1; shift; printf '%s\t%s\n' "$st" "$*" >>"$TMPD/notrun"; info "step $st NOT RUN: $*"; }
skipped() { printf '%s: %s\n' "${SEC_N%% *}" "$*" >>"$TMPD/skipped"; info "SKIPPED: $*"; }
failed() { printf '%s: %s\n' "${SEC_N%% *}" "$*" >>"$TMPD/failed"; report "SECTION FAILED: $*"; }
# Findings go to a file: many checks run inside pipelines (subshells), where a variable would be lost.
flag() { local p=$1 t; shift; t=${*//$'\t'/ }; printf '%s\t%s\n' "$p" "$t" >>"$TMPD/flags"; printf '%s\t%s\t%s\n' "$SEC_STEP" "$p" "$t" >>"$TMPD/steps"; report "[P$p] $t"; }   # a tab would cut the text off in the summary
line() { printf '%s\n' "$SEC_STEP" >>"$TMPD/looked"; printf '      %s\n' "$*" | tee -a "$CP_LOG"; }
show() { sed 's/^/      /' | tee -a "$CP_LOG"; }        # stdin -> indented, logged
fdate() { date -r "$1" '+%F %T' 2>/dev/null; }
is_admin() { in_list "$1" "${AUTHORIZED_ADMINS[@]}"; }
SUSP='((^|[^a-zA-Z0-9_.-])(nc|ncat|netcat|socat)([[:space:]]|$)|bash -i|sh -i|/dev/tcp/|/dev/udp/|python[0-9.]*[^|]*(socket|pty|subprocess)|perl -e|ruby -e|php -r|base64 (-d|--decode)|b64decode|(curl|wget|fetch) [^|]*\|[[:space:]]*(ba)?sh|mkfifo|chmod [0-7]*[4-7][0-7]{3} |chmod u?\+s|LD_PRELOAD|nohup .*&)'
SHELLY='^(nc|ncat|netcat|socat|sh|bash|csh|tcsh|ksh|ksh93|mksh|zsh|dash|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|lua[0-9.]*|tclsh[0-9.]*)$'
BADPORTS=" 23 513 514 512 1337 1524 2323 31337 4444 4445 5555 6666 6667 6697 7777 8888 9999 12345 54321 "
MGMTPORTS=" 161 162 199 4505 4506 5666 8140 9100 10050 10051 3389 5900 5901 5902 6000 6001 2049 111 "

info "host $(hostname)  time $(date '+%F %T %Z')  uname $(uname -srm)  os $OS_NAME  user ${INVOKER}"
line "freebsd-version: kernel $(freebsd-version -k 2>/dev/null)  running $(freebsd-version -r 2>/dev/null)  userland $(freebsd-version -u 2>/dev/null)"
line "uptime: $(uptime)"

# Required service -> TCP/UDP ports (for listeners and firewall rules): the ones 40-firewall.sh lets in.
required_expand
sshd_server; SSH_PORTS=$(sshd_ports "$(rc_get "${RC}_flags" 2>/dev/null)" 2>/dev/null)
# IP forwarding is meant to be on: 90-sysctl.sh leaves it
fwd_wanted() { [[ ${ALLOW_IP_FORWARD,,} == yes ]] || { [[ ${ALLOW_IP_FORWARD,,} != off ]] && fwd_service >/dev/null; }; }
port_list() { svc_ports "$1" | cut -d/ -f1 | awk '!s[$0]++'; }
REQ_PORTS=" "
for s in "${REQUIRED_SERVICES[@]}"; do for p in $(port_list "$s"); do REQ_PORTS+="$p "; done; [[ $(svc_key "$s") == dovecot ]] && REQ_PORTS+="110 143 995 "; done
for p in "${FW_ALLOW[@]}"; do REQ_PORTS+="${p%%/*} "; done
port_num() { # service name or number -> number (via /etc/services)
  [[ $1 =~ ^[0-9]+$ ]] && { echo "$1"; return; }
  awk -v n="$1" '$1==n {split($2,a,"/"); print a[1]; exit} {for(i=3;i<=NF;i++) if($i==n){split($2,a,"/"); print a[1]; exit}}' /etc/services 2>/dev/null
}

# ===================================================================================================================
sec "A1 The author window: when the install ended" 4
inst=0
for f in /var/log/bsdinstall_log /var/log/bsdinstall.log; do [[ -f $f ]] && { inst=$(file_mtime "$f"); line "bsdinstall log $f: $(fdate "$inst")"; break; }; done
b=$(stat -f %B / 2>/dev/null); [[ $b =~ ^[0-9]+$ ]] && (( b > 0 )) && line "root directory born $(fdate "$b")"
(( inst == 0 )) && [[ $b =~ ^[0-9]+$ ]] && (( b > 0 )) && inst=$b
BREF=$(base_ref_mtime); line "base system files dated $(fdate "${BREF:-0}") (/bin/freebsd-version)"
(( inst == 0 )) && inst=${BREF:-0}
# Packages installed in the setup burst end the "build"; the scenario author worked after that.
pkg query -a '%t' 2>/dev/null | sort -n >"$TMPD/pkgtimes"
npk=$(wc -l <"$TMPD/pkgtimes" | tr -d ' ')
SETUP_END=$inst
if (( npk > 0 )); then
  SETUP_END=$(awk -v n="$npk" 'NR==int(n*0.8)+0 || (n<5 && NR==n) {print; exit}' "$TMPD/pkgtimes"); SETUP_END=${SETUP_END:-$inst}
  line "$npk packages; 80% were installed by $(fdate "$SETUP_END") (the setup burst)"
fi
(( SETUP_END > inst )) || SETUP_END=$inst
info "install finished about $(fdate "$inst"); files changed after $(fdate $((inst + 3600))) are the author's or later"
PKGBASE=0; is_pkgbase && PKGBASE=1
line "base system from: $( ((PKGBASE)) && echo 'packages (pkgbase): base files are checked against the package database' || echo 'distribution sets: base files are checked by mtime, freebsd-update IDS and etcupdate')"

# ===================================================================================================================
sec "A2 Every file: one pass over the local filesystems (several minutes)" 5
mapfile -t FSES < <(mount -p 2>/dev/null | fs_split read)
(( ${#FSES[@]} )) || FSES=(/)
line "filesystems: ${FSES[*]}"
line "not read: /proc, /dev, /usr/src, /usr/obj, /usr/ports, /usr/lib/debug, the package and update caches in /var, and these mounts: $(mount -p 2>/dev/null | fs_split left | tr '\n' ' ')"
TAB=$'\t'
# %Lp alone leaves out the suid, sgid and sticky bits; they are in %Mp
FMT="%m$TAB%Mp%Lp$TAB%u$TAB%g$TAB%Su$TAB%Sg$TAB%Sf$TAB%z$TAB%HT$TAB%N"
for fs in "${FSES[@]}"; do
  find "$fs" -xdev \( -path /proc -o -path /dev -o -path /usr/src -o -path /usr/obj -o -path /usr/ports -o -path /var/db/freebsd-update \
      -o -path /var/cache/pkg -o -path /var/db/pkg -o -path /var/db/portsnap -o -path "$TMPD" -o -path "$CP_STATE_DIR/cp-backup" \
      -o -path /usr/lib/debug -o -path /var/db/etcupdate \) -prune -o \
      -exec stat -f "$FMT" {} + 2>/dev/null
done >"$TMPD/inv"
info "$(wc -l <"$TMPD/inv" | tr -d ' ') files and directories read"
[[ -s $TMPD/inv ]] || failed "find listed no files: the whole-disk pass found nothing to check"
inventory_classify <"$TMPD/inv" >"$TMPD/cls"
pkg_listed / >/dev/null 2>&1   # reads the package file list once, in this shell
(( _PKG_LOADED == 2 )) && failed "the package file list could not be read: files from no package are not named"
pkg_or_base() { pkg_listed "$1"; }   # base files count too when base came from distribution sets (lib/common.sh)
# Jails and other systems kept in a folder: their files are in no package of this one, thousands of them. Only what stands
# out there is judged: temp and hidden places, and a SUID bit this system's own copy does not have.
# A Linux base a package brought (/compat/linux) is none of them: its files are in the package list.
TREES=()
while IFS= read -r p; do pkg_listed "$p" || TREES+=("${p%/*/*}"); done < <(cut -f10- "$TMPD/inv" | grep -E '^/.+/(bin/freebsd-version|etc/debian_version|etc/redhat-release)$' | grep -vx /usr/bin/freebsd-version | sort -u)
in_tree() { local t; for t in "${TREES[@]}"; do [[ $1 == "$t"/* ]] && { INNER=${1#"$t"}; return 0; }; done; return 1; }   # sets INNER, the path inside
for t in "${TREES[@]}"; do flag 3 "another system (a jail?) is kept in $t: its programs are not judged one by one - look inside if the README does not name it"; done

# A PAM or name-service module is loaded by every sign-in or look-up, executable bit or not.
find /usr/lib /usr/local/lib /lib -maxdepth 2 -type f \( -name 'pam_*.so*' -o -name 'nss_*.so*' \) 2>/dev/null | while IFS= read -r f; do
  pkg_or_base "$f" || is_protected_path "$f" || flag 1 "a PAM or name-service module that no package installed (every sign-in or name look-up loads it): $f"
done
info "-- SUID / SGID files"
while IFS=$'\t' read -r cat p d; do
  is_protected_path "$p" && continue
  line "$cat $p ($d)"
  case $(basename "$p") in
    sh|bash|csh|tcsh|ksh*|zsh|dash|python*|perl*|ruby*|php*|lua*|node|find|vi|vim|nvi|ex|less|more|awk|nawk|gawk|sed|cp|mv|cat|tar|bsdtar|nmap|nc|ncat|socat|env|tee|dd|install|chmod|chown|xargs|script)
      flag 1 "$cat on a shell or tool: $p ($d) - root shell for anyone" ; continue ;;
  esac
  if pkg_or_base "$p"; then continue; fi
  if in_tree "$p" && [[ -u $INNER || -g $INNER ]]; then continue; fi
  case $p in /tmp/*|/var/tmp/*|/home/*|/root/*|/usr/home/*) flag 1 "$cat file in a user/temp directory: $p ($d)" ;;
             *) flag 1 "$cat file from no package and not base: $p ($d)" ;; esac
done < <(awk -F'\t' '$1=="suid"||$1=="sgid"' "$TMPD/cls")

info "-- world-writable files, and world-writable directories without the sticky bit"
awk -F'\t' '$1=="ww" {print $2 "\t" $3}' "$TMPD/cls" | while IFS=$'\t' read -r p d; do
  is_protected_path "$p" && continue
  case $p in /tmp/*|/var/tmp/*) flag 3 "world-writable file in temp: $p ($d)" ;;
             /etc/*|/usr/*|/boot/*|/bin/*|/sbin/*|/lib/*|/libexec/*|/root/*|/var/cron/*|/var/at/*) flag 1 "world-writable system file: $p ($d)" ;;
             *) flag 2 "world-writable file: $p ($d)" ;; esac
done
awk -F'\t' '$1=="wwdir" {print $2 "\t" $3}' "$TMPD/cls" | while IFS=$'\t' read -r p d; do
  is_protected_path "$p" && continue
  case $p in /etc*|/usr*|/boot*|/root*|/var/cron*|/var/at*|/bin*|/sbin*) flag 1 "world-writable system directory (no sticky bit): $p ($d)" ;;
             *) flag 2 "world-writable directory without the sticky bit: $p ($d)" ;; esac
done

info "-- files with no owner (top of each tree only)"
awk -F'\t' '$1=="unowned" {print $2 "\t" $3}' "$TMPD/cls" | sort | awk -F'\t' 'last=="" || index($1, last "/")!=1 {print; last=$1}' | head -60 |
  while IFS=$'\t' read -r p d; do flag 3 "no valid owner/group ($d): $p"; done

info "-- immutable / append-only flags (chflags schg, sappnd, uchg, uappnd)"
awk -F'\t' '$1=="flags" {print $2 "\t" $3}' "$TMPD/cls" | while IFS=$'\t' read -r p d; do
  is_protected_path "$p" && { line "protected: $p ($d)"; continue; }
  case $p in /var/empty|/.sujournal|/lib/librt.so*|/usr/lib/librt.so*|/lib/libc.so*|/lib/libcrypt.so*|/lib/libthr.so*|/libexec/ld-elf*.so*|/usr/lib/libc.so*|/sbin/init|/bin/rcp|/usr/bin/chpass|/usr/bin/login|/usr/bin/opie*|/usr/bin/passwd|/usr/bin/su|/usr/bin/crontab|/usr/bin/ypchpass|/usr/bin/chfn|/usr/bin/chsh|/usr/bin/ypchfn|/usr/bin/ypchsh|/usr/bin/yppasswd|/lib/libcrypt*|/usr/lib32/*|/libexec/ld-elf32*|/lib/libsys.so*|/usr/libexec/ld-elf*)
    line "stock flag: $p ($d)" ;;   # base installs these schg on purpose
  *) flag 1 "file locked with chflags ($d): $p - clear with chflags no${d%%,*} (securelevel must be <= 0)" ;;
  esac
done
sl=$(sysctl -n kern.securelevel 2>/dev/null); line "kern.securelevel = $sl"
[[ $sl =~ ^[0-9]+$ ]] && (( sl > 0 )) && flag 2 "kern.securelevel is $sl: schg/sappnd flags cannot be cleared until it is lowered (kern_securelevel in rc.conf, reboot)"

info "-- hidden files and directories in unusual places"
OKHIDDEN='^(\.cshrc|\.profile|\.shrc|\.login|\.login_conf|\.mail_aliases|\.mailrc|\.k5login|\.bashrc|\.bash_profile|\.bash_history|\.bash_logout|\.sh_history|\.history|\.lesshst|\.viminfo|\.config|\.local|\.cache|\.mozilla|\.thunderbird|\.gnupg|\.ssh|\.dbus|\.ICEauthority|\.Xauthority|\.xsession-errors.*|\.dmrc|\.gtkrc.*|\.themes|\.icons|\.fonts|\.pki|\.xinitrc|\.xsession|\.xprofile|\.Xdefaults|\.Xresources|\.wget-hsts|\.python_history|\.selected_editor|\.face|\.sudo_as_admin_successful|\.zshrc|\.zcompdump|\.vimrc|\.exrc|\.nexrc|\.rnd|\.snap|\.gitconfig|\.cups|\.pulse.*|\.esd_auth|\.Trash.*|\.vnc|\.npm|\.cargo|\.java|\.lldb|\.links|\.lynx.*|\.nanorc|\.netrc|\.forward|\.rhosts|\.shosts|\.hushlogin|\.sunlnk|\.keep|\.gitkeep|\.placeholder|\.snap|\.sujournal|\.history_ksh)$'
cut -f10- "$TMPD/inv" | grep -E '/\.[^/]+$' | grep -v '/\.cache/' | while IFS= read -r p; do
  n=$(basename "$p")
  case $p in /home/*/*/*|/usr/home/*/*/*|/root/*/*) continue ;; esac     # inside a dot dir already listed
  case $p in /usr/local/*|/usr/share/*|/usr/include/*|/usr/lib/*|/var/db/*|/var/run/*|/var/cache/*|/usr/tests/*|/var/lib/*|/usr/libdata/*) continue ;; esac
  case $p in /tmp/.X11-unix|/tmp/.XIM-unix|/tmp/.ICE-unix|/tmp/.font-unix|/tmp/.Test-unix) continue ;; esac   # X/ICE sockets
  [[ $p == /.snap || $p == /.sujournal || $p == */.snap || $p == */.sujournal || $p == /etc/.pwd.lock || $p == /etc/skel/* || $p == /usr/share/skel/* ]] && continue
  [[ $n =~ $OKHIDDEN ]] && [[ $p == /home/* || $p == /usr/home/* || $p == /root/* || $p == /.cshrc || $p == /.profile ]] && continue
  is_protected_path "$p" && continue
  case $p in /tmp/*|/var/tmp/*|/dev/*|/etc/*|/bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/boot/*|/lib/*|/libexec/*) flag 1 "hidden entry in a system or temp directory: $p" ;;
             /home/*|/usr/home/*|/root/*) flag 3 "unusual hidden entry in a home directory: $p" ;;
             *) flag 2 "hidden entry: $p" ;; esac
done

info "-- programs outside base and packages"
awk -F'\t' '$9=="Regular File" && ($2 ~ /[1357][0-7][0-7]$/ || $2 ~ /[0-7][1357][0-7]$/ || $2 ~ /[0-7][0-7][1357]$/) {p=$10; for(i=11;i<=NF;i++) p=p "\t" $i; print $1 "\t" p}' "$TMPD/inv" >"$TMPD/exec"
# With distribution sets the date tells: base files are no newer than the set. "cp -p" and "touch -r" fake that date, not
# the inode's change time, which must be no later than the end of the install or the last update of base.
CREF=$(stat -f %c /bin/freebsd-version 2>/dev/null); (( ${CREF:-0} > inst )) || CREF=$inst; CREF=$((CREF + 3600))
declare -A CT=()
while IFS=$'\t' read -r c p; do CT[$p]=$c; done < <(cut -f2- "$TMPD/exec" | tr '\n' '\0' | xargs -0 stat -f "%c$TAB%N" 2>/dev/null)
late_inode() { (( ! PKGBASE && ${CT[$1]:-0} > CREF )); }
while IFS=$'\t' read -r m p; do
  is_protected_path "$p" && continue
  [[ $p == "$CP_ROOT"/* ]] && continue      # these scripts
  if in_tree "$p"; then
    case $INNER in /tmp/*|/var/tmp/*|/dev/*|/var/run/*|*/.*) flag 1 "executable in a temp or hidden place of the system in ${p%"$INNER"}: $p ($(fdate "$m"))" ;; esac
    continue
  fi
  case $p in
    /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/libexec/*|/rescue/*|/lib/*|/usr/lib/*|/usr/lib32/*)
      [[ -n ${_PKG_FILES[$p]:-} ]] && continue
      if (( PKGBASE )); then pkg_listed "$p" || flag 1 "program in a base directory that no package (pkgbase) installed: $p ($(fdate "$m"))"
      elif (( m > ${BREF:-0} + 86400 )); then flag 2 "program in a base directory newer than the base system ($(fdate "$m")): $p - replaced or planted? (freebsd-update also does this)"
      elif late_inode "$p"; then flag 2 "program in a base directory with an old date that was put there or changed after the install ($(fdate "${CT[$p]}")): $p"; fi ;;
    /usr/local/*|/opt/*)
      pkg_listed "$p" && continue
      flag 2 "program from no package: $p ($(fdate "$m"))" ;;
    /tmp/*|/var/tmp/*|/dev/*|/var/run/*|/var/spool/*|/var/mail/*) flag 1 "executable in a temp/spool directory: $p ($(fdate "$m"))" ;;
    /home/*|/usr/home/*|/root/*)
      case $p in */.cache/*) flag 2 "executable in a cache folder: $p ($(fdate "$m"))"; continue ;; */.mozilla/*|*.desktop) continue ;; esac
      flag 3 "executable in a home directory: $p ($(fdate "$m"))" ;;
    /usr/games/*|/usr/local/games/*) pkg_listed "$p" || flag 2 "game or program from no package: $p" ;;
    *) # everywhere else: /etc, /boot, /usr/share, /var/db ... An edited file of the stock /etc is named in A3 and A7.
      pkg_listed "$p" && continue
      [[ -f $ETC_STOCK$p ]] && continue
      (( ! PKGBASE && m <= ${BREF:-0} + 86400 )) && ! late_inode "$p" && continue
      case $p in */.*|/var/*|/usr/share/*|/etc/*|/boot/*) flag 1 "program from no package where no program belongs: $p ($(fdate "$m"))" ;;
        *) flag 2 "program from no package: $p ($(fdate "$m"))" ;; esac ;;
  esac
done <"$TMPD/exec"

info "-- files changed after the install that no package owns (system paths all, of the rest the newest 80; full list in the log)"
awk -F'\t' -v t=$((inst + 3600)) '$1 > t && $9=="Regular File" {p=$10; for(i=11;i<=NF;i++) p=p "\t" $i; print $1 "\t" p}' "$TMPD/inv" | sort -n >"$TMPD/changed"
info "$(wc -l <"$TMPD/changed" | tr -d ' ') files changed after $(fdate $((inst + 3600)))"
# Package files are taken out with one join against the package file list (a per-file check took over 30 minutes
# when the desktop was installed after the base system).
pkg query -a '%Fp' 2>/dev/null >"$TMPD/pkgfiles" || (( _PKG_LOADED == 2 )) || skipped "pkg query failed: package files stand among the changed files below"
awk -F'\t' 'FILENAME==ARGV[1] { own[$0]=1; next } !(($2) in own)' "$TMPD/pkgfiles" "$TMPD/changed" >"$TMPD/changed-nopkg"
info "$(wc -l <"$TMPD/changed-nopkg" | tr -d ' ') of them belong to no package"
tail -r "$TMPD/changed-nopkg" | while IFS=$'\t' read -r m p; do
  case $p in /var/log/*|/var/db/*|/var/run/*|/var/tmp/*|/tmp/*|/var/mail/*|/var/spool/*|/var/cache/*|/var/backups/*|*/.cache/*|*/.local/share/*|*/.mozilla/*|*/.config/xfce4/*|*/.config/pulse/*|*/.xsession-errors*|*/.ICEauthority|*/.Xauthority|/boot/entropy|/var/db/entropy/*|/etc/pwd.db|/etc/spwd.db|/etc/login.conf.db|/etc/mail/*.db|/etc/aliases.db|/root/cp-*|/root/.cp-*) continue ;; esac
  is_protected_path "$p" && continue
  [[ $p == "$CP_ROOT"/* ]] && continue
  is_base_file "$p" && continue   # as new as the last update of base (freebsd-update)
  [[ $p == /usr/share/* ]] && (( ! PKGBASE && m <= ${BREF:-0} + 86400 )) && continue
  printf '%s\t%s\n' "$m" "$p"
done >"$TMPD/changed-f"
# The system paths are taken out before the list is cut, or 80 newer web files would hide them.
SYSRE=$'\t''/(etc|usr/local/etc|boot|root|opt|usr/bin|usr/sbin|bin|sbin|usr/lib|lib|usr/libexec|libexec|usr/share)/'
grep -E "$SYSRE" "$TMPD/changed-f" >"$TMPD/changed-sys"
grep -Ev "$SYSRE" "$TMPD/changed-f" >"$TMPD/changed-rest"
while IFS=$'\t' read -r m p; do flag 2 "changed after the install, from no package: $p ($(fdate "$m"))"; done <"$TMPD/changed-sys"
head -80 "$TMPD/changed-rest" >"$TMPD/changed-top"
while IFS=$'\t' read -r m p; do line "$(fdate "$m")  $p"; done <"$TMPD/changed-top"
k=$(wc -l <"$TMPD/changed-rest" | tr -d ' '); (( k > 80 )) && line "... and $((k - 80)) older ones, named in the log"
{ echo "---- every file changed after the install that no package owns"; cut -f2- "$TMPD/changed-nopkg"; } >>"$CP_LOG"
# The evidence itself: what those files say, and the rotated or compressed logs from the same window, so a question
# about one of them can be answered from this report (show_text in lib/common.sh).
info "-- what those files say (text under 64 KB, first 60 lines; 40 files, system paths first, then rotated and compressed logs)"
k=0
while IFS=$'\t' read -r m p; do
  (( k < 40 )) || break
  show_skip "$p" && continue
  out=$(show_text "$p" 60) && { printf '%s\n' "$out" | tee -a "$CP_LOG"; k=$((k+1)); }
done < <(head -40 "$TMPD/changed-sys"; cat "$TMPD/changed-top")
grep -E $'\t/var/log/[^\t]*(\\.[0-9]+|\\.(gz|bz2|xz|zst))$' "$TMPD/changed-nopkg" | tail -r | head -20 | while IFS=$'\t' read -r m p; do
  show_text "$p" 60 | tee -a "$CP_LOG"
done

info "-- media, archives, scripts and tools in user, web, temp and service directories (Hunt)"
MEDIA_RE='\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|ogv|opus|flv|webm|mpg|mpeg|3gp|aiff|mid|midi)$'
IMG_RE='\.(jpg|jpeg|png|gif|bmp|tif|tiff|webp|heic|psd)$'
ARCH_RE='\.(zip|tar|tgz|tbz|txz|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|7z|rar|pkg|txz|deb|rpm|iso|img|appimage|run|jar)$'
TOOL_RE='(^|/)(nc|ncat|netcat|socat|hydra|xhydra|john|hashcat|nmap|zenmap|masscan|nikto|sqlmap|aircrack|ettercap|wireshark|tshark|tcpdump|medusa|ophcrack|crack|metasploit|msfconsole|msfvenom|meterpreter|mimikatz|chisel|ngrok|rootkit|keylog|backdoor|revshell|reverse|payload|exploit|linpeas|pspy|lazagne)[^/]*$'
awk -F'\t' '$9=="Regular File" {p=$10; for(i=11;i<=NF;i++) p=p "\t" $i; print $8 "\t" p}' "$TMPD/inv" |
  grep -E $'\t(/home/|/usr/home/|/root/|/tmp/|/var/tmp/|/srv/|/opt/|/usr/local/www/|/var/ftp/|/var/www/|/usr/games/|/usr/local/games/|/mnt/|/media/)' >"$TMPD/userfiles"
while IFS=$'\t' read -r sz p; do
  lp=${p,,}
  is_protected_path "$p" && continue
  case $lp in */.local/share/icons/*|*/.icons/*|*/.themes/*|/usr/local/www/*/icons/*) continue ;;
    */.mozilla/*|*/.config/*|*/.cache/*) [[ $lp =~ $MEDIA_RE ]] || continue ;; esac
  if [[ $lp =~ $MEDIA_RE ]]; then
    if under_folder "$p" "${MEDIA_KEEP_PATHS[@]}"; then flag 3 "media in a kept path ($sz bytes): $p"; else flag 1 "media file ($sz bytes): $p"; fi
  elif [[ $lp =~ $ARCH_RE ]]; then flag 2 "archive/installer ($sz bytes): $p"
  elif [[ $lp =~ $TOOL_RE ]]; then flag 1 "file named like a hacking tool: $p"
  elif [[ $lp =~ \.(sh|py|pl|rb|php|lua|elf|bin|exe|ps1|bat)$ && ( $p == /home/* || $p == /usr/home/* || $p == /tmp/* || $p == /var/tmp/* || $p == /root/* ) ]]; then flag 3 "script/program file: $p"
  elif [[ $lp =~ $IMG_RE && $sz -gt 50000 && ( $p == */Pictures/* || $p == */Downloads/* || $p == */Desktop/* || $p == */Documents/* || $p == */Videos/* || $p == */Music/* ) ]]; then flag 3 "image ($sz bytes): $p"
  fi
done <"$TMPD/userfiles"
# Media anywhere else on the disk (/usr/share, /var/db ...) that no package brought.
awk -F'\t' 'FILENAME==ARGV[1] { own[$0]=1; next } $9=="Regular File" { p=$10; for(i=11;i<=NF;i++) p=p "\t" $i; if (!(p in own)) print $8 "\t" p }' "$TMPD/pkgfiles" "$TMPD/inv" |
  grep -Ev $'\t(/home/|/usr/home/|/root/|/tmp/|/var/tmp/|/srv/|/opt/|/usr/local/www/|/var/ftp/|/var/www/|/usr/games/|/usr/local/games/|/mnt/|/media/)' |
  grep -iE "$MEDIA_RE" | while IFS=$'\t' read -r sz p; do
    is_protected_path "$p" && continue
    pkg_listed "$p" && continue      # the list above can be empty when pkg is busy
    if under_folder "$p" "${MEDIA_KEEP_PATHS[@]}"; then flag 3 "media in a kept path ($sz bytes): $p"; else flag 1 "media file ($sz bytes): $p"; fi
  done
info "-- disguised files (content says audio/video/archive/executable, the name does not)"
if command -v file >/dev/null; then
  awk -F'\t' '$1 > 20000 {print $2}' "$TMPD/userfiles" | grep -viE "$MEDIA_RE|$ARCH_RE|$IMG_RE|/\.mozilla/|/\.cache/|/\.config/|\.(so|so\.[0-9.]+|pdf|odt|docx|xlsx|pptx|ttf|otf|woff2?|sqlite|db|json|svg|ico|gz|bz2|xz|zst|whl|pyc)$" |
    while IFS= read -r p; do
      mt=$(file -b --mime-type "$p" 2>/dev/null)
      case $mt in
        audio/*|video/*) flag 1 "media content under another name ($mt): $p" ;;
        application/zip|application/x-7z-compressed|application/x-rar*|application/x-tar|application/gzip|application/x-xz|application/x-bzip2) flag 2 "archive content under another name ($mt): $p" ;;
        application/x-executable|application/x-pie-executable|application/x-sharedlib) [[ $p == /home/* || $p == /usr/home/* || $p == /tmp/* || $p == /var/tmp/* ]] && flag 2 "ELF program under a data-like name ($mt): $p" ;;
      esac
    done
fi
info "-- files that look like they hold passwords"
# Regular files only, under 2 MB: grep -r opens FIFOs too and blocked on one in a round for over 40 minutes.
find /usr/home /home /root /srv /usr/local/www /opt /tmp /var/tmp \( -name .cache -o -name .mozilla -o -name .config -o -name .local \) -prune -o \
    -type f -size -2M ! -name '*.js' ! -name '*.css' ! -name '*.php' ! -name '*.html' -print0 2>/dev/null |
  xargs -0 grep -lIiE '(password|passwd|pwd|secret|api[_-]?key)[[:space:]]*[:=][[:space:]]*[^[:space:]]{4,}' 2>/dev/null | sort -u |
  while IFS= read -r f; do is_protected_path "$f" || flag 2 "file with what looks like a password: $f"; done

# ===================================================================================================================
sec "A3 /etc and the base system against the stock release" 4
KEYETC='^/etc/(pam\.d/|ssh/|login\.conf$|login\.access$|crontab$|profile$|csh\.|shells$|hosts$|hosts\.allow$|sysctl\.conf$|periodic\.conf$|newsyslog\.conf$|syslog\.conf$|inetd\.conf$|ttys$|auth\.conf$|rc\.conf$|rc$|rc\.subr$|rc\.d/|defaults/|libmap\.conf$|nsswitch\.conf$|ftpusers$|sudoers|group$|devfs\.rules$|fstab$|pf\.conf$|ipfw|mail/aliases$|aliases$|periodic/)'
if [[ -d /var/db/etcupdate/current/etc ]]; then
  info "-- /etc compared with the stock copy in /var/db/etcupdate/current"
  (cd /var/db/etcupdate/current && find . -type f) | sed 's|^\.||' | sort >"$TMPD/stocketc"
  while IFS= read -r rel; do
    cur=$rel; stock=/var/db/etcupdate/current$rel
    if [[ ! -e $cur ]]; then
      # A clean install has it: a deleted /etc/ftpusers lets root use FTP, a deleted pam.d file falls back to "other".
      if [[ $cur =~ $KEYETC && $cur != /etc/rc.d/* && $cur != /etc/defaults/* ]]; then flag 2 "a stock file that a clean install has is gone: $cur"
      else line "missing from the system (stock has it): $cur"; fi
      continue
    fi
    cmp -s "$stock" "$cur" && continue
    printf '%s\n' "$cur" >>"$TMPD/stockchanged"   # step 3 reads it: a base file that differs from stock
    case $cur in
      /etc/master.passwd|/etc/group|/etc/passwd) line "accounts file differs from stock (see the accounts section): $cur"; continue ;;
      /etc/motd*|/etc/mail/aliases|/etc/localtime) line "differs: $cur"; continue ;;
    esac
    if [[ $cur =~ $KEYETC ]]; then flag 1 "security-relevant file in /etc differs from stock: $cur"
    else flag 3 "differs from stock: $cur"; fi
    { echo "---- diff stock -> current: $cur"; diff -u "$stock" "$cur" | sed -n '3,60p'; } >>"$CP_LOG"
  done <"$TMPD/stocketc"
  # files in /etc that the stock tree does not have and no package installed
  find /etc -type f 2>/dev/null | sort | comm -13 "$TMPD/stocketc" - | while IFS= read -r f; do
    case $f in /etc/pwd.db|/etc/spwd.db|/etc/passwd|/etc/login.conf.db|/etc/rc.conf|/etc/rc.conf.local|/etc/fstab|/etc/hostid|/etc/resolv.conf|/etc/resolvconf.conf|/etc/ssh/ssh_host_*|/etc/localtime|/etc/wall_cmos_clock|/etc/mail/*.db|/etc/mail/*.cf|/etc/aliases.db|/etc/zfs/*|/etc/dumpdates|/etc/machine-id|/etc/.pwd.lock|/etc/periodic.conf|/etc/sysctl.conf|/etc/motd*|/etc/random-seed|/etc/entropy|/etc/installed_*|/etc/X11/*|/etc/pkg/*|/etc/rc.conf.d/*) ;;
      *) pkg_listed "$f" && continue; is_protected_path "$f" && continue
         if [[ $f =~ $KEYETC ]]; then flag 1 "file in /etc that is not stock and from no package: $f"; else flag 3 "file in /etc that is not stock: $f"; fi ;;
    esac
  done
else
  skipped "/var/db/etcupdate/current is missing: /etc is not compared with the stock files$( ((PKGBASE)) && echo ' (only by package checksum, in A4)')"
fi
info "-- directory modes and owners against /etc/mtree (read-only: mtree without -u/-U)"
for spec in "/:BSD.root.dist" "/usr:BSD.usr.dist" "/var:BSD.var.dist" "/usr/local:BSD.local.dist"; do
  root=${spec%%:*}; f=/etc/mtree/${spec#*:}; [[ -f $f ]] || f=/usr/local/etc/mtree/${spec#*:}; [[ -f $f ]] || continue
  mtree -e -p "$root" -f "$f" 2>&1 | mtree_parse "$root" | while IFS=$'\t' read -r p d; do
    case $d in *permissions*|*uid*|*gid*|*user*|*group*|*flags*|*mode*|*type*) ;; *) continue ;; esac
    case $p in /tmp|/var/tmp|/var/mail|/var/run/*) ;; esac
    is_protected_path "$p" && continue
    flag 2 "directory differs from the mtree spec: $p: $d"
  done
done
if (( ! PKGBASE && ! NONET )) && command -v freebsd-update >/dev/null; then
  if nc -z -w 5 update.FreeBSD.org 80 >/dev/null 2>&1; then
    info "-- freebsd-update IDS: every base file against the release's SHA256 hashes (up to 15 minutes)"
    PAGER=cat freebsd-update --not-running-from-cron IDS </dev/null >"$TMPD/ids" 2>&1
    { echo "---- freebsd-update IDS"; grep ', but should' "$TMPD/ids"; } >>"$CP_LOG"
    ids_parse <"$TMPD/ids" | while IFS=$'\t' read -r p w; do
      case $p in /etc/*|/var/*|/root/*|/.cshrc|/.profile|/boot/loader.conf|/boot/device.hints|/usr/share/zoneinfo/*|/boot/kernel/linker.hints|/usr/share/locale/*) line "IDS: $p ($w)"; continue ;; esac
      is_protected_path "$p" && continue
      [[ $w == suid ]] || printf '%s\n' "$p" >>"$TMPD/stockchanged"
      case $w in suid) flag 1 "base file has a SUID/SGID bit the release does not give it: $p" ;;
                 hash|type|link) flag 1 "base file differs from the release ($w): $p - replaced program?" ;;
                 *) flag 2 "base file $w differs from the release: $p" ;; esac
    done
    grep -q ', but should' "$TMPD/ids" || line "IDS: $(tail -3 "$TMPD/ids" | tr '\n' ' ')"
  else skipped "update.FreeBSD.org is not reachable: freebsd-update IDS not run"; fi
elif (( NONET )); then skipped "--no-net: freebsd-update IDS not run"
fi

# ===================================================================================================================
sec "A4 Packages" 5
pkg query -a "%t$TAB%n$TAB%v$TAB%o$TAB%a$TAB%c" 2>/dev/null | sort -n >"$TMPD/pkgs"
BADORIG='^(games|security|net-p2p|net-im|irc)/'
BADPKG='(^|-)(hydra|john|hashcat|nmap|zenmap|masscan|nikto|sqlmap|aircrack-ng|ettercap|wireshark|tshark|medusa|ophcrack|kismet|dsniff|netcat|ncat|socat|metasploit|beef|burpsuite|dirb|gobuster|wfuzz|hping[0-9]*|fcrackzip|pdfcrack|crunch|cewl|reaver|bettercap|responder|tcpflow|ngrep|proxychains.*|tor|torsocks|i2p|transmission.*|qbittorrent|deluge|rtorrent|ktorrent|amule|nicotine.*|x11vnc|tightvnc|tigervnc.*|xrdp|telnetd|inetutils|freeciv.*|wesnoth|nethack.*|supertux.*|xmahjongg|gnome-games|kdegames.*|.*-games|minetest.*|0ad|openarena|xonotic|teeworlds|frozen-bubble|neverball)$'
BADDESC='game|cheat|crack|brute|password (cracker|recovery|audit)|sniff|packet capture|keylog|exploit|penetration|wireless (attack|audit)|wordlist|torrent|p2p|peer-to-peer|remote desktop|vnc|proxy|tunnel|anonymi|backdoor|netcat|reverse shell|scanner'
while IFS=$'\t' read -r t n v o a c; do
  line "$(fdate "$t")  $n-$v  $o  $( ((a)) && echo auto || echo manual)  $c"
  is_protected_pkg "$n" && continue
  late=0; (( t > SETUP_END + 3600 )) && late=1
  # security/ holds libraries every desktop pulls in (gnutls, gnupg, nss, p11-kit ...): it and a description match only
  # count for a package installed by hand or after setup; an automatic dependency counts only by a tool's name.
  bad=0
  if [[ $n =~ ^(sudo|doas|ca_root_nss|openssh-portable|gnupg|pinentry(-[a-z0-9]+)?|clamav|keepassxc|py[0-9]+-certifi)$ ]]; then bad=0
  elif [[ $n =~ $BADPKG || $o =~ ^(games|net-p2p|net-im|irc)/ ]]; then bad=1
  elif (( !a || late )) && { [[ $o =~ $BADORIG ]] || grep -Eqi "$BADDESC" <<<"$c"; }; then bad=1
  elif [[ $o == base/* ]] && grep -Eqi "$BADDESC" <<<"$c"; then bad=1; fi
  if (( bad )); then flag 1 "prohibited-looking package $n-$v ($o): $c$( ((late)) && echo ' [installed after setup]')"
  elif (( late && ! a )); then flag 2 "installed by hand after setup ($(fdate "$t")): $n-$v ($o) - $c"
  elif (( late )); then flag 3 "dependency installed after setup: $n-$v ($o)"; fi
done <"$TMPD/pkgs"
info "pkg history in /var/log/messages (rotations included):"
for f in $(log_family /var/log messages); do logcat "$f"; done | grep -E 'pkg(-static)?\[[0-9]+\]: .*(installed|deinstalled|upgraded|reinstalled)' | tail -n 60 | show
pkg_changed() { grep -qsxF -- "$1" "$TMPD/pkgchanged"; }
info "-- pkg check -s -a: package files that no longer match their checksum"
pkg_sums_load   # made once per boot and package database (lib/pkgsums.sh), shared with the modules
grep -iE 'checksum mismatch|missing file' <<<"$PKG_SUMS" | while IFS= read -r l; do
  p=$(grep -oE '/[^ ]+' <<<"$l" | head -1)
  is_protected_path "$p" && continue
  printf '%s\n' "$p" >>"$TMPD/pkgchanged"
  if [[ $p == /etc/* ]]; then   # base from packages: the only comparison with the stock file
    case $p in /etc/master.passwd|/etc/passwd|/etc/group|/etc/pwd.db|/etc/spwd.db|/etc/motd*|/etc/mail/aliases) line "differs: $l"; continue ;; esac
    if [[ $p =~ $KEYETC ]]; then flag 1 "security-relevant file in /etc differs from its package: $p"; show_text "$p" 60 | tee -a "$CP_LOG"
    else flag 2 "file in /etc differs from its package: $p"; fi
    continue
  fi
  case $p in */bin/*|*/sbin/*|*/lib/*.so*|*/libexec/*|/usr/local/etc/rc.d/*|*/pam_*) flag 1 "packaged program or library was changed: $l" ;;
             /usr/local/etc/*) flag 2 "packaged config differs: $l" ;;
             *) flag 3 "$l" ;; esac
done
if (( ! NONET )); then
  info "-- pkg audit -F: installed packages with known vulnerabilities (refreshes /var/db/pkg/vuln.xml only)"
  timeout 180 pkg audit -F -q 2>/dev/null | sort -u | while read -r p; do [[ -n $p ]] && flag 3 "package with a known vulnerability: $p (pkg upgrade)"; done
fi
info "-- package repositories"
for f in /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf /usr/local/etc/pkg.conf; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|$f: |" | show
  grep -Eqi 'enabled:[[:space:]]*(no|false)' "$f" && flag 2 "$f disables a package repository"
  grep -Eqi 'signature_type:[[:space:]]*"?none' "$f" && flag 1 "$f switches off package signature checks"
  grep -Eoi 'url:[[:space:]]*"?[a-z+]+://[^"/ ]+' "$f" | grep -viE 'freebsd\.org|\$\{?ABI|pkg\.FreeBSD' | while read -r u; do flag 2 "unofficial package repository in $f: $u"; done
done

# ===================================================================================================================
sec "A5 Logs: every file under /var/log, rotations and compressed copies included" 2
find /var/log -type f 2>/dev/null | sort | while IFS= read -r f; do line "$(stat -f '%z bytes  %Sm' "$f")  $f"; done
AUTH=$TMPD/auth; for f in $(log_family /var/log auth.log); do logcat "$f"; done >"$AUTH"
MSGS=$TMPD/messages; for f in $(log_family /var/log messages); do logcat "$f"; done >"$MSGS"
info "-- failed logins by source address"
failed_login_ips <"$AUTH" | head -20 | while read -r c ip; do line "$c failed from $ip"; (( c >= 5 )) && flag 3 "$c failed logins from $ip (brute force?)"; done
grep -E 'Failed|Invalid user|Authentication error|LOGIN FAILURE|BAD SU' "$AUTH" | tail -n 30 | show
info "-- accepted SSH logins"
accepted_logins <"$AUTH" | tail -n 30 | show
accepted_logins <"$AUTH" | grep -oE 'for [^ ]+ from' | awk '{print $2}' | sort -u | while read -r u; do
  have_userlists && ! is_authorized "$u" && [[ $u != root ]] && flag 2 "SSH login by an account not in the README: $u"
  [[ $u == root ]] && flag 2 "root logged in over SSH"
done
info "-- sudo, doas and su"
grep -E 'sudo(\[[0-9]+\])?: |doas(\[[0-9]+\])?: |su(\[[0-9]+\])?: ' "$AUTH" "$MSGS" 2>/dev/null | cut -d: -f2- | tail -n 60 | show
grep -hE 'sudo(\[[0-9]+\])?: +[a-z_][a-z0-9_.-]* : .*COMMAND=' "$AUTH" "$MSGS" 2>/dev/null | sed -E 's/.*sudo(\[[0-9]+\])?: +([^ ]+) : .*COMMAND=(.*)/\2\t\3/' | sort -u | while IFS=$'\t' read -r u c; do
  have_userlists && ! is_admin "$u" && ! is_self "$u" && flag 2 "sudo used by non-administrator $u: $c"
  grep -Eq "$SUSP|chflags|kldload|pw (user|group)|/tmp/" <<<"$c" && flag 2 "sudo by $u ran: $c"
done
grep -hE 'doas(\[[0-9]+\])?: ' "$AUTH" "$MSGS" 2>/dev/null | grep -oE '[a-z_][a-z0-9_.-]* ran command .*' | sort -u | while read -r u _ _ c; do
  have_userlists && ! is_admin "$u" && ! is_self "$u" && flag 2 "doas used by non-administrator $u: $c"
done
grep -hE 'su(\[[0-9]+\])?: ' "$AUTH" "$MSGS" 2>/dev/null | grep -E 'to root' | grep -v BAD | grep -oE '[a-z_][a-z0-9_.-]* to root' | sort -u | while read -r u _ _; do
  have_userlists && ! is_admin "$u" && ! is_self "$u" && flag 2 "$u became root with su"
done
info "-- user management and other notable lines in messages/auth"
grep -hE 'pw\[[0-9]+\]|useradd|userdel|usermod|groupmod|kldload|kernel: .*(Promiscuous|promiscuous)|ipfw: |pf: |segfault|signal 11|killed|core dumped|Bluefire|bluefire' "$MSGS" "$AUTH" 2>/dev/null | tail -n 60 | show
grep -hiE 'promiscuous mode enabled' "$MSGS" 2>/dev/null | tail -3 | while IFS= read -r l; do flag 2 "an interface went promiscuous (sniffer?): $l"; done
# pw(8) writes every account change to /var/log/userlog: short, so all of it.
for b in userlog adduser; do for f in $(log_family /var/log "$b"); do logcat "$f"; done; done >"$TMPD/l"
[[ -s $TMPD/l ]] && { info "-- /var/log/userlog, adduser (account changes)"; tail -n 200 "$TMPD/l" | show; }
for b in security cron maillog xferlog daemon.log debug.log ppp.log; do
  fams=$(log_family /var/log "$b"); [[ -n $fams ]] || continue
  info "-- /var/log/$b (last lines)"
  for f in $fams; do logcat "$f"; done >"$TMPD/l"
  case $b in
    cron) grep -E 'CMD' "$TMPD/l" | sed -E 's/.*\(([^)]+)\) CMD \((.*)\)$/\1\t\2/' | sort | uniq -c | sort -rn | head -40 | show
          grep -E 'CMD' "$TMPD/l" | grep -E "$SUSP" | sort -u | tail -5 | while IFS= read -r l; do flag 1 "cron ran: $l"; done ;;
    xferlog) tail -n 30 "$TMPD/l" | show ;;
    *) tail -n 25 "$TMPD/l" | show ;;
  esac
done
# Web, FTP and file servers: the last lines, and the web requests that look like an attack or a web shell.
while IFS= read -r b; do
  for f in $(log_family "${b%/*}" "${b##*/}"); do logcat "$f"; done >"$TMPD/l"
  [[ -s $TMPD/l ]] || continue
  info "-- $b (last lines, rotations included)"; tail -n 25 "$TMPD/l" | cut -c1-300 | show
  case ${b##*/} in *access*|*request*) ;; *) continue ;; esac
  web_attacks <"$TMPD/l" >"$TMPD/lw"; [[ -s $TMPD/lw ]] || continue
  k=$(wc -l <"$TMPD/lw" | tr -d ' ')
  info "-- $b: $k request(s) that look like an attack or a web shell (last 40)"; tail -n 40 "$TMPD/lw" | cut -c1-300 | show
  flag 2 "$k web request(s) that look like an attack or a web shell in $b, from: $(awk '{print $1}' "$TMPD/lw" | sort | uniq -c | sort -rn | head -5 | awk '{printf "%s (%s) ", $2, $1}')"
done < <(for f in /var/log/httpd-*.log /var/log/httpd/*log /var/log/nginx*.log /var/log/nginx/*.log /var/log/lighttpd/*.log /var/log/vsftpd.log /var/log/proftpd*.log /var/log/proftpd/*.log /var/log/pureftpd.log /var/log/samba4/log.smbd /var/log/samba4/log.nmbd; do [[ -f $f ]] && echo "$f"; done)
info "-- logins (utx): last, rotated utx logs, lastlogin"
for f in /var/log/utx.log /var/log/utx.log.[0-9]*; do
  [[ -f $f ]] || continue
  case $f in *.gz|*.bz2|*.xz|*.zst) logcat "$f" >"$TMPD/utx"; last -f "$TMPD/utx" 2>/dev/null | head -40 | sed "s|^|$f: |" | show ;;
             *) last -f "$f" 2>/dev/null | head -40 | sed "s|^|$f: |" | show ;; esac
done
lastlogin 2>/dev/null | show
who 2>/dev/null | sed 's/^/logged in now: /' | show
info "-- the last periodic security run output (mailed to root)"
for mb in /var/mail/root /var/mail/toor; do
  [[ -s $mb ]] || continue
  awk '/^From /{n++} {print n "\t" $0}' "$mb" >"$TMPD/mbox"
  last=$(grep -E $'\tSubject: .*security run output' "$TMPD/mbox" | tail -1 | cut -f1)
  [[ -n $last ]] && awk -F'\t' -v n="$last" '$1==n {sub(/^[0-9]+\t/, ""); print}' "$TMPD/mbox" | sed -n '1,160p' | show
done
info "-- mailboxes"
for mb in /var/mail/*; do
  [[ -s $mb && -f $mb ]] || continue
  line "$mb: $(stat -f '%Su  %z bytes  %Sm' "$mb")"
  grep -E '^(From|Subject): ' "$mb" | tail -n 20 | cut -c1-200 | sed 's/^/  /' | show
  case $mb in /var/mail/root|/var/mail/toor) continue ;; esac   # root's reports are above
  (( $(wc -c <"$mb") <= 16384 )) && show_text "$mb" 200 | tee -a "$CP_LOG"
done
for k in daily_output weekly_output monthly_output daily_status_security_output; do
  v=$(periodic_get "$k" 2>/dev/null); [[ $v == /* && -f $v ]] && { info "-- $k file $v (last 60 lines)"; tail -n 60 "$v" | show; }
done

# ===================================================================================================================
sec "A6 Accounts, groups, sudoers, doas" 11
have_userlists || info "AUTHORIZED_ADMINS / AUTHORIZED_USERS are empty in the config: accounts are listed, not judged"
while IFS=: read -r u h uid gid cls chg exp gecos home shell; do
  [[ -z $u || $u == \#* ]] && continue
  st=set; [[ -z $h ]] && st=EMPTY; hash_locked "$h" && st=locked; [[ $h == '*LOCKED*'* ]] && st="LOCKED($(hash_usable "${h#\*LOCKED\*}" && echo had-password || echo -))"
  line "$u uid=$uid gid=$gid class=${cls:--} change=$([[ $chg != 0 && -n $chg ]] && fdate "$chg" || echo never) expire=$([[ $exp != 0 && -n $exp ]] && fdate "$exp" || echo never) home=$home shell=${shell:-/bin/sh} password=$st"
  real=0; [[ -z $shell || $(grep -cxF "$shell" /etc/shells 2>/dev/null) -gt 0 ]] && real=1
  if (( uid == 0 )); then
    if [[ $u == root ]]; then [[ -z $h ]] && flag 1 "root has an EMPTY password"
    elif [[ $u == toor ]]; then hash_usable "$h" && flag 1 "toor (UID 0) has a usable password - it is stock with '*'"; [[ -z $h ]] && flag 1 "toor (UID 0) has an EMPTY password"
    else flag 1 "extra UID 0 account: $u (password $st)"; fi
    continue
  fi
  [[ -z $h ]] && (( uid >= UID_MIN || real )) && flag 1 "$u has an EMPTY password"
  (( uid >= UID_MIN && uid < 60000 && ! real )) && [[ -f /etc/shells && $shell != */nologin && $shell != */false ]] && flag 2 "$u signs in with $shell, which /etc/shells does not list as a shell"
  [[ -n $cls && $cls != default && $cls != standard && $cls != xuser && $cls != staff && $cls != daemon && $cls != russian ]] && flag 3 "$u has login class $cls (read /etc/login.conf for it)"
  [[ $u == "$SELF_USER" ]] && continue
  if (( uid >= UID_MIN && uid < 60000 )); then
    have_userlists && ! is_authorized "$u" && flag 1 "account not in the README: $u (uid $uid)"
  elif (( uid > 0 && uid < UID_MIN )); then
    if hash_usable "$h" || [[ $home == /home/* || $home == /usr/home/* ]] || { (( real )) && [[ -n $shell ]]; }; then
      if have_userlists && ! is_authorized "$u"; then flag 1 "HIDDEN account $u (uid $uid, shell ${shell:-sh}, home $home, password $st)"
      else flag 2 "system-UID account with a login shell, password or /home: $u (uid $uid)"; fi
    fi
  fi
  (( gid == 0 && uid != 0 )) && flag 2 "$u has primary group wheel (gid 0)"
done <"$MASTER_PASSWD"
for x in uid name; do
  col=$([[ $x == uid ]] && echo 3 || echo 1)
  d=$(grep -v '^#' "$MASTER_PASSWD" | cut -d: -f$col | sort | uniq -d | tr '\n' ' ')
  [[ -n ${d// } ]] && [[ ! ( $x == uid && $d == "0 " ) ]] && flag 1 "duplicate $x in master.passwd: $d"
done
for u in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do user_exists "$u" || flag 2 "authorized user $u has no account (spelling? create only if the README says)"; done
info "-- weak passwords (four guesses per account)"
while read -r u; do
  for g in "$u" password 123456 changeme; do
    if pw_matches "$u" "$g"; then
      if is_self "$u"; then line "$u (you) has the password '$g'"; else flag 1 "$u has the password '$g'"; fi; break
    fi
  done
done < <(human_users)
info "-- privileged groups"
pg=(wheel operator)
sudoers_files /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* /etc/sudoers >"$TMPD/sudoers"   # with every file they include
pg+=($(cut -f1 "$TMPD/sudoers" | while IFS= read -r f; do grep -hoE '^[[:space:]]*%[A-Za-z0-9_-]+' "$f"; done | tr -d ' %'))
pg+=($(grep -hoE '^[[:space:]]*permit[^#]*[[:space:]]:[A-Za-z0-9_-]+' "$DOAS_CONF" 2>/dev/null | grep -oE ':[A-Za-z0-9_-]+$' | tr -d :))
for g in $(printf '%s\n' "${pg[@]}" | sort -u); do
  group_exists "$g" || continue
  m=$(group_members "$g" | tr '\n' ' '); line "$g: ${m:-(none)}"
  for u in $m; do
    [[ $u == root ]] && continue
    have_userlists && ! is_admin "$u" && flag 1 "non-administrator $u is in privileged group $g"
  done
done
for u in "${AUTHORIZED_ADMINS[@]}"; do user_exists "$u" && ! in_group "$u" wheel && flag 2 "authorized administrator $u is not in wheel"; done
info "-- sudoers"
while IFS=$'\t' read -r f by; do
  line "$f ($(stat -f '%Lp %Su:%Sg' "$f"))${by:+ included by $by}"
  [[ -z $by || $f == */etc/sudoers.d/* ]] || flag 2 "sudo reads its rules also from $f (named in $by)"
  sudoers_active "$f" | show
  sudoers_active "$f" | while IFS= read -r l; do
    l=${l#"${l%%[![:space:]]*}"}; who=${l%%[[:space:]]*}
    # "#1501 ALL=(ALL) ALL" is a rule for that user id, not a comment
    if [[ $who =~ ^#([0-9]+)$ ]]; then
      who=$(awk -F: -v i="${BASH_REMATCH[1]}" '$3 == i { print $1; exit }' /etc/passwd); who=${who:-uid-${BASH_REMATCH[1]}}; l="$l [user id ${BASH_REMATCH[1]} is $who]"
    fi
    case $l in *NOPASSWD*|*'!authenticate'*) flag 1 "$f: no-password rule: $l"; continue ;; esac
    case $l in *'!env_reset'*|*visiblepw*|*timestamp_timeout=-1*|*'env_keep'*LD_*) flag 2 "$f: weakened default: $l"; continue ;; esac
    case $who in Defaults*|root|%wheel|%sudo|%admin|'#'*|@*|*_Alias) continue ;; esac   # '#': an #include line
    if [[ $who == %* ]]; then flag 2 "$f: rule for group ${who#%}: $l"
    elif have_userlists && ! is_admin "$who"; then flag 1 "$f: rule for non-administrator $who: $l"
    else flag 3 "$f: rule for a single user: $l"; fi
  done
done <"$TMPD/sudoers"
command -v visudo >/dev/null && { visudo -c >/dev/null 2>&1 || flag 2 "visudo -c reports a sudoers syntax error"; }
info "-- doas.conf"
if [[ -f $DOAS_CONF ]]; then
  line "$DOAS_CONF ($(stat -f '%Lp %Su:%Sg' "$DOAS_CONF"))"
  grep -nEv '^[[:space:]]*(#|$)' "$DOAS_CONF" | show
  while IFS= read -r l; do
    IFS=$'\t' read -r act opts id tgt cmd < <(doas_rule_parse "$l")
    [[ $act == permit ]] || continue
    [[ ,$opts, == *,nopass,* ]] && flag 1 "doas rule without a password: $l"
    [[ ,$opts, == *,keepenv,* ]] && flag 1 "doas rule keeps the caller's environment (keepenv): $l"
    [[ ,$opts, == *,setenv,* ]] && flag 2 "doas rule sets environment variables: $l"
    if [[ $id == :* ]]; then [[ $id == :wheel ]] || flag 2 "doas rule for group ${id#:}: $l"
    elif [[ -n $id && $id != root ]] && have_userlists && ! is_admin "$id"; then flag 1 "doas rule for non-administrator $id: $l"; fi
  done < <(grep -Ev '^[[:space:]]*(#|$)' "$DOAS_CONF")
  command -v doas >/dev/null && { doas -C "$DOAS_CONF" >/dev/null 2>&1 || flag 2 "doas -C reports a syntax error in $DOAS_CONF"; }
fi
for f in /etc/master.passwd /etc/spwd.db; do [[ -e $f ]] && { m=$(file_mode "$f"); (( (8#$m & 8#077) == 0 )) || flag 1 "$f is mode $m (should be 600)"; }; done
for f in /etc/passwd /etc/group /etc/pwd.db; do [[ -e $f ]] && { m=$(file_mode "$f"); (( (8#$m & 8#022) == 0 )) || flag 1 "$f is mode $m (should be 644)"; }; done
for f in "$DOAS_CONF" /usr/local/etc/sudoers; do [[ -e $f ]] && { m=$(file_mode "$f"); (( (8#$m & 8#022) == 0 )) || flag 1 "$f is writable by group/others ($m)"; }; done
for h in /home/* /usr/home/*; do [[ -d $h && ! -L $h ]] || continue; m=$(file_mode "$h"); (( 8#$m & 8#002 )) && flag 2 "home directory $h is world-writable ($m)"; done
grep -Ev '^[[:space:]]*(#|$)' /etc/login.access 2>/dev/null | sed 's|^|login.access: |' | show

# ===================================================================================================================
sec "A7 Cron, at, periodic, rc.conf, rc.d, rc.local, inetd" 8
info "-- cron tables"
cron_files >"$TMPD/cronfiles"
while IFS= read -r f; do
  is_protected_path "$f" && continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|$f: |" | show
  grep -Ev '^[[:space:]]*#' "$f" | grep -E "$SUSP" | while IFS= read -r l; do flag 1 "$f runs: $l"; done
  case $f in
    /etc/crontab) pkg_listed "$f" || { [[ -f /var/db/etcupdate/current/etc/crontab ]] && ! cmp -s "$f" /var/db/etcupdate/current/etc/crontab && flag 2 "/etc/crontab differs from stock: $(diff /var/db/etcupdate/current/etc/crontab "$f" | grep '^>' | tr '\n' ' ')"; } ;;
    "$CRON_TABS"/*) grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=)' "$f" | while IFS= read -r l; do flag 2 "crontab of $(basename "$f"): $l"; done ;;
    *) pkg_listed "$f" || flag 2 "cron file from no package: $f" ;;
  esac
done <"$TMPD/cronfiles"
cut -d: -f1 /etc/passwd | while read -r u; do
  [[ -f $CRON_TABS/$u ]] && continue
  c=$(crontab -l -u "$u" 2>/dev/null | grep -Ev '^[[:space:]]*(#|$)'); [[ -n $c ]] && flag 2 "crontab of $u (not in $CRON_TABS?): $(tr '\n' ' ' <<<"$c")"
done
for f in /var/cron/allow /var/cron/deny; do [[ -f $f ]] && line "$f: $(tr '\n' ' ' <"$f")"; done
info "-- at jobs"
for j in /var/at/jobs/*; do [[ -f $j ]] && flag 1 "queued at job $j: $(grep -Ev '^(#|[A-Z_]+=|export|umask|cd )' "$j" | tail -3 | tr '\n' ' ')"; done
info "-- periodic scripts"
for d in /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly /etc/periodic/security /usr/local/etc/periodic/*; do
  for f in "$d"/*; do
    [[ -f $f ]] || continue
    is_protected_path "$f" && continue
    if [[ $f == /usr/local/* ]]; then pkg_listed "$f" || flag 1 "periodic script from no package: $f"
    elif [[ -f /var/db/etcupdate/current$f ]]; then cmp -s "$f" "/var/db/etcupdate/current$f" || flag 1 "periodic script differs from stock: $f"
    elif (( PKGBASE )); then pkg_listed "$f" || flag 1 "periodic script not from base: $f"; pkg_changed "$f" && flag 1 "periodic script differs from its package: $f"
    elif is_base_file "$f"; then :
    else flag 1 "periodic script not in the stock tree: $f"; fi
    grep -Eq "$SUSP" "$f" && flag 1 "$f contains: $(grep -E "$SUSP" "$f" | head -2 | tr '\n' ' ')"
  done
done
info "-- periodic.conf security reports (effective values)"
for kv in daily_status_security_enable=YES daily_status_security_inline=any security_status_chksetuid_enable=YES security_status_neggrpperm_enable=YES \
          security_status_chkmounts_enable=YES security_status_chkportsum_enable=any security_status_chkuid0_enable=YES security_status_passwdless_enable=YES \
          security_status_logincheck_enable=YES security_status_ipfwdenycount_enable=YES security_status_ipfwlimit_enable=YES security_status_pfdenied_enable=YES \
          security_status_kernelmsg_enable=YES security_status_loginfail_enable=YES security_status_tcpwrap_enable=YES security_status_pkgaudit_enable=YES \
          security_status_pkg_checksum_enable=any daily_accounting_enable=any daily_backup_passwd_enable=YES daily_clean_tmps_enable=any daily_status_mailq_enable=any \
          weekly_locate_enable=any; do
  k=${kv%%=*}; w=${kv#*=}; v=$(periodic_get "$k" 2>/dev/null)
  line "$k = ${v:-unset}"
  [[ $w == any ]] && continue
  value_ok "$v" "$w" || flag 2 "periodic: $k is '${v:-unset}' (stock/secure: $w)"
done
grep -Ev '^[[:space:]]*(#|$)' /etc/periodic.conf /etc/periodic.conf.local 2>/dev/null | show
info "-- rc.conf, rc.conf.local, rc.conf.d (active lines)"
# rc.subr also reads every file in rc.conf.d/<service>/
mapfile -t RCD < <(find -L /etc/rc.conf.d /usr/local/etc/rc.conf.d -type f 2>/dev/null | sort)
for f in /etc/rc.conf /etc/rc.conf.local "${RCD[@]}"; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|$f: |" | show
  not_assignments "$f" | while IFS= read -r l; do flag 1 "$f runs a command as root whenever a start script reads it: $l"; done
done
[[ -s /etc/rc.conf.local ]] && flag 3 "/etc/rc.conf.local exists and overrides rc.conf: $(grep -Ev '^[[:space:]]*(#|$)' /etc/rc.conf.local | tr '\n' ' ')"
for f in "${RCD[@]}"; do [[ -f $f ]] && ! pkg_listed "$f" && flag 2 "rc.conf.d override file: $f: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' ')"; done
for kv in "syslogd_flags=~-ss" "sendmail_enable=NONE|NO" "sendmail_submit_enable=NO" "sendmail_outbound_enable=NO" "sendmail_msp_queue_enable=NO" \
          "clear_tmp_enable=YES" "icmp_drop_redirect=YES" "icmp_log_redirect=any" "inetd_enable=NO" "rpcbind_enable=NO" "nfs_server_enable=NO" \
          "nfs_client_enable=any" "telnetd_enable=NO" "ftpd_enable=NO" "tftpd_enable=NO" "linux_enable=NO" "dumpdev=any" "update_motd=any" "pf_enable=YES" \
          "pflog_enable=any" "firewall_enable=any" "gateway_enable=NO" "ipv6_gateway_enable=NO" "kern_securelevel_enable=any" "sshd_enable=any" "ntpd_enable=any" \
          "moused_enable=any" "dbus_enable=any" "lightdm_enable=any" "bluefire_engine_enable=YES"; do
  k=${kv%%=*}; w=${kv#*=}; v=$(rc_get "$k" 2>/dev/null)
  line "rc: $k = ${v:-unset}"
  [[ $w == any ]] && continue
  [[ -z $v && $k == *_enable && $w == *NO* ]] && continue   # unset _enable means NO
  if ! value_ok "$v" "$w"; then
    case $k in
      pf_enable) [[ ${FIREWALL:-pf} == pf ]] && flag 1 "rc: pf_enable is '${v:-unset}' - the firewall does not start" ;;
      sendmail*|inetd_enable|telnetd_enable|ftpd_enable|tftpd_enable|rpcbind_enable|nfs_server_enable)
        svc=${k%_enable}; svc=${svc%_submit}; svc=${svc%_outbound}; svc=${svc%_msp_queue}
        is_protected_service "$svc" || flag 2 "rc: $k is '$v' (unneeded unless the README requires it)" ;;
      gateway_enable|ipv6_gateway_enable) fwd_wanted || flag 2 "rc: $k is '$v' (IP forwarding)" ;;
      bluefire_engine_enable) [[ -n $(svc_script bluefire_engine) ]] && flag 1 "rc: bluefire_engine_enable is '${v:-unset}' - the scoring engine will not start at boot (protected: re-enable it)" ;;
      *) flag 2 "rc: $k is '${v:-unset}' (secure: $w)" ;;
    esac
  fi
done
info "-- enabled services (service -e)"
service -e 2>/dev/null | show
info "-- rc.d scripts from no package and not stock"
for f in /etc/rc.d/* /usr/local/etc/rc.d/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && { line "protected: $f"; continue; }
  bad=0
  if [[ $f == /usr/local/* ]]; then pkg_listed "$f" || bad=1
  elif [[ -f /var/db/etcupdate/current$f ]]; then cmp -s "$f" "/var/db/etcupdate/current$f" || bad=2
  elif (( PKGBASE )); then pkg_listed "$f" || bad=1; pkg_changed "$f" && bad=2
  elif is_base_file "$f"; then grep -Eq "$SUSP" "$f" || continue; bad=2
  else bad=1; fi
  (( bad )) || continue
  cmdl=$(grep -E '^[[:space:]]*(command|command_args|procname|start_cmd|name)=' "$f" | tr '\n' ' ')
  if (( bad == 2 )); then flag 1 "stock rc.d script was edited: $f"; else flag 1 "rc.d script from no package and not base: $f ($cmdl)"; fi
  grep -Eq "$SUSP" "$f" && flag 1 "$f contains: $(grep -E "$SUSP" "$f" | head -2 | tr '\n' ' ')"
done
for f in /etc/rc.local /etc/rc.shutdown.local /etc/rc.resume /etc/rc.suspend /etc/rc.conf.d/local; do
  [[ -f $f ]] || continue
  [[ -f /var/db/etcupdate/current$f ]] && cmp -s "$f" "/var/db/etcupdate/current$f" && continue
  flag 2 "$f exists (stock FreeBSD has none): $(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -5 | tr '\n' ' ')"
  grep -Eq "$SUSP" "$f" && flag 1 "$f starts: $(grep -E "$SUSP" "$f" | head -3 | tr '\n' ' ')"
done
info "-- programs started by devd, syslogd, newsyslog and jail settings"
# foreign_prog LINE: the first program the line names that no package brought and that is not base
foreign_prog() { local p; while read -r p; do [[ -f $p && -x $p ]] && ! pkg_listed "$p" && ! is_protected_path "$p" && { echo "$p"; return 0; }; done < <(progs_in "$1"); return 1; }
for f in /etc/devd.conf /etc/devd/*.conf /usr/local/etc/devd/*.conf /etc/newsyslog.conf /etc/newsyslog.conf.d/* /usr/local/etc/newsyslog.conf.d/* /etc/jail.conf /etc/jail.conf.d/*.conf /etc/syslog.conf /etc/syslog.d/*.conf /usr/local/etc/syslog.d/*.conf; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  case $f in
    *syslog.conf|*/syslog.d/*) lre='^[^#]*[|]' ;;
    *) lre='^[^#]*(action|exec)[^#]*/|^[[:space:]]*/[^#]*[[:space:]][A-Z]*R[A-Z]*([[:space:]]|$)' ;;
  esac
  [[ $f == */newsyslog.conf ]] && lre='^[[:space:]]*/[^#]*[[:space:]][A-Z]*R[A-Z]*([[:space:]]|$)'
  pkg_listed "$f" || grep -E "$lre" "$f" | sed "s|^|$f: |" | show
  while IFS= read -r l; do
    if grep -Eq "$SUSP" <<<"$l"; then flag 1 "$f starts: $l"
    elif x=$(foreign_prog "$l"); then flag 1 "$f starts $x, from no package: $l"; fi
  done < <(grep -E "$lre" "$f")
done
info "-- inetd.conf"
inetd_req=""; [[ -f /etc/inetd.conf ]] && inetd_req=$(inetd_required /etc/inetd.conf)
grep -Ev '^[[:space:]]*(#|$)' /etc/inetd.conf 2>/dev/null | while IFS= read -r l; do
  svc=${l%%[[:space:]]*}
  grep -qxF -- "${svc%%/*}" <<<"$inetd_req" && { line "a required service: $l"; continue; }
  if value_ok "$(rc_get inetd_enable 2>/dev/null)" "YES"; then
    case $svc in telnet|shell|login|exec|tftp|ftp|finger|comsat|ntalk|rexec|rlogin) flag 1 "inetd runs $svc: $l" ;; *) flag 2 "inetd runs: $l" ;; esac
  else flag 3 "inetd.conf has an active line (inetd is off): $l"; fi
done

# ===================================================================================================================
sec "A8 Services and network: listeners, what starts them, connections" 9
listeners >"$TMPD/listen"
while IFS=$'\t' read -r proto addr cmd pid user; do
  port=$(port_of "$addr")
  if [[ $pid =~ ^[0-9]+$ ]]; then
    args=$(proc_args "$pid"); exe=$(proc_exe "$pid"); pp=$(proc_ppid "$pid"); pargs=$(proc_args "$pp"); jid=$(proc_jail "$pid")
  else args=""; exe=""; pp=""; pargs=""; jid=""; fi
  owner="no package"; [[ -n $exe ]] && { pkg_listed "$exe" && owner="pkg $(pkg_owner "$exe")"; (( ! PKGBASE )) && in_base_tree "$exe" && owner=base; }
  line "$proto $addr  $cmd pid $pid user $user  exe ${exe:-?} ($owner)  jail ${jid:-0}  args: ${args:0:100}  parent($pp): ${pargs:0:80}"
  is_protected_path "$exe $args" && continue
  if [[ $cmd =~ $SHELLY ]]; then flag 1 "listener $cmd on $proto $addr: $args (parent: ${pargs:-$pp})"; continue; fi
  [[ -n $exe && $owner == "no package" ]] && flag 1 "listener from no package and not base: $exe on $addr ($args)"
  [[ $addr == 127.0.0.1:* || $addr == '[::1]':* || $addr == ::1:* ]] && continue
  [[ $REQ_PORTS == *" $port "* ]] && continue
  if [[ $BADPORTS == *" $port "* ]]; then flag 1 "listener on a backdoor/insecure port $addr: $cmd ($args)"
  elif [[ $MGMTPORTS == *" $port "* ]]; then flag 2 "management/remote-access/RPC port $addr: $cmd"
  elif [[ $cmd != syslogd || $port != 514 ]]; then flag 3 "network listener not needed by a required service: $proto $addr $cmd"; fi
  [[ $cmd == syslogd ]] && flag 2 "syslogd listens on the network ($addr): syslogd_flags should be -ss"
done <"$TMPD/listen"
for s in "${REQUIRED_SERVICES[@]}"; do
  for p in $(port_list "$s"); do
    awk -F'\t' -v p="$p" '{n=split($2,a,/[:.]/); if (a[n]==p) f=1} END{exit !f}' "$TMPD/listen" || flag 2 "required service $s is not listening on port $p"
  done
done
info "-- running processes (kernel processes left out)"
ps -axww -o pid,ppid,jid,user,lstart,args 2>/dev/null | proc_rows >"$TMPD/procs"
[[ -s $TMPD/procs ]] || failed "ps listed no process"
declare -A PEXE=(); while IFS=$'\t' read -r pid p; do PEXE[$pid]=$p; done < <(procstat -hab 2>/dev/null | procstat_paths)
(( ${#PEXE[@]} )) || skipped "procstat gave no program paths: processes are listed, not judged"
while IFS=$'\t' read -r pid pp jid user t args; do
  exe=${PEXE[$pid]:-}
  line "pid $pid parent $pp jail $jid $user since $t  exe ${exe:-?}  $args"
  (( ${#PEXE[@]} )) || continue
  is_protected_path "$exe $args" && continue
  [[ $args == *"<defunct>"* || $pid == "$$" ]] && continue
  if [[ -z $exe ]]; then   # deleted, or replaced by an upgrade while it ran
    x=${args%%[[:space:]]*}
    kill -0 "$pid" 2>/dev/null || continue         # it has ended since
    if [[ $x == /* && -e $x ]]; then flag 3 "the program of pid $pid was replaced on disk while it ran (an upgrade?): $args ($user)"
    # a login shell or a daemon that writes its own title ("nginx: worker process"): the title does not name the file
    elif [[ $x == -* || $x == *: ]] || { [[ $x != */* ]] && type -P "$x" >/dev/null; }; then flag 2 "the program file of pid $pid was replaced (an upgrade?) or deleted while it ran: $args ($user, since $t)"
    else flag 1 "running process whose program file is gone: pid $pid $args ($user, since $t)"; fi
    continue
  fi
  x=$exe; [[ ${exe##*/} =~ $SHELLY ]] && x=$(proc_script "$args")   # a shell or interpreter: the script it runs
  [[ $x == /* && -f $x && $x != "$CP_ROOT"/* ]] || continue
  pkg_listed "$x" && continue
  in_tree "$x" && x=$INNER
  case $x in /tmp/*|/var/tmp/*|/dev/*|/var/run/*|*/.*) flag 1 "process runs $x, from a temp or hidden place: pid $pid $args ($user, since $t)" ;;
             *) [[ $jid == 0 ]] && flag 2 "process runs $x, from no package: pid $pid $args ($user, since $t)" ;; esac   # a jail has its own packages
done <"$TMPD/procs"
info "-- established connections (sockstat -46c)"
sockstat -46c 2>/dev/null | awk 'NR>1' | show
sockstat -46c 2>/dev/null | awk 'NR>1 && $2 ~ /^(nc|ncat|netcat|socat|sh|bash|csh|tcsh|python.*|perl.*|ruby.*|php.*)$/' | while IFS= read -r l; do flag 1 "outbound/inbound shell connection: $l"; done
info "-- interfaces, routes, ARP, DNS"
ifconfig -a 2>/dev/null | grep -E '^[a-z]|inet|ether|flags.*PROMISC' | show
ifconfig -a 2>/dev/null | grep -q PROMISC && flag 2 "an interface is in promiscuous mode (sniffer?)"
netstat -rn 2>/dev/null | head -30 | show
grep -Ev '^[[:space:]]*(#|$)' /etc/resolv.conf 2>/dev/null | sed 's/^/resolv.conf: /' | show
grep -Ev '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | while IFS= read -r l; do
  case $l in *localhost*|"::1"*|"127.0.0.1"*|"127.0.1.1"*|*" $(hostname -s)"*|*" $(hostname)"*) line "hosts: $l" ;;
    *) if grep -Eqi 'freebsd\.org|google|mozilla|microsoft|github|cyberpatriot|bluefire|update' <<<"$l"; then flag 1 "/etc/hosts redirects a well-known site: $l"; else flag 3 "/etc/hosts entry: $l"; fi ;;
  esac
done
grep -Ev '^[[:space:]]*(#|$)' /etc/nsswitch.conf 2>/dev/null | while IFS= read -r l; do
  line "nsswitch: $l"
  grep -Eqv '^[a-z_]+:[[:space:]]*((files|compat|cache|dns|nis|db|ldap|sss|winbind|mdns|mdns_minimal|\[[^]]*\])[[:space:]]*)+$' <<<"$l" && flag 2 "unusual nsswitch.conf line: $l"
done
grep -Ev '^[[:space:]]*(#|$)' /etc/hosts.allow 2>/dev/null | sed 's/^/hosts.allow: /' | show

# Redis (the README's database or queue): its settings and who it runs as, read where rc.conf.d hides them.
if [[ -f /usr/local/etc/redis.conf ]]; then
  grep -Ev '^[[:space:]]*(#|$)' /usr/local/etc/redis.conf | grep -Ei '^(bind|port|protected-mode|requirepass|enable-|rename-command|dir|dbfilename|loadmodule|user)' | sed -E 's/^(requirepass[[:space:]]+).*/\1(set)/' | sed 's/^/redis: /' | show
  redis_todo /usr/local/etc/redis.conf 16 | while IFS=$'\t' read -r k v why; do flag 2 "redis: $why"; done
  for x in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/redis /usr/local/etc/rc.conf.d/redis; do
    [[ -f $x ]] && grep -E '^[[:space:]]*redis_user=' "$x" | while IFS= read -r l; do line "$x: $l"; grep -q '"\?root"\?' <<<"$l" && flag 1 "redis runs as root ($x: $l)"; done
  done
  (( 8#$(stat -f %Lp /usr/local/etc/redis.conf) & 8#027 )) && flag 2 "/usr/local/etc/redis.conf is open to others (mode $(stat -f %Lp /usr/local/etc/redis.conf))"
fi

# ===================================================================================================================
sec "A9 Kernel: sysctl, loader.conf, modules" 7
line "kernel $(uname -v)"
SYSCTL_WANT=(security.bsd.see_other_uids=0 security.bsd.see_other_gids=0 security.bsd.see_jail_proc=0 security.bsd.unprivileged_read_msgbuf=0
  security.bsd.unprivileged_proc_debug=0 security.bsd.unprivileged_idprio=0 security.bsd.hardlink_check_uid=1 security.bsd.hardlink_check_gid=1 kern.randompid='>=1'
  net.inet.tcp.blackhole='>=1' net.inet.udp.blackhole=1 net.inet.icmp.drop_redirect=1 net.inet6.icmp6.rediraccept=0 net.inet.ip.redirect=0
  net.inet6.ip6.redirect=0 net.inet.ip.sourceroute=0 net.inet.ip.accept_sourceroute=0 net.inet.tcp.drop_synfin=1 net.inet.tcp.syncookies=1
  kern.elf64.aslr.enable=1 kern.elf64.aslr.pie_enable=1 kern.elf32.aslr.enable=1 kern.elf64.nxstack=1 kern.elf32.nxstack=1
  security.bsd.allow_destructive_dtrace=0 security.bsd.unprivileged_mlock=any
  kern.securelevel=any net.inet.ip.random_id=1 net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0 kern.coredump=any security.bsd.unprivileged_get_quota=0 vfs.usermount=0)
for kv in "${SYSCTL_WANT[@]}"; do
  k=${kv%%=*}; w=${kv#*=}; v=$(sysctl -n "$k" 2>/dev/null)
  [[ -z $v ]] && { line "$k: not on this kernel"; continue; }
  fv=$(sysctl_boot_get "$k")      # sysctl.conf.local is read last
  line "$k = $v  (sysctl.conf: ${fv:-unset})"
  [[ $w == any ]] && continue
  case $k in net.inet*.forwarding) fwd_wanted && continue ;; esac
  if ! value_ok "$v" "$w"; then
    case $k in security.bsd.see_other_uids|security.bsd.see_other_gids|kern.elf64.aslr.enable|net.inet.ip.forwarding|security.bsd.unprivileged_read_msgbuf|security.bsd.unprivileged_proc_debug|vfs.usermount) flag 1 "sysctl $k = $v (want $w)" ;;
      *) flag 2 "sysctl $k = $v (want $w)" ;; esac
  elif [[ -n $fv ]] && ! value_ok "$fv" "$w"; then flag 2 "/etc/sysctl.conf (or sysctl.conf.local) sets $k=$fv (want $w): the bad value returns at boot"
  fi
done
grep -Ev '^[[:space:]]*(#|$)' /etc/sysctl.conf /etc/sysctl.conf.local 2>/dev/null | show
grep -E '^[^#]*[[:space:]]=|^[^#]*=[[:space:]]' /etc/sysctl.conf 2>/dev/null | while IFS= read -r l; do flag 3 "/etc/sysctl.conf line with blanks around '=' (rc.d/sysctl may skip it): $l"; done
sysctl security.bsd security.jail 2>/dev/null | show
info "-- loader.conf (+ .d, .local)"
for f in /boot/loader.conf /boot/loader.conf.local /boot/loader.conf.d/*.conf; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|$f: |" | show
  grep -Eo '^[[:space:]]*[A-Za-z0-9_.-]+_load[[:space:]]*=[[:space:]]*"?[Yy][Ee][Ss]' "$f" | sed -E 's/_load.*//; s/^[[:space:]]*//' | while read -r m; do
    case $m in linux*|if_tap|if_tuntap|if_bridge|if_gre|if_gif|if_wg|dtrace*|fbt|systrace*|mac_portacl|ipfw_nat|netgraph|ng_*|vmm|nmdm|pty|uhid|cuse|sem|aio) flag 2 "$f loads kernel module $m at boot" ;;
      kernel|cpu_microcode|cpuctl|coretemp|amdtemp|zfs|opensolaris|i915kms|amdgpu|radeonkms|drm|fusefs|tmpfs|vboxguest|virtio*|pf|pflog|ipfw|acpi_*|snd_*|if_*|cryptodev|aesni|nullfs|linprocfs|fdescfs|tcp_bbr|cc_*|hw.*) line "loads $m" ;;
      *) flag 3 "$f loads kernel module $m at boot" ;;
    esac
  done
done
for kv in security.bsd.allow_destructive_dtrace=0 kern.elf64.aslr.enable=any autoboot_delay=any beastie_disable=any password=any kern.securelevel=any; do
  k=${kv%%=*}; w=${kv#*=}; v=$(loader_get "$k" 2>/dev/null); line "loader: $k = ${v:-unset}"
  [[ $w != any ]] && [[ -n $v ]] && ! value_ok "$v" "$w" && flag 1 "loader.conf: $k = $v (want $w)"
done
[[ $(loader_get kern.elf64.aslr.enable 2>/dev/null) == 0 ]] && flag 1 "loader.conf turns ASLR off (kern.elf64.aslr.enable=0)"
info "-- loaded kernel modules (kldstat -v)"
kldstat -v 2>/dev/null >"$TMPD/kld"; show <"$TMPD/kld"
IFS=';' read -ra MPATH <<<"$(sysctl -n kern.module_path 2>/dev/null)"
# rows: "Id Refs Address Size Name" (sub-module rows under "Contains modules:" have two fields); a trailing "(path)" is used if present
awk '$1 ~ /^[0-9]+$/ && $3 ~ /^0x/ { if ($NF ~ /^\(\//) print $(NF-1); else print $NF }' "$TMPD/kld" | while read -r m; do
  [[ $m == kernel ]] && continue
  where=""; for d in /boot/kernel /boot/modules "${MPATH[@]}"; do [[ -f $d/$m ]] && { where=$d/$m; break; }; done
  if [[ -z $where ]]; then flag 1 "kernel module $m is loaded but is not in the module path (loaded from elsewhere?)"
  elif [[ $where != /boot/kernel/* ]]; then pkg_listed "$where" && line "$m from package $(pkg_owner "$where")" || flag 1 "kernel module $m loaded from outside /boot/kernel and from no package: $where"
  elif (( PKGBASE )) && ! pkg_listed "$where"; then flag 1 "kernel module $where is not from base"
  elif (( ! PKGBASE )) && (( $(file_mtime "$where") > ${BREF:-0} + 86400 )); then flag 2 "kernel module $where is newer than the base system"; fi
  case ${m%.ko} in linux|linux64|linux_common|if_tap|if_tuntap|if_bridge|if_gre|if_gif|if_wg|dtraceall|dtrace|fbt|systrace*|profile|mac_portacl|netgraph) flag 2 "kernel module ${m%.ko} is loaded (needed?)" ;; esac
done
v=$(rc_get kld_list 2>/dev/null); line "rc kld_list = ${v:-unset}"
for m in $v; do case ${m%.ko} in linux*|if_tap|if_tuntap|if_bridge|if_gre|if_gif|if_wg|dtrace*|fbt|systrace*) flag 2 "rc.conf kld_list loads ${m%.ko} at boot" ;; esac; done

# ===================================================================================================================
sec "A10 PAM and login classes" 8
for f in /etc/pam.d/* /usr/local/etc/pam.d/*; do
  [[ -f $f ]] || continue
  if [[ -f /var/db/etcupdate/current$f ]] && ! cmp -s "$f" "/var/db/etcupdate/current$f"; then
    info "$f differs from stock:"; diff "/var/db/etcupdate/current$f" "$f" | grep '^[<>]' | show
  fi
  grep -nE '^[^#]*pam_exec\.so' "$f" | while IFS= read -r l; do flag 1 "$f: $l"; done
  grep -nE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit\.so' "$f" | while IFS= read -r l; do flag 1 "$f lets anyone in: $l"; done
  grep -nE '^[^#]*pam_unix\.so[^#]*nullok' "$f" | while IFS= read -r l; do flag 2 "$f allows empty passwords: $l"; done
  grep -nE '^[^#]*(/tmp/|/home/|/var/tmp/|\.\./)[^ ]*\.so' "$f" | while IFS= read -r l; do flag 1 "$f loads a PAM module from an odd path: $l"; done
done
grep -Eq '^[^#]*pam_passwdqc\.so' /etc/pam.d/passwd 2>/dev/null && line "pam_passwdqc: $(grep -E '^[^#]*pam_passwdqc' /etc/pam.d/passwd)" || flag 2 "/etc/pam.d/passwd does not use pam_passwdqc (no password complexity)"
grep -Eq '^[[:space:]]*auth[^#]*pam_group\.so' /etc/pam.d/su 2>/dev/null || flag 2 "/etc/pam.d/su: pam_group (only wheel may su) is not active"
for f in /usr/lib/pam_*.so* /usr/local/lib/pam_*.so* /usr/lib/security/*.so* /usr/local/lib/security/*.so*; do
  [[ -f $f ]] || continue
  if [[ $f == /usr/local/* ]] || (( PKGBASE )); then pkg_listed "$f" || flag 1 "PAM module from no package: $f"
  elif (( $(file_mtime "$f") > ${BREF:-0} + 86400 )); then flag 2 "PAM module newer than the base system: $f"; fi
done
info "-- login.conf default class"
for c in passwd_format minpasswordlen passwordtime warnpassword umask login-retries login-backoff mixpasswordcase; do line "default:$c = $(logincap_get /etc/login.conf default "$c")"; done
[[ $(logincap_get /etc/login.conf default passwd_format) =~ ^(md5|des|blf)$ ]] && flag 2 "login.conf default passwd_format is weak: $(logincap_get /etc/login.conf default passwd_format)"
[[ /etc/login.conf -nt /etc/login.conf.db ]] && flag 2 "/etc/login.conf is newer than login.conf.db: cap_mkdb /etc/login.conf was not run"

# ===================================================================================================================
sec "A11 SSH" 6
AKF=()
if command -v sshd >/dev/null; then
  SSHCF=$(ssh_conf); [[ $(ssh_rcname) == openssh ]] && line "the openssh-portable package's sshd is the one enabled: $SSHCF"
  if "$(ssh_prog)" -T >"$TMPD/sshd-T" 2>"$TMPD/sshd-err" && [[ -s $TMPD/sshd-T ]]; then
    awk '{ $1 = tolower($1); print }' "$TMPD/sshd-T" >"$TMPD/sshd"   # FreeBSD prints "Port 22"
  else
    # No effective values. The running sshd keeps its old settings; the text of the config is judged instead.
    if grep -qi 'no hostkeys' "$TMPD/sshd-err"; then line "sshd has no host keys (never started?): settings read from the text of $SSHCF"
    else
      failed "sshd -T: $(grep -v '^$' "$TMPD/sshd-err" | head -1)"
      flag 1 "$SSHCF does not load, sshd will not start again: $(grep -v '^$' "$TMPD/sshd-err" | head -2 | tr '\n' ' ')"
    fi
    grep -hEv '^[[:space:]]*(#|$)' "$SSHCF" "${SSHCF%/*}"/sshd_config.d/* 2>/dev/null | sed 's/^/config: /' | show
    sshd_text_values "$SSHCF" >"$TMPD/sshd"
  fi
  grep -Ei '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords|pubkeyauthentication|x11forwarding|strictmodes|maxauthtries|port|listenaddress|allowusers|allowgroups|denyusers|usepam|permituserenvironment|hostbasedauthentication|ignorerhosts|authorizedkeysfile|authorizedkeyscommand|gatewayports|allowtcpforwarding|permittunnel|banner|logingracetime|clientaliveinterval|subsystem|trustedusercakeys|authorizedprincipalsfile|authorizedprincipalscommand|authorizedkeyscommanduser|forcecommand|permituserrc|revokedkeys) ' "$TMPD/sshd" | show
  sv() { awk -v k="$1" '$1==k {print $2; exit}' "$TMPD/sshd"; }
  [[ $(sv permitrootlogin) == yes ]] && flag 1 "sshd: PermitRootLogin yes"
  [[ $(sv permitrootlogin) == without-password || $(sv permitrootlogin) == prohibit-password ]] && flag 3 "sshd: PermitRootLogin $(sv permitrootlogin)"
  [[ $(sv permitemptypasswords) == yes ]] && flag 1 "sshd: PermitEmptyPasswords yes"
  [[ $(sv permituserenvironment) == yes ]] && flag 2 "sshd: PermitUserEnvironment yes"
  [[ $(sv hostbasedauthentication) == yes ]] && flag 2 "sshd: HostbasedAuthentication yes"
  [[ $(sv ignorerhosts) == no ]] && flag 2 "sshd: IgnoreRhosts no"
  [[ $(sv x11forwarding) == yes ]] && flag 2 "sshd: X11Forwarding yes"
  for k in allowagentforwarding allowtcpforwarding gatewayports permittunnel allowstreamlocalforwarding; do
    v=$(sv "$k"); line "sshd $k = ${v:-unset}"
    [[ -n $v && $v != no ]] && flag 3 "sshd: $k $v (forwarding; off unless the README needs it)"
  done
  [[ $(sv strictmodes) == no ]] && flag 2 "sshd: StrictModes no (key and home permissions not checked)"
  [[ $(sv maxauthtries) =~ ^[0-9]+$ ]] && (( $(sv maxauthtries) > 6 )) && flag 3 "sshd: MaxAuthTries $(sv maxauthtries)"
  [[ $(sv usepam) == no ]] && flag 2 "sshd: UsePAM no"
  [[ -n $(sv authorizedkeyscommand) && $(sv authorizedkeyscommand) != none ]] && flag 1 "sshd: AuthorizedKeysCommand $(sv authorizedkeyscommand)"
  v=$(sv trustedusercakeys); [[ -n $v && $v != none ]] && { flag 1 "sshd: TrustedUserCAKeys $v: whoever holds that CA key can log in as any user"; show_text "$v" 5 | tee -a "$CP_LOG"; }
  v=$(sv authorizedprincipalscommand); [[ -n $v && $v != none ]] && flag 1 "sshd: AuthorizedPrincipalsCommand $v"
  v=$(sv authorizedprincipalsfile); [[ -n $v && $v != none ]] && flag 3 "sshd: AuthorizedPrincipalsFile $v (names that may log in with a certificate)"
  v=$(awk '$1 == "forcecommand" { $1 = ""; sub(/^ /, ""); print; exit }' "$TMPD/sshd"); [[ -n $v && $v != none ]] && flag 2 "sshd: ForceCommand $v runs at every login"
  read -ra AKF < <(awk '$1 == "authorizedkeysfile" { $1 = ""; print; exit }' "$TMPD/sshd")
  for v in "${AKF[@]}"; do case $v in .ssh/authorized_keys|.ssh/authorized_keys2|%h/.ssh/authorized_keys|%h/.ssh/authorized_keys2|none) ;;
    *) flag 2 "sshd: AuthorizedKeysFile also names $v" ;; esac; done
  grep -Eiq '^[[:space:]]*Match[[:space:]]' "$SSHCF" 2>/dev/null && { flag 3 "sshd_config has Match blocks"; sed -n '/^[[:space:]]*[Mm]atch[[:space:]]/,$p' "$SSHCF" | show; }
  is_protected_service sshd && { svc_enabled sshd || flag 1 "sshd is required but not enabled"; svc_running sshd || flag 1 "sshd is required but not running"; }
  ! is_protected_service sshd && svc_enabled sshd && have_userlists && flag 3 "sshd is enabled but not a required service (check the README)"
fi
keyseen=$'\n'
while IFS=: read -r u _ uid _ _ _ _ _ home _; do
  [[ $u == \#* || -z $home ]] && continue
  # every place sshd looks: an AuthorizedKeysFile outside the home folder needs no home
  while IFS= read -r k; do
    [[ -s $k && $keyseen != *$'\n'"$k"$'\n'* ]] || continue
    keyseen+=$k$'\n'
    n=$(grep -cEv '^[[:space:]]*(#|$)' "$k")
    flag 2 "$k holds $n key(s): $(grep -Ev '^[[:space:]]*(#|$)' "$k" | awk '{print $NF}' | tr '\n' ' ')"
    grep -Eq 'command=|environment=|from=' "$k" && flag 1 "$k has key options (command=/environment=): $(grep -oE '(command|environment)="[^"]*"' "$k" | head -2 | tr '\n' ' ')"
  done < <({ printf '%s\n' "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; for x in "${AKF[@]}"; do [[ $x == none ]] || akf_expand "$x" "$u" "$home" "$uid"; done; } | awk '!s[$0]++')
  for k in "$home/.rhosts" "$home/.shosts"; do [[ -e $k ]] && flag 1 "$k exists (trust without a password)"; done
done <"$MASTER_PASSWD"
[[ -e /etc/hosts.equiv ]] && grep -qEv '^[[:space:]]*(#|$)' /etc/hosts.equiv && flag 1 "/etc/hosts.equiv has entries"

# ===================================================================================================================
sec "A12 Firewall" 9
for k in pf_enable pf_rules pflog_enable firewall_enable firewall_type firewall_script firewall_quiet ipfilter_enable; do line "rc: $k = $(rc_get "$k" 2>/dev/null)"; done
if command -v pfctl >/dev/null; then
  pfctl -s info 2>/dev/null | head -3 | show
  pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || { [[ ${FIREWALL:-pf} == pf ]] && flag 1 "pf is not running (pfctl -s info)"; }
  pfctl -s rules 2>/dev/null >"$TMPD/pfrules"; info "pf rules in force:"; show <"$TMPD/pfrules"
  pfctl -s nat 2>/dev/null | show
  if [[ -s $TMPD/pfrules ]]; then
    grep -Eq '^block( drop| return)?( in)?( log)?( quick)?( on [^ ]+)? all' "$TMPD/pfrules" || flag 2 "pf has no default 'block in all' rule"
    pf_pass_ports <"$TMPD/pfrules" | while IFS=$'\t' read -r p r; do
      if [[ $p == any ]]; then flag 2 "pf passes all ports: $r"; continue; fi
      n=$(port_num "${p%%:*}")
      [[ $REQ_PORTS == *" $n "* ]] && continue
      if [[ $BADPORTS == *" $n "* ]]; then flag 1 "pf lets in a backdoor/insecure port $p: $r"; else flag 2 "pf lets in port $p that no required service uses: $r"; fi
    done
  fi
  pf_pass_ports <"$TMPD/pfrules" | cut -f1 | while read -r x; do echo "$x"; port_num "${x%%:*}"; done | sort -u >"$TMPD/pfpass"
  if grep -Eq '^block' "$TMPD/pfrules" && ! grep -qx any "$TMPD/pfpass"; then
    for s in "${REQUIRED_SERVICES[@]}"; do for p in $(port_list "$s"); do
      grep -qx "$p" "$TMPD/pfpass" || flag 1 "pf blocks required service $s (port $p): no pass rule for it"
    done; done
  fi
  f=$(rc_get pf_rules 2>/dev/null); f=${f:-/etc/pf.conf}
  [[ -f $f ]] && { info "$f:"; grep -Ev '^[[:space:]]*(#|$)' "$f" | show; pfctl -nf "$f" >/dev/null 2>&1 || flag 2 "$f does not parse (pfctl -nf)"; }
fi
if kldstat -q -m ipfw 2>/dev/null; then ipfw list 2>/dev/null | show; fi
line "/etc/hosts.allow: $(grep -Ev '^[[:space:]]*(#|$)' /etc/hosts.allow 2>/dev/null | head -5 | tr '\n' ' ')"

# ===================================================================================================================
sec "A13 Display manager, autostart, browsers" 8
for f in /usr/local/etc/lightdm/lightdm.conf /usr/local/etc/lightdm/lightdm.conf.d/*.conf /usr/local/share/lightdm/lightdm.conf.d/*.conf; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|$f: |" | show
  grep -Eiq '^[[:space:]]*(greeter-)?allow-guest[[:space:]]*=[[:space:]]*true' "$f" && flag 1 "$f: LightDM guest session allowed"
  grep -Eiq '^[[:space:]]*xserver-allow-tcp[[:space:]]*=[[:space:]]*true' "$f" && flag 2 "$f: X server listens on TCP"
  grep -Eiq '^[[:space:]]*greeter-show-remote-login[[:space:]]*=[[:space:]]*true' "$f" && flag 3 "$f: remote login shown"
  al=$(grep -Ei '^[[:space:]]*autologin-user[[:space:]]*=' "$f" | cut -d= -f2 | tr -d ' '); [[ -n $al ]] && line "auto-login for $al (the image does this on purpose)"
done
grep -Ev '^[[:space:]]*(#|$)' /usr/local/etc/X11/xorg.conf.d/*.conf 2>/dev/null | grep -i 'listen' | show
for f in /usr/local/etc/xdg/autostart/*.desktop /home/*/.config/autostart/*.desktop /usr/home/*/.config/autostart/*.desktop /root/.config/autostart/*.desktop; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  ex=$(grep -m1 '^Exec=' "$f")
  if [[ $f == /usr/local/* ]]; then pkg_listed "$f" || flag 2 "autostart entry from no package: $f: $ex"
  else flag 2 "user autostart entry: $f: $ex"; fi
  grep -Eq "$SUSP" <<<"$ex" && flag 1 "autostart runs: $f: $ex"
done
for f in /home/*/.xinitrc /home/*/.xsession /home/*/.xprofile /home/*/.config/xfce4/xinitrc /usr/local/etc/xdg/xfce4/xinitrc; do
  [[ -f $f ]] || continue
  grep -nE "$SUSP" "$f" | while IFS= read -r l; do flag 1 "$f: $l"; done
done
info "-- Chromium-family profiles"
if command -v python3 >/dev/null; then
  find /home /usr/home /root -maxdepth 6 -name Preferences -path '*/.config/*' 2>/dev/null | while read -r f; do
    python3 -I - "$f" <<'PY' | while IFS= read -r l; do [[ $l == '!'* ]] && flag 1 "${l#!}" || line "$l"; done
import json, sys
f = sys.argv[1]
try: d = json.load(open(f))
except Exception as e: print(f"{f}: unreadable {e}"); sys.exit()
p = d.get("profile", {})
for k, v in sorted(p.get("default_content_setting_values", {}).items()):
    print(("!" if v == 1 and k in ("popups", "subresource_filter", "ads", "automatic_downloads", "mixed_script") else "") + f"{f}: default_content_setting_values.{k} = {v}")
for k, ex in (p.get("content_settings", {}).get("exceptions", {}) or {}).items():
    for site, val in (ex or {}).items():
        if isinstance(val, dict) and val.get("setting") == 1 and k in ("popups", "subresource_filter", "ads", "automatic_downloads", "notifications"): print(f"{f}: exception {k} allowed for {site}")
for path in (("safebrowsing", "enabled"), ("https_only_mode_enabled",), ("credentials_enable_service",), ("download", "prompt_for_download"), ("homepage",), ("session", "startup_urls")):
    cur = d
    for k in path: cur = cur.get(k) if isinstance(cur, dict) else None
    if cur is not None: print(("!" if path == ("safebrowsing", "enabled") and cur is False else "") + f"{f}: {'.'.join(path)} = {cur}")
for eid, e in (d.get("extensions", {}).get("settings", {}) or {}).items():
    n = (e.get("manifest") or {}).get("name")
    if n and e.get("location") not in (5, 10): print(f"{f}: extension {eid} {n}")
PY
  done
else
  line "python3 is not installed: Chromium Preferences listed, not parsed"
  find /home /usr/home /root -maxdepth 6 -name Preferences -path '*/.config/*' 2>/dev/null | show
fi
info "-- Firefox"
find /home /usr/home /root -maxdepth 6 \( -name prefs.js -o -name user.js \) \( -path '*/.mozilla/*' -o -path '*/.config/mozilla/*' \) 2>/dev/null | while read -r f; do
  grep -Ei 'browser\.safebrowsing|xpinstall|network\.proxy|browser\.startup\.homepage|dom\.disable_open_during_load|signon\.|security\.|extensions\.' "$f" | sed "s|^|$f: |" | show
  grep -Eq '"dom\.disable_open_during_load",[[:space:]]*false' "$f" && flag 2 "$f: pop-up blocker off"
  grep -Eq '"browser\.safebrowsing\.(malware|phishing)\.enabled",[[:space:]]*false' "$f" && flag 2 "$f: Safe Browsing off"
  grep -Eq '"network\.proxy\.type",[[:space:]]*[12]' "$f" && flag 2 "$f: a proxy is set"
  [[ $f == */user.js ]] && flag 3 "Firefox user.js (forces settings): $f"
done
for f in /usr/local/lib/firefox/distribution/policies.json /usr/local/etc/firefox/policies/policies.json /usr/local/share/chromium/policies/managed/*.json /usr/local/etc/chromium/policies/managed/*.json; do
  [[ -f $f ]] && { info "policy file $f:"; head -40 "$f" | show; }
done

# ===================================================================================================================
sec "A14 Shell start-up files, libmap, preload" 8
RCF=(/etc/profile /etc/csh.cshrc /etc/csh.login /etc/csh.logout /etc/shrc /usr/local/etc/bash.bashrc /usr/local/etc/profile /usr/local/etc/zshrc /etc/login.conf)
while IFS=: read -r u _ _ _ _ _ _ _ home _; do
  [[ $u == \#* || -z $home || ! -d $home || $home == /nonexistent || $home == /var/empty ]] && continue
  for n in .profile .shrc .cshrc .login .logout .tcshrc .bashrc .bash_profile .bash_login .bash_logout .kshrc .zshrc .zprofile .mkshrc .login_conf .mailrc .forward .netrc .xinitrc .xsession; do
    [[ -f $home/$n ]] && RCF+=("$home/$n")
  done
done <"$MASTER_PASSWD"
for f in /usr/share/skel/dot.* /etc/skel/.[!.]*; do [[ -f $f ]] && RCF+=("$f"); done
for f in $(printf '%s\n' "${RCF[@]}" | sort -u); do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  case $f in */.forward) grep -q '|' "$f" && flag 1 "$f pipes mail into a program: $(head -2 "$f" | tr '\n' ' ')"; continue ;;
             */.netrc) flag 2 "$f holds stored passwords"; continue ;; esac
  grep -nE "$SUSP" "$f" | grep -Ev '^[0-9]+:[[:space:]]*#' | while IFS= read -r l; do flag 1 "$f: $l"; done
  grep -nE '^[[:space:]]*alias[[:space:]]+(sudo|doas|su|ssh|passwd|cd|cat|ls|ps|sockstat|netstat|who|w|id|pkg|service|sysrc|pfctl|vi|ee|rm|find|crontab|kldstat|top)[[:space:]=]' "$f" | grep -Ev "alias ls=.?ls (-G|--color|-F)" | while IFS= read -r l; do flag 1 "$f: alias replaces a core command: $l"; done
  grep -nE '^[[:space:]]*(export[[:space:]]+|setenv[[:space:]]+)?PATH[[:space:]=]+["'\''(]?(/tmp|/var/tmp|\.[:/ ]|\.$)' "$f" | while IFS= read -r l; do flag 1 "$f: PATH starts somewhere unsafe: $l"; done
  grep -nE 'LD_PRELOAD|LD_LIBRARY_PATH|PROMPT_COMMAND|trap .*DEBUG|precmd|postcmd' "$f" | grep -Ev '^[0-9]+:[[:space:]]*#' | while IFS= read -r l; do flag 1 "$f: $l"; done
  if [[ $f == /home/* || $f == /usr/home/* || $f == /root/* ]]; then   # what a user's file has beyond the stock one
    sk=/usr/share/skel/dot${f##*/}; [[ -f $sk ]] || sk=/dev/null
    awk 'FILENAME == ARGV[1] { s[$0] = 1; next } !/^[ \t]*(#|$)/ && !($0 in s)' "$sk" "$f" >"$TMPD/l"
    head -25 "$TMPD/l" | sed "s|^|$f: |" | show
    while IFS= read -r l; do x=$(foreign_prog "$l") && flag 2 "$f runs $x, from no package: $l"; done <"$TMPD/l"
  fi
  if [[ $f == /etc/* && -f /var/db/etcupdate/current$f ]] && ! cmp -s "$f" "/var/db/etcupdate/current$f"; then
    flag 2 "$f differs from stock: $(diff "/var/db/etcupdate/current$f" "$f" | grep '^>' | head -3 | tr '\n' ' ')"
  fi
done
for f in /etc/libmap.conf /etc/libmap32.conf /usr/local/etc/libmap.d/*; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$|includedir)' "$f" | while IFS= read -r l; do flag 1 "$f redirects a library: $l"; done
done
for v in LD_PRELOAD LD_LIBRARY_PATH; do
  grep -rlsE -D skip "$v" /etc/login.conf /etc/rc.conf /etc/defaults/rc.conf 2>/dev/null | while read -r f; do flag 1 "$f mentions $v"; done
done
grep -Ev '^[[:space:]]*(#|$)' /etc/ttys 2>/dev/null | awk '$NF=="secure" || $0 ~ / secure/' | grep -Ev '^(ttyv[0-8]|ttyu|xc0|console|dcons)' | while IFS= read -r l; do flag 3 "/etc/ttys marks this terminal secure (root may log in): $l"; done
grep -Eq '^console.*insecure' /etc/ttys 2>/dev/null || line "console is secure in /etc/ttys (single-user mode has no password; stock)"

# ===================================================================================================================
# ---------------------------------------------------------------------------------------------------------------
# The twelve steps of the hand check (lib/audit-steps.sh): README lists, questions, the organisation's name, the
# settings each required program really uses, more start-up places, firewall files and hosts, who may change what
# root runs. Read only.
README_F=$(readme_file) || README_F=""
if [[ -n $README_F ]]; then readme_sentences "$README_F" >"$TMPD/readme-sent"; README_TITLE=$(readme_title "$README_F")
else : >"$TMPD/readme-sent"; README_TITLE=""; fi
grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$TMPD/readme-sent" 2>/dev/null | sort -u >"$TMPD/readme-ips"

sec "A16 README: what must stay, and every number and rule it asks for" 1
if [[ -s $TMPD/readme-sent ]]; then
  info "README: $README_F ($(wc -l <"$TMPD/readme-sent" | tr -d ' ') sentences); list A = must stay, list B = asked for"
  readme_lists
else not_run 1 "no README.html on a desktop"; fi

sec "A17 Forensics questions: answer them before anything changes" 2
questions_list || not_run 2 "no Forensics Question files on a desktop"

sec "A18 The organisation's name in files and file names" 3
org_search is_pkg_file "${MEDIA_KEEP_PATHS[@]:-}"

sec "A19 The settings each required program really uses, next to what the README says" 6
# rc.conf's <name>_flags and <name>_config point a program at another file; then that file is the one it reads.
bsd_eff() { # bsd_eff NAME CONF -> effective settings on stdout
  local n=$1 conf=$2
  case $n in
    sshd) sshd -T ${conf:+-f "$conf"} 2>/dev/null ;;
    named) named-checkconf -p ${conf:+"$conf"} 2>/dev/null ;;
    postfix) postconf -n 2>/dev/null; postconf -P 2>/dev/null ;;
    dovecot) doveconf -n 2>/dev/null ;;
    nginx) nginx -T 2>/dev/null ;;
    apache24) httpd -t -D DUMP_INCLUDES 2>/dev/null; httpd -S 2>/dev/null ;;
    samba_server|smbd) testparm -s 2>/dev/null ;;
    unbound|local_unbound) unbound-checkconf -o 2>/dev/null >/dev/null; [[ -n $conf ]] && conf_with_includes "$conf" ;;
    exim) exim -bP 2>/dev/null ;;
    php_fpm|php-fpm) php-fpm -tt 2>&1 | sed -E 's/^\[[^]]*\] NOTICE: *//' ;;
    *) [[ -n $conf && -f $conf ]] && conf_with_includes "$conf" ;;
  esac
}
for s in "${REQUIRED_SERVICES[@]}"; do
  n=${s%%:*}; rcs=$(command -v service >/dev/null && service -r 2>/dev/null | grep -E "/$n\$" | head -n 1)
  [[ -n $rcs ]] || rcs=$( { ls /usr/local/etc/rc.d/"$n" /etc/rc.d/"$n"; } 2>/dev/null | head -n 1)
  [[ -n $rcs ]] || { line "$n: no start script here"; continue; }
  flags=$(sysrc -n "${n}_flags" 2>/dev/null); conf=$(sysrc -n "${n}_config" 2>/dev/null)
  [[ -n $conf ]] || conf=$(grep -oE '(^| )(-c|-f|-C)[ ]+[^ ]+' <<<"$flags" | head -n 1 | awk '{print $NF}')
  [[ -n $conf ]] || conf=$(sed -nE 's/^[[:space:]]*: \$\{[a-z0-9_]+_(config|conf|conffile)(:?)=["'"'"']?([^}"'"'"' ]+).*/\3/p' "$rcs" | head -n 1)
  line "$n: start script $rcs${flags:+, flags: $flags}${conf:+, settings file: $conf}"
  looked
  if [[ -n $conf && -f $conf ]] && ! is_pkg_file "$conf"; then
    sample=/usr/local/etc/${conf##*/}.sample
    [[ $conf == /usr/local/etc/* && -f ${conf}.sample ]] || flag 1 "$n is started with a settings file no package brought (the one it really reads; the usual file has no effect): $conf"
  fi
  bsd_eff "$n" "$conf" >"$TMPD/eff-$n" 2>/dev/null
  c=$(grep -c . "$TMPD/eff-$n"); looked "$c"
  if (( c )); then line "$n: $c effective lines (all in the log)"; sed 's/^/      | /' "$TMPD/eff-$n" >>"$CP_LOG"
  else line "$n: no settings dump for this program here: read the file its start script names and every file that file includes"; fi
  SEC_STEP=7; printf '7\n' >>"$TMPD/stepsran"; readme_compare "$n" "$TMPD/eff-$n"; SEC_STEP=6
done
(( ${#REQUIRED_SERVICES[@]} )) || not_run 6 "REQUIRED_SERVICES is empty in config.conf: the README's programs are not known yet"
if command -v sshd >/dev/null; then
  sshd -T 2>/dev/null | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|authorizedprincipalscommand|authorizedkeyscommand|revokedkeys) ' |
    grep -viE ' none$' | while read -r k v; do flag 2 "sshd $k is set (who may sign in by certificate or command; the README names the authorities): $v"; done
  for mu in $(grep -hiE '^[[:space:]]*Match[[:space:]]+User' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '{for (i = 3; i <= NF; i++) print $i}' | tr ',' '\n' | grep -v '[*!?]' | sort -u); do
    id "$mu" >/dev/null 2>&1 || continue
    diff <(sshd -T 2>/dev/null | sort) <(sshd -T -C "user=$mu,host=x,addr=203.0.113.1" 2>/dev/null | sort) | grep '^>' | cut -c3- | while read -r k v; do
      flag 2 "sshd gives $mu (Match) its own $k $v"; done
  done
fi

sec "A20 More places that start a program by themselves (mail, network, packages)" 8
# mailer.conf names the program every mail command runs; the stock file names sendmail or dma.
if [[ -f /etc/mail/mailer.conf ]]; then
  looked
  grep -vE '^[[:space:]]*(#|$)' /etc/mail/mailer.conf | awk '{print $2}' | sort -u | while read -r p; do
    case $p in /usr/libexec/sendmail/sendmail|/usr/libexec/dma|/usr/libexec/dmaqueue|/usr/local/sbin/sendmail|/usr/local/sbin/postdrop|/usr/local/sbin/postqueue|/usr/local/sbin/exim|/usr/local/libexec/dma) continue ;; esac
    is_pkg_file "$p" || flag 1 "every mail command runs a program no package brought (mailer.conf): $p"
  done
fi
# resolvconf hooks, ssh's per-sign-in rc files, and package scripts that run at every install
for f in /etc/resolvconf.conf /etc/ssh/sshrc /home/*/.ssh/rc /usr/home/*/.ssh/rc /root/.ssh/rc; do
  [[ -f $f ]] || continue; looked
  case $f in /etc/resolvconf.conf) grep -nE '^[^#]*(_restart|_cmd|=.*/)' "$f" | while IFS=: read -r n r; do is_pkg_file "$f" && grep -qE '^[^#]*resolv_conf=/etc/resolv.conf' <<<"$r" && continue; flag 2 "resolvconf runs or writes something when the network changes: $f:$n $r"; done ;;
    *) flag 1 "ssh runs this file at every sign-in, before the shell: $f ($(grep -vE '^[[:space:]]*(#|$)' "$f" | head -n 2 | tr '\n' ';' | cut -c1-140))" ;;
  esac
done
for d in /usr/local/share/pkg/triggers /usr/share/pkg/triggers; do
  [[ -d $d ]] || continue
  find "$d" -type f 2>/dev/null | while read -r f; do looked; is_pkg_file "$f" || flag 1 "a package trigger from no package (runs at every package action): $f"; done
done
# Login classes give an account its own environment and limits; a setenv with a loader or start-up variable runs code at
# sign-in. Only those variables count (":copyright=", ":requirehome@" and the like are plain settings), and a line the stock
# file has too is never a finding.
LCSTOCK=/var/db/etcupdate/current/etc/login.conf
grep -nE ':setenv=([^:]*[^A-Za-z0-9_])?(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|LD_32_PRELOAD|LD_32_LIBRARY_PATH|BASH_ENV|ENV|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|PERL5LIB|RUBYOPT|NODE_OPTIONS)=' /etc/login.conf 2>/dev/null |
  while IFS= read -r l; do
    n=${l%%:*}; r=${l#*:}; looked
    [[ -f $LCSTOCK ]] && grep -qxF -- "$r" "$LCSTOCK" && continue
    flag 1 "a login class gives every sign-in a loader or start-up variable: /etc/login.conf:$n $(cut -c1-150 <<<"$r")"
  done
# at jobs: each is a file; a job from an account is a program run later as that account.
for f in /var/at/jobs/*; do [[ -f $f ]] || continue; looked; flag 2 "at job waiting to run: $f (owner $(stat -f %Su "$f"); $(grep -vE '^[[:space:]]*(#|$|umask|cd |export|[A-Z_]+=)' "$f" | tail -n 2 | tr '\n' ';' | cut -c1-140))"; done
while IFS= read -r f; do
  looked; is_pkg_file "$f" && continue
  grep -qE '^[[:space:]]*import[[:space:]]' "$f" && flag 1 "a Python path file runs code at the start of every Python program: $f"
done < <(find /usr/local/lib/python3* -maxdepth 2 -name '*.pth' -type f 2>/dev/null)

sec "A21 The firewall's files against what is loaded, and the hosts file against the README" 9
if command -v pfctl >/dev/null && [[ -f /etc/pf.conf ]]; then
  looked
  pfctl -sA 2>/dev/null | sed 's/^[[:space:]]*//' | while read -r a; do
    [[ -n $a ]] || continue; looked
    pfctl -a "$a" -sr 2>/dev/null | grep -E '^pass in' | while read -r r; do flag 1 "a pf anchor lets traffic in that /etc/pf.conf does not show: anchor $a: $r"; done
  done
  grep -nE '^[[:space:]]*(include|load anchor|anchor)[[:space:]]' /etc/pf.conf 2>/dev/null | while IFS=: read -r n r; do line "pf.conf:$n $r"; done
  # A file pf.conf includes (include "FILE", load anchor NAME from "FILE") is part of the rules; one from no package that
  # lets traffic in does not show in pf.conf itself.
  sed -nE 's/^[[:space:]]*(include|load anchor[[:space:]]+[^[:space:]]+[[:space:]]+from)[[:space:]]+"([^"]+)".*/\2/p' /etc/pf.conf 2>/dev/null | while IFS= read -r inc; do
    [[ -f $inc ]] || continue; looked; is_pkg_file "$inc" && continue
    grep -nE '^[[:space:]]*pass[[:space:]]+(in|quick|on|proto|from|inet)' "$inc" | grep -vE '^[0-9]+:[[:space:]]*pass[[:space:]]+out' | while IFS=: read -r n r; do
      flag 1 "pf.conf includes a file from no package that lets traffic in: $inc:$n $(cut -c1-140 <<<"$r")"; done
  done
fi
hosts_vs_readme

sec "A22 Who may change what root runs" 10
{ for f in /etc/rc.d/* /usr/local/etc/rc.d/*; do
    [[ -f $f ]] || continue; n=${f##*/}; sysrc -n "${n}_enable" 2>/dev/null | grep -qiE '^(yes|true|on|1)$' || continue
    printf '%s\n' "$f"; c=$(sed -nE 's/^[[:space:]]*command=["'"'"']?([^"'"'"' ]+).*/\1/p' "$f" | head -n 1); [[ $c == /* ]] && printf '%s\n' "$c"
  done
  # The whole command, one a line: root_runs takes every path in it ("root /bin/sh /opt/x/job.sh" runs job.sh), and one
  # in /tmp, /var/tmp or /dev/shm whoever owns it and also when it is not there now.
  awk '!/^[[:space:]]*(#|$|[A-Z_]+=)/ && $6 == "root" {s = ""; for (i = 7; i <= NF; i++) s = s " " $i; print s}' /etc/crontab /etc/cron.d/* /usr/local/etc/cron.d/* 2>/dev/null
  awk '!/^[[:space:]]*(#|$|[A-Z_]+=)/ {s = ""; for (i = 6; i <= NF; i++) s = s " " $i; print s}' /var/cron/tabs/root 2>/dev/null; } | root_runs
not_run 12 "it reads what is left after the scripts: compare the audit's findings with the run's log, and look for penalties"

sec "A15 Protected items: the scoring engine and what the README requires" 1
for d in /opt/bluefire /usr/local/bluefire /opt/CyberPatriot /usr/local/etc/rc.d/bluefire_engine /etc/rc.d/bluefire_engine; do
  [[ -e $d ]] || continue
  line "$d: $(stat -f '%Sp %Su:%Sg flags=%Sf %Sm' "$d")"
  [[ -d $d ]] && find "$d" -maxdepth 2 -exec stat -f '%Sp %Su:%Sg flags=%Sf %z %N' {} + 2>/dev/null | head -30 | show
done
if svc_exists bluefire_engine; then
  line "bluefire_engine: enabled=$(svc_enabled bluefire_engine && echo yes || echo NO) running=$(svc_running bluefire_engine && echo yes || echo NO)"
  svc_running bluefire_engine || flag 1 "the scoring engine bluefire_engine is not running - start it (service bluefire_engine start); never remove it"
else line "no bluefire_engine rc.d service on this machine"; fi
ps -axww -o pid,user,args 2>/dev/null | grep -Ei 'bluefire|ccs|cyberpatriot|scoring' | grep -v grep | show
info "-- README-required services"
for s in "${REQUIRED_SERVICES[@]}"; do
  k=$(svc_key "$s")
  if from_inetd "$s" || { ! svc_exists "$k" && [[ -n $(inetd_lines_for "$s" /etc/inetd.conf) ]]; }; then
    line "$s runs from inetd (/etc/inetd.conf)"; svc_running inetd || flag 1 "required service $s runs from inetd, and inetd is not running"; continue; fi
  if ! svc_exists "$k"; then flag 1 "required service $s ($k) has no rc.d script - is its package installed?"; continue; fi
  e=$(svc_enabled "$k" && echo yes || echo NO); r=$(svc_running "$k" && echo yes || echo NO)
  line "$k ($(svc_rcvar "$k")): enabled=$e running=$r ports=$(port_list "$s" | tr '\n' ' ')"
  [[ $e == yes ]] || flag 1 "required service $k is not enabled"
  [[ $r == yes ]] || flag 1 "required service $k is not running"
done
info "-- README-required packages and users"
for p in "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do
  m=$(pkgs_matching "$p" | tr '\n' ' '); [[ -n $m ]] && line "required package $p: $m" || flag 2 "required package $p is not installed (or the name is wrong)"
done
[[ -n $CURRENT_USER ]] && { user_exists "$CURRENT_USER" || flag 1 "CURRENT_USER $CURRENT_USER has no account"; }
for u in "${AUTHORIZED_ADMINS[@]}"; do user_exists "$u" && [[ $(user_hash "$u") == '*LOCKED*'* ]] && flag 1 "authorized administrator $u is locked"; done
for u in "${AUTHORIZED_USERS[@]}"; do user_exists "$u" && [[ $(user_hash "$u") == '*LOCKED*'* ]] && flag 2 "authorized user $u is locked"; done

# ===================================================================================================================
[[ -n $SEC_N ]] && printf '%s\t%s\n' "$SEC_N" $(( $(date +%s) - SEC_T )) >>"$TMPD/times"; SEC_N=""
section "PRIORITISED FINDINGS (P1 likely scored or dangerous, P2 probably, P3 look at it)  - took $(( ($(date +%s) - T0) / 60 )) min"
# Repeats are grouped (inv_group in lib/inventory.sh): a kind seen 4+ times (P1: 6+) is one line with a count and
# examples. Every finding is in the log above, one line each.
if [[ -f $TMPD/flags ]]; then
  sort -s -t$'\t' -k1,1n "$TMPD/flags" | awk -F'\t' '!seen[$0]++' >"$TMPD/flags-u"
  for pr in 1 2 3; do printf '      P%s: %s\n' "$pr" "$(awk -F'\t' -v p=$pr '$1==p' "$TMPD/flags-u" | wc -l | tr -d ' ')"; done | tee -a "$CP_LOG"
  inv_group "$TMPD/flags-u" | tee -a "$CP_LOG"
fi
info "findings by step of the hand check, then one count line per step:"
steps_summary
info "section times (seconds):"
awk -F'\t' '{split($1, a, " "); printf "%s%s=%s", (NR>1?"  ":"      "), a[1], $2} END {print ""}' "$TMPD/times" 2>/dev/null | tee -a "$CP_LOG"
if [[ -s $TMPD/failed ]]; then report "sections that FAILED:"; sed 's/^/      /' "$TMPD/failed" | tee -a "$CP_LOG"; else ok "no section failed"; fi
if [[ -s $TMPD/skipped ]]; then info "sections or checks SKIPPED:"; sed 's/^/      /' "$TMPD/skipped" | tee -a "$CP_LOG"; fi
info "full output: $CP_LOG"
line "AUDIT COMPLETE: all sections ran, $(( ($(date +%s) - T0) / 60 )) min ($(( $(date +%s) - T0 )) s)"
cp_done
