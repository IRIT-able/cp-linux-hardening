#!/usr/bin/env bash
# recon.sh - READ-ONLY reconnaissance before hardening (Debian 12, Mint 21/22, Ubuntu). Changes nothing.
# It finds what the image author changed: files born or edited after the install, package configs that differ from
# the stock package, hand-installed packages, listeners and what starts them, cron/timers/at, accounts the README does
# not list, privileged groups, password ageing, critical-service configs, display manager, browser profiles,
# per-interface sysctls, sensitive file modes, apt sources, polling agents and log-ins. It ends with a prioritised list.
# Usage: sudo ./recon.sh [--config FILE] [--deep]   (--deep: conffile diffs against the stock .debs, and R17, one pass
# over every file on the local filesystems; about 10-15 minutes on a desktop image)
# Output: the terminal and /root/cp-recon-<time>.txt
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/inventory.sh"
DEEP=0; args=()
for a in "$@"; do [[ $a == --deep ]] && DEEP=1 || args+=("$a"); done
CP_LOG=/root/cp-recon-$(date +%Y%m%d-%H%M%S).txt
cp_init "RECON" --audit "${args[@]}"
MODE=audit   # never apply, whatever was passed
# Run before the config is written (config.conf still the example): the example's names would make every account look
# unauthorized, so the user lists are ignored until a real config exists.
if [[ -f ${CP_CONFIG:-} && -f $(dirname "$0")/config.conf.example ]] && cmp -s "$CP_CONFIG" "$(dirname "$0")/config.conf.example"; then
  AUTHORIZED_ADMINS=(); AUTHORIZED_USERS=(); info "config.conf is still the example: accounts are listed, not judged against a README"
fi

TMPD=$(mktemp -d /root/.cp-recon.XXXXXX); : >"$TMPD/.t0"; trap 'rm -rf "$TMPD"' EXIT   # under /root: fs.protected_regular breaks /tmp
# Findings go to a file (many checks run inside pipelines, i.e. subshells). Priority: 1 likely scored or dangerous,
# 2 probably, 3 look at it.
# The twelve steps of the hand check (docs/hunt-checklist.md): every section belongs to one, every finding is listed under
# its step at the end, and each step ends with a count line ("looked at" = lines shown) or says why it did not run.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/audit-steps.sh"   # STEP_NAMES and the step helpers, shared with freebsd/full-audit.sh
SEC_STEP=0
flag() { local p=$1; shift; printf '%s\t%s\n' "$p" "$*" >>"$TMPD/flags"; printf '%s\t%s\t%s\n' "$SEC_STEP" "$p" "$*" >>"$TMPD/steps"; report "[P$p] $*"; }
line() { printf '%s\n' "$SEC_STEP" >>"$TMPD/looked"; printf '      %s\n' "$*" | tee -a "$CP_LOG"; }
# looked N: N things looked at in this step that were not shown one by one (a file read whole, a list compared).
looked() { local i; for (( i = 0; i < ${1:-1}; i++ )); do printf '%s\n' "$SEC_STEP" >>"$TMPD/looked"; done; }
# not_run STEP WHY: the step (or part of it) could not run here; the count lines at the end say so instead of a number.
not_run() { local st=$1; shift; printf '%s\t%s\n' "$st" "$*" >>"$TMPD/notrun"; info "step $st NOT RUN: $*"; }

# Members of a group, those who have it as their primary group included (/etc/group does not list them). A service
# account that cannot log in (cups-pk-helper in lpadmin) is left out of the second kind.
grp_members() {
  local gid; gid=$(getent group "$1" | cut -d: -f3)
  { getent group "$1" | cut -d: -f4 | tr ',' '\n'
    awk -F: -v g="$gid" '$4 == g && $7 !~ /\/(nologin|false|sync)$/ {print $1}' /etc/passwd; } | sed '/^$/d' | sort -u
}
# The files sudo reads: /etc/sudoers, /etc/sudoers.d, and what they include from other places. In a folder sudo passes over
# a name with a dot in it or a ~ at its end (old.bak).
sudo_dir() { local f; for f in "$1"/*; do [[ ${f##*/} == *.* || $f == *'~' ]] || printf '%s\n' "$f"; done; }
sudo_files() {
  local todo seen=" " f p x; mapfile -t todo < <(echo /etc/sudoers; sudo_dir /etc/sudoers.d)
  while (( ${#todo[@]} )); do
    f=${todo[0]}; todo=("${todo[@]:1}")
    [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; printf '%s\n' "$f"
    while read -r _ p; do
      p=${p%%[[:space:]]#*}; p=${p//[\"\\]/}; p=${p//%h/$(hostname -s 2>/dev/null)}; [[ $p == /* ]] || p=$(dirname "$f")/$p
      if [[ -d $p ]]; then while IFS= read -r x; do todo+=("$x"); done < <(sudo_dir "$p"); else todo+=("$p"); fi
    done < <(grep -E '^[[:space:]]*[@#]include(dir)?[[:space:]]' "$f")
  done
}
# Every rule in those files as file:line:rule. Lines that end in a backslash are joined; "#1001 ALL=..." is a rule for
# that user id, not a comment. A comment ends with its line, a backslash at its end does not join the next one. Defaults,
# aliases and includes are left out.
sudo_rules() {
  local f
  while IFS= read -r f; do
    awk -v f="$f" '
      function cut(s,  i, c, q) {
        for (i = 1; i <= length(s); i++) {
          c = substr(s, i, 1)
          if (c == "\\") i++
          else if (c == "\"") q = !q
          else if (c == "#" && !q && substr(s, i + 1) !~ /^(-1|[0-9])/) return substr(s, 1, i - 1)
        }
        return s
      }
      { if (l == "") n = NR; l = l cut($0) }
      l ~ /\\$/ { sub(/\\$/, " ", l); next }
      { r = l; l = ""; sub(/^[ \t]+/, "", r)
        if (r != "" && r !~ /^#([^0-9]|$)/ && r !~ /^(@include|Defaults|(User|Runas|Host|Cmnd|Cmd)_Alias)/) print f ":" n ":" r }' "$f"
  done < <(sudo_files)
}
# sudo_subjects RULE: who the rule is for, one name a line ("bob, carol ALL=..." is two). sudo_subject_ok NAME: true for
# root, the admin groups, the README's administrators and the groups the README gives sudo rights to.
sudo_subjects() { sed -E 's/^([^,[:space:]]+([[:space:]]*,[[:space:]]*[^,[:space:]]+)*).*/\1/' <<<"$1" | tr ',' '\n' | tr -d ' \t"'; }
sudo_subject_ok() {
  case $1 in root|'#0'|%sudo|%admin) return 0 ;; %*) in_list "${1#%}" "${SUDO_GROUPS_KEEP[@]}"; return ;; esac
  in_list "$1" "${AUTHORIZED_ADMINS[@]}" || { have_userlists && is_self "$1"; }
}

# Two more lists for the whole-disk pass, from the same inventory lines (lib/inventory.sh).
# inv_disguise PKGSET < inventory -> files with a picture, document or text name, for the content check.
inv_disguise() {
  awk -F'\t' 'FILENAME == ARGV[1] { own[$0] = 1; next }
    { p = $7; for (i = 8; i <= NF; i++) p = p "\t" $i; lp = tolower(p) }
    $5 == "f" && $6 > 20000 && p ~ /^\/(home|root|tmp|var\/tmp|srv|opt|var\/www|var\/ftp|mnt|media|dev\/shm)\// && !(p in own) &&
      p !~ /\/\.(mozilla|config|cache|local\/share|thunderbird|vscode|npm|cargo|rustup|gnupg|pki|java)\// &&
      lp ~ /\.(jpg|jpeg|png|gif|bmp|tif|tiff|webp|svg|ico|pdf|odt|ods|odp|doc|docx|xls|xlsx|ppt|pptx|csv|txt|md|html?|xml|json|sqlite|db)$/ { print p }' "$1" -
}
# inv_quiet_media KEEP_PATHS < inventory -> media in the Trash and in the hidden folders inv_classify leaves out.
inv_quiet_media() {
  awk -F'\t' -v keep=" $1 " '
    BEGIN { nk = split(keep, k, " ") }
    { p = $7; for (i = 8; i <= NF; i++) p = p "\t" $i; lp = tolower(p) }
    $5 == "f" && p ~ /^\/(home|root)\// && p ~ /\/\.(mozilla|config|local\/share|thunderbird|gnupg|pki|java)\// && p !~ /\/\.(cache|vscode|npm|cargo|rustup)\// &&
      lp ~ /\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|ogv|opus|flv|webm|mpg|mpeg|3gp|aiff|mid|midi)$/ {
      for (i = 1; i <= nk; i++) if (index(p, k[i] "/") == 1) next
      print "2\t" (p ~ /\/\.local\/share\/Trash\// ? "media file in the Trash (" : "media file in a hidden folder (") $6 " bytes): " p }'
}

# Every section is timed; a section that is skipped or fails says so here and again in the final summary.
T0=$(date +%s); SEC_T=$T0; SEC_N=""
# The checksum pass over every packaged file (R2) is the longest part on a desktop image (10 minutes on Mint). It is
# started now, at low priority, and runs while the other sections do; R2 waits for it. The packages are split into one
# run per processor (at most 4), each into its own file; the files are joined in package order, so the output is the
# same as one run's.
verify_packages() {
  local n i lo=(nice -n 10)
  command -v ionice >/dev/null && lo+=(ionice -c3)
  n=$(nproc 2>/dev/null || echo 1); (( n > 4 )) && n=4; (( n < 1 )) && n=1
  dpkg-query -W -f='${db:Status-Status} ${binary:Package}\n' 2>/dev/null | awk '$1 != "not-installed" && $1 != "config-files" {print $2}' >"$TMPD/vpkgs"
  if (( n == 1 )) || [[ ! -s $TMPD/vpkgs ]]; then "${lo[@]}" dpkg --verify 2>/dev/null; return; fi
  split -d -n "l/$n" "$TMPD/vpkgs" "$TMPD/vpkgs."
  for i in "$TMPD"/vpkgs.[0-9]*; do [[ -s $i ]] && { xargs "${lo[@]}" dpkg --verify <"$i" >"$i.out" 2>/dev/null & }; done
  wait
  for i in "$TMPD"/vpkgs.[0-9]*; do [[ $i == *.out ]] || cat "$i.out" 2>/dev/null; done
}
verify_packages >"$TMPD/verify.raw" &
VERIFY_PID=$!
# show_text for a longer text: its first 60 lines, then the active lines (no comments, no blank ones) of the rest. What
# an author adds to sshd_config, pg_hba.conf or .bashrc stands at the end, after more than 60 lines of stock text.
show_long() {
  local all rest
  show_text "$1" 60 || return 1
  all=$(show_text "$1" 100000 | tail -n +62) || return 0
  rest=$(grep -vE '^      \| [[:space:]]*(#|//|;|$)' <<<"$all") || return 0
  printf '      | -- active lines after line 60:\n'; tail -n 80 <<<"$rest"
  (( $(wc -l <<<"$rest") > 80 )) && printf '      | (the last 80 of %s active lines)\n' "$(wc -l <<<"$rest")"
  return 0
}
# sec "Rn TITLE" STEP: a new section, under that step of the hand check.
sec() { local now; now=$(date +%s); [[ -n $SEC_N ]] && printf '%s\t%s\n' "$SEC_N" $((now - SEC_T)) >>"$TMPD/times"; SEC_N=$1; SEC_T=$now; SEC_STEP=${2:-0}
  printf '%s\n' "$SEC_STEP" >>"$TMPD/stepsran"; section "$1${2:+ (step $2)}"; }
skipped() { printf '%s: %s\n' "${SEC_N%% *}" "$*" >>"$TMPD/skipped"; info "SKIPPED: $*"; }
failed() { printf '%s: %s\n' "${SEC_N%% *}" "$*" >>"$TMPD/failed"; report "SECTION FAILED: $*"; }
# Things a stock system has that no package file list names. apt_housekeeping CMD: an APT hook that only deletes
# files in apt's own cache (container and cloud images clean it after every run).
APT_HK_RE='^rm -f( /var/cache/apt/[^ ;&|`$()<>]+)+( \|\| true)?$'
apt_housekeeping() { [[ $1 =~ $APT_HK_RE && $1 != *..* ]]; }
# stock_image_file PATH: a file the image builder writes itself: a minimised Ubuntu's unminimize and its MOTD note, and
# the policy-rc.d of a container or chroot build that only stops services from starting while packages install, and
# its initctl stub.
stock_image_file() {
  case $1 in
    /usr/local/sbin/unminimize|/etc/update-motd.d/60-unminimize) [[ -f /etc/dpkg/dpkg.cfg.d/excludes ]] && grep -qi 'minimi[sz]' "$1" ;;
    /usr/sbin/policy-rc.d) [[ $(grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null) == 'exit 101' ]] ;;
    /sbin/initctl|/usr/sbin/initctl)   # the do-nothing stand-in for upstart's initctl, the real one moved aside (dpkg-divert)
      grep -qxF "${1#/usr}.distrib" /var/lib/dpkg/diversions 2>/dev/null && [[ $(grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null) == 'exit 0' ]] ;;
    *) return 1 ;;
  esac
}
# caps_not_stock < inv_caps findings: without the capabilities a package's own install script gives its file (setcap in
# the postinst: netdata's apps.plugin, gstreamer's gst-ptp-helper); those are in the log.
caps_not_stock() {
  local pr txt p pk
  while IFS=$'\t' read -r pr txt; do
    p=${txt#*: }; p=${p%% *}
    pk=$(dpkg -S "$p" 2>/dev/null | head -n 1 | cut -d: -f1)
    if [[ -n $pk ]] && grep -qsE "^[^#]*setcap.*${p##*/}" /var/lib/dpkg/info/"$pk".postinst /var/lib/dpkg/info/"$pk":*.postinst; then
      printf '      %s (set by the install script of %s)\n' "$txt" "$pk" >>"$CP_LOG"; continue
    fi
    printf '%s\t%s\n' "$pr" "$txt"
  done
}
# pkg_made_account USER: the package whose maintainer script or sysusers.d file makes this account (stdout).
pkg_made_account() {
  local f
  f=$(grep -lE "(useradd|adduser)[^#]*[[:space:]]['\"]?$1['\"]?([[:space:]]|$|;|\|)" /var/lib/dpkg/info/*.preinst /var/lib/dpkg/info/*.postinst 2>/dev/null | head -n 1)
  [[ -z $f ]] && for f in /usr/lib/sysusers.d/*.conf ""; do [[ -n $f ]] && is_pkg_file "$f" && grep -qE "^u[[:space:]]+$1[[:space:]]" "$f" && break; done
  [[ -n $f ]] || return 1; f=${f##*/}; printf 'package %s\n' "${f%.*}"
}
# pkg_put_in_group USER GROUP: the package whose maintainer script adds a system account to that group (stdout).
pkg_put_in_group() {
  local uid f
  uid=$(id -u "$1" 2>/dev/null) || return 1; (( uid < UID_MIN )) || return 1
  f=$(grep -lE "^[^#]*((adduser|addgroup)([[:space:]]+-[-a-z]+)*[[:space:]]+['\"]?$1['\"]?[[:space:]]+['\"]?$2['\"]?([[:space:]]|$|;)|usermod[^#]*-a?G[[:space:]]*['\"]?([a-z_-]+,)*$2(,[a-z_-]+)*['\"]?[[:space:]]+['\"]?$1['\"]?([[:space:]]|$|;)|gpasswd[[:space:]]+-a[[:space:]]+$1[[:space:]]+$2)" /var/lib/dpkg/info/*.postinst 2>/dev/null | head -n 1)
  [[ -n $f ]] || return 1; f=${f##*/}; printf 'package %s\n' "${f%.*}"
}
info "host $(hostname)  time $(date -Is)  kernel $(uname -r)  os $OS_NAME"

# ---------------------------------------------------------------------------------------------------------------
sec "R1 The author window: when the install ended, and what changed after it" 4
inst=$(stat -c %W / 2>/dev/null); [[ $inst =~ ^[0-9]+$ && $inst -gt 0 ]] || inst=0
for f in /var/log/installer/syslog /var/log/installer/status /var/log/installer/initial-status.gz /etc/machine-id; do
  [[ -e $f ]] && { t=$(stat -c %Y "$f"); (( inst == 0 || t > inst )) && inst=$t; break; }
done
(( inst > 0 )) || inst=$(stat -c %Y /var/lib/dpkg/info/base-files.list)
info "install finished about $(date -d @"$inst" -Is) (installer log / root fs birth)"
# Files changed more than an hour after the install, outside the noisy places. The newest ones date the author's work.
find /etc /usr /var /opt /home /root /srv /boot -xdev \
  \( -path /var/cache -o -path /var/lib/apt/lists -o -path /var/lib/dpkg -o -path /var/log/journal -o -path /var/lib/systemd \
     -o -path '*/.cache' -o -path /var/tmp -o -path /var/lib/snapd -o -path /usr/share/mime -o -path /var/lib/bluefire \
     -o -path /opt/CyberPatriot -o -path /var/lib/ucf -o -path '/root/.cp-recon.*' -o -path /root/cp-state \) -prune -o \
  -type f -newermt "@$((inst + 3600))" -printf '%T@ %p\n' 2>/dev/null | sort -n >"$TMPD/changed"
info "$(wc -l <"$TMPD/changed") files changed after the install (list in the log); the last 60 that no package owns:"
# The package lists are compared in one go: after an upgrade there are a hundred thousand packaged files with a new date,
# and pkg_listed starts a program for each. The moved-aside copy of a packaged file (dpkg-divert) counts as packaged.
inv_pkgset >"$TMPD/pkgset"
{ cat "$TMPD/pkgset"; awk 'FILENAME == ARGV[1] { own[$0] = 1; next }
    FNR % 3 == 1 { f = $0 } FNR % 3 == 2 && (f in own) { print; if (/^\/(bin|sbin|lib)/) print "/usr" $0 }' "$TMPD/pkgset" /var/lib/dpkg/diversions; } >"$TMPD/owned-names" 2>/dev/null
awk 'FILENAME == ARGV[1] { own[$0] = 1; next } { p = $0; sub(/^[^ ]+ /, "", p) } !(p in own)' "$TMPD/owned-names" - <"$TMPD/changed" >"$TMPD/changed-own"
awk '{ sub(/^[^ ]+ +/, ""); print }' /var/lib/ucf/hashfile >>"$TMPD/owned-names" 2>/dev/null   # for the list of old dates below
n=0; shown=()
while read -r t p; do
  [[ $p == /* ]] || continue   # the second half of a name with a line break in it
  is_protected_path "$p" && continue
  case $p in /var/log/*|/home/*/.local/share/recently-used*|/home/*/.config/pulse/*|*/.xsession-errors*) continue ;; esac
  line "$(date -d @"${t%.*}" '+%F %T')  $p"; n=$((n+1)); shown+=("$p")
  case $p in
    /etc/*|/usr/*|/boot/*|/root/*|/opt/*) flag 2 "not from any package, changed after the install: $p" ;;
  esac
done <"$TMPD/changed-own"
(( n )) || ok "no unpackaged file changed after the install"
# A file can be given an old date (touch -d), but not an old change time (ctime). An upgraded package gives its files a
# new ctime and an old date too, so only files from no package are listed.
find /etc /usr /opt /home /root /srv /boot -xdev \
  \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.config/mozilla' -o -path '/root/.cp-recon.*' -o -path /root/cp-state -o -path /opt/CyberPatriot \) -prune -o \
  -type f ! -newermt "@$((inst + 3600))" -newerct "@$((inst + 3600))" -printf '%C@ %T@ %p\n' 2>/dev/null |
  awk 'FILENAME == ARGV[1] { own[$0] = 1; next } { p = $0; sub(/^[^ ]+ [^ ]+ /, "", p) } !(p in own)' "$TMPD/owned-names" - | sort -rn |
  while read -r c t p; do
    [[ $p == /* ]] || continue
    is_protected_path "$p" || [[ $p == "$CP_ROOT"/* ]] && continue   # these scripts, unpacked from an archive
    # useradd copies /etc/skel with its old dates.
    case $p in /home/*/*) rel=${p#/home/*/}; [[ -f /etc/skel/$rel ]] && cmp -s "/etc/skel/$rel" "$p" && continue ;; esac
    printf '%s %s %s\n' "${c%.*}" "${t%.*}" "$p"
  done >"$TMPD/backdated"
if [[ -s $TMPD/backdated ]]; then
  k=$(wc -l <"$TMPD/backdated"); info "$k files from no package have a date from before the install ended but were put here or changed after it (the 100 latest of the system, then the 100 latest in homes, /opt and /srv; all in the log):"
  sed 's/^/      /' "$TMPD/backdated" >>"$CP_LOG"
  # Apart, or one archive unpacked in a home folder would push the system's files off the list.
  grep -E '^[0-9]+ [0-9]+ /(etc|usr|boot|root)/' "$TMPD/backdated" | head -n 100 >"$TMPD/backdated-show"
  grep -vE '^[0-9]+ [0-9]+ /(etc|usr|boot|root)/' "$TMPD/backdated" | head -n 100 >>"$TMPD/backdated-show"
  while read -r c t p; do
    line "dated $(date -d @"$t" +%F), changed $(date -d @"$c" '+%F %T')  $p"
    case $p in /etc/*|/usr/*|/boot/*|/root/*) flag 2 "not from any package, older date than its last change: $p" ;; esac
  done <"$TMPD/backdated-show"
  k=$((k - $(wc -l <"$TMPD/backdated-show"))); (( k > 0 )) && skipped "$k more files with an older date than their last change are only in the log"
fi
cut -d' ' -f2- "$TMPD/changed" >>"$CP_LOG"
# The evidence itself: what the newest of those files say, and the rotated or compressed logs from the same window,
# so a question about one of them can be answered from this report (show_text in lib/common.sh).
info "-- what those files say (text under 64 KB, first 60 lines and the active lines after them; newest 40 files, then rotated and compressed logs)"
k=0
for (( i = ${#shown[@]} - 1; i >= 0 && k < 40; i-- )); do
  show_skip "${shown[i]}" && continue
  out=$(show_long "${shown[i]}") && { printf '%s\n' "$out" | tee -a "$CP_LOG"; k=$((k+1)); }
done
grep -E ' /var/log/[^ ]*(\.[0-9]+|\.(gz|bz2|xz|zst))$' "$TMPD/changed" | tail -20 | while read -r t p; do show_text "$p" 60 | tee -a "$CP_LOG"; done
# Against a clean system, whatever the dates say: the drop-in folders of the kernel, loader, PAM, sudo, limits, ssh and
# systemd hold only packaged files on a fresh install, so a file from no package there is a setting the image added.
for d in /etc/sysctl.d /etc/modprobe.d /etc/modules-load.d /etc/ld.so.conf.d /etc/security/limits.d /etc/security/namespace.d \
         /etc/sudoers.d /etc/pam.d /etc/ssh/sshd_config.d /etc/ssh/ssh_config.d /etc/systemd/system.conf.d /etc/systemd/logind.conf.d \
         /etc/systemd/journald.conf.d /etc/systemd/coredump.conf.d; do
  [[ -d $d ]] || continue
  for f in "$d"/*; do
    [[ -f $f ]] || continue; looked
    is_pkg_file "$f" || is_protected_path "$f" && continue
    [[ -L $f && $(readlink "$f") == /etc/alternatives/* ]] && continue   # update-alternatives' link
    grep -qs 'pam-auth-update' "$f" && continue                          # written by pam-auth-update from packaged profiles
    case ${f##*/} in cp-*|*-cp-*|98-sysctl-kept*) continue ;; esac       # these scripts' own files
    a=$(grep -vE '^[[:space:]]*(#|;|$)' "$f" 2>/dev/null | head -n 3 | tr '\n' ';' | cut -c1-160)
    [[ -n $a ]] && flag 2 "a clean install has no such file: $f, from no package, sets: $a"
  done
done

# ---------------------------------------------------------------------------------------------------------------
# dpkg_unfiltered: dpkg --verify lines without the files dpkg was told not to install (path-exclude in dpkg.cfg.d, as
# on minimised and container images: their documentation is "missing" by design). The last matching filter wins.
dpkg_unfiltered() {
  local f
  for f in /etc/dpkg/dpkg.cfg.d/* /etc/dpkg/dpkg.cfg; do [[ -f $f ]] && sed -nE 's/^[[:space:]]*path-(exclude|include)[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1\t\2/p' "$f"; done >"$TMPD/dpkg-filters"
  [[ -s $TMPD/dpkg-filters ]] || { cat; return; }
  awk -F'\t' 'function rx(g,   r, i, c) { r = ""; for (i = 1; i <= length(g); i++) { c = substr(g, i, 1)
         if (c == "*") r = r ".*"; else if (c == "?") r = r "."; else if (index("\\.+^$(){}|", c)) r = r "\\" c; else r = r c }
         return "^" r "$" }
    FNR == NR { nf++; inc[nf] = ($1 == "include"); re[nf] = rx($2); next }
    { split($0, w, " "); if (w[1] != "missing") { print; next }
      p = $0; sub(/^missing[ \t]+([a-z][ \t]+)?/, "", p); keep = 1; for (i = 1; i <= nf; i++) if (p ~ re[i]) keep = inc[i]
      if (keep) print }' "$TMPD/dpkg-filters" -
}
sec "R2 Package files that differ from the package (dpkg --verify of every installed package)" 5
# Hash every packaged file. On a desktop image this is about half an hour and it is not cut short: a semi-finals
# audit that stops at five minutes misses replaced programs. --deep also diffs edited conffiles against the stock .deb.
wait "$VERIFY_PID" 2>/dev/null
command -v dpkg >/dev/null || failed "dpkg is missing: package checksums not verified"
grep -v '^??5?????? c /etc/\(default/grub\|motd\)' "$TMPD/verify.raw" | dpkg_unfiltered >"$TMPD/verify"
pkg_cache_load   # pkg_owner below runs in $(...): answer from the loaded file list, not dpkg -S per file
while read -r flags kind path; do
  [[ -z $path ]] && path=$kind
  printf '%s\n' "$path" >>"$TMPD/pkgchanged"   # step 3 (org_search) reads it: a packaged file that differs from its package
  is_protected_path "$path" && continue
  pkg=$(pkg_owner "$path")
  case $path in
    /etc/apt/apt.conf.d/*) flag 2 "edited apt setting ($pkg): $path [$flags] (its active lines are in R14)" ;;
    /etc/pam.d/*|/etc/sudoers*|/etc/ssh/*|/etc/security/*|/etc/login.defs|/etc/sysctl.conf|/etc/gdm3/*|/etc/lightdm/*|/etc/postfix/*|/etc/apache2/*|/etc/samba/*|/etc/vsftpd.conf|/etc/mysql/*|/etc/php/*|/etc/apt/*|/etc/profile|/etc/bash.bashrc|/etc/environment|/etc/ld.so.*|/etc/crontab|/etc/hosts*|/etc/nginx/*)
      flag 1 "edited config ($pkg): $path [$flags]" ;;
    /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*.so*|/lib/*)
      if [[ $flags == missing ]]; then
        # Deleted: a tool the README or a check needs. /lib also holds units and data, which matter less.
        case $path in /lib/*.so*|/usr/*|/bin/*|/sbin/*) flag 1 "packaged program or library is missing ($pkg): $path (apt-get install --reinstall $pkg brings it back)" ;; *) flag 2 "packaged file is missing ($pkg): $path" ;; esac
      fi
      [[ $flags == *5* ]] && flag 1 "binary or library differs from its package ($pkg): $path [$flags] - replaced program?" ;;
    *) flag 3 "differs from package $pkg: $path [$flags]" ;;
  esac
done <"$TMPD/verify"
[[ -s $TMPD/verify ]] || ok "every packaged file matches its package checksum"
if (( DEEP )); then
  info "--deep: diff of edited conffiles against the stock .deb (downloads each package once)"
  mkdir -p "$TMPD/deb"
  awk '$2=="c"{print $3}' "$TMPD/verify" | while read -r path; do
    pkg=$(pkg_owner "$path") || continue
    is_protected_path "$path" && continue
    [[ -f $path ]] || { line "$path: deleted, nothing to compare"; continue; }
    [[ -d $TMPD/deb/$pkg ]] || { (cd "$TMPD/deb" && mkdir "$pkg" && apt-get download -q "$pkg" >/dev/null 2>&1 && dpkg-deb -x ./"$pkg"_*.deb "$pkg" 2>/dev/null); }
    if [[ ! -f $TMPD/deb/$pkg$path ]]; then   # no network, no package lists: say so, and show what the file says now
      failed "no stock copy of $path (package $pkg could not be downloaded): not compared"
      info "active lines of $path as it is now:"
      grep -Ev '^[[:space:]]*(#|$)' "$path" | head -n 80 | cut -c1-220 | sed 's/^/        /' | tee -a "$CP_LOG"
      continue
    fi
    info "diff stock -> current: $path"
    diff -u "$TMPD/deb/$pkg$path" "$path" | sed -n '3,80p' | sed 's/^/        /' | tee -a "$CP_LOG"
  done
fi

# ---------------------------------------------------------------------------------------------------------------
sec "R3 Packages installed by hand, and suspicious ones" 5
manual=$(apt-mark showmanual 2>/dev/null | sort -u)
initial=""
[[ -f /var/log/installer/initial-status.gz ]] && initial=$(zcat /var/log/installer/initial-status.gz | awk '/^Package: /{print $2}' | sort -u)
[[ -z $initial && -f /var/log/installer/status ]] && initial=$(awk '/^Package: /{print $2}' /var/log/installer/status | sort -u)
if [[ -n $initial ]]; then added=$(comm -13 <(echo "$initial") <(echo "$manual"))
else added=$(for f in /var/lib/dpkg/info/*.list; do (( $(stat -c %Y "$f") > inst + 3600 )) && basename "$f" .list; done | sed 's/:.*//' | sort -u | comm -12 - <(echo "$manual")); fi
BADSEC='^(games|.*/games|hamradio|.*/hamradio)$'
BADDESC='game|cheat|crack|brute|password (cracker|recovery|audit)|sniff|packet capture|keylog|exploit|penetration|wireless (attack|audit)|wordlist|torrent|p2p|peer-to-peer|remote desktop|vnc|proxy|tunnel|anonymi|monitoring agent|nagios|zabbix|snmp|puppet|salt|chef|munin|collectd|telegraf|prometheus|backdoor|netcat|reverse shell'
for p in $added; do
  is_protected_pkg "$p" && continue
  sec=$(dpkg-query -W -f='${Section}' "$p" 2>/dev/null); sum=$(dpkg-query -W -f='${binary:Summary}' "$p" 2>/dev/null)
  if [[ $sec =~ $BADSEC ]] || grep -Eqi "$BADDESC" <<<"$sum"; then flag 1 "hand-installed $p [$sec] $sum"
  else flag 3 "hand-installed $p [$sec] $sum"; fi
done
dpkg-query -W -f='${Package}\t${Section}\t${binary:Summary}\n' 2>/dev/null | awk -F'\t' -v re="$BADSEC" '$2 ~ re' | while IFS=$'\t' read -r p s d; do
  is_protected_pkg "$p" || flag 1 "installed in section $s: $p - $d"
done
info "packages installed or removed after setup (apt history, rotated logs included):"
# Oldest log first (the shell would put history.log before history.log.1.gz), so that the newest runs come last. All of
# them go to the log, the last 40 to the terminal. A run without a command (a graphical tool) shows its packages.
printf '%s\n' /var/log/apt/history.log* | sort -rV | while IFS= read -r f; do zcat -f "$f" 2>/dev/null; done | awk '
  function out() { if (d != "") print d "\t" (c != "" ? c : substr(p, 1, 200)) (r != "" ? "\t" r : "") }
  /^Start-Date/ { out(); d = $0; c = p = r = "" } /^Commandline/ { c = $0 } /^Requested-By/ { r = $0 }
  /^(Install|Remove|Purge|Upgrade|Downgrade|Reinstall):/ { p = p (p != "" ? " " : "") $0 }
  END { out() }' >"$TMPD/apt-history"
n=$(wc -l <"$TMPD/apt-history")
(( n > 40 )) && line "... $((n - 40)) older entries not shown here (they are in the log)"
sed 's/^/      /' "$TMPD/apt-history" >>"$CP_LOG"; tail -n 40 "$TMPD/apt-history" | sed 's/^/      /'
for d in /usr/local/bin /usr/local/sbin /usr/local/games /opt /usr/games; do
  find "$d" -xdev -type f -perm -u+x 2>/dev/null | while read -r f; do is_protected_path "$f" || pkg_listed "$f" || stock_image_file "$f" || flag 2 "program outside the package manager: $f"; done
done

# ---------------------------------------------------------------------------------------------------------------
sec "R4 Listening sockets, their program, package and what starts them" 9
pkg_cache_load
ss -H -tulnp 2>/dev/null | while read -r proto state rq sq local peer rest; do
  pid=$(grep -oP 'pid=\K[0-9]+' <<<"$rest" | head -1); name=$(grep -oP 'users:\(\("\K[^"]+' <<<"$rest" | head -1)
  [[ -n $pid ]] || { line "$proto $local (no process visible)"; continue; }
  exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null); cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)
  pkg=$(pkg_owner "$exe" 2>/dev/null || echo "NO PACKAGE"); unit=$(grep -oE '[^/]+\.(service|scope)' "/proc/$pid/cgroup" 2>/dev/null | head -1)
  ppid=$(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null); pcmd=$(tr '\0' ' ' <"/proc/$ppid/cmdline" 2>/dev/null)
  line "$proto $local  $name pid $pid  exe $exe ($pkg)  unit ${unit:-none}  parent: ${pcmd:0:80}"
  is_protected_path "$exe" && continue
  case $name in
    nc|ncat|netcat|nc.*|socat|bash|sh|dash|python*|perl*|ruby*|php*|node) flag 1 "listener $name on $local: $cmd (started by ${unit:-$pcmd})" ;;
  esac
  [[ $local == *:161 || $local == *:5666 || $local == *:10050 || $local == *:4505 || $local == *:4506 || $local == *:8140 || $local == *:9100 ]] && flag 2 "polling/management agent port $local: $name"
done
# Connections that are open now. A shell or netcat that talks to another machine is a remote shell; a script that does may
# be the README's own.
# A program that the shell started holds the same connection and may stand first in the list, so the whole list is read.
ss -H -tnp state established 2>/dev/null | while read -r rq sq local peer rest; do
  where=outside; [[ $peer =~ ^(\[::ffff:)?127\. || $peer == \[::1\]:* ]] && where="this machine"
  who=$(grep -oP '\("\K[^"]*",pid=[0-9]+' <<<"$rest"); w=$(grep -m1 -E '^(nc|ncat|netcat|nc\.[^"]*|socat|bash|sh|dash|zsh|ksh)"' <<<"$who") ||
    w=$(grep -m1 -E '^(python|perl|ruby|php|node|lua)' <<<"$who") || w=${who%%$'\n'*}
  name=${w%%\"*}; pid=${w##*=}
  exe=""; cmd=""; [[ -n $pid ]] && { exe=$(readlink "/proc/$pid/exe" 2>/dev/null); cmd=$(tr '\0' ' ' 2>/dev/null <"/proc/$pid/cmdline"); }
  line "connection $local -> $peer  ${name:-(no process visible)} pid ${pid:-?}  exe ${exe:-?}  ${cmd:0:120}"
  [[ -n $exe ]] && is_protected_path "$exe" && continue
  case $name in
    nc|ncat|netcat|nc.*|socat|bash|sh|dash|zsh|ksh) flag 1 "connection of $name to $peer ($where): ${cmd:0:200} (pid $pid)" ;;
    python*|perl*|ruby*|php*|node|lua*) [[ $where == outside ]] && flag 2 "connection of a script to $peer: ${cmd:0:200} (pid $pid)" ;;
  esac
done
# Running programs whose file is gone (the usual way to hide one), was never on a disk, or is in a temp or home folder. A
# program that an upgrade replaced has its file back under the same name.
for d in /proc/[0-9]*; do
  exe=$(readlink "$d/exe" 2>/dev/null); [[ -n $exe ]] || continue
  is_protected_path "${exe% (deleted)}" && continue
  case $exe in
    /memfd:runc_cloned*) continue ;;
    /memfd:*) pr=1; what="runs from memory, from no file" ;;
    /tmp/*|/var/tmp/*|/dev/shm/*) pr=1; what="runs from a temp folder" ;;
    *' (deleted)') [[ -e ${exe% (deleted)} ]] && continue; pr=2; what="runs but its file is deleted" ;;
    /home/*) pr=2; what="runs from a home folder" ;;
    *) continue ;;
  esac
  flag "$pr" "process ${d#/proc/} $what: $exe ($(stat -c %U "$d" 2>/dev/null): $(ps -o args= -p "${d#/proc/}" 2>/dev/null | cut -c1-200))"
done

# ---------------------------------------------------------------------------------------------------------------
sec "R5 Every crontab, timer and at job" 8
SUSP='(\bnc(\.[a-z]+)?\b|\bncat\b|\bnetcat\b|\bsocat\b|bash -i|sh -i|/dev/tcp/|/dev/udp/|python[0-9.]*[^|]*(socket|pty|subprocess)|perl -e|base64 (-d|--decode)|curl[^|]*\|[[:space:]]*(ba)?sh|wget[^|]*\|[[:space:]]*(ba)?sh|mkfifo|chmod [0-7]*[4-7][0-7]{3} |chmod u?\+s)'
SUSP+="|$DECSH_SURE_RE"
for u in $(cut -d: -f1 /etc/passwd); do
  c=$(crontab -l -u "$u" 2>/dev/null | grep -Ev '^[[:space:]]*(#|$)'); [[ -z $c ]] && continue
  while IFS= read -r l; do line "crontab $u: $l"; grep -Eq "$SUSP" <<<"$l" && flag 1 "crontab of $u runs: $l"; done <<<"$c"
done
CRONTAB_STOCK='^[0-9*[:space:]]+root[[:space:]]+(test -x /usr/sbin/anacron \|\| [({] ?)?cd / && run-parts --report /etc/cron\.(hourly|daily|weekly|monthly)[ ;)}]*$'
for f in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /etc/anacrontab; do
  [[ -f $f ]] || continue
  grep -Eq "$SUSP" "$f" && flag 1 "$f: $(grep -E "$SUSP" "$f" | head -2 | tr '\n' ' ')"
  pkg_listed "$f" || [[ $(basename "$f") == .placeholder ]] || flag 2 "cron file from no package: $f"
  # Every active line of the tables; in /etc/crontab a job that is not exactly a stock run-parts line is a finding.
  case $f in /etc/crontab|/etc/cron.d/*|/etc/anacrontab)
    while IFS= read -r l; do
      line "$f: $l"
      [[ $f == /etc/crontab && ! $l =~ ^[[:space:]]*[A-Za-z_]+[[:space:]]*= && ! $l =~ $CRONTAB_STOCK ]] && flag 2 "job in /etc/crontab: $l"
    done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") ;;
  esac
done
systemctl list-timers --all --no-legend 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
declare -A unit_seen=()
for u in $(systemctl list-unit-files --type=service,timer --no-legend 2>/dev/null | awk '{print $1}'); do
  p=$(systemctl show -p FragmentPath --value "$u" 2>/dev/null); [[ -n $p && -f $p ]] || continue
  is_protected_path "$p" && continue
  # Transient units (systemd-run: this audit's own job runner among them) live in /run and vanish at reboot.
  if [[ $p == /run/systemd/transient/* ]]; then line "transient unit: $u ($p)"; continue; fi
  unit_seen[$(readlink -f "$p")]=1
  pkg_listed "$p" || flag 2 "systemd unit from no package: $u ($p): $(grep -m1 '^ExecStart' "$p")"
done
# The unit folders themselves: sockets, paths, mounts, templates (name@.service) and users' own units are not in the list
# above, and neither are drop-ins (NAME.d/*.conf), which add a command to a unit that is itself unchanged.
udirs=(); for d in /etc/systemd/{system,user} /usr/lib/systemd/{system,user} /usr/local/lib/systemd/{system,user} /home/*/.config/systemd/user /home/*/.local/share/systemd/user /root/.config/systemd/user /root/.local/share/systemd/user; do [[ -d $d ]] && udirs+=("$d"); done
(( ${#udirs[@]} )) && while IFS= read -r p; do
  p=${p#* }
  is_protected_path "$p" && continue
  if [[ -L $p ]]; then   # "systemctl enable" links to units seen before; a link to another place is a unit too
    r=$(readlink -f "$p"); [[ -f $r && $r != /run/* ]] || continue
  else r=$(readlink -f "$p"); fi
  [[ -n ${unit_seen[$r]:-} ]] && continue
  unit_seen[$r]=1; pkg_listed "$r" && continue
  if [[ $p == *.d/*.conf ]]; then
    x=$(grep -E '^[[:space:]]*(Exec[A-Za-z]*|Environment(File)?|User|Listen[A-Za-z]*)[[:space:]]*=' "$r" | tr '\n' ' ')
    pr=2; grep -Eq '^[[:space:]]*(Exec[A-Za-z]*[[:space:]]*=[[:space:]]*[^[:space:]]|Environment.*LD_)' "$r" && pr=1
    flag "$pr" "systemd drop-in from no package: $p: ${x:-$(grep -Ev '^[[:space:]]*([#;[]|$)' "$r" | head -n 5 | tr '\n' ' ')}"
  else
    [[ $p == *.mount ]] && grep -q '^What=/var/lib/snapd/snaps/' "$r" && continue   # snapd writes one for each snap
    flag 2 "systemd unit from no package: $(basename "$p") ($p): $(grep -E '^[[:space:]]*(ExecStart|Listen[A-Za-z]*|On[A-Za-z]*|Path[A-Za-z]*|Unit|What)[[:space:]]*=' "$r" | head -n 3 | tr '\n' ' ')"
  fi
done < <(find "${udirs[@]}" \( -type f -o -type l \) \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.mount' -o -name '*.automount' -o -path '*.d/*.conf' \) -printf '%y %p\n' 2>/dev/null | sort)   # files (f) before links (l)
# at -c prints the user's environment first, up to the "}" that closes the "cd ... || {" test; the job is what follows.
at_job() { local t; t=$(at -c "$1" 2>/dev/null); awk 'on {if (NF) print} /^}/ {on = 1}' <<<"$t" | grep . || tail -n 20 <<<"$t"; }
atq 2>/dev/null | while read -r j rest; do
  c=$(at_job "$j"); while IFS= read -r l; do line "at job $j: $l"; done <<<"$c"
  flag 1 "at job $j (${rest##* }): $(tr '\n' ';' <<<"$c" | sed 's/;$//; s/;/; /g' | cut -c1-400)"
done

# ---------------------------------------------------------------------------------------------------------------
sec "R6 Accounts against the README (hidden accounts included)" 11
have_userlists || info "AUTHORIZED_ADMINS / AUTHORIZED_USERS are empty in the config: accounts are listed, not judged"
# The password field of /etc/passwd counts first: when it is empty no password is asked, whatever shadow holds. An empty
# shell field means /bin/sh. "|| [[ -n $u ]]": the last line is read when the file does not end in a newline too.
while IFS=: read -r u pw uid gid _ home shell || [[ -n $u ]]; do
  [[ -n $u ]] || continue
  shell=${shell:-/bin/sh}
  sl=$(getent shadow "$u" | head -n 1); h=$(cut -d: -f2 <<<"$sl"); [[ $pw == x ]] || h=$pw
  nopw=0; [[ -z $h && ( -z $pw || -n $sl ) ]] && nopw=1
  real=0; [[ $shell != */nologin && $shell != */false && $shell != /bin/sync && -n $shell ]] && real=1
  (( real )) && [[ -f /etc/shells ]] && ! grep -qxF -- "$shell" /etc/shells && flag 2 "$u signs in with $shell, which /etc/shells does not list as a shell"
  hashset=0; [[ $h == \$* ]] && hashset=1
  (( uid == 0 )) && [[ $u != root ]] && flag 1 "second UID 0 account: $u"
  [[ $u == root ]] && { (( nopw )) && flag 1 "root has an EMPTY password"; continue; }
  if (( nopw && real )); then flag 1 "$u has an EMPTY password"
  elif (( nopw )); then flag 2 "$u has an EMPTY password (it cannot log in with its shell $shell)"; fi
  (( real || hashset )) || continue
  if have_userlists && ! is_authorized "$u" && ! is_self "$u"; then
    if (( uid < UID_MIN && ! hashset && ! nopw )) && w=$(pkg_made_account "$u"); then line "$u (uid $uid, no password): the account $w makes"
    elif (( uid < UID_MIN )); then flag 1 "HIDDEN account $u (uid $uid, shell $shell, password $( ((hashset)) && echo set || echo none)) - not in the README"
    else flag 1 "account not in the README: $u (uid $uid)"; fi
  elif (( uid < UID_MIN && uid != 0 )); then flag 2 "system account with a login shell or password: $u (uid $uid, $shell)"; fi
done </etc/passwd
dups=$(cut -d: -f3 /etc/passwd | sort | uniq -d); [[ -n $dups ]] && flag 1 "duplicate UIDs: $dups"

# ---------------------------------------------------------------------------------------------------------------
sec "R7 Privileged groups" 11
pgroups=(sudo admin wheel adm lpadmin sambashare docker lxd disk shadow root)
for g in $(grep -rhoE '^[[:space:]]*%[a-zA-Z0-9_-]+' /etc/sudoers /etc/sudoers.d 2>/dev/null | tr -d ' %' | sort -u) \
         $(grep -rhoE 'unix-group:[a-zA-Z0-9_-]+' /etc/polkit-1 /usr/share/polkit-1/rules.d 2>/dev/null | cut -d: -f2 | sort -u); do pgroups+=("$g"); done
for g in $(printf '%s\n' "${pgroups[@]}" | sort -u); do
  getent group "$g" >/dev/null || continue
  m=$(grp_members "$g" | paste -sd, -); line "$g: ${m:-(none)}"
  for u in ${m//,/ }; do
    [[ $u == root || $u == syslog ]] && continue
    have_userlists && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" || continue
    if w=$(pkg_put_in_group "$u" "$g"); then line "$u in $g: $w puts it there"; continue; fi
    flag 1 "non-administrator $u is in privileged group $g"
  done
done
# Every Defaults line is shown; the ones that weaken sudo are flagged (a password kept for ever, shown as typed,
# environment passed to root). A rule that gives a shell-escape program to everyone or to a group is a root shell.
mapfile -t SUDO_FILES < <(sudo_files); (( ${#SUDO_FILES[@]} )) || SUDO_FILES=(/etc/sudoers)
grep -HnE '^[[:space:]]*Defaults' "${SUDO_FILES[@]}" 2>/dev/null | while IFS= read -r l; do
  line "sudo default: $l"
  grep -Eq 'timestamp_timeout[[:space:]]*=[[:space:]]*-|visiblepw|!env_reset|env_keep.*(LD_|PYTHON|PERL|BASH_ENV|[^A-Z_]ENV[^A-Z_]|RUBY|NODE_|GCONV|SHELLOPTS|BASHOPTS|PS4)|!authenticate|setenv|!use_pty.*!requiretty' <<<"$l" && flag 1 "sudoers weakened default: $l"
done
grep -HnE '^[[:space:]]*(ALL|%[A-Za-z0-9_-]+)[[:space:]].*=.*/(less|more|man|vi|vim|nano|ed|emacs|find|awk|gawk|perl|python[0-9.]*|ruby|lua|php|node|bash|sh|dash|zsh|env|tar|zip|rsync|git|tee|cp|dd|systemctl|journalctl|apt|apt-get|dpkg|pip[0-9.]*|docker|xargs|nmap|gdb|strace|script|openssl|wget|curl|psql|mysql|sqlite3)([[:space:],]|$)' "${SUDO_FILES[@]}" 2>/dev/null |
  grep -vE ':[[:space:]]*%(sudo|admin|wheel)[[:space:]]' | while IFS= read -r l; do flag 1 "sudo gives a shell-escape program to everyone or a group: $l"; done
# Every rule is shown. One for somebody who is not an administrator is a finding whatever it allows (one program run as
# root is often a root shell); an administrator's only when it asks for no password. The name is read from the rule
# itself, never from the file name in front of it.
for f in /etc/sudoers.d/*; do [[ -f $f && ( ${f##*/} == *.* || $f == *'~' ) ]] && line "$f: sudo does not read a file with this name"; done
sudo_rules | while IFS= read -r l; do
  line "sudo rule: $l"
  r=${l#*:}; r=${r#*:}; extra=""
  while IFS= read -r u; do [[ -z $u ]] || sudo_subject_ok "$u" || extra+="${extra:+, }$u"; done < <(sudo_subjects "$r")
  if [[ $r == *NOPASSWD* ]]; then flag 1 "sudoers: $l"
  elif [[ -z $extra ]]; then :
  elif have_userlists || sudo_rule_all "$r"; then flag 1 "sudoers, rule for $extra (not an administrator): $l"
  else flag 2 "sudoers, rule for $extra (who is this for?): $l"; fi
done

# ---------------------------------------------------------------------------------------------------------------
sec "R8 Password ageing per account" 11
for u in $(awk -F: -v m="$UID_MIN" '$3>=m && $3<60000 {print $1}' /etc/passwd); do
  IFS=: read -r _ h last min max warn inact exp _ < <(getent shadow "$u")
  line "$u: last=$last min=${min:-} max=${max:-} warn=${warn:-} inactive=${inact:-} expire=${exp:-}"
  [[ ${min:-0} == 0 || -z $min ]] && flag 3 "$u has no minimum password age"
done
line "login.defs: $(grep -E '^PASS_(MAX|MIN|WARN)' /etc/login.defs | tr '\n' ' ')"

# ---------------------------------------------------------------------------------------------------------------
sec "R9 Critical-service configs" 6
if command -v postconf >/dev/null; then
  postconf -n 2>/dev/null | sed 's/^/      postfix: /' | tee -a "$CP_LOG"
  mn=$(postconf -h mynetworks); grep -Eq '0\.0\.0\.0/0|::/0|\[::\]/0' <<<"$mn" && flag 1 "postfix mynetworks is open: $mn"
  [[ $(postconf -h smtpd_helo_required) == yes ]] || flag 3 "postfix smtpd_helo_required is not yes"
  (( 8#$(stat -L -c %a /etc/postfix/main.cf) & 8#022 )) && flag 1 "postfix main.cf is writable by others"
  [[ $(postconf -h disable_vrfy_command) == yes ]] || flag 3 "postfix disable_vrfy_command is not yes (VRFY tells strangers which mailboxes exist)"
  for k in always_bcc sender_bcc_maps recipient_bcc_maps; do v=$(postconf -nh "$k" 2>/dev/null); [[ -n $v ]] && flag 1 "postfix $k = $v (a copy of mail goes there)"; done
  grep -nE '^[^#]*:[^#]*\|' /etc/aliases 2>/dev/null | while IFS= read -r l; do flag 2 "/etc/aliases pipes mail to a program: $l"; done
fi
for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed -E 's/^([[:space:]]*(ro|rw)(community6?)[[:space:]]+)[^[:space:]]+/\1(set)/' | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  grep -Eiq '^[[:space:]]*rw(community6?|user)[[:space:]]' "$f" && flag 1 "snmpd: write access (rwcommunity/rwuser) in $f"
  # every path of the line: behind /bin/sh stands the script that counts
  snmp_prog_lines "$f" | while IFS=$'\t' read -r n _; do
    for prog in $(sed -n "${n}p" "$f" | grep -oE "(^|[[:space:]\"'=;|&(])/[A-Za-z0-9._/-]+" | sed 's,^[^/]*,,' | sort -u); do
      [[ -d $prog ]] || pkg_listed "$prog" || flag 1 "snmpd runs $prog (from no package) for anyone who queries it ($f line $n)"; done; done
  (( 8#$(stat -c %a "$f") & 8#077 )) && flag 2 "$f is open to other users (mode $(stat -c %a "$f"); it holds the community strings)"
done
if [[ -f /etc/redis/redis.conf ]]; then
  grep -Ev '^[[:space:]]*(#|$)' /etc/redis/redis.conf | grep -Ei '^(bind|port|protected-mode|requirepass|enable-|rename-command|dir|dbfilename|loadmodule|user)' | sed -E 's/^(requirepass[[:space:]]+).*/\1(set)/; s/^/      redis: /' | tee -a "$CP_LOG"
  redis_todo /etc/redis/redis.conf 16 | while IFS=$'\t' read -r k v why; do flag 2 "redis: $why"; done
  u=$(systemctl show -p User --value redis-server 2>/dev/null); [[ $u == root ]] && flag 1 "redis-server runs as root"
fi
if [[ -d /etc/mosquitto ]]; then
  for f in /etc/mosquitto/mosquitto.conf /etc/mosquitto/conf.d/*.conf; do [[ -f $f ]] && grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      mosquitto $(basename "$f"): |" | tee -a "$CP_LOG"; done
  mqa=$(cat /etc/mosquitto/mosquitto.conf /etc/mosquitto/conf.d/*.conf 2>/dev/null | grep -v '^[[:space:]]*#')
  grep -Eq '^[[:space:]]*allow_anonymous[[:space:]]+true' <<<"$mqa" && flag 1 "mosquitto allow_anonymous true"
  grep -Eq '^[[:space:]]*allow_zero_length_clientid[[:space:]]+true' <<<"$mqa" && flag 2 "mosquitto accepts clients with no ID"
  grep -Eq '^[[:space:]]*connection_messages[[:space:]]+false' <<<"$mqa" && flag 2 "mosquitto does not log connections"
  for f in /etc/mosquitto/mosquitto.conf /etc/mosquitto/conf.d/*.conf; do [[ -f $f ]] || continue
    declare -F mqtt_bridges >/dev/null && mqtt_bridges "$f" | while IFS=$'\t' read -r a b nm ad; do mqtt_outside "$ad" && flag 1 "mosquitto bridge $nm copies messages to $ad ($f)"; done
    (( 8#$(stat -c %a "$f") & 8#022 )) && flag 2 "$f is writable by group/others"
  done
fi
if command -v doveconf >/dev/null; then
  doveconf -n 2>/dev/null | sed 's/^/      dovecot: /' | tee -a "$CP_LOG"
  for kv in disable_plaintext_auth=yes ssl=required auth_debug_passwords=no auth_verbose_passwords=no; do
    k=${kv%%=*}; w=${kv#*=}; v=$(doveconf -h "$k" 2>/dev/null) || continue
    [[ $k == auth_verbose_passwords && ( $v == no || -z $v ) ]] && continue
    [[ $k == disable_plaintext_auth && -z $v ]] && continue   # 2.4 renamed it auth_allow_cleartext
    [[ $v == "$w" ]] || flag 2 "dovecot $k = ${v:-unset} (want $w)"
  done
  v=$(doveconf -h auth_allow_cleartext 2>/dev/null) && [[ $v == yes ]] && flag 2 "dovecot auth_allow_cleartext = yes"
fi
# pwquality values a README sets, shown, and flagged when weaker than the toolkit's defaults
if [[ -f /etc/security/pwquality.conf ]]; then
  for kv in minlen=12 difok=5 minclass=3; do
    k=${kv%%=*}; w=${kv#*=}; v=$(awk -F= -v k="$k" '{sub(/#.*/,"")} {gsub(/[[:space:]]/,"",$1); gsub(/[[:space:]]/,"",$2)} $1==k {x=$2} END{print x}' /etc/security/pwquality.conf)
    line "pwquality $k = ${v:-unset}"
    [[ $v =~ ^[0-9]+$ ]] && (( v >= w )) || flag 3 "pwquality $k = ${v:-unset} (want $w or the README's value)"
  done
fi
[[ -f /etc/security/faillock.conf ]] && { v=$(awk -F= '{sub(/#.*/,"")} {gsub(/[[:space:]]/,"",$1); gsub(/[[:space:]]/,"",$2)} $1=="deny" {x=$2} END{print x}' /etc/security/faillock.conf); line "faillock deny = ${v:-unset}"; }
if command -v apache2ctl >/dev/null; then
  apache2ctl -S 2>&1 | sed 's/^/      apache: /' | tee -a "$CP_LOG"
  for k in ServerTokens ServerSignature TraceEnable; do
    v=$(grep -RhEi "^[[:space:]]*${k}[[:space:]]" /etc/apache2/apache2.conf /etc/apache2/conf-enabled /etc/apache2/sites-enabled 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ' ')
    line "apache $k: ${v:-unset}"; [[ ${v,,} == prod\ || ${v,,} == off\  ]] || flag 2 "apache $k = ${v:-unset}"
  done
  # -R: what is enabled is a link into sites-available. "Options All" has Indexes in it, "-Indexes" takes it out.
  grep -RnEi '^[[:space:]]*Options[^#]*([[:space:]]|\+)(Indexes|All)\b' /etc/apache2/apache2.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled 2>/dev/null | grep -vi -- '-Indexes' | while IFS= read -r l; do flag 2 "apache directory listing: $l"; done
fi
# sshd_files: sshd_config and what its Include lines name. sshd_match_lines FILE: "priority<TAB>file:line: text" for each
# active line from the first Match on (0: only shown).
sshd_files() {
  local todo=(/etc/ssh/sshd_config) seen=" " f p w
  while (( ${#todo[@]} )); do
    f=${todo[0]}; todo=("${todo[@]:1}")
    [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; printf '%s\n' "$f"
    while read -r p; do
      for w in ${p//\"/}; do [[ $w == /* ]] || w=/etc/ssh/$w; while IFS= read -r w; do todo+=("$w"); done < <(compgen -G "$w"); done
    done < <(sed -nE 's/^[[:space:]]*include[[:space:]=]+//Ip' "$f")
  done
}
sshd_match_lines() {
  awk -v f="$1" '/^[ \t]*(#|$)/ {next}
    { t = $0; sub(/^[ \t]+/, "", t); l = tolower(t); gsub(/"/, "", l); sub(/[ \t]*=[ \t]*/, " ", l); split(l, a, /[ \t]+/); k = a[1]; v = a[2] }
    k == "match" { m = t; print "0\t" f ":" NR ": " t; next }
    m == "" {next}
    { p = 0
      if ((k == "permitrootlogin" || k == "permitemptypasswords") && v == "yes") p = 1
      else if ((k == "authorizedkeyscommand" || k == "authorizedprincipalscommand") && v != "none") p = 1
      else if (k == "authorizedkeysfile" && l ~ /[ \t]\/(tmp|var\/tmp|dev\/shm)\//) p = 1
      else if ((k == "x11forwarding" || k == "hostbasedauthentication") && v == "yes") p = 2
      else if (k == "ignorerhosts" && v == "no") p = 2
      else if (k == "trustedusercakeys" && v != "none") p = 2
      print p "\t" f ":" NR ": " t " [" m "]" }' "$1"
}
if [[ -f /etc/ssh/sshd_config ]]; then
  sshd -T 2>/dev/null >"$TMPD/sshd-T"
  [[ -s $TMPD/sshd-T ]] || failed "sshd -T printed nothing (config error?): effective SSH settings unknown"
  grep -Ei '^(permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|x11forwarding|strictmodes|maxauthtries|permituserenvironment|hostbasedauthentication|ignorerhosts|allowtcpforwarding|clientaliveinterval|loglevel|protocol|port|allowusers|allowgroups|denyusers|authorizedkeysfile|authorizedkeyscommand|authorizedkeyscommanduser|authorizedprincipalsfile|authorizedprincipalscommand|trustedusercakeys|forcecommand|usepam) ' "$TMPD/sshd-T" | sed 's/^/      sshd: /' | tee -a "$CP_LOG"
  # Effective values that hardening checks score; each one is a finding, not only a line to read.
  sv() { awk -v k="$1" '$1==k {print $2; exit}' "$TMPD/sshd-T"; }
  [[ $(sv permitrootlogin) == yes ]] && flag 1 "sshd (effective): PermitRootLogin yes"
  [[ $(sv permitemptypasswords) == yes ]] && flag 1 "sshd (effective): PermitEmptyPasswords yes"
  [[ $(sv x11forwarding) == yes ]] && flag 2 "sshd (effective): X11Forwarding yes"
  [[ $(sv strictmodes) == no ]] && flag 2 "sshd (effective): StrictModes no (key and home permissions not checked)"
  [[ $(sv permituserenvironment) == yes ]] && flag 2 "sshd (effective): PermitUserEnvironment yes"
  [[ $(sv hostbasedauthentication) == yes ]] && flag 2 "sshd (effective): HostbasedAuthentication yes"
  [[ $(sv ignorerhosts) == no ]] && flag 2 "sshd (effective): IgnoreRhosts no"
  ma=$(sv maxauthtries); [[ $ma =~ ^[0-9]+$ ]] && (( ma > 6 )) && flag 3 "sshd (effective): MaxAuthTries $ma"
  [[ $(sv authorizedkeysfile) =~ (^|[[:space:]])/(tmp|var/tmp|dev/shm)/ ]] && flag 1 "sshd (effective): AuthorizedKeysFile in a temp directory: $(sv authorizedkeysfile)"
  for k in AuthorizedKeysCommand AuthorizedPrincipalsCommand; do
    v=$(sv "${k,,}"); [[ -z $v || $v == none ]] && continue
    if pkg_listed "$v"; then flag 2 "sshd (effective): $k $v (this program says which keys may log in)"
    else flag 1 "sshd (effective): $k $v (this program, from no package, says which keys may log in)"; fi
  done
  v=$(sv trustedusercakeys); [[ -z $v || $v == none ]] || flag 2 "sshd (effective): TrustedUserCAKeys $v (whoever holds that key can log in as anyone)"
  # sshd -T leaves Match blocks out, so a setting for one user or address never shows above.
  sshd_files | while IFS= read -r f; do sshd_match_lines "$f"; done | while IFS=$'\t' read -r pr l; do
    line "sshd Match: $l"; [[ $pr == 0 ]] || flag "$pr" "sshd, in a Match block: $l"
  done
fi
# PostgreSQL: who may connect from where. "trust" asks for no password.
for f in /etc/postgresql/*/*/pg_hba.conf; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  awk '/^[ \t]*#/ {next} {for (i = 4; i <= NF; i++) if ($i == "trust") {print; next}}' "$f" | while IFS= read -r l; do flag 1 "PostgreSQL lets clients in without a password (trust) in $f: $l"; done
done
if [[ -f /etc/vsftpd.conf ]]; then
  grep -Ev '^[[:space:]]*(#|$)' /etc/vsftpd.conf | sed 's/^/      vsftpd: /' | tee -a "$CP_LOG"
  vg() { awk -F= -v k="$1" '$1==k {v=toupper($2)} END{print v}' /etc/vsftpd.conf; }
  [[ $(vg anonymous_enable) == YES ]] && flag 2 "vsftpd anonymous_enable=YES (anonymous FTP: check the README; FTP_MODE)"
  [[ $(vg anon_upload_enable) == YES ]] && flag 1 "vsftpd anon_upload_enable=YES (anyone can upload)"
  [[ $(vg local_enable) == YES && $(vg chroot_local_user) != YES ]] && flag 2 "vsftpd: local users are not locked into their home (chroot_local_user=$(vg chroot_local_user))"
  [[ $(vg xferlog_enable) == YES ]] || flag 3 "vsftpd: transfers are not logged (xferlog_enable=$(vg xferlog_enable))"
  [[ $(vg local_umask) =~ ^0*0$ ]] && flag 2 "vsftpd local_umask=000 (uploads are world-writable)"
fi
# Firewall: an allow rule for 22 while sshd listens only elsewhere (the README moved SSH and wanted 22 closed).
if command -v ufw >/dev/null; then
  ufw show added 2>/dev/null | grep '^ufw allow' | sed 's/^/      ufw: /' | tee -a "$CP_LOG"
  sp=$(awk '$1=="port"{print $2}' "$TMPD/sshd-T" 2>/dev/null | tr '\n' ' ')
  if [[ -n $sp && " $sp " != *" 22 "* ]]; then
    ufw show added 2>/dev/null | grep -Ei '^ufw allow (22(/tcp)?|ssh|openssh)$' | while IFS= read -r r; do
      flag 1 "firewall still allows port 22 ($r) but sshd listens on: $sp"; done
  fi
fi
if command -v testparm >/dev/null && [[ -f /etc/samba/smb.conf ]]; then
  testparm -s 2>/dev/null >"$TMPD/smb"
  grep -Ei 'guest|map to|min protocol|restrict anonymous|writ|path|\[' "$TMPD/smb" | sed 's/^/      samba: /' | tee -a "$CP_LOG"
  # testparm -s prints only values that differ from the default, so "map to guest = Bad User" is shown when set.
  mg=$(awk -F' = ' 'tolower($1) ~ /^[ \t]*map to guest$/ {print $2; exit}' "$TMPD/smb")
  [[ -n $mg && ${mg,,} != never ]] && flag 2 "samba [global]: map to guest = $mg (unknown users become guest; never unless the README has a guest share)"
  mp=$(awk -F' = ' 'tolower($1) ~ /^[ \t]*(server )?min protocol$/ {print $2; exit}' "$TMPD/smb")
  [[ ${mp^^} =~ ^(NT1|LANMAN1|LANMAN2|CORE|COREPLUS)$ ]] && flag 1 "samba [global]: server min protocol = $mp (SMB1)"
  awk -F' = ' '/^\[/{sec=$0} tolower($1) ~ /^[ \t]*(guest ok|public)$/ && tolower($2) ~ /^(yes|true|1)$/ {print sec}' "$TMPD/smb" | while IFS= read -r sh; do flag 2 "samba share $sh allows guests (guest ok = yes)"; done
fi
# CUPS: whether printers are advertised on the network. READMEs go both ways, so it is a P2 to check against it.
for f in /etc/cups/cupsd.conf; do
  [[ -f $f ]] || continue
  b=$(awk 'tolower($1)=="browsing"{v=$2} END{print v}' "$f"); line "cups Browsing: ${b:-unset (Yes)}"
  [[ ${b,,} =~ ^(no|off)$ ]] || flag 2 "CUPS Browsing ${b:-unset (Yes)} in $f: printers are advertised on the network (check the README; CUPS_BROWSING)"
  grep -qiE '^[[:space:]]*Listen[[:space:]]+(\*|0\.0\.0\.0|\[::\])?:631' "$f" && line "cups listens on every interface (Listen *:631 or Port 631)"
done
for f in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/mysql.conf.d/mysqld.cnf; do [[ -f $f ]] && grep -Ei '^[[:space:]]*(bind-address|skip-grant|local[-_]infile|skip-networking)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"; done
# MariaDB/MySQL: the values the server will use (my_print_defaults: last one wins), and its risky accounts.
if command -v my_print_defaults >/dev/null; then
  me() { my_print_defaults --mysqld 2>/dev/null | awk -F= -v k="$1" '{n=$1; sub(/^--/,"",n); gsub(/_/,"-",n)} n==k {v=(index($0,"=")?substr($0,index($0,"=")+1):"ON")} END{print v}'; }
  ba=$(me bind-address); li=$(me local-infile); sn=$(me skip-networking)
  line "mariadb/mysql effective: bind-address=${ba:-unset (all addresses)} local-infile=${li:-unset} skip-networking=${sn:-unset}"
  [[ $sn == ON || $sn == 1 || $ba =~ ^(127\.0\.0\.1|localhost|::1)$ ]] || flag 2 "database listens on the network (bind-address=${ba:-unset}): check the README"
  [[ ${li^^} =~ ^(0|OFF)$ ]] || flag 2 "database lets clients load local files (local-infile=${li:-default})"
  [[ -n $(me skip-grant-tables) ]] && flag 1 "database runs with skip-grant-tables (no passwords checked)"
  c=$(command -v mariadb || command -v mysql)
  if [[ -n $c ]]; then
    # Root over the socket, else the login the package or root keeps in a file. No login must not look like no finding.
    dbin=0
    for how in "--protocol=socket -uroot" --defaults-file=/etc/mysql/debian.cnf --defaults-file=/root/.my.cnf; do
      [[ $how != --defaults-file=* || -r ${how#*=} ]] || continue
      # shellcheck disable=SC2086 # the first entry is several options
      "$c" $how -N -B -e "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))" >"$TMPD/dbacc" 2>/dev/null </dev/null && { dbin=1; break; }
    done
    if (( dbin )); then while IFS= read -r a; do flag 1 "database account ${a:-?}: anonymous or root from other hosts"; done <"$TMPD/dbacc"
    elif pgrep -x 'mariadbd|mysqld' >/dev/null; then failed "cannot log in to the database as root (it has a password?): its accounts were not checked"
    elif command -v mariadbd mysqld >/dev/null; then skipped "the database is not running: its accounts were not checked"; fi
  fi
fi
# A page that shows phpinfo() in a web root.
while IFS= read -r -d '' f; do
  grep -Eqi 'phpinfo[[:space:]]*\(' "$f" 2>/dev/null && flag 1 "web page calls phpinfo(): $f"
done < <(find /var/www /srv/www /srv/http /usr/share/nginx/html -xdev -type f \( -iname '*.php' -o -iname '*.phtml' \) -size -64k -print0 2>/dev/null)
# sudo secure_path: a directory others can write to, a temp or home directory, or a relative one.
grep -hE '^[[:space:]]*Defaults.*secure_path' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | while IFS= read -r l; do
  sp=$(sed -nE 's/.*secure_path[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\1/p' <<<"$l"); IFS=: read -ra dirs <<<"$sp"
  for d in "${dirs[@]}"; do
    [[ -z $d ]] && continue
    if [[ $d != /* || $d =~ ^/(tmp|var/tmp|dev/shm|home|usr/home|root|run/user)(/|$) ]] ||
       { [[ -d $d ]] && st=$(stat -Lc '%u %a' "$d") && { [[ ${st%% *} != 0 ]] || (( 8#${st#* } & 8#002 )); }; }; then
      flag 1 "sudo secure_path searches $d (writable by others, temp, home or relative): $l"
    fi
  done
done
# /etc/hosts: see R24 (step 9), next to the README's own addresses.
for f in /etc/php/*/*/php.ini; do [[ -f $f ]] && grep -Ei '^[[:space:]]*(expose_php|display_errors|allow_url_include|allow_url_fopen|disable_functions)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R10 Display manager" 8
info "display manager: $(cat /etc/X11/default-display-manager 2>/dev/null)"
for f in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf; do [[ -f $f ]] && grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"; done
grep -Eiq '^[[:space:]]*AllowRoot[[:space:]]*=[[:space:]]*true' /etc/gdm3/*.conf 2>/dev/null && flag 1 "GDM allows root at the greeter"
grep -Eiq '^[[:space:]]*Enable[[:space:]]*=[[:space:]]*true' /etc/gdm3/*.conf 2>/dev/null && flag 1 "GDM: an Enable=true line (XDMCP?)"
for P in /etc/pam.d/gdm-*; do [[ -f $P ]] && ! grep -Eq '^[[:space:]]*auth[^#]*pam_succeed_if\.so[^#]*user[[:space:]]*!=[[:space:]]*root' "$P" && flag 2 "$P does not refuse root"; done
for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
  [[ -f $f ]] && grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
done
grep -rEiq '^[[:space:]]*(greeter-)?allow-guest[[:space:]]*=[[:space:]]*true' /etc/lightdm 2>/dev/null && flag 1 "LightDM guest session is allowed"
# Auto-login: the image's own account logs in on its own on purpose; any other account doing so is a way in.
me=${SELF_USER:-${CURRENT_USER:-${SUDO_USER:-}}}
for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
  [[ -f $f ]] || continue
  grep -Ei '^[[:space:]]*autologin-user[[:space:]]*=' "$f" | while IFS= read -r l; do
    a=${l#*=}; a=${a//[[:space:]]/}; [[ -n $a && -n $me && $a != "$me" ]] && flag 1 "auto-login for '$a' (not $me) in $f"
  done
done
for f in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf; do
  [[ -f $f ]] && grep -Eiq '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*true' "$f" || continue
  a=$(grep -Ei '^[[:space:]]*AutomaticLogin[[:space:]]*=' "$f" | tail -1); a=${a#*=}; a=${a//[[:space:]]/}
  [[ -n $a && -n $me && $a != "$me" ]] && flag 1 "GDM auto-login for '$a' (not $me) in $f"
done
# Screen lock and idle time as each user's desktop reads them (their own dconf, then any locked system value).
if command -v dconf >/dev/null; then
  for h in /home/*; do
    u=$(basename "$h"); id "$u" >/dev/null 2>&1 || continue
    for k in /org/gnome/desktop/session/idle-delay /org/cinnamon/desktop/session/idle-delay /org/gnome/desktop/screensaver/lock-enabled /org/cinnamon/desktop/screensaver/lock-enabled \
             /org/gnome/desktop/media-handling/autorun-never /org/cinnamon/desktop/media-handling/autorun-never \
             /org/gnome/desktop/lockdown/disable-lock-screen /org/cinnamon/desktop/lockdown/disable-lock-screen; do
      v=$(dconf_read_as "$u" "$h" "$k")
      [[ -z $v ]] && continue
      line "dconf $u $k = $v"
      case $k in
        */idle-delay) n=${v##* }; [[ $n =~ ^[0-9]+$ ]] && { (( n == 0 )) && flag 2 "$u: screen never blanks ($k = 0)"; (( n > 900 )) && flag 2 "$u: screen blanks only after $((n/60)) min ($k)"; } ;;
        */lock-enabled) [[ $v == false ]] && flag 2 "$u: screen lock is off ($k)" ;;
        */autorun-never) [[ $v == false ]] && flag 3 "$u: removable media may autorun ($k = false)" ;;
        */disable-lock-screen) [[ $v == true ]] && flag 2 "$u: the lock screen can be switched off ($k = true)" ;;
      esac
    done
  done
fi

# ---------------------------------------------------------------------------------------------------------------
sec "R11 Browser profiles (every user)" 11
find /home /root -maxdepth 6 -name Preferences -path '*/.config/*' 2>/dev/null | while read -r f; do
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
# Firefox keeps a profile in ~/.mozilla, a newer one in ~/.config/mozilla, and as a snap or flatpak four levels deeper.
find /home /root -maxdepth 10 \( -name prefs.js -o -name user.js \) \( -path '*/.mozilla/*' -o -path '*/.config/mozilla/*' -o -path '*/.var/app/*/config/mozilla/*' \) 2>/dev/null | while read -r f; do
  grep -Ei 'browser\.safebrowsing|xpinstall|network\.proxy|browser\.startup\.homepage|dom\.disable_open_during_load|signon\.' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
done
for d in /etc/chromium/policies/managed /etc/opt/chrome/policies/managed /etc/firefox/policies /usr/lib/firefox/distribution; do
  [[ -d $d ]] && for f in "$d"/*.json; do [[ -f $f ]] && { line "policy $f:"; sed 's/^/        /' "$f" | head -30 | tee -a "$CP_LOG"; }; done
done
for f in /etc/firefox/policies/policies.json /usr/lib/firefox/distribution/policies.json /usr/lib/firefox-esr/distribution/policies.json; do
  [[ -f $f ]] || continue
  grep -Eq '"PasswordManagerEnabled"[[:space:]]*:[[:space:]]*true' "$f" && flag 3 "Firefox policy turns the password manager on ($f)"
  grep -Eq '"OfferToSaveLogins"[[:space:]]*:[[:space:]]*true' "$f" && flag 3 "Firefox policy offers to save passwords ($f)"
done

# ---------------------------------------------------------------------------------------------------------------
sec "R12 Network sysctls per interface" 7
for d in /proc/sys/net/ipv4/conf/*/; do
  i=$(basename "$d"); v=""
  for k in send_redirects accept_redirects secure_redirects accept_source_route rp_filter log_martians; do v+="$k=$(cat "$d$k" 2>/dev/null) "; done
  line "$i: $v"
  [[ $(cat "${d}send_redirects" 2>/dev/null) == 1 ]] && flag 2 "$i sends ICMP redirects"
  [[ $(cat "${d}accept_redirects" 2>/dev/null) == 1 ]] && flag 3 "$i accepts ICMP redirects"
done
for k in net.ipv4.tcp_syncookies kernel.randomize_va_space net.ipv4.ip_forward kernel.dmesg_restrict kernel.kptr_restrict fs.suid_dumpable fs.protected_symlinks fs.protected_hardlinks kernel.yama.ptrace_scope; do line "$k = $(sysctl -n "$k" 2>/dev/null)"; done
[[ $(sysctl -n net.ipv4.tcp_syncookies) == 1 ]] || flag 1 "TCP SYN cookies off"
[[ $(sysctl -n kernel.randomize_va_space) == 2 ]] || flag 1 "ASLR not 2"
# Every value the toolkit sets, flagged when the running value is weaker (a planted 0 is the usual miss).
for kv in net.ipv4.icmp_echo_ignore_broadcasts=1 net.ipv4.icmp_ignore_bogus_error_responses=1 net.ipv4.tcp_rfc1337=1 \
          net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.all.log_martians=1 net.ipv4.conf.all.accept_source_route=0 \
          net.ipv6.conf.all.accept_redirects=0 fs.protected_fifos=1 fs.protected_regular=2 fs.protected_symlinks=1 \
          fs.protected_hardlinks=1 fs.suid_dumpable=0 kernel.dmesg_restrict=1 kernel.kptr_restrict=2 kernel.yama.ptrace_scope=1 \
          kernel.unprivileged_bpf_disabled=1 kernel.perf_event_paranoid=3; do
  k=${kv%%=*}; want=${kv#*=}; cur=$(sysctl -n "$k" 2>/dev/null) || continue; [[ -n $cur ]] || continue
  case $k in net.ipv4.conf.all.accept_source_route|net.ipv6.conf.all.accept_redirects|fs.suid_dumpable) (( cur > want )) && flag 2 "$k = $cur (want $want)" ;;
             *) (( cur < want )) && flag 2 "$k = $cur (want $want or more)" ;; esac
done
grep -rnE '^[^#]*=' /etc/sysctl.conf /etc/sysctl.d/*.conf /etc/ufw/sysctl.conf 2>/dev/null | grep -Ev '/etc/sysctl.d/(10-|README)' | sed 's/^/      /' | tee -a "$CP_LOG"
lsmod | awk 'NR>1{print $1}' | while read -r m; do f=$(modinfo -n "$m" 2>/dev/null); [[ -n $f && $f != *"/kernel/"* && $f != *updates/dkms* ]] && flag 1 "kernel module outside the kernel tree: $m ($f)"; done
grep -rhEv '^[[:space:]]*(#|$)' /etc/modules /etc/modules-load.d 2>/dev/null | sed 's/^/      autoload: /' | tee -a "$CP_LOG"

# ---------------------------------------------------------------------------------------------------------------
sec "R13 Sensitive file modes" 10
chk() { # path wantmode-max owner group
  [[ -e $1 ]] || return 0
  local m o; m=$(stat -L -c %a "$1"); o=$(stat -L -c %U:%G "$1")
  (( (8#$m & ~8#$2) == 0 )) || flag 1 "$1 is mode $m (expected $2 or stricter)"
  [[ -n ${3:-} && $o != "$3" ]] && flag 2 "$1 is owned by $o (expected $3)"
  line "$1 $m $o"
}
chk /etc/shadow 640 root:shadow; chk /etc/gshadow 640 root:shadow; chk /etc/shadow- 640 root:shadow; chk /etc/gshadow- 640 root:shadow
chk /etc/passwd 644 root:root; chk /etc/group 644 root:root; chk /etc/passwd- 644; chk /etc/group- 644
chk /etc/sudoers 440 root:root; for f in /etc/sudoers.d/*; do [[ -f $f ]] && chk "$f" 440 root:root; done
chk /boot/grub/grub.cfg 600; chk /etc/ssh/sshd_config 644 root:root; chk /etc/crontab 644 root:root
for f in /etc/postfix/main.cf /etc/apache2/apache2.conf /etc/samba/smb.conf /etc/vsftpd.conf /etc/mysql/my.cnf /etc/login.defs /etc/pam.d/common-auth /etc/pam.d/common-password; do chk "$f" 644; done
# SUID/SGID programs, on every local filesystem. A packaged one counts as well when it is not in the usual set of
# 80-permissions.sh: SUID timeout or taskset is a root shell, and dpkg --verify does not look at modes.
usual=" $(sed -nE '/^(USUAL|SGID_ONLY)="/,/"$/p' "$CP_ROOT/80-permissions.sh" 2>/dev/null | grep -oE '/[^ "]+' | tr '\n' ' ') "
[[ $usual == *" /usr/bin/passwd "* ]] || skipped "the usual SUID set of 80-permissions.sh could not be read: packaged SUID programs not checked"
mapfile -t fss < <({ echo /; findmnt -rn -o TARGET -t ext4,ext3,ext2,xfs,btrfs,f2fs,jfs 2>/dev/null; } | sort -u)
find "${fss[@]}" -xdev -path "$TMPD" -prune -o -type f -perm /6000 -printf '%m %p\n' 2>/dev/null | sort -u | while read -r m f; do
  is_protected_path "$f" && continue
  what=SGID; (( 8#$m & 8#4000 )) && what=SUID
  if ! pkg_listed "$f"; then flag 1 "$what file from no package: $f"
  elif [[ $usual != *" /usr/bin/passwd "* || $usual == *" $f "* || $usual == *" /usr$f "* ]]; then :
  elif [[ $(basename "$f") =~ ^($SUDO_ESCAPE_BINS|stdbuf|chroot|unshare|nsenter|setpriv|start-stop-daemon|capsh)$ ]]; then flag 1 "$what on a program that starts other programs or writes files: $f (mode $m) - root for anyone"
  else flag 2 "$what on a packaged program outside the usual set: $f (mode $m, $(pkg_owner "$f"))"; fi
done
# System files that a normal account owns, or that its group can write: that account can replace what root runs.
find /etc /usr /boot /bin /sbin /lib* -xdev ! -type l \( -uid "+$((UID_MIN - 1))" -uid -60000 -o -gid "+$((UID_MIN - 1))" -gid -60000 -perm -020 \) -printf '%u:%g %m %p\n' 2>/dev/null | sort -u >"$TMPD/owned"
head -n 500 "$TMPD/owned" | while read -r o m f; do
  is_protected_path "$f" && continue
  if pkg_listed "$f"; then flag 1 "system file in the hands of a normal account: $f ($o, mode $m)"
  elif [[ $f != /usr/local/* ]]; then flag 2 "file in a system directory belongs to a normal account: $f ($o, mode $m)"; fi
done
(( $(wc -l <"$TMPD/owned") > 500 )) && skipped "$(( $(wc -l <"$TMPD/owned") - 500 )) more system files owned by normal accounts are not listed"
for h in /home/*; do [[ -d $h ]] && { m=$(stat -c %a "$h"); (( 8#$m & 8#007 )) && flag 2 "home directory $h is mode $m"; }; done
find / -xdev \( -nouser -o -nogroup \) -not -path '/proc/*' 2>/dev/null | while read -r f; do flag 3 "file with no owner: $f"; done
grep -D skip -rlIiE '(password|passwd|pwd)[[:space:]]*[:=][[:space:]]*[^[:space:]]{4,}' /home /root /srv /var/www /opt 2>/dev/null \
  --exclude-dir=.cache --exclude-dir=.mozilla --exclude-dir=.config --exclude='*.js' --exclude='*.css' --exclude='*.php' | while read -r f; do
  [[ $f == "$TMPD"/* ]] && continue   # this audit's own copies (stock packages unpacked for the conffile diff)
  [[ $f -nt $TMPD/.t0 ]] && continue   # written while the audit runs: its own log
  is_protected_path "$f" || flag 2 "file with what looks like a password: $f"
done
[[ -e /etc/ld.so.preload ]] && flag 1 "/etc/ld.so.preload exists: $(cat /etc/ld.so.preload)"
grep -rnE 'LD_PRELOAD|LD_LIBRARY_PATH' /etc/environment /etc/profile /etc/profile.d /etc/bash.bashrc /home/*/.bashrc /home/*/.profile /root/.bashrc 2>/dev/null | while IFS= read -r l; do flag 1 "preload variable: $l"; done
for k in $(awk -F: '$6 ~ /^\/./ { print $6 "/.ssh/authorized_keys"; print $6 "/.ssh/authorized_keys2" }' /etc/passwd | sort -u); do [[ -s $k ]] && flag 2 "$k holds $(grep -c . "$k") key(s)"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R14 Package sources" 5
# apt_active FILE: the entries apt takes updates from. One-line files: the "deb" lines, comments cut off. Deb822 files
# (.sources): each stanza on one line, without those that are switched off or only for source packages.
apt_active() {
  case $1 in
    *.sources) awk '
      function out() { if (s != "" && !off && (types == "" || types ~ /(^|[ \t])deb([ \t]|$)/)) print s; s = ""; off = 0; types = "" }
      /^[ \t]*$/ { out(); next } /^#/ { next }
      { v = $0; sub(/^[^:]*:[ \t]*/, "", v); l = tolower($0); s = s " " $0 }
      l ~ /^enabled:/ && tolower(v) ~ /^(no|false|without|off|disable|0)[ \t]*$/ { off = 1 }
      l ~ /^types:/ { types = v }
      END { out() }' "$1" ;;
    *) grep -E '^[[:space:]]*deb[[:space:]]' "$1" | sed 's/#.*//' ;;
  esac
}
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
  [[ -f $f ]] || continue
  case $f in *.list|*.sources) apt_active "$f" >>"$TMPD/apt-active" ;; *) line "$f: apt does not read a file with this name" ;; esac
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  case $f in *.list|*.sources) apt_active "$f" | grep -Eq 'snapshot\.debian\.org' && flag 1 "$f uses a frozen snapshot.debian.org mirror" ;; esac   # a comment naming one is not
  grep -Eqi 'check-valid-until[=: ]*no|trusted[=: ]*yes|allow-insecure' "$f" && flag 1 "$f turns off apt's checks: $(grep -Eoi 'check-valid-until[=: ]*no|trusted[=: ]*yes|allow-insecure[^] ]*' "$f" | sort -u | tr '\n' ' ')"
  grep -Ev '^[[:space:]]*#' "$f" | grep -Eo 'https?://[^ /]+' | sort -u | while read -r m; do
    case $m in *debian.org|*ubuntu.com|*linuxmint.com|*canonical.com|*mozilla*|*google.com|*microsoft.com|*packages.linuxmint.com|*mirror*) ;; *) flag 2 "unofficial package source $m in $f" ;; esac
  done
done
# apt's own settings. A hook here (Pre-Invoke, Post-Invoke ...) runs as root at every apt run. The values come from
# apt-config, which has read every file; a hook that stands in an unchanged packaged file is stock.
for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
  [[ -f $f ]] && awk '/^[ \t]*\/\*/ && !/\*\// {c = 1; next} c {if (/\*\//) c = 0; next} !/^[ \t]*(#|\/\/|$)/' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
done
apt-config dump 2>/dev/null >"$TMPD/apt-conf" || skipped "apt-config printed nothing: apt hooks and proxies not judged"
grep -E '::(Pre-Invoke|Post-Invoke|Pre-Install-Pkgs|Post-Invoke-(Success|Failure|Stats))(::[^ ]*)? "..*"' "$TMPD/apt-conf" | while IFS= read -r l; do
  v=${l#* \"}; v=${v%\";}; from=""; stock=0
  for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [[ -f $f ]] && tr -d '\\' <"$f" | grep -qF -- "${v//\\/}" || continue
    from+=" $f"
    pkg_listed "$f" && ! awk -v f="$f" '$NF == f {x = 1} END {exit !x}' "$TMPD/verify.raw" && stock=1
  done
  apt_housekeeping "$v" && stock=1
  (( stock )) || flag 1 "apt runs this as root (${l%% \"*}, in${from:- a file outside /etc/apt}): $v"
done
grep -iE '::(AllowUnauthenticated|AllowInsecureRepositories|AllowWeakRepositories|AllowDowngradeToInsecureRepositories|Trusted) "(1|yes|true|with|on|enable)"|::(Check-Valid-Until|Verify-Peer|Verify-Host) "(0|no|false|without|off|disable)"' "$TMPD/apt-conf" | while IFS= read -r l; do flag 1 "apt takes packages without checking them: $l"; done
grep -iE '^Acquire::[^ ]*(::Proxy(::[^ ]*)?|Proxy-?Auto-?Detect) "[^"]' "$TMPD/apt-conf" | grep -viE '"(DIRECT|false)"' | while IFS= read -r l; do flag 2 "apt goes through a proxy (does the README name it?): $l"; done
grep -qE 'security\.debian\.org|-security' "$TMPD/apt-active" 2>/dev/null || flag 1 "no security repository is enabled"

# ---------------------------------------------------------------------------------------------------------------
sec "R15 Polling and management agents (the README may forbid them)" 8
for p in snmpd snmp nagios-nrpe-server nrpe zabbix-agent zabbix-agent2 munin-node collectd puppet puppet-agent salt-minion chef cfengine3 monit telegraf prometheus-node-exporter netdata glances; do
  pkg_installed "$p" && flag 2 "polling/management agent installed: $p"
done
for s in snmpd nagios-nrpe-server zabbix-agent munin-node collectd puppet salt-minion monit telegraf prometheus-node-exporter netdata; do
  systemctl is-active --quiet "$s" 2>/dev/null && flag 2 "polling/management service running: $s"
done

# ---------------------------------------------------------------------------------------------------------------
sec "R16 Shell start-up files and MOTD scripts" 8
for f in /etc/profile /etc/bash.bashrc /etc/environment /etc/profile.d/* /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_logout /home/*/.zshrc; do
  [[ -f $f ]] || continue
  # PROMPT_COMMAND in a packaged script (vte-2.91.sh sets it on every system) is stock; an edited packaged file shows
  # up in R2 as an edited config, and a hand-made one keeps the check.
  pc='|PROMPT_COMMAND='; pkg_listed "$f" && pc=''
  grep -nE "$SUSP|alias (sudo|cd|su|ls)=${pc}|trap .* DEBUG" "$f" | grep -vE "^[0-9]+:[[:space:]]*#|alias ls='ls --color=auto'|^[0-9]+:[[:space:]]*if \[\[ .*PROMPT_COMMAND" | while IFS= read -r l; do flag 1 "$f: $l"; done
  [[ $f == /etc/profile.d/* ]] && ! pkg_listed "$f" && flag 2 "profile.d script from no package: $f"
  # What a user's own file has more than the one every new account gets.
  s=/etc/skel/$(basename "$f"); [[ $f == /root/* ]] && s=/usr/share/base-files/dot${f##*/}
  [[ $f == */.* && -f $s ]] && diff "$s" "$f" | grep -E '^> [[:space:]]*[^#[:space:]]' | head -n 40 | while IFS= read -r l; do line "$f, not in $s: ${l#> }"; done
done
for f in /etc/update-motd.d/*; do [[ -f $f ]] && ! pkg_listed "$f" && ! stock_image_file "$f" && flag 1 "MOTD script from no package (runs as root at login): $f"; done
# pam_exec anywhere; pam_permit only where it would let an auth through (stock files use it as a no-op filler).
for f in /etc/pam.d/*; do
  grep -nE '^[^#]*pam_exec\.so' "$f" 2>/dev/null | while IFS= read -r l; do flag 1 "$f: $l"; done
  case $(basename "$f") in common-auth|sudo|su|login|sshd|passwd|common-password|lightdm|gdm-password)
    grep -nE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit\.so' "$f" 2>/dev/null | while IFS= read -r l; do flag 1 "$f: $l"; done ;;
  esac
done
for f in /etc/rc.local /etc/init.d/*; do [[ -f $f ]] && ! pkg_listed "$f" && flag 2 "init script from no package: $f"; done
find /home /root -maxdepth 4 -path '*/.config/autostart/*.desktop' 2>/dev/null | while read -r f; do flag 2 "autostart entry: $f: $(grep -m1 '^Exec' "$f")"; done

# ---------------------------------------------------------------------------------------------------------------
# The README the image gives, as one sentence a line (lib/audit-steps.sh). Steps 1, 3, 6, 7 and 9 read it.
README_F=$(readme_file) || README_F=""
if [[ -n $README_F ]]; then readme_sentences "$README_F" >"$TMPD/readme-sent"; README_TITLE=$(readme_title "$README_F")
else README_TITLE=""; : >"$TMPD/readme-sent"; fi
grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$TMPD/readme-sent" 2>/dev/null | sort -u >"$TMPD/readme-ips"

sec "R19 README: what must stay, and every number and rule it asks for" 1
if [[ ! -s $TMPD/readme-sent ]]; then not_run 1 "no README.html on a desktop"
else
  info "README: $README_F ($(wc -l <"$TMPD/readme-sent") sentences); list A = must stay, list B = asked for. Put list A into the keep lists before a run."
  readme_lists
fi

sec "R20 Forensics questions: answer them before anything changes" 2
questions_list || not_run 2 "no Forensics Question files on a desktop"

sec "R21 The organisation's name in files and file names (planted programs get business-like names)" 3
org_search is_pkg_file "${MEDIA_KEEP_PATHS[@]}"

sec "R22 The settings each required program really uses, next to what the README says about them" 6
# What a program reads is the file its unit starts it with (a drop-in or a start option can point elsewhere), with every
# include. Each README sentence that names a setting in brackets is shown with that setting's current value.
eff_settings() { # eff_settings UNIT EXE CONF -> the effective settings, one per line, on stdout
  local u=$1 exe=$2 conf=$3 b=${2##*/}
  case $b in
    sshd) sshd -T ${conf:+-f "$conf"} 2>/dev/null ;;
    named) named-checkconf -p ${conf:+"$conf"} 2>/dev/null ;;
    master|postfix) postconf -n 2>/dev/null; postconf -P 2>/dev/null ;;
    dovecot) doveconf -n 2>/dev/null ;;
    nginx) nginx -T 2>/dev/null ;;
    apache2|apachectl) apache2ctl -t -D DUMP_INCLUDES 2>/dev/null; apache2ctl -S 2>/dev/null; [[ -f /etc/apache2/apache2.conf ]] && cat /etc/apache2/apache2.conf /etc/apache2/conf-enabled/* /etc/apache2/sites-enabled/* 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' ;;
    smbd) testparm -s 2>/dev/null ;;
    php-fpm*) "$exe" -tt 2>&1 | sed -E 's/^\[[^]]*\] NOTICE: *//' ;;
    exim4|exim) exim4 -bP 2>/dev/null || exim -bP 2>/dev/null ;;
    postgres) runuser -u postgres -- psql -Atc "select name || ' = ' || setting || '  (' || coalesce(sourcefile,'') || ')' from pg_settings where source not in ('default','override')" 2>/dev/null ;;
    unbound) [[ -n $conf || -f /etc/unbound/unbound.conf ]] && cat "${conf:-/etc/unbound/unbound.conf}" /etc/unbound/unbound.conf.d/*.conf 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' ;;
    *) [[ -n $conf && -f $conf ]] && conf_with_includes "$conf" ;;
  esac
}
nsv=0
for s in "${REQUIRED_SERVICES[@]}"; do
  u=$s; [[ $u == *.* ]] || u=$u.service; exe=""; argv=""; conf=""
  if systemctl cat "$u" >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    exe=$(systemctl show -p ExecStart --value "$u" 2>/dev/null | grep -oE 'path=[^ ;]+' | head -n 1 | cut -d= -f2)
    argv=$(systemctl show -p ExecStart --value "$u" 2>/dev/null | grep -oE 'argv\[\]=[^;]*' | head -n 1 | cut -d= -f2-)
  else   # no systemd here: the program the service name stands for, with its usual settings file
    case ${s%.service} in ssh|sshd) exe=sshd ;; bind9|named) exe=named ;; postfix) exe=postfix ;; apache2|httpd) exe=apache2 ;; postgresql*) exe=postgres ;;
      exim4) exe=exim4 ;; vsftpd) exe=vsftpd; argv="vsftpd /etc/vsftpd.conf" ;; *) exe=${s%.service} ;; esac
    command -v "$exe" >/dev/null 2>&1 || [[ $exe == postgres ]] || { line "$s: no such unit or program here"; continue; }
    argv=${argv:-$exe}
    # The start script reads its options from /etc/default/NAME (SSHD_OPTS, OPTIONS, DAEMON_ARGS ...).
    d=/etc/default/${s%.service}
    [[ -f $d ]] && argv+=" $(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?[A-Z_]*(OPTS|OPTIONS|ARGS)=["'"'"']?([^"'"'"']*)["'"'"']?[[:space:]]*$/\3/p' "$d" | tr '\n' ' ')"
  fi
  # $VAR in ExecStart comes from the unit's environment files (/etc/default/ssh: SSHD_OPTS="-f FILE").
  if [[ $argv == *\$* ]]; then
    for d in $(systemctl show -p EnvironmentFiles --value "$u" 2>/dev/null | awk '{print $1}'); do
      [[ -f $d ]] || continue
      while IFS='=' read -r k v; do
        v=${v%\"}; v=${v#\"}; v=${v%\'}; v=${v#\'}; argv=${argv//\$\{$k\}/$v}; argv=${argv//\$$k/$v}
      done < <(grep -E '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=' "$d" | sed -E 's/^[[:space:]]+//')
    done
  fi
  nsv=$((nsv + 1))
  conf=$(grep -oE '(^| )(-c|-f|--conf(ig)?(-file)?|--configfile|-C)[ =]+[^ ]+' <<<"$argv" | head -n 1 | awk '{print $NF}' | sed 's/^=//')
  # A settings file given without an option (vsftpd /etc/vsftpd.conf); wrapper units start the real program elsewhere.
  [[ -n $conf ]] || conf=$(tr ' ' '\n' <<<"$argv" | grep -E '^/etc/.+\.(conf|cfg|cf)$' | head -n 1)
  case $u in postgresql.service) exe=postgres ;; apache2.service) exe=apache2 ;; esac
  line "$s: starts $argv"
  # Drop-ins and start-time files from no package that change how it starts.
  for d in $(systemctl show -p DropInPaths --value "$u" 2>/dev/null) $(systemctl show -p EnvironmentFiles --value "$u" 2>/dev/null | awk '{print $1}'); do
    [[ -f $d ]] || continue; is_pkg_file "$d" && continue
    looked; grep -qE '^[[:space:]]*(Exec|Environment|User|Group|ReadWrite|CapabilityBoundary|AmbientCapabilities)|=' "$d" &&
      flag 2 "$s: a start-up file from no package changes how it starts ($(grep -vE '^[[:space:]]*(#|$|\[)' "$d" | head -n 3 | tr '\n' ';' | cut -c1-160)): $d"
  done
  if [[ -n $conf && -f $conf ]] && ! is_pkg_file "$conf"; then
    flag 1 "$s is started with a settings file no package brought (the file it really reads; settings in the usual file have no effect): $conf"
  fi
  eff_settings "$u" "$exe" "$conf" >"$TMPD/eff-$s" 2>/dev/null
  n=$(grep -c . "$TMPD/eff-$s"); looked "$n"
  if (( n )); then line "$s: $n effective lines (all in the log)"; sed 's/^/      | /' "$TMPD/eff-$s" >>"$CP_LOG"
  else line "$s: no settings dump for this program here: read the file its unit names and every file that file includes"; fi
  # README sentences that name a setting in brackets or by its exact name, with its current value (step 7).
  SEC_STEP=7; printf '7\n' >>"$TMPD/stepsran"
  readme_compare "$s" "$TMPD/eff-$s"
  SEC_STEP=6
done
(( ${#REQUIRED_SERVICES[@]} )) || not_run 6 "REQUIRED_SERVICES is empty in config.conf: the README's programs are not known yet"
# sshd: certificate authorities, principals, key commands and per-user settings (Match) are where accounts get in unseen.
if command -v sshd >/dev/null; then
  sshd -T 2>/dev/null | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|authorizedprincipalscommand|authorizedkeyscommand|revokedkeys) ' |
    grep -viE ' none$' | while read -r k v; do flag 2 "sshd $k is set (who may sign in by certificate or command; the README names the authorities): $v"; done
  for mu in $(grep -hiE '^[[:space:]]*Match[[:space:]]+(User|Group)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '{for (i = 3; i <= NF; i++) print $i}' | tr ',' '\n' | grep -v '[*!?]' | sort -u); do
    id "$mu" >/dev/null 2>&1 || getent group "$mu" >/dev/null || continue
    usr=$mu; getent group "$mu" >/dev/null && ! id "$mu" >/dev/null 2>&1 && usr=$(getent group "$mu" | cut -d: -f4 | cut -d, -f1)
    [[ -n $usr ]] || continue
    diff <(sshd -T 2>/dev/null | sort) <(sshd -T -C "user=$usr,host=x,addr=203.0.113.1" 2>/dev/null | sort) | grep '^>' | cut -c3- | while read -r k v; do
      flag 2 "sshd gives $usr (Match $mu) its own $k $v"; done
  done
fi

sec "R23 More places that start a program by themselves (sign-in, boot, packages, network, desktop, Python)" 8
# One line per place; a file from no package is a finding. The packaged ones are stock unless R2 says they changed.
start_dir() { # start_dir PRIORITY WHAT DIR... : every file from no package in those folders
  local p=$1 what=$2 d f; shift 2
  for d in "$@"; do
    [[ -d $d ]] || continue
    while IFS= read -r f; do
      looked; is_pkg_file "$f" && continue; is_protected_path "$f" 2>/dev/null && continue
      flag "$p" "$what, from no package: $f ($(grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 2 | tr '\n' ';' | cut -c1-140))"
    done < <(find "$d" -maxdepth 1 -type f 2>/dev/null)
  done
}
start_dir 2 "runs when a network link comes up or goes down" /etc/network/if-up.d /etc/network/if-pre-up.d /etc/network/if-down.d /etc/network/if-post-down.d /etc/NetworkManager/dispatcher.d /etc/NetworkManager/dispatcher.d/pre-up.d
start_dir 2 "runs at every kernel or package update" /etc/kernel/postinst.d /etc/kernel/postrm.d /etc/kernel/install.d /etc/initramfs-tools/hooks /etc/initramfs-tools/scripts/init-top
start_dir 2 "runs when a desktop session starts" /etc/X11/Xsession.d /etc/gdm3/PostLogin /etc/gdm3/PreSession /etc/gdm3/Init /etc/gdm3/PostSession
start_dir 2 "turns files of one kind into programs (binfmt_misc)" /etc/binfmt.d /usr/local/lib/binfmt.d
start_dir 2 "a systemd generator (runs at every boot, before the units)" /etc/systemd/system-generators /usr/local/lib/systemd/system-generators /etc/systemd/user-generators
start_dir 2 "a user unit for every account" /etc/systemd/user /usr/local/lib/systemd/user
start_dir 2 "sets file modes and makes files at every boot (tmpfiles.d)" /etc/tmpfiles.d /usr/local/lib/tmpfiles.d
start_dir 2 "gives rights without a password (polkit)" /etc/polkit-1/localauthority/50-local.d /etc/polkit-1/localauthority/90-mandatory.d /etc/polkit-1/rules.d
# udev rules and APT settings that run a program; lightdm's own hook scripts.
grep -sHnE 'RUN\+?=|PROGRAM=' /etc/udev/rules.d/*.rules | while IFS=: read -r f n r; do flag 2 "a udev rule runs a program when a device appears: $f:$n $(cut -c1-140 <<<"$r")"; done
grep -sHnE '(Pre|Post)-Invoke|Pre-Install-Pkgs|Update::Post-Invoke' /etc/apt/apt.conf.d/* | while IFS=: read -r f n r; do is_pkg_file "$f" || apt_housekeeping "$(sed -nE 's/.*\{[[:space:]]*"(.*)";[[:space:]]*\};?[[:space:]]*$/\1/p' <<<"$r")" || flag 2 "APT runs a command at every package action: $f:$n $(cut -c1-140 <<<"$r")"; done
grep -sHnE '^[[:space:]]*(session-setup|session-cleanup|display-setup|greeter-setup)-script[[:space:]]*=' /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf | while IFS=: read -r f n r; do flag 1 "the display manager runs a script for every sign-in: $f:$n $r"; done
# Rights handed out at sign-in, and environment every program inherits.
for f in /etc/security/group.conf /etc/security/capability.conf; do
  [[ -f $f ]] || continue; looked
  grep -vE '^[[:space:]]*(#|$)' "$f" | while IFS= read -r r; do
    case $r in none*|'*'*none) continue ;; esac
    flag 1 "rights given at sign-in ($([[ $f == *group.conf ]] && echo "pam_group adds groups" || echo "pam_cap adds capabilities")): $f: $r"
  done
done
for f in /etc/environment /etc/security/pam_env.conf /etc/environment.d/*.conf; do
  [[ -f $f ]] || continue; looked
  grep -nE '^[^#]*\b(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|BASH_ENV|ENV|PYTHONPATH|PYTHONSTARTUP|PERL5LIB|PERL5OPT|RUBYOPT|NODE_OPTIONS|PROMPT_COMMAND)\b' "$f" |
    while IFS=: read -r n r; do flag 1 "every program or shell inherits a loader or start-up variable: $f:$n $r"; done
done
# logrotate runs as root every day; a script block in a rule file from no package (or one R2 saw edited) runs with it.
for f in /etc/logrotate.conf /etc/logrotate.d/*; do
  [[ -f $f ]] || continue; looked
  is_pkg_file "$f" && ! awk -v f="$f" '$NF == f {x = 1} END {exit !x}' "$TMPD/verify.raw" && continue
  awk '/^[ \t]*(prerotate|postrotate|firstaction|lastaction|preremove)[ \t]*$/ {on = 1; next} /^[ \t]*endscript/ {on = 0} on && !/^[ \t]*(#|$)/' "$f" | head -n 3 |
    while IFS= read -r r; do flag 2 "logrotate runs this as root every day (a rule from no package or an edited one): $f: $(sed -E 's/^[[:space:]]+//' <<<"$r" | cut -c1-140)"; done
done
# Python path files: a .pth line starting with "import" runs at the start of every Python program.
while IFS= read -r f; do
  looked; is_pkg_file "$f" && continue
  grep -qE '^[[:space:]]*import[[:space:]]' "$f" && flag 1 "a Python path file runs code at the start of every Python program: $f ($(grep -m1 -E '^[[:space:]]*import' "$f" | cut -c1-120))"
done < <(find /usr/lib/python3* /usr/local/lib/python3* /usr/lib/python3/dist-packages -maxdepth 2 -name '*.pth' -type f 2>/dev/null)

sec "R24 Open ports against the firewall's own files and the hosts file against the README" 9
# ufw status lists what was added through ufw; lines put straight into its rule files do not show there.
for f in /etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/after.rules /etc/ufw/after6.rules; do
  [[ -f $f ]] || continue; looked
  pk=$(dpkg -V ufw 2>/dev/null | grep -c " $f$")
  (( pk )) || [[ ! -f /var/lib/dpkg/info/ufw.list ]] || continue   # unchanged since the package: stock lines only
  grep -nE '^[^#]*-j ACCEPT' "$f" | grep -E -- '--dport|--dports|-s [0-9]' | grep -vE -- '-p icmp|--dport (67|68|5353|546|547) ' |
    while IFS=: read -r n r; do flag 1 "a rule in ufw's own file lets traffic in and does not show in ufw status: $f:$n $(cut -c1-140 <<<"$r")"; done
done
# Rule files loaded at boot (netfilter-persistent, nftables.service) that open a port: not shown by ufw status.
for f in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/nftables.conf /etc/nftables.d/*.nft /etc/nftables.d/*.conf; do
  [[ -f $f ]] || continue; looked
  grep -nE '^[^#]*(-j ACCEPT|[[:space:]]accept([[:space:]]|;|$))' "$f" | grep -E -- '--dports?|dport' | grep -vE -- '-p icmp|(--dport|dport) (67|68|5353|546|547)([^0-9]|$)' |
    while IFS=: read -r n r; do flag 1 "a firewall file loaded at boot lets traffic in (ufw status does not show it): $f:$n $(cut -c1-140 <<<"$r")"; done
done
if command -v nft >/dev/null; then nft list ruleset 2>/dev/null | grep -nE 'dport .* accept' | grep -vE 'ufw-|udp dport (67|68|5353)' | head -n 20 |
  while IFS= read -r r; do looked; line "nft accept: $r"; done; fi
hosts_vs_readme

sec "R25 Who may change what root runs" 10
# A program root starts (units, root's cron jobs) that another account may write, or that lies in a folder another
# account may write, is a way to root; one in /tmp, /var/tmp or /dev/shm is one whoever owns it (root_runs).
{ systemctl show -p ExecStart --value $(systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}') 2>/dev/null | grep -oE 'path=[^ ;]+' | cut -d= -f2
  # The whole command, one a line: root_runs takes every path in it ("root /bin/sh /srv/x/job.sh" runs job.sh).
  grep -hvE '^[[:space:]]*(#|$|[A-Z_]+=)' /etc/crontab /etc/cron.d/* 2>/dev/null | awk '$6 == "root" {s = ""; for (i = 7; i <= NF; i++) s = s " " $i; print s}'
  grep -hvE '^[[:space:]]*(#|$|[A-Z_]+=)' /var/spool/cron/crontabs/root 2>/dev/null | awk '{s = ""; for (i = 6; i <= NF; i++) s = s " " $i; print s}'; } | root_runs
not_run 12 "it reads what is left after the scripts: compare the audit's findings with the run's log, and look for penalties"

# ---------------------------------------------------------------------------------------------------------------
sec "R17 Every file: one pass over the local filesystems (--deep; several minutes)" 5
if (( ! DEEP )); then skipped "whole-disk pass runs only with --deep"
else
  [[ -s $TMPD/pkgset ]] || failed "no dpkg file lists read: package ownership unknown"
  inv_find "$TMPD" "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" >"$TMPD/inv"
  if [[ ! -s $TMPD/inv ]]; then failed "find listed no files"
  else
    info "$(wc -l <"$TMPD/inv") files and directories read on: $({ echo /; findmnt -rn -o TARGET -t ext4,ext3,ext2,xfs,btrfs,f2fs,jfs 2>/dev/null; } | awk '!seen[$0]++' | while read -r m; do [[ -d $m ]] && printf "%s " "$m"; done)"
    inv_classify "$TMPD/owned-names" "$inst" "${MEDIA_KEEP_PATHS[*]}" <"$TMPD/inv" >"$TMPD/inv-find"
    inv_quiet_media "${MEDIA_KEEP_PATHS[*]}" <"$TMPD/inv" >>"$TMPD/inv-find"
    # Folders named .cache are not in the pass above (browsers fill them); media by name in one is somebody's hiding place.
    find /home /root -xdev -path '*/.cache/*' -type f -size +0 -printf '%s\t%p\n' 2>/dev/null | grep -iE '\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|ogv|opus|flv|webm|mpg|mpeg|3gp|aiff|mid|midi)$' |
      while IFS=$'\t' read -r sz f; do printf '1\tmedia file in a cache folder (%s bytes): %s\n' "$sz" "$f"; done >>"$TMPD/inv-find"
    # inv_classify lists the first 60 of the late files; the log gets them all.
    awk -F'\t' -v inst="$inst" 'FILENAME == ARGV[1] { own[$0] = 1; next }
      { t = $1; sub(/\..*/, "", t); p = $7; for (i = 8; i <= NF; i++) p = p "\t" $i }
      $5 == "f" && !(p in own) && t > inst + 3600 && p !~ /^\/(etc|usr|var|opt|home|root|srv|boot)\// && p !~ /\/\.X[0-9]+-lock$/ { print p }' "$TMPD/pkgset" - <"$TMPD/inv" >"$TMPD/late"
    if (( $(wc -l <"$TMPD/late") > 60 )); then
      skipped "$(( $(wc -l <"$TMPD/late") - 60 )) more files changed after the install are no findings: the whole list is in the log"
      sed 's/^/      late: /' "$TMPD/late" >>"$CP_LOG"
    fi
    # Content check: media or archives under another name. A name that says picture, document or text is what a disguised
    # file gets; an office document is a zip file itself, so an archive under such a name is not news.
    if command -v file >/dev/null; then
      { awk -F'\t' '$1=="0" {sub(/^0\t/, ""); print}' "$TMPD/inv-find"; inv_disguise "$TMPD/pkgset" <"$TMPD/inv"; } >"$TMPD/cand"
      (( $(wc -l <"$TMPD/cand") > 20000 )) && skipped "$(( $(wc -l <"$TMPD/cand") - 20000 )) more files not checked for media or archives under another name (the first 20000 were)"
      head -n 20000 "$TMPD/cand" | tr '\n' '\0' | xargs -0 -r file -N -r -F $'\t' --mime-type -- 2>/dev/null | while IFS= read -r f; do
        mt=${f##*$'\t'}; mt=${mt# }; f=${f%$'\t'*}
        case $mt in application/zip) [[ ${f,,} =~ \.(od[tsp]|docx|xlsx|pptx)$ ]] && continue ;; esac
        case $mt in
          audio/*|video/*) printf '1\tmedia content under another name (%s): %s\n' "$mt" "$f" ;;
          application/zip|application/x-7z-compressed|application/x-rar*|application/x-tar|application/gzip|application/x-xz|application/x-bzip2) printf '2\tarchive content under another name (%s): %s\n' "$mt" "$f" ;;
          application/x-executable|application/x-pie-executable|application/x-sharedlib) printf '2\tELF program under a data-like name (%s): %s\n' "$mt" "$f" ;;
        esac
      done >>"$TMPD/inv-find"
    else skipped "no 'file' program: disguised media/archives not checked"; fi
    # Capabilities, ACLs, attributes
    if command -v getcap >/dev/null; then
      awk -F'\t' '$5=="f" && ($2 ~ /[1357][0-7][0-7]$/ || $2 ~ /[0-7][1357][0-7]$/ || $2 ~ /[0-7][0-7][1357]$/) {p=$7; for(i=8;i<=NF;i++) p=p "\t" $i; print p}' "$TMPD/inv" |
        tr '\n' '\0' | xargs -0 -r getcap 2>/dev/null | inv_caps "$TMPD/pkgset" | caps_not_stock >>"$TMPD/inv-find"
    else skipped "no getcap (libcap2-bin): file capabilities not checked"; fi
    if command -v getfacl >/dev/null; then
      getfacl -R -s -p /etc /root /home /srv /opt /var/www /usr/local /var/spool /tmp /var/tmp /usr/bin /usr/sbin /boot 2>/dev/null | inv_acls >>"$TMPD/inv-find"
    else skipped "no getfacl (acl): extended ACLs not checked"; fi
    if command -v lsattr >/dev/null; then
      lsattr -R -a /etc /root /home /srv /opt /var/www /usr/local /var/spool /boot /usr/bin /usr/sbin /usr/lib/x86_64-linux-gnu/security 2>/dev/null | inv_attrs >>"$TMPD/inv-find"
    else skipped "no lsattr: immutable/append-only attributes not checked"; fi
    # "@<epoch>" in a finding becomes a date; protected paths (the scoring engine, README items) are left out.
    # A path that is itself a mount point (a bind-mounted file or folder) is another filesystem's, not this one's.
    awk '{print $5}' /proc/self/mountinfo 2>/dev/null | sort -u >"$TMPD/mounts"
    awk -F'\t' '$1!="0"' "$TMPD/inv-find" | sort -u | while IFS=$'\t' read -r pr txt; do
      p=${txt#*: }; p=${p%% (*}; is_protected_path "$p" && continue
      [[ $p != / ]] && grep -qxF -- "$p" "$TMPD/mounts" && continue
      stock_image_file "$p" && continue
      while [[ $txt =~ @([0-9]{9,11}) ]]; do txt=${txt/@${BASH_REMATCH[1]}/$(date -d @"${BASH_REMATCH[1]}" '+%F %T')}; done
      flag "$pr" "$txt"
    done
    info "$(awk -F'\t' '$1!="0"' "$TMPD/inv-find" | sort -u | wc -l) whole-disk findings"
  fi
fi

# ---------------------------------------------------------------------------------------------------------------
sec "R18 Log-ins, sudo commands and account changes in the logs" 2
# Shown, not judged: who logged in from where is what forensics questions ask, and the README says who may.
command -v last >/dev/null && last -w -n 40 2>/dev/null | sed '/^$/d; s/^/      last: /' | tee -a "$CP_LOG"
command -v lastb >/dev/null && lastb -w -n 20 2>/dev/null | sed '/^$/d; s/^/      failed: /' | tee -a "$CP_LOG"
AUTH_RE='Accepted [a-z/-]+ for |Failed [a-z/-]+ for |COMMAND=|session opened for user |FAILED (su|SU) |new (user|group): |(password|account|group).*changed|(add|delete|remove)[a-z]* .*(user|group)'
auth_files() { # oldest file first, rotated and compressed ones too
  local f
  while IFS= read -r f; do [[ -f $f ]] && zcat -f "$f" 2>/dev/null; done < <(printf '%s\n' /var/log/auth.log* | sort -rV)
}
auth_journal() { # where no auth.log is kept (Debian 12), or nothing writes to it any more
  journalctl -q --no-pager -o short-iso -t sshd -t sshd-session -t sudo -t su -t login -t useradd -t usermod -t userdel -t groupadd -t gpasswd -t passwd -t chpasswd 2>/dev/null
}
# Root's own cron jobs open a session every few minutes: left out.
auth_pick() { grep -aE "$AUTH_RE" | grep -avE 'cron:session\): session opened for user root'; }
auth_files | auth_pick >"$TMPD/auth"
if [[ ! -s $TMPD/auth ]]; then auth_journal | auth_pick >"$TMPD/auth"
elif ! pgrep -x 'rsyslogd|syslogd|syslog-ng' >/dev/null; then info "nothing writes to /var/log/auth.log now: newer log-ins are only in the journal (journalctl -t sshd -t sudo)"; fi
n=$(wc -l <"$TMPD/auth")
if (( n == 0 )); then info "no log-in lines in /var/log/auth.log or the journal"
else
  info "ssh log-ins that worked (how often, account, address):"
  grep -aoE 'Accepted [a-z/-]+ for [^ ]+ from [^ ]+' "$TMPD/auth" | awk '{print $4 " from " $6 " (" $2 ")"}' | sort | uniq -c | sort -rn | head -n 40 | sed 's/^/      /' | tee -a "$CP_LOG"
  (( n > 40 )) && line "... $((n - 40)) older lines not shown here (the last 5000 are in the log)"
  tail -n 5000 "$TMPD/auth" | sed 's/^/      /' >>"$CP_LOG"; tail -n 40 "$TMPD/auth" | sed 's/^/      /'
fi
[[ -n $SEC_N ]] && printf '%s\t%s\n' "$SEC_N" $(( $(date +%s) - SEC_T )) >>"$TMPD/times"; SEC_N=""

# ---------------------------------------------------------------------------------------------------------------
section "PRIORITISED FINDINGS (P1 likely scored or dangerous, P2 probably, P3 look at it)  - took $(( ($(date +%s) - T0) / 60 )) min"
# Repeats are grouped (inv_group): findings of one kind that occur 4 or more times (P1: 6) show as one line with a
# count and examples. Every finding is in the log above, one line each.
if [[ -f $TMPD/flags ]]; then
  sort -s -t$'\t' -k1,1n "$TMPD/flags" | awk -F'\t' '!seen[$0]++' >"$TMPD/flags-u"
  for pr in 1 2 3; do printf '      P%s: %s\n' "$pr" "$(awk -F'\t' -v p=$pr '$1==p' "$TMPD/flags-u" | wc -l)"; done | tee -a "$CP_LOG"
  # By step of the hand check, in its order; within a step the most likely first.
  for st in $(seq 0 12); do
    awk -F'\t' -v s="$st" '$1 == s { sub(/^[^\t]*\t/, ""); print }' "$TMPD/steps" | sort -s -t$'\t' -k1,1n | awk -F'\t' '!seen[$0]++' >"$TMPD/st-$st"
    [[ -s $TMPD/st-$st ]] || continue
    printf '      -- step %s: %s\n' "$st" "${STEP_NAMES[$st]:-not in a step}" | tee -a "$CP_LOG"
    inv_group "$TMPD/st-$st" | tee -a "$CP_LOG"
  done
fi
# One line per step: how much it looked at and found, or why it did not run. A step never drops out silently.
for st in $(seq 1 12); do
  why=$(awk -F'\t' -v s="$st" '$1 == s { sub(/^[^\t]*\t/, ""); print; exit }' "$TMPD/notrun" 2>/dev/null)
  nl=$(grep -cx "$st" "$TMPD/looked" 2>/dev/null); nf=$(awk -F'\t' -v s="$st" '$1 == s' "$TMPD/steps" 2>/dev/null | sort -u | wc -l)
  if ! grep -qx "$st" "$TMPD/stepsran" 2>/dev/null; then line "step $st (${STEP_NAMES[$st]}): NOT RUN, ${why:-no section of this audit covers it yet}"
  elif [[ -n $why && ${nl:-0} -eq 0 ]]; then line "step $st (${STEP_NAMES[$st]}): NOT RUN, $why"
  else line "step $st (${STEP_NAMES[$st]}): ${nl:-0} looked at, $nf findings${why:+ (part not run: $why)}"; fi
done
info "section times (seconds):"
awk -F'\t' '{split($1, a, " "); printf "%s%s=%s", (NR>1?"  ":"      "), a[1], $2} END {print ""}' "$TMPD/times" 2>/dev/null | tee -a "$CP_LOG"
if [[ -s $TMPD/failed ]]; then report "sections that FAILED:"; sed 's/^/      /' "$TMPD/failed" | tee -a "$CP_LOG"; else ok "no section failed"; fi
if [[ -s $TMPD/skipped ]]; then info "sections or checks SKIPPED:"; sed 's/^/      /' "$TMPD/skipped" | tee -a "$CP_LOG"; fi
info "full output: $CP_LOG"
line "RECON COMPLETE: all sections ran, $(( ($(date +%s) - T0) / 60 )) min ($(( $(date +%s) - T0 )) s)"
cp_done
