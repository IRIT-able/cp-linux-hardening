#!/usr/bin/env bash
# recon.sh - READ-ONLY reconnaissance before hardening (Debian 12, Mint 21/22, Ubuntu). Changes nothing.
# It finds what the image author changed: files born or edited after the install, package configs that differ from
# the stock package, hand-installed packages, listeners and what starts them, cron/timers/at, accounts the README does
# not list, privileged groups, password ageing, critical-service configs, display manager, browser profiles,
# per-interface sysctls, sensitive file modes, apt sources and polling agents. It ends with a prioritised list.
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

TMPD=$(mktemp -d /root/.cp-recon.XXXXXX); trap 'rm -rf "$TMPD"' EXIT   # under /root: fs.protected_regular breaks /tmp
# Findings go to a file (many checks run inside pipelines, i.e. subshells). Priority: 1 likely scored or dangerous,
# 2 probably, 3 look at it.
flag() { local p=$1; shift; printf '%s\t%s\n' "$p" "$*" >>"$TMPD/flags"; report "[P$p] $*"; }
line() { printf '      %s\n' "$*" | tee -a "$CP_LOG"; }

# Every section is timed; a section that is skipped or fails says so here and again in the final summary.
T0=$(date +%s); SEC_T=$T0; SEC_N=""
# The checksum pass over every packaged file (R2) is the longest part on a desktop image (10 minutes on Mint). It is
# started now, at low priority, and runs while the other sections do; R2 waits for it.
if command -v ionice >/dev/null; then nice -n 10 ionice -c3 dpkg --verify >"$TMPD/verify.raw" 2>/dev/null &
else nice -n 10 dpkg --verify >"$TMPD/verify.raw" 2>/dev/null & fi
VERIFY_PID=$!
sec() { local now; now=$(date +%s); [[ -n $SEC_N ]] && printf '%s\t%s\n' "$SEC_N" $((now - SEC_T)) >>"$TMPD/times"; SEC_N=$1; SEC_T=$now; section "$1"; }
skipped() { printf '%s: %s\n' "${SEC_N%% *}" "$*" >>"$TMPD/skipped"; info "SKIPPED: $*"; }
failed() { printf '%s: %s\n' "${SEC_N%% *}" "$*" >>"$TMPD/failed"; report "SECTION FAILED: $*"; }
info "host $(hostname)  time $(date -Is)  kernel $(uname -r)  os $OS_NAME"

# ---------------------------------------------------------------------------------------------------------------
sec "R1 The author window: when the install ended, and what changed after it"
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
n=0; shown=()
while read -r t p; do
  is_protected_path "$p" && continue
  case $p in /var/log/*|/home/*/.local/share/recently-used*|/home/*/.config/pulse/*|*/.xsession-errors*) continue ;; esac
  if ! is_pkg_file "$p"; then
    line "$(date -d @"${t%.*}" '+%F %T')  $p"; n=$((n+1)); shown+=("$p")
    case $p in
      /etc/*|/usr/*|/boot/*|/root/*|/opt/*) flag 2 "not from any package, changed after the install: $p" ;;
    esac
  fi
done <"$TMPD/changed"
(( n )) || ok "no unpackaged file changed after the install"
cut -d' ' -f2- "$TMPD/changed" >>"$CP_LOG"
# The evidence itself: what the newest of those files say, and the rotated or compressed logs from the same window,
# so a question about one of them can be answered from this report (show_text in lib/common.sh).
info "-- what those files say (text under 64 KB, first 60 lines; newest 40 files, then rotated and compressed logs)"
k=0
for (( i = ${#shown[@]} - 1; i >= 0 && k < 40; i-- )); do
  show_skip "${shown[i]}" && continue
  out=$(show_text "${shown[i]}" 60) && { printf '%s\n' "$out" | tee -a "$CP_LOG"; k=$((k+1)); }
done
grep -E ' /var/log/[^ ]*(\.[0-9]+|\.(gz|bz2|xz|zst))$' "$TMPD/changed" | tail -20 | while read -r t p; do show_text "$p" 60 | tee -a "$CP_LOG"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R2 Package files that differ from the package (dpkg --verify of every installed package)"
# Hash every packaged file. On a desktop image this is about half an hour and it is not cut short: a semi-finals
# audit that stops at five minutes misses replaced programs. --deep also diffs edited conffiles against the stock .deb.
wait "$VERIFY_PID" 2>/dev/null
command -v dpkg >/dev/null || failed "dpkg is missing: package checksums not verified"
grep -v '^??5?????? c /etc/\(apt/apt.conf.d/\|default/grub\|motd\)' "$TMPD/verify.raw" >"$TMPD/verify"
pkg_cache_load   # pkg_owner below runs in $(...): answer from the loaded file list, not dpkg -S per file
while read -r flags kind path; do
  [[ -z $path ]] && path=$kind
  is_protected_path "$path" && continue
  pkg=$(pkg_owner "$path")
  case $path in
    /etc/pam.d/*|/etc/sudoers*|/etc/ssh/*|/etc/security/*|/etc/login.defs|/etc/sysctl.conf|/etc/gdm3/*|/etc/lightdm/*|/etc/postfix/*|/etc/apache2/*|/etc/samba/*|/etc/vsftpd.conf|/etc/mysql/*|/etc/php/*|/etc/apt/*|/etc/profile|/etc/bash.bashrc|/etc/environment|/etc/ld.so.*|/etc/crontab|/etc/hosts*|/etc/nginx/*)
      flag 1 "edited config ($pkg): $path [$flags]" ;;
    /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*.so*|/lib/*)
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
    [[ -d $TMPD/deb/$pkg ]] || { (cd "$TMPD/deb" && apt-get download -q "$pkg" >/dev/null 2>&1 && dpkg-deb -x ./"$pkg"_*.deb "$pkg" 2>/dev/null); }
    [[ -f $TMPD/deb/$pkg$path ]] || continue
    info "diff stock -> current: $path"
    diff -u "$TMPD/deb/$pkg$path" "$path" | sed -n '3,80p' | sed 's/^/        /' | tee -a "$CP_LOG"
  done
fi

# ---------------------------------------------------------------------------------------------------------------
sec "R3 Packages installed by hand, and suspicious ones"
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
zcat -f /var/log/apt/history.log* 2>/dev/null | grep -E '^(Start-Date|Commandline)' | paste - - | tail -n 40 | sed 's/^/      /' | tee -a "$CP_LOG"
for d in /usr/local/bin /usr/local/sbin /usr/local/games /opt /usr/games; do
  find "$d" -xdev -type f -perm -u+x 2>/dev/null | while read -r f; do is_protected_path "$f" || is_pkg_file "$f" || flag 2 "program outside the package manager: $f"; done
done

# ---------------------------------------------------------------------------------------------------------------
sec "R4 Listening sockets, their program, package and what starts them"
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

# ---------------------------------------------------------------------------------------------------------------
sec "R5 Every crontab, timer and at job"
SUSP='(\bnc(\.[a-z]+)?\b|\bncat\b|\bnetcat\b|\bsocat\b|bash -i|sh -i|/dev/tcp/|/dev/udp/|python[0-9.]*[^|]*(socket|pty|subprocess)|perl -e|base64 -d|curl[^|]*\|[[:space:]]*(ba)?sh|wget[^|]*\|[[:space:]]*(ba)?sh|mkfifo|chmod [0-7]*[4-7][0-7]{3} |chmod u?\+s)'
for u in $(cut -d: -f1 /etc/passwd); do
  c=$(crontab -l -u "$u" 2>/dev/null | grep -Ev '^[[:space:]]*(#|$)'); [[ -z $c ]] && continue
  while IFS= read -r l; do line "crontab $u: $l"; grep -Eq "$SUSP" <<<"$l" && flag 1 "crontab of $u runs: $l"; done <<<"$c"
done
for f in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /etc/anacrontab; do
  [[ -f $f ]] || continue
  grep -Eq "$SUSP" "$f" && flag 1 "$f: $(grep -E "$SUSP" "$f" | head -2 | tr '\n' ' ')"
  is_pkg_file "$f" || [[ $(basename "$f") == .placeholder ]] || flag 2 "cron file from no package: $f"
done
systemctl list-timers --all --no-legend 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
for u in $(systemctl list-unit-files --type=service,timer --no-legend 2>/dev/null | awk '{print $1}'); do
  p=$(systemctl show -p FragmentPath --value "$u" 2>/dev/null); [[ -n $p && -f $p ]] || continue
  is_protected_path "$p" && continue
  # Transient units (systemd-run: this audit's own job runner among them) live in /run and vanish at reboot.
  if [[ $p == /run/systemd/transient/* ]]; then line "transient unit: $u ($p)"; continue; fi
  is_pkg_file "$p" || flag 2 "systemd unit from no package: $u ($p): $(grep -m1 '^ExecStart' "$p")"
done
atq 2>/dev/null | while read -r j _; do flag 1 "at job $j: $(at -c "$j" 2>/dev/null | tail -2 | tr '\n' ' ')"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R6 Accounts against the README (hidden accounts included)"
have_userlists || info "AUTHORIZED_ADMINS / AUTHORIZED_USERS are empty in the config: accounts are listed, not judged"
while IFS=: read -r u _ uid gid _ home shell; do
  h=$(getent shadow "$u" | cut -d: -f2)
  real=0; [[ $shell != */nologin && $shell != */false && $shell != /bin/sync && -n $shell ]] && real=1
  hashset=0; [[ $h == \$* ]] && hashset=1
  (( uid == 0 )) && [[ $u != root ]] && flag 1 "second UID 0 account: $u"
  [[ $u == root ]] && { [[ -z $h ]] && flag 1 "root has an EMPTY password"; continue; }
  (( real || hashset )) || continue
  if have_userlists && ! is_authorized "$u" && ! is_self "$u"; then
    if (( uid < UID_MIN )); then flag 1 "HIDDEN account $u (uid $uid, shell $shell, password $( ((hashset)) && echo set || echo none)) - not in the README"
    else flag 1 "account not in the README: $u (uid $uid)"; fi
  elif (( uid < UID_MIN && uid != 0 )); then flag 2 "system account with a login shell or password: $u (uid $uid, $shell)"; fi
  [[ -z $h ]] && flag 1 "$u has an EMPTY password"
done </etc/passwd
dups=$(cut -d: -f3 /etc/passwd | sort | uniq -d); [[ -n $dups ]] && flag 1 "duplicate UIDs: $dups"

# ---------------------------------------------------------------------------------------------------------------
sec "R7 Privileged groups"
pgroups=(sudo admin wheel adm lpadmin sambashare docker lxd disk shadow root)
for g in $(grep -rhoE '^[[:space:]]*%[a-zA-Z0-9_-]+' /etc/sudoers /etc/sudoers.d 2>/dev/null | tr -d ' %' | sort -u) \
         $(grep -rhoE 'unix-group:[a-zA-Z0-9_-]+' /etc/polkit-1 /usr/share/polkit-1/rules.d 2>/dev/null | cut -d: -f2 | sort -u); do pgroups+=("$g"); done
for g in $(printf '%s\n' "${pgroups[@]}" | sort -u); do
  getent group "$g" >/dev/null || continue
  m=$(getent group "$g" | cut -d: -f4); line "$g: ${m:-(none)}"
  for u in ${m//,/ }; do
    [[ $u == root || $u == syslog ]] && continue
    have_userlists && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && flag 1 "non-administrator $u is in privileged group $g"
  done
done
# Every Defaults line is shown; the ones that weaken sudo are flagged (a password kept for ever, shown as typed,
# environment passed to root). A rule that gives a shell-escape program to everyone or to a group is a root shell.
grep -rnE '^[[:space:]]*Defaults' /etc/sudoers /etc/sudoers.d 2>/dev/null | while IFS= read -r l; do
  line "sudo default: $l"
  grep -Eq 'timestamp_timeout[[:space:]]*=[[:space:]]*-|visiblepw|!env_reset|env_keep.*(LD_|PYTHON|PERL|BASH_ENV|[^A-Z_]ENV[^A-Z_]|RUBY|NODE_|GCONV|SHELLOPTS|BASHOPTS|PS4)|!authenticate|setenv|!use_pty.*!requiretty' <<<"$l" && flag 1 "sudoers weakened default: $l"
done
grep -rnE '^[[:space:]]*(ALL|%[A-Za-z0-9_-]+)[[:space:]].*=.*/(less|more|man|vi|vim|nano|ed|emacs|find|awk|gawk|perl|python[0-9.]*|ruby|lua|php|node|bash|sh|dash|zsh|env|tar|zip|rsync|git|tee|cp|dd|systemctl|journalctl|apt|apt-get|dpkg|pip[0-9.]*|docker|xargs|nmap|gdb|strace|script|openssl|wget|curl|psql|mysql|sqlite3)([[:space:],]|$)' /etc/sudoers /etc/sudoers.d 2>/dev/null |
  grep -vE ':[[:space:]]*%(sudo|admin|wheel)[[:space:]]' | while IFS= read -r l; do flag 1 "sudo gives a shell-escape program to everyone or a group: $l"; done
grep -rnE '^[^#]*(NOPASSWD|!authenticate|ALL[[:space:]]*=[[:space:]]*\(ALL(:ALL)?\)[[:space:]]*ALL)' /etc/sudoers /etc/sudoers.d 2>/dev/null | while IFS= read -r l; do
  case $l in *'%sudo'*ALL*|*'%admin'*ALL*|*'root'*ALL*) grep -q NOPASSWD <<<"$l" && flag 1 "sudoers: $l" ;; *) flag 1 "sudoers: $l" ;; esac
done

# ---------------------------------------------------------------------------------------------------------------
sec "R8 Password ageing per account"
for u in $(awk -F: -v m="$UID_MIN" '$3>=m && $3<60000 {print $1}' /etc/passwd); do
  IFS=: read -r _ h last min max warn inact exp _ < <(getent shadow "$u")
  line "$u: last=$last min=${min:-} max=${max:-} warn=${warn:-} inactive=${inact:-} expire=${exp:-}"
  [[ ${min:-0} == 0 || -z $min ]] && flag 3 "$u has no minimum password age"
done
line "login.defs: $(grep -E '^PASS_(MAX|MIN|WARN)' /etc/login.defs | tr '\n' ' ')"

# ---------------------------------------------------------------------------------------------------------------
sec "R9 Critical-service configs"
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
  grep -Eq '^[[:space:]]*rw(community6?|user)[[:space:]]' "$f" && flag 1 "snmpd: write access (rwcommunity/rwuser) in $f"
  snmp_prog_lines "$f" | while IFS=$'\t' read -r n prog; do is_pkg_file "$prog" || flag 1 "snmpd runs $prog (from no package) for anyone who queries it ($f line $n)"; done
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
    v=$(grep -rhEi "^[[:space:]]*$k[[:space:]]" /etc/apache2/apache2.conf /etc/apache2/conf-enabled /etc/apache2/sites-enabled 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ' ')
    line "apache $k: ${v:-unset}"; [[ ${v,,} == prod\ || ${v,,} == off\  ]] || flag 2 "apache $k = ${v:-unset}"
  done
  grep -rnEi '^[[:space:]]*Options[^#]*\bIndexes\b' /etc/apache2/apache2.conf /etc/apache2/sites-enabled 2>/dev/null | while IFS= read -r l; do flag 2 "apache directory listing: $l"; done
fi
if [[ -f /etc/ssh/sshd_config ]]; then
  sshd -T 2>/dev/null >"$TMPD/sshd-T"
  [[ -s $TMPD/sshd-T ]] || failed "sshd -T printed nothing (config error?): effective SSH settings unknown"
  grep -Ei '^(permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|x11forwarding|strictmodes|maxauthtries|permituserenvironment|hostbasedauthentication|ignorerhosts|allowtcpforwarding|clientaliveinterval|loglevel|protocol|port|allowusers|allowgroups|denyusers|authorizedkeysfile|usepam) ' "$TMPD/sshd-T" | sed 's/^/      sshd: /' | tee -a "$CP_LOG"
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
fi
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
    "$c" --protocol=socket -uroot -N -B -e "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))" 2>/dev/null |
      while IFS= read -r a; do flag 1 "database account ${a:-?}: anonymous or root from other hosts"; done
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
# /etc/hosts: names pinned to public addresses, and any line for a well-known site.
awk '/^[[:space:]]*(#|$)/{next} {ip=$1; n=""; for(i=2;i<=NF && $i !~ /^#/;i++) n=n" "tolower($i)
  if (n ~ /(ubuntu|debian|linuxmint|freebsd|mozilla|google|microsoft|apple|github|uscyberpatriot)\.(com|org|net)( |$)/ && ip !~ /^0\.0\.0\.0$/) print "1\t" $0
  else if (ip !~ /^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$|::1?$|fe80:|fe00::|ff0[0-9]::|f[cd])/ && ip !~ /^172\.(1[6-9]|2[0-9]|3[01])\./) print "2\t" $0}' /etc/hosts 2>/dev/null |
  while IFS=$'\t' read -r pr l; do
    [[ $pr == 2 ]] && hostname -I 2>/dev/null | tr ' ' '\n' | grep -qxF "${l%%[[:space:]]*}" && continue
    flag "$pr" "/etc/hosts sends a name to an outside address: $l"
  done
for f in /etc/php/*/*/php.ini; do [[ -f $f ]] && grep -Ei '^[[:space:]]*(expose_php|display_errors|allow_url_include|allow_url_fopen|disable_functions)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R10 Display manager"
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
sec "R11 Browser profiles (every user)"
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
find /home /root -maxdepth 6 \( -name prefs.js -o -name user.js \) -path '*/.mozilla/*' 2>/dev/null | while read -r f; do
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
sec "R12 Network sysctls per interface"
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
sec "R13 Sensitive file modes"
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
find / -xdev -path "$TMPD" -prune -o -type f -perm -4000 -print 2>/dev/null | while read -r f; do is_pkg_file "$f" || flag 1 "SUID file from no package: $f"; done
for h in /home/*; do [[ -d $h ]] && { m=$(stat -c %a "$h"); (( 8#$m & 8#007 )) && flag 2 "home directory $h is mode $m"; }; done
find / -xdev \( -nouser -o -nogroup \) -not -path '/proc/*' 2>/dev/null | while read -r f; do flag 3 "file with no owner: $f"; done
grep -D skip -rlIiE '(password|passwd|pwd)[[:space:]]*[:=][[:space:]]*[^[:space:]]{4,}' /home /root /srv /var/www /opt 2>/dev/null \
  --exclude-dir=.cache --exclude-dir=.mozilla --exclude-dir=.config --exclude='*.js' --exclude='*.css' --exclude='*.php' | while read -r f; do
  is_protected_path "$f" || flag 2 "file with what looks like a password: $f"
done
[[ -e /etc/ld.so.preload ]] && flag 1 "/etc/ld.so.preload exists: $(cat /etc/ld.so.preload)"
grep -rnE 'LD_PRELOAD|LD_LIBRARY_PATH' /etc/environment /etc/profile /etc/profile.d /etc/bash.bashrc /home/*/.bashrc /home/*/.profile /root/.bashrc 2>/dev/null | while IFS= read -r l; do flag 1 "preload variable: $l"; done
for k in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [[ -s $k ]] && flag 2 "$k holds $(grep -c . "$k") key(s)"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R14 Package sources"
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
  [[ -f $f ]] || continue
  grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  grep -Eq 'snapshot\.debian\.org' "$f" && flag 1 "$f uses a frozen snapshot.debian.org mirror"
  grep -Eqi 'check-valid-until[=: ]*no|trusted[=: ]*yes|allow-insecure' "$f" && flag 1 "$f turns off apt's checks: $(grep -Eoi 'check-valid-until[=: ]*no|trusted[=: ]*yes|allow-insecure[^] ]*' "$f" | sort -u | tr '\n' ' ')"
  grep -Ev '^[[:space:]]*#' "$f" | grep -Eo 'https?://[^ /]+' | sort -u | while read -r m; do
    case $m in *debian.org|*ubuntu.com|*linuxmint.com|*canonical.com|*mozilla*|*google.com|*microsoft.com|*packages.linuxmint.com|*mirror*) ;; *) flag 2 "unofficial package source $m in $f" ;; esac
  done
done
grep -rhE 'APT::Periodic|Unattended-Upgrade' /etc/apt/apt.conf.d/ 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
grep -qE 'security\.debian\.org|-security' /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || flag 1 "no security repository is enabled"

# ---------------------------------------------------------------------------------------------------------------
sec "R15 Polling and management agents (the README may forbid them)"
for p in snmpd snmp nagios-nrpe-server nrpe zabbix-agent zabbix-agent2 munin-node collectd puppet puppet-agent salt-minion chef cfengine3 monit telegraf prometheus-node-exporter netdata glances; do
  pkg_installed "$p" && flag 2 "polling/management agent installed: $p"
done
for s in snmpd nagios-nrpe-server zabbix-agent munin-node collectd puppet salt-minion monit telegraf prometheus-node-exporter netdata; do
  systemctl is-active --quiet "$s" 2>/dev/null && flag 2 "polling/management service running: $s"
done

# ---------------------------------------------------------------------------------------------------------------
sec "R16 Shell start-up files and MOTD scripts"
for f in /etc/profile /etc/bash.bashrc /etc/environment /etc/profile.d/* /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_logout /home/*/.zshrc; do
  [[ -f $f ]] || continue
  # PROMPT_COMMAND in a packaged script (vte-2.91.sh sets it on every system) is stock; an edited packaged file shows
  # up in R2 as an edited config, and a hand-made one keeps the check.
  pc='|PROMPT_COMMAND='; is_pkg_file "$f" && pc=''
  grep -nE "$SUSP|alias (sudo|cd|su|ls)=${pc}|trap .* DEBUG" "$f" | grep -vE "^[0-9]+:[[:space:]]*#|alias ls='ls --color=auto'|^[0-9]+:[[:space:]]*if \[\[ .*PROMPT_COMMAND" | while IFS= read -r l; do flag 1 "$f: $l"; done
  [[ $f == /etc/profile.d/* ]] && ! is_pkg_file "$f" && flag 2 "profile.d script from no package: $f"
done
for f in /etc/update-motd.d/*; do [[ -f $f ]] && ! is_pkg_file "$f" && flag 1 "MOTD script from no package (runs as root at login): $f"; done
# pam_exec anywhere; pam_permit only where it would let an auth through (stock files use it as a no-op filler).
for f in /etc/pam.d/*; do
  grep -nE '^[^#]*pam_exec\.so' "$f" 2>/dev/null | while IFS= read -r l; do flag 1 "$f: $l"; done
  case $(basename "$f") in common-auth|sudo|su|login|sshd|passwd|common-password|lightdm|gdm-password)
    grep -nE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit\.so' "$f" 2>/dev/null | while IFS= read -r l; do flag 1 "$f: $l"; done ;;
  esac
done
for f in /etc/rc.local /etc/init.d/*; do [[ -f $f ]] && ! is_pkg_file "$f" && flag 2 "init script from no package: $f"; done
find /home /root -maxdepth 4 -path '*/.config/autostart/*.desktop' 2>/dev/null | while read -r f; do flag 2 "autostart entry: $f: $(grep -m1 '^Exec' "$f")"; done

# ---------------------------------------------------------------------------------------------------------------
sec "R17 Every file: one pass over the local filesystems (--deep; several minutes)"
if (( ! DEEP )); then skipped "whole-disk pass runs only with --deep"
else
  inv_pkgset >"$TMPD/pkgset"
  [[ -s $TMPD/pkgset ]] || failed "no dpkg file lists read: package ownership unknown"
  inv_find "$TMPD" "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" >"$TMPD/inv"
  if [[ ! -s $TMPD/inv ]]; then failed "find listed no files"
  else
    info "$(wc -l <"$TMPD/inv") files and directories read on: $(findmnt -rn -o TARGET -t ext4,ext3,ext2,xfs,btrfs,f2fs,jfs 2>/dev/null | tr '\n' ' ')"
    inv_classify "$TMPD/pkgset" "$inst" "${MEDIA_KEEP_PATHS[*]}" <"$TMPD/inv" >"$TMPD/inv-find"
    # Content check: media or archives under another name
    if command -v file >/dev/null; then
      awk -F'\t' '$1=="0"{print $2}' "$TMPD/inv-find" | head -3000 | while IFS= read -r f; do
        mt=$(file -b --mime-type "$f" 2>/dev/null)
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
        tr '\n' '\0' | xargs -0 -r getcap 2>/dev/null | inv_caps "$TMPD/pkgset" >>"$TMPD/inv-find"
    else skipped "no getcap (libcap2-bin): file capabilities not checked"; fi
    if command -v getfacl >/dev/null; then
      getfacl -R -s -p /etc /root /home /srv /opt /var/www /usr/local /var/spool /tmp /var/tmp /usr/bin /usr/sbin /boot 2>/dev/null | inv_acls >>"$TMPD/inv-find"
    else skipped "no getfacl (acl): extended ACLs not checked"; fi
    if command -v lsattr >/dev/null; then
      lsattr -R -a /etc /root /home /srv /opt /var/www /usr/local /var/spool /boot /usr/bin /usr/sbin /usr/lib/x86_64-linux-gnu/security 2>/dev/null | inv_attrs >>"$TMPD/inv-find"
    else skipped "no lsattr: immutable/append-only attributes not checked"; fi
    # "@<epoch>" in a finding becomes a date; protected paths (the scoring engine, README items) are left out.
    awk -F'\t' '$1!="0"' "$TMPD/inv-find" | sort -u | while IFS=$'\t' read -r pr txt; do
      p=${txt#*: }; p=${p%% (*}; is_protected_path "$p" && continue
      while [[ $txt =~ @([0-9]{9,11}) ]]; do txt=${txt/@${BASH_REMATCH[1]}/$(date -d @"${BASH_REMATCH[1]}" '+%F %T')}; done
      flag "$pr" "$txt"
    done
    info "$(awk -F'\t' '$1!="0"' "$TMPD/inv-find" | sort -u | wc -l) whole-disk findings"
  fi
fi
[[ -n $SEC_N ]] && printf '%s\t%s\n' "$SEC_N" $(( $(date +%s) - SEC_T )) >>"$TMPD/times"; SEC_N=""

# ---------------------------------------------------------------------------------------------------------------
section "PRIORITISED FINDINGS (P1 likely scored or dangerous, P2 probably, P3 look at it)  - took $(( ($(date +%s) - T0) / 60 )) min"
# Repeats are grouped (inv_group): findings of one kind that occur 4 or more times (P1: 6) show as one line with a
# count and examples. Every finding is in the log above, one line each.
if [[ -f $TMPD/flags ]]; then
  sort -s -t$'\t' -k1,1n "$TMPD/flags" | awk -F'\t' '!seen[$0]++' >"$TMPD/flags-u"
  for pr in 1 2 3; do printf '      P%s: %s\n' "$pr" "$(awk -F'\t' -v p=$pr '$1==p' "$TMPD/flags-u" | wc -l)"; done | tee -a "$CP_LOG"
  inv_group "$TMPD/flags-u" | tee -a "$CP_LOG"
fi
info "section times (seconds):"
awk -F'\t' '{split($1, a, " "); printf "%s%s=%s", (NR>1?"  ":"      "), a[1], $2} END {print ""}' "$TMPD/times" 2>/dev/null | tee -a "$CP_LOG"
if [[ -s $TMPD/failed ]]; then report "sections that FAILED:"; sed 's/^/      /' "$TMPD/failed" | tee -a "$CP_LOG"; else ok "no section failed"; fi
if [[ -s $TMPD/skipped ]]; then info "sections or checks SKIPPED:"; sed 's/^/      /' "$TMPD/skipped" | tee -a "$CP_LOG"; fi
info "full output: $CP_LOG"
line "RECON COMPLETE: all sections ran, $(( ($(date +%s) - T0) / 60 )) min ($(( $(date +%s) - T0 )) s)"
cp_done
