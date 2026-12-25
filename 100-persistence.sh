#!/usr/bin/env bash
# 100-persistence.sh - backdoors and persistence. Catalog: "Cron & persistence / backdoors".
# Auto-fixes one thing only: cron lines that start a netcat listener (the Ubuntu Training 2 backdoor),
# and, after asking, the netcat process itself. Everything else is reported for a human to judge.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "PERSISTENCE" "$@"

SUS='(\bnc(\.traditional|\.openbsd)?[[:space:]]|\bncat\b|\bnetcat\b|\bsocat\b|/dev/tcp/|/dev/udp/|bash -i|sh -i|python[0-9.]* -c|perl -e|base64 (-d|--decode)|(curl|wget) [^|]*\|[[:space:]]*(ba)?sh|mkfifo|chmod \+s|chmod [0-7]*777|msfvenom|meterpreter|backdoor|keylog|LD_PRELOAD)'
# The word has to be nc itself ("wget -nc -l 2" is a mirror job) and the option its own, not a later command's.
NC_CRON='^([^#]*[^[:alnum:]_.#-])?(nc|ncat|netcat|nc\.traditional|nc\.openbsd)([[:space:]][^#;&|]*)?[[:space:]]-[a-zA-Z]*[le]'
owned() { is_pkg_file "$1"; }
# drop_lines -E|-F PATTERN FILE: FILE without the matching lines. When nothing else was in it, a comment is printed: an empty
# result is refused as a failed edit (cron_install, put_back), and the line would stay. Fails when grep itself fails.
drop_lines() {
  local o rc; o=$(grep -v "$1" -- "$2" "$3"; echo "x$?"); rc=${o##*x}; o=${o%x*}
  (( rc < 2 )) || return 1
  if [[ -n ${o//[[:space:]]/} ]]; then printf '%s' "$o"; else echo "# cp scripts removed the only line here (it started a backdoor; copy in the backup folder)"; fi
}
# remove_backdoor pid script cronfile... : the fix the Mint keys give (delete the script, kill it), plus its cron launcher.
remove_backdoor() {
  local pid=$1 script=$2 f t; shift 2
  for f in "$@"; do
    t=$(mktemp) || return 1
    drop_lines -F "$script" "$f" >"$t" && cron_install "$f" "$t"; rm -f "$t"
  done
  backup_file "$script"; rm -f -- "$script"
  kill "$pid" 2>/dev/null; pkill -f -- "$script" 2>/dev/null
  return 0
}

# comment_matching FILE ERE: comment out every active line matching ERE (backup first).
comment_matching() {
  local f=$1 re=$2 t; t=$(mktemp) || return 1
  CP_RE=$re awk '$0 !~ /^[[:space:]]*#/ && $0 ~ ENVIRON["CP_RE"] { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" &&
    { backup_file "$f"; put_back "$t" "$f"; }
}
# Listener / reverse-shell lines in start-up files (rc.local, shell rc files). PERSIST_FIX; scored on practice images.
# LISTEN_RE (lib/common.sh) says what counts as one.
remove_unit() { # unit unit-file [timer-file]
  local u=$1 uf=$2 tf=${3:-}
  [[ -n $tf && -f $tf ]] && { systemctl disable --now "${u%.service}.timer"; backup_file "$tf"; rm -f "$tf"; }
  systemctl disable --now "$u"; backup_file "$uf"; rm -f "$uf"
  rm -f "/etc/systemd/system/multi-user.target.wants/$u" "/etc/systemd/system/timers.target.wants/${u%.service}.timer"
  systemctl daemon-reload; systemctl reset-failed "$u" 2>/dev/null; return 0
}

# ---------- listeners ----------
section "Listening programs that are shells, interpreters or netcat"
found=0
while read -r line; do
  name=$(grep -oP 'users:\(\("\K[^"]+' <<<"$line" | head -1)
  pid=$(grep -oP 'pid=\K[0-9]+' <<<"$line" | head -1)
  addr=$(awk '{print $5}' <<<"$line")
  [[ -n $pid ]] || continue
  case $name in
    nc|ncat|netcat|nc.traditional|nc.openbsd|socat|python*|perl*|ruby*|php*|bash|sh|dash|node|java) ;;
    *) continue ;;
  esac
  exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
  is_protected_path "$exe" && continue
  cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)
  is_protected_path "$cmd" && continue
  found=1
  unit=$(grep -oE '[^/]+\.service' "/proc/$pid/cgroup" 2>/dev/null | head -1)
  report "$name (pid $pid) listens on $addr | command: $cmd| started by: ${unit:-pid $(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null)}"
  # Started by a systemd unit that no package installed (often with a timer of the same name that restarts it):
  # killing the process is not enough. The unit and its timer are stopped, disabled and deleted.
  ufile=""; [[ -n $unit ]] && ufile=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null)
  if [[ -n $ufile && -f $ufile && ${PERSIST_UNIT_FIX,,} != no ]] && ! is_pkg_file "$ufile" && ! is_protected_path "$ufile" && ! is_protected_service "${unit%.service}"; then
    tfile=$(systemctl show -p FragmentPath --value "${unit%.service}.timer" 2>/dev/null)
    if ! is_apply; then would "remove the unit that starts this listener: $ufile ${tfile:+and its timer $tfile}"
    elif forensics_gate "remove unit $unit"; then
      fix "remove backdoor unit $unit (and timer) that starts $name on $addr" remove_unit "$unit" "$ufile" "$tfile"
    fi
    continue
  fi
  case $name in
    nc|ncat|netcat|nc.traditional|nc.openbsd)
      if is_apply && forensics_gate "kill netcat listener pid $pid"; then
        confirm "Kill netcat listener pid $pid ($cmd)?" && fix "kill netcat listener pid $pid on $addr" kill "$pid"
      fi
      owned "$exe" && info "$exe belongs to package $(pkg_owner "$exe") - 60-software.sh offers to purge netcat-traditional" \
                   || info "$exe belongs to no package - after killing it, remove the file by hand: rm $exe" ;;
    *)
       script=$(awk '{for(i=2;i<=NF;i++) if($i ~ /^\//){print $i; exit}}' <<<"$cmd")
       if [[ -n $script ]]; then
         mapfile -t refs < <(grep -D skip -rIl -- "$script" /etc/cron* /var/spool/cron /etc/systemd /etc/rc.local /etc/init.d /etc/profile.d /home/*/.config/autostart 2>/dev/null)
         cronrefs=(); otherrefs=()
         for r in "${refs[@]}"; do case $r in /etc/crontab|/etc/cron.d/*|/var/spool/cron/*) cronrefs+=("$r") ;; *) otherrefs+=("$r") ;; esac; done
         info "$script is launched from: ${refs[*]:-(nothing found)}"
         (( ${#otherrefs[@]} )) && report "also remove the launcher by hand in: ${otherrefs[*]}"
         if is_pkg_file "$script"; then
           info "$script belongs to a package, so it is not removed automatically"
         elif ! is_apply; then
           would "remove this backdoor (asks first): delete $script, kill it, and delete the lines naming it in: ${cronrefs[*]:-no cron file}"
         elif forensics_gate "remove backdoor $script" && confirm "Remove this backdoor? Deletes $script, kills it, and deletes the lines naming it in: ${cronrefs[*]:-no cron file}"; then
           fix "remove backdoor $script (script, process, cron lines)" remove_backdoor "$pid" "$script" "${cronrefs[@]}"
         fi
       fi ;;
  esac
done < <(ss -H -tulnp 2>/dev/null)
(( found )) || ok "no shell, interpreter or netcat is listening"

# ---------- cron ----------
section "Cron"
CRONFILES=(/etc/crontab /etc/anacrontab)
for f in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/*; do [[ -f $f ]] && CRONFILES+=("$f"); done
strip_nc() { local t rc; t=$(mktemp) || return 1; drop_lines -E "$NC_CRON" "$1" >"$t" && cron_install "$1" "$t"; rc=$?; rm -f "$t"; return $rc; }
for f in "${CRONFILES[@]}"; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  if grep -Eq "$NC_CRON" "$f"; then
    grep -En "$NC_CRON" "$f" | sed 's/^/      /' | tee -a "$CP_LOG"
    if ! is_apply; then would "remove the netcat listener line(s) above from $f"
    elif forensics_gate "edit $f"; then fix "remove netcat listener line(s) from $f" strip_nc "$f"; fi
  fi
  while IFS= read -r l; do report "$f: suspicious: $l"; done < <(grep -Ev '^[[:space:]]*#' "$f" | grep -Ev "$NC_CRON" | grep -E "$SUS")
  # A cron line that decodes a blob and pipes it to a shell is a backdoor even when the decoded program is gone.
  if grep -Eqv '^[[:space:]]*#' "$f" && grep -Ev '^[[:space:]]*#' "$f" | grep -Eq 'base64[[:space:]]+(-d|--decode)|base64[[:space:]]+-d[[:space:]]*\|'; then
    if [[ ${PERSIST_FIX,,} == no ]]; then :
    elif ! is_apply; then would "comment out the encoded shell line(s) in $f"
    elif forensics_gate "edit $f"; then fix "comment out the encoded shell line(s) in $f" comment_matching "$f" 'base64[[:space:]]+(-d|--decode)'; fi
  fi
  case $f in
    /var/spool/cron/crontabs/*)
      while IFS= read -r l; do report "crontab of $(basename "$f"): $l"; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") ;;
    /etc/cron.*/*)
      [[ $(basename "$f") == .placeholder ]] || owned "$f" || report "$f belongs to no package - read it" ;;
  esac
done
while IFS= read -r l; do report "/etc/crontab entry (stock Ubuntu has only run-parts lines): $l"; done < <(
  grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=)' /etc/crontab 2>/dev/null | grep -v 'run-parts' | grep -Ev "$NC_CRON")
[[ -n $(ls -A /var/spool/cron/atjobs 2>/dev/null | grep -v '^\.SEQ$') ]] && report "there are queued 'at' jobs: list with atq, read with at -c N"

# ---------- systemd ----------
section "systemd units that belong to no package (report only)"
while IFS= read -r -d '' f; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  owned "$f" && continue
  ex=$(grep -E '^(ExecStart|ExecStartPre|ExecStartPost|OnCalendar|OnBootSec)=' "$f" 2>/dev/null | tr '\n' ' ')
  is_protected_path "$ex" && continue
  case $(basename "$f") in snap*|*.mount) continue ;; esac
  report "$f : $ex"
  # A service from no package whose command starts a listener or a shell on the network (nc -l, socat, /dev/tcp)
  # is removed with its timer, also when nothing listens right now (a timer or the next boot starts it again).
  u=$(basename "$f")
  if [[ $u == *.service && $f == /etc/systemd/system/* ]] && grep -E '^Exec(Start|StartPre|StartPost)=' "$f" | grep -Eq "$LISTEN_RE" &&
     [[ ${PERSIST_UNIT_FIX,,} != no ]] && ! is_protected_service "${u%.service}"; then
    tf=${f%.service}.timer; [[ -f $tf ]] || tf=""
    if ! is_apply; then would "remove $f ${tf:+and its timer $tf}: it starts a network listener or shell"
    elif forensics_gate "remove unit $u"; then fix "remove unit $u${tf:+ and its timer} (starts a network listener or shell)" remove_unit "$u" "$f" "$tf"; fi
  fi
done < <(find /etc/systemd /usr/lib/systemd/system /usr/lib/systemd/user /usr/local/lib/systemd /home/*/.config/systemd /home/*/.local/share/systemd /root/.config/systemd -xdev -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' \) -print0 2>/dev/null)

# A .path unit (systemd.path(5)) from no package starts its service whenever a watched file or folder changes. A
# business's own script (a scan inbox, an import folder) looks just like that, so a service running a program from
# no package is only reported, and both units are removed only when that program is gone or looks like a backdoor:
# it opens a listener or a shell, downloads and runs something, has a hidden name, lives in /tmp, /var/tmp or
# /dev/shm, or others can write to it. A required service, PERSIST_UNIT_FIX=no or a packaged program leaves them.
path_prog_why() { # program ExecStart-line: prints why the program looks like a backdoor, nothing when it does not
  [[ -e $1 ]] || { echo "the program no longer exists"; return; }
  prog_bad_why "$1" "$2"
}
# path_exec_prog UNIT-FILE: the program of the first ExecStart= line (prefix characters -@:+! dropped, a quoted path
# unquoted). Prints nothing and returns 1 when the path cannot be read safely: an unclosed quote or a % specifier.
path_exec_prog() {
  local v q
  v=$(awk '/^[ \t]*ExecStart[ \t]*=/ { v=$0; sub(/^[^=]*=[ \t]*/, "", v); sub(/^[-@:+!]+/, "", v); print v; exit }' "$1")
  [[ -n $v ]] || return 1
  case $v in
    \"*|\'*) q=${v:0:1}; v=${v:1}; [[ $v == *"$q"* ]] || return 1; v=${v%%"$q"*} ;;
    *) v=${v%%[[:space:]]*} ;;
  esac
  [[ $v == *%* ]] && return 1
  printf '%s\n' "$v"
}
path_unit_remove() { # path-unit-file service-unit-file
  local pu svc; pu=$(basename "$1"); svc=$(basename "$2")
  systemctl disable --now "$pu" 2>/dev/null; systemctl stop "$svc" 2>/dev/null
  backup_file "$1"; backup_file "$2"; rm -f "$1" "$2" "/etc/systemd/system/paths.target.wants/$pu" "/etc/systemd/system/multi-user.target.wants/$pu"
  systemctl daemon-reload 2>/dev/null; return 0
}
for f in /etc/systemd/system/*.path; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  su=$(awk -F= '/^[ \t]*Unit[ \t]*=/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v; exit }' "$f"); [[ -n $su ]] || su=$(basename "${f%.path}").service
  sf=/etc/systemd/system/$su; [[ -f $sf ]] || continue
  owned "$sf" && continue; is_protected_path "$sf" && continue
  is_protected_service "${su%.service}" && continue
  if ! prog=$(path_exec_prog "$sf"); then
    grep -Eq '^[[:space:]]*ExecStart[[:space:]]*=' "$sf" && report "$f starts $su on file changes; its ExecStart line cannot be read safely (quote or % specifier) - read it; the units stay"
    continue
  fi
  [[ $prog == */* ]] || prog=$(command -v "$prog" 2>/dev/null) || continue
  is_protected_path "$prog" && continue
  [[ -e $prog ]] && owned "$prog" && continue
  report "$f starts $su on file changes, which runs $prog (from no package)"
  why=$(path_prog_why "$prog" "$(grep -E '^[[:space:]]*ExecStart[[:space:]]*=' "$sf")")
  [[ -n $why ]] || { info "$prog may be the business's own script - read it; the units stay"; continue; }
  [[ ${PERSIST_UNIT_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f and $sf (a file change starts $prog: $why)"
  elif forensics_gate "remove $f and $su"; then fix "remove path unit $(basename "$f") and $su (a file change starts $prog: $why)" path_unit_remove "$f" "$sf"; fi
done

# ---------- boot and login scripts ----------
section "rc.local, init scripts, autostart (report only)"
if [[ -f /etc/rc.local ]]; then
  while IFS= read -r l; do report "/etc/rc.local runs: $l"; done < <(grep -Ev '^[[:space:]]*(#|$|exit 0)' /etc/rc.local)
  if grep -Eq "$LISTEN_RE" /etc/rc.local && [[ ${PERSIST_FIX,,} != no ]]; then
    if ! is_apply; then would "comment out the listener/shell lines in /etc/rc.local"
    elif forensics_gate "edit /etc/rc.local"; then fix "comment out the listener/shell lines in /etc/rc.local" comment_matching /etc/rc.local "$LISTEN_RE"; fi
  fi
fi
for f in /etc/init.d/* /etc/xdg/autostart/* /etc/profile.d/* /etc/update-motd.d/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  case $f in /etc/profile.d/debuginfod.*) continue ;; esac   # generated when libdebuginfod is installed
  owned "$f" || report "$f belongs to no package - read it"
done
for f in /home/*/.config/autostart/* /root/.config/autostart/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  grep -qi 'cyberpatriot\|ccs\|bluefire' "$f" 2>/dev/null && continue
  report "user autostart entry $f : $(grep -m1 '^Exec=' "$f" 2>/dev/null)"
done

# Lines that switch shell history off (HISTFILE=/dev/null or empty, HISTSIZE/HISTFILESIZE 0, unset HISTFILE,
# set +o history): commands typed afterwards leave no trace (CIS 5.4.5 keeps history; MITRE T1070.003).
HISTOFF_RE='^[[:space:]]*((export|readonly|declare[[:space:]]+-[a-zA-Z]+)[[:space:]]+)?(HISTFILE=(/dev/null|""|'"''"')?([[:space:];]|$)|HIST(FILE)?SIZE=["'"'"']?0["'"'"']?([[:space:];]|$))|^[[:space:]]*unset[[:space:]]+(-v[[:space:]]+)?HIST(FILE|SIZE)|^[[:space:]]*set[[:space:]]+\+o[[:space:]]+history'
# A PROMPT_COMMAND or DEBUG trap runs before every prompt or command; one that hands the shell's history or command
# line to a network program (curl, wget, nc, socat, ssh, logger -n, /dev/tcp) sends what users type off the machine
# (MITRE T1056 / T1041).
EXFIL_RE='^[[:space:]]*((export[[:space:]]+)?PROMPT_COMMAND=|trap[[:space:]]).*((^|[^A-Za-z0-9_.-])(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|telnet)([^A-Za-z0-9_.-]|$)|logger[[:space:]].*-(n|-server)|/dev/(tcp|udp)/)'
section "Shell start-up files (report only, except listeners, hijacks, history switched off and typed-command senders)"
RC=(/etc/profile /etc/bash.bashrc /etc/environment /etc/bash.bash_logout /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_login /root/.bash_logout)
for f in /etc/profile.d/* /etc/skel/.[!.]* /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_login /home/*/.bash_logout /home/*/.bash_aliases /home/*/.zshrc; do [[ -f $f ]] && RC+=("$f"); done
for f in "${RC[@]}"; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do report "$f: $l"; done < <(grep -En "$SUS" "$f" | grep -Ev '^[0-9]+:[[:space:]]*#')
  while IFS= read -r l; do report "$f: alias replaces a core command: $l"; done < <(
    grep -En '^[[:space:]]*alias[[:space:]]+(sudo|su|ssh|passwd|cd|cat|ps|ss|netstat|who|w|id|apt|apt-get|systemctl|ufw|nano|vi|vim|rm|find)=' "$f")
  while IFS= read -r l; do report "$f: PATH starts somewhere unusual: $l"; done < <(grep -En '^[[:space:]]*(export[[:space:]]+)?PATH=["'\'']?(/tmp|/var/tmp|/dev/shm|\.[:/])' "$f")
  [[ ${PERSIST_FIX,,} == no ]] && continue
  is_protected_path "$f" && continue
  HIJACK_RE='^[[:space:]]*alias[[:space:]]+(sudo|su|passwd|ssh)=|^[[:space:]]*(export[[:space:]]+)?PATH=["'"'"']?(/tmp|/var/tmp|/dev/shm|/[^:$]*/\.[^/:]+)|^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH)=["'"'"']?(/tmp|/var/tmp|/dev/shm|/[^:$]*/\.[^/:]+)'
  # A profile.d script from no package that hijacks sudo/su or puts a temp/hidden directory first in PATH:
  # removed whole (a copy is kept in the backup folder). Elsewhere only the offending lines are commented out.
  if [[ $f == /etc/profile.d/* ]] && ! owned "$f" && grep -Eq "$HIJACK_RE" "$f"; then
    if ! is_apply; then would "remove $f (from no package; hijacks sudo/su or PATH)"
    elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove $f (from no package; hijacks sudo/su or PATH; copy in the backup folder)" rm -f -- "$f"; fi
    continue
  fi
  if grep -Eq "$LISTEN_RE|$HIJACK_RE|$HISTOFF_RE|$EXFIL_RE" "$f"; then
    if ! is_apply; then would "$f: comment out listener / sudo-alias / PATH-hijack / history-off / command-sender lines"
    elif forensics_gate "edit $f"; then fix "$f: comment out listener / sudo-alias / PATH-hijack / history-off / command-sender lines" comment_matching "$f" "$LISTEN_RE|$HIJACK_RE|$HISTOFF_RE|$EXFIL_RE"; fi
  fi
done

# A shell function named sudo, su, passwd or ssh runs instead of the program and can keep the password typed into it.
func_off() {
  local t; t=$(mktemp) || return 1; func_stream "$1" >"$t" || { rm -f "$t"; return 1; }
  if ! bash -n "$t" 2>/dev/null && bash -n "$1" 2>/dev/null; then rm -f "$t"; echo "the edited $1 does not parse; left unchanged"; return 1; fi
  backup_file "$1"; put_back "$t" "$1"
}
for f in "${RC[@]}"; do
  [[ -f $f && $f != /etc/environment ]] && ! is_protected_path "$f" || continue
  o=$(func_stream "$f" open | head -2 | tr '\n' ' '); [[ -n $o ]] && report "$f has a function named like sudo, su, passwd or ssh whose end cannot be found - read it: line $o"
  [[ -n $(func_stream "$f" | diff - "$f") ]] || continue
  l=$(func_stream "$f" | diff - "$f" | sed -n 's/^> //p' | head -2 | tr '\n' ' ')
  report "$f replaces sudo, su, passwd or ssh with a shell function: $l"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out that function"
  elif forensics_gate "edit $f"; then fix "$f: comment out the function that stands in for sudo, su, passwd or ssh" func_off "$f"; fi
done

section "Netcat listeners still running after the cron clean-up"
left=0
while read -r line; do
  name=$(grep -oP 'users:\(\("\K[^"]+' <<<"$line" | head -1); pid=$(grep -oP 'pid=\K[0-9]+' <<<"$line" | head -1)
  case $name in nc|ncat|netcat|nc.traditional|nc.openbsd) ;; *) continue ;; esac
  [[ -n $pid ]] || continue
  left=1
  cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)
  if ! is_apply; then would "kill netcat listener pid $pid ($cmd) - asks first"
  elif forensics_gate "kill netcat listener pid $pid" && confirm "Kill netcat listener pid $pid ($cmd)?"; then fix "kill netcat listener pid $pid" kill "$pid"; fi
done < <(ss -H -tulnp 2>/dev/null)
(( left )) || ok "no netcat listener is running"

section "Programs run from system hooks"
# Practice images hid persistence where the cron/unit checks above do not look: a systemd generator, a udev RUN rule,
# an APT Post-Invoke hook, a drop-in adding ExecStartPre to a stock unit, an anacron job, and an ld.so.conf.d entry
# pointing at a data directory. Each runs a program no package installed. Option HOOK_FIX: lines are commented out
# (or the file removed when it is from no package and holds nothing else); backups first; waits for FORENSICS_DONE.
progs_in() { grep -oE '(^|[[:space:]"=+(;!-])/[A-Za-z0-9._/-]+' <<<"$1" | sed -E 's/^[[:space:]"=+(;!-]//' | sort -u; }   # "!" : vim's :!cmd
# A missing path still counts when it sits where a package would not leave a hole
# (/usr/local, a hidden name, a home or temp directory). Stock start-up files name
# optional docs under /usr/share that may simply be uninstalled.
missing_prog() {
  local p=$1
  [[ -e $p ]] && return 1
  case $p in
    /usr/local/*|/opt/*|/tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*|/srv/*) return 0 ;;
  esac
  [[ $(basename "$p") == .* ]] && return 0
  return 1
}
unowned_prog() { # line -> first absolute path in it that is not from a package
  # A file that is not executable and looks like data (a pid file read with cat, a log, a lock, a socket: in /run,
  # /var/run, /var/log, /var/lib, /var/cache, /var/spool or named *.pid/*.lock/*.log/*.sock/*.state) is not a program
  # unless a shell or interpreter runs it ("sh FILE", "python3 FILE", ". FILE"). With ETC_TEXT=1 the same holds for /etc.
  local p q; while read -r p; do
    [[ -n $p ]] || continue
    if [[ -f $p ]]; then
      owned "$p" && continue
      if [[ ! -x $p ]] && [[ $p == /run/* || $p == /var/run/* || $p == /var/log/* || $p == /var/lib/* || $p == /var/cache/* || $p == /var/spool/* || ( ${ETC_TEXT:-0} == 1 && $p == /etc/* ) || $p =~ \.(pid|lock|log|sock|state)$ ]]; then
        q=$(sed 's/[][\.*^$/+?(){}|]/\\&/g' <<<"$p")
        grep -Eq "(^|[[:space:];&|(=/\`])(sh|bash|dash|zsh|ksh|busybox sh|python[0-9.]*|perl|ruby|php|node|lua[0-9.]*|source|\.)[[:space:]]+(-[A-Za-z]+[[:space:]]+)*$q([[:space:];&|)]|$)" <<<"$1" || continue
      fi
      echo "$p"; return 0
    elif missing_prog "$p"; then echo "$p"; return 0
    fi
  done < <(progs_in "$1"); return 1
}
# exec_unowned LINE: the same for an Exec...= line of a systemd unit. There the first word is the program and the rest are its
# arguments: a settings, log or data file that a packaged program is given ("ocserv --config /etc/ocserv/site.conf") is
# no program. An argument counts when it can be run itself ("timeout 5 /opt/x") or when the first word is a shell, an
# interpreter or a program that starts another one.
exec_unowned() {
  local v=${1#*=} w a; while [[ $v == [[:space:]@:+!-]* ]]; do v=${v:1}; done
  w=${v%%[[:space:]]*}; w=${w//[\"\']/}
  case ${w##*/} in
    sh|bash|dash|zsh|ksh|busybox|python*|perl*|ruby*|php*|node|nodejs|lua*|env|nohup|setsid|nice|ionice|timeout|sudo|su|runuser|setpriv|chrt|taskset|stdbuf|systemd-run|xargs|script|unshare|nsenter|flock)
      ETC_TEXT=1 unowned_prog "$1"; return ;;
  esac
  if [[ $w == /* ]]; then
    if [[ -e $w ]]; then owned "$w" || { echo "$w"; return 0; }
    elif missing_prog "$w"; then echo "$w"; return 0; fi
  fi
  while read -r a; do [[ -n $a && $a != "$w" && -f $a && -x $a ]] && ! owned "$a" && { echo "$a"; return 0; }; done < <(progs_in "$v")
  return 1
}
hook_comment() { # file ERE-for-lines [function that names the program]
  local f=$1 re=$2 who=${3:-unowned_prog} t; t=$(mktemp) || return 1; backup_file "$f"
  while IFS= read -r l; do
    if [[ $l =~ $re ]] && [[ ! $l =~ ^[[:space:]]*# ]] && "$who" "$l" >/dev/null; then echo "# disabled by cp scripts: $l"; else echo "$l"; fi
  done <"$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
}
hook_remove() { remove_kept "$1"; }
tmpfiles_suid_off() { safe_sed "$1" true 's/^([[:space:]]*[zZmMfFwd][+!-]*[[:space:]]+\/[^[:space:]]+[[:space:]]+0?[2-7][0-7]{3}([[:space:]].*)?)$/# disabled by cp scripts (set-UID\/set-GID mode): \1/'; }
ld_remove() { backup_file "$1"; rm -f -- "$1"; ldconfig; }
HOOKS_CHANGED=0
# startup_progs FILE: programs from no package, in a system folder, that active lines of a shell start-up file run.
startup_progs() {
  local l p seen=" "
  while IFS= read -r l; do
    [[ $l =~ ^[[:space:]]*# ]] && continue
    p=$(unowned_prog "$l") || continue
    case $p in /home/*|/root/*) continue ;; esac
    [[ $seen == *" $p "* ]] || { seen+="$p "; echo "$p"; }
  done < <(grep -E '(^|[[:space:]"(;&|=])/(usr/local|opt|srv|var|tmp|dev/shm|etc|usr/lib|usr/share)/' "$1")
}
startup_progs_re() { printf '%s\n' "$@" | sed 's/[][\.*^$/+?(){}|]/\\&/g' | paste -sd'|'; }   # paths -> one ERE
hook_case() { # label file ERE
  local label=$1 f=$2 re=$3 hits=() l p who=unowned_prog main=0 keep=0 svc
  [[ $label == "systemd drop-in" ]] && who=exec_unowned
  while IFS= read -r l; do
    [[ $l =~ ^[[:space:]]*# ]] && continue
    p=$("$who" "$l") || { [[ $l =~ =[[:space:]]*$ ]] || keep=1; continue; }   # another command in the same file stays
    hits+=("$p"); [[ $who == exec_unowned && $l =~ ^[[:space:]]*ExecStart[[:space:]]*= ]] && main=1
  done < <(grep -E "$re" "$f" 2>/dev/null)
  (( ${#hits[@]} )) || return 0
  report "$label $f runs a program from no package: ${hits[*]}"
  [[ ${HOOK_FIX,,} == no ]] && return 0
  # the command of a required service itself: without it the service is another one, or none
  svc=$(basename "$(dirname "$f")"); svc=${svc%.d}
  if (( main )) && { is_protected_service "$svc" || is_protected_service "${svc%.service}"; }; then
    report "$f sets the command of the required service ${svc%.service}: left; check ${hits[*]} by hand"; return 0
  fi
  if ! is_apply; then would "$label $f: disable it (runs ${hits[*]})"; return 0; fi
  forensics_gate "disable $f" || return 0
  local other; other=$(grep -Ev '^[[:space:]]*(#|$|\[)' "$f" | grep -Evc "$re")
  if ! owned "$f" && (( other == 0 && keep == 0 )); then fix "$label: remove $f (from no package; runs ${hits[*]}; copy in the backup folder)" hook_remove "$f"
  else fix "$label: comment out the lines of $f that run ${hits[*]}" hook_comment "$f" "$re" "$who"
    # "ExecStart=" alone clears the unit's own command: with the line after it gone, the service would have none
    if (( main )) && is_apply && ! grep -Eq '^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*[^[:space:]]' "$f"; then
      safe_sed "$f" true 's/^([[:space:]]*ExecStart[[:space:]]*=[[:space:]]*)$/# disabled by cp scripts: \1/'; fi
  fi
  HOOKS_CHANGED=1
}
for d in /etc/systemd/system-generators /etc/systemd/user-generators /usr/local/lib/systemd/system-generators /run/systemd/system-generators; do
  for f in "$d"/*; do
    [[ -f $f ]] || continue; is_pkg_file "$f" && continue
    report "systemd generator from no package (runs as root at every boot and daemon-reload): $f"
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove systemd generator $f"
    elif forensics_gate "remove $f"; then fix "remove systemd generator $f (copy in the backup folder)" hook_remove "$f"; HOOKS_CHANGED=1; fi
  done
done
# Shell start-up files (the list RC from the section above) that start a program from no package.
for f in "${RC[@]}"; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  # A line that starts a program no package installed, kept in a system folder (/usr/local, /opt, /var, /tmp...):
  # every login (or logout, for .bash_logout) runs it. Programs inside a home folder are the user's own and stay.
  mapfile -t sp < <(startup_progs "$f")
  if (( ${#sp[@]} )); then
    re=$(startup_progs_re "${sp[@]}")
    report "$f starts a program from no package: ${sp[*]}"
    if [[ ${HOOK_FIX,,} == no ]]; then :
    elif ! is_apply; then would "$f: comment out the lines that start ${sp[*]}"
    elif forensics_gate "edit $f"; then fix "$f: comment out the lines that start ${sp[*]} (from no package)" comment_matching "$f" "$re"; fi
  fi
done
for f in /etc/udev/rules.d/*.rules; do [[ -f $f ]] && hook_case "udev rule" "$f" '(RUN|PROGRAM|IMPORT\{program\})[[:space:]]*\+?='; done
for f in /etc/apt/apt.conf.d/*; do [[ -f $f ]] && hook_case "APT hook" "$f" '(Pre|Post)-Invoke|Post-Invoke-Success|Pre-Install-Pkgs'; done
# dpkg.cfg(.d) "pre-invoke=" / "post-invoke=" lines run a command around every package operation, as root.
for f in /etc/dpkg/dpkg.cfg /etc/dpkg/dpkg.cfg.d/*; do [[ -f $f ]] && hook_case "dpkg hook" "$f" '^[[:space:]]*(pre|post)-invoke[[:space:]]*='; done
for f in /etc/systemd/system/*.d/*.conf /etc/systemd/system/*.service /etc/systemd/system/*.timer; do
  [[ -f $f ]] && [[ $f == */*.d/* ]] && hook_case "systemd drop-in" "$f" '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*='
done
[[ -f /etc/anacrontab ]] && hook_case "anacron job" /etc/anacrontab '^[[:space:]]*[0-9@]'
for f in /etc/ld.so.conf.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue
  bad=$(grep -Ev '^[[:space:]]*(#|$|include)' "$f" | grep -E '^[[:space:]]*/(var|tmp|home|srv|opt|dev/shm|run|root|mnt|media)(/|$)' | tr '\n' ' ')
  [[ -n $bad ]] || continue
  report "$f (from no package) adds a library search path in a data/temp directory: $bad"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f and run ldconfig"
  elif forensics_gate "remove $f"; then fix "remove $f (library path $bad; copy in the backup folder) and run ldconfig" ld_remove "$f"; fi
done
# message-of-the-day scripts run as root at every SSH and console sign-in.
for f in /etc/update-motd.d/*; do [[ -f $f ]] && ! owned "$f" && hook_case "motd script" "$f" '.'; done
# profile.d scripts run for every login shell: one from no package that starts a program from no package is a way
# back in at each login (the lines are commented out; the rest of the file is kept).
for f in /etc/profile.d/*; do [[ -f $f ]] && ! owned "$f" && hook_case "profile.d script" "$f" '/'; done
# The display manager runs these as root at every desktop login or logout (LightDM *-script keys, GDM's script folders).
for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
  [[ -f $f ]] && hook_case "LightDM login script" "$f" '^[[:space:]]*(session-setup|session-cleanup|greeter-setup|display-setup|display-stopped)-script[[:space:]]*='
done
for f in /etc/gdm3/Init/* /etc/gdm3/PreSession/* /etc/gdm3/PostLogin/* /etc/gdm3/PostSession/* \
         /etc/gdm/Init/* /etc/gdm/PreSession/* /etc/gdm/PostLogin/* /etc/gdm/PostSession/*; do  # Init runs as root when the login screen starts
  [[ -f $f ]] && hook_case "GDM login script" "$f" '.'
done
# run-parts folders run every script in them as root; bash completion files are sourced by every interactive shell.
# One from no package that starts a program from no package loses those lines (or the whole file when that is all it does).
for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [[ -f $f && $(basename "$f") != .placeholder ]] && ! owned "$f" && hook_case "run-parts cron script" "$f" '/'
done
for f in /etc/bash_completion.d/* /usr/share/bash-completion/completions/* /usr/local/share/bash-completion/completions/*; do
  [[ -f $f ]] && ! owned "$f" && hook_case "bash completion file" "$f" '/'
done
# /etc/default files are sourced as root by a service's init script or unit (EnvironmentFile reads only VAR=value,
# an init script runs every line): a line that starts a program, or a value filled by running one, runs it at every
# start of the service. Plain VAR=value settings never match.
for f in /etc/default/*; do
  [[ -f $f ]] && hook_case "/etc/default file" "$f" '^[[:space:]]*(/|(exec|nohup|setsid|sh|bash|dash)[[:space:]])|\$\(|`'
done
# Drop-in directories a boot, network, sleep or login event runs. Stock files belong to a package.
# A file from no package is the plant: removed (copy kept in the backup folder). Option HOOK_FIX.
# /etc/logrotate.d and /etc/rsyslog.d are settings folders, not script folders: a site's own log setup lives there,
# so their files are never removed; only the lines that run a program from no package are commented out (below, and
# the rsyslog program actions in 50-services.sh).
for f in /etc/networkd-dispatcher/*/* /etc/network/if-up.d/* /etc/network/if-down.d/* /etc/network/if-pre-up.d/* /etc/network/if-post-down.d/* \
         /etc/NetworkManager/dispatcher.d/* /etc/dhcp/dhclient-exit-hooks.d/* /etc/dhcp/dhclient-enter-hooks.d/* \
         /lib/systemd/system-sleep/* /usr/lib/systemd/system-sleep/* /lib/systemd/system-shutdown/* /usr/lib/systemd/system-shutdown/* \
         /etc/pm/sleep.d/* /usr/lib/pm-utils/sleep.d/* /etc/ssh/sshrc \
         /etc/X11/Xsession.d/* /etc/X11/xinit/xinitrc.d/* /etc/lightdm/lightdm.conf.d/*.sh; do
  [[ -f $f ]] || continue
  owned "$f" && continue
  is_protected_path "$f" && continue
  if is_ucf_file "$f"; then # stock file written at install time: never removed (without 50-default.conf Ubuntu logs nothing)
    ucf_unchanged "$f" || report "stock config changed from the package's version: $f - read it"
    continue
  fi
  report "hook script from no package (runs on a boot, network, sleep, log or login event): $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove hook script $f"
  elif forensics_gate "remove $f"; then fix "remove hook script $f (from no package; copy in the backup folder)" hook_remove "$f"; HOOKS_CHANGED=1; fi
done
# logrotate runs the commands between postrotate/prerotate/firstaction/lastaction and endscript as root after each
# rotation. A command there that runs a program from no package is commented out; the file and its log entries stay.
# Option HOOK_FIX.
lr_cmds() { awk '/^[ \t]*(postrotate|prerotate|firstaction|lastaction|preremove)[ \t]*$/ {s=1; next} /^[ \t]*endscript[ \t]*$/ {s=0; next} s && !/^[ \t]*#/ {print NR ":" $0}' "$1"; }
lr_comment() { # file line-numbers...
  local f=$1; shift; backup_file "$f"; local n; for n in "$@"; do sed -i "${n}s/^/# disabled by cp scripts (runs a program from no package): /" "$f"; done
}
for f in /etc/logrotate.conf /etc/logrotate.d/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  lns=(); bad=()
  while IFS=: read -r n l; do p=$(unowned_prog "$l") && { lns+=("$n"); bad+=("$p"); }; done < <(lr_cmds "$f")
  (( ${#lns[@]} )) || continue
  report "logrotate script in $f runs a program from no package: ${bad[*]}"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "comment out line(s) ${lns[*]} of $f"
  elif forensics_gate "edit $f"; then fix "$f: comment out the rotate script line(s) that run ${bad[*]}" lr_comment "$f" "${lns[@]}"; HOOKS_CHANGED=1; fi
done
# apcupsd's apccontrol runs /etc/apcupsd/<event> as root at every power event (onbattery, mainsback, doshutdown...).
# A line in one of those scripts that runs a program from no package is commented out; the script stays. HOOK_FIX. An
# event script in another language (Python, Perl) is only reported: nothing here can tell whether it still runs.
for f in /etc/apcupsd/*; do
  [[ -f $f && -x $f ]] || continue
  [[ ${f##*/} == apccontrol ]] && continue
  is_protected_path "$f" && continue
  lns=(); bad=()
  # a message or address file in /etc that a line only reads ("wall FILE", "cat FILE") is no program
  while IFS=: read -r n l; do p=$(ETC_TEXT=1 unowned_prog "$l") && { lns+=("$n"); bad+=("$p"); }; done < <(awk '!/^[ \t]*#/ && NF {print NR ":" $0}' "$f" </dev/null)
  (( ${#lns[@]} )) || continue
  report "apcupsd event script $f runs a program from no package: ${bad[*]}"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if [[ $(head -1 "$f") == '#!'* && ! $(head -1 "$f") =~ ^#!.*[/[:space:]](ba|da|k|z)?sh([[:space:]]|$) ]]; then
    report "$f is no shell script - left; edit it by hand"; continue
  fi
  # An "if" or a loop over several lines falls apart when only some of them go: the result is checked first.
  sh=bash; [[ $(head -1 "$f") =~ ^#!.*/(sh|dash)([[:space:]]|$) ]] && sh=sh
  if "$sh" -n "$f" 2>/dev/null && ! "$sh" -n <(awk -v L=" ${lns[*]} " 'index(L, " " NR " ") { print "#"; next } { print }' "$f") 2>/dev/null; then
    report "$f: without line(s) ${lns[*]} the script would no longer run (an if or a loop over several lines) - left; edit it by hand"; continue
  fi
  if ! is_apply; then would "comment out line(s) ${lns[*]} of $f"
  elif forensics_gate "edit $f"; then fix "$f: comment out the event script line(s) that run ${bad[*]}" lr_comment "$f" "${lns[@]}"; HOOKS_CHANGED=1; fi
done
# Python .pth files run their "import" lines at every interpreter start (root's included). One from no package that
# runs a program or code is removed (copy in the backup folder). Option HOOK_FIX.
for f in /usr/lib/python3/dist-packages/*.pth /usr/local/lib/python3*/dist-packages/*.pth /usr/lib/python3*/site-packages/*.pth \
         /usr/local/lib/python3*/site-packages/*.pth /home/*/.local/lib/python3*/site-packages/*.pth /root/.local/lib/python3*/site-packages/*.pth; do
  [[ -f $f ]] || continue
  owned "$f" && continue
  is_protected_path "$f" && continue
  pth_runs_code "$f" || continue
  report "Python .pth file from no package runs code at every python start: $f: $(grep -E '^[[:space:]]*import' "$f" | head -1 | cut -c1-120)"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"
  elif forensics_gate "remove $f"; then fix "remove Python start-up hook $f (from no package; copy in the backup folder)" hook_remove "$f"; fi
done
for f in /etc/modprobe.d/*.conf; do [[ -f $f ]] && hook_case "modprobe command" "$f" '^[[:space:]]*(install|remove)[[:space:]]'; done
# Kernel package hooks (run as root at every kernel install or removal) and initramfs-tools hooks and scripts (run at
# every initramfs build, so at every kernel update): a hook from no package that runs a program from no package.
for f in /etc/kernel/postinst.d/* /etc/kernel/preinst.d/* /etc/kernel/postrm.d/* /etc/kernel/prerm.d/* \
         /etc/kernel/install.d/* /etc/initramfs-tools/hooks/* /etc/initramfs-tools/scripts/*/* /etc/initramfs-tools/scripts/*; do
  [[ -f $f ]] && ! owned "$f" && hook_case "kernel/initramfs hook" "$f" '/'
done
# vim runs ":!cmd", system() and autocmd lines of the system vimrc files for every user, root through sudo included.
for f in /etc/vim/vimrc /etc/vim/vimrc.local /etc/vim/vimrc.tiny /etc/vimrc /usr/share/vim/vimrc /etc/xdg/nvim/sysinit.vim; do
  [[ -f $f ]] && hook_case "vim start-up command" "$f" '(^|[[:space:]|])(silent!?[[:space:]]*)?!|system[[:space:]]*\(|systemlist[[:space:]]*\(|job_start|jobstart|call[[:space:]]+term_start'
done
# environment.d sets the environment of every systemd user session, desktop logins included: a PROMPT_COMMAND there
# runs at every shell prompt of that session. A prompt is a shell's own business, so the line is commented out in any
# environment.d file (system, vendor or a user's own) and in /etc/environment.
for f in /etc/environment /etc/environment.d/*.conf /usr/lib/environment.d/*.conf /usr/local/lib/environment.d/*.conf \
         /home/*/.config/environment.d/*.conf /root/.config/environment.d/*.conf; do
  [[ -f $f ]] || continue
  grep -Eq '^[[:space:]]*(export[[:space:]]+)?PROMPT_COMMAND=' "$f" || continue
  report "$f sets PROMPT_COMMAND (runs at every shell prompt): $(grep -E '^[[:space:]]*(export[[:space:]]+)?PROMPT_COMMAND=' "$f" | head -1)"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out PROMPT_COMMAND"
  elif forensics_gate "edit $f"; then fix "$f: comment out PROMPT_COMMAND" comment_matching "$f" '^[[:space:]]*(export[[:space:]]+)?PROMPT_COMMAND='; fi
done
# git runs core.fsmonitor as a program at nearly every command when it names one ("true" means git's own daemon), and
# core.sshCommand in place of ssh. System and per-user git config: an fsmonitor program is commented out, an
# sshCommand only when its program is from no package.
FSMON_PROG_RE='^[[:space:]]*[Ff][Ss][Mm][Oo][Nn][Ii][Tt][Oo][Rr][[:space:]]*=[[:space:]]*(["'"'"']|[^[:space:]]*[/.]|[^[:space:]]+[[:space:]]+[^[:space:]#;])'
for f in /etc/gitconfig /home/*/.gitconfig /home/*/.config/git/config /root/.gitconfig /root/.config/git/config; do
  [[ -f $f ]] || continue
  if grep -Eq "$FSMON_PROG_RE" "$f"; then
    report "$f: core.fsmonitor runs a program at every git command: $(grep -Ei '^[[:space:]]*fsmonitor[[:space:]]*=' "$f" | head -1)"
    if [[ ${HOOK_FIX,,} != no ]]; then
      if ! is_apply; then would "$f: comment out core.fsmonitor"
      elif forensics_gate "edit $f"; then fix "$f: comment out core.fsmonitor" comment_matching "$f" "$FSMON_PROG_RE"; fi
    fi
  fi
  hook_case "git sshCommand" "$f" '^[[:space:]]*[Ss][Ss][Hh][Cc][Oo][Mm][Mm][Aa][Nn][Dd][[:space:]]*='
done
# LD_PRELOAD / LD_LIBRARY_PATH that names a file from no package. A temp or hidden directory is already
# commented with the shell-startup hijacks above; this catches the same variable pointed at any other unpackaged file.
for f in /etc/profile /etc/bash.bashrc /etc/environment /etc/bash.bash_logout /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_login /root/.bash_logout \
         /etc/profile.d/* /etc/skel/.[!.]* /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_login /home/*/.bash_logout /home/*/.bash_aliases /home/*/.zshrc; do
  [[ -f $f ]] && hook_case "loader variable" "$f" '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH)='
done
# PAM's environment files (pam_env: /etc/security/pam_env.conf, /etc/environment, ~/.pam_environment) set variables
# for every login, before any shell runs. A stock system sets no loader variable there, so an LD_PRELOAD or
# LD_LIBRARY_PATH line makes every program of every login load libraries from that place first: commented out
# whatever it points at (HOOK_FIX). pam_env.conf writes them as "LD_PRELOAD DEFAULT=..." or "LD_PRELOAD=...".
ldenv_comment() { safe_sed "$1" true 's/^([[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)([[:space:]=]).*)$/# disabled by cp scripts (loader variable for every login): \1/'; }
for f in /etc/security/pam_env.conf /etc/environment /home/*/.pam_environment /root/.pam_environment; do
  [[ -f $f ]] || continue
  l=$(grep -E '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)([[:space:]=])' "$f" | head -3 | tr '\n' ' ')
  [[ -n $l ]] || continue
  report "$f sets a loader variable for every login: $l"
  [[ ${HOOK_FIX,,} == no ]] && continue
  forensics_gate "edit $f" && fix "$f: loader variable commented out" ldenv_comment "$f" && HOOKS_CHANGED=1
done
# A unit or drop-in under /etc/systemd/system that no package installed and that sets LD_PRELOAD or LD_AUDIT in
# Environment= makes the service load that library first, every time it starts: that one assignment is taken out
# (HOOK_FIX), the line's others stay; systemd is reloaded, the service restarted when it ran, and the file put back if
# it does not come back. Only reported: LD_LIBRARY_PATH (business software often keeps its libraries in its own
# folder), a library from a package, a required service, and a line that goes on in the next one. The scoring engine's
# units are never touched.
# unit_ld_stream FILE [list]: FILE without those assignments; with "list" the assignments themselves, one per line.
unit_ld_stream() {
  awk -v list="${2:-}" '
    cont || !/^[ \t]*Environment[ \t]*=/ || /\\$/ { cont = ($0 ~ /\\$/); if (list == "") print; next }
    { s = $0; sub(/^[^=]*=/, "", s); keep = drop = t = q = ""; n = length(s)
      for (i = 1; i <= n + 1; i++) { c = substr(s, i, 1)
        if (i > n || (q == "" && c ~ /[ \t]/)) {
          if (t != "") { u = t; gsub(/["\047]/, "", u); if (u ~ /^LD_(PRELOAD|AUDIT)=/) { drop = drop " " t; if (list != "") print u } else keep = keep (keep == "" ? "" : " ") t }
          t = ""; continue }
        if (c == "\\") { t = t c substr(s, ++i, 1); continue }
        if (q == "" && (c == "\"" || c == "\047")) q = c; else if (c == q) q = ""
        t = t c }
      if (list != "") next
      if (drop == "") { print; next }
      print "# disabled by cp scripts (loads a library into the service): " $0
      if (keep != "") print "Environment=" keep }' "$1"
}
# unit_no_restart UNIT: restarting it ends the desktop session these scripts may run in (the login screen, dbus,
# systemd-logind, a user's own services, a console log-in), so the change waits for the next start of the machine.
unit_no_restart() {
  local n=${1%.service} dm
  case ${n%%@*} in display-manager|lightdm|gdm|gdm3|sddm|lxdm|xdm|slim|wdm|nodm|greetd|ly|dbus|dbus-broker|dbus-daemon|dbus-org*|systemd-logind|user|user-runtime-dir|getty|autovt|serial-getty|console-getty) return 0 ;; esac
  dm=$(cat /etc/X11/default-display-manager 2>/dev/null); [[ -n $dm && $n == "${dm##*/}" ]] && return 0
  dm=$(readlink -f /etc/systemd/system/display-manager.service 2>/dev/null); [[ $n == "$(basename "${dm:-none}" .service)" ]]
}
unit_ld_fix() { # file unit
  local f=$1 u=$2 b; b=$(mktemp -d) || return 1; files_save "$b" "$f" || { rm -rf "$b"; return 1; }
  edit_file_with "$f" unit_ld_stream "$f" || { files_back "$b" "$f"; rm -rf "$b"; return 1; }
  systemctl daemon-reload 2>/dev/null
  if [[ $u == service ]] || unit_no_restart "$u"; then rm -rf "$b"; return 0; fi
  if systemctl is-active --quiet "$u" 2>/dev/null; then
    systemctl restart "$u" 2>/dev/null; sleep 2
    if ! systemctl is-active --quiet "$u"; then files_back "$b" "$f"; systemctl daemon-reload 2>/dev/null; systemctl restart "$u" 2>/dev/null; rm -rf "$b"; echo "$u did not come back - $f put back"; return 1; fi
  fi
  rm -rf "$b"
}
# service.d/*.conf holds for every service of the machine.
for f in /etc/systemd/system/*.service /etc/systemd/system/*.service.d/*.conf /etc/systemd/system/service.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue
  l=$(sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba' -e '}' "$f" | grep -E '^[[:space:]]*Environment[[:space:]]*=' | grep -oE "(^|[[:space:]\"'=])LD_(PRELOAD|LIBRARY_PATH|AUDIT)=[^\"']*" | sed -E "s/^[[:space:]\"'=]//" | tr '\n' ' ')
  [[ -n $l ]] || continue
  if [[ $f == *.service.d/* ]]; then u=${f%/*}; u=${u##*/}; u=${u%.d}; elif [[ $f == */service.d/* ]]; then u=service; else u=${f##*/}; fi
  # the scoring engine: its unit, or a unit that runs or names one of its files
  is_protected_path "$f" && continue
  grep -hE '^[[:space:]]*(Exec|Environment|WorkingDirectory)' "$f" "/etc/systemd/system/$u" "/usr/lib/systemd/system/$u" "/lib/systemd/system/$u" 2>/dev/null | grep -qiE '/(cyberpatriot|ccs)|ccsclient|scoring.*report|uniqueid|bluefire' && continue
  n=$u; [[ $u == service ]] && n="every service"
  report "$f makes $n load libraries from a place of its own: $l"
  [[ ${HOOK_FIX,,} == no ]] && continue
  n=${u%.service}
  if is_protected_service "${n%%@*}"; then info "$u is a required service - its unit stays; take the line out by hand if the README does not explain it"; continue; fi
  [[ -n $(unit_ld_stream "$f" list) ]] || continue
  bad=0; while IFS= read -r p; do is_pkg_file "$p" || bad=1; done < <(unit_ld_stream "$f" list | sed 's/^[^=]*=//' | tr ' :' '\n\n' | sed '/^$/d')
  (( bad )) || { info "$u: that library is from a package - left"; continue; }
  l="$u restarted when it ran"; if [[ $u == service ]] || unit_no_restart "$u"; then l="not restarted: it holds from the next start of the machine"; fi
  if ! is_apply; then would "$f: take LD_PRELOAD/LD_AUDIT out of its Environment= line"
  elif forensics_gate "edit $f"; then fix "$f: LD_PRELOAD/LD_AUDIT taken out of its Environment= line ($l)" unit_ld_fix "$f" "$u"; fi
done
# The other two ways into a service's environment are only reported: a file that EnvironmentFile= names (a packaged
# service's /etc/default file too) and "env LD_PRELOAD=... PROGRAM" in an Exec line.
while IFS=: read -r f l; do
  is_protected_path "$f" && continue
  l=${l#*=}; l=${l#-}; l=${l//\"/}; [[ -f $l ]] || continue
  grep -Eq '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)=' "$l" && report "$l makes the service of $f load libraries from a place of its own: $(grep -Em1 '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)=' "$l") - read it, then take the line out"
done < <(grep -HsE '^[[:space:]]*EnvironmentFile[[:space:]]*=' /etc/systemd/system/*.service /etc/systemd/system/*service.d/*.conf /usr/lib/systemd/system/*.service | sed -E 's/=[[:space:]]+/=/')
for f in /etc/systemd/system/*.service /etc/systemd/system/*service.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  l=$(grep -Em1 '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=.*[[:space:]"]LD_(PRELOAD|AUDIT)=' "$f") && report "$f starts its program with a library loaded first: $l"
done
# The X session files run at every desktop login (Xsession sources ~/.xsessionrc and ~/.xprofile; startx runs
# ~/.xinitrc). A line there that starts a program from no package outside /home runs with the user's rights at every
# desktop login, a quiet way to persist (MITRE ATT&CK T1546.004), so it is commented out, or the file removed when that
# is all it does. A user's own ~/bin is left.
# xrdp runs startwm.sh (and reconnectwm.sh) for every remote desktop session the same way.
for f in /etc/xprofile /home/*/.xsessionrc /home/*/.xprofile /home/*/.xinitrc /home/*/.xsession /root/.xsessionrc /root/.xprofile /root/.xinitrc \
         /etc/xrdp/startwm.sh /etc/xrdp/reconnectwm.sh; do
  [[ -f $f ]] && hook_case "desktop login file" "$f" '(^|[[:space:];&|(`"=])/(usr|opt|var|srv|tmp|etc|bin|sbin|lib|dev/shm)/'
done
# A line in the skeleton home that runs a program from no package is copied into every new account.
for f in /etc/skel/.[!.]* /etc/skel/.bashrc /etc/skel/.profile /etc/skel/.bash_profile; do
  [[ -f $f ]] && hook_case "skeleton startup" "$f" '.'
done
if command -v getcap >/dev/null 2>&1; then
  while IFS= read -r line; do
    capfile=${line%% *}
    [[ -f $capfile ]] || continue
    owned "$capfile" && continue
    is_protected_path "$capfile" && continue
    report "file capability on a program from no package: $line"
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove the file capability on $capfile"
    elif forensics_gate "setcap -r $capfile"; then fix "remove the file capability on $capfile (from no package)" setcap -r "$capfile"; fi
  done < <(getcap -r /usr /opt /home /var /tmp /srv 2>/dev/null || true)
fi
# Desktop autostart entries (system-wide and per user) run at every graphical sign-in.
for f in /etc/xdg/autostart/*.desktop /home/*/.config/autostart/*.desktop /root/.config/autostart/*.desktop; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  p=$(unowned_prog "$(grep -m1 -E '^[[:space:]]*Exec[[:space:]]*=' "$f")") || continue
  report "autostart entry $f runs $p (from no package) at every desktop sign-in"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove autostart entry $f"
  elif forensics_gate "remove $f"; then fix "remove autostart entry $f (runs $p; copy in the backup folder)" hook_remove "$f"; fi
done
# polkit local authority (.pkla) granting every user (unix-user:* / unix-group:*) administrative actions without a
# password: removed when from no package. JavaScript rules that return YES are reported.
for f in /etc/polkit-1/localauthority/*/*.pkla /var/lib/polkit-1/localauthority/*/*.pkla; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue
  grep -qE '^[[:space:]]*Identity[[:space:]]*=.*unix-(user|group):\*' "$f" || continue
  grep -qE '^[[:space:]]*Result(Any|Inactive|Active)[[:space:]]*=[[:space:]]*yes' "$f" || continue
  report "polkit rule $f lets every user do $(grep -m1 -E '^[[:space:]]*Action' "$f") without a password"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove polkit rule $f"
  elif forensics_gate "remove $f"; then fix "remove polkit rule $f (every user, no password; copy in the backup folder)" hook_remove "$f"; fi
done
# The vendor folders (/usr/share, /usr/local/share) are read the same way: a rule no package installed there is planted.
for f in /etc/polkit-1/rules.d/*.rules /usr/share/polkit-1/rules.d/*.rules /usr/local/share/polkit-1/rules.d/*.rules; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue
  grep -q 'polkit.Result.YES' "$f" || continue
  report "polkit JavaScript rule from no package returns YES: $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove polkit rule $f"
  elif forensics_gate "remove $f"; then fix "remove polkit rule $f (returns YES; copy in the backup folder)" hook_remove "$f"; fi
done
# systemd-tmpfiles recreates files at every boot. A drop-in from no package that writes a sudoers file is a backdoor.
for f in /etc/tmpfiles.d/*.conf /usr/lib/tmpfiles.d/*.conf /run/tmpfiles.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  # z/Z/m/M lines that give a file a set-UID or set-GID mode (e.g. "z /usr/bin/env 4755 root root -") put the bit
  # back at every boot after the SUID clean-up removed it.
  if grep -Eq '^[[:space:]]*[zZmMfFwd][+!-]*[[:space:]]+/[^[:space:]]+[[:space:]]+0?[2-7][0-7]{3}([[:space:]]|$)' "$f" && ! grep -Eq 'sudoers' "$f"; then
    report "tmpfiles rule from no package sets a set-UID/set-GID mode: $f"
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "comment out the set-UID/set-GID lines of tmpfiles rule $f"
    elif forensics_gate "edit $f"; then fix "tmpfiles rule $f: set-UID/set-GID lines commented out (copy in the backup folder)" tmpfiles_suid_off "$f"; fi
    continue
  fi
  grep -Eq 'sudoers' "$f" || continue
  report "tmpfiles rule from no package writes a sudoers file: $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove tmpfiles rule $f"
  elif forensics_gate "remove $f"; then fix "remove tmpfiles rule $f (writes sudoers; copy in the backup folder)" hook_remove "$f"; fi
done
# A system-bus service or policy from no package can start a program as root on request.
for f in /usr/share/dbus-1/system-services/*.service /usr/share/dbus-1/services/*.service \
         /etc/dbus-1/system-services/*.service /etc/dbus-1/services/*.service /etc/dbus-1/system.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  report "D-Bus service or policy from no package: $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove D-Bus file $f"
  elif forensics_gate "remove $f"; then fix "remove D-Bus file $f (from no package; copy in the backup folder)" hook_remove "$f"; fi
done
if (( HOOKS_CHANGED )) && is_apply; then systemctl daemon-reload 2>/dev/null; udevadm control --reload-rules 2>/dev/null; fi

# Scripts from no package whose text opens a listener, starts a reverse shell, or runs a decoded or downloaded script: the
# cron line, unit or run-parts job that starts one goes. A job whose script does none of that is only reported (it may be
# the README's backup job). Options PERSIST_FIX, PERSIST_UNIT_FIX.
section "Jobs and units that start a backdoor script"
DLSH_RE='base64[[:space:]]+(-d|--decode)[^|]*[|][[:space:]]*(ba)?sh|(curl|wget)[[:space:]][^|]*[|][[:space:]]*(ba)?sh'
bad_script() { # PATH -> script_kind of a text file from no package
  [[ -f $1 ]] && (( $(stat -c %s "$1") < 262144 )) && ! is_pkg_file "$1" && ! is_protected_path "$1" && grep -Iq . "$1" && script_kind "$1"
}
bad_progs() { local p; while read -r p; do [[ -n $p && $(bad_script "$p") == "${2:-backdoor}" ]] && echo "$p"; done < <(progs_in "$1"); }   # LINE [KIND]
nbad=0
for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  mapfile -t bp < <(while IFS= read -r l; do bad_progs "$l"; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") | sort -u)
  while IFS= read -r p; do nbad=$((nbad+1)); report "$f starts $p, which listens on the network, or runs a downloaded or decoded script - read it"; done < <(
    while IFS= read -r l; do bad_progs "$l" maybe; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") | sort -u)
  (( ${#bp[@]} )) || continue
  nbad=$((nbad+1)); report "$f starts a backdoor script: ${bp[*]}"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out the lines that start ${bp[*]}"
  elif forensics_gate "edit $f"; then fix "$f: comment out the lines that start ${bp[*]}" comment_matching "$f" "$(startup_progs_re "${bp[@]}")"; fi
done
for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [[ -f $f ]] || continue
  bk=$(bad_script "$f"); [[ -n $bk ]] || continue
  nbad=$((nbad+1))
  if [[ $bk == maybe ]]; then report "$f listens on the network, or runs a downloaded or decoded script - read it"; continue; fi
  report "$f is a backdoor script"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (copy in the backup folder)" hook_remove "$f"; fi
done
while IFS= read -r -d '' f; do
  is_pkg_file "$f" || is_protected_path "$f" && continue
  ex=$(grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost|Stop|Reload)[[:space:]]*=' "$f"); [[ -n $ex ]] || continue
  is_protected_path "$ex" && continue
  mapfile -t bp < <(bad_progs "$ex" | sort -u)
  if (( ${#bp[@]} )); then why="starts the backdoor script ${bp[*]}"; elif [[ $f == /etc/systemd/system/* ]] && grep -E '^Exec(Start|StartPre|StartPost)=' "$f" | grep -Eq "$LISTEN_RE"; then continue   # handled above
  elif grep -Eq "$LISTEN_RE" <<<"$ex"; then why="opens a listener or a shell itself: ${ex%%$'\n'*}"
  else
    mp=$(bad_progs "$ex" maybe | tr '\n' ' '); grep -Eq "$DLSH_RE" <<<"$ex" && mp+="a downloaded or decoded script"
    [[ -n $mp ]] && { nbad=$((nbad+1)); report "unit from no package $f runs $mp - read it"; }
    continue
  fi
  u=$(basename "$f"); nbad=$((nbad+1)); report "unit from no package $f $why"
  if [[ ${PERSIST_UNIT_FIX,,} == no ]]; then continue; fi
  if is_protected_service "${u%.service}"; then report "$u is a required service of the README - read $f by hand"; continue; fi
  if ! is_apply; then would "stop, disable and remove unit $f"
  elif forensics_gate "remove unit $u"; then
    case $f in
      /home/*|/root/*|*/user/*) fix "remove user unit $f ($why; copy in the backup folder)" hook_remove "$f" ;;
      *) tf=${f%.service}.timer; fix "remove unit $u ($why; copy in the backup folder)" remove_unit "$u" "$f" "$([[ -f $tf ]] && ! is_pkg_file "$tf" && echo "$tf")" ;;
    esac
  fi
done < <(find /etc/systemd /usr/lib/systemd/system /usr/lib/systemd/user /usr/local/lib/systemd /home/*/.config/systemd /home/*/.local/share/systemd /root/.config/systemd -xdev -type f -name '*.service' -print0 2>/dev/null)
(( nbad )) || ok "no cron job or unit starts a script that opens a listener or a shell"

# hosts.equiv and .rhosts let the machines and users they name log in without a password; .netrc keeps passwords in the
# clear; .forward can start a program for every mail. Option RTRUST_FIX.
section "Trust files: hosts.equiv, .rhosts, .shosts, .netrc, .forward (RTRUST_FIX)"
ntr=0
for f in /etc/hosts.equiv /etc/ssh/shosts.equiv /root/.rhosts /root/.shosts /home/*/.rhosts /home/*/.shosts; do
  [[ -f $f ]] && grep -qE '^[[:space:]]*[^#[:space:]]' "$f" || continue
  ntr=$((ntr+1)); report "$f lets these log in without a password: $(grep -E '^[[:space:]]*[^#[:space:]]' "$f" | head -3 | tr '\n' ';')"
  [[ ${RTRUST_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (log-in without a password; copy in the backup folder)" hook_remove "$f"; fi
done
for f in /root/.netrc /home/*/.netrc; do
  [[ -f $f && ! -L $f ]] || continue          # chmod as root would follow a link
  ntr=$((ntr+1)); m=$(stat -c %a "$f")
  if (( 8#$m & 8#077 )) && [[ ${RTRUST_FIX,,} != no ]]; then fix "chmod go-rwx $f (was $m: it holds passwords in the clear)" chmod go-rwx "$f"; fi
  report "$f holds log-ins in the clear for: $(grep -oE 'machine[[:space:]]+[^[:space:]]+' "$f" | awk '{print $2}' | tr '\n' ' ')- remove it unless its owner needs it"
done
for f in /root/.forward /home/*/.forward; do [[ -f $f ]] && hook_case "mail forward" "$f" '\|'; done
(( ntr )) || ok "no trust file or stored log-in found"

section "System programs that differ from their package (trojans)"
# A replaced ss/last/ps/netstat hides the attacker's port or login. dpkg's md5sums are checked for every packaged file
# in /usr/bin /usr/sbin /bin /sbin; a mismatch is fixed by reinstalling the package (apt-get install --reinstall).
# Option TROJAN_FIX. Needs working package sources.
declare -A TROJ=()
while IFS= read -r ms; do
  pkg=$(basename "$ms" .md5sums); pkg=${pkg%%:*}
  while IFS= read -r bad; do
    [[ -n $bad ]] && TROJ["/$bad"]=$pkg
  done < <(grep -E '  (usr/)?s?bin/' "$ms" | (cd / && md5sum -c --quiet 2>/dev/null) | sed -nE 's/^(.*): FAILED$/\1/p')
done < <(ls /var/lib/dpkg/info/*.md5sums 2>/dev/null)
if (( ${#TROJ[@]} == 0 )); then ok "every packaged program in /usr/bin /usr/sbin /bin /sbin matches its package"
else
  for b in "${!TROJ[@]}"; do report "$b differs from its package ${TROJ[$b]} (replaced program?)"; done
  if [[ ${TROJAN_FIX,,} == no ]]; then :
  elif ! is_apply; then would "reinstall $(printf '%s\n' "${TROJ[@]}" | sort -u | tr '\n' ' ')to restore the real programs"
  else
    for pk in $(printf '%s\n' "${TROJ[@]}" | sort -u); do
      forensics_gate "reinstall $pk" || continue
      for b in "${!TROJ[@]}"; do [[ ${TROJ[$b]} == "$pk" ]] && backup_file "$b"; done
      fix "reinstall $pk (restores the real program; the replaced one is in the backup folder)" apt-get install --reinstall -y -o Dpkg::Options::=--force-confold "$pk"
    done
  fi
fi

section "Other persistence spots (report only)"
if [[ -s /etc/ld.so.preload ]]; then
  report "/etc/ld.so.preload is not empty (libraries forced into every program): $(tr '\n' ' ' </etc/ld.so.preload)"
  # Entries that no package installed are a rootkit/hijack pattern: removed (and the file, once empty).
  mapfile -t pre < <(grep -Ev '^[[:space:]]*(#|$)' /etc/ld.so.preload | tr ' :' '\n\n' | grep -v '^$')
  bad=(); for l in "${pre[@]}"; do owned "$l" || bad+=("$l"); done
  if (( ${#bad[@]} )) && [[ ${PERSIST_FIX,,} != no ]]; then
    preload_clean() {
      backup_file /etc/ld.so.preload
      local b; for b in "$@"; do grep -vF -- "$b" /etc/ld.so.preload >/etc/ld.so.preload.cp-new; cat /etc/ld.so.preload.cp-new >/etc/ld.so.preload; done
      rm -f /etc/ld.so.preload.cp-new
      grep -Eq '^[[:space:]]*[^#[:space:]]' /etc/ld.so.preload || rm -f /etc/ld.so.preload
    }
    if ! is_apply; then would "remove from /etc/ld.so.preload (no package installed them): ${bad[*]}"
    elif forensics_gate "edit /etc/ld.so.preload"; then fix "remove from /etc/ld.so.preload (no package installed them): ${bad[*]}" preload_clean "${bad[@]}"; fi
  fi
fi
# pam_exec running a program that no package installed: commented out (validated by pam_sane).
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do
    prog=$(grep -oE 'pam_exec\.so.*' <<<"$l" | tr ' ' '\n' | grep -m1 '^/')
    [[ -n $prog ]] || continue
    owned "$prog" && continue
    report "$f runs $prog through pam_exec (belongs to no package): $l"
    [[ ${PERSIST_FIX,,} == no ]] && continue
    if ! is_apply; then would "$f: comment out the pam_exec line for $prog"
    elif forensics_gate "edit $f"; then
      fix "$f: comment out the pam_exec line for $prog" safe_sed "$f" pam_sane "\\|^[^#]*pam_exec\\.so.*$(sed 's/[][\.|*^$/]/\\&/g' <<<"$prog")| s|^|# disabled by cp scripts: |"
    fi
  done < <(grep -E '^[^#]*pam_exec\.so' "$f")
done
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do
  [[ -s $f ]] || continue
  nk=$(grep -cv '^[[:space:]]*\(#\|$\)' "$f")
  ku=$(stat -c %U "$f")
  report "SSH keys allowed in $f: $nk key(s) - does the README mention them?"
  (( nk )) || continue
  # SSH_KEYS_FIX: keys nobody in the README asked for are a backdoor (scored on a practice image). Users listed in
  # SSH_KEYS_KEEP keep theirs. The file is moved to the backup folder, so a key can be put back.
  if [[ ${SSH_KEYS_FIX,,} == no ]] || in_list "$ku" "${SSH_KEYS_KEEP[@]}"; then continue; fi
  if ! is_apply; then would "remove $f ($nk key(s); $ku is not in SSH_KEYS_KEEP)"
  elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove $f ($nk key(s) the README does not mention; copy in the backup folder)" rm -f -- "$f"; fi
done
while IFS= read -r -d '' f; do report "executable file in a temp directory: $f"; done < <(
  find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -print0 2>/dev/null)
for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security; do
  [[ -d $d && ! -L $d ]] || continue
  for f in "$d"/*.so; do [[ -f $f ]] && ! owned "$f" && report "PAM module that belongs to no package: $f"; done
done
section "/etc/hosts"
# A name pinned to an outside address sends this machine's traffic for it somewhere else (a business portal, an update
# or security site). Lines for public addresses, and any line for a well-known site, are commented out. Loopback,
# private and link-local addresses, 0.0.0.0 blocks and this machine's own addresses stay. Option HOSTS_FIX.
hb=()
while IFS=$'\t' read -r n why l; do
  [[ -n $n ]] || continue
  hb+=("$n"); report "/etc/hosts line $n ($why): $l"
done < <(hosts_bad_lines /etc/hosts "$(hostname -I 2>/dev/null)")
if (( ${#hb[@]} )); then
  hosts_fix() {
    local n; backup_file /etc/hosts
    for n in "${hb[@]}"; do sed -i "${n}s/^/# disabled by cp scripts (name sent to an outside address): /" /etc/hosts; done
  }
  if [[ ${HOSTS_FIX:-yes} == [Nn][Oo] ]]; then report "${#hb[@]} /etc/hosts line(s) left (HOSTS_FIX=no)"
  else fix "comment out ${#hb[@]} /etc/hosts line(s) that send names to outside addresses" hosts_fix; fi
else ok "/etc/hosts sends no name to an outside address"; fi
cp_done
