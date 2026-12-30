#!/usr/bin/env bash
# lib/base-tools.sh - the system programs the scripts read the machine with. Sourced by lib/common.sh (Linux and FreeBSD).
#
# base_tools_first (from cp_init, once a run): ps, pgrep, sockstat or ss, service or systemctl, grep, awk and the others
# are compared with their package before any step touches a service, and a replaced one comes back from the package
# (TROJAN_FIX; the replaced file is kept in the backup folder). A replaced ps hid a running daemon from rc, rc started a second
# copy, that one died on the busy port and took the pid file with it: the service counted as stopped from then on. One that
# cannot come back is named in red, and ps, pgrep and pkill are then read from /proc (Linux) or procstat (FreeBSD).
#
# svc_start_checked NAME COMMAND...: a start or restart that fails because the address is in use. The holder of the port
# named in the error is found (sockstat; ss or lsof); when it runs the service's own packaged program it is an old copy
# that rc or systemd lost: it is stopped (TERM, then KILL) and COMMAND runs once more, so the pid file is right and the
# new settings count. A holder that is another program is reported and left running.

[[ -n ${CP_BASE_TOOLS_LOADED:-} ]] && return 0
CP_BASE_TOOLS_LOADED=1

_bt_bsd() { [[ -n ${CP_BSD_LIB_LOADED:-} ]]; }
# what this run found, for the modules after the first: an audit changes nothing on the system, so there it lies beside the log
_bt_state() { if is_apply; then echo "$CP_STATE_DIR/cp-state/base-tools-$CP_TS"; else echo "${CP_LOG%.txt}.tools"; fi; }

# _bt_paths -> "name<TAB>path" of each tool this machine has, as the scripts run it
_bt_paths() {
  local n p names
  if _bt_bsd; then names="ps pgrep pkill sockstat netstat fstat procstat service sysctl grep ls awk sed find stat id"
  else names="ps ss netstat systemctl pgrep pkill find ls grep awk sed stat id lsof"; fi
  for n in $names; do p=$(type -P "$n" 2>/dev/null) && printf '%s\t%s\n' "$n" "$p"; done
  if _bt_bsd; then
    [[ -f /usr/sbin/service ]] && printf 'service\t/usr/sbin/service\n'
    [[ -f /etc/rc.subr ]] && printf 'rc.subr\t/etc/rc.subr\n'
  fi | sort -u
}

# _bt_sums PACKAGE...: their checksum lines. The list kept this boot (freebsd/lib/pkgsums.sh) when there is one, so the
# start of each step reads no package again; without one, pkg check -s of just those packages, as before.
_bt_sums() {
  if declare -F pkg_sums_load >/dev/null && pkg_sums_load --kept-only >/dev/null 2>&1; then pkg_sums_of "$@"; return 0; fi
  pkg check -s "$@" 2>&1
}
# _bt_replaced -> "name<TAB>path<TAB>package" of each tool whose file differs from its package's checksum
_bt_replaced() {
  local n p r pk l ms rel want
  declare -A at=()
  if _bt_bsd; then
    is_pkgbase || return 0
    while IFS=$'\t' read -r n p; do at[$p]=$n; r=$(realpath "$p" 2>/dev/null) && at[$r]=$n; done < <(_bt_paths)
    pk=$(for p in "${!at[@]}"; do pkg which -q "$p" 2>/dev/null; done | grep -v 'not found' | pkg_strip_version | sort -u)
    [[ -n $pk ]] || return 0
    while IFS= read -r l; do
      l=${l#pkg: }
      [[ $l =~ ^([^:]+):[[:space:]]*checksum[[:space:]]+mismatch[[:space:]]+for[[:space:]]+(/.*)$ ]] || continue
      p=${BASH_REMATCH[2]}; [[ -n ${at[$p]:-} ]] && printf '%s\t%s\t%s\n' "${at[$p]}" "$p" "$(pkg_strip_version <<<"${BASH_REMATCH[1]}")"
    done < <(_bt_sums $pk)
  else
    # dpkg's lists name the file as the package put it (bin/ps or usr/bin/ps); the real path decides
    while IFS=$'\t' read -r n p; do r=$(readlink -f "$p") && at[${r#/}]=$n && [[ $r == /usr/* ]] && at[${r#/usr/}]=$n; done < <(_bt_paths)
    while IFS= read -r l; do
      ms=${l%%.md5sums:*}; l=${l#*.md5sums:}; want=${l%% *}; rel=${l:34}
      [[ -n ${at[$rel]:-} && -f /$rel ]] || continue
      [[ $(md5sum <"/$rel") == "$want "* ]] && continue
      pk=${ms##*/}; printf '%s\t%s\t%s\n' "${at[$rel]}" "/$rel" "${pk%%:*}"
    done < <(grep -H -E '^[0-9a-f]{32}  (usr/)?s?bin/[^/]+$' /var/lib/dpkg/info/*.md5sums 2>/dev/null)
  fi
}

_bt_putback() { # name path package -> 0 when the package's copy is in place; REPLY says why not
  backup_file "$2" || { REPLY="no copy of it could be kept in the backup folder"; return 1; }
  if _bt_bsd; then
    pkg_file_restore "$3" "$2" || return 1
    if declare -F pkg_sums_drop >/dev/null; then pkg_sums_drop "$2"; fi   # it no longer differs: out of the kept checksum list
  else deb_file_restore "$3" "$2"; fi
}

base_tools_first() {
  local st n p pk bad=() left=() msg
  st=$(_bt_state)
  if [[ ! -f $st ]]; then
    mkdir -p "${st%/*}" 2>/dev/null; : >"$st" 2>/dev/null || return 0
    while IFS=$'\t' read -r n p pk; do
      [[ -n $p ]] || continue
      bad+=("$p")
      if [[ ${TROJAN_FIX:-yes} == [Nn][Oo] ]]; then report "$p differs from its package $pk (replaced program?); TROJAN_FIX=\"no\" leaves it"
      elif ! is_apply; then would "put $p back from its package $pk before any step: it differs from it, and the scripts read the system with it"
      else
        REPLY=""
        if _bt_putback "$n" "$p" "$pk" </dev/null >>"$CP_LOG" 2>&1; then changed "$p: the package's own copy put back from $pk before any step (it differed from it; the replaced one is in the backup folder)"; continue
        else err "$p differs from its package $pk and could not be put back now: ${REPLY:-details in $CP_LOG}"; fi
      fi
      printf '%s\t%s\n' "$n" "$p" >>"$st"
    done < <(_bt_replaced)
    (( ${#bad[@]} )) || return 0
  fi
  mapfile -t left < <(cut -f1 "$st" 2>/dev/null | sort -u)
  (( ${#left[@]} )) || return 0
  msg="still replaced: ${left[*]}"
  if [[ " ${left[*]} " == *" ps "* || " ${left[*]} " == *" pgrep "* || " ${left[*]} " == *" pkill "* ]]; then
    if _bt_bsd && tools_untrusted procstat; then err "$msg - procstat too, so processes cannot be read another way: check service states by hand"
    else
      _bt_bsd && msg+=" - ps, pgrep and pkill are read from procstat in this run" || msg+=" - ps, pgrep and pkill are read from /proc in this run"
      ps()    { _bt_ps "$@"; }
      pgrep() { _bt_pmatch pgrep "$@"; }
      pkill() { _bt_pmatch pkill "$@"; }
      _log ERROR "$C_RED" "$msg"
    fi
  else _log ERROR "$C_RED" "$msg"; fi
  return 0
}
tools_untrusted() { grep -q "^$1	" "$(_bt_state)" 2>/dev/null; }   # NAME: replaced and not put back in this run

# _bt_procs -> "pid<TAB>ppid<TAB>uid<TAB>comm<TAB>args" of every process, read without ps
_bt_procs() {
  if _bt_bsd; then
    { procstat -h -a 2>/dev/null | awk '{ print "B\t" $1 "\t" $2 "\t" $NF }'
      procstat -h -a -s 2>/dev/null | awk '{ print "S\t" $1 "\t" $3 }'
      procstat -h -a -c 2>/dev/null | awk '{ a = $0; sub(/^[ \t]*[0-9]+[ \t]+[^ \t]+[ \t]+/, "", a); print "C\t" $1 "\t" a }'
    } | awk -F'\t' '$1 == "B" { o[++n] = $2; pp[$2] = $3; c[$2] = $4 } $1 == "S" { u[$2] = $3 } $1 == "C" { a[$2] = $3 }
        END { for (i = 1; i <= n; i++) { p = o[i]; printf "%s\t%s\t%s\t%s\t%s\n", p, pp[p], u[p], c[p], (a[p] != "" ? a[p] : "[" c[p] "]") } }'
  else
    local d s r k v x a pid ppid uid comm
    for d in /proc/[0-9]*; do
      pid=${d#/proc/}; s=$(<"$d/stat") 2>/dev/null || continue
      comm=${s#*\(}; comm=${comm%\)*}; r=${s##*\) }; ppid=${r#* }; ppid=${ppid%% *}
      uid=""; while read -r k v x; do [[ $k == Uid: ]] && { uid=$v; break; }; done <"$d/status" 2>/dev/null
      a=(); mapfile -d '' -t a <"$d/cmdline" 2>/dev/null
      printf '%s\t%s\t%s\t%s\t%s\n' "$pid" "$ppid" "$uid" "$comm" "${a[*]:-[$comm]}"
    done
  fi
}
# _bt_ps: the ps forms the scripts use (-o fields with or without "=", -p, -ax, -ww), from _bt_procs
_bt_ps() {
  local f="" p="" a
  while (( $# )); do
    a=$1; shift
    case $a in
      -o|-O) f+="${f:+,}${1:-}"; shift ;;
      -o*) f+="${f:+,}${a#-o}" ;;
      -p) p+=" ${1//,/ }"; shift ;;
      -p*) p+=" ${a#-p}" ;;
      -*o) f+="${f:+,}${1:-}"; shift ;;
    esac
  done
  _bt_procs | awk -F'\t' -v f="${f:-pid,args}" -v want="$p " '
    BEGIN { while ((getline l < "/etc/passwd") > 0) { split(l, w, ":"); if (!(w[3] in nm)) nm[w[3]] = w[1] }
      n = split(f, F, ","); for (i = 1; i <= n; i++) { h = F[i]; if (h ~ /=/) { sub(/^[^=]*=/, "", h); sub(/=.*$/, "", F[i]) } else { h = toupper(h); head = 1 } H[i] = h }
      if (head) { for (i = 1; i <= n; i++) printf "%s%s", H[i], (i < n ? " " : "\n") } }
    want != " " && index(want, " " $1 " ") == 0 { next }
    { hit = 1; for (i = 1; i <= n; i++) { k = F[i]; v = "-"
        if (k == "pid") v = $1; else if (k == "ppid") v = $2; else if (k == "uid" || k == "ruid") v = $3
        else if (k == "user" || k == "ruser") v = (($3 in nm) ? nm[$3] : $3); else if (k == "comm" || k == "ucomm") v = $4
        else if (k == "args" || k == "command" || k == "cmd") v = $5; else if (k == "jid" || k == "etimes") v = 0
        else if (k == "lstart") v = "- - - - -"
        printf "%s%s", v, (i < n ? " " : "\n") } }
    END { exit (want != " " && !hit) }'
}
# _bt_pmatch pgrep|pkill [-f] [-x] [-u USER] [-SIGNAL] PATTERN
_bt_pmatch() {
  local how=$1 full=0 exact=0 user="" sig=TERM pat="" pids
  shift
  while (( $# )); do
    case $1 in
      --) pat=${2:-}; break ;;
      -u) user=$(id -u "${2:-}" 2>/dev/null || echo "${2:-}"); shift ;;
      -[0-9]*|-[A-Z]*) sig=${1#-} ;;
      -*) [[ $1 == *f* ]] && full=1; [[ $1 == *x* ]] && exact=1 ;;
      *) pat=$1 ;;
    esac
    shift
  done
  pids=$(_bt_procs | awk -F'\t' -v re="$pat" -v full=$full -v exact=$exact -v u="$user" -v me="$$ ${BASHPID:-}" '
    u != "" && $3 != u { next } { t = full ? $5 : $4; if (exact) { if (t ~ ("^(" re ")$")) print $1 } else if (t ~ re) print $1 }' | grep -vxE "$$|${BASHPID:-$$}")
  [[ -n $pids ]] || return 1
  if [[ $how == pgrep ]]; then echo "$pids"; else kill -s "$sig" $pids 2>/dev/null; fi
}

# ---------- a start that fails on a busy port ----------
_bt_exe() { # pid -> the program file it runs
  local e
  if _bt_bsd; then e=$(procstat -hb "$1" 2>/dev/null | awk '{ print $NF; exit }'); else e=$(readlink "/proc/$1/exe" 2>/dev/null); fi
  echo "${e% (deleted)}"
}
_bt_svc_prog() { # service -> the program its rc script or unit starts
  local s c n
  if _bt_bsd; then
    s=$(svc_script "$1") || return 1
    n=$(sed -nE 's/^[[:space:]]*name=["'\'']?([A-Za-z0-9_]+).*/\1/p' "$s" | head -n 1); n=${n:-$1}
    c=$(sed -nE 's/^[[:space:]]*command=["'\'']?([^"'\'' ;]+).*/\1/p' "$s" | head -n 1); c=${c//\$\{name\}/$n}; c=${c//\$name/$n}
  else
    c=$(command systemctl show -p ExecStart --value "$1.service" 2>/dev/null | sed -nE 's/.*path=([^ ;]+).*/\1/p' | head -n 1)
    if [[ -z $c ]]; then
      for s in "/etc/systemd/system/$1.service" "/run/systemd/system/$1.service" "/usr/lib/systemd/system/$1.service" "/lib/systemd/system/$1.service"; do [[ -f $s ]] && break; done
      [[ -f $s ]] && c=$(sed -nE 's/^[[:space:]]*ExecStart=[-@+!:]*([^ ]+).*/\1/p' "$s" | tail -n 1)
    fi
  fi
  [[ $c == /* && $c != *'$'* ]] || return 1
  echo "$c"
}
_bt_port_pids() { # port -> the processes that listen there
  if _bt_bsd; then listeners | awk -F'\t' -v p="$1" '{ n = $2; sub(/^.*[:.]/, "", n); if (n == p && $4 ~ /^[0-9]+$/) print $4 }'
  elif ! tools_untrusted ss && command -v ss >/dev/null; then ss -H -lntup 2>/dev/null | awk -v p="$1" '{ n = $5; sub(/^.*:/, "", n) } n == p' | grep -oE 'pid=[0-9]+' | cut -d= -f2
  else lsof -nP -t -i ":$1" -sTCP:LISTEN 2>/dev/null; fi | sort -u
}
_bt_svc_up() { if _bt_bsd; then command service "$1" onestatus >/dev/null 2>&1; else command systemctl is-active --quiet "$1" 2>/dev/null; fi; }

# svc_inuse_clear SERVICE FILE: FILE holds what the failed start said. 0 when an old copy of the service's own program held
# a port the error names and was stopped.
svc_inuse_clear() {
  local n=$1 prog p pid exe stale="" ports i
  ports=$(grep -i 'already in use' "$2" | grep -oiE '(:|port )[0-9]{1,5}([^0-9]|$)' | grep -oE '[0-9]+' | sort -un)
  [[ -n $ports ]] || return 1
  prog=$(_bt_svc_prog "$n") || prog=""
  for p in $ports; do
    for pid in $(_bt_port_pids "$p"); do
      exe=$(_bt_exe "$pid")
      if [[ -n $prog && $exe == "$prog" ]] && pkg_owner "$prog" >/dev/null 2>&1; then [[ " $stale " == *" $pid "* ]] || stale+=" $pid"
      else report "$n could not start: port $p is held by ${exe:-a program that cannot be named} (process $pid), not by ${prog:-its own program}; left running - free the port by hand"; fi
    done
  done
  [[ -n $stale ]] || return 1
  info "$n could not start: an old copy of $prog (process$stale) still held port(s) $(echo $ports), with no pid file of rc or unit naming it; stopped, then $n started again"
  # shellcheck disable=SC2086
  kill -TERM $stale 2>/dev/null
  for i in 1 2 3 4 5 6 7 8 9 10; do
    pid=""; for p in $stale; do kill -0 "$p" 2>/dev/null && pid+=" $p"; done
    [[ -n $pid ]] || break; sleep 0.5
  done
  # shellcheck disable=SC2086
  [[ -n $pid ]] && kill -KILL $pid 2>/dev/null && sleep 0.5
  return 0
}
_bt_log_mark() { if _bt_bsd; then stat -f %z /var/log/messages 2>/dev/null || echo 0; else date +%s; fi; }
_bt_log_since() { # service mark -> what the system log says since mark (nothing when there is no log)
  if _bt_bsd; then [[ ! -f /var/log/messages ]] || tail -c +$(( ${2:-0} + 1 )) /var/log/messages 2>/dev/null | tail -n 50
  else journalctl -u "$1" --since "@$2" -o cat --no-pager -q 2>/dev/null | tail -n 50; fi
  return 0
}
svc_start_checked() {
  local n=$1 t m rc; shift
  t=$(mktemp) || { "$@"; return; }
  m=$(_bt_log_mark)
  "$@" >"$t" 2>"$t.e"; rc=$?
  cat "$t"; cat "$t.e" >&2
  if (( rc )) || ! _bt_svc_up "$n"; then
    { cat "$t.e"; _bt_log_since "$n" "$m"; } >>"$t"
    if grep -qi 'already in use' "$t" && svc_inuse_clear "$n" "$t"; then "$@"; rc=$?; fi
  fi
  rm -f "$t" "$t.e"; return $rc
}
# Every start and restart of a service goes through svc_start_checked: the hardeners run them as commands they were given.
if _bt_bsd; then
  declare -F service >/dev/null || service() {
    case ${1:-}:${2:-} in -*|*:) command service "$@" ;; *:*start) svc_start_checked "$1" command service "$@" ;; *) command service "$@" ;; esac
  }
else
  declare -F systemctl >/dev/null || systemctl() {
    local a v="" u=()
    for a; do case $a in -*) ;; *) if [[ -z $v ]]; then v=$a; else u+=("$a"); fi ;; esac; done
    if [[ $v =~ ^(start|restart|try-restart|reload-or-restart)$ ]] && (( ${#u[@]} == 1 )); then svc_start_checked "${u[0]%.service}" command systemctl "$@"; return; fi
    command systemctl "$@"
  }
fi
