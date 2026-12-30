#!/usr/bin/env bash
# lib/apps.sh - runs the hardeners of server programs in lib/apps/*.sh. Sourced by 110-apps-desktop.sh and
# freebsd/110-apps-desktop.sh after cp_init; apps_run does the work. One file for each program, so that many can be
# added without touching this one. docs/apps-hardeners.md says how to write one; lib/apps/ngircd.sh is an example.
#
# A program is only looked at when it is installed and the README requires it (REQUIRED_SERVICES, REQUIRED_PACKAGES or
# INSTALL_PACKAGES). Its hardener names the settings it wants; they are collected first, and app_commit writes them all
# together: backup, the program's own config test, restart, and it must run and listen on the same ports as before. If
# not, every file goes back and the settings are tried one at a time, so one that this version of the program does not
# know costs only itself. Every hardener runs in a subshell: a crash ends that one alone, and undoes what it had half done.

[[ -n ${CP_APPS_LOADED:-} ]] && return 0
CP_APPS_LOADED=1
# shellcheck source=lib/apps-edit.sh
. "$(dirname "${BASH_SOURCE[0]}")/apps-edit.sh"
# shellcheck source=lib/readme-set.sh
. "$(dirname "${BASH_SOURCE[0]}")/readme-set.sh"

APPS_DIR="${APPS_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/apps}"
APPS_ONLY="${APPS_ONLY:-}"      # for tests: only these program files (names without .sh, blanks between)
APP_SETTLE="${APP_SETTLE:-3}"   # seconds a restarted service must stay up
APP_WAIT="${APP_WAIT:-20}"      # seconds it may take to run and listen again (app_commit wait=)
APP_START_MAX="${APP_START_MAX:-100}"   # seconds more for the restart command itself: one that hangs must not stop the whole run
if [[ -n ${CP_BSD_LIB_LOADED:-} ]]; then APP_OS=freebsd; APP_ETC=/usr/local/etc; else APP_OS=linux; APP_ETC=/etc; fi

# ---------- small things that differ between the systems ----------
_app_fmode()  { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
_app_fowner() { stat -c %U "$1" 2>/dev/null || stat -f %Su "$1" 2>/dev/null; }
_app_fgroup() { stat -c %G "$1" 2>/dev/null || stat -f %Sg "$1" 2>/dev/null; }
_app_real()   { local r; r=$(readlink -f "$1" 2>/dev/null); echo "${r:-$1}"; }   # an edit goes to a link's target, not over the link
_app_have()   { # command or path (pattern allowed) ... -> 0 when one is there
  local x f; for x; do
    if [[ $x == /* ]]; then for f in $x; do [[ -e $f ]] && return 0; done
    else PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin command -v "$x" >/dev/null 2>&1 && return 0; fi
  done; return 1
}

# ---------- services ----------
_app_exists() { if [[ $APP_OS == freebsd ]]; then svc_exists "$1"; else unit_exists "$1.service" || [[ -n $(_app_unit_main "$1") ]]; fi; }
_app_resolve() { # the registered names -> APP_UNITS: those this machine has ("name@*": every running instance), an alias as the unit behind it, each once
  local n u; APP_UNITS=()
  for n in $1; do
    if [[ $n == *\** ]]; then
      while read -r u; do [[ -n $u ]] && APP_UNITS+=("${u%.service}"); done < <(systemctl list-units --all --plain --no-legend "$n.service" 2>/dev/null | awk '{print $1}')
    elif _app_exists "$n"; then
      [[ $APP_OS == linux ]] && n=$(svc_id "$n")
      in_list "$n" "${APP_UNITS[@]}" || APP_UNITS+=("$n")
    fi
  done
  APP_UNIT=${APP_UNITS[0]:-}
}
_app_running() { if [[ $APP_OS == freebsd ]]; then svc_running "$1"; else systemctl is-active --quiet "$1"; fi; }
# --foreground: without it FreeBSD's timeout waits for everything the command started, the server too, and ends it at the limit.
_app_limit() { timeout --foreground $((APP_START_MAX + _APP_WAIT)) "$@" </dev/null; }
# _app_stale_stop unit (FreeBSD): the unit's program still runs, but not as the process in rc's pid file (started by hand or
# before its pid file was made), so rc's stop leaves it and every new start dies on its busy port. Those processes are stopped.
_app_stale_stop() {
  local rc cmd pids p
  for rc in "/usr/local/etc/rc.d/$1" "/etc/rc.d/$1"; do [[ -f $rc ]] && break; done; [[ -f $rc ]] || return 1
  cmd=$(sed -nE 's/^[[:space:]]*command=["'\'']?([^"'\'' ;]+).*/\1/p' "$rc" | head -n 1); cmd=${cmd//\$\{name\}/$1}; cmd=${cmd//\$name/$1}
  [[ $cmd == /* && $cmd != *'$'* ]] || return 1
  pids=$(pgrep -f "^$cmd( |\$)" 2>/dev/null | tr '\n' ' '); pids=${pids% }
  [[ -n $pids ]] || return 1
  echo "$1: $cmd still ran as process $pids, which rc's pid file does not name, so the service could not start: stopped"
  kill $pids 2>/dev/null; sleep 2; for p in $pids; do kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null; done; return 0
}
_app_restart() { # unit
  # svc_start_checked (lib/base-tools.sh): an old copy of the program that holds the port the error names is stopped, and it starts again
  if [[ $APP_OS == freebsd ]]; then svc_start_checked "$1" _app_limit service "$1" "one$_APP_HOW"
    if ! _app_running "$1" >/dev/null 2>&1 && _app_stale_stop "$1"; then _app_limit service "$1" onestart; fi
  else
    systemctl reset-failed "$1" 2>/dev/null   # several restarts in a row must not hit systemd's start limit
    if [[ $_APP_HOW == reload ]]; then svc_start_checked "$1" _app_limit systemctl reload-or-restart "$1"; else svc_start_checked "$1" _app_limit systemctl restart "$1"; fi
  fi
}
_app_enabled() { if [[ $APP_OS == freebsd ]]; then svc_enabled "$1"; else systemctl is-enabled --quiet "$1"; fi; }
_app_start() { if [[ $APP_OS == freebsd ]]; then svc_enabled "$1" && _app_limit service "$1" start; else systemctl is-enabled --quiet "$1" && { systemctl reset-failed "$1" 2>/dev/null; _app_limit systemctl start "$1"; }; fi; }
_app_pids() { # units -> process ids, children included
  local u p g
  for u; do
    if [[ $APP_OS == freebsd ]]; then p=$(service "$u" onestatus 2>/dev/null | sed -nE 's/^/ /; s/.*[^A-Za-z_][Pp][Ii][Dd]s?[^0-9\/]*([0-9][0-9 ]*).*/\1/p' | tr '\n' ' ')   # pg_ctl and rabbitmqctl write "PID"
    else
      g=$(systemctl show -p ControlGroup --value "$u" 2>/dev/null)
      [[ -n $g && $g != / && -d /sys/fs/cgroup$g ]] && find "/sys/fs/cgroup$g" -name cgroup.procs -exec cat {} + 2>/dev/null
      p=$(systemctl show -p MainPID --value "$u" 2>/dev/null)
    fi
    [[ -n ${p//[0 ]/} ]] && ps -axo pid=,ppid= 2>/dev/null | awk -v p="$p" 'BEGIN { n = split(p, a, " "); for (i = 1; i <= n; i++) S[a[i]] = 1 }
      { P[NR] = $1; U[NR] = $2 } END { do { more = 0; for (i = 1; i <= NR; i++) if ((U[i] in S) && !(P[i] in S)) { S[P[i]] = 1; more = 1 } } while (more); for (x in S) print x }'
  done | sort -u
}
_app_ports() { # units -> "tcp/80" lines they listen on; ports from the range for outgoing connections are left out (they change;
  # FreeBSD takes them from 10000 up, which matters for UDP: a name server asks from such ports and "listens" there)
  local pids; (( $# )) || return 0; pids=$(_app_pids "$@"); [[ -n $pids ]] || return 0
  if [[ $APP_OS == freebsd ]]; then listeners | awk -F'\t' -v p=" $(tr '\n' ' ' <<<"$pids")" 'index(p, " " $4 " ") { n = $2; sub(/^.*[:.]/, "", n); q = $1; sub(/[46]+$/, "", q); if (n + 0 && n + 0 < (q == "udp" ? 10000 : 49152)) print q "/" n }'
  else ss -H -lntup 2>/dev/null | awk -v p=" $(tr '\n' ' ' <<<"$pids")" '{ n = $5; sub(/^.*:/, "", n); if (!(n + 0) || n + 0 >= 32768) next; r = $0
         while (match(r, /pid=[0-9]+/)) { if (index(p, " " substr(r, RSTART + 4, RLENGTH - 4) " ")) { print $1 "/" n; break } r = substr(r, RSTART + RLENGTH) } }'
  fi | sort -u
}
# A program that has given up root keeps its open files to itself; root without the right to look into other programs (in a
# container) then sees the port open, but not whose it is.
_app_port_unknown() { # "tcp/80" -> 0 when something listens there and nobody can say what
  if [[ $APP_OS == freebsd ]]; then listeners | awk -F'\t' -v p="$1" '$4 == "?" { n = $2; sub(/^.*[:.]/, "", n); q = $1; sub(/[46]+$/, "", q); if (q "/" n == p) f = 1 } END { exit !f }'
  else ss -H -lntup 2>/dev/null | awk -v p="$1" '!/pid=/ { n = $5; sub(/^.*:/, "", n); if ($1 "/" n == p) f = 1 } END { exit !f }'; fi
}

# systemd unit files, read from the files themselves: in the order systemd applies them, the last value wins.
_app_unit_main() { # unit -> its file; for name@instance the template's
  local d n; for n in "$1" "${1%%@*}@"; do for d in /etc /run /usr/local/lib /usr/lib /lib; do
    [[ -f $d/systemd/system/$n.service ]] && { echo "$d/systemd/system/$n.service"; return; }; done; [[ $1 == *@* ]] || return 0; done; return 0; }
_app_unit_drops() { # unit -> its drop-in files; one in /etc hides one of the same name below /usr
  local d f n u=$1 seen=" " t=""
  [[ $u == *@* ]] && t="${u%%@*}@"
  for d in /etc /run /usr/local/lib /usr/lib /lib; do
    for n in "$u" $t; do for f in "$d/systemd/system/$n.service.d"/*.conf; do
      [[ -f $f && $seen != *" ${f##*/} "* ]] && { seen+="${f##*/} "; printf '%s\t%s\n' "${f##*/}" "$f"; }
    done; done
  done | LC_ALL=C sort | cut -f2-
}
_app_prop_get() { # unit "[Service]Key" -> the effective value
  local f v="" x files=(); mapfile -t files < <(_app_unit_main "$1"; _app_unit_drops "$1"; [[ -n ${_APP_COPY[$(_app_dropin_file "$1")]:-} && ! -e $(_app_dropin_file "$1") ]] && _app_dropin_file "$1")
  for f in "${files[@]}"; do [[ -n $f ]] && x=$(_app_x unit get "$(_app_now "$f")" "$2") && v=$x; done
  printf '%s\n' "$v"
}
_app_dropin_file() { # unit -> our drop-in; its name sorts behind every other one
  local n=zz-cp.conf l; l=$(_app_unit_drops "$1" | sed 's,.*/,,' | grep -v '^z*-cp\.conf$' | LC_ALL=C sort | tail -1)
  while [[ -n $l ]] && [[ $(printf '%s\n%s\n' "$n" "$l" | LC_ALL=C sort | tail -1) != "$n" ]]; do n=z$n; (( ${#n} > 40 )) && break; done
  echo "/etc/systemd/system/$1.service.d/$n"
}
_app_dropin_stream() { # file section key value: KEY set once in its section; the Exec keys are emptied first, as systemd wants
  _AS=$2 _AK=$3 _AV=$4 awk 'function put() { if (ENVIRON["_AK"] ~ /^Exec/) print ENVIRON["_AK"] "="; print ENVIRON["_AK"] "=" ENVIRON["_AV"]; done = 1 }
    BEGIN { h = "[" ENVIRON["_AS"] "]" }
    more { more = ($0 ~ /\\[ \t]*$/); next }
    /^[ \t]*\[/ { print; t = $0; gsub(/[ \t\r]/, "", t); ins = (t == h); if (ins && !done) put(); next }
    { t = $0; sub(/[ \t]*=.*$/, "", t); sub(/^[ \t]+/, "", t) }
    ins && t == ENVIRON["_AK"] && index($0, "=") { more = ($0 ~ /\\[ \t]*$/); next } { print } END { if (!done) { print h; put() } }' "$1"
}

# ---------- registration ----------
_APPS_REG=(); _APP_ASKED=1
# app_opt NAME VALUE: the default of a config option (an older config.conf without it must still run under set -u).
app_opt() { [[ -n ${!1+x} ]] || printf -v "$1" '%s' "${2:-}"; }
app_opt_list() { declare -p "$1" >/dev/null 2>&1 || eval "$1=()"; }
# app_register KEY "Title" have="CMD|/PATH ..." unit="LINUX-UNIT ..." rc="RC.D-NAME ..." [names="..."] [switch=NAME] [web=yes] [always=yes] [run=FUNCTION] [os=linux|freebsd]
app_register() {
  local k=$1 t=$2 o have="" unit="" rc="" names="" sw="" web="" run="" os="" always=""; shift 2
  sw=${k^^}; sw=${sw//-/_}_FIX; run=${k//-/_}_harden
  for o; do case $o in
    have=*) have=${o#*=} ;; unit=*) unit=${o#*=} ;; rc=*) rc=${o#*=} ;; names=*) names=${o#*=} ;; switch=*) sw=${o#*=} ;;
    web=*) web=${o#*=} ;; always=*) always=${o#*=} ;; run=*) run=${o#*=} ;; os=*) os=${o#*=} ;; *) echo "app_register $k: unknown option $o" >&2 ;; esac; done
  [[ -n $os && $os != "$APP_OS" ]] && return 0
  _APPS_REG+=("$k"$'\x1f'"$t"$'\x1f'"$have"$'\x1f'"$unit"$'\x1f'"$rc"$'\x1f'"$names"$'\x1f'"$sw"$'\x1f'"$web"$'\x1f'"$run"$'\x1f'"$always")
}
_APP_REQ=(); _APP_REQK=" "; _APP_REQ_FOR=""
_app_req_load() { # the README's names, in lower case and as svc_key has them: once for the whole run, each one costs a process
  local e all="${REQUIRED_SERVICES[*]}|${REQUIRED_PACKAGES[*]}|${INSTALL_PACKAGES[*]}"; [[ $_APP_REQ_FOR == "$all" ]] && return 0
  _APP_REQ_FOR=$all; _APP_REQ=(); _APP_REQK=" "
  for e in "${REQUIRED_SERVICES[@]}" "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do e=${e,,}; _APP_REQ+=("${e%.service}"); _APP_REQK+="$(svc_key "$e") "; done
}
_app_required() { # names... : the README asks for one of them
  local e n; _app_req_load
  for n; do
    # shellcheck disable=SC2053
    for e in "${_APP_REQ[@]}"; do [[ $e == ${n,,} ]] && return 0; done
  done
  for n; do [[ $_APP_REQK == *" $(svc_key "$n") "* ]] && return 0; done
  return 1
}
_app_required_unit() { # "unit ...": one is here, and required under another name of its own (an alias) or by what needs it
  local n u; read -ra u <<<"$1"; for n in "${u[@]}"; do [[ $n != *[*@]* ]] && _app_exists "$n" && is_protected_service "$n" && return 0; done; return 1
}

# ---------- the loader ----------
_app_leave() { # file done: hand the counters to the parent shell
  printf '%s %s %s %s %s %s\n' "$N_WOULD" "$N_CHANGED" "$N_REPORT" "$N_ERR" "$CONFIRM_ALL" "$2" >"$1"
}
_app_back() { # file -> counters taken over; 1 when the subshell did not reach its end
  local a b c d e f; read -r a b c d e f <"$1" 2>/dev/null; rm -f "$1"
  [[ -n ${e:-} ]] && { N_WOULD=$a; N_CHANGED=$b; N_REPORT=$c; N_ERR=$d; CONFIRM_ALL=$e; }
  [[ ${f:-} == done ]]
}
apps_run() { # called once, by module 110
  local f t n=0
  section "Server programs with their own settings (lib/apps)"
  [[ -d $APPS_DIR ]] || { info "no folder $APPS_DIR"; return 0; }
  _app_req_load   # here, so that every program's subshell has it
  rset_load       # README_SETTINGS: what is named there, the hardeners leave alone
  for f in "$APPS_DIR"/*.sh; do
    [[ -f $f ]] || continue
    t=${f##*/}; [[ -n $APPS_ONLY && " $APPS_ONLY " != *" ${t%.sh} "* ]] && continue
    n=$((n+1))
    "$BASH" -n "$f" 2>>"$CP_LOG" || { err "$f does not parse - this program is skipped"; continue; }
    t=$(mktemp) || return 1
    ( _APP_CNT=$t; _APP_END=crashed; trap '_app_leave "$_APP_CNT" "$_APP_END"' EXIT; _app_file "$f"; _APP_END=done ) </dev/null
    _app_back "$t" || err "${f##*/} stopped with an error before its end - the other programs go on"
  done
  info "$n program file(s) in lib/apps gone through; only programs that are installed and named in REQUIRED_SERVICES are reviewed"
  return 0
}
_app_file() { # one file of lib/apps: register, then run what applies here
  local r t k have unit rc names web run always
  _APPS_REG=(); . "$1"
  for r in "${_APPS_REG[@]}"; do
    IFS=$'\x1f' read -r k APP_TITLE have unit rc names APP_SWITCH web run always <<<"$r"
    APP_KEY=$k; [[ $APP_OS == freebsd ]] && unit=$rc
    # shellcheck disable=SC2086
    set -f; set -- $have; set +f
    _app_have "$@" || continue
    # shellcheck disable=SC2086
    set -f; set -- $k ${unit//@\*/} $unit $names; set +f
    _APP_ASKED=1
    if ! _app_required "$@" && ! _app_required_unit "$unit" && ! { [[ $web == yes ]] && _app_required apache2 nginx lighttpd php-fpm 'php*-fpm' php_fpm; }; then
      _APP_ASKED=0   # its settings are corrected (always=yes), but a service nobody asked for is not started
      [[ $always == yes ]] || { info "$APP_TITLE is installed but not in REQUIRED_SERVICES - its settings are not reviewed (add it when the README needs it; 50-services.sh offers to disable what it does not)"; continue; }
    fi
    section "$APP_TITLE ($APP_SWITCH)"
    app_opt "$APP_SWITCH" yes
    [[ $web == yes ]] && unit=""
    _app_isolated "$run" "$unit" || err "$APP_TITLE: its hardener stopped with an error; settings it had not finished are as they were - check this program by hand"
  done
}
_app_isolated() { # function "unit ...": in a subshell; a crash ends that one alone and undoes what was half written -> 1
  local t; t=$(mktemp) || return 1
  ( _APP_CNT=$t; _APP_END=crashed; _APP_T=$(mktemp -d) || exit 1; _APP_INFLIGHT=0; _APP_DEAD=""; _APP_HOPELESS=""; _app_reset
    trap '(( _APP_INFLIGHT )) && { _app_rollback "the script stopped half way" >>"$CP_LOG" 2>&1; _app_dead; }; rm -rf -- "${_APP_T:?}"; _app_leave "$_APP_CNT" "$_APP_END"' EXIT
    _app_resolve "$2"
    declare -F "$1" >/dev/null || { echo "$APP_KEY: there is no function $1"; exit 1; }
    "$1"; (( ${#_APP_OP[@]} )) && app_commit   # settings nobody committed are not lost
    _APP_END=done ) </dev/null
  _app_back "$t"
}

# ---------- collecting settings ----------
_app_reset() {
  declare -gA _APP_COPY=() _APP_PERM=(); _APP_ORDER=(); _APP_OP=(); _APP_NOTE=(); _APP_GRP=(); _APP_DO=(); _APP_NG=0; _APP_TOG=0
  _APP_WHY=""; _APP_REPLAY=${_APP_REPLAY:-0}; _APP_HOW=restart; _APP_CHECK=""; _APP_PROBE=""; _APP_WAIT=$APP_WAIT; _APP_CLOSES=""; _APP_PRE=0
}
_app_now() { local r; r=$(_app_real "$1"); echo "${_APP_COPY[$r]:-$1}"; }      # the working copy when the file has one, else the file
_app_mask() { sed -E 's/((pass[a-z]*|secret(read|write)?|token|psk|api[_-]?key|(bind|root|admin)pw|authtok|masterauth|community6?|stats auth)[^[:alnum:]]+)[^[:space:]].*$/\1.../I; s/(:CL:)[^[:space:]"]+/\1.../g'; }   # passwords stay out of the log (:CL: is 3proxy's)
_app_stage() { # file -> REPLY: its working copy; 2 for a file of the scoring engine, which is never touched
  local r; r=$(_app_real "$1"); is_protected_path "$r" && return 2
  if [[ -z ${_APP_COPY[$r]:-} ]]; then
    REPLY=$(mktemp "$_APP_T/copy.XXXXXX") || return 1
    [[ -e $r ]] && { cat "$r" >"$REPLY" || return 1; }
    _APP_COPY[$r]=$REPLY; _APP_ORDER+=("$r")
  fi
  REPLY=${_APP_COPY[$r]}
}
_app_rec() { # note function args... : remember a wanted change, to be able to do it again on its own
  (( _APP_TOG )) || _APP_NG=$((_APP_NG+1))
  _APP_NOTE+=("$1"); _APP_GRP+=("$_APP_NG"); shift
  local q; printf -v q '%q ' "$@"; _APP_OP+=("$q")
}
app_together() { _APP_NG=$((_APP_NG+1)); _APP_TOG=1; }   # what follows only makes sense together ...
app_apart()    { _APP_TOG=0; }                           # ... up to here

_app_same() { # new old: the same text; the editors end the last line of a file that has no line end there, which is no change
  cmp -s "$1" "$2" || { [[ -s $2 ]] && { cat "$2"; echo; } | cmp -s - "$1"; }
}
# _app_put set|drop SHAPE FILE KEY VALUE|REGEX: edits the working copy. 0 changed (_APP_OLD: the old value), 1 nothing to do, 3 cannot
_app_put() {
  local op=$1 shape=$2 f=$3 k=$4 v=${5:-} w t rc
  _app_stage "$f"; rc=$?; (( rc == 2 )) && return 1; (( rc )) && return 3
  w=$REPLY; t=$(mktemp "$_APP_T/x.XXXXXX") || return 3
  _APP_OLD=$(_app_x "$shape" get "$w" "$k" 2>/dev/null) || _APP_OLD="(not set)"
  _app_x "$shape" "$op" "$w" "$k" "$v" >"$t" 2>>"$CP_LOG"; rc=$?
  if (( rc )); then _APP_XRC=$rc; rm -f "$t"; return 3; fi
  if _app_same "$t" "$w"; then rm -f "$t"; return 1; fi
  if rset_moved "$(_app_real "$f")" "$w" "$t"; then rset_left "$f: $REPLY"; rm -f "$t"; return 1; fi
  if ! _app_sane "$shape" "$w" "$t"; then rm -f "$t"; return 3; fi
  put_back "$t" "$w" || return 3
}
_app_sane() { # shape old new: a file a real parser read before must still be readable (checked when python3 is there)
  local py; [[ $1 == json || $1 == yaml ]] || return 0
  py=$(command -v python3) || return 0
  "$py" -I - "$@" <<'PY' 2>/dev/null
import sys
kind, old, new = sys.argv[1:]
if kind == "json":
    import json; load = json.load
else:
    try: import yaml
    except ImportError: sys.exit(0)
    load = lambda f: list(yaml.compose_all(f, Loader=yaml.SafeLoader))
try: load(open(old, encoding="utf-8"))
except Exception: sys.exit(0)
try: load(open(new, encoding="utf-8"))
except Exception: sys.exit(1)
PY
}
_app_show() { [[ -n ${_APP_SECRET:-} ]] && [[ -n $1 && $1 != "(not set)" ]] && echo "(hidden)" || echo "$1"; }
_app_cannot() { (( _APP_REPLAY )) || report "$APP_TITLE: $1 - the script cannot make this change in the way the file is written; do it by hand"; return 1; }
_app_opts() { # options of app_set and its relatives -> APP_RULES APP_UNSET APP_FIRST and _APP_* flags
  APP_RULES=""; APP_UNSET=""; APP_FIRST=0; _APP_SECRET=""; _APP_CREATE=""; _APP_TAKES=""; _APP_IF=""; _APP_FRONT=""
  local o; for o; do case $o in
    ok=*) APP_RULES+="${o#ok=}"$'\n' ;; unset=ok) APP_UNSET=ok ;; first) APP_FIRST=1 ;; secret) _APP_SECRET=1 ;; create) _APP_CREATE=1 ;;
    value) _APP_TAKES=value ;; front|front=*) _APP_FRONT=$o ;; if=*) _APP_IF=${o#if=} ;; *) echo "$APP_KEY: unknown option '$o'" >&2; return 2 ;; esac; done
  export APP_RULES APP_UNSET APP_FIRST
}

# app_layers FILE...: the files a program reads, in that order, the main one first (conf.d folders). "@" as FILE then stands
# for all of them: a key is corrected in every file that sets it, and goes into the main one when none does.
_APP_LAYERS=()
app_layers() { local f; _APP_LAYERS=("$1"); shift; for f; do [[ -f $f ]] && _APP_LAYERS+=("$f"); done; return 0; }
_app_each() { # function before-args... @ after-args... : once for each layer, as one change
  local fn=$1 x tog=$_APP_TOG a=() b=(); shift
  while [[ $1 != @ ]]; do a+=("$1"); shift; done; shift; b=("$@")
  (( tog )) || app_together
  for x in "${_APP_LAYERS[@]}"; do "$fn" "${a[@]}" "$x" "${b[@]}"; done
  (( tog )) || app_apart
}
_app_set_layers() { # shape key value why options...
  local x any=0 tog=$_APP_TOG; (( tog )) || app_together
  for x in "${_APP_LAYERS[@]}"; do app_get "$1" "$x" "$2" >/dev/null && { any=1; app_set "$1" "$x" "${@:2}"; }; done
  (( any )) || app_set "$1" "${_APP_LAYERS[0]}" "${@:2}"
  (( tog )) || app_apart
}

# app_get SHAPE FILE KEY [first] -> the value in effect (with the changes collected so far); 1 when not set
app_get() {
  local f v x rc=1
  if [[ $2 == @ ]]; then
    for x in "${_APP_LAYERS[@]}"; do v=$(app_get "$1" "$x" "$3" "${4:-}") && { f=$v; rc=0; [[ ${4:-} == first ]] && break; }; done
    (( rc )) || printf '%s\n' "$f"; return $rc
  fi
  f=$(_app_now "$2"); [[ -f $f ]] || return 1; APP_FIRST=$([[ ${4:-} == first ]] && echo 1 || echo 0) _app_x "$1" get "$f" "$3"; }
# app_file PATH... -> the first one that exists
app_file() { local f; for f; do [[ -e $f ]] && { echo "$f"; return 0; }; done; return 1; }

# app_set SHAPE FILE KEY VALUE "why" [ok=RULE]... [unset=ok] [first] [secret] [create]
app_set() {
  local shape=$1 f=$2 k=$3 v=$4 why=$5 rc; [[ $f == @ ]] && { _app_set_layers "$1" "${@:3}"; return; }
  _app_opts "${@:6}" || return 1
  if [[ ! -e $f && -z ${_APP_COPY[$(_app_real "$f")]:-} && -z $_APP_CREATE ]]; then (( _APP_REPLAY )) || info "$APP_TITLE: no file $f - $k not checked"; return 1; fi
  _app_put set "$shape" "$f" "$k" "$v"; rc=$?
  case $rc in
    0) _app_rec "$f: $k: $(_app_show "$_APP_OLD") -> $(_app_show "$v") ($why)" app_set "$@" ;;
    1) return 0 ;;
    *) _app_cannot "$f: $k should be $(_app_show "$v") ($why)" ;;
  esac
}
# app_drop SHAPE FILE KEY "why" [if=REGEX]: comment KEY out (only values that match REGEX, in lower case)
app_drop() {
  local shape=$1 f=$2 k=$3 why=$4 rc; [[ $f == @ ]] && { _app_each app_drop "$@"; return; }
  _app_opts "${@:5}" || return 1
  [[ -e $f || -n ${_APP_COPY[$(_app_real "$f")]:-} ]] || return 0
  _app_put drop "$shape" "$f" "$k" "$_APP_IF"; rc=$?
  case $rc in 0) _app_rec "$f: $k ($(_app_show "$_APP_OLD")) off ($why)" app_drop "$@" ;; 1) return 0 ;; *) _app_cannot "$f: $k should go ($why)" ;; esac
}
# app_edit FILE "why" FUNCTION [ARGS...]: FUNCTION WORKING-COPY ARGS... prints the whole new text of FILE
app_edit() {
  local f=$1 why=$2 fn=$3 w t; [[ $f == @ ]] && { _app_each app_edit "$@"; return; }
  [[ -e $f || -n ${_APP_COPY[$(_app_real "$f")]:-} ]] || return 0
  _app_stage "$f" || return 1; w=$REPLY; t=$(mktemp "$_APP_T/x.XXXXXX") || return 1
  if ! "$fn" "$w" "${@:4}" >"$t" 2>>"$CP_LOG" || [[ ! -s $t && -s $w ]]; then rm -f "$t"; _app_cannot "$f: $why"; return 1; fi
  rset_merge "$(_app_real "$f")" "$w" "$t"
  if _app_same "$t" "$w"; then rm -f "$t"; return 0; fi
  local d; d=$(diff "$w" "$t" | sed -n 's/^< //p' | grep -vE '^[[:space:]]*$' | head -3 | _app_mask | paste -sd'|' -)
  put_back "$t" "$w" || { _app_cannot "$f: $why"; return 1; }
  _app_rec "$f: $why${d:+ [${d:0:160}]}" app_edit "$@"
}
# app_off FILE REGEX "why": comment out the active lines that match (extended regex, against the line in lower case)
app_off() { app_edit "$1" "$3" app_off_stream "$2"; }

# app_rc VAR VALUE "why" [ok=...] [unset=ok]: a variable of rc.conf (FreeBSD), in every file that sets it
_app_rc_files() { # var -> files that set it, /etc/rc.conf when none does
  local f n=0; while IFS= read -r f; do [[ -n $f && -f $f ]] || continue; _app_x sh get "$(_app_now "$f")" "$1" >/dev/null 2>&1 && { echo "$f"; n=1; }
  done < <(printf '%s\n' /etc/rc.conf /etc/rc.conf.local; rc_d_files "$1"); (( n )) || echo /etc/rc.conf; }
# _app_rc_ref VAR TEXT VALUE: TEXT with ${VAR} and $VAR (the whole name only: not the start of $VAR_extra) replaced by VALUE, in
# _APP_RCV; false when TEXT does not use VAR.
_app_rc_ref() { local r=$2 t="" pre post hit=1
  [[ $r == *"\${$1}"* ]] && { r=${r//"\${$1}"/$3}; hit=0; }
  while [[ $r == *"\$$1"* ]]; do pre=${r%%"\$$1"*}; post=${r#*"\$$1"}
    if [[ $post =~ ^[A-Za-z0-9_] ]]; then t+=$pre"\$$1"; else t+=$pre$3; hit=0; fi; r=$post; done
  _APP_RCV=$t$r; return $hit; }
# _app_rc_get VAR: its value as rc.subr ends up with it: the files in the order it reads them, every line of each, and a line
# that builds on the value so far (x_args="$x_args --more", in rc.conf.d) adds to it rather than replacing it.
_app_rc_get() { local v out="" rc=1 f; while IFS= read -r f; do while IFS= read -r v; do
    [[ $v == \"*\" || $v == \'*\' ]] && v=${v:1:${#v}-2}
    _app_rc_ref "$1" "$v" "$out" && { v=$_APP_RCV; v=${v#"${v%%[! ]*}"}; v=${v%"${v##*[! ]}"}; }
    out=$v; rc=0; done < <(_app_x sh all "$(_app_now "$f")" "$1" 2>/dev/null); done < <(_app_rc_files "$1")
  (( rc )) && out=$(sh_get /etc/defaults/rc.conf "$1" 2>/dev/null) && rc=0; printf '%s\n' "$out"; return $rc; }
_app_rc_put() { local f rc any=1 old; old=$(_app_rc_get "$1") || old="(not set)"; while IFS= read -r f; do _app_put set sh "$f" "$1" "$2"; rc=$?; (( rc == 0 )) && any=0; (( rc == 3 )) && return 3; done < <(_app_rc_files "$1"); _APP_OLD=$old; return $any; }
app_rc() {
  [[ $APP_OS == freebsd ]] || return 0
  local k=$1 v=$2 why=$3 rc; _app_opts "${@:4}" || return 1
  _app_rc_put "$k" "$v"; rc=$?
  case $rc in 0) _app_rec "rc.conf: $k: $(_app_show "$_APP_OLD") -> $(_app_show "$v") ($why)" app_rc "$@" ;; 1) return 0 ;; *) _app_cannot "rc.conf: $k should be $(_app_show "$v") ($why)" ;; esac
}

# app_dropin KEY VALUE "why" [ok=...] [unset=ok]: a property of the service's systemd unit (Linux). KEY: "User" (in [Service])
# or "[Unit]Key". Lines an administrator's drop-in sets otherwise are commented out; when that is not enough, our own
# drop-in sets it. Only for keys with one value and for ExecStart.
app_dropin() {
  [[ $APP_OS == linux && -n $APP_UNIT ]] || return 0
  local k=$1 v=$2 why=$3 cur changed_=1 f; _app_opts "${@:4}" || return 1
  [[ $k == \[* ]] || k="[Service]$k"
  rset_arg_kept unit "$k" && return 0
  cur=$(_app_prop_get "$APP_UNIT" "$k")
  if [[ -z $cur && $APP_UNSET == ok ]] || _app_good "$cur" "$v"; then return 0; fi
  while IFS= read -r f; do
    [[ $f == /etc/* || $f == /run/* ]] && [[ $f != "$(_app_dropin_file "$APP_UNIT")" ]] || continue
    is_pkg_file "$f" && continue
    _app_put drop unit "$f" "$k" && changed_=0
  done < <(_app_unit_drops "$APP_UNIT")
  if ! _app_good "$(_app_prop_get "$APP_UNIT" "$k")" "$v"; then _app_own_dropin "$k" "$v" || return 1; changed_=0; fi
  (( changed_ )) || _app_rec "$APP_UNIT.service: ${k#*\]}: $(_app_show "${cur:-(not set)}") -> $(_app_show "$v") ($why)" app_dropin "$@"
}
_app_own_dropin() { # "[Section]Key" value: in the administrator's file that sets the key last, else in our own
  local f="" s k t x; while IFS= read -r x; do [[ -n $x ]] && _app_x unit get "$(_app_now "$x")" "$1" >/dev/null && f=$x; done < <(_app_unit_main "$APP_UNIT"; _app_unit_drops "$APP_UNIT")
  [[ $f == /etc/* ]] || f=$(_app_dropin_file "$APP_UNIT")
  s=${1#\[}; k=${s#*\]}; s=${s%%\]*}
  _app_stage "$f" || return 1; t=$(mktemp "$_APP_T/x.XXXXXX") || return 1
  _app_dropin_stream "$REPLY" "$s" "$k" "$2" >"$t" && put_back "$t" "$REPLY"
}
_app_good() { # present wanted (and APP_RULES) : the same test the editors make
  # shellcheck disable=SC2016
  _AF=eq _AO=get _AK="" _AS="" _AV=$2 _AR="" _AC=$1 LC_ALL=C awk "$_APP_AWK"'END { exit !good(ENVIRON["_AC"]) }' /dev/null
}

# app_user ACCOUNT "why" [own="DIR ..."]: the service runs as ACCOUNT again when somebody changed that (User=root in a drop-in,
# NAME_user in rc.conf). A program that starts as root and changes its account by itself is left alone. own: folders
# (or single files) whose root-owned files go to ACCOUNT first (written while it ran as root), or it could not start.
app_user() {
  local a=$1 why=$2 own="" v f hit=1 k; [[ ${3:-} == own=* ]] && own=${3#own=}
  id "$a" >/dev/null 2>&1 || return 0
  [[ -n $APP_UNIT ]] || return 0
  if [[ $APP_OS == freebsd ]]; then
    k=${APP_UNIT//-/_}_user; v=$(_app_rc_get "$k") || return 0
    [[ $v == "$a" ]] && return 0
    _app_opts; _app_rc_put "$k" "$a" || return 1; hit=0
  else
    v=$(_app_prop_get "$APP_UNIT" "[Service]User"); [[ -z $v || $v == "$a" ]] && return 0
    _app_opts
    while IFS= read -r f; do
      [[ $f == /etc/* || $f == /run/* ]] || continue
      for k in User Group; do _app_put drop unit "$f" "[Service]$k" && hit=0; done
    done < <(_app_unit_drops "$APP_UNIT")
    k=$(_app_prop_get "$APP_UNIT" "[Service]User")
    # Empty now: the package's own unit names no account, so the program changes it by itself.
    if [[ -n $k && $k != "$a" ]]; then _app_own_dropin "[Service]User" "$a" && _app_own_dropin "[Service]Group" "$(id -gn "$a")"; hit=0; fi
  fi
  (( hit )) && return 0
  _APP_DO+=("$(printf '%q ' _app_chown "$a" $own)"$'\t'"_app_chown_back ")
  _app_rec "$APP_UNIT runs as $v -> $a ($why)" app_user "$@"
}
# A log or data folder comes from the program's settings and can be one that others use too (/var/log): never all of that.
_app_shared() { # folder
  case $(_app_real "$1") in /|/bin|/boot|/dev|/dev/*|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/proc/*|/root|/run|/sbin|/srv|/sys|/sys/*|/tmp|/usr|/usr/bin|/usr/home|/usr/lib|/usr/libexec|/usr/sbin|/usr/share|\
    /usr/local|/usr/local/bin|/usr/local/etc|/usr/local/lib|/usr/local/libexec|/usr/local/sbin|/usr/local/share|/usr/local/www|/var|/var/cache|/var/db|/var/lib|/var/log|/var/run|/var/spool|/var/tmp|/var/www) return 0 ;; esac
  return 1
}
_app_chown() { # account folder|file... : what root owns there
  local a=$1 d; shift
  for d; do
    [[ -e $d ]] || continue
    if [[ -d $d ]] && _app_shared "$d"; then echo "$d is not only this program's: owners left as they are"; continue; fi
    find -H "$d" -user root -print0 >>"$_APP_T/chowned"   # for the way back: exactly these
    find -H "$d" -user root -exec chown -h "$a" {} +   # -H: the data folder may be a link to another disk
  done; return 0
}
_app_chown_back() { if [[ -s $_APP_T/chowned ]]; then xargs -0 chown -h root <"$_APP_T/chowned"; fi; return 0; }
_app_chown_again() { local d; for d in "${_APP_DO[@]}"; do [[ $d == _app_chown\ * ]] && eval "${d%%$'\t'*}"; done; return 0; }

# app_arg WHERE OPTION VALUE "why" [ok=...] [unset=ok] [front[=WORD]]: an option on the service's command line.
# WHERE: "FILE:VAR" (/etc/default/x:ARGS), "rc:VAR" (rc.conf), "unit" (ExecStart of the systemd unit).
# OPTION: "--web.listen-address", or spellings of one option "-l|--listen". VALUE "-": a flag without a value.
# A new option goes to the end; "front": directly behind the program (behind WORD, "git daemon"), for programs that take
# every word after the first folder or file name for another one.
_app_arg_get() { case $1 in rc:*) _app_rc_get "${1#rc:}" || _app_rcd_default "${1#rc:}" ;; unit) _app_prop_get "$APP_UNIT" "[Service]ExecStart" ;; *) app_get sh "${1%:*}" "${1##*:}" ;; esac; }
_app_rcd_default() { # var -> the value the rc.d script gives it when rc.conf does not (": ${x_flags:="-a -b"}")
  local d f; for d in /usr/local/etc/rc.d /etc/rc.d; do f=$d/$APP_UNIT; [[ -f $f ]] || continue
    sed -n -E 's/^[[:space:]]*:[[:space:]]*\$\{'"$1"':?=(.*)\}[[:space:]]*$/\1/p' "$f" | head -1 | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; return 0; done; return 1
}
_app_arg_put() { # where string
  local -x APP_RULES="" APP_UNSET="" APP_FIRST=0
  # rc.conf is read before the rc.d script sets its own variables, so a default built from those cannot be copied there.
  [[ $1 == rc:* && $2 == *\$* ]] && return 3
  case $1 in rc:*) _app_rc_put "${1#rc:}" "$2" ;; unit) _app_own_dropin "[Service]ExecStart" "$2" ;; *) _app_put set sh "${1%:*}" "${1##*:}" "$2" ;; esac
}
app_arg_get() { local s; s=$(_app_arg_get "$1") && _app_args get "$s" "$2"; }
_app_arg_here() { case $1 in rc:*) [[ $APP_OS == freebsd ]] ;; unit) [[ $APP_OS == linux && -n $APP_UNIT ]] ;; *) [[ -f ${1%:*} ]] ;; esac; }
app_arg() {
  local w=$1 o=$2 v=$3 why=$4 s cur had=1 rc; _app_arg_here "$w" || return 0
  rset_arg_kept "$w" "$o" && return 0
  _app_opts "${@:5}" || return 1
  s=$(_app_arg_get "$w"); cur=$(_app_args get "$s" "$o") && had=0
  if (( had )); then [[ $APP_UNSET == ok ]] && return 0; elif [[ $v == - ]] || _app_good "$cur" "$v"; then return 0; fi
  _app_arg_put "$w" "$(_app_args set "$s" "$o" "$v" "$([[ -n $_APP_FRONT ]] && { [[ $w == unit || $_APP_FRONT == front=* ]] && echo "$_APP_FRONT" || echo front0; })")"; rc=$?
  case $rc in 0) : ;; 1) return 0 ;; *) _app_cannot "$w: $o should be $(_app_show "$v") ($why)"; return 1 ;; esac
  (( had )) && cur="(not set)"
  _app_rec "${w/#unit/$APP_UNIT.service}: $o: $(_app_show "$cur") -> $(_app_show "$v") ($why)" app_arg "$@"
}
# app_arg_drop WHERE OPTION "why" [value] [if=REGEX]: the option away; "value": the word behind it belongs to it
app_arg_drop() {
  local w=$1 o=$2 why=$3 s cur rc; _app_arg_here "$w" || return 0
  rset_arg_kept "$w" "$o" && return 0
  _app_opts "${@:4}" || return 1
  s=$(_app_arg_get "$w"); cur=$(_app_args get "$s" "$o") || return 0
  [[ -n $_APP_IF ]] && ! [[ ${cur,,} =~ $_APP_IF ]] && return 0
  _app_arg_put "$w" "$(_app_args drop "$s" "$o" "$_APP_TAKES")"; rc=$?
  case $rc in 0) : ;; 1) return 0 ;; *) _app_cannot "$w: $o should go ($why)"; return 1 ;; esac
  _app_rec "${w/#unit/$APP_UNIT.service}: $o ${cur:+$(_app_show "$cur") }off ($why)" app_arg_drop "$@"
}

# app_secret FILE ACCOUNT "why": a file with passwords or keys: others cannot read it, ACCOUNT (the service's own) still can.
# app_nowrite FILE "why": only its owner can change it. An owner who is an ordinary user becomes root in both.
_app_system_owner() { local n; [[ $1 == root ]] && return 0; n=$(id -u "$1" 2>/dev/null) || return 1; (( n < ${UID_MIN:-1000} || n >= 60000 )); }
_app_perm_now() { # file -> "mode owner group", with what was asked for already
  if [[ -n ${_APP_PERM[$1]:-} ]]; then echo "${_APP_PERM[$1]}"; elif [[ -e $1 ]]; then echo "$(_app_fmode "$1") $(_app_fowner "$1") $(_app_fgroup "$1")"; elif [[ -n ${_APP_COPY[$1]:-} ]]; then echo "644 root $(id -gn root)"; else return 1; fi; }
app_secret() {
  local f a=$2 why=$3 m o g no ng nm; f=$(_app_real "$1"); m=$(_app_perm_now "$f") || return 0
  id "$a" >/dev/null 2>&1 || { app_nowrite "$f" "$why"; return; }
  read -r m o g <<<"$m"; no=$o; ng=$g; nm=$m
  _app_system_owner "$o" || { [[ $o == "$a" ]] || no=root; }
  if (( 8#$m & 8#027 )) || [[ $no != "$o" ]]; then
    nm=$(printf '%o' $(( 8#$m & 8#640 | 8#400 )))
    if [[ $no != "$a" ]]; then ng=$(id -gn "$a"); nm=$(printf '%o' $(( 8#$nm | 8#040 ))); fi
  fi
  _app_perm "$f" "$m" "$o" "$g" "$nm" "$no" "$ng" "$why" app_secret "$@"
}
app_nowrite() {
  local f why=$2 m o g no nm; f=$(_app_real "$1"); m=$(_app_perm_now "$f") || return 0
  read -r m o g <<<"$m"; no=$o
  _app_system_owner "$o" || no=root
  nm=$(printf '%o' $(( 8#$m & ~8#022 )))
  _app_perm "$f" "$m" "$o" "$g" "$nm" "$no" "$g" "$why" app_nowrite "$@"
}
_app_perm() { # file mode owner group new-mode new-owner new-group why op...
  local m o g; rset_perm_kept "$@"; read -r m o g <<<"$REPLY"
  [[ "$2 $3 $4" == "$m $o $g" ]] || is_protected_path "$1" && return 0
  _APP_PERM[$1]="$m $o $g"; _app_rec "$1: $3:$4 $2 -> $o:$g $m ($8)" "${@:9}"
}

# app_do "what" FUNCTION [UNDO-FUNCTION] [ARGS...]: a step that is no file edit (a command of the program). It runs when the files
# are in place, before the restart; UNDO-FUNCTION (or "-") takes it back when the service does not come up. FUNCTION must
# only be asked for when it is needed: check first, or a second run does it again.
app_do() { local what=$1 fn=$2 un=${3:--}; _APP_DO+=("$(printf '%q ' "$fn" "${@:4}")"$'\t'"$([[ $un == - ]] || printf '%q ' "$un" "${@:4}")"); _app_rec "$what" app_do "$@"; }

# app_password LABEL -> a new password, the same one for the same LABEL in this run; written to generated-passwords.txt when it was used.
app_password() {
  local p; is_apply || { echo "new-password-from-apply"; return 0; }
  p=$(awk -F'\t' -v l="$1" '$1 == l { print $2; exit }' "$_APP_T/pw" 2>/dev/null)
  if [[ -z $p ]]; then p=$(openssl rand -base64 48 2>/dev/null | tr -dc 'A-Za-z0-9'); p=${p:0:24}; [[ -n $p ]] || p=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)
    ( umask 077; printf '%s\t%s\n' "$1" "$p" >>"$_APP_T/pw" ); fi
  echo "$p"
}
_app_pw_save() {
  local l p d=$CP_STATE_DIR/cp-state; [[ -f $_APP_T/pw ]] || return 0
  while IFS=$'\t' read -r l p; do
    grep -qxF -- "$p" "$_APP_T/pw.saved" 2>/dev/null && continue
    [[ "${_APP_OP[*]}" == *"$p"* ]] || grep -qF -- "$p" "${_APP_COPY[@]}" /dev/null 2>/dev/null || continue
    ( umask 077; mkdir -p "$d"; printf '%s  %s:%s\n' "$(date '+%F %T')" "$l" "$p" >>"$d/generated-passwords.txt" ); info "new password for $l: see $d/generated-passwords.txt"
    echo "$p" >>"$_APP_T/pw.saved"
  done <"$_APP_T/pw"
}
# app_upto N -> an ok= rule for the whole numbers 1 to N (0 is "no limit" to many programs, so "<=N" would let it pass).
# Every number goes into the pattern, so N is at most APP_UPTO_MAX (one argument may be 128 KB at most); above it, or
# when N is not a whole number from 1, it prints nothing and fails. app_upto_max prints that limit.
app_upto_max() { echo 10000; }
app_upto() {
  local i r="" max; max=$(app_upto_max)
  [[ $1 =~ ^[1-9][0-9]*$ ]] && (( ${#1} <= ${#max} && $1 <= max )) || return 1
  for ((i = 1; i <= $1; i++)); do r+="${r:+|}$i"; done
  echo "~^($r)\$"
}
# app_weak_password VALUE [WORD...]: true for an empty, short, well-known or default password (WORD: names it must not be)
app_weak_password() {
  local v=${1,,} w; (( ${#v} < 10 )) && return 0
  for w in password passw0rd changeme administrator qwertyuiop letmein 1234567890 default "${APP_KEY,,}" "${@:2}"; do [[ -n $w ]] && [[ $v =~ ^[^a-z0-9]*"${w,,}"[0-9!.@#\$_-]*$ ]] && return 0; done
  return 1
}
# app_http URL -> the HTTP status code (000: no answer), with what the machine has
app_http() {
  if command -v curl >/dev/null; then curl -ksS -m 10 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null
  elif command -v python3 >/dev/null; then python3 -I -c 'import ssl,sys,urllib.request as u,urllib.error as e
c=ssl._create_unverified_context()
try: print(u.urlopen(sys.argv[1],timeout=10,context=c).status)
except e.HTTPError as x: print(x.code)
except Exception: print("000")' "$1"
  elif command -v fetch >/dev/null; then fetch -q -T 10 -o /dev/null "$1" >/dev/null 2>&1 && echo 200 || echo 000
  else echo 000; fi; echo
}
app_http_ok() { local c; c=$(app_http "$1"); [[ $c == [234]* ]]; }   # a login page or "forbidden" is an answer too

# ---------- writing them ----------
# app_commit [check="COMMAND"] [how=restart|reload|none] [wait=SECONDS] [closes="PORT ..."] [probe="COMMAND"] [done="text"]
# check: the program's own config test, run on the files in place; it must pass. closes: ports that may be gone afterwards.
# probe: must succeed afterwards when it did before. done: the line when nothing is to do.
app_commit() {
  local o okt="every setting the script knows is as it should be" files="" n f
  for o; do case $o in check=*) _APP_CHECK=${o#*=} ;; how=*) _APP_HOW=${o#*=} ;; wait=*) _APP_WAIT=${o#*=} ;; closes=*) _APP_CLOSES=${o#*=} ;; probe=*) _APP_PROBE=${o#*=} ;; done=*) okt=${o#*=} ;;
    *) echo "$APP_KEY: unknown app_commit option '$o'" >&2 ;; esac; done
  n=${#_APP_OP[@]}
  if (( n == 0 )); then ok "$APP_TITLE: $okt"; _app_reset; return 0; fi
  for o in "${_APP_NOTE[@]}"; do info "$APP_TITLE: $o"; done
  if [[ ${!APP_SWITCH:-yes} == [Nn][Oo] ]]; then report "$APP_TITLE: $n setting(s) above left as they are ($APP_SWITCH=no)"; _app_reset; return 0; fi
  forensics_gate "edit the settings of $APP_TITLE" || { _app_reset; return 0; }
  for f in "${_APP_ORDER[@]}"; do cmp -s "${_APP_COPY[$f]}" "$f" 2>/dev/null || files+=" $f"; done
  local desc="$APP_TITLE: $n setting(s)${files:+ in$files}"
  case $_APP_HOW in none) : ;; *) [[ -n $APP_UNIT ]] && desc+=" ($_APP_HOW; put back if it does not come up again)" ;; esac
  _app_stale
  if ! is_apply; then would "$desc"; _app_reset; return 0; fi
  _APP_WENT=""
  if _app_apply >>"$CP_LOG" 2>&1; then changed "$desc"; _app_went; _app_pw_save; _app_reset; return 0; fi
  local why=$_APP_WHY; if [[ -n $_APP_DEAD ]]; then _app_dead; _app_reset; return 1; fi
  info "$APP_TITLE: not accepted: $why - everything is back as it was"
  # One setting this version does not know must not cost the others.
  local -a ops=("${_APP_OP[@]}") grp=("${_APP_GRP[@]}"); local how=$_APP_HOW chk=$_APP_CHECK prb=$_APP_PROBE wt=$_APP_WAIT cl=$_APP_CLOSES g i done_=0 t0=$SECONDS last pre=$_APP_PRE left=0
  last=${grp[n-1]}
  if (( grp[0] == last )); then if (( pre )); then _app_broken "$n" "$chk"; else err "FAILED: $desc: $why"; fi; _app_reset; return 1; fi
  info "$APP_TITLE: trying the settings one at a time"
  for (( g = grp[0]; g <= last; g++ )); do
    _APP_REPLAY=1; _app_reset; app_together
    for (( i = 0; i < n; i++ )); do (( grp[i] == g )) && eval "${ops[i]}"; done
    _APP_REPLAY=0; (( ${#_APP_OP[@]} )) || continue
    if (( SECONDS - t0 > 300 )); then report "$APP_TITLE: not tried any more (this took 5 minutes): ${_APP_NOTE[*]}"; continue; fi
    _APP_HOW=$how; _APP_CHECK=$chk; _APP_PROBE=$prb; _APP_WAIT=$wt; _APP_CLOSES=$cl; o="${_APP_NOTE[*]}"
    _APP_WENT=""
    if _app_apply >>"$CP_LOG" 2>&1; then changed "$APP_TITLE: $o"; _app_went; done_=$((done_+1)); _app_pw_save
    elif (( _APP_PRE )); then left=$((left+${#_APP_OP[@]}))   # said once, below
    else report "$APP_TITLE: refused and put back: $o - $_APP_WHY"; [[ -n $_APP_DEAD ]] && { _app_dead; break; }; fi
  done
  _app_reset
  if (( left )); then _app_broken "$left" "$chk"; (( done_ )); return; fi
  (( done_ )) || { err "FAILED: $desc: $why"; return 1; }
}
_app_went() { [[ -n ${_APP_WENT// } ]] && info "$APP_TITLE: no longer listening, as the change allows:$_APP_WENT"; _APP_WENT=""; return 0; }
_app_broken() { # number-of-settings check: the program's settings were broken before this run, so nothing could be tried
  report "$APP_TITLE: its config test ($2) already fails with the settings as they are, so $1 setting(s) above were not made - repair that by hand (the test says where), then run this again"
}
# A program without a config test whose settings somebody changed after it started: it runs with the old ones, and the restart
# shows for the first time whether the file is any good. Then neither the new nor the old settings bring it back.
_APP_STALE=""
_app_stale() {
  local f p t now start=""; _APP_STALE=""
  [[ -z $_APP_CHECK && $_APP_HOW != none ]] && (( ${#APP_UNITS[@]} )) || return 0
  p=$(_app_pids "${APP_UNITS[@]}" | tr '\n' ' '); [[ -n ${p// } ]] || return 0
  now=$(date +%s)
  # shellcheck disable=SC2086
  for t in $(for f in $p; do ps -o etimes= -p "$f" 2>/dev/null; done); do t=$((now - t)); [[ -z $start ]] || (( t < start )) && start=$t; done
  [[ -n $start ]] || return 0
  for f in "${_APP_ORDER[@]}"; do t=$(stat -c %Y "$f" 2>/dev/null || stat -f %m "$f" 2>/dev/null) || continue; (( t > start + 2 )) && _APP_STALE+=" $f"; done
  [[ -z $_APP_STALE ]] || info "$APP_TITLE:$_APP_STALE changed after the program started, and it has no config test: if it does not come up again, the file was broken before this run (a restart by hand before the apply run shows it)"
}
_app_dead() { # the service does not even come up with its old settings
  local u; [[ -n $_APP_DEAD ]] || return 0
  err "$APP_TITLE: $_APP_DEAD does not come up again, although its old settings are back - look at it now${_APP_STALE:+; it still ran with older settings, so look in$_APP_STALE for a line that was wrong before this run}"
  is_apply && printf '[%s] %s\n' "$CP_CAT" "required service $_APP_DEAD is not running" >>"$CP_WARN"
  [[ $APP_OS == linux ]] && for u in $_APP_DEAD; do unit_journal "$u" "after the settings went back"; done
  _APP_DEAD=""
}
_app_try() { # command string: a function of this shell, or a program with a time limit. Many config tests print the settings,
  local w=${1%% *}   # passwords included: masked
  if [[ $(type -t "$w") == function ]]; then eval "$1" </dev/null; else timeout 90 "$BASH" -c "$1" </dev/null; fi 2>&1 | _app_mask
  return "${PIPESTATUS[0]}"
}
_app_reload_units() { [[ $APP_OS == linux ]] && [[ " ${_APP_ORDER[*]} " == *"/systemd/system/"* ]] && systemctl daemon-reload; return 0; }
_app_apply() { # everything collected, or nothing. Output goes to the log; _APP_WHY says why not
  local f u i d pre=0 prb=0 down=() dead=() what m o g rc end
  : >"$_APP_T/chowned"; _APP_WHY=""; _APP_UP=(); _APP_BEFORE=""; _APP_SAVED=(); _APP_NEWF=(); _APP_NEWD=(); _APP_UNDO=()
  _APP_SAVE=$(mktemp -d "$_APP_T/save.XXXXXX") || { _APP_WHY="no temporary folder"; return 1; }
  for u in "${APP_UNITS[@]}"; do if _app_running "$u"; then _APP_UP+=("$u"); else down+=("$u"); fi; done
  [[ $_APP_HOW == none ]] || _APP_BEFORE=$(_app_ports "${_APP_UP[@]}")
  [[ -n $_APP_CHECK ]] && { _app_try "$_APP_CHECK"; pre=$?; }
  [[ -n $_APP_PROBE ]] && _app_try "$_APP_PROBE" && prb=1
  _APP_INFLIGHT=1; i=0
  for f in "${_APP_ORDER[@]}" "${!_APP_PERM[@]}"; do
    [[ -z ${_APP_PERM[$f]:-} ]] && [[ -e $f ]] && cmp -s "${_APP_COPY[$f]}" "$f" && continue
    [[ -z ${_APP_PERM[$f]:-} && ! -e $f && ! -s ${_APP_COPY[$f]} ]] && continue
    in_list "$f" "${_APP_SAVED[@]}" "${_APP_NEWF[@]}" && continue
    if [[ -d $f ]]; then   # a folder: only its mode and owner change, and only they are kept
      i=$((i+1)); d=$_APP_SAVE/$i; mkdir "$d" && chown "$(_app_fowner "$f"):$(_app_fgroup "$f")" "$d" && chmod "$(_app_fmode "$f")" "$d" || { _app_rollback "cannot note the mode of $f"; return 1; }
      _APP_SAVED+=("$f"); echo "$f was $(_app_fmode "$f") $(_app_fowner "$f"):$(_app_fgroup "$f")"
    elif [[ -e $f ]]; then
      i=$((i+1)); backup_file "$f" && cp -p "$f" "$_APP_SAVE/$i" || { _app_rollback "cannot copy $f"; return 1; }; _APP_SAVED+=("$f")
    else
      d=$(dirname "$f"); [[ -d $d ]] || { mkdir -p "$d" && _APP_NEWD+=("$d"); }
      _APP_NEWF+=("$f"); ( umask 077; : >"$f" ) || { _app_rollback "cannot write $f"; return 1; }
      [[ -n ${_APP_PERM[$f]:-} ]] || chmod 644 "$f"
    fi
    if [[ -n ${_APP_COPY[$f]:-} ]] && ! cmp -s "${_APP_COPY[$f]}" "$f"; then
      echo "--- $f"; diff "$f" "${_APP_COPY[$f]}" | _app_mask
      cat "${_APP_COPY[$f]}" >"$f" || { _app_rollback "cannot write $f"; return 1; }
    fi
    if [[ -n ${_APP_PERM[$f]:-} ]]; then
      read -r m o g <<<"${_APP_PERM[$f]}"
      { chown "$o:$g" "$f" && chmod "$m" "$f"; } || { _app_rollback "cannot change the mode of $f"; return 1; }
    fi
  done
  for d in "${_APP_DO[@]}"; do
    what=${d%%$'\t'*}; _APP_UNDO+=("${d#*$'\t'}")
    eval "$what" </dev/null || { _app_rollback "this step failed: $what"; return 1; }
  done
  _app_reload_units
  if [[ -n $_APP_CHECK ]]; then
    # A test that fails is never followed by a restart, not even when it failed before: a program that still runs with
    # settings it read earlier would not come up again. 127: the test program is not there.
    _app_try "$_APP_CHECK"; rc=$?
    if (( rc && rc != 127 )); then
      # Nothing was restarted yet, so putting the files back is all there is to undo.
      _APP_UP=(); _APP_PRE=$(( pre != 0 )); (( pre )) && f="its config test ($_APP_CHECK) already fails with the settings as they are - repair that by hand first" || f="its config test refuses the new settings"
      _app_rollback "$f"; return 1
    fi
  fi
  if [[ $_APP_HOW != none ]] && (( ${#_APP_UP[@]} )); then
    # Many write their state as they end, the old process still as root; the new one could not read it and would not start.
    # On Linux a stop would take the units that need this one with it, so there it is put right behind the restart only.
    if [[ $APP_OS == freebsd && " ${_APP_DO[*]}" == *" _app_chown "* ]]; then
      for u in "${_APP_UP[@]}"; do _app_limit service "$u" onestop; done; _app_chown_again
    fi
    _app_bounce || { _app_rollback "$_APP_WHY"; return 1; }
    _app_chown_again
  elif [[ $_APP_HOW != none ]] && (( _APP_ASKED )); then
    # It was down before, so a failing start alone says nothing about these settings: the old ones are tried as well.
    dead=(); for u in "${down[@]}"; do _app_start "$u" && echo "$u was not running; started"; done
    if [[ -z ${_APP_HOPELESS:-} ]] && (( ${#down[@]} )); then
      sleep "$APP_SETTLE"; for u in "${down[@]}"; do _app_enabled "$u" && ! _app_running "$u" && dead+=("$u"); done
    fi
    if (( ${#dead[@]} )); then
      _app_rollback "${dead[*]} does not start with the new settings, but does with the old ones"
      for u in "${dead[@]}"; do _app_start "$u"; done; sleep "$APP_SETTLE"
      for u in "${dead[@]}"; do _app_running "$u" && return 1; done
      _APP_HOPELESS=1; echo "${dead[*]}: does not start with the old settings either"; _app_apply; return
    fi
  fi
  if (( prb )); then
    # One try a second. A server that takes the connection and never answers costs ten seconds a try: when the time is up,
    # five tries are enough (not fewer: a first answer, of a name server for example, can be slow).
    i=0; end=$((SECONDS + _APP_WAIT))
    until _app_try "$_APP_PROBE"; do i=$((i+1)); (( i >= _APP_WAIT || (i >= 5 && SECONDS >= end) )) && { _app_rollback "it does not answer as before ($_APP_PROBE)"; return 1; }; sleep 1; done
  fi
  _APP_INFLIGHT=0; return 0
}
# A port this program closes on purpose (its socket gone, or moved to this machine) may still have the allow rule
# 40-firewall.sh gave it earlier in the run: run-all.sh runs 40-firewall.sh once more at the end, which lets in only what
# listens beyond loopback then.
APP_FW_AGAIN="${CP_STATE_DIR:-/root}/cp-state/firewall-again"
_app_fw_again() {
  [[ -n ${_APP_CLOSES// } ]] || return 0
  mkdir -p "${APP_FW_AGAIN%/*}" && printf '%s %s\n' "$APP_TITLE" "$_APP_CLOSES" >>"$APP_FW_AGAIN"; return 0
}
# _app_port_kept "tcp/80": a port that must keep listening whatever "closes *" says: the README's firewall list lets it in
# (UFW_ALLOW, FW_ALLOW), or it is the usual port of a required program being restarted, where the scripts know that port.
_app_port_in() { # "tcp/80" then "80", "80/tcp", "8000:8010/tcp" or a rule that ends in one of them
  local n=${1#*/} q=${1%%/*} w a b pr; shift
  for w in $*; do
    [[ $w =~ ^([0-9]+)(:([0-9]+))?(/(tcp|udp))?$ ]] || continue
    a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[3]:-$a}; pr=${BASH_REMATCH[5]}
    (( n >= a && n <= b )) && [[ -z $pr || $pr == "$q" ]] && return 0
  done; return 1
}
_app_port_kept() {
  local u f; listen_port_allowed "${1#*/}/${1%%/*}" && return 0
  for u in "${_APP_UP[@]}"; do
    [[ " ${REQUIRED_SERVICES[*]:-} " == *" ${u%.service} "* ]] || continue
    for f in usual_ports svc_ports; do declare -F "$f" >/dev/null && _app_port_in "$1" $("$f" "${u%.service}" 2>/dev/null) && return 0; done
    [[ ${u%.service} == ssh || ${u%.service} == sshd ]] && _app_port_in "$1" "${SSH_PORTS:-22}/tcp" && return 0
  done; return 1
}
_app_bounce() { # [back]: restart what was running; it must run and listen as before. After a put-back ("back") running is enough:
  # a port can stay away for a reason outside these settings (this run removed the program behind it), and then the program is not dead,
  # unless that port is one that must keep listening (_app_port_kept). "closes *" lets any port go but those.
  local u bad miss keep p end; for u in "${_APP_UP[@]}"; do _app_restart "$u" || echo "restart of $u: exit $?"; done
  end=$((SECONDS + _APP_WAIT))
  while :; do
    bad=""; for u in "${_APP_UP[@]}"; do _app_running "$u" || bad+=" $u"; done; miss=""
    if [[ -z $bad ]]; then
      for p in $(comm -23 <(printf '%s\n' "$_APP_BEFORE") <(_app_ports "${_APP_UP[@]}")); do
        [[ " $_APP_CLOSES " == *" ${p#*/} "* ]] && continue
        [[ " $_APP_CLOSES " == *" * "* ]] && ! _app_port_kept "$p" && { [[ " $_APP_WENT " == *" $p "* ]] || _APP_WENT+=" $p"; continue; }
        _app_port_unknown "$p" || miss+=" $p"; done
      if [[ -n $miss && ${1:-} == back ]]; then
        keep=""; for p in $miss; do _app_port_kept "$p" && keep+=" $p"; done
        if [[ -z $keep ]]; then echo "put back: it runs, but nothing listens on$miss as before"; miss=""; else miss=$keep; fi
      fi
      if [[ -z $miss ]]; then
        sleep "$APP_SETTLE"; for u in "${_APP_UP[@]}"; do _app_running "$u" || bad+=" $u"; done
        [[ -z $bad ]] && { _app_fw_again; return 0; }
      fi
    fi
    if (( SECONDS >= end )) || { [[ $APP_OS == linux && -n $bad ]] && systemctl is-failed --quiet ${bad}; }; then break; fi
    sleep 1
  done
  if [[ -n $bad ]]; then _APP_WHY="$(echo $bad) did not run with the new settings"; else _APP_WHY="nothing listened on$miss any more"; fi
  [[ $APP_OS == linux ]] && for u in "${_APP_UP[@]}"; do journalctl -u "$u" -n 8 --no-pager 2>/dev/null | _app_mask; done
  return 1
}
_app_rollback() { # why: every file, mode and step back, the service as it was
  local f i=0 d; _APP_WHY=$1; echo "putting back: $1"
  for (( d = ${#_APP_UNDO[@]} - 1; d >= 0; d-- )); do [[ -n ${_APP_UNDO[d]} ]] && eval "${_APP_UNDO[d]}" </dev/null; done
  for f in "${_APP_SAVED[@]}"; do i=$((i+1)); [[ -d $f ]] || cat "$_APP_SAVE/$i" >"$f"; chown "$(_app_fowner "$_APP_SAVE/$i"):$(_app_fgroup "$_APP_SAVE/$i")" "$f"; chmod "$(_app_fmode "$_APP_SAVE/$i")" "$f"; done
  for f in "${_APP_NEWF[@]}"; do rm -f -- "$f"; done
  for d in "${_APP_NEWD[@]}"; do rmdir "$d" 2>/dev/null; done
  _APP_INFLIGHT=0; _app_reload_units
  if [[ $_APP_HOW != none ]] && (( ${#_APP_UP[@]} )); then
    _app_bounce back || _APP_DEAD="${_APP_UP[*]}"
  fi
  _APP_WHY=$1; return 0
}
