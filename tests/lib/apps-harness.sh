#!/usr/bin/env bash
# tests/lib/apps-harness.sh - for the tests of lib/apps/*.sh (tests/sh/test-app-*.sh). Source it; it runs one program file
# of lib/apps the way module 110 does, as Linux or as FreeBSD, in a throwaway container with stand-ins for systemctl
# or for service, stat, pkg and sockstat. docs/apps-hardeners.md shows how to use it.
#
#   apps_need COMMAND PACKAGE ...        installs the packages when COMMAND is missing (the test ends with SKIP when that fails)
#   apps_env linux|freebsd PROGRAM       start over: which system, which lib/apps/PROGRAM.sh
#   apps_conf 'LINE' ...                 the lines of config.conf (REQUIRED_SERVICES=(...) goes here)
#   svc NAME [PORT ...]                  a service that runs, starts at boot and listens on these TCP ports
#   svc_hook NAME 'SHELL CODE'           what happens when it is started or restarted: exit 1 = it does not come up. The
#                                        code may start the real program and echo its process id into "$PIDFILE"
#   app_run --audit|--apply              runs it; output in $OUT, the log with every command's output in $LOG
#   app_cycle FILE ...                   audit (must change nothing), apply, apply again (must change nothing)
#   svc_calls                            what was asked of the services since apps_env
#   app_v KEY FILE                       the last active value of a simple "key = value", "key value" or "key: value" line
#   eq NAME WANT GOT    has TEXT (0/1: in $OUT)    mode FILE    apps_end
if (( EUID != 0 )); then echo "${0##*/}: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "${0##*/}: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
pass=0 fail=0 OS="" N_RUN=0
HW=$(mktemp -d /root/apps-test.XXXXXX); FAKE=$HW/fake; SD=$HW/svc; OUT=$HW/out; CONF=$HW/config.conf
trap 'apps_stop; rm -rf "$HW"' EXIT
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL (%s) %s: want %q got %q\n' "$OS" "$1" "$2" "$3"; fi; }
has() { grep -qF -- "$1" "$OUT" && echo 1 || echo 0; }
mode() { /usr/bin/stat -c '%a %U:%G' "$1"; }
app_v() { awk -v k="$1" '/^[ \t]*[#;]/ { next } { l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t]+[#;].*$/, "", l); i = match(l, /[ \t]*[=: \t][ \t]*/); if (i && substr(l, 1, i - 1) == k) v = substr(l, i + RLENGTH) } END { print v }' "$2" 2>/dev/null; }   # KEY FILE -> value
svc_calls() { cat "$SD/calls" 2>/dev/null; }
apps_need() { # COMMAND|/PATH PACKAGE... : install what the test needs; without it (no network) the test is skipped, with the reason
  local c=$1; shift; PATH=$PATH:/usr/sbin:/sbin; { [[ -e $c ]] || command -v "$c" >/dev/null; } && return 0
  { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"; } >"$HW/apt" 2>&1 </dev/null; hash -r
  { [[ -e $c ]] || command -v "$c" >/dev/null; } || { echo "SKIP $c could not be installed ($*): $(tail -1 "$HW/apt")"; exit 0; }
}
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] && kill "$(cat "$p")" 2>/dev/null; done; return 0; }
apps_end() { echo "$(basename "$0" .sh): $pass passed, $fail failed"; (( fail == 0 )); exit; }

_stand_in() { printf '#!/bin/bash\n%s\n' "$2" >"$FAKE/$1"; chmod 755 "$FAKE/$1"; }
apps_env() {
  apps_stop; OS=$1; APP=$2; rm -rf "$FAKE" "$SD"; mkdir -p "$FAKE" "$SD"/{active,enabled,failed,listen,pid,hook,real}
  : >"$CONF"; : >"$SD/calls"
  # start, stop and status, shared by both stand-ins. A hook that fails leaves the service down.
  cat >"$FAKE/svc-do" <<E
#!/bin/bash
SD=$SD; what=\$1; n=\${2%.service}
up() { rm -f "\$SD/active/\$n" "\$SD/failed/\$n"; [[ -s \$SD/real/\$n ]] && kill "\$(cat "\$SD/real/\$n")" 2>/dev/null && sleep 0.3
  rm -f "\$SD/real/\$n"
  if [[ -f \$SD/hook/\$n ]]; then PIDFILE=\$SD/real/\$n bash "\$SD/hook/\$n" </dev/null >>"\$SD/hook.log" 2>&1 || { touch "\$SD/failed/\$n"; return 1; }; fi
  [[ -s \$SD/real/\$n ]] && cp "\$SD/real/\$n" "\$SD/pid/\$n"
  touch "\$SD/active/\$n"; }
case \$what in
  start) [[ -e \$SD/active/\$n ]] || up ;; restart|reload) up ;; stop) rm -f "\$SD/active/\$n" ;;
  status) [[ -e \$SD/active/\$n ]] || exit 1
    # a real process that ended is not running, whatever the marker says
    if [[ -s \$SD/real/\$n ]] && ! kill -0 "\$(cat "\$SD/real/\$n")" 2>/dev/null; then exit 1; fi ;;
esac
E
  chmod 755 "$FAKE/svc-do"
  if [[ $OS == linux ]]; then
    _stand_in systemctl "SD=$SD; D=$FAKE/svc-do"'; args=(); val=0; prop=""
while (( $# )); do case $1 in -p) prop=$2; shift ;; --value) val=1 ;; -*) ;; *) args+=("$1") ;; esac; shift; done
c=${args[0]:-}; n=${args[1]:-}; n=${n%.service}
files() { local d m=$n; [[ $n == *@?* ]] && m="${n%%@*}@"; for d in /etc /run /usr/lib /lib; do [[ -f $d/systemd/system/$m.service ]] && { echo "$d/systemd/system/$m.service"; break; }; done; ls /etc/systemd/system/"$n".service.d/*.conf /usr/lib/systemd/system/"$n".service.d/*.conf 2>/dev/null; }
case $c in
  cat) [[ -n $(files) ]] && cat $(files) ;;
  is-active) "$D" status "$n" && echo active || { echo inactive; exit 3; } ;;
  is-enabled) [[ -e $SD/enabled/$n ]] && echo enabled || { echo disabled; exit 1; } ;;
  is-failed) for n in "${args[@]:1}"; do [[ -e $SD/failed/${n%.service} ]] && exit 0; done; exit 1 ;;
  list-units) for f in "$SD"/active/*; do f=${f##*/}; [[ $f.service == ${args[1]} ]] && echo "$f.service loaded active running"; done; exit 0 ;;
  show) if [[ $prop == Id ]]; then f=$(files | head -1); [[ -L $f ]] && n=$(basename "$(readlink -f "$f")" .service); echo "$n.service"   # an alias: the unit behind it
    elif [[ $prop == MainPID ]]; then cat "$SD/pid/$n" 2>/dev/null || echo 0; elif [[ $prop == ControlGroup ]]; then echo; else f=$(files); [[ -n $f ]] && grep -h "^$prop=" $f | tail -1 | cut -d= -f2-; fi; exit 0 ;;
  daemon-reload|reset-failed) echo "$c" >>"$SD/calls" ;;
  restart|start|stop|reload|reload-or-restart|try-restart) echo "$c $n" >>"$SD/calls"; [[ $c == try-restart ]] && { [[ -e $SD/active/$n ]] || exit 0; }
    case $c in try-restart|reload-or-restart) c=restart ;; esac; "$D" "$c" "$n" ;;
esac'
    _stand_in journalctl 'exit 0'
    _stand_in ss "for f in $SD/listen/*; do"' [[ -f $f ]] || continue; n=${f##*/}; [[ -e '"$SD"'/active/$n ]] || continue
for p in $(cat "$f"); do echo "tcp LISTEN 0 128 0.0.0.0:$p 0.0.0.0:* users:((\"$n\",pid=$(cat '"$SD"'/pid/$n),fd=3))"; done; done
[[ -x /usr/bin/ss ]] && exec /usr/bin/ss "$@"; exit 0'
  else
    _stand_in uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
    _stand_in freebsd-version 'echo 15.0-RELEASE'
    _stand_in stat 'l=""; case $1 in -f) f=$2; shift 2 ;; -Lf) f=$2; l=-L; shift 2 ;; *) echo "stat: illegal option -- c" >&2; exit 1 ;; esac
[[ -e $1 || -L $1 ]] || exit 1; s() { /usr/bin/stat $l -c "$1" "$2"; }; m=$(s %a "$1"); g=$(s %G "$1")
f=${f//%Mp/}; f=${f//%Lp/$m}; f=${f//%Su/$(s %U "$1")}; f=${f//%Sg/$g}; f=${f//%Sf/-}; f=${f//%m/$(s %Y "$1")}; f=${f//%z/$(s %s "$1")}; echo "$f"'
    _stand_in service "SD=$SD; D=$FAKE/svc-do"'; n=$1; [[ -e /etc/rc.d/$n || -e /usr/local/etc/rc.d/$n ]] || { echo "$n does not exist in /etc/rc.d or the local startup directories"; exit 1; }
case $2 in rcvar) echo "# $n"; echo "${n//-/_}_enable=\"YES\"" ;; enabled) [[ -e $SD/enabled/$n ]] ;;
 onestatus|status) if "$D" status "$n"; then echo "$n is running as pid $(cat "$SD/pid/$n" 2>/dev/null || echo 1)."; else echo "$n is not running."; exit 1; fi ;;
 *) echo "$2 $n" >>"$SD/calls"; "$D" "${2#one}" "$n" ;; esac'
    _stand_in sockstat "echo USER COMMAND PID FD PROTO LOCAL FOREIGN; for f in $SD/listen/*; do"' [[ -f $f ]] || continue; n=${f##*/}; [[ -e '"$SD"'/active/$n ]] || continue
for p in $(cat "$f"); do echo "www $n $(cat '"$SD"'/pid/$n) 3 tcp4 *:$p *:*"; done; done
/usr/bin/ss -H -lntp 2>/dev/null | awk '"'"'match($0, /pid=[0-9]+/) { print "root", "x", substr($0, RSTART + 4, RLENGTH - 4), 3, "tcp4", $4, "*:*"; next } { print "?", "?", "?", "?", "tcp4", $4, "*:*" }'"'"'; exit 0'
    local c; for c in pkg chflags pw; do _stand_in $c 'exit 0'; done
    mkdir -p /usr/local/etc/rc.d /etc/rc.d /etc/defaults; [[ -e /etc/rc.conf ]] || : >/etc/rc.conf
  fi
}
apps_conf() { printf '%s\n' "$@" >>"$CONF"; }
svc() { # name [ports]
  local n=$1 m=$1; shift; [[ $n == *@* ]] && m="${n%%@*}@"
  if [[ $OS == linux ]]; then
    [[ -f /lib/systemd/system/$m.service || -f /etc/systemd/system/$m.service ]] || { mkdir -p /lib/systemd/system; printf '[Unit]\nDescription=%s\n[Service]\nExecStart=/usr/sbin/%s\n' "$m" "$m" >"/lib/systemd/system/$m.service"; }
  else [[ -f /usr/local/etc/rc.d/$n ]] || { printf '#!/bin/sh\n' >"/usr/local/etc/rc.d/$n"; chmod 755 "/usr/local/etc/rc.d/$n"; }; fi
  touch "$SD/active/$n" "$SD/enabled/$n"; echo "$((4100000 + RANDOM))" >"$SD/pid/$n"; (( $# )) && echo "$*" >"$SD/listen/$n"; return 0
}
svc_hook() { printf '%s\n' "$2" >"$SD/hook/$1"; }
app_run() { # --audit|--apply
  N_RUN=$((N_RUN+1))
  { echo 'FORENSICS_DONE="yes"'; cat "$CONF"; } >"$HW/run.conf"; chmod 600 "$HW/run.conf"; mkdir -p "$HW/state"
  cat >"$HW/driver.sh" <<E
if [[ $OS == freebsd ]]; then . "$REPO/freebsd/lib/common.sh"; else . "$REPO/lib/common.sh"; fi
PATH=$FAKE:\$PATH; hash -r
cp_init "DISPLAY-MANAGER" "\$1"
. "$REPO/lib/apps.sh"
apps_run
readme_settings_run
cp_done
E
  env PATH="$FAKE:$PATH" CP_STATE_DIR="$HW/state" CP_CONFIG="$HW/run.conf" CP_TS="t$N_RUN" CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 \
    APPS_ONLY="$APP" APPS_DIR="${APPS_DIR:-$REPO/lib/apps}" APP_SETTLE="${APP_SETTLE:-0}" APP_WAIT="${APP_WAIT:-3}" timeout 300 bash "$HW/driver.sh" "$1" </dev/null >"$OUT" 2>&1
  LOG="$HW/state/cp-log-t$N_RUN.txt"
  eq "no shell error in $1" "" "$(grep -hE 'line [0-9]+: |unknown (option|app_commit)|awk: |syntax error' "$OUT" "$LOG" | grep -vE "${APPS_ERR_OK:-^\$}" | head -3)"
}
_state() { local f; for f; do if [[ -e $f ]]; then echo "$f $(md5sum <"$f") $(mode "$f")"; else echo "$f -"; fi; done; }
app_cycle() { # files: audit changes none of them, apply does its work, a second apply finds nothing more
  local a; a=$(_state "$@")
  app_run --audit; cp "$OUT" "$HW/audit"; eq "audit changes nothing" "$a" "$(_state "$@")"; eq "audit leaves the services alone" "" "$(svc_calls)"
  app_run --apply; cp "$OUT" "$HW/apply"; a=$(_state "$@"); : >"$SD/calls.keep"; cp "$SD/calls" "$SD/calls.keep"; : >"$SD/calls"
  app_run --apply; eq "a second apply changes nothing" "$a" "$(_state "$@")"; eq "a second apply reports no change" "" "$(grep -E '\[(CHANGED|ERROR|WOULD CHANGE)\]' "$OUT" | head -3)"
  eq "a second apply restarts nothing" "" "$(grep -vE '^(daemon-reload|reset-failed)$' "$SD/calls")"
  cp "$HW/apply" "$OUT"; cp "$SD/calls.keep" "$SD/calls"
}
