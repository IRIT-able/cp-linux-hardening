#!/usr/bin/env bash
# Offline: systemd drop-ins in 100-persistence.sh (unowned_prog, unit_lines, hook_case). A settings file that a packaged program is given
# is no program; an unknown program in an Exec line still goes; a required service keeps its command.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^progs_in\(\)/ {on=1} on {print} on && /^hook_case\(\)/ {h=1} h && /^}/ {exit}' "$REPO/100-persistence.sh")"
LOG=$T/log; is_protected_path() { false; }; is_ucf_file() { false; }
owned() { [[ $1 == "$T/pkg/"* || $1 == /bin/* || $1 == /usr/bin/* ]]; }
is_protected_service() { [[ $1 == gate || $1 == gate.service ]]; }
report() { echo "REPORT $*" >>"$LOG"; }; would() { echo "WOULD $*" >>"$LOG"; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }
is_apply() { true; }; forensics_gate() { true; }; backup_file() { :; }; put_back() { cat "$1" >"$2"; rm -f "$1"; }; remove_kept() { rm -f -- "$1"; }
safe_sed() { sed -E -i "$3" "$1"; }
HOOK_FIX=yes; RE='^[[:space:]]*Exec[A-Za-z]*[[:space:]]*='
mkdir -p "$T/pkg" "$T/opt" "$T/etc" "$T/gate.service.d" "$T/other.service.d"
for p in pkg/gated pkg/tool opt/stats opt/server; do printf '#!/bin/sh\n' >"$T/$p"; chmod 755 "$T/$p"; done
printf 'x = 1\n' >"$T/etc/site.conf"; printf 'true\n' >"$T/etc/evil.sh"
run() { : >"$LOG"; hook_case "systemd drop-in" "$1" "$RE"; }
F=$T/gate.service.d/10-site.conf; printf '[Service]\nExecStart=\nExecStart=%s --foreground --pid-file /run/gate.pid --config %s\n' "$T/pkg/gated" "$T/etc/site.conf" >"$F"; cp "$F" "$T/before"
run "$F"; eq "a settings file is no program: nothing said" 0 "$(wc -l <"$LOG" | tr -d ' ')"; eq "the drop-in stays" same "$(cmp -s "$F" "$T/before" && echo same)"
printf '[Service]\nExecStart=%s --log /srv/site/new.log --data %s\n' "$T/pkg/gated" "$T/etc/site.conf" >"$F"; run "$F"; eq "a log file that is not there yet is no program" 0 "$(wc -l <"$LOG" | tr -d ' ')"
F=$T/gate.service.d/50-stats.conf; printf '[Service]\nExecStartPost=-%s --once\n' "$T/opt/stats" >"$F"; run "$F"; eq "an unknown program beside a required service goes" gone "$([[ -e $F ]] || echo gone)"
F=$T/gate.service.d/60-both.conf; printf '[Service]\nExecStartPre=%s --check\nExecStartPost=%s\n' "$T/pkg/tool" "$T/opt/stats" >"$F"; run "$F"
eq "the packaged command in the same file stays" 1 "$(grep -c "^ExecStartPre=$T/pkg/tool --check" "$F")"; eq "the unknown one is commented out" 1 "$(grep -c '^# disabled by cp scripts: ExecStartPost=' "$F")"
F=$T/gate.service.d/70-main.conf; printf '[Service]\nExecStart=\nExecStart=%s --port 8443\n' "$T/opt/server" >"$F"; cp "$F" "$T/before"; run "$F"
eq "a required service's own command is left" same "$(cmp -s "$F" "$T/before" && echo same)"; eq "and reported" 1 "$(grep -c 'sets the command of the required service gate' "$LOG")"
F=$T/other.service.d/20.conf; printf '[Service]\nEnvironment=A=1\nExecStart=\nExecStart=%s\n' "$T/opt/server" >"$F"; run "$F"; eq "no ExecStart= is left alone" 0 "$(grep -c '^ExecStart' "$F")"; eq "the other setting stays" 1 "$(grep -c '^Environment=A=1' "$F")"
for c in "/bin/sh $T/etc/evil.sh" "/usr/bin/env $T/opt/stats" "/usr/bin/timeout 5 $T/opt/stats" "$T/pkg/tool --run $T/opt/stats" '/usr/local/libexec/gone-program -x'; do
  F=$T/other.service.d/30.conf; printf '[Service]\nExecStartPost=%s\n' "$c" >"$F"; run "$F"; eq "goes: $c" gone "$([[ -e $F ]] || echo gone)"; done
echo "dropin-args: $pass passed, $fail failed"; exit $((fail > 0))
