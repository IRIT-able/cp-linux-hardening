#!/usr/bin/env bash
# Offline: an edit whose awk or sed died never replaces a file with nothing (put_back, cron_install, the helpers of the Linux
# and FreeBSD persistence modules), a line added with >> starts on its own line, and the lists handed to awk hold newlines.
REPO=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); export CP_STATE_DIR=$T/state
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
fn() { sed -n "/^$2() {/,/^}/p" "$REPO/$1"; }; one() { grep -E "^$2\(\) \{.*\}$" "$REPO/$1"; }
mkdir -p "$T/dead" "$T/bsd"; printf '#!/bin/sh\nexit 2\n' >"$T/dead/awk"; cp "$T/dead/awk" "$T/dead/sed"; cp "$T/dead/awk" "$T/dead/grep"; chmod 755 "$T"/dead/*
# FreeBSD's awk: a newline in a -v value is an error
R=$(command -v awk); printf '#!/bin/bash\np=; for a; do [[ $p == -v && $a == *$'"'\\\\n'"'* ]] && { echo "awk: newline in string" >&2; exit 2; }; p=$a; done; exec %s "$@"\n' "$R" >"$T/bsd/awk"; chmod 755 "$T/bsd/awk"
for sys in linux freebsd; do
( . "$REPO/lib/common.sh"; [[ $sys == freebsd ]] && { . "$REPO/freebsd/lib/common.sh"; . "$REPO/freebsd/lib/persist.sh"; }
  is_apply() { return 0; }; CP_BACKUP=$T/bk-$sys; unflag() { :; }; CRON_TABS=/nowhere; is_pkg_file() { return 1; }; is_protected_path() { return 1; }
  f=$T/$sys.cron; new() { printf '*/5 * * * * root /opt/relay\n30 2 * * * root /opt/backup\n' >"$f"; }
  if [[ $sys == linux ]]; then for h in file_shell shell_text logical_lines put_text lines_off comment_matching; do eval "$(fn 100-persistence.sh $h)"; done; run() { comment_matching "$f" /opt/relay; }
  else eval "$(one freebsd/100-persistence.sh cron_naming_off)"; eval "$(one freebsd/100-persistence.sh strip_kept)"; eval "$(one freebsd/100-persistence.sh cron_strip)"; eval "$(fn freebsd/100-persistence.sh rewrite_with)"; eval "$(fn freebsd/100-persistence.sh rewrite_stripped)"
    run() { cron_naming_off "$f" /opt/relay /opt/other; }; fi
  new; OLD=$PATH; PATH=$T/dead:$PATH; run >/dev/null 2>&1; echo "$sys dead rc=$? $(PATH=$OLD; wc -l <"$f" | tr -d ' ')"; PATH=$OLD
  new; PATH=$T/bsd:$PATH; run >/dev/null 2>&1; PATH=$OLD; echo "$sys bsd $(grep -c '^# disabled.*relay' "$f") $(grep -c '^30 2' "$f")"
  if [[ $sys == freebsd ]]; then
    for h in "cron_strip" "rewrite_stripped" "rewrite_with func_stream"; do new; PATH=$T/dead:$PATH; $h "$f" >/dev/null 2>&1; PATH=$OLD; echo "helper ${h%% *} $(wc -l <"$f" | tr -d ' ')"; done
    printf '* * * * * root nc -l 4444\n' >"$f"; cron_strip "$f" >/dev/null 2>&1; echo "only line $(grep -c nc "$f") $(grep -c '^#' "$f")"
  fi
  printf 'a\n' >"$f"; edit_file_with "$f" true >/dev/null 2>&1; echo "$sys empty $(cat "$f")"
  printf '[A]\nx=1\n' >"$f"; PATH=$T/bsd:$PATH; echo "$sys ini $(ini_set_stream "$f" 'A|x|2' 'A|y|3' 2>/dev/null | tr '\n' ' ')"; PATH=$OLD
  printf 'root' >"$f"; nl_end "$f"; echo toor >>"$f"; echo "$sys nl $(tr '\n' ' ' <"$f")"
) >>"$T/out" 2>&1; done
has() { grep -cx "$1" "$T/out"; }
for s in linux freebsd; do
  eq "$s: awk dies, the cron file stays" 1 "$(grep -cE "^$s dead rc=[1-9][0-9]* 2$" "$T/out")"; eq "$s: a list with newlines works with FreeBSD's awk" 1 "$(has "$s bsd 1 1")"
  eq "$s: an empty result is refused" 1 "$(has "$s empty a")"; eq "$s: ini values" 1 "$(has "$s ini \[A\] x=2 y=3 ")"; eq "$s: >> starts a new line" 1 "$(has "$s nl root toor ")"
done
for h in cron_strip rewrite_stripped rewrite_with; do eq "freebsd $h: grep or awk dies, the file stays" 1 "$(has "helper $h 2")"; done
eq "a cron file with nothing but the listener keeps a note" 1 "$(has 'only line 0 1')"
eq "no write-back without the guard" "" "$(cd "$REPO" && grep -nE 'cat "\$(t|tmp)" >' [0-9]*.sh lib/*.sh freebsd/[0-9]*.sh freebsd/lib/*.sh)"
# BSD's sed takes everything up to the end of the line as the name of a label (":t; s/..." or "tt; s/...")
eq "sed: a label or branch ends its line" "" "$(cd "$REPO" && grep -nE "sed (-[a-zA-Z]+ )*(-e )?'(:[a-z]+|[^']*[;}{ ][bt][a-z]?) *;" lib/*.sh lib/apps/*.sh freebsd/[0-9]*.sh freebsd/lib/*.sh)"
# put_back removes its temporary file, so a loop has to make a new one: a reused name would be readable by everyone
for f in 110-apps-desktop.sh freebsd/110-apps-desktop.sh; do
  r=$( . "$REPO/lib/common.sh"; umask 022; RC=$T/redis.conf RUF=""; printf 'port 6379\n' >"$RC"; eval "$(sed -nE '/^  redis_(user_get|change)\(\) \{/,/^  REDIS_UNDONE=""/p' "$REPO/$f" | sed '$d')"
    for c in chown chmod systemctl sleep service sysrc; do eval "$c() { return 1; }"; done; is_apply() { return 1; }; record_password() { :; }
    redis_set_line_stream() { stat -L -c %a "/proc/$BASHPID/fd/1" >&2; cat "$1"; echo "$3 $4"; }
    redis_apply $'bind\t127.0.0.1\tx' $'protected-mode\tyes\tx' $'requirepass\t\tx' 2>&1 >/dev/null | grep -xE '[0-7]{3}' | sort -u | tr '\n' ' ')
  eq "$f: every step of the Redis edit uses a private file" "600 " "$r"
done
(( fail )) && cat "$T/out"
echo "write-back: $pass passed, $fail failed"; (( fail == 0 ))
