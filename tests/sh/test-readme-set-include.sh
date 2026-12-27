#!/usr/bin/env bash
# "- .include | FILE" in README_SETTINGS when the file's own shape does not see that line (lib/apps-edit.sh _app_awk_incl): a UCL file
# written key=value; and a block file whose include has no ";" and runs into the next line. Offline, sample text only.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
. "$REPO/lib/apps-edit.sh"; . "$REPO/lib/readme-set.sh"
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s:\n--- want\n%s\n--- got\n%s\n' "$1" "$2" "$3"; fi; }

# ---------- the editor itself ----------
printf 'max_items=100;\n.include "/etc/qa/.extra.inc"\n# .include "/etc/qa/old.inc"\n.include(try=true) "/etc/qa/local.inc"\n' >"$T/u"
eq "all: the files that the include lines name; comments stay out" $'/etc/qa/.extra.inc\n/etc/qa/local.inc' "$(_app_x incl all "$T/u" .include)"
eq "get: the first" "/etc/qa/.extra.inc" "$(_app_x incl get "$T/u" .include)"
eq "drop with a name: only that line goes" $'max_items=100;\n# .include "/etc/qa/old.inc"\n.include(try=true) "/etc/qa/local.inc"' \
  "$(_app_x incl drop "$T/u" .include "^$(rset_regex /etc/qa/.extra.inc)\$")"
eq "drop without a name: every include line goes, the comment stays" $'max_items=100;\n# .include "/etc/qa/old.inc"' "$(_app_x incl drop "$T/u" .include "")"
eq "another key: nothing" "rc1" "$(_app_x incl all "$T/u" include || echo rc$?)"
printf '.includes "/x"\n.include_x "/y"\n' >"$T/n"
eq "a longer word is no include" "rc1" "$(_app_x incl all "$T/n" .include || echo rc$?)"
printf 'serverinfo {\n\tname = "qa.lan";\n};\n.include "/etc/qa/hidden.conf"\noperator { name = "x"; };\n' >"$T/b"
eq "a block file: the line without ; is found" "/etc/qa/hidden.conf" "$(_app_x incl all "$T/b" .include)"
eq "... and goes alone; the block after it stays" $'serverinfo {\n\tname = "qa.lan";\n};\noperator { name = "x"; };' \
  "$(_app_x incl drop "$T/b" .include "^$(rset_regex /etc/qa/hidden.conf)\$")"
printf 'include "/etc/qa/x.conf";\n' >"$T/s"
eq "include with a ;" "/etc/qa/x.conf" "$(_app_x incl all "$T/s" include)"

printf 'MODE="tcp"\n. /etc/qa/.extra\nsource /etc/qa/other.sh\n# . /etc/qa/old\n' >"$T/sh"
eq "a shell file: the line with ." "/etc/qa/.extra" "$(_app_x incl all "$T/sh" .)"
eq "... and the one with source" "/etc/qa/other.sh" "$(_app_x incl all "$T/sh" source)"
eq "... drop the . line, the comment stays" $'MODE="tcp"\nsource /etc/qa/other.sh\n# . /etc/qa/old' "$(_app_x incl drop "$T/sh" . "^$(rset_regex /etc/qa/.extra)\$")"
printf '.extra=1\n..x /y\n' >"$T/d"
eq "a word that only starts with . is no such line" "rc1" "$(_app_x incl all "$T/d" . || echo rc$?)"

# ---------- which editor an entry gets ----------
eq "an include key" "0 0 0 0 0 1" "$(for k in .include include includedir . source name; do rset_inc_key $k; printf '%s ' $?; done | sed 's/ $//')"
eq "rset_seen: the eq shape does not see the UCL include" 1 "$(rset_seen "$(rset_editor eq "$T/u")" "$T/u" .include /etc/qa/.extra.inc; echo $?)"
eq "rset_seen: the line editor does" 0 "$(rset_seen incl "$T/u" .include '"/etc/qa/.extra.inc"'; echo $?)"
eq "rset_seen: a name that is not there" 1 "$(rset_seen incl "$T/u" .include /etc/qa/none.inc; echo $?)"
mkdir -p /etc/qa 2>/dev/null && w=1 || w=0
if (( w )); then
  . "$REPO/lib/common.sh" >/dev/null 2>&1; . "$REPO/lib/apps.sh" >/dev/null 2>&1; . "$REPO/lib/apps-edit.sh"; . "$REPO/lib/readme-set.sh"
  cp "$T/u" /etc/qa/opts.inc; RSET_SVC=(); RSET_ERR=(); RSET_ACT=(); RSET_ED=()
  rset_parse 0 'qa | /etc/qa/opts.inc | - .include | "/etc/qa/.extra.inc" | eq'; rc=$?
  eq "parse: a UCL drop is taken" 0 "$rc"
  eq "... with the line editor" incl "${RSET_ED[0]:-}"
  printf 'key = 1;\ninclude "/etc/qa/x.conf";\n' >/etc/qa/nest.conf
  rset_parse 1 'qa | /etc/qa/nest.conf | - include | "/etc/qa/x.conf" | nest'
  eq "a shape that sees the line keeps its editor" "$(rset_editor nest /etc/qa/nest.conf)" "${RSET_ED[1]:-}"
  printf 'MODE="tcp"\n. /etc/qa/.extra\n' >/etc/qa/default
  rset_parse 2 'qa | /etc/qa/default | - . | /etc/qa/.extra | sh'; rc=$?
  eq "parse: the . line of a shell file is taken" "0 incl" "$rc ${RSET_ED[2]:-}"
  rset_parse 3 'qa | /etc/qa/default | . | /etc/qa/.extra | sh'
  eq "... but only to drop it" 1 "$?"
  rset_parse 4 'qa | - | closes *'; eq "closes *" "0 closes *" "$? ${RSET_ACT[4]:-} ${RSET_VAL[4]:-}"
  rset_parse 5 'qa | - | closes 80 x'; eq "closes with a word that is no port" 1 "$?"
  rm -rf /etc/qa
fi
echo "$(basename "$0" .sh): $pass passed, $fail failed"; (( fail == 0 ))
