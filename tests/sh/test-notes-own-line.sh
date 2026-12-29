#!/usr/bin/env bash
# Every writer of the Linux and FreeBSD scripts and libraries puts its note on a comment line of its own, above the setting,
# never behind a value on the same line (a reader or checker that takes the rest of the line as the value would see the
# note too, and some formats take no comment there at all). A whole-line comment ("# disabled by cp scripts: ...",
# "-- cp scripts: was true") is fine. This test reads the code: a new writer with a note behind the value fails it.
#   bash tests/sh/test-notes-own-line.sh [TREE]     (TREE: another copy of the toolkit; default this one)
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd); TREE=${1:-$REPO}
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s: want %q got %q\n' "$1" "$2" "$3"; fi; }
cd "$TREE" || exit 1
files() { find ./*.sh lib freebsd -name '*.sh' -not -path '*/tests/*' | sort; }
# code lines only: a line that is a shell comment says nothing about what is written
code() { files | xargs grep -nH -E "$1" 2>/dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#'; }
# 1. in one string: something that is not blank, blanks, then a comment mark and a note ("keep state   # cp scripts",
#    "\"*syslog\"; -- logging was off")
behind='"([^"\\]|\\.)*([^"[:space:]\\]|\\")[[:space:]]+(#|--|//)[[:space:]]+(cp scripts|cp-scripts|added by|[a-z]+ was|was |set by)[^"]*"'
# 2. the value and the note in strings that follow each other: "; -- was " v " (cp scripts)"
paren='\(cp scripts\)|"([^"\\]|\\.)*([^"[:space:]\\]|\\")[[:space:]]+(#|--|//)[[:space:]]+(was|added|set)[[:space:]]*"[[:space:]]*[A-Za-z_]'
got=$(code "$behind"); eq "no note behind a value in one string" "" "$got"
got=$(code "$paren"); eq "no note behind a value over several strings" "" "$got"
# the two patterns catch what they are meant for, and leave whole-line comments alone
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
cat >"$t/w.sh" <<'EOF'
print "block in log all   # cp scripts"
print "anchor \"f2b/*\"   # cp scripts"
l = "log = \"*syslog\"; -- logging was off"
l = ind k " = " want(k) "; -- was " v " (cp scripts)"
add = add K[j] " = " want(K[j]) "; -- added by cp scripts\n"
EOF
cat >"$t/ok.sh" <<'EOF'
print "# disabled by cp scripts: " $0
out(ind "-- cp scripts: logging was off"); l = ind "log = \"*syslog\";"
l = ind "-- cp scripts: was " v "\n" ind k " = " want(k) sem
print "# cp scripts: added\nblock in log all"
s = s "/* disabled by cp scripts: flags = " v "; */" r
EOF
n=$(grep -cE "$behind|$paren" "$t/w.sh"); eq "the patterns find each kind of note behind a value" 5 "$n"
n=$(grep -cE "$behind|$paren" "$t/ok.sh"); eq "the patterns leave notes on their own line alone" 0 "$n"
echo "notes-own-line: $pass passed, $fail failed"; (( fail == 0 ))
