#!/usr/bin/env bash
# The ini editor (lib/apps-edit.sh _app_awk_kv) in Kerberos profiles: "name = {" ... "}" blocks inside a section, named in the key
# as "[realms]NAME/key". A new key goes inside its block, a key two blocks have is not guessed. Offline, sample text only.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
. "$REPO/lib/apps-edit.sh"; . "$REPO/lib/readme-set.sh"
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s:\n--- want\n%s\n--- got\n%s\n' "$1" "$2" "$3"; fi; }

printf '[kdcdefaults]\n    kdc_ports = 750,88\n\n[realms]\n    QA.TEST = {\n        database_name = /var/qa/principal\n        max_life = 7d\n    }\n\n[logging]\n    kdc = FILE:/var/log/qa.log\n' >"$T/one"
eq "one block: a new key goes inside it, before the }" $'[kdcdefaults]\n    kdc_ports = 750,88\n\n[realms]\n    QA.TEST = {\n        database_name = /var/qa/principal\n        max_life = 7d\n        max_renewable_life = 2d\n    }\n\n[logging]\n    kdc = FILE:/var/log/qa.log' \
  "$(_app_x ini set "$T/one" '[realms]max_renewable_life' 2d)"
eq "one block, named: the same" "$(_app_x ini set "$T/one" '[realms]max_renewable_life' 2d)" "$(_app_x ini set "$T/one" '[realms]QA.TEST/max_renewable_life' 2d)"
eq "one block: a key in it is changed in place" "        max_life = 10h" "$(_app_x ini set "$T/one" '[realms]QA.TEST/max_life' 10h | grep max_life)"
eq "a block that is not there: exit 5, nothing written" "rc5" "$(_app_x ini set "$T/one" '[realms]NONE.TEST/max_life' 10h >/dev/null || echo rc$?)"
eq "a section without blocks: a new key at its end" $'[kdcdefaults]\n    kdc_ports = 750,88\n    kdc_tcp_listen = 88' "$(_app_x ini set "$T/one" '[kdcdefaults]kdc_tcp_listen' 88 | head -n 3)"
eq "a key with / in a section without blocks stays one key" "rc1" "$(_app_x ini get "$T/one" '[kdcdefaults]a/b' || echo rc$?)"

printf '[realms]\n\tA.TEST = {\n\t\tkdc = a.qa\n\t\tmax_life = 7d\n\t}\n\tB.TEST = {\n\t\tkdc = b.qa\n\t\tmax_life = 1d\n\t}\n[domain_realm]\n\t.qa.test = A.TEST\n' >"$T/two"
eq "two blocks: the key without a block name is not guessed (set)" "rc4" "$(_app_x ini set "$T/two" '[realms]max_life' 10h >/dev/null || echo rc$?)"
eq "... nor read" "rc4" "$(_app_x ini get "$T/two" '[realms]max_life' || echo rc$?)"
eq "... nor a new one added" "rc4" "$(_app_x ini set "$T/two" '[realms]dict_file' /usr/share/dict/words >/dev/null || echo rc$?)"
eq "all: both values" $'7d\n1d' "$(_app_x ini all "$T/two" '[realms]max_life')"
eq "B named: only B changes" $'[realms]\n\tA.TEST = {\n\t\tkdc = a.qa\n\t\tmax_life = 7d\n\t}\n\tB.TEST = {\n\t\tkdc = b.qa\n\t\tmax_life = 10h\n\t}\n[domain_realm]\n\t.qa.test = A.TEST' \
  "$(_app_x ini set "$T/two" '[realms]B.TEST/max_life' 10h)"
eq "get B" "1d" "$(_app_x ini get "$T/two" '[realms]B.TEST/max_life')"
eq "a new key in A, with A's tab indentation" $'\t\tmax_life = 7d\n\t\tdict_file = /usr/share/dict/words\n\t}' "$(_app_x ini set "$T/two" '[realms]A.TEST/dict_file' /usr/share/dict/words | sed -n 4,6p)"
eq "drop in B only" $'\tB.TEST = {\n# disabled by cp scripts: \t\tkdc = b.qa\n\t\tmax_life = 1d\n\t}' "$(_app_x ini drop "$T/two" '[realms]B.TEST/kdc' '' | sed -n 6,9p)"
eq "the block name is not case-sensitive" "1d" "$(_app_x ini get "$T/two" '[realms]b.test/max_life')"
eq "the next section is not part of the block" ".qa.test = A.TEST" "$(_app_x ini set "$T/two" '[realms]B.TEST/max_life' 10h | tail -n 1 | sed 's/^\t//')"

printf '[options]\n\tcolor = yes\n\tnames = alpha\n\t\tbeta\n' >"$T/cont"
eq "a value on two lines still counts as one (no block in the file)" "alpha beta" "$(_app_x ini get "$T/cont" '[options]names')"
printf '[s]\n    blk = {\n        a = 1\n    }\n    b = 2\n' >"$T/mix"
eq "a section with a block and a key beside it: a new key goes beside, not into the block" $'    }\n    b = 2\n    c = 3' "$(_app_x ini set "$T/mix" '[s]c' 3 | tail -n 3)"

printf '%s: %s passed, %s failed\n' "${0##*/}" "$pass" "$fail"; (( fail == 0 ))
