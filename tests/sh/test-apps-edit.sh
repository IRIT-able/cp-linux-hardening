#!/usr/bin/env bash
# lib/apps-edit.sh: the settings-file editors of the server program hardeners, on sample text, with every awk that is
# installed (mawk is Debian's and Ubuntu's, original-awk is FreeBSD's). Changes nothing outside a temporary folder.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL (%s) %s\n  want: %q\n  got:  %q\n' "$AWK" "$1" "$2" "$3"; fi; }
. "$REPO/lib/apps-edit.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; mkdir "$T/bin"; OLDPATH=$PATH
x() { _app_x "$@"; }
new() { cat >"$T/f"; }                       # stdin -> the sample file
twice() { # shape key value [regex op]: the second edit changes nothing
  x "$1" set "$T/f" "$2" "$3" >"$T/1"; x "$1" set "$T/1" "$2" "$3" >"$T/2"; cmp -s "$T/1" "$T/2" && echo same || echo differs; }

suite() {
# ---- key = value ----
new <<'E'
# sample
#max_clients = 10
  port = 80        # the port
debug=true
name = "a b"
debug = yes
E
eq "eq get, last one" yes "$(x eq get "$T/f" debug)"
eq "eq get, first one" true "$(APP_FIRST=1 x eq get "$T/f" debug)"
eq "eq get, quotes and comment gone" "a b/80" "$(x eq get "$T/f" name)/$(x eq get "$T/f" PORT)"
eq "eq get, not set" "1" "$(x eq get "$T/f" max_clients; echo $?)"
eq "eq set: the line in effect, the other one off" $'# disabled by cp scripts: debug=true\ndebug = no' "$(x eq set "$T/f" debug no | grep debug)"
eq "eq set keeps indentation and comment" "  port = 8080        # the port" "$(x eq set "$T/f" port 8080 | grep port)"
eq "eq set keeps quotes" 'name = "x"' "$(x eq set "$T/f" name x | grep name)"
eq "eq add goes behind its commented example" $'#max_clients = 10\nmax_clients = 5' "$(x eq set "$T/f" max_clients 5 | grep max_)"
eq "eq add at the end" "other = 5" "$(x eq set "$T/f" other 5 | tail -1)"
eq "eq add with the default being fine" "" "$(APP_UNSET=ok x eq set "$T/f" other 5 | diff - "$T/f")"
eq "eq true and yes are one value" "" "$(x eq set "$T/f" debug on | diff - "$T/f")"
eq "eq rule: at least" "" "$(APP_RULES='>=70' x eq set "$T/f" port 90 | diff - "$T/f")"
eq "eq rule: at most, not met" "  port = 60        # the port" "$(APP_RULES='<=70' x eq set "$T/f" port 60 | grep port)"
eq "eq rule: not matching" "" "$(APP_RULES='!~^(0|1)$' x eq set "$T/f" port 60 | diff - "$T/f")"
eq "eq second edit" "same same" "$(twice eq debug no) $(twice eq max_clients 5)"
eq "eq drop by value" $'debug=true\n# disabled by cp scripts: debug = yes' "$(x eq drop "$T/f" debug '^yes$' | grep debug)"
eq "eq backslashes in a value survive" 'other = a\nb\\c' "$(x eq set "$T/f" other 'a\nb\\c' | tail -1)"
printf 'a = 1' >"$T/f"; eq "eq last line without a newline" $'a = 1\nb = 2' "$(x eq set "$T/f" b 2)"
: >"$T/f"; eq "eq empty file" "b=2" "$(x eq set "$T/f" b 2)"
printf 'a = 1\r\nb = 2\r\n' >"$T/f"; eq "eq Windows line ends stay" $'a = 3\r|b = 2\r|c = 4\r|' "$(x eq set "$T/f" a 3 >"$T/1"; x eq set "$T/1" c 4 | tr '\n' '|')"

# ---- key value ----
new <<'E'
# listen on
listen 0.0.0.0
Allow all
maxconn 100 # per client
flagonly
E
eq "sp get" "0.0.0.0 100" "$(x sp get "$T/f" listen) $(x sp get "$T/f" maxconn)"
eq "sp set, key in the file's spelling" "Allow none" "$(x sp set "$T/f" allow none | grep Allow)"
eq "sp set keeps the comment" "maxconn 5 # per client" "$(x sp set "$T/f" maxconn 5 | grep maxconn)"
eq "sp bare word gets a value" "flagonly 1" "$(x sp set "$T/f" flagonly 1 | grep flag)"
eq "sp add" "timeout 5" "$(x sp set "$T/f" timeout 5 | tail -1)"
printf 'a: 1\nurl: http://x/#frag # note\n' >"$T/f"
eq "colon get, set" "http://x/#frag|a: 2|b: 3" "$(x colon get "$T/f" url)|$(x colon set "$T/f" a 2 | head -1)|$(x colon set "$T/f" b 3 | tail -1)"

# ---- ini and TOML ----
new <<'E'
; top
mode = x
[server]
;http_addr = 127.0.0.1
http_addr = 0.0.0.0
hosts =
  one
  two

[auth.anonymous]
enabled = true ; why not
list = [
  "a",
  "b"
]
[[job]]
enabled = true
E
eq "ini get by section" "0.0.0.0 true x" "$(x ini get "$T/f" '[server]http_addr') $(x ini get "$T/f" '[auth.anonymous]enabled') $(x ini get "$T/f" mode)"
eq "ini a key of another section is not it" 1 "$(x ini get "$T/f" '[server]enabled'; echo $?)"
eq "ini multi-line values" 'one two|[ "a", "b" ]' "$(x ini get "$T/f" '[server]hosts')|$(x ini get "$T/f" '[auth.anonymous]list')"
eq "ini set in its section only" $'enabled = false ; why not\nenabled = true' "$(x ini set "$T/f" '[auth.anonymous]enabled' false | grep enabled)"
eq "ini set of a multi-line value" $'hosts = one\n# disabled by cp scripts:   one\n# disabled by cp scripts:   two' "$(x ini set "$T/f" '[server]hosts' one | sed -n 6,8p)"
eq "ini TOML array" $'list = ["a"]\n# disabled by cp scripts:   "a",' "$(x ini set "$T/f" '[auth.anonymous]list' '["a"]' | sed -n 12,13p)"
eq "ini add at the end of the section" $'  two\nport = 3\n' "$(x ini set "$T/f" '[server]port' 3 | sed -n '8,10p')"$'\n'
eq "ini add a section" $'enabled = true\n\n[new]\nk = v' "$(x ini set "$T/f" '[new]k' v | tail -4)"
eq "ini add above the first section" $'mode = x\nlevel = 2\n[server]' "$(x ini set "$T/f" level 2 | sed -n 2,4p)"
eq "ini array of tables is its own section" "false" "$(x ini set "$T/f" '[[job]]enabled' false >"$T/1"; x ini get "$T/1" '[[job]]enabled')"
eq "ini second edit" "same same same" "$(twice ini '[server]port' 3) $(twice ini '[new]k' v) $(twice ini '[server]hosts' one)"

# ---- shell variables ----
new <<'E'
# ARGS=""
ARGS="--a 1 \
  --b 2"
USER_ID='root'
export X=1
E
eq "sh get" "--a 1 --b 2|root|1" "$(x sh get "$T/f" ARGS)|$(x sh get "$T/f" USER_ID)|$(x sh get "$T/f" X)"
eq "sh set of a long value" $'ARGS="--c"\n# disabled by cp scripts:   --b 2"' "$(x sh set "$T/f" ARGS --c | sed -n 2,3p)"
eq "sh set keeps the quotes" "USER_ID='app'" "$(x sh set "$T/f" USER_ID app | grep USER_ID)"
eq "sh add is quoted, no blanks" 'NEWVAR="a b"' "$(x sh set "$T/f" NEWVAR 'a b' | tail -1)"
eq "sh names are case-sensitive" 1 "$(x sh get "$T/f" args; echo $?)"

# ---- YAML ----
new <<'E'
# comment
server:
  listen: "0.0.0.0"   # everywhere
  tls: {}
  "quoted key": 5
auth:
    enabled: no
    users:
    - name: a
      admin: true
    -   name: b
        admin: true
text: |
  auth: not a key
  x: y
flow: {a: 1, b: 2}
list: [a,
  b]
plain:
- one
- two
last: end
E
eq "yaml get" "0.0.0.0|no|5|true|one two|one" "$(for k in server/listen auth/enabled 'server/quoted key' auth/users/1/admin plain plain/0; do x yaml get "$T/f" "$k"; done | paste -sd'|')"
eq "yaml: text inside a block is no key" 1 "$(x yaml get "$T/f" text/auth; echo $?)"
eq "yaml set keeps the comment" '  listen: "127.0.0.1"   # everywhere' "$(x yaml set "$T/f" server/listen '"127.0.0.1"' | sed -n 3p)"
eq "yaml no is false" "" "$(x yaml set "$T/f" auth/enabled false | diff - "$T/f")"
eq "yaml set for each list item" 2 "$(x yaml set "$T/f" 'auth/users/*/admin' false | grep -c 'admin: false')"
eq "yaml set of one item" "true false" "$(x yaml set "$T/f" auth/users/1/admin false >"$T/1"; x yaml get "$T/1" auth/users/0/admin) $(x yaml get "$T/1" auth/users/1/admin)"
eq "yaml add under a map, its indentation" $'auth:\n    mode: strict\n    enabled: no' "$(x yaml set "$T/f" auth/mode strict | sed -n 6,8p)"
eq "yaml add under {}" $'  tls:\n    cert: x' "$(x yaml set "$T/f" server/tls/cert x | sed -n 4,5p)"
eq "yaml add nested at the top" $'last: end\nnew:\n  deep:\n    key: 1' "$(x yaml set "$T/f" new/deep/key 1 | tail -4)"
eq "yaml list replaced" $'plain: []\n# disabled by cp scripts: - one\n# disabled by cp scripts: - two\nlast: end' "$(x yaml set "$T/f" plain '[]' | tail -4)"
eq "yaml flow list replaced" $'list: []\n# disabled by cp scripts:   b]' "$(x yaml set "$T/f" list '[]' | sed -n 17,18p)"
eq "yaml inside an inline map: not done" 3 "$(x yaml set "$T/f" flow/c 1 >/dev/null; echo $?)"
eq "yaml inside an inline map: a bad value is not passed over, a good or missing one is fine" "3|same|same|3|same" "$(APP_UNSET=ok x yaml set "$T/f" flow/a 5 >/dev/null; echo $?)|$(APP_UNSET=ok x yaml set "$T/f" flow/a 1 | cmp -s - "$T/f" && echo same)|$(APP_UNSET=ok x yaml set "$T/f" flow/c 5 | cmp -s - "$T/f" && echo same)|$(x yaml drop "$T/f" flow/a >/dev/null; echo $?)|$(x yaml drop "$T/f" flow/a '^9$' | cmp -s - "$T/f" && echo same)"
eq "yaml drop of a list by its values" "same|3" "$(x yaml drop "$T/f" plain '^three$' | cmp -s - "$T/f" && echo same)|$(x yaml drop "$T/f" plain '^two$' | grep -c '^# disabled')"
eq "yaml add to a list item" $'      admin: true\n      new: 1\n    -   name: b' "$(x yaml set "$T/f" auth/users/0/new 1 | sed -n 10,12p)"
eq "yaml drop a map" 7 "$(x yaml drop "$T/f" auth | grep -c '^# disabled')"
eq "yaml second edit" "same same same same" "$(twice yaml auth/mode strict) $(twice yaml server/tls/cert x) $(twice yaml plain '[]') $(twice yaml new/deep/key 1)"
printf -- '---\na: 1\n---\na: 2\n' >"$T/f"; eq "yaml first document only" $'---\na: 3\nb: 4\n---\na: 2' "$(x yaml set "$T/f" a 3 >"$T/1"; x yaml set "$T/1" b 4)"
: >"$T/f"; eq "yaml empty file" $'a:\n  b: 1' "$(x yaml set "$T/f" a/b 1)"
printf '# only comments\n' >"$T/f"; eq "yaml file of comments" $'# only comments\na:\n  b: 1' "$(x yaml set "$T/f" a/b 1)"
printf 'xpack.security.enabled: false\nnetwork.host: 0.0.0.0\n' >"$T/f"; eq "yaml keys with dots" "xpack.security.enabled: true" "$(x yaml set "$T/f" xpack.security.enabled true | head -1)"

# ---- JSON ----
new <<'E'
{
  // a comment
  "Dhcp4": {
    "lease": { "type": "memfile", "n": 4 },
    "hosts": [ "tcp://0.0.0.0:1", "unix://" ],
    "empty": {},
    "on": false, /* here */
    "last": "a, \"b\" }"
  }
}
E
eq "json get" 'memfile|false|a, \"b\" }|unix://|[ "tcp://0.0.0.0:1", "unix://" ]' "$(for k in Dhcp4/lease/type Dhcp4/on Dhcp4/last Dhcp4/hosts/1 Dhcp4/hosts; do x json get "$T/f" "$k"; done | paste -sd'|')"
eq "json get, not set" 1 "$(x json get "$T/f" Dhcp4/none; echo $?)"
eq "json set, comment stays" '    "on": true, /* here */' "$(x json set "$T/f" Dhcp4/on true | sed -n 7p)"
eq "json set a list" '    "hosts": [],' "$(x json set "$T/f" Dhcp4/hosts '[]' | sed -n 5p)"
eq "json add in a one-line object" '    "lease": { "x": 1, "type": "memfile", "n": 4 },' "$(x json set "$T/f" Dhcp4/lease/x 1 | sed -n 4p)"
eq "json add in an empty object" '    "empty": { "x": { "y": 1 } },' "$(x json set "$T/f" Dhcp4/empty/x/y 1 | sed -n 6p)"
eq "json add in a long object" $'  "Dhcp4": {\n    "x": 1,\n    "lease": { "type": "memfile", "n": 4 },' "$(x json set "$T/f" Dhcp4/x 1 | sed -n 3,5p)"
eq "json drop first, last" '    "lease": { "n": 4 },|    "on": false /* here */|' "$(x json drop "$T/f" Dhcp4/lease/type | sed -n 4p)|$(x json drop "$T/f" Dhcp4/last | sed -n 7p)|"
eq "json drop by value" "" "$(x json drop "$T/f" Dhcp4/lease/type '^mysql$' | diff - "$T/f")"
eq "json second edit" "same same same" "$(twice json Dhcp4/x 1) $(twice json Dhcp4/empty/x/y 1) $(twice json Dhcp4/hosts '[]')"
printf '{}' >"$T/f"; eq "json empty object" '{ "a": 1 }' "$(x json set "$T/f" a 1)"
printf '{"a":{"b":1},"c":[1,{"d":2}]}' >"$T/f"; eq "json on one line" '{"a":{"b":3},"c":[1,{"d":2}]}|{"a":{"b":1},"c":[1,{"d":5}]}' "$(x json set "$T/f" a/b 3)|$(x json set "$T/f" c/1/d 5)"
printf '{"a": 1' >"$T/f"; eq "json broken file: not done" 3 "$(x json set "$T/f" a 2 >/dev/null; echo $?)"

# ---- XML ----
new <<'E'
<?xml version="1.0"?>
<!-- <server><port>1</port></server> -->
<server>
  <port secure='no'>80</port>
  <auth>
    <password>hackme</password>
    <guest/>
  </auth>
</server>
E
eq "xml get" "80|no|hackme|" "$(x xml get "$T/f" server/port)|$(x xml get "$T/f" server/port@secure)|$(x xml get "$T/f" server/auth/password)|$(x xml get "$T/f" server/auth/guest)"
eq "xml set" "    <password>x</password>" "$(x xml set "$T/f" server/auth/password x | sed -n 6p)"
eq "xml set attribute" '  <port secure="yes">80</port>' "$(x xml set "$T/f" server/port@secure yes | sed -n 4p)"
eq "xml empty element" "    <guest>no</guest>" "$(x xml set "$T/f" server/auth/guest no | sed -n 7p)"
eq "xml add" $'    <guest/>\n    <max>3</max>\n  </auth>' "$(x xml set "$T/f" server/auth/max 3 | sed -n 7,9p)"
eq "xml no parent: not done" 3 "$(x xml set "$T/f" server/none/max 3 >/dev/null; echo $?)"
eq "xml drop" "    <!-- disabled by cp scripts: <password>hackme</password> -->" "$(x xml drop "$T/f" server/auth/password | sed -n 6p)"
eq "xml second edit" "same same" "$(twice xml server/auth/max 3) $(twice xml server/auth/password x)"

# ---- PHP ----
new <<'E'
<?php
// $wgX = 1;
$wgX = true; # note
$cfg['Servers'][$i]["AllowNoPassword"] = true;
define( 'WP_DEBUG', true );
$conf = array(
  'signup' => true,
  'title' => 'a; b, c',
);
E
eq "php get" "true|true|true|a; b, c" "$(x php get "$T/f" '$wgX')|$(x php get "$T/f" "\$cfg['Servers'][\$i]['AllowNoPassword']")|$(x php get "$T/f" define:WP_DEBUG)|$(x php get "$T/f" '=>title')"
eq "php set" $'$wgX = false; # note|define( \'WP_DEBUG\', false );|  \'signup\' => false,' "$(x php set "$T/f" '$wgX' false | sed -n 3p)|$(x php set "$T/f" define:WP_DEBUG false | sed -n 5p)|$(x php set "$T/f" '=>signup' false | sed -n 7p)"
eq "php add" $'$wgNew = 1;|define( \'WP_NEW\', 1 );|  \'new\' => 1,' "$(x php set "$T/f" '$wgNew' 1 | tail -1)|$(x php set "$T/f" define:WP_NEW 1 | sed -n 2p)|$(x php set "$T/f" '=>new' 1 | sed -n 7p)"
eq "php second edit" "same same same" "$(twice php '$wgNew' 1) $(twice php define:WP_NEW 1) $(twice php '=>new' 1)"
printf '<?php\n$a = 1;\n?>\n' >"$T/f"; eq "php add above the closing tag" $'$b = 2;\n?>' "$(x php set "$T/f" '$b' 2 | tail -2)"

# ---- whole lines ----
printf '#allow all\n  Allow ALL\nallow me\n' >"$T/f"; eq "lines commented out" $'#allow all\n# disabled by cp scripts:   Allow ALL\nallow me' "$(app_off_stream "$T/f" '^[ \t]*allow[ \t]+all')"
}

for AWK in mawk gawk original-awk; do
  command -v $AWK >/dev/null || { [[ $AWK == original-awk ]] && echo "SKIP original-awk (FreeBSD's awk) is not installed: apt-get install original-awk"; continue; }
  ln -sf "$(command -v $AWK)" "$T/bin/awk"; PATH=$T/bin:$OLDPATH; hash -r; suite; PATH=$OLDPATH
done

# ---- options on a command line (bash only) ----
AWK=bash
eq "args get" "0.0.0.0:9|b c||1" "$(_app_args get '--web.listen=0.0.0.0:9 --x "b c" -v' --web.listen)|$(_app_args get '--web.listen=0.0.0.0:9 --x "b c" -v' --x)|$(_app_args get '--x "b c" -v' -v)|$(_app_args get '--x 1' --y >/dev/null; echo $?)"
eq "args set keeps the style" '--a=2 -v|--a 2 -v|-p 2' "$(_app_args set '--a=1 -v' --a 2)|$(_app_args set '--a 1 -v' --a 2)|$(_app_args set '-p 1' '-p|--port' 2)"
eq "args set adds" "-v --a=2|-v -a 2|-v --flag|-storage.path=/x" "$(_app_args set -v --a 2)|$(_app_args set -v -a 2)|$(_app_args set -v --flag -)|$(_app_args set '' -storage.path /x)"
eq "args set twice given: one left" "--a=3 -v" "$(_app_args set '--a=1 -v --a=2' --a 3)"
eq "args drop" "-v|-v x|-v" "$(_app_args drop '--a=1 -v' --a)|$(_app_args drop '--a -v x' --a)|$(_app_args drop '--a x -v' --a value)"
eq "args set in front of the folders" "git daemon --user=x --export-all /srv|git daemon --user=x|prog -u x /srv|-u x /srv|git daemon --user=x /srv" "$(_app_args set 'git daemon --export-all /srv' --user x front=daemon)|$(_app_args set 'git daemon' --user x front=daemon)|$(_app_args set 'prog /srv' -u x front)|$(_app_args set '/srv' -u x front0)|$(_app_args set 'git daemon --user=y /srv' --user x front=daemon)"
echo "apps-edit: $pass passed, $fail failed"; (( fail == 0 ))
