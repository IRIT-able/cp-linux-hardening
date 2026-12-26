#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with made-up programs, as Linux and as FreeBSD: every shape and action once, what an audit says,
# entries with mistakes, a refused value costs only itself, ports that go on purpose, a stopped service, the scoring engine,
# the forensics questions, and a hardener of lib/apps with another opinion. test-readme-set-real-*.sh have the real programs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_ERR_OK='NOT_SET'
APPS_DIR=$HW/apps; export APPS_DIR; mkdir -p "$APPS_DIR"; useradd -r qasvc 2>/dev/null
F=/etc/qa; B=/usr/local/sbin; mkdir -p $F
prog() { printf '#!/bin/sh\n%s\n' "${2:-exit 0}" >$B/$1; chmod 755 $B/$1; }
line() { grep -F -- "$1" "$OUT" | sed 's/^.*\] //' | head -1; }           # the first line with this text, without time and status
status() { grep -F -- "$1" "$OUT" | grep -oE '\[(OK|WOULD CHANGE|REPORT[^]]*|CHANGED|ERROR|INFO)\]' | head -1 | tr -d '[]'; }

files() {
  rm -rf /etc/qa; mkdir -p $F/data
  printf '# flat\nmax_clients = 200   # many\nlog_file = /var/log/old.log\nadmin_password = hunter22x\nidle = 90s\nleft = 1\ncolour = red\n' >$F/a.conf
  printf 'server:\n  timeout: 60\n  name: "old"\n  tls:\n    min: "1.0"\nusers: []\n' >$F/a.yaml
  printf '{\n  "log": { "level": "debug", "keep": 3 },\n  "url": "http://x/"\n}\n' >$F/a.json
  printf '[server]\nport = 8080\nworkers = 4\n[client]\nport = 1\n' >$F/a.ini
  printf 'Workers 9\nQuiet\nAllow 192.0.2.1\nAllow 192.0.2.2\n' >$F/words.txt
  printf '<conf>\n  <limits><clients>100</clients></limits>\n  <name>a</name>\n</conf>\n' >$F/a.xml
  printf 'http {\n\tserver {\n\t\tlisten 80;\n\t\tdeny all;\n\t}\n}\n' >$F/a.blocks
  chmod 666 $F/a.conf; chmod 755 $F/data; chown -R root:root /etc/qa
}

for sys in linux freebsd; do
  apps_env $sys ""; files; rm -f "${APPS_DIR:?}"/*.sh; prog qa-prog; svc qa-prog 8080
  if [[ $sys == linux ]]; then E=/etc/default/qa-prog:ARGS; printf 'ARGS="-m 64 -l 127.0.0.1 --verbose"\n' >/etc/default/qa-prog; ARGF=/etc/default/qa-prog
  else E=rc.conf:qa_prog_flags; printf 'qa_prog_enable="YES"\nqa_prog_flags="-m 64 -l 127.0.0.1 --verbose"\nother="1"\n' >/etc/rc.conf; ARGF=/etc/rc.conf; fi
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=(
    'qa-prog | $F/a.conf | max_clients | 40'
    'qa-prog|$F/a.conf|log_file|/var/log/qa/a\\|b.log'
    'qa-prog | $F/a.conf | admin_password | n3w-Secret-99'
    'qa-prog | $F/a.conf | idle | <=2m'
    'qa-prog | $F/a.conf | left | >=5'
    'qa-prog | $F/a.conf | colour | red'
    'qa-prog | $F/a.conf | - left2'
    'qa-prog | $F/a.conf | mode 640'
    'qa-prog | $F/a.conf | owner root:qasvc'
    'qa-prog | $F/data | mode <=750'
    'qa-prog | $F/a.yaml | server/timeout | <=30'
    'qa-prog | $F/a.yaml | server/name | new name'
    'qa-prog | $F/a.yaml | server/tls/min | >=1.2'
    'qa-prog | $F/a.json | log/level | warn'
    'qa-prog | $F/a.json | log/keep | 7'
    'qa-prog | $F/a.json | url | http://y/'
    'qa-prog | $F/a.ini | [server]workers | <=8'
    'qa-prog | $F/a.ini | [server]timeout | 5'
    'qa-prog | $F/words.txt | Workers | 2'
    'qa-prog | $F/words.txt | - Allow | 192.0.2.1'
    'qa-prog | $F/words.txt | + Allow | 192.0.2.7'
    'qa-prog | $F/words.txt | Secure | -'
    'qa-prog | $F/a.xml | conf/limits/clients | 40'
    'qa-prog | $F/a.blocks | http/keepalive_timeout | 30 | nest'
    'qa-prog | $E | -m | 128'
    'qa-prog | $E | - --verbose'
  )"
  app_cycle $F/a.conf $F/data $F/a.yaml $F/a.json $F/a.ini $F/words.txt $F/a.xml $F/a.blocks $ARGF 2>/dev/null
  cp "$HW/audit" "$OUT"
  eq "audit: file, key, present and wanted value" "README, qa-prog: $F/a.conf: max_clients: now 200, wanted 40|WOULD CHANGE" "$(line ': max_clients:')|$(status ': max_clients:')"
  eq "audit: what is right already" "README, qa-prog: $F/a.conf: colour: now red, wanted red - ok|OK" "$(line ': colour:')|$(status ': colour:')"
  eq "audit: at most, met" "README, qa-prog: $F/a.conf: idle: now 90s, wanted <=2m - ok" "$(line ': idle:')"
  eq "audit: a missing key" "README, qa-prog: $F/a.ini: [server]timeout: now (not set), wanted 5" "$(line '[server]timeout')"
  eq "audit: a password is not shown" "README, qa-prog: $F/a.conf: admin_password: now (hidden), wanted (hidden)" "$(line ': admin_password:')"
  eq "audit: mode and owner" "$F/a.conf: mode: now 666, wanted 640|$F/a.conf: owner: now root:root, wanted root:qasvc" "$(line ': mode: now 666' | cut -d' ' -f3-)|$(line ': owner:' | cut -d' ' -f3-)"
  eq "audit: an option" "README, qa-prog: $E: -m: now 64, wanted 128" "$(line ': -m:')"
  eq "audit: one line for each entry" 26 "$(grep -cE '\] README, qa-prog: .*: now .*, wanted ' "$OUT")"
  cp "$HW/apply" "$OUT"
  eq "eq" "40|/var/log/qa/a|b.log|n3w-Secret-99|90s|5|red" "$(for k in max_clients log_file admin_password idle left colour; do app_v $k $F/a.conf; done | paste -sd'|')"
  eq "comment behind the value stays" 1 "$(grep -c '^max_clients = 40   # many' $F/a.conf)"
  eq "mode and owner" "640 root:qasvc 750 root:root" "$(mode $F/a.conf) $(mode $F/data)"
  eq "yaml" "30|new name|1.2" "$(sed -n -E 's/^ *(timeout|name|min): "?([^"]*)"?$/\2/p' $F/a.yaml | paste -sd'|')"
  eq "yaml: a text stays a text" 1 "$(grep -c 'min: "1.2"' $F/a.yaml)"
  eq "json: a text stays a text, a number a number" "warn 7 http://y/" "$(python3 -c "import json; d = json.load(open('$F/a.json')); print(d['log']['level'], d['log']['keep'] + 0, d['url'])")"
  eq "ini: only in its section" "[server]|port = 8080|workers = 4|timeout = 5|[client]|port = 1" "$(paste -sd'|' $F/a.ini)"
  eq "words: one line of a key off, one more" "Workers 2|Quiet|# disabled by cp scripts: Allow 192.0.2.1|Allow 192.0.2.2|Allow 192.0.2.7|Secure" "$(paste -sd'|' $F/words.txt)"
  eq "xml" "<clients>40</clients>" "$(grep -o '<clients>.*</clients>' $F/a.xml)"
  eq "blocks" 1 "$(grep -c $'^\tkeepalive_timeout 30;' $F/a.blocks)"
  eq "options" '"-m 128 -l 127.0.0.1"' "$(grep -h 'l 127' $ARGF | cut -d= -f2-)"
  eq "one restart, everything in one go" "1 1" "$(svc_calls | grep -c 'restart qa-prog') $(grep -c '\[CHANGED\]' "$OUT")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" "$HW"/state/cp-log-*.txt | grep -cE 'hunter22x|n3w-Secret')"
  eq "a backup" 1 "$(grep -l 'max_clients = 200' "$HW"/state/cp-backup/t$((N_RUN-1))$F/a.conf | wc -l)"

  # ---- entries with mistakes: a clear line each, the good one is done, the run goes on ----
  apps_env $sys ""; files; svc qa-prog 8080; mkdir -p /opt/CyberPatriot; printf 'a = 0\n' >/opt/CyberPatriot/x.conf; ln -sf /opt/CyberPatriot/x.conf $F/link.conf; printf 'a\0b' >$F/bin.conf; printf 'one = 1\ntwo 2 3\n{ x\n' >$F/mess.conf
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=(
    'qa-prog | $F/a.conf | max_clients'
    'qa-prog | $F/none.conf | a | 1'
    'qa-nothing | $F/a.conf | left | 2'
    'qa-prog | $F/a.conf | log_file | a | b'
    'qa-prog | $F/link.conf | a | 1'
    'CCSClient | $F/a.conf | a | 1'
    'qa-prog | $F/bin.conf | a | 1'
    'qa-prog | $F/mess.conf | one | 2'
    'qa-prog | $F/a.conf | mode 9'
    'qa-prog | $F/data | mode 640'
    'qa-prog | /etc | mode 700'
    'qa-prog | /etc/passwd | a | 1'
    'qa-prog | $F/a.conf | owner nobody-here'
    'just words'
    'qa-prog | $F/a.conf | max_clients | 1'
    'qa-prog | $F/words.txt | Allow | 192.0.2.9'
    'qa-prog | $F/a.blocks | mail/server/listen | 1 | tag'
    '- | $F/a.conf | max_clients | 40'
  )"
  app_run --audit; app_run --apply
  n=0; for w in 'it has no VALUE' 'there is no such file' "there is no service 'qa-nothing' here" 'the fifth field is the shape' 'scoring engine' 'scoring engine' 'no text file' 'cannot be recognised' 'a mode is three' 'needs the x bit' "not only this program's" 'accounts, sudo and PAM' 'no account nobody-here' 'write it as: SERVICE'; do
    n=$((n+1)); eq "mistake $n: said on one line" 1 "$(grep "README_SETTINGS, entry $n " "$OUT" | grep -cF "$w")"; done
  eq "the same key twice: the last one counts" "1 40" "$(grep -c 'entry 15 .*entry 18 is about the same key' "$OUT") $(app_v max_clients $F/a.conf)"
  eq "one of two lines: not guessed" "1 2" "$(grep -c 'words.txt: Allow: .*cannot be told' "$OUT") $(grep -c '^Allow' $F/words.txt)"
  eq "nothing else changed" "a = 0 666 755" "$(cat /opt/CyberPatriot/x.conf) $(mode $F/a.conf | cut -d' ' -f1) $(mode $F/data | cut -d' ' -f1)"
  eq "the mistakes are listed at the end of the run too" 15 "$(grep -c 'README_SETTINGS, entry' "$HW"/state/cp-warn-t$N_RUN.txt)"
  eq "no service to restart" 0 "$(svc_calls | grep -c start)"

  # ---- the config test refuses one value; the service does not come up with another ----
  apps_env $sys ""; files; svc qa-prog 8080; svc nginx 80; prog nginx 'grep -q "^left = 9" /etc/qa/a.conf && exit 1; exit 0'; svc_hook nginx 'grep -q "^colour = blue" /etc/qa/a.conf && exit 1; exit 0'
  apps_conf 'REQUIRED_SERVICES=(nginx)' "README_SETTINGS=('nginx | $F/a.conf | left | 9' 'nginx | $F/a.conf | colour | blue' 'nginx | $F/a.conf | idle | 5s' 'nginx | $F/data | mode 700')"
  app_run --apply
  eq "refused by the test, refused by the start: only these two go back" "1 red 5s 700" "$(app_v left $F/a.conf) $(app_v colour $F/a.conf) $(app_v idle $F/a.conf) $(mode $F/data | cut -d' ' -f1)"
  eq "... and both are reported" "1 1" "$(grep -c 'refused and put back: .*left: now 1, wanted 9 .*config test' "$OUT") $(grep -c 'refused and put back: .*colour: now red, wanted blue .*did not run' "$OUT")"
  eq "the service runs" yes "$([[ -e $SD/active/nginx ]] && echo yes)"
  a=$(_state $F/a.conf $F/data); app_run --apply; eq "refused again, nothing moves" "$a" "$(_state $F/a.conf $F/data)"; rm -f /usr/local/sbin/nginx

  # ---- a folder's mode comes back when the service needs it ----
  apps_env $sys ""; files; svc qa-prog 8080; svc_hook qa-prog "[ \"\$(/usr/bin/stat -c %a $F/data)\" = 755 ]"
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=('qa-prog | $F/data | mode 700' 'qa-prog | $F/a.conf | left | 7')"; app_run --apply
  eq "folder: mode back, what the service takes stays" "755 root:root 7 1" "$(mode $F/data) $(app_v left $F/a.conf) $(grep -c 'refused and put back: .*mode: now 755, wanted 700' "$OUT")"

  # ---- ports ----
  apps_env $sys ""; files; svc qa-prog 8080; svc_hook qa-prog 'sed -n "s/^port = \([0-9]*\)\$/\1/p" /etc/qa/a.ini | head -1 >'"$SD/listen/qa-prog"
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=('qa-prog | $F/a.ini | [server]port | 9090' 'qa-prog | $F/a.ini | [server]workers | 2')"
  app_run --apply; eq "its port moves: that is wanted" "port = 9090 workers = 2 0" "$(sed -n 2,3p $F/a.ini | paste -sd' ') $(grep -cE 'refused|FAILED' "$OUT")"
  eq "... and it is seen on the new one" 1 "$(has 'listens on port 9090 now')"
  apps_env $sys ""; files; svc qa-prog 8080 8443; svc_hook qa-prog "grep -q '^workers = 2' $F/a.ini && echo 8080 >$SD/listen/qa-prog || echo 8080 8443 >$SD/listen/qa-prog"
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=('qa-prog | $F/a.ini | [server]workers | 2')"
  app_run --apply; eq "a port that goes without being named: back" "workers = 4 1" "$(sed -n 3p $F/a.ini) $(grep -c 'ERROR.*nothing listened on tcp/8443' "$OUT")"
  apps_conf "README_SETTINGS+=('qa-prog | - | closes 8443')"; app_run --apply; eq "... and named" "workers = 2 0" "$(sed -n 3p $F/a.ini) $(grep -c 'nothing listened on' "$OUT")"

  # ---- stopped ----
  apps_env $sys ""; files; svc qa-prog 8080; rm -f "$SD/active/qa-prog"; apps_conf "README_SETTINGS=('qa-prog | $F/a.ini | [server]workers | 2')"
  app_run --apply; eq "stopped and not required: changed, not started" "workers = 2 0" "$(sed -n 3p $F/a.ini) $(svc_calls | grep -c start)"
  files; apps_conf 'REQUIRED_SERVICES=(qa-prog)'; app_run --apply; eq "stopped and required: started" "workers = 2 yes" "$(sed -n 3p $F/a.ini) $([[ -e $SD/active/qa-prog ]] && echo yes)"

  # ---- first the forensics questions ----
  files; apps_conf 'FORENSICS_DONE="no"'; a=$(_state $F/a.ini); app_run --apply; eq "no edit before the forensics questions" "$a" "$(_state $F/a.ini)"

  # ---- a hardener of lib/apps thinks otherwise ----
  apps_env $sys ""; files; prog qa-prog; svc qa-prog 8080; prog qa-boom
  cat >"$APPS_DIR/qa.sh" <<'E'
app_register qa-prog "QA program" have="qa-prog" unit="qa-prog" rc="qa-prog"
qa_prog_harden() {
  app_set eq /etc/qa/a.conf max_clients 500 "its own idea"
  app_set eq /etc/qa/a.conf left 3 "its own idea"
  app_set eq /etc/qa/a.conf gone 1 "the README wants it out"
  app_drop eq /etc/qa/a.conf log_file "its own idea"
  app_set yaml /etc/qa/a.yaml server/timeout 99 "its own idea"
  app_set json /etc/qa/a.json log/level '"error"' "its own idea" ok='~^(error|warn)$'
  app_edit /etc/qa/a.conf "its own idea" qa_prog_text
  app_off /etc/qa/a.blocks 'listen|deny' "its own idea"
  app_secret /etc/qa/a.conf qasvc "its own idea"
  app_arg "$([[ $APP_OS == freebsd ]] && echo rc:qa_prog_flags || echo /etc/default/qa-prog:ARGS)" "--memory|-m" 32 "its own idea"
  app_commit done="fine"
}
qa_prog_text() { sed -E 's/^(idle = ).*/\11s/; s/^(colour = ).*/\1green/' "$1"; }
E
  printf 'app_register qa-boom "QA boom" have="qa-boom" unit="qa-prog" names="qa-prog"\nqa_boom_harden() { echo "$NOT_SET_ANYWHERE"; }\n' >"$APPS_DIR/boom.sh"
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=(
    'qa-prog | $F/a.conf | max_clients | 40' 'qa-prog | $F/a.conf | log_file | /var/log/new' 'qa-prog | $F/a.conf | - gone' 'qa-prog | $F/a.conf | idle | 5s' 'qa-prog | $F/a.conf | mode 644'
    'qa-prog | $F/a.yaml | server/timeout | <=30' 'qa-prog | $F/a.blocks | http/server/listen | 8080' 'qa-prog | $F/a.json | log/level | warn' 'qa-prog | $E | -m | 128')"
  app_run --audit; app_run --apply; cp "$OUT" "$HW/apply"; a=$(_state $F/a.conf $F/a.yaml $F/a.json $F/a.blocks $ARGF); : >"$SD/calls"; app_run --apply
  eq "a second apply changes nothing" "$a" "$(_state $F/a.conf $F/a.yaml $F/a.json $F/a.blocks $ARGF)"; eq "a second apply restarts nothing" "0 0" "$(svc_calls | grep -c restart) $(grep -c '\[CHANGED\]' "$OUT")"
  cp "$HW/apply" "$OUT"
  eq "the README's values" "40 /var/log/new 5s 30 8080; warn 0" "$(app_v max_clients $F/a.conf) $(app_v log_file $F/a.conf) $(app_v idle $F/a.conf) $(awk '/timeout/ { print $2 }' $F/a.yaml) $(awk '$1 == "listen" { print $2 }' $F/a.blocks) $(python3 -c "import json; print(json.load(open('$F/a.json'))['log']['level'])") $(grep -c gone $F/a.conf)"
  eq "what the README does not name is still corrected" "3 green 1" "$(app_v left $F/a.conf) $(app_v colour $F/a.conf) $(grep -c 'disabled by cp scripts.*deny all' $F/a.blocks)"
  eq "the README's mode; the group of the hardener" "644 root:qasvc" "$(mode $F/a.conf)"
  eq "the README's option" 1 "$(grep -c -- '-m 128' $ARGF)"
  eq "it says that it leaves them alone" 1 "$(( $(grep -c 'is in README_SETTINGS and left to it' "$OUT") >= 6 ))"
done

# ---------- only on one system ----------
apps_env linux ""; files; rm -f "${APPS_DIR:?}"/*.sh; svc qa-prog 8080
apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=('qa-prog | unit | LimitNOFILE | 4096' 'qa-prog | unit | --level | 3' 'qa-prog | unit | --max | <=5' 'x | rc.conf | y | 1')"
printf '[Service]\nExecStart=/usr/local/sbin/qa-prog --level 1 --max 4\n' >/etc/systemd/system/qa-prog.service
app_cycle /etc/systemd/system/qa-prog.service /etc/systemd/system/qa-prog.service.d/zz-cp.conf
cp "$HW/audit" "$OUT"; eq "unit: shown" "README, qa-prog: unit: LimitNOFILE: now (not set), wanted 4096|README, qa-prog: unit: --max: now 4, wanted <=5 - ok" "$(line LimitNOFILE)|$(line ': --max:')"
eq "unit: a property and an option" "LimitNOFILE=4096|ExecStart=/usr/local/sbin/qa-prog --level 3 --max 4" "$(cat /etc/systemd/system/qa-prog.service /etc/systemd/system/qa-prog.service.d/*.conf | grep -E '^(Limit|ExecStart=/)' | tail -2 | sort -r | paste -sd'|')"
eq "rc.conf is not here" 1 "$(has 'rc.conf is a file of FreeBSD')"; rm -rf /etc/systemd/system/qa-prog.service.d; rm -f /etc/systemd/system/qa-prog.service
# a unit that only stands for the running ones: the program behind it is what must run
apps_env linux ""; files; printf '[Service]\nType=oneshot\nExecStart=/bin/true\n' >/etc/systemd/system/qa-many.service; svc qa-many; svc qa-many@one 8080; svc_hook qa-many@one 'grep -q "^left = 9" /etc/qa/a.conf && exit 1; exit 0'
apps_conf 'REQUIRED_SERVICES=(qa-many)' "README_SETTINGS=('qa-many | $F/a.conf | left | 9' 'qa-many | $F/a.conf | idle | 1s')"; app_run --apply
eq "an umbrella unit: its instance tells" "1 1s 1" "$(app_v left $F/a.conf) $(app_v idle $F/a.conf) $(grep -c 'refused and put back: .*qa-many@one did not run' "$OUT")"; rm -f /etc/systemd/system/qa-many.service
apps_env freebsd ""; files; printf 'qa_prog_enable="YES"\nqa_prog_user="root"\nqa_prog_level="1"\n' >/etc/rc.conf; svc qa-prog
apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=('qa-prog | rc.conf | qa_prog_user | www' 'qa-prog | /etc/rc.conf | - qa_prog_level' 'qa-prog | rc.conf | qa_prog_max | >=12' 'qa-prog | unit | A | 1')"; app_cycle /etc/rc.conf
eq "rc.conf: variables" 'qa_prog_enable="YES"|qa_prog_user="www"|qa_prog_max="12"|# disabled by cp scripts: qa_prog_level="1"' "$(paste -sd'|' /etc/rc.conf)"
eq "no units there" 1 "$(has 'FreeBSD has no units')"
# an older config.conf without the option
apps_env linux ""; app_run --audit; eq "no README_SETTINGS: nothing said" 0 "$(grep -c README_SETTINGS "$OUT")"

# ---------- numbers that can be compared, and the shapes seen in a file ----------
OS=units; . "$REPO/lib/common.sh"; . "$REPO/lib/apps.sh"; APP_TITLE=t; _APP_T=$HW
m() { rset_meets "$@" && echo yes || echo no; }
eq "at most, at least" "yes no no yes yes no yes yes no no no" "$(m '<=' 40 40) $(m '<=' 41 40) $(m '<=' 0 40) $(m '>=' 12 12) $(m '<=' 90s 2m) $(m '<=' 3m 2m) $(m '<=' 512K 1M) $(m '>=' TLSv1.3 TLSv1.2) $(m '>=' SSLv3 TLSv1.2) $(m '<=' 5m 300) $(m '<=' unlimited 5)"
while IFS='|' read -r want file text; do printf "$text" >"$HW/shape"; [[ $file == - ]] && file=$HW/shape; eq "shape of $file ($text)" "$want" "$(rset_shape "$file" k)"; done <<'E'
nest|/etc/nginx/nginx.conf|
nest|/usr/local/etc/namedb/named.conf|
sect|/usr/local/etc/haproxy.conf|
tag|/usr/local/etc/apache24/httpd.conf|
brace|/usr/local/etc/dovecot/dovecot.conf|
lua|/etc/prosody/prosody.cfg.lua|
sh|/etc/default/x|
unit|/etc/systemd/system/x.service.d/a.conf|
eq|-|a = 1\nb=2\n
sp|-|a 1\nb 2 3\n
yaml|-|a:\n  b: 1\n
colon|-|a: 1\nb: 2\n
ini|-|x = 1\n[a]\nb = 1\n
json|-|{ "a": 1 }\n
xml|-|<a>\n <b>1</b>\n</a>\n
tag|-|<Directory /x>\n Options None\n</Directory>\nA b\n
nest|-|a {\n b 1;\n c 2;\n}\n
brace|-|a {\n b = 1\n}\nc = 2\n
|-|a {\n b 1;\n c = 2\n}\n
|-|a = 1\nb 2\nc: 3\n
|-|# nothing\n
eq|-|# All as built in\n#limit = 5\n#name = x\n
E
eq "text for json, yaml, php, xml" "\"a\\\"b\"|true|'a: b'|\"5\"|'it\\'s'|a&amp;b&lt;c &amp; &amp;" "$(rset_dress json '"x"' 'a"b')|$(rset_dress json false yes)|$(rset_dress yaml x 'a: b')|$(rset_dress yaml '"1"' 5)|$(rset_dress php "'x'" "it's")|$(rset_dress xml x 'a&b<c &amp; &')"
sec() { rset_secret "$@" && echo hide || echo show; }
eq "what is a password" "hide hide hide hide show show show hide" "$(sec requirepass x) $(sec db/password x) $(sec '[admin]api_key' x) $(sec DB_PASSWD x) $(sec PasswordAuthentication no) $(sec min_password_length 8) $(sec keepalive 5) $(sec url 'postgres://u:pw@h/db')"
eq "module 110 calls it on both systems, after apps_run" 2 "$(for f in 110-apps-desktop.sh freebsd/110-apps-desktop.sh; do sed -n '/^apps_run$/,$p' "$REPO/$f"; done | grep -c '^readme_settings_run$')"
apps_end
