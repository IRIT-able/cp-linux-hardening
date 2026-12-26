#!/usr/bin/env bash
# lib/apps.sh, the loader of lib/apps/*.sh, with made-up programs: who is reviewed, what an audit and an apply do, one
# refused setting does not cost the others, a crash stops only its own program, everything goes back when a service
# does not come up. Both as Linux and as FreeBSD. Then the rules every file in lib/apps must keep.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_ERR_OK='NOT_SET|broken\.sh'   # the mistakes planted below
APPS_DIR=$HW/apps; export APPS_DIR; mkdir -p "$APPS_DIR"; useradd -r qasvc 2>/dev/null; useradd -m -u 1500 qauser 2>/dev/null
B=/usr/local/sbin; F=/etc/qa; mkdir -p $F
prog() { printf '#!/bin/sh\n%s\n' "${2:-exit 0}" >$B/$1; chmod 755 $B/$1; }
app() { cat >"$APPS_DIR/$1.sh"; }
prog qa-one; prog qa-two; prog qa-three; prog qa-web

# one: a daemon with a check, a password file, an own account, a command-line option
app one <<'E'
app_opt QA_ONE_LEVEL 5
app_register qa-one "QA one" have="qa-one" unit="qa-one" rc="qa-one" names="qaone"
qa_one_harden() {
  local c=/etc/qa/one.conf
  app_layers $c /etc/qa/one.d/*.conf
  app_set eq @ debug no "no debug output"
  app_set eq @ level "$QA_ONE_LEVEL" "enough log" ok='>=5'
  app_set eq @ newkey yes "a key old versions lack"
  app_drop eq @ allow "open to everyone" if='^all$'
  app_secret $c qasvc "holds a password"
  app_user qasvc "no root" own="/var/lib/qa-one"
  app_arg "$([[ $APP_OS == freebsd ]] && echo rc:qa_one_flags || echo /etc/default/qa-one:ARGS)" --listen 127.0.0.1 "local only" unset=ok
  app_commit check="qa-one -t" probe="test -e /etc/qa/one.conf" done="fine"
}
E
app two <<'E'
app_register qa-two "QA two" have="qa-two" unit="qa-two" rc="qa-two"
qa_two_harden() { app_set eq /etc/qa/two.conf a 1 "why"; echo "$NOT_SET_ANYWHERE"; app_commit; }
E
app three <<'E'
app_register qa-three "QA three" have="qa-three" unit="qa-three" rc="qa-three" switch=QA3
qa_three_harden() { app_set sp /etc/qa/three.conf mode safe "why"; }
E
app web <<'E'
app_register qa-web "QA web" have="qa-web" web=yes
qa_web_harden() { app_set php /etc/qa/web.php '$signup' false "no sign-up"; app_commit; }
E
printf 'this is ( not bash\n' >"$APPS_DIR/broken.sh"
printf 'echo "$ALSO_NOT_SET"\n' >"$APPS_DIR/crash.sh"

reset_files() {
  rm -rf $F/one.d /etc/systemd/system/qa-*.service.d; mkdir -p $F/one.d /var/lib/qa-one; : >/var/lib/qa-one/x; chown root /var/lib/qa-one /var/lib/qa-one/x
  printf '# one\ndebug = yes\nlevel = 1 # low\nallow = all\nport = 81\n' >$F/one.conf; chown root:root $F/one.conf; chmod 644 $F/one.conf
  printf 'debug = yes\n' >$F/one.d/50.conf
  printf 'a = 0\n' >$F/two.conf; printf 'mode open\n' >$F/three.conf; printf '<?php\n$signup = true;\n' >$F/web.php
  prog qa-one 'exit 0'
  if [[ $OS == linux ]]; then
    printf 'ARGS="--listen 0.0.0.0 -v"\n' >/etc/default/qa-one
    mkdir -p /etc/systemd/system/qa-one.service.d; printf '[Service]\nUser=root\nNice=5\n' >/etc/systemd/system/qa-one.service.d/override.conf
    mkdir -p /lib/systemd/system; printf '[Service]\nUser=qasvc\nExecStart=/usr/local/sbin/qa-one $ARGS\n' >/lib/systemd/system/qa-one.service
  else printf 'qa_one_enable="YES"\nqa_one_flags="--listen 0.0.0.0 -v"\nqa_one_user="root"\n' >/etc/rc.conf; fi
}
runs_as() { if [[ $OS == linux ]]; then cat /lib/systemd/system/qa-one.service /etc/systemd/system/qa-one.service.d/*.conf | grep '^User=' | tail -1; else grep '^qa_one_user=' /etc/rc.conf | tail -1 | tr -d '"'; fi; }
args() { if [[ $OS == linux ]]; then cat /etc/default/qa-one; else grep '^qa_one_flags=' /etc/rc.conf; fi; }
everything() { _state $F/*.conf $F/one.d/* /etc/default/qa-one /etc/rc.conf /etc/systemd/system/qa-one.service.d/*; }

for sys in linux freebsd; do
  apps_env $sys ""; reset_files; svc qa-one 81; svc qa-two; svc qa-three
  # ---- nothing required ----
  a=$(everything); app_run --apply
  eq "not required: nothing changes" "$a" "$(everything)"
  eq "not required: it says so" 4 "$(grep -c 'not in REQUIRED_SERVICES - its settings are not reviewed' "$OUT")"
  eq "a file that does not parse is named, the rest goes on" 1 "$(has 'broken.sh does not parse')"
  eq "a file that crashes is named, the rest goes on" 1 "$(has 'crash.sh stopped with an error')"


  # ---- required ----
  apps_conf 'REQUIRED_SERVICES=(qaone qa-two qa-three apache2)' 'QA3="no"'
  a=$(everything); app_run --audit; eq "audit changes nothing" "$a" "$(everything)"; eq "audit restarts nothing" "" "$(svc_calls)"
  eq "audit names each setting" 1 "$(has "$F/one.conf: level: 1 -> 5 (enough log)")"; eq "audit: would change" 1 "$(grep -c 'WOULD CHANGE.*QA one: [0-9]* setting' "$OUT")"
  app_run --apply
  eq "conf.d: the key is right in both files" "no no" "$(app_v debug $F/one.conf) $(app_v debug $F/one.d/50.conf)"
  eq "conf.d: a new key goes to the main file" "yes " "$(app_v newkey $F/one.conf) $(app_v newkey $F/one.d/50.conf)"
  eq "comment kept, unknown lines kept" $'level = 5 # low\nport = 81' "$(grep -E 'level|port' $F/one.conf)"
  eq "open rule off" 1 "$(grep -c '^# disabled by cp scripts: allow = all' $F/one.conf)"
  eq "password file private, still readable for the service" "640 root:qasvc" "$(mode $F/one.conf)"
  eq "own account again" "$([[ $sys == linux ]] && echo User=qasvc || echo qa_one_user=qasvc)" "$(runs_as)"
  eq "files it wrote as root are its own" qasvc "$(/usr/bin/stat -c %U /var/lib/qa-one/x)"
  eq "command-line option" 1 "$(args | grep -c 'listen 127.0.0.1 -v')"
  [[ $sys == linux ]] && eq "other lines of the drop-in stay" 1 "$(grep -c '^Nice=5' /etc/systemd/system/qa-one.service.d/override.conf)"
  eq "one restart" 1 "$(svc_calls | grep -c 'restart qa-one')"
  eq "backup of the old file" 1 "$(grep -c 'level = 1' "$HW"/state/cp-backup/t$N_RUN$F/one.conf)"
  eq "a crash undoes nothing else and is an error" "1 a = 0" "$(has 'QA two: its hardener stopped with an error') $(cat $F/two.conf)"
  eq "switched off: reported, not changed" "1 mode open" "$(has 'QA three: 1 setting(s) above left as they are (QA3=no)') $(cat $F/three.conf)"
  eq "web program counts with a required web server" '$signup = false;' "$(tail -1 $F/web.php)"
  eq "counters reach the module" 1 "$(grep -cE 'summary.*changed=2 .*errors=[1-9]' "$OUT")"
  a=$(everything); : >"$SD/calls"; app_run --apply; eq "a second run changes nothing" "$a" "$(everything)"; eq "second run: no restart" 0 "$(svc_calls | grep -c restart)"; eq "second run: OK line" 1 "$(has 'QA one: fine')"

  # ---- the config test refuses one setting ----
  reset_files; prog qa-one 'grep -q "^newkey" /etc/qa/one.conf && exit 1; exit 0'; : >"$SD/calls"; app_run --apply
  eq "refused setting is out, the others are in" " no 5 640 root:qasvc" "$(app_v newkey $F/one.conf) $(app_v debug $F/one.conf) $(app_v level $F/one.conf) $(mode $F/one.conf)"
  eq "refused setting is reported" 1 "$(grep -c 'refused and put back: .*newkey' "$OUT")"
  eq "no error for it" 0 "$(grep -c 'ERROR.*QA one' "$OUT")"

  # ---- the service does not come up with one setting ----
  reset_files; svc_hook qa-one 'grep -q "^level = 5" /etc/qa/one.conf && exit 1; exit 0'; app_run --apply
  eq "restart fails: that setting back, the others in" "1 no yes" "$(app_v level $F/one.conf) $(app_v debug $F/one.conf) $(app_v newkey $F/one.conf)"
  eq "the service runs" yes "$([[ -e $SD/active/qa-one ]] && echo yes)"

  # ---- it never comes up again ----
  reset_files; a=$(everything); svc_hook qa-one 'exit 1'; touch "$SD/active/qa-one"; app_run --apply
  eq "never comes up: every file as before" "$a" "$(everything)"; eq "never comes up: an error, in the summary too" "1 1" "$(has 'look at it now') $(grep -c 'qa-one is not running' "$HW"/state/cp-warn-t$N_RUN.txt)"
  rm -f "$SD/hook/qa-one"; touch "$SD/active/qa-one"

  # ---- the config test fails already ----
  reset_files; a=$(everything); prog qa-one 'exit 1'; : >"$SD/calls"; app_run --apply
  eq "test failed before: nothing changed, never restarted" "$a 0" "$(everything) $(svc_calls | grep -c restart)"
  eq "test failed before: said once, not for each setting" "1 0" "$(grep -c 'QA one: .*already fails with the settings as they are, so [0-9]* setting' "$OUT") $(grep -cE '(REPORT.*refused and put back|ERROR).*QA one' "$OUT")"

  # ---- stopped, but it starts at boot ----
  reset_files; prog qa-one; svc_hook qa-one 'grep -q "^newkey" /etc/qa/one.conf && exit 1; exit 0'; rm -f "$SD/active/qa-one"; app_run --apply
  eq "stopped: a setting it does not start with goes back, the others are in, and it runs" " no 5 yes 1" "$(app_v newkey $F/one.conf) $(app_v debug $F/one.conf) $(app_v level $F/one.conf) $([[ -e $SD/active/qa-one ]] && echo yes) $(grep -c 'refused and put back: .*newkey' "$OUT")"
  reset_files; svc_hook qa-one 'exit 1'; rm -f "$SD/active/qa-one"; app_run --apply
  eq "stopped, and it starts with neither: the settings are made" "yes no 0" "$(app_v newkey $F/one.conf) $(app_v debug $F/one.conf) $(grep -c 'ERROR.*QA one' "$OUT")"
  reset_files; rm -f "$SD/hook/qa-one" "$SD/enabled/qa-one" "$SD/failed/qa-one"; : >"$SD/calls"; app_run --apply
  eq "stopped and off at boot: the settings are made, it is not started" "yes 0" "$(app_v newkey $F/one.conf) $(svc_calls | grep -cE 'start')"; touch "$SD/enabled/qa-one" "$SD/active/qa-one"

  # ---- the old process writes a file as root while it ends ----
  reset_files; svc_hook qa-one ': >/var/lib/qa-one/state; chown root /var/lib/qa-one/state'; app_run --apply
  eq "what the old process wrote last is the account's own, too" qasvc "$(/usr/bin/stat -c %U /var/lib/qa-one/state)"; rm -f "$SD/hook/qa-one"

  # ---- it cannot start on what the old process, still root, wrote as it ended ----
  if [[ $sys == freebsd ]]; then   # on Linux nothing is stopped first: units that need this one would go with it
    reset_files; : >/var/lib/qa-one/state; chown qasvc /var/lib/qa-one/state
    svc_hook qa-one '[[ $(/usr/bin/stat -c %U /var/lib/qa-one/state) != root ]]'; sed -i 's|^  start) |  stop) chown root /var/lib/qa-one/state; rm -f "$SD/active/$n"; exit 0 ;;&|' "$FAKE/svc-do"; app_run --apply
    eq "stopped before its files change hands" "qa_one_user=qasvc qasvc 0" "$(runs_as) $(/usr/bin/stat -c %U /var/lib/qa-one/state) $(grep -cE '(refused and put back|ERROR).*QA one' "$OUT")"
    rm -f "$SD/hook/qa-one" "$SD/failed/qa-one"; sed -i 's|^  stop) chown[^&]*exit 0 ;;||' "$FAKE/svc-do"; touch "$SD/active/qa-one"
  fi
  # ---- the account is refused: root's files are root's again ----
  reset_files; : >/var/lib/qa-one/own; chown qasvc /var/lib/qa-one/own
  if [[ $sys == linux ]]; then svc_hook qa-one 'grep -rqs "^User=root" /etc/systemd/system/qa-one.service.d'; else svc_hook qa-one 'grep -q "^qa_one_user=.*root" /etc/rc.conf'; fi; app_run --apply
  eq "own account refused: its files go back to who had them" "root qasvc no" "$(/usr/bin/stat -c %U /var/lib/qa-one/x /var/lib/qa-one/own | paste -sd' ') $(app_v debug $F/one.conf)"; rm -f "$SD/hook/qa-one" "$SD/failed/qa-one"; touch "$SD/active/qa-one"

  # ---- no config test, and the file was changed while the program ran ----
  prog qa-two; svc qa-two; cp "$APPS_DIR/two.sh" "$HW/two.keep"; printf 'app_register qa-two "QA two" have="qa-two" unit="qa-two" rc="qa-two"\nqa_two_harden() { app_set eq /etc/qa/two.conf a 1 "why"; app_commit; }\n' >"$APPS_DIR/two.sh"
  sleep 60 & echo $! >"$SD/pid/qa-two"; printf 'a = 0\n' >$F/two.conf; app_run --audit; eq "settings older than the program: no word" 0 "$(has 'changed after the program started')"
  touch -d '+1 hour' $F/two.conf; app_run --audit; eq "settings newer than the program: said before the restart" 1 "$(has 'two.conf changed after the program started')"
  svc_hook qa-two 'exit 1'; touch "$SD/active/qa-two"; app_run --apply; eq "... and named when it does not come up again" 1 "$(has 'look in '$F'/two.conf for a line that was wrong before this run')"
  kill %% 2>/dev/null; rm -f "$SD/hook/qa-two" "$SD/failed/qa-two"; cp "$HW/two.keep" "$APPS_DIR/two.sh"

  # ---- a restart that hangs ----
  reset_files; prog qa-one; svc_hook qa-one 'grep -q "^level = 5" /etc/qa/one.conf && { sleep 61; true; }; exit 0'; t0=$SECONDS; APP_START_MAX=1 app_run --apply
  eq "restart hangs with one setting: that one back, the others in, in good time" "1 no 1" "$(app_v level $F/one.conf) $(app_v debug $F/one.conf) $(( SECONDS - t0 < 50 ))"
  pkill -f 'sleep 61'; sleep 0.5; rm -f "$SD/hook/qa-one" "$SD/failed/qa-one"; touch "$SD/active/qa-one"

  # ---- no backup, no change ----
  reset_files; a=$(everything); mv "$HW/state/cp-backup" "$HW/state/keep"; : >"$HW/state/cp-backup"; : >"$SD/calls"; app_run --apply
  eq "the backup cannot be made: nothing changed, an error" "$a 1" "$(everything) $(grep -c 'ERROR.*FAILED: QA one' "$OUT")"; rm -f "$HW/state/cp-backup"; mv "$HW/state/keep" "$HW/state/cp-backup"

  # ---- the scoring engine's files ----
  mkdir -p /opt/CyberPatriot; printf 'a = 0\n' >/opt/CyberPatriot/x.conf; chmod 666 /opt/CyberPatriot/x.conf; ln -sf /opt/CyberPatriot/x.conf $F/link.conf; cp "$APPS_DIR/two.sh" "$HW/two.keep"
  printf 'app_register qa-two "QA two" have="qa-two" unit="qa-two" rc="qa-two"\nqa_two_harden() { app_set eq /etc/qa/link.conf a 1 "why"; app_edit /etc/qa/link.conf "why" sed s/0/1/; app_nowrite /etc/qa/link.conf "why"; app_commit done="left alone"; }\n' >"$APPS_DIR/two.sh"
  app_run --apply; eq "the scoring engine's file is left alone, and nobody is told to edit it" "a = 0 666 1 0" "$(cat /opt/CyberPatriot/x.conf) $(/usr/bin/stat -c %a /opt/CyberPatriot/x.conf) $(has 'QA two: left alone') $(grep -c 'REPORT.*QA two' "$OUT")"
  cp "$HW/two.keep" "$APPS_DIR/two.sh"; rm -f $F/link.conf

  # ---- a crash in the middle of writing ----
  reset_files; prog qa-one; cp "$APPS_DIR/one.sh" "$HW/one.keep"
  sed 's/^  app_commit.*/  app_do "a step" qa_boom; app_commit/; $a qa_boom() { echo "$NOT_SET_EITHER"; }' "$HW/one.keep" >"$APPS_DIR/one.sh"
  a=$(everything); app_run --apply 2>/dev/null; eq "crash half way: every file back" "$a" "$(everything)"; eq "crash half way: an error" 1 "$(has 'QA one: its hardener stopped with an error')"
  cp "$HW/one.keep" "$APPS_DIR/one.sh"

  # ---- forensics questions first ----
  reset_files; apps_conf 'FORENSICS_DONE="no"'; a=$(everything); app_run --apply; eq "no edit before the forensics questions" "$a" "$(everything)"
done

# ---------- required under another name of its unit ----------
apps_env linux one; reset_files; svc qa-one 81; ln -sf qa-one.service /lib/systemd/system/qa-other.service; apps_conf 'REQUIRED_SERVICES=(qa-other)'
app_run --audit; eq "an alias of the unit in REQUIRED_SERVICES" "1 0" "$(grep -c 'WOULD CHANGE.*QA one' "$OUT") $(has 'its settings are not reviewed')"; rm -f /lib/systemd/system/qa-other.service

# ---------- the less common helpers, one program for each system ----------
rm -f "$APPS_DIR"/*.sh; prog qa-four; J=$F/four.json; Y=$F/four.yml
app four <<'E'
app_register qa-four "QA four" have="/usr/local/sbin/qa-fo*" unit="qa-four@* qa-side" rc="qa-four"
qa_four_harden() {
  app_set json /etc/qa/four.json api/open false "sign in first"
  app_set yaml /etc/qa/four.yml 'users/*/admin' false "no admins"
  app_set yaml /etc/qa/four.yml auth/mode '"strict"' "strict" unset=ok
  app_weak_password "$(app_get json /etc/qa/four.json api/secret)" && app_set json /etc/qa/four.json api/secret "\"$(app_password four-api)\"" "a default secret" secret
  if [[ $APP_OS == freebsd ]]; then app_arg rc:qa_four_flags --bind 127.0.0.1 "local"; app_arg rc:qa_four_opts --x 1 "built from other variables"
  else app_arg unit --bind 127.0.0.1 "local"; app_arg_drop unit --debug "no debug"; fi
  [[ -e /etc/qa/step ]] || app_do "a step of the program" qa_four_step qa_four_unstep
  app_commit
}
qa_four_step() { touch /etc/qa/step; }
qa_four_unstep() { rm -f /etc/qa/step; }
E
files4() { rm -f $F/step; printf '{\n  "api": { "open": true, "secret": "changeme" }\n}\n' >$J; printf 'users:\n  - name: a\n    admin: true\n  - name: b\n    admin: true\n' >$Y
  if [[ $OS == linux ]]; then rm -rf "/etc/systemd/system/qa-four@a.service.d"; printf '[Service]\nExecStart=/usr/local/sbin/qa-four \\\n  --bind 0.0.0.0 \\\n  --debug --name %%i\n' >/etc/systemd/system/qa-four@.service
  else printf '#!/bin/sh\n: ${qa_four_flags:="--bind 0.0.0.0 -q"}\n: ${qa_four_opts="--conf ${qa_four_conf}"}\n' >/usr/local/etc/rc.d/qa-four; chmod 755 /usr/local/etc/rc.d/qa-four; printf 'qa_four_enable="YES"\n' >/etc/rc.conf; fi; }
for sys in linux freebsd; do
  apps_env $sys four; apps_conf 'REQUIRED_SERVICES=(qa-four)'; files4; if [[ $sys == linux ]]; then svc qa-four@a; svc qa-side; else svc qa-four; fi
  app_cycle $J $Y $F/step /etc/systemd/system/qa-four@.service /etc/rc.conf
  eq "json and yaml" "false 2 0" "$(python3 -c "import json;print(str(json.load(open('$J'))['api']['open']).lower())") $(grep -c 'admin: false' $Y) $(grep -c auth $Y)"
  pw=$(python3 -c "import json;print(json.load(open('$J'))['api']['secret'])")
  eq "a new password, kept for the players, not shown" "24 1 0" "${#pw} $(grep -c "four-api:$pw" "$HW/state/cp-state/generated-passwords.txt") $(cat "$OUT" "$LOG" | grep -cF "$pw")"
  if [[ $sys == linux ]]; then
    x=$(APP_OS=linux; . "$REPO/lib/apps-edit.sh"; _app_x unit get /etc/systemd/system/qa-four@.service '[Service]ExecStart')
    eq "ExecStart of a template unit, written over several lines" "/usr/local/sbin/qa-four --bind 127.0.0.1 --name %i" "$(echo $x)"; eq "no line of the old command is left" 0 "$(grep -cE 'debug|0\.0\.0\.0' /etc/systemd/system/qa-four@.service)"
    eq "every instance is restarted" "restart qa-four@a restart qa-side" "$(svc_calls | grep restart | sort | paste -sd' ' -)"
  else
    eq "flags set only in the rc.d script are kept" 'qa_four_flags="--bind 127.0.0.1 -q"' "$(grep '^qa_four_flags' /etc/rc.conf)"
    eq "flags built from other variables are left, with a report" "0 1" "$(grep -c qa_four_opts /etc/rc.conf) $(grep -c 'REPORT.*qa_four_opts' "$OUT")"
  fi
  eq "the step was done once" yes "$([[ -e $F/step ]] && echo yes)"
  files4; a=$(_state $J $Y $F/step); for u in qa-four@a qa-four qa-side; do svc_hook $u 'exit 1'; done; touch "$SD"/active/{qa-four@a,qa-four,qa-side}; app_run --apply; eq "a step is taken back with the files" "$a" "$(_state $J $Y $F/step)"
done

# ---------- names as a README writes them, two names of one unit, folders others use too, a server that never answers ----------
rm -f "$APPS_DIR"/*.sh; prog qa-five; useradd -r qasvc5 2>/dev/null
app five <<'E'
app_register qa-five "QA five" have="qa-five" unit="qa-alias qa-five" rc="qa-five" names="qafive-*"
qa_five_harden() {
  app_set eq /etc/qa/five.conf a 1 "why"
  app_user qasvc5 "no root" own="/var/log/qafive.log /var/log /var/lib/qalink"
  app_commit probe="qa_five_probe"
}
qa_five_probe() { grep -q 'a = 2' /etc/qa/five.conf || [[ ! -e /etc/qa/slow ]] || { sleep 2; return 1; }; }
E
for sys in linux freebsd; do
  apps_env $sys five; apps_conf 'REQUIRED_PACKAGES=(QAfive-Server)'; svc qa-five; rm -f $F/slow
  printf 'a = 2\n' >$F/five.conf; : >/var/log/qafive.log; : >/var/log/qa-other.log; chown root /var/log/qafive.log /var/log/qa-other.log
  mkdir -p /srv/qadata; : >/srv/qadata/x; chown -R root /srv/qadata; rm -f /var/lib/qalink; ln -s /srv/qadata /var/lib/qalink
  D=/etc/systemd/system/qa-five.service.d/o.conf
  if [[ $sys == linux ]]; then ln -sf qa-five.service /lib/systemd/system/qa-alias.service; mkdir -p "${D%/*}"; printf '[Service]\nUser=root\n' >$D
    printf '[Service]\nUser=qasvc5\nExecStart=/usr/local/sbin/qa-five\n' >/lib/systemd/system/qa-five.service
  else printf 'qa_five_enable="YES"\nqa_five_user="root"\n' >/etc/rc.conf; fi
  app_cycle $F/five.conf $D /etc/rc.conf
  eq "capitals in a package name that a pattern stands for" 1 "$(app_v a $F/five.conf)"
  eq "one unit under two names is restarted once" "restart qa-five" "$(svc_calls | grep restart | sed 's,^one,,')"
  eq "root set by an administrator's file for the unit's own name" 0 "$(cat $D /etc/rc.conf 2>/dev/null | grep -cE '^(User=|qa_five_user=).?root')"
  eq "its own log file, not everybody's log folder" "qasvc5 root root" "$(/usr/bin/stat -c %U /var/log/qafive.log /var/log/qa-other.log /var/log | paste -sd' ')"
  eq "a data folder behind a link" qasvc5 "$(/usr/bin/stat -c %U /srv/qadata/x)"
  printf 'a = 2\n' >$F/five.conf; : >$F/slow; t0=$SECONDS; APP_WAIT=14 app_run --apply
  eq "a server that does not answer: back again, after the time allowed" "2 1 1" "$(app_v a $F/five.conf) $(grep -c 'ERROR.*does not answer as before' "$OUT") $(( SECONDS - t0 < 30 ))"
  rm -rf $F/slow "${D%/*}" /lib/systemd/system/qa-alias.service
done

# ---------- no line end at the end of a file, an option in front of the folders, a program that is always reviewed ----------
rm -f "$APPS_DIR"/*.sh; prog qa-six
app six <<'E'
app_register qa-six "QA six" have="qa-six" unit="qa-six" rc="qa-six" always=yes
qa_six_harden() {
  app_set json /etc/qa/six.json tls '"1.2"' "why" ok='~^1[.][23]$'
  app_set eq /etc/qa/six.conf a 1 "why"; app_edit /etc/qa/six.txt "why" qa_six_text
  app_arg "$([[ $APP_OS == freebsd ]] && echo rc:qa_six_flags || echo /etc/default/qa-six:ARGS)" --user qasvc "no root" front
  [[ $APP_OS == linux ]] && app_arg unit --user qasvc "no root" front=serve
  app_commit done="fine"
}
qa_six_text() { sed 's/x/y/' "$1" | awk 1; }
E
for sys in linux freebsd; do
  apps_env $sys six; svc qa-six; printf '{"tls": "1.2"}' >$F/six.json; printf 'a = 1' >$F/six.conf; printf 'not to change' >$F/six.txt
  if [[ $sys == linux ]]; then printf 'ARGS="/srv/a"\n' >/etc/default/qa-six; printf '[Service]\nExecStart=/usr/local/sbin/qa-six serve /srv/a\n' >/etc/systemd/system/qa-six.service; else printf 'qa_six_enable="YES"\nqa_six_flags="/srv/a"\n' >/etc/rc.conf; fi
  a=$(_state $F/six.json $F/six.conf $F/six.txt); app_run --apply
  eq "files without a last line end are left as they are" "$a 0" "$(_state $F/six.json $F/six.conf $F/six.txt) $(grep -cE 'six[.](json|conf|txt)' "$OUT")"
  if [[ $sys == linux ]]; then
    eq "an option in front of the folders" 'ARGS="--user=qasvc /srv/a" /usr/local/sbin/qa-six serve --user=qasvc /srv/a' "$(cat /etc/default/qa-six) $(cat /etc/systemd/system/qa-six.service /etc/systemd/system/qa-six.service.d/*.conf 2>/dev/null | sed -n 's/^ExecStart=//p' | tail -1)"
  else eq "an option in front of the folders" 'qa_six_flags="--user=qasvc /srv/a"' "$(tail -1 /etc/rc.conf)"; fi
  eq "always=yes: reviewed although the README does not name it" 1 "$(grep -c 'CHANGED.*QA six' "$OUT")"
  app_run --apply; eq "a second run: nothing left" 1 "$(has 'QA six: fine')"
  printf 'a = 0\n' >$F/six.conf; rm -f "$SD/active/qa-six"; : >"$SD/calls"; app_run --apply
  eq "... stopped, and the README does not name it: corrected, not started" "1 0" "$(app_v a $F/six.conf) $(svc_calls | grep -c start)"
done
rm -rf /etc/systemd/system/qa-six.service*

# ---------- the rules for every file in lib/apps ----------
OS=files; APPS_DIR=$REPO/lib/apps; P=" $(cd "$REPO" && cat lib/common.sh lib/apps.sh lib/apps-edit.sh freebsd/lib/*.sh | grep -oE '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*\(\)' | tr -d ' ()' | sort -u | tr '\n' ' ') "
for f in "$APPS_DIR"/*.sh; do
  n=$(basename "$f" .sh); v=${n//-/_}
  eq "$n: parses" "" "$(bash -n "$f" 2>&1)"
  eq "$n: LF line ends" 0 "$(grep -c $'\r' "$f")"
  # FreeBSD's awk stops at "(|a)" and "(a|)", and its library (bash, sed) refuses them: write (a)? or test for the empty value.
  eq "$n: no empty alternative in a regular expression" "" "$(sed 's/^[[:space:]]*#.*//; s/||/\&\&/g; s/\\[(|)]/_/g' "$f" | grep -nE '\(\|[^)]|[]A-Za-z0-9*+?.)$]\|\)|[a-z]\|'"'"'[ )]' | cut -c1-120 | head -3)"
  eq "$n: registers something" 1 "$(grep -qE '^[[:space:]]*app_register ' "$f" && echo 1 || echo 0)"
  eq "$n: commits" 1 "$(grep -q 'app_commit' "$f" && echo 1 || echo 0)"
  eq "$n: has a test" 1 "$([[ -f $REPO/tests/sh/test-app-$n.sh ]] && echo 1 || echo 0)"
  while read -r fn; do
    eq "$n: function $fn hides none of the library's" 0 "$([[ $P == *" $fn "* ]] && echo 1 || echo 0)"
  done < <(grep -oE '^[A-Za-z_][A-Za-z0-9_]*\(\)' "$f" | tr -d '()')
  # An option read without app_opt stops the hardener under set -u when an older config.conf does not have it.
  while read -r o; do
    eq "$n: option $o has a default (app_opt)" 1 "$(grep -qE "app_opt(_list)? $o( |\$)" "$f" "$REPO/lib/common.sh" || grep -qE "(^|[; ])$o=" "$REPO/lib/common.sh" "$f" && echo 1 || echo 0)"
  done < <(sed "s/^[[:space:]]*#.*//; s/'[\$][A-Z_]*'//g" "$f" | grep -oE '\$\{?#?[A-Z][A-Z0-9_]{2,}' | tr -d '${#' | sort -u | grep -vE '^(APP_[A-Z]+|CP_[A-Z_]+|HOME|PATH|IFS|EUID|BASH_REMATCH|REPLY|RANDOM|SECONDS|PASS_MINLEN|PY)$')
done
apps_end
