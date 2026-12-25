#!/usr/bin/env bash
# freebsd/10-users.sh, the sudoers part, on a stand-in FreeBSD (freebsd/tests/standin.bash): rules by UID, for groups, lists,
# aliases and everyone, included files, Defaults options, in every spelling visudo accepts (the real one checks each edit).
if (( EUID != 0 )); then echo "freebsd-sudoers: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-sudoers: only in a container"; exit 0; fi
command -v visudo >/dev/null || { echo "SKIP freebsd-sudoers: no visudo"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
people=("anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "bert:$H:1002:1002::0:0:Bert:/home/bert:/bin/sh" "cora:$H:1003:1003::0:0:Cora:/home/cora:/bin/sh" "dora:$H:1004:1004::0:0:Dora:/home/dora:/bin/sh")
conf=('AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(bert cora dora)' 'CURRENT_USER="anna"')
said() { grep -c -- "$1" "$W/out"; }

bsd_config "${conf[@]}" 'SUDO_GROUPS_KEEP=(qakeep)'
sudoers() { bsd_accounts "${people[@]}"; printf 'qadesk:*:3001:bert,anna\nqaadmins:*:3002:anna\nadmin:*:3003:cora\nqakeep:*:3004:cora\nqaroot:*:3005:root,cora\n' >>/etc/group; sed -i 's/^wheel:.*/wheel:*:0:root,anna/' /etc/group
  rm -rf /usr/local/etc/sudoers.d /usr/local/etc/sudoers.more; mkdir -p /usr/local/etc/sudoers.d; printf 'root ALL=(ALL:ALL) ALL\n%s\n' "$1" >/usr/local/etc/sudoers; chmod 440 /usr/local/etc/sudoers; }
act() { grep -hvE '^[[:space:]]*(#[^0-9i]|#$|$)' /usr/local/etc/sudoers | grep -v '^root ' | paste -sd'|'; }
rule() { sudoers "$2"; visudo -cqf /usr/local/etc/sudoers || echo "FAIL $1: visudo refuses the sample"; bsd_run 10-users apply; eq "$1" "$3" "$(act)"; }
W1='%wheel ALL=(ALL:ALL) ALL'
rule "Defaults !authenticate with another option, and NOPASSWD" $'%wheel ALL=(ALL) NOPASSWD: ALL\nDefaults !authenticate, insults' '%wheel ALL=(ALL) ALL|Defaults insults'
rule "blank before the colon" $'%wheel ALL=(ALL) NOPASSWD : SETENV : ALL' '%wheel ALL=(ALL) ALL'
rule "rule by UID" "$W1"$'\n#1003 ALL=(ALL:ALL) NOPASSWD: ALL' "$W1"
rule "indented rule" "$W1"$'\n  bert ALL=(ALL) NOPASSWD: ALL' "$W1"
rule "rule for everyone" "$W1"$'\nALL ALL=(ALL) NOPASSWD: ALL' "$W1"
rule "rule for everyone that the administrators need" 'ALL ALL=(ALL) NOPASSWD: ALL' '%wheel ALL=(ALL) ALL'
rule "group with others in it: its administrator keeps it" "$W1"$'\n%qadesk ALL=(ALL) NOPASSWD: ALL' "$W1|anna ALL=(ALL) ALL"
rule "group admin is not wheel" "$W1"$'\n%admin ALL=(ALL:ALL) ALL' "$W1"
rule "group of administrators, and a group the config keeps" "$W1"$'\n%qaadmins ALL=(ALL) ALL\n%qakeep ALL=(ALL) ALL' "$W1|%qaadmins ALL=(ALL) ALL|%qakeep ALL=(ALL) ALL"
rule "alias of others" "$W1"$'\nUser_Alias OPS = bert, cora\nOPS ALL=(ALL) NOPASSWD: ALL' "$W1|User_Alias OPS = bert, cora"
rule "alias with an administrator" "$W1"$'\nUser_Alias OPS = bert, anna\nOPS ALL=(ALL) NOPASSWD: ALL' "$W1|User_Alias OPS = bert, anna|anna ALL=(ALL) ALL"
rule "a group with root and somebody else in it" "$W1"$'\n%qaroot ALL=(ALL) ALL' "$W1"
rule "user list" "$W1"$'\nbert, cora ALL=(ALL) /usr/sbin/service' "$W1"
rule "limited rule of a group: only reported" "$W1"$'\n%qadesk ALL=(root) /usr/sbin/service nginx restart' "$W1|%qadesk ALL=(root) /usr/sbin/service nginx restart"
rule "wheel in a list with somebody else: wheel keeps the rule" '%wheel, bert ALL=(ALL) ALL' '%wheel ALL=(ALL) ALL'
rule "every command, but not as root: only reported" "$W1"$'\n%qadesk ALL=(www) ALL\n%qadesk ALL=(www) ALL, (root) ALL' "$W1|%qadesk ALL=(www) ALL|anna ALL=(www) ALL, (root) ALL"
rule "limited rule of an alias: only reported" "$W1"$'\nUser_Alias OPS = bert, cora\nOPS ALL=(root) /usr/sbin/service nginx restart' "$W1|User_Alias OPS = bert, cora|OPS ALL=(root) /usr/sbin/service nginx restart"
rule "rules and options over several lines" "$W1"$'\n# a note \\\nDefaults insults, \\\n  !authenticate, targetpw\nDefaults mailerpath=/var/tmp/m, \\\n  passprompt="x"\nUser_Alias OPS = bert, \\\n  cora\nbert ALL=(ALL) \\\n  NOPASSWD: ALL\nOPS ALL=(ALL) \\\n  ALL' "$W1"'|Defaults insults|Defaults passprompt="x"|User_Alias OPS = bert, \|  cora'
eq "... no error" 0 "$(said '\[ERROR\]')"; bsd_run 10-users apply; eq "... second run changes nothing" "" "$(grep '\[CHANGED\]\|\[ERROR\]' "$W/out")"
rule "exempt_group and quoted timeout" "$W1"$'\nDefaults exempt_group=qadesk\nDefaults timestamp_timeout="-1", insults' "$W1|Defaults insults"
rule "secure_path without the open folder" "$W1"$'\nDefaults insults, secure_path="/var/tmp/.b:/usr/bin:/bin"' "$W1|Defaults insults, secure_path=\"/usr/bin:/bin\""
bsd_run 10-users apply; eq "sudoers: second run changes nothing" "" "$(grep '\[CHANGED\]' "$W/out")"
rule "NOPASSWD taken out of a limited rule: the rest is named in the same run" "$W1"$'\n%qadesk ALL=(ALL) NOPASSWD: /usr/sbin/service' "$W1|%qadesk ALL=(ALL) /usr/sbin/service"
eq "... reported" 1 "$(said 'REPORT.*rule for a group other than wheel.*%qadesk ALL=(ALL) /usr/sbin/service')"
sudoers "$W1"$'\n@includedir /usr/local/etc/sudoers.more'; mkdir -p /usr/local/etc/sudoers.more; echo 'cora ALL=(ALL) NOPASSWD: ALL' >/usr/local/etc/sudoers.more/50-x; bsd_run 10-users apply
eq "file from another @includedir" "# disabled by cp scripts: cora ALL=(ALL) NOPASSWD: ALL" "$(cat /usr/local/etc/sudoers.more/50-x)"
sudoers "$W1"$'\nCmnd_Alias QA = /bin/ls \\*\nbert ALL=(ALL) QA'; bsd_run 10-users apply; eq "a rule beside one with a backslash" "$W1"'|Cmnd_Alias QA = /bin/ls \*' "$(act)"

# ---------- your own password is locked (the desktop logs you in): sudo and doas work for you only without one ----------
lock() { sed -i 's/^anna:[^:]*:/anna:*:/' /etc/master.passwd; }
own() { sudoers "$2"; lock; bsd_run 10-users apply; eq "$1" "$3" "$(act)"; eq "$1: said" 1 "$(( $(said 'REPORT.*password of anna is locked') > 0 ))"; bsd_run 10-users apply; eq "$1: second run" "" "$(grep '\[CHANGED\]\|\[ERROR\]' "$W/out")"; }
own "locked: the wheel rule asks, yours does not" '%wheel ALL=(ALL) NOPASSWD: SETENV: ALL' '%wheel ALL=(ALL) ALL|anna ALL=(ALL) NOPASSWD: ALL'
own "locked: a rule of your own" $'%wheel ALL=(ALL) ALL\nanna ALL=(ALL) NOPASSWD: ALL' '%wheel ALL=(ALL) ALL|anna ALL=(ALL) NOPASSWD: ALL'
own "locked: a Defaults option" "$W1"$'\nDefaults !authenticate, insults' "$W1|Defaults insults|Defaults:anna !authenticate"
rule "locked: a rule that is not about you" "$W1"$'\n%qakeep ALL=(ALL) NOPASSWD: ALL' "$W1|%qakeep ALL=(ALL) ALL"
D=/usr/local/etc/doas.conf; sudoers "$W1"; lock; printf 'permit nopass persist keepenv :wheel\npermit nopass cora\n' >$D; bsd_run 10-users apply
eq "locked: doas" "permit persist :wheel|permit nopass anna" "$(grep -v '^#' $D | paste -sd'|')"; bsd_run 10-users apply; eq "locked: doas, second run" "" "$(grep '\[CHANGED\]' "$W/out")"
sudoers "$W1"; printf 'permit nopass :wheel\n' >$D; bsd_run 10-users apply; eq "a password that can be typed: doas asks" "permit :wheel" "$(cat $D)"; rm -f $D
sudoers '# %wheel ALL=(ALL:ALL) ALL'; bsd_run 10-users apply; eq "no rule for the administrators is said" 1 "$(said 'REPORT.*no rule of sudo or doas lets the administrator(s) anna do everything')"
sudoers "$W1"; bsd_run 10-users apply; eq "... and not when there is one" 0 "$(said 'no rule of sudo or doas')"
rm -f /usr/local/etc/sudoers
(( fail )) && [[ -n ${QA_SHOW:-} ]] && cat "$W/out"
echo "freebsd-sudoers: $pass passed, $fail failed"; (( fail == 0 ))
