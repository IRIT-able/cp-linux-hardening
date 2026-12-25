#!/usr/bin/env bash
# Offline: prog_words (100-persistence.sh) finds the paths a line runs, in every way hooks write them, and not the files a
# command only reads or writes; the lines are taken out so that a shell file still parses (lines_off, comment_matching).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
eval "$(awk '/^progs_in\(\)/ {on=1} on {print} on && /^hook_case\(\)/ {h=1} h && /^}/ {exit}' "$REPO/100-persistence.sh")"
w() { prog_words "$1" | awk -F'\t' '$1 != "X" { printf "%s%s:%s", s, $1, $2; s = " " }'; }     # what runs
x() { prog_words "$1" | awk -F'\t' '$1 == "X" { printf "%s%s", s, $2; s = " " }'; }            # counts only when it is a program
P=/usr/local/lib/x/beacon
while IFS='~' read -r want line; do eq "$line" "$want" "$(w "$line")"; done <<EOF
C:$P~$P &
C:$P~( $P >/dev/null 2>&1 & )
C:$P~nohup $P &
C:$P~true && $P
C:$P~true;$P
C:$P~true &&$P||:
C:$P~x=\`$P --key\`
C:$P~KEY=\$($P --key)
C:$P~KEY="a \$($P --key) b"
C:$P~[ -x $P ] && $P --now
C:$P~if [ -x $P ]; then $P; fi
C:$P~sh -c '$P &'
C:/bin/sh C:$P~/bin/sh -c "sleep 5; $P"
C:/bin/sh C:$P~nice -n 10 /bin/sh -xc '$P'
C:$P~sudo -u qa -H $P
C:$P~timeout 5 $P
C:/usr/bin/flock C:$P~/usr/bin/flock -n /run/x.lock $P
C:$P~flock /tmp/x.lock -c '$P'
C:$P~env A=1 B=/srv/y $P
C:$P~su - qa -c "$P"
C:$P~find /srv -name x -exec $P {} \\;
C:$P~start-stop-daemon --start --pidfile /run/x.pid --exec $P
C:$P~eval "$P"
C:$P~trap '$P' EXIT
C:$P~start) $P ;;
C:$P~PROMPT_COMMAND="$P"
S:$P~sh $P
S:$P~. $P
C:/usr/bin/python3 S:$P~/usr/bin/python3 -u $P --port 1
S:$P~cat $P | sh
S:$P~base64 -d $P | bash
S:$P~sh <$P
S:$P~java -cp /srv/lib -jar $P
S:$P~insmod $P
L:/usr/local/lib/a.so L:/usr/local/lib/b.so~export LD_PRELOAD="/usr/local/lib/a.so:/usr/local/lib/b.so"
C:$P~ACTION=="add", RUN+="$P arg"
C:/bin/sh C:$P~ACTION=="add", RUN+="/bin/sh -c '$P &'"
C:$P~ACTION=="add", RUN{program}+="$P"
C:$P~PROGRAM=="$P %k", SYMLINK+="x"
C:$P~IMPORT{program}="$P"
~IMPORT{file}="/run/udev/x", RUN{builtin}+="kmod load x"
C:$P~DPkg::Post-Invoke {"$P || true";};
C:$P~dpkg::post-invoke {"sh -c '$P'";};
C:$P~  "$P || true";
C:$P~post-invoke=$P || true
C:$P~ExecStart=@$P name
C:/bin/sh C:$P~ExecStartPost=-/bin/sh -c '$P &'
C:/bin/sh S:$P~ExecStart=/bin/sh $P
C:/bin/cp~ExecStart=/bin/cp -a /srv/qa/in /srv/qa/out
C:$P~session-setup-script=$P
C:/bin/sh C:$P~install dccp /bin/sh -c '$P'
C:$P~install dccp $P
C:$P~  post-up $P if
C:$P~1	5	job	$P
C:$P~|$P
C:$P~\\qa, "|$P -x"
C:$P~"|$P"
C:$P~autocmd VimEnter * silent! !$P &
C:$P~call system('$P')
C:$P~subprocess.run(["$P", "-x"])
C:$P~python3 -c "import os; os.system('$P')"
C:$P~awk 'BEGIN { system("$P") }'
C:$P~	sshCommand = $P -4
C:$P~echo done;$P # and a note
~echo done # $P
~tar -czf /srv/backups/www-\$(date +%F).tgz /srv/www
~tar -czf /srv/backups/www.tgz /srv/www
~mysqldump --all-databases | gzip > /srv/backups/db.sql.gz
~mysqldump --all-databases | gzip >>/srv/backups/db.sql.gz 2>/srv/backups/err
~cp /etc/passwd /srv/backups/passwd.bak
~cat /srv/site/banner
~rsync -a /srv/data /srv/copy
~if test -r /etc/profile; then
~[ -r /srv/x/y ] && echo "see /opt/z/readme"
~APP_DATA=/srv/myapp
~MYADMIN="/usr/bin/mysqladmin --defaults-file=/etc/mysql/debian.cnf"
~ssh backup@b.example.invalid "cat > /srv/in/x.tgz"
~grep -E '(^|/)x' /srv/list
~with open("/srv/site/banner") as f:
~PATH=/usr/local/x:/opt/y:\$PATH
~[[ -f /srv/a && -x /srv/b ]] && echo x
EOF
eq "a program in an assignment is looked at" $P "$(x "BEACON=$P")"
eq "... with arguments" $P "$(x "BEACON=\"$P --x\"")"
eq "... as a default" $P "$(x ": \${BEACON:=$P}")"
eq "an unknown command's argument is looked at" "$P" "$(x "mywrap --x $P")"
eq "a program put in place of a system one is looked at" "$P /usr/bin/ls" "$(x "cp $P /usr/bin/ls")"
eq "... or made set-UID" "$P" "$(x "chmod 4755 $P")"
eq "a program that is only copied is not" "" "$(x "cp $P /srv/backups/")"
eq "one that is only tested is not" "" "$(x "[ -x $P ]")"
eq "a quoted path with a space is handed on whole" "/opt/my jobs/run" "$(prog_words 'ExecStart="/opt/my jobs/run" --now' | cut -f3)"
eq "whole paths only" "yes no no" "$(re=$(startup_progs_re /usr/local/bin/sync); for l in 'x /usr/local/bin/sync' 'x /usr/local/bin/sync-backup.sh' 'x /srv/usr/local/bin/sync'; do grep -Eq "$re" <<<"$l" && echo yes || echo no; done | paste -sd' ')"
# taking lines out
is_apply() { true; }; backup_file() { :; }; put_back() { cat "$1" >"$2"; rm -f "$1"; }
f=$T/a.sh; printf '#!/bin/sh\nif true; then\n  %s &\nfi\nexport SITE=main' $P >"$f"
comment_matching "$f" "$P"; eq "the only command of an if: the file still parses" 0 "$(sh -n "$f"; echo $?)"
eq "... the line is off, the last line without a newline stays" "1 1" "$(grep -c "^# disabled by cp scripts:   $P" "$f") $(grep -c '^export SITE=main$' "$f")"
printf '#!/bin/sh\nwhile %s; do\n  sleep 1\ndone\n' $P >"$f"; cp "$f" "$T/b"; r=$(comment_matching "$f" "$P")
eq "a loop that cannot lose its line stays as it is" "1 1" "$(cmp -s "$f" "$T/b" && echo 1) $(grep -c 'would no longer parse' <<<"$r")"
printf '#!/bin/sh\ncp -a \\\n  /srv/a \\\n  /srv/b\nnc \\\n  -l 4444\n' >"$f"; comment_matching "$f" 'nc +-l'
eq "a command over two lines goes whole" "2 3" "$(grep -c '^# disabled' "$f") $(grep -vc '^#' "$f")"
eq "an argument on a line of its own is no command" "" "$(CP_RE="" logical_lines "$f" | cut -f2 | while read -r l; do w "$l"; done)"
echo "prog-words: $pass passed, $fail failed"; (( fail == 0 ))
