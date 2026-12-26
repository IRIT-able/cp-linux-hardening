#!/usr/bin/env bash
# lib/apps/code-backup.sh, part one: svnserve, git daemon, gitweb and cgit with the real programs, each on a stand-in Linux
# and a stand-in FreeBSD. Jenkins, Bacula, BackupPC and Burp have their own files (test-app-code-backup-*.sh).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
A="$REPO/lib/apps/code-backup.sh"
apps_need svnserve subversion; apps_need git git; apps_need /etc/cgitrc cgit gitweb; apps_need /etc/sv/git-daemon/run git-daemon-run
GD=$(git --exec-path)/git-daemon

# ---------- Subversion ----------
id svn >/dev/null 2>&1 || useradd -r svn
for sys in linux freebsd; do
  R=$([[ $sys == linux ]] && echo /srv/svn || echo /var/db/svn); rm -rf "${R:?}"; mkdir -p $R; for r in one two three; do svnadmin create $R/$r; done
  printf '[general]\nanon-access = write\nauth-access = write\npassword-db = passwd\nauthz-db = authz\n[sasl]\n' >$R/one/conf/svnserve.conf
  printf '[users]\n# old = x\nanna = j4-Truhe-Wolke-88\nbob = bob123\n' >$R/one/conf/passwd; printf '[/]\nanna = rw\n* = rw\n' >$R/one/conf/authz; chmod 666 $R/one/conf/authz; chmod 644 $R/one/conf/passwd
  printf '[general]\nanon-access = none\npassword-db = passwd\n' >$R/two/conf/svnserve.conf; printf '[users]\nanna = j4-Truhe-Wolke-88\n' >$R/two/conf/passwd
  cp $R/three/conf/svnserve.conf "$HW/svn.stock"; chown -R svn: $R
  printf '#!/bin/sh\n' >$R/one/hooks/post-commit; chmod 777 $R/one/hooks/post-commit
  apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(svnserve)'
  if [[ $sys == linux ]]; then who="U=\$(cat /etc/systemd/system/svnserve.service /etc/systemd/system/svnserve.service.d/*.conf 2>/dev/null | sed -n 's/^User=//p' | tail -1)"; else who='. /etc/rc.conf; U=$svnserve_user'; fi
  run="$who; setpriv --reuid \${U:-root} --regid svn --clear-groups svnserve -d --foreground -r $R --listen-port 3690 & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"
  if [[ $sys == linux ]]; then printf '[Unit]\nDescription=svn\n[Service]\nExecStart=/usr/bin/svnserve -d --foreground -r %s --log-file /dev/null\n[Install]\nWantedBy=multi-user.target\n' $R >/etc/systemd/system/svnserve.service
  else printf 'svnserve_enable="YES"\nsvnserve_user="root"\nsvnserve_data="%s"\n' $R >/etc/rc.conf; fi
  svc svnserve; svc_hook svnserve "$run"; "$FAKE/svc-do" restart svnserve
  eq "svn: a stranger could commit" 0 "$(svn mkdir -q --non-interactive -m x svn://127.0.0.1/one/a 2>/dev/null; echo $?)"
  eq "svn: it wrote as root" 1 "$(find $R/one/db -user root | grep -c 'revs/0/1$')"
  app_cycle $R/{one,two,three}/conf/{svnserve.conf,passwd,authz} /etc/systemd/system/svnserve.service /etc/systemd/system/svnserve.service.d/zz-cp.conf /etc/rc.conf
  eq "svn: settings" "read none" "$(app_v anon-access $R/one/conf/svnserve.conf) $(app_v anon-access $R/two/conf/svnserve.conf)"
  eq "svn: a stranger cannot commit any more" 1 "$(svn mkdir -q --non-interactive -m x svn://127.0.0.1/one/b 2>/dev/null; echo $?)"
  eq "svn: anna can, and strangers can still read" "0 0" "$(svn mkdir -q --non-interactive --no-auth-cache --username anna --password j4-Truhe-Wolke-88 -m x svn://127.0.0.1/one/c 2>/dev/null; echo $?) $(svn ls --non-interactive svn://127.0.0.1/one >/dev/null 2>&1; echo $?)"
  eq "svn: passwords private, rules not writable by all" "640 svn:svn 644 svn:svn" "$(mode $R/one/conf/passwd) $(mode $R/one/conf/authz)"
  eq "svn: stock file untouched" "" "$(diff "$HW/svn.stock" $R/three/conf/svnserve.conf)"
  eq "svn: reports" "1 1 1 0 1" "$(has "'bob' has a weak password") $(has 'gives everybody (*) the right to commit') $(has "three has no accounts") $(has "'anna' has a weak") $(has 'can read without a login')"
  eq "svn: own account" 1 "$(if [[ $sys == linux ]]; then cat /etc/systemd/system/svnserve.service.d/*.conf | grep -c '^User=svn'; else grep -c '^svnserve_user="svn"' /etc/rc.conf; fi)"
  eq "svn: ... for the running one and its files, too" "svn " "$(ps -o user= -p "$(cat "$SD/pid/svnserve")") $(find $R -user root)"
  eq "svn: the hook is named" "755 1" "$(mode $R/one/hooks/post-commit | cut -d' ' -f1) $(has "hook $R/one/hooks/post-commit runs by itself")"
  [[ $sys == linux ]] && eq "svn: no log into nowhere" 0 "$(grep -c '^ExecStart.*null' /etc/systemd/system/svnserve.service)"
  eq "svn: no password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'bob123|Truhe')"
  apps_conf 'SVNSERVE_ANON_READ="no"'; app_run --apply; eq "svn: reading needs a login when config says so" "1 0" "$(svn ls --non-interactive svn://127.0.0.1/one >/dev/null 2>&1; echo $?) $(svn ls --non-interactive --no-auth-cache --username anna --password j4-Truhe-Wolke-88 svn://127.0.0.1/three 2>/dev/null >/dev/null; echo 0)"
  eq "svn: ... in every repository" "none none none" "$(for r in one two three; do app_v anon-access $R/$r/conf/svnserve.conf; done | paste -sd' ' -)"
done
# ---- the unit most guides give: root, with a process id in /run and a log
apps_stop; R=/srv/svn; rm -rf $R /etc/systemd/system/svnserve.service*; mkdir -p $R; svnadmin create $R/one; chown -R svn: $R; F=/etc/systemd/system/svnserve.service; : >/var/log/svnserve.log
printf '[Service]\nType=forking\nPIDFile=/run/svnserve.pid\nExecStart=/usr/bin/svnserve --daemon --pid-file=/run/svnserve.pid --root %s --log-file=/var/log/svnserve.log\n' $R >$F
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(svnserve)'; svc svnserve 3690
svc_hook svnserve "U=\$(cat $F $F.d/*.conf 2>/dev/null | sed -n 's/^User=//p' | tail -1); setpriv --reuid \${U:-root} --regid nogroup --clear-groups \$(sed -n 's/^ExecStart=//p' $F) --foreground & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; "$FAKE/svc-do" restart svnserve
app_cycle $F $F.d/zz-cp.conf
eq "svn: guide's unit: own account, it answers, the log goes on" "svn 0 svn 0" "$(ps -o user= -p "$(cat "$SD/pid/svnserve")") $(svn ls --non-interactive svn://127.0.0.1/one >/dev/null 2>&1; echo $?) $(stat -c %U /var/log/svnserve.log) $(cat $F $F.d/*.conf | grep -c 'run/svnserve')"
# ---- the same settings written in Subversion's other legal ways, and words that close a repository
apps_stop; R=/opt/code/svn; mkdir -p $R /etc/default; F="$R"; for r in colon no big more word sect; do svnadmin create $R/$r; done
printf '[general]\nanon-access: write\npassword-db: passwd\n' >$R/colon/conf/svnserve.conf; printf '[users]\nanna: j4-Truhe-Wolke-88\nbob: bob123\n' >$R/colon/conf/passwd
printf '[general]\nanon-access = no\n' >$R/no/conf/svnserve.conf; printf '[general]\nanon-access = Write\n' >$R/big/conf/svnserve.conf; printf '[general]\nanon-access =\n write\n' >$R/more/conf/svnserve.conf
printf '[general]\nw = write\nanon-access = %%(w)s\n' >$R/word/conf/svnserve.conf; printf '[General]\nAnon-Access = read\n[sasl]\nuse-sasl = false\n[general]\nanon-access = write\n' >$R/sect/conf/svnserve.conf
chown -R svn: $R; printf 'SVN_ARGS="-d --foreground -r %s"\n' $R >/etc/default/svnserve; rm -rf /etc/systemd/system/svnserve.service*
printf '[Service]\nUser=svn\nEnvironmentFile=/etc/default/svnserve\nExecStart=/usr/bin/svnserve $SVN_ARGS\n' >/etc/systemd/system/svnserve.service
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(svnserve)'; svc svnserve 3690; svc_hook svnserve "setpriv --reuid svn --regid svn --clear-groups svnserve -d --foreground -r $R --listen-port 3690 & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; "$FAKE/svc-do" restart svnserve
commits() { local r; for r in colon no big more word sect; do svn mkdir -q --non-interactive -m x svn://127.0.0.1/$r/$1 >/dev/null 2>&1; echo $?; done | paste -sd' ' -; }
reads() { local r; for r in colon no big more word sect; do svn ls --non-interactive svn://127.0.0.1/$r >/dev/null 2>&1; echo $?; done | paste -sd' ' -; }
eq "svn: other spellings: who could commit and read" "0 1 1 1 0 0|0 1 1 1 0 0" "$(commits a)|$(reads)"
app_cycle $R/{colon,no,big,more,word,sect}/conf/svnserve.conf
eq "svn: other spellings: nobody commits, and nothing that was closed is open now" "1 1 1 1 1 1|0 1 1 1 0 0" "$(commits b)|$(reads)"
eq "svn: other spellings: the file that needed nothing is as it was" "[general] anon-access = no" "$(paste -sd' ' $R/no/conf/svnserve.conf)"
eq "svn: other spellings: accounts are found" "0 1 0" "$(svn mkdir -q --non-interactive --no-auth-cache --username anna --password j4-Truhe-Wolke-88 -m x svn://127.0.0.1/colon/c 2>/dev/null; echo $?) $(has "'bob' has a weak password") $(has 'colon has no accounts')"
mv $R /opt/code/elsewhere; app_run --audit; eq "svn: no repository found is said aloud" 1 "$(has 'no repository found')"
rm -f /etc/default/svnserve; printf 'svn stream tcp nowait root /usr/bin/svnserve svnserve -i -r /opt/code/elsewhere\n' >/etc/inetd.conf; app_run --audit; eq "svn: inetd: found, and starts it as root" "0 1" "$(has 'no repository found') $(has 'inetd.conf starts it as root')"; rm /etc/inetd.conf
rm -rf /etc/systemd/system/svnserve.service*; apps_stop
# ---- one settings file for all repositories, named in rc.conf's flags
G=/usr/local/etc/svnserve.conf; mkdir -p ${G%/*}; printf '[general]\nanon-access = write\n' >$G; printf 'svnserve_enable="YES"\nsvnserve_flags="-d --listen-port=3690 --config-file=%s -r /opt/code/elsewhere"\n' $G >/etc/rc.conf
apps_env freebsd code-backup; apps_conf 'REQUIRED_SERVICES=(svnserve)'; svc svnserve 3690; app_cycle $G; eq "svn: the file for all repositories, too" "read 1" "$(app_v anon-access $G) $(has "every repository ($G) has no accounts")"; rm $G; : >/etc/rc.conf
apps_env linux code-backup; app_run --audit; eq "svn: not required, not reviewed" 1 "$(has 'svnserve) is installed but not in REQUIRED_SERVICES')"

# ---------- git daemon ----------
id gitdaemon >/dev/null 2>&1 || useradd -r gitdaemon; id git_daemon >/dev/null 2>&1 || useradd -r git_daemon
export GIT_TERMINAL_PROMPT=0 HOME=$HW; git config --global user.name x; git config --global user.email x@example.org; git config --global --add safe.directory '*'
push() { ( cd "$HW/work" && git push -q "$1" HEAD:"refs/heads/$2" ) >/dev/null 2>&1; echo $?; }
repos() { # folder owner
  rm -rf "${1:?}" "${HW:?}/work"; mkdir -p "$1"; git init -q "$HW/work"; ( cd "$HW/work" && echo 1 >f && git add f && git commit -q -m x )
  for r in pub push hidden; do git clone -q --bare "$HW/work" "$1/$r.git"; done; touch "$1/pub.git/git-daemon-export-ok" "$1/push.git/git-daemon-export-ok"
  git -C "$1/push.git" config daemon.receivepack true; chown -R "$2": "$1"; chmod -R go+rX "$1"; }
sysv_unit() { printf '[Service]\nExecStart=/etc/init.d/git-daemon start\n' >/lib/systemd/system/git-daemon.service; }   # as systemd makes it from the init script
mkdir -p /run/runit/supervise/git-daemon /run/runit/supervise/git-daemon.log   # made at boot
for kind in sysv runit unit bare bsd; do
  rm -rf /etc/default/git-daemon /etc/init.d/git-daemon /etc/systemd/system/git-daemon.service*; [[ $kind == runit ]] || { [[ -d /etc/sv/git-daemon ]] && mv /etc/sv/git-daemon "$HW/sv"; }
  sys=linux; [[ $kind == bsd ]] && sys=freebsd; apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(git-daemon)'; svcn=git-daemon; B=/var/lib/git; U=git://127.0.0.1; own=gitdaemon
  case $kind in
    sysv) sysv_unit; repos $B root; F=/etc/default/git-daemon; : >/etc/init.d/git-daemon
      printf 'GIT_DAEMON_ENABLE=true\nGIT_DAEMON_USER=root\nGIT_DAEMON_BASE_PATH=/var/lib/git\nGIT_DAEMON_DIRECTORY=/var/lib/git\n\n# Additional options that are passed to the Daemon.\nGIT_DAEMON_OPTIONS="--enable=receive-pack --export-all --max-connections=0"\n' >$F
      hook=". $F; env -u HOME $GD --user=\$GIT_DAEMON_USER --reuseaddr --verbose \$GIT_DAEMON_OPTIONS --base-path=\$GIT_DAEMON_BASE_PATH \$GIT_DAEMON_DIRECTORY & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!" ;;
    unit) repos $B gitdaemon; F=/etc/systemd/system/git-daemon.service
      printf '[Service]\nUser=gitdaemon\nExecStart=/usr/bin/git daemon --reuseaddr --base-path=/var/lib/git \\\n  --enable=receive-pack \\\n  --log-destination=none /var/lib/git\n' >$F
      hook="\$(sed -n '/^ExecStart=/,/[^\\\\\\\\]\$/p' $F | tr -d '\\\\\\\\\\n' | sed 's/^ExecStart=//') & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!" ;;
    bare) repos $B root; F=/etc/systemd/system/git-daemon.service   # no account named, root's repositories: the way most guides on the web write it
      printf '[Service]\nExecStart=/usr/bin/git daemon --reuseaddr --base-path=/var/lib/git --enable=receive-pack /var/lib/git\n' >$F
      hook="U=\$(cat $F $F.d/*.conf 2>/dev/null | sed -n 's/^User=//p' | tail -1); E=\$(cat $F.d/*.conf 2>/dev/null | sed -n 's/^Environment *= *//p'); env -u HOME \${E:-X=1} setpriv --reuid \${U:-root} --regid nogroup --clear-groups \$(sed -n 's,^ExecStart=/usr/bin/git daemon,$GD,p' $F) & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!" ;;
    bsd) B=/usr/local/git; repos $B root; F=/etc/rc.conf; svcn=git_daemon; U=git://127.0.0.1$B; own=git_daemon
      printf '#!/bin/sh\n[ "$1" = usermod ] && [ "$3" = -s ] && exec usermod -s "$4" "$2"\nexit 0\n' >"$FAKE/pw"; chmod 755 "$FAKE/pw"   # the stand-in pw does nothing
      printf 'git_daemon_enable="YES"\ngit_daemon_user="root"\ngit_daemon_flags="--syslog --reuseaddr --enable=receive-pack"\n' >$F
      printf '#!/bin/sh\nname="git_daemon"\n: ${git_daemon_user:=git_daemon}\n: ${git_daemon_directory:=/usr/local/git}\n: ${git_daemon_flags:=--syslog --reuseaddr --detach}\n' >/usr/local/etc/rc.d/git_daemon; chmod 755 /usr/local/etc/rc.d/git_daemon
      hook=". $F; env -u HOME \${git_daemon_env:-X=1} setpriv --reuid \$git_daemon_user --regid nogroup --clear-groups $GD \$git_daemon_flags $B & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!" ;;
    runit) repos $B gitdaemon; F=/etc/sv/git-daemon/run; [[ -d /etc/sv/git-daemon ]] || mv "$HW/sv" /etc/sv/git-daemon
      cp $F "$HW/run.stock"; sed -i 's/-ugitdaemon/-uroot/; s,--base-path=/var/lib /var/lib/git,--enable=receive-pack --base-path=/var/lib/git /var/lib/git,' $F
      apps_stop; runsvdir /etc/service >/dev/null 2>&1 & RS=$!; for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; git ls-remote $U/pub.git >/dev/null 2>&1 && break; done ;;
  esac
  # A container may not see whose port it is once the account changed, so the port is named here.
  if [[ $kind != runit ]]; then svc $svcn 9418; svc_hook $svcn "$hook"; "$FAKE/svc-do" restart $svcn; fi
  eq "git $kind: anybody could push" 0 "$(push $U/pub.git weak)"
  app_cycle $F $B/push.git/config $B/pub.git/config
  eq "git $kind: nobody pushes, not with the repository's own setting either" "128 128 0" "$(push $U/pub.git a) $(push $U/push.git b) $(git -C $B/pub.git branch --list a b | grep -c .)"
  eq "git $kind: reading still works" 0 "$(git ls-remote $U/pub.git >/dev/null 2>&1; echo $?)"
  eq "git $kind: the setting is out of the repository" "" "$(git -C $B/push.git config daemon.receivepack)"
  case $kind in
    sysv) eq "git sysv: account, rest of the options kept" 'gitdaemon "--export-all"' "$(app_v GIT_DAEMON_USER $F) $(sed -n 's/^GIT_DAEMON_OPTIONS=//p' $F)"; eq "git sysv: what is handed out only because of --export-all" 1 "$(grep -c 'export-all.*hidden\.git' "$OUT")" ;;
    unit) eq "git unit: options" "0 1" "$(grep -c 'receive-pack\|log-dest' $F) $(grep -c 'base-path=/var/lib/git' $F)" ;;
    bare) eq "git bare: account; git trusts root's repositories in this program only" "gitdaemon 644 0" "$(ps -o user= -p "$(cat "$SD/pid/git-daemon")") $(mode /etc/git-daemon.gitconfig | cut -d' ' -f1) $(git config --system --get-all safe.directory | grep -c .)" ;;
    bsd) eq "git bsd: account and options" 'git_daemon --syslog --reuseaddr' "$(. $F; echo "$git_daemon_user $git_daemon_flags")" ;;
    runit) eq "git runit: account, and the running one was restarted" "1 gitdaemon" "$(grep -c 'chpst -ugitdaemon' $F) $(ps -o user= -p "$(cat /etc/sv/git-daemon/supervise/pid)")"
      sv stop git-daemon >/dev/null 2>&1; kill $RS; cp "$HW/run.stock" $F; app_run --audit; eq "git runit: the package's file needs nothing" 0 "$(grep -c '/run: ' "$OUT")" ;;
  esac
done
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(git-daemon)' 'GIT_DAEMON_PUSH="yes"'; rm -rf /etc/sv/git-daemon; : >/etc/init.d/git-daemon; printf 'GIT_DAEMON_ENABLE=true\nGIT_DAEMON_USER=gitdaemon\nGIT_DAEMON_OPTIONS="--enable=receive-pack"\n' >/etc/default/git-daemon; sysv_unit; svc git-daemon
printf '[daemon] receivepack = true\n[daemon]\n\treceivepack\n' >>/var/lib/git/pub.git/config
a=$(cat /etc/default/git-daemon /var/lib/git/pub.git/config); app_run --apply; eq "git: pushing stays when the README wants it" "$a" "$(cat /etc/default/git-daemon /var/lib/git/pub.git/config)"
# ---- the repository's setting in other legal ways; a unit of another name with its options in a file; a unit for each connection
rm -rf /etc/default/git-daemon /etc/init.d/git-daemon /lib/systemd/system/git-daemon.service; B=/var/lib/git; repos $B gitdaemon; F=/etc/gitdaemon.env
printf '[daemon] receivepack = true\n' >>$B/pub.git/config; printf '[Daemon]\n\tReceivePack\n' >>$B/push.git/config; printf '[daemon]\n\treceivepack = true\n' >$B/more.inc; printf '[daemon]\n\treceivepack = on\n[include]\n\tpath = %s\n' $B/more.inc >>$B/hidden.git/config; touch $B/hidden.git/git-daemon-export-ok
printf 'OPTS="--reuseaddr --base-path=%s --enable=receive-pack %s"\n' $B $B >$F; printf '[Service]\nUser=gitdaemon\nEnvironmentFile=%s\nExecStart=/usr/bin/git daemon $OPTS\n' $F >/etc/systemd/system/gitdaemon.service
printf '[Service]\nExecStart=-/usr/bin/git daemon --inetd --verbose\nStandardInput=socket\n' >/etc/systemd/system/git@.service
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(gitdaemon)'; svc gitdaemon 9418; svc_hook gitdaemon ". $F; setpriv --reuid gitdaemon --regid nogroup --clear-groups env HOME=/ $GD \$OPTS & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!"; "$FAKE/svc-do" restart gitdaemon
eq "git: other spellings: anybody could push" "0 0" "$(push git://127.0.0.1/pub.git w) $(push git://127.0.0.1/push.git w)"
app_cycle $F $B/{pub,push,hidden}.git/config /etc/systemd/system/gitdaemon.service
eq "git: other spellings: nobody pushes, reading works" "128 128 0" "$(push git://127.0.0.1/pub.git a) $(push git://127.0.0.1/push.git a) $(git ls-remote git://127.0.0.1/pub.git >/dev/null 2>&1; echo $?)"
eq "git: an included file and the unit without an account are named" "1 1 0" "$(has 'hidden.git/config reads another file (include)') $(has 'git@.service names no account') $(grep -c 'receivepack = on' $B/hidden.git/config)"
apps_stop; rm -rf /etc/systemd/system/gitdaemon.service* /etc/git-daemon.gitconfig; G=/etc/systemd/system/gitdaemon.service; printf '[Unit]\nDescription=git daemon here\n[Service]\nExecStart=/usr/bin/git daemon --reuseaddr --base-path=%s --pid-file=/run/gitd.pid %s\n' $B $B >$G
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(gitdaemon)'; svc gitdaemon 9418; svc_hook gitdaemon "E=\$(cat $G.d/*.conf 2>/dev/null | sed -n 's/^Environment *= *//p'); env -u HOME \${E:-X=1} \$(sed -n 's,^ExecStart=/usr/bin/git daemon,$GD,p' $G) & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; "$FAKE/svc-do" restart gitdaemon
app_cycle $G
eq "git: a unit that writes its process id into /run: own account, reading works" "gitdaemon 0 1" "$(ps -o user= -p "$(cat "$SD/pid/gitdaemon")") $(git ls-remote git://127.0.0.1/pub.git >/dev/null 2>&1; echo $?) $(grep -c '^Description=git daemon here$' $G)"
printf '[Service]\nEnvironmentFile=%s\nExecStart=/usr/bin/git daemon $OPTS\n' $F >$G; printf 'OPTS="--reuseaddr"\n' >$F; rm /etc/systemd/system/git@.service; app_run --audit; eq "git: no folder named: said aloud" 1 "$(has 'hands out repositories from the whole disk')"; rm -f /etc/systemd/system/git*.service $F; apps_stop

# ---------- gitweb and cgit ----------
cp /etc/gitweb.conf "$HW/gitweb.stock"; cp /etc/cgitrc "$HW/cgitrc.stock"; mkdir -p /usr/local/lib/x; printf '#!/bin/sh\ncat\n' >/usr/local/lib/x/filter; chmod 777 /usr/local/lib/x/filter
for sys in linux freebsd; do
  apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(cgit apache2)'; E=$([[ $sys == linux ]] && echo /etc || echo /usr/local/etc); mkdir -p $E
  { cat "$HW/cgitrc.stock"; printf 'enable-html-serving=1\nsource-filter=exec:/usr/local/lib/x/filter\nscan-hidden-path=1\nenable-filter-overrides=1\nscan-path=/home\ninclude=%s\nrepo.url=a\nrepo.path=/srv/a.git\nrepo.enable-html-serving=1\n' $E/cgitrepos; } >$E/cgitrc
  printf 'enable-html-serving=1\nrepo.url=b\nrepo.path=/srv/b.git\n' >$E/cgitrepos
  { cat "$HW/gitweb.stock"; printf 'our $prevent_xss = 0;   # off\n$projectroot = "/";\n1;\n'; } >$E/gitweb.conf; chmod 666 $E/gitweb.conf $E/cgitrc; chmod 777 /usr/local/lib/x/filter
  app_cycle $E/cgitrc $E/gitweb.conf /usr/local/lib/x/filter
  eq "cgit: settings" "0 0 0 1" "$(app_v enable-html-serving $E/cgitrc) $(app_v scan-hidden-path $E/cgitrc) $(app_v enable-filter-overrides $E/cgitrc) $(grep -c '^# disabled by cp scripts: repo.enable-html-serving=1' $E/cgitrc)"
  eq "cgit: the included file, too" "0 1" "$(app_v enable-html-serving $E/cgitrepos) $(grep -c '^repo.path=/srv/b.git' $E/cgitrepos)"
  eq "cgit: files, repository kept" "644 644 755 1" "$(mode $E/cgitrc | cut -d' ' -f1) $(mode $E/gitweb.conf | cut -d' ' -f1) $(mode /usr/local/lib/x/filter | cut -d' ' -f1) $(grep -c '^repo.path=/srv/a.git' $E/cgitrc)"
  eq "cgit: reports" "1 1 1" "$(has 'below /home (scan-path') $(has 'filter, which comes from no package') $(has 'below / ($projectroot')"
  eq "gitweb: the value perl sees" 1 "$(perl -e 'our ($prevent_xss, $projectroot); do $ARGV[0]; print $prevent_xss' $E/gitweb.conf)"
  eq "gitweb: its comment stays" 1 "$(grep -c '^our $prevent_xss = 1;   # off' $E/gitweb.conf)"
done
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(cgit apache2)'; cp "$HW/gitweb.stock" /etc/gitweb.conf; cp "$HW/cgitrc.stock" /etc/cgitrc; app_run --apply
eq "stock: cgitrc untouched, one line more in gitweb.conf" " 1" "$(diff "$HW/cgitrc.stock" /etc/cgitrc) $(diff "$HW/gitweb.stock" /etc/gitweb.conf | grep -c '^>')"
cgi=/usr/lib/cgi-bin/gitweb.cgi; [[ -e $cgi ]] || cgi=/usr/share/gitweb/gitweb.cgi
eq "stock: the real cgit still answers" 1 "$(GATEWAY_INTERFACE=CGI/1.1 REQUEST_METHOD=GET QUERY_STRING= PATH_INFO= SCRIPT_NAME=/cgit /usr/lib/cgit/cgit.cgi 2>/dev/null | grep -c '<title>')"
eq "stock: the real gitweb still answers" 1 "$(GATEWAY_INTERFACE=CGI/1.1 REQUEST_METHOD=GET QUERY_STRING= SCRIPT_NAME=/gitweb perl $cgi 2>/dev/null | grep -c '<title>')"
printf 'enable-filter-overrides=1\nrepo.url=a\nrepo.source-filter=/usr/local/lib/x/filter\n' >>/etc/cgitrc; app_run --apply
eq "cgit: filters of single repositories in cgitrc stay" "1 1" "$(app_v enable-filter-overrides /etc/cgitrc) $(has 'needs that for its repo.*-filter lines')"
apps_end
