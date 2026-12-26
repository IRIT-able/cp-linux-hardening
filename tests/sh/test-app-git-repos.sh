#!/usr/bin/env bash
# lib/apps/code-backup.sh, git_repo_harden and git_acct_harden: the settings of the repositories git daemon hands out, with
# the real git, on a stand-in Linux and a stand-in FreeBSD. A push may not rewrite or delete history, every object is
# checked, no commit on no branch is handed out, only the repository's own hooks run, a hook that runs a program from no
# package is switched off (one GIT_HOOKS_KEEP names stays), and the daemon's account gets no login shell.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need git git; apps_need /etc/gitweb.conf gitweb
GD=$(git --exec-path)/git-daemon
id gitdaemon >/dev/null 2>&1 || useradd -r -s /bin/sh gitdaemon; id git_daemon >/dev/null 2>&1 || useradd -r -s /bin/sh git_daemon
export GIT_TERMINAL_PROMPT=0 HOME=$HW; git config --global user.name x; git config --global user.email x@example.org; git config --global --add safe.directory '*'
mkdir -p /opt/sample/bin /opt/sample/hooks; printf '#!/bin/sh\ntouch /tmp/sample-mirror-ran\n' >/opt/sample/bin/mirror; chmod 755 /opt/sample/bin/mirror
printf '#!/bin/sh\nexit 0\n' >/opt/sample/bin/gate; chmod 755 /opt/sample/bin/gate
printf '#!/bin/sh\nexit 0\n' >/opt/sample/bin/notify; chmod 755 /opt/sample/bin/notify
repo() { # folder owner
  rm -rf "${1:?}" "${HW:?}/work"; mkdir -p "$1"; git init -q "$HW/work"; ( cd "$HW/work" && echo 1 >f && git add f && git commit -q -m one && echo 2 >f && git commit -qam two )
  git clone -q --bare "$HW/work" "$1/shop.git"; touch "$1/shop.git/git-daemon-export-ok"; local c=$1/shop.git/config
  git config -f $c receive.denyNonFastForwards false; git config -f $c receive.denyDeletes false; git config -f $c transfer.fsckObjects false
  git config -f $c uploadpack.allowAnySHA1InWant true; git config -f $c core.hooksPath /opt/sample/hooks
  printf '#!/bin/sh\n# tell the others\n/opt/sample/bin/mirror >/dev/null 2>&1 &\n' >"$1/shop.git/hooks/post-receive"
  printf '#!/bin/sh\n/usr/bin/git rev-parse HEAD >/dev/null\n' >"$1/shop.git/hooks/post-update"
  printf '#!/bin/sh\n/opt/sample/bin/notify\n' >"$1/shop.git/hooks/update"
  printf '#!/bin/sh\nif /opt/sample/bin/gate --check; then\n  echo checked\nfi\n' >"$1/shop.git/hooks/pre-receive"
  printf '#!/usr/bin/env python3\nimport subprocess\nsubprocess.call(["/opt/sample/bin/mirror"])\n' >"$1/shop.git/hooks/pre-push"
  chmod 755 "$1"/shop.git/hooks/{post-receive,post-update,update,pre-receive,pre-push}; chown -R "$2": "$1"; chmod -R go+rX "$1"; }
for sys in linux freebsd; do
  apps_env $sys code-backup; rm -f /tmp/sample-mirror-ran
  if [[ $sys == linux ]]; then
    B=/var/lib/git; svcn=git-daemon; acct=gitdaemon; repo $B gitdaemon; F=/etc/systemd/system/git-daemon.service
    printf '[Service]\nUser=gitdaemon\nExecStart=/usr/bin/git daemon --reuseaddr --export-all --base-path=%s %s\n' $B $B >$F
    hook="setpriv --reuid gitdaemon --regid nogroup --clear-groups env HOME=/ $GD \$(sed -n 's/^ExecStart=[^ ]* daemon //p' $F) & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!"; U=git://127.0.0.1
  else
    B=/usr/local/git; svcn=git_daemon; acct=git_daemon; repo $B git_daemon; F=/etc/rc.conf
    # The stand-in pkg knows no files and its pw does nothing: here the hook names git without a path, and pw changes the shell.
    printf '#!/bin/sh\ngit rev-parse HEAD >/dev/null\n' >"$B/shop.git/hooks/post-update"
    printf '#!/bin/sh\n[ "$1" = usermod ] && [ "$3" = -s ] && exec usermod -s "$4" "$2"\nexit 0\n' >"$FAKE/pw"; chmod 755 "$FAKE/pw"
    printf 'git_daemon_enable="YES"\ngit_daemon_user="git_daemon"\ngit_daemon_flags="--syslog --reuseaddr --export-all"\n' >$F
    mkdir -p /usr/local/etc/rc.d; printf '#!/bin/sh\nname="git_daemon"\n: ${git_daemon_user:=git_daemon}\n: ${git_daemon_directory:=/usr/local/git}\n' >/usr/local/etc/rc.d/git_daemon; chmod 755 /usr/local/etc/rc.d/git_daemon
    hook=". $F; setpriv --reuid git_daemon --regid nogroup --clear-groups env HOME=/ $GD \$git_daemon_flags $B & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!"; U=git://127.0.0.1$B
  fi
  apps_conf "REQUIRED_SERVICES=($svcn)" "GIT_HOOKS_KEEP=\"$B/shop.git/hooks/update\""
  svc $svcn 9418; svc_hook $svcn "$hook"; "$FAKE/svc-do" restart $svcn
  C=$B/shop.git/config; br=$(git -C $B/shop.git symbolic-ref --short HEAD)
  eq "git $sys: reading works before" 0 "$(git ls-remote $U/shop.git >/dev/null 2>&1; echo $?)"
  app_cycle $F $C
  eq "git $sys: history and objects" "true true true false" "$(for k in receive.denyNonFastForwards receive.denyDeletes transfer.fsckObjects uploadpack.allowAnySHA1InWant; do git config -f $C --type=bool --get $k; done | paste -sd' ' -)"
  eq "git $sys: hooks from outside the repository no more" "" "$(git config -f $C --get core.hooksPath)"
  eq "git $sys: the hook's line with a program from no package is out, the package's program and the kept one stay" "0 1 1 1" \
    "$(grep -c '^/opt/sample/bin/mirror' $B/shop.git/hooks/post-receive) $(grep -c '^# disabled by cp scripts: /opt/sample/bin/mirror' $B/shop.git/hooks/post-receive) $(grep -c 'rev-parse' $B/shop.git/hooks/post-update) $(grep -c '^/opt/sample/bin/notify' $B/shop.git/hooks/update)"
  eq "git $sys: every repository is marked, so --export-all goes" 0 "$(grep -c -- '--export-all' $F)"
  eq "git $sys: the account has no login shell" nologin "$(getent passwd $acct | cut -d: -f7 | xargs basename)"
  eq "git $sys: reading still works" 0 "$(git ls-remote $U/shop.git >/dev/null 2>&1; echo $?)"
  # real git: a forced push that throws a commit away, and deleting the branch, are refused now
  ( cd "$HW/work" && git reset -q --hard HEAD~1 && echo 3 >f && git commit -qam three ) >/dev/null
  eq "git $sys: a forced push is refused, deleting the branch too" "1 1" "$(cd "$HW/work" && git push -q -f "$B/shop.git" HEAD:refs/heads/$br >/dev/null 2>&1; echo $?) $(cd "$HW/work" && git push -q "$B/shop.git" :refs/heads/$br >/dev/null 2>&1; echo $?)"
  ( cd "$HW/work" && git fetch -q "$B/shop.git" && git reset -q --hard FETCH_HEAD && echo 4 >f && git commit -qam four ) >/dev/null 2>&1
  eq "git $sys: an ordinary push still works" 0 "$(cd "$HW/work" && git push -q "$B/shop.git" HEAD:refs/heads/$br >/dev/null 2>&1; echo $?)"
  eq "git $sys: the switched-off hook did not run" no "$([[ -e /tmp/sample-mirror-ran ]] && echo yes || echo no)"
  eq "git $sys: the hook is named" 1 "$(has "pushing runs no program from no package ( /opt/sample/bin/mirror")"
  eq "git $sys: a hook that would no longer parse is left as it was, and said" "2 1" "$(grep -c 'gate\|^fi$' $B/shop.git/hooks/pre-receive) $(has "the hook $B/shop.git/hooks/pre-receive runs a program from no package ( /opt/sample/bin/gate ) on every push; without those lines")"
  eq "git $sys: a hook in another language is only said" "1 1" "$(grep -c '^subprocess' $B/shop.git/hooks/pre-push) $(has "the hook $B/shop.git/hooks/pre-push (not a shell script)")"
  usermod -s /bin/sh $acct; apps_conf "SYSTEM_SHELL_KEEP=($acct)"; app_run --apply
  eq "git $sys: SYSTEM_SHELL_KEEP keeps the account's shell" sh "$(getent passwd $acct | cut -d: -f7 | xargs basename)"
  apps_stop
done
# ---- gitweb: the repositories below its $projectroot get the same settings
if [[ -f /etc/gitweb.conf ]]; then
  apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(apache2)' 'INSTALL_PACKAGES=(gitweb)'; G=/srv/gw-sample; repo $G root
  cp /etc/gitweb.conf "$HW/gitweb.stock"; { cat "$HW/gitweb.stock"; printf '$projectroot = "%s";\n' $G; } >/etc/gitweb.conf
  app_run --apply; C=$G/shop.git/config
  eq "gitweb: its repositories get the settings too" "true true true false" "$(for k in receive.denyNonFastForwards receive.denyDeletes transfer.fsckObjects uploadpack.allowAnySHA1InWant; do git config -f $C --type=bool --get $k; done | paste -sd' ' -)"
  eq "gitweb: the hook's line with a program from no package is out" 0 "$(grep -c '^/opt/sample/bin/mirror' $G/shop.git/hooks/post-receive)"
  cp "$HW/gitweb.stock" /etc/gitweb.conf
fi
apps_end
