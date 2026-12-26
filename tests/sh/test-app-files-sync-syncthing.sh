#!/usr/bin/env bash
# lib/apps/files-sync.sh, Syncthing, with the real program: a config.xml that opens the web page to the network without a login is
# repaired on a stand-in Linux (syncthing@USER) and a stand-in FreeBSD (own account, /usr/local/etc/syncthing).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need syncthing syncthing; apps_need curl curl
useradd -m -s /bin/bash qaanna; id syncthing >/dev/null 2>&1 || useradd -r -d /nonexistent syncthing
PORT=8384
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/qa-versions; chmod 755 /usr/local/bin/qa-versions
get() { curl -ksS -m 10 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
xv() { (. "$REPO/lib/apps-edit.sh"; _app_x xml get "$1" "$2"); }   # FILE PATH
make() { # account folder: a stock settings file
  rm -rf "$2"; mkdir -p "$2"; chown "$1" "$2"
  setpriv --reuid "$1" --clear-groups env HOME="$2" STNODEFAULTFOLDER=1 syncthing generate --home="$2" >/dev/null 2>&1 || HOME=$2 syncthing generate --home="$2" >/dev/null 2>&1 || HOME=$2 syncthing --generate="$2" >/dev/null 2>&1; chown -R "$1" "$2"
  sed -i -e 's,<globalAnnounceEnabled>true,<globalAnnounceEnabled>false,; s,<relaysEnabled>true,<relaysEnabled>false,; s,<natEnabled>true,<natEnabled>false,; s,<crashReportingEnabled>true,<crashReportingEnabled>false,' "$2/config.xml"; }
weak() { # file
  sed -i -e "s,<address>127.0.0.1:8384</address>,<address>0.0.0.0:$PORT</address><insecureAdminAccess>true</insecureAdminAccess><insecureSkipHostcheck>true</insecureSkipHostcheck><insecureAllowFrameLoading>true</insecureAllowFrameLoading>," \
    -e 's,debugging="false",debugging="true",; s,<autoAcceptFolders>false,<autoAcceptFolders>true,; s,<insecureAllowOldTLSVersions>false,<insecureAllowOldTLSVersions>true,' "$1"
  local d; d=$(sed -nE 's/.*<device id="([A-Z0-9-]{50,})".*/\1/p' "$1" | head -1); rm -rf /srv/qasync; mkdir -p /srv/qasync/f1 /srv/qasync/f2; chown -R "$2" /srv/qasync
  awk -v d="$d" '{ print } /^<configuration/ { for (i = 1; i <= 2; i++) { print "    <folder id=\"f" i "\" label=\"f" i "\" path=\"/srv/qasync/f" i "\" type=\"sendreceive\" rescanIntervalS=\"3600\">\n        <device id=\"" d "\" introducedBy=\"\"></device>\n        <versioning type=\"external\">"
      print "            <param key=\"command\" val=\"" (i == 1 ? "/usr/local/bin/qa-versions %FOLDER_PATH% %FILE_PATH%" : "/bin/rm %FILE_PATH%") "\"></param>\n        </versioning>\n    </folder>" } }' "$1" >"$1.n" && cat "$1.n" >"$1"; rm -f "$1.n"
  chmod 644 "$1" "${1%/*}/key.pem"; }

# FreeBSD has version 2. Alpine's package of it stands in for the port's; without a download the package's older one does.
v2() { local a=https://dl-cdn.alpinelinux.org/alpine/latest-stable r p; mkdir -p "$HW/dl"
  for r in 'community syncthing' 'main sqlite-libs' 'main musl'; do
    p=$(curl -sSf -m 30 "$a/${r% *}/x86_64/" 2>/dev/null | grep -oE "href=\"${r#* }-[0-9][^\"]*\.apk\"" | cut -d'"' -f2 | tail -1); [[ -n $p ]] && curl -sSf -m 60 "$a/${r% *}/x86_64/$p" 2>/dev/null | tar -xz -C "$HW/dl" 2>/dev/null; done
  cp "$HW"/dl/lib/ld-musl-x86_64.so.1 /lib/ 2>/dev/null; mkdir -p /opt/qamusl; cp "$HW"/dl/usr/lib/libsqlite3.so.* /opt/qamusl/ 2>/dev/null; echo /opt/qamusl >/etc/ld-musl-x86_64.path
  if [[ $("$HW/dl/usr/bin/syncthing" --version 2>/dev/null) == "syncthing v2"* ]]; then cp "$HW/dl/usr/bin/syncthing" "$(command -v syncthing)"; else echo "SKIP Syncthing 2 could not be fetched, FreeBSD is tested with $(syncthing --version | cut -c1-20)"; fi; hash -r; }
no() { sed 's/403/401/g'; }   # version 1.18 answers 401 without a login, newer ones 403

for sys in linux freebsd; do
  [[ $sys == freebsd ]] && v2
  apps_env $sys files-sync
  if [[ $sys == linux ]]; then A=qaanna H=/home/qaanna/.config/syncthing S=syncthing@qaanna; apps_conf 'REQUIRED_SERVICES=(syncthing)'
  else A=syncthing H=/usr/local/etc/syncthing S=syncthing; apps_conf 'REQUIRED_SERVICES=(syncthing)'; printf 'syncthing_enable="YES"\nsyncthing_user="root"\nsyncthing_group="wheel"\nsyncthing_args="--debug-profiler-listen=0.0.0.0:9090"\n' >/etc/rc.conf; : >/var/log/syncthing.log; _stand_in pkg 'echo /bin/rm'; fi
  C=$H/config.xml; make $A $H; cp $C "$HW/stock.xml"; weak $C $A; [[ $sys == freebsd ]] && chown root $C /srv/qasync
  svc $S
  # As systemd does, it waits for the old process: that one keeps its database locked for a moment.
  svc_hook $S "for i in {1..40}; do ps -axo comm= | grep -qx syncthing || break; sleep 0.5; done; setpriv --reuid $A --clear-groups env HOME=$H syncthing serve --no-browser --no-restart --home=$H >/tmp/st.log 2>&1 & echo \$! >\$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do ss -H -lnt | grep -q ':$PORT ' && break; sleep 0.5; done; kill -0 \$!"
  [[ $sys == freebsd ]] && chown syncthing $C; "$FAKE/svc-do" restart $S; [[ $sys == freebsd ]] && chown -R root $C /srv/qasync
  eq "the weak page administers without a login" 200 "$(get http://127.0.0.1:$PORT/meta.js)"
  APP_WAIT=15 app_cycle $C $H/key.pem /etc/rc.conf
  eq "a login" "$A 60" "$(xv $C configuration/gui/user) $(xv $C configuration/gui/password | tr -d '\n' | wc -c)"
  # version 2 does not write debugging="" any more: no debug pages there
  eq "encrypted, no debug pages, no way around the login" "true false false false false" "$(xv $C configuration/gui@tls) $(xv $C configuration/gui@debugging || echo false) $(xv $C configuration/gui/insecureAdminAccess) $(xv $C configuration/gui/insecureSkipHostcheck) $(xv $C configuration/gui/insecureAllowFrameLoading)"
  eq "no folders taken unasked, no old TLS" "0 0" "$(grep -c '<autoAcceptFolders>true' $C) $(grep -c 'OldTLSVersions>true' $C)"
  eq "address and folders kept" "0.0.0.0:$PORT 2" "$(xv $C configuration/gui/address) $(grep -c 'path="/srv/qasync/f' $C)"
  eq "foreign version program out, the folder has a trash can; one of a package stays" "0 1 1 1" "$(grep -c qa-versions $C) $(grep -c 'type="trashcan"' $C) $(grep -c 'val="/bin/rm %FILE_PATH%"' $C) $(grep -c 'type="external"' $C)"
  eq "private" "640 640 $A" "$(/usr/bin/stat -c %a $C) $(/usr/bin/stat -c %a $H/key.pem) $(/usr/bin/stat -c %U $C)"
  pw=$(sed -n "s,.*Syncthing web page ($C):,,p" "$HW/state/cp-state/generated-passwords.txt" | tail -1)
  eq "the new password is written down once, and not shown" "24 1 0" "${#pw} $(grep -c "($C)" "$HW/state/cp-state/generated-passwords.txt") $(cat "$OUT" "$LOG" | grep -cF -- "$pw")"
  eq "it runs; without a login nobody gets in, with it one does" "307 401 401 200" "$(echo "$(get http://127.0.0.1:$PORT/meta.js) $(get https://127.0.0.1:$PORT/meta.js) $(get -u "$A:wrong" https://127.0.0.1:$PORT/meta.js) $(get -u "$A:$pw" https://127.0.0.1:$PORT/meta.js)" | no)"
  [[ $sys == freebsd ]] && eq "not root's group, and it can write its log" "syncthing syncthing" "$(sed -n 's/^syncthing_group="\(.*\)"/\1/p' /etc/rc.conf) $(/usr/bin/stat -c %U /var/log/syncthing.log)"
  [[ $sys == freebsd ]] && eq "not root, no profiler, its folders are its own" "syncthing 0 syncthing" "$(sed -n 's/^syncthing_user="\(.*\)"/\1/p' /etc/rc.conf) $(grep -c profiler /etc/rc.conf) $(/usr/bin/stat -c %U /srv/qasync/f1)"
  rm -f "$HW/state/cp-state/generated-passwords.txt"; "$FAKE/svc-do" stop $S; apps_stop; sleep 1

  # the package's own settings: local page, only a report; the config's password is used when there is one
  cat "$HW/stock.xml" >$C; "$FAKE/svc-do" restart $S; : >"$SD/calls"; APP_WAIT=15 app_cycle $C
  eq "stock file stays as it is, and it says so" "0 1" "$(cmp -s "$HW/stock.xml" $C; echo $?) $(has 'the web page has no login')"
  apps_conf 'SYNCTHING_GUI_USER="boss"' 'SYNCTHING_GUI_PASSWORD="Qa Birne & 88 <x>"'; : >"$SD/calls"; APP_WAIT=15 app_cycle $C
  eq "the config's login works" "401 200" "$(echo "$(get http://127.0.0.1:$PORT/meta.js) $(get -u 'boss:Qa Birne & 88 <x>' http://127.0.0.1:$PORT/meta.js)" | no)"
  eq "the config's password is not shown" 0 "$(cat "$OUT" "$LOG" | grep -c Birne)"
  "$FAKE/svc-do" stop $S; apps_stop; sleep 1
done
apps_conf 'SYNCTHING_FIX="no"'; weak $C syncthing; a=$(_state $C); app_run --apply; eq "SYNCTHING_FIX=no only reports" "$a" "$(_state $C)"
apps_env linux files-sync; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Syncthing is installed but not in REQUIRED_SERVICES')"
apps_end
