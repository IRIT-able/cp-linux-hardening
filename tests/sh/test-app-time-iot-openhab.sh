#!/usr/bin/env bash
# lib/apps/time-iot.sh, openHAB, with the real program from the project's own package (it is not in Debian or Ubuntu; the
# FreeBSD port has the same files in other places). The stand-in Linux really starts it: console, REST API and debug port
# are looked at before and after. The stand-in FreeBSD only edits copies of the files. Without the download: SKIP.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need curl curl
URL=https://openhab.jfrog.io/artifactory/openhab-linuxpkg/pool/main/4.3.11/openhab_4.3.11-1_all.deb
curl -fsSL -m 60 -o /tmp/openhab.deb $URL || { echo "SKIP openHAB could not be downloaded from $URL"; exit 0; }
mkdir -p /usr/share/man/man1; apps_need /usr/share/openhab/start.sh /tmp/openhab.deb openjdk-17-jre-headless sshpass openssh-client iproute2 procps
E=/etc/openhab V=/var/lib/openhab DEF=/etc/default/openhab; cp -a $E "$HW/etc"; cp -a $V "$HW/var"; cp $DEF "$HW/def"
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' "$@"; }
console() { timeout 20 sshpass -p "$1" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 -p 8101 openhab@127.0.0.1 "${2:-shell:info}" 2>/dev/null; }
listens() { ss -H -lnt | awk '{ print $4 }' | sed 's/::ffff://; s/[][]//g' | grep -E ":$1\$" | paste -sd' ' -; }
weak() { # etc data
  printf '%s\n' 'org.openhab.cors:enable=true' 'org.apache.karaf.shell:sshHost = 0.0.0.0' 'org.openhab.marketplace:showUnpublished=true' 'org.openhab.restauth:allowBasicAuth=true' 'org.openhab.i18n:region=DE' >>$1/services/runtime.cfg
  printf 'password = Regen-Tonne-5512\n' >$1/services/mail.cfg; chmod 664 $1/services/mail.cfg; chown openhab:openhab $1/services/mail.cfg
  mkdir -p $1/things; printf 'Thing x:y:z [ password="Regen-Tonne-5512" ]\n' >"$1/things/front door.things"; chmod 644 "$1/things/front door.things"
  mkdir -p $1/misc $2/jsondb; printf '#!/bin/sh\n' >/usr/local/bin/oh-siren; chmod 777 /usr/local/bin/oh-siren; printf '# commands\n/usr/local/bin/oh-siren %%2$s\n' >$1/misc/exec.whitelist
  sed -i 's/<Root level="WARN">/<Root level="OFF">/' $2/etc/log4j2.xml; : >$2/by-root; chown openhab:openhab $2/jsondb; }

# ---------- Linux, really started ----------
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(openhab)'; weak $E $V
# A service can have a file of its own, named after it or in its first line; its keys are short there.
sed -i '/^org.openhab.cors:enable/d; /^org.openhab.restauth:allowBasicAuth/d' $E/services/runtime.cfg; printf 'enable = true\n' >$E/services/cors.cfg; printf 'pid:org.openhab.restauth\nallowBasicAuth=true\nimplicitUserRole=true\n' >$E/services/web-login.cfg
printf 'KARAF_DEBUG=true\nOPENHAB_STARTMODE="debug daemon"\nEXTRA_JAVA_OPTS="-Xmx512m -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5006"\n' >>$DEF
sed -i '/^KARAF_DEBUG/d' $DEF   # the agent can only be loaded once; the other two ways are looked at in the file
U=/etc/systemd/system/openhab.service.d/x.conf; mkdir -p "${U%/*}"; printf '[Service]\nUser=root\nGroup=root\n' >$U
svc openhab; svc_hook openhab "pkill -f karaf.main.Main; for i in \$(seq 60); do pgrep -f karaf.main.Main >/dev/null || break; sleep 0.25; done; pkill -9 -f karaf.main.Main && sleep 1; set -a; . $DEF; set +a
OPENHAB_HOME=/usr/share/openhab OPENHAB_CONF=$E OPENHAB_RUNTIME=/usr/share/openhab/runtime OPENHAB_USERDATA=$V OPENHAB_LOGDIR=/var/log/openhab setsid runuser -u openhab -- /usr/share/openhab/runtime/bin/karaf daemon &
for i in \$(seq 60); do c=\$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/rest/items); [[ \$c == 200 || \$c == 401 ]] && break; sleep 1; done; sleep 2; pgrep -f karaf.main.Main | head -1 >\$PIDFILE; [[ -s \$PIDFILE ]]"
"$FAKE/svc-do" restart openhab
cors() { curl -s -m 5 -D - -o /dev/null -H 'Origin: http://x.example' http://127.0.0.1:8080/rest/ | grep -ci '^access-control-allow-origin'; }
for i in $(seq 15); do [[ $(cors) == 1 ]] && break; sleep 1; done
eq "the weak server: console open with the default password, Java debug port open, other pages may use it" "*:8101 1 *:5006 1" "$(listens 8101) $(console habopen | grep -c 'Karaf version') $(listens 5006) $(cors)"
console habopen 'openhab:users add boss Regen-Tonne-77 administrator' >/dev/null
app_cycle $E/services/runtime.cfg $E/services/cors.cfg $E/services/web-login.cfg $E/services/mail.cfg $DEF $U /usr/local/bin/oh-siren
new=$(sed -n 's/^.*openhab-console://p' "$HW/state/cp-state/generated-passwords.txt" | tail -1)
eq "console: this machine only, new password, the old one refused" "127.0.0.1:8101 24 1 0" "$(listens 8101) ${#new} $(console "$new" | grep -c 'Karaf version') $(console habopen | grep -c 'Karaf version')"
eq "no password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE "$new|habopen|Regen-Tonne")"
eq "no debug port" "" "$(listens 5006)"; eq "options: only the agent is gone" 'EXTRA_JAVA_OPTS="-Xmx512m "' "$(grep '^EXTRA_JAVA' $DEF | tail -1)"
eq "no debug start mode" 0 "$(grep -c '^OPENHAB_STARTMODE' $DEF)"
eq "the web server answers, not for other pages" "200 0" "$(code http://127.0.0.1:8080/rest/items) $(cors)"
eq "ports of the web server as before" "*:8080 *:8443" "$(listens 8080) $(listens 8443)"
eq "own account, its files too" "0 openhab" "$(grep -cE '^(User|Group)=' $U) $(/usr/bin/stat -c %U $V/by-root)"
eq "accounts and passwords private, group rights kept" "640 openhab:openhab 750 openhab:openhab 660 openhab:openhab 640" "$(mode $V/etc/users.properties | sed 's/^600/640/') $(mode $V/jsondb) $(mode $E/services/mail.cfg) $(/usr/bin/stat -c %a "$E/things/front door.things")"
eq "reported: items open to all, basic authentication, unknown command" "1 1 1" "$(has 'can see and switch items without signing in') $(has 'allowBasicAuth') $(has 'may run /usr/local/bin/oh-siren')"
eq "files of one service: set there, not a second time" "enable = false 0" "$(cat $E/services/cors.cfg) $(grep -c '^org.openhab.cors' $E/services/runtime.cfg)"
eq "other settings kept" 1 "$(grep -c '^org.openhab.i18n:region=DE' $E/services/runtime.cfg)"; eq "log on" 1 "$(grep -c '<Root level="WARN">' $V/etc/log4j2.xml)"
apps_conf 'OPENHAB_LOGIN="yes"'; app_run --apply
for i in $(seq 40); do [[ $(code http://127.0.0.1:8080/rest/items) == 404 ]] || break; sleep 1; done   # the page is still being loaded
eq "OPENHAB_LOGIN: signing in is needed" 401 "$(code http://127.0.0.1:8080/rest/items)"
eq "the administrator is named" 1 "$(has 'administrators of the web page: boss')"
pkill -f karaf.main.Main; rm -r "${U%/*}"

# ---------- FreeBSD's places, files only ----------
apps_env freebsd time-iot; apps_conf 'REQUIRED_SERVICES=(openhab)' 'FW_ALLOW=("8101/tcp")'; E=/usr/local/etc/openhab V=/var/db/openhab/userdata
rm -rf $E $V; mkdir -p /usr/local/etc /var/db/openhab /usr/local/libexec/openhab; : >/usr/local/libexec/openhab/start.sh; cp -a "$HW/etc" $E; cp -a "$HW/var" $V; weak $E $V
printf 'openhab_enable="YES"\nopenhab_user="root"\nopenhab_java_opts="-Xdebug -Xrunjdwp:transport=dt_socket,address=5005 -Djava.net.preferIPv4Stack=true"\n' >/etc/rc.conf; svc openhab
app_cycle $E/services/runtime.cfg $V/etc/users.properties /etc/rc.conf
eq "FreeBSD: account and debug port" 'openhab_user="openhab" openhab_java_opts="-Djava.net.preferIPv4Stack=true"' "$(grep -E '^openhab_(user|java)' /etc/rc.conf | paste -sd' ' -)"
eq "the README opens the console's port: it stays, with a new password" "0.0.0.0 0" "$(sed -n 's/^org.apache.karaf.shell:sshHost = //p' $E/services/runtime.cfg) $(grep -c '^openhab = habopen' $V/etc/users.properties)"
eq "the rights behind the password stay" 1 "$(grep -cE '^openhab = [A-Za-z0-9]{24},_g_:admingroup' $V/etc/users.properties)"
apps_conf 'OPENHAB_CORS="yes"' 'FW_ALLOW=()'; sed -i 's/^\(org.openhab.cors:enable\)=.*/\1=true/' $E/services/runtime.cfg; app_run --apply
eq "OPENHAB_CORS=yes keeps it; console closed without the port in the config" "true 127.0.0.1" "$(sed -n 's/^org.openhab.cors:enable=//p' $E/services/runtime.cfg) $(sed -n 's/^org.apache.karaf.shell:sshHost = //p' $E/services/runtime.cfg)"
# a password the console turned into its hash at the first login
sed -i 's/^openhab = .*/openhab = {CRYPT}4F61A0FD056BC0FD8231899EC4D9F9CA06AF0DEC895B2A3B0773F6FBC1C99776{CRYPT},_g_:admingroup/; $a guest = {CRYPT}00{CRYPT},_g_:admingroup' $V/etc/users.properties; app_run --apply
eq "the hash of the default password too; another user is reported" "0 1" "$(grep -c '4F61A0FD' $V/etc/users.properties) $(has "another user, 'guest'")"

# ---------- the package's own files ----------
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(openhab)'; E=/etc/openhab V=/var/lib/openhab; rm -rf $E $V; cp -a "$HW/etc" $E; cp -a "$HW/var" $V; cp "$HW/def" $DEF; svc openhab; app_run --apply
eq "stock: only the default password" "1 " "$(diff "$HW/var/etc/users.properties" $V/etc/users.properties | grep -c '^>') $(diff -r "$HW/etc" $E; diff "$HW/def" $DEF)"
apps_env linux time-iot; app_run --audit; eq "not required: not reviewed" 1 "$(has 'openHAB is installed but not in REQUIRED_SERVICES')"
apps_end
