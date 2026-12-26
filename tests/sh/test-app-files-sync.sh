#!/usr/bin/env bash
# lib/apps/files-sync.sh without any download: the text edits of its own (ProFTPD blocks, Syncthing versioning), and the whole run on
# small settings files with stand-in programs, as Linux and as FreeBSD. The real programs are in the tests beside this one:
# test-app-files-sync-proftpd, -pureftpd, -syncthing, -nextcloud and -objects (SFTPGo, MinIO).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=text
eval "$(sed -n '/^proftpd_awk()/,/^proftpd_vals()/p; /^proftpd_anon_stream()/,/^}/p; /^syncthing_versioning_stream()/,/^}/p; /^syncthing_commands()/,/^}/p; /^minio_nopw_stream()/p' "$REPO/lib/apps/files-sync.sh" | grep -v '^proftpd_vals')"
F=$HW/t.conf
twice() { local a; a=$("$@"); cp "$F" "$F.keep"; printf '%s\n' "$a" >"$F"; [[ $("$@") == "$a" ]] && echo same || echo "not the same"; cp "$F.keep" "$F"; }

# ---------- one directive in its blocks ----------
printf 'User root\r\n<Global>\n  user\t"ROOT"\n</Global>\n<Anonymous ~ftp>\n  User root\n  <Directory x>\n    Umask 000\n  </Directory>\n</Anonymous>\n# User root\nUmask 027 \\\n  000\nUserAlias root x\n' >"$F"
eq "main: outside <Anonymous>, <Global> counts" "2 1 1" "$(proftpd_set_stream "$F" User main nobody '^root$' | awk '/^User nobody|^  user nobody/ { a++ } /^  User root/ { b++ } /^# User root/ { c++ } END { print a, b, c }')"
eq "anon: only inside" 1 "$(proftpd_set_stream "$F" User anon ftp '^root$' | grep -c 'ftp$')"
eq "any: a value over two lines becomes one" $'    Umask 022\nUmask 022' "$(proftpd_set_stream "$F" Umask any 022 '(^| )[0-7]*[0145]( |$)' | grep Umask)"
eq "get, in that order" "000|027 000" "$(proftpd_awk get "$F" Umask any | paste -sd'|' -)"
eq "a second time changes nothing" same "$(twice proftpd_set_stream "$F" Umask any 022 '(^| )[0-7]*[0145]( |$)')"
tls() { printf 'TLSProtocol %s\n' "$1" >"$F"; proftpd_set_stream "$F" TLSProtocol any NEW '(^| )(sslv[0-9]+|tlsv1|tlsv1\.1)( |$)|\+(sslv|tlsv1( |$|\.1))|^all( |$)' '^all .*-tlsv1( .*-tlsv1\.1|\.1.*-tlsv1( |$))' | cut -d' ' -f2-; }
eq "a line without its end before an added one" "A 1|B 2" "$(printf 'A 1' >"$F"; proftpd_add_stream "$F" "B 2" | paste -sd'|' -)"
# The regular expressions of FreeBSD refuse a pattern with an empty branch, those of Linux do not.
eq "no empty branch in a pattern" "" "$(grep -nE "=~|grep -[a-zA-Z]*E|sed -[a-zA-Z]*E" "$REPO/lib/apps/files-sync.sh" | grep -E '(^|[^\\])(\(\||\|\))' | cut -c1-120)"
eq "TLS versions" "NEW NEW NEW NEW NEW" "$(tls SSLv23) $(tls 'TLSv1 TLSv1.1 TLSv1.2') $(tls 'TLSv1.1') $(tls 'ALL -SSLv3') $(tls 'ALL -SSLv3 -TLSv1')"
eq "TLS versions that are fine" "TLSv1.2|TLSv1.2 TLSv1.3|ALL -SSLv3 -TLSv1 -TLSv1.1|ALL -TLSv1.1 -TLSv1" "$(tls TLSv1.2)|$(tls 'TLSv1.2 TLSv1.3')|$(tls 'ALL -SSLv3 -TLSv1 -TLSv1.1')|$(tls 'ALL -TLSv1.1 -TLSv1')"
printf '  SFTPCiphers aes256-ctr arcfour 3des-cbc\nSFTPCiphers none\n' >"$F"
eq "words out of a list; an empty list goes" $'  SFTPCiphers aes256-ctr\n# disabled by cp scripts: SFTPCiphers none' "$(proftpd_words_stream "$F" SFTPCiphers '^(none|arcfour.*|.*-cbc)$')"
printf 'ExecOnCommand STOR,DELE /opt/x/log "%%f"\nExecOnExit /usr/bin/logger\nDisplayLogin /opt/x/log\n' >"$F"
eq "a program from nowhere: only the lines that run it" "1 2" "$(proftpd_prog_stream "$F" " /opt/x/log " | grep -c '^# disabled') $(proftpd_prog_stream "$F" " /opt/x/log " | grep -vc '^#')"

# ---------- <Anonymous> ----------
anon() { printf '<Anonymous ~ftp>\n  User ftp\n%s\n</Anonymous>\nPort 21\n' "$1" >"$F"; }
anon '  <Limit WRITE>
    DenyAll
  </Limit>'
eq "already read only: as it is" "$(cat "$F")" "$(proftpd_anon_stream "$F" read)"
anon '  <Directory *>
    <Limit WRITE>
      DenyAll
    </Limit>
  </Directory>
  <Directory incoming>
    <Limit STOR CWD>
      AllowAll
    </Limit>
    <Limit READ DELE WRITE>
      Order allow,deny
      Allow from all
    </Limit>
    <Limit STOR>
      AllowAll
    </Limit>
  </Directory>'
eq "rights to write go out of every <Limit> with an Allow" "<Limit CWD> <Limit READ> 1 1" "$(proftpd_anon_stream "$F" read | grep -oE '^ +<Limit (CWD|READ)>' | tr -s ' ' | paste -sd' ' - | sed 's/^ //; s/  */ /g') $(proftpd_anon_stream "$F" read | grep -c '^# disabled by cp scripts:     <Limit STOR>') $(proftpd_anon_stream "$F" read | grep -c '^ *<Limit WRITE>')"
eq "read: a second time changes nothing" same "$(twice proftpd_anon_stream "$F" read)"
eq "off: nothing of the block is active, the rest stays" "Port 21" "$(proftpd_anon_stream "$F" off | grep -v '^#')"; eq "off: a second time changes nothing" same "$(twice proftpd_anon_stream "$F" off)"
anon '  AnonRequirePassword on'; eq "a guest account with a password is not anonymous" "$(cat "$F")|" "$(proftpd_anon_stream "$F" off)|$(proftpd_anon_stream "$F" list)"
printf '<Anonymous ~ftp>\n  User ftp\n' >"$F"; eq "a block without its end is left" "$(cat "$F")" "$(proftpd_anon_stream "$F" off)"

# ---------- Syncthing: external versioning ----------
cat >"$F" <<'X'
<configuration>
  <folder id="a"><versioning type="external">
      <param key="command" val="&quot;/opt/x/v&quot; %FILE_PATH%"></param>
      <cleanupIntervalS>3600</cleanupIntervalS>
  </versioning></folder>
  <folder id="b"><versioning type="external"><param key="command" val="/usr/bin/trash %FILE_PATH%"/></versioning></folder>
  <folder id="c"><versioning type="simple"><param key="keep" val="5"></param></versioning></folder>
</configuration>
X
eq "the programs" "/opt/x/v /usr/bin/trash" "$(syncthing_commands "$F" | paste -sd' ' -)"
eq "only the foreign one goes" "0 1 1 1 1" "$(syncthing_versioning_stream "$F" /opt/x/v | awk '/opt/ { a++ } /trashcan/ { b++ } /external/ { c++ } /type="simple"/ { d++ } /<cleanupIntervalS>3600/ { e++ } END { print a + 0, b, c, d, e }')"
eq "a second time changes nothing" same "$(twice syncthing_versioning_stream "$F" /opt/x/v)"

# ---------- transfers outside a home ----------
useradd -m qamia; eval "$(sed -n '/^files_sync_transfers_out()/,/^}/p' "$REPO/lib/apps/files-sync.sh")"
printf 'Fri Nov  6 10:00:00 2026 0 192.0.2.8 12 %s b _ i %s %s ftp 0 * c\n' /srv/a/x r qamia /srv/a/y r qamia /home/qamia/z r qamia /srv/b/x a ftp /srv/c/x r nobody /etc/passwd r qamia >"$F"; printf '\nshort line\n' >>"$F"
printf '192.0.2.8 - %s [06/Nov/2026:10:00:00 -0000] "%s" 200 12\n' qamia 'PUT /srv/d e/x' qamia 'GET /home/qamia/z' ftp 'GET /srv/f/x' >"$F.2"
eq "transfers outside a home, system folders are no need" "/srv/a|/srv/d e" "$(files_sync_transfers_out "$F" "$F.2" /nonexistent | paste -sd'|' -)"; rm -f "$F.2"; userdel -r qamia 2>/dev/null

# ---------- whole runs with stand-in programs ----------
B=/usr/local/bin; mkdir -p $B
for p in syncthing sftpgo minio; do command -v $p >/dev/null || { printf '#!/bin/sh\nexit 0\n' >$B/$p; chmod 755 $B/$p; }; done
for u in syncthing sftpgo minio minio-user www; do id $u >/dev/null 2>&1 || useradd -r -d /nonexistent $u; done; useradd -m -s /bin/bash qaanna
xml() { printf '<configuration version="37">\n    <gui enabled="true" tls="false" debugging="true">\n        <address>%s</address>\n        <user>anna</user>\n        <password>$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234</password>\n        <apikey>short</apikey>\n    </gui>\n    <folder id="r" path="/etc" type="sendreceive"></folder>\n    <options>\n        <insecureAllowOldTLSVersions>true</insecureAllowOldTLSVersions>\n    </options>\n</configuration>\n' "$1"; }
for sys in linux freebsd; do
  E=/etc; [[ $sys == freebsd ]] && E=/usr/local/etc
  apps_env $sys files-sync; apps_conf 'REQUIRED_SERVICES=(syncthing sftpgo minio nextcloud)'
  if [[ $sys == linux ]]; then X=/home/qaanna/.config/syncthing/config.xml A=qaanna N=/var/www/nextcloud G=/etc/sftpgo/sftpgo.json M=/etc/default/minio; svc syncthing@qaanna 8384; rm -f /etc/rc.conf
    printf 'MINIO_ROOT_USER=anna\nMINIO_ROOT_PASSWORD="long-Truhe-55"\nMINIO_PROMETHEUS_AUTH_TYPE=public\nMINIO_SITE_NAME=qa\n' >$M; chmod 644 $M
  else X=/usr/local/etc/syncthing/config.xml A=syncthing N=/usr/local/www/nextcloud G=/usr/local/etc/sftpgo.json M=/etc/rc.conf; svc syncthing 8384
    printf 'syncthing_enable="YES"\nsftpgo_enable="YES"\nminio_enable="YES"\nminio_root_user="anna"\nminio_root_password="long-Truhe-55"\nminio_env="MINIO_PROMETHEUS_AUTH_TYPE=public MINIO_SITE_NAME=qa"\n' >$M; chmod 644 $M; fi
  mkdir -p "${X%/*}" $N/config $N/data "${G%/*}"; xml 192.0.2.5:8384 >$X; chown -R $A "${X%/*}"; [[ $A == qaanna ]] && chown -R $A /home/qaanna/.config; chmod 644 $X
  : >$N/occ; : >$N/version.php; W=www-data; [[ $sys == freebsd ]] && W=www
  printf "<?php\n\$CONFIG = array (\n  'installed' => true,\n  'debug' => true,\n  'dbtype' => 'mysql',\n  'dbuser' => 'root',\n  'dbpassword' => 'cloud12',\n  'secret' => 'abc',\n  'trusted_domains' => \n  array (\n    0 => 'cloud.example.test',\n  ),\n);\n" >$N/config/config.php; printf "<?php\n\$CONFIG = array (\n  'loglevel' => 4,\n);\n" >$N/config/log.config.php
  chown -R $W: $N; chmod 750 $N/data; chmod 644 $N/config/*.php
  printf '{\n  "sftpd": { "bindings": [ { "port": 2022 } ], "ciphers": ["arcfour"] },\n  "httpd": { "bindings": [ { "port": 8080, "address": "", "min_tls_version": 10 }, { "port": 8443, "enable_https": true } ] },\n  "plugins": [ { "type": "auth", "cmd": "/opt/x/plugin" } ]\n}\n' >$G; chmod 644 $G; svc sftpgo 8080 8443; svc minio 9000
  app_cycle $X $N/config/config.php $N/config/log.config.php $G $M /etc/rc.conf.d/minio
  eq "Syncthing: encrypted, no debug pages, its login kept" "1 0 1" "$(grep -c 'tls="true" debugging="false"' $X) $(grep -c 'OldTLSVersions>true' $X) $(grep -c '<password>$2a$10$abc' $X)"
  eq "Syncthing: shared /etc and the short key are reported" "1 1" "$(has "the folder '/etc' is shared") $(has 'the API key is short')"
  eq "Nextcloud: also the file beside config.php" "1 1 640 640" "$(grep -c "'debug' => false" $N/config/config.php) $(grep -c "'loglevel' => 2" $N/config/log.config.php) $(/usr/bin/stat -c %a $N/config/config.php) $(/usr/bin/stat -c %a $N/config/log.config.php)"
  eq "Nextcloud: database as root, weak password, short secret, domains fine" "1 1 1 0" "$(has 'uses the database as root') $(has 'the database password') $(has "'secret' in") $(has 'trusted_domains has')"
  eq "SFTPGo: every binding, broken cipher, foreign plugin" "1 1 1 1" "$(grep -c '"min_tls_version": 12 }, { "port": 8443, "enable_https": true' $G) $(grep -c '"ciphers": \[\]' $G) $(has 'the plugin /opt/x/plugin is in no package') $(has 'port 8080 (httpd) is open to the network without HTTPS')"
  if [[ $sys == linux ]]; then eq "MinIO: metrics, own password and the rest kept" "0 1 1 640" "$(grep -c '^MINIO_PROM' $M) $(grep -c 'long-Truhe-55' $M) $(grep -c '^MINIO_SITE_NAME=qa' $M) $(/usr/bin/stat -c %a $M)"
  else eq "MinIO: metrics; the password moves out of rc.conf" '1 0 1 640' "$(grep -c '^minio_env="MINIO_SITE_NAME=qa"' $M) $(grep -c 'Truhe' $M) $(grep -c '^minio_root_password="long-Truhe-55"' /etc/rc.conf.d/minio) $(/usr/bin/stat -c %a /etc/rc.conf.d/minio)"; fi
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Truhe|cloud12')"

  # a proxy in front, metrics for the README's monitoring, a password for the web page
  xml 127.0.0.1:8384 | sed 's,<user>anna</user>,<user></user><insecureSkipHostcheck>true</insecureSkipHostcheck>,' >$X; apps_conf 'REQUIRED_SERVICES=(syncthing nginx minio)' 'MINIO_PUBLIC_METRICS="yes"'
  [[ $sys == linux ]] && echo 'MINIO_PROMETHEUS_AUTH_TYPE=public' >>$M; app_run --apply
  eq "behind a web server the host check is only reported; a local page without a login too" "1 1 1" "$(grep -c 'Hostcheck>true' $X) $(has 'a web server in front of the page may need it') $(has 'the web page has no login')"
  [[ $sys == linux ]] && eq "metrics kept" 1 "$(grep -c '^MINIO_PROM.*public' $M)"
  # the page is open to the network and a web server passes plain HTTP on to it
  mkdir -p $E/nginx; printf 'location / {\n  proxy_pass http://127.0.0.1:8384/;\n}\n' >$E/nginx/qa.conf; xml 0.0.0.0:8384 >$X; app_run --apply
  eq "a web server in front keeps its plain HTTP, reported" "1 1" "$(grep -c 'tls="false"' $X) $(has 'a web server here passes it on')"; rm -f $E/nginx/qa.conf
  if [[ $sys == freebsd ]]; then sed -i 's/^minio_env=.*/minio_env="MINIO_ROOT_PASSWORD=minioadmin"/' $M; app_run --apply; eq "MinIO: a password that wins over the settings is reported" "1 0" "$(has 'is in minio_env, which wins') $(cat "$OUT" "$LOG" | grep -c minioadmin)"; fi
  apps_conf 'SYNCTHING_FIX="no"' 'NEXTCLOUD_FIX="no"' 'SFTPGO_FIX="no"' 'MINIO_FIX="no"'; xml 0.0.0.0:8384 >$X; a=$(_state $X $G $M); app_run --apply; eq "switched off: only reports" "$a 1" "$(_state $X $G $M) $(has 'SYNCTHING_FIX=no')"
done
# a user's own instance (systemctl --user), beside a damaged file of somebody else
useradd -m qabob; mkdir -p /home/qabob/.config/syncthing "/run/user/$(id -u qaanna)"; xml 127.0.0.1:8384 | head -5 >/home/qabob/.config/syncthing/config.xml
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(syncthing)'; rm -f /lib/systemd/system/syncthing*.service; X=/home/qaanna/.config/syncthing/config.xml; xml 192.0.2.5:8384 >$X
_stand_in runuser "u=\$2; shift 3; echo \"as \$u: \${*:3}\" >>$SD/calls; [[ \$u == qaanna ]] || exit 1; exec \"\$@\""; touch "$SD/active/syncthing"
app_run --audit; eq "audit restarts nobody's instance" 0 "$(svc_calls | grep -c ' restart ')"
app_run --apply; eq "repaired although another file is damaged, that one is told, and the instance is restarted" "1 1 1" "$(grep -c 'tls="true"' $X) $(has '/home/qabob/.config/syncthing/config.xml has no readable part') $(svc_calls | grep -c '^as qaanna: systemctl --user restart syncthing.service')"
rm $X; app_run --apply; eq "only a damaged file: no word that all is well" "1 0" "$(has 'has no readable part') $(grep -c '\[OK\] Syncthing' "$OUT")"
apps_end
