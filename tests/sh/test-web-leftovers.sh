#!/usr/bin/env bash
# 70-media.sh: dumps, editor copies, site archives and .git folders in a web root go, also in a DocumentRoot elsewhere
# and behind a link; what a running site uses (.env, database, certificate, offered download, a dump its code reads) is
# only reported. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "web-leftovers: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nWEB_BACKUP_KEEP=(/var/www/html/archive/)\n' >>"$W/config.conf"
A=/var/www/app; H=/var/www/html; I=/srv/intranet; B=/home/qa1/site; L=/srv/realroot; D=/usr/share/doc/bash
# the README names two sites' folders outside /var/www: they stay web roots, and what lies in them is still judged
printf 'The intranet lives in %s and the club page in %s; both must stay online.\n' "$I" "$B" >"$W/readme.txt"; printf 'README_FILE=(%s)\n' "$W/readme.txt" >>"$W/config.conf"
STAY=($A/.env $A/database/app.sqlite $A/data.db $A/tls/site.pem $A/tls/site.key $A/public/client-setup.zip $A/database/migrations/001_users.sql
      $A/seed-data.sql $A/public/style.css.gz $H/archive/2025.sql $H/wp-config.php.txt $H/.env.local $H/id_rsa $H/notes.tar.gz $I/uploads/report.zip /srv/other/x.sql)
GO=($H/site-backup.sql.bak $H/dump.sql $H/index.php~ $H/config.php.save $H/config.php.bak1 $H/.config.php.swo $H/site.tar.bz2 $H/site-2025.tar $H/db/dump-1.sql
    $I/dump.sql $I/info.php $L/old.sql $B/public/backup.zip)
for f in "${STAY[@]}" "${GO[@]}" $A/public/style.css; do mkdir -p "$(dirname "$f")"; echo x >"$f"; done
echo '<?php $db->run(file_get_contents("../seed-data.sql")); ?>' >$A/public/index.php; echo '<?php phpinfo(); ?>' >$I/info.php
echo 'see dump.sql' >$H/readme.txt; mkdir -p $I/.git $H/shop/.git; echo ref >$I/.git/HEAD; echo ref >$H/shop/.git/HEAD
ln -sfn $L /var/www/link
mkdir -p /etc/apache2/sites-available /etc/apache2/sites-enabled $D
printf '<VirtualHost *:80>\n DocumentRoot "%s"\n Alias /docs /usr/share/doc\n</VirtualHost>\n<VirtualHost *:81>\n  DocumentRoot %s\n</VirtualHost>\n' $I $B/public >/etc/apache2/sites-available/qa.conf
ln -sf ../sites-available/qa.conf /etc/apache2/sites-enabled/qa.conf; echo x >$D/qa.sql
export CP_STATE_DIR="$W/state" CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR"
there() { [[ -e $1 ]] && echo yes || echo no; }
(cd "$W" && CP_TS=qa bash ./70-media.sh --audit >"$W/audit" 2>&1 </dev/null); eq "audit deletes nothing" "yes yes" "$(there $H/dump.sql) $(there $I/.git)"
(cd "$W" && CP_TS=qa bash ./70-media.sh --apply >"$W/out" 2>&1 </dev/null)
for f in "${STAY[@]}" $D/qa.sql; do eq "$f stays" yes "$(there "$f")"; done
for f in "${GO[@]}" $I/.git/HEAD $H/shop/.git/HEAD; do eq "$f goes, copy kept" "no yes" "$(there "$f") $(there "$CP_STATE_DIR/cp-backup/qa$f")"; done
for f in $A/.env $A/tls/site.key $A/seed-data.sql $H/archive/2025.sql $H/id_rsa; do eq "$f reported" 1 "$(grep -c "REPORT.*in a web root: $f " "$W/out")"; done
eq "a page served compressed is not reported" 0 "$(grep -c style.css "$W/out")"
# a WebDAV folder holds users' own files; a download area does not fill the report
V=/srv/qa-dav; mkdir -p $V $H/dl; echo x >$V/letter.old; echo x >$H/new.sql.bak; for i in {1..60}; do echo x >$H/dl/tool-$i.tar.gz; done
printf 'Alias /dav %s\n<Directory %s>\n  Dav On\n</Directory>\n' $V $V >>/etc/apache2/sites-available/qa.conf
(cd "$W" && CP_TS=qa2 bash ./70-media.sh --apply >"$W/out2" 2>&1 </dev/null)
eq "WebDAV file only reported, the document root is still cleaned" "yes 1 no" "$(there $V/letter.old) $(grep -c "REPORT.*$V/letter.old .*WebDAV" "$W/out2") $(there $H/new.sql.bak)"
eq "downloads stay, few lines, the rest in the log" "60 yes 60" "$(ls $H/dl | wc -l) $( (( $(grep -c 'REPORT.*/dl/tool-' "$W/out2") <= 25 )) && echo yes) $(grep -c '/dl/tool-' "$CP_STATE_DIR/cp-log-qa2.txt")"
# a folder only an Alias hands out is a download area; a dump a program has open stays
Q=/srv/qa-files; mkdir -p $Q/.git; echo x >$Q/tools-backup.zip; echo x >$H/open.sql; sleep 120 <$H/open.sql & sp=$!
printf 'Alias /files "%s"\n' $Q >>/etc/apache2/sites-available/qa.conf; sed -i '/Dav On/d' /etc/apache2/sites-available/qa.conf
(cd "$W" && CP_TS=qa3 bash ./70-media.sh --apply >"$W/out3" 2>&1 </dev/null)
eq "folder of an Alias only reported" "yes yes 1" "$(there $Q/tools-backup.zip) $(there $Q/.git) $(grep -c "REPORT.*$Q/tools-backup.zip .*Alias" "$W/out3")"
command -v fuser >/dev/null && eq "a dump a program has open stays" yes "$(there $H/open.sql)"
kill $sp 2>/dev/null; rm -rf $Q
(( fail )) && grep -E 'CHANGED|ERROR|line [0-9]' "$W/out" | cut -c1-200
rm -rf "$W" /srv/qa-dav /srv/intranet /srv/realroot /srv/other /home/qa1 /var/www/app /var/www/html /var/www/link /etc/apache2/sites-*/qa.conf $D/qa.sql
echo "web-leftovers: $pass passed, $fail failed"; (( fail == 0 ))
