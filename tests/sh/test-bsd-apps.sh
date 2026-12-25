#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh from start to end on a stand-in FreeBSD (a throwaway container whose stat, service, pkg ...
# behave like FreeBSD's for the calls the module makes): every file a server reads is judged, an app keeps read access to
# its settings, and a failed change goes back to the file as it was just before it. It proves the logic, not FreeBSD.
# Runs as root in a container (tests/run-tests.sh): it writes under /etc, /usr/local and /root.
if (( EUID != 0 )); then echo "bsd-apps: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-apps: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/r"; F=$W/fake; mkdir -p "$F" "$W/svc"; L=/usr/local/etc
for u in me anna myapp otherapp; do useradd -m -s /bin/bash $u 2>/dev/null; done; getent group wheel >/dev/null || groupadd wheel
C=$W/r/freebsd/config.conf
grep -v '^CURRENT_USER=\|^FORENSICS_DONE=' "$REPO/freebsd/config.conf.example" >"$C"
printf 'CURRENT_USER="me"\nFORENSICS_DONE="yes"\nREQUIRED_SERVICES=(sshd nginx apache24 vsftpd samba mysql)\nAUTHORIZED_ADMINS=(me)\nAUTHORIZED_USERS=(anna)\nAPP_CONF_FILES=(%s/myapp/app.conf %s/lonely.conf %s/closed.conf "/srv/my site/link.conf")\n' $L $L $L >>"$C"
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"$F/$1"; chmod 755 "$F/$1"; }
sh_ uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
sh_ freebsd-version 'echo 15.0-RELEASE'
sh_ stat 'case $1 in -f) f=$2; shift 2 ;; *) exit 1 ;; esac
[[ -e $1 || -L $1 ]] || exit 1
g=$(/usr/bin/stat -c %G "$1"); [[ $g == root ]] && g=wheel
f=${f//%Lp/$(/usr/bin/stat -c %a "$1")}; f=${f//%Su/$(/usr/bin/stat -c %U "$1")}; f=${f//%Sg/$g}; f=${f//%Sf/-}; f=${f//%m/$(/usr/bin/stat -c %Y "$1")}; echo "$f"'
sh_ sysrc 'f=/etc/rc.conf; while [[ $1 == -* ]]; do case $1 in -f) f=$2; shift ;; esac; shift; done
if [[ $1 == *=* ]]; then k=${1%%=*}; grep -v "^$k=" "$f" >"$f.t"; echo "$k=\"${1#*=}\"" >>"$f.t"; cat "$f.t" >"$f"; rm -f "$f.t"; else sed -n "s/^$1=\"\(.*\)\"/\1/p" "$f"; fi'
# a service whose settings hold the word BROKEN does not come back; "service.log" says what was asked
sh_ service "S=$W/svc; echo \"\$*\" >>$W/service.log"'; [[ $1 == -* ]] && exit 0
case $2 in onestatus) [[ -e $S/$1 ]] ;; rcvar) echo "$1_enable=\"\"" ;; restart|start|reload|graceful) rm -f "$S/$1"; [[ $1 == vsftpd ]] && [[ -e '"$W/refuse"' ]] && grep -q "^anonymous_enable=NO" '"$L"'/vsftpd.conf && exit 1; touch "$S/$1" ;; esac'
sh_ pkg 'case $1 in query) [[ $3 == %Fp ]] && printf "%s\n" /bin/sh /usr/bin/sh /bin/dash /usr/bin/dash /bin/freebsd-version ;; info) exit 1 ;; esac; exit 0'
sh_ nginx "[[ ! -e $W/ngbad ]]"
for c in chflags cap_mkdb jls testparm apachectl pgrep; do sh_ $c 'exit 0'; done; sh_ fetch 'exit 1'
cp "$F"/* /sbin/          # the library puts /sbin first in PATH
run() { (cd "$W/r/freebsd" && CP_TS=${TS:-$RANDOM$RANDOM} PKG_WAIT=0 CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 100 bash ./110-apps-desktop.sh "$1" </dev/null) >"$W/$2" 2>&1; }
state() { find $L /etc/rc.conf /etc/ttys /etc/gettytab -type f -exec md5sum {} + 2>/dev/null | sort; find $L -type f -exec /usr/bin/stat -c '%n %a %U %G' {} + | sort; }

mkdir -p $L/{lightdm,sddm.conf.d,gdm,snmp,apache24/extra,apache24/Includes,apache24/sites,nginx/conf.d,php,mysql/conf.d,myapp,rc.d,smb} /usr/local/libexec /etc/rc.d
for s in nginx apache24 vsftpd samba_server mysql-server; do printf '#!/bin/sh\n' >$L/rc.d/$s; chmod 755 $L/rc.d/$s; touch "$W/svc/$s"; done
printf 'sddm_enable="YES"\nmysql_args="--skip-grant-tables --local-infile=0 --max-connections=50"\n' >/etc/rc.conf
printf 'default:\\\n\t:lc:\nP|Pc|Pc console:\\\n\t:ht:np:al=root:\nkiosk|kiosk login:al=me:tc=default:\nal.Pc:\\\n\t:al=root:tc=Pc:\n' >/etc/gettytab
printf 'ttyv0\t"/usr/libexec/getty Pc"\txterm\tonifexists secure\nttyv1\t"/usr/libexec/getty kiosk"\txterm\ton secure\nttyv2\t"/usr/libexec/getty al.Pc"\txterm\ton secure\n' >/etc/ttys
printf '[Seat:*]\nautologin-user=me\nallow-guest=false\n[Seat:seat0]\nautologin-user=anna\nallow-guest=true\n' >$L/lightdm/lightdm.conf
printf '[Theme]\nUser=x\n[Autologin]\nUser=anna\nSession=x\n' >$L/sddm.conf; printf '[Autologin]\nUser=me\n' >$L/sddm.conf.d/a.conf; printf '[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=anna\n' >$L/gdm/custom.conf
printf '#!/bin/sh\n:\n' >/usr/local/libexec/x; chmod 755 /usr/local/libexec/x
printf 'RWCOMMUNITY private\nauthcommunity read,write secret 10.0.0.0/8\nrocommunity ok\nextend upd /bin/sh /usr/local/libexec/x\nextend up /bin/sh -c uptime\naccess g "" any noauth exact all all none\n' >$L/snmp/snmpd.conf; chmod 600 $L/snmp/snmpd.conf
printf 'ServerRoot "/usr/local"\nInclude etc/apache24/extra/httpd-default.conf\nIncludeOptional etc/apache24/Includes/*.conf\nIncludeOptional etc/apache24/sites/*.conf\n' >$L/apache24/httpd.conf
printf 'ServerTokens Prod\nServerSignature Off\n' >$L/apache24/extra/httpd-default.conf; printf 'ServerTokens Full\nTraceEnable On\n' >$L/apache24/Includes/zz.conf; printf '<VirtualHost *:80>\n  ServerSignature On\n</VirtualHost>\n' >$L/apache24/sites/a.conf; printf 'ServerTokens Full\n' >$L/apache24/sites/a.conf.off
printf 'events { }\nhttp\n{\n  include mime.types; include conf.d/*.conf;\n}\n' >$L/nginx/nginx.conf; printf 'server {\n  listen 80;\n  server_tokens on;\n}\n' >$L/nginx/conf.d/site.conf
printf 'expose_php = Off\ndisplay_errors = Off\nallow_url_include = Off\ncgi.fix_pathinfo = 0\nsession.cookie_httponly = 1\n' >$L/php.ini; printf 'extension=zip\n;display_errors = On\nexpose_php = On\nallow_url_include = On\n' >$L/php/99-local.ini
printf 'local_enable=TRUE\nanon_upload_enable=1\nchroot_list_enable=YES\nchroot_list_file=/usr/local/etc/vsftpd.chroot_list\nwrite_enable=YES\n' >$L/vsftpd.conf
printf '[global]\n   Server Min Protocol = SMB2\n   min protocol = NT1\n   guest ok = 1\n   include = /usr/local/etc/smb/more.conf\n   # restrict anonymous = 0\n[docs]\n   path = /srv/docs\n   guestok = Yes\n' >$L/smb4.conf; printf '[pub3]\npath = /srv/pub\npublic = on\n' >$L/smb/more.conf
printf '[client]\nport = 3306\n[mysqld]\nskip_grant_tables\n[mariadb-10.11]\nloose-local-infile = ON\n!includedir /usr/local/etc/mysql/conf.d\n' >$L/mysql/my.cnf; printf '[server]\nlocal_infile=1\nbind_address = 127.0.0.1\n' >$L/mysql/conf.d/z.cnf
for f in $L/myapp/app.conf $L/lonely.conf $L/closed.conf; do printf 'debug = true\n' >$f; chmod 644 $f; done; chmod 600 $L/closed.conf
printf '#!/bin/sh\n: ${myapp_user:="myapp"}\n' >$L/rc.d/myapp
mkdir -p "/srv/my site/real"; printf 'debug = true\n' >"/srv/my site/real/app.conf"; chmod 666 "/srv/my site/real/app.conf"; ln -s real/app.conf "/srv/my site/link.conf"

s=$(state); run --audit a; eq "audit changes nothing" "" "$(diff <(echo "$s") <(state))"
TS=one; run --apply b
eq "no shell error" "" "$(grep -hE '\.sh: line [0-9]+: ' "$W/a" "$W/b" /root/cp-log-one.txt | head -3)"; eq "no failed step" "" "$(grep ERROR "$W/b")"
eq "Pc logs nobody in; the own console and the stock al.Pc entry stay" "1 1 1" "$(grep -c '^ttyv0.*getty Pc"' /etc/ttys) $(grep -c '^ttyv1.*getty kiosk"' /etc/ttys) $(grep -c 'al=root:tc=Pc' /etc/gettytab)"
eq "Pc entry" 0 "$(sed -n '/^P|Pc/,/^kiosk/p' /etc/gettytab | grep -c 'al=root')"; eq "al.Pc no longer used" 1 "$(grep -c '^ttyv2.*getty Pc"' /etc/ttys)"
eq "LightDM: own auto-login stays, another seat's goes" "1 0" "$(grep -c '^autologin-user=me' $L/lightdm/lightdm.conf) $(grep -c '^autologin-user=anna' $L/lightdm/lightdm.conf)"; eq "LightDM: guest off for every seat" "0 2" "$(grep -c '^allow-guest=true' $L/lightdm/lightdm.conf) $(grep -c '^allow-guest=false' $L/lightdm/lightdm.conf)"
eq "SDDM and GDM" "User=x User=me 0" "$(grep '^User' $L/sddm.conf) $(grep '^User' $L/sddm.conf.d/a.conf) $(grep -c '^AutomaticLogin=' $L/gdm/custom.conf)"
eq "snmpd: read only" "roCOMMUNITY private|authcommunity read secret 10.0.0.0/8|rocommunity ok|extend up /bin/sh -c uptime|" "$(grep -E '^(ro|RW|auth|extend)' $L/snmp/snmpd.conf | tr '\n' '|')"; eq "snmpd: write view reported" 1 "$(grep -c 'REPORT.*this group may write' "$W/b")"
eq "Apache: every included file, nothing else" "Prod Off Off Full" "$(awk '{printf "%s ", $2}' <(grep ServerTokens $L/apache24/Includes/zz.conf) <(grep TraceEnable $L/apache24/Includes/zz.conf) <(grep ServerSig $L/apache24/sites/a.conf))$(awk '{print $2}' $L/apache24/sites/a.conf.off)"
eq "nginx: the server block and the http block" "1 0" "$(grep -A1 -x '{' $L/nginx/nginx.conf | grep -c 'server_tokens off;') $(grep -c 'server_tokens on' $L/nginx/conf.d/site.conf)"
eq "PHP: the scanned file, only what it sets" "extension=zip|;display_errors = On|expose_php = Off|allow_url_include = Off|" "$(tr '\n' '|' <$L/php/99-local.ini)"
eq "vsftpd" "anon_upload_enable=NO|anonymous_enable=NO|chroot_list_enable=NO|chroot_local_user=YES|local_enable=TRUE|" "$(grep -E '^(anon|chroot_l.*_(enable|user)|local_en)' $L/vsftpd.conf | sort | tr '\n' '|')"
eq "Samba: main file and include" "0 0" "$(grep -ciE 'NT1|guest ?ok = (1|yes)' $L/smb4.conf) $(grep -c 'public' $L/smb/more.conf)"; eq "Samba: shares stay" 2 "$(grep -c '^   path\|^path' $L/smb4.conf $L/smb/more.conf | awk -F: '{s+=$2} END {print s}')"
eq "Samba: a new setting stands before the include, whose last section would take it" "   restrict anonymous = 2" "$(sed -n 2p $L/smb4.conf)"
eq "linked app settings: the file itself, with its own mode" "644 debug = false" "$(/usr/bin/stat -c %a "/srv/my site/real/app.conf") $(cat "/srv/my site/link.conf")"
eq "MySQL: every group and file" "0 0 0" "$(grep -c '^skip_grant' $L/mysql/my.cnf) $(grep -c 'infile *= *ON' $L/mysql/my.cnf) $(grep -c 'infile *= *1' $L/mysql/conf.d/z.cnf)"; eq "MySQL: client part and address stay" "1 1" "$(grep -c '^port = 3306' $L/mysql/my.cnf) $(grep -c '^bind_address = 127' $L/mysql/conf.d/z.cnf)"
eq "MySQL: rc.conf options" 'mysql_args="--local-infile=0 --max-connections=50"' "$(grep '^mysql_args' /etc/rc.conf)"
eq "app settings: mode and group" "640 myapp" "$(/usr/bin/stat -c '%a %G' $L/myapp/app.conf)"; eq "the app reads them, others do not" "debug = false " "$(su myapp -c "cat $L/myapp/app.conf") $(su otherapp -c "cat $L/myapp/app.conf" 2>/dev/null)"
eq "a copy is in the backup folder" "debug = true" "$(cat /root/cp-backup/one$L/myapp/app.conf)"; eq "an app that is not known keeps its access, and is reported" "644 1" "$(/usr/bin/stat -c %a $L/lonely.conf) $(grep -c 'REPORT.*lonely.conf can be read' "$W/b")"; eq "a closed file stays closed" "600 debug = false" "$(/usr/bin/stat -c %a $L/closed.conf) $(cat $L/closed.conf)"
s=$(state); run --apply c; eq "the second run changes no file" "" "$(diff <(echo "$s") <(state))"; eq "and says so" "" "$(grep '\[CHANGED\]' "$W/c" | cut -c1-200)"

# ---------- a failed change in the same session: back to the file as it was just before, service running ----------
printf 'http {\n  server_tokens off;\n  server { listen 8080; server_tokens on; }\n}\n' >$L/nginx/nginx.conf; touch "$W/ngbad"
printf 'local_enable=YES\nanonymous_enable=YES\nchroot_local_user=YES\nchroot_list_enable=YES\n# by hand\n' >$L/vsftpd.conf; touch "$W/refuse"
run --apply d
eq "nginx: the block added by hand is still there" 1 "$(grep -c 'listen 8080' $L/nginx/nginx.conf)"; eq "vsftpd: its file is back" "1 1" "$(grep -c '^anonymous_enable=YES' $L/vsftpd.conf) $(grep -c 'by hand' $L/vsftpd.conf)"
eq "vsftpd runs again" yes "$([[ -e $W/svc/vsftpd ]] && echo yes)"; eq "an existing list of users who are not locked in is reported" 1 "$(grep -c 'REPORT.*are not locked into their home' "$W/d")"
printf 'anonymous_enable=YES\n' >$L/vsftpd.conf; run --apply e; eq "vsftpd: anonymous as the only way in is reported" "1 1" "$(grep -c '^anonymous_enable=YES' $L/vsftpd.conf) $(grep -c 'REPORT.*the only way in' "$W/e")"
(( fail )) && [[ -n ${SHOW:-} ]] && { grep -hE 'CHANGED|ERROR|FAILED' "$W"/[a-e] | cut -c1-220; tail -40 /root/cp-log-one.txt; }
echo "bsd-apps: $pass passed, $fail failed"; (( fail == 0 ))
