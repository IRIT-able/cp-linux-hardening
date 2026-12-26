#!/usr/bin/env bash
# lib/apps/bsd-net.sh: Firebird and vsftpd as FreeBSD's ports lay them out, on the FreeBSD stand-ins with FreeBSD's own awk. The
# real servers (Debian's) run with the result: programs still reach their database, users still fetch their files.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=setup; printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d
apps_need original-awk original-awk   # the awk FreeBSD has
apps_need firebird firebird3.0-server firebird3.0-utils; apps_need vsftpd vsftpd; apps_need curl curl; getent group wheel >/dev/null || groupadd wheel
E=/usr/local/etc; act() { grep -vE '^[[:space:]]*(#|$)' "$1"; }; free() { echo "for i in 1 2 3 4 5 6 7 8; do ss -lnt | grep -q ':$1 ' || break; sleep 0.5; done;"; }
bsd_pkg() { _stand_in pkg 'echo /bin/true'; _stand_in awk 'exec original-awk "$@"'; }

# ---------- Firebird ----------
F=$E/firebird C=$E/firebird/firebird.conf; mv /etc/firebird/3.0 "$HW/fbstock"; ln -s $F /etc/firebird/3.0   # Debian's server reads the port's folder
mkdir -p /run/firebird3.0 /var/db/firebird /srv/db /opt/hidden /run/lock/firebird; chown firebird:firebird /run/firebird3.0 /var/db/firebird /srv/db /opt/hidden /run/lock/firebird; chmod 755 /var/db/firebird
. "$HW/fbstock/SYSDBA.password"; PW=$ISC_PASSWORD; unset ISC_USER ISC_PASSWORD
stock() { rm -rf $F; cp -r "$HW/fbstock" $F; rm -f $F/SYSDBA.password; sed -i '/^UdfAccess\|^RemoteBindAddress/d' $C; chmod 755 $F; chmod 644 $F/*; }   # what Debian adds to upstream's file, the port does not
fb_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(firebird)' "$@"; printf 'firebird_enable="YES"\n' >/etc/rc.conf; svc firebird
  svc_hook firebird "$(free 3050) su -s /bin/sh firebird -c '$(command -v firebird) >/dev/null 2>&1 & echo \$!' >\$PIDFILE; sleep 1.5; kill -0 \$(cat \$PIDFILE)"; }
sql() { echo "$3" | isql-fb -q -user SYSDBA -password "$1" "localhost:$2" 2>&1 | tr -s '[:space:]' ' '; }
stock; fb_env; "$FAKE/svc-do" restart firebird
mkdir -p /srv/shop; chown firebird:firebird /srv/shop
for d in /srv/db/till.fdb /opt/hidden/x.db /srv/shop/orders.dat; do echo "CREATE DATABASE 'localhost:$d' USER 'SYSDBA' PASSWORD '$PW'; CREATE TABLE T (A INT); COMMIT; INSERT INTO T VALUES (77); COMMIT;" | isql-fb -q >/dev/null 2>&1; done; chmod 640 /srv/db/till.fdb; chown nobody:firebird /opt/hidden/x.db; echo text >/srv/db/notes.gdb; cp -p /srv/shop/orders.dat /var/db/firebird/security3.fdb.sample
app_cycle $C $F/databases.conf /etc/rc.conf
eq "Firebird: sample: only the folder of the databases is new" "DatabaseAccess = Restrict /srv/db;/srv/shop" "$(diff "$HW/fbstock/firebird.conf" $C | sed -n 's/^> //p')"; eq "Firebird: sample: databases.conf stays" "" "$(diff "$HW/fbstock/databases.conf" $F/databases.conf)"
eq "Firebird: a database with another ending still opens" 1 "$(sql "$PW" /srv/shop/orders.dat 'SELECT A FROM T;' | grep -c 77)"; rm -f /srv/shop/orders.dat
eq "Firebird: the shop's database opens, another file does not" "1 0" "$(sql "$PW" /srv/db/till.fdb 'SELECT A FROM T;' | grep -c 77) $(sql "$PW" /opt/hidden/x.db 'SELECT A FROM T;' | grep -c 77)"; apps_stop

fb_env 'FIREBIRD_SYSDBA_PASSWORD="Truhe-Wolke-8812"'; stock
printf 'AuthServer = Legacy_Auth, Srp\nWireCrypt = Disabled\nUdfAccess = Full\nExternalFileAccess = Full\nRedirection = 1\nDatabaseAccess = Full\n' >>$C; sed -i 's/RemoteAccess = false/RemoteAccess = true/' $F/databases.conf
printf 'shop = /opt/hidden/x.db\n' >>$F/databases.conf; chmod 666 $C $F/databases.conf; chmod 777 $F /var/db/firebird; chmod 666 /srv/db/till.fdb; "$FAKE/svc-do" restart firebird
ISC_USER=SYSDBA ISC_PASSWORD=$PW fbsvcmgr localhost:service_mgr action_modify_user dbname security.db sec_username SYSDBA sec_password masterkey
app_cycle $C $F/databases.conf /srv/db/till.fdb
eq "Firebird: settings" "Srp|Enabled|None|None|false|Restrict /srv/db;/opt/hidden" "$(for k in AuthServer WireCrypt UdfAccess ExternalFileAccess Redirection DatabaseAccess; do sed -nE "s/^$k = //p" $C | tail -1; done | paste -sd'|')"
eq "Firebird: the list of users is not for the network" "RemoteAccess = false" "$(act $F/databases.conf | grep Remote | tr -d '\t')"
eq "Firebird: modes" "644 644 755 755 660" "$(for f in $C $F/databases.conf $F /var/db/firebird /srv/db/till.fdb; do mode $f | cut -d' ' -f1; done | paste -sd' ')"
eq "Firebird: SYSDBA has the README's password, and it is not in the output" "0 1 0" "$(sql masterkey /srv/db/till.fdb 'SELECT A FROM T;' | grep -c 77) $(sql Truhe-Wolke-8812 /srv/db/till.fdb 'SELECT A FROM T;' | grep -c 77) $(cat "$OUT" "$LOG" | grep -c Truhe)"
eq "Firebird: what cuts off old clients is named" 1 "$(has 'Firebird 2.5 client')"
fb_env; "$FAKE/svc-do" restart firebird; ISC_USER=SYSDBA ISC_PASSWORD=Truhe-Wolke-8812 fbsvcmgr localhost:service_mgr action_modify_user dbname security.db sec_username SYSDBA sec_password masterkey; app_cycle $C
eq "Firebird: no new password given: only named" "1 1" "$(has 'the password every Firebird begins with') $(sql masterkey /srv/db/till.fdb 'SELECT A FROM T;' | grep -c 77)"
fb_env 'FIREBIRD_DB_DIRS="/srv/db"'; app_run --apply; eq "Firebird: FIREBIRD_DB_DIRS takes the place of an older list" "Restrict /srv/db" "$(sed -nE 's/^DatabaseAccess = //p' $C | tail -1)"; apps_stop

# Firebird counts the first line of a key, in any case
fb_env; stock; printf 'databaseaccess = Full   # all\nauthserver = Srp Legacy_Auth\nWIRECRYPT = "Disabled"\nDatabaseAccess = Restrict /srv/none\n' >>$C; "$FAKE/svc-do" restart firebird; app_cycle $C
eq "Firebird: other ways to write it" "AuthServer = Srp|DatabaseAccess = Restrict /srv/db|WireCrypt = Enabled" "$(act $C | grep -iE '^(databaseaccess|authserver|wirecrypt)' | sort | paste -sd'|')"
# only a server that began with this file counts: the old one may take a moment to end
rm -f "$SD/active/firebird"; for i in {1..20}; do pkill -x firebird || break; sleep 0.5; done; "$FAKE/svc-do" start firebird; eq "Firebird: ... and it is in effect" "1 0" "$(sql masterkey /srv/db/till.fdb 'SELECT A FROM T;' | grep -c 77) $(sql masterkey /opt/hidden/x.db 'SELECT A FROM T;' | grep -c 77)"; apps_stop

# ---------- vsftpd ----------
V=$E/vsftpd.conf; mkdir -p /usr/local/libexec /usr/local/share/vsftpd/empty /srv/drop /var/ftp $E/vsftpd-users; cp "$(command -v vsftpd)" /usr/local/libexec/vsftpd; NEW=$(grep -aq ssl_tlsv12 /usr/local/libexec/vsftpd && echo 1 || echo 0)
useradd -m -s /bin/bash alice; echo 'alice:Moor-Kahn-551' | chpasswd; echo mine >/home/alice/list.txt; chown alice /home/alice/list.txt
openssl req -x509 -newkey rsa:2048 -nodes -keyout $E/ftp.key -out $E/ftp.crt -days 9 -subj /CN=example.org 2>/dev/null
vs_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(vsftpd)' "$@"; printf 'vsftpd_enable="YES"\n' >/etc/rc.conf; svc vsftpd 21; svc_hook vsftpd "$(free 21) sed 's/^background=YES/background=NO/' $V >$HW/v.conf; /usr/local/libexec/vsftpd $HW/v.conf & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
# the port's sample: upstream's file, the port's chroot.conf and listen.conf, and what freebsd/110-apps-desktop.sh makes of it first
base() { printf '# Example config file\nanonymous_enable=NO\nlocal_enable=YES\n#write_enable=YES\n#local_umask=022\n#anon_upload_enable=YES\ndirmessage_enable=YES\nxferlog_enable=YES\nconnect_from_port_20=YES\n#ftpd_banner=Welcome to blah FTP service.\n#ls_recurse_enable=YES\nlisten=YES\nbackground=YES\nsecure_chroot_dir=/usr/local/share/vsftpd/empty\nchroot_local_user=YES\nallow_writeable_chroot=YES\npam_service_name=vsftpd\n' >$V; chmod 644 $V; }
fetch() { curl -s -m 8 --user alice:Moor-Kahn-551 "$@" ftp://127.0.0.1/list.txt; }
vs_env; base; cp $V "$HW/before"; "$FAKE/svc-do" restart vsftpd; app_cycle $V
eq "vsftpd: sample: only the greeting is new" "ftpd_banner=FTP server ready." "$(diff "$HW/before" $V | sed -n 's/^> //p')"; eq "vsftpd: alice gets her file" mine "$(fetch)"; eq "vsftpd: clear text is named" 1 "$(has 'cross the network readable for all')"

vs_env 'VSFTPD_USER_ROOTS=("drop=/srv/drop")'; base; sed -i '/^xferlog_enable/d' $V
printf 'local_umask=000\nanon_umask=0\nport_promiscuous=YES\npasv_promiscuous=1\nls_recurse_enable=TRUE\nmax_login_fails=0\ndelay_failed_login=0\nidle_session_timeout=0\nmax_per_ip=0\nftpd_banner=vsFTPd 3.0.5 on till\nxferlog_file=/dev/null\nssl_enable=YES\nssl_sslv3=YES\nssl_ciphers=ALL:eNULL\nforce_local_logins_ssl=NO\nforce_local_data_ssl=NO\nrsa_cert_file=%s\nrsa_private_key_file=%s\nuser_config_dir=%s\n' $E/ftp.crt $E/ftp.key $E/vsftpd-users >>$V
(( NEW )) && printf 'ssl_tlsv1=YES\nssl_tlsv11=YES\nssl_tlsv12=NO\n' >>$V || printf 'ssl_tlsv1=YES\n' >>$V
chmod 666 $V; chmod 644 $E/ftp.key; printf 'local_root=/\n' >$E/vsftpd-users/drop; printf 'local_root=/etc\n' >$E/vsftpd-users/bob; chmod 666 $E/vsftpd-users/*; chmod 777 $E/vsftpd-users /usr/local/share/vsftpd/empty
"$FAKE/svc-do" restart vsftpd; app_cycle $V $E/vsftpd-users/drop $E/vsftpd-users/bob $E/ftp.key
eq "vsftpd: settings" "022 022 NO NO NO 3 1 300 50 YES NO" "$(for k in local_umask anon_umask port_promiscuous pasv_promiscuous ls_recurse_enable max_login_fails delay_failed_login idle_session_timeout max_per_ip xferlog_enable ssl_sslv3; do app_v $k $V; done | paste -sd' ')"
eq "vsftpd: no version, a record, no weak ciphers" "FTP server ready. 0 0" "$(sed -n 's/^ftpd_banner=//p' $V) $(act $V | grep -c '^xferlog_file') $(act $V | grep -c '^ssl_ciphers')"
eq "vsftpd: TLS versions" "$( (( NEW )) && echo "NO NO YES" || echo "YES")" "$(for k in ssl_tlsv1 ssl_tlsv11 ssl_tlsv12; do app_v $k $V; done | paste -sd' ' | sed 's/ *$//')"
eq "vsftpd: folders of single accounts" "/srv/drop /etc 1" "$(app_v local_root $E/vsftpd-users/drop) $(app_v local_root $E/vsftpd-users/bob) $(has "gives bob the folder /etc")"
eq "vsftpd: modes" "644 644 755 755 640" "$(for f in $V $E/vsftpd-users/drop $E/vsftpd-users /usr/local/share/vsftpd/empty $E/ftp.key; do mode $f | cut -d' ' -f1; done | paste -sd' ')"
eq "vsftpd: the real one: alice gets her file, with and without TLS" "mine mine" "$(fetch) $(fetch --ssl-reqd -k)"
eq "vsftpd: its greeting" "220 FTP server ready." "$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/21; read -t 3 -r l <&3; echo "$l"' | tr -d '\r')"
eq "vsftpd: clear-text log-ins are named" 1 "$(has 'force_local_logins_ssl=NO')"
# the key in the certificate's file, visitors and the part without rights as root, an umask of a single account
vs_env; base; cat $E/ftp.key $E/ftp.crt >$E/ftp.pem; chmod 644 $E/ftp.pem; id ftp >/dev/null 2>&1 || useradd -r ftp; sed -i 's/^anonymous_enable=NO/anonymous_enable=YES/' $V
printf 'ssl_enable=YES\nrsa_cert_file=%s\nnopriv_user=root\nftp_username=root\nuser_config_dir=%s\n' $E/ftp.pem $E/vsftpd-users >>$V; printf 'local_umask=0\n' >$E/vsftpd-users/alice; printf 'vsftpd_flags="-owrite_enable=YES"\n' >>/etc/rc.conf; "$FAKE/svc-do" restart vsftpd; app_cycle $V $E/ftp.pem $E/vsftpd-users/alice
eq "vsftpd: nobody works as root, the key is closed" "nobody ftp 640 022 1" "$(app_v nopriv_user $V) $(app_v ftp_username $V) $(mode $E/ftp.pem | cut -d' ' -f1) $(app_v local_umask $E/vsftpd-users/alice) $(has 'vsftpd_flags in rc.conf')"; eq "vsftpd: alice still gets her file" mine "$(fetch --ssl-reqd -k)"
for l in 'local_umask = 022' 'chroot_locl_user=YES' 'write_enable=on'; do vs_env; base; printf '%s\nls_recurse_enable=YES\n' "$l" >>$V; a=$(_state $V); app_run --apply; eq "vsftpd: broken before ($l): no restart" "$a 1 " "$(_state $V) $(has 'already fails with the settings as they are') $(svc_calls)"; done
vs_env 'VSFTPD_HARDEN="no"'; base; printf 'local_umask=000\n' >>$V; app_run --apply; eq "vsftpd: VSFTPD_HARDEN=no only names it" "000 1" "$(app_v local_umask $V) $(has '(VSFTPD_HARDEN=no)')"; apps_stop
apps_end
