#!/usr/bin/env bash
# README_SETTINGS together with the hardeners of programs on FreeBSD (lib/apps/bsd-*.sh): both know the key and want different values.
# The README's value is there after the first run and stays in the second, the hardener's other settings are made, nothing goes back and forth.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need stunnel stunnel4; apps_need openssl openssl; apps_need vsftpd vsftpd; id stunnel >/dev/null 2>&1 || useradd -r stunnel

# stunnel: an idle limit above what the hardener allows, and a log level it would lower
apps_env freebsd bsd-mail; D=/usr/local/etc/stunnel C=$D/stunnel.conf; rm -rf $D; mkdir -p $D /var/run/stunnel; chown stunnel /var/run/stunnel; printf 'stunnel_enable="YES"\n' >/etc/rc.conf
openssl req -x509 -newkey rsa:2048 -nodes -keyout $D/web.key -out $D/web.crt -days 30 -subj /CN=web.example.org >/dev/null 2>&1; chmod 644 $D/web.key
printf 'pid = /var/run/stunnel/stunnel.pid\ndebug = 7\n[web]\naccept = 8443\nconnect = 127.0.0.1:8088\ncert = %s/web.crt\nkey = %s/web.key\nsslVersionMin = TLSv1\nTIMEOUTidle = 99999\nTIMEOUTbusy = 900\n' $D $D >$C
apps_conf 'REQUIRED_SERVICES=(stunnel)' "README_SETTINGS=('stunnel | $C | [web]TIMEOUTidle | 86400' 'stunnel | $C | debug | info')"
svc stunnel; svc_hook stunnel "pkill -x stunnel; pkill -x stunnel4; sleep 1; stunnel $C || exit 1; sleep 1; pgrep -o -f 'stunnel4? $C' >\$PIDFILE"; "$FAKE/svc-do" restart stunnel
app_cycle $C $D/web.key
eq "stunnel: the README's values" "86400 info" "$(app_v TIMEOUTidle $C) $(app_v debug $C)"
eq "... and the hardener's" "TLSv1.2 300 stunnel" "$(app_v sslVersionMin $C) $(app_v TIMEOUTbusy $C) $(app_v setuid $C)"
eq "... it runs with them" stunnel "$(ps -o user:20= -p "$(cat "$SD/real/stunnel")" | tr -d ' ')"
apps_stop; pkill -x stunnel; pkill -x stunnel4

# vsftpd: more login tries than the hardener allows, a variable in rc.conf, and a mode
mkdir -p /usr/local/libexec; ln -sf "$(command -v vsftpd)" /usr/local/libexec/vsftpd   # where the port has it
apps_env freebsd bsd-net; C=/usr/local/etc/vsftpd.conf; printf 'vsftpd_enable="YES"\n' >/etc/rc.conf
printf 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nmax_login_fails=20\nls_recurse_enable=YES\nxferlog_enable=NO\n' >$C; chmod 666 $C
apps_conf 'REQUIRED_SERVICES=(vsftpd)' "README_SETTINGS=('vsftpd | $C | max_login_fails | 5' 'vsftpd | $C | mode 640' 'vsftpd | rc.conf | vsftpd_flags | $C')"
svc vsftpd; app_cycle $C /etc/rc.conf
eq "vsftpd: the README's values" "5 640 1" "$(app_v max_login_fails $C) $(/usr/bin/stat -c %a $C) $(grep -c "^vsftpd_flags=\"$C\"" /etc/rc.conf)"
eq "... and the hardener's" "NO YES" "$(app_v ls_recurse_enable $C) $(app_v xferlog_enable $C)"
apps_end
