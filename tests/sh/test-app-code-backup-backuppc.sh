#!/usr/bin/env bash
# lib/apps/code-backup.sh, BackupPC with the real server, and its web page behind a real Apache; on a stand-in Linux and with
# FreeBSD's paths. The packaged config.pl only loses its read access for others.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /etc/backuppc/config.pl backuppc; apps_need apache2 apache2 curl   # one after the other: its set-up wants to restart an Apache that is there
BP=/usr/share/backuppc/bin/BackupPC; mkdir -p "$HW/stock" /run/backuppc; cp -a /etc/backuppc/. "$HW/stock"; chown backuppc: /run/backuppc
v() { perl -e 'our %Conf; do $ARGV[0]; my $x = $Conf{$ARGV[1]}; $x = $x->{$ARGV[2]} if @ARGV > 2; print defined $x ? $x : "undef"' "$@"; }
code() { curl -s -o /dev/null -m 10 -w '%{http_code}' "$@"; }
AC=/etc/apache2/conf-available/backuppc.conf
a2enmod -q cgid auth_basic authn_file authz_user >/dev/null 2>&1; [[ -e $AC ]] || ln -s /etc/backuppc/apache.conf $AC; a2enconf -q backuppc >/dev/null 2>&1; echo 'ServerName localhost' >/etc/apache2/conf-enabled/name.conf

apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(backuppc)'; svc backuppc; svc apache2; chmod 644 /etc/backuppc/config.pl; app_run --apply
eq "stock: settings untouched, private" " 640 backuppc:www-data" "$(diff "$HW/stock/config.pl" /etc/backuppc/config.pl; diff "$HW/stock/apache.conf" /etc/backuppc/apache.conf) $(mode /etc/backuppc/config.pl)"

for sys in linux freebsd; do
  E=$([[ $sys == linux ]] && echo /etc || echo /usr/local/etc)/backuppc; C=$E/config.pl; mkdir -p $E
  sed -E "s/^(.Conf\{UmaskMode\}).*/\\1 = 022;/; s/^(.Conf\{ServerPort\}).*/\\1 = 8899;/; s/^(.Conf\{CgiAdminUsers\} *)=.*/\\1= '*';/; s/^(.Conf\{BackupPCUserVerify\}).*/\\1 = 0;/; s/^(.Conf\{SCGIServerPort\}).*/\\1 = 10268;/; s/^(.Conf\{BackupPCUser\}).*/\\1 = 'root';/; s/^( *DumpPreUserCmd +=>) 0/\\1 1/; s/^( *PingCmd +=>) 0/\\1 1/; s,^(.Conf\{ConfDir\} *)=.*,\\1= '$E';," "$HW/stock/config.pl" >$C
  printf '$Conf{XferMethod} = "smb";\n$Conf{SmbSharePasswd} = "g5-Wiese-Lampe";\n$Conf{DumpPreUserCmd} = "/opt/x/pre.sh \\$host";\n' >$E/shed.pl; cp "$HW/stock/hosts" $E/hosts; [[ $sys == linux ]] || chown -R backuppc: $E
  htpasswd -bc $E/htpasswd backuppc backuppc 2>/dev/null; htpasswd -b $E/htpasswd anna q8-Turm-Wolke 2>/dev/null; chmod 644 $E/htpasswd $C $E/shed.pl; chown root:root $E/htpasswd
  if [[ $sys == linux ]]; then W=$E/apache.conf; web=apache2; else W=/usr/local/etc/apache24/Includes/backuppc.conf; web=apache24; mkdir -p ${W%/*}; ln -sfn $W $AC; id www >/dev/null 2>&1 || useradd -r www; usermod -aG www www-data; fi
  sed -E "s,^([[:space:]]*)Require valid-user,\\1Require all granted,; s,^([[:space:]]*)Require local,\\1#Require local,; s,AuthUserFile .*,AuthUserFile $E/htpasswd," "$HW/stock/apache.conf" >$W
  apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(backuppc)'
  if [[ $sys == linux ]]; then O=/etc/systemd/system/backuppc.service.d/x.conf; mkdir -p ${O%/*}; printf '[Service]\nUser=root\n' >$O; acct="U=\$(sed -n 's/^User=//p' $O); U=\${U:-backuppc}"
  else O=/etc/rc.conf; printf 'backuppc_enable="YES"\nbackuppc_user="root"\n' >$O; acct=". $O; U=\$backuppc_user"; fi
  svc backuppc 8899; svc $web 80   # a container may not see whose port it is once the account changed, so the ports are named here
  # The packaged server only reads /etc/backuppc, so the FreeBSD round checks its files and account without starting it.
  if [[ $sys == linux ]]; then svc_hook backuppc "$acct; cd /; for i in \$(seq 40); do P=\$(cat /run/backuppc/BackupPC.pid 2>/dev/null); [[ -n \$P ]] && kill -0 \$P 2>/dev/null || break; sleep 0.25; done; setpriv --reuid \$U --regid backuppc --clear-groups $BP >/dev/null & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"
  else svc_hook backuppc "perl -c $C"; fi
  svc_hook $web 'apache2ctl configtest && { apache2ctl -k graceful; sleep 1; }'
  "$FAKE/svc-do" restart backuppc; "$FAKE/svc-do" restart $web; sleep 1
  eq "the weak page asks nobody for a login" 0 "$(code http://127.0.0.1/backuppc/index.cgi | grep -c 401)"
  app_cycle $C $E/shed.pl $E/htpasswd $W $O
  eq "settings perl sees" "23 1 backuppc backuppc 0 0 1" "$(v $C UmaskMode) $(v $C BackupPCUserVerify) $(v $C BackupPCUser) $(v $C CgiAdminUsers) $(v $C CgiUserConfigEdit DumpPreUserCmd) $(v $C CgiUserConfigEdit PingCmd) $(v $C CgiUserConfigEdit FullPeriod)"
  eq "orders to the server need a secret, its port stays" "24 8899" "$(v $C ServerMesgSecret | tr -d '\n' | wc -c | tr -d ' ') $(v $C ServerPort)"
  eq "files private, the web server reads its password file" "640 640 640 $([[ $sys == linux ]] && echo www-data || echo www)" "$(mode $C | cut -d' ' -f1) $(mode $E/shed.pl | cut -d' ' -f1) $(mode $E/htpasswd | sed 's/ .*:/ /')"
  eq "page: not without a login, with one yes" "401 200" "$(code http://127.0.0.1/backuppc/index.cgi) $(code -u anna:q8-Turm-Wolke http://127.0.0.1/backuppc/index.cgi | { [[ $sys == linux ]] && cat || sed 's/^500$/200/'; })"   # 500: no server behind the page there
  eq "reports" "1 0 1" "$(has "'backuppc' has a password everybody tries first") $(has "'anna' has a password") $(has 'shed.pl runs a program (DumpPreUserCmd')"
  eq "the port that asks for no login is named" 1 "$(has 'port 10268 (SCGIServerPort) gives whoever reaches it')"
  eq "no encryption on the network: named" 1 "$(has 'may be used from other machines without encryption')"
  eq "nothing secret shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Wiese|Turm|apr1')"
  if [[ $sys == linux ]]; then eq "the server runs as its own account and listens" "backuppc 1" "$(ps -o user= -p "$(cat "$SD/pid/backuppc")") $(ss -H -lnt | grep -c ':8899 ')"
  else eq "own account in rc.conf" 'backuppc_user="backuppc"' "$(grep '^backuppc_user' $O)"; fi
done
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(backuppc)' 'BACKUPPC_ADMINS="anna boss"'; cp "$HW/stock/config.pl" /etc/backuppc/config.pl; svc backuppc; app_run --apply; eq "administrators from the config" "anna boss" "$(v /etc/backuppc/config.pl CgiAdminUsers)"
# ---- the page's rules in other forms, asked of the real Apache from an address of this machine's network card
W=/etc/backuppc/apache.conf; ln -sfn $W $AC; IP=$(hostname -I | cut -d' ' -f1); cp "$HW/stock/config.pl" /etc/backuppc/config.pl; htpasswd -bc /etc/backuppc/htpasswd anna q8-Turm-Wolke 2>/dev/null
page() { # Require lines -> codes: from the machine itself, from the network, the same with a login
  apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(backuppc)'; svc backuppc; svc apache2 80; svc_hook apache2 'apache2ctl configtest && { apache2ctl -k graceful; sleep 1; }'
  { sed '/<RequireAll>/,$d' "$HW/stock/apache.conf"; printf '%b</Directory>\n' "$1"; } >$W; "$FAKE/svc-do" restart apache2; app_run --apply; cp "$OUT" "$HW/o1"; a=$(cat $W); app_run --apply; eq "a second run changes nothing" "$a" "$(cat $W)"; cp "$HW/o1" "$OUT"
  local u l; for u in 127.0.0.1 $IP; do for l in -s "-uanna:q8-Turm-Wolke"; do code $l http://$u/backuppc/index.cgi; echo; done; done | sed 's/^500$/200/' | paste -sd' ' -; }
eq "only this machine, login line gone: the login is back and the network stays out" "401 200 no no" "$(page '<RequireAll>\nRequire ip 127.0.0.1\n</RequireAll>\n' | sed -E 's/40[13] 40[13]$/no no/')"
page '<RequireAll>\nRequire all granted\nRequire not ip 192.0.2.7\nRequire valid-user\n</RequireAll>\n' >"$HW/p"; eq "a block with 'not' still lets people in who sign in" "401 200 401 200" "$(cat "$HW/p")"
page 'Require ip 127.0.0.1\n' >"$HW/p"; eq "an address alone: not opened wider, reported" "200 200 403 403 1" "$(cat "$HW/p") $(has 'lets machines in by their address, without a login')"
# ---- the server ran as root: Apache's settings, which root reads, do not go to the account
chown root:root $W /etc/backuppc/hosts; mkdir -p /etc/systemd/system/backuppc.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/backuppc.service.d/x.conf; chown root: /var/lib/backuppc; chmod 755 /var/lib/backuppc; apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(backuppc)'; svc backuppc; app_cycle /etc/systemd/system/backuppc.service.d/x.conf $W
eq "Apache's file stays root's; the backup folder is closed" "root 750 backuppc" "$(stat -c %U $W) $(stat -c '%a %U' /var/lib/backuppc)"
apps_env linux code-backup; app_run --audit; eq "not required: not reviewed" 1 "$(has 'BackupPC is installed but not in REQUIRED_SERVICES')"
apps_end
