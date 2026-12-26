#!/usr/bin/env bash
# lib/apps/mail.sh, Amavis with the real program: open to every machine, passing on viruses and without a log, it is repaired on a
# stand-in Linux (conf.d) and a stand-in FreeBSD (one amavisd.conf); it accepts the result, starts and listens as before.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30   # seconds; a busy machine starts the real program slowly
PATH=$PATH:/usr/sbin; command -v amavisd >/dev/null || command -v amavisd-new >/dev/null || apps_need /usr/sbin/amavis-mc amavisd-new
B=$(command -v amavisd || command -v amavisd-new); [[ -n $B ]] || { echo "SKIP amavisd-new could not be installed"; exit 0; }
echo mail.example.org >/etc/mailname; printf 'use strict;\n$myhostname = "mail.example.org";\n1;\n' >/etc/amavis/conf.d/06-host; cp -a /etc/amavis/conf.d "$HW/conf.d"
id vscan >/dev/null 2>&1 || useradd -r vscan; mkdir -p /run/amavis /var/amavis/{tmp,db,var} /var/virusmails; chown -R amavis /run/amavis; chown -R vscan /var/amavis /var/virusmails
ln -sf "$B" /usr/local/sbin/amavisd

for sys in linux freebsd; do
  apps_env $sys mail; rm -rf /etc/amavis/conf.d /etc/postfix; cp -a "$HW/conf.d" /etc/amavis/conf.d; A=amavis S=amavis E=/etc
  [[ $sys == freebsd ]] && { A=vscan S=amavisd E=/usr/local/etc; }
  apps_conf "REQUIRED_SERVICES=($S)"
  W='$inet_socket_bind = "0.0.0.0";
@inet_acl = qw( 0.0.0.0/0 [::]/0 192.0.2.8 );   # who may connect
@mynetworks = qw( 127.0.0.0/8 0.0.0.0/0
                  10.0.0.0/8 );
$final_virus_destiny = D_PASS;  # let it through
$log_level = 5;
$sa_debug = 1;
$MAXLEVELS = 0;
$MAX_EXPANSION_QUOTA = undef;
$bypass_decode_parts = 1;
$unix_socket_mode = 0666;
@bypass_virus_checks_maps = (1);
$DO_SYSLOG = 0;
@storage_sql_dsn = ( ["DBI:mysql:database=mails;host=127.0.0.1", "mails", "hidden-word-77"] ) if 0;
my $uptime = `uptime`;'
  if [[ $sys == linux ]]; then C=/etc/amavis/conf.d/50-user; printf 'use strict;\n%s\n1;\n' "$W" >$C; RUN="setsid su -s /bin/sh amavis -c 'exec $B foreground'"; T="$B test-config"
  else C=/usr/local/etc/amavisd.conf; mkdir -p /usr/local/etc
    # the settings of the port's sample file that the program cannot start without; SpamAssassin is not installed here
    printf 'use strict;\n$max_servers = 2;\n$daemon_user   = "vscan";    # (no default)\n$daemon_group  = "vscan";\n$mydomain = "example.com";\n$myhostname = "mail.example.com";\n$MYHOME = "/var/amavis";\n$TEMPBASE = "$MYHOME/tmp";\n$QUARANTINEDIR = "/var/virusmails";\n$inet_socket_port = 10024;\n@bypass_spam_checks_maps = (1);\n%s\n1;  # insure a defined return\n' "$W" >$C
    RUN="setsid amavisd -c $C foreground"; T="amavisd -c $C test-config"; echo 'amavisd_enable="YES"' >/etc/rc.conf; fi
  chmod 644 $C; chown root:root $C
  # nothing says that the mail server is on this machine: only a report
  svc $S; app_run --audit; eq "open to every machine: reported when nobody knows who needs it" "1 0" "$(grep -c 'REPORT.*every machine may hand in mail' "$OUT") $(grep -c 'could hand in mail as checked' "$OUT")"
  mkdir -p $E/postfix; printf 'content_filter = smtp-amavis:[127.0.0.1]:10024\n' >$E/postfix/main.cf; apps_conf 'AMAVIS_NETWORKS=(192.0.2.9)'
  svc $S 10024; svc_hook $S "for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':10024 ' || break; sleep 0.25; done; $RUN & echo \$! >\$PIDFILE; for i in \$(seq 120); do /usr/bin/ss -H -lnt | grep -q ':10024 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"; "$FAKE/svc-do" restart $S
  eq "the weak filter runs" 1 "$(/usr/bin/ss -H -lnt | grep -c '0.0.0.0:10024 ')"
  chmod 666 $C   # with such a file it would not start again
  app_cycle $C
  eq "only the machines that need it" '@inet_acl = qw( 127.0.0.1 [::1] 192.0.2.9 127.0.0.1 [::1] 192.0.2.9 192.0.2.8 );   # who may connect' "$(grep '^@inet_acl' $C)"
  eq "own networks" '@mynetworks = qw( 127.0.0.0/8 127.0.0.0/8 [::1]' "$(grep '^@mynetworks' $C)"
  eq "viruses are held back" '$final_virus_destiny = D_DISCARD;  # let it through' "$(grep '^\$final_virus' $C)"
  eq "log, limits, socket" '$log_level = 2;|$sa_debug = 0;|$MAXLEVELS = 14;|$unix_socket_mode = 0660;|$DO_SYSLOG = 1;' "$(grep -E '^\$(log_level|sa_debug|MAXLEVELS|unix_socket_mode|DO_SYSLOG)' $C | paste -sd'|' -)"
  eq "archives are unpacked, up to a limit" '$MAX_EXPANSION_QUOTA = 500*1024*1024;|$bypass_decode_parts = 0;' "$(grep -E '^\$(MAX_EXP|bypass)' $C | paste -sd'|' -)"
  eq "settings with a password are private" "640 root:$(id -gn $A)" "$(mode $C)"
  eq "reported and left: address, no virus checks, a command" "1 1 1" "$(grep -c 'REPORT.*it listens on 0.0.0.0' "$OUT") $(grep -c 'REPORT.*no virus checks for anyone' "$OUT") $(grep -c "REPORT.*$C runs a command in line" "$OUT")"
  eq "only one file has a command" 1 "$(grep -c 'runs a command in line' "$OUT")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -c 'hidden-word')"
  eq "the program accepts it, runs as its account and listens" "0 $A 1" "$($T >/dev/null 2>&1; echo $?) $(ps -eo user:20,args | awk '/amavisd.*\(master\)/ { print $1; exit }') $(/usr/bin/ss -H -lnt | grep -c '0.0.0.0:10024 ')"
  "$FAKE/svc-do" stop $S; apps_stop
  # as root it refuses to run at all
  sed -i '/^\$daemon_user/d' $C; sed -i '2i $daemon_user = "root";' $C; G=""; [[ $sys == freebsd ]] && grep -rqs '@daemon_groups' "$B" /usr/share/perl5/Amavis* && G=1; [[ -n $G ]] && sed -i 's/^\$daemon_group .*/@daemon_groups = "wheel";/' $C; svc $S; rm -f "$SD/hook/$S"; app_run --apply; eq "not root" "\$daemon_user = '$A';" "$(grep '^\$daemon_user' $C)"
  [[ -n $G ]] && eq "nor root's group" "@daemon_groups = 'vscan';" "$(grep '^@daemon_groups' $C)"
  if [[ $sys == freebsd ]]; then # the port's example file counts only when it is named
    X=/usr/local/etc/amavisd-custom.conf; printf '$log_level = 5;\n1;\n' >$X; chmod 644 $X; app_run --apply; eq "a file nobody reads is left" '$log_level = 5;' "$(head -1 $X)"
    sed -i '$d' $C; printf "include_config_files('/usr/local/etc/amavisd-custom.conf');\n1;\n" >>$C; app_run --apply; eq "one that is included is repaired" '$log_level = 2;' "$(head -1 $X)"; fi
done

# several statements in one line, and a file the program does not read (its name has a dot)
rm -rf /etc/amavis/conf.d; cp -a "$HW/conf.d" /etc/amavis/conf.d; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(amavis)' 'AMAVIS_NETWORKS=(192.0.2.9)'; svc amavis; D=/etc/amavis/conf.d
printf 'use strict;\n$daemon_user = "root"; $daemon_group = "root"; $LOGFILE = undef; $DO_SYSLOG = 0; $final_virus_destiny=D_PASS;\npush(@inet_acl, "0.0.0.0/0");\n1;\n' >$D/50-user; printf '$LOGFILE = "/var/log/x";\n$inet_socket_bind = "0.0.0.0";\n$log_level = 5;\n1;\n' >$D/50-user.bak; cp $D/50-user.bak "$HW/bak"
app_run --apply; eq "one line with everything" "\$daemon_user = 'amavis'; \$daemon_group = 'amavis'; \$LOGFILE = undef; \$DO_SYSLOG = 1; \$final_virus_destiny=D_DISCARD;" "$(sed -n 2p $D/50-user)"
eq "added to a list" 'push(@inet_acl, "127.0.0.1", "[::1]", "192.0.2.9");' "$(sed -n 3p $D/50-user)"
eq "a file that is not read is left and says nothing" "0" "$(diff "$HW/bak" $D/50-user.bak | wc -l | tr -d ' ')$(grep 'listens on' "$OUT")"

apps_stop; rm -rf /etc/amavis/conf.d; cp -a "$HW/conf.d" /etc/amavis/conf.d; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(amavis)'; svc amavis
app_run --apply; eq "stock files: nothing changed, nothing to report" " 0" "$(diff -r "$HW/conf.d" /etc/amavis/conf.d; svc_calls) $(grep -c '\[REPORT\].*Amavis' "$OUT")"
apps_env linux mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Amavis is installed but not in REQUIRED_SERVICES')"
apps_end
