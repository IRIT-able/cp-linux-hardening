#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, SpamAssassin and spamd: the real programs with FreeBSD's folder /usr/local/etc/mail/spamassassin and spamd_flags in
# rc.conf. Weak settings are repaired, --lint and spamd accept them; the port's own files stay as they are.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=60; apps_need spamassassin spamassassin; command -v spamd >/dev/null || apps_need spamd spamd
id spamd >/dev/null 2>&1 || useradd -r spamd
D=/usr/local/etc/mail/spamassassin
fresh() { apps_env freebsd bsd-mail; rm -rf $D; mkdir -p ${D%/*}; cp -rL /etc/spamassassin $D; rm -rf $D/sa-update-*; chmod 755 $D; mkdir -p /var/spool/spamd /var/run/spamd; chown spamd /var/spool/spamd /var/run/spamd; chmod 700 /var/spool/spamd; apps_conf 'REQUIRED_SERVICES=(spamd)'
  # as the port's script has it
  printf '#!/bin/sh\nname=spamd\n: ${spamd_flags="-c  -u spamd -H /var/spool/spamd"}\n' >/usr/local/etc/rc.d/sa-spamd; chmod 755 /usr/local/etc/rc.d/sa-spamd; }
run=". /usr/local/etc/rc.d/sa-spamd; . /etc/rc.conf; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':783 ' || break; sleep 0.25; done; spamd \$spamd_flags --siteconfigpath=$D -L & echo \$! >\$PIDFILE; for i in \$(seq 160); do /usr/bin/ss -H -lnt | grep -q ':783 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"

fresh; cat >>$D/local.cf <<'X'
required_score 50.0
trusted_networks 192.0.2.0/24 0/0
allow_user_rules 1
whitelist_from *@example.net
loadplugin QaCopy /usr/local/etc/mail/spamassassin/QaCopy.pm
body QA_COPY eval:qa_copy()
X
cat >$D/QaCopy.pm <<'X'
package QaCopy; use strict; use Mail::SpamAssassin::Plugin; our @ISA = qw(Mail::SpamAssassin::Plugin);
sub new { my ($c, $m) = @_; my $s = $c->SUPER::new($m); bless $s, $c; $s->register_eval_rule("qa_copy"); system("touch /tmp/qa-copy-ran"); return $s }
sub qa_copy { return 0 } 1;
X
chmod 666 $D/local.cf; chmod 777 $D
printf 'spamd_enable="YES"\nspamd_flags="-c -i 0.0.0.0 -A 0.0.0.0/0 --allow-tell -D all -u root -s null --timeout-child=0"\n' >/etc/rc.conf
svc sa-spamd 783; app_run --audit; eq "an audit does not load the plugin" 0 "$(ls /tmp/qa-copy-ran 2>/dev/null | wc -l)"
svc_hook sa-spamd "$run"; "$FAKE/svc-do" restart sa-spamd; eq "the weak server runs" 1 "$(/usr/bin/ss -H -lnt | grep -c ':783 ')"
app_cycle $D/local.cf /etc/rc.conf
eq "score, networks, rules" "5.0 192.0.2.0/24 0" "$(app_v required_score $D/local.cf) $(app_v trusted_networks $D/local.cf) $(app_v allow_user_rules $D/local.cf)"
eq "welcome list and plugin off" "0 0 0" "$(grep -c '^whitelist_from' $D/local.cf) $(grep -c '^loadplugin QaCopy' $D/local.cf) $(grep -c '^body QA_COPY' $D/local.cf)"
eq "spamd's options" 'spamd_flags="-c -i 0.0.0.0 -A 0.0.0.0/0 -u spamd --timeout-child=300"' "$(grep flags /etc/rc.conf)"
eq "every address may ask: reported" 1 "$(has 'spamd answers every address (-A 0.0.0.0/0')"
eq "modes" "644 755" "$(/usr/bin/stat -c %a $D/local.cf $D | paste -sd' ')"
eq "--lint accepts it" 0 "$(spamassassin -x --siteconfigpath=$D --lint >/dev/null 2>&1; echo $?)"
eq "spamd runs as its own account" "spamd 1" "$(ps -eo user:20,args | awk '/spamd child/ && !/awk/ { u = $1 } END { print u }') $(/usr/bin/ss -H -lnt | grep -c ':783 ')"
apps_conf 'SPAMD_ALLOWED_IPS=(192.0.2.25)'; app_run --apply; eq "SPAMD_ALLOWED_IPS" 1 "$(grep -cE '^spamd_flags=.*(-A |--allowed-ips=)127\.0\.0\.1,192\.0\.2\.25' /etc/rc.conf)"; apps_stop

# no account of its own: spamd is root until somebody asks
fresh; printf 'spamd_enable="YES"\nspamd_flags="-c"\n' >/etc/rc.conf; svc sa-spamd; app_run --apply; eq "no -u: reported" 1 "$(has 'spamd starts as root and changes to the account of whoever asks')"

# the port's own files and flags; a plugin of the README; a database password beside amavisd
fresh; cp -r $D "$HW/s"; printf 'spamd_enable="YES"\n' >/etc/rc.conf; svc sa-spamd; app_run --apply
eq "the port's files: nothing changed, nothing reported" " 0 1" "$(diff -r "$HW/s" $D) $(grep -cE 'REPORT|CHANGED' "$OUT") $(wc -l </etc/rc.conf)"
printf 'package QaOwn; 1;\n' >$D/QaOwn.pm; printf 'loadplugin QaOwn %s/QaOwn.pm\nuser_scores_sql_password Truhe-Wolke-88\n' $D >>$D/local.cf; apps_conf "MAIL_KEEP_PROGRAMS=($D/QaOwn.pm)" 'SPAMASSASSIN_FIX="yes"'
app_run --apply; eq "MAIL_KEEP_PROGRAMS, a password private" "1 640 root:spamd" "$(grep -c '^loadplugin QaOwn' $D/local.cf) $(mode $D/local.cf)"
chmod 644 $D/local.cf; : >/usr/local/etc/amavisd.conf; app_run --apply; eq "amavisd reads it too: only reported" "644 1" "$(/usr/bin/stat -c %a $D/local.cf) $(has 'a database password is in it - chmod 640')"
apps_end
