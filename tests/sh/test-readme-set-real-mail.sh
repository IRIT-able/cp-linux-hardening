#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real Postfix, OpenDKIM and Dovecot: values the program takes, a second
# run without changes, and a value it refuses, which goes back while the others stay and the program runs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
runs() { local i; for i in 1 2 3 4 5 6 7 8; do kill -0 "$(cat "$SD/real/$1" 2>/dev/null)" 2>/dev/null && { echo yes; return; }; sleep 0.5; done; echo "no: $(tail -3 "$SD/hook.log")"; }
APPS_ERR_OK='^/etc/|configuration error|Syntax check|doveconf: Fatal|^ - /etc/|terminating|FATAL'   # what the programs themselves say about a bad value
begin() { # SYSTEM SERVICE 'START COMMAND' [PROCESS]: it runs for real; a restart waits until the old one is gone
  apps_env "$1" ""; svc "$2"; svc_hook "$2" "p=${4:-$2}; pkill -x \$p; for i in {1..30}; do pgrep -x \$p >/dev/null || break; sleep 0.3; done; pkill -9 -x \$p; $3 >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart "$2"; eq "$2 runs before" yes "$(runs "$2")"; }
# good SERVICE FILE... -- ENTRY...: all of them are made, in one go; a second run changes nothing
good() {
  local s=$1 f=(); shift; while [[ $1 != -- ]]; do f+=("$1"); shift; done; shift
  apps_conf "REQUIRED_SERVICES=($s)" "README_SETTINGS=($(printf '%q ' "$@"))"; : >"$SD/calls"; app_cycle "${f[@]}"
  eq "$s: every entry made" "" "$(grep -E 'refused|FAILED|\[(REPORT|ERROR)' "$OUT")"; eq "$s: runs with them" yes "$(runs "$s")"
  app_run --audit; eq "$s: the next audit says ok to each" "$#" "$(grep -cE '\[OK\] README, .*: now .* - ok$' "$OUT")"
}
# bad SERVICE ENTRY WORD: it is put back and reported, the program runs
bad() {
  apps_conf "README_SETTINGS=($(printf '%q ' "$2"))"; local n; app_run --apply; n=$(grep -cE '(refused and put back|FAILED): ?.*'"$3|FAILED.*its config test refuses|FAILED.*did not run" "$OUT")
  eq "$1: a value it refuses goes back" 1 "$(( n > 0 ))"; eq "$1: still runs" yes "$(runs "$1")"; }

echo 'postfix postfix/main_mailer_type select Local only' | debconf-set-selections 2>/dev/null
apps_need postfix postfix; apps_need opendkim opendkim; apps_need dovecot dovecot-core
# ---------- Postfix ----------
C=/etc/postfix/main.cf; [[ -f $C ]] || cp /usr/share/postfix/main.cf.debian $C; postconf -e 'inet_interfaces = 127.0.0.1' 'myhostname = mail.example.org' 'inet_protocols = ipv4'
newaliases 2>/dev/null; cp /etc/resolv.conf /var/spool/postfix/etc/ 2>/dev/null
begin linux postfix "postfix start-fg" master
good postfix $C -- "postfix | $C | message_size_limit | 20480000" "postfix | $C | smtpd_client_connection_count_limit | <=40" "postfix | $C | smtpd_tls_mandatory_protocols | >=TLSv1.2" "postfix | $C | smtpd_helo_required | yes" "postfix | $C | relayhost |"
eq "postfix: as it reads them" "20480000 40 yes" "$(postconf -h message_size_limit smtpd_client_connection_count_limit smtpd_helo_required | paste -sd' ')"
a=$(md5sum <$C); bad postfix "postfix | $C | message_size_limt | 1" message_size_limt; eq "postfix: a name it does not know goes back" "$a" "$(md5sum <$C)"
apps_conf "README_SETTINGS=('postfix | $C | message_size_limit | lots' 'postfix | $C | disable_vrfy_command | yes')"; app_run --apply
eq "postfix: a number that is none goes back, the other stays" "20480000 yes" "$(postconf -h message_size_limit disable_vrfy_command 2>/dev/null | paste -sd' ')"; eq "postfix: runs" yes "$(runs postfix)"
apps_stop
# ---------- OpenDKIM ----------
for sys in linux freebsd; do
  C=/etc/opendkim.conf; if [[ $sys == freebsd ]]; then mkdir -p /usr/local/etc/mail; C=/usr/local/etc/mail/opendkim.conf; rm -f /etc/opendkim.conf; fi
  printf '# test\nSyslog\t\t\tyes\nMode\t\t\tv\nCanonicalization\tsimple\nSocket\t\t\tinet:18891@127.0.0.1\nOversignHeaders\t\tFrom\n' >$C
  begin $sys opendkim "opendkim -f -x $C"
  good opendkim $C -- "opendkim | $C | Canonicalization | relaxed/simple" "opendkim | $C | MinimumKeyBits | >=1024" "opendkim | $C | LogWhy | yes" "opendkim | $C | Socket | inet:18892@127.0.0.1"
  eq "opendkim: values, and the new port" "relaxed/simple 1024 1" "$(app_v Canonicalization $C) $(app_v MinimumKeyBits $C) $(ss -Hlnt | grep -c '127.0.0.1:18892 ')"
  a=$(md5sum <$C); bad opendkim "opendkim | $C | NoSuchThing | 1" NoSuchThing; eq "opendkim: as before" "$a" "$(md5sum <$C)"
  apps_conf "README_SETTINGS=('opendkim | $C | SignatureAlgorithm | rot13' 'opendkim | $C | SyslogSuccess | yes' 'opendkim | $C | mode 640' 'opendkim | $C | owner root:opendkim')"; app_run --apply
  eq "opendkim: one refused, the others made" "0 yes 640 root:opendkim" "$(grep -c rot13 $C) $(app_v SyslogSuccess $C) $(mode $C)"
  # Safe keys and a key that the filter's own account owns: the config test runs as that account, or it refuses the key run by root.
  K=/var/db/dkim-qa/s1.private; mkdir -p ${K%/*}; openssl genrsa -out $K 2048 2>/dev/null; chown opendkim:opendkim $K; chmod 640 $K
  # with a UserID line the test drops to that account by itself; FreeBSD names the account in rc.conf instead
  if [[ $sys == freebsd ]]; then sed -i '/^UserID/d' $C; printf 'Domain\tqa.test\nSelector\ts1\nKeyFile\t%s\n' $K >>$C; printf 'milteropendkim_uid="opendkim"\n' >>/etc/rc.conf
  else printf 'Domain\tqa.test\nSelector\ts1\nKeyFile\t%s\nUserID\topendkim\n' $K >>$C; fi
  [[ $sys == freebsd ]] && begin $sys opendkim "opendkim -f -u opendkim -x $C"  # as FreeBSD's rc.d script starts it, with milteropendkim_uid
  apps_conf "README_SETTINGS=('opendkim | $C | RequireSafeKeys | yes' 'opendkim | $K | mode <=600')"; app_run --apply
  eq "$sys: opendkim: safe keys on a key the filter's account owns (tested as that account), and it runs" "yes 600 opendkim:opendkim yes" "$(app_v RequireSafeKeys $C) $(mode $K) $(runs opendkim)"
  sed -i '/^Domain\|^Selector\|^KeyFile\|^UserID\|^RequireSafeKeys/d' $C; rm -rf ${K%/*}; sed -i '/^milteropendkim_uid=/d' /etc/rc.conf 2>/dev/null
done
# ---------- Dovecot ----------
C=/etc/dovecot/conf.d/10-master.conf; L=/etc/dovecot/conf.d/10-logging.conf; mkdir -p /run/dovecot
printf 'protocols =\nssl = no\n' >/etc/dovecot/local.conf
begin linux dovecot "dovecot -F"
good dovecot $C $L -- "dovecot | $C | service imap-login/process_limit | 40" "dovecot | $C | service auth/unix_listener auth-userdb/mode | 0600" "dovecot | $L | auth_verbose | yes" "dovecot | $L | log_path | /var/log/dovecot-test.log"
eq "dovecot: as it reads them" "40|yes|/var/log/dovecot-test.log" "$(doveconf -f service=imap 'service/imap-login/process_limit' 2>/dev/null | sed -n 's/.*process_limit = //p' | tail -1 | grep . || doveconf 2>/dev/null | awk '/^service imap-login/ { s = 1 } s && /process_limit/ { print $3; exit }')|$(doveconf -h auth_verbose)|$(doveconf -h log_path)"
a=$(cat $C $L | md5sum); bad dovecot "dovecot | $C | service imap-login/process_limit | plenty" process_limit; eq "dovecot: as before" "$a" "$(cat $C $L | md5sum)"
apps_end
