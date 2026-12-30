#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with real programs and files that are easy to get wrong: old names Samba still takes, Debian's
# unbound.conf that only includes others, the configure file Exim ships, a site inside lighttpd.conf, TLS lists of nginx and Apache as
# they read them, a Postfix value over several lines, an sshd drop-in that wins (it gets the value too), a program whose settings were broken before.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR; APPS_ERR_OK='^/etc/|configuration error|Syntax check|FATAL'
export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null 2>&1
want() { apt-get install -y -qq --no-install-recommends "${@:2}" >"$HW/apt" 2>&1 </dev/null; hash -r; command -v "$1" >/dev/null || { echo "SKIP $1 could not be installed"; return 1; }; }
PATH=$PATH:/usr/sbin:/sbin
# go SERVICE FILE ENTRY...: twice; everything made, nothing refused
go() { local s=$1 f=$2; shift 2; apps_env linux ""; svc "$s" 80; apps_conf "REQUIRED_SERVICES=($s)" "README_SETTINGS=($(printf '%q ' "$@"))"; app_cycle "$f"; eq "$s: nothing refused" "" "$(grep -E 'refused|FAILED|\[ERROR' "$OUT" | head -2)"; }

if want smbd samba; then C=/etc/samba/smb.conf; go smbd $C "smbd | $C | [global]encrypt passwords | yes" "smbd | $C | [global]lanman auth | no" "smbd | $C | [global]max connections | 20"
  eq "Samba: an old name it still takes is no mistake" "1 1 1" "$(grep -c 'encrypt passwords = yes' $C) $(grep -c 'lanman auth = no' $C) $(testparm -s 2>/dev/null | grep -c 'max connections = 20')"
  apps_conf "README_SETTINGS=('smbd | $C | [global]max conections | 5')"; app_run --apply; eq "Samba: a name it does not know goes back" 0 "$(grep -c conections $C)"; fi
if want unbound unbound; then C=/etc/unbound/unbound.conf; rm -f /etc/unbound/unbound.conf.d/root-auto*; go unbound $C "unbound | $C | server/num-threads | 2" "unbound | $C | server/hide-version | yes"
  eq "Unbound: the package's file" "2 yes" "$(unbound-checkconf -o num-threads) $(unbound-checkconf -o hide-version)"; fi
if want exim4 exim4-daemon-light exim4-base; then X=$(find /usr/share/doc/exim4* -name 'example.conf*' | head -1); C=/usr/local/etc/exim/configure; mkdir -p "${C%/*}"; case $X in *.gz) zcat "$X" ;; ?*) cat "$X" ;; esac >$C
  if [[ -s $C ]]; then go exim4 $C "exim4 | $C | message_size_limit | 20M" "exim4 | $C | smtp_accept_max | <=40" "exim4 | $C | smtp_banner | hello"
    eq "Exim: its own sample file, as it reads it" "message_size_limit = 20M|smtp_accept_max = 40" "$(cp $C /tmp/ex.conf; chown root: /tmp/ex.conf; chmod 644 /tmp/ex.conf; exim4 -C /tmp/ex.conf -bP message_size_limit smtp_accept_max 2>&1 | paste -sd'|')"
  else echo "SKIP no sample file of Exim here"; fi; fi
if want lighttpd lighttpd; then C=/etc/lighttpd/lighttpd.conf; printf '\n$HTTP["host"] == "a.example.org" {\n    server.document-root = "/srv/a"\n}\n' >>$C; go lighttpd $C "lighttpd | $C | server.document-root | /srv/www" "lighttpd | $C | server.max-connections | 100"
  eq "lighttpd: both folders, and it reads the file" "1 1 0" "$(grep -c '^server.document-root.*"/srv/www"' $C) $(grep -c '^    server.document-root = "/srv/a"' $C) $(lighttpd -tt -f $C >/dev/null 2>&1; echo $?)"; fi
if want nginx nginx-light || want nginx nginx; then C=/etc/nginx/nginx.conf; sed -i 's/^\s*ssl_protocols .*/\tssl_protocols TLSv1 TLSv1.1 TLSv1.2;/' $C; grep -q ssl_protocols $C || sed -i 's/^http {/&\n\tssl_protocols TLSv1 TLSv1.2;/' $C
  go nginx $C "nginx | $C | http/ssl_protocols | >=TLSv1.2"; eq "nginx: TLS 1.2 and newer" "1 0" "$(nginx -T 2>/dev/null | grep -c 'ssl_protocols TLSv1.2 TLSv1.3;') $(nginx -t >/dev/null 2>&1; echo $?)"
  printf 'broken {\n' >/etc/nginx/conf.d/x.conf; a=$(md5sum <$C); apps_conf "README_SETTINGS=('nginx | $C | http/server_tokens | off' 'nginx | $C | http/keepalive_timeout | 9')"; app_run --apply
  eq "nginx: broken before: nothing written, one report, no restart" "$a 1 0" "$(md5sum <$C) $(grep -c 'already fails with the settings as they are, so' "$OUT") $(svc_calls | tail -1 | grep -c "restart nginx x")"; rm -f /etc/nginx/conf.d/x.conf; fi
if want apache2 apache2 && a2enmod ssl >/dev/null 2>&1; then C=/etc/apache2/mods-available/ssl.conf; sed -i 's/^\s*SSLProtocol .*/\tSSLProtocol all/' $C; go apache2 $C "apache2 | $C | SSLProtocol | >=TLSv1.2"
  eq "Apache: TLS 1.2 and newer" "1 0" "$(grep -c 'SSLProtocol -all +TLSv1.2 +TLSv1.3' $C) $(apache2ctl configtest >/dev/null 2>&1; echo $?)"; fi
if want sshd openssh-server; then C=/etc/ssh/sshd_config; mkdir -p /run/sshd; ssh-keygen -A >/dev/null; echo 'MaxAuthTries 9' >/etc/ssh/sshd_config.d/10-x.conf; go ssh $C "ssh | $C | MaxAuthTries | <=3"
  eq "sshd: the drop-in that wins gets the value too, and is named" "maxauthtries 3 1" "$(sshd -T | grep -i ^maxauthtries) $(grep -c '10-x.conf, line 1, has MaxAuthTries 9 - read before' "$OUT")"
  echo 'MaxAuthTries 9' >/etc/ssh/sshd_config.d/10-x.conf
  go ssh $C "ssh | $C | MaxAuthTries | <=3" "ssh | /etc/ssh/sshd_config.d/10-x.conf | MaxAuthTries | <=3"; eq "sshd: both files" "maxauthtries 3 0" "$(sshd -T | grep -i ^maxauthtries) $(has 'too: now')"; fi
echo 'postfix postfix/main_mailer_type select Local only' | debconf-set-selections 2>/dev/null
if want postconf postfix; then C=/etc/postfix/main.cf; [[ -f $C ]] || cp /usr/share/postfix/main.cf.debian $C; sed -i '/^mynetworks /d; /^smtpd_banner /d' $C; printf 'mynetworks = 0.0.0.0/0,\n  192.0.2.0/24\nsmtpd_banner = $myhostname # x\n' >>$C
  go postfix $C "postfix | $C | mynetworks | 127.0.0.0/8" "postfix | $C | smtpd_banner | \$myhostname ESMTP" "postfix | $C | smtpd_tls_protocols | >=TLSv1.2"
  eq "Postfix: as it reads them" '127.0.0.0/8|$myhostname ESMTP|>=TLSv1.2|0' "$(postconf -h mynetworks smtpd_banner smtpd_tls_protocols | paste -sd'|')|$(postfix check >/dev/null 2>&1; echo $?)"; fi
apps_end
