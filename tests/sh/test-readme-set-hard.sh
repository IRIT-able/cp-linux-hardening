#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh): files and values that are easy to get wrong, with a made-up program, as Linux and as FreeBSD. Values
# with quotes, "#", ";" and blanks, keys that stand several times on purpose, the same key inside blocks, TLS versions as a list,
# another file that sets the key too, entries that are nearly right. A second run must never change anything.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR; F=/etc/qa; useradd -r qasvc 2>/dev/null
# t FILE ENTRY... <text: apply twice; the changed lines are in $D ("<old|>new|"), what was said in $OUT
t() {
  local f=$1; shift; mkdir -p "${f%/*}"; cat >"$f"; cp "$f" "$HW/old"; apps_env "$sys" ""; svc qa-prog 8080
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=($(printf '%q ' "${@/#|/qa-prog | $f |}"))"
  app_cycle "$f" 2>/dev/null; D=$(diff "$HW/old" "$f" | grep '^[<>]' | sed 's/^\(.\) /\1/; s/disabled by cp scripts: /off /' | paste -sd'|' -)
}
said() { grep -c -- "$1" "$OUT"; }

for sys in linux freebsd; do
  E=/usr/local/etc; [[ $sys == linux ]] && E=/etc
  # ---- quotes, "#", ";" and blanks in a value ----
  t $F/q.conf '| motd | say "hi" & go \n /x' "| b | it's" <<<$'motd = "old"\nb = \'x\''
  eq "eq: a quote inside quotes" $'<motd = "old"|<b = \'x\'|>motd = "say \\"hi\\" & go \\n /x"|>b = \'it\\\'s\'' "$D"
  t $F/h.conf '| banner | hello #1' '| new | a #b' '| n | 5' <<<$'banner = hi\nn = 1'
  eq "eq: a # would end the value: said, not written" "<n = 1|>n = 5 2" "$D $(said 'would read that value as another one')"
  t $E/nginx/nginx.conf '| http/x | a;b' '| http/y | a #b' '| http/z | }' '| http/access_log | /var/log/a b' <<<$'http {\n  access_log "/x";\n}'
  eq "nest: neither do ; # and }" '<  access_log "/x";|>  access_log "/var/log/a b"; 3' "$D $(said 'would read that value as another one')"
  t $E/prosody/p.cfg.lua '| name | say "x" -- y' '| re | a\b' <<<'name = "x"'; eq "lua" '<name = "x"|>name = "say \"x\" -- y"|>re = "a\\b"' "$D"
  t $F/x.xml '| s/c@port | 9"9' <<<$'<s>\n <c port="8"/>\n</s>'; eq "xml: an attribute" '< <c port="8"/>|> <c port="9&quot;9"/>' "$D"
  t $F/smb.conf '| [global]server string | a ; b # c' <<<$'[global]\n  server string = x # y'; eq "Samba: # and ; belong to the value" '<  server string = x # y|>  server string = a ; b # c' "$D"
  if [[ $sys == linux ]]; then
    t /etc/default/qa1 '| A | say "hi"' "| B | it's" '| C | `x` \a' <<<$'A="old"\nB=\'old\''
    eq "sh: read back by a shell" $'say "hi"|it\'s|`x` \\a' "$(. /etc/default/qa1; echo "$A|$B|$C")"; O=/etc/default/qa1:ARGS; q="'"
    t /etc/default/qa1 "qa-prog | $O | --name | two words" "qa-prog | $O | --level | 3" "qa-prog | $O | --bad | a\"b" <<<'ARGS="--level --verbose --max 4"'
  else
    t /etc/rc.conf 'qa-prog | rc.conf | A | say "hi"' "qa-prog | rc.conf | B | it's" <<<'A="old"'; eq "sh: read back by a shell" $'say "hi"|it\'s' "$(. /etc/rc.conf; echo "$A|$B")"; O=rc.conf:qa_flags; q='"'
    t /etc/rc.conf "qa-prog | $O | --name | two words" "qa-prog | $O | --level | 3" "qa-prog | $O | --bad | a\"b" <<<"qa_flags='--level --verbose --max 4'"
  fi
  eq "an option: blanks quoted, the next option stays, quotes are left to the person" "--level 3 --verbose --max 4 --name=${q}two words${q} 1" "$(sed -n 's/^[A-Za-z_]*=.\(.*\).$/\1/p' "$([[ $sys == linux ]] && echo /etc/default/qa1 || echo /etc/rc.conf)") $(said 'quotes inside an option')"

  # ---- the same key several times, or in a block ----
  t $E/lighttpd/lighttpd.conf '| server.document-root | /srv/www' '| server.max-connections | 100' <<'X'
server.modules = (
	"mod_access",
	"mod_alias",
	"mod_redirect"
)
server.document-root = "/var/www/html"
$HTTP["host"] == "a.example.org" {
    server.document-root = "/var/www/a"
}
X
  eq "lighttpd: the site in a block keeps its folder" '<server.document-root = "/var/www/html"|>server.document-root = "/srv/www"|>server.max-connections = 100' "$D"
  t $E/squid/squid.conf '| refresh_pattern | . 0 20% 100' <<<$'refresh_pattern ^ftp: 1440 20% 10080\nrefresh_pattern . 0 20% 4320'; eq "squid: one refresh_pattern does not replace all" " 1" "$D $(said 'which one is meant cannot be told')"
  t $E/apache2/a.conf '| LogFormat | "%h" common' '| Options | None' <<<$'LogFormat "%v" vhost\nLogFormat "%h %l" common\nOptions A B\nOptions C D'
  eq "Apache: LogFormat stays, Options is one setting" '<Options A B|<Options C D|># off Options A B|>Options None 1' "$D $(said 'LogFormat: .*cannot be told')"
  t $E/haproxy/haproxy.cfg '| defaults/errorfile | 400 /y' '| defaults/errorfile 503 | /y' <<<$'defaults\n  errorfile 400 /x\n  errorfile 503 /x'; eq "HAProxy: errorfile" '<  errorfile 503 /x|>  errorfile 503 /y 1' "$D $(said 'cannot be told')"
  t $E/apache2/ports.conf '| + Listen | 443' '| Listen | 8080' <<<'Listen 80'; eq "KEY and + KEY together, in any order" '<Listen 80|>Listen 8080|>Listen 443' "$D"
  t $E/dnsmasq.conf '| + server | 192.0.2.2' '| server | 192.0.2.1' <<<'server=192.0.2.9'; eq "... in a flat file" '<server=192.0.2.9|>server=192.0.2.1|>server=192.0.2.2' "$D"
  t $E/postfix/main.cf '| mynetworks | 127.0.0.0/8' '| smtpd_relay_restrictions | permit_mynetworks, reject_unauth_destination' '| smtpd_banner | x ESMTP' '| b | 1' <<<$'mynetworks = 0.0.0.0/0,\n  # inner\n  192.0.2.0/24\nsmtpd_relay_restrictions =\n\tpermit_mynetworks,\n\treject_unauth_destination\nsmtpd_banner = x # y'
  eq "Postfix: a value over several lines, a # that is no comment" '<mynetworks = 0.0.0.0/0,|>mynetworks = 127.0.0.0/8|<  192.0.2.0/24|># off   192.0.2.0/24|<smtpd_banner = x # y|>smtpd_banner = x ESMTP|>b = 1' "$D"

  # ---- shapes ----
  t $F/flat.conf '| clients | 5' '| new | 1' <<<$'name = "x";\nclients = 10;\nrate = 3;'; eq "name = value; without a block" '<clients = 10;|>clients = 5;|>new = 1;' "$D"
  t $E/unbound/unbound.conf '| server/num-threads | 2' <<<$'# stock\ninclude-toplevel: "/x/*.conf"'; eq "unbound: a file that only includes others" '>server:|>    num-threads: 2' "$D"
  t $F/php.ini '| memory_limit | 64M' '| [PHP]expose_php | Off' <<<$'; x\n[PHP]\nmemory_limit = 128M\nexpose_php = On'; eq "ini: a key without its section is read in the one section that has it" '<memory_limit = 128M|<expose_php = On|>memory_limit = 64M|>expose_php = Off 1' "$D $(( $(said 'memory_limit is read as \[PHP\]memory_limit') > 0 ))"
  t $E/exim/configure '| message_size_limit | 20M' '| smtp_accept_max | 40' <<<$'primary_hostname = a\nbegin acl\nx:\n  accept hosts = :\nbegin routers\ny:\n  driver = accept\n  smtp_accept_max = 3'
  eq "Exim: only the main part" '>message_size_limit = 20M|>smtp_accept_max = 40 2' "$D $(grep -n '^smtp_accept_max\|^message' $E/exim/configure | tail -1 | cut -d: -f1 | sed 's/3/2/')"

  # ---- TLS 1.2 or newer ----
  t $E/nginx/nginx.conf '| http/ssl_protocols | >=TLSv1.2' <<<$'http {\n  ssl_protocols TLSv1.2 TLSv1.3;\n}'; eq "TLS: a good list stays" " 1" "$D $(said 'ssl_protocols: now TLSv1.2 TLSv1.3, .* - ok')"
  t $E/nginx/nginx.conf '| http/ssl_protocols | >=TLSv1.2' <<<$'http {\n  ssl_protocols TLSv1 TLSv1.2;\n}'; eq "TLS: a weak one" '<  ssl_protocols TLSv1 TLSv1.2;|>  ssl_protocols TLSv1.2 TLSv1.3;' "$D"
  t $E/apache2/s.conf '| SSLProtocol | >=TLSv1.2' <<<'SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1'; eq "TLS: Apache, taken away one by one" "" "$D"
  t $E/apache2/s.conf '| SSLProtocol | >=TLSv1.2' <<<'SSLProtocol all -SSLv3'; eq "TLS: Apache" '<SSLProtocol all -SSLv3|>SSLProtocol -all +TLSv1.2 +TLSv1.3' "$D"
  t $E/postfix/main.cf '| smtpd_tls_protocols | >=TLSv1.2' '| smtp_tls_protocols | >=TLSv1.2' '| lmtp_tls_protocols | >=TLSv1.2' <<<$'smtpd_tls_protocols = >=TLSv1.2\nsmtp_tls_protocols = !SSLv2, !SSLv3\nlmtp_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1'
  eq "TLS: Postfix" '<smtp_tls_protocols = !SSLv2, !SSLv3|>smtp_tls_protocols = >=TLSv1.2' "$D"

  # ---- a bound without a unit, a value with one ----
  t $E/haproxy/haproxy.cfg '| defaults/timeout client | <=30' '| defaults/timeout server | <=30' '| defaults/timeout connect | <=300' <<<$'defaults\n  timeout client 60s\n  timeout server 20s\n  timeout connect 10m'
  eq "60s and <=30: the unit stays; 10m and <=300: said" '<  timeout client 60s|>  timeout client 30s 1 1' "$D $(said 'timeout server: now 20s, wanted <=30 - ok') $(said 'the value there has a unit')"
  t $F/n.conf '| a | <=10' '| b | <=10M' '| c | >=5' '| d | <=10' '| e | <=1048576' '| f | <=0077' <<<$'a = -1\nb = 5242880\nc = unlimited\nd = "8"\ne = 1M\nf = 022'
  eq "bounds: no limit, a word, quotes, bytes" '<a = -1|<b = 5242880|<c = unlimited|>a = 10|>b = 10M|>c = 5' "$D"
  t $E/mysql/conf.d/server.cnf '| [mysqld]max-connections | <=100' '| [mysqld]skip-networking | -' '| [mysqld]local-infile | 0' <<<$'[mysqld]\nmax_connections = 500\nlocal_infile = ON\n[mariadb]\nmax_connections = 900'
  eq "MySQL: - and _ are the same; another section it reads is named" '<max_connections = 500|<local_infile = ON|>max_connections = 100|>local_infile = 0|>skip-networking 1' "$D $(said '\[mariadb\]max_connections too: now 900, wanted <=100')"
  t $E/haproxy/haproxy.cfg '| listen s/stats auth | bob:N3w-S3cret' <<<$'listen s\n  stats auth bob:0ld-S3cret'; eq "HAProxy: stats auth is a password" "1 0" "$(grep -c N3w-S3cret $E/haproxy/haproxy.cfg) $(cat "$OUT" "$HW/audit" "$HW"/state/cp-log-*.txt | grep -cE '0ld-S3cret|N3w-S3cret')"
  t $E/nginx/nginx.conf '| http/server/location </a b>/deny | all' '| http/server/location </admin>/deny | all' <<<$'http {\n  server {\n    location "/a b" { return 200; }\n  }\n}'
  eq "nginx: <...> keeps a name together and is not written" '<    location "/a b" { return 200; }|>    location "/a b" { return 200; deny all; }|>    location /admin {|>      deny all;|>    }' "$D"

  # ---- another file that sets the key too ----
  mkdir -p $E/qb/conf.d; printf '[a]\nx = 9\ny = 1\n' >$E/qb/conf.d/z.conf; t $E/qb/main.conf '| [a]x | <=5' '| [a]y | 1' <<<$'[a]\nx = 3\ny = 1'
  printf '[a]\nx = 9\n' >$E/qb/other.conf; app_run --audit   # a file beside it that it does not name
  eq "another file sets it to something else: said" "0 1 0" "$(said other.conf) $(said 'conf.d/z.conf sets \[a\]x too: now 9, wanted <=5') $(said 'sets \[a\]y too')"
  rm $E/qb/other.conf; t $E/qb/main.conf '| [a]x | <=5' "qa-prog | $E/qb/conf.d/z.conf | [a]x | <=5" <<<$'[a]\nx = 3'; eq "... named for both files: nothing to say" "0 1" "$(said ' too: now') $(grep -c '^x = 5' $E/qb/conf.d/z.conf)"

  # ---- nearly right entries ----
  t $F/m.conf '| mode | 640' '| owner | root:qasvc' '| mode 600 |' '| [x | 1' '| - | 1' "* | $F/m.conf | a | 1" '$(touch /tmp/pwn) | '"$F/m.conf | a | 1" "qa-prog | $F/m.conf | \$(touch /tmp/pwn) | \`touch /tmp/pwn\`" <<<'a = 1'
  eq "mode and owner as a key: said" "1 1 600 root:root" "$(said 'write "mode 640" as KEY') $(said 'write "owner root:qasvc" as KEY') $(mode $F/m.conf)"
  eq "half a key, half a service: said" "2 2 no" "$(said 'the KEY is not complete') $(said 'SERVICE is the name of') $([[ -e /tmp/pwn ]] && echo yes || echo no)"
  t $E/openldap/slapd.conf '| rootpw | N3w-S3cret' <<<$'rootpw 0ld-S3cret\nsuffix dc=x'; eq "a password under another name" "1 0" "$(grep -c '^rootpw N3w' $E/openldap/slapd.conf) $(cat "$OUT" "$HW/audit" "$HW"/state/cp-log-*.txt | grep -cE '0ld-S3cret|N3w-S3cret')"
done
sys=freebsd; chmod 666 /etc/rc.conf; t /etc/rc.conf 'qa-prog | /etc/rc.conf | mode 644' <<<'qa="1"'; eq "the mode of rc.conf" "644 root:root" "$(mode /etc/rc.conf)"
sys=linux; t $F/z.conf 'qa-prog | unit | Environment | A=1' '| a | 2' <<<'a = 1'; eq "a unit's list is not replaced by one line" "1 2" "$(said 'Environment is a property that several lines add to') $(app_v a $F/z.conf)"
apps_end
