#!/usr/bin/env bash
# lib/apps/mail.sh: its own editors and checks on sample text, with every awk there is. The programs themselves are tested in
# test-app-mail-cyrus.sh, -courier.sh, -rspamd.sh, -clamav.sh, -amavis.sh and -opendmarc.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need original-awk original-awk gawk mawk
OS=functions; F=$HW/x; K=$HW/pkg; mkdir -p $K "$HW/awk" /usr/local/bin
in_list() { local x=$1 y; shift; for y; do [[ $x == "$y" ]] && return 0; done; return 1; }
is_pkg_file() { [[ $1 == /usr/bin/* || $1 == /bin/* || $1 == /usr/sbin/* || $1 == $K/ok* ]]; }
app_opt() { [[ -n ${!1+x} ]] || printf -v "$1" '%s' "${2:-}"; }; app_opt_list() { declare -p "$1" >/dev/null 2>&1 || eval "$1=()"; }; app_register() { :; }
APP_OS=linux; . "$REPO/lib/apps/mail.sh"

# ---- which commands count as foreign ----
for x in "$K/ok" "$K/own" "$K/dir/one" "$K/kept"; do mkdir -p "${x%/*}"; printf '#!/bin/sh\n' >"$x"; chmod 755 "$x"; done; MAIL_KEEP_PROGRAMS=("$K/kept")
a() { mail_alien "$1" && echo "${REPLY#"$K"/}" || echo -; }
eq "from a package" - "$(a "$K/ok -t %v")"; eq "from none" own "$(a "$K/own %v")"; eq "missing, but in no package" gone "$(a "$K/gone")"
eq "the README's" - "$(a "$K/kept x")"; eq "handed to a shell" own "$(a "/bin/sh -c '$K/ok; $K/own'")"; eq "run-parts" dir/one "$(a "/usr/bin/run-parts $K/dir")"
eq "netcat" nc "$(a "/bin/sh -c 'nc -l 99'")"; eq "netcat by its path" /usr/bin/ncat "$(a '/usr/bin/ncat -l 99')"; eq "a plain word" - "$(a 'EXIT_1')"
eq "log file of a shell command" - "$(a '/bin/sh -c "echo x >> /var/log/dpkg.log"')"; eq "bash's own connections" /dev/tcp/192.0.2.1/9 "$(a '/bin/bash -c "cat < /dev/tcp/192.0.2.1/9"')"
eq "a variable first" own "$(a "X=1 $K/own")"

# ---- what goes back to the account: folders of the service only ----
mkdir -p /var/imap /var/spool/imap /srv/qa; for x in /var/imap /var/log /srv/qa; do touch $x/qa; done
app_do() { echo "${*:4}"; }; eq "own folders" "nobody /var/imap /var/spool/imap /srv/qa" "$(mail_take nobody /var/imap/ /var/spool/imap /var/log /var/run/ /var/spool /var/spool/cron /etc /var/../etc /srv/qa)"

mkdir -p /srv/other/own; touch /srv/other/own/x; chown daemon /srv/other/own/x; eq "a folder with files of another service stays" "nobody /srv/other/own2" "$(mkdir -p /srv/other/own2; touch /srv/other/own2/x; mail_take nobody /srv/other /srv/other/own2)"; rm -rf /srv/other

APP_OS=freebsd; is_pkg_file() { false; }; eq "FreeBSD without base packages: its own programs are no strangers" "- /usr/local/bin/x" "$(a /usr/sbin/sendmail) $(a /usr/local/bin/x)"
is_pkg_file() { [[ $1 == /bin/sh ]]; }; eq "FreeBSD with them: an extra file is one" "- /usr/sbin/extra" "$(a /bin/sh) $(a /usr/sbin/extra)"; APP_OS=linux

eq "words" "cyrus anna" "$(mail_words '  cyrus  anyone anna ' '^(anyone|anonymous)$')"
eq "Cyrus rights" "anyone lrs bob lrswipkxtea anyone p anyone lrs|anyone read" "$(cyrus_imapd_acl 'anyone lrswx bob lrswipkxtea anonymous lrs anyone p anyone all')|$(cyrus_imapd_acl 'anyone read')"
eq "OpenDMARC sockets" "0 0 1 1 1 0" "$(for s in inet:8893 inet:8893@0.0.0.0 inet:8893@localhost local:/run/x inet6:8893@::1 inet6:8893@::; do opendmarc_open $s; echo $?; done | paste -sd' ' -)"

for w in mawk gawk original-awk; do
  command -v $w >/dev/null || { echo "  $w is not here"; continue; }; OS=$w; ln -sf "$(command -v $w)" "$HW/awk/awk"; PATH=$HW/awk:$PATH; hash -r
  n() { printf '%s\n' "$1" >$F; mail_nets_stream $F "${@:2}" >$F.2; cat $F.2; mail_nets_stream $F.2 "${@:2}" | cmp -s - $F.2 || echo "NOT STABLE"; }
  u() { n "$1" 'secure_ip|local_addrs' ucl 127.0.0.1 ::1; }
  eq "ucl one value" 'secure_ip = "127.0.0.1"; # x' "$(u 'secure_ip = "0.0.0.0/0"; # x')"
  eq "ucl star, colon" 'secure_ip: "127.0.0.1"' "$(u 'secure_ip: "*"')"
  eq "ucl list" 'secure_ip = ["127.0.0.1", "::1", "192.0.2.1"];' "$(u 'secure_ip = ["::/0", "192.0.2.1"];')"
  eq "ucl list without quotes" 'local_addrs = [127.0.0.1, "::1", 10.0.0.0/8, fe80::/10, fc00::/7];' "$(u 'local_addrs = [0.0.0.0/0, 10.0.0.0/8, fe80::/10, fc00::/7];')"
  eq "ucl in a block" 'worker "controller" { count = 1; secure_ip = "127.0.0.1"; x = "0.0.0.0/0"; }' "$(u 'worker "controller" { count = 1; secure_ip = "0.0.0.0/0"; x = "0.0.0.0/0"; }')"
  eq "ucl over lines" $'secure_ip = [\n  "127.0.0.1", "::1",\n  "192.0.2.1"\n];\nbind = "0.0.0.0/0";' "$(u $'secure_ip = [\n  "128.0.0.0/1",\n  "192.0.2.1"\n];\nbind = "0.0.0.0/0";')"
  eq "ucl comment and other keys" $'# secure_ip = "0.0.0.0/0";\nmy_secure_ip = "0.0.0.0/0";\nsecure_ip = "10.0.0.0/8";' "$(u $'# secure_ip = "0.0.0.0/0";\nmy_secure_ip = "0.0.0.0/0";\nsecure_ip = "10.0.0.0/8";')"
  eq "ucl without =, and +=" 'secure_ip "127.0.0.1"; # 0/0|secure_ip 127.0.0.1;|secure_ip += "127.0.0.1";' "$(u $'secure_ip "0.0.0.0/0"; # 0/0\nsecure_ip 0.0.0.0/0;\nsecure_ip += "0.0.0.0/0";' | paste -sd'|' -)"
  p() { n "$1" inet_acl perl 127.0.0.1 '[::1]'; }
  eq "perl qw" '@inet_acl = qw( 127.0.0.1 [::1] 192.0.2.8);' "$(p '@inet_acl = qw( 0/0 192.0.2.8);')"
  eq "perl strings" "@inet_acl = ('127.0.0.1', '[::1]', '10.0.0.0/8');" "$(p "@inet_acl = ('0.0.0.0/0', '10.0.0.0/8');")"
  eq "perl in a policy bank" "  inet_acl => [qw( 127.0.0.1 [::1] )]," "$(p '  inet_acl => [qw( [::]/0 )],')"
  eq "perl unchanged" '@inet_acl = qw( 127.0.0.1 [::1] [FE80::]/10 );  # 0.0.0.0/0' "$(p '@inet_acl = qw( 127.0.0.1 [::1] [FE80::]/10 );  # 0.0.0.0/0')"
  eq "perl push" 'push(@inet_acl, "127.0.0.1", "[::1]", "192.0.2.8");' "$(p 'push(@inet_acl, "0.0.0.0/0", "192.0.2.8");')"
  printf 'a = 1;\nb = 2;' >$F; eq "no line end at the end: not a change" 0 "$(mail_same $F mail_nets_stream secure_ip ucl 127.0.0.1 | cmp -s - $F; echo $?)"
  printf 'a = 1;\nsecure_ip = "0/0";' >$F; eq "... and changed all the same" 'secure_ip = "127.0.0.1";' "$(mail_same $F mail_nets_stream secure_ip ucl 127.0.0.1 | tail -1)"
  s() { printf '%s\n' "$1" >$F; amavis_scalar $F "${@:2}"; }
  eq "perl value" "  \$x = 'vscan';   # who" "$(s "  \$x = \"root\";   # who" x "'vscan'" '^root$')"
  eq "perl: other values, names and comparisons stay" $'$x = "vscan";\n$xy = "root";\n# $x = "root";\n$x == "root";' "$(s $'$x = "vscan";\n$xy = "root";\n# $x = "root";\n$x == "root";' x "'vscan'" '^root$')"
  eq "perl: several in one line" "\$a=1; \$x = 'vscan';\$y=2; # \$x = 'root';" "$(s "\$a=1; \$x = 'root';\$y=2; # \$x = 'root';" x "'vscan'" '^root$')"
  printf '$a = "1"; $x=undef; $xy = 5;\n@x = "wheel" ;\n# $x = 3;\n' >$F; _APP_LAYERS=($F); eq "perl: values read" "undef wheel 1 1" "$(amavis_get x) $(amavis_get @x) $(amavis_get a) $(amavis_get b >/dev/null; echo $?)"
  g() { printf '%s\n' "$1" >$F; rspamd_ucl get $F "${@:2}" | paste -sd'|' -; }; t() { printf '%s\n' "$1" >$F; rspamd_ucl set $F "${@:2}"; }
  eq "ucl read: every way to write it" 'a|b c|d|e|f;1|g|' "$(g $'pw = "a"\npw: "b c";\npw d;\n"pw"="e"; pw "f;1"; pw=g # x\n# pw = "n";\n/* pw = "n";\npw = "n"; */ xpw = "n"; x = pw;\npw = "";\nPW = "n"' '' pw)"
  eq "ucl read: a list" 'a|b/8|c' "$(g $'pw = [ "a", b/8, # n\n "c" ];\nx = [ "n" ];' '' pw)"
  eq "ucl read: addresses" '::1|fd00::/8|*:1|localhost:2' "$(g $'pw = [::1, fd00::/8];\npw = "*:1", pw = localhost:2;' '' pw)"
  B=$'x { pw = "n"; }\nworker "controller" {\n  a { pw = "n"; }\n  bind = "*:1"; pw = "";\n}\nworker "normal"\n{ pw = "s"; }\nlog =<<EOD\npw = "n" {\nEOD\npw = "t"'
  eq "ucl read: only in its section" '|s|t' "$(g "$B" 'worker controller' pw)|$(g "$B" 'worker normal' pw)|$(g "$B" '' pw)"; eq "ucl read: not there" 1 "$(g "$B" '' nn >/dev/null; rspamd_ucl get $F '' nn; echo $?)"
  eq "ucl set: one value, the rest as it was" "${B/'pw = ""'/'pw = "N;"'}" "$(t "$B" 'worker controller' pw '"N;"' '^$')"
  eq "ucl add: only where none of the keys is" $'w "c" { N = 1; a = 1; }\nw "c" { z = 2; }\nw "d" { }\nw "c"\n{ N = 1;\n}|2' "$(printf 'w "c" { a = 1; }\nw "c" { z = 2; }\nw "d" { }\nw "c"\n{\n}\n' >$F; rspamd_ucl add $F 'w c' N 1 '^z$')|$(rspamd_ucl have $F 'w c' N 1 '^z$')"
  eq "ucl set: every way to write it" $'pw: "N"; pw "N"; pw = "N" # x\npw = "keep"; /* pw = ""; */' "$(t $'pw: ""; pw ""; pw = "" # x\npw = "keep"; /* pw = ""; */' '' pw '"N"' '^$')"
  printf 'START {\n  recover cmd="ctl_cyrusdb -r"\n}\nSERVICES {\n  imap cmd="imapd -U 30" listen="imap" prefork=0\n  # pop3 cmd="pop3d" listen="pop3"\n  x listen=99 cmd=/opt/x\n}\n' >$F
  eq "cyrus.conf" 'START recover ctl_cyrusdb -r |SERVICES imap imapd -U 30 imap|SERVICES x /opt/x 99' "$(cyrus_imapd_parts $F | tr '\037' ' ' | paste -sd'|' -)"
  printf 'control_socket = "$DBDIR/rspamd.sock mode=0666 owner=x";\n#control_socket = "a mode=0666";\n' >$F; eq "control socket" 'control_socket = "$DBDIR/rspamd.sock mode=0600 owner=x";|#control_socket = "a mode=0666";' "$(rspamd_sock_stream $F | paste -sd'|' -)"
  printf 'control_socket = "$DBDIR/rspamd.sock mode=0660";\n' >$F; eq "control socket for a group" "" "$(rspamd_sock_stream $F | diff - $F)"
  printf 'ExcludePath ^/a b\n#ExcludePath x\nexcludepath /c \n' >$F; eq "repeated keys" "^/a b|/c" "$(mail_values $F ExcludePath | paste -sd'|' -)"
  printf 'a\n0.0.0.0/0  # all\n::/0\n128.0.0.0/1\n10.0.0.0/8 # ours\nfe80::/10\n' >$F; eq "ignored hosts" "a|127.0.0.1|::1|10.0.0.0/8 # ours|fe80::/10" "$(opendmarc_hosts $F | paste -sd'|' -)"
done

# ---- a program that is not there is not mentioned ----
OS=linux; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(cyrus-imapd rspamd amavis opendmarc)'; command -v rspamd >/dev/null || { app_run --audit; eq "not installed: silent" 0 "$(grep -cE 'Rspamd|Amavis|OpenDMARC' "$OUT")"; }
apps_end
