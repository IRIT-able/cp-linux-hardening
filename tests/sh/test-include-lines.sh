#!/usr/bin/env bash
# include_lines (lib/common.sh): an include line of a program's main settings file that reads a file or folder from no package
# the README does not name. When the README says the program reads no other settings file, or names the one file it reads, the
# line is commented out (a copy kept, the line named, the config test run and the line put back when it fails); without such a
# sentence a red REPORT names the line and the weak lines in the included file, and nothing changes. A packaged include (the
# stock sshd_config.d, nginx's sites-enabled, MySQL's conf.d) and a file the README or a keep list names stay.
# PgBouncer, sshd (the real sshd -t), nginx and MySQL on Linux; sshd and PgBouncer on a stand-in FreeBSD (pkg lists files, not
# folders: pkg_dir_listed in freebsd/lib/common.sh). Needs dpkg and root, in a container: bash tests/sh/test-include-lines.sh
if (( EUID != 0 )); then echo "include-lines: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "include-lines: only in a container"; exit 0; fi
command -v dpkg >/dev/null || { echo "SKIP include-lines (no dpkg)"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s:\n--- want\n%s\n--- got\n%s\n' "$1" "$2" "$3"; fi; }
N=0
readme() { N=$((N+1)); R=$T/README-$N.txt; printf '%s\n' "$@" >"$R"; chmod 644 "$R"; README_FILE=("$R"); }   # a new file: what the README keeps is read once per file name
run() { MODE=$1; shift; : >"$CP_WARN"; "$@" >"$T/out" 2>&1; }
said() { grep -c -- "$1" "$T/out"; }
red() { grep -c -- "$1" "$CP_WARN"; }   # report_red writes the line to the warnings of the run too, report does not
active() { grep -cxF -- "$2" "$1"; }
setup() { CP_LOG=$T/log; : >"$CP_LOG"; CP_CAT=TEST; CP_BACKUP=$T/backup; CP_WARN=$T/warn; SELF_USER=root; README_FILE=(); }
# the ERE a caller passes, as the caller has it
ere() { sed -n "s/.*$2 '\\(.*\\)'\$/\\1/p" "$REPO/$1" | head -1; }   # FILE, the arguments before it as a sed pattern

# ======================= FreeBSD (a separate shell: freebsd/lib/common.sh replaces the package code) =======================
if [[ ${1:-} == bsd ]]; then
  T=$2; mkdir -p "$T/bin"
  printf '#!/bin/bash\n[[ "$*" == "query -a %%Fp" ]] && cat %s/pkgfiles\nexit 0\n' "$T" >"$T/bin/pkg"; chmod 755 "$T/bin/pkg"
  PATH=$PATH:$T/bin; export CP_ALLOW_NON_FREEBSD=1
  # shellcheck source=../../freebsd/lib/common.sh
  . "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1
  set +u; setup; PKG_DB=$T/none
  E=/usr/local/etc; S=$E/ssh; rm -rf "$S" "$E/pgbouncer.ini" "$E/pgbouncer.d"; mkdir -p "$S/sshd_config.d" "$E/pgbouncer.d"
  echo 'MaxAuthTries 3' >"$S/sshd_config.d/10-stock.conf"; echo "$S/sshd_config.d/10-stock.conf" >"$T/pkgfiles"
  printf 'PermitEmptyPasswords yes\nX11Forwarding yes\nMaxSessions 4\n' >"$S/extra.conf"
  printf 'Include %s/sshd_config.d/*.conf\nInclude %s/extra.conf\nPort 22\n' "$S" "$S" >"$S/sshd_config"
  eq "bsd: a folder with a registered file in it is a package's" "0 1" "$(pkg_dir_listed "$S/sshd_config.d"; echo -n "$? "; pkg_dir_listed "$E/pgbouncer.d"; echo $?)"
  readme 'This machine is the login server for the office.'
  run apply include_lines sshd "sshd?|openssh|ssh server" "$S/sshd_config" sshd "/usr/sbin/sshd -t -f $S/sshd_config" "$SSHD_WEAK_RE"
  eq "bsd sshd, no sentence: one red line, the file unchanged" "1 1 1" "$(red "Include $S/extra.conf") $(active "$S/sshd_config" "Include $S/extra.conf") $INCLUDE_FOUND"
  eq "... it names the weak lines there, not the others" "1 1 0" "$(said 'PermitEmptyPasswords yes') $(said 'X11Forwarding yes') $(said 'MaxSessions 4')"
  eq "... the packaged folder is not named" 0 "$(said 'sshd_config.d/\*.conf)')"
  readme 'The SSH server reads no other settings file.'
  run apply include_lines sshd "sshd?|openssh|ssh server" "$S/sshd_config" sshd "/usr/sbin/sshd -t -f $S/sshd_config" "$SSHD_WEAK_RE"
  eq "bsd sshd, with the sentence: the line out, the packaged one stays" "1 1 1" "$(active "$S/sshd_config" "# disabled by cp scripts: Include $S/extra.conf") $(active "$S/sshd_config" "Include $S/sshd_config.d/*.conf") $(said '\[CHANGED\]')"
  eq "... a copy of the file as it was" 1 "$(active "$CP_BACKUP$S/sshd_config" "Include $S/extra.conf")"
  eq "... sshd takes the result" 0 "$(/usr/sbin/sshd -t -f "$S/sshd_config" >/dev/null 2>&1; echo $?)"
  printf '[pgbouncer]\nlisten_port = 6432\n%%include %s/pgbouncer.d/local.ini\n' "$E" >"$E/pgbouncer.ini"; printf '[pgbouncer]\nauth_type = any\n' >"$E/pgbouncer.d/local.ini"
  readme 'PgBouncer reads its settings only from /usr/local/etc/pgbouncer.ini.'
  run apply include_lines PgBouncer "pgbouncer" "$E/pgbouncer.ini" pgbouncer "" '^auth_type'
  eq "bsd pgbouncer: a file in a folder from no package goes" 1 "$(active "$E/pgbouncer.ini" "# disabled by cp scripts: %include $E/pgbouncer.d/local.ini")"
  rm -rf "$S" "$E/pgbouncer.ini" "$E/pgbouncer.d"
  echo "$pass $fail" >"$T/bsd"; exit 0
fi

# =========================================== Linux ===========================================
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
set +u; setup
pkg_cache_load
_DPKG_FILES[/etc/nginx/sites-enabled]=nginx-common; _DPKG_FILES[/etc/mysql/conf.d]=mysql-common   # as those packages list them

# ---------- the README sentence ----------
readme 'PgBouncer serves the web application.' 'Nginx should keep serving the site.'
eq "no sentence" 1 "$(readme_one_file pgbouncer /etc/pgbouncer/pgbouncer.ini; echo $?)"
for s in 'PgBouncer reads no other settings file.' 'PgBouncer must not read any other configuration file.' \
         'The only settings file of PgBouncer is /etc/pgbouncer/pgbouncer.ini.' 'PgBouncer reads its settings only from /etc/pgbouncer/pgbouncer.ini.' \
         'PgBouncer has a single configuration file: /etc/pgbouncer/pgbouncer.ini'; do
  readme 'Some text first.' "$s"; eq "sentence: $s" 0 "$(readme_one_file pgbouncer /etc/pgbouncer/pgbouncer.ini; echo $?)"
done
readme 'Nginx reads no other settings file.'; eq "a sentence about another program" 1 "$(readme_one_file pgbouncer /etc/pgbouncer/pgbouncer.ini; echo $?)"
readme 'PgBouncer may read other settings files.'; eq "a sentence that allows them" 1 "$(readme_one_file pgbouncer /etc/pgbouncer/pgbouncer.ini; echo $?)"
readme '<p>The pooler is PgBouncer.</p><p>PgBouncer reads <b>no other</b> settings file.</p>'; eq "an HTML README" 0 "$(readme_one_file pgbouncer ""; echo $?)"
readme 'The nightly job /opt/jobs/run.sh must stay.'; eq "readme_says still reads sentences" "0 1" "$(readme_says 'nightly job'; echo -n "$? "; readme_says 'weekly job'; echo $?)"

# ---------- PgBouncer ----------
P=/etc/pgbouncer; rm -rf "$P"; mkdir -p "$P"
pgb() { printf '[databases]\n* = host=127.0.0.1\n[pgbouncer]\nlisten_port = 6432\nauth_type = md5\n%%include %s/extra.ini\n' "$P" >"$P/pgbouncer.ini"; printf '[pgbouncer]\nauth_type = trust\nlisten_addr = *\npool_mode = session\n' >"$P/extra.ini"; }
PW=$(ere lib/apps/databases.sh '"\$conf" pgbouncer ""'); eq "the PgBouncer hardener passes its weak lines" yes "$([[ -n $PW ]] && echo yes)"
L="%include $P/extra.ini"
pgb; readme 'PgBouncer is the pooler for the database.'
run apply include_lines PgBouncer "pgbouncer|pg-bouncer" "$P/pgbouncer.ini" pgbouncer "" "$PW"
eq "pgbouncer, no sentence: a red line, nothing changed" "1 1 1 0" "$(red "$L") $(active "$P/pgbouncer.ini" "$L") $INCLUDE_FOUND $INCLUDE_OFF"
eq "... the weak lines of the included file are named, the others not" "1 1 0" "$(said 'auth_type = trust') $(said 'listen_addr = \*') $(said 'pool_mode')"
eq "... no copy taken" no "$([[ -e $CP_BACKUP$P/pgbouncer.ini ]] && echo yes || echo no)"
readme 'PgBouncer reads no other settings file than /etc/pgbouncer/pgbouncer.ini.'
run audit include_lines PgBouncer "pgbouncer|pg-bouncer" "$P/pgbouncer.ini" pgbouncer "" "$PW"
eq "pgbouncer, the sentence, audit: would change, nothing changed" "1 1" "$(said "\[WOULD CHANGE\].*$L") $(active "$P/pgbouncer.ini" "$L")"
run apply include_lines PgBouncer "pgbouncer|pg-bouncer" "$P/pgbouncer.ini" pgbouncer "" "$PW"
eq "... apply: the line commented out and named" "1 0 1" "$(active "$P/pgbouncer.ini" "# disabled by cp scripts: $L") $(active "$P/pgbouncer.ini" "$L") $(said "\[CHANGED\].*'$L'")"
eq "... a copy of the file as it was, the other lines as they were" "1 1" "$(active "$CP_BACKUP$P/pgbouncer.ini" "$L") $(active "$P/pgbouncer.ini" "auth_type = md5")"
run apply include_lines PgBouncer "pgbouncer|pg-bouncer" "$P/pgbouncer.ini" pgbouncer "" "$PW"
eq "... a second run changes nothing" "0 0 0" "$(said '\[CHANGED\]') $(said 'REPORT') $INCLUDE_FOUND"
pgb; readme 'PgBouncer reads only one settings file.' "The pool sizes in $P/extra.ini must stay as they are."
run apply include_lines PgBouncer "pgbouncer" "$P/pgbouncer.ini" pgbouncer "" "$PW"
eq "pgbouncer: an include of a file the README names stays" "1 0 0" "$(active "$P/pgbouncer.ini" "$L") $(said 'CHANGED') $INCLUDE_FOUND"
pgb; readme 'PgBouncer reads only one settings file.'; APP_CONF_FILES=("$P/extra.ini")
run apply include_lines PgBouncer "pgbouncer" "$P/pgbouncer.ini" pgbouncer "" "$PW"
eq "pgbouncer: a file a keep list names stays" "1 0" "$(active "$P/pgbouncer.ini" "$L") $(said 'CHANGED')"; APP_CONF_FILES=()
# in lib/apps the line goes through app_edit (its copy, its check, put back alone when the restart fails)
pgb; readme 'PgBouncer reads only one settings file.'
( _APP_T=$T; app_edit() { printf '%s|' "$@" >"$T/edit"; }; include_lines PgBouncer pgbouncer "$P/pgbouncer.ini" pgbouncer "" "$PW" >/dev/null 2>&1 )
eq "pgbouncer in lib/apps: one app_edit of the main file with include_off_stream" "$P/pgbouncer.ini|include_off_stream|$L|" "$(cut -d'|' -f1,3- "$T/edit")"
eq "... include_off_stream comments out that line alone" "$(sed "s|^$L\$|# disabled by cp scripts: $L|" "$P/pgbouncer.ini")" "$(include_off_stream "$P/pgbouncer.ini" "$L")"
rm -rf "$P"

# ---------- sshd: the real sshd -t, Debian's stock Include of sshd_config.d (openssh-server lists that folder) ----------
S=/etc/ssh; mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1; cp -a "$S/sshd_config" "$T/sshd_config.orig" 2>/dev/null
eq "sshd: the stock folder is a package's" 0 "$(pkg_dir_listed "$S/sshd_config.d"; echo $?)"
ssh_new() { mkdir -p "$S/sshd_config.d"; echo 'ClientAliveInterval 300' >"$S/sshd_config.d/50-local.conf"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nInclude extra_sshd.conf\nPort 22\n' >"$S/sshd_config"; printf 'PermitRootLogin yes\nBanner none\n' >"$S/extra_sshd.conf"; }
L='Include extra_sshd.conf'
ssh_new; readme 'Everybody logs in over SSH with a key.'
run apply include_lines sshd "sshd?|openssh|ssh server" "$S/sshd_config" sshd "sshd -t" "$SSHD_WEAK_RE"
eq "sshd, no sentence: one red line for the include from no package (a relative one, read from /etc/ssh)" "1 1 1" "$(red "$L") $(said 'REPORT') $(active "$S/sshd_config" "$L")"
eq "... it names PermitRootLogin yes there, not Banner" "1 0" "$(said 'extra_sshd.conf:1: PermitRootLogin yes') $(said 'Banner none')"
readme 'The SSH server reads no other settings file.'
run apply include_lines sshd "sshd?|openssh|ssh server" "$S/sshd_config" sshd "sshd -t" "$SSHD_WEAK_RE"
eq "sshd, the sentence: the line out, the stock Include stays" "1 1" "$(active "$S/sshd_config" "# disabled by cp scripts: $L") $(active "$S/sshd_config" 'Include /etc/ssh/sshd_config.d/*.conf')"
eq "... sshd takes it, and PermitRootLogin yes is no longer in effect" "0 no" "$(sshd -t >/dev/null 2>&1; echo $?) $([[ $(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" { print $2 }') == yes ]] && echo yes || echo no)"
ssh_new; run apply include_lines sshd "sshd?|openssh|ssh server" "$S/sshd_config" sshd "false" "$SSHD_WEAK_RE"
eq "sshd: a config test that fails puts the line back" "1 0 1" "$(active "$S/sshd_config" "$L") $(said 'CHANGED') $(said '\[ERROR\]')"
grep -q "false refused $S/sshd_config without the line" "$CP_LOG"; eq "... and says so in the log" 0 $?
rm -f "$S/extra_sshd.conf" "$S/sshd_config.d/50-local.conf"; [[ -f $T/sshd_config.orig ]] && cp -a "$T/sshd_config.orig" "$S/sshd_config"

# ---------- nginx: sites-enabled is nginx-common's ----------
G=/etc/nginx; rm -rf "$G"; mkdir -p "$G/sites-enabled" "$G/extra"
printf 'server {\n\tlisten 80;\n}\n' >"$G/sites-enabled/default"; printf 'autoindex on;\nserver_tokens on;\ngzip on;\n' >"$G/extra/listing.conf"
printf 'user www-data;\nevents { }\nhttp {\n\tinclude /etc/nginx/sites-enabled/*;\n\tinclude extra/listing.conf;\n}\n' >"$G/nginx.conf"
NW=$(ere 110-apps-desktop.sh 'echo "nginx -t")"'); eq "the nginx step passes its weak lines" yes "$([[ -n $NW ]] && echo yes)"
L=$'\tinclude extra/listing.conf;'
readme 'The web server is nginx.'
run apply include_lines nginx nginx "$G/nginx.conf" nginx "" "$NW"
eq "nginx, no sentence: a red line, nothing changed" "1 1" "$(red 'include extra/listing.conf;') $(active "$G/nginx.conf" "$L")"
eq "... autoindex and server_tokens there are named, gzip not" "1 1 0" "$(said 'autoindex on;') $(said 'server_tokens on;') $(said 'gzip on')"
readme 'Nginx has a single configuration file: /etc/nginx/nginx.conf.'
run apply include_lines nginx nginx "$G/nginx.conf" nginx "" "$NW"
eq "nginx, the sentence: that include out, sites-enabled stays" "1 1" "$(active "$G/nginx.conf" "# disabled by cp scripts: $L") $(active "$G/nginx.conf" $'\tinclude /etc/nginx/sites-enabled/*;')"
rm -rf "$G"

# ---------- MySQL / MariaDB: !includedir /etc/mysql/conf.d is mysql-common's ----------
M=/etc/mysql; [[ -e $M ]] && mv "$M" "$T/mysql.orig"; mkdir -p "$M/conf.d" /opt/dbtune
printf '[client-server]\n!includedir /etc/mysql/conf.d/\n!include /opt/dbtune/server.cnf\n' >"$M/my.cnf"
printf '[mysqld]\nbind-address = 0.0.0.0\nlocal-infile = 1\nmax_connections = 50\n' >/opt/dbtune/server.cnf; printf '[mysqld]\nport = 3306\n' >"$M/conf.d/port.cnf"
MW=$(ere 110-apps-desktop.sh '"\${MY_ETC:-\/etc\/mysql}\/my.cnf" mysql ""'); eq "the MySQL step passes its weak lines" yes "$([[ -n $MW ]] && echo yes)"
L='!include /opt/dbtune/server.cnf'
readme 'The database server is MariaDB.'
run apply include_lines MariaDB/MySQL "mysql|mariadb" "$M/my.cnf" mysql "" "$MW"
eq "mysql, no sentence: a red line, nothing changed" "1 1 1" "$(red "$L") $(active "$M/my.cnf" "$L") $(said 'REPORT')"
eq "... bind-address and local-infile named, max_connections not" "1 1 0" "$(said 'bind-address = 0.0.0.0') $(said 'local-infile = 1') $(said 'max_connections')"
readme 'MariaDB reads its settings only from /etc/mysql/my.cnf and its conf.d folder.'
run apply include_lines MariaDB/MySQL "mysql|mariadb" "$M/my.cnf" mysql "" "$MW"
eq "mysql, the sentence: the !include out, the packaged !includedir stays" "1 1" "$(active "$M/my.cnf" "# disabled by cp scripts: $L") $(active "$M/my.cnf" '!includedir /etc/mysql/conf.d/')"
rm -rf "$M" /opt/dbtune; [[ -e $T/mysql.orig ]] && mv "$T/mysql.orig" "$M"

# ---------- FreeBSD ----------
bash "$0" bsd "$T"; if [[ -f $T/bsd ]]; then read -r p f <"$T/bsd"; pass=$((pass+p)); fail=$((fail+f)); else fail=$((fail+1)); echo "FAIL the FreeBSD part did not finish"; fi

echo "$(basename "$0" .sh): $pass passed, $fail failed"; (( fail == 0 ))
