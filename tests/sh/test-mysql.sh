#!/usr/bin/env bash
# Offline: the MariaDB option-file helpers (my_eff, my_set). A fake /etc/mysql tree and a stub my_print_defaults.
# Run: bash tests/sh/test-mysql.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st" MY_ETC="$T/mysql" MY_PRINT_DEFAULTS="$T/mpd"
. "$REPO/lib/common.sh"; set +eu
backup_file() { :; }
# stub: print --key=value for every key=value line under [mysqld]/[server]/[mariadb] sections, files in read order
cat > "$T/mpd" <<'S'
#!/bin/sh
for f in "$MY_ETC"/my.cnf "$MY_ETC"/conf.d/*.cnf "$MY_ETC"/mariadb.conf.d/*.cnf; do [ -f "$f" ] && cat "$f"; done |
awk '/^\[/{on=($0 ~ /^\[(mysqld|server|mariadb)\]/); next} on && /^[[:space:]]*[a-z]/ {gsub(/[[:space:]]*=[[:space:]]*/,"="); gsub(/^[[:space:]]+|[[:space:]]+$/,""); print "--" $0}'
S
chmod +x "$T/mpd"
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p "$MY_ETC/mariadb.conf.d" "$MY_ETC/conf.d"
printf '[client-server]\n' > "$MY_ETC/my.cnf"
printf '[mysqld]\nuser = mysql\nbind-address = 0.0.0.0\n#local-infile = 0\nlocal_infile = 1\n' > "$MY_ETC/mariadb.conf.d/50-server.cnf"
printf '[client]\nlocal-infile = 1\n' > "$MY_ETC/conf.d/client.cnf"
eq "effective bind before" "0.0.0.0" "$(my_eff bind-address)"
eq "effective local-infile (underscore spelling)" "1" "$(my_eff local-infile)"
my_set bind-address 127.0.0.1; my_set local-infile 0
eq "bind edited in place" "bind-address = 127.0.0.1" "$(grep -E '^bind' "$MY_ETC/mariadb.conf.d/50-server.cnf")"
eq "local_infile edited in place, its spelling kept" "local_infile = 0" "$(grep -E '^local' "$MY_ETC/mariadb.conf.d/50-server.cnf")"
eq "comment left alone" "#local-infile = 0" "$(grep -E '^#local' "$MY_ETC/mariadb.conf.d/50-server.cnf")"
eq "client section also set to 0" "local-infile = 0" "$(grep -E '^local' "$MY_ETC/conf.d/client.cnf")"
eq "no cp file when the key exists" "no" "$([[ -e $MY_ETC/mariadb.conf.d/99-cp-hardening.cnf ]] && echo yes || echo no)"
eq "effective bind after" "127.0.0.1" "$(my_eff bind-address)"
eq "effective local-infile after" "0" "$(my_eff local-infile)"
# an indented key keeps its indent and its spelling
printf '[mysqld]\n  max_allowed_packet = 1G\n' > "$MY_ETC/conf.d/indent.cnf"
my_set max-allowed-packet 16M
eq "indented key: indent and underscores kept" "  max_allowed_packet = 16M" "$(grep -E 'max' "$MY_ETC/conf.d/indent.cnf")"
rm "$MY_ETC/conf.d/indent.cnf"
# a key set nowhere goes into the cp file, read last
printf '[mysqld]\nuser = mysql\n' > "$MY_ETC/mariadb.conf.d/50-server.cnf"; rm "$MY_ETC/conf.d/client.cnf"
eq "unset bind is empty" "" "$(my_eff bind-address)"
my_set bind-address 127.0.0.1
eq "cp file written" "bind-address = 127.0.0.1" "$(grep -E '^bind' "$MY_ETC/mariadb.conf.d/99-cp-hardening.cnf")"
eq "cp file has a section" "[mysqld]" "$(grep -F '[mysqld]' "$MY_ETC/mariadb.conf.d/99-cp-hardening.cnf")"
eq "effective after cp file" "127.0.0.1" "$(my_eff bind-address)"
# MySQL's my_print_defaults does not know --mysqld: it fails, and is asked for the groups by name
cat > "$T/mpd-mysql" <<'S'
#!/bin/sh
case $1 in --*) echo "my_print_defaults: [ERROR] unknown option '$1'." >&2; exit 1 ;; esac
for f in "$MY_ETC"/my.cnf "$MY_ETC"/conf.d/*.cnf "$MY_ETC"/mariadb.conf.d/*.cnf; do [ -f "$f" ] && cat "$f"; done |
awk -v g=" $* " '/^\[/{s=$0; gsub(/[][]/,"",s); on=index(g, " " s " "); next} on && /^[[:space:]]*[a-z]/ {gsub(/[[:space:]]*=[[:space:]]*/,"="); gsub(/^[[:space:]]+|[[:space:]]+$/,""); print "--" $0}'
S
chmod +x "$T/mpd-mysql"; MY_PRINT_DEFAULTS="$T/mpd-mysql"
eq "MySQL: the value is read through the group names" "127.0.0.1" "$(my_eff bind-address)"
printf '[mysqld]\nlocal_infile = 0\n[client]\nbind-address = 10.20.30.9\n' > "$MY_ETC/conf.d/z.cnf"
eq "MySQL: only the server's groups count" "127.0.0.1 0" "$(my_eff bind-address) $(my_eff local-infile)"
echo "$pass passed, $fail failed"; (( fail == 0 ))
