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
eq "local_infile edited in place" "local-infile = 0" "$(grep -E '^local' "$MY_ETC/mariadb.conf.d/50-server.cnf")"
eq "comment left alone" "#local-infile = 0" "$(grep -E '^#local' "$MY_ETC/mariadb.conf.d/50-server.cnf")"
eq "client section also set to 0" "local-infile = 0" "$(grep -E '^local' "$MY_ETC/conf.d/client.cnf")"
eq "no cp file when the key exists" "no" "$([[ -e $MY_ETC/mariadb.conf.d/99-cp-hardening.cnf ]] && echo yes || echo no)"
eq "effective bind after" "127.0.0.1" "$(my_eff bind-address)"
eq "effective local-infile after" "0" "$(my_eff local-infile)"
# a key set nowhere goes into the cp file, read last
printf '[mysqld]\nuser = mysql\n' > "$MY_ETC/mariadb.conf.d/50-server.cnf"; rm "$MY_ETC/conf.d/client.cnf"
eq "unset bind is empty" "" "$(my_eff bind-address)"
my_set bind-address 127.0.0.1
eq "cp file written" "bind-address = 127.0.0.1" "$(grep -E '^bind' "$MY_ETC/mariadb.conf.d/99-cp-hardening.cnf")"
eq "cp file has a section" "[mysqld]" "$(grep -F '[mysqld]' "$MY_ETC/mariadb.conf.d/99-cp-hardening.cnf")"
eq "effective after cp file" "127.0.0.1" "$(my_eff bind-address)"
echo "$pass passed, $fail failed"; (( fail == 0 ))
