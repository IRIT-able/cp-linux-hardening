#!/usr/bin/env bash
# firebird_conf_stream, firebird_dbconf_stream and firebird_db_dirs (lib/common.sh), used by 50-services.sh: weak
# active Firebird 3 settings go back to safe ones and DatabaseAccess is restricted to the database folders. With
# firebird3.0-server installed, the stock files change only in DatabaseAccess.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/lib/common.sh" >/dev/null 2>&1; set +u
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '#AuthServer = Srp' 'AuthServer = Legacy_Auth, Srp' 'WireCrypt = Disabled' 'UdfAccess = Full' 'ExternalFileAccess = Full' \
  'DatabaseAccess = Full' 'Redirection = true' 'RemoteBindAddress = 0.0.0.0' >"$T/firebird.conf"
firebird_conf_stream "$T/firebird.conf" "/var/lib/firebird/3.0/data;/srv/qa/db" >"$T/o"
g() { awk -v k="$1" '!/^[ \t]*#/ {kk=$0; sub(/[ \t]*=.*/,"",kk); if (kk==k) {v=$0; sub(/^[^=]*=[ \t]*/,"",v); print v}}' "$2"; }
eq "Legacy_Auth dropped" "Srp" "$(g AuthServer "$T/o")"
eq "wire encryption on" "Enabled" "$(g WireCrypt "$T/o")"
eq "no outside libraries" "None" "$(g UdfAccess "$T/o")"
eq "no outside files" "None" "$(g ExternalFileAccess "$T/o")"
eq "databases only in their folders" "Restrict /var/lib/firebird/3.0/data;/srv/qa/db" "$(g DatabaseAccess "$T/o")"
eq "no redirection" "false" "$(g Redirection "$T/o")"
eq "the bind address the README keeps is kept" "0.0.0.0" "$(g RemoteBindAddress "$T/o")"
eq "a comment is kept" 1 "$(grep -c '^#AuthServer = Srp$' "$T/o")"
printf 'AuthServer = Legacy_Auth\n' >"$T/b.conf"; eq "only Legacy_Auth becomes Srp" "Srp" "$(firebird_conf_stream "$T/b.conf" "" | g AuthServer /dev/stdin)"
printf '#DatabaseAccess = Full\n' >"$T/c.conf"; eq "the default Full is restricted" "Restrict /x" "$(firebird_conf_stream "$T/c.conf" /x | g DatabaseAccess /dev/stdin)"
eq "no folders: DatabaseAccess left" "" "$(firebird_conf_stream "$T/c.conf" "" | g DatabaseAccess /dev/stdin)"
firebird_conf_stream "$T/o" "/var/lib/firebird/3.0/data;/srv/qa/db" >"$T/o2"; eq "a hardened file is unchanged" 1 "$(cmp -s "$T/o" "$T/o2" && echo 1)"
printf '%s\n' 'employee.fdb = $(dir_sampleDb)/employee.fdb' 'stock = /srv/qa/db/stock.fdb' 'security.db = $(dir_secDb)/security3.fdb' '{' \
  '	RemoteAccess = true' '	DefaultDbCachePages = 50' '}' 'other = /srv/qa/db/other.fdb' '{' '	RemoteAccess = true' '}' >"$T/databases.conf"
firebird_dbconf_stream "$T/databases.conf" >"$T/d"
eq "security.db not readable over the network" "	RemoteAccess = false" "$(sed -n 5p "$T/d")"
eq "another database's block is left" "	RemoteAccess = true" "$(sed -n 10p "$T/d")"
eq "folders: aliased paths, no \$(...) ones" "/srv/qa/db" "$(FIREBIRD_DB_DIRS= firebird_db_dirs "$T/databases.conf" | tr ';' '\n' | grep -v '^/var/lib/firebird' | sort -u | paste -sd';')"
eq "FIREBIRD_DB_DIRS replaces them" "/a;/b" "$(FIREBIRD_DB_DIRS='/a;/b' firebird_db_dirs "$T/databases.conf")"
printf '%s\n' 'databaseaccess = Full' 'authserver = Srp Legacy_Auth # old clients' 'WireCrypt = "Disabled"' 'DatabaseAccess = Restrict /srv' >"$T/f.conf"; firebird_conf_stream "$T/f.conf" /x >"$T/f1"
eq "the first line of a key counts, in any case, with a comment or quotes" "DatabaseAccess = Restrict /x|AuthServer = Srp|WireCrypt = Enabled" "$(grep -v '^#' "$T/f1" | paste -sd'|')"
eq "... and a second pass changes nothing" "" "$(diff "$T/f1" <(firebird_conf_stream "$T/f1" /x))"
if [[ -f /etc/firebird/3.0/firebird.conf ]]; then
  eq "stock firebird.conf: only DatabaseAccess changes" "1" "$(diff <(firebird_conf_stream /etc/firebird/3.0/firebird.conf /x) /etc/firebird/3.0/firebird.conf | grep -c '^<')"
  eq "stock databases.conf unchanged" 1 "$(cmp -s <(firebird_dbconf_stream /etc/firebird/3.0/databases.conf) /etc/firebird/3.0/databases.conf && echo 1)"
fi
if (( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]]; then
  mkdir -p /qa-data/shop; : >/qa-data/shop/till.fdb; : >/qa-top.fdb
  eq "a database outside /srv and /opt counts, one in / opens nothing" "1 0" "$(firebird_db_dirs "$T/none" | tr ';' '\n' | grep -cx /qa-data/shop) $(firebird_db_dirs "$T/none" | tr ';' '\n' | grep -cx /)"; rm -rf /qa-data /qa-top.fdb
  id firebird >/dev/null 2>&1 || useradd -r firebird; mkdir -p /qa-own; head -c 1024 /dev/zero >/qa-own/notes.txt; printf '\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x20\x0c\x80\x00\x00' >/qa-own/till.dat; chown firebird /qa-own/*
  eq "a database with another ending keeps its folder" "1 /qa-own/till.dat" "$(firebird_db_dirs "$T/none" | tr ';' '\n' | grep -cx /qa-own) $(firebird_db_files | grep '^/qa-own')"; rm -rf /qa-own
fi
echo "firebird: $pass passed, $fail failed"; (( fail == 0 ))
