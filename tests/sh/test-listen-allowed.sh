#!/usr/bin/env bash
# listen_stays (lib/common.sh): a step that would narrow where a program listens asks first whether the config opens that
# program's port (UFW_ALLOW, FW_ALLOW) or the README names the setting. PostgreSQL and MariaDB/MySQL (110-apps-desktop.sh,
# with stand-ins), MongoDB (lib/apps/databases.sh, a stand-in mongod) and the xrdp session manager on the stand-in FreeBSD
# (lib/apps/bsd-media.sh): with the port allowed the address stays and one line says why; with another port, or none, it is
# narrowed as before; an explicit local-only setting of the config still wins, with a red line; the config check names such
# a port (part 4). Runs as root in a container.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
W=$HW/m; mkdir -p "$W/stub" "$W/st"; cp -r "$REPO/." "$W/r"
stub() { printf '#!/bin/bash\n%s\n' "$2" >"$W/stub/$1"; chmod 755 "$W/stub/$1"; }
run110() { # TS LINE...: module 110 with these config lines after the example's
  local ts=$1; shift
  { cat "$REPO/config.conf.example"; echo 'FORENSICS_DONE="yes"'; printf '%s\n' "$@"; } >"$W/r/config.conf"; chmod 600 "$W/r/config.conf"
  (cd "$W/r" && PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st" CP_TS=$ts CP_ASSUME_YES=1 timeout 900 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1)
  eq "110 ($ts): no shell error" "" "$(grep -hE 'line [0-9]+: |syntax error|awk: ' "$W/out" | grep -v "command not found" | head -3)"
}
said() { grep -qF -- "$1" "$W/out" && echo 1 || echo 0; }
stub systemctl 'exit 0'

# ---------- PostgreSQL (Linux, 110-apps-desktop.sh) ----------
id postgres >/dev/null 2>&1 || useradd -r postgres
P=/etc/postgresql/15/main; mkdir -p $P /var/lib/qa-pg; : >"$W/roles"
stub pg_lsclusters 'echo "15 main 5432 online postgres /var/lib/qa-pg /dev/null"'; stub pg_ctlcluster 'exit 0'; stub psql "cat $W/roles"
pg() { printf "listen_addresses = '*'\npassword_encryption = 'scram-sha-256'\nlog_connections = on\n%s" "${1:-}" >$P/postgresql.conf
  printf 'local all postgres peer\nhost all all 127.0.0.1/32 scram-sha-256\n' >$P/pg_hba.conf; chown postgres:postgres $P/pg_hba.conf; chmod 640 $P/pg_hba.conf; }
la() { sed -n "s/^listen_addresses = '\(.*\)'.*/\1/p" $P/postgresql.conf | tail -1; }
pg; run110 p1 'REQUIRED_SERVICES=(postgresql)' 'UFW_ALLOW=("5432/tcp")'
eq "PostgreSQL: 5432 allowed: listen_addresses stays" "*" "$(la)"
eq "PostgreSQL: ... and one line says why" 1 "$(said 'PostgreSQL: where it listens stays as it is: the config opens port 5432 in UFW_ALLOW ("5432/tcp")')"
pg; run110 p2 'REQUIRED_SERVICES=(postgresql)' 'UFW_ALLOW=("22/tcp")'
eq "PostgreSQL: 5432 not allowed: narrowed as before" "localhost 0" "$(la) $(said 'PostgreSQL: where it listens stays')"
pg $'port = 5544\n'; run110 p3 'REQUIRED_SERVICES=(postgresql)' 'UFW_ALLOW=("5432/tcp")'
eq "PostgreSQL: the port it really uses (5544) is not allowed: narrowed" "localhost" "$(la)"
pg $'port = 5544\n'; run110 p4 'REQUIRED_SERVICES=(postgresql)' 'UFW_ALLOW=("from 10.0.0.0/8 to any port 5544 proto tcp")'
eq "PostgreSQL: its port allowed for a network: stays" "* 1" "$(la) $(said 'the config opens port 5544 in UFW_ALLOW')"
rm -rf /etc/postgresql /var/lib/qa-pg "$W"/stub/pg_* "$W/stub/psql"

# ---------- MariaDB/MySQL (Linux, 110-apps-desktop.sh) ----------
mkdir -p /etc/mysql/mariadb.conf.d /etc/mysql/conf.d; F=/etc/mysql/mariadb.conf.d/50-server.cnf
stub my_print_defaults 'cat /etc/mysql/conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf 2>/dev/null | awk '"'"'/^\[/{on=($0 ~ /^\[(mysqld|server|mariadb)\]/); next} on && /^[[:space:]]*[a-z]/ {gsub(/[[:space:]]*=[[:space:]]*/,"="); print "--" $0}'"'"''
stub mariadb 'case ${!#} in *COUNT*) echo 1 ;; esac; exit 0'
my() { printf '[mysqld]\nbind-address = 0.0.0.0\nlocal-infile = 0\n%s' "${1:-}" >$F; rm -f /etc/mysql/mariadb.conf.d/99-cp-hardening.cnf; }
ba() { cat /etc/mysql/mariadb.conf.d/*.cnf | sed -n 's/^bind-address *= *//p' | tail -1; }
my; run110 m1 'REQUIRED_SERVICES=(mysql)' 'UFW_ALLOW=("3306/tcp")'
eq "MySQL: 3306 allowed: bind-address stays" "0.0.0.0 1" "$(ba) $(said 'MariaDB/MySQL: where it listens stays as it is: the config opens port 3306 in UFW_ALLOW ("3306/tcp")')"
my; run110 m2 'REQUIRED_SERVICES=(mysql)' 'UFW_ALLOW=("22/tcp")'
eq "MySQL: 3306 not allowed: narrowed as before" "127.0.0.1 0" "$(ba) $(said 'MariaDB/MySQL: where it listens stays')"
my $'port = 3307\n'; run110 m3 'REQUIRED_SERVICES=(mysql)' 'UFW_ALLOW=("3306/tcp")'
eq "MySQL: the port it really uses (3307) is not allowed: narrowed" "127.0.0.1" "$(ba)"
my; run110 m4 'REQUIRED_SERVICES=(mysql)' "README_SETTINGS=('mysql | $F | mysqld/bind-address | 0.0.0.0')"
eq "MySQL: the README names bind-address: it stays, one line" "0.0.0.0 1 0" "$(ba) $(said 'MariaDB/MySQL: where it listens stays as it is: README_SETTINGS names bind-address') $(said 'bind-address=127.0.0.1 (was')"
rm -rf /etc/mysql "$W/stub/my_print_defaults" "$W/stub/mariadb"

# ---------- MongoDB (Linux, lib/apps/databases.sh) ----------
id mongodb >/dev/null 2>&1 || useradd -r mongodb; M=/etc/mongod.conf
mongo() { apps_env linux databases; _stand_in mongod 'exit 0'; mkdir -p /var/lib/qa-mongo; chown mongodb /var/lib/qa-mongo
  printf 'storage:\n  dbPath: /var/lib/qa-mongo\nnet:\n  port: 27017\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: enabled\n' >$M; chmod 644 $M
  svc mongod 27017; apps_conf 'REQUIRED_SERVICES=(mongod)' "$@"; app_run --apply; }
bip() { sed -n 's/^ *bindIp: *//p' $M; }
mongo 'UFW_ALLOW=("27017/tcp")'
eq "MongoDB: 27017 allowed: bindIp stays, no advice to close it" "0.0.0.0 1 0" "$(bip) $(has 'MongoDB: where it listens stays as it is: the config opens port 27017 in UFW_ALLOW') $(has 'MongoDB listens on 0.0.0.0 port 27017, beyond this machine')"
mongo 'UFW_ALLOW=()'
eq "MongoDB: not allowed, not local-only: reported as before" "0.0.0.0 1" "$(bip) $(has 'MongoDB listens on 0.0.0.0 port 27017, beyond this machine')"
mongo 'DATABASES_LOCAL_ONLY=(mongod)' 'UFW_ALLOW=()'
eq "MongoDB: DATABASES_LOCAL_ONLY, port not allowed: narrowed, no red line" "127.0.0.1 0" "$(bip) $(has 'the config says both')"
mongo 'DATABASES_LOCAL_ONLY=(mongod)' 'UFW_ALLOW=("27017/tcp")'
eq "MongoDB: DATABASES_LOCAL_ONLY and the port allowed: local-only wins, the config says both" "127.0.0.1 1" "$(bip) $(has 'MongoDB: the config says both: DATABASES_LOCAL_ONLY=(mongod), and the config opens port 27017')"
eq "... a red line, also in the end summary" 1 "$(grep -cs 'MongoDB: the config says both' "$HW/state/cp-warn-t$N_RUN.txt")"
apps_stop; rm -rf /var/lib/qa-mongo $M

# ---------- xrdp session manager (FreeBSD, lib/apps/bsd-media.sh) ----------
D=/usr/local/etc/xrdp; S=$D/sesman.ini
xr() { local port=$1; shift; apps_env freebsd bsd-media; _stand_in xrdp 'exit 0'; : >/etc/rc.conf; rm -rf $D; mkdir -p $D
  printf '[Globals]\nListenAddress=0.0.0.0\nListenPort=%s\n[Security]\nAllowRootLogin=false\nMaxLoginRetry=3\n[Sessions]\nDisconnectedTimeLimit=3600\n' "$port" >$S; chmod 644 $S
  svc xrdp-sesman "$port"; svc xrdp 3389; apps_conf 'REQUIRED_SERVICES=(xrdp)' "$@"; app_run --apply; }
lad() { sed -n 's/^ListenAddress=//p' $S; }
xr 3350 'FW_ALLOW=("3350/tcp")'
eq "FreeBSD xrdp: 3350 allowed: the session manager's address stays" "0.0.0.0 1" "$(lad) $(has 'xrdp session manager: where it listens stays as it is: the config opens port 3350 in FW_ALLOW ("3350/tcp")')"
xr 3350 'FW_ALLOW=("22/tcp")'
eq "FreeBSD xrdp: 3350 not allowed: narrowed as before" "127.0.0.1 0" "$(lad) $(has 'where it listens stays')"
xr 3399 'FW_ALLOW=("3350")'
eq "FreeBSD xrdp: the port it really uses (3399) is not allowed: narrowed" "127.0.0.1" "$(lad)"
xr 3399 'FW_ALLOW=("3390:3400/tcp")'
eq "FreeBSD xrdp: its port in an allowed range: stays" "0.0.0.0" "$(lad)"
rm -rf $D

# ---------- the config check names such a port (lib/config-check.sh, part 4) ----------
cc() { { cat "$REPO/config.conf.example"; printf '%s\n' "$@"; } >"$W/cc.conf"; echo "The README." >"$W/cc.txt"
  bash "$REPO/lib/config-check.sh" --config "$W/cc.conf" --readme "$W/cc.txt" --offline --os linux 2>&1 | sed -n '/^4\./,/^config check:/p' >"$W/cc.out"; }
cc 'UFW_ALLOW=("27017/tcp" "5432/tcp")' 'DATABASES_LOCAL_ONLY=(mongod)'
eq "config check: local-only and the port allowed" 1 "$(grep -c 'DATABASES_LOCAL_ONLY=(mongod) keeps mongod to this machine, and UFW_ALLOW ("27017/tcp") opens its port 27017: the config says both' "$W/cc.out")"
eq "config check: a default that would close it" 1 "$(grep -c 'opens port 5432, and PG_NETWORK is not "yes": its default would close PostgreSQL' "$W/cc.out")"
cc 'UFW_ALLOW=("5432/tcp")' 'PG_NETWORK="yes"'
eq "config check: the config says it: nothing named" "  none" "$(sed -n 2p "$W/cc.out")"
apps_end
