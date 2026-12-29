#!/usr/bin/env bash
# README_SETTINGS in an ini file with a KEY written without its section ("auth_type", not "[pgbouncer]auth_type"):
# taken in the one section that has the key, or in the one section the file has (also for a key not yet there and for
# a removal), and the run says "read as [section]key". A key in several sections, or in none of several, is refused
# with the sections to choose from. A file without sections and a key at the top of a file with sections stay as
# they were. The config check (lib/config-check.sh) agrees. Offline. Run: bash tests/sh/test-readme-set-ini-nosection.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p "$T/one/etc/pgbouncer" "$T/two/etc/pgbouncer" "$T/etc/samba" "$T/etc/examplecorp"
cat >"$T/one/etc/pgbouncer/pgbouncer.ini" <<'E'
;; connection pooler of examplecorp
[pgbouncer]
listen_port = 6432
auth_type = md5
;max_client_conn = 100
admin_users = examplecorp
E
cat >"$T/two/etc/pgbouncer/pgbouncer.ini" <<'E'
logfile = /var/log/examplecorp/pool.log
[databases]
examplecorp = host=127.0.0.1 port=5432
[pgbouncer]
listen_port = 6432
auth_type = md5
E
cat >"$T/etc/samba/smb.conf" <<'E'
[global]
   workgroup = EXAMPLECORP
   map to guest = bad user
[homes]
   browseable = no
   read only = no
[printers]
   browseable = no
   read only = yes
E
cat >"$T/etc/examplecorp/agent.ini" <<'E'
# no sections at all
Interval = 30
Verbose = yes
E
for f in one/etc/pgbouncer/pgbouncer.ini two/etc/pgbouncer/pgbouncer.ini etc/samba/smb.conf etc/examplecorp/agent.ini; do cp "$T/$f" "$T/$f.orig"; done
# parse ENTRY...: per entry "rc KEY ACT" or "rc ERROR", then how often the run said "is read as"
parse() { CP_LOG=/dev/null bash -c '. "$1/lib/common.sh"; . "$1/lib/apps.sh" >/dev/null 2>&1; set +u; APP_OS=linux; shift; n=0
  for e; do rset_clear; rset_parse 1 "$e" >"$T_OUT" 2>&1; rc=$?; (( rc )) && echo "$rc $REPLY" || echo "$rc ${RSET_KEY[1]} ${RSET_ACT[1]}"
    grep -o "is read as [^ ]*" "$T_OUT"; done' _ "$REPO" "$@" 2>/dev/null; }
export T_OUT=$T/out
P1=$T/one/etc/pgbouncer/pgbouncer.ini P2=$T/two/etc/pgbouncer/pgbouncer.ini S=$T/etc/samba/smb.conf A=$T/etc/examplecorp/agent.ini

# ---------- one section: every key is taken in it ----------
mapfile -t L < <(parse "pgbouncer | $P1 | auth_type | scram-sha-256" "pgbouncer | $P1 | max_client_conn | 50" "pgbouncer | $P1 | - admin_users" \
  "pgbouncer | $P1 | [pgbouncer]listen_port | 6433")
eq "a key of the one section is taken" "0 [pgbouncer]auth_type set" "${L[0]}"
eq "... and the run says how it read it" "is read as [pgbouncer]auth_type" "${L[1]}"
eq "a key not yet there: taken in the one section" "0 [pgbouncer]max_client_conn set" "${L[2]}"
eq "... said" "is read as [pgbouncer]max_client_conn" "${L[3]}"
eq "a removal: taken the same way" "0 [pgbouncer]admin_users drop" "${L[4]}"
eq "... said" "is read as [pgbouncer]admin_users" "${L[5]}"
eq "a key written with its section stays, nothing said" "0 [pgbouncer]listen_port set" "${L[6]}"
eq "... and there is no line more" "" "${L[7]:-}"
. "$REPO/lib/apps-edit.sh"
_app_x ini set "$P1" "[pgbouncer]max_client_conn" 50 >"$T/new" 2>/dev/null
eq "the editor puts the new key in the section" "[pgbouncer]" "$(awk '/^\[/ { s = $0 } /^max_client_conn = 50$/ { print s }' "$T/new")"

# ---------- two sections, the key in one of them; a key at the top stays at the top ----------
mapfile -t L < <(parse "pgbouncer | $P2 | auth_type | scram-sha-256" "pgbouncer | $P2 | logfile | /var/log/examplecorp/p.log" "pgbouncer | $P2 | - logfile" \
  "pgbouncer | $P2 | max_client_conn | 50")
eq "the key only [pgbouncer] has is taken there" "0 [pgbouncer]auth_type set" "${L[0]}"
eq "... said" "is read as [pgbouncer]auth_type" "${L[1]}"
eq "a key at the top (before the first section) stays at the top" "0 logfile set" "${L[2]}"
eq "... a removal of it too, and nothing is said" "0 logfile drop" "${L[3]}"
eq "a key in none of two sections: refused, with both to choose from" "1 max_client_conn is in no section here and the file has several: [databases], [pgbouncer]; write the KEY as [SECTION]max_client_conn with the one it belongs to" "${L[4]}"
_app_x ini set "$P2" logfile /var/log/examplecorp/p.log >"$T/new" 2>/dev/null
eq "the editor changes the top line only" "< logfile = /var/log/examplecorp/pool.log
> logfile = /var/log/examplecorp/p.log" "$(diff "$P2" "$T/new" | grep '^[<>]')"

# ---------- smb.conf: many sections ----------
mapfile -t L < <(parse "smbd | $S | read only | yes" "smbd | $S | server min protocol | SMB3" "smbd | $S | - browseable" "smbd | $S | workgroup | EXAMPLE" \
  "smbd | $S | - nosuchkey" "smbd | $S | [homes]read only | yes")
eq "a key in several sections: refused, the sections named" "1 read only stands in a section here, in more than one: [homes], [printers]; write the KEY as [SECTION]read only with one of them" "${L[0]}"
eq "a key in none of several: refused, all of them named" "1 server min protocol is in no section here and the file has several: [global], [homes], [printers]; write the KEY as [SECTION]server min protocol with the one it belongs to" "${L[1]}"
eq "a removal of a key in several: refused too" "1 browseable stands in a section here, in more than one: [homes], [printers]; write the KEY as [SECTION]browseable with one of them" "${L[2]}"
eq "a key only [global] has is taken" "0 [global]workgroup set" "${L[3]}"
eq "... said" "is read as [global]workgroup" "${L[4]}"
eq "a removal of a key that is nowhere: as before (nothing to take out)" "0 nosuchkey drop" "${L[5]}"
eq "a key with its section stays" "0 [homes]read only set" "${L[6]}"

# ---------- a file without sections: as before ----------
mapfile -t L < <(parse "agent | $A | Interval | 60" "agent | $A | Timeout | 5" "agent | $A | - Verbose")
eq "an existing key" "0 Interval set" "${L[0]}"
eq "a new key" "0 Timeout set" "${L[1]}"
eq "a removal, and nothing is said" "0 Verbose drop" "${L[2]}"
eq "... no line more" "" "${L[3]:-}"

for f in "$P1" "$P2" "$S" "$A"; do eq "reading leaves ${f#"$T"/} as it was" "" "$(diff "$f.orig" "$f")"; done

# ---------- the config check agrees ----------
printf '<html><body><h1>examplecorp</h1><ul><li>You are logged in as alda.</li></ul><h2>Authorized Administrators</h2><ul><li>alda (you)</li></ul><h2>Authorized Users</h2><ul><li>bram</li></ul></body></html>\n' >"$T/README.html"
cc() { cp "$REPO/config.conf.example" "$T/config.conf"
  printf '%s\n' 'AUTHORIZED_ADMINS=(alda)' 'AUTHORIZED_USERS=(bram)' 'CURRENT_USER="alda"' 'REQUIRED_SERVICES=(pgbouncer smbd)' 'README_SETTINGS=(' "$@" ')' >>"$T/config.conf"
  bash "$REPO/lib/config-check.sh" --os linux --config "$T/config.conf" --readme "$T/README.html" </dev/null 2>&1 | sed -n '/^3\./,$p'; }
out=$(cc "'pgbouncer | $P1 | auth_type | scram-sha-256'" "'pgbouncer | $P2 | auth_type | scram-sha-256'" "'smbd | $S | workgroup | EXAMPLE'")
eq "config check: a key taken in its section is no problem" "  none" "$(sed -n 2p <<<"$out")"
out=$(cc "'smbd | $S | read only | yes'" "'smbd | $S | server min protocol | SMB3'")
eq "config check: a key in several sections is named, with the sections" 1 "$(grep -cF 'read only stands in a section here, in more than one: [homes], [printers]' <<<"$out")"
eq "config check: a key in none of several is named, with the sections" 1 "$(grep -cF 'server min protocol is in no section here and the file has several: [global], [homes], [printers]' <<<"$out")"
for f in "$P1" "$P2" "$S"; do eq "the check leaves ${f#"$T"/} as it was" "" "$(diff "$f.orig" "$f")"; done
echo "$pass passed, $fail failed"; (( fail == 0 ))
