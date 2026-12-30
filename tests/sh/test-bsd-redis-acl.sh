#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh, the Redis section, on a stand-in FreeBSD (freebsd/tests/standin.bash) with a stand-in
# redis-cli that answers as Redis does: with an aclfile the ACL users decide the logins and requirepass is not theirs, so
# no requirepass is added, the weak ACL users are named, and a refused login (NOAUTH) still counts as running. Without an
# aclfile requirepass is added as before. When Redis stops with one change, only that change is undone and named.
if (( EUID != 0 )); then echo "bsd-redis-acl: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-redis-acl: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
trap 'rm -rf "$W" /usr/local/etc/redis.conf /usr/local/etc/redis-users.acl /usr/local/etc/redis-office.conf /usr/local/etc/rc.d/redis' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "redis:*:535:535::0:0:Redis:/nonexistent:/usr/sbin/nologin"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis)'
RC=/usr/local/etc/redis.conf A=/usr/local/etc/redis-users.acl I=/usr/local/etc/redis-office.conf
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/redis; chmod 755 /usr/local/etc/rc.d/redis
# Redis does not start when the settings hold a line of $W/refuses (a test sets it): the stand-in service says so
sed -i "2a [[ \$1 == redis && \$2 == restart && -s $W/refuses ]] && grep -qf $W/refuses $RC && { rm -f $W/svc/redis; exit 1; }" /sbin/service
# redis-cli PING as the default user: refused when it is down; with an aclfile the default user's ACL line decides, else requirepass
bsd_sh redis-cli "W=$W RC=$RC"'
[[ -e $W/svc/redis ]] || { echo "Could not connect to Redis at 127.0.0.1:6379: Connection refused"; exit 1; }
a=$(awk '\''$1 == "aclfile" { print $2 }'\'' $RC); want=""
if [[ -n $a ]]; then l=$(grep "^user default " "$a"); [[ -z $l || $l == *nopass* ]] || want=$(grep -o ">[^ ]*" <<<"$l" | head -1 | cut -c2-)
else want=$(awk '\''$1 == "requirepass" { print $2 }'\'' $RC); fi
if [[ -z $want || $want == "${REDISCLI_AUTH:-}" ]]; then echo PONG; exit 0; fi
[[ -n ${REDISCLI_AUTH:-} ]] && echo "AUTH failed: WRONGPASS invalid username-password pair or user is disabled." >&2
echo "NOAUTH Authentication required."'
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
plant() { cat >$RC <<'C'
bind 127.0.0.1
protected-mode no
port 6379
include /usr/local/etc/redis-office.conf
enable-debug-command yes
dir /var/db/redis
C
  printf 'maxmemory 64mb\n' >$I; chmod 644 $RC; : >"$W/refuses"; touch "$W/svc/redis"; }
users() { echo "aclfile $A" >>$RC
  printf 'user default on >Lantern-Tide-0042 ~* &* +@all\nuser shop on nopass ~cache:* +get\nuser office on >Copper-Gate-9137 ~* +@all\nuser old off ~* +@all\n' >$A; chmod 640 $A; }

# 1. aclfile: protected-mode and the other fixes hold, no requirepass, the weak users are named, NOAUTH counts as running
plant; users; s=$(cat $A); bsd_run 110-apps-desktop apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "acl: protected mode on" "protected-mode yes" "$(act $RC | grep '^protected-mode')"
eq "acl: debug command off, include kept, mode 640" "enable-debug-command no|include $I|640" "$(act $RC | grep '^enable-debug-command')|$(act $RC | grep '^include')|$(/usr/bin/stat -c %a $RC)"
eq "acl: no requirepass added, the users file unchanged" "0 yes" "$(act $RC | grep -c '^requirepass') $([[ $(cat $A) == "$s" ]] && echo yes)"
eq "acl: counted as running, nothing failed or undone" "yes 0 0" "$([[ -e $W/svc/redis ]] && echo yes) $(grep -c 'FAILED: redis' "$W/out") $(grep -c 'redis stops with' "$W/out")"
eq "acl: the user with nopass and those with every command are named" "1 1 1" "$(grep -c 'ACL user shop: nopass' "$W/out") $(grep -c 'ACL user office: every command' "$W/out") $(grep -c 'ACL user default: every command' "$W/out")"
eq "acl: a user that is off and the users with a password are not called passwordless" 0 "$(grep -cE 'ACL user (old|office|default): (no password|nopass)' "$W/out")"
eq "acl: said why no requirepass" 1 "$(grep -c 'decide the logins - no requirepass is added' "$W/out")"
s=$(cat $RC); bsd_run 110-apps-desktop apply; eq "acl: a second run changes nothing" "$s 0" "$(cat $RC) $(grep -c 'CHANGED\] redis' "$W/out")"

# 2. no aclfile: requirepass is added as before, and kept
plant; bsd_run 110-apps-desktop apply; p=$(act $RC | awk '$1 == "requirepass" { print $2 }')
eq "no acl: requirepass added, protected mode on" "24 protected-mode yes" "${#p} $(act $RC | grep '^protected-mode')"
eq "no acl: running, nothing undone, password written down" "yes 0 1" "$([[ -e $W/svc/redis ]] && echo yes) $(grep -c 'redis stops with' "$W/out") $(grep -rl "redis(requirepass):$p" "$W/state" | wc -l | sed 's/^[1-9][0-9]*$/1/')"

# 3. Redis really stops with one change (bind): only that change is undone and named, the others stay
plant; sed -i 's/^bind .*/bind 0.0.0.0/' $RC; echo '^bind 127' >"$W/refuses"; bsd_run 110-apps-desktop apply
eq "stops: the bind it stops with is undone" "bind 0.0.0.0" "$(act $RC | grep '^bind')"
eq "stops: the other changes stay" "protected-mode yes|enable-debug-command no|1|640" "$(act $RC | grep '^protected-mode')|$(act $RC | grep '^enable-debug-command')|$(act $RC | grep -c '^requirepass')|$(/usr/bin/stat -c %a $RC)"
eq "stops: named, in red in the summary, and running again" "1 1 yes" "$(grep -c 'redis stops with: bind - only that is undone' "$W/out") $(grep -c 'redis stops with: bind' "$W/state"/cp-warn* 2>/dev/null | awk -F: '{ s += $NF } END { print (s > 0) }') $([[ -e $W/svc/redis ]] && echo yes)"
eq "stops: the log says which change" 1 "$(grep -rh 'redis stops with the change bind' "$W/state" | wc -l | sed 's/^[1-9][0-9]*$/1/')"

echo "bsd-redis-acl: $pass passed, $fail failed"; (( fail == 0 ))
