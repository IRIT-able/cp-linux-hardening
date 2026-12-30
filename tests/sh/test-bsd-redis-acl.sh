#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh, the Redis section, on a stand-in FreeBSD (freebsd/tests/standin.bash) with a stand-in
# redis-cli that answers as Redis does: with an aclfile the ACL users decide the logins and requirepass is not theirs, so
# no requirepass is added, the weak ACL users are named, and a refused login (NOAUTH) still counts as running. Without an
# aclfile requirepass is added as before. When Redis stops with one change, only that change is undone and named. Include
# lines: an included file from no package whose lines win goes, a kept one gets the safe values, one the main file overrides
# stays; a pattern and a loop; an ACL user the README does not name.
if (( EUID != 0 )); then echo "bsd-redis-acl: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-redis-acl: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
trap 'rm -rf "$W" /usr/local/etc/redis.conf /usr/local/etc/redis-users.acl /usr/local/etc/redis-office.conf /usr/local/etc/rc.d/redis /usr/local/etc/redis.d /usr/local/etc/redis-loop.conf' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "redis:*:535:535::0:0:Redis:/nonexistent:/usr/sbin/nologin"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis)'
RC=/usr/local/etc/redis.conf A=/usr/local/etc/redis-users.acl I=/usr/local/etc/redis-office.conf D=/usr/local/etc/redis.d L=/usr/local/etc/redis-loop.conf
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/redis; chmod 755 /usr/local/etc/rc.d/redis
# What Redis runs with ($W/live, made at each restart): the settings as Redis reads them - an include line reads its file (a
# pattern its files, sorted) at its place, a later line wins - written without the toolkit's helpers. An include loop: LOOP
# (Redis does not start).
cat >"$W/eff" <<'X'
#!/bin/bash
declare -A on=()
walk() { local f=$1 k v x r; [[ -f $f ]] || return 0; r=$(readlink -f "$f"); [[ -n ${on[$r]:-} ]] && { echo LOOP; return 0; }; on[$r]=1
  while read -r k v; do
    [[ -z $k || $k == \#* ]] && continue
    v=${v%\"}; v=${v#\"}
    if [[ ${k,,} == include ]]; then for x in $v; do walk "$x"; done; else echo "${k,,} $v"; fi
  done <"$f"; unset "on[$r]"; }
walk "$1"
X
chmod 755 "$W/eff"
# Redis does not start when the settings hold a line of $W/refuses (a test sets it), or with an include loop
sed -i "2a [[ \$1 == redis && \$2 == restart && -s $W/refuses ]] && grep -qf $W/refuses $RC && { rm -f $W/svc/redis; exit 1; }" /sbin/service
sed -i "2a [[ \$1 == redis && \$2 == restart ]] && { $W/eff $RC >$W/live; grep -q '^LOOP' $W/live && { rm -f $W/svc/redis; exit 1; }; }" /sbin/service
# redis-cli as the default user, from what Redis runs with: refused when it is down; with an aclfile the default user's ACL
# line decides, else requirepass; PING, CONFIG GET and DEBUG (refused unless enable-debug-command yes)
bsd_sh redis-cli "W=$W"'
[[ -e $W/svc/redis ]] || { echo "Could not connect to Redis at 127.0.0.1:6379: Connection refused"; exit 1; }
while [[ ${1:-} == -* ]]; do shift 2; done
get() { awk -v k="$1" '\''$1 == k { $1 = ""; sub(/^ /, ""); v = $0 } END { print v }'\'' "$W/live"; }
a=$(get aclfile); want=""
if [[ -n $a ]]; then l=$(grep "^user default " "$a"); [[ -z $l || $l == *nopass* ]] || want=$(grep -o ">[^ ]*" <<<"$l" | head -1 | cut -c2-)
else want=$(get requirepass); fi
if [[ -n $want && $want != "${REDISCLI_AUTH:-}" ]]; then
  [[ -n ${REDISCLI_AUTH:-} ]] && echo "AUTH failed: WRONGPASS invalid username-password pair or user is disabled." >&2
  echo "NOAUTH Authentication required."; exit 0
fi
case ${1,,} in
  ping) echo PONG ;;
  config) v=$(get "$3"); [[ -n $v ]] || { [[ $3 == protected-mode ]] && v=yes || v=no; }; printf "%s\n%s\n" "$3" "$v" ;;
  debug) [[ $(get enable-debug-command) == yes ]] && echo OK || echo "ERR DEBUG command not allowed. If the enable-debug-command option is set to no, you can not run it." ;;
esac'
live() { "$W/eff" $RC >"$W/live"; }
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
plant() { cat >$RC <<'C'
bind 127.0.0.1
protected-mode no
port 6379
include /usr/local/etc/redis-office.conf
enable-debug-command yes
dir /var/db/redis
C
  printf 'maxmemory 64mb\n' >$I; chmod 644 $RC; : >"$W/refuses"; touch "$W/svc/redis"; live; }
users() { echo "aclfile $A" >>$RC
  printf 'user default on >Lantern-Tide-0042 ~* &* +@all\nuser shop on nopass ~cache:* +get\nuser office on >Copper-Gate-9137 ~* +@all\nuser old off ~* +@all\n' >$A; chmod 640 $A; live; }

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

# Include lines. Redis reads an included file at the place of the line and a later line wins: a file included at the end
# of redis.conf decides what Redis runs with, whatever redis.conf itself says.
P=Q7wq2Lm9Zr4Kp8Xt-office
cli() { REDISCLI_AUTH=$P redis-cli -p 6379 "$@" 2>/dev/null | paste -sd' ' -; }
plant2() { cat >$RC <<C
bind 127.0.0.1
protected-mode yes
port 6379
requirepass $P
enable-debug-command no
dir /var/db/redis
C
  printf '%s\n' "$@" >>$RC; chmod 640 $RC; : >"$W/refuses"; touch "$W/svc/redis"; }
# 4. an include at the end with protected-mode no and DEBUG on: before, Redis runs with those; after, the include is out
plant2 "include $I"; printf 'protected-mode no\nenable-debug-command yes\nmaxmemory 64mb\n' >$I; live
eq "end include: before the step Redis runs with protected-mode no and DEBUG" "protected-mode no OK" "$(cli config get protected-mode) $(cli debug sleep 0)"
bsd_run 110-apps-desktop apply
eq "end include: commented out and named, a copy kept" "1 1 1" "$(grep -cx "# disabled by cp scripts: include $I" $RC) $(grep -c "include $I) makes it read $I .*protected-mode no; enable-debug-command yes - commented out" "$W/out") $(find "$W/state" -path "*$RC" | wc -l | sed 's/^[1-9][0-9]*$/1/')"
eq "end include: Redis runs with protected-mode yes, DEBUG refused" "protected-mode yes ERR" "$(cli config get protected-mode) $(cli debug sleep 0 | cut -d' ' -f1)"
eq "end include: the running Redis was asked after the restart" 1 "$(grep -c 'redis after the restart: protected-mode yes (the running Redis (CONFIG GET))' "$W/out")"
s=$(cat $RC); bsd_run 110-apps-desktop apply; eq "end include: a second run changes nothing" "$s 0" "$(cat $RC) $(grep -c 'CHANGED\] redis' "$W/out")"

# 5. the README keeps the included file: it stays read, and the safe values go into it (the file read last for them)
printf 'The office cache settings in %s must stay.\n' "$I" >"$W/README.txt"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis)' "README_FILE=(\"$W/README.txt\")"
plant2 "include $I"; printf 'protected-mode no\nenable-debug-command yes\nmaxmemory 64mb\n' >$I; live; bsd_run 110-apps-desktop apply
eq "kept include: still read, the safe values in it, redis.conf as it was" "include $I|protected-mode yes|enable-debug-command no|maxmemory 64mb|1" "$(act $RC | grep '^include')|$(sed -n 1,3p $I | paste -sd'|')|$(act $RC | grep -c '^protected-mode')"
eq "kept include: Redis runs with protected-mode yes, DEBUG refused" "protected-mode yes ERR" "$(cli config get protected-mode) $(cli debug sleep 0 | cut -d' ' -f1)"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis)'

# 6. an include in the middle whose lines the main file overrides later: left alone, nothing to change
cat >$RC <<C
bind 127.0.0.1
include $I
protected-mode yes
port 6379
requirepass $P
enable-debug-command no
C
chmod 640 $RC; printf 'protected-mode no\nenable-debug-command yes\n' >$I; s=$(cat $RC $I); touch "$W/svc/redis"; live; bsd_run 110-apps-desktop apply
eq "middle include: left, named as overridden, nothing changed" "yes 1 1 0" "$([[ $(cat $RC $I) == "$s" ]] && echo yes) $(grep -c "include $I) reads $I, from no package, but a later line wins over each of its rules - left" "$W/out") $(grep -c 'OK\] redis: local only' "$W/out") $(grep -c 'CHANGED\] redis' "$W/out")"
eq "middle include: Redis runs with protected-mode yes" "protected-mode yes" "$(cli config get protected-mode)"

# 7. a pattern include: its files are read in sorted order, the last bind wins - the line goes out
mkdir -p $D; printf 'maxmemory 64mb\n' >$D/10-cache.conf; printf 'bind 0.0.0.0\nprotected-mode no\n' >$D/20-net.conf
plant2 "include $D/*.conf"; live
eq "pattern include: before the step Redis listens everywhere" "bind 0.0.0.0" "$(cli config get bind)"
bsd_run 110-apps-desktop apply
eq "pattern include: commented out, Redis on the loopback with protected mode" "1|bind 127.0.0.1|protected-mode yes" "$(grep -cx "# disabled by cp scripts: include $D/\*.conf" $RC)|$(cli config get bind)|$(cli config get protected-mode)"

# 8. an include loop: the step does not hang, the include that leads into it goes, Redis starts
plant2 "include $L"; printf 'maxmemory 64mb\ninclude %s\n' "$RC" >$L; live; bsd_run 110-apps-desktop apply; r=$?
eq "loop: no hang, the include out, running" "yes 1 yes" "$( (( r != 124 )) && echo yes) $(grep -cx "# disabled by cp scripts: include $L" $RC) $([[ -e $W/svc/redis ]] && ! grep -q LOOP "$W/live" && echo yes)"

# 9. an ACL user the README does not name, with nopass and every command: switched off when REDIS_ACL_USERS lists the
# README's users; with an empty list named in red and left
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis)' 'REDIS_ACL_USERS=(office shop)'
plant; users; echo 'user guest on nopass ~* +@all' >>$A; live; bsd_run 110-apps-desktop apply
eq "unknown ACL user: switched off, the README's users as they were" "user guest off nopass ~* +@all|user shop on nopass ~cache:* +get|user office on >Copper-Gate-9137 ~* +@all" "$(grep '^user guest' $A)|$(grep '^user shop' $A)|$(grep '^user office' $A)"
eq "unknown ACL user: said, the named ones only in red, running" "1 1 yes" "$(grep -c 'ACL user guest: nopass (no password asked), and REDIS_ACL_USERS' "$W/out") $(grep -c 'ACL user shop: nopass (no password asked) - not changed' "$W/out") $([[ -e $W/svc/redis ]] && echo yes)"
s=$(cat $A); bsd_run 110-apps-desktop apply; eq "unknown ACL user: a second run changes nothing" "$s 0" "$(cat $A) $(grep -c 'CHANGED\] redis' "$W/out")"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis)'
plant; users; echo 'user guest on nopass ~* +@all' >>$A; live; bsd_run 110-apps-desktop apply
eq "unknown ACL user, no list: left and named in red" "user guest on nopass ~* +@all 1" "$(grep '^user guest' $A) $(grep -c 'ACL user guest: nopass (no password asked) - not changed.*REDIS_ACL_USERS' "$W/out")"

echo "bsd-redis-acl: $pass passed, $fail failed"; (( fail == 0 ))
