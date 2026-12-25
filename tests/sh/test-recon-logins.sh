#!/usr/bin/env bash
# tests/sh/test-recon-logins.sh - what is running and who logged in, in recon.sh (R4, R18), in a throwaway container:
# open connections, programs that run from a temp folder, from memory or from a deleted file, and the log-in lines.
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test adds users and files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /tmp/recon-logins.XXXXXX); FAIL=0
has() { if grep -qE -- "$2" <<<"$3"; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       missing: %s\n' "$1" "$2"; fi; }
hasnt() { if grep -qE -- "$2" <<<"$3"; then FAIL=1; printf 'FAIL %s\n       unexpected: %s\n' "$1" "$(grep -E -- "$2" <<<"$3" | head -n 2)"; else echo "ok   $1"; fi; }
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       got: %s, want: %s\n' "$1" "$2" "$3"; fi; }
part() { sed -n "/^== $1 /,/^== [RP]/p" "$W/log"; }
mkdir -p "$W/bin"; printf '#!/bin/sh\n[ "$1" = --verify ] && exit 0\nexec /usr/bin/dpkg "$@"\n' >"$W/bin/dpkg"
cp -r "$REPO" "$W/repo"; cd "$W/repo" || exit 1; chmod +x recon.sh
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' >config.conf; chmod 600 config.conf
recon() { chmod 755 "$W/bin/"*; rm -f /root/cp-recon-*; PATH="$W/bin:$PATH" ./recon.sh "$@" >"$W/out" 2>&1 </dev/null; cp "$(ls -t /root/cp-recon-*.txt | head -n 1)" "$W/log"; }

# ---------- plants: programs ----------
pids=(); S=$(readlink -f /bin/sleep)
cp "$S" /tmp/made-up-tmp; /tmp/made-up-tmp 300 & pids+=($!)
for n in gone upgraded; do cp "$S" /usr/local/bin/made-up-$n; "/usr/local/bin/made-up-$n" 300 & pids+=($!); done
python3 -I -c 'import os; fd = os.memfd_create("made-up-mem"); os.write(fd, open("/bin/sleep", "rb").read()); os.execv("/proc/self/fd/%d" % fd, ["memory", "300"])' & pids+=($!)
sleep 1
rm /usr/local/bin/made-up-gone
cp "$S" /usr/local/bin/made-up-new; mv /usr/local/bin/made-up-new /usr/local/bin/made-up-upgraded   # as dpkg replaces a file
bash -c 'while :; do sleep 5; done' & sh_pid=$!; pids+=("$sh_pid")
cat >"$W/bin/ss" <<EOT
#!/bin/sh
case "\$*" in *established*) cat <<'EOS'
0 0 192.0.2.10:40000 203.0.113.9:4444 users:(("bash",pid=$sh_pid,fd=3))
0 0 192.0.2.10:40002 203.0.113.9:80 users:(("python3",pid=$sh_pid,fd=3))
0 0 127.0.0.1:40004 127.0.0.1:5432 users:(("python3",pid=$sh_pid,fd=4))
0 0 [::1]:40006 [::1]:5432 users:(("php-fpm8.2",pid=$sh_pid,fd=4))
0 0 192.0.2.10:40008 203.0.113.9:5555 users:(("sleep",pid=1,fd=3),("dash",pid=$sh_pid,fd=3))
0 0 192.0.2.10:22 192.0.2.77:50000 users:(("sshd",pid=$sh_pid,fd=4))
EOS
esac
EOT
# ---------- plants: logs ----------
rm -f /var/log/auth.log*
{ for i in $(seq 50); do echo "Jan  1 10:00:00 pc sshd[$i]: Failed password for bob from 203.0.113.9 port $i ssh2"; done; } | gzip >/var/log/auth.log.2.gz
echo 'Jan  2 10:00:00 pc sshd[7]: Accepted password for bob from 203.0.113.9 port 50000 ssh2' >/var/log/auth.log.1
cat >/var/log/auth.log <<'EOT'
Jan  3 10:00:00 pc sshd[8]: Accepted password for bob from 203.0.113.9 port 50001 ssh2
Jan  3 10:01:00 pc sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/made-up-command
Jan  3 10:02:00 pc CRON[9]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
Jan  3 10:03:00 pc useradd[10]: new user: name=made-up, UID=1005, GID=1005, home=/home/made-up, shell=/bin/bash, from=/dev/pts/0
Jan  3 10:04:00 pc sshd[8]: Received disconnect from 203.0.113.9 port 50001:11: disconnected by user
EOT
recon; r4=$(part R4); r18=$(part R18); term=$(sed -n '/^== R18 /,/^== P/p' "$W/out")

# ---------- R4 ----------
has "a shell connected to another machine" 'P1\] connection of bash to 203\.0\.113\.9:4444 \(outside\)' "$r4"
has "a shell behind the program it started" "P1\\] connection of dash to 203\\.0\\.113\\.9:5555 \\(outside\\).*\\(pid $sh_pid\\)" "$r4"
has "a script connected to another machine" 'P2\] connection of a script to 203\.0\.113\.9:80' "$r4"
hasnt "a script that talks to this machine's database is only shown" 'REPORT.*:5432' "$r4"
has "shown it is" 'connection 127\.0\.0\.1:40004 -> 127\.0\.0\.1:5432 +python3' "$r4"
hasnt "an ssh session is no finding" 'REPORT.*192\.0\.2\.77' "$r4"
has "a program that runs from /tmp" 'P1\] process [0-9]+ runs from a temp folder: /tmp/made-up-tmp \(root: /tmp/made-up-tmp 300\)' "$r4"
has "a program that runs from memory" 'P1\] process [0-9]+ runs from memory, from no file: /memfd:made-up-mem' "$r4"
has "a program whose file is deleted" 'P2\] process [0-9]+ runs but its file is deleted: /usr/local/bin/made-up-gone' "$r4"
hasnt "a program that an upgrade replaced is quiet" 'made-up-upgraded' "$(grep process <<<"$r4")"

# ---------- R18 ----------
has "ssh log-ins are counted over the rotated logs" '^ +2 bob from 203\.0\.113\.9 \(password\)' "$r18"
has "a sudo command is shown" 'COMMAND=/usr/bin/made-up-command' "$r18"
has "a new account is shown" 'new user: name=made-up' "$r18"
hasnt "root's cron sessions and other lines are left out" 'cron:session|Received disconnect' "$r18"
check "the terminal has the newest 40" "$(grep -c '^ *Jan ' <<<"$term")" 40
check "the newest line comes last" "$(grep '^ *Jan ' <<<"$term" | tail -n 1 | grep -c 'new user')" 1
has "and says how many it leaves out" '\.\.\. 14 older lines not shown here' "$term"
check "the log has them all" "$(grep -c '^ *Jan ' <<<"$r18")" 54

# ---------- no auth.log: the journal ----------
rm -f /var/log/auth.log*
printf '#!/bin/sh\necho "2026-01-03T10:00:00+0000 pc sshd[8]: Accepted publickey for alice from 192.0.2.5 port 1 ssh2"\n' >"$W/bin/journalctl"
recon; has "without auth.log the journal is read" '^ +1 alice from 192\.0\.2\.5 \(publickey\)' "$(part R18)"
# An auth.log that nothing writes to: it has other lines, or only old ones.
echo 'Jan  1 10:00:00 pc sshd[8]: Server listening on 0.0.0.0 port 22.' >/var/log/auth.log
recon; has "an auth.log with no log-in in it does not hide the journal" '^ +1 alice from 192\.0\.2\.5 \(publickey\)' "$(part R18)"
echo 'Jan  2 10:00:00 pc sshd[7]: Accepted password for bob from 203.0.113.9 port 50000 ssh2' >/var/log/auth.log
printf '#!/bin/sh\ncase "$*" in *rsyslogd*) exit 1;; esac\nexec /usr/bin/pgrep "$@"\n' >"$W/bin/pgrep"
recon; has "an auth.log that nothing writes to is said" 'nothing writes to /var/log/auth\.log now' "$(part R18)"
hasnt "no shell error on the terminal" '\.sh: line [0-9]+: ' "$(cat "$W/out")"

kill "${pids[@]}" 2>/dev/null
rm -rf "$W" /tmp/made-up-tmp
exit $FAIL
