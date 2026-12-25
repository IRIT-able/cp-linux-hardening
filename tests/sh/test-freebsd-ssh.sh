#!/usr/bin/env bash
# freebsd/30-ssh.sh from start to end on a stand-in FreeBSD (freebsd/tests/standin.bash) with the real sshd, whose own
# "sshd -T" says what is in effect: included files, "Key=value", Match blocks, key files and commands, rc.conf options.
if (( EUID != 0 )); then echo "freebsd-ssh: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-ssh: only in a container"; exit 0; fi
[[ -x /usr/sbin/sshd ]] || { echo "SKIP freebsd-ssh: no sshd"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; mkdir -p /run/sshd /usr/local/etc/ssh; ssh-keygen -A >/dev/null; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "bert:$H:1002:1002::0:0:Bert:/home/bert:/bin/sh"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(bert)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd)'
C=/etc/ssh/sshd_config; D=/etc/ssh/sshd_config.d; for s in sshd openssh; do printf '#!/bin/sh\n' >/etc/rc.d/$s; done
said() { grep -c -- "$1" "$W/out"; }; now() { /usr/sbin/sshd -T "${@:2}" | awk -v k="$1" '$1 == k {sub(/^[^ ]+ /, ""); print; exit}'; }
new() { rm -rf "$D" /etc/ssh/*.conf; mkdir -p "$D"; printf '%s\n' "$@" >"$C"; printf 'sshd_enable="YES"\n' >/etc/rc.conf; touch "$W/svc/sshd"; : >"$W/calls"; }
again() { bsd_run 30-ssh apply; eq "$1: second run changes nothing" "" "$(grep -E '\[(CHANGED|ERROR)\]' "$W/out")"; }

new 'Include /etc/ssh/sshd_config.d/*.conf' 'Include local.conf' 'Port 22'
echo 'PermitRootLogin=yes' >$D/10-a.conf; printf 'PermitEmptyPasswords yes\nInclude /etc/ssh/deeper.conf\n' >/etc/ssh/local.conf; echo 'X11Forwarding "yes"' >/etc/ssh/deeper.conf
cat $C $D/* /etc/ssh/*.conf | md5sum >"$W/s"; bsd_run 30-ssh audit; eq "audit changes nothing, and says what it would do" "$(cat "$W/s") yes" "$(cat $C $D/* /etc/ssh/*.conf | md5sum) $(grep -q WOULD "$W/out" && echo yes)"
bsd_run 30-ssh apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "Key=value in a drop-in, an included file, one included by it" "no no no" "$(now permitrootlogin) $(now permitemptypasswords) $(now x11forwarding)"; eq "no error" 0 "$(said '\[ERROR\]')"
again "included files"

# a file sshd reads that cannot be written: no CHANGED for a value that is not in effect
new 'Include /etc/ssh/local.conf'; echo 'PermitRootLogin yes' >/etc/ssh/local.conf
sed -i 's/^set_stream() {/set_stream() { [[ $1 == *local.conf ]] \&\& { cat "$1"; return; };/' "$W/r/freebsd/30-ssh.sh"
bsd_run 30-ssh apply; eq "a value still in effect is an error" "1 0" "$(said 'ERROR.*PermitRootLogin') $(said 'CHANGED.*PermitRootLogin')"; cp "$REPO/freebsd/30-ssh.sh" "$W/r/freebsd/30-ssh.sh"

new 'AuthorizedKeysFile .ssh/authorized_keys /var/db/keys/%u'; bsd_run 30-ssh apply; eq "a second key file" ".ssh/authorized_keys .ssh/authorized_keys2" "$(now authorizedkeysfile)"
eq "... and the old place is named" 1 "$(said "REPORT.*took login keys from '.ssh/authorized_keys /var/db/keys/%u'")"
new 'AuthorizedKeysFile none'; bsd_run 30-ssh apply; eq "no key files at all stays" none "$(now authorizedkeysfile)"
new 'Include /etc/ssh/sshd_config.d/*.conf' 'Port 22'; printf '#!/bin/sh\n' >/usr/local/keys.sh; chmod 755 /usr/local/keys.sh; echo /usr/local/bin/qa-ldap >>"$W/pkgfiles"; mkdir -p /usr/local/bin; cp /usr/local/keys.sh /usr/local/bin/qa-ldap
printf 'Match User bert\n  AuthorizedKeysCommand /usr/local/keys.sh %%u\n  AuthorizedKeysCommandUser nobody\n  AuthorizedKeysFile /var/tmp/k\n  PermitEmptyPasswords "yes"\nMatch User anna\n  AuthorizedKeysFile /etc/ssh/keys/%%u\n  AuthorizedKeysCommand /usr/local/bin/qa-ldap\n  AuthorizedKeysCommandUser nobody\n' >$D/z.conf
bsd_run 30-ssh apply; b=(-C user=bert,host=x,addr=127.0.0.1); a=(-C user=anna,host=x,addr=127.0.0.1)
eq "Match block in a drop-in" "no|none|.ssh/authorized_keys .ssh/authorized_keys2" "$(now permitemptypasswords "${b[@]}")|$(now authorizedkeyscommand "${b[@]}")|$(now authorizedkeysfile "${b[@]}")"
eq "a key folder and a packaged program in a Match block stay" "/etc/ssh/keys/%u|/usr/local/bin/qa-ldap" "$(now authorizedkeysfile "${a[@]}")|$(now authorizedkeyscommand "${a[@]}")"
eq "... and the block is shown" 1 "$(said 'z.conf has Match blocks')"; again "Match blocks"
new 'Port 22' 'Match all' '  PermitRootLogin "yes"'; bsd_run 30-ssh apply; eq "Match all with quotes" "no 0" "$(now permitrootlogin) $(said '\[ERROR\]')"
echo /bin/sh >>"$W/pkgfiles"; new 'AuthorizedKeysCommand /bin/sh /usr/local/keys.sh %u' 'AuthorizedKeysCommandUser nobody'; bsd_run 30-ssh apply; eq "a script run through sh" none "$(now authorizedkeyscommand)"
new 'AuthorizedKeysCommand=/usr/local/bin/qa-ldap %u' 'AuthorizedKeysCommandUser nobody'; bsd_run 30-ssh apply; eq "a packaged key program" "/usr/local/bin/qa-ldap %u" "$(now authorizedkeyscommand)"

# a linked sshd_config: the text is backed up, and the link stays
new 'PermitRootLogin yes'; mv $C /usr/local/etc/ssh/site_config; ln -s /usr/local/etc/ssh/site_config $C; bsd_run 30-ssh apply
eq "linked sshd_config" "no link 1" "$(now permitrootlogin) $([[ -L $C ]] && echo link) $(grep -rc '^PermitRootLogin yes' "$W"/state/cp-backup/*/usr/local/etc/ssh/site_config)"; rm -f $C /usr/local/etc/ssh/site_config

# ---------- options in rc.conf ----------
fl() { sed -n "s/^$1=//p" "${2:-/etc/rc.conf}" | tr -d '"'; }
new 'Port 22'; echo 'sshd_flags="-4 -p 2222 -o PermitRootLogin=yes"' >>/etc/rc.conf; bsd_run 30-ssh apply
eq "only -o goes" "-4 -p 2222" "$(fl sshd_flags)"; eq "restarted once" 1 "$(grep -c 'service sshd restart' "$W/calls")"; again "sshd_flags"
new 'Port 22'; echo "sshd_flags=\"-4oPort=2222 -o 'PermitRootLogin yes'\"" >>/etc/rc.conf; rm -f "$W/svc/sshd"; bsd_run 30-ssh apply
eq "a port set with -o is kept (sshd adds it to the file's)" "-4 -p 22 -p 2222 1" "$(fl sshd_flags) $(said "sshd's port (22 2222) came from its command line")"; eq "a server that was off stays off" 0 "$(grep -c 'service sshd \(re\)\?start' "$W/calls")"
new 'Port 22'; printf 'Port 2200\nPermitRootLogin yes\n' >/usr/local/etc/ssh/other; mkdir -p /etc/rc.conf.d; echo 'sshd_flags="-f /usr/local/etc/ssh/other"' >/etc/rc.conf.d/sshd; bsd_run 30-ssh apply
eq "another configuration file, set in rc.conf.d" "-p 2200 1" "$(fl sshd_flags /etc/rc.conf.d/sshd) $(said 'sshd was started with /usr/local/etc/ssh/other')"; rm -f /etc/rc.conf.d/sshd
new 'Port 22'; echo 'sshd_flags="-o PermitRootLogin=yes"' >>/etc/rc.conf; touch "$W/norestart"; bsd_run 30-ssh apply; rm -f "$W/norestart"
eq "a failed restart: options back, server started, an error" "-o PermitRootLogin=yes there 1" "$(fl sshd_flags) $([[ -e $W/svc/sshd ]] && echo there) $(said 'ERROR.*restart sshd')"
cp /usr/sbin/sshd /usr/local/sbin/sshd; new 'Port 22'; echo 'Port 22' >/usr/local/etc/ssh/sshd_config; printf 'sshd_enable="NO"\nopenssh_enable="YES"\nopenssh_flags="-o PermitRootLogin=yes"\n' >/etc/rc.conf; rm -f "$W/svc/sshd"; touch "$W/svc/openssh"; bsd_run 30-ssh apply
eq "openssh_flags of the package's server" " 1" "$(fl openssh_flags) $(grep -c 'service openssh restart' "$W/calls")"; rm -f /usr/local/sbin/sshd
# The README's own limits (stricter than the toolkit's): used.
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(bert)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd)' 'SSH_MAX_SESSIONS="3"' 'SSH_LOGIN_GRACE="45"'
new 'Port 22' 'MaxSessions 10' 'LoginGraceTime 120'; bsd_run 30-ssh apply
eq "SSH_MAX_SESSIONS and SSH_LOGIN_GRACE from the README" "3 45" "$(now maxsessions) $(now logingracetime)"; again "README limits"
(( fail )) && [[ -n ${QA_SHOW:-} ]] && cat "$W/out"
echo "freebsd-ssh: $pass passed, $fail failed"; (( fail == 0 ))
