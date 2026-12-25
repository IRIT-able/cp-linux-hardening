#!/usr/bin/env bash
# lib/common.sh: sudo rules with several host parts, PAM types in capitals, Match blocks written on Windows, packages of required
# services, accounts with an unusual UID, old password hashes, copies in the backup folder, package sources that are switched off.
# Runs as root in a container.
if (( EUID != 0 )); then echo "lib-helpers: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
export CP_STATE_DIR="$W/st" CP_TS=qa; mkdir -p "$W/st"; . "$REPO/lib/common.sh"; set +u; touch "$CP_LOG"
yn() { "$@" >/dev/null && echo yes || echo no; }

# ---------- sudo ----------
for r in 'u ALL=(ALL) ALL' '%g ALL = NOPASSWD : ALL' 'u ALL=(root) NOPASSWD:SETENV: ALL' '%g ALL=(www) /usr/bin/id : HOST = ALL' 'u ALL=/usr/bin/id, ALL'; do eq "every command: $r" yes "$(yn sudo_rule_all "$r")"; done
for r in 'u ALL=(ALL:ALL) /usr/bin/id' 'u ALL=/usr/bin/id : HOST = /usr/bin/uptime' 'u ALL=/usr/sbin/ALLOW' '%g HOST = NOPASSWD : /usr/bin/id'; do eq "named commands: $r" no "$(yn sudo_rule_all "$r")"; done
eq "a shell escape behind a tag with a blank" /usr/bin/less "$(sudo_rule_escape '%g ALL=(ALL) NOPASSWD : /usr/bin/less /var/log/x')"
eq "a shell escape in the second host part" /bin/bash "$(sudo_rule_escape '%g ALL=/usr/bin/id : HOST = (root) /bin/bash')"
eq "none" "" "$(sudo_rule_escape '%g ALL=(ALL) NOPASSWD: /usr/bin/id')"
eq "weak options" "exempt_group=x|timestamp_timeout = \"-1\"" "$(sudo_weak_default 'Defaults exempt_group=x')|$(sudo_weak_default 'Defaults env_reset, timestamp_timeout = "-1"')"
eq "timestamp_timeout=5 is none" "" "$(sudo_weak_default 'Defaults timestamp_timeout=5')"

# ---------- PAM, sshd ----------
printf 'AUTH required pam_env.so\nauth [success=1 default=ignore] pam_unix.so\nSession required pam_unix.so\n' >"$W/pam"; eq "PAM types in capitals" yes "$(yn pam_sane "$W/pam")"
printf 'auth required pam_unix.so\nauht required pam_env.so\n' >"$W/pam"; eq "a wrong type is refused" no "$(yn pam_sane "$W/pam")"
printf 'Port 22\r\nMatch User x\r\n  PermitRootLogin "yes"\r\n  PermitEmptyPasswords yes\r\n  X11Forwarding no\r\n' >"$W/ssh"
eq "Match block with CRLF and quotes" 2 "$(ssh_weak_stream "$W/ssh" | grep -c '^# disabled by cp scripts:.*Permit')"
eq "a harmless one keeps its lines" "" "$(printf 'Match User x\r\n  PermitRootLogin no\r\n' >"$W/ssh"; ssh_weak_stream "$W/ssh" | diff - "$W/ssh")"

# ---------- packages of required services ----------
REQUIRED_SERVICES=(docker dovecot cups proftpd wireguard postgresql); REQUIRED_PACKAGES=(); INSTALL_PACKAGES=()
for p in docker.io containerd dovecot-imapd cups-daemon proftpd-core wireguard-tools postgresql-15; do eq "$p is protected" yes "$(yn is_protected_pkg $p)"; done
for p in cups-browsed docker-doc postfix; do eq "$p is not" no "$(yn is_protected_pkg $p)"; done
eq "no path is in no package, without an error" "no " "$(yn is_pkg_file "") $(is_pkg_file "" 2>&1)"
eq "a packaged file, also through the merged folders" "yes yes" "$(yn is_pkg_file /usr/bin/passwd) $(yn is_pkg_file /bin/passwd)"

# ---------- cp_init: readable new files, a closed backup folder ----------
cp "$REPO/config.conf.example" "$W/c.conf"; chmod 600 "$W/c.conf"
eq "umask 022 whatever root's is, the copies for root alone" "0022 700" "$(umask 077; CP_STATE_DIR="$W/s2" CP_CONFIG="$W/c.conf" bash -c 'mkdir -p "$CP_STATE_DIR"; . "$1/lib/common.sh"; cp_init QA --apply >/dev/null 2>&1; echo "$(umask) $(stat -c %a "$CP_STATE_DIR/cp-backup")"' _ "$REPO")"

# ---------- people ----------
UID_MIN=5000 AUTHORIZED_USERS=(qahigh qalow) AUTHORIZED_ADMINS=()
useradd -u 61000 qahigh; useradd -u 1801 qalow; useradd -u 1802 qahidden
eq "listed accounts count whatever their UID" "qahigh qalow" "$(human_users | grep '^qa' | sort | paste -sd' ')"
eq "nobody does not" 0 "$(AUTHORIZED_USERS=(nobody); human_users | grep -cx nobody)"
if python3 -c 'import crypt' 2>/dev/null; then
  usermod -p "$(python3 -W ignore -c 'import crypt; print(crypt.crypt("harbour9", "ab"))')" qalow
  pw_matches qalow harbour9; a=$?; pw_matches qalow other; b=$?; usermod -L qalow; pw_matches qalow harbour9; eq "an old DES hash is compared, a locked one never matches" "0 1 1" "$a $b $?"
fi

# ---------- backup folder ----------
MODE=apply
printf one >"$W/f"; remove_kept "$W/f"; printf two >"$W/f"; remove_kept "$W/f"; printf three >"$W/f"; remove_kept "$W/f"
eq "three removals of one name keep three copies" "one two three" "$(cat "$CP_BACKUP$W/f") $(cat "$CP_BACKUP$W/f.before-removal") $(cat "$CP_BACKUP$W/f.before-removal-2")"
eval 'cp() { command cp "$@"; [[ $* == *half* ]] && return 1; return 0; }'   # in eval: the calls above are the real cp
echo text >"$W/half"; backup_file "$W/half"; eq "a copy that broke off does not stay" "1 no" "$? $([[ -e $CP_BACKUP$W/half ]] && echo yes || echo no)"; unset -f cp

# ---------- the database settings are only removed with a copy that can be read ----------
mkdir -p /etc/mysql/qa; echo '[mysqld]' >/etc/mysql/qa/x.cnf
eval 'tar() { return 2; }'; my_unit() { :; }; my_apply "bind-address=127.0.0.1" >"$W/out"; rc=$?; unset -f tar
eq "no copy, no change" "1 1 [mysqld]" "$rc $(grep -c 'nothing changed' "$W/out") $(cat /etc/mysql/qa/x.cnf)"

# ---------- package sources ----------
if [[ $(. /etc/os-release; echo "$ID") == debian ]]; then
  OS_ID=debian; rm -f /etc/apt/sources.list.d/*; : >/etc/apt/sources.list
  s() { printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm\nComponents: main\n%s\nTypes: deb\nURIs:\n http://security.debian.org/debian-security\nSuites: bookworm-security\nComponents: main\n%s' "$1" "$2" >/etc/apt/sources.list.d/qa.sources; }
  MODE=audit
  s "" ""; eq "both on, the address on the next line: nothing to do" "" "$(fix_debian_sources)"
  s "" $'Enabled: no\n'; eq "the security source is off: added" 1 "$(fix_debian_sources | grep -c 'add the Debian security source')"
  s $'Enabled: no\n' $'Enabled: no\n'; eq "all off: the standard sources" 1 "$(fix_debian_sources | grep -c 'replace the frozen/missing')"
fi
userdel qahigh; userdel qalow; userdel qahidden; rm -rf /etc/mysql/qa
echo "lib-helpers: $pass passed, $fail failed"; (( fail == 0 ))
