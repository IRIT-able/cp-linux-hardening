#!/usr/bin/env bash
# 30-ssh.sh: AcceptEnv loses library and interpreter variables (LD_*, PYTHON*, BASH_ENV, a wildcard matching one),
# keeps LANG, LC_* and the like, comments out a line left empty, and the real sshd accepts the result. Runs as root in
# a container with openssh-server installed (systemctl is a stub). The helpers are also checked without sshd.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null
eq "bad names" "LD_PRELOAD PYTHONPATH * L* BASH_ENV" "$(ssh_acceptenv_bad LANG 'LC_*' LD_PRELOAD PYTHONPATH '*' 'L*' COLORTERM NO_COLOR GIT_PROTOCOL BASH_ENV)"
eq "nothing bad in the stock line" "" "$(ssh_acceptenv_bad LANG 'LC_*' COLORTERM NO_COLOR)"
T=$(mktemp); printf '%s\n' 'AcceptEnv LANG LC_* LD_PRELOAD PYTHONPATH' 'AcceptEnv BASH_ENV' 'Port 22' >"$T"
out=$(ssh_acceptenv_stream "$T" "LD_PRELOAD PYTHONPATH BASH_ENV")
eq "names kept on the line" 1 "$(grep -cx 'AcceptEnv LANG LC_\*' <<<"$out")"
eq "an emptied line is commented out" 1 "$(grep -cx '# disabled by cp scripts: AcceptEnv BASH_ENV' <<<"$out")"
eq "other lines untouched" 1 "$(grep -cx 'Port 22' <<<"$out")"
eq "no active line with a bad name" 0 "$(grep -v '^#' <<<"$out" | grep -cE 'LD_|PYTHON|BASH_ENV')"
rm -f "$T"
if (( EUID == 0 )) && [[ -x /usr/sbin/sshd ]]; then
  C=/etc/ssh/sshd_config; cp -a $C /root/qa-ae; mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1
  mkdir -p /etc/ssh/sshd_config.d; printf 'AcceptEnv LANG LC_* LD_PRELOAD PYTHONPATH\n' >/etc/ssh/sshd_config.d/50-env.conf
  printf 'AcceptEnv *\n' >>$C
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(ssh)\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out" 2>&1)
  ae=$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="acceptenv" {print $2}' | sort -u | tr '\n' ' ')
  eq "sshd accepts the result" 0 "$(/usr/sbin/sshd -t >/dev/null 2>&1; echo $?)"
  eq "AcceptEnv in effect" "LANG LC_* " "$ae"
  eq "the wildcard line is commented out" 1 "$(grep -c '^# disabled by cp scripts: AcceptEnv \*' $C)"
  cp -a /root/qa-ae $C; rm -f /etc/ssh/sshd_config.d/50-env.conf
fi
echo "ssh-acceptenv: $pass passed, $fail failed"; (( fail == 0 ))
