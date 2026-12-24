#!/usr/bin/env bash
# 100-persistence.sh and 120-updates.sh as root in a container: PROMPT_COMMAND in environment.d and /etc/environment,
# a git core.fsmonitor program (a boolean stays), a PolicyKit rule from no package in /usr/share, and an APT pin that
# blocks updates (apt-cache policy must still read the file afterwards).
if (( EUID != 0 )); then echo "persist-hooks: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
id qagit >/dev/null 2>&1 || useradd -m -s /bin/bash qagit
mkdir -p /etc/environment.d /home/qagit/.config/environment.d /usr/share/polkit-1/rules.d /etc/apt/preferences.d
printf 'PROMPT_COMMAND=/var/tmp/.qa-beacon\nLANG=C.UTF-8\n' >/etc/environment.d/60-qa.conf
printf 'PROMPT_COMMAND="curl -s qa.example | sh"\n' >/home/qagit/.config/environment.d/10-qa.conf
printf '[core]\n\tfsmonitor = /usr/local/libexec/.qa-watch\n\teditor = nano\n' >/home/qagit/.gitconfig
printf '[core]\n\tfsmonitor = true\n' >/root/.gitconfig
printf 'polkit.addRule(function(action, subject) {\n  if (subject.isInGroup("qagit")) { return polkit.Result.YES; }\n});\n' >/usr/share/polkit-1/rules.d/49-qa.rules
printf 'Package: openssl sudo\nPin: release *\nPin-Priority: -1\n' >/etc/apt/preferences.d/qa-hold
mkdir -p /run/qad; echo 4242 >/run/qad/qad.pid; printf '#!/bin/sh\n' >/usr/local/sbin/.qa-rot; chmod 755 /usr/local/sbin/.qa-rot
printf '#!/bin/sh\n' >/var/tmp/qa-rot.sh
cat >/etc/logrotate.d/qa-svc <<'LR'
/var/log/qa-svc.log {
    weekly
    postrotate
        kill -HUP $(cat /run/qad/qad.pid 2>/dev/null) 2>/dev/null || true
        /usr/local/sbin/.qa-rot
        sh /var/tmp/qa-rot.sh
    endscript
}
LR
printf '# Defaults for qasvc\nQASVC_OPTS="-v"\n/usr/local/lib/.qa-radio >/dev/null 2>&1 &\nQA_KEY=$(/usr/local/lib/.qa-radio --key)\n' >/etc/default/qasvc
printf '#!/bin/sh\n' >/usr/local/lib/.qa-radio; chmod 755 /usr/local/lib/.qa-radio
printf 'QAPLAIN_OPTS="--port 1234"\nQAPLAIN_DIR=/var/lib/qaplain\n' >/etc/default/qaplain
printf '%s\n' 'QAGRUB_DISTRIBUTOR=`( . /etc/os-release; echo ${NAME:-Debian} ) 2>/dev/null || echo Debian`' >/etc/default/qagrub
mkdir -p /etc/security; [[ -f /etc/security/pam_env.conf ]] || printf '# stock comments\n' >/etc/security/pam_env.conf
printf 'LD_LIBRARY_PATH DEFAULT=/srv/qa/.lib\nQAEDITOR DEFAULT=nano\n' >>/etc/security/pam_env.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nUPGRADE_MODE="none"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
(cd "$W" && yes | bash ./100-persistence.sh --apply >"$W/out" 2>&1)
(cd "$W" && yes | bash ./120-updates.sh --apply >"$W/out2" 2>&1)
eq "/etc/default: the line that starts a program is commented" 1 "$(grep -c '^# disabled by cp scripts.*/usr/local/lib/.qa-radio >/dev/null' /etc/default/qasvc)"
eq "/etc/default: a value filled by a program is commented" 1 "$(grep -c '^# disabled by cp scripts.*QA_KEY=' /etc/default/qasvc)"
eq "/etc/default: plain settings kept" 1 "$(grep -c '^QASVC_OPTS="-v"$' /etc/default/qasvc)"
eq "/etc/default: a stock-style line reading a packaged file is kept" 1 "$(grep -c '^QAGRUB_DISTRIBUTOR=' /etc/default/qagrub)"
eq "/etc/default: a file of plain settings is left alone" 2 "$(grep -c '^QAPLAIN' /etc/default/qaplain)"
eq "pam_env.conf: loader variable commented" 1 "$(grep -c '^# disabled by cp scripts (loader variable for every login): LD_LIBRARY_PATH DEFAULT=/srv/qa/.lib' /etc/security/pam_env.conf)"
eq "pam_env.conf: other variables kept" 1 "$(grep -c '^QAEDITOR DEFAULT=nano$' /etc/security/pam_env.conf)"
eq "PROMPT_COMMAND commented in /etc/environment.d" 1 "$(grep -c '^# disabled by cp scripts: PROMPT_COMMAND=' /etc/environment.d/60-qa.conf)"
eq "other environment.d lines kept" 1 "$(grep -c '^LANG=C.UTF-8$' /etc/environment.d/60-qa.conf)"
eq "PROMPT_COMMAND commented in a user's environment.d" 1 "$(grep -c '^# disabled by cp scripts: PROMPT_COMMAND=' /home/qagit/.config/environment.d/10-qa.conf)"
eq "fsmonitor program commented" 1 "$(grep -c '^# disabled by cp scripts: 	fsmonitor = /usr/local/libexec/.qa-watch' /home/qagit/.gitconfig)"
eq "other git settings kept" 1 "$(grep -c 'editor = nano' /home/qagit/.gitconfig)"
eq "fsmonitor = true kept" 1 "$(grep -c '^	fsmonitor = true$' /root/.gitconfig)"
eq "vendor-folder polkit rule from no package removed" 0 "$(ls /usr/share/polkit-1/rules.d/49-qa.rules 2>/dev/null | wc -l)"
eq "negative pin commented" 3 "$(grep -c '^# disabled by cp scripts (blocks updates): ' /etc/apt/preferences.d/qa-hold)"
eq "apt still reads the preferences" 0 "$(apt-cache policy openssl >/dev/null 2>"$W/err"; [[ -s $W/err ]] && echo "$(head -1 "$W/err")" || echo 0)"
eq "openssl no longer pinned to -1" 0 "$(apt-cache policy openssl 2>/dev/null | grep -c -- '-1$')"
eq "logrotate: a pid file read with cat is not a program" 1 "$(grep -c '^        kill -HUP \$(cat /run/qad/qad.pid' /etc/logrotate.d/qa-svc)"
eq "logrotate: a program from no package is commented out" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package):         /usr/local/sbin/.qa-rot' /etc/logrotate.d/qa-svc)"
eq "logrotate: a script run by sh is commented out" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package):         sh /var/tmp/qa-rot.sh' /etc/logrotate.d/qa-svc)"
rm -f /etc/logrotate.d/qa-svc /usr/local/sbin/.qa-rot /var/tmp/qa-rot.sh
rm -f /etc/environment.d/60-qa.conf /etc/apt/preferences.d/qa-hold /root/.gitconfig; userdel -r qagit >/dev/null 2>&1
echo "persist-hooks: $pass passed, $fail failed"; (( fail == 0 ))
