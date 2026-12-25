#!/usr/bin/env bash
# 30-ssh.sh, ssh client files: jump host lines that run the packaged ssh stay whatever paths their arguments name; programs and
# libraries from no package go, also behind "bash -c", in an Include'd file and in a home outside /home. sshd and systemctl are
# stand-ins. Changes accounts, so it runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "ssh-client-config: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX) || exit 1; cp -r "$REPO/." "$W/"; mkdir "$W/fake"
{ cat "$REPO/config.conf.example"; echo 'REQUIRED_SERVICES=(ssh)'; echo 'FORENSICS_DONE="yes"'; } >"$W/config.conf"
printf '#!/bin/sh\nexit 0\n' >"$W/fake/sshd"; printf '#!/bin/sh\nexit 1\n' >"$W/fake/systemctl"; chmod 755 "$W"/fake/*
mkdir -p /etc/ssh /home/qa/.ssh/config.d /home/qa/bin /srv/amy/.ssh /opt/qa; [[ -f /etc/ssh/sshd_config ]] || echo 'UsePAM yes' >/etc/ssh/sshd_config
grep -q '^qa:' /etc/passwd || echo 'qa:x:4001:4001::/home/qa:/bin/bash' >>/etc/passwd
grep -q '^amy:' /etc/passwd || echo 'amy:x:4002:4002::/srv/amy:/bin/bash' >>/etc/passwd
[[ -x /usr/bin/ssh ]] || { install -m 755 /bin/true /usr/bin/ssh; echo /usr/bin/ssh >/var/lib/dpkg/info/qa-ssh.list; }   # a packaged ssh
# A link to a packaged program that dpkg lists without /usr, as nc is.
install -m 755 /bin/true /usr/bin/qa-nc.real; ln -sf /usr/bin/qa-nc.real /etc/alternatives/qa-nc; ln -sf /etc/alternatives/qa-nc /usr/bin/qa-nc; echo /bin/qa-nc.real >/var/lib/dpkg/info/qa-nc.list
printf '#!/bin/sh\n' >/usr/local/bin/qa-tunnel; chmod 755 /usr/local/bin/qa-tunnel
for f in /opt/qa/.x /home/qa/bin/hop /opt/qa/p.so /opt/qa/s.py; do printf '#!/bin/sh\n' >"$f"; chmod 755 "$f"; done; touch /home/qa/.ssh/key /opt/qa/known
C=/home/qa/.ssh/config
cat >$C <<'S'
Include ~/.ssh/config.d/*
Host keep
  ProxyCommand ssh -o UserKnownHostsFile=/dev/null -W %h:%p jump
  ProxyCommand ssh -q -W %h:%p jump 2>/dev/null
  ProxyCommand ssh -i /home/qa/.ssh/key -W %h:%p jump
  ProxyCommand /usr/bin/ssh -F /opt/qa/known -W %h:%p jump
  ProxyCommand exec ssh -i ~/.ssh/key -W %h:%p jump 2>&1
  ProxyCommand bash -c 'ssh -i /home/qa/.ssh/key -W %h:%p jump'
  ProxyCommand none
  ProxyCommand not-installed-here %h /opt/qa/known
  ProxyCommand qa-nc -X connect -x proxy:3128 %h %p
  ProxyCommand qa-tunnel access %h
  PKCS11Provider none
Host gone
  ProxyCommand /opt/qa/.x %h
  ProxyCommand=/opt/qa/.x %h
  ProxyCommand "/opt/qa/.x" %h
  ProxyCommand ~/bin/hop %h %p
  ProxyCommand /bin/bash -c '/opt/qa/.x & exec ssh -W %h:%p jump'
  ProxyCommand ssh -W %h:%p jump; /opt/qa/.x
  ProxyCommand python3 /opt/qa/s.py %h
  ProxyCommand env A=1 /opt/qa/.x
  KnownHostsCommand /opt/qa/.x %H
  PKCS11Provider /opt/qa/p.so
  SecurityKeyProvider "/opt/qa/p.so"
S
[[ -e /usr/bin/python3 ]] || sed -i '/python3/d' $C
printf 'Host z\n  ProxyCommand /opt/qa/.x\n' >/home/qa/.ssh/config.d/c; cp /home/qa/.ssh/config.d/c /srv/amy/.ssh/config
want=$(sed -n '/^Host gone/,$p' $C | grep -c '^  ')
(cd "$W" && CP_TS=qa1 PATH="$W/fake:$PATH" bash ./30-ssh.sh --apply >"$W/out" 2>&1)
eq "jump host lines stay" 11 "$(sed -n '/^Host keep/,/^Host gone/p' $C | grep -c '^  ')"
eq "a tool from no package called by its name is reported" 1 "$(grep -c 'REPORT.*ProxyCommand runs /usr/local/bin/qa-tunnel' "$W/out")"
eq "programs and libraries from no package go" "" "$(sed -n '/^Host gone/,$p' $C | grep '^  ')"
eq "... as comments" "$want" "$(grep -c '^# disabled by cp scripts' $C)"
eq "a file read through Include" 1 "$(grep -c '^# disabled' /home/qa/.ssh/config.d/c)"
eq "a home outside /home" 1 "$(grep -c '^# disabled' /srv/amy/.ssh/config)"
(cd "$W" && CP_TS=qa2 PATH="$W/fake:$PATH" bash ./30-ssh.sh --apply >"$W/out2" 2>&1)
eq "second run leaves the client files alone" 0 "$(grep -c 'CHANGED.*LocalCommand off' "$W/out2")"
printf 'Host a\n  ProxyCommand none' >$C; (cd "$W" && CP_TS=qa3 PATH="$W/fake:$PATH" bash ./30-ssh.sh --audit >"$W/out3" 2>&1)
eq "a missing last newline is no finding" 0 "$(grep -c 'WOULD CHANGE.*LocalCommand off' "$W/out3")"
eq "no shell error" "" "$(grep -hE 'unbound variable|syntax error|command not found|: line [0-9]+:' "$W/out" "$W/out2")"
echo "ssh-client-config: $pass passed, $fail failed"; (( fail == 0 ))
