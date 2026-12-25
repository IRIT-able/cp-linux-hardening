#!/usr/bin/env bash
# 30-ssh.sh against the real sshd: what sshd -T says after the run counts, not what the log says. A stopped service, weak
# values in every file sshd reads (drop-ins, Include, Match, SSHD_OPTS), and what a README needs (X2Go, X11, SSH_KEYS_KEEP).
# Runs as root in a container with openssh-server (installed here when it is missing); systemctl is a stand-in.
if (( EUID != 0 )); then echo "ssh-effective: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -x /usr/sbin/sshd ]]; then
  { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server; } >/dev/null 2>&1
  [[ -x /usr/sbin/sshd ]] || { echo "ssh-effective: openssh-server is not installed - skipped"; exit 0; }
fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX) || exit 1; cp -r "$REPO/." "$W/"; mkdir "$W/fake"
cat >"$W/fake/systemctl" <<S
#!/bin/bash
echo "\$*" >>$W/sc.log
case "\$*" in 'cat ssh') cat $W/unit ;; is-active*) exit 0 ;; 'restart ssh') [[ ! -e $W/norestart ]] ;; esac
S
chmod 755 "$W/fake/systemctl"
C=/etc/ssh/sshd_config; D=/etc/ssh/sshd_config.d; ssh-keygen -A >/dev/null 2>&1; cp $C "$W/stock"; cp /etc/default/ssh "$W/def"
grep -q '^qa:' /etc/passwd || useradd -m -s /bin/bash qa
fresh() { cp "$W/stock" $C; cp "$W/def" /etc/default/ssh; rm -rf $D /etc/ssh/extra /home/qa/.ssh /opt/qa; mkdir -p $D /run/sshd /etc/ssh/extra /opt/qa; chmod 600 /etc/ssh/ssh_host_*_key
  : >"$W/sc.log"; printf 'EnvironmentFile=-/etc/default/ssh\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n' >"$W/unit"; }
top() { printf '%s\n' "$@" | cat - $C >"$W/n" && cat "$W/n" >$C; }
run() { # NAME MODE CONFIG-LINE...
  local o=$1 m=$2; shift 2; { cat "$REPO/config.conf.example"; printf '%s\n' 'REQUIRED_SERVICES=(ssh)' "$@"; } >"$W/config.conf"
  (cd "$W" && CP_TS="$o" PATH="$W/fake:$PATH" bash ./30-ssh.sh "--$m" >"$W/$o" 2>&1)
}
T() { local k=$1; shift; /usr/sbin/sshd -T "$@" 2>/dev/null | awk -v k="$k" '$1 == k { $1 = ""; print substr($0, 2) }' | paste -sd'|' -; }
R() { T "$1" -C user=root,host=x,addr=192.0.2.4; }
n() { grep -cE -- "$1" "$W/$2"; }
warned() { grep -c -- "$1" "/root/cp-warn-$2.txt" 2>/dev/null; }

# ---- sshd stopped: no /run/sshd, host keys open to all ----
fresh; top 'Port 2222' 'PermitRootLogin yes' 'LogLevel QUIET'; rmdir /run/sshd; chmod 644 /etc/ssh/ssh_host_*_key
run a0 audit
eq "audit leaves /run/sshd and the keys" "no 644" "$([[ -d /run/sshd ]] && echo yes || echo no) $(stat -c %a /etc/ssh/ssh_host_rsa_key)"
eq "audit without sshd -T calls no weak value a default" 1 "$(n 'WOULD CHANGE.*LogLevel INFO' a0)"
run a1 apply
eq "stopped sshd: settings written" "no INFO 3" "$(T permitrootlogin) $(T loglevel) $(T maxauthtries)"
eq "the port stays" 2222 "$(T port)"; eq "no error" 0 "$(n '\[ERROR\]' a1)"

# ---- X2Go and X11 ----
fresh; run b1 apply 'REQUIRED_SERVICES=(ssh x2goserver)'
eq "X2Go keeps TCP forwarding, the rest goes" "yes no any any no no" "$(T allowtcpforwarding) $(T disableforwarding) $(T permitopen) $(T permitlisten) $(T allowagentforwarding) $(T gatewayports)"
eq "... said in the end summary" 1 "$(warned 'X2Go is required' b1)"
fresh; run b2 apply 'SSH_EXTRA="no"'
eq "SSH_EXTRA=no keeps X11" "yes no no" "$(T x11forwarding) $(T disableforwarding) $(T allowtcpforwarding)"
fresh; run b3 apply; eq "by default every kind of forwarding is off" "yes no none" "$(T disableforwarding) $(T allowtcpforwarding) $(T permitopen)"

# ---- key stores ----
K1='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsY2VudHJhbC1rZXktb2YtcWEtdXNlci0wMQ qa@central'
fresh; mkdir -p /etc/ssh/keys /var/tmp/.k; echo "$K1" >/etc/ssh/keys/qa; echo "ssh-ed25519 AAAAplanted x@y" >/var/tmp/.k/qa
top 'AuthorizedKeysFile "/etc/ssh/keys/%u" /var/tmp/.k/%u'
run c1 apply 'SSH_KEYS_KEEP=(qa)'
eq "key stores reset" ".ssh/authorized_keys .ssh/authorized_keys2" "$(T authorizedkeysfile)"
eq "the key of a user the config names moves along" "$K1" "$(cat /home/qa/.ssh/authorized_keys 2>/dev/null)"
eq "... with the right owner and mode" "qa 600 qa 700" "$(stat -c '%U %a' /home/qa/.ssh/authorized_keys /home/qa/.ssh 2>/dev/null | paste -sd' ' -)"
eq "a store others can write to is named, not copied" 1 "$(warned '/var/tmp/.k/qa, which others could' c1)"
fresh; top 'AuthorizedKeysFile /etc/ssh/keys/%u'; run c2 apply
eq "nobody in SSH_KEYS_KEEP: nothing copied" no "$([[ -e /home/qa/.ssh ]] && echo yes || echo no)"
fresh; echo 'SSHD_OPTS="-o AuthorizedKeysFile=/etc/ssh/keys/%u"' >/etc/default/ssh; mkdir -m 777 /home/qa/.ssh; chown qa: /home/qa/.ssh; run c3 apply 'SSH_KEYS_KEEP=(qa)'
eq "a key store named in SSHD_OPTS: closed, and the key moves along" 'SSHD_OPTS=""|'"$K1|755" "$(grep '^SSHD_OPTS' /etc/default/ssh)|$(cat /home/qa/.ssh/authorized_keys 2>/dev/null)|$(stat -c %a /home/qa/.ssh)"
fresh; printf '%s\n' 'Match User qa' '  AuthorizedKeysFile /etc/ssh/keys/%u' 'Match User root' '  AuthorizedKeysFile /etc/ssh/.k/%u' >>$C; mkdir -p /etc/ssh/.k; run c4 apply
eq "a safe store in a Match block stays and is named" "/etc/ssh/keys/%u 1" "$(T authorizedkeysfile -C user=qa,host=x,addr=192.0.2.4) $(warned 'reads login keys from /etc/ssh/keys/%u' c4)"
eq "a hidden one goes" ".ssh/authorized_keys .ssh/authorized_keys2" "$(R authorizedkeysfile)"
chmod 777 /etc/ssh/keys; run c5 apply; eq "one others can write to goes" ".ssh/authorized_keys .ssh/authorized_keys2" "$(T authorizedkeysfile -C user=qa,host=x,addr=192.0.2.4)"
rm -rf /etc/ssh/keys /etc/ssh/.k

# ---- one refused edit does not undo the others ----
fresh; printf '#!/bin/sh\n' >/opt/qa/keys; chmod 755 /opt/qa/keys
top 'PermitRootLogin yes' 'AuthorizedKeysCommand=/opt/qa/keys' 'AuthorizedKeysCommandUser nobody'
run d1 apply
eq "'=' form of AuthorizedKeysCommand off, root login off" "none no" "$(T authorizedkeyscommand) $(T permitrootlogin)"; eq "no error (d1)" 0 "$(n '\[ERROR\]' d1)"
fresh; echo 'ssh-ed25519 AAAAx y' >/var/tmp/.keys; top 'AuthorizedKeysCommand /bin/cat /var/tmp/.keys' 'AuthorizedKeysCommandUser nobody'
run d2 apply; eq "a packaged program that reads an unknown file" none "$(T authorizedkeyscommand)"
fresh; top 'AuthorizedKeysCommand /usr/bin/ssh-keyscan %h' 'AuthorizedKeysCommandUser nobody'
run d3 apply; eq "a packaged helper stays" "/usr/bin/ssh-keyscan %h" "$(T authorizedkeyscommand)"

fresh; O='SSHD_OPTS="-o AuthorizedKeysCommand=/usr/bin/ssh-keyscan -o AuthorizedKeysCommandUser=nobody"'; echo "$O" >/etc/default/ssh
run d4 apply; eq "... also on the command line" "$O" "$(grep '^SSHD_OPTS' /etc/default/ssh)"

# ---- a file sshd does not start with, Windows line ends, no last newline ----
fresh; top 'PermitRootLogin yes' 'NoSuchOption yes'; echo 'Nonsense 1' >"$D/20 x.conf"; run k0 audit
eq "audit names a keyword sshd does not know" "1 1" "$(n 'WOULD CHANGE.*does not know' k0) $(grep -c '^NoSuchOption' $C)"
run k1 apply; eq "without it every setting is written" "no 3 0" "$(T permitrootlogin) $(T maxauthtries) $(n '\[ERROR\]' k1)"
fresh; printf 'UsePAM yes\r\nMatch User root\r\n  PermitRootLogin yes\r\n' >$C; run k2 apply; eq "a block with CR LF" no "$(R permitrootlogin)"
fresh; printf 'Port 22' >$D/30-p.conf; run k3 audit; eq "a missing last newline is no weak line" 0 "$(n 'WOULD CHANGE.*Match blocks' k3)"

# ---- every file sshd reads ----
fresh; printf 'PermitRootLogin=yes\nPermitEmptyPasswords = "yes"\n' >$D/10-a.conf
printf 'X11Forwarding yes\nAuthorizedKeysFile /var/tmp/.k/%%u\nInclude extra/deep\n' >/etc/ssh/extra/a.conf; echo 'IgnoreRhosts no' >/etc/ssh/extra/deep
echo 'MaxAuthTries 50' >$D/plain; top 'Include /etc/ssh/extra/*.conf' "Include $D/*"
run e1 apply
eq "drop-ins and Include files" "no no no yes 3 .ssh/authorized_keys .ssh/authorized_keys2" "$(T permitrootlogin) $(T permitemptypasswords) $(T x11forwarding) $(T ignorerhosts) $(T maxauthtries) $(T authorizedkeysfile)"
eq "no error (e1)" 0 "$(n '\[ERROR\]' e1)"
run e2 apply; eq "second run changes nothing" 0 "$(n '\[CHANGED\]' e2)"
fresh; run e3 apply 'SSH_ROOT_LOGIN="prohibit-password"'; run e4 apply 'SSH_ROOT_LOGIN="prohibit-password"'
eq "prohibit-password once" "without-password 0" "$(T permitrootlogin) $(n '\[CHANGED\]' e4)"
fresh; top 'Port 22'; printf 'PermitRootLogin yes\n' >/etc/ssh/extra/x; chmod 755 /etc/ssh/extra
cp "$W/lib/common.sh" "$W/common.keep"; sed -i 's/^is_protected_path() {/&\n  [[ $1 == *extra\/x ]] \&\& return 0/' "$W/lib/common.sh"; top 'Include /etc/ssh/extra/x'
run e5 apply; cp "$W/common.keep" "$W/lib/common.sh"
eq "a value that stays in effect is an error" 1 "$(n 'ERROR.*permitrootlogin is still "yes"' e5)"

# ---- Match blocks ----
fresh; printf '%s\n' 'Match User root' '  AuthorizedKeysFile /var/tmp/.k/%u' '  AuthorizedKeysCommand /opt/qa/keys' '  AuthorizedKeysCommandUser nobody' '  PermitRootLogin "yes"' '  Banner none' >$D/90-x.conf
printf '#!/bin/sh\n' >/opt/qa/keys; printf '%s\n' 'Match User qa' '  PermitRootLogin without-password' 'Match all' '  MaxAuthTries 50' '  HostbasedAuthentication yes' '  X11Forwarding yes' '  MaxSessions 2' >>$C
run f1 apply
eq "root's block in a drop-in" "no none .ssh/authorized_keys .ssh/authorized_keys2" "$(R permitrootlogin) $(R authorizedkeyscommand) $(R authorizedkeysfile)"
eq "a block for everyone" "3 no no 2" "$(T maxauthtries) $(T hostbasedauthentication) $(T x11forwarding) $(T maxsessions)"
eq "other lines of a block stay" 1 "$(grep -c '^  Banner none' $D/90-x.conf)"
eq "the blocks of both files are shown" 2 "$(n 'REPORT.*has Match blocks' f1)"; eq "root by key in a block is named, not changed" "1 1" "$(warned 'lets root in with a key' f1) $(grep -c '^  PermitRootLogin without-password' $C)"
eq "no error (f1)" 0 "$(n '\[ERROR\]' f1)"

# ---- options on the command line ----
fresh; echo 'SSHD_OPTS="-4 -p 2222 -o PermitRootLogin=yes -oPermitEmptyPasswords=yes -o ClientAliveCountMax=2"' >/etc/default/ssh
run g1 apply
eq "options that undo a setting go, the others stay" 'SSHD_OPTS="-4 -p 2222 -o ClientAliveCountMax=2"' "$(grep '^SSHD_OPTS' /etc/default/ssh)"
eq "restarted, not reloaded" "1 0" "$(grep -cx 'restart ssh' "$W/sc.log") $(grep -cx 'reload ssh' "$W/sc.log")"; eq "no error (g1)" 0 "$(n '\[ERROR\]' g1)"
fresh; printf '%s\n' "SSHD_OPTS='-o \"PermitRootLogin yes\" -o \"Ciphers aes256-ctr\" -4'" >/etc/default/ssh
run g3 apply
eq "quoted options with a space" "SSHD_OPTS=\"-o 'Ciphers aes256-ctr' -4\"" "$(grep '^SSHD_OPTS' /etc/default/ssh)"; eq "no error (g3)" 0 "$(n '\[ERROR\]' g3)"
fresh; echo 'SSHD_OPTS="-o PermitRootLogin=yes"' >/etc/default/ssh; touch "$W/norestart"; run g4 apply; rm -f "$W/norestart"
eq "sshd does not start again: the options file goes back and it is started" 'SSHD_OPTS="-o PermitRootLogin=yes" 2 1' "$(grep '^SSHD_OPTS' /etc/default/ssh) $(grep -cx 'restart ssh' "$W/sc.log") $(n 'ERROR.*restart sshd' g4)"
fresh; echo 'SSHD_OPTS="-f /opt/qa/cfg"' >/etc/default/ssh; printf 'ExecStart=/usr/sbin/sshd -D -o PermitRootLogin=yes\n' >"$W/unit"
run g2 apply; eq "-f and an own ExecStart are named" 2 "$(grep -cE 'starts sshd with -f|ssh.service starts' /root/cp-warn-g2.txt)"

# ---- SetEnv, certificates, DSA ----
fresh; top 'SetEnv LD_PRELOAD=/var/tmp/x.so APP="a b"' 'TrustedUserCAKeys /etc/ssh/ca.pub'
dss=0; /usr/sbin/sshd -t -o PubkeyAcceptedAlgorithms=+ssh-dss 2>/dev/null && { dss=1; top 'HostKeyAlgorithms +ssh-dss' 'PubkeyAcceptedAlgorithms +ssh-dss'; }
run h1 apply
eq "SetEnv loses the loader variable only" "APP=a b" "$(T setenv)"
eq "a CA key is named, not removed" "1 /etc/ssh/ca.pub" "$(warned TrustedUserCAKeys h1) $(T trustedusercakeys)"
(( dss )) && eq "no DSA keys" 0 "$(/usr/sbin/sshd -T 2>/dev/null | grep -cE '^(hostkeyalgorithms|pubkeyacceptedalgorithms) .*ssh-dss')"
fresh; top 'SetEnv PATH=/usr/bin:/bin'; run h2 apply; eq "PATH is only reported" "1 PATH=/usr/bin:/bin" "$(n 'REPORT.*SetEnv sets PATH' h2) $(T setenv)"
eq "no shell error in any run" "" "$(grep -hE 'unbound variable|syntax error|command not found|: line [0-9]+:' "$W"/[a-k][0-9] | grep -v 'Bad configuration option' | sort -u | head -5)"
(( fail )) && grep -hE '\[ERROR\]' "$W"/[a-h][0-9] | cut -c1-250 | sort | uniq -c | head -20
fresh; rm -rf /etc/ssh/extra /opt/qa /var/tmp/.k /var/tmp/.keys
echo "ssh-effective: $pass passed, $fail failed"; (( fail == 0 ))
