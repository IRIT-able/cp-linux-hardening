#!/usr/bin/env bash
# afp_conf_stream (lib/common.sh), used by 50-services.sh: no guest or plain-text login, no saved passwords, no admin
# group, no volume of /, links not followed, hosts allow from NETATALK_HOSTS_ALLOW. Offline; with netatalk
# installed, afpd must read the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^afp_conf_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '[Global]' 'uam list = uams_guest.so uams_clrtxt.so uams_dhx2.so' 'save password = yes' 'admin group = staff' \
  'hosts allow = 0.0.0.0/0' 'log file = /var/log/afpd.log' '' '[Proofs]' 'path = /srv/qa/proofs' 'follow symlinks = yes' '' \
  '[Everything]' 'path = /' 'valid users = @staff' '' '[Homes]' 'basedir regex = /home' >"$T/afp.conf"
act() { afp_conf_stream "$T/afp.conf" | grep -Ev '^[[:space:]]*(#|$)'; }
eq "guest and cleartext logins gone" "uam list = uams_dhx2.so" "$(act | grep '^uam list')"
eq "save password no" 1 "$(act | grep -cx 'save password = no')"
eq "admin group off" 0 "$(act | grep -c '^admin group')"
eq "hosts allow any off without a README value" 0 "$(act | grep -c '^hosts allow')"
eq "hosts allow from NETATALK_HOSTS_ALLOW" "hosts allow = 10.44.0.0/16" "$(NETATALK_HOSTS_ALLOW=10.44.0.0/16 afp_conf_stream "$T/afp.conf" | grep '^hosts allow')"
eq "follow symlinks no" 1 "$(act | grep -cx 'follow symlinks = no')"
eq "the whole-disk volume is commented out, header and lines" 0 "$(act | grep -cE '^\[Everything\]|^path = /$|valid users = @staff')"
eq "other volumes and homes kept" "2" "$(act | grep -cE '^\[(Proofs|Homes)\]')"
eq "log file kept" 1 "$(act | grep -c '^log file')"
printf '%s\n' '[Global]' 'uam list = uams_guest.so' >"$T/g"
eq "only guest left: dhx2 put in" "uam list = uams_dhx2.so" "$(afp_conf_stream "$T/g" | grep '^uam list')"
eq "hosts allow added to [Global] when missing" "hosts allow = 10.9.0.0/16" "$(NETATALK_HOSTS_ALLOW=10.9.0.0/16 afp_conf_stream "$T/g" | grep '^hosts allow')"
eq "kept admin group stays" 1 "$(NETATALK_ADMIN_GROUP=staff afp_conf_stream "$T/afp.conf" | grep -cx 'admin group = staff')"
afp_conf_stream "$T/afp.conf" >"$T/h"; eq "an already hardened file is unchanged" 1 "$(cmp -s <(afp_conf_stream "$T/h") "$T/h" && echo 1)"
if command -v afpd >/dev/null; then
  mkdir -p /srv/qa/proofs; afp_conf_stream "$T/afp.conf" >"$T/v"
  eq "afpd reads the result" 0 "$(afpd -F "$T/v" -V >/dev/null 2>&1; echo $?)"
  out=$(timeout 4 netatalk -d -F "$T/v" 2>&1); rc=$?
  eq "netatalk runs with the result (stopped by timeout)" 124 "$rc"; (( rc == 124 )) || echo "$out" | tail -3
fi
echo "netatalk: $pass passed, $fail failed"; (( fail == 0 ))
