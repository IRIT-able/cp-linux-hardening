#!/usr/bin/env bash
# 50-services.sh with the real Exim (Debian's split configuration): a relay list that ends in a negated entry, TLS avoided for every
# host, refused connections unlogged, every environment variable kept, VRFY for everyone, the queue for every user, pipes in
# /etc/aliases, an RCPT ACL that accepts on the sender's domain alone, an authenticator that lets every password in and a mail
# spool others can read are fixed; an unseen copy to an outside address and a pipe in an :include: list are reported.
# exim4 -bV and exim4 -bh check the result. Runs as root in a container with exim4 installed.
if (( EUID != 0 )); then echo "exim-gaps: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
[[ -f /etc/exim4/update-exim4.conf.conf ]] || { echo "SKIP exim-gaps: exim4 is not installed"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
E=/etc/exim4; U=$E/update-exim4.conf.conf; C=$E/conf.d; M=$C/main/000_qa-macros; Q=/root/qa-exim; rm -rf $Q; mkdir -p $Q; cp -a $E $Q/etc; cp -a /etc/aliases $Q/aliases
sed -i -E "s/^dc_eximconfig_configtype=.*/dc_eximconfig_configtype='internet'/; s/^dc_other_hostnames=.*/dc_other_hostnames='hall.test'/; s/^dc_relay_nets=.*/dc_relay_nets='192.168.40.0\/24'/; s/^dc_use_split_config=.*/dc_use_split_config='true'/; s/^dc_local_interfaces=.*/dc_local_interfaces=''/" $U
printf 'MAIN_RELAY_NETS = 192.168.40.0/24 : !192.168.40.7\nREMOTE_SMTP_HOSTS_AVOID_TLS = *\nMAIN_LOG_SELECTOR = +smtp_protocol_error -connection_reject -size_reject\nMAIN_KEEP_ENVIRONMENT = *\nSYSTEM_ALIASES_PIPE_TRANSPORT = address_pipe\nMAIN_TLS_ENABLE = yes\n' >$M
printf 'acl_smtp_vrfy = accept\nqueue_list_requires_admin = false\n' >$C/main/99_qa-options
sed -i 's/^acl_check_rcpt:$/&\n  accept\n    sender_domains = hall.test\n/' $C/acl/30_exim4-config_check_rcpt
printf 'qa_plain:\n  driver = plaintext\n  public_name = PLAIN\n  server_prompts = :\n  server_condition = ${if eq{1}{1}{yes}{no}}\n  server_set_id = $auth2\n' >$C/auth/35_qa-plain
sed -i 's/^  mode = 0660$/  mode = 0666/' $C/transport/30_exim4-config_mail_spool
printf 'qa_copy:\n  debug_print = "R: qa_copy for $local_part@$domain"\n  driver = redirect\n  unseen\n  data = archive@far.example\n\n' >$C/router/350_qa-copy
printf 'qa-hook: "|/usr/local/bin/qa-hook"\nqa-list: :include:/etc/exim4/qa-list\n' >>/etc/aliases; printf 'root\n"|/usr/local/bin/qa-list-hook"\n' >$E/qa-list
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(exim4)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
smtp() { printf 'EHLO x\nMAIL FROM:<%s>\nRCPT TO:<b@other.test>\nQUIT\n' "$1" | exim4 -bh "$2" 2>/dev/null | grep -cE '^250 Accepted'; }
update-exim4.conf >/dev/null 2>&1
eq "before: a stranger relays (the list ends in !x), so does a sender of the firm's domain" "1 1" "$(smtp a@far.test 203.0.113.9) $(smtp a@hall.test 198.51.100.4)"
(cd "$W" && CP_TS=e1 yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
eq "exim reads the result" 0 "$(exim4 -bV >/dev/null 2>&1; echo $?)"
eq "no relay for strangers or for a sender's domain, the office still relays" "0 0 1" "$(smtp a@far.test 203.0.113.9) $(smtp a@hall.test 198.51.100.4) $(smtp a@far.test 192.168.40.20)"
eq "relay macro ends in !*" "MAIN_RELAY_NETS = 192.168.40.0/24 : !192.168.40.7 : !*" "$(act $M | grep MAIN_RELAY_NETS)"
eq "macros: TLS avoidance, environment, pipes gone" 0 "$(act $M | grep -cE 'AVOID_TLS|KEEP_ENVIRONMENT|PIPE_TRANSPORT')"
eq "log selector keeps the rest" "MAIN_LOG_SELECTOR = +smtp_protocol_error|MAIN_TLS_ENABLE = yes" "$(act $M | grep -v MAIN_RELAY_NETS | paste -sd'|')"
eq "VRFY and the queue as Exim ships them" 0 "$(act $C/main/99_qa-options | wc -l)"
eq "accept on the sender's domain gone, the rest of the ACL stays" "0 1" "$(act $C/acl/30_exim4-config_check_rcpt | grep -c sender_domains) $(grep -c '^    hosts = :' $C/acl/30_exim4-config_check_rcpt)"
eq "every-password authenticator condition gone" "0 1" "$(act $C/auth/35_qa-plain | grep -c server_condition) $(act $C/auth/35_qa-plain | grep -c 'driver = plaintext')"
eq "mail spool 0660" 1 "$(grep -c '^  mode = 0660$' $C/transport/30_exim4-config_mail_spool)"
eq "unseen copy reported" 1 "$(grep -c 'router qa_copy .* sends a copy of mail (unseen) to archive@far.example' "$W/out")"
eq "pipe in an :include: list reported" 1 "$(grep -c 'qa-list (an :include: list of /etc/aliases) pipes mail into a command' "$W/out")"
s=$(cat $U $M $C/*/*); (cd "$W" && CP_TS=e2 yes | bash ./50-services.sh --apply >"$W/out2" 2>&1); eq "second run changes nothing" "$s" "$(cat $U $M $C/*/*)"
# stock files: nothing to change
rm -rf $E; cp -a $Q/etc $E; cp -a $Q/aliases /etc/aliases; . "$REPO/lib/common.sh"; set +eu; n=0
for f in $C/acl/* $C/auth/* $C/router/* $C/transport/* $E/exim4.conf.template; do cmp -s <(exim_conf_stream "$f") "$f" || n=$((n+1)); done; eq "stock conf.d and template: no change" 0 "$n"
n=0; for f in $C/main/*; do cmp -s <(exim_macros_stream "$f") "$f" || n=$((n+1)); done; eq "stock main files: no change" 0 "$n"
rm -rf $E; cp -a $Q/etc $E; cp -a $Q/aliases /etc/aliases; rm -rf $Q; update-exim4.conf 2>/dev/null
(( fail )) && grep -E 'ERROR|command not found|Traceback' "$W/out"
echo "exim-gaps: $pass passed, $fail failed"; (( fail == 0 ))
