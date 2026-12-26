#!/usr/bin/env bash
# nrpe_cfg_stream (lib/common.sh), used by 50-services.sh: NRPE takes no caller arguments, no $(...), no weak seed,
# TLS 1.2+, and allowed_hosts lets in only the listed servers and loopback. With nagios-nrpe-server installed, the
# stock nrpe.cfg changes only by ssl_version, and the real nrpe starts with the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^nrpe_cfg_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '# NRPE' 'server_port=5666' 'allowed_hosts=127.0.0.1,::1,10.9.0.7,0.0.0.0/0,10.9.9.9' 'dont_blame_nrpe=1' \
  'allow_bash_command_substitution=1' 'allow_weak_random_seed=1' 'ssl_version=SSLv3+' \
  'command[check_load]=/usr/lib/nagios/plugins/check_load -w 5 -c 10' 'command[check_any]=/bin/sh -c "$ARG1$"' >"$T/nrpe.cfg"
g() { awk -F= -v k="$1" '$1==k {sub(/^[^=]*=/,""); print}' "$2"; }
NRPE_ALLOWED_HOSTS=(10.9.0.7); nrpe_cfg_stream "$T/nrpe.cfg" 1 >"$T/o"
eq "only listed host and loopback" "127.0.0.1,::1,10.9.0.7" "$(g allowed_hosts "$T/o")"
eq "no caller arguments" 0 "$(g dont_blame_nrpe "$T/o")"
eq "no \$(...)" 0 "$(g allow_bash_command_substitution "$T/o")"
eq "no weak seed" 0 "$(g allow_weak_random_seed "$T/o")"
eq "TLS 1.2 or newer" "TLSv1.2+" "$(g ssl_version "$T/o")"
eq "an \$ARG1\$ command is commented out" 1 "$(grep -c '^# disabled by cp scripts: command\[check_any\]' "$T/o")"
eq "a plain command is kept" 1 "$(grep -c '^command\[check_load\]' "$T/o")"
nrpe_cfg_stream "$T/o" 1 >"$T/o2"; eq "a hardened file is unchanged" 1 "$(cmp -s "$T/o" "$T/o2" && echo 1)"
NRPE_ALLOWED_HOSTS=(); nrpe_cfg_stream "$T/nrpe.cfg" >"$T/o3"
eq "no list: only the any-address entry goes" "127.0.0.1,::1,10.9.0.7,10.9.9.9" "$(g allowed_hosts "$T/o3")"
printf 'allowed_hosts=0.0.0.0/0\n' >"$T/w"; eq "only an any-address entry: this machine stays" "127.0.0.1,::1" "$(nrpe_cfg_stream "$T/w" | g allowed_hosts /dev/stdin)"
eq "... and the private networks when nrpe is required" 1 "$(nrpe_cfg_stream "$T/w" 0 yes | g allowed_hosts /dev/stdin | grep -c '^127.0.0.1,::1,10.0.0.0/8')"
printf 'allowed_hosts=127.0.0.1,203.0.113.5,::/0\n' >"$T/w"; eq "a required nrpe: a server that is named stays beside the private networks" "127.0.0.1,203.0.113.5,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16" "$(nrpe_cfg_stream "$T/w" 0 yes | g allowed_hosts /dev/stdin)"
eq "a drop-in gets no ssl_version line" 1 "$(grep -c '^ssl_version' "$T/o3")"
printf 'command[x]=/bin/true\n' >"$T/d.cfg"; eq "main file: ssl_version added when missing" "TLSv1.2+" "$(nrpe_cfg_stream "$T/d.cfg" 1 | g ssl_version /dev/stdin)"
eq "NRPE_ARGS=yes keeps \$ARG commands" 0 "$(NRPE_ARGS=yes nrpe_cfg_stream "$T/nrpe.cfg" | grep -c '^# disabled')"
printf 'allowed_hosts=0.0.0.0/0\n' >"$T/w"; NRPE_ALLOWED_HOSTS=(10.9.0.7 10.9.0.8); eq "the README's servers got in through the any-address entry only: named" "127.0.0.1,::1,10.9.0.7,10.9.0.8" "$(nrpe_cfg_stream "$T/w" 0 yes | g allowed_hosts /dev/stdin)"
printf 'allowed_hosts=127.0.0.1,10.9.0.7\n' >"$T/w"; eq "... and one that is missing in a list" "127.0.0.1,10.9.0.7,10.9.0.8" "$(nrpe_cfg_stream "$T/w" | g allowed_hosts /dev/stdin)"; NRPE_ALLOWED_HOSTS=()
printf 'allowed_hosts=0.0.0.0/1, 128.0.0.0/1, 10.9.0.7\n' >"$T/w"; eq "two halves are every address too" "10.9.0.7" "$(nrpe_cfg_stream "$T/w" | g allowed_hosts /dev/stdin)"
printf 'nrpe_user = nagios\nnrpe_group = root\nssl_version = TLSv1.2+\ndebug=1\ndont_blame_nrpe = 0\n' >"$T/w"; eq "lines with blanks as NRPE reads them, no root" "nrpe_user=nagios|nrpe_group=nagios|ssl_version=TLSv1.2+|debug=0|dont_blame_nrpe=0" "$(nrpe_cfg_stream "$T/w" 1 | paste -sd'|')"
if (( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]]; then
  W=$T/repo; mkdir -p "$W/stub" "$W/state" /etc/nagios; [[ -f /etc/nagios/nrpe.cfg ]] && cp -a /etc/nagios/nrpe.cfg "$T/stock"; cp -r "$REPO/." "$W/"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"
  run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(nagios-nrpe-server)\n%s\n' "$1"; } >"$W/config.conf"; (cd "$W" && yes | PATH=$W/stub:$PATH CP_STATE_DIR=$W/state CP_TS=qa bash ./50-services.sh --apply >"$W/out" 2>&1); }
  printf 'nrpe_user=nagios\nssl_version=TLSv1.2+\n' >/etc/nagios/nrpe.cfg; run ''
  eq "no allowed_hosts at all answers everyone: this machine and the private networks" "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 1" "$(g allowed_hosts /etc/nagios/nrpe.cfg) $(grep -c 'nrpe answered every address' "$W/out")"
  printf 'nrpe_user=nagios\nssl_version=TLSv1.2+\n' >/etc/nagios/nrpe.cfg; run 'NRPE_ALLOWED_HOSTS=(10.9.0.7)'; eq "... or the README's server" "127.0.0.1,::1,10.9.0.7" "$(g allowed_hosts /etc/nagios/nrpe.cfg)"
  cp /etc/nagios/nrpe.cfg "$T/one"; run 'NRPE_ALLOWED_HOSTS=(10.9.0.7)'; eq "... once" "" "$(diff "$T/one" /etc/nagios/nrpe.cfg)"
  if [[ -f $T/stock ]]; then cp -a "$T/stock" /etc/nagios/nrpe.cfg; else rm -rf /etc/nagios; fi
fi
if [[ -f /etc/nagios/nrpe.cfg ]] && command -v nrpe >/dev/null 2>&1 || [[ -x /usr/sbin/nrpe ]]; then
  eq "stock nrpe.cfg: only ssl_version changes" 1 "$(diff <(nrpe_cfg_stream /etc/nagios/nrpe.cfg 1) /etc/nagios/nrpe.cfg | grep -c '^<')"
  NRPE_ALLOWED_HOSTS=(10.9.0.7); nrpe_cfg_stream "$T/nrpe.cfg" 1 | sed 's|^server_port=.*|server_port=15666|' >"$T/run.cfg"
  printf 'pid_file=%s/nrpe.pid\nnrpe_user=nobody\nnrpe_group=nogroup\n' "$T" >>"$T/run.cfg"
  /usr/sbin/nrpe -c "$T/run.cfg" -d >/dev/null 2>&1; sleep 1
  eq "the real nrpe starts with the result" 1 "$([[ -s $T/nrpe.pid ]] && kill -0 "$(cat "$T/nrpe.pid")" 2>/dev/null && echo 1)"
  [[ -s $T/nrpe.pid ]] && kill "$(cat "$T/nrpe.pid")" 2>/dev/null
fi
echo "nrpe: $pass passed, $fail failed"; (( fail == 0 ))
