#!/usr/bin/env bash
# 50-services.sh: snapserver.conf through snapserver_conf_stream (control port on 127.0.0.1, doc_root the package's
# web player, process:// and server-mode tcp:// streams off) and the old file put back when the service does not
# come back. As root in a container with snapserver installed (systemctl is a stub); offline the stream alone.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^snapserver_conf_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '[server]' 'threads = -1' '[http]' 'enabled = true' 'doc_root = /' '[tcp]' 'enabled = true' 'bind_to_address = 0.0.0.0' \
  'port = 1705' '[stream]' 'source = pipe:///tmp/snapfifo?name=default' 'source = process:///opt/qa/feed?name=studio' \
  'source = tcp://0.0.0.0:4953?name=guest&mode=server' 'source = tcp://192.0.2.4:4953?name=mixer&mode=client' >"$T/s.conf"
act() { snapserver_conf_stream "$1" | grep -Ev '^[[:space:]]*(#|$)'; }
eq "control port local" 1 "$(act "$T/s.conf" | grep -cx 'bind_to_address = 127.0.0.1')"
eq "web root is the web player" 1 "$(act "$T/s.conf" | grep -cx "doc_root = $([[ ! -d /usr/share/snapserver/snapweb && -d /usr/share/snapserver ]] && echo /usr/share/snapserver || echo /usr/share/snapserver/snapweb)")"
printf '%s\n' '[http]' 'doc_root = /var/www/snapweb' '[tcp]' '#bind_to_address = 0.0.0.0' '[stream]' 'source = tcp://127.0.0.1:4953?name=player&mode=server' 'source = tcp://localhost?name=b' >"$T/l.conf"
eq "a player on this machine and its own web folder stay" 3 "$(act "$T/l.conf" | grep -cE '^(source = tcp|doc_root = /var/www/snapweb)')"
eq "no bind_to_address (every address): added in [tcp]" "bind_to_address = 127.0.0.1" "$(act "$T/l.conf" | grep -A1 '^\[tcp\]' | tail -1)"
eq "... not with SNAPSERVER_CONTROL_ANY=yes" 0 "$(SNAPSERVER_CONTROL_ANY=yes act "$T/l.conf" | grep -c bind_to)"
snapserver_conf_stream "$T/l.conf" >"$T/l2.conf"; eq "added once" "" "$(snapserver_conf_stream "$T/l2.conf" | diff - "$T/l2.conf")"
eq "process:// stream off" 0 "$(act "$T/s.conf" | grep -c 'process://')"
eq "server-mode tcp:// stream off" 0 "$(act "$T/s.conf" | grep -c 'mode=server')"
eq "pipe stream and client-mode tcp:// kept" 2 "$(act "$T/s.conf" | grep -cE 'pipe:///tmp/snapfifo|mode=client')"
eq "control port number kept" 1 "$(act "$T/s.conf" | grep -cx 'port = 1705')"
eq "an already hardened file is unchanged" 1 "$(snapserver_conf_stream "$T/s.conf" >"$T/h.conf"; cmp -s <(snapserver_conf_stream "$T/h.conf") "$T/h.conf" && echo 1)"
eq "SNAPSERVER_CONTROL_ANY=yes keeps the address" 1 "$(SNAPSERVER_CONTROL_ANY=yes snapserver_conf_stream "$T/s.conf" | grep -cx 'bind_to_address = 0.0.0.0')"
if (( EUID == 0 )) && [[ -f /etc/snapserver.conf ]]; then
  M=/etc/snapserver.conf; cp -a $M /root/qa-snapserver.conf; cat "$T/s.conf" >$M; chmod 666 $M
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(snapserver)\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
  chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
  eq "installed: control port local" 1 "$(grep -cx 'bind_to_address = 127.0.0.1' $M)"
  eq "installed: not writable by others" 0 "$(( 8#$(stat -c %a $M) & 8#022 ))"
  cat "$T/s.conf" >$M; cp -a $M "$W/before"; CP_TS=qa2
  (cd "$W" && QA_DOWN=1 yes | QA_DOWN=1 bash ./50-services.sh --apply >"$W/out2" 2>&1)
  eq "file put back when the service does not start" 1 "$(cmp -s $M "$W/before" && echo 1)"
  cp -a /root/qa-snapserver.conf $M
fi
echo "snapserver: $pass passed, $fail failed"; (( fail == 0 ))
