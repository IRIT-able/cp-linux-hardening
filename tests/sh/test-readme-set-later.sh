#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh): another file that the program reads besides the one the README names, and whose value counts
# instead: a later file of a folder read in name order (apt-cacher-ng, nginx conf.d, PowerDNS pdns.d, drop-ins of a systemd unit),
# or an earlier one where the first value counts (sshd_config.d). That file gets the README's value too, with the same test of the
# value (exact, <=, >=, "- KEY"), and the output names it with its line. A file that agrees, or whose value does not count, stays as it
# is; a program whose read order is not known is only named. A second run changes nothing. sshd: a key its main file lacks goes above
# the Include line, "+ KEY" of a key sshd reads once is "KEY", and a change that sshd -t refuses, or that sshd -T does not show in
# effect, is put back and said in red.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR; PATH=$PATH:/usr/sbin:/sbin
# go SYSTEM SERVICE ENTRY... -- FILE...: audit, apply, apply again
go() { local s=$1 v=$2 e=(); shift 2; while [[ $1 != -- ]]; do e+=("$1"); shift; done; shift
  apps_env "$s" ""; [[ $v == - ]] || svc "$v" 8080
  apps_conf "README_SETTINGS=($(printf '%q ' "${e[@]}"))"; app_cycle "$@"; }
said() { grep -c -- "$1" "$OUT"; }
md() { md5sum <"$1"; }

# ---- sshd: the first value counts, and the drop-ins are read at the Include line, above the README's line ----
if command -v sshd >/dev/null; then
  C=/etc/ssh/sshd_config; P=/etc/ssh/sshd_config.d; mkdir -p /run/sshd $P; ssh-keygen -A >/dev/null 2>&1; cp $C $HW/sshd.orig
  { echo "Include $P/*.conf"; grep -viE '^[[:space:]]*(include|macs|maxauthtries|logingracetime)[[:space:]]' $HW/sshd.orig; printf 'MACs hmac-sha2-512\nMaxAuthTries 6\n'; } >$C
  rm -f $P/*.conf; printf 'MACs hmac-md5,hmac-sha1\nMaxAuthTries 9\n' >$P/20-office.conf; printf 'LoginGraceTime 20\n' >$P/30-shop.conf
  printf 'MACs hmac-md5\n' >$P/40-late.conf; a=$(md $P/30-shop.conf); l=$(grep -n '^MACs' $C | cut -d: -f1)
  go linux ssh "ssh | $C | MACs | hmac-sha2-512,hmac-sha2-256" "ssh | $C | MaxAuthTries | <=3" "ssh | $C | LoginGraceTime | <=30" -- $C $P/20-office.conf $P/30-shop.conf $P/40-late.conf
  eq "sshd: the drop-in read first gets the README's values" "MACs hmac-sha2-512,hmac-sha2-256|MaxAuthTries 3" "$(grep -vE '^#' $P/20-office.conf | paste -sd'|')"
  eq "sshd: they are in effect" "logingracetime 20|macs hmac-sha2-512,hmac-sha2-256|maxauthtries 3" "$(sshd -T 2>/dev/null | grep -iE '^(macs|maxauthtries|logingracetime) ' | sort | paste -sd'|')"
  eq "sshd: each file is named with its line" "1 1" "$(said "$P/20-office.conf, line 1, has MACs hmac-md5,hmac-sha1 - read before $C") $(said "$P/20-office.conf, line 2, has MaxAuthTries 9 - read before $C")"
  eq "sshd: a drop-in that agrees (20 <= 30) stays" "$a 0" "$(md $P/30-shop.conf) $(said '30-shop.conf, line')"
  eq "sshd: every drop-in read before the main file gets it" "MACs hmac-sha2-512,hmac-sha2-256" "$(grep -v '^#' $P/40-late.conf)"
  eq "sshd: a key the main file has keeps its line there" "$l:MACs hmac-sha2-512,hmac-sha2-256" "$(grep -n '^MACs' $C)"
  eq "sshd: a copy of the drop-in as it was is kept" "MACs hmac-md5,hmac-sha1" "$(cat "$(find "$HW"/state/cp-backup -path "*$P/20-office.conf" | head -1)" 2>/dev/null | head -1)"
  # the README names a drop-in: only an earlier drop-in wins over it, the main file below the Include line does not
  printf 'MaxAuthTries 9\n' >$P/10-first.conf; printf 'MaxAuthTries 5\n' >$P/20-office.conf; rm -f $P/30-shop.conf $P/40-late.conf; m=$(md $C)
  go linux ssh "ssh | $P/20-office.conf | MaxAuthTries | <=4" -- $C $P/10-first.conf $P/20-office.conf
  eq "sshd: an earlier drop-in gets it, the main file stays" "MaxAuthTries 4|MaxAuthTries 4|$m" "$(grep -v '^#' $P/10-first.conf)|$(grep -v '^#' $P/20-office.conf)|$(md $C)"
  # the key above the Include line: the main file's value counts, nothing else changes
  { printf 'MaxAuthTries 6\n'; grep -viE '^[[:space:]]*maxauthtries[[:space:]]' $C; } >$HW/c && cat $HW/c >$C; printf 'MaxAuthTries 9\n' >$P/10-first.conf; rm -f $P/20-office.conf; a=$(md $P/10-first.conf)
  go linux ssh "ssh | $C | MaxAuthTries | <=3" -- $C $P/10-first.conf
  eq "sshd: above the Include line it counts itself: the drop-in stays" "$a maxauthtries 3" "$(md $P/10-first.conf) $(sshd -T 2>/dev/null | grep -i '^maxauthtries ')"
  # a key the main file does not have: the new line goes above the Include line, and the drop-in read first gets the value too
  W2=hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
  { echo "Include $P/*.conf"; grep -viE '^[[:space:]]*(include|macs)[[:space:]]' $HW/sshd.orig; } >$C; rm -f $P/*.conf; printf 'MACs hmac-sha1,hmac-sha2-256\n' >$P/10-office.conf
  go linux ssh "ssh | $C | MACs | $W2" -- $C $P/10-office.conf
  eq "sshd, a key it lacks: written above the Include line" "1 MACs $W2|2 Include $P/*.conf" "$(grep -nE '^(MACs|Include) ' $C | sed 's/:/ /' | paste -sd'|')"
  eq "sshd, a key it lacks: the drop-in read first gets it too, and it is in effect" "MACs $W2|macs $W2" "$(grep -v '^#' $P/10-office.conf)|$(sshd -T 2>/dev/null | grep '^macs ')"
  eq "sshd, a key it lacks: said" "1 1" "$(said "$C has no MACs line yet: the new one goes above line 1 (Include)") $(said "$P/10-office.conf, line 1, has MACs hmac-sha1,hmac-sha2-256 - read before $C")"
  # "+ MACs": sshd never reads a second line, so it is the same as "MACs"
  { echo "Include $P/*.conf"; grep -viE '^[[:space:]]*(include|macs)[[:space:]]' $HW/sshd.orig; } >$C; printf 'MACs hmac-sha1,hmac-sha2-256\n' >$P/10-office.conf
  go linux ssh "ssh | $C | + MACs | $W2" -- $C $P/10-office.conf
  eq "sshd, \"+ MACs\": read as MACs, in effect" "1 yes macs $W2" "$(grep -c '^MACs' $C) $(grep -q 'sshd reads only the first MACs line' "$OUT" && echo yes) $(sshd -T 2>/dev/null | grep '^macs ')"
  # sshd -t refuses the change: every file is put back, and that is said in red
  { echo "Include $P/*.conf"; grep -viE '^[[:space:]]*(include|macs)[[:space:]]' $HW/sshd.orig; } >$C; printf 'MACs hmac-sha1\n' >$P/10-office.conf; a=$(md $C); b=$(md $P/10-office.conf)
  apps_env linux ""; svc ssh 8080; apps_conf "README_SETTINGS=('ssh | $C | MACs | hmac-sha2-256,hmac-qa-none')"; APPS_ERR_OK='Bad SSH2 mac spec' app_run --apply
  eq "sshd -t refuses: both files back" "$a $b" "$(md $C) $(md $P/10-office.conf)"
  eq "sshd -t refuses: said in red" 1 "$(grep -c 'REPORT.*README, ssh: sshd -t refuses the new settings.*the files were put back' "$OUT")"
  # a file the table does not know (Include above the line) wins: sshd -T shows its value, so the files go back, said in red
  { echo "Include /etc/ssh/qa-office.conf"; echo "Include $P/*.conf"; grep -viE '^[[:space:]]*(include|macs)[[:space:]]' $HW/sshd.orig; } >$C; rm -f $P/*.conf
  printf 'MACs hmac-sha1\n' >/etc/ssh/qa-office.conf; a=$(md $C)
  apps_env linux ""; svc ssh 8080; apps_conf "README_SETTINGS=('ssh | $C | MACs | $W2')"; app_run --apply
  eq "sshd -T shows another value: put back, said in red" "$a 1" "$(md $C) $(grep -c "REPORT.*sshd -T shows MACs hmac-sha1 in effect, not the README's $W2.*put back" "$OUT")"
  rm -f /etc/ssh/qa-office.conf
  cp $HW/sshd.orig $C; rm -f $P/*.conf
else echo "SKIP sshd: not installed"; fi

# ---- apt-cacher-ng: every *.conf of its folder by name, the last value counts ----
A=/etc/apt-cacher-ng; mkdir -p $A; rm -f $A/*.conf
printf 'CacheDir: /var/cache/apt-cacher-ng\nExThreshold: 4\nDlMaxRetries: 2\nPassThroughPattern: ^$\n' >$A/acng.conf
printf 'ExThreshold: 2\n' >$A/aa-office.conf          # read before acng.conf: no matter
printf 'ExThreshold: 40\nDlMaxRetries: 9\nPassThroughPattern: .*\n' >$A/shop.conf
printf 'DlMaxRetries: 1\n' >$A/zz-agree.conf; a=$(md $A/aa-office.conf); b=$(md $A/zz-agree.conf)
go linux - "- | $A/acng.conf | ExThreshold | 4" "- | $A/acng.conf | DlMaxRetries | <=3" "- | $A/acng.conf | - PassThroughPattern" -- $A/acng.conf $A/shop.conf $A/aa-office.conf $A/zz-agree.conf
eq "apt-cacher-ng: the later file gets the README's values" "ExThreshold: 4|DlMaxRetries: 3" "$(grep -vE '^[[:space:]]*#' $A/shop.conf | paste -sd'|')"
eq "apt-cacher-ng: \"- KEY\" takes it out there too" "0 0" "$(grep -c '^PassThroughPattern' $A/shop.conf) $(grep -c '^PassThroughPattern' $A/acng.conf)"
eq "apt-cacher-ng: an earlier file and one that agrees (1 <= 3) stay" "$a $b" "$(md $A/aa-office.conf) $(md $A/zz-agree.conf)"
eq "apt-cacher-ng: named with the line" "1 1" "$(said "$A/shop.conf, line 1, has ExThreshold 40 - read after $A/acng.conf") $(said "$A/shop.conf, line 2, has DlMaxRetries 9")"
rm -f $A/*.conf

# ---- nginx: conf.d is read at its include line inside http; the last value counts ----
N=/etc/nginx; mkdir -p $N/conf.d; rm -f $N/conf.d/*
printf 'events {}\nhttp {\n  server_tokens on;\n  client_max_body_size 1m;\n  keepalive_timeout 20;\n  include %s/conf.d/*.conf;\n}\n' $N >$N/nginx.conf
printf 'server_tokens on;\nclient_max_body_size 50m;\n' >$N/conf.d/shop.conf; printf 'keepalive_timeout 10;\n' >$N/conf.d/office.conf; a=$(md $N/conf.d/office.conf)
go linux - "- | $N/nginx.conf | http/server_tokens | off" "- | $N/nginx.conf | http/client_max_body_size | <=2m" "- | $N/nginx.conf | http/keepalive_timeout | <=30" -- $N/nginx.conf $N/conf.d/shop.conf $N/conf.d/office.conf
eq "nginx: conf.d gets the README's values" "server_tokens off;|client_max_body_size 2m;" "$(paste -sd'|' $N/conf.d/shop.conf)"
eq "nginx: one that agrees (10 <= 30) stays" "$a 0" "$(md $N/conf.d/office.conf) $(said 'office.conf, line')"
eq "nginx: named with the line" 1 "$(said "$N/conf.d/shop.conf, line 2, has client_max_body_size 50m - read after $N/nginx.conf")"
# the include line above the key: nginx.conf's own value counts
printf 'events {}\nhttp {\n  include %s/conf.d/*.conf;\n  server_tokens on;\n}\n' $N >$N/nginx.conf; printf 'server_tokens on;\n' >$N/conf.d/shop.conf; a=$(md $N/conf.d/shop.conf)
go linux - "- | $N/nginx.conf | http/server_tokens | off" -- $N/nginx.conf $N/conf.d/shop.conf
eq "nginx: below the include line it counts itself: conf.d stays" "$a 1" "$(md $N/conf.d/shop.conf) $(grep -c 'server_tokens off;' $N/nginx.conf)"
rm -rf $N

# ---- PowerDNS: pdns.d after the whole pdns.conf, when pdns.conf names it ----
W=/etc/powerdns; mkdir -p $W/pdns.d; printf 'include-dir=%s/pdns.d\nmax-tcp-connections=20\n' $W >$W/pdns.conf; printf 'max-tcp-connections=500\n' >$W/pdns.d/60-shop.conf
go linux - "- | $W/pdns.conf | max-tcp-connections | <=20" -- $W/pdns.conf $W/pdns.d/60-shop.conf
eq "PowerDNS: the folder it names gets the README's value" "max-tcp-connections=20" "$(cat $W/pdns.d/60-shop.conf)"
sed -i '/include-dir/d' $W/pdns.conf; printf 'max-tcp-connections=500\n' >$W/pdns.d/60-shop.conf; a=$(md $W/pdns.d/60-shop.conf)
go linux - "- | $W/pdns.conf | max-tcp-connections | <=20" -- $W/pdns.conf $W/pdns.d/60-shop.conf
eq "PowerDNS: a folder it does not name is not read: it stays" "$a" "$(md $W/pdns.d/60-shop.conf)"
rm -rf $W

# ---- a systemd unit: its drop-ins are read after it, by name; one in /etc hides one of the same name in /usr/lib ----
U=/etc/systemd/system/qa-shop.service; mkdir -p $U.d /usr/lib/systemd/system/qa-shop.service.d
printf '[Unit]\nDescription=shop\n[Service]\nExecStart=/usr/local/sbin/qa-shop\nUMask=0027\nTimeoutStopSec=20\n' >$U
printf '[Service]\nUMask=0000\nTimeoutStopSec=90\n' >$U.d/50-office.conf; printf '[Service]\nTimeoutStopSec=10\n' >$U.d/60-agree.conf
printf '[Service]\nUMask=0000\n' >/usr/lib/systemd/system/qa-shop.service.d/50-office.conf; a=$(md $U.d/60-agree.conf); b=$(md /usr/lib/systemd/system/qa-shop.service.d/50-office.conf)
go linux qa-shop "qa-shop | $U | [Service]UMask | 0027" "qa-shop | $U | [Service]TimeoutStopSec | <=30" -- $U $U.d/50-office.conf $U.d/60-agree.conf
eq "unit: the drop-in gets the README's values" "[Service]|UMask=0027|TimeoutStopSec=30" "$(paste -sd'|' $U.d/50-office.conf)"
eq "unit: one that agrees, and one it hides, stay" "$a $b" "$(md $U.d/60-agree.conf) $(md /usr/lib/systemd/system/qa-shop.service.d/50-office.conf)"
eq "unit: named with the line, units read again" "1 1" "$(said "$U.d/50-office.conf, line 2, has \[Service\]UMask 0000 - read after $U") $(svc_calls | grep -c daemon-reload | sed 's/^[1-9][0-9]*$/1/')"
rm -rf $U $U.d /usr/lib/systemd/system/qa-shop.service.d

# ---- a program whose read order is not known: the other file is named, nothing more ----
Q=/etc/qa-prog; mkdir -p $Q/conf.d; printf 'limit = 3\n' >$Q/main.conf; printf 'limit = 9\n' >$Q/conf.d/z.conf; a=$(md $Q/conf.d/z.conf)
go linux - "- | $Q/main.conf | limit | <=5" -- $Q/main.conf $Q/conf.d/z.conf
eq "unknown program: named, not changed" "$a 1" "$(md $Q/conf.d/z.conf) $(said 'conf.d/z.conf sets limit too: now 9, wanted <=5')"
rm -rf $Q

# ---- FreeBSD: sshd_config.d of the base system's sshd, and nginx below /usr/local/etc ----
C=/etc/ssh/sshd_config; P=/etc/ssh/sshd_config.d; mkdir -p $P; [[ -f $C ]] && cp $C $HW/sshd.orig
printf 'Include %s/*.conf\nPermitRootLogin no\nMaxAuthTries 6\n' $P >$C; printf 'MaxAuthTries 9\n' >$P/50-shop.conf
N=/usr/local/etc/nginx; mkdir -p $N/conf.d; printf 'events {}\nhttp {\n  server_tokens on;\n  include conf.d/*.conf;\n}\n' >$N/nginx.conf; printf 'server_tokens on;\n' >$N/conf.d/shop.conf
go freebsd - "- | $C | MaxAuthTries | <=3" "- | $N/nginx.conf | http/server_tokens | off" -- $C $P/50-shop.conf $N/nginx.conf $N/conf.d/shop.conf
eq "FreeBSD: the sshd drop-in and nginx conf.d get the README's values" "MaxAuthTries 3|server_tokens off;" "$(grep -v '^#' $P/50-shop.conf)|$(cat $N/conf.d/shop.conf)"
rm -f $P/50-shop.conf; rm -rf $N; if [[ -f $HW/sshd.orig ]]; then cp $HW/sshd.orig $C; fi
apps_end
