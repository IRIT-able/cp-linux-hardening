#!/usr/bin/env bash
# nbd_stream / nbd_allow_stream (lib/common.sh) on nbd-server(5) files; with nbd-server installed, the result must
# still start the server.
# Run: bash tests/sh/test-nbd.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^nbd_stream() {/,/^}$/p; /^nbd_allow_stream() {/p' "$REPO/lib/common.sh")"
cat >"$T/config" <<'C'
[generic]
	user = root
	group = root
	allowlist = true
	includedir = /etc/nbd-server/conf.d
[exhibit]
	exportname = /srv/sky/exhibit.img
	readonly = false
	prerun = /opt/tools/attach.sh %s
	postrun = /usr/bin/logger detached
[lending]
	exportname = /srv/sky/lending.img
	readonly = false
C
cat >"$T/part.conf" <<'C'
[hidden]
	exportname = /etc/shadow
	readonly = true
C
out=$(nbd_stream "$T/config" main nbd $'/opt/tools/attach.sh\n' "exhibit")
eq "user root -> nbd" 1 "$(grep -cE "^\s*user = nbd$" <<<"$out")"
eq "group root -> nbd" 1 "$(grep -cE "^\s*group = nbd$" <<<"$out")"
eq "allowlist true -> false" 1 "$(grep -cE "^\s*allowlist = false$" <<<"$out")"
eq "includedir kept" 1 "$(grep -c 'includedir = /etc/nbd-server/conf.d' <<<"$out")"
eq "prerun of an unpackaged program commented out" 1 "$(grep -c '^# .*prerun = /opt/tools/attach.sh' <<<"$out")"
eq "postrun of a packaged program kept" 1 "$(grep -c '^[[:space:]]*postrun = /usr/bin/logger' <<<"$out")"
eq "named export set read-only" 1 "$(awk '/^\[exhibit\]/{s=1;next} /^\[/{s=0} s && /readonly = true/' <<<"$out" | wc -l)"
eq "other export left writable" 1 "$(awk '/^\[lending\]/{s=1;next} /^\[/{s=0} s && /readonly = false/' <<<"$out" | wc -l)"
out=$(nbd_stream "$T/config" main nbd "" "lending")
eq "missing readonly line added to a named export" 1 "$(awk '/^\[lending\]/{s=1;next} /^\[/{s=0} s && /readonly = true/' <<<"$out" | wc -l)"
out=$(nbd_stream "$T/part.conf" part nbd "" "")
eq "export of a system file commented out, header too" 3 "$(grep -c '^# ' <<<"$out")"
out=$(nbd_stream "$T/config" part nbd "" "")
eq "a part file never changes [generic]" 1 "$(grep -c 'user = root' <<<"$out")"
printf '10.1.0.0/16\n0.0.0.0/0\n::/0\n' >"$T/allow"
eq "authfile: every-address lines commented out, network kept" "10.1.0.0/16|# 0.0.0.0/0|# ::/0" "$(nbd_allow_stream "$T/allow" | paste -sd'|')"
printf '[generic]\n\tuser = nbd\n\tallowlist = false\n[a]\n\texportname = /srv/a.img\n\treadonly = true\n' >"$T/clean"
eq "a hardened file is left as it is" "" "$(diff <(nbd_stream "$T/clean" main nbd "" "a") "$T/clean")"
if command -v nbd-server >/dev/null && id nbd >/dev/null 2>&1; then
  mkdir -p "$T/sky"; truncate -s 1M "$T/sky/exhibit.img"
  printf '[generic]\n\tuser = root\n\tallowlist = true\n\tport = 10899\n[exhibit]\n\texportname = %s/sky/exhibit.img\n\treadonly = false\n\tprerun = /opt/x %%s\n' "$T" >"$T/live"
  nbd_stream "$T/live" main nbd $'/opt/x\n' exhibit >"$T/live.new"; chmod 644 "$T/live.new"; chown -R nbd "$T/sky"
  nbd-server -C "$T/live.new" >"$T/srv.out" 2>&1; rc=$?
  eq "real nbd-server starts with the result" 0 "$rc"
  pkill -x nbd-server 2>/dev/null
else echo "SKIP real nbd-server (not installed)"; fi
# The whole section with the real server: a root-only image is still handed out by the nbd account, an export below
# /var/lib/nbd stays, a prerun through a shell is found.
if (( EUID == 0 )) && command -v nbd-server >/dev/null && id nbd >/dev/null 2>&1; then
  cp -a /etc/nbd-server "$T/etc.old" 2>/dev/null; mkdir -p /etc/nbd-server /srv/qa-disks /var/lib/nbd
  for f in /srv/qa-disks/show.img /var/lib/nbd/teach.img /srv/qa-disks/rw.img; do truncate -s 2M $f; chown root:root $f; chmod 600 $f; done; chmod 700 /srv/qa-disks
  echo 'exit 0' >/opt/qa-pre.sh; printf '[generic]\n\tuser = root\n\tgroup = root\n\tport = 10899\n[show]\n\texportname = /srv/qa-disks/show.img\n\treadonly = true\n[teach]\n\texportname = /var/lib/nbd/teach.img\n[rw]\n\texportname = /srv/qa-disks/rw.img\n\tprerun = /bin/sh /opt/qa-pre.sh\n[dpkg]\n\texportname = /var/lib/dpkg/status\n' >/etc/nbd-server/config
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nAUDITD_INSTALL="no"\nREQUIRED_SERVICES=(nbd-server)\nNBD_READONLY_EXPORTS=(teach)\n' >>"$W/config.conf"
  export QA_SYS="$W/sys" CP_STATE_DIR="$W/state" CP_TS=qa CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR" "$W/stub" "$QA_SYS"/{on,enabled,masked}
  cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export PATH="$W/stub:$PATH"; [[ -e /lib/systemd/system/nbd-server.service ]] || printf '[Unit]\nDescription=qa\n' >/lib/systemd/system/nbd-server.service
  printf '#!/bin/sh\npkill -x nbd-server; sleep 1; nbd-server -C /etc/nbd-server/config >/dev/null 2>&1 </dev/null; sleep 1; pgrep -x nbd-server >/dev/null\n' >"$QA_SYS/start-nbd-server"; chmod +x "$QA_SYS/start-nbd-server"
  : >"$QA_SYS/enabled/nbd-server"; systemctl start nbd-server
  size() { python3 - "$@" <<'P'
import socket,struct,sys
def rx(s,n):
    b=b""
    while len(b)<n:
        d=s.recv(n-len(b))
        if not d: break
        b+=d
    return b
try:
    s=socket.create_connection(("127.0.0.1",10899),3); s.settimeout(3); h=rx(s,18); f=struct.unpack(">H",h[16:18])[0]; s.sendall(struct.pack(">I",f&3))
    n=sys.argv[1].encode(); s.sendall(b"IHAVEOPT"+struct.pack(">II",1,len(n))+n); d=rx(s,8)
    if len(sys.argv)<3 or len(d)<8: print(struct.unpack(">Q",d)[0] if len(d)==8 else "refused"); sys.exit()
    rx(s,2 if f&2 else 126); s.sendall(struct.pack(">IIQQI",0x25609513,1,7,0,512)+sys.argv[2].encode().ljust(512,b"\0")); r=rx(s,16); print("written" if len(r)==16 and struct.unpack(">I",r[4:8])[0]==0 else "not written")
except Exception as e: print("refused")
P
  }
  for _ in {1..20}; do [[ "$(size show) $(size teach) $(size rw)" == *refused* ]] || break; sleep 0.5; done   # a busy machine: the server needs a moment
  eq "before: every export" "2097152 2097152 2097152" "$(size show) $(size teach) $(size rw)"
  (cd "$W" && bash ./50-services.sh --apply >"$W/out" 2>&1 </dev/null)
  eq "after: every export, with the nbd account" "2097152 2097152 2097152 nbd" "$(size show) $(size teach) $(size rw) $(ps -o user= -C nbd-server | sort -u | tail -1)"
  eq "after: a writable export takes a write, the read-only one does not" "written qa-text not written" "$(size rw qa-text) $(head -c 7 /srv/qa-disks/rw.img | tr -d "\0") $(size show qa-text)"
  eq "after: a dpkg file is not handed out" refused "$(size dpkg)"
  eq "the prerun script behind a shell is off" 1 "$(grep -c '^#.*prerun = /bin/sh /opt/qa-pre.sh' /etc/nbd-server/config)"
  eq "images: nothing for others" "0 0" "$(( 8#$(stat -c %a /srv/qa-disks/rw.img) & 7 )) $(( 8#$(stat -c %a /srv/qa-disks) & 7 ))"
  # a server that does not come back: every owner and mode as before, also of an image touched twice
  chown root:root /srv/qa-disks/rw.img /srv/qa-disks; chmod 600 /srv/qa-disks/rw.img; chmod 700 /srv/qa-disks
  sed -i -E 's/user = nbd/user = root/; s/^(\tprerun|#.*prerun).*/\tprerun = nc -l -p 4999 -e \/bin\/sh/' /etc/nbd-server/config; cp /etc/nbd-server/config "$T/planted"
  printf '#!/bin/sh\ngrep -q "user = root" /etc/nbd-server/config\n' >"$QA_SYS/start-nbd-server"
  (cd "$W" && CP_TS=qa2 bash ./50-services.sh --apply >"$W/out2" 2>&1 </dev/null)
  eq "put back: text, owners and modes" " root:root 600 root:root 700" "$(diff "$T/planted" /etc/nbd-server/config) $(stat -c '%U:%G %a' /srv/qa-disks/rw.img /srv/qa-disks | paste -sd' ')"
  eq "a prerun listener without a path is reported" 1 "$(grep -c 'nbd-server runs: nc -l -p 4999' "$W/out2")"
  pkill -x nbd-server; rm -rf /srv/qa-disks /var/lib/nbd/teach.img /etc/nbd-server; [[ -d $T/etc.old ]] && cp -a "$T/etc.old" /etc/nbd-server
fi
echo "nbd: $pass passed, $fail failed"; (( fail == 0 ))
