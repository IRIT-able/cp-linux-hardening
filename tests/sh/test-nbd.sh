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
echo "nbd: $pass passed, $fail failed"; (( fail == 0 ))
