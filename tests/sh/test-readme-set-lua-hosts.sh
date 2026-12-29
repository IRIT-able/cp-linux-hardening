#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) in Lua files (Prosody): a key under a VirtualHost "name" or Component "name" line,
# indented with a tab, with spaces or not at all, is found, changed and removed like one of the global part; a changed
# line keeps its indentation, and no second line is added in the global part.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/apps; export APPS_DIR; mkdir -p "$APPS_DIR"
F=/etc/qa-lua; B=/usr/local/sbin
x() { bash -c '. "$1/lib/apps-edit.sh"; . "$1/lib/readme-set.sh"; shift; _app_x lua "$@"' _ "$REPO" "$@"; }

files() {
  rm -rf $F; mkdir -p $F
  printf 'VirtualHost "chat.example.lan"\n\tauthentication = "anonymous"\n\tenabled = true\n' >$F/x.cfg.lua
  printf 'Component "rooms.example.lan" "muc"\n    c2s_require_encryption = false;\n    name = "Rooms"\n' >$F/y.cfg.lua
  printf 'admins = { }\nauthentication = "internal_plain"\nVirtualHost "talk.example.lan"\n  authentication = "anonymous"\n' >$F/m.cfg.lua
}

# ---------- the reader ----------
files
eq "get: a key indented with a tab under a VirtualHost line" anonymous "$(x get $F/x.cfg.lua authentication)"
eq "get: indented with spaces under a Component line" false "$(x get $F/y.cfg.lua c2s_require_encryption)"
eq "get: the global line and the host's: both values" "internal_plain, anonymous" "$(x get $F/m.cfg.lua authentication)"
eq "get: with the host's name still" anonymous "$(x get $F/x.cfg.lua 'VirtualHost "chat.example.lan"/authentication')"
eq "drop: the line goes, its indentation stays" $'VirtualHost "chat.example.lan"\n\t-- disabled by cp scripts: authentication = "anonymous"\n\tenabled = true' "$(x drop $F/x.cfg.lua authentication)"
eq "set: changed in place, indentation kept, nothing added" $'Component "rooms.example.lan" "muc"\n    c2s_require_encryption = true;\n    name = "Rooms"' "$(x set $F/y.cfg.lua c2s_require_encryption true)"
eq "set: the global line and the host's line" $'admins = { }\nauthentication = "internal_hashed"\nVirtualHost "talk.example.lan"\n  authentication = "internal_hashed"' "$(x set $F/m.cfg.lua authentication internal_hashed)"
eq "drop with a value: only that one" 1 "$(x drop $F/m.cfg.lua authentication anonymous | grep -c '^  -- disabled by cp scripts: authentication = "anonymous"')"
eq "a missing key still goes into the global part" 'motd_text = "hi"' "$(x set $F/x.cfg.lua motd_text hi | head -1)"

# ---------- the whole option ----------
for sys in linux freebsd; do
  apps_env $sys ""; files; rm -f "${APPS_DIR:?}"/*.sh; printf '#!/bin/sh\nexit 0\n' >$B/qa-prog; chmod 755 $B/qa-prog; svc qa-prog 5222
  apps_conf 'REQUIRED_SERVICES=(qa-prog)' "README_SETTINGS=(
    'qa-prog | $F/x.cfg.lua | - authentication'
    'qa-prog | $F/y.cfg.lua | c2s_require_encryption | true'
    'qa-prog | $F/m.cfg.lua | authentication | internal_hashed'
  )"
  app_cycle $F/x.cfg.lua $F/y.cfg.lua $F/m.cfg.lua
  cp "$HW/audit" "$OUT"
  eq "$sys audit: the removal sees the host's line" 1 "$(grep -cF "$F/x.cfg.lua: authentication: now \"anonymous\", wanted (not set)" "$OUT")"
  eq "$sys audit: never (not set)" 0 "$(grep -cE 'cfg\.lua: [a-z0-9_]+: now \(not set\)' "$OUT")"
  cp "$HW/apply" "$OUT"
  eq "$sys apply: removed under the VirtualHost" $'\t-- disabled by cp scripts: authentication = "anonymous"' "$(grep authentication $F/x.cfg.lua)"
  eq "$sys apply: changed under the Component" '    c2s_require_encryption = true;' "$(grep c2s_require_encryption $F/y.cfg.lua)"
  eq "$sys apply: both lines of the main file" 'authentication = "internal_hashed"|  authentication = "internal_hashed"' "$(grep authentication $F/m.cfg.lua | paste -sd'|')"
done
rm -rf $F $B/qa-prog
apps_end
