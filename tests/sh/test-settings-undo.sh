#!/usr/bin/env bash
# 50-services.sh, the way back every settings section shares (conf_begin, conf_end, conf_back): a stopped service keeps
# the new settings and stays stopped, a running one that does not come back gets the old text, owner and mode through a
# symlink and runs again, the mode of a symlink is not taken for the file's, and an older config.conf without the newer
# lists still runs every section. Runs as root in a container (systemctl is tests/sh/stand-in-systemctl).
if (( EUID != 0 )); then echo "settings-undo: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
for f in /etc/snapserver.conf /etc/radicale/config /etc/minidlna.conf /etc/memcached.conf; do
  [[ -e $f ]] || { echo "settings-undo: $f is not there - skipped"; exit 0; }; done
mkdir -p /etc/spamassassin; touch /etc/spamassassin/local.cf
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"
grep -vE '^(SPAMD_ALLOWED_IPS|NBD_READONLY_EXPORTS)=' "$REPO/config.conf.example" >"$W/config.conf"
printf 'FORENSICS_DONE="yes"\nAUDITD_INSTALL="no"\nREQUIRED_SERVICES=(radicale)\nDISABLE_SERVICES=(memcached)\n' >>"$W/config.conf"
export QA_SYS="$W/sys" CP_STATE_DIR="$W/state" CP_TS=qa CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR" "$W/stub" "$QA_SYS"/{on,enabled,masked}
cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
: >"$QA_SYS/enabled/snapserver"; : >"$QA_SYS/enabled/minidlna"
for u in radicale memcached; do : >"$QA_SYS/enabled/$u"; : >"$QA_SYS/on/$u"; done
sed -i -E '/^\[tcp\]/a bind_to_address = 0.0.0.0' /etc/snapserver.conf
mkdir -p /srv/qa-etc
printf '[auth]\ntype = htpasswd\nhtpasswd_filename = /etc/radicale/users\n[logging]\nmask_passwords = False\n' >/srv/qa-etc/r.conf; touch /etc/radicale/users
chown daemon:radicale /srv/qa-etc/r.conf; chmod 640 /srv/qa-etc/r.conf; cp -p /srv/qa-etc/r.conf "$W/r.old"
ln -sf /srv/qa-etc/r.conf /etc/radicale/config
printf '#!/bin/sh\n! grep -q "mask_passwords = True" /srv/qa-etc/r.conf\n' >"$QA_SYS/start-radicale"; chmod +x "$QA_SYS/start-radicale"
printf 'wide_links=no\nuser=minidlna\n' >/srv/qa-etc/m.conf; chmod 644 /srv/qa-etc/m.conf; ln -sf /srv/qa-etc/m.conf /etc/minidlna.conf
sed -i 's/^-l .*/-l 0.0.0.0/' /etc/memcached.conf
sed -i '/required_score/d' /etc/spamassassin/local.cf; echo 'required_score 40' >>/etc/spamassassin/local.cf
(cd "$W" && bash ./50-services.sh --apply >"$W/out" 2>&1 </dev/null)
eq "stopped: the new setting stays" 1 "$(grep -c '^bind_to_address = 127.0.0.1' /etc/snapserver.conf)"
eq "stopped: not started" "" "$([[ -e $QA_SYS/on/snapserver ]] && echo on)"
eq "stopped: no error" 0 "$(grep -c 'FAILED: snapserver' "$W/out")"
eq "turned off in this run: not started again" "" "$([[ -e $QA_SYS/on/memcached ]] && echo on)"
eq "... with its settings fixed" 1 "$(grep -c '^-l 127.0.0.1' /etc/memcached.conf)"
eq "does not come back: old text behind the symlink" "" "$(diff "$W/r.old" /srv/qa-etc/r.conf)"
eq "does not come back: owner and mode" "daemon:radicale 640" "$(stat -c '%U:%G %a' /srv/qa-etc/r.conf)"
eq "does not come back: still a symlink" /srv/qa-etc/r.conf "$(readlink /etc/radicale/config)"
eq "does not come back: runs again" on "$([[ -e $QA_SYS/on/radicale ]] && echo on)"
eq "the backup folder has the text" "" "$(diff "$W/r.old" "$CP_STATE_DIR/cp-backup/qa/srv/qa-etc/r.conf")"
eq "the mode of a symlink is not the file's" 0 "$(grep -c 'chmod go-w /etc/minidlna.conf' "$W/out")"
eq "an older config: SpamAssassin is still judged" 1 "$(grep -c '^required_score 5.0' /etc/spamassassin/local.cf)"
eq "an older config: nothing unbound" 0 "$(grep -c 'unbound variable' "$W/out")"
. "$REPO/lib/common.sh"
printf '[http]  # clients\n  bind-address = ":8086"\n[[udp]]\n  enabled = false\n' >"$W/i"
eq "a comment after a section header: no second section" 1 "$(ini_set_stream "$W/i" "http|auth-enabled|true" | grep -c '^\[http\]')"
eq "the key goes in it, not in the next table" "auth-enabled=true" "$(ini_set_stream "$W/i" "http|auth-enabled|true" | sed -n 3p)"
echo "settings-undo: $pass passed, $fail failed"; (( fail == 0 ))
