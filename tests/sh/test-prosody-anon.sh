#!/usr/bin/env bash
# Container test (prosody installed): the Prosody section of 50-services.sh (PROSODY_FIX) and guests without an account.
# A host in prosody.cfg.lua or in conf.d whose authentication is "anonymous" is turned off (that line commented out, the
# host falls back to the global setting) unless the README names the host or anonymous chat logins, or keeps the file;
# one CHANGED line says so, prosodyctl checks the result, and a file Prosody does not take is put back.
#   Run as root in a container: bash tests/sh/test-prosody-anon.sh
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s: want %q got %q\n' "$1" "$2" "$3"; fi; }
if (( EUID != 0 )); then echo "${0##*/}: needs root - run it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "${0##*/}: only in a container"; exit 0; fi
command -v prosodyctl >/dev/null || { echo "prosody not installed - skipped"; exit 0; }
# shellcheck source=/dev/null
source "$REPO/lib/common.sh"
T=$(mktemp -d); P=/etc/prosody/prosody.cfg.lua; D=/etc/prosody/conf.d
cp -a /etc/prosody "$T/stock"
LOG=$T/log
report() { echo "REPORT $*" >>"$LOG"; }; info() { echo "INFO $*" >>"$LOG"; }; ok() { echo "OK $*" >>"$LOG"; }; would() { :; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }
section() { :; }; forensics_gate() { return 0; }; is_apply() { return 0; }; backup_file() { :; }
systemctl() { case $1 in is-enabled) return 1 ;; *) return 0 ;; esac; }
eval "$(sed -n '/^CF_DIR=""/,/^# ---------- required services/p' "$REPO/50-services.sh")"
eval "$(sed -n '/^pr_key_mode() {/,/^}$/p' "$REPO/50-services.sh")"
sec() { : >"$LOG"; eval "$(sed -n '/^section "Prosody chat server settings/,/^section "apt-cacher-ng settings/p' "$REPO/50-services.sh" | sed '$d')"; }
# active authentication lines of a file, "|"-joined
auth() { prosody_active "$1" | grep -E '^[[:space:]]*authentication' | sed -E 's/^[[:space:]]+//' | paste -sd'|'; }
fresh() { rm -rf /etc/prosody; cp -a "$T/stock" /etc/prosody
  printf 'VirtualHost "guests.example.lan"\n\tauthentication = "anonymous"\n' >$D/guests.cfg.lua
  printf 'VirtualHost "lobby.example.lan"\n    authentication = "anonymous"\n' >>$P
  rm -f "$T/README.html"; README_FILE=("$T/README.html"); README_SETTINGS=(); _RK_SIG=unset; }

# ---------- the README names nothing: both hosts lose their guests ----------
fresh; printf '<html><body><p>The chat server must stay up for the staff.</p></body></html>\n' >"$T/README.html"
sec
eq "conf.d host: the line is commented out, the note above it" $'\t-- cp scripts: guests without an account are off here (the README does not name this host or anonymous login)|\t-- authentication = "anonymous"' "$(grep -E 'cp scripts: guests|authentication' $D/guests.cfg.lua | paste -sd'|')"
eq "conf.d host: no active anonymous line" "" "$(auth $D/guests.cfg.lua)"
eq "main file host: off, the global setting stays" 'authentication = "internal_hashed"' "$(auth $P)"
eq "one CHANGED line names both hosts" 1 "$(grep -c '^FIX prosody settings in .*guests without an account (authentication = "anonymous") off for: lobby.example.lan (/etc/prosody/prosody.cfg.lua), guests.example.lan (/etc/prosody/conf.d/guests.cfg.lua)' "$LOG")"
eq "a report for each host" 2 "$(grep -c '^REPORT prosody .*lets anybody in without an account' "$LOG")"
eq "prosodyctl loads the result" 0 "$(prosodyctl check config 2>&1 | grep -ciE "couldn't load|syntax error|unexpected symbol|error loading|expected near")"
sec; eq "a second run changes nothing" 0 "$(grep -c '^FIX' "$LOG")"

# ---------- the README names one host ----------
fresh; printf '<html><body><ul><li>Visitors use the chat on guests.example.lan without signing up.</li></ul></body></html>\n' >"$T/README.html"
sec
eq "the named host keeps its guests" 'authentication = "anonymous"' "$(auth $D/guests.cfg.lua)"
eq "the other one does not" 'authentication = "internal_hashed"' "$(auth $P)"
eq "said why it stays" 1 "$(grep -c '^INFO prosody: guests without an account on guests.example.lan stay - the README names that host' "$LOG")"

# ---------- the README names anonymous logins ----------
fresh; printf '<p>Guests may join the XMPP chat rooms anonymously.</p>\n' >"$T/README.html"
sec; eq "anonymous chat logins named: both stay" 'authentication = "internal_hashed"|authentication = "anonymous"|authentication = "anonymous"' "$(auth $P)|$(auth $D/guests.cfg.lua)"
# a line that forbids it does not count, nor anonymous logins of another kind of server
fresh; printf '<p>Anonymous chat logins are not allowed.</p><p>The FTP server takes anonymous downloads.</p>\n' >"$T/README.html"
sec; eq "a line that forbids it, and another server's anonymous use, do not keep them" "|" "$(auth $D/guests.cfg.lua)|$(auth $P | grep anonymous)"
# the README says no host may let anyone in (a sentence with "no"): not a reason to keep it
fresh; printf '<p>The chat keeps passwords only as hashes. No host of Prosody lets anyone in without an account (no authentication "anonymous").</p>\n' >"$T/README.html"
sec; eq "a README that says no anonymous host: the line is commented out" 0 "$(grep -c '^[[:space:]]*authentication = "anonymous"' $D/guests.cfg.lua)"
# the README keeps the file (README_SETTINGS names it)
fresh; README_SETTINGS=("prosody | $D/guests.cfg.lua | c2s_require_encryption | true"); _RK_SIG=unset
sec; eq "a file the README keeps stays as it is for this" 'authentication = "anonymous"' "$(auth $D/guests.cfg.lua)"

# ---------- the global part, and PROSODY_FIX=no ----------
fresh; sed -i 's/^authentication = "internal_hashed"/authentication = "anonymous"/' $P
sec; eq "anonymous in the global part goes too" "" "$(auth $P)"
eq "... said as the global part" 1 "$(grep -c 'off for: the global part (/etc/prosody/prosody.cfg.lua)' "$LOG")"
fresh; PROSODY_FIX=no; sec; unset PROSODY_FIX
eq "PROSODY_FIX=no: reported, left" "1 0" "$(grep -c 'REPORT prosody settings left (PROSODY_FIX=no)' "$LOG") $(grep -c '^FIX' "$LOG")"

# ---------- Prosody does not take the result: the old files come back ----------
fresh; a=$(md5sum $D/guests.cfg.lua)
prosodyctl() { echo "syntax error near line 1"; }
sec; unset -f prosodyctl
eq "refused by prosodyctl: put back" "$a" "$(md5sum $D/guests.cfg.lua)"

rm -rf /etc/prosody; cp -a "$T/stock" /etc/prosody; rm -rf "$T"
echo "prosody-anon: $pass passed, $fail failed"; (( fail == 0 ))
