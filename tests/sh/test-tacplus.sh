#!/usr/bin/env bash
# lib/common.sh tacplus_conf_stream / tacplus_harden: "default authentication" from /etc/passwd off, but not when a
# user has no other login or when it reads another file; an unknown before/after authorization program off; with
# TACPLUS_USERS every other user block off (names with or without quotes; DEFAULT and the enable passwords stay),
# without it none; conf mode 600; put back, and the service started again, when it does not come back. Runs as root in
# a container (is_pkg_file needs dpkg); with tacacs+ installed the result must parse (tac_plus -P), and with
# libauthen-tacacsplus-perl too the device users must still log in.
if (( EUID != 0 )); then echo "tacplus: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
mkdir -p "$T/opt"; printf '#!/bin/sh\nexit 0\n' >"$T/opt/yes-all"; chmod +x "$T/opt/yes-all"
cat >"$T/tac_plus.conf" <<CONF
key = "sharedsecret"
accounting file = /var/log/tac_plus.acct
default authentication = file /etc/passwd

group = techs {
    default service = permit
}

user = maud {
    login = des abcDEF123
    member = techs
    before authorization "$T/opt/yes-all \$user"
}

user = osric {
    login = des ghiJKL456
    after authorization "/bin/true"
}
user = shade { login = cleartext "Plain!Text9" member = techs }
# user = old { login = cleartext "x" }
CONF
out=$(tacplus_conf_stream "$T/tac_plus.conf" "$T/opt/yes-all" "")
eq "default authentication off" 1 "$(grep -c '^# disabled by cp scripts (lets every account' <<<"$out")"
eq "unknown before-authorization program off" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package):.*yes-all' <<<"$out")"
eq "packaged after-authorization program kept" 1 "$(grep -c '^    after authorization "/bin/true"' <<<"$out")"
eq "TACPLUS_USERS empty: every user kept" 3 "$(grep -cE '^user = (maud|osric|shade) \{' <<<"$out")"
eq "... the clear-text password is reported" 1 "$(tacplus_conf_stream "$T/tac_plus.conf" "" "" report | grep -c '^user shade ')"
eq "commented example untouched" 1 "$(grep -c '^# user = old' <<<"$out")"
eq "group block untouched" 1 "$(grep -c '^group = techs {' <<<"$out")"
out=$(tacplus_conf_stream "$T/tac_plus.conf" "" "maud")
eq "TACPLUS_USERS: unlisted multi-line block off, every line" 4 "$(grep -c '^# disabled by cp scripts (tac_plus user not set up):' <<<"$out" | awk '{print $1-1}')"
eq "TACPLUS_USERS: listed kept" 1 "$(grep -c '^user = maud {' <<<"$out")"
cat >"$T/u.conf" <<'CONF'
key = "k3y"
default authentication = file /etc/passwd
group = noc {
  default service = permit
}
group = ops {
  login = des abcDEF123
}
user = maud {
  member = noc
}
user = "netops" { # quoted, { in a comment
  login = cleartext "Str0ng}One"
  member = noc
}
user = rex { member = ops }
user = $enab15$ {
  login = cleartext "Enable-Pw"
}
user = DEFAULT {
  login = PAM
}
user = "shade"
{
  login = des ghiJKL456
}
CONF
eq "default authentication stays while maud has no other login" 1 "$(tacplus_conf_stream "$T/u.conf" "" "" | grep -c '^default authentication')"
eq "... and that is reported" 1 "$(tacplus_conf_stream "$T/u.conf" "" "" report | grep -c 'only login of: maud$')"
out=$(tacplus_conf_stream "$T/u.conf" "" "netops rex")
eq "it goes when every kept user has a login (rex by his group)" 1 "$(grep -c '^# disabled by cp scripts (lets every account' <<<"$out")"
eq "quoted name, enable password and DEFAULT stay" 3 "$(grep -cE '^user = ("netops"|\$enab15\$|DEFAULT) \{' <<<"$out")"
eq "unlisted users go, a block with { on its own line too" 7 "$(grep -c '(tac_plus user not set up)' <<<"$out")"
printf 'default authentication = file /etc/tacacs+/device-users\nuser = osric {\n login = des x\n}\n' >"$T/p.conf"
eq "a file of device users stays" "" "$(diff <(tacplus_conf_stream "$T/p.conf" "" "") "$T/p.conf")"
# the whole run: mode 600, put back when the service fails
chmod 644 "$T/tac_plus.conf"; cp "$T/tac_plus.conf" "$T/orig"
export CP_TS=qa CP_STATE_DIR="$T/state" CP_ASSUME_YES=1 FORENSICS_DONE=yes; mkdir -p "$CP_STATE_DIR"
fix() { shift; "$@"; }; forensics_gate() { return 0; }
AUTHORIZED_ADMINS=(student); AUTHORIZED_USERS=(maud osric); CURRENT_USER=student; TACPLUS_USERS=(maud osric)
tacplus_harden "$T/tac_plus.conf" true >"$T/log" 2>&1
eq "mode 600 after the run" 600 "$(stat -c %a "$T/tac_plus.conf")"
eq "file changed" 1 "$(grep -c '^# disabled by cp scripts (tac_plus user not set up): user = shade' "$T/tac_plus.conf")"
cp "$T/orig" "$T/tac_plus.conf"; chmod 644 "$T/tac_plus.conf"
tacplus_harden "$T/tac_plus.conf" false >"$T/log2" 2>&1
eq "service did not come back: file put back" "" "$(diff "$T/orig" "$T/tac_plus.conf")"
# a service that fails to start with the new file is started again with the old one
mkdir -p "$T/stub"; printf '#!/bin/sh\necho "$*" >>%s/calls\ncase "$*" in *"is-active --quiet tacacs_plus") [ -e %s/on ]; exit;; "restart tacacs_plus") if grep -q "^# disabled" %s; then rm -f %s/on; else : >%s/on; fi;; "is-active"*) exit 1;; esac\nexit 0\n' "$T" "$T" /etc/tacacs+/tac_plus.conf "$T" "$T" >"$T/stub/systemctl"; chmod +x "$T/stub/systemctl"
[[ -e /etc/tacacs+ ]] && cp -a /etc/tacacs+ "$T/etc-keep"; mkdir -p /etc/tacacs+; cp "$T/orig" /etc/tacacs+/tac_plus.conf; : >"$T/on"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nTACPLUS_USERS=(maud osric)\n' >>"$W/config.conf"
(cd "$W" && yes | PATH="$T/stub:$PATH" bash ./50-services.sh --apply >"$W/out" 2>&1)
eq "whole run: file put back, service running again" "0 1" "$(cmp -s "$T/orig" /etc/tacacs+/tac_plus.conf; echo "$? $([[ -e $T/on ]] && echo 1)")"
rm -rf /etc/tacacs+; [[ -e $T/etc-keep ]] && cp -a "$T/etc-keep" /etc/tacacs+
if command -v tac_plus >/dev/null 2>&1; then
  tacplus_conf_stream "$T/orig" "$T/opt/yes-all" "" >"$T/new.conf"
  tac_plus -P -C "$T/new.conf" >/dev/null 2>&1; eq "real tac_plus parses the result" 0 $?
  if perl -MAuthen::TacacsPlus -e 1 2>/dev/null; then
    printf 'maud:%s:1:1::/:/bin/sh\n' "$(perl -e 'print crypt("Maud-Pw-1", "ab")')" >"$T/device-users"
    printf 'key = "k3y"\ndefault authentication = file %s\ngroup = noc {\n default service = permit\n}\nuser = maud {\n member = noc\n}\nuser = "netops" {\n login = cleartext "Str0ng-One"\n member = noc\n}\n' "$T/device-users" >"$T/live.conf"
    TACPLUS_USERS=(); chmod 644 "$T/live.conf"; tacplus_harden "$T/live.conf" true >/dev/null 2>&1
    TACPLUS_USERS=(maud netops); tacplus_harden "$T/live.conf" true >/dev/null 2>&1
    tac_plus -C "$T/live.conf" -p 4949; sleep 1
    eq "the device users still log in" "maud netops " "$(perl -MAuthen::TacacsPlus -e 'for (["maud","Maud-Pw-1"],["netops","Str0ng-One"]) { my $t = Authen::TacacsPlus->new(Host => "127.0.0.1", Key => "k3y", Port => 4949, Timeout => 5) or next; print "$_->[0] " if $t->authen(@$_); $t->close }')"
    pkill -x tac_plus
  else echo "skipped: libauthen-tacacsplus-perl is not installed (log-in of the device users)"; fi
else echo "skipped: tac_plus is not installed (Debian 12 and Ubuntu 22.04 have no tacacs+ package)"; fi
rm -rf "$T"
echo "tacplus: $pass passed, $fail failed"; (( fail == 0 ))
