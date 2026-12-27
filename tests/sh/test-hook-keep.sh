#!/usr/bin/env bash
# 100-persistence.sh as root in a container: HOOK_KEEP names the business's own programs (a folder or a file), so an anacron
# job or hook that runs one stays although no package installed it; a line that runs another program from no package is
# still taken out. A system folder in HOOK_KEEP (/usr/local/bin) keeps nothing. Without HOOK_KEEP the business's line goes too.
if (( EUID != 0 )); then echo "hook-keep: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /srv/shop/bin /opt/qa /etc/udev/rules.d; [[ -f /etc/anacrontab ]] && cp -a /etc/anacrontab /root/anacrontab.qa
sc() { printf '#!/bin/sh\necho %s\n' "$2" >"$1"; chmod 755 "$1"; }
sc /srv/shop/bin/build-index index; sc /opt/qa/beacon beacon; sc /usr/local/bin/qa-beacon beacon2
plant() {
  printf 'SHELL=/bin/sh\n1 5 shop.index /srv/shop/bin/build-index >/dev/null 2>&1\n1 10 qa.beacon /opt/qa/beacon\n' >/etc/anacrontab
  printf 'ACTION=="add", SUBSYSTEM=="net", RUN+="/usr/local/bin/qa-beacon"\n' >/etc/udev/rules.d/99-qa.rules
}
W=$(mktemp -d); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nPERSIST_FIX="no"\nPERSIST_UNIT_FIX="no"\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
run() { (cd "$W" && yes | bash ./100-persistence.sh "$1" >"$W/$2" 2>&1); }
act() { local n; n=$(grep -c "^[^#].*$1" "$2" 2>/dev/null); echo "${n:-0}"; }
plant; cfg 'HOOK_KEEP=("/srv/shop/bin/" "/usr/local/bin")'; run --audit a1
eq "audit: the kept program is not offered" 0 "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'build-index')"
run --apply o1
eq "the README's job stays" 1 "$(act /srv/shop/bin/build-index /etc/anacrontab)"
eq "the other program from no package goes" 0 "$(act /opt/qa/beacon /etc/anacrontab)"
eq "a system folder in HOOK_KEEP keeps nothing" 0 "$(act /usr/local/bin/qa-beacon /etc/udev/rules.d/99-qa.rules)"
plant; cfg 'HOOK_KEEP=("/srv/shop/bin/build-index")'; run --apply o2
eq "a program by its path stays" 1 "$(act /srv/shop/bin/build-index /etc/anacrontab)"
plant; cfg; run --apply o3
eq "without HOOK_KEEP the business's line goes too" 0 "$(act /srv/shop/bin/build-index /etc/anacrontab)"
rm -rf "$W" /srv/shop /opt/qa /usr/local/bin/qa-beacon /etc/anacrontab /etc/udev/rules.d/99-qa.rules; [[ -f /root/anacrontab.qa ]] && mv /root/anacrontab.qa /etc/anacrontab
echo "hook-keep: $pass passed, $fail failed"; (( fail == 0 ))
