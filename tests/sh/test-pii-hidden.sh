#!/usr/bin/env bash
# 70-media.sh as root in a container: a CSV of personal information (name, date of birth, SSN, card columns) in a hidden folder
# of a home (~/.cache, ~/.local/share, ~/.config/<app>) is found and deleted like one in plain sight; one inside the profile
# store of a browser or a mail program stays. PII_FILES_FIX=no only reports. A second run changes nothing.
if (( EUID != 0 )); then echo "pii-hidden: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
H=/home/alice; row=$'name,dob,ssn,card\nAda Example,1970-01-01,000-00-0000,4000000000000000\n'
P=("$H/.cache/shop-export/people.csv" "$H/.local/share/shop/list.csv" "$H/.config/shop/backup/old.tsv")
K=("$H/.mozilla/firefox/x.default/forms.csv" "$H/.thunderbird/y.default/contacts.csv" "$H/.config/google-chrome/Default/x.csv" "$H/.cache/mozilla/firefox/z.csv")
for f in "${P[@]}" "${K[@]}"; do mkdir -p "${f%/*}"; printf '%s' "$row" >"$f"; done; chown -R alice "$H"
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
run() { (cd "$W" && yes | bash ./70-media.sh "$1" >"$W/$2" 2>&1); }
there() { local f n=""; for f; do [[ -f $f ]] && n+=1 || n+=0; done; echo "$n"; }
cfg 'PII_FILES_FIX="no"'; run --apply o0
eq "with the option off all stay" 1111111 "$(there "${P[@]}" "${K[@]}")"
eq "with the option off the three in hidden folders are reported" 3 "$(grep -c 'personal information file: /home/alice/\.\(cache/shop\|local\|config/shop\)' "$W/o0")"
cfg; run --audit a0; eq "audit changes nothing" 1111111 "$(there "${P[@]}" "${K[@]}")"
run --apply o1
eq "the ones in hidden folders go" 000 "$(there "${P[@]}")"
eq "the browser and mail profile stores are left" 1111 "$(there "${K[@]}")"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/o1")"
run --apply o2; eq "the second run changes nothing" 0 "$(grep -c 'CHANGED.*personal information' "$W/o2")"
rm -rf "$W" "$H/.cache" "$H/.local" "$H/.config" "$H/.mozilla" "$H/.thunderbird"
echo "pii-hidden: $pass passed, $fail failed"; (( fail == 0 ))
