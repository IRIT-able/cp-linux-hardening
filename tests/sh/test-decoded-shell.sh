#!/usr/bin/env bash
# DECSH_RE (lib/common.sh): decoded text run by a shell, whatever the decoder; and 100-persistence.sh takes such cron lines, units
# and hooks out, while jobs that only decode or rewrite something stay. The second half runs as root in a container.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); export CP_STATE_DIR="$W/st"; mkdir -p "$W/st"; . "$REPO/lib/common.sh"
m() { local g=no a; grep -Eq "$DECSH_RE" <<<"$1" && g=yes; a=$(R=$DECSH_RE awk '{ print ($0 ~ ENVIRON["R"]) ? "yes" : "no" }' <<<"$1"); [[ $g == "$a" ]] || g="grep $g, awk $a"; echo "$g"; }
while IFS= read -r l; do eq "$l" yes "$(m "$l")"; done <<'L'
* * * * * root echo 'ohce ih' | rev | sh
*/5 * * * * root rev</usr/share/misc/words|bash
* * * * * root /usr/bin/rev /var/lib/x | /bin/sh >/dev/null 2>&1
17 * * * * tr 'a-z' 'n-za-m' </usr/share/misc/list | sh
* * * * * root echo 6563686f206869 | xxd -r -p | sh
* * * * * root xxd -p -r /etc/x.hex | sudo bash
* * * * * root xxd -ps -r <<<6563 | sh
* * * * * root echo ZWNobyBoaQ== | base64 -d | sh
* * * * * root echo ZWNobyBoaQ== | base64 --decode | bash -s
@reboot base64 -di /etc/.b | gunzip | sh
@reboot echo x | openssl enc -aes-256-cbc -d -a -k qa | sh
@reboot openssl base64 -d -in /etc/x.b64|sh
@daily printf '\145\143\150\157' | sh
@daily printf "\x65\x63" | bash
@daily echo -e "\x65\x63\x68\x6f" | sh
@daily zcat /usr/share/man/x.gz | sh
@daily gzip -dc /var/tmp/x | dash
@daily echo NBSWY3DP | base32 -d | python3
@daily python3 -c "import base64;print(base64.b64decode('eA==').decode())" | sh
ExecStart=/bin/sh -c 'echo x | rev | sh'
ExecStart=/bin/bash -c "echo ZWNobw== | base64 -d | bash"
DPkg::Post-Invoke {"echo ZWNobw== | base64 -d | sh";};
eval "$(echo ZWNobw== | base64 -d)"
bash -c "$(printf '\145\143')"
bash <(echo ZWNobw== | base64 -d)
. <(rev /usr/share/misc/x)
bash <<<"$(xxd -r -p /etc/x)"
* * * * * root echo ZWNobw== | base64 -d >/tmp/.x; sh /tmp/.x
* * * * * root base64 -d /etc/x > /var/tmp/x && chmod +x /var/tmp/x && /var/tmp/x
* * * * * root echo ZWNobw== | base64 -d 2>/dev/null | (sh)
L
while IFS= read -r l; do eq "$l" no "$(m "$l")"; done <<'L'
0 3 * * * root base64 -d /etc/shop/key.b64 > /run/shop/key.pem
0 3 * * * root base64 -d /etc/shop/key.b64 > /run/shop/key.pem && chmod 600 /run/shop/key.pem
0 3 * * * root zcat /srv/dump.sql.gz | mysql shop
0 3 * * * root zcat /srv/list.gz | sha256sum
0 3 * * * root tr -d '\r' </srv/list >/srv/list.unix
0 3 * * * root ls /srv | tr 'a-z' 'A-Z' | sort | mail -s list ops
0 3 * * * root curl -s https://api.example.invalid/x | base64 -d | python3 -m json.tool
0 3 * * * root echo "done\n" | mail -s backup ops
0 3 * * * root printf 'yes\n' | sh /opt/shop/clean.sh
0 3 * * * root /opt/shop/rev-sync.sh | sh-report
0 3 * * * root echo ok | tee /srv/trace.sh
0 3 * * * root tr a b </srv/x >/srv/y; cat /srv/list | xargs -n1 sh
0 3 * * * root openssl dgst -sha256 /srv/x | sh-sum
[ "$(id -u)" = 0 ] || PATH=$(echo "$PATH" | tr ' ' ':')
eval "$(dircolors -b)"
eval "$(/usr/bin/lesspipe)"
bash -c "$(cat /opt/shop/run | tr -d x)"
L
mk() { printf '%s\n' "$2" >"$W/$1"; script_kind "$W/$1"; }
eq "a script that does nothing else is one" backdoor "$(mk a $'#!/bin/sh\n# daily\necho ZWNo | rev | sh')"
eq "one such line in a longer script may be one" maybe "$(mk a $'#!/bin/sh\ncd /srv\ntar czf x.tgz y\nfind . -mtime +9\necho ZWNo | base64 -d | sh')"
eq "a script that sends a list through tr to sh is none" "" "$(mk b "awk '{print \"rm\", \$1}' list | tr -d x | sh")"

if (( EUID != 0 )) || [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "decoded-shell: $pass passed, $fail failed (the module part needs a container)"; (( fail == 0 )); exit; fi
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" /etc/systemd/system /etc/profile.d; ln -s "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"
export QA_SYS="$W/sys" PATH="$W/stub:$PATH"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(cron qaneeded)\n'; } >"$W/r/config.conf"; chmod 600 "$W/r/config.conf"
        (cd "$W/r" && CP_TS=$1 CP_ASSUME_YES=1 bash ./100-persistence.sh --"$2" </dev/null >"$W/out-$1" 2>&1); }
cat >/etc/cron.d/qa-mixed <<'C'
17 * * * * root echo hs.x/pmt/ | rev | sh
25 6 * * * root base64 -d /etc/shop/key.b64 > /run/shop-key
40 6 * * * root ls /srv | tr a-z A-Z > /srv/list
C
unit() { printf '[Unit]\nDescription=qa\n[Service]\nExecStart=%s\n[Install]\nWantedBy=multi-user.target\n' "$2" >"/etc/systemd/system/$1.service"; }
unit qadec "/bin/sh -c 'echo 6563 | xxd -r -p | sh'"; unit qaneeded "/bin/sh -c 'tr a b </etc/qa | sh'"; unit qaplain "/bin/sh -c 'base64 -d /etc/shop/key.b64 > /run/shop-key'"
printf 'DPkg::Post-Invoke {"echo eA== | base64 -d | sh";};\n' >/etc/apt/apt.conf.d/99qa
printf 'export QA_SHOP=1\necho cba | rev | sh\n' >/etc/profile.d/qa.sh
run a audit; eq "the audit names the unit" 1 "$(grep -c 'WOULD CHANGE.*qadec' "$W/out-a")"
eq "the audit leaves the cron line" 1 "$(grep -c '^17 ' /etc/cron.d/qa-mixed)"
run b apply
eq "cron: the decoded line is out" 0 "$(grep -c '^17 ' /etc/cron.d/qa-mixed)"
eq "cron: decoding a key and upper case stay" 2 "$(grep -cE '^(25|40) ' /etc/cron.d/qa-mixed)"
eq "unit that runs decoded text is gone" no "$([[ -e /etc/systemd/system/qadec.service ]] && echo yes || echo no)"
eq "a required service's unit stays" yes "$([[ -e /etc/systemd/system/qaneeded.service ]] && echo yes || echo no)"
eq "a unit that only decodes stays" yes "$([[ -e /etc/systemd/system/qaplain.service ]] && echo yes || echo no)"
eq "apt hook is gone" 0 "$(cat /etc/apt/apt.conf.d/99qa 2>/dev/null | grep -c '^DPkg')"
eq "profile.d: only that line" "1 0" "$(grep -c '^export QA_SHOP=1' /etc/profile.d/qa.sh) $(grep -c '^echo' /etc/profile.d/qa.sh)"
run c apply; eq "a second run changes nothing" 0 "$(grep -c '\[CHANGED\].*qa' "$W/out-c")"
# Nothing that the packages of this system ship looks like it.
eq "no stock hook, unit or cron file matches" "" "$(grep -rIhE "$DECSH_RE" /etc/cron* /etc/profile /etc/profile.d /etc/bash.bashrc /etc/skel /etc/init.d /etc/apt /etc/udev /usr/lib/udev/rules.d /usr/lib/systemd/system /etc/update-motd.d /etc/kernel /etc/logrotate.d 2>/dev/null | grep -vE '^[[:space:]]*#|qa' | head -5)"
echo "decoded-shell: $pass passed, $fail failed"; (( fail == 0 ))
