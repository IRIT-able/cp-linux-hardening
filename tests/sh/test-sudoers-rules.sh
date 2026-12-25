#!/usr/bin/env bash
# 10-users.sh on real sudoers files: rules for people who are not administrators in /etc/sudoers itself, with leading
# blanks, in user lists, through aliases, by UID, over two lines, with backslashes, in sudoers.d/README and in included
# files; Defaults that switch the password off; rules that must stay (a required service, SUDO_GROUPS_KEEP, the scoring
# engine); and the student never loses sudo. Judged by "sudo -l -U". Root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "sudoers-rules: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v visudo >/dev/null || { echo "sudoers-rules: no sudo - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for u in qaboss qaann qabob qacal; do useradd -m -s /bin/bash $u; echo "$u:Str0ng-Harbor-41!" | chpasswd; done; usermod -aG sudo qaboss
useradd -r -s /usr/sbin/nologin qasvc; useradd -r -s /usr/sbin/nologin qaother
groupadd qacrew; usermod -aG qacrew qabob; groupadd qahelp; usermod -aG qahelp qacal; groupadd qait; usermod -aG qait qaboss; usermod -aG qait qabob
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
AUTHORIZED_ADMINS=(qaboss qaann); AUTHORIZED_USERS=(qabob qacal); CURRENT_USER="qaboss"
FORENSICS_DONE="yes"; REQUIRED_SERVICES=(qasvc); SUDO_GROUPS_KEEP=(qahelp); GROUP_ADD=(); SET_PASSWORDS=(); NEW_USERS=(); GROUPS_CREATE=()
C
export CP_STATE_DIR="$W/state"; mkdir "$CP_STATE_DIR"
cp -a /etc/sudoers "$W/sudoers.stock"; README=/etc/sudoers.d/README; cp -a $README "$W/README.stock" 2>/dev/null
n=0
run() { n=$((n+1)); (cd "$W" && CP_TS=r$n SUDO_USER=qaboss CP_ASSUME_YES=1 bash ./10-users.sh "${1:---apply}" >"$W/out" 2>&1 </dev/null); }
reset() { cp "$W/sudoers.stock" /etc/sudoers; rm -rf /etc/sudoers.d/qa* /etc/sudoers.d/*bluefire* /etc/qasudo.d /opt/qa-sudo; if [[ -f $W/README.stock ]]; then cp "$W/README.stock" $README; else rm -f $README; fi; }
put() { printf '%s\n' "$2" >"$1"; chmod 440 "$1"; }
root() { if sudo -n -l -U "$1" 2>/dev/null | grep -qE '\) ([A-Z_]+: )*(ALL|/bin/bash|/usr/bin/less)'; then echo root; else echo none; fi; }
X=/etc/sudoers.d/qa

reset; printf 'qabob ALL=(ALL:ALL) NOPASSWD: ALL\nqacal ALL=(ALL:ALL) ALL\n%%qacrew ALL=(ALL) ALL\nALL ALL=(root) /usr/bin/less\n' >>/etc/sudoers
run --audit; eq "audit leaves /etc/sudoers" 4 "$(tail -4 /etc/sudoers | grep -c '^[^#]')"
run; eq "rules in /etc/sudoers itself" "none none root" "$(root qabob) $(root qacal) $(root qaboss)"
eq "stock lines stay" 2 "$(grep -cE '^(root|%sudo)[[:space:]]' /etc/sudoers)"
run; eq "second run changes nothing" "" "$(grep -E 'CHANGED|ERROR' "$W/out")"

while IFS= read -r c; do
  reset; put $X "$(printf '%b' "${c#*;}")"; [[ $(visudo -cf $X 2>&1) == *OK* ]] || echo "FAIL the sample is not valid: ${c%%;*}"
  eq "${c%%;*}: before" root "$(root qabob)"
  run; eq "${c%%;*}: after" "none root 0" "$(root qabob) $(root qaboss) $(visudo -cq >/dev/null 2>&1; echo $?)"
  run; eq "${c%%;*}: second run" "" "$(grep -E 'CHANGED|ERROR' "$W/out")"
done <<L
leading blanks;   qabob ALL=(ALL:ALL) NOPASSWD: ALL
a list;qabob, qacal ALL=(ALL:ALL) ALL
with root;root,qabob ALL=(ALL:ALL) ALL
with %sudo;%sudo,qabob ALL=(ALL:ALL) ALL
with a group;%sudo, %qacrew ALL=(ALL) ALL
an alias;User_Alias OPS = qabob, qaann\nOPS ALL=(ALL:ALL) ALL
an alias in an alias;User_Alias INNER = qabob : OPS = INNER, qaann\nOPS ALL=(ALL:ALL) NOPASSWD: ALL
a user ID;#$(id -u qabob) ALL=(ALL:ALL) NOPASSWD: ALL
two lines;qabob ALL=(ALL:ALL) \\\\\\n  NOPASSWD: ALL
an escaped colon;qabob ALL=(root) /usr/bin/less /var/log/a\\\\:b, /bin/bash
a backslash;qabob ALL=(root) /bin/bash, /bin/ls a\\\\\\\\b
a blank before the colon;qabob ALL=(ALL) NOPASSWD : ALL
a comment behind;qabob ALL=(ALL) ALL # needed
everyone, comment behind;ALL ALL=(ALL) ALL # needed
L
reset; put $X 'qabob, qaann ALL=(ALL:ALL) ALL'; run; eq "the administrator in the list keeps the rule" "qaann ALL=(ALL:ALL) ALL" "$(grep -v '^#' $X)"

reset; touch $README; chmod 640 $README; echo 'qabob ALL=(ALL:ALL) NOPASSWD: ALL' >>$README; chmod 440 $README
mkdir /etc/qasudo.d; put /etc/qasudo.d/local 'qacal ALL=(ALL:ALL) ALL'; put /etc/qasudo.d/old.bak 'qacal ALL=(ALL) ALL'; put /opt/qa-sudo 'qacal ALL=(root) /bin/bash'
printf '@includedir /etc/qasudo.d\n@include /opt/qa-sudo\n' >>/etc/sudoers
run; eq "sudoers.d/README and included files" "none none" "$(root qabob) $(root qacal)"
eq "a file sudo skips is left" 'qacal ALL=(ALL) ALL' "$(cat /etc/qasudo.d/old.bak)"

nopw() { sudo -u qaboss sudo -k; if sudo -u qaboss sudo -n true 2>/dev/null; then echo open; else echo asks; fi; }
for d in 'Defaults:qaboss !authenticate' 'Defaults !authenticate, insults' 'Defaults ! authenticate' 'Defaults exempt_group=sudo' 'Defaults insults, !authenticate # note'; do
  reset; put $X "$d"; eq "$d: before" open "$(nopw)"; run; eq "$d: after" "asks " "$(nopw) $(grep ERROR "$W/out")"
done
eq "the other option of the line stays" "Defaults insults" "$(grep -v '^#' $X)"
for d in 'Defaults timestamp_timeout=-1 # note' 'Defaults timestamp_timeout=525600' 'Defaults timestamp_timeout = 16' 'Defaults timestamp_timeout=-0.5'; do reset; put $X "$d"; run; eq "$d" "" "$(grep -v '^#' $X)"; done
for d in 'Defaults timestamp_timeout=15' 'Defaults timestamp_timeout=5' 'Defaults timestamp_timeout=0'; do reset; put $X "$d"; run; eq "$d stays" "$d" "$(cat $X)"; done

# Rules that must stay as they are.
reset; put $X $'qasvc ALL=(root) NOPASSWD: /usr/local/bin/qa-check\n%qahelp ALL=(root) /usr/bin/systemctl restart cups\nqaother ALL=(root) NOPASSWD: /usr/bin/uptime'
put /etc/sudoers.d/bluefire 'qaother ALL=(root) NOPASSWD: /opt/x'
sum=$(md5sum $X /etc/sudoers.d/bluefire); run
eq "a required service's rule, a kept group's, a service's packaged command, the scoring engine's file" "$sum" "$(md5sum $X /etc/sudoers.d/bluefire)"
reset; put $X $'qasvc ALL=(ALL) NOPASSWD: ALL\nqaother ALL=(root) NOPASSWD: /usr/bin/vim\nqaother ALL=(root) NOPASSWD: /opt/x'; run
eq "every command, a shell escape or an unknown program for a service account" "" "$(grep -v '^#' $X)"

reset; put $X $'www-data ALL=(root) NOPASSWD: /usr/bin/systemctl reload apache2'; sum=$(md5sum $X); run; eq "a web server's account reloads its unit" "$sum" "$(md5sum $X)"
reset; put $X $'www-data ALL=(root) NOPASSWD: /usr/bin/systemctl status apache2, /usr/bin/systemctl reload apache2'; run; eq "systemctl status has a pager" "" "$(grep -v '^#' $X)"
reset; put $X 'qabob ALL=(root) /usr/bin/uptime'; rm -f "$CP_STATE_DIR"/cp-warn*; run
eq "named commands of a listed user: taken out, and the end summary says so" " 1" "$(grep -v '^#' $X) $(cat "$CP_STATE_DIR"/cp-warn* | grep -c 'qabob loses these sudo commands')"
reset; put $X 'qaann ALL=(ALL) NOPASSWD : ALL'; run; eq "NOPASSWD with a blank before the colon" "qaann ALL=(ALL) ALL" "$(grep -v '^#' $X)"

# The student's password is locked: sudo works only through NOPASSWD, which stays until a password is set.
hash=$(getent shadow qaboss | cut -d: -f2); usermod -p '!' qaboss
for d in 'qaboss ALL=(ALL) NOPASSWD: ALL' '%sudo ALL=(ALL) NOPASSWD: ALL' 'Defaults:qaboss !authenticate'; do
  reset; put $X "$d"; eq "locked, $d: before" open "$(nopw)"; run; eq "locked, $d: after" "open 1" "$(nopw) $(grep -c 'REPORT.*LOCKED password' "$W/out")"
done
for d in 'ALL ALL=(ALL) NOPASSWD: ALL' '%qait ALL=(ALL) NOPASSWD: ALL'; do
  reset; put $X "$d"; run; eq "locked, $d: only the student keeps it" "open none" "$(nopw) $(root qabob)"; run; eq "... second run" "" "$(grep -E 'CHANGED|ERROR' "$W/out")"
done
reset; put $X 'qaann ALL=(ALL) NOPASSWD: ALL'; run; eq "... someone else's rule asks again" "qaann ALL=(ALL) ALL" "$(grep -v '^#' $X)"
usermod -p "$hash" qaboss; reset; put $X 'qaboss ALL=(ALL) NOPASSWD: ALL'; run; eq "... with a password it asks" asks "$(nopw)"

# The administrators hang on a group rule that has to go: the stock %sudo rule comes back first.
for r in '%qait ALL=(ALL:ALL) ALL' 'ALL ALL=(ALL) ALL'; do
  reset; sed -i 's/^%sudo/#%sudo/' /etc/sudoers; put $X "$r"; run
  eq "$r was the only way to root" "root none 1" "$(root qaboss) $(root qabob) $(grep -c '^%sudo' /etc/sudoers)"
  run; eq "... second run" "" "$(grep -E 'CHANGED|ERROR' "$W/out")"
done
reset
(( fail )) && grep -hE 'CHANGED|ERROR|REPORT' "$W/out" | head -40
echo "sudoers-rules: $pass passed, $fail failed"; (( fail == 0 ))
