#!/usr/bin/env bash
# tests/sh/test-recon-accounts.sh - the account sections of recon.sh (R6, R7), in a throwaway container: extra
# administrators through a primary group or a sudo rule, and accounts that need no password.
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test adds users and files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /tmp/recon-accounts.XXXXXX); FAIL=0
has() { if grep -qE -- "$2" <<<"$3"; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       missing: %s\n' "$1" "$2"; fi; }
hasnt() { if grep -qE -- "$2" <<<"$3"; then FAIL=1; printf 'FAIL %s\n       unexpected: %s\n' "$1" "$(grep -E -- "$2" <<<"$3" | head -n 2)"; else echo "ok   $1"; fi; }
part() { sed -n "/^== $1 /,/^== R/p" "$W/log"; }
# The checksum pass over every package is not what is tested here: skip it to save a minute.
mkdir -p "$W/bin"; printf '#!/bin/sh\n[ "$1" = --verify ] && exit 0\nexec /usr/bin/dpkg "$@"\n' >"$W/bin/dpkg"; chmod 755 "$W/bin/dpkg"
cp -r "$REPO" "$W/repo"; cd "$W/repo" || exit 1; chmod +x recon.sh
recon() { rm -f /root/cp-recon-*; PATH="$W/bin:$PATH" ./recon.sh "$@" >"$W/out" 2>&1 </dev/null; cp "$(ls -t /root/cp-recon-*.txt | head -n 1)" "$W/log"; }

# ---------- plants ----------
for u in alice bob carol dave erin gus ivan judy kim lea mona nils; do useradd -m -s /bin/bash "$u"; echo "$u:Aa1-$u-Zz9x" | chpasswd; done
useradd -m -s /bin/bash -g sudo frank
useradd -r -s /usr/sbin/nologin -g sudo svcprinter
gpasswd -a alice sudo >/dev/null
mkdir -p /etc/more-sudo.d "/etc/more rules"
{ echo 'bob ALL=(root) ALL'; echo 'carol ALL=ALL'; echo 'dave ALL=(root) /usr/bin/vim'; echo 'alice ALL=(ALL:ALL) ALL'
  echo '# kim ALL=(ALL) ALL'; printf 'judy \\\n  ALL=(ALL) ALL\n'; echo 'alice, lea ALL=(ALL) ALL'; echo "#$(id -u ivan) ALL=(ALL) ALL"; echo '@includedir /etc/more-sudo.d'
  printf '# a remark that ends in a backslash \\\nmona ALL=(ALL) ALL\n"alice" ALL=(ALL) ALL # "\\\n'; echo '@include /etc/more\ rules/one # why'; } >>/etc/sudoers
echo 'erin ALL=(ALL:ALL) ALL' >/etc/sudoers.d/root-tools
echo 'gus ALL=(ALL) /usr/bin/id' >/etc/more-sudo.d/extra
echo 'nils ALL=(ALL) ALL' >'/etc/more rules/one'
echo 'kim ALL=(ALL) ALL' | tee /etc/sudoers.d/old.bak >/etc/sudoers.d/old~
chmod 440 /etc/sudoers.d/old* /etc/sudoers.d/root-tools /etc/more-sudo.d/extra '/etc/more rules/one'
visudo -c >/dev/null || { echo "FAIL the planted sudoers does not parse"; exit 1; }
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=(bob carol dave erin frank gus ivan judy kim lea mona nils nina otto)' >config.conf; chmod 600 config.conf
# Accounts that need no password: an empty field in passwd itself, an empty shell field, the usual way, a service account
# that cannot log in, and one on the last line of a file that does not end in a newline.
for u in nina otto; do useradd -m -s /bin/bash "$u"; echo "$u:Aa1-$u-Zz9x" | chpasswd; done
sed -i 's/^nina:x:/nina::/' /etc/passwd; passwd -d otto >/dev/null
{ echo 'svcone:x:897:897::/:'; echo 'svcoff:x:895:895::/:/usr/sbin/nologin'; echo 'svcgone:x:894:894::/:/bin/sh'; printf 'svctwo:x:896:896::/:/bin/bash'; } >>/etc/passwd
{ echo 'svcone::19000:0:99999:7:::'; echo 'svcoff::19000:0:99999:7:::'; echo 'svctwo::19000:0:99999:7:::'; } >>/etc/shadow
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       got: %s, want: %s\n' "$1" "$2" "$3"; fi; }
for u in mona nils; do check "(the plant works: sudo lets $u do all)" "$(sudo -l -U $u 2>/dev/null | grep -c '(ALL) ALL')" 1; done
for u in nina svcone svctwo; do check "(the plant works: $u needs no password)" "$(runuser -u nobody -- su "$u" -c 'id -un' 2>/dev/null </dev/null)" "$u"; done
recon; r7=$(part R7); r6=$(part R6)

# ---------- R6 ----------
has "an empty field in /etc/passwd is found" 'P1\] nina has an EMPTY password' "$r6"
has "an account with an empty shell field is found" 'P1\] svcone has an EMPTY password' "$r6"
has "and named as a hidden account" 'HIDDEN account svcone' "$r6"
has "the last line without a newline is read" 'P1\] svctwo has an EMPTY password' "$r6"
has "an empty shadow field is still found" 'P1\] otto has an EMPTY password' "$r6"
has "an account that cannot log in is a lesser finding" 'P2\] svcoff has an EMPTY password' "$r6"
hasnt "no shadow line is a locked account, not an empty password" 'svcgone has an EMPTY' "$r6"
hasnt "accounts with a password are quiet" '(alice|bob|daemon|root) has an EMPTY' "$r6"

# ---------- R7 ----------
has "a primary group counts as membership" 'non-administrator frank is in privileged group sudo' "$r7"
hasnt "a service account that cannot log in is not called an administrator" 'non-administrator svcprinter' "$r7"
has "(root) ALL is found" 'P1\] sudoers, rule for bob .*bob ALL=\(root\) ALL' "$r7"
has "ALL=ALL is found" 'P1\] sudoers, rule for carol ' "$r7"
has "one program as root is found" 'P1\] sudoers, rule for dave ' "$r7"
has "a rule in a file named root-tools is found" 'P1\] sudoers, rule for erin .*root-tools' "$r7"
has "a rule in another include folder is found" 'P1\] sudoers, rule for gus .*/etc/more-sudo.d/extra' "$r7"
has "a rule over two lines is found" 'P1\] sudoers, rule for judy ' "$r7"
has "the second name of a list is found" 'P1\] sudoers, rule for lea ' "$r7"
has "a rule for a user id is found" "P1\\] sudoers, rule for #$(id -u ivan) " "$r7"
has "a rule after a remark that ends in a backslash is found" 'P1\] sudoers, rule for mona ' "$r7"
has "a rule in an included file with a space in its name" 'P1\] sudoers, rule for nils .*/etc/more rules/one' "$r7"
hasnt "an administrator's name in quotes" 'REPORT.*rule for "?alice' "$r7"
hasnt "a comment is no rule, nor a line in a file sudo passes over" 'kim ALL' "$r7"
has "that file is named" '/etc/sudoers\.d/old\.bak: sudo does not read' "$r7"
hasnt "the administrator's own rule, root's and %sudo's are not findings" 'REPORT.*sudoers.*:[0-9]+:(alice ALL|root|%sudo)' "$r7"
has "but they are shown" 'sudo rule: /etc/sudoers:[0-9]+:alice ALL' "$r7"

rm -rf "$W"
exit $FAIL
