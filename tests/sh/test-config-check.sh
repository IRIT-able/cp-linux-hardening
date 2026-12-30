#!/usr/bin/env bash
# The config check (lib/config-check.sh): an invented README and a config that carries all of it, then one line taken
# out per kind - a program's setting, an account in no list, the own account, a name left from the example, a port,
# a folder, a limit, a package to install, a README_SETTINGS line that cannot be read (wrong section, a key the file
# lacks, a port closed without saying so). Each is named; nothing is written. Part 2 (root, in a container): run-all.sh
# --apply on Linux and on a stand-in FreeBSD runs the check at the start and says its result line again at the end.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
has() { if grep -qF -- "$1" <<<"$2"; then echo yes; else echo no; fi; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
CC="$REPO/lib/config-check.sh"

# ---------- an invented image ----------
mkdir -p "$W/etc/quillbox"
printf '[general]\nMaxUsers = 50\n# Motd = hello\n[network]\nListenPort = 7710\n' >"$W/etc/quillbox/quillbox.ini"
printf '$Conf{ServerPort} = 2359;\n$Conf{MaxJobs} = 8;\n' >"$W/etc/quillbox/jobs.pl"
printf 'key\n' >"$W/etc/quillbox/press.key"; chmod 600 "$W/etc/quillbox/press.key"
cat >"$W/README.html" <<EOF
<html><head><title>Larkspur Press README</title><style>p{color:red}</style></head><body>
<h1>Larkspur Press</h1>
<ul><li>You are logged in as wilmot. Do not change that account's password.</li></ul>
<p>The press server Quillbox (the quillbox service) must keep running with its settings in $W/etc/quillbox/quillbox.ini.
Quillbox must accept at most 20 users at once (MaxUsers in [general]). The proof readers reach it on port 8080, which the
firewall must keep open. Everything in /opt/larkspur is business data and must not be deleted.</p>
<p>Passwords must be at least 15 characters long. Install the package ripgrep: the editors want it.
Brisa only files the invoices and must not be an administrator.</p>
<p>sshd must allow at most 4 authentication attempts (MaxAuthTries).
Nothing may be started from the login messages (/etc/update-motd.d) that the press did not set up.</p>
<p>The press key $W/etc/quillbox/press.key may be read by its owner only (at most mode 600).</p>
<h2>Authorized Administrators</h2>
<ul><li>wilmot (you)</li><li>corvina &mdash; password: Plum!Ladder77</li></ul>
<h2>Authorized Users</h2>
<ul><li>brisa</li><li>tobiah</li></ul>
</body></html>
EOF
good() {
  cp "$REPO/config.conf.example" "$W/config.conf"
  cat >>"$W/config.conf" <<EOF
AUTHORIZED_ADMINS=(wilmot corvina)
AUTHORIZED_USERS=(brisa tobiah)
CURRENT_USER="wilmot"
GROUP_ADD=()
REQUIRED_SERVICES=(quillbox)
REQUIRED_PACKAGES=(quillbox ripgrep)
INSTALL_PACKAGES=(ripgrep)
UFW_ALLOW=("8080/tcp")
MEDIA_KEEP_PATHS=(/srv /opt/larkspur)
PASS_MINLEN=15
README_SETTINGS=(
  'quillbox | $W/etc/quillbox/quillbox.ini | [general]MaxUsers | 20'
  'quillbox | $W/etc/quillbox/press.key | mode <=600'
)
EOF
}
# take FROM TO: change one line of the config
take() { sed -i "s#$1#$2#" "$W/config.conf"; }
run() { bash "$CC" --os linux --config "$W/config.conf" --readme "$W/README.html" "$@" </dev/null 2>&1; }
result() { grep '^config check:' <<<"$1" | tail -1; }
part1() { sed -n '/^1\./,/^2\./p' <<<"$1"; }
part2() { sed -n '/^2\./,/^3\./p' <<<"$1"; }
part3() { sed -n '/^3\./,$p' <<<"$1"; }

good; sum0=$(cat "$W/config.conf" "$W"/etc/quillbox/* | md5sum)
eq "on this machine: the README_SETTINGS lines can be read" "  none" "$(part3 "$(run)" | sed -n 2p)"
out=$(run --offline); rc=$?
eq "a config that carries the README: nothing" "config check: 0 README sentences not covered, 0 problems" "$(result "$out")"
eq "... status 0" 0 "$rc"
eq "... the sshd limit the scripts set themselves is listed as done, with the word" yes "$(has 'maxauthtries 3 (30-ssh.sh)' "$(part1 "$out")")"
eq "... the motd folder the scripts look at, too" yes "$(has '/etc/update-motd.d (100-persistence.sh)' "$(part1 "$out")")"
eq "... the README's html is read as text" no "$(has '<p>' "$out")"

# one line out per kind
good; take "^  'quillbox | .*MaxUsers | 20'$" ""; out=$(run --offline)
eq "setting: the sentence, word for word" yes "$(has '"Quillbox must accept at most 20 users at once (MaxUsers in [general])."' "$(part1 "$out")")"
eq "... under its program" yes "$(has '[quillbox]' "$(part1 "$out")")"
eq "... with the key that could carry it" yes "$(has "README_SETTINGS('quillbox | " "$(part1 "$out")")"
eq "... and counted, with the sentence that names its file" "config check: 2 README sentences not covered, 0 problems" "$(result "$out")"
good; take "^  'quillbox | .*press.key | mode <=600'$" ""; out=$(run --offline)
eq "mode: an at-most-mode sentence without its line is named" yes "$(has 'mode 600' "$(part1 "$out")")"
eq "mode: and the line to write is given whole" yes "$(has "README_SETTINGS('quillbox | $W/etc/quillbox/press.key | mode <=600')" "$(part1 "$out")")"
good; take '^UFW_ALLOW=("8080/tcp")' 'UFW_ALLOW=()'; out=$(run --offline)
eq "port: named, with UFW_ALLOW" yes "$(has 'not in the config: 8080  -> could go in: UFW_ALLOW' "$(part1 "$out")")"
good; take '^MEDIA_KEEP_PATHS=(/srv /opt/larkspur)' 'MEDIA_KEEP_PATHS=(/srv)'; out=$(run --offline)
eq "folder: named, with MEDIA_KEEP_PATHS" yes "$(has 'not in the config: /opt/larkspur  -> could go in: MEDIA_KEEP_PATHS' "$(part1 "$out")")"
good; take '^PASS_MINLEN=15' 'PASS_MINLEN=12'; out=$(run --offline)
eq "limit: named, with PASS_MINLEN" yes "$(has 'not in the config: 15  -> could go in: PASS_MINLEN' "$(part1 "$out")")"
good; take '^INSTALL_PACKAGES=(ripgrep)' 'INSTALL_PACKAGES=()'; take '^REQUIRED_PACKAGES=(quillbox ripgrep)' 'REQUIRED_PACKAGES=(quillbox)'; out=$(run --offline)
eq "package to install: named, with INSTALL_PACKAGES" yes "$(has 'INSTALL_PACKAGES' "$(part1 "$out")")"
good; sed -i 's/at most 4 authentication attempts/at most 2 authentication attempts/' "$W/README.html"; out=$(run --offline)
eq "a limit stricter than the scripts' own: not taken as done" yes "$(has 'not in the config: MaxAuthTries' "$(part1 "$out")")"
sed -i 's/at most 2 authentication attempts/at most 4 authentication attempts/; s/Nothing may be started from the login messages/Only the press may start programs from the login messages/' "$W/README.html"; out=$(run --offline)
eq "a sentence with 'only' is never taken out by a word" yes "$(has 'not in the config: /etc/update-motd.d' "$(part1 "$out")")"
sed -i 's/Only the press may start programs from the login messages/Nothing may be started from the login messages/' "$W/README.html"

# accounts
good; take '^AUTHORIZED_USERS=(brisa tobiah)' 'AUTHORIZED_USERS=(brisa)'; out=$(run --offline)
eq "account: a README user in no list" yes "$(has 'tobiah is a user in the README but in no list (AUTHORIZED_USERS)' "$(part2 "$out")")"
eq "... is a problem" "config check: 0 README sentences not covered, 1 problems" "$(result "$out")"
good; take '^AUTHORIZED_ADMINS=(wilmot corvina)' 'AUTHORIZED_ADMINS=(wilmot corvina brisa)'; take '^AUTHORIZED_USERS=(brisa tobiah)' 'AUTHORIZED_USERS=(tobiah)'; out=$(run --offline)
eq "account: a README user in AUTHORIZED_ADMINS" yes "$(has 'brisa is an ordinary user in the README but in AUTHORIZED_ADMINS' "$(part2 "$out")")"
good; take '^CURRENT_USER="wilmot"' 'CURRENT_USER="perry"'; out=$(run --offline)
eq "own account: CURRENT_USER is not the README's" yes "$(has "CURRENT_USER is 'perry', but the README says you are wilmot" "$(part2 "$out")")"
eq "... and the example's name is named" yes "$(has "'perry' is still the example config's name" "$(part2 "$out")")"
good; take '^AUTHORIZED_USERS=(brisa tobiah)' 'AUTHORIZED_USERS=(brisa tobiah jaimie)'; out=$(run --offline)
eq "a name left from the example" yes "$(has "'jaimie' is still the example config's name" "$(part2 "$out")")"

# README_SETTINGS lines that cannot be read
good; take '\[general\]MaxUsers | 20' 'general/MaxUsers | 20'; out=$(run)
eq "section/key in an ini file: read as [general]MaxUsers by the run itself, no problem" "  none" "$(part3 "$out" | sed -n 2p)"
good; take '\[general\]MaxUsers | 20' '[limits]MaxUsers | 20'; out=$(run)
eq "a section the file lacks" yes "$(has 'has no section [limits]; its sections: [general] [network]' "$(part3 "$out")")"
good; take '\[general\]MaxUsers | 20' '[general]MaxUser | 20'; out=$(run)
eq "a key the file lacks, not even in a comment" yes "$(has 'has no MaxUser, not even in a comment' "$(part3 "$out")")"
good; take '\[general\]MaxUsers | 20' '[general]Motd | welcome'; out=$(run)
eq "... a key that stands there as a comment is fine" "" "$(part3 "$out" | grep -F 'not even in a comment')"
# sshd: a key sshd knows (sshd -T) goes where sshd reads it first, also when sshd_config has no line or comment for it
if (( EUID == 0 )) && [[ -x /usr/sbin/sshd && -f /etc/ssh/sshd_config ]] && mkdir -p /run/sshd && { ssh-keygen -A; /usr/sbin/sshd -T; } >/dev/null 2>&1 && ! grep -qiwE 'macs|macz' /etc/ssh/sshd_config; then
  good; sed -i "/^README_SETTINGS=(/a\\  'ssh | /etc/ssh/sshd_config | MACs | hmac-sha2-256'" "$W/config.conf"; out=$(run)
  eq "sshd: a key sshd knows but its file lacks is no problem" "" "$(part3 "$out" | grep -F 'MACs')"
  good; sed -i "/^README_SETTINGS=(/a\\  'ssh | /etc/ssh/sshd_config | MACz | hmac-sha2-256'" "$W/config.conf"; out=$(run)
  eq "sshd: a name sshd does not know is" yes "$(has 'sshd knows no MACz (sshd -T does not list it)' "$(part3 "$out")")"
fi
good; sed -i "/^README_SETTINGS=(/a\\  'quillbox | $W/etc/quillbox/jobs.pl | \$Conf{ServerPort} | -1 | php'" "$W/config.conf"; out=$(run)
eq "a port closed without a closes line" yes "$(has "this closes port 2359 and the run does not take \$Conf{ServerPort} for a change of port" "$(part3 "$out")")"
eq "... with the line to add" yes "$(has "add 'quillbox | - | closes 2359'" "$(part3 "$out")")"
out=$(run --offline)
eq "... offline too" yes "$(has "add 'quillbox | - | closes PORT'" "$(part3 "$out")")"
sed -i "/^README_SETTINGS=(/a\\  'quillbox | - | closes 2359'" "$W/config.conf"; out=$(run)
eq "... with the closes line: no problem" "" "$(part3 "$out" | grep -F 'closes port')"

# read-only, and no README
good; run >/dev/null; eq "nothing was written" "$sum0" "$(cat "$W/config.conf" "$W"/etc/quillbox/* | md5sum)"
out=$(HOME=$W bash "$CC" --os linux --config "$W/config.conf" </dev/null 2>&1); rc=$?
[[ -n $(ls /home/*/Desktop/[Rr][Ee][Aa][Dd][Mm][Ee]* /root/Desktop/[Rr][Ee][Aa][Dd][Mm][Ee]* 2>/dev/null) ]] || {
  eq "no README: said, status 2" "2 yes" "$rc $(has 'config check: README not found' "$out")"; }
out=$(CP_README="$W/README.html" bash "$CC" --os freebsd --config "$W/config.conf" </dev/null 2>&1)
eq "FreeBSD: the same tool, with FreeBSD's modules" yes "$(has 'maxauthtries 3 (freebsd/30-ssh.sh)' "$out")"

# ---------- part 2: run-all.sh --apply runs it ----------
if (( EUID != 0 )) || [[ ${CP_TEST_SANDBOX:-} != 1 ]]; then
  echo "config-check part 2: needs root in a container (CP_TEST_SANDBOX=1) - tests/run-tests.sh runs it there"
  echo "config-check: $pass passed, $fail failed"; (( fail == 0 )); exit
fi
R="$W/repo"; mkdir -p "$R"; cp -r "$REPO/." "$R/"
id wilmot >/dev/null 2>&1 || useradd -m wilmot   # the README's own account, the one that starts the scripts
printf '#!/usr/bin/env bash\necho "module ran $*"\n' | tee "$R/10-users.sh" >"$R/freebsd/10-users.sh"
good; take '^INSTALL_PACKAGES=(ripgrep)' 'INSTALL_PACKAGES=()'; take '^REQUIRED_PACKAGES=(quillbox ripgrep)' 'REQUIRED_PACKAGES=(quillbox)'
cp "$W/config.conf" "$R/config.conf"; cp "$W/config.conf" "$R/freebsd/config.conf"; chmod 600 "$R/config.conf" "$R/freebsd/config.conf"
want="config check: 1 README sentences not covered, 0 problems"
out=$(cd "$R" && CP_README="$W/README.html" SUDO_USER=wilmot CP_STATE_DIR="$W/state" timeout 300 bash ./run-all.sh --apply 10 <<<"APPLY" 2>&1)
eq "Linux --apply: the check at the start and in the final lines" 2 "$(grep -c -- "$want" <<<"$out")"
eq "... before the question" yes "$(sed -n '/APPLY MODE/q;p' <<<"$out" | grep -qF -- 'ripgrep' && echo yes || echo no)"
eq "... and the modules still run" 1 "$(grep -c 'module ran --apply' <<<"$out")"
out=$(cd "$R" && CP_README="$W/README.html" SUDO_USER=wilmot CP_STATE_DIR="$W/state" timeout 300 bash ./run-all.sh --audit 10 2>&1)
eq "... not in --audit" 0 "$(grep -c -- "$want" <<<"$out")"
out=$(cd "$R/freebsd" && CP_README="$W/README.html" CP_ALLOW_NON_FREEBSD=1 SUDO_USER=wilmot CP_STATE_DIR="$W/state" timeout 300 bash ./run-all.sh --apply 10 <<<"APPLY" 2>&1)
# FreeBSD's modules do not look at /etc/update-motd.d: that sentence counts there
want="config check: 2 README sentences not covered, 0 problems"
eq "FreeBSD --apply: the check at the start and in the final lines" 2 "$(grep -c -- "$want" <<<"$out")"
eq "... with FreeBSD's modules" yes "$(has 'freebsd/30-ssh.sh' "$out")"
eq "... and the modules still run" 1 "$(grep -c 'module ran --apply' <<<"$out")"

(( fail )) && [[ -n ${QA_SHOW:-} ]] && echo "$out"
echo "config-check: $pass passed, $fail failed"; (( fail == 0 ))
