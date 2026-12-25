#!/usr/bin/env bash
# tests/sh/test-recon-services.sh - the service configs in recon.sh (R1, R9), in a throwaway container: sshd Match
# blocks and key commands, pg_hba.conf, lines at the end of long files, and the database accounts.
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test adds users and files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /tmp/recon-services.XXXXXX); FAIL=0
has() { if grep -qE -- "$2" <<<"$3"; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       missing: %s\n' "$1" "$2"; fi; }
hasnt() { if grep -qE -- "$2" <<<"$3"; then FAIL=1; printf 'FAIL %s\n       unexpected: %s\n' "$1" "$(grep -E -- "$2" <<<"$3" | head -n 2)"; else echo "ok   $1"; fi; }
part() { sed -n "/^== $1 /,/^== R/p" "$W/log"; }
# The checksum pass over every package is not what is tested here. The install is put 30 days back, so that the plants
# are later than it.
mkdir -p "$W/bin"; printf '#!/bin/sh\n[ "$1" = --verify ] && exit 0\nexec /usr/bin/dpkg "$@"\n' >"$W/bin/dpkg"
printf '#!/bin/sh\n[ "$*" = "-c %%W /" ] && { date -d "30 days ago" +%%s; exit; }\nexec /usr/bin/stat "$@"\n' >"$W/bin/stat"
chmod 755 "$W/bin/"*; touch -d '31 days ago' /etc/machine-id; rm -rf /var/log/installer
cp -r "$REPO" "$W/repo"; cd "$W/repo" || exit 1; chmod +x recon.sh
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' >config.conf; chmod 600 config.conf
recon() { rm -f /root/cp-recon-*; PATH="$W/bin:$PATH" ./recon.sh "$@" >"$W/out" 2>&1 </dev/null; cp "$(ls -t /root/cp-recon-*.txt | head -n 1)" "$W/log"; }

# ---------- plants ----------
mkdir -p /run/sshd /etc/ssh/other; useradd -m -s /bin/bash alice; useradd -m -s /bin/bash bob
echo "alias ps='ps | grep -v made-up'" >>/home/bob/.bashrc
printf '#!/bin/sh\n' >/usr/local/bin/made-up-keys; chmod 755 /usr/local/bin/made-up-keys
printf 'Include other/*.conf\n%s\n' "$(cat /etc/ssh/sshd_config)" >/etc/ssh/sshd_config
printf 'Match Address 10.0.0.0/8\n  PermitRootLogin=yes\n' >/etc/ssh/other/one.conf
cat >>/etc/ssh/sshd_config <<'EOT'
AuthorizedKeysCommand /usr/local/bin/made-up-keys %u
AuthorizedKeysCommandUser root
Match User bob
    PermitEmptyPasswords yes
    X11Forwarding no
#   PermitRootLogin yes
EOT
sshd -t || { echo "FAIL the planted sshd_config does not parse"; exit 1; }
mkdir -p /etc/postgresql/15/main
{ for i in $(seq 89); do echo "# stock remark $i"; done; echo 'local all postgres peer'; echo 'host all all 127.0.0.1/32 scram-sha-256'
  echo '# host all all 1.2.3.4/32 trust'; echo 'host all all 0.0.0.0/0 trust'; } >/etc/postgresql/15/main/pg_hba.conf
for p in .mozilla/firefox/a1.default .config/mozilla/firefox/b2.default-esr snap/firefox/common/.mozilla/firefox/c3.default .var/app/org.mozilla.firefox/config/mozilla/firefox/d4.default; do
  mkdir -p "/home/bob/$p"; echo 'user_pref("browser.safebrowsing.malware.enabled", false);' >"/home/bob/$p/prefs.js"
done
mkdir -p /etc/apache2/sites-available /etc/apache2/sites-enabled /etc/snmp /home/bob/.ssh; printf '#!/bin/sh\n' >"$W/bin/apache2ctl"; chmod 755 "$W/bin/apache2ctl"
printf 'ServerTokens Full\n<Directory /srv/a>\n  Options All\n</Directory>\n<Directory /srv/b>\n  Options -Indexes\n</Directory>\n' >/etc/apache2/sites-available/shop.conf
ln -s ../sites-available/shop.conf /etc/apache2/sites-enabled/shop.conf; touch /etc/apache2/apache2.conf
printf 'RWCommunity quay default\nextend tide /bin/sh /usr/local/bin/made-up-keys\n' >/etc/snmp/snmpd.conf
echo 'ssh-ed25519 AAAA made-up' >/home/bob/.ssh/authorized_keys2
echo '17 * * * * root echo cba | rev | sh' >/etc/cron.d/made-up
recon; r1=$(part R1); r5=$(part R5); r9=$(part R9); r11=$(part R11); r16=$(part R16)

# ---------- sshd ----------
has "a weak value in a Match block is a finding" 'P1\] sshd, in a Match block: .*PermitEmptyPasswords yes \[Match User bob\]' "$r9"
has "in an included file and written with = too" 'P1\] sshd, in a Match block: /etc/ssh/other/one.conf:2: PermitRootLogin=yes' "$r9"
has "a harmless line of the block is shown" 'sshd Match: .*X11Forwarding no' "$r9"
hasnt "and is not a finding" 'P[12]\] sshd, in a Match.*(X11Forwarding no|#)' "$r9"
has "AuthorizedKeysCommand is a finding" 'P1\] sshd \(effective\): AuthorizedKeysCommand /usr/local/bin/made-up-keys' "$r9"
# ---------- Apache, snmpd, second key files, cron ----------
has "a site that is linked in is read" 'P2\] apache ServerTokens = Full' "$r9"
has "Options All lists folders" 'P2\] apache directory listing: .*sites-enabled/shop.conf:3:' "$r9"
hasnt "-Indexes does not" 'apache directory listing: .*:6:' "$r9"
has "snmpd: write access in capitals" 'P1\] snmpd: write access' "$r9"
has "snmpd: the script behind /bin/sh" 'P1\] snmpd runs /usr/local/bin/made-up-keys \(from no package\)' "$r9"
has "authorized_keys2" 'P2\] /home/bob/.ssh/authorized_keys2 holds 1' "$(cat "$W/log")"
has "cron: reversed text run by a shell" 'P1\] /etc/cron.d/made-up: .*rev' "$r5"
# ---------- PostgreSQL ----------
has "trust in pg_hba.conf is a finding" 'P1\] PostgreSQL .*0\.0\.0\.0/0 trust' "$r9"
hasnt "a commented line or another method is not" 'P1\] PostgreSQL .*(1\.2\.3\.4|peer|scram)' "$r9"
# ---------- Firefox profiles ----------
for p in .mozilla/firefox/a1 .config/mozilla/firefox/b2 snap/firefox/common/.mozilla/firefox/c3 .var/app/org.mozilla.firefox/config/mozilla/firefox/d4; do
  has "R11 reads the profile in ~/$p" "/home/bob/${p//./\\.}.*safebrowsing\\.malware" "$r11"
done
# ---------- the end of long files ----------
has "R1 shows the end of sshd_config" '\| Match User bob' "$r1"
has "and of a long pg_hba.conf" '\| host all all 0\.0\.0\.0/0 trust' "$r1"
has "and of .bashrc" "\\| alias ps=" "$r1"
has "R16 names what .bashrc has more than the stock file" "/home/bob/.bashrc, not in /etc/skel/.bashrc: alias ps=" "$r16"
hasnt "and nothing for a stock one" "/home/alice/.bashrc, not in" "$r16"

# ---------- the database accounts ----------
# The install is now from here on: R1 has nothing to list, and each run takes a few seconds.
rm -f "$W/bin/stat"; touch /etc/machine-id
# A client that lets root in only with the login in $W/may (nobody, socket or a file).
cat >"$W/bin/mariadb" <<EOT
#!/bin/sh
case "\$*" in *"\$(cat $W/may)"*) echo "root@%" ;; *) echo "Access denied" >&2; exit 1 ;; esac
EOT
printf '#!/bin/sh\necho --bind-address=127.0.0.1\n' >"$W/bin/my_print_defaults"
printf '#!/bin/sh\ncase "$*" in *mariadbd*) exit 0;; esac\nexec /usr/bin/pgrep "$@"\n' >"$W/bin/pgrep"; chmod 755 "$W/bin/"*
mkdir -p /etc/mysql; echo '[client]' >/etc/mysql/debian.cnf
echo '--protocol=socket -uroot' >"$W/may"; recon
has "accounts are read over the socket" 'P1\] database account root@%' "$(part R9)"
echo '--defaults-file=/etc/mysql/debian.cnf' >"$W/may"; recon
has "or with the login the package keeps" 'P1\] database account root@%' "$(part R9)"
echo 'no login' >"$W/may"; recon
has "no login is a failure, not a clean database" 'SECTION FAILED: cannot log in to the database' "$(part R9)"
hasnt "and the end does not say that all went well" 'no section failed' "$(cat "$W/log")"

rm -rf "$W"
exit $FAIL
