#!/usr/bin/env bash
# lib/apps/bsd-media.sh, Prosody: a weak prosody.cfg.lua on the stand-in FreeBSD is repaired and the real prosodyctl and
# prosody take the result; the README's options; the package's own file needs little; a file with a mistake is left alone.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need prosody prosody openssl util-linux
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
D=/usr/local/etc/prosody; C=$D/prosody.cfg.lua
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D; mkdir -p $D/certs $D/conf.d /var/db/prosody /var/run/prosody /var/log/prosody; apps_conf 'REQUIRED_SERVICES=(prosody)'; }
act() { grep -vE '^[[:space:]]*--' "$C" | grep -cE -- "$1"; }
loads() { prosodyctl --config $C check config 2>&1 | grep -ciE "couldn't load|syntax error|unexpected symbol|error loading"; }
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=chat.example.org -keyout "$HW/k" -out "$HW/c" -days 2 2>/dev/null
weak() {
  cat >$C <<'X'
-- global
admins = { "alice@chat.example.org" }
pidfile = "/var/run/prosody/prosody.pid"
data_path = "/var/db/prosody"
run_as_root = true
modules_enabled = {
	"roster"; "saslauth"; "tls"; "disco"; "posix";
	-- "limits";
}
allow_registration = true
c2s_require_encryption = false
s2s_secure_auth = false
authentication = "internal_plain"
console_interfaces = { "*" }
log = {
	-- info = "/var/log/prosody/prosody.log";
}
--[[ an old example
authentication = "anonymous"
]]
ssl = { protocol = "tlsv1+" }
VirtualHost "chat.example.org"
	ssl = { key = "certs/chat.key"; certificate = "/usr/local/etc/prosody/certs/chat.crt"; }
Component "gate.example.org"
	component_secret = "secret"
Include "conf.d/*.cfg.lua"
X
  printf 'VirtualHost "guest.example.org"\n\tauthentication = "anonymous"\n\tallow_registration = true\n' >$D/conf.d/guest.cfg.lua
  cp "$HW/k" $D/certs/chat.key; cp "$HW/c" $D/certs/chat.crt; chmod 644 $D/certs/chat.key $C $D/conf.d/guest.cfg.lua; chmod 777 $D/conf.d; chmod 755 /var/db/prosody; chown prosody:prosody /var/db/prosody /var/run/prosody; chown -R root:root $D; }

bsd; weak; printf 'prosody_enable="YES"\nprosody_user="root"\n' >/etc/rc.conf; echo x >/var/db/prosody/made-by-root; svc prosody 5222
svc_hook prosody "exec 2>&1; chown -R prosody /var/run/prosody; setpriv --reuid=prosody --regid=prosody --clear-groups /usr/bin/prosody -F --config $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"
app_cycle $C $D/conf.d/guest.cfg.lua $D/certs/chat.key /etc/rc.conf
eq "registration off, also for the guest host" "1 1" "$(act '^allow_registration = false') $(grep -c 'allow_registration = false' $D/conf.d/guest.cfg.lua)"
eq "encrypted links" "1 1 1" "$(act '^c2s_require_encryption = true') $(act '^s2s_require_encryption = true') $(act '^allow_unencrypted_plain_auth = false')"
eq "passwords hashed, guests need an account, the old example stays" "1 1 1" "$(act '^authentication = "internal_hashed"') $(grep -c 'authentication = "internal_hashed"' $D/conf.d/guest.cfg.lua) $(grep -c '^authentication = "anonymous"' $C)"
eq "not root" "1 prosody_user=\"prosody\" prosody" "$(act '^run_as_root = false') $(tail -1 /etc/rc.conf) $(/usr/bin/stat -c %U /var/db/prosody/made-by-root)"
eq "TLS 1.2" 1 "$(act 'protocol = "tlsv1_2\+"')"
eq "a log again, console only local" "1 0" "$(act 'info = "\*syslog"') $(act '^console_interfaces')"
eq "a rate limit" "1 1" "$(act '^[[:space:]]*"limits";') $(act '^limits = ')"
eq "files and folders closed" "640 root:prosody 640 root:prosody 640 root:prosody 755 root:root 750 prosody:prosody" "$(mode $C) $(mode $D/conf.d/guest.cfg.lua) $(mode $D/certs/chat.key) $(mode $D/conf.d) $(mode /var/db/prosody)"
eq "reported" "1 1 1" "$(has 'component_secret is weak') $(has 's2s_secure_auth = false') $(has 'administrators: alice@chat.example.org')"
eq "prosodyctl accepts it" 0 "$(loads)"
eq "prosody runs with it" "prosody 1" "$(ps -o user= -p "$(cat "$SD/real/prosody")") $(grep -c 5222 "$SD/listen/prosody")"

# the README's options
bsd; weak; svc prosody; apps_conf 'PROSODY_REGISTRATION="yes"' 'PROSODY_ANONYMOUS="yes"'; app_run --apply
eq "sign-up and guests stay when the README wants them" "1 1" "$(act '^allow_registration = true') $(grep -c 'authentication = "anonymous"' $D/conf.d/guest.cfg.lua)"
bsd; weak; svc prosody; printf 'Component "focus.chat.example.org"\n\tcomponent_secret = "Kiln-Sash-2027"\n' >>$D/conf.d/guest.cfg.lua; app_run --apply
eq "guests stay where Jitsi Meet is set up" "1 1" "$(grep -c 'authentication = "anonymous"' $D/conf.d/guest.cfg.lua) $(has 'kept because Jitsi Meet')"

# the package's own file
bsd; sed -e 's,/etc/prosody,/usr/local/etc/prosody,; s,/var/lib/prosody,/var/db/prosody,' /etc/prosody/prosody.cfg.lua >$C; chmod 640 $C; chown root:prosody $C; cp $C "$HW/stock"; svc prosody; app_run --apply
eq "stock file: at most the few lines it does not say" "" "$(diff "$HW/stock" $C | grep '^<')$(diff "$HW/stock" $C | grep '^>' | grep -vE 'allow_registration = false|allow_unencrypted_plain_auth|s2s_require_encryption|c2s_require_encryption|limits|-- cp scripts: added')"
eq "stock file: accepted" 0 "$(loads)"; cp $C "$HW/once"; app_run --apply; eq "stock file: a second run changes nothing" "" "$(diff "$HW/once" $C)"
# a mistake that was there before: one report, nothing changed; PROSODY_FIX=no: nothing changed
bsd; weak; svc prosody; echo 'modules_enabled = = {' >>$C; a=$(cat $C); app_run --apply; eq "a broken file is left alone" "$a 1" "$(cat $C) $(has 'already fails')"
bsd; weak; svc prosody; apps_conf 'PROSODY_FIX="no"'; a=$(cat $C); app_run --apply; eq "PROSODY_FIX=no" "$a" "$(cat $C)"
apps_env freebsd bsd-media; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Prosody is installed but not in REQUIRED_SERVICES')"
# written in Lua's other quotes; a data folder everybody may write to that is root's; no certificate: nobody is locked out
bsd; weak; sed -i "s/\"internal_plain\"/'insecure'/; s/\"tlsv1+\"/'tlsv1'/; s/{ \"\*\" }/{ '*' }/; s/\"conf.d/'conf.d/; s/lua\"\$/lua'/; s/component_secret = \"secret\"/component_secret = 'secret'/" $C; sed -i "s/\"/'/g" $D/conf.d/guest.cfg.lua
svc prosody; chown root:root /var/db/prosody; chmod 777 /var/db/prosody; app_cycle $C $D/conf.d/guest.cfg.lua
eq "single quotes: logins, TLS, console" "1 1 0 1" "$(act '^authentication = "internal_hashed"') $(act 'protocol = "tlsv1_2\+"') $(act '^console_interfaces') $(grep -c 'authentication = "internal_hashed"' $D/conf.d/guest.cfg.lua)"
eq "single quotes: reported" "1 1" "$(has 'component_secret is weak') $(has 'let everybody in with any password')"
eq "the server can still write its data" "750 prosody:root" "$(mode /var/db/prosody)"
bsd; weak; rm $D/certs/* /etc/prosody/certs/* 2>/dev/null; sed -i '/ssl = { key/d' $C; svc prosody; app_cycle $C $D/conf.d/guest.cfg.lua
eq "no certificate: links as they were, reported; the rest is done" "1 0 1 1" "$(act '^c2s_require_encryption = false') $(act '^s2s_require_encryption = true') $(has 'no certificate yet') $(act '^authentication = "internal_hashed"')"
# a key another service reads because everybody may, and one nobody else has
bsd; weak; svc prosody; mkdir -p /usr/local/etc/mosquitto; echo "keyfile $D/certs/chat.key" >/usr/local/etc/mosquitto/mosquitto.conf; app_run --apply
eq "a key another service needs stays readable, reported" "644 root:root 1" "$(mode $D/certs/chat.key) $(has 'mosquitto.conf uses it too')"; rm -r /usr/local/etc/mosquitto
apps_end
