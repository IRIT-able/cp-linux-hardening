#!/usr/bin/env bash
# The editor for files with blocks (_app_awk_tree in lib/readme-set.sh) and what lib/apps-edit.sh got for README_SETTINGS: "all", "add",
# keys without a value. Offline, sample text only. Runs with the awk of the machine; AWK_BIN=original-awk (FreeBSD's), mawk or
# gawk chooses another one, and every one of the three that is installed is tried when AWK_BIN is not set.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
if [[ -z ${AWK_BIN:-} ]]; then
  rc=0; n=0; for a in mawk gawk original-awk; do command -v $a >/dev/null || { echo "$a is not installed: not tried"; continue; }; n=$((n+1)); AWK_BIN=$a bash "$0" || rc=1; done
  if (( ! n )); then AWK_BIN=awk bash "$0" || rc=1; fi
  exit $rc
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
awk() { command "$AWK_BIN" "$@"; }
. "$REPO/lib/apps-edit.sh"; . "$REPO/lib/readme-set.sh"
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL (%s) %s:\n--- want\n%s\n--- got\n%s\n' "$AWK_BIN" "$1" "$2" "$3"; fi; }
f() { cat >"$T/f"; }
g() { _app_x "$1" get "$T/f" "$2" 2>&1 || echo "rc$?"; }                 # shape key
# s NAME SHAPE OP KEY VALUE "diff": what the edit changes; doing it once more changes nothing
s() {
  local rc d; _app_x "$2" "$3" "$T/f" "$4" "$5" >"$T/n" 2>"$T/err"; rc=$?
  if (( rc )); then d="rc$rc"; else d=$(diff "$T/f" "$T/n" | grep '^[<>]'); [[ $3 == drop ]] || { _app_x "$2" "$3" "$T/n" "$4" "$5" | cmp -s - "$T/n" || d+=" NOT-STABLE"; }; fi
  eq "$1" "$6" "$d$(head -3 "$T/err")"
}

# ---------- nest: braces and semicolons ----------
f <<'E'
user www-data;
events { worker_connections 768; }   # inline
http {
	# keepalive_timeout 1;
	keepalive_timeout 65;
	log_format main '$remote_addr "$request" ${x}'
	                '{"a": 1}';
	server {
		listen 80 default_server;
		server_name a.example.org;
		location ~ \.php$ { deny all; }
		location / { try_files $uri =404; }
	}
	server {
		listen 8080;
		client_max_body_size 1m;
	}
}
E
eq "nest: values" "65 768 1m =404 =404" "$(g nest http/keepalive_timeout) $(g nest events/worker_connections) $(g nest http/server/client_max_body_size) $(g nest 'http/server[1]/location "/"/try_files $uri') $(g nest 'http/server/location </>/try_files $uri')"
s "nest: a value" nest set http/keepalive_timeout 30 $'< \tkeepalive_timeout 65;\n> \tkeepalive_timeout 30;'
s "nest: a value in a one-line block" nest set events/worker_connections 1024 $'< events { worker_connections 768; }   # inline\n> events { worker_connections 1024; }   # inline'
s "nest: a missing key in a one-line block" nest set events/multi_accept on $'< events { worker_connections 768; }   # inline\n> events { worker_connections 768; multi_accept on; }   # inline'
s "nest: a missing key" nest set http/server_tokens off $'> \tserver_tokens off;'
s "nest: at the top" nest set worker_processes 2 $'> worker_processes 2;'
s "nest: two servers, a key both could have" nest set http/server/listen 443 rc4
s "nest: missing in two servers" nest set http/server/autoindex off rc4
s "nest: the second server" nest set 'http/server[2]/listen' '127.0.0.1:8080' $'< \t\tlisten 8080;\n> \t\tlisten 127.0.0.1:8080;'
s "nest: missing in the first server" nest set 'http/server[1]/autoindex' off $'> \t\tautoindex off;'
s "nest: + one more line" nest add 'http/server[2]/listen' '[::]:8080' $'> \t\tlisten [::]:8080;'
s "nest: - a key" nest drop http/keepalive_timeout '' $'< \tkeepalive_timeout 65;\n> # disabled by cp scripts: \tkeepalive_timeout 65;'
s "nest: - in a one-line block" nest drop events/worker_connections '' $'< events { worker_connections 768; }   # inline\n> events {  }   # inline'
s "nest: a missing block" nest set stream/preread_timeout 30s $'> stream {\n> \tpreread_timeout 30s;\n> }'
s "nest: a block is not replaced by a word" nest set http off rc3
f <<'E'
/* the options
   { of the server */
options {
	directory "/var/cache/bind";
	recursion yes; // for all
	allow-query { any; };
	allow-transfer {
		192.0.2.1;
		any;   // open
	};
	listen-on-v6 { any; };
};
zone "example.org" { type master; file "/etc/bind/db.example.org"; };
zone "example.net" {
	type master;
};
E
eq "nest: BIND values" 'yes|{ any; }|{ 192.0.2.1; any; }|master|/var/cache/bind' "$(g nest options/recursion)|$(g nest options/allow-query)|$(g nest options/allow-transfer)|$(g nest 'zone "example.org"/type')|$(g nest options/directory)"
s "nest: the list is the same with other blanks" nest set options/allow-query '{any;}' ''
s "nest: a list" nest set options/allow-query '{ 192.0.2.0/24; localhost; }' $'< \tallow-query { any; };\n> \tallow-query { 192.0.2.0/24; localhost; };'
s "nest: quotes stay" nest set options/directory /srv/bind $'< \tdirectory "/var/cache/bind";\n> \tdirectory "/srv/bind";'
s "nest: + in a list" nest add options/allow-transfer 192.0.2.7 $'> \t\t192.0.2.7;'
s "nest: + what is there" nest add options/allow-transfer 192.0.2.1 ''
s "nest: - from a list" nest drop options/allow-transfer '^any$' $'< \t\tany;   // open\n> # disabled by cp scripts: \t\tany;   // open'
s "nest: + in a list on one line" nest add options/allow-query 127.0.0.1 $'< \tallow-query { any; };\n> \tallow-query { any; 127.0.0.1; };'
s "nest: a zone" nest set 'zone example.net/allow-transfer' '{ none; }' $'> \tallow-transfer { none; };'
s "nest: a missing block ends as the others do" nest set 'logging/channel "x"/severity' info $'> logging {\n> \tchannel "x" {\n> \t\tseverity info;\n> \t};\n> };'
s "nest: - a whole zone" nest drop 'zone "example.net"' '' $'< zone "example.net" {\n< \ttype master;\n< };\n> # disabled by cp scripts: zone "example.net" {\n> # disabled by cp scripts: \ttype master;\n> # disabled by cp scripts: };'
f <<<'options { directory "/x"; '
s "nest: a brace is missing" nest set options/recursion no rc3
f <<'E'
version = "1.0";
server:
{
  name = "Demo"; port = 5000;
  limits = { clients = 10; };
};
E
s "nest: name = value;" nest set server/limits/clients 5 $'<   limits = { clients = 10; };\n>   limits = { clients = 5; };'
s "nest: a new name = value;" nest set server/limits/rate 7 $'<   limits = { clients = 10; };\n>   limits = { clients = 10; rate = 7; };'
f <<'E'
default-lease-time 600;
subnet 192.0.2.0 netmask 255.255.255.0 {
  range 192.0.2.10 192.0.2.20;
  option routers 192.0.2.1;
}
E
s "nest: dhcpd" nest set 'subnet 192.0.2.0/range' '192.0.2.10 192.0.2.99' $'<   range 192.0.2.10 192.0.2.20;\n>   range 192.0.2.10 192.0.2.99;'
s "nest: an option of two words" nest set 'subnet 192.0.2.0/option routers' 192.0.2.254 $'<   option routers 192.0.2.1;\n>   option routers 192.0.2.254;'

# ---------- brace: one setting a line ----------
f <<'E'
# it's the login
login_greeting = Let's go
service imap-login {
  inet_listener imap {
    #port = 143
  }
  inet_listener imaps { 
    port = 993
  }
  process_limit = 100   # many
}
userdb {
  driver = passwd
  args = home=/var/mail/%{user} x={y}
}
E
eq "brace: values" "993 100 home=/var/mail/%{user} x={y}" "$(g brace 'service imap-login/inet_listener imaps/port') $(g brace 'service imap-login/process_limit') $(g brace userdb/args)"
s "brace: a value, its comment stays" brace set 'service imap-login/process_limit' 40 $'<   process_limit = 100   # many\n>   process_limit = 40   # many'
s "brace: a new key in an empty block" brace set 'service imap-login/inet_listener imap/port' 0 $'>     port = 0'
s "brace: a new block" brace set 'protocol imap/mail_max_userip_connections' 10 $'> protocol imap {\n>   mail_max_userip_connections = 10\n> }'
s "brace: at the top" brace set ssl required $'> ssl = required'
printf 'log_path = \ninfo_log_path =\nssl = no\n' >"$T/f"
eq "brace: a key with an empty value" "|||no" "$(g brace log_path)|$(g brace info_log_path)||$(g brace ssl)"
s "brace: an empty value gets one" brace set log_path /var/log/x $'< log_path = \n> log_path = /var/log/x '
s "brace: ... without a blank behind the sign" brace set info_log_path /var/log/y $'< info_log_path =\n> info_log_path = /var/log/y'
f <<<$'#x = 1\n#log_path = syslog\nplugin {\n}'
s "brace: how it is written, from the comments" brace set log_path /var/log/x $'> log_path = /var/log/x'
f <<'E'
! Configuration File for keepalived's best { friend
vrrp_instance VI_1
{
    state MASTER
    advert_int 1
    authentication {
        auth_pass 1111
    }
}
"/var/log/x y.log" /var/log/z.log {
    rotate 4
    postrotate
        [ -f /x ] && { kill -HUP 1
    endscript
}
E
s "brace: name value" brace set 'vrrp_instance VI_1/advert_int' 3 $'<     advert_int 1\n>     advert_int 3'
s "brace: a script inside is no setting" brace set '"/var/log/x y.log"/rotate' 12 $'<     rotate 4\n>     rotate 12'
s "brace: a key without a value" brace set '"/var/log/x y.log"/compress' '' $'>     compress'

# ---------- sect: a header line and what follows ----------
f <<'E'
# top
global
    maxconn 4000   # all
    user haproxy

defaults
    mode http
    option httplog
    timeout connect 5s
    timeout client  50s

# the web
frontend www
    bind *:80
    bind *:8080
    default_backend app

backend app
    server s1 192.0.2.10:80 check
    server s2 192.0.2.11:80 check
E
eq "sect: values" "4000 50s s1" "$(g sect global/maxconn) $(g sect 'defaults/timeout client') $(g sect 'backend app/server s1' | sed 's/.*/s1/')"
s "sect: HAProxy" sect set global/maxconn 400 $'<     maxconn 4000   # all\n>     maxconn 400   # all'
s "sect: a key of two words" sect set 'defaults/timeout client' 30s $'<     timeout client  50s\n>     timeout client  30s'
s "sect: a missing key" sect set 'defaults/timeout server' 30s $'>     timeout server 30s'
s "sect: a missing key without a value" sect set 'defaults/option dontlognull' '' $'>     option dontlognull'
s "sect: a present key without a value" sect set 'defaults/option httplog' '' ''
s "sect: one of two bind lines cannot be guessed" sect set 'frontend www/bind' 127.0.0.1:80 rc4
s "sect: + bind" sect add 'frontend www/bind' 127.0.0.1:81 $'>     bind 127.0.0.1:81'
s "sect: - one bind" sect drop 'frontend www/bind' '^\*:8080$' $'<     bind *:8080\n> # disabled by cp scripts:     bind *:8080'
s "sect: no such frontend" sect set 'frontend api/maxconn' 1 rc5
s "sect: a key without its section" sect set maxconn 400 rc5
s "sect: one server" sect set 'backend app/server s2' '192.0.2.12:80 check' $'<     server s2 192.0.2.11:80 check\n>     server s2 192.0.2.12:80 check'
f <<'E'
Port 22
#MaxAuthTries 6
PermitRootLogin yes
PermitRootLogin no

# only here
Match User bob
    X11Forwarding yes
E
s "sect: sshd, above the Match blocks" sect set MaxAuthTries 3 $'> MaxAuthTries 3'
eq "sect: sshd, the new line is no part of the Match block" 5 "$(_app_x sect set "$T/f" MaxAuthTries 3 | grep -n '^MaxAuthTries' | cut -d: -f1)"
APP_FIRST=1 s "sect: sshd, the first line counts" sect set PermitRootLogin no $'< PermitRootLogin yes\n> PermitRootLogin no'
s "sect: in a Match block" sect set 'Match User bob/X11Forwarding' no $'<     X11Forwarding yes\n>     X11Forwarding no'
f <<<$'# c\nMatch all\n  Banner none'
eq "sect: sshd with nothing above the first Match" $'MaxAuthTries 3\n# c\nMatch all\n  Banner none' "$(_app_x sect set "$T/f" MaxAuthTries 3)"
f <<'E'
server:
	verbosity: 1
	interface: 127.0.0.1
	interface: ::1
	access-control: 192.0.2.0/24 allow

remote-control:
	control-enable: yes
E
s "sect: unbound" sect set server/verbosity 2 $'< \tverbosity: 1\n> \tverbosity: 2'
s "sect: unbound, a missing key" sect set server/num-threads 2 $'> \tnum-threads: 2'
s "sect: unbound, + one more" sect add server/interface 192.0.2.1 $'> \tinterface: 192.0.2.1'
s "sect: unbound, a missing block" sect set nsd/verbosity 2 $'> nsd:\n> \tverbosity: 2'

# ---------- tag: <Section> ----------
f <<'E'
Timeout 300
Listen 80
Listen 443
<IfModule mpm_prefork_module>
	MaxRequestWorkers 150
</IfModule>
<Directory /var/www/>
	Options Indexes \
	  FollowSymLinks
	Require all granted
</Directory>
<Directory /srv/>
</Directory>
CustomLog "|/usr/bin/x #1" combined
E
eq "tag: values" "300 150 Indexes FollowSymLinks" "$(g tag Timeout) $(g tag MaxRequestWorkers) $(g tag '<Directory /var/www/>/Options')"
s "tag: at the top" tag set Timeout 60 $'< Timeout 300\n> Timeout 60'
s "tag: IfModule is looked through" tag set MaxRequestWorkers 40 $'< \tMaxRequestWorkers 150\n> \tMaxRequestWorkers 40'
s "tag: a value over two lines" tag set 'Directory "/var/www/"/Options' -Indexes $'< \tOptions Indexes \\\n< \t  FollowSymLinks\n> \tOptions -Indexes'
s "tag: in an empty block" tag set '<Directory /srv/>/AllowOverride' None $'> \tAllowOverride None'
s "tag: a new key at the top" tag set ServerTokens Prod $'> ServerTokens Prod'
s "tag: which Listen?" tag set Listen 8443 rc4
s "tag: - Listen" tag drop Listen '^80$' $'< Listen 80\n> # disabled by cp scripts: Listen 80'
s "tag: no such block" tag set 'Location </x>/Require' 'all denied' rc5
s "tag: a missing section is not invented" tag set '<Location /x>/Require' 'all denied' rc5

# ---------- lua ----------
f <<'E'
-- Prosody
admins = { }
modules_enabled = {
	"roster"; -- the "list" of friends
	"saslauth";
	--"mam";
}
--[[ a = 1
]]
c2s_require_encryption = false
limits = {
  c2s = {
    rate = "10kb/s";
  };
}
VirtualHost "example.org"
	enabled = true

Component "muc.example.org" "muc"
E
eq "lua: values" "{ \"roster\"; \"saslauth\"; } false 10kb/s true" "$(g lua modules_enabled) $(g lua c2s_require_encryption) $(g lua limits/c2s/rate) $(g lua 'VirtualHost "example.org"/enabled')"
s "lua: a word for yes" lua set c2s_require_encryption yes $'< c2s_require_encryption = false\n> c2s_require_encryption = true'
s "lua: a new text gets quotes, above the hosts" lua set authentication internal_hashed $'> authentication = "internal_hashed"'
eq "lua: ... above the first host" 0 "$(_app_x lua set "$T/f" authentication internal_hashed | sed '1,/VirtualHost/d' | grep -c authentication)"
s "lua: in a table" lua set limits/c2s/rate 3kb/s $'<     rate = "10kb/s";\n>     rate = "3kb/s";'
s "lua: a new table" lua set limits/s2sin/rate 3kb/s $'>   s2sin = {\n>   \trate = "3kb/s";\n>   };'
s "lua: + in a list" lua add modules_enabled limits $'> \t"limits";'
s "lua: - from a list" lua drop modules_enabled '^saslauth$' $'< \t"saslauth";\n> \t-- disabled by cp scripts: "saslauth";'
s "lua: of one host" lua set 'VirtualHost "example.org"/c2s_require_encryption' true $'> \tc2s_require_encryption = true'
s "lua: a list" lua set admins '{ "root@example.org" }' $'< admins = { }\n> admins = { "root@example.org" }'

# ---------- words: key value, the key may be several words ----------
f <<'E'
! chrony
pool ntp.example.org iburst
pool ntp2.example.org iburst
maxupdateskew 100.0
disable monitor   # quiet
E
s "words: a value" words set maxupdateskew 5 $'< maxupdateskew 100.0\n> maxupdateskew 5'
s "words: a key alone" words set rtcsync '' $'> rtcsync'
s "words: two words" words set 'disable monitor' '' ''
s "words: which pool?" words set pool x rc4
f <<<$'a 1\r\nb 2\r'
eq "words: Windows line ends stay" $'a 1\r\nb 3\r\nc 4\r' "$(_app_x words set "$T/f" b 3 >"$T/g"; _app_x words set "$T/g" c 4)"

# ---------- what the older editors got ----------
f <<'E'
server=192.0.2.1
server=192.0.2.2
cache-size = 150
bind-interfaces
E
eq "eq: all" $'192.0.2.1\n192.0.2.2' "$(_app_x eq all "$T/f" server)"
s "eq: +" eq add server 192.0.2.3 $'> server=192.0.2.3'
s "eq: + what is there" eq add server 192.0.2.1 ''
s "eq: + the first one" eq add address /x/192.0.2.9 $'> address=/x/192.0.2.9'
APP_FLAG=1 s "eq: a key alone" eq set no-resolv '' $'> no-resolv'
f <<<$'a: "x"\nb:\n  - "1"'
eq "yaml: with its quotes" '"x"' "$(_app_x yaml all "$T/f" a)"
echo "readme-set-edit ($AWK_BIN): $pass passed, $fail failed"; (( fail == 0 ))
