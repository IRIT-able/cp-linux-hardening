#!/usr/bin/env bash
# lib/apps/chat-voice.sh, ejabberd with the real program: weak settings repaired, accounts stay and can log in (their passwords
# become hashes), the web API answers strangers no more; the package's own file needs little; what the README wants is kept.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need ejabberdctl ejabberd curl
export APP_WAIT=60
Y=/etc/ejabberd/ejabberd.yml; cp $Y "$HW/stock"; cp /etc/default/ejabberd "$HW/default"; mkdir -p /run/ejabberd; chown ejabberd /run/ejabberd
listens() { ss -H -lnt | grep -c ":$1 "; }
clean() { ejabberdctl stop >/dev/null 2>&1; ejabberdctl stopped >/dev/null 2>&1; pkill -x beam.smp; pkill -x epmd; sleep 0.5; return 0; }
# The real server for the service stand-in: stop the old one, start, wait until it is up.
HOOK='ejabberdctl stop; ejabberdctl stopped; pkill -x beam.smp; sleep 0.5; setsid ejabberdctl --config CONF foreground >/tmp/ej.out 2>&1 & for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do sleep 1; ejabberdctl status >/dev/null 2>&1 && break; done; pgrep -x beam.smp | head -1 >$PIDFILE; ejabberdctl status'
weak() { # file: written from scratch, in the block style of the documentation
  cat >"$1" <<'E'
# site settings
loglevel: none
hosts:
  - localhost
certfiles:
  - "/etc/ejabberd/ejabberd.pem"
define_macro:
  'TLS_OPTIONS':
    - "no_sslv3"
    - "cipher_server_preference"
  'TLS_CIPHERS': "ALL:eNULL"
c2s_ciphers: 'TLS_CIPHERS'
c2s_protocol_options: 'TLS_OPTIONS'
auth_method:
  - internal
  - anonymous
auth_password_format: plain
s2s_use_starttls: false
trusted_proxies: all
listen:
  -
    port: 5222
    ip: "0.0.0.0"
    module: ejabberd_c2s
    access: c2s
    starttls: false   # old program
  -
    port: 5280
    ip: "::"
    module: ejabberd_http
    request_handlers:
      /api: mod_http_api
      /admin: ejabberd_web_admin
      /files: mod_http_fileserver
  -
    port: 3478
    ip: "::"
    transport: udp
    module: ejabberd_stun
    use_turn: true
    auth_type: anonymous
    turn_ipv4_address: "192.0.2.3"
acl:
  admin:
    user:
      - anna@localhost
  local:
    user_regexp: ""
  loopback:
    ip:
      - 0.0.0.0/0
access_rules:
  local:
    allow: local
  c2s:
    allow: all
  configure:
    - allow: all
  announce:
    allow: all
  muc_create:
    allow: all
  trusted_network:
    allow: loopback
api_permissions:
  "console commands":
    from:
      - ejabberd_ctl
    who: all
    what: "*"
  "open door":
    who: all
    what:
      - "*"
modules:
  mod_adhoc: {}
  mod_admin_extra: {}
  mod_announce:
    access: announce
  mod_configure: {}
  mod_disco: {}
  mod_http_api: {}
  mod_http_fileserver:
    docroot: /etc
  mod_muc:
    access_admin: all
    access_create: muc_create
  mod_register:
    ip_access: all
  mod_roster: {}
E
}
api() { curl "$@" -s -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "http://$(hostname -i | awk '{print $1}'):5280/api/connected_users_number"; }
for sys in linux freebsd; do
  apps_env $sys chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)'
  C=$Y D=/etc/default/ejabberd; [[ $sys == freebsd ]] && { C=/usr/local/etc/ejabberd/ejabberd.yml D=/usr/local/etc/ejabberd/ejabberdctl.cfg; }
  clean; mkdir -p "${C%/*}"; weak $C; chmod 644 $C; chown ejabberd:ejabberd $C; [[ $sys == freebsd ]] && printf '#INET_DIST_INTERFACE=127.0.0.1\nEJABBERD_PID_PATH=/run/ejabberd/x.pid\n' >$D
  svc ejabberd
  if [[ $sys == linux ]]; then svc_hook ejabberd "${HOOK//CONF/$C}"; "$FAKE/svc-do" restart ejabberd
    eq "the weak server runs" "1 1" "$(listens 5222) $(listens 5280)"
    ejabberdctl register anna localhost 'j4-Truhe-Wolke-88' >/dev/null 2>&1; eq "the open API answers strangers" 200 "$(api)"
  fi
  app_cycle $C $D
  l=$(APP_OS=linux; . "$REPO/lib/apps-edit.sh"; g() { _app_x yaml get "$C" "$1" 2>/dev/null; }
      for k in access_rules/configure/0/allow access_rules/announce/allow access_rules/muc_create/allow access_rules/c2s/allow modules/mod_muc/access_admin modules/mod_register/ip_access auth_method auth_password_format \
        listen/0/starttls listen/0/starttls_required s2s_use_starttls loglevel "api_permissions/open door/who" "api_permissions/console commands/who" acl/loopback/ip trusted_proxies listen/2/auth_type define_macro/TLS_OPTIONS define_macro/TLS_CIPHERS c2s_protocol_options; do printf '%s=%s\n' "${k##*/}" "$(g "$k")"; done)
  eq "administration for administrators" "allow=admin allow=admin allow=local allow=all access_admin=configure" "$(head -5 <<<"$l" | paste -sd' ')"
  eq "no accounts from strangers, no guests, hashes" "ip_access=trusted_network auth_method=[internal] auth_password_format=scram" "$(sed -n 6,8p <<<"$l" | paste -sd' ')"
  eq "encryption, log" "starttls=true starttls_required=true s2s_use_starttls=optional loglevel=info" "$(sed -n 9,12p <<<"$l" | paste -sd' ')"
  eq "the API is not for everybody, ejabberdctl works" 'who=[{acl: admin}, {ip: 127.0.0.1/8}] who=all ip=[127.0.0.0/8, "::1/128"]' "$(sed -n 13,15p <<<"$l" | paste -sd' ')"
  eq "no relay for strangers, nobody claims an address" 'trusted_proxies=["127.0.0.1", "::1"] auth_type=user' "$(sed -n 16,17p <<<"$l" | paste -sd' ')"
  eq "TLS" "TLS_OPTIONS=[no_tlsv1, no_tlsv1_1, no_sslv3, cipher_server_preference]|TLS_CIPHERS=HIGH:!aNULL:!eNULL:!3DES:!RC4:!MD5|c2s_protocol_options=TLS_OPTIONS" "$(sed -n 18,20p <<<"$l" | paste -sd'|')"
  eq "the Erlang port only on this machine" 127.0.0.1 "$(app_v INET_DIST_INTERFACE $D | tr -d '"')"
  eq "private" "640 ejabberd" "$(mode $C | cut -d: -f1)"
  eq "reported: the page without encryption" 1 "$(has 'administration page on port 5280 takes passwords unencrypted')"
  eq "administrators named" 1 "$(has 'administrators: anna@localhost - compare')"
  eq "reported: /etc over HTTP" 1 "$(has 'gives out the files below /etc')"
  if [[ $sys == linux ]]; then
    eq "listens as before" "1 1" "$(listens 5222) $(listens 5280)"
    eq "the account stays, with its password" "0 0" "$(ejabberdctl check_account anna localhost >/dev/null 2>&1; echo $?) $(ejabberdctl check_password anna localhost 'j4-Truhe-Wolke-88' >/dev/null 2>&1; echo $?)"
    eq "the API refuses strangers, also with a claimed address, not the administrator" "403 403 200" "$(api | sed 's/401/403/') $(api -H 'X-Forwarded-For: 127.0.0.1' | sed 's/401/403/') $(api -u anna@localhost:j4-Truhe-Wolke-88)"
    eq "the relay is there" 1 "$(ss -H -lnu | grep -c ':3478 ')"
    eq "no Erlang port for the network" 0 "$(ss -H -lntp | grep beam | awk '{print $4}' | grep -cE '^(0\.0\.0\.0|\*|\[::\]):[345][0-9]{4}$')"
  fi
done

# the package's own file, and a README that wants registration and guests
clean; apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)'; cp "$HW/stock" $Y; chown ejabberd:ejabberd $Y; chmod 600 $Y; cp "$HW/default" /etc/default/ejabberd; svc ejabberd; svc_hook ejabberd "${HOOK//CONF/$Y}"; "$FAKE/svc-do" restart ejabberd
app_run --apply; eq "stock file untouched" "" "$(diff "$HW/stock" $Y)"; eq "stock server runs with the Erlang port closed" "1 1" "$(listens 5222) $(grep -c '^INET_DIST_INTERFACE=.*127.0.0.1' /etc/default/ejabberd)"
# broken settings behind a running server: a restart would end it for good
sed -i 's/^loglevel: info/loglevel: debug/; s/^modules:/shaper_x: [1\nmodules:/' $Y; cp $Y "$HW/broken"; app_run --apply
eq "broken settings: said so, untouched, the server goes on" "1 0 1" "$(has 'already fails with the settings as they are') $(cmp -s $Y "$HW/broken"; echo $?) $(listens 5222)"; clean
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)' 'EJABBERD_REGISTRATION="yes"' 'EJABBERD_ANONYMOUS="yes"'; weak $Y; svc ejabberd; app_run --apply
eq "README: registration and guests stay" "1 1" "$(grep -c '^    ip_access: all' $Y) $(grep -c '^  - anonymous' $Y)"
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(jabber)'; sed '/^  - internal/d' <(weak /dev/stdout) >$Y; svc ejabberd; app_run --apply
eq "guests as the only login: reported, not changed" "1 1" "$(has 'anybody may log in without a password') $(grep -c '^  - anonymous' $Y)"
# FreeBSD without ejabberdctl.cfg (the port only brings a sample)
apps_env freebsd chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)'; C=/usr/local/etc/ejabberd/ejabberd.yml; D=${C%/*}/ejabberdctl.cfg; rm -f $D; svc ejabberd; app_cycle $C $D
eq "FreeBSD: ejabberdctl.cfg made for the Erlang port" "127.0.0.1 644" "$(app_v INET_DIST_INTERFACE $D | tr -d '"') $(mode $D | cut -d' ' -f1)"
clean; cp "$HW/stock" $Y; chown ejabberd:ejabberd $Y
# the account taken out of the unit: the package's own comes back
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)'; svc ejabberd; D=/etc/systemd/system/ejabberd.service.d; mkdir -p $D; printf '[Service]\nUser=\nGroup=\n' >$D/a.conf
app_cycle $Y $D/a.conf; eq "ejabberd: the unit's empty User= is gone" "0 1" "$(cat $D/*.conf | grep -cE '^(User|Group)=$') $(cat /lib/systemd/system/ejabberd.service $D/*.conf | grep -c '^User=ejabberd$')"; rm -rf $D
# inline maps, settings of one host, a listener for this machine only
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)'; svc ejabberd; cat >$Y <<'E'
hosts: [localhost, chat.example.org]
certfiles: [
  "/etc/ejabberd/ejabberd.pem"]   # over two lines
auth_method: [internal, anonymous]
listen:
  - {port: 5222, ip: "::", module: ejabberd_c2s, access: c2s}
  - port: 5224
    ip: "127.0.0.1"
    module: ejabberd_c2s
acl: {admin: {user: ["anna@localhost"]}, loopback: {ip: ["127.0.0.0/8"]}}
access_rules:
  configure: {allow: all}
  announce: {allow: admin}
  c2s: {allow: all}
  trusted_network: {allow: loopback}
api_permissions: {"open door": {who: all, what: "*"}, "mine": {who: {acl: admin}, what: "*"}}
modules:
  mod_fail2ban: {c2s_max_auth_failures: 5000}
  mod_register: {ip_access: all, access: all}
host_config:
  chat.example.org:
    modules:
      mod_register:
        access: all
E
app_cycle $Y
eq "a rule as an inline map corrected, the others stay" "1 1 1" "$(grep -c '^  configure: {allow: admin}$' $Y) $(grep -c '^  c2s: {allow: all}$' $Y) $(grep -c '^  announce: {allow: admin}$' $Y)"
eq "guests off once" 1 "$(grep -c '^auth_method: \[internal\]$' $Y)"
eq "registration for one host closed" 1 "$(sed -n '/^host_config/,$p' $Y | grep -c 'ip_access: trusted_network')"
eq "what cannot be written is said" "1 0 1 1 1" "$(has 'api_permissions/open door/who should be') $(has 'api_permissions/mine') $(has 'modules/mod_register/ip_access should be') $(has 'listen/0/starttls_required should be') $(has 'mod_fail2ban/c2s_max_auth_failures should be')"
eq "the listener of this machine is left alone" 0 "$(sed -n '/port: 5224/,/^acl/p' $Y | grep -c starttls)"
eq "the administrator named once" 1 "$(has 'administrators: anna@localhost - compare')"
# registration as the README wants it, by the package's own rule
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)' 'EJABBERD_REGISTRATION="yes"'; svc ejabberd; sed '/^  trusted_network:/,/allow/s/allow: loopback/allow: all/' "$HW/stock" >$Y; cp $Y "$HW/open"; app_run --apply
eq "README: registration by trusted_network stays" "" "$(diff "$HW/open" $Y)"
# a certificate that is not there: clients that had to encrypt could not log in
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ejabberd)'; weak /dev/stdout | sed 's,ejabberd[.]pem,gone.pem,' >$Y; svc ejabberd; app_run --apply
eq "no certificate: encryption reported, not demanded" "1 0 1" "$(has 'names no certificate that is there') $(grep -c 'starttls_required' $Y) $(grep -c 'starttls: false' $Y)"
apps_end
