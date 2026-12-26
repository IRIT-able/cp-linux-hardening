#!/usr/bin/env bash
# lib/apps/media-games.sh - media, download, game and print servers: Transmission, Icecast, Jellyfin, Deluge (daemon and
# web page), Minetest/Luanti, LPRng, p910nd and FreeBSD's own lpd. docs/apps-hardeners.md explains the helpers.
#
# Changed: logins that were switched off, shipped admin passwords, administrator rights for every new player, everyone
# allowed to control the print server, programs from no package started by the settings, metrics pages, logging that is
# off, root as the account, weak ciphers, settings with passwords readable by others.
# Reported: everything that could cut off a client the README wants (weak passwords others use, open networks). The
# options below carry the README's values. NAME_FIX="no" (TRANSMISSION_DAEMON_FIX, ICECAST2_FIX ...) only reports.

app_opt TRANSMISSION_AUTH "yes"        # "no": the README wants the web page without a login
app_opt TRANSMISSION_PASSWORD ""       # the web login's password; "new": a random one when it is empty or well known
app_opt_list TRANSMISSION_ALLOW        # addresses that may use the web page: 192.0.2.* (127.0.0.1 is always added)
app_opt TRANSMISSION_SCRIPT ""         # script the README wants run for finished downloads (kept)
app_opt ICECAST_ADMIN_PASSWORD ""      # "": a random one, but only in place of the shipped "hackme"; "new": in place of any weak one
app_opt ICECAST_SOURCE_PASSWORD ""     # for the programs that send a stream: a password, "new", or "" = only report
app_opt ICECAST_RELAY_PASSWORD ""      # the same for relay servers
app_opt ICECAST_SCRIPTS "no"           # "yes": keep on-connect/on-disconnect programs that are in no package
app_opt DELUGE_EXECUTE "no"            # "yes": keep the Execute plugin although its commands are in no package
app_opt DELUGE_WEB_PASSWORD ""         # password of the Deluge web page; "new": a random one when it is well known
app_opt MINETEST_REQUIRE_PASSWORD "no" # "yes": players without a password cannot join (also those who play already)
app_opt_list LPRNG_ALLOW               # networks that may print: 192.0.2.0/24 (this machine is always added)
app_opt_list P910ND_ALLOW              # the same for p910nd (Linux, through /etc/hosts.allow)
app_opt_list LPD_ALLOW                 # hosts that may print on FreeBSD's lpd, in place of "+" in /etc/hosts.lpd

app_register transmission-daemon "Transmission daemon" have="transmission-daemon" unit="transmission-daemon" rc="transmission" names="transmission"
app_register icecast2 "Icecast" have="icecast2 icecast" unit="icecast2 icecast" rc="icecast" names="icecast"
app_register jellyfin "Jellyfin" have="jellyfin /usr/lib/jellyfin/bin/jellyfin /usr/local/jellyfin/jellyfin" unit="jellyfin" rc="jellyfin" names="jellyfin-server"
app_register deluged "Deluge daemon" have="deluged" unit="deluged" rc="deluged" names="deluge deluge-cli"
app_register deluge-web "Deluge web page" have="deluge-web" unit="deluge-web" rc="deluge_web" names="deluged deluge deluge-cli deluge_web"
app_register minetest-server "Minetest/Luanti server" have="minetestserver luantiserver /usr/lib/minetest/minetestserver /usr/games/minetestserver" unit="minetest-server minetest-server@*" rc="minetest luanti" names="minetest luanti luanti-server minetestserver"
app_register lprng "LPRng print server" have="/etc/lprng/lpd.perms /usr/local/etc/lpd.perms" unit="lprng" rc="lprng" names="lpd"
app_register p910nd "p910nd print server" have="p910nd" unit="p910nd" rc="p910nd"
app_register lpd "lpd print server" have="/usr/sbin/lpd" rc="lpd" os=freebsd

# ---------- shared ----------
media_games_foreign() { # path of a program -> true when it is there and comes from no package, or others can change it
  local m; [[ -e $1 ]] || return 1
  m=$(stat -Lc %a "$1" 2>/dev/null || stat -Lf %Lp "$1" 2>/dev/null); [[ -n $m ]] && (( 8#${m: -3} & 8#002 )) && return 0
  is_pkg_file "$1" && return 1
  # A FreeBSD base installed from sets is in no package list.
  [[ $APP_OS == freebsd && $1 =~ ^/(usr/)?(bin|sbin|libexec)/ ]] && return 1
  return 0
}
media_games_account() { # account, its folders -> acct of the caller: who the service runs as; ACCOUNT again when somebody made it root
  local v=""; acct=$1; [[ -n $APP_UNIT ]] || return 0
  if [[ $APP_OS == freebsd ]]; then v=$(_app_rc_get "${APP_UNIT//-/_}_user"); else v=$(_app_prop_get "$APP_UNIT" "[Service]User"); fi
  if [[ $v == @(root|0) ]]; then app_user "$1" "it needs no root rights" own="$2"
  elif [[ -n $v ]]; then id "$v" >/dev/null 2>&1 && acct=$v   # an account of the administrator's own choice stays
  elif [[ $APP_OS == linux && -n $(_app_unit_main "$APP_UNIT") ]]; then report "$APP_TITLE: $APP_UNIT.service names no account, so it runs as root - add User=$1 and give that account its files"; fi
}
media_games_regex() { printf '^%s$' "$(printf '%s' "${1,,}" | sed 's/[][\\.*^$+?(){}|\/]/\\&/g')"; }   # this text and nothing else
media_games_json() { local v=${1//\\/\\\\}; printf '"%s"' "${v//\"/\\\"}"; }
media_games_xml() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }
media_games_plain() { sed 's/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&amp;/\&/g'; }
media_games_nocomment() { # xml file -> its text without comments, on one line
  awk '{ s = s $0 " " } END { while ((i = index(s, "<!--")) > 0) { r = substr(s, i); j = index(r, "-->"); if (!j) { s = substr(s, 1, i - 1); break }
    s = substr(s, 1, i - 1) substr(r, j + 3) } print s }' "$1"
}
media_games_elements() { # xml file, element -> the text of each one
  media_games_nocomment "$1" | awk -v t="$2" '{ s = $0; while ((i = index(s, "<" t ">")) > 0) { s = substr(s, i + length(t) + 2); j = index(s, "</" t ">"); if (!j) break
    v = substr(s, 1, j - 1); gsub(/^[ \t]+|[ \t]+$/, "", v); print v; s = substr(s, j) } }' | media_games_plain
}
media_games_parses() { # xml|json file... : readable for a real parser (when there is one)
  local kind=$1 py f; shift; py=$(command -v python3 || compgen -c python3. 2>/dev/null | grep -E '^python3\.[0-9]+$' | head -1); [[ -n $py ]] || return 0
  for f; do [[ -f $f ]] || continue; "$py" -I - "$kind" "$f" <<'PY' || { echo "$f cannot be read"; return 1; }; done
import json, sys
kind, name = sys.argv[1:]
try:
    if kind == "xml":
        import xml.etree.ElementTree as e
        e.parse(name)
    else:                       # Deluge writes two objects behind each other
        text, d = open(name, encoding="utf-8").read().strip(), json.JSONDecoder()
        while text:
            text = text[d.raw_decode(text)[1]:].strip()
except Exception as x:
    print(x); sys.exit(1)
PY
}
# Transmission and Deluge write their settings again when they end, so a restart would bring the old ones back. This step
# runs when the new files are in place: keep them, stop the service, put them there again; the restart that follows starts it.
media_games_hold() { # file...
  local d f i=0; d=$(mktemp -d) || return 1
  for f; do i=$((i+1)); cp -p "$f" "$d/$i" || { rm -rf "$d"; return 1; }; done
  media_games_stop
  i=0; for f; do i=$((i+1)); cp -p "$d/$i" "$f" || { rm -rf "$d"; return 1; }; done
  rm -rf "$d"
}
media_games_stop() { # also when everything is put back: the old files must not be overwritten either
  local u; for u in "${APP_UNITS[@]}"; do
    if [[ $APP_OS == freebsd ]]; then service "$u" onestatus >/dev/null 2>&1 && service "$u" onestop; else systemctl stop "$u"; fi
  done; return 0
}
media_games_held() { # number of changes before, file... : asks for that step when there are changes to the files
  local n=$1; shift
  (( ${#_APP_OP[@]} > n )) && app_do "stopped while they are written, because it writes its settings itself when it ends" media_games_hold media_games_stop "$@"
  return 0
}

# ---------- Transmission ----------
# settings.json. 3.x and 4.0 write "rpc-port", 4.1 writes "rpc_port" and still reads the old names. $conf: the caller's.
transmission_daemon_get() { # 3.x writes "\/" for "/"
  local v; v=$(app_get json "$conf" "${1//-/_}") || v=$(app_get json "$conf" "$1") || return 1; printf '%s\n' "${v//\\\///}"; }
transmission_daemon_set() { # key value why options... : under each name the file has it, else in the file's own style
  local k=$1 x any=0; shift
  for x in "$k" "${k//-/_}"; do app_get json "$conf" "$x" >/dev/null && { any=1; app_set json "$conf" "$x" "$@"; }; done
  (( any )) && return 0
  grep -qE '"(rpc|peer|download|speed)_' "$conf" && k=${k//-/_}
  app_set json "$conf" "$k" "$@"
}
transmission_daemon_is() { # stored password, plain one: the same? Stored: "{" SHA-1 of password and salt, then the salt
  [[ $1 == \{* ]] || { [[ $1 == "$2" ]]; return; }
  local h=${1:1:40} s=${1:41} g; (( ${#1} > 41 )) || return 1
  g=$(printf '%s%s' "$2" "$s" | { if command -v sha1sum >/dev/null; then sha1sum; else sha1; fi; }); [[ ${g:0:40} == "$h" ]]
}
transmission_daemon_harden() {
  local conf dir acct=debian-transmission own="/var/lib/transmission-daemon /etc/transmission-daemon" n k v user pass on want f w list
  if [[ $APP_OS == freebsd ]]; then
    acct=transmission; dir=$(app_get sh /etc/rc.conf transmission_conf_dir) || dir=/usr/local/etc/transmission/home; own=$dir
  else dir=$(app_arg_get unit '-g|--config-dir') || dir=/etc/transmission-daemon; fi
  conf=$(app_file "$dir/settings.json" /etc/transmission-daemon/settings.json /var/lib/transmission-daemon/.config/transmission-daemon/settings.json) || {
    report "$APP_TITLE: no settings.json in $dir - it is written when the service has run once; start it, then run this again"; return; }

  media_games_account "$acct" "$own"
  if [[ $APP_OS == freebsd ]]; then w=(rc:transmission_flags); else w=(unit /etc/default/transmission-daemon:OPTIONS); fi
  for k in "${w[@]}"; do
    if [[ $TRANSMISSION_AUTH != [Nn][Oo] ]]; then app_arg_drop "$k" '-T|--no-auth' "it switches the login off, whatever the settings say"; fi
    app_arg_get "$k" '-v|--password' >/dev/null 2>&1 && report "$APP_TITLE: the password is on the command line ($k), where every user of this machine can see it - put it into $conf"
    v=$(app_arg_get "$k" '-a|--allowed' 2>/dev/null) && [[ $v == *'*.*.*.*'* ]] && info "$APP_TITLE: $k lets every address use the web page (--allowed)"
  done

  n=${#_APP_OP[@]}; app_together
  if [[ $(transmission_daemon_get rpc-enabled) != @(0|false) ]]; then
    on=no; [[ $(transmission_daemon_get rpc-authentication-required) == @(1|true) ]] && on=yes
    user=$(transmission_daemon_get rpc-username); pass=$(transmission_daemon_get rpc-password); transmission_daemon_is "$pass" "" && pass=""
    want=""
    if [[ $TRANSMISSION_AUTH == [Nn][Oo] ]]; then info "$APP_TITLE: no login asked for on the web page (TRANSMISSION_AUTH=no)"
    elif [[ $on == no && -z $pass && -z $TRANSMISSION_PASSWORD && $(transmission_daemon_get rpc-bind-address) == @(127.*|::1|localhost|/*) ]]; then
      report "$APP_TITLE: the web page has no login; only programs on this machine reach it. Set TRANSMISSION_PASSWORD to ask for one"
    else
      transmission_daemon_set rpc-authentication-required true "whoever reaches the web page could add and delete downloads" ok='~^(1|true)$'
      [[ -n $user ]] || { user=transmission; transmission_daemon_set rpc-username '"transmission"' "a login needs a name"; }
      if [[ -n $TRANSMISSION_PASSWORD && $TRANSMISSION_PASSWORD != new ]]; then
        transmission_daemon_is "$pass" "$TRANSMISSION_PASSWORD" || want=$TRANSMISSION_PASSWORD
      elif [[ -z $pass ]]; then want=$(app_password "transmission web page, user $user")
      else
        for v in transmission password admin changeme 123456 12345678 1234 test torrent "$user" debian-transmission; do
          transmission_daemon_is "$pass" "$v" || continue
          if [[ $TRANSMISSION_PASSWORD == new ]]; then want=$(app_password "transmission web page, user $user")
          else report "$APP_TITLE: the web login of '$user' has a well-known password - set TRANSMISSION_PASSWORD (\"new\" makes a random one) and tell the users"; fi
          break
        done
      fi
      [[ -n $want ]] && transmission_daemon_set rpc-password "$(media_games_json "$want")" "a login nobody can guess" secret
      # Not looked at while a login is asked for; it matters again when somebody switches the login off.
      transmission_daemon_set rpc-host-whitelist-enabled true "a web site in a user's browser cannot reach the page through a name of its own" ok='~^(1|true)$' unset=ok
    fi
    list=$(transmission_daemon_get rpc-whitelist)
    if (( ${#TRANSMISSION_ALLOW[@]} )); then
      v="127.0.0.1,::1"; for f in "${TRANSMISSION_ALLOW[@]}"; do v+=",$f"; done
      transmission_daemon_set rpc-whitelist "\"$v\"" "TRANSMISSION_ALLOW"
      transmission_daemon_set rpc-whitelist-enabled true "TRANSMISSION_ALLOW" ok='~^(1|true)$'
    elif [[ $(transmission_daemon_get rpc-whitelist-enabled) == @(0|false) || ,${list// /}, == *,@(\*|\*.\*.\*.\*),* ]]; then
      report "$APP_TITLE: the web page answers every address - set TRANSMISSION_ALLOW=(192.0.2.*) to the README's network"
    fi
  fi
  # Scripts: started as the service's account for each download, with names a stranger chose in the environment.
  for k in added done done-seeding; do
    [[ $(transmission_daemon_get "script-torrent-$k-enabled") == @(1|true) ]] || continue
    f=$(transmission_daemon_get "script-torrent-$k-filename"); [[ -n $f && $f == "$TRANSMISSION_SCRIPT" ]] && continue
    if media_games_foreign "$f"; then transmission_daemon_set "script-torrent-$k-enabled" false "it starts $f, which is in no package (TRANSMISSION_SCRIPT keeps it)"
    else info "$APP_TITLE: it starts '$f' for downloads (script-torrent-$k)"; fi
  done
  # umask: a number (18 is 022) up to 4.0, text with octal digits in 4.1
  v=$(transmission_daemon_get umask)
  if [[ $v == 0[0-7]* || $v == [0-7][0-7][0-7] ]]; then (( 8#$v & 2 )) || transmission_daemon_set umask "\"$(printf '%03o' $(( 8#$v | 2 )))\"" "everybody on this machine could change the downloads"
  elif [[ $v =~ ^[0-9]+$ ]]; then (( v & 2 )) || transmission_daemon_set umask "$(( v | 2 ))" "everybody on this machine could change the downloads"; fi
  if [[ $(transmission_daemon_get encryption) == [a-z]* ]]; then v='"preferred"'; else v=1; fi
  transmission_daemon_set encryption "$v" "encrypted connections first" ok='!~^(0|allowed)$' unset=ok
  transmission_daemon_set message-level 2 "errors are logged" ok='>=1' unset=ok
  media_games_held "$n" "$conf"
  app_apart

  app_secret "$conf" "$acct" "the web password is in it"
  app_commit check="transmission-daemon --dump-settings --config-dir $(printf %q "${conf%/*}")" wait=40 done="login asked for, no foreign scripts, settings private"
}

# ---------- Icecast ----------
icecast2_password() { # element, option's value, whose: sets it, or says why not. $conf: the caller's
  local cur new="" p="icecast/authentication/$1"
  cur=$(app_get xml "$conf" "$p" | media_games_plain); [[ -n $cur ]] || return 0   # empty: this login is off
  if [[ -n $2 && $2 != new ]]; then [[ $cur == "$2" ]] || new=$2
  elif [[ $cur != hackme ]] && ! app_weak_password "$cur" "$3" icecast; then return 0
  elif [[ $2 == new || ( $1 == admin-password && $cur == hackme ) ]]; then new=$(app_password "icecast $3")
  else report "$APP_TITLE: the password for '$3' is $([[ $cur == hackme ]] && echo "the shipped one" || echo weak) - set $4 in the config and give the new one to those who use it"; fi
  [[ -n $new ]] && app_set xml "$conf" "$p" "$(media_games_xml "$new")" "$3: not the shipped or a weak password" secret
  return 0
}
icecast2_harden() {
  local conf acct=icecast2 dflt=/etc/default/icecast2 f k v web=/usr/share/icecast2/web weak='(^|:)[+]?(all|null|enull|anull|export|exp|low|rc4|des|3des|md5|adh|aecdh|complementofdefault)([:+@]|$)' text
  if [[ $APP_OS == freebsd ]]; then
    conf=$(app_get sh /etc/rc.conf icecast_config) || conf=$(app_arg_get rc:icecast_flags -c) || conf=$APP_ETC/icecast.xml
    web=/usr/local/share/icecast/web
  else conf=$(app_get sh $dflt CONFIGFILE) || conf=/etc/icecast2/icecast.xml; fi
  conf=$(app_file "$conf" /etc/icecast2/icecast.xml "$APP_ETC/icecast.xml") || { report "$APP_TITLE: no settings file found"; return; }

  if [[ $APP_OS == linux ]]; then
    v=$(app_get sh $dflt USERID) && [[ $v != @(root|0) ]] && id "$v" >/dev/null 2>&1 && acct=$v
    # Icecast refuses to run as root, so this also makes a service start again.
    app_set sh $dflt USERID icecast2 "its own account" ok='!~^(root|0)$' unset=ok
    app_set sh $dflt GROUPID icecast "its own group" ok='!~^(root|0)$' unset=ok
    [[ -n $(_app_unit_main "$APP_UNIT") ]] && media_games_account "$acct" /var/log/icecast2   # the package has an init script, no unit
  else
    acct=$(app_get xml "$conf" icecast/security/changeowner/user) || acct=$(app_get sh /etc/rc.conf icecast_user) || acct=""
    [[ -n $acct && $acct != root ]] || { acct=""; report "$APP_TITLE: no account to run as (icecast_user in rc.conf, or <changeowner> in $conf); it does not run as root"; }
  fi

  icecast2_password admin-password "$ICECAST_ADMIN_PASSWORD" "$(app_get xml "$conf" icecast/authentication/admin-user || echo admin)" ICECAST_ADMIN_PASSWORD
  icecast2_password source-password "$ICECAST_SOURCE_PASSWORD" source ICECAST_SOURCE_PASSWORD
  icecast2_password relay-password "$ICECAST_RELAY_PASSWORD" relay ICECAST_RELAY_PASSWORD
  k=0; while IFS= read -r v; do app_weak_password "$v" hackmemore && k=$((k+1)); done < <(media_games_elements "$conf" password)
  (( k )) && report "$APP_TITLE: $k mount point(s) or relay(s) in $conf have a weak <password> - change it here and in the program that sends the stream"
  text=$(media_games_nocomment "$conf")
  [[ $text =~ \<role[^\>]*type=.anonymous.[^\>]*allow-(all|admin)=.[^\'\"] ]] && report "$APP_TITLE: a <role type=\"anonymous\"> in $conf may use admin pages without a login - take allow-all/allow-admin out"

  # Programs started when a stream comes or goes.
  if [[ $ICECAST_SCRIPTS != [Yy][Ee][Ss] ]]; then
    for k in on-connect on-disconnect; do
      while IFS= read -r f; do
        media_games_foreign "$f" && app_drop xml "$conf" "icecast/mount/$k" "starts $f, which is in no package (ICECAST_SCRIPTS=yes keeps it)" if="$(media_games_regex "$f")"
      done < <(media_games_elements "$conf" $k | sort -u)
    done
    while IFS= read -r f; do media_games_foreign "$f" && report "$APP_TITLE: an <event type=\"exec\"> in $conf starts $f, which is in no package - take it out unless the README wants it"
    done < <(grep -oE 'name="executable"[[:space:]]+value="[^"]*"' <<<"$text" | sed 's/.*value="//; s/"$//' | sort -u)
  fi

  v=$(app_get xml "$conf" icecast/paths/webroot)
  # Everything below the web folder is served to everyone.
  [[ ${v%/} == ""  || $v =~ ^/(etc|root|home|boot|proc|dev|usr/home|var/log|var/lib|var|usr|usr/local/etc)/?$ || $v =~ ^/(etc|root|proc)/ ]] && [[ -n $v && -d $web ]] && app_set xml "$conf" icecast/paths/webroot "$web" "everyone could read the files in $v"
  for k in icecast/paths/ssl-allowed-ciphers icecast/paths/tls-allowed-ciphers icecast/security/tls-context/tls-allowed-ciphers icecast/listen-socket/tls-context/tls-allowed-ciphers; do
    app_drop xml "$conf" $k "allows ciphers without encryption or with broken ones; the program's own list is good" if="$weak"; done
  app_set xml "$conf" icecast/limits/header-timeout 15 "half-open requests do not hold connections for ever" ok='~^([1-9]|[1-9][0-9]|1[01][0-9]|120)$' unset=ok
  app_set xml "$conf" icecast/logging/loglevel 3 "enough log, no debug output" ok='~^(2|3|info|inform|information|warn|warning)$' unset=ok
  app_set xml "$conf" icecast/logging/accesslog access.log "requests are logged" ok='!~^(-|.*/dev/null)?$' unset=ok   # "-": to the terminal, which a service does not have
  app_set xml "$conf" icecast/logging/errorlog error.log "errors are logged" ok='!~^(-|.*/dev/null)?$' unset=ok

  if [[ -n $acct ]] && id "$acct" >/dev/null 2>&1; then
    app_secret "$conf" "$acct" "all passwords are in it"
    while IFS= read -r f; do [[ $f == /* && -f $f ]] && app_secret "$f" "$acct" "listeners' passwords"; done < <(grep -oE 'name="filename"[[:space:]]+value="[^"]*"' <<<"$text" | sed 's/.*value="//; s/"$//')
  else app_nowrite "$conf" "all passwords are in it"; fi
  app_commit check="media_games_parses xml $(printf %q "$conf")" done="own passwords, no foreign programs, logging on, settings private"
}

# ---------- Jellyfin ----------
jellyfin_nologin() { # data folder -> accounts without a password: name<TAB>1 for an administrator
  local db f q="select u.Username, coalesce((select p.Value from Permissions p where p.UserId = u.Id and p.Kind = 0), 0) from Users u where u.Password is null or u.Password = '';"
  for f in "$1/data/jellyfin.db" "$1/jellyfin.db"; do [[ -f $f ]] && { db=$f; break; }; done; [[ -n ${db:-} ]] || return 0
  if command -v sqlite3 >/dev/null; then sqlite3 -readonly -separator $'\t' "$db" "$q" 2>/dev/null
  elif command -v python3 >/dev/null; then python3 -I -c 'import sqlite3, sys
for r in sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute(sys.argv[2]): print(*r, sep="\t")' "$db" "$q" 2>/dev/null; fi
  return 0
}
jellyfin_harden() {
  local dir=/etc/jellyfin data=/var/lib/jellyfin acct=jellyfin sys net f n a v
  if [[ $APP_OS == freebsd ]]; then data=$(app_get sh /etc/rc.conf jellyfin_data_dir) || data=/var/db/jellyfin; dir=$data/config
  else
    v=$(app_get sh /etc/default/jellyfin JELLYFIN_CONFIG_DIR) && dir=$v; v=$(app_get sh /etc/default/jellyfin JELLYFIN_DATA_DIR) && data=$v
  fi
  [[ -d $dir ]] || { report "$APP_TITLE: no settings folder $dir"; return; }
  sys=$dir/system.xml; net=$dir/network.xml
  media_games_account "$acct" "$dir $data /var/cache/jellyfin /var/log/jellyfin"

  if [[ -f $sys ]]; then
    app_set xml "$sys" ServerConfiguration/EnableMetrics false "the metrics page asks for no login" unset=ok
    [[ $(app_get xml "$sys" ServerConfiguration/IsStartupWizardCompleted) == false ]] && report "$APP_TITLE: the first setup was never finished - whoever opens the web page first becomes administrator. Finish it in a browser now"
    while IFS= read -r v; do [[ $v == https://repo.jellyfin.org/* ]] || report "$APP_TITLE: plugins also come from $v - take it out (Dashboard, Plugins, Repositories) unless the README names it"
    done < <(media_games_elements "$sys" Url)
  fi
  if [[ -f $net ]]; then
    app_drop xml "$net" NetworkConfiguration/KnownProxies/string "every address could pretend to be another one" if='^(0\.0\.0\.0(/0)?|::(/0)?|\*)$'
    media_games_nocomment "$net" | grep -oE '<LocalNetworkSubnets>.*</LocalNetworkSubnets>' | grep -qE '>[[:space:]]*(0\.0\.0\.0|::)/0[[:space:]]*<' &&
      report "$APP_TITLE: LocalNetworkSubnets in $net holds every address, so visitors from the internet count as local ones - put the README's network there"
    [[ $(app_get xml "$net" NetworkConfiguration/EnableUPnP) == true ]] && report "$APP_TITLE: EnableUPnP opens the port on the internet router by itself - switch it off unless the README wants access from outside"
    [[ $(app_get xml "$net" NetworkConfiguration/EnableHttps) == true && $(app_get xml "$net" NetworkConfiguration/RequireHttps) != true ]] && info "$APP_TITLE: HTTPS is on but not required (RequireHttps); switch it on when every client trusts the certificate"
  fi
  # logging.json, when it is there, wins over the shipped logging.default.json.
  for f in "$dir/logging.json" "$dir/logging.default.json"; do
    [[ -f $f ]] || continue
    v=$(app_get json "$f" Serilog/MinimumLevel/Default) && app_set json "$f" Serilog/MinimumLevel/Default '"Information"' "logins and errors are logged, no debug output" ok='~^(information|warning)$'
  done
  f=$(app_get xml "$dir/encoding.xml" EncodingOptions/EncoderAppPath) && media_games_foreign "$f" && report "$APP_TITLE: it converts films with $f, which is in no package - check that program"
  while IFS=$'\t' read -r n a; do
    [[ -n $n ]] && report "$APP_TITLE: $([[ $a == 1 ]] && echo administrator || echo user) '$n' has no password - set one (Dashboard, Users)"
  done < <(jellyfin_nologin "$data")
  for f in "$net" "$sys" "$dir/database.xml"; do [[ -f $f ]] && app_secret "$f" "$acct" "passwords of certificates and keys can be in it"; done
  app_commit check="media_games_parses xml $(printf '%q ' "$sys" "$net")" wait=90 done="no open metrics page, logging on, settings private"
}

# ---------- Deluge ----------
# core.conf and web.conf hold two JSON objects behind each other: the version, then the settings.
deluged_part() { # head|tail file: the version object, or the settings
  awk -v p="$1" '{ s = s $0 "\n" } END { sub(/\n$/, "", s); i = index(s, "}"); r = substr(s, i + 1); t = r; sub(/^[ \t\r\n]+/, "", t)
    two = (i && substr(t, 1, 1) == "{"); if (p == "head") printf "%s", two ? substr(s, 1, i) : ""; else printf "%s", two ? r : s }' "$2"
}
deluged_get() { local t rc; [[ -f $1 ]] || return 1; t=$(mktemp) || return 1; deluged_part tail "$1" >"$t"; app_get json "$t" "$2"; rc=$?; rm -f "$t"; return $rc; }
deluged_put() { # file key value [key value ...] -> the whole new text
  local f=$1 t u; t=$(mktemp) && u=$(mktemp) || return 1; shift; deluged_part tail "$f" >"$t"
  while (( $# )); do APP_RULES="" APP_UNSET="" APP_FIRST=0 _app_x json set "$t" "$1" "$2" >"$u" || { rm -f "$t" "$u"; return 1; }; cat "$u" >"$t"; shift 2; done
  deluged_part head "$f"; cat "$t"; rm -f "$t" "$u"
}
deluged_dir() { # default account, rc name -> acct and dir of the caller
  if [[ $APP_OS == freebsd ]]; then
    acct=$(app_get sh /etc/rc.conf "$2_user") || acct=""
    dir=$(app_get sh /etc/rc.conf "$2_confdir") || dir=$(app_file "/home/$acct/.config/deluge" "/usr/home/$acct/.config/deluge" || echo "/home/$acct/.config/deluge")
    [[ $acct == root ]] && report "$APP_TITLE: it runs as root ($2_user in rc.conf) - make an account for it, give it $dir and name it there"
  else dir=$(app_arg_get unit '-c|--config') || dir=/var/lib/deluged/config; media_games_account "$1" "/var/lib/deluged /var/log/deluged"; fi
  id "$acct" >/dev/null 2>&1 || acct=root
}
deluged_harden() {
  local acct dir core f n v l u p lvl
  deluged_dir debian-deluged deluged; core=$dir/core.conf
  app_arg unit '-L|--loglevel' info "errors and logins are logged" ok='!~^(none|critical)$' unset=ok
  app_rc deluged_loglevel error "errors are logged" ok='!~^(none|critical)$' unset=ok
  [[ -f $core ]] || report "$APP_TITLE: no settings file $core - it is written when the service has run once"

  n=${#_APP_OP[@]}; app_together
  l=$(deluged_get "$core" enabled_plugins)
  if [[ $l == *'"Execute"'* && $DELUGE_EXECUTE != [Yy][Ee][Ss] ]]; then
    while IFS= read -r f; do
      media_games_foreign "$f" || { info "$APP_TITLE: the Execute plugin starts $f"; continue; }
      v=$(sed -E 's/"Execute"[[:space:]]*,?[[:space:]]*//; s/,[[:space:]]*\]/]/' <<<"$l")
      app_edit "$core" "the Execute plugin is off: it starts $f, which is in no package (DELUGE_EXECUTE=yes keeps it)" deluged_put enabled_plugins "$v"; break
    done < <(tr '\n' ' ' 2>/dev/null <"$dir/execute.conf" | grep -oE '"(complete|added|removed)",[[:space:]]*"[^"]*"' | sed -E 's/^"[a-z]*",[[:space:]]*"//; s/"$//' | sort -u)
  fi
  media_games_held "$n" "$core"
  app_apart

  if [[ -f $dir/auth ]]; then
    while IFS=: read -r u p lvl; do
      [[ -n $u && $u != \#* ]] && app_weak_password "$p" "$u" deluge && report "$APP_TITLE: account '$u' (level ${lvl:-5}, 10 is administrator) in $dir/auth has a weak password - change it there and in the programs that use it"
    done <"$dir/auth"
  fi
  [[ $(deluged_get "$core" allow_remote) == true ]] && report "$APP_TITLE: other machines may connect to the daemon (allow_remote) - switch it off in $core (service stopped) unless the README wants it"
  for f in "$dir"/auth "$dir"/auth.bak "$core" "$core.bak" "$dir"/hostlist.conf*; do [[ -f $f ]] && app_secret "$f" "$acct" "passwords are in it"; done
  app_commit check="media_games_parses json $(printf %q "$core")" wait=30 done="no foreign commands, logging on, accounts private"
}
deluge_web_harden() {
  local acct dir web salt hash v want="" n
  deluged_dir debian-deluged deluge_web; web=$dir/web.conf
  [[ -f $web || -n $APP_UNIT ]] || { info "$APP_TITLE: installed, but no service starts it"; return; }
  [[ -f $web ]] || { report "$APP_TITLE: no settings file $web - its password is the shipped one, \"deluge\", until somebody changes it"; return; }
  salt=$(deluged_get "$web" pwd_salt); hash=$(deluged_get "$web" pwd_sha1)
  n=${#_APP_OP[@]}; app_together
  if [[ -n $DELUGE_WEB_PASSWORD && $DELUGE_WEB_PASSWORD != new ]]; then deluge_web_is "$DELUGE_WEB_PASSWORD" || want=$DELUGE_WEB_PASSWORD
  else
    for v in deluge "" password admin changeme 123456 12345678; do
      deluge_web_is "$v" || continue
      if [[ $DELUGE_WEB_PASSWORD == new ]]; then want=$(app_password "deluge web page")
      else report "$APP_TITLE: its password is a well-known one - set DELUGE_WEB_PASSWORD (\"new\" makes a random one) and tell the users"; fi
      break
    done
  fi
  # Open logins end too: whoever got in with the old password must log in again.
  [[ -n $want ]] && app_edit "$web" "new password for the web page" deluged_put pwd_sha1 "\"$(deluge_web_hash "$salt" "$want")\"" sessions '{}'
  media_games_held "$n" "$web"
  app_apart
  for v in "$web" "$web.bak"; do [[ -f $v ]] && app_secret "$v" "$acct" "the password's hash and open logins are in it"; done
  app_commit check="media_games_parses json $(printf %q "$web")" wait=30 done="not the shipped password, settings private"
}
deluge_web_hash() { printf '%s%s' "$1" "$2" | { if command -v sha1sum >/dev/null; then sha1sum; else sha1; fi; } | cut -c1-40; }
deluge_web_is() { [[ -n $hash && $(deluge_web_hash "$salt" "$1") == "$hash" ]]; }   # salt, hash: the caller's

# ---------- Minetest / Luanti ----------
minetest_server_privs() { # list of privileges -> the same without those that make an administrator
  tr ',' '\n' <<<"$1" | tr -d ' \t\r' | grep -vxE 'server|privs|basic_privs|password|ban|kick|rollback|protection_bypass|worldedit|all' | grep . | paste -sd, - | sed 's/,/, /g'
}
minetest_server_harden() {
  local acct=Debian-minetest files=() f k v w
  if [[ $APP_OS == freebsd ]]; then acct=minetest; f=$(app_get sh /etc/rc.conf minetest_config) || f=$(app_file "$APP_ETC/minetest.conf" "$APP_ETC/luanti.conf"); [[ -f $f ]] && files=("$f")
  else for f in /etc/minetest/*.conf /etc/luanti/*.conf; do [[ -f $f ]] && files+=("$f"); done; fi
  (( ${#files[@]} )) || { report "$APP_TITLE: no settings file found"; return; }
  media_games_account "$acct" "/var/games/minetest-server /var/log/minetest /var/db/minetest"
  for f in "${files[@]}"; do
    for k in default_privs basic_privs; do
      v=$(app_get eq "$f" $k) || continue; w=$(minetest_server_privs "$v"); [[ -n $w ]] || w="interact, shout"
      [[ $(tr -d ' \t' <<<"$v") == "$(tr -d ' \t' <<<"$w")" ]] || app_set eq "$f" $k "$w" "$([[ $k == default_privs ]] && echo "every new player was an administrator" || echo "helpers could make administrators")"
    done
    app_set eq "$f" secure.enable_security true "mods cannot read files or start programs" unset=ok
    app_set eq "$f" disable_anticheat false "the server checks what players do" unset=ok
    app_set eq "$f" debug_log_level action "what players do is logged" ok='!~^(none)?$' unset=ok
    if [[ $MINETEST_REQUIRE_PASSWORD == [Yy][Ee][Ss] ]]; then app_set eq "$f" disallow_empty_password true "MINETEST_REQUIRE_PASSWORD"
    elif [[ $(app_get eq "$f" disallow_empty_password) != true ]]; then info "$APP_TITLE: players may join without a password ($f); MINETEST_REQUIRE_PASSWORD=yes stops that"; fi
    v=$(app_get eq "$f" secure.trusted_mods) && [[ -n $v ]] && report "$APP_TITLE: mods with full access to this machine: $v (secure.trusted_mods in $f) - take out what the README does not name"
    v=$(app_get eq "$f" name) && [[ -n $v ]] && info "$APP_TITLE: player '$v' is the administrator; whoever joins first with that name chooses the password"
    [[ $(app_get eq "$f" server_announce) == true ]] && report "$APP_TITLE: $f announces the server in the public list on the internet (server_announce) - switch it off unless the README wants it"
    v=$(app_get eq "$f" prometheus_listener_address) && [[ $v != @(127.*|localhost*|\[::1\]*) ]] && report "$APP_TITLE: the metrics page listens on $v, without a login (prometheus_listener_address in $f)"
    if v=$(app_get eq "$f" default_password) && [[ -n $v ]]; then app_secret "$f" "$acct" "the password for new players is in it"; else app_nowrite "$f" "only the administrator changes the server's settings"; fi
  done
  app_commit done="players are no administrators, mods are locked in, logging on"
}

# ---------- print servers ----------
media_games_filters() { # file with printers -> programs named in it that are in no package
  local f; while IFS= read -r f; do media_games_foreign "$f" && echo "$f"; done < <(sed 's/^[[:space:]]*#.*//' "$1" 2>/dev/null | tr ':' '\n' | sed -nE 's/^[[:space:]]*(if|of|df|cf|gf|nf|rf|tf|vf|xf|filter|[a-z_]*_filter|[a-z_]*_program|sendmail)[[:space:]]*=[|[:space:]"]*(\/[^[:space:]";|]+).*/\2/p' | sort -u)
}
lprng_perms() { # lpd.perms [networks]: everyone's right to control the server or to remove other people's jobs away, networks in
  _LN="${2:-}" awk '
    function key(l,   n, w, i, t) {   # letters of SERVICE when the rule has no other condition, "*" for a rule without any, "" else
      n = split(l, w, /[ \t]+/); t = "*"
      for (i = 2; i <= n; i++) { if (w[i] == "" || w[i] ~ /^[A-Z]+=[*]$/ && w[i] !~ /^SERVICE/) continue; if (w[i] ~ /^SERVICE=/) { t = substr(w[i], 9); continue } return "" }
      return t }
    { L[++n] = $0; t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); T[n] = (t ~ /^#/) ? "" : toupper(t) }
    END { first = 0; def = 0; m = ENVIRON["_LN"]; NET = "REJECT SERVICE=X NOT SERVER NOT REMOTEIP="
      for (i = 1; i <= n; i++) { t = T[i]; if (t == "") continue
        if (t ~ /^DEFAULT/) { if (!def) def = i; continue }
        k = key(t)
        if (t ~ /^ACCEPT/ && k ~ /[CM*]/) { L[i] = "# disabled by cp scripts: " L[i]; if (k != "*") { gsub(/[CM*,]/, "", k); gsub(/./, "&,", k); sub(/,$/, "", k); if (k != "") L[i] = L[i] "\nACCEPT SERVICE=" k } T[i] = ""; continue }
        if (t ~ /^REJECT/) { if (k ~ /[C*]/) rc = 1; if (k ~ /[M*]/) rm = 1 }
        if (m != "" && t ~ /^REJECT[ \t]+(SERVICE=X[ \t]+)?NOT[ \t]+(REMOTEIP=.*|SERVER([ \t]+NOT[ \t]+REMOTEIP=.*)?)$/) { if (t == toupper(NET m)) have = 1; else { L[i] = "# disabled by cp scripts: " L[i]; T[i] = "" } }
        if (!first) first = i; last = i }
      add = ""
      if (!rc) add = add "ACCEPT SERVICE=C SERVER REMOTEUSER=root\nACCEPT SERVICE=C LPC=lpd,status,printcap\nREJECT SERVICE=C\n"
      if (!rm) add = add "ACCEPT SERVICE=M SAMEHOST SAMEUSER\nACCEPT SERVICE=M SERVER REMOTEUSER=root\nREJECT SERVICE=M\n"
      if (!first) first = def
      if (last > def) def = 0   # rules behind DEFAULT count too: ours go to the very end, or they would come before those
      for (i = 1; i <= n; i++) {
        if (m != "" && !have && i == first) print NET m
        if (add != "" && i == def) { printf "%s", add; add = "" }
        print L[i] }
      if (m != "" && !have && !first) print NET m
      printf "%s", add }' "$1"
}
lprng_harden() {
  local dir=/etc/lprng cap f nets="" grp=daemon port
  [[ $APP_OS == freebsd ]] && dir=$APP_ETC
  # Debian's build listens for other machines only when a port is set.
  port=$(app_get eq "$dir/lpd.conf" lpd_listen_port) || { [[ $APP_OS == linux ]] && port=off; }
  [[ $APP_OS == linux ]] && getent group lp >/dev/null && grp=lp
  f=$(app_get eq "$dir/lpd.conf" user); [[ $f == @(root|0) ]] && app_set eq "$dir/lpd.conf" user daemon "gives up root after the start"
  f=$(app_get eq "$dir/lpd.conf" group); [[ $f == @(root|wheel|0) ]] && app_set eq "$dir/lpd.conf" group "$grp" "gives up root's group too"
  app_off "$dir/lpd.conf" '^[ \t]*allow_(getenv|user_logging)[ \t]*(=[ \t]*(yes|true|on|1)?)?[ \t]*$' "users could give the print programs other settings, or have the log sent elsewhere"
  if (( ${#LPRNG_ALLOW[@]} )); then nets=$(IFS=,; echo "${LPRNG_ALLOW[*]}"); fi
  app_edit "$dir/lpd.perms" "only root controls the server, users remove only their own jobs${nets:+, only the networks of LPRNG_ALLOW print}" lprng_perms "$nets"
  [[ -z $nets && $port != off ]] && ! grep -qiE '^[[:space:]]*REJECT[[:space:]]+(SERVICE=X[[:space:]]+)?NOT[[:space:]]+(SERVER|REMOTEIP=|REMOTEHOST=|REMOTEGROUP=)' "$dir/lpd.perms" 2>/dev/null &&
    report "$APP_TITLE: every address may print - set LPRNG_ALLOW=(192.0.2.0/24) to the README's network"
  for cap in /etc/printcap "$dir/printcap" "$dir/lpd.conf"; do
    [[ -f $cap ]] || continue
    while IFS= read -r f; do report "$APP_TITLE: $cap starts $f for print jobs, which is in no package - check that program"; done < <(media_games_filters "$cap")
    app_nowrite "$cap" "it names programs the print server starts"
  done
  app_nowrite "$dir/lpd.perms" "it says who may do what"
  app_commit done="only root controls the server, users remove only their own jobs"
}
p910nd_wrap() { # hosts.allow or hosts.deny, clients: our one line for p910nd, other lines of it off
  _PV="p910nd: $2" awk '{ l = $0 } $0 == ENVIRON["_PV"] && !done { print; done = 1; next } tolower(l) ~ /^[ \t]*p910nd[ \t]*:/ { print "# disabled by cp scripts: " l; next } { print } END { if (!done) print ENVIRON["_PV"] }' "$1"
}
p910nd_harden() {
  local where=/etc/default/p910nd:P910ND_OPTS dev x
  [[ $APP_OS == freebsd ]] && where=rc:p910nd_flags
  app_arg_drop "$where" -d "debug output, and the service never goes to the background"
  dev=$(app_arg_get "$where" -f) && [[ -n $dev && $dev != /dev/* ]] && report "$APP_TITLE: it writes whatever arrives from the network into $dev, which is no printer device (option -f)$(app_arg_get "$where" -b >/dev/null && echo ', and sends its content back (-b)')"
  if (( ${#P910ND_ALLOW[@]} )); then
    if [[ $APP_OS == linux && -f /etc/hosts.allow && -f /etc/hosts.deny ]] && ldd "$(command -v p910nd)" 2>/dev/null | grep -q libwrap; then
      x="127.0.0.1 [::1]"; x+=" ${P910ND_ALLOW[*]}"
      app_together
      app_edit /etc/hosts.allow "P910ND_ALLOW" p910nd_wrap "$x"; app_edit /etc/hosts.deny "every other address is refused" p910nd_wrap ALL
      app_apart
    else report "$APP_TITLE: this build cannot refuse addresses - allow its port only for ${P910ND_ALLOW[*]} in the firewall"; fi
  elif ! grep -qiE '^[[:space:]]*(p910nd|all)[[:space:]]*:' /etc/hosts.deny 2>/dev/null; then
    report "$APP_TITLE: it knows no logins, so every address may print - set P910ND_ALLOW=(192.0.2.0/24) to the README's network, or limit the port in the firewall"
  fi
  app_commit done="no debug output"
}
lpd_hosts() { # hosts.lpd hosts...: "+" off, the hosts in
  _LH="${*:2}" awk '{ t = $0; gsub(/[ \t\r]/, "", t) } t == "+" || t == "++" { print "# disabled by cp scripts: " $0; next } { print; S[t] = 1 }
    END { n = split(ENVIRON["_LH"], h, " "); for (i = 1; i <= n; i++) if (!(h[i] in S)) print h[i] }' "$1"
}
lpd_harden() {
  local f
  app_arg rc:lpd_flags -l - "print jobs from the network are logged"
  app_arg_get rc:lpd_flags -W >/dev/null && report "$APP_TITLE: it takes jobs from any program on other machines, not only from their print systems (-W in lpd_flags) - take it out unless a client needs it"
  if [[ -f /etc/hosts.lpd ]] && grep -qE '^[[:space:]]*\+[[:space:]]*\+?[[:space:]]*$' /etc/hosts.lpd; then
    if (( ${#LPD_ALLOW[@]} )); then app_edit /etc/hosts.lpd "only the hosts of LPD_ALLOW print" lpd_hosts "${LPD_ALLOW[@]}"
    else report "$APP_TITLE: every machine may print (+ in /etc/hosts.lpd) - set LPD_ALLOW to the hosts the README names"; fi
  elif (( ${#LPD_ALLOW[@]} )); then app_edit /etc/hosts.lpd "the hosts of LPD_ALLOW print" lpd_hosts "${LPD_ALLOW[@]}"; fi
  while IFS= read -r f; do report "$APP_TITLE: /etc/printcap starts $f for print jobs, which is in no package - check that program"; done < <(media_games_filters /etc/printcap)
  for f in /etc/printcap /etc/hosts.lpd; do [[ -f $f ]] && app_nowrite "$f" "it says who prints and which programs are started"; done
  app_commit done="print jobs are logged, settings only for root"
}
