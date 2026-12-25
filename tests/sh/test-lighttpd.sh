#!/usr/bin/env bash
# lib/common.sh lighttpd_conf_stream / lighttpd_harden (Linux and FreeBSD). Offline; as root with lighttpd
# installed (a container), lighttpd -tt must accept the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
source "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s\n  want: %s\n  got:  %s\n' "$1" "$2" "$3"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat >"$T/a.conf" <<'CONF'
# the tag
server.tag="lighttpd/1.4.69 (Debian)"
dir-listing.activate = "enable"
server.dir-listing   = "enable"
dir-listing.hide-dotfiles="disable"
server.follow-symlink="enable"
alias.url += ( "/everything/" => "/" )
alias.url += ( "/logs/" => "/var/log/" )
alias.url += ( "/manuals/" => "/var/www/manuals/" )
alias.url += ( "/doc/" => "/usr/share/doc/" )
cgi.assign = ( ".sh" => "/bin/sh" )
cgi.assign = ( ".py" => "/usr/bin/python3" )
status.status-url = "/server-status"
status.config-url = "/server-config"
server.document-root = "/var/www/html"
CONF
out=$(lighttpd_conf_stream "$T/a.conf")
eq "server.tag loses the version" 1 "$(grep -cx 'server.tag = "lighttpd"' <<<"$out")"
eq "folder listings off" 2 "$(grep -cE '^(dir-listing\.activate|server\.dir-listing) *= *"disable"' <<<"$out")"
eq "hidden files hidden" 1 "$(grep -c 'dir-listing.hide-dotfiles="enable"' <<<"$out")"
eq "links not followed" 1 "$(grep -c 'server.follow-symlink="disable"' <<<"$out")"
eq "alias of / and of /var/log/ commented out" 2 "$(grep -cE '^# disabled by cp scripts: alias\.url.*"/(var/log/)?"' <<<"$out")"
eq "aliases into the web root and the docs stay" 2 "$(grep -cE '^alias.url \+= \( "/(manuals|doc)/"' <<<"$out")"
eq "shell CGI commented out, python kept" "1 1" "$(grep -c '^# disabled by cp scripts: cgi.assign = ( ".sh"' <<<"$out") $(grep -c '^cgi.assign = ( ".py"' <<<"$out")"
eq "status and config pages commented out" 2 "$(grep -c '^# disabled by cp scripts: status\.' <<<"$out")"
eq "comment and document root unchanged" "1 1" "$(grep -cx '# the tag' <<<"$out") $(grep -cx 'server.document-root = "/var/www/html"' <<<"$out")"
out=$(LIGHTTPD_DIR_LISTING=yes LIGHTTPD_STATUS=yes lighttpd_conf_stream "$T/a.conf")
eq "LIGHTTPD_DIR_LISTING / LIGHTTPD_STATUS keep them" "1 0" "$(grep -c '^dir-listing.activate = "enable"' <<<"$out") $(grep -c '^# disabled by cp scripts: status\.' <<<"$out")"
cat >"$T/one.conf" <<'CONF'
$HTTP["url"] =~ "^/files/" { dir-listing.activate = "enable" }
$HTTP["url"] =~ "^/old/" { server.dir-listing="enable" dir-listing.hide-dotfiles = "disable" }
$HTTP["host"] == "a.example" { alias.url = ( "/ok" => "/srv/ok", "/conf" => "/etc" ) }
CONF
out=$(lighttpd_conf_stream "$T/one.conf")
eq "listings inside a one-line block go off, the block stays" "2 0" "$(grep -cE '^\$HTTP.*(activate|dir-listing) ?= ?"disable".*\}$' <<<"$out") $(grep -c '"enable" *}' <<<"$(sed -n 1p <<<"$out")")"
eq "and hidden files hidden" 1 "$(grep -c 'hide-dotfiles = "enable" }' <<<"$out")"
eq "a system folder leaves a one-line alias list" '$HTTP["host"] == "a.example" { alias.url = ( "/ok" => "/srv/ok", ) }' "$(tail -1 <<<"$out")"
out=$(printf 'server.tag = "lighttpd"\n' >"$T/b.conf"; lighttpd_conf_stream "$T/b.conf")
eq "a tag without a version stays" 'server.tag = "lighttpd"' "$out"
cat >"$T/c.conf" <<'CONF'
alias.url += ( "/cgi-bin/" => "/usr/lib/cgi-bin/" )
alias.url += ( "/webmail" => "/var/lib/roundcube" )
alias.url += ( "/lib/" => "/var/lib/" )
alias.url += ( "/db/" => "/var/lib/mysql/" )
alias.url = ( "/ok" => "/srv/ok", "/conf" => "/etc" )
alias.url = (
  "/site" => "/srv/site",
  "/etcx" => "/etc",
  "/last" => "/" )
cgi.assign = (
  ".sh" => "/bin/sh",
  ".pl" => "/usr/bin/perl"
)
CONF
out=$(lighttpd_conf_stream "$T/c.conf" | grep -v '^#')
eq "the packaged CGI folder and an application's own folder stay" 2 "$(grep -cE '"/(cgi-bin/|webmail)"' <<<"$out")"
eq "/var/lib itself and a database's data go" 0 "$(grep -cE '"/(lib|db)/"' <<<"$out")"
eq "a list on one line loses only the bad entry" 'alias.url = ( "/ok" => "/srv/ok", )' "$(grep '/ok' <<<"$out")"
eq "a list over several lines too" '  "/site" => "/srv/site",' "$(grep -A3 '^alias.url = ($' <<<"$out" | sed -n 2p)"
eq "... with its bracket kept" 1 "$(grep -cE '^ *\)$' <<<"$(grep -A2 'srv/site' <<<"$out")")"
eq "a shell in a longer cgi.assign goes, perl stays" "0 1" "$(grep -c '/bin/sh' <<<"$out") $(grep -c perl <<<"$out")"
if [[ $(id -u) == 0 ]] && command -v lighttpd >/dev/null && [[ -f /etc/lighttpd/lighttpd.conf ]]; then
  ok() { :; }; report() { :; }; backup_file() { :; }; fix() { shift; "$@"; }
  cp /etc/lighttpd/lighttpd.conf "$T/stock.conf"
  eq "stock lighttpd.conf: nothing to change" "" "$(diff <(lighttpd_conf_stream /etc/lighttpd/lighttpd.conf) /etc/lighttpd/lighttpd.conf)"
  printf 'server.tag="lighttpd/1.4 (Debian)"\ndir-listing.activate="enable"\nserver.follow-symlink="enable"\nalias.url += ( "/all/" => "/" )\nserver.modules += ( "mod_cgi" )\ncgi.assign = ( ".sh" => "/bin/sh" )\nserver.modules += ( "mod_status" )\nstatus.status-url = "/server-status"\n' >/etc/lighttpd/conf-enabled/50-qa.conf
  lighttpd -tt -f /etc/lighttpd/lighttpd.conf >/dev/null 2>&1; eq "real lighttpd accepts the planted file" 0 $?
  lighttpd_harden /etc/lighttpd /etc/lighttpd/lighttpd.conf "true" "true" >/dev/null 2>&1
  lighttpd -tt -f /etc/lighttpd/lighttpd.conf >/dev/null 2>&1; eq "real lighttpd accepts the hardened files" 0 $?
  eq "planted alias, shell CGI and status page commented out" 3 "$(grep -c '^# disabled by cp scripts:' /etc/lighttpd/conf-enabled/50-qa.conf)"
  eq "planted tag, listing and links fixed" 3 "$(grep -cE '^(server.tag = "lighttpd"|dir-listing.activate="disable"|server.follow-symlink="disable")$' /etc/lighttpd/conf-enabled/50-qa.conf)"
  eq "the stock main file is untouched" "" "$(diff "$T/stock.conf" /etc/lighttpd/lighttpd.conf)"
  # A site reached through a link still answers, and so do the packaged CGI alias and an application's folder.
  get() { python3 -c 'import sys,urllib.request
try: print(urllib.request.urlopen(sys.argv[1],timeout=3).read().decode().strip())
except Exception as e: print(getattr(e,"code",e))' "http://127.0.0.1$1"; }
  mkdir -p /srv/qa-rel/v1 /var/lib/qa-mail /usr/lib/cgi-bin /var/www/html; echo app >/srv/qa-rel/v1/index.html; echo mail >/var/lib/qa-mail/index.html
  printf '#!/bin/sh\necho; echo booking\n' >/usr/lib/cgi-bin/qa; chmod 755 /usr/lib/cgi-bin/qa; ln -sfn /srv/qa-rel/v1 /var/www/html/qa-app
  ln -sf ../conf-available/10-cgi.conf /etc/lighttpd/conf-enabled/10-cgi.conf
  printf 'server.follow-symlink = "enable"\nalias.url += (\n  "/mail" => "/var/lib/qa-mail",\n  "/etcx" => "/etc" )\n' >/etc/lighttpd/conf-enabled/50-qa.conf
  up() { pkill -x lighttpd; sleep 1; lighttpd -f /etc/lighttpd/lighttpd.conf; sleep 1; }; up
  eq "before: site, CGI, mail" "app booking mail" "$(get /qa-app/) $(get /cgi-bin/qa) $(get /mail/)"
  lighttpd_harden /etc/lighttpd /etc/lighttpd/lighttpd.conf up "pgrep -x lighttpd" >/dev/null 2>&1
  eq "after: site, CGI, mail" "app booking mail" "$(get /qa-app/) $(get /cgi-bin/qa) $(get /mail/)"
  eq "after: /etc is no longer served" 404 "$(get /etcx/passwd)"
  pkill -x lighttpd; sleep 1; printf 'server.tag = "lighttpd/1.4"\n' >>/etc/lighttpd/conf-enabled/50-qa.conf
  lighttpd_harden /etc/lighttpd /etc/lighttpd/lighttpd.conf up "pgrep -x lighttpd" >/dev/null 2>&1
  eq "a stopped lighttpd is not started" "0 1" "$(pgrep -cx lighttpd) $(grep -c '^server.tag = "lighttpd"$' /etc/lighttpd/conf-enabled/50-qa.conf)"
  rm -rf /etc/lighttpd/conf-enabled/50-qa.conf /etc/lighttpd/conf-enabled/10-cgi.conf /srv/qa-rel /var/lib/qa-mail /usr/lib/cgi-bin/qa /var/www/html/qa-app
fi
echo "lighttpd: $pass passed, $fail failed"; (( fail == 0 ))
