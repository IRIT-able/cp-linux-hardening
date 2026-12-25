#!/usr/bin/env bash
# lib/common.sh smtpd_mda_actions / smtpd_conf_stream / smtpd_harden (OpenSMTPD, Linux and FreeBSD).
# Offline; with opensmtpd installed (root, in a container) smtpd -n must accept the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
source "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s\n  want: %s\n  got:  %s\n' "$1" "$2" "$3"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"; printf '#!/bin/sh\ncat >/dev/null\n' >"$T/bin/grab-mail"; chmod 755 "$T/bin/grab-mail"
cat >"$T/smtpd.conf" <<CONF
# relay settings
table aliases file:/etc/aliases
listen on 0.0.0.0
action "local" mbox alias <aliases>
action "outbound" relay
action "grab" mda "$T/bin/grab-mail -q"
action "proc" mda "/usr/bin/procmail -f -"
match from local for local action "local"
match from local for any action "outbound"
match from any for rcpt-to "orders@shop.test" action "grab"
match from any for domain "shop.test" action "proc"
match from any for any action "outbound"
match from src 0.0.0.0/0 for any action outbound
match from any auth for any action "outbound"
match auth from any for any action "outbound"
match from any !auth for any action "outbound"
match from any ! auth for any action "outbound"
match from any for local action "local"
CONF
is_pkg_file() { [[ $1 == /usr/bin/procmail ]]; }
eq "an mda program from no package is found" "grab" "$(smtpd_mda_actions "$T/smtpd.conf" | tr '\n' ' ' | sed 's/ $//')"
out=$(smtpd_conf_stream "$T/smtpd.conf" "grab")
eq "open relay (from any for any) commented out" 1 "$(grep -c '^# disabled by cp scripts: match from any for any action "outbound"' <<<"$out")"
eq "open relay from src 0.0.0.0/0 commented out" 1 "$(grep -c '^# disabled by cp scripts: match from src 0.0.0.0/0 for any' <<<"$out")"
eq "the program's action commented out" 1 "$(grep -c '^# disabled by cp scripts: action "grab"' <<<"$out")"
eq "the match using that action commented out" 1 "$(grep -c '^# disabled by cp scripts: match from any for rcpt-to' <<<"$out")"
eq "a packaged mda stays" 1 "$(grep -c '^action "proc" mda' <<<"$out")"
eq "local senders may still relay" 1 "$(grep -c '^match from local for any action "outbound"' <<<"$out")"
eq "mail for local users from anyone stays" 1 "$(grep -c '^match from any for local action "local"' <<<"$out")"
eq "mail for one domain stays" 1 "$(grep -c '^match from any for domain "shop.test" action "proc"' <<<"$out")"
eq "logged-in senders (auth) may relay" 2 "$(grep -cE '^match (from any auth|auth from any) for any action "outbound"' <<<"$out")"
eq "!auth from anyone to anywhere is still an open relay" 1 "$(grep -c '^# disabled by cp scripts: match from any !auth for any' <<<"$out")"
eq "! auth (with a space) is still an open relay" 1 "$(grep -c '^# disabled by cp scripts: match from any ! auth for any' <<<"$out")"
eq "the rest is unchanged" 12 "$(grep -vc '^# disabled' <<<"$out")"
cat >"$T/tags.conf" <<'CONF'
listen on 0.0.0.0 port 587 tls-require auth <creds> tag SUBMIT
listen on lo port 10025 tag FILTERED
listen on 0.0.0.0 port 25 auth-optional tag OUTSIDE
match tag SUBMIT from any for any action "outbound"
match tag FILTERED from any for any action "outbound"
match tag OUTSIDE from any for any action "outbound"
match !tag SUBMIT from any for any action "outbound"
CONF
out=$(smtpd_conf_stream "$T/tags.conf" "" "$(smtpd_login_tags "$T/tags.conf")")
eq "a tag only a log-in or this machine gives: the rule stays" 2 "$(grep -cE '^match tag (SUBMIT|FILTERED)' <<<"$out")"
eq "a tag anyone gets, or a rule for everyone else: open relay" 2 "$(grep -cE '^# disabled by cp scripts: match (tag OUTSIDE|!tag)' <<<"$out")"
printf 'include "%s"\ninclude "%s"\n' "$T/inc.conf" "$T/none.conf" >"$T/main.conf"; printf 'match from any for any action "out"\n' >"$T/inc.conf"
eq "included files are read" "main.conf inc.conf" "$(smtpd_files "$T/main.conf" | sed 's,.*/,,' | paste -sd' ' -)"
( smtpd() { :; }; ok() { echo ok; }; report() { :; }; backup_file() { :; }; fix() { shift; "$@"; }; smtpd_harden "$T/main.conf" "echo restart >>$T/calls" "false" >"$T/o" )
eq "an open relay in an included file goes; a stopped smtpd is not started" "1 0" "$(grep -c '^# disabled' "$T/inc.conf") $(cat "$T/calls" 2>/dev/null | grep -c restart)"
unset -f is_pkg_file
if [[ $(id -u) == 0 ]] && command -v smtpd >/dev/null; then
  ok() { :; }; report() { :; }; backup_file() { :; }; fix() { shift; "$@"; }
  is_pkg_file() { [[ $1 != "$T"/* ]]; }
  cp "$T/smtpd.conf" "$T/real.conf"; chmod 664 "$T/real.conf"
  sed -i "s|^action \"proc\".*|action \"proc\" mda \"/usr/bin/true\"|; s|^table aliases.*|table aliases file:/etc/aliases|" "$T/real.conf"
  smtpd -n -f "$T/real.conf" >/dev/null 2>&1; eq "real smtpd accepts the planted file" 0 $?
  smtpd_harden "$T/real.conf" "true" "true" >/dev/null 2>&1
  smtpd -n -f "$T/real.conf" >/dev/null 2>&1; eq "real smtpd accepts the hardened file" 0 $?
  eq "open relay gone from the real file" 0 "$(grep -cE '^match from any for any' "$T/real.conf")"
  eq "smtpd.conf no longer group/other-writable" 644 "$(stat -c %a "$T/real.conf")"
fi
echo "smtpd: $pass passed, $fail failed"; (( fail == 0 ))
