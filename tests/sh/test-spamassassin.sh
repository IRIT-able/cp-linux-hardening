#!/usr/bin/env bash
# 50-services.sh: SpamAssassin and spamd (sa_cf_stream, spamd_default_stream). required_score above 6 goes back to 5.0,
# trusted_networks 0.0.0.0/0, allow_user_rules 1, whitelist_from and a loadplugin of a .pm file no package installed
# are taken out; spamd loses --allow-tell, and --allowed-ips 0.0.0.0/0 becomes 127.0.0.1 plus SPAMD_ALLOWED_IPS;
# /etc/spamassassin loses write for others; the real "spamassassin --lint" accepts the result; the stock files do
# not change. Runs as root in a container with spamassassin installed (systemctl is a stub); the streams also offline.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); export CP_STATE_DIR="$T/st"
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null; set +eu
printf '%s\n' 'required_score 40' 'trusted_networks 0.0.0.0/0' 'allow_user_rules 1' 'whitelist_from *@pay.example' 'loadplugin Qa::Sort /usr/local/lib/qa/Sort.pm' 'loadplugin Mail::SpamAssassin::Plugin::Hashcash' 'required_score 5.5' >"$T/a.cf"
out=$(sa_cf_stream "$T/a.cf" "/usr/local/lib/qa/Sort.pm")
eq "score above 6 back to 5.0" 1 "$(grep -cx 'required_score 5.0' <<<"$out")"
eq "score 5.5 kept" 1 "$(grep -cx 'required_score 5.5' <<<"$out")"
eq "trusted 0/0 out" 1 "$(grep -cx '# disabled by cp scripts: trusted_networks 0.0.0.0/0' <<<"$out")"
eq "user rules off" 1 "$(grep -cx 'allow_user_rules 0' <<<"$out")"
eq "welcome list out" 1 "$(grep -cx '# disabled by cp scripts: whitelist_from \*@pay.example' <<<"$out")"
eq "unknown plugin out" 1 "$(grep -c '^# disabled by cp scripts: loadplugin Qa::Sort' <<<"$out")"
eq "stock plugin kept" 1 "$(grep -cx 'loadplugin Mail::SpamAssassin::Plugin::Hashcash' <<<"$out")"
printf 'OPTIONS="--create-prefs --max-children 5 --allowed-ips=0.0.0.0/0 --allow-tell --helper-home-dir"\n' >"$T/d"
eq "spamd options" 'OPTIONS="--create-prefs --max-children 5 --allowed-ips=127.0.0.1,10.9.0.25 --helper-home-dir"' "$(spamd_default_stream "$T/d" 127.0.0.1,10.9.0.25 | tail -1)"
eq "with no gateway named, only --allow-tell goes" 'OPTIONS="--create-prefs --max-children 5 --allowed-ips=0.0.0.0/0 --helper-home-dir"' "$(spamd_default_stream "$T/d" "" | tail -1)"
printf 'OPTIONS="-A 10.9.0.25 -m 5"\n' >"$T/e"
eq "a narrow -A is kept" 0 "$(diff <(spamd_default_stream "$T/e" 127.0.0.1) "$T/e" >/dev/null; echo $?)"
if (( EUID == 0 )) && command -v spamassassin >/dev/null; then
  def=/etc/default/spamd; [[ -f $def ]] || def=/etc/default/spamassassin
  for f in /etc/spamassassin/*.cf /etc/spamassassin/*.pre "$def"; do sha256sum "$f"; done >"$T/stock"
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(spamd)\nSPAMD_ALLOWED_IPS=(10.9.0.25)\n' >>"$W/config.conf"
  export CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/stock-out" 2>&1)
  eq "the stock files do not change" 0 "$(sha256sum -c --quiet "$T/stock" >/dev/null 2>&1; echo $?)"
  mkdir -p /usr/local/lib/qa; printf 'package Qa::Sort;\nuse strict;\nuse Mail::SpamAssassin::Plugin;\nour @ISA = qw(Mail::SpamAssassin::Plugin);\nsub new { my ($c, $m) = @_; my $s = $c->SUPER::new($m); bless $s, $c; return $s; }\n1;\n' >/usr/local/lib/qa/Sort.pm
  head -5 "$T/a.cf" >/etc/spamassassin/72_qa.cf; printf 'loadplugin Qa::Sort /usr/local/lib/qa/Sort.pm\n' >/etc/spamassassin/v999-qa.pre
  cp -a "$def" "$T/def.bak"; sed -i 's|^OPTIONS=.*|OPTIONS="--create-prefs --max-children 5 --allowed-ips=0.0.0.0/0 --allow-tell --helper-home-dir"|' "$def"
  chmod 777 /etc/spamassassin
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
  eq "spamassassin --lint accepts the result" 0 "$(spamassassin --lint >/dev/null 2>&1; echo $?)"
  eq "planted file: score" 1 "$(grep -cx 'required_score 5.0' /etc/spamassassin/72_qa.cf)"
  eq "planted file: welcome list out" 1 "$(grep -c '^# disabled by cp scripts: whitelist_from' /etc/spamassassin/72_qa.cf)"
  eq "planted plugin out" 1 "$(grep -c '^# disabled by cp scripts: loadplugin Qa::Sort' /etc/spamassassin/v999-qa.pre)"
  eq "spamd options in the real file" 1 "$(grep -cx 'OPTIONS="--create-prefs --max-children 5 --allowed-ips=127.0.0.1,10.9.0.25 --helper-home-dir"' "$def")"
  eq "/etc/spamassassin 755" 755 "$(stat -c %a /etc/spamassassin)"
  rm -f /etc/spamassassin/72_qa.cf /etc/spamassassin/v999-qa.pre; rm -rf /usr/local/lib/qa; cp -a "$T/def.bak" "$def"
fi
rm -rf "$T"
echo "spamassassin: $pass passed, $fail failed"; (( fail == 0 ))
