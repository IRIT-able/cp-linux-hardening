#!/usr/bin/env bash
# The options of the server programs (lib/apps) are in the config templates and in docs/config-from-readme-linux.md: every one
# read there, every NAME_FIX switch, each key once in a file, with the value the code takes when the line is missing.
# Offline: reads files only.
REPO=$(cd "$(dirname "$0")/../.." && pwd); cd "$REPO" || exit 1
pass=0 fail=0; T=$(mktemp) || exit 1
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
L=config.conf.example F=freebsd/config.conf.example D=docs/config-from-readme-linux.md
for f in $L $F; do eq "$f: no key twice" "" "$(grep -oE '^[A-Z][A-Z0-9_]*=' $f | sort | uniq -d | tr '\n' ' ')"; done
val() { sed -nE "s/^$2=(\"[^\"]*\"|\([^)]*\)).*/\1/p" "$1"; }
only() { case $1 in XL2TPD_FIX|PPTPD_FIX|GRAPHITE_CARBON_*|P910ND_ALLOW) echo linux ;; LPD_FIX|LPD_ALLOW) echo freebsd ;;   # programs one system does not have
  BIND_FORWARDERS|BIND_RATE_LIMIT|BIND_RECURSION|BIND_RECURSION_ALLOW|BIND_REMOTE_CONTROL|DNSMASQ_LOCAL_SERVICE|FIREBIRD_SYSDBA_PASSWORD|NSD_DNSTAP|NSD_REMOTE_CONTROL|NSD_SECONDARIES|PG_LOCAL_TRUST|PROSODY_ANONYMOUS|RADIUS_CLIENT_SECRETS|TOR_EXIT) echo freebsd ;; esac; }   # Linux has the program and not (yet) the option
want() { # key default
  local o; o=$(only "$1")
  [[ $o == freebsd ]] || eq "$1 in $L" "$2" "$(val $L "$1")"
  [[ $o == linux ]] || eq "$1 in $F" "$2" "$(val $F "$1")"
  eq "$1 in $D" 1 "$(grep -c "\`$1\`" $D | sed 's/[1-9].*/1/')"
}
while read -r k v; do
  case $k in UFW_ALLOW|FW_ALLOW|FTP_MODE|APPS_DIR|NAME) continue ;; esac   # older options, and no option
  v=${v#\"}; v=${v%\"}; want "$k" "\"$v\""
done < <(cat lib/apps/*.sh | grep -oE '(^|; )app_opt [A-Z][A-Z0-9_]* *("[^"]*"|[^ ;#]*)' | sed -E 's/^(; )?app_opt //' | sort -u)
while read -r k; do case $k in UFW_ALLOW|FW_ALLOW) continue ;; esac; want "$k" "()"; done < <(cat lib/apps/*.sh lib/readme-set.sh | grep -oE '(^|; )app_opt_list [A-Z][A-Z0-9_]*' | sed -E 's/^(; )?app_opt_list //' | sort -u)
while read -r _ k rest; do
  if [[ $rest =~ switch=([A-Z0-9_]+) ]]; then k=${BASH_REMATCH[1]}; else k=${k^^}; k=${k//-/_}_FIX; fi; echo "$k"
done < <(cat lib/apps/*.sh | sed ':a; /\\$/ { N; s/\\\n//; ta }' | grep '^app_register ') | sort -u >"$T"
while read -r k; do want "$k" '"yes"'; done <"$T"; eq "switches were found" 1 "$(( $(wc -l <"$T") > 60 ))"; rm -f "$T"
echo "apps-config: $pass passed, $fail failed"; (( fail == 0 ))
