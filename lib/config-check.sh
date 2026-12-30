#!/usr/bin/env bash
# lib/config-check.sh - the config check: the README against config.conf, read-only, in a few seconds. Linux and FreeBSD.
# run-all.sh --apply (both systems) runs it at the start and repeats its result line at the end; by hand:
#   sudo bash lib/config-check.sh [--config FILE] [--readme FILE] [--offline]       (FreeBSD: from freebsd/, bash ../lib/config-check.sh)
#   --readme FILE   the README saved as .html or .txt (default: CP_README, else a README on a desktop of this machine)
#   --offline       the config was written for another machine: no look at this machine's accounts and files
#   --os linux|freebsd   which example config and which modules count (default: this machine's)
# Four parts and one result line, "config check: N README sentences not covered, M problems":
#   1. README sentences about a program, account, port, share, folder or limit that no config line covers, word for word,
#      grouped by program, with the key that could carry each; then the ones the scripts do by themselves anyway.
#   2. accounts: names still from the example config, README accounts in no list, the own account (lib/self-user.sh)
#   3. README_SETTINGS lines that cannot be read as written (lib/readme-set.sh, read only): its errors, a section or a key
#      the file does not have, a port a setting closes without a "closes" line.
#   4. ports the config opens (UFW_ALLOW, FW_ALLOW) while a setting of the config, or its default, closes the program behind them.
# docs/config-check.md says more. Exit status: 0 nothing found, 1 something found, 2 no README or no config.
set -u
CC_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; CC_REPO="$(cd "$CC_LIB/.." && pwd)"
CC_B=$'\e[1m'; CC_RED=$'\e[31m'; CC_YEL=$'\e[33m'; CC_R=$'\e[0m'; [[ -t 1 ]] || { CC_B=""; CC_RED=""; CC_YEL=""; CC_R=""; }

# cc_text FILE: the README as text, one paragraph or list item a line
cc_text() {
  local q=$'\342\200\231' q2=$'\342\200\230' d1=$'\342\200\234' d2=$'\342\200\235' m1=$'\342\200\223' m2=$'\342\200\224' nb=$'\302\240'
  if LC_ALL=C grep -qiE '<(html|body|p|br|li|div|h[1-6]|pre|table)[ >/]' "$1" 2>/dev/null; then
    LC_ALL=C awk '
      { l = $0; sub(/\r$/, "", l); low = tolower(l)
        T = T l (pre ? "\n" : " ")
        while ((p = index(low, "<pre")) || (p2 = index(low, "</pre"))) {
          p = index(low, "<pre"); p2 = index(low, "</pre")
          if (p && (!p2 || p < p2)) { pre = 1; low = substr(low, p + 4) } else { pre = 0; low = substr(low, p2 + 5) } } }
      function cut(t, a, b,   o, p, q, lt) { o = ""; lt = tolower(t)
        while ((p = index(lt, a))) { q = index(substr(lt, p), b); if (!q) { t = substr(t, 1, p - 1); lt = ""; break }
          o = o substr(t, 1, p - 1); t = substr(t, p + q + length(b) - 1); lt = substr(lt, p + q + length(b) - 1) }
        return o t }
      END {
        T = cut(T, "<head", "</head>"); T = cut(T, "<script", "</script>"); T = cut(T, "<style", "</style>"); T = cut(T, "<!--", "-->")
        gsub(/<[Ll][Ii]( [^>]*)?>/, "\n- ", T)
        gsub(/<[Bb][Rr][^>]*>/, "\n", T)
        gsub(/<\/?([Pp]|[Dd][Ii][Vv]|[Uu][Ll]|[Oo][Ll]|[Hh][1-6]|[Tt][Rr]|[Tt][Aa][Bb][Ll][Ee]|[Pp][Rr][Ee]|[Ss][Ee][Cc][Tt][Ii][Oo][Nn]|[Dd][Tt]|[Dd][Dd]|[Bb][Ll][Oo][Cc][Kk][Qq][Uu][Oo][Tt][Ee])( [^>]*)?>/, "\n", T)
        gsub(/<[^>]*>/, "", T)
        gsub(/&nbsp;|&#160;/, " ", T); gsub(/&lt;/, "<", T); gsub(/&gt;/, ">", T); gsub(/&quot;|&#34;|&ldquo;|&rdquo;/, "\"", T)
        gsub(/&#39;|&apos;|&rsquo;|&lsquo;|&#8217;|&#8216;/, "\047", T); gsub(/&ndash;|&mdash;|&#8211;|&#8212;/, "-", T); gsub(/&middot;|&#183;/, "-", T)
        while (match(T, /&#[0-9]+;/)) { c = substr(T, RSTART + 2, RLENGTH - 3) + 0; T = substr(T, 1, RSTART - 1) (c > 31 && c < 127 ? sprintf("%c", c) : " ") substr(T, RSTART + RLENGTH) }
        gsub(/&amp;/, "\\&", T)
        printf "%s\n", T }' "$1"
  else cat "$1"; fi | LC_ALL=C sed -e "s/$q/'/g; s/$q2/'/g; s/$d1/\"/g; s/$d2/\"/g; s/$m1/-/g; s/$m2/-/g; s/$nb/ /g" -e 's/\r$//; s/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | grep -v '^$'
}

# cc_find_readme DIR: a README on a desktop of this machine (a saved page, or a link to a file or a page fetched into DIR)
cc_find_readme() {
  local f u d=$1/fetched
  for f in /home/*/Desktop/[Rr][Ee][Aa][Dd][Mm][Ee]* /usr/home/*/Desktop/[Rr][Ee][Aa][Dd][Mm][Ee]* /root/Desktop/[Rr][Ee][Aa][Dd][Mm][Ee]*; do
    [[ -f $f ]] || continue
    case ${f,,} in
      *.html|*.htm|*.txt) echo "$f"; return 0 ;;
      *.desktop)
        u=$(sed -nE 's/^(URL|Exec)=//p' "$f" | head -1 | grep -oE '(file://|https?://)[^"'\'' ]+|/[^"'\'' ]+\.(html?|txt)' | head -1)
        case $u in
          file://*) u=${u#file://}; [[ -f $u ]] && { echo "$u"; return 0; } ;;
          http*)
            { curl -fsSL --max-time 8 "$u" || wget -qO- --timeout=8 "$u" || fetch -qo - -T 8 "$u"; } >"$d" 2>/dev/null </dev/null
            [[ -s $d ]] && { echo "$d"; return 0; } ;;
          /*) [[ -f $u ]] && { echo "$u"; return 0; } ;;
        esac ;;
    esac
  done
  return 1
}

# cc_lines CONFIG EXAMPLE: "KEY<TAB>OWN<TAB>line" for every line that is not a comment (OWN 1: the example lacks the line)
cc_lines() {
  LC_ALL=C awk '
    function clean(l) { sub(/\r$/, "", l); sub(/^[ \t]+/, "", l); sub(/[ \t]+#[ \t].*$/, "", l); sub(/[ \t]+$/, "", l); return l }
    FNR == 1 { f++ }
    { l = clean($0) }
    l == "" || l ~ /^#/ { next }
    f == 1 { EX[l] = 1; next }
    { if (match(l, /^(export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*\+?=/)) { k = substr(l, RSTART, RLENGTH); sub(/^export[ \t]+/, "", k); sub(/\+?=$/, "", k) }
      else if (!open) k = "-"
      print k "\t" (l in EX ? 0 : 1) "\t" l
      if (l ~ /=\(/ && l !~ /\)[ \t]*$/) open = 1; else if (open && l ~ /\)[ \t]*$/) open = 0 }' "$2" "$1"
}

# cc_want OS: what the modules do by themselves, as "name<TAB>value<TAB>module": the settings they make ("want NAME
# VALUE" in the ssh and sysctl modules), then, with no value, the setting names and paths the modules handle
cc_want() {
  local d=$CC_REPO f; [[ $1 == freebsd ]] && d=$CC_REPO/freebsd
  for f in "$d"/30-*.sh "$d"/90-*.sh; do
    [[ -f $f ]] || continue
    LC_ALL=C sed -nE 's/^[[:space:]]*want(_at_most|_at_least)?[[:space:]]+([A-Za-z][A-Za-z0-9_.]+)[[:space:]]+"?([A-Za-z0-9.,_-]+)"?([[:space:]].*)?$/\2\t\3/p' "$f" | sed "s|\$|\t${f#"$CC_REPO"/}|"
  done
  # set by code of their own: ptrace_scope is raised to 1 and never lowered
  [[ $1 == linux ]] && printf 'kernel.yama.ptrace_scope\t1\t90-sysctl.sh\n'
  for f in "$d"/[0-9]*-*.sh; do
    LC_ALL=C grep -oE '(/[a-z][A-Za-z0-9_.+-]*){2,}|[A-Za-z][A-Za-z0-9]*([a-z][A-Z]|_)[A-Za-z0-9_]*|[a-z]+(\.[a-z0-9_]+){2,}' "$f" | sort -u | sed "s|^\(.*\)\$|\1\t\t${f#"$CC_REPO"/}|"
  done
}

# cc_accounts CONFIG: the config's account lists, and (on this machine) what lib/self-user.sh says about CURRENT_USER
cc_accounts() {
  LC_ALL=C bash -c 'set +u; . "$1" >/dev/null 2>&1 </dev/null; . "$2"
    printf "C\t%s\n" "$CURRENT_USER"; for x in "${AUTHORIZED_ADMINS[@]}"; do printf "a\t%s\n" "$x"; done; for x in "${AUTHORIZED_USERS[@]}"; do printf "u\t%s\n" "$x"; done
    for x in "${NEW_USERS[@]}"; do printf "n\t%s\n" "${x%%:*}"; done
    if [[ $4 != 1 ]]; then self_pick "$CURRENT_USER" "$3"; printf "N\t%s\nB\t%s\n" "$SELF_NOTE" "$SELF_BAD"; fi' _ "$1" "$CC_LIB/self-user.sh" "${SUDO_USER:-${DOAS_USER:-$(logname 2>/dev/null || id -un)}}" "$CC_OFF" 2>/dev/null
}
cc_example_names() { LC_ALL=C bash -c 'set +u; . "$1" >/dev/null 2>&1 </dev/null; printf "%s\n" "$CURRENT_USER" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; for e in "${GROUP_ADD[@]}"; do printf "%s\n" "${e%%:*}"; done' _ "$1" 2>/dev/null; }

# cc_rset: part 3, in a subshell of its own: README_SETTINGS read as the run reads it (rset_load), nothing written.
# Prints one problem a line.
cc_rset() {
  local cfg=$1 os=$3   # $2, the README text, is not needed here
  (
    set +u; shopt -s extglob
    if [[ $os == freebsd ]]; then . "$CC_REPO/freebsd/lib/common.sh"; else . "$CC_REPO/lib/common.sh"; fi
    . "$CC_LIB/apps.sh"
    set +u; . "$cfg" >/dev/null 2>&1 </dev/null; set +u
    (( ${#README_SETTINGS[@]} )) || exit 0
    local orig=("${README_SETTINGS[@]}")
    # another machine's config: this machine's files say nothing about it
    [[ $CC_OFF == 1 ]] && README_SETTINGS=("${README_SETTINGS[@]/|*([[:space:]])\//| /nonexistent-cc/}")
    rset_load >/dev/null 2>&1; _app_reset
    README_SETTINGS=("${orig[@]}")
    local i e k o n r sec leaf v now p ports closes="" svc want allow sshd_keys
    allow=" ${UFW_ALLOW[*]-} ${FW_ALLOW[*]-} "
    for i in "${!RSET_ACT[@]}"; do [[ ${RSET_ACT[i]} == closes ]] && closes+=" ${RSET_SVC[i]} "; done
    for i in "${!RSET_ACT[@]}"; do
      RSET_FILE[i]=${RSET_FILE[i]#/nonexistent-cc}
      e="entry $i ($(_app_mask <<<"${RSET_SVC[i]:-?} | ${RSET_FILE[i]:-?} | ${RSET_KEY[i]:-?}" 2>/dev/null || echo "${RSET_SVC[i]:-?} | ${RSET_FILE[i]:-?} | ${RSET_KEY[i]:-?}"))"
      k=${RSET_KEY[i]}; r=${RSET_REAL[i]}; svc=${RSET_SVC[i]}
      if [[ -n ${RSET_ERR[i]} ]]; then
        if [[ $CC_OFF == 1 ]] && [[ ${RSET_ERR[i]} =~ ^(there\ is\ no\ such\ file|this\ is\ a\ folder|this\ is\ no\ text\ file|how\ this\ file\ is\ written|there\ is\ no\ account|there\ is\ no\ group|this\ folder\ is\ not\ only|.*stands\ in\ a\ section\ here|.*is\ in\ no\ section\ here) ]]; then
          # another machine: only what can be told without its files
          # a kernel setting: the name tells it; a key the file lacks yet is no problem, and it opens and closes no port
          if [[ ${RSET_ERR[i]} == there\ is\ no\ such\ file ]] && rset_sysctl_file "${RSET_FILE[i]}"; then
            [[ $k == -* ]] || rset_sysctl_name "$k" || echo "$e: $k is no name of a kernel setting (they start with net., kernel., fs., vm., security., kern., hw., dev., debug. or user.): check the name"
            continue; fi
          o=${k##*/}; o=${o##*]}; o=${o,,}; n=${o//[^a-z0-9]/}
          IFS='|' read -r _ _ _ v _ <<<"${orig[i-1]//\\|/}"; rset_trim "$v"; v=$REPLY
          if [[ $n =~ (port|listen|bind) && ! $o =~ (port|ports|listen|bind|sockets?|address|addr|interfaces?)[0-9]*$ && $closes != *" $svc "* && ${v,,} =~ ^[\"\']?(-1|0|off|no|none|false|undef)[\"\']?\;?$ ]]; then
            echo "$e: this closes the port the program has now, and the run does not take it for a change of port: the change would be put back - add '$svc | - | closes PORT'"; fi
          continue
        fi
        echo "$e: ${RSET_ERR[i]}"; continue
      fi
      case ${RSET_ACT[i]} in set|add|drop) ;; arg|rc|prop) ;; *) continue ;; esac
      # a kernel setting the kernel knows (or, for another machine, written like one): the run adds it to the file and sets it
      # live; it opens and closes no port
      [[ -n ${RSET_SYS[i]:-} ]] || rset_sysctl_file "${RSET_FILE[i]}" || rset_sysctl_file "$r" && continue
      # (section/key in an ini file is read as [section]key by rset_parse itself)
      # [section]key: the file has no such section
      if [[ ${RSET_SHAPE[i]} =~ ^(ini|unit)$ && $k == \[*\]* && -f $r && ${RSET_WHERE[i]} != unit ]]; then sec=${k#[}; sec=${sec%%]*}
        LC_ALL=C grep -qiE "^[[:space:]]*\[[[:space:]]*$(rset_regex "$sec")[[:space:]]*\]" "$r" || { echo "$e: $r has no section [$sec]; its sections: $(LC_ALL=C grep -oE '^[[:space:]]*\[[^]]+\]' "$r" | tr -d ' \t' | sort -u | paste -sd' ' -)"; continue; }
      fi
      # a key the file does not have, not even in a comment
      if [[ ${RSET_ACT[i]} == set && -f $r && -n ${RSET_ED[i]} && ${RSET_SHAPE[i]} != sh ]] && ! _app_x "${RSET_ED[i]}" get "$r" "$k" >/dev/null 2>&1; then
        leaf=${k##*/}; leaf=${leaf##*]}; leaf=${leaf#\$Conf\{}; leaf=${leaf%\}}
        # sshd: a key it knows (sshd -T) is written where sshd reads it first; only a name it does not know is a problem
        if [[ $r == */ssh/sshd_config || $r == */ssh/sshd_config.d/* ]] && [[ -n ${sshd_keys=$(PATH=$PATH:/usr/sbin sshd -T 2>/dev/null | awk '{ print $1 }')} ]]; then
          grep -qxiF -- "$leaf" <<<"$sshd_keys" || echo "$e: sshd knows no $leaf (sshd -T does not list it): check the name"
        else LC_ALL=C grep -qiwF -- "$leaf" "$r" || echo "$e: $r has no $leaf, not even in a comment: check the name and where it stands (a new line would be written)"; fi
      fi
      # ports: a setting that moves or closes a port, where the run does not see it
      o=${k##*/}; o=${o##*]}; o=${o,,}; n=${o//[^a-z0-9]/}
      [[ ${RSET_ACT[i]} == drop ]] && continue
      now=$(rset_present "$i" 2>/dev/null); v=${RSET_VAL[i]}
      if [[ $n =~ (port|listen|bind) && ! ( $o =~ (port|ports|listen|bind|sockets?|address|addr|interfaces?)[0-9]*$ || $o == -p || $o =~ ^(listen|bind)|listen[-_]?(on|address|addr) ) && $closes != *" $svc "* ]]; then
        ports=""; for p in $(rset_ports "$now"); do rset_ports "$v" | grep -qx "$p" || ports+=" $p"; done
        [[ -n $ports ]] && echo "$e: this closes port${ports} and the run does not take $k for a change of port: the change would be put back - add '$svc | - | closes${ports}'"
      elif [[ $o =~ (port|ports|listen|bind|sockets?|address|addr|interfaces?)[0-9]*$ && ! ${v,,} =~ (127\.0\.0\.1|localhost|::1|unix) ]]; then
        for p in $(rset_ports "$v"); do (( p > 0 && p < 65536 )) || continue; rset_ports "$now" | grep -qx "$p" && continue
          [[ $allow == *[!0-9]"$p"[!0-9]* ]] || echo "$e: this opens port $p, which no UFW_ALLOW or FW_ALLOW line lets in - add it there when other machines use it, or say so in a comment"
        done
      fi
    done
  ) 2>/dev/null
}

# cc_ports CONFIG OS: part 4, in a subshell of its own: a port the config opens in its firewall list (UFW_ALLOW, FW_ALLOW)
# while a setting of the config, or the default of one it leaves out, would close the program behind it to other
# machines. An explicit local-only setting wins in the run, with a red line (listen_stays): the config says both. A default
# no longer closes it (the run keeps the address because of the port), but the config should say so. One line a problem.
cc_ports() {
  local cfg=$1 os=$2
  (
    set +u
    if [[ $os == freebsd ]]; then . "$CC_REPO/freebsd/lib/common.sh"; else . "$CC_REPO/lib/common.sh"; fi
    set +u; . "$cfg" >/dev/null 2>&1 </dev/null; set +u
    (( ${#UFW_ALLOW[@]} + ${#FW_ALLOW[@]} )) || exit 0
    local lst=UFW_ALLOW x p e n; [[ $os == freebsd ]] && lst=FW_ALLOW
    lo() { [[ $1 =~ ^(tcp://|http://)?(127\.[0-9.]*|localhost|\[?::1\]?)([:/]|$) ]]; }
    both() { # SETTING PROGRAM PORT...: the config's own setting keeps PROGRAM to this machine
      local s=$1 g=$2 p; shift 2
      for p; do listen_port_allowed "$p" || continue
        echo "$s keeps $g to this machine, and $REPLY opens its port $p: the config says both - the run narrows it as $s asks; take out the one the README does not want"; return; done; }
    dflt() { # OPTION WANT PROGRAM PORT...: the option is not WANT, so its default closes PROGRAM
      local o=$1 w=$2 g=$3 p; shift 3
      for p; do listen_port_allowed "$p" || continue
        echo "$REPLY opens port $p, and $o is not \"$w\": its default would close $g to other machines - the run keeps it open because of the port; write $o=\"$w\" when the README has other machines use it, else take the port out of $lst"; return; done; }
    for x in "${DATABASES_LOCAL_ONLY[@]}"; do
      case ${x,,} in mongod) p=27017 ;; elasticsearch|opensearch) p=9200 ;; couchdb) p=5984 ;; pgbouncer) p=6432 ;; activemq) p="61616 8161" ;; nats-server) p=4222 ;; *) continue ;; esac
      both "DATABASES_LOCAL_ONLY=($x)" "$x" $p
    done
    if (( ${#NUT_LISTEN[@]} )); then n=1; for x in "${NUT_LISTEN[@]}"; do lo "$x" || n=0; done; (( n )) && both "NUT_LISTEN=(${NUT_LISTEN[*]})" upsd 3493; fi
    lo "${CLAMAV_TCP_ADDR:-}" && both "CLAMAV_TCP_ADDR=\"$CLAMAV_TCP_ADDR\"" clamd 3310
    lo "${KIBANA_LISTEN:-}" && both "KIBANA_LISTEN=\"$KIBANA_LISTEN\"" Kibana 5601
    lo "${LOKI_LISTEN:-}" && both "LOKI_LISTEN=\"$LOKI_LISTEN\"" Loki 3100
    lo "${GRAPHITE_CARBON_LISTEN:-}" && both "GRAPHITE_CARBON_LISTEN=\"$GRAPHITE_CARBON_LISTEN\"" carbon 2003 2004
    for e in PROMETHEUS_LISTEN:Prometheus NODE_EXPORTER_LISTEN:node_exporter ALERTMANAGER_LISTEN:Alertmanager; do
      n=${e%%:*}; x=${!n:-}; lo "$x" && [[ $x =~ :([0-9]+)$ ]] && both "$n=\"$x\"" "${e#*:}" "${BASH_REMATCH[1]}"; done
    [[ ${I2PD_PROXY_LOCAL,,} == yes ]] && both 'I2PD_PROXY_LOCAL="yes"' "the i2pd proxies" 4444 4447
    [[ ${ASTERISK_ADMIN_LOCAL,,} == yes ]] && both 'ASTERISK_ADMIN_LOCAL="yes"' "Asterisk's manager and web server" 5038 8088
    [[ ${BURP_STATUS_OPEN:-} == [Nn]* ]] && both "BURP_STATUS_OPEN=\"$BURP_STATUS_OPEN\"" "Burp's status port" 4972
    [[ ${PG_HARDEN:-yes} == [Nn][Oo] || ${PG_NETWORK:-no} == [Yy][Ee][Ss] ]] || dflt PG_NETWORK yes PostgreSQL 5432
    [[ $os == freebsd || ${MYSQL_HARDEN:-yes} == [Nn][Oo] || ${MYSQL_NETWORK:-no} == [Yy][Ee][Ss] ]] || dflt MYSQL_NETWORK yes MariaDB/MySQL 3306
    [[ ${MEMCACHED_FIX:-yes} == [Nn][Oo] || ${MEMCACHED_REMOTE:-no} == [Yy][Ee][Ss] ]] || dflt MEMCACHED_REMOTE yes memcached 11211
    lo "${APCUPSD_NISIP:-127.0.0.1}" && dflt APCUPSD_NISIP 0.0.0.0 "apcupsd's status port" 3551
    [[ ${RABBITMQ_MGMT_REMOTE:-no} == [Yy][Ee][Ss] ]] || dflt RABBITMQ_MGMT_REMOTE yes "RabbitMQ's management page" 15672
    [[ ${SNAPSERVER_CONTROL_ANY:-no} == [Yy][Ee][Ss] ]] || dflt SNAPSERVER_CONTROL_ANY yes "Snapcast's control port" 1705
    [[ ${BIND_REMOTE_CONTROL:-no} == [Yy][Ee][Ss] ]] || dflt BIND_REMOTE_CONTROL yes "BIND's rndc" 953
    [[ ${OPENHAB_CONSOLE_REMOTE:-no} == [Yy][Ee][Ss] ]] || dflt OPENHAB_CONSOLE_REMOTE yes "openHAB's console" 8101
    return 0
  ) 2>/dev/null
}

cc_main() {
  local cfg="" readme="${CP_README:-}" os="" ex text out tmp line n=0 m=0 g pg x
  CC_OFF=0
  while (( $# )); do
    case $1 in
      --config) cfg=${2:-}; shift ;; --config=*) cfg=${1#*=} ;;
      --readme) readme=${2:-}; shift ;; --readme=*) readme=${1#*=} ;;
      --os) os=${2:-}; shift ;; --os=*) os=${1#*=} ;;
      --offline) CC_OFF=1 ;;
      -h|--help) sed -n '2,8p' "${BASH_SOURCE[0]}"; return 0 ;;
      *) echo "config check: unknown option $1"; sed -n '2,8p' "${BASH_SOURCE[0]}"; return 2 ;;
    esac; shift
  done
  [[ -n $os ]] || { [[ $(uname -s) == FreeBSD ]] && os=freebsd || os=linux; }
  ex=$CC_REPO/config.conf.example; [[ $os == freebsd ]] && ex=$CC_REPO/freebsd/config.conf.example
  if [[ -z $cfg ]]; then cfg=${CP_CONFIG:-}; [[ -n $cfg ]] || { [[ $os == freebsd ]] && cfg=$CC_REPO/freebsd/config.conf || cfg=$CC_REPO/config.conf; }; fi
  [[ -f $cfg ]] || { echo "${CC_RED}${CC_B}config check: no config $cfg${CC_R}"; return 2; }
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/cc.XXXXXX") || return 2
  [[ -n $readme ]] || readme=$(cc_find_readme "$tmp") || readme=""
  if [[ -z $readme || ! -f $readme ]]; then
    echo "${CC_RED}${CC_B}config check: no README found${readme:+ ($readme)} - save the README page as a file and run: bash $CC_LIB/config-check.sh --readme FILE${CC_R}"
    echo "${CC_RED}${CC_B}config check: README not found, nothing compared${CC_R}"; rm -rf "$tmp"; return 2
  fi
  text=$(cc_text "$readme"); printf '%s\n' "$text" >"$tmp/readme"
  cc_lines "$cfg" "$ex" >"$tmp/cfg"
  sed -nE 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)\+?=.*/\2/p' "$ex" | sort -u >"$tmp/keys"
  cc_want "$os" >"$tmp/want"
  LC_ALL=C awk -v FREEBSD="$([[ $os == freebsd ]] && echo 1 || echo 0)" -f "$CC_LIB/config-check.awk" "$tmp/cfg" "$tmp/keys" "$tmp/want" "$tmp/readme" >"$tmp/out" 2>"$tmp/err"
  [[ -s $tmp/err ]] && { echo "${CC_RED}config check: the README could not be read:${CC_R}"; sed 's/^/  /' "$tmp/err"; }

  echo "${CC_B}== Config check: README $readme against $cfg${CC_R}"
  # ---------- 1 ----------
  n=$(grep -c '^U' "$tmp/out")
  echo "${CC_B}1. README sentences that no config line covers ($n), word for word:${CC_R}"
  pg=""
  while IFS=$'\t' read -r x g line miss keys; do
    [[ $g == "$pg" ]] || { [[ $g == - ]] && echo "  [no program named]" || echo "  [$g]"; pg=$g; }
    echo "    \"$line\""
    echo "       not in the config: $miss  -> could go in: $keys"
    while IFS=$'\t' read -r x g2 line2 miss2 _; do [[ $g2 == "$g" && $miss2 == "$miss" ]] && echo "       said again: \"$line2\""; done < <(grep '^R' "$tmp/out")
  done < <(grep '^U' "$tmp/out" | sort -t$'\t' -k2,2 -s)
  (( n )) || echo "  none"
  if grep -q '^D' "$tmp/out"; then
    echo "  taken as done by the scripts anyway, read them once:"
    while IFS=$'\t' read -r x line g; do echo "    \"$line\"   <- $g"; done < <(grep '^D' "$tmp/out")
  fi
  # ---------- 2 ----------
  echo "${CC_B}2. Accounts:${CC_R}"
  local -A rd=() cfa=() cfu=() cfn=() exn=(); local self="" cur="" note="" bad="" k2 v2 p2=()
  while IFS=$'\t' read -r x g line; do [[ $x == A ]] && { [[ $g == self ]] && self=$line || rd[$line]=$g; }; done <"$tmp/out"
  while IFS=$'\t' read -r k2 v2; do
    case $k2 in C) cur=$v2 ;; a) [[ -n $v2 ]] && cfa[$v2]=1 ;; u) [[ -n $v2 ]] && cfu[$v2]=1 ;; n) [[ -n $v2 ]] && cfn[$v2]=1 ;; N) note=$v2 ;; B) bad=$v2 ;; esac
  done < <(cc_accounts "$cfg")
  while IFS= read -r x; do [[ -n $x ]] && exn[$x]=1; done < <(cc_example_names "$ex")
  if [[ -n $self && $cur != "$self" ]]; then p2+=("CURRENT_USER is '${cur}', but the README says you are $self - write CURRENT_USER=\"$self\""); fi
  [[ -n $bad ]] && p2+=("$bad")
  [[ -n $note && -z $bad ]] && p2+=("$note")
  local inr lowtext=" ${text,,} "
  for x in "$cur" "${!cfa[@]}" "${!cfu[@]}"; do
    [[ -n $x && -n ${exn[$x]:-} && -z ${rd[$x]:-} && -z ${cfn[$x]:-} ]] || continue
    [[ $lowtext =~ [^a-z0-9_]${x,,}[^a-z0-9_] ]] && continue
    [[ $CC_OFF == 1 ]] || ! id "$x" >/dev/null 2>&1 || continue
    [[ " ${p2[*]-} " == *"'$x' is still"* ]] || p2+=("'$x' is still the example config's name: the README does not name it$([[ $CC_OFF == 1 ]] || echo " and there is no such account here") - take it out")
  done
  if (( ${#rd[@]} )); then
    for x in "${!rd[@]}"; do
      if [[ ${rd[$x]} == admin ]]; then [[ -n ${cfa[$x]:-} ]] || p2+=("$x is an administrator in the README but not in AUTHORIZED_ADMINS$([[ -n ${cfu[$x]:-} ]] && echo " (it is in AUTHORIZED_USERS)")")
      else [[ -n ${cfa[$x]:-} ]] && p2+=("$x is an ordinary user in the README but in AUTHORIZED_ADMINS")
        [[ -n ${cfu[$x]:-} || -n ${cfa[$x]:-} ]] || p2+=("$x is a user in the README but in no list (AUTHORIZED_USERS)"); fi
    done
    for x in "${!cfa[@]}" "${!cfu[@]}"; do
      [[ -n ${rd[$x]:-} || -n ${cfn[$x]:-} || $x == "$self" ]] && continue
      [[ " ${p2[*]-} " == *"'$x' is still"* ]] && continue
      inr=""; [[ $lowtext =~ [^a-z0-9_]${x,,}[^a-z0-9_] ]] && inr=" (it is in the text, not in the lists: a new account belongs in NEW_USERS too)"
      p2+=("$x is in $([[ -n ${cfa[$x]:-} ]] && echo AUTHORIZED_ADMINS || echo AUTHORIZED_USERS) but not in the README's lists$inr")
    done
  else p2+=("the README's lists of administrators and users were not found: compare AUTHORIZED_ADMINS and AUTHORIZED_USERS by hand"); fi
  for x in "${p2[@]}"; do echo "  ${CC_RED}- $x${CC_R}"; done
  (( ${#p2[@]} )) || echo "  none"
  # ---------- 3 ----------
  echo "${CC_B}3. README_SETTINGS lines that cannot be read as written:${CC_R}"
  local p3=(); mapfile -t p3 < <(cc_rset "$cfg" "$text" "$os" </dev/null)
  for x in "${p3[@]}"; do echo "  ${CC_RED}- $x${CC_R}"; done
  (( ${#p3[@]} )) || echo "  none"
  # ---------- 4 ----------
  echo "${CC_B}4. Ports the config opens while it, or its default, closes the program behind them:${CC_R}"
  local p4=(); mapfile -t p4 < <(cc_ports "$cfg" "$os" </dev/null)
  for x in "${p4[@]}"; do echo "  ${CC_RED}- $x${CC_R}"; done
  (( ${#p4[@]} )) || echo "  none"
  m=$(( ${#p2[@]} + ${#p3[@]} + ${#p4[@]} ))
  line="config check: $n README sentences not covered, $m problems"
  if (( n || m )); then echo "${CC_RED}${CC_B}$line${CC_R}"; else echo "${CC_B}$line${CC_R}"; fi
  rm -rf "$tmp"
  (( n || m )) && return 1; return 0
}

[[ ${BASH_SOURCE[0]} == "$0" ]] && { cc_main "$@"; exit; }
