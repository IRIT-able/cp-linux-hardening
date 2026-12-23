#!/usr/bin/env bash
# freebsd/lib/audit.sh - pure helpers for freebsd/full-audit.sh (text in, text out; no system changes).
# Kept apart so freebsd/tests/test-audit.sh can feed them sample files on any machine.

# logcat FILE: print a log whatever newsyslog compressed it with (J=bzip2, X=xz, Z=gzip, Y=zstd).
logcat() {
  case $1 in
    *.gz|*.Z) zcat "$1" ;;
    *.bz2) bzcat "$1" ;;
    *.xz|*.lzma) xzcat "$1" ;;
    *.zst) zstdcat -q "$1" ;;
    *) cat "$1" ;;
  esac 2>/dev/null
}
# log_family DIR BASE: the log and its rotations (auth.log auth.log.0 auth.log.0.bz2 ...), oldest first.
log_family() {
  local d=$1 b=$2 f n
  # Sorted by the number right after the log's own name: the path and the name can hold any number of dots (messages.0.bz2).
  for f in "$d/$b".[0-9]*; do [[ -f $f ]] && { n=${f#"$d/$b".}; printf '%s\t%s\n' "${n%%[!0-9]*}" "$f"; }; done | sort -k1,1nr | cut -f2-
  [[ -f $d/$b ]] && echo "$d/$b"
}

# ids_parse: stdin "freebsd-update IDS" output -> "path<TAB>what" (what: hash, uid, gid, mode, flags, type, link, other)
ids_parse() {
  awk '
    /^\// && /, but should/ {
      p = $1; w = "other"
      if ($0 ~ /has SHA256 hash/) w = "hash"
      else if ($0 ~ /has uid/) w = "uid"
      else if ($0 ~ /has gid/) w = "gid"
      else if ($0 ~ /has perm|has mode/) w = "mode"
      else if ($0 ~ /has flags/) w = "flags"
      else if ($0 ~ /is a (regular file|directory|symlink)/) w = "type"
      else if ($0 ~ /links? to/) w = "link"
      print p "\t" w
    }'
}

# failed_login_ips: stdin auth.log text -> "count ip" for failed or invalid SSH/PAM logins, most first.
failed_login_ips() {
  grep -E 'Failed (password|keyboard-interactive/pam|publickey|none)|Invalid user|[Aa]uthentication error for|Disconnected from (invalid|authenticating) user|maximum authentication attempts|Connection closed by (invalid|authenticating) user' |
    grep -oE ' from [0-9a-fA-F:.]+' | awk '{print $2}' | sed 's/[.:]$//' | sort | uniq -c | sort -rn
}

# doas_rule_parse LINE -> "action<TAB>options<TAB>identity<TAB>target<TAB>cmd" (empty for comments/blank lines)
doas_rule_parse() {
  awk '
    { sub(/#.*/, ""); if ($0 ~ /^[ \t]*$/) next
      act = $1; opts = ""; i = 2
      while (i <= NF) {
        if ($i == "nopass" || $i == "nolog" || $i == "persist" || $i == "keepenv" || $i == "insult") { opts = opts (opts ? "," : "") $i; i++; continue }
        if ($i == "setenv") { opts = opts (opts ? "," : "") "setenv"; while (i <= NF && $i != "}") i++; i++; continue }
        break
      }
      id = $i; i++; tgt = ""; cmd = ""
      if ($i == "as") { tgt = $(i + 1); i += 2 }
      if ($i == "cmd") { cmd = $(i + 1) }
      print act "\t" opts "\t" id "\t" tgt "\t" cmd }' <<<"$1"
}

# mode_has MODE BIT: MODE is octal (e.g. 4755), BIT one of suid sgid sticky ow (other-write)
mode_has() {
  local m=$((8#${1:-0}))
  case $2 in
    suid) (( m & 8#4000 )) ;; sgid) (( m & 8#2000 )) ;; sticky) (( m & 8#1000 )) ;; ow) (( m & 8#0002 )) ;;
    *) return 1 ;;
  esac
}

# value_ok ACTUAL WANT: WANT is "N", ">=N", "<=N", "~text" (contains) or "a|b" (any of, case-insensitive)
value_ok() {
  local a=$1 w=$2
  case $w in
    '>='*) [[ $a =~ ^-?[0-9]+$ ]] && (( a >= ${w#>=} )) ;;
    '<='*) [[ $a =~ ^-?[0-9]+$ ]] && (( a <= ${w#<=} )) ;;
    '~'*) [[ $a == *"${w#\~}"* ]] ;;
    *'|'*) local x; IFS='|' read -ra xs <<<"$w"; for x in "${xs[@]}"; do [[ ${a,,} == "${x,,}" ]] && return 0; done; return 1 ;;
    *) [[ ${a,,} == "${w,,}" ]] ;;
  esac
}

# mtree_parse: stdin "mtree -e -p ROOT -f SPEC" output, ROOT as $1 -> "path<TAB>difference" (missing entries skipped)
mtree_parse() {
  awk -v root="$1" '
    function full(p) { sub(/^\.\//, "", p); sub(/^\.$/, "", p); return (root == "/" ? "/" : root "/") p }
    /^[^ \t].*:[ \t]*$/ { cur = $0; sub(/:[ \t]*$/, "", cur); next }
    /^[^ \t][^:]*:[ \t]+[a-z]/ { p = $0; sub(/:.*/, "", p); d = $0; sub(/^[^:]*:[ \t]+/, "", d); if (d !~ /missing/) print full(p) "\t" d; next }
    /^[ \t]+[a-z]/ && cur != "" { d = $0; gsub(/^[ \t]+|[ \t]+$/, "", d); print full(cur) "\t" d; next }
    / missing/ { next }'
}

# inventory_classify: stdin inventory lines "mtime<TAB>mode<TAB>uid<TAB>gid<TAB>user<TAB>group<TAB>flags<TAB>size<TAB>type<TAB>path"
# -> "category<TAB>path<TAB>detail" for suid, sgid, ww (world-writable file), wwdir (world-writable dir without sticky),
#    unowned, flags (immutable/append-only)
inventory_classify() {
  awk -F'\t' '
    function oct(s,   v, i) { v = 0; for (i = 1; i <= length(s); i++) v = v * 8 + substr(s, i, 1); return v }
    NF < 10 { next }
    {
      m = oct($2); t = $9; p = $10
      for (i = 11; i <= NF; i++) p = p "\t" $i
      if (t == "Regular File" && int(m / 2048) % 2) print "suid\t" p "\t" $2 " " $5 ":" $6
      if (t == "Regular File" && int(m / 1024) % 2) print "sgid\t" p "\t" $2 " " $5 ":" $6
      if (t == "Regular File" && int((m % 8) / 2) % 2) print "ww\t" p "\t" $2 " " $5
      if (t == "Directory" && int((m % 8) / 2) % 2 && !(int(m / 512) % 2)) print "wwdir\t" p "\t" $2
      if ($5 ~ /^[0-9]+$/ || $6 ~ /^[0-9]+$/) print "unowned\t" p "\t" $5 ":" $6
      if ($7 ~ /(^|,)(schg|schange|simmutable|sappnd|sappend|uchg|uchange|uimmutable|uappnd|uappend|sunlnk|sunlink|uunlnk|uunlink)(,|$)/) print "flags\t" p "\t" $7
    }'
}

# pf_pass_ports: stdin "pfctl -sr" (expanded rules) -> "port<TAB>rule" for every inbound pass rule with a port;
# "any<TAB>rule" for an inbound pass rule with no port at all (passes everything).
pf_pass_ports() {
  awk '
    $1 != "pass" { next }
    / out / { next }
    {
      found = 0
      for (i = 1; i <= NF; i++) if ($i == "port") {
        if ($(i + 1) == "=") { print $(i + 2) "\t" $0; found = 1 }
        else if ($(i + 2) == ":" || $(i + 2) == "><" || $(i + 2) == "<>") { print $(i + 1) ":" $(i + 3) "\t" $0; found = 1 }
        else if ($(i + 1) ~ /^[0-9A-Za-z_-]+(:[0-9]+)?$/) { print $(i + 1) "\t" $0; found = 1 }
      }
      if (!found && $0 !~ /proto (icmp|icmp6|ipv6-icmp)/ && $0 !~ / on lo[0-9]/) print "any\t" $0
    }'
}
