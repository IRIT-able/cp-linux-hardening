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

# ids_parse: stdin "freebsd-update IDS" output -> "path<TAB>what" (what: hash, uid, gid, mode, suid, flags, type, link,
# other). suid: the file has a set-user or set-group bit the release does not give it.
ids_parse() {
  awk '
    function special(m) { while (length(m) < 4) m = "0" m; return int(substr(m, length(m) - 3, 1) / 2) }
    /^\// && /, but should/ {
      p = $1; w = "other"
      if ($0 ~ /has SHA256 hash/) w = "hash"
      else if ($0 ~ /has uid|is owned by user id/) w = "uid"
      else if ($0 ~ /has gid|is owned by group id/) w = "gid"
      else if (match($0, /has [0-7]+ permissions/)) {
        a = substr($0, RSTART + 4, RLENGTH - 16); b = "0"
        if (match($0, /should have [0-7]+/)) b = substr($0, RSTART + 12, RLENGTH - 12)
        w = (special(a) > 0 && special(a) != special(b)) ? "suid" : "mode"
      }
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

# accepted_logins: stdin auth.log text -> the lines of accepted SSH logins. sshd 9.8 and later logs them as sshd-session.
accepted_logins() { grep -E 'sshd(-session|-auth)?\[[0-9]+\]: Accepted '; }

# web_attacks: stdin a web server's access log -> the requests that look like a web shell, a scan or an injection
web_attacks() {
  grep -iE '[?&](cmd|command|exec|shell|execute)=|[?&]c=(id|whoami|uname|ls|cat|ps|pwd|nc|sh)([^a-z0-9]|$)|/[^ "?]*(shell|c99|r57|b374k|wso|backdoor)[^ "?/]*\.(php|phtml|cgi|pl|jsp|asp)|\.\./|%2e%2e|/etc/(master\.)?passwd|union([+ ]|%20)+(all([+ ]|%20)+)?select|base64_|[=;|][^ "]*(wget|curl|fetch)([+]|%20)|nikto|sqlmap|nmap|masscan|gobuster|dirbuster|wpscan|hydra'
}

# sudoers_active FILE: its active lines. "#1001 ALL=..." is a rule for a user id and "#include" an include, not comments.
sudoers_active() { grep -Ev '^[[:space:]]*(#($|[^i0-9])|$)|^[[:space:]]*#[0-9][^=]*$' "$1"; }   # a rule has "=", "#1 note" is a comment
# sudoers_files FILE...: these files and every file they include, once each ("FILE<TAB>the file that includes it").
sudoers_files() {
  local -a q=() d; local f by l t seen=$'\n' n=0
  for f; do q+=("$f"$'\t'); done
  while (( n < ${#q[@]} && n < 200 )); do
    f=${q[n]%%$'\t'*}; by=${q[n]#*$'\t'}; n=$((n+1))
    [[ -f $f && $seen != *$'\n'"$f"$'\n'* ]] || continue
    seen+="$f"$'\n'; printf '%s\t%s\n' "$f" "$by"
    while IFS= read -r l; do
      t=$(sed -E 's/^[[:space:]]*[@#]include(dir)?[[:space:]]+//; s/[[:space:]]+$//; s/^"(.*)"$/\1/' <<<"$l")
      t=${t//%h/$(hostname -s 2>/dev/null)}; [[ $t == /* ]] || t=${f%/*}/$t
      if [[ $l =~ ^[[:space:]]*[@#]includedir ]]; then
        d=("$t"/*); for t in "${d[@]}"; do case ${t##*/} in *.*|*~) ;; *) q+=("$t"$'\t'"$f") ;; esac; done   # sudo skips these names
      else q+=("$t"$'\t'"$f"); fi
    done < <(grep -E '^[[:space:]]*[@#]include(dir)?[[:space:]]' "$f")
  done
}

# sshd_text_values FILE: "key value" (key in lower case) of the settings outside Match blocks, Include files read where
# they stand and the first value kept, as sshd does. For a config "sshd -T" refuses to load.
sshd_text_values() { _sshd_text "$1" 0 | awk '{ k = $1; if (k != "port" && k != "listenaddress" && k in s) next; s[k] = 1; print }'; }
_sshd_text() {
  local f=$1 k v g; (( $2 < 8 )) && [[ -f $f ]] || return 0
  while read -r k v; do
    v=${v#=}; v=${v# }; k=${k,,}
    case $k in
      ''|'#'*) ;;
      match) return 0 ;;
      include) for k in $v; do k=${k//\"/}; [[ $k == /* ]] || k=${1%/*}/$k; for g in $k; do _sshd_text "$g" $(( $2 + 1 )); done; done ;;
      *) printf '%s %s\n' "$k" "$v" ;;
    esac
  done < <(tr '=' ' ' <"$f"; echo)
}
# akf_expand PATTERN USER HOME UID: an AuthorizedKeysFile entry as sshd resolves it for that account
akf_expand() {
  local p=$1 o="" c
  while [[ -n $p ]]; do
    c=${p:0:2}
    case $c in %%) o+=%; p=${p:2} ;; %h) o+=$3; p=${p:2} ;; %u) o+=$2; p=${p:2} ;; %U) o+=$4; p=${p:2} ;; *) o+=${p:0:1}; p=${p:1} ;; esac
  done
  [[ $o == /* ]] && printf '%s\n' "$o" || printf '%s\n' "$3/$o"
}

# proc_rows: stdin "ps -axww -o pid,ppid,jid,user,lstart,args" -> "pid<TAB>ppid<TAB>jid<TAB>user<TAB>start<TAB>args" without
# kernel processes (children of process 0 other than init). "[name]" in args proves nothing: a program can empty its args.
proc_rows() {
  awk '$1 !~ /^[0-9]+$/ || $1 == 0 || ($2 == 0 && $1 != 1) { next }
       { l = $0; for (i = 0; i < 9; i++) sub(/^[ \t]*[^ \t]+/, "", l); sub(/^[ \t]+/, "", l)
         print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 " " $6 " " $7 " " $8 " " $9 "\t" l }'
}
# procstat_paths: stdin "procstat -hab" -> "pid<TAB>program file". No row, or "-": the file is gone or was replaced.
procstat_paths() { awk '$1 ~ /^[0-9]+$/ && match($0, /[0-9][ \t]+\/.*$/) { p = substr($0, RSTART + 1); sub(/^[ \t]+/, "", p); print $1 "\t" p }'; }
# proc_script ARGS: the script file a shell or interpreter was started with (its first argument that is no option)
proc_script() { awk '{ for (i = 2; i <= NF; i++) { if ($i ~ /^-[a-zA-Z]*c$/ || ($i ~ /^-[a-zA-Z]*e$/ && $1 !~ /sh$/)) exit; if ($i !~ /^-/) { print $i; exit } } }' <<<"$1"; }

# not_assignments FILE: the active lines of an rc.conf style file that hold more than settings (name=value, several on a
# line, escaped quotes and values over several lines included): they are commands, run as root every time a start script
# reads the file.
not_assignments() {
  awk '
    { s = $0; join = 0; bad = 0
      while (1) {
        if (!word) {                       # between two words
          sub(/^[ \t]+/, "", s)
          if (s == "" || s ~ /^#/) break
          if (s ~ /^;/) { s = substr(s, 2); continue }
          if (s ~ /^(export|readonly)[ \t]/) { sub(/^[a-z]+/, "", s); continue }
          if (!match(s, /^[A-Za-z_][A-Za-z0-9_]*=/)) { bad = 1; break }
          s = substr(s, RLENGTH + 1); word = 1; q = ""
        }
        fin = 0; n = length(s)
        for (i = 1; i <= n; i++) {
          c = substr(s, i, 1)
          if (q == "\047") { if (c == q) q = ""; continue }
          if (c == "\\") { if (i == n) join = 1; i++; continue }
          if (c == "`" || (c == "$" && substr(s, i + 1, 1) == "(" && substr(s, i + 2, 1) != "(")) { bad = 1; break }
          if (q != "") { if (c == q) q = ""; continue }
          if (c == "\"" || c == "\047") q = c
          else if (c ~ /[ \t;]/) { fin = 1; break }
          else if (c ~ /[&|<>()]/) { bad = 1; break }
        }
        if (bad) break
        if (fin) { word = 0; s = substr(s, i); continue }
        if (q == "" && !join) word = 0     # else the value goes on in the next line
        break
      }
      if (bad) { print; word = 0; q = "" } }' "$1"
}

# fs_split WHAT: stdin "mount -p"; WHAT is "read" (mount points the whole-disk pass reads) or "left" (the others)
fs_split() {
  awk -v w="$1" '$3 ~ /^(ufs|zfs|tmpfs|ext2fs)$/ { if (w == "read") print $2; next }
    $3 ~ /^(devfs|procfs|fdescfs|linprocfs|linsysfs|autofs|mqueuefs)$/ { next }
    w == "left" { print $2 " (" $3 ")" }' | sort -u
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
