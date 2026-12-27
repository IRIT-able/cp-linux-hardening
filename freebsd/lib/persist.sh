#!/usr/bin/env bash
# freebsd/lib/persist.sh - pure text helpers for 100-persistence.sh and 110-apps-desktop.sh (no system commands, so
# the offline tests can feed them sample files). Sourced after lib/common.sh.
# The regexes are POSIX ERE without \b (FreeBSD's grep and awk do not all understand it).

[[ -n "${CP_BSD_PERSIST_LOADED:-}" ]] && return 0
CP_BSD_PERSIST_LOADED=1

_W='(^|[^[:alnum:]_.-])'   # word start
# Lines that start a listener or a reverse shell: removed by the fixes (only from non-comment text).
# LISTEN_RE is the rule shared with Linux (lib/common.sh); here also inline Python, Perl, Ruby or PHP that opens a socket
# (other options may come first; "php -c FILE" only names a settings file).
_OPTS='([[:space:]]+-[^[:space:]]+)*[[:space:]]+-[a-zA-Z0-9]*'
BACKDOOR_RE="$LISTEN_RE|${_W}(python[0-9.]*${_OPTS}c|(perl|ruby)[0-9.]*${_OPTS}[eE]|php[0-9.]*${_OPTS}r)([[:space:]]|[\"'])[^#]*([Ss]ocket|pty\.spawn|fsockopen)|${_W}(perl|ruby)[0-9.]*([[:space:]]+-[^[:space:]]+)*[[:space:]]+-[Mr][^[:space:]]*[Ss]ocket[^#]*[[:space:]]-[a-zA-Z0-9]*[eE]|mkfifo[^#]*$_NCL"
# Suspicious but not certain: reported only.
_DL='(curl|wget|fetch)[[:space:]]'
SUS_RE="${_W}(nc|ncat|netcat|socat)([[:space:]]|$)|${_W}${_DL}[^|#]*\|[[:space:]]*(/[a-z/]*)?(ba|da|z|k|c|tc)?sh([[:space:];)&\"']|\$)|${_W}((ba|da|z|k)?sh[[:space:]]+-c|eval)[[:space:]]+[\"']?(\\\$\(|\`)[[:space:]]*(/[a-z/]*)?${_DL}|base64[[:space:]]+(-d|--decode)|${_W}b64decode|chmod[[:space:]]+[0-7]*[4-7][0-7]{3}[[:space:]]|chmod[[:space:]]+u?\+s|LD_PRELOAD|msfvenom|meterpreter|backdoor|keylog|${_W}(python[0-9.]*|perl)[[:space:]]+-[ce][[:space:]]"
# Programs whose listening socket means a shell or interpreter is waiting for connections.
LISTENER_PROG_RE='^(nc|ncat|netcat|nc\.[a-z]+|socat|sh|bash|dash|zsh|ksh|csh|tcsh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|lua[0-9.]*|tclsh[0-9.]*)$'

backdoor_lines() { # file -> "lineno:text" of active lines matching BACKDOOR_RE
  grep -nE "^[^#]*(${BACKDOOR_RE})" "$1" 2>/dev/null
}
strip_backdoor_stream() { # file -> stdout without the active backdoor lines
  grep -vE "^[^#]*(${BACKDOOR_RE})" "$1"
  (( $? < 2 ))                 # 1: no line is left, which is fine; 2: grep failed
}
has_active_lines() { # file: 0 if any line is not blank, a comment or a shebang
  grep -Eqv '^[[:space:]]*(#|$)' "$1" 2>/dev/null
}
lines_naming() { # file needle -> active lines that contain the fixed string
  grep -nF -- "$2" "$1" 2>/dev/null | grep -Ev '^[0-9]+:[[:space:]]*#'
}

# ---------- INI-style files (my.cnf, smb4.conf, lightdm.conf) ----------
# ini_get file section key -> value of the last active "key = value" in [section] (section match ignores case)
ini_get() {
  awk -v s="$2" -v k="$3" '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    /^[ \t]*\[/ { t = $0; sub(/^[ \t]*\[/, "", t); sub(/\].*$/, "", t); in_s = (tolower(t) == tolower(s)); next }
    /^[ \t]*[#;]/ { next }
    in_s { n = index($0, "="); kk = n ? substr($0, 1, n - 1) : $0; if (tolower(trim(kk)) == tolower(k)) v = n ? trim(substr($0, n + 1)) : "true" }
    END { print v }' "$1"
}
# ini_kv_set_stream file section key value [sep] -> stdout. Replaces the key (active, or the first commented copy) in
# the section, adds it at the end of the section, or adds the section at the end of the file. sep defaults to "=".
ini_kv_set_stream() {
  awk -v s="$2" -v k="$3" -v v="$4" -v sep="${5:-=}" '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    function keyof(line,   n, kk) { kk = line; sub(/^[ \t]*[#;]?[ \t]*/, "", kk); n = index(kk, "="); if (n) kk = substr(kk, 1, n - 1); return tolower(trim(kk)) }
    function flush_section() { if (in_s && !done) { for (i = 1; i <= nb; i++) print blank[i]; print k sep v; done = 1; nb = 0 } }
    /^[ \t]*\[/ {
      t = $0; sub(/^[ \t]*\[/, "", t); sub(/\].*$/, "", t)
      if (in_s && !done) { print k sep v; done = 1 }
      for (i = 1; i <= nb; i++) print blank[i]; nb = 0
      in_s = (tolower(t) == tolower(s)); if (in_s) seen = 1
      print; next
    }
    in_s && /^[ \t]*$/ { blank[++nb] = $0; next }
    { for (i = 1; i <= nb; i++) print blank[i]; nb = 0 }
    in_s && $0 !~ /^[ \t]*[#;]/ && index($0, "=") && keyof($0) == tolower(k) { if (!done) { print k sep v; done = 1 } next }
    in_s && !done && $0 ~ /^[ \t]*[#;]/ && index($0, "=") && keyof($0) == tolower(k) { print k sep v; done = 1; next }
    { print }
    END {
      if (in_s && !done) { print k sep v; done = 1 }
      for (i = 1; i <= nb; i++) print blank[i]
      if (!done) { print ""; print "[" s "]"; print k sep v }
    }' "$1"
}

# ---------- flat "key = value" / "key value" files (php.ini outside sections, vsftpd.conf, nginx, httpd.conf) ----------
flat_get() { # file key -> last active value ("key=value", "key = value" or "Key value"; case-insensitive key)
  awk -v k="$2" '
    /^[ \t]*[#;]/ { next }
    { line = $0; sub(/^[ \t]+/, "", line); n = split(line, a, /[ \t]*=[ \t]*|[ \t]+/); if (tolower(a[1]) == tolower(k)) { v = a[2]; sub(/;$/, "", v); sub(/^"/, "", v); sub(/"$/, "", v) } }
    END { print v }' "$1" 2>/dev/null
}
# flat_set_stream file key newline-text -> stdout: every active line for key becomes newline-text (once); the first
# commented copy is used if there is no active one; otherwise the text is appended.
flat_set_stream() {
  awk -v k="$2" -v nl="$3" '
    function keyof(line,   a) { sub(/^[ \t]*[#;]?[ \t]*/, "", line); split(line, a, /[ \t]*=[ \t]*|[ \t]+/); return tolower(a[1]) }
    { lines[NR] = $0; if ($0 !~ /^[ \t]*[#;]/ && keyof($0) == tolower(k)) active = 1 }
    END {
      for (i = 1; i <= NR; i++) {
        l = lines[i]; c = (l ~ /^[ \t]*[#;]/)
        if (keyof(l) == tolower(k) && ((!c && active) || (c && !active && !done))) { if (!done) { print nl; done = 1 } continue }
        print l
      }
      if (!done) print nl
    }' "$1"
}

# nginx: is "server_tokens off;" set in the http block or anywhere active?
nginx_tokens_off() { grep -Eq '^[[:space:]]*server_tokens[[:space:]]+off[[:space:]]*;' "$1" 2>/dev/null; }
# nginx_tokens_list FILE [main|top|inner] -> "top VALUE" or "inner VALUE" for every active server_tokens, and "inc main|top|inner
# PATTERN" for every include: main is outside every block of nginx.conf, top the http block itself, inner a server or
# location block (or stream, events ...). The second word says where FILE itself is included (top when left out).
nginx_tokens_list() {
  awk -v at="${2:-top}" '
    function lvl() { return at == "inner" ? at : at == "top" ? (d == 0 ? "top" : "inner") : d == 0 ? "main" : (d == 1 && B[1] == "http") ? "top" : "inner" }
    { l = $0; w = ""; q = ""
      for (i = 1; i <= length(l); i++) { c = substr(l, i, 1)
        if (q != "") { if (c == "\\") i++; else if (c == q) q = ""; st = st c; continue }
        if (c == "#" && (i == 1 || substr(l, i - 1, 1) ~ /[ \t;{}]/)) break
        if (c == "\"" || c == "\047") { q = c; st = st c }
        else if (c == "{") { sub(/^[ \t]+/, "", st); sub(/[ \t].*/, "", st); B[++d] = st; st = "" }
        else if (c == "}") { d--; st = "" }
        else if (c == ";") { sub(/^[ \t]+/, "", st); if (st ~ /^server_tokens[ \t]/) { sub(/^server_tokens[ \t]+/, "", st); sub(/[ \t]+$/, "", st); print lvl(), st }
          else if (st ~ /^include[ \t]/) { sub(/^include[ \t]+/, "", st); gsub(/["\047]|[ \t]+$/, "", st); print "inc", lvl(), st } st = "" }
        else st = st c }
      if (st != "") st = st " " }' "$1"
}
# nginx_state NGINX.CONF BASE -> the "top VALUE" and "inner VALUE" lines of it and of every file it includes, each judged by the
# place it is included from: a snippet inside one server block says nothing about the others.
nginx_state() {
  local -a todo=("main $1"); local -A seen=(); local e l p g n=0 IFS=$'\n'
  while (( n < ${#todo[@]} && n < 500 )); do
    e=${todo[n]}; n=$((n + 1)); [[ -n ${seen[$e]:-} ]] && continue; seen[$e]=1
    while IFS= read -r l; do
      [[ $l == inc\ * ]] || { echo "$l"; continue; }
      l=${l#inc }; p=${l#* }; [[ $p == /* ]] || p=$2/$p
      for g in $p; do [[ -f $g ]] && todo+=("${l%% *} $g"); done
    done < <(nginx_tokens_list "${e#* }" "${e%% *}")
  done
}
# nginx: every active server_tokens becomes "off"; "server_tokens off;" goes after "http {" when ADD is 1, or, without
# ADD, when the file has no such line at all. The { may stand on the next line.
nginx_tokens_stream() { # file [ADD]
  awk -v add="${2:-}" '
    { l[NR] = $0; if ($0 !~ /^[ \t]*#/ && $0 ~ /(^|[ \t;{])server_tokens[ \t]/) have = 1 }
    END {
      if (add == "") add = !have
      for (i = 1; i <= NR; i++) {
        x = l[i]
        if (have && x !~ /^[ \t]*#/) gsub(/server_tokens[ \t]+[^;]*;/, "server_tokens off;", x)
        n = 0
        if (add && !added && x !~ /^[ \t]*#/) {
          if (match(x, /(^|[ \t;}])http[ \t]*[{]/)) n = RSTART + RLENGTH - 1
          else if (open && match(x, /^[ \t]*[{]/)) n = RLENGTH
          if (x !~ /^[ \t]*$/) open = (x ~ /(^|[ \t;}])http[ \t]*(#.*)?$/)
        }
        if (!n) { print x; continue }
        r = substr(x, n + 1); added = 1
        if (r ~ /^[ \t]*(#.*)?$/) { print x; print "    server_tokens off;" } else { print substr(x, 1, n); print "    server_tokens off;"; print r }
      }
    }' "$1"
}
# conf_tree FILE BASE -> FILE and every file its include lines name, theirs too (nginx: "include X;", Apache: Include and
# IncludeOptional; names relative to BASE, wildcards, whole folders).
conf_tree() {
  local -a todo=("$1"); local -A seen=(); local f p g n=0 IFS=$'\n'
  while (( n < ${#todo[@]} && n < 500 )); do
    f=${todo[n]}; n=$((n + 1)); [[ -n ${seen[$f]:-} ]] && continue
    seen[$f]=1; echo "$f"
    while IFS= read -r p; do
      [[ $p == /* ]] || p=$2/$p
      [[ -d $p ]] && p=${p%/}/*
      for g in $p; do [[ -f $g ]] && todo+=("$g"); done
    done < <(sed -E 's/^[[:space:]]*#.*//; s/[[:space:]]#.*//' "$f" | awk '
      tolower($1) ~ /^include(optional)?$/ && !/;/ { $1 = ""; sub(/^ /, ""); gsub(/"/, ""); print; next }
      { n = split($0, S, /[;{}]/); for (i = 1; i < n; i++) if (S[i] ~ /^[ \t]*include[ \t]/) { x = S[i]; sub(/^[ \t]*include[ \t]+/, "", x); gsub(/["\047]|[ \t]+$/, "", x); print x } }')
  done
}
# Apache: ap_occ FILE KEY -> "top VALUE" or "inner VALUE" for every active line (inner: inside a <...> block);
# ap_set_stream FILE KEY VALUE [add]: all of them set to VALUE, and with add one more line at the end.
ap_occ() {
  awk -v k="$2" '/^[ \t]*<\// { d--; next } /^[ \t]*</ { d++; next } tolower($1) == tolower(k) { v = $2; gsub(/"/, "", v); print (d > 0 ? "inner " : "top ") v }' "$1"
}
ap_set_stream() {
  awk -v k="$2" -v v="$3" -v add="${4:-}" 'tolower($1) == tolower(k) { match($0, /^[ \t]*/); print substr($0, 1, RLENGTH) k " " v; next } { print } END { if (add != "") print k " " v }' "$1"
}

# ---------- MySQL / MariaDB option files ----------
# The server reads [mysqld], [server], [mariadb], [mariadbd] and their versioned forms ([mysqld-8.0]), takes _ for - in a
# name, "loose-" in front of it, and skip-NAME for NAME=0. my_occ FILE -> "name<TAB>value" of every setting there (a bare
# name is 1). my_set_stream FILE NAME VALUE|DROP: every such line of NAME set to VALUE, or commented out.
_MY_AWK='function norm(l,   n) { n = index(l, "="); K = n ? substr(l, 1, n - 1) : l; V = n ? substr(l, n + 1) : "1"; if (!n) sub(/[ \t]#.*/, "", K); sub(/[ \t]+#.*/, "", V); gsub(/[ \t]/, "", K); gsub(/^[ \t"\047]+|[ \t"\047]+$/, "", V)
    K = tolower(K); gsub(/_/, "-", K); sub(/^loose-/, "", K); if (K ~ /^(skip|disable)-local-infile$/) { K = "local-infile"; V = "0" } }
  /^[ \t]*\[/ { t = tolower($0); sub(/^[ \t]*\[/, "", t); sub(/\].*/, "", t); srv = (t ~ /^(mysqld|server|mariadb|mariadbd)(-[0-9.]+)?$/) }
  function opt() { return srv && $0 !~ /^[ \t]*([#;\[!]|$)/ }'
my_occ() { awk "$_MY_AWK"' opt() { norm($0); print K "\t" V }' "$1"; }
my_set_stream() { awk -v k="$2" -v v="$3" "$_MY_AWK"' opt() { norm($0); if (K == k) { print (v == "DROP" ? "# disabled by cp scripts: " $0 : k " = " v); next } } { print }' "$1"; }
my_off() { case ${1^^} in 0|OFF|FALSE|NO) return 0 ;; esac; return 1; }
my_files() { # option file... -> those files and what their !include and !includedir lines name
  local f d; for f in "$@"; do
    [[ -f $f ]] || continue; echo "$f"
    while read -r d; do for d in $d; do [[ -f $d ]] && echo "$d"; done; done < <(awk '$1 == "!include" { print $2 } $1 == "!includedir" { print $2 "/*.cnf" }' "$f" | sed 's|//*|/|g')
  done | awk '!S[$0]++'
}

# ---------- smb4.conf ----------
# Samba ignores case and blanks in a name, and some settings have two names. smb_occ FILE ->
# "section<TAB>name<TAB>value" with the names below; lines before any section (an included file) belong to [global].
# smb_set_stream FILE SECTION NAME LINE: the first such setting of the section becomes LINE, later ones go.
_SMB_AWK='function norm(l,   n) { n = index(l, "="); if (!n) { K = ""; return } K = tolower(substr(l, 1, n - 1)); gsub(/[ \t]/, "", K); V = substr(l, n + 1); gsub(/^[ \t]+|[ \t]+$/, "", V)
    if (K == "public") K = "guestok"; if (K == "minprotocol") K = "serverminprotocol"; if (K == "maxprotocol" || K == "protocol") K = "servermaxprotocol" }
  BEGIN { sec = "global" }
  /^[ \t]*\[/ { sec = $0; sub(/^[ \t]*\[/, "", sec); sub(/\].*$/, "", sec) }
  function par() { return $0 !~ /^[ \t]*([#;\[]|$)/ }'
smb_occ() { awk "$_SMB_AWK"' par() { norm($0); if (K != "") print sec "\t" K "\t" V }' "$1"; }
smb_set_stream() {
  awk -v s="$2" -v k="$3" -v nl="$4" "$_SMB_AWK"' par() { norm($0); if (K == k && tolower(sec) == tolower(s)) { if (!done) { print "   " nl; done = 1 } next } } { print }' "$1"
}
# smb_add_stream FILE LINE: LINE first in [global]. At its end it could follow an include whose last section it would join.
smb_add_stream() {
  awk -v nl="$2" '{ L[NR] = $0; if (!g && tolower($0) ~ /^[ \t]*\[[ \t]*global[ \t]*\]/) g = NR }
    END { if (!g) print "[global]\n   " nl; for (i = 1; i <= NR; i++) { print L[i]; if (i == g) print "   " nl } }' "$1"
}
smb_files() { # smb4.conf -> it and every file its "include =" lines name (names with a % depend on the client and are left out)
  local -a todo=("$1"); local -A seen=(); local n=0 f p
  while (( n < ${#todo[@]} && n < 100 )); do
    f=${todo[n]}; n=$((n + 1)); [[ -f $f && -z ${seen[$f]:-} ]] || continue
    seen[$f]=1; echo "$f"
    while IFS=$'\t' read -r _ _ p; do [[ $p == *%* ]] && continue; [[ $p == /* ]] || p=${1%/*}/$p; todo+=("$p"); done < <(smb_occ "$f" | awk -F'\t' '$2 == "include"')
  done
}
smb_true() { case ${1,,} in yes|true|on|1) return 0 ;; esac; return 1; }

# ---------- snmpd.conf ----------
# Directive names in any case. snmp_writes FILE: the lines that let someone write (rwcommunity, rwuser, and authcommunity,
# authuser, authgroup with "write" among their kinds of access); snmp_ro_stream FILE: the same lines read-only.
_SNMP_AWK='function w(   t) { t = tolower($1); return t ~ /^rw(community6?|user)$/ || (t ~ /^auth(community|user|group)$/ && tolower($2) ~ /(^|,)write(,|$)/) }'
snmp_writes() { awk "$_SNMP_AWK"' !/^[ \t]*#/ && w()' "$1"; }
snmp_ro_stream() {
  awk "$_SNMP_AWK"' /^[ \t]*#/ || !w() { print; next }
    { match($0, /^[ \t]*[^ \t]+/); h = substr($0, 1, RLENGTH); r = substr($0, RLENGTH + 1)
      if (tolower($1) ~ /^rw/) { sub(/[Rr][Ww]/, "ro", h); print h r; next }
      n = split(tolower($2), a, ","); o = ""; for (i = 1; i <= n; i++) if (a[i] != "write" && a[i] != "") o = o (o == "" ? "" : ",") a[i]
      if (o !~ /(^|,)read(,|$)/) o = "read" (o == "" ? "" : ",") o
      sub(/^[ \t]+[^ \t]+/, " " o, r); print h r }' "$1"
}
snmp_prog_text() { awk '/^[ \t]*#/ { next } tolower($1) ~ /^(extend|extendfix|extend-sh|exec|sh|pass|pass_persist)$/ { print NR "\t" $0 }' "$1"; }   # "line number<TAB>line"

# progs_in LINE: the absolute paths a line names (after a space, a quote, =, +, (, ;, |, &, a backtick, <, {, a comma or -).
progs_in() { grep -oE '(^|[[:space:]"'\''=+(;|&`<{,-])/[A-Za-z0-9._/-]+' <<<"$1" | sed -E 's/^[^/]//' | sort -u; }
# progs_run LINE: those of them the line can start: files with the execute bit, and files handed to an interpreter
# ("sh /x", "python3 -u /x", "sh </x"). A log or an archive the line only reads or writes is no program, and neither is
# the file its output goes to, nor one that is only tested ("[ -x /x ]").
# So is a file whose text goes into a shell ("cat /x | sh"). With a second argument also a file the shell reads in
# (". /x"), except the system's own settings and function files.
INTERP_RE="$_W((ba|da|z|k|c|tc)?sh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node|tclsh[0-9.]*)([[:space:]]+(-[WXo][[:space:]]+[^[:space:]/]+|-[^[:space:]]+))*[[:space:]]*<?[[:space:]]*[\"']?"
SOURCE_RE="(^|[;&|({\"'[:space:]])([.]|source)[[:space:]]+[\"']?"
TOSH_RE='[|][[:space:]]*(/[a-z/]*)?((ba|da|z|k|c|tc)?sh|python[0-9.]*|perl[0-9.]*)([[:space:]]+-s?)?[[:space:]]*([;)&"'\''`]|$)'
progs_run() {
  local l p any=0; l=$(sed -E 's/[0-9&]*>>?[&|]?[[:space:]]*[^][:space:];|&()>[]+/ /g; s/(^|[[:space:];&|(!])\[\[?[[:space:]][^](`]*\]\]?/ /g' <<<"$1")
  [[ $l =~ $TOSH_RE ]] && any=1
  while read -r p; do
    [[ -n $p && -f $p ]] || continue
    if [[ -n ${2:-} ]] && grep -Eq -- "$SOURCE_RE$(ere "$p")([^A-Za-z0-9._/-]|\$)" <<<"$l"; then
      case $p in /etc/rc.conf*|/etc/defaults/*|/etc/*.subr|/etc/profile|/etc/shrc) ;; *) echo "$p"; continue ;; esac
    fi
    if (( any )) || [[ -x $p ]] || grep -Eq -- "$INTERP_RE$(ere "$p")([^A-Za-z0-9._/-]|\$)" <<<"$l"; then echo "$p"; fi
  done < <(progs_in "$l")
}
# root_job_lines FILE: the command of each job root runs from a cron table: /etc/crontab and cron.d name the account after
# the time ("@daily root CMD" too), a table in /var/cron/tabs is its owner's. Variable lines are none.
root_job_lines() {
  local l u w; local -a f
  while IFS= read -r l; do
    [[ $l =~ ^[[:space:]]*(#|$) || $l =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*= ]] && continue
    if [[ $1 == "${CRON_TABS:-/var/cron/tabs}"/* ]]; then [[ ${1##*/} == root ]] && printf '%s\n' "$l"; continue; fi
    read -ra f <<<"$l"; if [[ ${f[0]:-} == @* ]]; then u=${f[1]:-}; w=2; else u=${f[5]:-}; w=6; fi
    [[ $u == root || $u == 0 ]] && printf '%s\n' "${f[*]:w}"
  done <"$1"
}
# root_progs_open FILE...: "PATH<tab>MODE" for each program root's jobs in these cron tables run that group or others may
# write (each once; a link counts as its target).
root_progs_open() {
  local f l p m; local -A seen=()
  for f; do
    [[ -f $f ]] || continue
    while IFS= read -r l; do
      while IFS= read -r p; do
        [[ -L $p ]] && p=$(realpath "$p" 2>/dev/null)
        [[ -f $p && -z ${seen[$p]:-} ]] || continue; seen[$p]=1
        m=$(file_mode "$p"); [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#022 )) && printf '%s\t%s\n' "$p" "$m"
      done < <(progs_run "$l" source)
    done < <(root_job_lines "$f")
  done
}
ere() { sed -E 's/[].*+?(){}|$^\\[]/\\&/g' <<<"$1"; }   # text -> a regex that matches just that text

# base_stock PATH: a stock file of a base system that came from distribution sets (pkg lists no base file there): the
# same as etcupdate's copy, or in a base folder and no newer than the base system itself. A link counts as its target.
base_stock() {
  local p=$1 m
  [[ -L $p ]] && p=$(realpath "$p" 2>/dev/null)
  [[ -n ${STOCK:-} && -f $STOCK$p ]] && cmp -s "$STOCK$p" "$p" && return 0
  (( ${REF:-0} )) || return 1
  is_pkg_file /bin/sh; (( _BASE_PKG )) && return 1      # pkgbase: the package list names every base file (the call loads it)
  case $p in
    /etc/*) [[ -n ${STOCK:-} && -d $STOCK/etc ]] && return 1 ;;
    /usr/share/*) ;;
    *) in_base_tree "$p" || return 1 ;;
  esac
  m=$(file_mtime "$p"); [[ -n $m ]] && (( m <= REF + 86400 ))
}
# foreign PATH: a file that came neither with a package nor with the base system, and is not the scoring engine's.
pkg_files_under() { local f; while IFS= read -r -d '' f; do is_pkg_file "$f" && return 0; done < <(find "$1" -type f -print0 2>/dev/null); return 1; }   # DIR: a packaged file in it
foreign() { [[ -f $1 ]] && ! is_pkg_file "$1" && ! is_protected_path "$1" && ! base_stock "$1"; }
unowned_prog() { local p; while read -r p; do hook_kept "$p" && continue; foreign "$p" && { echo "$p"; return 0; }; done < <(progs_run "$1" "${2:-}"); return 1; }   # line [source]: the first such program it runs (one HOOK_KEEP names is the business's)
rc_unowned_exec() { # line: the first program it runs that is from no package, not under /etc or /home
  local p; while read -r p; do [[ $p != /etc/* && $p != /home/* && $p != /usr/home/* ]] && ! hook_kept "$p" && foreign "$p" && { echo "$p"; return 0; }; done < <(progs_run "$1"); return 1; }

# pkg_list_ready: the list of packaged files is loaded and can be trusted. "pkg query" fails while another pkg holds the
# database; an empty or a cut-off list would make packaged files look planted. Tried a few times; when it still fails,
# every file counts as packaged for the rest of the module, so nothing is removed on a guess.
pkg_list_ready() {
  local i l; local -a pl
  for i in 1 2 3 4 5; do
    mapfile -t pl < <(pkg query -a '%Fp' 2>/dev/null && echo "all read")      # through a pipe: /tmp may be full
    _PKG_LOADED=1; _PKG_FILES=()
    if [[ ${#pl[@]} -gt 0 && ${pl[-1]} == "all read" ]]; then
      unset 'pl[-1]'; _BASE_PKG=0; for l in "${pl[@]}"; do [[ -n $l ]] && _PKG_FILES[$l]=1; [[ $l == /bin/sh ]] && _BASE_PKG=1; done
      (( ${#_PKG_FILES[@]} )) && return 0
      [[ ! -s ${PKG_DB:-/var/db/pkg/local.sqlite} ]] && return 0
    elif [[ ! -s ${PKG_DB:-/var/db/pkg/local.sqlite} && ! -x ${PKG_BIN:-/usr/local/sbin/pkg} ]]; then return 0; fi      # pkg was never set up: no packages
    (( i < 5 )) && sleep "${PKG_WAIT:-3}"
  done
  err "pkg cannot list the installed files (another pkg command is running?): nothing is judged by its package in this module - let pkg finish, then run it again"
  is_pkg_file() { return 0; }
  return 1
}

# ---------- switching lines off ----------
unflag() { [[ ${CHFLAGS_FIX,,} != no ]] && has_immutable_flag "$1" && clear_flags "$1"; return 0; }
remove_file() { unflag "$1"; remove_kept "$1"; }
# what chain_remove (lib/common.sh) needs here: from no package and no base file, a required service's (its rc.d script names
# it), the programs a line starts
chain_req() { local s; for s in "${REQUIRED_SERVICES[@]}"; do grep -qsF -- "$1" "/usr/local/etc/rc.d/$s" "/etc/rc.d/$s" && return 0; done; return 1; }
CHAIN_FOREIGN=foreign CHAIN_REQUIRED=chain_req CHAIN_RM=remove_file CHAIN_PROGS=progs_run   # deleted only when the backup folder holds this very content
# sh_for FILE: the shell that can parse it (sh, else bash). Nothing for csh files and for files neither can parse.
sh_for() {
  local s; case ${1##*/} in *csh*|.login|.logout|dot.login|dot.logout) return 0 ;; esac
  for s in sh bash; do "$s" -n "$1" 2>/dev/null && { echo "$s"; return 0; }; done; return 0
}
_ASG='([A-Za-z_][A-Za-z0-9_]*=("[^"`]*"|'\''[^'\'']*'\''|[^[:space:];&|`$()"'\'']*)|export([[:space:]]+[A-Za-z_][A-Za-z0-9_]*)+)'
_HEAD_RE="^[[:space:]]*${_ASG}[[:space:]]*(;|&&)[[:space:]]*(.*)\$"
_TAIL_RE="^(.*[;&])[[:space:]]*${_ASG}[[:space:]]*;?[[:space:]]*\$"
SH_LEFT=()   # lines the last off_write left alone because other lines depend on them
# sh_off FILE comment|drop SHELL STAND LINE... -> stdout: FILE with its active lines that equal one of LINE made comments, or
# left out. Settings on the same line stay ("sshd_enable=YES; (nc ... &)"). A line that opens an if, while, for or case
# goes with its whole block, and stays when the block holds other commands. STAND=1 puts a ":" in the place of each
# line, for a block that would be empty otherwise; one also goes after a line that ends in && || or |, which would take
# the next command for its own. A line that ends in | takes the rest of the pipe with it.
sh_off() {
  local f=$1 mode=$2 sh=$3 stand=$4 i j k n other a r keep; shift 4
  local -a L=() M=(); local -A B=(); SH_LEFT=()
  mapfile -t L <"$f"; n=${#L[@]}
  for i in "$@"; do [[ -n $i ]] && B[$i]=1; done
  for ((i = 0; i < n; i++)); do M[i]=0; [[ -n ${L[i]} && -n ${B[${L[i]}]:-} && ! ${L[i]} =~ ^[[:space:]]*# ]] && M[i]=1; done
  for ((i = 0; i < n; i++)); do
    (( M[i] == 1 )) || continue
    for ((j = i; j < n - 1; j++)); do [[ ${L[j]} == *\\ || ${L[j]} =~ (^|[^|])\|[[:space:]]*$ ]] || break; M[j]=2; M[j+1]=2; done
    for ((j = i - 1; j >= 0; j--)); do [[ ${L[j]} == *\\ ]] || break; M[j]=2; M[i]=2; done
  done
  if [[ -n $sh ]]; then for ((i = 0; i < n; i++)); do
    (( M[i] )) || continue
    if [[ ${L[i]} =~ ^[[:space:]]*elif[[:space:]] ]]; then M[i]=0; SH_LEFT+=("${L[i]}"); continue; fi      # without it its commands would join the branch above
    [[ ${L[i]} =~ ^[[:space:]]*(if|while|until|for|case)[[:space:]] ]] || continue
    for ((j = i; j < n && j < i + 200; j++)); do "$sh" -n <<<"$(printf '%s\n' "${L[@]:i:j-i+1}")" 2>/dev/null && break; done
    (( j == i )) && continue
    other=1
    if (( j < n && j < i + 200 )); then
      other=0
      for ((k = i + 1; k <= j; k++)); do (( M[k] )) || [[ ${L[k]} =~ ^[[:space:]]*(#.*|then|else|do|\;\;|(fi|done|esac)([[:space:]\;\&\<\>\|].*)?)?[[:space:]]*$ ]] || other=1; done
    fi
    if (( other )); then M[i]=0; SH_LEFT+=("${L[i]}"); else for ((k = i; k <= j; k++)); do M[k]=2; done; fi
  done; fi
  for ((i = 0; i < n; i++)); do
    r=${L[i]}; keep=""
    if (( ! M[i] )); then printf '%s\n' "$r" || return 1; continue; fi      # no room left: no half a file
    if (( M[i] == 1 )); then
      while [[ $r =~ $_HEAD_RE && -n ${BASH_REMATCH[5]} ]]; do
        a=${BASH_REMATCH[1]} k=${BASH_REMATCH[5]}; [[ $a == *'$('* || $a =~ $BACKDOOR_RE ]] && break
        printf '%s\n' "$a"; r=$k
      done
      if [[ $r =~ $_TAIL_RE ]]; then
        a=${BASH_REMATCH[2]} k=${BASH_REMATCH[1]}
        [[ $a == *'$('* || $a =~ $BACKDOOR_RE || $k == *'&&' ]] || { keep=$a; r=$k; }
      fi
    fi
    if (( stand )); then echo ":"
    else
      for ((j = i - 1; j >= 0; j--)); do (( M[j] )) || [[ ${L[j]} =~ ^[[:space:]]*(#|$) ]] || break; done
      (( j == i - 1 || ! M[i-1] )) && (( j >= 0 )) && [[ -n $sh && ${L[j]} =~ (\&\&|\|)[[:space:]]*(#.*)?$ ]] && echo ":"
    fi
    [[ $mode == comment ]] && printf '%s\n' "# disabled by cp scripts: $r"
    [[ -n $keep ]] && printf '%s\n' "$keep"
  done
  return 0
}
sh_off_ok() { # FILE NEW comment|drop SHELL LINE... : NEW is FILE without the lines, and still parses
  local f=$1 t=$2 mode=$3 sh=$4 s; shift 4
  for s in 0 1; do sh_off "$f" "$mode" "$sh" $s "$@" >"$t" || return 1; [[ -z $sh ]] && return 0; "$sh" -n "$t" 2>/dev/null && return 0; done
  return 1
}
# off_write KIND FILE LINE...: the active lines of FILE that equal one of LINE become comments; owner, mode and inode
# stay. KIND: sh (a file a shell reads: it must still parse afterwards, a line it cannot do without stays and is in SH_LEFT), drop (the same, the lines
# are left out), plain (a line ended by a backslash goes with the next one), line (no such thing in this file).
off_write() {
  local kind=$1 f=$2 t sh rc l mode=comment left; shift 2; SH_LEFT=()
  (( $# )) && [[ -f $f ]] || return 1
  t=$(mktemp) || return 1
  case $kind in
    sh|drop)
      [[ $kind == drop ]] && mode=drop
      sh=$(sh_for "$f")
      if ! sh_off_ok "$f" "$t" $mode "$sh" "$@"; then      # one at a time: a line that has to stay does not keep the others
        cat "$f" >"$t"; left=()
        for l in "$@"; do
          if sh_off_ok "$t" "$t.n" $mode "$sh" "$l"; then cat "$t.n" >"$t"; left+=("${SH_LEFT[@]}")
          elif grep -qxF -- "$l" "$t"; then left+=("$l"); fi
        done
        rm -f "$t.n"; SH_LEFT=("${left[@]}")
      fi
      [[ -n $(tr -d '[:space:]' <"$t") ]] || echo '# cp scripts removed the only line (it started a listener; copy in the backup folder)' >"$t" ;;
    *)
      # through the environment: FreeBSD's awk refuses a newline in a -v value
      CP_LINES=$(printf '%s\n' "$@") awk -v kind="$kind" '
        BEGIN { n = split(ENVIRON["CP_LINES"], x, "\n"); for (i = 1; i <= n; i++) if (x[i] != "") B[x[i]] = 1 }
        { L[NR] = $0; if (($0 in B) && $0 !~ /^[ \t]*#/) M[NR] = 1 }
        END {
          if (kind == "plain") for (i = 1; i <= NR; i++) if (i in M) {
            for (j = i; j < NR && L[j] ~ /\\$/; j++) M[j + 1] = 1
            for (j = i - 1; j > 0 && L[j] ~ /\\$/; j--) M[j] = 1 }
          for (i = 1; i <= NR; i++) print ((i in M) ? "# disabled by cp scripts: " : "") L[i]
        }' "$f" >"$t" || { rm -f "$t"; return 1; } ;;
  esac
  if cmp -s "$t" "$f"; then rm -f "$t"; echo "nothing in $f could be switched off"; return 1; fi
  unflag "$f"; backup_file "$f"
  put_back "$t" "$f"; rc=$?; rm -f "$t"; return $rc
}
left_report() { local l; for l in "${SH_LEFT[@]}"; do report "$1: this line is still there, because other commands depend on it - read it: $l"; done; SH_LEFT=(); }
rc_comment_exec() { # file: comment out active lines that rc_unowned_exec matches (keeps owner, mode and inode)
  local l ls=()
  while IFS= read -r l; do rc_unowned_exec "$l" >/dev/null && ls+=("$l"); done < <(grep -Ev '^[[:space:]]*(#|$)' "$1")
  off_write sh "$1" "${ls[@]}"
}

# bad_script PATH: script_kind (lib/common.sh) of a text file from no package. bad_progs LINE [KIND]: the programs a line
# names that are of that kind ("backdoor" when not given).
bad_script() {
  [[ -f $1 ]] && (( $(wc -c <"$1") < 262144 )) && ! is_pkg_file "$1" && ! is_protected_path "$1" && LC_ALL=C grep -Iq . "$1" && script_kind "$1"
}
bad_progs() { local p; while read -r p; do [[ -n $p && $(bad_script "$p") == "${2:-backdoor}" ]] && echo "$p"; done < <(progs_in "$1"); }
# names_prog FILE PROGRAM: the file names PROGRAM itself, not a longer path that starts with it.
names_prog() { grep -Eq -- "(^|[^A-Za-z0-9._])$(ere "$2")([^A-Za-z0-9._/-]|\$)" "$1" 2>/dev/null; }
naming_off_stream() { # file program... : active lines that name one of the programs become comments (CP_DROP=1: are left out)
  local f=$1; shift
  # through the environment: FreeBSD's awk refuses a newline in a -v value
  CP_LINES=$(printf '%s\n' "$@") awk -v drop="${CP_DROP:-0}" '
    function named(l, p,   i, s, b) { # p as a whole word: /x/sync is not named by /x/sync-files
      for (s = 0; (i = index(substr(l, s + 1), p)) > 0; ) {
        s += i; b = s > 1 ? substr(l, s - 1, 1) : " "
        if (b !~ /[A-Za-z0-9._]/ && substr(l, s + length(p), 1) !~ /[A-Za-z0-9._\/-]/) return 1
      }
      return 0 }
    BEGIN { n = split(ENVIRON["CP_LINES"], p, "\n") }
    /^[ \t]*#/ { print; next }
    { for (i = 1; i <= n; i++) if (p[i] != "" && named($0, p[i])) { if (!drop) print "# disabled by cp scripts: " $0; next } print }' "$f"
}
# An alias that puts something else in the place of sudo, su, doas or passwd ("alias sudo=doas" and "sudo=sudo -E" stay),
# also as a later name of the same alias command ("alias ll='ls -l' sudo=...") or after another command on the line.
alias_hijack_stream() {
  awk '
    function bad(name, v,   w) {
      if (name !~ /^(sudo|su|doas|passwd)$/) return 0
      sub(/^[ \t=]*["\047]?[ \t]*/, "", v); gsub(/^\\/, "", v)
      w = v; sub(/[ \t"\047;|&].*/, "", w); sub(/^\/(usr\/(local\/)?)?s?bin\//, "", w)
      return (w != name && w != "doas" && w != "sudo") || v ~ /[;|&><`]|\$\(/ }
    function word(l,   i, c, q) { # length of the first word of l, quotes included
      q = ""
      for (i = 1; i <= length(l); i++) { c = substr(l, i, 1)
        if (q != "") { if (c == q) q = "" } else if (c == "\\") i++; else if (c == "\"" || c == "\047") q = c; else if (c ~ /[ \t;&|]/) break }
      return i - 1 }
    /^[ \t]*#/ || !/alias[ \t]/ { print; next }
    {
      hit = 0; l = $0
      if (l ~ /^[ \t]*alias[ \t]+[a-z]+[ \t]/) { l = $0; sub(/^[ \t]*alias[ \t]+/, "", l); name = l; sub(/[ \t].*/, "", name); hit = bad(name, substr(l, length(name) + 1)); l = $0 }
      while (!hit && match(l, /(^|[ \t;&|(])alias[ \t]+/)) {
        l = substr(l, RSTART + RLENGTH)
        while (!hit && (n = word(l)) > 0) { w = substr(l, 1, n); l = substr(l, n + 1); sub(/^[ \t]+/, "", l)
          if ((e = index(w, "=")) > 1) { v = substr(w, e + 1); if (v ~ /^["\047].*["\047]$/) v = substr(v, 2, length(v) - 2); hit = bad(substr(w, 1, e - 1), v) } }
      }
      print (hit ? "# disabled by cp scripts: " : "") $0
    }' "$1"
}

# ---------- text consoles: getty classes with al= log a user in without a password ----------
# getty reads the "default" entry first and uses its settings for every class that does not set them itself.
getty_al() { # gettytab -> "class user" for every class name whose entry (or one its tc= names, or "default") has al=
  awk '
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    { l = $0; sub(/^[ \t]+/, "", l); more = sub(/\\$/, "", l); buf = buf l; if (more) next
      n = split(buf, f, ":"); m = split(f[1], nm, "|"); al = ""; tc = ""
      for (i = 2; i <= n; i++) { if (f[i] ~ /^al=/ && al == "") al = substr(f[i], 4); if (f[i] ~ /^tc=/) tc = substr(f[i], 4) }
      for (j = 1; j <= m; j++) { A[nm[j]] = al; T[nm[j]] = tc; O[++c] = nm[j] }
      buf = "" }
    function eff(k,   d) { for (d = 0; d < 8 && A[k] == "" && T[k] != ""; d++) k = T[k]; return A[k] }
    END { for (i = 1; i <= c; i++) { u = eff(O[i]); if (u == "") u = eff("default"); if (u != "") print O[i], u } }' "$1"
}
ttys_al() { # ttys gettytab -> "tty user" for every active getty line whose class logs a user in
  awk '
    NR == FNR { c = $0; sub(/[ \t]+[^ \t]+$/, "", c); u[c] = $NF; next }
    /^[ \t]*#/ { next }
    match($0, /getty([ \t]+[^" \t]+)?/) && $0 ~ /[ \t](on|onifconsole|onifexists)([ \t]|$)/ {
      c = substr($0, RSTART, RLENGTH); sub(/^getty[ \t]*/, "", c); if (!(c in u)) c = "default"; if (c in u) print $1, u[c] }' <(getty_al "$2"; echo ". .") "$1"
}
ttys_al_stream() { # ttys tty... : those lines get the plain class (Pc on a screen console, 3wire on a serial line)
  local f=$1; shift
  awk -v list=" $* " '
    !/^[ \t]*#/ && index(list, " " $1 " ") && match($0, /getty[ \t]+[^" \t]+/) { $0 = substr($0, 1, RSTART - 1) "getty " ($1 ~ /^ttyv/ ? "Pc" : "3wire") substr($0, RSTART + RLENGTH) }
    { print }' "$f"
}
# gettytab_al_stream FILE KEEP: the al= field taken out of the entries every plain console uses (default, Pc, 3wire and
# what their tc= names), unless it names KEEP. Entries of their own such as the stock al.Pc stay: only ttys picks them.
gettytab_al_stream() {
  awk -v me="$2" '
    function start(l,   h, j) { m = split(l, h, ":"); m = split(h[1], nm, "|"); for (j = 1; j <= m; j++) names[j] = nm[j] }
    NR == FNR { if ($0 ~ /^[ \t]*#/ || $0 ~ /^[ \t]*$/) next
      if (!cont) { start($0); key = names[1]; for (j = 1; j <= m; j++) ID[names[j]] = key }
      n = split($0, f, ":"); for (i = 2; i <= n; i++) if (f[i] ~ /^[ \t]*tc=/) { t = f[i]; sub(/^[ \t]*tc=/, "", t); TC[key] = t }
      cont = ($0 ~ /\\$/); next }
    FNR == 1 { cont = 0; split("default Pc 3wire", w, " "); for (i in w) { k = ID[w[i]]; for (d = 0; d < 8 && k != ""; d++) { USED[k] = 1; k = ID[TC[k]] } } }
    /^[ \t]*#/ || /^[ \t]*$/ { print; next }
    { if (!cont) { start($0); key = names[1] }
      cont = ($0 ~ /\\$/); l = $0
      if (key in USED) { out = ""; while (match(l, /:[ \t]*al=[^:]*/)) { v = substr(l, RSTART, RLENGTH); u = v; sub(/^[^=]*=/, "", u); out = out substr(l, 1, RSTART - 1) ((me != "" && u == me) ? v : ""); l = substr(l, RSTART + RLENGTH) } l = out l }
      print l }' "$1" "$1"
}
# The console line of ttys(5): with the word "secure" among its flags, or with no such line, single-user mode gives a
# root shell without a password. The flags come in any order and a comment may follow them.
console_state() { # ttys -> secure, insecure or missing
  awk '/^[ \t]*console[ \t]/ { n = 1; l = $0; sub(/^[ \t]*console[ \t]+("[^"]*"|[^ \t]+)[ \t]*/, "", l); sub(/#.*/, "", l); if ((" " l " ") ~ /[ \t]secure[ \t]/) s = 1 }
       END { print (s ? "secure" : n ? "insecure" : "missing") }' "$1"
}
console_insecure_stream() {
  awk '/^[ \t]*console[ \t]/ { n = 1; match($0, /^[ \t]*console[ \t]+("[^"]*"|[^ \t]+)/); h = substr($0, 1, RLENGTH); l = substr($0, RLENGTH + 1); c = ""
         if ((i = index(l, "#")) > 0) { c = substr(l, i); l = substr(l, 1, i - 1) }
         l = l " "; while (match(l, /[ \t]secure[ \t]/)) l = substr(l, 1, RSTART) "insecure" substr(l, RSTART + 7)
         sub(/ $/, "", l); print h l c; next }
       { print }
       END { if (!n) print "console\tnone\t\t\t\tunknown\toff insecure" }' "$1"
}

# ---------- display managers: automatic log-in ----------
# dm_autologin KIND FILE [KEEP] : KIND lightdm, sddm or gdm. Without KEEP the accounts the file logs in by itself, in any
# section the program reads; with KEEP (an account, may be empty) the file with every other automatic log-in commented out.
dm_autologin() {
  awk -v kind="$1" -v edit="$#" -v me="${3:-}" '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    /^[ \t]*\[/ { s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*$/, "", s); s = tolower(s)
      on = kind == "lightdm" ? (s ~ /^seat:/ || s == "seatdefaults") : s == (kind == "sddm" ? "autologin" : "daemon") }
    !/^[ \t]*[#;\[]/ && on && (n = index($0, "=")) { k = tolower(trim(substr($0, 1, n - 1))); v = trim(substr($0, n + 1)); gsub(/^"|"$/, "", v)
      if (v != "" && (kind == "lightdm" ? k == "autologin-user" : kind == "sddm" ? k == "user" : k == "automaticlogin" || k == "timedlogin")) {
        if (edit == 2) { print v; next }
        if (v != me) { print "# disabled by cp scripts: " $0; next } } }
    edit > 2 { print }' "$2"
}
seat_sections() { awk '/^[ \t]*\[/ { t = $0; sub(/^[ \t]*\[/, "", t); sub(/\].*$/, "", t); l = tolower(t); if ((l ~ /^seat:/ || l == "seatdefaults") && !(t in S)) { S[t] = 1; print t } }' "$1"; }

# ---------- login.access ----------
# login_access_refused FILE ACCOUNT... : the accounts a "-" rule turns away somewhere (the first rule that names an
# account decides, and without one the account may log in). ALL, names, group names, (group) and EXCEPT lists.
login_access_refused() {
  local u p us or t hit side rules; rules=$(grep -Ev '^[[:space:]]*(#|$)' "$1"); shift
  for u in "$@"; do
    [[ -n $u ]] || continue
    while IFS=: read -r p us or; do
      p=${p//[[:space:]]/}; [[ $p == [+-] ]] || continue
      hit=0; side=1
      for t in ${us//,/ }; do
        [[ $t == EXCEPT ]] && { side=$((1 - side)); continue; }
        if [[ $t == ALL || $t == "$u" ]] || in_group "$u" "$(tr -d '()' <<<"$t")"; then hit=$side; fi
      done
      (( hit )) || continue
      if [[ $p == - ]]; then echo "$u"; break; fi
      [[ $or =~ ^[[:space:]]*ALL[[:space:]]*$ ]] && break      # let in from everywhere; from some places only: read on
    done <<<"$rules"
  done
}
LOGIN_ALL_RE='^[[:space:]]*[+][[:space:]]*:[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL[[:space:]]*$'

# ---------- mail aliases ----------
# alias_records FILE -> "first line<TAB>last line<TAB>text" of every alias that hands mail to a program; an alias goes on
# over lines that start with a blank.
alias_records() {
  awk 'function flush() { if (b && t ~ /:.*[|]/) print b "\t" e "\t" t; b = 0; t = "" }
       /^[ \t]*(#|$)/ { next } /^[^ \t]/ { flush(); b = NR } { if (!b) b = NR; e = NR; l = $0; gsub(/\t/, " ", l); t = t l } END { flush() }' "$1"
}
# alias_pipes TEXT -> the recipients of an alias that are programs, one on a line (the others are accounts and files).
alias_pipes() {
  awk '{ i = index($0, ":"); q = ""; r = ""
    for (j = i + 1; j <= length($0) + 1; j++) { c = j > length($0) ? "," : substr($0, j, 1); if (c == "\"") q = !q; if ((c == "," && !q) || j > length($0)) { if (r ~ /^[ \t]*"?[ \t]*[|]/) print r; r = "" } else r = r c } }' <<<"$1"
}
# alias_off_stream FILE FIRST LAST PROGRAM...: that alias without the recipients that start one of the programs: its lines
# become comments, and the recipients that are left follow on a line of their own. Fails when no recipient names one.
alias_off_stream() {
  local f=$1 a=$2 b=$3; shift 3
  awk -v a="$a" -v b="$b" -v progs="$*" '
    function named(l, p,   i, s, c) { # p as a whole word, as in naming_off_stream
      for (s = 0; (i = index(substr(l, s + 1), p)) > 0; ) { s += i; c = s > 1 ? substr(l, s - 1, 1) : " "
        if (c !~ /[A-Za-z0-9._]/ && substr(l, s + length(p), 1) !~ /[A-Za-z0-9._\/-]/) return 1 }
      return 0 }
    function add(r,   i) { gsub(/^[ \t]+|[ \t]+$/, "", r); if (r == "") return
      if (r ~ /^"?[ \t]*[|]/) for (i = 1; i <= np; i++) if (named(r, P[i])) { cut = 1; return }
      out = out (out == "" ? "" : ", ") r }
    BEGIN { np = split(progs, P, " ") }
    NR < a || NR > b { print; next }
    /^[ \t]*(#|$)/ { print; next }
    { print "# disabled by cp scripts: " $0; t = t $0 }
    NR == b { i = index(t, ":"); q = ""; r = ""
      for (j = i + 1; j <= length(t); j++) { c = substr(t, j, 1); if (c == "\"") q = !q; if (c == "," && !q) { add(r); r = "" } else r = r c }
      add(r); if (out != "") print substr(t, 1, i) " " out }
    END { exit !cut }' "$f"
}
# mailer_off_stream FILE LINE...: mailer.conf with those lines switched off. A name (sendmail, mailq ...) that is left
# without a program gets the one sendmail has in this file, else the system's own: mailwrapper gives up on a name it
# does not find.
mailer_off_stream() {
  local f=$1 d st; shift
  for d in /usr/libexec/dma /usr/libexec/sendmail/sendmail; do [[ -x $d ]] && break; d=""; done
  [[ -n ${STOCK:-} && -f $STOCK/etc/mail/mailer.conf ]] && st=$(awk '$1 == "sendmail" { print $2; exit }' "$STOCK/etc/mail/mailer.conf") && [[ -n $st ]] && d=$st
  CP_LINES=$(printf '%s\n' "$@") awk -v stock="$d" '
    BEGIN { n = split(ENVIRON["CP_LINES"], x, "\n"); for (i = 1; i <= n; i++) if (x[i] != "") B[x[i]] = 1 }
    /^[ \t]*(#|$)/ { print; next }
    ($0 in B) { print "# disabled by cp scripts: " $0; if (!($1 in OFF)) { OFF[$1] = 1; O[++c] = $1 } next }
    { print; ON[$1] = $2; any = 1 }
    END { p = ("sendmail" in ON) ? ON["sendmail"] : stock; if (p != "") for (i = 1; i <= c; i++) if (!(O[i] in ON)) print O[i] "\t" p }' "$f"
}

# ---------- rc.conf ----------
rc_confs() { # every file rc.subr reads settings from: rc.conf, rc.conf.local and both rc.conf.d folders (one level of subfolders)
  local f; for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* /usr/local/etc/rc.conf.d/*/*; do [[ -f $f ]] && echo "$f"; done
}
RC_PLAIN_RE='^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=("[^"]*"|'\''[^'\'']*'\''|[^[:space:];&|`$()]*)[[:space:]]*(#.*)?$'
RC_SUBST_RE='^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=("[^"]*(\$\(|`)[^"]*"|\$\(.*\)|`[^`]*`)[[:space:]]*(#.*)?$'   # KEY="...$(...)..."
# rc_subst_value LINE: the value of an assignment whose $(...) ends in "echo VALUE" (KEY="$(/x & echo host)" -> host), or
# the empty one when all it does is start something in the background.
rc_subst_value() {
  local l; l=$(sed -E 's/^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*="?(\$\(|`)(.*)(\)|`)"?[[:space:]]*(#.*)?$/;\2/' <<<"$1")
  [[ $l == ';'* && $l != *[\)\`]* && $l != *'$('* ]] || return 1      # one command, with nothing around it
  [[ $l =~ \&[[:space:]]*$ ]] && return 0
  [[ $l =~ [\;\&\|][[:space:]]*echo[[:space:]]+([A-Za-z0-9_.:,/][A-Za-z0-9_.:,/\ -]*)$ ]] && sed -E 's/[[:space:]]+$//' <<<"${BASH_REMATCH[1]}"
}
rc_known() { # setting: one the system or a service reads (in the defaults, or named after an rc.d script)
  local s n; grep -Eqs "^#?$1=" /etc/defaults/rc.conf && return 0
  for s in /etc/rc.d/* /usr/local/etc/rc.d/*; do n=${s##*/}; [[ $1 == "${n//[-.]/_}"_* ]] && return 0; done
  case $1 in hostname|ifconfig_*|defaultrouter|cloned_interfaces|*_enable) return 0 ;; esac; return 1
}
line_replace_stream() { # file line new -> stdout: the old line becomes a comment, the new one follows
  CP_OLD=$2 CP_NEW=$3 awk '$0 == ENVIRON["CP_OLD"] { print "# disabled by cp scripts: " $0; print ENVIRON["CP_NEW"]; next } { print }' "$1"
}
# kld_list set more than once (kld_list="${kld_list} x"): every module any of the lines loads, and a file without one module.
kld_list_all() { awk '/^[ \t]*kld_list=/ { l = $0; sub(/^[^=]*=/, "", l); sub(/[ \t]#.*/, "", l); gsub(/["\047;]/, " ", l); n = split(l, w, /[ \t]+/); for (i = 1; i <= n; i++) if (w[i] != "" && w[i] !~ /\$/) printf "%s ", w[i] }' "$@" </dev/null; }
kld_off_stream() { # file module -> stdout
  awk -v m="$2" '
    /^[ \t]*kld_list=/ { match($0, /^[ \t]*kld_list=["\047]?/); h = substr($0, 1, RLENGTH); l = substr($0, RLENGTH + 1); q = substr(h, RLENGTH, 1); e = ""
      if (q == "\"" || q == "\047") { i = index(l, q); if (i) { e = substr(l, i); l = substr(l, 1, i - 1) } } else if (match(l, /[ \t;#]/)) { e = substr(l, RSTART); l = substr(l, 1, RSTART - 1) }
      n = split(l, w, /[ \t]+/); o = ""; hit = 0
      for (i = 1; i <= n; i++) { b = w[i]; sub(/^.*\//, "", b); sub(/\.ko$/, "", b); if (b == m) { hit = 1; continue } if (w[i] != "") o = o (o == "" ? "" : " ") w[i] }
      print hit ? h o e : $0; next }
    { print }' "$1"
}

# ---------- rsyncd.conf (as rs_mods, rs_can and rs_new in the Linux 110-apps-desktop.sh) ----------
# rsync_mods FILE: module, path, uid, gid, read only, "own uid line", "own gid line" (a missing value is "-"), \037 between them.
rsync_mods() {
  awk 'function out() { if (s != "") print s "\037" (P == "" ? "-" : P) "\037" (("uid" in V) ? V["uid"] : D["uid"]) "\037" (("gid" in V) ? V["gid"] : D["gid"]) "\037" (("read only" in V) ? V["read only"] : D["read only"]) "\037" ("uid" in V) "\037" ("gid" in V) }
       BEGIN { D["uid"] = D["gid"] = "-"; D["read only"] = "yes" }
       /^[ \t]*[#;]/ { next }
       /^[ \t]*\[/ { out(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); P = ""; split("", V); next }
       { i = index($0, "="); if (!i) next; k = tolower(substr($0, 1, i - 1)); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k); v = substr($0, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", v)
         if (k == "path") P = v; else if (k == "uid" || k == "gid" || k == "read only") { if (s == "") D[k] = v; else V[k] = v } }
       END { out() }' "$1"
}
run_as() { local u=$1 g=$2; shift 2; chroot -u "$u" -g "$g" -G "$g" / "$@"; }   # user group command...: chroot(8) sets no other group
rsync_can() { # user group folder read-only: that account can read everything in it, and write to it unless it is read only
  [[ ${4,,} =~ ^(yes|true|1)$ ]] || run_as "$1" "$2" test -w "$3" || return 1
  [[ -z $(cd / && run_as "$1" "$2" timeout 20 find "$3/" -type f -exec sh -c 'for f; do [ -r "$f" ] || { echo "$f"; exit; }; done' sh {} + 2>&1 | head -1) ]]
}
# rsync_new FILE OUT: rsyncd_stream's settings to OUT, but a module that runs as root gets the owner and group of its folder
# (nobody, nogroup when that is root) only when that account can do its work there; else every client would get an error. Such
# a module stays root's and is in RS_ROOT. RS_GLOBAL=1: the uid/gid line above the modules stays root's, because modules in
# included files, which are not judged here, take it over.
rsync_new() {
  local f=$1 m p u g ro eu eg cu cg set="" t; t=$(mktemp) || return 1; RS_ROOT=(); RS_GLOBAL=0
  while IFS=$'\037' read -r m p u g ro eu eg; do
    [[ $u =~ ^(root|0)$ || $g =~ ^(root|wheel|0)$ ]] && [[ -d $p ]] || continue
    [[ $p =~ ^/(etc|root|boot|usr|var|bin|sbin|lib|proc|sys|dev|home)?/?$ ]] && ! in_list "$m" "${RSYNC_MODULES_KEEP[@]}" && continue
    cu=$u; cg=$g
    [[ $u =~ ^(root|0)$ ]] && { cu=$(stat -L -f %Su "$p"); [[ $cu == root ]] && cu=nobody; }
    [[ $g =~ ^(root|wheel|0)$ ]] && { cg=$(stat -L -f %Sg "$p"); [[ $cg =~ ^(root|wheel)$ ]] && cg=nogroup; }
    rsync_can "$([[ $cu == - ]] && echo nobody || echo "$cu")" "$([[ $cg == - ]] && echo nogroup || echo "$cg")" "$p" "$ro" || { cu=@root; cg=@root; RS_ROOT+=("$m"); }
    [[ $u =~ ^(root|0)$ ]] && set+="$m"$'\037'"uid"$'\037'"$cu"$'\037'"$eu"$'\n'
    [[ $g =~ ^(root|wheel|0)$ ]] && set+="$m"$'\037'"gid"$'\037'"$cg"$'\037'"$eg"$'\n'
  done < <(rsync_mods "$f")
  (( $(rsyncd_files "$f" | wc -l) > 1 )) && awk '/^[ \t]*\[/ { exit } tolower($0) ~ /^[ \t]*[ug]id[ \t]*=[ \t]*(root|0)[ \t]*$/ { f = 1 } END { exit !f }' "$f" && RS_GLOBAL=1
  RS_SET=$set awk -v keep="$RS_GLOBAL" 'BEGIN { n = split(ENVIRON["RS_SET"], L, "\n"); for (i = 1; i <= n; i++) { split(L[i], a, "\037"); if (a[1] != "") { W[a[1], a[2]] = a[3]; if (!a[4]) A[a[1], a[2]] = 1 } } }
    /^[ \t]*\[/ { print; s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); if ((s, "uid") in A) print "    uid = " W[s, "uid"]; if ((s, "gid") in A) print "    gid = " W[s, "gid"]; next }
    { k = tolower($0); sub(/=.*/, "", k); gsub(/[ \t]/, "", k); if (s != "" && (k == "uid" || k == "gid") && ((s, k) in W)) sub(/=.*/, "= " W[s, k])
      if (s == "" && keep && (k == "uid" || k == "gid")) sub(/=[ \t]*(root|0)[ \t]*$/, "= @root"); print }' "$f" >"$t"
  rsyncd_stream "$t" | sed -E 's/^([[:space:]]*[ug]id[[:space:]]*=[[:space:]]*)@root$/\1root/' >"$2"; rm -f "$t"
  [[ -s $2 ]]
}
# rsync_live FILE: the modules that answer on this machine
rsync_live() {
  local m port; port=$(sed -nE 's/^[[:space:]]*port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$1" | head -1)
  while IFS=$'\037' read -r m _; do rsync --contimeout=3 --timeout=5 "rsync://127.0.0.1:${port:-873}/$m/" </dev/null >/dev/null 2>&1 && echo "$m"; done < <(rsync_mods "$1")
}

# ---------- listeners ----------
# script_arg ARGS: the script an interpreter was started with ("python3 -u /srv/x.py --db /srv/x.db" -> /srv/x.py);
# nothing when the code itself is on the command line (-c, -e, -m).
script_arg() {
  local -a w; local i p val none; read -ra w <<<"$1"; p=${w[0]##*/}
  case $p in
    python*) val='-W -X' none=cm ;; perl*) val='-I' none=eE ;; ruby*) val='-I -r -C' none=e ;; php*) val='-S -t -d -c -z' none=rR ;;
    node) val='-r --require --import' none=ep ;; lua*) val='-l' none=e ;; tclsh*) val='' none='' ;; *) val='-o' none=c ;;
  esac
  for ((i = 1; i < ${#w[@]}; i++)); do
    case ${w[i]} in
      --|-f) echo "${w[i+1]:-}"; return 0 ;;
      -*) [[ " $val " == *" ${w[i]} "* ]] && { i=$((i + 1)); continue; }
          [[ -n $none && ${w[i]} =~ ^-[A-Za-z]*[$none] && ${w[i]} != -[IMr]?* ]] && return 1 ;;
      *) echo "${w[i]}"; return 0 ;;
    esac
  done
  return 1
}
# listener_script COMMAND ARGS: the same for a listening process; netcat and socat run no script (the /bin/sh of "nc -e
# /bin/sh" is what they hand out).
listener_script() { case $1 in nc|ncat|netcat|nc.*|socat*) return 1 ;; esac; script_arg "$2"; }
# local_listener PID COMMAND ARGS SCRIPT: only this machine can reach it (an application behind the web server, an editor's
# helper) and it hands out no shell: no way in, so it is left. netcat is never one. All sockets of the process count.
local_listener() {
  case $2 in nc|ncat|netcat|nc.*) return 1 ;; esac
  [[ -z $(listeners | awk -F'\t' -v p="$1" '$4 == p && $2 !~ /^(127\.|\[?::1\]?:|\[?::ffff:127\.)/') ]] || return 1
  grep -Eq "$BACKDOOR_RE" <<<"$3" && return 1
  [[ $4 != /* || ! -f $4 || $(script_kind "$4") != backdoor ]]
}
# required_by PID PPID SCRIPT: the required service (REQUIRED_SERVICES) a process belongs to: the service names its pid
# or its parent's, its rc.d script or rc.conf settings name the script, or, without an rc.d script, the script or its folder has its name.
required_by() {
  local e k rc re f s=$3; local -a cf
  mapfile -t cf < <(rc_confs)
  for e in "${REQUIRED_SERVICES[@]}"; do
    k=$(svc_key "$e")
    if rc=$(svc_script "$k"); then
      grep -oE 'pids? [0-9 ]+' <<<"$(service "$k" onestatus 2>/dev/null)" | tr -s ' ' '\n' | grep -qxE "$1|${2:-none}" && { echo "$k"; return 0; }
      [[ -n $s ]] || continue
      re="([\$][{]?[A-Za-z_]+[}]?)/$(ere "${s##*/}")([^A-Za-z0-9._/-]|\$)"
      if [[ $s == /* ]]; then re="(^|[^A-Za-z0-9._])$(ere "$s")([^A-Za-z0-9._/-]|\$)|$re"; else re="/$(ere "${s##*/}")([^A-Za-z0-9._/-]|\$)|$re"; fi
      { grep -Ev '^[[:space:]]*#' "$rc"; for f in "${cf[@]}"; do grep -E "^[[:space:]]*${k//[-.]/_}_" "$f"; done; } | grep -Eq -- "$re" && { echo "$k"; return 0; }
    elif [[ $s == /* && "/${s%.*}/" == */"$k"/* ]]; then echo "$k"; return 0; fi
  done
  return 1
}
