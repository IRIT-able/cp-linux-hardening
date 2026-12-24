#!/usr/bin/env bash
# freebsd/lib/persist.sh - pure text helpers for 100-persistence.sh and 110-apps-desktop.sh (no system commands, so
# the offline tests can feed them sample files). Sourced after lib/common.sh.
# The regexes are POSIX ERE without \b (FreeBSD's grep and awk do not all understand it).

[[ -n "${CP_BSD_PERSIST_LOADED:-}" ]] && return 0
CP_BSD_PERSIST_LOADED=1

_W='(^|[^[:alnum:]_.-])'   # word start
# Lines that start a listener or a reverse shell: removed by the fixes (only from non-comment text).
# LISTEN_RE is the rule shared with Linux (lib/common.sh); here also inline Python, Perl, Ruby or PHP that opens a socket.
BACKDOOR_RE="$LISTEN_RE|${_W}(python[0-9.]*|perl|ruby|php[0-9.]*)[[:space:]]+-[a-zA-Z]*[cer][[:space:]][^#]*(socket|pty\.spawn|fsockopen|TCPSocket)|mkfifo[^#]*$_NCL"
# Suspicious but not certain: reported only.
SUS_RE="${_W}(nc|ncat|netcat|socat)([[:space:]]|$)|${_W}(curl|wget|fetch)[[:space:]][^|#]*\|[[:space:]]*(ba)?sh|base64[[:space:]]+(-d|--decode)|${_W}b64decode|chmod[[:space:]]+[0-7]*[4-7][0-7]{3}[[:space:]]|chmod[[:space:]]+u?\+s|LD_PRELOAD|msfvenom|meterpreter|backdoor|keylog|${_W}(python[0-9.]*|perl)[[:space:]]+-[ce][[:space:]]"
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

# kld_list without one module ("linux64 if_tap.ko /boot/modules/x.ko" minus if_tap -> "linux64 /boot/modules/x.ko")
kld_list_without() { # list module
  local m out=() w b
  for w in $1; do
    b=${w##*/}; b=${b%.ko}
    [[ $b == "$2" ]] || out+=("$w")
  done
  echo "${out[*]}"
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
# nginx: every active server_tokens becomes "off"; if there is none, "server_tokens off;" goes after "http {".
nginx_tokens_stream() {
  awk '
    { l[NR] = $0; if ($0 !~ /^[ \t]*#/ && $0 ~ /(^|[ \t;{])server_tokens[ \t]/) have = 1 }
    END {
      for (i = 1; i <= NR; i++) {
        x = l[i]
        if (have && x !~ /^[ \t]*#/) gsub(/server_tokens[ \t]+[^;]*;/, "server_tokens off;", x)
        print x
        if (!have && !added && x ~ /^[ \t]*http[ \t]*\{/) { print "    server_tokens off;"; added = 1 }
      }
    }' "$1"
}

# progs_in LINE: the absolute paths a line names (after a space, quote, =, +, (, ;, | or -).
progs_in() { grep -oE '(^|[[:space:]"=+(;|-])/[A-Za-z0-9._/-]+' <<<"$1" | sed -E 's/^[[:space:]"=+(;|-]//' | sort -u; }
rc_unowned_exec() { # line: the first executable it runs that is from no package, not under /etc or /home
  local p; while read -r p; do
    [[ -n $p && -f $p && -x $p && $p != /etc/* && $p != /home/* ]] && ! is_pkg_file "$p" && ! is_protected_path "$p" && { echo "$p"; return 0; }
  done < <(progs_in "$1"); return 1; }
rc_comment_exec() { # file: comment out active lines that rc_unowned_exec matches (keeps owner, mode and inode)
  local f=$1 t l; t=$(mktemp) || return 1
  unflag "$f"; backup_file "$f"
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ ! $l =~ ^[[:space:]]*# && -n ${l//[[:space:]]/} ]] && rc_unowned_exec "$l" >/dev/null; then echo "# disabled by cp scripts: $l"; else echo "$l"; fi
  done <"$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
}

# bad_script PATH: script_kind (lib/common.sh) of a text file from no package. bad_progs LINE [KIND]: the programs a line
# names that are of that kind ("backdoor" when not given).
bad_script() {
  [[ -f $1 ]] && (( $(wc -c <"$1") < 262144 )) && ! is_pkg_file "$1" && ! is_protected_path "$1" && LC_ALL=C grep -Iq . "$1" && script_kind "$1"
}
bad_progs() { local p; while read -r p; do [[ -n $p && $(bad_script "$p") == "${2:-backdoor}" ]] && echo "$p"; done < <(progs_in "$1"); }
naming_off_stream() { # file program... : active lines that name one of the programs become comments
  local f=$1; shift
  # through the environment: FreeBSD's awk refuses a newline in a -v value
  CP_LINES=$(printf '%s\n' "$@") awk '
    BEGIN { n = split(ENVIRON["CP_LINES"], p, "\n") }
    /^[ \t]*#/ { print; next }
    { for (i = 1; i <= n; i++) if (p[i] != "" && index($0, p[i])) { print "# disabled by cp scripts: " $0; next } print }' "$f"
}
# An alias that puts something else in the place of sudo, su, doas or passwd ("alias sudo=doas" and "sudo=sudo -E" stay).
alias_hijack_stream() {
  awk '
    /^[ \t]*alias[ \t]+(sudo|su|doas|passwd)([ \t]*=|[ \t])/ {
      l = $0; sub(/^[ \t]*alias[ \t]+/, "", l); name = l; sub(/[ \t=].*/, "", name)
      v = substr(l, length(name) + 1); sub(/^[ \t=]*["\047]?[ \t]*/, "", v); gsub(/^\\/, "", v)
      w = v; sub(/[ \t"\047;|&].*/, "", w); sub(/^\/(usr\/(local\/)?)?s?bin\//, "", w)
      if ((w != name && w != "doas" && w != "sudo") || v ~ /[;|&><`]|\$\(/) { print "# disabled by cp scripts: " $0; next }
    }
    { print }' "$1"
}

# ---------- text consoles: getty classes with al= log a user in without a password ----------
getty_al() { # gettytab -> "class user" for every class name whose entry (or the one its tc= names) has al=
  awk '
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    { l = $0; sub(/^[ \t]+/, "", l); more = sub(/\\$/, "", l); buf = buf l; if (more) next
      n = split(buf, f, ":"); m = split(f[1], nm, "|"); al = ""; tc = ""
      for (i = 2; i <= n; i++) { if (f[i] ~ /^al=/) al = substr(f[i], 4); if (f[i] ~ /^tc=/) tc = substr(f[i], 4) }
      for (j = 1; j <= m; j++) { A[nm[j]] = al; T[nm[j]] = tc; O[++c] = nm[j] }
      buf = "" }
    END { for (i = 1; i <= c; i++) { k = O[i]; for (d = 0; d < 8 && A[k] == "" && T[k] != ""; d++) k = T[k]; if (A[k] != "") print O[i], A[k] } }' "$1"
}
ttys_al() { # ttys gettytab -> "tty user" for every active getty line whose class logs a user in
  awk '
    NR == FNR { u[$1] = $2; next }
    /^[ \t]*#/ { next }
    match($0, /getty[ \t]+[^" \t]+/) && $0 ~ /[ \t](on|onifconsole|onifexists)([ \t]|$)/ { c = substr($0, RSTART, RLENGTH); sub(/^getty[ \t]+/, "", c); if (c in u) print $1, u[c] }' <(getty_al "$2") "$1"
}
ttys_al_stream() { # ttys tty... : those lines get the plain class (Pc on a screen console, 3wire on a serial line)
  local f=$1; shift
  awk -v list=" $* " '
    !/^[ \t]*#/ && index(list, " " $1 " ") && match($0, /getty[ \t]+[^" \t]+/) { $0 = substr($0, 1, RSTART - 1) "getty " ($1 ~ /^ttyv/ ? "Pc" : "3wire") substr($0, RSTART + RLENGTH) }
    { print }' "$f"
}
