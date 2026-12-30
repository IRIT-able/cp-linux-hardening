#!/usr/bin/env bash
# 100-persistence.sh - backdoors and persistence. Catalog: "Cron & persistence / backdoors".
# Acts on what is clearly planted (listeners, reverse shells, hooks that run a program from no package, keys, trust files), each kind
# behind its own option in config.conf; everything else is reported for a human to judge.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "PERSISTENCE" "$@"
pkg_cache_load   # here, so that every $(...) below has it

SUS='(\bnc(\.traditional|\.openbsd)?[[:space:]]|\bncat\b|\bnetcat\b|\bsocat\b|/dev/tcp/|/dev/udp/|bash -i|sh -i|python[0-9.]* -c|perl -e|base64 (-d|--decode)|(curl|wget) [^|]*\|[[:space:]]*(ba)?sh|mkfifo|chmod \+s|chmod [0-7]*777|msfvenom|meterpreter|backdoor|keylog|LD_PRELOAD)'
# The word has to be nc itself ("wget -nc -l 2" is a mirror job) and the option its own, not a later command's.
NC_CRON='^([^#]*[^[:alnum:]_.#-])?(nc|ncat|netcat|nc\.traditional|nc\.openbsd)([[:space:]][^#;&|]*)?[[:space:]]-[a-zA-Z]*[le]'
owned() { is_pkg_file "$1"; }
# drop_lines -E|-F PATTERN FILE: FILE without the matching lines. When nothing else was in it, a comment is printed: an empty
# result is refused as a failed edit (cron_install, put_back), and the line would stay. Fails when grep itself fails.
drop_lines() {
  local o rc; o=$(grep -v "$1" -- "$2" "$3"; echo "x$?"); rc=${o##*x}; o=${o%x*}
  (( rc < 2 )) || return 1
  if [[ -n ${o//[[:space:]]/} ]]; then printf '%s' "$o"; else echo "# cp scripts removed the only line here (it started a backdoor; copy in the backup folder)"; fi
}
# remove_backdoor pid script cronfile... : the fix the Mint keys give (delete the script, kill it), plus its cron launcher.
remove_backdoor() {
  local pid=$1 script=$2 f t re a; shift 2
  # the whole path only: /usr/local/bin/sync does not take the lines of /usr/local/bin/sync-backup with it
  re="(^|[^A-Za-z0-9._/-])$(sed 's/[][\.*^$/+?(){}|]/\\&/g' <<<"$script")(\$|[^A-Za-z0-9._/-])"
  for f in "$@"; do
    t=$(mktemp) || return 1
    drop_lines -E "$re" "$f" >"$t" && cron_install "$f" "$t"; rm -f "$t"
  done
  backup_file "$script"; rm -f -- "$script"
  kill "$pid" 2>/dev/null
  for f in /proc/[0-9]*/cmdline; do   # other processes that run this very file
    mapfile -d '' -t a <"$f" 2>/dev/null || continue
    pid=${f#/proc/}; pid=${pid%/cmdline}; [[ $pid != "$$" && $pid != "$BASHPID" ]] && in_list "$script" "${a[@]:0:4}" && kill "$pid" 2>/dev/null
  done
  return 0
}

# Listener / reverse-shell lines in start-up files (rc.local, shell rc files). PERSIST_FIX; scored on practice images.
# LISTEN_RE (lib/common.sh) says what counts as one.
# unit_files TYPE...: the unit files of these types, NUL-separated: regular files, and links to a file outside the unit folders
# ("systemctl enable /opt/x/x.service" makes one). Links in *.wants and *.requires and aliases of other units are left out.
unit_files() {
  local f r t names=(); for t; do names+=(-o -name "*.$t"); done
  while IFS= read -r -d '' f; do
    if [[ -L $f ]]; then
      r=$(readlink -f "$f"); [[ -f $r && $f != */*.@(wants|requires|upholds)/* ]] || continue
      case $r in /etc/systemd/*|/usr/lib/systemd/*|/lib/systemd/*|/usr/local/lib/systemd/*|/run/systemd/*|*/.config/systemd/*|*/.local/share/systemd/*) continue ;; esac
    fi
    printf '%s\0' "$f"
  done < <(find /etc/systemd /usr/lib/systemd/system /usr/lib/systemd/user /usr/local/lib/systemd /home/*/.config/systemd /home/*/.local/share/systemd /root/.config/systemd \
             -xdev \( -type f -o -type l \) \( "${names[@]:1}" \) -print0 2>/dev/null)
}
remove_unit() { # unit unit-file [timer-file]
  local u=$1 uf=$2 tf=${3:-}
  [[ -L $uf ]] && backup_file "$(readlink -f "$uf")"   # the linked file itself stays where it is
  [[ -n $tf && -f $tf ]] && { systemctl disable --now "${u%.service}.timer"; backup_file "$tf"; rm -f "$tf"; }
  systemctl disable --now "$u"; backup_file "$uf"; rm -f "$uf"
  rm -f /etc/systemd/system/*.wants/"$u" /etc/systemd/system/*.requires/"$u" /etc/systemd/system/*.wants/"${u%.service}.timer"
  systemctl daemon-reload; systemctl reset-failed "$u" 2>/dev/null; return 0
}

# ---------- which program a line runs, and commenting lines out ----------
# progs_in LINE: every path in it, whatever its place (only used where the file behind the path is read and judged).
progs_in() { grep -oE '(^|[]['"'"'[:space:]"`=+(;!,|&<>@{-])/[A-Za-z0-9._/-]+' <<<"$1" | sed -E 's/^[^/]//' | sort -u; }   # "!" : vim's :!cmd
# prog_words LINE: the paths a line runs, "KIND<tab>PATH<tab>the whole quoted text it began", in order. The line is read as a
# shell reads it, after the way to a command of udev rules, units, apt, dpkg, modprobe, interfaces, anacron and vim. KIND:
#   C  in the place of a command (line start, after ; & | ( then do sudo nohup ..., sh -c '...')
#   S  a file handed to an interpreter (sh FILE, . FILE, python3 FILE, cat FILE | sh)
#   L  a library in LD_PRELOAD and the like
#   X  an argument or a value, which only counts when it is a program itself (a wrapper's argument, BEACON=/path)
# Output files, the arguments of cp, tar, grep, echo, test and other tools that run nothing, and names the shell still has
# to fill in ("/srv/www-$(date).tgz") are not programs.
PROG_AWK='
  function base(p) { sub(/^.*\//, "", p); return p }
  function emit(t, p) {
    sub(/[:,]+$/, "", p)
    if (p !~ /^\/[^*?$%`(){}<>|;&"\047\\ \t]*[^*?$%`(){}<>|;&"\047\\ \t\/]$/ || p ~ /:\//) return
    if (SOFT[D] && t == "C") t = "X"
    print t "\t" p "\t" FULL[D]; FULL[D] = ""
  }
  function reset() { POS[D] = 1; CMD[D] = ""; WR[D] = ""; SCR[D] = 0; PREV[D] = ""; PSK[D] = 0; OSK[D] = 0; RED[D] = 0; HELD[D] = "" }
  function held(t,   n, a, i) { n = split(HELD[D], a, " "); for (i = 1; i <= n; i++) emit(t, a[i]) }
  # the end of one command: what it was given may be a program after all
  function fin(pipe,   h, n, a) {
    h = HELD[D]
    if (CMD[D] ~ SH && !SCR[D] && PIPED[D] != "") { HELD[D] = PIPED[D]; held("S") }
    else if (CMD[D] ~ /^(cp|mv|install|ln)$/) { n = split(h, a, " "); if (a[n] ~ /^\/(usr\/)?s?bin(\/|$)/) held("X") }
    else if (CMD[D] == "chmod" && h ~ /(^| )([0-7]?[2-7][0-7][0-7][0-7]|[ugoa]*[+=][rwxt]*s[rwxst]*)( |$)/) held("X")
    PIPED[D] = pipe ? h : ""; reset()
  }
  function lib(v,   n, a, i) { n = split(v, a, /[ \t:]+/); for (i = 1; i <= n; i++) emit("L", a[i]) }
  function assign(w,   k, v) {
    k = w; sub(/\+?=.*/, "", k); v = substr(w, index(w, "=") + 1)
    if (k ~ /^LD_/) lib(v); else if (k ~ /^(BASH_ENV|ENV)$/) emit("S", v); else if (k == "PROMPT_COMMAND") emit("C", v); else emit("X", v)
  }
  function command(w) {      # w is in the place of a command
    if (w ~ /^[!@+-]+\//) sub(/^[!@+-]+/, "", w)
    emit("C", w); CMD[D] = base(w); PREV[D] = ""; FULL[D] = ""
    if (CMD[D] in OPTV) { WR[D] = CMD[D]; PSK[D] = CMD[D] ~ /^(flock|timeout|chroot|chrt|taskset)$/ } else { WR[D] = ""; POS[D] = 0 }
  }
  function endw(w, lit,   p, v) {
    if (w == "") return
    if (RED[D]) { if (RED[D] == 2 && CMD[D] ~ SH) emit("S", w); RED[D] = 0; return }
    if (match(w, /:[-=]\/[A-Za-z0-9._\/-]+\}/)) emit("X", substr(w, RSTART + 2, RLENGTH - 3))      # ${BEACON:=/path}
    if (POS[D]) {
      if (OSK[D]) { OSK[D] = 0; return }
      if (w ~ /^(if|then|else|elif|fi|while|until|do|done|esac|!|\{|\}|time)$/) return
      if (w ~ /^[A-Za-z_][A-Za-z0-9_]*\+?=/) { assign(w); return }
      if (WR[D] != "") {
        if (WR[D] == "command" && w ~ /^-[vV]+$/) { CMD[D] = "test"; WR[D] = ""; POS[D] = 0; return }
        if (w ~ /^-/) { OSK[D] = (w ~ /^-[a-zA-Z]$/ && index(OPTV[WR[D]], substr(w, 2))); return }
        if (PSK[D]) { PSK[D] = 0; return }
        if (w ~ /^[0-9.]+[smhd]?$/) return
      }
      command(w); return
    }
    p = PREV[D]; PREV[D] = w
    if (w == "]]" && CMD[D] == "[[") { reset(); return }
    if (p ~ /^--?(exec|execdir|ok|okdir|startas)$/ || (CMD[D] == "start-stop-daemon" && p ~ /^-[xa]$/) || (CMD[D] ~ /^(eval|trap|watch)$/ && p == "") || w ~ /^!+\// || (CMD[D] ~ SHC && p ~ /^-[a-zA-Z]*c$/)) { command(w); return }
    if (w ~ /(exec|command|cmd)[=:]\//) { v = w; sub(/^.*(exec|command|cmd)[=:]/, "", v); emit("C", v); return }
    if (CMD[D] ~ RUNS && !SCR[D]) {
      if (w ~ /^[-+]/) { if (iscode(w)) SCR[D] = 1; return }
      if (CMD[D] == "java" && p != "-jar") return
      if ((CMD[D] ~ /^(python|perl|ruby)/ && p ~ /^-[WXIrC]$/) || (CMD[D] ~ /^php/ && p ~ /^-[cdtSz]$/) || (CMD[D] ~ SH && p ~ /^[-+][oO]$/) || (CMD[D] == "crontab" && p == "-u") || (CMD[D] ~ /^node/ && p ~ /^(-r|--require)$/)) return
      SCR[D] = 1; emit("S", w); return
    }
    if (CMD[D] ~ TOOL) { HELD[D] = HELD[D] " " w; return }
    if (w ~ /^[A-Za-z_][A-Za-z0-9_]*=/) assign(w); else if (lit) emit("X", w)
  }
  function iscode(w) {
    if (CMD[D] ~ /^python/) return w ~ /^-[a-zA-Z]*[cm]$/
    if (CMD[D] ~ /^(perl|ruby|lua)/) return w ~ /^-[a-zA-Z0-9]*[eE]$/
    if (CMD[D] ~ /^php/) return w ~ /^-r$/
    if (CMD[D] ~ /^node/) return w ~ /^(-e|-p|--eval|--print)$/
    return CMD[D] ~ SH && w ~ /^-[a-zA-Z]*c$/
  }
  function close_q(s, i, c,   n) {      # the place of the quote that ends the one at i
    for (n = length(s); ++i <= n;) { if (c != "\047" && substr(s, i, 1) == "\\") { i++; continue } if (substr(s, i, 1) == c) return i }
    return 0
  }
  function close_p(s, i,   n, d, c) {   # the ) that ends the ( at i
    for (n = length(s); i <= n; i++) { c = substr(s, i, 1)
      if (c == "\\") i++; else if (c == "\047" || c == "\"") { d2 = close_q(s, i, c); if (d2) i = d2 }
      else if (c == "(") d++; else if (c == ")" && --d == 0) return i }
    return 0
  }
  function subst(s,   i, n, c, e) {     # the $(...) and `...` in a text
    n = length(s); for (i = 1; i <= n; i++) { c = substr(s, i, 1)
      if (c == "\\") i++
      else if (c == "`") { e = close_q(s, i, c); if (!e) e = n + 1; scan(substr(s, i + 1, e - i - 1), 1, "", 0); i = e }
      else if (c == "$" && substr(s, i + 1, 2) ~ /^\([^(]/) { e = close_p(s, i + 1); if (!e) e = n + 1; scan(substr(s, i + 2, e - i - 2), 1, "", 0); i = e } }
  }
  function quoted(r, c,   p, n, a, i) {       # a word that is one quoted text
    if (RED[D] || (POS[D] && OSK[D])) { RED[D] = OSK[D] = 0; if (c == "\"") subst(r); return }
    if (r !~ /[ \t;|&()<>]/) { if (c == "\"" && r ~ /[$`]/) endw("\001", 0); else endw(r, 1); return }
    if (POS[D]) {
      if (PSK[D]) { PSK[D] = 0; return }
      scan(r, 1, "", 0); POS[D] = 0; WR[D] = ""; CMD[D] = "quoted"; return
    }
    p = PREV[D]; PREV[D] = "\001"
    if (r ~ /^[ \t]*[|]/ || CMD[D] ~ /^(eval|trap|watch|at|batch)$/ || p ~ /^--?exec$/ || (CMD[D] ~ SHC && p ~ /^-[a-zA-Z]*c$/)) { SCR[D] = 1; scan(r, 1, "", 0); return }
    if (CMD[D] ~ /^g?m?awk$/ || (CMD[D] ~ RUNS && iscode(p))) { SCR[D] = 1; scan(r, 0, "code", 0); return }
    if (c == "\"") subst(r)
    if (CMD[D] ~ TOOL) return
    n = split(r, a, /[ \t]+/); for (i = 1; i <= n; i++) emit("X", a[i])
  }
  function scan(s, pos, cmd, soft,   i, n, c, w, lit, e, r, nx, k) {
    D++; reset(); PIPED[D] = ""; POS[D] = pos; CMD[D] = cmd; SOFT[D] = soft; FULL[D] = (s ~ /^\/[^"\047;|&$]* / ? s : "")
    n = length(s); w = ""; lit = 1
    for (i = 1; i <= n; i++) {
      c = substr(s, i, 1); nx = substr(s, i + 1, 1)
      if (c == "\\") { w = w nx; i++; continue }
      if (c == "\047" || c == "\"") {
        e = close_q(s, i, c); if (!e) e = n + 1
        r = substr(s, i + 1, e - i - 1); if (c == "\"") gsub(/\\"/, "\"", r)
        i = e; nx = substr(s, i + 1, 1)
        if (w ~ /^[\[{$]$/) w = ""
        if (w == "" && (nx == "" || nx ~ /[ \t;&|)(,\]}<>]/)) { quoted(r, c); continue }
        if (w ~ /=$/) {
          k = w; sub(/\+?=$/, "", k)
          if (k ~ /^LD_/) lib(r)
          else if (k ~ /^(BASH_ENV|ENV)$/) emit("S", r)
          else scan(r, 1, "", k !~ /^(PROMPT_COMMAND|-.*(exec|command|cmd))$/)
          w = w "\001"; lit = 0; continue
        }
        if (c == "\"" && r ~ /[$`]/) { subst(r); lit = 0 }
        if (r ~ /[ \t]/) lit = 0
        w = w r; continue
      }
      if (c == "`") { e = close_q(s, i, c); if (!e) e = n + 1; scan(substr(s, i + 1, e - i - 1), 1, "", 0); w = w "\001"; lit = 0; i = e; continue }
      if ((c == "$" || ((c == "<" || c == ">") && w == "")) && nx == "(") {
        e = close_p(s, i + 1); if (!e) e = n + 1
        r = substr(s, i + 2, e - i - 2); if (r !~ /^\(/) scan(r, 1, "", 0)
        w = w "\001"; lit = 0; i = e; continue
      }
      if (c == " " || c == "\t") { endw(w, lit); w = ""; lit = 1; continue }
      if (c == "#" && w == "") break
      if (c == ">" || c == "<") {
        if (w !~ /^[0-9]+$/) endw(w, lit)
        w = ""; lit = 1; RED[D] = (c == "<" && nx != "<" ? 2 : 1)
        while (substr(s, i + 1, 1) ~ /[<>&|-]/) i++
        continue
      }
      if (c == "&" && nx == ">") { endw(w, lit); w = ""; lit = 1; continue }
      if (c == ";" || c == "&" || c == "|" || c == ")") {
        endw(w, lit); w = ""; lit = 1
        if (CMD[D] == "[[" && !POS[D] && c != ";") continue
        e = (c == "|" && nx != "|"); while (substr(s, i + 1, 1) ~ /[;&|]/ && !(substr(s, i + 1, 2) == "&>")) i++
        fin(e); continue
      }
      if (c == "(") {
        if (w == "") { fin(0); continue }
        if (nx == ")") { w = ""; lit = 1; i++; fin(0); continue }
        k = w; w = ""; lit = 1; fin(0)
        if (k !~ /(^|[^A-Za-z0-9_])(system|systemlist|popen|Popen|run|call|check_call|check_output|getoutput|exec[lv]?p?e?|spawn[A-Za-z]*|job_start|jobstart|term_start|shell_exec|passthru|proc_open)$/) { POS[D] = 0; CMD[D] = k }
        continue
      }
      if (w == "" && c == ",") continue
      if (c == "$" || c == "*" || c == "?") lit = 0
      w = w c
    }
    endw(w, lit); fin(0); D--
  }
  BEGIN {
    SH = "^(ba|da|z|k|a)?sh$"; SHC = "^((ba|da|z|k|a)?sh|su|runuser|sg|script)$"
    RUNS = "^((ba|da|z|k|a)?sh|source|[.]|(python|perl|ruby|php|lua)[0-9.]*|node|nodejs|java|tclsh|expect|insmod|crontab)$"
    TOOL = "^(echo|print|printf|logger|wall|test|\\[|\\[\\[|ls|cat|zcat|gunzip|gzip|bzip2|xz|zstd|base64|openssl|xxd|cp|mv|rm|rmdir|mkdir|touch|chmod|chown|chgrp|chattr|stat|ln|install|mktemp|readlink|realpath|dirname|basename|[efz]?grep|sed|cut|sort|tail|head|less|more|wc|tr|tar|zip|unzip|rsync|scp|sftp|curl|wget|file|md5sum|sha1sum|sha256sum|cmp|diff|which|type|hash|cd|pushd|umask|du|df|mount|umount|mysqldump|pg_dump|setcap|getcap|open|for|case|select|return|exit|unset|alias)$"
    n = split("sudo:ughpCrtDRUT doas:uC nice:n ionice:cnp timeout:ks flock:wE env:uC chroot: nohup: setsid: exec:a command: builtin: stdbuf:ioe taskset: chrt: xargs:nPILdEas strace:oeps watch:n pkexec: busybox: system: unshare: nsenter:tSG systemd-run:puM systemd-cat:tp dbus-run-session: dbus-launch: gosu: parallel:j", W, " ")
    for (i = 1; i <= n; i++) { split(W[i], O, ":"); OPTV[O[1]] = O[2] "" }
  }
  {
    s = $0; D = 0
    if (tolower(s) ~ /(-invoke|post-invoke-success|pre-install-pkgs)/ && s ~ /"/ && s !~ /^[ \t]*(pre|post)-invoke[ \t]*=/) {      # apt
      while ((i = index(s, "\"")) > 0) { e = close_q(s, i, "\""); if (!e) e = length(s) + 1; scan(substr(s, i + 1, e - i - 1), 1, "", 0); s = substr(s, e + 1) }
      next
    }
    if (s ~ /(^|,[ \t]*|[ \t])(RUN|PROGRAM|IMPORT)(\{[a-z]+\})?[ \t]*[-+:=]?=[ \t]*e?"/) {      # udev
      while (match(s, /(RUN|PROGRAM|IMPORT)(\{[a-z]+\})?[ \t]*[-+:=]?=[ \t]*e?"/)) {
        k = substr(s, RSTART, RLENGTH); i = RSTART + RLENGTH - 1; e = close_q(s, i, "\""); if (!e) e = length(s) + 1
        if (k !~ /\{(builtin|file|db|cmdline|parent)\}/) scan(substr(s, i + 1, e - i - 1), 1, "", 0)
        s = substr(s, e + 1) }
      next
    }
    if (s ~ /^[ \t]*(Exec[A-Za-z]*|[A-Za-z-]+-script|(pre|post)-invoke|[Ss][Ss][Hh][Cc][Oo][Mm][Mm][Aa][Nn][Dd])[ \t]*=/) { sub(/^[^=]*=[ \t]*/, "", s); sub(/^[-@:+!|]+/, "", s) }
    else if (s ~ /^[ \t]*(install|remove)[ \t]+[A-Za-z0-9_][A-Za-z0-9_*-]*[ \t]+/) sub(/^[ \t]*[a-z]+[ \t]+[^ \t]+[ \t]+/, "", s)      # modprobe ("snd-x" too)
    else if (s ~ /^[ \t]*((pre|post)-)?(up|down)[ \t]+/) sub(/^[ \t]*[a-z-]+[ \t]+/, "", s)      # interfaces
    else if (s ~ /^[ \t]*([0-9]+|@[a-z]+)[ \t]+[0-9]+[ \t]+[^ \t\/]+[ \t]+/) sub(/^[ \t]*[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", s)      # anacron
    scan(s, 1, "", 0)
  }'
prog_words() { [[ $1 == */* ]] || return 0; awk "$PROG_AWK" <<<"$1"; }
# A missing path still counts when it sits where a package would not leave a hole
# (/usr/local, a hidden name, a home or temp directory). Stock start-up files name
# optional docs under /usr/share that may simply be uninstalled.
missing_prog() {
  local p=$1
  [[ -e $p ]] && return 1
  case $p in
    /usr/local/*|/opt/*|/tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*|/srv/*) return 0 ;;
  esac
  [[ $(basename "$p") == .* ]] && return 0
  return 1
}
# Files the system or a package's install script writes: in no package's list, yet no one's plant to start or source.
stock_file() {
  case $1 in
    */.*) return 1 ;;
    /etc/profile|/etc/bash.bashrc|/etc/environment|/etc/hostname|/etc/hosts|/etc/passwd|/etc/group|/etc/shadow|/etc/fstab|/etc/mtab|/etc/resolv.conf|/etc/timezone|\
    /etc/localtime|/etc/locale.conf|/etc/machine-id|/etc/default/*|/etc/profile.d/*|/etc/mysql/debian.cnf) return 0 ;;
  esac
  is_ucf_file "$1"
}
unowned_prog() { # line -> first program it runs (prog_words) that is not from a package; the scoring engine's never count
  # A file that cannot be executed and looks like data (a pid file, a log, a lock, a socket: in /run, /var/run, /var/log,
  # /var/lib, /var/cache, /var/spool or named *.pid/*.lock/*.log/*.sock/*.state) is no program unless an interpreter reads
  # it. With SKIP_HOME set, programs inside a home folder (the user's own) are passed over; with STOCK_TEXT set, programs that
  # do not exist (a packaged script may name an optional one, "[ -x /usr/local/lib/x/hook ] && ...").
  local t p q
  while IFS=$'\t' read -r t p q; do
    [[ -n $q && -f $q ]] && p=$q
    is_protected_path "$p" && continue
    hook_kept "$p" && continue      # the README names it (HOOK_KEEP)
    [[ -n ${SKIP_HOME:-} && $p == /@(home|root)/* ]] && continue
    if [[ -f $p ]]; then
      owned "$p" && continue
      if [[ ! -x $p ]]; then
        [[ $t == X ]] && continue
        [[ $t == C ]] && [[ $p == /run/* || $p == /var/run/* || $p == /var/log/* || $p == /var/lib/* || $p == /var/cache/* || $p == /var/spool/* || $p =~ \.(pid|lock|log|sock|state)$ ]] && continue
      fi
      [[ $t == C && -x $p ]] || ! stock_file "$p" || continue
    elif [[ $t == X || -n ${STOCK_TEXT:-} ]] || ! missing_prog "$p"; then continue
    fi
    # a required service's own program is the business's, unless it looks like a backdoor (reported once, required_note)
    # (one that others can write to is a mode to repair, not a plant)
    if required_prog "$p" && { q=$(prog_bad_why "$p"); [[ -z $q ]] || [[ $q == "others can write to it" && $(script_kind "$p") != backdoor ]]; }; then [[ -z $REQ_NOTE ]] || echo "$p" >>"$REQ_NOTE"; continue; fi
    echo "$p"; return 0
  done < <(prog_words "$1"); return 1
}
# Programs of the services in REQUIRED_SERVICES whose unit is from no package (a business's own application), and their folder.
REQ_PROGS=(); REQ_DIRS=(); REQ_NOTE=""
required_prog() { # PATH
  local e
  for e in "${REQ_PROGS[@]}"; do [[ $1 == "$e" ]] && return 0; done
  for e in "${REQ_DIRS[@]}"; do [[ $1 == "$e" || $1 == "$e"/* ]] && return 0; done
  return 1
}
app_dir() { # PATH -> the folder an application has for itself; nothing for a shared one
  case $1 in
    /opt/*/*|/srv/*/*) cut -d/ -f1-3 <<<"$1" ;;
    /var/www/*/*|/var/lib/*/*) cut -d/ -f1-4 <<<"$1" ;;
    /usr/local/lib/*/*|/usr/local/libexec/*/*|/usr/local/share/*/*) cut -d/ -f1-5 <<<"$1" ;;
  esac
}
# is_required_unit UNIT: as is_protected_service; "portal@one.service" and "portal@.service" also belong to the service "portal".
is_required_unit() {
  local n=${1%.service} e; is_protected_service "$n" && return 0
  [[ $n == *@* ]] || return 1
  is_protected_service "${n%%@*}" && return 0
  [[ $n == *@ ]] || return 1
  for e in "${REQUIRED_SERVICES[@]}"; do [[ $e == "$n"* ]] && return 0; done; return 1
}
required_progs_load() {
  local e n d f t p
  for e in "${REQUIRED_SERVICES[@]}"; do
    n=${e%.service}; for n in "$n" "$(svc_key "$e")" "${n%%@*}@"; do
      [[ -f /usr/lib/systemd/system/$n.service || -f /lib/systemd/system/$n.service ]] && is_pkg_file "/usr/lib/systemd/system/$n.service" && continue
      for d in /etc/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system; do
        f=$d/$n.service; [[ -f $f ]] && ! is_pkg_file "$f" || continue
        while IFS=$'\t' read -r t p _; do
          [[ $t == [CS] ]] && ! is_pkg_file "$p" || continue
          REQ_PROGS+=("$p"); p=$(app_dir "$p"); [[ -n $p ]] && REQ_DIRS+=("$p")
        done < <(CP_RE='^[ \t]*Exec[A-Za-z]*[ \t]*=' logical_lines "$f" | cut -f2- | while IFS= read -r p; do prog_words "$p"; done)
      done
    done
  done
}
startup_progs_re() { # paths -> one ERE that matches them as whole paths (/usr/local/bin/sync is not /usr/local/bin/sync-backup)
  printf '(^|[^A-Za-z0-9._/-])(%s)($|[^A-Za-z0-9._/-])' "$(printf '%s\n' "$@" | sed 's/[][\.*^$/+?(){}|]/\\&/g' | paste -sd'|')"
}
# Packaged hook scripts, udev rules and units whose content is no longer the package's (dpkg's own checksums): a line added to
# /etc/cron.daily/dpkg runs as root like a script of its own. pkg_edited FILE; foreign FILE: from no package, or edited.
declare -A EDITED=()
edited_load() {
  local f
  while IFS= read -r f; do EDITED[/$f]=1; done < <(
    { dpkg-query -W -f='${Conffiles}\n' 2>/dev/null | awk '$1 ~ /^\/etc\/(cron\.|init\.d\/|update-motd\.d\/|profile\.d\/|X11\/|gdm|kernel\/|initramfs-tools\/|network|NetworkManager\/|dhcp\/|udev\/|apm\/|ppp\/)/ && $2 ~ /^[0-9a-f]+$/ { print $2 "  " substr($1, 2) }'
      grep -hE '  (usr/)?lib/(systemd/(system|user|system-generators|user-generators|system-sleep|system-shutdown)/|udev/rules\.d/|NetworkManager/dispatcher\.d/)' /var/lib/dpkg/info/*.md5sums 2>/dev/null
    } | (cd / && LC_ALL=C md5sum -c --quiet 2>/dev/null) | sed -nE 's/^(.*): FAILED$/\1/p' | sort -u)
}
pkg_edited() { [[ -n ${EDITED[$1]:-}${EDITED[/usr$1]:-}${EDITED[${1#/usr}]:-} ]]; }
foreign() { ! owned "$1" || pkg_edited "$1"; }
# file_shell FILE: the shell that reads this file (sh, bash or zsh), when it is a shell file and that shell can parse it now.
file_shell() {
  local s l; l=$(head -c 200 "$1" 2>/dev/null | tr -d '\0' | head -1)
  case $l in
    '#!'*) [[ $l =~ ^#!.*(/|[[:space:]])(ba|da|z|k)?sh([[:space:]]|$) ]] || return 0; case $l in *bash*|*ksh*) set -- "$1" bash ;; *zsh*) set -- "$1" zsh ;; *) set -- "$1" sh ;; esac ;;
    *) case $1 in
         */.z*|*/zsh/z*) set -- "$1" zsh ;;
         /etc/environment|/etc/environment.d/*|/etc/crontab|/etc/anacrontab|/etc/cron.d/*|/var/spool/cron/*|*.conf|*.service|*.rules|*.gitconfig|*/git/config|*.cfg|*vimrc*) return 0 ;;
         /etc/profile*|/etc/bash*|*/.bash*|*/.profile|*/.xsession*|*/.xprofile|*/.xinitrc|/etc/xprofile|/etc/default/*|/etc/rc.local|/etc/X11/*|/etc/xrdp/*.sh|/etc/gdm*|*completion*|/etc/cron.*|/etc/logrotate.*) set -- "$1" sh bash ;;
         *) return 0 ;;
       esac ;;
  esac
  local f=$1; shift
  for s in "$@"; do command -v "$s" >/dev/null 2>&1 && shell_text "$f" | "$s" -n 2>/dev/null && { echo "$s"; return 0; }; done
  return 0
}
# shell_text FILE [CONTENT]: the shell code of FILE (of CONTENT, its new text): all of it, or a logrotate file's scripts.
shell_text() {
  case $1 in
    /etc/logrotate.*) awk '/^[ \t]*(postrotate|prerotate|firstaction|lastaction|preremove)[ \t]*$/ { s = 1; next } /^[ \t]*endscript[ \t]*$/ { s = 0; next } s' "${2:-$1}" ;;
    *) cat "${2:-$1}" ;;
  esac
}
# logical_lines FILE: "FIRST LAST<tab>text" for each active line, a line that goes on in the next one (a backslash; in a shell
# file && || | at its end too) joined with it. With CP_RE set only those that match it. The scoring engine's lines are left out.
logical_lines() {
  local j=1; case $1 in /etc/environment|/etc/crontab|/etc/anacrontab|/etc/cron.d/*|/var/spool/cron/*|*.desktop) j=0 ;; *) [[ -n $(file_shell "$1") ]] && j=2 ;; esac
  awk -v join="$j" '
    function flush() {
      if (a && (ENVIRON["CP_RE"] == "" || t ~ ENVIRON["CP_RE"]) && tolower(t) !~ /\/cyberpatriot|\/ccs|ccsclient|scoring.*report|uniqueid|bluefire/) print a " " b "\t" t
      a = 0; t = "" }
    !a && /^[ \t]*(#|$)/ { next }
    { if (!a) a = NR; b = NR; l = $0; more = 0
      if (l ~ /^[ \t]*#/) next
      if (join && l ~ /\\$/) { sub(/\\$/, " ", l); more = 1 } else if (join == 2 && l ~ /(&&|\|)[ \t]*$/) { l = l " "; more = 1 }
      t = t l; if (!more) flush() }
    END { flush() }' "$1"
}
# put_text NEW FILE: NEW becomes FILE (backup first). A user's crontab goes through crontab(1): the spool file itself cannot be
# written (fs.protected_regular), and cron would go on with the old jobs.
put_text() {
  local rc; case $2 in
    /var/spool/cron/crontabs/*) cron_install "$2" "$1"; rc=$?; rm -f -- "$1"; return $rc ;;
    *) [[ -L $2 ]] && backup_file "$(readlink -f "$2")"   # the backup of a link is a link: its text is kept too
       backup_file "$2"; put_back "$1" "$2" ;;
  esac
}
# lines_off FILE NOTE LINE...: comment those lines out. A shell file that parsed before must parse after: when the line was the
# only command of an if or a loop, a ":" takes its place; when that does not help either, the file stays as it is.
# A "while true" loop that waited only in the line that goes (nc -l, the program itself) would now spin, or hang the log-in:
# "break" takes its place there.
lines_off() {
  local f=$1 note=$2 sh c t; shift 2
  local prog='
  function hit(i) { return (i in H) || index(L, " " i " ") }
  function heredocs(   i, j, w) {      # the text a command reads up to its end mark would run as commands without it
    for (i = 1; i <= NR; i++) if (index(L, " " i " ") && match(T[i], /(^|[^<])<<-?[ \t]*["\047\\]?[A-Za-z_][A-Za-z0-9_]*/)) {
      w = substr(T[i], RSTART, RLENGTH); sub(/^.*<<-?[ \t]*["\047\\]?/, "", w)
      for (j = i + 1; j <= NR && T[j] !~ ("^\t*" w "$"); j++) ;
      if (j <= NR) for (; j > i; j--) H[j] = 1 } }
  function loops(   i, j, k, m, n, t, a, p, w, c, d) {
    for (i = 1; i <= NR; i++) {
      for (j = 1; j <= d; j++) { IN[i, j] = ID[j]; if (!hit(i) && T[i] !~ /^[ \t]*#/ && T[i] ~ /(^|[^A-Za-z0-9_])(sleep|read|wait|inotifywait|tail)([^A-Za-z0-9_]|$)/) WAITS[ID[j]] = 1 }
      DEPTH[i] = d; t = T[i]; gsub(/\\./, "", t); gsub(/\047[^\047]*\047/, "q", t); gsub(/"[^"]*"/, "q", t); sub(/(^|[ \t;])#.*/, "", t)
      gsub(/[;&|()]/, " ; ", t); n = split(t, a, /[ \t]+/); p = ";"
      for (k = 1; k <= n; k++) { w = a[k]; if (w == "") continue
        if (p ~ /^(;|do|then|else|\{|!)$/) {
          if (w == "done" && d) d--
          else if (w ~ /^(while|until|for|select)$/) {
            c = ""; for (m = k + 1; m <= n && a[m] != ";" && a[m] != "do"; m++) c = c a[m] " "
            ID[++d] = ++nloop
            ENDLESS[nloop] = (w == "while" && c ~ /^((\/usr)?(\/bin\/)?true|:|\[\[? [0-9a-z]+ ((-eq|==?) [0-9a-z]+ )?\]\]?) $/) || (w == "until" && c ~ /^((\/usr)?(\/bin\/)?false) $/) || (w == "for" && c == "" && T[i] ~ /for[ \t]*\(\([^;]*;[ \t]*;/)
          } }
        p = w } } }
  function brk(i,   j) { for (j = DEPTH[i]; j > 0; j--) if (ENDLESS[IN[i, j]]) return WAITS[IN[i, j]] ? 0 : DEPTH[i] - j + 1; return 0 }
  { T[NR] = $0 }
  END { if (sh != "") { heredocs(); loops() }
    for (i = 1; i <= NR; i++) { if (!hit(i)) { print T[i]; continue }
      print ENVIRON["NOTE"] T[i]; if (i in H) continue; b = brk(i); if (b) print "break" (b > 1 ? " " b : ""); else if (c != "") print c } }'
  (( $# )) || { echo "no line of $f to comment out"; return 1; }
  sh=$(file_shell "$f")
  for c in "" ":"; do
    t=$(mktemp) || return 1
    NOTE=$note awk -v L=" $* " -v c="$c" -v sh="$sh" "$prog" "$f" >"$t" || { rm -f "$t"; return 1; }
    if [[ -z $sh ]] || shell_text "$f" "$t" | "$sh" -n 2>/dev/null; then put_text "$t" "$f"; return; fi
    rm -f "$t"
  done
  echo "without line(s) $* $f would no longer parse (an if or a loop over several lines) - left unchanged"; return 1
}
# has_line FILE ERE: an active line matches (one that is commented out already does not count).
has_line() { [[ -n $(CP_RE=$2 logical_lines "$1") ]]; }
# comment_matching FILE ERE: comment out every active line matching ERE.
comment_matching() {
  local l a b n lns=(); l=$(CP_RE=$2 logical_lines "$1") || return 1
  while read -r a b _; do [[ -n $a ]] && for ((n = a; n <= b; n++)); do lns+=("$n"); done; done <<<"$l"
  lines_off "$1" "# disabled by cp scripts: " "${lns[@]}"
}
# fix_lines WHAT FILE COMMAND...: fix, and a line for the player when FILE had to stay as it is.
fix_lines() { local w=$1 f=$2; shift 2; fix "$w" "$@" || report "$f was left as it is - read it and take those lines out by hand"; }
hook_remove() { remove_kept "$1"; }
# what chain_remove (lib/common.sh) needs here: from no package, a required service's, the programs a line starts
chain_foreign() { ! owned "$1"; }
chain_progs() { prog_words "$1" | awk -F'\t' '$1 == "C" || $1 == "S" { print $2 }'; }
CHAIN_FOREIGN=chain_foreign CHAIN_REQUIRED=required_prog CHAIN_RM=hook_remove CHAIN_PROGS=chain_progs
# tmpfiles_open_lines FILE: lines that give a path outside the shared temporary folders a mode others can write, or let
# others read the password hashes or sudo's rules ("z /etc/shadow 0644", "z /usr/local/sbin/job 0777"). A sticky
# folder (1777) is how /tmp is meant to be.
tmpfiles_open_lines() {
  awk '
    /^[[:space:]]*(#|$)/ { next }
    { t = $1; sub(/[+!=~^-]+$/, "", t); if (t !~ /^[zZmMfFwdDeEvqQaACLcbp]$/) next
      p = $2; m = $3; sub(/^[~:]+/, "", m); if (m !~ /^[0-7][0-7][0-7][0-7]?$/) next
      if (length(m) == 4 && substr(m, 1, 1) ~ /[1357]/) next
      if (p ~ "^/(tmp|var/tmp|dev/shm|run/lock|var/lock|var/crash|run/user|run/screen)(/|$)") next
      o = substr(m, length(m), 1) + 0
      if (o == 2 || o == 3 || o == 6 || o == 7) { print; next }
      if (o >= 4 && p ~ "^/etc/(g?shadow-?|sudoers(\\.d)?(/.*)?)$") print }' "$1"
}
tmpfiles_open_stream() {
  CP_LINES=$(tmpfiles_open_lines "$1") awk 'BEGIN { n = split(ENVIRON["CP_LINES"], a, "\n"); for (i = 1; i <= n; i++) if (a[i] != "") bad[a[i]] = 1 }
    ($0 in bad) { print "# disabled by cp scripts (opens a mode to others): " $0; next } { print }' "$1"
}
tmpfiles_open_off() { edit_file_with "$1" tmpfiles_open_stream "$1"; }
tmpfiles_suid_off() { safe_sed "$1" true 's/^([[:space:]]*[zZmMfFwd][+!-]*[[:space:]]+\/[^[:space:]]+[[:space:]]+0?[2-7][0-7]{3}([[:space:]].*)?)$/# disabled by cp scripts (set-UID\/set-GID mode): \1/'; }
ld_remove() { backup_file "$1"; rm -f -- "$1"; ldconfig; }
HOOKS_CHANGED=0; HOOK_HITS=0
# startup_lines FILE: "FIRST LAST<tab>PROGRAM" for each active line of a shell start-up file that runs a program from no package,
# in a system folder. A line that only asks for it ("if [ -x PROGRAM ]; then") is none.
startup_lines() {
  local n l p
  while IFS=$'\t' read -r n l; do
    p=$(SKIP_HOME=1 unowned_prog "$l") && printf '%s\t%s\n' "$n" "$p"
  done < <(CP_RE='(^|[^A-Za-z0-9._-])/(usr/local|opt|srv|var|tmp|dev/shm|etc|usr/lib|usr/share)/' logical_lines "$1")
}
# A decoded (DECSH_RE in lib/common.sh) or downloaded script piped into a shell ("| sha256sum" and "| shuf" are none).
DLSH_RE="$DECSH_RE|"'((curl|wget)[[:space:]])[^|]*[|][[:space:]]*(/usr)?(/bin/)?(ba|da)?sh([]["'"'"'[:space:];|&)}]|$)'
# A shell or program on the network in ONE line of a hook or cron table, for lines nobody reads by hand: LISTEN_RE without its last
# sign, an interactive shell alone ("bash -i -c JOB" loads the user's settings), which counts next to a network program only.
_NETP='((^|[^[:alnum:]_-])(nc(\.traditional|\.openbsd)?|ncat|netcat|socat|telnet|openssl)([^[:alnum:]_-]|$)|/dev/(tcp|udp)/)'
NETSH_RE="$_NCL|$_NCX|$_SOX|$_SOL|$_DEVSH|$_SHI.*$_NETP|(mkfifo|$_NETP).*$_SHI"
# hook_why LINE: what is wrong with a line of a hook: the program from no package it runs, or, with INLINE set, the line itself
# when it hands a shell to the network or runs a downloaded script (bash, nc and python are packaged programs).
hook_why() {
  unowned_prog "$1" && return 0
  [[ -n ${INLINE:-} && -n ${LISTEN_RE:-} ]] && ! is_protected_path "$1" && grep -Eq "$NETSH_RE|$DLSH_RE" <<<"$1" && echo "[$(cut -c1-90 <<<"$1")]"
}
# prog_lines FILE ERE: "FIRST LAST<tab>WHY" for each active line matching ERE that hook_why does not let pass.
prog_lines() {
  local n l p
  while IFS=$'\t' read -r n l; do p=$(hook_why "$l") && printf '%s\t%s\n' "$n" "$p"; done < <(CP_RE=$2 logical_lines "$1")
}
# unit_lines FILE LINE...: the lines to take out of a unit or drop-in. An empty "ExecStart=" clears the package's command: it goes
# too when no other ExecStart= is left in the file, or the service could not start again. Fails when the service is required and
# would be left without any command (1; also when FILE is the unit itself), or with another program than the one it has now (2).
# A line that only puts a program in front of the unit's own ("ExecStart=/x/wrap /usr/sbin/cron -f") goes: cron runs as before.
unit_lines() {
  local f=$1 u b n v out rc lns; shift; lns=" $* "
  out=$(awk -v L=" $* " '/^[ \t]*Exec[A-Za-z]*[ \t]*=/ { k = v = $0; sub(/^[ \t]*/, "", k); sub(/[ \t]*=.*/, "", k); sub(/^[^=]*=[ \t]*/, "", v)
      if (index(L, " " NR " ")) hit[k] = 1; else if (v == "") clear[k] = clear[k] " " NR; else keep[k] = 1 }
    END { for (k in hit) if (!(k in keep)) L = L clear[k]; print L; exit (("ExecStart" in hit) && !("ExecStart" in keep) ? 3 : 0) }' "$f"); rc=$?
  echo "$out"; (( rc == 3 )) || return $rc
  [[ $f == *.d/*.conf ]] || return 1
  u=${f%/*}; u=${u##*/}; u=${u%.d}
  is_required_unit "$u" || return 0
  [[ $u == *@*.service && ! -f /etc/systemd/system/$u ]] && u=${u%%@*}@.service      # portal@one.service runs portal@.service
  for b in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    [[ -f $b/$u ]] || continue
    v=$(awk '/^[ \t]*ExecStart[ \t]*=[ \t]*[^ \t]/ { sub(/^[^=]*=[ \t]*[-@:+!|]*/, ""); print $1; exit }' "$b/$u"); [[ -n $v ]] || continue
    while IFS=: read -r n b; do
      [[ $lns != *" $n "* || " ${b#*=} " == *[^[:space:]]*[[:space:]]"${v//\"/}"[[:space:]]* ]] || return 2
    done < <(grep -nE '^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*[^[:space:]]' "$f")
    return 0
  done
  return 1
}
HOOK_SRC=()   # "FILE<tab>ERE" of every hook file hook_case read: the programs root runs from them lose write access for others below
hook_case() { # label file ERE
  local label=$1 f=$2 re=$3 hits=() lns=() a b p n all INLINE=1 STOCK_TEXT=""
  is_protected_path "$f" && return 0
  HOOK_SRC+=("$f"$'\t'"$re")
  LC_ALL=C grep -Iq . "$f" || return 0      # empty, or no text
  owned "$f" && pkg_edited "$f" && STOCK_TEXT=1
  [[ $label == run-parts* ]] && ! owned "$f" && INLINE=""   # judged as a whole script further down (bad_script)
  while IFS=$'\t' read -r a p; do
    read -r a b <<<"$a"; hits+=("$p"); for ((n = a; n <= b; n++)); do lns+=("$n"); done
  done < <(prog_lines "$f" "$re")
  (( ${#hits[@]} )) || return 0
  HOOK_HITS=$((HOOK_HITS+1)); report "$label $f runs a program from no package, or a shell for the network: ${hits[*]}"
  [[ ${HOOK_FIX,,} == no ]] && return 0
  if [[ $label == "systemd drop-in" || $f == */systemd/*/*.@(conf|service) ]]; then
    a=$(unit_lines "$f" "${lns[@]}"); n=$?
    if (( n )); then
      p=""; [[ $f == *.d/*.conf ]] && { p=${f%/*}; p=${p##*/}; p=${p%.d}; p="sets the command of the required service ${p%.service}"; }
      (( n == 1 )) && p="holds the only command of its service${p:+ and $p}"
      report "$f $p: left; check ${hits[*]} by hand against the README"; return 0
    fi
    read -ra lns <<<"$a"
  fi
  if ! is_apply; then would "$label $f: disable it (runs ${hits[*]})"; chain_remove "$f" "${hits[@]}"; return 0; fi
  forensics_gate "disable $f" || return 0
  # a site's own backup job looks just like this: the player has to compare it with the README
  [[ $label == run-parts* ]] && end_warn "$f started ${hits[*]} (from no package) and is switched off - if the README names that job, set HOOK_FIX=\"no\" and copy it back from $CP_BACKUP$f"
  # The whole file goes only when it is from no package and every line in it (a section name, an empty ExecStart= aside) is one of these.
  all=$(CP_RE="" logical_lines "$f" | awk -F'\t' '$2 !~ /^[ \t]*(\[[A-Za-z0-9:.*@ _-]+\]|Exec[A-Za-z]*[ \t]*=)[ \t]*$/' | wc -l)
  if ! owned "$f" && (( all == ${#hits[@]} )); then fix "$label: remove $f (from no package; runs ${hits[*]}; copy in the backup folder)" hook_remove "$f"
  else fix_lines "$label: comment out the lines of $f that run ${hits[*]}" "$f" lines_off "$f" "# disabled by cp scripts: " "${lns[@]}"; fi
  HOOKS_CHANGED=1
  chain_remove "$f" "${hits[@]}"
}

edited_load; required_progs_load; REQ_NOTE=$(mktemp)
required_note() {
  local l; l=$(sort -u "$REQ_NOTE" | tr '\n' ' '); rm -f "$REQ_NOTE"; REQ_NOTE=""
  [[ -z $l ]] || report "programs of a required service are also started from start-up files or hooks; those lines stay - read them: $l"
}

# ---------- listeners ----------
# listener_script PID NAME: the script file an interpreter was told to run ("python3 FILE", "java -jar FILE"), when it is
# given with its whole path. Nothing for "python3 -m http.server --directory /", "sh -c ...", a Java class path.
listener_script() {
  local a=() i v s=""
  mapfile -d '' -t a <"/proc/$1/cmdline" 2>/dev/null
  for ((i = 1; i < ${#a[@]}; i++)); do
    v=${a[i]}
    case $2:$v in
      java:-jar|php*:-f) s=${a[i+1]:-}; break ;;
      java:*) ;;
      python*:-[mc]*|python*:-[!-]*[mc]|perl*:-[eE]*|perl*:-[!-]*[eE]|ruby*:-e*|php*:-r*|node:-[ep]|node:--eval*|node:--print*|*sh:-c|*sh:-[!-]*c) return 1 ;;
      python*:-[WX]|php*:-[cdtSz]|perl*:-I|ruby*:-[IrC]|node:-r|node:--require|*sh:[-+][oO]) i=$((i+1)) ;;
      *:-*|*sh:+*) ;;
      *) s=$v; break ;;
    esac
  done
  [[ $s == /* && -f $s ]] && printf '%s\n' "$s"
}
section "Listening programs that are shells, interpreters or netcat"
found=0
while read -r line; do
  name=$(grep -oP 'users:\(\("\K[^"]+' <<<"$line" | head -1)
  pid=$(grep -oP 'pid=\K[0-9]+' <<<"$line" | head -1)
  addr=$(awk '{print $5}' <<<"$line")
  [[ -n $pid ]] || continue
  case $name in
    nc|ncat|netcat|nc.traditional|nc.openbsd|socat|python*|perl*|ruby*|php*|bash|sh|dash|node|java) ;;
    *) continue ;;
  esac
  exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
  is_protected_path "$exe" && continue
  cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)
  is_protected_path "$cmd" && continue
  found=1
  unit=$(grep -oE '[^/]+\.service' "/proc/$pid/cgroup" 2>/dev/null | head -1)
  report "$name (pid $pid) listens on $addr | command: $cmd| started by: ${unit:-pid $(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null)}"
  # Started by a systemd unit that no package installed (often with a timer of the same name that restarts it):
  # killing the process is not enough. The unit and its timer are stopped, disabled and deleted.
  ufile=""; [[ -n $unit ]] && ufile=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null)
  svc=${unit%.service}; svc=${svc%%@*}
  own=0; [[ -n $ufile && -f $ufile ]] && ! is_pkg_file "$ufile" && own=1
  launcher=0; case $svc in ""|cron|anacron|atd|rc-local|ssh|sshd|user|getty|serial-getty|lightdm|gdm|gdm3|sddm|display-manager|xrdp-sesman) launcher=1 ;; esac
  [[ $svc == snap.* ]] && { report "$name (pid $pid) is part of the snap ${svc#snap.} - left; compare with the README"; continue; }
  is_protected_path "$ufile" && continue
  if (( ! launcher )) && is_required_unit "$unit" && { (( own )) || [[ $name != @(nc|ncat|netcat|nc.*) ]]; }; then
    report "$name (pid $pid) is part of $unit, a required service - left"; continue
  fi
  # Only this machine can reach it (an application behind the web server, an editor's helper): no way in, unless it hands out a shell.
  if [[ $name != @(nc|ncat|netcat|nc.*) && $addr =~ ^(127\.|\[::1\]|\[::ffff:127\.) ]] && ! grep -Eq "$LISTEN_RE" <<<"$cmd"; then
    script=$(listener_script "$pid" "$name")
    if [[ -z $script || $(script_kind "$script") != backdoor ]]; then report "$name (pid $pid) answers only this machine itself - left; read ${script:-its command}"; continue; fi
  fi
  [[ -n $ufile && -f $ufile ]] || launcher=1      # its unit file is gone: nothing but the process and its script is left
  (( own )) && [[ ${PERSIST_UNIT_FIX,,} == no ]] && { report "$unit starts $name on $addr; left (PERSIST_UNIT_FIX=no)"; continue; }
  if (( own )) && ! is_required_unit "$unit"; then
    tfile=$(systemctl show -p FragmentPath --value "${unit%.service}.timer" 2>/dev/null)
    if ! is_apply; then would "remove the unit that starts this listener: $ufile ${tfile:+and its timer $tfile}"
    elif forensics_gate "remove unit $unit"; then
      fix "remove backdoor unit $unit (and timer) that starts $name on $addr" remove_unit "$unit" "$ufile" "$tfile"
    fi
    continue
  fi
  case $name in
    nc|ncat|netcat|nc.traditional|nc.openbsd)
      if is_apply && forensics_gate "kill netcat listener pid $pid"; then
        confirm "Kill netcat listener pid $pid ($cmd)?" && fix "kill netcat listener pid $pid on $addr" kill "$pid"
      fi
      owned "$exe" && info "$exe belongs to package $(pkg_owner "$exe") - 60-software.sh offers to purge netcat-traditional" \
                   || info "$exe belongs to no package - after killing it, remove the file by hand: rm $exe" ;;
    *)
       script=$(listener_script "$pid" "$name")
       if [[ -z $script ]]; then report "$name (pid $pid) runs no script file that could be removed - find what starts it and stop it by hand if the README does not explain it"
       elif required_prog "$script"; then report "$script belongs to a required service - left"
       else
         mapfile -t refs < <(grep -D skip -rIlE -- "$(startup_progs_re "$script")" /etc/cron* /var/spool/cron /etc/systemd /etc/rc.local /etc/init.d /etc/profile.d /home/*/.config/autostart 2>/dev/null)
         cronrefs=(); otherrefs=()
         for r in "${refs[@]}"; do case $r in /etc/crontab|/etc/cron.d/*|/var/spool/cron/*) cronrefs+=("$r") ;; *) otherrefs+=("$r") ;; esac; done
         info "$script is launched from: ${refs[*]:-(nothing found)}"
         if (( ! launcher && ! own )) && [[ " ${otherrefs[*]}" != *" /etc/systemd/"* ]]; then report "$script runs under $unit, a packaged service - left; read it"; continue; fi
         (( ${#otherrefs[@]} )) && report "also remove the launcher by hand in: ${otherrefs[*]}"
         if is_pkg_file "$script"; then
           info "$script belongs to a package, so it is not removed automatically"
         elif ! is_apply; then
           would "remove this backdoor (asks first): delete $script, kill it, and delete the lines naming it in: ${cronrefs[*]:-no cron file}"
         elif forensics_gate "remove backdoor $script" && confirm "Remove this backdoor? Deletes $script, kills it, and deletes the lines naming it in: ${cronrefs[*]:-no cron file}"; then
           fix "remove backdoor $script (script, process, cron lines)" remove_backdoor "$pid" "$script" "${cronrefs[@]}"
         fi
       fi ;;
  esac
done < <(ss -H -tulnp 2>/dev/null)
(( found )) || ok "no shell, interpreter or netcat is listening"

# ---------- cron ----------
section "Cron"
CRONFILES=(/etc/crontab /etc/anacrontab)
for f in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/*; do [[ -f $f ]] && CRONFILES+=("$f"); done
strip_nc() { local t rc; t=$(mktemp) || return 1; drop_lines -E "$NC_CRON" "$1" >"$t" && cron_install "$1" "$t"; rc=$?; rm -f "$t"; return $rc; }
for f in "${CRONFILES[@]}"; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  if grep -Eq "$NC_CRON" "$f"; then
    grep -En "$NC_CRON" "$f" | sed 's/^/      /' | tee -a "$CP_LOG"
    if ! is_apply; then would "remove the netcat listener line(s) above from $f"
    elif forensics_gate "edit $f"; then fix "remove netcat listener line(s) from $f" strip_nc "$f"; fi
  fi
  while IFS= read -r l; do report "$f: suspicious: $l"; done < <(grep -Ev '^[[:space:]]*#' "$f" | grep -Ev "$NC_CRON" | grep -E "$SUS")
  # Any other listener or reverse shell written in a cron line itself (socat, ncat --listen, bash -i >& /dev/tcp), as in rc.local.
  # A whole script in cron.daily and the like is judged by bad_script below.
  if [[ $f != /etc/cron.@(hourly|daily|weekly|monthly)/* && ${PERSIST_FIX,,} != no ]] && [[ -n $(CP_RE=$NETSH_RE logical_lines "$f" | grep -Ev "$NC_CRON") ]]; then
    if ! is_apply; then would "comment out the listener/shell line(s) in $f"
    elif forensics_gate "edit $f"; then fix "comment out the listener/shell line(s) in $f" comment_matching "$f" "$NETSH_RE"; fi
  fi
  # A cron line that runs decoded text is a backdoor, whatever the decoder is. One that only decodes a file is reported above.
  if [[ $f != /etc/cron.@(hourly|daily|weekly|monthly)/* ]] && has_line "$f" "$DECSH_RE"; then
    if [[ ${PERSIST_FIX,,} == no ]]; then :
    elif ! is_apply; then would "comment out the encoded shell line(s) in $f"
    elif forensics_gate "edit $f"; then fix "comment out the encoded shell line(s) in $f" comment_matching "$f" "$DECSH_RE"; fi
  fi
  case $f in
    /var/spool/cron/crontabs/*)
      while IFS= read -r l; do report "crontab of $(basename "$f"): $l"; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") ;;
    /etc/cron.*/*)
      [[ $(basename "$f") == .placeholder ]] || owned "$f" || report "$f belongs to no package - read it" ;;
  esac
done
while IFS= read -r l; do report "/etc/crontab entry (stock Ubuntu has only run-parts lines): $l"; done < <(
  grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=)' /etc/crontab 2>/dev/null | grep -Ev '^[0-9*[:space:]]+root[[:space:]]+(test -x /usr/sbin/anacron \|\| )?[({ ]*cd / && run-parts --report /etc/cron\.(hourly|daily|weekly|monthly);?[ )}]*$' | grep -Ev "$NC_CRON")
[[ -n $(ls -A /var/spool/cron/atjobs 2>/dev/null | grep -v '^\.SEQ$') ]] && report "there are queued 'at' jobs: list with atq, read with at -c N"

# ---------- systemd ----------
# path_exec_prog UNIT-FILE: the program of the first ExecStart= line (prefix characters -@:+! dropped, a quoted path
# unquoted). Prints nothing and returns 1 when the path cannot be read safely: an unclosed quote or a % specifier.
path_exec_prog() {
  local v q
  v=$(awk '/^[ \t]*ExecStart[ \t]*=/ { v=$0; sub(/^[^=]*=[ \t]*/, "", v); sub(/^[-@:+!]+/, "", v); print v; exit }' "$1")
  [[ -n $v ]] || return 1
  case $v in
    \"*|\'*) q=${v:0:1}; v=${v:1}; [[ $v == *"$q"* ]] || return 1; v=${v%%"$q"*} ;;
    *) v=${v%%[[:space:]]*} ;;
  esac
  [[ $v == *%* ]] && return 1
  printf '%s\n' "$v"
}
section "Socket units from no package that start a program for each connection"
# A .socket unit from no package with Accept=yes that listens on a network port hands each connection to a new copy of its
# template service (NAME@.service): the program gets the connection as its input and output, as inetd does. When that
# program is from no package too (also behind an interpreter, /bin/sh FILE), or is a shell itself, the socket is stopped and disabled and both
# units go to the backup folder, named at the end of the run, inactive or not. A required service, a program of
# HOOK_KEEP and a packaged program leave them (reported); PERSIST_UNIT_FIX="no" only reports.
socket_unit_remove() { # socket-unit-file service-unit-file
  local su sv; su=$(basename "$1"); sv=$(basename "$2")
  systemctl disable --now "$su" 2>/dev/null; systemctl stop "$su" 2>/dev/null
  [[ $sv == *@.service ]] && systemctl stop "${sv%.service}*.service" 2>/dev/null
  backup_file "$1"; backup_file "$2"; rm -f "$1" "$2" /etc/systemd/system/*.wants/"$su" /etc/systemd/system/*.requires/"$su"
  systemctl daemon-reload 2>/dev/null; return 0
}
for f in /etc/systemd/system/*.socket; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  net=$(awk '/^[ \t]*Listen(Stream|Datagram|SequentialPacket)[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); if (v != "" && v !~ /^[\/@]/) printf "%s ", v }' "$f")
  net=${net% }; [[ -n $net ]] || continue
  grep -Eiq '^[[:space:]]*Accept[[:space:]]*=[[:space:]]*(yes|true|on|1)[[:space:]]*$' "$f" || continue
  sn=$(basename "${f%.socket}")
  sv=$(awk -F= '/^[ \t]*Service[ \t]*=/ { v = $2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v; exit }' "$f"); [[ -n $sv ]] || sv=$sn@.service
  sf=""; for d in /etc/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do [[ -f $d/$sv ]] && { sf=$d/$sv; break; }; done
  [[ -n $sf ]] || { report "$f listens on $net (Accept=yes) for $sv, which is not there - read it"; continue; }
  owned "$sf" && continue; is_protected_path "$sf" && continue
  if is_required_unit "$sn" || is_required_unit "$sv"; then info "$f (from no package) is a required service's socket - it stays"; continue; fi
  ex=$(grep -m1 -E '^[[:space:]]*ExecStart[[:space:]]*=' "$sf")
  prog=$(path_exec_prog "$sf") || { report "$f listens on $net (Accept=yes) for $sv; its ExecStart line cannot be read safely - read it; the units stay"; continue; }
  [[ $prog == */* ]] || prog=$(command -v "$prog" 2>/dev/null) || continue
  is_protected_path "$prog" && continue
  if hook_kept "$prog"; then info "$f hands connections on $net to $prog, which the README keeps (HOOK_KEEP) - it stays"; continue; fi
  what="(from no package)"
  if [[ -e $prog ]] && owned "$prog"; then
    if q=$(unowned_prog "$ex"); then prog=$q
    elif [[ ${prog##*/} =~ ^((ba|da|z|k|c|tc|fi|mk)?sh|busybox|python[0-9.]*|perl|ruby|php[0-9.]*|node|nc|ncat|netcat|nc\.(traditional|openbsd)|socat|telnet|login)$ ]]; then what="(a shell or interpreter: whoever connects gives it commands)"
    else report "$f (from no package) hands connections on $net to $sv, which runs a packaged program - read it; it stays"; continue; fi
  fi
  report "$f (from no package) hands every connection on $net to $sv, which runs $prog $what"
  [[ ${PERSIST_UNIT_FIX,,} == no ]] && continue
  if ! is_apply; then would "stop and disable $(basename "$f"), remove it and $sv"
  elif forensics_gate "remove $f and $sv"; then
    fix "stop and disable $(basename "$f"), remove it and $sv (copies in the backup folder)" socket_unit_remove "$f" "$sf" &&
      end_warn "$(basename "$f") and $sv are gone: every connection on $net started $prog $what - copies in the backup folder"
  fi
done

section "systemd units that belong to no package (report only)"
while IFS= read -r -d '' f; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  owned "$f" && continue
  ex=$(grep -E '^(ExecStart|ExecStartPre|ExecStartPost|OnCalendar|OnBootSec)=' "$f" 2>/dev/null | tr '\n' ' ')
  is_protected_path "$ex" && continue
  case $(basename "$f") in snap*|*.mount) continue ;; esac
  report "$f : $ex"
  # A service from no package whose command starts a listener or a shell on the network (nc -l, socat, /dev/tcp) or runs
  # decoded text (base64 -d | sh) is removed with its timer, also when nothing listens right now (a timer or the next boot starts it again).
  u=$(basename "$f")
  if [[ $u == *.service && $f == /etc/systemd/system/* ]] && grep -E '^Exec(Start|StartPre|StartPost)=' "$f" | grep -Eq "$LISTEN_RE|$DECSH_RE" &&
     [[ ${PERSIST_UNIT_FIX,,} != no ]] && ! is_required_unit "$u"; then
    tf=${f%.service}.timer; [[ -f $tf ]] || tf=""
    if ! is_apply; then would "remove $f ${tf:+and its timer $tf}: it starts a network listener or shell, or runs decoded text"
    elif forensics_gate "remove unit $u"; then fix "remove unit $u${tf:+ and its timer} (starts a network listener or shell, or runs decoded text)" remove_unit "$u" "$f" "$tf"; fi
  fi
done < <(unit_files service timer socket path)

# A .path unit (systemd.path(5)) from no package starts its service whenever a watched file or folder changes. A
# business's own script (a scan inbox, an import folder) looks just like that, so a service running a program from
# no package is only reported, and both units are removed only when that program is gone or looks like a backdoor:
# it opens a listener or a shell, downloads and runs something, has a hidden name, lives in /tmp, /var/tmp or
# /dev/shm, or others can write to it. A required service, PERSIST_UNIT_FIX=no or a packaged program leaves them.
path_prog_why() { # program ExecStart-line: prints why the program looks like a backdoor, nothing when it does not
  [[ -e $1 ]] || { echo "the program no longer exists"; return; }
  prog_bad_why "$1" "$2"
}
path_unit_remove() { # path-unit-file service-unit-file
  local pu svc; pu=$(basename "$1"); svc=$(basename "$2")
  systemctl disable --now "$pu" 2>/dev/null; systemctl stop "$svc" 2>/dev/null
  backup_file "$1"; backup_file "$2"; rm -f "$1" "$2" "/etc/systemd/system/paths.target.wants/$pu" "/etc/systemd/system/multi-user.target.wants/$pu"
  systemctl daemon-reload 2>/dev/null; return 0
}
for f in /etc/systemd/system/*.path; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  su=$(awk -F= '/^[ \t]*Unit[ \t]*=/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v; exit }' "$f"); [[ -n $su ]] || su=$(basename "${f%.path}").service
  sf=/etc/systemd/system/$su; [[ -f $sf ]] || continue
  owned "$sf" && continue; is_protected_path "$sf" && continue
  is_required_unit "$su" && continue
  if ! prog=$(path_exec_prog "$sf"); then
    grep -Eq '^[[:space:]]*ExecStart[[:space:]]*=' "$sf" && report "$f starts $su on file changes; its ExecStart line cannot be read safely (quote or % specifier) - read it; the units stay"
    continue
  fi
  [[ $prog == */* ]] || prog=$(command -v "$prog" 2>/dev/null) || continue
  is_protected_path "$prog" && continue
  # a packaged program, or an interpreter in front of the script (/bin/sh FILE)
  [[ -e $prog ]] && owned "$prog" && { prog=$(unowned_prog "$(grep -m1 -E '^[[:space:]]*ExecStart[[:space:]]*=' "$sf")") || continue; }
  report "$f starts $su on file changes, which runs $prog (from no package)"
  why=$(path_prog_why "$prog" "$(grep -E '^[[:space:]]*ExecStart[[:space:]]*=' "$sf")")
  [[ -n $why ]] || { info "$prog may be the business's own script - read it; the units stay"; continue; }
  [[ ${PERSIST_UNIT_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f and $sf (a file change starts $prog: $why)"
  elif forensics_gate "remove $f and $su"; then fix "remove path unit $(basename "$f") and $su (a file change starts $prog: $why)" path_unit_remove "$f" "$sf"; fi
done


# ---------- boot and login scripts ----------
section "rc.local, init scripts, autostart (report only)"
if [[ -f /etc/rc.local ]]; then
  while IFS= read -r l; do report "/etc/rc.local runs: $l"; done < <(grep -Ev '^[[:space:]]*(#|$|exit 0)' /etc/rc.local)
  if has_line /etc/rc.local "$LISTEN_RE|$DECSH_RE" && [[ ${PERSIST_FIX,,} != no ]]; then
    if ! is_apply; then would "comment out the listener/shell lines in /etc/rc.local"
    elif forensics_gate "edit /etc/rc.local"; then fix_lines "comment out the listener/shell lines in /etc/rc.local" /etc/rc.local comment_matching /etc/rc.local "$LISTEN_RE|$DECSH_RE"; fi
  fi
fi
for f in /etc/init.d/* /etc/xdg/autostart/* /etc/profile.d/* /etc/update-motd.d/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  case $f in /etc/profile.d/debuginfod.*) continue ;; esac   # generated when libdebuginfod is installed
  owned "$f" || report "$f belongs to no package - read it"
done
for f in /home/*/.config/autostart/* /root/.config/autostart/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  grep -qi 'cyberpatriot\|ccs\|bluefire' "$f" 2>/dev/null && continue
  report "user autostart entry $f : $(grep -m1 '^Exec=' "$f" 2>/dev/null)"
done

# Lines that switch shell history off (HISTFILE=/dev/null or empty, HISTSIZE/HISTFILESIZE 0, unset HISTFILE,
# set +o history): commands typed afterwards leave no trace (CIS 5.4.5 keeps history; MITRE T1070.003).
HISTOFF_RE='^[[:space:]]*((export|readonly|declare[[:space:]]+-[a-zA-Z]+)[[:space:]]+)?(HISTFILE=(["'"'"']?/dev/null["'"'"']?|""|'"''"')?([[:space:];]|$)|HIST(FILE)?SIZE=["'"'"']?0["'"'"']?([[:space:];]|$))|^[[:space:]]*unset[[:space:]]+(-v[[:space:]]+)?HIST(FILE|SIZE)|^[[:space:]]*set[[:space:]]+\+o[[:space:]]+history'
# A PROMPT_COMMAND or DEBUG trap runs before every prompt or command; one that hands the shell's history or command
# line to a network program (curl, wget, nc, socat, ssh, logger -n, /dev/tcp) sends what users type off the machine
# (MITRE T1056 / T1041).
EXFIL_RE='^[[:space:]]*((export[[:space:]]+)?PROMPT_COMMAND=|trap[[:space:]]).*((^|[^A-Za-z0-9_.-])(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|telnet)([^A-Za-z0-9_.-]|$)|logger[[:space:]].*-(n|-server)|/dev/(tcp|udp)/)'
section "Shell start-up files (report only, except listeners, hijacks, history switched off and typed-command senders)"
RC=(/etc/profile /etc/bash.bashrc /etc/environment /etc/bash.bash_logout)
SHRC=(.bashrc .bash_aliases .profile .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout)   # Ubuntu's ~/.bashrc reads ~/.bash_aliases
for f in /etc/profile.d/* /etc/zsh/z* /etc/skel/.[!.]*; do [[ -f $f ]] && RC+=("$f"); done
for d in /root /home/*; do for f in "${SHRC[@]}"; do [[ -f $d/$f ]] && RC+=("$d/$f"); done; done
# A folder anyone can write to counts in any place before /usr/bin and /bin: a program there runs instead of the system's.
HIJACK_RE='^[[:space:]]*alias[[:space:]]+(sudo|su|passwd|ssh)=|^[[:space:]]*(export[[:space:]]+)?PATH=["'"'"']?(/tmp|/var/tmp|/dev/shm|/[^:$]*/\.[^/:]+)|^[[:space:]]*(export[[:space:]]+)?PATH=["'"'"']?((/usr/local/(s?bin|games)|/usr/(sbin|games)|/sbin|/snap/bin|/opt/[^:$]*|/home/[^:$]*|~[^:$]*|\$HOME[^:$]*):)+(/tmp|/var/tmp|/dev/shm|/(etc|usr|var|lib)/([^:$]*/)?\.[^/:]+|/(opt|srv)/\.[^/:]+)|^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH)=["'"'"']?(/tmp|/var/tmp|/dev/shm|/[^:$]*/\.[^/:]+)'
for f in "${RC[@]}"; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do report "$f: $l"; done < <(grep -En "$SUS" "$f" | grep -Ev '^[0-9]+:[[:space:]]*#')
  while IFS= read -r l; do report "$f: alias replaces a core command: $l"; done < <(
    grep -En '^[[:space:]]*alias[[:space:]]+(sudo|su|ssh|passwd|cd|cat|ps|ss|netstat|who|w|id|apt|apt-get|systemctl|ufw|nano|vi|vim|rm|find)=' "$f")
  while IFS= read -r l; do report "$f: PATH starts somewhere unusual: $l"; done < <(grep -En '^[[:space:]]*(export[[:space:]]+)?PATH=["'\'']?(/tmp|/var/tmp|/dev/shm|\.[:/])' "$f")
  [[ ${PERSIST_FIX,,} == no ]] && continue
  is_protected_path "$f" && continue
  # A profile.d script from no package that hijacks sudo/su or puts a temp/hidden directory first in PATH:
  # removed whole (a copy is kept in the backup folder). Elsewhere only the offending lines are commented out.
  if [[ $f == /etc/profile.d/* ]] && ! owned "$f" && grep -Eq "$HIJACK_RE" "$f"; then
    if ! is_apply; then would "remove $f (from no package; hijacks sudo/su or PATH)"
    elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove $f (from no package; hijacks sudo/su or PATH; copy in the backup folder)" rm -f -- "$f"; fi
    continue
  fi
  if has_line "$f" "$LISTEN_RE|$DECSH_SURE_RE|$HIJACK_RE|$HISTOFF_RE|$EXFIL_RE"; then
    if ! is_apply; then would "$f: comment out listener / decoded-shell / sudo-alias / PATH-hijack / history-off / command-sender lines"
    elif forensics_gate "edit $f"; then fix_lines "$f: comment out listener / decoded-shell / sudo-alias / PATH-hijack / history-off / command-sender lines" "$f" comment_matching "$f" "$LISTEN_RE|$DECSH_SURE_RE|$HIJACK_RE|$HISTOFF_RE|$EXFIL_RE"; fi
  fi
done

# A shell function named sudo, su, passwd or ssh runs instead of the program and can keep the password typed into it.
func_off() {
  local t; t=$(mktemp) || return 1; func_stream "$1" >"$t" || { rm -f "$t"; return 1; }
  if ! bash -n "$t" 2>/dev/null && bash -n "$1" 2>/dev/null; then rm -f "$t"; echo "the edited $1 does not parse; left unchanged"; return 1; fi
  backup_file "$1"; put_back "$t" "$1"
}
for f in "${RC[@]}"; do
  [[ -f $f && $f != /etc/environment ]] && ! is_protected_path "$f" || continue
  o=$(func_stream "$f" open | head -2 | tr '\n' ' '); [[ -n $o ]] && report "$f has a function named like sudo, su, passwd or ssh whose end cannot be found - read it: line $o"
  [[ -n $(func_stream "$f" | diff - "$f") ]] || continue
  l=$(func_stream "$f" | diff - "$f" | sed -n 's/^> //p' | head -2 | tr '\n' ' ')
  report "$f replaces sudo, su, passwd or ssh with a shell function: $l"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out that function"
  elif forensics_gate "edit $f"; then fix "$f: comment out the function that stands in for sudo, su, passwd or ssh" func_off "$f"; fi
done

section "Netcat listeners still running after the cron clean-up"
left=0
while read -r line; do
  name=$(grep -oP 'users:\(\("\K[^"]+' <<<"$line" | head -1); pid=$(grep -oP 'pid=\K[0-9]+' <<<"$line" | head -1)
  case $name in nc|ncat|netcat|nc.traditional|nc.openbsd) ;; *) continue ;; esac
  [[ -n $pid ]] || continue
  left=1
  cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)
  if ! is_apply; then would "kill netcat listener pid $pid ($cmd) - asks first"
  elif forensics_gate "kill netcat listener pid $pid" && confirm "Kill netcat listener pid $pid ($cmd)?"; then fix "kill netcat listener pid $pid" kill "$pid"; fi
done < <(ss -H -tulnp 2>/dev/null)
(( left )) || ok "no netcat listener is running"

section "Programs run from system hooks"
# Practice images hid persistence where the cron/unit checks above do not look: a systemd generator, a udev RUN rule,
# an APT Post-Invoke hook, a drop-in adding ExecStartPre to a stock unit, an anacron job, and an ld.so.conf.d entry
# pointing at a data directory. Each runs a program no package installed. Option HOOK_FIX: lines are commented out
# (or the file removed when it is from no package and holds nothing else); backups first; waits for FORENSICS_DONE.
for f in "${!EDITED[@]}"; do report "$f is no longer as its package installed it - read it"; done
for f in /etc/init.d/* /usr/lib/systemd/system/*.service /usr/lib/systemd/user/*.service; do
  [[ -f $f ]] && pkg_edited "$f" && hook_case "packaged start-up file" "$f" "$([[ $f == *.service ]] && echo '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' || echo .)"
done
for d in {/etc,/usr/lib,/usr/local/lib,/run}/systemd/{system,user}-generators; do
  for f in "$d"/*; do
    [[ -f $f ]] || continue; is_protected_path "$f" && continue
    is_pkg_file "$f" && { pkg_edited "$f" && hook_case "systemd generator" "$f" '.'; continue; }
    report "systemd generator from no package (runs as root at every boot and daemon-reload): $f"
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove systemd generator $f"
    elif forensics_gate "remove $f"; then fix "remove systemd generator $f (copy in the backup folder)" hook_remove "$f"; HOOKS_CHANGED=1; fi
  done
done
# Shell start-up files (the list RC from the section above) that start a program from no package.
for f in "${RC[@]}"; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  # A line that starts a program no package installed, kept in a system folder (/usr/local, /opt, /var, /tmp...):
  # every login (or logout, for .bash_logout) runs it. Programs inside a home folder are the user's own and stay.
  sp=(); lns=()
  while IFS=$'\t' read -r a p; do
    in_list "$p" "${sp[@]}" || sp+=("$p"); read -r a b <<<"$a"; for ((n = a; n <= b; n++)); do lns+=("$n"); done
  done < <(startup_lines "$f")
  if (( ${#sp[@]} )); then
    report "$f starts a program from no package: ${sp[*]}"
    if [[ ${HOOK_FIX,,} == no ]]; then :
    elif ! is_apply; then would "$f: comment out the lines that start ${sp[*]}"
    elif forensics_gate "edit $f"; then fix_lines "$f: comment out the lines that start ${sp[*]} (from no package)" "$f" lines_off "$f" "# disabled by cp scripts: " "${lns[@]}"; fi
  fi
done
for f in /etc/udev/rules.d/*.rules /run/udev/rules.d/*.rules /usr/local/lib/udev/rules.d/*.rules /usr/lib/udev/rules.d/*.rules; do
  [[ -f $f ]] && { [[ $f != /usr/lib/* ]] || foreign "$f"; } && hook_case "udev rule" "$f" '(RUN(\{program\})?|PROGRAM|IMPORT(\{program\})?)[[:space:]]*[+:=]?='
done
# APT runs the commands of ...-Invoke and Pre-Install-Pkgs settings as root at every package operation. The names may be in any
# case, the commands on lines of their own between { and }. apt_cmds FILE: "LINE<tab>COMMAND" for each.
apt_cmds() {
  awk '
    cm { i = index($0, "*/"); if (!i) next; $0 = substr($0, i + 2); cm = 0 }
    /^[ \t]*(#|\/\/)/ { next }
    { l = $0
      while (l != "") {
        if (!hook) { if (!match(tolower(l), /(pre|post)-invoke[a-z-]*|pre-install-pkgs/)) break; l = substr(l, RSTART + RLENGTH); hook = 1; d = 0 }
        if (!match(l, /["{};]|\/\/|\/\*/)) break
        c = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
        if (c == "//") break
        if (c == "/*") { i = index(l, "*/"); if (!i) { cm = 1; break } l = substr(l, i + 2) }
        else if (c == "\"") { i = index(l, "\""); if (!i) break; print NR "\t" substr(l, 1, i - 1); l = substr(l, i + 1) }
        else if (c == "{") d++
        else { if (c == "}") d--; if (d <= 0 && (c == ";" || c == "}")) hook = 0 }
      } }' "$1"
}
# apt_off_stream FILE: FILE with the commands of BAD ("LINE<tab>COMMAND" each) off. A line that holds nothing else is commented
# out; when it opens or closes a { } or holds another command, "true" takes the place of the bad one, so apt can still read it.
apt_off_stream() {
  awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) { t = index(b[i], "\t"); if (t) { k = substr(b[i], 1, t - 1); C[k, ++N[k]] = "\"" substr(b[i], t + 1) "\"" } } }
    !(NR in N) { print; next }
    { print "# disabled by cp scripts: " $0; l = $0
      for (i = 1; i <= N[NR]; i++) if ((p = index(l, C[NR, i]))) l = substr(l, 1, p - 1) "\"true\"" substr(l, p + length(C[NR, i]))
      t = l; gsub(/"true"/, "", t); q = t; gsub(/"[^"]*"/, "", q); o = gsub(/\{/, "", q); c = gsub(/\}/, "", q)
      if (o != c || index(t, "\"")) print l }' "$1"
}
apt_off() { # FILE; BAD is set
  local t o was=0; t=$(mktemp) || return 1; apt-config dump >/dev/null 2>&1 && was=1
  apt_off_stream "$1" >"$t" || { rm -f "$t"; return 1; }
  # nothing but the plant in a file from no package: the file goes
  if ! owned "$1" && ! grep -Ev '^[[:space:]]*(#|//|$)' "$t" | tr -d '[:space:]' | sed -E 's/"true"//g; s/(DPkg|APT|Update|::|(Pre|Post)-Invoke(-Success)?|Pre-Install-Pkgs)//Ig; s/[{};]//g' | grep -q .; then rm -f "$t"; hook_remove "$1"; return; fi
  o=$(mktemp) && cat "$1" >"$o" && put_text "$t" "$1" || { rm -f "$t" "$o"; return 1; }
  (( ! was )) || apt-config dump >/dev/null 2>&1 || { cat "$o" >"$1"; rm -f "$o"; echo "apt cannot read the edited $1 - put back"; return 1; }
  rm -f "$o"
}
for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  BAD=""; hits=""
  while IFS=$'\t' read -r n l; do p=$(INLINE=1 hook_why "$l") && { BAD+="$n"$'\t'"$l"$'\n'; hits+="$p "; }; done < <(apt_cmds "$f")
  [[ -n $BAD ]] || continue
  report "APT hook $f runs a program from no package, or a shell for the network: $hits"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "APT hook $f: disable it (runs $hits)"
  elif forensics_gate "disable $f"; then BAD=$BAD fix "APT hook $f: disable the commands that run $hits(copy in the backup folder)" apt_off "$f"; fi
done
# dpkg.cfg(.d) "pre-invoke=" / "post-invoke=" lines run a command around every package operation, as root.
for f in /etc/dpkg/dpkg.cfg /etc/dpkg/dpkg.cfg.d/*; do [[ -f $f ]] && hook_case "dpkg hook" "$f" '^[[:space:]]*(pre|post)-invoke[[:space:]]*='; done
for f in {/etc,/run,/usr/local/lib}/systemd/{system,user}/*.d/*.conf /usr/lib/systemd/{system,user}/*.d/*.conf; do
  [[ -f $f ]] && { [[ $f != /usr/lib/* ]] || foreign "$f"; } && hook_case "systemd drop-in" "$f" '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*='
done
# ifupdown runs the commands of up, pre-up, down ... lines as root when an interface comes or goes.
for f in /etc/network/interfaces /etc/network/interfaces.d/*; do
  [[ -f $f ]] && hook_case "network interface command" "$f" '^[[:space:]]*((pre|post)-)?(up|down)[[:space:]]'
done
[[ -f /etc/anacrontab ]] && hook_case "anacron job" /etc/anacrontab '^[[:space:]]*[0-9@]'
# A library folder in a data or temp place, in a file of ld.so.conf.d from no package or in /etc/ld.so.conf itself: its libraries
# are loaded by every program. So is a folder no package installed (/usr/lib/.cache, /usr/local/share/x) named by a file of
# ld.so.conf.d from no package. The file goes when it names nothing else, otherwise the line, and the run names it at its end.
# A required service's own folder, a folder of HOOK_KEEP and the stock /usr/local/lib folders stay.
ld_lines_off() { lines_off "$1" "# disabled by cp scripts: " "${@:2}" && ldconfig; }
ld_stock() { [[ $1 =~ ^/usr/local/lib(64|32)?(/[a-z0-9_]+-linux-gnu[a-z0-9_]*)?/?$ ]]; }
ld_pkg_dir() { local r; is_pkg_file "${1%/}" && return 0; r=$(readlink -f "$1" 2>/dev/null) && [[ -n $r ]] && is_pkg_file "$r"; }
for f in /etc/ld.so.conf.d/*.conf /etc/ld.so.conf; do
  [[ -f $f ]] || continue; [[ $f != /etc/ld.so.conf ]] && is_pkg_file "$f" && continue
  lns=(); bad=""; rest=0; why="in a data/temp directory"
  while IFS=$'\t' read -r a l; do
    l=${l%%#*}; read -r l <<<"$l"
    if [[ $l =~ ^/(var|tmp|home|srv|opt|dev/shm|run|root|mnt|media)(/|$) ]]; then
      if required_prog "$l"; then rest=1; report "$f names $l, a library folder of a required service - left"
      else lns+=("${a% *}"); bad+="$l "; fi
    elif [[ $f != /etc/ld.so.conf && $l == /* ]] && ! ld_stock "$l" && ! ld_pkg_dir "$l"; then
      if required_prog "$l" || hook_kept "$l"; then rest=1; info "$f names $l, a folder from no package the README keeps - left"
      else lns+=("${a% *}"); bad+="$l "; why="that no package installed"; fi
    else rest=1; fi
  done < <(logical_lines "$f")
  [[ -n $bad ]] || continue
  bad=${bad% }
  report "$f adds a library search path $why: $bad"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "take $bad out of $f and run ldconfig"
  elif forensics_gate "edit $f"; then
    if (( rest )) || [[ $f == /etc/ld.so.conf ]]; then fix "$f: comment out the library path $bad and run ldconfig" ld_lines_off "$f" "${lns[@]}" &&
      end_warn "$f: the library folder $bad is no longer searched (no package installed it) - copy in the backup folder"
    else fix "remove $f (library path $bad; copy in the backup folder) and run ldconfig" ld_remove "$f" &&
      end_warn "$f is gone (it made every program search $bad for libraries) - copy in the backup folder"; fi
  fi
done
# message-of-the-day scripts run as root at every SSH and console sign-in.
for f in /etc/update-motd.d/*; do [[ -f $f ]] && foreign "$f" && hook_case "motd script" "$f" '.'; done
# profile.d scripts run for every login shell: one from no package that starts a program from no package is a way
# back in at each login (the lines are commented out; the rest of the file is kept).
for f in /etc/profile.d/*; do [[ -f $f ]] && foreign "$f" && hook_case "profile.d script" "$f" '/'; done
# The display manager runs these as root at every desktop login or logout (LightDM *-script keys, GDM's script folders).
for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
  [[ -f $f ]] && hook_case "LightDM login script" "$f" '^[[:space:]]*(session-setup|session-cleanup|greeter-setup|display-setup|display-stopped)-script[[:space:]]*='
done
for f in /etc/gdm3/Init/* /etc/gdm3/PreSession/* /etc/gdm3/PostLogin/* /etc/gdm3/PostSession/* \
         /etc/gdm/Init/* /etc/gdm/PreSession/* /etc/gdm/PostLogin/* /etc/gdm/PostSession/*; do  # Init runs as root when the login screen starts
  [[ -f $f ]] && hook_case "GDM login script" "$f" '.'
done
# run-parts folders run every script in them as root; bash completion files are sourced by every interactive shell.
# One from no package that starts a program from no package loses those lines (or the whole file when that is all it does).
for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [[ -f $f && $(basename "$f") != .placeholder ]] && foreign "$f" && hook_case "run-parts cron script" "$f" '.'
done
for f in /etc/bash_completion.d/* /usr/share/bash-completion/completions/* /usr/local/share/bash-completion/completions/*; do
  [[ -f $f ]] && ! owned "$f" && hook_case "bash completion file" "$f" '/'
done
# /etc/default files are sourced as root by a service's init script or unit (EnvironmentFile reads only VAR=value,
# an init script runs every line): a line that starts a program, or a value filled by running one, runs it at every
# start of the service. Plain VAR=value settings never match.
for f in /etc/default/*; do
  [[ -f $f ]] && hook_case "/etc/default file" "$f" '^[[:space:]]*(/|(exec|nohup|setsid|sh|bash|dash)[[:space:]])|\$\(|`'
done
# Drop-in directories a boot, network, sleep or login event runs. Stock files belong to a package.
# A file from no package is the plant: removed (copy kept in the backup folder). Option HOOK_FIX.
# /etc/logrotate.d and /etc/rsyslog.d are settings folders, not script folders: a site's own log setup lives there,
# so their files are never removed; only the lines that run a program from no package are commented out (below, and
# the rsyslog program actions in 50-services.sh).
for f in /etc/networkd-dispatcher/*/* /etc/network/if-up.d/* /etc/network/if-down.d/* /etc/network/if-pre-up.d/* /etc/network/if-post-down.d/* \
         {/etc,/usr/lib}/NetworkManager/dispatcher.d/* {/etc,/usr/lib}/NetworkManager/dispatcher.d/*/* /etc/dhcp/dhclient-exit-hooks.d/* /etc/dhcp/dhclient-enter-hooks.d/* \
         /lib/systemd/system-sleep/* /usr/lib/systemd/system-sleep/* /lib/systemd/system-shutdown/* /usr/lib/systemd/system-shutdown/* \
         /etc/pm/sleep.d/* /usr/lib/pm-utils/sleep.d/* /etc/ssh/sshrc \
         /etc/X11/Xsession.d/* /etc/X11/xinit/xinitrc.d/* /etc/lightdm/lightdm.conf.d/*.sh; do
  [[ -f $f ]] || continue
  owned "$f" && { pkg_edited "$f" && hook_case "hook script" "$f" '.'; continue; }
  is_protected_path "$f" && continue
  if is_ucf_file "$f"; then # stock file written at install time: never removed (without 50-default.conf Ubuntu logs nothing)
    ucf_unchanged "$f" || report "stock config changed from the package's version: $f - read it"
    continue
  fi
  report "hook script from no package (runs on a boot, network, sleep, log or login event): $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove hook script $f"
  elif forensics_gate "remove $f"; then fix "remove hook script $f (from no package; copy in the backup folder)" hook_remove "$f"; HOOKS_CHANGED=1; fi
done
# logrotate runs the commands between postrotate/prerotate/firstaction/lastaction and endscript as root after each
# rotation. A command there that runs a program from no package is commented out; the file and its log entries stay.
# Option HOOK_FIX.
LR_NOTE="# disabled by cp scripts (runs a program from no package): "
lr_cmds() { awk '/^[ \t]*(postrotate|prerotate|firstaction|lastaction|preremove)[ \t]*$/ {s=1; next} /^[ \t]*endscript[ \t]*$/ {s=0; next} s && !/^[ \t]*#/ {print NR ":" $0}' "$1"; }
for f in /etc/logrotate.conf /etc/logrotate.d/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  lns=(); bad=()
  while IFS=: read -r n l; do p=$(unowned_prog "$l") && { lns+=("$n"); bad+=("$p"); }; done < <(lr_cmds "$f")
  (( ${#lns[@]} )) || continue
  report "logrotate script in $f runs a program from no package: ${bad[*]}"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "comment out line(s) ${lns[*]} of $f"
  elif forensics_gate "edit $f"; then fix_lines "$f: comment out the rotate script line(s) that run ${bad[*]}" "$f" lines_off "$f" "$LR_NOTE" "${lns[@]}"; HOOKS_CHANGED=1; fi
done
# apcupsd's apccontrol runs /etc/apcupsd/<event> as root at every power event (onbattery, mainsback, doshutdown...).
# A line in one of those scripts that runs a program from no package is commented out; the script stays. HOOK_FIX. An
# event script in another language (Python, Perl) is only reported: nothing here can tell whether it still runs.
for f in /etc/apcupsd/*; do
  [[ -f $f && -x $f ]] || continue
  [[ ${f##*/} == apccontrol ]] && continue
  is_protected_path "$f" && continue
  lns=(); bad=()
  # a message or address file in /etc that a line only reads ("wall FILE", "cat FILE") is no program
  while IFS=: read -r n l; do p=$(unowned_prog "$l") && { lns+=("$n"); bad+=("$p"); }; done < <(awk '!/^[ \t]*#/ && NF {print NR ":" $0}' "$f" </dev/null)
  (( ${#lns[@]} )) || continue
  report "apcupsd event script $f runs a program from no package: ${bad[*]}"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if [[ $(head -1 "$f") == '#!'* && ! $(head -1 "$f") =~ ^#!.*[/[:space:]](ba|da|k|z)?sh([[:space:]]|$) ]]; then
    report "$f is no shell script - left; edit it by hand"; continue
  fi
  # An "if" or a loop over several lines falls apart when only some of them go: the result is checked first.
  sh=bash; [[ $(head -1 "$f") =~ ^#!.*/(sh|dash)([[:space:]]|$) ]] && sh=sh
  if "$sh" -n "$f" 2>/dev/null && ! "$sh" -n <(awk -v L=" ${lns[*]} " 'index(L, " " NR " ") { print "#"; next } { print }' "$f") 2>/dev/null; then
    report "$f: without line(s) ${lns[*]} the script would no longer run (an if or a loop over several lines) - left; edit it by hand"; continue
  fi
  if ! is_apply; then would "comment out line(s) ${lns[*]} of $f"
  elif forensics_gate "edit $f"; then fix_lines "$f: comment out the event script line(s) that run ${bad[*]}" "$f" lines_off "$f" "$LR_NOTE" "${lns[@]}"; HOOKS_CHANGED=1; fi
done
# Python runs the "import" lines of every .pth file in a site-packages or dist-packages folder, and sitecustomize and
# usercustomize, at every interpreter start (root's included). One that no package installed (dpkg, or pip's RECORD beside
# it) is moved away (copy in the backup folder); virtualenv's own start-up file of an environment stays. Options PY_HOOK_FIX,
# HOOK_FIX.
while IFS=$'\t' read -r f why; do
  report "Python start-up file from no package: $f: $why"
  [[ ${HOOK_FIX,,} == no || ${PY_HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"
  elif forensics_gate "remove $f"; then fix "remove Python start-up hook $f (from no package; copy in the backup folder)" hook_remove "$f"; fi
done < <(py_start_hooks)
# modprobe runs the command of an install or remove line as root when the module is loaded or removed; it reads these folders.
for f in /etc/modprobe.d/*.conf /run/modprobe.d/*.conf /usr/local/lib/modprobe.d/*.conf /lib/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf; do
  [[ $f == /usr/lib/* && -L /lib && /lib/modprobe.d/${f##*/} -ef $f ]] && continue   # /lib is /usr/lib: once is enough
  [[ -f $f ]] && { [[ $f != /lib/* && $f != /usr/lib/* ]] || foreign "$f"; } && hook_case "modprobe command" "$f" '^[[:space:]]*(install|remove)[[:space:]]'
done
# Kernel package hooks (run as root at every kernel install or removal) and initramfs-tools hooks and scripts (run at
# every initramfs build, so at every kernel update): a hook from no package that runs a program from no package.
for f in /etc/kernel/postinst.d/* /etc/kernel/preinst.d/* /etc/kernel/postrm.d/* /etc/kernel/prerm.d/* \
         /etc/kernel/install.d/* /etc/initramfs-tools/hooks/* /etc/initramfs-tools/scripts/*/* /etc/initramfs-tools/scripts/*; do
  [[ -f $f ]] && foreign "$f" && hook_case "kernel/initramfs hook" "$f" '.'
done
# vim runs ":!cmd", system() and autocmd lines of the system vimrc files for every user, root through sudo included.
for f in /etc/vim/vimrc /etc/vim/vimrc.local /etc/vim/vimrc.tiny /etc/vimrc /usr/share/vim/vimrc /etc/xdg/nvim/sysinit.vim; do
  [[ -f $f ]] && hook_case "vim start-up command" "$f" '(^|[[:space:]|])(silent!?[[:space:]]*)?!|system[[:space:]]*\(|systemlist[[:space:]]*\(|job_start|jobstart|call[[:space:]]+term_start'
done
# environment.d sets the environment of every systemd user session, desktop logins included: a PROMPT_COMMAND there
# runs at every shell prompt of that session. A prompt is a shell's own business, so the line is commented out in any
# environment.d file (system, vendor or a user's own) and in /etc/environment.
for f in /etc/environment /etc/environment.d/*.conf /usr/lib/environment.d/*.conf /usr/local/lib/environment.d/*.conf \
         /home/*/.config/environment.d/*.conf /root/.config/environment.d/*.conf; do
  [[ -f $f ]] || continue
  grep -Eq '^[[:space:]]*(export[[:space:]]+)?PROMPT_COMMAND=' "$f" || continue
  report "$f sets PROMPT_COMMAND (runs at every shell prompt): $(grep -E '^[[:space:]]*(export[[:space:]]+)?PROMPT_COMMAND=' "$f" | head -1)"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out PROMPT_COMMAND"
  elif forensics_gate "edit $f"; then fix "$f: comment out PROMPT_COMMAND" comment_matching "$f" '^[[:space:]]*(export[[:space:]]+)?PROMPT_COMMAND='; fi
done
# git runs core.fsmonitor as a program at nearly every command when it names one ("true" means git's own daemon), and
# core.sshCommand in place of ssh. System and per-user git config: an fsmonitor program is commented out, an
# sshCommand only when its program is from no package.
FSMON_PROG_RE='^[[:space:]]*[Ff][Ss][Mm][Oo][Nn][Ii][Tt][Oo][Rr][[:space:]]*=[[:space:]]*(["'"'"']|[^[:space:]]*[/.]|[^[:space:]]+[[:space:]]+[^[:space:]#;])'
for f in /etc/gitconfig /home/*/.gitconfig /home/*/.config/git/config /root/.gitconfig /root/.config/git/config; do
  [[ -f $f ]] || continue
  if grep -Eq "$FSMON_PROG_RE" "$f"; then
    report "$f: core.fsmonitor runs a program at every git command: $(grep -Ei '^[[:space:]]*fsmonitor[[:space:]]*=' "$f" | head -1)"
    if [[ ${HOOK_FIX,,} != no ]]; then
      if ! is_apply; then would "$f: comment out core.fsmonitor"
      elif forensics_gate "edit $f"; then fix "$f: comment out core.fsmonitor" comment_matching "$f" "$FSMON_PROG_RE"; fi
    fi
  fi
  hook_case "git sshCommand" "$f" '^[[:space:]]*[Ss][Ss][Hh][Cc][Oo][Mm][Mm][Aa][Nn][Dd][[:space:]]*='
done
# LD_PRELOAD / LD_LIBRARY_PATH that names a file from no package. A temp or hidden directory is already
# commented with the shell-startup hijacks above; this catches the same variable pointed at any other unpackaged file.
for f in "${RC[@]}"; do
  [[ -f $f ]] && hook_case "loader variable" "$f" '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH)='
done
# PAM's environment files (pam_env: /etc/security/pam_env.conf, /etc/environment, ~/.pam_environment) set variables
# for every login, before any shell runs. A stock system sets no loader variable there, so an LD_PRELOAD or
# LD_LIBRARY_PATH line makes every program of every login load libraries from that place first: commented out
# whatever it points at (HOOK_FIX). pam_env.conf writes them as "LD_PRELOAD DEFAULT=..." or "LD_PRELOAD=...".
ldenv_comment() { safe_sed "$1" true 's/^([[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)([[:space:]=]).*)$/# disabled by cp scripts (loader variable for every login): \1/'; }
for f in /etc/security/pam_env.conf /etc/environment /home/*/.pam_environment /root/.pam_environment; do
  [[ -f $f ]] || continue
  l=$(grep -E '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)([[:space:]=])' "$f" | head -3 | tr '\n' ' ')
  [[ -n $l ]] || continue
  report "$f sets a loader variable for every login: $l"
  [[ ${HOOK_FIX,,} == no ]] && continue
  forensics_gate "edit $f" && fix "$f: loader variable commented out" ldenv_comment "$f" && HOOKS_CHANGED=1
done
# A unit or drop-in under /etc/systemd/system that no package installed and that sets LD_PRELOAD or LD_AUDIT in
# Environment= makes the service load that library first, every time it starts: that one assignment is taken out
# (HOOK_FIX), the line's others stay; systemd is reloaded, the service restarted when it ran, and the file put back if
# it does not come back. Only reported: LD_LIBRARY_PATH (business software often keeps its libraries in its own
# folder), a library from a package, a required service, and a line that goes on in the next one. The scoring engine's
# units are never touched.
# unit_ld_stream FILE [list]: FILE without those assignments; with "list" the assignments themselves, one per line.
unit_ld_stream() {
  awk -v list="${2:-}" '
    cont || !/^[ \t]*Environment[ \t]*=/ || /\\$/ { cont = ($0 ~ /\\$/); if (list == "") print; next }
    { s = $0; sub(/^[^=]*=/, "", s); keep = drop = t = q = ""; n = length(s)
      for (i = 1; i <= n + 1; i++) { c = substr(s, i, 1)
        if (i > n || (q == "" && c ~ /[ \t]/)) {
          if (t != "") { u = t; gsub(/["\047]/, "", u); if (u ~ /^LD_(PRELOAD|AUDIT)=/) { drop = drop " " t; if (list != "") print u } else keep = keep (keep == "" ? "" : " ") t }
          t = ""; continue }
        if (c == "\\") { t = t c substr(s, ++i, 1); continue }
        if (q == "" && (c == "\"" || c == "\047")) q = c; else if (c == q) q = ""
        t = t c }
      if (list != "") next
      if (drop == "") { print; next }
      print "# disabled by cp scripts (loads a library into the service): " $0
      if (keep != "") print "Environment=" keep }' "$1"
}
# unit_no_restart UNIT: restarting it ends the desktop session these scripts may run in (the login screen, dbus,
# systemd-logind, a user's own services, a console log-in), so the change waits for the next start of the machine.
unit_no_restart() {
  local n=${1%.service} dm
  case ${n%%@*} in display-manager|lightdm|gdm|gdm3|sddm|lxdm|xdm|slim|wdm|nodm|greetd|ly|dbus|dbus-broker|dbus-daemon|dbus-org*|systemd-logind|user|user-runtime-dir|getty|autovt|serial-getty|console-getty) return 0 ;; esac
  dm=$(cat /etc/X11/default-display-manager 2>/dev/null); [[ -n $dm && $n == "${dm##*/}" ]] && return 0
  dm=$(readlink -f /etc/systemd/system/display-manager.service 2>/dev/null); [[ $n == "$(basename "${dm:-none}" .service)" ]]
}
unit_ld_fix() { # file unit
  local f=$1 u=$2 b; b=$(mktemp -d) || return 1; files_save "$b" "$f" || { rm -rf "$b"; return 1; }
  edit_file_with "$f" unit_ld_stream "$f" || { files_back "$b" "$f"; rm -rf "$b"; return 1; }
  systemctl daemon-reload 2>/dev/null
  if [[ $u == service ]] || unit_no_restart "$u"; then rm -rf "$b"; return 0; fi
  if systemctl is-active --quiet "$u" 2>/dev/null; then
    systemctl restart "$u" 2>/dev/null; sleep 2
    if ! systemctl is-active --quiet "$u"; then files_back "$b" "$f"; systemctl daemon-reload 2>/dev/null; systemctl restart "$u" 2>/dev/null; rm -rf "$b"; echo "$u did not come back - $f put back"; return 1; fi
  fi
  rm -rf "$b"
}
# service.d/*.conf holds for every service of the machine.
for f in /etc/systemd/system/*.service /etc/systemd/system/*.service.d/*.conf /etc/systemd/system/service.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue
  l=$(sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba' -e '}' "$f" | grep -E '^[[:space:]]*Environment[[:space:]]*=' | grep -oE "(^|[[:space:]\"'=])LD_(PRELOAD|LIBRARY_PATH|AUDIT)=[^\"']*" | sed -E "s/^[[:space:]\"'=]//" | tr '\n' ' ')
  [[ -n $l ]] || continue
  if [[ $f == *.service.d/* ]]; then u=${f%/*}; u=${u##*/}; u=${u%.d}; elif [[ $f == */service.d/* ]]; then u=service; else u=${f##*/}; fi
  # the scoring engine: its unit, or a unit that runs or names one of its files
  is_protected_path "$f" && continue
  grep -hE '^[[:space:]]*(Exec|Environment|WorkingDirectory)' "$f" "/etc/systemd/system/$u" "/usr/lib/systemd/system/$u" "/lib/systemd/system/$u" 2>/dev/null | grep -qiE '/(cyberpatriot|ccs)|ccsclient|scoring.*report|uniqueid|bluefire' && continue
  n=$u; [[ $u == service ]] && n="every service"
  report "$f makes $n load libraries from a place of its own: $l"
  [[ ${HOOK_FIX,,} == no ]] && continue
  n=${u%.service}
  if is_protected_service "${n%%@*}"; then info "$u is a required service - its unit stays; take the line out by hand if the README does not explain it"; continue; fi
  [[ -n $(unit_ld_stream "$f" list) ]] || continue
  bad=0; while IFS= read -r p; do is_pkg_file "$p" || bad=1; done < <(unit_ld_stream "$f" list | sed 's/^[^=]*=//' | tr ' :' '\n\n' | sed '/^$/d')
  (( bad )) || { info "$u: that library is from a package - left"; continue; }
  l="$u restarted when it ran"; if [[ $u == service ]] || unit_no_restart "$u"; then l="not restarted: it holds from the next start of the machine"; fi
  if ! is_apply; then would "$f: take LD_PRELOAD/LD_AUDIT out of its Environment= line"
  elif forensics_gate "edit $f"; then fix "$f: LD_PRELOAD/LD_AUDIT taken out of its Environment= line ($l)" unit_ld_fix "$f" "$u"; fi
done
# The other two ways into a service's environment are only reported: a file that EnvironmentFile= names (a packaged
# service's /etc/default file too) and "env LD_PRELOAD=... PROGRAM" in an Exec line.
while IFS=: read -r f l; do
  is_protected_path "$f" && continue
  l=${l#*=}; l=${l#-}; l=${l//\"/}; [[ -f $l ]] || continue
  grep -Eq '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)=' "$l" && report "$l makes the service of $f load libraries from a place of its own: $(grep -Em1 '^[[:space:]]*(export[[:space:]]+)?LD_(PRELOAD|LIBRARY_PATH|AUDIT)=' "$l") - read it, then take the line out"
done < <(grep -HsE '^[[:space:]]*EnvironmentFile[[:space:]]*=' /etc/systemd/system/*.service /etc/systemd/system/*service.d/*.conf /usr/lib/systemd/system/*.service | sed -E 's/=[[:space:]]+/=/')
for f in /etc/systemd/system/*.service /etc/systemd/system/*service.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  l=$(grep -Em1 '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=.*[[:space:]"]LD_(PRELOAD|AUDIT)=' "$f") && report "$f starts its program with a library loaded first: $l"
done
# The X session files run at every desktop login (Xsession sources ~/.xsessionrc and ~/.xprofile; startx runs
# ~/.xinitrc). A line there that starts a program from no package outside /home runs with the user's rights at every
# desktop login, a quiet way to persist (MITRE ATT&CK T1546.004), so it is commented out, or the file removed when that
# is all it does. A user's own ~/bin is left.
# xrdp runs startwm.sh (and reconnectwm.sh) for every remote desktop session the same way.
for f in /etc/xprofile /home/*/.xsessionrc /home/*/.xprofile /home/*/.xinitrc /home/*/.xsession /root/.xsessionrc /root/.xprofile /root/.xinitrc \
         /etc/xrdp/startwm.sh /etc/xrdp/reconnectwm.sh; do
  [[ -f $f ]] && hook_case "desktop login file" "$f" '(^|[[:space:];&|(`"=])/(usr|opt|var|srv|tmp|etc|bin|sbin|lib|dev/shm)/'
done
# A line in the skeleton home that runs a program from no package is copied into every new account.
for f in /etc/skel/.[!.]* /etc/skel/.bashrc /etc/skel/.profile /etc/skel/.bash_profile; do
  [[ -f $f ]] && hook_case "skeleton startup" "$f" '.'
done
if command -v getcap >/dev/null 2>&1; then
  while IFS= read -r line; do
    cap_split "$line" || continue; capfile=$CAPF
    owned "$capfile" && continue
    is_protected_path "$capfile" && continue
    report "file capability on a program from no package: $line"
    [[ ${HOOK_FIX,,} == no ]] && continue
    # ports below 1024 without root: that is what the capability is for, and it gives no way to root
    [[ $CAPS =~ ^cap_net_bind_service[+=][eip]+$ ]] && { info "$capfile may only listen on ports below 1024 with it - left"; continue; }
    required_prog "$capfile" && { report "$capfile belongs to a required service - its capability stays; read it against the README"; continue; }
    if ! is_apply; then would "remove the file capability on $capfile"
    elif forensics_gate "setcap -r $capfile"; then fix "remove the file capability on $capfile (from no package)" setcap -r "$capfile"; fi
  done < <(getcap -r /usr /opt /home /var /tmp /srv 2>/dev/null || true)
fi
# Desktop autostart entries (system-wide and per user) run at every graphical sign-in.
for f in /etc/xdg/autostart/*.desktop /home/*/.config/autostart/*.desktop /root/.config/autostart/*.desktop; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  p=$(unowned_prog "$(grep -m1 -E '^[[:space:]]*Exec[[:space:]]*=' "$f")") || continue
  report "autostart entry $f runs $p (from no package) at every desktop sign-in"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove autostart entry $f"
  elif forensics_gate "remove $f"; then fix "remove autostart entry $f (runs $p; copy in the backup folder)" hook_remove "$f"; fi
done
# polkit local authority (.pkla) granting every user (unix-user:* / unix-group:*), or an account or group that is no
# authorized administrator, actions without a password: removed when from no package. JavaScript rules that return YES
# are reported.
# pkla_who FILE: prints who the file's Identity lines name that is not an authorized administrator (or the sudo, admin
# or wheel group); fails when they name only administrators.
pkla_who() {
  local id x who=""
  while IFS= read -r id; do
    id=${id#*=}; IFS=';' read -ra xs <<<"$id"
    for x in "${xs[@]}"; do
      x=${x//[[:space:]]/}
      case $x in unix-user:\*|unix-group:\*) who+="every user "; continue ;; esac
      case $x in
        unix-user:*) x=${x#unix-user:}; in_list "$x" "${AUTHORIZED_ADMINS[@]}" || is_self "$x" || who+="$x " ;;
        unix-group:*) x=${x#unix-group:}; case $x in sudo|admin|wheel) ;; *) who+="group $x " ;; esac ;;
        unix-netgroup:*) who+="netgroup ${x#unix-netgroup:} " ;;
      esac
    done
  done < <(grep -E '^[[:space:]]*Identity[[:space:]]*=' "$1")
  [[ -n $who ]] && echo "${who% }"
}
for f in /etc/polkit-1/localauthority/*/*.pkla /var/lib/polkit-1/localauthority/*/*.pkla; do
  # one HOOK_KEEP names is still said below ("kept, the README names it"), though is_pkg_file counts it as kept
  [[ -f $f ]] || continue; pkg_listed "$f" && continue; hook_kept "$f" || { is_pkg_file "$f" && continue; }
  grep -qE '^[[:space:]]*Result(Any|Inactive|Active)[[:space:]]*=[[:space:]]*yes' "$f" || continue
  pkw=$(pkla_who "$f") || continue
  if hook_kept "$f"; then report "polkit rule $f lets $pkw do $(grep -m1 -E '^[[:space:]]*Action' "$f") without a password - kept, the README names it"; continue; fi
  report "polkit rule $f lets $pkw do $(grep -m1 -E '^[[:space:]]*Action' "$f") without a password"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove polkit rule $f"
  elif forensics_gate "remove $f"; then fix "remove polkit rule $f (every user, no password; copy in the backup folder)" hook_remove "$f"; fi
done
# The vendor folders (/usr/share, /usr/local/share) are read the same way: a rule no package installed there is planted.
for f in /etc/polkit-1/rules.d/*.rules /usr/share/polkit-1/rules.d/*.rules /usr/local/share/polkit-1/rules.d/*.rules; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue
  grep -q 'polkit.Result.YES' "$f" || continue
  report "polkit JavaScript rule from no package returns YES: $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove polkit rule $f"
  elif forensics_gate "remove $f"; then fix "remove polkit rule $f (returns YES; copy in the backup folder)" hook_remove "$f"; fi
done
# systemd-tmpfiles recreates files at every boot. A drop-in from no package that writes a sudoers file is a backdoor.
for f in /etc/tmpfiles.d/*.conf /usr/lib/tmpfiles.d/*.conf /run/tmpfiles.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  # z/Z/m/M lines that give a file a set-UID or set-GID mode (e.g. "z /usr/bin/env 4755 root root -") put the bit
  # back at every boot after the SUID clean-up removed it.
  if grep -Eq '^[[:space:]]*[zZmMfFwd][+!-]*[[:space:]]+/[^[:space:]]+[[:space:]]+0?[2-7][0-7]{3}([[:space:]]|$)' "$f" && ! grep -Eq 'sudoers' "$f"; then
    report "tmpfiles rule from no package sets a set-UID/set-GID mode: $f"
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "comment out the set-UID/set-GID lines of tmpfiles rule $f"
    elif forensics_gate "edit $f"; then fix "tmpfiles rule $f: set-UID/set-GID lines commented out (copy in the backup folder)" tmpfiles_suid_off "$f"; fi
    continue
  fi
  if [[ -n $(tmpfiles_open_lines "$f") ]] && ! grep -Eq 'sudoers' "$f"; then
    report "tmpfiles rule from no package opens a file to other accounts at every boot: $f: $(tmpfiles_open_lines "$f" | paste -sd';')"
    hook_kept "$f" && { info "$f stays as it is (HOOK_KEEP)"; continue; }
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "comment out the lines of tmpfiles rule $f that open a mode to others"
    elif forensics_gate "edit $f"; then fix "tmpfiles rule $f: lines that open a mode to others commented out (copy in the backup folder)" tmpfiles_open_off "$f"; fi
    continue
  fi
  grep -Eq 'sudoers' "$f" || continue
  report "tmpfiles rule from no package writes a sudoers file: $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove tmpfiles rule $f"
  elif forensics_gate "remove $f"; then fix "remove tmpfiles rule $f (writes sudoers; copy in the backup folder)" hook_remove "$f"; fi
done
# A system-bus service or policy from no package can start a program as root on request.
for f in /usr/share/dbus-1/system-services/*.service /usr/share/dbus-1/services/*.service \
         /etc/dbus-1/system-services/*.service /etc/dbus-1/services/*.service /etc/dbus-1/system.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  report "D-Bus service or policy from no package: $f"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove D-Bus file $f"
  elif forensics_gate "remove $f"; then fix "remove D-Bus file $f (from no package; copy in the backup folder)" hook_remove "$f"; fi
done
required_note
if (( HOOKS_CHANGED )) && is_apply; then systemctl daemon-reload 2>/dev/null; udevadm control --reload-rules 2>/dev/null; fi

# A program that root runs from a cron line, a unit (one without User= or with User=root), a timer's service or a hook, and
# that group or others may write: whoever can change it runs commands as root at the next start. It keeps its content and
# owner and loses group and other write (data folders lose that by WW_DIR_FIX, files did not). A program that belongs to an
# account other than root is named: its owner can still change it. Option PROG_WRITE_FIX.
section "Programs root runs that others may change"
# root_cron_lines FILE: the text of each job line root runs from FILE (system crontabs name the account after the time).
root_cron_lines() {
  local n l u w; local -a f
  while IFS=$'\t' read -r n l; do
    [[ $l =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*= ]] && continue
    case $1 in
      /var/spool/cron/crontabs/*) [[ ${1##*/} == root ]] && printf '%s\n' "$l"; continue ;;
      /etc/anacrontab) printf '%s\n' "$l"; continue ;;
    esac
    read -ra f <<<"$l"; if [[ ${f[0]:-} == @* ]]; then u=${f[1]:-}; w=2; else u=${f[5]:-}; w=6; fi
    [[ $u == root || $u == 0 ]] && printf '%s\n' "${f[*]:$w}"
  done < <(logical_lines "$1")
}
# unit_root FILE: the service runs as root (no User=, or User=root / 0, in the unit and its drop-ins).
unit_root() {
  local u; u=$(cat "$1" /etc/systemd/system/"${1##*/}".d/*.conf /usr/lib/systemd/system/"${1##*/}".d/*.conf 2>/dev/null | sed -nE 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*([^[:space:]]*).*/\1/p' | tail -n1)
  [[ -z $u || $u == root || $u == 0 ]]
}
pw_progs() { # LINE...: the files the lines run or hand to an interpreter (also each script a run-parts folder holds)
  local l t p q d
  for l; do
    while IFS=$'\t' read -r t p q; do [[ $t == [CS] ]] && printf '%s\n' "$p"; done < <(prog_words "$l")
    [[ $l =~ $PW_RUNPARTS ]] && { d=${BASH_REMATCH[2]%/}; for p in "$d"/*; do [[ -f $p ]] && printf '%s\n' "$p"; done; }
  done
}
PW_RUNPARTS='run-parts([[:space:]]+-[^[:space:]]*)*[[:space:]]+(/[A-Za-z0-9._/-]+)'
mapfile -t PW_LIST < <({
  for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/root; do
    [[ -f $f ]] && ! is_protected_path "$f" || continue
    mapfile -t pl < <(root_cron_lines "$f"); (( ${#pl[@]} )) && pw_progs "${pl[@]}"
  done
  for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do [[ -f $f ]] && printf '%s\n' "$f"; done
  while IFS= read -r -d '' f; do
    [[ -f $f && $f != /home/* && $f != /root/* && $f != */user/* ]] && unit_root "$f" || continue
    mapfile -t pl < <(CP_RE='^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' logical_lines "$f" | cut -f2- | sed -E 's/^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=[[:space:]]*[-@:+!]*//')
    for x in "${f%/*}/${f##*/}.d"/*.conf; do [[ -f $x ]] && mapfile -t -O ${#pl[@]} pl < <(CP_RE='^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' logical_lines "$x" | cut -f2- | sed -E 's/^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=[[:space:]]*[-@:+!]*//'); done
    (( ${#pl[@]} )) && pw_progs "${pl[@]}"
  done < <(unit_files service)
  for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do [[ -f $f ]] || continue; mapfile -t pl < <(apt_cmds "$f" | cut -f2-); (( ${#pl[@]} )) && pw_progs "${pl[@]}"; done
  for x in "${HOOK_SRC[@]}"; do
    f=${x%%$'\t'*}; [[ -f $f ]] || continue
    mapfile -t pl < <(CP_RE=${x#*$'\t'} logical_lines "$f" | cut -f2-); (( ${#pl[@]} )) && pw_progs "${pl[@]}"
  done
} | while IFS= read -r p; do [[ -e $p ]] && readlink -f "$p"; done | sort -u)
npw=0
for p in "${PW_LIST[@]}"; do
  [[ -f $p ]] || continue
  is_protected_path "$p" && continue
  m=$(stat -c %a "$p"); o=$(stat -c %U "$p")
  if (( 8#$m & 8#022 )); then
    npw=$((npw+1))
    if [[ ${PROG_WRITE_FIX,,} == no ]]; then report "root runs $p, which group or others may change (mode $m; PROG_WRITE_FIX=no)"
    else fix "chmod go-w $p (was $m): root runs it from a cron job, unit or hook, and group or others could change it" chmod go-w "$p"; fi
  fi
  [[ $o == root ]] || is_pkg_file "$p" || { npw=$((npw+1)); report "root runs $p, which belongs to $o: that account can change what root runs - give it to root if the README does not need otherwise (chown root $p)"; }
done
(( npw )) || ok "every program that root runs from cron, units and hooks is changed by root alone"

# Scripts from no package whose text opens a listener, starts a reverse shell, or runs a decoded or downloaded script: the
# cron line, unit or run-parts job that starts one goes. A job whose script does none of that is only reported (it may be
# the README's backup job). Options PERSIST_FIX, PERSIST_UNIT_FIX.
section "Jobs and units that start a backdoor script"
bad_script() { # PATH -> script_kind of a text file from no package
  [[ -f $1 ]] && (( $(stat -c %s "$1") < 262144 )) && ! is_pkg_file "$1" && ! is_protected_path "$1" && grep -Iq . "$1" && script_kind "$1"
}
RUNPARTS_RE='run-parts([[:space:]]+-[^[:space:]]*)*[[:space:]]+(/[A-Za-z0-9._/-]+)'
bad_progs() { # LINE [KIND]: the scripts it starts, those in a folder it hands to run-parts included
  local p d; while read -r p; do [[ -n $p && $(bad_script "$p") == "${2:-backdoor}" ]] && echo "$p"; done < <(progs_in "$1"
    [[ $1 =~ $RUNPARTS_RE ]] && { d=${BASH_REMATCH[2]%/}; [[ $d == /etc/cron.@(hourly|daily|weekly|monthly) ]] || in_list "$d" "${MIXED[@]}" || printf '%s\n' "$d"/*; })
}
nbad=0
# A folder that a cron line hands to run-parts and that holds other jobs too: the backdoor script goes, the line and the jobs stay.
MIXED=(); mapfile -t rp < <(for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
  [[ -f $f ]] && ! is_protected_path "$f" && CP_RE=run-parts logical_lines "$f"; done | while IFS= read -r l; do [[ $l =~ $RUNPARTS_RE ]] && echo "${BASH_REMATCH[2]%/}"; done | sort -u)
for d in "${rp[@]}"; do
  [[ -d $d && $d != /etc/cron.@(hourly|daily|weekly|monthly) ]] || continue
  bp=(); n=0; for f in "$d"/*; do [[ -f $f ]] || continue; if [[ $(bad_script "$f") == backdoor ]]; then bp+=("$f"); else n=$((n+1)); fi; done
  (( n && ${#bp[@]} )) || continue; MIXED+=("$d")
  for f in "${bp[@]}"; do
    nbad=$((nbad+1)); report "$f is a backdoor script, started with the other jobs of $d"
    [[ ${PERSIST_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (copy in the backup folder)" hook_remove "$f"; fi
  done
done
for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  lns=(); bp=()
  while IFS=$'\t' read -r n l; do
    mapfile -t b < <(bad_progs "$l" | sort -u); (( ${#b[@]} )) && { lns+=("${n% *}"); bp+=("${b[@]}"); }
    while IFS= read -r p; do nbad=$((nbad+1)); report "$f starts $p, which listens on the network, or runs a downloaded or decoded script - read it"; done < <(bad_progs "$l" maybe | sort -u)
  done < <(logical_lines "$f")
  (( ${#bp[@]} )) || continue
  mapfile -t bp < <(printf '%s\n' "${bp[@]}" | sort -u)
  nbad=$((nbad+1)); report "$f starts a backdoor script: ${bp[*]}"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out the lines that start ${bp[*]}"
  elif forensics_gate "edit $f"; then fix "$f: comment out the lines that start ${bp[*]}" lines_off "$f" "# disabled by cp scripts: " "${lns[@]}"; fi
done
for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [[ -f $f ]] || continue
  bk=$(bad_script "$f"); [[ -n $bk ]] || continue
  nbad=$((nbad+1))
  if [[ $bk == maybe ]]; then report "$f listens on the network, or runs a downloaded or decoded script - read it"; continue; fi
  report "$f is a backdoor script"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (copy in the backup folder)" hook_remove "$f"; fi
done
while IFS= read -r -d '' f; do
  is_pkg_file "$f" || is_protected_path "$f" && continue
  ex=$(grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost|Stop|Reload)[[:space:]]*=' "$f"); [[ -n $ex ]] || continue
  is_protected_path "$ex" && continue
  mapfile -t bp < <(bad_progs "$ex" | sort -u)
  if (( ${#bp[@]} )); then why="starts the backdoor script ${bp[*]}"; elif [[ $f == /etc/systemd/system/* ]] && grep -E '^Exec(Start|StartPre|StartPost)=' "$f" | grep -Eq "$LISTEN_RE|$DECSH_RE"; then continue   # handled above
  elif grep -Eq "$LISTEN_RE|$DECSH_RE" <<<"$ex"; then why="opens a listener or a shell itself, or runs decoded text: ${ex%%$'\n'*}"
  else
    mp=$(bad_progs "$ex" maybe | tr '\n' ' '); grep -Eq "$DLSH_RE" <<<"$ex" && mp+="a downloaded script"
    [[ -n $mp ]] && { nbad=$((nbad+1)); report "unit from no package $f runs $mp - read it"; }
    continue
  fi
  u=$(basename "$f"); nbad=$((nbad+1)); report "unit from no package $f $why"
  if [[ ${PERSIST_UNIT_FIX,,} == no ]]; then continue; fi
  if is_required_unit "$u"; then report "$u is a required service of the README - read $f by hand"; continue; fi
  if ! is_apply; then would "stop, disable and remove unit $f"
  elif forensics_gate "remove unit $u"; then
    case $f in
      /home/*|/root/*|*/user/*) fix "remove user unit $f ($why; copy in the backup folder)" hook_remove "$f" ;;
      *) tf=${f%.service}.timer; fix "remove unit $u ($why; copy in the backup folder)" remove_unit "$u" "$f" "$([[ -f $tf ]] && ! is_pkg_file "$tf" && echo "$tf")" ;;
    esac
  fi
done < <(unit_files service)
(( nbad )) || ok "no cron job or unit starts a script that opens a listener or a shell"

# A start-up entry that gives its program a kernel thread's name hides it in ps among the real ones ([kworker/0:1]): a
# cron line with exec -a "[...]", or a unit whose ExecStart=@PROGRAM gives a name in square brackets or whose Exec line
# runs a shell with exec -a "[...]" PROGRAM. When the program is
# from no package, the cron line is commented out and the unit stopped, disabled and masked (a copy in the backup
# folder); a packaged program is only reported. Entries of packages are never touched. PERSIST_FIX, PERSIST_UNIT_FIX.
section "Start-up entries that disguise their program as a kernel worker"
KQ="'"; KT_NAME="(\"\\[[^\"]*\\]\"|$KQ\\[[^$KQ]*\\]$KQ|\\[[^][:space:]]*\\])"
KT_CRON_RE="(^|[^[:alnum:]_-])exec([[:space:]]+-[cl]+)*[[:space:]]+-a[[:space:]]*$KT_NAME([[:space:]]+-[cl]+)*[[:space:]]+[\"$KQ]?([^[:space:];&|()\"$KQ]+)"
KT_UNIT_RE="^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*[-:+!|]*@[-:+!|]*[\"$KQ]?([^[:space:]\"$KQ]+)[\"$KQ]?[[:space:]]+$KT_NAME"
kt_prog() { # PROGRAM REST-OF-LINE -> the program from no package that it starts; 1 when every one is from a package
  local p=$1; [[ $p == /* ]] || p=$(command -v "$p" 2>/dev/null) || { echo "$1"; return 0; }
  [[ -e $p ]] && owned "$p" || { echo "$p"; return 0; }
  unowned_prog "$2"
}
kt_unit_off() { # unit file: stopped, disabled, removed (copy in the backup folder) and masked; a drop-in or a user unit only goes
  case $2 in
    *.d/*.conf|/home/*|/root/*) hook_remove "$2"; systemctl daemon-reload 2>/dev/null; return 0 ;;
  esac
  remove_unit "$1" "$2" && systemctl mask "$1"
}
nkt=0
for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  if [[ $f == /etc/crontab ]]; then readme_kept "$f" && continue; else owned "$f" && ! pkg_edited "$f" && continue; fi
  lns=(); hid=()
  while IFS=$'\t' read -r n l; do
    [[ $l =~ $KT_CRON_RE ]] || continue
    nm=${BASH_REMATCH[3]}; p=${BASH_REMATCH[5]}; nkt=$((nkt+1))
    if ! b=$(kt_prog "$p" "${l#*"$nm"}"); then report "$f: line ${n% *} runs the packaged $p under the kernel thread name $nm, so ps does not show it - read it: $l"; continue; fi
    for ((k = ${n% *}; k <= ${n#* }; k++)); do lns+=("$k"); done; hid+=("$b as $nm")
  done < <(logical_lines "$f")
  (( ${#lns[@]} )) || continue
  report_red "$f starts ${hid[*]} (from no package, disguised as a kernel worker so that ps hides it)"
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out the line(s) that start ${hid[*]}"
  elif forensics_gate "edit $f"; then fix "$f: comment out the line(s) that start ${hid[*]} (copy in the backup folder)" lines_off "$f" "# disabled by cp scripts: " "${lns[@]}"; fi
done
while IFS= read -r -d '' f; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  owned "$f" && ! pkg_edited "$f" && continue
  if l=$(grep -m1 -E "$KT_UNIT_RE" "$f") && [[ $l =~ $KT_UNIT_RE ]]; then p=${BASH_REMATCH[1]}; nm=${BASH_REMATCH[2]}
  elif l=$(grep -E '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' "$f" | grep -m1 -E "$KT_CRON_RE") && [[ $l =~ $KT_CRON_RE ]]; then
    p=${BASH_REMATCH[5]}; nm=${BASH_REMATCH[3]} # ExecStart=/bin/sh -c 'exec -a "[name]" PROGRAM': the program after exec -a counts
  else continue; fi
  nkt=$((nkt+1))
  u=$f; [[ $f == *.d/*.conf ]] && u=${f%.d/*}; u=$(basename "$u")
  if ! b=$(kt_prog "$p" "${l#*"$nm"}"); then report "$f: $u runs the packaged $p under the kernel thread name $nm, so ps does not show it - read it: $l"; continue; fi
  if is_required_unit "$u"; then report "$f: $u runs $b under the kernel thread name $nm, and it is a required service of the README - read it by hand"; continue; fi
  report_red "$f: $u starts $b as $nm (from no package, disguised as a kernel worker so that ps hides it)"
  [[ ${PERSIST_UNIT_FIX,,} == no ]] && continue
  if ! is_apply; then would "stop, disable and mask $u ($f; copy in the backup folder)"
  elif forensics_gate "remove unit $u"; then fix "stop, disable and mask $u ($f starts $b as $nm; copy in the backup folder)" kt_unit_off "$u" "$f"; fi
done < <(unit_files service; find /etc/systemd/system /usr/local/lib/systemd/system /home/*/.config/systemd/user /root/.config/systemd/user -xdev -path '*.service.d/*.conf' -type f -print0 2>/dev/null)
(( nkt )) || ok "no cron job or unit disguises its program as a kernel worker"

# hosts.equiv and .rhosts let the machines and users they name log in without a password; .netrc keeps passwords in the
# clear; .forward can start a program for every mail. Option RTRUST_FIX.
section "Trust files: hosts.equiv, .rhosts, .shosts, .netrc, .forward (RTRUST_FIX)"
ntr=0
for f in /etc/hosts.equiv /etc/ssh/shosts.equiv /root/.rhosts /root/.shosts /home/*/.rhosts /home/*/.shosts; do
  [[ -f $f ]] && grep -qE '^[[:space:]]*[^#[:space:]]' "$f" || continue
  ntr=$((ntr+1)); report "$f lets these log in without a password: $(grep -E '^[[:space:]]*[^#[:space:]]' "$f" | head -3 | tr '\n' ';')"
  [[ ${RTRUST_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (log-in without a password; copy in the backup folder)" hook_remove "$f"; fi
done
for f in /root/.netrc /home/*/.netrc; do
  [[ -f $f && ! -L $f ]] || continue          # chmod as root would follow a link
  ntr=$((ntr+1)); m=$(stat -c %a "$f")
  if (( 8#$m & 8#077 )) && [[ ${RTRUST_FIX,,} != no ]]; then fix "chmod go-rwx $f (was $m: it holds passwords in the clear)" chmod go-rwx "$f"; fi
  report "$f holds log-ins in the clear for: $(grep -oE 'machine[[:space:]]+[^[:space:]]+' "$f" | awk '{print $2}' | tr '\n' ' ')- remove it unless its owner needs it"
done
HOOK_HITS=0
for f in /root/.forward /home/*/.forward; do
  [[ -f $f ]] || continue
  SKIP_HOME=1 hook_case "mail forward" "$f" '\|'
  [[ -f $f ]] || continue      # removed just now
  p=$(prog_lines "$f" '\|' | cut -f2 | tr '\n' ' '); [[ -n $p ]] && { ntr=$((ntr+1)); report "$f hands every mail to $p- read it"; }
done
(( ntr + HOOK_HITS )) || ok "no trust file or stored log-in found"

section "System programs that differ from their package (trojans)"
# A replaced ss/last/ps/netstat hides the attacker's port or login. dpkg's md5sums are checked for every packaged file
# in /usr/bin /usr/sbin /bin /sbin; a mismatch gets only that file back from the package (the installed version, its dpkg checksum); a reinstall is the fallback and is never made when it would replace libc, PAM or systemd under the running programs.
# Option TROJAN_FIX. Needs working package sources.
declare -A TROJ=()
# diverted_ok MD5SUMS FILE PACKAGE: another package put its own FILE there (perl-doc's perldoc over perl's) and PACKAGE's copy
# is whole under the other name. The other package's own list judges FILE. A diversion somebody made by hand (LOCAL) does not count.
diverted_ok() {
  local by to want; by=$(dpkg-divert --listpackage "/$2" 2>/dev/null); [[ -n $by && $by != LOCAL && $by != "$3" ]] || return 1
  grep -qsF "  $2" "/var/lib/dpkg/info/$by.md5sums" "/var/lib/dpkg/info/$by":*.md5sums || return 1
  to=$(dpkg-divert --truename "/$2"); want=$(awk -v f="$2" 'substr($0, 35) == f { print $1 }' "$1")
  [[ -f $to && -n $want && $(md5sum <"$to") == "$want "* ]]
}
# local_divert FILE: the name under which somebody's own "dpkg-divert --local" keeps the package's FILE (as /bin/x or /usr/bin/x).
# Every reinstall then writes the real program to the other name and leaves the replaced one where it is.
local_divert() {
  local f; for f in "$1" "/usr$1" "${1#/usr}"; do [[ $(dpkg-divert --listpackage "$f" 2>/dev/null) == LOCAL ]] && { echo "$f"; return 0; }; done; return 1
}
undivert() { # FILE: the replaced program goes, the real one comes back
  local f t; f=$(local_divert "$1") || return 1; t=$(dpkg-divert --truename "$f")
  [[ -f $t && ! -L $t ]] || { echo "$t, the real program, is missing"; return 1; }
  rm -f -- "$f" && dpkg-divert --local --rename --remove "$f"
}
while IFS= read -r ms; do
  pkg=$(basename "$ms" .md5sums); pkg=${pkg%%:*}
  while IFS= read -r bad; do
    [[ -n $bad ]] || continue
    diverted_ok "$ms" "$bad" "$pkg" || TROJ["/$bad"]=$pkg
  done < <(grep -E '  (usr/)?s?bin/' "$ms" | (cd / && md5sum -c --quiet 2>/dev/null) | sed -nE 's/^(.*): FAILED$/\1/p')
done < <(ls /var/lib/dpkg/info/*.md5sums 2>/dev/null)
if (( ${#TROJ[@]} == 0 )); then ok "every packaged program in /usr/bin /usr/sbin /bin /sbin matches its package"
else
  for b in "${!TROJ[@]}"; do report "$b differs from its package ${TROJ[$b]} (replaced program?)"; done
  if [[ ${TROJAN_FIX,,} == no ]]; then :
  elif ! is_apply; then would "reinstall $(printf '%s\n' "${TROJ[@]}" | sort -u | tr '\n' ' ')to restore the real programs"
  else
    for pk in $(printf '%s\n' "${TROJ[@]}" | sort -u); do
      forensics_gate "reinstall $pk" || continue
      for b in "${!TROJ[@]}"; do [[ ${TROJ[$b]} == "$pk" ]] && backup_file "$b"; done
      left=0
      for b in "${!TROJ[@]}"; do
        [[ ${TROJ[$b]} == "$pk" ]] || continue
        if local_divert "$b" >/dev/null && fix "$b: undo the local diversion that put another program there (the package's own comes back; the other is in the backup folder)" undivert "$b"; then :; else left=1; fi
      done
      (( left )) || continue
      # Only the replaced files come back, each taken out of the package; the whole package is reinstalled only when that
      # does not work, and never one whose reinstall replaces libc, PAM or systemd under every running program.
      snap=$(mktemp); svc_snap "$snap"; left=0
      for b in "${!TROJ[@]}"; do
        [[ ${TROJ[$b]} == "$pk" ]] && ! local_divert "$b" >/dev/null || continue
        REPLY=""
        if deb_file_restore "$pk" "$b" >>"$CP_LOG" 2>&1; then changed "$b: the package's own copy put back from $pk alone (checked against dpkg's checksum; the replaced one is in the backup folder)"
        else info "$b: ${REPLY:-could not be taken out of the package} - $pk is reinstalled instead"; left=1; fi
      done
      if (( left )); then
        REPLY=""
        if deb_reinstall_safe "$pk" >>"$CP_LOG" 2>&1; then changed "reinstall $pk (restores the real program; the replaced one is in the backup folder)"
        elif [[ -n $REPLY ]]; then end_warn "$pk is not reinstalled: $REPLY - put the replaced program back by hand from the package"
        else err "FAILED: reinstall $pk (details in $CP_LOG)"; fi
      fi
      svc_back "$snap" "$pk was put back"; rm -f "$snap"
    done
  fi
fi

section "Other persistence spots (report only)"
if [[ -s /etc/ld.so.preload ]]; then
  report "/etc/ld.so.preload is not empty (libraries forced into every program): $(tr '\n' ' ' </etc/ld.so.preload)"
  # Entries that no package installed are a rootkit/hijack pattern: removed (and the file, once empty).
  mapfile -t pre < <(grep -Ev '^[[:space:]]*(#|$)' /etc/ld.so.preload | tr ' :' '\n\n' | grep -v '^$')
  bad=(); for l in "${pre[@]}"; do owned "$l" || bad+=("$l"); done
  if (( ${#bad[@]} )) && [[ ${PERSIST_FIX,,} != no ]]; then
    preload_clean() {
      backup_file /etc/ld.so.preload
      local b; for b in "$@"; do grep -vF -- "$b" /etc/ld.so.preload >/etc/ld.so.preload.cp-new; cat /etc/ld.so.preload.cp-new >/etc/ld.so.preload; done
      rm -f /etc/ld.so.preload.cp-new
      grep -Eq '^[[:space:]]*[^#[:space:]]' /etc/ld.so.preload || rm -f /etc/ld.so.preload
    }
    if ! is_apply; then would "remove from /etc/ld.so.preload (no package installed them): ${bad[*]}"
    elif forensics_gate "edit /etc/ld.so.preload"; then fix "remove from /etc/ld.so.preload (no package installed them): ${bad[*]}" preload_clean "${bad[@]}"; fi
  fi
fi
# pam_exec running a program that no package installed: commented out (validated by pam_sane).
# pam_off_stream FILE LINE...: FILE without those lines. "[success=2 ...]" means "skip the next two modules": when a line that is
# skipped goes, the number goes down with it. Otherwise the jump lands behind pam_permit and every right password is refused.
# When it skipped nothing else, that line alone refused a wrong password: the password module becomes "required" and does it.
pam_off_stream() {
  local f=$1; shift
  awk -v L=" $* " '
    { T[NR] = $0; t = tolower($1); sub(/^-/, "", t); K[NR] = t ~ /^(auth|account|password|session)$/ ? t : (t ~ /^@include/ ? "@" : ""); INC[NR] = ($2 == "include" || $2 == "substack") }
    END { for (i = 1; i <= NR; i++) {
        if (index(L, " " i " ")) { print "# disabled by cp scripts: " T[i]; continue }
        if (K[i] !~ /^[a-z]/ || !match(T[i], /\[[^]]*\]/) || T[i] !~ /^[^\[]*(auth|account|password|session)[ \t]+\[/) { print T[i]; continue }
        pre = substr(T[i], 1, RSTART - 1); c = substr(T[i], RSTART, RLENGTH); post = substr(T[i], RSTART + RLENGTH); out = ""; none = 0
        while (match(c, /=[0-9]+/)) {
          n = substr(c, RSTART + 1, RLENGTH - 1) + 0; left = n; gone = 0
          for (j = i + 1; j <= NR && left > 0; j++) { if (K[j] == "@" || (K[j] == K[i] && INC[j])) break; if (K[j] == K[i]) { left--; if (index(L, " " j " ")) gone++ } }
          out = out substr(c, 1, RSTART) (n - gone > 0 || n == 0 ? n - gone : "ignore"); c = substr(c, RSTART + RLENGTH); if (n && n == gone) none = 1 }
        if (none && K[i] == "auth" && post ~ /pam_(unix|sss|ldap|krb5|winbind|userdb|pwdfile)\.so/) print pre "required" post; else print pre out c post } }' "$f"
}
pam_off() { # FILE LINE...
  local t rc; t=$(mktemp) || return 1
  if ! pam_off_stream "$@" >"$t" || ! pam_sane "$t"; then rm -f "$t"; echo "validation failed, $1 left unchanged"; return 1; fi
  put_text "$t" "$1"; rc=$?; rm -f "$t"; return $rc
}
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  lns=(); bad=()
  while IFS=: read -r n l; do
    # the command: what follows the module's own options, an interpreter in front included
    cmd=$(sed -E 's/^.*pam_exec\.so[[:space:]]*//; :a; s/^(debug|expose_authtok|seteuid|quiet|quiet_log|stdout|log=[^[:space:]]*|type=[^[:space:]]*)([[:space:]]+|$)//; ta' <<<"$l")
    prog=$(unowned_prog "$cmd") || prog=""
    if [[ -z $prog ]]; then
      if grep -Eq "$LISTEN_RE|$DECSH_RE" <<<"$cmd"; then prog="a listener, a shell on the network or decoded text"
      else prog=${cmd%%[[:space:]]*}; [[ $prog == /* ]] && ! owned "$prog" && ! is_protected_path "$prog" || continue; fi
    fi
    report "$f runs $prog through pam_exec (belongs to no package): $l"
    required_prog "$prog" && { info "$prog belongs to a required service - left"; continue; }
    lns+=("$n"); bad+=("$prog")
  done < <(grep -nE '^[^#]*pam_exec\.so' "$f")
  (( ${#lns[@]} )) || continue
  for l in "${bad[@]}"; do [[ -d /usr/share/pam-configs && $l == /* ]] && l=$(grep -lF -- "$l" /usr/share/pam-configs/* 2>/dev/null | head -1) && [[ -n $l ]] && report "$l can put that line back when pam-auth-update runs"; done
  [[ ${PERSIST_FIX,,} == no ]] && continue
  if ! is_apply; then would "$f: comment out the pam_exec line for ${bad[*]}"
  elif forensics_gate "edit $f"; then fix "$f: comment out the pam_exec line for ${bad[*]}" pam_off "$f" "${lns[@]}"; fi
done
# sshd reads .ssh/authorized_keys and .ssh/authorized_keys2 of every account's home, wherever that is.
svc_account() { # USER: the account of a required service, or one that SYSTEM_SHELL_KEEP says logs in with keys (git, backuppc ...)
  local e; in_list "$1" "${SYSTEM_SHELL_KEEP[@]}" && return 0
  for e in "${REQUIRED_SERVICES[@]}"; do
    [[ $1 == "${e%.service}" || $1 == "$(svc_key "$e")" ]] && return 0
    grep -hsE '^[[:space:]]*User[[:space:]]*=' {/etc,/usr/lib,/usr/local/lib}/systemd/system/{"${e%.service}","$(svc_key "$e")"}.service | grep -Eq "=[[:space:]]*$1[[:space:]]*$" && return 0
  done
  return 1
}
declare -A kseen=()
while IFS=: read -r u uid home; do for f in "$home"/.ssh/authorized_keys "$home"/.ssh/authorized_keys2; do
  [[ -s $f && -z ${kseen[$f]:-} ]] || continue; kseen[$f]=1
  nk=$(grep -cv '^[[:space:]]*\(#\|$\)' "$f")
  ku=$(stat -c %U "$f")
  report "SSH keys allowed in $f: $nk key(s) - does the README mention them?"
  (( nk )) || continue
  # SSH_KEYS_FIX: keys nobody in the README asked for are a backdoor (scored on a practice image). Users listed in
  # SSH_KEYS_KEEP keep theirs. The file is moved to the backup folder, so a key can be put back.
  if [[ ${SSH_KEYS_FIX,,} == no ]] || in_list "$ku" "${SSH_KEYS_KEEP[@]}" || in_list "$u" "${SSH_KEYS_KEEP[@]}"; then continue; fi
  if (( uid )) && { svc_account "$u" || { (( uid < UID_MIN )) && [[ $home != /home/* ]]; }; }; then report "$u is a service account and may be logged in to with these keys - left; remove $f by hand if the README does not explain them"; continue; fi
  if ! is_apply; then would "remove $f ($nk key(s); $ku is not in SSH_KEYS_KEEP)"
  elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove $f ($nk key(s) the README does not mention; copy in the backup folder)" rm -f -- "$f"; fi
done; done < <(awk -F: '$6 ~ /^\/./ { print $1 ":" $3 ":" $6 }' /etc/passwd; for d in /root /home/*; do echo "$(stat -c %U:%u "$d" 2>/dev/null):$d"; done)
while IFS= read -r -d '' f; do report "executable file in a temp directory: $f"; done < <(
  find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -print0 2>/dev/null)
for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security; do
  [[ -d $d && ! -L $d ]] || continue
  for f in "$d"/*.so; do [[ -f $f ]] && ! owned "$f" && report "PAM module that belongs to no package: $f"; done
done
section "/etc/hosts"
# A name pinned to an outside address sends this machine's traffic for it somewhere else (a business portal, an update
# or security site). Lines for public addresses, and any line for a well-known site, are commented out. Loopback,
# private and link-local addresses, 0.0.0.0 blocks and this machine's own addresses stay. Option HOSTS_FIX.
hb=()
while IFS=$'\t' read -r n why l; do
  [[ -n $n ]] || continue
  hb+=("$n"); report "/etc/hosts line $n ($why): $l"
done < <(hosts_bad_lines /etc/hosts "$(hostname -I 2>/dev/null)")
if (( ${#hb[@]} )); then
  hosts_fix() {
    local n; backup_file /etc/hosts
    for n in "${hb[@]}"; do sed -i "${n}s/^/# disabled by cp scripts (name sent to an outside address): /" /etc/hosts; done
  }
  if [[ ${HOSTS_FIX:-yes} == [Nn][Oo] ]]; then report "${#hb[@]} /etc/hosts line(s) left (HOSTS_FIX=no)"
  else fix "comment out ${#hb[@]} /etc/hosts line(s) that send names to outside addresses" hosts_fix; fi
else ok "/etc/hosts sends no name to an outside address"; fi

section "systemd-resolved name servers (RESOLVED_DNS_KEEP)"
# A resolved.conf.d drop-in from no package with DNS= or FallbackDNS= servers of its own, or a routing domain (Domains=~.),
# sends every look-up there instead of to the servers the network hands out. Such a line is commented out; the servers
# of RESOLVED_DNS_KEEP (the README's name servers) stay on a line of their own, and with that list set a routing domain
# stays too. systemd-resolved restarts (the files come back when it does not) and resolvectl shows the servers it asks
# now. PERSIST_FIX="no" only reports.
rs_addr() { # 1.2.3.4:53#name, [::1]:53%eth0 -> 1.2.3.4, ::1
  local a=${1%%#*}; a=${a%%%*}
  if [[ $a == \[*\]* ]]; then a=${a#[}; a=${a%%]*}; elif [[ $a =~ ^([0-9.]+):[0-9]+$ ]]; then a=${BASH_REMATCH[1]}; fi
  printf '%s\n' "${a,,}"
}
rs_kept() { local k a; a=$(rs_addr "$1"); for k in "${RESOLVED_DNS_KEEP[@]}"; do [[ $(rs_addr "$k") == "$a" ]] && return 0; done; return 1; }
# rs_stream FILE PLAN: PLAN holds "LINE<tab>NEW" a line: that line is commented out, NEW (when there is one) goes after it
rs_stream() {
  awk -v plan="$2" 'BEGIN { n = split(plan, p, "\n"); for (i = 1; i <= n; i++) { t = index(p[i], "\t"); if (t) { k = substr(p[i], 1, t - 1); P[k] = substr(p[i], t + 1); H[k] = 1 } } }
    (NR in H) { print "# disabled by cp scripts (the network'"'"'s name servers): " $0; if (P[NR] != "") print P[NR]; next } { print }' "$1"
}
rs_files=(); rs_plans=()
for f in /etc/systemd/resolved.conf.d/*.conf /usr/local/lib/systemd/resolved.conf.d/*.conf /usr/lib/systemd/resolved.conf.d/*.conf; do
  [[ -f $f ]] || continue; is_pkg_file "$f" && continue; is_protected_path "$f" && continue
  plan=""; why=""; kept=0
  while IFS=$'\t' read -r a l; do
    k=${l%%=*}; k=${k//[[:space:]]/}; v=${l#*=}; read -ra w <<<"$v"
    case $k in
      DNS|FallbackDNS) (( ${#w[@]} )) || continue
        x=""; y=""; for s in "${w[@]}"; do if rs_kept "$s"; then y+=" $s"; else x+=" $s"; fi; done
        [[ -n $y ]] && kept=1
        [[ -n $x ]] && { plan+="${a% *}"$'\t'"${y:+$k=${y# }}"$'\n'; why+=" $k=${x# }"; } ;;
      Domains) [[ " $v" == *[[:space:]]~* ]] && (( ${#RESOLVED_DNS_KEEP[@]} == 0 )) && { plan+="${a% *}"$'\t'$'\n'; why+=" a routing domain (Domains=${v# }) that sends every name there"; } ;;
    esac
  done < <(CP_RE='^[ \t]*(DNS|FallbackDNS|Domains)[ \t]*=' logical_lines "$f")
  if [[ -z $plan ]]; then (( kept )) && info "$f gives the README's name servers (RESOLVED_DNS_KEEP) - it stays"; continue; fi
  report "$f (from no package) makes systemd-resolved ask its own name servers:$why"
  rs_files+=("$f"); rs_plans+=("$plan")
done
if (( ${#rs_files[@]} )); then
  rs_fix() {
    local i d rc=0 was=0; d=$(mktemp -d) || return 1
    systemctl is-active --quiet systemd-resolved 2>/dev/null && was=1
    files_save "$d" "${rs_files[@]}" || { rm -rf "$d"; return 1; }
    for i in "${!rs_files[@]}"; do edit_file_with "${rs_files[i]}" rs_stream "${rs_files[i]}" "${rs_plans[i]}" || rc=1; done
    if (( was )); then
      systemctl restart systemd-resolved 2>/dev/null; sleep 1
      if ! systemctl is-active --quiet systemd-resolved; then
        files_back "$d" "${rs_files[@]}"; systemctl restart systemd-resolved 2>/dev/null
        rm -rf "$d"; echo "systemd-resolved did not come back - the drop-ins are as they were"; return 1
      fi
    fi
    rm -rf "$d"; return $rc
  }
  if [[ ${PERSIST_FIX,,} == no ]]; then report "${#rs_files[@]} resolved.conf.d file(s) left (PERSIST_FIX=no)"
  elif ! is_apply; then would "comment out the name servers and routing domains of ${rs_files[*]} and restart systemd-resolved"
  elif forensics_gate "edit ${rs_files[*]}"; then
    fix "comment out the name servers and routing domains of ${rs_files[*]} (copy in the backup folder), restart systemd-resolved" rs_fix &&
      command -v resolvectl >/dev/null && info "systemd-resolved asks now: $(resolvectl dns 2>/dev/null | tr '\n' ' ')"
  fi
else ok "no resolved.conf.d file from no package sets name servers of its own"; fi
cp_done
