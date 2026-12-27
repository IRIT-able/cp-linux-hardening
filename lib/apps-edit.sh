#!/usr/bin/env bash
# lib/apps-edit.sh - text editors for the settings files of server programs, used by lib/apps.sh. Sourcing has no side
# effects. Each _app_x_SHAPE reads one file and prints to stdout; nothing here writes a file.
#
#   _app_x SHAPE get  FILE KEY              the value in effect, without quotes; exit 1 when the key is not set
#   _app_x SHAPE set  FILE KEY VALUE        the file with KEY set (settings as environment, see below)
#   _app_x SHAPE drop FILE KEY [REGEX]      the file with KEY commented out (json, xml: taken out); only values that match REGEX
#   _app_x SHAPE all  FILE KEY              every active value of KEY as it is written, one a line (yaml, json, xml, php: like get)
#   _app_x SHAPE add  FILE KEY VALUE        one more line "KEY VALUE" behind the last one, unless it is there (not yaml, json, xml, php, sh)
#
# SHAPE: eq (key = value)  sp (key value)  colon (key: value)  sh (VAR="value")  ini ("[section]key", TOML too)  unit (ini
# without comments behind a value: systemd)  eqw (eq without comments behind a value: vsftpd)  eqp (Postfix' main.cf:
# the same, and a line that starts with a blank belongs to the one above)  eqx (Exim: only the part above
# the first "begin")  yaml  json  xml  php;  nest  brace  sect  tag  lua  words: files with blocks, in lib/readme-set.sh
# Exit 3: the file is written in a way this editor does not handle (nothing useful was printed).
# Environment: APP_RULES  one rule a line; a present value that meets one is left alone: ">=12" "<=30" "~regex" "!~regex"
#                         (regex: extended, against the value in lower case, without {n} which Debian's awk lacks)
#              APP_UNSET  "ok": do not add a key that is not set (the program's own default is right)
#              APP_FIRST  1: the program takes the first line of a repeated key, not the last
#              APP_RAW    1: get prints the value with its quotes;  APP_FLAG  1: a key without a value (eq, ini) is written alone
#
# Everything is awk that mawk (Debian, Ubuntu), gawk and FreeBSD's awk all run: no intervals, no gensub, no \s. Values
# go in through ENVIRON, because -v would eat backslashes.

# Shared by every editor. good(v): the value v is what we want, or a rule accepts it.
# shellcheck disable=SC2016
_APP_AWK='
  function ltrim(s) { sub(/^[ \t\r]+/, "", s); return s }
  function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
  function shown(v) { return ENVIRON["APP_RAW"] ? v : bare(v) }
  function bare(v) { if (length(v) > 1 && (v ~ /^".*"$/ || v ~ /^\047.*\047$/)) return substr(v, 2, length(v) - 2); return v }
  function bool(v) { v = tolower(v); if (v ~ /^(yes|true|on)$/) return 1; if (v ~ /^(no|false|off)$/) return 0; return -1 }
  function good(v,   b, w, i, r) {
    b = bare(v); w = bare(VAL); if (b == w) return 1
    if (FORM != "json" && bool(w) >= 0) {
      if (bool(b) == bool(w)) return 1
      if (FORM != "yaml" && b ~ /^[01]$/ && b + 0 == bool(w)) return 1 }
    for (i = 1; i <= NRULE; i++) { r = RULE[i]; if (r == "") continue
      if (r ~ /^>=/) { if (b ~ /^[0-9]/ && b + 0 >= substr(r, 3) + 0) return 1 }
      else if (r ~ /^<=/) { if (b ~ /^[0-9]/ && b + 0 <= substr(r, 3) + 0) return 1 }
      else if (r ~ /^!~/) { if (tolower(b) !~ substr(r, 3)) return 1 }
      else if (r ~ /^~/) { if (tolower(b) ~ substr(r, 2)) return 1 } }
    return 0 }
  function hit(v) { return DROPRE == "" || tolower(bare(v)) ~ DROPRE }
  BEGIN { FORM = ENVIRON["_AF"]; OP = ENVIRON["_AO"]; KEY = ENVIRON["_AK"]; SEC = ENVIRON["_AS"]; VAL = ENVIRON["_AV"]; DROPRE = ENVIRON["_AR"]
          NRULE = split(ENVIRON["APP_RULES"], RULE, "\n"); UNSET = ENVIRON["APP_UNSET"]; FIRST = ENVIRON["APP_FIRST"] + 0
          OFF = "# disabled by cp scripts: " }
  { L[++n] = $0 }
'

_app_x() { # shape get|set|drop file key [value|regex]
  local shape=$1 op=$2 f=$3 k=$4 v=${5:-} sec="" re="" nocmt=0
  [[ $op == drop ]] && { re=$v; v=""; }
  case $shape in unit) shape=ini; nocmt=1 ;; eqw) shape=eq; nocmt=1 ;; eqp) shape=eq; nocmt=2 ;; eqx) shape=eq; nocmt=3 ;; esac
  if [[ $shape == ini && $k =~ ^\[(.*)\]([^]]*)$ ]]; then sec=${BASH_REMATCH[1]}; k=${BASH_REMATCH[2]}; fi
  case $shape in
    eq|sp|colon|ini|sh) _AN=$nocmt _AF=$shape _AO=$op _AK=$k _AS=$sec _AV=$v _AR=$re LC_ALL=C _app_awk_kv "$f" ;;
    nest|brace|sect|tag|lua|words) _AF=${shape/words/sp} _AO=$op _AK=$k _AS="" _AV=$v _AR=$re LC_ALL=C _app_awk_tree "$f" ;;
    incl) _AO=$op _AK=$k _AR=$re LC_ALL=C _app_awk_incl "$f" ;;
    yaml|json|xml|php)  [[ $op == all ]] && { op=get; local -x APP_RAW=1; }
                        [[ $op == add ]] && return 3
                        _AF=$shape _AO=$op _AK=$k _AS="" _AV=$v _AR=$re LC_ALL=C "_app_awk_$shape" "$f" ;;
    *) echo "no editor for the shape '$shape'" >&2; return 3 ;;
  esac
}

# _app_awk_incl FILE: an include line read line by line (".include FILE", "include FILE;", "includedir DIR", ".include(try=true) FILE"),
# for the files whose own shape does not see it: in UCL and ircd-hybrid files it is no key, and a line without ";" runs into the next
# one there. get/all: the file it names; drop: the file without those lines (_AR: only those whose name fits). Comment lines stay.
_app_awk_incl() {
  awk '
    function nm(r,   k, rest) {
      k = ENVIRON["_AK"]; sub(/^[ \t]+/, "", r)
      if (r ~ /^(#|;|\/\/)/ || index(r, k) != 1) return "\001"
      rest = substr(r, length(k) + 1)
      if (rest ~ /^\(/) sub(/^\([^)]*\)/, "", rest); else if (rest !~ /^([ \t]|$)/) return "\001"
      sub(/^[ \t]+/, "", rest); sub(/[ \t]*;?[ \t]*$/, "", rest)
      if (rest ~ /^".*"$/ || rest ~ /^\047.*\047$/) rest = substr(rest, 2, length(rest) - 2)
      return rest
    }
    { v = nm($0); hit = (v != "\001") }
    ENVIRON["_AO"] == "drop" { if (hit && (ENVIRON["_AR"] == "" || tolower(v) ~ ENVIRON["_AR"])) { n++; next } print; next }
    hit { n++; print v; if (ENVIRON["_AO"] == "get") exit }
    END { exit (n ? 0 : 1) }
  ' "$1"
}

# ---------- key = value, key value, key: value, ini and TOML sections, shell variables ----------
# A long value counts as one line: a trailing backslash, a TOML array over several lines, indented lines under an ini key,
# a quoted shell string over several lines. When the value in effect is wrong its line is rewritten in place (indentation,
# quotes and the comment behind it stay) and other active lines of the key with a wrong value are commented out. A missing key goes behind its
# commented example, or at the end of its section.
_app_awk_kv() {
  # shellcheck disable=SC2016
  awk "$_APP_AWK"'
    # cut(r): VV = the value in r, VT = what follows it (blanks, a comment).
    function cut(r,   q, i, c, len, re) {
      len = length(r); q = substr(r, 1, 1)
      if (ENVIRON["_AN"] + 0) { VV = r; sub(/[ \t\r]+$/, "", VV); VT = substr(r, length(VV) + 1); return }
      if (q == "\"" || q == "\047") {
        for (i = 2; i <= len; i++) { c = substr(r, i, 1); if (c == "\\" && q == "\"") { i++; continue } if (c == q) break }
        if (i <= len && substr(r, i + 1) ~ /^[ \t\r]*$|^[ \t]+[#;]/) { VV = substr(r, 1, i); VT = substr(r, i + 1); return } }
      if (r ~ /^#[ \t]/ || r == "#") { VV = ""; VT = " " r; return }
      VT = ""; if (match(r, FORM == "ini" ? "[ \t]+[#;]" : "[ \t]+#")) { VT = substr(r, RSTART); r = substr(r, 1, RSTART - 1) }
      if (match(r, /[ \t\r]+$/)) { VT = substr(r, RSTART) VT; r = substr(r, 1, RSTART - 1) }
      VV = r }
    # part(t): KK = the key of the trimmed line t, KP = the length of key and separator, KR = the rest.
    function part(t,   p) {
      if (FORM == "sp") { p = match(t, /[ \t]/); if (!p) { KK = trim(t); KP = length(t); KR = ""; NOSEP = 1; return } KK = substr(t, 1, p - 1) }
      else { p = index(t, FORM == "colon" ? ":" : "="); if (!p) { KK = trim(t); KP = length(t); KR = ""; NOSEP = 1; return } KK = trim(substr(t, 1, p - 1)) }
      NOSEP = 0; KR = substr(t, p + 1); KP = p; while (KR ~ /^[ \t]/) { KR = substr(KR, 2); KP++ }
      if (FORM == "sh") sub(/^export[ \t]+/, "", KK); else KK = bare(KK) }
    function same(k) { return FORM == "sh" ? k == KEY : tolower(k) == tolower(KEY) }
    # inside(i): line i is empty or a comment, and the value above goes on behind it
    function inside(i) { if (ltrim(L[i]) !~ /^(#|$)/) return 0; for (i++; i <= n; i++) if (ltrim(L[i]) !~ /^(#|$)/) return L[i] ~ /^[ \t]/; return 0 }
    function closed(r, q,   i, c) { for (i = 2; i <= length(r); i++) { c = substr(r, i, 1); if (c == "\\" && q == "\"") { i++; continue } if (c == q) return 1 } return 0 }
    END {
      insec = (FORM != "ini" || SEC == ""); seen = insec; end = 0; ex = 0; open = 0; m = 0; ind = ""; sep = ""; firsthdr = 0
      # Kerberos profiles: "name = {" ... "}" blocks in a section; "[realms]EXAMPLE.ORG/max_life" names the block
      BLK = ""; dep = 0; curb = 0; nblk = 0; end0 = 0; anyb = 0
      if (FORM == "ini" && SEC != "" && (p0 = index(KEY, "/"))) { b0 = substr(KEY, 1, p0 - 1); s0 = 0; d0 = 0
        for (i = 1; i <= n; i++) { t = ltrim(L[i])
          if (t ~ /^\[/ && !d0) { c0 = t; sub(/^\[/, "", c0); sub(/\].*$/, "", c0); s0 = (tolower(trim(c0)) == tolower(SEC)); continue }
          if (t ~ /=[ \t]*[{][ \t\r]*$/) { d0++; if (d0 == 1 && s0) { anyb = 1; c0 = t; sub(/[ \t]*=.*$/, "", c0); if (tolower(bare(trim(c0))) == tolower(b0)) BLK = b0 } continue }
          if (t ~ /^[}]/ && d0) d0-- }
        if (BLK != "") KEY = substr(KEY, p0 + 1); else if (anyb) exit 5 }
      for (i = 1; i <= n; i++) {
        line = L[i]; t = ltrim(line)
        if (open) {   # a line that belongs to the value above it
          if (how == "b") { RAW[open] = RAW[open] " " t; OWN[i] = open; if (insec) end = i; if (t !~ /\\[ \t\r]*$/) open = 0; else sub(/[ \t]*\\[ \t\r]*$/, "", RAW[open]); continue }
          if (how == "a") { RAW[open] = RAW[open] " " trim(t); OWN[i] = open; if (insec) end = i; if (t ~ /\]/) open = 0; continue }
          if (how == "q") { RAW[open] = RAW[open] " " trim(t); OWN[i] = open; if (insec) end = i; if (index(t, qq)) open = 0; continue }
          if (how == "w") { if (inside(i)) continue; if (t != "" && t !~ /^#/ && line ~ /^[ \t]/) { RAW[open] = trim(RAW[open] " " trim(t)); OWN[i] = open; end = i; continue } }
          if (how == "p" && line ~ /^[ \t]+[^ \t\r#;\[}]/ && !index(t, "=")) { RAW[open] = trim(RAW[open] " " trim(t)); OWN[i] = open; if (insec) end = i; continue }
          open = 0 }
        if (t == "") continue
        if (t ~ /^(#|;|\/\/)/) {
          if (insec) { c = t; sub(/^[#;\/]+[ \t]*/, "", c); part(c); if (!NOSEP && same(KK)) ex = i
                       if (sep == "" && c ~ /^[A-Za-z0-9_.-]+ = /) csep = " = " }
          continue }
        if (FORM == "ini" && t ~ /^\[/) {
          name = trim(t); sub(/^\[/, "", name); sub(/\][ \t]*([#;].*)?$/, "", name); name = trim(name)
          if (!firsthdr) firsthdr = i
          insec = (tolower(name) == tolower(SEC)); if (insec) { seen = 1; end = i; hdr = i }
          dep = 0; curb = 0; continue }
        if (FORM == "ini" && t ~ /=[ \t]*[{][ \t\r]*$/) { dep++
          if (dep == 1) { curb = 0; if (insec) { curb = ++nblk; c0 = t; sub(/[ \t]*=.*$/, "", c0); BN[nblk] = bare(trim(c0)); BL[nblk] = i
            BI[nblk] = line; sub(/[^ \t].*$/, "", BI[nblk]); BI[nblk] = BI[nblk] (line ~ /^\t/ ? "\t" : "    ") } }
          continue }
        if (FORM == "ini" && dep && t ~ /^[}]/) { dep--; continue }
        if (ENVIRON["_AN"] == 3 && t ~ /^begin[ \t]/) insec = 0
        part(t)
        if (ENVIRON["_AN"] == 2) { how = "w"; open = i }
        else if (KR ~ /\\[ \t\r]*$/) { how = "b"; open = i; sub(/[ \t]*\\[ \t\r]*$/, "", KR) }
        else if (FORM != "sp" && KR ~ /^\[/ && KR !~ /\]/) { how = "a"; open = i }
        else if (FORM == "sh" && KR ~ /^["\047]/ && !closed(KR, substr(KR, 1, 1))) { how = "q"; qq = substr(KR, 1, 1); open = i }
        else if (FORM == "ini") { how = "p"; open = i }
        RAW[i] = KR; if (sep == "" && t ~ /^[^=]*[^ \t=]([ \t]*)=/) sep = (t ~ /^[^=]*[ \t]=/) ? " = " : "="
        if (!insec) continue
        if (FORM == "ini" && dep) { if (dep == 1 && curb) { BL[curb] = i; BI[curb] = line; sub(/[^ \t].*$/, "", BI[curb]) } MB[i] = curb }
        if (FORM == "ini" && BLK != "" && !(dep == 1 && curb && tolower(BN[curb]) == tolower(BLK))) continue
        if (FORM == "ini" && !dep) { end0 = i; ind0 = line; sub(/[^ \t].*$/, "", ind0) }
        end = i; ind = line; sub(/[^ \t].*$/, "", ind)
        if (same(KK)) { A[++m] = i; PFX[i] = substr(line, 1, length(line) - length(t) + KP); if (NOSEP) BARE[i] = 1 } }
      tb = 0
      if (FORM == "ini" && nblk) {   # a key in two blocks, or a new one with several blocks and nothing beside them: which is meant is not guessed
        if (BLK != "") { for (j = 1; j <= nblk; j++) if (tolower(BN[j]) == tolower(BLK)) tb = j }
        else { nb = 0; for (j = 1; j <= m; j++) { b0 = MB[A[j]] + 0; if (!(b0 in SB)) { SB[b0] = 1; nb++ } }
               if (nb > 1 && OP != "all") exit 4
               if (!m) { if (end0) { end = end0; ind = ind0 } else if (nblk > 1) exit 4; else tb = 1 } } }
      eff = FIRST ? A[1] : A[m]
      if (OP == "get") { if (!m) exit 1; cut(RAW[eff]); print shown(VV); exit 0 }
      if (OP == "all") { if (!m) exit 1; for (j = 1; j <= m; j++) { cut(RAW[A[j]]); print VV } exit 0 }
      if (OP == "add" && m) {
        for (j = 1; j <= m; j++) { cut(RAW[A[j]]); if (good(VV)) UNSET = "ok" }
        if (UNSET != "ok") { i = A[m]; q = PFX[i]; while (i < n && OWN[i + 1] == A[m]) i++; AFTER[i] = q VAL ((L[1] ~ /\r$/) ? "\r" : ""); UNSET = "ok" }
        m = 0 }
      if (OP == "drop") { for (j = 1; j <= m; j++) { cut(RAW[A[j]]); if (hit(VV)) CUTL[A[j]] = 1 } }
      else if (m) {
        for (j = 1; j <= m; j++) { i = A[j]; cut(RAW[i]); if (good(VV)) continue
          if (i != eff) { CUTL[i] = 1; continue }
          q = substr(VV, 1, 1); v = VAL; if (bare(VV) != VV && bare(VAL) == VAL) v = q VAL q
          else if (FORM == "sh" && bare(VAL) == VAL && VAL !~ /^[A-Za-z0-9_.\/:,@%+-]*$/) v = "\"" VAL "\""
          if (BARE[i]) { sub(/[ \t\r]+$/, "", PFX[i]); PFX[i] = PFX[i] (FORM == "sp" ? " " : FORM == "colon" ? ": " : (sep == "" ? "=" : sep)) }
          else if (trim(L[i]) == trim(PFX[i]) && PFX[i] ~ /[ \t]=$|:$/) PFX[i] = PFX[i] " "
          NEW[i] = PFX[i] v VT } }
      else if (UNSET != "ok") {
        if (sep == "") sep = (csep != "") ? csep : "="
        if (FORM == "sp") sep = " "; else if (FORM == "colon") sep = ": "; else if (FORM == "sh") sep = "="
        v = VAL; if (FORM == "sh" && bare(VAL) == VAL) v = "\"" VAL "\""
        cr = (L[1] ~ /\r$/) ? "\r" : ""
        if (tb) ind = BI[tb]
        add = (FORM == "sh" ? "" : ind) KEY (ENVIRON["APP_FLAG"] ? "" : sep v) cr
        if (tb) AFTER[BL[tb]] = add
        else if (!seen) { atend = "[" SEC "]" cr "\n" add; if (n && trim(L[n]) != "") atend = cr "\n" atend }
        else if (ex) AFTER[ex] = add
        else if (end) { AFTER[end] = add }
        else if (FORM == "ini" && firsthdr) BEFORE1 = add
        else atend = add }
      if (BEFORE1 != "") { for (i = 1; i <= n; i++) if (i == firsthdr) print BEFORE1 "\n" L[i]; else print L[i]; exit 0 }
      for (i = 1; i <= n; i++) {
        if (CUTL[i] || (OWN[i] && (CUTL[OWN[i]] || NEW[OWN[i]] != ""))) print OFF L[i]
        else if (NEW[i] != "") print NEW[i]
        else print L[i]
        if (AFTER[i] != "") print AFTER[i] }
      if (atend != "") print atend }' "$1"
}

# ---------- YAML: a scalar by its path ----------
# Path: keys joined with "/", list items by number from 0 or "*" for each of them: "http/tls/enabled", "listeners/*/tls".
# Only the first document of the file. A key that is not there is added under the deepest part of the path that is (never
# with "*"); a list or map in the way of a new value is commented out. {inline: maps} are only replaced whole (exit 3 when the
# key is inside one with a value that must change).
_app_awk_yaml() {
  # shellcheck disable=SC2016
  awk "$_APP_AWK"'
    function spaces(k,   s) { s = ""; while (k-- > 0) s = s " "; return s }
    # ycut(r): VV value, VT blanks and comment behind it
    function ycut(r,   q, i, c, len) {
      len = length(r); q = substr(r, 1, 1)
      if (q == "\"" || q == "\047") {
        for (i = 2; i <= len; i++) { c = substr(r, i, 1); if (c == "\\" && q == "\"") { i++; continue }
          if (c == q) { if (q == "\047" && substr(r, i + 1, 1) == q) { i++; continue } break } }
        VV = substr(r, 1, i); VT = substr(r, i + 1); return }
      if (r ~ /^#/) { VV = ""; VT = " " r; return }
      VT = ""; if (match(r, /[ \t]+#/)) { VT = substr(r, RSTART); r = substr(r, 1, RSTART - 1) }
      if (match(r, /[ \t\r]+$/)) { VT = substr(r, RSTART) VT; r = substr(r, 1, RSTART - 1) }
      VV = r }
    # ykey(t): when t starts with "key:", YK = the key, YL = length up to and with the colon
    function ykey(t,   q, i) {
      q = substr(t, 1, 1)
      if (q == "\"" || q == "\047") { i = index(substr(t, 2), q); if (!i) return 0; YK = substr(t, 2, i - 1); t = substr(t, i + 2); if (t !~ /^[ \t]*:([ \t\r]|$)/) return 0; YL = i + 1 + index(t, ":"); return 1 }
      if (q == "{" || q == "[" || q == "#" || q == "|" || q == ">") return 0
      if (!match(t, /:([ \t\r]|$)/)) return 0
      YL = RSTART; YK = trim(substr(t, 1, RSTART - 1)); if (YK ~ /[ \t]#/) return 0; return 1 }
    function balance(s,   a, b) { a = gsub(/[\[{]/, "", s); b = gsub(/[\]}]/, "", s); return a - b }
    function node(path, i, col, vcol, val, tail) { if (!(path in PL)) ORDER[++np] = path; PL[path] = i; PCOL[path] = col; PVC[path] = vcol; PV[path] = val; PT[path] = tail; PE[path] = i }
    function reach(i,   k) { for (k = 1; k <= sp; k++) if (SPATH[k] != "") PE[SPATH[k]] = i; last = i }
    function parent(p) { if (!match(p, /\/[^\/]*$/)) return ""; return substr(p, 1, RSTART - 1) }
    function matches(p, pat,   a, b, x, y, k) { x = split(p, a, "/"); y = split(pat, b, "/"); if (x != y) return 0
      for (k = 1; k <= x; k++) if (b[k] != "*" && a[k] != b[k]) return 0; return 1 }
    function isset(p) { return PV[p] != "" || KIDS[p] }
    # inline(path): the value of its last key inside a {map} or [list of maps] of the part that is there: 0 none, 1 IV = the value
    function inline(p,   k, t, i, leaf) {
      leaf = p; sub(/^.*\//, "", leaf); if (leaf == "" || leaf == "*") return 0
      while (p != "" && !(p in PL)) p = parent(p)
      if (p == "" || PV[p] !~ /^[\[{]/) return 0
      t = PV[p]; for (i = PL[p] + 1; i <= PE[p]; i++) t = t " " trim(L[i])
      if (!match(t, "(^|[{,\\[ \t])[\"\047]?" leaf "[\"\047]?[ \t]*:([ \t]|$)")) return 0
      IV = substr(t, RSTART + RLENGTH); sub(/^[ \t]+/, "", IV); if (IV !~ /^[\[{]/) sub(/[ \t]*[,}].*$/, "", IV); return 1 }
    function anyhit(p,   j) { if (DROPRE == "" || !LIST[p]) return 1; for (j = 0; j < CNT[p]; j++) if (KIDS[p "/" j] || hit(PV[p "/" j])) return 1; return 0 }   # a list: one of its items
    function put(p,   i, k) {   # new value for the node p
      if (PV[p] != "" && good(PV[p]) && !KIDS[p]) return
      i = PL[p]; NEW[i] = substr(L[i], 1, PVC[p]) VAL PT[p]
      if (PVC[p] > 0 && substr(L[i], PVC[p], 1) !~ /[ \t]/) NEW[i] = substr(L[i], 1, PVC[p]) " " VAL PT[p]
      for (k = i + 1; k <= PE[p]; k++) CUTL[k] = 1 }
    END {
      sp = 0; np = 0; blk = -1; bal = 0; last = 0; started = 0; stop = n + 1; step = 0; top = 0; topseen = 0
      for (i = 1; i <= n; i++) {
        line = L[i]; sub(/\r$/, "", line); t = ltrim(line); col = length(line) - length(t)
        if (bal > 0) { bal += balance(line); reach(i); continue }
        if (blk >= 0) { if (t == "" || col > blk) { if (t != "") reach(i); continue } blk = -1 }
        if (t == "" || t ~ /^#/ || t ~ /^%/) continue
        if (line ~ /^(---|\.\.\.)([ \t]|$)/) { if (started || line ~ /^\.\.\./) { stop = i; break } if (line ~ /^---[ \t]*(#.*)?$/) continue }
        started = 1
        if (!topseen) { top = col; topseen = 1 }
        pend = 0
        while (t ~ /^-([ \t]|$)/) {
          while (sp && (SIND[sp] > col || (SIND[sp] == col && SITEM[sp]))) sp--
          par = sp ? SPATH[sp] : ""; KIDS[par]++; LIST[par] = 1
          path = (par == "" ? "" : par "/") (CNT[par] + 0); CNT[par]++
          r = substr(t, 2); k = length(r); r = ltrim(r); w = 1 + k - length(r)
          ycut(r); node(path, i, col, col + w, VV, VT)
          sp++; SIND[sp] = col; SPATH[sp] = path; SITEM[sp] = 1; reach(i)
          t = r; col += w; pend = 1 }
        if (t == "" || t ~ /^#/) continue
        if (!ykey(t)) { reach(i); if (!pend && sp) { MORE[SPATH[sp]] = 1 } bal = balance(t); if (bal < 0) bal = 0
          if (t ~ /^[|>][0-9+-]*[ \t]*(#.*)?$/ && sp) blk = SIND[sp]; continue }
        while (sp && SIND[sp] >= col) sp--
        par = sp ? SPATH[sp] : ""; if (pend) PV[par] = ""
        KIDS[par]++; if (par != "" && !(par in KCOL)) { KCOL[par] = col; if (!step && !SITEM[sp] && col > SIND[sp]) step = col - SIND[sp] }
        r = substr(t, YL + 1); k = length(r); r = ltrim(r); path = (par == "" ? "" : par "/") YK
        ycut(r); node(path, i, col, col + YL + k - length(r), VV, VT); if (pend) FIRSTK[path] = 1
        sp++; SIND[sp] = col; SPATH[sp] = path; SITEM[sp] = 0; reach(i)
        if (VV ~ /^[|>][0-9+-]*$/) { blk = col; BLOCK[path] = 1 }
        else if (VV ~ /^[\[{]/) { bal = balance(VV); if (bal < 0) bal = 0; if (bal) KIDS[path]++ }
        else if (VV ~ /^&/) BLOCK[path] = 1 }
      if (!step) step = 2
      if (OP == "get") {
        for (j = 1; j <= np; j++) if (matches(ORDER[j], KEY)) p = ORDER[j]
        if (p == "") exit 1
        if (LIST[p]) { out = ""; for (j = 0; j < CNT[p]; j++) out = out (j ? " " : "") bare(PV[p "/" j]); print out } else print shown(PV[p]); exit 0 }
      if (OP == "drop") {
        for (j = 1; j <= np; j++) { p = ORDER[j]; if (!matches(p, KEY) || !(KIDS[p] ? anyhit(p) : hit(PV[p]))) continue; found = 1
          if (FIRSTK[p]) exit 3
          for (k = PL[p]; k <= PE[p]; k++) if (trim(L[k]) !~ /^#/) CUTL[k] = 1 }
        if (!found && inline(KEY) && hit(IV)) exit 3 }
      else {
        found = 0
        for (j = 1; j <= np; j++) if (matches(ORDER[j], KEY)) { found = 1; if (BLOCK[ORDER[j]] && PV[ORDER[j]] ~ /^&/) exit 3; put(ORDER[j]) }
        if (!found && inline(KEY)) { if (good(IV)) found = 1; else exit 3 }
        if (!found && UNSET != "ok" && KEY !~ /(^|\/)\*(\/|$)/) {
          p = KEY; rest = ""
          while (p != "" && !(p in PL)) { k = parent(p); rest = substr(p, k == "" ? 1 : length(k) + 2) (rest == "" ? "" : "/" rest); p = k }
          if (p != "") { v = PV[p]; if (LIST[p] || BLOCK[p] || (v != "" && v !~ /^(\{[ \t]*\}|~|null)$/)) exit 3
            k = parent(p); if (k in KCOL && !LIST[k] && k != "" && PCOL[p] > PCOL[k]) step = PCOL[p] - PCOL[k]
            col = (p in KCOL) ? KCOL[p] : PCOL[p] + step; at = LIST[k] ? PE[p] : PL[p]
            if (v != "") { r = substr(L[at], 1, PVC[p]); sub(/[ \t]+$/, "", r); NEW[at] = r PT[p] } }
          else { if (LIST[""]) exit 3; col = top; at = last }
          k = split(rest, a, "/"); s = ""
          for (j = 1; j <= k; j++) s = s (j > 1 ? "\n" : "") spaces(col + (j - 1) * step) a[j] ":" (j == k ? " " VAL : "")
          if (at) AFTER[at] = s; else HEAD = s } }
      if (n == 0) { if (HEAD != "") print HEAD; exit 0 }
      for (i = 1; i <= n; i++) {
        if (CUTL[i]) print (trim(L[i]) ~ /^#/ || trim(L[i]) == "") ? L[i] : OFF L[i]
        else if (NEW[i] != "") print NEW[i]
        else print L[i]
        if (AFTER[i] != "") print AFTER[i] }
      if (HEAD != "" && !last) print HEAD }' "$1"
}

# ---------- JSON: a value by its path, other text untouched ----------
# Path: keys joined with "/", list items by number from 0. Reads // # and /* */ comments and trailing commas too (Kea and
# others allow them). VALUE is JSON as written: true, 12, "text", []. A missing key is added at the start of its object.
_app_awk_json() {
  # shellcheck disable=SC2016
  awk "$_APP_AWK"'
    function where(   k, s) { s = ""; for (k = 1; k <= d; k++) s = s (k > 1 ? "/" : "") (T[k] == "o" ? NAME[k] : IDX[k]); return s }
    function val_start(l, c) { p = where(); PS[p] = l SUBSEP c; SEEN[p] = 1; if (d) COUNT[where_up()]++ ; if (T[d] == "o") { KS[p] = NKEY[d] } }
    function where_up(   k, s) { s = ""; for (k = 1; k < d; k++) s = s (k > 1 ? "/" : "") (T[k] == "o" ? NAME[k] : IDX[k]); return s }
    function val_end(l, c) { p = where(); PE[p] = l SUBSEP c; if (d) { PCOM[p] = COMMA[d]; LASTM[d] = p; if (T[d] == "o") wantkey[d] = 1 } }
    function text(p,   a, b, k, s) { split(PS[p], a, SUBSEP); split(PE[p], b, SUBSEP); if (a[1] == b[1]) return substr(L[a[1]], a[2], b[2] - a[2])
      s = substr(L[a[1]], a[2]); for (k = a[1] + 1; k < b[1]; k++) s = s " " trim(L[k]); return s " " trim(substr(L[b[1]], 1, b[2] - 1)) }
    function parent(p) { if (!match(p, /\/[^\/]*$/)) return ""; return substr(p, 1, RSTART - 1) }
    function splice(l1, c1, l2, c2, new,   k) { L[l1] = substr(L[l1], 1, c1 - 1) new substr(L[l2], c2); for (k = l1 + 1; k <= l2; k++) GONE[k] = 1; if (trim(L[l1]) == "" && new == "") GONE[l1] = 1 }
    END {
      d = 0; cmt = 0; bad = 0
      for (l = 1; l <= n; l++) {
        r = L[l]; c = 1
        while (r != "") {
          if (cmt) { k = index(r, "*/"); if (!k) break; r = substr(r, k + 2); c += k + 1; cmt = 0; continue }
          if (match(r, /^[ \t\r]+/)) { r = substr(r, RLENGTH + 1); c += RLENGTH; continue }
          if (r ~ /^(\/\/|#)/) break
          if (r ~ /^\/\*/) { cmt = 1; r = substr(r, 3); c += 2; continue }
          ch = substr(r, 1, 1); len = 1
          if (ch == "\"") { if (!match(r, /^"([^"\\]|\\.)*"/)) { bad = 1; break } len = RLENGTH
            if (T[d] == "o" && wantkey[d]) { NAME[d] = substr(r, 2, len - 2); NKEY[d] = l SUBSEP c; wantkey[d] = 0 }
            else { val_start(l, c); val_end(l, c + len) } }
          else if (ch == "{" || ch == "[") { if (T[d] == "o" && wantkey[d]) { bad = 1; break } val_start(l, c); p = where(); OPENL[p] = l; OPENC[p] = c
            d++; T[d] = (ch == "{") ? "o" : "a"; wantkey[d] = 1; IDX[d] = 0; COMMA[d] = ""; LASTM[d] = ""; NAME[d] = ""; KIND[p] = T[d] }
          else if (ch == "}" || ch == "]") { if (!d || (ch == "}") != (T[d] == "o")) { bad = 1; break } T[d] = ""; d--; val_end(l, c + 1) }
          else if (ch == ",") { if (!d) { bad = 1; break } NEXTC[LASTM[d]] = l SUBSEP c; COMMA[d] = l SUBSEP c; IDX[d]++; wantkey[d] = 1 }
          else if (ch == ":") { }
          else { if (!match(r, /^[^ \t\r,:{}\[\]"\/#]+/)) { bad = 1; break } len = RLENGTH; if (T[d] == "o" && wantkey[d]) { bad = 1; break } val_start(l, c); val_end(l, c + len) }
          r = substr(r, len + 1); c += len }
        if (bad) exit 3 }
      if (d || KIND[""] == "") exit 3
      if (OP == "get") { if (!(KEY in SEEN)) exit 1; print shown(text(KEY)); exit 0 }
      if (OP == "drop") { if ((KEY in SEEN) && hit(text(KEY))) { split(PE[KEY], b, SUBSEP)
          if (KEY in NEXTC) { split(KS[KEY] != "" ? KS[KEY] : PS[KEY], a, SUBSEP); split(NEXTC[KEY], b, SUBSEP); k = b[2] + 1; if (substr(L[b[1]], k, 1) == " ") k++; splice(a[1], a[2], b[1], k, "") }
          else { split(KS[KEY] != "" ? KS[KEY] : PS[KEY], a, SUBSEP); splice(a[1], a[2], b[1], b[2], "")
            if (PCOM[KEY] != "") { split(PCOM[KEY], a, SUBSEP); splice(a[1], a[2], a[1], a[2] + 1, "") } } } }
      else if (KEY in SEEN) { if (!good(text(KEY))) { split(PS[KEY], a, SUBSEP); split(PE[KEY], b, SUBSEP); splice(a[1], a[2], b[1], b[2], VAL) } }
      else if (UNSET != "ok") {
        p = KEY; v = VAL
        while (1) { q = parent(p); name = substr(p, q == "" ? 1 : length(q) + 2); if (q == "" || (q in SEEN)) break; v = "{ \"" name "\": " v " }"; p = q }
        if (KIND[q] != "o") exit 3
        l = OPENL[q]; c = OPENC[q]; add = "\"" name "\": " v; r = substr(L[l], c + 1)
        if (!COUNT[q]) { k = L[l]; sub(/[^ \t].*$/, "", k); if (r ~ /^[ \t\r]*}/) L[l] = substr(L[l], 1, c) " " add " " ltrim(r); else L[l] = substr(L[l], 1, c) "\n" k "  " add r }
        else if (trim(r) != "" && r !~ /^[ \t]*(\/\/|#|\/\*)/) L[l] = substr(L[l], 1, c) " " add "," (r ~ /^[ \t]/ ? "" : " ") r
        else { k = ""; for (i = l + 1; i <= n; i++) if (trim(L[i]) != "") { k = L[i]; sub(/[^ \t].*$/, "", k); break } L[l] = L[l] "\n" k add "," } }
      for (l = 1; l <= n; l++) if (!GONE[l]) print L[l] }' "$1"
}

# ---------- XML: the text of an element, or an attribute ----------
# Path: element names joined with "/", from the top: "icecast/limits/clients"; an attribute: "server/port@secure". Every element
# with that path is set. VALUE is written as given (write &amp; for &). A missing element goes at the end of its parent,
# which must exist; drop turns the element into a comment.
_app_awk_xml() {
  # shellcheck disable=SC2016
  awk "$_APP_AWK"'
    function attr(tag, a,   re, s) { if (!match(tag, "[ \t\n\r]" a "[ \t\n\r]*=[ \t\n\r]*(\"[^\"]*\"|\047[^\047]*\047)")) return 0
      AS = RSTART; AL = RLENGTH; s = substr(tag, RSTART, RLENGTH); sub(/^[^=]*=[ \t\n\r]*/, "", s); AV = s; return 1 }
    END {
      S = ""; for (i = 1; i <= n; i++) S = S L[i] "\n"
      AT = ""; EL = KEY; if (match(KEY, /@[^@\/]*$/)) { AT = substr(KEY, RSTART + 1); EL = substr(KEY, 1, RSTART - 1) }
      UP = EL; if (!sub(/\/[^\/]*$/, "", UP)) UP = ""; LEAF = substr(EL, UP == "" ? 1 : length(UP) + 2)
      out = ""; path = ""; found = 0; got = ""; d = 0
      while ((k = index(S, "<")) > 0) {
        txt = substr(S, 1, k - 1); S = substr(S, k)
        if (S ~ /^<!--/) { e = index(S, "-->"); if (!e) exit 3; out = out txt substr(S, 1, e + 2); S = substr(S, e + 3); if (path == EL && HOLD) HASC = 1; continue }
        if (S ~ /^<!\[CDATA\[/) { e = index(S, "]]>"); if (!e) exit 3; out = out txt substr(S, 1, e + 2); S = substr(S, e + 3); continue }
        e = index(S, ">"); if (!e) exit 3
        tag = substr(S, 1, e); S = substr(S, e + 1)
        if (tag ~ /^<[?!]/) { out = out txt tag; continue }
        if (tag ~ /^<\//) {
          if (path == EL && AT == "" && LEAFTXT) {
            if (OP == "get") got = trim(txt); else if (OP == "set" && !good(trim(txt))) txt = VAL }
          if (path == UP && AT == "" && !HAVE[d] && OP == "set" && UNSET != "ok" && EL != UP) {
            i = txt; if (match(i, /[ \t]*$/)) { tailind = substr(i, RSTART); i = substr(i, 1, RSTART - 1) } else tailind = ""
            out = out i tailind "  <" LEAF ">" VAL "</" LEAF ">\n" tailind; txt = ""; found = 1 }
          out = out txt
          if (OP == "drop" && path == EL && AT == "" && LEAFTXT && hit(trim(txt))) { out = substr(out, 1, START - 1) "<!-- disabled by cp scripts: " substr(out, START) tag " -->" }
          else out = out tag
          if (!d) exit 3; LEAFTXT = 0; path = PATHS[d]; d--; continue }
        name = tag; sub(/^</, "", name); sub(/[ \t\n\r\/>].*$/, "", name)
        out = out txt; np = (path == "" ? "" : path "/") name
        if (path == UP && name == LEAF) HAVE[d] = 1
        if (np == EL && AT != "") { found = 1
          if (attr(tag, AT)) { if (OP == "get") got = bare(AV)
            else if (OP == "set" && !good(bare(AV))) tag = substr(tag, 1, AS) AT "=\"" VAL "\"" substr(tag, AS + AL)
            else if (OP == "drop" && hit(bare(AV))) tag = substr(tag, 1, AS - 1) substr(tag, AS + AL)
            GOTA = 1 }
          else if (OP == "set" && UNSET != "ok") { if (tag ~ /\/>$/) tag = substr(tag, 1, length(tag) - 2) " " AT "=\"" VAL "\"/>"; else tag = substr(tag, 1, length(tag) - 1) " " AT "=\"" VAL "\">" } }
        if (tag ~ /\/>$/) {
          if (np == EL && AT == "") { found = 1; if (OP == "get") got = ""; else if (OP == "set" && !good("")) { sub(/[ \t]*\/>$/, ">", tag); tag = tag VAL "</" name ">" } }
          out = out tag; LEAFTXT = 0; continue }
        START = length(out) + 1; out = out tag; d++; PATHS[d] = path; path = np; HAVE[d] = 0; LEAFTXT = 1; if (np == EL) found = 1 }
      if (d) exit 3
      if (OP == "get") { if (!found || (AT != "" && !GOTA)) exit 1; print got; exit 0 }
      if (OP == "set" && !found && UNSET != "ok") exit 3
      printf "%s", out S }' "$1"
}

# ---------- PHP settings files ----------
# KEY is one of:  $wgEnableUploads   $cfg['Servers'][$i]['AllowNoPassword']   define:WP_DEBUG   =>allow_user_to_change_name
# (the last one is an entry of the array the file returns or assigns). VALUE is PHP as written: true, 'text', 12.
# One statement a line. A missing $variable goes to the end of the file, a define behind "<?php" (the first define wins),
# an array entry behind the line that opens the array.
_app_awk_php() {
  # shellcheck disable=SC2016
  awk "$_APP_AWK"'
    function norm(s) { gsub(/"/, "\047", s); gsub(/[ \t]/, "", s); return s }
    function outer(l,   t) { t = ltrim(l); return t !~ /^(\/\/|#|\*|\/\*)/ }
    function pick(l,   t, p, k, r) {   # 1 when l sets KEY: PRE, VV, POST
      t = l
      if (kind == "v") { p = index(t, "="); if (!p || substr(t, p + 1, 1) ~ /[=>]/ || norm(substr(t, 1, p - 1)) != want) return 0; r = substr(t, p + 1); END_ = ";" }
      else if (kind == "d") { if (!match(t, /^[ \t]*define[ \t]*\([ \t]*["\047][^"\047]*["\047][ \t]*,/)) return 0
        k = substr(t, 1, RLENGTH); p = RLENGTH; sub(/^[^"\047]*["\047]/, "", k); sub(/["\047].*$/, "", k); if (k != want) return 0; r = substr(t, p + 1); END_ = ")" }
      else { p = index(t, "=>"); if (!p || bare(trim(substr(t, 1, p - 1))) != want) return 0; r = substr(t, p + 2); p++; END_ = "," }
      match(r, /^[ \t]*/); PRE = substr(l, 1, p + RLENGTH); r = substr(r, RLENGTH + 1)
      p = 0; k = r; depth = 0; q = ""
      for (i2 = 1; i2 <= length(r); i2++) { ch = substr(r, i2, 1)
        if (q != "") { if (ch == "\\") i2++; else if (ch == q) q = ""; continue }
        if (ch == "\"" || ch == "\047") { q = ch; continue }
        if (depth == 0 && ch == END_) { p = i2; break }
        if (ch == "(" || ch == "[") depth++; else if (ch == ")" || ch == "]") depth-- }
      if (!p) { if (kind == "a" && depth == 0) { VV = trim(r); POST = ""; return 1 } LONG = 1; return 0 }
      VV = substr(r, 1, p - 1); POST = substr(r, p); if (match(VV, /[ \t]+$/)) { POST = substr(VV, RSTART) POST; VV = substr(VV, 1, RSTART - 1) }
      return 1 }
    END {
      if (KEY ~ /^define:/) { kind = "d"; want = substr(KEY, 8); FIRST = 1 } else if (KEY ~ /^=>/) { kind = "a"; want = substr(KEY, 3) } else { kind = "v"; want = norm(KEY) }
      m = 0; cm = 0
      for (i = 1; i <= n; i++) { t = L[i]; if (cm) { if (index(t, "*/")) cm = 0; continue }
        if (ltrim(t) ~ /^\/\*/ && !index(t, "*/")) { cm = 1; continue }
        if (!php && t ~ /<\?(php)?/) php = i
        if (!arr && (t ~ /(array[ \t]*\(|\[)[ \t\r]*$/)) arr = i
        if (t ~ /^[ \t]*\?>[ \t\r]*$/) close_ = i
        if (outer(t) && pick(t)) { A[++m] = i; AP[i] = PRE; AVV[i] = VV; AT[i] = POST } }
      eff = FIRST ? A[1] : A[m]
      if (OP == "get") { if (!m) exit 1; print shown(AVV[eff]); exit 0 }
      if (OP == "drop") { for (j = 1; j <= m; j++) if (hit(AVV[A[j]])) L[A[j]] = "// disabled by cp scripts: " L[A[j]] }
      else if (m) { for (j = 1; j <= m; j++) { i = A[j]; if (good(AVV[i])) continue
          if (i == eff) L[i] = AP[i] VAL AT[i]; else L[i] = "// disabled by cp scripts: " L[i] } }
      else if (UNSET != "ok") {
        if (LONG || !php) exit 3
        if (kind == "d") L[php] = L[php] "\ndefine( \047" want "\047, " VAL " );"
        else if (kind == "a") { if (!arr) exit 3; L[arr] = L[arr] "\n  \047" want "\047 => " VAL "," }
        else if (close_) L[close_] = KEY " = " VAL ";\n" L[close_]
        else L[n] = L[n] "\n" KEY " = " VAL ";" }
      for (i = 1; i <= n; i++) print L[i] }' "$1"
}

# app_off_stream FILE REGEX: FILE with every active line that matches REGEX (against the line in lower case) commented out.
app_off_stream() {
  # shellcheck disable=SC2016
  _AR=$2 LC_ALL=C awk '/^[ \t]*(#|;|\/\/)/ { print; next } tolower($0) ~ ENVIRON["_AR"] { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}

# ---------- options on a command line ----------
# _app_words STRING -> APP_W: its words, with quotes and backslashes kept as they are written.
_app_words() {
  local s=$1 i c q="" w="" have=0
  APP_W=()
  for (( i = 0; i < ${#s}; i++ )); do
    c=${s:i:1}
    if [[ $c == \\ && $q != "'" ]]; then w+=$c${s:i+1:1}; i=$((i+1)); have=1; continue; fi
    if [[ -n $q ]]; then w+=$c; [[ $c == "$q" ]] && q=""; continue; fi
    case $c in
      \'|\") q=$c; w+=$c; have=1 ;;
      ' '|$'\t'|$'\n') (( have )) && APP_W+=("$w"); w=""; have=0 ;;
      *) w+=$c; have=1 ;;
    esac
  done
  (( have )) && APP_W+=("$w")
  return 0
}
# _app_args get STRING OPT          value of the last OPT ("" for a bare flag); exit 1 when it is not there
# _app_args set STRING OPT VALUE [front|front=WORD|front0]   STRING with OPT set once, in the style it had; VALUE "-" = a flag
#                                   without a value. A new one goes to the end, or behind the first word, behind WORD, before all
# _app_args drop STRING OPT [value] STRING without OPT; "value": the word behind a bare OPT belongs to it
# OPT may name spellings of one option: "-l|--listen". A new option is written with the last spelling.
_app_args() {
  local op=$1 str=$2 opt=$3 val=${4:-} at=${5:-} i w o hit eqv done=0 found=1 res="" out=() new=() names
  IFS='|' read -ra names <<<"$opt"
  _app_words "$str"
  for (( i = 0; i < ${#APP_W[@]}; i++ )); do
    w=${APP_W[i]}; hit=""; eqv=0
    for o in "${names[@]}"; do
      if [[ $w == "$o" ]]; then hit=$o; elif [[ $w == "$o="* ]]; then hit=$o; eqv=1; fi
    done
    if [[ -z $hit ]]; then out+=("$w"); continue; fi
    found=0
    if (( eqv )); then res=${w#*=}
    elif [[ $op == drop && $val != value ]] || [[ $op == set && $val == - ]] || (( i + 1 >= ${#APP_W[@]} )) || [[ ${APP_W[i+1]} == -* && ${APP_W[i+1]} != -[0-9]* && $op != drop ]]; then res=""   # the next option is no value of this one; -1 is
    else i=$((i+1)); res=${APP_W[i]}; fi
    if [[ $op == set ]] && (( ! done )); then
      done=1
      if [[ $val == - ]]; then out+=("$hit"); elif (( eqv )); then out+=("$hit=$val"); else out+=("$hit" "$val"); fi
    fi
  done
  if [[ $op == get ]]; then [[ $res == \"*\" || $res == \'*\' ]] && res=${res:1:${#res}-2}; printf '%s\n' "$res"; return $found; fi
  if [[ $op == set ]] && (( ! done )); then
    o=${names[${#names[@]}-1]}
    if [[ $val == - ]]; then new=("$o"); elif [[ $o == --* || ${#o} -gt 2 ]]; then new=("$o=$val"); else new=("$o" "$val"); fi
    case $at in
      front0) i=0 ;;
      front*) i=1; if [[ $at == front=* ]]; then for (( i = 0; i < ${#out[@]}; i++ )); do [[ ${out[i]} == "${at#front=}" ]] && break; done; i=$(( i < ${#out[@]} ? i + 1 : 0 )); fi ;;
      *) i=${#out[@]} ;;
    esac
    out=("${out[@]:0:i}" "${new[@]}" "${out[@]:i}")
  fi
  printf '%s\n' "${out[*]}"
}
