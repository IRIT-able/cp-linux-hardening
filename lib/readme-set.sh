#!/usr/bin/env bash
# lib/readme-set.sh - README_SETTINGS: any setting of any program, as the README gives it, on Linux and FreeBSD.
# Sourced by lib/apps.sh; module 110 calls readme_settings_run after apps_run, so that the README has the last word.
# docs/readme-settings.md is the page for the student.
#
#   README_SETTINGS=( "SERVICE | FILE | KEY | VALUE [| SHAPE]" ... )       a "|" inside a field is written "\|"
#
# KEY    "key" set   "- key" remove (with a VALUE: only that one)   "+ key" one more line of a key that may stand several times
#        "mode 640", "mode <=640", "owner root:proxy": without a VALUE, for FILE itself   "closes 110 143": FILE is "-"
# VALUE  "<=40", ">=12": a present value that meets it stays, else the number is written.   "-": a key without a value
# FILE   a path; "/etc/default/x:ARGS" or "rc.conf:x_flags" with an option as KEY; "rc.conf" (a variable); "unit" (systemd)
#
# Two parts: the editor for files with blocks (_app_awk_tree; lib/apps-edit.sh has the others), and the option itself, which
# hands everything to app_commit: config test, backup, one restart, same ports as before, one at a time when refused.

# ---------- files with blocks ----------
# Keys that may stand several times in one place: which line is meant cannot be guessed, so a "set" is refused.
_APP_REPEAT='^(!?include(optional|_dir|dir)?|listen|listen-?address|listen(stream|datagram)|bind|servers?|pool|peer|refclock|loadmodule|acl|http_access|http-(request|response|check)|tcp-(request|response)|use_backend|stats|allow|deny|require|access-control|interface|forward-addr|local-(zone|data)|port|acceptenv|hostkey|(allow|deny)(users|groups)|setenv|header|requestheader|(script)?alias|redirect(match)?|rewrite(rule|cond)|errordocument|error_page|add(type|handler|language|charset|outputfilterbytype)|proxypass(reverse)?|balancermember|serveralias|connectport|upstream|filter|route|push|plugin|remote|restrict|ro(community|user)6?|rw(community|user)6?|com2sec|trap2?sink|view|group|access|extend|exec.*|(socks|or|control|trans|dns|hiddenservice)port|(socks|exit)policy|nameserver|address|cfg_(file|dir)|env|environment(file)?|after|before|wants|requires|conflicts|condition.*|dhcp-(range|option|host)|(no-dhcp|except)-interface|host-record|cname|(mx|srv)-host|log|log_(dest|type)|add_header|proxy_set_header|fastcgi_param|server_name|location|root|index)$'

# _app_awk_tree FILE: the shapes with blocks. Path: block names and the key joined with "/"; a block is named by the first words of
# its line ("frontend www/maxconn", "options/recursion", "Directory \"/var/www\"/Options"), "[2]" behind it is the second one of
# that name; quotes or <...> keep a "/" together.
#   nest   name { key value; }        nginx, BIND, ISC dhcpd, conserver, libconfig ("key = value;")
#   brace  name { key = value }       one setting a line, no semicolon: dovecot, keepalived, FreeRADIUS, logrotate
#   sect   a header line and what follows until the next one: HAProxy, "Match" in sshd_config, "server:" in unbound.conf
#   tag    <Name x> ... </Name>       Apache, ProFTPD, collectd. <IfModule> and its like are looked through
#   lua    key = value, tables        Prosody; what follows VirtualHost "x" or Component "x" is its block
#   sp     key value, without blocks: like the shape of that name, but the key may be several words ("disable monitor")
# Exit 3: cannot be read. 4: the key stands there several times and any of the lines could be meant. 5: there is no such block.
# Operation "all" prints every value, one a line; "add" adds a line or, to a list in braces, an entry.
_app_awk_tree() {
  # shellcheck disable=SC2016
  _AL=$_APP_REPEAT awk "$_APP_AWK"'
    function stop(rc) { exit rc }
    # end of the word that starts at column c of r
    function wend(r, c,   i, len, ch, q) {
      len = length(r); q = ""
      for (i = c; i <= len; i++) { ch = substr(r, i, 1)
        if (q != "") { if (ch == "\\") i++; else if (ch == q) q = ""; continue }
        if ((ch == "\"" || ch == "\047") && i == c) { q = ch; continue }
        if (ch ~ /[ \t\r]/ || (i > c && index(WSTOP, ch))) return i }
      return len + 1 }
    function wsame(a, b, k) { a = bare(a); if (a == b) return 1
      if (k == 1) { if (a ~ /:$/ && (FORM == "nest" || STYLE == "colon")) a = substr(a, 1, length(a) - 1); if (a == b) return 1; return FORM != "lua" && tolower(a) == tolower(b) } return 0 }
    # segment(j, s): the words of one part of the path
    function segment(j, s,   c, e, k, w, h, a) {
      s = trim(s); SEGN[j] = 0
      if (match(s, /\[[0-9]+\]$/)) { SEGN[j] = substr(s, RSTART + 1, RLENGTH - 2) + 0; s = trim(substr(s, 1, RSTART - 1)) }
      if (s ~ /^<.*>$/) s = trim(substr(s, 2, length(s) - 2))
      SEG[j] = s; k = 0; c = 1; h = ""; a = 0
      while (c <= length(s)) { if (substr(s, c, 1) ~ /[ \t]/) { c++; continue }
        if (substr(s, c, 1) == "<" && (e = index(substr(s, c), ">"))) { w = substr(s, c + 1, e - 2); a = 1; h = h " " (w ~ /[ \t]/ ? "\"" w "\"" : w); e += c }
        else { e = wend(s, c); w = substr(s, c, e - c); h = h " " w; w = bare(w) }
        SEGW[j, ++k] = w; c = e }
      if (a) SEG[j] = substr(h, 2)   # <...> only keeps the word together here; a new block is written without it
      SEGC[j] = k }
    function path(s,   i, ch, q, cur, a) {
      nseg = 0; cur = ""; q = ""; a = 0
      if (FORM == "sp") { segment(++nseg, s); return }
      for (i = 1; i <= length(s); i++) { ch = substr(s, i, 1)
        if (q != "") { if (ch == q) q = "" }
        else if (ch == "\"" || ch == "\047") q = ch
        else if (ch == "<" && (cur == "" || cur ~ /[ \t]$/)) a = 1
        else if (ch == ">") a = 0
        else if (ch == "/" && !a) { segment(++nseg, cur); cur = ""; continue }
        cur = cur ch }
      segment(++nseg, cur) }
    # plain(s): a line of a value that goes over several lines, without its comment
    function plain(s) { if (FORM == "lua") sub(/(^|[ \t;,{}])--.*$/, " ", s); else if (FORM == "nest") sub(/(^|[ \t;{}])(#|\/\/).*$/, " ", s); else if (FORM == "brace") sub(/(^|[ \t;{}])#.*$/, " ", s); return s }
    function text(l1, c1, l2, c2,   s, k, x) {
      if (l1 > l2 || (l1 == l2 && c1 >= c2)) return ""
      if (l1 == l2) return trim(substr(L[l1], c1, c2 - c1))
      s = plain(substr(L[l1], c1))
      for (k = l1 + 1; k <= l2; k++) { sub(/[ \t]*\\?[ \t\r]*$/, "", s); x = (k == l2) ? substr(L[k], 1, c2 - 1) : L[k]; s = s " " trim(plain(x)) }
      return trim(s) }
    function canon(s) { gsub(/[ \t]+/, " ", s); gsub(/ ?[{] ?/, "{", s); gsub(/ ?[}] ?/, "}", s); gsub(/ ?; ?/, ";", s); return trim(s) }
    function goodv(v,   keep, r) { keep = VAL; VAL = canon(VAL); r = good(canon(v)); VAL = keep; return r }
    function hitv(v) { return hit(canon(v)) || hit(v) }
    function new_(l, c) { ns++; PA[ns] = ST[d]; SL[ns] = l; SC[ns] = c; KIND[ns] = "l"; return ns }
    function close_(s, l1, c1, l2, c2) { EL[s] = l1; EC[s] = c1; TL[s] = l2; TC[s] = c2 }
    function stat_(s) { if (KIND[s] == "l" && HT[s] !~ /^["\047()]/) { LEAFS++; if (HT[s] ~ /^[^ \t=]+[ \t]*=/) EQ++; else if (HT[s] ~ /^[^ \t:]+[ \t]*:[ \t]/) COL++ } }
    # hmatch(s, j): the header of the block s starts with the words of part j
    function hmatch(s, j,   h, c, e, k) {
      h = HT[s]; c = 1; k = 0
      while (k < SEGC[j]) { while (c <= length(h) && substr(h, c, 1) ~ /[ \t]/) c++
        if (c > length(h)) return 0
        e = wend(h, c); k++; if (!wsame(substr(h, c, e - c), SEGW[j, k], k)) return 0; c = e }
      return nth(s, j) }
    function nth(s, j,   i, k, n1) { if (!SEGN[j]) return 1; n1 = SEGN[j]; SEGN[j] = 0; k = 0
      for (i = 1; i <= s; i++) if (KIND[i] == "b" && PA[i] == PA[s] && hmatch(i, j)) k++
      SEGN[j] = n1; return k == n1 }
    # keyat(s): the statement s starts with the words of the last part; KL, KC = the place behind them
    function keyat(s,   l, c, k, e, ll, cc) {
      ll = EL[s]; cc = EC[s]; l = SL[s]; c = SC[s]
      for (k = 1; k <= SEGC[nseg]; k++) {
        while (l < ll && substr(L[l], c) ~ /^[ \t\r\\]*$/) { l++; c = 1 }
        while (substr(L[l], c, 1) ~ /[ \t]/) c++
        if (l > ll || (l == ll && c >= cc)) return 0
        e = wend(L[l], c); if (l == ll && e > cc) e = cc
        if (!wsame(substr(L[l], c, e - c), SEGW[nseg, k], k)) return 0; c = e }
      KL = l; KC = c; return 1 }
    function valat(s,   r, c, l) {   # VL, VC = where the value starts; behind keyat
      l = KL; c = KC; ASG = 0
      while (1) {
        r = (l == EL[s]) ? substr(L[l], 1, EC[s] - 1) : L[l]; r = substr(r, c)
        if (r ~ /^[ \t\r]*\\?[ \t\r]*$/) { if (l >= EL[s]) { VL = EL[s]; VC = EC[s]; return } l++; c = 1; continue }
        while (substr(r, 1, 1) ~ /[ \t]/) { r = substr(r, 2); c++ }
        if (!ASG && ((r ~ /^=/ && (r ~ /^=([ \t]|$)/ || (l == KL && c == KC))) || (FORM == "nest" && r ~ /^:([ \t]|$)/)) && FORM != "sp" && (FORM != "tag" || TEQ) && STYLE != "hap") { ASG = 1; c++; continue }
        VL = l; VC = c; return } }
    # several(p): this key stands in the block p more than once, with more than one word: such lines (errorfile 400 x, LogFormat "..." y,
    # refresh_pattern ...) mostly belong side by side, and one of them must not take the place of all others
    function several(p,   j) { if (CNT[p] < 2 || SEGC[nseg] > 1 || (FORM !~ /^(sp|tag)$/ && STYLE != "hap") || word ~ /^(options|indexoptions|allowoverride|(ssl|tls)(protocol|ciphersuite)|ssl-default-.*|server(ident|name|admin)|user|group|timeout.*|max.*|loglevel)$/) return 0
      for (j = 1; j <= m; j++) if (PA[M[j]] == p && wend(V[M[j]], 1) <= length(V[M[j]])) return 1; return 0 }
    # hid(p): the block p is looked through by a path that does not name it: <IfModule> and its like, and in Lua a VirtualHost or
    # Component line (a key under it, indented or not, is found like one of the global part)
    function hid(p) { return SEE[p] || (FORM == "lua" && VIRT[p]) }
    function under(p, j) {   # p is the block parts 1 to j name
      if (j == 0) { while (p && hid(p)) p = PA[p]; return p == 0 }
      if (!p) return 0
      if (hmatch(p, j) && under(PA[p], j - 1)) return 1
      return SEE[p] ? under(PA[p], j) : 0 }
    function islist(s) { return KIND[s] == "b" && !VIRT[s] && FORM != "tag" }
    function value(s) { if (KIND[s] == "b" && !islist(s)) return "(a block)"; keyat(s); valat(s); return text(VL, VC, EL[s], EC[s]) }
    function splice(l1, c1, l2, c2, new,   k) { L[l1] = substr(L[l1], 1, c1 - 1) new substr(L[l2], c2); for (k = l1 + 1; k <= l2; k++) GONE[k] = 1 }
    function dress(old, v,   q) {
      q = substr(old, 1, 1)
      if (length(old) > 1 && (q == "\"" || q == "\047") && substr(old, length(old)) == q && !index(substr(old, 2, length(old) - 2), q)) { if (bare(v) == v && v !~ /^[{]/) return q v q; return v }
      if (FORM == "lua" && bare(v) == v && v !~ /^(-?[0-9][0-9.]*|true|false|nil|[{].*)$/) { if (bool(v) >= 0) return bool(v) ? "true" : "false"; return "\"" v "\"" }
      return v }
    function indent(l,   s) { s = L[l]; sub(/[^ \t].*$/, "", s); sub(/\r$/, "", s); return s }
    function rest(l, c) { return substr(L[l], c) ~ (FORM == "lua" ? "^[ \t\r]*(--.*)?$" : FORM == "nest" ? "^[ \t\r]*((#|//|/[*]).*)?$" : "^[ \t\r]*(#.*)?$") }
    function whole(s) { return substr(L[SL[s]], 1, SC[s] - 1) ~ /^[ \t]*$/ && rest(TL[s], TC[s]) }
    function off(s,   k) { if (!whole(s)) { splice(SL[s], SC[s], TL[s], TC[s], ""); return } for (k = SL[s]; k <= TL[s]; k++) if (trim(L[k]) != "") CUTL[k] = 1 }
    # equals(): this file writes "key = value"; a file whose settings are all comments still (dovecot) shows it there
    # tag_eq(): a <Name x> file whose lines are mostly "key = value" or key=value (Yaws), not "Key value" (Apache)
    function tag_eq(   i, t, e, w) { e = w = 0
      for (i = 1; i <= n; i++) { t = L[i]; sub(/^[ \t]+/, "", t); if (t ~ /^(#|<|$)/) continue
        if (t ~ /^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*=/) e++; else if (t ~ /^[A-Za-z_][A-Za-z0-9_.-]*[ \t]+[^ \t=]/) w++ }
      return e > 0 && e * 2 > e + w }
    function equals(   i) { if (LEAFS > 2) return EQ * 2 > LEAFS
      if (EQ < LEAFS) return 0
      for (i = 1; i <= n; i++) if (L[i] ~ /^[ \t]*#[ \t]*[A-Za-z_][A-Za-z0-9_.-]*[ \t]+=[ \t]/) return 1; return EQ > 0 }
    function stmt(key, v, inner,   sep) {
      sep = (FORM == "lua" || TEQ) ? " = " : (STYLE == "colon") ? ": " : (FORM ~ /^(nest|brace)$/ && equals()) ? " = " : (FORM == "nest" && COL * 2 > LEAFS) ? ": " : " "
      if (FORM == "sect" && STYLE == "indent" && EQ * 2 > LEAFS) sep = " = "
      return key (v == "" ? "" : sep dress("", v)) ((FORM == "nest" || (FORM == "lua" && inner)) ? ";" : "") }
    # put_in(b, t): the statement t as the last one of the block b (0: outside of all blocks)
    function put_in(b, t,   k, i, l, ind) {
      k = 0; for (i = 1; i <= ns; i++) if (PA[i] == b && !VIRT[i]) k = i
      if (k) {
        if (FORM == "lua" && b && !VIRT[b] && TL[k] == EL[k] && TC[k] == EC[k]) splice(EL[k], EC[k], EL[k], EC[k], ";")
        if (rest(TL[k], TC[k]) || (FORM == "lua" && rest(TL[k], TC[k] + 1))) AFTER[TL[k]] = AFTER[TL[k]] indented(t, indent(SL[k])); else splice(TL[k], TC[k], TL[k], TC[k], " " t)
        return }
      if (!b) { l = 0; for (i = 1; i <= ns && !l; i++) l = SL[i]
        # above the comment that belongs to the first block
        while (l > 1 && L[l - 1] ~ /^[ \t]*(#|--)/) l--
        if (l) BEFORE[l] = BEFORE[l] t CR "\n"; else if (n) AFTER[n] = AFTER[n] "\n" t CR; else TAIL = t; return }
      ind = indent(SL[b]) STEP
      if (rest(BL[b], BC[b])) AFTER[BL[b]] = AFTER[BL[b]] indented(t, ind); else splice(BL[b], BC[b], BL[b], BC[b], " " t) }
    function indented(t, ind,   a, k, i, s) { k = split(t, a, "\n"); s = ""; for (i = 1; i <= k; i++) s = s "\n" ind a[i] CR; return s }

    # ---- reading: one setting a line ----
    function headword(t,   w) { w = t; sub(/[ \t\r].*$/, "", w); return w }
    function style(   i, t, m1, seen, other, ex_) {
      if (FORM != "sect") return ""
      for (i = 1; i <= n; i++) { t = L[i]
        if (t ~ /^(global|defaults|frontend|backend|listen)([ \t\r]|$)/) return "hap"
        if (tolower(t) ~ /^[ \t]*(match[ \t]|hostkey[ \t]|permitrootlogin[ \t]|passwordauthentication[ \t]|authorizedkeysfile[ \t]|usepam[ \t])/) return "match"
        if (t ~ /^Host[ \t]/) return "host"
        if (t ~ /^[ \t]*[A-Za-z][A-Za-z0-9_-]*:[ \t]*(#.*)?\r?$/) m1 = 1; else if (t ~ /^[ \t]*[A-Za-z][A-Za-z0-9_-]*:[ \t]/) seen = 1; else if (trim(t) != "" && t !~ /^[ \t]*#/) other = 1; else if (t ~ /^#[ \t]*(server|remote-control|forward-zone):[ \t\r]*$/) ex_ = 1 }
      return (m1 && seen) || (!other && (seen || ex_)) ? "colon" : "indent" }   # Debian: unbound.conf holds nothing but "include-toplevel: ..."
    function header(i, t,   k) {
      if (STYLE == "hap") return t ~ /^(global|defaults|frontend|backend|listen)([ \t\r]|$)/ || L[i] ~ /^(peers|resolvers|userlist|mailers|program|cache|http-errors|ring|log-forward|fcgi-app|crt-store|traces|log-profile|acme)([ \t\r]|$)/
      if (STYLE == "match") return tolower(t) ~ /^match[ \t]/
      if (STYLE == "host") return tolower(t) ~ /^(host|match)[ \t]/
      if (STYLE == "colon") return t ~ /^[A-Za-z][A-Za-z0-9_-]*:[ \t]*(#.*)?\r?$/
      if (L[i] ~ /^[ \t]/) return 0
      for (k = i + 1; k <= n; k++) if (trim(L[k]) != "" && trim(L[k]) !~ /^#/) return L[k] ~ /^[ \t]/
      return 0 }
    function lines(   l, t, s, r, e, c, i, ch, q, sec, l2) {
      sec = 0
      for (l = 1; l <= n; l++) {
        t = ltrim(L[l]); if (t == "" || t ~ (FORM == "sp" ? "^[#;!%]" : "^#")) continue
        c = length(L[l]) - length(t) + 1
        l2 = l; if (STYLE != "hap") while (l2 < n && L[l2] ~ /\\\r?$/) l2++
        r = L[l2]; e = length(r) + 1
        if (FORM == "tag" && t ~ /^<\//) { if (!d) stop(3); s = ST[d--]; close_(s, l, e, l, e); l = l2; continue }
        if (FORM != "tag") {   # a comment behind the value
          q = ""; for (i = (l2 == l ? c : 1); i <= length(r); i++) { ch = substr(r, i, 1)
            if (q != "") { if (ch == "\\") i++; else if (ch == q) q = ""; continue }
            if ((ch == "\"" || ch == "\047") && (i == 1 || substr(r, i - 1, 1) ~ /[ \t=:(,]/) && index(substr(r, i + 1), ch)) { q = ch; continue }
            if (ch == "#" && i > 1 && substr(r, i - 1, 1) ~ /[ \t]/) { e = i; break } } }
        while (e > 1 && substr(r, e - 1, 1) ~ /[ \t\r]/) e--
        if (FORM == "tag" && t ~ /^</) {
          s = new_(l, c); KIND[s] = "b"; HT[s] = text(l, c + 1, l2, e); sub(/[ \t]*>[ \t]*$/, "", HT[s]); BL[s] = l2; BC[s] = e
          SEE[s] = tolower(HT[s]) ~ /^(ifmodule|ifdefine|ifversion|ifdirective|iffile|ifsection|ifclass|ifuser|ifgroup)[ \t]/; ST[++d] = s; l = l2; continue }
        if (FORM == "sect" && header(l, t)) {
          ST[0] = 0; s = new_(l, c); KIND[s] = "b"; VIRT[s] = 1; HT[s] = text(l, c, l2, e); BL[s] = l2; BC[s] = e; close_(s, l2, e, l2, e); ST[0] = s; sec = s; l = l2; continue }
        s = new_(l, c); close_(s, l2, e, l2, e); HT[s] = text(l, c, l2, e); stat_(s)
        if (sec) { TL[sec] = EL[sec] = l2; EC[sec] = TC[sec] = e }
        l = l2 }
      if (d) stop(3) }

    # ---- reading: braces ----
    function peek(l) { for (l++; l <= n; l++) if (trim(L[l]) != "" && trim(L[l]) !~ /^#/) return trim(L[l]) ~ /^[{]/; return 0 }
    function matching(r, c,   i, b, x) {   # ${name}, %{%{a}:-b}: the column behind its last brace; 0 when that is not in this line
      for (i = c; i <= length(r); i++) { x = substr(r, i, 1); if (x == "{") b++; else if (x == "}" && !--b) return i + 1 } return 0 }
    function leaf(l, c,   s) {   # the open statement ends; l, c: behind its terminator (0: it has none)
      s = cur; cur = 0; close_(s, xl, xc, l ? l : xl, l ? c : xc); HT[s] = text(SL[s], SC[s], xl, xc); stat_(s)
      if (FORM == "lua" && !d && HT[s] ~ /^(VirtualHost|Component)[ \t("\047]/) { PA[s] = 0; KIND[s] = "b"; VIRT[s] = 1; BL[s] = xl; BC[s] = xc; ST[0] = s }
      else if (FORM == "lua" && ST[0] && !d) { TL[ST[0]] = EL[ST[0]] = xl; TC[ST[0]] = EC[ST[0]] = xc }
      return s }
    function braces(   l, r, c, len, ch, two, first, k, s, q, cmt, cend) {
      cur = 0; q = ""; cmt = 0
      for (l = 1; l <= n; l++) {
        r = L[l]; len = length(r); c = 1
        while (c <= len) {
          ch = substr(r, c, 1)
          if (cmt) { k = index(substr(r, c), cend); if (!k) break; c += k + length(cend) - 1; cmt = 0; continue }
          if (q != "") { xl = l; xc = c + 1; if (ch == "\\") { c += 2; xc = c > len + 1 ? len + 1 : c; continue } if (ch == q) q = ""; c++; continue }
          if (ch ~ /[ \t\r]/) { c++; continue }
          two = substr(r, c, 2); first = (c == 1 || substr(r, c - 1, 1) ~ /[ \t;{}(,=]/)
          if (FORM == "lua") { if (two == "--") { if (substr(r, c + 2, 2) == "[[") { cmt = 1; cend = "]]"; c += 4; continue } break } }
          else if (first) { if (ch == "#" || (FORM == "nest" && two == "//")) break
            if (FORM == "nest" && two == "/*") { cmt = 1; cend = "*/"; c += 2; continue }
            if (FORM == "brace" && !cur && ch == "!" && substr(r, c + 1, 1) ~ /^[ \t]?$/) break }
          if ((ch == "\"" || ch == "\047") && (first || FORM == "lua")) { if (!cur) cur = new_(l, c); q = ch; xl = l; xc = ++c; continue }
          if (ch == "{") {
            if (c > 1 && FORM != "lua" && substr(r, c - 1, 1) ~ /[$%]/) { k = matching(r, c); if (k) { c = k; xl = l; xc = c; continue } }
            if (!cur) cur = new_(l, c)
            s = cur; cur = 0; KIND[s] = "b"; HT[s] = text(SL[s], SC[s], l, c); BL[s] = l; BC[s] = c + 1; if (d && indent(l) != indent(SL[ST[d]])) STEPS = 1; ST[++d] = s; c++; continue }
          if (ch == "}") {
            if (cur) leaf(0, 0)
            if (!d) stop(3)
            s = ST[d--]; CL[s] = l; CC[s] = c; k = 0; BLOCKS++
            if (FORM != "brace" && match(substr(r, c + 1), FORM == "lua" ? "^[ \t]*[;,]" : "^[ \t]*;")) { k = RLENGTH; SEMIS++ }
            close_(s, l, c + 1, l, c + 1 + k)
            if (FORM == "lua" && ST[0] && !d) { TL[ST[0]] = EL[ST[0]] = l; TC[ST[0]] = EC[ST[0]] = c + 1 }
            c += 1 + k; continue }
          if ((ch == ";" && FORM != "brace") || (ch == "," && (!cur || (FORM == "lua" && d)))) { if (cur) leaf(l, c + 1); c++; continue }
          if (!cur) cur = new_(l, c)
          xl = l; xc = c + 1; c++ }
        if (q != "" && FORM != "nest" && r !~ /\\[ \t\r]*$/) q = ""
        if (cur && !cmt && (FORM == "brace" || (FORM == "lua" && !d))) {
          if (substr(L[xl], xc - 1, 1) == "\\" || peek(l)) continue
          if (FORM == "lua" && substr(L[xl], xc - 1, 1) ~ /[=(,]/) continue
          s = leaf(0, 0)
          if (FORM == "brace" && HT[s] ~ /^(postrotate|prerotate|firstaction|lastaction|preremove)$/) { while (l < n && trim(L[l]) != "endscript") l++; TL[s] = l; TC[s] = length(L[l]) + 1 } } }
      if (cur) { if (FORM == "nest") stop(3); leaf(0, 0) }
      if (d || cmt || q != "") stop(3) }

    END {
      d = 0; ns = 0; ST[0] = 0; LEAFS = EQ = COL = 0; CR = (L[1] ~ /\r$/) ? "\r" : ""; OFF = (FORM == "lua" ? "--" : "#") " disabled by cp scripts: "
      STYLE = style(); TEQ = (FORM == "tag") ? tag_eq() : 0
      WSTOP = (FORM == "nest") ? "={;" : (FORM == "brace") ? "={" : (FORM == "lua") ? "={;," : (STYLE == "indent" || TEQ) ? "=" : ""
      path(KEY); if (!nseg || !SEGC[nseg]) stop(3)
      if (FORM ~ /^(nest|brace|lua)$/) braces(); else lines()
      STEP = ""; for (s = 1; s <= ns && STEP == ""; s++) if (PA[s] && SL[s] > BL[PA[s]]) { STEP = indent(SL[s]); k = indent(SL[PA[s]]); if (length(STEP) > length(k)) STEP = substr(STEP, length(k) + 1); else STEP = "" }
      if (STEP == "") STEP = "    "
      # ---- the statements KEY names ----
      m = 0; np = 0; word = tolower(SEGW[nseg, 1])
      for (s = 1; s <= ns; s++) {
        if (KIND[s] == "b" && !islist(s)) { if (!hmatch(s, nseg)) continue } else if (!keyat(s)) continue
        if (!under(PA[s], nseg - 1)) continue
        if (KIND[s] == "b" && islist(s) && !nth(s, nseg)) continue
        if (!hid(PA[s])) direct = 1; M[++m] = s }
      # "Listen 80" and, inside <IfModule ssl_module>, "Listen 443": the one that stands there without a condition is meant.
      if (direct && (OP == "add" || word ~ ENVIRON["_AL"]) && OP !~ /^(all|drop)$/) { k = 0; for (j = 1; j <= m; j++) if (!SEE[PA[M[j]]]) M[++k] = M[j]; m = k }
      for (j = 1; j <= m; j++) { s = M[j]; V[s] = value(s); p = PA[s]
        if (!(p in EFF)) { PL_[++np] = p; EFF[p] = s } else if (!FIRST) EFF[p] = s
        CNT[p]++; if (!goodv(V[s])) WRONG[p]++ }
      if (OP == "all") { if (!m) stop(1); for (j = 1; j <= m; j++) print V[M[j]]; stop(0) }
      if (OP == "get") { if (!m) stop(1); out = ""; for (j = 1; j <= np; j++) { v = ENVIRON["APP_RAW"] ? V[EFF[PL_[j]]] : bare(V[EFF[PL_[j]]]); if (!(v in HAVE)) { HAVE[v] = 1; out = out (j > 1 ? ", " : "") v } } print out; stop(0) }
      if (OP == "drop") {
        for (j = m; j >= 1; j--) { s = M[j]
          if (islist(s) && DROPRE != "" && !hitv(V[s])) { for (i = ns; i > s; i--) if (PA[i] == s && hitv(HT[i])) off(i); continue }
          if (DROPRE == "" || (KIND[s] == "l" && hitv(V[s])) || (islist(s) && hitv(V[s]))) off(s) } }
      else {
        if (OP == "add") { if (np > 1) stop(4)
          for (j = 1; j <= m; j++) { s = M[j]; if (goodv(V[s])) { m = -1; break }
            if (islist(s)) { for (i = 1; i <= ns; i++) if (PA[i] == s && canon(bare(HT[i])) == canon(bare(VAL))) m = -1
              if (m > 0) { v = VAL; if (FORM == "lua") for (i = 1; i <= ns; i++) if (PA[i] == s && HT[i] ~ /^["\047]/) { v = dress("\"\"", VAL); break }
                put_in(s, v ";"); m = -1 } break } }
          if (m > 0) { s = M[m]; t = stmt(SEG[nseg], VAL, PA[s] && !VIRT[PA[s]]); if (rest(TL[s], TC[s])) AFTER[TL[s]] = indented(t, indent(SL[s])); else splice(TL[s], TC[s], TL[s], TC[s], " " t); m = -1 } }
        else if (m) {
          bad = 0
          for (j = 1; j <= np; j++) { p = PL_[j]; if (WRONG[p]) { bad = 1; if (several(p) || CNT[p] > 1 && (FORM == "nest" || (SEGC[nseg] == 1 && (word ~ ENVIRON["_AL"] || (STYLE == "hap" && word ~ /^(option|timeout)$/))))) stop(4) } }
          if (bad && np > 1 && SEGC[nseg] == 1 && word ~ ENVIRON["_AL"]) stop(4)
          for (j = m; j >= 1; j--) { s = M[j]; if (goodv(V[s])) continue
            if (KIND[s] == "b" && (!islist(s) || VAL !~ /^[{]/)) stop(3)
            if (s != EFF[PA[s]]) { off(s); continue }
            keyat(s); valat(s); v = dress(V[s], VAL)
            if (VAL == "") splice(KL, KC, EL[s], EC[s], "")
            else if (VL == EL[s] && VC >= EC[s]) { t = stmt("", VAL, 0); sub(/;$/, "", t); splice(EL[s], EC[s], EL[s], EC[s], ASG ? " " v : t) }
            else splice(VL, VC, EL[s], EC[s], v) } }
        if (m == 0 && UNSET != "ok") {
          if (nseg == 1 && (STYLE == "hap" || STYLE == "colon")) stop(5)   # these files have no setting outside of a block
          for (j = nseg - 1; j >= 0; j--) { nb = 0; if (j == 0) { nb = 1; b = 0; break } for (s = 1; s <= ns; s++) if (KIND[s] == "b" && !SEE[s] && under(s, j)) { nb++; b = s } if (nb) break }
          if (nb > 1) stop(4)
          if (j == nseg - 1) t = stmt(SEG[nseg], VAL, b && !VIRT[b])
          else {
            if (FORM == "tag" || (FORM == "sect" && STYLE != "colon" && !(STYLE == "hap" && SEG[1] ~ /^(global|defaults)$/))) stop(5)
            t = stmt(SEG[nseg], VAL, 1)
            for (i = nseg - 1; i > j; i--) { if (SEGN[i] > 1) stop(5)
              t = STEP t; gsub(/\n/, "\n" STEP, t)
              if (FORM == "sect") t = SEG[i] (STYLE == "colon" ? ":" : "") "\n" t
              else t = SEG[i] (FORM == "lua" ? " = {" : " {") "\n" t "\n}" ((FORM == "nest" && SEMIS * 2 > BLOCKS) || (FORM == "lua" && (i > 1 || b)) ? ";" : "") }
            if (FORM == "sect" && STYLE == "colon") { AFTER[n] = AFTER[n] "\n" t; t = "" } }
          if (t != "") put_in(b, t) } }
      for (i = 1; i <= n; i++) {
        if (BEFORE[i] != "") printf "%s", BEFORE[i]
        if (!GONE[i]) print (CUTL[i] && trim(L[i]) !~ (FORM == "lua" ? "^--" : "^#")) ? (FORM == "lua" ? indent(i) OFF ltrim(L[i]) : OFF L[i]) : L[i]
        if (AFTER[i] != "") print substr(AFTER[i], 2) }
      if (TAIL != "") print TAIL }' "$1"
}

# ---------- the shape of a file ----------
RSET_SHAPES="eq sp colon sh ini unit yaml json xml php nest brace sect tag lua"
rset_refused() { # path -> why its keys are not changed here; the accounts, sudo and the login rules have options and modules of their own
  case $1 in
    */etc/passwd|*/etc/shadow|*/etc/group|*/etc/gshadow|*/master.passwd|*/etc/spwd.db|*/etc/pwd.db|*/sudoers|*/sudoers.d/*|*/etc/pam.d/*|*/doas.conf) echo "accounts, sudo and PAM are not changed through README_SETTINGS (modules 10 and 20 have options for them)" ;;
    */etc/crontab|*/cron.d/*|*/var/spool/cron/*|*/var/cron/tabs/*|*/etc/fstab|*/pf.conf|*/pg_hba.conf|*/postfix/master.cf|*.mc|*/sendmail.cf|*/slapd.d/*|*.db|*.sqlite*|*.htpasswd) echo "this file has columns, rules or records, not keys with a value; change it by hand" ;;
    *) return 1 ;;
  esac
}
rset_shape() { # FILE KEY -> its shape; nothing when it cannot be told
  local f=${1,,}
  [[ $2 == \[*\]* ]] && { [[ $f == */systemd/* ]] && echo unit || echo ini; return; }
  case $f in
    */systemd/*.conf|*/systemd/*.service|*/systemd/*.socket|*/systemd/*.timer|*/systemd/*.network|*/systemd/*.mount|*/systemd/*.path) echo unit; return ;;
    *.yml|*.yaml) echo yaml; return ;; *.json) echo json; return ;; *.php) echo php; return ;; *.lua) echo lua; return ;;
    *.xml) echo xml; return ;; *.cnf|*.ini|*.toml|*/fail2ban/*.conf|*/fail2ban/*.local) echo ini; return ;;
    */sshd_config|*/ssh_config|*/sshd_config.d/*|*/ssh_config.d/*|*/haproxy*.cfg|*/haproxy*.conf|*/haproxy/*.cfg|*/haproxy/*.conf|*/unbound/*.conf|*/unbound.conf*|*/nsd/*.conf|*/nsd.conf*) echo sect; return ;;
    */kea/*.conf|*/kea-*.conf) echo json; return ;;
    */nginx/*|*/named*.conf*|*/bind/*.conf*|*/rndc.conf|*/etc/dhcp/*.conf|*/dhcpd*.conf|*/ircd-hybrid/*.conf|*/ircd.conf|*/unrealircd*.conf|*/conserver*.cf) echo nest; return ;;
    */dovecot/*|*/dovecot*.conf|*/keepalived*.conf|*/raddb/*.conf|*/freeradius/*.conf|*/raddb/*/*|*/freeradius/*/*/*|*/logrotate.conf|*/logrotate.d/*) echo brace; return ;;
    */apache2/envvars|*/update-exim4.conf.conf) echo sh; return ;;
    */apache2/*|*/apache24/*|*/httpd*.conf|*/proftpd*.conf|*/proftpd/*|*/collectd*.conf|*/collectd/*|*.htaccess) echo tag; return ;;
    */smb*.conf|*/rsyncd.conf|*/php-fpm*.conf|*/pool.d/*.conf|*/php-fpm.d/*.conf|*/ngircd*.conf|*/ngircd.conf.d/*) echo ini; return ;;
    /etc/default/*|/etc/sysconfig/*|/etc/conf.d/*|*/rc.conf|*/rc.conf.local|*/rc.conf.d/*|*/loader.conf*|*/periodic.conf*) echo sh; return ;;
    */postfix/main.cf|*/vsftpd*.conf|*/sysctl*.conf|*/sysctl.d/*|*/postgresql*.conf|*/dnsmasq*.conf|*/dnsmasq.d/*|*/nrpe*.cfg|*/nagios.cfg|*/zabbix*.conf|*/exim*/configure|*/exim4.conf|*/exim4.conf.template|*/exim4.conf.localmacros) echo eq; return ;;
    */lighttpd.conf|*/lighttpd/*) grep -qE '^[^#]*[{][[:space:]]*$' "$1" && echo brace || echo eq; return ;;   # $HTTP["host"] == "x" { ... }
    */chrony*.conf|*/chrony/*.conf|*/ntp.conf|*/squid*.conf|*/squid/*.conf|*/redis*.conf|*/mosquitto*.conf|*/mosquitto/*.conf|*/opendkim*.conf|*/opendmarc*.conf|*/torrc*|*/privoxy/config|*/tinyproxy*.conf|*/snmpd*.conf|*/openvpn/*.conf|*/memcached.conf|*/clamd*.conf|*/freshclam.conf|*/rsyslog.conf|*/rsyslog.d/*.conf|*/monitrc|*/slapd.conf) echo sp; return ;;
  esac
  rset_shape_seen "$1"
}
rset_shape_seen() { # FILE -> the shape its text shows; nothing when the lines do not agree
  local c; c=$(LC_ALL=C awk '
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t); ind = ($0 ~ /^[ \t]/) }
    t == "" { next }
    t ~ /^<[?]php/ { print "php"; done = 1; exit }
    t ~ /^<[?]xml/ || t ~ /^<!--/ { if (!n) { print "xml"; done = 1; exit } }
    t ~ /^--/ && t !~ /^---/ { lua++; next }
    t ~ /^#+ ?[A-Za-z_][A-Za-z0-9_.-]*[ \t]*=/ { ceq++; if (t ~ /^#+ ?[A-Z_][A-Z0-9_]*=/) cup++ }
    t ~ /^(#|;|\/\/|!)/ || t == "---" { next }
    { n++; if (n == 1 && t ~ /^[{]/) js = 1; if (ind) deep++ }
    t ~ /^<\/?[A-Za-z][^>]*>$/ { tag++; if (t ~ /^<\//) shut++; next }
    t ~ /^<[A-Za-z].*<\/[A-Za-z]+>$/ { xml++; next }
    t ~ /^\[[^]=]+\]+$/ { sec++; next }
    t ~ /[{]$/ || t ~ /^[{}]/ { br++; next }
    t ~ /;$/ { semi++ }
    t ~ /^- / || t == "-" { item++; next }
    t ~ /^[^ \t:=]+:([ \t]|$)/ { col++; if (t ~ /:$/) head++; next }
    t ~ /^[^=]*[^=<>! \t][ \t]*=/ { eq++; if (t ~ /^(export[ \t]+)?[A-Z_][A-Z0-9_]*=/) up++; next }
    t ~ /^[A-Za-z_-][^ \t=:]*([ \t].*)?$/ { sp++ }
    END {
      if (!done && !n && ceq > 1) print (cup == ceq ? "sh" : "eq")   # a stock file with every setting still a comment
      if (done || !n) exit
      if (js) print "json"
      else if (tag && xml) print "xml"
      else if (tag && shut && !br) print (eq + sp + col ? "tag" : "xml")
      else if (br) { rest = n - br; if (lua && eq) print "lua"; else if (rest && semi >= rest * 0.8) print "nest"; else if (!semi && (eq + sp) >= rest * 0.9) print "brace" }
      else if (sec && eq + sec >= n * 0.9) print "ini"
      else if (semi >= n * 0.8) print "nest"   # name = value; without a block
      else if (lua && eq >= n * 0.9) print "lua"
      else if ((col + item) >= n * 0.95) print (deep || item || head ? "yaml" : "colon")
      else if (eq >= n * 0.95) print (up == eq ? "sh" : "eq")
      else if (sp >= n * 0.95) print "sp" }' "$1" 2>/dev/null)
  # What a stricter reader refuses is not of that shape.
  case $c in json|xml|nest|brace|lua|tag) _app_x "$c" get "$1" no-such-key >/dev/null 2>&1; (( $? == 3 )) && return 0 ;; esac
  echo "$c"
}

# ---------- reading README_SETTINGS ----------
RSET_MODE_RE='^(<=)?[[:space:]]*([0-7]?[0-7][0-7][0-7])$'; RSET_BOUND_RE='^(<=|>=)[[:space:]]*(.*)$'   # in variables: "\<" is the start of a word to some regex libraries
RSET_SELF=0; RSET_FOR=""; RSET_CUR=(); RSET_CLOSES=""; RSET_NEWPORT=""
rset_clear() { RSET_SVC=(); RSET_FILE=(); RSET_KEY=(); RSET_VAL=(); RSET_SHAPE=(); RSET_ACT=(); RSET_BOUND=(); RSET_ERR=(); RSET_WHERE=(); RSET_REAL=(); RSET_ED=(); RSET_MORE=(); RSET_SYS=(); RSET_FRONT=(); }
rset_clear
rset_trim() { REPLY=${1#"${1%%[![:space:]]*}"}; REPLY=${REPLY%"${REPLY##*[![:space:]]}"}; }
rset_secret() { # KEY VALUE: not to be shown. "password_min_length", "PasswordAuthentication" and the like hold no password
  local k=${1,,}; k=${k##*/}
  [[ $k =~ (pass(wd|word|phrase)?|pwd|(bind|root|admin)pw|authtok|(master|require)auth|(^| )auth$|secret|token|api[-_]?key|psk|credentials?|private[-_]?key|masterkey|community|(^|[^a-z])key)([^a-z]|$) || $k =~ (passwd|password|secret|token|passphrase|community)$ ]] &&
    ! [[ $k =~ (authentication|authenticator|length|emptypasswords|policy|file|path|age|expir|attempts|retries|hash|scheme|lifetime|algorithm|encryption|chat|enable|required) ]] && return 0
  [[ $2 =~ ://[^/@:]*:[^/@]+@ || ${2,,} =~ (password|passwd|secret|token|api_?key)[\"\']?[:=] ]]
}
rset_load() { # README_SETTINGS -> RSET_*; once for the whole run
  local i n=0 e; [[ $RSET_FOR == "${README_SETTINGS[*]-}" ]] && return 0
  RSET_FOR="${README_SETTINGS[*]-}"; rset_clear
  for e in ${README_SETTINGS[@]+"${README_SETTINGS[@]}"}; do
    n=$((n+1)); RSET_SVC[n]=""; RSET_FILE[n]=""; RSET_KEY[n]=""; RSET_VAL[n]=""; RSET_SHAPE[n]=""; RSET_ACT[n]=""; RSET_BOUND[n]=""; RSET_WHERE[n]=""; RSET_REAL[n]=""; RSET_ED[n]=""; RSET_ERR[n]=""; RSET_SYS[n]=""
    rset_parse "$n" "$e" || RSET_ERR[n]=${REPLY:-bad entry}
  done
  # A logrotate KEY for every block of its file (rset_parse): one entry more for each block after the first.
  local m=$n j b
  for (( j = 1; j <= n; j++ )); do
    [[ -n ${RSET_MORE[j]:-} && -z ${RSET_ERR[j]} ]] || continue
    while IFS= read -r b; do
      m=$((m+1)); RSET_SVC[m]=${RSET_SVC[j]}; RSET_FILE[m]=${RSET_FILE[j]}; RSET_KEY[m]=$b; RSET_VAL[m]=${RSET_VAL[j]}
      RSET_SHAPE[m]=${RSET_SHAPE[j]}; RSET_ACT[m]=${RSET_ACT[j]}; RSET_BOUND[m]=${RSET_BOUND[j]}; RSET_WHERE[m]=${RSET_WHERE[j]}; RSET_REAL[m]=${RSET_REAL[j]}; RSET_ED[m]=${RSET_ED[j]}; RSET_ERR[m]=""; RSET_SYS[m]=${RSET_SYS[j]:-}
    done < <(printf '%s' "${RSET_MORE[j]}")
  done
  n=$m
  # The same key twice would be written twice in every run.
  local -A seen=(); local k
  for (( i = n; i > 0; i-- )); do
    [[ -z ${RSET_ERR[i]} && ${RSET_ACT[i]} != closes ]] || continue
    k=${RSET_ACT[i]}; case $k in add|drop) [[ -n ${RSET_VAL[i]} ]] && k="line ${RSET_VAL[i]}" || k=set ;; argdrop) k=arg ;; rcdrop) k=rc ;; esac
    k="$k|${RSET_WHERE[i]}|${RSET_REAL[i]:-${RSET_SVC[i]}}|${RSET_KEY[i],,}"
    if [[ -n ${seen[$k]:-} ]]; then RSET_ERR[i]="entry ${seen[$k]} is about the same key; that one counts"; else seen[$k]=$i; fi
  done
  return 0
}
# Properties of a unit that several lines, also of other files, add to.
RSET_UNIT_LISTS='^((Pass|Unset)?Environment(File)?|Exec(Condition|StartPre|StartPost|Reload|Stop|StopPost)|After|Before|Wants|Requires|Requisite|BindsTo|PartOf|Upholds|Conflicts|Condition.*|Assert.*|Documentation|(ReadWrite|ReadOnly|Inaccessible|Exec|NoExec|Bind|BindReadOnly)Paths|TemporaryFileSystem|SystemCallFilter|CapabilityBoundingSet|AmbientCapabilities|RestrictAddressFamilies|SupplementaryGroups|DeviceAllow|IPAddress(Allow|Deny)|(Load|Set)Credential.*|Listen.*)$'
rset_editor() { # shape file -> the editor of lib/apps-edit.sh for it. In some files a "# x" or "; x" behind a value belongs to the value
  case $1:$2 in
    sp:*) echo words ;; eq:*/postfix*/main.cf) echo eqp ;; eq:*/vsftpd*|eq:*/sysctl*|eq:*/zabbix*) echo eqw ;; eq:*/exim*/configure|eq:*/exim4.conf|eq:*/exim4.conf.template) echo eqx ;;
    ini:*/smb*.conf|ini:*/rsyncd.conf) echo unit ;; *) echo "$1" ;;
  esac
}
rset_sections() { # file [key ...] -> the sections, "[a], [b]", that set one of the keys; no key: every section of the file
  local f=$1 k _RK=""; shift && for k; do _RK+=${k,,}$'\n'; done
  _RK=$_RK LC_ALL=C awk 'BEGIN { n = split(ENVIRON["_RK"], A, "\n"); for (i = 1; i <= n; i++) if (A[i] != "") K[A[i]] = 1; all = (ENVIRON["_RK"] == "") }
    /^[ \t]*\[/ { s = $0; sub(/^[ \t]+/, "", s); sub(/\][ \t\r]*([#;].*)?$/, "]", s); if (all && !(s in H)) { H[s] = 1; o = o (o == "" ? "" : ", ") s }; next }
    !all && s != "" && /=/ { k = tolower($0); sub(/[ \t]*=.*$/, "", k); sub(/^[ \t]+/, "", k); if ((k in K) && !(s in H)) { H[s] = 1; o = o (o == "" ? "" : ", ") s } } END { print o }' "$f"
}
# rset_ini_section act file key: a KEY without a section that the file does not have at the top (before its first
# section). REPLY: "[section]" when it is read in that one, "" when it stays as written; 1: REPLY says why it cannot
# be told. It is taken in the one section that sets it (MySQL: also with "-" for "_"), else in the one section the
# file has; a key in several sections, or in none of several, is a question for the README's author.
rset_ini_section() {
  local act=$1 f=$2 k=$3 x n=("$3"); [[ $f == *.cnf ]] && n+=("${k//-/_}" "${k//_/-}")
  REPLY=$(rset_sections "$f" "${n[@]}")
  [[ $REPLY == *'], ['* ]] && { REPLY="$k stands in a section here, in more than one: $REPLY; write the KEY as [SECTION]$k with one of them"; return 1; }
  [[ -n $REPLY ]] && return 0
  x=$(rset_sections "$f")
  [[ $x == *'], ['* ]] || { REPLY=$x; return 0; }
  [[ $act == drop ]] && { REPLY=""; return 0; }   # no line to take out anywhere
  REPLY="$k is in no section here and the file has several: $x; write the KEY as [SECTION]$k with the one it belongs to"; return 1
}
rset_cnf_name() { # file key -> REPLY: the key as the MySQL file spells it, "-" or "_"; else as it was
  local x; REPLY=$2; _app_x ini get "$1" "$2" >/dev/null 2>&1 && return 0
  x=${2##*]}; for x in "${x//-/_}" "${x//_/-}"; do [[ $2 == \[*\]* ]] && x=${2%%]*}]$x; _app_x ini get "$1" "$x" >/dev/null 2>&1 && REPLY=$x; done; return 0
}
rset_parse() { # number entry -> RSET_*[number]; 1: REPLY says what is wrong with it
  local i=$1 e=$2 x f=() svc file key val="" shape="" act=set have=0 r
  [[ $e == *$'\n'* ]] && { REPLY="it goes over several lines"; return 1; }
  IFS='|' read -ra f <<<"${e//\\|/$'\x01'}|"
  for x in "${!f[@]}"; do rset_trim "${f[x]}"; f[x]=${REPLY//$'\x01'/|}; done
  svc=${f[0]:-}; file=${f[1]:-}; key=${f[2]:-}; (( ${#f[@]} > 3 )) && { have=1; val=${f[3]}; }; shape=${f[4]:-}
  # "- KEY | sp": four fields, the last one a shape name. Meant is "- KEY | | sp" (the line in that shape, whatever its
  # value); read as a VALUE it would take out only a line whose value is "sp", find none and say ok.
  if (( ${#f[@]} == 4 )) && [[ $key =~ ^-[[:space:]] ]] && in_list "$val" $RSET_SHAPES; then
    info "README_SETTINGS \"$svc | $file | $key | $val\": $val is read as the shape of the file (that is \"$key | | $val\"; a VALUE named $val needs all five fields)"
    shape=$val; val=""
  fi
  RSET_SVC[i]=$svc; RSET_FILE[i]=$file; RSET_KEY[i]=$key
  (( ${#f[@]} > 2 )) && [[ -n $svc && -n $file && -n $key ]] || { REPLY="write it as: SERVICE | FILE | KEY | VALUE"; return 1; }
  (( ${#f[@]} > 5 )) && { REPLY="it has more than five fields; write \\| for a bar inside a value"; return 1; }
  if [[ -n $shape ]]; then in_list "$shape" $RSET_SHAPES || { REPLY="the fifth field is the shape of the file, one of: $RSET_SHAPES (write \\| for a bar inside a value)"; return 1; }; fi
  [[ $svc == - || $svc =~ ^[A-Za-z0-9_][A-Za-z0-9_.@:*,\ -]*$ ]] || { REPLY="SERVICE is the name of a unit or rc.d script, or -"; return 1; }
  is_protected_path "/$svc" && { REPLY="that belongs to the scoring engine and is never touched"; return 1; }

  # "- . | FILE": the shell line that reads another file (". FILE") is the one key without a letter
  [[ $key == *[A-Za-z0-9]* && ( $key != \[* || $key == \[*\]*[A-Za-z0-9]* ) || $key =~ ^-[[:space:]]+\.$ ]] || { REPLY="the KEY is not complete"; return 1; }

  # what is asked for
  [[ $key =~ ^(mode|owner|closes)[[:space:]] && -z $val ]] && have=0   # "mode 640 |"
  if (( ! have )) && [[ $key =~ ^(mode|owner|closes)[[:space:]]+(.*)$ ]]; then
    act=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}
    case $act in
      mode) [[ $val =~ $RSET_MODE_RE ]] || { REPLY="a mode is three or four digits from 0 to 7: \"mode 640\""; return 1; }
            RSET_BOUND[i]=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}; [[ $val == 0??? ]] && val=${val#0} ;;
      owner) [[ $val =~ ^[^:[:space:]]*(:[^:[:space:]]+)?$ && -n $val ]] || { REPLY="an owner is ACCOUNT, ACCOUNT:GROUP or :GROUP"; return 1; } ;;
      closes) [[ ( $val =~ ^[0-9[:space:]]+$ || $val == '*' ) && $file == - ]] || { REPLY="write it as: SERVICE | - | closes 110 143 (or closes *: any of its ports)"; return 1; }; RSET_ACT[i]=closes; RSET_VAL[i]=$val; return 0 ;;
    esac
  elif [[ $key =~ ^([-+])[[:space:]]+(.+)$ ]]; then
    [[ ${BASH_REMATCH[1]} == + ]] && act=add || act=drop; key=${BASH_REMATCH[2]}
    [[ $act == add && -z $val ]] && { REPLY="\"+ $key\" needs a VALUE"; return 1; }
  elif (( ! have )); then REPLY="it has no VALUE (a key that stands alone in the file: write - as VALUE)"; return 1; fi
  RSET_KEY[i]=$key
  if [[ $act == set && $val =~ $RSET_BOUND_RE ]]; then
    RSET_BOUND[i]=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}; [[ $val =~ [0-9] ]] || { REPLY="<= and >= need a number"; return 1; }; fi

  # where (the mode and owner of rc.conf itself are those of any file)
  x=$file; [[ $file == /* && ( $act == mode || $act == owner ) ]] && x=/any
  case $x in
    unit) [[ $APP_OS == linux ]] || { REPLY="FreeBSD has no units: write rc.conf:NAME_flags"; return 1; }
          [[ $svc != - ]] || { REPLY="unit needs a SERVICE"; return 1; }
          RSET_WHERE[i]=unit; if [[ $key == -* ]]; then case $act in set) act=arg ;; drop) act=argdrop ;; *) act=bad ;; esac; elif [[ $act == set ]]; then act=prop; else act=bad; fi
          [[ $act == bad ]] && { REPLY="for unit, KEY is an option (--name, \"- --name\") or a property (LimitNOFILE)"; return 1; }
          # Setting one line of a list would take the others away.
          [[ $act == prop && ${key##*]} =~ $RSET_UNIT_LISTS ]] && { REPLY="${key##*]} is a property that several lines add to; change it by hand (systemctl edit ${svc%% *})"; return 1; } ;;
    rc.conf|rc.conf:*|/etc/rc.conf|/etc/rc.conf:*)
          [[ $APP_OS == freebsd ]] || { REPLY="rc.conf is a file of FreeBSD"; return 1; }
          x=${file#*rc.conf}; x=${x#:}
          if [[ -n $x ]]; then [[ $x =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $key == -* && $act != add ]] || { REPLY="write it as: rc.conf:NAME_flags | --option | VALUE"; return 1; }
            RSET_WHERE[i]=rc:$x; [[ $act == set ]] && act=arg || act=argdrop
          else [[ $key =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $act != add ]] || { REPLY="KEY is a variable of rc.conf"; return 1; }
            RSET_WHERE[i]=rc; [[ $act == set ]] && act=rc || act=rcdrop; fi ;;
    /*) if [[ ! -e $file && $file == *:* && -f ${file%:*} ]]; then
          [[ $key == -* && $act != add ]] || { REPLY="with FILE:VARIABLE the KEY is an option on the command line (-m, --listen)"; return 1; }
          RSET_WHERE[i]=$file; file=${file%:*}; [[ $act == set ]] && act=arg || act=argdrop; fi
        r=$(_app_real "$file"); { is_protected_path "$file" || is_protected_path "$r"; } && { REPLY="that belongs to the scoring engine and is never touched"; return 1; }
        # a kernel setting may go into a file of /etc/sysctl.d that is not there yet
        [[ -e $file ]] || { [[ $act == set ]] && rset_sysctl_file "$file"; } || { REPLY="there is no such file"; return 1; }
        RSET_REAL[i]=$r
        x=$(rset_refused "$r") && [[ $act != mode && $act != owner || $x == accounts* ]] && { REPLY=$x; return 1; }
        case $act in
          mode|owner) _app_shared "$r" && { REPLY="this folder is not only this program's; its mode and owner stay"; return 1; }
            if [[ $act == mode && -d $r ]]; then x=$((8#${val: -3})); (( (x & 0444) >> 2 & ~(x & 0111) )) && { REPLY="a folder that can be read needs the x bit too (750, not 640)"; return 1; }; fi
            if [[ $act == mode ]]; then (( 8#$val & 8#400 )) || { REPLY="its owner could not read it any more"; return 1; }
            else x=${val%%:*}; [[ -z $x ]] || id "$x" >/dev/null 2>&1 || { REPLY="there is no account $x"; return 1; }
              x=${val#*:}; [[ $val != *:* ]] || grep -q "^$x:" /etc/group || getent group "$x" >/dev/null 2>&1 || { REPLY="there is no group $x"; return 1; }; fi ;;
          *) [[ -f $r || ! -e $r ]] || { REPLY="this is a folder: only \"mode 750\" and \"owner root:www\" work for it"; return 1; }
            LC_ALL=C grep -qI . "$r" 2>/dev/null || [[ ! -s $r ]] || { REPLY="this is no text file"; return 1; } ;;
        esac
        case $act in set|add|drop)
          [[ -n $shape ]] || shape=$(rset_shape "$r" "$key")
          [[ -n $shape ]] || { REPLY="how this file is written cannot be recognised; add its shape as fifth field, one of: $RSET_SHAPES"; return 1; }
          # MySQL takes "-" and "_" in a name for the same
          [[ $shape == ini && $r == *.cnf ]] && { rset_cnf_name "$r" "$key"; key=$REPLY; RSET_KEY[i]=$key; }
          # "settings/User": the block/key spelling of other shapes. An ini file names its section in brackets, [settings]User;
          # written as it was, the key was not found, a new line "settings/User = ..." went in, the program did not start
          # with it and every line of the entry was put back.
          if [[ $shape == ini && $key != \[* && $key == ?*/?* ]] && ! _app_x ini get "$r" "$key" >/dev/null 2>&1; then
            x=$(LC_ALL=C grep -oiE "^[[:space:]]*\[[[:space:]]*$(rset_regex "${key%%/*}")[[:space:]]*\]" "$r" 2>/dev/null | head -1 | tr -d '[:space:][]')
            [[ -n $x ]] && { info "README_SETTINGS: $file: ${key} is read as [$x]${key#*/} (an ini file names its section in brackets)"; key="[$x]${key#*/}"; RSET_KEY[i]=$key; }
          fi
          if [[ $shape =~ ^(ini|unit)$ && $key != \[*\]* && $r != */rsyncd.conf ]] && ! _app_x "$shape" get "$r" "$key" >/dev/null 2>&1; then
            rset_ini_section "$act" "$r" "$key" || return 1
            [[ -z $REPLY ]] || { info "README_SETTINGS: $file: $key is read as $REPLY$key (the section of this ini file that has it)"; key=$REPLY$key; RSET_KEY[i]=$key; }
            [[ $r == *.cnf ]] && { rset_cnf_name "$r" "$key"; key=$REPLY; RSET_KEY[i]=$key; }; fi
          # A logrotate.d file holds one block a log path and nothing outside of them: a KEY without its block (rotate) is
          # meant for the blocks. Written after the last closing brace it did nothing, and a "rotate 0" inside stayed. It is
          # taken in each block ("/var/log/x.log"/rotate): the value there is replaced, a missing key goes before the "}".
          if [[ $shape == brace && $r == */logrotate.d/* && $key != */* ]] && rset_lr_blocks "$r"; then
            info "README_SETTINGS: $file: $key is read in each block of the file: $(paste -sd' ' <<<"$REPLY")"
            RSET_MORE[i]=""; while IFS= read -r x; do RSET_MORE[i]+="$x/$key"$'\n'; done < <(tail -n +2 <<<"$REPLY")
            key="$(head -1 <<<"$REPLY")/$key"; RSET_KEY[i]=$key; fi
          if [[ $act == set && ( $key == mode && $val =~ ^[0-7]?[0-7][0-7][0-7]$ || $key == owner && $val =~ ^[a-z_][a-z0-9_-]*:[a-z_][a-z0-9_-]*$ ) ]] && ! _app_x "$(rset_editor "$shape" "$r")" get "$r" "$key" >/dev/null 2>&1; then
            REPLY="for the $key of the file itself write \"$key $val\" as KEY, without a VALUE"; return 1; fi
          if [[ $act == add && $shape =~ ^(yaml|json|xml|php|sh)$ ]]; then REPLY="\"+ $key\" does not work in a $shape file; give the whole list as VALUE"; return 1; fi
          if [[ $act == set && $val == - && $shape =~ ^(yaml|json|xml|php|sh|unit|lua)$ ]]; then REPLY="a key needs a VALUE in a $shape file"; return 1; fi
          if [[ $act == set && -z $val && $shape =~ ^(sp|nest|brace|sect|tag|lua|json|php)$ ]]; then REPLY="VALUE is empty (a key that stands alone in the file: write - as VALUE)"; return 1; fi ;;
        esac ;;
    *) REPLY="FILE is a full path (/etc/...), rc.conf, or unit"; return 1 ;;
  esac
  [[ $act == set && -n ${RSET_WHERE[i]} ]] && act=arg
  # sshd takes the first line of a key: a second one that "+ KEY" adds is never read. Unless the key is one that adds up
  # (AcceptEnv, Port, Subsystem), "+ KEY | VALUE" is read as "KEY | VALUE".
  x=${key,,}; if [[ $act == add && -n ${r:-} ]] && rset_later_find "$r" && [[ $RL_ORDER == first && ! $x =~ $_APP_REPEAT && ! $x =~ ^(subsystem|match|hostcertificate)$ ]]; then
    info "README_SETTINGS \"$svc | $file | + $key\": sshd reads only the first $key line, so this is read as \"$key | $val\""; act=set; fi
  # A kernel setting (sysctl.conf, sysctl.d): what counts is whether the kernel knows the key, not whether the file has it yet.
  if [[ $act == set && $file == /* ]] && { rset_sysctl_file "$file" || rset_sysctl_file "$r"; }; then
    rset_sysctl_known "$key" || { REPLY=$RSET_SYSCTL_WHY; return 1; }
    rset_sysctl_wx "$key" "$val" || { REPLY=$RSET_SYSCTL_WHY; return 1; }
    RSET_SYS[i]=1; fi
  RSET_ACT[i]=$act; RSET_VAL[i]=$val; RSET_SHAPE[i]=$shape; RSET_ED[i]=$(rset_editor "$shape" "${r:-}")
  # "- .include | FILE": when the file's own shape does not see that line, it is read line by line.
  if [[ $act == drop ]] && rset_inc_key "$key" && ! rset_seen "${RSET_ED[i]}" "$r" "$key" "$val" && rset_seen incl "$r" "$key" "$val"; then RSET_ED[i]=incl; fi
  return 0
}
rset_lr_blocks() { # logrotate file -> REPLY: its blocks as a KEY names them ("/var/log/x.log", "/var/log/x.log"[2]), one a line; 1: none
  REPLY=$(awk '
    /^[ \t]*(postrotate|prerotate|firstaction|lastaction|preremove)[ \t]*$/ { s = 1; next }
    s { if ($0 ~ /^[ \t]*endscript[ \t]*$/) s = 0; next }
    { l = $0; sub(/(^|[ \t])#.*$/, "", l) }
    l ~ /^[ \t]*$/ { next }
    { if (!d && l ~ /[{]/) { h = l; sub(/[{].*$/, "", h); if (h ~ /^[ \t]*$/) h = prev
        split(h, w, " "); c[w[1]]++; if (w[1] != "" && w[1] !~ /["\047]/) print "\"" w[1] "\"" (c[w[1]] > 1 ? "[" c[w[1]] "]" : "") }
      d += gsub(/[{]/, "{", l) - gsub(/[}]/, "}", l); prev = l }' "$1" 2>/dev/null)
  [[ -n $REPLY ]]
}
rset_inc_key() { [[ ${1,,} =~ ^[.@!]?include(dir|_dir|optional)?$ || $1 == . || $1 == source ]]; }   # a line that reads more settings from somewhere
rset_seen() { # editor file key value: the editor finds such a line (with that value, when one is given)
  local x; x=$(_app_x "$1" all "$2" "$3" 2>/dev/null) || return 1; [[ -n $x ]] || return 1
  [[ -z $4 || $4 == '*' ]] && return 0
  local w=$4; [[ $w == \"*\" || $w == \'*\' ]] && w=${w:1:${#w}-2}
  sed -E 's/^["\x27]//; s/["\x27]?;?$//' <<<"$x" | grep -qixF -- "$w"
}

# rset_meets "<="|">=" PRESENT N: a number with the same letters in front (TLSv1.2) and a unit that can be compared.
# "0" and less often mean "no limit", so they never meet "at most".
rset_meets() {
  _RO=$1 _RP=$2 _RN=$3 LC_ALL=C awk 'function cut(s, a,   q) {
      q = substr(s, 1, 1); if (length(s) > 1 && (q == "\"" || q == "\047") && substr(s, length(s)) == q) s = substr(s, 2, length(s) - 2)
      s = tolower(s); if (!match(s, /[0-9]+([.][0-9]+)?/)) return 0
      a["p"] = substr(s, 1, RSTART - 1); a["n"] = substr(s, RSTART, RLENGTH); a["u"] = substr(s, RSTART + RLENGTH); sub(/^ +/, "", a["u"])
      return a["p"] ~ /^([a-z]+)?$/ && a["u"] ~ /^([a-z]+)?$/ }
    function size(u) { sub(/i?b$/, "", u); return u == "k" ? 1024 : u == "m" ? 1048576 : u == "g" ? 1073741824 : u == "t" ? 1099511627776 : 0 }
    function secs(u) { return u == "ms" ? 0.001 : u ~ /^s(ec(ond)?s?)?$/ ? 1 : u ~ /^(m|min|minutes?|mins)$/ ? 60 : u ~ /^h((ou)?rs?)?$/ ? 3600 : u ~ /^d(ays?)?$/ ? 86400 : u ~ /^w(eeks?)?$/ ? 604800 : 0 }
    BEGIN { if (!cut(ENVIRON["_RP"], P) || !cut(ENVIRON["_RN"], N) || P["p"] != N["p"]) exit 1
      a = P["n"] + 0; b = N["n"] + 0
      if (P["u"] != N["u"]) {   # "m" alone is minutes or megabytes: the other one says which
        if (N["u"] == "" && (secs(P["u"]) == 1 || (size(P["u"]) && ENVIRON["_RP"] !~ /m["\047]?$/))) a *= secs(P["u"]) == 1 ? 1 : size(P["u"])   # 30s and 30, 1M and 1048576
        else if (size(P["u"]) && size(N["u"])) { a *= size(P["u"]); b *= size(N["u"]) } else if (secs(P["u"]) && secs(N["u"])) { a *= secs(P["u"]); b *= secs(N["u"]) } else exit 1 }
      exit !(ENVIRON["_RO"] == "<=" ? (a > 0 && a <= b) : a >= b) }' </dev/null
}
# "TLS 1.2 or newer" for a key that lists protocols (ssl_protocols TLSv1.2 TLSv1.3): the oldest one it lets in counts.
rset_tls_list() { local k=${RSET_KEY[$1],,}; k=${k##*/}; [[ ${RSET_BOUND[$1]} == ">=" && ${RSET_VAL[$1],,} =~ ^(tls|ssl)v[0-9.]+$ ]] && [[ $k =~ (ssl|tls)([-_]mandatory)?[-_]?(proxy)?protocols?$ || ${RSET_SHAPE[$1]}:$k == ini:*tls_version ]]; }
rset_tls_meets() { # KEY PRESENT N
  _RK=${1,,} _RP=${2,,} _RN=${3,,} LC_ALL=C awk 'function ver(t) { if (t !~ /^(ssl|tls)v[0-9.]+$/) return 0; t = (t ~ /^ssl/ ? "0." : "1.") substr(t, 5) ; if (t ~ /^1[.]1[.]/) sub(/^1[.]1/, "1", t); else if (t == "1.1") t = "1.0"; return substr(t, 1, 1) * 10 + substr(t, 3, 1) }
    function all(b,   x) { split("3 10 11 12 13", A, " "); for (x in A) ON[A[x]] = b }
    BEGIN { p = ENVIRON["_RP"]; gsub(/["\047]/, "", p); min = ver(ENVIRON["_RN"]); if (!min) exit 1
      if (sub(/^>=/, "", p)) { sub(/,.*$/, "", p); exit !(ver(p) >= min) }
      n = split(p, T, /[ \t,:]+/); one = ENVIRON["_RK"] ~ /sslprotocol$|sslproxyprotocol$/
      for (i = 1; i <= n; i++) { t = T[i]; if (t == "") continue; s = ""; if (t ~ /^[-+!]/) { s = substr(t, 1, 1); t = substr(t, 2) }
        if ((s == "-" || s == "!") && !seen) all(1)
        seen = 1
        if (t == "all" || t == "sslv23") { all(s != "-" && s != "!"); continue }
        v = ver(t); if (!v) exit 1
        if (s == "" && one) all(0)   # Apache: a name without + stands for itself alone
        ON[v] = (s != "-" && s != "!") }
      for (v in ON) if (ON[v]) { if (v + 0 < min) exit 1; ok = 1 } exit !ok }' </dev/null
}
rset_tls_want() { # entry -> the list to write
  local n=${RSET_VAL[$1]} k=${RSET_KEY[$1],,} v l=(); k=${k##*/}
  [[ ${RSET_ED[$1]} == eqp ]] && { echo ">=$n"; return; }
  for v in TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; do (( ${#l[@]} )) || [[ ${n,,} == "${v,,}" || ( $v == TLSv1 && ${n,,} =~ ^(ssl.*|tlsv1.0)$ ) ]] && l+=("$v"); done
  case $k in sslprotocol|sslproxyprotocol) echo "-all ${l[*]/#/+}" ;; *tls_version) (IFS=,; echo "${l[*]}") ;; tls-protocols) echo "\"${l[*]}\"" ;; *) echo "${l[*]:-$n}" ;; esac
}
rset_regex() { sed 's/[][().*+?^${}|\\]/\\&/g' <<<"${1,,}"; }   # text -> a pattern that means just this text
# rset_dress SHAPE PRESENT VALUE: VALUE as the format wants it. A present value in quotes stays in quotes.
rset_dress() {
  local s=$1 old=$2 v=$3 q=""
  [[ $old == \"*\" || $old == \'*\' ]] && q=${old:0:1} && { old=${old:1:${#old}-2}; [[ ${old//\\$q/} == *"$q"* ]] && q=""; }   # "a" "b": two words
  case $s in
    json) if [[ $v == \"*\" || $v == \[* || $v == \{* ]]; then echo "$v"; return; fi
      if [[ -z $q ]]; then case ${v,,} in yes|on|true) echo true; return ;; no|off|false) echo false; return ;; null) echo null; return ;; esac
        [[ $v =~ ^-?[0-9]+([.][0-9]+)?$ ]] && { echo "$v"; return; }; fi
      v=${v//\\/\\\\}; echo "\"${v//\"/\\\"}\"" ;;
    yaml) if [[ $v == \"*\" || $v == \'*\' || $v == \[* || $v == \{* ]]; then echo "$v"
      elif [[ $q == \" && $v != *[\"\\]* ]]; then echo "\"$v\""
      elif [[ $q == \' || $v == *': '* || $v == *' #'* || $v == *: || $v == [\*\&\!%@\`\|\>\?,\#:\"\']* || $v == '- '* ]]; then echo "'${v//\'/\'\'}'"
      else echo "$v"; fi ;;
    php) if [[ $v == \"*\" || $v == \'*\' || $v == *\(* || $v == \[* || $v == \$* ]]; then echo "$v"; return; fi
      if [[ -z $q ]]; then case ${v,,} in yes|on|true) echo true; return ;; no|off|false) echo false; return ;; null) echo null; return ;; esac
        [[ $v =~ ^-?[0-9]+([.][0-9]+)?$ || $v =~ ^[A-Z][A-Z0-9_]+$ ]] && { echo "$v"; return; }; fi
      echo "'${v//\'/\\\'}'" ;;
    xml) q=""; while [[ $v == *'&'* ]]; do   # an & that starts no entity
        q+=${v%%'&'*}; v=${v#*'&'}; if [[ $v =~ ^([a-zA-Z]+|#[0-9]+)\; ]]; then q+="&"; else q+="&amp;"; fi; done
      q=$q$v; q=${q//</"&lt;"}; [[ ${4:-} == *@* ]] && q=${q//\"/"&quot;"}; echo "$q" ;;
    sh) if [[ $v == \"*\" || $v == \'*\' || $v != *[\"\'\`\\]* ]]; then echo "$v"   # a $ stays as the README has it
      elif [[ $v != *\'* ]]; then echo "'$v'"
      else v=${v//\\/\\\\}; v=${v//\"/\\\"}; echo "\"${v//\`/\\\`}\""; fi ;;
    lua) if [[ $v == \"*\" || $v == \'*\' || $v == \{* || $v != *[\"\\]* ]]; then echo "$v"; else v=${v//\\/\\\\}; echo "\"${v//\"/\\\"}\""; fi ;;
    *) if [[ -n $q && $v == *"$q"* && $v != "$q"*"$q" && $v != \{* ]]; then echo "$q${v//"$q"/\\"$q"}$q"; else echo "$v"; fi ;;
  esac
}

# ---------- a hardener leaves the README's settings alone ----------
# Each of them sets what it thinks right in every run; without this a key both name would change twice in each run.
rset_text() { # entry file -> what FILE says about it now
  local i=$1 f=$2 v sh=${RSET_ED[$1]}
  case ${RSET_ACT[i]} in
    set) _app_x "$sh" all "$f" "${RSET_KEY[i]}" 2>/dev/null ;;
    add|drop) v=$(_app_x "$sh" all "$f" "${RSET_KEY[i]}" 2>/dev/null); if [[ -z ${RSET_VAL[i]} || ${RSET_VAL[i]} == '*' ]]; then echo "$v"; else grep -cF -- "${RSET_VAL[i]}" <<<"$v"; fi ;;
    rc|rcdrop) _app_x sh get "$f" "${RSET_KEY[i]}" 2>/dev/null ;;
    arg|argdrop) v=$(_app_x sh get "$f" "${RSET_WHERE[i]##*:}" 2>/dev/null); _app_args get "$v" "${RSET_KEY[i]}" ;;
  esac
}
rset_on() { # entry file: it is about this file
  if [[ -n ${RSET_ERR[$1]} ]]; then return 1; fi
  case ${RSET_ACT[$1]} in mode|owner|closes|prop) return 1 ;; esac
  case ${RSET_WHERE[$1]} in rc|rc:*) [[ $2 == /etc/rc.conf || $2 == /etc/rc.conf.local || $2 == */rc.conf.d/* ]] ;; unit) return 1 ;; *) [[ ${RSET_REAL[$1]} == "$2" ]] ;; esac
}
rset_moved() { # file before after -> 0 and REPLY = the key, when AFTER says something else about a setting of the README
  local i; (( RSET_SELF || ! ${#RSET_ACT[@]} )) && return 1
  for i in "${!RSET_ACT[@]}"; do rset_on "$i" "$1" || continue
    [[ $(rset_text "$i" "$2") == "$(rset_text "$i" "$3")" ]] || { REPLY=${RSET_KEY[i]}; return 0; }; done
  return 1
}
rset_left() { (( ${_APP_REPLAY:-0} )) || info "$APP_TITLE: $1 is in README_SETTINGS and left to it"; }
rset_arg_kept() { # where "option": README_SETTINGS sets it (for unit: also "[Service]Key")
  local i o; (( RSET_SELF || ! ${#RSET_ACT[@]} )) && return 1
  for i in "${!RSET_ACT[@]}"; do
    [[ -z ${RSET_ERR[i]} && ${RSET_WHERE[i]} == "$1" ]] || continue
    if [[ $1 == unit ]]; then o=$(rset_units "${RSET_SVC[i]}") && [[ " $o " == *" $APP_UNIT "* || " ${RSET_SVC[i]} " == *" $APP_UNIT "* ]] || continue; fi
    [[ "|$2|" == *"|${RSET_KEY[i]}|"* || $2 == "[Service]${RSET_KEY[i]}" ]] && { rset_left "$1: ${RSET_KEY[i]}"; return 0; }
  done; return 1
}
rset_perm_kept() { # file mode owner group new-mode new-owner new-group -> REPLY = the new ones, without what the README sets
  local i m=$5 o=$6 g=$7
  if (( ! RSET_SELF )); then for i in "${!RSET_ACT[@]}"; do
    [[ -z ${RSET_ERR[i]} && ${RSET_REAL[i]} == "$1" ]] || continue
    case ${RSET_ACT[i]} in mode) m=$2 ;; owner) [[ ${RSET_VAL[i]} == :* ]] || o=$3; [[ ${RSET_VAL[i]} == *:* ]] && g=$4 ;; esac
  done; fi
  REPLY="$m $o $g"
}
# rset_merge FILE BEFORE AFTER: AFTER without those of its changes that touch a setting of the README
rset_merge() {
  local d n h bad=" " t; rset_moved "$1" "$2" "$3" || return 0
  local k=$REPLY; d=$(mktemp "$_APP_T/d.XXXXXX") && t=$(mktemp "$_APP_T/d.XXXXXX") || return 1
  # neighbouring lines that were changed one for one count as single changes
  diff "$2" "$3" | awk 'function flush(   i) { if (h == "") return
      if (o && o == w) for (i = 1; i <= o; i++) print (a + i - 1) "c" (b + i - 1) "\n" O[i] "\n---\n" N[i]
      else { print h; for (i = 1; i <= o; i++) print O[i]; if (o && w) print "---"; for (i = 1; i <= w; i++) print N[i] }
      h = "" }
    /^[0-9]/ { flush(); h = $0; o = w = 0; a = $0 + 0; b = $0; sub(/^[0-9,]+[acd]/, "", b); b += 0; next } /^</ { O[++o] = $0 } /^>/ { N[++w] = $0 } END { flush() }' >"$d"; n=$(grep -c '^[0-9]' "$d")
  if (( n <= 100 )); then
    for (( h = 1; h <= n; h++ )); do rset_hunks "$d" "$2" only " $h " >"$t"; rset_moved "$1" "$2" "$t" && bad+="$h "; done
    rset_hunks "$d" "$2" without "$bad" >"$t"; rset_moved "$1" "$2" "$t" && cat "$2" >"$t"
  else cat "$2" >"$t"; fi
  [[ -s $t || ! -s $3 ]] || cat "$2" >"$t"   # diff or awk died: the file as it was, never an empty one
  cp "$t" "$3"; rm -f "$d" "$t"; rset_left "$1: $k"
}
rset_hunks() { # output-of-diff old only|without " 1 3 " -> old with those changes made
  _HW=$3 _HL=$4 LC_ALL=C awk 'function use(h) { return (index(ENVIRON["_HL"], " " h " ") > 0) == (ENVIRON["_HW"] == "only") }
    FILENAME == ARGV[1] { if ($0 ~ /^[0-9]/) { h++; k = $0; sub(/[0-9,]+$/, "", k); k = substr(k, length(k)); x = $0; sub(/[acd].*$/, "", x); split(x, a, ","); if (a[2] == "") a[2] = a[1]
          if (use(h)) { if (k != "a") for (i = a[1]; i <= a[2]; i++) CUT[i] = 1; at = (k == "a") ? a[1] + 0 : a[2] + 0 } }
        else if ($0 ~ /^> / && use(h)) ADD[at] = ADD[at] substr($0, 3) "\n"
        next }
    FNR == 1 { printf "%s", ADD[0] }
    { m = 1; if (!(FNR in CUT)) print; printf "%s", ADD[FNR] }
    END { if (!m) printf "%s", ADD[0] }' "$1" "$2"
}

# ---------- which service, and its own config test ----------
declare -gA RSET_UNITS=()
rset_units() { # SERVICE -> its units or rc.d scripts; 1 when one of the names is not known here
  local n u out=""
  for n in ${1//,/ }; do
    n=${n%.service}
    if [[ $APP_OS == freebsd ]]; then if svc_exists "$n"; then u=$n; else u=$(svc_key "$n"); svc_exists "$u" || return 1; fi
    else
      if [[ $n == *\** ]] || _app_exists "$n"; then u=$n; else u=$(resolve_unit "$n"); [[ -n $u ]] || return 1; fi
      # postfix, postgresql, tor and openvpn only stand for the units that run: "active", also when the program is down.
      if [[ $u != *[@*]* && $(systemctl show -p Type --value "$u.service" 2>/dev/null) == oneshot ]] && systemctl list-units --all --plain --no-legend "$u@*.service" 2>/dev/null | grep -q .; then u="$u@*"; fi
    fi
    out+="${out:+ }$u"
  done
  echo "$out"
}
rset_cmd() { local c; for c; do command -v "$c" >/dev/null 2>&1 && { echo "$c"; return 0; }; done; return 1; }
rset_check() { # "names and units" -> the command that tests the settings of that program; nothing when none is known
  local s c m=$APP_ETC
  for s in $1; do
    s=${s%%@*}; s=${s,,}
    case $s in
      postfix) rset_cmd postfix >/dev/null && echo rset_ck_postfix ;;
      nginx) rset_cmd nginx >/dev/null && echo "nginx -t" ;;
      haproxy) c=$(app_file $m/haproxy/haproxy.cfg $m/haproxy.conf $m/haproxy.cfg) && rset_cmd haproxy >/dev/null && echo "haproxy -c -f $c" ;;
      apache|apache2|apache24|httpd) c=$(rset_cmd apache2ctl apachectl httpd) && echo "$c configtest" ;;
      ssh|sshd|openssh) echo rset_ck_sshd ;;
      bind9|named|bind) rset_cmd named-checkconf >/dev/null && echo "named-checkconf" ;;
      unbound) rset_cmd unbound-checkconf >/dev/null && echo "unbound-checkconf" ;;
      local_unbound) rset_cmd local-unbound-checkconf >/dev/null && echo "local-unbound-checkconf" ;;
      nsd) c=$(app_file $m/nsd/nsd.conf) && rset_cmd nsd-checkconf >/dev/null && echo "nsd-checkconf $c" ;;
      dovecot) rset_cmd dovecot >/dev/null && echo "dovecot -n" ;;
      exim|exim4) rset_cmd exim4 exim >/dev/null && echo rset_ck_exim ;;
      squid) rset_cmd squid >/dev/null && echo "squid -k parse" ;;
      smbd|nmbd|winbind|samba|samba-ad-dc|samba_server) rset_cmd testparm >/dev/null && echo rset_ck_samba ;;
      proftpd) rset_cmd proftpd >/dev/null && echo "proftpd -t" ;;
      prosody) rset_cmd prosodyctl >/dev/null && echo rset_ck_prosody ;;
      chrony|chronyd) c=$(app_file $m/chrony/chrony.conf $m/chrony.conf) && rset_cmd chronyd >/dev/null && echo "chronyd -p -f $c" ;;
      opendkim|milter-opendkim) c=$(app_file $m/opendkim.conf $m/mail/opendkim.conf) && rset_cmd opendkim >/dev/null && echo "rset_ck_opendkim $c" ;;
      dnsmasq) rset_cmd dnsmasq >/dev/null && echo "dnsmasq --test" ;;
      isc-dhcp-server|isc-dhcpd|dhcpd) c=$(app_file $m/dhcp/dhcpd.conf $m/dhcpd.conf) && rset_cmd dhcpd >/dev/null && echo "dhcpd -t -cf $c" ;;
      kea-dhcp4-server|kea-dhcp4) c=$(app_file $m/kea/kea-dhcp4.conf) && rset_cmd kea-dhcp4 >/dev/null && echo "kea-dhcp4 -t $c" ;;
      keepalived) rset_cmd keepalived >/dev/null && echo "keepalived -t" ;;
      freeradius|radiusd) c=$(rset_cmd freeradius radiusd) && echo "$c -CX" ;;
      lighttpd) c=$(app_file $m/lighttpd/lighttpd.conf) && rset_cmd lighttpd >/dev/null && echo "lighttpd -tt -f $c" ;;
      rsyslog|rsyslogd) rset_cmd rsyslogd >/dev/null && echo "rsyslogd -N1" ;;
      syslog-ng) rset_cmd syslog-ng >/dev/null && echo "syslog-ng -s" ;;
      fail2ban) rset_cmd fail2ban-client >/dev/null && echo "fail2ban-client -t" ;;
      php*-fpm) c=${s#php}; c=$(rset_cmd "php-fpm${c%-fpm}" php-fpm) && echo "$c -t" ;;
      php-fpm|php_fpm) c=$(rset_cmd php-fpm) && echo "$c -t" ;;
      monit) rset_cmd monit >/dev/null && echo "monit -t" ;;
      collectd) rset_cmd collectd >/dev/null && echo "collectd -t" ;;
      cups|cupsd) rset_cmd cupsd >/dev/null && echo "cupsd -t" ;;
      tor) rset_cmd tor >/dev/null && echo "tor --verify-config" ;;
      ngircd) rset_cmd ngircd >/dev/null && echo "ngircd --configtest" ;;
      icinga2) rset_cmd icinga2 >/dev/null && echo "icinga2 daemon -C" ;;
      nagios4|nagios|nagios3) c=$(app_file $m/nagios4/nagios.cfg $m/nagios/nagios.cfg) && s=$(rset_cmd nagios4 nagios) && echo "$s -v $c" ;;
      conserver|conserver-server) c=$(app_file $m/conserver/conserver.cf $m/conserver.cf) && rset_cmd conserver >/dev/null && echo "conserver -S -C $c" ;;
      prometheus) c=$(app_file $m/prometheus/prometheus.yml $m/prometheus.yml) && rset_cmd promtool >/dev/null && echo "promtool check config $c" ;;
      caddy) c=$(app_file $m/caddy/Caddyfile) && rset_cmd caddy >/dev/null && echo "caddy validate --config $c" ;;
      *) continue ;;
    esac
    return 0
  done
  return 0
}
rset_ck_files() { # files that a general reader can test, when the program itself has no test
  local i f out=""
  for i in "${RSET_CUR[@]}"; do f=${RSET_REAL[i]}; [[ -f $f && $out != *" $f"* ]] || continue
    case ${RSET_SHAPE[i]} in
      sh) out+="${out:+ && }sh -n $(printf %q "$f")" ;;
      php) rset_cmd php >/dev/null && out+="${out:+ && }php -l $(printf %q "$f")" ;;
      xml) rset_cmd xmllint >/dev/null && out+="${out:+ && }xmllint --noout $(printf %q "$f")" ;;
    esac; done
  echo "$out"
}
rset_ours() { local i k; for i in "${RSET_CUR[@]}"; do [[ ${RSET_ACT[i]} == set || ${RSET_ACT[i]} == add ]] && { k=${RSET_KEY[i]##*]}; echo "${k##*/}"; }; done; }
# rset_test COMMAND...: the program's own test. Many end with "all is well" although they have just said that they do not know a
# key or that its value is none: such a line about one of our keys counts as refused.
rset_test() {
  local o rc k; o=$(timeout 90 "$@" 2>&1 </dev/null); rc=$?; printf '%s\n' "$o"; (( rc )) && return $rc
  while IFS= read -r k; do [[ -n $k ]] && grep -wF -- "$k" <<<"$o" | grep -vi deprecated | rset_warn_words "$k" && return 1; done < <(rset_ours); return 0
}
rset_warn_words() { # KEY, lines on stdin -> the lines that hold a warning word outside the key's own name (ignore_unknown_nameservers, a program echoing the line it reads, is no warning)
  awk -v k="$1" '{ l = $0; while ((i = index(l, k)) > 0) l = substr(l, 1, i - 1) " " substr(l, i + length(k))
    if (tolower(l) ~ /(unknown|unrecogni[sz]ed|invalid|not a valid|not valid|unused parameter|ignoring|syntax error)/) { print; n++ } } END { exit !n }'
}
# These need more than one command.
rset_ck_postfix() {
  local o k; o=$(postconf -c "$(app_file "$APP_ETC/postfix")" 2>&1 >/dev/null); postfix check || return 1
  while IFS= read -r k; do grep -E "(unused parameter: |parameter |bad numerical configuration: |bad .*: )$k *(=|:|$)" <<<"$o" && return 1; done < <(rset_ours); return 0
}
rset_ck_samba() {
  local o k; o=$(testparm -s 2>&1 >/dev/null) || { echo "$o"; return 1; }
  while IFS= read -r k; do grep -iE "(unknown parameter encountered: \"$k\"|WARNING:.*\"$k\"|value for .*$k)" <<<"$o" | grep -vi 'deprecated' && return 1; done < <(rset_ours); return 0
}
rset_ck_opendkim() { # FILE: tested as the account the filter runs as; run by root it refuses a key that this account owns (RequireSafeKeys)
  local u=""
  u=$(awk 'tolower($1) == "userid" { print $2; exit }' "$1" 2>/dev/null); u=${u%%:*}
  [[ -z $u && $APP_OS == freebsd ]] && { u=$(_app_rc_get milteropendkim_uid 2>/dev/null); u=${u:-mailnull}; }
  [[ -n $u ]] && id "$u" >/dev/null 2>&1 || u=""
  opendkim -n ${u:+-u "$u"} -x "$1"
}
# rset_ck_sshd: sshd -t; once the new files are in place (_APP_INFLIGHT) also sshd -T: each README value of the changes being tried
# must be the one in effect. sshd itself says how it writes a value: sshd -T -o KEY=VALUE. Why it failed goes to sshd-said, for
# rset_group to say in red once the files are back.
rset_ck_sshd() {
  local p=sshd o rc t i k v w op bad=0; [[ $APP_OS == freebsd ]] && p=$(ssh_prog)
  [[ $APP_OS == linux && ! -d /run/sshd ]] && install -d -m 755 /run/sshd   # the service makes it only while it runs
  o=$(PATH=$PATH:/usr/sbin command "$p" -t 2>&1); rc=$?; [[ -n $o ]] && printf '%s\n' "$o"
  if (( rc )); then (( ${_APP_INFLIGHT:-0} )) && echo "sshd -t refuses the new settings ($(tail -1 <<<"$o" | tr -d '\r' | sed -E 's/ line ([0-9]+): /, line \1 - /'))" >>"$_APP_T/sshd-said"; return $rc; fi
  (( ${_APP_INFLIGHT:-0} )) || return 0
  t=$(PATH=$PATH:/usr/sbin command "$p" -T 2>/dev/null) && [[ -n $t ]] || return 0
  for op in "${_APP_OP[@]}"; do
    [[ $op =~ ^rset_put\ ([0-9]+) ]] || continue; i=${BASH_REMATCH[1]}
    [[ ${RSET_ACT[i]} == set && ${RSET_REAL[i]} == */ssh/sshd_config* ]] || continue
    k=${RSET_KEY[i]}; w=${RSET_VAL[i]}; [[ $k == */* || $k == *]* || ${k,,} =~ $_APP_REPEAT || $w == - || $w == [+^-]* ]] && continue
    v=$(awk -v k="${k,,}" '$1 == k { $1 = ""; print substr($0, 2); exit }' <<<"$t"); [[ -n $v ]] || continue
    w=$(PATH=$PATH:/usr/sbin command "$p" -T -o "$k=$w" 2>/dev/null | awk -v k="${k,,}" '$1 == k { $1 = ""; print substr($0, 2); exit }'); [[ -n $w ]] || continue
    if [[ -n ${RSET_BOUND[i]} ]]; then rset_meets "${RSET_BOUND[i]}" "$v" "$w" && continue; else [[ $v == "$w" ]] && continue; fi
    echo "sshd -T: $k is $v in effect, not the README's ${RSET_BOUND[i]}$w"
    echo "sshd -T shows $k $v in effect, not the README's ${RSET_BOUND[i]}$w (another file sshd reads wins)" >>"$_APP_T/sshd-said"; bad=1
  done
  return $bad
}
rset_ck_exim() {
  local t rc p; p=$(rset_cmd exim4 exim)
  command -v update-exim4.conf >/dev/null || { "$p" -bV; return; }
  t=$(mktemp) || return 1; update-exim4.conf -o "$t" && chmod 644 "$t" && "$p" -C "$t" -bV; rc=$?; rm -f "$t"; return $rc
}
rset_ck_prosody() { # it warns about much that is no mistake; only what it cannot read counts
  local o; o=$(prosodyctl check config 2>&1); echo "$o"; ! grep -qiE "couldn't load|syntax error|unexpected symbol|error loading|expected near" <<<"$o"
}

# ---------- kernel settings (sysctl) ----------
# A "KEY | VALUE" entry for /etc/sysctl.conf or /etc/sysctl.d/*.conf (FreeBSD: /etc/sysctl.conf, sysctl.conf.local) is asked of
# the kernel itself: a key it knows goes into the file when the file lacks it, and is set live; a file sysctl reads later at
# boot that sets it otherwise is named and corrected; a key the kernel does not know is refused. Without the kernel to ask
# (the config check of another machine) the name alone tells it.
RSET_SYSCTL_RE='^(net|kernel|fs|vm|security|kern|hw|dev|debug|user)[.][A-Za-z0-9_.%@:-]*[A-Za-z0-9_]$'
RSET_SYSCTL_WHY=""
rset_sysctl_file() { # path: a file sysctl reads at boot, which README_SETTINGS may write
  if [[ ${APP_OS:-linux} == freebsd ]]; then [[ $1 == /etc/sysctl.conf || $1 == /etc/sysctl.conf.local ]]
  else [[ $1 == /etc/sysctl.conf || $1 =~ ^/etc/sysctl\.d/[^/]+\.conf$ ]]; fi
}
rset_sysctl_name() { [[ $1 =~ $RSET_SYSCTL_RE ]]; }   # KEY: written like a kernel setting
rset_sysctl_here() { # the kernel of this machine is the one the entries are for (not: --os freebsd on Linux)
  local u; u=$(uname -s 2>/dev/null); [[ ${APP_OS:-linux} == freebsd && $u == FreeBSD || ${APP_OS:-linux} == linux && $u == Linux ]]
}
rset_sysctl_norm() { # value -> without quotes, its blanks and tabs as single spaces (sysctl -n shows lists with tabs)
  local v=$1 a=(); [[ $v == \"*\" || $v == \'*\' ]] && v=${v:1:${#v}-2}; read -ra a <<<"${v//$'\t'/ }"; echo "${a[*]-}"
}
rset_sysctl_now() { # KEY -> the running value; 1 when the kernel has no such key
  local v p=/proc/sys/${1//.//}
  if command -v sysctl >/dev/null 2>&1; then v=$(sysctl -n "$1" 2>/dev/null) || { [[ ${APP_OS:-linux} == linux && -e $p ]] || return 1; v=$(cat "$p" 2>/dev/null); }
  elif [[ ${APP_OS:-linux} == linux && -e $p ]]; then v=$(cat "$p" 2>/dev/null)
  else return 1; fi
  rset_sysctl_norm "$v"
}
rset_sysctl_known() { # KEY; 1: RSET_SYSCTL_WHY says why not
  RSET_SYSCTL_WHY=""
  if rset_sysctl_here; then
    rset_sysctl_now "$1" >/dev/null && return 0
    RSET_SYSCTL_WHY="the running kernel has no setting $1 (sysctl -n $1 finds none): check the name; a setting of a kernel module is there only while the module is loaded"; return 1
  fi
  rset_sysctl_name "$1" && return 0
  RSET_SYSCTL_WHY="$1 is no name of a kernel setting (they start with net., kernel., fs., vm., security., kern., hw., dev., debug. or user.): check the name"; return 1
}
rset_sysctl_wx() { # KEY VALUE; 1: RSET_SYSCTL_WHY says why not. FreeBSD: allow_wx=0 while an nxstack reads 0 (an executable
  # stack still asked for) makes the kernel refuse every new process; such an entry is neither written nor set live
  local x n
  [[ $APP_OS == freebsd && $1 =~ ^kern\.elf(32|64)\.allow_wx$ && $(rset_sysctl_norm "$2") == 0 ]] && rset_sysctl_here || return 0
  for x in kern.elf64.nxstack kern.elf32.nxstack; do
    n=$(rset_sysctl_now "$x") || continue
    [[ $n == 0 ]] && { RSET_SYSCTL_WHY="$1=0 is not made while $x reads 0: with an executable stack still asked for, the kernel would refuse every new process - set $x=1 first (by hand), then run this again"; return 1; }
  done; return 0
}
rset_sysctl_ok() { # entry value: the value meets the entry
  local v w; v=$(rset_sysctl_norm "$2"); w=$(rset_sysctl_norm "${RSET_VAL[$1]}")
  if [[ -n ${RSET_BOUND[$1]} ]]; then rset_meets "${RSET_BOUND[$1]}" "$v" "$w"; else [[ $v == "$w" ]]; fi
}
rset_sysctl_order() { # FILE -> the files sysctl reads at boot, in that order, FILE among them also when it is not there yet
  [[ $APP_OS == freebsd ]] && { printf '%s\n' /etc/sysctl.conf /etc/sysctl.conf.local; return 0; }
  local f n new=(); local -A seen=()
  [[ $1 == /etc/sysctl.d/* ]] && new=("$1")
  # systemd-sysctl: every *.conf of these folders by its name; one in an earlier folder hides one of the same name in a later one
  for f in "${new[@]}" /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf; do
    [[ -e $f || $f == "${new[0]:-}" ]] || continue
    n=${f##*/}; [[ -n ${seen[$n]:-} ]] && continue; seen[$n]=1; printf '%s\t%s\n' "$n" "$f"
  done | LC_ALL=C sort -t$'\t' -k1,1 -s | cut -f2-
  # sysctl --system reads /etc/sysctl.conf last; at boot it is read through the link 99-sysctl.conf
  [[ -L /etc/sysctl.d/99-sysctl.conf && $(_app_real /etc/sysctl.d/99-sysctl.conf) == /etc/sysctl.conf ]] || echo /etc/sysctl.conf
}
rset_sysctl_later() { # entry -> the files sysctl reads after the entry's file
  local f after=0 me=${RSET_REAL[$1]}
  while IFS= read -r f; do
    if [[ $(_app_real "$f") == "$me" ]]; then after=1; continue; fi
    (( after )) && [[ -f $f ]] && echo "$f"
  done < <(rset_sysctl_order "${RSET_FILE[$1]}")
  return 0
}
rset_sysctl_live() { # KEY VALUE OLD: the running kernel gets VALUE
  if [[ $APP_OS == freebsd ]]; then sysctl "$1=$2"
  elif command -v sysctl >/dev/null 2>&1; then sysctl -w "$1=$2"
  else printf '%s\n' "$2" >"/proc/sys/${1//.//}"; fi
}
rset_sysctl_back() { rset_sysctl_live "$1" "$3"; }   # KEY VALUE OLD: back to OLD
rset_sysctl_do() { # entry: after its file - later files that set the key otherwise, and the running kernel
  local i=$1 k=${RSET_KEY[$1]} v f x now ed
  v=$(rset_sysctl_norm "${RSET_VAL[$1]}")
  while IFS= read -r f; do
    ed=$(rset_editor eq "$f")
    while IFS= read -r x; do
      rset_sysctl_ok "$i" "$x" && continue
      info "$APP_TITLE: $f sets $k = $x and is read after ${RSET_FILE[i]} at boot, so its value would count: it gets $v too"
      app_set "$ed" "$f" "$k" "$v" "README_SETTINGS: read after ${RSET_FILE[i]}"; break
    done < <(_app_x "$ed" all "$(_app_now "$f")" "$k" 2>/dev/null)
  done < <(rset_sysctl_later "$i")
  now=$(rset_sysctl_now "$k") || now="(not set)"
  rset_sysctl_ok "$i" "$now" || app_do "$k: running $now -> $v (sysctl, now)" rset_sysctl_live rset_sysctl_back "$k" "$v" "$now"
  return 0
}

# ---------- other files of the program that win over the one the README names ----------
# A program that reads a folder besides its main file takes the value it reads last (sshd: first). The README's value in the
# named file is then not in effect when such a file sets the key otherwise: that file is corrected too (the same test of the
# value: exact, <=, >=; "- KEY" takes the line out there as well). Only the programs below, whose read order is known; for
# every other one rset_elsewhere names the other file and changes nothing.
#   PROGRAM | MAIN FILE | FOLDERS | GLOB | ORDER | HOW | BLOCK
#   ORDER  last: the value read last counts. first: the value read first (sshd)
#   HOW    include: the main file reads the folder at its include line; what stands above that line is read before the folder
#          names: the folder after the whole main file, when the main file names it (PowerDNS include-dir)
#          always: every file of the folder by its name, the main file among them
#   BLOCK  the block of the main file inside which the folder's files are read (nginx: http/server_tokens there is
#          server_tokens in conf.d/x.conf); - for none
#   %n     the name of a systemd unit (x.service); a drop-in of an earlier folder hides one of the same name in a later folder
RSET_LATER=(
  'sshd          | /etc/ssh/sshd_config            | /etc/ssh/sshd_config.d         | *.conf | first | include | -'
  'nginx         | /etc/nginx/nginx.conf           | /etc/nginx/conf.d              | *.conf | last  | include | http'
  'nginx         | /usr/local/etc/nginx/nginx.conf | /usr/local/etc/nginx/conf.d    | *.conf | last  | include | http'
  'apt-cacher-ng | /etc/apt-cacher-ng/acng.conf    | /etc/apt-cacher-ng             | *.conf | last  | always  | -'
  'pdns          | /etc/powerdns/pdns.conf         | /etc/powerdns/pdns.d           | *.conf | last  | names   | -'
  'pdns          | /usr/local/etc/pdns/pdns.conf   | /usr/local/etc/pdns/pdns.d     | *.conf | last  | names   | -'
  'systemd       | /etc/systemd/system/%n /run/systemd/system/%n /usr/lib/systemd/system/%n /lib/systemd/system/%n | /etc/systemd/system/%n.d /run/systemd/system/%n.d /usr/lib/systemd/system/%n.d /lib/systemd/system/%n.d | *.conf | last | always | -'
)
RSET_UNIT_NAME='^[A-Za-z0-9@_.:-]+[.](service|socket|timer)$'
RL_MAIN=""; RL_DIRS=(); RL_GLOB=""; RL_ORDER=""; RL_HOW=""; RL_BLOCK=""
rset_later_find() { # path -> RL_*: the program of the table that reads it; 1: none
  local e f=() m d x n=""
  for e in "${RSET_LATER[@]}"; do
    IFS='|' read -ra f <<<"$e"; for x in "${!f[@]}"; do rset_trim "${f[x]}"; f[x]=$REPLY; done
    RL_GLOB=${f[3]}; RL_ORDER=${f[4]}; RL_HOW=${f[5]}; RL_BLOCK=${f[6]}; [[ $RL_BLOCK == - ]] && RL_BLOCK=""; RL_MAIN=""; RL_DIRS=()
    if [[ ${f[1]} == *%n* ]]; then   # a unit, or one of its drop-ins
      n=""; for m in ${f[1]}; do [[ ${1%/*} == "${m%/*}" && ${1##*/} =~ $RSET_UNIT_NAME ]] && n=${1##*/}; done
      for d in ${f[2]}; do x=${d%/*}; [[ ${1%/*} == "$x/"* && ${1%/*} =~ ^$x/([^/]+)[.]d$ && ${BASH_REMATCH[1]} =~ $RSET_UNIT_NAME ]] && n=${BASH_REMATCH[1]}; done
      [[ -n $n ]] || continue
      for m in ${f[1]}; do m=${m//%n/$n}; [[ -f $m ]] && { RL_MAIN=$m; break; }; done
      for d in ${f[2]}; do RL_DIRS+=("${d//%n/$n}"); done
    else
      RL_MAIN=${f[1]}; RL_DIRS=("${f[2]}")
      # shellcheck disable=SC2053
      [[ $1 == "$RL_MAIN" ]] || { [[ ${1%/*} == "${f[2]}" ]] && [[ ${1##*/} == $RL_GLOB ]]; } || continue
    fi
    return 0
  done
  return 1
}
rset_later_line() { # file key first|last -> the number of the line that sets KEY there (the first or the last one); 1: none
  local k=${2##*]}; k=${k##*/}
  _RK=${k,,} _RW=$3 LC_ALL=C awk '{ t = $0; sub(/^[ \t]+/, "", t) } t ~ /^(#|;|\/\/)/ { next }
    { w = tolower(t); sub(/[ \t=:;{].*$/, "", w); if (w == ENVIRON["_RK"]) { n = FNR; if (ENVIRON["_RW"] == "first") exit } } END { if (!n) exit 1; print n }' "$1"
}
rset_later_inc() { # -> the number of the main file's line that reads the folder (HOW include); 1: none, the folder is not read
  local d=${RL_DIRS[0]}
  _RD=$d _RB=${d##*/} LC_ALL=C awk '{ t = $0; sub(/^[ \t]+/, "", t) } tolower(t) ~ /^include[ \t]/ && (index(t, ENVIRON["_RD"] "/") || index(t, ENVIRON["_RB"] "/") == 9 || index(t, " " ENVIRON["_RB"] "/")) { print FNR; f = 1; exit } END { exit !f }' "$(_app_now "$RL_MAIN")"
}
rset_later_dir() { # -> the folder's files in the order the program reads them
  local d f n; local -A seen=()
  for d in "${RL_DIRS[@]}"; do for f in "$d"/$RL_GLOB; do
    [[ -f $f ]] || continue; n=${f##*/}; [[ -n ${seen[$n]:-} ]] && continue; seen[$n]=1; printf '%s\t%s\n' "$n" "$f"; done; done | LC_ALL=C sort -t$'\t' -k1,1 -s | cut -f2-
}
rset_later() { # entry -> "FILE<tab>KEY" for each file that wins over the entry's own file (for "- KEY": every other file it reads)
  local i=$1 r=${RSET_REAL[$1]} k=${RSET_KEY[$1]} km kd f inc=0 me x pos seq=() keys=() n j
  rset_later_find "$r" || return 0
  [[ -f $RL_MAIN ]] || return 0
  # the key as the main file and as the folder's files have it
  if [[ $r == "$RL_MAIN" ]]; then km=$k; kd=$k; [[ -n $RL_BLOCK ]] && { [[ $k == "$RL_BLOCK/"* ]] && kd=${k#"$RL_BLOCK/"} || kd=""; }
  else kd=$k; km=$k; [[ -n $RL_BLOCK ]] && km=$RL_BLOCK/$k; fi
  case $RL_HOW in
    include) inc=$(rset_later_inc) || { [[ $r == "$RL_MAIN" ]] || return 0; inc=0; } ;;
    names) grep -qE "^[^#;]*$(rset_regex "${RL_DIRS[0]}")" "$(_app_now "$RL_MAIN")" 2>/dev/null || { [[ $r == "$RL_MAIN" ]] || return 0; kd=""; } ;;
  esac
  # the files in the order they are read; the main file before and after its include line
  if [[ $RL_HOW == always ]]; then
    [[ ${RL_MAIN%/*} == "${RL_DIRS[0]}" ]] || { seq+=("$RL_MAIN"); keys+=("$km"); }
    while IFS= read -r f; do seq+=("$f"); [[ $f == "$RL_MAIN" ]] && keys+=("$km") || keys+=("$kd"); done < <(rset_later_dir)
  else
    seq+=("$RL_MAIN"); keys+=("$km")
    if [[ -n $kd ]] && { (( inc )) || [[ $RL_HOW == names ]]; }; then while IFS= read -r f; do seq+=("$f"); keys+=("$kd"); done < <(rset_later_dir); fi
    (( inc )) && { seq+=("$RL_MAIN"); keys+=("$km"); }
  fi
  # where the entry's own value stands among them
  pos=-1; for j in "${!seq[@]}"; do [[ $(_app_real "${seq[j]}") == "$r" ]] || continue
    # a line rset_front has just put above the include line: the files that set the key otherwise get the README's value as well
    if (( inc )) && [[ $r == "$RL_MAIN" ]]; then x=$(rset_later_line "$(_app_now "$r")" "$k" "$RL_ORDER") || x=0; (( x > inc || ${RSET_FRONT[i]:-0} )) && { pos=$(( ${#seq[@]} - 1 )); break; }; fi
    pos=$j; break; done
  (( pos >= 0 )) || return 0
  n=${#seq[@]}
  for j in "${!seq[@]}"; do
    (( j == pos )) && continue; f=${seq[j]}; [[ -n ${keys[j]} ]] || continue
    if [[ ${RSET_ACT[i]} != drop ]]; then [[ $RL_ORDER == last ]] && (( j < pos )) && continue; [[ $RL_ORDER == first ]] && (( j > pos )) && continue; fi
    [[ $(_app_real "$f") == "$r" ]] && continue   # the entry's own file
    # the main file above or below its include line: only when its line stands in that part
    if [[ $f == "$RL_MAIN" ]] && (( inc )); then x=$(rset_later_line "$(_app_now "$f")" "${keys[j]}" "$RL_ORDER") || continue
      (( j == 0 && x < inc || j == n - 1 && x > inc )) || continue; fi
    printf '%s\t%s\n' "$f" "${keys[j]}"
  done | awk -F'\t' '!s[$1]++'
}
rset_later_ok() { # entry value: the value meets the entry
  local i=$1 w=${RSET_VAL[$1]}; [[ $w == - ]] && w=""
  if [[ -z ${RSET_BOUND[i]} ]]; then _app_good "$2" "$w"; elif rset_tls_list "$i"; then rset_tls_meets "${RSET_KEY[i]}" "$2" "$w"; else rset_meets "${RSET_BOUND[i]}" "$2" "$w"; fi
}
rset_later_do() { # entry: the files that win over its own one get the README's value too
  local i=$1 f k x v w ed g j ln how first=() opt=() hit
  [[ ${RSET_ACT[i]} == set || ${RSET_ACT[i]} == drop ]] || return 0
  [[ ${RSET_ACT[i]} == set && ${RSET_VAL[i]} == - ]] && return 0   # a key without a value: nothing to compare
  x=${RSET_KEY[i]##*]}; x=${x##*/}; [[ ${x,,} =~ $_APP_REPEAT || ( ${RSET_SHAPE[i]} == unit && $x =~ $RSET_UNIT_LISTS ) ]] && return 0   # lines that add up, no last one
  rset_later_find "${RSET_REAL[i]}" || return 0
  [[ $RL_ORDER == first ]] && { first=(first); how=before; } || how=after
  while IFS=$'\t' read -r f k; do
    [[ -n $f ]] || continue
    g=$(_app_real "$f")
    for j in "${!RSET_ACT[@]}"; do [[ $j != "$i" && -z ${RSET_ERR[j]} && ${RSET_REAL[j]} == "$g" && ${RSET_KEY[j],,} == "${k,,}" ]] && continue 2; done   # an entry of its own
    ed=$(rset_editor "${RSET_SHAPE[i]}" "$f"); hit=""
    while IFS= read -r v; do
      if [[ ${RSET_ACT[i]} == drop ]]; then
        x=${RSET_VAL[i]}; [[ -n $x && $x != '*' ]] && { [[ $x == \"*\" || $x == \'*\' ]] && x=${x:1:${#x}-2}; [[ ${v,,} =~ ^[\"\']?$(rset_regex "$x")[\"\']?$ ]] || continue; }
      else rset_later_ok "$i" "$v" && continue; fi
      hit=$v; break
    done < <(APP_FIRST=$([[ $RL_ORDER == first ]] && echo 1 || echo 0) _app_x "$ed" all "$(_app_now "$f")" "$k" 2>/dev/null)
    [[ -n $hit ]] || continue
    ln=$(rset_later_line "$(_app_now "$f")" "$k" "$RL_ORDER") || ln="?"
    rset_secret "$k" "$hit" && hit="(hidden)"
    if [[ ${RSET_ACT[i]} == drop ]]; then
      (( _APP_REPLAY )) || info "$APP_TITLE: $f, line $ln, has $k $hit - the program reads this file too, so the key would still count: it goes there as well (a copy is kept in the backup folder)"
      x=${RSET_VAL[i]}; [[ -n $x && $x != '*' ]] && { [[ $x == \"*\" || $x == \'*\' ]] && x=${x:1:${#x}-2}; x="if=^$(rset_regex "$x")\$"; } || x=""
      app_drop "$ed" "$f" "$k" "README_SETTINGS: read besides ${RSET_FILE[i]}" ${x:+"$x"}
    else
      w=${RSET_VAL[i]}
      if [[ -n ${RSET_BOUND[i]} ]] && rset_tls_list "$i"; then w=$(rset_tls_want "$i"); elif [[ -z ${RSET_BOUND[i]} ]]; then w=$(rset_dress "${RSET_SHAPE[i]}" "$v" "$w" "$k"); fi
      (( _APP_REPLAY )) || info "$APP_TITLE: $f, line $ln, has $k $hit - read $how ${RSET_FILE[i]}, so its value would count: it gets $(rset_secret "$k" "$w" && echo "(hidden)" || echo "$w") too (a copy is kept in the backup folder)"
      opt=(${first[@]+"${first[@]}"}); rset_secret "$k" "$w" && opt+=(secret)
      app_set "$ed" "$f" "$k" "$w" "README_SETTINGS: read $how ${RSET_FILE[i]}" ${opt[@]+"${opt[@]}"}
    fi
  done < <(rset_later "$i")
  return 0
}

# ---------- carrying the entries out ----------
rset_present() { # entry -> the value now, as a person reads it; "(not set)"
  local i=$1 f v="" sh=${RSET_ED[$1]}
  case ${RSET_ACT[i]} in
    set) f=$(_app_now "${RSET_FILE[i]}"); v=$(APP_FIRST=$(rset_first "$i") _app_x "$sh" get "$f" "${RSET_KEY[i]}" 2>/dev/null) ;;
    add|drop) f=$(_app_now "${RSET_FILE[i]}"); v=$(_app_x "$sh" all "$f" "${RSET_KEY[i]}" 2>/dev/null) && v=$(paste -sd, - <<<"$v" | sed 's/,/, /g') ;;
    arg|argdrop) v=$(app_arg_get "${RSET_WHERE[i]}" "${RSET_KEY[i]}") ;;
    prop) v=$(_app_prop_get "$APP_UNIT" "$(rset_prop "$i")"); [[ -n $v ]] ;;
    rc|rcdrop) v=$(_app_rc_get "${RSET_KEY[i]}") ;;
    mode) v=$(rset_mode "$i") ;;
    owner) v=$(_app_perm_now "${RSET_REAL[i]}") && v=$(awk '{ print $2 ":" $3 }' <<<"$v") ;;
  esac || { echo "(not set)"; return 1; }
  printf '%s\n' "$v"
}
rset_prop() { [[ ${RSET_KEY[$1]} == \[* ]] && echo "${RSET_KEY[$1]}" || echo "[Service]${RSET_KEY[$1]}"; }
rset_first() { [[ ${RSET_REAL[$1]} == */ssh/* ]] && echo 1 || echo 0; }   # sshd and ssh take the first line of a key
rset_mode() { # entry -> the mode with the sticky, setuid and setgid bits, which FreeBSD's stat keeps apart
  local r=${RSET_REAL[$1]} m x=0; m=$(_app_perm_now "$r") || return 1; m=${m%% *}
  if [[ $APP_OS == freebsd && -z ${_APP_PERM[$r]:-} ]]; then
    [[ -n $(find "$r" -prune -perm -4000 2>/dev/null) ]] && x=$((x+4)); [[ -n $(find "$r" -prune -perm -2000 2>/dev/null) ]] && x=$((x+2)); [[ -n $(find "$r" -prune -perm -1000 2>/dev/null) ]] && x=$((x+1))
    (( x )) && m=$x$m; fi
  echo "$m"
}
rset_want() { # entry -> the wanted value, as a person reads it
  local v=${RSET_VAL[$1]}
  case ${RSET_ACT[$1]} in
    drop|argdrop|rcdrop) if [[ -n $v && $v != '*' ]]; then echo "not $v"; else echo "(not set)"; fi ;;
    add) echo "also $v" ;;
    set) if [[ $v == - ]]; then echo "(set, without a value)"; else echo "${RSET_BOUND[$1]}$v"; fi ;;
    *) echo "${RSET_BOUND[$1]}$v" ;;
  esac
}
rset_note() { # entry present -> the line for it
  local w x; w=$(rset_want "$1"); if rset_secret "${RSET_KEY[$1]}" "$2 $w"; then [[ $2 == "(not set)" ]] && w="(hidden)" || { w="(hidden)"; set -- "$1" "(hidden)"; }; fi
  local k=${RSET_KEY[$1]}; case ${RSET_ACT[$1]} in mode|owner) k=${RSET_ACT[$1]} ;; esac
  x=$2; (( ${#x} > 160 )) && x="${x:0:150} ..."
  echo "${RSET_FILE[$1]}: $k: now ${x:-(empty)}, wanted $w"
}
# rset_front entry old-copy: a key that sshd's main file did not have. A new line goes to the end of the file, below the Include
# line, where a drop-in that sets the key wins over it (sshd takes the first value it reads). It is moved above the Include line.
# Not for "<=" and ">=": a drop-in that is stricter still counts (the drop-ins that are not get the README's value, rset_later_do).
rset_front() {
  local i=$1 f x inc t k=${RSET_KEY[$1]}
  RSET_FRONT[i]=""
  [[ $k != */* && $k != *]* && -s $2 ]] && rset_later_find "${RSET_REAL[i]}" && [[ $RL_ORDER == first && $RL_HOW == include && ${RSET_REAL[i]} == "$RL_MAIN" ]] || return 0
  inc=$(rset_later_inc) || return 0
  f=$(_app_now "$RL_MAIN")
  # the one line that is new
  x=$(LC_ALL=C awk 'NR == FNR { o[FNR] = $0; no = FNR; next } { n[FNR] = $0; nn = FNR }
    END { if (nn != no + 1) exit 1; for (d = 1; d <= no && o[d] == n[d]; d++); for (j = d; j <= no; j++) if (o[j] != n[j + 1]) exit 1; print d }' "$2" "$f") || return 0
  (( x > inc )) || return 0
  t=$(mktemp "$_APP_T/x.XXXXXX") || return 1
  LC_ALL=C awk -v x="$x" -v inc="$inc" 'NR == FNR { if (FNR == x) l = $0; next } FNR == x { next } FNR == inc { print l } { print }' "$f" "$f" >"$t" && put_back "$t" "$f" || return 1
  RSET_FRONT[i]=1
  (( _APP_REPLAY )) || info "$APP_TITLE: $RL_MAIN has no $k line yet: the new one goes above line $inc (Include), so sshd reads it before the drop-ins"
}
rset_put() { # entry: a key of a file, on the working copy; also run again when the settings are tried one at a time
  local i=$1 f=${RSET_FILE[$1]} k=${RSET_KEY[$1]} v=${RSET_VAL[$1]} sh=${RSET_ED[$1]} act=${RSET_ACT[$1]} now cur x j u vals=() rc keep tls=0
  now=$(rset_present "$i"); cur=$(_app_now "$f")
  local -x APP_RULES="" APP_UNSET="" APP_FLAG="" APP_FIRST; APP_FIRST=$(rset_first "$i")
  mapfile -t vals < <(_app_x "$sh" all "$cur" "$k" 2>/dev/null)
  if [[ -n ${RSET_BOUND[i]} ]]; then rset_tls_list "$i" && tls=1
    for x in "${vals[@]}"; do if (( tls )); then rset_tls_meets "$k" "$x" "$v"; else rset_meets "${RSET_BOUND[i]}" "$x" "$v"; fi && { [[ $x == \"*\" || $x == \'*\' ]] && x=${x:1:${#x}-2}; APP_RULES+="~^$(rset_regex "$x")\$"$'\n'; }; done
    # "60s" and "<=30": a bare 30 would be milliseconds to HAProxy and no time at all to others.
    if (( ! tls )) && [[ $v =~ [0-9]$ ]]; then for x in "${vals[@]}"; do [[ $x =~ ^[\"\']?[0-9.]+[[:space:]]*([a-z]+)[\"\']?$ ]] || continue; u=${BASH_REMATCH[1]}
      case $u in s|sec|second|seconds|secs) v+=$u ;; ms|m|min|mins|minute|minutes|h|hour|hours|d|day|days|w|week|weeks) rset_meets "${RSET_BOUND[i]}" "$x" "$v" || { rset_cannot "$i" 7; return 1; } ;; esac; break; done; fi; fi
  case $act in
    set) (( tls )) && v=$(rset_tls_want "$i")
      if [[ $v == - ]]; then v=""; [[ $sh =~ ^(ini|unit|eq[wpx]?|colon)$ ]] && { APP_FLAG=1; if (( ${#vals[@]} )); then [[ -z ${vals[*]} ]] && return 1; rset_cannot "$i" 3; return 1; fi; }
      else v=$(rset_dress "$sh" "${vals[0]:-}" "$v" "$k"); fi
      # A "+ KEY" entry's line beside the wanted one is right as well.
      for x in "${vals[@]}"; do _app_good "$x" "$v" || continue
        for j in "${RSET_CUR[@]}"; do [[ ${RSET_ACT[j]} == add && ${RSET_REAL[j]} == "${RSET_REAL[i]}" && ${RSET_KEY[j],,} == "${k,,}" ]] && APP_RULES+="~^$(rset_regex "${RSET_VAL[j]}")\$"$'\n'; done; break; done
      x=${k##*]}; if (( ${#vals[@]} > 1 )) && [[ $sh =~ ^(eq[wpx]?|ini|colon|unit)$ && ${x,,} =~ $_APP_REPEAT ]]; then
        x=0; for now in "${vals[@]}"; do _app_good "$now" "$v" || x=1; done; (( x )) || return 1; rset_cannot "$i" 4; return 1; fi ;;
    add) v=$(rset_dress "$sh" "" "$v") ;;
    drop) if [[ $v == '*' ]]; then v=""; elif [[ -n $v ]]; then x=$v; [[ $x == \"*\" || $x == \'*\' ]] && x=${x:1:${#x}-2}; v="^$(rset_regex "$x")\$"; fi ;;
  esac
  keep=$(mktemp "$_APP_T/x.XXXXXX") && { [[ ! -e $cur ]] || cat "$cur" >"$keep"; } || return 1   # a sysctl.d file may be new
  _APP_XRC=0; _app_put "$act" "$sh" "$f" "$k" "$v"; rc=$?
  # Read back: a value that ends early for this file (at a "#", a ";" or a quote) would be another one, and grow in every run.
  if (( rc == 0 )) && [[ $act != drop ]] && ! { x=$(mktemp "$_APP_T/x.XXXXXX") && _app_x "$sh" "$act" "$(_app_now "$f")" "$k" "$v" >"$x" 2>/dev/null && _app_same "$x" "$(_app_now "$f")"; }; then
    cat "$keep" >"$(_app_now "$f")"; rset_cannot "$i" 6; return 1; fi
  (( rc == 0 )) && [[ $act == set && -z ${RSET_BOUND[i]} ]] && (( ${#vals[@]} == 0 )) && { rset_front "$i" "$keep" || return 1; }
  case $rc in 0) _app_rec "$(rset_note "$i" "$now")" rset_put "$i"; return 0 ;; 1) return 1 ;; *) rset_cannot "$i" "$_APP_XRC"; return 1 ;; esac
}
# rset_elsewhere entry: other files beside this one that set the same key to something else. Which file a program reads last (sshd: first) is
# not known here, so that is said, not changed; without it "ok" could stand behind a value that is not in effect.
rset_other() { # entry file key: said when FILE sets KEY to something the entry does not want; 1: it does not set it
  local i=$1 f=$2 x=$3 k=${RSET_KEY[$1]} v w=${RSET_VAL[$1]}; [[ $w == - ]] && w=""
  v=$(APP_RAW=1 _app_x "${RSET_ED[i]}" all "$(_app_now "$f")" "$x" 2>/dev/null) || return 1
  while IFS= read -r v; do
    if [[ -z ${RSET_BOUND[i]} ]]; then _app_good "$v" "$w"; elif rset_tls_list "$i"; then rset_tls_meets "$k" "$v" "${RSET_VAL[i]}"; else rset_meets "${RSET_BOUND[i]}" "$v" "${RSET_VAL[i]}"; fi && continue
    rset_secret "$k" "$v" && v="(hidden)"
    report "$APP_TITLE: $f sets $x too: now $v, wanted $(rset_secret "$k" "${RSET_VAL[i]}" && echo "(hidden)" || rset_want "$i") - when the program reads that as well, one of the two is not in effect: add a line for it to README_SETTINGS"
    break
  done <<<"$v"; return 0
}
rset_elsewhere() {
  local i=$1 r=${RSET_REAL[$1]} k=${RSET_KEY[$1]} d b e f g x j leaf alone=0 dirs=() keys=()
  [[ ${RSET_SHAPE[i]} =~ ^(eq|sp|colon|ini|nest|brace|sect|tag|lua)$ && $r != */systemd/* && $r != */openvpn/* && $r != */stunnel/* ]] || return 0
  d=${r%/*}; b=${r##*/}; e=${b##*.}; [[ $b == *.* ]] || e=""
  [[ $d == */*-available || $d == *.d || $d == */*-enabled ]] || alone=1
  (( alone )) || _app_shared "${d%/*}" || d=${d%/*}
  if [[ $r == */ssh/* ]]; then e=conf; [[ $r == *.d/* ]] && dirs=("${r%/*}") || dirs=("$r.d")
  elif _app_shared "$d"; then dirs=("$d/${b%.*}.d" "$d/$b.d" "$d/${b%.*}"); else dirs=("$d"); fi
  leaf=${k##*]}; leaf=${leaf##*/}; keys=("$k"); [[ $k == http/* ]] && keys+=("${k#http/}"); [[ $r == */php*/*.ini ]] && keys+=("$leaf")
  # The server of MySQL and MariaDB reads all of these sections.
  if [[ $r == *.cnf && $k =~ ^\[(mysqld|mariadb|mariadbd|server)\] ]]; then for x in mysqld mariadb mariadbd server; do
    [[ $k == "[$x]"* ]] && continue
    for j in "${!RSET_ACT[@]}"; do [[ -z ${RSET_ERR[j]} && ${RSET_REAL[j]} == "$r" && ${RSET_KEY[j]} == "[$x]$leaf" ]] && continue 2; done
    rset_other "$i" "$r" "[$x]$leaf"; keys+=("[$x]$leaf"); done; fi
  while IFS= read -r f; do
    grep -qiF -- "$leaf" "$f" 2>/dev/null || continue
    g=$(_app_real "$f"); [[ $g == "$r" || $f == *-available/* ]] && continue
    (( alone )) && [[ ${f%/*} == "${r%/*}" ]] && ! grep -qF -- "${f##*/}" "$r" && continue   # dhcpd6.conf beside dhcpd.conf: of another program
    [[ $f == *-enabled/* || ( -n $e && $f == *."$e" ) ]] || continue
    for j in "${!RSET_ACT[@]}"; do [[ -z ${RSET_ERR[j]} && ${RSET_REAL[j]} == "$g" && ${RSET_KEY[j]##*/} == "${k##*/}" ]] && continue 2; done
    for x in "${keys[@]}"; do rset_other "$i" "$f" "$x" && break; done
  done < <(find -L "${dirs[@]}" -maxdepth 3 -type f -size -200 2>/dev/null | head -300)
  return 0
}
rset_cannot() { # entry code: said once
  local n; RSET_BAD=1; (( _APP_REPLAY )) && return 0
  n="$APP_TITLE: $(rset_note "$1" "$(rset_present "$1")")"
  case $2 in
    4) report "$n - this key can stand there several times, and which one is meant cannot be told: use \"- ${RSET_KEY[$1]} | OLD VALUE\" and \"+ ${RSET_KEY[$1]} | NEW VALUE\", or name the block (its whole first line, or [2] for the second one); when the first word of the VALUE tells them apart, put it into the KEY (errorfile 400)" ;;
    5) report "$n - the file has no such block; write it as BLOCK/KEY, the block as its first line has it" ;;
    7) report "$n - the value there has a unit; write VALUE with one as well (<=${RSET_VAL[$1]}s)" ;;
    6) report "$n - this file would read that value as another one (a #, ; or quote in it): give it the quotes the format needs, or do it by hand" ;;
    *) report "$n - the script cannot make this change in the way the file is written; do it by hand" ;;
  esac
}
rset_perm() { # entry: mode or owner of a file or folder
  local i=$1 r=${RSET_REAL[$1]} m o g x nm no ng v=${RSET_VAL[$1]} now; now=$(rset_present "$i")
  read -r x o g <<<"$(_app_perm_now "$r")"; m=$(rset_mode "$i"); nm=$m; no=$o; ng=$g
  if [[ ${RSET_ACT[i]} == mode ]]; then if [[ -n ${RSET_BOUND[i]} ]]; then nm=$(printf '%o' $(( 8#$m & 8#$v ))); while (( ${#nm} < 3 )); do nm=0$nm; done; else nm=$v; fi
  else [[ ${v%%:*} ]] && no=${v%%:*}; [[ $v == *:* ]] && ng=${v#*:}; fi
  [[ "$m $o $g" == "$nm $no $ng" ]] && return 1
  _APP_PERM[$r]="$nm $no $ng"; _app_rec "$(rset_note "$i" "$now")" rset_perm "$i"
}
rset_rcdrop() { # entry: a variable out of every rc.conf file
  local i=$1 f hit=1 now; now=$(_app_rc_get "${RSET_KEY[i]}") || now="(not set)"
  local -x APP_RULES="" APP_UNSET="" APP_FIRST=0
  while IFS= read -r f; do _app_put drop sh "$f" "${RSET_KEY[i]}" && hit=0; done < <(_app_rc_files "${RSET_KEY[i]}")
  (( hit )) && return 1; _app_rec "$(rset_note "$i" "$now")" rset_rcdrop "$i"
}
rset_ports() { tr -c '0-9.' '\n' <<<"$1" | grep -xE '[0-9]{1,5}'; }   # numbers that can be ports; the parts of an address are none
rset_word() { # where value: a value with blanks as one word of a command line, which itself stands in quotes in its file
  local v=$2 f q="'"; [[ $v == \"*\" || $v == \'*\' ]] && v=${v:1:${#v}-2}; [[ $v == *[\"\'\`]* ]] && return 1
  case $1 in unit) f="" ;; rc:*) f=$(_app_rc_files "${1#rc:}" | head -1) ;; *) f=${1%:*} ;; esac
  [[ -n $f && $(APP_RAW=1 _app_x sh get "$(_app_now "$f")" "${1##*:}" 2>/dev/null) == \'* ]] && q='"'
  echo "$q$v$q"
}
# rset_exec_dup WHERE OPTION VALUE: the README's option goes into a variable (FILE:VAR) that the unit's ExecStart hands to the program
# as $VAR. When a drop-in reset ExecStart and wrote the same option there too, the program got it twice and refused to start, so
# the README's value went back. That copy goes from ExecStart ("--x=1" or "--x 1"); the rest of the line stays. The word behind
# it is taken as its value only when the README's entry has a value: for a plain switch it is a real argument of the program.
rset_exec_dup() {
  local w=$1 o=$2 rv=${3:-} var=${1##*:} s x n i val=""; local -a names
  [[ $APP_OS == linux && -n $APP_UNIT && $w == /*:* ]] || return 0
  s=$(_app_prop_get "$APP_UNIT" "[Service]ExecStart"); [[ -n $s ]] || return 0
  [[ $s =~ \$\{?$var([^A-Za-z0-9_]|$) ]] || return 0
  _app_args get "$s" "$o" >/dev/null || return 0
  IFS='|' read -ra names <<<"$o"; _app_words "$s"; n=${#APP_W[@]}
  for (( i = 0; i < n; i++ )); do
    [[ -n $rv && $rv != - ]] && for x in "${names[@]}"; do [[ ${APP_W[i]} == "$x" ]] && (( i + 1 < n )) && [[ ${APP_W[i+1]} != -* && ${APP_W[i+1]} != \$* ]] && val=value; done
  done
  app_arg_drop unit "$o" "README_SETTINGS gives it in $var; ExecStart had it a second time" $val
}
rset_do() { # entry: collect its change, and say how things are
  local i=$1 n=${#_APP_OP[@]} now o p sec=() act=${RSET_ACT[$1]} v=${RSET_VAL[$1]} w=${RSET_WHERE[$1]} k=${RSET_KEY[$1]}
  RSET_BAD=0; now=$(rset_present "$i"); rset_secret "$k" "$v" && sec=(secret)
  if [[ $act =~ ^(arg|prop|rc)$ && -n ${RSET_BOUND[i]} ]] && rset_meets "${RSET_BOUND[i]}" "$now" "$v"; then act=none; fi
  case $act in
    set|add|drop) app_together; rset_put "$i"; (( RSET_BAD )) || if [[ -n ${RSET_SYS[i]} ]]; then rset_sysctl_do "$i"; else rset_later_do "$i"; fi; app_apart ;;
    arg) if [[ $v == *[[:space:]\"\'\`]* ]]; then v=$(rset_word "$w" "$v") || { RSET_BAD=1; report "$APP_TITLE: $(rset_note "$i" "$now") - quotes inside an option cannot be written safely; do it by hand"; }; fi
      (( RSET_BAD )) || { app_arg "$w" "$k" "$v" README ${sec[@]+"${sec[@]}"}; rset_exec_dup "$w" "$k" "$v"; } ;;
    argdrop) if [[ -z $v && -n $now && $now != "(not set)" ]]; then RSET_BAD=1; report "$APP_TITLE: $(rset_note "$i" "$now") - a word stands behind the option; when it belongs to it, write \"- $k | *\""
      elif [[ -z $v || $v == '*' || $v == "$now" ]]; then app_arg_drop "$w" "$k" README ${v:+value}; fi ;;
    prop) app_dropin "$(rset_prop "$i")" "$v" README ${sec[@]+"${sec[@]}"} ;;
    rc) app_rc "$k" "$(rset_dress sh "" "$v")" README ${sec[@]+"${sec[@]}"} ;;
    rcdrop) rset_rcdrop "$i" ;;
    mode|owner) rset_perm "$i" ;;
    closes) RSET_CLOSES+=" $v"; if [[ $v == '*' ]]; then info "$APP_TITLE: any of its ports may close with these changes"; else info "$APP_TITLE: port $v may close with these changes"; fi; return 0 ;;
  esac
  (( RSET_BAD )) && return 0
  [[ $act == set && -z ${RSET_SYS[i]} ]] && rset_elsewhere "$i"
  if (( ${#_APP_OP[@]} == n )); then
    # the helpers for the command line say themselves when they cannot do it; that is no "ok"
    if [[ $act =~ ^(arg|prop|rc)$ ]] && ! _app_good "$(rset_present "$i")" "$v" && [[ $v != - ]]; then return 0; fi
    ok "$APP_TITLE: $(rset_note "$i" "$now") - ok"; return 0; fi
  # a kernel setting opens and closes no port (net.inet.ip.check_interface, *.bind_*)
  [[ -n ${RSET_SYS[i]} ]] && { is_apply || would "$APP_TITLE: $(rset_note "$i" "$now")"; return 0; }
  o=${k##*/}; o=${o##*]}; o=${o,,}
  # A dropped include takes away whatever the file it names served: its ports may go too.
  if [[ $act == drop ]] && rset_inc_key "$k" && [[ " $RSET_CLOSES " != *" * "* ]]; then RSET_CLOSES+=" *"; info "$APP_TITLE: what $k ${v:-*} served may stop listening with this change"; fi
  # A dropped key or command-line switch (TFTP, a second listener) takes its ports with it; allowed and usual ports must stay.
  if [[ $act == drop || $act == argdrop || $act == rcdrop ]] && [[ " $RSET_CLOSES " != *" * "* ]]; then RSET_CLOSES+=" *"; info "$APP_TITLE: a port that only $k opened may stop listening with this change"; fi
  # A switch that turns a feature off (control-enable: no, ENABLED=false) is a drop by another name: its port may go too.
  if [[ $act == set && $o =~ (^|[-_.])enabled?$ && ${v,,} =~ ^[\"\']?(no|false|off|0)[\"\']?$ ]] && [[ " $RSET_CLOSES " != *" * "* ]]; then RSET_CLOSES+=" *"; info "$APP_TITLE: a port that only $k opened may stop listening with this change"; fi
  if [[ $o =~ (port|ports|listen|bind|sockets?|address|addr|interfaces?)[0-9]*$ || $o == -p || $o =~ ^(listen|bind)|listen[-_]?(on|address|addr) ]]; then
    # The entry itself moves the program to another port: the old one is expected to go, and the new one to come.
    for p in $(rset_ports "$now"); do [[ $act != add ]] && ! rset_ports "$v" | grep -qx "$p" && RSET_CLOSES+=" $p"; done
    [[ $act == drop || $act == argdrop ]] || { [[ $v =~ (^|[:[:space:]])([0-9]{1,5})($|[@/[:space:]]) ]] && p=${BASH_REMATCH[2]} && (( p > 0 && p < 65536 )) && RSET_NEWPORT+=" $i:$p"; }
  fi
  is_apply || would "$APP_TITLE: $(rset_note "$i" "$now")"
}
rset_new_ports() { # after the change: does the program listen where the README wants it?
  local e i p x end ports; [[ -n $RSET_NEWPORT && -n $APP_UNIT ]] || return 0
  end=$((SECONDS + APP_WAIT))
  for e in $RSET_NEWPORT; do i=${e%%:*}; p=${e#*:}
    [[ $(rset_text "$i" "${RSET_REAL[i]:-/etc/rc.conf}" 2>/dev/null) == *"$p"* || ${RSET_WHERE[i]} == unit ]] || continue   # it was put back
    while ports=$(_app_ports "${APP_UNITS[@]}"; for x in tcp/$p udp/$p; do _app_port_unknown $x && echo $x; done); [[ $'\n'$ports$'\n' != *"/$p"$'\n'* ]] && (( SECONDS < end )); do sleep 1; done
    if [[ $'\n'$ports$'\n' == *"/$p"$'\n'* ]]; then info "$APP_TITLE: listens on port $p now; the firewall must let it in when other machines use it (UFW_ALLOW, FW_ALLOW)"
    elif (( p < 32768 )) && _app_running "$APP_UNIT"; then report "$APP_TITLE: ${RSET_KEY[i]} is $p now, but nothing of this program is seen listening on port $p - check it"; fi
  done
}
rset_group() { # all entries of one service (RSET_CUR), in a subshell of their own (_app_isolated)
  local i j c x done_=" "; RSET_SELF=1; RSET_CLOSES=""; RSET_NEWPORT=""
  # shellcheck disable=SC2086
  set -f; set -- $RSET_NAMES $RSET_CURUNITS; set +f
  _APP_ASKED=1; [[ -z $RSET_CURUNITS ]] || _app_required "$@" || _app_required_unit "$RSET_CURUNITS" || _APP_ASKED=0   # a stopped service nobody requires is not started
  # Mode and owner of one file are one change: with the mode alone the service could lose the file.
  # "+ KEY" last: before that, "KEY | VALUE" would find two lines and not know which one is meant.
  read -ra RSET_CUR <<<"$(for i in "${RSET_CUR[@]}"; do [[ ${RSET_ACT[i]} == add ]] || printf '%s ' "$i"; done; for i in "${RSET_CUR[@]}"; do [[ ${RSET_ACT[i]} != add ]] || printf '%s ' "$i"; done)"
  for i in "${RSET_CUR[@]}"; do
    [[ $done_ == *" $i "* ]] && continue
    if [[ ${RSET_ACT[i]} == mode || ${RSET_ACT[i]} == owner ]]; then
      app_together; for j in "${RSET_CUR[@]}"; do [[ ${RSET_ACT[j]} =~ ^(mode|owner)$ && ${RSET_REAL[j]} == "${RSET_REAL[i]}" ]] && { rset_do "$j"; done_+="$j "; }; done; app_apart
    else rset_do "$i"; fi
  done
  is_apply || { _app_reset; return 0; }
  (( ${#_APP_OP[@]} )) || return 0
  c=$(rset_check "$RSET_NAMES $RSET_CURUNITS"); [[ -n $c ]] || c=$(rset_ck_files); [[ -z $c || $c == rset_* ]] || c="rset_test $c"
  rm -f "$_APP_T/sshd-said"
  app_commit check="$c" closes="$RSET_CLOSES" how="$([[ -n $APP_UNIT ]] && echo restart || echo none)"
  if [[ -s $_APP_T/sshd-said ]]; then while IFS= read -r x; do report_red "$APP_TITLE: $x - the files were put back as they were"; done < <(awk '!s[$0]++' "$_APP_T/sshd-said"); rm -f "$_APP_T/sshd-said"; fi
  rset_new_ports
}
readme_settings_run() { # called once by module 110, after apps_run: the README has the last word
  local i j u svc order=() x; local -A grp=() names=()
  (( ${#README_SETTINGS[@]} )) || return 0
  section "Settings the README asks for (README_SETTINGS)"
  RSET_FOR=""; rset_load   # once more: a file a hardener has made in this run is there now
  for i in "${!RSET_ACT[@]}"; do
    svc=${RSET_SVC[i]}
    if [[ -z ${RSET_ERR[i]} && $svc != - ]]; then
      if [[ -z ${RSET_UNITS[$svc]:-} ]]; then RSET_UNITS[$svc]=$(rset_units "$svc") || RSET_UNITS[$svc]="?"; [[ -n ${RSET_UNITS[$svc]} ]] || RSET_UNITS[$svc]="?"; fi
      [[ ${RSET_UNITS[$svc]} == "?" ]] && RSET_ERR[i]="there is no service '$svc' here; write its $([[ $APP_OS == freebsd ]] && echo "rc.d script" || echo "systemd unit"), or - when no service has to be restarted"
    fi
    if [[ -n ${RSET_ERR[i]} ]]; then end_warn "README_SETTINGS, entry $i ($(_app_mask <<<"${RSET_SVC[i]:-?} | ${RSET_FILE[i]:-?} | ${RSET_KEY[i]:-?}")): ${RSET_ERR[i]} - nothing done for it"; continue; fi
    u=${RSET_UNITS[$svc]:-}; [[ -n ${grp[x$u]:-} ]] || order+=("x$u")
    grp[x$u]+=" $i"; names[x$u]+=" $svc"
  done
  APP_SWITCH=RSET_SWITCH
  for x in "${order[@]}"; do
    RSET_CURUNITS=${x#x}; read -ra RSET_CUR <<<"${grp[$x]}"; RSET_NAMES=${names[$x]//,/ }; RSET_NAMES=${RSET_NAMES//.service/}
    APP_KEY=readme; if [[ -n $RSET_CURUNITS ]]; then APP_TITLE="README, ${RSET_SVC[RSET_CUR[0]]}"; else RSET_NAMES=""; APP_TITLE="README, no service"; fi
    _app_isolated rset_group "$RSET_CURUNITS" || err "$APP_TITLE: stopped with an error; settings it had not finished are as they were - check this program by hand"
  done
  info "${#RSET_ACT[@]} README_SETTINGS entries gone through"
  return 0
}
