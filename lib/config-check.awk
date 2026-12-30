# lib/config-check.awk - part 1 of the config check (lib/config-check.sh): README sentences that no config line covers.
# POSIX awk (gawk, mawk, FreeBSD's awk). Input files, in this order:
#   CFG     "KEY<TAB>OWN<TAB>line": the config's active lines; KEY is the variable the line belongs to, OWN 1 when the
#           example config does not have that line
#   EXKEYS  the variable names of the example config, one a line
#   WANT    "name<TAB>value<TAB>file": what the scripts set by themselves (want lines of the modules)
#   README  the README as text, one paragraph or list item a line
# Output lines (lib/config-check.sh prints them):
#   A<TAB>admin|user|self<TAB>name     the README's accounts
#   U<TAB>group<TAB>sentence<TAB>what is not covered<TAB>keys that could carry it
#   D<TAB>sentence<TAB>what took it out
function lc(s) { return tolower(s) }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
# wc(c): c is a character of a word
function wc(c) { return c ~ /[a-z0-9_]/ }
# has(t, w): w stands in t as a whole word (t and w in small letters)
function has(t, w,   p, s, b, a) {
  if (w == "") return 0
  s = t
  while ((p = index(s, w)) > 0) {
    b = (p == 1) ? "" : substr(s, p - 1, 1); a = substr(s, p + length(w), 1)
    if (!wc(b) && !wc(a) && !(w ~ /^[0-9]/ && (b == "." || (a == "." && substr(s, p + length(w) + 1, 1) ~ /[0-9]/)))) return 1
    s = substr(s, p + 1)
  }
  return 0
}
# hasp(t, w): a path or file name w stands in t (not as a part of a longer name)
function hasp(t, w,   p, s, b, a) {
  s = t
  while ((p = index(s, w)) > 0) {
    b = (p == 1) ? "" : substr(s, p - 1, 1); a = substr(s, p + length(w), 1)
    if (b !~ /[a-z0-9_.-]/ && a !~ /[a-z0-9_-]/ && !(a == "." && substr(s, p + length(w) + 1, 1) ~ /[a-z0-9]/)) return 1
    s = substr(s, p + 1)
  }
  return 0
}
function addprog(p) { p = lc(p); sub(/[@:].*$/, "", p); if (p ~ /^[a-z][a-z0-9.+_-]+$/ && length(p) > 2 && !(p in STOPP)) PROG[p] = 1 }
BEGIN {
  FS = "\t"
  # key prefixes of the example config that name no program
  n = split("pass login home shell media system web desktop admin auto apt app cred weak udev log hook prog py chain umask moz trojan ctrl grub modules rtrust sysdir key immutable upgrade purge dm ufw fw sysctl sudoers persist shadow ww hosts pam required remove disable install groups group new set force forensics authorized current enable lockout readme mail databases wiki ssl tls dns cups php root user users firewall allow only accounting periodic perm world securelevel chflags kld loader console devfs rc rcd rclocal cron listener nullok passwdqc password pkg freebsd boot toor uid0 hidden doas sendmail syslogd inetd blacklistd shell_rc smtpd screen media_autorun", SW, " ")
  MONTH = "^(january|february|march|april|may|june|july|august|september|october|november|december)[.,]?$"
  PRODUCT = "^(freebsd|openbsd|netbsd|openssh|openssl|postgresql|mysql|mariadb|javascript|libreoffice|powershell|github|gitlab|openvpn|wireguard|iphone|ipad|youtube|wordpress|phpmyadmin|nextcloud|owncloud|openldap|freeradius|proftpd|wifi|macos|ipv4|ipv6|dnssec|linkedin|paypal|dropbox|onedrive|sharepoint|caldav|carddav|webdav|javascript|typescript|kib|mib|gib|tib)$"
  SYSCTL = "^(net|kernel|fs|vm|security|kern|hw|dev|debug|user)[.][a-z0-9_.-]*[a-z0-9_]$"   # a kernel setting by its name (lib/readme-set.sh: RSET_SYSCTL_RE)
  for (i = 1; i <= n; i++) STOPP[SW[i]] = 1
  # words that are no names of accounts
  n = split("you password passwords none the and or a an", SW, " "); for (i = 1; i <= n; i++) NOTNAME[SW[i]] = 1
}
FILENAME == ARGV[1] {   # CFG
  k = $1; t = lc($3); NC++; CK[NC] = k; CT[NC] = t; CO[NC] = $2
  ALL = ALL " " t
  g = t; gsub(/_/, " ", g); ALLW = ALLW " " g
  if (k ~ /^(REQUIRED_SERVICES|REQUIRED_PACKAGES|INSTALL_PACKAGES)$/) { g = t; sub(/^[^=(]*=?\(?/, "", g); gsub(/[()"']/, " ", g); m = split(g, W, /[ \t]+/); for (i = 1; i <= m; i++) if (W[i] !~ /^#/) addprog(W[i]) }
  if (k == "README_SETTINGS" && t ~ /\|/) { g = t; sub(/^[^'"]*['"]/, "", g); sub(/\|.*$/, "", g); m = split(g, W, /[ ,]+/); for (i = 1; i <= m; i++) addprog(W[i]) }
  next
}
FILENAME == ARGV[2] {   # EXKEYS
  NX++; XK[NX] = $1; p = lc($1); sub(/_.*$/, "", p); if (length(p) > 2 && !(p in STOPP)) PROG[p] = 1
  next
}
FILENAME == ARGV[3] {   # WANT: a value of the scripts' own wins over a word that only stands in their code
  x = lc($1); if ($2 != "") { if (!(x in WV) || WV[x] == "") { WV[x] = lc($2); WF[x] = $3; if ($2 ~ /^[0-9]+$/) WN[x] = 1 } }
  else if (x ~ /^\//) { if (!(x in WP)) WP[x] = $3 } else if (!(x in WV)) { WV[x] = ""; WF[x] = $3 }
  next
}
{ RL[++NR_] = $0 }   # README
END {
  accounts()
  for (i = 1; i <= NR_; i++) progs(RL[i])
  for (i = 1; i <= NR_; i++) { if (LISTLINE[i]) continue; ns = split_sent(RL[i], S); g = ""; for (j = 1; j <= ns; j++) g = judge(S[j], g) }
}

# ---------- the README's accounts ----------
function accounts(   i, l, t, mode, w, n, W, nm) {
  mode = ""
  for (i = 1; i <= NR_; i++) {
    l = trim(RL[i]); t = lc(l); sub(/^([-*+]|\302\267|\342\200\242|[0-9]+[.)])[ \t]+/, "", t); t = trim(t)
    if (t ~ /^(authori[sz]ed )?(administrators|admins)( and users)?:?$/ || t ~ /^authori[sz]ed administrators:?/) { mode = "admin"; LISTLINE[i] = 1; if (t !~ /:.+/) continue; sub(/^[^:]*:[ \t]*/, "", t) }
    else if (t ~ /^(authori[sz]ed )?users:?$/ || t ~ /^authori[sz]ed users:?/) { mode = "user"; LISTLINE[i] = 1; if (t !~ /:.+/) continue; sub(/^[^:]*:[ \t]*/, "", t) }
    else if (mode == "") continue
    if (t == "") continue
    if (t ~ /^password:/) { LISTLINE[i] = 1; continue }
    n = split(t, W, /[ \t]+/); nm = W[1]; sub(/[,:;]$/, "", nm)
    if (nm ~ /^[a-z_][a-z0-9_.-]*$/ && !(nm in NOTNAME) && (n <= 6 || t ~ /password/)) {
      LISTLINE[i] = 1; print "A\t" mode "\t" nm; NAME[nm] = mode
      if (t ~ /\(you\)/) { print "A\tself\t" nm; SELF = nm }
      continue
    }
    mode = ""
  }
  # "You are logged in as student"
  for (i = 1; i <= NR_; i++) { t = lc(RL[i]); if (SELF == "" && match(t, /(logged in as|signed in as|your (own )?account,?( is)?) "?[a-z_][a-z0-9_.-]*/)) { w = substr(t, RSTART, RLENGTH); sub(/^.* "?/, "", w); sub(/[.]$/, "", w); if (w in NAME) { print "A\tself\t" w; SELF = w } } }
}
# ---------- programs the README names: "(the bitlbee service)", "the znc package" ----------
function progs(l,   t, w) {
  t = lc(l)
  while (match(t, /(\(|, )the [a-z0-9][a-z0-9.+_-]* (service|package|daemon|program)|the [a-z0-9][a-z0-9.+_-]* service is part of/)) { w = substr(t, RSTART, RLENGTH); sub(/^(\(|, )?the /, "", w); sub(/ .*$/, "", w); addprog(w); t = substr(t, RSTART + RLENGTH) }
}
# ---------- sentences ----------
function split_sent(l, S,   n, p, c, rest, cut, nx) {
  n = 0; rest = l
  while (rest != "") {
    cut = 0
    for (p = 1; p < length(rest); p++) {
      c = substr(rest, p, 1)
      if (c ~ /[.!?]/ && substr(rest, p + 1, 1) == " ") {
        nx = substr(rest, p + 2, 1)
        if (nx ~ /[A-Za-z"(\047\/]/ && substr(rest, 1, p) !~ /(^|[ (])(e\.g|i\.e|etc|no|nr|cf|vs|st|mr|mrs|dr|ca|approx|incl|resp)\.$/ && (nx !~ /[a-z]/ || c == "." && substr(rest, p + 2) ~ /^[a-z][a-z0-9_-]+ /)) { cut = p; break }
      }
    }
    if (!cut) { S[++n] = trim(rest); break }
    S[++n] = trim(substr(rest, 1, cut)); rest = substr(rest, cut + 2)
  }
  return n
}
# A sentence that asks for something: these words, or a limit, a value, a file
function asks(t) {
  return t ~ /(^| )(must|mustn.t|may not|may only|may be|should|shall|never|only|at most|at least|no more than|up to|keep|keeps|stay|stays|remain|remains|do not|don.t|not allowed|forbid|forbids|forbidden|require|requires|required|needs? to|has to|have to|set to|switch|turn|create|add|install|remove|delete|disable|enable|change|make sure|allowed|permitted|limit|nobody|no one|nothing|is part of daily operations)( |$|[,.;:)])/
}
# judge(s): sort one sentence
function judge(s, pg,   ask, shut, t, s2, n, i, j, w, x, raw, it, kind, cov, un, dn, grp, keys, v, b, p, neg, never, C, cl, rep) {
  t = lc(s); if (t ~ /forensics question|scoring engine|scoring report|bluefire|what you missed|answers ends the round/) return pg
  delete IT; delete KD; nit = 0
  # programs: the first one the sentence names, else the one of the sentence before in the same paragraph
  grp = ""; for (w in PROG) if (has(t, w) || has(t, w "d") && w !~ /d$/) { if (grp == "" || index(t, w) < index(t, grp)) grp = w }
  ask = asks(t)
  s2 = s; gsub(/=/, " = ", s2)
  # setting names: CamelCase, snake_case, dotted names (kernel.kptr_restrict), --options, $Conf{X}, [section]
  n = split(s2, W, /[ \t,;()"]+/)
  for (i = 1; i <= n; i++) {
    w = W[i]; sub(/^[\047`]+/, "", w); sub(/[.:\047`]+$/, "", w)
    if (w ~ /^\$[A-Za-z]+\{[A-Za-z0-9_]+\}/) { sub(/^\$[A-Za-z]+\{/, "", w); sub(/\}.*$/, "", w); it = "k" }
    else if (w ~ /^\$[A-Z][A-Z_]+$/) it = "k"
    else if (w ~ /^--?[a-z][a-z0-9-]+$/ && w !~ /^-[a-z]+-/ && length(w) > 2) it = "k"
    else if (w ~ /^\[[A-Za-z0-9_.-]+\]/) { sub(/\].*$/, "]", w); it = "k" }
    else if (w ~ /^[A-Za-z][A-Za-z0-9]*[a-z][A-Z][A-Za-z0-9]*$/) { if ((lc(w) in PROG) || lc(w) ~ PRODUCT) continue; it = "k" }
    else if (w ~ /^[A-Za-z][A-Za-z0-9]*(_[A-Za-z0-9]+)+$/) it = "k"
    else if (w ~ SYSCTL && w !~ /\.(conf|cfg|cf|ini|txt|log|pem|key|crt|lua|xml|json|yml|yaml|sh|pl|py|php|db|sqlite|local|html?|com|org)$/) it = "k"   # fs.protected_fifos: two parts are enough for a kernel setting
    else if (w ~ /^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*){2,}$/ && w !~ /\.(conf|cfg|cf|ini|txt|log|pem|key|crt|lua|xml|json|yml|yaml|sh|pl|py|php|db|sqlite|local)$/) it = "k"
    else continue
    add(w, it)
  }
  # values: paths, file names, addresses, numbers, modes, quoted text
  # "Ports 23 and 5900 must not be open": the firewall shuts what is not let in anyway
  shut = (t ~ /(must not|may not|never|must|stays?|remains?) (be )?(open|closed|let in|reachable)/ && t ~ /(port|ports) / && t !~ /(must|stays?|remains?) (be )?(open|let in|reachable)/ || t ~ /^no [a-z]+ port/)
  n = split(s2, W, /[ \t;()]+/)
  for (i = 1; i <= n; i++) {
    raw = W[i]; w = raw; sub(/^["\047`]+/, "", w); sub(/[.,:;"\047`!?]+$/, "", w)
    p = (i > 1) ? lc(W[i - 1]) : ""; sub(/[.,:;"\047]+$/, "", p); b = (i > 2) ? lc(W[i - 2]) : ""
    # a value the sentence rules out: no, not, never, nor or without shortly before it in the same clause ("no more than" is a limit)
    neg = 0
    for (j = i - 1; j >= 1 && j >= i - 4; j--) { x = lc(W[j]); if (x ~ /[,:]$/) break
      if (x ~ /^(no|not|never|nor|without|instead|nobody)$/ && lc(W[j + 1]) !~ /^(more|less|longer|fewer|later|earlier|higher|lower)$/) { neg = 1; break } }
    if (w ~ /^(https?|ftp):\/\//) continue
    if (w ~ /^~?\/[A-Za-z0-9_.*~\/-]+$/ && (w ~ /^~?\/[^\/]+\/./ || w ~ /^\/(srv|opt|home)\/?$/)) { if (!neg) add(w, "p"); continue }
    if (w ~ /^[A-Za-z0-9][A-Za-z0-9_-]*\.(conf|cfg|cf|ini|cnf|txt|lua|xml|json|yml|yaml|pem|key|crt|local|rules|db|zone|pl|sh)$/) { if (!neg) add(w, "f"); continue }
    if (w ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) { if (!neg && w !~ /^0\.0\.0\.0/) add(w, "v"); continue }
    if (w ~ /^\[[0-9]+\]$/ && p ~ SYSCTL) w = substr(w, 2, length(w) - 2)   # "fs.protected_fifos [2]": the value of that setting
    if (w ~ /^[0-9]+$/) {
      if (neg || shut) continue
      if (p == "mode") { add(w, "m"); continue }
      if (w ~ /^(19|20)[0-9][0-9]$/ && p != "port") continue
      x = lc(W[i + 1]); if (x ~ MONTH || p ~ MONTH || p ~ /^(monday|tuesday|wednesday|thursday|friday|saturday|sunday)$/) continue
      if (p ~ /^(freebsd|debian|ubuntu|mint|windows|version|centos|fedora|server|question|questions|step|part|chapter|page|of|id)$/) continue
      x = lc(W[i + 1]); sub(/[.,:;]+$/, "", x)
      if (w == "0" && x ~ /^(means|switches|is|disables|turns|for|stands)$/) continue
      if ((x == "to" || x == "and" && p == "between") && W[i + 2] ~ /^[0-9]+/) continue   # "1 to 4", "between 1 and 5": the bound is the second number
      if (clause(t, index(t, " " w), length(w) + 1) ~ /default/) continue
      add(w, "n"); continue
    }
    if (w ~ /^"[^"]+"$/ && length(w) < 40) { gsub(/"/, "", w); add(w, "q") }
  }
  # quoted text with blanks
  v = s; while (match(v, /"[^"]+"/)) { w = substr(v, RSTART + 1, RLENGTH - 2); v = substr(v, RSTART + RLENGTH); if (length(w) < 40 && w ~ /[A-Za-z0-9]/) add(w, "q") }
  # "a group named x", "an account called y", "install the z package"
  v = t; while (match(v, /(group|account|user|share) (named|called) "?[a-z_][a-z0-9_.-]*/)) { w = substr(v, RSTART, RLENGTH); v = substr(v, RSTART + RLENGTH); sub(/^.* "?/, "", w); add(w, "a") }
  v = t; while (match(v, /(^| )install (the )?((package|program|tool) )?[a-z0-9][a-z0-9.+_-]*/)) { w = substr(v, RSTART, RLENGTH); v = substr(v, RSTART + RLENGTH); sub(/^.* /, "", w); sub(/[.:]$/, "", w); if (w !~ /^(it|them|a|an|any|anything|nothing|updates?|programs?|software)$/) add(w, "i") }
  v = t; while (match(v, /(the|own|its) (account|user) [a-z_][a-z0-9_-]*[a-z0-9]/)) { w = substr(v, RSTART, RLENGTH); v = substr(v, RSTART + RLENGTH); sub(/^.* /, "", w); if (w !~ /^(of|that|who|which|and|or|is|was|with|for|to|in|on|at|by|as|has|had|may|must|can|it|its|name|names|list|lists|here|there|folder|folders|file|files|database|password|passwords|rights|accounts?|interface|data|home|settings|groups?|ids?|logins?|shell|crontab|preferences|table|tables|names?|limit|limits|directory|process|processes|agent|mode|session|sessions)$/) add(w, "a") }
  # the README's accounts
  for (w in NAME) if (has(t, w)) add(w, "a")
  # without words like must, only, at most: a sentence counts when it names a value
  if (!ask) { for (i = 1; i <= nit; i++) if (KD[i] ~ /^[nvpfmq]$/) break; if (i > nit) return grp }
  if (grp == "" && (t ~ /^(it|its|it.s|they|their|them|this|these|there|here|the settings|the log|the file|the folder|in it|in its)[ ,]/)) grp = pg
  if (nit == 0) { if (grp == "" || !has(t, grp)) return grp; add(grp, "g") }
  CURG = grp
  never = (t ~ /(must stay|stays|do not|don.t|keep|kept|only|except)/)
  # a number belongs to the setting name nearest to it ("at most 3 tries (MaxAuthTries)", "(net.inet.tcp.blackhole, 2)")
  for (i = 1; i <= nit; i++) { POS[i] = index(t, lc(IT[i])); OWN[i] = 0 }
  for (i = 1; i <= nit; i++) if (KD[i] == "n") { b = 61
    for (j = 1; j <= nit; j++) if (KD[j] == "k" && POS[j]) { x = POS[i] - POS[j]; if (x < 0) x = -x; if (x < b) { b = x; OWN[i] = j } } }
  for (i = 1; i <= nit; i++) C[i] = covered(IT[i], KD[i], t, i)
  # "027 or 077", "2501, 127.0.0.1:2501 or localhost:2501": one of the choices in the config is enough
  for (i = 1; i <= nit; i++) if (C[i] != "c" && KD[i] ~ /^[nvpqm]$/) {
    cl = clause(t, index(t, lc(IT[i])), length(IT[i])); if (cl !~ / or /) continue
    for (j = 1; j <= nit; j++) if (j != i && C[j] == "c" && KD[j] ~ /^[nvpqm]$/ && index(cl, lc(IT[j]))) { C[i] = "c"; break }
  }
  un = ""; dn = ""
  for (i = 1; i <= nit; i++) {
    cov = C[i]
    if (cov == "c") continue
    # a value the scripts set that meets the README's counts; a mere word of theirs not when the sentence says keep, only, except ...
    if (cov ~ /^=/) { cov = substr(cov, 2); if (index(", " dn ", ", ", " cov ", ") == 0) dn = dn (dn == "" ? "" : ", ") cov; continue }
    if (cov != "" && !never) { if (index(", " dn ", ", ", " cov ", ") == 0) dn = dn (dn == "" ? "" : ", ") cov; continue }
    un = un (un == "" ? "" : ", ") (KD[i] == "m" ? "mode " : "") IT[i]
  }
  if (un == "" && dn == "") return grp
  if (un == "") { print "D\t" s "\t" dn; return grp }
  # the same things again (READMEs say a must-stay line twice): printed with the first
  rep = (grp SUBSEP un) in SAID; SAID[grp SUBSEP un] = 1
  keys = suggest(t, grp)
  print (rep ? "R" : "U") "\t" (grp == "" ? "-" : grp) "\t" s "\t" un "\t" keys
  return grp
}
function add(w, k,   i) { for (i = 1; i <= nit; i++) if (lc(IT[i]) == lc(w)) return; IT[++nit] = w; KD[nit] = k }
# covered(w, kind, t): "c" a config line carries it; "NAME VALUE (file)" the scripts set it by themselves; "" no
function covered(w, kind, t, me,   l, i, x, q, j, rel, o) {
  l = lc(w)
  if (kind == "k") {
    x = l; sub(/^-+/, "", x); sub(/^\[/, "", x); sub(/\]$/, "", x)
    if (has(ALL, x) || has(ALL, l)) return "c"
    if (x ~ /_/) { q = x; gsub(/_/, " ", q); if (has(ALLW, q)) return "c" }
    if (x in WV) {
      if (WV[x] == "" || !(x in WN)) return x " (" WF[x] ")"
      o = ""; for (j = 1; j <= nit; j++) if (KD[j] == "n" && OWN[j] == me) { if (!meets(WV[x], IT[j], t)) return ""; o = "=" }
      return o x " " WV[x] " (" WF[x] ")"
    }
    return ""
  }
  if (kind == "p" || kind == "f") {
    if (hasp(ALL, l)) return "c"
    x = l; sub(/\/+$/, "", x); if (x != l && hasp(ALL, x)) return "c"
    if (l in WP) return l " (" WP[l] ")"
    if (kind == "f") return ""
    # a folder a keep-list holds, or a file in it
    for (i = 1; i <= NC; i++) if (CK[i] ~ /(KEEP|_PATHS|_DIRS)/) { q = CT[i]; sub(/^[^=]*=/, "", q); gsub(/[()"\047]/, " ", q); j = split(q, Q, /[ \t]+/); for (rel = 1; rel <= j; rel++) if (Q[rel] ~ /^\// && (index(l "/", Q[rel] "/") == 1)) return "c" }
    return ""
  }
  if (kind == "a" || kind == "i" || kind == "g" || kind == "q") { if (has(ALL, l) || hasp(ALL, l) || has(ALLW, l)) return "c"; return "" }
  if (kind == "m") {
    # "at most mode 640": a mode line of the same program or file with no more bits
    for (i = 1; i <= NC; i++) if (match(CT[i], /mode (<=)?[0-7]?[0-7][0-7][0-7]/) && related(i, t)) { q = substr(CT[i], RSTART, RLENGTH); sub(/^mode (<=)?/, "", q); if (modeok(q, l)) return "c" }
    return ""
  }
  if (kind == "v") { if (hasp(ALL, l) || index(ALL, l)) return "c"; return "" }
  if (kind == "n") {
    # a number counts in a line that belongs to what the sentence is about
    for (i = 1; i <= NC; i++) if (has(CT[i], l) && related(i, t)) return "c"
    # the value of a README_SETTINGS entry, of whichever program
    for (i = 1; i <= NC; i++) if (CK[i] == "README_SETTINGS" && match(CT[i], /\|[ \t]*(<=|>=)?[ \t]*[0-9]+[ \t]*(\|[^|]*)?['"][ \t]*\)?$/)) { q = substr(CT[i], RSTART, RLENGTH); gsub(/[^0-9|]/, "", q); sub(/^\|/, "", q); sub(/\|.*$/, "", q); if (q == l) return "c" }
    # a number that the scripts' own value meets: "at most 3 authentication attempts (MaxAuthTries)"
    if (OWN[me]) { x = lc(IT[OWN[me]]); sub(/^-+/, "", x); if ((x in WN) && meets(WV[x], l, t)) return "=" x " " WV[x] " (" WF[x] ")" }
    return ""
  }
  return ""
}
# clause(t, p, l): the part of t around position p (length l) up to the next "," ";" or ")" on either side
function clause(t, p, l,   a, b, i, c) {
  a = 1; for (i = p - 1; i > 0; i--) { c = substr(t, i, 1); if (c == "," || c == ";" || c == ":") { a = i + 1; break } }
  b = length(t); for (i = p + l; i <= length(t); i++) { c = substr(t, i, 1); if (c == "," || c == ";" || c == ")") { b = i - 1; break } }
  return substr(t, a, b - a + 1)
}
# wantok(name, t): the scripts set NAME; does the sentence want what they set?
function wantok(x, t,   c, r, n, m, M, i, k) {
  c = clause(t, index(t, x), length(x)); r = c; k = index(r, x); r = substr(r, 1, k - 1) " " substr(r, k + length(x))
  m = split(r, M, /[^0-9]+/)
  for (i = 1; i <= m; i++) if (M[i] != "") { if (WV[x] !~ /^[0-9]+$/ || !meets(WV[x], M[i], r)) return ""; n = 1 }
  return x " " WV[x] " (" WF[x] ")"
}
# meets(have, want, t): have is fine for "at most want" / "at least want" / "want" as t says it
function meets(h, n, t,   p, b) {
  p = index(" " t " ", " " n " "); if (!p) p = index(t, n); b = substr(t, (p > 30 ? p - 30 : 1), (p > 30 ? 30 : p - 1))
  if (b ~ /(at most|no more than|up to|maximum of|not more than|from [0-9]+ to)[^0-9]*$/ || substr(t, p, 20) ~ /^[0-9]+ (or less|or fewer|at most)/) return h + 0 <= n + 0 && h + 0 > 0
  if (b ~ /(at least|no less than|minimum of)[^0-9]*$/ || substr(t, p, 20) ~ /^[0-9]+ (or more|or higher)/) return h + 0 >= n + 0
  return h + 0 == n + 0
}
function modeok(h, n,   i, a, b) { h = substr("000" h, length(h) + 4 - 3); n = substr("000" n, length(n) + 4 - 3); for (i = 1; i <= 3; i++) { a = substr(h, i, 1) + 0; b = substr(n, i, 1) + 0; if (int(a / 4) % 2 > int(b / 4) % 2 || int(a / 2) % 2 > int(b / 2) % 2 || a % 2 > b % 2) return 0 } return 1 }
# related(i, t): config line i is about the topic of the sentence t
function related(i, t,   k, x, j) {
  k = CK[i]
  for (j = 1; j <= nit; j++) { x = lc(IT[j]); if (KD[j] != "n" && length(x) > 2 && index(CT[i], x)) return 1 }
  if (t ~ /password|characters|digit|capital|letter/ && k ~ /^(PASS_|PASSWD|LOGIN_|WEAK|SET_PASSWORDS|FORCE_PW)/) return 1
  if (t ~ /(lock|failed|wrong|unsuccessful)/ && k ~ /^(LOCKOUT_|ENABLE_LOCKOUT|LOGIN_RETRIES|LOGIN_BACKOFF)/) return 1
  if (t ~ /(port|firewall|open|let in|reach|udp|tcp)/ && k ~ /^(UFW_|FW_)/) return 1
  if (t ~ /ssh/ && k ~ /^SSH_/) return 1
  if (t ~ /(kernel|sysctl|packets)/ && k ~ /^SYSCTL/) return 1
  if (t ~ /(idle|screen|time-?out|inactiv)/ && k ~ /^(SHELL_TMOUT|SCREEN)/) return 1
  if (t ~ /(home folder|home director|umask)/ && k ~ /^(HOME_|UMASK)/) return 1
  if (t ~ /(update|upgrade)/ && k ~ /^(UPGRADE|AUTO_UPDATES|FREEBSD_UPDATE|PKG_)/) return 1
  for (x in PROG) if ((has(t, x) || x == CURG) && (index(lc(k), x "_") == 1 || k == "README_SETTINGS" && has(CT[i], x))) return 1
  if (CURG != "" && k == "README_SETTINGS" && has(CT[i], CURG)) return 1
  return 0
}
# suggest(t, grp): config keys that could carry the sentence
function suggest(t, grp,   o, i, k, p, w, n, W, f, best, v) {
  o = ""
  # "fs.protected_fifos (2)", "kernel.kptr_restrict [1]": a kernel setting with its value in brackets is a README_SETTINGS line as it stands
  v = t; while (match(v, /[a-z][a-z0-9_]*(\.[a-z0-9_-]+)+[ \t]*[(\[][ \t]*[-a-z0-9_.]+([ \t]+-?[0-9]+)*[ \t]*[)\]]/)) {
    w = substr(v, RSTART, RLENGTH); v = substr(v, RSTART + RLENGTH)
    k = w; sub(/[ \t]*[(\[].*$/, "", k); p = w; sub(/^[^(\[]*[(\[][ \t]*/, "", p); sub(/[ \t]*[)\]]$/, "", p)
    if (k ~ SYSCTL && k !~ /\.(conf|txt|log|html?|com|org)$/ && !has(ALL, k)) o = o " README_SETTINGS('- | /etc/sysctl.conf | " k " | " p "')" }
  if (grp != "") {
    p = toupper(grp); gsub(/[^A-Z0-9]/, "_", p)
    for (i = 1; i <= NX; i++) {
      k = XK[i]; if (index(k, p "_") != 1 || k ~ /_FIX$|_HARDEN$/) continue
      w = lc(k); sub(/^[^_]*_/, "", w); gsub(/_/, "", w)
      n = split(t, W, /[^a-z0-9]+/); for (f = 1; f <= n; f++) if (length(W[f]) > 3 && (index(W[f], w) || index(w, W[f]) && length(W[f]) >= length(w) - 2)) { o = o " " k; break }
    }
    for (i = 1; i <= nit; i++) if (KD[i] ~ /^[kn]$/) { best = 1; break }
    if (best || o == "") { f = ""; for (i = 1; i <= nit; i++) if (KD[i] == "p" || KD[i] == "f") { f = IT[i]; if (IT[i] ~ /\.(conf|cfg|cf|ini|cnf|lua|xml|json|yml|yaml|local)$|config$/) break }
      o = o " README_SETTINGS('" grp " | " (f == "" ? "FILE" : f) " | KEY | VALUE')" }
  }
  if (t ~ /(administrator|admin rights|sudo group|wheel)/) o = o " AUTHORIZED_ADMINS"
  if (t ~ /(create|make|add) (a |an )?(standard |new |ordinary )?(account|user)|new employee/) o = o " NEW_USERS"
  if (t ~ /group (named|called)/) o = o " GROUPS_CREATE GROUP_ADD"
  if (t ~ /(next|first) (login|log-in|sign-in)|choose a new password|change (it|her password|his password|their password) at/) o = o " FORCE_PW_CHANGE"
  if (t ~ /(^| )install /) o = o " INSTALL_PACKAGES"
  if (t ~ /(keep running|must run|part of daily operations|must stay installed|remain installed)/) o = o " REQUIRED_SERVICES REQUIRED_PACKAGES"
  if (t ~ /(port|firewall)/ && t ~ /(open|let in|reach|allow)/) o = o (FREEBSD ? " FW_ALLOW" : " UFW_ALLOW")
  if (t ~ /(business data|must not be deleted|in place|everything (in|under) \/)/) o = o " MEDIA_KEEP_PATHS"
  if (t ~ /password/ && t ~ /(characters| long[ ,.])/) o = o " PASS_MINLEN"
  if (t ~ /password/ && t ~ /(expire|changed after|at most [0-9]+ days)/) o = o " PASS_MAX_DAYS"
  if (t ~ /password/ && t ~ /(last [0-9]+|remember|used again)/) o = o " PASS_REMEMBER"
  if (t ~ /(^| )(locks?|lockout) /) o = o " LOCKOUT_DENY"
  # "at most mode 640" of a named file or folder: README_SETTINGS takes "name | /path | mode <=640" for any of them
  if (t ~ /mode [0-7][0-7][0-7]/) { f = ""; m = ""
    for (i = 1; i <= nit; i++) { if (f == "" && (KD[i] == "p" || KD[i] == "f") && IT[i] ~ /^\//) f = IT[i]; if (m == "" && KD[i] == "m") m = IT[i] }
    if (m == "" && match(t, /mode [0-7][0-7][0-7]/)) m = substr(t, RSTART + 5, 3)
    o = o " README_SETTINGS('" (grp == "" ? "-" : grp) " | " (f == "" ? "PATH" : f) " | mode <=" m "')" }
  if (o == "") o = " README_SETTINGS"
  return substr(o, 2)
}
