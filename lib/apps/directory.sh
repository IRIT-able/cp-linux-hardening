#!/usr/bin/env bash
# lib/apps/directory.sh - directory and login servers: OpenLDAP slapd, MIT Kerberos (KDC and kadmind), 389 Directory
# Server, LDAP Account Manager, phpLDAPadmin and the NIS server ypserv.
# Changes what is plainly wrong: everybody may write, password hashes readable without a login, admin rights for all in
# kadm5.acl, plain-text and packaged default passwords, root as the account, old TLS, logging off, secrets readable by all.
# Reported: what clients may depend on (reading without a login, no TLS, who may use NIS), with an option for each.

app_opt SLAPD_ANONYMOUS "yes"          # "no": nobody reads the OpenLDAP directory without a login
app_opt SLAPD_REQUIRE_TLS "no"         # "yes": OpenLDAP refuses passwords on unencrypted connections
app_opt SLAPD_ADMIN_PASSWORD ""        # new password of the directory administrator (rootdn)
app_opt DIRSRV_ANONYMOUS "yes"         # the same three for 389 Directory Server
app_opt DIRSRV_REQUIRE_TLS "no"
app_opt LAM_PASSWORD ""                # LDAP Account Manager: configuration password; empty: a new one replaces the default "lam"
app_opt PHPLDAPADMIN_ANONYMOUS "no"    # "yes": phpLDAPadmin may be used without a login
app_opt_list YPSERV_NETWORKS           # the NIS clients' networks from the README, (192.0.2.0/24)

app_register slapd "OpenLDAP" have="slapd /usr/local/libexec/slapd" unit="slapd" rc="slapd" names="ldap openldap openldap-server openldap2?-server"
app_register krb5-kdc "Kerberos KDC" have="krb5kdc /usr/libexec/krb5kdc" unit="krb5-kdc krb5-admin-server" rc="kdc kadmind" names="kerberos kdc krb5 krb5kdc kadmind kadmin krb5-admin-server krb5-122"
app_register dirsrv "389 Directory Server" have="ns-slapd /usr/local/sbin/ns-slapd" unit="dirsrv@*" rc="dirsrv" names="ldap 389-ds 389-ds-base 389ds dirsrv.target"
app_register ldap-account-manager "LDAP Account Manager" have="/usr/share/ldap-account-manager/lib/config.inc /usr/local/www/lam/lib/config.inc" names="lam" web=yes run=lam_harden
app_register phpldapadmin "phpLDAPadmin" have="/etc/phpldapadmin/config.php /usr/share/phpldapadmin/htdocs /usr/local/www/phpldapadmin/htdocs" names="phpldapadmin-php8?" web=yes
app_register ypserv "NIS server" have="ypserv" unit="ypserv yppasswdd ypxfrd" rc="ypserv yppasswdd ypxfrd" names="nis yp nis-server nis_server yppasswdd"

# ---------- shared ----------
# directory_ldif FILE get|set|all|dns DN ATTR [VALUES]: reads and edits LDIF settings (cn=config of OpenLDAP, dse.ldif).
# DN "*": the first entry. set: VALUES, one a line, become all the values of ATTR ("": the attribute goes); every other line stays as it was.
directory_ldif() {
  _DD=${3:-} _DK=${4:-} _DV=${5:-} LC_ALL=C awk -v op="$2" '
    function b64(s,   i, n, v, k, out, c) { out = ""; n = 0; v = 0
      for (i = 1; i <= length(s); i++) { k = index(B, substr(s, i, 1)); if (!k) continue
        v = v * 64 + k - 1; n += 6
        if (n >= 8) { n -= 8; c = int(v / P[n]); v = v % P[n]; out = out (c == 10 || c == 13 ? " " : sprintf("%c", c)) } }
      return out }
    function nd(s) { s = tolower(s); gsub(/[ \t]*,[ \t]*/, ",", s); gsub(/[ \t]*=[ \t]*/, "=", s); sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
    function split1(l,   p) { AN = ""; AV = ""; if (l ~ /^#/ || !(p = index(l, ":"))) return 0
      AN = tolower(substr(l, 1, p - 1)); AV = substr(l, p + 1); if (AV ~ /^:/) AV = b64(substr(AV, 2)); else { sub(/^[ \t]+/, "", AV); sub(/\r$/, "", AV) } return 1 }
    function put(   k) { for (k = 1; k <= nw; k++) print K ": " W[k]; done = 1 }
    BEGIN { B = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; P[0] = 1; for (i = 1; i < 8; i++) P[i] = P[i - 1] * 2
      K = ENVIRON["_DK"]; D = ENVIRON["_DD"]; V = ENVIRON["_DV"]; nw = (V == "" ? 0 : split(V, W, "\n"))
      if (V ~ /[\001-\010\013-\037\177-\377]/) exit (bad = 3) }
    { if (n && $0 ~ /^ /) { L[n] = L[n] substr($0, 2); R[n] = R[n] "\n" $0 } else { L[++n] = $0; R[n] = $0 } }
    END { if (bad) exit bad
      for (i = 1; i <= n; i++) { hit = 0
        if (L[i] ~ /^[ \t\r]*$/) in_ = 0
        else if (split1(L[i])) {
          if (AN == "dn") { ne++; dn = AV; in_ = (D == "*" ? ne == 1 : nd(AV) == nd(D)); if (op == "dns") print AV }
          else if (AN == tolower(K)) { if (op == "all") print dn "\t" AV; if (in_) { hit = 1; have = have (nh++ ? "\n" : "") AV } } }
        if (in_) last = i; H[i] = hit }
      if (op == "get") { if (!nh) exit 1; print have; exit 0 }
      if (op != "set") exit 0
      if (have == V || !last) { for (i = 1; i <= n; i++) print R[i]; exit 0 }
      for (i = 1; i <= n; i++) { if (H[i]) { if (!done) put() } else print R[i]; if (i == last && !done) put() } }' "$1"
}
directory_b64() { printf %s "$1" | openssl base64 -A; }
# A program file that no package brought. The question only has an answer when the package list can be read (it knows
# bash then) and, on FreeBSD, for files outside the base system.
directory_foreign() {
  [[ $APP_OS == freebsd && $1 != /usr/local/* && $1 != /home/* && $1 != /tmp/* && $1 != /var/* && $1 != /opt/* ]] && return 1
  if [[ $APP_OS == freebsd ]]; then is_pkg_file /usr/local/bin/bash || return 1; else is_pkg_file /bin/bash || is_pkg_file /usr/bin/bash || return 1; fi
  is_pkg_file "$1" && return 1; return 0
}
directory_open() { [[ -n $(find "$1" -prune \( -perm -004 -o -perm -002 \) 2>/dev/null) ]]; }   # others can read or write it
# The library's mask does not know these names; without this a changed line would show the password in the log.
directory_mask() { sed -E 's/((rootpw|passwd?|password|passwort|secret|token|bind_pass)[^[:alnum:]]+)[^[:space:]].*$/\1.../I'; }
directory_words() { printf '%s\n' password passw0rd Password1 'P@ssw0rd' changeme secret admin administrator root toor manager openldap ldap lam letmein default 123456 12345678 123456789 1234567890 qwerty; }
directory_try() { # HASH SALT-FILE-LENGTH word -> 0 when the {SSHA} {SHA} {SMD5} {MD5} hash is that of the word
  local h=$1 w=$2 a=sha1 n=20 t rc; case ${h^^} in "{SSHA}"*|"{SHA}"*) ;; "{SMD5}"*|"{MD5}"*) a=md5; n=16 ;; *) return 1 ;; esac
  command -v openssl >/dev/null || return 1
  t=$(mktemp "$_APP_T/h.XXXXXX") || return 1; h=${h#*\}}
  # LDAP Account Manager writes the salt as a second base64 word.
  if [[ $h == *' '* ]]; then { openssl base64 -d -A <<<"${h%% *}"; openssl base64 -d -A <<<"${h#* }"; } >"$t" 2>/dev/null; else openssl base64 -d -A <<<"$h" >"$t" 2>/dev/null; fi
  cmp -s <(head -c $n "$t") <({ printf %s "$w"; tail -c +$((n + 1)) "$t"; } | openssl dgst -$a -binary); rc=$?; rm -f "$t"; return $rc
}
directory_weak() { # stored password, hashed or not, [names it must not be] -> 0 when it is empty or well known
  local w v=$1; shift; v=${v#"{CLEAR}"}; v=${v#"{CLEARTEXT}"}
  [[ $v == "{"*"}"* ]] || { app_weak_password "$v" "$@"; return; }
  while IFS= read -r w; do directory_try "$v" "$w" && return 0; done < <(directory_words; (( $# )) && printf '%s\n' "$@"); return 1
}
directory_plain() { [[ -n $1 && ! $1 =~ ^\{[A-Za-z0-9_./-]+\} ]] || [[ ${1^^} == "{CLEAR}"* || ${1^^} == "{CLEARTEXT}"* ]]; }   # not hashed

# ---------- OpenLDAP ----------
# Settings are either a folder of LDIF files (cn=config, slapd-config(5)) or slapd.conf(5). SLAPD_KIND says which, SLAPD_AT where.
slapd_where() {
  local v
  if [[ $APP_OS == freebsd ]]; then
    v=$(app_arg_get rc:slapd_flags -F) || v=""; [[ -n $v ]] || { [[ $(_app_rc_get slapd_cn_config | tr A-Z a-z) =~ ^(yes|true|on|1)$ ]] && v=$APP_ETC/openldap/slapd.d; }
    [[ -n $v ]] || v=$(app_arg_get rc:slapd_flags -f) || v=""
    [[ -n $v ]] || v=$APP_ETC/openldap/slapd.conf
  else
    v=$(app_get sh /etc/default/slapd SLAPD_CONF); [[ -n $v && -e $v ]] || { v=/etc/ldap/slapd.d; [[ -f "$v/cn=config.ldif" ]] || v=/etc/ldap/slapd.conf; }
  fi
  SLAPD_AT=$v; if [[ -d $v ]]; then SLAPD_KIND=ldif; [[ -f "$v/cn=config.ldif" ]]; else SLAPD_KIND=conf; [[ -f $v ]]; fi
}
slapd_ldif_set() { # FILE ATTR VALUES: like directory_ldif, with a new checksum in the second line (slapd warns about a wrong one)
  local t c; t=$(mktemp "$_APP_T/l.XXXXXX") || return 1
  directory_ldif "$1" set '*' "$2" "$3" >"$t" || return 3
  if ! cmp -s "$t" "$1" && [[ $(sed -n 2p "$t") == "# CRC32 "* ]]; then
    # gzip ends its output with the CRC32 of the data, lowest byte first.
    c=$(tail -n +3 "$t" | gzip -c | tail -c 8 | head -c 4 | od -An -tx1 | awk '{ print $4 $3 $2 $1 }')
    [[ ${#c} == 8 ]] && { sed "2s/.*/# CRC32 $c/" "$t"; return; }
  fi
  cat "$t"
}
# slapd_conf FILE get|set KEY [VALUE]: a global line of slapd.conf. A line that starts with a blank belongs to the one above.
slapd_conf() {
  _SV=${4:-} LC_ALL=C awk -v op="$2" -v key="$3" '
    { if (n && $0 ~ /^[ \t]/ && $0 ~ /[^ \t\r]/) { t = $0; sub(/^[ \t]+/, "", t); L[n] = L[n] " " t; R[n] = R[n] "\n" $0 } else { L[++n] = $0; R[n] = $0 } }
    END { V = ENVIRON["_SV"]
      for (i = 1; i <= n; i++) { t = L[i]; sub(/\r$/, "", t); if (t ~ /^#/ || t == "") continue
        k = t; sub(/[ \t].*$/, "", k); k = tolower(k); if (k == "database" || k == "backend") { if (!db) db = i; continue }
        if (!db) lastg = i
        if (k == tolower(key)) { v = t; if (!sub(/^[^ \t]+[ \t]+/, "", v)) v = ""; gsub(/"/, "", v); sub(/[ \t]+$/, "", v); have = have (nh++ ? " " : "") v; H[i] = 1 } }
      if (op == "get") { if (!nh) exit 1; print have; exit 0 }
      for (i = 1; i <= n; i++) {
        if (i == db && !nh && V != "") print key "\t" V
        if (H[i]) { if (V != "" && !done++) print key "\t" V; else { t = R[i]; gsub(/\n/, "\n# ", t); print "# disabled by cp scripts: " t } } else print R[i] }
      if (!db && !nh && V != "") print key "\t" V }' "$1"
}
slapd_global() { # ATTRIBUTE -> the LDIF file it is in (some may stand in the frontend entry)
  local f; for f in "$SLAPD_AT/cn=config.ldif" "$SLAPD_AT"/cn=config/olcDatabase=*frontend.ldif; do [[ -f $f ]] && directory_ldif "$f" get '*' "$1" >/dev/null && { echo "$f"; return; }; done
  echo "$SLAPD_AT/cn=config.ldif"; }
slapd_get() { # ATTRIBUTE slapd.conf-KEY -> values with blanks between
  if [[ $SLAPD_KIND == ldif ]]; then directory_ldif "$(slapd_global "$1")" get '*' "$1" | tr '\n' ' ' | sed 's/{[0-9]*}//g; s/ $//'; else slapd_conf "$SLAPD_AT" get "$2"; fi; }
slapd_set() { # ATTRIBUTE slapd.conf-KEY VALUE why ("" takes it out)
  if [[ $SLAPD_KIND == ldif ]]; then app_edit "$(slapd_global "$1")" "$1: ${3:-(off)} ($4)" slapd_ldif_set "$1" "$3"; else app_edit "$SLAPD_AT" "$2: ${3:-(off)} ($4)" slapd_conf set "$2" "$3"; fi; }

# Access rules, slapd.access(5). fix(rule, kind) returns the corrected rule; INS is a rule that must stand in front of it.
# "*", "anonymous" and "users" (everybody who can log in) lose the right to write everything; hashes are for checking a
# login only. Clauses for named accounts, groups and "self" stay word for word.
# shellcheck disable=SC2016
SLAPD_ACL='
  function tok(s,   i, c, q, w, k) { k = 0; w = ""; q = 0
    for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); if (c == "\"") { q = !q; w = w c } else if (!q && (c == " " || c == "\t" || c == "\r")) { if (w != "") T[++k] = w; w = "" } else w = w c }
    if (w != "") T[++k] = w; return k }
  function rank(a) { a = tolower(a)   # -2: no access level
    if (a in LV) return LV[a]
    if (a ~ /^(real)?self(none|disclose|auth|compare|search|read|write|add|delete|manage)$/) return 0
    if (a ~ /^[=+][0mwrscdxaz]+$/) return a ~ /m/ ? 7 : a ~ /[waz]/ ? 6 : a ~ /r/ ? 5 : a ~ /s/ ? 4 : a ~ /c/ ? 3 : a ~ /x/ ? 2 : a ~ /d/ ? 1 : 0
    if (a ~ /^-[0mwrscdxaz]+$/) return 0
    return -2 }
  function class(w) { w = tolower(w); gsub(/"/, "", w)
    if (w == "*" || w ~ /^(dn(\.regex)?|dn\.regexp|peername(\.regex)?)=\^?\.?[*]\$?$/ || w ~ /^peername\.ip=0\.0\.0\.0(%0\.0\.0\.0|\/0)$/) return "A"
    if (w == "anonymous" || w == "realanonymous") return "N"
    if (w == "users" || w == "realusers" || w ~ /^dn(\.regex)?=\^?\.\+\$?$/) return "U"
    if (w == "self" || w == "realself") return "S"
    return "X" }
  function fresh(   k) { for (k in COV) delete COV[k] }
  function fix(rule, kind,   n, i, j, w, lw, what, attrs, dn, filt, nc, who, wn, miss, P, k, r, c, out, leak, one, keep, self) {
    INS = ""; n = tok(rule); if (tolower(T[1]) != "to") return rule
    what = ""; attrs = ""; dn = ""; filt = 0; one = 0; P = 0
    for (i = 2; i <= n && tolower(T[i]) != "by"; i++) { w = T[i]; lw = tolower(w); what = what (what == "" ? "" : " ") w
      if (lw ~ /^attrs?=/) { attrs = lw; sub(/^attrs?=/, "", attrs); gsub(/"/, "", attrs) }
      else if (lw ~ /^(filter|val)/) filt = 1
      else if (lw != "*") { dn = dn (dn == "" ? "" : " ") w; if (lw ~ /^dn\.(base|exact|baseobject|one|onelevel)=/ || lw ~ /^dn="?"?$/) one = 1 } }
    nc = 0
    while (i <= n) { nc++; WHO[nc] = ""; MASK[nc] = ""; CTL[nc] = ""; wn = 0
      for (i++; i <= n && tolower(T[i]) != "by"; i++) { lw = tolower(T[i])
        if (lw ~ /^(stop|continue|break)$/) CTL[nc] = T[i]
        else if (wn && rank(lw) > -2) MASK[nc] = T[i]
        else { WHO[nc] = WHO[nc] (wn++ ? " " : "") T[i] } }
      CL[nc] = (wn == 1) ? class(WHO[nc]) : "X" }
    if (attrs != "") for (k = 1; k <= NS; k++) if (index("," attrs ",", "," tolower(SA[k]) ",")) { P = 1; COV[(dn == "" ? "*" : tolower(dn)) SUBSEP k] = 1; if (filt) delete COV[(dn == "" ? "*" : tolower(dn)) SUBSEP k] }
    leak = 0; keep = ""; self = 0; out = "to " (what == "" ? "*" : what)
    for (j = 1; j <= nc; j++) { r = MASK[j] == "" ? 0 : rank(MASK[j]); c = CL[j]
      if (c == "A" || c == "N" || c == "U") {
        if (kind == "config") { if (r > 0) MASK[j] = "none"; else if (GLOBAL && c == "A" && MASK[j] == "" && tolower(CTL[j]) == "break") { MASK[j] = "none"; CTL[j] = "" } }
        else if (P) { if (r > 2) MASK[j] = "auth" }
        else { if (r >= 6) { if (c == "U" && (attrs != "" || dn != "")) NOTES = NOTES "every account that can log in may write: to " what " - narrow it when the README does not ask for it\n"
                             else { MASK[j] = "read"; if (c == "U") NOTES = NOTES "every account that can log in could write the whole directory and now only reads it - a program that writes with an own account needs a rule for that account\n" } }
               if (r >= 3) leak = 1 } }
      else { keep = keep " by " WHO[j] (MASK[j] == "" ? "" : " " MASK[j]) (CTL[j] == "" ? "" : " " CTL[j]); if (c == "S") self = 1 }
      out = out " by " WHO[j] (MASK[j] == "" ? "" : " " MASK[j]) (CTL[j] == "" ? "" : " " CTL[j]) }
    if (kind == "data" && leak && attrs == "" && !filt && !one) { miss = ""
      for (k = 1; k <= NS; k++) if (!(("*" SUBSEP k) in COV) && !((tolower(dn) SUBSEP k) in COV)) { miss = miss (miss == "" ? "" : ",") SA[k]; COV[(dn == "" ? "*" : tolower(dn)) SUBSEP k] = 1 }
      if (miss != "") INS = "to " (dn == "" ? "" : dn " ") "attrs=" miss keep (self ? "" : " by self write") " by anonymous auth by * none" }
    return out }
  function same(a, b) { gsub(/[ \t]+/, " ", a); gsub(/[ \t]+/, " ", b); sub(/^ /, "", a); sub(/ $/, "", a); return a == b }
  BEGIN { GLOBAL = ENVIRON["_SG"] + 0; NS = split(ENVIRON["_SA"], SA, ","); split("none disclose auth compare search read write manage", x, " "); for (i = 1; i <= 8; i++) LV[x[i]] = i - 1; LV["add"] = LV["delete"] = 6
          D1 = "to attrs=" ENVIRON["_SA"] " by self write by anonymous auth by * none"; D2 = "to * by * read" }
'
slapd_secrets() { # the attributes with password hashes that this server's schema knows
  local a f out=userPassword all="" files=()
  if [[ $SLAPD_KIND == ldif ]]; then files=("$SLAPD_AT/cn=config/cn=schema.ldif" "$SLAPD_AT"/cn=config/cn=schema/*.ldif); else while read -r f; do [[ -f $f ]] && files+=("$f"); done < <(sed -n 's/^[Ii]nclude[[:space:]]*"\{0,1\}\([^"[:space:]]*\).*/\1/p' "$SLAPD_AT"); fi
  for f in "${files[@]}"; do [[ -f $f ]] && all+=$(awk '/^ / { l = l substr($0, 2); next } { print l; l = $0 } END { print l }' "$f"); done
  for a in sambaNTPassword sambaLMPassword krbPrincipalKey krb5Key; do grep -qi "'$a'" <<<"$all" && out+=",$a"; done
  echo "$out"
}
slapd_acl_ldif() { # FILE KIND SECRETS EMPTY notes|"" : the entry's olcAccess values corrected. EMPTY=1: no rule stands anywhere
  local old new
  # "break" goes on to the rules for all databases. When those let everybody read, the settings end up open too.
  local -x _SG=${global:-0}
  old=$(directory_ldif "$1" get '*' olcAccess | sed 's/^{[-0-9]*}//')
  new=$(_SA=$3 LC_ALL=C awk -v kind="$2" -v empty="$4" -v notes="${5:-}" "$SLAPD_ACL"'
    $0 != "" { n++; f = fix($0, kind); if (INS != "") O[++m] = INS; O[++m] = same($0, f) ? $0 : f }
    END { if (notes != "") { printf "%s", NOTES; exit } if (!n && kind == "data" && empty == 1) { O[++m] = D1; O[++m] = D2 } for (i = 1; i <= m; i++) print "{" i - 1 "}" O[i] }' <<<"$old") || return 3
  [[ -n ${5:-} ]] && { [[ -n $new ]] && printf '%s\n' "$new"; return 0; }
  slapd_ldif_set "$1" olcAccess "$new"
}
slapd_acl_conf() { # FILE KIND SECRETS EMPTY notes|"" : the same for the "access" lines of slapd.conf, one list for each database
  _SA=$3 LC_ALL=C awk -v kind0="$2" -v other="$4" -v notes="${5:-}" "$SLAPD_ACL"'
    { if (n && $0 ~ /^[ \t]/ && $0 ~ /[^ \t\r]/) { t = $0; sub(/^[ \t]+/, "", t); L[n] = L[n] " " t; R[n] = R[n] "\n" $0 } else { L[++n] = $0; R[n] = $0 } }
    function show(r) { gsub(/ by /, "\n\tby ", r); return "access " r }
    END { kind = kind0; sec = 0
      for (i = 1; i <= n; i++) { t = L[i]; if (t ~ /^#/ || t ~ /^[ \t\r]*$/) continue
        k = tolower(t); sub(/[ \t].*$/, "", k)
        if (k == "database") { v = tolower(t); sub(/^[^ \t]+[ \t]+/, "", v); gsub(/["\r \t]/, "", v); sec++; fresh()
          kind = v == "config" ? "config" : v == "monitor" ? "monitor" : v ~ /^(frontend|mdb|hdb|bdb|wt|ldif|sql|ndb)$/ ? "data" : "proxy"; KD[sec] = (v == "frontend") ? "" : kind }
        END_[sec] = i
        if (k == "access") { v = t; sub(/^[^ \t]+[ \t]+/, "", v); CNT[sec]++; f = fix(v, kind); if (INS != "") NEW[i] = show(INS) "\n"; if (INS != "" || !same(v, f)) NEW[i] = NEW[i] (same(v, f) ? R[i] : show(f)) } }
      if (notes != "") { printf "%s", NOTES; exit }
      for (i = 1; i <= n; i++) { print (i in NEW) ? NEW[i] : R[i]
        for (s = 1; s <= sec; s++) if (END_[s] == i && KD[s] == "data" && !CNT[s] && !CNT[0] && other == 1) { print show(D1); print show(D2) } } }' "$1"
}
slapd_rootpw_all() { # -> "file<TAB>database<TAB>password" for each administrator password
  local f v
  if [[ $SLAPD_KIND == ldif ]]; then for f in "$SLAPD_AT"/cn=config/olcDatabase=*.ldif; do v=$(directory_ldif "$f" get '*' olcRootPW) && printf '%s\t%s\t%s\n' "$f" "$(directory_ldif "$f" get '*' olcDatabase | sed 's/^{.*}//')" "$v"; done
  else awk -v f="$SLAPD_AT" 'tolower($1) == "database" { d = $2 } tolower($1) == "rootpw" { v = $0; sub(/^[^ \t]+[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); if (v ~ /^".*"$/) v = substr(v, 2, length(v) - 2); print f "\t" d "\t" v }' "$SLAPD_AT"; fi
}
slapd_hash() { # clear password -> {SSHA}...; through a file, so that it is in no process list
  local t; t=$(mktemp "$_APP_T/p.XXXXXX") || return 1; printf %s "$1" >"$t"; slappasswd -n -h '{SSHA}' -T "$t"; rm -f "$t"; }
slapd_rootpw_set() { # FILE DATABASE NEW: the administrator password of that database, hashed ("": the present one, only hashed)
  local f=$1 d=$2 p=$3 h
  if [[ $SLAPD_KIND == ldif ]]; then
    [[ -n $p ]] || { p=$(directory_ldif "$f" get '*' olcRootPW); p=${p#"{CLEARTEXT}"}; }
    h=$(slapd_hash "$p") && [[ $h == "{SSHA}"* ]] || return 3; slapd_ldif_set "$f" olcRootPW "$h"; return
  fi
  [[ -n $p ]] || { p=$(SLAPD_AT=$f slapd_rootpw_all | awk -F'\t' -v d="$d" '$2 == d { print substr($0, length($1) + length($2) + 3); exit }'); p=${p#"{CLEARTEXT}"}; }
  h=$(slapd_hash "$p") && [[ $h == "{SSHA}"* ]] || return 3
  _SH=$h awk -v d="$d" 'tolower($1) == "database" { x = $2 } tolower($1) == "rootpw" && x == d && !z++ { print "rootpw\t" ENVIRON["_SH"]; next } { print }' "$f"
}
slapd_gnutls() { # priority string -> without weak parts, and with the old versions off unless it names versions to leave out
  awk -v v="$1" 'BEGIN { n = split(v, a, ":"); for (i = 1; i <= n; i++) { l = tolower(a[i])
      if (a[i] == "" || l ~ /^[+]?(null|e?null|anon-.*|export.*|low|arcfour.*|vers-ssl.*|vers-tls1[.][01]|vers-tls-all)$/) continue
      if (l ~ /^[-!]vers-(all|tls-all|tls1[.]0)$/) off = 1; o = o (o == "" ? "" : ":") a[i] }
    if (o == "") o = "NORMAL"; if (!off) o = o ":-VERS-ALL:+VERS-TLS1.2:+VERS-TLS1.3"; print o }'
}
slapd_own() { local a=$1 d; shift; for d; do [[ -d $d ]] && find "$d" -user root ! -type s -exec chown -h "$a" {} +; done; return 0; }
slapd_private() { local d; for d; do find "$d" \( -type f -o -type d \) \( -perm -004 -o -perm -002 -o -perm -001 \) -exec chmod o-rwx {} +; done; }

SLAPD_SCRIPT="hands every request to a program of its own - check who needs it"
SLAPD_MONITOR="the status database (cn=Monitor) shows everybody who is connected and what the server does - give it a rule for the administrator only, unless a monitoring program reads it without a login"
slapd_monitor_open() { [[ -z $1 ]] || grep -qiE 'by[[:space:]]+(\*|anonymous|users)[[:space:]]+(read|search|compare|write|manage)' <<<"$1"; }   # without a rule everybody reads

slapd_harden() {
  local acct=openldap v w f d p secrets empty=1 global=0 kind dirs=() tls gnutls="" rest inc
  _app_mask() { directory_mask; }
  [[ $APP_OS == freebsd ]] && acct=ldap
  slapd_where || { report "$APP_TITLE: no settings found in $SLAPD_AT"; return; }

  # ---- account ----
  if [[ $APP_OS == freebsd ]]; then app_rc slapd_owner ldap:ldap "the directory server needs no root rights after its start" ok='!~^((root|0)(:.*)?|none|default)?$' unset=ok
  else
    f=/etc/default/slapd; v=$(app_get sh $f SLAPD_USER); [[ -n $v && $v != root && $v != 0 ]] && acct=$v
    while IFS= read -r d; do dirs+=("$d"); done < <(slapd_datadirs)
    f=/etc/default/slapd; app_together
    app_set sh $f SLAPD_USER "$acct" "the directory server needs no root rights after its start" ok='!~^(root|0)?$'
    app_set sh $f SLAPD_GROUP "$(id -gn "$acct" 2>/dev/null || echo "$acct")" "nor root's group" ok='!~^(root|0)$' unset=ok
    [[ -d $SLAPD_AT ]] && dirs+=("$SLAPD_AT")
    id "$acct" >/dev/null 2>&1 && (( ${#dirs[@]} )) && [[ -n $(find "${dirs[@]}" /run/slapd -user root ! -type s 2>/dev/null | head -1) ]] && app_do "files root wrote go to $acct, or it cannot start" slapd_own - "$acct" "${dirs[@]}" /run/slapd
    app_apart
  fi

  # ---- who may read and write ----
  secrets=$(slapd_secrets)
  if [[ $SLAPD_KIND == ldif ]]; then
    for f in "$SLAPD_AT"/cn=config/olcDatabase=*.ldif; do [[ $f == *frontend* ]] && directory_ldif "$f" get '*' olcAccess >/dev/null && empty=0
      [[ $f == *frontend* ]] && directory_ldif "$f" get '*' olcAccess | grep -qiE '^(\{[-0-9]+\})?to \* .*by (\*|users|anonymous) (compare|search|read|write|manage)' && global=1; done
    for f in "$SLAPD_AT"/cn=config/olcDatabase=*.ldif; do [[ -f $f ]] || continue
      v=$(directory_ldif "$f" get '*' olcDatabase); v=${v#\{*\}}
      case $v in config) kind=config ;; monitor) kind=monitor; slapd_monitor_open "$(directory_ldif "$f" get '*' olcAccess)" && report "$APP_TITLE: $SLAPD_MONITOR ($f)" ;; frontend|mdb|hdb|bdb|wt|ldif|sql|ndb) kind=data ;; perl|shell|sock) report "$APP_TITLE: a database of the type '$v' $SLAPD_SCRIPT ($f)"; kind=proxy ;; *) kind=proxy ;; esac
      app_edit "$f" "access rules of $v: nobody writes without rights, password hashes only for logging in" slapd_acl_ldif "$kind" "$secrets" "$([[ $v == frontend ]] && echo 0 || echo $empty)"
      while IFS= read -r p; do [[ -n $p ]] && report "$APP_TITLE: $p ($f)"; done < <(slapd_acl_ldif "$f" "$kind" "$secrets" 0 notes)
    done
  else
    while read -r inc; do [[ -f $inc && $inc != */schema/* ]] || continue
      grep -qiE '^access[[:space:]]' "$inc" && empty=0; app_edit "$inc" "access rules: nobody writes without rights, password hashes only for logging in" slapd_acl_conf data "$secrets" 0
      app_secret "$inc" "$acct" "access rules and passwords can be in it"
    done < <(sed -n 's/^[Ii]nclude[[:space:]]*"\{0,1\}\([^"[:space:]]*\).*/\1/p' "$SLAPD_AT")
    app_edit "$SLAPD_AT" "access rules: nobody writes without rights, password hashes only for logging in" slapd_acl_conf data "$secrets" "$empty"
    while IFS= read -r p; do [[ -n $p ]] && report "$APP_TITLE: $p ($SLAPD_AT)"; done < <(slapd_acl_conf "$SLAPD_AT" data "$secrets" 0 notes)
    while read -r v; do case $v in perl|shell|sock) report "$APP_TITLE: a database of the type '$v' $SLAPD_SCRIPT ($SLAPD_AT)" ;;
      monitor) slapd_monitor_open "$(awk 'tolower($1) == "database" { m = (tolower($2) == "monitor") } m && tolower($1) == "access" { on = 1; print; next } /^[^ \t]/ { on = 0 } m && on' "$SLAPD_AT")" && report "$APP_TITLE: $SLAPD_MONITOR ($SLAPD_AT)" ;; esac
    done < <(awk 'tolower($1) == "database" { gsub(/"/, "", $2); print tolower($2) }' "$SLAPD_AT")
  fi

  v=$(slapd_get olcAllows allow); rest=""; for w in $v; do case ${w,,} in bind_anon_cred|bind_anon_dn|update_anon|proxy_authz_anon) ;; *) rest+="${rest:+ }$w" ;; esac; done
  # bind_anon_dn: a name with an empty password counts as a login, and programs that check passwords that way let everybody in.
  [[ $rest != "$v" ]] && slapd_set olcAllows allow "$rest" "a login without a password is no login"
  [[ " ${rest,,} " == *" bind_v2 "* ]] && report "$APP_TITLE: accepts the old protocol LDAPv2 (allow bind_v2) - take it out when no old program needs it"
  v=$(slapd_get olcDisallows disallow)
  if [[ ${SLAPD_ANONYMOUS,,} == no ]]; then
    [[ " ${v,,} " == *" bind_anon "* ]] || slapd_set olcDisallows disallow "${v:+$v }bind_anon" "SLAPD_ANONYMOUS=no"
    v=$(slapd_get olcRequires require); [[ ${v,,} == none ]] && v=""; [[ " ${v,,} " == *" authc "* ]] || slapd_set olcRequires require "${v:+$v }authc" "SLAPD_ANONYMOUS=no"
  elif [[ " ${v,,} " != *" bind_anon "* ]]; then report "$APP_TITLE: answers without a login (never with password hashes). Clients often look users up that way; when all of yours log in, set SLAPD_ANONYMOUS=\"no\""; fi
  v=$(slapd_get olcSaslSecProps sasl-secprops); [[ -n $v && ${v,,} != *noanonymous* ]] && slapd_set olcSaslSecProps sasl-secprops "noanonymous$( [[ ${v,,} == none ]] || echo ",$v")" "no anonymous SASL logins"

  # ---- passwords ----
  while IFS=$'\t' read -r f d v; do
    if [[ -n $SLAPD_ADMIN_PASSWORD && $d != config && $d != monitor ]]; then
      directory_try "$v" "$SLAPD_ADMIN_PASSWORD" || app_edit "$f" "new administrator password for the database $d (SLAPD_ADMIN_PASSWORD)" slapd_rootpw_set "$d" "$SLAPD_ADMIN_PASSWORD"
      continue; fi
    directory_plain "$v" && app_edit "$f" "administrator password of the database $d hashed (it stays the same)" slapd_rootpw_set "$d" ""
    directory_weak "$v" && report "$APP_TITLE: the administrator password of the database $d is well known or short - set SLAPD_ADMIN_PASSWORD (and tell programs that log in with it)"
  done < <(slapd_rootpw_all)
  v=$(slapd_get olcPasswordHash password-hash); [[ ${v^^} =~ \{(CLEARTEXT|MD5|SMD5|SHA|LANMAN|UNIX)\} ]] && slapd_set olcPasswordHash password-hash "{SSHA}" "new passwords are stored salted"

  # ---- encryption ----
  tls=$(slapd_get olcTLSCertificateFile TLSCertificateFile)
  if [[ -n $tls ]]; then
    p=$(command -v slapd || echo /usr/local/libexec/slapd); ldd "$p" 2>/dev/null | grep -q gnutls && gnutls=1
    v=$(slapd_get olcTLSCipherSuite TLSCipherSuite)
    if [[ -n $gnutls ]]; then
      # Debian's slapd uses GnuTLS, which ignores TLSProtocolMin: the versions are part of the cipher line.
      p=$(slapd_gnutls "$v"); [[ $p == "$v" ]] || slapd_set olcTLSCipherSuite TLSCipherSuite "$p" "TLS 1.2 or newer, no broken ciphers"
    else
      v=$(tr ':, ' '\n\n\n' <<<"${v,,}" | grep -E '^\+?(all|complementofdefault|complementofall|enull|null|anull|adh|aecdh|exp|export.*|low|des.*|3des|rc4|rc2|md5)(-.*)?$'); [[ -n $v ]] && slapd_set olcTLSCipherSuite TLSCipherSuite "HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES" "no broken ciphers"
      v=$(slapd_get olcTLSProtocolMin TLSProtocolMin); [[ $v =~ ^3\.([3-9]|[1-9][0-9])$ ]] || slapd_set olcTLSProtocolMin TLSProtocolMin 3.3 "TLS 1.2 or newer"
    fi
    v=$(slapd_get olcTLSCertificateKeyFile TLSCertificateKeyFile); [[ -f $v ]] && app_secret "$v" "$acct" "the private key"
  fi
  v=$(slapd_get olcSecurity security)
  if [[ ${SLAPD_REQUIRE_TLS,,} == yes && -n $tls ]]; then [[ ${v,,} == *simple_bind=* || ${v,,} =~ (^|[[:space:]])ssf=[1-9][0-9] ]] || slapd_set olcSecurity security "${v:+$v }simple_bind=64" "SLAPD_REQUIRE_TLS: no password on an open line"
  elif [[ -z $tls ]]; then report "$APP_TITLE: no TLS certificate is set up, so passwords cross the network readable$( [[ ${SLAPD_REQUIRE_TLS,,} == yes ]] && echo ' (SLAPD_REQUIRE_TLS needs one first)')"
  elif [[ ${v,,} != *simple_bind=* && ${v,,} != *ssf=* ]]; then info "$APP_TITLE: passwords are also accepted on unencrypted connections; when all clients use TLS, set SLAPD_REQUIRE_TLS=\"yes\""; fi

  # ---- logging: "none" hides attacks, "any" and the packet levels write passwords into the log ----
  v=$(slapd_get olcLogLevel loglevel); w=0
  for p in ${v,,}; do if [[ $p =~ ^-?[0-9]+$ ]]; then (( p <= 0 || p & 18 )) && w=1; elif [[ $p == none || $p == any || $p == packets || $p == ber ]]; then w=1; fi; done
  (( w )) && slapd_set olcLogLevel loglevel stats "logins and searches are logged, passwords are not"

  # ---- modules that are no part of a package run inside the server ----
  if [[ $SLAPD_KIND == ldif ]]; then for f in "$SLAPD_AT"/cn=config/cn=module*.ldif; do [[ -f $f ]] && slapd_modules "$f" "$(directory_ldif "$f" get '*' olcModulePath)" "$(directory_ldif "$f" get '*' olcModuleLoad | sed 's/^{[0-9]*}//')"; done
  else slapd_modules "$SLAPD_AT" "$(awk 'tolower($1) == "modulepath" { gsub(/"/, "", $2); print $2 }' "$SLAPD_AT")" "$(awk 'tolower($1) == "moduleload" { gsub(/"/, "", $2); print $2 }' "$SLAPD_AT")"; fi

  # ---- files ----
  if [[ $SLAPD_KIND == conf ]]; then app_secret "$SLAPD_AT" "$acct" "administrator passwords are in it"; dirs=()
  else dirs=(); [[ -n $(find "$SLAPD_AT"/cn=config* \( -type f -o -type d \) \( -perm -004 -o -perm -002 -o -perm -001 \) 2>/dev/null | head -1) ]] && dirs=("$SLAPD_AT"/cn=config*); fi
  while IFS= read -r d; do [[ -d $d && -n $(find "$d" -type f \( -perm -004 -o -perm -002 \) 2>/dev/null | head -1) ]] && dirs+=("$d"); done < <(slapd_datadirs)
  (( ${#dirs[@]} )) && app_do "settings and data not readable by others: ${dirs[*]}" slapd_private - "${dirs[@]}"

  app_commit check="slaptest -u $([[ $SLAPD_KIND == ldif ]] && echo -F || echo -f) $SLAPD_AT" done="own account, no writing without rights, hashes hidden, logging on"
}
slapd_datadirs() { # the databases' folders; one that other programs use too (/var/lib) is left out
  local f d; { if [[ $SLAPD_KIND == ldif ]]; then for f in "$SLAPD_AT"/cn=config/olcDatabase=*.ldif; do directory_ldif "$f" get '*' olcDbDirectory; done
    else awk 'tolower($1) == "directory" { gsub(/"/, "", $2); print $2 }' "$SLAPD_AT"; fi; } | while IFS= read -r d; do _app_shared "$d" || printf '%s\n' "$d"; done
}
slapd_modules() { # FILE PATHS MODULES: takes out a module whose file belongs to no package
  local f=$1 dirs m d x hit; dirs=$(tr ':' '\n' <<<"$2"); [[ -n $dirs ]] || dirs=$([[ $APP_OS == freebsd ]] && echo /usr/local/libexec/openldap || echo /usr/lib/ldap)
  while IFS= read -r m; do [[ -n $m ]] || continue; m=${m%%[[:space:]]*}; hit=""
    while IFS= read -r d; do for x in "$m" "$m.so" "$m.la"; do [[ $m == /* ]] || x=$d/$x; [[ -f $x ]] && { hit=$x; break 2; }; done; done <<<"$dirs"
    [[ -n $hit ]] || continue; directory_foreign "$hit" || continue
    app_edit "$f" "module $m off ($hit belongs to no package, and it runs inside the server)" slapd_module_off "$m"
  done <<<"$3"
}
slapd_module_off() { # FILE MODULE
  if [[ $SLAPD_KIND == ldif ]]; then slapd_ldif_set "$1" olcModuleLoad "$(directory_ldif "$1" get '*' olcModuleLoad | sed 's/^{[0-9]*}//' | _M=$2 awk '$1 != ENVIRON["_M"] { print "{" n++ "}" $0 }')"
  else _M=$2 awk '{ v = $2; gsub(/"/, "", v) } tolower($1) == "moduleload" && v == ENVIRON["_M"] { print "# disabled by cp scripts: " $0; next } { print }' "$1"; fi
}

# ---------- Kerberos ----------
# krb5_kdc_profile FILE get|set|add SECTION KEY REGEX VALUE: krb5.conf and kdc.conf, "[section]" with "name = {" blocks in it.
# get: "block<TAB>value" lines. set: values that match REGEX (lower case) become VALUE, "": commented out. add: also into each
# block of the section that lacks KEY.
krb5_kdc_profile() {
  _KR=${5:-} _KV=${6:-} LC_ALL=C awk -v op="$2" -v sec="$3" -v key="$4" '
    BEGIN { re = ENVIRON["_KR"]; V = ENVIRON["_KV"] }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) }
    t == "" || t ~ /^[#;]/ { if (op != "get") print; next }
    t ~ /^\[/ && !depth { s = t; sub(/^\[/, "", s); sub(/\].*$/, "", s); in_ = (tolower(s) == tolower(sec)); if (op != "get") print; next }
    t ~ /^[}]/ { if (op == "add" && in_ && depth == 1 && !seen) print "        " key " = " V; if (depth) depth--; if (op != "get") print; next }
    t ~ /=[ \t]*[{][ \t]*$/ { depth++; if (depth == 1) { b = t; sub(/[ \t]*=.*$/, "", b); seen = 0 } if (op != "get") print; next }
    { k = t; sub(/[ \t]*=.*$/, "", k); v = t; sub(/^[^=]*=[ \t]*/, "", v)
      if (in_ && tolower(k) == tolower(key)) { seen = 1; if (op == "get") print b "\t" v
        else if (tolower(v) ~ re) { if (V == "") print "# disabled by cp scripts: " $0; else { i = index($0, "="); print substr($0, 1, i) " " V } }
        else print; next }
      if (op != "get") print }' "$1"
}
krb5_kdc_flags() { # FILE: every realm gives new accounts pre-authentication
  local t; t=$(mktemp "$_APP_T/k.XXXXXX") || return 1
  krb5_kdc_profile "$1" add realms default_principal_flags '^$' +preauth >"$t"
  awk '{ l = tolower($0) } l ~ /^[ \t]*default_principal_flags[ \t]*=/ { if (l ~ /-(requires_)?preauth/) gsub(/-(requires_)?preauth/, "+preauth"); else if (l !~ /[+ \t=,](requires_)?preauth/) { sub(/[ \t\r]+$/, ""); $0 = $0 " +preauth" } } { print }' "$t"; }
krb5_kdc_enctypes() { # FILE: weak types out of supported_enctypes; nothing left: the line goes, the default is AES
  awk '{ l = tolower($0) } l !~ /^[ \t]*supported_enctypes[ \t]*=/ { print; next }
    { i = index($0, "="); v = substr($0, i + 1); gsub(/,/, " ", v); n = split(v, a, " "); o = ""; cut = 0
      for (j = 1; j <= n; j++) { if (tolower(a[j]) ~ /^(des|des3|rc4|arcfour)([-:]|$)/) cut = 1; else o = o " " a[j] }
      if (!cut) print; else if (o == "") print "# disabled by cp scripts: " $0; else print substr($0, 1, i) o }' "$1"; }
krb5_kdc_acl() { # FILE: rights to change accounts that are given to every account (kadm5.acl(5)) out. "*/admin@REALM" is the usual administrator rule
  awk '{ l = $0; sub(/^[ \t]+/, "", l) } l == "" || l ~ /^#/ { print; next }
    { split(l, a, /[ \t]+/); p = a[1]; sub(/@[^@]*$/, "", p)
      if ((p == "*" || p == "*/*") && a[2] ~ /[acdmxspe*]/ && a[3] !~ /[*][1-9]/) print "# disabled by cp scripts: " $0; else print }' "$1"; }
krb5_kdc_val() { [[ -f $KRB5_KDC_CONF ]] && krb5_kdc_profile "$KRB5_KDC_CONF" get realms "$1" | cut -f2- | sed 's/^FILE://; s/^"\(.*\)"$/\1/'; }
krb5_kdc_files() { # FILE...: those that exist, each followed by the files it includes (a folder: names of letters, digits, - and _, or *.conf)
  local f g k x deep=$(( ${deep:-0} + 1 )); (( deep < 9 )) || return 0
  for f; do [[ -f $f ]] || continue; echo "$f"
    while read -r k x _; do case $k in include) krb5_kdc_files "$x" ;;
      includedir) for g in "$x"/*; do if [[ ${g##*/} =~ ^[A-Za-z0-9_-]+$ || ${g##*/} == [!.]*.conf ]]; then krb5_kdc_files "$g"; fi; done ;; esac; done < <(tr -d '\r' <"$f"); done; }
krb5_kdc_check() { # there is no config test; reading the database needs the settings to be right. Without a database nothing can run yet
  [[ -e $KRB5_KDC_DB ]] || return 0
  kdb5_util tabdump -H -o /dev/null princ_meta
}
krb5_kdc_preauth() { # kadmin.local says nothing about a change made this way, so the database is asked
  local p f; for p; do kadmin.local modprinc +requires_preauth "$p"; done; f=$(kdb5_util tabdump -H princ_flags)
  for p; do grep -qxF "$p"$'\tREQUIRES_PRE_AUTH\t1' <<<"$f" || { echo "no pre-authentication for $p"; return 1; }; done; }
krb5_kdc_nopreauth() { local p; for p; do kadmin.local modprinc -requires_preauth "$p"; done; }

krb5_kdc_harden() {
  local dir=/etc/krb5kdc main=(/etc/krb5.conf) files=() conf acl f v b r who=() weak=() n t
  if [[ $APP_OS == freebsd ]]; then
    dir=/var/db/krb5kdc
    # The port is used when rc.conf names it, or when the base system came without a KDC.
    if [[ $(_app_rc_get kdc_program) == /usr/local/* || ! -e /usr/libexec/krb5kdc && -e /usr/local/sbin/krb5kdc ]]; then dir=/usr/local/var/krb5kdc; main+=(/usr/local/etc/krb5.conf); fi   # the port reads both
  fi
  conf=$dir/kdc.conf; [[ -f $conf ]] || info "$APP_TITLE: no $conf - the built-in settings are used"
  KRB5_KDC_CONF=$conf
  KRB5_KDC_DB=$(krb5_kdc_val database_name | head -1); [[ -n $KRB5_KDC_DB ]] || { KRB5_KDC_DB=/var/lib/krb5kdc/principal; [[ $APP_OS == freebsd ]] && KRB5_KDC_DB=$dir/principal; }

  # ---- who may change accounts ----
  while IFS= read -r acl; do [[ -f $acl ]] || continue
    app_edit "$acl" "not every account is an administrator" krb5_kdc_acl; app_nowrite "$acl" "it says who may change accounts"
    while read -r v; do report "$APP_TITLE: '$v' has administrator rights in $acl although it is no .../admin account - is that right?"; done < <(awk '!/^[ \t]*#/ && NF > 1 { p = $1; sub(/@.*$/, "", p); if (p !~ /[\/*]/ && $2 ~ /[acdmxspe*]/ && $3 !~ /[*][1-9]/) print $1 }' "$acl")
  done < <({ krb5_kdc_val acl_file; echo "$dir/kadm5.acl"; } | sort -u)

  # ---- settings ----
  if [[ -f $conf ]]; then
    app_edit "$conf" "new accounts must prove their password before they get a ticket (default_principal_flags)" krb5_kdc_flags
    app_edit "$conf" "no keys of the types DES and RC4 for new passwords (supported_enctypes)" krb5_kdc_enctypes
    app_nowrite "$conf" "settings of the login server"
    krb5_kdc_val master_key_type | grep -iqE '^(des|rc4|arcfour)' && report "$APP_TITLE: the database key is of a weak type (master_key_type in $conf). It cannot just be edited: kdb5_util add_mkey, use_mkey, update_princ_encryption"
  fi
  t=$(kdb5_util tabdump -H keyinfo 2>/dev/null </dev/null)
  while IFS= read -r f; do files+=("$f"); done < <(krb5_kdc_files "$conf" "${main[@]}" | awk '!s[$0]++')
  for f in "${files[@]}"; do
    for r in realms kdcdefaults libdefaults; do app_edit "$f" "tickets with a wrong path through other realms are refused (reject_bad_transit)" krb5_kdc_profile set $r reject_bad_transit '^(0|n|no|f|false|off)$' true; done
    if grep -qE $'\t(des-|arcfour-hmac-exp)' <<<"$t"; then krb5_kdc_profile "$f" get libdefaults allow_weak_crypto | grep -qiE '(1|y|yes|t|true|on)$' && report "$APP_TITLE: allow_weak_crypto is on in $f and accounts still have DES keys - new passwords for them first, then turn it off"
    else app_edit "$f" "DES and export ciphers stay off (allow_weak_crypto)" krb5_kdc_profile set libdefaults allow_weak_crypto '^(1|y|yes|t|true|on)$' false; fi
    for r in allow_rc4 allow_des3; do krb5_kdc_profile "$f" get libdefaults $r | grep -qiE '(1|y|yes|t|true|on)$' && report "$APP_TITLE: $r is on in $f - turn it off when no old client needs it"; done
    # The packaged services may only write to a few folders, syslog always works.
    for r in kdc admin_server default; do app_edit "$f" "logins are logged ($r in [logging])" krb5_kdc_profile set logging $r '^(file|device)[:=]/dev/null$' SYSLOG:NOTICE:AUTH; done
    while IFS=$'\t' read -r b v; do v=${v#*:}; v=${v%%[[:space:]]*}; [[ -f $v ]] || continue; directory_foreign "$v" || continue
      app_edit "$f" "plug-in $v off (it belongs to no package and runs inside the server)" krb5_kdc_profile set plugins module "$(sed 's/[][\\.*^$+?(){}|]/\\&/g' <<<"${v,,}")" ""
    done < <(krb5_kdc_profile "$f" get plugins module)
    app_nowrite "$f" "settings of the login server"
  done

  # ---- accounts in the database ----
  if [[ -n $t ]]; then
    # Without pre-authentication anybody gets something encrypted with the password to guess at offline. Services
    # (host/..., krbtgt/...) are left alone: the flag means something else for them.
    while IFS=$'\t' read -r v; do who+=("$v"); done < <(kdb5_util tabdump -H princ_flags 2>/dev/null </dev/null | awk -F'\t' '$2 == "REQUIRES_PRE_AUTH" && $3 == 0 { p = $1; sub(/@[^@]*$/, "", p); if (p !~ /[ "\\]/ && (p !~ /\// || (p ~ /\/(admin|root)$/ && p !~ /^kadmin\//))) print $1 }')
    n=${#who[@]}; (( n )) && app_do "$n account(s) must prove their password before they get a ticket: ${who[*]:0:8}" krb5_kdc_preauth krb5_kdc_nopreauth "${who[@]}"
    while read -r v; do weak+=("$v"); done < <(awk -F'\t' '{ if ($4 ~ /^(des|arcfour|rc4)/) w[$1] = 1; else s[$1] = 1 } END { for (p in w) if (!(p in s)) print p }' <<<"$t" | sort)
    (( ${#weak[@]} )) && report "$APP_TITLE: only DES or RC4 keys: ${weak[*]:0:10} - a new password (or kadmin ktadd for a service) gives them AES keys"
    grep -q '^WELLKNOWN/ANONYMOUS@' <<<"$t" && report "$APP_TITLE: anonymous tickets are possible (WELLKNOWN/ANONYMOUS) - delete that account when nobody needs it, or set restrict_anonymous_to_tgt = true"
    [[ -z $(kadmin.local list_policies 2>/dev/null </dev/null | grep -v '^Authenticating') ]] && info "$APP_TITLE: there is no password policy: kadmin.local add_policy -minlength 12 -minclasses 3 -maxfailure 10 default (counts for new accounts)"
  else info "$APP_TITLE: no database that can be read yet - accounts not checked"; fi

  # ---- files ----
  for f in "$KRB5_KDC_DB" "$KRB5_KDC_DB".* "$dir"/stash "$dir"/.k5.* "$dir"/*.keytab $(krb5_kdc_val key_stash_file) $(krb5_kdc_val admin_keytab) /etc/krb5.keytab; do [[ -f $f ]] && app_secret "$f" root "with it every ticket can be forged"; done
  app_commit check="krb5_kdc_check" done="administrator rights only for administrators, pre-authentication on, keys private"
}

# ---------- 389 Directory Server ----------
# The running server writes dse.ldif itself, also when it stops, and would undo every edit. So it is stopped after the
# edit, the new text put in place again, and the loader's restart starts it.
dirsrv_hold() { # FILE UNIT
  local t; systemctl is-active --quiet "$2" || return 0
  t=$(mktemp "$_APP_T/d.XXXXXX") && cat "$1" >"$t" && systemctl stop "$2" && cat "$t" >"$1"; }
dirsrv_unhold() { systemctl stop "$2"; return 0; }
dirsrv_edit() { # COPY FILE UNIT DN ATTR VALUES: prints the new text; asks for the stop once
  local q
  if [[ -n $3 ]]; then printf -v q '%q ' dirsrv_hold "$2" "$3"; [[ "${_APP_DO[*]}" == *"$q"* ]] || _APP_DO+=("$q"$'\t'"$(printf '%q ' dirsrv_unhold "$2" "$3")"); fi
  directory_ldif "$1" set "$4" "$5" "$6"; }
dirsrv_want() { # DN ATTR BAD-REGEX VALUE why: a value that matches (lower case; "" = not set) becomes VALUE
  local v; v=$(directory_ldif "$DIRSRV_F" get "$1" "$2"); [[ ${v,,} =~ $3 ]] || return 0
  app_edit "$DIRSRV_F" "$2: $4 ($5)" dirsrv_edit "$DIRSRV_F" "$APP_UNIT" "$1" "$2" "$4"; }
# dirsrv_aci MODE: access rules from stdin, corrected. Nobody without a login ("anyone") may write; with MODE data they do not see
# hashes either. A rule with further conditions (and ...) is left as it is.
dirsrv_aci() {
  LC_ALL=C awk -v mode="$1" '
    { r = $0; l = tolower(r); out = ""; any = 0
      while (match(l, /allow[ \t]*\([^)]*\)/)) { a = RSTART; b = RLENGTH; seg = substr(l, a + b); e = index(seg, ";"); if (!e) e = length(seg); seg = substr(seg, 1, e); rights = substr(l, a, b); sub(/^allow/, "", rights)
        out = out substr(r, 1, a - 1)
        if (seg ~ /ldap:\/\/\/anyone/ && seg !~ /[ \t")]and[ \t("]/ && seg !~ /!=/) { any = 1; if (rights ~ /(all|write|add|delete|proxy|import|export|moddn)/) out = out "allow (read, search, compare)"; else out = out substr(r, a, b) } else out = out substr(r, a, b)
        out = out substr(r, a + b, e); r = substr(r, a + b + e); l = tolower(r) }
      r = out r; l = tolower(r)
      if (mode == "data" && any && l !~ /deny[ \t]*\(/) {
        if (match(l, /targetattr[ \t]*=[ \t]*"[ \t]*[*][ \t]*"/)) r = substr(r, 1, RSTART - 1) "targetattr != \"userPassword\"" substr(r, RSTART + RLENGTH)
        else if (match(l, /targetattr[ \t]*!=[ \t]*"[^"]*"/) && substr(l, RSTART, RLENGTH) !~ /userpassword/) r = substr(r, 1, RSTART + RLENGTH - 2) " || userPassword\"" substr(r, RSTART + RLENGTH) }
      print r }'
}
dirsrv_ldapi() { printf 'ldapi://%s' "$(sed 's,/,%2f,g' <<<"$1")"; }
dirsrv_aci_mod() { # SOCKET DN OLD NEW
  printf 'dn:: %s\nchangetype: modify\ndelete: aci\naci:: %s\n-\nadd: aci\naci:: %s\n' "$(directory_b64 "$2")" "$(directory_b64 "$3")" "$(directory_b64 "$4")" | ldapmodify -Q -Y EXTERNAL -H "$(dirsrv_ldapi "$1")" >/dev/null; }
dirsrv_aci_back() { dirsrv_aci_mod "$1" "$2" "$4" "$3"; }
dirsrv_rootpw() { # COPY FILE UNIT: the plain-text manager password hashed
  local p h; p=$(directory_ldif "$1" get cn=config nsslapd-rootpw); p=${p#"{CLEAR}"}; h=$(pwdhash -s PBKDF2_SHA256 "$p" 2>/dev/null | tail -1); [[ $h == "{PBKDF2"* ]] || h=$(pwdhash -s SSHA512 "$p" 2>/dev/null | tail -1); [[ $h == "{"*"}"* ]] || return 3
  dirsrv_edit "$1" "$2" "$3" cn=config nsslapd-rootpw "$h"; }

dirsrv_harden() {
  local units=("${APP_UNITS[@]}") any=0 DIRSRV_F=""; _app_mask() { directory_mask; }
  for DIRSRV_F in "$APP_ETC"/dirsrv/slapd-*/dse.ldif; do [[ -f $DIRSRV_F && $DIRSRV_F != *.removed/* ]] || continue
    any=1; dirsrv_instance "${DIRSRV_F%/dse.ldif}" "${units[@]}"; done
  (( any )) || report "$APP_TITLE: no instance found below $APP_ETC/dirsrv"
}
dirsrv_instance() { # FOLDER UNITS...
  local d=$1 i=${1##*/slapd-} E="cn=encryption,cn=config" acct f v w dn new sock n=0 u; shift
  APP_UNITS=(); APP_UNIT=""; for u; do [[ $u == "dirsrv@$i" ]] && { APP_UNITS=("$u"); APP_UNIT=$u; }; done
  if [[ -z $APP_UNIT ]] && pgrep -f "ns-slapd .*$d( |\$)" >/dev/null 2>&1; then report "$APP_TITLE: $i runs without a service the script can stop; it would overwrite its settings file. Stop it, run this again, start it"; return; fi

  # ---- rules inside the database, changed in the running server ----
  sock=$(directory_ldif "$DIRSRV_F" get cn=config nsslapd-ldapifilepath)
  if [[ -S $sock ]] && command -v ldapsearch >/dev/null && ldapsearch -Q -LLL -Y EXTERNAL -H "$(dirsrv_ldapi "$sock")" -b '' -s base >/dev/null 2>&1 </dev/null; then
    f=$(mktemp "$_APP_T/a.XXXXXX")
    while IFS=$'\t' read -r _ v; do ldapsearch -Q -LLL -Y EXTERNAL -H "$(dirsrv_ldapi "$sock")" -b "$v" '(aci=*)' aci 2>/dev/null </dev/null; echo; done < <(directory_ldif "$DIRSRV_F" all '' nsslapd-suffix | sort -t$'\t' -u -k2) >"$f"
    while IFS=$'\t' read -r dn v; do new=$(dirsrv_aci data <<<"$v")
      [[ $new == "$v" ]] || app_do "$i: $dn: without a login nobody writes or reads hashes [$(grep -oiE 'acl *"[^"]*"' <<<"$v" | head -1)]" dirsrv_aci_mod dirsrv_aci_back "$sock" "$dn" "$v" "$new"
      grep -qiE 'allow *\([^)]*(all|write)[^)]*\)[^;]*ldap:///all"' <<<"$v" && report "$APP_TITLE: $i: every account that can log in may write below $dn [$(grep -oiE 'acl *"[^"]*"' <<<"$v" | head -1)] - is that right?"
    done < <(directory_ldif "$f" all '' aci)
    app_commit how=none done="$i: no access rule lets anybody write without a login"
  else info "$APP_TITLE: $i: the access rules in the database were not looked at (the server does not run, or ldapsearch is missing)"; fi

  # ---- settings ----
  acct=$(directory_ldif "$DIRSRV_F" get cn=config nsslapd-localuser); [[ -z $acct || $acct == root ]] && acct=dirsrv
  if id "$acct" >/dev/null 2>&1; then app_together
    dirsrv_want cn=config nsslapd-localuser '^(root|0)$' "$acct" "the directory server needs no root rights after its start"
    [[ $(directory_ldif "$DIRSRV_F" get cn=config nsslapd-localuser) == root ]] && app_do "$i: files root wrote go to $acct" slapd_own - "$acct" "$d" "/var/lib/dirsrv/slapd-$i" "/var/log/dirsrv/slapd-$i" "/run/lock/dirsrv/slapd-$i" "/var/db/dirsrv/slapd-$i"
    app_apart; fi
  dirsrv_want cn=config nsslapd-allow-unauthenticated-binds '^on$' off "a name with an empty password is no login"
  dirsrv_want cn=config nsslapd-accesslog-logging-enabled '^off$' on "logins and searches are logged"
  dirsrv_want cn=config nsslapd-errorlog-logging-enabled '^off$' on "errors are logged"
  dirsrv_want cn=config nsslapd-securitylog-logging-enabled '^off$' on "failed logins are logged"
  dirsrv_want cn=config nsslapd-auditlog-logging-hide-unhashed-pw '^off$' on "no readable passwords in the audit log"
  dirsrv_want cn=config nsslapd-auditfaillog-logging-hide-unhashed-pw '^off$' on "no readable passwords in the audit log"
  # Replication with Active Directory needs the readable password for a moment.
  if [[ -z $(directory_ldif "$DIRSRV_F" all '' objectClass | grep -i 'nsDSWindowsReplicationAgreement') ]]; then dirsrv_want cn=config nsslapd-unhashed-pw-switch '^(on|nolog)$' off "readable passwords are not kept in the change log"; fi
  for v in passwordStorageScheme nsslapd-rootpwstoragescheme; do dirsrv_want cn=config $v '^\{?(clear|crypt|crypt-md5|md5|smd5|sha|ssha|ns-mta-md5)\}?$' PBKDF2_SHA256 "new passwords are stored with a slow hash"; done
  v=$(directory_ldif "$DIRSRV_F" get cn=config nsslapd-rootpw)
  directory_plain "$v" && app_edit "$DIRSRV_F" "$i: password of the directory manager hashed (it stays the same)" dirsrv_rootpw "$DIRSRV_F" "$APP_UNIT"
  directory_weak "$v" "$i" && report "$APP_TITLE: $i: the password of the directory manager is well known or short - change it: dsconf $i directory_manager password_change"

  dirsrv_want "$E" sslVersionMin '^(ssl.*|tls1\.[01])$' TLS1.2 "TLS 1.2 or newer"
  dirsrv_want "$E" nsSSL3 '^on$' off "SSL 3 is broken"; dirsrv_want "$E" nsSSL2 '^on$' off "SSL 2 is broken"
  dirsrv_want "$E" allowWeakCipher '^on$' off "no weak ciphers"; dirsrv_want "$E" allowWeakDHParam '^on$' off "no weak key exchange"
  dirsrv_want "$E" nsSSL3Ciphers '\+(all|[a-z0-9_]*(null|rc4|rc2|des|export|md5))' default "no weak ciphers"

  # Rules on the settings themselves (cn=config, cn=schema, cn=monitor) are in the same file.
  while IFS= read -r dn; do v=$(directory_ldif "$DIRSRV_F" get "$dn" aci); new=$(dirsrv_aci config <<<"$v")
    [[ $new == "$v" ]] || app_edit "$DIRSRV_F" "$i: ${dn:-(root entry)}: nobody writes without a login" dirsrv_edit "$DIRSRV_F" "$APP_UNIT" "$dn" aci "$new"
  done < <(directory_ldif "$DIRSRV_F" all '' aci | cut -f1 | sort -u)
  while IFS=$'\t' read -r dn v; do [[ $v == /* ]] || continue; f=$v; [[ -f $f ]] || f=$v.so; [[ -f $f ]] || continue; directory_foreign "$f" || continue
    dirsrv_want "$dn" nsslapd-pluginEnabled '^on$' off "plug-in $f belongs to no package and runs inside the server"
  done < <(directory_ldif "$DIRSRV_F" all '' nsslapd-pluginPath)

  v=$(directory_ldif "$DIRSRV_F" get cn=config nsslapd-allow-anonymous-access); v=${v,,}
  if [[ ${DIRSRV_ANONYMOUS,,} == no ]]; then dirsrv_want cn=config nsslapd-allow-anonymous-access '^(on)?$' rootdse "DIRSRV_ANONYMOUS=no; server details stay readable, clients need them before the login"
  elif [[ $v != off && $v != rootdse ]]; then report "$APP_TITLE: $i answers without a login. Clients often look users up that way; when all of yours log in, set DIRSRV_ANONYMOUS=\"no\""; fi
  v=$(directory_ldif "$DIRSRV_F" get cn=config nsslapd-security)
  if [[ ${v,,} != on ]]; then report "$APP_TITLE: $i has no TLS (nsslapd-security), so passwords cross the network readable"
  elif [[ ${DIRSRV_REQUIRE_TLS,,} == yes ]]; then dirsrv_want cn=config nsslapd-require-secure-binds '^(off)?$' on "DIRSRV_REQUIRE_TLS: no password on an open line"; fi
  for v in passwordCheckSyntax passwordLockout; do w=$(directory_ldif "$DIRSRV_F" get cn=config $v); [[ ${w,,} == on ]] || info "$APP_TITLE: $i: $v is off; dsconf $i pwpolicy set can turn on a password policy"; done

  for f in "$d"/dse.ldif* "$d"/pin.txt "$d"/pwdfile.txt "$d"/noise.txt "$d"/key[34].db "$d"/*[Kk]ey*.pem; do [[ -f $f ]] && directory_open "$f" && app_secret "$f" "$acct" "keys and passwords"; done
  app_commit wait=40 done="$i: own account, logging on, no weak passwords or ciphers, keys private"
}

# ---------- LDAP Account Manager ----------
lam_shape() { [[ $(tr -d '[:space:]' <"$1" | head -c 1) == "{" ]] && echo json || echo colon; }   # version 9 writes JSON, older ones "key: value"
lam_hash() { # password -> the form LAM stores: {SSHA}hash salt
  local s; s=$(openssl rand 8 | od -An -tx1 | tr -d ' \n'); printf '{SSHA}%s %s' "$(printf '%s%s' "$1" "$s" | openssl dgst -sha1 -binary | openssl base64 -A)" "$(printf %s "$s" | openssl base64 -A)"; }
lam_password() { # COPY KEY PASSWORD
  local h s; h=$(lam_hash "$3"); s=$(lam_shape "$1"); [[ $s == json ]] && h="\"$h\""; local -x APP_RULES="" APP_UNSET="" APP_FIRST=0; _app_x "$s" set "$1" "$2" "$h"; }
lam_apache() { # COPY: folders with settings and sessions are not served
  awk '{ l = tolower($0) } l ~ /^[ \t]*<directory/ { in_ = (l ~ /(ldap-account-manager|\/lam)\/(config|sess|tmp\/internal|lib|help|locale)\/?"?[ \t]*>/) } l ~ /^[ \t]*<\/directory/ { in_ = 0 }
    in_ && l ~ /^[ \t]*require[ \t]+all[ \t]+granted/ { sub(/[Gg][Rr][Aa][Nn][Tt][Ee][Dd]/, "denied") } in_ && l ~ /^[ \t]*allow[ \t]+from[ \t]+all/ { sub(/[Aa]llow[ \t]+[Ff]rom[ \t]+[Aa]ll/, "Deny from all") } { print }' "$1"; }
lam_harden() {
  local acct=www-data main dir s f key v p u q='"'
  if [[ $APP_OS == freebsd ]]; then acct=www; dir=/usr/local/www/lam/config; main=$dir/config.cfg; else dir=/var/lib/ldap-account-manager/config; main=$(app_file /etc/ldap-account-manager/config.cfg $dir/config.cfg); fi
  [[ -f $main ]] || { report "$APP_TITLE: not set up yet ($dir/config.cfg is missing): whoever opens its page first chooses the passwords - do that now"; return; }
  s=$(lam_shape "$main"); [[ $s == json ]] || q=""
  app_set $s "$main" logLevel "${q}4$q" "logins are logged" ok='>=3' unset=ok
  app_set $s "$main" logDestination "${q}SYSLOG$q" "logins are logged" ok='!~^(none)?$' unset=ok
  app_set $s "$main" sessionTimeout "${q}30$q" "a forgotten session ends" ok='~^([1-9]|[1-5][0-9]|60)$' unset=ok
  app_set $s "$main" errorReporting "${q}default$q" "errors in the pages do not show inner details" ok='!~^all$' unset=ok
  app_set $s "$main" passwordMinLength "${q}10$q" "no short passwords for new accounts" ok='>=8' unset=ok
  v=$(app_get $s "$main" allowedHosts) && [[ -n $v ]] || info "$APP_TITLE: every address may open the login page (allowedHosts in $main)"
  for f in "$main" "$dir"/*.conf; do [[ -f $f && $f != *.sample.conf ]] || continue
    s=$(lam_shape "$f"); key=Passwd; [[ $f == "$main" ]] && key=password
    v=$(app_get $s "$f" $key) || v=""; v=${v//\\\//\/}
    if [[ -n $LAM_PASSWORD ]]; then directory_try "$v" "$LAM_PASSWORD" || app_edit "$f" "configuration password (LAM_PASSWORD)" lam_password $key "$LAM_PASSWORD"
    elif [[ $v == lam ]] || directory_try "$v" lam; then p=$(app_password lam-configuration); app_edit "$f" "configuration password: the packaged default is known to everybody" lam_password $key "$p"
    elif [[ -n $v ]] && directory_weak "$v"; then report "$APP_TITLE: the configuration password in $f is well known or short - set LAM_PASSWORD"; fi
    app_secret "$f" "$acct" "passwords are in it"
    [[ $f == "$main" ]] && continue
    u=$(app_get $s "$f" ServerURL); u=${u//\\\//\/}; [[ $u == ldap://* && ! $u =~ ^ldap://(localhost|127\.|\[::1\]) && $(app_get $s "$f" useTLS) != [Yy]* ]] && report "$APP_TITLE: $f: passwords go to $u unencrypted - useTLS or ldaps:// when that server has a certificate"
    v=$(app_get $s "$f" scriptPath); v=${v//\\\//\/}; [[ -f $v ]] && directory_foreign "$v" && report "$APP_TITLE: $f runs $v, which belongs to no package - check it"
  done
  app_commit how=none done="no default passwords, logging on, settings private"
  f=/etc/ldap-account-manager/apache.conf
  if [[ -f $f ]]; then app_edit "$f" "settings and sessions are not served to browsers" lam_apache
    # Only this file needs the web server: let the loader reload it and check that it still runs.
    if [[ $APP_OS == linux ]]; then _app_resolve apache2; fi
    app_commit check="command -v apache2ctl >/dev/null || exit 0; apache2ctl configtest" how=reload done="settings and sessions are not served"; fi
}

# ---------- phpLDAPadmin ----------
phpldapadmin_stream() { # COPY no|yes: one block of settings for each $servers->newServer()
  LC_ALL=C awk -v anon="$2" '
    function has(l, a, b) { return l ~ ("setvalue\\([ \t]*[\047\"]" a "[\047\"][ \t]*,[ \t]*[\047\"]" b "[\047\"][ \t]*,") }
    function val(new,   i) { i = match(L[n], /,[^,]*\)[ \t]*;/); if (i) L[n] = substr(L[n], 1, i) new ");" substr(L[n], i + RLENGTH) }
    function flush_() { if (srv) { if (cfg && pw && !attr) L[pw] = "# disabled by cp scripts: " L[pw]
        add = ""; if (anon != "yes" && !ab) add = add "\n$servers->setValue(\047login\047,\047anon_bind\047,false);"; if (!ph) add = add "\n$servers->setValue(\047appearance\047,\047pla_password_hash\047,\047ssha\047);"
        L[srv] = L[srv] add } srv = cfg = pw = attr = ab = ph = 0 }
    { L[++n] = $0; l = tolower($0); t = l; sub(/^[ \t]+/, "", t)
      if (blk) { if (index(t, "*/")) blk = 0; next }
      if (t ~ /^(#|\/\/)/) next
      if (t ~ /^\/\*/) { if (!index(t, "*/")) blk = 1; next }
      if (l ~ /\$servers->newserver\(/) { flush_(); srv = n }
      if (has(l, "login", "auth_type") && l ~ /[\047"]config[\047"][ \t]*\)/) { val("\047session\047"); cfg = 1 }
      if (has(l, "login", "bind_pass")) pw = n
      if (has(l, "login", "attr") && l !~ /[\047"]dn[\047"][ \t]*\)/) attr = 1
      if (has(l, "login", "anon_bind")) { ab = 1; if (anon != "yes" && l ~ /,[ \t]*(true|1)[ \t]*\)/) val("false") }
      if (has(l, "appearance", "pla_password_hash")) { ph = 1; if (l ~ /,[ \t]*[\047"](clear|md5|smd5|sha|crypt)?[\047"][ \t]*\)/) val("\047ssha\047") }
      if (l ~ /show_clear_password/ && l ~ /(true|1)[ \t]*(\)|;)/) sub(/([Tt][Rr][Uu][Ee]|1)/, "false", L[n])
      if (l ~ /\$config->custom->debug\[/) L[n] = "# disabled by cp scripts: " L[n] }
    END { flush_(); for (i = 1; i <= n; i++) print L[i] }' "$1"
}
phpldapadmin_harden() {
  local c acct=www-data; [[ $APP_OS == freebsd ]] && acct=www
  c=$(app_file /etc/phpldapadmin/config.php /usr/local/www/phpldapadmin/config/config.php) || { report "$APP_TITLE: no settings file found"; return; }
  app_edit "$c" "everybody signs in with an own account, no debug output, new passwords salted" phpldapadmin_stream "${PHPLDAPADMIN_ANONYMOUS,,}"
  app_secret "$c" "$acct" "passwords can be in it"
  app_commit check="command -v php >/dev/null || exit 0; php -l $c >/dev/null" how=none done="sign-in needed, no debug output, settings private"
}

# ---------- NIS ----------
ypserv_mask() { local n=$1 i o=""; for i in 1 2 3 4; do if (( n >= 8 )); then o+=.255; n=$((n - 8)); else o+=.$((256 - (1 << (8 - n)))); n=0; fi; done; echo "${o#.}"; }
ypserv_net() { # 192.0.2.0/24 -> a line of securenets: "mask network" on Linux, "network mask" on FreeBSD
  local a=${1%/*} n=32; [[ $1 == */* ]] && n=${1#*/}
  if [[ $a == *:* ]]; then [[ $APP_OS == linux ]] && { [[ $1 == */* ]] && echo "$1" || echo "host $a"; }; return 0; fi
  [[ $a =~ ^[0-9]+(\.[0-9]+){3}$ && $n =~ ^[0-9]+$ ]] && (( n <= 32 )) || return 1
  if [[ $APP_OS == linux ]]; then echo "$(ypserv_mask "$n") $a"; else echo "$a $(ypserv_mask "$n")"; fi; }
ypserv_nets() { # COPY LINES: the lines that let everybody in are replaced with LINES
  _N=$2 awk 'function open_(a, b) { return (a == "0.0.0.0" && b == "0.0.0.0") || a ~ /^(0\.0\.0\.0|::)\/0$/ }
    BEGIN { n = split(ENVIRON["_N"], W, "\n") }
    { k = $1 " " $2; if (!/^[ \t]*#/) for (i = 1; i <= n; i++) if (k == W[i] || (NF == 1 && $1 == W[i])) H[i] = 1
      if (!/^[ \t]*#/ && open_($1, $2)) print "# disabled by cp scripts: " $0; else print } END { for (i = 1; i <= n; i++) if (!H[i]) print W[i] }' "$1"; }
ypserv_new() { ( umask 022; printf '%s\n' "$2" >"$1" ); }
ypserv_unnew() { rm -f -- "$1"; }
ypserv_rules() { # COPY of ypserv.conf: maps with password hashes only for root on a client (a port below 1024)
  awk 'function put(m) { print "*                            : *       : " m " : port"; S[m] = 1 }
    { t = $0; sub(/^[ \t]+/, "", t); if (t !~ /^#/ && split(t, a, ":") >= 4) { m = a[3]; gsub(/[ \t]/, "", m); s = tolower(a[4]); gsub(/[ \t\r]/, "", s)
        if (m == "shadow.byname" || m == "passwd.adjunct.byname") { S[m] = 1; if (s == "none") sub(/[Nn][Oo][Nn][Ee]/, "port") }
        if (m == "*") { if (!("shadow.byname" in S)) put("shadow.byname"); if (!("passwd.adjunct.byname" in S)) put("passwd.adjunct.byname") } } print }
    END { if (!("shadow.byname" in S)) put("shadow.byname"); if (!("passwd.adjunct.byname" in S)) put("passwd.adjunct.byname") }' "$1"; }
ypserv_make() { make -C "/var/yp/$1" -f ../Makefile all NOPUSH=true; }
ypserv_private() { find "$@" -type f \( -perm -004 -o -perm -002 \) -exec chmod o-rwx {} +; }
ypserv_answers() { rpcinfo -T tcp 127.0.0.1 ypserv 2>&1 || rpcinfo -T tcp 127.0.0.1 100004; }
ypserv_harden() {
  local c=/etc/ypserv.conf s=/var/yp/securenets m=/var/yp/Makefile d=/etc/default/nis n l lines="" dom maps=() o v open=0
  if [[ $APP_OS == linux ]]; then
    [[ -e $s || ! -e /etc/ypserv.securenets ]] || s=/etc/ypserv.securenets
    if [[ -f $c ]]; then
      app_set colon $c xfr_check_port yes "whole maps only go to a server run by root" unset=ok
      app_edit $c "maps with password hashes only for root on the clients" ypserv_rules; app_nowrite $c "it says who may read the maps"; fi
    for o in -x -E; do v=$(app_arg_get $d:YPPASSWDDARGS $o) || continue; [[ -n $v ]] || continue; directory_foreign "$v" || continue
      app_arg_drop $d:YPPASSWDDARGS $o "$v belongs to no package and gets every new password" value; done
    app_set eq $m MINUID 1000 "root and system accounts are not handed out" ok='~shell' ok='>=500' unset=ok
    v=$(app_get eq $m MINUID); dom=$(cat /etc/defaultdomain 2>/dev/null); [[ -n $dom ]] || dom=$(domainname 2>/dev/null | grep -v '^(none)$')
    if [[ $v =~ ^[0-9]+$ && $(sed -n 's/^MINUID[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p' $m | tail -1) -lt 500 ]] && [[ -n $dom && -f /var/yp/$dom/passwd.byname ]] && command -v make >/dev/null; then app_do "the maps of $dom are built again without them" ypserv_make - "$dom"; fi
    [[ $(app_get eq $m MERGE_PASSWD) == true ]] && report "$APP_TITLE: password hashes are in the map every user can read (MERGE_PASSWD=true in $m). false hides them, but then the clients need \"shadow: files nis\" in nsswitch.conf; run make -C /var/yp afterwards"
  else
    grep -qsE '^[[:space:]]*UNSECURE[[:space:]]*=[[:space:]]*"?[Tt]rue' $m /var/yp/Makefile.local && report "$APP_TITLE: password hashes are in the map every user can read (UNSECURE in $m). Only clients that are not FreeBSD need that; run make -C /var/yp after taking it out"
  fi
  app_nowrite $m "root runs it"

  # ---- who may ask ----
  if [[ ! -f $s ]]; then open=1; elif grep -qE '^[[:space:]]*((0\.0\.0\.0[[:space:]]+0\.0\.0\.0)|0\.0\.0\.0/0|::/0)' "$s"; then open=1; fi
  if (( ${#YPSERV_NETWORKS[@]} )); then
    lines=$(ypserv_net 127.0.0.0/8); [[ $APP_OS == linux ]] && lines+=$'\n'"host ::1"
    for n in "${YPSERV_NETWORKS[@]}"; do if l=$(ypserv_net "$n"); then [[ -n $l ]] && lines+=$'\n'$l; else report "$APP_TITLE: '$n' in YPSERV_NETWORKS is no network like 192.0.2.0/24"; open=2; fi; done
    if [[ $open != 2 ]]; then if [[ -f $s ]]; then app_edit "$s" "only the networks of YPSERV_NETWORKS may ask" ypserv_nets "$lines"; else app_do "$s: only the networks of YPSERV_NETWORKS may ask" ypserv_new ypserv_unnew "$s" "$lines"; fi; fi
  elif (( open )); then end_warn "$APP_TITLE: every machine that guesses the domain name can read all maps ($s) - put the clients' networks from the README into YPSERV_NETWORKS"; fi
  [[ -f $s ]] && app_nowrite "$s" "it says who may ask"
  while IFS= read -r l; do maps+=("$l"); done < <(find /var/yp -mindepth 2 -type f -name '*.by*' \( -perm -004 -o -perm -002 \) 2>/dev/null | sed 's,/[^/]*$,,' | sort -u)
  (( ${#maps[@]} )) && app_do "the maps are not readable by every local user: ${maps[*]}" ypserv_private - "${maps[@]}"

  # These services take a free port below 1024 at each start; rpcbind tells the clients which.
  app_commit closes="$(seq 512 1023 | tr '\n' ' ')" probe="ypserv_answers" done="hashes only for root on the clients, settings private"
}
