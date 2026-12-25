#!/usr/bin/env bash
# freebsd/lib/updates.sh - pure text helpers for 120-updates.sh (tested offline by tests/test-updates.sh).

[[ -n "${CP_BSD_UPDATES_LOADED:-}" ]] && return 0
CP_BSD_UPDATES_LOADED=1

# pkg upgrade -n output -> "ACTION<tab>name" lines; ACTION is UPGRADED, INSTALLED, REINSTALLED, DOWNGRADED or REMOVED.
pkg_plan_parse() {
  awk '/to be (UPGRADED|INSTALLED|REINSTALLED|DOWNGRADED|REMOVED):/ { a = $0; sub(/:.*/, "", a); n = split(a, w, " "); act = w[n]; next }
       act != "" && /^[ \t]+[^ \t]/ { s = $1; if (s ~ /:$/) sub(/:$/, "", s); else sub(/-[^-]+$/, "", s); print act "\t" s; next }
       act != "" && /^[^ \t]/ { act = "" }'
}

# pkg audit output -> vulnerable package names (with version), one per line
pkg_audit_parse() { awk '/ is vulnerable:?$/ { print $1 }' | sort -u; }

# mbox file, subject regex -> body of the LAST message whose Subject matches (headers dropped)
mbox_last_message() {
  awk -v re="$2" '
    /^From / { if (match_cur) { last = body } body = ""; hdr = 1; match_cur = 0; next }
    hdr && /^$/ { hdr = 0; next }
    hdr && /^Subject:/ { if ($0 ~ re) match_cur = 1; next }
    hdr { next }
    { body = body $0 "\n" }
    END { if (match_cur) last = body; printf "%s", last }' "$1"
}

# ---------- pkg repositories ----------
# pkg.conf(5), UCL: keys in any case, quoted or not, with ":", "=" or a blank before the value, several on one line. Files
# are read in order; a later block of the same name changes only the keys it holds. signature_type is NONE when no file
# sets it.
_PKG_REPO_AWK='
  function ws(   c) { while (p <= L) { c = substr(T, p, 1)
      if (c == "#") { while (p <= L && substr(T, p, 1) != "\n") p++ }
      else if (substr(T, p, 2) == "/*") { p += 2; while (p <= L && substr(T, p, 2) != "*/") p++; p += 2 }
      else if (c ~ /[ \t\r\n,;]/) p++
      else break } }
  function word(stop,   c, w) { c = substr(T, p, 1); w = ""
    if (c == "\"" || c == "\047") { p++; while (p <= L && substr(T, p, 1) != c) { w = w substr(T, p, 1); p++ } p++; return w }
    while (p <= L) { c = substr(T, p, 1)
      if (substr(T, p, 2) == "${") { while (p <= L && substr(T, p, 1) != "}") { w = w substr(T, p, 1); p++ } w = w "}"; p++; continue }
      if (index(stop, c)) break
      w = w c; p++ }
    sub(/[ \t\r]+$/, "", w); return w }
  function parse(file,   d, k, b, v, c, tag) { p = 1; L = length(T); d = 0; tag = ""
    while (1) { ws(); if (p > L) break
      c = substr(T, p, 1)
      if (c == "}") { p++; if (d) d--; if (!d) tag = ""; continue }
      if (c == "{") { p++; continue }
      if (c == "[") { while (p <= L && substr(T, p, 1) != "]") p++; p++; continue }
      b = p; k = word(" \t\r\n:={}"); while (substr(T, p, 1) ~ /^[ \t\r\n]$/) p++
      if (p <= L && index(":=", substr(T, p, 1))) { p++; while (substr(T, p, 1) ~ /^[ \t\r\n]$/) p++ }
      if (substr(T, p, 1) == "{") { p++; d++; if (d == 1) { tag = k; if (!(tag in seen)) { seen[tag] = 1; order[++nt] = tag } if (tag == want && file == edit) open = p } continue }
      if (substr(T, p, 1) == "[") continue
      v = word("\n,;}#"); k = tolower(k); if (p == b) p++
      if (d != 1) continue
      if (k == "url") { url[tag] = v; uf[tag] = file } else if (k == "enabled") on[tag] = tolower(v)
      else if (k == "fingerprints") fp[tag] = v
      else if (k == "signature_type") { sig[tag] = tolower(v); sf[tag] = file; if (tag == want && file == edit) { sb = b; se = p } } } }
  function flush() { if (cur != "") { T = text; if (cur == edit) ET = T; parse(cur) } text = "" }
  FNR == 1 { flush(); cur = FILENAME }
  { text = text $0 "\n" }'
# pkg_repo_state FILE...: "tag<TAB>url<TAB>signature type<TAB>file of the url<TAB>file of the type<TAB>yes|no (fingerprints named)"
# for every repository that is switched on.
pkg_repo_state() {
  (( $# )) || return 0
  awk "$_PKG_REPO_AWK"'
    END { flush(); for (i = 1; i <= nt; i++) { t = order[i]; if (!(t in url) || on[t] ~ /^(no|false|off|0)$/) continue
        s = (t in sig) ? sig[t] : "none"
        print t "\t" url[t] "\t" s "\t" uf[t] "\t" (t in sf ? sf[t] : uf[t]) "\t" ((t in fp) && fp[t] != "" ? "yes" : "no") } }' "$@" </dev/null
}
# pkg_repo_sig_stream FILE TAG KEYS: FILE with signature_type "fingerprints" in the block TAG (and the key folder KEYS when it
# is not empty), in the place of the type that is there or at the start of the block.
pkg_repo_sig_stream() {
  CP_KEYS=$3 awk -v want="$2" -v edit="$1" "$_PKG_REPO_AWK"'
    END { flush(); new = "signature_type: \"fingerprints\"" (ENVIRON["CP_KEYS"] == "" ? "" : ", fingerprints: \"" ENVIRON["CP_KEYS"] "\"")
      if (se) printf "%s%s%s", substr(ET, 1, sb - 1), new, substr(ET, se)
      else if (open) printf "%s%s", substr(ET, 1, open - 1) "\n  " new ",", substr(ET, open)
      else printf "%s", ET }' "$1" </dev/null
}
pkg_repo_freebsd_url() { grep -Eqi '^(pkg\+)?https?://([a-z0-9-]+\.)*pkg\.freebsd\.org(:[0-9]+)?(/|$)' <<<"$1"; }
# pkg_repo_keys TAG URL: the key folder of a FreeBSD repository; the base system packages have their own (pkg expands the variable).
pkg_repo_keys() { if [[ ${1,,}$2 == *base* ]]; then echo '/usr/share/keys/pkgbase-${VERSION_MAJOR}'; else echo /usr/share/keys/pkg; fi; }
# As pkg_sig_fix in lib/common.sh: the catalogue must load with the check on, or the file goes back.
pkg_repo_sig_fix() { # file tag keys
  undo_save "$1" && edit_file_with "$1" pkg_repo_sig_stream "$1" "$2" "$3" || return 1
  pkg -vv >/dev/null 2>&1 || { echo "pkg cannot read its configuration with the edited $1; restored"; undo_back "$1"; return 1; }
  env ASSUME_ALWAYS_YES=yes pkg update -f -r "$2" >/dev/null 2>&1 || { echo "pkg update of $2 fails with signature checks on (no network, or the wrong keys); $1 restored - check it by hand"; undo_back "$1"; return 1; }
  undo_drop
}
