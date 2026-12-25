# shellcheck shell=bash
# freebsd/lib/inetd.sh - /etc/inetd.conf helpers for 50-services.sh (offline-testable: no system changes here).
# shellcheck source=owned.sh
. "$(dirname "${BASH_SOURCE[0]}")/owned.sh"

# inetd_unowned FILE: " prog prog " - the programs of active lines that exist and come from no package and not from the base
# system. inetd_unsure FILE: those whose origin cannot be told (prog_origin in lib/owned.sh); they are only reported.
_inetd_origin() { # file origin
  local p out=" "
  while read -r p; do [[ -e $p ]] && ! is_protected_path "$p" && [[ $(prog_origin "$p") == "$2" ]] && out+="$p "; done < <(awk '!/^[[:space:]]*#/ && NF >= 6 {print $6}' "$1" | sort -u)
  printf '%s' "$out"
}
inetd_unowned() { _inetd_origin "$1" alien; }
inetd_unsure() { _inetd_origin "$1" unknown; }

# inetd_rewrite FILE BAD: FILE on stdout with every active line whose program is in BAD, or (when INETD_KEEP is set)
# whose service is not in INETD_KEEP, commented out; a service in INETD_FLAGS ("ftp=-l -l -h") gets exactly those options.
# A kept tftp line of the base tftpd(8) loses -w and -W (new files; kept with TFTP_UPLOADS=yes) and "-u root", gets -l, and is
# locked into INETD_TFTP_DIR when it serves / or has no folder at all, but only when that folder exists: tftpd ends at once
# when it does not. -c and -C (a folder per client address below -s) stay. in.tftpd (tftp-hpa) has other options: there -c is
# "create files", and nothing else is touched.
# inetd_tftp_dirs FILE: the folder each active tftp line of tftpd(8) is locked into, "-" when there is none.
_inetd_awk() { # file bad mode
  local tdok=0; [[ -d ${INETD_TFTP_DIR:-/tftpboot} ]] && tdok=1
  CP_FLAGS=$(printf '%s\n' "${INETD_FLAGS[@]}") awk -v keep=" ${INETD_KEEP[*]} " -v bad="$2" -v tdir="${INETD_TFTP_DIR:-/tftpboot}" -v tdok="$tdok" -v up="${TFTP_UPLOADS:-no}" -v mode="$3" '
    function head() { return $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 }
    # the options as getopt(3) reads them: "bcCd::F:lnoOp:s:Su:U:wW", then the folders
    function options(   i, j, t, c, v, keepc, isopt) {
      out = ""; args = ""; pos = ""; dir = ""; ndir = 0; npos = 0; havel = 0; mod = 0; isopt = 1
      for (i = 8; i <= NF; i++) {
        t = $i
        if (isopt && t == "--") { isopt = 0; pos = pos " --"; continue }
        if (!isopt || t !~ /^-./) { isopt = 0; pos = pos " " t; if (t !~ /^\/+$/) npos++; continue }
        keepc = ""
        for (j = 2; j <= length(t); j++) {
          c = substr(t, j, 1)
          if (c == "d") { keepc = keepc substr(t, j); break }
          if (index("FpsuU", c)) {
            v = substr(t, j + 1); if (v == "") { i++; v = $i }
            if (c == "s") { if (ndir++) mod = 1; dir = v }
            else if (c == "u" && (v == "root" || v == "toor")) mod = 1
            else args = args " -" c " " v
            break
          }
          if ((c == "w" || c == "W") && tolower(up) != "yes") { mod = 1; continue }
          if (c == "l") havel = 1
          keepc = keepc c
        }
        if (keepc != "") out = out " -" keepc
      }
    }
    BEGIN { n = split(ENVIRON["CP_FLAGS"], fa, "\n"); for (i = 1; i <= n; i++) { j = index(fa[i], "="); if (j) want[substr(fa[i], 1, j - 1)] = substr(fa[i], j + 1) } }
    mode == "dirs" { if ($0 !~ /^[ \t]*#/ && NF >= 6 && $1 ~ /^tftp/ && $6 ~ /(^|\/)tftpd$/) { options(); print (dir == "" ? "-" : dir) } next }
    /^[[:space:]]*#/ || NF < 6 { print; next }
    { name = $1; sub(/\/.*/, "", name)
      if (index(bad, " " $6 " ")) { print "# disabled by cp scripts (program from no package): " $0; next }
      if (keep != "  " && index(keep, " " name " ") == 0) { print "# disabled by cp scripts (not in INETD_KEEP): " $0; next }
      if (name in want) { print head() (want[name] != "" ? " " want[name] : ""); next }
      if (name == "tftp" && $6 ~ /(^|\/)tftpd$/) {
        options()
        if (dir ~ /^\/*$/ && (ndir || !npos) && tdok) { dir = tdir; ndir = 1; mod = 1 }
        if (!havel) mod = 1
        if (!mod) { print; next }
        print head() out args (ndir ? " -s " dir : "") (havel ? "" : " -l") pos; next }
      if (name == "tftp" && $6 ~ /\/in\.tftpd$/ && tolower(up) != "yes") {
        out = head(); mod = 0
        for (i = 8; i <= NF; i++) if ($i == "-c" || $i == "--create") mod = 1; else out = out " " $i
        if (mod) { print out; next } }
      print }' "$1"
}
inetd_rewrite() { _inetd_awk "$1" "$2" rewrite; }
inetd_tftp_dirs() { _inetd_awk "$1" " " dirs; }

# ftpchroot_stream FILE: /etc/ftpchroot with "user /" or "@group /" lines cut to the name (a folder of / after the
# name means "chroot to /", which locks nobody in; the name alone locks them into their home folders).
ftpchroot_stream() {
  awk '/^[ \t]*#/ || NF < 2 { print; next } $2 == "/" || $2 == "//" { print $1; next } { print }' "$1"
}

# /etc/exports (exports(5)): a line that maps a client's root (-maproot=, -root=, -r=) or every client user (-mapall=) to
# root gives full root rights on the export: for a folder the README exports (NFS_EXPORTS) the user becomes nobody and the
# share stays, and so with every share when NFS is a required service and NFS_EXPORTS names none; any other such line is
# commented out, unless NFS_MAPROOT_KEEP="yes". Folders may hold blanks (quoted, or with a backslash). Options may be joined by commas
# (-alldirs,maproot=root), the user quoted, or given after a blank, as mountd(8) reads them. With NFS_EXPORTS given, the other
# folders of a line go, and a line with none of the README's folders is commented out. Other lines stay. Arg: file.
exports_stream() {
  local stay=0; (( ${#NFS_EXPORTS[@]} == 0 )) && is_protected_service nfsd && stay=1
  CP_KEEP=$(printf '%s\n' "${NFS_EXPORTS[@]}") awk -v stay="$stay" -v maproot="${NFS_MAPROOT_KEEP:-no}" '
    function unq(s) { gsub(/\\040/, " ", s); gsub(/["\047\\]/, "", s); return s }   # \040: a blank, vis(3)
    function isroot(v) { v = unq(v); sub(/:.*/, "", v); return v == "root" || v == "toor" || v ~ /^0+$/ }
    function fields(s,   i, c, q, n, w, any) {   # F: the words, quotes and backslashes left in
      n = 0; w = ""; q = ""; any = 0
      for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
        if (q == "" && c == "\\") { w = w substr(s, i, 2); i++; any = 1; continue }
        if (q == "" && (c == " " || c == "\t")) { if (any) F[++n] = w; w = ""; any = 0; continue }
        if (q != "") { if (c == q) q = "" } else if (c == "\"" || c == "\047") q = c
        w = w c; any = 1 }
      if (any) F[++n] = w
      return n }
    function handle(l, raw,   n, i, j, m, k, e, p, inpaths, root, other, kept, np, x) {
      if (l ~ /^[ \t]*#/ || l ~ /^[ \t]*$/) { print raw; return }
      x = l; n = fields(x); split("", drop)
      inpaths = 1; root = 0; other = 0; kept = 0; np = 0
      for (i = 1; i <= n; i++) {
        if (inpaths && unq(F[i]) ~ /^\//) {
          np++; p = unq(F[i]); sub(/\/+$/, "", p)
          if (nk && !(p in KP)) { other++; drop[i] = 1 } else kept++
          continue }
        inpaths = 0
        if (F[i] !~ /^-./ || tolower(maproot) == "yes") continue
        m = split(substr(F[i], 2), O, ","); x = "-"
        for (j = 1; j <= m; j++) {
          k = O[j]; e = index(k, "="); if (e) k = substr(k, 1, e - 1)
          if (k == "maproot" || k == "mapall" || k == "root" || k == "r") {
            if (e && isroot(substr(O[j], e + 1))) { root = 1; O[j] = k "=nobody" }
            else if (!e && j == m && i < n && F[i + 1] !~ /^-/ && isroot(F[i + 1])) { root = 1; F[i + 1] = "nobody" } }
          x = x (j > 1 ? "," : "") O[j] }
        F[i] = x }
      if (root && !(nk && kept) && stay != 1) { print "# disabled by cp scripts (root on the client keeps root rights): " l; return }
      if (nk && np && !kept) { print "# disabled by cp scripts (a folder the README does not export): " l; return }
      if (!root && !other) { print raw; return }
      x = ""; for (i = 1; i <= n; i++) if (!(i in drop)) x = x (x == "" ? "" : " ") F[i]
      print x }
    BEGIN { nk = split(ENVIRON["CP_KEEP"], K, "\n"); for (i = 1; i <= nk; i++) { k = K[i]; sub(/\/+$/, "", k); KP[k] = 1 } }
    { raw = (part ? raw "\n" : "") $0; line = (part ? line : "") $0
      if (line ~ /\\[ \t\\]*$/) { sub(/[ \t\\]+$/, " ", line); part = 1; next }   # mountd joins a line that ends in a backslash (blanks may follow it) with the next
      part = 0; handle(line, raw) }
    END { if (part) handle(line, raw) }' "$1"
}
# exports_root_lines FILE: the active lines that map someone to root (/etc/zfs/exports, which only zfs may write).
exports_root_lines() {
  local -a NFS_EXPORTS=() REQUIRED_SERVICES=(); local NFS_MAPROOT_KEEP=${NFS_MAPROOT_KEEP:-no}
  grep -v '^[[:space:]]*#' "$1" | exports_stream /dev/stdin | sed -n 's/^# disabled by cp scripts (root on the client keeps root rights): //p'
}
