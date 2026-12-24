# shellcheck shell=bash
# freebsd/lib/inetd.sh - /etc/inetd.conf helpers for 50-services.sh (offline-testable: no system changes here).

# inetd_unowned FILE: " prog prog " - the programs of active lines that exist and come from no package.
inetd_unowned() {
  local p out=" "
  while read -r p; do [[ -e $p ]] && ! is_pkg_file "$p" && out+="$p "; done < <(awk '!/^[[:space:]]*#/ && NF >= 6 {print $6}' "$1" | sort -u)
  printf '%s' "$out"
}

# inetd_rewrite FILE BAD: FILE on stdout with every active line whose program is in BAD, or (when INETD_KEEP is set)
# whose service is not in INETD_KEEP, commented out; a service in INETD_FLAGS ("ftp=-l -l -h") gets exactly those options; a kept tftp line loses -w/-c (unless TFTP_UPLOADS=yes), gets -l,
# and is locked into INETD_TFTP_DIR when it has no -s or serves /.
inetd_rewrite() {
  local fl; fl=$(printf '%s\n' "${INETD_FLAGS[@]}")
  awk -v keep=" ${INETD_KEEP[*]} " -v bad="$2" -v tdir="${INETD_TFTP_DIR:-/tftpboot}" -v up="${TFTP_UPLOADS:-no}" -v flags="$fl" '
    BEGIN { n = split(flags, fa, "\n"); for (i = 1; i <= n; i++) { j = index(fa[i], "="); if (j) want[substr(fa[i], 1, j - 1)] = substr(fa[i], j + 1) } }
    /^[[:space:]]*#/ || NF < 6 { print; next }
    { name = $1; sub(/\/.*/, "", name)
      if (index(bad, " " $6 " ")) { print "# disabled by cp scripts (program from no package): " $0; next }
      if (keep != "  " && index(keep, " " name " ") == 0) { print "# disabled by cp scripts (not in INETD_KEEP): " $0; next }
      if (name in want) { print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 (want[name] != "" ? " " want[name] : ""); next }
      if (name == "tftp" && $6 ~ /tftpd$/) {
        out = $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7; havel = 0; haves = 0
        for (i = 8; i <= NF; i++) {
          if (($i == "-w" || $i == "-c") && tolower(up) != "yes") continue
          if ($i == "-l") havel = 1
          if ($i == "-s" && i < NF) { d = $(i + 1); i++; if (d == "/" || d == "") d = tdir; out = out " -s " d; haves = 1; continue }
          out = out " " $i }
        if (!havel) out = out " -l"
        if (!haves) out = out " -s " tdir
        print out; next }
      print }' "$1"
}

# ftpchroot_stream FILE: /etc/ftpchroot with "user /" or "@group /" lines cut to the name (a folder of / after the
# name means "chroot to /", which locks nobody in; the name alone locks them into their home folders).
ftpchroot_stream() {
  awk '/^[ \t]*#/ || NF < 2 { print; next } $2 == "/" || $2 == "//" { print $1; next } { print }' "$1"
}

# /etc/exports (exports(5)): a line with -maproot=root (or 0) gives every client's root full root rights on the
# export: for a folder the README exports (NFS_EXPORTS) it becomes -maproot=nobody and the share stays; any other such
# line is commented out, unless NFS_MAPROOT_KEEP="yes". With NFS_EXPORTS given, a line for any other folder is
# commented out too. Lines with "-maproot=nobody", "-mapall=" or no -maproot stay. Arg: file.
exports_stream() {
  awk -v keep="${NFS_EXPORTS[*]:-}" -v maproot="${NFS_MAPROOT_KEEP:-no}" '
    BEGIN { nk = split(keep, K, " "); for (i = 1; i <= nk; i++) { k = K[i]; sub(/\/+$/, "", k); KP[k] = 1 } }
    /^[ \t]*#/ || NF == 0 { print; next }
    {
      root = 0; other = 0; inpaths = 1
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^-(maproot|r)=(root|0)(:|$)/ && tolower(maproot) != "yes") root = 1
        if ($i !~ /^\//) inpaths = 0
        if (inpaths && nk) { p = $i; sub(/\/+$/, "", p); if (!(p in KP)) other = 1 }
      }
      if (root && nk && !other) {   # a README share: kept, without root rights for root on the client
        l = $0; gsub(/-(maproot|r)=(root|0)(:[^ \t]*)?/, "-maproot=nobody", l); print l; next }
      if (root) { print "# disabled by cp scripts (root on the client keeps root rights): " $0; next }
      if (other) { print "# disabled by cp scripts (a folder the README does not export): " $0; next }
      print
    }' "$1"
}
