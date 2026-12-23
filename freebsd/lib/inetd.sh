# shellcheck shell=bash
# freebsd/lib/inetd.sh - /etc/inetd.conf helpers for 50-services.sh (offline-testable: no system changes here).

# inetd_unowned FILE: " prog prog " - the programs of active lines that exist and come from no package.
inetd_unowned() {
  local p out=" "
  while read -r p; do [[ -e $p ]] && ! is_pkg_file "$p" && out+="$p "; done < <(awk '!/^[[:space:]]*#/ && NF >= 6 {print $6}' "$1" | sort -u)
  printf '%s' "$out"
}

# inetd_rewrite FILE BAD: FILE on stdout with every active line whose program is in BAD, or (when INETD_KEEP is set)
# whose service is not in INETD_KEEP, commented out; a kept tftp line loses -w/-c (unless TFTP_UPLOADS=yes), gets -l,
# and is locked into INETD_TFTP_DIR when it has no -s or serves /.
inetd_rewrite() {
  awk -v keep=" ${INETD_KEEP[*]} " -v bad="$2" -v tdir="${INETD_TFTP_DIR:-/tftpboot}" -v up="${TFTP_UPLOADS:-no}" '
    /^[[:space:]]*#/ || NF < 6 { print; next }
    { name = $1; sub(/\/.*/, "", name)
      if (index(bad, " " $6 " ")) { print "# disabled by cp scripts (program from no package): " $0; next }
      if (keep != "  " && index(keep, " " name " ") == 0) { print "# disabled by cp scripts (not in INETD_KEEP): " $0; next }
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
