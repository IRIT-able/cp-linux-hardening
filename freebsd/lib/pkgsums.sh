#!/usr/bin/env bash
# freebsd/lib/pkgsums.sh - the package files whose checksum differs from their package, read once per boot.
# "pkg check -s -a" reads every file of every package (about 6 GB on a desktop: 20 to 40 minutes on a busy disk), and
# the dry run, the deep audit and the real run each asked for it. Its answer is kept in a root-only file together with
# the boot time and a stamp of the package database (mtime and size of local.sqlite). A caller takes the kept answer
# while both still match, and makes it again when they do not: after a reboot, or when a package was installed,
# removed or upgraded (the toolkit's own installs drop the file at once). A file that does not read back whole, or
# that is not root's alone, is made again, never trusted. Sourced by freebsd/lib/common.sh; runs nothing on its own.
#   pkg_sums_load [--kept-only]  PKG_SUMS = the lines ("NAME-VERSION: checksum mismatch for PATH", "...: missing
#                                file PATH"), kept or made now; one INFO line says which and how old. --kept-only:
#                                status 1, nothing run, when there is no usable kept answer.
#   pkg_sums_of -x REGEX | NAME...  the lines of PKG_SUMS for the packages whose name matches REGEX, or is a NAME
#   pkg_sums_drop PATH...        those files came back from their package: their lines leave the kept answer
#   pkg_sums_forget              the kept answer goes (a package was installed, removed or upgraded)

PKG_SUMS_DIR=/var/db/cp-linux
PKG_SUMS_FILE=$PKG_SUMS_DIR/pkg-sums
PKG_SUMS_DB=/var/db/pkg/local.sqlite
PKG_SUMS=""
PKG_SUMS_RE='checksum mismatch|missing'   # every line a caller reads; each caller filters further, as it did before

# "{ sec = 1735550000, usec = 123456 } Mon Dec 30 ..." -> 1735550000
_pkg_sums_boot() { sysctl -n kern.boottime 2>/dev/null | sed -nE 's/^[{[:space:]]*sec[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' | head -n 1; }
_pkg_sums_stamp() { local s; s=$(stat -f '%m %z' "$PKG_SUMS_DB" 2>/dev/null) || return 0; [[ $s =~ ^[0-9]+\ [0-9]+$ ]] && echo "$s"; }
_pkg_sums_mine() { [[ -e $1 && ! -L $1 && $(stat -f '%Su %Lp' "$1" 2>/dev/null) == "root $2" ]]; }

# _pkg_sums_read BOOT STAMP: PKG_SUMS and _PS_MADE from the kept file when it is whole, root's alone and of this boot and
# this package database; else status 1 and REPLY = why (empty when there is no file).
_pkg_sums_read() {
  local boot=$1 stamp=$2 L; REPLY=""; _PS_MADE=""
  [[ -e $PKG_SUMS_FILE || -L $PKG_SUMS_FILE ]] || return 1
  if ! _pkg_sums_mine "$PKG_SUMS_DIR" 700 || ! _pkg_sums_mine "$PKG_SUMS_FILE" 600 || [[ ! -f $PKG_SUMS_FILE || ! -r $PKG_SUMS_FILE ]]; then
    REPLY="the kept list is not root's alone"; return 1
  fi
  mapfile -t L <"$PKG_SUMS_FILE" 2>/dev/null || { REPLY="the kept list does not read"; return 1; }
  local n=${#L[@]} cnt i
  cnt=${L[4]:-}; cnt=${cnt#lines }
  if (( n < 6 )) || [[ ${L[0]} != "cp-pkg-sums 1" || ${L[1]} != boot\ * || ${L[2]} != db\ * || ! ${L[3]} =~ ^made\ [0-9]+$ ]] \
     || [[ ! $cnt =~ ^[0-9]+$ ]] || (( cnt != n - 6 )) || [[ ${L[n-1]} != end ]]; then
    REPLY="the kept list was damaged"; return 1
  fi
  for (( i = 5; i < n - 1; i++ )); do grep -qiE "$PKG_SUMS_RE" <<<"${L[i]}" || { REPLY="the kept list was damaged"; return 1; }; done
  [[ ${L[1]#boot } == "$boot" ]] || { REPLY="the machine started again since"; return 1; }
  [[ ${L[2]#db } == "$stamp" ]] || { REPLY="a package changed since"; return 1; }
  _PS_MADE=${L[3]#made }
  PKG_SUMS=$(printf '%s\n' "${L[@]:5:cnt}"); (( cnt )) || PKG_SUMS=""
  return 0
}

# _pkg_sums_write BOOT STAMP MADE: the kept file from PKG_SUMS, written whole and then moved in place; status 1 when the
# folder is not root's alone.
_pkg_sums_write() {
  local t n=0
  (( EUID == 0 )) || return 1
  [[ -n $PKG_SUMS ]] && n=$(printf '%s\n' "$PKG_SUMS" | wc -l | tr -d ' ')
  [[ -L $PKG_SUMS_DIR ]] && return 1
  [[ -e $PKG_SUMS_DIR ]] || mkdir -p -m 700 "$PKG_SUMS_DIR" 2>/dev/null || return 1
  [[ -d $PKG_SUMS_DIR && $(stat -f %Su "$PKG_SUMS_DIR" 2>/dev/null) == root ]] || return 1
  chmod 700 "$PKG_SUMS_DIR" && { chown root:wheel "$PKG_SUMS_DIR" 2>/dev/null || chown root:0 "$PKG_SUMS_DIR"; } || return 1
  t=$(umask 077; mktemp "$PKG_SUMS_DIR/.pkg-sums.XXXXXX") || return 1
  { printf 'cp-pkg-sums 1\nboot %s\ndb %s\nmade %s\nlines %s\n' "$1" "$2" "$3" "$n"; [[ -n $PKG_SUMS ]] && printf '%s\n' "$PKG_SUMS"; echo end; } >"$t" \
    && chmod 600 "$t" && { chown root:wheel "$t" 2>/dev/null || chown root:0 "$t"; } && mv -f "$t" "$PKG_SUMS_FILE" && return 0
  rm -f "$t"; return 1
}

_pkg_sums_count() { [[ -n $PKG_SUMS ]] && printf '%s\n' "$PKG_SUMS" | wc -l | tr -d ' ' || echo 0; }

pkg_sums_load() {
  local boot stamp now out rc why kept=""
  REPLY=""
  boot=$(_pkg_sums_boot); stamp=$(_pkg_sums_stamp); now=$(date +%s)
  if [[ -n $boot && -n $stamp ]] && _pkg_sums_read "$boot" "$stamp"; then
    info "package checksums: the list made $(( (now - _PS_MADE) / 60 )) min ago ($(date -r "$_PS_MADE" '+%F %T' 2>/dev/null)) is used again (same boot, no package changed since): $(_pkg_sums_count) file(s) differ"
    return 0
  fi
  why=${REPLY:-}
  [[ ${1:-} == --kept-only ]] && return 1
  [[ -z $boot ]] && why="no boot time (kern.boottime)"; [[ -z $stamp ]] && why="no package database stamp ($PKG_SUMS_DB)"
  out=$(pkg check -s -a 2>&1); rc=$?
  PKG_SUMS=$(grep -iE "$PKG_SUMS_RE" <<<"$out")
  # kept only from a whole run: not cut off by a signal, not refused for a locked database, and no package changed meanwhile
  if [[ -n $boot && -n $stamp ]] && (( rc < 128 )) && ! grep -qiE '^pkg: .*(advisory lock|sqlite|database)' <<<"$out" \
     && [[ $(_pkg_sums_stamp) == "$stamp" ]] && _pkg_sums_write "$boot" "$stamp" "$now"; then
    kept="kept in $PKG_SUMS_FILE until a reboot or a package change"
  else
    kept="not kept"; pkg_sums_forget
  fi
  info "package checksums: the list was made now in $(( $(date +%s) - now )) s${why:+ ($why)}, $kept: $(_pkg_sums_count) file(s) differ"
  return 0
}

pkg_sums_of() {
  local re="" names=""
  if [[ ${1:-} == -x ]]; then re=$2; else names=" $* "; fi
  [[ -n $PKG_SUMS ]] || return 0
  printf '%s\n' "$PKG_SUMS" | awk -v re="$re" -v names="$names" '
    { s = $0; sub(/^pkg: /, "", s); i = index(s, ": "); if (i == 0) next
      n = substr(s, 1, i - 1); sub(/-[^-]+$/, "", n)
      if (re != "" ? n ~ re : index(names, " " n " ") > 0) print }'
}

# _pkg_sums_without PATH... (stdin: lines): the lines that do not name one of those files
_pkg_sums_without() { awk 'BEGIN { for (i = 1; i < ARGC; i++) gone[ARGV[i]] = 1; ARGC = 1 }
  { for (p in gone) { l = length(p); if (length($0) > l && substr($0, length($0) - l) == " " p) next } print }' "$@"; }

pkg_sums_drop() {
  local boot stamp left
  (( $# )) || return 0
  [[ -n $PKG_SUMS ]] && left=$(printf '%s\n' "$PKG_SUMS" | _pkg_sums_without "$@")
  boot=$(_pkg_sums_boot); stamp=$(_pkg_sums_stamp)
  # only a kept list of this boot and this database is written again; any other is made again next time anyway
  if [[ -n $boot && -n $stamp ]] && _pkg_sums_read "$boot" "$stamp"; then
    [[ -n $PKG_SUMS ]] && PKG_SUMS=$(printf '%s\n' "$PKG_SUMS" | _pkg_sums_without "$@")
    _pkg_sums_write "$boot" "$stamp" "$_PS_MADE" || pkg_sums_forget
  fi
  PKG_SUMS=${left:-}
  return 0
}

pkg_sums_forget() { rm -f -- "$PKG_SUMS_FILE" 2>/dev/null; return 0; }
