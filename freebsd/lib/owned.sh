# shellcheck shell=bash
# freebsd/lib/owned.sh - where a file comes from (package, base system, another system root) and which file systems and
# kept folders there are. Sourced after lib/common.sh by 50, 60, 70, 80 and 120. No side effects when sourced.

[[ -n "${CP_BSD_OWNED_LOADED:-}" ]] && return 0
CP_BSD_OWNED_LOADED=1

# pkg_files_ready: the list behind is_pkg_file could be read. While another pkg (an upgrade in a second terminal) holds the
# database, or when it is damaged, pkg prints nothing and every packaged file would look like one from no package. The list
# is asked for again for a short time; status 1 means unknown: report only. Call it directly, not in $(...).
_PKG_GAVE_UP=0
pkg_files_ready() {
  local i
  is_pkg_file /nonexistent
  (( ${#_PKG_FILES[@]} )) && return 0
  (( _PKG_LOADED == 2 )) || [[ -x /usr/local/sbin/pkg || -s $PKG_DB ]] || return 0   # pkg was never installed: nothing is packaged
  (( _PKG_GAVE_UP )) && return 1
  for i in 1 2 3 4 5; do
    sleep "${CP_PKG_WAIT:-3}"; _PKG_LOADED=0; is_pkg_file /nonexistent
    (( ${#_PKG_FILES[@]} )) && return 0
  done
  _PKG_GAVE_UP=1; return 1
}

# from_base FILE: on a system installed from distribution sets, a file in a base folder no newer than the base set.
from_base() {
  : "${_BASE_REF:=$(base_ref_mtime)}"
  in_base_tree "$1" && (( $(file_mtime "$1") <= ${_BASE_REF:-0} + 86400 ))
}
# prog_origin PROGRAM: "package", "base", "alien" (neither), or "unknown": the package list cannot be read, or a file in a
# base folder of a system without base packages is newer than the base set (freebsd-update writes such files as well).
prog_origin() {
  if ! pkg_files_ready; then echo unknown        # first: is_pkg_file says yes to every file while the list cannot be read
  elif is_pkg_file "$1"; then echo package
  elif ! in_base_tree "$1" || is_pkgbase; then echo alien
  elif from_base "$1"; then echo base
  else echo unknown; fi
}

# local_mounts: the mount points of every ufs and zfs file system (/home is its own dataset on a ZFS install).
local_mounts() {
  local m; m=$(mount -p 2>/dev/null | awk '$3 == "ufs" || $3 == "zfs" { print $2 }' | sort -u)
  printf '%s\n' "${m:-/}"
}
# with_mounts DIR...: the folders, and every file system mounted below one of them (find -xdev does not enter those).
with_mounts() {
  local d m
  printf '%s\n' "$@"
  while IFS= read -r m; do
    for d; do [[ $m == "$d"/* ]] && { printf '%s\n' "$m"; break; }; done
  done < <(local_mounts)
}
# other_root FILE: the file is inside another system's root folder: its programs belong to that system. A jail, a base folder
# jails share (no /etc in it) or a Linux system for the Linux emulation.
other_root() {
  local d=${1%/*}
  while [[ -n $d ]]; do
    [[ -x $d/bin/sh && -d $d/usr/bin && ( -d $d/etc/rc.d || -e $d/libexec/ld-elf.so.1 || -e $d/etc/os-release ) ]] && return 0
    d=${d%/*}
  done
  return 1
}

# under_folder PATH FOLDER...: PATH is one of the folders or below one. A trailing slash and a symlinked spelling
# (/usr/home for /home) do not matter.
under_folder() {
  local p=$1 rp k c; shift
  rp=$(realpath "$p" 2>/dev/null)
  for k; do
    while [[ $k == */ && $k != / ]]; do k=${k%/}; done
    [[ -n $k ]] || continue
    for c in "$k" "$(realpath "$k" 2>/dev/null)"; do
      [[ -n $c ]] && [[ $p == "$c" || $p == "$c"/* || $rp == "$c" || $rp == "$c"/* ]] && return 0
    done
  done
  return 1
}

# served_in_home: folders under /home that a web server, Samba or FTP server hands out (only a server that is required or
# switched on), from their settings files; /usr/home is written /home. CP_LOCALETC is for the tests.
served_in_home() {
  local e=${CP_LOCALETC:-/usr/local/etc} d s
  {
    for s in apache24 nginx lighttpd; do
      is_protected_service "$s" || svc_enabled "$s" || continue
      grep -rhsiE '^[[:space:]]*(DocumentRoot|ScriptAlias|Alias|root|alias|server\.document-root|alias\.url|[{(]?"/[^"]*"[[:space:]]*=>)[[:space:]=+(]' "$e/$s" 2>/dev/null | grep -oE "(/usr)?/home/[^][:space:]\"';,()]+"
      [[ $s == apache24 ]] && grep -qE '^[[:space:]]*Include(Optional)?[[:space:]].*httpd-userdir\.conf' "$e/apache24/httpd.conf" 2>/dev/null &&
        for d in /home/*/public_html; do [[ -d $d ]] && echo "$d"; done
    done
    if is_protected_service samba_server; then sed -nE 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*"?([^"]*[^"[:space:]])"?[[:space:]]*$/\1/p' "$e/smb4.conf" 2>/dev/null; fi
    [[ -n ${FTP_ROOT:-} ]] && echo "$FTP_ROOT"
  } | sed -E 's|^/usr/home/|/home/|; s|/+$||' | grep '^/home/' | sort -u | while IFS= read -r d; do [[ -d $d ]] && echo "$d"; done
}
# home_use FOLDER SERVED...: what others need of it: "read" (it is served itself), "pass" (a served folder is below it), or nothing.
home_use() {
  local h=$1 d r=""; shift
  for d; do [[ $d == "$h" ]] && { echo read; return; }; [[ $d == "$h"/* ]] && r=pass; done
  echo "$r"
}
