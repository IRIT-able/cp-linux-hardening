#!/usr/bin/env bash
# freebsd/100-persistence.sh - backdoors and persistence on FreeBSD.
# Fixes (each behind an option, each after forensics_gate): listener lines in crontabs (CRON_FIX), in /etc/rc.local,
# rc.shutdown.local and rc.conf (RCLOCAL_FIX), in shell start-up files (SHELL_RC_FIX); rc.d scripts from no package
# and not base that start a listener or a program of no package (RCD_FIX); unneeded kernel modules (KLD_FIX); the listener processes themselves
# (LISTENER_KILL, asks). Everything else - authorized_keys, at jobs, libmap, odd periodic scripts - is reported.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/lib/common.sh"
. "$HERE/lib/persist.sh"
cp_init "PERSISTENCE" "$@"

STOCK=/var/db/etcupdate/current          # stock copy of /etc kept by etcupdate (present on release installs)
pkg_list_ready                           # load the package file list once, in this shell
REF=$(base_ref_mtime); REF=${REF:-0}

# etc_status path: sets ES to pkg | stock | modified | extra | newer | old  (old/newer: no stock copy to compare)
etc_status() {
  local p=$1
  if is_pkg_file "$p"; then ES=pkg; return; fi
  if [[ -d $STOCK/etc ]]; then
    if [[ -f $STOCK$p ]]; then cmp -s "$STOCK$p" "$p" && ES=stock || ES=modified; else ES=extra; fi
    return
  fi
  local m; m=$(file_mtime "$p"); (( ${m:-0} > REF + 86400 )) && ES=newer || ES=old
}
# strip_kept FILE: the file without its backdoor lines; one comment stands in when nothing else was in it.
strip_kept() { local o; o=$(strip_backdoor_stream "$1" && echo x) || return 1; o=${o%x}; if [[ -n ${o//[[:space:]]/} ]]; then printf '%s' "$o"; else echo '# cp scripts removed the only line (it started a listener; copy in the backup folder)'; fi; }
rewrite_stripped() { # file: drop the active backdoor lines (keeps owner, mode and inode); a shell file must still parse
  local f=$1 t ls; SH_LEFT=()
  if [[ -n $(sh_for "$f") ]]; then mapfile -t ls < <(backdoor_lines "$f" | sed 's/^[0-9]*://'); off_write drop "$f" "${ls[@]}"; return; fi
  t=$(mktemp) || return 1
  strip_kept "$f" >"$t" || { rm -f "$t"; return 1; }
  unflag "$f"; backup_file "$f"
  put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
cron_strip() { local t rc; t=$(mktemp) || return 1; strip_kept "$1" >"$t" || { rm -f "$t"; return 1; }; unflag "$1"; cron_install "$1" "$t"; rc=$?; rm -f "$t"; return $rc; }
cron_naming_off() { local t rc f=$1; t=$(mktemp) || return 1; naming_off_stream "$@" >"$t" || { rm -f "$t"; return 1; }; unflag "$f"; cron_install "$f" "$t"; rc=$?; rm -f "$t"; return $rc; }
rewrite_with() { # stream file: the file becomes what the stream prints for it (owner, mode and inode kept)
  local t rc sh; t=$(mktemp) || return 1; "$1" "$2" >"$t" || { rm -f "$t"; return 1; }
  sh=$(sh_for "$2")
  if [[ -n $sh ]] && ! "$sh" -n "$t" 2>/dev/null; then   # an if or a function whose only line went needs a ":" in its place
    diff "$2" "$t" | sed -n 's/^> //p' >"$t.new"
    awk 'NR == FNR { N[$0] = 1; next } ($0 in N) && /^# disabled by cp scripts: / { print ":" } { print }' "$t.new" "$t" >"$t.st" && cat "$t.st" >"$t"; rm -f "$t.new" "$t.st"
    "$sh" -n "$t" 2>/dev/null || { rm -f "$t"; echo "the edited $2 does not parse; left unchanged"; return 1; }
  fi
  unflag "$2"; backup_file "$2"; put_back "$t" "$2"; rc=$?; rm -f "$t"; return $rc
}
show_lines() { sed 's/^/      /' | tee -a "$CP_LOG"; }

SHELL_RC=()
for f in /etc/profile /etc/shrc /etc/csh.cshrc /etc/csh.login /etc/csh.logout /usr/share/skel/dot.* /usr/local/etc/profile /usr/local/etc/profile.d/* /usr/local/etc/bash.bashrc \
         /usr/local/etc/zshrc /usr/local/etc/zshenv /usr/local/etc/zprofile; do
  [[ -f $f ]] && SHELL_RC+=("$f")
done
for h in /root /home/*; do   # tcsh reads .tcshrc and, only when there is none, .cshrc
  for f in .profile .shrc .cshrc .tcshrc .login .logout .bashrc .bash_profile .bash_login .bash_logout .kshrc .mkshrc .zshrc .zshenv .zprofile .zlogin .xinitrc .xsession .xprofile .config/xfce4/xinitrc; do
    [[ -f $h/$f ]] && SHELL_RC+=("$h/$f")
  done
done
LAUNCH=()
for f in $(cron_files) /etc/rc.local /etc/rc.shutdown.local $(rc_confs) /etc/inetd.conf \
         /usr/local/etc/rc.d/* /etc/rc.d/* /etc/periodic/*/* /usr/local/etc/periodic/*/* /home/*/.config/autostart/* \
         /usr/local/etc/xdg/autostart/* /var/at/jobs/* "${SHELL_RC[@]}"; do
  [[ -f $f ]] && LAUNCH+=("$f")
done
launchers() { # needle-regex -> "file:line: text" for launch files with a listener-ish line matching it
  local f
  for f in "${LAUNCH[@]}"; do
    grep -nE -- "$1" "$f" 2>/dev/null | grep -Ev '^[0-9]+:[[:space:]]*#' | grep -E "$SUS_RE|$BACKDOOR_RE" | sed "s|^|$f:|"
  done
}

# ---------- listeners ----------
section "Listening programs that are shells, interpreters, netcat or socat (sockstat -46l)"
found=0; seen=" "
remove_backdoor() { # pid script cronfile...
  local pid=$1 script=$2 f t; shift 2
  for f in "$@"; do
    t=$(mktemp) || return 1
    CP_DROP=1 naming_off_stream "$f" "$script" >"$t" || { rm -f "$t"; continue; }
    grep -q "[^[:space:]]" "$t" || echo "# cp scripts removed the only line here (it started a backdoor; copy in the backup folder)" >"$t"   # an empty result is refused as a failed edit
    unflag "$f"; cron_install "$f" "$t"; rm -f "$t"
  done
  kill "$pid" 2>/dev/null; pkill -f -- "(^|[^A-Za-z0-9._])$(ere "$script")([^A-Za-z0-9._/-]|\$)" 2>/dev/null
  remove_file "$script"
}
while IFS=$'\t' read -r proto addr cmd pid user; do
  [[ $pid =~ ^[0-9]+$ && $cmd =~ $LISTENER_PROG_RE ]] || continue
  [[ $seen == *" $pid "* ]] && continue; seen+="$pid "
  args=$(proc_args "$pid"); exe=$(proc_exe "$pid")
  is_protected_path "$exe" || is_protected_path "$args" && continue
  found=1
  port=$(port_of "$addr"); ppid=$(proc_ppid "$pid"); pargs=$(proc_args "$ppid")
  jid=$(proc_jail "$pid"); [[ -n $jid && $jid != 0 ]] && info "pid $pid runs in jail $jid"
  report "$cmd (pid $pid, user $user) listens on $proto $addr | command: $args | exe: ${exe:-?} | parent $ppid: ${pargs:-?}"
  script=$(listener_script "$cmd" "$args")
  if req=$(required_by "$pid" "$ppid" "$script"); then info "it belongs to $req, a required service - left running, and none of its files is removed"; continue; fi
  if local_listener "$pid" "$cmd" "$args" "$script"; then report "$cmd (pid $pid) answers only this machine itself - left; read ${script:-its command}"; continue; fi
  [[ $pargs == daemon:* ]] && info "it was started by daemon(8) (an rc.d script, usually); with -r daemon restarts it - see the rc.d section"
  mapfile -t refs < <(launchers "(^|[^0-9])$port([^0-9]|$)")
  (( ${#refs[@]} )) && { info "lines that start a listener on port $port:"; printf '%s\n' "${refs[@]}" | show_lines; } \
                    || info "nothing on disk names port $port in a listener line (cron, rc, periodic, shell files) - started by hand?"
  case $cmd in
    nc|ncat|netcat|nc.*|socat)
      if [[ -n $exe ]] && is_pkg_file "$exe"; then info "$exe belongs to package $(pkg_owner "$exe") - 60-software.sh offers to delete it"
      elif [[ -n $exe ]] && ! in_base_tree "$exe"; then info "$exe belongs to no package and is not base - after killing it, remove it by hand: rm $exe"; fi ;;
    *)
      [[ $script == /* && -f $script ]] || continue      # only the script itself, never a later path such as "--db FILE"
      mapfile -t srefs < <(for f in "${LAUNCH[@]}"; do names_prog "$f" "$script" && echo "$f"; done)
      cronrefs=(); for r in "${srefs[@]}"; do case $r in /etc/crontab|/etc/cron.d/*|/usr/local/etc/cron.d/*|$CRON_TABS/*) cronrefs+=("$r") ;; esac; done
      info "$script is named in: ${srefs[*]:-(nothing found)}"
      if is_pkg_file "$script" || in_base_tree "$script"; then info "$script belongs to a package or base; not removed automatically"
      elif ! is_apply; then would "remove this backdoor (asks first): delete $script, kill pid $pid, delete the lines naming it in: ${cronrefs[*]:-no cron file}"
      elif forensics_gate "remove backdoor $script" && confirm "Remove this backdoor? Deletes $script, kills pid $pid, and the lines naming it in: ${cronrefs[*]:-no cron file}"; then
        fix "remove backdoor $script (script, process, cron lines)" remove_backdoor "$pid" "$script" "${cronrefs[@]}"
      fi ;;
  esac
done < <(listeners)
(( found )) || ok "no shell, interpreter, netcat or socat is listening"

# ---------- cron ----------
section "Cron tables (/etc/crontab, /etc/cron.d, /usr/local/etc/cron.d, $CRON_TABS)"
while IFS= read -r f; do
  is_protected_path "$f" && continue
  grep -qiE 'bluefire|cyberpatriot' "$f" 2>/dev/null && ! backdoor_lines "$f" >/dev/null && continue
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ ${CRON_FIX,,} == no ]]; then report "$f starts a listener (lines above) - CRON_FIX=no"
    elif ! is_apply; then would "remove the listener line(s) above from $f"
    elif forensics_gate "edit $f"; then fix "remove listener line(s) from $f" cron_strip "$f"; fi
  fi
  while IFS= read -r l; do report "$f: suspicious: $l"; done < <(grep -Ev '^[[:space:]]*#' "$f" | grep -Ev "$BACKDOOR_RE" | grep -E "$SUS_RE")
  while IFS= read -r p; do report "$f starts $p, which listens on the network, or runs a downloaded or decoded script - read it"; done < <(
    while IFS= read -r l; do bad_progs "$l" maybe; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") | sort -u)
  # A line whose script (from no package) opens the listener or the shell itself.
  mapfile -t bp < <(while IFS= read -r l; do bad_progs "$l"; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f") | sort -u)
  if (( ${#bp[@]} )); then
    report "$f starts a backdoor script: ${bp[*]}"
    if [[ ${CRON_FIX,,} == no ]]; then :
    elif ! is_apply; then would "comment out the lines of $f that start ${bp[*]}"
    elif forensics_gate "edit $f"; then fix "$f: comment out the lines that start ${bp[*]}" cron_naming_off "$f" "${bp[@]}"; fi
  fi
  case $f in
    $CRON_TABS/*)
      while IFS= read -r l; do report "crontab of $(basename "$f"): $l"; done < <(grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=)' "$f" | grep -Ev "$BACKDOOR_RE") ;;
    /etc/crontab)
      if [[ -f $STOCK/etc/crontab ]]; then
        while IFS= read -r l; do report "/etc/crontab line not in the stock file: $l"; done < <(
          grep -Ev '^[[:space:]]*(#|$)' /etc/crontab | grep -Ev "$BACKDOOR_RE" | grep -vxF -f "$STOCK/etc/crontab")
      else
        while IFS= read -r l; do report "/etc/crontab entry (stock has newsyslog, periodic, adjkerntz, atrun, save-entropy): $l"; done < <(
          grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=)' /etc/crontab | grep -Ev "$BACKDOOR_RE|newsyslog|periodic (daily|weekly|monthly)|adjkerntz|/usr/libexec/atrun|save-entropy")
      fi ;;
    *) is_pkg_file "$f" || report "$f belongs to no package - read it: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -3 | tr '\n' ' ')" ;;
  esac
done < <(cron_files)
# A program that root's cron jobs run and that group or others may write: whoever can change it runs commands as root at
# the next start. It keeps its content and owner and loses group and other write. Option PROG_WRITE_FIX.
mapfile -t cf < <(cron_files)
while IFS=$'\t' read -r p m; do
  [[ -n $p ]] && ! is_protected_path "$p" || continue
  if [[ ${PROG_WRITE_FIX,,} == no ]]; then report "root runs $p from cron, which group or others may change (mode $m; PROG_WRITE_FIX=no)"
  else fix "chmod go-w $p (was $m): root runs it from a cron job, and group or others could change it" chmod go-w "$p"; fi
done < <(root_progs_open "${cf[@]}")
# A PATH= line in a system cron table that names a folder outside the system's own (a spool or home folder, ahead of
# /usr/bin) makes every job of that table run whatever program of the same name is put there, as root. Those folders
# are dropped from the line (a folder HOOK_KEEP names stays); the jobs still find the system's programs. HOOK_FIX.
cron_path_stream() { # file: the file with outside folders dropped from its PATH= lines
  KEEP="${HOOK_KEEP[*]}" awk '
    function sys(d) { return d ~ /^\/(usr\/(local\/)?)?s?bin\/?$/ || d == "/etc" }   # the stock FreeBSD crontab has /etc
    function kept(d,   n, k, i) { n = split(ENVIRON["KEEP"], k, " "); for (i = 1; i <= n; i++) if (k[i] != "" && (d == k[i] || index(k[i], d "/") == 1 || index(d, k[i] "/") == 1)) return 1; return 0 }
    /^[ \t]*PATH[ \t]*=/ {
      l = $0; h = l; sub(/=.*/, "=", h); v = substr(l, length(h) + 1); q = ""
      if (v ~ /^".*"[ \t]*$/) { q = "\""; sub(/^"/, "", v); sub(/"[ \t]*$/, "", v) }
      n = split(v, e, ":"); out = ""; m = 0
      for (i = 1; i <= n; i++) if (sys(e[i]) || kept(e[i])) { out = out (m++ ? ":" : "") e[i] }
      if (m && out != v) { print h q out q; next }
    }
    { print }' "$1"
}
cron_path_outside() { cmp -s <(cron_path_stream "$1") "$1" || grep -E '^[[:space:]]*PATH[[:space:]]*=' "$1" | head -1; }
for f in /etc/crontab /etc/cron.d/* /usr/local/etc/cron.d/*; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  l=$(cron_path_outside "$f"); [[ -n $l ]] || continue
  if [[ ${HOOK_FIX,,} == no ]]; then report "$f: its PATH names folders outside the system's, searched by every job of the file (HOOK_FIX=no): $l"
  elif ! is_apply; then would "drop the folders outside the system's from the PATH of $f: $l"
  else fix "$f: drop the folders outside the system's from its PATH (every job of the file searched them first): $l" edit_file_with "$f" cron_path_stream "$f"; fi
done
for f in /var/cron/allow /var/cron/deny; do [[ -f $f ]] && info "$f: $(tr '\n' ' ' <"$f")"; done
for f in /var/at/jobs/*; do
  [[ -f $f ]] || continue
  report "queued at job $f (atq lists them, at -c N shows one): $(grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=|export |umask|cd )' "$f" | tail -2 | tr '\n' ' ')"
done

# ---------- periodic ----------
section "periodic(8) scripts"
lp=$(periodic_get local_periodic 2>/dev/null); lp=${lp//'${_localbase}'//usr/local}      # as FreeBSD 15 writes its default
# local_periodic is a list of folders: every one of them is searched, and periodic runs their daily, weekly and monthly scripts
# as root. A folder beside the stock one that no package uses (it holds no packaged file) is taken out of the list again
# (the line that adds it is commented out; CRON_FIX); its scripts are judged below like the others.
xp=(); xo=()
for d in $lp; do [[ $d == /usr/local/etc/periodic ]] && continue; xp+=("$d"); { [[ -d $d ]] && pkg_files_under "$d"; } || hook_kept "$d" && xo+=("$d"); done
if (( ${#xp[@]} )); then
  report "periodic.conf local_periodic=\"$lp\" (stock: /usr/local/etc/periodic) - scripts there run as root"
  periodic_lp_off() { local f; for f in "${PERIODIC_FILES[@]:1}"; do [[ -f $f ]] && grep -Eq '^[[:space:]]*local_periodic=' "$f" && { edit_file_with "$f" sed -E 's/^([[:space:]]*local_periodic=.*)$/# disabled by cp scripts (a folder no package uses): \1/' "$f" || return 1; }; done
    [[ $(periodic_get local_periodic | sed 's|${_localbase}|/usr/local|') == /usr/local/etc/periodic ]]; }
  if (( ${#xo[@]} )); then report "local_periodic: ${xo[*]} holds files of a package or is named by the README - left in the list"
  elif [[ ${CRON_FIX,,} == no ]]; then :
  elif ! is_apply; then would "periodic.conf: local_periodic back to the stock /usr/local/etc/periodic (${xp[*]} is no package's)"
  elif forensics_gate "edit periodic.conf"; then fix "periodic.conf: local_periodic back to the stock /usr/local/etc/periodic (${xp[*]} is no package's)" periodic_lp_off; fi
fi
# shellcheck disable=SC2068
for f in /etc/periodic/*/* /usr/local/etc/periodic/*/* ${xp[@]/%//*/*}; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  case $f in
    /etc/periodic/*) etc_status "$f"
      case $ES in pkg|stock|old) bad="" ;; modified) bad="differs from the stock copy in $STOCK" ;; *) bad="is not a stock periodic script ($ES)" ;; esac ;;
    *) is_pkg_file "$f" && bad="" || bad="belongs to no package" ;;
  esac
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ -n $bad && ${CRON_FIX,,} != no ]]; then
      if ! is_apply; then would "delete periodic script $f ($bad; starts a listener) - asks first"
      elif forensics_gate "delete $f" && confirm "Delete periodic script $f ($bad; it starts a listener)?"; then fix "delete periodic script $f" remove_file "$f"; fi
    else report "periodic script $f starts a listener (lines above)"; fi
  elif [[ -n $bad ]] && p=$(while IFS= read -r l; do unowned_prog "$l" && break; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f")); then
    # The daily security run is root: a script from no package that starts a program from no package is a way back
    # in every night. Deleted (backup kept) under CRON_FIX.
    if [[ ${CRON_FIX,,} == no ]]; then report "periodic script $f $bad and runs $p (from no package)"
    elif ! is_apply; then would "delete periodic script $f ($bad; runs $p, from no package) - asks first"
    elif forensics_gate "delete $f" && confirm "Delete periodic script $f ($bad; it runs $p, from no package)?"; then fix "delete periodic script $f (runs $p)" remove_file "$f"; fi
  elif [[ -n $bad ]]; then
    report "periodic script $f $bad - read it: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -3 | tr '\n' ' ')"
  fi
done

# ---------- rc.d ----------
section "rc.d scripts from no package and not from base"
remove_rcd() { # script name rcvar
  service "$2" onestop >/dev/null 2>&1
  rc_set "$3" NO || return 1
  remove_file "$1"
}
n=0
for f in /usr/local/etc/rc.d/* /etc/rc.d/*; do
  [[ -f $f ]] || continue
  name=$(basename "$f")
  is_protected_path "$f" || is_protected_service "$name" && continue
  grep -qiE 'bluefire|cyberpatriot' "$f" 2>/dev/null && continue
  case $f in
    /usr/local/etc/rc.d/*) is_pkg_file "$f" && continue; why="belongs to no package" ;;
    /etc/rc.d/*) etc_status "$f"
      case $ES in pkg|stock|old) continue ;;
        modified) why="differs from the stock copy in $STOCK" ;;
        extra) why="is not part of base (no stock copy)" ;;
        newer) why="is newer than the base system" ;;
      esac ;;
  esac
  rv=$(awk -F= '/^[[:space:]]*rcvar=/{gsub(/["'\'' \t]/,"",$2); print $2; exit}' "$f"); rv=${rv:-${name}_enable}
  [[ $rv == *'$'* ]] && rv="${name}_enable"
  # A business service installed by hand under another file name: its own name= or its rcvar names a required service.
  sn=$(awk -F= '/^[[:space:]]*name=/{gsub(/["'\'' \t]/,"",$2); print $2; exit}' "$f")
  { [[ -n $sn && $sn != *'$'* ]] && is_protected_service "$sn"; } || is_protected_service "${rv%_enable}" && continue
  n=$((n+1))
  en=$(rc_get "$rv" 2>/dev/null)
  cmdl=$(grep -E '^[[:space:]]*(command|command_args|procname)=' "$f" | tr '\n' ' ')
  starts=0; { backdoor_lines "$f" >/dev/null || grep -Eq "$SUS_RE" <<<"$cmdl"; } && starts=1
  # The script it starts may hold the listener (command="/usr/local/libexec/x"). Its own rc.subr lines name no such file.
  bp=$(bad_progs "$(grep -Ev '^[[:space:]]*#' "$f")" | tr '\n' ' '); [[ -n $bp ]] && { starts=1; why+="; runs the backdoor script $bp"; }
  what="starts a listener"
  # A script of no package that starts, at boot, a program of no package either (command=/usr/local/libexec/x, or a line
  # that runs it): nothing installed it. The program itself stays for the forensics questions; it no longer starts.
  if (( ! starts )) && [[ $f == /usr/local/etc/rc.d/* ]]; then
    np=""
    while read -r p; do
      [[ -f $p && -x $p ]] || continue; is_protected_path "$p" && continue; is_pkg_file "$p" && continue; is_base_file "$p" && continue
      np+="$p "
    done < <(progs_in "$(grep -Ev '^[[:space:]]*#' "$f")")
    [[ -n $np ]] && { starts=1; what="starts ${np% }, a program of no package, at boot"; }
    # ... unless that program serves now on a port the config lets in: then it may be the business's own service.
    for p in $np; do
      for q in $(prog_ports "$p"); do
        fw_allowed "$q" && { starts=0; why+="; it starts $p, which listens on $q/tcp and FW_ALLOW lets that in"; break 2; }
      done
    done
  fi
  if (( starts )) && [[ ${RCD_FIX,,} != no ]]; then
    { backdoor_lines "$f"; grep -nE "$SUS_RE" "$f"; } | sort -u | show_lines
    if ! is_apply; then would "stop and remove rc.d script $f ($why; $rv=${en:-unset}; $what)"
    elif forensics_gate "remove rc.d script $f"; then fix "stop $name, $rv=NO, delete $f ($why; it $what)" remove_rcd "$f" "$name" "$rv"; fi
  else
    report "rc.d script $f $why ($rv=${en:-unset}) $cmdl- read it; if it is not needed: service $name onestop; sysrc $rv=NO; rm $f"
  fi
done
(( n )) || ok "every rc.d script belongs to a package or is stock base"
while IFS= read -r s; do
  is_protected_path "$s" && continue
  [[ -f $s ]] || report "an enabled rc.d script no longer exists: $s"
done < <(service -e 2>/dev/null)

# ---------- boot-time shell files ----------
section "/etc/rc.local, /etc/rc.shutdown.local, rc.conf (rc.conf is a shell script: commands in it run at boot)"
drop_if_empty() { # file: without its backdoor lines; deleted when nothing else is in it
  local t rc; t=$(mktemp) || return 1; strip_backdoor_stream "$1" >"$t" || { rm -f "$t"; return 1; }; has_active_lines "$t"; rc=$?; rm -f "$t"
  if (( rc )); then remove_file "$1"; else rewrite_stripped "$1"; fi
}
for f in /etc/rc.local /etc/rc.shutdown.local; do
  [[ -f $f ]] || continue
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ ${RCLOCAL_FIX,,} == no ]]; then report "$f starts a listener (lines above) - RCLOCAL_FIX=no"
    elif ! is_apply; then would "remove the listener line(s) above from $f (and the file, if nothing else is left; stock FreeBSD has none)"
    elif forensics_gate "edit $f"; then fix "remove listener line(s) from $f (file deleted if nothing else is left)" drop_if_empty "$f"; left_report "$f"; fi
  fi
  [[ -f $f ]] && while IFS= read -r l; do report "$f runs: $l"; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f" | grep -Ev "$BACKDOOR_RE")
done
rc_owner() { # NAME of a setting (cron_program -> cron): prints its rc.d script when that is the system's or a package's
  local n rc; for n in "$1" "${1//_/-}"; do rc=$(svc_script "$n") && { is_pkg_file "$rc" || base_stock "$rc"; } && { echo "$rc"; return 0; }; done; return 1
}
rc_subst_fix() { local t; t=$(mktemp) || return 1; line_replace_stream "$@" >"$t" && sh -n "$t" && backup_file "$1" && put_back "$t" "$1" || { rm -f "$t"; return 1; }; }
while IFS= read -r f; do
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ ${RCLOCAL_FIX,,} == no ]]; then report "$f starts a listener (lines above)"
    elif ! is_apply; then would "remove the listener line(s) above from $f"
    elif forensics_gate "edit $f"; then fix "remove listener line(s) from $f (settings on the same line stay)" rewrite_stripped "$f"; left_report "$f"; fi
  fi
  # Anything other than var=value lines is a command that runs every time rc.conf is read (every rc script at boot
  # sources it). One that starts a program no package installed is commented out (RCLOCAL_FIX=no only reports).
  rc_bad=()
  while IFS= read -r l; do
    report "$f has a line that is not an assignment: $l"
    unowned_prog "$l" >/dev/null && rc_bad+=("$l")
  done < <(grep -Ev "^[[:space:]]*(#|$)|$RC_PLAIN_RE|$RC_SUBST_RE" "$f" | grep -Ev "$BACKDOOR_RE")
  # NAME_program (and _command, _prepend) is started in the place of the service's own program.
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || continue
    k=$(sed -E 's/^[[:space:]]*([A-Za-z0-9_]+)=.*/\1/' <<<"$l"); svc=${k%_*}
    report "$f: $k makes $svc start $p (from no package): $l"
    [[ $k == *_flags ]] || ! rc_owner "$svc" >/dev/null || is_protected_service "$svc" || is_protected_service "${svc//_/-}" || rc_bad+=("$l")
  done < <(grep -E '^[[:space:]]*[A-Za-z0-9_]+_(program|command|prepend|flags)=' "$f" | grep -Ev "$BACKDOOR_RE")
  # rc.subr's hooks (start_postcmd, stop_precmd, start_cmd ...) run a command around the service's own: set in
  # rc.conf.d/NAME they belong to that service, in rc.conf to every script that reads it. One that runs a program
  # from no package is commented out like the lines above.
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || continue
    k=$(sed -E 's/^[[:space:]]*([A-Za-z0-9_]+)=.*/\1/' <<<"$l")
    case $f in */rc.conf.d/*/*) svc=$(basename "$(dirname "$f")") ;; */rc.conf.d/*) svc=$(basename "$f") ;; *) svc="every service" ;; esac
    report "$f: $k makes $svc run $p (from no package) around its start or stop: $l"
    rc_bad+=("$l")
  done < <(grep -E '^[[:space:]]*(start|stop|restart|reload|status|poll|rcvar|extra)_(pre|post)?cmd=' "$f" | grep -Ev "$BACKDOOR_RE")
  if (( ${#rc_bad[@]} )) && [[ ${RCLOCAL_FIX,,} != no ]]; then
    if ! is_apply; then would "comment out ${#rc_bad[@]} line(s) in $f that start a program from no package"
    elif forensics_gate "edit $f"; then fix "comment out ${#rc_bad[@]} line(s) in $f that start a program from no package" off_write sh "$f" "${rc_bad[@]}"; left_report "$f"; fi
  fi
  # A value with $(...) or backticks runs that command too. The setting may be needed, so its value is kept when it can be
  # read from the line itself; the line goes when nothing reads the setting; else it is reported.
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || { report "$f runs a command for this setting: $l"; continue; }
    report "$f runs $p (from no package) for this setting: $l"
    [[ ${RCLOCAL_FIX,,} == no ]] && continue
    k=$(sed -E 's/^[[:space:]]*([A-Za-z0-9_]+)=.*/\1/' <<<"$l")
    if v=$(rc_subst_value "$l"); then
      if ! is_apply; then would "$f: $k=\"$v\" without running $p"
      elif forensics_gate "edit $f"; then fix "$f: $k=\"$v\" without running $p" rc_subst_fix "$f" "$l" "$k=\"$v\""; fi
    elif rc_known "$k"; then info "write the value itself instead of the command, by hand"
    elif ! is_apply; then would "comment out in $f: $l"
    elif forensics_gate "edit $f"; then fix "$f: comment out '$l'" off_write sh "$f" "$l"; fi
  done < <(grep -E "$RC_SUBST_RE" "$f" | grep -Ev "^[[:space:]]*#|$BACKDOOR_RE")
done < <(rc_confs)
if [[ -f /etc/inetd.conf ]]; then
  while IFS= read -r l; do report "/etc/inetd.conf service: $l (50-services.sh turns inetd off unless required)"; done < <(grep -Ev '^[[:space:]]*(#|$)' /etc/inetd.conf)
fi

# ---------- shell start-up files ----------
section "Shell start-up files (profile, shrc, cshrc, login, bashrc, xinitrc; skel included)"
for f in "${SHELL_RC[@]}"; do
  is_protected_path "$f" && continue
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ ${SHELL_RC_FIX,,} == no ]]; then report "$f starts a listener or reverse shell (lines above) - SHELL_RC_FIX=no"
    elif ! is_apply; then would "remove the listener/reverse-shell line(s) above from $f"
    elif forensics_gate "edit $f"; then fix "remove listener/reverse-shell line(s) from $f" rewrite_stripped "$f"; left_report "$f"; fi
  fi
  # A line that runs an executable from no package kept in a system folder (not under /etc or /home) starts it in every
  # login shell, as root for root's files (MITRE ATT&CK T1546.004); a user's own file counts too, as on Linux. A program
  # inside a home folder is the user's own and stays (reported only from a system-wide file).
  ls=() ps=""; sys=0
  [[ $f == /etc/* || $f == /usr/local/etc/* || $f == /usr/share/skel/* || $f == /root/* ]] && sys=1
  while IFS= read -r l; do
    [[ $l == */* ]] || continue
    p=$(bad_progs "$l" | head -1); [[ -z $p ]] && p=$(rc_unowned_exec "$l")
    if [[ -n $p ]]; then ls+=("$l"); [[ " $ps" == *" $p "* ]] || ps+="$p "
    elif (( sys )) && p=$(unowned_prog "$l") && [[ $p == /home/* || $p == /usr/home/* ]]; then report "$f runs $p, a program in a user's home folder, in every shell: $l"
    elif (( sys )) && p=$(unowned_prog "$l" source); then report "$f reads or runs $p (from no package) in every shell: $l"; fi
    p=$(bad_progs "$l" maybe | tr '\n' ' '); [[ -n $p ]] && report "$f starts $p, which listens on the network, or runs a downloaded or decoded script - read it: $l"
  done < <(grep -Ev '^[[:space:]]*(#|$)' "$f")
  if (( ${#ls[@]} )); then
    why="${#ls[@]} line(s) that run $ps(from no package): $(printf '%s | ' "${ls[@]}")"
    if [[ ${SHELL_RC_FIX,,} == no ]]; then report "$f has $why"
    elif ! is_apply; then would "comment out in $f $why"
    elif forensics_gate "edit $f"; then fix "$f: comment out $why" off_write sh "$f" "${ls[@]}"; left_report "$f"; fi
  fi
  while IFS= read -r l; do report "$f: suspicious: $l"; done < <(grep -nE "$SUS_RE" "$f" | grep -Ev '^[0-9]+:[[:space:]]*#' | grep -Ev "$BACKDOOR_RE")
  # A function or alias in the place of sudo, su, doas or passwd can keep the password typed into it.
  for st in func_stream alias_hijack_stream; do
    [[ $st == func_stream && $f == *csh* ]] && continue
    [[ $st == func_stream ]] && o=$(func_stream "$f" open | head -2 | tr '\n' ' ') && [[ -n $o ]] && report "$f has a function named like sudo, su, doas or passwd whose end cannot be found - read it: line $o"
    l=$("$st" "$f" | diff - "$f" | sed -n 's/^> //p' | head -2 | tr '\n' ' '); [[ -n $l ]] || continue
    if [[ ${SHELL_RC_FIX,,} == no ]]; then report "$f replaces sudo, su, doas or passwd: $l"
    elif ! is_apply; then would "comment out in $f: $l"
    elif forensics_gate "edit $f"; then fix "$f: comment out what stands in for sudo, su, doas or passwd ($l)" rewrite_with "$st" "$f"; fi
  done
  while IFS= read -r l; do report "$f: alias replaces a core command: $l"; done < <(
    grep -nE '^[[:space:]]*alias[[:space:]]+(sudo|doas|su|ssh|passwd|cd|cat|ps|sockstat|netstat|who|w|id|pkg|service|sysrc|pw|vi|ee|rm|find|ls|kill|top)([[:space:]]*=|[[:space:]])' "$f")
  while IFS= read -r l; do report "$f: PATH starts somewhere unusual: $l"; done < <(
    grep -nE '^[[:space:]]*((export[[:space:]]+|setenv[[:space:]]+)?PATH[=[:space:]]+|set[[:space:]]+path[[:space:]]*=[[:space:]]*)["'\''([:space:]]*(/tmp|/var/tmp|/dev/shm|\.[:/ ]|/home/)' "$f")
  while IFS= read -r l; do report "$f: hook that runs code at every prompt/exit: $l"; done < <(
    grep -nE '^[[:space:]]*(PROMPT_COMMAND=|trap[[:space:]].*(DEBUG|EXIT|0)|alias[[:space:]]+(precmd|postcmd|cwdcmd))' "$f")
done
etc_status /etc/profile; [[ $ES == modified || $ES == newer ]] && info "/etc/profile differs from stock ($ES); compare: diff $STOCK/etc/profile /etc/profile"

# ---------- keys, preloads, hosts, temp ----------
section "Programs from no package run by cron.d files, dhclient hooks, devd rules, sleep/wake scripts, skeleton files, mail aliases and mailer.conf (HOOK_FIX)"
# A root cron.d line every ten minutes, or a mail alias "|/path" (sendmail runs the program for every message to
# that address), keeps an attacker's program running after its account is gone. Lines that run a program installed
# by no package are commented out (README-protected paths are kept). Option HOOK_FIX.
hook_kind() { # file: how off_write has to treat it (files a shell reads, crontabs, the rest)
  case $1 in /etc/dhclient-*|/etc/rc.resume|/etc/rc.suspend|/usr/share/skel/*|/etc/*.local|/etc/start_if.*|/etc/stop_if.*) echo sh ;;
    /etc/crontab|*/cron.d/*|*newsyslog*|:include:*) echo line ;; *) echo plain ;; esac
}
alias_off() { local f=$1 t; t=$(mktemp) || return 1; alias_off_stream "$@" >"$t" && backup_file "$f" && put_back "$t" "$f" || { rm -f "$t"; return 1; }; }
mailer_off() { local f=$1 t; t=$(mktemp) || return 1; mailer_off_stream "$@" >"$t" || { rm -f "$t"; return 1; }; has_active_lines "$t" || { rm -f "$t"; remove_file "$f"; return; }; backup_file "$f"; put_back "$t" "$f"; }
nhk=0
# dhclient-enter/exit-hooks run as root every time an address is leased (stock FreeBSD has none).
# rc.resume/rc.suspend run as root on every sleep and wake; the skeleton dot files are copied into every new account.
# devd rules run their action as root on every matching device or network event (a link coming up, a USB stick).
# periodic(8) runs daily.local, weekly.local and monthly.local; netif reads start_if.IF and stop_if.IF as shell commands.
for f in /etc/cron.d/* /usr/local/etc/cron.d/* /etc/crontab /etc/dhclient-enter-hooks /etc/dhclient-exit-hooks /etc/rc.resume /etc/rc.suspend /usr/share/skel/dot.* \
         /etc/daily.local /etc/weekly.local /etc/monthly.local /etc/start_if.* /etc/stop_if.* /etc/devd.conf /etc/devd/*.conf /usr/local/etc/devd/*.conf; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  ls=() ps=""
  while IFS= read -r l; do
    p=$(unowned_prog "$l" source) || continue
    nhk=$((nhk+1)); ls+=("$l"); [[ " $ps" == *" $p "* ]] || ps+="$p "
  done < <(grep -Ev '^[[:space:]]*(#|$|[A-Za-z_]+=("[^"]*"|'\''[^'\'']*'\''|[^[:space:];&|]*)[[:space:]]*$)' "$f")
  (( ${#ls[@]} )) || continue
  why="${#ls[@]} line(s) that run $ps(from no package): $(printf '%s | ' "${ls[@]}")"
  if [[ ${HOOK_FIX,,} == no ]]; then report "$f has $why"
  elif ! is_apply; then would "comment out in $f $why"
  elif forensics_gate "edit $f"; then fix "$f: comment out $why" off_write "$(hook_kind "$f")" "$f" "${ls[@]}"; left_report "$f"; fi
  [[ ${HOOK_FIX,,} == no ]] || chain_remove "$f" $ps
done
for f in /etc/mail/aliases /etc/aliases; do
  [[ -f $f && ! -L $f ]] || continue
  done_al=0
  while :; do   # one alias at a time: an edit moves the lines below it
    again=0
    while IFS=$'\t' read -r a b l; do
      mapfile -t ps < <(while read -r p; do foreign "$p" && echo "$p"; done < <(while IFS= read -r r; do progs_run "$r"; done < <(alias_pipes "$l") | sort -u))
      if (( ${#ps[@]} == 0 )); then (( done_al )) || report "$f pipes mail into a program: $l"; continue; fi
      (( done_al )) || nhk=$((nhk+1))
      if [[ ${HOOK_FIX,,} == no ]]; then report "$f pipes mail into ${ps[*]} (from no package): $l"
      elif ! is_apply; then would "take ${ps[*]} (from no package) out of this alias in $f: $l"
      elif forensics_gate "edit $f"; then
        fix "$f: take ${ps[*]} (from no package) out of '$l'" alias_off "$f" "$a" "$b" "${ps[@]}" && { again=1; done_al=1; break; }
      fi
    done < <(alias_records "$f")
    (( again )) || break
  done
  # ":include:/path" reads more recipients from that file
  while IFS= read -r inc; do
    [[ -f $inc ]] || continue
    ls=(); while IFS= read -r l; do unowned_prog "$l" >/dev/null && ls+=("$l"); done < <(grep -E '^[^#]*[|]' "$inc")
    (( ${#ls[@]} )) || continue
    nhk=$((nhk+1))
    if [[ ${HOOK_FIX,,} == no ]]; then report "$inc (read by $f) pipes mail into a program from no package: ${ls[*]}"
    elif ! is_apply; then would "comment out in $inc (read by $f): ${ls[*]}"
    elif forensics_gate "edit $inc"; then fix "$inc (read by $f): comment out ${ls[*]}" off_write line "$inc" "${ls[@]}"; fi
  done < <(grep -Ev '^[[:space:]]*#' "$f" | grep -oE ':include:/[^",[:space:]]+' | cut -d: -f3- | sort -u)
  (( done_al )) && fix "rebuild the aliases database (newaliases)" newaliases
done
# mailer.conf maps sendmail/mailq/newaliases to a mail program: one from no package gets every message sent from
# this machine. mailwrapper reads /usr/local/etc/mail/mailer.conf and only without it the one in /etc/mail. The line is
# commented out and the name goes back to this machine's own mail program.
for f in /usr/local/etc/mail/mailer.conf /etc/mail/mailer.conf; do
  [[ -f $f ]] || continue
  ls=()
  while IFS= read -r l; do
    p=$(awk '{print $2}' <<<"$l"); [[ $p == /* && -e $p ]] && foreign "$p" || continue
    case $p in /usr/libexec/dma|/usr/libexec/sendmail/sendmail|/usr/sbin/mailwrapper|/usr/bin/true) continue ;; esac   # stock, even without pkgbase
    nhk=$((nhk+1)); ls+=("$l"); report "$f hands mail to $p (from no package): $l"
  done < <(grep -Ev '^[[:space:]]*(#|$)' "$f")
  (( ${#ls[@]} )) && [[ ${HOOK_FIX,,} != no ]] || continue
  if ! is_apply; then would "comment out ${#ls[@]} line(s) in $f and use the system's own mail program"
  elif forensics_gate "edit $f"; then fix "$f: ${#ls[@]} line(s) commented out, the system's own mail program instead" mailer_off "$f" "${ls[@]}"; fi
done
# keep_why FILE: why a file a step below would move away stays (the README names it, or a file that stays still runs it);
# nothing when it may go
keep_why() {
  local u
  if hook_kept "$1" || is_protected_path "$1"; then echo "the README names it"; return; fi
  u=$(_chain_users "$1" ""); [[ -n $u ]] && echo "$u name(s) it too - read it"
}
# pkg runs the Lua or shell of every trigger file (pkg-triggers(5)) as root after each install, upgrade or removal that touches
# the folders it names. A trigger file from no package is moved away (copy in the backup folder). HOOK_FIX.
for f in /usr/local/share/pkg/triggers/* /usr/share/pkg/triggers/*; do
  # one HOOK_KEEP names is still said below ("stays: ..."), though foreign no longer counts it
  [[ -f $f ]] && { foreign "$f" || { hook_kept "$f" && ! pkg_listed "$f"; }; } || continue
  nhk=$((nhk+1)); report "pkg trigger $f belongs to no package: pkg runs it as root after installs"
  [[ ${HOOK_FIX,,} == no ]] && continue
  k=$(keep_why "$f"); [[ -n $k ]] && { report "pkg trigger $f stays: $k"; continue; }
  if ! is_apply; then would "remove the pkg trigger $f (from no package)"
  elif forensics_gate "remove $f"; then fix "remove the pkg trigger $f (from no package; copy in the backup folder)" remove_file "$f"; fi
done
# sshd runs sshrc with /bin/sh at every SSH sign-in of every account (sshd(8), SSHRC); stock FreeBSD has none. One that is
# no system file and from no package is moved away (copy in the backup folder). HOOK_FIX.
for f in /etc/ssh/sshrc /usr/local/etc/ssh/sshrc; do
  # one HOOK_KEEP names is still said below ("stays: ..."), though foreign no longer counts it
  [[ -f $f ]] && { foreign "$f" || { hook_kept "$f" && ! pkg_listed "$f"; }; } || continue
  nhk=$((nhk+1)); report "$f (from no package) runs at every SSH sign-in: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -2 | tr '\n' ' ')"
  [[ ${HOOK_FIX,,} == no ]] && continue
  k=$(keep_why "$f"); [[ -n $k ]] && { report "$f stays: $k"; continue; }
  if ! is_apply; then would "remove $f (runs at every SSH sign-in; from no package)"
  elif forensics_gate "remove $f"; then fix "remove $f (runs at every SSH sign-in; copy in the backup folder)" remove_file "$f"; fi
done
# init starts the command of every /etc/ttys line that is on (as root, again whenever it ends). A line whose command is a
# program from no package is commented out; init reads the file again on kill -HUP 1 or at the next boot. HOOK_FIX.
if [[ -f /etc/ttys ]]; then
  ls=() ps=""
  while IFS= read -r l; do
    c=$(awk '{ s = $0; sub(/^[ \t]*[^ \t]+[ \t]+/, "", s); if (s ~ /^"/) { sub(/^"/, "", s); sub(/".*$/, "", s) } else sub(/[ \t].*$/, "", s); print s }' <<<"$l")
    [[ $c == none || -z $c ]] && continue
    p=$(unowned_prog "$c") || continue
    ls+=("$l"); ps+="$p "
  done < <(grep -Ev '^[[:space:]]*(#|$)' /etc/ttys | awk '{ for (i = 3; i <= NF; i++) if ($i ~ /^#/) break; else if ($i ~ /^on(ifconsole|ifexists)?$/) { print; next } }')
  if (( ${#ls[@]} )); then
    nhk=$((nhk+1)); report "/etc/ttys: init starts $ps(from no package) as root: $(printf '%s | ' "${ls[@]}")"
    if [[ ${HOOK_FIX,,} == no ]]; then :
    elif ! is_apply; then would "comment out ${#ls[@]} line(s) of /etc/ttys that start $ps(from no package)"
    elif forensics_gate "edit /etc/ttys"; then fix "/etc/ttys: comment out ${#ls[@]} line(s) that start $ps(init reads it again on kill -HUP 1)" off_write plain /etc/ttys "${ls[@]}"; fi
    [[ ${HOOK_FIX,,} == no ]] || chain_remove /etc/ttys $ps
  fi
fi
# resolvconf(8) reads /etc/resolvconf.conf as shell and runs its *_restart commands (libc_restart, unbound_restart and
# the like) as root every time the name servers change: a new lease, a link coming up. One that runs a program from
# no package is commented out like the hooks above.
for f in /etc/resolvconf.conf /usr/local/etc/resolvconf.conf; do
  [[ -f $f ]] && ! is_protected_path "$f" || continue
  ls=() ps=""
  while IFS= read -r l; do
    v=${l#*=}; v=${v#[\"\']}; v=${v%[\"\']*}
    p=$(unowned_prog "$v" source) || continue
    nhk=$((nhk+1)); ls+=("$l"); [[ " $ps" == *" $p "* ]] || ps+="$p "
  done < <(grep -E '^[[:space:]]*[A-Za-z0-9_]+_restart[[:space:]]*=' "$f")
  (( ${#ls[@]} )) || continue
  why="${#ls[@]} restart command(s) that run $ps(from no package) whenever the name servers change: $(printf '%s | ' "${ls[@]}")"
  if [[ ${HOOK_FIX,,} == no ]]; then report "$f has $why"
  elif ! is_apply; then would "comment out in $f $why"
  else fix "$f: comment out $why" off_write line "$f" "${ls[@]}"; fi
done
(( nhk )) || ok "no cron.d line, start-up or sleep/wake script, skeleton file, mail alias or mailer.conf entry runs a program from no package"

section "Hidden programs in the system's program folders"
# A file with a hidden name (.name) in a folder of system programs is no part of FreeBSD or of a package: a copy kept there
# to put a replaced program back, or a program hidden among the real ones. One that is executable or a copy of a program
# beside it is moved away (copy in the backup folder; HOOK_FIX), its twin named.
nhid=0
while IFS= read -r -d '' f; do
  foreign "$f" || { hook_kept "$f" && ! pkg_listed "$f"; } || continue   # a kept one is said below
  twin=""; for g in "${f%/*}"/*; do [[ -f $g && ! -L $g ]] && cmp -s "$f" "$g" && { twin=$g; break; }; done
  [[ -x $f || -n $twin ]] || continue
  nhid=$((nhid+1)); report "$f: a hidden program from no package in a system folder${twin:+ (the same file as $twin - compare that one with the package: pkg check -s)}"
  [[ ${HOOK_FIX,,} == no ]] && continue
  k=$(keep_why "$f"); [[ -n $k ]] && { report "$f stays: $k"; continue; }
  if ! is_apply; then would "move the hidden program $f away (from no package)"
  elif forensics_gate "remove $f"; then fix "move the hidden program $f away (copy in the backup folder)" remove_file "$f"; fi
done < <(find /bin /sbin /usr/bin /usr/sbin /usr/libexec /lib /usr/lib /libexec /usr/local/bin /usr/local/sbin /usr/local/libexec -maxdepth 1 -name '.?*' -type f -print0 2>/dev/null)
(( nhid )) || ok "no hidden program in the system's program folders"

section "Single-user mode asks for the root password (/etc/ttys console insecure)"
# "console ... secure" lets anyone at the console boot to single-user mode as root without a password; so does a ttys
# without a console line (init asks for the password only when it finds the line and it is not secure).
if [[ ! -f /etc/ttys ]]; then report "/etc/ttys is missing - single-user mode asks for no password"
elif cs=$(console_state /etc/ttys); [[ $cs == insecure ]]; then ok "/etc/ttys: console is insecure (single-user mode asks for the root password)"
elif [[ ${CONSOLE_FIX,,} == no ]]; then report "/etc/ttys: console is $cs (single-user mode without a password)"
else
  ttys_insecure() { edit_file_with /etc/ttys console_insecure_stream /etc/ttys && [[ $(console_state /etc/ttys) == insecure ]]; }
  fix "/etc/ttys: console insecure (it was $cs; single-user mode asks for the root password)" ttys_insecure
fi

section "Base programs that differ from their package (trojans; pkgbase)"
# On a pkgbase system every base program has a recorded checksum: pkg check -s finds a replaced sockstat/ps/w,
# and only that file comes back from the fetched package (checked against pkg's checksum, flags kept); pkg install -f is the fallback, never for FreeBSD-clibs or FreeBSD-runtime. Option TROJAN_FIX.
if pkg info -q -x '^FreeBSD-runtime' 2>/dev/null || pkg info -e FreeBSD-runtime 2>/dev/null; then
  declare -A TROJ=()
  pkg_sums_load   # made once per boot and package database (lib/pkgsums.sh), shared with full-audit.sh
  while IFS= read -r l; do
    [[ $l =~ ^([^:]+):[[:space:]]*checksum[[:space:]]+mismatch[[:space:]]+for[[:space:]]+(/.*)$ ]] || continue
    b=${BASH_REMATCH[2]}; pk=$(pkg_strip_version <<<"${BASH_REMATCH[1]}")
    case $b in /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/lib/*|/usr/lib/*) TROJ[$b]=$pk ;; esac
  done < <(pkg_sums_of -x '^FreeBSD-')
  if (( ${#TROJ[@]} == 0 )); then ok "every base program matches its package checksum"
  else
    for b in "${!TROJ[@]}"; do report "$b differs from its package ${TROJ[$b]} (replaced program?)"; done
    if [[ ${TROJAN_FIX,,} == no ]]; then :
    elif ! is_apply; then would "reinstall $(printf '%s\n' "${TROJ[@]}" | sort -u | tr '\n' ' ')(pkg install -f)"
    else
      # Only the replaced files come back, each taken out of the package: pkg install -f of a base package takes
      # FreeBSD-clibs and FreeBSD-runtime along and replaces libc under every running program (the guest agent and the
      # scoring program among them). The whole package only when that does not work, and never with libc in it.
      for pk in $(printf '%s\n' "${TROJ[@]}" | sort -u); do
        forensics_gate "reinstall $pk" || continue
        for b in "${!TROJ[@]}"; do [[ ${TROJ[$b]} == "$pk" ]] && { chflags noschg,nouchg "$b" 2>/dev/null; backup_file "$b"; }; done
        snap=$(mktemp); svc_snap "$snap"; left=0
        for b in "${!TROJ[@]}"; do
          [[ ${TROJ[$b]} == "$pk" ]] || continue
          REPLY=""
          if pkg_file_restore "$pk" "$b" >>"$CP_LOG" 2>&1; then pkg_sums_drop "$b"; changed "$b: the package's own copy put back from $pk alone (checked against pkg's checksum; the replaced one is in the backup folder)"
          else info "$b: ${REPLY:-could not be taken out of the package} - $pk is reinstalled instead"; left=1; fi
        done
        if (( left )); then
          REPLY=""
          if pkg_reinstall_safe "$pk" >>"$CP_LOG" 2>&1; then pkg_sums_forget; changed "reinstall $pk (pkg install -f; restores the real programs, the replaced ones are in the backup folder)"
          elif [[ -n $REPLY ]]; then end_warn "$pk is not reinstalled: $REPLY - put the replaced program back by hand from the package"
          else err "FAILED: reinstall $pk (details in $CP_LOG)"; fi
        fi
        svc_back "$snap" "$pk was put back"; rm -f "$snap"
      done
    fi
  fi
else
  info "not a pkgbase system: run freebsd-update IDS to compare base programs with their release checksums"
fi

# hosts.equiv and .rhosts let the machines and users they name log in without a password; .netrc keeps passwords in the
# clear; .forward can start a program for every mail. Options RTRUST_FIX, HOOK_FIX.
section "Trust files: hosts.equiv, .rhosts, .shosts, .netrc, .forward"
ntr=0
for f in /etc/hosts.equiv /etc/ssh/shosts.equiv /root/.rhosts /root/.shosts /home/*/.rhosts /home/*/.shosts; do
  [[ -f $f ]] && has_active_lines "$f" || continue
  ntr=$((ntr+1)); report "$f lets these log in without a password: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -3 | tr '\n' ';')"
  [[ ${RTRUST_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (log-in without a password; copy in the backup folder)" remove_file "$f"; fi
done
for f in /root/.netrc /home/*/.netrc; do
  [[ -f $f && ! -L $f ]] || continue          # chmod as root would follow a link
  ntr=$((ntr+1)); m=$(file_mode "$f")
  if (( 8#$m & 8#077 )) && [[ ${RTRUST_FIX,,} != no ]]; then fix "chmod go-rwx $f (was $m: it holds passwords in the clear)" chmod go-rwx "$f"; fi
  report "$f holds log-ins in the clear for: $(grep -oE 'machine[[:space:]]+[^[:space:]]+' "$f" | awk '{print $2}' | tr '\n' ' ')- remove it unless its owner needs it"
done
for f in /root/.forward /home/*/.forward; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do
    ntr=$((ntr+1)); p=$(unowned_prog "$l") || { report "$f pipes mail into a program: $l"; continue; }
    report "$f starts $p (from no package) for every mail: $l"
    [[ ${HOOK_FIX,,} == no ]] && continue
    if ! is_apply; then would "remove $f"; elif forensics_gate "remove $f"; then fix "remove $f (it starts $p; copy in the backup folder)" remove_file "$f"; break; fi
  done < <(grep -E '^[^#]*\|' "$f")
done
(( ntr )) || ok "no trust file, stored log-in or mail program found"

section "Other persistence spots (report only)"
declare -A KH=() KD=()                   # real home folder -> its accounts, and the folder as /etc/passwd writes it
home_add() { local r; [[ $1 == /* && -d $1 ]] || return 0; r=$(realpath "$1" 2>/dev/null || echo "$1"); [[ -n $3 && -n ${KH[$r]:-} ]] && return 0; KH[$r]+="$2 "; [[ -n ${KD[$r]:-} ]] || KD[$r]=${1%/}; }
while IFS=: read -r u _ _ _ _ h _; do [[ $u == '#'* ]] || home_add "$h" "$u" ""; done </etc/passwd
for h in /root /home/* /usr/home/*; do home_add "$h" "${h##*/}" extra; done      # and folders no account has any more
key_remove() { [[ -L $1 ]] && backup_file "$(realpath "$1")"; remove_file "$1"; }   # a link goes, what it points to stays
while IFS= read -r r; do for k in "${KD[$r]}/.ssh/authorized_keys" "${KD[$r]}/.ssh/authorized_keys2"; do
  [[ -f $k && -s $k ]] || continue
  read -ra ku <<<"${KH[$r]}"; lnk=""; [[ -L $k ]] && lnk=$(realpath "$k")
  # a linked .ssh folder may be another account's own: its file is judged there
  if [[ -L ${k%/*} ]] && sd=$(realpath "${k%/*}") && [[ $sd != "$r/.ssh" && -n ${KH[${sd%/.ssh}]:-} ]]; then
    report "${k%/*} is a link to $sd, so the keys of ${KH[${sd%/.ssh}]}let in ${ku[*]} too - take the link out if the README does not want that"; continue; fi
  nk=$(grep -cEv '^[[:space:]]*(#|$)' "$k")
  report "SSH keys allowed in $k${lnk:+ (a link to $lnk)}, account ${ku[*]}: $nk key(s): $(awk '!/^[[:space:]]*(#|$)/{print $NF}' "$k" | tr '\n' ' ')- does the README mention them?"
  (( nk )) || continue
  # SSH_KEYS_FIX (as on Linux): keys nobody in the README asked for are a way back in (a key in root's file was
  # scored). Users in SSH_KEYS_KEEP keep theirs; the file is moved to the backup folder, so a key can be put back.
  keep=0; for u in "${ku[@]}"; do in_list "$u" "${SSH_KEYS_KEEP[@]}" && keep=1; done
  if [[ ${SSH_KEYS_FIX:-yes} == [Nn][Oo] ]] || (( keep )); then continue; fi
  # A home elsewhere belongs to a service, which may write this file itself (a git server does).
  case $r in /root|/home/*|/usr/home/*) ;; *) [[ ${KD[$r]} == /home/* ]] || { info "$k is not removed: it is the home of a service account - take the key out by hand if the service did not put it there"; continue; } ;; esac
  if ! is_apply; then would "remove $k ($nk key(s); ${ku[*]} not in SSH_KEYS_KEEP)"
  elif forensics_gate "remove $k"; then fix "remove $k ($nk key(s) the README does not mention; copy in the backup folder)" key_remove "$k"; fi
done; done < <(printf '%s\n' "${!KH[@]}" | sort)
akf=$("$(ssh_prog)" -T 2>/dev/null | awk 'tolower($1)=="authorizedkeysfile"{$1=""; print}')      # the server in use: base, or the package's
[[ -n $akf && $akf != *".ssh/authorized_keys"* ]] && report "sshd AuthorizedKeysFile is unusual:$akf"
akc=$("$(ssh_prog)" -T 2>/dev/null | awk 'tolower($1)=="authorizedkeyscommand"{print $2}')
[[ -n $akc && $akc != none ]] && report "sshd AuthorizedKeysCommand runs $akc"
# ldconfig(8) reads every hints file in /usr/local/libdata/ldconfig (and ldconfig32) at boot: a folder listed in one
# from no package is searched for shared libraries before the system's own, so a planted library replaces a real one.
ldhint_remove() { remove_file "$1" && service ldconfig restart; }
for f in /usr/local/libdata/ldconfig/* /usr/local/libdata/ldconfig32/*; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  report "ldconfig hints file from no package: $f ($(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' '))"
  [[ ${PERSIST_FIX:-yes} == [Nn][Oo] ]] && continue
  if ! is_apply; then would "remove $f (ldconfig hints from no package)"
  elif forensics_gate "remove $f"; then fix "remove $f (ldconfig hints from no package; copy in the backup folder; ldconfig re-read)" ldhint_remove "$f"; fi
done
if [[ -f /etc/libmap.conf ]]; then
  while IFS= read -r l; do report "/etc/libmap.conf maps libraries: $l"; done < <(grep -Ev '^[[:space:]]*(#|$)|^[[:space:]]*includedir[[:space:]]+/usr/local/etc/libmap\.d' /etc/libmap.conf)
fi
# Python runs the "import" lines of every .pth file in a site-packages or dist-packages folder, and sitecustomize and
# usercustomize, at every interpreter start (root's included). One that no package installed (pkg, or pip's RECORD beside
# it) is moved away (copy in the backup folder); virtualenv's own start-up file of an environment stays. Options PY_HOOK_FIX,
# HOOK_FIX.
while IFS=$'\t' read -r f why; do
  report "Python start-up file from no package: $f: $why"
  [[ ${HOOK_FIX,,} == no || ${PY_HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"
  elif forensics_gate "remove $f"; then fix "remove Python start-up hook $f (from no package; copy in the backup folder)" remove_file "$f"; fi
done < <(py_start_hooks)
for f in /usr/local/etc/libmap.d/* /etc/libmap.d/*; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  is_protected_path "$f" && continue
  report "libmap file from no package: $f: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' ')"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove libmap file $f (from no package)"
  elif forensics_gate "remove $f"; then fix "remove libmap file $f (from no package; copy in the backup folder)" remove_file "$f"; fi
done
for f in /etc/newsyslog.conf /etc/newsyslog.conf.d/* /usr/local/etc/newsyslog.conf.d/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  # The log path, first on the line, is a file from no package too; the R flag runs a program after each rotation.
  # The file is the system's or the site's own log rotation, so only the lines that run such a program are commented out.
  ls=() ps=""
  while IFS= read -r l; do
    p=$(unowned_prog "$(awk '{ $1 = ""; print }' <<<"$l")") || continue
    ls+=("$l"); [[ " $ps" == *" $p "* ]] || ps+="$p "
  done < <(grep -Ev '^[[:space:]]*(#|$)' "$f")
  (( ${#ls[@]} )) || continue
  report "newsyslog runs $ps(from no package) after a log rotation: $f: $(printf '%s | ' "${ls[@]}")"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "comment out ${#ls[@]} line(s) of newsyslog file $f (they run $ps)"
  elif forensics_gate "edit $f"; then fix "newsyslog file $f: comment out ${#ls[@]} line(s) (they run $ps; copy in the backup folder)" off_write line "$f" "${ls[@]}"; fi
done
if [[ -f /etc/hosts.allow ]]; then
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || continue
    if [[ ${HOOK_FIX,,} == no ]]; then report "/etc/hosts.allow runs $p (from no package): $l"
    elif ! is_apply; then would "comment out in /etc/hosts.allow: $l"
    elif forensics_gate "edit /etc/hosts.allow"; then fix "/etc/hosts.allow: comment out '$l' ($p is from no package)" off_write plain /etc/hosts.allow "$l"; fi
  done < <(grep -E '^[^#]*(twist|spawn)' /etc/hosts.allow)
  # Stock FreeBSD hosts.allow starts with "ALL : ALL : allow" so the example rules below it stay inactive.
  # Commenting that line turns tcp-wrappers' default into deny. Leave it.
fi
# "+:ALL:ALL" makes every rule below it void. Without it those rules decide again: when one of them would turn away an
# account the README names, or one a program runs as now (su, which starts many services, asks the same file), the line
# stays and a person has to look.
login_all_off() { sed -E "s/$LOGIN_ALL_RE/# disabled by cp scripts: &/" /etc/login.access; }
if [[ -f /etc/login.access ]] && grep -Eq "$LOGIN_ALL_RE" /etc/login.access; then
  shut=$(login_access_refused <(login_all_off) $(printf '%s\n' root "$SELF_USER" "$INVOKER" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}" $(ps -axo user= 2>/dev/null) | sort -u) | tr '\n' ' ')
  if [[ -n $shut ]]; then report "/etc/login.access grants + : ALL : ALL, but without that line the rules below it would refuse ${shut}- change those rules first, then take the line out: $(grep -E '^[[:space:]]*-' /etc/login.access | head -3 | tr '\n' ';')"
  elif [[ ${HOOK_FIX,,} == no ]]; then report "/etc/login.access grants + : ALL : ALL"
  elif ! is_apply; then would "comment out + : ALL : ALL in /etc/login.access"
  elif forensics_gate "edit /etc/login.access"; then fix "/etc/login.access: comment out + : ALL : ALL" edit_file_with /etc/login.access login_all_off; fi
fi
# login.conf setenv= of any class: sh reads the file ENV names (bash: BASH_ENV) in every shell, the loader LD_PRELOAD in every
# program, for every account of the class - a sign-in hook. ENV/BASH_ENV pointing at a file of the account's own home (~/...)
# or a packaged file stay; a file from no package, a missing one and every loader variable go, then cap_mkdb. HOOK_FIX.
login_env_bad() { # FILE -> the setenv entries to take out, one a line
  local e n v
  while IFS= read -r e; do
    n=${e%%=*}; v=${e#*=}
    case $n in
      LD_PRELOAD|LD_LIBRARY_PATH|LD_32_PRELOAD|LD_32_LIBRARY_PATH) echo "$e" ;;
      ENV|BASH_ENV) [[ $v == "~"* || $v == '$HOME'* ]] && continue; [[ $v == /* ]] && [[ -f $v ]] && ! foreign "$v" && continue; echo "$e" ;;
    esac
  done < <(awk '/^[ \t]*#/ { next } { n = split($0, f, ":"); for (i = 1; i <= n; i++) { x = f[i]; gsub(/^[ \t\\]+|[ \t\\]+$/, "", x); if (x ~ /^setenv=/) print substr(x, 8) } }' "$1" |
    sed 's/\\,/\x01/g' | tr ',' '\n' | tr '\001' ',' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep . | sort -u)
}
login_env_stream() { # FILE ENTRY...: the file without those setenv entries (a setenv= left empty goes)
  local f=$1; shift
  BAD=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= n; i++) if (b[i] != "") B[b[i]] = 1 }
    /^[ \t]*#/ { print; next }
    { m = split($0, f, ":"); out = ""
      for (i = 1; i <= m; i++) { x = f[i]; t = x; sub(/^[ \t]+/, "", t)
        if (i > 1 && t ~ /^setenv=/) { k = split(substr(t, 8), e, ","); v = ""
          for (j = 1; j <= k; j++) { y = e[j]; gsub(/^[ \t]+|[ \t]+$/, "", y); if (!(y in B)) v = v (v == "" ? "" : ",") e[j] }
          if (v == "") { drop = 1; continue }
          x = substr(x, 1, length(x) - length(t)) "setenv=" v }
        out = out (i > 1 ? ":" : "") x }
      if (drop) { gsub(/::+/, ":", out); drop = 0; if (out ~ /^[ \t]*:?[ \t]*\\?[ \t]*$/) next }
      print out }' "$f"
}
login_env_fix() { edit_file_with /etc/login.conf login_env_stream /etc/login.conf "$@" && cap_mkdb /etc/login.conf; }
if [[ -f /etc/login.conf ]]; then
  mapfile -t lb < <(login_env_bad /etc/login.conf)
  if (( ${#lb[@]} )); then
    if [[ ${HOOK_FIX,,} == no ]]; then report "/etc/login.conf sets start-up or loader variables for whole classes: ${lb[*]}"
    elif ! is_apply; then would "/etc/login.conf: take ${lb[*]} out of setenv (a file every shell or program of the class reads), then cap_mkdb"
    elif forensics_gate "edit /etc/login.conf"; then fix "/etc/login.conf: take ${lb[*]} out of setenv, then cap_mkdb" login_env_fix "${lb[@]}"; fi
  fi
fi
for f in "${SHELL_RC[@]}"; do grep -nE '^[^#]*(LD_PRELOAD|LD_LIBRARY_PATH)' "$f" 2>/dev/null | while IFS= read -r l; do report "$f: $l"; done; done
while IFS= read -r l; do report "/etc/hosts redirects a well-known site: $l"; done < <(
  grep -Ev '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | grep -Ei 'freebsd\.org|mozilla|google|microsoft|github|uscyberpatriot|pkg\.')
while IFS= read -r -d '' f; do report "executable file in a temp directory: $f ($(stat -f '%Sp %Su' "$f"))"; done < <(
  find /tmp /var/tmp -xdev -type f \( -perm -100 -o -perm -010 -o -perm -001 \) -print0 2>/dev/null)
for f in /usr/local/etc/xdg/autostart/* /home/*/.config/autostart/*; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  case $f in /usr/local/etc/xdg/autostart/*) is_pkg_file "$f" && continue ;; esac
  report "autostart entry $f: $(grep -m1 '^Exec=' "$f" 2>/dev/null)"
done
for f in /usr/lib/pam_*.so* /usr/local/lib/pam_*.so*; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  case $f in /usr/lib/*) etc_status_m=$(file_mtime "$f"); (( ${etc_status_m:-0} > REF + 86400 )) || continue ;; esac
  report "PAM module from no package (or newer than base): $f"
done

# ---------- kernel modules ----------
section "Kernel modules (kldstat, loader.conf *_load, rc.conf kld_list)"
mapfile -t LOADED < <(kldstat 2>/dev/null | awk 'NR > 1 {n = $5; sub(/\.ko$/, "", n); print n}')
mapfile -t RCF < <(rc_confs); kl=""; (( ${#RCF[@]} )) && kl=$(kld_list_all "${RCF[@]}")
info "loaded: ${LOADED[*]:-?}"; info "kld_list: ${kl:-(empty)}"
kld_remove() { # module; fails when the module is still loaded afterwards (the boot settings are changed anyway)
  local m=$1 f unl=0
  if in_list "$m" "${LOADED[@]}"; then kldunload "$m" || { echo "kldunload $m failed (in use, or another module depends on it); it stays loaded until a reboot"; unl=1; }; fi
  yes_value "$(loader_get "${m}_load" 2>/dev/null)" && { loader_set "${m}_load" NO || return 1; }
  for f in "${RCF[@]}"; do   # every line that sets it: a later one often adds to the earlier value
    cmp -s <(kld_off_stream "$f" "$m") "$f" || edit_file_with "$f" kld_off_stream "$f" "$m" || return 1
  done
  return $unl
}
for m in "${KLD_REMOVE[@]}"; do
  why=()
  in_list "$m" "${LOADED[@]}" && why+=("loaded")
  yes_value "$(loader_get "${m}_load" 2>/dev/null)" && why+=("${m}_load=YES in loader.conf")
  [[ " $kl " =~ [[:space:]/]$m(\.ko)?[[:space:]] ]] && why+=("in kld_list")
  (( ${#why[@]} )) || continue
  if use=$(kld_tunnel_in_use "$m") && [[ -n $use ]]; then report "kernel module $m: ${why[*]} - kept: $use"; continue; fi
  if [[ ${KLD_FIX,,} == no ]]; then report "kernel module $m: ${why[*]} (KLD_FIX=no)"; continue; fi
  fix "kernel module $m: ${why[*]} - unload it and stop loading it at boot" kld_remove "$m"
done
# mac_do(4) rules (security.mac.do.rules, "uid=8>uid=0") let an account take root's rights with mdo(1): a second way to
# root beside sudo, and set again from /etc/sysctl.kld.d/mac_do.conf whenever the module loads. Commented out with
# mac_do in KLD_REMOVE.
mdo_off_stream() { sed -E 's/^([[:space:]]*security\.mac\.do\.rules[[:space:]]*=.*)$/# disabled by cp scripts (mac_do rule): \1/' "$1"; }
if in_list mac_do "${KLD_REMOVE[@]}"; then
  for f in /etc/sysctl.kld.d/*.conf /etc/sysctl.conf /etc/sysctl.conf.local; do
    [[ -f $f ]] || continue
    l=$(grep -E '^[[:space:]]*security\.mac\.do\.rules[[:space:]]*=' "$f" | head -1); [[ -n $l ]] || continue
    if [[ ${KLD_FIX,,} == no ]]; then report "$f gives root's rights through mdo (mac_do rule, KLD_FIX=no): $l"
    else fix "$f: comment out the mac_do rule that gives root's rights through mdo: $l" edit_file_with "$f" mdo_off_stream "$f"; fi
  done
fi
# linux_enable=YES makes rc.d/linux load the Linux ABI modules at every boot.
if in_list linux64 "${KLD_REMOVE[@]}" && yes_value "$(rc_get linux_enable 2>/dev/null)"; then
  if [[ ${KLD_FIX,,} == no ]]; then report "linux_enable=YES in rc.conf loads the Linux ABI at boot (KLD_FIX=no)"
  else fix "linux_enable=NO in rc.conf (rc.d/linux loads the Linux ABI modules at boot)" rc_set linux_enable NO; fi
fi
for m in "${LOADED[@]}"; do
  [[ $m == kernel ]] && continue
  [[ -f /boot/kernel/$m.ko ]] && continue
  if [[ -f /boot/modules/$m.ko ]] && is_pkg_file "/boot/modules/$m.ko"; then continue; fi
  report "loaded kernel module $m is not from /boot/kernel and not from a package - where did it come from? (kldstat -v; find / -name '$m.ko')"
done
for f in /boot/loader.conf /boot/loader.conf.local /boot/loader.conf.d/*.conf; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do info "$f loads: $l"; done < <(grep -E '^[[:space:]]*[A-Za-z0-9_]+_load=.?[Yy][Ee][Ss]' "$f")
  while IFS= read -r l; do report "$f points a module at a custom file or path: $l"; done < <(grep -E '^[[:space:]]*([A-Za-z0-9_]+_name|module_path|[A-Za-z0-9_]+_before|[A-Za-z0-9_]+_after|exec)=' "$f")
done

# ---------- listeners left ----------
section "Netcat/socat/shell listeners still running after the clean-up"
left=0; seen=" "
while IFS=$'\t' read -r proto addr cmd pid user; do
  [[ $pid =~ ^[0-9]+$ && $cmd =~ $LISTENER_PROG_RE ]] || continue
  [[ $seen == *" $pid "* ]] && continue; seen+="$pid "
  args=$(proc_args "$pid"); is_protected_path "$args" || is_protected_path "$(proc_exe "$pid")" && continue
  scr=$(listener_script "$cmd" "$args")
  if req=$(required_by "$pid" "$(proc_ppid "$pid")" "$scr"); then info "listener $cmd pid $pid on $addr belongs to $req, a required service"; continue; fi
  local_listener "$pid" "$cmd" "$args" "$scr" && continue      # named above
  if [[ $scr == /* ]] && { is_pkg_file "$scr" || base_stock "$scr"; }; then report "listener $cmd pid $pid on $addr runs $scr, which a package installed - not killed; stop its service if the README does not want it"; continue; fi
  left=1
  if [[ ${LISTENER_KILL,,} == no ]]; then report "listener $cmd pid $pid on $addr ($args) - LISTENER_KILL=no"
  elif ! is_apply; then would "kill listener $cmd pid $pid on $addr ($args) - asks first"
  elif forensics_gate "kill listener pid $pid" && confirm "Kill listener $cmd pid $pid on $addr ($args)?"; then
    ppid=$(proc_ppid "$pid"); pargs=$(proc_args "$ppid")
    # daemon(8) -r restarts its child: the supervisor goes first.
    if [[ $pargs == daemon:* ]]; then fix "kill the daemon(8) supervisor pid $ppid ($pargs) that restarts it" kill "$ppid"; fi
    fix "kill listener $cmd pid $pid on $addr" kill "$pid"
  fi
done < <(listeners)
(( left )) || ok "no netcat, socat, shell or interpreter listener is running that is not a required service's or a package's"
cp_done
