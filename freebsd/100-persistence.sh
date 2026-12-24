#!/usr/bin/env bash
# freebsd/100-persistence.sh - backdoors and persistence on FreeBSD.
# Fixes (each behind an option, each after forensics_gate): listener lines in crontabs (CRON_FIX), in /etc/rc.local,
# rc.shutdown.local and rc.conf (RCLOCAL_FIX), in shell start-up files (SHELL_RC_FIX); rc.d scripts from no package
# and not base that start a listener (RCD_FIX); unneeded kernel modules (KLD_FIX); the listener processes themselves
# (LISTENER_KILL, asks). Everything else - authorized_keys, at jobs, libmap, odd periodic scripts - is reported.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/lib/common.sh"
. "$HERE/lib/persist.sh"
cp_init "PERSISTENCE" "$@"

STOCK=/var/db/etcupdate/current          # stock copy of /etc kept by etcupdate (present on release installs)
is_pkg_file / >/dev/null 2>&1            # load the package file list once, in this shell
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
unflag() { [[ ${CHFLAGS_FIX,,} != no ]] && has_immutable_flag "$1" && clear_flags "$1"; return 0; }
# strip_kept FILE: the file without its backdoor lines; one comment stands in when nothing else was in it.
strip_kept() { local o; o=$(strip_backdoor_stream "$1" && echo x) || return 1; o=${o%x}; if [[ -n ${o//[[:space:]]/} ]]; then printf '%s' "$o"; else echo '# cp scripts removed the only line (it started a listener; copy in the backup folder)'; fi; }
rewrite_stripped() { # file: drop the active backdoor lines (keeps owner, mode and inode)
  local f=$1 t; t=$(mktemp) || return 1
  strip_kept "$f" >"$t" || { rm -f "$t"; return 1; }
  unflag "$f"; backup_file "$f"
  put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
cron_strip() { local t rc; t=$(mktemp) || return 1; strip_kept "$1" >"$t" || { rm -f "$t"; return 1; }; unflag "$1"; cron_install "$1" "$t"; rc=$?; rm -f "$t"; return $rc; }
cron_naming_off() { local t rc f=$1; t=$(mktemp) || return 1; naming_off_stream "$@" >"$t" || { rm -f "$t"; return 1; }; unflag "$f"; cron_install "$f" "$t"; rc=$?; rm -f "$t"; return $rc; }
rewrite_with() { # stream file: the file becomes what the stream prints for it (owner, mode and inode kept)
  local t rc; t=$(mktemp) || return 1; "$1" "$2" >"$t" || { rm -f "$t"; return 1; }
  if [[ $1 == func_stream ]] && ! bash -n "$t" 2>/dev/null && bash -n "$2" 2>/dev/null; then rm -f "$t"; echo "the edited $2 does not parse; left unchanged"; return 1; fi
  unflag "$2"; backup_file "$2"; put_back "$t" "$2"; rc=$?; rm -f "$t"; return $rc
}
show_lines() { sed 's/^/      /' | tee -a "$CP_LOG"; }

SHELL_RC=()
for f in /etc/profile /etc/shrc /etc/csh.cshrc /etc/csh.login /etc/csh.logout /usr/share/skel/dot.* /usr/local/etc/profile /usr/local/etc/profile.d/* /usr/local/etc/bash.bashrc \
         /root/.profile /root/.shrc /root/.cshrc /root/.login /root/.bashrc /root/.bash_profile /root/.bash_login /root/.kshrc /root/.zshrc \
         /home/*/.profile /home/*/.shrc /home/*/.cshrc /home/*/.tcshrc /home/*/.login /home/*/.bashrc /home/*/.bash_profile \
         /home/*/.bash_login /home/*/.bash_logout /home/*/.kshrc /home/*/.mkshrc /home/*/.zshrc /home/*/.xinitrc /home/*/.xsession \
         /home/*/.xprofile /home/*/.config/xfce4/xinitrc; do
  [[ -f $f ]] && SHELL_RC+=("$f")
done
LAUNCH=()
for f in $(cron_files) /etc/rc.local /etc/rc.shutdown.local /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/inetd.conf \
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
    grep -vF -- "$script" "$f" >"$t"; (( $? < 2 )) || { rm -f "$t"; continue; }
    grep -q "[^[:space:]]" "$t" || echo "# cp scripts removed the only line here (it started a backdoor; copy in the backup folder)" >"$t"   # an empty result is refused as a failed edit
    unflag "$f"; cron_install "$f" "$t"; rm -f "$t"
  done
  unflag "$script"; backup_file "$script"; rm -f -- "$script"
  kill "$pid" 2>/dev/null; pkill -f -- "$script" 2>/dev/null
  return 0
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
  [[ $pargs == daemon:* ]] && info "it was started by daemon(8) (an rc.d script, usually); with -r daemon restarts it - see the rc.d section"
  mapfile -t refs < <(launchers "(^|[^0-9])$port([^0-9]|$)")
  (( ${#refs[@]} )) && { info "lines that start a listener on port $port:"; printf '%s\n' "${refs[@]}" | show_lines; } \
                    || info "nothing on disk names port $port in a listener line (cron, rc, periodic, shell files) - started by hand?"
  case $cmd in
    nc|ncat|netcat|nc.*|socat)
      if [[ -n $exe ]] && is_pkg_file "$exe"; then info "$exe belongs to package $(pkg_owner "$exe") - 60-software.sh offers to delete it"
      elif [[ -n $exe ]] && ! in_base_tree "$exe"; then info "$exe belongs to no package and is not base - after killing it, remove it by hand: rm $exe"; fi ;;
    *)
      script=$(awk '{for (i = 2; i <= NF; i++) if ($i ~ /^\//) { print $i; exit }}' <<<"$args")
      [[ -n $script && -f $script ]] || continue
      mapfile -t srefs < <(for f in "${LAUNCH[@]}"; do grep -lF -- "$script" "$f" 2>/dev/null; done)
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
for f in /var/cron/allow /var/cron/deny; do [[ -f $f ]] && info "$f: $(tr '\n' ' ' <"$f")"; done
for f in /var/at/jobs/*; do
  [[ -f $f ]] || continue
  report "queued at job $f (atq lists them, at -c N shows one): $(grep -Ev '^[[:space:]]*(#|$|[A-Z_]+=|export |umask|cd )' "$f" | tail -2 | tr '\n' ' ')"
done

# Programs a line runs that no package installed (periodic, cron.d, dhclient hooks, mail aliases).
unowned_prog() { local p; while read -r p; do [[ -n $p && -f $p ]] && ! is_pkg_file "$p" && ! is_protected_path "$p" && { echo "$p"; return 0; }; done < <(progs_in "$1"); return 1; }

# ---------- periodic ----------
section "periodic(8) scripts"
lp=$(periodic_get local_periodic 2>/dev/null)
[[ -n $lp && $lp != "/usr/local/etc/periodic" ]] && report "periodic.conf local_periodic=\"$lp\" (stock: /usr/local/etc/periodic) - scripts there run as root"
remove_file() { unflag "$1"; remove_kept "$1"; }
xp=""; [[ -n $lp && $lp != /usr/local/etc/periodic && -d $lp ]] && xp=$lp
for f in /etc/periodic/*/* /usr/local/etc/periodic/*/* ${xp:+$xp/*/*}; do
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
  unflag "$1"; backup_file "$1"; rm -f -- "$1"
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
  n=$((n+1))
  rv=$(awk -F= '/^[[:space:]]*rcvar=/{gsub(/["'\'' \t]/,"",$2); print $2; exit}' "$f"); rv=${rv:-${name}_enable}
  [[ $rv == *'$'* ]] && rv="${name}_enable"
  en=$(rc_get "$rv" 2>/dev/null)
  cmdl=$(grep -E '^[[:space:]]*(command|command_args|procname)=' "$f" | tr '\n' ' ')
  starts=0; { backdoor_lines "$f" >/dev/null || grep -Eq "$SUS_RE" <<<"$cmdl"; } && starts=1
  # The script it starts may hold the listener (command="/usr/local/libexec/x"). Its own rc.subr lines name no such file.
  bp=$(bad_progs "$(grep -Ev '^[[:space:]]*#' "$f")" | tr '\n' ' '); [[ -n $bp ]] && { starts=1; why+="; runs the backdoor script $bp"; }
  if (( starts )) && [[ ${RCD_FIX,,} != no ]]; then
    { backdoor_lines "$f"; grep -nE "$SUS_RE" "$f"; } | sort -u | show_lines
    if ! is_apply; then would "stop and remove rc.d script $f ($why; $rv=${en:-unset}; starts a listener)"
    elif forensics_gate "remove rc.d script $f"; then fix "stop $name, $rv=NO, delete $f ($why; it starts a listener)" remove_rcd "$f" "$name" "$rv"; fi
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
drop_if_empty() { rewrite_stripped "$1" || return 1; has_active_lines "$1" || rm -f -- "$1"; return 0; }
for f in /etc/rc.local /etc/rc.shutdown.local; do
  [[ -f $f ]] || continue
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ ${RCLOCAL_FIX,,} == no ]]; then report "$f starts a listener (lines above) - RCLOCAL_FIX=no"
    elif ! is_apply; then would "remove the listener line(s) above from $f (and the file, if nothing else is left; stock FreeBSD has none)"
    elif forensics_gate "edit $f"; then fix "remove listener line(s) from $f (file deleted if nothing else is left)" drop_if_empty "$f"; fi
  fi
  [[ -f $f ]] && while IFS= read -r l; do report "$f runs: $l"; done < <(grep -Ev '^[[:space:]]*(#|$)' "$f" | grep -Ev "$BACKDOOR_RE")
done
for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/*; do
  [[ -f $f ]] || continue
  if backdoor_lines "$f" >/dev/null; then
    backdoor_lines "$f" | show_lines
    if [[ ${RCLOCAL_FIX,,} == no ]]; then report "$f starts a listener (lines above)"
    elif ! is_apply; then would "remove the listener line(s) above from $f"
    elif forensics_gate "edit $f"; then fix "remove listener line(s) from $f" rewrite_stripped "$f"; fi
  fi
  # Anything other than var=value lines is a command that runs every time rc.conf is read (every rc script at boot
  # sources it). One that starts a program no package installed is commented out (RCLOCAL_FIX=no only reports).
  rc_bad=()
  while IFS= read -r l; do
    report "$f has a line that is not an assignment: $l"
    while IFS= read -r p; do [[ -f $p && -x $p ]] && ! is_pkg_file "$p" && { rc_bad+=("$l"); break; }; done < <(grep -oE '/[A-Za-z0-9._/+-]+' <<<"$l")
  done < <(grep -Ev '^[[:space:]]*(#|$)|^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=("[^"]*"|'\''[^'\'']*'\''|[^[:space:];&|`$()]*)[[:space:]]*(#.*)?$' "$f" | grep -Ev "$BACKDOOR_RE")
  if (( ${#rc_bad[@]} )) && [[ ${RCLOCAL_FIX,,} != no ]]; then
    rc_comment() { # $1 file, then the exact lines to comment out
      local f=$1 t; shift; backup_file "$f"; t=$(mktemp) || return 1
      CP_LINES=$(printf '%s\n' "$@") awk 'BEGIN { n = split(ENVIRON["CP_LINES"], L, "\n"); for (i = 1; i <= n; i++) if (L[i] != "") B[L[i]] = 1 }
        ($0 in B) { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    }
    if ! is_apply; then would "comment out ${#rc_bad[@]} line(s) in $f that start a program from no package"
    elif forensics_gate "edit $f"; then fix "comment out ${#rc_bad[@]} line(s) in $f that start a program from no package" rc_comment "$f" "${rc_bad[@]}"; fi
  fi
done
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
    elif forensics_gate "edit $f"; then fix "remove listener/reverse-shell line(s) from $f" rewrite_stripped "$f"; fi
  fi
  # System-wide and root's start-up files: a line that runs an executable from no package (not under /etc or /home)
  # starts it in every login shell, as root for root's files (MITRE ATT&CK T1546.004). Users' own files are left alone.
  if [[ $f == /etc/* || $f == /usr/local/etc/* || $f == /usr/share/skel/* || $f == /root/* ]]; then
    while IFS= read -r l; do
      p=$(rc_unowned_exec "$l") || continue
      if [[ ${SHELL_RC_FIX,,} == no ]]; then report "$f runs $p (from no package) in every shell: $l"
      elif ! is_apply; then would "comment out in $f: $l ($p is from no package)"
      elif forensics_gate "edit $f"; then fix "$f: comment out '$l' ($p is from no package)" rc_comment_exec "$f"; fi
    done < <(grep -Ev '^[[:space:]]*(#|$)' "$f")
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
    grep -nE '^[[:space:]]*(export[[:space:]]+|setenv[[:space:]]+)?PATH[=[:space:]]+["'\''(]*(/tmp|/var/tmp|/dev/shm|\.[:/ ]|/home/)' "$f")
  while IFS= read -r l; do report "$f: hook that runs code at every prompt/exit: $l"; done < <(
    grep -nE '^[[:space:]]*(PROMPT_COMMAND=|trap[[:space:]].*(DEBUG|EXIT|0)|alias[[:space:]]+(precmd|postcmd|cwdcmd))' "$f")
done
etc_status /etc/profile; [[ $ES == modified || $ES == newer ]] && info "/etc/profile differs from stock ($ES); compare: diff $STOCK/etc/profile /etc/profile"

# ---------- keys, preloads, hosts, temp ----------
section "Programs from no package run by cron.d files, dhclient hooks, devd rules, sleep/wake scripts, skeleton files, mail aliases and mailer.conf (HOOK_FIX)"
# A root cron.d line every ten minutes, or a mail alias "|/path" (sendmail runs the program for every message to
# that address), keeps an attacker's program running after its account is gone. Lines that run a program installed
# by no package are commented out (README-protected paths are kept). Option HOOK_FIX.
hook_comment() { # file prefix: comment out active lines that run a program from no package
  local f=$1 pre=${2:-#} t l; t=$(mktemp) || return 1
  [[ -n $(ls -ol "$f" 2>/dev/null | awk '$5 ~ /schg|uchg|sappnd|uappnd/') ]] && chflags noschg,nouchg,nosappnd,nouappnd "$f"
  backup_file "$f"
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ ! $l =~ ^[[:space:]]*# && -n ${l//[[:space:]]/} ]] && unowned_prog "$l" >/dev/null; then echo "$pre disabled by cp scripts: $l"; else echo "$l"; fi
  done <"$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
}
nhk=0
# dhclient-enter/exit-hooks run as root every time an address is leased (stock FreeBSD has none).
# rc.resume/rc.suspend run as root on every sleep and wake; the skeleton dot files are copied into every new account.
# devd rules run their action as root on every matching device or network event (a link coming up, a USB stick).
for f in /etc/cron.d/* /usr/local/etc/cron.d/* /etc/crontab /etc/dhclient-enter-hooks /etc/dhclient-exit-hooks /etc/rc.resume /etc/rc.suspend /usr/share/skel/dot.* \
         /etc/devd.conf /etc/devd/*.conf /usr/local/etc/devd/*.conf; do
  [[ -f $f ]] || continue
  is_protected_path "$f" && continue
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || continue
    nhk=$((nhk+1))
    if [[ ${HOOK_FIX,,} == no ]]; then report "$f runs $p (from no package): $l"
    elif ! is_apply; then would "comment out in $f: $l ($p is from no package)"
    elif forensics_gate "edit $f"; then fix "$f: comment out '$l' ($p is from no package)" hook_comment "$f"; fi
  done < <(grep -Ev '^[[:space:]]*(#|$|[A-Za-z_]+=)' "$f")
done
for f in /etc/mail/aliases /etc/aliases; do
  [[ -f $f && ! -L $f ]] || continue
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || { report "$f pipes mail into a program: $l"; continue; }
    nhk=$((nhk+1))
    if [[ ${HOOK_FIX,,} == no ]]; then report "$f pipes mail into $p (from no package): $l"
    elif ! is_apply; then would "comment out in $f: $l"
    elif forensics_gate "edit $f"; then fix "$f: comment out '$l' (pipes mail into $p, from no package)" hook_comment "$f" && fix "rebuild the aliases database (newaliases)" newaliases; fi
  done < <(grep -E '^[^#]*:[^#]*"?[|]' "$f")
done
# mailer.conf maps sendmail/mailq/newaliases to a mail program: one from no package gets every message sent from
# this machine. Its line is commented out; the stock dma/sendmail line below it then applies.
if [[ -f /etc/mail/mailer.conf ]]; then
  while IFS= read -r l; do
    p=$(awk '{print $2}' <<<"$l"); [[ $p == /* && -e $p ]] || continue
    is_pkg_file "$p" && continue
    case $p in /usr/libexec/dma|/usr/libexec/sendmail/sendmail|/usr/sbin/mailwrapper|/usr/bin/true) continue ;; esac   # stock, even without pkgbase
    nhk=$((nhk+1))
    if [[ ${HOOK_FIX,,} == no ]]; then report "/etc/mail/mailer.conf hands mail to $p (from no package): $l"
    elif ! is_apply; then would "comment out in /etc/mail/mailer.conf: $l"
    elif forensics_gate "edit /etc/mail/mailer.conf"; then fix "/etc/mail/mailer.conf: comment out '$l' ($p is from no package)" hook_comment /etc/mail/mailer.conf; fi
  done < <(grep -Ev '^[[:space:]]*(#|$)' /etc/mail/mailer.conf)
fi
(( nhk )) || ok "no cron.d line, sleep/wake script, skeleton file, mail alias or mailer.conf entry runs a program from no package"

section "Single-user mode asks for the root password (/etc/ttys console insecure)"
# "console ... secure" lets anyone at the console boot to single-user mode as root without a password.
if grep -qE '^console[[:space:]].*[[:space:]]secure[[:space:]]*$' /etc/ttys 2>/dev/null; then
  if [[ ${CONSOLE_FIX:-yes} == no ]]; then report "/etc/ttys: console is secure (single-user mode without a password)"
  else
    ttys_insecure() { local t; t=$(mktemp) || return 1; backup_file /etc/ttys
      awk '/^console[ \t]/ && $NF == "secure" { sub(/secure[ \t]*$/, "insecure") } { print }' /etc/ttys >"$t" && put_back "$t" /etc/ttys || { rm -f "$t"; false; }; }
    fix "/etc/ttys: console insecure (single-user mode asks for the root password)" ttys_insecure
  fi
else ok "/etc/ttys: console is insecure (or not listed)"; fi

section "Base programs that differ from their package (trojans; pkgbase)"
# On a pkgbase system every base program has a recorded checksum: pkg check -s finds a replaced sockstat/ps/w,
# and pkg install -f puts the real one back. Option TROJAN_FIX.
if pkg info -q -x '^FreeBSD-runtime' 2>/dev/null || pkg info -e FreeBSD-runtime 2>/dev/null; then
  declare -A TROJ=()
  while IFS= read -r l; do
    [[ $l =~ ^([^:]+):[[:space:]]*checksum[[:space:]]+mismatch[[:space:]]+for[[:space:]]+(/.*)$ ]] || continue
    b=${BASH_REMATCH[2]}; pk=$(pkg_strip_version <<<"${BASH_REMATCH[1]}")
    case $b in /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/lib/*|/usr/lib/*) TROJ[$b]=$pk ;; esac
  done < <(pkg check -s -x '^FreeBSD-' 2>&1)
  if (( ${#TROJ[@]} == 0 )); then ok "every base program matches its package checksum"
  else
    for b in "${!TROJ[@]}"; do report "$b differs from its package ${TROJ[$b]} (replaced program?)"; done
    if [[ ${TROJAN_FIX,,} == no ]]; then :
    elif ! is_apply; then would "reinstall $(printf '%s\n' "${TROJ[@]}" | sort -u | tr '\n' ' ')(pkg install -f)"
    else
      for pk in $(printf '%s\n' "${TROJ[@]}" | sort -u); do
        forensics_gate "reinstall $pk" || continue
        for b in "${!TROJ[@]}"; do [[ ${TROJ[$b]} == "$pk" ]] && { chflags noschg,nouchg "$b" 2>/dev/null; backup_file "$b"; }; done
        fix "reinstall $pk (pkg install -f; restores the real programs, the replaced ones are in the backup folder)" env ASSUME_ALWAYS_YES=yes pkg install -f -y "$pk"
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
for k in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2 /usr/home/*/.ssh/authorized_keys; do
  [[ -s $k && ! -L $k ]] || continue
  nk=$(grep -cEv '^[[:space:]]*(#|$)' "$k"); ku=$(file_owner "$k")
  report "SSH keys allowed in $k: $nk key(s): $(awk '!/^[[:space:]]*(#|$)/{print $NF}' "$k" | tr '\n' ' ')- does the README mention them?"
  (( nk )) || continue
  # SSH_KEYS_FIX (as on Linux): keys nobody in the README asked for are a way back in (a key in root's file was
  # scored). Users in SSH_KEYS_KEEP keep theirs; the file is moved to the backup folder, so a key can be put back.
  if [[ ${SSH_KEYS_FIX:-yes} == [Nn][Oo] ]] || in_list "$ku" "${SSH_KEYS_KEEP[@]}"; then continue; fi
  if ! is_apply; then would "remove $k ($nk key(s); $ku is not in SSH_KEYS_KEEP)"
  elif forensics_gate "remove $k"; then unflag "$k"; backup_file "$k"; fix "remove $k ($nk key(s) the README does not mention; copy in the backup folder)" rm -f -- "$k"; fi
done
akf=$(sshd -T 2>/dev/null | awk 'tolower($1)=="authorizedkeysfile"{$1=""; print}')
[[ -n $akf && $akf != *".ssh/authorized_keys"* ]] && report "sshd AuthorizedKeysFile is unusual:$akf"
akc=$(sshd -T 2>/dev/null | awk 'tolower($1)=="authorizedkeyscommand"{print $2}')
[[ -n $akc && $akc != none ]] && report "sshd AuthorizedKeysCommand runs $akc"
# ldconfig(8) reads every hints file in /usr/local/libdata/ldconfig (and ldconfig32) at boot: a folder listed in one
# from no package is searched for shared libraries before the system's own, so a planted library replaces a real one.
for f in /usr/local/libdata/ldconfig/* /usr/local/libdata/ldconfig32/*; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  report "ldconfig hints file from no package: $f ($(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' '))"
  [[ ${PERSIST_FIX:-yes} == [Nn][Oo] ]] && continue
  if ! is_apply; then would "remove $f (ldconfig hints from no package)"
  elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove $f (ldconfig hints from no package; copy in the backup folder; ldconfig re-read)" eval "rm -f -- '$f' && service ldconfig restart >/dev/null 2>&1"; fi
done
if [[ -f /etc/libmap.conf ]]; then
  while IFS= read -r l; do report "/etc/libmap.conf maps libraries: $l"; done < <(grep -Ev '^[[:space:]]*(#|$)|^[[:space:]]*includedir[[:space:]]+/usr/local/etc/libmap\.d' /etc/libmap.conf)
fi
# Python .pth files run their "import" lines at every interpreter start (root's included). One from no package that
# runs a program or code is removed (copy in the backup folder). Option HOOK_FIX.
for f in /usr/local/lib/python3*/site-packages/*.pth /home/*/.local/lib/python3*/site-packages/*.pth /usr/home/*/.local/lib/python3*/site-packages/*.pth /root/.local/lib/python3*/site-packages/*.pth; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  is_protected_path "$f" && continue
  pth_runs_code "$f" || continue
  report "Python .pth file from no package runs code at every python start: $f: $(grep -E '^[[:space:]]*import' "$f" | head -1 | cut -c1-120)"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove $f"
  elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove Python start-up hook $f (from no package; copy in the backup folder)" rm -f -- "$f"; fi
done
for f in /usr/local/etc/libmap.d/* /etc/libmap.d/*; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  is_protected_path "$f" && continue
  report "libmap file from no package: $f: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' ')"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "remove libmap file $f (from no package)"
  elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove libmap file $f (from no package; copy in the backup folder)" rm -f -- "$f"; fi
done
for f in /etc/newsyslog.conf.d/* /usr/local/etc/newsyslog.conf.d/*; do
  [[ -f $f ]] || continue
  is_pkg_file "$f" && continue
  is_protected_path "$f" && continue
  # The log path is an unpackaged file too, and it is the first path on the line. Only an executable counts.
  # The file is the site's own log rotation, so only the lines that run such a program are commented out.
  hit="" lns=()
  n=0
  while IFS= read -r l || [[ -n $l ]]; do
    n=$((n+1))
    [[ $l =~ ^[[:space:]]*(#|$) ]] && continue
    while read -r p; do
      [[ -n $p && -f $p && -x $p ]] || continue
      is_pkg_file "$p" && continue
      is_protected_path "$p" && continue
      hit=$p; lns+=("$n"); break
    done < <(progs_in "$l")
  done <"$f"
  [[ -n $hit ]] || continue
  report "newsyslog file from no package runs $hit: $f (line(s) ${lns[*]})"
  [[ ${HOOK_FIX,,} == no ]] && continue
  if ! is_apply; then would "comment out line(s) ${lns[*]} of newsyslog file $f (runs $hit, from no package)"
  elif forensics_gate "edit $f"; then
    backup_file "$f"
    nl_comment() { local x; for x in "${lns[@]}"; do sed -i '' "${x}s/^/# disabled by cp scripts (runs a program from no package): /" "$f" 2>/dev/null || sed -i "${x}s/^/# disabled by cp scripts (runs a program from no package): /" "$f"; done; }
    fix "newsyslog file $f: comment out line(s) ${lns[*]} (run $hit; copy in the backup folder)" nl_comment
  fi
done
if [[ -f /etc/hosts.allow ]]; then
  while IFS= read -r l; do
    p=$(unowned_prog "$l") || continue
    if [[ ${HOOK_FIX,,} == no ]]; then report "/etc/hosts.allow runs $p (from no package): $l"
    elif ! is_apply; then would "comment out in /etc/hosts.allow: $l"
    elif forensics_gate "edit /etc/hosts.allow"; then fix "/etc/hosts.allow: comment out '$l' ($p is from no package)" hook_comment /etc/hosts.allow; fi
  done < <(grep -E '^[^#]*(twist|spawn)' /etc/hosts.allow)
  # Stock FreeBSD hosts.allow starts with "ALL : ALL : allow" so the example rules below it stay inactive.
  # Commenting that line turns tcp-wrappers' default into deny. Leave it.
fi
if [[ -f /etc/login.access ]]; then
  if grep -Eq '^[[:space:]]*\+[[:space:]]*:[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' /etc/login.access; then
    if [[ ${HOOK_FIX,,} == no ]]; then report "/etc/login.access grants + : ALL : ALL"
    elif ! is_apply; then would "comment out + : ALL : ALL in /etc/login.access"
    elif forensics_gate "edit /etc/login.access"; then
      fix "/etc/login.access: comment out + : ALL : ALL" safe_sed /etc/login.access true 's|^[[:space:]]*\+[[:space:]]*:[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL|# disabled by cp scripts: &|'
    fi
  fi
fi
grep -nE 'LD_PRELOAD|LD_LIBRARY_PATH|LD_32_PRELOAD' /etc/login.conf 2>/dev/null | while IFS= read -r l; do report "/etc/login.conf sets a loader variable: $l"; done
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
kl=$(rc_get kld_list 2>/dev/null)
info "loaded: ${LOADED[*]:-?}"; info "kld_list: ${kl:-(empty)}"
kld_remove() { # module; fails when the module is still loaded afterwards (the boot settings are changed anyway)
  local m=$1 cur unl=0
  if in_list "$m" "${LOADED[@]}"; then kldunload "$m" || { echo "kldunload $m failed (in use, or another module depends on it); it stays loaded until a reboot"; unl=1; }; fi
  yes_value "$(loader_get "${m}_load" 2>/dev/null)" && { loader_set "${m}_load" NO || return 1; }
  cur=$(rc_get kld_list 2>/dev/null)
  if [[ " $cur " =~ [[:space:]/]$m(\.ko)?[[:space:]] ]]; then rc_set kld_list "$(kld_list_without "$cur" "$m")" || return 1; fi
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
(( left )) || ok "no netcat, socat, shell or interpreter listener is running"
cp_done
