#!/usr/bin/env bash
# freebsd/30-ssh.sh - OpenSSH server settings (base sshd: /etc/ssh/sshd_config; the openssh-portable package:
# /usr/local/etc/ssh/sshd_config). Never stops sshd. Every edit is checked with "sshd -t -f" before it replaces the
# real file, then sshd is reloaded with "service sshd reload".
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/pam.sh"   # exec_program
. "$CP_BSD/lib/pf.sh"    # sshd_server, ssh_conf_files, sshd_flags_split, sshd_ports
cp_init "SSH" "$@"
on() { [[ ${!1,,} != no ]]; }

sshd_server
[[ $RC == openssh ]] && info "the openssh-portable package's sshd is the one enabled; editing $CFG"
if [[ ! -f $CFG || ! -x $SSHD ]]; then
  if is_protected_service sshd; then report "sshd is a required service but $SSHD or $CFG is missing"
  else ok "no OpenSSH server configuration; nothing to do"; fi
  cp_done; exit 0
fi
is_protected_service sshd || report "sshd is present but not in REQUIRED_SERVICES - 50-services.sh will ask whether to disable it; settings are hardened anyway"

# FreeBSD's sshd -T prints its keys as in sshd_config(5) ("Port 22"); Linux prints them in lower case.
effective() { "$SSHD" -T -f "$CFG" 2>/dev/null | awk -v k="${1,,}" 'tolower($1)==k {print $2; exit}'; }
effective_all() { "$SSHD" -T -f "$CFG" 2>/dev/null | awk -v k="${1,,}" 'tolower($1)==k {sub(/^[^ \t]+[ \t]+/, ""); print; exit}'; }   # the whole value
file_value() { awk -v k="${1,,}" '{ t = $0; sub(/^[ \t]+/, "", t); split(t, a, /[ \t=]+/); x = tolower(a[1]) } x=="match"{exit} x==k {v = tolower(a[2]); gsub(/"/, "", v); print v; exit}' "$2"; }
ssh_active_lines() { awk -v re="^($2)\$" '{ t = $0; sub(/\r$/, "", t); sub(/^[ \t]+/, "", t); split(t, a, /[ \t=]+/) } tolower(a[1]) ~ re && tolower(a[2]) != "none" { print t }' "$1"; }   # file keywords
mapfile -t SSHF < <(ssh_conf_files "$CFG")   # the main file first, then every file it reads

RELOAD=0
# ssh_edit FUNCTION FILE...: each file becomes what "FUNCTION FILE" prints. sshd -t checks the whole configuration; when it
# refuses, exactly these files go back (through links, by content).
ssh_edit() {
  local fn=$1 f; shift
  undo_save "$@" || return 1
  for f in "$@"; do backup_file "$(readlink -f "$f")"; edit_file_with "$f" "$fn" "$f" || { undo_back "$@"; return 1; }; done
  if ! "$SSHD" -t -f "$CFG"; then echo "sshd -t refuses the edit; put back: $*"; undo_back "$@"; return 1; fi
  undo_drop; RELOAD=1
}
set_stream() { ssh_set_in "$1" "$SET_K" "$SET_V"; }
# akf_dead FILE...: "file:line" of every AuthorizedKeysFile line outside a Match block, after the first one in read order,
# that names a store outside the users' .ssh (the first is the live one and is handled by want above)
akf_dead() {
  local f seen=0 out
  for f in "$@"; do
    out=$(awk -v seen="$seen" -v f="$f" '{ t = $0; sub(/^[ \t]+/, "", t); gsub(/"/, "", t); sub(/[ \t\r]+$/, "", t); n = split(t, a, /[ \t=]+/); k = tolower(a[1]) }
      k == "match" { exit } k == "authorizedkeysfile" { if (seen) { for (i = 2; i <= n; i++) if (a[i] !~ /^(%h\/)?\.ssh\/authorized_keys2?$/ && a[i] != "none") { print f ":" NR; break } } seen = 1 }
      END { print "seen=" seen }' "$f")
    grep -v '^seen=' <<<"$out"; [[ $out == *seen=1* ]] && seen=1
  done
}
akf_dead_stream() { awk -v ln=" $AKF_LINES " 'index(ln, " " NR " ") { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
akf_dead_fix() {
  local f; for f in $(printf '%s\n' "${dead[@]}" | sed 's/:[0-9]*$//' | sort -u); do
    AKF_LINES=$(printf '%s\n' "${dead[@]}" | awk -v f="$f" '{ l = $0; sub(/^.*:/, "", l); p = $0; sub(/:[0-9]+$/, "", p); if (p == f) printf "%s ", l }')
    ssh_edit akf_dead_stream "$f" || return 1
  done
}

apply_setting() { # Key value: the main file, and every file it reads that sets another value (the first one read wins)
  local f fv ev; local files=("$CFG"); SET_K=$1; SET_V=$2
  for f in "${SSHF[@]:1}"; do fv=$(file_value "$1" "$f"); [[ -n $fv && $fv != "${2,,}" ]] && files+=("$f"); done
  ssh_edit set_stream "${files[@]}" || return 1
  ev=$(effective_all "$1")
  [[ -z $ev || ${ev,,} == "${2,,}" ]] || { echo "sshd still uses $1 $ev"; return 1; }
}

want() { # Key value source
  local k=$1 v=$2 src=$3 fv ev
  fv=$(file_value "$k" "$CFG"); ev=$(effective "$k")
  if [[ $fv == "${v,,}" && ( -z $ev || $ev == "${v,,}" ) ]]; then ok "$k $v"; return; fi
  fix "$k $v in $CFG (file: ${fv:-not set}, in effect: ${ev:-unknown}) [$src]" apply_setting "$k" "$v"
}

# want_at_most Key max source: set Key to max only when the value in effect is unset, 0 (no limit) or larger, so a
# stricter value the README or the image already has is kept (LoginGraceTime 30 stays; CIS asks for 60 or less).
want_at_most() {
  local k=$1 m=$2 src=$3 ev; ev=$(effective "$k")
  if [[ $ev =~ ^[0-9]+$ ]] && (( ev > 0 && ev <= m )); then ok "$k $ev (at most $m)"; return; fi
  want "$k" "$m" "$src"
}
# LogLevel: QUIET, FATAL and ERROR hide failed logins; INFO (the default) or VERBOSE/DEBUG are kept as they are.
want_loglevel() {
  local ev; ev=$(effective loglevel)
  # sshd -T can fail (then nothing is "in effect"): the main file's own value counts then.
  [[ -n $ev ]] || ev=$(file_value loglevel "$CFG")
  # sshd -T prints QUIET as SILENT.
  case ${ev,,} in quiet|silent|fatal|error) want LogLevel INFO "$1" ;; *) ok "LogLevel ${ev:-default}" ;; esac
}

# Weak lines the settings below cannot reach: inside a Match block (with "Match all" they count for everyone, so this comes
# first), and outdated algorithms (as on Linux). In a Match block that is also a key program from no package, and a key
# file in a folder for temporary files or a hidden one; other key files there are only shown.
match_bad_programs() { # the programs of AuthorizedKeysCommand lines that no package installed, space separated
  local f l p
  for f in "${SSHF[@]}"; do
    while IFS= read -r l; do p=$(exec_program "$l") || p=${l%%[[:space:]]*}; [[ -e $p ]] && is_pkg_file "$p" || printf '%s ' "$p"; done < <(
      awk '{ t = $0; sub(/^[ \t]+/, "", t); split(t, a, /[ \t=]+/); k = tolower(a[1]) } k == "match" { m = 1 } m && k == "authorizedkeyscommand" && tolower(a[2]) != "none" { sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", t); gsub(/"/, "", t); print t }' "$f")
  done
}
MATCH_BAD=$(match_bad_programs)
match_stream() { # file -> stdout
  ssh_weak_stream "$1" | awk -v bad=" $MATCH_BAD" '
    { t = $0; sub(/^[ \t]+/, "", t); gsub(/"/, "", t); n = split(t, a, /[ \t=]+/); k = tolower(a[1]); off = 0 }
    k == "match" { m = 1 }
    m && (k == "permitrootlogin" || k == "permitemptypasswords") && tolower(a[2]) == "yes" { off = 1 }
    m && k == "authorizedkeyscommand" { for (i = 2; i <= n; i++) if (index(bad, " " a[i] " ")) off = 1 }
    m && k == "authorizedkeysfile" { for (i = 2; i <= n; i++) { f = a[i]; gsub(/\/\.ssh\//, "/", f); if (f ~ /^(\/tmp|\/var\/tmp|\/dev\/shm)\// || f ~ /\/\.[^\/]/) off = 1 } }
    off { print "# disabled by cp scripts: " $0; next } { print }'
}
# An Include line of the main file that reads a file or folder from no package the README does not name: commented out when the
# README says sshd reads no other settings file (sshd -t checks it), else named with the weak lines there (lib/common.sh).
section "Include lines of $CFG"
include_lines sshd "sshd?|openssh|openssh-server|openssh-portable|ssh server|ssh daemon" "$CFG" sshd "$SSHD -t -f $CFG" "$SSHD_WEAK_RE"
(( INCLUDE_OFF )) && is_apply && { mapfile -t SSHF < <(ssh_conf_files "$CFG"); RELOAD=1; }
(( INCLUDE_FOUND )) || ok "no Include line of $CFG reads a file from no package that the README does not name"

section "Match blocks and old algorithms"
ssh_weak_files=(); for f in "${SSHF[@]}"; do [[ -n $(match_stream "$f" | diff - "$f") ]] && ssh_weak_files+=("$f"); done
if (( ${#ssh_weak_files[@]} == 0 )); then ok "no Match block lets root or an empty password in or takes keys from a planted place, no old algorithm is switched on"
else
  l=$(for f in "${ssh_weak_files[@]}"; do match_stream "$f" | diff - "$f" | sed -n 's/^> *//p'; done | cut -c1-120 | tr '\n' ';')
  if on SSH_EXTRA; then fix "${ssh_weak_files[*]}: weak lines in Match blocks and old algorithms taken out ($l)" ssh_edit match_stream "${ssh_weak_files[@]}"
  else report "weak lines in ${ssh_weak_files[*]}: $l"; fi
fi
for f in "${SSHF[@]}"; do
  grep -Eiq '^[[:space:]]*Match[[:space:]]' "$f" || continue
  report "$f has Match blocks - settings inside them can override the ones below for some users; read them:"
  sed -n '/^[[:space:]]*[Mm][Aa][Tt][Cc][Hh][[:space:]]/,$p' "$f" | sed 's/^/      /' | tee -a "$CP_LOG"
done

section "Settings"
if on SSH_HARDEN; then
  # FreeBSD's sshd already defaults PermitRootLogin to no; a scorer reads the file, so the line is written anyway.
  want PermitRootLogin no "answer keys; FreeBSD default"
  want PermitEmptyPasswords no "OpenSSH default"
  want UsePAM yes "FreeBSD default; without PAM the password rules do not apply to SSH"
else
  for k in permitrootlogin permitemptypasswords; do info "$k $(effective $k) (SSH_HARDEN=no)"; done
fi
if on SSH_EXTRA; then
  want X11Forwarding no "common hardening; untested for score"
  want MaxAuthTries 3 "CIS allows at most 4; 3 leaves fewer guesses per connection"
  want PermitUserEnvironment no "OpenSSH default"
  want PermitUserRC no "sshd_config(5): sshd runs each user's own ~/.ssh/rc at every login; one planted there runs on every SSH login"
  want ExposeAuthInfo no "OpenSSH default: no file in the session tells programs which key or method the user logged in with"
  want PrintLastLog yes "OpenSSH default: every login shows the last one, so a user sees a login that was not theirs"
  want HostbasedAuthentication no "OpenSSH default"
  want IgnoreRhosts yes "OpenSSH default"
  want HostbasedUsesNameFromPacketOnly no "the client's own claim of its host name is never trusted for host-based logins (OpenSSH default)"
  want StrictModes yes "OpenSSH default (sshd refuses keys in files or homes others can write)"
  # A README's own limit, when it is stricter than the toolkit's (a looser one is not used: the stricter value
  # still keeps to the README's "at most").
  readme_limit() { # OPTION DEFAULT -> LIMIT and LIMIT_SRC
    local v=${!1}; LIMIT=$2; LIMIT_SRC=""
    if [[ -z $v ]]; then return; fi
    if [[ ! $v =~ ^[1-9][0-9]*$ ]]; then err "$1=\"$v\" is not a whole number of 1 or more, so $2 is used"; return; fi
    (( v < $2 )) && { LIMIT=$v; LIMIT_SRC="the README ($1); "; }
  }
  readme_limit SSH_LOGIN_GRACE 60
  want_at_most LoginGraceTime "$LIMIT" "${LIMIT_SRC}CIS: at most 60 s to log in, so unauthenticated connections cannot pile up"
  readme_limit SSH_MAX_SESSIONS 4
  want_at_most MaxSessions "$LIMIT" "${LIMIT_SRC}sessions per connection (CIS: 10 or less); 4 keeps one stolen login from opening many shells"
  want_at_most ClientAliveCountMax 3 "CIS: an unresponsive client is dropped after at most 3 missed keep-alives"
  # RequiredRSASize (OpenSSH 9.1+; sshd -T prints it only where it exists): RSA keys shorter than 2048 bits are refused.
  rsa=$(effective requiredrsasize)
  if [[ $rsa =~ ^[0-9]+$ ]] && (( rsa < 2048 )); then want RequiredRSASize 2048 "NIST SP 800-131A: RSA keys under 2048 bits are too weak"
  elif [[ -n $rsa ]]; then ok "RequiredRSASize $rsa"; fi
  want_at_most ClientAliveInterval 300 "CIS: sshd checks an idle client every 300 s or less (0, the default, never checks)"
  # AuthorizedKeysFile: each user's own ~/.ssh/authorized_keys (sshd_config(5) default). A file outside the user's .ssh
  # (a shared folder, /tmp, another account's keys) lets keys be planted where the owner never looks.
  akf=$(effective_all authorizedkeysfile)
  if [[ -n $akf && $akf != none ]] && grep -qvE '^(%h/)?\.ssh/authorized_keys2?$' < <(tr ' ' '\n' <<<"$akf" | grep -v '^$'); then
    want AuthorizedKeysFile ".ssh/authorized_keys .ssh/authorized_keys2" "sshd_config(5) default: keys only in the user's own .ssh (was: $akf)"
    end_warn "sshd took login keys from '$akf': only the ones in ~/.ssh/authorized_keys count now. If someone the README names logs in with a key kept elsewhere, copy it there"
  else ok "AuthorizedKeysFile ${akf:-default}"; fi
  # Only the first AuthorizedKeysFile line counts (sshd_config(5)); a later one naming a store outside .ssh is dead today
  # but comes alive the moment the first line goes, and it is a planted key store either way: it is commented out.
  mapfile -t dead < <(akf_dead "${SSHF[@]}")
  if ((${#dead[@]})); then
    fix "AuthorizedKeysFile line(s) sshd skips today but that name a key store outside .ssh, commented out: ${dead[*]}" akf_dead_fix
  fi
  want_loglevel "CIS: LogLevel INFO or VERBOSE, so failed logins stay in the log"
fi
# SSH_FORWARDING="no" (default): nobody tunnels traffic through this machine (a practice README said so and scored
# AllowTcpForwarding and GatewayPorts). Set it to "yes" only when the README needs port forwarding or tunnels.
# An X2Go server the README requires needs it by itself, as on Linux.
if [[ ${SSH_FORWARDING:-no} == [Nn][Oo] ]]; then
  want GatewayPorts no "forwarded ports open to other hosts; scored on a practice image"
  want PermitTunnel no "tun devices over SSH: a VPN into the network"
  want AllowStreamLocalForwarding no "Unix-socket forwarding"
  want AllowAgentForwarding no "an agent forwarded here lets root here use the caller's keys elsewhere"
  if is_protected_service x2goserver || is_protected_pkg x2goserver; then
    # The X2Go client carries the screen, sound and shared folders of a session through forwarded TCP ports.
    end_warn "X2Go is required and its sessions run through SSH port forwarding: AllowTcpForwarding, PermitOpen, PermitListen and DisableForwarding are left alone"
    if [[ $(effective allowtcpforwarding) == no || $(effective disableforwarding) == yes || $(effective permitopen) == none ]]; then
      end_warn "port forwarding is switched off in sshd's settings, so no X2Go session opens: set AllowTcpForwarding yes, DisableForwarding no and PermitOpen any"
    fi
  else
    want AllowTcpForwarding no "CIS; scored on a practice image"
    want PermitOpen none "no forwarded connection to any other machine, even where a Match block allows forwarding"
    want PermitListen none "no listening port opened for others through SSH (OpenSSH 7.8+)"
    if ! on SSH_EXTRA && [[ $(effective x11forwarding) == yes ]]; then info "DisableForwarding not set: it would switch off X11 over SSH too, which SSH_EXTRA=no keeps"
    else want DisableForwarding yes "the one switch for every kind of forwarding (OpenSSH 7.4+, sshd_config(5))"; fi
    pkg_installed x2goserver && end_warn "x2goserver is installed but not in REQUIRED_SERVICES or INSTALL_PACKAGES: with SSH forwarding off no X2Go session opens"
  fi
fi

section "AuthorizedKeysCommand"
# AuthorizedKeysCommand asks a program for each user's login keys (sshd_config(5)). One from no package can hand out
# a key to anyone; it and its AuthorizedKeysCommandUser are commented out (SSH_EXTRA=no only reports it).
# When the command is a shell or an interpreter, the script it is given counts.
akc=$(effective_all authorizedkeyscommand); akc_prog=$(exec_program "$akc")
if [[ -z $akc || $akc == none ]]; then ok "AuthorizedKeysCommand is none"
elif [[ -n $akc_prog && -e $akc_prog ]] && is_pkg_file "$akc_prog"; then ok "AuthorizedKeysCommand runs $akc_prog (package $(pkg_owner "$akc_prog"))"
else
  report "AuthorizedKeysCommand runs ${akc_prog:-$akc}, which no package installed"
  akc_stream() { awk '{ t = $0; sub(/^[ \t]+/, "", t); split(t, a, /[ \t=]+/); k = tolower(a[1]) } k == "authorizedkeyscommand" || k == "authorizedkeyscommanduser" { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
  [[ ${SSH_EXTRA:-yes} == [Nn][Oo] ]] || fix "comment out AuthorizedKeysCommand ${akc_prog:-$akc} (from no package)" ssh_edit akc_stream "${SSHF[@]}"
fi

# AcceptEnv: names a client may set in the session. Library and interpreter variables (LD_PRELOAD, PYTHONPATH,
# BASH_ENV, ...) run the client's own code in a login limited to one command; they are taken out (lib/common.sh).
section "AcceptEnv"
ae_bad=""; ae_files=()
for f in "${SSHF[@]}"; do
  b=$(ssh_acceptenv_bad "$(ssh_acceptenv_names "$f")")
  [[ -n $b ]] && { ae_bad+="$f: $b; "; ae_files+=("$f"); }
done
ae_stream() { ssh_acceptenv_stream "$1" "$(ssh_acceptenv_bad "$(ssh_acceptenv_names "$1")")"; }
if [[ -z $ae_bad ]]; then ok "AcceptEnv passes no library or interpreter variables"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "AcceptEnv lets clients set: $ae_bad"
else fix "take library/interpreter variables out of AcceptEnv ($ae_bad)" ssh_edit ae_stream "${ae_files[@]}"; fi

section "Certificates and forced commands (report only)"
# Whoever holds the CA key can sign a log-in for any account; a ForceCommand runs at every log-in. A README may want either.
n=0
for f in "${SSHF[@]}"; do
  while IFS= read -r l; do n=$((n+1)); end_warn "$f: $l - log-ins by certificate, without a key in the user's own .ssh. Comment it out if the README does not mention SSH certificates"; done < <(ssh_active_lines "$f" 'trustedusercakeys|authorizedprincipalsfile|authorizedprincipalscommand')
  while IFS= read -r l; do n=$((n+1)); report "$f: $l - runs at every log-in it applies to; does the README ask for it?"; done < <(ssh_active_lines "$f" forcecommand | grep -vi '^forcecommand[[:space:]=]*"\?internal-sftp')
done
(( n )) || ok "no certificate authority, no forced command"

section "Other values in effect (report only)"
for k in passwordauthentication kbdinteractiveauthentication pubkeyauthentication usepam port listenaddress allowusers denyusers allowgroups authorizedkeysfile; do
  v=$(effective_all "$k"); [[ -n $v ]] && info "$k $v"
done
[[ $(effective usepam) == no ]] && report "UsePAM is no - the password policy does not apply to SSH logins"
ak=$(effective_all authorizedkeysfile)
[[ -n $ak && $ak != none && ! $ak =~ ^(%h/)?\.ssh/authorized_keys2?([[:space:]]+(%h/)?\.ssh/authorized_keys2?)?$ ]] && report "AuthorizedKeysFile is '$ak' (not the default .ssh/authorized_keys) - a planted key file?"
for k in /etc/ssh/ssh_host_*_key; do [[ -f $k ]] || continue; m=$(file_mode "$k"); (( 8#$m & 8#077 )) && report "$k is mode $m (80-permissions.sh sets 600)"; done

# sshd_flags (openssh_flags for the package's server) in rc.conf, rc.conf.local or rc.conf.d: "-o Key=value" beats
# sshd_config, and -f reads another file in its place (a planted -o PermitRootLogin=yes undid the config). Only those two go;
# -p, -4 and the rest stay, and a port that only a dropped option set is kept with -p. Not tied to SSH_HARDEN: such an
# override is a planted backdoor, not a setting a README asks for. SSHD_FLAGS_FIX="no" only reports it.
section "sshd command-line overrides (sshd_flags$([[ $RC == sshd ]] || echo " and ${RC}_flags"), rc.conf and rc.conf.d)"
RESTART=0; FLB=""; fl_files=(); found=0
for k in sshd_flags $([[ $RC == sshd ]] || echo "${RC}_flags"); do
  while IFS= read -r f; do
    v=$(sh_get "$f" "$k") && [[ -n $v ]] || continue
    sshd_flags_split "$v"
    if [[ ${#SF_SET[@]} == 0 && -z $SF_FILE ]]; then info "$f: $k=\"$v\" has no -o/-f override"; continue; fi
    found=1
    if [[ ${SSHD_FLAGS_FIX:-yes} == no ]]; then report "$f: $k=\"$v\" overrides sshd_config on the command line"; continue; fi
    keep="${SF_KEEP[*]}"; other=$SF_FILE
    if [[ $k == "${RC}_flags" && $(sshd_ports "$v") != "$(sshd_ports "$keep")" ]]; then
      while read -r p; do [[ " $keep " == *" -p $p "* ]] || keep+=" -p $p"; done < <(sshd_ports "$v"); keep=${keep# }
      end_warn "sshd's port ($(sshd_ports "$v" | paste -sd' ' -)) came from its command line and stays there ($k=\"$keep\"); better: Port in $CFG"
    fi
    [[ -n $other ]] && end_warn "sshd was started with $other and reads $CFG again: compare the two (users let in, ports)"
    [[ -n $FLB ]] || ! is_apply || FLB=$(mktemp -d)
    is_apply && { files_save "$FLB" "$f"; fl_files+=("$f"); }
    fix "$f: $k=\"$keep\" (was \"$v\": options that override $CFG)" sysrc -f "$f" "$k=$keep" && is_apply && RESTART=1
  done < <(for f in /etc/rc.conf /etc/rc.conf.local; do [[ -f $f ]] && echo "$f"; done; rc_d_files "$k")
done
ssh_restart() { # a server that does not come back gets its old options back and is started again
  service "$RC" restart; sleep 1
  svc_running "$RC" && return 0
  echo "$RC did not come back; its rc.conf options are put back"; files_back "$FLB" "${fl_files[@]}"; service "$RC" start; return 1
}
if (( RESTART )); then
  if ! svc_running "$RC"; then info "sshd is not running right now; the options apply when it starts"
  elif "$SSHD" -t -f "$CFG" 2>>"$CP_LOG"; then fix "restart sshd so it starts without the old command-line options" ssh_restart && RELOAD=0
  else err "sshd -t fails - sshd NOT restarted"; fi
elif (( ! found )); then ok "no -o/-f override"; fi
[[ -n $FLB ]] && rm -rf -- "$FLB"
if (( RELOAD )); then
  if "$SSHD" -t -f "$CFG" 2>>"$CP_LOG"; then
    if svc_running "$RC"; then fix "reload sshd so the new settings take effect" service "$RC" reload
    else info "sshd is not running right now; new settings apply when it starts"; fi
  else
    err "sshd -t fails - sshd NOT reloaded. The files as they were are under $CP_BACKUP: $(printf '%s ' "${SSHF[@]}")"
  fi
fi
cp_done
