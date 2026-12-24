#!/usr/bin/env bash
# freebsd/30-ssh.sh - OpenSSH server settings (base sshd: /etc/ssh/sshd_config; the openssh-portable package:
# /usr/local/etc/ssh/sshd_config). Never stops sshd. Every edit is checked with "sshd -t -f" before it replaces the
# real file, then sshd is reloaded with "service sshd reload".
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "SSH" "$@"
on() { [[ ${!1,,} != no ]]; }

SSHD=/usr/sbin/sshd; CFG=/etc/ssh/sshd_config; RC=sshd
if [[ -x /usr/local/sbin/sshd && -f /usr/local/etc/ssh/sshd_config ]] && svc_enabled openssh; then
  SSHD=/usr/local/sbin/sshd; CFG=/usr/local/etc/ssh/sshd_config; RC=openssh
  info "the openssh-portable package's sshd is the one enabled; editing $CFG"
fi
if [[ ! -f $CFG || ! -x $SSHD ]]; then
  if is_protected_service sshd; then report "sshd is a required service but $SSHD or $CFG is missing"
  else ok "no OpenSSH server configuration; nothing to do"; fi
  cp_done; exit 0
fi
is_protected_service sshd || report "sshd is present but not in REQUIRED_SERVICES - 50-services.sh will ask whether to disable it; settings are hardened anyway"

# FreeBSD's sshd -T prints its keys as in sshd_config(5) ("Port 22"); Linux prints them in lower case.
effective() { "$SSHD" -T -f "$CFG" 2>/dev/null | awk -v k="${1,,}" 'tolower($1)==k {print $2; exit}'; }
file_value() { awk -v k="${1,,}" 'tolower($1)=="match"{exit} tolower($1)==k {print tolower($2); exit}' "$2"; }

apply_setting() { # Key value : edit the main file (validated), then any Include'd drop-in that still overrides it
  local k=$1 v=$2 tmp d
  tmp=$(mktemp) || return 1
  ssh_set_in "$CFG" "$k" "$v" >"$tmp" || { rm -f "$tmp"; return 1; }
  if ! "$SSHD" -t -f "$tmp"; then rm -f "$tmp"; echo "sshd -t rejected the edited config; $CFG left unchanged"; return 1; fi
  backup_file "$CFG"; put_back "$tmp" "$CFG"
  for d in "$(dirname "$CFG")"/sshd_config.d/*.conf; do
    [[ -f $d ]] || continue
    [[ -n $(file_value "$k" "$d") && $(file_value "$k" "$d") != "${v,,}" ]] || continue
    backup_file "$d"
    tmp=$(mktemp); ssh_set_in "$d" "$k" "$v" >"$tmp" && put_back "$tmp" "$d" || { rm -f "$tmp"; return 1; }
    if ! "$SSHD" -t -f "$CFG"; then echo "sshd -t failed after editing $d; restoring it"; cp -p "$CP_BACKUP$d" "$d"; return 1; fi
  done
  "$SSHD" -t -f "$CFG"
}

RELOAD=0
want() { # Key value source
  local k=$1 v=$2 src=$3 fv ev
  fv=$(file_value "$k" "$CFG"); ev=$(effective "$k")
  if [[ $fv == "${v,,}" && ( -z $ev || $ev == "${v,,}" ) ]]; then ok "$k $v"; return; fi
  fix "$k $v in $CFG (file: ${fv:-not set}, in effect: ${ev:-unknown}) [$src]" apply_setting "$k" "$v" && is_apply && RELOAD=1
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
  want_at_most LoginGraceTime 60 "CIS: at most 60 s to log in, so unauthenticated connections cannot pile up"
  want_at_most MaxSessions 4 "sessions per connection (CIS: 10 or less); 4 keeps one stolen login from opening many shells"
  want_at_most ClientAliveCountMax 3 "CIS: an unresponsive client is dropped after at most 3 missed keep-alives"
  # RequiredRSASize (OpenSSH 9.1+; sshd -T prints it only where it exists): RSA keys shorter than 2048 bits are refused.
  rsa=$(effective requiredrsasize)
  if [[ $rsa =~ ^[0-9]+$ ]] && (( rsa < 2048 )); then want RequiredRSASize 2048 "NIST SP 800-131A: RSA keys under 2048 bits are too weak"
  elif [[ -n $rsa ]]; then ok "RequiredRSASize $rsa"; fi
  want_at_most ClientAliveInterval 300 "CIS: sshd checks an idle client every 300 s or less (0, the default, never checks)"
  # AuthorizedKeysFile: each user's own ~/.ssh/authorized_keys (sshd_config(5) default). A file outside the user's .ssh
  # (a shared folder, /tmp, another account's keys) lets keys be planted where the owner never looks.
  akf=$(effective authorizedkeysfile)
  if [[ -n $akf ]] && grep -qvE '^(%h/)?\.ssh/authorized_keys2?$' < <(tr ' ' '\n' <<<"$akf" | grep -v '^$'); then
    want AuthorizedKeysFile ".ssh/authorized_keys .ssh/authorized_keys2" "sshd_config(5) default: keys only in the user's own .ssh (was: $akf)"
  else ok "AuthorizedKeysFile ${akf:-default}"; fi
  want_loglevel "CIS: LogLevel INFO or VERBOSE, so failed logins stay in the log"
fi
# SSH_FORWARDING="no" (default): nobody tunnels traffic through this machine (a practice README said so and scored
# AllowTcpForwarding and GatewayPorts). Set it to "yes" only when the README needs port forwarding or tunnels.
if [[ ${SSH_FORWARDING:-no} == [Nn][Oo] ]]; then
  want AllowTcpForwarding no "CIS; scored on a practice image"
  want GatewayPorts no "forwarded ports open to other hosts; scored on a practice image"
  want PermitTunnel no "tun devices over SSH: a VPN into the network"
  want AllowStreamLocalForwarding no "Unix-socket forwarding"
  want AllowAgentForwarding no "an agent forwarded here lets root here use the caller's keys elsewhere"
  want DisableForwarding yes "the one switch for every kind of forwarding (OpenSSH 7.4+, sshd_config(5))"
  want PermitOpen none "no forwarded connection to any other machine, even where a Match block allows forwarding"
  want PermitListen none "no listening port opened for others through SSH (OpenSSH 7.8+)"
fi

# Weak lines the settings above cannot reach: inside a Match block, and outdated algorithms (as on Linux).
ssh_weak_files=(); for f in "$CFG" "$(dirname "$CFG")"/sshd_config.d/*.conf; do [[ -f $f && -n $(ssh_weak_stream "$f" | diff - "$f") ]] && ssh_weak_files+=("$f"); done
ssh_weak_fix() {
  local f; undo_save "${ssh_weak_files[@]}" || return 1
  for f in "${ssh_weak_files[@]}"; do edit_file_with "$f" ssh_weak_stream "$f" || { undo_back "${ssh_weak_files[@]}"; return 1; }; done
  "$SSHD" -t -f "$CFG" && { undo_drop; return 0; }
  echo "sshd -t failed after the edit; restoring"; undo_back "${ssh_weak_files[@]}"; return 1
}
if (( ${#ssh_weak_files[@]} == 0 )); then ok "no Match block lets root or an empty password in, no old algorithm is switched on"
else
  l=$(for f in "${ssh_weak_files[@]}"; do ssh_weak_stream "$f" | diff - "$f" | sed -n 's/^> *//p'; done | cut -c1-120 | tr '\n' ';')
  if on SSH_EXTRA; then fix "${ssh_weak_files[*]}: weak lines in Match blocks and old algorithms taken out ($l)" ssh_weak_fix && is_apply && RELOAD=1
  else report "weak lines in ${ssh_weak_files[*]}: $l"; fi
fi

if grep -Eiq '^[[:space:]]*Match[[:space:]]' "$CFG"; then
  report "$CFG has Match blocks - settings inside them can override the above for some users; read them:"
  sed -n '/^[[:space:]]*[Mm]atch[[:space:]]/,$p' "$CFG" | sed 's/^/      /' | tee -a "$CP_LOG"
fi

section "sshd command-line overrides (sshd_flags, rc.conf and rc.conf.d/sshd)"
# "-o Key=value" on sshd's command line beats sshd_config (a planted -o PermitRootLogin=yes undid the config).
sf=$(rc_get sshd_flags 2>/dev/null)
if [[ $sf =~ (^|[[:space:]])-[of] ]]; then
  # Not tied to SSH_HARDEN: a command-line override is a planted backdoor, not a setting a README asks for.
  if [[ ${SSHD_FLAGS_FIX:-yes} == no ]]; then report "sshd_flags=\"$sf\" overrides sshd_config on the command line"
  else
    fix "sshd_flags=\"\" (was \"$sf\": command-line options override sshd_config)" rc_set sshd_flags "" &&
      is_apply && fix "restart sshd" service sshd restart
  fi
else ok "sshd_flags has no -o/-f override (\"$sf\")"; fi

section "AuthorizedKeysCommand"
# AuthorizedKeysCommand asks a program for each user's login keys (sshd_config(5)). One from no package can hand out
# a key to anyone; it and its AuthorizedKeysCommandUser are commented out (SSH_EXTRA=no only reports it).
akc=$(effective authorizedkeyscommand); akc_prog=${akc%% *}
if [[ -z $akc || $akc == none ]]; then ok "AuthorizedKeysCommand is none"
elif [[ -e $akc_prog ]] && is_pkg_file "$akc_prog"; then ok "AuthorizedKeysCommand runs $akc_prog (package $(pkg_owner "$akc_prog"))"
else
  report "AuthorizedKeysCommand runs $akc_prog, which no package installed"
  akc_fix() {
    local f t
    for f in "$CFG" "$(dirname "$CFG")"/sshd_config.d/*.conf; do
      [[ -f $f ]] && grep -Eiq '^[[:space:]]*AuthorizedKeysCommand' "$f" || continue
      backup_file "$f"; t=$(mktemp) || return 1
      awk 'tolower($1)=="authorizedkeyscommand" || tolower($1)=="authorizedkeyscommanduser" {print "# disabled by cp scripts: " $0; next} {print}' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    done
    "$SSHD" -t -f "$CFG" && return 0
    echo "sshd -t failed after the AuthorizedKeysCommand edit; restoring"; cp -Rp "$CP_BACKUP$(dirname "$CFG")/." "$(dirname "$CFG")/"; return 1
  }
  [[ ${SSH_EXTRA:-yes} == [Nn][Oo] ]] || { fix "comment out AuthorizedKeysCommand $akc_prog (from no package)" akc_fix && is_apply && RELOAD=1; }
fi

# AcceptEnv: names a client may set in the session. Library and interpreter variables (LD_PRELOAD, PYTHONPATH,
# BASH_ENV, ...) run the client's own code in a login limited to one command; they are taken out (lib/common.sh).
section "AcceptEnv"
ae_bad=""; ae_files=()
for f in "$CFG" "$(dirname "$CFG")"/sshd_config.d/*.conf; do
  [[ -f $f ]] || continue
  b=$(ssh_acceptenv_bad "$(awk 'tolower($1)=="acceptenv" {sub(/^[ \t]*[^ \t=]+[ \t]*=?[ \t]*/, ""); print}' "$f" | tr '\n' ' ')")
  [[ -n $b ]] && { ae_bad+="$f: $b; "; ae_files+=("$f"); }
done
ae_fix() {
  local f t b
  for f in "${ae_files[@]}"; do
    b=$(ssh_acceptenv_bad "$(awk 'tolower($1)=="acceptenv" {sub(/^[ \t]*[^ \t=]+[ \t]*=?[ \t]*/, ""); print}' "$f" | tr '\n' ' ')")
    backup_file "$f"; t=$(mktemp) || return 1
    if ssh_acceptenv_stream "$f" "$b" >"$t"; then put_back "$t" "$f" || return 1; else rm -f "$t"; return 1; fi
  done
  if ! "$SSHD" -t -f "$CFG"; then echo "sshd -t failed after the AcceptEnv edit; restoring"; cp -a "$CP_BACKUP$(dirname "$CFG")/." "$(dirname "$CFG")/"; return 1; fi
}
if [[ -z $ae_bad ]]; then ok "AcceptEnv passes no library or interpreter variables"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "AcceptEnv lets clients set: $ae_bad"
else fix "take library/interpreter variables out of AcceptEnv ($ae_bad)" ae_fix && is_apply && RELOAD=1; fi

section "Other values in effect (report only)"
for k in passwordauthentication kbdinteractiveauthentication pubkeyauthentication usepam port listenaddress allowusers denyusers allowgroups authorizedkeysfile; do
  v=$(effective "$k"); [[ -n $v ]] && info "$k $v"
done
[[ $(effective usepam) == no ]] && report "UsePAM is no - the password policy does not apply to SSH logins"
ak=$(effective authorizedkeysfile)
[[ -n $ak && $ak != .ssh/authorized_keys* ]] && report "AuthorizedKeysFile is '$ak' (not the default .ssh/authorized_keys) - a planted key file?"
for k in /etc/ssh/ssh_host_*_key; do [[ -f $k ]] || continue; m=$(file_mode "$k"); (( 8#$m & 8#077 )) && report "$k is mode $m (80-permissions.sh sets 600)"; done

# sshd_flags in rc.conf (or rc.conf.d/sshd, rc.conf.local) with -o options override sshd_config on the command line,
# where neither sshd -T on the file nor a reader of sshd_config sees them (sshd(8): -o on the command line wins).
RESTART=0
for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/sshd; do
  [[ -f $f ]] || continue
  v=$(sysrc -f "$f" -n sshd_flags 2>/dev/null)
  if [[ $v == *-o* || $v == *-f* ]]; then
    fix "$f: sshd_flags=\"$v\" cleared (sshd takes its settings from $CFG alone)" sysrc -f "$f" sshd_flags="" && is_apply && RESTART=1
  elif [[ -n $v ]]; then info "$f: sshd_flags=\"$v\""; fi
done
if (( RESTART )) && svc_running "$RC"; then
  if "$SSHD" -t -f "$CFG" 2>>"$CP_LOG"; then fix "restart sshd so it starts without the old command-line options" service "$RC" restart; RELOAD=0
  else err "sshd -t fails - sshd NOT restarted"; fi
fi
if (( RELOAD )); then
  if "$SSHD" -t -f "$CFG" 2>>"$CP_LOG"; then
    if svc_running "$RC"; then fix "reload sshd so the new settings take effect" service "$RC" reload
    else info "sshd is not running right now; new settings apply when it starts"; fi
  else
    err "sshd -t fails - sshd NOT reloaded. Restore with: cp -Rp $CP_BACKUP$(dirname "$CFG")/. $(dirname "$CFG")/"
  fi
fi
cp_done
