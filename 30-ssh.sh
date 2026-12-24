#!/usr/bin/env bash
# 30-ssh.sh - OpenSSH server settings. Catalog: "SSH".
# Never stops or removes sshd. Every edit is validated with "sshd -t" before it replaces the real file.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "SSH" "$@"

CFG=/etc/ssh/sshd_config
if [[ ! -f $CFG ]] || ! command -v sshd >/dev/null; then
  if is_protected_service ssh; then report "sshd is a required service but openssh-server is not installed - add openssh-server to INSTALL_PACKAGES"
  else ok "OpenSSH server is not installed; nothing to do"; fi
  cp_done; exit 0
fi
is_protected_service ssh || report "sshd is installed but not in REQUIRED_SERVICES - 50-services.sh will ask whether to disable it; settings are hardened anyway"

effective() { sshd -T 2>/dev/null | awk -v k="${1,,}" '$1==k {print $2; exit}'; }
file_value() { awk -v k="${1,,}" 'tolower($1)=="match"{exit} tolower($1)==k {print tolower($2); exit}' "$2"; }
sshd_check() { sshd -t -f "$1"; }

apply_setting() { # Key value : edit main file (validated), then any drop-in that still overrides it
  local k=$1 v=$2 tmp d
  tmp=$(mktemp) || return 1
  ssh_set_in "$CFG" "$k" "$v" >"$tmp" || { rm -f "$tmp"; return 1; }
  if ! sshd_check "$tmp"; then rm -f "$tmp"; echo "sshd -t rejected the edited config; $CFG left unchanged"; return 1; fi
  backup_file "$CFG"; put_back "$tmp" "$CFG"
  for d in /etc/ssh/sshd_config.d/*.conf; do
    [[ -f $d ]] || continue
    [[ -n $(file_value "$k" "$d") && $(file_value "$k" "$d") != "${v,,}" ]] || continue
    backup_file "$d"
    tmp=$(mktemp); ssh_set_in "$d" "$k" "$v" >"$tmp" && put_back "$tmp" "$d" || { rm -f "$tmp"; return 1; }
    if ! sshd -t; then echo "sshd -t failed after editing $d; restoring it"; cp -a "$CP_BACKUP$d" "$d"; return 1; fi
  done
  sshd -t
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
# MaxStartups start:rate:full - how many unauthenticated connections may wait. A limit looser than the stock
# 10:30:100 (start above 10 or full above 100) lets connections pile up before login; it goes back to 10:30:100.
want_maxstartups() {
  local ev s f; ev=$(effective maxstartups)
  IFS=: read -r s _ f <<<"$ev"; f=${f:-$s}
  if [[ $s =~ ^[0-9]+$ && $f =~ ^[0-9]+$ ]] && (( s <= 10 && f <= 100 )); then ok "MaxStartups ${ev:-default}"; return; fi
  want MaxStartups 10:30:100 "$1"
}
# LogLevel: QUIET, FATAL and ERROR hide failed logins; INFO (the default) or VERBOSE/DEBUG are kept as they are.
want_loglevel() {
  local ev; ev=$(effective loglevel)
  # sshd -T can fail (then nothing is "in effect"): the main file's own value counts then.
  [[ -n $ev ]] || ev=$(file_value loglevel "$CFG")
  # sshd -T prints QUIET as SILENT.
  case ${ev,,} in quiet|silent|fatal|error) want LogLevel INFO "$1" ;; *) ok "LogLevel ${ev:-default}" ;; esac
}

# want_without Key ERE source: a list setting (Ciphers, MACs, KexAlgorithms) loses the algorithms the ERE matches;
# the rest of the list in effect stays in its order. Nothing changes when none of them is in effect.
want_without() {
  local k=$1 re=$2 src=$3 ev nv
  ev=$(effective "$k"); [[ -n $ev ]] || return 0
  nv=$(tr ',' '\n' <<<"$ev" | grep -Ev "$re" | paste -sd, -)
  if [[ $nv == "$ev" ]]; then ok "$k: none of the weak ones in effect"; return; fi
  [[ -n $nv ]] || { report "$k: every algorithm in effect is weak ($ev) - left alone"; return; }
  want "$k" "$nv" "$src"
}

section "Settings"
# SSH_ROOT_LOGIN: "no" (default), or "prohibit-password" when the README says a device/service signs in as root with
# a key (a blind practice image had a dome controller doing that; "no" would have locked it out).
case ${SSH_ROOT_LOGIN:-no} in no|prohibit-password|without-password) ;; *) report "SSH_ROOT_LOGIN '${SSH_ROOT_LOGIN}' is not no/prohibit-password - using no"; SSH_ROOT_LOGIN=no ;; esac
want PermitRootLogin "${SSH_ROOT_LOGIN:-no}" "answer keys"
want PermitEmptyPasswords no "OpenSSH default; not in the keys, untested for score"
if [[ ${SSH_EXTRA,,} != no ]]; then
  # Drop-ins in sshd_config.d are read first and win; apply_setting edits them too.
  want PermitUserEnvironment no "CIS: users' own ~/.ssh/environment could set LD_PRELOAD for sshd's child"
  want PermitUserRC no "sshd_config(5): sshd runs each user's own ~/.ssh/rc at every login; one planted there runs on every SSH login"
  want ExposeAuthInfo no "OpenSSH default: no file in the session tells programs which key or method the user logged in with"
  want PrintLastLog yes "OpenSSH default: every login shows the last one, so a user sees a login that was not theirs"
  want UsePAM yes "Debian/Ubuntu default; without PAM the password and lockout rules do not apply to SSH"
  want MaxAuthTries 3 "CIS allows at most 4; 3 leaves fewer guesses per connection"
  want HostbasedAuthentication no "CIS"
  want IgnoreRhosts yes "CIS"
  want HostbasedUsesNameFromPacketOnly no "OpenSSH default: the client's own claim of its host name is never trusted"
  want StrictModes yes "OpenSSH default (sshd refuses keys in files or homes others can write)"
  want X11Forwarding no "CIS (a README asks only rarely for X11 over SSH: then SSH_EXTRA=no)"
  want X11UseLocalhost yes "OpenSSH default: a forwarded X11 display listens on the loopback address only"
  want_at_most LoginGraceTime 60 "CIS: at most 60 s to log in, so unauthenticated connections cannot pile up"
  want_maxstartups "CIS: MaxStartups 10:30:60 or the stock 10:30:100"
  want_at_most MaxSessions 4 "sessions per connection (CIS: 10 or less); 4 keeps one stolen login from opening many shells"
  want_at_most ClientAliveCountMax 3 "CIS: an unresponsive client is dropped after at most 3 missed keep-alives"
  # RequiredRSASize (OpenSSH 9.1+; sshd -T prints it only where it exists): RSA keys shorter than 2048 bits are refused.
  rsa=$(effective requiredrsasize)
  if [[ $rsa =~ ^[0-9]+$ ]] && (( rsa < 2048 )); then want RequiredRSASize 2048 "NIST SP 800-131A: RSA keys under 2048 bits are too weak"
  elif [[ -n $rsa ]]; then ok "RequiredRSASize $rsa"; fi
  want_at_most ClientAliveInterval 300 "CIS: sshd checks an idle client every 300 s or less (0, the default, never checks)"
  want_loglevel "CIS: LogLevel INFO or VERBOSE, so failed logins stay in the log"
  # CBC-mode ciphers (plaintext recovery attacks), RC4 and 3DES; MD5 and truncated MACs; SHA-1 Diffie-Hellman groups.
  want_without Ciphers 'cbc|arcfour|3des' "CIS: no CBC, RC4 or 3DES ciphers"
  want_without MACs 'md5|-96' "CIS: no MD5 or truncated MACs"
  want_without KexAlgorithms 'group1-sha1|group14-sha1|group-exchange-sha1' "CIS: no SHA-1 key exchange"
fi
# SSH_FORWARDING="no" (default): nobody tunnels traffic through this machine (a practice README said so and scored
# AllowTcpForwarding and GatewayPorts). Set it to "yes" only when the README needs port forwarding or tunnels.
SSH_FORWARDING=${SSH_FORWARDING:-no}
if [[ ${SSH_FORWARDING,,} != yes ]]; then
  want AllowTcpForwarding no "CIS; scored on a practice image"
  want GatewayPorts no "forwarded ports open to other hosts; scored on a practice image"
  want PermitTunnel no "tun devices over SSH: a VPN into the network"
  want AllowStreamLocalForwarding no "Unix-socket forwarding"
  want AllowAgentForwarding no "an agent forwarded here lets root here use the caller's keys elsewhere"
  want DisableForwarding yes "the one switch for every kind of forwarding (OpenSSH 7.4+, sshd_config(5))"
  want PermitOpen none "no forwarded connection to any other machine, even where a Match block allows forwarding"
  want PermitListen none "no listening port opened for others through SSH (OpenSSH 7.8+)"
fi

# AuthorizedKeysFile with an extra location (a hidden key store outside the users' .ssh) - back to the default.
section "Authorized keys locations"
akf_bad() { awk 'tolower($1)=="match"{exit} tolower($1)=="authorizedkeysfile"{for(i=2;i<=NF;i++) if ($i !~ /^(%h\/)?\.ssh\/authorized_keys2?$/ && $i != "none") {print; exit}}' "$1"; }
akf_fix() {
  local f t
  for f in "$CFG" /etc/ssh/sshd_config.d/*.conf; do
    [[ -f $f && -n $(akf_bad "$f") ]] || continue
    backup_file "$f"; t=$(mktemp) || return 1
    # The default is written out, not only the bad line commented out, so the file itself says where keys are read.
    awk 'tolower($1)=="authorizedkeysfile" && !m {print "# disabled by cp scripts: " $0; if (!w) print "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2"; w=1; next} tolower($1)=="match"{m=1} {print}' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
  done
  if ! sshd -t; then echo "sshd -t failed after the AuthorizedKeysFile edit; restoring"; cp -a "$CP_BACKUP/etc/ssh/." /etc/ssh/; return 1; fi
}
bad=""; for f in "$CFG" /etc/ssh/sshd_config.d/*.conf; do [[ -f $f ]] && l=$(akf_bad "$f") && [[ -n $l ]] && bad+="$f: $l; "; done
if [[ -z $bad ]]; then ok "AuthorizedKeysFile uses only the users' own .ssh/authorized_keys"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "AuthorizedKeysFile has an extra location: $bad"
else fix "AuthorizedKeysFile back to the default (extra key location: $bad)" akf_fix && is_apply && RELOAD=1; fi

# AuthorizedKeysCommand that runs a program no package installed asks an unknown helper for login keys.
section "AuthorizedKeysCommand"
akc=$(sshd -T 2>/dev/null | awk '$1=="authorizedkeyscommand"{print $2; exit}')
akc_prog=${akc%% *}
if [[ -z $akc || $akc == none ]]; then ok "AuthorizedKeysCommand is none"
elif [[ -n $akc_prog && -e $akc_prog ]] && is_pkg_file "$akc_prog"; then ok "AuthorizedKeysCommand runs $akc_prog (package $(pkg_owner "$akc_prog"))"
else
  report "AuthorizedKeysCommand runs ${akc_prog:-$akc}, which no package installed"
  akc_fix() {
    local f t
    for f in "$CFG" /etc/ssh/sshd_config.d/*.conf; do
      [[ -f $f ]] || continue
      grep -Eiq '^[[:space:]]*AuthorizedKeysCommand' "$f" || continue
      backup_file "$f"; t=$(mktemp) || return 1
      awk 'tolower($1)=="authorizedkeyscommand" || tolower($1)=="authorizedkeyscommanduser" {print "# disabled by cp scripts: " $0; next} {print}' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    done
    if ! sshd -t; then echo "sshd -t failed after the AuthorizedKeysCommand edit; restoring"; cp -a "$CP_BACKUP/etc/ssh/." /etc/ssh/; return 1; fi
  }
  if [[ ${SSH_EXTRA,,} == no ]]; then :
  else fix "comment out AuthorizedKeysCommand ${akc_prog:-$akc} (from no package)" akc_fix && is_apply && RELOAD=1; fi
fi

# AcceptEnv: names a client may set in the session. Library and interpreter variables (LD_PRELOAD, PYTHONPATH,
# BASH_ENV, ...) run the client's own code in a login limited to one command; they are taken out (lib/common.sh).
section "AcceptEnv"
ae_bad=""; ae_files=()
for f in "$CFG" /etc/ssh/sshd_config.d/*.conf; do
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
  if ! sshd -t; then echo "sshd -t failed after the AcceptEnv edit; restoring"; cp -a "$CP_BACKUP/etc/ssh/." /etc/ssh/; return 1; fi
}
if [[ -z $ae_bad ]]; then ok "AcceptEnv passes no library or interpreter variables"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "AcceptEnv lets clients set: $ae_bad"
else fix "take library/interpreter variables out of AcceptEnv ($ae_bad)" ae_fix && is_apply && RELOAD=1; fi

# Weak lines the settings above cannot reach: inside a Match block (they win for the users or addresses it names), and
# outdated algorithms in a Ciphers, MACs, KexAlgorithms or key algorithm line. sshd -t checks the result. Option SSH_EXTRA.
section "Match blocks"
ssh_weak_files=(); for f in "$CFG" /etc/ssh/sshd_config.d/*.conf; do [[ -f $f && -n $(ssh_weak_stream "$f" match | diff - "$f") ]] && ssh_weak_files+=("$f"); done
ssh_weak_fix() {
  local f; undo_save "${ssh_weak_files[@]}" || return 1
  for f in "${ssh_weak_files[@]}"; do edit_file_with "$f" ssh_weak_stream "$f" match || { undo_back "${ssh_weak_files[@]}"; return 1; }; done
  sshd -t && { undo_drop; return 0; }
  echo "sshd -t failed after the edit; restoring"; undo_back "${ssh_weak_files[@]}"; return 1
}
if (( ${#ssh_weak_files[@]} == 0 )); then ok "no Match block lets root or an empty password in"
else
  l=$(for f in "${ssh_weak_files[@]}"; do ssh_weak_stream "$f" match | diff - "$f" | sed -n 's/^> *//p'; done | cut -c1-120 | tr '\n' ';')
  if [[ ${SSH_EXTRA,,} == no ]]; then report "weak lines in ${ssh_weak_files[*]}: $l"
  else fix "${ssh_weak_files[*]}: weak lines in Match blocks taken out ($l)" ssh_weak_fix && is_apply && RELOAD=1; fi
fi

if grep -Eiq '^[[:space:]]*Match[[:space:]]' "$CFG"; then
  report "$CFG has Match blocks - settings inside them can override the above for some users; read them:"
  sed -n '/^[[:space:]]*[Mm]atch[[:space:]]/,$p' "$CFG" | sed 's/^/      /' | tee -a "$CP_LOG"
fi

section "Other values in effect (report only - change by hand if the README or your checklist says so)"
for k in passwordauthentication pubkeyauthentication x11forwarding maxauthtries usepam permituserenvironment hostbasedauthentication ignorerhosts port allowusers denyusers; do
  v=$(effective "$k"); [[ -n $v ]] && info "$k $v"
done
[[ $(effective usepam) == no ]] && report "UsePAM is no - password and lockout policy do not apply to SSH logins"
[[ $(effective permituserenvironment) == yes ]] && report "PermitUserEnvironment is yes"
[[ $(effective hostbasedauthentication) == yes ]] && report "HostbasedAuthentication is yes"
[[ $(effective ignorerhosts) == no ]] && report "IgnoreRhosts is no"

if (( RELOAD )); then
  if sshd -t 2>>"$CP_LOG"; then
    if systemctl is-active --quiet ssh; then
      fix "reload sshd so the new settings take effect" systemctl reload ssh
    else
      info "sshd is not running right now (on Ubuntu 24.04 it starts on demand from ssh.socket); new settings apply at next start"
    fi
  else
    err "sshd -t fails - sshd NOT reloaded. Restore with: cp -a $CP_BACKUP/etc/ssh/. /etc/ssh/"
  fi
fi
section "SSH client settings (ssh_config, users' ~/.ssh/config)"
# A LocalCommand runs a program each time someone connects out with ssh; a ProxyCommand from no package runs one in
# its place. Both are ways to keep code running at every login; ssh_client_stream (lib/common.sh) has the rules.
cf=(); for f in /etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf; do [[ -f $f ]] && cf+=("$f"); done
for h in $(awk -F: '$6 ~ "^/(home|root)" {print $6}' /etc/passwd | sort -u) /root; do [[ -f $h/.ssh/config ]] && cf+=("$h/.ssh/config"); done
nc=0
for f in "${cf[@]}"; do
  cmp -s <(ssh_client_stream "$f") "$f" && continue
  nc=$((nc+1))
  diff <(ssh_client_stream "$f") "$f" | grep '^>' | sed "s|^> |      $f: |" | tee -a "$CP_LOG"
  if [[ ${SSH_CLIENT_FIX:-yes} == [Nn][Oo] ]]; then report "$f: LocalCommand/ProxyCommand left (SSH_CLIENT_FIX=no)"
  elif forensics_gate "edit $f"; then fix "$f: LocalCommand off, ProxyCommand from no package commented out" edit_file_with "$f" ssh_client_stream "$f"; fi
done
(( nc )) || ok "no ssh client config runs a LocalCommand or a ProxyCommand from no package"
cp_done
