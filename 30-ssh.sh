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

# ---------- the files, the options and the values in effect ----------
# sshd reads "Key value", "Key=value" and values in quotes. Every awk below splits a line with AWK_LINE: a[1] the key, k the
# key in lower case, a[2..n] the values without quotes (and without the CR of a file written on Windows, which sshd ignores too).
AWK_LINE='{ t = $0; sub(/^[ \t]+/, "", t); gsub(/"/, "", t); sub(/[ \t\r]+$/, "", t); n = split(t, a, /[ \t=]+/); k = tolower(a[1]) }'
ssh_conf_files() { # sshd_config first, then the drop-ins and every file an Include line names, also from inside such a file
  local q=("$CFG") f g pat i seen=" "
  for f in /etc/ssh/sshd_config.d/*.conf; do q+=("$f"); done
  for ((i = 0; i < ${#q[@]} && i < 200; i++)); do
    f=${q[i]}; g=$(readlink -f -- "$f") || continue
    [[ -f $f && $seen != *" $g "* ]] || continue
    is_protected_path "$f" && continue
    seen+="$g "; printf '%s\n' "$f"
    while read -r pat; do
      [[ $pat == /* ]] || pat=/etc/ssh/$pat
      for g in $pat; do q+=("$g"); done   # unquoted: Include takes wildcards
    done < <(awk "$AWK_LINE"' k == "include" { for (i = 2; i <= n && a[i] !~ /^#/; i++) print a[i] }' "$f")
  done
}
mapfile -t SSHF < <(ssh_conf_files)
same_text() { cmp -s "$1" <(awk 1 "$2"); }   # filter output, FILE: nothing was changed (a last line without its newline is no change)
file_value() { awk -v key="${1,,}" "$AWK_LINE"' k == "match" { exit } k == key { print tolower(a[2]); exit }' "$2"; }
conf_value() { local f v; for f in "${SSHF[@]:1}" "$CFG"; do v=$(file_value "$1" "$f"); [[ -n $v ]] && { echo "$v"; return; }; done; }
# Options in /etc/default/ssh (SSHD_OPTS) win over every file; -o and -p are passed on, so that sshd -T shows what the service does.
SDEF=/etc/default/ssh
opts_words() { # one option word per line: systemd takes the outer quotes off and splits the rest at spaces, quoted words stay whole
  local o; o=$(sed -nE "/^[[:space:]]*SSHD_OPTS=/{ s///; t r; :r; s/^\"(.*)\"[[:space:]]*$/\1/; t e; s/^'(.*)'[[:space:]]*$/\1/; b p; :e; s/\\\\([\"\\\\])/\1/g; :p; p }" "$SDEF" 2>/dev/null | tail -1)
  o=$(xargs printf '%s\n' 2>/dev/null <<<"$o") && grep . <<<"$o"   # nothing when a quote is left open: that line is not touched
}
opts_load() {
  local w i; SOPTS=(); mapfile -t w < <(opts_words)
  for ((i = 0; i < ${#w[@]}; i++)); do case ${w[i]} in -o|-p) SOPTS+=("${w[i]}" "${w[i+1]:-}"); i=$((i+1)) ;; -o*|-p*) SOPTS+=("${w[i]}") ;; esac; done
}
opts_load
sshd_T() { sshd -T "${SOPTS[@]}" 2>/dev/null; }
# Without an answer from sshd -T (see "sshd can check its settings") the files are read, so a weak value is not called a default.
effective() { local o; o=$(sshd_T); if [[ -n $o ]]; then awk -v k="${1,,}" '$1 == k { print $2; exit }' <<<"$o"; else conf_value "$1"; fi; }
sshd_check() { sshd -t -f "$1"; }

# edit_checked FILE FUNCTION ARGS...: edit_file_with, undone when sshd -t refuses the result. Only this edit is undone: the
# backup folder has the file as it was before the whole run, and copying that back would take the earlier fixes away.
edit_checked() {
  local f=$1; shift
  undo_save "$f" || return 1
  if edit_file_with "$f" "$@" && sshd -t; then undo_drop; return 0; fi
  echo "sshd -t failed after editing $f; restoring it"; undo_back "$f"; return 1
}
apply_setting() { # Key value : edit main file (validated), then any other file sshd reads that still overrides it
  local k=$1 v=$2 tmp d fv
  tmp=$(mktemp) || return 1
  ssh_set_in "$CFG" "$k" "$v" >"$tmp" || { rm -f "$tmp"; return 1; }
  if ! sshd_check "$tmp"; then rm -f "$tmp"; echo "sshd -t rejected the edited config; $CFG left unchanged"; return 1; fi
  backup_file "$CFG"; put_back "$tmp" "$CFG" || return 1
  for d in "${SSHF[@]:1}"; do
    fv=$(file_value "$k" "$d"); [[ -n $fv && $fv != "${v,,}" ]] || continue
    edit_checked "$d" ssh_set_in "$d" "$k" "$v" || return 1
  done
  sshd -t
}

RELOAD=0
RESTART=0
# What each setting should be. Checked against sshd -T at the end, used for Match blocks that name everyone, and for SSHD_OPTS.
declare -A WANTED=() AT_MOST=()
same_value() { # key value: the value is as wanted (or stricter, where a maximum is wanted)
  local w=${WANTED[$1]} v=${2,,}
  [[ $v == without-password ]] && v=prohibit-password   # sshd -T prints the old name
  [[ $v == "$w" ]] && return 0
  [[ -n ${AT_MOST[$1]:-} && $v =~ ^[0-9]+$ ]] && (( v > 0 && v <= w ))
}
want() { # Key value source
  local k=$1 v=$2 src=$3 fv ev w
  w=${v,,}; [[ $w == without-password ]] && w=prohibit-password; WANTED[${k,,}]=$w
  fv=$(file_value "$k" "$CFG"); ev=$(effective "$k")
  if [[ -n $fv ]] && same_value "${k,,}" "$fv" && { [[ -z $ev ]] || same_value "${k,,}" "$ev"; }; then ok "$k $v"; return; fi
  fix "$k $v in $CFG (file: ${fv:-not set}, in effect: ${ev:-unknown}) [$src]" apply_setting "$k" "$v" && is_apply && RELOAD=1
}

# want_at_most Key max source: set Key to max only when the value in effect is unset, 0 (no limit) or larger, so a
# stricter value the README or the image already has is kept (LoginGraceTime 30 stays; CIS asks for 60 or less).
want_at_most() {
  local k=$1 m=$2 src=$3 ev; ev=$(effective "$k")
  WANTED[${k,,}]=$m; AT_MOST[${k,,}]=1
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
  ev=$(effective "$k"); [[ -n $ev && $ev != [+^-]* ]] || return 0   # a list that only adds or takes away: seen when sshd -T cannot answer
  nv=$(tr ',' '\n' <<<"$ev" | grep -Ev "$re" | paste -sd, -)
  if [[ $nv == "$ev" ]]; then ok "$k: none of the weak ones in effect"; return; fi
  [[ -n $nv ]] || { report "$k: every algorithm in effect is weak ($ev) - left alone"; return; }
  want "$k" "$nv" "$src"
}

# want_only Key ERE default source: a list setting keeps only the algorithms the ERE matches, the "-etm" ones first and otherwise in
# the order in effect; with none of them in effect it becomes DEFAULT. Taking out only the known weak ones left SHA-1 in the list
# (hmac-sha1, hmac-sha1-etm) and umac-64.
want_only() {
  local k=$1 re=$2 def=$3 src=$4 ev nv
  ev=$(effective "$k"); [[ -n $ev && $ev != [+^-]* ]] || return 0
  nv=$(tr ',' '\n' <<<"$ev" | grep -E "$re" | awk '/-etm@/ { print; next } { r[++n] = $0 } END { for (i = 1; i <= n; i++) print r[i] }' | paste -sd, -)
  [[ -n $nv ]] || nv=$def
  if [[ $nv == "$ev" ]]; then ok "$k: only strong ones in effect ($ev)"; return; fi
  want "$k" "$nv" "$src"
}
SSH_MACS_RE='^(hmac-sha2-(256|512)(-etm@openssh\.com)?|umac-128(-etm)?@openssh\.com)$'
SSH_MACS_DEF=hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,umac-128@openssh.com

# sshd -t and -T refuse to run while /run/sshd is missing (the service makes it only while it runs) or while every host key
# is open to others: then no setting at all could be written, and a required sshd that is stopped stayed as weak as it was.
if ! why=$(sshd -t 2>&1); then
  section "sshd can check its settings"
  [[ -d /run/sshd ]] || fix "create /run/sshd (sshd -t needs it; it is missing while the service is stopped)" install -d -m 755 /run/sshd
  for f in /etc/ssh/ssh_host_*_key; do
    [[ -f $f ]] && (( 8#$(stat -c %a "$f") & 8#077 )) && fix "$f: mode 600 (was $(stat -c %a "$f"): sshd refuses a host key others can read)" chmod 600 "$f"
  done
  # With a keyword sshd does not know it never starts again, so such a line can only go.
  bad_words() { sshd -t 2>&1 | sed -nE 's/^(\/.*)(:| )line ([0-9]+): Bad configuration option: .*/\3 \1/p' | tr -d '\r' | sort -u; }
  bad_words_off() { # "LINE FILE"...
    local x f; for x; do f=${x#* }; f=${f%:}; [[ -f $f ]] && ! is_protected_path "$f" || return 1; backup_file "$f"; sed -i --follow-symlinks "${x%% *}s/^/# disabled by cp scripts: /" "$f" || return 1; done
  }
  mapfile -t w < <(bad_words)
  (( ${#w[@]} )) && fix "comment out what sshd does not know and will not start with (line, file): $(printf '%s; ' "${w[@]}")" bad_words_off "${w[@]}" && is_apply && RELOAD=1
  if ! why=$(sshd -t 2>&1); then report "sshd -t fails, so the values in effect are unknown and only those in the files are judged: $(grep -v '^@' <<<"$why" | tail -2 | tr '\n' ' ')"; fi
fi

# An Include line of sshd_config that reads a file or folder from no package the README does not name: commented out when the
# README says sshd reads no other settings file (sshd -t checks it), else named with the weak lines there (lib/common.sh).
section "Include lines of $CFG"
include_lines sshd "sshd?|openssh|openssh-server|ssh server|ssh daemon" "$CFG" sshd "sshd -t" "$SSHD_WEAK_RE"
(( INCLUDE_OFF )) && is_apply && { mapfile -t SSHF < <(ssh_conf_files); RELOAD=1; }
(( INCLUDE_FOUND )) || ok "no Include line of $CFG reads a file from no package that the README does not name"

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
  want_maxstartups "CIS: MaxStartups 10:30:60 or the stock 10:30:100"
  readme_limit SSH_MAX_SESSIONS 4
  want_at_most MaxSessions "$LIMIT" "${LIMIT_SRC}sessions per connection (CIS: 10 or less); 4 keeps one stolen login from opening many shells"
  want_at_most ClientAliveCountMax 3 "CIS: an unresponsive client is dropped after at most 3 missed keep-alives"
  # RequiredRSASize (OpenSSH 9.1+; sshd -T prints it only where it exists): RSA keys shorter than 2048 bits are refused.
  rsa=$(effective requiredrsasize)
  if [[ $rsa =~ ^[0-9]+$ ]] && (( rsa < 2048 )); then want RequiredRSASize 2048 "NIST SP 800-131A: RSA keys under 2048 bits are too weak"
  elif [[ -n $rsa ]]; then ok "RequiredRSASize $rsa"; fi
  want_at_most ClientAliveInterval 300 "CIS: sshd checks an idle client every 300 s or less (0, the default, never checks)"
  want_loglevel "CIS: LogLevel INFO or VERBOSE, so failed logins stay in the log"
  # CBC-mode ciphers (plaintext recovery attacks), RC4 and 3DES; MACs other than SHA-2 and umac-128; SHA-1 Diffie-Hellman groups.
  want_without Ciphers 'cbc|arcfour|3des' "CIS: no CBC, RC4 or 3DES ciphers"
  want_only MACs "$SSH_MACS_RE" "$SSH_MACS_DEF" "CIS: the list keeps umac-128 and the SHA-2 ones (no MD5, SHA-1, 96-bit or umac-64), encrypt-then-MAC first"
  want_without KexAlgorithms 'group1-sha1|group14-sha1|group-exchange-sha1' "CIS: no SHA-1 key exchange"
  want_without HostKeyAlgorithms '^ssh-dss' "DSA keys are 1024 bits; OpenSSH switched them off in 7.0"
  want_without PubkeyAcceptedAlgorithms '^ssh-dss' "DSA keys are 1024 bits; OpenSSH switched them off in 7.0"
  # A CA that signs with ssh-rsa (SHA-1) or DSA: a forged certificate is within reach. OpenSSH 8.2 took ssh-rsa out of the default.
  want_without CASignatureAlgorithms '^ssh-(rsa|dss)$' "certificates signed with SHA-1 (ssh-rsa) or DSA are not trusted (OpenSSH 8.2+ default)"
fi
# SSH_FORWARDING="no" (default): nobody tunnels traffic through this machine (a practice README said so and scored
# AllowTcpForwarding and GatewayPorts). Set it to "yes" only when the README needs port forwarding or tunnels.
SSH_FORWARDING=${SSH_FORWARDING:-no}
if [[ ${SSH_FORWARDING,,} != yes ]]; then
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
    if [[ ${SSH_EXTRA,,} == no && $(effective x11forwarding) == yes ]]; then info "DisableForwarding not set: it would switch off X11 over SSH too, which SSH_EXTRA=no keeps"
    else want DisableForwarding yes "the one switch for every kind of forwarding (OpenSSH 7.4+, sshd_config(5))"; fi
    pkg_installed x2goserver && end_warn "x2goserver is installed but not in REQUIRED_SERVICES or INSTALL_PACKAGES: with SSH forwarding off no X2Go session opens"
  fi
fi

# A program or key helper no package installed, or a packaged shell, interpreter or file reader that is handed an unknown file.
# is_pkg_file tries a path with and without /usr, but not the file a link ends at: nc -> /usr/bin/nc.openbsd, which dpkg lists as
# /bin/nc.openbsd.
pkg_prog() { is_pkg_file "$1" || is_pkg_file "$(readlink -f -- "$1")"; }
akc_bad() { # COMMAND
  local w x p=0; read -ra w <<<"$1"
  [[ -e ${w[0]:-} ]] && pkg_prog "${w[0]}" || return 0
  case $(basename "$(readlink -f "${w[0]}")") in
    sh|bash|dash|rbash|ksh*|mksh*|zsh*|busybox|python*|perl*|ruby*|node*|php*|lua*|tclsh*|gawk|mawk|sed|env|cat|tac|head|tail|grep|cut|sort|dd|tee|find|xargs|curl|wget|nc.*|ncat|socat*|timeout|nice|nohup|setsid|sudo|runuser) ;;
    *) return 1 ;;
  esac
  for x in "${w[@]:1}"; do [[ $x == /* ]] || continue; [[ -e $x ]] && is_pkg_file "$x" || return 0; p=1; done
  (( ! p ))
}

# Options on sshd's command line win over the files ("-o PermitRootLogin=yes" in SSHD_OPTS undoes everything above). The ones that
# contradict a setting above go; -p and the like stay. The service has to restart to lose them.
section "sshd's command line (/etc/default/ssh, ssh.service)"
opts_drop() { # Key value: this -o option goes
  local k=${1,,}
  if [[ -n ${WANTED[$k]:-} ]]; then ! same_value "$k" "$2"; return; fi
  [[ ${SSH_EXTRA,,} != no ]] && case $k in authorizedkeysfile) [[ ! $2 =~ ^(%h/)?\.ssh/authorized_keys2?$ ]] ;; authorizedkeyscommand) [[ ${2,,} != none ]] && akc_bad "$2" ;; setenv|acceptenv) true ;; *) false ;; esac
}
opts_keep=(); opts_gone=(); opts_stores=""; mapfile -t w < <(opts_words)
for ((i = 0; i < ${#w[@]}; i++)); do
  o=${w[i]}; one=("$o")
  case $o in
    -o) i=$((i+1)); one+=("${w[i]:-}"); o=${w[i]:-} ;;
    -o*) o=${o#-o} ;;
    -f*) end_warn "$SDEF starts sshd with $o ${w[i+1]:-}: it reads that file and not $CFG. Take the option out of SSHD_OPTS unless the README asks for it"; opts_keep+=("$o"); continue ;;
    *) opts_keep+=("$o"); continue ;;
  esac
  [[ $o =~ ^[[:space:]]*([A-Za-z0-9]+)[[:space:]=]+(.*)$ ]] || { opts_keep+=("${one[@]}"); continue; }   # "Key=value" or "Key value"
  k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
  if opts_drop "$k" "$v"; then
    opts_gone+=("${one[@]}"); [[ ${k,,} == authorizedkeysfile ]] && opts_stores+="$v "
  else opts_keep+=("${one[@]}"); info "$SDEF gives sshd the option $o"; fi
done
opts_stream() {
  local x q=(); for x in "${opts_keep[@]}"; do [[ $x == *[[:space:]]* ]] && x="'$x'"; q+=("$x"); done
  NEW="${q[*]}" awk '/^[ \t]*SSHD_OPTS=/ { print "SSHD_OPTS=\"" ENVIRON["NEW"] "\""; next } { print }' "$SDEF"
}
if (( ${#opts_gone[@]} )); then
  sdef_old=$(cat "$SDEF")
  fix "$SDEF: ${opts_gone[*]} taken out of SSHD_OPTS (options there win over $CFG)" edit_file_with "$SDEF" opts_stream && is_apply && { RESTART=1; opts_load; }
else ok "no option in SSHD_OPTS undoes a setting above"; fi
unit=$(systemctl cat ssh 2>/dev/null); start=$(sed -nE 's/^ExecStart=[-@:+!]*(.+)/\1/p' <<<"$unit" | tail -1)
if [[ -n $start && ! $start =~ ^/usr/sbin/sshd(\ -[De])*(\ \$SSHD_OPTS)?$ ]]; then end_warn "ssh.service starts \"$start\", not the stock \"/usr/sbin/sshd -D \$SSHD_OPTS\": options there win over $CFG - read 'systemctl cat ssh'"; fi
grep -E '^EnvironmentFile=' <<<"$unit" | grep -qvE '^EnvironmentFile=-?/etc/default/ssh$' && end_warn "ssh.service reads options from another file too: $(grep -E '^EnvironmentFile=' <<<"$unit" | tr '\n' ' ')"

# AuthorizedKeysFile with an extra location (a hidden key store outside the users' .ssh) - back to the default.
section "Authorized keys locations"
AKF_STD='^(%h\/)?\.ssh\/authorized_keys2?$'
akf_extra() { # FILE [all]: the key stores outside .ssh it names for everyone (all: also those inside Match blocks)
  awk -v all="${2:-}" "$AWK_LINE"' k == "match" && !all { exit } k == "authorizedkeysfile" { for (i = 2; i <= n; i++) if (a[i] !~ /'"$AKF_STD"'/ && a[i] != "none") print a[i] }' "$1"
}
# The default is written out, not only the bad line commented out, so the file itself says where keys are read.
akf_stream() { awk "$AWK_LINE"' k == "match" { m = 1 } k == "authorizedkeysfile" && !m { print "# disabled by cp scripts: " $0; if (!w) print "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2"; w = 1; next } { print }' "$1"; }
akf_fix() { local f; for f in "${SSHF[@]}"; do [[ -z $(akf_extra "$f") ]] || edit_checked "$f" akf_stream "$f" || return 1; done; }
# Users the README says log in with a key (SSH_KEYS_KEEP) keep it when their key store is closed: their keys are added to their
# own .ssh. Only from a store nobody but root (or the user) could have written to; a planted one in a shared folder is not trusted.
store_safe() { # FILE USER: FILE and every folder above it belong to root or USER, and no group or other may write there
  local p o m; p=$(readlink -f -- "$1") || return 1
  while read -r o m < <(stat -c '%U %a' "$p"); do
    [[ $o == root || $o == "$2" ]] && (( (8#$m & 8#022) == 0 )) || return 1
    [[ $p == / ]] && return 0; p=$(dirname "$p")
  done
  return 1
}
new_keys() { # STORE HOME: the keys in STORE that HOME's own file does not have
  grep -vE '^[[:space:]]*(#|$)' "$1" | if [[ -s $2/.ssh/authorized_keys ]]; then grep -vxFf "$2/.ssh/authorized_keys"; else cat; fi
}
copy_keys() { # USER GROUP HOME STORE
  local k=$3/.ssh/authorized_keys n; n=$(new_keys "$4" "$3")
  [[ -d $3/.ssh ]] || install -d -m 700 -o "$1" -g "$2" "$3/.ssh" || return 1
  chmod go-w "$3/.ssh"   # sshd takes no key from a folder others can write
  [[ -f $k ]] && { backup_file "$k"; nl_end "$k"; }
  printf '%s\n' "$n" >>"$k" && chown "$1:$2" "$k" && chmod 600 "$k"
}
take_keys() {
  local u uid gid h pat f
  for u in "${SSH_KEYS_KEEP[@]}"; do
    IFS=: read -r _ _ uid gid _ h _ < <(getent passwd "$u") || continue
    while read -r pat; do
      f=${pat//%%/$'\1'}; f=${f//%u/$u}; f=${f//%U/$uid}; f=${f//%h/$h}; f=${f//$'\1'/%}; [[ $f == /* ]] || f=$h/$f
      [[ -s $f && -n $(new_keys "$f" "$h") ]] || continue
      if [[ -L $h/.ssh || -L $h/.ssh/authorized_keys ]] || ! store_safe "$f" "$u"; then
        end_warn "$u (SSH_KEYS_KEEP) has login keys in $f, which others could have written to, so they are not taken over: put the key the README means into $h/.ssh/authorized_keys by hand"
      else fix "$u keeps its login: $(new_keys "$f" "$h" | grep -c .) key(s) from $f added to $h/.ssh/authorized_keys" copy_keys "$u" "$gid" "$h" "$f"; fi
    done < <({ for f in "${SSHF[@]}"; do akf_extra "$f" all; done; tr -s ' "' '\n' <<<"$opts_stores" | grep -Ev "$AKF_STD|^(none)?$"; } | sort -u)   # also from a store named in SSHD_OPTS
  done
}
[[ ${SSH_EXTRA,,} == no ]] || take_keys
# A store named in a Match block may be how a README's sftp or service account signs in: it is closed there only when it lies in a
# temporary or hidden place or others can write to it. The rest is reported.
store_bad() { # PATTERN
  local p=${1#%h/}
  if [[ $p != /* ]]; then [[ /${p#.ssh/} == */.* ]]; return; fi
  case $p in /tmp/*|/var/tmp/*|/dev/shm/*|*/.*) return 0 ;; esac
  p=${p%%\%*}; while [[ ! -e $p ]]; do p=$(dirname "$p"); done
  ! store_safe "$p" "$(stat -L -c %U "$p")"
}
bad_stores=$'\n'; while read -r p; do store_bad "$p" && bad_stores+="$p"$'\n'; done < <(for f in "${SSHF[@]}"; do akf_extra "$f" all; done | sort -u)
bad=""; for f in "${SSHF[@]}"; do l=$(akf_extra "$f" | tr '\n' ' '); [[ -n $l ]] && bad+="$f: AuthorizedKeysFile ${l% }; "; done
if [[ -z $bad ]]; then ok "AuthorizedKeysFile uses only the users' own .ssh/authorized_keys"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "AuthorizedKeysFile has an extra location: $bad"
else fix "AuthorizedKeysFile back to the default (extra key location: $bad)" akf_fix && is_apply && RELOAD=1; fi

# AuthorizedKeysCommand that runs a program no package installed asks an unknown helper for login keys. So does a packaged
# shell, interpreter or file reader that is handed an unknown file ("/bin/cat /var/tmp/.keys").
section "AuthorizedKeysCommand"
AKC_CMD='function cmd(  c) { c = t; sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", c); gsub(/[ \t]+/, " ", c); return c }'
akc_list() { # FILE -> "g" (applies to everyone) or "m" (in a Match block), and the command
  awk "$AKC_CMD $AWK_LINE"' k == "match" { m = 1 } k == "authorizedkeyscommand" && tolower(a[2]) != "none" { print (m ? "m" : "g"), cmd() }' "$1"
}
akc_stream() { # FILE -> the bad commands commented out, with the AuthorizedKeysCommandUser line of their block
  BAD="$akc_cmds" GUSER="$akc_guser" awk "$AKC_CMD"'
    BEGIN { nb = split(ENVIRON["BAD"], b, "\n"); for (i = 1; i <= nb; i++) bad[b[i]] = 1; if (ENVIRON["GUSER"] != "") mark[0] = 1 }
    FNR == 1 { seg = 0 }'"$AWK_LINE"'
    k == "match" { seg++ }
    { hit = (k == "authorizedkeyscommand" && (cmd() in bad)); if (hit && seg) mark[seg] = 1 }
    NR == FNR { next }
    hit || (k == "authorizedkeyscommanduser" && (seg in mark)) { print "# disabled by cp scripts: " $0; next } { print }' "$1" "$1"
}
akc_cmds=""; akc_good=0; akc_guser=""; akc_n=0
while read -r where c; do
  [[ -n $c ]] || continue; akc_n=$((akc_n+1)); p=${c%% *}
  if akc_bad "$c"; then
    akc_cmds+="$c"$'\n'; [[ $where == g ]] && akc_guser=1
    if pkg_prog "$p"; then report "AuthorizedKeysCommand takes login keys from something no package installed: $c"; else report "AuthorizedKeysCommand runs $p, which no package installed"; fi
  else [[ $where == g ]] && akc_good=1; ok "AuthorizedKeysCommand runs $p (package $(pkg_owner "$p"))"; fi
done < <(for f in "${SSHF[@]}"; do akc_list "$f"; done | sort -u)
(( akc_good )) && akc_guser=""   # the user line still belongs to a command that stays
akc_fix() {
  local f d=()
  for f in "${SSHF[@]}"; do same_text <(akc_stream "$f") "$f" || d+=("$f"); done
  # All files in one step: sshd -t refuses a command without its user line, which can stand in another file.
  undo_save "${d[@]}" || return 1
  for f in "${d[@]}"; do edit_file_with "$f" akc_stream "$f" || { undo_back "${d[@]}"; return 1; }; done
  sshd -t && { undo_drop; return 0; }
  echo "sshd -t failed after the AuthorizedKeysCommand edit; restoring"; undo_back "${d[@]}"; return 1
}
if (( ! akc_n )); then ok "AuthorizedKeysCommand is none"
elif [[ -n $akc_cmds && ${SSH_EXTRA,,} != no ]]; then
  (( ${#SSH_KEYS_KEEP[@]} )) && end_warn "an AuthorizedKeysCommand from no package is switched off: check that ${SSH_KEYS_KEEP[*]} (SSH_KEYS_KEEP) still have their key in their own .ssh/authorized_keys"
  fix "comment out AuthorizedKeysCommand $(tr '\n' ';' <<<"${akc_cmds%$'\n'}") (from no package)" akc_fix && is_apply && RELOAD=1
fi

# AcceptEnv: names a client may set in the session. Library and interpreter variables (LD_PRELOAD, PYTHONPATH,
# BASH_ENV, ...) run the client's own code in a login limited to one command; they are taken out (lib/common.sh).
section "AcceptEnv"
ae_bad=""; ae_files=()
for f in "${SSHF[@]}"; do b=$(ssh_acceptenv_bad "$(ssh_acceptenv_names "$f")"); [[ -n $b ]] && { ae_bad+="$f: $b; "; ae_files+=("$f"); }; done
ae_fix() { local f; for f in "${ae_files[@]}"; do edit_checked "$f" ssh_acceptenv_stream "$f" "$(ssh_acceptenv_bad "$(ssh_acceptenv_names "$f")")" || return 1; done; }
if [[ -z $ae_bad ]]; then ok "AcceptEnv passes no library or interpreter variables"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "AcceptEnv lets clients set: $ae_bad"
else fix "take library/interpreter variables out of AcceptEnv ($ae_bad)" ae_fix && is_apply && RELOAD=1; fi

# SetEnv puts variables into every session without the client asking: the same names are taken out of it. PATH is only reported,
# since an administrator may set it here.
setenv_words() { # FILE names | FILE edit BAD-NAMES
  awk -v mode="$2" -v bad=" ${3:-} " '
    { t = $0; sub(/^[ \t]+/, "", t); k = t; sub(/[ \t=].*/, "", k) }
    tolower(k) != "setenv" { if (mode == "edit") print; next }
    { r = substr(t, length(k) + 1); sub(/^[ \t]*=?[ \t]*/, "", r); keep = ""; drop = 0
      while (r != "") {
        q = 0; for (i = 1; i <= length(r); i++) { c = substr(r, i, 1); if (c == "\"") q = !q; else if (!q && c ~ /[ \t]/) break }
        w = substr(r, 1, i - 1); r = substr(r, i); sub(/^[ \t]+/, "", r)
        name = w; gsub(/"/, "", name); sub(/=.*/, "", name)
        if (mode != "edit") print name; else if (index(bad, " " name " ")) drop = 1; else keep = keep " " w
      }
      if (mode != "edit") next
      if (!drop) { print; next }
      print "# disabled by cp scripts: " $0; if (keep != "") print "SetEnv" keep }' "$1"
}
se_bad() { ssh_acceptenv_bad "$(setenv_words "$1" names | tr '\n' ' ')" | tr ' ' '\n' | grep -vx PATH | paste -sd' ' -; }
se=""; se_files=()
for f in "${SSHF[@]}"; do
  b=$(se_bad "$f"); [[ -n $b ]] && { se+="$f: $b; "; se_files+=("$f"); }
  setenv_words "$f" names | grep -qx PATH && report "$f: SetEnv sets PATH for every SSH login - does the README ask for that?"
done
se_fix() { local f; for f in "${se_files[@]}"; do edit_checked "$f" setenv_words "$f" edit "$(se_bad "$f")" || return 1; done; }
if [[ -z $se ]]; then ok "SetEnv sets no library or interpreter variables"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "SetEnv sets in every session: $se"
else fix "take library/interpreter variables out of SetEnv ($se)" se_fix && is_apply && RELOAD=1; fi

# Logins by certificate: whoever holds the CA key can sign one for any account. A README may want them, so they are only reported.
for f in "${SSHF[@]}"; do
  while IFS= read -r l; do end_warn "$f: $l - lets logins in without a key in the user's own .ssh. Comment it out if the README does not mention SSH certificates"; done < <(
    awk "$AWK_LINE"' k ~ /^(trustedusercakeys|authorizedprincipalsfile|authorizedprincipalscommand)$/ && tolower(a[2]) != "none" { print t }' "$f")
done

# Weak lines the settings above cannot reach: inside a Match block they win for the users or addresses it names. Taken out there:
# PermitRootLogin yes, PermitEmptyPasswords yes, key stores others can write to; and in a block that matches everyone ("Match all",
# "Match User *") every line that contradicts a setting above. sshd -t checks the result. Option SSH_EXTRA.
section "Match blocks"
match_stream() {
  local k t=""; for k in "${!WANTED[@]}"; do t+="$k=${WANTED[$k]}${AT_MOST[$k]:+ max}"$'\n'; done
  TABLE="$t" STORES="$bad_stores" awk '
    BEGIN {
      nt = split(ENVIRON["TABLE"], l, "\n")
      for (i = 1; i <= nt; i++) { p = index(l[i], "="); if (!p) continue; y = substr(l[i], 1, p - 1); x = substr(l[i], p + 1); if (sub(/ max$/, "", x)) max[y] = 1; want[y] = x }
    }'"$AWK_LINE"'
    k == "match" {
      m = 1; u = tolower(t); gsub(/[ \t=]+/, " ", u)
      all = (u ~ /^match( (all|(user|group|host|address|localaddress) (\*|0\.0\.0\.0\/0|0\.0\.0\.0\/0,::\/0|::\/0,0\.0\.0\.0\/0)))+$/)
      print; next
    }
    !m || k ~ /^#/ { print; next }
    {
      v = tolower(a[2]); if (v == "without-password") v = "prohibit-password"
      bad = (k ~ /^(permitrootlogin|permitemptypasswords)$/ && v == "yes")
      if (k == "authorizedkeysfile") for (i = 2; i <= n; i++) if (a[i] !~ /'"$AKF_STD"'/ && a[i] != "none" && (all || index(ENVIRON["STORES"], "\n" a[i] "\n"))) bad = 1
      if (all && (k in want) && v != want[k] && !((k in max) && v ~ /^[0-9]+$/ && v + 0 > 0 && v + 0 <= want[k] + 0)) bad = 1
      if (bad) print "# disabled by cp scripts: " $0; else print
    }' "$1"
}
ssh_weak_files=(); for f in "${SSHF[@]}"; do same_text <(match_stream "$f") "$f" || ssh_weak_files+=("$f"); done
ssh_weak_fix() { local f; for f in "${ssh_weak_files[@]}"; do edit_checked "$f" match_stream "$f" || return 1; done; }
if (( ${#ssh_weak_files[@]} == 0 )); then ok "no Match block lets root or an empty password in"
else
  l=$(for f in "${ssh_weak_files[@]}"; do match_stream "$f" | diff - <(awk 1 "$f") | sed -n 's/^> *//p'; done | cut -c1-120 | tr '\n' ';')
  if [[ ${SSH_EXTRA,,} == no ]]; then report "weak lines in ${ssh_weak_files[*]}: $l"
  else fix "${ssh_weak_files[*]}: weak lines in Match blocks taken out ($l)" ssh_weak_fix && is_apply && RELOAD=1; fi
fi
for f in "${SSHF[@]}"; do
  while read -r p; do
    end_warn "$f: a Match block reads login keys from $p, not from the users' own .ssh - left alone, since a README may need it: read the keys there"
  done < <(if [[ ${SSH_EXTRA,,} == no ]]; then cat "$f"; else match_stream "$f"; fi | awk "$AWK_LINE"' k == "match" { m = 1 } m && k == "authorizedkeysfile" { for (i = 2; i <= n; i++) if (a[i] !~ /'"$AKF_STD"'/ && a[i] != "none") print a[i] }' | sort -u)
  grep -Eiq '^[[:space:]]*Match[[:space:]=]' "$f" || continue
  [[ ${WANTED[permitrootlogin]} == no ]] && awk "$AWK_LINE"' k == "match" { m = 1 } m && k == "permitrootlogin" && tolower(a[2]) !~ /^(no|yes)$/ { r = 1 } END { exit !r }' "$f" &&
    end_warn "$f: a Match block lets root in with a key - set PermitRootLogin no there unless the README names that login"
  report "$f has Match blocks - settings inside them can override the above for some users; read them:"
  awk "$AWK_LINE"' k == "match" { m = 1 } m' "$f" | sed 's/^/      /' | tee -a "$CP_LOG"
done

# Logins by certificate (sshd_config(5)): every key in the TrustedUserCAKeys file may sign a login for any account, and every
# name in a user's AuthorizedPrincipalsFile is a certificate principal that logs in as that user. The README names the CA and
# the principals, so more than one CA key and principals other than the account's own name are reported.
section "Certificate authorities and principals"
ca=$(effective trustedusercakeys)
if [[ -n $ca && $ca != none && -f $ca ]]; then
  n=$(grep -cvE '^[[:space:]]*(#|$)' "$ca")
  if (( n > 1 )); then end_warn "$ca (TrustedUserCAKeys) holds $n CA keys: each one may sign a login for any account - keep only the CA the README names: $(grep -vE '^[[:space:]]*(#|$)' "$ca" | awk '{ print $1, $NF }' | paste -sd';' -)"
  else ok "TrustedUserCAKeys $ca holds one CA key"; fi
fi
if grep -isqE '^[[:space:]]*AuthorizedPrincipalsFile[[:space:]=]+[^[:space:]]' "${SSHF[@]}"; then
  while IFS=: read -r u _ uid _ _ h sh; do
    [[ $sh == *nologin || $sh == */false ]] && continue
    p=$(sshd -T "${SOPTS[@]}" -C "user=$u,host=,addr=" 2>/dev/null | awk '$1 == "authorizedprincipalsfile" { print $2; exit }')
    [[ -n $p && $p != none ]] || continue
    p=${p//%%/$'\1'}; p=${p//%u/$u}; p=${p//%U/$uid}; p=${p//%h/$h}; p=${p//$'\1'/%}; [[ $p == /* ]] || p=$h/$p
    [[ -f $p ]] || continue
    x=$(grep -vE '^[[:space:]]*(#|$)' "$p" | awk '{ print $NF }' | grep -vxF -- "$u" | paste -sd' ' -)
    [[ -n $x ]] && end_warn "$p (AuthorizedPrincipalsFile of $u): certificates for $x log in as $u - keep only the principals the README names"
  done < <(getent passwd)
fi

# sshd keeps the first value it reads, and the drop-ins in sshd_config.d come before the rest of $CFG: one from no package that
# switches the revocation list off (RevokedKeys none) wins over the list $CFG names. Such lines are commented out.
section "Drop-ins read before $CFG"
rk_stream() { awk "$AWK_LINE"' k == "match" { m = 1 } !m && k == "revokedkeys" && tolower(a[2]) == "none" { print "# disabled by cp scripts (switched the revocation list off): " $0; next } { print }' "$1"; }
rk_files=(); for f in "${SSHF[@]:1}"; do is_pkg_file "$f" && continue; same_text <(rk_stream "$f") "$f" || rk_files+=("$f"); done
rk_fix() { local f; for f in "${rk_files[@]}"; do edit_checked "$f" rk_stream "$f" || return 1; done; }
if (( ${#rk_files[@]} == 0 )); then ok "no drop-in switches the key revocation list off"
elif [[ ${SSH_EXTRA,,} == no ]]; then report "RevokedKeys none in ${rk_files[*]}: revoked keys log in again"
else fix "comment out RevokedKeys none in ${rk_files[*]} (revoked keys would log in again)" rk_fix && is_apply && RELOAD=1; fi

# A Match block read before a group's one can free a member of that group from its ChrootDirectory or ForceCommand: in Match
# blocks too the first value counts. sshd -T -C user=NAME says what each member gets. The line that frees the member, in a block
# that names the user, is commented out when sshd -T then gives the group's value; otherwise it is reported. SSH_MATCH_FREE lists
# the accounts a README lets out.
section "Match blocks that free a member from a group's chroot or forced command"
mg_lines() { # FILE -> "group<TAB>key<TAB>value" for ChrootDirectory/ForceCommand in a "Match Group LIST" block
  awk "$AWK_LINE"' k == "match" { g = (n == 3 && tolower(a[2]) == "group") ? a[3] : ""; next }
    g != "" && (k == "chrootdirectory" || k == "forcecommand") && tolower(a[2]) != "none" { v = t; sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", v); ng = split(g, gs, ","); for (i = 1; i <= ng; i++) if (gs[i] !~ /[*?!]/) print gs[i] "\t" k "\t" v }' "$1"
}
mu_stream() { # FILE USER KEY -> the KEY lines of Match blocks whose User list names USER commented out
  awk -v u="$2" -v key="$3" "$AWK_LINE"' k == "match" { m = 0; for (i = 2; i < n; i++) if (tolower(a[i]) == "user") { nu = split(a[i + 1], us, ","); for (j = 1; j <= nu; j++) if (us[j] == u) m = 1 } print; next }
    m && k == key { print "# disabled by cp scripts (freed " u " from the group'"'"'s setting): " $0; next } { print }' "$1"
}
mu_eff() { sshd -T "${SOPTS[@]}" -C "user=$1,host=,addr=" 2>/dev/null | awk -v k="$2" '$1 == k { $1 = ""; print substr($0, 2); exit }'; }
mu_fix() { # USER KEY WANTED
  local f d=(); for f in "${SSHF[@]}"; do same_text <(mu_stream "$f" "$1" "$2") "$f" || d+=("$f"); done
  (( ${#d[@]} )) || return 1
  undo_save "${d[@]}" || return 1
  for f in "${d[@]}"; do edit_file_with "$f" mu_stream "$f" "$1" "$2" || { undo_back "${d[@]}"; return 1; }; done
  if sshd -t && [[ $(mu_eff "$1" "$2") == "$3" ]]; then undo_drop; return 0; fi
  echo "sshd -T still does not give $1 the group's $2; restoring"; undo_back "${d[@]}"; return 1
}
mg_n=0
while IFS=$'\t' read -r g k v; do
  gid=$(getent group "$g" | cut -d: -f3) || continue
  for u in $( { getent group "$g" | cut -d: -f4 | tr ',' '\n'; getent passwd | awk -F: -v g="$gid" '$4 == g { print $1 }'; } | sort -u); do
    id "$u" >/dev/null 2>&1 || continue
    e=$(mu_eff "$u" "$k"); [[ -n $e && $e != "$v" ]] || continue
    mg_n=$((mg_n+1)); why="$u is in group $g, whose Match block sets $k $v, but an earlier Match block gives $u $k $e"
    can=0; for f in "${SSHF[@]}"; do same_text <(mu_stream "$f" "$u" "$k") "$f" || can=1; done
    if in_list "$u" "${SSH_MATCH_FREE[@]}"; then info "$why (SSH_MATCH_FREE)"
    elif (( ! can )) || [[ ${SSH_EXTRA,,} == no ]]; then end_warn "$why - change it by hand, or set SSH_MATCH_FREE if the README lets $u out"
    elif fix "$why: that line commented out" mu_fix "$u" "$k" "$v"; then is_apply && RELOAD=1
    else end_warn "$why - change it by hand, or set SSH_MATCH_FREE if the README lets $u out"; fi
  done
done < <(for f in "${SSHF[@]}"; do mg_lines "$f"; done | sort -u)
(( mg_n )) || ok "no Match block frees a member of a group from its chroot or forced command"

# An edit is only worth something when sshd reads it: compare what it says now with what was wanted.
if is_apply; then
  section "Settings in effect"
  now=$(sshd_T); n_off=0
  while read -r k v; do
    [[ -n $k && -n ${WANTED[$k]:-} ]] && ! same_value "$k" "$v" || continue
    n_off=$((n_off+1)); err "$k is still \"$v\" in effect (wanted: ${WANTED[$k]}) - something sshd reads sets it: $(grep -isE "^[[:space:]]*${k}[[:space:]=]" "${SSHF[@]}" | head -3 | tr '\n' ';')"
  done < <(awk '!s[$1]++ { print $1, $2 }' <<<"$now")
  [[ -z $now ]] || (( n_off )) || ok "sshd -T shows every setting above"
fi

section "Other values in effect (report only - change by hand if the README or your checklist says so)"
for k in passwordauthentication pubkeyauthentication x11forwarding maxauthtries usepam permituserenvironment hostbasedauthentication ignorerhosts port allowusers denyusers; do
  v=$(effective "$k"); [[ -n $v ]] && info "$k $v"
done
[[ $(effective usepam) == no ]] && report "UsePAM is no - password and lockout policy do not apply to SSH logins"
[[ $(effective permituserenvironment) == yes ]] && report "PermitUserEnvironment is yes"
[[ $(effective hostbasedauthentication) == yes ]] && report "HostbasedAuthentication is yes"
[[ $(effective ignorerhosts) == no ]] && report "IgnoreRhosts is no"

if (( RELOAD || RESTART )); then
  if sshd -t 2>>"$CP_LOG"; then
    if ! systemctl is-active --quiet ssh; then
      info "sshd is not running right now (on Ubuntu 24.04 it starts on demand from ssh.socket); new settings apply at next start"
    elif (( RESTART )); then
      # A reload keeps the old command line. Open sessions survive a restart (KillMode=process).
      restart_ssh() {
        systemctl restart ssh && systemctl is-active --quiet ssh && return 0
        echo "sshd did not start again; $SDEF put back"; printf '%s\n' "$sdef_old" >"$SDEF"; systemctl restart ssh; return 1
      }
      fix "restart sshd so it starts without the options taken out of SSHD_OPTS" restart_ssh
    else
      fix "reload sshd so the new settings take effect" systemctl reload ssh
    fi
  else
    err "sshd -t fails - sshd NOT reloaded. Restore with: cp -a $CP_BACKUP/etc/ssh/. /etc/ssh/"
  fi
fi
section "SSH client settings (ssh_config, users' ~/.ssh/config)"
# A LocalCommand runs a program each time someone connects out with ssh; a ProxyCommand, KnownHostsCommand or "Match exec" from
# no package runs one in its place, and a PKCS11Provider or SecurityKeyProvider is a library ssh loads. All are ways to keep code
# running at every login. Only the program is judged, never its arguments: a jump host line names key files and /dev/null too.
client_prog() { # COMMAND HOME -> the first program in it that no package installed; "name PATH" when it was given without a path
  local seg w i x p c h=$2
  # It runs in a shell, so each part after ; & | starts a program of its own.
  while IFS= read -r seg; do
    read -ra w <<<"$seg"
    for ((i = 0; i < ${#w[@]}; i++)); do
      x=${w[i]}
      case $x in [\<\>]*) break ;; [A-Za-z_]*=*|\(|\{|exec|command|builtin|eval) continue ;; esac
      case $x in '~/'*) x=$h/${x#'~/'} ;; '%d/'*|'$HOME/'*) x=$h/${x#*/} ;; '${HOME}/'*) x=$h/${x#*/} ;; esac
      p=$x; [[ $p == */* ]] || p=$(type -P -- "$x" 2>/dev/null)
      [[ $p == /* && -e $p && $p != /snap/bin/* ]] || break
      pkg_prog "$p" || { [[ $x == */* ]] || p="name $p"; echo "$p"; return; }
      case ${p##*/} in
        env|nohup|setsid|nice|sudo|stdbuf) while [[ ${w[i+1]:-} == -* ]]; do i=$((i+1)); done; continue ;;
        timeout) while [[ ${w[i+1]:-} == -* || ${w[i+1]:-} =~ ^[0-9.]+[smhd]?$ ]]; do i=$((i+1)); done; continue ;;
        sh|bash|dash|rbash|ksh*|zsh|busybox|python*|perl*|ruby*|php*|node*)   # the script, or the command after -c, is the program
          c=0; while [[ ${w[i+1]:-} == -* ]]; do i=$((i+1)); [[ ${w[i]} == -*[cem]* && ${w[i]} != --* ]] && c=1; done
          (( c )) && [[ ${p##*/} != *sh ]] && break   # code in another language, not a path
          continue ;;
      esac
      break
    done
  done < <(tr -d "\"'" <<<"$1" | sed -E 's/\$\(|`|[;&|]+/\n/g')
}
client_stream() { # FILE HOME, to stdout
  local l k v p off="" h=$2
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*(#|$) ]]; then printf '%s\n' "$l"; continue; fi
    [[ $l =~ ^[[:space:]]*([A-Za-z0-9]+)[[:space:]]*=?[[:space:]]*(.*)$ ]] || { printf '%s\n' "$l"; continue; }
    k=${BASH_REMATCH[1],,}; v=${BASH_REMATCH[2]}
    # A "Match exec" block goes as a whole (the next Host or Match line ends it), so the settings in it do not become global.
    if [[ $k == host || $k == match ]]; then
      off=""
      if [[ $k == match && $v =~ [Ee][Xx][Ee][Cc][[:space:]=]+(\"[^\"]*\"|[^[:space:]]+) ]]; then
        v=${BASH_REMATCH[1]//\"/}; p=$(client_prog "$v" "$h"); p=${p#name }
        [[ -z $p && $v == /* && ! -e ${v%% *} ]] && p=${v%% *}
        [[ -n $p ]] && off="Match exec runs $p (from no package)"
      fi
    fi
    if [[ -n $off ]]; then printf '# disabled by cp scripts (%s): %s\n' "$off" "$l"; continue; fi
    case $k in
      localcommand) printf '# disabled by cp scripts (runs a program on every connection): %s\n' "$l"; continue ;;
      permitlocalcommand) [[ ${v,,} =~ ^\"?yes\"?[[:space:]]*$ ]] && { printf '%sPermitLocalCommand no\n' "${l%%[![:space:]]*}"; continue; } ;;
      proxycommand|knownhostscommand) [[ $(client_prog "$v" "$h") == /* ]] && { printf '# disabled by cp scripts (program from no package): %s\n' "$l"; continue; } ;;
      pkcs11provider|securitykeyprovider)
        p=${v//\"/}; p=${p%%[[:space:]]*}; case $p in '~/'*|'%d/'*) p=$h/${p#*/} ;; esac
        [[ $p == /* && -e $p ]] && ! pkg_prog "$p" && { printf '# disabled by cp scripts (library from no package): %s\n' "$l"; continue; } ;;
    esac
    printf '%s\n' "$l"
  done <"$1"
}
# The system's files, those of every account that can log in (a home can be outside /home), and what their Include lines name.
cf=(); ch=(); cb=()   # file, home, folder a relative Include starts from
add_client() { local x; [[ -f $1 ]] && ! is_protected_path "$1" || return 0; for x in "${cf[@]}"; do [[ $x -ef $1 ]] && return 0; done; cf+=("$1"); ch+=("$2"); cb+=("$3"); }
for f in /etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf; do add_client "$f" /root /etc/ssh; done
while read -r h; do add_client "${h%/}/.ssh/config" "$h" "$h/.ssh"; done < <({ awk -F: '$6 ~ "^/(home|root)" || $7 !~ /(nologin|false)$/ { print $6 }' /etc/passwd; echo /root; } | sort -u)
for ((i = 0; i < ${#cf[@]} && i < 500; i++)); do
  while read -r pat; do
    case $pat in '~/'*) pat=${ch[i]}/${pat#*/} ;; /*) ;; *) pat=${cb[i]}/$pat ;; esac
    for f in $pat; do add_client "$f" "${ch[i]}" "${cb[i]}"; done   # unquoted: Include takes wildcards
  done < <(awk "$AWK_LINE"' k == "include" { for (i = 2; i <= n && a[i] !~ /^#/; i++) print a[i] }' "${cf[i]}")
done
(( ${#cf[@]} )) && pkg_cache_load   # here, not once in every $(...) below
nc=0
for i in "${!cf[@]}"; do
  f=${cf[i]}
  # A tool installed by hand and called by its name ("cloudflared access ssh ...") may be how the README's host is reached.
  while IFS= read -r l; do
    p=$(client_prog "$l" "${ch[i]}"); [[ $p == "name "* ]] && report "$f: ProxyCommand runs ${p#name }, which no package installed - comment it out if the README does not name it: $l"
  done < <(awk "$AWK_LINE"' k ~ /^(proxycommand|knownhostscommand)$/ { sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", t); print t }' "$f")
  same_text <(client_stream "$f" "${ch[i]}") "$f" && continue
  nc=$((nc+1))
  diff <(client_stream "$f" "${ch[i]}") <(awk 1 "$f") | grep '^>' | sed "s|^> |      $f: |" | tee -a "$CP_LOG"
  if [[ ${SSH_CLIENT_FIX:-yes} == [Nn][Oo] ]]; then report "$f: LocalCommand/ProxyCommand left (SSH_CLIENT_FIX=no)"
  elif forensics_gate "edit $f"; then fix "$f: LocalCommand off, ProxyCommand from no package commented out" edit_file_with "$f" client_stream "$f" "${ch[i]}"; fi
done
(( nc )) || ok "no ssh client config runs a LocalCommand or a ProxyCommand from no package"
cp_done
