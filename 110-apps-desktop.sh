#!/usr/bin/env bash
# 110-apps-desktop.sh - display manager, browser, and application configs.
# Catalog: "Display manager", "Browser", "Application-specific configs".
# Changes: the LightDM guest session, Apache information leaks (ServerTokens/ServerSignature/TraceEnable, scored on a
# State-round Mint image) and an open Postfix mynetworks (scored on a State-round Debian image). Every service change
# is tested and rolled back if the service or site stops answering. Everything else here is report-only.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "DISPLAY-MANAGER" "$@"

val() { # file key -> last active value of "key=value" / "key value"
  awk -v k="$2" 'BEGIN{IGNORECASE=1} /^[[:space:]]*[#;]/ {next}
       { line=$0; sub(/^[[:space:]]+/,"",line); n=split(line,a,/[[:space:]]*=[[:space:]]*|[[:space:]]+/); if (tolower(a[1])==tolower(k)) v=a[2] }
       END{print v}' "$1" 2>/dev/null
}
show() { # label file key recommended
  local v; v=$(val "$2" "$3")
  report "$1: $3 = ${v:-(not set)}   usual hardening: $4   [$2]"
}

# What this module writes is read by ordinary users (dconf, Firefox policies): with root's umask at 027 (which
# 20-passwords-pam.sh sets for the next login) new folders and the dconf database would be closed to them.
umask 022
# svc_on UNIT: the service runs, or the README requires it. Only then is it restarted after an edit: a service that
# DISABLE_SERVICES stopped stays stopped.
svc_on() { systemctl is-active --quiet "$1" 2>/dev/null || is_protected_service "$1"; }
# svc_cmds UNIT: RS (restart) and UP (does it run) for the *_harden functions in lib/common.sh; both "true" when it is off.
svc_cmds() { if svc_on "$1"; then RS="systemctl restart $1"; UP="systemctl is-active --quiet $1"; else RS=true; UP=true; fi; }

# prog_real PROGRAM LINE: sets PROG to the program that counts in a command: for an interpreter ("/bin/sh /opt/x/sync.sh", "sh -c
# '/opt/x/sync.sh now'", "env python3 /opt/x.py") the first one from no package that it starts, else PROGRAM. Files that a packaged
# program only reads or writes ("sh -c 'cat /srv/level'") are no programs.
prog_real() {
  local s=${2//[\"\']/ } ws w p b=${1##*/} at=2 i=0; PROG=$1   # at: 0 an argument, 1 a command, 2 after an interpreter
  local int='^((ba|da|z|k)?sh|env|python[0-9.]*|perl|ruby|php[0-9.]*|nice|ionice|timeout|nohup|setsid|stdbuf|sudo)$'
  [[ $b =~ $int ]] || return 0
  s=${s//[()\`]/;}; s=${s//;/ ; }; s=${s//|/ | }; s=${s//&/ & }; read -ra ws <<<"$s"
  while (( i < ${#ws[@]} )) && [[ ${ws[i]} != "$1" ]]; do i=$((i+1)); done
  while (( ++i < ${#ws[@]} )); do
    w=${ws[i]}
    [[ $w == [\;\|\&] ]] && { at=1; continue; }
    (( at )) || continue
    if (( at == 2 )); then
      case $b:$w in
        *sh:-*c) at=1; continue ;;
        php*:-c) i=$((i+1)); continue ;;
        python*:-c|python*:-m|perl:-*[eE]|ruby:-*e|php*:-r) return 0 ;;
        *:-*|nice:[0-9]*|timeout:[0-9]*|env:*=*) continue ;;
      esac
    else case $w in exec|then|do|else|if|while|!|.|source|\{|[A-Za-z_]*=*) continue ;; esac; fi
    p=$w; [[ $w == /* ]] || p=$(type -P -- "$w")
    if [[ ! -f $p && ! $w =~ $int ]]; then [[ $w != /* && $at == 2 && $b =~ ^(env|nice|ionice|timeout|nohup|setsid|stdbuf|sudo)$ ]] || at=0; continue; fi
    [[ ${w##*/} =~ $int ]] && { b=${w##*/}; at=2; continue; }
    is_pkg_file "$p" && { at=0; continue; }
    PROG=$p; return 0
  done
}

section "Display manager"
# autologin_other USER: auto-login for an account that is not the README's own (CURRENT_USER) - a planted way into a
# desktop session without a password. The image's own auto-login for CURRENT_USER is deliberate and left alone.
autologin_other() { [[ -n $1 && -n ${CURRENT_USER:-} && $1 != "$CURRENT_USER" && ${AUTOLOGIN_OTHERS_FIX,,} != no ]]; }
dm=$(basename "$(cat /etc/X11/default-display-manager 2>/dev/null)" 2>/dev/null)
info "display manager: ${dm:-unknown} (the README may say it must stay as it is)"
for G in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf; do   # Ubuntu uses custom.conf, Debian daemon.conf
  [[ -f $G ]] || continue
  gdm_al=0
  for k in AutomaticLogin TimedLogin; do   # TimedLogin logs in the same way after a few seconds; GDM takes "true" and "1"
    grep -Eiq "^[[:space:]]*${k}Enable[[:space:]]*=[[:space:]]*(true|1)[[:space:]]*$" "$G" || continue
    gdm_al=1; al=$(val "$G" "$k")
    if ! autologin_other "$al"; then report "GDM auto-login ($k) is on for '$al' in $G. CyberPatriot images log you in automatically on purpose - do not change this unless the README says so"
    elif [[ $k == AutomaticLogin ]]; then
      fix "$G: auto-login for '$al' switched off (only the README's own account, $CURRENT_USER, logs in on its own; AUTOLOGIN_OTHERS_FIX)" safe_sed "$G" true 's/^[[:space:]]*AutomaticLoginEnable[[:space:]]*=.*/AutomaticLoginEnable=false/I'
    else fix "$G: timed auto-login for '$al' switched off (AUTOLOGIN_OTHERS_FIX)" safe_sed "$G" true 's/^[[:space:]]*TimedLoginEnable[[:space:]]*=.*/TimedLoginEnable=false/I'; fi
  done
  (( gdm_al )) || ok "GDM auto-login is off in $G"
done
# Text consoles: a getty unit or drop-in whose ExecStart passes --autologin USER (or -a USER) to agetty logs USER in
# with no password on that console. Root, or any account but the README's own, loses the option (the console still
# starts as before); systemd reads the change at the next daemon-reload, no running console is restarted.
# agetty also takes "-aUSER", and systemd joins a line that ends in a backslash with the next one.
getty_files() {
  local f d
  for d in /etc/systemd/system /run/systemd/system /usr/lib/systemd/system; do
    for f in "$d"/*getty*.service "$d"/*getty*.service.d/*.conf; do [[ -f $f ]] && echo "$f"; done
  done
}
getty_exec() { sed -e ':a' -e '/\\$/{N;s/\\\n[[:space:]]*/ /;ba' -e '}' "$1" | grep -E '^[[:space:]]*ExecStart[[:space:]]*='; }
getty_al_user() {
  sed -e ':a' -e '/\\$/{N;s/\\\n[[:space:]]*/ /;ba' -e '}' "$1" | grep -E '^[[:space:]]*ExecStart[[:space:]]*=' |
    grep -Eo '[[:space:]](--autologin([[:space:]]+|=)|-a[[:space:]=]*)[^[:space:]=]+' | head -1 | sed -E 's/^[[:space:]]*(--autologin([[:space:]]+|=)|-a[[:space:]=]*)//'
}
getty_al_fix() { # file
  safe_sed "$1" true '/^[[:space:]]*ExecStart[[:space:]]*=/{:a;/\\$/{N;ba};s/[[:space:]](--autologin([[:space:]]+|=)|-a[[:space:]=]*)[^[:space:]=]+//g}' || return 1
  systemctl daemon-reload 2>/dev/null
  if [[ -n $(getty_al_user "$1") ]]; then echo "the auto-login option is still in $1 - take it out by hand"; return 1; fi
}
while IFS= read -r f; do
  [[ -n $f ]] || continue
  # A console that starts something else than login, or login -f, needs no password either.
  l=$(getty_exec "$f" | grep -E "[[:space:]](-l[[:space:]]*|--login-program([[:space:]]+|=))[^[:space:]]+|/login[[:space:]]+(.*[[:space:]])?-[a-z]*f|[[:space:]](-o|--login-options)[[:space:]=]*['\"][^'\"]*-f" |
      grep -Ev '(-l[[:space:]]*|--login-program([[:space:]]+|=))(/usr)?/bin/login([[:space:]]|$)' | head -1)
  [[ -n $l ]] && end_warn "$f gives a console without asking for a password: $l"
  al=$(getty_al_user "$f")
  [[ -n $al ]] || continue
  if [[ $al == root ]] || autologin_other "$al"; then
    fix "$f: console auto-login for '$al' removed (agetty --autologin; only the README's own account may log in on its own; AUTOLOGIN_OTHERS_FIX)" getty_al_fix "$f"
  else report "console auto-login for '$al' in $f (the README's own account: left alone unless the README says otherwise)"; fi
done < <(getty_files)
# GDM (Debian keeps it in daemon.conf, Ubuntu in custom.conf): no root at the greeter, no XDMCP. The pam_succeed_if
# line in every gdm-* PAM file refuses root even if a greeter setting is missed. All three scored on a State-round
# Debian image. Only applied while GDM is the display manager.
GDMC=""; for G in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf; do [[ -f $G ]] && { GDMC=$G; break; }; done
if [[ -n $GDMC && ${DM_HARDEN,,} != no ]]; then
  ini_get() { # file section key -> value
    awk -v s="[$2]" -v k="$3" 'BEGIN{IGNORECASE=1} /^[[:space:]]*\[/ {in_s = (tolower($1)==tolower(s))} in_s && /^[[:space:]]*[^#;[:space:]]/ {
         n=index($0,"="); kk=substr($0,1,n-1); gsub(/[[:space:]]/,"",kk); if (n && tolower(kk)==tolower(k)) {v=substr($0,n+1); gsub(/^[[:space:]]+|[[:space:]]+$/,"",v)} } END{print v}' "$1"
  }
  ini_set() { # file section key value: replaces the key in its section, or adds it (and the section)
    backup_file "$1"
    python3 -I - "$1" "$2" "$3" "$4" <<'PY'
import re, sys
f, sec, key, val = sys.argv[1:]
lines = open(f).read().split("\n")
out, in_s, done, seen = [], False, False, False
for ln in lines:
    m = re.match(r"\s*\[(.+?)\]", ln)
    if m:
        if in_s and not done:
            i = len(out)
            while i and not out[i - 1].strip(): i -= 1
            out.insert(i, f"{key}={val}"); done = True
        in_s = m.group(1).lower() == sec.lower(); seen |= in_s
    elif in_s and not done and re.match(r"\s*#?\s*" + re.escape(key) + r"\s*=", ln, re.I):
        out.append(f"{key}={val}"); done = True; continue
    out.append(ln)
if not done:
    if in_s:
        i = len(out)
        while i and not out[i - 1].strip(): i -= 1
        out.insert(i, f"{key}={val}")
    else: out += ([""] if out and out[-1] else []) + [f"[{sec}]", f"{key}={val}"]
open(f, "w").write("\n".join(out).rstrip("\n") + "\n")
PY
  }
  for kv in security:AllowRoot:false xdmcp:Enable:false; do
    IFS=: read -r sec key want <<<"$kv"
    cur=$(ini_get "$GDMC" "$sec" "$key")
    if [[ ${cur,,} == "$want" ]]; then ok "GDM [$sec] $key=$want"
    else fix "GDM: [$sec] $key=$want in $GDMC (was ${cur:-unset}) [State-round Debian]" ini_set "$GDMC" "$sec" "$key" "$want"; fi
  done
  for P in /etc/pam.d/gdm-*; do
    [[ -f $P ]] || continue
    # Files with no auth line of their own (only @include, or smartcard stacks the validator cannot place a line in)
    # are left alone: GDM's password, autologin and fingerprint logins are the ones a root login goes through.
    if ! grep -Eq '^[[:space:]]*auth[[:space:]]' "$P"; then info "$(basename "$P"): no auth line of its own - left alone"; continue; fi
    if grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_succeed_if\.so[[:space:]]+user[[:space:]]+!=[[:space:]]+root' "$P"; then
      ok "$(basename "$P"): root is refused"
    elif grep -Eq '^[[:space:]]*#[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_succeed_if\.so[[:space:]]+user[[:space:]]+!=[[:space:]]+root' "$P"; then
      fix "$(basename "$P"): uncomment the pam_succeed_if 'user != root' line" safe_sed "$P" pam_sane 's/^[[:space:]]*#[[:space:]]*(auth[[:space:]]+required[[:space:]]+pam_succeed_if\.so[[:space:]]+user[[:space:]]+!=[[:space:]]+root.*)/\1/'
    else
      msg="$(basename "$P"): add 'auth required pam_succeed_if.so user != root quiet_success' as the first auth line"
      if ! is_apply; then would "$msg"
      elif safe_sed "$P" pam_sane '0,/^[[:space:]]*auth[[:space:]]/s//auth\trequired\tpam_succeed_if.so user != root quiet_success\n&/' >>"$CP_LOG" 2>&1; then changed "$msg"
      else info "$(basename "$P"): the root-refusal line could not be added (the PAM check rejects this stack) - left alone"; fi
    fi
  done
fi
if [[ -d /etc/lightdm ]]; then
  LFILES=(/etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf)
  guest_off=0; ldm_guest_al=""
  for f in "${LFILES[@]}"; do
    [[ -f $f ]] || continue
    grep -Eiq '^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*false' "$f" && guest_off=1
    grep -Eiq '^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*true' "$f" && report "$f switches the guest session ON - edit that line to allow-guest=false"
    [[ $(val "$f" autologin-guest) == [Tt][Rr][Uu][Ee] ]] && ldm_guest_al=autologin-guest=false
    al=$(val "$f" autologin-user)
    if [[ -n $al ]] && autologin_other "$al"; then
      fix "$f: LightDM auto-login for '$al' commented out (only the README's own account, $CURRENT_USER, logs in on its own; AUTOLOGIN_OTHERS_FIX)" safe_sed "$f" true 's/^[[:space:]]*autologin-user[[:space:]]*=.*/# disabled by cp scripts: &/I'
    elif [[ -n $al ]]; then report "$f: LightDM auto-login for '$al' - images do this on purpose; leave unless the README says otherwise"; fi
    [[ $(val "$f" greeter-show-manual-login) == false ]] && report "$f: greeter-show-manual-login=false"
  done
  # Seat settings. A scorer usually reads lightdm.conf itself, so each key is set there in [Seat:*] (any active
  # copy elsewhere is set to the same value). greeter-hide-users and allow-guest scored on a State-round Mint image.
  # A drop-in that sets the opposite is edited too, since drop-ins are read after lightdm.conf.
  LDC=/etc/lightdm/lightdm.conf; [[ -f $LDC ]] || { is_apply && printf '[Seat:*]\n' >"$LDC"; }
  if [[ ${DM_HARDEN,,} != no ]]; then
    # Only lines inside a [Seat...] section count: a commented key above the first section or in [LightDM] is the file's
    # documentation, and LightDM does not start with an active key outside any section.
    ldm_get() { awk -v k="$2" '/^[ \t]*\[/ { s = ($0 ~ /^[ \t]*\[Seat/); next } s && $0 !~ /^[ \t]*[#;]/ { n = index($0, "="); x = substr($0, 1, n - 1); gsub(/[ \t]/, "", x)
                                  if (n && x == k) { v = substr($0, n + 1); gsub(/^[ \t]+|[ \t]+$/, "", v) } } END { print v }' "$1" 2>/dev/null; }
    ldm_set_stream() { # file key value: the key's active lines, else its first commented line, else a new line, in the [Seat] part
      awk -v k="$2" -v v="$3" '
        function key(l) { sub(/^[ \t]*#?[ \t]*/, "", l); if (l !~ /=/) return ""; sub(/[ \t]*=.*/, "", l); return l }
        /^[ \t]*\[/ { s = ($0 ~ /^[ \t]*\[Seat/) }
        NR == FNR { if ($0 ~ /^[ \t]*\[Seat:\*\]/ && !hd) hd = FNR
                    if (s && $0 !~ /^[ \t]*\[/ && key($0) == k) { if ($0 ~ /^[ \t]*#/) { if (!com) com = FNR } else act = 1 }; next }
        FNR == 1 { s = ($0 ~ /^[ \t]*\[Seat/) }
        act && s && $0 !~ /^[ \t]*[#\[]/ && key($0) == k { print k "=" v; next }
        !act && com == FNR { print k "=" v; next }
        { print }
        !act && !com && hd == FNR { print k "=" v }
        END { if (!act && !com && !hd) print "[Seat:*]\n" k "=" v }' "$1" "$1"
    }
    ldm_loads() { ! command -v lightdm >/dev/null || lightdm --show-config >/dev/null 2>&1; }
    lset() {
      local f was=0; ldm_loads && was=1; undo_save "$@" || return 1
      for f in "$@"; do edit_file_with "$f" ldm_set_stream "$f" "$k" "$want" || { undo_back "$@"; return 1; }; done
      (( was )) && ! ldm_loads && { echo "lightdm --show-config refuses the edited settings; restored"; undo_back "$@"; return 1; }
      undo_drop
    }
    for kv in allow-guest=false greeter-allow-guest=false greeter-hide-users=true greeter-show-remote-login=false xserver-allow-tcp=false $ldm_guest_al; do
      k=${kv%%=*}; want=${kv#*=}; bad=()
      for f in "${LFILES[@]}"; do
        [[ -f $f && $f != "$LDC" ]] || continue
        v=$(ldm_get "$f" "$k"); [[ -n $v && ${v,,} != "$want" ]] && bad+=("$f")
      done
      cur=$(ldm_get "$LDC" "$k")
      if [[ ${cur,,} == "$want" && ${#bad[@]} -eq 0 ]]; then ok "LightDM $k=$want"; continue; fi
      fix "LightDM: $k=$want in $LDC${bad:+ and ${bad[*]}} (was ${cur:-unset})" lset "$LDC" "${bad[@]}"
    done
  elif (( ! guest_off )); then report "LightDM guest session is not switched off (DM_HARDEN=no)"; fi
fi

section "Screen lock (GNOME and Cinnamon)"
# A system dconf database with locked keys: the lock wins over each user's own value (a planted lock-enabled=false
# in a user's database was scored), and dconf/gsettings read as that user then return true. No session bus needed.
# disable-lock-screen=false too: a planted lockdown key otherwise lets anyone switch the lock off (scored on a
# practice image). Option SCREEN_LOCK_FIX.
SL_KEYS=(/org/gnome/desktop/screensaver/lock-enabled /org/gnome/desktop/screensaver/lock-delay /org/gnome/desktop/session/idle-delay
         /org/cinnamon/desktop/screensaver/lock-enabled /org/cinnamon/desktop/screensaver/lock-delay /org/cinnamon/desktop/session/idle-delay
         /org/gnome/desktop/lockdown/disable-lock-screen /org/cinnamon/desktop/lockdown/disable-lock-screen
         /org/cinnamon/settings-daemon/plugins/power/lock-on-suspend /org/gnome/desktop/screensaver/ubuntu-lock-on-suspend
         /org/cinnamon/desktop/screensaver/allow-keyboard-shortcuts
         /org/gnome/desktop/screensaver/idle-activation-enabled /org/cinnamon/desktop/screensaver/idle-activation-enabled
         /org/gnome/desktop/privacy/usb-protection /org/gnome/desktop/privacy/usb-protection-level
         /org/gnome/desktop/notifications/show-in-lock-screen)
# show-in-lock-screen=false: message pop-ups (mail subjects, chat lines) are not shown on the locked screen to anyone
# passing by.
# usb-protection (GNOME's default, through usbguard where installed): new USB devices are refused while the screen is
# locked, so a locked machine cannot be attacked through its USB ports.
screen_lock() {
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks || return 1
  local pf=/etc/dconf/profile/user
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  printf '%s\n' '[org/gnome/desktop/screensaver]' 'lock-enabled=true' 'lock-delay=uint32 0' 'ubuntu-lock-on-suspend=true' 'idle-activation-enabled=true' '' \
    '[org/gnome/desktop/session]' 'idle-delay=uint32 300' '' \
    '[org/cinnamon/desktop/screensaver]' 'lock-enabled=true' 'lock-delay=uint32 0' 'allow-keyboard-shortcuts=false' 'idle-activation-enabled=true' '' \
    '[org/cinnamon/desktop/session]' 'idle-delay=uint32 300' '' \
    '[org/gnome/desktop/lockdown]' 'disable-lock-screen=false' '' \
    '[org/gnome/desktop/privacy]' 'usb-protection=true' "usb-protection-level='lockscreen'" '' \
    '[org/gnome/desktop/notifications]' 'show-in-lock-screen=false' '' \
    '[org/cinnamon/desktop/lockdown]' 'disable-lock-screen=false' '' \
    '[org/cinnamon/settings-daemon/plugins/power]' 'lock-on-suspend=true' >/etc/dconf/db/local.d/00-cp-screenlock
  printf '%s\n' "${SL_KEYS[@]}" >/etc/dconf/db/local.d/locks/00-cp-screenlock
  dconf update
}
if ! command -v dconf >/dev/null; then info "dconf is not installed (no GNOME/Cinnamon desktop) - skipped"
elif [[ -f /etc/dconf/db/local.d/locks/00-cp-screenlock ]] && grep -qx 'system-db:local' /etc/dconf/profile/user 2>/dev/null &&
     cmp -s <(printf '%s\n' "${SL_KEYS[@]}") /etc/dconf/db/local.d/locks/00-cp-screenlock; then ok "screen lock is on and locked for every user (system dconf)"
else
  for h in /home/*; do
    u=$(basename "$h"); id "$u" >/dev/null 2>&1 || continue
    v=$(dconf_read_as "$u" "$h" /org/gnome/desktop/screensaver/lock-enabled)
    [[ $v == false ]] && report "$u has turned the screen lock off (lock-enabled=false)"
  done
  if [[ ${SCREEN_LOCK_FIX,,} == no ]]; then report "screen lock not enforced (SCREEN_LOCK_FIX=no)"
  else fix "screen lock on for every user: lock-enabled=true, lock-delay 0, idle 5 min, lock on suspend, message pop-ups kept off the locked desktop, locked in a system dconf db (dconf update)" screen_lock; fi
fi

section "Location services (GNOME; DESKTOP_LOCATION)"
# /org/gnome/system/location/enabled=false, locked in the system dconf database like the screen lock: programs cannot
# ask the desktop where the machine is (GeoClue). DESKTOP_LOCATION="yes" (the README needs it) leaves it alone.
LOC_KEYS=(/org/gnome/system/location/enabled)
location_off() {
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks || return 1
  local pf=/etc/dconf/profile/user
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  printf '%s\n' '[org/gnome/system/location]' 'enabled=false' >/etc/dconf/db/local.d/00-cp-location
  printf '%s\n' "${LOC_KEYS[@]}" >/etc/dconf/db/local.d/locks/00-cp-location
  dconf update
}
if ! command -v dconf >/dev/null; then info "dconf is not installed (no GNOME/Cinnamon desktop) - skipped"
elif [[ ${DESKTOP_LOCATION:-no} == [Yy][Ee][Ss] ]]; then info "location services left as they are (DESKTOP_LOCATION=yes)"
elif [[ -f /etc/dconf/db/local.d/locks/00-cp-location ]] && grep -qx 'enabled=false' /etc/dconf/db/local.d/00-cp-location 2>/dev/null &&
     grep -qx 'system-db:local' /etc/dconf/profile/user 2>/dev/null; then ok "location services off and locked for every user (system dconf)"
else fix "location services off for every user (/org/gnome/system/location/enabled=false, locked; dconf update)" location_off; fi

section "Recently used files list (GNOME and Cinnamon; DESKTOP_RECENT_FILES)"
# DESKTOP_RECENT_FILES="no" (the README says the PC must not keep a list of recently used files): remember-recent-files
# false, locked in the system dconf database like the screen lock, so a user's own value cannot turn it back on.
RF_KEYS=(/org/gnome/desktop/privacy/remember-recent-files /org/cinnamon/desktop/privacy/remember-recent-files)
# DESKTOP_RECENT_MAX_AGE="30" (the README lets the list stay but says to forget files after N days):
# recent-files-max-age=N, locked the same way. -1 (the default) keeps them for ever.
RA_KEYS=(/org/gnome/desktop/privacy/recent-files-max-age /org/cinnamon/desktop/privacy/recent-files-max-age)
recent_age_set() {
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks || return 1
  local pf=/etc/dconf/profile/user
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  printf '%s\n' '[org/gnome/desktop/privacy]' "recent-files-max-age=$DESKTOP_RECENT_MAX_AGE" '' \
    '[org/cinnamon/desktop/privacy]' "recent-files-max-age=$DESKTOP_RECENT_MAX_AGE" >/etc/dconf/db/local.d/00-cp-recent-age
  printf '%s\n' "${RA_KEYS[@]}" >/etc/dconf/db/local.d/locks/00-cp-recent-age
  dconf update
}
recent_files_off() {
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks || return 1
  local pf=/etc/dconf/profile/user
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  printf '%s\n' '[org/gnome/desktop/privacy]' 'remember-recent-files=false' '' \
    '[org/cinnamon/desktop/privacy]' 'remember-recent-files=false' >/etc/dconf/db/local.d/00-cp-recent-files
  printf '%s\n' "${RF_KEYS[@]}" >/etc/dconf/db/local.d/locks/00-cp-recent-files
  dconf update
}
if [[ ${DESKTOP_RECENT_FILES,,} != no ]]; then info "recently used files list left as it is (set DESKTOP_RECENT_FILES=\"no\" when the README says the PC must not keep one)"
elif ! command -v dconf >/dev/null; then info "dconf is not installed (no GNOME/Cinnamon desktop) - skipped"
elif [[ -f /etc/dconf/db/local.d/locks/00-cp-recent-files ]] && grep -qx 'system-db:local' /etc/dconf/profile/user 2>/dev/null &&
     cmp -s <(printf '%s\n' "${RF_KEYS[@]}") /etc/dconf/db/local.d/locks/00-cp-recent-files; then ok "recently used files list is off and locked for every user (system dconf)"
else fix "recently used files list off for every user: remember-recent-files=false, locked in a system dconf db (dconf update)" recent_files_off; fi
if [[ -n ${DESKTOP_RECENT_MAX_AGE:-} ]]; then
  if ! [[ $DESKTOP_RECENT_MAX_AGE =~ ^[0-9]+$ ]]; then report "DESKTOP_RECENT_MAX_AGE '$DESKTOP_RECENT_MAX_AGE' is not a number of days - left"
  elif ! command -v dconf >/dev/null; then info "dconf is not installed - recent-files-max-age skipped"
  elif grep -qx "recent-files-max-age=$DESKTOP_RECENT_MAX_AGE" /etc/dconf/db/local.d/00-cp-recent-age 2>/dev/null &&
       cmp -s <(printf '%s\n' "${RA_KEYS[@]}") /etc/dconf/db/local.d/locks/00-cp-recent-age; then ok "recently used files are forgotten after $DESKTOP_RECENT_MAX_AGE days (locked)"
  else fix "recently used files forgotten after $DESKTOP_RECENT_MAX_AGE days for every user: recent-files-max-age, locked in a system dconf db" recent_age_set; fi
fi

section "Old trash and temporary files, switching users at the lock screen (GNOME and Cinnamon)"
# Each when the README asks, locked in the system dconf database like the screen lock (empty: left as it is):
#   DESKTOP_REMOVE_OLD_TRASH="yes"  remove-old-trash-files true: old files in the trash are deleted
#   DESKTOP_REMOVE_OLD_TEMP="yes"   remove-old-temp-files true: old temporary files are deleted
#   DESKTOP_USER_SWITCH="no"        screensaver user-switch-enabled false: nobody switches to another account from the lock screen
dconf_lock_set() { # NAME "section<TAB>key=value"...: one keyfile and its locks, for GNOME and Cinnamon alike
  local n=$1 e sec kv; shift
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks || return 1
  local pf=/etc/dconf/profile/user
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  dconf_lock_text "$@" >"/etc/dconf/db/local.d/00-cp-$n"
  for e; do sec=${e%%$'\t'*}; kv=${e#*$'\t'}; echo "/$sec/${kv%%=*}"; done >"/etc/dconf/db/local.d/locks/00-cp-$n"
  dconf update
}
dconf_lock_text() { local e sec kv last=""; for e; do sec=${e%%$'\t'*}; kv=${e#*$'\t'}; [[ $sec == "$last" ]] || { [[ -n $last ]] && echo; echo "[$sec]"; last=$sec; }; echo "$kv"; done; }
dconf_lock_ok() { # NAME ENTRY...: the files say so and the profile reads them
  local n=$1 e sec kv; shift
  grep -qx 'system-db:local' /etc/dconf/profile/user 2>/dev/null || return 1
  cmp -s <(dconf_lock_text "$@") "/etc/dconf/db/local.d/00-cp-$n" || return 1
  cmp -s <(for e; do sec=${e%%$'\t'*}; kv=${e#*$'\t'}; echo "/$sec/${kv%%=*}"; done) "/etc/dconf/db/local.d/locks/00-cp-$n"
}
dk=(); dk_what=""
for d in gnome cinnamon; do
  [[ ${DESKTOP_REMOVE_OLD_TRASH,,} == yes ]] && dk+=("org/$d/desktop/privacy"$'\t'"remove-old-trash-files=true")
  [[ ${DESKTOP_REMOVE_OLD_TEMP,,} == yes ]] && dk+=("org/$d/desktop/privacy"$'\t'"remove-old-temp-files=true")
  [[ ${DESKTOP_USER_SWITCH,,} == no ]] && dk+=("org/$d/desktop/screensaver"$'\t'"user-switch-enabled=false")
done
[[ ${DESKTOP_REMOVE_OLD_TRASH,,} == yes ]] && dk_what+="old trash deleted, "
[[ ${DESKTOP_REMOVE_OLD_TEMP,,} == yes ]] && dk_what+="old temporary files deleted, "
[[ ${DESKTOP_USER_SWITCH,,} == no ]] && dk_what+="no user switching from the lock screen, "
dk_what=${dk_what%, }
if (( ${#dk[@]} == 0 )); then info "old trash and temporary files, user switching: left as they are (DESKTOP_REMOVE_OLD_TRASH, DESKTOP_REMOVE_OLD_TEMP, DESKTOP_USER_SWITCH when the README asks)"
elif ! command -v dconf >/dev/null; then info "dconf is not installed (no GNOME/Cinnamon desktop) - $dk_what skipped"
elif dconf_lock_ok privacy-extra "${dk[@]}"; then ok "$dk_what: set and locked for every user (system dconf)"
else fix "$dk_what for every user, locked in a system dconf db (dconf update)" dconf_lock_set privacy-extra "${dk[@]}"; fi

section "Removable media never runs programs on its own (GNOME and Cinnamon)"
# autorun-never=true: inserting a USB stick or disc opens nothing and runs nothing (scored on a practice Mint image).
# Locked in the system dconf database like the screen lock. Option MEDIA_AUTORUN_FIX.
# automount-open=false: the file manager does not open an inserted drive's window by itself either (the drive still
# mounts; CIS 1.8.x for GNOME).
MA_KEYS=(/org/gnome/desktop/media-handling/autorun-never /org/gnome/desktop/media-handling/automount-open
         /org/cinnamon/desktop/media-handling/autorun-never /org/cinnamon/desktop/media-handling/automount-open)
# automount=false as well: an inserted drive is not mounted by itself (a person mounts it in the file manager).
# MEDIA_AUTOMOUNT="yes" (the README lets USB drives mount by themselves) leaves automount out.
MA_EXTRA=""; ma=${MEDIA_AUTOMOUNT:-}
if [[ ${ma,,} != yes ]]; then
  MA_KEYS+=(/org/gnome/desktop/media-handling/automount /org/cinnamon/desktop/media-handling/automount); MA_EXTRA="automount=false"
fi
media_autorun_off() {
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks || return 1
  local pf=/etc/dconf/profile/user
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  printf '%s\n' '[org/gnome/desktop/media-handling]' 'autorun-never=true' 'automount-open=false' ${MA_EXTRA:+"$MA_EXTRA"} '' \
    '[org/cinnamon/desktop/media-handling]' 'autorun-never=true' 'automount-open=false' ${MA_EXTRA:+"$MA_EXTRA"} >/etc/dconf/db/local.d/00-cp-media
  printf '%s\n' "${MA_KEYS[@]}" >/etc/dconf/db/local.d/locks/00-cp-media
  dconf update
}
if ! command -v dconf >/dev/null; then info "dconf is not installed (no GNOME/Cinnamon desktop) - skipped"
elif [[ -f /etc/dconf/db/local.d/locks/00-cp-media ]] && grep -qx 'system-db:local' /etc/dconf/profile/user 2>/dev/null &&
     cmp -s <(printf '%s\n' "${MA_KEYS[@]}") /etc/dconf/db/local.d/locks/00-cp-media; then ok "removable media autorun is off and locked for every user"
elif [[ ${MEDIA_AUTORUN_FIX,,} == no ]]; then report "removable media autorun not switched off (MEDIA_AUTORUN_FIX=no)"
else fix "removable media never autoruns or opens by itself for any user: autorun-never=true, automount-open=false${MA_EXTRA:+, $MA_EXTRA}, locked in a system dconf db (dconf update)" media_autorun_off; fi

section "Other files in the system dconf database"
# In /etc/dconf/db/local.d the file whose name sorts last wins, but every lock counts: a site file (10-desktop ...) that sets
# one of the keys locked above would lock its own, weaker value for everyone. Those lines are commented out. And every
# user has to be able to read the database, or none of it applies.
DCL=/etc/dconf/db/local.d
dconf_over() { # lock-file key-file -> the lines of key-file that set a locked key
  awk 'NR == FNR { K[$1] = 1; next } /^[ \t]*\[/ { g = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", g); next }
       /^[ \t]*#/ || !/=/ { next } { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); if (("/" g "/" k) in K) print FNR }' "$1" "$2"
}
dconf_unshadow() { # key-file line...
  local f=$1 t; shift; t=$(mktemp) || return 1; backup_file "$f"
  awk -v L=" $* " 'index(L, " " NR " ") { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; return 1; }
  dconf update
}
for f in "$DCL"/*; do
  [[ -f $f ]] || continue
  nl=()
  for l in "$DCL"/locks/00-cp-*; do
    k=${l##*/}; [[ -f $l && -f $DCL/$k && ${f##*/} != "$k" ]] || continue
    [[ $(printf '%s\n' "$k" "${f##*/}" | LC_ALL=C sort | tail -1) == "$k" ]] || mapfile -t -O "${#nl[@]}" nl < <(dconf_over "$l" "$f")
  done
  (( ${#nl[@]} )) && fix "$f: comment out ${#nl[@]} line(s) that override the locked desktop settings: $(for n in "${nl[@]}"; do sed -n "${n}p" "$f"; done | tr '\n' ' ')" dconf_unshadow "$f" "${nl[@]}"
done
if [[ -d $DCL/locks ]]; then
  nl=(); for f in /etc/dconf /etc/dconf/profile /etc/dconf/profile/user /etc/dconf/db /etc/dconf/db/local "$DCL" "$DCL"/locks "$DCL"/00-cp-* "$DCL"/locks/00-cp-*; do
    [[ -e $f && -z $(find "$f" -maxdepth 0 -perm -o+r) || ( -d $f && -z $(find "$f" -maxdepth 0 -perm -o+x) ) ]] && nl+=("$f"); done
  (( ${#nl[@]} )) && fix "users can read the system dconf database (closed to them: ${nl[*]})" chmod o+rX "${nl[@]}"
fi
# The locks apply only when the user profile names the local database and that database was compiled after its files
# changed: a local.d with no /etc/dconf/profile/user naming it, or files written without dconf update, change nothing.
dconf_apply() {
  local pf=/etc/dconf/profile/user
  mkdir -p /etc/dconf/profile || return 1
  if [[ ! -f $pf ]]; then printf 'user-db:user\nsystem-db:local\n' >"$pf"
  elif ! grep -qx 'system-db:local' "$pf"; then backup_file "$pf"; nl_end "$pf"; echo 'system-db:local' >>"$pf"; fi
  chmod o+r "$pf" && touch "$DCL" "$DCL/locks" && dconf update   # dconf update rebuilds only a folder newer than the database
}
if command -v dconf >/dev/null && compgen -G "$DCL/locks/00-cp-*" >/dev/null; then
  why=""
  grep -qx 'system-db:local' /etc/dconf/profile/user 2>/dev/null || why="/etc/dconf/profile/user does not name the local database"
  [[ -z $why && ( ! -f /etc/dconf/db/local || -n $(find "$DCL" "$DCL/locks" -maxdepth 1 -newer /etc/dconf/db/local -print -quit 2>/dev/null) ) ]] && why="the compiled database is older than its files"
  if [[ -n $why ]]; then fix "the locked desktop settings apply to every user ($why): profile user-db:user and system-db:local, dconf update" dconf_apply
  else ok "the user profile names the local dconf database, and it is compiled"; fi
fi

CP_CAT="BROWSER"
section "Firefox / Thunderbird autoconfig prefs that turn security off"
# mozilla.cfg (autoconfig) and defaults/pref/*.js are read by every profile; lockPref there cannot be changed in the
# browser. Practice images locked TLS 1.0 and Safe Browsing off this way. Option MOZ_CFG_FIX: the line is commented
# out with // (line 1 of a .cfg must stay a comment and is never touched). Backups first.
# network.http.referer.defaultPolicy 3 sends the full address of every page (with its query) to other sites, and
# security.mixed_content.upgrade_display_content false loads images on secure pages over plain HTTP.
# security.fileuri.strict_origin_policy false lets a local page read every other local file; and turning off Safe
# Browsing's check of downloads (block_potentially_unwanted, block_uncommon) lets unwanted programs through.
# network.auth.subresource-http-auth-allow 2 lets an image or frame from another site open a password prompt
# (a phishing vector; Firefox's default is 1, same site only). browser.safebrowsing.*.enabled covers blockedURIs too.
# security.tls.hello_downgrade_check false accepts a server that forces an older TLS version (RFC 8446 4.1.3), and
# security.dialog_enable_delay under 500 ms lets a page trick a click onto an install or download prompt (default 1000).
# security.enterprise_roots.enabled=true makes Firefox trust every certificate added to the system store, so a CA a
# README requires is better added to Firefox itself (policies.json Certificates.Install); MOZ_CFG_FIX="no" keeps it.
MOZ_WEAK='(lockPref|defaultPref|pref|user_pref)\([[:space:]]*"(security\.tls\.version\.min"[[:space:]]*,[[:space:]]*[0-2][[:space:]]*\)|security\.tls\.hello_downgrade_check"[[:space:]]*,[[:space:]]*false|security\.dialog_enable_delay"[[:space:]]*,[[:space:]]*([0-9]|[1-9][0-9]|[1-4][0-9][0-9])[[:space:]]*\)|browser\.safebrowsing\.[A-Za-z.]*enabled"[[:space:]]*,[[:space:]]*false|dom\.disable_open_during_load"[[:space:]]*,[[:space:]]*false|security\.warn_submit_secure_to_insecure"[[:space:]]*,[[:space:]]*false|extensions\.update\.enabled"[[:space:]]*,[[:space:]]*false|network\.stricttransportsecurity\.preloadlist"[[:space:]]*,[[:space:]]*false|security\.sandbox\.content\.level"[[:space:]]*,[[:space:]]*[0-3][[:space:]]*\)|security\.insecure_field_warning\.contextual\.enabled"[[:space:]]*,[[:space:]]*false|xpinstall\.signatures\.required"[[:space:]]*,[[:space:]]*false|security\.ssl\.require_safe_negotiation"[[:space:]]*,[[:space:]]*false|security\.OCSP\.enabled"[[:space:]]*,[[:space:]]*0|security\.mixed_content\.block_active_content"[[:space:]]*,[[:space:]]*false|privacy\.trackingprotection\.enabled"[[:space:]]*,[[:space:]]*false|security\.data_uri\.block_toplevel_data_uri_navigations"[[:space:]]*,[[:space:]]*false|app\.shield\.optoutstudies\.enabled"[[:space:]]*,[[:space:]]*true|network\.cookie\.cookieBehavior"[[:space:]]*,[[:space:]]*0|mailnews\.message_display\.disable_remote_image"[[:space:]]*,[[:space:]]*false|extensions\.blocklist\.enabled"[[:space:]]*,[[:space:]]*false|security\.enterprise_roots\.enabled"[[:space:]]*,[[:space:]]*true|security\.cert_pinning\.enforcement_level"[[:space:]]*,[[:space:]]*0|mail\.phishing\.detection\.enabled"[[:space:]]*,[[:space:]]*false|mailnews\.display\.html_as"[[:space:]]*,[[:space:]]*0|signon\.management\.page\.breach-alerts\.enabled"[[:space:]]*,[[:space:]]*false|security\.ssl\.enable_ocsp_stapling"[[:space:]]*,[[:space:]]*false|dom\.block_download_insecure"[[:space:]]*,[[:space:]]*false|extensions\.autoDisableScopes"[[:space:]]*,[[:space:]]*0[[:space:]]*\)|network\.auth\.subresource-http-auth-allow"[[:space:]]*,[[:space:]]*2[[:space:]]*\)|security\.fileuri\.strict_origin_policy"[[:space:]]*,[[:space:]]*false|network\.http\.referer\.defaultPolicy"[[:space:]]*,[[:space:]]*3|security\.mixed_content\.upgrade_display_content"[[:space:]]*,[[:space:]]*false|browser\.safebrowsing\.downloads\.remote\.block_[a-z_]+"[[:space:]]*,[[:space:]]*false|media\.navigator\.permission\.disabled"[[:space:]]*,[[:space:]]*true|permissions\.default\.(camera|microphone|geo|desktop-notification)"[[:space:]]*,[[:space:]]*1[[:space:]]*\))'
# README "Firefox must always use a proxy": FIREFOX_PROXY_REQUIRED="yes" also comments out prefs that set no proxy.
[[ ${FIREFOX_PROXY_REQUIRED:-no} == [Yy][Ee][Ss] ]] && MOZ_WEAK=${MOZ_WEAK%)}'|network\.proxy\.type"[[:space:]]*,[[:space:]]*0[[:space:]]*\))'
moz_fix() { # file
  local f=$1 t; t=$(mktemp) || return 1; backup_file "$f"
  CP_RE=$MOZ_WEAK awk 'NR>1 && $0 !~ /^[[:space:]]*\/\// && $0 ~ ENVIRON["CP_RE"] { print "// disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
}
nmw=0
for f in /usr/lib/firefox*/mozilla.cfg /usr/lib/firefox*/*.cfg /usr/lib/firefox*/defaults/pref/*.js /usr/lib/firefox*/browser/defaults/preferences/*.js \
         /etc/firefox*/*.js /etc/firefox*/pref/*.js /usr/lib/thunderbird/*.cfg /usr/lib/thunderbird/defaults/pref/*.js /etc/thunderbird/pref/*.js; do
  [[ -f $f ]] || continue
  hits=$(tail -n +2 "$f" | grep -Ev '^[[:space:]]*//' | grep -cE "$MOZ_WEAK")
  (( hits )) || continue
  nmw=$((nmw+1))
  tail -n +2 "$f" | grep -Ev '^[[:space:]]*//' | grep -E "$MOZ_WEAK" | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  if [[ ${MOZ_CFG_FIX,,} == no ]]; then report "$f turns security prefs off ($hits line(s))"
  else fix "$f: comment out $hits pref line(s) that turn security off" moz_fix "$f"; fi
done
(( nmw )) || ok "no autoconfig/default pref file turns a security pref off"

section "Firefox"
# A policy file may hold what the README asks for (its proxy, home page, certificates, bookmarks), so it is merged with the
# wanted policy below and never deleted.
for f in /etc/firefox/policies/policies.json /usr/lib/firefox/distribution/policies.json /usr/lib/firefox-esr/distribution/policies.json; do
  [[ -f $f ]] && { info "Firefox policy file $f:"; sed 's/^/      /' "$f" | head -40 | tee -a "$CP_LOG"; }
done
# A system policy with pop-ups blocked and telemetry off (the FreeBSD toolkit's FIREFOX_POLICY): Firefox and
# Firefox ESR on Linux read /etc/firefox/policies/policies.json. Merged into a packaged file, written fresh otherwise.
# A practice image scored "Firefox policy PopupBlocking.Default is true".
if command -v firefox >/dev/null 2>&1 || command -v firefox-esr >/dev/null 2>&1 || [[ -d /usr/lib/firefox || -d /usr/lib/firefox-esr ]]; then
  P=/etc/firefox/policies/policies.json
  # OfferToSaveLogins: a README "Firefox must not offer to save passwords" was scored (and it is CIS).
  WANT_POL='{"DisableTelemetry": true, "DisableFirefoxStudies": true, "PopupBlocking": {"Default": true}, "ExtensionUpdate": true, "OfferToSaveLogins": false, "EnableTrackingProtection": {"Value": true}}'
  # README "about:config must stay blocked": FIREFOX_BLOCK_ABOUT_CONFIG="yes" adds BlockAboutConfig.
  [[ ${FIREFOX_BLOCK_ABOUT_CONFIG:-no} == [Yy][Ee][Ss] ]] && WANT_POL=${WANT_POL%\}}', "BlockAboutConfig": true}'
  # PasswordManagerEnabled false: saved site passwords sit in each profile, readable by anyone who gets the account
  # (scored on a practice image). FIREFOX_PASSWORD_MANAGER="yes" when the README says users keep saved passwords.
  [[ ${FIREFOX_PASSWORD_MANAGER,,} == yes ]] || WANT_POL=${WANT_POL%\}}', "PasswordManagerEnabled": false}'
  # HttpsOnlyMode "enabled": pages load over HTTPS when the site has it (a user may still allow one HTTP site).
  # FIREFOX_HTTPS_ONLY="no" for a README whose own web pages are plain HTTP.
  [[ ${FIREFOX_HTTPS_ONLY:-yes} == [Nn][Oo] ]] || WANT_POL=${WANT_POL%\}}', "HttpsOnlyMode": "enabled"}'
  # DisablePasswordReveal: the "show password" button in saved logins is gone, so a passer-by at an unlocked
  # session cannot read stored passwords off the screen.
  WANT_POL=${WANT_POL%\}}', "DisablePasswordReveal": true}'
  # Preferences, locked: safety prefs one user's prefs.js or user.js turned off (add-on signatures and install prompts, Safe
  # Browsing, the pop-up blocker, OCSP) are on again in every profile, and no profile can turn them off. The same lines in
  # the profiles go too (below). FIREFOX_SITE_ADDONS="yes" leaves xpinstall.whitelist.required to the user.
  ff_prefs=(xpinstall.signatures.required browser.safebrowsing.malware.enabled browser.safebrowsing.phishing.enabled
            browser.safebrowsing.downloads.enabled dom.disable_open_during_load)
  [[ ${FIREFOX_SITE_ADDONS:-no} == [Yy][Ee][Ss] ]] || ff_prefs+=(xpinstall.whitelist.required)
  x=""; for k in "${ff_prefs[@]}"; do x+="\"$k\": {\"Value\": true, \"Status\": \"locked\"}, "; done
  WANT_POL=${WANT_POL%\}}", \"Preferences\": {$x\"security.OCSP.enabled\": {\"Value\": 1, \"Status\": \"locked\"}}}"
  # AutofillCreditCardEnabled false: Firefox neither offers to save card numbers nor fills them in (PCI DSS: card data is
  # not kept where any program running as the user can read it). FIREFOX_CARD_AUTOFILL="yes" leaves it on.
  [[ ${FIREFOX_CARD_AUTOFILL:-no} == [Yy][Ee][Ss] ]] || WANT_POL=${WANT_POL%\}}', "AutofillCreditCardEnabled": false}'
  # InstallAddonsPermission Default false: no web site may offer to install an add-on (add-ons come only from an
  # administrator's policy). FIREFOX_SITE_ADDONS="yes" when the README lets users install add-ons from sites.
  [[ ${FIREFOX_SITE_ADDONS:-no} == [Yy][Ee][Ss] ]] || WANT_POL=${WANT_POL%\}}', "InstallAddonsPermission": {"Default": false}}'
  # ff_merge FILE NEW PACKAGED-POLICY: the policy in FILE with WANT_POL merged in goes to NEW; prints "same" when nothing changes, "drop KEY"
  # for what weakens Firefox and is taken out (updates off, old TLS versions or ciphers, prefs that turn a protection off,
  # a proxy when FIREFOX_PROXY_REQUIRED is not yes) and "keep KEY" for what stays but only the README can explain.
  ff_merge() {
    python3 -I - "$1" "$2" "$WANT_POL" "${FIREFOX_PROXY_REQUIRED:-no}" "$3" <<'PY'
import copy, json, sys
f, new, want, proxy = sys.argv[1], sys.argv[2], json.loads(sys.argv[3]), sys.argv[4].lower() == "yes"
try: stock = json.load(open(sys.argv[5]))["policies"]   # what the Firefox package itself sets (updates come with apt)
except Exception: stock = {}
try: d = json.load(open(f, encoding="utf-8-sig"))
except FileNotFoundError: d = {}
except ValueError: d = {}; print("drop the whole file (not valid JSON, so Firefox ignores it)")
if not isinstance(d, dict): d = {}
if not isinstance(d.get("policies"), dict): d["policies"] = {}
old = copy.deepcopy(d); p = d["policies"]
def drop(k): p.pop(k); print("drop", k)
for k in ("DisableAppUpdate", "DisableSystemAddonUpdate"):
    if p.get(k) is True and stock.get(k) is not True: drop(k)
if p.get("AppAutoUpdate") is False: drop("AppAutoUpdate")
if p.get("SSLVersionMin") in ("tls1", "tls1.1"): drop("SSLVersionMin")
if p.get("SSLVersionMax") in ("tls1", "tls1.1"): drop("SSLVersionMax")
c = p.get("DisabledCiphers")
if isinstance(c, dict):
    for k in [k for k, v in c.items() if v is False]: c.pop(k); print("drop DisabledCiphers", k)
if "Proxy" in p and not proxy: drop("Proxy")
def weak(k, v):
    v = v.get("Value") if isinstance(v, dict) else v
    return (k.startswith("browser.safebrowsing.") and v is False) or (k == "security.tls.version.min" and v in (0, 1, 2)) or \
           (k == "security.OCSP.enabled" and v == 0) or (k == "extensions.blocklist.enabled" and v is False) or \
           (k in ("xpinstall.signatures.required", "dom.disable_open_during_load", "security.fileuri.strict_origin_policy",
                  "security.mixed_content.block_active_content", "app.update.auto") and v is False) or \
           (k == "network.proxy.type" and v in (1, 2) and not proxy)
pr = p.get("Preferences")
if isinstance(pr, dict):
    for k in [k for k, v in pr.items() if weak(k, v)]: pr.pop(k); print("drop Preferences", k)
for k, v in want.items():
    if k == "HttpsOnlyMode" and p.get(k) == "force_enabled": continue
    if isinstance(v, dict):
        if not isinstance(p.get(k), dict): p[k] = {}
        p[k].update(v)
    else: p[k] = v
for k in p:
    if k not in want: print("keep", k)
if d == old: print("same")
json.dump(d, open(new, "w"), indent=2)
PY
  }
  ff_policy() { # NEW FILE; the folder and the file can be read by every user, or Firefox runs without the policy
    mkdir -p "$(dirname "$2")" && backup_file "$2" && cat "$1" >"$2" && chmod 755 /etc/firefox /etc/firefox/policies && chmod 644 "$2"
  }
  # Firefox reads only the file in /etc when there are two, so a first one there starts from the packaged one.
  FD=/usr/lib/firefox/distribution/policies.json; [[ -f $FD ]] || FD=/usr/lib/firefox-esr/distribution/policies.json; SRC=$P; [[ -f $P || ! -f $FD ]] || SRC=$FD
  fp=""; [[ -f $FD ]] && pkg_listed "$FD" && fp=$FD
  t=$(mktemp); ff=$(ff_merge "$SRC" "$t" "$fp")
  while read -r l; do
    k=${l#* }
    case $l in
      drop\ *) [[ ${FIREFOX_POLICY,,} == no ]] && report "$SRC: $k weakens Firefox (FIREFOX_POLICY=no)" ||
               end_warn "$SRC: $k is taken out of the Firefox policy$( [[ $k == Proxy || $k == *network.proxy* ]] && echo " - if the README asks for a proxy, set FIREFOX_PROXY_REQUIRED=\"yes\" and put it back from the backup folder")" ;;
      keep\ *) report "$SRC sets $k - kept; compare it with the README" ;;
    esac
  done <<<"$ff"
  if [[ ! -s $t ]]; then report "the Firefox policy could not be read (python3 is missing?) - left alone"
  elif [[ -f $P && $'\n'$ff == *$'\nsame' && $(stat -c %a "$P") == ??[4-7] && $(stat -c %a /etc/firefox /etc/firefox/policies | grep -c '[5-7]$') == 2 ]]; then
    ok "$P blocks pop-ups and telemetry"
  elif [[ ${FIREFOX_POLICY,,} == no ]]; then report "no hardened Firefox policy in $P (FIREFOX_POLICY=no)"
  else fix "Firefox policy $P: pop-ups blocked, telemetry and studies off$( [[ ${FIREFOX_PASSWORD_MANAGER,,} == yes ]] || echo ", password saving off") ($( [[ -f $SRC ]] && echo "merged into $SRC" || echo new file))" ff_policy "$t" "$P"; fi
  rm -f "$t"
fi
section "Firefox profiles: safety prefs a user turned off (every user)"
# A profile's user.js or prefs.js line that turns one of the prefs locked above off (false; OCSP 0 or 2) goes, so that no
# file of the user says otherwise (a copy in the backup folder). Firefox writes prefs.js again when it closes, so a running
# one is named. FIREFOX_POLICY="no" only reports them.
FF_BAD='^[[:space:]]*user_pref\([[:space:]]*"(xpinstall\.signatures\.required|browser\.safebrowsing\.(malware|phishing|downloads)\.enabled|dom\.disable_open_during_load'
[[ ${FIREFOX_SITE_ADDONS:-no} == [Yy][Ee][Ss] ]] || FF_BAD+='|xpinstall\.whitelist\.required'
FF_BAD+=')"[[:space:]]*,[[:space:]]*false[[:space:]]*\)|^[[:space:]]*user_pref\([[:space:]]*"security\.OCSP\.enabled"[[:space:]]*,[[:space:]]*[02][[:space:]]*\)'
ff_user_fix() { # FILE: without the lines that turn a safety pref off; a comment stays when nothing else was in it
  local t; t=$(mktemp) || return 1
  CP_RE=$FF_BAD awk '$0 ~ ENVIRON["CP_RE"] { n++; next } { print; o++ } END { if (!o) print "// cp scripts took out the prefs that turned safety settings off (copy in the backup folder)" }' "$1" >"$t" &&
    backup_file "$1" && put_back "$t" "$1" || { rm -f "$t"; return 1; }
}
nff=0
for x in /home/*/.mozilla/firefox/*/user.js /home/*/.mozilla/firefox/*/prefs.js /root/.mozilla/firefox/*/user.js /root/.mozilla/firefox/*/prefs.js \
         /home/*/snap/firefox/common/.mozilla/firefox/*/user.js /home/*/snap/firefox/common/.mozilla/firefox/*/prefs.js; do
  [[ -f $x ]] || continue
  mapfile -t bl < <(grep -E "$FF_BAD" "$x" | sed -E 's/^[[:space:]]*user_pref\([[:space:]]*"([^"]+)".*/\1/' | sort -u)
  (( ${#bl[@]} )) || continue
  nff=$((nff+1)); o=$(stat -c %U "$x")
  if [[ ${FIREFOX_POLICY,,} == no ]]; then report "$x turns ${bl[*]} off (FIREFOX_POLICY=no)"; continue; fi
  pgrep -u "$o" -x firefox >/dev/null 2>&1 || pgrep -u "$o" -x firefox-esr >/dev/null 2>&1 || pgrep -u "$o" -f '/firefox(-esr)?(-bin)?( |$)' >/dev/null 2>&1 &&
    end_warn "Firefox runs for $o: close it, or it writes the old values into $x again"
  fix "$x: take out ${bl[*]} turned off (the policy locks them on; copy in the backup folder)" ff_user_fix "$x"
done
(( nff )) || ok "no Firefox profile turns add-on signatures, Safe Browsing, the pop-up blocker or OCSP off"
report "Firefox settings are per user and are done in the browser: Settings > Privacy & Security (block pop-ups, warn on add-on installs, block dangerous downloads, HTTPS-only). No key has scored these yet."
snap list firefox >/dev/null 2>&1 && report "Firefox is installed as a snap. The CP17 README required the Mozilla PPA version instead - read the README before changing anything"

section "Chromium and Chrome profiles (every user)"
# A profile's Preferences file holds per-user content settings (0 default, 1 allow, 2 block). A State-round Mint
# image scored "Chromium blocks intrusive ads" from profile.default_content_setting_values.subresource_filter in the
# auto-login user's Preferences: 1 had been planted, only 2 passed, and managed policies did not satisfy it.
# The browser rewrites Preferences when it exits, so the user's browser is closed first (CHROMIUM_CLOSE).
CHR_BLOCK=(popups subresource_filter ads automatic_downloads mixed_script)
mapfile -t PREFS < <(find /home /root -maxdepth 6 -path '*/.config/*' -name Preferences \( -path '*/chromium/*' -o -path '*/google-chrome*/*' -o -path '*/BraveSoftware/*' -o -path '*/microsoft-edge*/*' \) 2>/dev/null)
chr_scan() { # file -> lines "key value" for the settings that need a change, plus info lines prefixed with #
  python3 -I - "$1" "${CHR_BLOCK[@]}" <<'PY'
import json, sys
f, block = sys.argv[1], sys.argv[2:]
try: d = json.load(open(f))
except Exception as e: print(f"# unreadable: {e}"); sys.exit()
dc = d.get("profile", {}).get("default_content_setting_values", {})
for k, v in sorted(dc.items()): print(f"# default_content_setting_values.{k} = {v}")
for k in block:
    if dc.get(k) == 1: print(f"profile.default_content_setting_values.{k} 2")
ex = d.get("profile", {}).get("content_settings", {}).get("exceptions", {})
for k in block:
    for site, val in (ex.get(k) or {}).items():
        if isinstance(val, dict) and val.get("setting") == 1: print(f"# exception: {k} allowed for {site}")
sb = d.get("safebrowsing", {})
if sb.get("enabled") is False: print("safebrowsing.enabled true")
for path in ("https_only_mode_enabled", "credentials_enable_service"):
    if path in d: print(f"# {path} = {d[path]}")
if d.get("download", {}).get("prompt_for_download") is False: print("# download.prompt_for_download = false")
ext = d.get("extensions", {}).get("settings", {})
for eid, e in ext.items():
    m = e.get("manifest", {})
    if m.get("name") and e.get("location") not in (5, 10): print(f"# extension {eid}: {m.get('name')} (location {e.get('location')})")
hp = d.get("homepage"); su = d.get("session", {}).get("startup_urls")
if hp: print(f"# homepage = {hp}")
if su: print(f"# startup_urls = {su}")
PY
}
chr_apply() { # file key value ...
  local f=$1 owner; shift
  owner=$(stat -c %U "$f")
  if pgrep -u "$owner" -f '(chromium|chrome|brave|msedge)' >/dev/null; then
    [[ ${CHROMIUM_CLOSE,,} == no ]] && { echo "the browser of $owner is running and CHROMIUM_CLOSE=no; it would overwrite the change"; return 1; }
    pkill -u "$owner" -f '(chromium|chrome|brave|msedge)'; sleep 3; pkill -9 -u "$owner" -f '(chromium|chrome|brave|msedge)' 2>/dev/null; sleep 1
  fi
  backup_file "$f"
  python3 -I - "$f" "$@" <<'PY'
import json, sys
f, kv = sys.argv[1], sys.argv[2:]
d = json.load(open(f))
for k, v in zip(kv[0::2], kv[1::2]):
    cur = d; parts = k.split(".")
    for p in parts[:-1]: cur = cur.setdefault(p, {})
    cur[parts[-1]] = json.loads(v)
with open(f, "r+") as fh:   # same inode: owner and mode stay
    fh.seek(0); json.dump(d, fh, separators=(",", ":")); fh.truncate()
PY
}
if (( ${#PREFS[@]} == 0 )); then info "no Chromium-family browser profiles found"; fi
for f in "${PREFS[@]}"; do
  is_protected_path "$f" && continue
  todo=()
  while IFS= read -r l; do
    if [[ $l == '#'* ]]; then info "$f: ${l#\# }"; else todo+=($l); fi
  done < <(chr_scan "$f")
  if (( ${#todo[@]} )) && [[ ${CHROMIUM_PROFILE_HARDEN,,} != no ]]; then
    fix "browser profile $f: $(printf '%s=%s ' "${todo[@]}") (1 allow -> 2 block) [State-round Mint]" chr_apply "$f" "${todo[@]}"
  elif (( ${#todo[@]} )); then report "browser profile $f needs: ${todo[*]} (CHROMIUM_PROFILE_HARDEN=no)"
  else ok "browser profile $f: no content setting allows what should be blocked"; fi
done

CP_CAT="APP-CONFIG"
section "Application settings for installed servers (report only; change them by hand, then restart the service)"
reviewed() { # service label : only review settings of services the README requires
  is_protected_service "$1" && return 0
  info "$2 is installed but not in REQUIRED_SERVICES - its settings are not reviewed (disable it in 50-services.sh instead)"
  return 1
}
# The file vsftpd really reads is the one its command line names (a drop-in may start it with another one), and "-oKEY=VALUE"
# options there win over every file.
VS_F=/etc/vsftpd.conf; VS_EXEC=""; VS_O=()
if x=$(unit_exec vsftpd 2>/dev/null); then
  VS_EXEC=${x%%$'\t'*}; mapfile -t w < <(unit_exec_words vsftpd)
  for o in "${w[@]:1}"; do case $o in -o?*) VS_O+=("${o#-o}") ;; -*) ;; /*) VS_F=$o ;; esac; done
fi
if [[ -f $VS_F ]] && reviewed vsftpd vsftpd; then
  F=$VS_F
  [[ $F != /etc/vsftpd.conf ]] && info "vsftpd reads $F (named on its command line in $VS_EXEC), not /etc/vsftpd.conf: that file is checked"
  # As vsftpd reads its file: spaces before a key do not count, YES, TRUE and 1 are the same, and with no anonymous_enable
  # line anonymous visitors are let in. vs_raw gives the value as written.
  vs_raw() { awk -v k="$1" '{ sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, ""); i = index($0, "="); if (i && substr($0, 1, i - 1) == k) v = substr($0, i + 1) } END { print v }' "${2:-$F}"; }
  vs_get() {
    local v; v=$(vs_raw "$1"); v=${v^^}
    case $1 in *umask|max_login_fails|delay_failed_login) ;; *) case $v in TRUE|1) v=YES ;; FALSE|0) v=NO ;; esac ;; esac
    [[ -z $v && $1 == anonymous_enable ]] && v=YES
    echo "$v"
  }
  vs_apply() { # key=value ... ; restart, and put the old file back if vsftpd does not come up
    local kv
    backup_file "$F"; undo_save "$F" || return 1
    for kv in "$@"; do kv_eq_set "$F" "${kv%%=*}" "${kv#*=}"; done
    systemctl restart vsftpd; sleep 1
    if ! systemctl is-active --quiet vsftpd; then
      echo "vsftpd did not start with the new settings; restoring $F"
      undo_back "$F"; systemctl restart vsftpd
      return 1
    fi
    undo_drop
  }
  # A "-oKEY=VALUE" on the command line that switches a protection off, from a unit file or drop-in of no package, goes (the
  # setting in the file then counts); the rest of the line and the drop-in's other lines (LimitNOFILE ...) stay.
  vs_weak() { # KEY=VALUE -> 0 when it switches a protection off
    local k=${1%%=*} v=${1#*=}; v=${v^^}; case $v in TRUE|1) v=YES ;; FALSE|0) v=NO ;; esac
    case $k in
      anon_upload_enable|anon_mkdir_write_enable|anon_other_write_enable|ls_recurse_enable|pasv_promiscuous|port_promiscuous|virtual_use_local_privs|\
      chroot_list_enable|ssl_sslv2|ssl_sslv3|ssl_tlsv1|ssl_tlsv1_1) [[ $v == YES ]] ;;
      anonymous_enable) [[ $v == YES && ${FTP_MODE,,} != anonymous-only ]] ;;
      xferlog_enable|anon_world_readable_only|ssl_enable|force_local_logins_ssl|force_local_data_ssl|chroot_local_user|require_ssl_reuse|hide_ids) [[ $v == NO && $(vs_get "$k") != NO ]] ;;
      local_umask|anon_umask) [[ $v =~ ^[0-7]+$ ]] && case ${v: -1} in 2|3|6|7) false ;; *) true ;; esac ;;
      *) false ;;
    esac
  }
  vs_o_bad=(); for o in "${VS_O[@]}"; do vs_weak "$o" && vs_o_bad+=("$o"); done
  vs_exec_line() { # LINE -> without the weak -o words
    local l=$1 o; for o in "${vs_o_bad[@]}"; do l=$(KEY="-o$o" awk '{ n = split($0, w, /[ \t]+/); s = ""; for (i = 1; i <= n; i++) if (w[i] != ENVIRON["KEY"]) s = s (s == "" ? "" : " ") w[i]; print s }' <<<"$l"); done; printf '%s\n' "$l"
  }
  vs_exec_fix() {
    undo_save "$VS_EXEC" || return 1
    edit_file_with "$VS_EXEC" unit_exec_stream "$VS_EXEC" vs_exec_line || { undo_back "$VS_EXEC"; return 1; }
    systemctl daemon-reload; systemctl restart vsftpd; sleep 1
    if ! systemctl is-active --quiet vsftpd; then
      echo "vsftpd did not start without the options; restoring $VS_EXEC"; undo_back "$VS_EXEC"; systemctl daemon-reload; systemctl restart vsftpd; return 1
    fi
    undo_drop
  }
  if (( ${#vs_o_bad[@]} )); then
    if [[ $VS_EXEC == /etc/* || $VS_EXEC == /run/* ]] && ! is_pkg_file "$VS_EXEC" && [[ ${VSFTPD_HARDEN,,} != no ]]; then
      fix "vsftpd: $VS_EXEC starts it with $(printf -- "-o%s " "${vs_o_bad[@]}") (over the settings in $F): those options taken out, then restart" vs_exec_fix
    else report "vsftpd: $VS_EXEC starts it with $(printf -- "-o%s " "${vs_o_bad[@]}"), which wins over $F"; fi
  fi
  if [[ ${FTP_MODE,,} == anonymous-only ]]; then
    # README: "allow users to log in only as anonymous". Upload/mkdir off is standard vsftpd hardening.
    # None of this is in an answer key: UNTESTED for score.
    todo=()
    [[ $(vs_get anonymous_enable) == YES && -n $(vs_raw anonymous_enable) ]] || todo+=("anonymous_enable=YES")
    [[ $(vs_get local_enable) == NO ]] || todo+=("local_enable=NO")
    [[ $(vs_get anon_upload_enable) == YES ]] && todo+=("anon_upload_enable=NO")
    [[ $(vs_get anon_mkdir_write_enable) == YES ]] && todo+=("anon_mkdir_write_enable=NO")
    # Anonymous users see anon_root. The Mint image had it set to "/", exposing the whole disk.
    cur_root=$(vs_raw anon_root)
    # On the CP19 Mint image only anon_root=/var/ftp scored (/srv/ftp did not), and /var/ftp did not exist.
    # So FTP_ANON_ROOT is made a link to FTP_ROOT, where the README says the files are, and anon_root points at it.
    want_root=${FTP_ANON_ROOT:-$FTP_ROOT}
    # Another folder with that name does not hold the README's files. An empty one makes room for the link.
    if [[ -d $FTP_ROOT && -d $want_root && ! $want_root -ef $FTP_ROOT && -z $(ls -A "$FTP_ROOT") && -n $(ls -A "$want_root") ]]; then
      report "vsftpd: FTP_ROOT ($FTP_ROOT) is empty and $want_root (FTP_ANON_ROOT) has files: anonymous visitors get $want_root"
    elif [[ -d $FTP_ROOT && -e $want_root && ! $want_root -ef $FTP_ROOT ]]; then
      if [[ -d $want_root && ! -L $want_root && -z $(ls -A "$want_root") ]]; then fix "remove the empty folder $want_root to make it a link to $FTP_ROOT" rmdir "$want_root" || want_root=$FTP_ROOT
      else end_warn "vsftpd: $want_root (FTP_ANON_ROOT) exists and is not FTP_ROOT ($FTP_ROOT), so anonymous visitors get $FTP_ROOT itself"; want_root=$FTP_ROOT; fi
    fi
    if [[ -n $want_root && -d $FTP_ROOT ]]; then
      if [[ ! -e $want_root ]]; then
        fix "link $want_root -> $FTP_ROOT so the anonymous root the scorer expects exists" ln -s "$FTP_ROOT" "$want_root"
      fi
      [[ $cur_root != "$want_root" ]] && { [[ -e $want_root ]] || ! is_apply; } && todo+=("anon_root=$want_root")
    fi
    if (( ${#todo[@]} )); then fix "vsftpd anonymous-only: ${todo[*]} in $F, then restart vsftpd [README; untested for score]" vs_apply "${todo[@]}"
    else ok "vsftpd is anonymous-only with anonymous uploads off"; fi
  elif [[ ${FTP_MODE,,} == local ]]; then
    # README: users sign in with their own local accounts, no anonymous FTP, each locked into their home, every transfer
    # logged. chroot_list_enable is turned off because with chroot_local_user=YES the list names users NOT locked in.
    # allow_writeable_chroot: vsftpd 3 refuses a chrooted login into a home the user can write to. write_enable is
    # left as it is (the README says whether uploads are needed). local_umask 000 makes uploads world-writable.
    todo=()
    [[ $(vs_get anonymous_enable) == NO ]] || todo+=("anonymous_enable=NO")
    [[ $(vs_get local_enable) == YES ]] || todo+=("local_enable=YES")
    [[ $(vs_get chroot_local_user) == YES ]] || todo+=("chroot_local_user=YES")
    [[ $(vs_get chroot_list_enable) == YES ]] && todo+=("chroot_list_enable=NO")
    [[ $(vs_get allow_writeable_chroot) == YES ]] || todo+=("allow_writeable_chroot=YES")
    [[ $(vs_get xferlog_enable) == YES ]] || todo+=("xferlog_enable=YES")
    [[ $(vs_get local_umask) =~ ^0+$ ]] && todo+=("local_umask=022")
    if (( ${#todo[@]} )); then fix "vsftpd local accounts only: ${todo[*]} in $F, then restart vsftpd [README]" vs_apply "${todo[@]}"
    else ok "vsftpd: local accounts only, chrooted, transfers logged"; fi
  else
    info "FTP_MODE is not set in config.conf - if the README says who may log in to FTP, set FTP_MODE=\"anonymous-only\" or \"local\", or edit $F by hand"
    report "vsftpd: anonymous_enable=$(vs_get anonymous_enable) local_enable=$(vs_get local_enable) anon_upload_enable=$(vs_get anon_upload_enable) anon_mkdir_write_enable=$(vs_get anon_mkdir_write_enable)"
  fi
  # Settings that are right whatever FTP_MODE says (vsftpd.conf(5), CIS): anonymous visitors only read files every user
  # may read and cannot upload, make, rename or delete anything (VSFTPD_ANON_UPLOAD="yes" keeps uploads for a README
  # drop box); every transfer is logged; at most 3 failed logins per session and the pause after one kept; no
  # recursive listings (ls -R loads the server); data connections only to and from the client itself (no FXP or FTP
  # bounce); uploads not writable by others (a umask without the others-write bit becomes 022).
  if [[ ${VSFTPD_HARDEN,,} != no ]]; then
    todo=()
    if [[ $(vs_get anonymous_enable) == YES ]]; then
      if [[ ${VSFTPD_ANON_UPLOAD,,} != yes ]]; then
        for k in anon_upload_enable anon_mkdir_write_enable anon_other_write_enable; do [[ $(vs_get $k) == YES ]] && todo+=("$k=NO"); done
      fi
      [[ $(vs_get anon_world_readable_only) == NO ]] && todo+=("anon_world_readable_only=YES")
    fi
    [[ $(vs_get xferlog_enable) == YES ]] || todo+=("xferlog_enable=YES")
    mlf=$(vs_get max_login_fails); [[ $mlf =~ ^[0-9]+$ ]] && (( mlf > 3 || mlf == 0 )) && todo+=("max_login_fails=3")
    dfl=$(vs_get delay_failed_login); [[ $dfl == 0 ]] && todo+=("delay_failed_login=1")
    for k in ls_recurse_enable pasv_promiscuous port_promiscuous; do [[ $(vs_get $k) == YES ]] && todo+=("$k=NO"); done
    # vsftpd reads an octal option without its leading 0 as a decimal number: anon_umask=77 is 0115, which lets others write.
    for k in local_umask anon_umask; do
      u=$(vs_get $k); [[ $u =~ ^[0-7]{1,4}$ ]] || continue
      case ${u: -1} in 2|3|6|7) [[ $u == 0* ]] || todo+=("$k=0$u") ;; *) todo+=("$k=022") ;; esac
    done
    for k in file_open_mode chown_upload_mode; do u=$(vs_get $k); [[ $u =~ ^[1-7][0-7]{2,3}$ ]] && todo+=("$k=0$u"); done
    # virtual_use_local_privs: virtual users (guest_enable) get the rights of local accounts instead of the anonymous ones.
    [[ $(vs_get guest_enable) == YES && $(vs_get virtual_use_local_privs) == YES ]] && todo+=("virtual_use_local_privs=NO")
    # With chroot_local_user=YES the chroot list names the users who are NOT locked into their folder.
    if [[ $(vs_get chroot_local_user) == YES && $(vs_get chroot_list_enable) == YES ]]; then
      cl=$(vs_raw chroot_list_file); cl=${cl:-/etc/vsftpd.chroot_list}; cn=$(grep -vE '^[[:space:]]*(#|$)' "$cl" 2>/dev/null | paste -sd' ' -)
      if [[ ${VSFTPD_CHROOT_LIST_KEEP,,} == yes ]]; then report "vsftpd: chroot_list_enable=YES with chroot_local_user=YES: ${cn:-nobody} ($cl) may leave the FTP folder (VSFTPD_CHROOT_LIST_KEEP)"
      else report "vsftpd: chroot_list_enable=YES with chroot_local_user=YES let ${cn:-nobody} ($cl) out of the FTP folder"; todo+=("chroot_list_enable=NO"); fi
    fi
    if (( ${#todo[@]} )); then fix "vsftpd hardening: ${todo[*]} in $F, then restart vsftpd [vsftpd.conf(5), CIS]" vs_apply "${todo[@]}"
    else ok "vsftpd: anonymous read-only, transfers logged, login failures limited, no ls -R, no FXP/bounce, uploads not world-writable"; fi
    # The PAM service vsftpd asks (pam_service_name): "auth sufficient pam_succeed_if.so user = NAME" lets NAME in with any
    # password. Virtual users' files (pam_pwdfile, pam_userdb) have no pam_unix, so module 20 leaves them; the line is commented out
    # here, as long as another auth line still checks the password.
    vp=$(vs_raw pam_service_name); vp=/etc/pam.d/${vp:-vsftpd}
    vs_psi='^[[:space:]]*-?auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+([^[:space:]]*/)?pam_succeed_if\.so'
    vs_pam_ok() { awk '/^[[:space:]]*(#|$)/ { next } $1 == "@include" { inc = 1; next } { t = tolower($1); sub(/^-/, "", t); if (t !~ /^(auth|account|password|session)$/ || NF < 3) bad = 1
        if (t == "auth" && $0 !~ /pam_(succeed_if|permit|deny|env|shells|listfile|nologin|faildelay|warn)\.so/) chk = 1 } END { exit bad || !(chk || inc) }' "$1"; }
    if [[ -f $vp ]] && ! is_protected_path "$vp" && grep -Eiq "$vs_psi" "$vp"; then
      fix "vsftpd: $vp: comment out '$(grep -Ei "$vs_psi" "$vp" | paste -sd';')' (that account logs in with any password)" safe_sed "$vp" vs_pam_ok "s#^(${vs_psi#^}.*)\$#\# disabled by cp scripts: \\1#I"
    fi
    # Files only vsftpd needs: its private key (rsa/dsa_private_key_file, or the certificate file that holds it) for root alone.
    for k in rsa_private_key_file dsa_private_key_file rsa_cert_file; do
      kf=$(vs_raw $k); [[ -f $kf ]] || continue
      [[ $k == rsa_cert_file ]] && { [[ -n $(vs_raw rsa_private_key_file) ]] || ! grep -q 'PRIVATE KEY' "$kf"; } && continue
      m=$(stat -c %a "$kf"); (( 8#$m & 8#077 )) && fix "vsftpd: $kf (its private key) mode 600 (was $m)" chmod 600 "$kf"
    done
    # TCP wrappers: "setenv VSFTPD_LOAD_CONF FILE" in hosts.allow gives the clients of that line other settings (another
    # anonymous root, write rights). Commented out.
    if [[ -f /etc/hosts.allow ]] && grep -Eiq '^[^#]*setenv[[:space:]]+VSFTPD_LOAD_CONF' /etc/hosts.allow; then
      while IFS= read -r l; do report "vsftpd: /etc/hosts.allow gives some clients other settings: $l"; done < <(grep -Ei '^[^#]*setenv[[:space:]]+VSFTPD_LOAD_CONF' /etc/hosts.allow)
      fix "vsftpd: comment out the VSFTPD_LOAD_CONF lines of /etc/hosts.allow" safe_sed /etc/hosts.allow true 's/^([^#]*setenv[[:space:]]+VSFTPD_LOAD_CONF.*)$/# disabled by cp scripts: \1/I'
    fi
  fi
  # Per-account settings (user_config_dir): a local_root of / or a system folder hands that account the whole disk.
  # VSFTPD_USER_ROOTS ("user=/folder") gives the README's folder; anything else is reported.
  ucd=$(vs_raw user_config_dir)
  if [[ -n $ucd && -d $ucd ]]; then
    for uf in "$ucd"/*; do
      [[ -f $uf ]] || continue
      un=$(basename "$uf"); lr=$(vs_raw local_root "$uf")
      want_lr=""; for e in "${VSFTPD_USER_ROOTS[@]}"; do [[ ${e%%=*} == "$un" ]] && want_lr=${e#*=}; done
      if [[ -n $want_lr && $lr != "$want_lr" ]]; then
        fix "vsftpd: $uf local_root=$want_lr (was ${lr:-unset}) [VSFTPD_USER_ROOTS]" kv_eq_set "$uf" local_root "$want_lr"
      elif [[ -z $want_lr && $lr =~ ^/(etc|root|boot|usr|var|bin|sbin|lib|home)?/?$ ]]; then
        end_warn "vsftpd: $uf gives $un local_root=$lr (the whole disk or a system folder) - set the README's folder in VSFTPD_USER_ROOTS (\"$un=/folder\")"
      elif [[ -z $want_lr && -n $lr ]]; then
        # The account's own folder: its home, or for a virtual user the main local_root with $USER, or a folder named after it.
        uh=$(getent passwd "$un" | cut -d: -f6); mr=$(vs_raw local_root); tok=$(vs_raw user_sub_token)
        [[ -z $uh && -n $tok && $mr == *"$tok"* ]] && uh=${mr//"$tok"/$un}
        if [[ -n $uh && ${lr%/} != "${uh%/}" && $lr != "${uh%/}"/* ]] || [[ -z $uh && "/${lr#/}/" != */"$un"/* ]]; then
          end_warn "vsftpd: $uf gives $un local_root=$lr, outside its own folder${uh:+ ($uh)} - set the README's folder in VSFTPD_USER_ROOTS (\"$un=/folder\")"
        fi
      fi
      for k in write_enable anon_other_write_enable anon_upload_enable anon_mkdir_write_enable; do
        [[ $(vs_raw $k "$uf" | tr a-z A-Z) =~ ^(YES|TRUE|1)$ ]] && report "vsftpd: $uf lets $un write ($k=YES) - check it against the README"
      done
      m=$(stat -c %a "$uf"); (( 8#$m & 8#022 )) && fix "chmod go-w $uf (was $m)" chmod go-w "$uf"
    done
  fi
  report "vsftpd, decide by hand: write_enable=$(vs_get write_enable) (NO if nobody uploads), ssl_enable=$(vs_get ssl_enable), xferlog_enable=$(vs_get xferlog_enable), anon_umask=$(vs_get anon_umask) and local_umask=$(vs_get local_umask) (077 or 022 is usual; 000 makes uploads world-writable)"
  ar=$(vs_raw anon_root); ar=${ar:-/srv/ftp}
  [[ -d $ar ]] && info "FTP root $ar: $(stat -c '%A %U:%G' "$ar") - anonymous login fails if the ftp user can write to this directory itself"
fi
# web_codes: "port:status" of / on every web port that listens; it has to be the same after an edit.
web_codes() {
  local p; for p in $(ss -Hltn 2>/dev/null | awk '{sub(/.*:/, "", $4); print $4}' | grep -xE '80|8000|8008|8080|8081|8888' | sort -un); do
    printf '%s:%s ' "$p" "$( { exec 3<>"/dev/tcp/127.0.0.1/$p" && printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3 && timeout 5 head -n 1 <&3; } 2>/dev/null | awk '{print $2}')"
  done; }
# listing_warn CODES-BEFORE OPTION SERVER: a site whose front page was a folder listing now answers 403; the player has to know.
listing_warn() {
  local c now; is_apply || return 0; sleep 1; now=" $(web_codes)"
  for c in $1; do [[ $c == *:200 && $now == *" ${c%:*}:403 "* ]] &&
    end_warn "$3: the site on port ${c%:*} was a folder listing and answers 403 now - if the README needs the listing, set $2=\"no\" and put the files back from $CP_BACKUP"; done
  return 0
}
# Apache information leaks. Each directive is set wherever it is active (apache2.conf, conf-enabled, sites-enabled,
# vhosts can override the global value), or in conf-available/security.conf when it is set nowhere. The change is
# kept only if "apache2ctl configtest" passes and the site still answers afterwards; otherwise every file goes back.
if [[ -d /etc/apache2 ]] && command -v apache2ctl >/dev/null && is_protected_service apache2; then
  declare -A AP_WANT=([ServerTokens]=Prod [ServerSignature]=Off [TraceEnable]=Off)
  ap_files() { # directive -> real paths of enabled files that set it (a2ensite makes links: grep -R follows them)
    grep -RlEis "^[[:space:]]*$1[[:space:]]" /etc/apache2/apache2.conf /etc/apache2/conf-enabled /etc/apache2/sites-enabled 2>/dev/null |
      while IFS= read -r f; do readlink -f "$f"; done | sort -u
  }
  ap_val() { grep -rhEis "^[[:space:]]*$1[[:space:]]" "${@:2}" 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ' '; }
  ap_http() { curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1/ 2>/dev/null; }
  ap_todo=()
  for k in ServerTokens ServerSignature TraceEnable; do
    mapfile -t fs < <(ap_files "$k")
    if (( ${#fs[@]} == 0 )); then ap_todo+=("$k"); info "apache2: $k is not set (default is the insecure value)"; continue; fi
    v=$(ap_val "$k" "${fs[@]}")
    if [[ ${v,,} == "${AP_WANT[$k],,} " ]]; then ok "apache2: $k ${AP_WANT[$k]}"; else ap_todo+=("$k"); info "apache2: $k = $v in ${fs[*]}"; fi
  done
  ap_apply() {
    local k f fs touched before after sec
    sec=$(readlink -f /etc/apache2/conf-available/security.conf)
    [[ -f $sec ]] || { mkdir -p "$(dirname "$sec")"; : >"$sec"; }
    mapfile -t touched < <(echo "$sec"; for k in "$@"; do ap_files "$k"; done | sort -u)
    undo_save "${touched[@]}" || return 1
    before=$(ap_http)
    for k in "$@"; do
      mapfile -t fs < <(ap_files "$k")
      (( ${#fs[@]} )) || fs=("$sec")
      for f in "${fs[@]}"; do
        backup_file "$f"
        if grep -Eiq "^[[:space:]]*${k}[[:space:]]" "$f"; then
          sed -E -i "s|^([[:space:]]*)${k}[[:space:]].*|\\1$k ${AP_WANT[$k]}|I" "$f"
        else nl_end "$f"; printf '%s %s\n' "$k" "${AP_WANT[$k]}" >>"$f"; fi
      done
    done
    [[ -e /etc/apache2/conf-enabled/security.conf ]] || a2enconf -q security
    if apache2ctl configtest 2>&1 && systemctl reload apache2 && sleep 1 && systemctl is-active --quiet apache2; then
      after=$(ap_http)
      # A site that answered before must still answer the same way (a 5xx or no answer means the change broke it).
      if [[ $before != 000 && ${before:0:1} != 5 ]] && [[ $after == 000 || ${after:0:1} == 5 ]]; then
        echo "the site answered $before before and $after after; restoring"
      else echo "site check: HTTP $before before, $after after"; undo_drop; return 0; fi
    else echo "apache2 configtest or reload failed; restoring"; fi
    undo_back "${touched[@]}"; systemctl reload apache2; return 1
  }
  if (( ${#ap_todo[@]} )) && [[ ${APACHE_HARDEN,,} != no ]]; then
    fix "apache2: set ${ap_todo[*]} to ${AP_WANT[ServerTokens]}/${AP_WANT[ServerSignature]}/${AP_WANT[TraceEnable]}, configtest, reload, check the site (rolled back on failure)" ap_apply "${ap_todo[@]}"
  elif (( ${#ap_todo[@]} )); then report "apache2: ${ap_todo[*]} not hardened (APACHE_HARDEN=no)"; fi
fi
# Directory listing: "Indexes" on an active Options line (apache2.conf, enabled sites and confs). Removed with the
# same configtest + site check + rollback as above. A State-round style check; option APACHE_HARDEN.
if [[ -d /etc/apache2 ]] && command -v apache2ctl >/dev/null && is_protected_service apache2; then
  # "Options All" has Indexes in it, unless the line takes it out again.
  ap_idx_lines() { grep -HnEi '^[[:space:]]*Options[^#]*([[:space:]]|\+)(Indexes|All)\b' "$@" 2>/dev/null | grep -vi -- '-Indexes'; }
  mapfile -t idx < <(find -L /etc/apache2/apache2.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled -type f 2>/dev/null | while IFS= read -r f; do [[ -n $(ap_idx_lines "$f") ]] && readlink -f "$f"; done | sort -u)
  ap_noindex() {
    local f before after; undo_save "$@" || return 1
    before=$(ap_http)
    for f in "$@"; do
      backup_file "$f"
      # "Options Indexes FollowSymLinks" -> "Options FollowSymLinks"; "+Indexes" -> "-Indexes"; a bare "Options" -> "Options None";
      # "All" -> what All stands for without Indexes; "+All" -> "+All -Indexes"
      sed -E -i '/^[[:space:]]*Options[[:space:]]/I { s/[[:space:]]\+Indexes\b/ -Indexes/gI; s/([[:space:]])Indexes\b[[:space:]]*/\1/gI
        /-Indexes/I!s/([[:space:]]\+All)\b/\1 -Indexes/I; s/([[:space:]])All\b/\1FollowSymLinks SymLinksIfOwnerMatch Includes ExecCGI/I; s/^([[:space:]]*Options)[[:space:]]*$/\1 None/I }' "$f"
    done
    if apache2ctl configtest 2>&1 && systemctl reload apache2 && sleep 1 && systemctl is-active --quiet apache2; then
      after=$(ap_http)
      if ! { [[ $before != 000 && ${before:0:1} != 5 ]] && [[ $after == 000 || ${after:0:1} == 5 ]]; }; then echo "site check: HTTP $before before, $after after"; undo_drop; return 0; fi
      echo "the site answered $before before and $after after; restoring"
    else echo "apache2 configtest or reload failed; restoring"; fi
    undo_back "$@"; systemctl reload apache2; return 1
  }
  if (( ${#idx[@]} )) && [[ ${APACHE_HARDEN,,} != no ]]; then
    ap_idx_lines "${idx[@]}" | sed "s|^|      |" | tee -a "$CP_LOG"; wc=$(web_codes)
    fix "apache2: turn off directory listing (Indexes) in ${idx[*]}, configtest, reload, check the site" ap_noindex "${idx[@]}" && listing_warn "$wc" APACHE_HARDEN apache2
  elif (( ${#idx[@]} )); then report "apache2 directory listing is on in: ${idx[*]} (APACHE_HARDEN=no)"
  else ok "apache2: no directory listing"; fi
fi
# Postfix: mynetworks lists the clients Postfix relays mail for without authentication. 0.0.0.0/0 (or any network
# wider than the loopback and the README's own LAN) makes it an open relay. Postfix's own default is the loopback.
if command -v postconf >/dev/null && [[ -f /etc/postfix/main.cf ]]; then
  pf_open() { # mynetworks value -> 0 if it trusts the world or a very wide network
    local n; for n in ${1//,/ }; do
      case $n in 0.0.0.0/0|0.0.0.0/1|128.0.0.0/1|\[::\]/0|::/0|\[::/0\]|0/0|*/[0-7]) return 0 ;; esac
    done; return 1
  }
  # pf_reload: the new settings in the running postfix; one that is off stays off (reload fails there, and restart would start it).
  pf_reload() { svc_on postfix || return 0; systemctl reload postfix || systemctl restart postfix; }
  # The value as Postfix sees it: $names filled in, networks read from a file ("/path") or a cidr: table, and a master.cf
  # service with its own "-o mynetworks=". pf_find prints what is open to everyone: "net N", "plain FILE", "cidr FILE", "svc NAME".
  pf_val() { postconf -hx "$1" 2>/dev/null || postconf -h "$1" 2>/dev/null; }
  pf_tab_open() { local l n; while IFS= read -r l || [[ -n $l ]]; do [[ $l =~ ^[[:space:]]*# ]] && continue
                    for n in ${l//,/ }; do pf_open "$n" && return 0; [[ $2 == cidr ]] && break; done; done <"$1"; return 1; }
  pf_find() {
    local n s v; set -f
    for n in $(pf_val mynetworks | tr ',' ' '); do
      case $n in cidr:/*) [[ -f ${n#cidr:} ]] && pf_tab_open "${n#cidr:}" cidr && echo "cidr ${n#cidr:}" ;;
        /*) [[ -f $n ]] && pf_tab_open "$n" plain && echo "plain $n" ;; *) pf_open "$n" && echo "net $n" ;; esac
    done
    while read -r s v; do for n in ${v//[,=]/ }; do pf_open "$n" && { echo "svc $s"; break; }; done; done < <(postconf -P 2>/dev/null | grep -E '^[^ ]+/mynetworks[ =]')
    set +f
  }
  mn=$(postconf -h mynetworks 2>/dev/null)
  info "postfix mynetworks = $mn"
  [[ -n $(postconf -n 2>/dev/null | grep '^mynetworks_style') ]] && info "postfix: $(postconf -n | grep '^mynetworks_style')"
  pfo=$(pf_find)
  if [[ -n $pfo ]]; then
    # Only what is open to everyone goes: the other networks in the list are the office's, and they stay.
    want=${POSTFIX_MYNETWORKS:-"127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"}; pf_kept=""
    for n in $(set -f; pf_val mynetworks | tr ',' ' '); do pf_open "$n" || [[ " $want " == *" $n "* ]] || pf_kept+="$n "; done
    pf_smtp_ok() { # postfix answers on port 25 with a 220 banner (only checked if it answered before)
      (( PF_SMTP_BEFORE )) || return 0
      timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220
    }
    pf_apply() { # mynetworks value; the files and services come from pfo
      local k x n o fs=(/etc/postfix/main.cf /etc/postfix/master.cf) left
      while read -r k x; do [[ $k == plain || $k == cidr ]] && fs+=("$x"); done <<<"$pfo"
      for x in "${fs[@]}"; do [[ -f $x ]] && backup_file "$x"; done
      [[ -f ${fs[1]} ]] || unset 'fs[1]'
      undo_save "${fs[@]}" || return 1
      while read -r k x; do
        case $k in
          net) postconf -e "mynetworks = $1" ;;
          svc) o=""; set -f; for n in $(postconf -P "$x" 2>/dev/null | sed 's/^[^=]*=//; s/[,{}]/ /g'); do pf_open "$n" || o+="${o:+,}$n"; done; set +f
               if [[ -n $o ]]; then postconf -P "$x=$o"; else postconf -PX "$x"; fi ;;
          plain|cidr) local l n o t; t=$(mktemp)
            while IFS= read -r l || [[ -n $l ]]; do
              o=""; [[ $l =~ ^[[:space:]]*# ]] && { printf '%s\n' "$l"; continue; }
              set -f; for n in ${l//,/ }; do pf_open "$n" || o+="$n "; [[ $k == cidr ]] && break; done; set +f
              if [[ $k == cidr && -z $o && -n $l ]] || [[ $k == plain && -z $o && -n ${l// /} ]]; then printf '# disabled by cp scripts: %s\n' "$l"
              elif [[ $k == plain ]] && (( $(wc -w <<<"$o") != $(wc -w <<<"${l//,/ }") )); then printf '%s\n' "${o% }"
              else printf '%s\n' "$l"; fi
            done <"$x" >"$t"; put_back "$t" "$x" ;;
        esac
      done <<<"$pfo"
      left=$(pf_find)
      if [[ -z $left ]] && postfix check && pf_reload && sleep 1 && pf_smtp_ok; then undo_drop; return 0; fi
      echo "postfix check / reload / SMTP test failed${left:+, or still open: $left}; settings restored"
      undo_back "${fs[@]}"; svc_on postfix && systemctl restart postfix; return 1
    }
    PF_SMTP_BEFORE=0
    timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220 && PF_SMTP_BEFORE=1
    fix "postfix: relays mail for the whole Internet ($(paste -sd';' <<<"$pfo" | sed 's/;/; /g')) - taken out, mynetworks \"$want${pf_kept:+ ${pf_kept% }}\" (POSTFIX_MYNETWORKS), postfix check, reload, SMTP test" pf_apply "$want${pf_kept:+ ${pf_kept% }}" &&
      [[ -n $pf_kept ]] && end_warn "postfix: these networks may still send mail without a password: ${pf_kept% } - compare them with the README"
  else ok "postfix mynetworks is not open"; fi
  mcmode=$(stat -L -c %a /etc/postfix/main.cf)
  if (( 8#$mcmode & 8#022 )); then fix "postfix: main.cf is mode $mcmode (writable by others) - chmod 644" chmod 644 /etc/postfix/main.cf
  else ok "postfix main.cf mode $mcmode"; fi
  for k in smtpd_tls_security_level smtpd_helo_required disable_vrfy_command smtpd_relay_restrictions smtpd_recipient_restrictions inet_interfaces; do
    info "postfix $k = $(postconf -h "$k" 2>/dev/null)"
  done
  # POSTFIX_HARDEN: clients must say HELO, VRFY does not reveal which mailboxes exist, and no hidden copy of the
  # mail goes anywhere (always_bcc, sender_bcc_maps, recipient_bcc_maps removed). postfix check, reload, SMTP test,
  # main.cf restored on failure.
  pf_todo=()
  [[ $(postconf -h smtpd_helo_required 2>/dev/null) == yes ]] || pf_todo+=("smtpd_helo_required = yes")
  [[ $(postconf -h disable_vrfy_command 2>/dev/null) == yes ]] || pf_todo+=("disable_vrfy_command = yes")
  pf_bcc=()
  for k in always_bcc sender_bcc_maps recipient_bcc_maps; do
    v=$(postconf -nh "$k" 2>/dev/null); [[ -n $v ]] && { report "postfix $k = $v (a copy of mail goes there)"; pf_bcc+=("$k"); }
  done
  if (( ${#pf_todo[@]} + ${#pf_bcc[@]} )) && [[ ${POSTFIX_HARDEN:-yes} != [Nn][Oo] ]]; then
    pf_harden() {
      local mc=/etc/postfix/main.cf kv k bad=0; backup_file "$mc"; undo_save "$mc" || return 1
      PF_SMTP_BEFORE=0; timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220 && PF_SMTP_BEFORE=1
      for kv in "${pf_todo[@]}"; do postconf -e "$kv" || bad=1; done
      for k in "${pf_bcc[@]}"; do postconf -X "$k" || bad=1; done
      if (( ! bad )) && postfix check && pf_reload && sleep 1 && pf_smtp_ok; then undo_drop; return 0; fi
      echo "postfix check / reload / SMTP test failed; restoring main.cf"; undo_back "$mc"; svc_on postfix && systemctl restart postfix; return 1
    }
    pf_smtp_ok() { (( PF_SMTP_BEFORE )) || return 0; timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220; }
    fix "postfix: ${pf_todo[*]}${pf_bcc:+; remove ${pf_bcc[*]}} (postfix check, reload, SMTP test)" pf_harden
  else ok "postfix requires HELO, refuses VRFY and keeps no hidden copies"; fi
  # /etc/aliases: an alias that pipes mail to a program from no package runs it for every message (as nobody/the
  # alias owner). That recipient is taken out, the others in the list keep getting their mail; an alias with nothing else is
  # commented out. Then newaliases. Option HOOK_FIX. A program behind an interpreter ("|/bin/sh /opt/x") counts too, and a
  # line that starts with a space belongs to the alias above it.
  # An address that has the program as its only recipient (tickets, a list) is how the program gets its mail: it stays, named at
  # the end of the run, unless the program looks like a backdoor or is missing, or the address is "decode" (an old hole).
  al_py() { # list -> "LINE:NUMBER<TAB>command<TAB>alias<TAB>recipients" per piped recipient; "drop LINE:NUMBER..." -> the file without those
    python3 -I - /etc/aliases "$@" <<'PY'
import re, sys
lines = open(sys.argv[1], encoding="utf-8", errors="surrogateescape").read().split("\n")
sys.stdout.reconfigure(errors="surrogateescape")
ent, cur = [], None
for i, l in enumerate(lines):
    if not l.strip() or l.lstrip().startswith("#"): continue
    if l[0] in " \t" and cur: cur.append(i)
    else: cur = [i]; ent.append(cur)
def split(t, sep, most=-1):
    out, q, b, i = [""], False, 0, 0
    while i < len(t):
        c = t[i]
        if c == "\\" and i + 1 < len(t): out[-1] += t[i:i + 2]; i += 2; continue
        if c == '"': q = not q
        if c == sep and not q and most != 0: out.append(""); most -= 1
        else: out[-1] += c
        i += 1
    return out
drop = set(sys.argv[3:]); new = list(lines)
for e in ent:
    p = split(" ".join([lines[e[0]].strip()] + [lines[i].strip() for i in e[1:]]), ":", 1)
    if len(p) < 2: continue
    to = [x.strip() for x in split(p[1], ",") if x.strip()]; keep = []
    for n, x in enumerate(to):
        m = re.match(r'"?\|"?\s*(.*?)"?$', x)
        if m and sys.argv[2] == "list":
            if m.group(1).strip(): print("%d:%d\t%s\t%s\t%d" % (e[0], n, " ".join(m.group(1).split()), p[0], len(to)))
        if "%d:%d" % (e[0], n) not in drop: keep.append(x)
    if len(keep) == len(to): continue
    if keep: new[e[0]] = p[0] + ": " + ", ".join(keep); cut = e[1:]
    else: new[e[0]] = "# disabled by cp scripts: " + lines[e[0]]; cut = e[1:]
    for i in cut: new[i] = None if keep else "# disabled by cp scripts: " + lines[i]
if sys.argv[2] == "drop": sys.stdout.write("\n".join(l for l in new if l is not None))
PY
  }
  if [[ -f /etc/aliases ]]; then
    al_bad=()
    while IFS=$'\t' read -r id q n cnt; do
      p=${q#[\"\']}; p=${p%%[[:space:]]*}; p=${p%[\"\']}
      prog_real "$p" "$q"; p=$PROG; [[ $p == /* ]] || p=$(type -P -- "$p" || echo "$p")
      [[ -e $p ]] && is_pkg_file "$p" && continue
      [[ $p == /* ]] || continue
      if [[ $cnt == 1 && -f $p && ${n,,} != *decode* && -z $(prog_bad_why "$p" "$q") && $(script_kind "$p") != backdoor ]]; then
        end_warn "/etc/aliases: mail for \"$n\" goes to the program $p (from no package) and nobody else - left; if the README does not name it, take that line out and run newaliases"; continue
      fi
      end_warn "/etc/aliases: mail for \"$n\" goes to the program $p (from no package)$( [[ ${HOOK_FIX,,} == no ]] || echo " - taken out; put it back if the README names that program")"
      al_bad+=("$id")
    done < <(al_py list)
    if (( ${#al_bad[@]} )) && [[ ${HOOK_FIX,,} != no ]]; then
      al_fix() {
        local n; n=$(al_py list | wc -l); edit_file_with /etc/aliases al_py drop "$@" || return 1
        (( $(al_py list | wc -l) == n - $# )) || { echo "not every pipe came out of /etc/aliases"; return 1; }
        newaliases
      }
      fix "/etc/aliases: ${#al_bad[@]} recipient(s) that pipe mail to a program from no package taken out, newaliases" al_fix "${al_bad[@]}"
    fi
  fi
fi
# lighttpd (LIGHTTPD_HARDEN): lighttpd_harden in lib/common.sh has the rules (shared with FreeBSD).
if command -v lighttpd >/dev/null && [[ -f /etc/lighttpd/lighttpd.conf ]]; then
  section "lighttpd (LIGHTTPD_HARDEN)"
  svc_cmds lighttpd; lighttpd_harden /etc/lighttpd /etc/lighttpd/lighttpd.conf "$RS" "$UP"
fi
# OpenSMTPD (SMTPD_HARDEN): smtpd_harden in lib/common.sh has the rules (shared with FreeBSD).
if command -v smtpd >/dev/null && [[ -f /etc/smtpd.conf ]] && dpkg -s opensmtpd >/dev/null 2>&1; then
  section "OpenSMTPD (SMTPD_HARDEN)"
  svc_cmds opensmtpd; smtpd_harden /etc/smtpd.conf "$RS" "$UP"
fi
# Dovecot (DOVECOT_HARDEN): dovecot_harden in lib/common.sh has the rules (shared with FreeBSD).
if command -v doveconf >/dev/null && [[ -d /etc/dovecot ]]; then
  svc_cmds dovecot; dovecot_harden /etc/dovecot "$RS" "$UP"
fi
if [[ -f /etc/nginx/nginx.conf ]] && reviewed nginx nginx; then
  # NGINX_HARDEN: server_tokens off (version hidden) and autoindex off (no directory listings) in every config file
  # nginx loads (nginx -T names them, snippets included); checked with nginx -t, every file restored when the test fails,
  # then reloaded. Both were scored. Both words also count inside a line ("location /x/ { autoindex on; }").
  # First: an include line of nginx.conf that reads a file or folder from no package the README does not name (lib/common.sh).
  include_lines nginx "nginx" /etc/nginx/nginx.conf nginx "$(command -v nginx >/dev/null && echo "nginx -t")" '(^|[{;[:space:]])(autoindex[[:space:]]+on|server_tokens[[:space:]]+(on|build)|ssl_protocols[[:space:]][^;]*(sslv|tlsv1[.]?[01]?[[:space:];])|user[[:space:]]+root[[:space:]]*;)'
  (( INCLUDE_OFF )) && is_apply && command -v nginx >/dev/null && { systemctl reload nginx 2>/dev/null || true; }
  NGX_FILES=(); while IFS= read -r -d '' f; do NGX_FILES+=("$f"); done < <(
    find /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled /etc/nginx/sites-available -xdev \( -type f -o -type l \) -print0 2>/dev/null)
  while IFS= read -r f; do [[ -f $f ]] && NGX_FILES+=("$f"); done < <(command -v nginx >/dev/null && nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p')
  ngx_harden() {
    local f bak add m=/etc/nginx/nginx.conf; bak=$(mktemp -d) || return 1
    for f in "${NGX_FILES[@]}"; do f=$(readlink -f "$f"); [[ -f $f ]] && { backup_file "$f"; mkdir -p "$bak${f%/*}"; cp -p "$f" "$bak$f"; }; done
    # The second try leaves server_tokens out of nginx.conf: another file may set it for the whole http part already.
    for add in 1 0; do
      for f in "${NGX_FILES[@]}"; do [[ -f $f ]] && sed -E -i '/^[[:space:]]*#/!{ s/(^|[{;[:space:]])autoindex[[:space:]]+[oO][nN][[:space:]]*;/\1autoindex off;/g
          s/(^|[{;[:space:]])server_tokens[[:space:]]+[^;]*;/\1server_tokens off;/g }' "$(readlink -f "$f")"; done
      if (( add )) && ! grep -Eq '^([^#]*[{;[:space:]])?server_tokens[[:space:]]' $m; then
        # its commented line in the http part, or a new line where that part opens ("http {", or the brace on a line of its own)
        awk '{ c = $0; sub(/#.*/, "", c) }
             NR == FNR { if (h && d == 1 && !com && $0 ~ /^[ \t]*#[ \t]*server_tokens[ \t]+off;/) com = FNR
                         if (!d && !h && c ~ /^[ \t]*http([ \t{]|$)/) h = 1
                         o = gsub(/\{/, "{", c); if (h && o && !at) at = FNR; d += o - gsub(/\}/, "}", c); next }
             FNR == com { sub(/#[ \t]*/, "") }
             FNR == at && !com { if ($0 ~ /http[ \t]*\{/) sub(/http[ \t]*\{/, "&\n\tserver_tokens off;"); else sub(/\{/, "&\n\tserver_tokens off;") }
             { print }' $m $m >"$bak/new" && [[ -s $bak/new ]] && cat "$bak/new" >$m
      fi
      if nginx -t >/dev/null 2>&1; then rm -rf "$bak"; systemctl reload nginx 2>/dev/null || true; return 0; fi
      # file by file: copying the whole backup folder onto / would give / the mode of that folder (700), and nobody but
      # root could log in or serve a page any more
      for f in "${NGX_FILES[@]}"; do f=$(readlink -f "$f"); [[ -f $bak$f ]] && cp -p "$bak$f" "$f"; done
    done
    echo "nginx -t failed after the edit - files restored"; rm -rf "$bak"; return 1
  }
  # ngx_http_files: the files nginx.conf includes in its http part itself (conf.d, sites-enabled, a snippet).
  ngx_http_files() {
    local x; for x in $(awk '{ sub(/#.*/, ""); gsub(/[{};]/, " & "); for (i = 1; i <= NF; i++) { if ($i == "{") d++; else if ($i == "}") d--
                               else if ($i == "include" && d == 1) print $(i + 1) } }' /etc/nginx/nginx.conf | tr -d "\"'" | sed 's|^[^/]|/etc/nginx/&|'); do [[ -f $x ]] && echo "$x"; done
  }
  # ngx_weak: what is still wrong. server_tokens has to be off for the whole http part, in nginx.conf or in a file included there.
  ngx_weak() {
    local f hf; mapfile -t hf < <(ngx_http_files); for f in "${NGX_FILES[@]}"; do sed 's/^[[:space:]]*#.*//' "$f" 2>/dev/null | grep -Eo '(^|[{;[:space:]])(autoindex[[:space:]]+[oO][nN][[:space:]]*;|server_tokens[[:space:]]+[^;]*;)' |
      grep -v 'server_tokens[[:space:]]*off[[:space:]]*;' | sed "s|^[{;[:space:]]*|$f: |"; done | sort -u
    awk 'FNR == 1 { d = 0 } { sub(/#.*/, ""); gsub(/[{};]/, " & "); for (i = 1; i <= NF; i++) { if ($i == "{") d++; else if ($i == "}") d--
           else if ($i == "server_tokens" && $(i + 1) == "off" && d == (FILENAME ~ /\/nginx\.conf$/ ? 1 : 0)) ok = 1 } }
         END { if (!ok) print "server_tokens is not off for all sites" }' /etc/nginx/nginx.conf "${hf[@]}" 2>/dev/null
  }
  ngx_fix() { ngx_harden || return 1; [[ -z $(ngx_weak) ]] || { echo "still set after the edit: $(ngx_weak)"; return 1; }; }
  nw=$(ngx_weak)
  if [[ -z $nw ]]; then ok "nginx: server_tokens off, no autoindex on"
  else
    while IFS= read -r l; do info "nginx: $l"; done <<<"$nw"
    if [[ ${NGINX_HARDEN,,} == no ]]; then report "nginx: server_tokens is not off or autoindex is on (NGINX_HARDEN=no)"
    elif ! command -v nginx >/dev/null; then report "nginx config exists but the nginx binary is missing - not edited"
    elif ! nginx -t >/dev/null 2>&1; then end_warn "nginx refuses its settings as they are (run nginx -t) - not edited; put that right and run again"
    else wc=$(web_codes); fix "nginx: server_tokens off; autoindex off (nginx -t checked, reloaded)" ngx_fix && listing_warn "$wc" NGINX_HARDEN nginx; fi
  fi
fi
# Web servers run their workers as an account without rights (www-data): as root, one hole in a site is the whole machine.
# Option WEB_USER_FIX; nginx -t / apache2ctl configtest checks the edit, and it is undone when the server does not start.
web_user_fix() { # unit file sed-script check-command...
  local u=$1 f=$2 s=$3 run was now i; shift 3; run=$(systemctl is-active "$u" 2>/dev/null); was=$(web_codes)
  undo_save "$f" || return 1; backup_file "$f"; sed -E -i "$s" "$f"
  if "$@" >/dev/null 2>&1; then
    [[ $run == active ]] || { undo_drop; return 0; }
    systemctl restart "$u"
    for i in 1 2 3 4 5; do sleep 1; now=$(web_codes); [[ $now == "$was" ]] && systemctl is-active --quiet "$u" && { undo_drop; return 0; }; done
    echo "the site answered ${was:-nothing} before and ${now:-nothing} after"
  fi
  echo "$u does not work with the edited $f; restored"; undo_back "$f"; [[ $run == active ]] && systemctl restart "$u"; return 1
}
if [[ -f /etc/nginx/nginx.conf ]] && grep -Eq '^[[:space:]]*user[[:space:]]+root\b' /etc/nginx/nginx.conf; then
  if [[ ${WEB_USER_FIX,,} == no ]]; then report "nginx runs its workers as root (user root in nginx.conf; WEB_USER_FIX=no)"
  else fix "nginx: user www-data (was root)" web_user_fix nginx /etc/nginx/nginx.conf 's/^([[:space:]]*)user[[:space:]]+root[^;]*;/\1user www-data;/' nginx -t; fi
fi
if [[ -f /etc/apache2/envvars ]] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?APACHE_RUN_(USER|GROUP)=["'\'']?(root|0|#0)\b' /etc/apache2/envvars; then
  if [[ ${WEB_USER_FIX,,} == no ]]; then report "apache2 runs as root (/etc/apache2/envvars; WEB_USER_FIX=no)"
  else fix "apache2: runs as www-data (was root)" web_user_fix apache2 /etc/apache2/envvars 's/^([[:space:]]*(export[[:space:]]+)?APACHE_RUN_(USER|GROUP)=).*/\1www-data/' apache2ctl configtest; fi
fi
# A web server that reads settings from a place nobody set up (MITRE ATT&CK T1505.003): an Include, IncludeOptional (Apache)
# or include (nginx) line, alone on its line, that names files outside the server's own folder, /usr/share, /usr/lib and
# /etc/letsencrypt, at least one of them from no package. All of them are reported; a business may keep its site's
# settings in /srv, /opt or /var/www. Only a line whose place is suspicious in itself is commented out (web_inc_odd_place:
# a hidden part in the path, /tmp, /var/tmp, /dev/shm, /run, a home folder, or a file or folder somebody besides root may
# write), then the same test, reload and site check as above; any failure puts every file back. A protected path is only
# reported. Options APACHE_HARDEN and NGINX_HARDEN.
web_inc_odd_place() { # TARGET (a path, maybe with a glob) -> why its place is suspicious; 1 when it is not
  local t=$1 d g p u m h
  d=${t%%[*?]*}; d=${d%/*}; [[ -n $d ]] || d=/
  case "/$t/" in */.[!/.]*/*|*/..?*/*) echo "a hidden folder or file"; return 0 ;; esac
  case $d/ in /tmp/*|/var/tmp/*|/dev/shm/*|/run/*|/home/*|/root/*) echo "a temporary, run-time or home folder"; return 0 ;; esac
  while IFS=: read -r _ _ u _ _ h _; do
    (( u >= 1000 )) && [[ $h == /?* && $h != / && $h != /nonexistent && ( $d == "$h" || $d == "$h"/* ) ]] && { echo "the home folder of an account"; return 0; }
  done < <(getent passwd 2>/dev/null)
  for g in $t; do
    [[ -e $g ]] || continue; p=$(readlink -f "$g")
    while [[ -n $p ]]; do
      read -r u m < <(stat -c '%u %a' "$p" 2>/dev/null) || break
      if [[ $u != 0 ]] || (( 8#$m & 8#022 )); then echo "$p may be written by someone besides root"; return 0; fi
      [[ $p == / ]] && break; p=${p%/*}; [[ -n $p ]] || p=/
    done
  done
  return 1
}
web_inc_open_parent() { # TARGET: 0 when the nearest folder of it that exists may be written by someone besides root
  local p u m; p=${1%%[*?]*}; p=${p%/*}; [[ -n $p ]] || p=/
  while [[ ! -d $p && $p != / ]]; do p=${p%/*}; [[ -n $p ]] || p=/; done
  read -r u m < <(stat -c '%u %a' "$p" 2>/dev/null) || return 1
  [[ $u != 0 ]] || (( 8#$m & 8#022 ))
}
web_odd_includes() { # BASE FILE... -> "file<TAB>line<TAB>target<TAB>why" for each such line; why is empty when only reported
  local base=$1 f n t g x hit why; shift
  for f in "$@"; do
    f=$(readlink -f "$f"); [[ -f $f ]] || continue
    while IFS=$'\t' read -r n t; do
      [[ $t == /* ]] || t=$base/$t
      case $t in "$base"/*|/usr/share/*|/usr/lib/*|/etc/letsencrypt/*) continue ;; esac
      [[ -d $t ]] && t=${t%/}/*
      x="" hit=0 why=""; for g in $t; do [[ -f $g ]] || continue; hit=1; is_pkg_file "$(readlink -f "$g")" || { x=1; break; }; done
      if (( hit )); then [[ -n $x ]] || continue; why=$(web_inc_odd_place "$t")
      else
        # Nothing there yet: a line from no package that names a suspicious place still counts (a file dropped there
        # later is read). A folder under /run is filled by programs after they start, so there an empty place is only
        # named, unless the path has a hidden part or others may write where it would be.
        is_pkg_file "$f" && continue; why=$(web_inc_odd_place "$t"); [[ -n $why ]] || continue
        if [[ ${t%%[*?]*} == /run/* && $why != "a hidden folder or file" ]] && ! web_inc_open_parent "$t"; then why=""; fi
      fi
      is_protected_path "${t%%[*?]*}" && { report "$f line $n reads settings from $t (a protected path: left)"; continue; }
      printf '%s\t%s\t%s\t%s\n' "$f" "$n" "$t" "$why"
    done < <(awk '{ l = $0; sub(/^[ \t]+/, "", l) }
      tolower(l) ~ /^include(optional)?[ \t]+[^ \t;#]+[ \t]*;?[ \t]*(#.*)?$/ { split(l, a, /[ \t;]+/); gsub(/["\047]/, "", a[2]); print NR "\t" a[2] }' "$f")
  done | awk -F'\t' '!S[$1 FS $2]++'
}
web_inc_off() { # apache2|nginx "file<TAB>line<TAB>target"...: comment the lines out, test, reload, check the site
  local srv=$1 r f n fs=() before after; shift
  for r; do f=${r%%$'\t'*}; in_list "$f" "${fs[@]}" || fs+=("$f"); done
  undo_save "${fs[@]}" || return 1
  before=$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1/ 2>/dev/null)
  for r; do f=${r%%$'\t'*}; n=${r#*$'\t'}; n=${n%%$'\t'*}; backup_file "$f"; sed -i "${n}s|^|# disabled by cp scripts: |" "$f"; done
  if { [[ $srv == apache2 ]] && apache2ctl configtest 2>&1; } || { [[ $srv == nginx ]] && nginx -t 2>&1; }; then
    if systemctl reload "$srv" && sleep 1 && systemctl is-active --quiet "$srv"; then
      after=$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1/ 2>/dev/null)
      if ! { [[ $before != 000 && ${before:0:1} != 5 ]] && [[ $after == 000 || ${after:0:1} == 5 ]]; }; then
        echo "site check: HTTP $before before, $after after"; undo_drop; return 0
      fi
      echo "the site answered $before before and $after after; restoring"
    else echo "$srv reload failed; restoring"; fi
  else echo "$srv config test failed; restoring"; fi
  undo_back "${fs[@]}"; systemctl reload "$srv" 2>/dev/null; return 1
}
for srv in apache2 nginx; do
  case $srv in
    apache2) [[ -d /etc/apache2 ]] && command -v apache2ctl >/dev/null && is_protected_service apache2 || continue
             base=/etc/apache2 opt=APACHE_HARDEN; mapfile -t wf < <(find -L /etc/apache2/apache2.conf /etc/apache2/conf-enabled /etc/apache2/sites-enabled -type f 2>/dev/null) ;;
    nginx)   [[ -f /etc/nginx/nginx.conf ]] && command -v nginx >/dev/null && is_protected_service nginx || continue
             base=/etc/nginx opt=NGINX_HARDEN; mapfile -t wf < <(find -L /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled -type f 2>/dev/null) ;;
  esac
  pkg_cache_load; mapfile -t odd < <(web_odd_includes "$base" "${wf[@]}")
  if (( ${#odd[@]} == 0 )); then ok "$srv: reads settings only from its own folder and from packages"; continue; fi
  sus=()
  for r in "${odd[@]}"; do
    IFS=$'\t' read -r f n t why <<<"$r"
    if [[ -n $why ]]; then sus+=("$f"$'\t'"$n"$'\t'"$t"); report "$srv: $f line $n reads settings from $t (from no package; $why)"
    else report "$srv: $f line $n reads settings from $t (from no package; left: read it, and comment it out if the site does not need it)"; fi
  done
  if (( ${#sus[@]} == 0 )); then :
  elif [[ ${!opt,,} == no ]]; then report "$srv: those include lines stay ($opt=no)"
  elif ! is_apply; then would "$srv: comment out ${#sus[@]} include line(s) of settings from a suspicious place, test, reload, check the site"
  elif forensics_gate "edit the $srv settings"; then
    fix "$srv: comment out ${#sus[@]} include line(s) of settings from a suspicious place, test, reload, check the site (put back on failure)" web_inc_off "$srv" "${sus[@]}"
  fi
done
# NFS: no_root_squash lets root on any client act as root on the share; insecure lets any user of a client connect.
# Option NFS_FIX. An export open to every address is only reported: the README decides who may use it.
nfs_stream() { # FILE; when the README requires NFS, "insecure" stays (a client behind NAT or on a Mac uses high ports)
  awk -v keepins="$nfs_req" '
    /^[ \t]*#/ || !/\(/ { print; next }
    { l = $0; gsub(/no_root_squash/, "root_squash", l); gsub(/no_all_squash/, "\001", l)
      while (!keepins && match(l, /[(,]insecure[,)]/)) { m = substr(l, RSTART, RLENGTH); r = (m ~ /^\(/ ? "(" : (m ~ /\)$/ ? "" : ",")) (m ~ /\)$/ ? ")" : ""); l = substr(l, 1, RSTART - 1) r substr(l, RSTART + RLENGTH) }
      gsub(/\001/, "no_all_squash", l); print l }' "$1"
}
nfs_req=0; { is_protected_service nfs-kernel-server || is_protected_service nfs-server || is_protected_service nfs; } && nfs_req=1
for f in /etc/exports /etc/exports.d/*.exports; do
  [[ -f $f ]] || continue
  (( nfs_req )) && while IFS= read -r l; do report "$f: \"insecure\" stays because the README requires NFS (clients on high ports would be cut off); take it out if every client uses low ports: $l"; done < <(grep -E '^[^#]*[(,]insecure[,)]' "$f")
  while IFS= read -r l; do report "$f shares this with every address (limit it to the README's network): $l"; done < <(grep -E '^[^#]*[[:space:]](\*|0\.0\.0\.0/0)?\(' "$f")
  [[ -n $(nfs_stream "$f" | diff - "$f") ]] || continue
  if [[ ${NFS_FIX,,} == no ]]; then report "$f: no_root_squash or insecure is set (NFS_FIX=no)"; continue; fi
  nfs_fix() { edit_file_with "$1" nfs_stream "$1" || return 1; systemctl is-active --quiet nfs-server 2>/dev/null && exportfs -ra; return 0; }
  fix "$f: root on a client is not root on the share (root_squash)$( (( nfs_req )) || echo ", no insecure ports")" nfs_fix "$f"
done
if [[ -f /etc/samba/smb.conf ]] && reviewed smbd samba; then
  F=/etc/samba/smb.conf
  grep -nEi '^[[:space:]]*(guest ok|map to guest|public|writable|writeable|read only|server min protocol|restrict anonymous|create mask|create mode|directory mask|directory mode)[[:space:]]*=' $F | while IFS= read -r l; do info "samba: $l"; done
  # SAMBA_FIX: SMB1 (NT1/LANMAN/CORE) off; "map to guest = never" when no share keeps guests; shares not named in SAMBA_GUEST_SHARES (a README drop box) lose guest
  # access; create/directory masks that let others write lose that bit. testparm checks it; rolled back otherwise.
  # Also: lines that make smbd run a program from no package (root preexec, preexec, postexec, exec, username map
  # script, ...) are commented out; "wide links = yes" -> no; LanMan and NTLMv1 passwords off; with no guest share,
  # "restrict anonymous = 2" in [global]; "server signing" as SAMBA_SIGNING says (the README's value, "" leaves it).
  # Always: "null passwords = no", "allow insecure wide links = no", "admin users" lines in shares commented out
  # (SAMBA_ADMIN_USERS_KEEP=yes keeps them). From the README: SAMBA_ENCRYPT ("smb encrypt", e.g. required),
  # SAMBA_USERSHARES="no" ("usershare max shares = 0"), SAMBA_VALID_USERS ("share=@group" sets valid users),
  # SAMBA_HOSTS_ALLOW ("hosts allow" in [global]: the only networks smbd answers).
  smb_bad_progs() { # programs named on smbd exec lines that no package installed, one per line
    awk 'BEGIN{IGNORECASE=1} /^[ \t]*[#;]/ {next}
         { k = tolower($0); sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k) }
         k ~ /^(root )?(pre|post)?exec$|^(username map|add user|add group|add machine|delete user|check password|logon|rename user) script$|^magic script$/ {
           v = $0; sub(/^[^=]*=[ \t]*/, "", v); if (match(v, /\/[^ \t;"\047%]+/)) print substr(v, RSTART, RLENGTH) }' "$1" |
    while IFS= read -r p; do [[ -e $p ]] || continue; is_pkg_file "$p" && continue; echo "$p"; done
  }
  # smb_is_dc FILE: true when smbd is a domain controller ("server role" ... domain controller, or
  # "domain logons = yes"). Domain members and clients then look users and groups up anonymously, so
  # "restrict anonymous = 2" would break logons (smb.conf(5)): it is only reported there.
  smb_is_dc() {
    grep -qiE '^[[:space:]]*(server role[[:space:]]*=.*domain controller|domain logons[[:space:]]*=[[:space:]]*(yes|true|1|on)[[:space:]]*$)' "$1"
  }
  smb_fix_stream() { # file "guest shares" -> stdout
    local bad dc=0; bad=" $(smb_bad_progs "$1" | tr '\n' ' ') "; smb_is_dc "$1" && dc=1
    awk -v keep=" ${SAMBA_GUEST_SHARES[*]} " -v bad="$bad" -v signing="${SAMBA_SIGNING:-}" -v encrypt="${SAMBA_ENCRYPT:-}" \
        -v ushares="${SAMBA_USERSHARES:-}" -v vusers="$(printf '%s\n' "${SAMBA_VALID_USERS[@]}")" -v keepadm="${SAMBA_ADMIN_USERS_KEEP:-no}" -v dc="$dc" -v hallow="${SAMBA_HOSTS_ALLOW:-}" '
      BEGIN { nv = split(vusers, va, "\n"); for (i = 1; i <= nv; i++) { j = index(va[i], "="); if (j) vu[tolower(substr(va[i], 1, j - 1))] = substr(va[i], j + 1) } }
      function low(x) { return tolower(x) }
      function global_end() { if (s == "global" && !done_g) { if (keep == "  " && !seen_ra && !dc) print "   restrict anonymous = 2"
                                                               if (signing != "" && !seen_sg) print "   server signing = " signing
                                                               if (encrypt != "" && !seen_en) print "   smb encrypt = " encrypt
                                                               if (!seen_np) print "   null passwords = no"
                                                               if (hallow != "" && !seen_ha) print "   hosts allow = " hallow
                                                               if (low(ushares) == "no" && !seen_us) print "   usershare max shares = 0"
                                                               done_g = 1 } }
      function sec_end() { global_end(); if (s != "" && s != "global" && (s in vu) && !seen_vu) print "   valid users = " vu[s]; seen_vu = 0 }
      /^[ \t]*\[/ { sec_end(); sec = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", sec); s = low(sec); print; next }
      /^[ \t]*[#;]/ || !/=/ { print; next }
      { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); k = low(k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v)
        ind = $0; sub(/[^ \t].*$/, "", ind)
        gsub(/[ \t]+/, " ", k)
        # an included file may end in a share: what is added to [global] has to stand above the line that reads it
        if (s == "global" && k == "include") global_end()
        # Samba takes these names in any case, and "min protocol", "max protocol" and "protocol" for the same settings. A highest
        # protocol below SMB2 would leave no client able to connect once the lowest is SMB2.
        if (s == "global" && toupper(v) ~ /^(NT1|LANMAN|LANMAN1|LANMAN2|CORE|COREPLUS)$/) {
          if (k == "server min protocol" || k == "min protocol") { print ind "server min protocol = SMB2"; next }
          if (k == "server max protocol" || k == "max protocol" || k == "protocol") { print ind "server max protocol = SMB3"; next } }
        if (k ~ /^(root )?(pre|post)?exec$|^(username map|add user|add group|add machine|delete user|check password|logon|rename user) script$|^magic script$/) {
          p = v; if (match(p, /\/[^ \t;"\047%]+/) && index(bad, " " substr(p, RSTART, RLENGTH) " ")) { print "# disabled by cp scripts (program from no package): " $0; next } }
        # "magic script" runs any file a client uploads under that name, as that user: never wanted on a file share.
        if (k == "magic script" && v != "") { print "# disabled by cp scripts (runs files uploaded to the share): " $0; next }
        # The guest account is whom anonymous users become; root (or uid 0) makes every guest root.
        if (s == "global" && k == "guest account" && (low(v) == "root" || v == "0")) { print ind "guest account = nobody"; next }
        if (k == "wide links" && low(v) ~ /^(yes|true|1|on)$/) { print ind "wide links = no"; next }
        if (k == "allow insecure wide links" && low(v) ~ /^(yes|true|1|on)$/) { print ind "allow insecure wide links = no"; next }
        if (s == "global" && k == "null passwords") { seen_np = 1; if (low(v) ~ /^(yes|true|1|on)$/) { print ind "null passwords = no"; next } }
        if (s == "global" && (k == "smb encrypt" || k == "server smb encrypt")) { seen_en = 1; if (encrypt != "" && low(v) != low(encrypt)) { print ind k " = " encrypt; next } }
        if (s == "global" && k == "usershare max shares") { seen_us = 1; if (low(ushares) == "no" && v + 0 != 0) { print ind "usershare max shares = 0"; next } }
        if (s != "global" && k == "admin users" && low(keepadm) != "yes") { print "# disabled by cp scripts (admin users act as root on the share): " $0; next }
        if (s != "global" && k == "valid users" && (s in vu)) { seen_vu = 1; if (v != vu[s]) { print ind "valid users = " vu[s]; next } }
        if (s == "global" && k == "lanman auth" && low(v) ~ /^(yes|true|1|on)$/) { print ind "lanman auth = no"; next }
        if (s == "global" && k == "ntlm auth" && low(v) ~ /^(yes|true|1|on|ntlmv1-permitted)$/) { print ind "ntlm auth = ntlmv2-only"; next }
        if (s == "global" && k == "restrict anonymous") { seen_ra = 1; if (keep == "  " && !dc && v + 0 < 2) { print ind "restrict anonymous = 2"; next } }
        if (s == "global" && (k == "hosts allow" || k == "allow hosts")) { seen_ha = 1; if (hallow != "" && v != hallow) { print ind "hosts allow = " hallow; next } }
        if (s == "global" && k == "server signing") { seen_sg = 1; if (signing != "" && low(v) != low(signing)) { print ind "server signing = " signing; next } }
        # Unknown user names mapped to the guest account (Debian ships "bad user"): never, unless a README guest
        # share needs it (anonymous access to a drop box goes through that mapping).
        if (s == "global" && k == "map to guest" && low(v) != "never" && keep == "  ") { print ind "map to guest = never"; next }
        # Shares users make themselves (net usershare) open to guests: off unless the README keeps a guest share.
        if (s == "global" && k == "usershare allow guests" && low(v) ~ /^(yes|true|1|on)$/ && keep == "  ") { print ind "usershare allow guests = no"; next }
        if (s != "global" && s != "homes" && s != "printers" && s != "print$" && index(low(keep), " " s " ") == 0 && (k == "guest ok" || k == "public") && low(v) ~ /^(yes|true|1|on)$/) { print ind k " = no"; next }
        if ((k == "create mask" || k == "create mode") && v ~ /^0?[0-7][0-7][2367]$/) { print ind k " = 0664"; next }
        if ((k == "directory mask" || k == "directory mode") && v ~ /^0?[0-7][0-7][2367]$/) { print ind k " = 0775"; next }
        if (k == "force create mode" && v ~ /^0?[0-7][0-7][2367]$/) { print ind k " = 0664"; next }
        if (k == "force directory mode" && v ~ /^0?[0-7][0-7][2367]$/) { print ind k " = 0775"; next }
        print }
      END { sec_end() }' "$1"
  }
  smb_fix() {
    local t; t=$(mktemp) || return 1
    smb_fix_stream "$F" >"$t" || { rm -f "$t"; return 1; }
    if ! testparm -s "$t" >/dev/null 2>&1; then echo "testparm rejects the edited smb.conf; left unchanged"; rm -f "$t"; return 1; fi
    backup_file "$F"; put_back "$t" "$F"; chmod go-w "$F"
    systemctl reload smbd 2>/dev/null || systemctl restart smbd
  }
  # smb_left: what Samba itself (testparm) still shows after the edit, through "include" files or settings only the README can
  # settle: "force user = root" makes every visitor of a share root, but its files may need another owner first.
  smb_left() {
    testparm -s "$F" 2>/dev/null | awk -v keep=" ${SAMBA_GUEST_SHARES[*]} " '
      /^\[/ { s = $0; gsub(/^\[|\]$/, "", s); next } { l = tolower($0); sub(/^[ \t]+/, "", l) }
      l ~ /^(server min protocol = (nt1|lanman|core)|server max protocol = (nt1|lanman|core)|lanman auth = yes|null passwords = yes|allow insecure wide links = yes|wide links = yes)/ { print "[" s "] " l }
      l ~ /^force user = root$/ { print "[" s "] " l }
      l == "guest ok = yes" && index(tolower(keep), " " tolower(s) " ") == 0 && tolower(s) !~ /^(global|homes|printers|print\$)$/ { print "[" s "] " l }'
  }
  ch=$(diff <(smb_fix_stream "$F") "$F" | grep -c '^<')
  if (( ch == 0 )); then [[ -n $(smb_left) ]] || ok "samba: no SMB1, guest-access or world-writable mask to fix (guest shares kept: ${SAMBA_GUEST_SHARES[*]:-none})"
  else
    diff <(smb_fix_stream "$F") "$F" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    if [[ ${SAMBA_FIX,,} == no ]]; then report "samba: $ch line(s) would change (SAMBA_FIX=no)"
    else fix "samba: $ch line(s): SMB1 off, guest access off except ${SAMBA_GUEST_SHARES[*]:-none}, masks without others-write; testparm-checked" smb_fix; fi
  fi
  if is_apply || (( ch == 0 )); then
    while IFS= read -r l; do [[ -n $l ]] && end_warn "samba: $l is still in force (testparm) - in $F or a file it includes; change it by hand if the README does not need it"; done < <(smb_left)
  fi
  for g in "${SAMBA_GUEST_SHARES[@]}"; do
    grep -qixF "[$g]" < <(sed -E 's/^[[:space:]]*\[[[:space:]]*/[/; s/[[:space:]]*\][[:space:]]*$/]/' "$F") || report "samba: SAMBA_GUEST_SHARES names \"$g\", but $F has no share [$g] - check the name in the README"
  done
  if smb_is_dc "$F" && (( ${#SAMBA_GUEST_SHARES[@]} == 0 )); then
    report "samba is a domain controller: \"restrict anonymous = 2\" left as it is (members look users up anonymously) - set it by hand if the README asks"
  fi
  m=$(stat -c %a "$F"); (( 8#$m & 8#022 )) && fix "chmod go-w $F (was $m)" chmod go-w "$F"
  (( ${#SAMBA_GUEST_SHARES[@]} )) || report "samba: SAMBA_GUEST_SHARES is empty: guest access is turned off on every share - list the README's public drop box there if it has one"
fi

section "rsync daemon (RSYNC_HARDEN)"
# rsyncd.conf: a module that offers / or a system folder (not in RSYNC_MODULES_KEEP) is commented out whole;
# pre-xfer/post-xfer/early exec lines that run a program from no package are commented out; no module runs as root
# (uid/gid = root becomes the owner/group of the module's path, nobody/nogroup when that is root); use chroot,
# strict modes and transfer logging are yes in every module; RSYNC_HOSTS_ALLOW (the README's network) sets
# "hosts allow" in every module. The secrets files become 600 root, the config not writable by others. The daemon is
# restarted and rolled back if it does not come back. See rsyncd.conf(5): uid root, no chroot and no host list let
# any client read or write the module's folder as root.
RSYNCD=""; for f in /etc/rsyncd.conf /etc/rsync/rsyncd.conf; do [[ -f $f ]] && { RSYNCD=$f; break; }; done
if [[ -n $RSYNCD && ${RSYNC_HARDEN,,} != no ]] && reviewed rsync rsync; then
  # A module that runs as root, by its own uid/gid line or the global one, gets the owner and group of its folder (nobody and
  # nogroup for root's), but only when that account can read everything in it, and write to it when clients may upload:
  # otherwise every client would get an error. Such a module stays root's and is named at the end of the run.
  rs_mods() { # module, path, uid, gid, read only, "own uid line", "own gid line" (a missing value is "-")
    awk 'function out() { if (s != "") print s "\037" (P == "" ? "-" : P) "\037" (("uid" in V) ? V["uid"] : D["uid"]) "\037" (("gid" in V) ? V["gid"] : D["gid"]) "\037" (("read only" in V) ? V["read only"] : D["read only"]) "\037" ("uid" in V) "\037" ("gid" in V) }
         BEGIN { D["uid"] = D["gid"] = "-"; D["read only"] = "yes" }
         /^[ \t]*[#;]/ { next }
         /^[ \t]*\[/ { out(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); P = ""; split("", V); next }
         { i = index($0, "="); if (!i) next; k = tolower(substr($0, 1, i - 1)); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k); v = substr($0, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", v)
           if (k == "path") P = v; else if (k == "uid" || k == "gid" || k == "read only") { if (s == "") D[k] = v; else V[k] = v } }
         END { out() }' "$1"
  }
  rs_can() { # user group folder read-only
    local u g; u=$(id -u "$1" 2>/dev/null) && g=$(getent group "$2" | cut -d: -f3) && [[ -n $g ]] || return 1
    [[ ${4,,} =~ ^(yes|true|1)$ ]] || setpriv --reuid="$u" --regid="$g" --clear-groups test -w "$3" || return 1
    [[ -z $(cd / && setpriv --reuid="$u" --regid="$g" --clear-groups timeout 20 find "$3/" ! -name lost+found \( ! -readable -o -type d ! -executable \) -print -quit 2>&1) ]]
  }
  rs_new() { # the settings as they should be, to RS_NEW; the modules that stay root's go to RS_ROOT
    local m p u g ro eu eg cu cg set="" t; RS_NEW=$(mktemp) && t=$(mktemp) || return 1; RS_ROOT=()
    while IFS=$'\037' read -r m p u g ro eu eg; do
      [[ $u =~ ^(root|0)$ || $g =~ ^(root|0)$ ]] && [[ -d $p ]] || continue
      [[ $p =~ ^/(etc|root|boot|usr|var|bin|sbin|lib|lib64|proc|sys|dev|home)?/?$ ]] && ! in_list "$m" "${RSYNC_MODULES_KEEP[@]}" && continue
      cu=$u; cg=$g
      [[ $u =~ ^(root|0)$ ]] && { cu=$(stat -Lc %U "$p"); [[ $cu == root ]] && cu=nobody; }
      [[ $g =~ ^(root|0)$ ]] && { cg=$(stat -Lc %G "$p"); [[ $cg == root ]] && cg=nogroup; }
      rs_can "$([[ $cu == - ]] && echo nobody || echo "$cu")" "$([[ $cg == - ]] && echo nogroup || echo "$cg")" "$p" "$ro" || { cu=@root; cg=@root; RS_ROOT+=("$m"); }
      [[ $u =~ ^(root|0)$ ]] && set+="$m"$'\037'"uid"$'\037'"$cu"$'\037'"$eu"$'\n'
      [[ $g =~ ^(root|0)$ ]] && set+="$m"$'\037'"gid"$'\037'"$cg"$'\037'"$eg"$'\n'
    done < <(rs_mods "$RSYNCD")
    RS_SET=$set awk 'BEGIN { n = split(ENVIRON["RS_SET"], L, "\n"); for (i = 1; i <= n; i++) { split(L[i], a, "\037"); if (a[1] != "") { W[a[1], a[2]] = a[3]; if (!a[4]) A[a[1], a[2]] = 1 } } }
         /^[ \t]*\[/ { print; s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); if ((s, "uid") in A) print "    uid = " W[s, "uid"]; if ((s, "gid") in A) print "    gid = " W[s, "gid"]; next }
         { k = tolower($0); sub(/=.*/, "", k); gsub(/[ \t]/, "", k); if (s != "" && (k == "uid" || k == "gid") && ((s, k) in W)) { sub(/=.*/, "= " W[s, k]) } print }' "$RSYNCD" >"$t"
    rsyncd_stream "$t" | sed -E 's/^([[:space:]]*[ug]id[[:space:]]*=[[:space:]]*)@root$/\1root/' >"$RS_NEW"; rm -f "$t"
    [[ -s $RS_NEW ]]
  }
  rs_live() { # the modules that answer on this machine
    local m port; port=$(sed -nE 's/^[[:space:]]*port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$RSYNCD" | head -1)
    while IFS=$'\037' read -r m _; do rsync --contimeout=3 --timeout=5 "rsync://127.0.0.1:${port:-873}/$m/" </dev/null >/dev/null 2>&1 && echo "$m"; done < <(rs_mods "$RSYNCD")
  }
  # The files that &include and &merge lines read get the same rules: a setting there overrides the main file's.
  mapfile -t RSI < <(rsyncd_files "$RSYNCD" | tail -n +2)
  rsync_fix() {
    local before="" m now f t; systemctl is-active --quiet rsync 2>/dev/null && before=$(rs_live)
    for f in "$RSYNCD" "${RSI[@]}"; do backup_file "$f"; done; undo_save "$RSYNCD" "${RSI[@]}" || return 1; cat "$RS_NEW" >"$RSYNCD"
    for f in "${RSI[@]}"; do t=$(mktemp) || return 1; rsyncd_stream "$f" >"$t" && [[ -s $t ]] && ! cmp -s "$t" "$f" && put_back "$t" "$f"; rm -f "$t"; done
    if systemctl is-active --quiet rsync 2>/dev/null; then
      systemctl restart rsync 2>/dev/null; sleep 1
      if ! systemctl is-active --quiet rsync; then echo "rsync did not come back; restoring $RSYNCD ${RSI[*]}"; undo_back "$RSYNCD" "${RSI[@]}"; systemctl restart rsync; return 1; fi
      # with the README's network in RSYNC_HOSTS_ALLOW this machine itself may be refused, so there is nothing to compare
      now=$(rs_live)
      [[ -n ${RSYNC_HOSTS_ALLOW:-} ]] || while IFS= read -r m; do
        [[ -z $m ]] || grep -qxF "$m" <<<"$now" || ! rs_mods "$RSYNCD" | grep -q "^$m"$'\037' || { echo "module [$m] answered before and does not now; restoring $RSYNCD ${RSI[*]}"; undo_back "$RSYNCD" "${RSI[@]}"; systemctl restart rsync; return 1; }
      done <<<"$before"
    fi
    undo_drop
  }
  rs_new || { report "rsyncd: $RSYNCD could not be read - left alone"; cat "$RSYNCD" >"$RS_NEW"; }
  ch=$(diff "$RS_NEW" "$RSYNCD" | grep -c '^<')
  for f in "${RSI[@]}"; do rsn=$(diff <(rsyncd_stream "$f") "$f" | grep -c "^<"); (( rsn )) && { ch=$((ch+rsn)); diff <(rsyncd_stream "$f") "$f" | grep '^[<>]' | sed "s|^|      $f: |" | tee -a "$CP_LOG"; }; done
  if (( ch == 0 )); then ok "rsyncd: no system-folder module, no foreign exec, no root module, chroot/strict/logging on"
  else
    diff "$RS_NEW" "$RSYNCD" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    rs_dropped=$(diff "$RS_NEW" "$RSYNCD" | sed -n 's/^< # disabled by cp scripts (module offers a system folder): *\[\(.*\)\][[:space:]]*$/\1/p')
    fix "rsyncd: $ch line(s) in $RSYNCD (system-folder modules off, foreign exec off, no root module, chroot/strict modes/transfer logging, hosts allow ${RSYNC_HOSTS_ALLOW:-unchanged})" rsync_fix
    while IFS= read -r mod; do
      [[ -n $mod ]] && end_warn "rsyncd: module [$mod] offers a system folder, so it is commented out - if the README needs it, add it to RSYNC_MODULES_KEEP and run again"
    done <<<"$rs_dropped"
  fi
  rm -f "$RS_NEW"
  # An included file whose modules take uid = root from the main file is named (its folders' owners are not looked at).
  for f in "${RSI[@]}"; do
    grep -Eiq '^[[:space:]]*uid[[:space:]]*=[[:space:]]*(root|0)[[:space:]]*$' < <(sed '/^[[:space:]]*\[/,$d' "$RSYNCD") && grep -q '^[[:space:]]*\[' "$f" && ! grep -Eiq '^[[:space:]]*uid[[:space:]]*=' "$f" &&
      end_warn "rsyncd: the modules of $f, which $RSYNCD reads, run as root (uid = root in $RSYNCD) - give each a uid there"
  done
  while IFS= read -r l; do report "rsyncd: $l"; done < <(rsyncd_notes "$RSYNCD" "${RSI[@]}")
  # A drop-in of the rsync unit that turns off a protection the unit itself sets (ProtectSystem, NoNewPrivileges ...).
  mapfile -t RSW < <(unit_weak_dropins rsync)
  rsync_guard_fix() {
    local x f l m now before="" was=0; systemctl is-active --quiet rsync 2>/dev/null && { was=1; before=$(rs_live); }
    for x in "${RSW[@]}"; do f=${x%%$'\t'*}; backup_file "$f"; done; mapfile -t l < <(printf '%s\n' "${RSW[@]}" | cut -f1 | sort -u); undo_save "${l[@]}" || return 1
    for x in "${RSW[@]}"; do f=${x%%$'\t'*}; L=${x#*$'\t'} awk '!d && $0 == ENVIRON["L"] { print "# disabled by cp scripts (turns off a protection of the unit): " $0; d = 1; next } { print }' "$f" >"$f.cp-new" && put_back "$f.cp-new" "$f"; rm -f "$f.cp-new"; done
    systemctl daemon-reload 2>/dev/null
    if (( was )); then systemctl restart rsync 2>/dev/null; sleep 1
      systemctl is-active --quiet rsync || { echo "rsync did not come back; restoring ${l[*]}"; undo_back "${l[@]}"; systemctl daemon-reload 2>/dev/null; systemctl restart rsync; return 1; }
      # a protection can shut a module's folder off while the daemon runs: each module that answered before must still answer
      now=$(rs_live)
      [[ -n ${RSYNC_HOSTS_ALLOW:-} ]] || while IFS= read -r m; do
        [[ -z $m ]] || grep -qxF "$m" <<<"$now" || { echo "module [$m] answered before and does not now; restoring ${l[*]}"; undo_back "${l[@]}"; systemctl daemon-reload 2>/dev/null; systemctl restart rsync; return 1; }
      done <<<"$before"
    fi
    undo_drop
  }
  (( ${#RSW[@]} )) && fix "rsync unit: comment out the drop-in lines that turn off its own protections: $(printf '%s\n' "${RSW[@]}" | sed 's/\t/: /' | paste -sd';' -)" rsync_guard_fix
  for mod in "${RS_ROOT[@]}"; do end_warn "rsyncd: module [$mod] still runs as root: no other account can read (or, for uploads, write) all of its folder - give the folder to the account that should, and run again"; done
  m=$(stat -c %a "$RSYNCD"); (( 8#$m & 8#022 )) && fix "chmod go-w $RSYNCD (was $m)" chmod go-w "$RSYNCD"
  while read -r sf; do
    [[ -f $sf ]] || continue
    m=$(stat -c %a "$sf"); [[ $m == 600 || $m == 400 ]] && [[ $(stat -c %U "$sf") == root ]] && continue
    fix "secrets file $sf: root-owned, mode 600 (was $m, $(stat -c %U "$sf"))" sh -c 'chown root "$1" && chmod 600 "$1"' _ "$sf"
  done < <(grep -Ei '^[[:space:]]*secrets file[[:space:]]*=' "$RSYNCD" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]+$//' | sort -u)
fi

section "TFTP server (TFTP_HARDEN)"
# tftpd-hpa (/etc/default/tftpd-hpa): TFTP_OPTIONS always has --secure (chroot to the folder); --create/-c and
# --permissive/-p go unless TFTP_UPLOADS="yes" (a README that lets devices upload); TFTP_USERNAME root becomes tftp;
# the served folder (TFTP_DIRECTORY) loses group/others write. Restarted and rolled back if it does not come back.
TF=/etc/default/tftpd-hpa
if [[ -f $TF && ${TFTP_HARDEN,,} != no ]] && reviewed tftpd-hpa tftpd-hpa; then
  tf_get() { sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"?([^\"]*)\"?[[:space:]]*$/\1/p" "$TF" | tail -1; }
  tf_opts_new() { # current options -> hardened options
    local o w out=() sec=0
    read -ra o <<<"$1"
    for w in "${o[@]}"; do
      case $w in
        --secure|-s) sec=1; out+=("$w") ;;
        --create|-c|--permissive|-p) [[ ${TFTP_UPLOADS,,} == yes ]] && out+=("$w") ;;
        -[a-zA-Z]*) # bundled short flags: drop c and p, note s
          local f=${w#-} k nf=""; for (( k=0; k<${#f}; k++ )); do case ${f:k:1} in s) sec=1; nf+=s ;; c|p) [[ ${TFTP_UPLOADS,,} == yes ]] && nf+=${f:k:1} ;; *) nf+=${f:k:1} ;; esac; done
          [[ -n $nf ]] && out+=("-$nf") ;;
        *) out+=("$w") ;;
      esac
    done
    (( sec )) || out=(--secure "${out[@]}")
    echo "${out[*]}"
  }
  tf_set() { # key value
    if grep -Eq "^[[:space:]]*$1[[:space:]]*=" "$TF"; then safe_sed "$TF" true "s|^[[:space:]]*$1[[:space:]]*=.*|$1=\"$2\"|"
    else backup_file "$TF"; nl_end "$TF"; echo "$1=\"$2\"" >>"$TF"; fi
  }
  tf_fix() { # options user
    undo_save "$TF" || return 1
    tf_set TFTP_OPTIONS "$1" && tf_set TFTP_USERNAME "$2" || return 1
    if systemctl is-active --quiet tftpd-hpa 2>/dev/null; then
      systemctl restart tftpd-hpa 2>/dev/null; sleep 1
      if ! systemctl is-active --quiet tftpd-hpa; then echo "tftpd-hpa did not come back; restoring $TF"; undo_back "$TF"; systemctl restart tftpd-hpa; return 1; fi
    fi
  }
  opts=$(tf_get TFTP_OPTIONS); user=$(tf_get TFTP_USERNAME); nopts=$(tf_opts_new "$opts"); nuser=$user
  [[ -z $user || $user == root ]] && { id tftp >/dev/null 2>&1 && nuser=tftp || nuser=nobody; }
  if [[ $nopts == "$opts" && $nuser == "$user" ]]; then ok "tftpd-hpa: options '$opts', runs as $user"
  else fix "tftpd-hpa: TFTP_OPTIONS '$opts' -> '$nopts', TFTP_USERNAME '${user:-unset}' -> '$nuser' (TFTP_HARDEN, TFTP_UPLOADS=${TFTP_UPLOADS:-no})" tf_fix "$nopts" "$nuser"; fi
  dir=$(tf_get TFTP_DIRECTORY)
  if [[ -d $dir ]]; then
    m=$(stat -c %a "$dir")
    if (( 8#$m & 8#022 )) && [[ ${TFTP_UPLOADS,,} != yes ]]; then fix "chmod go-w $dir (was $m; TFTP folder, nobody but its owner writes there)" chmod go-w "$dir"
    else ok "TFTP folder $dir is mode $m"; fi
  fi
fi

section "SNMP agent (snmpd)"
# A monitor that only reads values needs no write access, and snmpd must not run programs for whoever queries it
# (extend/exec/pass lines run as the snmpd user, a planted program as root on older setups). Read-write community
# and user lines become read-only (the monitor may poll with that same community); extend/exec/pass lines that run a
# program from no package are commented out; the files get mode 600 (they hold the community strings). snmpd is
# restarted and must come back, or the old files are put back. Options SNMP_HARDEN, SNMP_WRITE="yes" (README: an
# SNMP manager must change settings: rw lines stay).
SNF=(); while IFS= read -r f; do [[ -f $f ]] && SNF+=("$f"); done < <({ printf '%s\n' /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf
  while read -r k v _; do   # includeFile and includeDir, in any case as snmpd takes every word
    [[ $v == /* ]] || v=/etc/snmp/$v; if [[ ${k,,} == includedir ]]; then printf '%s\n' "$v"/*.conf; else echo "$v"; fi
  done < <(cat /etc/snmp/snmpd.conf 2>/dev/null | grep -Ei '^[[:space:]]*include(file|dir)[[:space:]]'); } | awk '!s[$0]++')
# sn_ro_stream FILE: rwcommunity/rwuser as rocommunity/rouser, and an access line that has a write view with "none" there
# (com2sec, group, view, access: access GROUP CONTEXT MODEL LEVEL MATCH READ WRITE NOTIFY).
sn_ro_stream() {
  sed -E 's/^([[:space:]]*)rw(community6?|user)([[:space:]])/\1ro\2\3/I' "$1" |
    awk 'tolower($1) == "access" && NF >= 9 && tolower($8) != "none" { $8 = "none" } { print }'
}
if (( ${#SNF[@]} == 0 )); then info "no snmpd.conf - skipped"
else
  sn_todo=() sn_plans=()
  for f in "${SNF[@]}"; do
    is_protected_path "$f" && continue
    [[ ${SNMP_WRITE,,} != yes && $(sn_ro_stream "$f") != "$(<"$f")" ]] &&
      { sn_todo+=("rw:$f"); report "$f gives write access: $(diff "$f" <(sn_ro_stream "$f") | sed -n 's/^< //p' | awk '{print $1, (tolower($1) == "access" ? $2 : $3), $4}' | paste -sd';')"; }
    nl=()
    while IFS=$'\t' read -r n prog; do
      prog_real "$prog" "$(sed -n "${n}p" "$f")"; prog=$PROG
      is_pkg_file "$prog" && continue
      is_protected_path "$prog" && continue
      nl+=("$n"); report "$f line $n makes snmpd run $prog (from no package)"
    done < <(snmp_prog_lines "$f")
    (( ${#nl[@]} )) && sn_todo+=("prog:$f:${nl[*]}")
    pl=$(mktemp); sn_plans+=("$pl")
    if [[ ${SNMP_WRITE,,} == yes ]]; then snmp_conf_plan "$f" >"$pl"; else snmp_conf_plan <(sn_ro_stream "$f") >"$pl"; fi
    while IFS=$'\t' read -r kind n l why; do
      if [[ $kind == note ]]; then info "$f line $n: $l - $why"; else report "$f line $n: $l - $why"; fi
    done <"$pl"
    grep -qv '^note' "$pl" && sn_todo+=("plan:$f:$pl")
    m=$(stat -c %a "$f"); (( 8#$m & 8#077 )) && sn_todo+=("mode:$f")
  done
  snmp_apply() {
    local t k f rest; undo_save "${SNF[@]}" || return 1
    for t in "${sn_todo[@]}"; do
      k=${t%%:*}; rest=${t#*:}; f=${rest%%:*}
      backup_file "$f"
      case $k in
        rw) edit_file_with "$f" sn_ro_stream "$f" || return 1 ;;
        prog) # shellcheck disable=SC2086
              edit_file_with "$f" lines_comment_stream "$f" ${rest#*:} || return 1 ;;
        plan) edit_file_with "$f" snmp_plan_stream "$f" "${rest#*:}" || return 1 ;;
        mode) chmod 600 "$f" || return 1 ;;
      esac
    done
    svc_on snmpd || { undo_drop; return 0; }
    systemctl restart snmpd 2>/dev/null; sleep 1
    if ! systemctl is-active --quiet snmpd; then
      undo_back "${SNF[@]}"; systemctl restart snmpd 2>/dev/null; echo "snmpd did not come back; the old files were put back"; return 1
    fi
    undo_drop
  }
  if (( ${#sn_todo[@]} == 0 )); then ok "snmpd: no write access, no programs from no package, files not open to others"
  elif [[ ${SNMP_HARDEN,,} == no ]]; then report "snmpd hardening not applied (SNMP_HARDEN=no)"
  else fix "snmpd: write access read-only, programs from no package off, community sources, trap sinks and AgentX checked, files mode 600 (restart; rolled back if snmpd does not come back)" snmp_apply; fi
  rm -f "${sn_plans[@]}"
fi

section "Application settings files the README names (APP_CONF_FILES)"
# READMEs ask that a web app not run in debug mode, send its cookies over HTTPS only, keep its admin pages local, and
# keep its settings (secret key) from other users.
# Each file listed: debug off, secure/HttpOnly cookies, admin allow-lists back to 127.0.0.1, mode no wider than 640.
# listen/bind/port lines are left alone. Restart the app afterwards if the README says it re-reads its settings.
# app_conf_new FILE: the file after app_conf_fix_stream, each new value written the way the old one was (Python knows True
# and False only; yes/no, on/off and 1/0 stay a pair).
app_conf_new() {
  app_conf_fix_stream "$1" | awk '
    function val(l) { sub(/^[^=:]*[=:][ \t]*/, "", l); return l }
    NR == FNR { o[FNR] = $0; next }
    $0 != o[FNR] && val($0) ~ /^["\047]?(true|false)["\047]?$/ {
      was = val(o[FNR]); q = ""; if (was ~ /^["\047]/) q = substr(was, 1, 1); w = was; gsub(/["\047 \t]/, "", w)
      t = ($0 ~ /true["\047]?$/); lw = tolower(w)
      n = (lw == "yes" || lw == "no") ? (t ? "yes" : "no") : (lw == "on" || lw == "off") ? (t ? "on" : "off") : (lw == "1" || lw == "0") ? (t ? "1" : "0") : (t ? "true" : "false")
      if (w ~ /^[A-Z][A-Z]/ || (w ~ /^[A-Z]/ && length(w) == 1)) n = toupper(n); else if (w ~ /^[A-Z]/) n = toupper(substr(n, 1, 1)) substr(n, 2)
      match($0, /^[^=:]*[=:][ \t]*/); print substr($0, 1, RLENGTH) q n q; next }
    { print }' "$1" -
}
# app_conf_user FILE: the account that reads the file as "others" does now, so that it can be given the group instead: "USER" or
# "USER:GROUP" of the units (with their drop-ins) that name the file or a program that names it, else its folder, else a service
# account that owns the file or its folder. "root" when nobody else needs it (units that stay root, or the file has a group of
# its own that can read it); nothing when none of this tells: a user made at start, a template's %i, a root unit that changes to
# another account by itself, or units of several accounts.
app_conf_user() {
  local f=$1 d u p g x t n by seen acc=() dirs=(/etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system); d=$(dirname "$f")
  for by in file folder; do
  (( ${#acc[@]} )) && break
  [[ $by == folder && $d =~ ^/(etc|srv|opt|var|usr|home|root)?(/(lib|share|www|local|etc))*$ ]] && break
  seen=" "; for u in "${dirs[@]/%//*.service}"; do for u in $u; do
    n=${u##*/}; [[ -f $u && $seen != *" $n "* ]] || continue; seen+="$n "
    t=$(cat "$u" $(for x in "${dirs[@]}"; do printf '%s\n' "$x/$n.d"/*.conf; done) 2>/dev/null)
    if [[ $by == folder ]]; then grep -qF -- "$d/" <<<"$t" || continue
    elif ! grep -qF -- "$f" <<<"$t"; then
      x=""; for p in $(sed -nE 's/^[[:space:]]*Exec(Start|StartPre)[[:space:]]*=[-@:+!]*//p' <<<"$t" | grep -oE '/[^[:space:]"'"'"';]+'); do
        [[ -f $p ]] && (( $(wc -c <"$p") < 1048576 )) && ! is_pkg_file "$p" && LC_ALL=C grep -qF -- "$f" "$p" && { x=1; t+=$'\n'$(tr -d '\0' <"$p"); break; }; done
      [[ -n $x ]] || continue
    fi
    grep -Eiq '^[[:space:]]*DynamicUser[[:space:]]*=[[:space:]]*(yes|true|on|1)' <<<"$t" && return 0
    p=$(sed -nE 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' <<<"$t" | tail -1); g=$(sed -nE 's/^[[:space:]]*Group[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' <<<"$t" | tail -1)
    if [[ ${p:-root} == root || $p == 0 ]]; then
      grep -Eq '(^|[^[:alnum:]_])(runuser|setpriv|su|sudo|gosu|chpst|setuidgid|start-stop-daemon|set(re|e|res)?uid)([^[:alnum:]_]|$)|--?(user|uid|reuid|chuid)([ =]|$)' <<<"$t" && return 0
      x=$(systemctl show -p MainPID --value "$n" 2>/dev/null)
      [[ $x =~ ^[1-9][0-9]*$ ]] && ps -o user= -p "$x" --ppid "$x" 2>/dev/null | grep -qvx root && return 0
      p=root
    else
      id "$p" >/dev/null 2>&1 && { [[ -z $g ]] || getent group "$g" >/dev/null; } || return 0
      p+=${g:+:$g}
    fi
    in_list "$p" "${acc[@]}" || acc+=("$p")
  done; done; done
  (( ${#acc[@]} > 1 )) && mapfile -t acc < <(printf '%s\n' "${acc[@]}" | grep -vx root)
  (( ${#acc[@]} > 1 )) && return 0
  (( ${#acc[@]} )) && { echo "${acc[0]}"; return 0; }
  for u in "$(stat -c %U "$f")" "$(stat -c %U "$d")"; do p=$(id -u "$u" 2>/dev/null) && (( p > 0 && p < 1000 )) && { echo "$u"; return 0; }; done
  p=$(stat -c %G "$f"); [[ $p != root && $p != "$(id -gn "$(stat -c %U "$f")" 2>/dev/null)" ]] && (( 8#$(stat -c %a "$f") & 8#040 )) && echo root
  return 0
}
app_conf_put() { # file account[:group]: the new settings, then no write for the group and nothing for others; the account keeps reading
  local f=$1 u=${2%%:*} g="" t; [[ $2 == *:* ]] && g=${2#*:}; t=$(mktemp) || return 1; backup_file "$f"
  app_conf_new "$f" >"$t" || { rm -f "$t"; return 1; }
  if [[ $f == *.py ]] && command -v python3 >/dev/null && python3 -I -c 'import sys; compile(open(sys.argv[1]).read(), "x", "exec")' "$f" 2>/dev/null &&
     ! python3 -I -c 'import sys; compile(open(sys.argv[1]).read(), "x", "exec")' "$t"; then echo "Python does not read the edited $f - left as it was"; rm -f "$t"; return 1; fi
  if cmp -s "$t" "$f"; then rm -f "$t"; else put_back "$t" "$f" || return 1; fi
  chmod g-w,o-w "$f"
  [[ $u == -none- ]] && return 0
  if [[ $u != root && $(stat -c %U "$f") != "$u" ]] && ! { [[ -z $g ]] && id -Gn "$u" | tr ' ' '\n' | grep -qxF "$(stat -c %G "$f")"; }; then chgrp "${g:-$(id -gn "$u")}" "$f" || return 1; chmod g+r "$f"; fi
  chmod o-rwx "$f"
}
for f in "${APP_CONF_FILES[@]}"; do
  [[ -f $f ]] || { report "APP_CONF_FILES entry $f does not exist"; continue; }
  d=$(diff "$f" <(app_conf_new "$f") | grep '^>' | sed 's/^> //' | tr '\n' ';')
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f"); au=root
  if (( 8#$m & 8#004 )); then
    au=$(app_conf_user "$f")
    # Nobody but root can say who reads it: closing it could stop the app at its next start.
    [[ -n $au ]] || { au=-none-; end_warn "$f can be read by every user (mode $m), and no unit shows which account the app runs as: give the file that account's group, then chmod 640"; }
  fi
  want_m=027; [[ $au == -none- ]] && want_m=022
  if [[ -z $d ]] && (( (8#$m & 8#$want_m) == 0 )); then [[ $au == -none- ]] || ok "$f: no debug, secure cookies, admin local, mode $m"; continue; fi
  fix "$f: ${d:+set $d }mode ${m} -> $( [[ $au == -none- ]] && echo "nobody else writes to it" || echo "no access for others$( [[ $au != root ]] && echo ", $au can read it")") [README]" app_conf_put "$f" "$au"
done
(( ${#APP_CONF_FILES[@]} )) || info "APP_CONF_FILES is empty (list the settings files the README names for an app)"

section "MariaDB / MySQL server"
# README: "the database is used only by the application on this machine" - listen on localhost only, no LOAD DATA LOCAL
# from clients, no anonymous accounts, root only from this machine. The option files are edited where the setting is
# (a scorer reads that file); a setting that is nowhere goes into a cp file read last. my_print_defaults shows the
# value the server will use. The server is restarted and the files are put back if it does not come up.
# Options MYSQL_HARDEN (default yes) and MYSQL_NETWORK ("yes" when the README says other hosts use the database).
my_sql() { local c; c=$(command -v mariadb || command -v mysql) || return 1; "$c" --protocol=socket -uroot -N -B -e "$1" 2>/dev/null; }
# my_accounts: anonymous accounts, and root from other hosts, are dropped. Read through the root socket login (Debian's
# default). When root has no account of this machine, the remote one becomes root@localhost: a database without any
# administrator cannot be repaired. Each account's CREATE USER and GRANT lines go to the backup folder first. With
# MYSQL_NETWORK="yes" a root account for one named network may be the README's administrator: it is only reported.
MY_ACCOUNTS_DONE=0
my_sgt() { local v; v=$(my_eff skip-grant-tables); case ${v^^} in ""|0|OFF|FALSE|NO) ;; *) echo "$v" ;; esac; }   # its value when it is on
my_accounts() {
  local accts a here=1 moved=0
  MY_ACCOUNTS_DONE=1
  if ! accts=$(my_sql "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1')) ORDER BY Host='%' DESC"); then
    report "could not read the database accounts as root through the socket: check anonymous and remote root accounts by hand"; return 0; fi
  if [[ -z $accts ]]; then ok "no anonymous database accounts and no remote root"; return 0; fi
  [[ $(my_sql "SELECT COUNT(*) FROM mysql.user WHERE User='root' AND Host='localhost'") == 0 ]] && here=0
  my_account_off() { # account "rename" or "drop"
    ( umask 077; mkdir -p "$CP_BACKUP"; { echo "-- $1"; my_sql "SHOW CREATE USER $1"; my_sql "SHOW GRANTS FOR $1"; } >>"$CP_BACKUP/database-accounts.sql" )
    if [[ $2 == rename ]]; then my_sql "RENAME USER $1 TO 'root'@'localhost'" && my_sql "FLUSH PRIVILEGES"; else my_sql "DROP USER $1"; fi
  }
  while read -r a; do
    [[ -n $a ]] || continue
    if [[ $a == "'root'@"* && $a != "'root'@'%'" && ${MYSQL_NETWORK:-no} == [Yy][Ee][Ss] ]]; then
      end_warn "database account $a: root may sign in from there (MYSQL_NETWORK=yes) - drop it if the README names no such administrator"; continue; fi
    if (( ! here && ! moved )) && [[ $a == "'root'@"* ]]; then
      fix "database account $a becomes 'root'@'localhost' (root had no account of this machine) [README]" my_account_off "$a" rename; moved=1
    else fix "drop database account $a (anonymous or remote root) [README]" my_account_off "$a" drop; fi
  done <<<"$accts"
  is_apply && my_sql "FLUSH PRIVILEGES" >/dev/null
  return 0
}
if command -v my_print_defaults >/dev/null && [[ -d /etc/mysql ]] && is_protected_service mysql; then
  if [[ ${MYSQL_HARDEN:-yes} == [Nn][Oo] ]]; then report "MariaDB/MySQL settings not reviewed (MYSQL_HARDEN=no)"
  else
    # a !include or !includedir line of my.cnf that reads a file or folder from no package the README does not name (lib/common.sh)
    include_lines MariaDB/MySQL "mysql|mariadb|mysqld|mariadbd|mysql-server|mariadb-server" "${MY_ETC:-/etc/mysql}/my.cnf" mysql "" '^(bind[-_]address[ \t]*=[ \t]*(0[.]0[.]0[.]0|[*]|::)[ \t]*$|local[-_]infile([ \t]*=[ \t]*(1|on))?[ \t]*$|skip[-_]grant[-_]tables|user[ \t]*=[ \t]*root|secure[-_]file[-_]priv[ \t]*=[ \t]*$)'
    todo=()
    ba=$(my_eff bind-address); sn=$(my_eff skip-networking); mp=$(my_eff port); [[ $mp =~ ^[0-9]+$ ]] || mp=3306
    if [[ ${MYSQL_NETWORK:-no} != [Yy][Ee][Ss] && $sn != ON && $sn != 1 ]]; then
      # the config opens the server's port, or the README names the setting: it keeps serving other machines (listen_stays)
      case $ba in 127.0.0.1|localhost|::1) ;; *) listen_stays MariaDB/MySQL "$mp" "bind-address" || todo+=("bind-address=127.0.0.1") ;; esac
    fi
    li=$(my_eff local-infile)
    case ${li^^} in 0|OFF) ;; *) todo+=("local-infile=0") ;; esac
    # skip-grant-tables: every account signs in as anyone without a password. "" takes the line out.
    sg=$(my_sgt); [[ -n $sg ]] && todo+=("skip-grant-tables=")
    if (( ${#todo[@]} )); then fix "MariaDB/MySQL: ${todo[*]} (was bind-address=${ba:-default all addresses}, local-infile=${li:-default}${sg:+, skip-grant-tables=$sg}), then restart [README]" my_apply "${todo[@]}"
    else ok "MariaDB/MySQL listens $(case $ba in 127.0.0.1|localhost|::1) echo "on localhost only" ;; *) echo "where the config lets it in" ;; esac) and refuses LOAD DATA LOCAL"; fi
    if [[ -n $(my_sgt) ]]; then report "MariaDB/MySQL runs without accounts (skip-grant-tables) - its accounts are checked once that is gone"; else my_accounts; fi
  fi
fi

section "BIND DNS server"
# When bind9/named is installed: it runs as the bind account (OPTIONS -u bind in /etc/default/named), its key files
# are not readable by others (640, group bind), zone transfers are not offered to everyone, and a master zone from no
# package whose records point names at public addresses is commented out (a local server answering for an outside
# name sends its clients elsewhere). BIND_ZONES_KEEP lists zones the README says this server serves. named-checkconf
# checks every edit, then a restart; /etc/bind and /etc/default/named are restored if named does not come back.
# Option BIND_HARDEN.
# The settings file named really reads: "-c FILE" on its command line (the unit, a drop-in from no package, OPTIONS in
# /etc/default/named) wins over /etc/bind/named.conf, so that is the file checked, with every file it includes.
BIND_UNIT=""; for u in named bind9; do systemctl cat "$u.service" >/dev/null 2>&1 && { BIND_UNIT=$u; break; }; done
BIND_CONF=/etc/bind/named.conf; BIND_ARGS=(); BIND_EXEC=""; bind_u=""
if [[ -n $BIND_UNIT ]]; then mapfile -t BIND_ARGS < <(unit_exec_words "$BIND_UNIT"); BIND_EXEC=$(unit_exec "$BIND_UNIT" | cut -f1); fi
for ((i = 1; i < ${#BIND_ARGS[@]}; i++)); do
  case ${BIND_ARGS[i]} in -c) BIND_CONF=${BIND_ARGS[i+1]:-$BIND_CONF} ;; -c?*) BIND_CONF=${BIND_ARGS[i]#-c} ;; -u) bind_u=${BIND_ARGS[i+1]:-} ;; -u?*) bind_u=${BIND_ARGS[i]#-u} ;; esac
done
if [[ ( -d /etc/bind || -f $BIND_CONF ) && -n $BIND_UNIT ]]; then
  bind_todo=()
  [[ $BIND_CONF != /etc/bind/named.conf ]] && info "named reads $BIND_CONF (-c on its command line, $BIND_EXEC), not /etc/bind/named.conf: that file is checked"
  DEFN=/etc/default/named; [[ -f $DEFN ]] || DEFN=/etc/default/bind9
  # bind_exec_user LINE: an ExecStart line with "-u bind" (in place of another account, or added behind the program).
  bind_exec_user() {
    if [[ $1 =~ [[:space:]]-u[[:space:]]*[^[:space:]] ]]; then sed -E 's/([[:space:]])-u[[:space:]]*[^[:space:]]+/\1-u bind/' <<<"$1"
    else sed -E 's/^([[:space:]]*ExecStart[[:space:]]*=[[:space:]]*[-@:+!]*[^[:space:]]+)/\1 -u bind/' <<<"$1"; fi
  }
  bind_exec_raw=""; [[ -f $BIND_EXEC ]] && bind_exec_raw=$(unit_exec_stream "$BIND_EXEC" echo | grep -E '^[[:space:]]*ExecStart[[:space:]]*=' | tail -1)
  if (( ${#BIND_ARGS[@]} )) && id bind >/dev/null 2>&1 && [[ ! $bind_exec_raw =~ \$\{?OPTIONS ]]; then
    # The command line in effect does not read OPTIONS (a drop-in wrote its own): /etc/default/named would change nothing.
    if [[ -n $bind_u && $bind_u != root && $bind_u != 0 ]]; then ok "named runs as $bind_u ($BIND_EXEC)"
    elif [[ $BIND_EXEC == /etc/* ]] && ! is_pkg_file "$BIND_EXEC"; then report "$BIND_EXEC: named does not run as bind: ${bind_exec_raw}"; bind_todo+=("exec")
    else report "$BIND_EXEC: named does not run as bind: ${bind_exec_raw}"; fi
  elif [[ -f $DEFN ]] && id bind >/dev/null 2>&1; then
    ol=$(grep -E '^[[:space:]]*OPTIONS[[:space:]]*=' "$DEFN" | tail -1)
    # With no OPTIONS line named starts without -u, as root, unless the unit itself has it.
    if [[ ! $ol =~ -u[[:space:]]*bind([[:space:]\"\']|$) ]] && { [[ -n $ol ]] || ! systemctl cat "$BIND_UNIT.service" 2>/dev/null | grep -Eq '^ExecStart=.*-u[[:space:]]*bind'; }; then
      report "$DEFN: named does not run as bind: ${ol:-no OPTIONS line}"; bind_todo+=("opts")
    else ok "named runs as the bind account ($DEFN)"; fi
  fi
  for k in /etc/bind/*.key /etc/bind/rndc.conf $([[ ${BIND_CONF%/*} != /etc/bind ]] && printf '%s ' "${BIND_CONF%/*}"/*.key); do
    [[ -f $k ]] || continue
    m=$(stat -c %a "$k"); (( 8#$m & 8#007 )) && { report "$k is readable by others (mode $m)"; bind_todo+=("key:$k"); }
  done
  # Zone transfers: anyone may copy a zone when its allow-transfer has "any", and, before BIND 9.20, when neither the zone nor the
  # options have the line at all. bind_xfer reads named.conf and every file it includes: "scan" prints "open ZONE", "peer IP" for
  # the other servers of a zone (also-notify, or an NS record with its address: they need the transfer), "unknown ZONE NAME"
  # for an NS name without one, and "file PATH" for each file "fix" writes. No line moves (the zone ranges below stay right).
  bind_xfer() { # scan|fix
    local own dflt=1 v; own=$(hostname -I 2>/dev/null); v=$(named -v 2>/dev/null | grep -oE '9\.[0-9]+' | head -1); [[ -n $v ]] && (( ${v#9.} >= 20 )) && dflt=0
    python3 -I - "$1" "$own" "$dflt" "$BIND_CONF" <<'PY'
import os, re, sys
mode, own, dflt, main = sys.argv[1], set(sys.argv[2].split()), sys.argv[3] == "1", sys.argv[4]
base = os.path.dirname(main) or "/etc/bind"
TOK = re.compile(r'//[^\n]*|#[^\n]*|/\*.*?\*/|"[^"\n]*"|[{};]|[^\s{};"]+|\s+', re.S)
files, order = {}, []
def load(p):   # tokens as [text, file, is code]
    if p in files or not os.path.isfile(p): return
    files[p] = [[t, not (t.isspace() or t[:2] in ("//", "/*") or t[0] == "#")] for t in TOK.findall(open(p, errors="surrogateescape").read())]; order.append(p)
    code = [t[0] for t in files[p] if t[1]]
    for a, b in zip(code, code[1:]):
        if a == "include": load(os.path.join(base, b.strip('"')))
load(main)
def flat(p, seen=()):
    code = [t for t in files.get(p, []) if t[1]]; i = 0
    while i < len(code):
        if code[i][0] == "include" and i + 1 < len(code):
            q = os.path.join(base, code[i + 1][0].strip('"'))
            if q not in seen: yield from flat(q, seen + (p,))
            i += 3; continue
        yield code[i] + [p]; i += 1
toks = list(flat(main))
def parse(i):   # statements: lists of tokens and nested blocks
    out, st = [], []
    while i < len(toks):
        t = toks[i]
        if t[0] == "{": blk, i = parse(i + 1); st.append(blk); continue
        i += 1
        if t[0] == "}": break
        if t[0] == ";": out.append(st) if st else None; st = []
        else: st.append(t)
    return out, i
tree = parse(0)[0]
def word(x): return x[0].strip('"') if isinstance(x, list) and x and isinstance(x[0], str) else None
def is_blk(x): return isinstance(x, list) and not (x and isinstance(x[0], str))
def get(b, k): return next((s for s in b if s and word(s[0]) == k), None)
def lst(s): return [e for x in s if is_blk(x) for e in x] if s else []
def anyin(s): return any(len(e) == 1 and word(e[0]) == "any" for e in lst(s))
opts = next((x for s in tree if s and word(s[0]) == "options" for x in s if is_blk(x)), None)
wdir = "/var/cache/bind"
if opts and get(opts, "directory"): wdir = word(get(opts, "directory")[1])
peers, unknown, opened, bad = set(), [], [], []
def ips(s): return [w for e in lst(s) for w in [word(e[0])] if w and re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]*:[0-9a-fA-F:]+", w)]
def servers(zone, path):
    org = zone.rstrip(".").lower() + "."; owner = org; ns, adr, mn = [], {}, None
    ab = lambda n: (n if n.endswith(".") else org if n == "@" else n + "." + org).lower()
    try: lines = open(os.path.join(wdir, path), errors="replace").read().split("\n")
    except OSError: return [], []
    for l in lines:
        l = re.sub(r";.*", "", l); f = l.split()
        if not f: continue
        if f[0][1:].upper() == "ORIGIN": org = ab(f[1]); continue
        if f[0][0] == "$": continue
        if not l[0].isspace(): owner = ab(f[0]); f = f[1:]
        u = [x.upper() for x in f]
        for t in ("SOA", "NS", "A", "AAAA"):
            if t in u and u.index(t) + 1 < len(f):
                v = f[u.index(t) + 1]
                if t == "SOA": mn = ab(v)
                elif t == "NS": ns.append(ab(v))
                else: adr.setdefault(owner, []).append(v)
                break
    got, un = [], []
    for n in ns:
        a = adr.get(n, [])
        if n == mn or n == "localhost." or any(x in own or x.startswith("127.") or x == "::1" for x in a): continue
        if a: got += a
        else: un.append(n.rstrip("."))
    return got, un
def walk(b, inh):
    here = get(b, "allow-transfer") or inh
    for s in b:
        if s and word(s[0]) == "view": walk(next((x for x in s if is_blk(x)), []), here)
        if s and word(s[0]) == "zone":
            z = next((x for x in s if is_blk(x)), []); ty = get(z, "type"); ty = word(ty[1]) if ty and len(ty) > 1 else ""
            if ty not in ("master", "primary", "slave", "secondary"): continue
            t = get(z, "allow-transfer") or here; o = anyin(t) if t else dflt
            if not o: continue
            opened.append(word(s[1])); f = get(z, "file")
            peers.update(ips(get(z, "also-notify")))
            if f: a, u = servers(word(s[1]), word(f[1])); peers.update(a); unknown.extend((word(s[1]), n) for n in u)
walk(tree, get(opts, "allow-transfer") if opts else None)
if opts: peers.update(ips(get(opts, "also-notify")) if opened else [])
peers -= own
want = " ".join(p + ";" for p in sorted(peers)) or "none;"
need = opened and dflt and opts is not None and not get(opts, "allow-transfer") and not unknown
changed = set()
for p in order:
    t = files[p]; code = [i for i, x in enumerate(t) if x[1]]; depth = 0
    for n, i in enumerate(code):
        if t[i][0] == "allow-transfer":
            j = n
            while j < len(code) and t[code[j]][0] != "{": j += 1
            k = j + 1
            while k < len(code) and t[code[k]][0] != "}": k += 1
            el = code[j + 1:k]; an = [x for x in el if t[x][0].strip('"') == "any" and t[el[el.index(x) - 1]][0] != "!"]
            if not an: continue
            rest = [x for x in el if t[x][0] not in (";",) and x not in an]; more = "; ".join(sorted(peers - {t[x][0].strip('"') for x in rest}))
            for q, x in enumerate(an):
                t[x][0] = "" if q else more if rest else want.rstrip(";")
                if t[x][0] == "": t[code[code.index(x) + 1]][0] = ""
            changed.add(p)
        if need and depth == 0 and t[i][0] == "options" and n + 1 < len(code) and t[code[n + 1]][0] == "{":
            t[code[n + 1]][0] = "{ allow-transfer { " + want + " };"; need = False; changed.add(p)
        if t[i][0] == "{" or t[i][0].startswith("{ allow"): depth += 1
        elif t[i][0] == "}": depth -= 1
if mode == "scan":
    for z in opened: print("open", z)
    for p in sorted(peers): print("peer", p)
    for z, n in unknown: print("unknown", z, n)
    for p in sorted(changed): print("file", p)
    for p in order: print("conf", p)
else:
    for p in changed: open(p, "w", errors="surrogateescape").write("".join(x[0] for x in files[p]))
PY
  }
  # bind_weak scan|fix: settings that open the server or blind it, read from the file named uses and all it includes, views too
  # (named-checkconf -p shows the same). Fixed: an acl whose entries add up to every address (0.0.0.0/1 + 128.0.0.0/1, ::/1 +
  # 8000::/1, any) that allows look-ups, transfers, updates or a view that looks names up (its wide entries go; "localhost;
  # localnets;" when nothing is left), rndc on every address or for everyone (127.0.0.1, localhost; BIND_REMOTE_CONTROL="yes"
  # keeps it), a view for outside clients (not the first one, or "!x; any;") that looks up any name for them (recursion no),
  # rate-limit log-only yes, validate-except "." (no answer is checked with DNSSEC), a security, default, general, config or
  # update-security log category sent to null, a dnssec-policy with RSA keys under 2048 bits or NSEC3 iterations or a salt
  # (RFC 9276), and an include of a file from a hidden or temporary place (/var/cache, /tmp, a ".folder") that adds a forward
  # zone (commented out). Reported, for the README or both sides of a link to decide: hmac-md5 keys, allow-transfer with a key
  # and addresses that need none, update-policy grants over a whole zone (zonesub ANY), an open resolver in options, an RPZ
  # record that answers with an address, and wpad/isatap records that point outside the local networks. No line moves.
  bind_weak() { # scan|fix
    # rndc's port (953) open in the config: its address stays as with BIND_REMOTE_CONTROL="yes" (listen_stays)
    local brc=${BIND_REMOTE_CONTROL:-no}; [[ ${brc,,} == yes ]] || ! STDERR=1 listen_stays "BIND rndc" 953 controls || brc=yes
    python3 -I - "$1" "$BIND_CONF" "$brc" <<'PY'
import ipaddress, os, re, sys
mode, main, remote = sys.argv[1], sys.argv[2], sys.argv[3] == "yes"
base = os.path.dirname(main) or "/etc/bind"
TOK = re.compile(r'//[^\n]*|#[^\n]*|/\*.*?\*/|"[^"\n]*"|[{};]|[^\s{};"]+|\s+', re.S)
files, order = {}, []
def load(p):
    if p in files or not os.path.isfile(p): return
    files[p] = [[t, not (t.isspace() or t[:2] in ("//", "/*") or t[0] == "#")] for t in TOK.findall(open(p, errors="surrogateescape").read())]; order.append(p)
incs = []   # (file, first token, last token, target)
def flat(p, seen=()):
    t = files.get(p, []); code = [i for i, x in enumerate(t) if x[1]]; n = 0
    while n < len(code):
        i = code[n]
        if t[i][0] == "include" and n + 1 < len(code):
            q = t[code[n + 1]][0].strip('"'); q = q if q.startswith("/") else os.path.join(base, q)
            end = code[n + 2] if n + 2 < len(code) and t[code[n + 2]][0] == ";" else code[n + 1]
            incs.append((p, i, end, q)); load(q)
            if q not in seen and q != p: yield from flat(q, seen + (p,))
            n += 3 if end != code[n + 1] else 2; continue
        yield (p, i); n += 1
load(main)
toks = list(flat(main))
def tx(r): return files[r[0]][r[1]][0]
def setx(r, v): files[r[0]][r[1]][0] = v; changed.add(r[0])
class St:   # a statement: words (refs) and blocks, the ref of its ";"
    def __init__(s): s.items = []; s.end = None
def parse(i):
    out, st = [], St()
    while i < len(toks):
        r = toks[i]; t = tx(r)
        if t == "{":
            blk, i, close = parse(i + 1); st.items.append(("blk", blk, r, close)); continue
        i += 1
        if t == "}": return out + ([st] if st.items else []), i, r
        if t == ";":
            st.end = r
            if st.items: out.append(st)
            st = St()
        else: st.items.append(("w", r))
    return out + ([st] if st.items else []), i, None
tree = parse(0)[0]
def word(s, n=0):
    w = [x for x in s.items if x[0] == "w"]; return tx(w[n][1]).strip('"') if len(w) > n else None
def blocks(s): return [x for x in s.items if x[0] == "blk"]
def body(s): b = blocks(s); return b[0][1] if b else []
def get(b, k): return next((s for s in b if word(s) == k), None)
def every(b, k): return [s for s in b if word(s) == k]
changed, reports, fixes = set(), [], []
def rep(m): reports.append(m)
def fixed(m): fixes.append(m)
priv = "localhost; localnets;"
ALL4, ALL6 = ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")
opts = next((body(s) for s in tree if word(s) == "options"), [])
acls = {word(s, 1): s for s in tree if word(s) == "acl" and word(s, 1)}
def elems(blk):   # entries of an address list: (negated, statement)
    out = []
    for s in blk:
        w = word(s); neg = w is not None and w.startswith("!")
        out.append((neg, s))
    return out
def nets(s, seen=()):   # the networks an entry stands for (positive meaning)
    w = word(s)
    if w is None: return [n for neg, e in elems(body(s)) if not neg for n in nets(e, seen)]
    w = w.lstrip("!")
    if w == "any": return [ALL4, ALL6]
    if w in ("none", "localhost", "localnets", "key"): return []
    if w in acls and w not in seen: return [n for neg, e in elems(body(acls[w])) if not neg for n in nets(e, seen + (w,))]
    try: return [ipaddress.ip_network(w, strict=False)]
    except ValueError: return []
def wide(blk, seen=()):   # the entries before the first negation add up to everyone (IPv4 or IPv6)
    got = []
    for neg, e in elems(blk):
        if neg: break
        got += nets(e, seen)
    v4 = list(ipaddress.collapse_addresses([n for n in got if n.version == 4]))
    v6 = list(ipaddress.collapse_addresses([n for n in got if n.version == 6]))
    return ALL4 in v4 or ALL6 in v6
def big(s):   # an entry of a list that alone covers a large share of the addresses
    w = word(s)
    if w is None or w.startswith("!"): return False
    if w == "any": return True
    try: n = ipaddress.ip_network(w, strict=False)
    except ValueError: return False
    return n.prefixlen < (8 if n.version == 4 else 16)
def drop_entry(s):   # an entry of a list away, with its ";"
    for x in s.items:
        if x[0] == "w": setx(x[1], "")
    if s.end: setx(s.end, "")
def comment_range(p, a, b, why):   # tokens a..b of a file commented out line by line; the number of lines stays
    t = files[p]; text = "".join(x[0] for x in t[a:b + 1])
    for i in range(a, b + 1): t[i][0] = ""
    t[a][0] = "\n".join("// disabled by cp scripts (" + why + "): " + l if l.strip() else l for l in text.split("\n")); changed.add(p)
def comment_out(s, why):
    refs = [x[1] for x in s.items if x[0] == "w"] + [x[3] for x in s.items if x[0] == "blk" and x[3]] + ([s.end] if s.end else [])
    p = refs[0][0]; comment_range(p, min(r[1] for r in refs if r[0] == p), max(r[1] for r in refs if r[0] == p), why)
def where(s):
    r = next((x[1] for x in s.items if x[0] == "w"), None); return r[0] if r else main
# ---- uses of address lists ----
USE = ("allow-query", "allow-query-cache", "allow-recursion", "allow-transfer", "allow-update", "allow-update-forwarding", "allow-notify", "match-clients", "blackhole")
uses = {}   # acl name -> {use}
views = [s for s in tree if word(s) == "view"]
def scan_uses(b, ctx, view=None):
    for s in b:
        k = word(s)
        if k in USE:
            for neg, e in elems(body(s)):
                w = word(e)
                if w and w.lstrip("!") in acls: uses.setdefault(w.lstrip("!"), set()).add((k, view))
        if k == "view": scan_uses(body(s), ctx, s)
        if k in ("options", "zone"): scan_uses(body(s), ctx, view)
scan_uses(tree, None)
def rec_on(view):
    r = get(body(view), "recursion") if view else None
    r = r or get(opts, "recursion")
    return not r or word(r, 1) in ("yes", "true", "1")
for name, s in acls.items():
    if not wide(body(s)): continue
    u = uses.get(name, set()); risky = sorted({k for k, v in u if k not in ("allow-query", "blackhole") and not (k == "match-clients" and not rec_on(v))})
    if not risky:
        rep("acl %s adds up to every address (%s)%s" % (name, where(s), " - used for " + ", ".join(sorted({k for k, v in u})) if u else "")); continue
    for neg, e in elems(body(s)):
        if big(e): drop_entry(e)
    if not any(not neg and word(e) and word(e) != "key" and nets(e) for neg, e in elems(body(s)) if not big(e)):
        b = blocks(s)[0]; setx(b[2], "{ " + priv)
    fixed("acl %s added up to every address and was used for %s: its wide entries are gone" % (name, ", ".join(risky)))
# ---- controls ----
for s in every(tree, "controls"):
    for c in body(s):
        if word(c) != "inet" or remote: continue
        ws = [x[1] for x in c.items if x[0] == "w"]
        a = tx(ws[1]) if len(ws) > 1 else ""
        if a in ("*", "0.0.0.0", "::"): setx(ws[1], "127.0.0.1"); fixed("controls: rndc listened on every address (inet %s), now 127.0.0.1" % a)
        for i, x in enumerate(c.items):
            if x[0] == "w" and tx(x[1]) == "allow" and i + 1 < len(c.items) and c.items[i + 1][0] == "blk":
                blk = c.items[i + 1]
                if wide(blk[1]):
                    for neg, e in elems(blk[1]):
                        if big(e) or (word(e) or "") in acls: drop_entry(e)
                    setx(blk[2], "{ localhost;"); fixed("controls: rndc was allowed from every address, now from localhost")
# ---- keys, transfers, updates ----
def all_blocks():
    yield tree, None
    for v in views: yield body(v), v
for b, v in all_blocks():
    for s in every(b, "key"):
        a = get(body(s), "algorithm")
        if a and (word(a, 1) or "").lower() == "hmac-md5":
            rep("key %s uses hmac-md5: make a new one (tsig-keygen -a hmac-sha256) on both sides, then set its algorithm with README_SETTINGS or by hand" % word(s, 1))
def walk(b, path):
    for s in b:
        k = word(s)
        if k in ("options", "view", "zone"): walk(body(s), path + [k + (" " + word(s, 1) if word(s, 1) and k != "options" else "")])
        if k == "allow-transfer":
            es = elems(body(s)); keys = [e for neg, e in es if word(e) == "key"]
            adr = [word(e) for neg, e in es if not neg and word(e) not in ("key", "none", None) and nets(e)]
            if keys and adr: rep("%s: allow-transfer has a key and also lets %s copy the zone without it" % (" ".join(path) or "top", ", ".join(adr)))
        if k == "update-policy":
            for g in body(s):
                ws = [tx(x[1]) for x in g.items if x[0] == "w"]
                if ws and ws[0] == "grant" and "zonesub" in ws and ws[-1].upper() == "ANY":
                    rep("%s: update-policy lets %s change every name and type of the zone (%s)" % (" ".join(path), ws[1] if len(ws) > 1 else "?", " ".join(ws)))
        if k == "rate-limit":
            lo = get(body(s), "log-only")
            if lo and word(lo, 1) in ("yes", "true", "1"):
                setx([x[1] for x in lo.items if x[0] == "w"][1], "no"); fixed("%s: rate-limit only logged (log-only yes), now it limits" % (" ".join(path) or "options"))
        if k == "validate-except":
            es = elems(body(s)); root = [e for neg, e in es if word(e) in (".",)]
            if root:
                if len(root) == len(es): comment_out(s, "it switched DNSSEC checks off for every name")
                else:
                    for e in root: drop_entry(e)
                fixed("%s: validate-except named the root (.), so no answer was checked with DNSSEC" % (" ".join(path) or "options"))
walk(tree, [])
# ---- a view for outside clients that looks up names for them ----
for n, v in enumerate(views):
    mc = get(body(v), "match-clients"); es = elems(body(mc)) if mc else []
    if not mc or not any(word(e) == "any" or (word(e) in acls and wide(body(acls[word(e)]))) or big(e) for neg, e in es if not neg): continue
    outside = n > 0 or any(neg for neg, e in es)
    if not outside: continue
    ar = get(body(v), "allow-recursion"); r = get(body(v), "recursion")
    if r and word(r, 1) in ("no", "false", "0"): continue
    if r: setx([x[1] for x in r.items if x[0] == "w"][1], "no")
    elif (ar and wide(body(ar))) or (not ar and get(opts, "allow-recursion") and wide(body(get(opts, "allow-recursion")))) or (r is None and get(opts, "recursion") and word(get(opts, "recursion"), 1) == "yes"):
        b = blocks(v)[0]; setx(b[2], "{ recursion no;")
    else: continue
    fixed("view %s answers outside clients and looked up any name for them: recursion no" % word(v, 1))
for k in ("allow-recursion", "allow-query-cache"):
    s = get(opts, k)
    if s and wide(body(s)) and rec_on(None) and not views: rep("options: %s lets every address use this server to look up any name (an open resolver) - set the README's networks with README_SETTINGS" % k)
# ---- logging ----
for s in every(tree, "logging"):
    for c in every(body(s), "category"):
        if word(c, 1) in ("security", "update-security", "default", "general", "config") and [word(e) for neg, e in elems(body(c))] == ["null"]:
            e = elems(body(c))[0][1]; setx([x[1] for x in e.items if x[0] == "w"][0], "default_syslog"); fixed("logging: %s messages were thrown away (null), now to syslog" % word(c, 1))
# ---- dnssec-policy ----
for s in every(tree, "dnssec-policy"):
    for c in body(s):
        if word(c) == "keys":
            for kst in body(c):
                ws = [x[1] for x in kst.items if x[0] == "w"]; t = [tx(r).lower() for r in ws]
                if "algorithm" in t:
                    i = t.index("algorithm")
                    if i + 2 < len(t) and t[i + 1].startswith("rsa") and t[i + 2].isdigit() and int(t[i + 2]) < 2048:
                        setx(ws[i + 2], "2048"); fixed("dnssec-policy %s: %s key of %s bits, now 2048" % (word(s, 1), t[i + 1], t[i + 2]))
        if word(c) == "nsec3param":
            ws = [x[1] for x in c.items if x[0] == "w"]; t = [tx(r).lower() for r in ws]
            for k in ("iterations", "salt-length"):
                if k in t and t.index(k) + 1 < len(t) and t[t.index(k) + 1].isdigit() and int(t[t.index(k) + 1]) > 0:
                    setx(ws[t.index(k) + 1], "0"); fixed("dnssec-policy %s: NSEC3 %s %s, now 0 (RFC 9276)" % (word(s, 1), k, t[t.index(k) + 1]))
# ---- an include from a hidden or temporary place that adds a forward zone ----
def odd(p):
    return any(c.startswith(".") for c in p.split("/") if c) or re.match(r"/(tmp|var/tmp|dev/shm|run|var/cache|var/lib|var/spool|home|root)/", p)
for p, a, b, q in incs:
    if not odd(q) or not os.path.isfile(q): continue
    sub = re.sub(r'//[^\n]*|#[^\n]*|/\*.*?\*/', "", open(q, errors="replace").read(), flags=re.S)
    if re.search(r'\btype\s+forward\s*;', sub):
        comment_range(p, a, b, "a forward zone from a hidden or temporary place")
        fixed("%s: include \"%s\" (a hidden or temporary place) sent questions for a zone to another server: commented out" % (p, q))
    else: rep("%s: include \"%s\" reads settings from a hidden or temporary place - read it" % (p, q))
# ---- zone data: RPZ answers with an address, wpad/isatap outside the local networks ----
wdir = "/var/cache/bind"
if get(opts, "directory"): wdir = word(get(opts, "directory"), 1)
LOCAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]
def local(a):   # the private networks; the documentation ones count as outside, as they do on the Internet
    try: x = ipaddress.ip_address(a)
    except ValueError: return True
    return any(x in n for n in LOCAL if n.version == x.version)
def records(path, origin):
    org = origin.rstrip(".").lower() + "."; owner = org
    try: lines = open(path if path.startswith("/") else os.path.join(wdir, path), errors="replace").read().split("\n")
    except OSError: return
    for l in lines:
        l = re.sub(r";.*", "", l); f = l.split()
        if not f: continue
        if f[0][:1] == "$" and f[0][1:].upper() == "ORIGIN" and len(f) > 1: org = f[1] if f[1].endswith(".") else f[1] + "." + org; continue
        if f[0][0] == "$": continue
        if not l[0].isspace(): owner = (f[0] if f[0].endswith(".") else org if f[0] == "@" else f[0] + "." + org).lower(); f = f[1:]
        u = [x.upper() for x in f]
        for t in ("A", "AAAA", "CNAME", "NS"):
            if t in u and u.index(t) + 1 < len(f): yield owner, t, f[u.index(t) + 1]; break
rpz = set()
for b, v in all_blocks():
    for s in every(b if v else opts, "response-policy"):
        for e in body(s):
            if word(e) == "zone": rpz.add((word(e, 1) or "").rstrip(".").lower())
for b, v in all_blocks():
    for z in every(b, "zone"):
        f = get(body(z), "file"); ty = get(body(z), "type")
        if not f or not ty or word(ty, 1) not in ("master", "primary"): continue
        name = (word(z, 1) or "").rstrip(".").lower()
        rr = list(records(word(f, 1), name)); ns = {(v if v.endswith(".") else v + "." + name + ".").lower() for o, t, v in rr if t == "NS"}
        for owner, t, val in rr:
            if name in rpz and t in ("A", "AAAA") and owner not in ns and owner != name + ".":
                rep("response-policy zone %s answers %s with the address %s (not NXDOMAIN with CNAME . or NODATA with CNAME *.) - check it against the README" % (name, owner.rstrip(".")[:-len(name) - 1] if owner.rstrip(".").endswith("." + name) else owner, val))
            first = owner.split(".")[0]
            if first in ("wpad", "isatap") and ((t in ("A", "AAAA") and not local(val)) or (t == "CNAME" and val.endswith(".") and not ("." + val.lower()).endswith("." + name + "."))):
                rep("zone %s: %s points to %s, outside the local networks: browsers or IPv6 tunnels there would send their traffic to it" % (name, owner.rstrip("."), val))
if mode == "scan":
    for m in dict.fromkeys(fixes): print("fix\t" + m)
    for m in dict.fromkeys(reports): print("report\t" + m)
    for p in order: print("conf\t" + p)
else:
    for p in changed: open(p, "w", errors="surrogateescape").write("".join(x[0] for x in files[p]))
PY
  }
  bind_xf=(); bx=""; bind_files=(/etc/bind/named.conf.local /etc/bind/named.conf)
  if [[ -f $BIND_CONF ]] && command -v python3 >/dev/null; then
    bx=$(bind_xfer scan); mapfile -t bind_xf < <(sed -n 's/^file //p' <<<"$bx"); mapfile -t bind_files < <(sed -n 's/^conf //p' <<<"$bx")
    if grep -q '^open ' <<<"$bx"; then
      report "bind: anyone may copy these zones (zone transfer): $(sed -n 's/^open //p' <<<"$bx" | paste -sd' ')"
      bp=$(sed -n 's/^peer //p' <<<"$bx" | paste -sd' ')
      if (( ${#bind_xf[@]} )); then bind_todo+=("xfer"); [[ -n $bp ]] && end_warn "bind: zone transfers stay open for the zones' other servers: $bp - compare them with the README"; fi
      grep -q '^unknown ' <<<"$bx" && end_warn "bind: another name server's address is not in the zone ($(sed -n 's/^unknown //p' <<<"$bx" | paste -sd',')): $( (( ${#bind_xf[@]} )) && echo "add it to allow-transfer if it copies the zone" || echo "transfers were left open - set allow-transfer to its address by hand")"
    fi
  fi
  if [[ -f $BIND_CONF ]] && command -v python3 >/dev/null; then
    bw=$(bind_weak scan); bw_fix=0
    while IFS=$'\t' read -r k m; do case $k in fix) report "bind: $m"; bw_fix=1 ;; report) end_warn "bind: $m" ;; esac; done <<<"$bw"
    (( ${bw_fix:-0} )) && bind_todo+=("weak")
  fi
  for c in "${bind_files[@]}"; do
    [[ -f $c ]] || continue
    while IFS=$'\t' read -r a b zn zt zf; do
      [[ $zt == master || $zt == primary ]] || continue
      in_list "$zn" "${BIND_ZONES_KEEP[@]}" && continue
      [[ $zf == /* ]] || zf=/var/cache/bind/$zf
      [[ -f $zf ]] || continue
      is_pkg_file "$zf" && continue
      pub=$(bind_zone_public "$zf" | tr '\n' ' ')
      [[ -n $pub ]] || continue
      report "$c: zone \"$zn\" ($zf, from no package) points names at public addresses: $pub"
      bind_todo+=("zone:$c:$a:$b")
    done < <(bind_zone_blocks "$c")
  done
  bind_apply() {
    local bak t x f a b; bak=$(mktemp -d) || return 1
    tar -C / -cf "$bak/etc.tar" etc/bind "${DEFN#/}" $(for f in "${bind_xf[@]}" "${bind_files[@]}" "$BIND_EXEC"; do [[ -f $f && $f != /etc/bind/* ]] && echo "${f#/}"; done | sort -u) 2>/dev/null
    for x in "$@"; do
      case $x in
        opts) backup_file "$DEFN"; t=$(mktemp); while IFS= read -r l || [[ -n $l ]]; do
                if [[ $l =~ ^[[:space:]]*OPTIONS[[:space:]]*= ]]; then bind_opts_user_fix "$l"; else printf '%s\n' "$l"; fi
              done <"$DEFN" >"$t" && put_back "$t" "$DEFN" || { rm -f "$t"; false; }
              grep -Eq '^[[:space:]]*OPTIONS[[:space:]]*=' "$DEFN" || echo 'OPTIONS="-u bind"' >>"$DEFN" ;;
        key:*) f=${x#key:}; chgrp bind "$f" 2>/dev/null; chmod o-rwx,g-w "$f" ;;
        exec) backup_file "$BIND_EXEC"; edit_file_with "$BIND_EXEC" unit_exec_stream "$BIND_EXEC" bind_exec_user && systemctl daemon-reload ;;
        xfer) for f in "${bind_xf[@]}"; do backup_file "$f"; done; bind_xfer fix ;;
        weak) for f in "${bind_files[@]}"; do backup_file "$f"; done; bind_weak fix ;;
      esac
    done
    # zones last, bottom-up per file, so earlier line numbers stay right
    for x in $(printf '%s\n' "$@" | grep '^zone:' | sort -t: -k3,3nr); do
      IFS=: read -r _ f a b <<<"$x"; backup_file "$f"; t=$(mktemp)
      bind_comment_range "$f" "$a" "$b" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    done
    if command -v named-checkconf >/dev/null && ! named-checkconf "$BIND_CONF" >/dev/null 2>&1; then
      echo "named-checkconf rejects the edits; restoring"; tar -C / -xf "$bak/etc.tar"; systemctl daemon-reload; rm -rf "$bak"; return 1
    fi
    svc_on "$BIND_UNIT" || { rm -rf "$bak"; return 0; }
    systemctl restart "$BIND_UNIT"; sleep 2
    if ! systemctl is-active --quiet "$BIND_UNIT"; then
      echo "$BIND_UNIT did not start; restoring"; tar -C / -xf "$bak/etc.tar"; systemctl daemon-reload; systemctl restart "$BIND_UNIT"; rm -rf "$bak"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#bind_todo[@]} == 0 )); then grep -q '^open ' <<<"$bx" || ok "bind: runs as bind, keys private, no open transfers, no outside zones"
  elif [[ ${BIND_HARDEN:-yes} == [Nn][Oo] ]]; then :
  else fix "bind: ${bind_todo[*]} (named-checkconf, restart, rollback on failure)" bind_apply "${bind_todo[@]}"; fi
fi

section "Mosquitto MQTT broker"
# MOSQUITTO_HARDEN: no client without an account (allow_anonymous false, only when a password_file or auth plugin
# exists), every connection logged (connection_messages true), no client without an ID (allow_zero_length_clientid
# false), no bridge that copies messages to a broker outside the private networks, settings not writable by others
# and the password file not readable by them. A key is changed where it is set, else added to the main file;
# mosquitto must restart, or /etc/mosquitto is restored.
if [[ -d /etc/mosquitto ]] && systemctl cat mosquitto.service >/dev/null 2>&1; then
  MQ=/etc/mosquitto/mosquitto.conf
  # an include_dir line that reads a folder from no package the README does not name (lib/common.sh)
  [[ ${MOSQUITTO_HARDEN:-yes} == [Nn][Oo] ]] || include_lines mosquitto "mosquitto|mqtt" "$MQ" mosquitto "" "$MQTT_WEAK_RE"
  mq_files=(); for f in "$MQ" /etc/mosquitto/conf.d/*.conf; do [[ -f $f ]] && mq_files+=("$f"); done
  mq_get() { awk -v k="$1" '$0 !~ /^[ \t]*#/ && $1 == k { v = $2 } END { print v }' "${mq_files[@]}"; }
  mq_todo=()
  mq_left=0
  # a password file without an account in it counts as none: every client would be shut out
  mq_none=$(mqtt_empty_pwfiles "${mq_files[@]}"); auth=0
  cat "${mq_files[@]}" | grep -Eq '^[[:space:]]*(auth_plugin|plugin)[[:space:]]' && auth=1
  (( $(cat "${mq_files[@]}" | sed -nE 's/^[[:space:]]*password_file[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1/p' | sort -u | grep -c .) > $(grep -c . <<<"$mq_none") )) && auth=1
  while IFS= read -r f; do [[ -z $f ]] || end_warn "mosquitto: there is no account in $f - add them first (mosquitto_passwd $f NAME), then run this again"; done <<<"$mq_none"
  if [[ $(mq_get per_listener_settings) == true ]]; then
    # Every listener has its own accounts then: "FILE:LINE PORT accounts?" for each one with allow_anonymous true.
    while read -r at port a; do
      if (( a )); then report "mosquitto: the listener on port $port lets clients in without an account"; mq_todo+=("line:$at")
      else mq_left=1; end_warn "mosquitto: the listener on port $port lets clients in without an account and has no password_file with accounts - add accounts for it first (mosquitto_passwd)"; fi
    done < <(MQ_NONE=$mq_none awk 'function some(l) { if ($1 != "password_file") return 1; sub(/^[ \t]*password_file[ \t]+/, "", l); gsub(/^"|"?[ \t]*$/, "", l); return !index("\n" ENVIRON["MQ_NONE"] "\n", "\n" l "\n") }
                   /^[ \t]*#/ { next } $1 == "listener" { n++; P[n] = $2 } BEGIN { P[0] = "1883" } $1 == "allow_anonymous" { if ($2 == "true") A[n + 0] = FILENAME ":" FNR; else delete A[n + 0] }
                   $1 ~ /^(password_file|auth_plugin|plugin)$/ && some($0) { H[n + 0] = 1 } END { for (i = 0; i <= n; i++) if (i in A) print A[i], P[i], (i in H) + 0 }' "${mq_files[@]}")
  elif [[ $(mq_get allow_anonymous) != false ]]; then
    if (( auth )); then report "mosquitto lets clients in without an account (allow_anonymous $(mq_get allow_anonymous))"; mq_todo+=("set:allow_anonymous:false")
    else mq_left=1; report "mosquitto allow_anonymous is not false, but no password_file with accounts or auth plugin is set - add accounts first (mosquitto_passwd)"; fi
  fi
  [[ $(mq_get connection_messages) == false ]] && { report "mosquitto does not log client connections"; mq_todo+=("set:connection_messages:true"); }
  # With per_listener_settings that key belongs to each listener: mosquitto does not start with it outside of them.
  mq_zero_stream() { # FILE: "allow_zero_length_clientid false" in every listener
    awk -v k=allow_zero_length_clientid '/^[ \t]*#/ { if (NR != FNR) print; next } NR == FNR { if ($1 == "listener") n++; if ($1 == k) H[n + 0] = 1; next }
      $1 == "listener" { m++; print; if (!(m in H)) print k " false"; next } $1 == k { print k " false"; next } { print }' "$1" "$1"
  }
  if [[ $(mq_get per_listener_settings) == true ]] && grep -Eqs '^[[:space:]]*listener[[:space:]]' "${mq_files[@]}"; then
    for f in "${mq_files[@]}"; do [[ $(mq_zero_stream "$f") == "$(<"$f")" ]] || { report "mosquitto accepts clients with no client ID ($f)"; mq_todo+=("zero:$f"); }; done
  elif [[ $(mq_get allow_zero_length_clientid) != false ]]; then report "mosquitto accepts clients with no client ID"; mq_todo+=("set:allow_zero_length_clientid:false"); fi
  for f in "${mq_files[@]}"; do
    while IFS=$'\t' read -r a b nm ad; do
      mqtt_outside "$ad" || continue
      report "$f: bridge \"$nm\" copies messages to $ad (outside the private networks)"; mq_todo+=("bridge:$f:$a:$b")
    done < <(mqtt_bridges "$f")
    (( 8#$(stat -c %a "$f") & 8#022 )) && { report "$f is writable by group/others"; mq_todo+=("perm:$f"); }
  done
  pwf=$(cat "${mq_files[@]}" | awk '$0 !~ /^[ \t]*#/ && $1 == "password_file" { print $2 }' | tail -1)
  [[ -n $pwf && -f $pwf ]] && (( 8#$(stat -c %a "$pwf") & 8#007 )) && { report "$pwf (mosquitto accounts) is readable by others"; mq_todo+=("pwperm:$pwf"); }
  mq_apply() {
    local bak x k v f a b t hit; bak=$(mktemp -d) || return 1
    # /etc/mosquitto is removed to put it back: only with a copy that can be read
    tar -C / -cf "$bak/mq.tar" etc/mosquitto 2>/dev/null && tar -tf "$bak/mq.tar" >/dev/null 2>&1 ||
      { echo "could not make a readable copy of /etc/mosquitto; nothing changed"; rm -rf "$bak"; return 1; }
    for x in $(printf '%s\n' "$@" | grep '^bridge:' | sort -t: -k3,3nr); do
      IFS=: read -r _ f a b <<<"$x"; backup_file "$f"; t=$(mktemp)
      # Only the bridge's own options: accounts and other settings of the broker may follow it.
      awk -v a="$a" -v b="$b" 'NR >= a && NR <= b && $1 ~ /^(connection|address(es)?|topic|bridge_.*|remote_.*|local_.*|try_private|cleansession|clientid|username|password|notifications(_local_only)?|notification_topic|start_type|restart_timeout|idle_timeout|keepalive_interval|round_robin|threshold)$/ { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    done
    for x in "$@"; do [[ $x == line:* ]] || continue; f=${x#line:}; k=${f##*:}; f=${f%:*}; backup_file "$f"; sed -E -i "${k}s/^([[:space:]]*allow_anonymous)[[:space:]].*/\1 false/" "$f"; done
    for x in "$@"; do
      case $x in
        set:*) IFS=: read -r _ k v <<<"$x"; hit=0
               for f in "${mq_files[@]}"; do grep -Eq "^[[:space:]]*${k}[[:space:]]" "$f" || continue
                 backup_file "$f"; t=$(mktemp); mqtt_set_stream "$f" "$k" "$v" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }; hit=1; done
               (( hit )) || { backup_file "$MQ"; nl_end "$MQ"; printf '%s %s\n' "$k" "$v" >>"$MQ"; } ;;
        zero:*) edit_file_with "${x#zero:}" mq_zero_stream "${x#zero:}" ;;
        perm:*) chmod go-w "${x#perm:}" ;;
        pwperm:*) chmod o-rwx "${x#pwperm:}"; chgrp mosquitto "${x#pwperm:}" 2>/dev/null; chmod g+r "${x#pwperm:}" ;;
      esac
    done
    svc_on mosquitto || { rm -rf "$bak"; return 0; }
    systemctl restart mosquitto; sleep 2
    if ! systemctl is-active --quiet mosquitto; then
      echo "mosquitto did not start with the changes; restoring /etc/mosquitto"; rm -rf /etc/mosquitto; tar -C / -xf "$bak/mq.tar"; systemctl restart mosquitto; rm -rf "$bak"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#mq_todo[@]} == 0 )); then (( mq_left )) || ok "mosquitto: accounts required, connections logged, client IDs required, no outside bridge"
  elif [[ ${MOSQUITTO_HARDEN:-yes} != [Nn][Oo] ]]; then fix "mosquitto: ${mq_todo[*]} (restart, rollback on failure)" mq_apply "${mq_todo[@]}"; fi
fi

section "Redis"
# REDIS_HARDEN: listen on this machine alone, protected mode on, a password of REDIS_PW_MIN or more characters
# (REDIS_PASSWORD, or a generated one written to the generated-passwords file for the README's program), no DEBUG
# or MODULE commands, run as the redis account (a User= drop-in is reported), config 640 root:redis. Redis takes every
# included file as part of its settings, the later line winning: an included file from no package, not kept by the README,
# whose lines win goes (its include commented out); each value is set on the line Redis reads last (redis_plan). When an
# aclfile or user lines decide the logins, no requirepass is added; the weak ACL users are named in red, or switched off when
# REDIS_ACL_USERS lists the README's users and leaves them out. systemctl restart redis-server and a PING (PONG, or a refused
# login: it runs); when it stops, the changes go in one at a time and only the one it stops with is undone
# (redis_apply_each). Then the running Redis is asked what it runs with (CONFIG GET; else every file it reads).
RC=/etc/redis/redis.conf
if [[ -f $RC ]] && systemctl cat redis-server.service >/dev/null 2>&1; then
  REDIS_CWD=$(systemctl show -p WorkingDirectory --value redis-server 2>/dev/null); REDIS_CWD=${REDIS_CWD:-/}
  redis_plan "$RC"; rtodo=("${RTODO[@]}"); racl=$RACL
  ru=$(systemctl show -p User --value redis-server 2>/dev/null)
  [[ -n $ru && $ru != redis ]] && report "redis-server runs as $ru (a systemd drop-in sets User=) - put it back to redis"
  (( 8#$(stat -c %a "$RC") & 8#027 )) && { report "$RC is open to others (mode $(stat -c %a "$RC"))"; rtodo+=($'perm\t640\tconfig mode'); }
  redis_change() {
    local k v; IFS=$'\t' read -r k v _ <<<"$1"
    case $k in
      user) : ;;
      perm) chown root:redis "$RC" 2>/dev/null; chmod 640 "$RC" ;;
      requirepass) RPW=${RPW:-${REDIS_PASSWORD:-$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | cut -c1-24)}}; redis_set_eff "$RC" requirepass "$RPW" ;;
      *) redis_change_conf "$RC" "$1" ;;
    esac
  }
  redis_save() { redis_files_save "$RC" "$1"; }
  redis_restore() { redis_files_restore "$1"; }
  redis_restart() { systemctl restart redis-server; sleep 2; }
  redis_ok() { redis_answers "$(redis_eff_get "$RC" port)" "$(redis_eff_get "$RC" requirepass)"; }
  redis_apply() {
    local rc=0 l; RPW=""; backup_file "$RC"
    if svc_on redis-server; then redis_apply_each "$@" || rc=1; RLIVE=1; else for l in "$@"; do redis_change "$l"; done; fi
    [[ -n $RPW && " $REDIS_UNDONE" != *" requirepass "* ]] && ( umask 077; mkdir -p "$CP_STATE_DIR/cp-state"; printf "%s redis(requirepass):%s\n" "$(date +%F_%T)" "$RPW" >>"$CP_STATE_DIR/cp-state/generated-passwords.txt" )
    return $rc
  }
  REDIS_UNDONE=""; RLIVE=0
  if (( ${#rtodo[@]} == 0 )); then ok "redis: local only, protected, $( (( racl )) && echo "ACL users decide the logins" || echo "password set"), no debug/module commands, runs as redis (every file it reads)"
  elif [[ ${REDIS_HARDEN:-yes} != [Nn][Oo] ]]; then
    fix "redis: $(printf '%s\n' "${rtodo[@]}" | cut -f1 | tr '\n' ' ')(restart, PING check, a change it stops with is undone)" redis_apply "${rtodo[@]}"
    [[ -n $REDIS_UNDONE ]] && report_red "redis stops with: ${REDIS_UNDONE}- only that is undone, the other changes stay (details in $CP_LOG)"
    (( RLIVE )) && redis_live_report "$RC"   # what the restarted Redis runs with, on the screen
  fi
fi

section "squid proxy"
# A required proxy must not let every client through ("http_access allow all") or hand requests to a program no
# package installed (url_rewrite_program and friends see every URL). Those lines are commented out; "allow all"
# becomes "allow localnet" when an acl localnet exists. squid -k parse checks it, then a reload; rolled back on
# failure. Option SQUID_HARDEN.
if [[ -f /etc/squid/squid.conf ]]; then
  # an include line that reads a file or folder from no package the README does not name (lib/common.sh)
  [[ ${SQUID_HARDEN:-yes} == [Nn][Oo] ]] || include_lines squid "squid|squid3|squid proxy" /etc/squid/squid.conf squid "$(command -v squid >/dev/null && echo "squid -k parse -f /etc/squid/squid.conf")" "$SQUID_WEAK_RE"
  mapfile -t SQF < <({ squid_files /etc/squid/squid.conf; ls /etc/squid/conf.d/*.conf 2>/dev/null; } | awk '!s[$0]++')
  squid_apply() { # file line...
    local f=$1 t net="" alw="" read; t=$(mktemp) || return 1; backup_file "$f"; cp -p "$f" "$t.bak"
    mapfile -t read < <(squid_files /etc/squid/squid.conf)   # what squid reads: a file nobody includes changes nothing
    grep -Eqs '^[[:space:]]*acl[[:space:]]+localnet[[:space:]]' "${read[@]}" && net=yes
    grep -Eqs '^[[:space:]]*http_access[[:space:]]+allow[[:space:]]+localnet([[:space:]]|$)' "${read[@]}" && alw=yes
    squid_fix_stream "$f" "${*:2}" "$net" "$alw" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    if command -v squid >/dev/null && ! squid -k parse -f /etc/squid/squid.conf >/dev/null 2>&1; then
      echo "squid -k parse failed; restoring $f"; cat "$t.bak" >"$f"; rm -f "$t.bak"; return 1
    fi
    rm -f "$t.bak"; svc_on squid && { systemctl reload squid 2>/dev/null || systemctl restart squid 2>/dev/null; }; return 0
  }
  if grep -Eqs '^[[:space:]]*acl[[:space:]]+localnet[[:space:]]+src[[:space:]].*(0\.0\.0\.0/0|::/0|[[:space:]]all\b)' "${SQF[@]}"; then
    end_warn "squid: the acl localnet holds every address - put the README's network there"; fi
  sq_do=${SQUID_HARDEN:-yes}
  if [[ ${sq_do,,} != no ]] && command -v squid >/dev/null && ! squid -k parse -f /etc/squid/squid.conf >/dev/null 2>&1; then
    sq_do=no; end_warn "squid refuses its settings as they are (squid -k parse says why) - not edited; put that right and run again"; fi
  # The two kinds of line are changed one after the other: when squid refuses one edit, the other still counts.
  for f in "${SQF[@]}"; do
    [[ -f $f ]] || continue
    ln_list=()
    while IFS=$'\t' read -r n prog; do
      prog_real "$prog" "$(sed -n "${n}p" "$f")"; prog=$PROG
      [[ -e $prog ]] && is_pkg_file "$prog" && continue
      ln_list+=("$n"); report "$f hands requests to $prog (from no package)"
    done < <(squid_helper_programs "$f")
    (( ${#ln_list[@]} )) && [[ $sq_do != [Nn][Oo] ]] &&
      fix "$f: comment out ${#ln_list[@]} line(s) (helper programs from no package), squid -k parse, reload" squid_apply "$f" "${ln_list[@]}"
    ln_list=()
    while IFS= read -r l; do ln_list+=("${l%%:*}"); report "$f lets every client through: ${l#*:}"; done < <(squid_open_lines "$f" "${SQF[@]}")
    (( ${#ln_list[@]} )) && [[ $sq_do != [Nn][Oo] ]] || continue
    grep -Eqs '^[[:space:]]*acl[[:space:]]+localnet[[:space:]]' "${SQF[@]}" ||
      end_warn "squid: there is no acl localnet, so only this machine may use the proxy now - add \"acl localnet src NETWORK\" with the README's network and \"http_access allow localnet\""
    fix "$f: comment out ${#ln_list[@]} line(s) that let every client through (allow localnet instead when that acl exists), squid -k parse, reload" squid_apply "$f" "${ln_list[@]}"
  done
  # Settings that give the proxy or its clients away, or let a client past the port check: the version on error pages,
  # each client's address passed on to web sites, a host name that names the program and its release, logs under /tmp,
  # request bodies of any size, an outside name server, an ICP/HTCP port no cache_peer uses, and an "allow CONNECT"
  # line before "deny CONNECT !SSL_ports" (squid_settings_plan in lib/common.sh). All in one edit: squid -k parse,
  # then a reload; everything is put back when squid refuses it or stops. Options SQUID_HARDEN, SQUID_BODY_MAX.
  if [[ ${sq_do,,} != no ]]; then
    SQM=/etc/squid/squid.conf
    mapfile -t SQR < <(squid_files "$SQM")
    sqplan=$(mktemp); squid_settings_plan "$SQM" >"$sqplan"
    squid_settings_apply() {
      local was f t
      was=$(systemctl is-active squid 2>/dev/null)
      t=$(mktemp -d) || return 1
      for f in "${SQR[@]}"; do backup_file "$f"; cp -p "$f" "$t/$(printf %s "$f" | tr / _)"; done
      sq_back() { for f in "${SQR[@]}"; do cat "$t/$(printf %s "$f" | tr / _)" >"$f"; done; }
      squid_settings_write "$SQM" "$sqplan" || { echo "an edit of the squid settings failed; all put back"; sq_back; rm -rf "$t"; return 1; }
      install -d -o proxy -g proxy -m 750 /var/log/squid 2>/dev/null || mkdir -p /var/log/squid
      if command -v squid >/dev/null && ! squid -k parse -f "$SQM" >/dev/null 2>&1; then
        echo "squid -k parse refused the new settings; all put back"; sq_back; rm -rf "$t"; return 1; fi
      if [[ $was == active ]]; then
        systemctl reload squid 2>/dev/null || systemctl restart squid 2>/dev/null; sleep 2
        if ! systemctl is-active --quiet squid; then
          echo "squid did not stay up with the new settings; all put back"; sq_back; systemctl restart squid 2>/dev/null; rm -rf "$t"; return 1; fi
      fi
      rm -rf "$t"; return 0
    }
    while IFS=$'\t' read -r kind a b c; do [[ $kind == note ]] && info "$a:$b $c"; done <"$sqplan"
    if grep -qv '^note' "$sqplan"; then
      while IFS=$'\t' read -r kind a b c; do case $kind in
        set) report "squid: $c - $a becomes $b" ;;
        log) report "$a:$b writes under /tmp: $c - moved to /var/log/squid" ;;
        off) report "$a:$b commented out: $c" ;;
        repl) report "$a:$b becomes ${c%%$'\t'*}: ${c#*$'\t'}" ;;
        note) : ;; esac; done <"$sqplan"
      fix "squid: $(grep -cv '^note' "$sqplan") change(s) (see above), squid -k parse, reload" squid_settings_apply
    else ok "squid: version hidden, client addresses not passed on, no logs under /tmp, bodies limited, system resolver, no open ICP, CONNECT after the port check"; fi
    rm -f "$sqplan"
    # Who may change what squid does, and see what it keeps: its settings writable by root only, the cache not open to others.
    for f in "${SQR[@]}"; do
      [[ -f $f ]] && (( 8#$(stat -c %a "$f") & 8#022 )) && fix "chmod go-w $f (was $(stat -c %a "$f"): others could change the proxy)" chmod go-w "$f"
    done
    for d in $(awk '{ sub(/#.*/, "") } $1 == "cache_dir" { print $3 }' "${SQR[@]}" 2>/dev/null) /var/spool/squid; do
      [[ -d $d && ! -L $d ]] || continue; is_protected_path "$d" && continue
      (( 8#$(stat -c %a "$d") & 8#027 )) && fix "chmod g-w,o-rwx $d (was $(stat -c %a "$d"): the cache was open to others)" chmod g-w,o-rwx "$d"
    done
  fi
fi

section "PostgreSQL server"
# README: "the database is used only by the program on this machine": listen on localhost, SCRAM-SHA-256 passwords,
# every connection logged, and no network client let in without a password (pg_hba "trust" on host lines becomes
# scram-sha-256; local peer lines stay). postgresql.conf is edited where the setting is; the cluster is restarted and
# the files are put back if it does not come up. Options PG_HARDEN (default yes), PG_NETWORK ("yes" keeps
# listen_addresses for a README whose clients are on other machines).
if command -v pg_lsclusters >/dev/null && is_protected_service postgresql; then
  if [[ ${PG_HARDEN:-yes} == [Nn][Oo] ]]; then report "PostgreSQL settings not reviewed (PG_HARDEN=no)"
  else
    while read -r ver clu port _ own data _; do
      conf=/etc/postgresql/$ver/$clu/postgresql.conf; hba=/etc/postgresql/$ver/$clu/pg_hba.conf
      [[ -f $conf ]] || continue
      id "$own" >/dev/null 2>&1 || own=postgres
      mapfile -t pgf < <(pg_conf_files "$ver" "$clu" "$data"); mapfile -t todo < <(pg_conf_todo "${pgf[@]}")
      # pg_hba.conf decides who may sign in: no more than 640 (it is planted world-writable), and the server has to be able
      # to read it: a copy that root made gets the server's group first.
      pg_hba_mode() { [[ $(stat -c %U "$1") == "$2" ]] || chgrp "$(id -gn "$2")" "$1" || return 1; chmod 640 "$1"; }
      if [[ -f $hba ]] && { (( 8#$(stat -c %a "$hba") & 8#037 )) || [[ $(stat -c %U "$hba") != "$own" && $(stat -c %G "$hba") != "$(id -gn "$own")" ]]; }; then
        fix "chmod 640 $hba (was $(stat -c '%a %U:%G' "$hba")), readable by $own" pg_hba_mode "$hba" "$own"
      fi
      # archive_command / restore_command hand every write-ahead log to a program: one no package installed is a
      # copy of the whole database leaving the machine. Commented out (in every file the server reads).
      pg_reload=0
      for f in "${pgf[@]}"; do
        while IFS= read -r line; do
          prog=$(pg_cmd_program "$line")
          [[ -n $prog ]] || continue
          prog_real "$prog" "$line"; prog=$PROG
          [[ -e $prog ]] && is_pkg_file "$prog" && continue
          fix "$f: comment out '$line' (runs $prog, which no package installed)" pg_comment_cmd "$f" "$prog" && pg_reload=1
        done < <(grep -E "^[[:space:]]*(archive|restore)_command[[:space:]]*[=[:space:]]" "$f")
      done
      (( pg_reload )) && is_apply && pg_ctlcluster "$ver" "$clu" reload 2>/dev/null
      # "trust" becomes scram-sha-256. A role whose password is stored as md5 cannot sign in that way; "md5" lets both kinds in.
      # A role without any password (a program on this machine) would be shut out: then the lines for this machine stay.
      meth=scram-sha-256; loop=""; nopw=""
      if [[ -n $(pg_hba_trust_lines "$hba") ]]; then
        if lg=$(pg_logins "$port" "$own"); then
          nopw=$(sed -n 's/^none //p' <<<"$lg" | grep -vxF "$own" | paste -sd' ')
          grep -q '^md5 ' <<<"$lg" && { meth=md5; end_warn "PostgreSQL $ver/$clu: the passwords of $(sed -n 's/^md5 //p' <<<"$lg" | paste -sd' ') are stored as md5, so pg_hba.conf gets md5 (it takes both kinds) - set those passwords again, then change it to scram-sha-256"; }
          [[ -n $nopw ]] && { loop=yes; end_warn "PostgreSQL $ver/$clu: no password is set for $nopw: they keep signing in from this machine without one (trust lines for 127.0.0.1/::1 in $hba stay), but not from others - give them passwords, then change those lines to scram-sha-256"; }
        else meth=md5; end_warn "PostgreSQL $ver/$clu does not answer, so nobody can see how its passwords are stored: trust becomes md5, which takes every kind"; fi
      fi
      trust=$(pg_hba_trust_lines "$hba" "$loop")
      if (( ${#todo[@]} )) || [[ -n $trust ]]; then
        [[ -n $trust ]] && report "$hba lets network clients in without a password: $(tr '\n' ';' <<<"$trust")"
        fix "PostgreSQL $ver/$clu: ${todo[*]}${trust:+ pg_hba trust->$meth on host lines}, then restart [README]" pg_apply "$ver" "$clu" "$meth" "$loop" "$(printf '%s\n' "${pgf[@]}")" "${todo[@]}"
      else ok "PostgreSQL $ver/$clu: $(listen_port_allowed "$port" && echo "listens where the config lets it in" || echo "localhost only"), SCRAM passwords, connections logged, no trust for network clients"; fi
    done < <(pg_lsclusters -h 2>/dev/null)
  fi
fi

section "LibreOffice macro security and links (every user)"
# MacroSecurityLevel 0 (Low) runs any macro in a document. 2 (High) runs only signed macros from trusted sources.
nlo=0
for x in /home/*/.config/libreoffice/*/user/registrymodifications.xcu /root/.config/libreoffice/*/user/registrymodifications.xcu; do
  [[ -f $x ]] || continue
  grep -qE 'Security/Scripting"><prop oor:name="MacroSecurityLevel"[^>]*><value>[01]</value>' "$x" || continue
  nlo=$((nlo+1))
  if [[ ${LIBREOFFICE_FIX:-yes} == no ]]; then report "$x: LibreOffice macro security is Low/Medium"
  else fix "$x: LibreOffice MacroSecurityLevel 2 (High; was Low/Medium)" safe_sed "$x" true 's#(Security/Scripting"><prop oor:name="MacroSecurityLevel"[^>]*><value>)[01](</value>)#\12\2#'; fi
done
(( nlo )) || ok "no user has LibreOffice macro security below High"
# HyperlinksWithCtrlClick false: one click on a link in a document opens it (stock: only with Ctrl held down).
nlk=0
for x in /home/*/.config/libreoffice/*/user/registrymodifications.xcu /root/.config/libreoffice/*/user/registrymodifications.xcu; do
  [[ -f $x ]] || continue
  grep -qE 'Security/Scripting"><prop oor:name="HyperlinksWithCtrlClick"[^>]*><value>false</value>' "$x" || continue
  nlk=$((nlk+1))
  if [[ ${LIBREOFFICE_FIX:-yes} == no ]]; then report "$x: LibreOffice opens links in documents without Ctrl"
  else fix "$x: LibreOffice HyperlinksWithCtrlClick true (links open only with Ctrl held down)" safe_sed "$x" true 's#(Security/Scripting"><prop oor:name="HyperlinksWithCtrlClick"[^>]*><value>)false(</value>)#\1true\2#'; fi
done
(( nlk )) || ok "no user has LibreOffice links that open without Ctrl"
section "Thunderbird remote content (every user)"
# mailnews.message_display.disable_remote_image false loads the pictures and other remote content of every message, so the
# sender learns when and where it was read (Thunderbird's default is true). The profile's user.js and prefs.js are set back, as
# the LibreOffice settings above; Thunderbird writes prefs.js again when it closes, so a running one is named. THUNDERBIRD_FIX.
ntb=0; tb_re='(user_pref\([[:space:]]*"mailnews\.message_display\.disable_remote_image"[[:space:]]*,[[:space:]]*)false([[:space:]]*\))'
for x in /home/*/.thunderbird/*/user.js /home/*/.thunderbird/*/prefs.js /root/.thunderbird/*/user.js /root/.thunderbird/*/prefs.js \
         /home/*/snap/thunderbird/common/.thunderbird/*/user.js /home/*/snap/thunderbird/common/.thunderbird/*/prefs.js; do
  [[ -f $x ]] && grep -Ev '^[[:space:]]*//' "$x" | grep -Eq "$tb_re" || continue
  ntb=$((ntb+1)); o=$(stat -c %U "$x")
  if [[ ${THUNDERBIRD_FIX:-yes} == [Nn][Oo] ]]; then report "$x: Thunderbird loads remote content in messages (THUNDERBIRD_FIX=no)"; continue; fi
  pgrep -u "$o" -x thunderbird >/dev/null 2>&1 || pgrep -u "$o" -f '/thunderbird(-bin)?( |$)' >/dev/null 2>&1 && end_warn "Thunderbird runs for $o: close it, or it writes the old value into $x again"
  fix "$x: Thunderbird blocks remote content in messages (mailnews.message_display.disable_remote_image true)" safe_sed "$x" true "s#^([[:space:]]*)${tb_re}#\\1\\2true\\3#"
done
(( ntb )) || ok "no Thunderbird profile loads remote content in messages"
for F in /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/my.cnf; do
  [[ -f $F ]] || continue
  is_protected_service mysql || continue
  # the config opens the database's port: bind-address 127.0.0.1 is no advice then (listen_stays)
  listen_port_allowed "$(v=$(val "$F" port); echo "${v:-3306}")" || show mysql "$F" bind-address "127.0.0.1"
  show mysql "$F" local-infile "0"
done
[[ -d /etc/mysql ]] && command -v my_print_defaults >/dev/null && is_protected_service mysql && [[ -n $(my_sgt) ]] &&
  report "mysql: skip-grant-tables = $(my_sgt)   usual hardening: must NOT be present"
# A database that runs though the README does not ask for it gets the same account check (root@'%' and the same class let the
# database administrator log in from any host).
if (( ! MY_ACCOUNTS_DONE )) && [[ ${MYSQL_HARDEN:-yes} != [Nn][Oo] ]] && { command -v mariadb || command -v mysql; } >/dev/null &&
   { is_protected_service mysql || systemctl is-active --quiet mysql 2>/dev/null || systemctl is-active --quiet mariadb 2>/dev/null; } && [[ -z $(my_sgt) ]]; then my_accounts; fi
section "PHP and PHP-FPM (PHP_HARDEN)"
# php.ini (every SAPI) and the PHP-FPM pools: see php_harden_run in lib/common.sh. allow_url_fopen is only shown: many
# applications fetch from web addresses with it.
php_reload() {
  local u; for u in $(systemctl list-units --type=service --state=active --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}'); do
    systemctl reload "$u" 2>/dev/null || systemctl restart "$u" 2>/dev/null; done
  systemctl is-active --quiet apache2 2>/dev/null && { apache2ctl configtest >/dev/null 2>&1 && systemctl reload apache2; }
  return 0
}
# When Apache hands PHP to PHP-FPM (proxy_fcgi), cgi.fix_pathinfo has to stay: 0 breaks every address like /index.php/page.
PHP_PATHINFO_KEEP=""
[[ -d /etc/apache2 ]] && grep -RhsE '^[^#]*proxy:(unix|fcgi):|^[^#]*ProxyPass(Match)?[[:space:]].*(fcgi|unix):' /etc/apache2/{apache2.conf,conf-enabled,sites-enabled,mods-enabled} | grep -q . &&
  { PHP_PATHINFO_KEEP=1; info "Apache hands PHP to PHP-FPM: cgi.fix_pathinfo is left as it is (0 would break addresses like /index.php/page)"; }
# conf.d/*.ini is read after php.ini and wins, so a weak line there is put right as well; nothing is added to those files
# (they are links into mods-available, each real file is done once).
php_dropin_stream() { # FILE -> its active lines as php_ini_stream would have them, nothing added and no comment turned on
  php_ini_stream "$1" | awk 'NR == FNR { o[FNR] = $0; n = FNR; next } FNR <= n { print (o[FNR] ~ /^[ \t]*;/ ? o[FNR] : $0) }' "$1" -
}
php_dropins() { # file...
  local f; undo_save "$@" || return 1
  for f; do edit_file_with "$f" php_dropin_stream "$f" || { undo_back "$@"; return 1; }; done
  php_fpm_test || { undo_back "$@"; echo "php-fpm -t refused the new settings - files restored"; return 1; }
  undo_drop; php_reload
}
pd=(); while IFS= read -r f; do cmp -s <(php_dropin_stream "$f") "$f" || pd+=("$f"); done < <(for f in /etc/php/*/{apache2,fpm,cli,cgi}/conf.d/*.ini; do [[ -s $f ]] && readlink -f "$f"; done | sort -u)
if (( ${#pd[@]} )); then
  for f in "${pd[@]}"; do info "$f (read after php.ini): $(diff "$f" <(php_dropin_stream "$f") | sed -n 's/^< //p' | paste -sd';')"; done
  if [[ ${PHP_HARDEN:-yes} == [Nn][Oo] ]]; then report "PHP settings left (PHP_HARDEN=no): ${pd[*]}"
  else fix "PHP: weak settings in ${pd[*]}, which win over php.ini" php_dropins "${pd[@]}"; fi
fi
php_harden_run php_reload /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cli/php.ini /etc/php/*/cgi/php.ini -- /etc/php/*/fpm/pool.d/*.conf
# php-fpm.conf reads more pools with include= (a glob). A line that reads pool files from no package in a suspicious place (a
# hidden folder, one anybody may write: web_inc_odd_place) is commented out, php-fpm -t checked and PHP-FPM reloaded (put back
# when it does not come up again); one in another place outside the package's folder is only named. PHP_HARDEN.
php_fpm_odd_includes() { # FILE -> "line<TAB>target<TAB>why" for each such line; why is empty when only reported, "protected:" for a protected path
  local f=$1 base=${1%/*} n t g x hit
  while IFS=$'\t' read -r n t; do
    [[ $t == /* ]] || t=$base/$t
    case $t in "$base"/*|/usr/share/*|/usr/lib/*) continue ;; esac
    x="" hit=0; for g in $t; do [[ -f $g ]] || continue; hit=1; is_pkg_file "$(readlink -f "$g")" || { x=1; break; }; done
    (( hit )) && [[ -z $x ]] && continue
    is_protected_path "${t%%[*?]*}" && { printf '%s\t%s\tprotected:\n' "$n" "$t"; continue; }
    printf '%s\t%s\t%s\n' "$n" "$t" "$(web_inc_odd_place "$t")"
  done < <(awk '!/^[ \t]*;/ && /^[ \t]*include[ \t]*=/ { l = $0; sub(/^[^=]*=[ \t]*/, "", l); sub(/[ \t]+;.*$/, "", l); gsub(/["\047]/, "", l); print NR "\t" l }' "$f")
}
php_fpm_inc_off() { # FILE LINE...
  local f=$1 n u bad; shift
  undo_save "$f" || return 1; backup_file "$f"
  for n; do sed -i "${n}s|^|; disabled by cp scripts: |" "$f"; done
  php_fpm_test || { undo_back "$f"; echo "php-fpm -t refused the file without the line(s) - put back"; return 1; }
  php_reload; sleep 1; bad=""
  for u in $(systemctl list-units --type=service --all --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}'); do
    systemctl is-enabled --quiet "$u" 2>/dev/null && ! systemctl is-active --quiet "$u" 2>/dev/null && bad+="$u "; done
  if [[ -n $bad ]]; then undo_back "$f"; php_reload; echo "${bad% } did not come up again - $f put back"; return 1; fi
  undo_drop
}
for F in /etc/php/*/fpm/php-fpm.conf; do
  [[ -f $F ]] || continue
  pkg_cache_load; sus=()
  while IFS=$'\t' read -r n t why; do
    if [[ $why == protected: ]]; then report "php-fpm: $F line $n reads pools from $t (a protected path: left)"
    elif [[ -n $why ]]; then sus+=("$n"); report "php-fpm: $F line $n reads pools from $t (from no package; $why)"
    else report "php-fpm: $F line $n reads pools from $t (from no package; left: read it, and comment it out if the site does not need it)"; fi
  done < <(php_fpm_odd_includes "$F")
  (( ${#sus[@]} )) || continue
  if [[ ${PHP_HARDEN:-yes} == [Nn][Oo] ]]; then report "php-fpm: those include lines stay (PHP_HARDEN=no)"
  elif ! is_apply; then would "php-fpm: comment out ${#sus[@]} include line(s) of $F that read pools from a suspicious place, test, reload"
  else fix "php-fpm: comment out ${#sus[@]} include line(s) of $F that read pools from a suspicious place" php_fpm_inc_off "$F" "${sus[@]}"; fi
done
for F in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini; do [[ -f $F ]] && show php "$F" allow_url_fopen "Off"; done
for F in /etc/postgresql/*/main/pg_hba.conf; do
  [[ -f $F ]] && grep -nE '^[^#]*\btrust\b' "$F" | while IFS= read -r l; do info "postgresql trusts without a password: $F:$l"; done
done
info "nothing listed above is installed? Then there was nothing to check."

# Other server programs: one file each in lib/apps (docs/apps-hardeners.md). Last, so a mistake in there costs nothing above.
. "$CP_ROOT/lib/apps.sh"
apps_run
# README_SETTINGS: what the README says word for word, after everything else that touches these programs (docs/readme-settings.md).
readme_settings_run
cp_done
