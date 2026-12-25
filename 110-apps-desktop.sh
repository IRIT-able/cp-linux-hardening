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

section "Display manager"
# autologin_other USER: auto-login for an account that is not the README's own (CURRENT_USER) - a planted way into a
# desktop session without a password. The image's own auto-login for CURRENT_USER is deliberate and left alone.
autologin_other() { [[ -n $1 && -n ${CURRENT_USER:-} && $1 != "$CURRENT_USER" && ${AUTOLOGIN_OTHERS_FIX,,} != no ]]; }
dm=$(basename "$(cat /etc/X11/default-display-manager 2>/dev/null)" 2>/dev/null)
info "display manager: ${dm:-unknown} (the README may say it must stay as it is)"
for G in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf; do   # Ubuntu uses custom.conf, Debian daemon.conf
  [[ -f $G ]] || continue
  if grep -Eiq '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*true' "$G"; then
    al=$(val "$G" AutomaticLogin)
    if autologin_other "$al"; then
      fix "$G: auto-login for '$al' switched off (only the README's own account, $CURRENT_USER, logs in on its own; AUTOLOGIN_OTHERS_FIX)" safe_sed "$G" true 's/^[[:space:]]*AutomaticLoginEnable[[:space:]]*=.*/AutomaticLoginEnable=false/I'
    else report "GDM auto-login is on for '$al' in $G. CyberPatriot images log you in automatically on purpose - do not change this unless the README says so"; fi
  else ok "GDM auto-login is off in $G"; fi
done
# Text consoles: a getty unit or drop-in whose ExecStart passes --autologin USER (or -a USER) to agetty logs USER in
# with no password on that console. Root, or any account but the README's own, loses the option (the console still
# starts as before); systemd reads the change at the next daemon-reload, no running console is restarted.
getty_al_files() {
  local f
  for f in /etc/systemd/system/*getty*.service /etc/systemd/system/*getty*.service.d/*.conf /run/systemd/system/*getty*.service.d/*.conf; do
    [[ -f $f ]] && grep -Eq '^[[:space:]]*ExecStart[[:space:]]*=.*[[:space:]](--autologin|-a)([[:space:]]+|=)[^[:space:]]+' "$f" && echo "$f"
  done
}
getty_al_user() { grep -Eo '[[:space:]](--autologin|-a)([[:space:]]+|=)[^[:space:]]+' "$1" | head -1 | sed -E 's/^[[:space:]]*(--autologin|-a)([[:space:]]+|=)//'; }
getty_al_fix() { # file
  safe_sed "$1" true '/^[[:space:]]*ExecStart[[:space:]]*=/s/[[:space:]](--autologin|-a)([[:space:]]+|=)[^[:space:]]+//g' && systemctl daemon-reload 2>/dev/null; return 0
}
while IFS= read -r f; do
  [[ -n $f ]] || continue
  al=$(getty_al_user "$f")
  if [[ $al == root ]] || autologin_other "$al"; then
    fix "$f: console auto-login for '$al' removed (agetty --autologin; only the README's own account may log in on its own; AUTOLOGIN_OTHERS_FIX)" getty_al_fix "$f"
  else report "console auto-login for '$al' in $f (the README's own account: left alone unless the README says otherwise)"; fi
done < <(getty_al_files)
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
  LFILES=(/etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf)
  guest_off=0
  for f in "${LFILES[@]}"; do
    [[ -f $f ]] || continue
    grep -Eiq '^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*false' "$f" && guest_off=1
    grep -Eiq '^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*true' "$f" && report "$f switches the guest session ON - edit that line to allow-guest=false"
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
    for kv in allow-guest=false greeter-allow-guest=false greeter-hide-users=true greeter-show-remote-login=false xserver-allow-tcp=false; do
      k=${kv%%=*}; want=${kv#*=}; bad=()
      for f in "${LFILES[@]}"; do
        [[ -f $f && $f != "$LDC" ]] || continue
        v=$(val "$f" "$k"); [[ -n $v && ${v,,} != "$want" ]] && bad+=("$f")
      done
      cur=$(val "$LDC" "$k")
      if [[ ${cur,,} == "$want" && ${#bad[@]} -eq 0 ]]; then ok "LightDM $k=$want"; continue; fi
      lset() { local f; for f in "$@"; do if grep -Eq "^[[:space:]]*#?[[:space:]]*$k[[:space:]]*=" "$f"; then backup_file "$f"; sed -E -i "s|^[[:space:]]*#?[[:space:]]*$k[[:space:]]*=.*|$k=$want|" "$f"; else backup_file "$f"; awk -v l="$k=$want" '{print} /^\[Seat:\*\]/ && !d {print l; d=1}' "$f" >"$f.cp" && put_back "$f.cp" "$f" || { rm -f "$f.cp"; return 1; }; grep -q "^$k=" "$f" || { nl_end "$f"; printf '[Seat:*]\n%s\n' "$k=$want" >>"$f"; }; fi; done; }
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
         /org/gnome/desktop/privacy/usb-protection /org/gnome/desktop/privacy/usb-protection-level)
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
  else fix "screen lock on for every user: lock-enabled=true, lock-delay 0, idle 5 min, lock on suspend, locked in a system dconf db (dconf update)" screen_lock; fi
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

section "Removable media never runs programs on its own (GNOME and Cinnamon)"
# autorun-never=true: inserting a USB stick or disc opens nothing and runs nothing (scored on a practice Mint image).
# Locked in the system dconf database like the screen lock. Option MEDIA_AUTORUN_FIX.
# automount-open=false: the file manager does not open an inserted drive's window by itself either (the drive still
# mounts; CIS 1.8.x for GNOME).
MA_KEYS=(/org/gnome/desktop/media-handling/autorun-never /org/gnome/desktop/media-handling/automount-open
         /org/cinnamon/desktop/media-handling/autorun-never /org/cinnamon/desktop/media-handling/automount-open)
# MEDIA_AUTOMOUNT="no" (the README says USB drives must not be mounted by themselves): automount=false as well.
MA_EXTRA=""; ma=${MEDIA_AUTOMOUNT:-}
if [[ ${ma,,} == no ]]; then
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
for f in /etc/firefox/policies/policies.json /usr/lib/firefox/distribution/policies.json; do
  [[ -f $f ]] && { report "Firefox policy file exists: $f - read it for odd settings (proxies, disabled updates, homepages)"; sed 's/^/      /' "$f" | head -40 | tee -a "$CP_LOG"; }
  # A policies.json that no package installed (Debian's firefox-esr ships none in /etc/firefox) was planted: moved
  # to the backup folder so Firefox's own secure defaults apply. Option PERSIST_FIX.
  if [[ -f $f && ${PERSIST_FIX,,} != no ]] && ! is_pkg_file "$f" && ! is_protected_path "$f"; then
    if ! is_apply; then would "remove $f (Firefox policy file from no package)"
    else backup_file "$f"; fix "remove $f (Firefox policy file from no package; copy in the backup folder)" rm -f -- "$f"; fi
  fi
done
# Then a system policy with pop-ups blocked and telemetry off (the FreeBSD toolkit's FIREFOX_POLICY): Firefox and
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
  # AutofillCreditCardEnabled false: Firefox neither offers to save card numbers nor fills them in (PCI DSS: card data is
  # not kept where any program running as the user can read it). FIREFOX_CARD_AUTOFILL="yes" leaves it on.
  [[ ${FIREFOX_CARD_AUTOFILL:-no} == [Yy][Ee][Ss] ]] || WANT_POL=${WANT_POL%\}}', "AutofillCreditCardEnabled": false}'
  # InstallAddonsPermission Default false: no web site may offer to install an add-on (add-ons come only from an
  # administrator's policy). FIREFOX_SITE_ADDONS="yes" when the README lets users install add-ons from sites.
  [[ ${FIREFOX_SITE_ADDONS:-no} == [Yy][Ee][Ss] ]] || WANT_POL=${WANT_POL%\}}', "InstallAddonsPermission": {"Default": false}}'
  ff_policy() {
    mkdir -p "$(dirname "$P")"
    if [[ -f $P ]]; then
      backup_file "$P"
      python3 -I - "$P" "$WANT_POL" <<'PY'
import json, sys
f, want = sys.argv[1], json.loads(sys.argv[2])
d = json.load(open(f))
p = d.setdefault("policies", {})
for k, v in want.items():
    if isinstance(v, dict):
        if not isinstance(p.get(k), dict):
            p[k] = {}
        p[k].update(v)
    else:
        p[k] = v
json.dump(d, open(f, "w"), indent=2)
PY
    else printf '{\n  "policies": %s\n}\n' "$WANT_POL" >"$P" && chmod 644 "$P"; fi
  }
  if [[ -f $P ]] && grep -Eq '"PopupBlocking"[^}]*"Default"[[:space:]]*:[[:space:]]*true' "$P" && grep -q '"DisableTelemetry"[[:space:]]*:[[:space:]]*true' "$P" &&
     grep -Eq '"OfferToSaveLogins"[[:space:]]*:[[:space:]]*false' "$P" &&
     { [[ ${FIREFOX_PASSWORD_MANAGER,,} == yes ]] || grep -q '"PasswordManagerEnabled"[[:space:]]*:[[:space:]]*false' "$P"; } &&
     { [[ ${FIREFOX_BLOCK_ABOUT_CONFIG:-no} != [Yy][Ee][Ss] ]] || grep -Eq '"BlockAboutConfig"[[:space:]]*:[[:space:]]*true' "$P"; } &&
     { [[ ${FIREFOX_HTTPS_ONLY:-yes} == [Nn][Oo] ]] || grep -Eq '"HttpsOnlyMode"[[:space:]]*:[[:space:]]*"(enabled|force_enabled)"' "$P"; } &&
     grep -Eq '"DisablePasswordReveal"[[:space:]]*:[[:space:]]*true' "$P" &&
     { [[ ${FIREFOX_CARD_AUTOFILL:-no} == [Yy][Ee][Ss] ]] || grep -Eq '"AutofillCreditCardEnabled"[[:space:]]*:[[:space:]]*false' "$P"; } &&
     { [[ ${FIREFOX_SITE_ADDONS:-no} == [Yy][Ee][Ss] ]] || python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("policies",{}).get("InstallAddonsPermission",{}).get("Default") is False else 1)' "$P" 2>/dev/null; } &&
     grep -Eq '"EnableTrackingProtection"[^}]*"Value"[[:space:]]*:[[:space:]]*true' "$P"; then
    ok "$P blocks pop-ups and telemetry"
  elif [[ ${FIREFOX_POLICY,,} == no ]]; then report "no hardened Firefox policy in $P (FIREFOX_POLICY=no)"
  else fix "Firefox policy $P: pop-ups blocked, telemetry and studies off$( [[ ${FIREFOX_PASSWORD_MANAGER,,} == yes ]] || echo ", password saving off") ($( [[ -f $P ]] && echo merged || echo new file))" ff_policy; fi
fi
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
if [[ -f /etc/vsftpd.conf ]] && reviewed vsftpd vsftpd; then
  F=/etc/vsftpd.conf
  vs_get() { awk -F= -v k="$1" '$1==k {v=$2} END{print toupper(v)}' "$F"; }
  vs_apply() { # key=value ... ; restart, and put the old file back if vsftpd does not come up
    local kv
    backup_file "$F"
    for kv in "$@"; do kv_eq_set "$F" "${kv%%=*}" "${kv#*=}"; done
    systemctl restart vsftpd; sleep 1
    if ! systemctl is-active --quiet vsftpd; then
      echo "vsftpd did not start with the new settings; restoring $F"
      cp -a "$CP_BACKUP$F" "$F"; systemctl restart vsftpd
      return 1
    fi
  }
  if [[ ${FTP_MODE,,} == anonymous-only ]]; then
    # README: "allow users to log in only as anonymous". Upload/mkdir off is standard vsftpd hardening.
    # None of this is in an answer key: UNTESTED for score.
    todo=()
    [[ $(vs_get anonymous_enable) == YES ]] || todo+=("anonymous_enable=YES")
    [[ $(vs_get local_enable) == NO ]] || todo+=("local_enable=NO")
    [[ $(vs_get anon_upload_enable) == YES ]] && todo+=("anon_upload_enable=NO")
    [[ $(vs_get anon_mkdir_write_enable) == YES ]] && todo+=("anon_mkdir_write_enable=NO")
    # Anonymous users see anon_root. The Mint image had it set to "/", exposing the whole disk.
    cur_root=$(awk -F= '$1=="anon_root" {v=$2} END{print v}' "$F")
    # On the CP19 Mint image only anon_root=/var/ftp scored (/srv/ftp did not), and /var/ftp did not exist.
    # So FTP_ANON_ROOT is made a link to FTP_ROOT, where the README says the files are, and anon_root points at it.
    want_root=${FTP_ANON_ROOT:-$FTP_ROOT}
    if [[ -n $want_root && -d $FTP_ROOT && $cur_root != "$want_root" ]]; then
      if [[ ! -e $want_root ]]; then
        fix "link $want_root -> $FTP_ROOT so the anonymous root the scorer expects exists" ln -s "$FTP_ROOT" "$want_root"
      fi
      { [[ -e $want_root ]] || ! is_apply; } && todo+=("anon_root=$want_root")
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
    [[ $(vs_get local_umask) == 000 || $(vs_get local_umask) == 0000 ]] && todo+=("local_umask=022")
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
    for k in local_umask anon_umask; do
      u=$(vs_get $k); [[ $u =~ ^0?[0-7]{3}$ ]] || continue
      case ${u: -1} in 2|3|6|7) ;; *) todo+=("$k=022") ;; esac
    done
    if (( ${#todo[@]} )); then fix "vsftpd hardening: ${todo[*]} in $F, then restart vsftpd [vsftpd.conf(5), CIS]" vs_apply "${todo[@]}"
    else ok "vsftpd: anonymous read-only, transfers logged, login failures limited, no ls -R, no FXP/bounce, uploads not world-writable"; fi
  fi
  # Per-account settings (user_config_dir): a local_root of / or a system folder hands that account the whole disk.
  # VSFTPD_USER_ROOTS ("user=/folder") gives the README's folder; anything else is reported.
  ucd=$(awk -F= '$1=="user_config_dir" {v=$2} END{print v}' "$F")
  if [[ -n $ucd && -d $ucd ]]; then
    for uf in "$ucd"/*; do
      [[ -f $uf ]] || continue
      un=$(basename "$uf"); lr=$(awk -F= '$1=="local_root" {v=$2} END{print v}' "$uf")
      want_lr=""; for e in "${VSFTPD_USER_ROOTS[@]}"; do [[ ${e%%=*} == "$un" ]] && want_lr=${e#*=}; done
      if [[ -n $want_lr && $lr != "$want_lr" ]]; then
        fix "vsftpd: $uf local_root=$want_lr (was ${lr:-unset}) [VSFTPD_USER_ROOTS]" kv_eq_set "$uf" local_root "$want_lr"
      elif [[ -z $want_lr && $lr =~ ^/(etc|root|boot|usr|var|bin|sbin|lib|home)?/?$ ]]; then
        end_warn "vsftpd: $uf gives $un local_root=$lr (the whole disk or a system folder) - set the README's folder in VSFTPD_USER_ROOTS (\"$un=/folder\")"
      fi
      m=$(stat -c %a "$uf"); (( 8#$m & 8#022 )) && fix "chmod go-w $uf (was $m)" chmod go-w "$uf"
    done
  fi
  report "vsftpd, decide by hand: write_enable=$(vs_get write_enable) (NO if nobody uploads), ssl_enable=$(vs_get ssl_enable), xferlog_enable=$(vs_get xferlog_enable), anon_umask=$(vs_get anon_umask) and local_umask=$(vs_get local_umask) (077 or 022 is usual; 000 makes uploads world-writable)"
  ar=$(awk -F= '$1=="anon_root" {v=$2} END{print v}' "$F"); ar=${ar:-/srv/ftp}
  [[ -d $ar ]] && info "FTP root $ar: $(stat -c '%A %U:%G' "$ar") - anonymous login fails if the ftp user can write to this directory itself"
fi
# Apache information leaks. Each directive is set wherever it is active (apache2.conf, conf-enabled, sites-enabled,
# vhosts can override the global value), or in conf-available/security.conf when it is set nowhere. The change is
# kept only if "apache2ctl configtest" passes and the site still answers afterwards; otherwise every file goes back.
if [[ -d /etc/apache2 ]] && command -v apache2ctl >/dev/null && is_protected_service apache2; then
  declare -A AP_WANT=([ServerTokens]=Prod [ServerSignature]=Off [TraceEnable]=Off)
  ap_files() { # directive -> real paths of enabled files that set it
    grep -rlEis "^[[:space:]]*$1[[:space:]]" /etc/apache2/apache2.conf /etc/apache2/conf-enabled /etc/apache2/sites-enabled 2>/dev/null |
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
    local k f fs touched=() before after sec
    sec=$(readlink -f /etc/apache2/conf-available/security.conf)
    before=$(ap_http)
    for k in "$@"; do
      mapfile -t fs < <(ap_files "$k")
      (( ${#fs[@]} )) || { fs=("$sec"); [[ -f $sec ]] || { mkdir -p "$(dirname "$sec")"; : >"$sec"; }; }
      for f in "${fs[@]}"; do
        backup_file "$f"; touched+=("$f")
        if grep -Eiq "^[[:space:]]*$k[[:space:]]" "$f"; then
          sed -E -i "s|^([[:space:]]*)$k[[:space:]].*|\\1$k ${AP_WANT[$k]}|I" "$f"
        else nl_end "$f"; printf '%s %s\n' "$k" "${AP_WANT[$k]}" >>"$f"; fi
      done
    done
    [[ -e /etc/apache2/conf-enabled/security.conf ]] || a2enconf -q security
    if apache2ctl configtest 2>&1 && systemctl reload apache2 && sleep 1 && systemctl is-active --quiet apache2; then
      after=$(ap_http)
      # A site that answered before must still answer the same way (a 5xx or no answer means the change broke it).
      if [[ $before != 000 && ${before:0:1} != 5 ]] && [[ $after == 000 || ${after:0:1} == 5 ]]; then
        echo "the site answered $before before and $after after; restoring"
      else echo "site check: HTTP $before before, $after after"; return 0; fi
    else echo "apache2 configtest or reload failed; restoring"; fi
    for f in "${touched[@]}"; do [[ -e "$CP_BACKUP$f" ]] && cp -a "$CP_BACKUP$f" "$f"; done
    systemctl reload apache2; return 1
  }
  if (( ${#ap_todo[@]} )) && [[ ${APACHE_HARDEN,,} != no ]]; then
    fix "apache2: set ${ap_todo[*]} to ${AP_WANT[ServerTokens]}/${AP_WANT[ServerSignature]}/${AP_WANT[TraceEnable]}, configtest, reload, check the site (rolled back on failure)" ap_apply "${ap_todo[@]}"
  elif (( ${#ap_todo[@]} )); then report "apache2: ${ap_todo[*]} not hardened (APACHE_HARDEN=no)"; fi
fi
# Directory listing: "Indexes" on an active Options line (apache2.conf, enabled sites and confs). Removed with the
# same configtest + site check + rollback as above. A State-round style check; option APACHE_HARDEN.
if [[ -d /etc/apache2 ]] && command -v apache2ctl >/dev/null && is_protected_service apache2; then
  mapfile -t idx < <(grep -rlE '^[[:space:]]*Options[^#]*([[:space:]]|\+)Indexes\b' /etc/apache2/apache2.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled 2>/dev/null | while IFS= read -r f; do readlink -f "$f"; done | sort -u)
  ap_noindex() {
    local f before after
    before=$(ap_http)
    for f in "$@"; do
      backup_file "$f"
      # "Options Indexes FollowSymLinks" -> "Options FollowSymLinks"; "+Indexes" -> "-Indexes"; a bare "Options" -> "Options None"
      sed -E -i '/^[[:space:]]*Options[[:space:]]/ { s/[[:space:]]\+Indexes\b/ -Indexes/g; s/([[:space:]])Indexes\b[[:space:]]*/\1/g; s/^([[:space:]]*Options)[[:space:]]*$/\1 None/ }' "$f"
    done
    if apache2ctl configtest 2>&1 && systemctl reload apache2 && sleep 1 && systemctl is-active --quiet apache2; then
      after=$(ap_http)
      if ! { [[ $before != 000 && ${before:0:1} != 5 ]] && [[ $after == 000 || ${after:0:1} == 5 ]]; }; then echo "site check: HTTP $before before, $after after"; return 0; fi
      echo "the site answered $before before and $after after; restoring"
    else echo "apache2 configtest or reload failed; restoring"; fi
    for f in "$@"; do [[ -e "$CP_BACKUP$f" ]] && cp -a "$CP_BACKUP$f" "$f"; done
    systemctl reload apache2; return 1
  }
  if (( ${#idx[@]} )) && [[ ${APACHE_HARDEN,,} != no ]]; then
    for f in "${idx[@]}"; do grep -nE '^[[:space:]]*Options[^#]*Indexes' "$f" | sed "s|^|      $f:|" | tee -a "$CP_LOG"; done
    fix "apache2: turn off directory listing (Indexes) in ${idx[*]}, configtest, reload, check the site" ap_noindex "${idx[@]}"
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
  mn=$(postconf -h mynetworks 2>/dev/null)
  info "postfix mynetworks = $mn"
  [[ -n $(postconf -n 2>/dev/null | grep '^mynetworks_style') ]] && info "postfix: $(postconf -n | grep '^mynetworks_style')"
  if pf_open "$mn"; then
    want=${POSTFIX_MYNETWORKS:-"127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"}
    pf_apply() {
      local mc=/etc/postfix/main.cf old
      old=$(postconf -h mynetworks)
      backup_file "$mc"
      postconf -e "mynetworks = $1" || return 1
      if postfix check && { systemctl reload postfix || systemctl restart postfix; } && sleep 1 && pf_smtp_ok; then return 0; fi
      echo "postfix check / reload / SMTP test failed; restoring mynetworks = $old"
      cp -a "$CP_BACKUP$mc" "$mc"; systemctl restart postfix; return 1
    }
    pf_smtp_ok() { # postfix answers on port 25 with a 220 banner (only checked if it answered before)
      (( PF_SMTP_BEFORE )) || return 0
      timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220
    }
    PF_SMTP_BEFORE=0
    timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220 && PF_SMTP_BEFORE=1
    fix "postfix: mynetworks trusts the whole Internet ($mn) - set it to \"$want\" (POSTFIX_MYNETWORKS), postfix check, reload, SMTP test" pf_apply "$want"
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
      local mc=/etc/postfix/main.cf kv k; backup_file "$mc"; cp -a "$mc" "$mc.cp-tmp"
      PF_SMTP_BEFORE=0; timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220 && PF_SMTP_BEFORE=1
      for kv in "${pf_todo[@]}"; do postconf -e "$kv" || return 1; done
      for k in "${pf_bcc[@]}"; do postconf -X "$k" || return 1; done
      if postfix check && { systemctl reload postfix || systemctl restart postfix; } && sleep 1 && pf_smtp_ok; then rm -f "$mc.cp-tmp"; return 0; fi
      echo "postfix check / reload / SMTP test failed; restoring main.cf"; mv -f "$mc.cp-tmp" "$mc"; systemctl restart postfix; return 1
    }
    pf_smtp_ok() { (( PF_SMTP_BEFORE )) || return 0; timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -c 3 <&3' 2>/dev/null | grep -q 220; }
    fix "postfix: ${pf_todo[*]}${pf_bcc:+; remove ${pf_bcc[*]}} (postfix check, reload, SMTP test)" pf_harden
  else ok "postfix requires HELO, refuses VRFY and keeps no hidden copies"; fi
  # /etc/aliases: an alias that pipes mail to a program from no package runs it for every message (as nobody/the
  # alias owner). Commented out, then newaliases. Option HOOK_FIX.
  if [[ -f /etc/aliases ]]; then
    while IFS= read -r l; do
      p=$(grep -oE '"?\|[[:space:]]*"?/[^ ",]+' <<<"$l" | head -1 | sed -E 's/^"?\|[[:space:]]*"?//')
      [[ -n $p ]] || continue
      [[ -e $p ]] && is_pkg_file "$p" && continue
      report "/etc/aliases pipes mail to $p (from no package): $l"
      [[ ${HOOK_FIX,,} == no ]] && continue
      al_fix() { backup_file /etc/aliases; local t; t=$(mktemp); awk -v l="$1" '$0 == l { print "# disabled by cp scripts: " $0; next } { print }' /etc/aliases >"$t" && put_back "$t" /etc/aliases || { rm -f "$t"; false; }; newaliases; }
      fix "/etc/aliases: comment out the alias that pipes mail to $p, newaliases" al_fix "$l"
    done < <(grep -E '^[^#]*:[^#]*\|' /etc/aliases)
  fi
fi
# lighttpd (LIGHTTPD_HARDEN): lighttpd_harden in lib/common.sh has the rules (shared with FreeBSD).
if command -v lighttpd >/dev/null && [[ -f /etc/lighttpd/lighttpd.conf ]]; then
  section "lighttpd (LIGHTTPD_HARDEN)"
  lighttpd_harden /etc/lighttpd /etc/lighttpd/lighttpd.conf "systemctl restart lighttpd" "systemctl is-active --quiet lighttpd"
fi
# OpenSMTPD (SMTPD_HARDEN): smtpd_harden in lib/common.sh has the rules (shared with FreeBSD).
if command -v smtpd >/dev/null && [[ -f /etc/smtpd.conf ]] && dpkg -s opensmtpd >/dev/null 2>&1; then
  section "OpenSMTPD (SMTPD_HARDEN)"
  smtpd_harden /etc/smtpd.conf "systemctl restart opensmtpd" "systemctl is-active --quiet opensmtpd"
fi
# Dovecot (DOVECOT_HARDEN): dovecot_harden in lib/common.sh has the rules (shared with FreeBSD).
if command -v doveconf >/dev/null && [[ -d /etc/dovecot ]]; then
  dovecot_harden /etc/dovecot "systemctl restart dovecot" "systemctl is-active --quiet dovecot"
fi
if [[ -f /etc/nginx/nginx.conf ]] && reviewed nginx nginx; then
  show nginx /etc/nginx/nginx.conf server_tokens "off;"
  # NGINX_HARDEN: server_tokens off (version hidden) and autoindex off (no directory listings) in every config file
  # nginx loads; checked with nginx -t, every file restored when the test fails, then reloaded. Both were scored.
  NGX_FILES=(); while IFS= read -r -d '' f; do NGX_FILES+=("$f"); done < <(
    find /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled /etc/nginx/sites-available -xdev \( -type f -o -type l \) -print0 2>/dev/null)
  ngx_harden() {
    local f bak; bak=$(mktemp -d) || return 1
    for f in "${NGX_FILES[@]}"; do [[ -f $f ]] && { backup_file "$f"; cp -p --parents "$(readlink -f "$f")" "$bak"; }; done
    for f in "${NGX_FILES[@]}"; do [[ -f $f ]] && sed -E -i 's/^([[:space:]]*)autoindex[[:space:]]+on[[:space:]]*;/\1autoindex off;/' "$(readlink -f "$f")"; done
    local m=/etc/nginx/nginx.conf
    if grep -Eq '^[[:space:]]*server_tokens[[:space:]]' $m; then sed -E -i 's/^([[:space:]]*)server_tokens[[:space:]]+[a-z]+[[:space:]]*;/\1server_tokens off;/' $m
    elif grep -Eq '^[[:space:]]*#[[:space:]]*server_tokens[[:space:]]+off;' $m; then sed -E -i '0,/^([[:space:]]*)#[[:space:]]*server_tokens[[:space:]]+off;/s//\1server_tokens off;/' $m
    else sed -E -i '0,/^[[:space:]]*http[[:space:]]*\{/s//&\n\tserver_tokens off;/' $m; fi
    if nginx -t >/dev/null 2>&1; then rm -rf "$bak"; systemctl reload nginx 2>/dev/null || true; return 0; fi
    # file by file: copying the whole backup folder onto / would give / the mode of that folder (700), and nobody but
    # root could log in or serve a page any more
    for f in "${NGX_FILES[@]}"; do f=$(readlink -f "$f"); [[ -f $bak$f ]] && cp -p "$bak$f" "$f"; done
    echo "nginx -t failed after the edit - files restored"; rm -rf "$bak"; return 1
  }
  need=0
  grep -Eq '^[[:space:]]*server_tokens[[:space:]]+off[[:space:]]*;' /etc/nginx/nginx.conf || need=1
  for f in "${NGX_FILES[@]}"; do grep -Eq '^[[:space:]]*autoindex[[:space:]]+on' "$f" 2>/dev/null && need=1; done
  if (( !need )); then ok "nginx: server_tokens off, no autoindex on"
  elif [[ ${NGINX_HARDEN,,} == no ]]; then report "nginx: server_tokens is not off or autoindex is on (NGINX_HARDEN=no)"
  elif ! command -v nginx >/dev/null; then report "nginx config exists but the nginx binary is missing - not edited"
  else fix "nginx: server_tokens off; autoindex off (nginx -t checked, reloaded)" ngx_harden; fi
fi
# Web servers run their workers as an account without rights (www-data): as root, one hole in a site is the whole machine.
# Option WEB_USER_FIX; nginx -t / apache2ctl configtest checks the edit, and it is undone when the server does not start.
# web_codes: "port:status" of / on every web port that listens; it has to be the same after the edit.
web_codes() {
  local p; for p in $(ss -Hltn 2>/dev/null | awk '{sub(/.*:/, "", $4); print $4}' | grep -xE '80|8000|8008|8080|8081|8888' | sort -un); do
    printf '%s:%s ' "$p" "$( { exec 3<>"/dev/tcp/127.0.0.1/$p" && printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3 && timeout 5 head -n 1 <&3; } 2>/dev/null | awk '{print $2}')"
  done; }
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
    grep -qiE '^[[:space:]]*(server role[[:space:]]*=.*domain controller|domain logons[[:space:]]*=[[:space:]]*(yes|true|1)[[:space:]]*$)' "$1"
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
        if (s == "global" && k == "server min protocol" && v ~ /^(NT1|LANMAN1|LANMAN2|CORE|COREPLUS)$/) { print ind "server min protocol = SMB2"; next }
        gsub(/[ \t]+/, " ", k)
        if (k ~ /^(root )?(pre|post)?exec$|^(username map|add user|add group|add machine|delete user|check password|logon|rename user) script$|^magic script$/) {
          p = v; if (match(p, /\/[^ \t;"\047%]+/) && index(bad, " " substr(p, RSTART, RLENGTH) " ")) { print "# disabled by cp scripts (program from no package): " $0; next } }
        # "magic script" runs any file a client uploads under that name, as that user: never wanted on a file share.
        if (k == "magic script" && v != "") { print "# disabled by cp scripts (runs files uploaded to the share): " $0; next }
        # The guest account is whom anonymous users become; root (or uid 0) makes every guest root.
        if (s == "global" && k == "guest account" && (low(v) == "root" || v == "0")) { print ind "guest account = nobody"; next }
        if (k == "wide links" && low(v) ~ /^(yes|true|1)$/) { print ind "wide links = no"; next }
        if (k == "allow insecure wide links" && low(v) ~ /^(yes|true|1)$/) { print ind "allow insecure wide links = no"; next }
        if (s == "global" && k == "null passwords") { seen_np = 1; if (low(v) ~ /^(yes|true|1)$/) { print ind "null passwords = no"; next } }
        if (s == "global" && (k == "smb encrypt" || k == "server smb encrypt")) { seen_en = 1; if (encrypt != "" && low(v) != low(encrypt)) { print ind k " = " encrypt; next } }
        if (s == "global" && k == "usershare max shares") { seen_us = 1; if (low(ushares) == "no" && v + 0 != 0) { print ind "usershare max shares = 0"; next } }
        if (s != "global" && k == "admin users" && low(keepadm) != "yes") { print "# disabled by cp scripts (admin users act as root on the share): " $0; next }
        if (s != "global" && k == "valid users" && (s in vu)) { seen_vu = 1; if (v != vu[s]) { print ind "valid users = " vu[s]; next } }
        if (s == "global" && k == "lanman auth" && low(v) ~ /^(yes|true|1)$/) { print ind "lanman auth = no"; next }
        if (s == "global" && k == "ntlm auth" && low(v) ~ /^(yes|true|1|ntlmv1-permitted)$/) { print ind "ntlm auth = ntlmv2-only"; next }
        if (s == "global" && k == "restrict anonymous") { seen_ra = 1; if (keep == "  " && !dc && v + 0 < 2) { print ind "restrict anonymous = 2"; next } }
        if (s == "global" && (k == "hosts allow" || k == "allow hosts")) { seen_ha = 1; if (hallow != "" && v != hallow) { print ind "hosts allow = " hallow; next } }
        if (s == "global" && k == "server signing") { seen_sg = 1; if (signing != "" && low(v) != low(signing)) { print ind "server signing = " signing; next } }
        # Unknown user names mapped to the guest account (Debian ships "bad user"): never, unless a README guest
        # share needs it (anonymous access to a drop box goes through that mapping).
        if (s == "global" && k == "map to guest" && low(v) != "never" && keep == "  ") { print ind "map to guest = never"; next }
        # Shares users make themselves (net usershare) open to guests: off unless the README keeps a guest share.
        if (s == "global" && k == "usershare allow guests" && low(v) ~ /^(yes|true|1)$/ && keep == "  ") { print ind "usershare allow guests = no"; next }
        if (s != "global" && s != "homes" && s != "printers" && s != "print$" && index(keep, " " sec " ") == 0 && (k == "guest ok" || k == "public") && low(v) ~ /^(yes|true|1)$/) { print ind k " = no"; next }
        if ((k == "create mask" || k == "create mode") && v ~ /^0?[0-7][0-7][2367]$/) { print ind k " = 0664"; next }
        if ((k == "directory mask" || k == "directory mode") && v ~ /^0?[0-7][0-7][2367]$/) { print ind k " = 0775"; next }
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
  ch=$(diff <(smb_fix_stream "$F") "$F" | grep -c '^<')
  if (( ch == 0 )); then ok "samba: no SMB1, guest-access or world-writable mask to fix (guest shares kept: ${SAMBA_GUEST_SHARES[*]:-none})"
  else
    diff <(smb_fix_stream "$F") "$F" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    if [[ ${SAMBA_FIX,,} == no ]]; then report "samba: $ch line(s) would change (SAMBA_FIX=no)"
    else fix "samba: $ch line(s): SMB1 off, guest access off except ${SAMBA_GUEST_SHARES[*]:-none}, masks without others-write; testparm-checked" smb_fix; fi
  fi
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
  rsync_fix() {
    local t; t=$(mktemp) || return 1
    rsyncd_stream "$RSYNCD" >"$t" || { rm -f "$t"; return 1; }
    backup_file "$RSYNCD"; put_back "$t" "$RSYNCD"
    if systemctl is-active --quiet rsync 2>/dev/null; then
      systemctl restart rsync 2>/dev/null; sleep 1
      if ! systemctl is-active --quiet rsync; then echo "rsync did not come back; restoring $RSYNCD"; cp -a "$CP_BACKUP$RSYNCD" "$RSYNCD"; systemctl restart rsync; return 1; fi
    fi
  }
  ch=$(diff <(rsyncd_stream "$RSYNCD") "$RSYNCD" | grep -c '^<')
  if (( ch == 0 )); then ok "rsyncd: no system-folder module, no foreign exec, no root module, chroot/strict/logging on"
  else
    diff <(rsyncd_stream "$RSYNCD") "$RSYNCD" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    rs_dropped=$(diff <(rsyncd_stream "$RSYNCD") "$RSYNCD" | sed -n 's/^< # disabled by cp scripts (module offers a system folder): *\[\(.*\)\][[:space:]]*$/\1/p')
    fix "rsyncd: $ch line(s) in $RSYNCD (system-folder modules off, foreign exec off, no root module, chroot/strict modes/transfer logging, hosts allow ${RSYNC_HOSTS_ALLOW:-unchanged})" rsync_fix
    while IFS= read -r mod; do
      [[ -n $mod ]] && end_warn "rsyncd: module [$mod] offers a system folder, so it is commented out - if the README needs it, add it to RSYNC_MODULES_KEEP and run again"
    done <<<"$rs_dropped"
  fi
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
    tf_set TFTP_OPTIONS "$1" && tf_set TFTP_USERNAME "$2" || return 1
    if systemctl is-active --quiet tftpd-hpa 2>/dev/null; then
      systemctl restart tftpd-hpa 2>/dev/null; sleep 1
      if ! systemctl is-active --quiet tftpd-hpa; then echo "tftpd-hpa did not come back; restoring $TF"; cp -a "$CP_BACKUP$TF" "$TF"; systemctl restart tftpd-hpa; return 1; fi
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
SNF=(); for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do [[ -f $f ]] && SNF+=("$f"); done
if (( ${#SNF[@]} == 0 )); then info "no snmpd.conf - skipped"
else
  sn_todo=()
  for f in "${SNF[@]}"; do
    is_protected_path "$f" && continue
    [[ ${SNMP_WRITE,,} != yes ]] && grep -Eq '^[[:space:]]*rw(community6?|user)[[:space:]]' "$f" &&
      { sn_todo+=("rw:$f"); report "$f gives write access: $(grep -E '^[[:space:]]*rw(community6?|user)[[:space:]]' "$f" | awk '{print $1, $3, $4}' | paste -sd';')"; }
    nl=()
    while IFS=$'\t' read -r n prog; do
      is_pkg_file "$prog" && continue
      is_protected_path "$prog" && continue
      nl+=("$n"); report "$f line $n makes snmpd run $prog (from no package)"
    done < <(snmp_prog_lines "$f")
    (( ${#nl[@]} )) && sn_todo+=("prog:$f:${nl[*]}")
    m=$(stat -c %a "$f"); (( 8#$m & 8#077 )) && sn_todo+=("mode:$f")
  done
  snmp_apply() {
    local t k f rest
    for t in "${sn_todo[@]}"; do
      k=${t%%:*}; rest=${t#*:}; f=${rest%%:*}
      backup_file "$f"
      case $k in
        rw) edit_file_with "$f" snmp_rw_to_ro_stream "$f" || return 1 ;;
        prog) # shellcheck disable=SC2086
              edit_file_with "$f" lines_comment_stream "$f" ${rest#*:} || return 1 ;;
        mode) chmod 600 "$f" || return 1 ;;
      esac
    done
    systemctl restart snmpd 2>/dev/null; sleep 1
    if ! systemctl is-active --quiet snmpd; then
      for t in "${sn_todo[@]}"; do rest=${t#*:}; f=${rest%%:*}; [[ -f $CP_BACKUP$f ]] && cp -a "$CP_BACKUP$f" "$f"; done
      systemctl restart snmpd 2>/dev/null; echo "snmpd did not come back; the old files were put back"; return 1
    fi
  }
  if (( ${#sn_todo[@]} == 0 )); then ok "snmpd: no write access, no programs from no package, files not open to others"
  elif [[ ${SNMP_HARDEN,,} == no ]]; then report "snmpd hardening not applied (SNMP_HARDEN=no)"
  else fix "snmpd: write access read-only, programs from no package off, files mode 600 (restart; rolled back if snmpd does not come back)" snmp_apply; fi
fi

section "Application settings files the README names (APP_CONF_FILES)"
# READMEs ask that a web app not run in debug mode, send its cookies over HTTPS only, keep its admin pages local, and
# keep its settings (secret key) from other users.
# Each file listed: debug off, secure/HttpOnly cookies, admin allow-lists back to 127.0.0.1, mode no wider than 640.
# listen/bind/port lines are left alone. Restart the app afterwards if the README says it re-reads its settings.
for f in "${APP_CONF_FILES[@]}"; do
  [[ -f $f ]] || { report "APP_CONF_FILES entry $f does not exist"; continue; }
  d=$(diff <(cat "$f") <(app_conf_fix_stream "$f") | grep '^>' | sed 's/^> //' | tr '\n' ';')
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")
  if [[ -z $d ]] && (( (8#$m & 8#027) == 0 )); then ok "$f: no debug, secure cookies, admin local, mode $m"; continue; fi
  fix "$f: ${d:+set $d }mode ${m} -> no access for others [README]" app_conf_apply "$f"
done
(( ${#APP_CONF_FILES[@]} )) || info "APP_CONF_FILES is empty (list the settings files the README names for an app)"

section "MariaDB / MySQL server"
# README: "the database is used only by the application on this machine" - listen on localhost only, no LOAD DATA LOCAL
# from clients, no anonymous accounts, root only from this machine. The option files are edited where the setting is
# (a scorer reads that file); a setting that is nowhere goes into a cp file read last. my_print_defaults shows the
# value the server will use. The server is restarted and the files are put back if it does not come up.
# Options MYSQL_HARDEN (default yes) and MYSQL_NETWORK ("yes" when the README says other hosts use the database).
my_sql() { local c; c=$(command -v mariadb || command -v mysql) || return 1; "$c" --protocol=socket -uroot -N -B -e "$1" 2>/dev/null; }
if command -v my_print_defaults >/dev/null && [[ -d /etc/mysql ]] && is_protected_service mysql; then
  if [[ ${MYSQL_HARDEN:-yes} == [Nn][Oo] ]]; then report "MariaDB/MySQL settings not reviewed (MYSQL_HARDEN=no)"
  else
    todo=()
    ba=$(my_eff bind-address); sn=$(my_eff skip-networking)
    if [[ ${MYSQL_NETWORK:-no} != [Yy][Ee][Ss] && $sn != ON && $sn != 1 ]]; then
      case $ba in 127.0.0.1|localhost|::1) ;; *) todo+=("bind-address=127.0.0.1") ;; esac
    fi
    li=$(my_eff local-infile)
    case ${li^^} in 0|OFF) ;; *) todo+=("local-infile=0") ;; esac
    if (( ${#todo[@]} )); then fix "MariaDB/MySQL: ${todo[*]} (was bind-address=${ba:-default all addresses}, local-infile=${li:-default}), then restart [README]" my_apply "${todo[@]}"
    else ok "MariaDB/MySQL listens on localhost only and refuses LOAD DATA LOCAL"; fi
    # Accounts: anonymous ones and root from other hosts. Read through the root socket login (Debian's default).
    if accts=$(my_sql "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))"); then
      if [[ -z $accts ]]; then ok "no anonymous database accounts and no remote root"
      else
        while read -r a; do
          [[ -n $a ]] && fix "drop database account $a (anonymous or remote root) [README]" my_sql "DROP USER $a"
        done <<<"$accts"
        is_apply && my_sql "FLUSH PRIVILEGES" >/dev/null
      fi
    else report "could not read the database accounts as root through the socket: check anonymous and remote root accounts by hand"; fi
  fi
fi

section "BIND DNS server"
# When bind9/named is installed: it runs as the bind account (OPTIONS -u bind in /etc/default/named), its key files
# are not readable by others (640, group bind), zone transfers are not offered to everyone, and a master zone from no
# package whose records point names at public addresses is commented out (a local server answering for an outside
# name sends its clients elsewhere). BIND_ZONES_KEEP lists zones the README says this server serves. named-checkconf
# checks every edit, then a restart; /etc/bind and /etc/default/named are restored if named does not come back.
# Option BIND_HARDEN.
BIND_UNIT=""; for u in named bind9; do systemctl cat "$u.service" >/dev/null 2>&1 && { BIND_UNIT=$u; break; }; done
if [[ -d /etc/bind && -n $BIND_UNIT ]]; then
  bind_todo=()
  DEFN=/etc/default/named; [[ -f $DEFN ]] || DEFN=/etc/default/bind9
  if [[ -f $DEFN ]] && id bind >/dev/null 2>&1; then
    ol=$(grep -E '^[[:space:]]*OPTIONS[[:space:]]*=' "$DEFN" | tail -1)
    if [[ -n $ol && ! $ol =~ -u[[:space:]]+bind([[:space:]\"]|$) ]]; then report "$DEFN: named does not run as bind: $ol"; bind_todo+=("opts")
    else ok "named runs as the bind account ($DEFN)"; fi
  fi
  for k in /etc/bind/*.key /etc/bind/rndc.conf; do
    [[ -f $k ]] || continue
    m=$(stat -c %a "$k"); (( 8#$m & 8#007 )) && { report "$k is readable by others (mode $m)"; bind_todo+=("key:$k"); }
  done
  for c in /etc/bind/named.conf /etc/bind/named.conf.options /etc/bind/named.conf.local; do
    [[ -f $c ]] && grep -Eq '^[[:space:]]*allow-transfer[[:space:]]*\{[[:space:]]*any[[:space:]]*;' "$c" && { report "$c offers zone transfers to anyone"; bind_todo+=("xfer:$c"); }
  done
  for c in /etc/bind/named.conf.local /etc/bind/named.conf; do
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
    tar -C / -cf "$bak/etc.tar" etc/bind "${DEFN#/}" 2>/dev/null
    for x in "$@"; do
      case $x in
        opts) backup_file "$DEFN"; t=$(mktemp); while IFS= read -r l; do
                if [[ $l =~ ^[[:space:]]*OPTIONS[[:space:]]*= ]]; then bind_opts_user_fix "$l"; else printf '%s\n' "$l"; fi
              done <"$DEFN" >"$t" && put_back "$t" "$DEFN" || { rm -f "$t"; false; } ;;
        key:*) f=${x#key:}; chgrp bind "$f" 2>/dev/null; chmod o-rwx,g-w "$f" ;;
        xfer:*) f=${x#xfer:}; backup_file "$f"; sed -Ei 's/^([[:space:]]*allow-transfer[[:space:]]*\{)[[:space:]]*any[[:space:]]*;/\1 none;/' "$f" ;;
      esac
    done
    # zones last, bottom-up per file, so earlier line numbers stay right
    for x in $(printf '%s\n' "$@" | grep '^zone:' | sort -t: -k3,3nr); do
      IFS=: read -r _ f a b <<<"$x"; backup_file "$f"; t=$(mktemp)
      bind_comment_range "$f" "$a" "$b" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    done
    if command -v named-checkconf >/dev/null && ! named-checkconf >/dev/null 2>&1; then
      echo "named-checkconf rejects the edits; restoring"; tar -C / -xf "$bak/etc.tar"; rm -rf "$bak"; return 1
    fi
    systemctl restart "$BIND_UNIT"; sleep 2
    if ! systemctl is-active --quiet "$BIND_UNIT"; then
      echo "$BIND_UNIT did not start; restoring"; tar -C / -xf "$bak/etc.tar"; systemctl restart "$BIND_UNIT"; rm -rf "$bak"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#bind_todo[@]} == 0 )); then ok "bind: runs as bind, keys private, no open transfers, no outside zones"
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
  mq_files=(); for f in "$MQ" /etc/mosquitto/conf.d/*.conf; do [[ -f $f ]] && mq_files+=("$f"); done
  mq_get() { awk -v k="$1" '$0 !~ /^[ \t]*#/ && $1 == k { v = $2 } END { print v }' "${mq_files[@]}"; }
  mq_todo=()
  auth=$(cat "${mq_files[@]}" | grep -Ec '^[[:space:]]*(password_file|auth_plugin|plugin)[[:space:]]')
  if [[ $(mq_get allow_anonymous) != false ]]; then
    if (( auth )); then report "mosquitto lets clients in without an account (allow_anonymous $(mq_get allow_anonymous))"; mq_todo+=("set:allow_anonymous:false")
    else report "mosquitto allow_anonymous is not false, but no password_file or auth plugin is set - add accounts first (mosquitto_passwd)"; fi
  fi
  [[ $(mq_get connection_messages) == false ]] && { report "mosquitto does not log client connections"; mq_todo+=("set:connection_messages:true"); }
  [[ $(mq_get allow_zero_length_clientid) != false ]] && { report "mosquitto accepts clients with no client ID"; mq_todo+=("set:allow_zero_length_clientid:false"); }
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
    tar -C / -cf "$bak/mq.tar" etc/mosquitto 2>/dev/null
    for x in $(printf '%s\n' "$@" | grep '^bridge:' | sort -t: -k3,3nr); do
      IFS=: read -r _ f a b <<<"$x"; backup_file "$f"; t=$(mktemp)
      awk -v a="$a" -v b="$b" 'NR >= a && NR <= b && $0 !~ /^[ \t]*#/ && NF { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
    done
    for x in "$@"; do
      case $x in
        set:*) IFS=: read -r _ k v <<<"$x"; hit=0
               for f in "${mq_files[@]}"; do grep -Eq "^[[:space:]]*$k[[:space:]]" "$f" || continue
                 backup_file "$f"; t=$(mktemp); mqtt_set_stream "$f" "$k" "$v" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }; hit=1; done
               (( hit )) || { backup_file "$MQ"; nl_end "$MQ"; printf '%s %s\n' "$k" "$v" >>"$MQ"; } ;;
        perm:*) chmod go-w "${x#perm:}" ;;
        pwperm:*) chmod o-rwx "${x#pwperm:}"; chgrp mosquitto "${x#pwperm:}" 2>/dev/null; chmod g+r "${x#pwperm:}" ;;
      esac
    done
    systemctl restart mosquitto; sleep 2
    if ! systemctl is-active --quiet mosquitto; then
      echo "mosquitto did not start with the changes; restoring /etc/mosquitto"; rm -rf /etc/mosquitto; tar -C / -xf "$bak/mq.tar"; systemctl restart mosquitto; rm -rf "$bak"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#mq_todo[@]} == 0 )); then ok "mosquitto: accounts required, connections logged, client IDs required, no outside bridge"
  elif [[ ${MOSQUITTO_HARDEN:-yes} != [Nn][Oo] ]]; then fix "mosquitto: ${mq_todo[*]} (restart, rollback on failure)" mq_apply "${mq_todo[@]}"; fi
fi

section "Redis"
# REDIS_HARDEN: listen on this machine alone, protected mode on, a password of REDIS_PW_MIN or more characters
# (REDIS_PASSWORD, or a generated one written to the generated-passwords file for the README's program), no DEBUG
# or MODULE commands, run as the redis account (a User= drop-in is reported), config 640 root:redis. systemctl restart redis-server and a
# PING with the password; the old config and rc.conf value come back on failure.
RC=/etc/redis/redis.conf
if [[ -f $RC ]] && systemctl cat redis-server.service >/dev/null 2>&1; then
  rtodo=(); while IFS= read -r l; do rtodo+=("$l"); report "redis: ${l##*$'\t'}"; done < <(redis_todo "$RC" "${REDIS_PW_MIN:-16}")
  ru=$(systemctl show -p User --value redis-server 2>/dev/null)
  [[ -n $ru && $ru != redis ]] && report "redis-server runs as $ru (a systemd drop-in sets User=) - put it back to redis"
  (( 8#$(stat -c %a "$RC") & 8#027 )) && { report "$RC is open to others (mode $(stat -c %a "$RC"))"; rtodo+=($'perm\t640\tconfig mode'); }
  redis_apply() {
    local t nt pw="" l k v oldu; t=$(mktemp) || return 1; backup_file "$RC"; cp -p "$RC" "$t.bak"; oldu=""
    for l in "$@"; do
      IFS=$'\t' read -r k v _ <<<"$l"
      case $k in
        user) : ;;
        perm) : ;;
        requirepass) pw=${REDIS_PASSWORD:-$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | cut -c1-24)}
                     nt=$(mktemp) && redis_conf_set_stream "$RC" requirepass "$pw" >"$nt" && put_back "$nt" "$RC"; ( umask 077; mkdir -p "$CP_STATE_DIR/cp-state"; printf "%s redis(requirepass):%s\n" "$(date +%F_%T)" "$pw" >>"$CP_STATE_DIR/cp-state/generated-passwords.txt" ) ;;
        *) nt=$(mktemp) && redis_conf_set_stream "$RC" "$k" "$v" >"$nt" && put_back "$nt" "$RC" ;;
      esac
    done
    chown root:redis "$RC" 2>/dev/null; chmod 640 "$RC"
    systemctl restart redis-server; sleep 2
    pw=${pw:-$(redis_conf_get "$RC" requirepass)}
    if ! command -v redis-cli >/dev/null || REDISCLI_AUTH=$pw redis-cli -p "$(redis_conf_get "$RC" port)" ping 2>/dev/null | grep -q PONG; then rm -f "$t" "$t.bak"; return 0; fi
    echo "redis did not answer PING after the change; restoring $RC"; cp -p "$t.bak" "$RC"
    systemctl restart redis-server; rm -f "$t" "$t.bak"; return 1
  }
  if (( ${#rtodo[@]} == 0 )); then ok "redis: local only, protected, password set, no debug/module commands, runs as redis"
  elif [[ ${REDIS_HARDEN:-yes} != [Nn][Oo] ]]; then fix "redis: $(printf '%s\n' "${rtodo[@]}" | cut -f1 | tr '\n' ' ')(restart, PING check, rollback)" redis_apply "${rtodo[@]}"; fi
fi

section "squid proxy"
# A required proxy must not let every client through ("http_access allow all") or hand requests to a program no
# package installed (url_rewrite_program and friends see every URL). Those lines are commented out; "allow all"
# becomes "allow localnet" when an acl localnet exists. squid -k parse checks it, then a reload; rolled back on
# failure. Option SQUID_HARDEN.
if [[ -f /etc/squid/squid.conf ]]; then
  for f in /etc/squid/squid.conf /etc/squid/conf.d/*.conf; do
    [[ -f $f ]] || continue
    ln_list=()
    while IFS= read -r l; do ln_list+=("${l%%:*}"); report "$f lets every client through: ${l#*:}"; done < <(squid_open_lines "$f")
    while IFS=$'\t' read -r n prog; do
      [[ -e $prog ]] && owned "$prog" && continue
      ln_list+=("$n"); report "$f hands requests to $prog (from no package)"
    done < <(squid_helper_programs "$f")
    (( ${#ln_list[@]} )) || continue
    if [[ ${SQUID_HARDEN:-yes} == [Nn][Oo] ]]; then continue; fi
    squid_apply() {
      local f=$1 t; t=$(mktemp) || return 1; backup_file "$f"; cp -a "$f" "$t.bak"
      squid_fix_stream "$f" "${*:2}" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
      if command -v squid >/dev/null && ! squid -k parse -f /etc/squid/squid.conf >/dev/null 2>&1; then
        echo "squid -k parse failed; restoring $f"; cat "$t.bak" >"$f"; rm -f "$t.bak"; return 1
      fi
      rm -f "$t.bak"; systemctl reload squid 2>/dev/null || systemctl restart squid 2>/dev/null; return 0
    }
    fix "$f: comment out ${#ln_list[@]} line(s) (allow all / helper programs from no package), squid -k parse, reload" squid_apply "$f" "${ln_list[@]}"
  done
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
    while read -r ver clu _; do
      conf=/etc/postgresql/$ver/$clu/postgresql.conf; hba=/etc/postgresql/$ver/$clu/pg_hba.conf
      [[ -f $conf ]] || continue
      todo=()
      la=$(pg_conf_get "$conf" listen_addresses); pe=$(pg_conf_get "$conf" password_encryption); lc=$(pg_conf_get "$conf" log_connections)
      [[ ${PG_NETWORK:-no} == [Yy][Ee][Ss] || $la == localhost || $la == 127.0.0.1 || -z $la ]] || todo+=("listen_addresses='localhost'")
      [[ ${pe,,} == scram-sha-256 || -z $pe ]] || todo+=("password_encryption='scram-sha-256'")
      [[ ${lc,,} =~ ^(on|true|yes|1)$ ]] || todo+=("log_connections=on")
      trust=$(pg_hba_trust_lines "$hba")
      # pg_hba.conf decides who may sign in: no more than 640 (it is planted world-writable).
      if [[ -f $hba ]] && (( 8#$(stat -c %a "$hba") & 8#037 )); then
        fix "chmod 640 $hba (was $(stat -c %a "$hba"))" chmod 640 "$hba"
      fi
      # archive_command / restore_command hand every write-ahead log to a program: one no package installed is a
      # copy of the whole database leaving the machine. Commented out (in postgresql.conf and conf.d/*.conf).
      for f in "$conf" /etc/postgresql/$ver/$clu/conf.d/*.conf; do
        [[ -f $f ]] || continue
        while IFS= read -r line; do
          prog=$(pg_cmd_program "$line")
          [[ -n $prog ]] || continue
          [[ -e $prog ]] && is_pkg_file "$prog" && continue
          fix "$f: comment out '$line' (runs $prog, which no package installed)" pg_comment_cmd "$f" "$prog" && pg_reload=1
        done < <(grep -E "^[[:space:]]*(archive|restore)_command[[:space:]]*=" "$f")
      done
      (( ${pg_reload:-0} )) && { pg_ctlcluster "$ver" "$clu" reload 2>/dev/null; pg_reload=0; }
      if (( ${#todo[@]} )) || [[ -n $trust ]]; then
        [[ -n $trust ]] && report "$hba lets network clients in without a password: $(tr '\n' ';' <<<"$trust")"
        fix "PostgreSQL $ver/$clu: ${todo[*]}${trust:+ pg_hba trust->scram-sha-256 on host lines}, then restart [README]" pg_apply "$ver" "$clu" "${todo[@]}"
      else ok "PostgreSQL $ver/$clu: localhost only, SCRAM passwords, connections logged, no trust for network clients"; fi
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
for F in /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/my.cnf; do
  [[ -f $F ]] || continue
  is_protected_service mysql || continue
  show mysql "$F" bind-address "127.0.0.1"
  show mysql "$F" local-infile "0"
  show mysql "$F" skip-grant-tables "must NOT be present"
done
# root@'%' (and the same class) lets the database administrator log in from any host.
if command -v mysql >/dev/null && { is_protected_service mysql || systemctl is-active --quiet mysql 2>/dev/null || systemctl is-active --quiet mariadb 2>/dev/null; }; then
  mysql_bad=$(mysql -N -B -e "SELECT CONCAT(user,'@',host) FROM mysql.user WHERE (user='root' AND host NOT IN ('localhost','127.0.0.1','::1')) OR user=''" 2>/dev/null || true)
  if [[ -z $mysql_bad ]]; then ok "database has no remote root and no anonymous account"
  else
    report "dangerous database account(s): $(echo "$mysql_bad" | tr '\n' ' ')"
    mysql_drop() {
      local uh user host
      while read -r uh; do
        [[ -n $uh ]] || continue
        user=${uh%@*}; host=${uh#*@}
        mysql -e "DROP USER IF EXISTS '${user}'@'${host}'"
      done <<<"$mysql_bad"
      mysql -e "FLUSH PRIVILEGES"
    }
    if ! is_apply; then would "drop dangerous database account(s): $(echo "$mysql_bad" | tr '\n' ' ')"
    else fix "drop dangerous database account(s): $(echo "$mysql_bad" | tr '\n' ' ')" mysql_drop; fi
  fi
fi
section "PHP and PHP-FPM (PHP_HARDEN)"
# php.ini (every SAPI) and the PHP-FPM pools: see php_harden_run in lib/common.sh. allow_url_fopen is only shown: many
# applications fetch from web addresses with it.
php_reload() {
  local u; for u in $(systemctl list-units --type=service --state=active --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}'); do
    systemctl reload "$u" 2>/dev/null || systemctl restart "$u" 2>/dev/null; done
  systemctl is-active --quiet apache2 2>/dev/null && { apache2ctl configtest >/dev/null 2>&1 && systemctl reload apache2; }
  return 0
}
php_harden_run php_reload /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cli/php.ini -- /etc/php/*/fpm/pool.d/*.conf
for F in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini; do [[ -f $F ]] && show php "$F" allow_url_fopen "Off"; done
for F in /etc/postgresql/*/main/pg_hba.conf; do
  [[ -f $F ]] && grep -nE '^[^#]*\btrust\b' "$F" | while IFS= read -r l; do info "postgresql trusts without a password: $F:$l"; done
done
info "nothing listed above is installed? Then there was nothing to check."
cp_done
