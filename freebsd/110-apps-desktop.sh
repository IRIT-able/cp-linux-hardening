#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh - display manager, browsers and application server configs on FreeBSD.
# Changes: LightDM seat settings (DM_HARDEN), Chromium profile content settings (CHROMIUM_*), a Firefox policy file
# (FIREFOX_POLICY), and the settings of apache24, nginx, PHP, vsftpd, Samba and MySQL/MariaDB (one option each).
# A server's config is only edited when the service is in REQUIRED_SERVICES or is installed and enabled; each edit is
# validated (configtest / nginx -t / testparm) and the service must come back up, or every file goes back.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/lib/common.sh"
. "$HERE/lib/persist.sh"
cp_init "DISPLAY-MANAGER" "$@"

PY=$(command -v python3 2>/dev/null || ls /usr/local/bin/python3.[0-9]* 2>/dev/null | grep -E 'python3\.[0-9]+$' | tail -1)
LE=${CP_LOCALETC:-/usr/local/etc}   # override only to test the script against sample files
STOCK=/var/db/etcupdate/current; REF=$(base_ref_mtime); REF=${REF:-0}   # for foreign (lib/persist.sh): what is stock
pkg_list_ready
# Every fix keeps the files it edits as they were just before it. The backup folder holds them as they were before the
# whole session: going back to that would also undo earlier fixes and what was changed by hand since.
RB=""
rb_drop() { [[ -n $RB && -d $RB ]] && rm -rf -- "${RB:?}"; RB=""; }
rb_save() { [[ -f $1 ]] || return 0; [[ -n $RB ]] || RB=$(mktemp -d) || return 1; [[ -e $RB$1 ]] || { mkdir -p "$RB${1%/*}" && cp -p "$1" "$RB$1"; }; }
eval "$(declare -f fix | sed '1s/^fix /_cp_fix /')"
fix() { local rc; rb_drop; _cp_fix "$@"; rc=$?; rb_drop; return $rc; }
edit_with() { # file function args... : function prints the new content of file on stdout; written in place
  local f=$1 t; shift; t=$(mktemp) || return 1
  "$@" >"$t" && rb_save "$f" || { rm -f "$t"; return 1; }
  [[ -L $f ]] && backup_file "$(realpath "$f")"      # the text is what counts, not the link
  backup_file "$f"; put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
restore() { local f; for f in "$@"; do [[ -n $RB && -f $RB$f ]] && cp -p "$RB$f" "$f"; done; return 0; }
SVC_WAS=" "
svc_restart_ok() { # name [reload|restart|graceful] : only if it was running; it must still run afterwards
  svc_running "$1" || return 0
  SVC_WAS+="$1 "
  service "$1" "${2:-restart}" || return 1
  sleep 2; svc_running "$1"
}
svc_back() { # name [action] : after restore: the service takes the old files again, and is started when the failed try stopped it
  if svc_running "$1"; then service "$1" "${2:-restart}"
  elif [[ $SVC_WAS == *" $1 "* ]]; then service "$1" start || service "$1" onestart; fi
  svc_running "$1"
}
reviewed() { # rc.d name, label : settings are edited only for required, or installed-and-enabled, services
  is_protected_service "$1" && return 0
  svc_enabled "$1" && { info "$2 is enabled but not in REQUIRED_SERVICES - hardened anyway; 50-services.sh asks whether to disable it"; return 0; }
  info "$2 is installed but not enabled or required - its settings are not edited"
  return 1
}
http_ok() { fetch -q -T 5 -o /dev/null "http://127.0.0.1${1:-/}" 2>/dev/null; }

# ---------- display manager ----------
section "Display manager"
dms=()
for s in lightdm gdm sddm slim xdm; do yes_value "$(rc_get "${s}_enable" 2>/dev/null)" && dms+=("$s"); done
grep -Eq '^[^#]*xdm.*[[:space:]]on[[:space:]]' /etc/ttys 2>/dev/null && dms+=("xdm (from /etc/ttys)")
info "display manager(s) enabled in rc.conf: ${dms[*]:-none} (the README may say it must stay as it is)"
# Auto-login for an account other than the README's own (CURRENT_USER) is a way into a desktop session without a
# password: commented out. The image's own auto-login is deliberate. Option AUTOLOGIN_OTHERS_FIX.
dm_autologin_off() { # kind (lightdm, sddm, gdm) file name
  local al oth=""; mapfile -t al < <(dm_autologin "$1" "$2" | sort -u); (( ${#al[@]} )) || return 0
  for u in "${al[@]}"; do [[ $u == "${CURRENT_USER:-}" ]] || oth+="${oth:+, }$u"; done
  if [[ -n $oth && -n ${CURRENT_USER:-} && ${AUTOLOGIN_OTHERS_FIX,,} != no ]]; then
    fix "$2: $3 auto-login for '$oth' commented out (only $CURRENT_USER logs in on its own; AUTOLOGIN_OTHERS_FIX)" edit_with "$2" dm_autologin "$1" "$2" "$CURRENT_USER"
  elif [[ -n $oth ]]; then report "$2: $3 logs in '$oth' without a password"
  else info "$2: $3 auto-logs in '${al[*]}' - the practice images do this on purpose; leave it unless the README says otherwise"; fi
}
LD=$LE/lightdm
if [[ -d $LD ]]; then
  LFILES=("$LD/lightdm.conf"); for f in "$LD"/lightdm.conf.d/*.conf; do [[ -f $f ]] && LFILES+=("$f"); done
  for f in "${LFILES[@]}" "${LE%/etc}"/share/lightdm/lightdm.conf.d/*.conf; do
    [[ -f $f ]] || continue
    dm_autologin_off lightdm "$f" LightDM
    [[ $(ini_get "$f" 'Seat:*' greeter-show-manual-login) == false ]] && report "$f: greeter-show-manual-login=false"
  done
  LDC=$LD/lightdm.conf
  for kv in allow-guest=false greeter-allow-guest=false greeter-hide-users=true greeter-show-remote-login=false xserver-allow-tcp=false; do
    k=${kv%%=*}; want=${kv#*=}; bad=()   # "file<TAB>section" of every other place that says something else
    for f in "${LFILES[@]}"; do
      [[ -f $f ]] || continue
      while IFS= read -r s; do
        [[ $f == "$LDC" && $s == 'Seat:*' ]] && continue
        v=$(ini_get "$f" "$s" "$k"); [[ -n $v && ${v,,} != "$want" ]] && bad+=("$f"$'\t'"$s")
      done < <(seat_sections "$f")
    done
    cur=""; [[ -f $LDC ]] && cur=$(ini_get "$LDC" 'Seat:*' "$k")
    if [[ ${cur,,} == "$want" && ${#bad[@]} -eq 0 ]]; then ok "LightDM $k=$want"; continue; fi
    if [[ ${DM_HARDEN,,} == no ]]; then report "LightDM $k is ${cur:-unset}${bad:+ (also set in ${bad[*]//$'\t'/ })} - DM_HARDEN=no"; continue; fi
    lset() { local e f; for e in "$@"; do f=${e%%$'\t'*}; [[ -f $f ]] || : >"$f"; edit_with "$f" ini_kv_set_stream "$f" "${e#*$'\t'}" "$k" "$want" || return 1; done; }
    fix "LightDM: $k=$want in [Seat:*] of $LDC${bad:+ and ${bad[*]//$'\t'/ }} (was ${cur:-unset}; applies at the next greeter)" lset "$LDC"$'\t''Seat:*' "${bad[@]}"
  done
else
  info "LightDM is not installed ($LD missing)"
fi

for f in "$LE"/sddm.conf "$LE"/sddm.conf.d/*.conf; do [[ -f $f ]] && dm_autologin_off sddm "$f" SDDM; done
for f in "$LE"/gdm/custom.conf "$LE"/gdm/daemon.conf; do [[ -f $f ]] && dm_autologin_off gdm "$f" GDM; done

# A getty class with al= in /etc/gettytab logs its user in on a text console without a password (stock has al.Pc for root).
section "Auto-login on text consoles (/etc/ttys, /etc/gettytab)"
tal=()
if [[ -f /etc/ttys && -f /etc/gettytab ]]; then
  while read -r t u; do
    [[ -n $t ]] || continue
    if [[ $u == "${CURRENT_USER:-}" ]]; then info "/etc/ttys: $t logs in $u by itself - your own account, left as it is"
    elif [[ ${AUTOLOGIN_OTHERS_FIX,,} == no ]]; then report "/etc/ttys: $t logs in $u without a password (AUTOLOGIN_OTHERS_FIX=no)"
    else tal+=("$t"); report "/etc/ttys: $t logs in $u without a password"; fi
  done < <(ttys_al /etc/ttys /etc/gettytab)
fi
tal_others() { ttys_al /etc/ttys /etc/gettytab | awk -v me="${CURRENT_USER:-}" '$NF != me { print $1 }'; }
tal_off() { # al= out of the entries plain consoles use (default, Pc, 3wire), then the plain class for what still logs in; judged by the result
  local t
  if ! cmp -s <(gettytab_al_stream /etc/gettytab "${CURRENT_USER:-}") /etc/gettytab; then
    edit_with /etc/gettytab gettytab_al_stream /etc/gettytab "${CURRENT_USER:-}" || return 1
    [[ ! -f /etc/gettytab.db ]] || cap_mkdb /etc/gettytab
  fi
  mapfile -t t < <(tal_others)
  if (( ${#t[@]} )); then edit_with /etc/ttys ttys_al_stream /etc/ttys "${t[@]}" || return 1; fi
  [[ -z $(tal_others) ]]
}
if (( ${#tal[@]} )); then fix "/etc/ttys, /etc/gettytab: ${tal[*]} ask for a user name and password again (from the next restart)" tal_off
else ok "no text console logs another account in by itself"; fi

# ---------- browsers ----------
CP_CAT="BROWSER"
section "Chromium profiles (every user)"
CHR_BLOCK=(popups subresource_filter ads automatic_downloads mixed_script)
mapfile -t PREFS < <(find /home /root -maxdepth 6 -name Preferences \( -path '*/.config/chromium/*' -o -path '*/.config/google-chrome*/*' -o -path '*/.config/BraveSoftware/*' -o -path '*/.config/iridium/*' \) 2>/dev/null)
chr_scan() {
  "$PY" -I - "$1" "${CHR_BLOCK[@]}" <<'PY'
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
if d.get("safebrowsing", {}).get("enabled") is False: print("safebrowsing.enabled true")
for path in ("https_only_mode_enabled", "credentials_enable_service"):
    if path in d: print(f"# {path} = {d[path]}")
if d.get("download", {}).get("prompt_for_download") is False: print("# download.prompt_for_download = false")
for eid, e in (d.get("extensions", {}).get("settings", {}) or {}).items():
    m = e.get("manifest", {}) or {}
    if m.get("name") and e.get("location") not in (5, 10): print(f"# extension {eid}: {m.get('name')} (location {e.get('location')})")
if d.get("homepage"): print(f"# homepage = {d['homepage']}")
if d.get("session", {}).get("startup_urls"): print(f"# startup_urls = {d['session']['startup_urls']}")
PY
}
chr_apply() { # file key value ...
  local f=$1 owner; shift
  owner=$(file_owner "$f")
  if pgrep -u "$owner" -f '(chrome|chromium|brave|iridium)' >/dev/null 2>&1; then
    [[ ${CHROMIUM_CLOSE,,} == no ]] && { echo "the browser of $owner is running and CHROMIUM_CLOSE=no; it would overwrite the change"; return 1; }
    pkill -u "$owner" -f '(chrome|chromium|brave|iridium)'; sleep 3; pkill -9 -u "$owner" -f '(chrome|chromium|brave|iridium)' 2>/dev/null; sleep 1
  fi
  backup_file "$f"
  "$PY" -I - "$f" "$@" <<'PY'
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
if (( ${#PREFS[@]} == 0 )); then info "no Chromium-family browser profiles found"
elif [[ -z $PY ]]; then
  report "python3 is not installed, so ${#PREFS[@]} Chromium profile(s) cannot be read or fixed here: ${PREFS[*]} - set pop-ups, intrusive ads and automatic downloads to Block, and Safe Browsing on, in each browser by hand"
fi
for f in "${PREFS[@]}"; do
  [[ -n $PY ]] || break
  is_protected_path "$f" && continue
  todo=()
  while IFS= read -r l; do
    if [[ $l == '#'* ]]; then info "$f: ${l#\# }"; else read -ra kv <<<"$l"; todo+=("${kv[@]}"); fi
  done < <(chr_scan "$f")
  if (( ${#todo[@]} )) && [[ ${CHROMIUM_PROFILE_HARDEN,,} != no ]]; then
    fix "browser profile $f: $(printf '%s=%s ' "${todo[@]}")(1 allow -> 2 block)" chr_apply "$f" "${todo[@]}"
  elif (( ${#todo[@]} )); then report "browser profile $f needs: ${todo[*]} (CHROMIUM_PROFILE_HARDEN=no)"
  else ok "browser profile $f: no content setting allows what should be blocked"; fi
done
for d in $LE/chromium/policies/managed /usr/local/etc/chrome/policies/managed; do
  [[ -d $d ]] && for f in "$d"/*.json; do [[ -f $f ]] && { report "Chromium policy file $f - read it:"; sed 's/^/      /' "$f" | head -30 | tee -a "$CP_LOG"; }; done
done

section "Firefox / Thunderbird autoconfig prefs that turn security off"
# mozilla.cfg (autoconfig) and defaults/pref/*.js are read by every profile; lockPref there cannot be changed in the
# browser. Practice images locked TLS 1.0 and Safe Browsing off this way. Option MOZ_CFG_FIX: the line is commented
# out with // (line 1 of a .cfg must stay a comment and is never touched). Backups first.
MOZ_WEAK='(lockPref|defaultPref|pref|user_pref)\([[:space:]]*"(security\.tls\.version\.min"[[:space:]]*,[[:space:]]*[0-2][[:space:]]*\)|browser\.safebrowsing\.[a-z.]*enabled"[[:space:]]*,[[:space:]]*false|dom\.disable_open_during_load"[[:space:]]*,[[:space:]]*false|xpinstall\.signatures\.required"[[:space:]]*,[[:space:]]*false|security\.ssl\.require_safe_negotiation"[[:space:]]*,[[:space:]]*false|security\.OCSP\.enabled"[[:space:]]*,[[:space:]]*0|security\.mixed_content\.block_active_content"[[:space:]]*,[[:space:]]*false|privacy\.trackingprotection\.enabled"[[:space:]]*,[[:space:]]*false|network\.cookie\.cookieBehavior"[[:space:]]*,[[:space:]]*0)'
moz_fix() { # file
  local f=$1 t; t=$(mktemp) || return 1; backup_file "$f"
  CP_RE=$MOZ_WEAK awk 'NR>1 && $0 !~ /^[[:space:]]*\/\// && $0 ~ ENVIRON["CP_RE"] { print "// disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }
}
nmw=0
for f in /usr/local/lib/firefox*/*.cfg /usr/local/lib/firefox*/defaults/pref/*.js /usr/local/lib/firefox*/browser/defaults/preferences/*.js \
         /usr/local/lib/thunderbird/*.cfg /usr/local/lib/thunderbird/defaults/pref/*.js; do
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
FFDIRS=(); for d in /usr/local/lib/firefox /usr/local/lib/firefox-esr; do [[ -d $d ]] && FFDIRS+=("$d"); done
WANT_POL='{"DisableTelemetry": true, "DisableFirefoxStudies": true, "PopupBlocking": {"Default": true}, "ExtensionUpdate": true}'
# No saved site passwords (PasswordManagerEnabled/OfferToSaveLogins false; scored on practice images). Option
# FIREFOX_PASSWORD_MANAGER="yes" when the README lets users keep saved passwords.
[[ ${FIREFOX_PASSWORD_MANAGER,,} == yes ]] || WANT_POL=${WANT_POL%\}}', "PasswordManagerEnabled": false, "OfferToSaveLogins": false}'
ff_policy() { # policies.json : merge WANT_POL into it (python), or write it fresh (no python, no file)
  local f=$1
  mkdir -p "$(dirname "$f")"
  if [[ -f $f && -n $PY ]]; then
    backup_file "$f"
    "$PY" -I - "$f" "$WANT_POL" <<'PY'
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
  elif [[ ! -f $f ]]; then
    printf '{\n  "policies": %s\n}\n' "$WANT_POL" >"$f" && chmod 644 "$f"
  else echo "python3 is missing and $f exists; not merged"; return 1; fi
}
if (( ${#FFDIRS[@]} == 0 )); then info "Firefox is not installed"; fi
for d in "${FFDIRS[@]}"; do
  P=$d/distribution/policies.json
  if [[ -f $P ]]; then
    info "Firefox policy file $P:"; sed 's/^/      /' "$P" | head -40 | tee -a "$CP_LOG"
    grep -Eq '"(Proxy|Certificates|ExtensionSettings|Extensions|Homepage|DisableAppUpdate|SSLVersionMin|DNSOverHTTPS|OverrideFirstRunPage|DisableSecurityBypass)"' "$P" &&
      report "$P sets policies that may be planted (proxy, certificates, extensions, homepage, updates off) - read it"
    grep -Eq '"Default"[[:space:]]*:[[:space:]]*true' "$P" && grep -q '"DisableTelemetry"[[:space:]]*:[[:space:]]*true' "$P" &&
      { [[ ${FIREFOX_PASSWORD_MANAGER,,} == yes ]] || grep -q '"PasswordManagerEnabled"[[:space:]]*:[[:space:]]*false' "$P"; } && { ok "$P blocks pop-ups and telemetry"; continue; }
  fi
  if [[ ${FIREFOX_POLICY,,} == no ]]; then report "no hardened Firefox policy in $P (FIREFOX_POLICY=no)"; continue; fi
  fix "Firefox policy $P: pop-ups blocked, telemetry and studies off ($( [[ -f $P ]] && echo merged || echo new file))" ff_policy "$P"
done
while IFS= read -r f; do
  while IFS= read -r l; do report "$f: $l"; done < <(grep -E 'user_pref\("(browser\.safebrowsing\.(malware|phishing|downloads)\.enabled", false|dom\.disable_open_during_load", false|xpinstall\.signatures\.required", false|network\.proxy\.(type|http|socks)"|browser\.startup\.homepage"|security\.tls\.version\.min"|signon\.rememberSignons", true)' "$f")
done < <(find /home /root -maxdepth 6 \( -name prefs.js -o -name user.js \) \( -path '*/.mozilla/*' -o -path '*/.config/mozilla/*' \) 2>/dev/null)

# ---------- application servers ----------
CP_CAT="APP-CONFIG"
section "SNMP agent (net-snmp snmpd)"
# As on Linux (lib/common.sh helpers): rw community/user lines read-only, extend/exec/pass lines that run a program
# from no package commented out, mode 600; snmpd restarted and must still run, or the old files come back.
# Options SNMP_HARDEN, SNMP_WRITE.
SNF=(); for f in "$LE"/snmp/snmpd.conf "$LE"/snmpd.conf; do [[ -f $f ]] && SNF+=("$f"); done
if (( ${#SNF[@]} == 0 )); then info "no net-snmp snmpd.conf - skipped"
else
  sn_todo=() sn_plans=()
  for f in "${SNF[@]}"; do
    is_protected_path "$f" && continue
    if [[ ${SNMP_WRITE,,} != yes ]]; then
      [[ -n $(snmp_writes "$f") ]] && { sn_todo+=("rw:$f"); report "$f gives write access"; }
      while IFS= read -r l; do report "$f: this group may write (the write view is not none) - read it: $l"; done < <(awk 'tolower($1) == "access" && NF >= 8 && tolower($8) != "none"' "$f")
    fi
    nl=()
    while IFS=$'\t' read -r n l; do   # the program itself, or the script a shell in front of it runs
      prog=$(unowned_prog "$l") || { prog=$(awk '{ for (i = 2; i <= NF; i++) if ($i ~ /^\//) { print $i; exit } }' <<<"$l"); [[ -n $prog && ! -e $prog ]] && ! is_pkg_file "$prog"; } || continue
      nl+=("$n"); report "$f line $n makes snmpd run $prog (from no package)"
    done < <(snmp_prog_text "$f")
    (( ${#nl[@]} )) && sn_todo+=("prog:$f:${nl[*]}")
    pl=$(mktemp); sn_plans+=("$pl")
    if [[ ${SNMP_WRITE,,} == yes ]]; then snmp_conf_plan "$f" >"$pl"; else snmp_conf_plan <(snmp_ro_stream "$f") >"$pl"; fi
    while IFS=$'\t' read -r kind n l why; do
      if [[ $kind == note ]]; then info "$f line $n: $l - $why"; else report "$f line $n: $l - $why"; fi
    done <"$pl"
    grep -qv '^note' "$pl" && sn_todo+=("plan:$f:$pl")
    (( 8#$(stat -f %Lp "$f") & 8#077 )) && sn_todo+=("mode:$f")
  done
  snmp_apply() {
    local t k f rest
    for t in "${sn_todo[@]}"; do
      k=${t%%:*}; rest=${t#*:}; f=${rest%%:*}
      case $k in
        rw) edit_with "$f" snmp_ro_stream "$f" || return 1 ;;
        prog) # shellcheck disable=SC2086
              edit_with "$f" lines_comment_stream "$f" ${rest#*:} || return 1 ;;
        plan) edit_with "$f" snmp_plan_stream "$f" "${rest#*:}" || return 1 ;;
        mode) rb_save "$f" && chmod 600 "$f" || return 1 ;;
      esac
    done
    svc_restart_ok snmpd && return 0
    for t in "${sn_todo[@]}"; do rest=${t#*:}; restore "${rest%%:*}"; done
    svc_back snmpd restart; echo "snmpd did not come back; the old files were put back"; return 1
  }
  if (( ${#sn_todo[@]} == 0 )); then ok "snmpd: no write access, no programs from no package, files not open to others"
  elif [[ ${SNMP_HARDEN,,} == no ]]; then report "snmpd hardening not applied (SNMP_HARDEN=no)"
  else fix "snmpd: write access read-only, programs from no package off, community sources, trap sinks and AgentX checked, files mode 600 (restart; rolled back if it does not come back)" snmp_apply; fi
  rm -f "${sn_plans[@]}"
fi

section "SNMP agent of the base system (bsnmpd)"
# /etc/snmpd.config: the write community line is commented out (SNMP_WRITE="yes" keeps it), a module (.so) from no
# package is not loaded (a module runs inside bsnmpd as root), the file gets mode 600 (it holds the communities);
# "public" as the read community and an outside trap host are reported. bsnmpd is restarted when it runs and must still
# run, or the old file comes back. Option SNMP_HARDEN.
BSC=/etc/snmpd.config
if [[ ! -f $BSC ]]; then info "no /etc/snmpd.config - skipped"
elif ! svc_enabled bsnmpd && ! is_protected_service bsnmpd && ! svc_running bsnmpd; then info "bsnmpd is not enabled or required - its settings are not edited"
elif is_protected_path "$BSC"; then info "$BSC is a protected path - left alone"
else
  bs_off=() bs_mode=""
  while IFS=$'\t' read -r kind n l why; do
    case $kind in
      off) [[ ${SNMP_WRITE,,} == yes ]] && { info "$BSC line $n keeps the write community (SNMP_WRITE=yes)"; continue; }
           bs_off+=("$n"); report "$BSC line $n: $l - $why" ;;
      mod) foreign "$l" || continue
           bs_off+=("$n"); report "$BSC line $n loads $l (from no package) into bsnmpd" ;;
      note) info "$BSC line $n: $l - $why" ;;
    esac
  done < <(bsnmp_plan "$BSC")
  (( 8#$(stat -f %Lp "$BSC") & 8#077 )) && bs_mode=1
  bsnmp_apply() {
    if (( ${#bs_off[@]} )); then edit_with "$BSC" lines_comment_stream "$BSC" "${bs_off[@]}" || return 1; fi
    if [[ -n $bs_mode ]]; then rb_save "$BSC" && chmod 600 "$BSC" || return 1; fi
    svc_restart_ok bsnmpd && return 0
    restore "$BSC"; svc_back bsnmpd restart; echo "bsnmpd did not come back; the old file was put back"; return 1
  }
  if (( ${#bs_off[@]} == 0 )) && [[ -z $bs_mode ]]; then ok "bsnmpd: no write community, no module from no package, file not open to others"
  elif [[ ${SNMP_HARDEN,,} == no ]]; then report "bsnmpd hardening not applied (SNMP_HARDEN=no)"
  else fix "bsnmpd: write community off, modules from no package off, file mode 600 (restart; rolled back if it does not come back)" bsnmp_apply; fi
fi

section "apache24"
A=$LE/apache24
if [[ -f $A/httpd.conf ]] && reviewed apache24 apache24; then
  declare -A AP_WANT=([ServerTokens]=Prod [ServerSignature]=Off [TraceEnable]=Off)
  # Every file httpd.conf includes, at any depth: the value read last counts, and a site's own file counts for that site.
  AROOT=$(flat_get "$A/httpd.conf" ServerRoot); [[ $LE == /usr/local/etc && $AROOT == /* ]] || AROOT=${LE%/etc}
  mapfile -t AFILES < <(conf_tree "$A/httpd.conf" "$AROOT")
  ap_state() { local f; for f in "${AFILES[@]}"; do ap_occ "$f" "$1"; done; }
  ap_good() { # key: every active line is good, and one of them counts for the whole server
    ap_state "$1" | awk -v want="${AP_WANT[$1],,}" '{ v = tolower($2); if (v == "productonly") v = "prod"; if (v != want) bad = 1; else if ($1 == "top") top = 1 } END { exit !(top && !bad) }'
  }
  ap_todo=()
  for k in ServerTokens ServerSignature TraceEnable; do
    if ap_good "$k"; then ok "apache24: $k ${AP_WANT[$k]}"
    else v=$(ap_state "$k" | awk '{ print $2 }' | sort -u | tr '\n' ' '); ap_todo+=("$k"); info "apache24: $k = ${v:-unset (the default is the insecure value)}"; fi
  done
  ap_apply() {
    local k f touched=() before=1
    http_ok || before=0
    for k in "$@"; do
      for f in "${AFILES[@]}"; do
        [[ -n $(ap_occ "$f" "$k") ]] && ! cmp -s <(ap_set_stream "$f" "$k" "${AP_WANT[$k]}") "$f" || continue
        edit_with "$f" ap_set_stream "$f" "$k" "${AP_WANT[$k]}" || return 1; touched+=("$f")
      done
      ap_state "$k" | grep -q '^top' || { edit_with "$A/httpd.conf" ap_set_stream "$A/httpd.conf" "$k" "${AP_WANT[$k]}" add || return 1; touched+=("$A/httpd.conf"); }
      ap_good "$k" || echo "$k is still not ${AP_WANT[$k]} everywhere - check by hand"
    done
    if apachectl configtest && svc_restart_ok apache24 graceful && { (( ! before )) || http_ok; }; then return 0; fi
    echo "apachectl configtest, the graceful restart or the site check failed; restoring ${touched[*]}"
    restore "${touched[@]}"; svc_back apache24 graceful; return 1
  }
  if (( ${#ap_todo[@]} )) && [[ ${APACHE_HARDEN,,} != no ]]; then
    fix "apache24: ${ap_todo[*]} -> Prod/Off/Off, configtest, graceful restart, site check (rolled back on failure)" ap_apply "${ap_todo[@]}"
  elif (( ${#ap_todo[@]} )); then report "apache24: ${ap_todo[*]} not hardened (APACHE_HARDEN=no)"; fi
  for f in "${AFILES[@]}"; do grep -nE '^[[:space:]]*Options[^#]*[[:space:]+]Indexes' "$f" | while IFS= read -r l; do report "apache24 directory listing on: $f:$l"; done; done
  for f in "${AFILES[@]}"; do grep -nEi '^[[:space:]]*LoadModule[[:space:]]+(userdir|status|info|dav|cgi|cgid|autoindex)_module' "$f" | while IFS= read -r l; do info "apache24 module loaded: $f:$l"; done; done
else info "apache24 is not installed or not reviewed"; fi

section "nginx"
N=$LE/nginx/nginx.conf
if [[ -f $N ]] && reviewed nginx nginx; then
  mapfile -t NFILES < <(conf_tree "$N" "$LE/nginx")      # nginx.conf and every file it includes
  ng_state() { nginx_state "$N" "$LE/nginx"; }
  ng_good() { ng_state | awk '$2 != "off" { bad = 1 } $1 == "top" { top = 1 } END { exit !(top && !bad) }'; }
  if ng_good; then ok "nginx: server_tokens off"
  elif [[ ${NGINX_HARDEN,,} == no ]]; then report "nginx: server_tokens is not off (NGINX_HARDEN=no)"
  else
    ng_apply() {
      local f add=0 touched=(); ng_state | grep -q '^top' || add=1
      for f in "${NFILES[@]}"; do
        [[ $f == "$N" ]] || { grep -q server_tokens "$f" && ! cmp -s <(nginx_tokens_stream "$f" 0) "$f"; } || continue
        edit_with "$f" nginx_tokens_stream "$f" "$([[ $f == "$N" ]] && echo $add || echo 0)" || return 1; touched+=("$f")
      done
      if ! ng_good; then echo "server_tokens is still not off (no http block found, or a line the edit does not know); restoring"; restore "${touched[@]}"; return 1; fi
      if nginx -t && svc_restart_ok nginx reload; then return 0; fi
      echo "nginx -t or reload failed; restoring ${touched[*]}"; restore "${touched[@]}"; svc_back nginx reload; return 1
    }
    fix "nginx: server_tokens off in $N and the files it includes, nginx -t, reload (rolled back on failure)" ng_apply
  fi
  grep -rnE '^[^#]*autoindex[[:space:]]+on' "$LE/nginx" 2>/dev/null | while IFS= read -r l; do report "nginx directory listing on: $l"; done
else info "nginx is not installed or not reviewed"; fi

section "PHP"
PI=$LE/php.ini
if [[ -f $PI || -f $LE/php.ini-production ]]; then

  [[ -f $PI ]] || info "$PI does not exist (PHP runs on built-in defaults, expose_php On); it is created from php.ini-production"
  if [[ ! -f $PI && ${PHP_HARDEN,,} != no ]]; then fix "create $PI from php.ini-production" cp -p "$LE/php.ini-production" "$PI"; fi
  [[ -f $PI ]] && info "php: allow_url_fopen = $(flat_get "$PI" allow_url_fopen), disable_functions = $(flat_get "$PI" disable_functions)"
  # The same rules as on Linux (php_harden_run in lib/common.sh): php.ini and the PHP-FPM pools.
  bsd_php_reload() { svc_restart_ok php_fpm reload || svc_restart_ok php-fpm reload || true
    svc_running apache24 && { apachectl configtest && service apache24 graceful; }; return 0; }
  # PHP reads every $LE/php/*.ini after php.ini, so a value there wins: the ones they set are fixed, none is added.
  eval "$(declare -f php_ini_stream | sed '1s/^php_ini_stream /_php_ini_all /')"
  php_ini_stream() {
    if [[ $1 != "$LE"/php/* ]]; then _php_ini_all "$1"; return; fi
    _php_ini_all "$1" | awk 'FILENAME == ARGV[1] { O[n = FNR] = $0; next } FNR <= n { print (O[FNR] ~ /^[ \t]*;/ ? O[FNR] : $0) }' "$1" -
  }
  php_harden_run bsd_php_reload "$PI" "$LE"/php/*.ini -- "$LE"/php-fpm.d/*.conf
else info "PHP is not installed"; fi

section "vsftpd"
VF=$LE/vsftpd.conf
if [[ -f $VF ]] && reviewed vsftpd vsftpd; then
  vs_get() { # setting: YES or NO as vsftpd reads it (YES, TRUE and 1 are the same; unset: its own default, YES for anonymous_enable)
    local v; v=$(flat_get "$VF" "$1"); v=${v^^}
    case $v in TRUE|1) v=YES ;; FALSE|0) v=NO ;; "") case $1 in anonymous_enable) v=YES ;; *_enable|chroot_local_user) v=NO ;; esac ;; esac
    echo "$v"
  }
  vs_apply() { # key=value ...
    local kv
    for kv in "$@"; do edit_with "$VF" flat_set_stream "$VF" "${kv%%=*}" "$kv" || return 1; done
    if svc_restart_ok vsftpd restart; then return 0; fi
    echo "vsftpd did not come back with the new settings; restoring $VF"; restore "$VF"; svc_back vsftpd restart; return 1
  }
  todo=(); vs_only=0
  if [[ ${FTP_MODE,,} == anonymous-only ]]; then
    [[ $(vs_get anonymous_enable) == YES ]] || todo+=(anonymous_enable=YES)
    [[ $(vs_get local_enable) == NO ]] || todo+=(local_enable=NO)
    [[ -n $FTP_ROOT && -d $FTP_ROOT && $(flat_get "$VF" anon_root) != "$FTP_ROOT" ]] && todo+=("anon_root=$FTP_ROOT")
  else
    if [[ $(vs_get anonymous_enable) == YES && $(vs_get local_enable) == NO ]]; then
      vs_only=1; report "vsftpd: anonymous log-in is on and is the only way in (local_enable is NO; with both off vsftpd does not start) - set FTP_MODE=anonymous-only if the README wants that, else local_enable=YES and anonymous_enable=NO"
    elif [[ $(vs_get anonymous_enable) == YES ]]; then todo+=(anonymous_enable=NO); fi
    if [[ $(vs_get local_enable) != NO && $(vs_get chroot_local_user) != YES ]]; then
      # allow_writeable_chroot: vsftpd refuses a chroot into a writable home ("500 OOPS"), which would lock users out.
      todo+=(chroot_local_user=YES allow_writeable_chroot=YES)
      # The list named the users who are locked in; with chroot_local_user=YES it would name those who are not.
      [[ $(vs_get chroot_list_enable) == YES ]] && todo+=(chroot_list_enable=NO)
    elif [[ $(vs_get chroot_local_user) == YES && $(vs_get chroot_list_enable) == YES ]]; then
      vl=$(flat_get "$VF" chroot_list_file); report "vsftpd: the users in ${vl:-/etc/vsftpd.chroot_list} are not locked into their home (chroot_list_enable=YES with chroot_local_user=YES) - set it to NO unless the README wants that"
    fi
  fi
  if [[ ${VSFTPD_ANON_UPLOAD,,} != yes ]]; then   # "yes": the README has a drop box for visitors
    for k in anon_upload_enable anon_mkdir_write_enable anon_other_write_enable; do [[ $(vs_get $k) == YES ]] && todo+=("$k=NO"); done
  fi
  if (( ${#todo[@]} == 0 )); then (( vs_only )) || ok "vsftpd: anonymous access and uploads are as the config wants (FTP_MODE=${FTP_MODE:-normal})"
  elif [[ ${VSFTPD_HARDEN,,} == no ]]; then report "vsftpd would need: ${todo[*]} (VSFTPD_HARDEN=no)"
  else fix "vsftpd: ${todo[*]} in $VF, restart (rolled back if it does not come up)" vs_apply "${todo[@]}"; fi
  info "vsftpd, decide by hand: write_enable=$(vs_get write_enable) ssl_enable=$(vs_get ssl_enable) xferlog_enable=$(vs_get xferlog_enable) local_umask=$(vs_get local_umask) anon_umask=$(vs_get anon_umask)"
elif [[ -f $VF ]]; then :
else info "vsftpd is not installed"; fi

section "Samba"
SC=$LE/smb4.conf
if [[ -f $SC ]] && reviewed samba_server samba; then
  mapfile -t SFILES < <(smb_files "$SC")
  todo=(); seen=" "      # "file<TAB>section<TAB>name as smb_occ prints it<TAB>new line"
  for f in "${SFILES[@]}"; do
    while IFS=$'\t' read -r s k v; do
      seen+="$k "
      case $k in
        restrictanonymous) [[ $v == 2 ]] || todo+=("$f"$'\t'"$s"$'\t'"$k"$'\trestrict anonymous = 2') ;;
        serverminprotocol) [[ ${v^^} == SMB2* || ${v^^} == SMB3* ]] || todo+=("$f"$'\t'"$s"$'\t'"$k"$'\tserver min protocol = SMB2') ;;
        servermaxprotocol) [[ ${v^^} == NT1 || ${v^^} == LANMAN* || ${v^^} == CORE* ]] && todo+=("$f"$'\t'"$s"$'\t'"$k"$'\tserver max protocol = SMB3') ;;   # with nothing below SMB2 left, no client could connect
        maptoguest) [[ -z $v || ${v,,} == never ]] || todo+=("$f"$'\t'"$s"$'\t'"$k"$'\tmap to guest = never') ;;
        guestok) smb_true "$v" && todo+=("$f"$'\t'"$s"$'\t'"$k"$'\tguest ok = no') ;;      # in [global] it is the default of every share
      esac
    done < <(smb_occ "$f")
  done
  mapfile -t todo < <(printf '%s\n' "${todo[@]}" | awk 'NF && !S[$0]++')
  [[ $seen == *" restrictanonymous "* ]] || todo+=("$SC"$'\tglobal\t-\trestrict anonymous = 2')
  [[ $seen == *" serverminprotocol "* ]] || todo+=("$SC"$'\tglobal\t-\tserver min protocol = SMB2')
  smb_apply() {
    local e f s k l touched=()
    for e in "$@"; do
      IFS=$'\t' read -r f s k l <<<"$e"; touched+=("$f")
      if [[ $k == - ]]; then edit_with "$f" smb_add_stream "$f" "$l"
      else edit_with "$f" smb_set_stream "$f" "$s" "$k" "$l"; fi || { restore "${touched[@]}"; return 1; }
    done
    if ! testparm -s "$SC" >/dev/null 2>&1; then echo "testparm rejects the edited smb4.conf; restored"; restore "${touched[@]}"; return 1; fi
    svc_restart_ok samba_server restart || { echo "samba did not come back; restoring"; restore "${touched[@]}"; svc_back samba_server restart; return 1; }
  }
  if (( ${#todo[@]} == 0 )); then ok "samba: no guest shares, anonymous restricted, SMB1 off"
  elif [[ ${SAMBA_HARDEN,,} == no ]]; then report "samba would need: ${todo[*]//$'\t'/ } (SAMBA_HARDEN=no)"
  else
    report "samba: guest access is turned off on shares too; if the README says a share is public, set SAMBA_HARDEN=no and fix the rest by hand"
    fix "samba: $(for e in "${todo[@]}"; do IFS=$'\t' read -r f s _ l <<<"$e"; printf '%s [%s] %s; ' "$f" "$s" "$l"; done)(testparm checked, restart, rolled back on failure)" smb_apply "${todo[@]}"
  fi
  grep -nEi '^[[:space:]]*(path|writ(e)?able|read only|valid users|force user)[[:space:]]*=' "${SFILES[@]}" | while IFS= read -r l; do info "samba: $l"; done
elif [[ -f $SC ]]; then :
else info "Samba is not installed"; fi

section "MySQL / MariaDB"
mapfile -t MYF < <(my_files "$([[ $LE == /usr/local/etc ]] && echo /etc/my.cnf)" "$([[ $LE == /usr/local/etc ]] && echo /etc/mysql/my.cnf)" "$LE/mysql/my.cnf" "$LE"/mysql/conf.d/*.cnf "$LE/my.cnf")
if (( ${#MYF[@]} )) && reviewed mysql-server "mysql/mariadb"; then
  main=""; for f in "${MYF[@]}"; do grep -Eq '^[[:space:]]*\[mysqld\]' "$f" && main=$f; done; main=${main:-${MYF[0]}}
  todo=(); li=0; ba=""; mp=3306      # "file|name|value"
  for f in "${MYF[@]}"; do
    while IFS=$'\t' read -r k v; do
      case $k in
        local-infile) li=1; my_off "$v" || todo+=("$f|local-infile|0") ;;
        skip-grant-tables) my_off "$v" || { report "$f: skip-grant-tables is set - anyone can log in to the database as anyone"; todo+=("$f|skip-grant-tables|DROP"); } ;;
        bind-address) ba=$v ;;
        port) [[ $v =~ ^[0-9]+$ ]] && mp=$v ;;
      esac
    done < <(my_occ "$f")
  done
  (( li )) || todo+=("$main|local-infile|0")
  ma=$(rc_get mysql_args 2>/dev/null)       # options rc.d hands to the server win over every file
  mn=$(sed -E 's/--(loose[-_])?(skip[-_]grant[-_]tables|local[-_]infile)(=(1|[Oo][Nn]|[Tt][Rr][Uu][Ee]))?([[:space:]]+|$)//g' <<<"$ma")
  [[ $ma == "$mn" ]] || { report "mysql_args in rc.conf turns a protection off: $ma"; todo+=("rc.conf|mysql_args|$mn"); }
  if [[ $ba != 127.0.0.1 && $ba != localhost && $ba != ::1 ]]; then
    # A required database may serve other machines (the README decides), so bind-address is only changed when the
    # service is not required.
    # the config opens the server's port, or the README names the setting: bind-address stays (listen_stays)
    if listen_stays "MySQL/MariaDB" "$mp" bind-address "$main"; then :
    elif is_protected_service mysql-server; then report "mysql bind-address = ${ba:-unset (all addresses)} - the README requires the database; if only this machine uses it, set bind-address = 127.0.0.1 by hand"
    else
      n=${#todo[@]}; for f in "${MYF[@]}"; do my_occ "$f" | grep -q '^bind-address' && todo+=("$f|bind-address|127.0.0.1"); done
      (( n < ${#todo[@]} )) || todo+=("$main|bind-address|127.0.0.1")
    fi
  fi
  mapfile -t todo < <(printf '%s\n' "${todo[@]}" | awk 'NF && !S[$0]++')
  my_apply() {
    local e f k v touched=() rc=0
    for e in "$@"; do
      IFS='|' read -r f k v <<<"$e"
      if [[ $f == rc.conf ]]; then rc_set mysql_args "$v" || rc=1; continue; fi
      touched+=("$f")
      if my_occ "$f" | grep -q "^$k"$'\t'; then edit_with "$f" my_set_stream "$f" "$k" "$v" || rc=1
      else edit_with "$f" ini_kv_set_stream "$f" mysqld "$k" "$v" " = " || rc=1; fi
    done
    if svc_restart_ok mysql-server restart; then return $rc; fi
    echo "the database did not come back; restoring ${touched[*]}"; restore "${touched[@]}"; [[ $ma == "$mn" ]] || rc_set mysql_args "$ma"; svc_back mysql-server restart; return 1
  }
  if (( ${#todo[@]} == 0 )); then ok "mysql: local-infile off, no skip-grant-tables, bind-address ${ba:-?}"
  elif [[ ${MYSQL_HARDEN,,} == no ]]; then report "mysql would need: ${todo[*]} (MYSQL_HARDEN=no)"
  else fix "mysql: $(printf '%s ' "${todo[@]##*/}")then restart (rolled back if it does not come up)" my_apply "${todo[@]}"; fi
else info "MySQL/MariaDB is not installed or not reviewed"; fi

section "Application settings files the README names (APP_CONF_FILES)"
# READMEs ask that a web app not run in debug mode, send its cookies over HTTPS only, keep its admin pages local, and
# keep its settings (secret key) from other users.
# Each file listed: debug off, secure/HttpOnly cookies, admin allow-lists back to 127.0.0.1, mode no wider than 640.
# listen/bind/port lines are left alone. Restart the app afterwards if the README says it re-reads its settings.
# The app must still be able to read the file afterwards, so it gets the group of the account the app runs as. When that
# account cannot be found, a file of root's keeps its read bit and is reported.
app_account() { # file -> the account of the app: its service's NAME_user, the owner of a process started with the file or from its folder, www for a web app, or an account with the folder's name
  local f=$1 d=${1%/*} b rc n u
  b=${d##*/}; [[ $d == "$LE" || $b == conf || $b == etc || $b == config ]] && { b=${d%/*}; b=${b##*/}; }; [[ $d == "$LE" ]] && { b=${f##*/}; b=${b%%.*}; }
  for rc in "$LE"/rc.d/*; do
    [[ -f $rc ]] || continue; n=${rc##*/}
    [[ $n == "$b" ]] || { [[ $d != "$LE" ]] && grep -v '^[[:space:]]*#' "$rc" | grep -qF -- "$d/"; } || names_prog "$rc" "$f" || continue
    n=${n//[-.]/_}; u=$(rc_get "${n}_user" 2>/dev/null)
    [[ -n $u ]] || u=$(grep -v '^[[:space:]]*#' "$rc" | grep -oE "${n}_user:?[-=]+[\"']?[a-z_][A-Za-z0-9_-]*" | head -1 | sed -E "s/^${n}_user:?[-=]+[\"']?//")
    [[ -n $u ]] && id "$u" >/dev/null 2>&1 && { echo "$u"; return 0; }
  done
  u=$(ps -axww -o user= -o args= 2>/dev/null | awk -v f="$f" -v d="$d/" -v shared="$LE/" '$1 != "root" && $2 !~ /(^|\/)(vi|vim|nano|ee|less|more|cat|grep)$/ && (index($0, f) || (d != shared && index($0, d))) { print $1; exit }')
  [[ -n $u ]] && id "$u" >/dev/null 2>&1 && { echo "$u"; return 0; }
  [[ $f == /usr/local/www/* ]] && id www >/dev/null 2>&1 && { echo www; return 0; }
  [[ -n $b ]] && id "$b" >/dev/null 2>&1 && { echo "$b"; return 0; }
  return 1
}
app_conf_run() { # file account ("" when unknown): the settings, then mode and group
  local f=$1 u=$2 g m
  cmp -s <(app_conf_fix_stream "$f") "$f" || edit_with "$f" app_conf_fix_stream "$f" || return 1
  backup_file "$f"
  if [[ -z $u ]] && app_open_kept "$f"; then chmod go-w "$f"; return; fi
  m=$(file_mode "$f")
  if [[ -n $u && $u != root && $u != "$(file_owner "$f")" ]] && (( 8#$m & 8#004 )); then      # it reads the file as one of the others now
    in_group "$u" "$(stat -f %Sg "$f")" || { g=$(id -gn "$u") && chgrp "$g" "$f" || return 1; }
    chmod g+r "$f"
  fi
  chmod g-w,o-rwx "$f"
}
app_open_kept() { [[ $(file_owner "$1") == root && $(stat -f %Sg "$1") =~ ^(wheel|root|0)$ ]] && (( 8#$(file_mode "$1") & 8#004 )); }   # only "others may read" lets an app of its own account in
for f in "${APP_CONF_FILES[@]}"; do
  [[ -f $f ]] || { report "APP_CONF_FILES entry $f does not exist"; continue; }
  acc=$(app_account "$f")
  if [[ -L $f ]]; then f=$(realpath "$f"); [[ -n $acc ]] || acc=$(app_account "$f"); fi      # stat and the backup must see the file, not the link
  d=$(diff <(cat "$f") <(app_conf_fix_stream "$f") | grep '^>' | sed 's/^> //' | tr '\n' ';')
  m=$(file_mode "$f"); want=27
  if [[ -z $acc ]] && app_open_kept "$f"; then want=22; report "$f can be read by every user (mode $m), and the account its app runs as is not known - once it is: chgrp ITS-GROUP $f; chmod 640 $f; then restart the app"; fi
  if [[ -z $d ]] && (( (8#$m & 8#$want) == 0 )); then ok "$f: no debug, secure cookies, admin local, mode $m"; continue; fi
  fix "$f: ${d:+set $d }mode ${m} -> no $([[ $want == 27 ]] && echo access || echo changes) for others${acc:+, readable for $acc} [README]" app_conf_run "$f" "$acc"
done
(( ${#APP_CONF_FILES[@]} )) || info "APP_CONF_FILES is empty (list the settings files the README names for an app)"

section "Redis"
# REDIS_HARDEN: listen on this machine alone, protected mode on, a password of REDIS_PW_MIN or more characters
# (REDIS_PASSWORD, or a generated one written to the generated-passwords file for the README's program), no DEBUG
# or MODULE commands, run as the redis account (redis_user), config 640 root:redis. When an aclfile or user lines decide
# the logins, no requirepass is added: the ACL users with no password or every command are named in red, not changed.
# service redis restart and a PING (PONG, or a refused login: it runs); when it stops, the changes go in one at a time
# and only the one it stops with is undone (redis_apply_each).
RC=/usr/local/etc/redis.conf
if [[ -f $RC ]] && [[ -x /usr/local/etc/rc.d/redis ]]; then
  racl=0; redis_acl_in_use "$RC" && racl=1
  rtodo=(); while IFS= read -r l; do
    [[ $l == requirepass$'\t'* ]] && (( racl )) && continue
    rtodo+=("$l"); report "redis: ${l##*$'\t'}"; done < <(redis_todo "$RC" "${REDIS_PW_MIN:-16}")
  # "user default on nopass" lets everyone in: commented out, as on Linux
  grep -Eiq '^[[:space:]]*user[[:space:]]+default[[:space:]].*nopass' "$RC" && { report "redis: the ACL line of the default user asks for no password"; rtodo+=($'acl\t\tdefault user without a password'); }
  if (( racl )); then
    ra=$(redis_aclfile "$RC"); info "redis: ACL users (${ra:-user lines of $RC}) decide the logins - no requirepass is added"
    while IFS= read -r w; do report_red "redis: ACL user $w - not changed: give it a password (>...) or switch it off, unless the README needs it so"; done < <(redis_acl_weak "$RC")
  fi
  # redis_user can sit in rc.conf or in an rc.conf.d file for the service (which rc.conf does not show)
  RUF=""; for x in /etc/rc.conf.d/redis /usr/local/etc/rc.conf.d/redis; do [[ -f $x ]] && grep -q '^[[:space:]]*redis_user=' "$x" && RUF=$x; done
  if [[ -n $RUF ]]; then ru=$(sysrc -f "$RUF" -n redis_user 2>/dev/null); else ru=$(sysrc -n redis_user 2>/dev/null); fi
  [[ -n $ru && $ru != redis ]] && { report "redis runs as $ru (redis_user in ${RUF:-rc.conf})"; rtodo+=($'user\tredis\truns as '"$ru"); }
  (( 8#$(stat -f %Lp "$RC") & 8#027 )) && { report "$RC is open to others (mode $(stat -f %Lp "$RC"))"; rtodo+=($'perm\t640\tconfig mode'); }
  redis_user_get() { if [[ -n $RUF ]]; then sysrc -f "$RUF" -n redis_user 2>/dev/null; else sysrc -n redis_user 2>/dev/null; fi; }
  redis_user_set() { if [[ -n $RUF ]]; then sysrc -f "$RUF" redis_user="$1"; else sysrc redis_user="$1"; fi >/dev/null; }
  redis_change() {
    local k v nt; IFS=$'\t' read -r k v _ <<<"$1"
    case $k in
      user) [[ -n $RUF ]] && backup_file "$RUF"; redis_user_set redis
            for x in /var/db/redis /var/log/redis /var/run/redis; do [[ -d $x ]] && chown -R redis:redis "$x"; done ;;
      perm) chown root:redis "$RC" 2>/dev/null; chmod 640 "$RC" ;;
      acl) nt=$(mktemp) && sed -E 's/^[[:space:]]*user[[:space:]]+default[[:space:]].*nopass/# disabled by cp scripts: &/I' "$RC" >"$nt" && put_back "$nt" "$RC" ;;
      requirepass) RPW=${RPW:-${REDIS_PASSWORD:-$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | cut -c1-24)}}
                   nt=$(mktemp) && redis_conf_set_stream "$RC" requirepass "$RPW" >"$nt" && put_back "$nt" "$RC" ;;
      *) nt=$(mktemp) && redis_conf_set_stream "$RC" "$k" "$v" >"$nt" && put_back "$nt" "$RC" ;;
    esac
  }
  redis_save() { mkdir -p "$1"; cp -p "$RC" "$1/rc"; redis_user_get >"$1/user"; }
  redis_restore() { local u; cp -p "$1/rc" "$RC"; u=$(cat "$1/user"); [[ -n $u ]] && redis_user_set "$u"; return 0; }
  redis_restart() { service redis restart >/dev/null 2>&1; sleep 2; }
  redis_ok() { redis_answers "$(redis_conf_get "$RC" port)" "$(redis_conf_get "$RC" requirepass)"; }
  redis_apply() {
    local rc=0; RPW=""; backup_file "$RC"
    redis_apply_each "$@" || rc=1
    [[ -n $RPW && " $REDIS_UNDONE" != *" requirepass "* ]] && record_password "redis(requirepass)" "$RPW"
    return $rc
  }
  REDIS_UNDONE=""
  if (( ${#rtodo[@]} == 0 )); then ok "redis: local only, protected, $( (( racl )) && echo "ACL users decide the logins" || echo "password set"), no debug/module commands, runs as redis"
  elif [[ ${REDIS_HARDEN:-yes} != [Nn][Oo] ]]; then
    fix "redis: $(printf '%s\n' "${rtodo[@]}" | cut -f1 | tr '\n' ' ')(restart, PING check, a change it stops with is undone)" redis_apply "${rtodo[@]}"
    [[ -n $REDIS_UNDONE ]] && report_red "redis stops with: ${REDIS_UNDONE}- only that is undone, the other changes stay (details in $CP_LOG)"
  fi
fi

section "Dovecot (DOVECOT_HARDEN)"
# The same rules as on Linux (dovecot_harden in lib/common.sh): TLS required, no password over an unencrypted
# connection or in the logs, no trusted networks, no anonymous logins, first_valid_uid 1000, DOVECOT_PROTOCOLS, no
# stray !include, the TLS key root's 600. doveconf checks the result; dovecot restarted, rolled back if it fails.
if command -v doveconf >/dev/null && [[ -d $LE/dovecot ]] && reviewed dovecot dovecot; then
  dovecot_harden "$LE/dovecot" "service dovecot restart" "service dovecot status"
fi

section "lighttpd (LIGHTTPD_HARDEN)"
# lighttpd_harden (lib/common.sh, shared with Linux): no version shown, no folder listings or hidden files listed,
# no links followed, no alias of / or a system folder, no shell CGI, no status page; lighttpd -tt checks the result.
if command -v lighttpd >/dev/null && [[ -f $LE/lighttpd/lighttpd.conf ]]; then
  lighttpd_harden "$LE/lighttpd" "$LE/lighttpd/lighttpd.conf" "service lighttpd restart" "service lighttpd status"
fi

section "OpenSMTPD (SMTPD_HARDEN)"
# smtpd_harden (lib/common.sh, shared with Linux): no open relay, no mail handed to a program from no package,
# smtpd.conf not writable by group or others; smtpd -n checks the result, smtpd restarted, rolled back if it fails.
if command -v smtpd >/dev/null && [[ -f $LE/mail/smtpd.conf ]]; then
  smtpd_harden "$LE/mail/smtpd.conf" "service smtpd restart" "service smtpd status"
fi

section "InfluxDB (INFLUXDB_FIX)"
# influx_conf_stream (lib/common.sh): authentication on (INFLUXDB_AUTH="no" leaves it), no profiler, no Flux, every
# request logged, subscriptions check certificates. influxd.conf loses write access for group and others, and
# influxd_user=root in rc.conf goes back to the package's own influxd account. influxd is restarted and everything put
# back if it does not come back.
IX=$LE/influxd.conf
if [[ -f $IX && ${INFLUXDB_FIX,,} != no ]]; then
  ix_user=$(rc_get influxd_user 2>/dev/null)
  ix_apply() {
    edit_with "$IX" influx_conf_stream "$IX" || return 1
    chmod go-w "$IX"
    [[ $ix_user == root ]] && id influxd >/dev/null 2>&1 && { rc_set influxd_user influxd || return 1; }
    # Stopped, it is not restarted: influxd's own config check judges the file instead.
    if ! svc_running influxd && command -v influxd >/dev/null && ! influxd config -config "$IX" >/dev/null 2>&1; then
      echo "influxd config refuses the new settings; restoring"; restore "$IX"; [[ $ix_user == root ]] && rc_set influxd_user root; return 1
    fi
    if svc_restart_ok influxd restart; then return 0; fi
    echo "influxd did not come back with the new settings; restoring"; restore "$IX"; [[ $ix_user == root ]] && rc_set influxd_user root
    svc_back influxd restart; return 1
  }
  ch=$(diff <(influx_conf_stream "$IX") "$IX" | grep -c '^>')
  (( 8#$(file_mode "$IX") & 8#022 )) && ch=$((ch + 1))
  [[ $ix_user == root ]] && id influxd >/dev/null 2>&1 && ch=$((ch + 1))
  if (( ch == 0 )); then ok "influxd: authentication on, no profiler, no Flux, requests logged, certificates checked; runs as influxd"
  else
    diff <(influx_conf_stream "$IX") "$IX" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    [[ $ix_user == root ]] && info "rc.conf: influxd_user=root"
    fix "influxd: $ch setting(s) in $IX, its mode and rc.conf (restarted; restored if it does not come back)" ix_apply
  fi
fi

section "Gitea (GITEA_FIX)"
# The same rules as on Linux (gitea_ini_stream, gitea_template_stream in lib/common.sh): installation locked, no
# sign-up and nothing shown before sign-in (GITEA_REGISTRATION / GITEA_PUBLIC_VIEW "yes" keep them), no git hooks
# through the web, passwords at least PASS_MINLEN, no migrations from the local networks, no profiler, webhooks only to
# outside hosts; custom templates (from no package) lose lines that load a script, style or frame from another server.
# gitea is restarted and everything restored if it does not come back.
GI=""; for f in "$LE/gitea/conf/app.ini" "$LE/gitea/app.ini"; do [[ -f $f ]] && { GI=$f; break; }; done
if [[ -n $GI && ${GITEA_FIX,,} != no ]]; then
  gt_tmpl=(); while IFS= read -r -d '' t; do ! is_pkg_file "$t" && ! cmp -s <(gitea_template_stream "$t") "$t" && gt_tmpl+=("$t"); done < <(
    find "$(dirname "$(dirname "$GI")")/templates" /var/db/gitea/custom/templates -name '*.tmpl' -type f -print0 2>/dev/null)
  gt_apply() {
    edit_with "$GI" gitea_ini_stream "$GI" || return 1
    local t; for t in "${gt_tmpl[@]}"; do edit_with "$t" gitea_template_stream "$t" || return 1; done
    if svc_restart_ok gitea restart; then return 0; fi
    echo "gitea did not come back with the new settings; restoring"; restore "$GI" "${gt_tmpl[@]}"; svc_back gitea restart; return 1
  }
  ch=$(diff <(gitea_ini_stream "$GI") "$GI" | grep -c '^<')
  for t in "${gt_tmpl[@]}"; do ch=$((ch + $(diff <(gitea_template_stream "$t") "$t" | grep -c '^>'))); done
  if (( ch == 0 )); then ok "gitea: installation locked, no sign-up, sign-in to view, no web hooks, no profiler, no outside scripts"
  else
    diff <(gitea_ini_stream "$GI") "$GI" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    for t in "${gt_tmpl[@]}"; do diff <(gitea_template_stream "$t") "$t" | grep '^>' | sed "s|^|      $t: |" | tee -a "$CP_LOG"; done
    fix "gitea: $ch setting(s) in $GI and its custom templates (restarted; restored if it does not come back)" gt_apply
  fi
fi

section "thttpd (THTTPD_FIX)"
# thttpd_stream in lib/common.sh: its own web folder only, chroot, CGI only from /cgi-bin/, a real log, not root.
# thttpd is restarted and the file restored if it does not come back. A hidden file (a name starting with a dot) from
# no package in its cgi-bin folder is a program anyone can run through the web: it is removed (copy in the backup).
THF=$LE/thttpd.conf
if [[ -f $THF && ${THTTPD_FIX,,} != no ]]; then
  thdir=$(awk -F= '/^[ \t]*dir[ \t]*=/ {v=$2} END {gsub(/[ \t]/,"",v); print v}' "$THF")
  thweb=""; for d in /usr/local/www/thttpd /usr/local/www/data /usr/local/www; do [[ -d $d ]] && { thweb=$d; break; }; done
  th_apply() {
    edit_with "$THF" thttpd_stream "$THF" "$thweb" || return 1
    if svc_restart_ok thttpd restart; then return 0; fi
    echo "thttpd did not come back with the new settings; restoring $THF"; restore "$THF"; svc_back thttpd restart; return 1
  }
  ch=$(diff <(thttpd_stream "$THF" "$thweb") "$THF" | grep -c '^<')
  if (( ch == 0 )); then ok "thttpd: own folder, chroot, CGI only from /cgi-bin/, logging, not root"
  else
    diff <(thttpd_stream "$THF" "$thweb") "$THF" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    fix "thttpd: $ch line(s) in $THF (restarted; restored if it does not come back)" th_apply
  fi
  [[ $(stat -f %Lp "$THF") =~ [2367][0-7]$|[0-7][2367]$ ]] && fix "chmod go-w $THF" chmod go-w "$THF"
  for cg in "${thweb:-/nonexistent}/cgi-bin" "${thdir:-/nonexistent}/cgi-bin"; do
    [[ -d $cg ]] || continue
    for f in "$cg"/.[!.]*; do
      [[ -f $f ]] && ! is_pkg_file "$f" || continue
      if forensics_gate "remove $f"; then backup_file "$f"; fix "hidden program in thttpd's cgi-bin from no package: $f (copy in the backup folder)" rm -f -- "$f"; fi
    done
  done
fi

section "tinyproxy (TINYPROXY_FIX)"
# tinyproxy_stream in lib/common.sh, as on Linux, with FreeBSD's account nobody in place of root: no outside Upstream
# proxy, XTinyproxy off, no Via header, LogLevel at least Connect, CONNECT only to 443 and 563, Allow lines from
# TINYPROXY_ALLOW (an Allow for every address goes), the README's MaxClients and Timeout. tinyproxy -d tries the new file
# on a spare port first; then it is restarted, and the file restored if it does not come back. Settings file and log:
# nobody but their owner writes them.
TPF=$LE/tinyproxy.conf
if [[ -f $TPF ]] && command -v tinyproxy >/dev/null && reviewed tinyproxy tinyproxy; then
  tp_lan=no; is_protected_service tinyproxy && tp_lan=yes
  tp_try() { # file: 0 when tinyproxy starts with it
    local d c rc; d=$(mktemp -d); c=$d/t.conf
    sed -E -e "s|^[[:space:]]*Port[[:space:]].*|Port $((20000 + RANDOM % 20000))|" -e '/^[[:space:]]*(PidFile|LogFile|Syslog|Listen|Bind)[[:space:]]/d' "$1" >"$c"
    printf 'PidFile "%s/t.pid"\nLogFile "%s/t.log"\n' "$d" "$d" >>"$c"; chmod 755 "$d"; chmod 644 "$c"; touch "$d/t.log"; chmod 666 "$d/t.log"
    timeout 2 tinyproxy -d -c "$c" >/dev/null 2>&1; rc=$?; rm -rf "$d"; (( rc == 124 ))
  }
  tp_new=$(mktemp); TP_ACCOUNT=nobody tinyproxy_stream "$TPF" "$tp_lan" >"$tp_new"
  while IFS= read -r l; do report "tinyproxy hands requests on: $l - stays; take it out unless the README's network has that proxy"; done < <(tinyproxy_upstreams "$TPF")
  if cmp -s "$tp_new" "$TPF"; then ok "tinyproxy: no outside upstream, not open to every address, CONNECT to 443/563 only, no Via header, not root"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$TPF") <(grep -Ev '^[[:space:]]*(#|$)' "$tp_new") | grep -E '^[<>]' | while IFS= read -r l; do report "tinyproxy: $l"; done
    (( ${#TINYPROXY_ALLOW[@]} )) || info "TINYPROXY_ALLOW is not set - if the README names the networks the proxy serves, set it (Allow lines)"
    tp_apply() {
      tp_try "$tp_new" || { echo "tinyproxy does not start with the new settings - file left"; return 1; }
      edit_with "$TPF" cat "$tp_new" || return 1
      svc_restart_ok tinyproxy restart && return 0
      echo "tinyproxy did not come back with the new settings; restoring $TPF"; restore "$TPF"; svc_back tinyproxy restart; return 1
    }
    if [[ ${TINYPROXY_FIX,,} == no ]]; then report "tinyproxy settings left (TINYPROXY_FIX=no)"
    elif forensics_gate "edit $TPF"; then fix "tinyproxy settings in $TPF (tried on a spare port first; restarted, restored if it does not come back)" tp_apply; fi
  fi
  rm -f "$tp_new"
  [[ $(stat -f %Lp "$TPF") =~ [2367][0-7]$|[0-7][2367]$ ]] && fix "chmod go-w $TPF" chmod go-w "$TPF"
  tinyproxy_logmode "$TPF"
fi

section "squid proxy (SQUID_HARDEN)"
# The same rules as on Linux (lib/common.sh): a line that lets every client through ("http_access allow all"; "allow
# localnet" instead when that acl exists) or hands requests to a program from no package is commented out; then the
# version on error pages, each client's address passed on, a host name that names the program, logs under /tmp, request
# bodies of any size (SQUID_BODY_MAX), an outside name server, an ICP/HTCP port no cache_peer uses and an "allow CONNECT"
# before the port check (squid_settings_plan). squid -k parse checks every edit; squid is reloaded and everything is put
# back when it refuses the settings or stops. The settings are writable by root only; the cache is not open to others.
SQM=$LE/squid/squid.conf
if [[ -f $SQM && ${SQUID_HARDEN:-yes} != [Nn][Oo] ]] && reviewed squid squid; then
  # an include line that reads a file or folder from no package the README does not name (lib/common.sh)
  include_lines squid "squid|squid proxy" "$SQM" squid "$(command -v squid >/dev/null && echo "squid -k parse -f $SQM")" "$SQUID_WEAK_RE"
  mapfile -t SQR < <(squid_files "$SQM")
  sq_parse() { ! command -v squid >/dev/null || squid -k parse -f "$SQM" >/dev/null 2>&1; }
  sq_ok=yes
  sq_parse || { sq_ok=no; end_warn "squid refuses its settings as they are (squid -k parse says why) - not edited; put that right and run again"; }
  sq_reload() { svc_running squid || return 0; SVC_WAS+="squid "; service squid reload >/dev/null 2>&1 || service squid restart >/dev/null 2>&1; sleep 2; svc_running squid; }
  sq_try() { # what to say when it fails, then the edit: put back when squid -k parse or squid refuses it
    local why=$1 f; shift
    for f in "${SQR[@]}"; do rb_save "$f"; backup_file "$f"; done
    "$@" || { restore "${SQR[@]}"; return 1; }
    if ! sq_parse; then echo "squid -k parse refused the new settings ($why); all put back"; restore "${SQR[@]}"; return 1; fi
    sq_reload && return 0
    echo "squid did not stay up with the new settings ($why); all put back"; restore "${SQR[@]}"; svc_back squid restart; return 1
  }
  sq_lines() { # file line... : squid_fix_stream on that file
    local f=$1 net="" alw=""
    grep -Eqs '^[[:space:]]*acl[[:space:]]+localnet[[:space:]]' "${SQR[@]}" && net=yes
    grep -Eqs '^[[:space:]]*http_access[[:space:]]+allow[[:space:]]+localnet([[:space:]]|$)' "${SQR[@]}" && alw=yes
    squid_put "$f" squid_fix_stream "$f" "${*:2}" "$net" "$alw"
  }
  if [[ $sq_ok == yes ]]; then
    for f in "${SQR[@]}"; do
      ln_list=()
      while IFS=$'\t' read -r n prog; do
        [[ -e $prog ]] && is_pkg_file "$prog" && continue
        ln_list+=("$n"); report "$f hands requests to $prog (from no package)"
      done < <(squid_helper_programs "$f")
      (( ${#ln_list[@]} )) && fix "$f: comment out ${#ln_list[@]} line(s) (helper programs from no package), squid -k parse, reload" sq_try "helper programs" sq_lines "$f" "${ln_list[@]}"
      ln_list=()
      while IFS= read -r l; do ln_list+=("${l%%:*}"); report "$f lets every client through: ${l#*:}"; done < <(squid_open_lines "$f" "${SQR[@]}")
      (( ${#ln_list[@]} )) || continue
      grep -Eqs '^[[:space:]]*acl[[:space:]]+localnet[[:space:]]' "${SQR[@]}" ||
        end_warn "squid: there is no acl localnet, so only this machine may use the proxy now - add \"acl localnet src NETWORK\" with the README's network and \"http_access allow localnet\""
      fix "$f: comment out ${#ln_list[@]} line(s) that let every client through, squid -k parse, reload" sq_try "allow all" sq_lines "$f" "${ln_list[@]}"
    done
    sqplan=$(mktemp); squid_settings_plan "$SQM" >"$sqplan"
    sq_settings() { squid_settings_write "$SQM" "$sqplan" || return 1; install -d -o squid -g squid -m 750 /var/log/squid 2>/dev/null || mkdir -p /var/log/squid; }
    while IFS=$'\t' read -r kind a b c; do [[ $kind == note ]] && info "$a:$b $c"; done <"$sqplan"
    if grep -qv '^note' "$sqplan"; then
      while IFS=$'\t' read -r kind a b c; do case $kind in
        set) report "squid: $c - $a becomes $b" ;;
        log) report "$a:$b writes under /tmp: $c - moved to /var/log/squid" ;;
        off) report "$a:$b commented out: $c" ;;
        repl) report "$a:$b becomes ${c%%$'\t'*}: ${c#*$'\t'}" ;;
        note) : ;; esac; done <"$sqplan"
      fix "squid: $(grep -cv '^note' "$sqplan") change(s) (see above), squid -k parse, reload" sq_try "settings" sq_settings
    else ok "squid: version hidden, client addresses not passed on, no logs under /tmp, bodies limited, system resolver, no open ICP, CONNECT after the port check"; fi
    rm -f "$sqplan"
  fi
  for f in "${SQR[@]}"; do
    [[ -f $f ]] && (( 8#$(stat -f %Lp "$f") & 8#022 )) && fix "chmod go-w $f (was $(stat -f %Lp "$f"): others could change the proxy)" chmod go-w "$f"
  done
  for d in $(awk '{ sub(/#.*/, "") } $1 == "cache_dir" { print $3 }' "${SQR[@]}" 2>/dev/null) /var/squid/cache; do
    [[ -d $d && ! -L $d ]] || continue; is_protected_path "$d" && continue
    (( 8#$(stat -f %Lp "$d") & 8#027 )) && fix "chmod g-w,o-rwx $d (was $(stat -f %Lp "$d"): the cache was open to others)" chmod g-w,o-rwx "$d"
  done
fi

section "rsync daemon (RSYNC_HARDEN)"
# The same rules as on Linux (rsyncd_stream in lib/common.sh): system-folder modules (not in RSYNC_MODULES_KEEP) off,
# pre/post-xfer exec of a program from no package off, no module as root (unless only root can do its work), use chroot / strict modes / transfer logging
# yes, RSYNC_HOSTS_ALLOW as "hosts allow", "list = no" (RSYNC_LIST). rsyncd is restarted and the file restored if it
# does not come back. The secrets files become root-owned 600 and the config not writable by others.
RSF=""; for f in "$LE/rsync/rsyncd.conf" "$LE/rsyncd.conf"; do [[ -f $f ]] && { RSF=$f; break; }; done
if [[ -n $RSF && ${RSYNC_HARDEN,,} != no ]] && reviewed rsyncd rsyncd; then
  mapfile -t RSI < <(rsyncd_files "$RSF" | tail -n +2)      # what &include and &merge lines read
  rs_apply() {
    local before="" now m f touched=("$RSF"); svc_running rsyncd && before=$(rsync_live "$RSF")
    edit_with "$RSF" cat "$RSN" || return 1
    for f in "${RSI[@]}"; do cmp -s <(rsyncd_stream "$f") "$f" || { touched+=("$f"); edit_with "$f" rsyncd_stream "$f" || { restore "${touched[@]}"; return 1; }; }; done
    if ! svc_restart_ok rsyncd restart; then echo "rsyncd did not come back with the new settings; restoring ${touched[*]}"; restore "${touched[@]}"; svc_back rsyncd restart; return 1; fi
    # with the README's network in RSYNC_HOSTS_ALLOW this machine itself may be refused, so there is nothing to compare
    [[ -n $before && -z ${RSYNC_HOSTS_ALLOW:-} ]] || return 0
    now=$(rsync_live "$RSF")
    while IFS= read -r m; do
      grep -qxF -- "$m" <<<"$now" || ! rsync_mods "$RSF" | grep -qF -- "$m"$'\037' || { echo "module [$m] answered before and does not now; restoring ${touched[*]}"; restore "${touched[@]}"; svc_back rsyncd restart; return 1; }
    done <<<"$before"
  }
  RSN=$(mktemp); rsync_new "$RSF" "$RSN" || { report "rsyncd: $RSF could not be read - left alone"; cat "$RSF" >"$RSN"; RSI=(); }
  rs_diff() { diff "$RSN" "$RSF"; local f; for f in "${RSI[@]}"; do diff <(rsyncd_stream "$f") "$f"; done; }
  ch=$(rs_diff | grep -c '^<')
  if (( ch == 0 )); then ok "rsyncd: no system-folder module, no foreign exec, no root module, chroot/strict/logging on, unlisted"
  else
    rs_diff | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    rs_dropped=$(rs_diff | sed -n 's/^< # disabled by cp scripts (module offers a system folder): *\[\(.*\)\][[:space:]]*$/\1/p')
    fix "rsyncd: $ch line(s) in $RSF${RSI:+ and ${RSI[*]}} (system-folder modules off, foreign exec off, no root module, chroot/strict modes/transfer logging, list ${RSYNC_LIST:-no}, hosts allow ${RSYNC_HOSTS_ALLOW:-unchanged}); restart, rolled back if it does not come up" rs_apply
    while IFS= read -r mod; do
      [[ -n $mod ]] && end_warn "rsyncd: module [$mod] offers a system folder, so it is commented out - if the README needs it, add it to RSYNC_MODULES_KEEP and run again"
    done <<<"$rs_dropped"
  fi
  rm -f "$RSN"
  for mod in "${RS_ROOT[@]}"; do end_warn "rsyncd: module [$mod] still runs as root: no other account can read (or, for uploads, write) all of its folder - give the folder to the account that should, and run again"; done
  (( RS_GLOBAL )) && end_warn "rsyncd: uid/gid = root above the modules of $RSF stays, because modules in ${RSI[*]} may need it: give each of them its own uid and gid, then set the line to nobody"
  while IFS= read -r l; do report "rsyncd: $l"; done < <(rsyncd_notes "$RSF" "${RSI[@]}")
  [[ -z $RSYNC_HOSTS_ALLOW ]] && info "RSYNC_HOSTS_ALLOW is not set - if the README names the network that may use rsync, set it (hosts allow)"
  m=$(file_mode "$RSF"); (( 8#$m & 8#022 )) && fix "chmod go-w $RSF (was $m)" chmod go-w "$RSF"
  while read -r sf; do
    [[ -f $sf ]] || continue
    m=$(file_mode "$sf"); [[ $m == 600 || $m == 400 ]] && [[ $(file_owner "$sf") == root ]] && continue
    fix "secrets file $sf: root-owned, mode 600 (was $m, $(file_owner "$sf"))" sh -c 'chown root "$1" && chmod 600 "$1"' _ "$sf"
  done < <(grep -hEi '^[[:space:]]*secrets file[[:space:]]*=' "$RSF" "${RSI[@]}" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]+$//' | sort -u)
fi

section "Mail and other servers (report only)"
if [[ -d /etc/mail ]]; then
  for f in /etc/mail/mailer.conf /usr/local/etc/mail/mailer.conf; do   # the second one wins when it is there
    [[ -f $f ]] && grep -Ev '^[[:space:]]*(#|$)' "$f" | grep -Ev '/usr/libexec/(sendmail/sendmail|dma)|/usr/local/sbin/sendmail' |
      while IFS= read -r l; do report "$f points mail programs somewhere unusual: $l"; done
  done
  for f in /etc/mail/*.mc; do
    [[ -f $f ]] || continue
    grep -nE "^[^d]*FEATURE\(\`?(promiscuous_relay|relay_entire_domain|relay_hosts_only|accept_unresolvable_domains|loose_relay_check)" "$f" | while IFS= read -r l; do report "sendmail $f: $l (relays mail it should not)"; done
  done
  [[ -f /etc/mail/access ]] && grep -nE '^[^#]*RELAY' /etc/mail/access | grep -vE '^[0-9]+:(localhost|127\.0\.0\.1|::1|IPv6:::1)' | while IFS= read -r l; do report "/etc/mail/access relays for: $l"; done
fi
# When they are required, lib/apps corrects these two (POSTFIX_HARDEN, PG_HARDEN).
if [[ -f $LE/postfix/main.cf ]] && ! is_protected_service postfix && command -v postconf >/dev/null; then
  mn=$(postconf -h mynetworks 2>/dev/null); info "postfix mynetworks = $mn"
  [[ $mn =~ (0\.0\.0\.0/0|::/0|/[0-7]([[:space:],]|$)) ]] && report "postfix mynetworks is open ($mn) - an open relay; set it to 127.0.0.0/8 [::1]/128 with postconf -e"
fi
is_protected_service postgresql || for F in /var/db/postgres/data*/pg_hba.conf; do
  [[ -f $F ]] && grep -nE '^[^#]*[[:space:]]trust([[:space:]]|$)' "$F" | while IFS= read -r l; do report "postgresql trusts without a password: $F:$l"; done
done
rb_drop

# Other server programs: one file each in lib/apps, shared with Linux (docs/apps-hardeners.md).
. "$CP_BSD/../lib/apps.sh"
apps_run
# README_SETTINGS: what the README says word for word, after everything else that touches these programs (docs/readme-settings.md).
readme_settings_run
cp_done
