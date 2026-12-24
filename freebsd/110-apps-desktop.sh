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
edit_with() { # file function args... : function prints the new content of file on stdout; written in place
  local f=$1 t; shift; t=$(mktemp) || return 1
  "$@" >"$t" || { rm -f "$t"; return 1; }
  backup_file "$f"; put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
restore() { local f; for f in "$@"; do [[ -e "$CP_BACKUP$f" ]] && cp -p "$CP_BACKUP$f" "$f"; done; return 0; }
svc_restart_ok() { # name [reload|restart|graceful] : only if it was running; it must still run afterwards
  svc_running "$1" || return 0
  service "$1" "${2:-restart}" || return 1
  sleep 2; svc_running "$1"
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
LD=$LE/lightdm
if [[ -d $LD ]]; then
  LFILES=("$LD/lightdm.conf"); for f in "$LD"/lightdm.conf.d/*.conf; do [[ -f $f ]] && LFILES+=("$f"); done
  for f in "${LFILES[@]}"; do
    [[ -f $f ]] || continue
    al=$(ini_get "$f" 'Seat:*' autologin-user)
    # Auto-login for an account other than the README's own (CURRENT_USER) is a way into a desktop session without a
    # password: commented out. The image's own auto-login is deliberate. Option AUTOLOGIN_OTHERS_FIX.
    if [[ -n $al && -n ${CURRENT_USER:-} && $al != "$CURRENT_USER" && ${AUTOLOGIN_OTHERS_FIX,,} != no ]]; then
      fix "$f: LightDM auto-login for '$al' commented out (only $CURRENT_USER logs in on its own; AUTOLOGIN_OTHERS_FIX)" edit_with "$f" autologin_off_stream "$f"
    elif [[ -n $al ]]; then info "$f: LightDM auto-logs in '$al' - the practice images do this on purpose; leave it unless the README says otherwise"; fi
    [[ $(ini_get "$f" 'Seat:*' greeter-show-manual-login) == false ]] && report "$f: greeter-show-manual-login=false"
  done
  LDC=$LD/lightdm.conf
  for kv in allow-guest=false greeter-allow-guest=false greeter-hide-users=true greeter-show-remote-login=false xserver-allow-tcp=false; do
    k=${kv%%=*}; want=${kv#*=}; bad=()
    for f in "${LFILES[@]}"; do
      [[ -f $f && $f != "$LDC" ]] || continue
      v=$(ini_get "$f" 'Seat:*' "$k"); [[ -n $v && ${v,,} != "$want" ]] && bad+=("$f")
    done
    cur=""; [[ -f $LDC ]] && cur=$(ini_get "$LDC" 'Seat:*' "$k")
    if [[ ${cur,,} == "$want" && ${#bad[@]} -eq 0 ]]; then ok "LightDM $k=$want"; continue; fi
    if [[ ${DM_HARDEN,,} == no ]]; then report "LightDM $k is ${cur:-unset}${bad:+ (also set in ${bad[*]})} - DM_HARDEN=no"; continue; fi
    lset() { local f; for f in "$@"; do [[ -f $f ]] || : >"$f"; edit_with "$f" ini_kv_set_stream "$f" 'Seat:*' "$k" "$want" || return 1; done; }
    fix "LightDM: $k=$want in [Seat:*] of $LDC${bad:+ and ${bad[*]}} (was ${cur:-unset}; applies at the next greeter)" lset "$LDC" "${bad[@]}"
  done
else
  info "LightDM is not installed ($LD missing)"
fi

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
if (( ${#tal[@]} )); then fix "/etc/ttys: ${tal[*]} ask for a user name and password again (from the next restart)" edit_with /etc/ttys ttys_al_stream /etc/ttys "${tal[@]}"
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
done < <(find /home /root -maxdepth 6 \( -name prefs.js -o -name user.js \) -path '*/.mozilla/*' 2>/dev/null)

# ---------- application servers ----------
CP_CAT="APP-CONFIG"
section "SNMP agent (net-snmp snmpd)"
# As on Linux (lib/common.sh helpers): rw community/user lines read-only, extend/exec/pass lines that run a program
# from no package commented out, mode 600; snmpd restarted and must still run, or the old files come back.
# Options SNMP_HARDEN, SNMP_WRITE.
SNF=(); for f in "$LE"/snmp/snmpd.conf "$LE"/snmpd.conf; do [[ -f $f ]] && SNF+=("$f"); done
if (( ${#SNF[@]} == 0 )); then info "no net-snmp snmpd.conf - skipped"
else
  sn_todo=()
  for f in "${SNF[@]}"; do
    is_protected_path "$f" && continue
    [[ ${SNMP_WRITE,,} != yes ]] && grep -Eq '^[[:space:]]*rw(community6?|user)[[:space:]]' "$f" && { sn_todo+=("rw:$f"); report "$f gives write access"; }
    nl=()
    while IFS=$'\t' read -r n prog; do
      is_pkg_file "$prog" && continue
      nl+=("$n"); report "$f line $n makes snmpd run $prog (from no package)"
    done < <(snmp_prog_lines "$f")
    (( ${#nl[@]} )) && sn_todo+=("prog:$f:${nl[*]}")
    (( 8#$(stat -f %Lp "$f") & 8#077 )) && sn_todo+=("mode:$f")
  done
  snmp_apply() {
    local t k f rest
    for t in "${sn_todo[@]}"; do
      k=${t%%:*}; rest=${t#*:}; f=${rest%%:*}
      case $k in
        rw) edit_with "$f" snmp_rw_to_ro_stream "$f" || return 1 ;;
        prog) # shellcheck disable=SC2086
              edit_with "$f" lines_comment_stream "$f" ${rest#*:} || return 1 ;;
        mode) chmod 600 "$f" || return 1 ;;
      esac
    done
    svc_restart_ok snmpd && return 0
    for t in "${sn_todo[@]}"; do rest=${t#*:}; restore "${rest%%:*}"; done
    service snmpd restart; echo "snmpd did not come back; the old files were put back"; return 1
  }
  if (( ${#sn_todo[@]} == 0 )); then ok "snmpd: no write access, no programs from no package, files not open to others"
  elif [[ ${SNMP_HARDEN,,} == no ]]; then report "snmpd hardening not applied (SNMP_HARDEN=no)"
  else fix "snmpd: write access read-only, programs from no package off, files mode 600 (restart; rolled back if it does not come back)" snmp_apply; fi
fi

section "apache24"
A=$LE/apache24
if [[ -f $A/httpd.conf ]] && reviewed apache24 apache24; then
  declare -A AP_WANT=([ServerTokens]=Prod [ServerSignature]=Off [TraceEnable]=Off)
  AFILES=("$A/httpd.conf")
  for f in "$A"/Includes/*.conf "$A"/modules.d/*.conf; do [[ -f $f ]] && AFILES+=("$f"); done
  while read -r inc; do   # extra/*.conf files httpd.conf actually includes
    inc=${inc#etc/apache24/}; inc=${inc#/usr/local/etc/apache24/}
    for f in "$A"/$inc; do [[ -f $f ]] && AFILES+=("$f"); done
  done < <(awk 'tolower($1) ~ /^include(optional)?$/ && $2 ~ /extra\// {print $2}' "$A/httpd.conf")
  ap_files() { local f; for f in "${AFILES[@]}"; do grep -Eqi "^[[:space:]]*$1[[:space:]]" "$f" && echo "$f"; done; }
  ap_todo=()
  for k in ServerTokens ServerSignature TraceEnable; do
    mapfile -t fs < <(ap_files "$k")
    v=""; for f in "${fs[@]}"; do v=$(flat_get "$f" "$k"); done
    if [[ ${v,,} == "${AP_WANT[$k],,}" ]]; then ok "apache24: $k ${AP_WANT[$k]}"; else ap_todo+=("$k"); info "apache24: $k = ${v:-unset (the default is the insecure value)}"; fi
  done
  ap_apply() {
    local k f fs touched=() before=1
    http_ok || before=0
    for k in "$@"; do
      mapfile -t fs < <(ap_files "$k"); (( ${#fs[@]} )) || fs=("$A/httpd.conf")
      for f in "${fs[@]}"; do edit_with "$f" flat_set_stream "$f" "$k" "$k ${AP_WANT[$k]}" || return 1; touched+=("$f"); done
    done
    if apachectl configtest && svc_restart_ok apache24 graceful && { (( ! before )) || http_ok; }; then return 0; fi
    echo "apachectl configtest, the graceful restart or the site check failed; restoring ${touched[*]}"
    restore "${touched[@]}"; svc_restart_ok apache24 graceful; return 1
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
  if nginx_tokens_off "$N" && ! grep -Eq '^[^#]*server_tokens[[:space:]]+(on|build)' "$N"; then ok "nginx: server_tokens off"
  elif [[ ${NGINX_HARDEN,,} == no ]]; then report "nginx: server_tokens is not off (NGINX_HARDEN=no)"
  else
    ng_apply() {
      edit_with "$N" nginx_tokens_stream "$N" || return 1
      if nginx -t && svc_restart_ok nginx reload; then return 0; fi
      echo "nginx -t or reload failed; restoring $N"; restore "$N"; svc_restart_ok nginx reload; return 1
    }
    fix "nginx: server_tokens off in $N, nginx -t, reload (rolled back on failure)" ng_apply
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
  php_harden_run bsd_php_reload "$PI" -- "$LE"/php-fpm.d/*.conf
else info "PHP is not installed"; fi

section "vsftpd"
VF=$LE/vsftpd.conf
if [[ -f $VF ]] && reviewed vsftpd vsftpd; then
  vs_get() { local v; v=$(flat_get "$VF" "$1"); echo "${v^^}"; }
  vs_apply() { # key=value ...
    local kv
    for kv in "$@"; do edit_with "$VF" flat_set_stream "$VF" "${kv%%=*}" "$kv" || return 1; done
    if svc_restart_ok vsftpd restart; then return 0; fi
    echo "vsftpd did not come back with the new settings; restoring $VF"; restore "$VF"; svc_restart_ok vsftpd restart; return 1
  }
  todo=()
  if [[ ${FTP_MODE,,} == anonymous-only ]]; then
    [[ $(vs_get anonymous_enable) == YES ]] || todo+=(anonymous_enable=YES)
    [[ $(vs_get local_enable) == NO ]] || todo+=(local_enable=NO)
    [[ -n $FTP_ROOT && -d $FTP_ROOT && $(flat_get "$VF" anon_root) != "$FTP_ROOT" ]] && todo+=("anon_root=$FTP_ROOT")
  else
    [[ $(vs_get anonymous_enable) == YES ]] && todo+=(anonymous_enable=NO)
    if [[ $(vs_get local_enable) != NO && $(vs_get chroot_local_user) != YES ]]; then
      # allow_writeable_chroot: vsftpd refuses a chroot into a writable home ("500 OOPS"), which would lock users out.
      todo+=(chroot_local_user=YES allow_writeable_chroot=YES)
    fi
  fi
  [[ $(vs_get anon_upload_enable) == YES ]] && todo+=(anon_upload_enable=NO)
  [[ $(vs_get anon_mkdir_write_enable) == YES ]] && todo+=(anon_mkdir_write_enable=NO)
  [[ $(vs_get anon_other_write_enable) == YES ]] && todo+=(anon_other_write_enable=NO)
  if (( ${#todo[@]} == 0 )); then ok "vsftpd: anonymous access and uploads are as the config wants (FTP_MODE=${FTP_MODE:-normal})"
  elif [[ ${VSFTPD_HARDEN,,} == no ]]; then report "vsftpd would need: ${todo[*]} (VSFTPD_HARDEN=no)"
  else fix "vsftpd: ${todo[*]} in $VF, restart (rolled back if it does not come up)" vs_apply "${todo[@]}"; fi
  info "vsftpd, decide by hand: write_enable=$(vs_get write_enable) ssl_enable=$(vs_get ssl_enable) xferlog_enable=$(vs_get xferlog_enable) local_umask=$(vs_get local_umask) anon_umask=$(vs_get anon_umask)"
elif [[ -f $VF ]]; then :
else info "vsftpd is not installed"; fi

section "Samba"
SC=$LE/smb4.conf
if [[ -f $SC ]] && reviewed samba_server samba; then
  smb_sections() { awk '/^[ \t]*\[/ { t = $0; sub(/^[ \t]*\[/, "", t); sub(/\].*$/, "", t); print t }' "$SC"; }
  todo=()
  [[ $(ini_get "$SC" global "restrict anonymous") == 2 ]] || todo+=("global|restrict anonymous|2")
  mp=$(ini_get "$SC" global "server min protocol"); [[ ${mp^^} == SMB2* || ${mp^^} == SMB3* ]] || todo+=("global|server min protocol|SMB2")
  mg=$(ini_get "$SC" global "map to guest"); [[ -z $mg || ${mg,,} == never ]] || todo+=("global|map to guest|never")
  while IFS= read -r s; do
    [[ ${s,,} == global ]] && continue
    for k in "guest ok" public; do v=$(ini_get "$SC" "$s" "$k"); [[ ${v,,} == yes || ${v,,} == true ]] && todo+=("$s|$k|no"); done
  done < <(smb_sections)
  smb_apply() {
    local e t; t=$(mktemp) || return 1; cp -p "$SC" "$t"
    for e in "$@"; do IFS='|' read -r s k v <<<"$e"; ini_kv_set_stream "$t" "$s" "$k" "$v" " = " >"$t.n" && mv "$t.n" "$t"; done
    if ! testparm -s "$t" >/dev/null 2>&1; then echo "testparm rejects the edited smb4.conf; left unchanged"; rm -f "$t"; return 1; fi
    backup_file "$SC"; put_back "$t" "$SC"
    svc_restart_ok samba_server restart || { echo "samba did not come back; restoring"; restore "$SC"; svc_restart_ok samba_server restart; return 1; }
  }
  if (( ${#todo[@]} == 0 )); then ok "samba: no guest shares, anonymous restricted, SMB1 off"
  elif [[ ${SAMBA_HARDEN,,} == no ]]; then report "samba would need: ${todo[*]} (SAMBA_HARDEN=no)"
  else
    report "samba: guest access is turned off on shares too; if the README says a share is public, set SAMBA_HARDEN=no and fix the rest by hand"
    fix "samba: $(printf '[%s] ' "${todo[@]}") in $SC (testparm checked, restart, rolled back on failure)" smb_apply "${todo[@]}"
  fi
  grep -nEi '^[[:space:]]*(path|writ(e)?able|read only|valid users|force user)[[:space:]]*=' "$SC" | while IFS= read -r l; do info "samba: $l"; done
elif [[ -f $SC ]]; then :
else info "Samba is not installed"; fi

section "MySQL / MariaDB"
MYF=()
for f in $LE/mysql/my.cnf $LE/mysql/conf.d/*.cnf $LE/my.cnf; do [[ -f $f ]] && MYF+=("$f"); done
if (( ${#MYF[@]} )) && reviewed mysql-server "mysql/mariadb"; then
  my_files_with() { local f; for f in "${MYF[@]}"; do [[ -n $(ini_get "$f" mysqld "$1") ]] && echo "$f"; done; }
  main=""; for f in "${MYF[@]}"; do grep -Eq '^[[:space:]]*\[mysqld\]' "$f" && main=$f; done; main=${main:-${MYF[0]}}
  todo=()
  for k in local-infile local_infile; do for f in $(my_files_with "$k"); do [[ $(ini_get "$f" mysqld "$k") == 0 ]] || todo+=("$f|$k|0"); done; done
  [[ -z $(my_files_with local-infile)$(my_files_with local_infile) ]] && todo+=("$main|local-infile|0")
  for f in $(my_files_with skip-grant-tables); do report "$f: skip-grant-tables is set - anyone can log in to the database as anyone"; todo+=("$f|skip-grant-tables|DROP"); done
  ba=""; for f in $(my_files_with bind-address); do ba=$(ini_get "$f" mysqld bind-address); done
  if [[ $ba != 127.0.0.1 && $ba != localhost && $ba != ::1 ]]; then
    # A required database may serve other machines (the README decides), so bind-address is only changed when the
    # service is not required.
    if is_protected_service mysql-server; then report "mysql bind-address = ${ba:-unset (all addresses)} - the README requires the database; if only this machine uses it, set bind-address = 127.0.0.1 by hand"
    else todo+=("$main|bind-address|127.0.0.1"); fi
  fi
  my_apply() {
    local e f k v touched=()
    for e in "$@"; do
      IFS='|' read -r f k v <<<"$e"
      if [[ $v == DROP ]]; then edit_with "$f" awk -v k="$k" '{t = $0; gsub(/[ \t]/, "", t)} t == k || index(t, k "=") == 1 {print "# disabled by cp scripts: " $0; next} {print}' "$f" || return 1
      else edit_with "$f" ini_kv_set_stream "$f" mysqld "$k" "$v" " = " || return 1; fi
      touched+=("$f")
    done
    if svc_restart_ok mysql-server restart; then return 0; fi
    echo "the database did not come back; restoring ${touched[*]}"; restore "${touched[@]}"; svc_restart_ok mysql-server restart; return 1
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
for f in "${APP_CONF_FILES[@]}"; do
  [[ -f $f ]] || { report "APP_CONF_FILES entry $f does not exist"; continue; }
  d=$(diff <(cat "$f") <(app_conf_fix_stream "$f") | grep '^>' | sed 's/^> //' | tr '\n' ';')
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")
  if [[ -z $d ]] && (( (8#$m & 8#027) == 0 )); then ok "$f: no debug, secure cookies, admin local, mode $m"; continue; fi
  fix "$f: ${d:+set $d }mode ${m} -> no access for others [README]" app_conf_apply "$f"
done
(( ${#APP_CONF_FILES[@]} )) || info "APP_CONF_FILES is empty (list the settings files the README names for an app)"

section "Redis"
# REDIS_HARDEN: listen on this machine alone, protected mode on, a password of REDIS_PW_MIN or more characters
# (REDIS_PASSWORD, or a generated one written to the generated-passwords file for the README's program), no DEBUG
# or MODULE commands, run as the redis account (redis_user), config 640 root:redis. service redis restart and a
# PING with the password; the old config and rc.conf value come back on failure.
RC=/usr/local/etc/redis.conf
if [[ -f $RC ]] && [[ -x /usr/local/etc/rc.d/redis ]]; then
  rtodo=(); while IFS= read -r l; do rtodo+=("$l"); report "redis: ${l##*$'\t'}"; done < <(redis_todo "$RC" "${REDIS_PW_MIN:-16}")
  # redis_user can sit in rc.conf or in an rc.conf.d file for the service (which rc.conf does not show)
  RUF=""; for x in /etc/rc.conf.d/redis /usr/local/etc/rc.conf.d/redis; do [[ -f $x ]] && grep -q '^[[:space:]]*redis_user=' "$x" && RUF=$x; done
  if [[ -n $RUF ]]; then ru=$(sysrc -f "$RUF" -n redis_user 2>/dev/null); else ru=$(sysrc -n redis_user 2>/dev/null); fi
  [[ -n $ru && $ru != redis ]] && { report "redis runs as $ru (redis_user in ${RUF:-rc.conf})"; rtodo+=($'user\tredis\truns as '"$ru"); }
  (( 8#$(stat -f %Lp "$RC") & 8#027 )) && { report "$RC is open to others (mode $(stat -f %Lp "$RC"))"; rtodo+=($'perm\t640\tconfig mode'); }
  redis_apply() {
    local t nt pw="" l k v oldu; t=$(mktemp) || return 1; backup_file "$RC"; cp -p "$RC" "$t.bak"; oldu=$( [[ -n $RUF ]] && sysrc -f "$RUF" -n redis_user 2>/dev/null || sysrc -n redis_user 2>/dev/null )
    for l in "$@"; do
      IFS=$'\t' read -r k v _ <<<"$l"
      case $k in
        user) if [[ -n $RUF ]]; then backup_file "$RUF"; sysrc -f "$RUF" redis_user=redis >/dev/null; else sysrc redis_user=redis >/dev/null; fi
              for x in /var/db/redis /var/log/redis /var/run/redis; do [[ -d $x ]] && chown -R redis:redis "$x"; done ;;
        perm) : ;;
        requirepass) pw=${REDIS_PASSWORD:-$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | cut -c1-24)}
                     nt=$(mktemp) && redis_conf_set_stream "$RC" requirepass "$pw" >"$nt" && put_back "$nt" "$RC"; record_password "redis(requirepass)" "$pw" ;;
        *) nt=$(mktemp) && redis_conf_set_stream "$RC" "$k" "$v" >"$nt" && put_back "$nt" "$RC" ;;
      esac
    done
    chown root:redis "$RC" 2>/dev/null; chmod 640 "$RC"
    service redis restart >/dev/null 2>&1; sleep 2
    pw=${pw:-$(redis_conf_get "$RC" requirepass)}
    if ! command -v redis-cli >/dev/null || REDISCLI_AUTH=$pw redis-cli -p "$(redis_conf_get "$RC" port)" ping 2>/dev/null | grep -q PONG; then rm -f "$t" "$t.bak"; return 0; fi
    echo "redis did not answer PING after the change; restoring $RC"; cp -p "$t.bak" "$RC"; [[ -n $oldu ]] && { if [[ -n $RUF ]]; then sysrc -f "$RUF" redis_user="$oldu"; else sysrc redis_user="$oldu"; fi; } >/dev/null
    service redis restart >/dev/null 2>&1; rm -f "$t" "$t.bak"; return 1
  }
  if (( ${#rtodo[@]} == 0 )); then ok "redis: local only, protected, password set, no debug/module commands, runs as redis"
  elif [[ ${REDIS_HARDEN:-yes} != [Nn][Oo] ]]; then fix "redis: $(printf '%s\n' "${rtodo[@]}" | cut -f1 | tr '\n' ' ')(restart, PING check, rollback)" redis_apply "${rtodo[@]}"; fi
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
    svc_restart_ok influxd restart; return 1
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
    echo "gitea did not come back with the new settings; restoring"; restore "$GI" "${gt_tmpl[@]}"; svc_restart_ok gitea restart; return 1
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
    echo "thttpd did not come back with the new settings; restoring $THF"; restore "$THF"; svc_restart_ok thttpd restart; return 1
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

section "Tor (TOR_FIX)"
# The same rules as on Linux (torrc_stream in lib/common.sh). tor --verify-config must accept the result; tor is
# restarted and the file restored if it does not come back. TOR_SOCKS_ALLOW: the networks the README lets in.
TF=$LE/tor/torrc
if [[ -f $TF && ${TOR_FIX,,} != no ]]; then
  tor_apply() {
    local t; t=$(mktemp) || return 1; torrc_stream "$TF" >"$t"
    if command -v tor >/dev/null && ! tor --verify-config -f "$t" >/dev/null 2>&1; then rm -f "$t"; echo "tor --verify-config refused the new settings"; return 1; fi
    rm -f "$t"; edit_with "$TF" torrc_stream "$TF" || return 1
    if svc_restart_ok tor restart; then return 0; fi
    echo "tor did not come back with the new settings; restoring $TF"; restore "$TF"; svc_restart_ok tor restart; return 1
  }
  ch=$(diff <(torrc_stream "$TF") "$TF" | grep -c '^<')
  if (( ch == 0 )); then ok "tor: safe logging, padding, no debugger, SafeSocks, no tunnel/open control port/foreign bridge"
  else
    diff <(torrc_stream "$TF") "$TF" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    fix "tor: $ch line(s) in $TF (verified, restarted; restored if it does not come back)" tor_apply
  fi
  [[ $(stat -f %Lp "$TF") =~ [2367][0-7]$|[0-7][2367]$ ]] && fix "chmod go-w $TF" chmod go-w "$TF"
fi

section "rsync daemon (RSYNC_HARDEN)"
# The same rules as on Linux (rsyncd_stream in lib/common.sh): system-folder modules (not in RSYNC_MODULES_KEEP) off,
# pre/post-xfer exec of a program from no package off, no module as root, use chroot / strict modes / transfer logging
# yes, RSYNC_HOSTS_ALLOW as "hosts allow", "list = no" (RSYNC_LIST). rsyncd is restarted and the file restored if it
# does not come back. The secrets files become root-owned 600 and the config not writable by others.
RSF=""; for f in "$LE/rsync/rsyncd.conf" "$LE/rsyncd.conf"; do [[ -f $f ]] && { RSF=$f; break; }; done
if [[ -n $RSF && ${RSYNC_HARDEN,,} != no ]] && reviewed rsyncd rsyncd; then
  rs_apply() {
    edit_with "$RSF" rsyncd_stream "$RSF" || return 1
    if svc_restart_ok rsyncd restart; then return 0; fi
    echo "rsyncd did not come back with the new settings; restoring $RSF"; restore "$RSF"; svc_restart_ok rsyncd restart; return 1
  }
  ch=$(diff <(rsyncd_stream "$RSF") "$RSF" | grep -c '^<')
  if (( ch == 0 )); then ok "rsyncd: no system-folder module, no foreign exec, no root module, chroot/strict/logging on, unlisted"
  else
    diff <(rsyncd_stream "$RSF") "$RSF" | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
    rs_dropped=$(diff <(rsyncd_stream "$RSF") "$RSF" | sed -n 's/^< # disabled by cp scripts (module offers a system folder): *\[\(.*\)\][[:space:]]*$/\1/p')
    fix "rsyncd: $ch line(s) in $RSF (system-folder modules off, foreign exec off, no root module, chroot/strict modes/transfer logging, list ${RSYNC_LIST:-no}, hosts allow ${RSYNC_HOSTS_ALLOW:-unchanged}); restart, rolled back if it does not come up" rs_apply
    while IFS= read -r mod; do
      [[ -n $mod ]] && end_warn "rsyncd: module [$mod] offers a system folder, so it is commented out - if the README needs it, add it to RSYNC_MODULES_KEEP and run again"
    done <<<"$rs_dropped"
  fi
  [[ -z $RSYNC_HOSTS_ALLOW ]] && info "RSYNC_HOSTS_ALLOW is not set - if the README names the network that may use rsync, set it (hosts allow)"
  m=$(file_mode "$RSF"); (( 8#$m & 8#022 )) && fix "chmod go-w $RSF (was $m)" chmod go-w "$RSF"
  while read -r sf; do
    [[ -f $sf ]] || continue
    m=$(file_mode "$sf"); [[ $m == 600 || $m == 400 ]] && [[ $(file_owner "$sf") == root ]] && continue
    fix "secrets file $sf: root-owned, mode 600 (was $m, $(file_owner "$sf"))" sh -c 'chown root "$1" && chmod 600 "$1"' _ "$sf"
  done < <(grep -Ei '^[[:space:]]*secrets file[[:space:]]*=' "$RSF" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]+$//' | sort -u)
fi

section "Mail and other servers (report only)"
if [[ -d /etc/mail ]]; then
  [[ -f /etc/mail/mailer.conf ]] && grep -Ev '^[[:space:]]*(#|$)' /etc/mail/mailer.conf | grep -Ev '/usr/libexec/(sendmail/sendmail|dma)|/usr/local/sbin/sendmail' |
    while IFS= read -r l; do report "/etc/mail/mailer.conf points mail programs somewhere unusual: $l"; done
  for f in /etc/mail/*.mc; do
    [[ -f $f ]] || continue
    grep -nE "^[^d]*FEATURE\(\`?(promiscuous_relay|relay_entire_domain|relay_hosts_only|accept_unresolvable_domains|loose_relay_check)" "$f" | while IFS= read -r l; do report "sendmail $f: $l (relays mail it should not)"; done
  done
  [[ -f /etc/mail/access ]] && grep -nE '^[^#]*RELAY' /etc/mail/access | grep -vE '^[0-9]+:(localhost|127\.0\.0\.1|::1|IPv6:::1)' | while IFS= read -r l; do report "/etc/mail/access relays for: $l"; done
fi
if [[ -f $LE/postfix/main.cf ]] && command -v postconf >/dev/null; then
  mn=$(postconf -h mynetworks 2>/dev/null); info "postfix mynetworks = $mn"
  [[ $mn =~ (0\.0\.0\.0/0|::/0|/[0-7]([[:space:],]|$)) ]] && report "postfix mynetworks is open ($mn) - an open relay; set it to 127.0.0.0/8 [::1]/128 with postconf -e"
fi
for F in /var/db/postgres/data*/pg_hba.conf; do
  [[ -f $F ]] && grep -nE '^[^#]*[[:space:]]trust([[:space:]]|$)' "$F" | while IFS= read -r l; do report "postgresql trusts without a password: $F:$l"; done
done
cp_done
