#!/usr/bin/env bash
# freebsd/120-updates.sh - periodic(8) security reports, package repository settings, freebsd-update and pkg upgrade.
# Runs last: updates are slow. Changes: periodic.conf security checks on (PERIODIC_FIX), base system updates
# (FREEBSD_UPDATE, asks), package upgrades (PKG_UPGRADE, asks; refused if a protected package would be removed).
# PKG_AUDIT lists packages with known vulnerabilities. The last security run output is shown for a person to read.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/lib/common.sh"
. "$HERE/lib/owned.sh"
. "$HERE/lib/services.sh"
. "$HERE/lib/updates.sh"
cp_init "UPDATES" "$@"
required_expand; keep_service_pkgs   # an upgrade that would remove the package of a required service is refused

# ---------- periodic ----------
section "periodic(8) daily security checks (/etc/periodic.conf)"
PERIODIC_WANT=(daily_status_security_enable security_status_chksetuid_enable security_status_chkmounts_enable
               security_status_chkuid0_enable security_status_passwdless_enable security_status_logincheck_enable
               security_status_neggrpperm_enable security_status_loginfail_enable security_status_kernelmsg_enable
               security_status_pkgaudit_enable security_status_pkg_checksum_enable daily_backup_passwd_enable
               security_status_chkportsum_enable)
yes_value "$(rc_get pf_enable 2>/dev/null)" && PERIODIC_WANT+=(security_status_pfdenied_enable)
yes_value "$(rc_get firewall_enable 2>/dev/null)" && PERIODIC_WANT+=(security_status_ipfwdenied_enable security_status_ipfwlimit_enable)
for k in "${PERIODIC_WANT[@]}"; do
  cur=$(periodic_get "$k" 2>/dev/null)
  # A check also has a period: "daily" by default, and with NO (or a word periodic does not know) it never runs.
  pk=${k%_enable}_period; per=""; bad_per=0
  if [[ $k == security_status_* ]] && per=$(periodic_get "$pk" 2>/dev/null); then
    case ${per,,} in daily) ;; weekly|monthly) report "$pk=$per: this check runs only ${per,,} (stock is daily)" ;; *) bad_per=1 ;; esac
  fi
  if (( bad_per )); then
    if [[ ${PERIODIC_FIX,,} == no ]]; then report "$pk=\"$per\": the check never runs (PERIODIC_FIX=no)"
    else fix "$pk=daily (was \"$per\": the check never ran)" periodic_set "$pk" daily; fi
  fi
  if [[ ${cur^^} == YES ]]; then (( bad_per )) || ok "$k=YES"; continue; fi
  if [[ ${PERIODIC_FIX,,} == no ]]; then report "$k=${cur:-unset} (PERIODIC_FIX=no)"; continue; fi
  fix "$k=YES in /etc/periodic.conf (was ${cur:-unset})" periodic_set "$k" YES
done
# daily_local / weekly_local / monthly_local: extra scripts periodic runs as root. Stock is /etc/<period>.local only;
# an entry that is not that and comes from no package runs as root every night (periodic.conf(5)), so it is dropped
# from the list. The script itself stays for 100-persistence.sh's checks and the forensics.
pkg_files_ready; pkgs_known=$?
for per in daily weekly monthly; do
  k=${per}_local; cur=$(periodic_get "$k" 2>/dev/null); keep=""; drop=""
  for e in $cur; do
    if [[ $e == "/etc/$per.local" || ( -e $e && $(is_pkg_file "$e" && echo y) == y ) ]]; then keep+="$e "
    else drop+="$e "; fi
  done
  [[ -z $drop ]] && continue
  if (( pkgs_known != 0 )); then report "periodic $k runs: $drop- the package list cannot be read, so it cannot be told whether they are packaged"; continue; fi
  report "periodic $k runs script(s) from no package as root: $drop"
  if [[ ${PERIODIC_FIX,,} == no ]]; then continue; fi
  if forensics_gate "edit $k"; then
    periodic_local_fix() { local f; for f in "${PERIODIC_FILES[@]:1}"; do [[ -f $f ]] && has_immutable_flag "$f" && clear_flags "$f"; done; periodic_set "$1" "$2"; }
    fix "$k=\"${keep% }\" (dropped ${drop% }: from no package)" periodic_local_fix "$k" "${keep% }"
  fi
done
# Process accounting (accton/lastcomm): a record of every command run; stock FreeBSD ships it off.
acct_on() { rc_set accounting_enable YES || return 1; service accounting onestart >/dev/null 2>&1 || service accounting start >/dev/null 2>&1; return 0; }
cur=$(rc_get accounting_enable 2>/dev/null)
if [[ ${cur^^} == YES ]]; then ok "accounting_enable=YES (process accounting)"
elif [[ ${ACCOUNTING,,} == no ]]; then report "process accounting is off (accounting_enable=${cur:-unset}; ACCOUNTING=no)"
else fix "accounting_enable=YES and start process accounting (was ${cur:-unset})" acct_on; fi
for k in daily_output daily_status_security_output weekly_output monthly_output; do
  v=$(periodic_get "$k" 2>/dev/null); info "$k = ${v:-(empty)}"
  # An address with a domain sends the security reports (failed logins, setuid changes) off this machine; stock is
  # root. PERIODIC_MAIL_KEEP="yes" keeps an outside address the README asks for.
  if [[ $v == *@* && ${PERIODIC_MAIL_KEEP:-no} != [Yy][Ee][Ss] ]]; then
    fix "periodic.conf: $k=root (was $v: the reports were mailed off this machine)" periodic_set "$k" root
  elif [[ $v == /dev/null ]]; then
    if [[ ${PERIODIC_FIX,,} == no ]]; then report "$k=/dev/null: those reports are thrown away (stock is root)"
    else fix "periodic.conf: $k=root (was /dev/null: the reports were thrown away)" periodic_set "$k" root; fi
  fi
  for f in "${PERIODIC_FILES[@]:1}"; do
    if sh_get "$f" "$k" >/dev/null 2>&1 && [[ -z $(sh_get "$f" "$k") ]]; then report "$f sets $k empty - those reports go nowhere (stock is root)"; fi
  done
done
if grep -Eq '^[^#]*periodic[[:space:]]+daily' /etc/crontab 2>/dev/null; then
  ok "/etc/crontab runs periodic daily"
else report "/etc/crontab does not run 'periodic daily' - the security reports never run (stock line: 1 3 * * * root periodic daily)"; fi

section "Latest periodic security output (read it: setuid changes, failed logins, pf blocks, UID 0 accounts)"
so=$(periodic_get daily_status_security_output 2>/dev/null); so=${so:-$(periodic_get daily_output 2>/dev/null)}; so=${so:-root}
if [[ $so == /dev/null ]]; then info "the reports went to /dev/null - there is no output to show"
elif [[ $so == /* ]]; then
  if [[ -s $so ]]; then tail -n 80 "$so" | sed 's/^/      /' | tee -a "$CP_LOG"; else info "$so is empty or missing - periodic has not run since it was set"; fi
else
  mb=/var/mail/$so; [[ $so == *@* ]] && mb=""
  if [[ -n $mb && -s $mb ]]; then
    out=$(mbox_last_message "$mb" 'security run output')
    if [[ -n $out ]]; then
      printf '%s\n' "$out" | grep -v '^[[:space:]]*$' | head -n 120 | sed 's/^/      /' | tee -a "$CP_LOG"
      report "read the security run output above (from $mb) for planted SUID files, UID 0 accounts and failed logins"
    else info "no 'security run output' message in $mb yet"; fi
  else info "no local mailbox for '$so' - periodic security output is not readable here (run: periodic security, as root, to see it now)"; fi
fi
for f in /var/log/daily.log /var/log/weekly.log /var/log/monthly.log; do [[ -s $f ]] && info "$f exists ($(wc -l <"$f" | tr -d ' ') lines)"; done

# ---------- mirrors that do not answer, and the time limit ----------
# A mirror whose name or address does not answer makes every fetch wait pkg's long default timeouts. So every pkg call that
# goes on the network has short ones (pkg_net), the network part of this step (catalogues, base and package downloads,
# the vulnerability list) gets UPDATE_MAX_MIN minutes in all (net_run), and first each repository host gets a test download
# of its meta file, 10 seconds at most. One that fails is replaced for this run by its second mirror (when that answers the
# same test), or its repositories are switched off, in a temporary copy of the repository files (pkg -R): the files under
# /etc/pkg and /usr/local/etc/pkg stay as they are. Nothing that installs runs under the limit.
MIRRORS_BUILTIN=(pkg.freebsd.org=pkgmir.geo.freebsd.org)
pkg_url_fill() { # URL: as pkg fetches it: without "pkg+", with ABI, VERSION_MAJOR, VERSION_MINOR and ARCH filled in
  local u=${1#pkg+} abi maj min arch
  abi=$(pkg config abi 2>/dev/null); maj=${abi#*:}; maj=${maj%%:*}; arch=${abi##*:}
  min=$(freebsd-version -u 2>/dev/null); min=${min#*.}; min=${min%%[!0-9]*}
  u=${u//\$\{ABI\}/$abi}; u=${u//\$\{VERSION_MAJOR\}/$maj}; u=${u//\$\{VERSION_MINOR\}/$min}; u=${u//\$\{ARCH\}/$arch}
  echo "$u"
}
pkg_meta_test() { # URL: 0 when its meta.conf (else meta.txz) comes within 10 s; else the reason on stdout
  local t0 f o rc=1 left h; t0=$(date +%s)
  for f in meta.conf meta.txz; do
    left=$(( 10 - ($(date +%s) - t0) )); (( left > 0 )) || { rc=124; break; }
    o=$(timeout -k 2 "$left" fetch -q -T "$left" -o "$PKG_MDIR/meta" "${1%/}/$f" 2>&1); rc=$?
    (( rc == 0 )) && return 0
    (( rc == 124 || rc == 137 )) && break
  done
  h=${1#*://}; net_why "$o" "$rc" "${h%%/*}"; return 1
}
pkg_mirrors_check() {
  command -v fetch >/dev/null || { info "no fetch: the package mirrors are not tested first"; return 0; }
  PKG_MDIR=$(mktemp -d) || return 0
  local tag url sig uf sf fp u h hr sec why why2 seen=" " m=""; local -A R=()
  while IFS=$'\t' read -r tag url sig uf sf fp; do
    [[ -n $tag ]] || continue
    u=$(pkg_url_fill "$url"); [[ $u =~ ^https?:// ]] || continue
    h=${u#*://}; h=${h%%/*}; h=${h,,}
    if [[ $seen != *" $h "* ]]; then
      seen+="$h "; R[$h]=""
      if ! why=$(pkg_meta_test "$u"); then
        sec=$(second_mirror "$h")
        if [[ -n $sec ]] && why2=$(pkg_meta_test "$(url_swap "$u" "$h" "$sec")"); then
          info "mirror $h did not answer in 10 s ($why); using $sec for this run"; R[$h]=$sec
        else
          report "mirror $h did not answer in 10 s ($why)$([[ -n $sec ]] && echo "; nor did $sec ($why2)" || echo "; no second mirror is known (UPDATE_SECOND_MIRRORS)"): its repositories are left out of this run"
          R[$h]=-
        fi
      fi
    fi
    hr=${url#pkg+}; hr=${hr#*://}; hr=${hr%%/*}
    case ${R[$h]} in
      "") ;;
      -) m+="\"$tag\": { enabled: no }"$'\n' ;;
      *) m+="\"$tag\": { url: \"$(url_swap "${url#pkg+}" "$hr" "${R[$h]}")\", mirror_type: \"none\" }"$'\n' ;;
    esac
  done < <(pkg_repo_state "${REPO_FILES[@]}")
  PKG_MIRRORS=$m
}

# ---------- package repository settings ----------
section "Package repositories and update servers"
REPO_FILES=(); for f in /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf; do [[ -f $f ]] && REPO_FILES+=("$f"); done   # REPOS_DIR of pkg.conf(5)
net_limit_start; pkg_mirrors_check
fix_os_sources
for f in "${REPO_FILES[@]}"; do grep -Ev '^[[:space:]]*(#|$)' "$f" | sed "s|^|      $f: |" | tee -a "$CP_LOG"; done
while IFS=$'\t' read -r tag url sig uf sf fp; do
  [[ -n $tag ]] || continue
  pkg_repo_freebsd_url "$url" || report "$uf: the repository $tag is not pkg.FreeBSD.org ($url) - is it in the README?"
  [[ $sig == none ]] || continue
  # fix_os_sources above has dealt with a plain signature_type line in the usual files. Here: no such line at all (the
  # default is NONE), another spelling of the key, another file in /etc/pkg.
  [[ $sf == /etc/pkg/FreeBSD.conf || $sf == /usr/local/* ]] && grep -Eq '^[^#]*signature_type[[:space:]]*[:=][[:space:]]*"?none' "$sf" && continue
  if [[ ${APT_SAFE_FIX,,} == no ]] || ! pkg_repo_freebsd_url "$url"; then report "$sf: packages of the repository $tag are not checked for a signature (signature_type is none or not set, and none is the default)"; continue; fi
  keys=""; [[ $fp == yes ]] || { keys=$(pkg_repo_keys "$tag" "$url"); }
  fix "$sf: packages of the repository $tag are checked for a signature again (signature_type was none or not set)" pkg_repo_sig_fix "$sf" "$tag" "$keys"
done < <(pkg_repo_state "${REPO_FILES[@]}")
if [[ -f /usr/local/etc/pkg.conf ]]; then
  grep -Ei '^[[:space:]]*(PACKAGESITE|SIGNATURE_TYPE|FINGERPRINTS|PKG_ENV|REPOS_DIR|ABI)[[:space:]]*[:=]' /usr/local/etc/pkg.conf | while IFS= read -r l; do report "/usr/local/etc/pkg.conf changes where or how packages are fetched: $l"; done
fi
FU=/etc/freebsd-update.conf
if [[ -f $FU ]]; then
  sv=$(awk '$1=="ServerName"{print $2}' "$FU"); kp=$(awk '$1=="KeyPrint"{print $2}' "$FU")
  [[ $sv == update.FreeBSD.org || -z $sv ]] && ok "freebsd-update ServerName $sv" || report "$FU: ServerName is $sv (stock: update.FreeBSD.org)"
  [[ -f /var/db/etcupdate/current/etc/freebsd-update.conf ]] && ! cmp -s /var/db/etcupdate/current/etc/freebsd-update.conf "$FU" && report "$FU differs from the stock file (KeyPrint $kp) - diff /var/db/etcupdate/current$FU $FU"
fi

# ---------- base system ----------
section "Base system version and freebsd-update"
kv=$(freebsd-version -k 2>/dev/null); rv=$(freebsd-version -r 2>/dev/null || uname -r); uv=$(freebsd-version -u 2>/dev/null)
info "installed kernel $kv, running kernel $rv, userland $uv"
[[ -n $kv && $kv != "$rv" ]] && report "the installed kernel ($kv) is not the running one ($rv) - a reboot is needed to finish updates (reboot only when the team agrees)"
if is_pkgbase; then
  info "the base system is installed as packages (pkgbase): base updates come with pkg upgrade below, not freebsd-update"
elif ! command -v freebsd-update >/dev/null; then
  report "freebsd-update is missing"
elif [[ $uv != *-RELEASE* ]]; then
  report "userland $uv is not a -RELEASE: freebsd-update only updates releases; update from source or pkgbase by hand"
else
  fu() { env PAGER=cat freebsd-update --not-running-from-cron "$@"; }
  fu_all() {
    net_run env PAGER=cat freebsd-update --not-running-from-cron fetch || return 1     # the download, under the time limit
    if fu updatesready; then fu install || return 1; else echo "no base updates to install"; fi
    return 0
  }
  if fu updatesready >/dev/null 2>&1; then info "base updates are already downloaded and ready (freebsd-update install)"; fi
  if [[ ${FREEBSD_UPDATE,,} == no ]]; then report "base system updates are not installed by these scripts (FREEBSD_UPDATE=no) - by hand: freebsd-update fetch install"
  elif ! is_apply; then would "freebsd-update fetch, then install the base security patches (asks first; several minutes)"
  elif confirm "Run freebsd-update fetch and install now? It can take several minutes."; then
    info "running freebsd-update fetch / install (output in the log)..."
    fix "freebsd-update fetch and install" fu_all
    (( NET_LATE )) && end_red "NOT UPDATED: the base system: freebsd-update fetch did not finish within UPDATE_MAX_MIN=$UPDATE_MAX_MIN minutes and was stopped (slow or dead mirror); run freebsd-update fetch install again later"
    nk=$(freebsd-version -k 2>/dev/null); [[ $nk != "$(uname -r)" ]] && report "the new kernel $nk is installed but not running: reboot to finish (only when the team agrees)"
    command -v sshd >/dev/null && { "$(ssh_prog)" -t 2>>"$CP_LOG" || err "sshd -t fails after the update - check $(ssh_conf)"; }
  fi
fi

# ---------- packages ----------
section "Package upgrades (pkg)"
if ! pkg -N >/dev/null 2>&1; then
  report "pkg is not bootstrapped (pkg -N fails) - no packages are managed with pkg here"
else
  pkg_net update -q >>"$CP_LOG" 2>&1 || { (( NET_LATE )) || report "pkg update failed (no network, or a bad repository config - see the log)"; }
  plan=""; (( NET_LATE )) || plan=$(pkg_net upgrade -n 2>/dev/null | pkg_plan_parse)
  nup=$(awk -F'\t' 'NF && $1 != "REMOVED"' <<<"$plan" | grep -c .)
  mapfile -t gone < <(awk -F'\t' '$1=="REMOVED"{print $2}' <<<"$plan")
  bad=(); for p in "${gone[@]}"; do [[ -n $p ]] && is_protected_pkg "$p" && bad+=("$p"); done
  if (( NET_LATE )); then end_red "NOT UPDATED: the packages: the package catalogue did not come within UPDATE_MAX_MIN=$UPDATE_MAX_MIN minutes (slow or dead mirror); nothing upgraded - pkg update and pkg upgrade again later"
  elif [[ -z $plan ]]; then ok "every package is up to date"
  else
    info "pkg upgrade would change $nup package(s)$( (( ${#gone[@]} )) && echo " and REMOVE: ${gone[*]}")"
    if (( ${#bad[@]} )); then err "pkg upgrade would remove protected package(s) ${bad[*]} - not run; upgrade packages one at a time (pkg upgrade NAME)"
    elif [[ ${PKG_UPGRADE,,} == no ]]; then report "$nup package update(s) pending (PKG_UPGRADE=no) - by hand: pkg upgrade"
    elif ! is_apply; then would "install $nup package update(s) with pkg upgrade -y (asks first; can take 10-30 minutes)"
    elif confirm "Install $nup package update(s) now? It can take 10-30 minutes; do it last."; then
      # The downloads under the time limit (-F), then the install from them without the network (-U) and without a limit.
      info "downloading, then running pkg upgrade -y (output in the log)..."
      if ! ASSUME_ALWAYS_YES=yes pkg_net upgrade -F -y >>"$CP_LOG" 2>&1; then
        if (( NET_LATE )); then end_red "NOT UPDATED: $nup package update(s): the downloads did not finish within UPDATE_MAX_MIN=$UPDATE_MAX_MIN minutes (slow or dead mirror); nothing installed - pkg upgrade again later"
        else err "pkg upgrade could not download the packages (see the log)"; fi
      elif pkg_ro; env ASSUME_ALWAYS_YES=yes pkg "${PKG_RO[@]}" upgrade -y -U >>"$CP_LOG" 2>&1; then pkg_sums_forget; changed "installed $nup package update(s)"
      else pkg_sums_forget; err "pkg upgrade failed (see the log)"; fi
    fi
  fi
  if [[ ${PKG_AUDIT,,} != no ]]; then
    aud=""; (( NET_LATE )) || aud=$(pkg_net audit -F 2>&1)
    mapfile -t vul < <(pkg_audit_parse <<<"$aud")
    if (( NET_LATE )); then report "pkg audit -F was not run or was stopped: the time limit of the network part (UPDATE_MAX_MIN=$UPDATE_MAX_MIN) is used up"
    elif (( ${#vul[@]} )); then
      for p in "${vul[@]}"; do report "package with a known vulnerability: $p (pkg audit; upgrade it, or delete it if the README does not need it)"; done
    elif grep -q 'is vulnerable' <<<"$aud"; then report "pkg audit reports vulnerabilities - see the log"; printf '%s\n' "$aud" >>"$CP_LOG"
    elif grep -qiE 'unable|fail|error' <<<"$aud"; then report "pkg audit -F could not fetch the vulnerability database (network?)"
    else ok "pkg audit: no installed package has a known vulnerability"; fi
  fi
fi

# ---------- required services, once more ----------
# This module runs last: an upgrade or an earlier step can leave a required service stopped, and what kept one down (a
# settings file it refused) may have been put right after 50-services.sh.
section "Required services after all steps"
down=0
inetd_first
for s in "${REQUIRED_SERVICES[@]}"; do
  k=$(svc_key "$s"); svc_exists "$k" || { svc_exists "$s" && k=$s; } || continue
  svc_running "$k" && continue
  from_inetd "$s" && continue
  svc_enabled "$k" && svc_blind "$k" && continue
  down=1
  if ! on REQUIRED_SERVICES_START; then report "required service $k is not running - service $k start"; continue; fi
  lpd_spool_dirs "$k"
  fix "start required service $k (it was not running after all steps)" start_required "$k" "$(svc_rcvar "$k")"
  is_apply && sleep 2 && ! svc_running "$k" && report "required service $k is still not running - read /var/log/messages and start it by hand: service $k start"
done
(( down )) || ok "every required service is running"
[[ -n $PKG_MDIR ]] && rm -rf -- "$PKG_MDIR"
cp_done
