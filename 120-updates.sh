#!/usr/bin/env bash
# 120-updates.sh - automatic update settings and installing updates. Catalog: "Updates & auto-updates".
# Runs last: the full upgrade takes a long time. The keys give these settings as GUI steps only, so the
# file-level equivalents used here are standard Ubuntu configuration that has NOT been checked against the scorer.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "UPDATES" "$@"

AUTO=/etc/apt/apt.conf.d/20auto-upgrades
# apt's settings files in the order apt reads them: /etc/apt/apt.conf comes last, so what it says wins.
apt_conf_files() { local f; for f in /etc/apt/apt.conf.d/* /etc/apt/apt.conf; do [[ -f $f ]] && ! is_protected_path "$f" && echo "$f"; done; }
apt_conf_last() { # TEXT: added where apt reads it last, for a value the other files still overrule
  local f=/etc/apt/apt.conf
  if [[ -e $f ]]; then backup_file "$f"; nl_end "$f"; else install -m 644 /dev/null "$f"; fi
  printf '%s\n' "$1" >>"$f"; echo "added to $f: $1"
}
periodic_get() { apt-config dump 2>/dev/null | awk -F'"' -v k="apt::periodic::${1,,} " 'index(tolower($0),k)==1 {print $2}'; }
periodic_set() { # key value: in every file that sets it (full name or { } block), then the value apt ends up with is read again
  local k="APT::Periodic::$1" v=$2 f pre='(^|[[:space:]{;"]|Periodic::)' re
  [[ $1 == Enable ]] && pre='(Periodic::)'      # in a block "Enable" could belong to something else
  re="(${pre}$1\"?[[:space:]]+)(\"[^\"]*\"|[0-9a-z]+)"
  while IFS= read -r f; do
    grep -qi periodic "$f" && grep -Ev '^[[:space:]]*(//|#)' "$f" | grep -Eqi "$re" || continue
    backup_file "$(readlink -f "$f")"; sed -E -i --follow-symlinks "/^[[:space:]]*(\\/\\/|#)/! s/$re/\\1\"$v\"/Ig" "$f"
  done < <(apt_conf_files)
  if ! grep -Eqi "^[[:space:]]*${k}[[:space:]]" "$AUTO" 2>/dev/null; then
    backup_file "$AUTO"; nl_end "$AUTO"; printf '%s "%s";\n' "$k" "$v" >>"$AUTO"
  fi
  [[ $(periodic_get "$1") == "$v" ]] || apt_conf_last "$k \"$v\";"
  [[ $(periodic_get "$1") == "$v" ]]
}
want_periodic() { # key source
  local cur; cur=$(periodic_get "$1")
  if [[ $cur == 1 ]]; then ok "APT::Periodic::$1 = 1 (daily)"
  else fix "APT::Periodic::$1 \"1\" (was ${cur:-not set}) [$2]" periodic_set "$1" 1; fi
}

section "Automatic update checks (apt)"
want_periodic Update-Package-Lists "file behind 'check for updates: Daily'; needs testing against the scorer"
want_periodic Unattended-Upgrade "Ubuntu documentation; not in the keys"
# "APT::Periodic::Enable 0" switches every periodic job off, whatever the two values above say.
cur=$(periodic_get Enable)
if [[ $cur =~ ^(0|false|no|off)$ ]]; then fix "APT::Periodic::Enable \"1\" (was $cur: no automatic update job runs at all) [apt.systemd.daily]" periodic_set Enable 1; fi
# The two timers that start those jobs.
apt_timer_on() { systemctl unmask "$1" "${1%.timer}.service"; systemctl unmask --runtime "$1" "${1%.timer}.service"; systemctl enable --now "$1"; }
for t in apt-daily.timer apt-daily-upgrade.timer; do
  st=$(systemctl is-enabled "$t" 2>/dev/null | head -1)
  ss=$(systemctl is-enabled "${t%.timer}.service" 2>/dev/null | head -1)      # normally "static"
  case $st in
    disabled|masked|masked-runtime) fix "systemctl enable --now $t (was $st: automatic updates never start)" apt_timer_on "$t" ;;
    enabled) [[ $ss == masked* ]] && { fix "systemctl unmask ${t%.timer}.service (was $ss: $t is on but could start nothing)" apt_timer_on "$t"; continue; }
             ok "$t is enabled" ;;
  esac
done

if (( IS_MINT )); then
  section "Linux Mint Update Manager (phase 2 - untested)"
  if systemctl is-enabled --quiet mintupdate-automation-upgrade.timer 2>/dev/null; then
    ok "Update Manager automatic upgrades are enabled"
  elif command -v mintupdate-automation >/dev/null; then
    fix "mintupdate-automation upgrade enable [command behind 'Apply updates automatically'; UNTESTED]" mintupdate-automation upgrade enable
  else
    report "do this by hand: Update Manager > Edit > Preferences > Automation > Apply updates automatically"
  fi
  report "also by hand: Update Manager > Edit > Preferences > Options/Automation > 'Refresh the list of updates automatically' (one key scored this by name)"
  report "if Update Manager says 'Your APT configuration is corrupt': click OK, Restore the default settings, OK - needed before any update can score"
fi

section "Package sources"
fix_os_sources
mapfile -t SRC < <(src_active)
(( ${#SRC[@]} )) || report "no active package sources found at all - updates cannot work; restore them in Software & Updates / Software Sources"
printf '%s\n' "${SRC[@]}" | awk -F'\t' '$2 ~ /-security/ && $1 !~ /esm[.]ubuntu[.]com/ || $1 ~ /debian-security/ { f = 1 } END { exit !f }' || report "no '-security' source is enabled - turn on 'Important security updates' in Software & Updates"
printf '%s\n' "${SRC[@]}" | awk -F'\t' '$2 ~ /-updates/ { f = 1 } END { exit !f }' || report "no '-updates' source is enabled - turn on 'Recommended updates' in Software & Updates (Debian: add the bookworm-updates suite)"
[[ $OS_ID == debian ]] && grep -rqE '^[[:space:]]*deb[[:space:]]+cdrom:' /etc/apt/sources.list 2>/dev/null && report "/etc/apt/sources.list still has the installer's 'deb cdrom:' line - comment it out or apt-get update fails"
APT_OFFICIAL='https?://([a-z0-9.-]+[.])?(debian[.]org|ubuntu[.]com|linuxmint[.]com)(/|[[:space:]]|$)'
APT_KNOWN='^https?://([a-z0-9.-]+[.])?(debian[.]org|ubuntu[.]com|linuxmint[.]com|launchpad[.]net|launchpadcontent[.]net|canonical[.]com|mozilla[.]org|mozilla[.]net|google[.]com)(:[0-9]+)?(/|$)'
# The release names this machine is (Mint has its own and Ubuntu's). A source of the distribution for another release
# would replace the base system bit by bit.
read -ra CODES <<<"$(. /etc/os-release; echo "${VERSION_CODENAME:-} ${UBUNTU_CODENAME:-} ${DEBIAN_CODENAME:-}")"
WRONG_SUITES=(); seen=" "
for l in "${SRC[@]}"; do
  IFS=$'\t' read -r u suite f <<<"$l"
  if ! grep -Eqi "$APT_KNOWN" <<<"$u"; then [[ $seen == *" $u "* ]] || report "third-party package source (is it in the README?): $u $suite ($f)"; seen+="$u "; fi
  grep -Eqi "^$APT_OFFICIAL" <<<"$u" && (( ${#CODES[@]} )) || continue
  b=${suite%%[-/]*}; in_list "$b" "${CODES[@]}" stable oldstable oldoldstable "" && continue      # stable...: see base_foreign
  # Mint's point releases on the same Ubuntu base share their packages: an image moved on from 21.1 to 21.3 is fine.
  case " ${CODES[*]} " in
    *' jammy '*) [[ $b =~ ^(vanessa|vera|victoria|virginia)$ ]] && continue ;;
    *' noble '*) [[ $b =~ ^(wilma|xia|zara|zena)$ ]] && continue ;;
  esac
  in_list "$suite" "${WRONG_SUITES[@]}" && continue
  WRONG_SUITES+=("$suite"); report "$f: $u $suite is for another release than this one (${CODES[*]}) - comment it out before any update, unless the README asks for it"
done
# apt settings that accept unsigned packages, repositories without a signature or any https certificate: whoever sits
# on the network path can then install anything. Turned back in every file that sets them. Option APT_SAFE_FIX.
# Any of apt's words for yes counts (APT_YES), and each of the four options.
APT_OPT="(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)"
APT_OPT_RE="^[[:space:]]*deb.*\\[([^]]*[[:space:]])?$APT_OPT=$APT_YES([[:space:]]|\\])"
# trusted=yes on an official mirror: only the option goes, the source stays (its key is installed with the system).
list_untrust() { backup_file "$(readlink -f "$1")"; sed -E -i --follow-symlinks "\\~^[[:space:]]*deb.*$APT_OFFICIAL~I { s/$APT_OPT=$APT_YES([[:space:]]+|(\\]))/\\4/Ig; s/\\[[[:space:]]*\\][[:space:]]*//; s/[[:space:]]+\\]/]/ }" "$1"; }
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
  [[ -f $f ]] || continue
  grep -Ei "$APT_OPT_RE" "$f" | grep -Eqi "$APT_OFFICIAL" || continue
  if [[ ${APT_SAFE_FIX,,} == no ]]; then report "$f: an official source with apt's checks turned off (trusted=yes)"
  else fix "$f: take trusted=yes off the official source (apt checks its signature again)" list_untrust "$f"; fi
done
# The same in the newer .sources format (Trusted: yes): an official source loses the option, any other is switched off.
# Official: every address of the stanza is. An option's value on the next line goes with it.
deb822_stream() {
  awk -v off="^$APT_OFFICIAL" -v opt="^$APT_OPT\$" -v yes="^$APT_YES\$" -v no="^$APT_NO\$" "$APT_STANZA_AWK"'
    function flush(   i, m, a, bad, official, en, done) {
      parse(); m = split(val("uris"), a, " "); official = m > 0
      for (i = 1; i <= m; i++) if (a[i] !~ off) official = 0
      for (i in V) if (i ~ opt && val(i) ~ yes) bad = 1
      en = val("enabled") ~ no
      for (i = 1; i <= n; i++) {
        if (bad && !en && F[i] ~ opt && val(F[i]) ~ yes) {
          print "# disabled by cp scripts: " L[i]
          if (!official && !done) { print "Enabled: no"; done = 1 }
          continue
        }
        if (bad && !en && !official && F[i] == "enabled") continue
        print L[i]
      }
      n = 0
    }
    /^[ \t\r]*$/ { flush(); print; next }
    { L[++n] = $0 }
    END { flush() }' "$1"
}
for f in /etc/apt/sources.list.d/*.sources; do
  [[ -f $f ]] || continue
  [[ -n $(deb822_stream "$f" | diff - <(awk 1 "$f")) ]] || continue
  if [[ ${APT_SAFE_FIX,,} == no ]]; then report "$f: package source with apt's checks turned off (Trusted: yes)"
  else fix "$f: package source with apt's checks turned off (Trusted: yes; an unknown source is switched off, an official one is checked again)" edit_file_with "$f" deb822_stream "$f"; fi
done
# A source that switches off apt's signature check (trusted=yes / allow-insecure) and is not an official mirror:
# commented out. It lets anyone who controls that host install packages. Option PERSIST_FIX.
while IFS= read -r -d '' f; do
  grep -Ei "$APT_OPT_RE" "$f" | grep -Eivq "$APT_OFFICIAL" || continue   # official mirrors: above
  if [[ ${PERSIST_FIX,,} == no ]]; then report "$f: package source with apt's checks turned off"; continue; fi
  src_off() { backup_file "$1"; sed -E -i "\\~$APT_OFFICIAL~I! s/$APT_OPT_RE.*\$/# disabled by cp scripts: &/I" "$1"; }
  fix "$f: comment out the package source with apt's signature checks turned off (trusted=yes)" src_off "$f"
done < <(find /etc/apt/sources.list /etc/apt/sources.list.d -maxdepth 1 -type f -name '*.list' -print0 2>/dev/null)
# apt.conf settings that switch the signature checks off for every source: APT::Get::AllowUnauthenticated installs
# packages apt cannot authenticate, Acquire::AllowInsecureRepositories / AllowDowngradeToInsecureRepositories use
# repositories without a valid signature, and Acquire::Check-Valid-Until "false" accepts a replayed old index.
# A "true" (or "false" for Check-Valid-Until) is commented out with //; apt's default is the safe value. A line that holds
# more than this one setting is left to the next step, which changes only the value.
APT_UNSAFE_RE='^[[:space:]]*(APT::Get::AllowUnauthenticated|Acquire::AllowInsecureRepositories|Acquire::AllowDowngradeToInsecureRepositories|Acquire::AllowWeakRepositories)[[:space:]]+"?'"$APT_YES"'"?[[:space:]]*;[[:space:]]*((//|#).*)?$'
nopt=0
for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
  [[ -f $f ]] || continue
  grep -Eqi "$APT_UNSAFE_RE" "$f" || continue
  nopt=$((nopt+1))
  if [[ ${PERSIST_FIX,,} == no ]]; then report "$f: apt setting that turns signature checks off: $(grep -Ei "$APT_UNSAFE_RE" "$f" | head -1)"; continue; fi
  aconf_off() { backup_file "$1"; sed -E -i "\\~$APT_UNSAFE_RE~I s|^|// disabled by cp scripts (signature checks): |" "$1"; }
  fix "$f: comment out the apt setting that turns signature checks off ($(grep -Eio 'Allow[A-Za-z]+' <(grep -Ei "$APT_UNSAFE_RE" "$f") | sort -u | tr '\n' ' '))" aconf_off "$f"
done

# The same options inside a { } block, and certificate checks switched off (Verify-Peer, Verify-Host). Option APT_SAFE_FIX.
APT_OPEN='(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|AllowWeakRepositories)("?[[:space:]]+"?)'"$APT_YES"'("|;|[[:space:]]|$)'
APT_NOVERIFY='(Verify-Peer|Verify-Host)("?[[:space:]]+"?)'"$APT_NO"'("|;|[[:space:]]|$)'
apt_opts_safe() { backup_file "$1"; sed -E -i "/^[[:space:]]*(\\/\\/|#)/! { s/$APT_OPEN/\\1\\2false\\4/Ig; s/$APT_NOVERIFY/\\1\\2true\\4/Ig }" "$1"; }
while IFS= read -r f; do
  l=$(grep -Ev '^[[:space:]]*(//|#)' "$f" | grep -Eiv "$APT_UNSAFE_RE" | grep -Eio "$APT_OPEN|$APT_NOVERIFY" | tr '\n' ';')
  [[ -n $l ]] || continue
  nopt=$((nopt+1))
  if [[ ${APT_SAFE_FIX,,} == no ]]; then report "$f turns off apt's checks: $l"
  else fix "$f: apt's signature and certificate checks back on (was: $l)" apt_opts_safe "$f"; fi
done < <(apt_conf_files)
(( nopt )) || ok "no apt setting accepts unsigned packages or unverified servers"
while IFS= read -r l; do report "apt setting to check: $l"; done < <(apt-config dump 2>/dev/null | grep -Ei '^Acquire::(https?::(.*::)?Proxy|Check-Valid-Until) ' | grep -Evi '""|Check-Valid-Until "(true|1|yes)"')

# APT pins with a negative Pin-Priority keep a package from ever being installed or updated, which is how an intruder
# stops security fixes. Such stanzas are commented out unless the README keeps the pin for a package they name
# (APT_PIN_KEEP). Priorities 1-99 on the distribution's own source, a version pin above 500 and "a=now" do the same to
# an installed package: next section, with the apt-mark holds.
# A package the README requires (or that provides a required service) keeps its hold or pin: somebody may have fixed its
# version on purpose, and releasing it would upgrade it in this same run. It is reported.
# REQ_PATS: the packages the README names, those that provide a required service, also when they are not named like it, and
# the owner of its unit file. Collected once: a pin on "lib*" asks for a thousand packages.
REQ_PATS=("${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}")
for e in "${REQUIRED_SERVICES[@]}"; do
  read -ra ps <<<"$(svc_packages "$e")"; REQ_PATS+=("${ps[@]}")
  case $(svc_key "$e") in
    postgresql*) REQ_PATS+=(postgresql 'postgresql-*') ;;
    docker*|containerd*) REQ_PATS+=(docker.io 'docker-ce*' containerd containerd.io) ;;
    dovecot*) REQ_PATS+=('dovecot-*') ;;
    nfs*) REQ_PATS+=(nfs-kernel-server nfs-common) ;;
    cups) REQ_PATS+=(cups 'cups-*') ;;
    proftpd*) REQ_PATS+=('proftpd*') ;;
    redis*) REQ_PATS+=(redis 'redis-*') ;;
    exim*) REQ_PATS+=('exim4*') ;;
    wg-quick*|wireguard*) REQ_PATS+=(wireguard 'wireguard-*') ;;
  esac
  f=$(systemctl show -p FragmentPath --value "$e" 2>/dev/null | head -1)
  [[ -n $f && -f $f ]] && f=$(pkg_owner "$f") && REQ_PATS+=("$f")
done
readme_pkg() {
  local p=${1%%:*} x
  case ${p,,} in sudo) return 1 ;; *ccs*|*cyberpatriot*|*bluefire*) return 0 ;; esac
  # shellcheck disable=SC2053
  for x in "${REQ_PATS[@]}"; do [[ $p == $x ]] && return 0; done
  return 1
}
# Packages these scripts install when they are missing: a pin that refuses them keeps the machine without them.
PIN_TOOLS=(unattended-upgrades ufw auditd rsyslog apparmor apparmor-utils libpam-pwquality "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}")
INSTALLED=$(dpkg-query -W -f='${Package}\t${Status}\n' 2>/dev/null | awk -F'\t' '$2 ~ /ok installed/ { print $1 }' | sort -u)
pin_stanzas() { # FILE -> "start end packages pin priority" (tabs, "-" = none) of each stanza; field names in any letter case
  awk '
    function t(v) { gsub(/[ \t\r]+/, " ", v); sub(/^ /, "", v); sub(/ $/, "", v); return v == "" ? "-" : v }
    function out() { if (s) printf "%d\t%d\t%s\t%s\t%s\n", s, last, t(V["package"]), t(V["pin"]), t(V["pin-priority"]); split("", V); s = 0; k = "" }
    /^[ \t\r]*$/ { out(); next } /^[ \t]*#/ { next }
    { if (!s) s = NR; last = NR }
    /^[ \t]/ && k != "" { V[k] = V[k] " " $0; next }
    { i = index($0, ":"); k = tolower(substr($0, 1, i - 1)); V[k] = substr($0, i + 1) }
    END { out() }' "$1"
}
pin_pkgs() { # NAME... of a Package: field -> the installed packages they mean (names, globs, /regex/, src:name)
  local n p
  for n; do
    case $n in
      /*/) n=${n#/}; grep -E -- "${n%/}" <<<"$INSTALLED" 2>/dev/null ;;
      src:*) dpkg-query -W -f='${source:Package}\t${Package}\n' 2>/dev/null | awk -F'\t' -v s="${n#src:}" '$1 == s { print $2 }' | grep -xF -- "$INSTALLED" ;;
      *) # shellcheck disable=SC2053
         while IFS= read -r p; do [[ $p == ${n%%:*} ]] && echo "$p"; done <<<"$INSTALLED" ;;
    esac
  done | sort -u
}
pin_is() { # PATTERN VALUE... -> true when a pin's pattern (glob or /regex/) means one of the values
  local p=${1//\"/} v; shift
  for v; do
    # shellcheck disable=SC2053
    if [[ $p == /*/ ]]; then [[ $v =~ ${p:1:${#p}-2} ]] && return 0; elif [[ ${v,,} == ${p,,} ]]; then return 0; fi
  done
  return 1
}
# Debian's a= names move on with every release (stable was bookworm, then trixie): what the loaded indexes say of this
# release counts, and the usual names only when no index is loaded.
OWN_A=(); mapfile -t OWN_A < <(apt-cache policy 2>/dev/null | awk -v codes=" ${CODES[*]} " '$1 == "release" {
  a = n = ""; k = split($2, x, ","); for (i = 1; i <= k; i++) { if (x[i] ~ /^a=/) a = substr(x[i], 3); if (x[i] ~ /^n=/) n = substr(x[i], 3) }
  sub(/[-\/].*/, "", n); if (a != "" && n != "" && a !~ /backports|proposed/ && index(codes, " " n " ")) print a }' | sort -u)
pin_own() { # PIN -> true when it covers this distribution's own release, security or updates source (or every source)
  local pin=$1 kv c ids=(Ubuntu) suites=() rel
  (( IS_MINT )) && ids+=(linuxmint); [[ $OS_ID == debian ]] && ids=(Debian) && suites=({stable,oldstable,oldoldstable}{,-security,-updates})
  (( ${#OWN_A[@]} )) && suites=("${OWN_A[@]}")
  for c in "${CODES[@]}"; do suites+=("$c" "$c-security" "$c-updates"); done
  case $pin in
    'version *') return 0 ;;
    origin*) kv=${pin#origin}; kv=${kv//[\" ]/}; [[ -n $kv ]] || return 1
      grep -Eqi "^$APT_OFFICIAL" <<<"http://$kv/" || pin_is "$kv" archive.ubuntu.com security.ubuntu.com deb.debian.org security.debian.org packages.linuxmint.com ;;
    release*) IFS=, read -ra rel <<<"${pin#release}"
      for kv in "${rel[@]}"; do
        kv=${kv# }; kv=${kv% }; [[ $kv == '*' || -z $kv ]] && continue; [[ $kv == *=* ]] || kv=a=$kv
        case $kv in
          a=*|n=*) pin_is "${kv#*=}" "${suites[@]}" || return 1 ;;
          o=*) pin_is "${kv#*=}" "${ids[@]}" || return 1 ;;
          l=*) pin_is "${kv#*=}" "${ids[@]}" Debian-Security || return 1 ;;
        esac
      done ;;
    *) return 1 ;;
  esac
}
# pin_guards PRIORITY KIND PIN PACKAGE...: prints the first package for which the pin does its job of keeping an installed
# program as it is: without it the archive's snap stand-in would replace the real program, or the package comes from another
# source than the pinned one. One apt-cache call for all of them.
pin_guards() {
  local pr=$1 kind=$2 pin=$3; shift 3
  case $pin in 'version *'|'release *'|'release a=*'|'origin *'|*[Ll]inux[Mm]int*) return 1 ;; esac      # refuses every source, or Mint's own packages
  apt-cache policy "$@" 2>/dev/null | awk -v pr="$pr" -v kind="$kind" -v off="^$APT_OFFICIAL" -v deb="$OS_ID" '
    /^[^ ].*:$/ { pkg = substr($0, 1, length($0) - 1); next }
    /^  Installed:/ { inst = $2; if (deb != "debian" && pkg ~ /^(firefox|thunderbird|chromium-browser)$/ && inst != "(none)" && inst !~ /snap/) hit(); next }
    /^ (\*\*\*|   ) [^ ]/ { ver = $1 == "***" ? $2 : $1; p = $1 == "***" ? $3 : $2; if (ver != inst && ver ~ /snap/ && inst !~ /snap/) hit(); next }
    $1 ~ /^-?[0-9]+$/ && $2 != "/var/lib/dpkg/status" && kind != "version" && p > 0 && p != pr && $2 !~ off { hit() }
    function hit() { if (!g) print pkg; g = 1 }
    END { exit !g }'
}
pin_refuses() { # PACKAGE...: prints the first one whose installed version itself is refused (negative) now
  apt-cache policy "$@" 2>/dev/null | awk '/^[^ ].*:$/ { pkg = substr($0, 1, length($0) - 1) } /^ \*\*\* [^ ]+ -/ && !g { print pkg; g = 1 } END { exit !g }'
}
pin_check() { # FILE -> "verdict kind start end package" (tabs): off = blocks updates, readme / keep = stays, look = report only
  local s e pk pin pr kind p v names ps x
  while IFS=$'\t' read -r s e pk pin pr; do
    [[ $pr =~ ^[+-]?[0-9]+$ ]] || continue
    kind=""
    if [[ $pr == -* ]]; then kind=negative
    elif (( 10#${pr#+} > 500 )) && [[ $pin == version* && $pin != 'version *' && $pk != '*' ]]; then kind=version
    elif (( 10#${pr#+} > 500 )) && [[ $pin =~ ^release\ (.*,\ ?)?(a=)?now(,|$) ]]; then kind=version
    elif (( 10#${pr#+} > 0 && 10#${pr#+} < 100 )) && pin_own "$pin"; then kind=low; fi
    [[ -n $kind ]] || continue
    read -ra names <<<"$pk"
    v=""; for p in "${names[@]}"; do in_list "$p" "${APT_PIN_KEEP[@]}" "${APT_HOLDS_KEEP[@]}" && v=keep; done
    # A pattern that means more than a quarter of what is installed ("?*", "/./") is "*" in other words.
    ps=(); [[ -n $v || $pk == '*' ]] || mapfile -t ps < <(pin_pkgs "${names[@]}")
    if [[ -z $v ]] && { [[ $pk == '*' ]] || (( ${#ps[@]} * 4 > $(wc -l <<<"$INSTALLED") )); }; then
      v=off; [[ $kind == negative ]] && ! pin_own "$pin" && v=look; p=$pk
    elif [[ -z $v ]]; then
      # One package of the stanza that stays keeps the whole stanza.
      for p in "${names[@]}" "${ps[@]}"; do
        in_list "$p" "${APT_PIN_KEEP[@]}" "${APT_HOLDS_KEEP[@]}" && { v=keep; break; }
      done
      [[ -z $v ]] && for p in "${ps[@]}"; do readme_pkg "$p" && { v=readme; break; }; done
      if [[ -z $v ]]; then
        if (( ${#ps[@]} == 0 )); then
          [[ $kind == negative ]] || continue
          v=look; p=${names[0]}
          pin_own "$pin" && for x in "${names[@]}"; do in_list "$x" "${PIN_TOOLS[@]}" && { v=off; p=$x; break; }; done
        elif x=$(pin_guards "$pr" "$kind" "$pin" "${ps[@]}"); then v=look; p=$x
        # A pin on another source than the distribution's blocks only what came from there.
        elif [[ $kind != negative ]] || pin_own "$pin"; then v=off; p=${ps[0]}
        elif x=$(pin_refuses "${ps[@]}"); then v=off; p=$x
        else v=look; p=${ps[0]}; fi
      fi
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$v" "$kind" "$s" "$e" "$p"
  done < <(pin_stanzas "$1")
}
pin_off() { # FILE START END [LABEL]
  local t; t=$(mktemp) || return 1; backup_file "$(readlink -f "$1")"; cp "$1" "$t"
  sed -i --follow-symlinks "$2,$3 { /^[[:space:]]*#/! s/^/# disabled by cp scripts${4:-}: / }" "$1"
  if apt-cache policy 2>&1 | grep -q '^E:'; then put_back "$t" "$1"; echo "apt cannot read the edited $1; restored"; return 1; fi
  rm -f "$t"
}
nh=0; PINS_LATER=()
for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
  [[ -f $f ]] || continue
  vendor=0; is_pkg_file "$f" && vendor=1
  mapfile -t PINS < <(pin_check "$f")      # all of it before the first edit
  for l in "${PINS[@]}"; do IFS=$'\t' read -r v kind s e p <<<"$l"
    case $v in
      readme) report "$f lines $s-$e pin $p, which the README requires - left as it is; if the README does not fix its version, remove the pin"; nh=$((nh+1)) ;;
      look) (( vendor )) || report "$f lines $s-$e: a $kind pin on $p that keeps no installed package from its own updates - left as it is; check it against the README" ;;
      off) nh=$((nh+1))
        if (( vendor )); then report "$f (from a package) lines $s-$e keep $p from getting updates - check it by hand"; continue; fi
        [[ $kind == negative ]] || { PINS_LATER+=("$f"$'\t'"$s"$'\t'"$e"$'\t'"$p"); continue; }
        report "$f blocks updates (negative Pin-Priority): $p"
        if [[ ${APT_PIN_FIX:-yes} == [Nn][Oo] ]]; then continue; fi
        fix "$f: comment out the pin that blocks updates (lines $s-$e)" pin_off "$f" "$s" "$e" " (blocks updates)" ;;
    esac
  done
done

# A package kept from updating keeps its known holes: apt-mark hold, or a preferences entry that refuses every newer
# version of an installed package. APT_HOLDS_KEEP names packages the README wants kept at their version.
section "Packages kept from updating (holds, pins)"
while IFS= read -r p; do
  [[ -n $p ]] || continue
  in_list "${p%%:*}" "${APT_HOLDS_KEEP[@]}" && { info "$p stays on hold (APT_HOLDS_KEEP)"; continue; }
  nh=$((nh+1))
  if readme_pkg "${p%%:*}"; then report "$p is on hold and the README requires it - left on hold; if the README does not fix its version: apt-mark unhold $p"; continue; fi
  if [[ ${APT_HOLD_FIX,,} == no ]]; then report "$p is on hold: it gets no updates (apt-mark unhold $p)"
  else fix "apt-mark unhold $p (it was kept from getting updates; APT_HOLDS_KEEP keeps a hold the README asks for)" apt-mark unhold "$p"; fi
done < <(apt-mark showhold 2>/dev/null)
for l in "${PINS_LATER[@]}"; do
  IFS=$'\t' read -r f s e p <<<"$l"
  if [[ ${APT_HOLD_FIX,,} == no ]]; then report "$f lines $s-$e keep $p from getting updates"
  else fix "$f: comment out lines $s-$e, which keep $p from getting updates" pin_off "$f" "$s" "$e"; fi
done
(( nh )) || ok "no package is kept from updating"

section "Install updates (UPGRADE_MODE=${UPGRADE_MODE:-targeted})"
# targeted (default): only the packages a README or scoring asks about - the security-sensitive programs below, the
#   README's REQUIRED_PACKAGES and UPGRADE_PACKAGES - with apt-get install --only-upgrade. Minutes, not an hour.
# full: apt-get full-upgrade of everything (an old Mint image: ~600 packages, 60-90 minutes).
# none: report only.
UPGRADE_CORE=(firefox firefox-esr thunderbird openssh-server openssh-client sudo bash openssl libssl3 libssl1.1 ca-certificates
              policykit-1 polkitd pkexec libpolkit-gobject-1-0 apt dpkg login passwd libpam-modules libc6 libc-bin tzdata
              samba apache2 nginx vsftpd postfix bind9 mariadb-server mysql-server php libreoffice-core curl wget git
              openvpn xrdp cups)
upg_candidates() { # [FILE]: installed packages from the lists that have an update; those apt cannot solve go to FILE
  local p want=() got=() out seen=" " held; held=" $(apt-mark showhold 2>/dev/null | sed 's/:.*//' | tr '\n' ' ')"   # apt refuses the whole call for one held package
  for p in "${UPGRADE_CORE[@]}" "${REQUIRED_PACKAGES[@]}" "${UPGRADE_PACKAGES[@]}"; do
    [[ $seen == *" $p "* || $held == *" $p "* ]] && continue; seen+="$p "
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' && want+=("$p")
  done
  (( ${#want[@]} )) || return 0
  if ! out=$(apt-get "${APTO[@]}" -s install --only-upgrade "${want[@]}" 2>/dev/null); then
    # One package that cannot be solved must not stop the others - unless nothing can be, because one is broken.
    if ! apt-get "${APTO[@]}" -s install >/dev/null 2>&1; then printf '%s\n' "${want[@]}" >"${1:-/dev/null}"; return 0; fi
    for p in "${want[@]}"; do
      if apt-get "${APTO[@]}" -s install --only-upgrade "${got[@]}" "$p" >/dev/null 2>&1; then got+=("$p"); else echo "$p" >>"${1:-/dev/null}"; fi
    done
    (( ${#got[@]} )) || return 0
    out=$(apt-get "${APTO[@]}" -s install --only-upgrade "${got[@]}" 2>/dev/null)
  fi
  awk '/^Inst /{print $2}' <<<"$out" | sort -u
}
up_safe() { # apt_safe, and no package that provides a required service may go either
  local p; apt_safe "$@" || return 1
  while read -r p; do [[ -n $p ]] && readme_pkg "$p" && { err "refusing: the upgrade would also remove $p, which a required service needs"; return 1; }; done < <(apt_would_remove "$@")
  return 0
}
# ---------- mirrors that do not answer, and the time limit ----------
# One image's mirror name went to a DNS server that never answered: apt printed "Ign" for every file and waited its long
# default timeouts for each, 17 minutes. So every apt call that goes on the network has short timeouts and one retry
# (NETO), the network part of this step gets UPDATE_MAX_MIN minutes in all (net_run), and before apt-get update each mirror
# host of the active sources gets a test download of its Release file, 10 seconds at most. One that fails is replaced for
# this run by its second mirror (when that answers the same test), or its lines are left out: through a temporary copy of
# the sources that apt is pointed at. The system's own source files stay as they are.
MIRRORS_BUILTIN=(archive.ubuntu.com=mirrors.edge.kernel.org security.ubuntu.com=mirrors.edge.kernel.org
                 deb.debian.org=mirrors.edge.kernel.org security.debian.org=mirror.csclub.uwaterloo.ca
                 packages.linuxmint.com=mirrors.edge.kernel.org/linuxmint-packages)
NETO=(-o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=1)
APT_CONFIG_SYS=${APT_CONFIG:-}
MT=""; NET_LATE=0
net_apt() { net_run env DEBIAN_FRONTEND="${DEBIAN_FRONTEND:-noninteractive}" apt-get -o DPkg::Lock::Timeout=300 "${NETO[@]}" "$@"; }
mirror_get() { # SECONDS URL: the file into $MT/p, with what the system has
  local h=/usr/lib/apt/apt-helper
  rm -f "$MT/p/f"
  if [[ -x $h ]]; then timeout -k 2 "$1" "$h" -o Acquire::http::Timeout="$1" -o Acquire::https::Timeout="$1" -o Acquire::Retries=0 download-file "$2" "$MT/p/f"
  elif command -v curl >/dev/null; then timeout -k 2 "$1" curl -fsS -m "$1" -o "$MT/p/f" "$2"
  else timeout -k 2 "$1" wget -q -T "$1" -t 1 -O "$MT/p/f" "$2"; fi
}
mirror_test() { # URL SUITE: 0 when the Release file (InRelease, else Release) comes within 10 s; else the reason on stdout
  local b=${1%/} t0 o rc f left
  [[ $2 == */ ]] && b+="/${2%/}" || b+="/dists/$2"
  t0=$(date +%s)
  for f in InRelease Release; do
    left=$(( 10 - ($(date +%s) - t0) )); (( left > 0 )) || { rc=124; break; }
    o=$(mirror_get "$left" "$b/$f" 2>&1); rc=$?
    (( rc == 0 )) && return 0
    (( rc == 124 || rc == 137 )) && break
  done
  local h=${1#*://}; net_why "$o" "$rc" "${h%%/*}"; return 1
}
src_rewrite() { # FILE MAP-FILE: FILE with the mirror hosts of MAP ("host new" lines; new "-" = left out) changed
  awk -v mapf="$2" -v deb822="$([[ $1 == *.sources ]] && echo 1 || echo 0)" '
    BEGIN { while ((getline l < mapf) > 0) { split(l, a, " "); M[tolower(a[1])] = a[2] } }
    function swap(u,   p, h, r) {
      p = index(u, "://"); if (!p) return u
      r = substr(u, p + 3); h = r; sub(/\/.*/, "", h)
      if (!(tolower(h) in M)) return u
      if (M[tolower(h)] == "-") return ""
      r = substr(r, length(h) + 1)
      return (M[tolower(h)] ~ /:\/\//) ? M[tolower(h)] r : substr(u, 1, p + 2) M[tolower(h)] r }
    function uris(l,   n, a, i, o, w) { o = ""; n = split(l, a, /[ \t]+/)
      for (i = 1; i <= n; i++) if (a[i] != "") { w = swap(a[i]); if (w == "") { gone++; continue } o = o " " w; kept++ }
      return o }
    function flush(   i) { if (!(gone && !kept)) for (i = 1; i <= n; i++) print L[i]; else print "# left out for this run (no mirror answered): " n " line(s)"; n = gone = kept = 0 }
    !deb822 && /^[ \t]*deb(-src)?[ \t]/ && match($0, /[A-Za-z0-9+.-]+:\/\/[^ \t\]]+/) {
      w = swap(substr($0, RSTART, RLENGTH))
      if (w == "") print "# left out for this run (no mirror answered): " $0
      else print substr($0, 1, RSTART - 1) w substr($0, RSTART + RLENGTH)
      next }
    !deb822 { print; next }
    /^[ \t\r]*$/ { flush(); print; next }
    tolower($0) ~ /^uris[ \t]*:/ { inu = 1; i = index($0, ":"); L[++n] = substr($0, 1, i) uris(substr($0, i + 1)); next }
    inu && /^[ \t]/ { L[++n] = " " uris($0); next }
    { inu = 0; L[++n] = $0 }
    END { flush() }' "$1"
}
mirrors_check() { # the test downloads; with a host to change, apt is pointed at a temporary copy of the sources
  local u suite h sec why why2 seen=" " f
  [[ -x /usr/lib/apt/apt-helper ]] || command -v curl >/dev/null || command -v wget >/dev/null || { info "no apt-helper, curl or wget: the mirrors are not tested before apt-get update"; return 0; }
  MT=$(mktemp -d) || return 0; chmod 755 "$MT"; mkdir -p "$MT/p" "$MT/parts"; chown _apt "$MT/p" 2>/dev/null
  : >"$MT/map"
  while IFS=$'\t' read -r u suite f; do      # read again: the fixes above may have switched sources off
    [[ $u =~ ^https?:// ]] || continue
    h=${u#*://}; h=${h%%/*}; h=${h,,}
    [[ $seen == *" $h "* ]] && continue; seen+="$h "
    why=$(mirror_test "$u" "$suite") && continue
    sec=$(second_mirror "$h")
    if [[ -n $sec ]] && why2=$(mirror_test "$(url_swap "$u" "$h" "$sec")" "$suite"); then
      info "mirror $h did not answer in 10 s ($why); using $sec for this run"
      echo "$h $sec" >>"$MT/map"
    else
      report "mirror $h did not answer in 10 s ($why)$([[ -n $sec ]] && echo "; nor did $sec ($why2)" || echo "; no second mirror is known (UPDATE_SECOND_MIRRORS)"): its sources are left out of this run"
      echo "$h -" >>"$MT/map"
      DEAD_MIRRORS+="$h "
    fi
  done < <(src_active)
  [[ -s $MT/map ]] || return 0
  if [[ -f /etc/apt/sources.list ]]; then src_rewrite /etc/apt/sources.list "$MT/map" >"$MT/sources.list"; else : >"$MT/sources.list"; fi
  for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do [[ -f $f ]] && src_rewrite "$f" "$MT/map" >"$MT/parts/${f##*/}"; done
  chmod -R a+rX "$MT"
  NETO+=(-o "Dir::Etc::sourcelist=$MT/sources.list" -o "Dir::Etc::sourceparts=$MT/parts")
  # The other apt and apt-cache calls of this step read the same sources, or they would see the dead mirror's old index.
  { [[ -n $APT_CONFIG_SYS && -r $APT_CONFIG_SYS ]] && cat "$APT_CONFIG_SYS"
    printf 'Dir::Etc::sourcelist "%s";\nDir::Etc::sourceparts "%s";\n' "$MT/sources.list" "$MT/parts"; } >"$MT/apt.conf"
  export APT_CONFIG=$MT/apt.conf
}
DEAD_MIRRORS=""   # mirrors left out of this run: their package lists are not new, so nothing can be called up to date
mode=${UPGRADE_MODE:-targeted}
if is_apply; then
  net_limit_start; mirrors_check
  net_apt update >>"$CP_LOG" 2>&1; rc=$?
  if (( NET_LATE )); then end_red "NOT UPDATED: apt-get update did not finish within UPDATE_MAX_MIN=$UPDATE_MAX_MIN minutes and was stopped; the package lists are old and no update is downloaded"
  elif (( rc )); then report "apt-get update reported errors (see log) - fix the sources first"; fi
fi
UT=$(mktemp -d); chmod 755 "$UT"
# Ubuntu's firefox, thunderbird and chromium debs are stand-ins that install the snap: they never replace a real program.
APTO=()
for p in firefox thunderbird chromium-browser chromium; do
  v=$(dpkg-query -W -f='${Status} ${Version} ${Pre-Depends} ${Depends}' "$p" 2>/dev/null); [[ $v == *'ok installed'* && $v != *snap* ]] || continue
  # A stand-in needs snapd. Ubuntu's chromium-browser does not say "snap" in its version.
  mapfile -t vs < <(apt-cache show "$p" 2>/dev/null | awk '/^Version:/ { v = $2 } /^(Pre-)?Depends:.*[ ,]snapd([ ,(]|$)/ { print v }' | sort -u)
  (( ${#vs[@]} )) || continue
  info "$p is installed as a normal package; the archive's newer version only installs the snap and is left out"
  for v in "${vs[@]}"; do printf 'Package: %s\nPin: version %s\nPin-Priority: -1\n\n' "$p" "$v" >>"$UT/pref"; done
done
if [[ -s $UT/pref ]]; then [[ -f /etc/apt/preferences ]] && cat /etc/apt/preferences >>"$UT/pref"; chmod 644 "$UT/pref"; APTO=(-o "Dir::Etc::preferences=$UT/pref"); fi
apt_why() { grep '^E:' "$1" | tail -1; }
# Installing in two steps: the downloads under the time limit (apt-get --download-only), then dpkg from the downloaded files,
# without a limit. After a full download there is nothing left to fetch; after one that was cut short apt installs only what
# came (--no-download --fix-missing; not used otherwise, as it fails for local file: sources) and the rest is named in red.
apt_fetch() { # apt-get ARGS: download what they would install. A mirror that moved on since apt-get update answers 404:
  (( NET_LATE )) && return 124                # the index is refreshed and the download tried once more.
  net_apt -y -d "${APTO[@]}" "$@" >>"$CP_LOG" 2>&1 && return 0
  (( NET_LATE )) && return 124
  net_apt update >>"$CP_LOG" 2>&1; (( NET_LATE )) && return 124
  net_apt -y -d "${APTO[@]}" "$@" >>"$CP_LOG" 2>&1
}
apt_inst() { # FETCH-STATUS apt-get ARGS
  local o=(); (( $1 )) && o=(--no-download --fix-missing); shift
  apt-get -y "${o[@]}" -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${APTO[@]}" "$@" 2>&1 | tee -a "$CP_LOG" | grep -E '^(Setting up|E:|W:)'; return "${PIPESTATUS[0]}"
}
late_why() { echo "the network part (package lists, downloads) did not finish within UPDATE_MAX_MIN=$UPDATE_MAX_MIN minutes (slow or dead mirror; see the log)"; }
apt-get "${APTO[@]}" -s full-upgrade >"$UT/full" 2>&1; full_rc=$?
nall=$(grep -c '^Inst ' "$UT/full")
base_foreign() { # suites the loaded indexes show to be another release of the base system, whatever they are called ("stable")
  (( ${#CODES[@]} )) && apt-cache policy 2>/dev/null | awk -v codes=" ${CODES[*]} " '
    $1 ~ /^-?[0-9]+$/ { hot = $1 > 100; s = $3; sub(/\/[^\/]*$/, "", s); next }
    hot && $1 == "release" { o = n = ""; k = split($2, x, ","); for (i = 1; i <= k; i++) { if (x[i] ~ /^o=/) o = substr(x[i], 3); if (x[i] ~ /^n=/) n = substr(x[i], 3) }
      sub(/[-\/].*/, "", n); if (o ~ /^(Debian|Ubuntu)$/ && n != "" && !index(codes, " " n " ")) print s }' | sort -u; }
foreign=""; for x in "${WRONG_SUITES[@]}"; do apt-cache policy 2>/dev/null | awk -v s="$x/" '$1 ~ /^[0-9]+$/ && $1 > 100 && index($3, s) == 1 { f = 1 } END { exit !f }' && foreign+="$x "; done
while read -r x; do [[ -n $x && " $foreign" != *" $x "* ]] && foreign+="$x "; done < <(base_foreign)
if [[ -n $foreign && ${mode,,} != none ]]; then
  end_warn "no updates installed: the package source for ${foreign}belongs to another release and would replace the base system. Comment out its line under /etc/apt or change it to this release (${CODES[0]}), then run 120-updates.sh again"
  mode=skip
fi
case ${mode,,} in
  skip) ;;
  full)
    if (( full_rc )); then report "apt cannot work out the updates: $(apt_why "$UT/full") - nothing installed; see apt-get check, and apt-get --fix-broken install"
    elif (( nall == 0 )); then ok "no pending package updates"
    elif ! is_apply; then would "install $nall pending package update(s) with apt-get full-upgrade (UPGRADE_MODE=full; can take an hour)"
    elif ! up_safe "${APTO[@]}" full-upgrade; then err "full-upgrade would remove a required package - not run; upgrade packages one at a time by hand"
    elif confirm "Install $nall package update(s) now? It can take an hour on an old image; do it last."; then
      info "downloading the updates, then apt-get full-upgrade from them, keeping your current config files (--force-confold)..."
      apt_fetch full-upgrade; apt_inst $? full-upgrade; rc=$?
      left=$(apt-get "${APTO[@]}" -s full-upgrade 2>/dev/null | grep -c '^Inst ')
      if (( NET_LATE && left )); then
        (( left < nall )) && changed "installed $((nall - left)) of $nall package update(s)"
        end_red "NOT UPDATED: $left of $nall package update(s): $(late_why); run apt-get full-upgrade again when the mirror answers"
      elif (( rc == 0 )); then changed "installed $nall package update(s)"; else err "apt-get full-upgrade failed (see log)"; fi
    fi ;;
  none)
    if (( full_rc )); then report "apt cannot work out the updates: $(apt_why "$UT/full")"; else
    (( nall )) && report "$nall package update(s) pending (UPGRADE_MODE=none)" || ok "no pending package updates"; fi ;;
  *)
    mapfile -t cand < <(upg_candidates "$UT/bad")
    if [[ -s $UT/bad ]]; then
      mapfile -t bad <"$UT/bad"; apt-get "${APTO[@]}" -s install --only-upgrade "${bad[@]}" >"$UT/why" 2>&1
      held=$(apt-mark showhold 2>/dev/null | tr '\n' ' ')
      report "apt cannot check or upgrade ${bad[*]}: $(apt_why "$UT/why")${held:+ (on hold: ${held% })} - see apt-get check, and apt-get --fix-broken install"
    fi
    if (( ${#cand[@]} == 0 )) && [[ -n $DEAD_MIRRORS ]]; then [[ -s $UT/bad ]] || end_red "NOT UPDATED: the package lists of ${DEAD_MIRRORS% } could not be read (the mirror did not answer), so whether the security-sensitive and README packages are up to date is not known; run 120-updates.sh again when the mirror answers"
    elif (( ${#cand[@]} == 0 )); then [[ -s $UT/bad ]] || ok "the security-sensitive and README packages are up to date ($nall other update(s) pending; UPGRADE_MODE=full installs everything)"
    elif ! is_apply; then would "upgrade ${#cand[@]} package(s): ${cand[*]}"
    elif ! up_safe "${APTO[@]}" install --only-upgrade "${cand[@]}"; then err "upgrading ${cand[*]} was refused (line above) - not run"
    else
      info "upgrading ${#cand[@]} package(s) and their dependencies: ${cand[*]}"
      apt_fetch install --only-upgrade "${cand[@]}"; apt_inst $? install --only-upgrade "${cand[@]}"; rc=$?
      # Still upgradable afterwards: what did not come in.
      mapfile -t rest < <(apt-get "${APTO[@]}" -s install --only-upgrade "${cand[@]}" 2>/dev/null | awk '/^Inst /{print $2}' | grep -xF -f <(printf '%s\n' "${cand[@]}"))
      if (( NET_LATE && ${#rest[@]} )); then
        done_=(); for p in "${cand[@]}"; do in_list "$p" "${rest[@]}" || done_+=("$p"); done
        (( ${#done_[@]} )) && changed "upgraded ${done_[*]}"
        end_red "NOT UPDATED: ${rest[*]}: $(late_why); run 120-updates.sh again when the mirror answers"
      elif (( rc == 0 )); then changed "upgraded ${cand[*]}"; else err "apt-get install --only-upgrade failed (see log)"; fi
      left=$(apt-get "${APTO[@]}" -s full-upgrade 2>/dev/null | grep -c '^Inst ')
      (( left )) && report "$left other package update(s) left for later (UPGRADE_MODE=full, or apt-get full-upgrade after the round's fixes)"
    fi ;;
esac
rm -rf -- "$UT"
# unattended-upgrades does the installing. On Mint the Update Manager's own automation does it (handled above).
section "Automatic installation of security updates"
if pkg_installed unattended-upgrades; then ok "unattended-upgrades is installed"
elif (( IS_MINT )); then report "unattended-upgrades is not installed; on Mint the Update Manager installs updates (Preferences > Automation)"
elif [[ ${AUTO_UPDATES_INSTALL,,} == no ]]; then report "unattended-upgrades is not installed, so updates are checked but not installed automatically (AUTO_UPDATES_INSTALL=no)"
elif [[ -n $foreign ]]; then report "unattended-upgrades is not installed; not installed now, because the source for ${foreign}would bring another release's packages with it"
elif ! is_apply; then would "install unattended-upgrades (security updates install by themselves)"
elif (( NET_LATE )); then end_red "NOT UPDATED: unattended-upgrades is not installed: $(late_why)"
elif apt_safe install unattended-upgrades; then
  uu_install() { apt_fetch install unattended-upgrades || return 1; apt-get install -y unattended-upgrades; }
  fix "install unattended-upgrades (security updates install by themselves)" uu_install
  (( NET_LATE )) && ! pkg_installed unattended-upgrades && end_red "NOT UPDATED: unattended-upgrades is not installed: $(late_why)"
fi
if pkg_installed unattended-upgrades; then
  UX=/etc/apt/apt.conf.d/52cp-security-updates
  # Blacklist (packages that get no automatic updates) and whitelist (the only ones that get them), as apt reads all files.
  uu_dump() { apt-config dump 2>/dev/null | sed -nE "s/^Unattended-Upgrade::$1::[^ ]* \"(.*)\";\$/\\1/Ip" | grep -v '^$'; }
  uu_keeps() { # ENTRY (matched from the start of a name) -> 0 when APT_HOLDS_KEEP or the README keeps a package it means
    local n=${1#^} p; n=${n%\$}; n=${n%.\*}; n=${n//\\/}
    [[ $n =~ ^[A-Za-z0-9.+-]+$ ]] || return 1
    in_list "$n" "${APT_HOLDS_KEEP[@]}" || readme_pkg "$n" && return 0
    while IFS= read -r p; do [[ $p == "$n"* ]] || continue; in_list "$p" "${APT_HOLDS_KEEP[@]}" || readme_pkg "$p" && return 0; done <<<"$INSTALLED"
    return 1
  }
  uu_stream() { # FILE LIST KEEP-FILE: without the list's entries that are not in KEEP-FILE; everything else on their lines stays
    awk -v key="$(tr 'A-Z' 'a-z' <<<"$2")" -v kf="$3" '
      BEGIN { while ((getline l < kf) > 0) keep[l] = 1 }
      function eat(s,   o, e, m) {
        o = ""
        while (s != "") {
          if (substr(s, 1, 1) == "}") { b = 0; return o s }
          if (s ~ /^(\/\/|#)/) return o s
          if (match(s, /^"[^"]*"[ \t]*;?/)) {
            e = substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); m = e; sub(/^"/, "", m); sub(/".*$/, "", m)
            if (m in keep) o = o e; else gone = 1
            continue }
          o = o substr(s, 1, 1); s = substr(s, 2)
        }
        return o }
      { gone = 0; l = $0 }
      b { l = eat($0) }
      !b && $0 !~ /^[ \t]*(\/\/|#)/ && (i = index(tolower($0), key)) && gone == 0 {
        h = substr($0, 1, i + length(key) - 1); t = substr($0, i + length(key))
        if (match(t, /^"?[ \t]*\{/)) { b = 1; h = h substr(t, 1, RLENGTH); l = h eat(substr(t, RLENGTH + 1)) }
        else if (match(t, /^::"?[ \t]+"[^"]*"[ \t]*;/)) {
          m = substr(t, 1, RLENGTH); sub(/^::"?[ \t]+"/, "", m); sub(/".*$/, "", m)
          if (!(m in keep)) { gone = 1; sub(/[^;{}]*$/, "", h); l = h substr(t, RLENGTH + 1) } }
        else if (t ~ /^"?[ \t]*$/) wait = 1
      }
      wait && /^[ \t]*\{/ { wait = 0; b = 1; match($0, /^[ \t]*\{/); l = substr($0, 1, RLENGTH) eat(substr($0, RLENGTH + 1)) }
      gone { print "// disabled by cp scripts: " $0; if (l !~ /^[ \t]*$/) print l; next }
      { print l }' "$1"
  }
  uu_rest() { uu_dump "$1" | grep -vxF -f "$2"; }      # LIST KEEP-FILE -> the entries that still have to go
  uu_other() { apt-config dump 2>/dev/null | grep -vi "^Unattended-Upgrade::$1"; }
  uu_clear() { # LIST KEEP-FILE
    local d f t before files; d=$(mktemp -d) || return 1; mapfile -t files < <(apt_conf_files)
    files_save "$d" "${files[@]}" || { rm -rf -- "$d"; return 1; }
    before=$(uu_other "$1")
    for f in "${files[@]}"; do
      grep -qi -- "$1" "$f" || continue
      t=$(mktemp) || return 1; uu_stream "$f" "$1" "$2" >"$t"
      if cmp -s "$t" <(awk 1 "$f"); then rm -f "$t"; else put_back "$t" "$f"; fi
    done
    if [[ $(uu_other "$1") != "$before" ]]; then files_back "$d" "${files[@]}"; echo "the edit touched other settings; the files are as they were"; fi
    rm -rf -- "$d"
    [[ -z $(uu_rest "$1" "$2") ]] || apt_conf_last "#clear Unattended-Upgrade::$1;$(sed "s/.*/\nUnattended-Upgrade::$1:: \"&\";/" "$2")"
    [[ -z $(uu_rest "$1" "$2") ]]
  }
  uk=$(mktemp)
  while IFS= read -r p; do
    uu_keeps "$p" || continue
    echo "$p" >>"$uk"; report "unattended-upgrades leaves out $p (its blacklist), which the README requires or APT_HOLDS_KEEP names - left as it is; if the README does not fix its version, take it off"
  done < <(uu_dump Package-Blacklist | sort -u)
  l=$(uu_rest Package-Blacklist "$uk" | sort -u | tr '\n' ' ')
  if [[ -n $l ]]; then
    if [[ ${APT_HOLD_FIX,,} == no ]]; then report "unattended-upgrades has packages on its blacklist (they get no automatic updates): $l"
    else fix "unattended-upgrades: off its blacklist: $l(they got no automatic updates)" uu_clear Package-Blacklist "$uk"; fi
  fi
  : >"$uk"; l=$(uu_dump Package-Whitelist | sort -u | tr '\n' ' ')
  if [[ -n $l ]]; then
    if [[ ${APT_HOLD_FIX,,} == no ]]; then report "unattended-upgrades updates only the packages on its whitelist: $l"
    else fix "unattended-upgrades: whitelist emptied (only these got automatic updates: $l)" uu_clear Package-Whitelist "$uk"; fi
  fi
  rm -f "$uk"
  # The distribution's own security source. Ubuntu's ESM lines do not count: those sources exist only with Ubuntu Pro.
  uu_sec() {
    local id='(Ubuntu|\$\{distro_id\})' cn="${UBUNTU_CODE:-none}"
    (( IS_MINT )) && id=Ubuntu || cn="($cn|\\\$\\{distro_codename\\})"
    [[ $OS_ID == debian ]] && id='(Debian|\$\{distro_id\})'
    apt-config dump 2>/dev/null | grep -Ei '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)::' | grep -vi esm |
      grep -Eqi "\"$id:$cn-security\"|[\",](archive|suite|a|codename|n)=$cn-security[\",]|label=Debian-Security[\",]|\"(origin|o)=\\*\""
  }
  UBUNTU_CODE=$(. /etc/os-release; echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")
  if uu_sec; then ok "unattended-upgrades installs from the security source"
  else
    uu_origin() {
      if [[ $OS_ID == debian ]]; then printf 'Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"; };\n' >"$UX"
      else printf 'Unattended-Upgrade::Allowed-Origins { "Ubuntu:%s-security"; };\n' "$UBUNTU_CODE" >"$UX"; fi
      uu_sec
    }
    fix "$UX: unattended-upgrades installs from the security source (no security source was listed)" uu_origin
  fi
fi
if is_apply && command -v sshd >/dev/null && { is_protected_service ssh || systemctl is-enabled --quiet ssh 2>/dev/null; }; then
  [[ -d /run/sshd ]] || install -d -m 755 /run/sshd   # sshd -t needs it; it is missing while sshd is stopped or waits behind ssh.socket
  sshd -t 2>>"$CP_LOG" || err "sshd -t fails after the upgrade - check /etc/ssh/sshd_config"
fi
if command -v snap >/dev/null; then
  pend=$(snap refresh --list 2>/dev/null | tail -n +2 | awk '{print $1}' | tr '\n' ' ')
  [[ -n $pend ]] && report "snap packages with updates: $pend- update with: snap refresh"
fi
[[ -n $MT ]] && rm -rf -- "$MT"
[[ -f /var/run/reboot-required ]] && report "a reboot is required to finish updates - reboot only when the team agrees (scoring continues after reboot)"
cp_done
