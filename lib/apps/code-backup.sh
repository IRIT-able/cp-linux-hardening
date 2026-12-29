#!/usr/bin/env bash
# lib/apps/code-backup.sh - code servers and backup servers: Jenkins, Subversion's svnserve, git daemon, gitweb, cgit,
# the Bacula Director and Storage daemon, BackupPC, Burp. Linux and FreeBSD.
# Each one is switched off by its own option (JENKINS_FIX="no" ...): then it only reports.
# What may cut somebody off (reading without a login, who may administer, a shared password) is reported, or changed when
# config.conf says so.

app_opt JENKINS_ANONYMOUS_READ ""
app_opt JENKINS_SIGNUP "no"
app_opt SVNSERVE_ANON_READ ""
app_opt GIT_DAEMON_PUSH "no"
app_opt GIT_HOOKS_KEEP ""
app_opt GIT_DAEMON_EXPORT_ALL ""
app_opt BACKUPPC_ADMINS ""
app_opt BURP_STATUS_OPEN ""
app_opt_list BURP_SUPER_CLIENTS
app_opt_list BACULA_DIRECTORS
app_opt_list BACULA_MONITORS

app_register jenkins "Jenkins" have="/usr/share/java/jenkins.war /usr/share/jenkins/jenkins.war /usr/local/share/jenkins/jenkins.war /usr/local/etc/rc.d/jenkins" unit="jenkins" rc="jenkins" names="jenkins-lts jenkins-ci"
app_register svnserve "Subversion server (svnserve)" have="svnserve" unit="svnserve svn subversion svnserve@*" rc="svnserve" names="svn subversion subversion-lts"
app_register git-daemon "git daemon" have="/etc/init.d/git-daemon /etc/sv/git-daemon /etc/systemd/system/git-daemon*.service /etc/systemd/system/gitdaemon*.service /etc/systemd/system/git.service /usr/local/etc/rc.d/git_daemon" unit="git-daemon gitdaemon git git-daemon@*" rc="git_daemon" names="git-daemon-run git-daemon-sysvinit gitdaemon"
app_register gitweb "gitweb" have="/etc/gitweb.conf /usr/share/gitweb/gitweb.cgi /usr/local/etc/gitweb.conf /usr/local/etc/git/gitweb.conf" web=yes switch=CGIT_FIX
app_register cgit "cgit" have="/etc/cgitrc /usr/lib/cgit/cgit.cgi /usr/local/etc/cgitrc /usr/local/www/cgit/cgit.cgi" web=yes
app_register bacula-dir "Bacula Director" have="bacula-dir" unit="bacula-director bacula-dir" rc="bacula_dir bacula-dir" names="bacula bacula-director bacula-server bacula15-server bacula13-server bacula-director-*"
app_register bacula-sd "Bacula Storage daemon" have="bacula-sd" unit="bacula-sd" rc="bacula_sd bacula-sd" names="bacula bacula-server bacula15-server bacula13-server bacula-storage" switch=BACULA_DIR_FIX
app_register bacula-fd "Bacula file daemon" have="/usr/local/sbin/bacula-fd" rc="bacula_fd bacula-fd" unit="bacula-fd" names="bacula bacula-client bacula15-client bacula13-client" switch=BACULA_DIR_FIX os=freebsd   # on Linux 50-services.sh does it
app_register backuppc "BackupPC" have="/etc/backuppc /usr/local/etc/backuppc /usr/share/backuppc/bin/BackupPC /usr/local/bin/BackupPC" unit="backuppc" rc="backuppc" names="backuppc4 backuppc-devel"
app_register burp "Burp backup server" have="/etc/burp/burp-server.conf /usr/local/etc/burp/burp-server.conf" unit="burp" rc="burp" names="burp-server"

# ---------- shared by several of them ----------
code_backup_foreign() { [[ -e $1 ]] && ! is_pkg_file "$1"; }   # a file that is there and comes from no package

# app_edit for these files. awk ends its output with a newline; Jenkins writes its files without one, and that alone is no
# reason to change a file and restart a server.
code_backup_edit() { app_edit "$1" "$2" code_backup_keep "${@:3}"; }
code_backup_keep() { # copy FUNCTION args: what FUNCTION makes of it; the file as it is when only its last newline would differ
  local o; o=$("$2" "$1" "${@:3}") || return 1; [[ -n $o || ! -s $1 ]] || return 1
  if [[ $o == "$(cat "$1")" ]]; then cat "$1"; else printf '%s\n' "$o"; fi
}

# Folders of the system itself: nothing in them is given to a service's account.
code_backup_broad() { [[ $1 =~ ^(/[^/]*|/(usr|var|etc)/[^/]*|/usr/local/(etc|s?bin|lib|libexec|share|www|include|man|src))/*$ || $1 != /* || $1 == */..* ]]; }
code_backup_own() { local d; for d; do code_backup_broad "$d" || printf '%s ' "$d"; done; }
code_backup_chown() { local a=$1 f; shift; for f; do [[ -f $f && ! -L $f && $(_app_fowner "$f") == root ]] && chown "$a" "$f"; done; return 0; }

# Files the old process, still root, wrote while it was stopped (queues, logs): the new one could not change them.
code_backup_own_again() { # account folder...
  local a=$1 d l=(); shift; is_apply || return 0
  for d in $(code_backup_own "$@"); do [[ -d $d && $(_app_fowner "$d") == "$a" && -n $(find "$d" -user root 2>/dev/null | head -1) ]] && l+=("$d"); done
  (( ${#l[@]} )) && { app_do "files root wrote in ${l[*]} go to $a" _app_chown - "$a" "${l[@]}"; app_commit how=none; }
  return 0
}

code_backup_inetd() { # pattern account: is it started as root by inetd or xinetd?
  local f; for f in /etc/inetd.conf /etc/xinetd.d/*; do
    [[ -f $f ]] && grep -vE '^[[:space:]]*#' "$f" | grep -qE "$1" || continue
    grep -vE '^[[:space:]]*#' "$f" | grep -E "$1|^[[:space:]]*user" | grep -qE '[[:space:]=]root([[:space:]]|$)' && report "$APP_TITLE: $f starts it as root - name the account $2 there instead (the repositories must belong to it)"
  done; return 0
}

# A folder others can look into. app_secret is for files only.
code_backup_chmod() { chmod "$2" "$1"; }
code_backup_unchmod() { chmod "$3" "$1"; }
code_backup_dir() { # folder account "why" [1: root's files go to ACCOUNT in this run]: others out of it, when ACCOUNT owns it (so nothing the service needs is lost)
  local m o; [[ -d $1 ]] || return 0
  m=$(_app_fmode "$1"); (( 8#$m & 8#027 )) || return 0
  o=$(_app_fowner "$1"); [[ $o == root && ${4:-0} == 1 ]] && o=$2
  if [[ $o != "$2" ]]; then (( 8#$m & 8#007 )) && report "$APP_TITLE: $1 can be read by everyone on this machine and does not belong to $2 - look at its owner and mode"; return 0; fi
  app_do "$1: mode $m -> $(printf %o $(( 8#$m & 8#750 ))) ($3)" code_backup_chmod code_backup_unchmod "$1" "$(printf %o $(( 8#$m & 8#750 )))" "$m"
}

# Perl settings files (gitweb.conf, config.pl): "$name = value;" with or without "our" before it.
code_backup_perl() { # get|set FILE NAME [VALUE]: NAME like $prevent_xss or $Conf{UmaskMode}. exit 3: written over several lines
  _PO=$1 _PN=$3 _PV=${4:-} LC_ALL=C awk '
    function norm(s) { gsub(/[ \t\047"]/, "", s); sub(/^(our|my|local)[$]/, "$", s); return s }
    BEGIN { want = norm(ENVIRON["_PN"]) }
    { L[++n] = $0 }
    pod { if ($0 ~ /^=cut/) pod = 0; next }
    /^=[a-z]/ { pod = 1; next }
    /^[ \t]*#/ { next }
    /^[ \t]*1;[ \t\r]*$/ { one = n }
    { t = $0; p = index(t, "="); if (!p || substr(t, p + 1, 1) ~ /[=~>]/ || norm(substr(t, 1, p - 1)) != want) next
      r = substr(t, p + 1); match(r, /^[ \t]*/); PRE = substr(t, 1, p + RLENGTH); r = substr(r, RLENGTH + 1)
      q = ""; e = 0
      for (i = 1; i <= length(r); i++) { c = substr(r, i, 1)
        if (q != "") { if (c == "\\") i++; else if (c == q) q = ""; continue }
        if (c == "\047" || c == "\"") q = c; else if (c == ";") { e = i; break } }
      if (!e) { long = 1; next }
      long = 0; m++; AT[m] = n; P[n] = PRE; V[n] = substr(r, 1, e - 1); sub(/[ \t]+$/, "", V[n]); T[n] = substr(r, e) }
    END {
      if (ENVIRON["_PO"] == "get") { if (long) exit 3; if (!m) exit 1; v = V[AT[m]]; if (v ~ /^\047.*\047$/ || v ~ /^".*"$/) v = substr(v, 2, length(v) - 2); print v; exit 0 }
      if (long) exit 3
      if (m) L[AT[m]] = P[AT[m]] ENVIRON["_PV"] T[AT[m]]
      else if (one) L[one] = ENVIRON["_PN"] " = " ENVIRON["_PV"] ";\n" L[one]
      else L[++n] = ENVIRON["_PN"] " = " ENVIRON["_PV"] ";"
      for (i = 1; i <= n; i++) print L[i] }' "$2"
}
code_backup_perl_set() { code_backup_perl set "$1" "$2" "$3"; }
code_backup_perl_get() { code_backup_perl get "$(_app_now "$1")" "$2"; }   # with the changes collected so far

# Is a stored password one of the few everybody tries first? For reports only; nothing is printed.
code_backup_hash_is() { # hash word
  local h=$1 w=$2 s
  case $h in
    '$apr1$'*) s=${h#\$apr1\$}; [[ $(openssl passwd -apr1 -salt "${s%%\$*}" -stdin <<<"$w" 2>/dev/null) == "$h" ]] ;;
    '{SHA}'*) [[ $(printf %s "$w" | openssl dgst -sha1 -binary 2>/dev/null | openssl base64 2>/dev/null) == "${h#\{SHA\}}" ]] ;;
    # $2y$ of Apache's htpasswd is the same as $2b$, which more versions of crypt() know.
    *) [[ -n $h ]] && CB_H=${h/#\$2y\$/\$2b\$} CB_W=$w perl -e 'my %e = %ENV; my $c = crypt($e{CB_W}, $e{CB_H}); exit((defined $c && $c eq $e{CB_H}) ? 0 : 1)' 2>/dev/null ;;
  esac
}
code_backup_weak_hash() { # hash name
  local w; for w in "$2" password admin changeme 123456 "$APP_KEY"; do code_backup_hash_is "$1" "$w" && return 0; done; return 1
}

# ---------- Jenkins ----------
# config.xml: signing in is required, no sign-up, anonymous users may not change anything; no Java options that switch
# protections off; not root; the home folder (credentials, keys) closed to others.
jenkins_env() { # variable -> its value in the systemd unit (Linux only: rc.conf has jenkins_... variables instead)
  [[ $APP_OS == linux && -n $APP_UNIT ]] || return 1
  systemctl cat "$APP_UNIT" 2>/dev/null | awk -v n="$1" '/^[ \t]*Environment=/ && match($0, "[=\"\047 \t]" n "=") {
      q = substr($0, RSTART, 1); v = substr($0, RSTART + RLENGTH)
      if (q == "\"" || q == "\047") { i = index(v, q); if (i) v = substr(v, 1, i - 1) } else sub(/[ \t].*/, "", v) }
    END { if (v == "") exit 1; print v }'
}
# The whole text with sign-in switched on. REALM=1: also accounts of its own (nobody could sign in before).
jenkins_login_stream() { # file realm deny-anonymous-read
  _JR=$2 _JD=$3 LC_ALL=C awk '
    function find(name,   p, from, c) { from = 1
      while ((p = index(substr(S, from), "<" name)) > 0) { p += from - 1; c = substr(S, p + length(name) + 1, 1); if (c ~ /[ \t\n\r\/>]/) return p; from = p + 1 } return 0 }
    function swap(name, new, cond,   a, e, tag, close_) {
      a = find(name)
      if (!a) { e = index(S, "</hudson>"); if (!e) { bad = 1; return } S = substr(S, 1, e - 1) "  " new "\n" substr(S, e); return }
      e = index(substr(S, a), ">"); if (!e) { bad = 1; return } tag = substr(S, a, e)
      if (cond != "" && !index(tag, cond)) return
      if (tag ~ /\/>$/) e = a + e; else { close_ = "</" name ">"; e = index(substr(S, a), close_); if (!e) { bad = 1; return } e = a + e - 1 + length(close_) }
      S = substr(S, 1, a - 1) new substr(S, e) }
    { S = S $0 "\n" }
    END {
      gsub(/<useSecurity>[ \t]*false[ \t]*<\/useSecurity>/, "<useSecurity>true</useSecurity>", S)
      if (!find("useSecurity")) swap("useSecurity", "<useSecurity>true</useSecurity>", "")
      swap("authorizationStrategy", "<authorizationStrategy class=\"hudson.security.FullControlOnceLoggedInAuthorizationStrategy\">\n    <denyAnonymousReadAccess>" ENVIRON["_JD"] "</denyAnonymousReadAccess>\n  </authorizationStrategy>", "$Unsecured")
      if (ENVIRON["_JR"] == 1) swap("securityRealm", "<securityRealm class=\"hudson.security.HudsonPrivateSecurityRealm\">\n    <disableSignup>true</disableSignup>\n    <enableCaptcha>false</enableCaptcha>\n  </securityRealm>", find("securityRealm") ? "$None" : "")
      if (bad) exit 1
      printf "%s", S }' "$1"
}
# Matrix security: rights of "anonymous" beyond looking are taken away; ALL=1: those too.
jenkins_matrix_stream() { # file all
  _JA=$2 LC_ALL=C awk '/^[ \t]*<permission>[^<]*:anonymous[ \t]*<\/permission>/ && (ENVIRON["_JA"] == 1 || $0 !~ /\.(Read|Discover|ViewStatus):anonymous/) {
      match($0, /^[ \t]*/); print substr($0, 1, RLENGTH) "<!-- disabled by cp scripts: " substr($0, RLENGTH + 1) " -->"; next } { print }' "$1"
}
# Java options that switch a protection off, or let anybody attach a debugger. Only lines that hold such options are read.
jenkins_java_stream() { # file; of rc.conf only the lines for Jenkins, other programs have theirs there
  _JO=$APP_OS LC_ALL=C awk '
    function cut(re) { while (match(l, re)) { l = substr(l, 1, RSTART - 1) substr(l, RSTART + RLENGTH); hit = 1 } }
    /^[ \t]*#/ || !/-D|-agentlib|-Xrunjdwp|-Xdebug/ || (ENVIRON["_JO"] == "freebsd" && !/^[ \t]*jenkins_/) { print; next }
    { l = $0; hit = 0; E = "[^ \t\"\047]*"
      cut("[ \t]*-Dhudson[.]security[.]csrf[.]GlobalCrumbIssuerConfiguration[.]DISABLE_CSRF_PROTECTION=[Tt]rue")
      cut("[ \t]*-Dhudson[.]model[.]DownloadService[.]noSignatureCheck=[Tt]rue")
      cut("[ \t]*-Djenkins[.]security[.]ClassFilterImpl[.]SUPPRESS_(WHITELIST|ALL)=[Tt]rue")
      cut("[ \t]*-Dhudson[.]model[.]User[.]allowNonExistentUserToLogin=[Tt]rue")
      cut("[ \t]*-Djenkins[.]security[.]seed[.]UserSeedProperty[.]disableUserSeed=[Tt]rue")
      cut("[ \t]*-Dpermissive-script-security[.]enabled=" E)
      cut("[ \t]*-(agentlib:jdwp|Xrunjdwp:)" E); cut("[ \t]*-Xdebug")
      if (match(l, /[ \t]*-Dhudson[.]model[.]DirectoryBrowserSupport[.]CSP=([ \t"\047]|$)/)) { p = RSTART; e = index(substr(l, p), "CSP=") + 3; l = substr(l, 1, p - 1) substr(l, p + e); hit = 1 }
      if (hit) sub(/=[ \t]+-/, "=-", l)
      print l }' "$1"
}
jenkins_false_stream() { echo false; }
jenkins_set() { # file path value why: app_set, but not for a value that is right already (see code_backup_edit), nor for one that is not there
  local v; v=$(app_get xml "$1" "$2") || return 0; [[ $v == "$3" ]] || app_set xml "$1" "$2" "$3" "$4"; }
jenkins_has_admin() { # config.xml strategy realm "account, account": is there an administrator once security is on again?
  local a; case $2 in *FullControlOnceLoggedIn*) return 0 ;; *Legacy*) a=admin ;; *Matrix*) a=$(sed -n -E 's/.*Hudson\.Administer:([^<]+)<.*/\1/p' "$1" | grep -vx anonymous) ;; *) return 1 ;; esac
  [[ -n $a ]] || return 1
  [[ -z $3 || $3 == *'$None' || $3 == *HudsonPrivateSecurityRealm ]] || return 0   # accounts of a directory server: not known here
  grep -qx authenticated <<<"$a" && return 0
  grep -qxiF -f <(tr ',' '\n' <<<"$4" | sed 's/^ *//' | grep .) <<<"$a"
}
jenkins_harden() {
  local home acct cfg us strat realm f n h any deny port path opts="" closes="" probe="" files=() edited=() users=0 names="" root=0
  if [[ $APP_OS == freebsd ]]; then
    home=$(_app_rc_get jenkins_home) || home=/usr/local/jenkins
    acct=$(_app_rc_get jenkins_user) || acct=jenkins
    opts="$(_app_rc_get jenkins_args 2>/dev/null) "; files=(/etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/jenkins /usr/local/etc/rc.conf.d/jenkins)
  else
    home=$(jenkins_env JENKINS_HOME) || home=/var/lib/jenkins
    acct=$([[ -n $APP_UNIT ]] && _app_prop_get "$APP_UNIT" "[Service]User")
    opts="$(jenkins_env JENKINS_OPTS 2>/dev/null) "; files=(/etc/default/jenkins /etc/systemd/system/jenkins.service /etc/systemd/system/jenkins.service.d/*.conf)
  fi
  [[ $acct == root ]] && root=1
  if (( root )) && id jenkins >/dev/null 2>&1; then app_together; app_do "files root wrote go to jenkins" code_backup_chown - jenkins /var/log/jenkins.log; fi
  [[ -z $acct || $acct == root ]] && acct=jenkins
  app_user "$acct" "every job would run with root's rights" own="$(code_backup_own "$home" /var/cache/jenkins /var/log/jenkins /var/run/jenkins)"
  app_apart

  for f in "${files[@]}"; do
    [[ -f $f ]] || continue
    n=$([[ $APP_OS == freebsd ]] && k='jenkins_' || k=''; sed -n -E '/^[[:space:]]*#/!s/^[[:space:]]*'"$k"'.*jdwp[^[:space:]"'\'']*address=([^,[:space:]"'\'']*:)?([0-9]+).*/\2/p' "$f" | tail -1); [[ -n $n ]] && closes+=" $n"
    code_backup_edit "$f" "no Java options that switch Jenkins's protections off or open a debugger" jenkins_java_stream
    grep -vE '^[[:space:]]*#' "$f" | grep -qiE -- '-Dcom\.sun\.management\.jmxremote\.authenticate=false' && report "$APP_TITLE: $f opens Java's management port without a password (jmxremote.authenticate=false): whoever reaches it can run code - remove the jmxremote options unless the README needs them"
  done

  port=$(sed -n -E 's/.*--httpPort=([0-9-]+).*/\1/p' <<<"$opts"); [[ -n $port ]] || port=$(jenkins_env JENKINS_PORT) || port=8080
  cfg=$home/config.xml
  if [[ ! -f $cfg ]]; then info "$APP_TITLE: no $cfg yet: finish its set-up (first administrator) in the browser"
  else
    for f in "$home"/users/*/config.xml; do
      [[ -f $f ]] || continue
      h=$(sed -n -E 's/.*<passwordHash>(.*)<\/passwordHash>.*/\1/p' "$f" | head -1); [[ $h == '#'* ]] || continue
      users=$((users+1)); n=$(sed -n -E 's/.*<id>(.*)<\/id>.*/\1/p' "$f" | head -1); names+="${names:+, }${n:-$(basename "$(dirname "$f")")}"
      [[ $h == '#jbcrypt:'* ]] && (( users <= 15 )) && code_backup_weak_hash "${h#\#jbcrypt:}" "${n:-admin}" && report "$APP_TITLE: the account '$n' has a password everybody tries first - give it a new one (tell its owner)"
    done
    us=$(app_get xml "$cfg" hudson/useSecurity); strat=$(app_get xml "$cfg" hudson/authorizationStrategy@class); realm=$(app_get xml "$cfg" hudson/securityRealm@class)
    if [[ ${us,,} == false && -n $strat && $strat != *'$Unsecured' ]] && ! jenkins_has_admin "$cfg" "$strat" "$realm" "$names"; then
      report "$APP_TITLE: security is switched off, so everybody is administrator, and with the saved rights ($strat) the script finds nobody who would be administrator with it on - in the browser: Manage Jenkins, Security: give your administrator all rights and switch it on"
    elif [[ ${us,,} == false || $strat == *'$Unsecured' || -z $strat ]]; then
      [[ $JENKINS_ANONYMOUS_READ == [Yy]* ]] && deny=false || deny=true
      if [[ -z $realm || $realm == *'$None' || $realm == *HudsonPrivateSecurityRealm ]]; then
        if (( users )); then code_backup_edit "$cfg" "signing in is required (accounts: $names); without it everybody is administrator" jenkins_login_stream "$([[ $realm == *HudsonPrivateSecurityRealm ]] && echo 0 || echo 1)" "$deny"
        else report "$APP_TITLE: everybody is administrator (no security in $cfg) and there is no account to sign in with - in the browser: Manage Jenkins, Security: Jenkins' own user database, create the administrator, then 'Logged-in users can do anything'"; fi
      else code_backup_edit "$cfg" "signing in is required; without it everybody is administrator" jenkins_login_stream 0 "$deny"; fi
      strat=$(app_get xml "$cfg" hudson/authorizationStrategy@class); realm=$(app_get xml "$cfg" hudson/securityRealm@class)
    fi
    if [[ $realm == *HudsonPrivateSecurityRealm && $JENKINS_SIGNUP != [Yy]* && $(app_get xml "$cfg" hudson/securityRealm/disableSignup) != true ]]; then app_set xml "$cfg" hudson/securityRealm/disableSignup true "nobody can make an account for himself"; fi
    if [[ $strat == *FullControlOnceLoggedIn* && $(app_get xml "$cfg" hudson/authorizationStrategy/denyAnonymousReadAccess) != true ]]; then
      case $JENKINS_ANONYMOUS_READ in
        [Nn]*) app_set xml "$cfg" hudson/authorizationStrategy/denyAnonymousReadAccess true "jobs and logs are only for people who signed in" ;;
        [Yy]*) : ;;
        *) report "$APP_TITLE: everybody can read jobs and build logs without signing in - when the README does not want that, set JENKINS_ANONYMOUS_READ=\"no\"" ;;
      esac
    fi
    if [[ $strat == *Matrix* ]]; then
      any=$([[ $JENKINS_ANONYMOUS_READ == [Nn]* ]] && echo 1 || echo 0)
      if grep -q 'Hudson\.Administer:anonymous' "$cfg" && ! grep -oE 'Hudson\.Administer:[^<]+' "$cfg" | grep -qvE ':anonymous[[:space:]]*$'; then
        report "$APP_TITLE: anonymous is administrator and nobody else is (matrix in $cfg) - give your administrator that right in the browser first, then run this again"
      else
        # Jobs in folders in folders, and agents, have rights of their own.
        while IFS= read -r f; do jenkins_xml_ok "$f" >/dev/null 2>&1 || [[ $f == "$cfg" ]] || { report "$APP_TITLE: $f cannot be read, but gives rights to people who did not sign in - look at it"; continue; }
          code_backup_edit "$f" "no rights to change anything for people who did not sign in" jenkins_matrix_stream "$any" && [[ -n ${_APP_COPY[$(_app_real "$f")]:-} ]] && edited+=("$f")
        done < <(echo "$cfg"; grep -rl --include=config.xml --exclude-dir=builds --exclude-dir=workspace ':anonymous[[:space:]]*</permission>' "$home/jobs" "$home/nodes" 2>/dev/null)
      fi
      grep -q 'Hudson\.Administer:authenticated' "$cfg" && report "$APP_TITLE: everybody who signed in is administrator (matrix in $cfg) - only the README's administrators should be"
      [[ -z $JENKINS_ANONYMOUS_READ ]] && grep -q 'Read:anonymous' "$cfg" && report "$APP_TITLE: people who did not sign in can read (matrix) - when the README does not want that, set JENKINS_ANONYMOUS_READ=\"no\""
    fi
    grep -qE '<sid[^>]*>anonymous</sid>' "$cfg" && report "$APP_TITLE: a role is given to anonymous (role strategy in $cfg) - check what it may do"
    n=$(app_get xml "$cfg" hudson/slaveAgentPort)
    # 0 is a free port, another one after every start: its going away is no fault.
    if [[ $n == 0 ]]; then for f in $(_app_ports "${APP_UNITS[@]}"); do [[ " $opts" == *"Port=${f#*/} "* || ${f#*/} == "$port" ]] || closes+=" ${f#*/}"; done; fi
    [[ $n =~ ^[0-9]+$ ]] && ! compgen -G "$home/nodes/*/config.xml" >/dev/null && report "$APP_TITLE: it listens for build agents (port ${n/#0/random}) and has none - Manage Jenkins, Security, Agents: Disable, unless the README has agents"
    f=$home/jenkins.security.apitoken.ApiTokenPropertyConfiguration.xml
    if [[ -f $f ]]; then
      for n in tokenGenerationOnCreationEnabled creationOfLegacyTokenEnabled; do jenkins_set "$f" "jenkins.security.apitoken.ApiTokenPropertyConfiguration/$n" false "no old-style tokens, which can be read again later"; done
    fi
    f=$home/secrets/slave-to-master-security-kill-switch
    [[ -f $f ]] && grep -qi true "$f" && code_backup_edit "$f" "a build agent cannot give the controller orders" jenkins_false_stream
    f=$home/hudson.model.UpdateCenter.xml
    if [[ -f $f ]]; then
      code_backup_edit "$f" "plugins and updates over https" jenkins_update_stream
      while IFS= read -r n; do report "$APP_TITLE: plugins come from another place than jenkins.io: $n ($f)"; done < <(sed -n -E 's/.*<url>(.*)<\/url>.*/\1/p' "$f" | grep -viE '^https?://([a-z0-9.-]+\.)?jenkins(-ci\.org|\.io)/')
    fi
    for f in "$home"/init.groovy "$home"/init.groovy.d/*.groovy; do [[ -f $f ]] && report "$APP_TITLE: $f runs at every start with all rights - read it and remove what the README does not need"; done
    f=$(jenkins_env CASC_JENKINS_CONFIG) || f=$home/jenkins.yaml
    [[ -e $f ]] && compgen -G "$home/plugins/configuration-as-code*" >/dev/null && report "$APP_TITLE: $f is read at every start and overrides $cfg - set the same there (jenkins: securityRealm, authorizationStrategy)"
    f=$home/scriptApproval.xml
    [[ -f $f ]] && grep -qE '<string>[^<]*(java\.lang\.Runtime|ProcessGroovyMethods|java\.lang\.ProcessBuilder|jenkins\.model\.Jenkins getInstance|Jenkins get<)' "$f" && report "$APP_TITLE: scripts of jobs may start programs outside the sandbox (approved signatures in $f) - Manage Jenkins, In-process Script Approval"
  fi
  code_backup_dir "$home" "$acct" "saved passwords, keys and build logs are in it" "$root"
  code_backup_dir "$home/secrets" "$acct" "the keys to all saved passwords are in it" "$root"

  path=$(sed -n -E 's/.*--prefix=([^[:space:]"]+).*/\1/p' <<<"$opts"); [[ -n $path ]] || path=$(jenkins_env JENKINS_PREFIX) || path=""
  (( port > 0 )) && probe="app_http_ok http://127.0.0.1:$port${path%/}/login"
  app_commit check="jenkins_xml_ok $(printf '%q ' "$cfg" "${edited[@]}")" wait=150 closes="${closes# }" ${probe:+probe="$probe"} done="signing in is required, no sign-up, no rights for strangers, own account, its folder closed to others"
  (( ! root )) || code_backup_own_again "$acct" "$home"
}
jenkins_update_stream() { sed -E 's,<url>http://updates\.jenkins(-ci\.org|\.io)/,<url>https://updates.jenkins.io/,' "$1"; }
jenkins_xml_ok() { # files: config.xml and those changed here. Another job that was broken before is no reason to leave Jenkins open.
  # Jenkins has no config test. Its files are XML 1.1, which few parsers read, so the first line and coded characters are left out
  command -v python3 >/dev/null || return 0
  python3 -I - "$@" <<'PY'
import re, sys, os
import xml.etree.ElementTree as E
for f in sys.argv[1:]:
    if os.path.isfile(f):
        try: E.fromstring(re.sub(rb"^\s*<\?xml.*?\?>|&#x?[0-9A-Fa-f]+;", b"", open(f, "rb").read()))
        except E.ParseError as x: sys.exit("%s: %s" % (f, x))
PY
}

# ---------- Subversion: svnserve ----------
# conf/svnserve.conf of every repository: nobody commits without a login; passwords private (they are plain text); the
# service does not run as root. svnserve reads these files at every connection, so they need no restart.
svnserve_lines() { # -> the command lines it is started with, wherever the system keeps them
  { if [[ $APP_OS == freebsd ]]; then _app_rc_get svnserve_flags || _app_rcd_default svnserve_flags
    elif [[ -n $APP_UNIT ]]; then _app_prop_get "$APP_UNIT" "[Service]ExecStart"; systemctl cat "$APP_UNIT" 2>/dev/null | sed -n -E 's/^[[:space:]]*EnvironmentFile=-?//p' | while IFS= read -r f; do [[ -f $f ]] && cat "$f"; done; fi
    cat /etc/init.d/*svn* /etc/default/*svn* /etc/inetd.conf /etc/xinetd.d/*svn* /etc/rc.local
    ps -axo args= | grep '[s]vnserve '; } 2>/dev/null | grep -vE '^[[:space:]]*#'
}
svnserve_option() { sed -n -E "s/^(.*[[:space:]\"'=])?($1)[[:space:]=]*(\\/[^[:space:]\"';]+).*/\\3/p" | sort -u; }   # command lines -> the path behind an option
svnserve_roots() { # command lines -> folders with repositories
  local r=""
  r=$(svnserve_option '-r|--root' <<<"$1" | grep -v '[$%]')
  [[ -n $r || $APP_OS != freebsd ]] || r=$(_app_rc_get svnserve_data) || r=/var/db/svn
  [[ -n $r && $r != / && $r != *[\$%]* ]] && { echo "$r"; return; }
  printf '%s\n' /srv/svn /srv/repos /srv/subversion /srv/git /var/svn /var/lib/svn /var/lib/subversion /home/svn /opt/svn /var/db/svn /usr/local/svn /usr/local/repositories
}
# Subversion's own format, which the ini editor does not know in full: "key: value" is the same as "key = value", an
# indented line belongs to the value above it, # is a comment only in the first column, %(other)s is another key's value.
svnserve_conf() { # get|set FILE SECTION KEY [VALUE]; get: 1 when it is not set
  _SO=$1 _SS=$3 _SK=$4 _SV=${5:-} LC_ALL=C awk '
    function trim(s) { gsub(/^[ \t\r]+|[ \t\r]+$/, "", s); return s }
    BEGIN { sec = tolower(ENVIRON["_SS"]); key = tolower(ENVIRON["_SK"]) }
    { L[++n] = $0 }
    /^#/ || /^[ \t\r]*$/ { k = ""; next }
    /^\[/ { s = $0; sub(/^\[/, "", s); sub(/\].*$/, "", s); now = tolower(trim(s)); if (now == sec) hdr = n; k = ""; next }
    /^[ \t]/ { if (k != "") { V[now, k] = V[now, k] " " trim($0); if (now == sec && k == key) MORE[n] = at } next }
    { p = match($0, /[:=]/); if (!p) { k = ""; next }
      k = tolower(trim(substr($0, 1, p - 1))); V[now, k] = trim(substr($0, p + 1))
      if (now == sec && k == key) { at = n; r = substr($0, p + 1); match(r, /^[ \t]*/); PRE = substr($0, 1, p + RLENGTH) } }
    END {
      if (ENVIRON["_SO"] == "get") { if (!at) exit 1; v = V[sec, key]
        for (i = 0; i < 5 && match(v, /%\([^)]*\)s/); i++) { o = tolower(substr(v, RSTART + 2, RLENGTH - 4)); v = substr(v, 1, RSTART - 1) (((sec, o) in V) ? V[sec, o] : V["default", o]) substr(v, RSTART + RLENGTH) }
        print v; exit 0 }
      new = ENVIRON["_SK"] " = " ENVIRON["_SV"]
      for (i = 1; i <= n; i++) { if (i == at) print PRE ENVIRON["_SV"]; else if (at && MORE[i] == at) print "# disabled by cp scripts: " L[i]; else print L[i]
        if (!at && i == hdr) print new }
      if (!at && !hdr) print "[" ENVIRON["_SS"] "]\n" new }' "$2"
}
svnserve_conf_set() { svnserve_conf set "$@"; }
svnserve_get() { svnserve_conf get "$(_app_now "$1")" "$2" "$3"; }   # with the changes collected so far
svnserve_users() { # passwd file -> "name<TAB>password"
  awk '/^#/ || /^[ \t\r]*$/ { next } /^\[/ { u = (tolower($0) ~ /^\[users\]/); next } u && (p = match($0, /[:=]/)) { k = substr($0, 1, p - 1); v = substr($0, p + 1); sub(/[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t\r]+$/, "", v); print k "\t" v }' "$1"
}
svnserve_harden() {
  local f d r repos=() acct owner="" db az n p confs=() global="" open="" w lines
  lines=$(svnserve_lines); global=$(svnserve_option --config-file <<<"$lines" | head -1)
  acct=root
  if [[ $APP_OS == freebsd ]]; then acct=$(_app_rc_get svnserve_user) || acct=svn; id "$acct" >/dev/null 2>&1 || acct=svn; [[ $acct == root ]] && id svn >/dev/null 2>&1 && acct=svn
  elif [[ -n $APP_UNIT ]]; then acct=$(_app_prop_get "$APP_UNIT" "[Service]User"); acct=${acct:-root}; fi
  while IFS= read -r r; do [[ -d $r ]] && while IFS= read -r f; do confs+=("$f"); done < <(find "$r" -maxdepth 5 -path '*/conf/svnserve.conf' -type f 2>/dev/null); done < <(svnserve_roots "$lines")
  [[ -n $global && -f $global ]] && confs+=("$global")
  (( ${#confs[@]} )) || { report "$APP_TITLE: no repository found (conf/svnserve.conf) - find where they are and look at anon-access in that file yourself (read or none, not write)"; }

  for f in "${confs[@]}"; do
    d=${f%/*}; [[ -f $f ]] || continue
    [[ $f == "$global" ]] && w="every repository ($f)" || w=${d%/*}
    # The account the repositories belong to is the one the service should have.
    r=$(_app_fowner "${d%/*}/db" 2>/dev/null); [[ -n $r && $r != root ]] && { [[ -z $owner || $owner == "$r" ]] && owner=$r || owner="-"; }
    [[ $r == root ]] && owner="-"
    db=$(svnserve_get "$f" general password-db) || db=""; [[ -n $db && $db != /* ]] && db=$d/$db
    # Every word but write and read, "no" for example, closes the repository to strangers. Without the line they can read.
    r=$(svnserve_get "$f" general anon-access) || r=read
    if [[ $r == write || $r == read ]]; then
      if [[ $SVNSERVE_ANON_READ == [Nn]* ]]; then code_backup_edit "$f" "anon-access = none: reading needs a login (SVNSERVE_ANON_READ=no)" svnserve_conf_set general anon-access none
      else
        [[ $r == read ]] || code_backup_edit "$f" "anon-access = read: anybody could commit without a login" svnserve_conf_set general anon-access read
        [[ $SVNSERVE_ANON_READ == [Yy]* ]] || open+=" $w"
      fi
    fi
    r=$(svnserve_get "$f" sasl use-sasl) || r=no
    if [[ ! ${r,,} =~ ^(true|yes|on|1)$ ]] && { [[ -z $db || ! -f $db ]] || [[ -z $(svnserve_users "$db") ]]; }; then
      report "$APP_TITLE: $w has no accounts, so nobody can commit with a login - set password-db = passwd in $f and add the README's users to $d/passwd"
    fi
    if [[ -n $db && -f $db ]]; then
      app_secret "$db" "$([[ $acct == root && $owner != "" && $owner != - ]] && echo "$owner" || echo "$acct")" "the passwords in it are plain text"
      while IFS=$'\t' read -r n p; do app_weak_password "$p" "$n" && report "$APP_TITLE: '$n' has a weak password in $db - choose a long one (tell its owner)"; done < <(svnserve_users "$db")
    fi
    az=$(svnserve_get "$f" general authz-db) || az=""; [[ -n $az && $az != /* ]] && az=$d/$az
    if [[ -n $az && -f $az ]]; then
      app_nowrite "$az" "it says who may do what"
      grep -qE '^[[:space:]]*(\*|\$anonymous)[[:space:]]*[:=][[:space:]]*rw' "$az" && report "$APP_TITLE: $az gives everybody (*) the right to commit - list the README's users or groups instead"
    fi
    app_nowrite "$f" "it says who may do what"
    for p in "${d%/*}"/hooks/*; do
      [[ -f $p && -x $p && $p != *.tmpl ]] || continue
      app_nowrite "$p" "Subversion runs it"
      code_backup_foreign "$p" && report "$APP_TITLE: hook $p runs by itself at commits (${p##*/}) - read it, and remove it when the README does not need it"
    done
  done
  [[ $owner == - || -z $owner ]] && r=svn || r=$owner
  code_backup_inetd svnserve "$r"
  [[ -n $open ]] && report "$APP_TITLE: everybody can read without a login:$open - when the README does not want that, set SVNSERVE_ANON_READ=\"no\""
  app_commit how="$([[ -n $global ]] && echo restart || echo none)" done="nobody commits without a login, password files private"

  # From here on it has to be restarted.
  [[ -n $APP_UNIT ]] || return 0
  if [[ $APP_OS == freebsd ]]; then app_user svn "a Subversion server needs no root rights" own="$(code_backup_own "$(svnserve_roots "$lines" | head -1)")"
  elif [[ $acct == root ]]; then
    if [[ -n $owner && $owner != - ]]; then
      for f in "${confs[@]}"; do [[ -d ${f%/conf/*}/db ]] && repos+=("${f%/conf/*}"); done
      app_together
      app_dropin User "$owner" "a Subversion server needs no root rights (the repositories belong to $owner)"
      [[ $(_app_prop_get "$APP_UNIT" "[Service]Group") =~ ^(root|0)$ ]] && app_dropin Group "$(id -gn "$owner")" "its group, too"
      # What it wrote as root (locks, revisions) it could not open any more.
      [[ -n $(find "${repos[@]}" -user root 2>/dev/null | head -1) ]] && app_do "files root wrote in the repositories go to $owner" _app_chown - "$owner" "${repos[@]}"
      f=$(svnserve_option --log-file <<<"$lines" | head -1); [[ -n $f && -f $f && $(_app_fowner "$f") == root ]] && app_do "its log $f goes to $owner" code_backup_chown - "$owner" "$f"
      # A file with the process id in /run could not be written any more, and it would not start; systemd finds the process without it.
      f=$(svnserve_option --pid-file <<<"$lines" | head -1)
      if [[ -n $f && $(_app_fowner "${f%/*}") != "$owner" ]]; then
        app_arg_drop unit --pid-file "only root can write there" value
        [[ -z $(_app_prop_get "$APP_UNIT" "[Service]PIDFile") ]] || app_dropin PIDFile "" "the file is not written any more"
      fi
      app_apart
    elif (( ${#confs[@]} )); then report "$APP_TITLE: $APP_UNIT runs as root - make an account for it, give it the repositories (chown -R) and set User= in the unit"; fi
  fi
  for w in unit rc:svnserve_flags; do app_arg_drop "$w" --log-file "a log nobody can read is none" value if='^/dev/null$'; done
  app_commit done="own account"
}

# ---------- git daemon ----------
# The program behind git:// addresses. It knows no logins, so nobody may push through it (GIT_DAEMON_PUSH="yes" when the
# README really wants that); it runs as its own account. Its options are found wherever the system keeps them: the
# init script's defaults, the runit script of git-daemon-run, a systemd unit, inetd, rc.conf.
git_daemon_stream() { # file push(yes|no): options that open it are taken out, other text stays
  _GP=$2 LC_ALL=C awk '
    # w away where it stands as a word of its own, with one side of the blanks around it
    function cut(w,   p, from, b, a, h, r) { from = 1
      while ((p = index(substr(l, from), w)) > 0) { p += from - 1; h = substr(l, 1, p - 1); r = substr(l, p + length(w))
        b = (h == "") ? " " : substr(h, length(h)); a = (r == "") ? " " : substr(r, 1, 1)
        if (b !~ /[ \t"\047=]/ || a !~ /[ \t\r"\047\\]/) { from = p + 1; continue }
        if (a ~ /[ \t]/) sub(/^[ \t]+/, "", r); else sub(/[ \t]+$/, "", h)
        if (h ~ /[^ \t]$/ && r ~ /^\\/) r = " " r
        l = h r } }
    /^[ \t]*#/ { print; next }
    { l = $0
      if (ENVIRON["_GP"] != "yes") { cut("--enable=receive-pack"); cut("--allow-override=receive-pack") }
      cut("--log-destination=none"); cut("--max-connections=0")
      print l }' "$1"
}
# "[daemon] receivepack = true" may stand on one line, or twice: git itself takes it out.
git_daemon_unset_stream() { local t rc; t=$(mktemp) || return 1; cat "$1" >"$t" && git config -f "$t" --unset-all daemon.receivepack && cat "$t"; rc=$?; rm -f "$t"; return $rc; }
git_daemon_nopush() { # settings file "why"
  [[ -f $1 ]] || return 0
  [[ $(git config -f "$(_app_now "$1")" --type=bool --get daemon.receivepack 2>/dev/null) == true ]] && code_backup_edit "$1" "daemon.receivepack off: $2" git_daemon_unset_stream
  if git config -f "$1" --includes --show-origin --type=bool --get-all daemon.receivepack 2>/dev/null | awk -F'\t' -v f="file:$1" '$1 != f && $2 == "true" { bad = 1 } END { exit !bad }'; then report "$APP_TITLE: $1 reads another file (include) that turns daemon.receivepack on: $2 - take it out there"; fi
}
git_daemon_words() { # -> its options, from every place
  local f; for f in "$@"; do [[ -f $f ]] && grep -vE '^[[:space:]]*#' "$(_app_now "$f")"; done 2>/dev/null | tr '\n\\' '  '; }
# After a change the program must still hand out what it did before. The runit version is restarted here, because no
# systemd unit stands for it: only when its script is newer than the running program.
git_daemon_probe() { # url...
  local u; git_daemon_runit
  for u; do GIT_TERMINAL_PROMPT=0 timeout 10 git ls-remote "$u" >/dev/null 2>&1 || return 1; done
}
git_daemon_runit() {
  local s=/etc/sv/git-daemon p
  command -v sv >/dev/null && p=$(readlink -f "$s/supervise" 2>/dev/null)/pid && [[ -s $p && $s/run -nt $p ]] || return 0
  sv -w 10 restart "$s"; for p in 1 2 3; do sleep 1; sv status "$s" | grep -q '^run:' && return 0; done; return 0
}
git_daemon_unit() { # is there a systemd unit that starts the program itself (not the init script, which has to be root)?
  local s; [[ $APP_OS == linux && -n $APP_UNIT ]] && s=$(_app_prop_get "$APP_UNIT" "[Service]ExecStart") && [[ $s =~ git[-\ ]daemon && $s != */etc/init.d/* ]]; }
git_daemon_harden() {
  local f r d n words push=no files=() dirs=() base="" port=9418 host=127.0.0.1 repos=() urls=() hidden="" u acct root=0 other=0 named="" was="" stale=0
  [[ $GIT_DAEMON_PUSH == [Yy]* ]] && push=yes
  if [[ $APP_OS == freebsd ]]; then files=(/etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/git_daemon /usr/local/etc/rc.conf.d/git_daemon /etc/inetd.conf)
  else for f in /etc/default/git-daemon /etc/sv/git-daemon/run /etc/systemd/system/git*.service /etc/systemd/system/git*.service.d/*.conf /etc/xinetd.d/*git* /etc/inetd.conf; do [[ -f $f ]] && files+=("$f"); done
    # The options may be in a file the unit names.
    for f in /etc/systemd/system/git*.service; do [[ -f $f ]] && grep -qE 'git[-_ ]daemon' "$f" || continue
      while IFS= read -r d; do [[ $d == /etc/* && -f $d ]] && ! in_list "$d" "${files[@]}" && { files+=("$d"); named+=" $d "; }; done < <(sed -n -E 's/^[[:space:]]*EnvironmentFile=-?"?([^"[:space:]]+).*/\1/p' "$f")
    done
  fi
  for f in "${files[@]}"; do
    [[ -f $f ]] || continue; [[ $named != *" $f "* ]] && [[ $f == */git*.service || $f == *.conf ]] && ! grep -qE 'git[-_ ]daemon' "$f" && continue
    code_backup_edit "$f" "git:// knows no logins: nobody pushes through it; no unlimited connections, logging stays on" git_daemon_stream "$push"
  done

  words=$(git_daemon_words "${files[@]}")
  if [[ $APP_OS == freebsd ]]; then
    words="$(_app_rc_get git_daemon_flags || _app_rcd_default git_daemon_flags) "; d=$(_app_rc_get git_daemon_directory) || d=/usr/local/git; dirs=("$d")
  fi
  f=/etc/default/git-daemon
  if [[ $APP_OS == linux && -f $f ]]; then
    [[ $(app_get sh "$f" GIT_DAEMON_USER || echo gitdaemon) =~ ^(root|0)?$ ]] && root=1
    base=$(app_get sh "$f" GIT_DAEMON_BASE_PATH) || base=/var/lib; d=$(app_get sh "$f" GIT_DAEMON_DIRECTORY) || d=/var/lib/git; dirs+=("$d")
  fi
  f=/etc/sv/git-daemon/run
  if [[ -f $f ]]; then
    git_daemon_account_stream "$f" | cmp -s - "$f" || root=1
    grep -vE '^[[:space:]]*#' "$f" | tr '\n\\' '  ' | grep -qE 'chpst .*git-daemon' || report "$APP_TITLE: $f does not change to the account gitdaemon (chpst -ugitdaemon), so it runs as root"
  fi
  [[ $APP_OS == freebsd ]] && acct=git_daemon || acct=gitdaemon
  if [[ $APP_OS == freebsd ]]; then [[ $(_app_rc_get git_daemon_user) =~ ^(root|0)$ ]] && root=1
  elif git_daemon_unit && [[ $(_app_prop_get "$APP_UNIT" "[Service]User") =~ ^(root|0)?$ ]]; then
    u=$(app_arg_get unit --user) || u=""; [[ $u =~ ^(root|0)?$ ]] && root=1
  fi

  [[ $words =~ --port=([0-9]+) ]] && port=${BASH_REMATCH[1]}
  [[ $words =~ --listen=([0-9.]+) && ${BASH_REMATCH[1]} != 0.0.0.0 ]] && host=${BASH_REMATCH[1]}
  [[ $words =~ --base-path=([^[:space:]\"\'\$]+) ]] && base=${BASH_REMATCH[1]}
  if [[ $words =~ git-daemon[[:space:]](.*) || $words =~ git[[:space:]]daemon[[:space:]](.*) ]]; then for u in ${BASH_REMATCH[1]}; do u=${u//[\"\']/}; [[ $u == /* && -d $u ]] && dirs+=("$u"); done; fi
  [[ -n $base ]] && (( ${#dirs[@]} == 0 )) && dirs=("$base")
  for d in "${dirs[@]}" "$base"; do [[ $d == / || $d == /home || $d == /etc || $d == /root ]] && report "$APP_TITLE: it serves $d - give it only the folder with the repositories"; done
  (( ${#dirs[@]} )) || [[ -n $base ]] || report "$APP_TITLE: it is not told which folder to serve, so it hands out repositories from the whole disk - name the folder at the end of its command line"
  # A unit that starts it for each connection is never "running", so its account is read from the file.
  for f in /etc/systemd/system/git*@.service; do [[ -f $f ]] && grep -qE 'git[-_ ]daemon' "$f" && ! grep -qE '^[[:space:]]*User=[^[:space:]]' "$f" "$f".d/*.conf 2>/dev/null && report "$APP_TITLE: $f names no account, so it runs as root - User=$acct (the repositories must belong to it)"; done
  [[ $words == *--access-hook=* ]] && report "$APP_TITLE: it runs a program for every request (--access-hook) - read it"
  code_backup_inetd 'git[- ]daemon' "$acct"
  git_acct_harden "$acct"
  [[ $words == *--user-path* ]] && report "$APP_TITLE: it serves folders inside people's homes (--user-path) - remove it unless the README wants that"

  while IFS= read -r f; do r=${f%/HEAD}; [[ -d $r/objects && -d $r/refs ]] && ! in_list "$r" "${repos[@]}" && repos+=("$r")
  done < <(for d in "${dirs[@]}"; do [[ -d $d && $d != / ]] && find "$d" -maxdepth 5 -name HEAD -type f -not -path '*/logs/*' -not -path '*/refs/*' 2>/dev/null; done | sort -u | head -200)
  for r in "${repos[@]}"; do
    [[ -e $r/git-daemon-export-ok ]] || hidden+=" $r"
    [[ $push == yes ]] || git_daemon_nopush "$r/config" "anybody could push to it over git://"
    git_repo_harden "$r"
    if (( ${#urls[@]} < 4 )) && [[ -z $base || $r == "$base"/* ]]; then u="git://$host:$port/${r#"${base%/}"/}"; [[ -z $base ]] && u="git://$host:$port$r"; GIT_TERMINAL_PROMPT=0 timeout 5 git ls-remote "$u" >/dev/null 2>&1 && urls+=("$u"); fi
  done
  if (( root )); then
    if ! id "$acct" >/dev/null 2>&1; then report "$APP_TITLE: it runs as root - make an account for it (useradd -r $acct) and run this again"
    else
      app_together
      [[ -f /etc/default/git-daemon ]] && app_set sh /etc/default/git-daemon GIT_DAEMON_USER "$acct" "it needs no root rights" ok='!~^(root|0)?$' unset=ok
      code_backup_edit /etc/sv/git-daemon/run "it needs no root rights" git_daemon_account_stream
      app_user "$acct" "it needs no root rights"
      if [[ $APP_OS == linux && -n $APP_UNIT ]]; then
        app_arg unit --user "$acct" "it needs no root rights" ok='!~^(root|0)$' unset=ok
        if git_daemon_unit && [[ $(app_arg_get unit --user) != "$acct" ]]; then
          # Only root can write a process id into /run, so there it starts as root and gives that up by itself.
          if [[ $words =~ --pid-file=([^[:space:]\"\']+) && $(_app_fowner "$(dirname "${BASH_REMATCH[1]}")") != "$acct" ]]; then
            for f in "$(_app_unit_main "$APP_UNIT")" /etc/systemd/system/"$APP_UNIT".service.d/*.conf; do [[ $f == /etc/* ]] && code_backup_edit "$f" "it needs no root rights" git_daemon_user_stream "$acct"; done
          fi
          [[ $(app_arg_get unit --user) == "$acct" ]] || app_dropin User "$acct" "it needs no root rights"
        fi
      fi
      # Git hands out only repositories of the account it runs as; for others it wants safe.directory. Set for this program
      # alone, in a file of its own: the versions of Debian 12 and Ubuntu 22.04 take no single paths there.
      for r in "${repos[@]}"; do [[ $(_app_fowner "$r") == "$acct" ]] || other=1; done
      if (( other )); then
        d=$APP_ETC/git-daemon.gitconfig; app_set ini "$d" '[safe]directory' '*' "it may read the repositories of other accounts" create
        for f in /etc/default/git-daemon /etc/sv/git-daemon/run; do code_backup_edit "$f" "it reads $d" git_daemon_env_stream "$d"; done
        if [[ $APP_OS == freebsd ]]; then app_rc git_daemon_env "GIT_CONFIG_GLOBAL=$d" "it reads that file"
        elif git_daemon_unit; then app_set ini "/etc/systemd/system/$APP_UNIT.service.d/cp-repositories.conf" '[Service]Environment' "GIT_CONFIG_GLOBAL=$d" "it reads that file" create; fi
      fi
      app_apart
    fi
  fi
  [[ $push == yes ]] || git_daemon_nopush "$APP_ETC/gitconfig" "anybody could push to every repository over git://"
  # Every repository it hands out is marked for export already: --export-all only adds the ones somebody did not mark.
  if [[ $words == *--export-all* && $GIT_DAEMON_EXPORT_ALL != [Yy]* ]] && (( ${#repos[@]} )) && [[ -z $hidden || $GIT_DAEMON_EXPORT_ALL == [Nn]* ]]; then
    for f in "${files[@]}"; do [[ -f $f ]] && grep -q -- '--export-all' "$f" && code_backup_edit "$f" "it hands out only the repositories marked for export (git-daemon-export-ok)" git_daemon_noexport_stream; done
  elif [[ $words == *--export-all* ]]; then
    report "$APP_TITLE: it hands out every repository in ${dirs[*]:-its folder} (--export-all)${hidden:+, also these without the file git-daemon-export-ok:$hidden} - when some are private, put that file into the public ones and remove --export-all"
  fi
  local probe=""; (( ${#urls[@]} )) && printf -v probe '%q ' git_daemon_probe "${urls[@]}"
  # Somebody else's change that waits for a restart is not ours to start.
  f=/etc/sv/git-daemon; if [[ -f $f/run ]]; then was=$(cksum <"$f/run"); [[ $f/run -nt $(readlink -f "$f/supervise" 2>/dev/null)/pid ]] && stale=1; fi
  app_commit ${probe:+probe="$probe"} done="nobody pushes through it, own account"
  if is_apply && [[ -n $was ]] && { (( ! stale )) || [[ $(cksum <"$f/run") != "$was" ]]; }; then git_daemon_runit >>"$CP_LOG" 2>&1; fi
  return 0
}
# ---------- the repositories git daemon or gitweb hands out ----------
# Their own settings: a push may not rewrite or delete history, every object pushed is checked, no commit that is on no
# branch is handed out, git runs only the repository's own hooks, and an active hook that runs a program from no package
# is switched off (GIT_HOOKS_KEEP: hooks or programs the README names, blanks between). "git config --file" does the edits.
git_repo_inside() { # repo path: is the path (relative ones count from the repository) inside the repository?
  local r p; r=$(readlink -f "$1" 2>/dev/null || echo "$1"); p=$2; [[ $p == /* ]] || p=$1/$p
  p=$(readlink -m "$p" 2>/dev/null || realpath "$p" 2>/dev/null || echo "$p"); [[ $p == "$r" || $p == "$r"/* ]]
}
git_repo_cfg_stream() { # config repo -> the new text
  local t rc=0 k hp; t=$(mktemp) || return 1; cat "$1" >"$t"
  for k in receive.denyNonFastForwards receive.denyDeletes transfer.fsckObjects; do
    [[ $(git config -f "$t" --type=bool --get "$k" 2>/dev/null) == true ]] || git config -f "$t" "$k" true || rc=1
  done
  for k in uploadpack.allowAnySHA1InWant uploadpack.allowTipSHA1InWant uploadpack.allowReachableSHA1InWant; do
    [[ $(git config -f "$t" --type=bool --get "$k" 2>/dev/null) == true ]] && { git config -f "$t" "$k" false || rc=1; }
  done
  hp=$(git config -f "$t" --get core.hooksPath 2>/dev/null)
  [[ -n $hp ]] && ! git_repo_inside "$2" "$hp" && { git config -f "$t" --unset-all core.hooksPath || rc=1; }
  (( rc == 0 )) && cat "$t"; rm -f "$t"; return $rc
}
git_hook_programs() { # hook -> the programs it names by full path (comments left out), each once
  grep -vE '^[[:space:]]*#' "$1" 2>/dev/null | grep -oE '(^|[[:space:];|&(`"='"'"'])/[^[:space:];|&()`"'"'"'<>]+' | sed -E 's/^[^/]//' | sort -u
}
git_hook_stream() { # hook "PROGRAM...": its active lines that name one of them comment out; the rest stays
  P=" $2 " awk '/^[ \t]*#/ { print; next } { n = split(ENVIRON["P"], a, " "); for (i = 1; i <= n; i++) if (index($0, a[i])) { print "# disabled by cp scripts: " $0; next } print }' "$1"
}
git_daemon_noexport_stream() { # file: --export-all goes where it stands as a word of its own
  LC_ALL=C awk '/^[ \t]*#/ { print; next } { l = $0; while (match(l, /(^|[ \t"\047=])--export-all([ \t"\047\\]|$)/)) {
      h = substr(l, 1, RSTART); r = substr(l, RSTART + RLENGTH - 1); if (substr(l, RSTART, 1) !~ /[ \t"\047=]/) h = ""
      sub(/^--export-all/, "", r); if (h ~ /[ \t]$/ && r ~ /^[ \t]/) sub(/^[ \t]+/, "", r); l = h r } print l }' "$1"
}
git_hook_shell() { # hook: the shell that runs it (sh or bash), nothing for a hook in another language
  local l; IFS= read -r l <"$1" 2>/dev/null || l=""
  case $l in
    '#!'*) l=${l#\#!}; l=${l#"${l%%[! ]*}"}; set -- $l; [[ ${1##*/} == env ]] && shift; [[ ${1:-} == -* ]] && shift
           case ${1##*/} in sh|dash|ash|ksh|mksh) echo sh ;; bash) echo bash ;; esac ;;
    *) echo sh ;;   # git runs a hook without #! through the shell
  esac
}
git_hook_parses() { # hook "PROGRAM...": the hook with those lines commented out is still a script its shell can read
  local sh t rc; sh=$(git_hook_shell "$1"); [[ -n $sh ]] || return 1
  t=$(mktemp) || return 1; git_hook_stream "$1" "$2" >"$t"; "$sh" -n "$t" 2>/dev/null; rc=$?; rm -f "$t"; return $rc
}
git_repo_keep() { local x; for x in $GIT_HOOKS_KEEP; do [[ $1 == "$x" ]] && return 0; done; return 1; }
git_repo_harden() { # repo
  local r=$1 f p bad hp
  [[ -f $r/config ]] && code_backup_edit "$r/config" "pushes cannot rewrite or delete history, every object is checked, no commit on no branch is handed out, only the repository's own hooks run" git_repo_cfg_stream "$r"
  hp=$(git config -f "$r/config" --get core.hooksPath 2>/dev/null)
  [[ -n $hp ]] && git_repo_inside "$r" "$hp" || hp=$r/hooks; [[ $hp == /* ]] || hp=$r/$hp
  for f in "$hp"/*; do
    [[ -f $f && -x $f && $f != *.sample ]] || continue
    git_repo_keep "$f" && continue
    bad=""
    while IFS= read -r p; do
      [[ -f $p ]] || continue; git_repo_inside "$r" "$p" && continue; git_repo_keep "$p" && continue
      is_pkg_file "$p" || bad+=" $p"
    done < <(git_hook_programs "$f")
    [[ -n $bad ]] || continue
    if git_hook_parses "$f" "$bad"; then
      code_backup_edit "$f" "pushing runs no program from no package ($bad ; GIT_HOOKS_KEEP keeps one the README names)" git_hook_stream "$bad"
    elif [[ -n $(git_hook_shell "$f") ]]; then   # a hook that no longer parses refuses every push
      report "$APP_TITLE: the hook $f runs a program from no package ($bad ) on every push; without those lines it would no longer be a working script, so it is left alone - take them out by hand, or name the hook or program in GIT_HOOKS_KEEP when the README needs it"
    else report "$APP_TITLE: the hook $f (not a shell script) runs a program from no package ($bad ) on every push - take it out by hand, or name the hook or program in GIT_HOOKS_KEEP when the README needs it"; fi
  done
  return 0
}
# The account git daemon runs as needs no login shell.
git_acct_noshell() { if [[ $APP_OS == freebsd ]]; then pw usermod "$1" -s /usr/sbin/nologin; else usermod -s /usr/sbin/nologin "$1"; fi; }
git_acct_shell() { if [[ $APP_OS == freebsd ]]; then pw usermod "$1" -s "$2"; else usermod -s "$2" "$1"; fi; }
git_acct_harden() { # account
  local e sh uid; e=$(getent passwd "$1") || return 0
  uid=$(cut -d: -f3 <<<"$e"); sh=$(cut -d: -f7 <<<"$e")
  (( uid < ${UID_MIN:-1000} )) || return 0
  in_list "$1" "${SYSTEM_SHELL_KEEP[@]}" && return 0   # the README keeps its shell (git over SSH)
  [[ -z $sh || $sh == */nologin || $sh == */false || $sh == */git-shell ]] && return 0
  app_do "the account $1 gets no login shell (it had $sh)" git_acct_noshell git_acct_shell "$1" "$sh"
}
git_daemon_env_stream() { # script gitconfig: named near its top
  LC_ALL=C awk -v g="$2" '/^[ \t]*export GIT_CONFIG_GLOBAL=/ { next } { print } NR == 1 { print "export GIT_CONFIG_GLOBAL=" g }' "$1"; }
git_daemon_user_stream() { # unit account: behind the folders the option would be taken for one more folder, so it goes to the front
  LC_ALL=C sed -E '/^[[:space:]]*ExecStart=/s/(git[- ]daemon)([[:space:]]|$)/\1 --user='"$2"'\2/' "$1"; }
git_daemon_account_stream() { LC_ALL=C sed -E '/^[[:space:]]*#/!{s/(chpst[[:space:]]+)-u[[:space:]]*(root|0)(:[a-z]*)?([[:space:]])/\1-ugitdaemon\4/;s/--user=root/--user=gitdaemon/;}' "$1"; }

# ---------- gitweb and cgit (web pages that show git repositories) ----------
code_backup_wide() { [[ $1 =~ ^(/|/home|/root|/etc|/usr|/var|/srv/\.\.)/*$ ]]; }
gitweb_harden() {
  local conf v n f
  conf=$(app_file "$APP_ETC/gitweb.conf" "$APP_ETC/git/gitweb.conf") || { info "$APP_TITLE: no gitweb.conf"; app_commit; return; }
  v=$(code_backup_perl_get "$conf" '$prevent_xss'); n=$?
  if [[ $n == 3 ]]; then report "$APP_TITLE: set \$prevent_xss = 1; in $conf"
  elif [[ -z $v || $v == 0 ]]; then code_backup_edit "$conf" "prevent_xss = 1: a file in a repository cannot run scripts in the visitor's browser" code_backup_perl_set '$prevent_xss' 1; fi
  v=$(code_backup_perl_get "$conf" '$projectroot'); code_backup_wide "$v" && report "$APP_TITLE: it shows every repository below $v (\$projectroot in $conf) - give it only the folder with the public ones"
  if [[ -n $v && -d $v ]] && ! code_backup_wide "$v"; then
    while IFS= read -r f; do f=${f%/HEAD}; [[ -d $f/objects && -d $f/refs ]] && git_repo_harden "$f"
    done < <(find "$v" -maxdepth 5 -name HEAD -type f -not -path '*/logs/*' -not -path '*/refs/*' 2>/dev/null | sort -u | head -200)
  fi
  v=$(code_backup_perl_get "$conf" '$projects_list')
  [[ -n $v && -f $v && $(code_backup_perl_get "$conf" '$strict_export') != 1 ]] && report "$APP_TITLE: repositories that are not in $v can still be read by who knows their name - \$strict_export = 1; in $conf, unless the README links to one of them"
  app_nowrite "$conf" "it is a program the web server runs"
  app_commit check="$(command -v perl >/dev/null && printf 'perl -c %q' "$conf")" how=none done="files in repositories cannot run scripts, settings not writable by others"
}
cgit_harden() {
  local conf v k f files=()
  conf=$(app_file "$APP_ETC/cgitrc") || { info "$APP_TITLE: no $APP_ETC/cgitrc"; app_commit; return; }
  # Other files are read where an include= line stands; most keep their list of repositories in one.
  mapfile -t files < <(sed -n -E 's/^[[:space:]]*include[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$conf")
  app_layers "$conf" "${files[@]}"
  app_set eq @ enable-html-serving 0 "a page in a repository cannot run scripts in the visitor's browser" unset=ok
  app_drop eq @ repo.enable-html-serving "a page in a repository cannot run scripts in the visitor's browser" if='^[1-9]'
  if grep -qE '^[[:space:]]*repo\.[a-z]+-filter[[:space:]]*=' "${_APP_LAYERS[@]}"; then
    [[ $(app_get eq @ enable-filter-overrides) == [1-9]* ]] && report "$APP_TITLE: a repository may name programs for the web server to run (enable-filter-overrides), and $conf needs that for its repo.*-filter lines - make sure that only administrators can write to the repositories"
  else app_set eq @ enable-filter-overrides 0 "a repository cannot name a program for the web server to run" unset=ok; fi
  app_set eq @ scan-hidden-path 0 "hidden folders stay hidden" unset=ok
  while IFS= read -r v; do code_backup_wide "$v" && report "$APP_TITLE: it shows every repository below $v (scan-path in $conf) - give it only the folder with the public ones"; done < <(sed -n -E 's/^[[:space:]]*(scan-path|scan-tree)[[:space:]]*=[[:space:]]*//p' "${_APP_LAYERS[@]}")
  while IFS='=' read -r k v; do
    v=${v#*:}; f=${v%% *}; [[ $f == /* ]] || continue
    if [[ ! -e $f ]]; then report "$APP_TITLE: $k names a program that is not there: $f"; continue; fi
    app_nowrite "$f" "the web server runs it"
    code_backup_foreign "$f" && report "$APP_TITLE: $k: the web server runs $f, which comes from no package - read it"
  done < <(sed -n -E 's/^[[:space:]]*((repo\.)?(about|auth|commit|email|owner|source)-filter)[[:space:]]*=[[:space:]]*/\1=/p' "${_APP_LAYERS[@]}")
  for f in "${_APP_LAYERS[@]}"; do app_nowrite "$f" "it names programs the web server runs"; done
  app_commit how=none done="no pages or programs out of repositories, settings not writable by others"
}

# ---------- Bacula: Director and Storage daemon (and the file daemon on FreeBSD; on Linux 50-services.sh does that one) ----------
# Every password in these files opens another daemon, so they are only for the service. With BACULA_DIRECTORS set, the Storage
# daemon obeys only those directors. Passwords are never changed: the other machines have the same ones.
_BACULA_AWK='
  function clean(s,   i, c, q, o) { q = 0; o = ""   # without the comment; braces and ; inside quotes become blanks
    for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
      if (c == "\\" && q) { o = o c substr(s, i + 1, 1); i++; continue }
      if (c == "\"") q = !q; else if (!q && c == "#") break; else if (q && c ~ /[{};]/) c = " "
      o = o c }
    return o }
  function flat(s) { gsub(/[ \t\r"]/, "", s); return tolower(s) }
  function key(s,   p, k, v) { p = index(s, "="); if (!p) return; k = flat(substr(s, 1, p - 1)); v = substr(s, p + 1); gsub(/^[ \t]+|[ \t\r]+$/, "", v)
    if (k ~ /^(append|syslog|catalog|file|appendfile)$/ && TY[b] == "messages") DEST[b] = 1
    if (v ~ /^".*"$/) v = substr(v, 2, length(v) - 2)
    VAL_[b, k] = v; LN[b, k] = NR }
  function chunk(s,   a, j, m) { if (depth == 1) { m = split(s, a, ";"); for (j = 1; j <= m; j++) key(a[j]) } }
  { L[NR] = $0; r = clean($0)
    while (match(r, /[{}]/)) { c = substr(r, RSTART, 1); s = substr(r, 1, RSTART - 1); r = substr(r, RSTART + 1)
      if (c == "{") { if (!depth) { b++; TY[b] = flat(head s); if (TY[b] == "") TY[b] = "?"; FROM[b] = headline ? headline : NR; TO[b] = 0; head = ""; headline = 0 } depth++ }
      else if (depth) { chunk(s); depth--; if (!depth) TO[b] = NR } }
    if (depth) chunk(r); else if (flat(r) != "" && r !~ /^[ \t]*@/) { head = head r; if (!headline) headline = NR } }
'
bacula_dir_blocks() { # file -> "type|name|password|monitor|commandacl|log" for each resource; an empty password is written as ""
  LC_ALL=C awk "$_BACULA_AWK"'END { for (i = 1; i <= b; i++) print TY[i] "\037" VAL_[i, "name"] "\037" (((i, "password") in LN && VAL_[i, "password"] == "") ? "\"\"" : VAL_[i, "password"]) "\037" tolower(VAL_[i, "monitor"]) "\037" VAL_[i, "commandacl"] "\037" (DEST[i] + 0) }' "$1"
}
bacula_dir_only_stream() { # file "director ..." "monitor ...": other Director resources off, monitors may only look
  _BK=" $2 " _BM=" $3 " LC_ALL=C awk "$_BACULA_AWK"'
    END { keep = ENVIRON["_BK"]; mons = ENVIRON["_BM"]
      for (i = 1; i <= b; i++) { if (TY[i] != "director" || !TO[i]) continue; n = VAL_[i, "name"]
        if (keep !~ /^ *$/ && !index(keep, " " n " ")) { for (j = FROM[i]; j <= TO[i]; j++) L[j] = "# disabled by cp scripts: " L[j]; continue }
        if (index(mons, " " n " ") && n != "" && tolower(VAL_[i, "monitor"]) != "yes") {
          if ((i, "monitor") in LN) sub(/[Mm][Oo][Nn][Ii][Tt][Oo][Rr][ \t]*=[ \t]*"?[A-Za-z0-9]+"?/, "Monitor = yes", L[LN[i, "monitor"]])
          else if (TO[i] > FROM[i]) L[TO[i]] = "  Monitor = yes\n" L[TO[i]]; else sub(/}[^}]*$/, "; Monitor = yes }", L[TO[i]]) } }
      for (i = 1; i <= NR; i++) print L[i] }' "$1"
}
bacula_dir_console_stream() { # file "monitor ...": a console for the tray monitor may only ask for the status
  _BM=" $2 " LC_ALL=C awk "$_BACULA_AWK"'
    END { for (i = 1; i <= b; i++) { n = VAL_[i, "name"]
        if (TY[i] != "console" || !((i, "commandacl") in LN) || (n !~ /-mon$/ && !index(ENVIRON["_BM"], " " n " "))) continue
        if (tolower(VAL_[i, "commandacl"]) ~ /\*all\*/) { j = LN[i, "commandacl"]; sub(/[*][Aa][Ll][Ll][*]/, "status, .status", L[j]); gsub(/"status, [.]status"/, "status, .status", L[j]) } }
      for (i = 1; i <= NR; i++) print L[i] }' "$1"
}
bacula_dir_log_stream() { # file destination: a line that says where messages go, in every Messages resource
  _BL=$2 LC_ALL=C awk "$_BACULA_AWK"'
    END { for (i = 1; i <= b; i++) if (TY[i] == "messages" && TO[i] > FROM[i]) L[TO[i]] = "  " ENVIRON["_BL"] "\n" L[TO[i]]
      for (i = 1; i <= NR; i++) print L[i] }' "$1"
}
bacula_dir_files() { # main file -> it and the files it reads with @, two levels deep
  local f=$1 x y; echo "$f"
  for x in $(sed -n -E 's/^[[:space:]]*@"?(\/[^"[:space:]]+)"?.*/\1/p' "$f"); do [[ -f $x ]] || continue; echo "$x"; for y in $(sed -n -E 's/^[[:space:]]*@"?(\/[^"[:space:]]+)"?.*/\1/p' "$x"); do [[ -f $y ]] && echo "$y"; done; done
}
bacula_dir_conf() { # dir|sd|fd -> its settings file; Debian's unit takes the path from /etc/default
  local f; [[ $APP_OS == linux ]] && f=$(app_get sh "/etc/default/bacula-$1" CONFIG) && [[ -f $f ]] && { echo "$f"; return 0; }
  app_file "$APP_ETC/bacula/bacula-$1.conf"
}
bacula_dir_common() { # main file, account: what every daemon of Bacula has in common
  local f ty n p mon acl log acct=$2 seen=" " known=" "
  # FreeBSD's package has the same passwords in its sample files on every machine in the world.
  for f in "${1%/*}"/*.conf.sample; do [[ -f $f ]] && known+="$(bacula_dir_blocks "$f" | cut -d$'\037' -f3 | grep . | tr '\n' ' ')"; done
  while IFS= read -r f; do
    app_secret "$f" "$acct" "the passwords between the backup servers are in it"
    grep -E '^[[:space:]]*@"?\|' "$f" | head -1 | grep -q . && report "$APP_TITLE: $f takes settings from the output of a program (a line with @|) - read it"
    while IFS= read -r p; do p=${p%%[[:space:]]*}; code_backup_foreign "$p" && report "$APP_TITLE: it runs $p, which comes from no package - read it ($f)"
    done < <(sed -n -E '/^[[:space:]]*#/!s/^[[:space:]]*([Mm][Aa][Ii][Ll]|[Oo][Pp][Ee][Rr][Aa][Tt][Oo][Rr]|[Cc][Hh][Aa][Nn][Gg][Ee][Rr]|[Aa][Ll][Ee][Rr][Tt])[[:space:]]*[Cc][Oo][Mm][Mm][Aa][Nn][Dd][[:space:]]*=[[:space:]]*"?(\/[^"]*)"?.*/\2/p' "$f" | sort -u)
    while IFS=$'\037' read -r ty n p mon acl log; do
      [[ $p == '""' ]] && { report "$APP_TITLE: ${ty^} '$n' in $f has an empty password - make one (openssl rand -base64 33), the same in the settings of the daemon on the other side"; continue; }
      [[ -n $p && $seen != *" $p "* ]] || continue; seen+="$p "
      if [[ $known == *" $p "* ]]; then report "$APP_TITLE: ${ty^} '$n' in $f has the password of the package's sample file, which everybody can look up - make a new one (openssl rand -base64 33), the same in the settings of the daemon on the other side"
      elif app_weak_password "$p" "$n" || [[ $p =~ ^(XXX_|@|@@).* || ${p,,} =~ replace|your.?password ]]; then report "$APP_TITLE: ${ty^} '$n' in $f has a weak password - choose a long one, the same in the settings of the daemon on the other side"; fi
    done < <(bacula_dir_blocks "$f")
  done < <(bacula_dir_files "$1")
}
bacula_dir_directors() { # file: whom a Storage or file daemon obeys
  local f ty n p mon acl log all="" kept="" e
  while IFS= read -r f; do   # a Director resource may stand in an included file
    while IFS=$'\037' read -r ty n p mon acl log; do [[ $ty == director ]] || continue; all+="${all:+ }$n"; in_list "$n" "${BACULA_DIRECTORS[@]}" && kept=1
      [[ $n == *-mon && $mon != yes ]] && ! in_list "$n" "${BACULA_MONITORS[@]}" && report "$APP_TITLE: director '$n' looks like a monitor but has full rights in $f - name it in BACULA_MONITORS, or remove it"; done < <(bacula_dir_blocks "$f")
  done < <(bacula_dir_files "$1")
  if (( ${#BACULA_DIRECTORS[@]} )) && [[ -z $kept ]]; then report "$APP_TITLE: none of its directors ($all) is in BACULA_DIRECTORS - left alone, or it would obey nobody"; e=""
  else e="${BACULA_DIRECTORS[*]}"; [[ -z $e ]] && report "$APP_TITLE: directors that may give it orders: ${all:-none}; set BACULA_DIRECTORS to those the README names, monitor included"; fi
  app_together
  while IFS= read -r f; do code_backup_edit "$f" "only the directors in BACULA_DIRECTORS, monitors may only look" bacula_dir_only_stream "$e" "${BACULA_MONITORS[*]}"; done < <(bacula_dir_files "$1")
  app_apart
}
bacula_dir_root() { # rc.conf's name, main file: it runs as bacula, and can still open what it wrote as root
  local v="$1_flags" u dirs=() d; id bacula >/dev/null 2>&1 || return 0; [[ -n $APP_UNIT ]] || return 0
  mapfile -t dirs < <(sed -n -E '/^[[:space:]]*#/!s/.*[Aa][Rr][Cc][Hh][Ii][Vv][Ee][ _]?[Dd][Ee][Vv][Ii][Cc][Ee][[:space:]]*=[[:space:]]*"?(\/[^";]*[^";[:space:]])"?.*/\1/p' $(bacula_dir_files "$2") | sort -u)
  if [[ $APP_OS == freebsd ]]; then
    u=$(app_arg_get "rc:$v" -u) || u=root; [[ $u =~ ^(root|0)$ ]] || return 0
    # There a tape drive is only for root and the group operator, and a daemon that cannot open it starts all the same.
    if [[ " ${dirs[*]} " == *" /dev/"* ]]; then report "$APP_TITLE: it runs as root ($v) - give the account bacula the right to the tape drive (/etc/devfs.conf), then set $v=\"-u bacula -g bacula ...\""; return 0; fi
    app_together; app_arg "rc:$v" -u bacula "it needs no root rights"; app_arg "rc:$v" -g bacula "its group" ok='!~^(wheel|root|0)$' unset=ok
  else u=$(_app_prop_get "$APP_UNIT" "[Service]User"); [[ $u =~ ^(root|0)$ ]] || return 0; app_together; app_user bacula "it needs no root rights"; fi
  app_do "files root wrote (state, log, volumes) go to bacula" bacula_dir_chown - "${dirs[@]}"
  app_apart
}
bacula_dir_chown() { # folders with volumes
  local d f; _app_chown bacula /var/lib/bacula /var/db/bacula /var/log/bacula /run/bacula; code_backup_chown bacula /var/log/bacula.log
  for d; do [[ -d $d ]] || continue
    for f in "$d"/*; do [[ -f $f && ! -L $f ]] && head -c 16 "$f" 2>/dev/null | tail -c 4 | LC_ALL=C grep -aq '^BB0[0-9]' && chown bacula "$f"; done   # every volume begins like that
    code_backup_broad "$d" || [[ -k $d || $(_app_fowner "$d") != root ]] || chown bacula "$d"
  done; return 0
}
bacula_dir_harden() {
  local f c n log=0 any=0 ty p mon acl l d v
  f=$(bacula_dir_conf dir) || { report "$APP_TITLE: no settings file found"; return; }
  bacula_dir_common "$f" bacula
  [[ -f $APP_ETC/bacula/bconsole.conf ]] && app_secret "$APP_ETC/bacula/bconsole.conf" bacula "the Director's password is in it"
  [[ -f $APP_ETC/bacula/common_default_passwords ]] && app_secret "$APP_ETC/bacula/common_default_passwords" root "all passwords of Bacula are in it"
  # The files are closed first, on their own: that needs no restart, and the Director's test fails when its database is down.
  app_commit how=none done="settings files private"
  bacula_dir_root bacula_dir "$f"
  while IFS= read -r c; do
    code_backup_edit "$c" "the monitor's console may only ask for the status" bacula_dir_console_stream "${BACULA_MONITORS[*]}"
    while IFS=$'\037' read -r ty n p mon acl l; do
      [[ $ty == messages ]] && { any=1; (( l )) && log=1; }
      [[ $ty == console && ( ${acl,,} == *'*all*'* ) && $n != *-mon ]] && ! in_list "$n" "${BACULA_MONITORS[@]}" && report "$APP_TITLE: console '$n' may do everything (CommandACL = *all*) - only for the README's backup operators"
    done < <(bacula_dir_blocks "$c")
    while IFS= read -r v; do v=${v%% *}; [[ $v == /* ]] && code_backup_foreign "$v" && [[ $v != "$APP_ETC"/bacula/scripts/delete_catalog_backup && $v != "$APP_ETC"/bacula/scripts/make_catalog_backup ]] && report "$APP_TITLE: a job runs $v, which comes from no package - read it ($c)"
    done < <(sed -n -E '/^[[:space:]]*#/!s/^[[:space:]]*([Cc]lient|[Rr]un)?[[:space:]]*([Rr]un)?[[:space:]]*([Bb]efore|[Aa]fter)[[:space:]]*([Ff]ailed)?[[:space:]]*[Jj]ob[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\5/p; /^[[:space:]]*#/!s/^[[:space:]]*[Cc]ommand[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\1/p' "$c")
  done < <(bacula_dir_files "$f")
  if (( any && ! log )); then
    [[ $APP_OS == freebsd ]] && d=/var/log/bacula.log || d=/var/log/bacula/bacula.log
    # The Director has given up root when it opens its log, so on FreeBSD the file must be there.
    [[ -f $d || -d /var/log/bacula ]] && l="append = \"$d\" = all, !skipped" || l="syslog = all, !skipped"
    code_backup_edit "$f" "what the backups did is written to a log" bacula_dir_log_stream "$l"
  fi
  # -u: the test must see the file as the service does.
  app_commit check="bacula-dir -t -u bacula -g bacula -c $f" done="own account, messages logged"
}
bacula_sd_harden() {
  local f
  f=$(bacula_dir_conf sd) || { report "$APP_TITLE: no settings file found"; return; }
  bacula_dir_common "$f" bacula
  app_commit how=none done="settings files private"
  bacula_dir_directors "$f"
  bacula_dir_root bacula_sd "$f"
  app_commit check="bacula-sd -t -u bacula -g bacula -c $f" done="only the directors it needs, own account"
}
bacula_fd_harden() {
  local f; f=$(bacula_dir_conf fd) || { report "$APP_TITLE: no settings file found"; return; }
  bacula_dir_common "$f" root   # it reads every file it saves, so it runs as root
  bacula_dir_directors "$f"
  app_commit check="bacula-fd -t -c $f" done="only the directors it needs, passwords private"
}

# ---------- BackupPC ----------
# config.pl and the files of single machines hold the passwords of the machines it saves. The web page only for people who
# signed in; only the administrators may set commands.
backuppc_edit_stream() { # file: users of the web page may not set commands and program paths (1 -> 0 in CgiUserConfigEdit)
  LC_ALL=C awk '/^[ \t]*[$]Conf[{][\047"]?CgiUserConfigEdit[\047"]?[}]/ { on = 1 }
    on && /^[ \t]*[\047"]?(ArchiveClientCmd|(Archive|Dump|Restore)(Pre|Post)(User|Share)Cmd|EMailAdminUserName|NmbLookup(FindHost)?Cmd|PingCmd|RsyncBackupPCPath|RsyncClientPath|SmbClient(Full|Incr|Restore)Cmd|SmbClientPath|TarClient(Restore)?Cmd|TarClientPath|UserCmdCheckStatus)[\047"]?[ \t]*=>[ \t]*[\047"]?[1-9]/ { sub(/=>[ \t]*[\047"]?[1-9][0-9]*[\047"]?/, "=> 0") }
    { print } on && /[}][ \t]*;/ { on = 0 }' "$1"
}
backuppc_web_stream() { # file password-file [ask]: the web server lets nobody in without a login. ask: exit 3 when an address alone still lets people in
  _BH=$2 _BQ=${3:-} LC_ALL=C awk '
    function low(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return tolower(s) }
    { L[++n] = $0 }
    END {
      for (i = 1; i <= n; i++) { t = low(L[i])
        if (t ~ /^<(directory|location)[ \t]/ && t ~ /backuppc/ && t !~ /image/) { s = i; login = other = file = type = name = all = granted = 0; what = (t ~ /^<d/) ? "directory" : "location"; continue }
        if (!s) continue
        if (t ~ /^require[ \t]+all[ \t]+denied/) { s = 0; continue }
        if (t ~ /^require[ \t]+(valid-user|user|group|ldap)/) login = 1
        else if (t ~ /^require[ \t]+all[ \t]+granted/) { granted++; OPEN[granted] = i }
        else if (t ~ /^require[ \t]+not[ \t]/) { } else if (t ~ /^require[ \t]/) other = 1
        if (t ~ /^<\/requireall>/) all = i
        if (t ~ /^authuserfile/ || t ~ /^auth(ldapurl|basicprovider)/) file = 1; if (t ~ /^authtype/) type = 1; if (t ~ /^authname/) name = 1
        if (t ~ /^satisfy[ \t]+any/) L[i] = "# disabled by cp scripts: " L[i]
        if (t == "</" what ">") { add = ""
          # The first "granted" becomes the login: a block that then had only "Require not ..." would let nobody in.
          for (j = 1; j <= granted; j++) { if (login) L[OPEN[j]] = "# disabled by cp scripts: " L[OPEN[j]]; else { sub(/[Rr][Ee][Qq].*$/, "Require valid-user", L[OPEN[j]]); login = 1 } }
          if (!login && all) { L[all] = "\t\tRequire valid-user\n" L[all]; login = 1 }   # with the address rules, not instead of them
          if (other && !all) { odd = 1; if (!login) { s = 0; continue } }   # one of several rules is enough: a login beside them would only let in more people
          if (!type) add = add "\tAuthType basic\n"; if (!name) add = add "\tAuthName \"BackupPC admin\"\n"; if (!file) add = add "\tAuthUserFile " ENVIRON["_BH"] "\n"; if (!login) add = add "\tRequire valid-user\n"
          L[i] = add L[i]; s = 0 } }
      if (ENVIRON["_BQ"] == "ask") exit odd ? 3 : 0
      for (i = 1; i <= n; i++) print L[i] }' "$1"
}
backuppc_harden() {
  local dir=$APP_ETC/backuppc conf f v n h ht web wuser top user=backuppc how=reload root=0 seen=" "
  conf=$(app_file "$dir/config.pl" "$dir/pc/config.pl" /var/lib/backuppc/conf/config.pl) || { info "$APP_TITLE: no $dir/config.pl yet (made by its set-up)"; return 0; }
  if [[ $APP_OS == linux && -n $APP_UNIT ]]; then v=$(_app_prop_get "$APP_UNIT" "[Service]User"); [[ $v == root ]] && how=restart root=1; else how=restart; [[ $(_app_rc_get backuppc_user) == root ]] && root=1; fi
  top=$(code_backup_perl_get "$conf" '$Conf{TopDir}') || top=/var/lib/backuppc
  # Its own check goes first: with the wrong account and BackupPCUserVerify it would not start.
  app_together
  v=$(code_backup_perl_get "$conf" '$Conf{BackupPCUser}'); [[ $v == root ]] && id "$user" >/dev/null 2>&1 && { code_backup_edit "$conf" "BackupPCUser: root -> $user (it needs no root rights)" code_backup_perl_set '$Conf{BackupPCUser}' "'$user'"; how=restart; }
  app_user "$user" "it needs no root rights" own="$(code_backup_own "$top" $(for n in LogDir RunDir; do code_backup_perl_get "$conf" "\$Conf{$n}"; done | grep -i backuppc))"
  app_apart
  [[ $(code_backup_perl_get "$conf" '$Conf{BackupPCUserVerify}') == 0 ]] && code_backup_edit "$conf" "BackupPCUserVerify = 1: it refuses to run under another account" code_backup_perl_set '$Conf{BackupPCUserVerify}' 1
  v=$(code_backup_perl_get "$conf" '$Conf{UmaskMode}'); [[ $v =~ ^0[0-7]*$ || $v =~ ^[1-9][0-9]*$ ]] && (( (v & 8#027) != 8#027 )) && code_backup_edit "$conf" "UmaskMode = 027: other accounts of this machine cannot read the backups" code_backup_perl_set '$Conf{UmaskMode}' 027
  v=$(code_backup_perl_get "$conf" '$Conf{ServerPort}'); n=$(code_backup_perl_get "$conf" '$Conf{ServerMesgSecret}')
  [[ $v =~ ^[1-9] && -z $n ]] && code_backup_edit "$conf" "ServerMesgSecret: whoever reaches port $v could give the server orders" code_backup_perl_set '$Conf{ServerMesgSecret}' "'$(app_password backuppc-server)'"
  v=$(code_backup_perl_get "$conf" '$Conf{SCGIServerPort}'); [[ $v =~ ^[1-9] ]] && report "$APP_TITLE: port $v (SCGIServerPort) gives whoever reaches it the web page as administrator, without a login - only the web server may reach it: block it in the firewall, or -1 when the web server uses index.cgi"
  code_backup_edit "$conf" "users of the web page cannot set commands, only administrators" backuppc_edit_stream

  if [[ $APP_OS == freebsd ]]; then wuser=www; else wuser=www-data; fi
  web=$(app_file "$dir/apache.conf" /etc/apache2/conf-enabled/backuppc.conf /usr/local/etc/apache24/Includes/backuppc.conf) || web=""
  ht=""; [[ -n $web ]] && ht=$(sed -n -E 's/^[[:space:]]*AuthUserFile[[:space:]]+"?([^"[:space:]]+)"?.*/\1/p' "$web" | tail -1); [[ -n $ht ]] || ht=$dir/htpasswd
  v=$(code_backup_perl_get "$conf" '$Conf{CgiAdminUsers}')
  if [[ -n $BACKUPPC_ADMINS ]]; then
    [[ $v == "$BACKUPPC_ADMINS" ]] || code_backup_edit "$conf" "CgiAdminUsers = $BACKUPPC_ADMINS (BACKUPPC_ADMINS)" code_backup_perl_set '$Conf{CgiAdminUsers}' "'${BACKUPPC_ADMINS//[^A-Za-z0-9_.@ -]/}'"
  elif [[ $v == '*' ]]; then
    if grep -q "^$user:" "$ht" 2>/dev/null; then code_backup_edit "$conf" "CgiAdminUsers: * -> $user (not everybody who has a login is administrator)" code_backup_perl_set '$Conf{CgiAdminUsers}' "'$user'"
    else report "$APP_TITLE: everybody who has a login is administrator (CgiAdminUsers = '*') - set BACKUPPC_ADMINS=\"names\" to the README's administrators"; fi
  fi
  v=$(code_backup_perl_get "$conf" '$Conf{CgiUserDeleteBackupEnable}'); [[ $v =~ ^[1-9] ]] && report "$APP_TITLE: ordinary users may delete backups (CgiUserDeleteBackupEnable = $v) - 0 leaves that to administrators"
  for f in "$conf" "$dir"/*.pl "$dir"/pc/*.pl; do
    [[ -f $f ]] || continue; f=$(_app_real "$f"); [[ $seen == *" $f "* ]] && continue; seen+="$f "   # pc is a link to its own folder on Debian
    app_secret "$f" "$user" "passwords of the saved machines are in it"
    for n in DumpPreUserCmd DumpPostUserCmd DumpPreShareCmd DumpPostShareCmd RestorePreUserCmd RestorePostUserCmd ArchivePreUserCmd ArchivePostUserCmd PerlModuleLoad; do
      v=$(code_backup_perl_get "$f" "\$Conf{$n}"); [[ -n $v && $v != undef ]] && report "$APP_TITLE: $f runs a program ($n = ${v:0:80}) - check that it belongs there"
    done
  done
  code_backup_broad "$top" || code_backup_dir "$top" "$user" "copies of the other machines' files are in it" "$root"
  if [[ -f $ht ]]; then
    app_secret "$ht" "$wuser" "the passwords of the web page are in it"
    while IFS=: read -r n h _; do [[ -n $h ]] && code_backup_weak_hash "$h" "$n" && report "$APP_TITLE: '$n' has a password everybody tries first ($ht) - new one: htpasswd $ht $n (tell its owner)"; done < <(head -15 "$ht")
  fi
  app_commit check="$(printf 'perl -c %q' "$conf")" how="$how" done="own account, private settings and backups, commands only for administrators"
  (( ! root )) || code_backup_own_again "$user" "$top"

  [[ -n $web ]] || { report "$APP_TITLE: the settings of its web page were not found - make sure that the page asks for a login"; return 0; }
  if [[ ! -s $ht ]] && ! grep -qiE '^[[:space:]]*(AuthUserFile|AuthLDAPURL|AuthBasicProvider)' "$web"; then report "$APP_TITLE: $web asks for no login and there is no password file - htpasswd -c $ht $user, then run this again"; return 0; fi
  code_backup_edit "$web" "nobody sees the backups without a login" backuppc_web_stream "$ht"
  backuppc_web_stream "$web" "$ht" ask || { report "$APP_TITLE: $web lets machines in by their address, without a login - put 'Require valid-user' and those lines into one <RequireAll> block"; }
  grep -qiE '^[[:space:]]*(SSLRequireSSL|Require[[:space:]]+(local|ip|host))' "$web" || report "$APP_TITLE: its page may be used from other machines without encryption, passwords included ($web) - SSLRequireSSL when the web server has https; Require local when the README has nobody using it from elsewhere"
  # From here on it is the web server that reads the file.
  if [[ $APP_OS == freebsd ]]; then _app_resolve apache24; else _app_resolve apache2; fi
  v=$(command -v apache2ctl || command -v apachectl) && v="$v configtest"
  app_commit ${v:+check="$v"} how=reload done="a login for the web page"
}

# ---------- Burp (backup server) ----------
burp_values() { # file key -> each value of a key that may be repeated
  sed -n -E "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*//p" "$1" | sed -E 's/[[:space:]]+$//'; }
burp_super_stream() { # file "name ...": only these clients may see the backups of others
  _BS=" $2 " LC_ALL=C awk '/^[ \t]*(super_client|restore_client)[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); if (!index(ENVIRON["_BS"], " " v " ")) { print "# disabled by cp scripts: " $0; next } } { print }' "$1"
}
burp_status_stream() { # file: the status port without a login only on this machine
  LC_ALL=C sed -E '/^[[:space:]]*(listen_status|status_address)[[:space:]]*=/{s/(=[[:space:]]*)(0\.0\.0\.0|\*)/\1127.0.0.1/;s/(=[[:space:]]*)(::)(:[0-9]+)?[[:space:]]*$/\1::1\3/;}' "$1"
}
burp_harden() {
  local dir=$APP_ETC/burp conf ccd f n p v spool files=() key acct
  conf=$([[ $APP_OS == freebsd ]] && _app_rc_get burp_config); [[ -f $conf ]] || conf=$(app_file "$dir/burp-server.conf") || { report "$APP_TITLE: no settings file found"; return; }
  while IFS= read -r f; do [[ $f == /* ]] || f=$dir/$f; for f in $f; do [[ -f $f ]] && files+=("$f"); done; done < <(sed -n -E 's/^[[:space:]]*\.[[:space:]]+([^[:space:]]+).*/\1/p' "$conf")
  app_layers "$conf" "${files[@]}"

  acct=$(app_get eq @ user) || acct=root   # it reads its files again for every client, after it has given up root
  [[ $acct == root ]] && info "$APP_TITLE: it runs as root, as the package has it (user = in $conf)"
  # Whoever uses the status port needs a client's password and certificate, so a monitor on another machine may be wanted.
  v=$(burp_values "$conf" listen_status | head -1); v=${v##*:}; [[ $v =~ ^[0-9]+$ ]] || v=4972
  if [[ $BURP_STATUS_OPEN == [Nn]* ]]; then listen_stays "$APP_TITLE status port" "$v" "" "" 'BURP_STATUS_OPEN="no"'; code_backup_edit @ "the status port only for this machine (BURP_STATUS_OPEN=no)" burp_status_stream
  elif [[ -z $BURP_STATUS_OPEN ]] && listen_stays "$APP_TITLE status port" "$v" listen_status "$conf"; then :
  elif [[ -z $BURP_STATUS_OPEN ]]; then for f in "${_APP_LAYERS[@]}"; do v=$(burp_values "$f" listen_status | grep -vE '^(127\.|::1|localhost)' | paste -sd' ' -); [[ -n $v ]] && report "$APP_TITLE: its status port is open to other machines ($v in $f) - when the README has no monitor on another machine, set BURP_STATUS_OPEN=\"no\""; done; fi
  app_set eq @ password_check 1 "a client must know its password" unset=ok
  app_drop eq @ ssl_ciphers "allows ciphers without encryption or with broken ones" if='(^|[:, ])[+]?(all|null|enull|anull|export|exp|low|rc4|des|adh|aecdh|complementofall|sslv2|sslv3)([:, +@-]|$)|seclevel=0'
  app_set eq @ umask 0027 "other accounts of this machine cannot change the backups" ok='~[2367][2367]$' unset=ok
  [[ $(app_get eq @ syslog) == 0 && $(app_get eq @ stdout) != 1 ]] && app_set eq @ syslog 1 "what it does is written to a log"
  if [[ $(app_get eq @ ca_crl_check) == 0 ]]; then
    v=$(app_get eq @ ca_name) || v=""; f=$(app_get eq @ ca_crl) || f="$(app_get eq "$(app_get eq @ ca_conf || echo "$dir/CA.cnf")" CA_DIR || echo "$dir/CA")/CA_$v.crl"
    if [[ -n $f ]] && openssl crl -in "$f" -noout -nextupdate 2>/dev/null | sed 's/.*=//' | { read -r n; [[ $(date -d "$n" +%s 2>/dev/null || date -j -f '%b %e %T %Y %Z' "$n" +%s 2>/dev/null) -gt $(date +%s) ]]; }; then app_set eq @ ca_crl_check 1 "a certificate that was taken back no longer works"
    else report "$APP_TITLE: certificates that were taken back still work (ca_crl_check = 0) and there is no list of them that is in date - burp_ca --name ${v:-burpCA} --crl, then ca_crl_check = 1 in $conf"; fi
  fi

  for f in "${_APP_LAYERS[@]}"; do
    if (( ${#BURP_SUPER_CLIENTS[@]} )); then code_backup_edit "$f" "only BURP_SUPER_CLIENTS see the backups of other machines" burp_super_stream "${BURP_SUPER_CLIENTS[*]}"
    else for n in $(burp_values "$f" super_client) $(burp_values "$f" restore_client); do report "$APP_TITLE: client '$n' may read the backups of all others ($f) - when the README does not name it, set BURP_SUPER_CLIENTS"; done; fi
  done
  ccd=$(app_get eq @ clientconfdir) || ccd=$dir/clientconfdir; spool=$(app_get eq @ directory) || spool=/var/spool/burp
  for f in "${_APP_LAYERS[@]}" "$ccd"/*; do [[ -f $f && $f != *.sample && $f != *~ ]] || continue; for key in server_script server_script_pre server_script_post timer_script notify_success_script notify_failure_script backup_script; do
    while IFS= read -r p; do [[ $p == /* ]] || continue
      [[ -f $p ]] && app_nowrite "$p" "the backup server runs it"
      code_backup_foreign "$p" && report "$APP_TITLE: it runs $p ($key), which comes from no package - read it"
    done < <(burp_values "$f" "$key"); done; done

  for f in "$ccd"/*; do
    [[ -f $f && $f != *.sample && $f != *~ && ${f##*/} != .* ]] || continue; n=${f##*/}
    app_secret "$f" "$acct" "the client's password is in it"
    p=$(app_get eq "$f" password) || p=""
    if [[ $n == testclient && $p == abcdefgh && ! -d $spool/$n ]]; then
      app_together; app_set eq "$f" password "$(app_password burp-testclient)" "the example client of the package; everybody knows its password" secret
      # On this machine the package's own client signs in with it.
      [[ $(app_get eq "$dir/burp.conf" cname) == "$n" && $(app_get eq "$dir/burp.conf" password) == "$p" ]] && app_set eq "$dir/burp.conf" password "$(app_password burp-testclient)" "the same for the client on this machine" secret
      app_apart
    elif [[ -z $p ]] && app_get eq "$f" password >/dev/null; then report "$APP_TITLE: client '$n' has an empty password in $f - choose a long one, the same in burp.conf on that machine"
    elif [[ -n $p ]] && app_weak_password "$p" "$n"; then report "$APP_TITLE: client '$n' has a weak password in $f - choose a long one, the same in burp.conf on that machine"; fi
    v=$(app_get eq "$f" passwd) && [[ -n $v ]] && code_backup_weak_hash "$v" "$n" && report "$APP_TITLE: client '$n' has a password everybody tries first (passwd in $f) - choose a long one, the same in burp.conf on that machine"
    [[ $(app_get eq "$f" password_check) == 0 ]] && app_set eq "$f" password_check 1 "a client must know its password"
    if (( ${#BURP_SUPER_CLIENTS[@]} )); then code_backup_edit "$f" "only BURP_SUPER_CLIENTS see the backups of other machines" burp_super_stream "${BURP_SUPER_CLIENTS[*]}"
    else for v in $(burp_values "$f" super_client) $(burp_values "$f" restore_client); do report "$APP_TITLE: client '$v' may read the backups of '$n' ($f) - when the README does not name it, set BURP_SUPER_CLIENTS"; done; fi
  done
  for f in "${_APP_LAYERS[@]}"; do app_secret "$f" "$acct" "it says who may read the backups"; done
  [[ -f $dir/burp.conf ]] && app_secret "$dir/burp.conf" root "the password of the client on this machine is in it"
  v=$(app_get eq @ ssl_key) || v=$dir/ssl_cert-server.key; [[ -f $v ]] && app_secret "$v" "$acct" "the server's private key"
  for f in "$dir"/CA*/*.key; do [[ -f $f ]] && app_secret "$f" "$acct" "a private key"; done
  code_backup_dir "$spool" "$(_app_fowner "$spool" 2>/dev/null)" "copies of the other machines' files are in it"
  app_commit check="burp -t -c $conf" done="passwords and backups private, clients must know their password"
}
