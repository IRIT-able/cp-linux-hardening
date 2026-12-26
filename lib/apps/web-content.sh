#!/usr/bin/env bash
# lib/apps/web-content.sh - web applications written in PHP: WordPress, MediaWiki, phpMyAdmin and Adminer, Roundcube,
# DokuWiki, Drupal. Packages and copies unpacked by hand in a web folder; one program may be there several times.
# Changed: debug output, installers and repair pages, rights of people without an account to administer or upload,
# database logins without a password, sample keys, settings (they hold the database password) readable by every account.
# Only reported: what depends on the README (who may edit a wiki, host names, database passwords).
# NAME_FIX="no" (WORDPRESS_FIX, MEDIAWIKI_FIX, PHPMYADMIN_FIX, ROUNDCUBE_FIX, DOKUWIKI_FIX, DRUPAL_FIX) only reports.

app_opt WIKI_ANON_EDIT ""          # MediaWiki, DokuWiki: people without an account may edit. no = take it away, yes = the README wants it
app_opt WEB_SIGNUP ""              # WordPress, MediaWiki, DokuWiki: people may make an account themselves. no = take it away, yes = the README wants it
app_opt PHPMYADMIN_ALLOW_ROOT ""   # no = the database's root cannot sign in through phpMyAdmin
app_opt_list DRUPAL_HOSTS          # the site's host names, when the README gives them

# ---------- finding the programs ----------
web_content_roots() { # folders web sites are served from: the usual ones, and those the web servers' settings name
  { printf '%s\n' /var/www /srv/www /srv/http /usr/local/www /usr/share/nginx/html
    awk '/^[ \t]*#/ { next } { l = $0; sub(/^[ \t]+/, "", l); k = tolower(l)
        if (k ~ /^documentroot[ \t]/ || k ~ /^root[ \t]/) sub(/^[^ \t]+[ \t]+/, "", l)
        else if (k ~ /^alias[ \t]+[^ \t]+[ \t]/) sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", l)
        else if (k ~ /^server\.document-root[ \t]*=/) sub(/^[^=]*=[ \t]*/, "", l)
        else next
        if (l ~ /^"/) { l = substr(l, 2); sub(/".*$/, "", l) } else sub(/[ \t;]+.*$/, "", l); sub(/;$/, "", l); if (length(l) > 1) sub(/\/+$/, "", l); print l }' \
      /dev/null $(ls /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/* /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf \
        /etc/lighttpd/lighttpd.conf /etc/lighttpd/conf-enabled/* /usr/local/etc/apache24/httpd.conf /usr/local/etc/apache24/extra/*.conf \
        /usr/local/etc/apache24/Includes/*.conf /usr/local/etc/nginx/*.conf /usr/local/etc/nginx/*/*.conf /usr/local/etc/lighttpd/*.conf 2>/dev/null) 2>/dev/null
  } | sort -u | while IFS= read -r r; do
    case $r in /|/usr|/usr/share|/usr/local|/usr/lib|/usr/local/share|/var|/var/lib|/etc|/etc/*|/home|/root|/opt|/srv|/tmp|/proc*|/sys*|/dev*) continue ;; esac
    [[ $r == /* && -d $r ]] && printf '%s\n' "$r"; done
}
WEB_CONTENT_FILES=""
web_content_scan() { # one search for all the programs of this file
  local r=(); mapfile -t r < <(web_content_roots); (( ${#r[@]} )) || return 0
  WEB_CONTENT_FILES=$(timeout 60 find -L "${r[@]}" -maxdepth 6 \( -name node_modules -o -name vendor -o -name uploads -o -name wp-includes -o -name wp-admin -o -name .git \) -prune \
    -o -type f \( -name wp-config.php -o -name wp-settings.php -o -name LocalSettings.php -o -name config.inc.php -o -name config.default.php -o -name defaults.inc.php \
    -o -name dokuwiki.php -o -name settings.php -o -name default.settings.php -o -name 'adminer*.php' \) -print 2>/dev/null | sort -u)
}
web_content_scan

web_content_list() { # program -> its settings files, each once
  { case $1 in
    wordpress) printf '%s\n' /etc/wordpress/config-*.php ;;
    mediawiki) printf '%s\n' /etc/mediawiki/LocalSettings.php /var/lib/mediawiki/LocalSettings.php /usr/share/mediawiki/LocalSettings.php ;;
    phpmyadmin) printf '%s\n' /etc/phpmyadmin/config.inc.php /usr/share/phpmyadmin/config.inc.php ;;
    roundcube) printf '%s\n' /etc/roundcube/config.inc.php ;;
    dokuwiki) printf '%s\n' /etc/dokuwiki/dokuwiki.php ;;
  esac
  printf '%s\n' "$WEB_CONTENT_FILES"; } | {
    local f d x seen=$'\n'
    while IFS= read -r f; do
      [[ -n $f && -f $f ]] || continue; d=${f%/*}; x=""
      case $1:$f in
        wordpress:/etc/*) x=1 ;;
        wordpress:/usr/share/wordpress/*) ;;   # the package's own, it only reads /etc/wordpress
        wordpress:*/wp-config.php) x=1 ;;
        mediawiki:*/LocalSettings.php) x=1 ;;
        phpmyadmin:*/config.inc.php) [[ $d == /etc/phpmyadmin || -f $d/libraries/vendor_config.php || -f $d/libraries/config.default.php || -d $d/themes ]] && x=1 ;;
        roundcube:*/config.inc.php) [[ $d == /etc/roundcube ]] || { [[ $d == */config && -d $d/../program ]] && x=1; }; [[ $d == /etc/roundcube ]] && x=1 ;;
        dokuwiki:*/dokuwiki.php) [[ $d == /etc/dokuwiki || $d == */conf ]] && x=1 ;;
        drupal:*/sites/*/settings.php) x=1 ;;
      esac
      [[ -n $x ]] || continue
      x=$(_app_real "$f"); [[ $seen == *$'\n'"$x"$'\n'* ]] && continue
      seen+=$x$'\n'; printf '%s\n' "$f"
    done; }
  return 0
}
web_content_bare() { # program -> folders with the program but without settings: whoever comes first sets it up
  local f d
  while IFS= read -r f; do
    d=${f%/*}
    case $1:$f in
      wordpress:*/wp-settings.php) [[ -f $d/wp-config.php || -f ${d%/*}/wp-config.php ]] || echo "$d" ;;
      roundcube:*/config/defaults.inc.php) [[ -f $d/config.inc.php ]] || echo "${d%/config}" ;;
      drupal:*/sites/default/default.settings.php) compgen -G "${d%/default}/*/settings.php" >/dev/null || echo "${d%/sites/default}" ;;
    esac
  done <<<"$WEB_CONTENT_FILES"
  return 0
}
# For have=: "/" is always there, so a copy in any folder counts as installed.
web_content_has() { [[ -n $(web_content_list "$1"; web_content_bare "$1") ]] && echo /; return 0; }
web_content_adminers() { local f; while IFS= read -r f; do [[ $f == */adminer*.php ]] && grep -qi 'adminer' "$f" 2>/dev/null && echo "$f"; done <<<"$WEB_CONTENT_FILES"; return 0; }

app_register wordpress "WordPress" have="/usr/share/wordpress/wp-settings.php /usr/local/www/wordpress/wp-settings.php $(web_content_has wordpress)" web=yes names="wordpress* wp"
app_register mediawiki "MediaWiki" have="/usr/share/mediawiki/index.php /etc/mediawiki/LocalSettings.php /usr/local/www/mediawiki/index.php $(web_content_has mediawiki)" web=yes names="mediawiki*"
app_register phpmyadmin "phpMyAdmin and Adminer" have="/usr/share/phpmyadmin/index.php /usr/local/www/phpMyAdmin/index.php /etc/adminer/conf.php /usr/share/adminer $(web_content_has phpmyadmin) $([[ -n $(web_content_adminers) ]] && echo /)" \
  web=yes names="phpMyAdmin* phpmyadmin* adminer"
app_register roundcube "Roundcube webmail" have="/usr/share/roundcube/index.php /etc/roundcube/config.inc.php /usr/local/www/roundcube/index.php /usr/local/www/roundcube/public_html/index.php $(web_content_has roundcube)" web=yes names="roundcube* webmail"
app_register dokuwiki "DokuWiki" have="/usr/share/dokuwiki/doku.php /etc/dokuwiki/dokuwiki.php /usr/local/www/dokuwiki/doku.php $(web_content_has dokuwiki)" web=yes names="dokuwiki*"
app_register drupal "Drupal" have="/usr/local/www/drupal*/index.php $(web_content_has drupal)" web=yes names="drupal*"

# ---------- shared by all of them ----------
web_content_layers() { # settings file, more files... : it and the files it includes from its own folder or from /etc
  local f=$1 d p x more=("${@:2}"); d=$(_app_real "$f"); d=${d%/*}
  while IFS= read -r p; do
    case $p in *wp-settings.php|*/includes/*|*/vendor/*|*autoload*|*/extensions/*|*/skins/*) continue ;; esac
    if [[ $p == /* && -f $p ]]; then is_pkg_file "$p" && continue; x=$p
    else p=${p#\$[A-Za-z]*/}; p=${p#./}; p=${p#/}; [[ -n $p && $p != */* ]] || continue; x=$d/$p; fi
    [[ -f $x && $x != "$f" ]] && ! in_list "$x" "${more[@]}" && more+=("$x")
  done < <(awk '{ t = $0; sub(/^[ \t]+/, "", t) } t ~ /^(\/\/|#|\*|\/\*)/ { next } t ~ /(include|require)(_once)?[ \t(]/ { p = ""
      while (match(t, /["\047][^"\047]*\.php["\047]/)) { p = substr(t, RSTART + 1, RLENGTH - 2); t = substr(t, RSTART + RLENGTH) } if (p != "") print p }' "$f" 2>/dev/null)
  app_layers "$f" "${more[@]}"
}
web_content_lint() { # files: PHP reads each of them (it is not run)
  local f p rc=0 x; p=$(PATH=$PATH:/usr/local/bin command -v php) || for x in /usr/bin/php[0-9]* /usr/local/bin/php[0-9]*; do [[ -x $x && $x != *-* ]] && { p=$x; break; }; done
  [[ -n $p ]] || { echo "no php command here: syntax not checked"; return 0; }
  for f; do [[ -f $f ]] || continue; "$p" -n -l "$f" >/dev/null 2>&1 || { echo "PHP cannot read $f"; rc=1; }; done; return $rc
}
web_content_commit() { # done-text
  local q; printf -v q '%q ' "${_APP_LAYERS[@]}"
  app_commit how=none check="web_content_lint $q" done="${_APP_LAYERS[0]}: $1"
}
web_content_lines() { local f; for f in "${_APP_LAYERS[@]}"; do sed -E '/^[[:space:]]*(\/\/|#|\*|\/\*)/d' "$f"; done 2>/dev/null; return 0; }   # what is active in the files

# The accounts PHP runs as here: Apache's own and those of the PHP-FPM pools.
web_content_accounts() {
  local a got=0
  while IFS= read -r a; do [[ -n $a && $a != root ]] && id "$a" >/dev/null 2>&1 && { echo "$a"; got=1; }; done < <(
    { if [[ $APP_OS == freebsd ]]; then
        sed -nE 's/^[[:space:]]*User[[:space:]]+"?([A-Za-z0-9_.-]+).*/\1/p' /usr/local/etc/apache24/httpd.conf
        web_content_pools /usr/local/etc/php-fpm.d/*.conf
      else
        sed -nE "s/^[[:space:]]*(export[[:space:]]+)?APACHE_RUN_USER=[\"']?([A-Za-z0-9_.-]+).*/\2/p" /etc/apache2/envvars
        web_content_pools /etc/php/*/fpm/pool.d/*.conf
      fi; } 2>/dev/null | sort -u)
  (( got )) || for a in $([[ $APP_OS == freebsd ]] && echo www || echo www-data); do id "$a" >/dev/null 2>&1 && { echo "$a"; break; }; done
  return 0
}
web_content_pools() { sed -nE 's/^[[:space:]]*user[[:space:]]*=[[:space:]]*"?([A-Za-z0-9_.-]+).*/\1/p' "$@"; }
# These programs write some of their settings themselves and administrators edit them by hand, so owner and rights of
# the owner stay (app_secret would take the group's write). Only "others" lose access. "ro": nobody but root writes it.
web_content_private() { # file why [ro]
  local f m o g acct="" a n=() nm ng; f=$(_app_real "$1"); [[ -f $f ]] || return 0
  m=$(_app_fmode "$f"); o=$(_app_fowner "$f"); g=$(_app_fgroup "$f"); [[ $m =~ ^[0-7]+$ ]] || return 0
  if ! (( 8#$m & 8#007 )) && ! { [[ ${3:-} == ro ]] && (( 8#$m & 8#222 )); }; then return 0; fi
  mapfile -t n < <(web_content_accounts)
  for a in "${n[@]}"; do [[ $a == "$o" ]] && acct=$a; done
  [[ -n $acct ]] || for a in "${n[@]}"; do [[ " $(id -Gn "$a") " == *" $g "* ]] && acct=$a; done
  [[ -z $acct && ${#n[@]} == 1 ]] && acct=${n[0]}
  if [[ -z $acct ]]; then report "$APP_TITLE: every account can read $f, and it is not clear which account needs it (${n[*]:-no web server account found}) - set its group to that account's and the mode to 640"; return 0; fi
  ng=$g; nm=$(( 8#$m & 8#770 | 8#400 ))
  if [[ $o != "$acct" ]]; then
    if [[ " $(id -Gn "$acct") " == *" $g "* ]]; then nm=$(( nm | 8#040 ))
    # A group people were put into may work on this file: taking it away would lock them out.
    elif [[ $g != "$(id -gn root)" && $g != "$(id -gn "$o" 2>/dev/null)" && -n $(getent group "$g" | cut -d: -f4) ]] && (( 8#$m & 8#070 )); then
      report "$APP_TITLE: every account can read $f; the group $g works on it but $acct is not in it - add $acct to that group (or use an ACL) and set the mode to 640"; return 0
    else ng=$(id -gn "$acct"); nm=$(( nm & 8#700 | 8#040 )); fi
  fi
  [[ ${3:-} == ro ]] && nm=$(( nm & 8#550 ))
  nm=$(printf '%o' "$nm"); [[ "$nm $ng" == "$m $g" ]] && return 0
  app_do "$f: $o:$g $m -> $o:$ng $nm ($2)" web_content_perm web_content_unperm "$f" "$nm" "$o" "$ng" "$m" "$o" "$g"
}
web_content_perm()   { chown "$3:$4" "$1" && chmod "$2" "$1"; }
web_content_unperm() { chown "$6:$7" "$1"; chmod "$5" "$1"; }
# A copy an editor or a person left (wp-config.php.bak) is sent as text to whoever asks the web server for it.
web_content_copies() { # settings file
  local f d=${1%/*} b=${1##*/} m rg; b=${b%.php}; rg=$(id -gn root)
  for f in "$d/$b"* "$d/.$b"*; do
    [[ -f $f && ! -L $f ]] || continue
    case ${f##*/} in *.php|*sample*|*.dist|*.example|*default*) continue ;; esac
    grep -qiE 'pass|secret|salt|key' "$f" 2>/dev/null || continue
    m=$(_app_fmode "$f"); [[ $(_app_fowner "$f") == root ]] && ! (( 8#$m & 8#077 )) && continue
    app_do "$f: a copy of the settings, only for root now (a web server shows it as text)" web_content_perm web_content_unperm "$f" 600 root "$rg" "$m" "$(_app_fowner "$f")" "$(_app_fgroup "$f")"
  done
  return 0
}

# New keys: app_set writes a mark, and a step after it puts the random key there. The library logs what it edits, and
# a key must not be in the log.
web_content_key() { # KEY LENGTH SHORTEST "why": replaced where it is empty, short or a sample
  local x v hit=0
  for x in "${_APP_LAYERS[@]}"; do
    v=$(app_get php "$x" "$1") || continue
    web_content_weak_key "$v" "$3" || continue
    (( hit )) || app_together; hit=1
    app_set php "$x" "$1" "'@@new-key-$2@@'" "$4" secret
    app_do "$x: a random value for it" web_content_fill - "$x"
  done
  (( hit )) && app_apart
  return 0
}
web_content_weak_key() { # value shortest
  local v=$1; [[ -z $v ]] && return 0
  [[ ${v,,} =~ (put\ your\ |unique\ phrase|change.?me|change.?this|your.?secret|^secret|example|rcmail-!24byte|^@@new-key) ]] && return 0
  [[ -z ${v//"${v:0:1}"/} ]] && return 0
  (( ${#v} >= $2 )) && return 1
  web_content_expr "$v" && return 1
  return 0
}
web_content_expr() { local re='^[!@]*[A-Za-z_\\]+\('; [[ $1 =~ $re || $1 == '$'* ]]; }   # a call or a variable: the value is somewhere else
web_content_random() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c "$1"; }
web_content_fill() { # file: every mark becomes its own random text
  local t line re='@@new-key-([0-9]+)@@'; t=$(mktemp "$_APP_T/key.XXXXXX") || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    while [[ $line =~ $re ]]; do line=${line/"${BASH_REMATCH[0]}"/$(web_content_random "${BASH_REMATCH[1]}")}; done
    printf '%s\n' "$line"
  done <"$1" >"$t"
  [[ -s $t ]] && cat "$t" >"$1"; local rc=$?; rm -f "$t"; return $rc
}

web_content_quiet() { app_edit @ "errors are not shown to visitors" web_content_quiet_stream; }
web_content_quiet_stream() { # ini_set('display_errors', 1) -> 0, wherever it stands in a line
  awk '{ t = $0; s = t; sub(/^[ \t]+/, "", s); if (s ~ /^(\/\/|#|\*|\/\*)/) { print; next } out = ""
    while (match(tolower(t), /ini_set[ \t]*\([ \t]*["\047]display_(startup_)?errors["\047][ \t]*,[ \t]*/)) {
      out = out substr(t, 1, RSTART + RLENGTH - 1); t = substr(t, RSTART + RLENGTH)
      if (match(t, /^["\047]?[A-Za-z0-9]+["\047]?/)) { v = substr(t, 1, RLENGTH); u = tolower(v); gsub(/["\047]/, "", u); t = substr(t, RLENGTH + 1); out = out (u ~ /^(1|on|true|yes|stdout|stderr)$/ ? "0" : v) } }
    print out t }' "$1"
}
web_content_dbuser() { # user password file: the database login of the site
  [[ $1 == root ]] && report "$APP_TITLE: the site uses the database's root account ($3) - give it an account of its own with rights on its database only"
  if ! web_content_expr "$2"; then app_weak_password "$2" "$1" && report "$APP_TITLE: the database password in $3 is empty, short or well known - change it in the database and in the file together"; fi
  return 0
}
web_content_tool() { # program "what it is for" file: a command the settings name must come from a package
  local p=${1%% *}; [[ $p == /* && -e $p ]] || return 0
  is_pkg_file "$p" || report "$APP_TITLE: $3 runs $p ($2), which belongs to no package - check that program"
}
web_content_sql() { local c; c=$(command -v mariadb || command -v mysql) || return 1; timeout 15 "$c" --protocol=socket -uroot -N -B -e "$1" 2>/dev/null </dev/null; }
web_content_name() { [[ $1 =~ ^[A-Za-z0-9_-]+$ ]]; }   # a database or table name that is safe inside a query

# ---------- WordPress (wp-config.php; developer.wordpress.org/apis/wp-config-php) ----------
wordpress_inline_stream() { # defined('X') || define('X', true); and const X = true; which the editor for whole statements skips
  awk 'BEGIN { n = split("WP_DEBUG WP_DEBUG_LOG WP_DEBUG_DISPLAY SCRIPT_DEBUG SAVEQUERIES WP_ALLOW_REPAIR ALLOW_UNFILTERED_UPLOADS DISALLOW_FILE_EDIT", K, " ") }
    { s = $0; sub(/^[ \t]+/, "", s); if (s ~ /^(\/\/|#|\*|\/\*)/) { print; next }
      for (i = 1; i <= n; i++) {
        if (!match($0, "define[ \t]*\\([ \t]*[\"\047]" K[i] "[\"\047][ \t]*,[ \t]*") && !match($0, "const[ \t]+" K[i] "[ \t]*=[ \t]*")) continue
        a = substr($0, 1, RSTART + RLENGTH - 1); b = substr($0, RSTART + RLENGTH)
        if (!match(b, /^["\047]?[A-Za-z0-9]+["\047]?/)) continue
        v = tolower(substr(b, 1, RLENGTH)); gsub(/["\047]/, "", v); b = substr(b, RLENGTH + 1); if (b !~ /^[ \t]*[);]/) continue
        on = (v ~ /^(1|true|yes|on)$/)
        if (K[i] == "DISALLOW_FILE_EDIT") { if (!on) $0 = a "true" b } else if (on) $0 = a "false" b }
      print }' "$1"
}
wordpress_harden() {
  local f files=(); mapfile -t files < <(web_content_list wordpress)
  while IFS= read -r f; do [[ -n $f ]] && report "$APP_TITLE: $f has no wp-config.php - whoever opens the site first becomes its administrator; set it up or remove it"; done < <(web_content_bare wordpress)
  (( ${#files[@]} )) || { info "$APP_TITLE: no settings file yet (/etc/wordpress/config-NAME.php or wp-config.php)"; return 0; }
  for f in "${files[@]}"; do wordpress_one "$f"; done
}
wordpress_one() {
  local f=$1 k v x seen=$'\n' d p db pre
  web_content_layers "$f"
  for k in WP_DEBUG WP_DEBUG_DISPLAY WP_DEBUG_LOG SCRIPT_DEBUG SAVEQUERIES; do app_set php @ "define:$k" false "error texts and logs with paths and queries are open to visitors" unset=ok ok='~^null$'; done
  app_set php @ define:WP_ENVIRONMENT_TYPE "'production'" "development mode turns debugging on" unset=ok ok='~^(production|staging)$' ok='~[($]'
  app_set php @ define:WP_DEVELOPMENT_MODE "''" "development mode turns debugging on" unset=ok
  app_set php @ define:WP_ALLOW_REPAIR false "the database repair page needs no login" unset=ok
  app_set php @ define:ALLOW_UNFILTERED_UPLOADS false "any file could be uploaded, programs too" unset=ok
  # Set by const or behind a condition: the next step corrects it there. A second definition would be a warning on each page.
  if app_get php @ define:DISALLOW_FILE_EDIT >/dev/null || ! web_content_lines | grep -qE "const[[:space:]]+DISALLOW_FILE_EDIT[[:space:]]*="; then
    app_set php @ define:DISALLOW_FILE_EDIT true "a stolen login cannot write PHP code in the theme editor"; fi
  app_edit @ "the same settings inside other statements" wordpress_inline_stream
  web_content_quiet
  # A package is updated by the package manager. A copy unpacked by hand has only its own updater.
  d=${f%/*}; [[ -f $d/wp-settings.php ]] || d=""
  if [[ -n $d ]] && ! is_pkg_file "$d/wp-settings.php"; then
    app_set php @ define:AUTOMATIC_UPDATER_DISABLED false "security updates install themselves" unset=ok
    app_set php @ define:WP_AUTO_UPDATE_CORE "'minor'" "security updates install themselves" unset=ok ok='~^(true|1|minor|beta|rc|development|branch-development)$' ok='~[($]'
  fi
  v=$(app_get php @ define:FORCE_SSL_ADMIN) && [[ ${v,,} =~ ^(false|0)$ ]] && report "$APP_TITLE: $f: FORCE_SSL_ADMIN is false - passwords and sessions go over plain http; set it to true when the site has https"

  for k in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
    for x in "${_APP_LAYERS[@]}"; do
      v=$(app_get php "$x" "define:$k") || continue
      # The same text for two keys is as good as one key.
      if [[ $seen == *$'\n'"$v"$'\n'* ]] && ! web_content_expr "$v" && ! web_content_weak_key "$v" 32; then
        app_together; app_set php "$x" "define:$k" "'@@new-key-64@@'" "it was the same as another key" secret; app_do "$x: a random value for it" web_content_fill - "$x"; app_apart
      fi
      seen+=$v$'\n'
    done
    web_content_key "define:$k" 64 32 "sessions can be forged with a sample or short key (everybody signs in again)"
  done

  db=$(app_get php @ define:DB_NAME) || db=""; v=$(app_get php @ define:DB_PASSWORD) && web_content_dbuser "$(app_get php @ define:DB_USER)" "$v" "$f"
  for x in "${_APP_LAYERS[@]}"; do web_content_private "$x" "the database password and the keys are in it"; done
  web_content_copies "$f"

  pre=$(app_get php @ '$table_prefix') || pre=wp_
  p=$(app_get php @ define:DB_HOST) || p=localhost
  [[ $p == localhost* || $p == 127.* ]] && web_content_name "$db" && web_content_name "$pre" && wordpress_db "$db" "$pre"
  web_content_commit "no debug output, no code editing in the browser, own keys, settings private"
}
wordpress_db() { # database prefix: what the settings page holds
  local n v role="" reg=""
  while IFS=$'\t' read -r n v; do case $n in default_role) role=$v ;; users_can_register) reg=$v ;; esac; done \
    < <(web_content_sql "SELECT option_name, option_value FROM \`$1\`.\`$2options\` WHERE option_name IN ('default_role','users_can_register')")
  [[ -n $role ]] || return 0
  [[ $role == administrator || $role == editor ]] && app_do "new accounts of the site $1: role $role -> subscriber" wordpress_role wordpress_unrole "$1" "$2" "$role"
  if [[ $reg == 1 && ${WEB_SIGNUP,,} == no ]]; then app_do "WEB_SIGNUP=no: nobody makes an account on the site $1 himself" wordpress_signup_off wordpress_signup_on "$1" "$2"
  elif [[ $reg == 1 && ${WEB_SIGNUP,,} != yes ]]; then report "$APP_TITLE: anybody can make an account on the site ($1: users_can_register) - set WEB_SIGNUP=\"no\" unless the README wants it"; fi
  v=$(web_content_sql "SELECT DISTINCT user_login FROM \`$1\`.\`$2users\` u JOIN \`$1\`.\`$2usermeta\` m ON m.user_id = u.ID WHERE m.meta_key = '$2capabilities' AND m.meta_value LIKE '%\"administrator\"%'" | tr '\n' ' ')
  [[ -n $v ]] && info "$APP_TITLE: administrators of the site $1: $v- compare them with the README"
  return 0
}
wordpress_role()   { web_content_sql "UPDATE \`$1\`.\`$2options\` SET option_value = 'subscriber' WHERE option_name = 'default_role'"; }
wordpress_unrole() { web_content_sql "UPDATE \`$1\`.\`$2options\` SET option_value = '$3' WHERE option_name = 'default_role'"; }

wordpress_signup_off() { web_content_sql "UPDATE \`$1\`.\`$2options\` SET option_value = '0' WHERE option_name = 'users_can_register'"; }
wordpress_signup_on()  { web_content_sql "UPDATE \`$1\`.\`$2options\` SET option_value = '1' WHERE option_name = 'users_can_register'"; }

# ---------- MediaWiki (LocalSettings.php; mediawiki.org/wiki/Manual:Configuration_settings) ----------
# Rights only administrators have. What a small wiki may give every member (delete, protect, move) stays theirs.
MEDIAWIKI_ADMIN=" userrights userrights-interwiki editinterface editsitejs editsitecss editsitejson editusercss edituserjs edituserjson siteadmin import importupload block hideuser suppressrevision viewsuppressed suppressionlog "
MEDIAWIKI_ANON=" delete bigdelete undelete deletedhistory deletedtext protect editprotected mergehistory rollback move movefile move-subpages move-rootuserpages upload reupload reupload-shared upload_by_url sendemail "
mediawiki_grants() { # "group<TAB>right" for each $wgGroupPermissions['*'|'user'|...]['right'] = true
  web_content_lines | sed -nE "s/^[[:space:]]*\\\$wgGroupPermissions[[:space:]]*\[[[:space:]]*[\"'](\*|user|autoconfirmed|emailconfirmed)[\"'][[:space:]]*\][[:space:]]*\[[[:space:]]*[\"']([a-z_-]+)[\"'][[:space:]]*\][[:space:]]*=[[:space:]]*(true|TRUE|True|1)[[:space:]]*;.*/\1	\2/p" | sort -u
}
mediawiki_harden() {
  local f files=(); mapfile -t files < <(web_content_list mediawiki)
  (( ${#files[@]} )) || { report "$APP_TITLE: no LocalSettings.php - the wiki is not set up, and its setup page answers whoever opens it; set it up or remove it"; return 0; }
  for f in "${files[@]}"; do mediawiki_one "$f"; done
}
mediawiki_one() {
  local f=$1 k g r v x https=0
  web_content_layers "$f"
  for k in '$wgShowExceptionDetails' '$wgShowDBErrorBacktrace' '$wgShowSQLErrors' '$wgShowDebug' '$wgDebugToolbar' '$wgDevelopmentWarnings' '$wgDebugComments' '$wgDebugDumpSql'; do
    app_set php @ "$k" false "error texts with paths and queries are open to visitors" unset=ok; done
  app_drop php @ '$wgDebugLogFile' "the debug log holds sessions and queries" if='.'
  web_content_quiet
  app_set php @ '$wgRawHtml' false "everybody who edits could put scripts into pages" unset=ok
  app_set php @ '$wgCheckFileExtensions' true "uploads are checked" unset=ok
  app_set php @ '$wgStrictFileExtensions' true "only the listed file types can be uploaded" unset=ok
  app_set php @ '$wgVerifyMimeType' true "uploads are what their name says" unset=ok
  app_set php @ '$wgDisableUploadScriptChecks' false "uploads are searched for scripts" unset=ok
  app_set php @ '$wgAllowJavaUploads' false "no programs as uploads" unset=ok
  for k in '$wgFileBlacklist' '$wgProhibitedFileExtensions' '$wgMimeTypeBlacklist' '$wgProhibitedMimeTypes'; do app_drop php @ "$k" "the list of file types that are never allowed was empty" if='^(\[[ ]*\]|array\([ ]*\))$'; done
  app_edit @ "files the web server runs or that hold scripts cannot be uploaded" mediawiki_types_stream
  app_set php @ '$wgCookieHttpOnly' true "scripts cannot read the session" unset=ok
  app_set php @ '$wgCookieSecure' "'detect'" "with https the session is only sent over https" unset=ok ok='~^(true|1|detect)$'
  app_set php @ '$wgEditPageFrameOptions' "'DENY'" "edit pages cannot be put into another site" unset=ok ok='~^(deny|sameorigin)$'
  app_set php @ '$wgApiFrameOptions' "'DENY'" "the API cannot be put into another site" unset=ok ok='~^(deny|sameorigin)$'
  app_drop php @ '$wgCrossSiteAJAXdomains' "every web site could act with a visitor's login" if='^(\[|array\()[ ]*["'"'"']\*["'"'"'][ ]*,?[ ]*(\]|\))$'
  app_set php @ "\$wgPasswordPolicy['policies']['default']['MinimalPasswordLength']" 8 "longer passwords" unset=ok ok='>=8' ok='~[[(]'
  for g in sysop bureaucrat interface-admin bot; do app_set php @ "\$wgPasswordPolicy['policies']['$g']['MinimalPasswordLength']" 10 "longer passwords for those who administer" unset=ok ok='>=10' ok='~[[(]'; done
  app_set php @ '$wgMinimalPasswordLength' 8 "longer passwords" unset=ok ok='>=8'
  app_set php @ '$wgPasswordDefault' "'pbkdf2'" "stored passwords are not plain MD5 (old ones still work)" unset=ok ok='!~^(a|b|md5.*|sha1.*)$'
  app_drop php @ '$wgPasswordAttemptThrottle' "guessing passwords is slowed down again" if='^(false|null|0|\[[ ]*\]|array\([ ]*\))$'

  # Rights that somebody gave to everyone. '*' is people without an account, the others are every account.
  while IFS=$'\t' read -r g r; do
    if [[ $MEDIAWIKI_ADMIN == *" $r "* ]]; then app_set php @ "\$wgGroupPermissions['$g']['$r']" false "a right of administrators, given to $([[ $g == '*' ]] && echo 'people without an account' || echo 'every account')"
    elif [[ $g == '*' && $MEDIAWIKI_ANON == *" $r "* ]] && [[ ${WIKI_ANON_EDIT,,} != yes ]]; then app_set php @ "\$wgGroupPermissions['*']['$r']" false "people without an account do not need it"; fi
  done < <(mediawiki_grants)
  for g in '*' user autoconfirmed; do for k in wgAddGroups wgGroupsAddToSelf; do for v in "" "[]"; do
    app_drop php @ "\$${k}['$g']$v" "every account could make itself administrator" if='(^true$|^1$|sysop|bureaucrat|interface-admin|suppress)'; done; done; done
  for g in sysop bureaucrat interface-admin; do app_drop php @ "\$wgAutopromote['$g']" "accounts became administrators by themselves"; done
  web_content_lines | grep -qE "^[[:space:]]*\\\$wgGroupPermissions[[:space:]]*(\[[[:space:]]*[\"'](\*|user)[\"'][[:space:]]*\])?[[:space:]]*=[^=]" && report "$APP_TITLE: $f sets the rights of '*' or 'user' as a list - read it by hand"

  v=$(app_get php @ "\$wgGroupPermissions['*']['edit']") || v=true
  if [[ ${v,,} =~ ^(true|1)$ && ${WIKI_ANON_EDIT,,} != yes ]]; then
    if [[ ${WIKI_ANON_EDIT,,} == no ]]; then app_set php @ "\$wgGroupPermissions['*']['edit']" false "WIKI_ANON_EDIT=no: only accounts edit"
    else report "$APP_TITLE: $f: everybody can edit pages without an account - set WIKI_ANON_EDIT=\"no\" when the README says only its users may, \"yes\" when the wiki is open"; fi
  fi
  v=$(app_get php @ "\$wgGroupPermissions['*']['createaccount']") || v=true
  if [[ ${v,,} =~ ^(true|1)$ && ${WEB_SIGNUP,,} != yes ]]; then
    if [[ ${WEB_SIGNUP,,} == no ]]; then app_set php @ "\$wgGroupPermissions['*']['createaccount']" false "WEB_SIGNUP=no: administrators make the accounts"
    else report "$APP_TITLE: $f: anybody can make an account ('createaccount' of '*') - set WEB_SIGNUP=\"no\" unless the README wants it"; fi
  fi

  web_content_key '$wgSecretKey' 64 32 "tokens can be guessed with a sample or short key"
  v=$(app_get php @ '$wgUpgradeKey') && [[ ! ${v,,} =~ ^(false|null)$ ]] && web_content_key '$wgUpgradeKey' 16 12 "the upgrade page asks for it"
  v=$(app_get php @ '$wgDBtype'); [[ $v == sqlite ]] || { v=$(app_get php @ '$wgDBpassword') && web_content_dbuser "$(app_get php @ '$wgDBuser')" "$v" "$f"; }
  for k in '$wgImageMagickConvertCommand' '$wgImageMagickIdentifyCommand' '$wgCustomConvertCommand' '$wgSVGConverterPath' '$wgDiff3' '$wgDiff' '$wgExternalDiffEngine' '$wgPhpCli' '$wgAntivirus'; do
    v=$(app_get php @ "$k") && web_content_tool "$v" "$k" "$f"; done
  for x in "${_APP_LAYERS[@]}"; do web_content_private "$x" "the database password and the keys are in it"; done
  web_content_copies "$f"
  web_content_commit "no debug output, no rights for strangers, uploads checked, settings private"
}
mediawiki_types_stream() { # $wgFileExtensions[] = 'php'; as a statement of its own
  awk 'tolower($0) ~ /^[ \t]*\$wgfileextensions\[[ \t]*\][ \t]*=[ \t]*["\047]\.?(php[0-9]*|phtml|phar|phps|cgi|pl|py|sh|shtml|html?|xhtml|js|jsp|asp|aspx|htaccess)["\047][ \t]*;[ \t\r]*((#|\/\/).*)?$/ { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}

# ---------- phpMyAdmin (config.inc.php; docs.phpmyadmin.net/en/latest/config.html) and Adminer ----------
phpmyadmin_servers() { web_content_lines | grep -oE "\[[[:space:]]*[\"']Servers[\"'][[:space:]]*\][[:space:]]*\[[^]]+\]" | sed -E 's/^.*\[[[:space:]]*([^]]*[^][:space:]])[[:space:]]*\]$/\1/' | sort -u; }   # $i, 1, 2 ...
phpmyadmin_root_stream() { # AllowRoot goes behind the first line of each server: at the end of the file $i already means another one
  awk '{ print } /^[ \t]*(\/\/|#|\*)/ { next } /\$i[ \t]*\+\+|\+\+[ \t]*\$i|^[ \t]*\$i[ \t]*=/ { split("", done) }
    match($0, /^[ \t]*\$cfg\[[ \t]*["\047]Servers["\047][ \t]*\][ \t]*\[[^]]+\]/) && $0 ~ /=[^;]*;[ \t\r]*((#|\/\/|\/\*).*)?$/ {
      l = substr($0, 1, RLENGTH); k = l; gsub(/[ \t]/, "", k); if (!(k in done)) { done[k] = 1; print l "[\047AllowRoot\047] = false;" } }' "$1"
}
phpmyadmin_harden() {
  local f files=(); mapfile -t files < <(web_content_list phpmyadmin)
  for f in /usr/share/phpmyadmin /usr/local/www/phpMyAdmin; do
    [[ -d $f/setup && ! -f $f/config.inc.php && ! -f /etc/phpmyadmin/config.inc.php ]] && report "$APP_TITLE: $f has no config.inc.php - its setup page is open to everybody; make the file (config.sample.inc.php) or remove the folder setup"; done
  _app_required phpmyadmin 'phpmyadmin*' 'phpMyAdmin*' adminer || report "$APP_TITLE: installed, but the README's list does not name it - a login page for the databases; remove it when nothing in the README needs it"
  for f in "${files[@]}"; do phpmyadmin_one "$f"; done
  phpmyadmin_adminer
}
phpmyadmin_one() {
  local f=$1 i v x s any=0
  web_content_layers "$f" $([[ $f == /etc/phpmyadmin/* ]] && ls /etc/phpmyadmin/conf.d/*.php 2>/dev/null)
  while IFS= read -r i; do
    [[ -n $i ]] || continue; any=1; s="\$cfg['Servers'][$i]"
    app_set php @ "${s}['AllowNoPassword']" false "database accounts without a password could sign in" unset=ok
    # With "config" the page signs everybody in with the account of this file.
    if web_content_lines | grep -qiE "\[[\"']auth_type[\"'].*[\"']config[\"']"; then
      app_together
      app_set php @ "${s}['auth_type']" "'cookie'" "everybody was signed in without a password" unset=ok ok='~^(cookie|http|signon)$' ok='~[($]'
      app_drop php @ "${s}['password']" "nobody is signed in with it any more" if='.' secret
      app_apart
    fi
    v=$(app_get php @ "${s}['controluser']") && x=$(app_get php @ "${s}['controlpass']") && web_content_dbuser "$v" "$x" "$f"
    v=$(app_get php @ "${s}['ssl_verify']") && [[ ${v,,} =~ ^(false|0)$ ]] && report "$APP_TITLE: $f: the certificate of the database server is not checked (ssl_verify) - set it to true with ssl_ca when the database is on another machine"
    if [[ ${PHPMYADMIN_ALLOW_ROOT,,} == no ]]; then app_set php @ "${s}['AllowRoot']" false "PHPMYADMIN_ALLOW_ROOT=no" unset=ok; fi
  done < <(phpmyadmin_servers)
  if [[ ${PHPMYADMIN_ALLOW_ROOT,,} == no ]]; then
    v=1; for x in "${_APP_LAYERS[@]}"; do grep -qE "^[^/#*]*AllowRoot" "$x" && v=0; done
    if (( v )); then
      if (( any )); then app_edit "$f" "PHPMYADMIN_ALLOW_ROOT=no: the database's root cannot sign in here" phpmyadmin_root_stream
      else report "$APP_TITLE: $f names no server - add \$cfg['Servers'][\$i]['AllowRoot'] = false; for each server by hand"; fi
    fi
  elif [[ -z $PHPMYADMIN_ALLOW_ROOT ]]; then
    v=0; web_content_lines | grep -qE "AllowRoot[\"'][[:space:]]*\][[:space:]]*=[[:space:]]*(false|FALSE|0)" && v=1
    (( v )) || info "$APP_TITLE: $f: the database's root may sign in here; PHPMYADMIN_ALLOW_ROOT=\"no\" forbids it"
  fi
  (( any )) || { web_content_lines | grep -qE "\\\$cfg\[[\"']Servers[\"']\][[:space:]]*=" && report "$APP_TITLE: $f lists its servers as one array - check auth_type and AllowNoPassword by hand"; }

  v=$(app_get php @ "\$cfg['ArbitraryServerRegexp']") || v=""
  [[ -n $v ]] || app_set php @ "\$cfg['AllowArbitraryServer']" false "a visitor could use this machine to reach any database server" unset=ok
  app_set php @ "\$cfg['ShowPhpInfo']" false "phpinfo shows the server's inside" unset=ok
  for x in sql sqllog demo simple2fa; do app_set php @ "\$cfg['DBG']['$x']" false "debugging; demo also opens the setup page" unset=ok; done
  app_set php @ "\$cfg['AllowThirdPartyFraming']" false "the page cannot be put into another site" unset=ok ok='~^sameorigin$'
  app_set php @ "\$cfg['LoginCookieValidity']" 1440 "a forgotten session ends" unset=ok ok='<=3600'
  app_set php @ "\$cfg['LoginCookieStore']" 0 "the login does not stay in the browser" unset=ok
  app_set php @ "\$cfg['AuthLog']" "'auto'" "failed logins are logged" unset=ok ok='~.'
  app_set php @ "\$cfg['CheckConfigurationPermissions']" true "it refuses settings that everybody can write" unset=ok
  web_content_quiet
  web_content_key "\$cfg['blowfish_secret']" 32 32 "logins kept in cookies could be read with a sample or short key"
  if ! app_get php @ "\$cfg['blowfish_secret']" >/dev/null && grep -q '<?php' "$f"; then
    app_together; app_set php "$f" "\$cfg['blowfish_secret']" "'@@new-key-32@@'" "logins kept in cookies are encrypted with it" secret; app_do "$f: a random value for it" web_content_fill - "$f"; app_apart
  fi
  for x in "${_APP_LAYERS[@]}"; do web_content_private "$x" "keys and database passwords are in it"; done
  web_content_copies "$f"
  web_content_commit "a password is always asked for, no debugging, own key, settings private"
}
phpmyadmin_adminer() { # Adminer has no settings file: what can be weak is code
  local c=/etc/adminer/conf.php f v n=0
  if [[ -f $c ]]; then
    app_layers "$c"; n=1
    web_content_lines | grep -q 'YOUR_PASSWORD_HERE' && report "$APP_TITLE: $c lets people in with the sample password of the plugin login-password-less - set another one or take the plugin out"
    web_content_lines | grep -qiE 'function[[:space:]]+(login|credentials)[[:space:]]*\(' && report "$APP_TITLE: $c has its own login or credentials function - check that nobody gets in without a database password"
    web_content_lines | grep -qiE 'pass(word)?[_a-z]*(\(|["'"'"'][[:space:]]*=>|[[:space:]]*=)' && web_content_private "$c" "it holds a password"
    web_content_quiet; web_content_commit "Adminer's settings need no change"
  fi
  while IFS= read -r f; do
    [[ -n $f ]] || continue; n=1; v=$(grep -aoiE '@version[[:space:]]+[0-9.]+' "$f" | head -1 | grep -oE '[0-9.]+$')
    report "$APP_TITLE: Adminer${v:+ $v} lies in a web folder ($f): a login page for every database, outside the package updates - remove it unless the README asks for it"
  done < <(web_content_adminers)
  return 0
}

# ---------- Roundcube (config.inc.php; github.com/roundcube/roundcubemail/wiki/Configuration) ----------
roundcube_harden() {
  local f files=(); mapfile -t files < <(web_content_list roundcube)
  while IFS= read -r f; do [[ -n $f ]] && report "$APP_TITLE: $f has no config/config.inc.php - it is not set up; set it up or remove it"; done < <(web_content_bare roundcube)
  (( ${#files[@]} )) || { info "$APP_TITLE: no config.inc.php yet"; return 0; }
  for f in "${files[@]}"; do roundcube_one "$f"; done
}
roundcube_one() {
  local f=$1 k v x p
  web_content_layers "$f"
  app_set php @ "\$config['enable_installer']" false "the installer shows and changes the settings without a login" unset=ok
  for k in session sql imap ldap smtp memcache apc apcu redis oauth; do app_set php @ "\$config['${k}_debug']" false "passwords and mail end up in the logs" unset=ok; done
  app_set php @ "\$config['debug_level']" 1 "errors are logged, not shown" unset=ok ok='~^[01]$'
  app_set php @ "\$config['devel_mode']" false "development mode is off" unset=ok
  web_content_quiet
  app_set php @ "\$config['log_logins']" true "good and failed logins are logged"
  app_set php @ "\$config['login_rate_limit']" 3 "guessing passwords is slowed down" unset=ok ok='~^([1-9]|1[0-9]|20)$'
  app_set php @ "\$config['login_autocomplete']" 0 "the browser does not keep the password" unset=ok
  app_set php @ "\$config['session_lifetime']" 30 "a forgotten session ends" unset=ok ok='~^([1-9]|[1-5][0-9]|60)$'
  app_set php @ "\$config['x_frame_options']" "'sameorigin'" "the page cannot be put into another site" unset=ok ok='~^(deny|sameorigin)$'
  app_set php @ "\$config['display_product_info']" 1 "the version is not shown before the login" unset=ok ok='~^[01]$'
  app_set php @ "\$config['skin_include_php']" false "a skin cannot run PHP code" unset=ok
  app_set php @ "\$config['oauth_verify_peer']" true "the login server's certificate is checked" unset=ok
  app_drop php @ "\$config['cipher_method']" "weak encryption of the passwords in the sessions" if='^(des-(cbc|ecb|cfb|ofb).*|rc[24].*|bf-.*|null|none|.*-ecb)?$'
  web_content_key "\$config['des_key']" 24 24 "the mail passwords in the sessions could be read with a sample key"
  app_get php @ "\$config['des_key']" >/dev/null || { app_together; app_set php "$f" "\$config['des_key']" "'@@new-key-24@@'" "without it the sample key is used" secret; app_do "$f: a random value for it" web_content_fill - "$f"; app_apart; }

  v=$(app_get php @ "\$config['db_dsnw']") || v=""
  if [[ $v =~ ^[a-z]+://([^:@/]+)(:([^@]*))?@ ]]; then web_content_dbuser "${BASH_REMATCH[1]}" "${BASH_REMATCH[3]:-}" "$f"; fi
  # Mail on another machine: the users' passwords cross the network.
  for k in imap_host default_host smtp_host smtp_server; do
    v=$(app_get php @ "\$config['$k']") || continue
    [[ ${v,,} =~ (ssl://|tls://|localhost|127\.0\.0\.1|::1|^$|\(|\[[[:space:]]*\]) || $v != *.* ]] || report "$APP_TITLE: $f: $k is another machine without encryption - put ssl:// or tls:// in front when that server offers it"
  done
  web_content_lines | grep -qiE "[\"']verify_peer(_name)?[\"'][[:space:]]*=>[[:space:]]*(false|0)" && report "$APP_TITLE: $f: the mail server's certificate is not checked (verify_peer) - only right for a server on this machine"
  for k in im_identify_path im_convert_path; do v=$(app_get php @ "\$config['$k']") && web_content_tool "$v" "$k" "$f"; done
  for x in "${_APP_LAYERS[@]}"; do web_content_private "$x" "the database password and the key are in it"; done
  web_content_copies "$f"
  web_content_commit "no installer, no debugging, own key, logins logged, settings private"

  p=${f%/config/config.inc.php}/plugins/password/config.inc.php; [[ $f == /etc/roundcube/* ]] && p=/etc/roundcube/plugins/password/config.inc.php
  if [[ -f $p ]]; then
    app_layers "$p"
    app_set php @ "\$config['password_confirm_current']" true "a new password needs the old one" unset=ok
    app_set php @ "\$config['password_minimum_length']" 8 "longer passwords" unset=ok ok='>=8'
    app_set php @ "\$config['password_log']" false "passwords are not logged" unset=ok
    web_content_private "$p" "it can hold a database password"
    web_content_commit "the password plugin asks for the old password"
  fi
}

# ---------- DokuWiki (conf/local.php over conf/dokuwiki.php; dokuwiki.org/config, dokuwiki.org/acl) ----------
dokuwiki_key() { # KEY VALUE GOOD-REGEX "why": put into local.php when what is in effect is weak
  local k="\$conf['$1']" v
  v=$(app_get php @ "$k") || v=$(app_get php "$DOKUWIKI_BASE" "$k") || return 0
  [[ ${v,,} =~ ^($3)$ ]] && return 0
  app_set php @ "$k" "$2" "$4"
}
DOKUWIKI_BASE=""
dokuwiki_harden() {
  local f files=(); mapfile -t files < <(web_content_list dokuwiki)
  for f in "${files[@]}"; do dokuwiki_one "$f"; done
}
dokuwiki_one() {
  local c=${1%/*} l v x g on='1|true|on|yes' off="(0|false|off|no)?" users acl
  DOKUWIKI_BASE=$1; l=$c/local.php; users=$c/users.auth.php; acl=$c/acl.auth.php
  if [[ ! -f $l ]]; then
    report "$APP_TITLE: $c has no local.php - the wiki is not set up and everybody can edit it; open install.php once and choose a closed or public wiki, or remove it"; return 0; fi
  web_content_layers "$l" "$c/local.protected.php"
  dokuwiki_key allowdebug 0 "$off" "debug output shows paths and settings"
  dokuwiki_key phpok 0 "$off" "everybody who edits could run PHP code"
  dokuwiki_key htmlok 0 "$off" "everybody who edits could put scripts into pages"
  dokuwiki_key iexssprotect 1 "$on" "uploads are searched for scripts"
  dokuwiki_key securecookie 1 "$on" "with https the session is only sent over https"
  dokuwiki_key profileconfirm 1 "$on" "changing a profile needs the password"
  dokuwiki_key passcrypt "'bcrypt'" 'bcrypt|argon2.*|sha512' "stored passwords are not plain MD5 (old ones still work)"
  dokuwiki_key remotecors "''" '[^*]*' "other web sites cannot use the API with a visitor's login"
  dokuwiki_key dmode 0755 '0?[0-7]?[0-7][0-7][0145]|[^0-9].*' "new folders are not writable for everybody"
  dokuwiki_key fmode 0644 '0?[0-7]?[0-7][0-7][0145]|[^0-9].*' "new files are not writable for everybody"
  web_content_quiet

  g=$(app_get php @ "\$conf['defaultgroup']" || app_get php "$DOKUWIKI_BASE" "\$conf['defaultgroup']") || g=user; [[ $g =~ ^[A-Za-z0-9_.-]+$ ]] || g=user
  # Without access lists everybody may edit and upload. Turned on only when there are lists and people to go with it.
  v=$(app_get php @ "\$conf['useacl']" || app_get php "$DOKUWIKI_BASE" "\$conf['useacl']") || v=0
  if [[ ! ${v,,} =~ ^($on)$ && ${WIKI_ANON_EDIT,,} != yes ]]; then
    if [[ -s $acl && -s $users ]] && grep -qE '^[^#[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[0-9]+' "$acl" && grep -qE '^[^#:]+:[^:]+:' "$users"; then app_set php @ "\$conf['useacl']" 1 "the wiki's access lists count again"
    else report "$APP_TITLE: $l: no access lists (useacl) and no users for them - everybody can edit; run install.php or set up users when the README wants a closed wiki"; fi
  fi
  for x in superuser manager; do
    v=$(app_get php @ "\$conf['$x']" || app_get php "$DOKUWIKI_BASE" "\$conf['$x']") || continue
    [[ ",${v//[[:space:]]/}," == *,@ALL,* || ",${v//[[:space:]]/}," == *",@$g,"* ]] || continue
    if [[ $x == manager ]]; then app_set php @ "\$conf['manager']" "'!!not set!!'" "every account could manage the wiki"
    elif grep -qE '^[^#:]+:[^:]*:.*[:,]admin(,|$)' "$users" 2>/dev/null; then app_set php @ "\$conf['superuser']" "'@admin'" "every account was administrator"
    else report "$APP_TITLE: $l: every account is administrator (superuser = $v) - name the administrators of the README there"; fi
  done
  if [[ -f $acl && ${WIKI_ANON_EDIT,,} != yes ]]; then
    if [[ ${WIKI_ANON_EDIT,,} == no ]]; then app_edit "$acl" "WIKI_ANON_EDIT=no: people without an account only read" dokuwiki_acl_stream 1 "$g"
    else
      app_edit "$acl" "people without an account do not upload or delete files" dokuwiki_acl_stream 4 "$g"
      awk '!/^[ \t]*#/ && $2 == "@ALL" && $3 + 0 >= 2 { e = 1 } END { exit !e }' "$acl" && report "$APP_TITLE: $acl: everybody can edit pages without an account - set WIKI_ANON_EDIT=\"no\" when the README says only its users may, \"yes\" when the wiki is open"
    fi
  fi
  v=$(app_get php @ "\$conf['remote']") || v=0
  if [[ ${v,,} =~ ^($on)$ ]]; then x=$(app_get php @ "\$conf['remoteuser']" || app_get php "$DOKUWIKI_BASE" "\$conf['remoteuser']") || x=""
    [[ -z $x || $x == *@ALL* ]] && report "$APP_TITLE: $l: the remote API is on for everybody (remote, remoteuser) - turn it off or name who may use it, unless the README needs it"; fi
  v=$(app_get php @ "\$conf['disableactions']" || app_get php "$DOKUWIKI_BASE" "\$conf['disableactions']") || v=""
  if [[ ",${v//[[:space:]]/}," != *,register,* && ${WEB_SIGNUP,,} != yes ]]; then
    if [[ ${WEB_SIGNUP,,} == no && $v =~ ^[A-Za-z0-9_,\ ]*$ ]]; then app_set php @ "\$conf['disableactions']" "'${v:+$v,}register'" "WEB_SIGNUP=no: administrators make the accounts"
    else report "$APP_TITLE: $l: anybody can make an account - set WEB_SIGNUP=\"no\" unless the README wants it"; fi
  fi
  # mime.local.conf adds file types that may be uploaded; "!" in front of the type only offers a download.
  for x in "$c/mime.local.conf" "$c/mime.conf"; do
    [[ -f $x ]] && app_off "$x" '^[ \t]*((php[0-9]*|phtml|phar|phps|cgi|pl|py|sh|shtml|jsp|aspx?|htaccess)[ \t]+|(html?|xhtml|js)[ \t]+[^! \t])' "files the web server runs or that hold scripts cannot be uploaded"; done
  v=$(app_get php @ "\$conf['im_convert']") && web_content_tool "$v" im_convert "$l"
  v=$(dokuwiki_weak "$users"); [[ -n $v ]] && report "$APP_TITLE: these accounts have a sample or well-known password ($users): $v- give them new ones"
  for x in "$l" "$c/local.protected.php" "$users" "$acl" "$c/mysql.conf.php"; do web_content_private "$x" "passwords and access lists are not for every account of the machine"; done
  web_content_copies "$l"; web_content_copies "$users"
  web_content_commit "access lists on, no PHP or HTML in pages, no debugging, settings private"
}
dokuwiki_acl_stream() { # file highest-level default-group: @ALL is cut to that level. Accounts had it through @ALL, so they get it in their own name
  awk -v max="$2" -v grp="@$3" '{ L[NR] = $0 } !/^[ \t]*#/ && NF >= 3 && tolower($2) == tolower(grp) { have[$1] = 1 }
    END { for (i = 1; i <= NR; i++) { $0 = L[i]
      if ($0 ~ /^[ \t]*#/ || NF < 3 || $2 != "@ALL" || $3 + 0 <= max) { print L[i]; continue }
      old = $3; t = L[i]; match(t, /[0-9]+[^0-9]*$/); r = substr(t, RSTART); sub(/^[0-9]+/, "", r); print substr(t, 1, RSTART - 1) max r
      if (!($1 in have)) { print $1 "\t" grp "\t" old; have[$1] = 1 } } }' "$1"
}
dokuwiki_weak() { # users file -> accounts whose password is a sample or the best-known ones. "fix-your-debconf-settings" is what the Debian package sets when nobody answered
  local p; [[ -s $1 ]] || return 0; p=$(PATH=$PATH:/usr/local/bin command -v php) || return 0
  timeout 30 "$p" -n -r '$end = microtime(true) + 20;
    foreach (file($argv[1]) as $l) { if ($l[0] == "#" || substr_count($l, ":") < 4) continue; list($u, $h) = explode(":", $l);
      foreach (array("fix-your-debconf-settings", "", $u, "password", "admin", "dokuwiki", "changeme", "123456", "wiki", $u . "123") as $w) { if (microtime(true) > $end) exit;
        if (strlen($h) == 32 ? md5($w) === $h : (strlen($h) == 40 ? sha1($w) === $h : ($h !== "" && @crypt($w, $h) === $h))) { echo $u, " "; break; } } }' "$1" 2>/dev/null
}

# ---------- Drupal (sites/*/settings.php; drupal.org/docs, default.settings.php) ----------
drupal_harden() {
  local f files=(); mapfile -t files < <(web_content_list drupal)
  while IFS= read -r f; do [[ -n $f ]] && report "$APP_TITLE: $f has no settings.php - whoever opens the site first sets it up; do that now or remove it"; done < <(web_content_bare drupal)
  (( ${#files[@]} )) || { info "$APP_TITLE: no settings.php yet"; return 0; }
  for f in "${files[@]}"; do drupal_one "$f"; done
}
drupal_one() {
  local f=$1 d=${1%/*} v x h list=""
  web_content_layers "$f"
  app_set php @ "\$settings['update_free_access']" FALSE "update.php changes the database without a login" unset=ok
  app_set php @ '$update_free_access' FALSE "update.php changes the database without a login" unset=ok
  app_set php @ "\$settings['rebuild_access']" FALSE "rebuild.php works without a login" unset=ok
  app_set php @ "\$settings['skip_permissions_hardening']" FALSE "Drupal keeps its settings read-only" unset=ok
  app_set php @ "\$settings['extension_discovery_scan_tests']" FALSE "test modules cannot be installed" unset=ok
  app_set php @ "\$config['system.logging']['error_level']" "'hide'" "error texts with paths are not shown to visitors" unset=ok
  app_set php @ "\$conf['error_level']" 0 "error texts with paths are not shown to visitors" unset=ok
  app_set php @ "\$settings['file_chmod_directory']" 0775 "new folders are not writable for everybody" unset=ok ok='~^0?[0-7][0-7][0145]$'
  app_set php @ "\$settings['file_chmod_file']" 0664 "new files are not writable for everybody" unset=ok ok='~^0?[0-7][0-7][0145]$'
  app_edit @ "the settings for developers show templates and caches to visitors" drupal_devel_stream
  web_content_quiet
  v=$(app_get php @ "\$settings['http_client_config']['verify']") && [[ ${v,,} =~ ^(false|0)$ ]] && report "$APP_TITLE: $f: certificates of other servers are not checked (http_client_config verify) - take the line out"
  web_content_key "\$settings['hash_salt']" 64 20 "login links can be forged with an empty or short salt"

  if (( ${#DRUPAL_HOSTS[@]} )); then
    for h in localhost "${DRUPAL_HOSTS[@]}"; do [[ $h =~ ^[A-Za-z0-9.-]+$ ]] || { report "$APP_TITLE: DRUPAL_HOSTS: '$h' is not a host name"; continue; }; list+="${list:+, }'^${h//./\\.}\$'"; done
    app_set php @ "\$settings['trusted_host_patterns']" "[$list]" "DRUPAL_HOSTS: the site answers only to its own names"
  elif ! web_content_lines | grep -qE "\\\$settings\[[\"']trusted_host_patterns[\"']\]" || web_content_lines | grep -qE "^[^#]*[\"']\^?\(?(\.[*+]|\.)\)?\\\$?[\"']"; then
    [[ -d $d/../../core ]] && report "$APP_TITLE: $f: the site answers to every host name (trusted_host_patterns) - put the README's host names into DRUPAL_HOSTS"
  fi
  # Only when there is one database: the entries of a list have no names of their own.
  v=$(app_get php "$f" '=>password') && (( $(web_content_lines | grep -cE "[\"']password[\"'][[:space:]]*=>") == 1 )) && web_content_dbuser "$(app_get php "$f" '=>username')" "$v" "$f"
  for x in "${_APP_LAYERS[@]}"; do web_content_private "$x" "the database password is in it, and Drupal itself must not change it" ro; done
  web_content_copies "$f"
  x=$d/services.yml
  if [[ -f $x ]]; then
    app_set yaml "$x" 'parameters/twig.config/debug' false "templates are shown to visitors" unset=ok
    app_set yaml "$x" 'parameters/renderer.config/debug' false "caches are shown to visitors" unset=ok
    app_set yaml "$x" 'parameters/http.response.debug_cacheability_headers' false "caches are shown to visitors" unset=ok
    v=$(app_get yaml "$x" 'parameters/cors.config/enabled') && [[ ${v,,} == true ]] && grep -qE "allowedOrigins:.*\*|^[[:space:]]*-[[:space:]]*[\"']\*[\"']" "$x" && report "$APP_TITLE: $x: every other web site may read this one (cors.config allowedOrigins *) - name the sites that need it"
  fi
  web_content_commit "update and rebuild pages closed, no error texts, own salt, settings read-only and private"
}
drupal_devel_stream() { # the whole statement on one line; a longer one is left
  awk 'tolower($0) ~ /^[ \t]*\$settings\[.container_yamls.\]\[\][ \t]*=.*development\.services\.yml.*;[ \t\r]*((#|\/\/).*)?$/ { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}
