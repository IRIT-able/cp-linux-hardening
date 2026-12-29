#!/usr/bin/env bash
# 70-media.sh - prohibited media files. Catalog: "Prohibited media files".
# Audio/video under /home, and in hidden, temporary and root's folders, is offered for deletion one directory at a time.
# Everything else, and what a service hands out, is reported only.
# Deleted media is NOT copied to the backup folder (a copy would still be a prohibited file): the VM snapshot is the backup.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "MEDIA" "$@"

AV_EXT=(mp3 mp4 ogg oga ogv opus wav flac aac m4a m4v m4b wma wmv avi mkv mka mov webm flv f4v mpg mpeg mp2 3gp 3g2 mid midi aif aiff amr ape asf divx vob m2ts ts rm rmvb)
IMG_EXT=(jpg jpeg png gif bmp tif tiff webp)
PRUNE=( \( -path '*/.cache' -o -path '*/snap' -o -path '*/.mozilla' -o -path '*/.thunderbird' -o -path '*/.local/share/icons' -o -path '*/.config' \) -prune -o )

name_expr() { NAME_EXPR=(); local e first=1; for e in "$@"; do (( first )) || NAME_EXPR+=(-o); NAME_EXPR+=(-iname "*.$e"); first=0; done; }
# kept_path FILE: under a MEDIA_KEEP_PATHS entry, or the entry itself (the README may name one file). "/dir/" is "/dir".
KEEP_REAL=()   # where an entry that is a link leads: the search finds the files there
kept_path() { local k; for k in "${MEDIA_KEEP_PATHS[@]}" "${KEEP_REAL[@]}"; do k=${k%/}; [[ -n $k && ( $1 == "$k" || $1 == "$k"/* ) ]] && return 0; done; return 1; }
# The toolkit's own files: the list of passwords it handed out (the next run reads it), its backups and logs.
own_file() { case $1 in "$CP_ROOT"/*|"$CP_STATE_DIR"/cp-state/*|"$CP_STATE_DIR"/cp-backup/*|"$CP_STATE_DIR"/cp-log-*|"$CP_STATE_DIR"/cp-warn-*|/root/cp-state/*|/root/cp-backup/*) return 0 ;; esac; return 1; }
# conf_web_roots: the folders the enabled web sites serve, as real paths (80-permissions.sh has it too).
# With "sites" only the document roots, without the folders an Alias adds.
conf_web_roots() {
  local p al='|Alias' nl='|alias'; [[ ${1:-} == sites ]] && al="" nl=""
  { grep -RhsiE "^[[:space:]]*(DocumentRoot$al)[[:space:]]" /etc/apache2/apache2.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled |
      sed -E 's/^[[:space:]]*//; s/^alias[[:space:]]+("[^"]*"|[^[:space:]]+)[[:space:]]+//I; s/^documentroot[[:space:]]+//I'
    sed -s 's/#.*//' /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf 2>/dev/null |
      grep -oE "(^|[;{[:space:]])(root$nl)[[:space:]]+[^;]+" | sed -E 's/^[;{[:space:]]*(root|alias)[[:space:]]+//'
    grep -RhsE '^[[:space:]]*server\.document-root[[:space:]]*=' /etc/lighttpd/lighttpd.conf /etc/lighttpd/conf-enabled | sed -E 's/^[^=]*=[[:space:]]*//'
  } | sed -E "s/^\"([^\"]*)\".*/\1/; t; s/^'([^']*)'.*/\1/; t; s/[[:space:]].*//" | while IFS= read -r p; do
    [[ $p == /* ]] && p=$(readlink -f -- "$p") && [[ -d $p ]] && printf '%s\n' "$p"
  done | sort -u
}
# Folders a service hands out: what config.conf names, the enabled web sites, and the folders in the settings of a
# required media or file server. Media there is content, so it is only reported (it is deleted without a copy).
SERVED=(/usr/share/nginx/html /usr/local/nginx/html)
served_add() { # folder: whole trees and temporary folders do not count
  local r; r=${1%/}; [[ $r == /* ]] || return 0
  case $r in /home|/root|/tmp|/var|/var/tmp|/usr|/etc|/usr/share|/usr/local|/opt) return 0 ;; esac
  SERVED+=("$r"); r=$(readlink -f -- "$r") && [[ $r != / && $r != /home ]] && SERVED+=("$r"); return 0
}
for k in "${MINIDLNA_MEDIA_DIRS[@]}"; do served_add "${k#[AVP]*,}"; done
for k in "$FTP_ROOT" "$FTP_ANON_ROOT"; do served_add "$k"; done
for k in "${VSFTPD_USER_ROOTS[@]}"; do served_add "${k#*=}"; done
for k in /usr/local/*/htdocs; do [[ -d $k ]] && served_add "$k"; done
while IFS= read -r k; do served_add "$k"; done < <(conf_web_roots)
while IFS= read -r k; do
  k=${k%/}; [[ $k =~ ^/home/[^/]+$ ]] && getent passwd "${k##*/}" >/dev/null && continue   # a share of a person's whole home is no media library
  served_add "$k"
done < <(
  is_protected_service minidlna && sed -nE 's/^[[:space:]]*media_dir[[:space:]]*=[[:space:]]*([AVP]+,)?//p' /etc/minidlna.conf 2>/dev/null
  is_protected_service mpd && sed -nE 's/^[[:space:]]*music_directory[[:space:]]+"([^"]+)".*/\1/p' /etc/mpd.conf 2>/dev/null
  is_protected_service smbd && sed -nE 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*"?([^"]*[^"[:space:]])"?[[:space:]]*$/\1/p' /etc/samba/smb.conf 2>/dev/null)
served_path() { # file; a hidden folder below the served one is a hiding place, not content
  local k; for k in "${SERVED[@]}"; do [[ $1 == "$k"/* && ${1#"$k"} != */.* ]] && return 0; done; return 1
}
for k in "${MEDIA_KEEP_PATHS[@]}"; do
  [[ $k == /srv || $k == /var/www || -e $k ]] || report "MEDIA_KEEP_PATHS: $k does not exist on this machine - check the spelling in config.conf"
  r=$(readlink -f -- "$k") && [[ $r != "${k%/}" ]] || continue
  case $r in /|/home|/root|/usr|/usr/share|/usr/local|/var|/tmp|/var/tmp|/etc|/opt) ;; *) KEEP_REAL+=("$r") ;; esac
done

# Homes of people outside /home (/srv/people/ann): searched too, but only reported, a service may live there.
OUT_HOMES=()
while IFS=: read -r _ _ uid _ _ h _; do
  (( uid >= UID_MIN && uid < 60000 )) && [[ -d $h ]] && h=$(readlink -f -- "$h") || continue
  case $h in /|/home|/home/*|/root|/root/*|/usr|/usr/*|/etc|/etc/*|/var|/var/www|/var/lib|/srv|/opt|/tmp|/var/tmp|/run|/run/*|/dev|/dev/*|/proc|/proc/*|/mnt|/media) continue ;; esac
  in_list "$h" "${OUT_HOMES[@]}" || OUT_HOMES+=("$h")
done </etc/passwd

# ---------- audio and video ----------
section "Audio and video files"
name_expr "${AV_EXT[@]}"
# Folders in / that no stock system has: planted files sit there too.
TOPS=()
for d in /* /.[!.]*; do
  [[ -d $d && ! -L $d ]] || continue
  case ${d#/} in bin|bin.*|boot|cdrom|dev|etc|home|lib|lib.*|lib32|lib64|libx32|lost+found|media|mnt|opt|proc|root|run|sbin|sbin.*|snap|srv|swap|sys|timeshift|tmp|usr|var|.snapshots) ;; *) TOPS+=("$d") ;; esac
done
mapfile -d '' -t AV < <(find /home /root /srv /var /var/www /var/tmp /opt /tmp /media /mnt /usr/local /usr/share /usr/games /usr/lib "${TOPS[@]}" "${OUT_HOMES[@]}" -xdev \
  \( -path '*/.mozilla' -o -path '*/.config/mozilla' -o -path '*/.thunderbird' -o -path '*/.local/share/icons' -o -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/lxc -o -path /var/lib/lxd \
     -o -path /var/lib/machines -o -path /var/lib/snapd -o -path /var/lib/flatpak -o -path /var/lib/dpkg \) -prune -o -type f \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null | sort -zu)
# .ts is also TypeScript and a translation file, .rm hardly a name of its own: the first bytes decide.
not_media() { case ${1,,} in *.ts) [[ $(head -c 1 -- "$1" | tr -d '\0')$(tail -c +189 -- "$1" | head -c 1 | tr -d '\0') != GG ]] ;; *.rm) [[ $(head -c 4 -- "$1" | tr -d '\0') != .RMF ]] ;; *) return 1 ;; esac; }
# Places added to the search later, where a program may keep its own sounds: reported, never deleted.
only_report() { case $1 in */.config/*|*/.cache/*|/home/*/snap/*|/root/snap/*) return 0 ;; /home/*|/root/*|/srv/*|/var/www/*|/opt/*|/tmp/*|/var/tmp/*|/media/*|/mnt/*|/usr/local/*|/usr/share/*) return 1 ;; esac; return 0; }
declare -A BYDIR=(); odd=0
for f in "${AV[@]}"; do
  is_protected_path "$f" || own_file "$f" || not_media "$f" && continue
  case $f in /usr/*|/opt/*|/var/*) is_pkg_file "$f" && continue ;; esac   # system sounds and app media from packages
  # The lists below have one name a line: half of such a name could be another file.
  [[ $f == *$'\n'* ]] && { odd=1; report "media file with a line break in its name: $(printf %q "$f") - delete it by hand"; continue; }
  # A kept file is grouped apart from its folder: an entry can name one file.
  why=""
  if kept_path "$f"; then why="under MEDIA_KEEP_PATHS, never deleted here (deleting service content was a penalty in two keys)"
  elif served_path "$f"; then why="config.conf or a service's settings name this folder as content it serves, never deleted here; decide by hand"
  elif only_report "$f"; then why="a program may keep it there, so not deleted automatically; decide by hand"; fi
  d=${f%/*}; BYDIR["$d"$'\n'"$why"]+="$f"$'\n'
done
# Outside /home, media is deleted only in places where nothing legitimate keeps it and no package owns it: hidden
# directories, /root, /tmp, /var/tmp, /usr/local, /usr/share (a planted file under /usr/local/share/fonts/.thumbs
# scored on a practice image). /opt, /srv, MEDIA_KEEP_PATHS and the folders of only_report stay report-only.
hiding_place() { case $1 in */.*|/root|/root/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/usr/local/*|/usr/share/*) return 0 ;; esac; return 1; }
(( ${#BYDIR[@]} + odd )) || ok "no audio or video files found in home, service or temp directories"
for k in "${!BYDIR[@]}"; do
  mapfile -t files < <(printf '%s' "${BYDIR[$k]}")
  d=${k%%$'\n'*}; why=${k#*$'\n'}
  n=${#files[@]}
  printf '%s\n' "${files[@]}" | sed 's/^/      /' | tee -a "$CP_LOG"
  if [[ -n $why ]]; then report "$n media file(s) in $d - $why"
  elif [[ $d == */.local/share/Trash/* ]]; then
    report "$n media file(s) in the Trash at $d - a forensics question may need them; empty the Trash by hand afterwards"
  elif [[ $d != /home/* ]] && ! hiding_place "$d"; then
    report "$n media file(s) in $d - outside /home, so not deleted automatically; decide by hand"
  elif ! is_apply; then
    would "delete $n audio/video file(s) in $d (you will be asked per directory)"
  else
    forensics_gate "delete media in $d" || continue
    confirm "Delete the $n audio/video file(s) listed above in $d?" || continue
    for f in "${files[@]}"; do
      printf 'deleting %s (%s bytes, sha256 %s)\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)" >>"$CP_LOG"
    done
    fix "delete $n audio/video file(s) in $d" rm -f -- "${files[@]}"
  fi
done

# ---------- plaintext credential lists ----------
# A small text file in a home directory whose name says passwords/logins/credentials and whose content has
# "password: ..." style lines or user:password pairs. Scored as "removed plaintext password list" on practice images.
in_home() { [[ $1 == /home/* || $1 == /root/* ]]; }
file_text() { # FILE -> its text, also when Windows saved it as UTF-16; status 1 for a binary file
  case $(head -c 2 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n') in fffe|feff) iconv -f UTF-16 -t UTF-8 "$1" 2>/dev/null; return ;; esac
  if command -v file >/dev/null; then case $(file -b --mime-type "$1" 2>/dev/null) in text/*|application/json|application/csv|application/xml|application/x-ndjson) ;; *) return 1 ;; esac
  else LC_ALL=C grep -Iq . "$1" 2>/dev/null || return 1; fi
  cat -- "$1"
}
cred_kind() { # FILE -> program (a program keeps its login there) | policy | users | code (source, page or settings) | list (a document) | other
  local b=${1##*/} e=""; b=${b,,}
  case $1 in */.pgpass|*/.smbcred*|*/.git-credentials|*/.netrc|*/.aws/credentials|*/.cargo/credentials*|*/.gem/credentials|*/.passwd-s3fs|*/.vnc/passwd|*.keyring|*htpasswd*|*htdigest*) echo program; return ;; esac
  [[ $b == *polic[yi]* ]] && { echo policy; return; }
  while :; do case $b in *?.old|*?.bak|*?.orig|*?.save) b=${b%.*} ;; *?'~') b=${b%'~'} ;; *) break ;; esac; done
  b=${b#.}; [[ $b == *.* ]] && e=${b##*.}
  [[ $b == users* && $b != *pass* && $b != *pwd* && $b != *login* && $b != *cred* ]] && { echo users; return; }
  case $e in
    ""|[0-9]*|dat|txt|text|md|markdown|csv|tsv|doc|docx|rtf|lst|list) echo list ;;
    htm|html|xhtml|css|scss|sass|less|js|jsx|mjs|cjs|ts|tsx|vue|svelte|php|phtml|rb|erb|java|kt|go|c|h|cc|cpp|hpp|cs|rs|pl|pm|lua|swift|ps1|psm1|bat|cmd|bash|sql|\
    json|xml|xsd|yml|yaml|toml|ini|conf|cfg|cnf|config|properties|svg|po|pot|desktop|service|tpl|tmpl|j2|ejs|twig|ipynb) echo code ;;
    *) echo other ;;
  esac
}
# service_uses FILE: a file under /etc, a cron table or a script of this machine names it, or a unit runs from the folder it
# is in: a service or a job may read it.
service_uses() {
  local d=${1%/*} in=()
  grep -rqsIF -- "$1" /etc /var/spool/cron /usr/local/bin /usr/local/sbin && return 0
  while [[ $d == /home/*/* || $d == /root/* ]]; do in+=(-e "$d"); d=${d%/*}; done
  (( ${#in[@]} )) && grep -rqsIF "${in[@]}" /etc/systemd/system /etc/supervisor /etc/uwsgi
}
section "Plaintext password lists in home directories"
ncred=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" || own_file "$f" && continue
  txt=$(file_text "$f") || continue
  kind=$(cred_kind "$f")
  # Lines of an account file (name:x:1000:..., name:$6$..., name:{SSHA}...) hold no readable password.
  txt=$(grep -vE '^[^:[:space:]]+:([x*!]?:[0-9]*:|\$[0-9a-z]+\$|\{[A-Za-z0-9.-]+\})' <<<"$txt")
  hits=$(grep -ciE '(pass(word|wd)?|pwd|pin|login)["'\'']?[[:space:]]*[:=]|^[[:space:]]*[A-Za-z0-9._@-]+[[:space:]]*[:|,][[:space:]]*[^[:space:]]{6,}[[:space:]]*$|[:=][[:space:]]*[^[:space:]/]+[[:space:]]*/[[:space:]]*[^[:space:]]{4,}' <<<"$txt")
  # The file name already says passwords/logins/credentials: two "label : value" lines are enough (a planted list
  # was written as "shop admin page    : user / password", which the line patterns above miss). Only for documents: a
  # style sheet, a page and program source are full of such lines.
  [[ $kind == list || $kind == program ]] && case ${f,,} in *pass*|*pwd*|*login*|*cred*|*secret*)
    kv=$(grep -cE '^[^#]{2,40}[[:space:]]*[:=][[:space:]]*[^[:space:]]{3,}' <<<"$txt")
    (( kv > hits )) && hits=$kv ;;
  esac
  (( hits >= 2 )) || continue
  ncred=$((ncred+1))
  if [[ $kind == program ]]; then
    m=$(stat -c %a "$f")
    if (( 8#$m & 8#077 )) && in_home "$f" && [[ $f != *htpasswd* && $f != *htdigest* && ${CRED_FILES_FIX,,} != no ]] && ! service_uses "$f"; then
      fix "chmod 600 $f (was $m: log-ins a program keeps there)" chmod 600 "$f"; fi
    report "$f holds the log-ins of a program ($hits lines, mode $m) - not deleted: the program needs them"; continue
  elif [[ $kind == code || $kind == policy ]]; then report "$f looks like it holds passwords ($hits lines), but it is $([[ $kind == code ]] && echo "program source or settings" || echo "a policy by its name") - read it, delete it by hand if it is a list"; continue
  elif [[ $kind == users ]]; then report "$f lists users with a second value ($hits lines) - delete it by hand if those are passwords"; continue; fi
  sed -n '1,4p' <<<"$txt" | sed -E 's/([:=|,][[:space:]]*)[^[:space:]]+/\1*****/' | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  if [[ ${CRED_FILES_FIX,,} == no ]]; then report "plaintext password list: $f ($hits credential lines)"
  elif kept_path "$f"; then report "plaintext password list: $f ($hits credential lines) - under MEDIA_KEEP_PATHS, so not deleted"
  elif ! in_home "$f"; then report "plaintext password list: $f ($hits credential lines) - a home outside /home, so not deleted; decide by hand"
  elif service_uses "$f"; then report "plaintext password list: $f ($hits credential lines) - a file under /etc, a cron table or a script names it or its folder, so a service or a job may read it; decide by hand"
  elif ! is_apply; then would "delete plaintext password list $f ($hits credential lines)"
  else
    forensics_gate "delete password list $f" || continue
    fix "delete plaintext password list $f ($hits credential lines; a copy is in the backup folder)" remove_kept "$f"
  fi
done < <(find /home /root "${OUT_HOMES[@]}" -xdev \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.config/mozilla' -o -path '*/.config/google-chrome' -o -path '*/.config/chromium' -o -path '*/.thunderbird' -o -path '*/snap' -o -name node_modules -o -name site-packages \) -prune -o \
          -type f -size -64k \( -iname '*pass*' -o -iname '*pwd*' -o -iname '*login*' -o -iname '*cred*' -o -iname '*secret*' -o -iname '*account*' -o -iname '*.keyring' -o -iname '.netrc' -o -iname 'users*.txt' -o -iname 'users*.csv' -o -iname 'users*.lst' \) \
          ! -iname '*.so*' ! -iname '*.py' ! -iname '*.sh' -print0 2>/dev/null)
(( ncred )) || ok "no plaintext password lists found in home directories"

# ---------- web roots ----------
# The usual folders, what links under /var/www point to, and what the enabled sites serve. Of the last two only real,
# own folders: no home or system folder, and none a package brought (an Alias to /usr/share/doc).
WEB_ROOTS=()
web_root_add() { # folder: a folder inside one already listed is searched with it
  local r; for r in "${WEB_ROOTS[@]}"; do [[ $1 == "$r" || $1 == "$r"/* ]] && return 0; done; WEB_ROOTS+=("$1")
}
for r in /var/www /srv/www /srv/http /usr/share/nginx/html; do [[ -d $r ]] && web_root_add "$(readlink -f "$r")"; done
while IFS= read -r r; do
  case $r in /home/*/*|/srv/*|/opt/*|/usr/local/*/*|/usr/share/*|/var/*/*|/data/*) ;; *) continue ;; esac
  case $r in /var/log/*|/var/cache/*|/var/spool/*|/var/backups/*|/var/mail/*|/var/tmp/*|/var/lib/dpkg*|/var/lib/apt*) continue ;; esac
  pkg_listed "$r" || web_root_add "$r"   # a site the README names is a web root like any other
done < <({ conf_web_roots; find /var/www -maxdepth 3 -type l -exec readlink -f {} + 2>/dev/null | while IFS= read -r r; do [[ -d $r ]] && echo "$r"; done; } | sort -u)
web_vcs_remove() { # only ever a .git/.svn/.hg/.bzr folder under a web root, and only with a good copy
  local r in=0
  case ${1##*/} in .git|.svn|.hg|.bzr) for r in "${WEB_ROOTS[@]}"; do [[ $1 == "$r"/* ]] && in=1; done ;; esac
  (( in )) || { echo "refusing to remove $1 (not a version-control folder under a web root)"; return 1; }
  mkdir -p "$CP_BACKUP$(dirname "$1")" && { [[ -e $CP_BACKUP$1 ]] || cp -a "$1" "$CP_BACKUP$1"; } &&
    diff -r --no-dereference "$1" "$CP_BACKUP$1" >/dev/null || { echo "no good copy of $1 in the backup folder - left in place"; return 1; }
  rm -rf -- "$1"
}
[[ -v WEB_BACKUP_KEEP ]] || WEB_BACKUP_KEEP=()   # an older config.conf has no such line
web_keep() { # file or folder the README keeps: WEB_BACKUP_KEEP, or a MEDIA_KEEP_PATHS entry other than the two stock ones
  local k
  for k in "${WEB_BACKUP_KEEP[@]}"; do k=${k%/}; [[ -n $k && ( $1 == "$k" || $1 == "$k"/* ) ]] && return 0; done
  for k in "${MEDIA_KEEP_PATHS[@]}"; do k=${k%/}; [[ -n $k && $k != /srv && $k != /var/www && ( $1 == "$k" || $1 == "$k"/* ) ]] && return 0; done
  return 1
}
# web_used FILE: a settings file under /etc names the path, code or settings of the same site name the file, or a program
# has it open: the site needs it. Pages and text do not count (a link or a note is no use).
web_used() {
  local r root=""
  grep -rqsIF --exclude-dir='cron*' -- "$1" /etc && return 0
  for r in "${WEB_ROOTS[@]}"; do [[ $1 == "$r"/* ]] && root=$r; done
  # /var/www holds one folder per site
  [[ $root == /var/www && $1 == /var/www/*/* ]] && { root=${1#/var/www/}; root=/var/www/${root%%/*}; }
  [[ -n $root ]] && grep -rqsIF --include='*.php' --include='*.inc' --include='*.py' --include='*.rb' --include='*.pl' --include='*.js' --include='*.cgi' \
    --include='*.json' --include='*.y*ml' --include='*.ini' --include='*.conf' --include='*.cnf' --include='.env' -- "${1##*/}" "$root" && return 0
  command -v fuser >/dev/null && fuser -s "$1" 2>/dev/null   # fuser knows no "--"
}
# A WebDAV folder holds users' own files, letter.old among them. With WebDAV on, the folders the settings name are only
# reported (which of them it serves is not worked out), except the two stock document roots.
DAV_ROOTS=()
if grep -RhqsiE '^[[:space:]]*(Dav[[:space:]]+[^o[:space:]]|Dav[[:space:]]+on|dav_methods[[:space:]])' /etc/apache2/apache2.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/mods-enabled /etc/nginx/nginx.conf /etc/nginx/sites-enabled /etc/nginx/conf.d; then
  while IFS= read -r r; do case $r in /var/www|/var/www/html|/usr/share/nginx/html) ;; *) DAV_ROOTS+=("$r") ;; esac; done < <(conf_web_roots)
fi
in_dav() { local r; for r in "${DAV_ROOTS[@]}"; do [[ $1 == "$r"/* ]] && return 0; done; return 1; }
# A folder that only an Alias hands out is often a download area (Alias /files /srv/files): its files are offered on purpose.
mapfile -t SITE_ROOTS < <(conf_web_roots sites; for r in /var/www /srv/www /srv/http /usr/share/nginx/html; do readlink -f "$r"; done
  find /var/www -maxdepth 3 -type l -exec readlink -f {} + 2>/dev/null)
in_alias() { local r; for r in "${SITE_ROOTS[@]}"; do [[ $1 == "$r"/* ]] && return 1; done; return 0; }
BACKUP_WORD='backup|bckup|bkp|dump|(^|[-_.])(bak|old|orig|copy)([-_.0-9]|$)'
# web_leftover FILE: true for what no running site reads: dumps, editor and hand-made copies, archives named like a backup.
web_leftover() {
  local b=${1##*/}; b=${b,,}
  case $b in
    *.sql|*.sql.*) # set-up and migration scripts of an application are no dumps
      [[ $b =~ $BACKUP_WORD || ! ${1,,} =~ /(migrations?|schemas?|install|installer|setup|upgrades?|updates?|vendor|node_modules|sql|db|database|seeds?|fixtures?|tests?)/ ]] ;;
    *.dump|*.bak|*.bak[0-9]*|*.backup|*.bkp|*.old|*.orig|*.save|*.swp|*.swo|*'~') return 0 ;;
    *.tar|*.tar.*|*.tgz|*.tbz*|*.txz|*.zip|*.7z|*.rar) # "backup" in the name, or nothing but the site's or database's name and a date
      [[ $b =~ $BACKUP_WORD || $b =~ ^(site|www|web|html|public_html|webroot|htdocs|db|database|mysql)([-_.]?[0-9]+)*\.(t|z|7|r) ]] ;;
    *) return 1 ;;
  esac
}
section "Web shells (WEBSHELL_FIX)"
webshell_scan "${WEB_ROOTS[@]:-/var/www}"

section "Database dumps and backups in the web roots"
# Anyone can download them through the web server (a planted site-backup.sql.bak was scored). WEB_BACKUP_FIX. What a
# running site may use (.env, a database, a key, an offered download) is only reported.
nwb=0; narch=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" || own_file "$f" && continue
  pkg_listed "$f" && continue; web_keep "$f" || { is_pkg_file "$f" && continue; }   # a kept one is said below
  case $f in *.gz|*.xz|*.bz2|*.zst|*.br) web_leftover "$f" || { [[ -e ${f%.*} ]] && continue; } ;; esac   # style.css.gz beside style.css: served compressed
  nwb=$((nwb+1))
  if ! web_leftover "$f"; then
    # a download area can hold hundreds of archives: the first 25 are named, the rest are in the log
    case ${f,,} in *.gz|*.bz2|*.xz|*.zst|*.tar|*.tgz|*.tbz*|*.txz|*.zip|*.7z|*.rar) narch=$((narch+1)); (( narch > 25 )) && { printf 'archive in a web root: %s\n' "$f" >>"$CP_LOG"; continue; } ;; esac
    report "in a web root: $f (mode $(stat -c %a "$f")) - a running site may use it, so it is not deleted: make sure no visitor can fetch it (outside the document root, or denied in the server's settings), delete it if it is a leftover"; continue; fi
  if in_dav "$f"; then report "backup/dump in a web root: $f - WebDAV is on, so it may be a user's own file and is not deleted; decide by hand"; continue; fi
  if in_alias "$f"; then report "backup/dump in a web root: $f - only an Alias hands out this folder, so it may be a download offered on purpose; decide by hand"; continue; fi
  if [[ ${WEB_BACKUP_FIX,,} == no ]]; then report "backup/dump in a web root: $f"; continue; fi
  if web_keep "$f"; then report "backup/dump in a web root: $f - under WEB_BACKUP_KEEP or MEDIA_KEEP_PATHS, so not deleted"; continue; fi
  if web_used "$f"; then report "backup/dump in a web root: $f - the site's code or a file under /etc names it, so not deleted; decide by hand"; continue; fi
  if ! is_apply; then would "delete $f (backup or database dump in a web root)"
  elif forensics_gate "delete $f"; then fix "delete $f (backup or database dump in a web root; copy in the backup folder)" remove_kept "$f"; fi
done < <((( ${#WEB_ROOTS[@]} )) && find "${WEB_ROOTS[@]}" -xdev \( -name .git -o -name .svn -o -name .hg -o -name .bzr -o -name node_modules \) -prune -o -type f \( -iname '*.sql' -o -iname '*.sql.*' -o -iname '*.dump' \
          -o -iname '*.bak' -o -iname '*.bak[0-9]*' -o -iname '*.backup' -o -iname '*.bkp' -o -iname '*.save' -o -iname '*.swo' -o -iname '*.old' -o -iname '*.orig' -o -iname '*.swp' -o -iname '*~' \
          -o -iname '*.tar' -o -iname '*.tgz' -o -iname '*.tbz*' -o -iname '*.txz' -o -iname '*.gz' -o -iname '*.bz2' -o -iname '*.xz' -o -iname '*.zst' \
          -o -iname '*.zip' -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.db' -o -iname '*.sqlite*' -o -iname '.env' -o \( -iname '.env.*' ! -iname '.env.example' ! -iname '.env.sample' ! -iname '.env.dist' \) \
          -o -iname '*.php.[0-9]*' -o -iname '*.php.txt' \
          -o -iname '*.kdbx' -o -iname '*.pem' -o -iname '*.key' -o -iname '*.p12' -o -iname '*.pfx' -o -name 'id_rsa*' -o -name 'id_ed25519*' -o -name 'id_ecdsa*' -o -name .bash_history \) -print0 2>/dev/null)
(( narch > 25 )) && report "$((narch-25)) more archives in the web roots, listed in $CP_LOG"
# Version-control folders under a web root give away the site's source and history (.git/config, packed objects).
while IFS= read -r -d '' d; do
  is_protected_path "$d" && continue
  nwb=$((nwb+1))
  if [[ ${WEB_BACKUP_FIX,,} == no ]]; then report "version-control folder in a web root: $d"; continue; fi
  if in_dav "$d"; then report "version-control folder in a web root: $d - WebDAV is on, so it may be a user's own and is not deleted"; continue; fi
  if in_alias "$d"; then report "version-control folder in a web root: $d - only an Alias hands out this folder, so it is not deleted; decide by hand"; continue; fi
  if web_keep "$d"; then report "version-control folder in a web root: $d - under WEB_BACKUP_KEEP or MEDIA_KEEP_PATHS, so not deleted"; continue; fi
  if ! is_apply; then would "delete $d (version-control folder in a web root)"
  elif forensics_gate "delete $d"; then fix "delete $d (version-control folder in a web root; copy in the backup folder)" web_vcs_remove "$d"; fi
done < <((( ${#WEB_ROOTS[@]} )) && find "${WEB_ROOTS[@]}" -xdev -type d \( -name .git -o -name .svn -o -name .hg -o -name .bzr \) -prune -print0 2>/dev/null)
# A page that calls phpinfo() shows the whole PHP and server set-up to anyone (scored on a practice image). Only small
# files whose code is little more than the call are removed; a real application that also calls it is reported.
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  grep -Eqi 'phpinfo[[:space:]]*\(' "$f" 2>/dev/null || continue
  is_pkg_file "$f" && continue
  nwb=$((nwb+1))
  if ! php_only_phpinfo "$f"; then report "web page calls phpinfo() among other code: $f - remove the call by hand"; continue; fi
  if [[ ${WEB_BACKUP_FIX,,} == no ]]; then report "phpinfo page in a web root: $f"; continue; fi
  if ! is_apply; then would "delete $f (phpinfo page: shows the PHP and server set-up to anyone)"
  elif forensics_gate "delete $f"; then fix "delete $f (phpinfo page in a web root; copy in the backup folder)" remove_kept "$f"; fi
done < <((( ${#WEB_ROOTS[@]} )) && find "${WEB_ROOTS[@]}" -xdev -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php[0-9]' \) -size -64k -print0 2>/dev/null)
(( nwb )) || ok "no backups, dumps or version-control folders in the web roots"

section "Files of personal information (names with card, SSN, phone or address columns)"
# Spreadsheets/CSV exports of customers or staff in home directories, hidden folders included (one sat in
# ~/.config/libreoffice/backups, one in ~/.cache); only the profile stores of browsers and mail programs are left out (PII_PRUNE). Deleted with PII_FILES_FIX only when a header row names personal columns.
npii=0
PII_ALONE='(^|[^a-z])(ssn|social[ _-]?security|credit[ _-]?card|cvv2?|passport)([^a-z]|$)'
PII_NAME='(^|[^a-z])((first|last|full|customer|client|patient|employee|contact)[ _-]?)?name([^a-z]|$)'
while IFS= read -r -d '' f; do
  is_protected_path "$f" || own_file "$f" && continue
  hdr=$({ file_text "$f" || cat -- "$f"; } 2>/dev/null | head -c 4096 | head -3 | tr 'A-Z' 'a-z')
  c=0
  for w in ssn 'social security' 'card' 'credit' 'cvv' 'expir' 'dob' 'birth' 'phone' 'address' 'email' 'salary' 'account' 'routing' 'passport' 'licen'; do
    [[ ${hdr//credit[ _-]card/card} == *"$w"* ]] && c=$((c+1))   # "credit card" is one column
  done
  # One such column says enough on its own, in the first line: further down it is a value ("passport" on a packing list,
  # "credit card" as a way to pay) and only reported, as is a name beside one of the weaker columns.
  sure=1; (( c < 2 )) && [[ $hdr =~ $PII_ALONE ]] && { c=2; [[ ${hdr%%$'\n'*} =~ $PII_ALONE ]] || sure=0; }
  if (( c == 1 )) && [[ $hdr =~ $PII_NAME && ! $hdr =~ (ip|mac)[^a-z]?address ]]; then c=2; sure=0; fi
  (( c >= 2 )) || continue
  npii=$((npii+1))
  if (( ! sure )); then report "$f may hold personal information (one personal column or value beside others) - decide by hand"; continue; fi
  if kept_path "$f" || ! in_home "$f"; then report "personal information file: $f ($c personal columns) - $(kept_path "$f" && echo "under MEDIA_KEEP_PATHS" || echo "a home outside /home"), so not deleted"; continue; fi
  if [[ ${PII_FILES_FIX,,} == no ]]; then report "personal information file: $f ($c personal columns)"; continue; fi
  if ! is_apply; then would "delete $f (personal information: $c personal columns in its header)"
  elif forensics_gate "delete $f"; then fix "delete $f (personal information: $c personal columns; copy in the backup folder)" remove_kept "$f"; fi
done < <(find /home /root "${OUT_HOMES[@]}" -xdev "${PII_PRUNE[@]}" -type f \( -iname '*.csv' -o -iname '*.tsv' \) -size -20480k -print0 2>/dev/null)
(( npii )) || ok "no CSV files of personal information in home directories"

# ---------- images ----------
section "Images in home directories (report only: wallpapers and work files are normal)"
name_expr "${IMG_EXT[@]}"
while read -r n d; do report "$n image(s) in $d"; done < <(
  find /home /root -xdev "${PRUNE[@]}" -type f \( "${NAME_EXPR[@]}" \) -printf '%h\n' 2>/dev/null | sort | uniq -c | sort -rn | head -40)

# ---------- media hiding behind another name ----------
section "Files whose content is audio/video but whose name is not (report only)"
name_expr "${AV_EXT[@]}"
while IFS= read -r -d '' f; do
  case $(file -b --mime-type "$f" 2>/dev/null) in audio/*|video/*) report "media content under another name: $f" ;; esac
done < <(find /home /root -xdev "${PRUNE[@]}" -type f -size +100k ! \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null)

section "Hidden files and directories directly inside home directories (report only)"
for h in /home/*; do
  [[ -d $h ]] || continue
  extra=$(find "$h" -maxdepth 1 -name '.*' ! -name . ! -name .. \
            ! -name '.bash*' ! -name .profile ! -name .cache ! -name .config ! -name .local ! -name .mozilla \
            ! -name .thunderbird ! -name .gnupg ! -name .ssh ! -name .sudo_as_admin_successful ! -name '.xsession*' \
            ! -name .pki ! -name .dbus ! -name .gvfs ! -name '.ICEauthority' ! -name '.Xauthority' ! -name .dmrc \
            ! -name .linuxmint ! -name .cinnamon ! -name .mate ! -name .themes ! -name .icons ! -name '.gtkrc*' \
            ! -name .lesshst ! -name .wget-hsts ! -name .selected_editor ! -name .xinputrc ! -name '.face*' \
            -printf '%f ' 2>/dev/null)
  [[ -n $extra ]] && report "$h has unusual hidden entries: $extra"
done
cp_done
