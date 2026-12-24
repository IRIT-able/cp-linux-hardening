#!/usr/bin/env bash
# 70-media.sh - prohibited media files. Catalog: "Prohibited media files".
# Audio/video under /home is offered for deletion one directory at a time. Everything else is reported only.
# Deleted media is NOT copied to the backup folder (a copy would still be a prohibited file): the VM snapshot is the backup.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "MEDIA" "$@"

AV_EXT=(mp3 mp4 ogg oga ogv opus wav flac aac m4a m4v wma wmv avi mkv mov webm flv mpg mpeg 3gp mid midi)
IMG_EXT=(jpg jpeg png gif bmp tif tiff webp)
PRUNE=( \( -path '*/.cache' -o -path '*/snap' -o -path '*/.mozilla' -o -path '*/.thunderbird' -o -path '*/.local/share/icons' -o -path '*/.config' \) -prune -o )

name_expr() { NAME_EXPR=(); local e first=1; for e in "$@"; do (( first )) || NAME_EXPR+=(-o); NAME_EXPR+=(-iname "*.$e"); first=0; done; }
kept_path() { local k; for k in "${MEDIA_KEEP_PATHS[@]}"; do [[ $1 == "$k" || $1 == "$k"/* ]] && return 0; done; return 1; }

# ---------- audio and video ----------
section "Audio and video files"
name_expr "${AV_EXT[@]}"
mapfile -d '' -t AV < <(find /home /root /srv /var/www /opt /tmp /var/tmp /media /mnt /usr/local /usr/share -xdev "${PRUNE[@]}" -type f \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null)
declare -A BYDIR=()
for f in "${AV[@]}"; do
  is_protected_path "$f" && continue
  case $f in /usr/*|/opt/*) is_pkg_file "$f" && continue ;; esac   # system sounds and app media from packages
  d=$(dirname "$f"); BYDIR[$d]+="$f"$'\n'
done
# Outside /home, media is deleted only in places where nothing legitimate keeps it and no package owns it: hidden
# directories, /root, /tmp, /var/tmp, /usr/local, /usr/share (a planted file under /usr/local/share/fonts/.thumbs
# scored on a practice image). /opt, /srv and MEDIA_KEEP_PATHS stay report-only.
hiding_place() { case $1 in */.*|/root|/root/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/usr/local/*|/usr/share/*) return 0 ;; esac; return 1; }
(( ${#BYDIR[@]} )) || ok "no audio or video files found in home, service or temp directories"
for d in "${!BYDIR[@]}"; do
  mapfile -t files < <(printf '%s' "${BYDIR[$d]}")
  n=${#files[@]}
  printf '%s\n' "${files[@]}" | sed 's/^/      /' | tee -a "$CP_LOG"
  if kept_path "$d"; then
    report "$n media file(s) in $d - under MEDIA_KEEP_PATHS, never deleted here (deleting service content was a penalty in two keys)"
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
section "Plaintext password lists in home directories"
ncred=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  kept_path "$(dirname "$f")" && continue
  file -b --mime-type "$f" 2>/dev/null | grep -q '^text/' || continue
  hits=$(grep -ciE '(pass(word|wd)?|pwd|pin|login)[[:space:]]*[:=]|^[[:space:]]*[A-Za-z0-9._@-]+[[:space:]]*[:|,][[:space:]]*[^[:space:]]{6,}[[:space:]]*$|[:=][[:space:]]*[^[:space:]/]+[[:space:]]*/[[:space:]]*[^[:space:]]{4,}' "$f" 2>/dev/null)
  # The file name already says passwords/logins/credentials: two "label : value" lines are enough (a planted list
  # was written as "shop admin page    : user / password", which the line patterns above miss).
  case ${f,,} in *pass*|*login*|*cred*|*secret*)
    kv=$(grep -cE '^[^#]{2,40}[[:space:]]*[:=][[:space:]]*[^[:space:]]{3,}' "$f" 2>/dev/null)
    (( kv > hits )) && hits=$kv ;;
  esac
  (( hits >= 2 )) || continue
  ncred=$((ncred+1))
  sed -n '1,4p' "$f" | sed -E 's/([:=|,][[:space:]]*)[^[:space:]]+/\1*****/' | sed "s|^|      $f: |" | tee -a "$CP_LOG"
  if [[ ${CRED_FILES_FIX,,} == no ]]; then report "plaintext password list: $f ($hits credential lines)"
  elif ! is_apply; then would "delete plaintext password list $f ($hits credential lines)"
  else
    forensics_gate "delete password list $f" || continue
    backup_file "$f"
    fix "delete plaintext password list $f ($hits credential lines; a copy is in the backup folder)" rm -f -- "$f"
  fi
done < <(find /home /root -xdev \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.config/google-chrome' -o -path '*/.config/chromium' -o -path '*/.thunderbird' -o -path '*/snap' \) -prune -o \
          -type f -size -64k \( -iname '*pass*' -o -iname '*login*' -o -iname '*cred*' -o -iname '*secret*' -o -iname '*account*' \) ! -iname '*.so*' ! -iname '*.py' ! -iname '*.sh' -print0 2>/dev/null)
(( ncred )) || ok "no plaintext password lists found in home directories"

# ---------- images ----------
web_vcs_remove() { # only ever a .git/.svn/.hg/.bzr folder under a web root
  case $1 in /var/www/*/.git|/var/www/*/.svn|/var/www/*/.hg|/var/www/*/.bzr|/srv/*/.git|/srv/*/.svn|/srv/*/.hg|/srv/*/.bzr|/usr/share/nginx/html/*/.git|/usr/share/nginx/html/.git|/var/www/.git) ;;
    *) echo "refusing to remove $1 (not a version-control folder under a web root)"; return 1 ;; esac
  mkdir -p "$CP_BACKUP$(dirname "$1")" && cp -a "$1" "$CP_BACKUP$1" && rm -rf -- "$1"
}
section "Web shells (WEBSHELL_FIX)"
webshell_scan /var/www /srv/www /srv/http /usr/share/nginx/html

section "Database dumps and backups in the web roots"
# Anyone can download them through the web server (a planted site-backup.sql.bak was scored). WEB_BACKUP_FIX.
nwb=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  nwb=$((nwb+1))
  if [[ ${WEB_BACKUP_FIX,,} == no ]]; then report "backup/dump in a web root: $f"; continue; fi
  if ! is_apply; then would "delete $f (backup or database dump in a web root)"
  elif forensics_gate "delete $f"; then backup_file "$f"; fix "delete $f (backup or database dump in a web root; copy in the backup folder)" rm -f -- "$f"; fi
done < <(find /var/www /srv/www /srv/http /usr/share/nginx/html -xdev -type f \( -iname '*.sql' -o -iname '*.sql.*' -o -iname '*.dump' \
          -o -iname '*.bak' -o -iname '*.old' -o -iname '*.orig' -o -iname '*.swp' -o -iname '*~' -o -iname '*.tar' -o -iname '*.tar.gz' \
          -o -iname '*.tgz' -o -iname '*.zip' -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.db' -o -iname '*.sqlite*' -o -iname '.env' \
          -o -iname '*.kdbx' -o -iname '*.pem' -o -iname '*.key' \) -print0 2>/dev/null)
# Version-control folders under a web root give away the site's source and history (.git/config, packed objects).
while IFS= read -r -d '' d; do
  is_protected_path "$d" && continue
  nwb=$((nwb+1))
  if [[ ${WEB_BACKUP_FIX,,} == no ]]; then report "version-control folder in a web root: $d"; continue; fi
  if ! is_apply; then would "delete $d (version-control folder in a web root)"
  elif forensics_gate "delete $d"; then fix "delete $d (version-control folder in a web root; copy in the backup folder)" web_vcs_remove "$d"; fi
done < <(find /var/www /srv/www /srv/http /usr/share/nginx/html -xdev -type d \( -name .git -o -name .svn -o -name .hg -o -name .bzr \) -prune -print0 2>/dev/null)
# A page that calls phpinfo() shows the whole PHP and server set-up to anyone (scored on a practice image). Only small
# files whose code is little more than the call are removed; a real application that also calls it is reported.
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  grep -Eqi 'phpinfo[[:space:]]*\(' "$f" 2>/dev/null || continue
  nwb=$((nwb+1))
  if ! php_only_phpinfo "$f"; then report "web page calls phpinfo() among other code: $f - remove the call by hand"; continue; fi
  if [[ ${WEB_BACKUP_FIX,,} == no ]]; then report "phpinfo page in a web root: $f"; continue; fi
  if ! is_apply; then would "delete $f (phpinfo page: shows the PHP and server set-up to anyone)"
  elif forensics_gate "delete $f"; then backup_file "$f"; fix "delete $f (phpinfo page in a web root; copy in the backup folder)" rm -f -- "$f"; fi
done < <(find /var/www /srv/www /srv/http /usr/share/nginx/html -xdev -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php[0-9]' \) -size -64k -print0 2>/dev/null)
(( nwb )) || ok "no backups, dumps or version-control folders in the web roots"

section "Files of personal information (names with card, SSN, phone or address columns)"
# Spreadsheets/CSV exports of customers or staff in home directories, hidden folders included (one sat in
# ~/.config/libreoffice/backups). Deleted with PII_FILES_FIX only when a header row names personal columns.
npii=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  kept_path "$(dirname "$f")" && continue
  hdr=$(head -c 4096 "$f" 2>/dev/null | head -3 | tr 'A-Z' 'a-z')
  c=0
  for w in ssn 'social security' 'card' 'credit' 'cvv' 'expir' 'dob' 'birth' 'phone' 'address' 'email' 'salary' 'account' 'routing' 'passport' 'licen'; do
    [[ $hdr == *"$w"* ]] && c=$((c+1))
  done
  (( c >= 2 )) || continue
  npii=$((npii+1))
  if [[ ${PII_FILES_FIX,,} == no ]]; then report "personal information file: $f ($c personal columns)"; continue; fi
  if ! is_apply; then would "delete $f (personal information: $c personal columns in its header)"
  elif forensics_gate "delete $f"; then backup_file "$f"; fix "delete $f (personal information: $c personal columns; copy in the backup folder)" rm -f -- "$f"; fi
done < <(find /home /root -xdev -type f \( -iname '*.csv' -o -iname '*.tsv' \) -size -20480k ! -path '*/.mozilla/*' ! -path '*/.cache/*' ! -path '*/.local/share/Trash/*' -print0 2>/dev/null)
(( npii )) || ok "no CSV files of personal information in home directories"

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
