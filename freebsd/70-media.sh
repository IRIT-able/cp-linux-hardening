#!/usr/bin/env bash
# 70-media.sh - prohibited media files on FreeBSD. Catalog: "Prohibited media files".
# Audio/video under /home is offered for deletion one directory at a time (MEDIA_DELETE). Everything else is reported.
# Deleted media is NOT copied to the backup folder (a copy would still be a prohibited file): the VM snapshot is the backup.
# /home may be a symlink to /usr/home, so find runs with -H (follow the starting points).
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "MEDIA" "$@"

AV_EXT=(mp3 mp4 ogg oga ogv opus wav flac aac m4a m4v wma wmv avi mkv mov webm flv mpg mpeg 3gp mid midi)
IMG_EXT=(jpg jpeg png gif bmp tif tiff webp)
PRUNE=( \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.thunderbird' -o -path '*/.local/share/icons' -o -path '*/.config' \) -prune -o )

name_expr() { NAME_EXPR=(); local e first=1; for e in "$@"; do (( first )) || NAME_EXPR+=(-o); NAME_EXPR+=(-iname "*.$e"); first=0; done; }
kept_path() { local k; for k in "${MEDIA_KEEP_PATHS[@]}"; do [[ $1 == "$k" || $1 == "$k"/* ]] && return 0; done; return 1; }
sha_of() { sha256 -q "$1" 2>/dev/null || sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
under_home() { [[ $1 == /home/* || $1 == /usr/home/* ]]; }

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
done < <(find -H /home /usr/home /root -xdev \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.config/google-chrome' -o -path '*/.config/chromium' -o -path '*/.thunderbird' -o -path '*/snap' \) -prune -o \
          -type f -size -64k \( -iname '*pass*' -o -iname '*login*' -o -iname '*cred*' -o -iname '*secret*' -o -iname '*account*' \) ! -iname '*.so*' ! -iname '*.py' ! -iname '*.sh' -print0 2>/dev/null)
(( ncred )) || ok "no plaintext password lists found in home directories"

# ---------- audio and video ----------
section "Audio and video files"
name_expr "${AV_EXT[@]}"
mapfile -d '' -t AV < <(find -H /home /root /srv /usr/local/www /opt /tmp /var/tmp /var/ftp /media /mnt -xdev "${PRUNE[@]}" -type f \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null)
declare -A BYDIR=()
for f in "${AV[@]}"; do
  is_protected_path "$f" && continue
  BYDIR[${f%/*}]+="$f"$'\n'
done
(( ${#BYDIR[@]} )) || ok "no audio or video files found in home, service or temp directories"
for d in "${!BYDIR[@]}"; do
  mapfile -t files < <(printf '%s' "${BYDIR[$d]}")
  n=${#files[@]}
  printf '%s\n' "${files[@]}" | sed 's/^/      /' | tee -a "$CP_LOG"
  if kept_path "$d"; then
    report "$n media file(s) in $d - under MEDIA_KEEP_PATHS, never deleted here (deleting service content was a penalty in two keys)"
  elif [[ $d == */.local/share/Trash/* ]]; then
    report "$n media file(s) in the Trash at $d - a forensics question may need them; empty the Trash by hand afterwards"
  elif ! under_home "$d"; then
    report "$n media file(s) in $d - outside /home, so not deleted automatically; decide by hand"
  elif [[ ${MEDIA_DELETE,,} == no ]]; then
    report "$n media file(s) in $d (MEDIA_DELETE=no) - delete by hand unless the README allows them"
  elif ! is_apply; then
    would "delete $n audio/video file(s) in $d (you will be asked per directory)"
  else
    forensics_gate "delete media in $d" || continue
    confirm "Delete the $n audio/video file(s) listed above in $d?" || continue
    for f in "${files[@]}"; do
      has_immutable_flag "$f" && clear_flags "$f" 2>>"$CP_LOG"
      printf 'deleting %s (%s bytes, sha256 %s)\n' "$f" "$(stat -f %z "$f")" "$(sha_of "$f")" >>"$CP_LOG"
    done
    fix "delete $n audio/video file(s) in $d" rm -f -- "${files[@]}"
  fi
done

section "Web shells (WEBSHELL_FIX)"
webshell_scan /usr/local/www /var/www /srv/www

section "Database dumps and backups in the web roots"
# Anyone can download them through the web server (a planted SQL dump was scored). WEB_BACKUP_FIX.
nwb=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  nwb=$((nwb+1))
  if [[ ${WEB_BACKUP_FIX:-yes} == [Nn][Oo] ]]; then report "backup/dump in a web root: $f"; continue; fi
  if ! is_apply; then would "delete $f (backup or database dump in a web root)"
  elif forensics_gate "delete $f"; then backup_file "$f"; fix "delete $f (backup or database dump in a web root; copy in the backup folder)" rm -f -- "$f"; fi
done < <(find -H /usr/local/www /var/www /srv/www -xdev -type f \( -iname '*.sql' -o -iname '*.sql.*' -o -iname '*.dump' \
          -o -iname '*.bak' -o -iname '*.old' -o -iname '*.orig' -o -iname '*.swp' -o -iname '*~' -o -iname '*.tar' -o -iname '*.tar.gz' \
          -o -iname '*.tgz' -o -iname '*.zip' -o -iname '*.7z' -o -iname '*.db' -o -iname '*.sqlite*' -o -iname '.env' \
          -o -iname '*.kdbx' -o -iname '*.pem' -o -iname '*.key' \) -print0 2>/dev/null)
(( nwb )) || ok "no backups or dumps in the web roots"

section "Files of personal information (names with card, SSN, phone or address columns)"
# CSV exports of customers or staff in home directories. Deleted (PII_FILES_FIX) only when a header row names two
# or more personal columns; README-protected paths are kept.
npii=0
while IFS= read -r -d '' f; do
  is_protected_path "$f" && continue
  hdr=$(head -c 4096 "$f" 2>/dev/null | head -3 | tr 'A-Z' 'a-z')
  c=0
  for w in ssn 'social security' 'card' 'credit' 'cvv' 'expir' 'dob' 'birth' 'phone' 'address' 'email' 'salary' 'account' 'routing' 'passport' 'licen'; do
    [[ $hdr == *"$w"* ]] && c=$((c+1))
  done
  (( c >= 2 )) || continue
  npii=$((npii+1))
  if [[ ${PII_FILES_FIX:-yes} == [Nn][Oo] ]]; then report "personal information file: $f ($c personal columns)"; continue; fi
  if ! is_apply; then would "delete $f (personal information: $c personal columns in its header)"
  elif forensics_gate "delete $f"; then backup_file "$f"; fix "delete $f (personal information: $c personal columns; copy in the backup folder)" rm -f -- "$f"; fi
done < <(find -H /home /usr/home /root -xdev -type f \( -iname '*.csv' -o -iname '*.tsv' \) -size -20480k ! -path '*/.mozilla/*' ! -path '*/.cache/*' -print0 2>/dev/null)
(( npii )) || ok "no CSV files of personal information in home directories"

# ---------- images ----------
section "Images in home directories (report only: wallpapers and work files are normal)"
name_expr "${IMG_EXT[@]}"
while read -r n d; do report "$n image(s) in $d"; done < <(
  find -H /home /root -xdev "${PRUNE[@]}" -type f \( "${NAME_EXPR[@]}" \) -print 2>/dev/null | sed 's|/[^/]*$||' | sort | uniq -c | sort -rn | head -40)

# ---------- media hiding behind another name ----------
section "Files whose content is audio/video but whose name is not (report only)"
name_expr "${AV_EXT[@]}"
while IFS= read -r -d '' f; do
  case $(file -b --mime-type "$f" 2>/dev/null) in audio/*|video/*) report "media content under another name: $f" ;; esac
done < <(find -H /home /root -xdev "${PRUNE[@]}" -type f -size +100k ! \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null)

section "Hidden files and directories directly inside home directories (report only)"
# Stock FreeBSD skeleton (/usr/share/skel) and what Xfce/LightDM create.
for h in /home/*; do
  [[ -d $h ]] || continue
  extra=""
  while IFS= read -r -d '' f; do
    case ${f##*/} in
      .cshrc|.login|.login_conf|.logout|.mail_aliases|.mailrc|.profile|.shrc|.sh_history|.history|.bash*|.cache|.config|.local|\
      .mozilla|.thunderbird|.gnupg|.ssh|.dbus|.ICEauthority|.Xauthority|.xsession-errors*|.xinitrc|.xsession|.dmrc|.face*|\
      .lesshst|.viminfo|.vimrc|.k5login|.pki|.gtkrc*|.themes|.icons|.fontconfig|.wget-hsts|.recently-used*) ;;
      *) extra+="${f##*/} " ;;
    esac
  done < <(find "$h/" -maxdepth 1 -mindepth 1 -name '.*' -print0 2>/dev/null)
  [[ -n $extra ]] && report "$h has unusual hidden entries: $extra"
done
cp_done
