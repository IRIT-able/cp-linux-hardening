#!/usr/bin/env bash
# lib/audit-steps.sh - helpers both deep audits (recon.sh on Linux, freebsd/full-audit.sh) share for the twelve steps
# of the hand check (docs/hunt-checklist.md). Read only. Works with GNU and BSD sed, awk, stat and find.
# The caller defines TMPD, flag, line, looked, not_run, info and is_protected_path.

STEP_NAMES=("" "README: what must stay and what is asked for" "forensics questions first" "the organisation's name"
  "against a clean system" "files no package owns, or that differ from their package" "the settings each program really uses"
  "those settings against the README and the manual" "everything that starts by itself, and what it calls"
  "open ports against the firewall files and the README" "who may change what root runs" "each user"
  "leftovers after the scripts")

# The README the image gives: the config's README_FILE first, then the one on the player's own desktop (SELF_USER, or
# CURRENT_USER, or the account that ran sudo), then any desktop's README.html. Another account's desktop comes last, so a
# README left on someone else's desktop is not read in place of the player's.
readme_file() {
  local f me h
  for f in "${README_FILE[@]}"; do [[ -n $f && -f $f ]] && { printf '%s\n' "$f"; return 0; }; done
  me=${SELF_USER:-${CURRENT_USER:-${SUDO_USER:-}}}
  if [[ -n $me ]]; then
    h=$(getent passwd "$me" 2>/dev/null | cut -d: -f6); [[ -n $h ]] || h=/home/$me
    for f in "$h"/Desktop/README.html "$h"/Desktop/README*.htm*; do [[ -f $f ]] && { printf '%s\n' "$f"; return 0; }; done
  fi
  for f in /home/*/Desktop/README.html /home/*/Desktop/README*.htm* /root/Desktop/README.html /usr/home/*/Desktop/README.html; do
    [[ -f $f ]] && { printf '%s\n' "$f"; return 0; }
  done
  return 1
}
# readme_sentences FILE: the README as text, one sentence a line (tags, styles and entities gone).
readme_sentences() {
  tr '\n\r' '  ' <"$1" | awk '{
      s = $0
      gsub(/<(style|script)[^>]*>[^<]*<\/(style|script)>/, "", s)
      gsub(/<(br|\/p|\/li|\/h[1-6]|\/tr|\/div|\/title)[^>]*>/, "\n", s)
      gsub(/<[^>]+>/, "", s)
      gsub(/&amp;/, "\\&", s); gsub(/&lt;/, "<", s); gsub(/&gt;/, ">", s); gsub(/&quot;/, "\"", s); gsub(/&#39;/, "\047", s); gsub(/&nbsp;/, " ", s)
      n = split(s, part, "\n")
      for (i = 1; i <= n; i++) {
        t = part[i]
        while (match(t, /[.!?] +[A-Z]/)) { print substr(t, 1, RSTART); t = substr(t, RSTART + RLENGTH - 1) }
        print t
      } }' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' | awk 'length > 3'
}
# readme_title FILE: the title without its README tail ("Hollin Lane Records PC").
readme_title() { grep -oiE '<title>[^<]*' "$1" | head -n 1 | sed -E 's/^<[tT][iI][tT][lL][eE]>//; s/[[:space:]]*[-:–—]?[[:space:]]*[Rr][Ee][Aa][Dd][Mm][Ee].*$//'; }
# org_terms TITLE: the first one or two words of the title that are not common words, and a short form of a long first one.
org_terms() {
  local w lw n=0 out=() first=""
  for w in $1; do
    w=${w//[^A-Za-z0-9-]/}; [[ ${#w} -ge 4 ]] || continue
    lw=$(printf '%s' "$w" | tr 'A-Z' 'a-z')
    case $lw in the|and|for|small|little|north|south|east|west|old|new|city|town|county|linux|debian|ubuntu|mint|freebsd|server|desktop|machine|workstation|office|readme) continue ;; esac
    [[ -z $first ]] && first=$w; out+=("$w"); n=$((n + 1)); (( n == 2 )) && break
  done
  (( ${#out[@]} )) || return 1
  printf '%s\n' "${out[@]}"; [[ ${#first} -ge 8 ]] && printf '=%s\n' "${first:0:6}"   # "=": a short form, matched as a whole word only
  return 0
}
# readme_lists: list A (must stay) and list B (asked for) of $TMPD/readme-sent, as lines.
readme_lists() {
  local l
  while IFS= read -r l; do
    if grep -qiE 'must (keep|stay|remain|still)|keep (it|its|the|running|working)|leave .* in place|must not be (deleted|removed|disabled|stopped|uninstalled)|(do not|don.t|never) (remove|delete|uninstall|disable|stop)|part of daily operations|must remain' <<<"$l"; then line "A: $l"
    elif grep -qiE '[0-9]|must|only|at (most|least)|never|nobody|no more than' <<<"$l"; then line "B: $l"; fi
  done <"$TMPD/readme-sent"
}
# questions_list: every forensics question file on a desktop with its question (any case, space, _ or - between the
# words: "Forensics Question 1.txt", "forensics_question_2.txt"); false when there is none.
questions_list() {
  local f n=0
  while IFS= read -r f; do
    [[ -f $f ]] || continue; n=$((n + 1))
    line "$f: $(grep -vE '^[[:space:]]*(#|$)|^ANSWER:' "$f" | head -n 2 | tr '\n' ' ' | cut -c1-220)"
  done < <(find /home/*/Desktop /usr/home/*/Desktop /root/Desktop -maxdepth 1 -type f -iname 'forensics*question*.txt' 2>/dev/null | sort -V)
  return $(( n == 0 ))
}
# org_grep GREP-OPTIONS -- ROOTS: the files below ROOTS whose text matches. FreeBSD's grep needs half an hour for the 6 GB of
# packages in /usr/local, and a packaged file that matches its package is no finding: there it reads only the files that
# are from no package or differ from theirs ($TMPD/org-read), four at a time. Without the package list it reads them all.
org_grep() {
  local -a o=(); while [[ $1 != -- ]]; do o+=("$1"); shift; done; shift
  if [[ $(uname -s) != FreeBSD ]] || ! declare -F _pkg_load >/dev/null; then grep -rIil -D skip "${o[@]}" "$@" 2>/dev/null; return 0; fi
  if [[ ! -e $TMPD/org-read ]]; then
    (( _PKG_LOADED )) || _pkg_load
    { (( _PKG_LOADED == 1 && ${#_PKG_FILES[@]} )) && printf '%s\n' "${!_PKG_FILES[@]}"; } >"$TMPD/org-pkg"
    cat "$TMPD/pkgchanged" "$TMPD/stockchanged" 2>/dev/null >"$TMPD/org-changed"
    find -H "$@" -type f 2>/dev/null | LC_ALL=C sort -u |
      LC_ALL=C awk -v P="$TMPD/org-pkg" -v C="$TMPD/org-changed" 'BEGIN { while ((getline l < P) > 0) own[l] = 1; while ((getline l < C) > 0) delete own[l] } !($0 in own)' >"$TMPD/org-read"
  fi
  [[ -s $TMPD/org-read ]] && tr '\n' '\0' <"$TMPD/org-read" | LC_ALL=C xargs -0 -n 200 -P 4 grep -Iil "${o[@]}" 2>/dev/null
  return 0
}
# org_search OWNED-TEST KEEP-PATHS... : step 3. OWNED-TEST is a command that is true for a file a package owns. A packaged
# file counts only when it differs from its package: $TMPD/pkgchanged, the list the package sections made (R2 on Linux,
# A4 on FreeBSD), and $TMPD/stockchanged, base files that differ from the stock release (A3). The unchanged ones carry
# the name in their stock text and are one count line.
org_search() {
  local owned=$1 f k keep a c same=0; shift
  local -a terms=() gargs=() wargs=()
  local -A changed=()
  while IFS= read -r c; do
    [[ -n $c ]] || continue; changed[$c]=1
    if declare -F _path_spellings >/dev/null; then _path_spellings "$c"; for a in "${SPELLINGS[@]}"; do [[ -n $a ]] && changed[$a]=1; done; fi
  done < <(cat "$TMPD/pkgchanged" "$TMPD/stockchanged" 2>/dev/null)
  mapfile -t terms < <(org_terms "$README_TITLE") || true
  (( ${#terms[@]} )) || { not_run 3 "no organisation name: no README title found"; return; }
  info "searching for: ${terms[*]//=/} (from the README title: $README_TITLE)"
  # A whole name may stand inside a longer word (quillmeresync); a short form only as a word of its own ("Bracke" of
  # Brackenford is not in "brackets").
  for a in "${terms[@]}"; do if [[ $a == =* ]]; then wargs+=(-e "${a#=}"); else gargs+=(-e "$a"); fi; done
  local roots=(/etc /usr/local /opt /srv /var/spool/cron /var/cron /usr/lib/systemd /var/www /root /home /usr/home)
  local froots=(/etc /usr/local /opt /usr/lib /usr/bin /usr/sbin /usr/libexec /usr/share /var/lib /var/db /var/opt /var/spool/cron /var/cron /home /usr/home /root)
  # -D skip: FreeBSD's grep -r opens a named pipe (FIFO) it meets and waits on it for ever; GNU grep -r skips one already.
  { org_grep "${gargs[@]}" -- "${roots[@]}"
    (( ${#wargs[@]} )) && org_grep -w "${wargs[@]}" -- "${roots[@]}"
    find "${froots[@]}" -xdev 2>/dev/null >"$TMPD/org-names"
    grep -iF "${gargs[@]}" "$TMPD/org-names"; (( ${#wargs[@]} )) && grep -iwF "${wargs[@]}" "$TMPD/org-names"; } |
    sort -u >"$TMPD/org-hits"
  looked "$(wc -l <"$TMPD/org-hits" | tr -d ' ')"
  while IFS= read -r f; do
    [[ -e $f ]] || continue
    [[ -f $f && -e $TMPD/.t0 && $f -nt $TMPD/.t0 ]] && continue   # written while this audit runs: its own output, not the image's
    case $f in "$TMPD"/*|/root/cp-recon-*|*/cp-full-audit-*|/etc/hosts|/etc/hostname|/etc/mailname|/etc/rc.conf|*/Desktop/*|*/.cache/*|*/.mozilla/*|*/.thunderbird/*|*/.config/google-chrome/*|*/.config/chromium/*|"$README_F") continue ;; esac
    is_protected_path "$f" 2>/dev/null && continue
    keep=0; for k in "$@"; do [[ -n $k && ( $f == "$k"/* || $f == "$k" ) ]] && keep=1; done
    if "$owned" "$f"; then
      if [[ -n ${changed[$f]:-} ]]; then flag 3 "a packaged file names the organisation and differs from its package (edited by the image; read it whole): $f"
      else same=$((same + 1)); fi
      continue
    fi
    (( keep )) && continue   # the README's own data folders carry its name by design
    if [[ -d $f ]]; then flag 2 "folder named after the organisation, from no package: $f"
    elif [[ -x $f || $f == */systemd/* || $f == */cron* || $f == */rc.d/* || $f == */periodic/* || $f == /etc/* || $f == /usr/local/etc/* ]]; then
      flag 1 "names the organisation and no package owns it (a program, unit, job or setting the image added): $f"
    else flag 3 "file naming the organisation outside the README's data folders: $f"; fi
  done <"$TMPD/org-hits"
  (( same )) && line "$same packaged files name the organisation and match their package (stock text): not findings, not listed one by one"
  return 0
}
# conf_with_includes FILE: the file's active lines, then those of every file it includes, one level deep.
conf_with_includes() {
  local f=$1 d inc
  printf '# %s\n' "$f"; grep -vE '^[[:space:]]*(#|;|//|$)' "$f" 2>/dev/null
  grep -ioE '^[[:space:]]*[!@.]?(include|includeoptional|include_try|include_if_exists|conf-dir|includedir)[[:space:]=:]+[^[:space:]#;]+' "$f" 2>/dev/null |
    awk '{print $NF}' | sed -E 's/^[=:]//; s/["'"'"']//g' |
  while IFS= read -r inc; do
    [[ $inc == /* ]] || inc=$(dirname "$f")/$inc
    for d in $inc $inc/*; do [[ -f $d ]] && { printf '# %s (included)\n' "$d"; grep -vE '^[[:space:]]*(#|;|//|$)' "$d" 2>/dev/null; }; done
  done
}
# readme_compare NAME EFFECTIVE-FILE: step 7. Each README sentence that names a setting in brackets, or writes a
# setting's own name (ClientAliveInterval, anon_upload_enable: two capitals inside a word, or words joined by _) that
# the program's settings have as a key, is shown with that setting's current value; a finding says what to compare.
readme_compare() {
  local s=$1 eff=$2 k v sent
  [[ -s $TMPD/readme-sent && -s $eff ]] || return 0
  grep -oE '\(([A-Za-z_][A-Za-z0-9_.-]{2,})[^)]*\)' "$TMPD/readme-sent" | sed -E 's/^\(([A-Za-z_][A-Za-z0-9_.-]+).*/\1/' | sort -u >"$TMPD/rkeys"
  grep -oE '(^|[^A-Za-z0-9_(])([A-Z][a-z0-9]+([A-Z][a-z0-9]+)+|[a-z][a-z0-9]*(_[a-z0-9]+)+)' "$TMPD/readme-sent" | sed -E 's/^[^A-Za-z]//' | sort -u |
    while IFS= read -r k; do grep -qiE "^[[:space:]]*\"?$k\"?([[:space:]]|=|:)" "$eff" && printf '%s\n' "$k"; done | sort -u | comm -23 - "$TMPD/rkeys" >>"$TMPD/rkeys"
  while IFS= read -r k; do
    v=$(grep -iE "^[[:space:]]*\"?$k\"?([[:space:]]|=|:|$)" "$eff" | head -n 2 | tr '\n' ';' | cut -c1-140)
    if [[ -z $v ]]; then grep -qiw -- "$k" "$eff" || continue; v="(named in a longer line) $(grep -iw -- "$k" "$eff" | head -n 1 | cut -c1-120)"; fi
    sent=$(grep -F "($k" "$TMPD/readme-sent" | head -n 1 | cut -c1-200); [[ -n $sent ]] || sent=$(grep -wF -- "$k" "$TMPD/readme-sent" | head -n 1 | cut -c1-200)
    line "$s / $k: now $v"; line "    README: $sent"
    flag 2 "$s: the README names $k; it is now: $v (compare with: $sent)"
  done <"$TMPD/rkeys"
}
# owner_mode PATH -> "owner octal-mode" with GNU or BSD stat.
owner_mode() { stat -Lc '%U %a' "$1" 2>/dev/null || stat -Lf '%Su %Lp' "$1" 2>/dev/null; }
# who_may_change PATH: why another account may change it (the file or a folder above it); nothing when only root may.
who_may_change() {
  local p=$1 st m
  while [[ -n $p && $p != / ]]; do
    st=$(owner_mode "$p") || return 0; [[ -n $st ]] || return 0
    m=${st##* }
    [[ ${st%% *} != root ]] && { printf 'owned by %s: %s' "${st%% *}" "$p"; return; }
    (( 8#$m & 8#022 )) && [[ ! -k $p ]] && { printf 'group or others may write: %s (%s)' "$p" "$m"; return; }
    p=$(dirname "$p")
  done
}
# root_runs: step 10. stdin: the commands root runs, one a line (a unit's program, a cron job's command). Every path in a
# command counts ("root /bin/sh /srv/x/job.sh" runs job.sh); /proc and /dev are left out, except /dev/shm. A program in a
# folder another account may write, or that another account may write, is P1. A program in /tmp, /var/tmp or /dev/shm is
# P1 whoever owns it, and also when it is not there now (anybody may make it): the program word of a command (also after
# sh, env, nohup ...), an existing program or script there, or a script name there. A file a command only writes
# (> /tmp/x.log) or works on (find /tmp/cache -delete) is no program.
root_runs() {
  local cmd t r skip x k w
  local -a ws
  while IFS= read -r cmd; do
    read -ra ws <<<"$cmd"; r=1; skip=0
    for t in "${ws[@]}"; do
      (( skip )) && { skip=0; continue; }
      case $t in
        '>'|'>>'|[0-9]'>'|[0-9]'>>'|'&>'|'&>>') skip=1; continue ;;   # "> /tmp/x.log": the next word is written, not run
        '>'*|[0-9]'>'*|'&>'*) continue ;;                              # ">/tmp/x.log", "2>&1"
        \;|\&\&|\|\||\||\&) r=1; continue ;;
      esac
      x=${t#"${t%%[!\"\'(<]*}"}; x=${x%"${x##*[!\"\');&|>]}"}        # quotes and brackets around the word
      [[ $x == /* && $x != *[*?]* ]] && printf '%s\t%s\n' "$r" "$x"
      case $t in
        *[\;\&\|]) r=1 ;;                                               # "job;": the next word is a command again
        -*|[0-9]|[0-9][0-9]*) ;;                                        # an option or a number (nice -n 10, timeout 60)
        *) [[ ${x##*/} =~ ^(sh|bash|dash|ksh|mksh|zsh|csh|tcsh|env|nohup|nice|ionice|timeout|exec|command|sudo|doas|setsid|flock|\.|source|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|lua[0-9.]*)$ ]] || r=0 ;;
      esac
    done
  done | while IFS=$'\t' read -r r x; do
    case $x in /proc|/proc/*|/dev/shm) continue ;; /dev/shm/*) ;; /dev|/dev/*) continue ;; esac
    case $x in
      /tmp/?*|/var/tmp/?*|/dev/shm/?*)
        { (( r )) || [[ -f $x && -x $x ]] || [[ $x =~ \.(sh|py|pl|rb|php|bash|ksh|csh)$ && ! -d $x ]]; } && printf 'T\t%s\n' "$x" ;;
      *) [[ -f $x && ( -x $x || $x =~ \.(sh|py|pl|rb|php)$ ) ]] && printf 'F\t%s\n' "$x" ;;
    esac
  done | sort -u | while IFS=$'\t' read -r k x; do
    looked
    if [[ $k == T ]]; then
      flag 1 "root runs $x, from a temporary folder anybody may write (whoever owns the file$([[ -e $x ]] || printf '; it is not there now, and anybody may make it'))"
    else w=$(who_may_change "$x"); [[ -n $w ]] && flag 1 "root runs $x, and another account may change it: $w"; fi
  done
}
# hosts_vs_readme: step 9. A name pinned to a public address the README does not give; well-known sites are P1.
hosts_vs_readme() {
  local own pr l
  own=$( { hostname -I 2>/dev/null || ifconfig 2>/dev/null | awk '/inet /{print $2}'; } | tr ' ' '\n')
  awk '/^[[:space:]]*(#|$)/{next} {ip=$1; n=""; for(i=2;i<=NF && $i !~ /^#/;i++) n=n" "tolower($i)
    if (n ~ /(ubuntu|debian|linuxmint|freebsd|mozilla|google|microsoft|apple|github|uscyberpatriot)\.(com|org|net)( |$)/ && ip !~ /^0\.0\.0\.0$/) print "1\t" $0
    else if (ip !~ /^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$|::1?$|fe80:|fe00::|ff0[0-9]::|f[cd])/ && ip !~ /^172\.(1[6-9]|2[0-9]|3[01])\./) print "2\t" $0}' /etc/hosts 2>/dev/null |
  while IFS=$'\t' read -r pr l; do
    looked
    [[ $pr == 2 ]] && grep -qxF "${l%%[[:space:]]*}" <<<"$own" && continue
    [[ $pr == 2 ]] && grep -qxF "${l%%[[:space:]]*}" "$TMPD/readme-ips" 2>/dev/null && continue   # an address the README gives
    flag "$pr" "/etc/hosts sends a name to an outside address the README does not give: $l"
  done
}
# steps_summary: the findings list by step, then one count line per step. A step never drops out silently.
steps_summary() {
  local st why nl nf
  if [[ -f $TMPD/steps ]]; then
    for st in 0 1 2 3 4 5 6 7 8 9 10 11 12; do
      awk -F'\t' -v s="$st" '$1 == s { sub(/^[^\t]*\t/, ""); print }' "$TMPD/steps" | sort -s -t$'\t' -k1,1n | awk -F'\t' '!seen[$0]++' >"$TMPD/st-$st"
      [[ -s $TMPD/st-$st ]] || continue
      printf '      -- step %s: %s\n' "$st" "${STEP_NAMES[$st]:-not in a step}" | tee -a "$CP_LOG"
      inv_group "$TMPD/st-$st" | tee -a "$CP_LOG"
    done
  fi
  for st in 1 2 3 4 5 6 7 8 9 10 11 12; do
    why=$(awk -F'\t' -v s="$st" '$1 == s { sub(/^[^\t]*\t/, ""); print; exit }' "$TMPD/notrun" 2>/dev/null)
    nl=$(grep -cx "$st" "$TMPD/looked" 2>/dev/null); nf=$(awk -F'\t' -v s="$st" '$1 == s' "$TMPD/steps" 2>/dev/null | sort -u | wc -l | tr -d ' ')
    if ! grep -qx "$st" "$TMPD/stepsran" 2>/dev/null; then line "step $st (${STEP_NAMES[$st]}): NOT RUN, ${why:-no section of this audit covers it yet}"
    elif [[ -n $why && ${nl:-0} -eq 0 ]]; then line "step $st (${STEP_NAMES[$st]}): NOT RUN, $why"
    else line "step $st (${STEP_NAMES[$st]}): ${nl:-0} looked at, $nf findings${why:+ (part not run: $why)}"; fi
  done
}
