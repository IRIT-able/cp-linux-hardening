#!/usr/bin/env bash
# freebsd/lib/pam.sh - pure helpers for /etc/pam.d and login.conf edits (no side effects when sourced).
# Used by freebsd/20-passwords-pam.sh, and the account and program helpers at the end by 10-users.sh and 30-ssh.sh too.

# passwdqc_line minlen classes(yes|no) -> the pam_passwdqc.so line the scripts want
passwdqc_line() {
  local l=$1 min
  if [[ ${2,,} != no ]]; then min="disabled,disabled,disabled,$l,$l"   # three or four character classes only
  else min="disabled,$l,$l,$l,$l"; fi
  printf 'password\trequisite\tpam_passwdqc.so\tmin=%s similar=deny retry=3 enforce=everyone\n' "$min"
}

# passwdqc_stream file wanted-line -> stdout: an active pam_passwdqc line is replaced; else a commented-out one is
# replaced; else the line is inserted before the first active "password ... pam_unix.so" line (or appended).
passwdqc_stream() {
  awk -v want="$2" '
    { lines[NR] = $0 }
    /^[ \t]*password[ \t].*pam_passwdqc\.so/ && !act { act = NR }
    /^[ \t]*#[ \t]*password[ \t].*pam_passwdqc\.so/ && !com { com = NR }
    /^[ \t]*password[ \t].*pam_unix\.so/ && !unx { unx = NR }
    END {
      for (i = 1; i <= NR; i++) {
        if (act) { if (i == act) { print want; continue } if (lines[i] ~ /^[ \t]*password[ \t].*pam_passwdqc\.so/) continue }
        else if (com) { if (i == com) { print want; continue } }
        else if (unx && i == unx) print want
        print lines[i]
      }
      if (!act && !com && !unx) print want
    }' "$1"
}

# the active pam_passwdqc line of a file, whitespace squeezed ("" if none)
passwdqc_current() { awk '/^[ \t]*password[ \t].*pam_passwdqc\.so/ { $1 = $1; print; exit }' "$1"; }

# sed -E script: drop nullok from active pam_unix.so lines (BSD and GNU sed)
NULLOK_SED='/^[^#]*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?([[:space:]]|$)/\2/g'

# login.conf class names (first name of each record)
logincap_classes() { awk '/^[ \t]*#/ || /^[ \t]/ || !/:/ { next } { split($0, h, ":"); split(h[1], n, "|"); print n[1] }' "$1"; }

# login.conf time value -> days ("" if not a plain number of days/weeks/seconds)
logincap_days() {
  local v=$1
  case $v in
    *[!0-9dwDW]*|'') echo "" ;;
    *d|*D) echo "${v%[dD]}" ;;
    *w|*W) echo $(( ${v%[wW]} * 7 )) ;;
    *) echo $(( v / 86400 )) ;;
  esac
}

# pam_files: every policy file PAM reads: /etc/pam.d, and /usr/local/etc/pam.d, where ports such as sudo put theirs
# (pam.conf(5)). Samples and backups are no services.
pam_files() {
  local f
  for f in /etc/pam.d/* /usr/local/etc/pam.d/*; do
    [[ -f $f ]] || continue
    case $f in */README|*.default|*.sample|*.pkgsave|*.pkgnew|*.orig|*.bak|*~) continue ;; esac
    echo "$f"
  done
}
# pam_permit_open FILE: "lineno:line" of each active auth line through which pam_permit.so lets everyone in. "sufficient"
# and "binding" end the checks with a yes; "required", "requisite" and "optional" do so when no other line has to succeed.
pam_permit_open() {
  awk '
    { t = $0; sub(/^[ \t]*-?/, "", t); split(t, a, /[ \t]+/) }
    a[1] != "auth" { next }
    a[3] ~ /^(\/.*\/)?pam_permit(\.so(\.[0-9]+)?)?$/ { if (a[2] == "sufficient" || a[2] == "binding") yes[NR] = $0; else other[NR] = $0; next }
    a[2] ~ /^(required|requisite|binding|include)$/ { must = 1 }
    END { for (i = 1; i <= NR; i++) if (i in yes) print i ":" yes[i]; else if ((i in other) && !must) print i ":" other[i] }' "$1"
}

# exec_program WORDS: the program a PAM or sshd_config line really runs: its first absolute path or, when that is a shell,
# an interpreter or env, the next one (the script it is given). Nothing when no path follows the interpreter.
exec_program() {
  local w a; read -ra a <<<"$*"
  for w in "${a[@]}"; do
    w=${w//[\"\']/}; [[ $w == /* ]] || continue
    [[ ${w##*/} =~ ^((ba|da|z|k|c|tc|a|fi)?sh|env|nice|nohup|daemon|su|sudo|doas|awk|(perl|python|ruby|php|lua|tclsh|node)[0-9.]*)$ ]] && continue
    echo "$w"; return 0
  done
  return 1
}

hash_login() { hash_usable "$1"; }   # lib/common.sh: a master.passwd hash some password matches

# user_changes_why: why no account and no password may be changed (nothing when it is fine): the config has no user lists,
# or it does not say which account is the student's own, which must be left alone.
user_changes_why() {
  if ! have_userlists; then echo "AUTHORIZED_ADMINS and AUTHORIZED_USERS are empty"
  elif [[ -z $SELF_USER || $SELF_USER == root ]]; then echo "cannot tell which account is yours - set CURRENT_USER in config.conf"
  elif ! in_list "$SELF_USER" "${AUTHORIZED_ADMINS[@]}"; then echo "your account '$SELF_USER' is not in AUTHORIZED_ADMINS - the config looks wrong"; fi
}
