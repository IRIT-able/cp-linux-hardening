#!/usr/bin/env bash
# lib/apps/sshguard.sh - sshguard, which blocks addresses that keep failing to log in (sshguard.conf(5); on FreeBSD also
# the sshguard_* lines of rc.conf).
# Changes: an address is blocked after at most SSHGUARD_THRESHOLD attack points, stays blocked at least
# SSHGUARD_BLOCK_TIME seconds and its attempts are remembered at least SSHGUARD_DETECTION_TIME seconds; a block covers a
# sensible network (IPv4 /24 to /32, IPv6 /64 to /128); a POST_PARSER, which can hide addresses from sshguard, is
# commented out unless SSHGUARD_POST_PARSER_KEEP="yes"; a friends-list entry that covers every address goes; on FreeBSD
# the start-up flags that overrule the settings file (-a -p -s -b -N -n, -w for every address) go and the rc.conf limits
# meet the same numbers; only root changes the settings and the friends list.
# Reported: a BACKEND or LOGREADER from no package. SSHGUARD_FIX="no" only reports.

app_opt SSHGUARD_THRESHOLD "30"
app_opt SSHGUARD_BLOCK_TIME "120"
app_opt SSHGUARD_DETECTION_TIME "1800"
app_opt SSHGUARD_POST_PARSER_KEEP "no"
app_register sshguard "sshguard" have="sshguard" unit="sshguard" rc="sshguard" names="sshguard"

sshguard_num() { [[ $1 =~ ^[1-9][0-9]*$ ]] && echo "$1" || echo "$2"; }   # option value or its default
# A friends-list entry for every address: 0.0.0.0/0 to /8, ::/0 to /16, or a bare "0.0.0.0" or "::" range.
sshguard_all_re='^[[:space:]]*(0+[.]0+[.]0+[.]0+/[0-8]|0+[.]0+[.]0+[.]0+|::/(1[0-6]|[0-9])|::|\*|any)[[:space:]]*(#.*)?$'
sshguard_friends_stream() { grep -vE "$sshguard_all_re" "$1" || true; }
sshguard_prog() { # value of BACKEND or LOGREADER -> the program it runs when that is a file from no package
  local w; for w in $1; do
    w=${w#[\"\']}; w=${w%[\"\']}
    [[ $w == *=* ]] && continue           # LANG=C in front of the command
    [[ $w == /* && -f $w ]] || return 1
    is_pkg_file "$w" && return 1; echo "$w"; return 0
  done; return 1
}

sshguard_harden() {
  local conf w v p t b d
  conf=$(app_file "$APP_ETC/sshguard/sshguard.conf" "$APP_ETC/sshguard.conf") || { report "$APP_TITLE: no settings file found"; return; }
  app_layers "$conf"
  t=$(sshguard_num "$SSHGUARD_THRESHOLD" 30); b=$(sshguard_num "$SSHGUARD_BLOCK_TIME" 120); d=$(sshguard_num "$SSHGUARD_DETECTION_TIME" 1800)

  app_set sh @ THRESHOLD "$t" "an address is blocked after at most $t points (SSHGUARD_THRESHOLD)" ok="<=$t" unset=ok
  app_set sh @ BLOCK_TIME "$b" "a blocked address stays out at least $b seconds (SSHGUARD_BLOCK_TIME)" ok=">=$b" unset=ok
  app_set sh @ DETECTION_TIME "$d" "attempts are remembered at least $d seconds (SSHGUARD_DETECTION_TIME)" ok=">=$d" unset=ok
  app_set sh @ IPV4_SUBNET 32 "a block covers a sensible IPv4 network, not a whole provider" ok='~^(2[4-9]|3[0-2])$' unset=ok
  app_set sh @ IPV6_SUBNET 128 "a block covers a sensible IPv6 network" ok='~^(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-8])$' unset=ok
  if v=$(app_get sh @ POST_PARSER) && [[ -n $v ]]; then
    if [[ ${SSHGUARD_POST_PARSER_KEEP,,} == yes ]]; then report "$APP_TITLE: POST_PARSER runs '$v' on every attack it sees (kept: SSHGUARD_POST_PARSER_KEEP=\"yes\")"
    else app_drop sh @ POST_PARSER "it can hide addresses from sshguard ('$v'); SSHGUARD_POST_PARSER_KEEP=\"yes\" keeps it"; fi
  fi
  for w in BACKEND LOGREADER; do
    v=$(app_get sh @ "$w") || continue
    p=$(sshguard_prog "$v") && report "$APP_TITLE: $w runs $p, a program from no package - look at it"
  done

  w=$(app_get sh @ WHITELIST_FILE) || w=""
  if [[ -n $w && -f $w ]]; then
    grep -qE "$sshguard_all_re" "$w" && app_edit "$w" "a friends-list entry that covers every address goes" sshguard_friends_stream
    app_nowrite "$w" "addresses in it are never blocked"
  fi
  app_nowrite "$conf" "it decides who gets blocked"

  if [[ $APP_OS == freebsd ]]; then
    for p in -a -p -s -b -N -n; do app_arg_drop rc:sshguard_flags "$p" "it overrules the settings file" value; done
    # -w can be given more than once: only the ones for every address go.
    if v=$(_app_rc_get sshguard_flags) && [[ -n $v ]]; then
      local out=() skip=0; read -ra w <<<"$v"
      for p in "${!w[@]}"; do
        (( skip )) && { skip=0; continue; }
        if [[ ${w[p]} == -w && $((p + 1)) -lt ${#w[@]} ]] && grep -qE "$sshguard_all_re" <<<"${w[p+1]}"; then skip=1; continue; fi
        out+=("${w[p]}")
      done
      [[ "${out[*]}" == "$v" ]] || app_rc sshguard_flags "${out[*]}" "a friends-list entry (-w) for every address goes"
    fi
    app_rc sshguard_danger_thresh "$t" "an address is blocked after at most $t points (SSHGUARD_THRESHOLD)" ok="<=$t" unset=ok
    app_rc sshguard_release_interval "$b" "a blocked address stays out at least $b seconds (SSHGUARD_BLOCK_TIME)" ok=">=$b" unset=ok
    app_rc sshguard_reset_interval "$d" "attempts are remembered at least $d seconds (SSHGUARD_DETECTION_TIME)" ok=">=$d" unset=ok
  fi

  app_commit done="blocks after $t points for at least $b seconds, no hidden addresses, no friends list for everyone, settings only root changes"
}
