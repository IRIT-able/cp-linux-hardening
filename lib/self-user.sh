# shellcheck shell=bash
# lib/self-user.sh - which account is the player's own (Linux and FreeBSD; lib/common.sh and run-all.sh load it).
#
# CURRENT_USER left at the example's name, empty, or naming no administrator of the README made 10-users.sh refuse every
# account change for the whole run: intruders stayed, nobody lost admin rights, no group or account was made. When
# the account that started the scripts (INVOKER: sudo's or doas's caller, else the login name) is a real account
# that IS in AUTHORIZED_ADMINS, that account is the player's and the run goes on; the protection of the player's
# account (never deleted, keeps its sudo rights, password left alone) covers it.

# self_why NAME: why NAME cannot be the player's account (status 0, one line), or status 1 when it can.
self_why() {
  local u=$1 e
  if [[ -z $u ]]; then echo "is empty"; return 0; fi
  if [[ $u == root ]]; then echo "is root"; return 0; fi
  if ! id "$u" >/dev/null 2>&1; then echo "'$u' names no account on this machine"; return 0; fi
  for e in ${AUTHORIZED_ADMINS[@]+"${AUTHORIZED_ADMINS[@]}"}; do [[ $e == "$u" ]] && return 1; done
  echo "'$u' is not in AUTHORIZED_ADMINS"
}

# self_pick CURRENT INVOKER: sets SELF_USER (the player's account), SELF_NOTE (CURRENT_USER was not usable, INVOKER
# stands in) and SELF_BAD (neither is usable: what is wrong). With no AUTHORIZED_ADMINS at all nothing is judged
# here; 10-users.sh says the lists are empty.
self_pick() {
  # shellcheck disable=SC2034  # SELF_USER, SELF_NOTE and SELF_BAD are read by the modules and run-all.sh
  local cur=$1 inv=$2 why iwhy
  SELF_USER=${cur:-$inv}; SELF_NOTE=""; SELF_BAD=""
  [[ -n ${AUTHORIZED_ADMINS[*]+x} ]] && (( ${#AUTHORIZED_ADMINS[@]} )) || return 0
  why=$(self_why "$cur") || return 0
  if iwhy=$(self_why "$inv"); then
    [[ $inv == root || -z $inv ]] && iwhy="is root (a root shell without sudo: SUDO_USER is not set)"
    SELF_BAD="CURRENT_USER $why, and the account that started the scripts${inv:+ ($inv)} $iwhy - put the README's name of your own account into CURRENT_USER"
    [[ -n $cur ]] && SELF_USER=$cur
  else
    SELF_USER=$inv
    SELF_NOTE="CURRENT_USER $why: the scripts go on with $inv, the account that started them, which is in AUTHORIZED_ADMINS - correct CURRENT_USER in the config"
  fi
}

# self_example_left EXAMPLE: names that the config still has from EXAMPLE (CURRENT_USER, the two lists, the users of
# GROUP_ADD) and that name no account here and no new account of NEW_USERS - the example's values, not the README's.
self_example_left() {
  local ex=$1 n e hit seen=" "
  [[ -f $ex ]] || return 0
  local -a exv=() mine=("${CURRENT_USER:-}" ${AUTHORIZED_ADMINS[@]+"${AUTHORIZED_ADMINS[@]}"} ${AUTHORIZED_USERS[@]+"${AUTHORIZED_USERS[@]}"})
  for e in ${GROUP_ADD[@]+"${GROUP_ADD[@]}"}; do mine+=("${e%%:*}"); done
  mapfile -t exv < <(LC_ALL=C bash -c 'set +u; . "$1" >/dev/null 2>&1; printf "%s\n" "$CURRENT_USER" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; for e in "${GROUP_ADD[@]}"; do printf "%s\n" "${e%%:*}"; done' _ "$ex" 2>/dev/null)
  for n in "${mine[@]}"; do
    [[ -n $n && $seen != *" $n "* ]] || continue
    hit=0; for e in ${exv[@]+"${exv[@]}"}; do [[ $e == "$n" ]] && hit=1; done
    (( hit )) || continue
    id "$n" >/dev/null 2>&1 && continue
    for e in ${NEW_USERS[@]+"${NEW_USERS[@]}"}; do [[ ${e%%:*} == "$n" ]] && continue 2; done
    seen+="$n "; echo "$n"
  done
}

# self_say: the red line of a module when INVOKER stands in for CURRENT_USER. Under run-all.sh (CP_RUNALL=1) only
# 10-users.sh says it; run-all.sh says it at the start and in its final lines.
self_say() {
  [[ -n ${SELF_NOTE:-} ]] || return 0
  [[ ${CP_RUNALL:-} == 1 && ${CP_CAT:-} != USERS ]] && return 0
  N_REPORT=$((N_REPORT+1)); _log "REPORT - human decision" "$C_RED$C_BLD" "$SELF_NOTE"
}
