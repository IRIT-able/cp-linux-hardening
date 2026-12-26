#!/usr/bin/env bash
# lib/apps/upnp.sh - miniupnpd, the UPnP IGD and NAT-PMP/PCP daemon of a gateway (miniupnpd.conf(5)).
# Changes: a device opens ports only for its own address (secure_mode), no NAT-PMP/PCP unless MINIUPNPD_NATPMP="yes",
# mappings live at most MINIUPNPD_MAX_LIFETIME seconds, expired ones are cleaned out at least every 10 minutes, it does not
# announce itself more often than every 30 seconds, its lease record is not in a folder everybody writes to, it is not
# started with -v, a start-up variable that runs a program from no package goes, its settings only root changes.
# Reported: no deny rule at the end of its permission list. MINIUPNPD_FIX="no" only reports.

app_opt MINIUPNPD_NATPMP ""
app_opt MINIUPNPD_MAX_LIFETIME "86400"
app_register miniupnpd "miniupnpd" have="miniupnpd" unit="miniupnpd" rc="miniupnpd" names="upnp nat-pmp natpmp igd"

upnp_world_dir() { # path: in /tmp, /var/tmp, /dev/shm, or a folder others may write to
  local d=${1%/*}
  case $1 in /tmp/*|/var/tmp/*|/dev/shm/*|/run/shm/*) return 0 ;; esac
  [[ -d $d ]] && (( 8#$(_app_fmode "$d") & 8#002 ))
}
upnp_foreign() { # file of start-up variables -> "VAR<TAB>program" for each that names a program from no package
  local k v w
  while IFS='=' read -r k v; do
    [[ $k =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    v=${v#[\"\']}; v=${v%[\"\']}
    for w in $v; do
      w=${w#[\"\'\;\(]}; w=${w%[\"\'\;\)]}
      [[ $w == /* && -f $w && -x $w ]] && ! is_pkg_file "$w" && { printf '%s\t%s\n' "$k" "$w"; break; }
    done
  done < <(grep -E '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=' "$1" | sed -E 's/^[[:space:]]+//')
}

miniupnpd_harden() {
  local conf def k p lf life closes=""
  conf=$(app_file "$APP_ETC/miniupnpd/miniupnpd.conf" "$APP_ETC/miniupnpd.conf") || { report "$APP_TITLE: no settings file found"; return; }
  app_layers "$conf"

  app_set eq @ secure_mode yes "a device opens ports only for its own address" unset=ok
  if [[ ${MINIUPNPD_NATPMP,,} != yes ]]; then
    [[ $(app_get eq @ enable_natpmp) == [Yy1]* || $(app_get eq @ enable_pcp_pmp) == [Yy1]* ]] && closes=5351
    app_set eq @ enable_natpmp no "no NAT-PMP/PCP mappings (MINIUPNPD_NATPMP=\"yes\" keeps them)" ok='!~^(yes|1|on|true)$' unset=ok
    app_set eq @ enable_pcp_pmp no "no NAT-PMP/PCP mappings (MINIUPNPD_NATPMP=\"yes\" keeps them)" ok='!~^(yes|1|on|true)$' unset=ok
  fi
  life=$MINIUPNPD_MAX_LIFETIME; [[ $life =~ ^[1-9][0-9]*$ ]] || life=86400
  k=$(app_get eq @ max_lifetime) && [[ ! $k =~ ^[0-9]+$ || $k -gt $life || $k -eq 0 ]] &&
    app_set eq @ max_lifetime "$life" "an opened port closes again after at most $life seconds"
  k=$(app_get eq @ notify_interval) && [[ $k =~ ^[0-9]+$ ]] && (( k < 30 )) &&
    app_set eq @ notify_interval 60 "it does not flood the network with announcements"
  k=$(app_get eq @ clean_ruleset_interval) || k=""
  [[ $k =~ ^[0-9]+$ ]] && (( k >= 1 && k <= 600 )) ||
    app_set eq @ clean_ruleset_interval 600 "expired mappings are cleaned out at least every 10 minutes"
  lf=$(app_get eq @ lease_file) && upnp_world_dir "$lf" && {
    [[ $APP_OS == freebsd ]] && p=/var/db/miniupnpd.leases || p=/var/lib/misc/miniupnpd.leases
    app_set eq @ lease_file "$p" "its lease record is not in a folder everybody may write to (was $lf)"; }
  grep -qE '^[[:space:]]*deny[[:space:]]' "$conf" ||
    report "$APP_TITLE: $conf has no 'deny' rule at the end of its permission list - add: deny 0-65535 0.0.0.0/0 0-65535"
  app_nowrite "$conf" "its rules decide which ports devices may open"

  if [[ $APP_OS == freebsd ]]; then
    app_arg_drop rc:miniupnpd_flags -v "it logs every request (verbose)"
  else
    def=$(app_file /etc/default/miniupnpd) && {
      app_arg_drop "$def:MiniUPnPd_OTHER_OPTIONS" -v "it logs every request (verbose)"
      while IFS=$'\t' read -r k p; do
        app_drop sh "$def" "$k" "it runs $p, a program from no package, when the service starts or stops"
      done < <(upnp_foreign "$def")
      app_nowrite "$def" "it holds the start-up options"; }
  fi

  app_commit closes="$closes" done="own address only, no NAT-PMP, short mappings, cleaned out, settings only root changes"
}
