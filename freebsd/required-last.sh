#!/usr/bin/env bash
# freebsd/required-last.sh - run by run-all.sh after every module: a required service that is off or still not running
# gets one more start. A later step can remove what kept it down (a host key others could read is made safe by
# 80-permissions.sh, after 50-services.sh's start had failed), and a later step can also stop one by mistake.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/services.sh"
cp_init "SERVICES" "$@"
required_expand; inetd_first
section "Required services after all steps"
down=0; blind=0
for s in "${REQUIRED_SERVICES[@]}"; do
  n=$(svc_key "$s"); svc_exists "$n" || n=$s
  [[ -n $n ]] && svc_exists "$n" || continue          # 50-services.sh reports a name with no rc.d script
  from_inetd "$s" && continue                        # its own daemon would only find the port taken
  [[ $n == sshd ]] && n=$(ssh_rcname)
  svc_enabled "$n" && svc_running "$n" && continue
  # A script without a status command cannot say whether it runs: 50-services.sh started it, a second copy helps nobody.
  if svc_enabled "$n" && svc_blind "$n"; then blind=1; info "$n is enabled; its script has no status command, so look yourself whether it runs"; continue; fi
  down=1
  if [[ ${REQUIRED_SERVICES_START,,} == no ]]; then report "required service $n is not enabled or not running (REQUIRED_SERVICES_START=no)"; continue; fi
  lpd_spool_dirs "$n"
  fix "start required service $n again (off or not running after all steps)" start_required "$n" "$(svc_rcvar "$n")"
  if is_apply && ! svc_running "$n"; then
    info "$n: its last lines in /var/log/messages:"
    grep -E "[[:space:]]$n(\[[0-9]+\])?:" /var/log/messages 2>/dev/null | tail -15 | sed 's/^/      | /' | tee -a "$CP_LOG"
    end_warn "required service $n is not running - see its log lines above"
  fi
done
(( down || blind )) || ok "every required service is enabled and running"
cp_done
