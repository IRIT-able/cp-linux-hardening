#!/usr/bin/env bash
# lib/required-last.sh - run by run-all.sh after every module: a required service that is still not running gets one
# more start. A later step can remove what kept it down (a world-writable settings file the service refuses is made
# safe by 80-permissions.sh, after 50-services.sh's start had failed), and a later step can also stop one by mistake.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
cp_init "SERVICES" "$@"
section "Required services after all steps"
down=0
(( ${#REQUIRED_SERVICES[@]} )) || { info "REQUIRED_SERVICES is empty - nothing checked"; exit 0; }
for s in "${REQUIRED_SERVICES[@]}"; do
  u=$(resolve_unit "$s")
  if [[ -z $u ]]; then down=1; end_warn "required service '$s' has no systemd unit at the end of the run - install its package again or check the name"; continue; fi
  if [[ $u == ssh ]] && systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    req_ssh_ok || { down=1; fix "start required ssh again (ssh.socket is enabled, but nothing answers)" req_ssh_on; }
    continue
  fi
  en=$(systemctl is-enabled "$u" 2>/dev/null)
  if systemctl is-active --quiet "$u" 2>/dev/null; then
    # Running but switched off for the next start of the machine: a later step disabled it, or 50-services.sh could not enable it.
    [[ $en == disabled || $en == masked* ]] && { down=1; fix "enable required service $u (it runs, but was $en)" svc_up "$u"; }
    # these two are "active" without the program they stand for
    if [[ $u == tor ]] && req_tor_down; then down=1; fix "start tor@default again (tor is active, but the Tor program is not running)" svc_start tor@default; fi
    [[ $u == postgresql ]] && req_pg
    continue
  fi
  down=1
  fix "start required service $u again (it was not running after all steps${en:+; $en})" svc_up "$u"
  if is_apply && ! systemctl is-active --quiet "$u" 2>/dev/null; then
    unit_journal "$u" "still not running at the end of the run"; end_warn "required service $u is not running - see its journal lines in the log"
  fi
done
(( down )) || ok "every required service is running"
