#!/usr/bin/env bash
# lib/required-last.sh - run by run-all.sh after every module: a required service that is still not running gets one
# more start. A later step can remove what kept it down (a world-writable settings file the service refuses is made
# safe by 80-permissions.sh, after 50-services.sh's start had failed), and a later step can also stop one by mistake.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
cp_init "SERVICES" "$@"
section "Required services after all steps"
down=0
for s in "${REQUIRED_SERVICES[@]}"; do
  u=$(resolve_unit "$s"); [[ -n $u ]] || continue
  [[ $u == ssh ]] && systemctl is-enabled --quiet ssh.socket 2>/dev/null && continue
  systemctl is-active --quiet "$u" 2>/dev/null && continue
  down=1
  fix "start required service $u again (it was not running after all steps)" systemctl restart "$u"
  if is_apply && ! systemctl is-active --quiet "$u" 2>/dev/null; then
    unit_journal "$u" "still not running at the end of the run"; end_warn "required service $u is not running - see its journal lines in the log"
  fi
done
(( down )) || ok "every required service is running"
