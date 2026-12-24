#!/usr/bin/env bash
# thttpd_stream (lib/common.sh), used by freebsd/110-apps-desktop.sh; the new FreeBSD sysctl wants and kernel module
# defaults. Offline.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^thttpd_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '# qa thttpd' 'port=80' 'dir=/' 'nochroot' 'user=root' 'cgipat=/cgi-bin/*|**.sh' 'logfile=/dev/null' 'pidfile=/var/run/thttpd.pid' >"$T/c"
act() { thttpd_stream "$T/c" /usr/local/www/qa | grep -Ev '^[[:space:]]*(#|$)'; }
eq "dir= / becomes the web folder" 1 "$(act | grep -cx 'dir=/usr/local/www/qa')"
eq "nochroot becomes chroot" "chroot" "$(act | grep -x 'n\?o\?chroot')"
eq "cgipat only /cgi-bin/" "cgipat=/cgi-bin/*" "$(act | grep '^cgipat')"
eq "logfile not /dev/null" "logfile=/var/log/thttpd.log" "$(act | grep '^logfile')"
eq "THTTPD_LOG names the log" "logfile=/var/log/qa-web.log" "$(THTTPD_LOG=/var/log/qa-web.log thttpd_stream "$T/c" /x | grep '^logfile')"
eq "not root" 1 "$(act | grep -cx 'user=www')"
eq "port and pidfile kept" 2 "$(act | grep -cE '^(port=80|pidfile=)')"
printf '%s\n' 'cgipat=**.cgi' >"$T/c2"
eq "no /cgi-bin/ pattern left: /cgi-bin/*" "cgipat=/cgi-bin/*" "$(thttpd_stream "$T/c2" /x | grep '^cgipat')"
thttpd_stream "$T/c" /usr/local/www/qa >"$T/h"; eq "an already hardened file is unchanged" 1 "$(cmp -s <(thttpd_stream "$T/h" /usr/local/www/qa) "$T/h" && echo 1)"
eq "tstamprepl wanted 0" 1 "$(grep -c 'want net.inet.icmp.tstamprepl 0' "$REPO/freebsd/90-sysctl.sh")"
eq "log_in_vain wanted, any non-zero kept" 1 "$(grep -c 'want net.inet.tcp.log_in_vain 1 .* "!0"' "$REPO/freebsd/90-sysctl.sh")"
eq "ng_netflow in the default module removals" 1 "$(grep -c '^KLD_REMOVE=(.* ng_netflow' "$REPO/freebsd/lib/common.sh")"
eq "dummynet in the default module removals" 1 "$(grep -c '^KLD_REMOVE=(.* dummynet' "$REPO/freebsd/lib/common.sh")"
eq "sysctl module wants unprivileged_idprio 0" 1 "$(grep -c 'want security.bsd.unprivileged_idprio 0' "$REPO/freebsd/90-sysctl.sh")"
echo "thttpd: $pass passed, $fail failed"; (( fail == 0 ))
