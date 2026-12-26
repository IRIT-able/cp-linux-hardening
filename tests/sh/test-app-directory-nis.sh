#!/usr/bin/env bash
# lib/apps/directory.sh, the NIS server with Debian's ypserv: who may ask, hashes only for root on the clients, no foreign
# program behind password changes, no system accounts in the maps. Its ports change with every start, which must not count as a
# failure. The FreeBSD part tests the edits of its files; its own ypserv does not run here.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need ypserv ypserv rpcbind make
S=/var/yp/securenets; C=/etc/ypserv.conf; M=/var/yp/Makefile; N=/etc/default/nis; DOM=example.test
cp $C "$HW/conf"; cp -L $S "$HW/nets"; cp $M "$HW/make"
pgrep -x rpcbind >/dev/null || { mkdir -p /run/rpcbind; rpcbind -w 2>/dev/null || rpcbind; }; sleep 0.5
run_yp() { svc ypserv; svc_hook ypserv 'pkill -x ypserv; sleep 0.3; ypserv; sleep 0.7; pgrep -x ypserv >$PIDFILE'; "$FAKE/svc-do" restart ypserv; for i in 1 2 3 4 5 6; do answers && break; sleep 0.5; done; }
answers() { rpcinfo -T tcp 127.0.0.1 ypserv >/dev/null 2>&1; }
maps() { mkdir -p /var/yp/$DOM; echo $DOM >/etc/defaultdomain; hostname >/var/yp/ypservers; make -C /var/yp/$DOM -f ../Makefile passwd NOPUSH=true >"$HW/mk" 2>&1 || tail -3 "$HW/mk"; }
in_map() { /usr/lib/yp/makedbm -u /var/yp/$DOM/passwd.byname | grep -c "^$1[[:space:]]"; }
id anna >/dev/null 2>&1 || useradd -u 1777 anna

# ---------- the package's own files: open to everybody, which only the README can answer ----------
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(nis)'; maps; run_yp
answers; eq "it runs" 0 $?
app_cycle $C /etc/ypserv.securenets $M
eq "stock: files untouched, said that it is open" "0 0 0 1" "$(diff "$HW/conf" $C | wc -l) $(diff "$HW/nets" $S | wc -l) $(diff "$HW/make" $M | wc -l) $(has 'put the clients')"

# ---------- weak ----------
printf 'xfr_check_port: no\n* : * : shadow.byname : none\n* : * : * : none\n' >$C; chmod 666 $C
sed -i 's/^MINUID=.*/MINUID=0/; s/^MERGE_PASSWD=.*/MERGE_PASSWD=true/' $M; printf '#!/bin/sh\ncat >>/tmp/pw\necho OK\n' >/usr/local/bin/pwhook; chmod 755 /usr/local/bin/pwhook; printf 'YPPASSWDDARGS="-x /usr/local/bin/pwhook --port 700"\n' >$N
maps; chmod -R o+r /var/yp/$DOM; eq "before: root is in the map" 1 "$(in_map root)"
apps_conf 'YPSERV_NETWORKS=(192.0.2.0/25 2001:db8::/64)'; run_yp; port=$(rpcinfo -p | awk '$1 == 100004 && $3 == "tcp" { print $4; exit }')
app_cycle $C /etc/ypserv.securenets $M $N
eq "networks: everybody out, the README's in" "255.0.0.0 127.0.0.0|host ::1|255.255.255.128 192.0.2.0|2001:db8::/64" "$(awk '!/^#/ && NF { $1 = $1; print }' $S | paste -sd'|')"
eq "rules" "yes 1 1 1" "$(app_v xfr_check_port $C) $(grep -c 'shadow.byname : port' $C) $(grep -c 'passwd.adjunct.byname : port' $C) $(grep -c '^\* : \* : \* : none' $C)"
eq "the foreign program is out, the port stays" 'YPPASSWDDARGS="--port 700"' "$(cat $N)"
eq "no system accounts, people stay" "1000 0 1" "$(app_v MINUID $M) $(in_map root) $(in_map anna)"
eq "merged hashes are reported" 1 "$(has 'MERGE_PASSWD=true')"
eq "files" "644 0" "$(/usr/bin/stat -c %a $C) $(find /var/yp/$DOM -name '*.by*' -perm /006 | wc -l)"
eq "it answers after the restart, on whatever port (it was $port)" "0 0" "$(rpcinfo -T tcp 127.0.0.1 ypserv >/dev/null 2>&1; echo $?) $(has 'refused and put back')"
cp "$HW/make" $M; pkill -x ypserv

# ---------- FreeBSD: no securenets file means everybody ----------
rm -f $S; apps_env freebsd directory; apps_conf 'REQUIRED_SERVICES=(ypserv)'; svc ypserv; printf 'nis_server_enable="YES"\n' >/etc/rc.conf; printf '#UNSECURE = "True"\nUNSECURE = "True"\n' >$M
app_run --apply; eq "FreeBSD: reported, no file made" "1 1 no" "$(has 'put the clients') $(has 'UNSECURE') $([[ -e $S ]] && echo yes || echo no)"
apps_conf 'YPSERV_NETWORKS=(192.0.2.0/24 10.0.0.0/20 fehler)'; app_run --apply; eq "FreeBSD: a wrong network changes nothing" "1 no" "$(has "'fehler' in YPSERV_NETWORKS") $([[ -e $S ]] && echo yes || echo no)"
apps_conf 'YPSERV_NETWORKS=(192.0.2.0/24 10.0.0.0/20)'; app_cycle $S; eq "FreeBSD: network first, then the mask" "127.0.0.0 255.0.0.0|192.0.2.0 255.255.255.0|10.0.0.0 255.255.240.0" "$(paste -sd'|' $S)"
apps_env linux directory; app_run --audit; eq "not required: not reviewed" 1 "$(has 'NIS server is installed but not in REQUIRED_SERVICES')"
apps_end
