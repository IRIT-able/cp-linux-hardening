#!/usr/bin/env bash
# lib/apps/vpn.sh, strongSwan with the real programs: once with ipsec.conf, once with swanctl.conf, on a stand-in Linux and a
# stand-in FreeBSD. A container may not touch the kernel's IPsec, so a small library stands in for the tun device and the
# rights charon asks for, and its own IPsec in user space takes the kernel's place.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /usr/lib/ipsec/charon strongswan strongswan-swanctl charon-systemd libcharon-extra-plugins iproute2 procps
apps_need tcc tcc libc6-dev
apps_need /usr/sbin/charon-systemd charon-systemd strongswan-swanctl
SHIM=$HW/shim.so
cat >"$HW/shim.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <fcntl.h>
static int t = -1;
int open(const char *p, int f, ...) { va_list a; int m, s[2]; va_start(a, f); m = va_arg(a, int); va_end(a); if (!strcmp(p, "/dev/net/tun")) { socketpair(1, 2, 0, s); return t = s[0]; } return ((int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open"))(p, f, m); }
int ioctl(int fd, unsigned long r, ...) { va_list a; void *v; int x; va_start(a, r); v = va_arg(a, void *); va_end(a); if (fd == t && t >= 0) return 0; x = ((int (*)(int, unsigned long, ...))dlsym(RTLD_NEXT, "ioctl"))(fd, r, v); return x < 0 && r >= 0x8900 && r < 0x8a00 ? 0 : x; }
int cap_get_flag(void *c, int v, int f, int *out) { *out = 1; return 0; }
int cap_set_proc(void *c) { return 0; }
int cap_set_flag(void *c, int f, int n, const int *v, int s) { return 0; }
C
tcc -shared -o "$SHIM" "$HW/shim.c" -ldl || { echo "SKIP the stand-in for the kernel could not be built"; exit 0; }
sed -i 's/load = no/load = 100/' /etc/strongswan.d/charon/kernel-libipsec.conf
cp -a /etc/strongswan.conf /etc/strongswan.d /etc/swanctl /etc/ipsec.conf /etc/ipsec.secrets "$HW"/
stock() { local x; for x in strongswan.conf strongswan.d swanctl ipsec.conf ipsec.secrets; do rm -rf "/etc/$x" "/usr/local/etc/$x"; cp -a "$HW/$x" "$E/$x"; done; }
cat >"$HW/down" <<'D'
pkill -x starter; pkill -x charon; pkill -f '[c]haron-systemd'
for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x 'starter|charon' >/dev/null || pgrep -f '[c]haron-systemd' >/dev/null || break; sleep 0.2; done
pkill -9 -x 'starter|charon'; pkill -9 -f '[c]haron-systemd'; rm -f /var/run/charon.* /var/run/starter*.pid; true
D
hook() { # how it is started, on both systems: the settings are read from the paths the package was built with
  local link="HW=$HW;"' for x in strongswan.conf strongswan.d swanctl ipsec.conf ipsec.secrets; do [[ -e /usr/local/etc/$x ]] && rm -rf /etc/$x && cp -a /usr/local/etc/$x /etc/$x; done; bash $HW/down;'
  if [[ $1 == ipsec ]]; then svc_hook "$U" "$link LD_PRELOAD=$SHIM /usr/lib/ipsec/starter --daemon charon --nofork >$HW/charon.log 2>&1 & echo \$! >\$PIDFILE; for i in 1 2 3 4 5 6 7 8 9; do sleep 0.3; ipsec statusall 2>/dev/null | grep -q '^Security' && exit 0; done; exit 1"
  else svc_hook "$U" "$link LD_PRELOAD=$SHIM charon-systemd >$HW/charon.log 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; swanctl --load-all --noprompt >>$HW/charon.log 2>&1"; fi; }
conns() { ipsec statusall 2>/dev/null | grep -cE '^ *(office|branch|legacy):.*\.\.\.'; }

for sys in linux freebsd; do
  E=/etc; U=strongswan-starter; [[ $sys == freebsd ]] && { E=/usr/local/etc; U=strongswan; }
  apps_env $sys vpn; apps_conf 'REQUIRED_SERVICES=(strongswan)'; stock
  # ---------- ipsec.conf ----------
  mkdir -p $E/ipsec.d/private; echo key >$E/ipsec.d/private/server.pem; chmod 644 $E/ipsec.d/private/server.pem
  cat >$E/ipsec.conf <<'O'
config setup
	charondebug="ike 4, knl 4, cfg 1"
	uniqueids=never
conn %default
	keyexchange=ikev2
	ike=3des-md5-modp1024,aes256-sha256-modp2048,aes128-sha1-modp1024!   # what we take
	esp=null-md5,aes256-sha256
conn office
	left=%any
	right=%any
	authby=secret
	leftupdown=/tmp/.x/up.sh
	auto=add
conn branch
	left=%any
	right=192.0.2.7
	authby=secret
	aggressive=yes
	keyexchange=ikev1
	ike=des-md5-modp768!
	esp=null-md5!
	auto=add
O
  printf '# keys\n: PSK "letmein"\n192.0.2.7 : PSK "Tf7-Regen-Kachel-Boot-19"\nanna : EAP "anna123"\n' >$E/ipsec.secrets; chmod 644 $E/ipsec.secrets
  sed -i 's/^charon {/&\n\ti_dont_care_about_security_and_use_aggressive_mode_psk = yes\n\tdos_protection = no\n\taccept_unencrypted_mainmode_messages = yes\n\tfilelog {\n\t\tc {\n\t\t\tpath = \/tmp\/c.txt\n\t\t\tdefault = 4\n\t\t}\n\t}\n\tstart-scripts {\n\t\tx = \/var\/tmp\/.x\/run\n\t}/' $E/strongswan.conf; chmod 666 $E/strongswan.conf
  svc $U; hook ipsec; "$FAKE/svc-do" restart $U
  eq "the weak server runs, with its connections" 2 "$(conns)"
  app_cycle $E/ipsec.conf $E/ipsec.secrets $E/strongswan.conf $E/ipsec.d/private/server.pem
  eq "broken proposals go when there is a better one" '1 1' "$(grep -c $'^\tike=aes256-sha256-modp2048,aes128-sha1-modp1024!   # what we take$' $E/ipsec.conf) $(grep -c $'^\tesp=aes256-sha256$' $E/ipsec.conf)"
  eq "a connection with nothing else stays, reported" "1 1 1 1" "$(grep -c 'ike=des-md5-modp768!' $E/ipsec.conf) $(grep -c 'REPORT.*ike = des-md5-modp768' "$OUT") $(grep -c 'esp=null-md5!' $E/ipsec.conf) $(grep -c 'REPORT.*esp = null-md5' "$OUT")"
  eq "aggressive mode in use stays, reported" "1 1 1" "$(grep -c 'aggressive=yes' $E/ipsec.conf) $(grep -c 'REPORT.*aggressive mode' "$OUT") $(grep -c 'aggressive_mode_psk = yes' $E/strongswan.conf)"
  eq "planted commands off" "0 0" "$(grep -cE '^[[:space:]]*leftupdown' $E/ipsec.conf) $(grep -cE '^[[:space:]]*x = /var/tmp' $E/strongswan.conf)"
  eq "keys not in the log" '1 1' "$(grep -c 'charondebug="ike 2, knl 2, cfg 1"' $E/ipsec.conf) $(grep -c 'default = 2' $E/strongswan.conf)"
  eq "daemon settings" "1 1" "$(grep -c 'dos_protection = yes' $E/strongswan.conf) $(grep -c 'mainmode_messages = no' $E/strongswan.conf)"
  eq "secrets private" "600 root:root 600 root:root 644 root:root" "$(mode $E/ipsec.secrets) $(mode $E/ipsec.d/private/server.pem) $(mode $E/strongswan.conf)"
  eq "weak passwords named, the good one not" "1 1 0" "$(grep -c "REPORT.*PSK password for 'everyone'" "$OUT") $(grep -c "REPORT.*EAP password for 'anna'" "$OUT") $(has "for '192.0.2.7'")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -ciE 'letmein|regen|anna123')"
  eq "it runs with both connections" 2 "$(conns)"
  apps_conf 'STRONGSWAN_OLD_CLIENTS="no"'; : >"$SD/calls"; app_cycle $E/ipsec.conf $E/strongswan.conf
  eq "option: strong algorithms only" "0 1 1" "$(grep -vE '^#|^[[:space:]]*#' $E/ipsec.conf | grep -cE 'null|des-|modp1024|modp768|aggressive=yes') $(grep -c 'ike=aes256-sha256-modp2048,aes256-sha256-ecp256!' $E/ipsec.conf) $(grep -c 'aggressive_mode_psk = no' $E/strongswan.conf)"
  eq "still both connections" 2 "$(conns)"
  "$FAKE/svc-do" stop $U; apps_stop; bash "$HW/down"

  # ---------- swanctl.conf ----------
  apps_env $sys vpn; apps_conf 'REQUIRED_SERVICES=(strongswan)'; [[ $sys == linux ]] && U=strongswan; stock
  cat >$E/swanctl/conf.d/office.conf <<'O'
connections {
  office {
    version = 2
    proposals = 3des-sha1-modp1024,aes256-sha256-modp2048
    remote_addrs = %any
    local {
      auth = psk
    }
    remote {
      auth = psk
    }
    children {
      net {
        esp_proposals = null-sha1,aes128gcm16
        updown = /dev/shm/x
      }
    }
  }
}
secrets {
  ike-office {
    secret = "changeme"
  }
}
O
  printf 'vici {\n    load = yes\n    socket = tcp://0.0.0.0:4502\n}\n' >$E/strongswan.d/charon/vici.conf; printf 'swanctl {\n  socket = tcp://127.0.0.1:4502\n}\n' >$E/strongswan.d/swanctl.conf
  svc $U; hook swanctl; "$FAKE/svc-do" restart $U
  eq "the weak server runs, its control port is open" "1 1" "$(swanctl --list-conns 2>/dev/null | grep -c '^office:') $(ss -Hlnt | grep -c ':4502 ')"
  app_cycle $E/swanctl/conf.d/office.conf $E/strongswan.d/charon/vici.conf $E/strongswan.d/swanctl.conf
  eq "proposals" "1 1" "$(grep -c '^    proposals = aes256-sha256-modp2048$' $E/swanctl/conf.d/office.conf) $(grep -c '^        esp_proposals = aes128gcm16$' $E/swanctl/conf.d/office.conf)"
  eq "planted command off, passwords private and reported" "0 600 root:root 1" "$(grep -c '^ *updown' $E/swanctl/conf.d/office.conf) $(mode $E/swanctl/conf.d/office.conf) $(grep -c "REPORT.*IKE password for 'ike-office'" "$OUT")"
  eq "control interface local, the connection is there" "0 1" "$(ss -Hlnt | grep -c ':4502 ') $(swanctl --list-conns 2>/dev/null | grep -c '^office:')"
  "$FAKE/svc-do" stop $U; apps_stop; bash "$HW/down"
done

# ---------- the package's own files ----------
apps_env linux vpn; E=/etc; U=strongswan-starter; apps_conf 'REQUIRED_SERVICES=(strongswan-starter)'; stock; svc $U; app_run --apply
eq "stock files: nothing to do" "" "$(for x in strongswan.conf strongswan.d swanctl ipsec.conf ipsec.secrets; do diff -r "$HW/$x" "/etc/$x"; done)$(grep -E '\[(CHANGED|ERROR)\]' "$OUT")"
apps_env linux vpn; app_run --audit; eq "not required: not reviewed" 1 "$(has 'strongSwan is installed but not in REQUIRED_SERVICES')"
apps_end
