#!/usr/bin/env bash
# freebsd/tests/test-required-names.sh - what the config's names protect (freebsd/lib/common.sh): service spellings, what a required
# service needs, services inetd starts, package names, and the openssh-portable package's sshd.
# Offline, on sample files. Usage: bash freebsd/tests/test-required-names.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; T=$CP_STATE_DIR
trap 'rm -rf "$T"' EXIT
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
kept() { local s o=""; for s; do is_protected_service "$s" && o+="$s "; done; echo "${o% }"; }
pkgs() { local s o=""; for s; do is_protected_pkg "$s" && o+="$s "; done; echo "${o% }"; }
SCRIPTS="nfsd ftpd inetd"; svc_script() { [[ " $SCRIPTS " == *" $1 "* ]] && echo "/etc/rc.d/$1"; }
INETD_CONF=$T/inetd.conf
printf '#ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -l\ntftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -l -s /tftpboot\n' >"$INETD_CONF"

# ---------- services ----------
eq "spellings" "pure-ftpd nfsd isc-dhcpd smtpd tftpd redis snmpd" "$(for s in pureftpd nfs dhcpd OpenSMTPD tftp redis-server snmp; do svc_key "$s"; done | tr '\n' ' ' | sed 's/ $//')"
# a README's word, a package's name with its version, "-" for "_": all are the one script that is here
H=" slapd php_fpm rsyncd chronyd zabbix_agentd avahi-daemon tomcat101 transmission deluged vncserver local_unbound clamav_clamd "; _svc_has() { [[ $H == *" $1 "* ]]; }
eq "names of packages and READMEs" "rsyncd slapd slapd mysql-server mysql-server samba_server named postgresql radiusd isc-dhcpd php_fpm php_fpm" \
  "$(for s in rsync OpenLDAP openldap26-server mysql84-server mariadb1011-server samba420 bind918 postgresql17-server freeradius3 isc-dhcp44-server php-fpm php84-fpm; do svc_key "$s"; done | paste -sd' ' -)"
eq "names by the scripts here" "chronyd zabbix_agentd zabbix_agentd avahi-daemon transmission deluged vncserver local_unbound clamav_clamd nosuch" "$(for s in chrony zabbix-agent zabbix_agent avahi transmission-daemon deluge tigervnc unbound clamav nosuch; do svc_key "$s"; done | paste -sd' ' -)"
REQUIRED_SERVICES=(rsync php-fpm); eq "a required rsync keeps rsyncd" "rsyncd php_fpm" "$(kept rsyncd php_fpm slapd)"
REQUIRED_SERVICES=(nfs)
eq "an NFS server keeps what it needs" "nfsd rpcbind mountd statd lockd" "$(kept nfsd rpcbind mountd statd lockd ypserv inetd)"
REQUIRED_SERVICES=(ypserv); eq "ypserv keeps rpcbind" "rpcbind" "$(kept rpcbind mountd)"
REQUIRED_SERVICES=(xrdp); eq "xrdp keeps its session manager" "xrdp xrdp-sesman" "$(kept xrdp xrdp-sesman rpcbind)"
REQUIRED_SERVICES=(sshd); eq "sshd alone needs none of them" "" "$(kept rpcbind mountd inetd)"
REQUIRED_SERVICES=(tftpd); eq "tftpd from inetd keeps inetd" "inetd" "$(kept inetd rpcbind)"
REQUIRED_SERVICES=(ftpd); eq "the ftp line of inetd.conf is off" "" "$(kept inetd)"
sed -i.b 's/^#ftp/ftp/' "$INETD_CONF"; eq "ftpd from inetd keeps inetd" "inetd" "$(kept inetd)"

H+=" mumble_server musicpd saned snapserver pdns_recursor milter-opendkim sa-spamd munin-node "
eq "names of chat, media, name and mail servers" "mumble_server musicpd saned netatalk snapserver 3proxy pdns_recursor dnscrypt-proxy conserver vnstat milter-opendkim sa-spamd exim nrpe munin-node nghttpx firebird" \
  "$(for s in mumble-server mpd sane-backends netatalk3 snapcast threeproxy powerdns-recursor dnscrypt-proxy2 conserver-com vnstatd opendkim SpamAssassin exim4 nagios-nrpe-server munin nghttp2 firebird40-server; do svc_key "$s"; done | paste -sd' ' -)"
H=" murmur mpd spamd munin "; eq "... older script names" "murmur mpd spamd munin" "$(for s in mumble mpd spamassassin munin-node; do svc_key "$s"; done | paste -sd' ' -)"
# ---------- packages ----------
REQUIRED_SERVICES=(sshd telnetd transmission pureftpd snmpd); REQUIRED_PACKAGES=(Nmap)
eq "packages kept" "nmap freebsd-telnetd transmission-daemon pure-ftpd net-snmp" "$(pkgs nmap freebsd-telnetd transmission-daemon pure-ftpd net-snmp hydra x11vnc)"
REQUIRED_PACKAGES=()
REQUIRED_SERVICES=(dhcpd tftp); eq "either DHCP server, either TFTP server" "isc-dhcp44-server dhcpd tftp-hpa" "$(pkgs isc-dhcp44-server dhcpd tftp-hpa)"
REQUIRED_SERVICES=(InfluxDB); eq "a package named like the README's word" "influxdb" "$(pkgs influxdb redis)"
REQUIRED_SERVICES=(fail2ban radiusd opendkim recursor saned nghttp2 chronyd); P="py311-fail2ban freeradius3 opendkim powerdns-recursor sane-backends nghttp2 chrony"; eq "packages named unlike their scripts" "$P" "$(pkgs $P stunnel)"
REQUIRED_SERVICES=(snmp); eq "snmp without net-snmp is the base agent" "snmpd bsnmpd" "$(kept snmpd bsnmpd)"
SCRIPTS+=" snmpd"; eq "with net-snmp it is not" "snmpd" "$(kept snmpd bsnmpd)"

# ---------- which sshd ----------
RUN=" sshd "; EN=" "; PART=""   # PART: a daemon of it is switched off
service() { case $2 in enabled) [[ $EN == *" $1 "* ]] ;; onestatus) [[ $RUN == *" $1 "* && $PART != *" $1 "* ]] ;; status) [[ $RUN == *" $1 "* || $EN != *" $1 "* ]] ;; rcvar) echo "# $1"; echo "${1}_enable=\"\"" ;; esac; }
SSHD_PORT_BIN=$T/sshd; SSHD_PORT_CONF=$T/sshd_config; EN=" sshd "
eq "base sshd" "sshd sshd_enable" "$(ssh_rcname) $(svc_rcvar sshd)"
printf '#!/bin/sh\n' >"$SSHD_PORT_BIN"; chmod 755 "$SSHD_PORT_BIN"
eq "the package is there, but not enabled" "sshd" "$(ssh_rcname)"
EN=" openssh "; RUN=" openssh "
eq "enabled, but without its config it cannot start" "sshd" "$(ssh_rcname)"
touch "$SSHD_PORT_CONF"
eq "the package's sshd is the one enabled" "openssh openssh_enable $T/sshd $T/sshd_config" "$(ssh_rcname) $(svc_rcvar sshd) $(ssh_prog) $(ssh_conf)"
svc_enabled sshd && svc_running sshd; eq "a required sshd counts as enabled and running" 0 $?
RUN=" "; svc_running sshd; eq "and as stopped when it is" 1 $?
# A script with several daemons (samba_server: nmbd, smbd, winbindd): "onestatus" fails when one that is not turned on is
# not running; "status" looks only at the turned-on ones.
service() { case $2 in enabled) [[ -n $SMB_EN ]] ;; status) [[ -n $SMB_EN && -n $SMBD ]] ;;
  onestatus) [[ -n $SMBD ]] && echo "smbd is running as pid 8"; echo "nmbd is running as pid 7"; echo "winbindd is not running."; return 1 ;; esac; }
SMB_EN=1 SMBD=1; svc_running samba_server; eq "samba_server runs: onestatus fails on winbindd, status says so" 0 $?
SMBD=""; svc_running samba_server; eq "turned on, but smbd is down: stopped" 1 $?
SMB_EN="" SMBD=1; svc_running samba_server; eq "not turned on: a daemon that runs counts as running" 0 $?
service() { case $2 in enabled) return 0 ;; onestatus) echo "winbindd is not running."; return 1 ;; esac; }
svc_running samba_server; eq "nothing runs: stopped" 1 $?

printf '\nrequired-names: %d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
