#!/usr/bin/env bash
# freebsd/tests/test-lib.sh - offline tests of the parsing helpers in freebsd/lib/common.sh. Runs on Linux too:
# only awk/sed/bash are used, every input is a sample file. Usage: bash freebsd/tests/test-lib.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR
trap 'rm -rf "$CP_STATE_DIR"' EXIT
. "$HERE/../lib/common.sh"
T=$CP_STATE_DIR
PASS=0; FAIL=0
eq() { # name expected actual
  if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi
}

# ---------- sh_get / layered_get / sh_set ----------
cat >"$T/defaults" <<'EOF'
sendmail_enable="NO"	# comment
syslogd_flags="-s"
clear_tmp_enable="NO"
EOF
cat >"$T/rc.conf" <<'EOF'
hostname="bsd"
# syslogd_flags="-ss"
syslogd_flags='-s'
sshd_enable=YES
sendmail_enable="YES"
EOF
cat >"$T/rc.conf.local" <<'EOF'
sendmail_enable="NONE"
EOF
eq "sh_get double-quoted" "YES" "$(sh_get "$T/rc.conf" sendmail_enable)"
eq "sh_get single-quoted" "-s" "$(sh_get "$T/rc.conf" syslogd_flags)"
eq "sh_get bare" "YES" "$(sh_get "$T/rc.conf" sshd_enable)"
sh_get "$T/rc.conf" nothing_here >/dev/null; eq "sh_get missing exit" 1 $?
eq "layered last wins" "NONE" "$(layered_get sendmail_enable "$T/defaults" "$T/rc.conf" "$T/rc.conf.local")"
eq "layered from defaults" "NO" "$(layered_get clear_tmp_enable "$T/defaults" "$T/rc.conf" "$T/rc.conf.local")"
out=$(sh_set_stream "$T/rc.conf" syslogd_flags "-ss")
eq "sh_set replaces" 'syslogd_flags="-ss"' "$(grep -v '^#' <<<"$out" | grep syslogd)"
eq "sh_set keeps comment" '# syslogd_flags="-ss"' "$(grep '^#' <<<"$out")"
eq "sh_set appends" 'clear_tmp_enable="YES"' "$(sh_set_stream "$T/rc.conf" clear_tmp_enable YES | tail -1)"
cp "$T/rc.conf" "$T/rc2"; sh_unset "$T/rc2" sendmail_enable
eq "sh_unset" '# disabled by cp scripts: sendmail_enable="YES"' "$(grep sendmail "$T/rc2")"

# ---------- sysctl.conf ----------
cat >"$T/sysctl.conf" <<'EOF'
# security.bsd.see_other_uids=0
security.bsd.see_other_uids = 1
net.inet.tcp.blackhole=0 # planted
EOF
eq "kv_eq_get spaces" 1 "$(kv_eq_get "$T/sysctl.conf" security.bsd.see_other_uids)"
eq "kv_eq_get comment" 0 "$(kv_eq_get "$T/sysctl.conf" net.inet.tcp.blackhole)"
out=$(kv_eq_set_stream "$T/sysctl.conf" security.bsd.see_other_uids 0)
eq "kv_eq_set no blanks" "security.bsd.see_other_uids=0" "$(sed -n 2p <<<"$out")"
eq "kv_eq_set appends" "kern.randompid=1" "$(kv_eq_set_stream "$T/sysctl.conf" kern.randompid 1 | tail -1)"

# ---------- login.conf ----------
cat >"$T/login.conf" <<'EOF'
# comment default:\
default:\
	:passwd_format=md5:\
	:copyright=/etc/COPYRIGHT:\
	:minpasswordlen=6:\
	:umask=022:

standard:\
	:tc=default:
xuser:\
	:minpasswordlen=4:\
	:tc=default:
EOF
eq "logincap_get" md5 "$(logincap_get "$T/login.conf" default passwd_format)"
eq "logincap_get other class" 4 "$(logincap_get "$T/login.conf" xuser minpasswordlen)"
eq "logincap_get absent" "" "$(logincap_get "$T/login.conf" default passwordtime)"
logincap_set_stream "$T/login.conf" default passwd_format sha512 >"$T/lc1"
eq "logincap_set replace" sha512 "$(logincap_get "$T/lc1" default passwd_format)"
eq "logincap_set other class untouched" 4 "$(logincap_get "$T/lc1" xuser minpasswordlen)"
logincap_set_stream "$T/lc1" default passwordtime 90d >"$T/lc2"
eq "logincap_set add" 90d "$(logincap_get "$T/lc2" default passwordtime)"
eq "logincap_set add line" $'default:\\\n\t:passwordtime=90d:\\' "$(sed -n 2,3p "$T/lc2")"
eq "logincap_set keeps umask" 022 "$(logincap_get "$T/lc2" default umask)"
# A user's ~/.login_conf: one "me" record on one line; the loader variable is taken out of setenv.
printf 'me:setenv=LD_PRELOAD=/var/db/.qa/libq.so,EDITOR=vi:lang=en_GB.UTF-8:\n' >"$T/ulc1"
eq "user file setenv read" "LD_PRELOAD=/var/db/.qa/libq.so,EDITOR=vi" "$(logincap_get "$T/ulc1" me setenv)"
logincap_set_stream "$T/ulc1" me setenv "EDITOR=vi" >"$T/ulc2"
eq "user file loader variable dropped" "EDITOR=vi" "$(logincap_get "$T/ulc2" me setenv)"
eq "user file other capability kept" "en_GB.UTF-8" "$(logincap_get "$T/ulc2" me lang)"
printf 'me:\\\n\t:setenv=LD_LIBRARY_PATH=/tmp/.l:\n' >"$T/ulc3"
logincap_set_stream "$T/ulc3" me setenv "" >"$T/ulc4"
eq "user file setenv emptied" "" "$(logincap_get "$T/ulc4" me setenv)"
eq "user file has no loader variable left" 0 "$(grep -c 'LD_' "$T/ulc4")"
eq "logincap_set line count" $(( $(wc -l <"$T/login.conf") + 1 )) "$(wc -l <"$T/lc2")"

# ---------- pkg delete -n output ----------
pkgout='Checking integrity... done (0 conflicting)
Deinstallation has been requested for the following 2 packages (of 0 packages in the universe):

Installed packages to be REMOVED:
	hydra: 9.5_1
	xhydra: 9.5_1

Number of packages to be removed: 2'
eq "pkg_delete_parse new" $'hydra\nxhydra' "$(pkg_delete_parse <<<"$pkgout")"
eq "pkg_delete_parse old" "john" "$(printf 'Installed packages to be REMOVED:\n\tjohn-1.9.0_8\n\nThe operation will free 10 MiB.\n' | pkg_delete_parse)"
eq "pkg_strip_version" "py311-impacket" "$(pkg_strip_version <<<"py311-impacket-0.12.0")"

# ---------- sockstat ----------
ss='USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd        812   4  tcp6   *:22                  *:*
root     sshd        812   5  tcp4   *:22                  *:*
nobody   nc          999   3  tcp4   *:4444                *:*
root     syslogd     600   6  udp4   127.0.0.1:514         *:*'
eq "sockstat_parse rows" 4 "$(sockstat_parse <<<"$ss" | wc -l | tr -d ' ')"
eq "sockstat_parse nc" $'tcp4\t*:4444\tnc\t999\tnobody' "$(sockstat_parse <<<"$ss" | grep nc)"
eq "port_of v4" 4444 "$(port_of '*:4444')"
eq "port_of addr" 514 "$(port_of 127.0.0.1:514)"
eq "port_of v6" 22 "$(port_of '[::]:22')"

# ---------- protected names ----------
REQUIRED_SERVICES=(apache mysql); REQUIRED_PACKAGES=(nmap 'py3*-scapy')
is_protected_pkg nmap; eq "protected required pkg" 0 $?
is_protected_pkg py311-scapy; eq "protected glob pkg" 0 $?
is_protected_pkg ap24-mod_php83 2>/dev/null; eq "protected service pkg" 0 $?
is_protected_pkg mariadb106-server; eq "protected mysql pkg" 0 $?
is_protected_pkg xfce4-panel; eq "protected desktop" 0 $?
is_protected_pkg hydra; eq "hydra not protected" 1 $?
eq "svc_key ssh" sshd "$(svc_key ssh)"; eq "svc_key samba" samba_server "$(svc_key smbd)"
is_protected_service bluefire_engine; eq "engine protected" 0 $?
is_protected_service apache24; eq "apache24 protected via apache" 0 $?
is_protected_path /opt/bluefire/bin/engine; eq "engine path protected" 0 $?

# ---------- master.passwd ----------
cat >"$T/master.passwd" <<'EOF'
root:$6$abc$xyz:0:0::0:0:Charlie &:/root:/bin/sh
toor:*:0:0::0:0:Bourne-again Superuser:/root:
ottilie::1003:1003::0:0:Ottilie:/home/ottilie:/bin/sh
EOF
MASTER_PASSWD=$T/master.passwd
eq "user_hash" '$6$abc$xyz' "$(user_hash root)"
eq "user_hash empty" "" "$(user_hash ottilie)"
hash_locked '*'; eq "toor locked" 0 $?
if command -v openssl >/dev/null; then
  h=$(printf 'secret\n' | openssl passwd -6 -salt saltsalt -stdin)
  printf 'alice:%s:1004:1004::0:0::/home/alice:/bin/sh\n' "$h" >>"$T/master.passwd"
  pw_matches alice secret; eq "pw_matches yes" 0 $?
  pw_matches alice wrong; eq "pw_matches no" 1 $?
fi
pw_matches ottilie ""; eq "pw_matches empty hash" 1 $?
pw_matches toor '*'; eq "pw_matches locked" 1 $?
# an old DES hash is a password somebody can log in with
if command -v python3 >/dev/null && d=$(python3 -W ignore -c 'import crypt; print(crypt.crypt("qwerty", "ab") or "")' 2>/dev/null) && [[ ${#d} == 13 ]]; then
  printf 'dora:%s:1005:1005::0:0::/home/dora:/bin/sh\n' "$d" >>"$T/master.passwd"
  pw_matches dora qwerty; eq "pw_matches DES yes" 0 $?; pw_matches dora other; eq "pw_matches DES no" 1 $?
fi
hash_usable 'abJnggxhB/yWI'; eq "a DES hash is usable" 0 $?
hash_usable '*'; eq "* is not" 1 $?; hash_usable '*LOCKED*abJnggxhB/yWI'; eq "a locked one is not" 1 $?
( mp_install() { cat "$1" >"$MASTER_PASSWD"; rm -f "$1"; }; pwd_mkdb() { :; }; backup_accounts() { :; }
  cp "$T/master.passwd" "$T/mp2"; MASTER_PASSWD=$T/mp2
  master_passwd_drop ghost >/dev/null; echo $? >"$T/r1"; cmp -s "$T/master.passwd" "$T/mp2"; echo $? >>"$T/r1"
  master_passwd_drop ottilie; echo $? >>"$T/r1"; grep -c '^ottilie:' "$T/mp2" >>"$T/r1" )
eq "master_passwd_drop: a name that is not there fails, one that is goes" "1 0 0 0" "$(paste -sd' ' - <"$T/r1")"

# ---------- periodic.conf and loader.conf: every file, blanks around = in loader.conf ----------
mkdir -p "$T/boot/loader.conf.d"; PERIODIC_FILES=("$T/pdef" "$T/pconf" "$T/plocal" "$T/plast"); LDR_FILES=("$T/boot/def" "$T/boot/loader.conf" "$T/boot/loader.conf.d/*.conf" "$T/boot/loader.conf.local")
echo 'daily_output="root"' >"$T/pdef"; echo 'daily_output="/dev/null"' >"$T/plast"
eq "periodic_get: the file read last wins" /dev/null "$(periodic_get daily_output)"
periodic_set daily_output root; eq "periodic_set changes that one too" "root root" "$(periodic_get daily_output) $(sh_get "$T/pconf" daily_output)"
eq "and makes no file that was not there" no "$([[ -e $T/plocal ]] && echo yes || echo no)"
printf 'if_tap_load = "YES"\nautoboot_delay="3"\n' >"$T/boot/loader.conf"; printf 'if_tap_load="YES" # x\n' >"$T/boot/loader.conf.d/a.conf"
eq "loader_get with blanks" YES "$(loader_get if_tap_load)"
loader_set if_tap_load NO; eq "loader_set: every file, one line each" "NO 1 1 3" "$(loader_get if_tap_load) $(grep -c if_tap "$T/boot/loader.conf") $(grep -c if_tap "$T/boot/loader.conf.d/a.conf") $(loader_get autoboot_delay)"

# ---------- backup_file clears immutable flags before an edit ----------
( CP_MODE=apply; is_apply() { true; }; CHFLAGS_FIX=yes
  CP_BACKUP=$T/bk; mkdir -p "$CP_BACKUP"; printf 'auth sufficient pam_permit.so\n' >"$T/pamf"
  file_flags() { echo "schg,uarch"; }; chflags() { echo "$*" >"$T/chflags.called"; }; info() { :; }
  backup_file "$T/pamf"; cat "$T/chflags.called" 2>/dev/null ) >/dev/null
eq "backup_file clears schg before an edit" "noschg,nosappnd,nouchg,nouappnd $T/pamf" "$(cat "$T/chflags.called" 2>/dev/null)"
eq "backup_file still copies the file" "auth sufficient pam_permit.so" "$(cat "$T/bk$T/pamf" 2>/dev/null)"
rm -f "$T/chflags.called"
( is_apply() { true; }; CHFLAGS_FIX=no; CP_BACKUP=$T/bk2; mkdir -p "$CP_BACKUP"
  file_flags() { echo "schg"; }; chflags() { echo "$*" >"$T/chflags.called"; }; info() { :; }
  backup_file "$T/pamf" ) >/dev/null
eq "CHFLAGS_FIX=no keeps the flags" "" "$(cat "$T/chflags.called" 2>/dev/null)"
( is_apply() { true; }; CP_BACKUP=$T/bk3; mkdir -p "$CP_BACKUP"
  file_flags() { echo "-"; }; chflags() { echo "$*" >"$T/chflags.called"; }; info() { :; }
  backup_file "$T/pamf" ) >/dev/null
eq "no flags: chflags not run" "" "$(cat "$T/chflags.called" 2>/dev/null)"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
