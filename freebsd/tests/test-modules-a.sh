#!/usr/bin/env bash
# freebsd/tests/test-modules-a.sh - offline tests of the parsing helpers used by modules 10-50
# (freebsd/lib/pam.sh, freebsd/lib/pf.sh, the doas.conf editor in 10-users.sh). Usage: bash freebsd/tests/test-modules-a.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR
trap 'rm -rf "$CP_STATE_DIR"' EXIT
. "$HERE/../lib/common.sh"
. "$HERE/../lib/pam.sh"
. "$HERE/../lib/pf.sh"
T=$CP_STATE_DIR
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }

# ---------- pam_passwdqc ----------
cat >"$T/passwd" <<'EOF'
#
# PAM configuration for the "passwd" service
#

# passwd(1) does not use the auth, account or session services.

# password
#password	requisite	pam_passwdqc.so		enforce=users
password	required	pam_unix.so		no_warn try_first_pass nullok
EOF
want=$(passwdqc_line 12 yes)
eq "passwdqc_line" $'password\trequisite\tpam_passwdqc.so\tmin=disabled,disabled,disabled,12,12 similar=deny retry=3 enforce=everyone' "$want"
passwdqc_stream "$T/passwd" "$want" >"$T/p1"
eq "passwdqc replaces commented" "$want" "$(sed -n 8p "$T/p1")"
eq "passwdqc same length" "$(wc -l <"$T/passwd")" "$(wc -l <"$T/p1")"
eq "passwdqc current" "password requisite pam_passwdqc.so min=disabled,disabled,disabled,12,12 similar=deny retry=3 enforce=everyone" "$(passwdqc_current "$T/p1")"
pam_sane "$T/p1"; eq "pam_sane after edit" 0 $?
# FreeBSD /etc/pam.d/login has no pam_unix.so of its own: it gets it through an OpenPAM include
printf 'auth\t\tinclude\t\tsystem\n# disabled by cp scripts: auth optional pam_exec.so /x\naccount\t\tinclude\t\tsystem\n' >"$T/login"
pam_sane "$T/login"; eq "pam_sane accepts OpenPAM include" 0 $?
printf 'auth\t\toptional\tpam_exec.so /x\n' >"$T/login2"
pam_sane "$T/login2"; eq "pam_sane refuses a file with no pam_unix and no include" 1 $?
grep -v passwdqc "$T/passwd" >"$T/p2"; passwdqc_stream "$T/p2" "$want" >"$T/p3"
eq "passwdqc inserted before pam_unix" "$want" "$(grep -B1 pam_unix "$T/p3" | head -1)"
printf 'password requisite pam_passwdqc.so enforce=users\npassword requisite pam_passwdqc.so min=1\npassword required pam_unix.so\n' >"$T/p4"
eq "passwdqc dedups active" 1 "$(passwdqc_stream "$T/p4" "$want" | grep -c passwdqc)"
sed -E "$NULLOK_SED" "$T/passwd" >"$T/p5"
eq "nullok removed" $'password\trequired\tpam_unix.so\t\tno_warn try_first_pass' "$(grep '^password' "$T/p5")"
printf 'auth\trequired\tpam_unix.so\tno_warn try_first_pass nullok\n' | sed -E "$NULLOK_SED" >"$T/p6"
eq "nullok at end" $'auth\trequired\tpam_unix.so\tno_warn try_first_pass' "$(cat "$T/p6")"

# ---------- login.conf ----------
printf 'default:\\\n\t:passwd_format=sha512:\\\n\t:umask=022:\n\nstandard|Standard class:\\\n\t:tc=default:\nxuser:\\\n\t:tc=default:\n' >"$T/lc"
eq "logincap_classes" $'default\nstandard\nxuser' "$(logincap_classes "$T/lc")"
eq "logincap_days d" 90 "$(logincap_days 90d)"; eq "logincap_days w" 14 "$(logincap_days 2w)"
# login.conf path: temp, relative and other-writable directories dropped; the rest kept in order
mkdir -p "$T/ww"; chmod 777 "$T/ww"
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
eq "login path: /var/tmp dropped" "/sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin" \
  "$(login_path_clean "/var/tmp/.tools/bin /sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin")"
eq "login path: relative and /tmp dropped" "/bin /usr/bin" "$(login_path_clean ". /bin bin /tmp/x /usr/bin")"
eq "login path: world-writable dir dropped" "/bin" "$(login_path_clean "$T/ww /bin")"
eq "login path: stock kept" "/sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin" \
  "$(login_path_clean "/sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin")"
printf 'default:\\\n\t:path=/var/tmp/.m/bin /sbin /bin ~/bin:\\\n\t:umask=022:\n' > "$T/lcp"
eq "login path: logincap_get with spaces" "/var/tmp/.m/bin /sbin /bin ~/bin" "$(logincap_get "$T/lcp" default path)"
eq "login path: set keeps spaces" "/sbin /bin ~/bin" "$(logincap_set_stream "$T/lcp" default path "/sbin /bin ~/bin" > "$T/lcp2"; logincap_get "$T/lcp2" default path)"
eq "logincap_days s" 1 "$(logincap_days 86400)"; eq "logincap_days bad" "" "$(logincap_days 3h)"

# ---------- pf ----------
pf_conf_text "22 80 443" "53" >"$T/pf.conf"
eq "pf macro" 'tcp_in = "{ 22, 80, 443 }"' "$(grep '^tcp_in' "$T/pf.conf")"
an=$(pf_inbound "$T/pf.conf")
eq "pf_inbound own ruleset" $'BLOCK\nPORT 22\nPORT 443\nPORT 53\nPORT 80' "$an"
pf_conf_text "" "" >"$T/pf2.conf"
eq "pf no ports: no tcp pass" 0 "$(grep -c 'tcp_in' "$T/pf2.conf")"
cat >"$T/pf3.conf" <<'EOF'
ext_if = "em0"
svc = "{ ssh, telnet }"
set skip on lo0
pass in on $ext_if proto tcp to port $svc   # planted
pass in quick on em0 proto tcp from any to any port = 4444
pass out all keep state
EOF
eq "pf_inbound planted" $'PORT 4444\nPORT ssh\nPORT telnet' "$(pf_inbound "$T/pf3.conf")"
printf 'pass all\n' >"$T/pf4.conf"; eq "pf_inbound pass all" ANY "$(pf_inbound "$T/pf4.conf")"
eq "port_number name" 23 "$(port_number telnet)"; eq "port_number num" 4444 "$(port_number 4444)"
SSH_PORTS="22 2222"; eq "svc_ports ssh" $'22/tcp\n2222/tcp' "$(svc_ports ssh)"; unset SSH_PORTS
eq "svc_ports samba" $'139/tcp\n445/tcp\n137/udp\n138/udp' "$(svc_ports samba)"
eq "svc_ports dovecot: IMAPS only" "993/tcp" "$(svc_ports dovecot)"
eq "svc_ports smtpd (OpenSMTPD): SMTP" $'25/tcp\n587/tcp' "$(svc_ports smtpd)"
eq "svc_ports telnet (from inetd), rsync" "23/tcp 873/tcp" "$(svc_ports telnet) $(svc_ports rsyncd)"
np() { ( rc_get() { [[ $1 == "$K" ]] && echo "$V"; }; svc_ports nfs | paste -sd' ' - ); }
eq "svc_ports nfs" "2049/tcp 111/tcp 111/udp" "$(K='' V='' np)"
eq "svc_ports nfs with a fixed mountd port" "2049/tcp 111/tcp 111/udp 635/tcp 635/udp" "$(K=mountd_flags V='-r -S -p 635' np)"
eq "svc_ports nfs, version 4 only" "2049/tcp" "$(K=nfsv4_server_only V=YES np)"
eq "usual_live: a running ngIRCd keeps only the port it listens on" "6667/tcp" "$( listeners() { printf 'tcp4\t*:6667\tngircd\t88\tirc\n'; }; usual_live ngircd 6667/tcp 6697/tcp | paste -sd' ')"
eq "usual_live: not listening at all keeps every stock port" "6667/tcp 6697/tcp" "$( listeners() { :; }; usual_live ngircd 6667/tcp 6697/tcp | paste -sd' ')"
eq "usual_live: UDP and ranges stay" "1883/tcp 655/udp 5900:5909/tcp" "$( listeners() { printf 'tcp4\t*:1883\tmosquitto\t88\troot\n'; }; usual_live mosquitto 1883/tcp 8883/tcp 655/udp 5900:5909/tcp | paste -sd' ')"
eq "svc_listen: rsync answers for rsyncd" 1873 "$( listeners() { printf 'tcp4\t*:1873\trsync\t88\troot\ntcp4\t127.0.0.1:99\trsync\t88\troot\n'; }; svc_listen rsyncd)"
eq "svc_packages smtpd keeps the opensmtpd package" "opensmtpd" "$(svc_packages smtpd)"

# ---------- doas editor (function body taken from 10-users.sh) ----------
eval "$(sed -n '/^doas_edit_stream() {/,/^}/p' "$HERE/../10-users.sh")"
cat >"$T/doas.conf" <<'EOF'
# doas
permit nopass :wheel
permit keepenv persist wren as root
permit nopass ferris
permit :staff
deny dagny
permit setenv { PATH=/bin } corin cmd /sbin/reboot
EOF
out=$(doas_edit_stream "$T/doas.conf" "wren corin")
eq "doas :wheel nopass dropped" "permit :wheel" "$(sed -n 2p <<<"$out")"
eq "doas admin keepenv dropped" "permit persist wren as root" "$(sed -n 3p <<<"$out")"
eq "doas non-admin commented" "# disabled by cp scripts: permit nopass ferris" "$(sed -n 4p <<<"$out")"
eq "doas other group commented" "# disabled by cp scripts: permit :staff" "$(sed -n 5p <<<"$out")"
eq "doas deny kept" "deny dagny" "$(sed -n 6p <<<"$out")"
eq "doas setenv kept" "permit setenv { PATH=/bin } corin cmd /sbin/reboot" "$(sed -n 7p <<<"$out")"
cat >"$T/doas2.conf" <<'EOF'
permit setenv { LD_PRELOAD } :wheel
permit setenv { -ENV PATH=/bin LD_LIBRARY_PATH } corin
permit setenv { PYTHONPATH=/tmp/x } wren cmd /usr/local/bin/backup
EOF
out=$(doas_edit_stream "$T/doas2.conf" "wren corin")
eq "doas setenv with only LD_PRELOAD: block dropped" "permit :wheel" "$(sed -n 1p <<<"$out")"
eq "doas setenv: loader variables dropped, others kept" "permit setenv { -ENV PATH=/bin } corin" "$(sed -n 2p <<<"$out")"
eq "doas setenv: PYTHONPATH dropped, cmd kept" "permit wren cmd /usr/local/bin/backup" "$(sed -n 3p <<<"$out")"

# ---------- pure-ftpd.conf ----------
cat >"$T/pf.conf" <<'EOF'
# Pure-FTPd
ChrootEveryone              no
NoAnonymous                 no
MinUID                      0
AllowUserFXP                yes
Umask                       000:000
MaxClientsNumber            20
AntiWarez                   no
EOF
out=$(pureftpd_conf_stream "$T/pf.conf")
g() { awk -v k="$1" '$1 == k { print $2 }' <<<"$out"; }
eq "pure-ftpd ChrootEveryone" yes "$(g ChrootEveryone)"
eq "pure-ftpd NoAnonymous" yes "$(g NoAnonymous)"
eq "pure-ftpd MinUID raised" 1000 "$(g MinUID)"
eq "pure-ftpd AllowUserFXP" no "$(g AllowUserFXP)"
eq "pure-ftpd Umask" 133:022 "$(g Umask)"
eq "pure-ftpd other line kept" 20 "$(g MaxClientsNumber)"
eq "pure-ftpd missing keys added" "yes yes no" "$(g ProhibitDotFilesWrite) $(g CustomerProof) $(g AllowAnonymousFXP)"
eq "pure-ftpd comment kept" "# Pure-FTPd" "$(sed -n 1p <<<"$out")"
eq "pure-ftpd anonymous kept when the README keeps it" no "$(pureftpd_conf_stream "$T/pf.conf" yes | awk '$1 == "NoAnonymous" { print $2 }')"
eq "pure-ftpd anonymous users only read, unless the README says more" "yes no|" "$(pureftpd_conf_stream "$T/pf.conf" yes | awk '$1 ~ /^AnonymousCan/ { printf "%s%s", s, $2; s = " " }')|$(pureftpd_conf_stream "$T/pf.conf" yes yes | awk '$1 ~ /^AnonymousCan/')"
printf 'Umask 177:077\nMinUID 1001\n' >"$T/pf2.conf"
eq "pure-ftpd tighter umask and higher MinUID stay" "Umask 177:077|MinUID 1001" "$(pureftpd_conf_stream "$T/pf2.conf" | sed -n '1p;2p' | paste -sd'|')"
eq "pure-ftpd second pass changes nothing" "$out" "$(printf '%s\n' "$out" >"$T/pf3.conf"; pureftpd_conf_stream "$T/pf3.conf")"

# ---------- cupsd.conf Browsing ----------
printf 'LogLevel warn\nbrowsing On\nListen localhost:631\n' >"$T/cupsd1"
eq "cups Browsing replaced (any case)" $'LogLevel warn\nBrowsing No\nListen localhost:631' "$(cups_browsing_stream "$T/cupsd1" No)"
printf 'LogLevel warn\n' >"$T/cupsd2"
eq "cups Browsing appended" $'LogLevel warn\nBrowsing Yes' "$(cups_browsing_stream "$T/cupsd2" Yes)"

# ---------- syslog.conf pipes ----------
printf '%s\n' '# |exec /usr/bin/logger comment' $'*.err;kern.warning\t/dev/console' $'*.*\t\t\t|exec /usr/local/libexec/relay -q' $'auth.info\t| /usr/bin/x' $'mail.*\t/var/log/maillog' >"$T/syslog"
eq "syslog pipes found" $'3\t/usr/local/libexec/relay\n4\t/usr/bin/x' "$(syslog_pipes "$T/syslog")"
eq "syslog pipe commented" $'# disabled by cp scripts (pipe to an unknown program): *.*\t\t\t|exec /usr/local/libexec/relay -q' "$(syslog_pipe_comment "$T/syslog" 3 | sed -n 3p)"
eq "other lines kept" $'auth.info\t| /usr/bin/x' "$(syslog_pipe_comment "$T/syslog" 3 | sed -n 4p)"

# ---------- devfs lines that open root-only devices (80-permissions.sh DEVFS_RE) ----------
eval "$(grep -E "^DEVFS_RE=" "$HERE/../80-permissions.sh")"
for l in 'perm bpf* 0666' $'perm\tbpf0\t0644' "add path 'bpf*' mode 0666" 'perm mem 0644'; do
  grep -qE "$DEVFS_RE" <<<"$l"; eq "devfs opens: $l" 0 $?
done
for l in 'perm bpf 0600' 'own bpf root:network' 'perm mem 0640' "add path 'bpf*' mode 0600 group network" 'perm ttyv0 0666' '# perm bpf 0666'; do
  [[ $l == \#* ]] && continue
  grep -qE "$DEVFS_RE" <<<"$l"; eq "devfs leaves: $l" 1 $?
done

# ---------- pam_permit_off (20-passwords-pam.sh) ----------
eval "$(awk '/^pam_permit_off\(\) \{/ {on=1} on {print} on && /^}$/ {exit}' "$HERE/../20-passwords-pam.sh")"
printf 'auth\t\tsufficient\tpam_permit.so\naccount\t\trequired\tpam_unix.so\n' >"$T/pp1"
pam_permit_off "$T/pp1"; eq "pam_permit_off: only auth line -> written" 0 $?
eq "pam_permit_off: pam_permit commented" 1 "$(grep -c '^# disabled by cp scripts: auth' "$T/pp1")"
eq "pam_permit_off: pam_unix password check in its place" 1 "$(grep -cE '^auth[[:space:]]+required[[:space:]]+pam_unix\.so' "$T/pp1")"
printf 'auth\t\tsufficient\tpam_permit.so\nauth\t\tinclude\t\tsystem\n' >"$T/pp2"
pam_permit_off "$T/pp2"
eq "pam_permit_off: another auth line -> nothing added" 0 "$(grep -c 'pam_unix' "$T/pp2")"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
