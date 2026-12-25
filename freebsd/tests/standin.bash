# freebsd/tests/standin.bash - sourced by tests/sh/test-freebsd-*.sh: a throwaway container made to look like FreeBSD to the
# modules (pw, pwd_mkdb, stat -f, sysrc, service, sockstat ...). It proves the logic, not FreeBSD itself.
#   bsd_standin          the stand-in commands, in /sbin (the library puts it first in PATH)
#   bsd_accounts LINE... /etc/master.passwd (and passwd from it); /etc/group gets wheel, operator and one group per account
#   bsd_config LINE...   freebsd/config.conf of the copy under test
#   bsd_run MODULE MODE  runs $W/r/freebsd/MODULE.sh, output in $W/out, exit status 124 when it hangs;
#                       KEEP_STATE=1 keeps /root/cp-state of the run before
# The caller sets REPO and W (a folder of its own).
bsd_sh() { printf '#!/bin/bash\n%s\n' "$2" >"/sbin/$1"; chmod 755 "/sbin/$1"; }
bsd_standin() {
  mkdir -p "$W/svc" /usr/local/etc/sudoers.d /usr/local/etc/pam.d /etc/pam.d /var/cron/tabs /etc/rc.d /usr/local/etc/rc.d /usr/local/sbin /etc/rc.conf.d /etc/ssh/sshd_config.d
  cp -r "$REPO" "$W/r"; rm -rf "$W/r/.git"; : >"$W/pkgfiles"; : >"$W/sockets"; : >"$W/calls"
  bsd_sh uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
  bsd_sh freebsd-version 'echo 15.0-RELEASE'
  bsd_sh stat '[[ $1 == -f ]] || exec /usr/bin/stat "$@"; f=$2; shift 2; [[ -e $1 || -L $1 ]] || exit 1
f=${f//%Lp/$(/usr/bin/stat -c %a "$1")}; f=${f//%Sc/$(/usr/bin/stat -c %z "$1")}; f=${f//%c/$(/usr/bin/stat -c %Z "$1")}; f=${f//%Su/$(/usr/bin/stat -c %U "$1")}; f=${f//%Sf/-}; f=${f//%m/$(/usr/bin/stat -c %Y "$1")}; echo "$f"'
  bsd_sh date '[[ $1 == -r && $2 =~ ^[0-9]+$ ]] && { n=$2; shift 2; exec /usr/bin/date -d "@$n" "$@"; }; exec /usr/bin/date "$@"'
  bsd_sh sysrc 'f=/etc/rc.conf; n=0; while [[ $1 == -* ]]; do case $1 in -f) f=$2; shift ;; -n) n=1 ;; esac; shift; done
if [[ $1 == *=* ]]; then k=${1%%=*}; v=${1#*=}; touch "$f"; grep -v "^$k=" "$f" >"$f.t"; echo "$k=\"$v\"" >>"$f.t"; cat "$f.t" >"$f"; rm -f "$f.t"; echo "$k: -> $v"
else l=$(grep "^$1=" "$f" 2>/dev/null | tail -1); [[ -n $l ]] || exit 1; l=${l#*=}; l=${l#\"}; echo "${l%\"}"; fi'
  bsd_sh service "W=$W"'; echo "service $*" >>"$W/calls"; n=$1; [[ -e /etc/rc.d/$n || -e /usr/local/etc/rc.d/$n ]] || exit 1
case $2 in rcvar) echo "${n}_enable=\"\"" ;; enabled) grep -qi "^${n}_enable=\"*yes" /etc/rc.conf ;; onestatus) [[ -e $W/svc/$n ]] && echo "$n is running as pid $(cat "$W/svc/$n")." ;;
restart) rm -f "$W/svc/$n"; [[ -e $W/norestart ]] && exit 1; touch "$W/svc/$n" ;; start) touch "$W/svc/$n" ;; stop) rm -f "$W/svc/$n" ;; esac'
  bsd_sh pkg "W=$W"'; case $1 in query) [[ $3 == %Fp ]] && cat "$W/pkgfiles" ;; which) grep -qx -- "$3" "$W/pkgfiles" && echo testpkg-1.0 ;; esac; exit 0'
  bsd_sh sockstat "echo 'USER COMMAND PID FD PROTO LOCAL FOREIGN'; cat $W/sockets"
  bsd_sh pkill "echo \"pkill \$*\" >>$W/calls"
  # the real one renames the file it is given to master.passwd
  bsd_sh pwd_mkdb "$(declare -f bsd_passwd)"$'\n[[ $1 == -C ]] && exit 0; [[ ${!#} -ef /etc/master.passwd ]] || mv "${!#}" /etc/master.passwd; bsd_passwd'
  bsd_sh pw "W=$W; $(declare -f bsd_passwd)"'
M=/etc/master.passwd; G=/etc/group; cmd=$1; shift; n=""; del=0; while (( $# )); do case $1 in -n) n=$2; shift ;; -r|-m) [[ $cmd == userdel || $cmd == useradd ]] && del=1 || { op=$1; v=$2; shift; } ;; *) op=$1; v=$2; shift ;; esac; shift; done
echo "pw $cmd $n ${op:-} ${v:-}" >>"$W/calls"
set_() { awk -F: -v OFS=: -v u="$n" -v i="$1" -v v="$2" "\$1==u{\$i=v}{print}" $M >$M.n && mv $M.n $M; bsd_passwd; }
mem() { awk -F: -v OFS=: -v g="$1" -v u="$2" -v how="$3" "(g==\"\"||\$1==g){k=split(\$4,a,\",\");o=\"\";for(i=1;i<=k;i++)if(a[i]!=u&&a[i]!=\"\")o=o (o==\"\"?\"\":\",\") a[i]; if(how==\"add\")o=o (o==\"\"?\"\":\",\") u;\$4=o}{print}" $G >$G.n && cat $G.n >$G; rm -f $G.n; }
case $cmd in
  usershow) grep -q "^$n:" $M ;;
  useradd) echo "$n:*:1999:1999::0:0::/home/$n:/bin/sh" >>$M; bsd_passwd; mkdir -p "/home/$n" ;;
  usermod) case $op in -s) set_ 10 "$v" ;; -p) set_ 6 "$v" ;; -h) read -r p; if [[ $v == - ]]; then set_ 2 "*"; else set_ 2 "$(openssl passwd -6 "$p")"; fi ;; esac ;;
  userdel) l=$(grep "^$n:" $M) || exit 67; IFS=: read -r _ _ uid _ _ _ _ _ home _ <<<"$l"
    if [[ -e /var/cron/tabs/$n ]]; then [[ -t 0 ]] && read -r _; rm -f "/var/cron/tabs/$n"; fi      # crontab -r asks on a terminal
    grep -v "^$n:" $M >$M.n; mv $M.n $M; bsd_passwd; mem "" "$n" del
    (( del )) && [[ -d $home ]] && ! awk -F: "{print \$3}" $M | grep -qx "$uid" && rm -rf "$home"; exit 0 ;;
  groupadd) echo "$n:*:1998:" >>$G ;;
  groupmod) if [[ $op == -d ]]; then mem "$n" "$v" del; else mem "$n" "$v" add; fi ;;
esac'
  for c in kldstat kldload chflags cap_mkdb pfctl ipfw; do bsd_sh $c "echo \"$c \$*\" >>$W/calls; exit 0"; done
  : >/usr/local/etc/sudoers; rm -f /usr/local/etc/sudoers
}
bsd_passwd() { awk -F: -v OFS=: '!/^#/ {print $1, "*", $3, $4, $8, $9, $10}' /etc/master.passwd >/etc/passwd; }
bsd_hash() { openssl passwd -6 "$1"; }
bsd_accounts() {
  { echo "root:$(bsd_hash rootpw-17):0:0::0:0:Charlie &:/root:/bin/sh"; printf '%s\n' "$@"; echo 'nobody:*:65534:65534::0:0:Unprivileged user:/nonexistent:/usr/sbin/nologin'; echo 'sshd:*:22:22::0:0:Secure Shell Daemon:/var/empty:/usr/sbin/nologin'; } >/etc/master.passwd
  bsd_passwd; { printf 'wheel:*:0:root\noperator:*:5:root\n'; awk -F: '$1 != "root" && $4 != 0 {print $1 ":*:" $4 ":"}' /etc/master.passwd; } >/etc/group
  local h; while read -r h; do [[ $h == /home/* ]] && mkdir -p "$h"; done < <(awk -F: '{print $6}' /etc/passwd)
}
bsd_config() { { grep -v '^CURRENT_USER=\|^FORENSICS_DONE=\|^AUTHORIZED_' "$REPO/freebsd/config.conf.example"; printf '%s\n' 'FORENSICS_DONE="yes"' "$@"; } >"$W/r/freebsd/config.conf"; }
bsd_run() { [[ -n ${KEEP_STATE:-} ]] || rm -rf "$W/state"; mkdir -p "$W/state"; ( cd "$W/r/freebsd" && env -u SUDO_USER CP_STATE_DIR="$W/state" CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 90 bash "./$1.sh" "--$2" </dev/null >"$W/out" 2>&1 ); local rc=$?; sed 's/\x1b\[[0-9;]*m//g' -i "$W/out"; return $rc; }
