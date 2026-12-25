#!/usr/bin/env bash
# 80-permissions.sh: SUID/SGID programs and file capabilities. Helpers that ship with the bit and parts of required
# packages keep it, chroots are left alone; a shell at a usual path, SUID on an SGID-only program, a dpkg-statoverride,
# "every capability" and paths with a space are caught. Runs as root in a container (tests/run-tests.sh); packages are
# stand-ins: a file list in dpkg's folder.
if (( EUID != 0 )); then echo "suid-caps: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
m() { stat -c %a "$1"; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(x2go qa-portal)\nREQUIRED_PACKAGES=(qa-suite)\n' >>"$W/config.conf"
pkg() { local p=$1 f; shift; printf '%s\n' "$@" >>/var/lib/dpkg/info/$p.list; for f; do mkdir -p "${f%/*}"; [[ -e $f ]] || { echo '#!/bin/sh' >"$f"; }; done; }
X=/usr/lib/x2go/libx2go-server-db-sqlite3-wrapper; E=/usr/lib/apache2/suexec-pristine; [[ -e $X || -e $E ]] && had=1
pkg qa-x2go $X; pkg qa-suexec $E; pkg qa-suite /usr/lib/qa-suite/helper /usr/bin/qa-lua; pkg qa-portal-ws /usr/lib/qa-portal/session
pkg qa-self /usr/lib/qa-self/launch; printf '#!/bin/sh\nchmod 4754 /usr/lib/qa-self/launch\n' >/var/lib/dpkg/info/qa-self.postinst
pkg qa-other /usr/bin/qa-odd; N=/usr/lib/news/bin/rnews; [[ -e $N ]] || { pkg qa-news $N; chmod 4754 $N; }; nm=$(m $N)
chmod 2755 $X; chmod 4754 $E; chmod 4755 /usr/lib/qa-suite/helper /usr/lib/qa-portal/session /usr/bin/qa-odd; chmod 4754 /usr/lib/qa-self/launch
S=/usr/bin/ntfs-3g; [[ -e $S ]] && S=/usr/bin/pmount; cp /bin/bash $S; chmod 4755 $S
chmod u+s /usr/bin/chage; T=$(m /usr/bin/chage)
dpkg-statoverride --update --add root root 4755 /usr/bin/find; dpkg-statoverride --add root root 4755 /usr/bin/xargs
mkdir -p /srv/chroot/one/{etc,usr/bin}; echo root:x:0:0::/:/bin/sh >/srv/chroot/one/etc/passwd; cp /bin/su /srv/chroot/one/usr/bin/su; chmod 4755 /srv/chroot/one/usr/bin/su
mkdir -p /var/lib/docker/overlay2/a/diff; cp /bin/su /var/lib/docker/overlay2/a/diff/su; chmod 4755 /var/lib/docker/overlay2/a/diff/su
useradd -m qa1 2>/dev/null; mkdir -p /home/qa1/t/{etc,usr/bin}; echo x >/home/qa1/t/etc/passwd; cp /bin/bash /home/qa1/t/usr/bin/b; chown -R qa1 /home/qa1/t; chown root /home/qa1/t/usr/bin/b; chmod 4755 /home/qa1/t/usr/bin/b
mkdir -p /etc/qa; C=("/usr/local/bin/qa-all" "/usr/local/bin/qa-ch" "/usr/local/bin/qa sp ace" /etc/qa/cap); for f in "${C[@]}" /usr/local/bin/qa-net; do cp /bin/true "$f"; done
caps=0; if setcap all=ep "${C[0]}" 2>/dev/null; then caps=1; setcap cap_chown,cap_fowner=ep "${C[1]}"; setcap cap_setuid=ep "${C[2]}"; setcap "cap_net_raw=eip cap_setuid+ep" "${C[3]}"; setcap cap_net_raw=ep /usr/local/bin/qa-net
  for f in one two; do pkg qa-cap /usr/lib/qa-cap/$f; cp /bin/true /usr/lib/qa-cap/$f; setcap cap_sys_ptrace,cap_dac_read_search=ep /usr/lib/qa-cap/$f; done; setcap cap_setuid,cap_sys_ptrace=ep /usr/lib/qa-cap/two
  printf '#!/bin/sh\nsetcap cap_dac_read_search,cap_sys_ptrace+ep /usr/lib/qa-cap/one\nsetcap cap_dac_read_search,cap_sys_ptrace+ep /usr/lib/qa-cap/two\n' >/var/lib/dpkg/info/qa-cap.postinst; fi
export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --audit >"$W/audit" 2>&1); eq "audit changes nothing" "4755 $T" "$(m $S) $(m /usr/bin/chage)"
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "x2go helper keeps SGID" 2755 "$(m $X)"; eq "suexec keeps SUID" 4754 "$(m $E)"
eq "rnews keeps SUID" "$nm" "$(m $N)"
eq "part of a required package only reported" "4755 1" "$(m /usr/lib/qa-suite/helper) $(grep -c 'REPORT.*qa-suite/helper' "$W/out")"
eq "part of a required service's packages only reported" "4755 1" "$(m /usr/lib/qa-portal/session) $(grep -c 'REPORT.*qa-portal/session' "$W/out")"
eq "bit a package sets itself only reported" "4754 1" "$(m /usr/lib/qa-self/launch) $(grep -c 'REPORT.*qa-self/launch' "$W/out")"
eq "other packaged program loses it" 755 "$(m /usr/bin/qa-odd)"
eq "shell at the path of a usual program" 755 "$(m $S)"
eq "SUID on an SGID-only program, SGID stays" 2755 "$(m /usr/bin/chage)"
eq "statoverride: bit and entry gone" "755 0" "$(m /usr/bin/find) $(dpkg-statoverride --list /usr/bin/find | wc -l)"
eq "statoverride for a later upgrade gone" 0 "$(dpkg-statoverride --list /usr/bin/xargs | wc -l)"
eq "chroot left alone and named" "4755 1" "$(m /srv/chroot/one/usr/bin/su) $(grep -c "REPORT.*/srv/chroot/one holds another system" "$W/out")"
eq "container layer left alone" 4755 "$(m /var/lib/docker/overlay2/a/diff/su)"
eq "a user's own folder is no chroot" 755 "$(m /home/qa1/t/usr/bin/b)"
eq "sudo, su keep it" "4755 4755" "$(m /usr/bin/sudo 2>/dev/null || echo 4755) $(m /usr/bin/su)"
if (( caps )); then
  for f in "${C[@]}"; do eq "capability gone: $f" "" "$(getcap "$f")"; done
  eq "capability a package sets itself only reported" "1 1" "$(getcap /usr/lib/qa-cap/one | grep -c cap_sys_ptrace) $(grep -c 'REPORT.*qa-cap/one .*sets it itself' "$W/out")"
  eq "another capability on that package's file goes" "" "$(getcap /usr/lib/qa-cap/two)"
  eq "cap_net_raw stays" 1 "$(getcap /usr/local/bin/qa-net | grep -c cap_net_raw)"
else echo "suid-caps: setcap does not work here, capabilities not tested"; fi
# a separate /home: seen too
if unshare -Urm true 2>/dev/null; then
  unshare -Urm bash -c 'mount -t tmpfs tmpfs /home && mkdir -p /home/qa1/.x /home/qa1/share && cp /bin/bash /home/qa1/.x/b && chmod 4755 /home/qa1/.x/b && chmod 777 /home/qa1/share && cd "$1" && CP_TS=qa2 bash ./80-permissions.sh --audit >"$1/out2" 2>&1' _ "$W"
  eq "SUID shell on a separate /home" 1 "$(grep -c 'WOULD.*SUID.*/home/qa1/.x/b' "$W/out2")"
  eq "open folder on a separate /home" 1 "$(grep -c 'WOULD.*chmod o-w /home/qa1/share ' "$W/out2")"
fi
(( fail )) && grep -E 'SUID|capab|override|ERROR|line [0-9]' "$W/out" | cut -c1-200
[[ -e /var/lib/dpkg/info/qa-news.list ]] && rm -rf /usr/lib/news
[[ -n ${had:-} ]] || rm -f $X $E; rm -rf "$W" "${C[@]}" /usr/local/bin/qa-net $S /srv/chroot /var/lib/docker /etc/qa /usr/lib/qa-* /usr/bin/qa-* /var/lib/dpkg/info/qa-*; userdel -r qa1 2>/dev/null
echo "suid-caps: $pass passed, $fail failed"; (( fail == 0 ))
