#!/usr/bin/env bash
# Offline: smb_fix_stream of 110-apps-desktop.sh (SMB1, guests, masks, programs from no package, wide links, LanMan,
# NTLMv1, restrict anonymous, server signing). Run: bash tests/sh/test-samba-conf.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^  smb_bad_progs\(\) \{/ {on=1} on {print} on && /^  }$/ {exit}' "$REPO/110-apps-desktop.sh")"
eval "$(awk '/^  smb_is_dc\(\) \{/ {on=1} on {print} on && /^  }$/ {exit}' "$REPO/110-apps-desktop.sh")"
eval "$(awk '/^  smb_fix_stream\(\) \{/ {on=1} on {print} on && /^  }$/ {exit}' "$REPO/110-apps-desktop.sh")"
declare -F smb_fix_stream >/dev/null || { echo "FAIL smb_fix_stream not found"; exit 1; }
mkdir -p "$T/bin"; printf '#!/bin/sh\n' >"$T/bin/stamp"; printf '#!/bin/sh\n' >"$T/bin/packaged"
is_pkg_file() { [[ $1 == "$T/bin/packaged" ]]; }
cat >"$T/smb.conf" <<C
[global]
   workgroup = HALL
   map to guest = bad user
   lanman auth = yes
   ntlm auth = yes
   server signing = disabled
   username map script = $T/bin/stamp %u
   add user script = $T/bin/packaged %u
[ledgers]
   path = /srv/ledgers
   root preexec = $T/bin/stamp ledger
   preexec = /no/such/program
   wide links = yes
   create mask = 0666
[drop]
   path = /srv/drop
   guest ok = yes
C
SAMBA_GUEST_SHARES=(); SAMBA_SIGNING="mandatory"
out=$(smb_fix_stream "$T/smb.conf")
has() { grep -qF -- "$2" <<<"$out" && eq "$1" yes yes || eq "$1" "a line '$2'" "none"; }
hasnt() { grep -qF -- "$2" <<<"$out" && eq "$1" "no line '$2'" "found" || eq "$1" yes yes; }
has "username map script from no package disabled" "# disabled by cp scripts (program from no package):    username map script"
has "root preexec from no package disabled" "# disabled by cp scripts (program from no package):    root preexec"
has "packaged add user script kept" "   add user script = $T/bin/packaged %u"
has "missing program left alone" "   preexec = /no/such/program"
has "wide links off" "   wide links = no"
has "lanman off" "   lanman auth = no"
has "ntlmv1 off" "   ntlm auth = ntlmv2-only"
has "signing as the README says" "   server signing = mandatory"
has "restrict anonymous added to global" "   restrict anonymous = 2"
has "guest share closed" "   guest ok = no"
has "create mask without others-write" "   create mask = 0664"
eq "restrict anonymous lands in [global]" "[global]" "$(awk '/^\[/ {s=$0} /restrict anonymous = 2/ {print s}' <<<"$out")"
SAMBA_GUEST_SHARES=(drop); SAMBA_SIGNING=""
out=$(smb_fix_stream "$T/smb.conf")
hasnt "with a guest share, no restrict anonymous" "restrict anonymous"
has "signing left alone when SAMBA_SIGNING is empty" "   server signing = disabled"
has "README guest share keeps guests" "   guest ok = yes"

# null passwords, insecure wide links, admin users, smb encrypt, usershares, valid users
cat >"$T/smb2.conf" <<C
[global]
   null passwords = yes
   allow insecure wide links = yes
[boats]
   path = /srv/boats
   admin users = bosun
   valid users = everyone
[logs]
   path = /srv/logs
C
SAMBA_GUEST_SHARES=(); SAMBA_SIGNING=""; SAMBA_ENCRYPT="required"; SAMBA_USERSHARES="no"; SAMBA_VALID_USERS=("boats=@crew" "logs=@clerks")
out=$(smb_fix_stream "$T/smb2.conf")
has "null passwords off" "   null passwords = no"
has "insecure wide links off" "   allow insecure wide links = no"
has "admin users commented" "# disabled by cp scripts (admin users act as root on the share):    admin users = bosun"
has "smb encrypt added" "   smb encrypt = required"
has "usershares off" "   usershare max shares = 0"
has "valid users replaced" "   valid users = @crew"
eq "valid users added at the end of a share with none" "   valid users = @clerks" "$(tail -1 <<<"$out")"
hasnt "old valid users gone" "valid users = everyone"
SAMBA_ADMIN_USERS_KEEP=yes; out=$(smb_fix_stream "$T/smb2.conf")
has "admin users kept when asked" "   admin users = bosun"
SAMBA_ADMIN_USERS_KEEP=no; SAMBA_ENCRYPT=""; SAMBA_USERSHARES=""; SAMBA_VALID_USERS=()
out=$(smb_fix_stream "$T/smb.conf")
hasnt "no encrypt line unless asked" "smb encrypt"
eq "null passwords added once to global" 1 "$(grep -c 'null passwords = no' <<<"$out")"


# A domain controller keeps its restrict anonymous (members look users up anonymously); a member server gets 2
SAMBA_GUEST_SHARES=()
printf '[global]\n   server role = active directory domain controller\n   restrict anonymous = 0\n' >"$T/dc1.conf"
eq "AD DC: restrict anonymous left" "   restrict anonymous = 0" "$(smb_fix_stream "$T/dc1.conf" | grep 'restrict anonymous')"
printf '[global]\n   domain logons = yes\n   workgroup = HALL\n' >"$T/dc2.conf"
eq "NT4-style domain logons: none added" 0 "$(smb_fix_stream "$T/dc2.conf" | grep -c 'restrict anonymous')"
printf '[global]\n   server role = member server\n   restrict anonymous = 0\n' >"$T/mem.conf"
eq "member server: restrict anonymous 2" "   restrict anonymous = 2" "$(smb_fix_stream "$T/mem.conf" | grep 'restrict anonymous')"

# hosts allow from the README: replaced in [global], added when missing, left when unset
printf '[global]\n   hosts allow = 0.0.0.0/0\n   workgroup = KILN\n[pots]\n   path = /srv/pots\n' >"$T/ha1.conf"
printf '[global]\n   workgroup = KILN\n[pots]\n   path = /srv/pots\n' >"$T/ha2.conf"
SAMBA_HOSTS_ALLOW="10.41.7.0/24"
eq "hosts allow replaced" "   hosts allow = 10.41.7.0/24" "$(smb_fix_stream "$T/ha1.conf" | grep 'hosts allow')"
eq "hosts allow added once to global" "   hosts allow = 10.41.7.0/24" "$(smb_fix_stream "$T/ha2.conf" | grep 'hosts allow')"
eq "hosts allow added before the first share" "[pots]" "$(smb_fix_stream "$T/ha2.conf" | grep -A1 'hosts allow' | tail -1)"
SAMBA_HOSTS_ALLOW=""
printf '[global]\n   guest account = root\n[drop]\n   path = /srv/drop\n   magic script = run.sh\n' >"$T/mg.conf"
out=$(smb_fix_stream "$T/mg.conf")
has "guest account back to nobody" "   guest account = nobody"
has "magic script commented" "# disabled by cp scripts (runs files uploaded to the share):    magic script = run.sh"
eq "hosts allow left when unset" "   hosts allow = 0.0.0.0/0" "$(smb_fix_stream "$T/ha1.conf" | grep 'hosts allow')"

printf '[global]\n   workgroup = HALL\n   include = /etc/samba/shares.conf\n   null passwords = yes\n[ledgers]\n   path = /srv/ledgers\n' >"$T/inc.conf"
out=$(SAMBA_GUEST_SHARES=(); smb_fix_stream "$T/inc.conf")
eq "what [global] gets stands above the include line" "restrict null include" "$(awk '$1 == "restrict" || $1 == "null" || $1 == "include" { if (!s[$1]++) print $1 }' <<<"$out" | paste -sd' ')"
eq "and a second pass changes nothing" "" "$(cat <<<"$out" >"$T/inc2.conf"; SAMBA_GUEST_SHARES=(); smb_fix_stream "$T/inc2.conf" | diff - "$T/inc2.conf")"
echo "samba-conf: $pass passed, $fail failed"; (( fail == 0 ))
