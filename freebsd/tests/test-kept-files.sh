#!/usr/bin/env bash
# freebsd/tests/test-kept-files.sh - what a server hands out from a home folder (lib/owned.sh), and a SUID program of the base
# system with a newer date (80-permissions.sh). Offline. Usage: bash freebsd/tests/test-kept-files.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; export CP_STATE_DIR=$T CP_LOCALETC=$T/etc
. "$HERE/../lib/common.sh"; . "$HERE/../lib/owned.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
svc_enabled() { [[ $1 == "$ON" ]]; }; service() { return 1; }
# the folders do not have to exist on the machine the test runs on
served() { ( eval "$(declare -f served_in_home | sed 's/\[\[ -d \$d \]\] && echo "\$d"/echo "$d"/')"; served_in_home | paste -sd' ' - ); }
mkdir -p "$T/etc/apache24/extra" "$T/etc/nginx"
printf 'DocumentRoot "/usr/local/www/apache24/data"\n#DocumentRoot "/home/old/www"\nErrorLog /home/log/err\n' >"$T/etc/apache24/httpd.conf"; printf '  Alias /files "/usr/home/dora/files/"\n<Directory "/home/none">\n' >"$T/etc/apache24/extra/a.conf"
printf 'server { listen 80;\n  root /home/nils/site;\n}\n' >"$T/etc/nginx/nginx.conf"; printf '[docs]\n path = /home/team/docs\n' >"$T/etc/smb4.conf"
ON=apache24 REQUIRED_SERVICES=(nginx); eq "folders of the servers that are on or required" "/home/dora/files /home/nils/site" "$(served)"
ON="" REQUIRED_SERVICES=(samba); eq "a share; servers that are off do not count" /home/team/docs "$(served)"
eq "a home with a served folder below" pass "$(home_use /home/nils /home/nils/site)"; eq "a served home" read "$(home_use /home/x /home/x)"; eq "others" "" "$(home_use /home/ni /home/nils/site)"

# the SUID loop of 80-permissions.sh on one file
L=$(awk '/^USUAL=" / {p=1} /^REF=/ {p=0} p {print} /^while IFS= read -r -d .. f; do$/ {q=1; b=""} q {b = b $0 "\n"} q && /^done </ { if (b ~ /other_root/) printf "%s", b; q=0 }' "$HERE/../80-permissions.sh")
suid() { ( F=$1 PKG=$2; REF=0 SUID_FIX=yes pkgs_known=1 O=""; is_pkg_file() { (( PKG )); }; pkg_owner() { echo somepkg; }; from_base() { return 1; }; other_root() { return 1; }; stat() { echo x; }
  report() { O+=report; }; fix() { O+=fix; }; eval "$(sed 's|^done <.*|done < <(printf "%s\\0" "$F")|' <<<"$L")"; echo "$O" ); }
eq "su with a newer date keeps its bit" report "$(suid /usr/bin/su 0)"; eq "a planted one in the same folder loses it" fix "$(suid /usr/bin/zz 0)"
eq "a planted sudo loses it" fix "$(suid /usr/local/bin/sudo 0)"; eq "the packaged sudo is left" "" "$(suid /usr/local/bin/sudo 1)"; eq "a shell loses it" fix "$(suid /usr/local/bin/bash 1)"

# 70-media.sh: MEDIA_KEEP_PATHS may name one file
M=$(awk '/^kept_path\(\)/ {print} /^declare -A BYDIR/ {p=1} p {print} p && /^done$/ {exit}' "$HERE/../70-media.sh")
kept() { ( report() { :; }; is_protected_path() { return 1; }; MEDIA_KEEP_PATHS=("$T/h/song.mp3" "$T/k/"); AV=("$T/h/song.mp3" "$T/h/other.mp3" "$T/k/a.mp4"); eval "$M"; printf '%s' "${BYDIR[@]}" | sed "s|$T/||" | sort | paste -sd' ' - ); }
eq "a kept file is not on the list to delete, its neighbour is (a kept folder is told apart later)" "h/other.mp3 k/a.mp4" "$(kept)"
echo "kept-files: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
