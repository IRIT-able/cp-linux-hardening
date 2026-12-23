#!/usr/bin/env bash
# Offline: php_only_phpinfo picks out pages that only call phpinfo(). Run: bash tests/sh/test-phpinfo.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
t() { if php_only_phpinfo "$T/$1"; then got=yes; else got=no; fi
  if [[ $got == "$2" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want $2 got $got"; fi; }
printf '<?php phpinfo(); ?>\n' > "$T/a.php";                     t a.php yes
printf '<?php\n// debug page\nphpinfo();\n' > "$T/b.php";          t b.php yes
printf '<?php /* info */ PhpInfo( INFO_ALL ); ?>\n' > "$T/c.php";  t c.php yes
printf '<?php echo "shop"; phpinfo(); ?>\n' > "$T/d.php";          t d.php no
printf '<?php echo "shop"; ?>\n' > "$T/e.php";                     t e.php no
{ printf '<?php\n'; for i in $(seq 300); do printf '// filler line %s\n' "$i"; done; printf 'phpinfo();\n'; } > "$T/f.php"; t f.php no
echo "$pass passed, $fail failed"; (( fail == 0 ))
