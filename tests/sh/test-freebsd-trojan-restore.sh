#!/usr/bin/env bash
# FreeBSD: a replaced program comes back from its package alone (fetched archive, checksum of pkg's list, flags kept),
# a mismatch changes nothing and gives a reason, and a reinstall that would replace libc (FreeBSD-clibs, runtime) is refused.
set -u
W=$(cd "$(dirname "$0")/../.." && pwd); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want $2 got $3"; fi; }
T=$(mktemp -d); trap 'rm -rf -- "${T:?}"' EXIT
fns=$(sed -n '/^pkg_file_restore() {/,/^}/p;/^pkg_reinstall_safe() {/,/^}/p' "$W/freebsd/lib/common.sh")
# the archive holds the file under the same path as the target (a package's /usr/bin/x is ./usr/bin/x)
mkdir -p "$T/bin" "$T/root/usr/bin" "$T/pk$T/root/usr/bin"
printf 'real program\n' >"$T/pk$T/root/usr/bin/tool"; tar -cf "$T/archive.pkg" -C "$T/pk" "${T#/}/root/usr/bin/tool"
SUM=$(sha256sum "$T/pk$T/root/usr/bin/tool" | cut -d' ' -f1)
cat >"$T/bin/pkg" <<STUB
#!/bin/bash
case "\$1" in
  fetch) o=; while (( \$# )); do [[ \$1 == -o ]] && { o=\$2; shift; }; shift; done; mkdir -p "\$o/All"; cp "$T/archive.pkg" "\$o/All/tool-1.0.pkg" ;;
  query) echo "$T/root/usr/bin/tool 1\\\$\${FAKESUM:-$SUM}" ;;
  install) if [[ \$* == *-n* ]]; then printf 'New packages to be INSTALLED:\n\t%s-15.0\n\n' \${FAKEDEP:-tool}; else echo "reinstalled \$*" >>"$T/installs"; fi ;;
esac
STUB
printf '#!/bin/sh\nsha256sum "$2" | cut -d" " -f1\n' >"$T/bin/sha256"; printf '#!/bin/sh\nexit 0\n' >"$T/bin/chflags"
chmod 755 "$T/bin/"*
run() { PATH="$T/bin:$PATH" bash -c 'file_flags() { echo -; }; eval "$1"; shift; "$@"; r=$?; echo "rc=$r ${REPLY:-}"' _ "$fns" "$@" 2>&1 | tail -n 1; }
printf 'planted\n' >"$T/root/usr/bin/tool"; chmod 750 "$T/root/usr/bin/tool"
eq "the file comes back from the package" "rc=0 " "$(run pkg_file_restore tool "$T/root/usr/bin/tool")"
eq "with the package's content" "real program" "$(cat "$T/root/usr/bin/tool")"
printf 'planted\n' >"$T/root/usr/bin/tool"
eq "a checksum that does not match changes nothing" "rc=1 the copy in the fetched package does not match pkg's checksum" "$(FAKESUM=0000 run pkg_file_restore tool "$T/root/usr/bin/tool")"
eq "and the planted file stays" "planted" "$(cat "$T/root/usr/bin/tool")"
eq "a reinstall pulling FreeBSD-clibs is refused" "rc=1 it would replace FreeBSD-clibs (libc) under every running program" "$(FAKEDEP=FreeBSD-clibs run pkg_reinstall_safe FreeBSD-clibs)"
eq "and nothing is installed" 0 "$(cat "$T/installs" 2>/dev/null | wc -l)"
eq "another package is reinstalled" "rc=0 " "$(run pkg_reinstall_safe tool)"
eq "with pkg install -f" 1 "$(grep -c 'install -f -y tool' "$T/installs" 2>/dev/null)"
echo "freebsd-trojan-restore: $pass passed, $fail failed"; [[ $fail == 0 ]]
