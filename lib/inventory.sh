#!/usr/bin/env bash
# lib/inventory.sh - the whole-disk pass of recon.sh --deep, as functions that read lists and print findings, so they
# can be tested without a disk. Read-only: nothing here changes a file.
#
# Inventory line (from inv_find): mtime <TAB> octal mode <TAB> owner name <TAB> group name <TAB> type <TAB> size <TAB> path
# Owner and group names come from find's %u/%g, which print the number when the id has no name.
# Findings are printed as: priority <TAB> text   (1 likely scored or dangerous, 2 probably, 3 look at it)

INV_PRUNE=(/proc /sys /dev /run /var/lib/dpkg /var/cache/apt /var/lib/apt/lists /var/lib/snapd /snap /var/lib/docker
           /var/lib/flatpak /var/log/journal /var/lib/bluefire /opt/CyberPatriot /root/cp-state /usr/src /usr/share/doc
           /var/lib/ucf /var/lib/systemd/coredump /lost+found)

inv_find() { # extra prune paths... -> inventory lines for every local filesystem
  local fs args=() p
  for p in "${INV_PRUNE[@]}" "$@"; do args+=(-path "$p" -o); done
  args+=(-name .cache)
  # The root filesystem whatever its type (overlay on a live system or in a container), then the other local ones;
  # a file mounted on its own is no filesystem to walk.
  while read -r fs; do
    [[ -d $fs ]] || continue
    find "$fs" -xdev \( "${args[@]}" \) -prune -o -printf '%T@\t%m\t%u\t%g\t%y\t%s\t%p\n' 2>/dev/null
  done < <({ echo /; findmnt -rn -o TARGET -t ext4,ext3,ext2,xfs,btrfs,f2fs,jfs 2>/dev/null; } | awk '!seen[$0]++')
}

inv_pkgset() { # -> every path some package installed, with usrmerge aliases (/bin/x is also /usr/bin/x)
  cat /var/lib/dpkg/info/*.list 2>/dev/null | awk '{print} /^\/(bin|sbin|lib|lib32|lib64|libx32)\//{print "/usr" $0}' | sort -u
}

# inv_classify PKGSET INSTALL_EPOCH KEEP_PATHS < inventory -> findings
# KEEP_PATHS: space-separated paths whose media are business data (README).
inv_classify() {
  awk -F'\t' -v inst="$2" -v keep=" $3 " '
    function oct(s,  v, i) { v = 0; for (i = 1; i <= length(s); i++) v = v * 8 + substr(s, i, 1); return v }
    function bit(v, b) { return int(v / b) % 2 }
    function base(p,  a, n) { n = split(p, a, "/"); return a[n] }
    function kept(p,  n, a, i) { n = split(keep, a, " "); for (i = 1; i <= n; i++) if (a[i] != "" && index(p, a[i] "/") == 1) return 1; return 0 }
    function sysdir(p) { return p ~ /^\/(etc|usr|boot|bin|sbin|lib|lib32|lib64|libx32|root|var\/spool\/cron|var\/spool\/anacron)(\/|$)/ }
    function tmpdir(p) { return p ~ /^\/(tmp|var\/tmp|dev\/shm|var\/spool|var\/mail|var\/crash)\// }
    function homedir(p) { return p ~ /^\/(home|root)\// }
    function noise(p) { return p ~ /\/\.(mozilla|config|cache|local\/share|thunderbird|vscode|npm|cargo|rustup|gnupg|pki|java)\// }
    FILENAME == ARGV[1] { own[$0] = 1; next }
    {
      t = $1; sub(/\..*/, "", t); m = oct($2); u = $3; g = $4; y = $5; sz = $6; p = $7
      for (i = 8; i <= NF; i++) p = p "\t" $i
      n = base(p); lp = tolower(p); pk = (p in own)
      if (y == "l") next
      # SUID / SGID
      if (y == "f" && (bit(m, 2048) || bit(m, 1024))) {
        what = bit(m, 2048) ? "SUID" : "SGID"
        if (n ~ /^(sh|bash|dash|zsh|ksh|csh|tcsh|fish|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node|find|vi|vim|vim\.basic|vim\.tiny|nano|less|more|awk|mawk|gawk|sed|cp|mv|cat|tar|nmap|nc|ncat|netcat|socat|env|tee|dd|xargs|script|busybox|gdb|strace|docker|wget|curl|zip|unzip|git|ssh|scp|rsync|openssl|base64|cut|head|tail|dmesg|systemctl|journalctl|bash\.real)$/)
          print "1\t" what " on a shell or tool: " p " (" $2 " " u ":" g ") - root shell for anyone"
        else if (!pk && (tmpdir(p) || homedir(p))) print "1\t" what " file in a user/temp directory: " p " (" $2 " " u ")"
        else if (!pk) print "1\t" what " file from no package: " p " (" $2 " " u ":" g ")"
      }
      # world-writable
      if (bit(m, 2) && y == "f") {
        if (sysdir(p)) print "1\tworld-writable system file: " p " (" $2 " " u ")"
        else if (tmpdir(p)) print "3\tworld-writable file in temp: " p " (" $2 " " u ")"
        else if (p !~ /^\/var\/lib\//) print "2\tworld-writable file: " p " (" $2 " " u ")"
      }
      if (bit(m, 2) && y == "d" && !bit(m, 512)) {
        if (sysdir(p)) print "1\tworld-writable system directory without the sticky bit: " p " (" $2 ")"
        else print "2\tworld-writable directory without the sticky bit: " p " (" $2 ")"
      }
      # no owner (the name is a number)
      if (u ~ /^[0-9]+$/ || g ~ /^[0-9]+$/) unowned[++nu] = p "\t" u ":" g
      # programs outside packages
      if (y == "f" && !pk && (bit(m, 64) || bit(m, 8) || bit(m, 1))) {
        if (p ~ /^\/(usr\/)?(s?bin|lib|lib32|lib64|libx32|libexec)\// && p !~ /^\/usr\/lib\/(modules|python3[^\/]*\/dist-packages|x86_64-linux-gnu\/.*\.cache$)/)
          # As old as the install: made by a package script (alternatives, cups backends). Later ones: the author.
          print (t > inst + 3600 ? "1" : "3") "\tprogram in a system directory that no package installed: " p " (@" t ")"
        else if (p ~ /^\/(usr\/local|opt)\//) print "2\tprogram from no package: " p " (@" t ")"
        else if (tmpdir(p)) print "1\texecutable in a temp/spool directory: " p " (@" t ")"
        else if (p ~ /^\/etc\// && p !~ /^\/etc\/(cron\.|init\.d|rc[0-6S]\.d|update-motd\.d|profile\.d|network\/if-|NetworkManager\/dispatcher|console-setup\/cached_)/) print "2\texecutable in /etc from no package: " p
        else if (homedir(p) && !noise(p)) print "3\texecutable in a home directory: " p
      }
      # A PAM or name-service module is loaded by every sign-in or look-up, executable bit or not.
      if (y == "f" && !pk && !(bit(m, 64) || bit(m, 8) || bit(m, 1)) && p ~ /^\/(usr\/)?(local\/)?lib(32|64)?\/([^\/]+\/)?(security\/[^\/]+|pam_[^\/]+|libnss_[^\/]+)\.so(\.[0-9.]+)?$/)
        print "1\ta PAM or name-service module that no package installed (every sign-in or name look-up loads it): " p " (@" t ")"
      # hidden entries where nothing hides
      if (n ~ /^\./ && !pk && (p ~ /^\/(tmp|var\/tmp|dev\/shm|var\/spool|var\/mail|boot|bin|sbin|usr\/bin|usr\/sbin|usr\/local\/s?bin|srv|var\/www|opt)\/[^\/]+$/ || p ~ /^\/etc\/([^\/]+\/)?[^\/]+$/) &&
          n !~ /^\.(X11-unix|ICE-unix|XIM-unix|font-unix|Test-unix|X[0-9]+-lock|pwd\.lock|updated|java|keep|gitkeep|placeholder|resolv\.conf\..*|etckeeper|git|gitignore|wh\..*)$/ && p !~ /^\/etc\/skel\//)
        print (p ~ /^\/(tmp|var\/tmp|dev\/shm|etc|bin|sbin|usr\/bin|usr\/sbin|boot)\// ? "1" : "2") "\thidden entry in a system or temp directory: " p " (" u ")"
      # top-level directories that a stock install does not have
      if (p ~ /^\/[^\/]+$/ && y == "d" && n !~ /^(bin|boot|cdrom|dev|etc|home|lib|lib32|lib64|libx32|lost\+found|media|mnt|opt|proc|root|run|sbin|snap|srv|swap|sys|tmp|usr|var)$/)
        print "2\tunusual top-level directory: " p " (" u ", @" t ")"
      if (p ~ /^\/[^\/]+$/ && y == "f" && n !~ /^(swapfile|swap\.img|vmlinuz.*|initrd\.img.*)$/) print "2\tfile in the root directory: " p " (" u ", @" t ")"
      # files the author left in user, temp, web and service directories
      if (y == "f" && p ~ /^\/(home|root|tmp|var\/tmp|srv|opt|var\/www|var\/ftp|mnt|media|usr\/games|usr\/local\/games|dev\/shm)\// && !noise(p) && !pk) {
        if (lp ~ /\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|ogv|opus|flv|webm|mpg|mpeg|3gp|aiff|mid|midi)$/)
          print (kept(p) ? "3\tmedia in a kept path (" : "1\tmedia file (") sz " bytes): " p
        else if (lp ~ /(^|\/)(nc|ncat|netcat|socat|hydra|xhydra|john-the-ripper|john[-_.][0-9][^\/]*|hashcat|nmap|zenmap|masscan|nikto|sqlmap|aircrack[^\/]*|ettercap|wireshark|tshark|medusa|ophcrack|metasploit|msfconsole|msfvenom|meterpreter|mimikatz|chisel|ngrok|rootkit|keylog[^\/]*|backdoor[^\/]*|revshell[^\/]*|reverse[-_]?shell[^\/]*|payload[^\/]*|exploit[^\/]*|linpeas[^\/]*|pspy[^\/]*|lazagne[^\/]*)([-_.][^\/]*)?$/)
          print "1\tfile named like a hacking tool: " p
        else if (lp ~ /\.(zip|tar|tgz|tbz|txz|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|7z|rar|deb|rpm|iso|img|appimage|run|jar)$/) print "2\tarchive/installer (" sz " bytes): " p
        else if (lp ~ /\.(sh|py|pl|rb|php|lua|elf|bin|exe|ps1|bat)$/ && (homedir(p) || tmpdir(p) || p ~ /^\/tmp\//)) print "3\tscript/program file: " p
        else if (sz > 20000 && lp !~ /\.(jpg|jpeg|png|gif|bmp|tif|tiff|webp|svg|ico|pdf|odt|ods|odp|doc|docx|xls|xlsx|ppt|pptx|csv|txt|md|html?|xml|json|sqlite|db|so|so\.[0-9.]+|ttf|otf|woff2?|gz|bz2|xz|zst|whl|pyc)$/)
          print "0\t" p   # candidate for a content check (file --mime-type); not a finding by itself
      }
      # changed after the install, from no package, outside the places R1 already lists
      if (y == "f" && !pk && t > inst + 3600 && p !~ /^\/(etc|usr|var|opt|home|root|srv|boot)\// && n !~ /^\.X[0-9]+-lock$/) late[++nl] = t "\t" p
    }
    END {
      # unowned: only the top of each tree
      last = ""; for (i = 1; i <= nu; i++) { split(unowned[i], a, "\t"); if (last == "" || index(a[1], last "/") != 1) { print "3\tno valid owner/group (" a[2] "): " a[1]; last = a[1] } }
      for (i = 1; i <= nl && i <= 60; i++) { split(late[i], a, "\t"); print (a[2] ~ /^\/(tmp|var\/tmp|dev\/shm)\// ? "2" : "3") "\tchanged after the install, from no package: " a[2] }
    }' "$1" -
}

# inv_caps < "getcap" output ("path cap=ep" or "path = cap+ep") with PKGSET -> findings
inv_caps() {
  awk -v pk="$1" '
    BEGIN { while ((getline l < pk) > 0) own[l] = 1 }
    { p = $1; c = $0; sub(/^[^ ]+ (= )?/, "", c)
      if (!(p in own)) print "1\tfile capability on a program no package installed: " p " " c
      else if (c ~ /cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|chown|fowner)|^=ep|all/) print "1\tdangerous file capability: " p " " c
      else print "3\tfile capability: " p " " c }'
}

# inv_acls < "getfacl -R -s -p" output -> findings (files that carry entries beyond owner/group/other)
inv_acls() {
  awk '
    /^# file: / { if (f != "") out(); f = substr($0, 9); e = ""; next }
    /^(user|group|default:user|default:group):[^:]+:/ { e = e (e == "" ? "" : " ") $0 }
    END { if (f != "") out() }
    function out() {
      if (e == "" || f ~ /^\/var\/log\/journal/) return
      print (f ~ /^\/(etc|root|boot|usr\/s?bin|bin|sbin|var\/spool\/cron)(\/|$)/ ? "1" : "2") "\textended ACL on " f ": " e
    }'
}

# inv_attrs < "lsattr -R -a" output -> findings (immutable or append-only files)
inv_attrs() {
  awk '
    /^\// && NF == 1 { next }
    NF >= 2 && $1 ~ /^[-a-zA-Z]+$/ {
      a = $1; p = $0; sub(/^[^ ]+ +/, "", p)
      if (p ~ /\/\.\.?$/) next
      if (a ~ /i/) print (p ~ /^\/(etc|root|boot|usr|bin|sbin|home|var\/spool)\// ? "1" : "2") "\timmutable file (chattr +i; clear with chattr -i): " p
      else if (a ~ /a/ && p !~ /^\/var\/log\//) print "2\tappend-only file (chattr +a): " p
    }'
}

# inv_group FLAGS -> the numbered findings list, repeats grouped. FLAGS: "priority<TAB>text" lines, sorted by priority.
# A kind is the text before its first ": " with paths, numbers and the package name taken out ("differs from package
# libfoo: /usr/share/x" and "... libbar: /usr/lib/y" are one kind). A kind seen 4+ times (P1: 6+) is printed once with
# its count and examples (2; P1: every one, up to 30, so no P1 path is hidden), so the P1 list stays short enough to read in full and P3 noise shrinks.
inv_group() {
  awk -F'\t' '
    function key(t) { sub(/: .*/, "", t); sub(/ from package [^ ]+$/, " from package X", t); gsub(/\([^)]*\)/, "(..)", t); gsub(/\/[^ ():,\]]+/, "PATH", t); gsub(/[0-9]+/, "N", t); return t }
    function lim(p) { return p == 1 ? 6 : 4 }
    FNR == 1 { pass++ }
    pass == 1 { k = $1 SUBSEP key($2); cnt[k]++; if (cnt[k] <= ($1 == 1 ? 30 : 2)) ex[k] = ex[k] (cnt[k] > 1 ? " | " : "") $2; next }
    { k = $1 SUBSEP key($2)
      if (cnt[k] < lim($1)) printf "  %3d  P%s  %s\n", ++i, $1, $2
      else if (!(k in done)) { done[k] = 1; printf "  %3d  P%s  %dx %s (grouped; every one is in the log)   e.g. %s\n", ++i, $1, cnt[k], key($2), ex[k] } }' "$1" "$1"
}
