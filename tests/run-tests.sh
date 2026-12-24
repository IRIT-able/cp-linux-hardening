#!/usr/bin/env bash
# tests/run-tests.sh - every test of this repository with one command, on your own machines (no GitHub Actions).
#   bash tests/run-tests.sh                                          here; what this machine lacks is skipped, with the reason
#   bash tests/run-tests.sh --linux USER@HOST --pwsh USER@HOST       from anywhere with ssh keys: copies this working tree to a temporary
#                                                                    folder on each host, runs there, removes the folder, prints one table
#   --only NAME[,NAME]   some parts only      --list   the parts      --logs DIR   keep the full output there
#   --psmodules DIR      where Pester 5.7.1 is, when it is not installed (only added to this run's own module path)
# Defaults for these can be kept in tests/local.conf (git-ignored; see tests/local.conf.example).
# The tests that change users and files run in throwaway containers (rootless podman, or docker), never on the host.
# Exit status: 0 nothing failed, 1 something failed. A skipped test is not a passed test: read the reasons.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
LINUX=""; PWSH=""; PSMODULES=""; ONLY=""; LOGS=""; RAW=0; LIST=0; BASES="debian:12 ubuntu:22.04"
# shellcheck disable=SC1091
[[ -f tests/local.conf ]] && . tests/local.conf
while (( $# )); do case $1 in
  --linux) LINUX=$2; shift 2 ;; --pwsh) PWSH=$2; shift 2 ;; --psmodules) PSMODULES=$2; shift 2 ;; --only) ONLY=$2; shift 2 ;; --logs) LOGS=$2; shift 2 ;;
  --here) LINUX=""; PWSH=""; shift ;; --raw) RAW=1; shift ;; --list) LIST=1; shift ;;
  *) sed -n '2,12p' "${BASH_SOURCE[0]}"; exit 2 ;; esac; done
T=$(mktemp -d); C=""
trap '[[ -n $C ]] && "$C" ps -q --filter "label=cp-tests=$$" | xargs -r "$C" rm -f >/dev/null 2>&1; rm -rf "$T"' EXIT   # a stopped run leaves no container
: >"$T/results"; mkdir -p "$T/logs"

# ---------- the parts: name | where (linux or pwsh) | what ----------
PARTS='
parse-sh|linux|every shell script parses (bash -n), every Python file compiles
shellcheck|linux|ShellCheck errors
line-endings|linux|no Windows line endings, no world-writable file
bats-debian12|linux|bats suite in a Debian 12 container (creates and deletes real users)
bats-ubuntu2204|linux|bats suite in an Ubuntu 22.04 container (the base of Mint 21)
forensics-debian12|linux|forensics-answer.py on real-format question files, in the container it asks for
forensics-ubuntu2204|linux|the same with Ubuntu 22.04 and its Python
solvers|linux|forensics solvers added from the practice rounds
forensics-show|linux|the evidence forensics-answer.py prints under each question (look-only and --show)
freebsd-offline|linux|FreeBSD libraries and parsers on sample text (freebsd/tests)
deep-audit|linux|tests/sh/*.sh, each in its own container on both systems (3 at a time): recon.sh --deep from start to end, the service and module tests
parse-ps|pwsh|every .ps1 and .psd1 parses, and uses no syntax Windows PowerShell 5.1 lacks
pester|pwsh|Pester suite of the Windows toolkit on a fake host
ps-offline|pwsh|windows/tests/*.ps1 that do not need Windows
psscriptanalyzer|pwsh|PSScriptAnalyzer errors
real-windows|pwsh|tests/real and Test-AuditPreview.ps1
full-audit-windows|pwsh|Full-Audit.ps1 from start to end
real-freebsd|linux|the FreeBSD scripts and full-audit.sh on FreeBSD
mutation|linux|how strong the tests are (tests/mutation)
'
if (( LIST )); then sed '/^$/d' <<<"$PARTS" | awk -F'|' '{printf "%-22s %-6s %s\n",$1,$2,$3}'; exit 0; fi
wanted() { [[ -z $ONLY || ",$ONLY," == *",$1,"* ]]; }
for p in ${ONLY//,/ }; do grep -q "^$p|" <<<"$PARTS" || { echo "no part named $p (--list shows them)" >&2; exit 2; }; done
sources() { if [[ $(git rev-parse --show-toplevel 2>/dev/null) -ef . ]]; then git ls-files -co --exclude-standard; else find . -type f -not -path './.git/*' | sed 's,^\./,,'; fi | sort; }

# ---------- running one part: 0 passed, 77 skipped (WHY), anything else failed ----------
WHY=""; N=""; SKIP=77
skip() { WHY=$*; return $SKIP; }
need() { local c; for c; do command -v "$c" >/dev/null || { skip "$c is not installed on $(hostname)"; return $SKIP; }; done; }
engine() { C=$(command -v podman || command -v docker) || { skip "no podman or docker on $(hostname)"; return $SKIP; }; "$C" info >/dev/null 2>&1 || { skip "$C does not work for $(id -un) on $(hostname)"; return $SKIP; }; }
image() { # base -> the image the tests run in, built once and then kept
  IMG="localhost/cp-tests:${1//[:.]/-}"
  "$C" build -q -t "$IMG" --build-arg BASE="docker.io/library/$1" -f tests/containers/Containerfile tests/containers
}
inside() { # shell command, run in a throwaway container on a copy of this tree
  local bats=(); [[ -d /usr/libexec/bats-core && -x /usr/bin/bats ]] && bats=(-v /usr/bin/bats:/usr/bin/bats:ro -v /usr/lib/bats-core:/usr/lib/bats-core:ro -v /usr/libexec/bats-core:/usr/libexec/bats-core:ro)
  timeout 2400 "$C" run --rm --init --label "cp-tests=$$" --pids-limit 2048 -e CP_TEST_SANDBOX=1 -v "$PWD":/src:ro "${bats[@]}" "$IMG" bash -c "cp -r /src /cp && cd /cp && $1"
}
count() { N=$1; }

p_parse_sh() { need python3 || return
  local f bad=0 n=0; while IFS= read -r f; do n=$((n+1)); bash -n "$f" || bad=1; done < <(sources | grep '\.sh$')
  while IFS= read -r f; do n=$((n+1)); python3 -c 'import ast,sys; ast.parse(open(sys.argv[1],encoding="utf-8").read(),sys.argv[1])' "$f" || bad=1; done < <(sources | grep '\.py$')
  count "$n files"; return $bad; }
p_shellcheck() { need shellcheck || return
  local -a s; mapfile -t s < <(sources | grep '\.sh$'); count "${#s[@]} files"
  printf '%s\0' "${s[@]}" | xargs -0 -P 2 -n 6 shellcheck -S error -e SC1087; }   # SC1087 takes "$k[[:space:]]" for an array index: a false positive
p_line_endings() { local bad; bad=$(sources | grep -E '\.(sh|bash|bats|conf|example|py)$' | tr '\n' '\0' | xargs -0 grep -lI $'\r'); [[ -z $bad ]] || { echo "Windows line endings: $bad"; return 1; }
  bad=$(git ls-files -s 2>/dev/null | awk '$1 ~ /^1006(66|77)/'); [[ -z $bad ]] || { echo "$bad"; return 1; }; }
bats_in() { engine || return; need bats || return; image "$1" || return 1; inside 'bats --print-output-on-failure tests/bats' >"$T/out" 2>&1; local rc=$?; cat "$T/out"
  count "$(grep -cE '^ok ' "$T/out") ok, $(grep -cE '^not ok ' "$T/out") failed, $(grep -cE '^ok .*# skip' "$T/out") skipped"
  sed -nE 's/^ok [0-9]+ (.*) # skip(ped)? *(.*)$/\1: \3/p' "$T/out" >"$T/inner"; (( rc == 0 )) && grep -qE '^ok ' "$T/out"; }
p_bats_debian12() { bats_in debian:12; }
p_bats_ubuntu2204() { bats_in ubuntu:22.04; }
forensics_in() { engine || return; image "$1" || return 1; inside 'python3 tests/py/test_forensics_answer.py -v' >"$T/out" 2>&1; local rc=$?; cat "$T/out"
  count "$(grep -oE '^Ran [0-9]+ tests' "$T/out" | tr -dc 0-9) tests, $(grep -c ' \.\.\. skipped' "$T/out") skipped"; sed -nE "s/^(\w+) .* \.\.\. skipped '(.*)'$/\1: \2/p" "$T/out" >"$T/inner"; (( rc == 0 )) && grep -qE '^Ran [1-9]' "$T/out"; }
p_forensics_debian12() { forensics_in debian:12; }
p_forensics_ubuntu2204() { forensics_in ubuntu:22.04; }
p_solvers() { engine || return; image debian:12 || return 1; inside 'python3 tests/test-forensics-solvers.py'; }
p_forensics_show() { engine || return; local b; for b in $BASES; do image "$b" || return 1; echo "== $b"; inside 'python3 -I -B tests/test-forensics-show.py' || return 1; done; }
p_freebsd_offline() { engine || return; image debian:12 || return 1   # in a container too: test-forensics.py reads the machine's accounts
  inside 'rc=0; for t in freebsd/tests/test-*.sh; do echo "== $t"; bash "$t" || rc=1; done; echo "== test-forensics.py"; python3 freebsd/tests/test-forensics.py || rc=1; exit $rc' >"$T/out" 2>&1; local rc=$?; cat "$T/out"
  count "$(awk '/^[0-9]+ passed, [0-9]+ failed/ {p+=$1; f+=$3} END {printf "%d ok, %d failed", p, f}' "$T/out") + test-forensics.py"; return $rc; }
p_deep_audit() { # every tests/sh/*.sh in its own container, per system, 3 at a time (test-deep-audit.sh is one of them)
  engine || return; local b t job=0 rc=0 tl=() bad=() f r okc failc
  mkdir -p "$T/dj"; : >"$T/inner"
  for b in $BASES; do image "$b" || return 1; done
  for b in $BASES; do
    IMG="localhost/cp-tests:${b//[:.]/-}"
    for t in tests/sh/*.sh; do
      job=$((job+1)); f="$T/dj/$(printf '%03d' "$job")-${b//[:.\/]/-}-$(basename "$t" .sh)"
      while (( $(jobs -rp | wc -l) >= 3 )); do wait -n 2>/dev/null || true; done
      ( IMG=$IMG; inside "bash $t" >"$f.out" 2>&1; echo $? >"$f.rc" ) &
    done
  done
  wait
  for f in "$T"/dj/*.rc; do
    r=$(cat "$f"); f=${f%.rc}; t=${f##*/}; t=${t#*-}
    echo "##### $t (exit $r)"; cat "$f.out"; cat "$f.out" >>"$T/all"
    sed -nE "s/^SKIP (.*)$/$t: \1/p" "$f.out" >>"$T/inner"
    case $r in 0) ;; 124|137) tl+=("$t"); rc=1 ;; *) bad+=("$t"); rc=1 ;; esac
  done
  okc=$(( $(grep -cE '^ok ' "$T/all") + $(grep -oE '[0-9]+ passed, [0-9]+ failed' "$T/all" | awk '{s+=$1} END {print s+0}') ))
  failc=$(( $(grep -cE '^FAIL ' "$T/all") ))
  N="$okc ok, $failc failed, $job files on 2 systems"
  (( ${#bad[@]} )) && N+="; failed: ${bad[*]}"
  (( ${#tl[@]} )) && N+="; TIME LIMIT (2400 s, not a test failure): ${tl[*]}"
  return $rc; }
p_parse_ps() { need pwsh || return; pwsh -NoProfile -File tests/Parse-All.ps1 >"$T/out" 2>&1; local rc=$?; cat "$T/out"; count "$(tail -n 1 "$T/out")"; return $rc; }
p_pester() { need pwsh || return
  PSM=$PSMODULES pwsh -NoProfile -Command 'if ($env:PSM) { $env:PSModulePath = $env:PSM + [IO.Path]::PathSeparator + $env:PSModulePath }; if (Get-Module -ListAvailable Pester | Where-Object Version -eq 5.7.1) { ./tests/Run-Pester.ps1 -Path (Join-Path tests pester); exit $LASTEXITCODE } else { "NO-PESTER"; exit 3 }' >"$T/out" 2>&1; local rc=$?; cat "$T/out"
  grep -q '^NO-PESTER' "$T/out" && { skip "Pester 5.7.1 is not on $(hostname) (point --psmodules at it)"; return; }
  count "$(sed -nE 's/^passed ([0-9]+) failed ([0-9]+) skipped ([0-9]+) .*/\1 ok, \2 failed, \3 skipped/p' "$T/out")"; sed -n 's/^SKIP  //p' "$T/out" >"$T/inner"; (( rc == 0 )) && [[ -n $N ]]; }
p_ps_offline() { need pwsh || return; local t rc=0 n=0
  for t in windows/tests/*.ps1; do [[ $t == */Test-AuditPreview.ps1 ]] && continue; n=$((n+1)); echo "== $t"; pwsh -NoProfile -File "$t" || rc=1; done
  (( n )) || { skip "there are none yet"; return; }; count "$n file(s)"; return $rc; }
p_psscriptanalyzer() { need pwsh || return
  PSM=$PSMODULES pwsh -NoProfile -Command 'if ($env:PSM) { $env:PSModulePath = $env:PSM + [IO.Path]::PathSeparator + $env:PSModulePath }; if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) { exit 3 }; $r = Invoke-ScriptAnalyzer -Path windows -Recurse -Severity Error -ExcludeRule PSAvoidUsingConvertToSecureStringWithPlainText; $r | Format-Table RuleName, ScriptName, Line, Message -AutoSize | Out-String -Width 200; if ($r) { exit 1 }'
  local rc=$?; (( rc == 3 )) && { skip "the PSScriptAnalyzer module is not on $(hostname)"; return; }; return $rc; }
p_real_windows() { skip "needs a disposable real Windows machine (accounts, registry, C:\\); a practice round is what proves it today"; }
p_full_audit_windows() { skip "needs real Windows; every Windows practice round checks it (auditComplete and audit.failed in results.ndjson)"; }
p_real_freebsd() { skip "needs a real FreeBSD; every FreeBSD practice round runs them (auditComplete and audit.failed in results.ndjson)"; }
p_mutation() { skip "a measurement that takes hours, not a pass/fail test: tests/README.md says how to run it"; }

run_here() { # groups
  local name where what fn s rc r
  while IFS='|' read -r name where what; do
    [[ -n $name && " $1 " == *" $where "* ]] && wanted "$name" || continue
    WHY=""; N=""; : >"$T/inner"; : >"$T/all"; fn=p_${name//-/_}; s=$SECONDS
    (( RAW )) || printf '... %s\n' "$name" >&2
    "$fn" >"$T/logs/$name.log" 2>&1 </dev/null; rc=$?
    case $rc in 0) r=PASS ;; 77) r=SKIP ;; *) r=FAIL ;; esac
    printf 'RESULT\t%s\t%s\t%s\t%s\t%s\n' "$name" "$r" $((SECONDS - s)) "${N:--}" "${WHY:-$what}" >>"$T/results"
    sed "s/^/INNER\t$name\t/" "$T/inner" >>"$T/results"
  done <<<"$PARTS"
}
# Over there: unpack to a temporary folder, run, send the logs back, remove the folder. The loop watches the connection: when it is
# lost, everything the run started is stopped (each child by itself, since a nested timeout has its own process group).
# shellcheck disable=SC2016
REMOTE='d=$(mktemp -d "$HOME/.cp-tests.XXXXXX") && trap "rm -rf \"$d\"" EXIT && tar -xzf - -C "$d" && cd "$d" || exit 1
all() { local c; for c in $(pgrep -P "$1"); do all "$c"; echo "$c"; done; }
nice timeout 4h bash tests/run-tests.sh --here --raw --only "$list" --psmodules "$psm" --logs "$d/.logs" </dev/null >&2 & w=$!; p=$PPID
while kill -0 $w 2>/dev/null; do
  if [ "$(ps -o ppid= -p $$ | tr -d " ")" != "$p" ]; then kill $(all $w) $w 2>/dev/null; sleep 15; kill -9 $(all $w) $w 2>/dev/null; exit 1; fi
  sleep 2
done
tar -czf - -C "$d/.logs" .'
run_on() { # host, groups: the same script over there, its result lines and logs back; a lost connection stops it over there too
  local list rc; sources >"$T/files"
  list=$(wantedlist "$2"); [[ -n $list ]] || return 0
  printf '... on %s: %s\n' "$1" "$list" >&2
  mkdir -p "$T/back"
  tar -czf - -T "$T/files" | ssh -o BatchMode=yes "$1" "list='$list'; psm='$PSMODULES'; $REMOTE" >"$T/back.tgz"; rc=$?
  if tar -xzf "$T/back.tgz" -C "$T/back" 2>/dev/null && [[ -s $T/back/results ]]; then cat "$T/back/results" >>"$T/results"; mv "$T/back"/*.log "$T/logs/" 2>/dev/null; rm -rf "$T/back"
  else local p; for p in ${list//,/ }; do printf 'RESULT\t%s\tFAIL\t0\t-\tno answer from %s (exit %s)\n' "$p" "$1" "$rc" >>"$T/results"; done; fi
}
wantedlist() { local name where what o=""; while IFS='|' read -r name where what; do [[ -n $name && " $1 " == *" $where "* ]] && wanted "$name" && o+="${o:+,}$name"; done <<<"$PARTS"; printf '%s' "$o"; }

if [[ -z $LINUX && -z $PWSH ]]; then run_here "linux pwsh"
elif [[ -z $PWSH ]]; then run_on "$LINUX" "linux pwsh"
elif [[ -z $LINUX ]]; then run_here linux; run_on "$PWSH" pwsh
else run_on "$LINUX" linux; run_on "$PWSH" pwsh; fi
if [[ -n $LOGS ]]; then mkdir -p "$LOGS"; cp "$T/logs"/*.log "$LOGS/" 2>/dev/null; cp "$T/results" "$LOGS/results"; fi
if (( RAW )); then ! grep -qP '^RESULT\t[^\t]+\tFAIL' "$T/results"; exit; fi

# ---------- the table ----------
printf '\n%-22s %-5s %6s  %s\n' TEST RESULT TIME DETAILS; printf '%.0s-' {1..110}; echo
awk -F'\t' '$1=="RESULT" {n[$3]++; d=$6; if ($5!="-") d=$5 "; " d; printf "%-22s %-5s %5ss  %s\n", $2, $3, $4, d} END {printf "\n%d passed, %d failed, %d skipped\n", n["PASS"], n["FAIL"], n["SKIP"]}' "$T/results"
if grep -q '^INNER' "$T/results"; then echo; echo "Skipped inside a part (not proven here):"; awk -F'\t' '$1=="INNER" {print "  " $2 ": " $3}' "$T/results"; fi
if grep -qP '^RESULT\t[^\t]+\tFAIL' "$T/results"; then
  for p in $(awk -F'\t' '$1=="RESULT" && $3=="FAIL" {print $2}' "$T/results"); do printf '\n===== %s: what failed (end of its output)\n' "$p"; grep -vE '^(ok|== )' "$T/logs/$p.log" 2>/dev/null | tail -n 40; done
  exit 1
fi
