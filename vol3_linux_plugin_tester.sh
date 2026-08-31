#!/usr/bin/env bash
#
# vol3_linux_plugin_tester.sh - run every Volatility3 Linux plugin against one memory
#                       dump using one ISF, and report which plugins fail.
#
#   ./vol3_linux_plugin_tester.sh /cases/dump.lime /symbols/ubuntu-6.8.0-45.json.xz
#
# ==============================================================================
# CONFIGURATION - edit these
# ==============================================================================

# Path to the Volatility3 entry point. Either the installed launcher:
VOL3="/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/tls-haze/keylifespan/ipsec/volatility_versions/volatility3-working_but_old/vol.py"
# ...or a source checkout, in which case use something like:
# VOL3="/usr/bin/python3 /opt/volatility3/vol.py"

# Seconds to allow a single plugin before killing it. 0 disables the timeout.
DEFAULT_TIMEOUT=600

# Output renderer. csv keeps result counting reliable; pretty/quick are nicer
# to read but harder to parse.
DEFAULT_RENDERER="csv"

# Lines of stderr to echo when a plugin fails (full log is always kept).
DEFAULT_ERRLINES=15

# Truncate each echoed stderr line to this width. Volatility3's argparse errors
# inline the entire plugin list, which is unreadable on a console.
DEFAULT_ERRWIDTH=200

# Plugins run by default: every linux.* plugin that needs nothing beyond -f/-s.
PLUGINS_DEFAULT=(
  linux.bash.Bash
  linux.boottime.Boottime
  linux.capabilities.Capabilities
  linux.check_afinfo.Check_afinfo
  linux.check_creds.Check_creds
  linux.check_idt.Check_idt
  linux.check_modules.Check_modules
  linux.check_syscall.Check_syscall
  linux.ebpf.EBPF
  linux.elfs.Elfs
  linux.envars.Envars
  linux.graphics.fbdev.Fbdev
  linux.hidden_modules.Hidden_modules
  linux.iomem.IOMem
  linux.ip.Addr
  linux.ip.Link
  linux.kallsyms.Kallsyms
  linux.keyboard_notifiers.Keyboard_notifiers
  linux.kmsg.Kmsg
  linux.kthreads.Kthreads
  linux.library_list.LibraryList
  linux.lsmod.Lsmod
  linux.lsof.Lsof
  linux.malfind.Malfind
  linux.malware.check_afinfo.Check_afinfo
  linux.malware.check_creds.Check_creds
  linux.malware.check_idt.Check_idt
  linux.malware.check_modules.Check_modules
  linux.malware.check_syscall.Check_syscall
  linux.malware.hidden_modules.Hidden_modules
  linux.malware.keyboard_notifiers.Keyboard_notifiers
  linux.malware.malfind.Malfind
  linux.malware.modxview.Modxview
  linux.malware.netfilter.Netfilter
  linux.malware.process_spoofing.ProcessSpoofing
  linux.malware.tty_check.Tty_Check
  linux.modxview.Modxview
  linux.mountinfo.MountInfo
  linux.netfilter.Netfilter
  linux.pagecache.Files
  linux.pagecache.InodePages
  linux.pagecache.RecoverFs
  linux.pidhashtable.PIDHashTable
  linux.proc.Maps
  linux.psaux.PsAux
  linux.pscallstack.PsCallStack
  linux.pslist.PsList
  linux.psscan.PsScan
  linux.pstree.PsTree
  linux.ptrace.Ptrace
  linux.sockscan.Sockscan # not available on the Apple M1 version
  linux.sockstat.Sockstat
  linux.tracing.ftrace.CheckFtrace
  linux.tracing.perf_events.PerfEvents
  linux.tracing.tracepoints.CheckTracepoints
  linux.tty_check.tty_check
  linux.vmcoreinfo.VMCoreInfo
)



# Excluded by default. Not because they are broken - they either need an
# argument the sweep cannot guess, or they write large amounts of data.
# Enable with -A.
PLUGINS_EXTRA=(
  linux.module_extract.ModuleExtract   # requires --base <address>
  linux.vmaregexscan.VmaRegExScan      # requires --pattern <regex>
  linux.vmayarascan.VmaYaraScan        # requires a yara rule
  linux.pagecache.RecoverFs            # writes the recovered page cache to disk
  linux.xfrm.XfrmShow
)

# ==============================================================================
# END OF CONFIGURATION
# ==============================================================================

set -u
set -o pipefail

PROG="${0##*/}"

usage() {
  cat <<EOF
Usage: $PROG [options] <memory-dump> <isf-file>

Runs every Volatility3 Linux plugin against <memory-dump>, forcing the use of
<isf-file> as the vmlinux symbol table. Per-plugin stdout and stderr are kept
under the output directory; failures are printed to the console.

Arguments:
  <memory-dump>   raw / lime / core / elf image
  <isf-file>      ISF for the target kernel (.json, .json.gz, .json.xz, .json.zip)

Options:
  -o DIR      output directory           (default: vol3-sweep-<timestamp>)
  -t SECS     timeout per plugin, 0=off  (default: $DEFAULT_TIMEOUT)
  -r NAME     renderer                   (default: $DEFAULT_RENDERER)
  -p LIST     comma-separated plugin list, replaces the built-in one
  -P FILE     read the plugin list from FILE, one per line (# = comment)
  -a          discover plugins from '\$VOL3 --help' instead of the built-in list
  -A          also run the plugins in PLUGINS_EXTRA
  -e N        stderr lines to show per failure  (default: $DEFAULT_ERRLINES)
  -w N        truncate each shown line to N chars (default: $DEFAULT_ERRWIDTH)
  -x          stop at the first failure
  -m          skip the availability check (run every name, let vol3 reject it)
  -M          treat "not available in this build" as a failure for the exit code
  -O          allow ISF downloads (default: --offline, so only <isf-file> is used)
  -n          dry run: print the commands, run nothing
  -h          this help

Plugins that this Volatility3 build does not have are detected before anything
runs, reported separately from real failures, and do not affect the exit status
unless -M is given.

A failure whose stderr matches a defect recorded in pakunoda's
core/upstream_defects.py registry is additionally tagged KNOWN-UPSTREAM, with
the issue number and the in-repo patch that fixes it. Those are Volatility bugs
reproduced against dwarf2json ground truth, so they say nothing about the ISF
under test. The tag is advisory: such a plugin still counts as a failure.

Exit status: 0 if every available plugin succeeded, 1 if any failed or timed
out, 2 on a usage or environment problem.
EOF
}

# ---------------------------------------------------------------- options
OUTDIR=""
TIMEOUT="$DEFAULT_TIMEOUT"
RENDERER="$DEFAULT_RENDERER"
ERRLINES="$DEFAULT_ERRLINES"
ERRWIDTH="$DEFAULT_ERRWIDTH"
PLUGIN_CSV=""
PLUGIN_FILE=""
AUTODISCOVER=0
RUN_EXTRA=0
STOP_ON_FAIL=0
CHECK_AVAIL=1
FAIL_ON_MISSING=0
OFFLINE=1
DRYRUN=0

while getopts ":o:t:r:p:P:e:w:aAxmMOnh" opt; do
  case "$opt" in
    o) OUTDIR="$OPTARG" ;;
    t) TIMEOUT="$OPTARG" ;;
    r) RENDERER="$OPTARG" ;;
    p) PLUGIN_CSV="$OPTARG" ;;
    P) PLUGIN_FILE="$OPTARG" ;;
    e) ERRLINES="$OPTARG" ;;
    w) ERRWIDTH="$OPTARG" ;;
    a) AUTODISCOVER=1 ;;
    A) RUN_EXTRA=1 ;;
    x) STOP_ON_FAIL=1 ;;
    m) CHECK_AVAIL=0 ;;
    M) FAIL_ON_MISSING=1 ;;
    O) OFFLINE=0 ;;
    n) DRYRUN=1 ;;
    h) usage; exit 0 ;;
    :) echo "$PROG: option -$OPTARG needs an argument" >&2; exit 2 ;;
    \?) echo "$PROG: unknown option -$OPTARG" >&2; usage >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))

if [ "$#" -ne 2 ]; then
  echo "$PROG: expected 2 arguments, got $#" >&2
  usage >&2
  exit 2
fi

DUMP="$1"
ISF="$2"

# ---------------------------------------------------------------- colours
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RST=$'\033[0m'; C_OK=$'\033[32m'; C_ERR=$'\033[31m'
  C_WARN=$'\033[33m'; C_DIM=$'\033[2m'; C_HDR=$'\033[1m'
else
  C_RST=""; C_OK=""; C_ERR=""; C_WARN=""; C_DIM=""; C_HDR=""
fi

die() { echo "${C_ERR}$PROG: $*${C_RST}" >&2; exit 2; }

# ---------------------------------------------------------------- preflight
# shellcheck disable=SC2206
VOL3_CMD=($VOL3)                       # split so "python3 vol.py" also works
command -v "${VOL3_CMD[0]}" >/dev/null 2>&1 \
  || die "cannot execute '${VOL3_CMD[0]}' - fix VOL3 at the top of this script"

[ -r "$DUMP" ] || die "memory dump not readable: $DUMP"
[ -r "$ISF" ]  || die "ISF not readable: $ISF"
[ -s "$DUMP" ] || die "memory dump is empty: $DUMP"

case "$ISF" in
  *.json|*.json.gz|*.json.xz|*.json.zip) ;;
  *) echo "${C_WARN}$PROG: warning: '$ISF' has an unusual extension;" \
          "Volatility3 looks for .json, .json.gz, .json.xz or .json.zip${C_RST}" >&2 ;;
esac

TIMEOUT_CMD=()
if [ "$TIMEOUT" -gt 0 ] 2>/dev/null; then
  if command -v timeout >/dev/null 2>&1; then
    TIMEOUT_CMD=(timeout --kill-after=15s "${TIMEOUT}s")
  else
    echo "${C_WARN}$PROG: 'timeout' not found, running without one${C_RST}" >&2
  fi
fi

# ------------------------------------------------------- known Vol3 defects
# A plugin can fail for a reason that has nothing to do with the ISF under
# test. pakunoda's core/upstream_defects.py holds the Volatility bugs we have
# reproduced against dwarf2json ground truth; matching a failure's stderr
# against it separates "Volatility is broken here" from "this profile is
# incomplete". Best effort by design: if the module cannot be imported the
# sweep behaves exactly as it did before, minus the annotation.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEFECT_MODULE="pakunoda.core.upstream_defects"
DEFECT_PYTHONPATH="$SCRIPT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
DEFECTS_AVAILABLE=0
if PYTHONPATH="$DEFECT_PYTHONPATH" python3 -c "import $DEFECT_MODULE" \
     >/dev/null 2>&1; then
  DEFECTS_AVAILABLE=1
else
  echo "${C_WARN}$PROG: cannot import $DEFECT_MODULE - failures will not be" \
       "checked against the known-Volatility-defect registry${C_RST}" >&2
fi

# Print one 'KNOWN-UPSTREAM <issue> fix: <patch>' line per recorded defect
# whose signature appears in a failing plugin's stderr. Non-zero when none did.
known_upstream_lines() {
  [ "$DEFECTS_AVAILABLE" -eq 1 ] || return 1
  PYTHONPATH="$DEFECT_PYTHONPATH" python3 -m "$DEFECT_MODULE" "$1" "$2"
}

# Collapse those lines to the ';'-joined issue tags the summary.tsv column holds.
upstream_tags() {
  printf '%s\n' "$1" | awk 'NF { printf "%s%s", sep, $2; sep=";" }'
}

[ -n "$OUTDIR" ] || OUTDIR="vol3-sweep-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUTDIR" || die "cannot create output directory: $OUTDIR"

# ---------------------------------------------------------------- ISF staging
# Volatility3 takes symbol *directories*, not a single ISF, and searches them
# recursively. Stage the file in a private tree so nothing else on the symbol
# path can be picked up instead.
SYMDIR="$(mktemp -d "${TMPDIR:-/tmp}/vol3-isf.XXXXXX")" || die "mktemp failed"
cleanup() { [ -n "${SYMDIR:-}" ] && rm -rf "$SYMDIR"; }
trap cleanup EXIT INT TERM

mkdir -p "$SYMDIR/linux"
cp -- "$ISF" "$SYMDIR/linux/" || die "could not stage ISF into $SYMDIR"

# ---------------------------------------------------------------- plugin list
PLUGINS=()
if [ -n "$PLUGIN_CSV" ]; then
  IFS=, read -r -a PLUGINS <<< "$PLUGIN_CSV"
elif [ -n "$PLUGIN_FILE" ]; then
  [ -r "$PLUGIN_FILE" ] || die "plugin list not readable: $PLUGIN_FILE"
  while IFS= read -r line; do
    line="${line%%#*}"; line="${line//[[:space:]]/}"
    [ -n "$line" ] && PLUGINS+=("$line")
  done < "$PLUGIN_FILE"
elif [ "$AUTODISCOVER" -eq 1 ]; then
  while IFS= read -r line; do
    [ -n "$line" ] && PLUGINS+=("$line")
  done < <("${VOL3_CMD[@]}" --help 2>/dev/null \
             | awk '{print $1}' | grep -E '^linux\.[A-Za-z0-9_.]+$' | sort -u)
  [ "${#PLUGINS[@]}" -gt 0 ] || die "auto-discovery found no linux.* plugins"
else
  PLUGINS=("${PLUGINS_DEFAULT[@]}")
fi

[ "$RUN_EXTRA" -eq 1 ] && PLUGINS+=("${PLUGINS_EXTRA[@]}")
[ "${#PLUGINS[@]}" -gt 0 ] || die "empty plugin list"

# ------------------------------------------------------------ availability
# The built-in list reflects one Volatility3 release. On an older or newer
# build some of those plugins simply do not exist, which is a different thing
# from a plugin that exists and fails. Resolve it once here rather than paying
# a process spawn per missing name and burying the result among real errors.
AVAILABLE=""
if [ "$CHECK_AVAIL" -eq 1 ]; then
  AVAILABLE=$("${VOL3_CMD[@]}" --help 2>/dev/null \
    | awk '$1 ~ /^[a-z][a-z0-9_]*\.[A-Za-z0-9_.]+$/ { print $1 }' | sort -u)
  n_avail=$(printf '%s\n' "$AVAILABLE" | grep -c . 2>/dev/null || true)
  if [ "${n_avail:-0}" -lt 10 ]; then
    echo "${C_WARN}$PROG: could not parse a plugin list out of" \
         "'$VOL3 --help' (${n_avail:-0} entries) - skipping the" \
         "availability check${C_RST}" >&2
    CHECK_AVAIL=0
  fi
fi

plugin_available() {
  [ "$CHECK_AVAIL" -eq 0 ] && return 0
  printf '%s\n' "$AVAILABLE" | grep -qxF -- "$1"
}

# ---------------------------------------------------------------- base args
BASE_ARGS=(-q -r "$RENDERER" -s "$SYMDIR" -f "$DUMP")
[ "$OFFLINE" -eq 1 ] && BASE_ARGS+=(--offline)

SUMMARY="$OUTDIR/summary.tsv"
# The 'upstream' column is appended, never substituted: the first five fields
# keep the meaning and the position every existing consumer already reads.
printf 'plugin\tstatus\texit\tseconds\trows\tupstream\n' > "$SUMMARY"

echo "${C_HDR}Volatility3 Linux plugin sweep${C_RST}"
echo "  vol3     : $VOL3"
echo "  dump     : $DUMP"
echo "  ISF      : $ISF"
echo "  staged in: $SYMDIR"
echo "  output   : $OUTDIR"
echo "  plugins  : ${#PLUGINS[@]}"
echo

if [ "$DRYRUN" -eq 1 ]; then
  for p in "${PLUGINS[@]}"; do
    echo "${VOL3_CMD[*]} ${BASE_ARGS[*]} $p"
  done
  exit 0
fi

# ---------------------------------------------------------------- run
n_ok=0; n_empty=0; n_fail=0; n_timeout=0; n_missing=0; n_upstream=0
FAILED=()
MISSING=()

# Patterns that mean failure even when vol3 exits 0.
SOFT_FAIL_RE='Unsatisfied requirement|Unable to validate the plugin requirements|Volatility was unable|Unable to (read|open|find)|^Traceback|[A-Za-z_]+(Error|Exception):'

# Print a readable extract of a plugin's stderr: drop banners, progress bars and
# argparse usage blocks, collapse the "invalid choice" dump, truncate long lines.
error_extract() {
  local f="$1" n="$2" w="$3"
  if grep -q 'invalid choice' "$f" 2>/dev/null; then
    local bad
    bad=$(grep -oE "invalid choice [^ ]+" "$f" | head -n 1)
    echo "argparse: $bad - not a plugin known to this Volatility3 build"
    return
  fi
  grep -v '^[[:space:]]*$' "$f" \
    | grep -vE 'Volatility 3 Framework|^Progress:|^usage: |^ +\[' \
    | tail -n "$n" \
    | cut -c "1-$w"
}

i=0
for plugin in "${PLUGINS[@]}"; do
  i=$((i + 1))
  safe="${plugin//\//_}"
  out="$OUTDIR/$safe.out"
  err="$OUTDIR/$safe.err"

  printf '[%2d/%2d] %-48s ' "$i" "${#PLUGINS[@]}" "$plugin"

  if ! plugin_available "$plugin"; then
    n_missing=$((n_missing + 1)); MISSING+=("$plugin")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$plugin" "MISSING" "-" "-" "-" "-" \
      >> "$SUMMARY"
    printf '%sMISSING%s not in this Volatility3 build\n' "$C_WARN" "$C_RST"
    continue
  fi

  start=$SECONDS
  ${TIMEOUT_CMD[@]+"${TIMEOUT_CMD[@]}"} "${VOL3_CMD[@]}" "${BASE_ARGS[@]}" "$plugin" \
      > "$out" 2> "$err"
  rc=$?
  elapsed=$((SECONDS - start))

  rows=$(wc -l < "$out" 2>/dev/null || echo 0)
  rows=$((rows > 0 ? rows - 1 : 0))     # drop the CSV header line

  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    status="TIMEOUT"
  elif [ "$rc" -ne 0 ]; then
    status="FAIL"
  elif grep -qE "$SOFT_FAIL_RE" "$err" 2>/dev/null; then
    status="FAIL"                       # exited 0 but complained
  elif [ "$rows" -eq 0 ]; then
    status="EMPTY"
  else
    status="OK"
  fi

  upstream_notes=""
  upstream="-"
  if [ "$status" = "FAIL" ]; then
    if upstream_notes=$(known_upstream_lines "$plugin" "$err"); then
      n_upstream=$((n_upstream + 1))
      upstream=$(upstream_tags "$upstream_notes")
    fi
  fi

  printf '%s\t%s\t%d\t%d\t%d\t%s\n' "$plugin" "$status" "$rc" "$elapsed" \
    "$rows" "$upstream" >> "$SUMMARY"

  case "$status" in
    OK)
      n_ok=$((n_ok + 1))
      printf '%sOK%s      %5d rows  %3ds\n' "$C_OK" "$C_RST" "$rows" "$elapsed"
      ;;
    EMPTY)
      n_empty=$((n_empty + 1))
      printf '%sEMPTY%s   no rows      %3ds\n' "$C_DIM" "$C_RST" "$elapsed"
      ;;
    TIMEOUT)
      n_timeout=$((n_timeout + 1)); FAILED+=("$plugin")
      printf '%sTIMEOUT%s killed after %ss\n' "$C_WARN" "$C_RST" "$TIMEOUT"
      ;;
    FAIL)
      n_fail=$((n_fail + 1)); FAILED+=("$plugin")
      printf '%sFAIL%s    exit=%d       %3ds\n' "$C_ERR" "$C_RST" "$rc" "$elapsed"
      if [ -n "$upstream_notes" ]; then
        printf '%s\n' "$upstream_notes" | while IFS= read -r l; do
          printf '        %s%s%s\n' "$C_WARN" "$l" "$C_RST"
        done
      fi
      echo "        ${C_DIM}--- $plugin: stderr ---${C_RST}"
      error_extract "$err" "$ERRLINES" "$ERRWIDTH" | while IFS= read -r l; do
        printf '        %s|%s %s\n' "$C_ERR" "$C_RST" "$l"
      done
      echo "        ${C_DIM}--- full log: $err ---${C_RST}"
      [ "$STOP_ON_FAIL" -eq 1 ] && { echo; echo "${C_ERR}stopping (-x)${C_RST}"; break; }
      ;;
  esac
done

# ---------------------------------------------------------------- summary
echo
echo "${C_HDR}Summary${C_RST}"
printf '  %sOK      %s %3d\n' "$C_OK"   "$C_RST" "$n_ok"
printf '  %sEMPTY   %s %3d   (ran cleanly, produced no rows)\n' "$C_DIM" "$C_RST" "$n_empty"
printf '  %sFAIL    %s %3d\n' "$C_ERR"  "$C_RST" "$n_fail"
printf '  %sTIMEOUT %s %3d\n' "$C_WARN" "$C_RST" "$n_timeout"
printf '  %sMISSING %s %3d   (not present in this Volatility3 build)\n' \
  "$C_WARN" "$C_RST" "$n_missing"
printf '  %sUPSTREAM%s %3d   (of the FAILs, matched a known Volatility defect)\n' \
  "$C_WARN" "$C_RST" "$n_upstream"

if [ "${#FAILED[@]}" -gt 0 ]; then
  echo
  echo "${C_HDR}Plugins that did not complete:${C_RST}"
  for p in "${FAILED[@]}"; do
    reason=$(error_extract "$OUTDIR/${p//\//_}.err" 1 120)
    printf '  %s%-46s%s %s\n' "$C_ERR" "$p" "$C_RST" "${reason:-see ${p}.err}"
  done
fi

if [ "${#MISSING[@]}" -gt 0 ]; then
  echo
  echo "${C_HDR}Not available in this Volatility3 build (${#MISSING[@]}):${C_RST}"
  for p in "${MISSING[@]}"; do
    printf '  %s%s%s\n' "$C_WARN" "$p" "$C_RST"
  done
  echo "  ${C_DIM}These were skipped, not run. The built-in list targets a"
  echo "  different Volatility3 release; use -a to take the list from the"
  echo "  installed build instead.${C_RST}"
fi

echo
echo "Machine-readable summary: $SUMMARY"

rc_final=0
[ "${#FAILED[@]}" -gt 0 ] && rc_final=1
[ "$FAIL_ON_MISSING" -eq 1 ] && [ "${#MISSING[@]}" -gt 0 ] && rc_final=1
exit "$rc_final"
