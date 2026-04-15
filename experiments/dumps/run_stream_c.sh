#!/usr/bin/env bash
# run_stream_c.sh — non-interactive batch runner for all Stream C dumps.
#
# Calls acquire_dump.sh for each (distro, kernel, arch, image, tool, mode, row)
# tuple in sequence. Continues on individual failures so one broken dump
# doesn't abort the whole batch. Logs each dump to its own file under
# experiments/dumps/logs/ and prints a summary at the end.
#
# Expected wall-clock: 1-3 hours for all 8 remaining dumps. Safe overnight.
#
# Usage:
#     ./experiments/dumps/run_stream_c.sh              # all 8 + C1f follow-up
#     ./experiments/dumps/run_stream_c.sh --only C1a   # just one row
#     ./experiments/dumps/run_stream_c.sh --skip C1i   # skip the rolling-release Arch case
#     ./experiments/dumps/run_stream_c.sh --dry-run    # show commands without running
#
# Exit code: 0 if ALL dumps succeeded, 1 otherwise. Check the summary block
# and individual per-dump logs to triage failures.

set -uo pipefail   # NB: NOT -e — one failure must not abort the batch.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DUMPS_DIR="${REPO_ROOT}/experiments/dumps"
LOGS_DIR="${DUMPS_DIR}/logs"
ACQUIRE="${DUMPS_DIR}/acquire_dump.sh"
IMAGES="${DUMPS_DIR}/images"
mkdir -p "${LOGS_DIR}"

# Each row is a pipe-delimited spec:
#   row|distro|kernel|arch|image|tool|mode
# Adjust --kernel per-row as needed after seeing what uname -r reports.
# Tool matrix:
#   AVML — universal but fails on TCG-emulated /proc/kcore (size mismatch).
#          Only use for pre-5.5 kernels where LEMON has no eBPF read_kernel.
#   LEMON — eBPF CO-RE dumper, needs kernel >=5.5. Reliable on TCG.
#   LiME — last-resort; requires building kmod in-guest (slow).
STREAM_C_ROWS=(
    "C1a|centos-7|3.10.0-1160.el7|x86_64|${IMAGES}/CentOS-7-x86_64-GenericCloud-2009.qcow2|avml|full"        # 3.10 <5.5 -> AVML
    "C1b|debian-11|5.10.0-36-amd64|x86_64|${IMAGES}/debian-11-genericcloud-amd64.qcow2|lemon|full"            # 5.10 -> LEMON
    "C1c|fedora-41|6.11.4-301.fc41.x86_64|x86_64|${IMAGES}/Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2|lemon|full"  # 6.11 -> LEMON
    "C1d|alma-8|4.18.0-553.16.1.el8_10|x86_64|${IMAGES}/AlmaLinux-8-GenericCloud-latest.x86_64.qcow2|avml|full"  # 4.18 <5.5 -> AVML
    "C1f|ubuntu-24.04|6.8.0-106-generic|arm64|${DUMPS_DIR}/acquired/ubuntu-24.04-arm64.qcow2|avml|isf-only"    # dump exists; no tool
    "C1g|ubuntu-20.04|5.4.0-216-generic|x86_64|${IMAGES}/ubuntu-20.04-server-cloudimg-amd64.img|avml|full"     # 5.4 <5.5 -> AVML
    "C1h|ubuntu-22.04|5.15.0-131-generic|arm64|${IMAGES}/ubuntu-22.04-server-cloudimg-arm64.img|lemon|full"    # 5.15 -> LEMON
    "C1i|arch|6.12.0-arch1-1|x86_64|${IMAGES}/Arch-Linux-x86_64-cloudimg.qcow2|lemon|full"                     # 6.x -> LEMON
    "C1j|ubuntu-24.04|6.8.0-52-generic|x86_64|${IMAGES}/ubuntu-24.04-server-cloudimg-amd64.img|lemon|full"     # 6.8 -> LEMON
)

ONLY=""
SKIP=""
DRY_RUN=0

while (( $# > 0 )); do
    case "$1" in
        --only) ONLY="$2"; shift 2 ;;
        --skip) SKIP="${SKIP:+${SKIP},}$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            sed -n 's/^# \{0,1\}//p' "$0" | awk '/^$/{exit}{print}'
            exit 0
            ;;
        *) echo "unknown flag: $1" >&2; exit 2 ;;
    esac
done

log()   { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
START_EPOCH=$(date +%s)
RESULTS=()

for spec in "${STREAM_C_ROWS[@]}"; do
    IFS='|' read -r row distro kernel arch image tool mode <<< "${spec}"

    if [[ -n "${ONLY}" && "${row}" != "${ONLY}" ]]; then
        continue
    fi
    if [[ -n "${SKIP}" ]]; then
        # Match row against comma-separated skip list.
        case ",${SKIP}," in
            *,${row},*)
                log "SKIP ${row} (user-requested)"
                RESULTS+=("${row}|skipped|user-requested")
                continue
                ;;
        esac
    fi

    if [[ ! -f "${image}" ]]; then
        log "SKIP ${row}: image missing (${image})"
        RESULTS+=("${row}|skipped|image-missing")
        continue
    fi

    log "=== BEGIN ${row} (${distro} ${kernel} ${arch} ${tool} ${mode}) ==="
    per_dump_log="${LOGS_DIR}/stream_c_${row}.log"
    dump_start=$(date +%s)

    dry_flag=""
    (( DRY_RUN )) && dry_flag="--dry-run"

    if "${ACQUIRE}" \
        --distro "${distro}" \
        --kernel "${kernel}" \
        --arch "${arch}" \
        --image "${image}" \
        --tool "${tool}" \
        --mode "${mode}" \
        --stream-c-row "${row}" \
        ${dry_flag} > "${per_dump_log}" 2>&1
    then
        dump_elapsed=$(( $(date +%s) - dump_start ))
        log "  ${row} OK (${dump_elapsed}s, log=${per_dump_log})"
        RESULTS+=("${row}|ok|${dump_elapsed}s")
    else
        rc=$?
        dump_elapsed=$(( $(date +%s) - dump_start ))
        log "  ${row} FAIL rc=${rc} (${dump_elapsed}s, log=${per_dump_log})"
        RESULTS+=("${row}|fail-rc${rc}|${dump_elapsed}s")
    fi
done

total_elapsed=$(( $(date +%s) - START_EPOCH ))
log ""
log "=============================================="
log "Stream C batch done in $((total_elapsed / 60))m $((total_elapsed % 60))s"
log "=============================================="
ok_count=0
fail_count=0
for r in "${RESULTS[@]}"; do
    IFS='|' read -r row status detail <<< "${r}"
    printf '  %-6s %-18s %s\n' "${row}" "${status}" "${detail}" >&2
    case "${status}" in
        ok) ok_count=$(( ok_count + 1 )) ;;
        fail*) fail_count=$(( fail_count + 1 )) ;;
    esac
done
log ""
log "  ${ok_count} ok, ${fail_count} failed, $(( ${#RESULTS[@]} - ok_count - fail_count )) skipped"

if (( fail_count > 0 )); then
    exit 1
fi
exit 0
