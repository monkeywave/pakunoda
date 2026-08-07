#!/usr/bin/env bash
# run_stream_c2.sh — batch runner for Stream C2 evaluation expansion.
#
# Adds ~10 new distributions to address reviewer feedback (M2):
#   - Tier 1: AlmaLinux 9, Debian 12, openSUSE Leap 15.6, Fedora 40,
#             Rocky 9, Debian 12 ARM64, Ubuntu 24.10
#   - Tier 2: Alpine 3.20, Amazon Linux 2023, Oracle Linux 8
#
# Usage:
#   ./experiments/dumps/run_stream_c2.sh              # all rows
#   ./experiments/dumps/run_stream_c2.sh --only C2a   # just one row
#   ./experiments/dumps/run_stream_c2.sh --skip C2h   # skip Alpine
#   ./experiments/dumps/run_stream_c2.sh --dry-run    # show commands only
#
# Prerequisite: download_images.sh must have been run first.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${REPO_ROOT}/experiments/dumps/acquire_dump.sh"
LOGDIR="${REPO_ROOT}/experiments/dumps/logs"
mkdir -p "${LOGDIR}"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# ---------------------------------------------------------------------------
# Row specifications: id|distro|kernel|arch|image|tool|mode
# ---------------------------------------------------------------------------
# Tool matrix:
#   AVML   — universal (kernel >=3.16), via /proc/kcore
#   LEMON  — eBPF CO-RE (kernel >=5.5), fast
#   LiME   — everywhere but slow (builds kernel module in-guest)
#
# Kernel version is the EXPECTED version inside the cloud image, and it is
# also what every artifact filename and the meta.json `kernel_version` field
# are built from. It is NOT discovered from the guest.
# If the guest boots a different version (e.g., security updates), acquire_dump.sh
# detects the real `uname -r` at Stage 4c and ABORTS the run rather than
# mislabelling the artifacts; it never renames them for you. Fix the row below
# to the version it reports, then re-run. (An earlier version of this comment
# claimed the script would adopt the guest's running kernel by itself. It never
# did, and that is how two mislabelled corpus rows got in.)
# ---------------------------------------------------------------------------
ROWS=(
    # Tier 1 — Easy, high forensic relevance
    "C2a|alma-9|5.14.0-427.el9|x86_64|AlmaLinux-9-GenericCloud-latest.x86_64.qcow2|avml|full"
    "C2b|debian-12|6.1.0-28-amd64|x86_64|debian-12-genericcloud-amd64.qcow2|lemon|full"
    "C2c|opensuse-leap-15.6|6.4.0-150600.23-default|x86_64|openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2|lemon|full"
    "C2d|rocky-9|5.14.0-427.el9|x86_64|Rocky-9-GenericCloud-Base.latest.x86_64.qcow2|avml|full"
    "C2e|fedora-40|6.8.5-301.fc40.x86_64|x86_64|Fedora-Cloud-Base-Generic.x86_64-40-1.14.qcow2|lemon|full"
    "C2f|debian-12|6.1.0-28-arm64|arm64|debian-12-genericcloud-arm64.qcow2|lime|full"
    "C2g|ubuntu-25.04|6.14.0-15-generic|x86_64|ubuntu-25.04-server-cloudimg-amd64.img|lemon|full"
    # Tier 2 — Moderate difficulty, high reviewer value
    "C2h|alpine-3.20|6.6.63-0-lts|x86_64|nocloud_alpine-3.20.0-x86_64-bios-cloudinit-r0.qcow2|lime|full"
    "C2i|al2023|6.1.115-126.197.amzn2023|x86_64|al2023-kvm-2023.7-kernel-6.1-x86_64.xfs.gpt.qcow2|lemon|full"
    "C2j|oracle-8|5.15.0-300.163.18.el8uek|x86_64|OracleLinux-R8-U10-x86_64-GenericCloud.qcow2|avml|full"
    # Tier 3 — Additional easy dumps for count
    "C2k|debian-10|4.19.0-27-amd64|x86_64|debian-10-genericcloud-amd64.qcow2|avml|full"
    "C2l|ubuntu-18.04|4.15.0-213-generic|x86_64|ubuntu-18.04-server-cloudimg-amd64.img|avml|full"
)

# ---------------------------------------------------------------------------
# Parse CLI flags
# ---------------------------------------------------------------------------
DRY_RUN=false
ONLY=""
SKIP=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --only)    ONLY="$2"; shift 2 ;;
        --skip)    SKIP="$2"; shift 2 ;;
        *) echo "Unknown flag: $1" >&2; exit 1 ;;
    esac
done

# ---------------------------------------------------------------------------
# Run each row
# ---------------------------------------------------------------------------
TOTAL=${#ROWS[@]}
PASS=0
FAIL=0
SKIPPED=0

for row in "${ROWS[@]}"; do
    IFS='|' read -r slug distro kernel arch image tool mode <<< "${row}"

    # Filter logic
    if [[ -n "${ONLY}" && "${slug}" != "${ONLY}" ]]; then
        continue
    fi
    if [[ -n "${SKIP}" && "${slug}" == "${SKIP}" ]]; then
        log "SKIP ${slug} (--skip)"
        ((SKIPPED++))
        continue
    fi

    IMAGE_PATH="${REPO_ROOT}/experiments/dumps/images/${image}"
    if [[ ! -f "${IMAGE_PATH}" ]]; then
        log "SKIP ${slug}: image not found: ${image} (run download_images.sh first)"
        ((SKIPPED++))
        continue
    fi

    CMD=(
        "${SCRIPT}"
        --distro "${distro}"
        --kernel "${kernel}"
        --arch "${arch}"
        --image "${IMAGE_PATH}"
        --tool "${tool}"
        --mode "${mode}"
        --stream-c-row "${slug}"
    )

    LOGFILE="${LOGDIR}/stream_c2_${slug}.log"

    if ${DRY_RUN}; then
        log "DRY-RUN ${slug}: ${CMD[*]}"
        continue
    fi

    log "START ${slug} (${distro} ${kernel} ${arch}, tool=${tool})"
    log "  log: ${LOGFILE}"

    if "${CMD[@]}" > "${LOGFILE}" 2>&1; then
        log "PASS ${slug}"
        ((PASS++))
    else
        log "FAIL ${slug} (rc=$?); see ${LOGFILE}"
        ((FAIL++))
    fi
done

log "DONE: ${PASS} pass, ${FAIL} fail, ${SKIPPED} skipped (of ${TOTAL} total)"
[[ ${FAIL} -eq 0 ]] || exit 1
