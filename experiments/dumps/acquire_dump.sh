#!/usr/bin/env bash
# acquire_dump.sh — Stream C dump acquisition orchestrator
#
# Boots a cloud VM under QEMU, acquires a raw memory dump via AVML (default),
# LEMON, or LiME, pairs it with a dwarf2json ISF profile, captures a
# ground-truth `ps -ef` snapshot, and writes all artifacts into
# experiments/dumps/acquired/ plus a .meta.json sidecar. After the dump lands,
# runs Vol3 `pslist` on the host and diffs against the captured ps snapshot
# (strict acceptance criterion per Stream C scope).
#
# Design: host-side orchestrator, guest-side work runs over SSH. The user
# watches the QEMU console and this script's stage log; the script automates
# SSH, package install, tool upload, dump transport, and validation.
#
# Usage:
#   experiments/dumps/acquire_dump.sh \
#       --distro centos-7 \
#       --kernel 3.10.0-1160.el7 \
#       --arch x86_64 \
#       --image experiments/dumps/images/CentOS-7-x86_64-GenericCloud-2009.qcow2 \
#       --tool avml
#
# Flags (all required except --tool and --dry-run):
#   --distro NAME        Distro slug (e.g. centos-7, debian-11, fedora-37).
#   --kernel VERSION     Expected running kernel version inside the guest.
#   --arch ARCH          x86_64 | arm64
#   --image PATH         Cloud image qcow2 (will be copied to a per-run runtime).
#   --tool TOOL          avml (default) | lemon | lime | auto
#   --vm-name NAME       Override VM name (default: <distro>_<kernel>).
#   --ssh-user USER      Guest SSH user (default: derived from distro — ubuntu,
#                        debian, centos, fedora, arch, ec2-user).
#   --ssh-port PORT      Host port to forward to guest 22 (default: 2222).
#   --qemu-memory MB     Guest RAM (default: 4096 MB; raise for big dumps).
#   --qemu-cpus N        Guest vCPUs (default: 2).
#   --dry-run            Print what would happen, don't touch QEMU/guest.
#   --keep-running       Skip VM shutdown at the end (for manual inspection).
#
# Pre-conditions (checked at startup):
#   - qemu-system-<arch> on PATH (already verified: /opt/homebrew/bin/...)
#   - experiments/dumps/tools/avml exists (required for --tool avml)
#   - ssh, scp, ssh-keygen, genisoimage OR mkisofs OR xorriso for cloud-init
#   - python3 for .meta.json + manifest.json generation
#   - volatility3 (optional; Vol3 pslist validation is skipped with a warning
#     if missing rather than blocking dump acquisition)
#
# Output layout (all under experiments/dumps/acquired/):
#   <vm_name>_<kernel>.lime          # memory dump
#   <vm_name>_<kernel>.isf.json      # Vol3 profile from dwarf2json
#   <vm_name>_<kernel>.meta.json     # sidecar (extended schema)
#   <vm_name>_<kernel>.ps_at_dump.txt # ground-truth `ps -efww` pre-dump
#
# Stream C rows (C1a-C1j) live in dfrws_roadmap.md. After a successful run,
# call ./experiments/dumps/update_manifest.py to append the new pair to
# experiments/dumps/manifest.json and close the matching roadmap row manually.
#
# This script is idempotent over the artifact directory: if an artifact
# already exists, re-running with the same vm_name will refuse to clobber
# unless --force is passed. (Not yet implemented — add if needed.)

set -euo pipefail

# ---------------------------------------------------------------------------
# Config + CLI parsing
# ---------------------------------------------------------------------------

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DUMPS_DIR="${REPO_ROOT}/experiments/dumps"
ACQUIRED_DIR="${DUMPS_DIR}/acquired"
TOOLS_DIR="${DUMPS_DIR}/tools"
IMAGES_DIR="${DUMPS_DIR}/images"
SSH_DIR="${DUMPS_DIR}/ssh"
RUNTIME_DIR=""   # set per-run; temp dir under dumps/

DISTRO=""
KERNEL=""
ARCH=""
IMAGE=""
TOOL="avml"
VM_NAME=""
SSH_USER=""
SSH_PORT="2222"
QEMU_MEMORY_MB="4096"
QEMU_CPUS="2"
DRY_RUN=0
KEEP_RUNNING=0

usage() {
    sed -n 's/^# \{0,1\}//p' "$0" | head -60
    exit 1
}

log() {
    printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2
}

die() {
    printf '[FATAL] %s\n' "$*" >&2
    exit 1
}

run_or_dry() {
    if (( DRY_RUN )); then
        printf '[DRY] %s\n' "$*" >&2
    else
        eval "$@"
    fi
}

while (( $# > 0 )); do
    case "$1" in
        --distro) DISTRO="$2"; shift 2 ;;
        --kernel) KERNEL="$2"; shift 2 ;;
        --arch)   ARCH="$2"; shift 2 ;;
        --image)  IMAGE="$2"; shift 2 ;;
        --tool)   TOOL="$2"; shift 2 ;;
        --vm-name) VM_NAME="$2"; shift 2 ;;
        --ssh-user) SSH_USER="$2"; shift 2 ;;
        --ssh-port) SSH_PORT="$2"; shift 2 ;;
        --qemu-memory) QEMU_MEMORY_MB="$2"; shift 2 ;;
        --qemu-cpus) QEMU_CPUS="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --keep-running) KEEP_RUNNING=1; shift ;;
        -h|--help) usage ;;
        *) die "unknown flag: $1 (use --help)" ;;
    esac
done

[[ -n "${DISTRO}" ]]  || die "--distro is required"
[[ -n "${KERNEL}" ]]  || die "--kernel is required"
[[ -n "${ARCH}" ]]    || die "--arch is required"
[[ -n "${IMAGE}" ]]   || die "--image is required"
[[ -f "${IMAGE}" ]]   || die "image not found: ${IMAGE}"

case "${TOOL}" in
    avml|lemon|lime|auto) ;;
    *) die "--tool must be one of: avml, lemon, lime, auto (got ${TOOL})" ;;
esac

case "${ARCH}" in
    x86_64|arm64) ;;
    *) die "--arch must be x86_64 or arm64 (got ${ARCH})" ;;
esac

VM_NAME="${VM_NAME:-${DISTRO}_${KERNEL}}"
VM_NAME="${VM_NAME//\//_}"   # slash-proofing
ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"

if [[ -z "${SSH_USER}" ]]; then
    case "${DISTRO}" in
        ubuntu*|debian*) SSH_USER="ubuntu" ;;
        centos*)         SSH_USER="centos" ;;
        rocky*|alma*)    SSH_USER="rocky" ;;
        fedora*)         SSH_USER="fedora" ;;
        arch*)           SSH_USER="arch" ;;
        *)               SSH_USER="root" ;;
    esac
fi

# ---------------------------------------------------------------------------
# Stage 0 — host preflight
# ---------------------------------------------------------------------------

preflight() {
    log "Stage 0: preflight"
    local qemu_bin
    case "${ARCH}" in
        x86_64) qemu_bin="qemu-system-x86_64" ;;
        arm64)  qemu_bin="qemu-system-aarch64" ;;
    esac
    command -v "${qemu_bin}" >/dev/null 2>&1 \
        || die "missing ${qemu_bin} on PATH (brew install qemu)"
    command -v ssh >/dev/null 2>&1 || die "ssh missing"
    command -v scp >/dev/null 2>&1 || die "scp missing"
    command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen missing"
    command -v python3 >/dev/null 2>&1 || die "python3 missing (for sidecar)"

    # Cloud-init ISO tool: try xorriso → mkisofs → genisoimage.
    local iso_tool=""
    for c in xorriso mkisofs genisoimage hdiutil; do
        if command -v "${c}" >/dev/null 2>&1; then
            iso_tool="${c}"
            break
        fi
    done
    [[ -n "${iso_tool}" ]] \
        || die "need one of: xorriso, mkisofs, genisoimage, hdiutil (brew install xorriso)"
    ISO_TOOL="${iso_tool}"

    mkdir -p "${ACQUIRED_DIR}" "${TOOLS_DIR}" "${IMAGES_DIR}" "${SSH_DIR}"

    if [[ "${TOOL}" == "avml" || "${TOOL}" == "auto" ]]; then
        [[ -x "${TOOLS_DIR}/avml" ]] \
            || die "experiments/dumps/tools/avml not present (--tool avml requested)"
    fi

    log "  qemu=${qemu_bin}  iso=${ISO_TOOL}  tool=${TOOL}  arch=${ARCH}  vm_name=${VM_NAME}"
}

# ---------------------------------------------------------------------------
# Stage 1 — SSH key setup (persistent, reused across dumps)
# ---------------------------------------------------------------------------

ensure_ssh_key() {
    log "Stage 1: SSH key"
    local key="${SSH_DIR}/id_ed25519"
    if [[ ! -f "${key}" ]]; then
        log "  generating persistent key at ${key}"
        run_or_dry "ssh-keygen -t ed25519 -N '' -f '${key}' -C 'pakunoda-stream-c@local'"
    else
        log "  reusing existing key ${key}"
    fi
    SSH_KEY="${key}"
    SSH_PUB="$(cat "${key}.pub" 2>/dev/null || echo 'DRY_RUN_FAKE_PUBKEY')"
}

# ---------------------------------------------------------------------------
# Stage 2 — cloud-init seed ISO (user-data + meta-data)
# ---------------------------------------------------------------------------

build_cloud_init_iso() {
    log "Stage 2: cloud-init seed ISO"
    RUNTIME_DIR="$(mktemp -d "${DUMPS_DIR}/.run_${VM_NAME}_XXXXXX")"
    local cidata="${RUNTIME_DIR}/cidata"
    mkdir -p "${cidata}"

    cat > "${cidata}/user-data" <<EOF
#cloud-config
hostname: ${VM_NAME}
users:
  - name: ${SSH_USER}
    sudo: ['ALL=(ALL) NOPASSWD:ALL']
    shell: /bin/bash
    ssh_authorized_keys:
      - ${SSH_PUB}
ssh_pwauth: false
disable_root: false
EOF

    cat > "${cidata}/meta-data" <<EOF
instance-id: ${VM_NAME}
local-hostname: ${VM_NAME}
EOF

    local iso="${RUNTIME_DIR}/seed.iso"
    case "${ISO_TOOL}" in
        xorriso)
            run_or_dry "xorriso -as mkisofs -output '${iso}' -volid cidata -joliet -rock '${cidata}/user-data' '${cidata}/meta-data'"
            ;;
        mkisofs|genisoimage)
            run_or_dry "${ISO_TOOL} -output '${iso}' -volid cidata -joliet -rock '${cidata}/user-data' '${cidata}/meta-data'"
            ;;
        hdiutil)
            run_or_dry "hdiutil makehybrid -o '${iso}' -hfs -joliet -iso -default-volume-name cidata '${cidata}'"
            ;;
    esac
    SEED_ISO="${iso}"
    log "  seed ISO at ${SEED_ISO}"
}

# ---------------------------------------------------------------------------
# Stage 3 — working copy of the base image (preserve the pristine qcow2)
# ---------------------------------------------------------------------------

clone_image() {
    log "Stage 3: working qcow2"
    local dst="${RUNTIME_DIR}/${VM_NAME}.qcow2"
    # Use qemu-img backing-file so the base image stays pristine and we don't
    # eat 3+ GB per run. If qemu-img isn't available, fall back to full copy.
    if command -v qemu-img >/dev/null 2>&1; then
        run_or_dry "qemu-img create -f qcow2 -F qcow2 -b '${IMAGE}' '${dst}'"
    else
        run_or_dry "cp '${IMAGE}' '${dst}'"
    fi
    WORKING_IMAGE="${dst}"
    log "  working copy ${WORKING_IMAGE}"
}

# ---------------------------------------------------------------------------
# Stage 4 — boot QEMU in background, wait for SSH
# ---------------------------------------------------------------------------

boot_vm() {
    log "Stage 4: boot VM"
    local qemu_bin
    local accel="tcg"   # TCG is the universal default (works on all hosts).
    local machine_args=()
    case "${ARCH}" in
        x86_64)
            qemu_bin="qemu-system-x86_64"
            # On Apple Silicon, HVF doesn't help x86 guests — stay TCG.
            machine_args+=(-machine q35)
            ;;
        arm64)
            qemu_bin="qemu-system-aarch64"
            if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]]; then
                accel="hvf"
            fi
            machine_args+=(-machine virt -cpu host)
            # UEFI firmware required for ARM64 cloud images
            local efi="$(brew --prefix 2>/dev/null)/share/qemu/edk2-aarch64-code.fd"
            [[ -f "${efi}" ]] || efi="/usr/share/AAVMF/AAVMF_CODE.fd"
            [[ -f "${efi}" ]] || die "need EDK2 aarch64 firmware (install qemu via brew)"
            machine_args+=(-drive "if=pflash,format=raw,readonly=on,file=${efi}")
            ;;
    esac

    local pidfile="${RUNTIME_DIR}/qemu.pid"
    local monitor="${RUNTIME_DIR}/qemu.monitor"

    local cmd=(
        "${qemu_bin}"
        -accel "${accel}"
        "${machine_args[@]}"
        -m "${QEMU_MEMORY_MB}"
        -smp "${QEMU_CPUS}"
        -drive "file=${WORKING_IMAGE},if=virtio"
        -drive "file=${SEED_ISO},if=virtio,format=raw"
        -netdev "user,id=net0,hostfwd=tcp::${SSH_PORT}-:22"
        -device "virtio-net,netdev=net0"
        -nographic
        -serial "file:${RUNTIME_DIR}/serial.log"
        -pidfile "${pidfile}"
        -monitor "unix:${monitor},server,nowait"
        -daemonize
    )

    log "  ${cmd[*]}"
    run_or_dry "'${cmd[@]}'"

    if (( DRY_RUN )); then
        QEMU_PID="DRY"
        return
    fi
    sleep 2
    QEMU_PID="$(cat "${pidfile}" 2>/dev/null || echo 0)"
    [[ "${QEMU_PID}" != "0" ]] || die "qemu failed to daemonize (check ${RUNTIME_DIR}/serial.log)"
    log "  QEMU pid=${QEMU_PID}, serial log=${RUNTIME_DIR}/serial.log"
    QEMU_MONITOR="${monitor}"
}

wait_for_ssh() {
    log "Stage 4b: wait for SSH (cloud-init typically 90–300s on first boot)"
    if (( DRY_RUN )); then
        log "  DRY: skipping"
        return
    fi
    local max_s=600 start
    start="$(date +%s)"
    while true; do
        if ssh -i "${SSH_KEY}" -p "${SSH_PORT}" \
               -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
               -o ConnectTimeout=5 -o BatchMode=yes \
               "${SSH_USER}@127.0.0.1" true 2>/dev/null; then
            log "  SSH up after $(( $(date +%s) - start ))s"
            return
        fi
        if (( $(date +%s) - start > max_s )); then
            die "SSH did not come up within ${max_s}s (see ${RUNTIME_DIR}/serial.log)"
        fi
        sleep 5
    done
}

# ---------------------------------------------------------------------------
# Stage 5 — in-guest: install packages, stage tools, capture ps, dump
# ---------------------------------------------------------------------------

guest_ssh() {
    ssh -i "${SSH_KEY}" -p "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "${SSH_USER}@127.0.0.1" "$@"
}

guest_scp() {
    scp -i "${SSH_KEY}" -P "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "$@"
}

install_guest_toolchain() {
    log "Stage 5a: install guest toolchain"
    # Package manager detection in-guest
    local pm_cmd
    read -r pm_cmd <<'EOF'
if command -v apt-get >/dev/null; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates linux-headers-$(uname -r) build-essential dwarves zstd
elif command -v dnf >/dev/null; then
  sudo dnf install -y -q curl ca-certificates kernel-devel-$(uname -r) kernel-debuginfo-$(uname -r) gcc make elfutils-libelf-devel
elif command -v yum >/dev/null; then
  sudo yum install -y -q curl ca-certificates kernel-devel-$(uname -r) kernel-debuginfo-$(uname -r) gcc make
elif command -v pacman >/dev/null; then
  sudo pacman -Sy --noconfirm curl ca-certificates linux-headers base-devel
else
  echo "no known package manager"; exit 1
fi
EOF
    run_or_dry "guest_ssh '${pm_cmd}'"
}

stage_avml_in_guest() {
    log "Stage 5b: stage AVML in guest"
    run_or_dry "guest_scp '${TOOLS_DIR}/avml' '${SSH_USER}@127.0.0.1:~/avml'"
    run_or_dry "guest_ssh 'chmod +x ~/avml'"
}

stage_lemon_in_guest() {
    log "Stage 5b: stage LEMON in guest"
    local lemon_bin="${TOOLS_DIR}/lemon.core.$( [[ "${ARCH}" == "x86_64" ]] && echo x64 || echo arm64 )"
    if [[ ! -x "${lemon_bin}" ]]; then
        log "  fetching LEMON release binary..."
        local asset
        case "${ARCH}" in
            x86_64) asset="lemon.core.x64" ;;
            arm64)  asset="lemon.core.arm64" ;;
        esac
        run_or_dry "gh release download --repo eurecom-s3/lemon --pattern '${asset}' --dir '${TOOLS_DIR}' || curl -L -o '${lemon_bin}' 'https://github.com/eurecom-s3/lemon/releases/latest/download/${asset}'"
        run_or_dry "chmod +x '${lemon_bin}'"
    fi
    run_or_dry "guest_scp '${lemon_bin}' '${SSH_USER}@127.0.0.1:~/lemon'"
    run_or_dry "guest_ssh 'chmod +x ~/lemon'"
}

stage_lime_in_guest() {
    log "Stage 5b: build LiME in guest"
    local build_script
    read -r build_script <<'EOF'
set -e
if [[ ! -d ~/LiME ]]; then
  git clone --depth=1 https://github.com/504ensicsLabs/LiME.git ~/LiME
fi
cd ~/LiME/src
make -s
ls -la lime*.ko
EOF
    run_or_dry "guest_ssh '${build_script}'"
}

stage_dwarf2json_in_guest() {
    log "Stage 5c: fetch dwarf2json binary in guest"
    local arch_suffix
    case "${ARCH}" in
        x86_64) arch_suffix="linux-amd64" ;;
        arm64)  arch_suffix="linux-arm64" ;;
    esac
    local fetch_cmd
    read -r fetch_cmd <<EOF
if [[ ! -x ~/dwarf2json ]]; then
  curl -L -o /tmp/d2j.tar.gz \\
    https://github.com/volatilityfoundation/dwarf2json/releases/latest/download/dwarf2json-${arch_suffix}.tar.gz 2>/dev/null || true
  if [[ -s /tmp/d2j.tar.gz ]]; then
    tar -xzf /tmp/d2j.tar.gz -C ~ && chmod +x ~/dwarf2json
  else
    # Fall back to source build — dwarf2json is a go program.
    sudo apt-get install -y -qq golang-go 2>/dev/null || sudo dnf install -y -q go 2>/dev/null || true
    git clone --depth=1 https://github.com/volatilityfoundation/dwarf2json.git /tmp/dwarf2json
    cd /tmp/dwarf2json && go build && cp dwarf2json ~/dwarf2json
  fi
fi
~/dwarf2json --help >/dev/null
EOF
    run_or_dry "guest_ssh '${fetch_cmd}'"
}

capture_ps_snapshot() {
    log "Stage 5d: capture ground-truth ps -efww"
    local ps_file="${ARTIFACT_BASE}.ps_at_dump.txt"
    run_or_dry "guest_ssh 'ps -efww' > '${ps_file}'"
    log "  saved ${ps_file}"
    PS_SNAPSHOT="${ps_file}"
}

do_dump() {
    log "Stage 5e: acquire memory dump via ${TOOL}"
    local dump_file="${ARTIFACT_BASE}.lime"
    case "${TOOL}" in
        avml)
            run_or_dry "guest_ssh 'sudo ~/avml /tmp/dump.lime'"
            run_or_dry "guest_scp '${SSH_USER}@127.0.0.1:/tmp/dump.lime' '${dump_file}'"
            run_or_dry "guest_ssh 'rm -f /tmp/dump.lime'"
            ;;
        lemon)
            run_or_dry "guest_ssh 'sudo ~/lemon -d /tmp/dump.lime'"
            run_or_dry "guest_scp '${SSH_USER}@127.0.0.1:/tmp/dump.lime' '${dump_file}'"
            run_or_dry "guest_ssh 'rm -f /tmp/dump.lime'"
            ;;
        lime)
            run_or_dry "guest_ssh 'sudo insmod ~/LiME/src/lime-\$(uname -r).ko \"path=/tmp/dump.lime format=lime\" && sudo rmmod lime'"
            run_or_dry "guest_scp '${SSH_USER}@127.0.0.1:/tmp/dump.lime' '${dump_file}'"
            run_or_dry "guest_ssh 'sudo rm -f /tmp/dump.lime'"
            ;;
        auto)
            die "--tool auto not yet implemented; pick avml/lemon/lime explicitly"
            ;;
    esac
    DUMP_FILE="${dump_file}"
    log "  wrote ${DUMP_FILE}"
}

do_dwarf2json() {
    log "Stage 5f: build ISF profile via dwarf2json"
    local isf_file="${ARTIFACT_BASE}.isf.json"
    local vmlinux_locate
    read -r vmlinux_locate <<'EOF'
set -e
for p in \
    /usr/lib/debug/lib/modules/$(uname -r)/vmlinux \
    /usr/lib/debug/boot/vmlinux-$(uname -r) \
    /boot/vmlinux-$(uname -r) \
    /usr/src/kernels/$(uname -r)/vmlinux; do
  if [[ -f "$p" ]]; then echo "$p"; exit 0; fi
done
echo "NOT_FOUND" >&2; exit 1
EOF
    local vmlinux
    if (( DRY_RUN )); then
        vmlinux="DRY_VMLINUX"
    else
        vmlinux="$(guest_ssh "${vmlinux_locate}")"
        [[ "${vmlinux}" != "NOT_FOUND" ]] || die "no vmlinux found in guest (install kernel-debuginfo or linux-image-dbg)"
    fi
    log "  guest vmlinux=${vmlinux}"
    run_or_dry "guest_ssh '~/dwarf2json linux --elf \"${vmlinux}\" > /tmp/profile.isf.json'"
    run_or_dry "guest_scp '${SSH_USER}@127.0.0.1:/tmp/profile.isf.json' '${isf_file}'"
    ISF_FILE="${isf_file}"
    log "  wrote ${ISF_FILE}"
}

# ---------------------------------------------------------------------------
# Stage 6 — sidecar + sha256s
# ---------------------------------------------------------------------------

sha256_of() {
    if (( DRY_RUN )); then
        echo "DRY_SHA256"
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

write_meta_json() {
    log "Stage 6: write .meta.json sidecar"
    local meta="${ARTIFACT_BASE}.meta.json"
    local dump_sha isf_sha ps_sha dump_size
    dump_sha="$(sha256_of "${DUMP_FILE}")"
    isf_sha="$(sha256_of "${ISF_FILE}")"
    ps_sha="$(sha256_of "${PS_SNAPSHOT}")"
    if (( DRY_RUN )); then
        dump_size=0
    else
        dump_size="$(stat -f%z "${DUMP_FILE}" 2>/dev/null || stat -c%s "${DUMP_FILE}")"
    fi

    python3 - "${meta}" <<PY
import json, sys
from datetime import datetime, timezone
out = {
    "vm_name": "${VM_NAME}",
    "distro": "${DISTRO}",
    "kernel_version": "${KERNEL}",
    "architecture": "${ARCH}",
    "acquisition_tool": "${TOOL}",
    "dump_format": "lime",
    "dump_path": "${DUMP_FILE#${REPO_ROOT}/}",
    "dump_size_bytes": ${dump_size},
    "dump_sha256": "${dump_sha}",
    "isf_path": "${ISF_FILE#${REPO_ROOT}/}",
    "isf_sha256": "${isf_sha}",
    "ps_at_dump_path": "${PS_SNAPSHOT#${REPO_ROOT}/}",
    "ps_at_dump_sha256": "${ps_sha}",
    "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "btf_available": None,
    "ebpf_available": None,
    "randstruct": None,
    "kaslr": None,
    "la57": None,
    "qemu_cmdline_hint": "${QEMU_MEMORY_MB}MB ${QEMU_CPUS}vCPU",
    "vol3_pslist_validated": None,
    "notes": "Acquired via ${TOOL} from ${DISTRO} (${ARCH}) cloud image booted under QEMU.",
}
with open(sys.argv[1], "w") as f:
    json.dump(out, f, indent=2, sort_keys=False)
    f.write("\n")
PY
    META_FILE="${meta}"
    log "  wrote ${META_FILE}"
}

# ---------------------------------------------------------------------------
# Stage 7 — Vol3 pslist strict validation
# ---------------------------------------------------------------------------

run_vol3_pslist() {
    log "Stage 7: Vol3 pslist strict validation"
    if ! command -v vol >/dev/null 2>&1 && ! python3 -c "import volatility3" 2>/dev/null; then
        log "  volatility3 not on host — skipping strict validation (mark validated=null in manifest)"
        VOL3_VALIDATED="skipped"
        return
    fi

    local vol_out="${ARTIFACT_BASE}.vol3_pslist.txt"
    local vol_cmd="python3 -m volatility3.cli -f '${DUMP_FILE}' -s '$(dirname "${ISF_FILE}")' linux.pslist"
    run_or_dry "${vol_cmd} > '${vol_out}' 2>&1 || true"
    log "  wrote ${vol_out}"

    # Strict acceptance: every PID in ps_at_dump.txt must appear in vol3 output.
    if (( DRY_RUN )); then
        VOL3_VALIDATED="dry"
        return
    fi
    local missing
    missing=$(
        awk 'NR>1 {print $2}' "${PS_SNAPSHOT}" \
            | sort -u \
            | while read -r pid; do
                [[ -z "$pid" ]] && continue
                grep -qE "^\s*[0-9]+\s+${pid}\b|\b${pid}\b" "${vol_out}" || echo "$pid"
            done
    )
    if [[ -z "${missing}" ]]; then
        log "  STRICT PASS: all ground-truth PIDs present in Vol3 pslist"
        VOL3_VALIDATED="pass"
    else
        log "  STRICT FAIL: ${missing//$'\n'/,} missing from Vol3 output"
        VOL3_VALIDATED="fail"
    fi
}

# ---------------------------------------------------------------------------
# Stage 8 — teardown
# ---------------------------------------------------------------------------

teardown_vm() {
    log "Stage 8: teardown"
    if (( DRY_RUN )); then
        log "  DRY: would shut down VM"
        return
    fi
    if (( KEEP_RUNNING )); then
        log "  --keep-running: VM still at pid=${QEMU_PID}, ssh -i ${SSH_KEY} -p ${SSH_PORT} ${SSH_USER}@127.0.0.1"
        return
    fi
    if [[ -S "${QEMU_MONITOR}" ]]; then
        echo "system_powerdown" | nc -U -q1 "${QEMU_MONITOR}" 2>/dev/null || true
        sleep 3
    fi
    if kill -0 "${QEMU_PID}" 2>/dev/null; then
        log "  forcing QEMU shutdown"
        kill "${QEMU_PID}" 2>/dev/null || true
    fi
    # Keep RUNTIME_DIR around on failure so the user can inspect serial log.
    if [[ "${VOL3_VALIDATED:-}" == "pass" ]]; then
        rm -rf "${RUNTIME_DIR}"
        log "  cleaned ${RUNTIME_DIR}"
    else
        log "  leaving ${RUNTIME_DIR} for inspection (serial log + cidata)"
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
    preflight
    ensure_ssh_key
    build_cloud_init_iso
    clone_image
    boot_vm
    wait_for_ssh
    install_guest_toolchain
    case "${TOOL}" in
        avml) stage_avml_in_guest ;;
        lemon) stage_lemon_in_guest ;;
        lime) stage_lime_in_guest ;;
    esac
    stage_dwarf2json_in_guest
    capture_ps_snapshot
    do_dump
    do_dwarf2json
    write_meta_json
    run_vol3_pslist
    teardown_vm

    log "DONE: ${VM_NAME}"
    log "  dump: ${DUMP_FILE}"
    log "  isf:  ${ISF_FILE}"
    log "  meta: ${META_FILE}"
    log "  ps:   ${PS_SNAPSHOT}"
    log "  vol3: ${VOL3_VALIDATED:-unknown}"
    log "Next: python3 experiments/dumps/update_manifest.py --meta ${META_FILE} --stream-c-row <C1x>"
}

main "$@"
