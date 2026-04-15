#!/usr/bin/env bash
# acquire_dump.sh — Stream C dump acquisition orchestrator
#
# Boots a cloud VM under QEMU, acquires a raw memory dump via AVML (default),
# LEMON, or LiME, pairs it with a dwarf2json ISF profile, captures a
# ground-truth `ps -efww` snapshot, and writes all artifacts into
# experiments/dumps/acquired/ plus a .meta.json sidecar. After the dump lands,
# runs Vol3 `pslist` on the host and diffs against the captured ps snapshot
# (strict acceptance criterion per Stream C scope).
#
# Design: host-side orchestrator. Guest-side work runs over SSH via heredoc
# pipes (not eval'd strings) so in-guest `$(uname -r)` / `$()` substitutions
# work correctly. The script runs non-interactively and is safe for background
# invocation from a batch runner.
#
# Usage:
#   experiments/dumps/acquire_dump.sh \
#       --distro centos-7 \
#       --kernel 3.10.0-1160.el7 \
#       --arch x86_64 \
#       --image experiments/dumps/images/CentOS-7-x86_64-GenericCloud-2009.qcow2 \
#       --tool avml
#
# Flags:
#   --distro NAME        Distro slug (centos-7, debian-11, fedora-37, rocky-8,
#                        ubuntu-20.04, ubuntu-22.04, ubuntu-24.04, arch).
#                        Dispatches per-distro package + kernel-debuginfo logic.
#   --kernel VERSION     Expected running kernel version inside the guest.
#   --arch ARCH          x86_64 | arm64
#   --image PATH         Cloud image qcow2/img (host path). Backed via qemu-img
#                        so the base image stays pristine.
#   --tool TOOL          avml (default) | lemon | lime. See tool matrix below.
#   --mode MODE          full (default) = dump + isf + validate.
#                        isf-only = skip memory dump, only build dwarf2json ISF
#                          (use when a dump already exists, e.g. C1f follow-up).
#                        dump-only = skip dwarf2json (rare).
#   --vm-name NAME       Override VM name (default: <distro>_<kernel>).
#   --ssh-user USER      Guest SSH user (default: derived from distro).
#   --ssh-port PORT      Host port forwarded to guest 22 (default: 2222).
#   --qemu-memory MB     Guest RAM (default: 4096).
#   --qemu-cpus N        Guest vCPUs (default: 2).
#   --stream-c-row SLUG  e.g. C1a. If set, script calls update_manifest.py
#                        automatically on success.
#   --dry-run            Print stages without booting QEMU or touching guest.
#   --keep-running       Don't shut down VM at end.
#
# Tool compatibility matrix:
#   AVML  — works on kernel >=3.16 via /proc/kcore. Universal. Default.
#   LEMON — works on kernel >=5.5 (needs bpf_probe_read_kernel). CORE eBPF.
#           FAILS on CentOS 7 (3.10), Debian 10 (4.19), Ubuntu 18.04 (4.15).
#   LiME  — works everywhere BUT requires matching kernel headers + build
#           toolchain in the guest. Slow to stage. Fallback of last resort.
#
# Pre-conditions (checked at startup):
#   - qemu-system-<arch> on PATH
#   - ssh, scp, ssh-keygen, python3
#   - One of: xorriso, mkisofs, genisoimage, hdiutil (for cloud-init seed ISO)
#   - experiments/dumps/tools/avml (for --tool avml)
#
# Artifact layout under experiments/dumps/acquired/:
#   <vm_name>.lime              (skipped if --mode isf-only)
#   <vm_name>.isf.json          (skipped if --mode dump-only)
#   <vm_name>.meta.json         schema v2 (extended with sha256 + ps_at_dump)
#   <vm_name>.ps_at_dump.txt    captured pre-dump
#
# After success, optionally runs:
#   python3 experiments/dumps/update_manifest.py --meta <meta> --stream-c-row <row>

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
LOGS_DIR="${DUMPS_DIR}/logs"
RUNTIME_DIR=""

DISTRO=""
KERNEL=""
ARCH=""
IMAGE=""
TOOL="avml"
MODE="full"
VM_NAME=""
SSH_USER=""
SSH_PORT="2222"
QEMU_MEMORY_MB="8192"
QEMU_CPUS="2"
STREAM_C_ROW=""
DRY_RUN=0
KEEP_RUNNING=0

usage() {
    sed -n 's/^# \{0,1\}//p' "$0" | awk '/^$/{exit}{print}'
    exit 1
}

log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '[FATAL] %s\n' "$*" >&2; exit 1; }
step() { log "=== $* ==="; }

while (( $# > 0 )); do
    case "$1" in
        --distro) DISTRO="$2"; shift 2 ;;
        --kernel) KERNEL="$2"; shift 2 ;;
        --arch)   ARCH="$2"; shift 2 ;;
        --image)  IMAGE="$2"; shift 2 ;;
        --tool)   TOOL="$2"; shift 2 ;;
        --mode)   MODE="$2"; shift 2 ;;
        --vm-name) VM_NAME="$2"; shift 2 ;;
        --ssh-user) SSH_USER="$2"; shift 2 ;;
        --ssh-port) SSH_PORT="$2"; shift 2 ;;
        --qemu-memory) QEMU_MEMORY_MB="$2"; shift 2 ;;
        --qemu-cpus) QEMU_CPUS="$2"; shift 2 ;;
        --stream-c-row) STREAM_C_ROW="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --keep-running) KEEP_RUNNING=1; shift ;;
        -h|--help) usage ;;
        *) die "unknown flag: $1 (use --help)" ;;
    esac
done

[[ -n "${DISTRO}" ]] || die "--distro is required"
[[ -n "${KERNEL}" ]] || die "--kernel is required"
[[ -n "${ARCH}" ]]   || die "--arch is required"
[[ -n "${IMAGE}" ]]  || die "--image is required"
[[ -f "${IMAGE}" ]]  || die "image not found: ${IMAGE}"

case "${TOOL}" in
    avml|lemon|lime) ;;
    *) die "--tool must be avml|lemon|lime (got ${TOOL})" ;;
esac

case "${MODE}" in
    full|isf-only|dump-only) ;;
    *) die "--mode must be full|isf-only|dump-only (got ${MODE})" ;;
esac

case "${ARCH}" in
    x86_64|arm64) ;;
    *) die "--arch must be x86_64 or arm64 (got ${ARCH})" ;;
esac

VM_NAME="${VM_NAME:-${DISTRO}_${KERNEL}}"
VM_NAME="${VM_NAME//\//_}"
ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"

# Default SSH user per distro.
if [[ -z "${SSH_USER}" ]]; then
    case "${DISTRO}" in
        ubuntu*|debian*) SSH_USER="ubuntu" ;;
        centos-7*)       SSH_USER="centos" ;;
        centos-8*) SSH_USER="centos" ;;
        rocky*)    SSH_USER="rocky" ;;
        alma*)     SSH_USER="almalinux" ;;
        fedora*)         SSH_USER="fedora" ;;
        arch*)           SSH_USER="arch" ;;
        *)               SSH_USER="ubuntu" ;;
    esac
fi
# Debian cloud image user is "debian", not "ubuntu".
case "${DISTRO}" in
    debian*) [[ -n "${SSH_USER}" && "${SSH_USER}" == "ubuntu" ]] && SSH_USER="debian" ;;
esac

mkdir -p "${ACQUIRED_DIR}" "${TOOLS_DIR}" "${IMAGES_DIR}" "${SSH_DIR}" "${LOGS_DIR}"

# ---------------------------------------------------------------------------
# Host preflight
# ---------------------------------------------------------------------------

preflight() {
    step "Stage 0: preflight (distro=${DISTRO} kernel=${KERNEL} arch=${ARCH} tool=${TOOL} mode=${MODE})"
    local qemu_bin
    case "${ARCH}" in
        x86_64) qemu_bin="qemu-system-x86_64" ;;
        arm64)  qemu_bin="qemu-system-aarch64" ;;
    esac
    command -v "${qemu_bin}" >/dev/null || die "missing ${qemu_bin}"
    command -v ssh >/dev/null || die "missing ssh"
    command -v scp >/dev/null || die "missing scp"
    command -v ssh-keygen >/dev/null || die "missing ssh-keygen"
    command -v python3 >/dev/null || die "missing python3"

    ISO_TOOL=""
    for c in xorriso mkisofs genisoimage hdiutil; do
        if command -v "${c}" >/dev/null; then ISO_TOOL="${c}"; break; fi
    done
    [[ -n "${ISO_TOOL}" ]] || die "need xorriso/mkisofs/genisoimage/hdiutil"

    if [[ "${TOOL}" == "avml" ]]; then
        [[ -x "${TOOLS_DIR}/avml" ]] || die "missing ${TOOLS_DIR}/avml"
    fi

    # ARM64 EFI firmware sanity (qemu-system-aarch64 needs pflash).
    if [[ "${ARCH}" == "arm64" ]]; then
        ARM64_EFI=""
        for p in \
            "$(brew --prefix 2>/dev/null)/share/qemu/edk2-aarch64-code.fd" \
            /usr/share/AAVMF/AAVMF_CODE.fd \
            /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
            /opt/homebrew/share/qemu/edk2-aarch64-code.fd; do
            [[ -f "${p}" ]] && { ARM64_EFI="${p}"; break; }
        done
        [[ -n "${ARM64_EFI}" ]] || die "no aarch64 EDK2 firmware found (install qemu via brew)"
        log "  arm64 efi: ${ARM64_EFI}"
    fi

    log "  preflight ok (qemu=${qemu_bin} iso=${ISO_TOOL})"
}

# ---------------------------------------------------------------------------
# SSH key (persistent, reused across dumps)
# ---------------------------------------------------------------------------

ensure_ssh_key() {
    step "Stage 1: SSH key"
    local key="${SSH_DIR}/id_ed25519"
    if [[ ! -f "${key}" ]]; then
        log "  generating ${key}"
        (( DRY_RUN )) || ssh-keygen -t ed25519 -N '' -f "${key}" -C 'pakunoda-stream-c@local' >/dev/null
    else
        log "  reusing ${key}"
    fi
    SSH_KEY="${key}"
    if (( DRY_RUN )) && [[ ! -f "${key}.pub" ]]; then
        SSH_PUB="ssh-ed25519 DRY_RUN_FAKE_KEY"
    else
        SSH_PUB="$(cat "${key}.pub")"
    fi
}

# ---------------------------------------------------------------------------
# Cloud-init seed ISO
# ---------------------------------------------------------------------------

build_cloud_init_iso() {
    step "Stage 2: cloud-init seed ISO"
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
    if (( ! DRY_RUN )); then
        case "${ISO_TOOL}" in
            xorriso)
                xorriso -as mkisofs -output "${iso}" -volid cidata -joliet -rock \
                    "${cidata}/user-data" "${cidata}/meta-data" 2>/dev/null
                ;;
            mkisofs|genisoimage)
                "${ISO_TOOL}" -output "${iso}" -volid cidata -joliet -rock \
                    "${cidata}/user-data" "${cidata}/meta-data" 2>/dev/null
                ;;
            hdiutil)
                hdiutil makehybrid -o "${iso}" -hfs -joliet -iso \
                    -default-volume-name cidata "${cidata}" >/dev/null
                ;;
        esac
    fi
    SEED_ISO="${iso}"
    log "  seed ISO at ${SEED_ISO}"
}

# ---------------------------------------------------------------------------
# Working copy of base image (qemu-img backing file)
# ---------------------------------------------------------------------------

clone_image() {
    step "Stage 3: working qcow2"
    local dst="${RUNTIME_DIR}/${VM_NAME}.qcow2"
    if command -v qemu-img >/dev/null; then
        (( DRY_RUN )) || qemu-img create -f qcow2 -F qcow2 -b "${IMAGE}" "${dst}" >/dev/null
        # Grow the working copy to 30 GiB so cloud-init's growpart has room
        # for the debuginfo package (~1 GB) AND a scratch dump file (~4 GB)
        # without filling the guest's / partition.
        (( DRY_RUN )) || qemu-img resize "${dst}" 30G >/dev/null
    else
        (( DRY_RUN )) || cp "${IMAGE}" "${dst}"
    fi
    WORKING_IMAGE="${dst}"
    log "  working copy ${WORKING_IMAGE} (resized to 30G)"
}

# ---------------------------------------------------------------------------
# Boot QEMU + wait for SSH
# ---------------------------------------------------------------------------

boot_vm() {
    step "Stage 4: boot VM"
    local qemu_bin accel="tcg" machine_args=()
    case "${ARCH}" in
        x86_64)
            qemu_bin="qemu-system-x86_64"
            machine_args+=(-machine q35)
            ;;
        arm64)
            qemu_bin="qemu-system-aarch64"
            if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]]; then
                accel="hvf"
            fi
            machine_args+=(-machine virt -cpu host)
            machine_args+=(-drive "if=pflash,format=raw,readonly=on,file=${ARM64_EFI}")
            ;;
    esac

    local pidfile="${RUNTIME_DIR}/qemu.pid"
    # Unix domain socket paths cap at 104 bytes on macOS/BSD and the deep
    # repo path easily exceeds that. Stage the monitor socket in /tmp with a
    # short randomized name; record the path on RUNTIME_DIR for teardown.
    local monitor
    monitor="$(mktemp -u /tmp/qmon-XXXXXX).sock"
    echo "${monitor}" > "${RUNTIME_DIR}/qemu.monitor.path"

    # -display none + -daemonize is compatible; -nographic + -daemonize is not
    # (QEMU rejects the combination because -nographic routes serial/monitor to
    # stdio, which daemonize can't keep open). Route serial to a file explicitly.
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
        -display none
        -serial "file:${RUNTIME_DIR}/serial.log"
        -pidfile "${pidfile}"
        -monitor "unix:${monitor},server,nowait"
        -daemonize
    )

    log "  ${cmd[*]}"
    if (( DRY_RUN )); then
        QEMU_PID="DRY"; QEMU_MONITOR="${monitor}"; return
    fi
    "${cmd[@]}"
    sleep 2
    QEMU_PID="$(cat "${pidfile}" 2>/dev/null || echo 0)"
    [[ "${QEMU_PID}" != "0" ]] || die "qemu failed to daemonize (see ${RUNTIME_DIR}/serial.log)"
    QEMU_MONITOR="${monitor}"
    log "  pid=${QEMU_PID}"
}

wait_for_ssh() {
    step "Stage 4b: wait for SSH (cloud-init first boot ~90-300s)"
    if (( DRY_RUN )); then log "  DRY: skipping"; return; fi
    local max_s=900 start; start="$(date +%s)"
    local tries=0
    while true; do
        if ssh -i "${SSH_KEY}" -p "${SSH_PORT}" \
               -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
               -o ConnectTimeout=5 -o BatchMode=yes \
               "${SSH_USER}@127.0.0.1" true 2>/dev/null; then
            log "  SSH up after $(( $(date +%s) - start ))s (${tries} failed attempts)"
            return
        fi
        tries=$(( tries + 1 ))
        if (( $(date +%s) - start > max_s )); then
            die "SSH did not come up within ${max_s}s (serial log at ${RUNTIME_DIR}/serial.log)"
        fi
        sleep 5
    done
}

# ---------------------------------------------------------------------------
# Guest SSH helpers — heredoc-via-stdin, no eval, no quoting hell
# ---------------------------------------------------------------------------

guest_ssh() {
    ssh -i "${SSH_KEY}" -p "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "${SSH_USER}@127.0.0.1" "$@"
}

guest_scp_to() {
    scp -i "${SSH_KEY}" -P "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "$1" "${SSH_USER}@127.0.0.1:$2"
}

guest_scp_from() {
    scp -i "${SSH_KEY}" -P "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "${SSH_USER}@127.0.0.1:$1" "$2"
}

# Run a heredoc script in the guest. Usage:
#   guest_exec <<'REMOTE'
#   set -e
#   sudo apt-get install -y foo
#   REMOTE
guest_exec() {
    if (( DRY_RUN )); then
        log "  [DRY] guest_exec <<<script>>>"
        cat >/dev/null
        return 0
    fi
    ssh -i "${SSH_KEY}" -p "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "${SSH_USER}@127.0.0.1" bash -s
}

# ---------------------------------------------------------------------------
# Stage 5: in-guest toolchain — per-distro dispatch
# ---------------------------------------------------------------------------

install_guest_toolchain() {
    step "Stage 5a: guest toolchain (${DISTRO})"
    case "${DISTRO}" in
        centos-7*) install_centos7 ;;
        rocky-8*|alma-8*|centos-8*) install_el8 ;;
        debian*) install_debian ;;
        ubuntu*) install_ubuntu ;;
        fedora*) install_fedora ;;
        arch*) install_arch ;;
        *) die "unsupported --distro ${DISTRO}; add a case branch" ;;
    esac
}

install_centos7() {
    guest_exec <<'REMOTE'
set -e
# CentOS 7 went EOL 2024-06; official mirror.centos.org is 404.
# Rewrite yum repos to vault.centos.org (the archived mirror).
if ! grep -q vault.centos.org /etc/yum.repos.d/CentOS-Base.repo 2>/dev/null; then
    sudo sed -i \
        -e 's|^mirrorlist=|#mirrorlist=|g' \
        -e 's|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|g' \
        /etc/yum.repos.d/CentOS-Base.repo
fi
# Enable the CR repo for newer point-release debuginfo if needed.
sudo yum -y -q install curl ca-certificates gcc make elfutils-libelf-devel kernel-devel-$(uname -r) || true
# kernel-debuginfo lives in the debuginfo sub-mirror; enable it explicitly.
if ! grep -q '\[base-debuginfo\]' /etc/yum.repos.d/CentOS-Debuginfo.repo 2>/dev/null; then
    sudo tee /etc/yum.repos.d/CentOS-Debuginfo.repo >/dev/null <<'REPO'
[base-debuginfo]
name=CentOS-$releasever - Debuginfo (vault)
baseurl=http://debuginfo.centos.org/7/x86_64/
gpgcheck=0
enabled=1
REPO
fi
sudo yum -y -q install kernel-debuginfo-$(uname -r) || {
    echo "WARN: kernel-debuginfo install failed; dwarf2json will fail"
}
REMOTE
}

install_el8() {
    guest_exec <<'REMOTE'
set -e
# Rocky/Alma 8: PowerTools (Rocky calls it CRB or PowerTools) has some build deps.
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel kernel-devel-$(uname -r) || true
sudo dnf -y -q install --enablerepo=devel dwarves 2>/dev/null || true
sudo dnf -y -q debuginfo-install kernel-$(uname -r) || {
    echo "WARN: kernel-debuginfo install failed"
}
REMOTE
}

install_debian() {
    # Minimal install: only what dwarf2json needs (vmlinux with debug symbols)
    # and curl/ca-certs. Skip build-essential/linux-headers — we use host-built
    # static dwarf2json + AVML/LEMON pre-built binaries.
    guest_exec <<'REMOTE'
set -e
# Wait for cloud-init's growpart + unattended-upgrades to finish so apt is free.
for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! sudo fuser /var/lib/dpkg/lock-frontend 2>/dev/null; then break; fi
    echo "apt locked, waiting..."; sleep 10
done
sudo growpart /dev/vda 1 2>/dev/null || true
sudo resize2fs /dev/vda1 2>/dev/null || true
df -h / | awk 'NR==2 {print "guest / free:", $4}'

sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    curl ca-certificates

# Debian 11 debug symbols live in the debian-debug archive.
if ! apt-cache show "linux-image-$(uname -r)-dbg" >/dev/null 2>&1; then
    echo 'deb http://deb.debian.org/debian-debug/ bullseye-debug main' \
        | sudo tee /etc/apt/sources.list.d/debug.list
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
fi
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    "linux-image-$(uname -r)-dbg"
# Verify the vmlinux landed.
find /usr/lib/debug -name "vmlinux*" 2>/dev/null | head -3
REMOTE
}

install_ubuntu() {
    # Minimal install: only what dwarf2json needs. Skip build-essential/headers.
    guest_exec <<'REMOTE'
set -e
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    curl ca-certificates lsb-release || true
# Ubuntu debug symbols live in ddebs.ubuntu.com (separate signing key).
if ! grep -q ddebs.ubuntu.com /etc/apt/sources.list.d/ddebs.list 2>/dev/null; then
    CODENAME=$(lsb_release -cs)
    sudo tee /etc/apt/sources.list.d/ddebs.list >/dev/null <<EOF
deb http://ddebs.ubuntu.com ${CODENAME} main restricted universe multiverse
deb http://ddebs.ubuntu.com ${CODENAME}-updates main restricted universe multiverse
EOF
    sudo apt-get install -y -qq ubuntu-dbgsym-keyring 2>/dev/null || \
    sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys C8CAB6595FDFF622 2>/dev/null || true
    sudo apt-get update -qq
fi
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    linux-image-$(uname -r)-dbgsym 2>/dev/null || \
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    linux-image-unsigned-$(uname -r)-dbgsym 2>/dev/null || {
    echo "WARN: dbgsym install failed; dwarf2json may fail"
}
REMOTE
}

install_fedora() {
    guest_exec <<'REMOTE'
set -e
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel \
    kernel-devel-$(uname -r) dwarves || true
sudo dnf -y -q debuginfo-install kernel-$(uname -r) || {
    echo "WARN: kernel-debuginfo install failed"
}
REMOTE
}

install_arch() {
    guest_exec <<'REMOTE'
set -e
# Arch has no kernel-debuginfo; we compile dwarf2json against running vmlinux.
# For that, we need CONFIG_DEBUG_INFO which Arch ships by default on linux-lts
# but NOT on stock linux. Warn and proceed; dwarf2json may fail.
sudo pacman -Sy --noconfirm --needed curl ca-certificates base-devel linux-headers go
if [[ ! -r /usr/lib/debug/lib/modules/$(uname -r)/vmlinux ]]; then
    echo "WARN: Arch stock kernel has no packaged debug vmlinux; dwarf2json build will fail"
fi
REMOTE
}

# ---------------------------------------------------------------------------
# Stage 5b: stage acquisition tool in guest
# ---------------------------------------------------------------------------

stage_tool() {
    step "Stage 5b: stage ${TOOL} in guest"
    case "${TOOL}" in
        avml)
            (( DRY_RUN )) || guest_scp_to "${TOOLS_DIR}/avml" '~/avml'
            (( DRY_RUN )) || guest_ssh 'chmod +x ~/avml'
            ;;
        lemon)
            local lemon_suffix
            case "${ARCH}" in
                x86_64) lemon_suffix="x86_64" ;;
                arm64)  lemon_suffix="aarch64" ;;
            esac
            local lemon_bin="${TOOLS_DIR}/lemon.core.${lemon_suffix}"
            [[ -x "${lemon_bin}" ]] || die "missing pre-built ${lemon_bin} — run gh release download --repo eurecom-s3/lemon"
            (( DRY_RUN )) || guest_scp_to "${lemon_bin}" '~/lemon'
            (( DRY_RUN )) || guest_ssh 'chmod +x ~/lemon'
            ;;
        lime)
            guest_exec <<'REMOTE'
set -e
[[ -d ~/LiME ]] || git clone --depth=1 https://github.com/504ensicsLabs/LiME.git ~/LiME
cd ~/LiME/src
make -s
ls -la lime*.ko
REMOTE
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Stage 5c: dwarf2json in guest (binary release or Go build)
# ---------------------------------------------------------------------------

stage_dwarf2json() {
    step "Stage 5c: stage dwarf2json (host-built static binary)"
    local host_bin
    case "${ARCH}" in
        x86_64) host_bin="${TOOLS_DIR}/dwarf2json-linux-amd64" ;;
        arm64)  host_bin="${TOOLS_DIR}/dwarf2json-linux-arm64" ;;
    esac
    [[ -x "${host_bin}" ]] || die "missing pre-built ${host_bin} — run the cross-build helper"
    (( DRY_RUN )) || guest_scp_to "${host_bin}" '~/dwarf2json'
    (( DRY_RUN )) || guest_ssh 'chmod +x ~/dwarf2json && ~/dwarf2json --help >/dev/null 2>&1 || (echo "ERROR: dwarf2json not runnable"; exit 1)'
}

# ---------------------------------------------------------------------------
# Stage 5d: capture ground-truth ps -efww BEFORE dumping
# ---------------------------------------------------------------------------

capture_ps_snapshot() {
    step "Stage 5d: capture ps -efww (ground truth for Vol3 pslist validation)"
    local ps_file="${ARTIFACT_BASE}.ps_at_dump.txt"
    if (( DRY_RUN )); then
        echo "DRY RUN PLACEHOLDER" > "${ps_file}"
    else
        guest_ssh 'ps -efww' > "${ps_file}"
    fi
    PS_SNAPSHOT="${ps_file}"
    log "  ${ps_file} ($(wc -l < "${ps_file}") lines)"
}

# ---------------------------------------------------------------------------
# Stage 5e: memory dump
# ---------------------------------------------------------------------------

do_dump() {
    if [[ "${MODE}" == "isf-only" ]]; then
        step "Stage 5e: SKIPPED (--mode isf-only)"
        DUMP_FILE=""
        return 0
    fi
    step "Stage 5e: memory dump via ${TOOL}"
    local dump_file="${ARTIFACT_BASE}.lime"
    if (( DRY_RUN )); then
        DUMP_FILE="${dump_file}"
        return 0
    fi
    # AVML can't use /dev/stdout as output (path canonicalization ELOOP on
    # /proc/self/fd/1 over SSH). LEMON can't stream reliably when the guest
    # redirects its stdout to a pipe either. Write to a guest scratch file,
    # scp back, delete. Safe now that the working qcow2 is 30 GB.
    case "${TOOL}" in
        avml)
            guest_ssh 'sudo ~/avml /tmp/dump.lime'
            ;;
        lemon)
            guest_ssh 'sudo ~/lemon -d /tmp/dump.lime'
            ;;
        lime)
            guest_ssh 'sudo insmod ~/LiME/src/lime-$(uname -r).ko "path=/tmp/dump.lime format=lime" && sleep 2 && sudo rmmod lime'
            ;;
    esac
    # Sudo creates the dump file owned by root; chown to the SSH user so scp
    # (running as the unprivileged user) can read it.
    guest_ssh 'sudo chmod 644 /tmp/dump.lime'
    guest_scp_from '/tmp/dump.lime' "${dump_file}"
    guest_ssh 'sudo rm -f /tmp/dump.lime'
    DUMP_FILE="${dump_file}"
    local size; size="$(stat -f%z "${dump_file}" 2>/dev/null || stat -c%s "${dump_file}")"
    log "  wrote ${dump_file} ($((size / 1024 / 1024)) MB)"
}

# ---------------------------------------------------------------------------
# Stage 5f: dwarf2json ISF profile
# ---------------------------------------------------------------------------

do_dwarf2json() {
    if [[ "${MODE}" == "dump-only" ]]; then
        step "Stage 5f: SKIPPED (--mode dump-only)"
        ISF_FILE=""
        return 0
    fi
    step "Stage 5f: dwarf2json ISF"
    local isf_file="${ARTIFACT_BASE}.isf.json"
    if (( DRY_RUN )); then
        echo '{"dry_run": true}' > "${isf_file}"
        ISF_FILE="${isf_file}"
        return 0
    fi
    local vmlinux
    vmlinux="$(guest_ssh 'for p in \
        /usr/lib/debug/lib/modules/$(uname -r)/vmlinux \
        /usr/lib/debug/boot/vmlinux-$(uname -r) \
        /usr/lib/debug/boot/vmlinux-$(uname -r).debug \
        /boot/vmlinux-$(uname -r) \
        /usr/src/kernels/$(uname -r)/vmlinux; do
      [[ -f "$p" ]] && { echo "$p"; exit 0; }
    done
    echo NOT_FOUND')"
    if [[ "${vmlinux}" == "NOT_FOUND" ]]; then
        log "  WARN: no vmlinux in guest — skipping dwarf2json (ISF will be absent)"
        ISF_FILE=""
        return 0
    fi
    log "  guest vmlinux=${vmlinux}"
    if ! guest_ssh "~/dwarf2json linux --elf '${vmlinux}' > /tmp/profile.isf.json"; then
        log "  WARN: in-guest dwarf2json failed (likely OOM); ISF will be absent"
        guest_ssh 'rm -f /tmp/profile.isf.json' 2>/dev/null || true
        ISF_FILE=""
        return 0
    fi
    guest_scp_from '/tmp/profile.isf.json' "${isf_file}"
    guest_ssh 'rm -f /tmp/profile.isf.json'
    ISF_FILE="${isf_file}"
    local size; size="$(stat -f%z "${isf_file}" 2>/dev/null || stat -c%s "${isf_file}")"
    log "  wrote ${isf_file} ($((size / 1024)) KB)"
}

# ---------------------------------------------------------------------------
# Stage 6: .meta.json sidecar
# ---------------------------------------------------------------------------

sha256_of() {
    if (( DRY_RUN )); then
        echo DRY_SHA256
    elif [[ -z "$1" || ! -f "$1" ]]; then
        echo null
    elif command -v sha256sum >/dev/null; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

write_meta_json() {
    step "Stage 6: .meta.json sidecar"
    local meta="${ARTIFACT_BASE}.meta.json"
    local dump_sha isf_sha ps_sha dump_size=0
    dump_sha="$(sha256_of "${DUMP_FILE:-}")"
    isf_sha="$(sha256_of "${ISF_FILE:-}")"
    ps_sha="$(sha256_of "${PS_SNAPSHOT}")"
    if [[ -n "${DUMP_FILE:-}" && -f "${DUMP_FILE}" ]]; then
        dump_size="$(stat -f%z "${DUMP_FILE}" 2>/dev/null || stat -c%s "${DUMP_FILE}")"
    fi

    VM_NAME="${VM_NAME}" DISTRO="${DISTRO}" KERNEL="${KERNEL}" \
    ARCH_ARG="${ARCH}" TOOL="${TOOL}" MODE="${MODE}" \
    DUMP_PATH="${DUMP_FILE#${REPO_ROOT}/}" ISF_PATH="${ISF_FILE#${REPO_ROOT}/}" \
    PS_PATH="${PS_SNAPSHOT#${REPO_ROOT}/}" \
    DUMP_SHA256="${dump_sha}" ISF_SHA256="${isf_sha}" PS_SHA256="${ps_sha}" \
    DUMP_SIZE="${dump_size}" QEMU_MB="${QEMU_MEMORY_MB}" QEMU_CPUS="${QEMU_CPUS}" \
    python3 - "${meta}" <<'PY'
import json, os, sys
from datetime import datetime, timezone
def nn(v):
    return None if v in (None, "", "null", "DRY_SHA256") else v
out = {
    "schema_version": 2,
    "vm_name": os.environ["VM_NAME"],
    "distro": os.environ["DISTRO"],
    "kernel_version": os.environ["KERNEL"],
    "architecture": os.environ["ARCH_ARG"],
    "acquisition_tool": os.environ["TOOL"],
    "acquisition_mode": os.environ["MODE"],
    "dump_format": "lime",
    "dump_path": nn(os.environ.get("DUMP_PATH")),
    "dump_sha256": nn(os.environ.get("DUMP_SHA256")),
    "dump_size_bytes": int(os.environ.get("DUMP_SIZE", "0") or 0),
    "isf_path": nn(os.environ.get("ISF_PATH")),
    "isf_sha256": nn(os.environ.get("ISF_SHA256")),
    "ps_at_dump_path": nn(os.environ.get("PS_PATH")),
    "ps_at_dump_sha256": nn(os.environ.get("PS_SHA256")),
    "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "qemu_memory_mb": int(os.environ.get("QEMU_MB", "0") or 0),
    "qemu_vcpus": int(os.environ.get("QEMU_CPUS", "0") or 0),
    "btf_available": None,
    "ebpf_available": None,
    "randstruct": None,
    "kaslr": None,
    "la57": None,
    "vol3_pslist_validated": None,
    "notes": f"Acquired via {os.environ['TOOL']} (mode={os.environ['MODE']}) from "
             f"{os.environ['DISTRO']} ({os.environ['ARCH_ARG']}) under QEMU.",
}
with open(sys.argv[1], "w") as f:
    json.dump(out, f, indent=2)
    f.write("\n")
PY
    META_FILE="${meta}"
    log "  ${META_FILE}"
}

# ---------------------------------------------------------------------------
# Stage 7: Vol3 pslist strict validation
# ---------------------------------------------------------------------------

run_vol3_pslist() {
    step "Stage 7: Vol3 pslist strict validation"
    if [[ -z "${DUMP_FILE:-}" || ! -f "${DUMP_FILE}" ]]; then
        log "  no dump file — skipping (mode=${MODE})"
        VOL3_VALIDATED="skipped-isf-only"
        return
    fi
    if [[ -z "${ISF_FILE:-}" || ! -f "${ISF_FILE}" ]]; then
        log "  no ISF file — skipping"
        VOL3_VALIDATED="skipped-no-isf"
        return
    fi
    local vol_bin
    if command -v vol >/dev/null 2>&1; then
        vol_bin="vol"
    else
        log "  'vol' entry point not on PATH — skipping (install volatility3: pip install volatility3)"
        VOL3_VALIDATED="skipped-no-vol3"
        return
    fi

    local vol_out="${ARTIFACT_BASE}.vol3_pslist.txt"
    if (( DRY_RUN )); then
        echo "DRY RUN" > "${vol_out}"
        VOL3_VALIDATED="dry"
        return
    fi

    # Vol3 needs the ISF file in a symbols directory it indexes.
    local symdir="${RUNTIME_DIR}/vol3_symbols"
    mkdir -p "${symdir}/linux"
    cp "${ISF_FILE}" "${symdir}/linux/"
    "${vol_bin}" -f "${DUMP_FILE}" -s "${symdir}" linux.pslist \
        > "${vol_out}" 2>&1 || true
    log "  Vol3 output at ${vol_out}"

    # Strict acceptance: every PID in ps_at_dump.txt must appear in Vol3 output.
    local missing=""
    local total=0 found=0
    while read -r pid; do
        [[ -z "$pid" || "$pid" == "PID" ]] && continue
        total=$(( total + 1 ))
        if grep -qE "^\s*[0-9]+\s+${pid}\b|\b${pid}\b" "${vol_out}"; then
            found=$(( found + 1 ))
        else
            missing="${missing}${pid},"
        fi
    done < <(awk 'NR>1 {print $2}' "${PS_SNAPSHOT}" | sort -un)

    if [[ -z "${missing}" ]]; then
        log "  STRICT PASS: ${found}/${total} PIDs matched"
        VOL3_VALIDATED="pass"
    else
        log "  STRICT FAIL: missing ${missing%,} (matched ${found}/${total})"
        VOL3_VALIDATED="fail"
    fi
}

# ---------------------------------------------------------------------------
# Stage 8: teardown
# ---------------------------------------------------------------------------

teardown_vm() {
    step "Stage 8: teardown"
    if (( DRY_RUN )); then log "  DRY: skipping"; return; fi
    if (( KEEP_RUNNING )); then
        log "  --keep-running: VM at pid=${QEMU_PID}, ssh -i ${SSH_KEY} -p ${SSH_PORT} ${SSH_USER}@127.0.0.1"
        return
    fi
    local mon="${QEMU_MONITOR:-}" pid="${QEMU_PID:-}"
    if [[ -n "${mon}" && -S "${mon}" ]]; then
        echo 'system_powerdown' | nc -U -w1 "${mon}" 2>/dev/null || true
        sleep 3
    fi
    if [[ -n "${pid}" && "${pid}" != "DRY" ]] && kill -0 "${pid}" 2>/dev/null; then
        log "  forcing QEMU shutdown"
        kill "${pid}" 2>/dev/null || true
        sleep 2
        kill -9 "${pid}" 2>/dev/null || true
    fi
    # Clean up the /tmp monitor socket file regardless of use state.
    [[ -n "${mon}" ]] && rm -f "${mon}" 2>/dev/null || true
    if [[ "${VOL3_VALIDATED:-}" == "pass" || "${VOL3_VALIDATED:-}" =~ ^skipped ]]; then
        rm -rf "${RUNTIME_DIR}"
        log "  cleaned ${RUNTIME_DIR}"
    else
        log "  keeping ${RUNTIME_DIR} for inspection (serial log + cidata)"
    fi
}

# ---------------------------------------------------------------------------
# Stage 9: update manifest (optional)
# ---------------------------------------------------------------------------

maybe_update_manifest() {
    if [[ -z "${STREAM_C_ROW}" ]]; then
        log "  --stream-c-row not set; skipping manifest update"
        return
    fi
    step "Stage 9: update manifest.json"
    (( DRY_RUN )) || python3 "${DUMPS_DIR}/update_manifest.py" \
        --meta "${META_FILE}" --stream-c-row "${STREAM_C_ROW}"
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
    # Install EXIT trap AFTER boot so any subsequent failure triggers teardown
    # and frees the TCP port + monitor socket. Without this, `die` in a later
    # stage leaves QEMU orphaned and port 2222 stuck.
    trap 'teardown_vm' EXIT
    wait_for_ssh
    install_guest_toolchain
    if [[ "${MODE}" != "isf-only" ]]; then
        stage_tool
    fi
    if [[ "${MODE}" != "dump-only" ]]; then
        stage_dwarf2json
    fi
    capture_ps_snapshot
    do_dump
    do_dwarf2json
    write_meta_json
    run_vol3_pslist
    teardown_vm
    maybe_update_manifest

    log "DONE ${VM_NAME}"
    log "  dump: ${DUMP_FILE:-<skipped>}"
    log "  isf:  ${ISF_FILE:-<skipped>}"
    log "  meta: ${META_FILE}"
    log "  ps:   ${PS_SNAPSHOT}"
    log "  vol3: ${VOL3_VALIDATED:-unknown}"
}

main "$@"
