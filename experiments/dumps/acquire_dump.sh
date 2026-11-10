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
#   --qemu-memory MB     Guest RAM (default: 8192).
#   --qemu-cpus N        Guest vCPUs (default: 2).
#
# Environment:
#   GUEST_STAGE_DIR      Guest directory the dump is written to before it is
#                        copied back (default: /var/tmp). Must be disk-backed —
#                        a tmpfs here truncates the capture at the tmpfs size.
#   ALLOW_KERNEL_MISMATCH
#                        Set to 1 to downgrade the Stage 4c kernel-label gate
#                        from a hard failure to a loud warning. Only for the
#                        operator who *knowingly* wants an artifact named after
#                        --kernel while the guest runs something else. Default
#                        (unset) fails the run, because the alternative is a
#                        mislabelled corpus row that nothing downstream can
#                        detect. See verify_guest_kernel.
#   --stream-c-row SLUG  e.g. C1a. If set, script calls update_manifest.py
#                        automatically on success.
#   --dry-run            Print stages without booting QEMU or touching guest.
#   --keep-running       Don't shut down VM at end.
#   --out-dir DIR        Write artifacts to DIR instead of experiments/dumps/acquired/
#                        (keeps test captures out of the live corpus). Ignored
#                        under --dry-run, which always uses dry-run/.
#   --secrets-stage PATH Guest secrets-planting script (MemDiver's
#                        tools/vol3_capture/secrets_stage.sh). Its whole directory
#                        is copied to the guest and run as root right before the
#                        ps snapshot + dump; afterwards the ground truth is pulled
#                        back as <artifact>.secrets.json (+ .secrets.tar.gz) and
#                        referenced from .meta.json (secrets_ground_truth_path).
#   --secrets-stage-args "ARGS"
#                        Extra arguments passed to the secrets-stage script.
#   --qemu-cpu MODEL     Override the QEMU -cpu model (default unchanged: max on
#                        x86_64, host on arm64), e.g. "max,la57=off" for a
#                        4-level-paging x86_64 guest.
#   --host-isf-fallback  If in-guest dwarf2json fails (typically OOM-killed: a
#                        6.8 vmlinux needs ~5 GB RSS), copy the guest's debug
#                        vmlinux to the host and run the host dwarf2json build
#                        (tools/dwarf2json-<os>-<arch>) instead. The dbgsym
#                        vmlinux carries linux_banner constant_data, so the ISF
#                        matches the dump's banner without a System.map.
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
# Under --dry-run the same layout is written to experiments/dumps/dry-run/
# instead, because acquired/ is the live evaluation corpus. See ARTIFACT_BASE.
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
# Where --dry-run puts its stage stubs. Deliberately a sibling of, not a child
# of, ACQUIRED_DIR: the corpus scanners glob a single directory level.
DRY_RUN_DIR="${DUMPS_DIR}/dry-run"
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
# Optional, additive: alternate artifact directory and the guest secrets stage.
# Both empty by default, in which case every stage behaves exactly as before.
OUT_DIR=""
SECRETS_STAGE=""
SECRETS_STAGE_ARGS=""
SECRETS_GUEST_OUT="/var/tmp/memdiver-secrets"
SECRETS_GT_FILE=""
HOST_ISF_FALLBACK=0
QEMU_CPU_MODEL=""
# Guest-side staging directory for the dump. MUST be disk-backed: Fedora and
# openSUSE Tumbleweed mount /tmp as a `size=50%` tmpfs, which silently capped
# three captures at half of --qemu-memory (see do_dump).
GUEST_STAGE_DIR="${GUEST_STAGE_DIR:-/var/tmp}"
DUMP_COMPLETE=""
# The guest's *actual* `uname -r`, filled in by verify_guest_kernel at Stage 4c.
# Distinct from KERNEL, which is only what the operator asked for: cloud images
# ship security updates, so the two diverge silently and every artifact name is
# derived from KERNEL. Empty under --dry-run and for isf-only reruns that never
# reach the guest.
KERNEL_DETECTED=""
# Escape hatch for the Stage 4c gate. Default off: a confidently mislabelled
# corpus row is worse than an admitted failure.
ALLOW_KERNEL_MISMATCH="${ALLOW_KERNEL_MISMATCH:-0}"

usage() {
    # Print the leading comment block: skip the shebang, strip the "# " prefix,
    # stop at the first non-comment line. Deliberately free of hardcoded line
    # numbers -- the previous form bounded the block at line 80 and started at
    # 4, so it silently truncated when the header grew and dropped the title.
    awk 'NR==1{next} !/^#/{exit} {sub(/^# ?/, ""); print}' "$0"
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
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --secrets-stage) SECRETS_STAGE="$2"; shift 2 ;;
        --secrets-stage-args) SECRETS_STAGE_ARGS="$2"; shift 2 ;;
        --host-isf-fallback) HOST_ISF_FALLBACK=1; shift ;;
        --qemu-cpu) QEMU_CPU_MODEL="$2"; shift 2 ;;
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

if [[ -n "${OUT_DIR}" ]]; then
    mkdir -p "${OUT_DIR}"
    ACQUIRED_DIR="$(cd "${OUT_DIR}" && pwd)"
fi
if [[ -n "${SECRETS_STAGE}" ]]; then
    [[ -f "${SECRETS_STAGE}" ]] || die "--secrets-stage script not found: ${SECRETS_STAGE}"
fi

VM_NAME="${VM_NAME:-${DISTRO}_${KERNEL}}"
VM_NAME="${VM_NAME//\//_}"
# A dry run must not write anything into acquired/. Every stage that stubs its
# output writes it under ARTIFACT_BASE with the real artifact's name: the ISF
# stub is `{"dry_run": true}`, the ps snapshot is "DRY RUN PLACEHOLDER", the
# Vol3 output is "DRY RUN". run_plugin_coverage.discover_dumps() pairs
# <stem>.lime with a sibling <stem>.isf.json and has no way to tell a stub from
# a reconstruction, so a dry run into acquired/ either clobbers a real profile
# (same --vm-name as an existing row) or leaves a stub that pairs with a dump
# captured later. Redirecting the whole base, rather than renaming individual
# stubs, keeps every present and future stage covered by construction.
if (( DRY_RUN )); then
    ARTIFACT_BASE="${DRY_RUN_DIR}/${VM_NAME}"
    mkdir -p "${DRY_RUN_DIR}"
else
    ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"
fi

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
        opensuse*)       SSH_USER="opensuse" ;;
        alpine*)         SSH_USER="alpine" ;;
        amzn*|al2023*)   SSH_USER="ec2-user" ;;
        oracle*)         SSH_USER="cloud-user" ;;
        rocky-9*)        SSH_USER="rocky" ;;
        alma-9*)         SSH_USER="almalinux" ;;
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

    # Alpine-specific: ensure sshd is started and STAYS started (OpenRC, not systemd).
    # runcmd runs too late — sshd starts then gets killed during boot finalization.
    # Use write_files to create a persistent local.d script + bootcmd for immediate start.
    if [[ "${DISTRO}" == alpine* ]]; then
        cat > "${cidata}/user-data" <<EOF
#cloud-config
hostname: ${VM_NAME}
users:
  - name: ${SSH_USER}
    sudo: ['ALL=(ALL) NOPASSWD:ALL']
    shell: /bin/ash
    lock_passwd: false
    ssh_authorized_keys:
      - ${SSH_PUB}
ssh_pwauth: true
disable_root: false
packages:
  - openssh-server
  - openssh-client
write_files:
  - path: /etc/local.d/sshd.start
    permissions: '0755'
    content: |
      #!/bin/sh
      rc-update add sshd default 2>/dev/null
      rc-service sshd start 2>/dev/null
      true
  - path: /etc/ssh/sshd_config.d/allow_alpine.conf
    permissions: '0644'
    content: |
      PermitRootLogin yes
      PasswordAuthentication yes
bootcmd:
  - rc-update add local default 2>/dev/null || true
  - rc-update add sshd default 2>/dev/null || true
runcmd:
  - rc-service sshd restart
EOF
    fi

    # network-config: required by cloud-init >=24.x (Ubuntu 24.10+)
    cat > "${cidata}/network-config" <<'NETEOF'
version: 2
ethernets:
  id0:
    match:
      driver: virtio_net
    dhcp4: true
NETEOF

    local iso="${RUNTIME_DIR}/seed.iso"
    if (( ! DRY_RUN )); then
        case "${ISO_TOOL}" in
            xorriso)
                xorriso -as mkisofs -output "${iso}" -volid cidata -joliet -rock \
                    "${cidata}/user-data" "${cidata}/meta-data" "${cidata}/network-config" 2>/dev/null
                ;;
            mkisofs|genisoimage)
                "${ISO_TOOL}" -output "${iso}" -volid cidata -joliet -rock \
                    "${cidata}/user-data" "${cidata}/meta-data" "${cidata}/network-config" 2>/dev/null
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
# Combustion disk for openSUSE (bypasses jeos-firstboot + cloud-init)
# ---------------------------------------------------------------------------

build_combustion_disk() {
    # Combustion is the SUSE-native provisioning mechanism for Minimal VMs.
    # It runs a shell script from a FAT/ext4 disk labeled "combustion" on
    # first boot, before jeos-firstboot, and suppresses the interactive wizard.
    local combustion_dir="${RUNTIME_DIR}/combustion_mount"
    mkdir -p "${combustion_dir}/combustion"

    cat > "${combustion_dir}/combustion/script" <<COMBEOF
#!/bin/bash
# combustion: network

# Set root password (plaintext for automation; VM is ephemeral)
echo 'root:pakunoda' | chpasswd

# Inject SSH key
mkdir -p /root/.ssh
chmod 700 /root/.ssh
cat >> /root/.ssh/authorized_keys <<'SSHKEY'
${SSH_PUB}
SSHKEY
chmod 600 /root/.ssh/authorized_keys

# Enable and start sshd
systemctl enable sshd.service
systemctl start sshd.service

# Enable and start network (wicked or NetworkManager)
systemctl enable wickedd.service 2>/dev/null || true
systemctl enable NetworkManager.service 2>/dev/null || true
COMBEOF
    chmod +x "${combustion_dir}/combustion/script"

    COMBUSTION_DISK="${RUNTIME_DIR}/combustion.iso"
    # Create ISO with volume label "combustion"
    case "${ISO_TOOL}" in
        xorriso)
            xorriso -as mkisofs -output "${COMBUSTION_DISK}" -volid combustion \
                -joliet -rock "${combustion_dir}/combustion" 2>/dev/null
            ;;
        mkisofs|genisoimage)
            "${ISO_TOOL}" -output "${COMBUSTION_DISK}" -volid combustion \
                -V combustion -joliet -rock "${combustion_dir}" 2>/dev/null
            ;;
        hdiutil)
            hdiutil makehybrid -o "${COMBUSTION_DISK}" -hfs -joliet -iso \
                -default-volume-name combustion "${combustion_dir}" >/dev/null
            ;;
    esac
    log "  combustion disk at ${COMBUSTION_DISK}"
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
            # -cpu max exposes all TCG-supported ISA extensions (SSE4.2,
            # POPCNT, etc.). Required for RHEL 9+ / AlmaLinux 9+ / Rocky 9+
            # which mandate x86-64-v2.
            machine_args+=(-machine q35 -cpu max)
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
    # --qemu-cpu: replace the -cpu value chosen above. No-op when unset.
    if [[ -n "${QEMU_CPU_MODEL}" ]]; then
        local i
        for i in "${!machine_args[@]}"; do
            [[ "${machine_args[$i]}" == "-cpu" ]] && machine_args[$((i + 1))]="${QEMU_CPU_MODEL}"
        done
    fi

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
        ${COMBUSTION_DISK:+-drive "file=${COMBUSTION_DISK},if=virtio,format=raw"}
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
#
# The run mode travels into the guest as ${PAKUNODA_MODE} so those heredocs can
# branch on it -- the debuginfo skip in Stage 5a is the only current use. It is
# passed through the environment, not interpolated, because every caller's
# delimiter is QUOTED ('REMOTE') on purpose: unquoting one to reach a host
# variable would also expand its in-guest $(uname -r) on the host and install
# packages for the wrong kernel.
guest_exec() {
    if (( DRY_RUN )); then
        log "  [DRY] guest_exec <<<script>>>"
        cat >/dev/null
        return 0
    fi
    ssh -i "${SSH_KEY}" -p "${SSH_PORT}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "${SSH_USER}@127.0.0.1" "PAKUNODA_MODE='${MODE}' bash -s"
}

# ---------------------------------------------------------------------------
# Stage 4c: confirm the guest runs the kernel this run is named after
# ---------------------------------------------------------------------------

# Every artifact name and the meta.json `kernel_version` field come from the
# --kernel argument, never from the guest. Cloud images ship security updates,
# so `apt`/`zypper`-refreshed images boot a newer kernel than the image name
# advertises and the run happily writes it under the requested label. That
# produced at least two mislabelled corpus rows:
# `opensuse-tumbleweed_6.14.0-1-default` whose banner reads 6.19.12-1-default,
# and `debian-12_6.1.0-28-arm64` whose banner reads 6.1.0-44-cloud-arm64.
#
# The check runs HERE, as the first thing after SSH comes up, and not later: a
# capture takes 28-49 minutes under TCG, so a mismatch found afterwards throws
# away the whole run. Found at Stage 4c it costs the ~2 minutes of boot.
#
# On mismatch we deliberately do NOT rename the artifacts. An implicit rename
# would silently move output paths and break the goldens and manifest rows that
# already reference them; the operator re-runs with the right --kernel instead.
verify_guest_kernel() {
    step "Stage 4c: verify guest kernel matches --kernel"
    if (( DRY_RUN )); then
        log "  DRY: no guest booted, skipping detection (kernel_version_detected stays null)"
        return
    fi

    KERNEL_DETECTED="$(guest_ssh 'uname -r' 2>/dev/null | tr -d '\r\n')"
    [[ -n "${KERNEL_DETECTED}" ]] || die "could not read 'uname -r' from the guest over SSH"
    log "  requested=${KERNEL} detected=${KERNEL_DETECTED}"

    if [[ "${KERNEL_DETECTED}" == "${KERNEL}" ]]; then
        log "  match"
        return
    fi

    if [[ "${ALLOW_KERNEL_MISMATCH}" == "1" ]]; then
        log "  WARNING: kernel mismatch ACCEPTED via ALLOW_KERNEL_MISMATCH=1"
        log "  WARNING: artifacts will be named '${VM_NAME}' but the guest runs ${KERNEL_DETECTED}"
        log "  WARNING: meta.json records kernel_version=${KERNEL} kernel_version_detected=${KERNEL_DETECTED}"
        return
    fi

    die "guest kernel mismatch: --kernel says '${KERNEL}' but the guest runs '${KERNEL_DETECTED}'.
Artifacts would be labelled '${VM_NAME}' and mislabel the corpus.
Re-run with --kernel ${KERNEL_DETECTED} (artifacts are NOT renamed automatically).
To keep the requested name anyway, re-run with ALLOW_KERNEL_MISMATCH=1."
}

# ---------------------------------------------------------------------------
# Stage 5: in-guest toolchain — per-distro dispatch
# ---------------------------------------------------------------------------

# Kernel debuginfo is roughly 1 GB per run and feeds exactly one consumer:
# dwarf2json in Stage 5f. In --mode dump-only that stage never runs, so the
# download is pure wall clock over a TCG-emulated NIC. Each installer therefore
# gates *only* its debuginfo package (and any repo that exists solely to serve
# it) on ${PAKUNODA_MODE}, and keeps installing gcc/make/kernel headers: with
# --tool lime the guest compiles a kernel module, which needs them in every mode.
install_guest_toolchain() {
    step "Stage 5a: guest toolchain (${DISTRO})"
    if [[ "${MODE}" == "dump-only" ]]; then
        log "  --mode dump-only: skipping kernel debuginfo (~1 GB, dwarf2json-only)"
        log "  no ISF can be built from this run; build tools and kernel headers stay"
    fi
    case "${DISTRO}" in
        centos-7*) install_centos7 ;;
        rocky-8*|alma-8*|centos-8*) install_el8 ;;
        debian*) install_debian ;;
        ubuntu*) install_ubuntu ;;
        fedora*) install_fedora ;;
        arch*) install_arch ;;
        rocky-9*|alma-9*) install_el9 ;;
        opensuse*) install_opensuse ;;
        alpine*) install_alpine ;;
        amzn*|al2023*) install_amzn2023 ;;
        oracle*) install_oracle ;;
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
if [ "${PAKUNODA_MODE}" != dump-only ]; then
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
else
    echo "SKIP kernel-debuginfo: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_el8() {
    guest_exec <<'REMOTE'
set -e
# Rocky/Alma 8: PowerTools (Rocky calls it CRB or PowerTools) has some build deps.
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel kernel-devel-$(uname -r) || true
sudo dnf -y -q install --enablerepo=devel dwarves 2>/dev/null || true
if [ "${PAKUNODA_MODE}" != dump-only ]; then
    sudo dnf -y -q debuginfo-install kernel-$(uname -r) || {
        echo "WARN: kernel-debuginfo install failed"
    }
else
    echo "SKIP kernel debuginfo: mode=dump-only, no ISF is built from this run"
fi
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

# EOL Debian releases (buster, stretch) have repos removed from deb.debian.org.
# Detect and redirect to archive.debian.org.
if ! sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>&1 | grep -q "^E:"; then
    : # repos work
else
    echo "WARN: apt repos may be EOL; redirecting to archive.debian.org"
    CODENAME=$(cat /etc/os-release | grep VERSION_CODENAME | cut -d= -f2)
    sudo tee /etc/apt/sources.list >/dev/null <<EOFAPT
deb http://archive.debian.org/debian ${CODENAME} main
deb http://archive.debian.org/debian-security ${CODENAME}/updates main
EOFAPT
    # Disable valid-until check for archived repos
    echo 'Acquire::Check-Valid-Until "false";' | sudo tee /etc/apt/apt.conf.d/99no-check-valid-until
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
fi

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    curl ca-certificates lsb-release || true

if [ "${PAKUNODA_MODE}" != dump-only ]; then
    # Debian debug symbols live in the debian-debug archive.
    CODENAME=$(lsb_release -cs 2>/dev/null || cat /etc/os-release | grep VERSION_CODENAME | cut -d= -f2)
    if ! apt-cache show "linux-image-$(uname -r)-dbg" >/dev/null 2>&1; then
        # Try standard debug repo first, then archive
        echo "deb http://deb.debian.org/debian-debug/ ${CODENAME}-debug main" \
            | sudo tee /etc/apt/sources.list.d/debug.list
        if ! sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>&1 | grep -q "^E:"; then
            : # debug repo works
        else
            echo "deb http://archive.debian.org/debian-debug/ ${CODENAME}-debug main" \
                | sudo tee /etc/apt/sources.list.d/debug.list
            sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
        fi
    fi
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        "linux-image-$(uname -r)-dbg" || {
        echo "WARN: dbg package install failed; trying unsigned variant"
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            "linux-image-unsigned-$(uname -r)-dbg" 2>/dev/null || echo "WARN: no dbg package found"
    }
    # Verify the vmlinux landed.
    find /usr/lib/debug -name "vmlinux*" 2>/dev/null | head -3
else
    echo "SKIP linux-image-dbg: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_ubuntu() {
    # Minimal install: only what dwarf2json needs. Skip build-essential/headers.
    guest_exec <<'REMOTE'
set -e
# Non-LTS Ubuntu releases (e.g., 24.10 "oracular") go EOL after 9 months and
# their repos move to old-releases.ubuntu.com. Detect and redirect.
if ! sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>&1 | grep -q "^E:"; then
    : # repos work, nothing to do
else
    echo "WARN: apt repos may be EOL; redirecting to old-releases.ubuntu.com"
    sudo sed -i \
        -e 's|http://archive.ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \
        -e 's|http://security.ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \
        /etc/apt/sources.list 2>/dev/null || true
    # Ubuntu 24.04+ uses deb822 format in /etc/apt/sources.list.d/ubuntu.sources
    if [[ -f /etc/apt/sources.list.d/ubuntu.sources ]]; then
        sudo sed -i \
            -e 's|http://archive.ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \
            -e 's|http://security.ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \
            /etc/apt/sources.list.d/ubuntu.sources
    fi
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
fi
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    curl ca-certificates lsb-release || true
if [ "${PAKUNODA_MODE}" != dump-only ]; then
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
else
    echo "SKIP linux-image-dbgsym: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_fedora() {
    guest_exec <<'REMOTE'
set -e
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel \
    kernel-devel-$(uname -r) dwarves || true
if [ "${PAKUNODA_MODE}" != dump-only ]; then
    sudo dnf -y -q debuginfo-install kernel-$(uname -r) || {
        echo "WARN: kernel-debuginfo install failed"
    }
else
    echo "SKIP kernel debuginfo: mode=dump-only, no ISF is built from this run"
fi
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

install_el9() {
    guest_exec <<'REMOTE'
set -e
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel \
    kernel-devel-$(uname -r) || true
sudo dnf -y -q --enablerepo=crb install dwarves 2>/dev/null || true
if [ "${PAKUNODA_MODE}" != dump-only ]; then
    sudo dnf -y -q debuginfo-install kernel-$(uname -r) || {
        echo "WARN: kernel-debuginfo install failed"
    }
else
    echo "SKIP kernel debuginfo: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_opensuse() {
    guest_exec <<'REMOTE'
set -e
sudo zypper -n --gpg-auto-import-keys refresh
sudo zypper -n install curl ca-certificates gcc make

if [ "${PAKUNODA_MODE}" != dump-only ]; then
    # Detect Tumbleweed vs Leap and use the correct debug repo URL.
    if grep -qi tumbleweed /etc/os-release 2>/dev/null; then
        DEBUG_REPO="https://download.opensuse.org/debug/tumbleweed/repo/oss/"
        echo "Detected openSUSE Tumbleweed"
    else
        # Leap: extract version (e.g., 15.6) from os-release
        LEAP_VER=$(grep VERSION_ID /etc/os-release | cut -d'"' -f2)
        DEBUG_REPO="https://download.opensuse.org/debug/distribution/leap/${LEAP_VER}/repo/oss/"
        echo "Detected openSUSE Leap ${LEAP_VER}"
    fi

    sudo zypper -n addrepo -cfp 90 "${DEBUG_REPO}" debuginfo 2>/dev/null || true
    sudo zypper -n --gpg-auto-import-keys refresh

    # Install debuginfo WITHOUT version pinning — zypper auto-resolves to the
    # running kernel's version. Version-pinning fails because uname -r returns
    # e.g. "6.4.0-150600.23-default" but the package version is "6.4.0-150600.23.92.1".
    # See: https://nullrequest.com/posts/debugging-a-crashed-kernel-on-opensuse
    echo "Kernel: $(uname -r), installing kernel-default-debuginfo..."
    sudo zypper -n install kernel-default-debuginfo || {
        echo "WARN: kernel-default-debuginfo install failed"
    }
    echo "vmlinux search results:"
    find /usr/lib/debug -name "vmlinux*" 2>/dev/null | head -5
else
    echo "SKIP kernel-default-debuginfo: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_alpine() {
    guest_exec <<'REMOTE'
set -e
# Alpine uses apk, not apt/dnf. BTF is in-kernel, unaffected by musl.
sudo apk update
sudo apk add curl ca-certificates build-base linux-lts-dev
if [ "${PAKUNODA_MODE}" != dump-only ]; then
    # Debug symbols package provides vmlinux with DWARF.
    sudo apk add linux-lts-dbg || {
        echo "WARN: linux-lts-dbg install failed; trying linux-virt-dbg"
        sudo apk add linux-virt-dbg || echo "WARN: no dbg package found"
    }
    find /usr/lib/debug -name "vmlinux*" 2>/dev/null | head -3
else
    echo "SKIP linux-lts-dbg: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_amzn2023() {
    guest_exec <<'REMOTE'
set -e
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel \
    kernel-devel-$(uname -r) || true
if [ "${PAKUNODA_MODE}" != dump-only ]; then
    sudo dnf -y -q debuginfo-install kernel-$(uname -r) || {
        echo "WARN: kernel-debuginfo install failed"
    }
else
    echo "SKIP kernel debuginfo: mode=dump-only, no ISF is built from this run"
fi
REMOTE
}

install_oracle() {
    guest_exec <<'REMOTE'
set -e
# Oracle UEK debug symbols are in a separate debuginfo repo.
sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel || true
if [ "${PAKUNODA_MODE}" != dump-only ]; then
    # Check if running UEK or RHCK.
    KVER=$(uname -r)
    if [[ "${KVER}" == *uek* ]]; then
        sudo dnf -y -q --enablerepo="ol8_UEKR*_debuginfo" debuginfo-install kernel-uek-${KVER} || {
            echo "WARN: UEK debuginfo install failed"
        }
    else
        sudo dnf -y -q debuginfo-install kernel-${KVER} || {
            echo "WARN: kernel-debuginfo install failed"
        }
    fi
else
    echo "SKIP kernel debuginfo: mode=dump-only, no ISF is built from this run"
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
# LiME needs git, make, and kernel headers to build the kernel module.
which git >/dev/null 2>&1 || {
    if command -v apt-get >/dev/null; then
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git build-essential "linux-headers-$(uname -r)" 2>/dev/null || true
    elif command -v apk >/dev/null; then
        sudo apk add git build-base "linux-lts-dev" 2>/dev/null || sudo apk add git build-base "linux-virt-dev" 2>/dev/null || true
    elif command -v dnf >/dev/null; then
        sudo dnf -y -q install git gcc make "kernel-devel-$(uname -r)" 2>/dev/null || true
    elif command -v zypper >/dev/null; then
        sudo zypper -n install git gcc make "kernel-default-devel" 2>/dev/null || true
    fi
}
# The block above only fires when git is missing, but cloud images (Ubuntu
# 24.04) ship git WITHOUT make/gcc/headers, so the build below died with
# "make: command not found". Install the build deps whenever they are absent.
# No-op on any guest where the LiME build already worked.
if ! command -v make >/dev/null 2>&1 || [[ ! -d "/lib/modules/$(uname -r)/build" ]]; then
    if command -v apt-get >/dev/null; then
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential "linux-headers-$(uname -r)" 2>/dev/null || true
    elif command -v apk >/dev/null; then
        sudo apk add build-base "linux-lts-dev" 2>/dev/null || sudo apk add build-base "linux-virt-dev" 2>/dev/null || true
    elif command -v dnf >/dev/null; then
        sudo dnf -y -q install gcc make "kernel-devel-$(uname -r)" 2>/dev/null || true
    elif command -v zypper >/dev/null; then
        sudo zypper -n install gcc make "kernel-default-devel" 2>/dev/null || true
    fi
fi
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

# Assert the guest staging filesystem can hold a full-RAM dump. Neither LiME
# nor LEMON propagates ENOSPC — both log per-chunk write failures and still
# exit 0 — so `set -e` cannot catch a short write. Checking beforehand is the
# only cheap way to fail loudly.
assert_guest_stage_capacity() {
    local stage_dir="$1"
    local avail_kb need_kb fs_desc df_line
    # One round-trip: the description and the free-space figure come from the
    # same `df` so they cannot disagree, and a slow link is not paid twice.
    df_line="$(guest_ssh "df -Pk '${stage_dir}' | awk 'NR==2{print \$4\" \"\$1\" on \"\$6}'" || true)"
    avail_kb="${df_line%% *}"
    fs_desc="${df_line#* }"
    need_kb=$(( QEMU_MEMORY_MB * 1024 + 524288 ))
    log "  staging in guest ${stage_dir}: ${fs_desc:-unknown}, ${avail_kb:-0} KiB free (need ${need_kb} KiB)"
    if [[ -z "${avail_kb}" ]] || ! [[ "${avail_kb}" =~ ^[0-9]+$ ]]; then
        die "could not determine free space on guest ${stage_dir}"
    fi
    if (( avail_kb < need_kb )); then
        die "guest ${stage_dir} has ${avail_kb} KiB free but a ${QEMU_MEMORY_MB} MB dump needs ${need_kb} KiB. Is it a tmpfs? Set GUEST_STAGE_DIR to a disk-backed path."
    fi
}

# A LiME image declares its own extents, so a short file is self-evident.
# Returns non-zero (with a reason on stderr) when the file does not hold
# everything its headers promise.
verify_dump_integrity() {
    PYTHONPATH="${REPO_ROOT}/src" python3 - "$1" <<'PY'
import os
import struct
import sys

# Share the format constants with the runtime reader
# (src/pakunoda/core/memory_dump.py LiMEFormat._parse_headers applies the same
# rule at analysis time). Falling back to literals keeps acquisition working on
# a host where the package is not importable -- the gate must never be the
# reason a capture cannot be taken.
try:
    from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
except ImportError:  # pragma: no cover - acquisition host without the package
    LIME_MAGIC = 0x4C694D45
    LIME_HEADER_SIZE = 32

path = sys.argv[1]
size = os.path.getsize(path)
offset = declared = ranges = 0

with open(path, "rb") as fh:
    while offset < size:
        fh.seek(offset)
        header = fh.read(LIME_HEADER_SIZE)
        if len(header) < LIME_HEADER_SIZE:
            sys.exit(f"TRUNCATED: short LiME header at byte {offset}")
        magic, _version, start, end, _reserved = struct.unpack("<IIQQQ", header)
        if magic != LIME_MAGIC:
            # LEMON appends a short ASCII trailer after the final range.
            break
        if end < start:
            # A reversed range would move `offset` backwards and spin forever.
            # Commit 1b123a7 fixed an infinite loop of exactly this shape in the
            # kallsyms chunk scan; refuse rather than hang the acquisition.
            sys.exit(
                f"CORRUPT: range {ranges + 1} at byte {offset} declares "
                f"end {end:#x} < start {start:#x}"
            )
        declared += end - start + 1
        ranges += 1
        offset += LIME_HEADER_SIZE + (end - start + 1)

if ranges == 0:
    sys.exit("NOT A LiME IMAGE: no range header at byte 0")

expected = declared + LIME_HEADER_SIZE * ranges
if size < expected:
    sys.exit(
        f"TRUNCATED: {ranges} range(s) declare {expected} B, file holds {size} B "
        f"({100 * size / expected:.2f}%), missing {expected - size} B"
    )
print(
    f"  integrity OK: {ranges} range(s), {declared} B declared, {size} B on disk",
    file=sys.stderr,
)
PY
}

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
    # scp back, delete.
    #
    # The staging path must be DISK-backed. It used to be /tmp, which is a
    # `size=50%` tmpfs on Fedora and openSUSE Tumbleweed: fedora-40 (both
    # arches) and opensuse-tumbleweed were each capped at ~4 GiB of an 8 GiB
    # guest, and on fedora-40-aarch64 the live kernel image was in the lost
    # half. clone_image() already grows the working qcow2 to 30 GB, so
    # /var/tmp on the root filesystem has room.
    local stage="${GUEST_STAGE_DIR%/}/dump.lime"
    assert_guest_stage_capacity "${GUEST_STAGE_DIR%/}"
    case "${TOOL}" in
        avml)
            guest_ssh "sudo ~/avml '${stage}'"
            ;;
        lemon)
            guest_ssh "sudo ~/lemon -d '${stage}'"
            ;;
        lime)
            guest_ssh "sudo insmod ~/LiME/src/lime-\$(uname -r).ko \"path=${stage} format=lime\" && sleep 2 && sudo rmmod lime"
            ;;
    esac
    # Sudo creates the dump file owned by root; chown to the SSH user so scp
    # (running as the unprivileged user) can read it.
    guest_ssh "sudo chmod 644 '${stage}'"
    guest_scp_from "${stage}" "${dump_file}"
    DUMP_FILE="${dump_file}"
    local size; size="$(stat -f%z "${dump_file}" 2>/dev/null || stat -c%s "${dump_file}")"

    # Two independent completeness gates, run BEFORE the guest copy is deleted.
    # The capture itself is the expensive step: if the scp or host disk pressure
    # truncated the transfer, the staged file is still there to re-copy, and
    # deleting it first would force a full re-capture instead.
    #
    # The extent check is authoritative and tool-agnostic. The RAM ratio is not
    # redundant with it: a complete-but-tiny image (a guest that ballooned, a
    # tool that dumped one range) satisfies its own headers while being useless.
    local min_bytes=$(( QEMU_MEMORY_MB * 1024 * 1024 * 85 / 100 ))
    if ! verify_dump_integrity "${dump_file}"; then
        die "dump integrity check FAILED for ${dump_file} — not promoting a partial capture. The guest copy is still at ${stage}; re-copy it rather than re-capturing."
    fi
    if (( size < min_bytes )); then
        die "dump is ${size} B, under 85% of the ${QEMU_MEMORY_MB} MB guest RAM (${min_bytes} B). The guest copy is still at ${stage}."
    fi
    DUMP_COMPLETE=1
    guest_ssh "sudo rm -f '${stage}'"

    log "  wrote ${dump_file} ($((size / 1024 / 1024)) MB)"
}

# ---------------------------------------------------------------------------
# Stage 5c2 / 5e2: optional guest secrets stage (--secrets-stage)
# ---------------------------------------------------------------------------

# Copy the secrets-stage script's directory into the guest and run it as root.
# It plants known secrets (dm-crypt, WireGuard, fscrypt, eCryptfs, gocryptfs,
# SSH sessions) that must stay live through the dump, so it runs right before
# the ps snapshot. Long-lived pieces are detached by the script itself, so this
# SSH session ending does not tear them down. No-op without --secrets-stage.
stage_secrets() {
    [[ -n "${SECRETS_STAGE}" ]] || return 0
    step "Stage 5c2: guest secrets stage ($(basename "${SECRETS_STAGE}"))"
    local src_dir; src_dir="$(cd "$(dirname "${SECRETS_STAGE}")" && pwd)"
    local script; script="$(basename "${SECRETS_STAGE}")"
    log "  copy ${src_dir} -> guest ~/vol3_capture; run: sudo bash ~/vol3_capture/${script} --out ${SECRETS_GUEST_OUT} ${SECRETS_STAGE_ARGS}"
    if (( DRY_RUN )); then
        log "  [DRY] would pull ${SECRETS_GUEST_OUT}/secrets.json -> ${ARTIFACT_BASE}.secrets.json after the dump"
        return 0
    fi
    COPYFILE_DISABLE=1 tar -C "${src_dir}" --exclude '__pycache__' -cf - . \
        | guest_ssh 'rm -rf ~/vol3_capture && mkdir -p ~/vol3_capture && tar -xf - -C ~/vol3_capture'
    # SECRETS_STAGE_ARGS is word-split on purpose (free-form extra flags).
    # shellcheck disable=SC2086
    guest_ssh "sudo bash ~/vol3_capture/${script} --out '${SECRETS_GUEST_OUT}' ${SECRETS_STAGE_ARGS}" \
        || die "secrets stage failed in guest (see ${SECRETS_GUEST_OUT}/stage.log there)"
}

# Pull the ground-truth sidecar back next to the dump. Runs after do_dump so
# the transfer cannot perturb the captured memory. No-op without --secrets-stage.
fetch_secrets() {
    [[ -n "${SECRETS_STAGE}" ]] || return 0
    step "Stage 5e2: fetch secrets ground truth"
    (( DRY_RUN )) && { log "  DRY: skipping"; return 0; }
    guest_scp_from "${SECRETS_GUEST_OUT}/secrets.json" "${ARTIFACT_BASE}.secrets.json"
    guest_scp_from "${SECRETS_GUEST_OUT}/secrets.tar.gz" "${ARTIFACT_BASE}.secrets.tar.gz" \
        || log "  WARN: no secrets.tar.gz in guest"
    SECRETS_GT_FILE="${ARTIFACT_BASE}.secrets.json"
    log "  wrote ${SECRETS_GT_FILE}"
}

# ---------------------------------------------------------------------------
# Stage 5f: dwarf2json ISF profile
# ---------------------------------------------------------------------------

# Echo the guest's vmlinux path, or NOT_FOUND.
#
# This MUST use the quoted heredoc that guest_exec provides rather than
# `guest_ssh '<multi-line string>'`. In that form bash mis-parses the block and
# expands `${VMLINUX}` host-side, so under `set -u` the whole run aborts with
# "VMLINUX: unbound variable" and Stages 6 and 7 never execute — observed on the
# 2026-07-28 fedora-40-aarch64 re-acquisition, which produced a valid dump but
# no .meta.json and no Vol3 validation. A `<<'REMOTE'` heredoc reaches the guest
# verbatim. The heredoc lives in its own function because bash 3.2 (the macOS
# system bash) cannot parse a heredoc nested inside `$( )`.
find_guest_vmlinux() {
    guest_exec <<'REMOTE'
for p in \
    /usr/lib/debug/lib/modules/$(uname -r)/vmlinux \
    /usr/lib/debug/boot/vmlinux-$(uname -r) \
    /usr/lib/debug/boot/vmlinux-$(uname -r).debug \
    /boot/vmlinux-$(uname -r) \
    /usr/src/kernels/$(uname -r)/vmlinux; do
    [[ -f "$p" ]] && { echo "$p"; exit 0; }
done
# Fallback: broad search if fixed paths miss (e.g., openSUSE naming quirks
# where uname -r version doesn't match debuginfo package version exactly)
found=$(find /usr/lib/debug -name "vmlinux*" -type f 2>/dev/null | head -1)
if [[ -n "${found}" ]]; then
    echo "  found via fallback search: ${found}" >&2
    echo "${found}"
    exit 0
fi
echo NOT_FOUND
REMOTE
}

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
    vmlinux="$(find_guest_vmlinux)"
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
        host_dwarf2json_fallback "${vmlinux}" "${isf_file}" || true
        return 0
    fi
    guest_scp_from '/tmp/profile.isf.json' "${isf_file}"
    guest_ssh 'rm -f /tmp/profile.isf.json'
    ISF_FILE="${isf_file}"
    local size; size="$(stat -f%z "${isf_file}" 2>/dev/null || stat -c%s "${isf_file}")"
    log "  wrote ${isf_file} ($((size / 1024)) KB)"
}

# --host-isf-fallback: build the ISF on the host from the guest's debug vmlinux.
# Returns non-zero (leaving ISF_FILE empty) when disabled or on any failure, so
# the caller's "ISF will be absent" outcome is unchanged in those cases.
host_dwarf2json_fallback() {
    (( HOST_ISF_FALLBACK )) || return 1
    local guest_vmlinux="$1" isf_file="$2" host_os host_arch host_bin
    host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    case "$(uname -m)" in arm64|aarch64) host_arch=arm64 ;; *) host_arch=amd64 ;; esac
    host_bin="${TOOLS_DIR}/dwarf2json-${host_os}-${host_arch}"
    [[ -x "${host_bin}" ]] || { log "  host ISF fallback: missing ${host_bin}"; return 1; }
    local local_vmlinux="${RUNTIME_DIR}/vmlinux.debug"
    log "  host ISF fallback: ${guest_vmlinux} -> ${host_bin}"
    guest_scp_from "${guest_vmlinux}" "${local_vmlinux}" || { log "  host ISF fallback: copy failed"; return 1; }
    if ! "${host_bin}" linux --elf "${local_vmlinux}" > "${isf_file}"; then
        log "  host ISF fallback: host dwarf2json failed"
        rm -f "${isf_file}" "${local_vmlinux}"
        return 1
    fi
    rm -f "${local_vmlinux}"
    ISF_FILE="${isf_file}"
    local size; size="$(stat -f%z "${isf_file}" 2>/dev/null || stat -c%s "${isf_file}")"
    log "  wrote ${isf_file} ($((size / 1024)) KB) via host dwarf2json"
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
    KERNEL_DETECTED="${KERNEL_DETECTED}" \
    ARCH_ARG="${ARCH}" TOOL="${TOOL}" MODE="${MODE}" \
    DUMP_PATH="${DUMP_FILE#${REPO_ROOT}/}" ISF_PATH="${ISF_FILE#${REPO_ROOT}/}" \
    PS_PATH="${PS_SNAPSHOT#${REPO_ROOT}/}" \
    DUMP_SHA256="${dump_sha}" ISF_SHA256="${isf_sha}" PS_SHA256="${ps_sha}" \
    DUMP_SIZE="${dump_size}" QEMU_MB="${QEMU_MEMORY_MB}" QEMU_CPUS="${QEMU_CPUS}" \
    DUMP_COMPLETE="${DUMP_COMPLETE}" \
    SECRETS_GT_PATH="${SECRETS_GT_FILE:+${SECRETS_GT_FILE#${REPO_ROOT}/}}" \
    SECRETS_GT_SHA256="$( [[ -n "${SECRETS_GT_FILE}" ]] && sha256_of "${SECRETS_GT_FILE}" || true )" \
    python3 - "${meta}" <<'PY'
import json, os, sys
from datetime import datetime, timezone
def nn(v):
    return None if v in (None, "", "null", "DRY_SHA256") else v
out = {
    "schema_version": 2,
    "vm_name": os.environ["VM_NAME"],
    "distro": os.environ["DISTRO"],
    # What was *requested* on the command line, and therefore what every
    # artifact filename encodes. Kept as-is: the manifest and other tooling
    # read this key.
    "kernel_version": os.environ["KERNEL"],
    # The guest's actual `uname -r`, read at Stage 4c. Normally identical to
    # kernel_version, because Stage 4c fails the run otherwise; it differs only
    # when the operator passed ALLOW_KERNEL_MISMATCH=1. None when no guest was
    # reached (--dry-run).
    "kernel_version_detected": nn(os.environ.get("KERNEL_DETECTED")),
    "architecture": os.environ["ARCH_ARG"],
    "acquisition_tool": os.environ["TOOL"],
    "acquisition_mode": os.environ["MODE"],
    "dump_format": "lime",
    "dump_path": nn(os.environ.get("DUMP_PATH")),
    "dump_sha256": nn(os.environ.get("DUMP_SHA256")),
    "dump_size_bytes": int(os.environ.get("DUMP_SIZE", "0") or 0),
    # True only when the retrieved file holds every byte its LiME headers
    # declare. None for isf-only/dry runs, where no dump was taken.
    "dump_complete": True if os.environ.get("DUMP_COMPLETE") else None,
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
# Only present when --secrets-stage ran, so default output is unchanged.
if os.environ.get("SECRETS_GT_PATH"):
    out["secrets_ground_truth_path"] = os.environ["SECRETS_GT_PATH"]
    out["secrets_ground_truth_sha256"] = nn(os.environ.get("SECRETS_GT_SHA256"))
with open(sys.argv[1], "w") as f:
    json.dump(out, f, indent=2)
    f.write("\n")
PY
    META_FILE="${meta}"
    log "  ${META_FILE}"
}

# Echo (space-separated) the PIDs of the session that captured the ps snapshot:
# the `ps -efww` process and its chain of `sshd:` parents, stopping at the sshd
# listener. Empty if the snapshot has no such line.
snapshot_session_pids() {
    awk '
        NR > 1 {
            cmd = $8; for (i = 9; i <= NF; i++) cmd = cmd " " $i
            ppid[$2] = $3; command[$2] = cmd
            if (cmd == "ps -efww") self = $2
        }
        END {
            if (self == "") exit
            out = self; pid = ppid[self]
            while (pid in command && command[pid] ~ /^sshd: / && command[pid] !~ /listener/) {
                out = out " " pid; pid = ppid[pid]
            }
            print out
        }' "$1"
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
    # Use project-specific Vol3 forks (stock vol has ARM64 + newer-kernel issues).
    local vol3_base="/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/tls-haze/keylifespan/ipsec/volatility_versions"
    local vol_bin
    if [[ "${ARCH}" == "arm64" || "${ARCH}" == "aarch64" ]]; then
        vol_bin="python3 ${vol3_base}/volatility3-arm64/vol.py"
    else
        vol_bin="python3 ${vol3_base}/volatility3/vol.py"
    fi
    if [[ ! -f "${vol3_base}/volatility3/vol.py" ]]; then
        log "  Vol3 fork not found at ${vol3_base} — skipping"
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
    ${vol_bin} -f "${DUMP_FILE}" -s "${symdir}" linux.pslist \
        > "${vol_out}" 2>&1 || true
    log "  Vol3 output at ${vol_out}"

    # Strict acceptance: every PID in ps_at_dump.txt must appear in Vol3 output.
    local missing=""
    local total=0 found=0
    # The snapshot's own session (`ps -efww` + its sshd parents up to, not
    # including, the listener) has exited before the dump, so it can never be
    # in the image. Excluding it stops every run from failing on these PIDs.
    local snapshot_self
    snapshot_self="$(snapshot_session_pids "${PS_SNAPSHOT}")"
    [[ -n "${snapshot_self}" ]] && log "  excluding snapshot's own session PIDs: ${snapshot_self}"
    while read -r pid; do
        [[ -z "$pid" || "$pid" == "PID" ]] && continue
        [[ " ${snapshot_self} " == *" ${pid} "* ]] && continue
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
    # openSUSE kvm-and-xen images use Combustion instead of cloud-init.
    # Only activate for kvm images (Cloud images have cloud-init).
    COMBUSTION_DISK=""
    if [[ "${DISTRO}" == opensuse* && "${IMAGE}" == *kvm* ]]; then
        build_combustion_disk
        SSH_USER="root"  # combustion provisions root, not a cloud-init user
    fi
    clone_image
    boot_vm
    # Install EXIT trap AFTER boot so any subsequent failure triggers teardown
    # and frees the TCP port + monitor socket. Without this, `die` in a later
    # stage leaves QEMU orphaned and port 2222 stuck.
    trap 'teardown_vm' EXIT
    wait_for_ssh
    # Before the toolchain install and long before the capture: a wrong label is
    # cheap to catch here and unrecoverable after a 28-49 minute dump.
    verify_guest_kernel
    install_guest_toolchain
    if [[ "${MODE}" != "isf-only" ]]; then
        stage_tool
    fi
    if [[ "${MODE}" != "dump-only" ]]; then
        stage_dwarf2json
    fi
    stage_secrets
    capture_ps_snapshot
    do_dump
    fetch_secrets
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
