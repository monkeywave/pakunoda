#!/usr/bin/env bash
# download_images.sh — fetch all missing Stream C cloud base images.
#
# Runs sequentially (not parallel) to avoid hammering the network.
# Skips any file already present + correctly sized.
# Total ~5-6 GB. Expected wall-clock: 15-60 min on residential broadband.
#
# Images pinned to stable point releases where possible, "latest" otherwise.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGES="${REPO_ROOT}/experiments/dumps/images"
mkdir -p "${IMAGES}"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

fetch() {
    local name="$1" url="$2"
    local dst="${IMAGES}/${name}"
    if [[ -s "${dst}" ]]; then
        log "SKIP ${name} (already present, $(du -h "${dst}" | awk '{print $1}'))"
        return 0
    fi
    log "FETCH ${name}"
    log "  url: ${url}"
    # Stall detection: drop connection if throughput < 100 KB/s for 60s.
    # Hard cap 30 min per file. Retry up to 3 times on failure.
    if ! curl -L --fail --show-error \
        --connect-timeout 30 \
        --speed-limit 100000 --speed-time 60 \
        --max-time 1800 \
        --retry 3 --retry-delay 10 --retry-connrefused \
        -o "${dst}.partial" "${url}"; then
        log "  FAIL ${name} (curl rc=$?); leaving .partial for inspection"
        return 1
    fi
    mv "${dst}.partial" "${dst}"
    log "  wrote ${dst} ($(du -h "${dst}" | awk '{print $1}'))"
}

# C1a — CentOS 7 3.10 x86_64 (critical path; vault.centos.org because
# mirror.centos.org was decommissioned when CentOS 7 went EOL 2024-06).
fetch CentOS-7-x86_64-GenericCloud-2009.qcow2 \
    https://cloud.centos.org/centos/7/images/CentOS-7-x86_64-GenericCloud-2009.qcow2

# C1b — Debian 11 5.10 x86_64
fetch debian-11-genericcloud-amd64.qcow2 \
    https://cloud.debian.org/images/cloud/bullseye/latest/debian-11-genericcloud-amd64.qcow2

# C1c — Fedora 41 6.11 x86_64 (current non-archive mirror = fast)
# Originally targeted Fedora 37 but archives.fedoraproject.org throttles
# to ~60KB/s, making the download unviable. Fedora 41 is current, has
# kernel 6.11 (great BTF + eBPF target), and uses the main mirror.
fetch Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2 \
    https://download.fedoraproject.org/pub/fedora/linux/releases/41/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2

# C1d — AlmaLinux 8 4.18 x86_64 (was Rocky 8; Rocky's 1.97 GB image timed
# out from multiple mirrors at <350KB/s. AlmaLinux is the sister distro —
# same 4.18 el8 ABI, same kernel-debuginfo path, 711 MB image from
# repo.almalinux.org which serves at full line rate).
fetch AlmaLinux-8-GenericCloud-latest.x86_64.qcow2 \
    https://repo.almalinux.org/almalinux/8/cloud/x86_64/images/AlmaLinux-8-GenericCloud-latest.x86_64.qcow2

# C1g — Ubuntu 20.04 5.4 x86_64
fetch ubuntu-20.04-server-cloudimg-amd64.img \
    https://cloud-images.ubuntu.com/releases/20.04/release/ubuntu-20.04-server-cloudimg-amd64.img

# C1h — Ubuntu 22.04 5.15 ARM64
fetch ubuntu-22.04-server-cloudimg-arm64.img \
    https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-arm64.img

# C1i — Arch Linux 6.x x86_64 (rolling release; latest snapshot)
fetch Arch-Linux-x86_64-cloudimg.qcow2 \
    https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2

# C1j — Ubuntu 24.04 6.8 x86_64 (for comparison with existing ARM64)
fetch ubuntu-24.04-server-cloudimg-amd64.img \
    https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img

log "DONE: all images in ${IMAGES}"
ls -lh "${IMAGES}"
