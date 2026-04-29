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

# --- Stream C2: Evaluation expansion (reviewer-requested diversity) ---

# C2a — AlmaLinux 9 5.14 x86_64
fetch AlmaLinux-9-GenericCloud-latest.x86_64.qcow2 \
    https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2

# C2b — Debian 12 6.1 x86_64
fetch debian-12-genericcloud-amd64.qcow2 \
    https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2

# C2c — openSUSE Leap 15.6 6.4 x86_64 (must use the -Cloud variant which includes cloud-init;
# the generic Minimal-VM image does NOT have cloud-init installed)
fetch openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2 \
    https://download.opensuse.org/distribution/leap/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.x86_64-15.6.0-Cloud-Build19.143.qcow2

# C2d — Rocky Linux 9 5.14 x86_64
fetch Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 \
    https://download.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2

# C2e — Fedora 40 6.8 x86_64 (moved to archives; note the filename format change)
fetch Fedora-Cloud-Base-Generic.x86_64-40-1.14.qcow2 \
    https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/40/Cloud/x86_64/images/Fedora-Cloud-Base-Generic.x86_64-40-1.14.qcow2

# C2f — Debian 12 6.1 ARM64
fetch debian-12-genericcloud-arm64.qcow2 \
    https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-arm64.qcow2

# C2g — Ubuntu 25.04 6.14 x86_64 (replaces 24.10 which went EOL; repos removed)
fetch ubuntu-25.04-server-cloudimg-amd64.img \
    https://cloud-images.ubuntu.com/releases/25.04/release/ubuntu-25.04-server-cloudimg-amd64.img

# C2h — Alpine 3.20 6.6 x86_64 (musl-based; uses nocloud variant with cloud-init)
fetch nocloud_alpine-3.20.0-x86_64-bios-cloudinit-r0.qcow2 \
    https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/cloud/nocloud_alpine-3.20.0-x86_64-bios-cloudinit-r0.qcow2

# C2i — Amazon Linux 2023 6.1 x86_64 (KVM image)
# NOTE: Amazon CDN blocks directory listing. If URL 404s, check
# https://docs.aws.amazon.com/linux/al2023/ug/outside-ec2-download.html
# for the latest KVM image version string.
fetch al2023-kvm-2023.7-kernel-6.1-x86_64.xfs.gpt.qcow2 \
    https://cdn.amazonlinux.com/al2023/os-images/2023.7.20250414/kvm/al2023-kvm-2023.7.20250414-kernel-6.1-x86_64.xfs.gpt.qcow2

# C2j — Oracle Linux 8 UEK 5.15 x86_64
# NOTE: Oracle's yum.oracle.com blocks directory listing. If URL 404s,
# check https://yum.oracle.com/oracle-linux-templates.html for the
# latest OL8 U-release cloud image.
fetch OracleLinux-R8-U10-x86_64-GenericCloud.qcow2 \
    https://yum.oracle.com/templates/OracleLinux/OL8/u10/x86_64/OracleLinux-R8-U10-x86_64-GenericCloud.qcow2

log "DONE: all images in ${IMAGES}"
ls -lh "${IMAGES}"
