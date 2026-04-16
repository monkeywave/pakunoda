"""Architecture auto-detection from banner strings and dump headers."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.registry import (
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    MIPS64BE,
    X86_32,
    X86_64,
)


def detect_arch_from_banner(banner: str) -> ArchDefinition | None:
    """Detect architecture from a Linux kernel banner string.

    Parses compiler target triples and architecture-specific keywords
    from the banner (e.g., 'x86_64-linux-gnu', 'aarch64-linux-gnu').

    64-bit architectures are checked first since their patterns are
    more specific (e.g., 'x86_64' should match before 'x86').
    """
    banner_lower = banner.lower()

    # 64-bit architectures first (more specific patterns)
    if "aarch64" in banner_lower or "arm64" in banner_lower:
        return AARCH64
    if "x86_64" in banner_lower or "x86-64" in banner_lower:
        return X86_64
    # Distro package-arch naming used by Debian / Ubuntu banners
    # ("cloud-amd64", "buildd@host-amd64-NN", "generic-amd64", ...).
    # Checked after aarch64/arm64 so we don't misfire on hosts like
    # "buildd@bos03-arm64-013" where "amd64" could not appear but we
    # want aarch64 to win anyway.
    if "amd64" in banner_lower:
        return X86_64
    if "mips64" in banner_lower:
        return MIPS64

    # 32-bit architectures
    if "i386" in banner_lower or "i686" in banner_lower:
        return X86_32
    if "arm" in banner_lower and "64" not in banner_lower:
        return ARM32
    if "mips" in banner_lower:
        return MIPS32

    # Architecture-specific patterns (fallback)
    if "intel" in banner_lower and "64" in banner_lower:
        return X86_64

    return None


def detect_android_gki(banner: str) -> dict[str, str] | None:
    """Detect Android GKI (Generic Kernel Image) from banner.

    Returns metadata dict with android_version, kmi_generation, and
    gki_kernel_version if detected, or None if not an Android GKI kernel.

    GKI banner pattern: 'Linux version W.X.Y-androidNN-K-...'
    GKI version mapping: android12=5.10, android13=5.15, android14=6.1,
                         android15=6.6, android16=6.12
    """
    match = re.search(r"-android(\d+)-(\d+)", banner)
    if not match:
        return None

    android_version = match.group(1)
    kmi_generation = match.group(2)

    gki_map: dict[str, str] = {
        "12": "5.10",
        "13": "5.15",
        "14": "6.1",
        "15": "6.6",
        "16": "6.12",
        "17": "6.18",
    }

    result: dict[str, str] = {
        "android_version": android_version,
        "kmi_generation": kmi_generation,
        "is_gki": "true",
    }

    if android_version in gki_map:
        result["gki_kernel_version"] = gki_map[android_version]

    # Check for AOSP Clang compiler
    if "android" in banner.lower() and "clang" in banner.lower():
        result["compiler"] = "aosp_clang"

    return result


def detect_arch_from_dump_header(path: Path) -> ArchDefinition | None:
    """Detect architecture from the first bytes of a memory dump.

    Checks for:
    - ELF header e_machine field
    - ARM64 kernel image magic at offset 56
    """
    try:
        with open(path, "rb") as f:
            header = f.read(64)
    except OSError:
        return None

    if len(header) < 64:
        return None

    # ELF header: check e_machine at offset 18
    if header[:4] == b"\x7fELF":
        ei_class = header[4]  # 1=32bit, 2=64bit
        ei_data = header[5]   # 1=LE, 2=BE
        byteorder: Literal["little", "big"] = "big" if ei_data == 2 else "little"
        e_machine = int.from_bytes(header[18:20], byteorder=byteorder)

        if e_machine == 62:  # EM_X86_64
            return X86_64
        if e_machine == 183:  # EM_AARCH64
            return AARCH64
        if e_machine == 3:  # EM_386
            return X86_32
        if e_machine == 40:  # EM_ARM
            return ARM32BE if ei_data == 2 else ARM32
        if e_machine == 8:  # EM_MIPS
            if ei_class == 2:  # ELFCLASS64
                return MIPS64BE if ei_data == 2 else MIPS64
            return MIPS32BE if ei_data == 2 else MIPS32

    # ARM64 kernel image magic "ARM\x64" at offset 56
    if header[56:60] == b"ARM\x64":
        return AARCH64

    return None
