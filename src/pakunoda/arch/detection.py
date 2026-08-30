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

# Debian names its binary kernel packages "linux-image-<version>-<flavour>",
# where the flavour of a 32-bit x86 kernel is the CPU family it targets
# (486, 586, 686) rather than a package-arch token such as "amd64".
# A release of "2.6.26-2-686" therefore implies i386 even though the banner
# never says "i386" or "i686" anywhere.  "-pae" and "-bigmem" are variant
# suffixes appended to the same flavours.
DEBIAN_X86_32_FLAVOURS: frozenset[str] = frozenset(
    {"386", "486", "586", "686", "686-pae", "686-bigmem", "486-pae"}
)

# The release is the whitespace-delimited word right after "Linux version ".
_RELEASE_RE = re.compile(r"linux version\s+(\S+)", re.IGNORECASE)

# The IA-32 CPU-family names as they are spelled in a target triple or in an
# RPM-style release suffix.  Debian spells the same families without the "i"
# (see DEBIAN_X86_32_FLAVOURS above).
X86_32_ARCH_TOKENS: frozenset[str] = frozenset({"i386", "i486", "i586", "i686"})

# "Linux version %s (%s@%s) (%s) %s" puts release, build user, build host and
# compiler in one string, so an "i686" substring can mean three different
# things: a compiler target triple ("i686-linux-gnu") and an RPM-style release
# component ("2.6.18-1.2798.fc6.i686") are genuine 32-bit evidence, while a
# build host ("buildd@i686-builder-03") is noise.  A bare substring test cannot
# tell them apart, so each genuine form gets its own anchored pattern.
_X86_32_TOKEN_RE = re.compile(r"i[3-6]86")

# A target triple always names an OS component, so "linux" follows the CPU
# family after one or more hyphen-separated vendor fields: "i686-linux-gnu",
# "i686-pc-linux-gnu", "i386-unknown-linux-gnu".  A hostname does not.
_X86_32_TRIPLE_RE = re.compile(r"i[3-6]86-(?:[a-z0-9_]+-)*linux\b")

# Release components are delimited by dots or hyphens, the shape Fedora and
# RHEL already use for their ".x86_64" and ".aarch64" releases.
_RELEASE_COMPONENT_RE = re.compile(r"[.\-]")


def extract_release(banner: str) -> str | None:
    """Return the release token of a Linux banner, or None if absent.

    The release is the single whitespace-delimited word that follows
    ``Linux version ``, e.g. ``2.6.26-2-686`` or ``6.14.0-37-generic``.
    """
    match = _RELEASE_RE.search(banner)
    return match.group(1) if match else None


def _is_debian_x86_32_release(release: str) -> bool:
    """Test whether a release's flavour marks it a Debian 32-bit x86 kernel.

    The flavour is everything after the ABI number, so ``2.6.26-2-686``
    has flavour ``686`` and ``3.2.0-4-686-pae`` has flavour ``686-pae``.
    Matching walks the hyphen-separated suffixes so both shapes are found
    without hardcoding how many components precede the flavour.
    """
    parts = release.split("-")
    return any(
        "-".join(parts[start:]) in DEBIAN_X86_32_FLAVOURS
        for start in range(1, len(parts))
    )


def _has_x86_32_target_triple(banner_lower: str) -> bool:
    """Test whether the banner names an IA-32 compiler target triple.

    ``i686-linux-gnu-gcc`` and ``i386-unknown-linux-gnu`` qualify; the build
    host ``buildd@i686-builder-03`` does not, because no ``linux`` component
    follows the CPU family.
    """
    return _X86_32_TRIPLE_RE.search(banner_lower) is not None


def _is_x86_32_release(release: str) -> bool:
    """Test whether a release carries an IA-32 arch component, RPM style.

    ``2.6.18-1.2798.fc6.i686`` qualifies, the same way ``5.14.0-427.el9.x86_64``
    names its architecture.  Matching is on whole dot- or hyphen-delimited
    components so a release cannot match on a substring of one.
    """
    return any(
        component in X86_32_ARCH_TOKENS
        for component in _RELEASE_COMPONENT_RE.split(release)
    )


def _mentions_x86_32_token(banner_lower: str) -> bool:
    """Test whether ``i386``/``i686`` and friends appear anywhere at all."""
    return _X86_32_TOKEN_RE.search(banner_lower) is not None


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

    # 32-bit architectures.  Every IA-32 rule is anchored on the position that
    # makes the token mean an architecture: a compiler target triple, or a
    # component of the release.  An "i686" anywhere else is a build host.
    release = extract_release(banner_lower)
    if _has_x86_32_target_triple(banner_lower):
        return X86_32
    if release is not None and _is_x86_32_release(release):
        return X86_32
    # Debian CPU-family flavours ("2.6.26-2-686") name a 32-bit x86 kernel
    # without ever spelling "i386".  Anchored on the release token so a
    # build host or gcc version mentioning "686" in an otherwise 64-bit
    # banner cannot reach here.
    if release is not None and _is_debian_x86_32_release(release):
        return X86_32
    # The token is present but in none of the positions that would make it
    # evidence, so the banner is undecidable.  Decline rather than guess:
    # the fallbacks below would answer a question we cannot answer.
    if _mentions_x86_32_token(banner_lower):
        return None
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
