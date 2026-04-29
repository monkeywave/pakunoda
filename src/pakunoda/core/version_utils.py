"""Kernel version string parsing utilities."""

from __future__ import annotations

import re

_ARCH_SUFFIX_RE = re.compile(
    r"[-_](amd64|arm64|x86_64|x86|i[36]86|aarch64|mips\d*\w*|ppc64\w*|s390x?)$",
    re.IGNORECASE,
)

_KNOWN_VARIANTS = frozenset({
    "generic", "lowlatency", "cloud", "rt", "bpo", "hardened",
    "edge", "lts", "oem", "kvm", "virtual", "xen", "server",
    "pae", "bigmem", "surface", "hwe",
})

_BPO_RE = re.compile(r"\.bpo\.", re.IGNORECASE)


def extract_patch_variant(kernel_version: str) -> str | None:
    """Extract the patch-variant suffix from a kernel version string.

    Returns the first known variant keyword found after the base ``X.Y.Z``
    prefix, or ``None`` if no variant is detected (RHEL/CentOS/Arch style).

    Examples::

        "5.4.0-42-generic"           → "generic"
        "5.15.0-106-lowlatency"      → "lowlatency"
        "6.1.0-18-rt-amd64"          → "rt"
        "5.10.0-0.bpo.11-amd64"      → "bpo"
        "6.8.0-52-generic"           → "generic"
        "4.18.0-553.16.1.el8_10"     → None
        "6.12.0-arch1-1"             → None
    """
    if _BPO_RE.search(kernel_version):
        return "bpo"

    cleaned = _ARCH_SUFFIX_RE.sub("", kernel_version)

    # Split everything after the first three-part version prefix.
    # "5.4.0-42-generic" → segments = ["42", "generic"]
    parts = cleaned.split("-")
    # Skip the leading X.Y.Z part (may span 1 segment: "5.4.0")
    after_version = parts[1:] if len(parts) > 1 else []

    for segment in after_version:
        seg_lower = segment.lower()
        if seg_lower in _KNOWN_VARIANTS:
            return seg_lower

    return None


_VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")


def parse_kernel_version_full(version_str: str) -> tuple[int, int, int]:
    """Extract (major, minor, patch) from a kernel version string.

    Examples::

        "6.14.0-37-generic" -> (6, 14, 0)
        "5.4.123"           -> (5, 4, 123)
        "5.4"               -> (5, 4, 0)
        ""                  -> (0, 0, 0)
    """
    if not version_str or not isinstance(version_str, str):
        return (0, 0, 0)
    match = _VERSION_RE.match(version_str.strip())
    if not match:
        return (0, 0, 0)
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def parse_kernel_version(version_str: str) -> tuple[int, int]:
    """Extract (major, minor) from a kernel version string.

    Examples::

        "6.14.0-37-generic" -> (6, 14)
        "5.4.123"           -> (5, 4)
        ""                  -> (0, 0)
    """
    major, minor, _ = parse_kernel_version_full(version_str)
    return (major, minor)


def split_kernel_version(kernel_version: str) -> tuple[str, str | None]:
    """Split a kernel version into (base_version, patch_variant).

    The base version is the ``X.Y.Z-ABI`` prefix stripped of variant and
    architecture suffixes. Useful for approximate version matching.

    Examples::

        "5.4.0-42-generic"           → ("5.4.0-42", "generic")
        "6.1.0-18-rt-amd64"          → ("6.1.0-18", "rt")
        "4.18.0-553.16.1.el8_10"     → ("4.18.0-553.16.1.el8_10", None)
    """
    variant = extract_patch_variant(kernel_version)
    if variant is None:
        return kernel_version, None

    # Strip arch suffix first, then remove the variant segment.
    cleaned = _ARCH_SUFFIX_RE.sub("", kernel_version)
    # Remove the variant and everything after it.
    idx = cleaned.lower().find(variant.lower())
    if idx > 0:
        base = cleaned[:idx].rstrip("-.")
    else:
        base = cleaned
    return base, variant
