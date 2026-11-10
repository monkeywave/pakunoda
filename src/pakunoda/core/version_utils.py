"""Kernel version string parsing utilities."""

from __future__ import annotations

import itertools
import re
from typing import TypeAlias

_ARCH_SUFFIX_RE = re.compile(
    r"[-_.](amd64|arm64|x86_64|x86|i[36]86|aarch64|mips\d*\w*|ppc64\w*|s390x?)$",
    re.IGNORECASE,
)

_KNOWN_VARIANTS = frozenset(
    {
        "generic",
        "lowlatency",
        "cloud",
        "rt",
        "bpo",
        "hardened",
        "edge",
        "lts",
        "oem",
        "kvm",
        "virtual",
        "xen",
        "server",
        "pae",
        "bigmem",
        "surface",
        "hwe",
    }
)

_BPO_RE = re.compile(r"\.bpo\.", re.IGNORECASE)


def strip_arch_suffix(kernel_version: str) -> str:
    """Remove a trailing architecture suffix from a kernel release string.

    Distributions disagree on whether the architecture is part of the release:
    ``3.10.0-1160.el7.x86_64`` becomes ``3.10.0-1160.el7``.
    """
    return _ARCH_SUFFIX_RE.sub("", kernel_version)


def extract_patch_variant(kernel_version: str) -> str | None:
    """Extract the patch-variant suffix from a kernel version string.

    Returns the first known variant keyword found after the base ``X.Y.Z``
    prefix, or ``None`` if no variant is detected (RHEL/CentOS/Arch style).

    Examples::

        "5.4.0-42-generic"           → "generic"
        "6.1.0-18-rt-amd64"          → "rt"
        "5.10.0-0.bpo.11-amd64"      → "bpo"
        "4.18.0-553.16.1.el8_10"     → None
    """
    if _BPO_RE.search(kernel_version):
        return "bpo"

    cleaned = strip_arch_suffix(kernel_version)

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


#: A ``(major, minor)`` kernel release; in a window, ``Release | None`` is an
#: open-ended bound.
Release: TypeAlias = tuple[int, int]

#: What :func:`parse_kernel_version` returns when it cannot parse its input --
#: an absent banner and an unrecognisable one are deliberately indistinguishable.
VERSION_UNAVAILABLE: Release = (0, 0)


def spell_release(release: tuple[int, ...] | None) -> str:
    """A release or build tuple as a user reads it, ``(3, 18)`` as ``3.18``.

    ``None`` is an open window bound and reads as ``unbounded``.
    """
    return "unbounded" if release is None else ".".join(str(part) for part in release)


def parse_kernel_version(version_str: str) -> tuple[int, int]:
    """Extract (major, minor) from a kernel version string.

    Returns :data:`VERSION_UNAVAILABLE` when the input carries no parseable
    version. Callers that must fail closed should test for it *before* any
    ordering comparison, since ``(0, 0)`` sorts below every real release.
    """
    major, minor, _ = parse_kernel_version_full(version_str)
    return (major, minor)


def split_kernel_version(kernel_version: str) -> tuple[str, str | None]:
    """Split a kernel version into (base_version, patch_variant).

    The base is the ``X.Y.Z-ABI`` prefix stripped of variant and architecture
    suffixes; without a variant the input is returned unchanged.

    Examples::

        "6.1.0-18-rt-amd64"          → ("6.1.0-18", "rt")
        "4.18.0-553.16.1.el8_10"     → ("4.18.0-553.16.1.el8_10", None)
    """
    variant = extract_patch_variant(kernel_version)
    if variant is None:
        return kernel_version, None

    # Strip arch suffix first, then remove the variant segment.
    cleaned = strip_arch_suffix(kernel_version)
    # Remove the variant and everything after it.
    idx = cleaned.lower().find(variant.lower())
    base = cleaned[:idx].rstrip("-.") if idx > 0 else cleaned
    return base, variant


_ABI_SEPARATOR_RE = re.compile(r"[-+]")
_INT_RUN_RE = re.compile(r"\d+")


def extract_abi_build(kernel_version: str) -> tuple[int, ...]:
    """Extract the ABI/build components that follow the ``X.Y.Z`` prefix.

    Compared as an ordered tuple; empty when the release has no ABI part. The
    architecture suffix is stripped first, so the ``64`` of ``amd64`` is never
    a component: ``3.10.0-1160.el7.x86_64`` gives ``(1160, 7)``.
    """
    parts = _ABI_SEPARATOR_RE.split(strip_arch_suffix(kernel_version), maxsplit=1)
    if len(parts) < 2:
        return ()
    return tuple(int(run) for run in _INT_RUN_RE.findall(parts[1]))


def abi_distance(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    """Distance between two ABI component tuples, for tie-breaking.

    Compares component-wise and reports the first disagreement, so
    ``(213,)`` is nearer to ``(212,)`` than to ``(1,)``. Missing components
    count as zero. Returns ``0`` for identical tuples.
    """
    for a, b in itertools.zip_longest(left, right, fillvalue=0):
        if a != b:
            return abs(a - b)
    return 0
