"""Architecture registry for name-based lookup."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.arm32 import ARM32Arch, ARM32BEArch
from pakunoda.arch.mips import (
    MIPS32Arch,
    MIPS32BEArch,
    MIPS64Arch,
    MIPS64BEArch,
)
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

# Singleton instances
X86_64 = X86_64Arch()
X86_32 = X86_32Arch()
AARCH64 = AArch64Arch()
ARM32 = ARM32Arch()
ARM32BE = ARM32BEArch()
MIPS32 = MIPS32Arch()
MIPS32BE = MIPS32BEArch()
MIPS64 = MIPS64Arch()
MIPS64BE = MIPS64BEArch()

_REGISTRY: dict[str, ArchDefinition] = {
    "x86_64": X86_64,
    "amd64": X86_64,
    "x86_32": X86_32,
    "i386": X86_32,
    "i686": X86_32,
    "x86": X86_32,
    "aarch64": AARCH64,
    "arm64": AARCH64,
    "arm32": ARM32,
    "arm": ARM32,
    "armhf": ARM32,
    "armv7": ARM32,
    "armv7l": ARM32,
    "arm32be": ARM32BE,
    "armbe": ARM32BE,
    "armeb": ARM32BE,
    "mips32": MIPS32,
    "mipsel": MIPS32,
    "mips": MIPS32,
    "mips32be": MIPS32BE,
    "mipsbe": MIPS32BE,
    "mips64": MIPS64,
    "mips64el": MIPS64,
    "mips64be": MIPS64BE,
}


def get_arch(name: str) -> ArchDefinition | None:
    """Look up an architecture by name (case-insensitive).

    Returns None if the name is not recognized.
    """
    return _REGISTRY.get(name.lower())


def canonical_arch_name(name: str) -> str | None:
    """Canonical name for any recognised architecture spelling.

    ``"amd64"`` and ``"x86_64"`` both give ``"x86_64"``. Returns None for an
    unrecognised name, so callers can distinguish "another architecture" from
    "not an architecture at all" -- which matters when sniffing a path
    component that may be anything.
    """
    arch = get_arch(name)
    return None if arch is None else arch.name


def list_archs() -> list[str]:
    """Return canonical architecture names."""
    return sorted({arch.name for arch in _REGISTRY.values()})
