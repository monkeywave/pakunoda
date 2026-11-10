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

#: Every port, in registration order: the order `registered_archs` reports and the
#: order each port's spellings enter `_REGISTRY`.
_PORTS: tuple[ArchDefinition, ...] = (
    X86_64,
    X86_32,
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    MIPS64BE,
)


def _spellings(ports: tuple[ArchDefinition, ...]) -> dict[str, ArchDefinition]:
    """Each port's `name` then its `ArchDefinition.name_aliases`, refusing a shared spelling."""
    registry: dict[str, ArchDefinition] = {}
    for arch in ports:
        for spelling in (arch.name, *arch.name_aliases):
            if spelling in registry or spelling != spelling.lower():
                raise ValueError(f"{arch.name}: spelling {spelling!r} is taken or not lower-case")
            registry[spelling] = arch
    return registry


_REGISTRY: dict[str, ArchDefinition] = _spellings(_PORTS)


def get_arch(name: str) -> ArchDefinition | None:
    """Look up an architecture by name (case-insensitive).

    Returns None if the name is not recognized.
    """
    return _REGISTRY.get(name.lower())


def registered_archs() -> tuple[ArchDefinition, ...]:
    """Every registered definition once, in first-registration order.

    What detection iterates to read each port's declared identity data
    (`ArchDefinition.elf_machines`, `ArchDefinition.uname_machines`, ...).
    """
    return tuple({id(arch): arch for arch in _REGISTRY.values()}.values())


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
