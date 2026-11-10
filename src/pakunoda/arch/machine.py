"""Interpret a ``uname -m`` token as an architecture claim.

``new_utsname.machine`` is the kernel's own word for what it is, in a fixed-width ASCII
field with the same layout on every port, so `recovery.utsname` can carve it before
anything about the ABI is known. The ports differ in how much the token says:

* ARM states endianness: ``arch/arm/kernel/setup.c`` appends ``ENDIANNESS`` (``l`` or
  ``b``) to the architecture name, so ``armv7l`` and ``armv7b`` differ only in byte order.
* MIPS does not: ``arch/mips/Makefile`` sets ``UTS_MACHINE`` to ``mips`` or ``mips64``
  (``mipsel`` is a cross-compiler prefix, never the machine name). A MIPS token fixes
  family and width and abstains on byte order.
* Every other token is unambiguous about byte order.

Each port declares its tokens (`ArchDefinition.uname_machines`, `uname_machine_pattern`),
so adding a port adds no matcher here; registry names are the fallback. A real Linux port
with no `ArchDefinition` is named in the refusal; only a token that is not an architecture
at all is unknown.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.detection import configured_arch_for
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.registry import get_arch, registered_archs

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition, Endianness

#: Real Linux ports this build has no `ArchDefinition` for, so a refusal can name them.
#: Spellings are the ``uname -m`` ones, not the Debian port names.
KNOWN_UNMODELLED_MACHINES: frozenset[str] = frozenset(
    {
        #: Big-endian AArch64; `AArch64Arch` is little-endian only. (32-bit ``armv7b``
        #: resolves, via the ARM suffix rule.)
        "aarch64_be",
        "riscv64",
        "riscv32",
        "riscv",
        "s390x",
        "s390",
        "ppc64le",
        "ppc64",
        "ppc",
        "powerpc",
        "powerpc64",
        "powerpc64le",
        "sparc64",
        "sparc",
        "loongarch64",
        "ia64",
        "alpha",
        "m68k",
        "parisc",
        "parisc64",
        "hppa",
        "sh",
        "sh4",
        "sh4a",
        "arc",
        "microblaze",
        "nios2",
        "openrisc",
        "xtensa",
    }
)


@dataclass(frozen=True)
class MachineReading:
    """What a ``uname -m`` token establishes, and what it leaves open.

    `endianness` is None when the token does not state it (MIPS), never as a stand-in for
    LITTLE.
    """

    machine: str
    arch: ArchDefinition | None
    support: ArchSupport
    endianness: Endianness | None = None
    pointer_size: int | None = None
    #: Why something is unstated, for the operator. None when nothing is.
    note: str | None = None
    #: Whether this build sets ``CONFIG_X86_PAE``, or None where nothing said. No token can
    #: state it, so it is only what a caller passed to `read_machine`; carried because this
    #: DECISIVE rung's reading is what binds. Otherwise `evidence.ArchVerdict.pae` supplies
    #: a weaker rung's reading.
    pae: bool | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None

    @property
    def configured_arch(self) -> ArchDefinition | None:
        """`arch`, carrying the config facts this reading was given.

        Use this to bind an architecture; `arch` stays the registry singleton for identity
        comparisons. The same object as `arch` unless PAE was supplied for IA-32. See
        `detection.configured_arch_for`.
        """
        return configured_arch_for(self.arch, pae=self.pae)


def _reading(machine: str, arch: ArchDefinition, *, pae: bool | None = None) -> MachineReading:
    """A resolved reading, taking order and width from the architecture; *pae* is carried."""
    return MachineReading(
        machine=machine,
        arch=arch,
        support=ArchSupport.for_arch(arch),
        endianness=arch.endianness,
        pointer_size=arch.pointer_size,
        pae=pae,
    )


def _read_byte_order_silent(machine: str, archs: Sequence[ArchDefinition]) -> MachineReading:
    """A token several ports declare, which names family and width but not byte order.

    Unresolved: a little-endian default would byte-swap every read on a big-endian image,
    so the endianness rungs decide. The ports declaring one token share a width (see
    `ArchDefinition.uname_machines`).
    """
    widths = {arch.pointer_size for arch in archs}
    return MachineReading(
        machine=machine,
        arch=None,
        support=ArchSupport.UNKNOWN,
        endianness=None,
        pointer_size=widths.pop() if len(widths) == 1 else None,
        note=(
            f"{machine!r} names the {archs[0].uname_family} family and pointer width but "
            "not the byte order, which UTS_MACHINE never carries; endianness must come "
            "from another rung"
        ),
    )


def read_machine(machine: str, *, pae: bool | None = None) -> MachineReading:
    """Interpret one ``uname -m`` token.

    Never raises and never guesses: an unrecognised token yields an UNKNOWN reading.
    *pae* is what a caller learned elsewhere (see `MachineReading.pae`); it is carried on
    every resolved token except one matched by an `ArchDefinition.uname_machine_pattern`
    (ARM's), and applied only by `detection.configured_arch_for`.

    Ports' declared tokens are consulted before the registry, which is a name table and
    cannot express an unstated byte order or a byte-order suffix.
    """
    token = _normalised_token(machine)
    if not token:
        return MachineReading(token, None, ArchSupport.UNKNOWN, note="empty machine field")

    declaring = [arch for arch in registered_archs() if token in arch.uname_machines]
    if len(declaring) > 1:
        return _read_byte_order_silent(token, declaring)
    if declaring:
        return _reading(token, declaring[0], pae=pae)
    if (arch := _arch_by_pattern(token)) is not None:
        return _reading(token, arch)
    if (arch := get_arch(token)) is not None:
        return _reading(token, arch, pae=pae)
    return _unresolved(token)


def _arch_by_pattern(token: str) -> ArchDefinition | None:
    """The port whose `ArchDefinition.uname_machine_pattern` matches all of *token*."""
    for arch in registered_archs():
        pattern = arch.uname_machine_pattern
        if pattern is not None and pattern.fullmatch(token):
            return arch
    return None


def _normalised_token(machine: str) -> str:
    """*machine* with NULs and surrounding whitespace removed, lower-cased.

    The field is a 65-byte NUL-padded ``char[]`` in ``struct new_utsname``, and
    `str.strip` alone would leave a trailing NUL.
    """
    return machine.replace("\x00", "").strip().lower()


def _unresolved(token: str) -> MachineReading:
    """A token naming no modelled architecture: unmodelled by name, or unknown."""
    if token in KNOWN_UNMODELLED_MACHINES:
        return MachineReading(
            machine=token,
            arch=None,
            support=ArchSupport.UNIMPLEMENTED,
            note=f"{token!r} is a Linux architecture this build does not model",
        )
    return MachineReading(
        machine=token,
        arch=None,
        support=ArchSupport.UNKNOWN,
        note=f"{token!r} does not name a known architecture",
    )
