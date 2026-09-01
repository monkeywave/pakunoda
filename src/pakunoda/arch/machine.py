"""Interpret a ``uname -m`` token as an architecture claim.

``new_utsname.machine`` is the strongest architecture evidence a Linux image
carries: the kernel's own word for what it is, in a fixed-width ASCII field
that has the same layout on every port. `recovery.utsname` carves it without
an `ArchDefinition`, without a pointer width and without an endianness, which
makes it the one rung that can run before anything about the ABI is known.

Reading it is not a dictionary lookup, because the ports do not agree on how
much the token says. Three behaviours, each read out of kernel source rather
than assumed:

* **ARM states endianness.** ``arch/arm/kernel/setup.c`` writes
  ``init_utsname()->machine`` as ``arch_name`` followed by ``ENDIANNESS``, a
  character selected at runtime from ``{'l','?','?','b'}`` by a union test. So
  ``armv7l`` and ``armv7b`` are the same CPU in opposite byte orders, and the
  suffix is authoritative.
* **MIPS does not.** ``arch/mips/Makefile`` sets ``UTS_MACHINE := mips`` under
  ``CONFIG_32BIT`` and ``mips64`` under ``CONFIG_64BIT``, with no endianness
  component at all -- ``mipsel``/``mips64el`` are *cross-compiler tool
  prefixes* (``32bit-tool-archpref``), never the machine name. A MIPS token
  therefore fixes the family and the pointer width and **abstains on byte
  order**, which is what forces the cascade on to an endianness rung.
* **Everything else is unambiguous**, because the port has only ever had one
  byte order in mainline.

A token this module does not resolve is not automatically an error. A real
Linux port with no `ArchDefinition` is *named* in the refusal, which is an
answer an operator can act on; only a token that is not an architecture at all
is unknown.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.detection import X86_32_ARCH_TOKENS
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.registry import ARM32, ARM32BE, X86_32, get_arch

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition, Endianness

#: Real Linux ports this build has no `ArchDefinition` for. Being on this list
#: is what turns "could not determine the architecture" into "this is an s390x
#: kernel and pakunoda does not model it" -- the same refusal, made actionable.
#: Spellings are the `uname -m` ones, not the Debian port names.
KNOWN_UNMODELLED_MACHINES: frozenset[str] = frozenset({
    #: Big-endian AArch64 (`CONFIG_CPU_BIG_ENDIAN` on arm64). A real port with
    #: no definition here -- `AArch64Arch` is little-endian only -- and it must
    #: be *named* rather than fall through as an unrecognised token. Note the
    #: 32-bit big-endian spelling `armv7b` is different and does resolve, via
    #: the ARM suffix rule above.
    "aarch64_be",
    "riscv64", "riscv32", "riscv",
    "s390x", "s390",
    "ppc64le", "ppc64", "ppc", "powerpc", "powerpc64", "powerpc64le",
    "sparc64", "sparc",
    "loongarch64",
    "ia64", "alpha", "m68k", "parisc", "parisc64", "hppa",
    "sh", "sh4", "sh4a", "arc", "microblaze", "nios2", "openrisc", "xtensa",
})

#: ARM's machine token: an architecture name plus the endianness character the
#: kernel appends at runtime. Generative rather than enumerated, because the
#: family is open -- ``armv5tejl``, ``armv6l``, ``armv7b``, ``armv8l``.
_ARM_MACHINE_RE = re.compile(r"^(arm(?:v\d\w*)?)([lb])$")

#: The two MIPS machine tokens, which state width but never byte order (see
#: the module docstring). A literal pair, not a pattern: the kernel emits
#: exactly these two and nothing else.
_MIPS_MACHINES: Mapping[str, int] = MappingProxyType({"mips": 4, "mips64": 8})


@dataclass(frozen=True)
class MachineReading:
    """What a ``uname -m`` token establishes, and what it leaves open.

    `endianness` is None when the token genuinely does not state it, never as
    a stand-in for "little" -- that distinction is the whole reason a MIPS
    image must reach an endianness rung instead of being assumed.
    """

    machine: str
    arch: ArchDefinition | None
    support: ArchSupport
    endianness: Endianness | None = None
    pointer_size: int | None = None
    #: Why something is unstated, for the operator. None when nothing is.
    note: str | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None


def _reading(machine: str, arch: ArchDefinition) -> MachineReading:
    """A resolved reading, taking order and width from the architecture."""
    return MachineReading(
        machine=machine,
        arch=arch,
        support=ArchSupport.for_arch(arch),
        endianness=arch.endianness,
        pointer_size=arch.pointer_size,
    )


def _read_mips(machine: str, pointer_size: int) -> MachineReading:
    """MIPS, which names the family and width but never the byte order.

    Answering with the little-endian definition here would be a guess wearing
    a measurement's clothes, and on a big-endian image every subsequent read
    would be byte-swapped while reporting "no BTF found". So the byte order is
    left open and the endianness rungs decide it.
    """
    return MachineReading(
        machine=machine,
        arch=None,
        support=ArchSupport.UNKNOWN,
        endianness=None,
        pointer_size=pointer_size,
        note=(
            f"{machine!r} names the MIPS family and pointer width but not the "
            "byte order, which UTS_MACHINE never carries; endianness must come "
            "from another rung"
        ),
    )


def read_machine(machine: str) -> MachineReading:
    """Interpret one ``uname -m`` token.

    Never raises and never guesses: an unrecognised token yields an UNKNOWN
    reading rather than a default architecture.

    MIPS and ARM are matched before the registry deliberately. The registry is
    a name table and cannot express either "this token names two architectures"
    or "the last character selects the byte order", so consulting it first
    would hand back a little-endian guess for both.
    """
    # NULs are stripped before whitespace because the field this reads is a
    # 65-byte NUL-padded `char[]` in `struct new_utsname`, not a Python string:
    # `carve_utsname` hands over whatever it decoded, and `str.strip()` alone
    # leaves a trailing NUL that turns `armv7l` into an unrecognised token.
    # `profile_selector.normalise_banner` strips NULs for the same reason.
    token = machine.replace("\x00", "").strip().lower()
    if not token:
        return MachineReading(token, None, ArchSupport.UNKNOWN,
                              note="empty machine field")

    if (width := _MIPS_MACHINES.get(token)) is not None:
        return _read_mips(token, width)
    if (arm := _ARM_MACHINE_RE.match(token)) is not None:
        return _reading(token, ARM32BE if arm.group(2) == "b" else ARM32)
    if token in X86_32_ARCH_TOKENS:
        return _reading(token, X86_32)
    if (arch := get_arch(token)) is not None:
        return _reading(token, arch)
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
