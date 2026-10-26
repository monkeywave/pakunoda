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

from pakunoda.arch.detection import X86_32_ARCH_TOKENS, configured_arch_for
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.registry import ARM32, ARM32BE, X86_32, get_arch

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition, Endianness

#: Real Linux ports this build has no `ArchDefinition` for. Being on this list
#: is what turns "could not determine the architecture" into "this is an s390x
#: kernel and pakunoda does not model it" -- the same refusal, made actionable.
#: Spellings are the `uname -m` ones, not the Debian port names.
KNOWN_UNMODELLED_MACHINES: frozenset[str] = frozenset(
    {
        #: Big-endian AArch64 (`CONFIG_CPU_BIG_ENDIAN` on arm64). A real port with
        #: no definition here -- `AArch64Arch` is little-endian only -- and it must
        #: be *named* rather than fall through as an unrecognised token. Note the
        #: 32-bit big-endian spelling `armv7b` is different and does resolve, via
        #: the ARM suffix rule above.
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
    #: Whether this build sets ``CONFIG_X86_PAE``, or None where nothing said.
    #:
    #: **No ``uname -m`` token can state it**, which is why this is the one
    #: field here that is never read out of *machine*: ``i686`` is the CPU
    #: family, and Debian's ``-pae`` suffix lives in the release rather than in
    #: ``UTS_MACHINE``. So this rung holds the fact only when a caller that
    #: learned it elsewhere passes it to `read_machine` -- the banner flavour or,
    #: better, ``CONFIG_X86_PAE`` itself.
    #:
    #: Carried anyway rather than left unrepresentable, because this rung is
    #: DECISIVE and therefore *wins*: on a PAE i386 image whose banner is
    #: unreadable, whatever this reading binds is what translates addresses, and
    #: a reading with nowhere to put the fact could only bind the non-PAE
    #: instance and publish no caveat. Where no caller supplies it,
    #: `evidence.ArchVerdict.pae` still carries a weaker rung's reading across
    #: to the bound instance, so silence here is not the end of the chain.
    pae: bool | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None

    @property
    def configured_arch(self) -> ArchDefinition | None:
        """`arch`, carrying the config facts this reading was given.

        `arch` stays whatever the token named, so the identity comparisons
        against `arch.registry`'s singletons that this module's callers make
        keep working; this is where a caller that is about to *bind* an
        architecture and translate with it looks. Identical to `arch` -- the
        same object -- wherever no PAE reading was supplied and on every
        architecture but IA-32. See `detection.configured_arch_for`.
        """
        return configured_arch_for(self.arch, pae=self.pae)


def _reading(machine: str, arch: ArchDefinition, *, pae: bool | None = None) -> MachineReading:
    """A resolved reading, taking order and width from the architecture.

    *pae* is passed straight through: it is the one fact here the token cannot
    supply, so it is the caller's to state and this function's only to carry.
    """
    return MachineReading(
        machine=machine,
        arch=arch,
        support=ArchSupport.for_arch(arch),
        endianness=arch.endianness,
        pointer_size=arch.pointer_size,
        pae=pae,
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


def read_machine(machine: str, *, pae: bool | None = None) -> MachineReading:
    """Interpret one ``uname -m`` token.

    Never raises and never guesses: an unrecognised token yields an UNKNOWN
    reading rather than a default architecture.

    *pae* is the one thing this function is *told* rather than reads, and
    `MachineReading.pae` says why: ``UTS_MACHINE`` carries the CPU family and
    never ``CONFIG_X86_PAE``, so an IA-32 token alone cannot decide between the
    two `arch.x86_32.X86_32Arch` configurations. A caller that has read the
    option -- `kernel_config.read_kernel_config` sees it directly -- or the
    Debian flavour states it here; every other caller leaves it None and gets
    exactly the reading this rung gave before. It is accepted on every token
    rather than only IA-32 ones because the gate belongs where the mapping is,
    in `detection.configured_arch_for`, and not in a second architecture test
    here.

    MIPS and ARM are matched before the registry deliberately. The registry is
    a name table and cannot express either "this token names two architectures"
    or "the last character selects the byte order", so consulting it first
    would hand back a little-endian guess for both.
    """
    token = _normalised_token(machine)
    if not token:
        return MachineReading(token, None, ArchSupport.UNKNOWN, note="empty machine field")

    if (width := _MIPS_MACHINES.get(token)) is not None:
        return _read_mips(token, width)
    if (arm := _ARM_MACHINE_RE.match(token)) is not None:
        return _reading(token, ARM32BE if arm.group(2) == "b" else ARM32)
    if token in X86_32_ARCH_TOKENS:
        return _reading(token, X86_32, pae=pae)
    if (arch := get_arch(token)) is not None:
        return _reading(token, arch, pae=pae)
    return _unresolved(token)


def _normalised_token(machine: str) -> str:
    """*machine* with NULs and surrounding whitespace removed, lower-cased.

    NULs are stripped before whitespace because the field this reads is a
    65-byte NUL-padded `char[]` in `struct new_utsname`, not a Python string:
    `carve_utsname` hands over whatever it decoded, and `str.strip()` alone
    leaves a trailing NUL that turns `armv7l` into an unrecognised token.
    `profile_selector.normalise_banner` strips NULs for the same reason.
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
