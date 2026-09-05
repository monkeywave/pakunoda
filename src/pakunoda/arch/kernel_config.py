"""Interpret a kernel's own ``.config`` as an architecture claim.

A kernel built with ``CONFIG_IKCONFIG`` carries its whole configuration,
gzipped, in its own image between the literals ``IKCFG_ST`` and ``IKCFG_ED``
(``kernel/configs.c``). That blob is the build's own account of what it is, and
it answers a question no other rung in this cascade can: **byte order on a dump
with no BTF**.

That gap is not hypothetical, it is one this package already documents. The
``uname -m`` reader in `machine` establishes from kernel source that MIPS never
puts endianness in ``UTS_MACHINE`` -- ``arch/mips/Makefile`` sets it to ``mips``
or ``mips64`` and nothing else -- so `read_machine` fixes the family and the
pointer width and deliberately abstains on the byte order. The BTF orientation
probe answers it decisively where BTF exists and abstains 0/0 where it does
not. The ELF rung answers it from ``ei_data``, on the one capture format that
carries an ELF header. A big-endian MIPS image with no BTF and no ELF container
therefore reaches every rung and leaves them all silent. ``CONFIG_CPU_BIG_ENDIAN``
is what closes it.

Reading the config is a lookup, but not a naive one, and the trap is in what
*absence* means. A Kconfig boolean has **three** states in a written config, not
two: ``CONFIG_FOO=y``, the comment ``# CONFIG_FOO is not set``, and *no line at
all*. The third is what a symbol gets when it is **invisible** -- unselectable
on this configuration -- and it is indistinguishable from a symbol the
architecture never defined. A parser that keeps only lines containing ``=``,
which is what this package's scanner did before this module existed, collapses
the first two states against the third and loses the distinction entirely.
`parse_config_options` therefore records an unset option as the string ``"n"``,
Kconfig's own spelling for it, and reserves genuine absence for the third state.

Which of those three a given symbol lands in is version- and platform-dependent,
so ``CONFIG_CPU_BIG_ENDIAN`` cannot be read as a two-state flag. Verified
against kernel source and against real distribution configs:

* **x86 never defines it**, at any version, so its absence there says nothing.
* **arm64 has had four regimes**: absent before 3.13, a plain bool through 5.4,
  a choice arm through 6.17, and from **6.18** invisible again -- commit
  ``1cf89b6bf660`` added ``depends on BROKEN`` -- so a current arm64 config
  carries **only** ``CONFIG_CPU_LITTLE_ENDIAN=y`` and no ``CPU_BIG_ENDIAN`` line
  of either kind. Measured: Debian arm64 6.17.13 has both forms, 6.18.5 and
  7.2.2 have only the positive one.
* **32-bit arm before 5.19** gated it on ``ARCH_SUPPORTS_BIG_ENDIAN``, so on any
  platform not selecting that the symbol is invisible and omitted. Measured on
  one Debian 3.16 armel build: the ``ixp4xx`` flavour carries the line and the
  ``kirkwood`` flavour has zero occurrences. Such a config **abstains on byte
  order**, and that is a real capability limit rather than an oversight:
  ``armv7b`` is a genuine port, so "absent means little-endian" would be a guess
  on the one family where guessing is unsafe.
* **RISC-V defines neither symbol at any version**, so like x86 it takes its
  byte order from the family.

What each family fixes, and why, read out of the kernel's own Kconfig rather
than assumed:

* **Width comes from the family where the family settles it.** ``CONFIG_ARM64``
  is 64-bit and ``CONFIG_ARM`` is 32-bit by construction -- they are different
  architecture directories, never both set. x86, MIPS and RISC-V share a
  directory across both widths and take it from ``CONFIG_64BIT``.
* **Byte order comes from the family where the family settles it.** Neither x86
  nor RISC-V has ever had a big-endian mainline port, so naming either *is*
  naming little-endian. arm, arm64 and MIPS are configurable and consult the
  endianness symbols, in whichever of the three states this build put them.
* **A family with an unsettled width or order abstains** rather than defaulting.
  A reading that names the family and the half it established is worth more than
  a guess at the other half, and it is what lets the cascade go on looking.

Two configurations are refused outright rather than answered, because both would
otherwise produce a confident wrong architecture. A config naming **more than
one** family cannot come from a real build -- ``arch/Kconfig`` sources exactly
one architecture subtree -- so it is corruption, and corruption is still
reachable here, though by a narrower route than it once was. Not a spliced
read: the scanner's window is clamped to the physical range it starts in, and a
blob served short loses options rather than inventing a second family. What
remains is a false-positive ``IKCFG`` or gzip magic in unrelated memory that
decompresses to something which was never a kernel config at all.
And a **User-Mode Linux** kernel sets ``CONFIG_UML``, ``CONFIG_UML_X86``
and ``CONFIG_X86_64`` while *not* setting ``CONFIG_X86`` (``arch/x86/um/Kconfig``
sources only ``Kconfig.cpu``), so the direct-key shortcut below would call it
bare-metal x86_64 -- an address layout it does not have.

Nothing here opens a dump or decompresses anything. This module takes an
already-parsed mapping so it stays testable without a fixture: the scanner
locates and decompresses, this interprets the architecture-relevant part.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import Endianness
from pakunoda.arch.evidence import ArchSupport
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

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition

__all__ = [
    "ARCH_CONFIG_KEYS",
    "KernelConfigReading",
    "parse_config_options",
    "read_kernel_config",
]

#: Kconfig's spelling for an option that exists and is off. `parse_config_options`
#: normalises ``# CONFIG_FOO is not set`` to this, so a caller can tell it apart
#: from a key the build never defined -- see the module docstring.
NOT_SET = "n"

#: The width-selecting option on every architecture that has both widths.
_64BIT = "CONFIG_64BIT"

#: The byte-order-selecting option, where the architecture defines it at all.
#: Never defined on x86 or RISC-V, and invisible on arm64 from 6.18 and on most
#: pre-5.19 32-bit arm platforms, which is why its absence cannot be read as
#: LITTLE -- see the module docstring's three-state note.
_BIG_ENDIAN = "CONFIG_CPU_BIG_ENDIAN"

#: The positive arm of the byte-order choice. Load-bearing for **arm64 from
#: 6.18 onward**, where ``CPU_BIG_ENDIAN`` gained ``depends on BROKEN`` and
#: stopped being emitted in either form, leaving this as the only line a current
#: arm64 config carries. MIPS and PowerPC also spell the choice both ways. Do
#: not "simplify" this away as MIPS-specific: that would silently break aarch64
#: on the newest kernels, which are the likeliest targets.
_LITTLE_ENDIAN = "CONFIG_CPU_LITTLE_ENDIAN"

#: User-Mode Linux, which sets ``CONFIG_X86_64`` without ``CONFIG_X86`` and so
#: slips past the direct-key shortcut as bare-metal x86_64. Verified by building
#: ``scripts/kconfig/conf`` at 6.19 and generating a UML config:
#: ``CONFIG_UML=y``, ``CONFIG_UML_X86=y``, ``CONFIG_64BIT=y``,
#: ``CONFIG_X86_64=y``, ``CONFIG_X86`` absent -- because ``arch/x86/um/Kconfig``
#: sources only ``Kconfig.cpu``, which defines no ``config X86``.
_UML = "CONFIG_UML"

#: The 32-bit arm of the width choice, spelled positively. MIPS emits it where
#: x86 emits only the negative form of ``CONFIG_64BIT``.
_32BIT = "CONFIG_32BIT"

#: Keys that settle the family *and* the width by themselves, tested before the
#: family keys below. x86 has both: ``CONFIG_X86`` is set on 32- and 64-bit
#: alike and needs ``CONFIG_64BIT`` to disambiguate, while ``CONFIG_X86_64`` and
#: ``CONFIG_X86_32`` each say everything on their own. Reading them saves the
#: rung from abstaining on a config that stated the answer in the more specific
#: of the two available ways.
_DIRECT_KEYS: Mapping[str, tuple[str, int]] = MappingProxyType({
    "CONFIG_X86_64": ("x86", 8),
    "CONFIG_X86_32": ("x86", 4),
})

@dataclass(frozen=True)
class _Family:
    """One architecture directory, and whatever naming it settles on its own.

    *pointer_size* and *endianness* are None where the family genuinely does not
    fix that half and a symbol must be consulted for it.
    """

    key: str
    name: str
    pointer_size: int | None
    endianness: Endianness | None


#: Every family this rung reads, in the order they are tested, with what each
#: one settles by itself. **One table rather than three keyed on the same
#: names**: the previous shape made adding a port three edits that nothing
#: checked, and a family added to the key list alone raised `KeyError` at
#: runtime rather than failing a type check. Here adding a port really is adding
#: a row, which is what the comment used to claim.
#:
#: Widths: arm64 and arm are separate directories, one 64-bit and one 32-bit;
#: x86, MIPS and RISC-V each span both and take it from `_64BIT`.
#: Orders: x86 and RISC-V have never had a big-endian mainline port, so naming
#: either *is* naming little-endian; the other three consult the symbols.
#:
#: ``CONFIG_ARM64`` precedes ``CONFIG_ARM`` defensively. The two are separate
#: directories and no real build sets both -- ``arch/Kconfig`` sources exactly
#: one subtree -- so the order matters only for a corrupt config, which
#: `_family_and_size` refuses outright anyway.
_FAMILIES: tuple[_Family, ...] = (
    _Family("CONFIG_ARM64", "arm64", 8, None),
    _Family("CONFIG_ARM", "arm", 4, None),
    _Family("CONFIG_X86", "x86", None, Endianness.LITTLE),
    _Family("CONFIG_MIPS", "mips", None, None),
    _Family("CONFIG_RISCV", "riscv", None, Endianness.LITTLE),
)

#: ``(family, pointer_size, endianness)`` to the definition that serves it. A
#: table rather than a chain of conditionals, so adding a port is adding a row.
_FAMILY_ARCHS: Mapping[tuple[str, int, Endianness], ArchDefinition] = MappingProxyType({
    ("x86", 8, Endianness.LITTLE): X86_64,
    ("x86", 4, Endianness.LITTLE): X86_32,
    ("arm64", 8, Endianness.LITTLE): AARCH64,
    ("arm", 4, Endianness.LITTLE): ARM32,
    ("arm", 4, Endianness.BIG): ARM32BE,
    ("mips", 4, Endianness.LITTLE): MIPS32,
    ("mips", 4, Endianness.BIG): MIPS32BE,
    ("mips", 8, Endianness.LITTLE): MIPS64,
    ("mips", 8, Endianness.BIG): MIPS64BE,
})

#: Combinations that name a real Linux port this build has no definition for.
#: Named rather than left unknown, because "this is a big-endian arm64 kernel"
#: is a refusal an operator can act on -- the same contract
#: `machine.KNOWN_UNMODELLED_MACHINES` keeps, and every spelling here is drawn
#: from that set (a test pins the containment, because prose cannot).
#:
#: RISC-V appears only little-endian: it defines neither endianness symbol at
#: any version, so `_FAMILIES` fixes its order and a big-endian riscv row would
#: be unconstructible. This table covers **only the families `_FAMILIES` names**
#: -- a config stating `CONFIG_S390=y` or `CONFIG_PPC=y` still yields a plain
#: UNKNOWN, which is a narrower refusal than the uname rung gives for the same
#: kernel.
_UNMODELLED: Mapping[tuple[str, int, Endianness], str] = MappingProxyType({
    ("arm64", 8, Endianness.BIG): "aarch64_be",
    ("riscv", 8, Endianness.LITTLE): "riscv64",
    ("riscv", 4, Endianness.LITTLE): "riscv32",
})

#: Every key `read_kernel_config` consults. Exported so the scanner can keep
#: this subset out of a config holding several thousand options, without the
#: key list drifting between the two modules.
ARCH_CONFIG_KEYS: frozenset[str] = frozenset(
    {_64BIT, _32BIT, _BIG_ENDIAN, _LITTLE_ENDIAN, _UML}
    | {family.key for family in _FAMILIES}
    | set(_DIRECT_KEYS)
)


@dataclass(frozen=True)
class KernelConfigReading:
    """What a ``.config`` establishes, and what it leaves open.

    Shaped like `machine.MachineReading` on purpose: both are pure readings of
    one piece of kernel self-description, and a caller that has learned one
    should not have to learn the other. As there, `endianness` is None only when
    the config genuinely does not state it, never as a stand-in for LITTLE.
    """

    arch: ArchDefinition | None
    support: ArchSupport
    endianness: Endianness | None = None
    pointer_size: int | None = None
    #: The family the config named, kept even when the reading resolves nothing:
    #: "a mips kernel, byte order unstated" is the whole content of a useful
    #: refusal.
    family: str | None = None
    #: The `uname -m` spelling of a named-but-unmodelled port, or None.
    machine: str | None = None
    #: Auditable fragments naming the options this reading rests on.
    evidence: tuple[str, ...] = ()
    #: Why something is unstated, for the operator. None when nothing is.
    note: str | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None


def parse_config_options(text: str) -> dict[str, str]:
    """Every ``CONFIG_*`` option in a kernel ``.config``, unset ones included.

    ``# CONFIG_FOO is not set`` becomes ``{"CONFIG_FOO": "n"}``. That line is
    the only reason this is a parser rather than a comprehension: Kconfig writes
    an unset boolean as a comment, so a reader that skips comments cannot tell
    an option that is off from one the architecture never had, and for
    ``CONFIG_CPU_BIG_ENDIAN`` those are opposite answers.

    Values are kept verbatim, quotes and all, because the string options worth
    reading later (``CONFIG_PAGE_OFFSET``, ``CONFIG_ARM64_VA_BITS``) are numbers
    a caller must parse in its own terms.
    """
    options: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("CONFIG_") and "=" in line:
            key, _, value = line.partition("=")
            options[key] = value
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            options[line[2:-11]] = NOT_SET
    return options


def _is_set(options: Mapping[str, str], key: str) -> bool:
    """Whether *key* is built in. ``m`` is a module and is not the same thing."""
    return options.get(key) == "y"


def _named_families(options: Mapping[str, str]) -> list[_Family]:
    """Every family this config claims to be, in table order.

    Returned as a list rather than the first match because more than one is a
    fact worth refusing on. No real build can produce it -- ``arch/Kconfig``
    does ``source "arch/$(SRCARCH)/Kconfig"``, so exactly one architecture
    subtree is ever parsed -- so a two-family mapping means the bytes are
    corrupt, not that the kernel was strange. The route to corrupt bytes is a
    false-positive ``IKCFG`` or gzip magic in unrelated memory, not a spliced
    read: the scanner's window is clamped to one physical range, and the short
    blob that clamping produces can only lose options, never add a family.
    """
    return [family for family in _FAMILIES if _is_set(options, family.key)]


def _family_and_size(
    options: Mapping[str, str],
) -> tuple[_Family | None, int | None]:
    """The architecture directory this config was built from, and its width.

    The two are answered together because some keys settle both at once. A
    config that says ``CONFIG_X86_64=y`` has stated the width, and asking
    ``CONFIG_64BIT`` afterwards would let a config that omitted it abstain on
    something it had already said.

    The direct keys are tested first, and are guarded against the one build that
    sets them while meaning something else: User-Mode Linux sets
    ``CONFIG_X86_64`` with no ``CONFIG_X86``. `read_kernel_config` refuses a UML
    config outright before either path runs, so by here the shortcut is safe.
    """
    for key, (direct_name, direct_size) in _DIRECT_KEYS.items():
        if _is_set(options, key):
            family = next(f for f in _FAMILIES if f.name == direct_name)
            return family, direct_size
    named = _named_families(options)
    if len(named) != 1:
        return None, None
    return named[0], _pointer_size(options, named[0])


def _pointer_size(options: Mapping[str, str], family: _Family) -> int | None:
    """Pointer width in bytes, from the family or from the width choice."""
    if family.pointer_size is not None:
        return family.pointer_size
    # Plain conditionals rather than `match`: `NOT_SET` is a module constant, and
    # a bare name in a `case` is a *capture* pattern that binds rather than
    # compares -- Python rejects the whole statement as unreachable-after.
    width = options.get(_64BIT)
    if width == "y":
        return 8
    if width == NOT_SET:
        return 4
    if _is_set(options, _32BIT):
        # MIPS spells the choice both ways round, so the positive 32-bit form
        # can be present where the negative 64-bit one is not.
        return 4
    return None


def _endianness(options: Mapping[str, str], family: _Family) -> Endianness | None:
    """Byte order, from the family or from the endianness symbols.

    Absence is never read as LITTLE. A Kconfig boolean has three written states
    and the third -- no line at all -- is what an *invisible* symbol gets, which
    is indistinguishable from one the architecture never defined. The families
    that fix their own order have already returned; for the rest, an absent key
    means this build could not select big-endian *or* that the config was parsed
    without its unset comments, and neither supports a conclusion.
    """
    if family.endianness is not None:
        return family.endianness
    stated = options.get(_BIG_ENDIAN)
    if stated == "y":
        return Endianness.BIG
    if stated == NOT_SET:
        return Endianness.LITTLE
    if _is_set(options, _LITTLE_ENDIAN):
        # Load-bearing for arm64 from 6.18, where `CPU_BIG_ENDIAN` gained
        # `depends on BROKEN` and is emitted in neither form -- this is then the
        # only endianness line a current arm64 config carries. MIPS and PowerPC
        # also spell the choice both ways. See `_LITTLE_ENDIAN`.
        return Endianness.LITTLE
    return None


def read_kernel_config(options: Mapping[str, str]) -> KernelConfigReading:
    """Interpret one parsed ``.config``.

    Never raises and never guesses: a config naming no family, or naming one
    whose width or byte order it does not settle, yields an unresolved reading
    that says which half it established rather than defaulting the other. Two
    configurations are refused before any of that -- see the module docstring --
    because for them an answer would be worse than a refusal.
    """
    evidence = tuple(
        f"{key}={options[key]}" for key in sorted(ARCH_CONFIG_KEYS) if key in options
    )
    if _is_set(options, _UML):
        return KernelConfigReading(
            arch=None,
            support=ArchSupport.UNKNOWN,
            evidence=evidence,
            note=(
                "this is a User-Mode Linux kernel, which runs as a process and "
                "does not have the address layout of the architecture it was "
                "built for; pakunoda does not model it"
            ),
        )

    named = _named_families(options)
    if len(named) > 1:
        return KernelConfigReading(
            arch=None,
            support=ArchSupport.UNKNOWN,
            evidence=evidence,
            note=(
                "the configuration claims "
                f"{' and '.join(f.name for f in named)} at once, which no real "
                "build produces, so these bytes are not one kernel's .config"
            ),
        )

    family, size = _family_and_size(options)
    if family is None:
        return KernelConfigReading(
            arch=None,
            support=ArchSupport.UNKNOWN,
            evidence=evidence,
            note=(
                "the configuration sets none of "
                f"{', '.join(f.key for f in _FAMILIES)}, so it names no "
                "architecture this build recognises"
            ),
        )

    order = _endianness(options, family)
    if size is None or order is None:
        return _incomplete(family.name, size, order, evidence)

    if (machine := _UNMODELLED.get((family.name, size, order))) is not None:
        return KernelConfigReading(
            arch=None,
            support=ArchSupport.UNIMPLEMENTED,
            endianness=order,
            pointer_size=size,
            family=family.name,
            machine=machine,
            evidence=evidence,
            note=f"{machine!r} is a Linux architecture this build does not model",
        )

    # No `is None` fallback, because there is nothing left for it to catch.
    # `_FAMILIES` pins x86 and RISC-V to LITTLE and arm64/arm to 8 and 4, so the
    # reachable triples are exactly 2 (arm64) + 2 (arm) + 2 (x86) + 4 (mips) +
    # 2 (riscv) = 12, and `_FAMILY_ARCHS`'s 9 rows plus `_UNMODELLED`'s 3 cover
    # all twelve. A family added to `_FAMILIES` without its rows here raises
    # `KeyError` rather than returning a plausible wrong architecture, which is
    # the direction this module wants to fail in.
    arch = _FAMILY_ARCHS[(family.name, size, order)]
    return KernelConfigReading(
        arch=arch,
        support=ArchSupport.for_arch(arch),
        endianness=order,
        pointer_size=size,
        family=family.name,
        evidence=evidence,
    )


def _incomplete(
    family: str,
    size: int | None,
    order: Endianness | None,
    evidence: tuple[str, ...],
) -> KernelConfigReading:
    """A family named, with one or both halves of its ABI left open.

    Returned rather than defaulted, and it still carries whichever half was
    established: a claim that pins byte order without naming an architecture
    filters the cascade's winner instead of competing with it.
    """
    missing = [
        name
        for name, value in (("pointer width", size), ("byte order", order))
        if value is None
    ]
    return KernelConfigReading(
        arch=None,
        support=ArchSupport.UNKNOWN,
        endianness=order,
        pointer_size=size,
        family=family,
        evidence=evidence,
        note=(
            f"the configuration names the {family} family but does not state "
            f"{' or '.join(missing)}"
        ),
    )
