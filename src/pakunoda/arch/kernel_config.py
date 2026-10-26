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

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import Endianness
from pakunoda.arch.detection import configured_arch_for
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
    "read_config_header_version",
    "read_kernel_config",
]

#: Kconfig's spelling for an option that exists and is off. `parse_config_options`
#: normalises ``# CONFIG_FOO is not set`` to this, so a caller can tell it apart
#: from a key the build never defined -- see the module docstring.
NOT_SET = "n"

#: How far into a config `read_config_header_version` looks for the preamble.
#: The preamble is the first four lines of a file written by ``v3.1``'s
#: `conf_write_heading` and the first five of anything older -- a ``ctime``
#: stamp sat between the version line and the closing ``#`` until then -- so a
#: handful of lines is generous for either; the bound is what keeps a comment
#: ten thousand lines down from ever being read as a version.
_HEADER_LINES = 16

#: The modern ``.config`` preamble line, e.g.
#: ``# Linux/x86_64 7.3.0-rc1 Kernel Configuration``. It is the top-level `Kconfig`'s
#: ``mainmenu`` prompt after Make expansion, so the sole captured group is
#: ``$(KERNELVERSION)``. ``$(ARCH)`` is matched by a *non-capturing* group and
#: deliberately never returned; `read_config_header_version` says why.
_MODERN_HEADER_RE = re.compile(r"#\s*Linux/(?:\S+)\s+(\S+)\s+Kernel Configuration\b")

#: The 2.6-era preamble line, e.g. ``# Linux kernel version: 2.6.26``. Written
#: by `scripts/kconfig/confdata.c` itself rather than taken from a prompt,
#: which is why that vintage names no architecture here at all.
_LEGACY_HEADER_RE = re.compile(r"#\s*Linux kernel version:\s*(\S+)")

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

#: ``CONFIG_X86_PAE``, and this rung is the **strongest witness to it there is**.
#:
#: Every other route to the fact is an inference from a name: the Debian
#: flavour token ``-686-pae`` in a banner release, which only Debian and its
#: derivatives spell and which `detection._release_flavour_pae` reads at
#: MODERATE at best, or ``uname -m``, which cannot carry it at all. This module
#: reads the option the kernel was *built* with. That is why the fact is read
#: here rather than worked around: PAE is the one configuration on x86-32 that
#: changes the shape of the answer instead of a constant inside it --
#: `arch.x86_32.X86_32Arch.paging_format` declines outright, because PAE needs
#: 2/9/9 index bits and ``12 + 3n = 32`` has no integer solution -- so a build
#: that sets it must bind the instance that says so.
#:
#: Three-state like `_BIG_ENDIAN`, and for once the third state is unambiguous:
#: ``arch/x86/Kconfig`` guards it with ``depends on X86_32``, so on x86_64 and
#: on every non-x86 family the symbol is *invisible* and omitted, never written
#: as the ``# ... is not set`` comment. Absence therefore means "this build
#: could not select PAE" wherever the family is not IA-32, and "the blob was
#: parsed without its unset comments" where it is; neither supports a positive
#: reading, and both are answered as non-PAE by `configured_arch_for`, whose
#: assumption is gated by `core.pagetable.PageTableWalker.self_test`.
_PAE = "CONFIG_X86_PAE"

#: Keys that settle the family *and* the width by themselves, tested before the
#: family keys below. x86 has both: ``CONFIG_X86`` is set on 32- and 64-bit
#: alike and needs ``CONFIG_64BIT`` to disambiguate, while ``CONFIG_X86_64`` and
#: ``CONFIG_X86_32`` each say everything on their own. Reading them saves the
#: rung from abstaining on a config that stated the answer in the more specific
#: of the two available ways.
_DIRECT_KEYS: Mapping[str, tuple[str, int]] = MappingProxyType(
    {
        "CONFIG_X86_64": ("x86", 8),
        "CONFIG_X86_32": ("x86", 4),
    }
)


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
_FAMILY_ARCHS: Mapping[tuple[str, int, Endianness], ArchDefinition] = MappingProxyType(
    {
        ("x86", 8, Endianness.LITTLE): X86_64,
        ("x86", 4, Endianness.LITTLE): X86_32,
        ("arm64", 8, Endianness.LITTLE): AARCH64,
        ("arm", 4, Endianness.LITTLE): ARM32,
        ("arm", 4, Endianness.BIG): ARM32BE,
        ("mips", 4, Endianness.LITTLE): MIPS32,
        ("mips", 4, Endianness.BIG): MIPS32BE,
        ("mips", 8, Endianness.LITTLE): MIPS64,
        ("mips", 8, Endianness.BIG): MIPS64BE,
    }
)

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
#:
#: **A row here is deleted when its triple gains a definition.** `_FAMILY_ARCHS`
#: is consulted first, so the leftover would answer nothing and merely sit here
#: claiming a finished port is unmodelled. Landing a port is therefore two
#: edits, not one -- add the row above, remove the row here -- and
#: `TestTheTwoTablesPartitionTheReachableTriples` fails if only the first is
#: made.
_UNMODELLED: Mapping[tuple[str, int, Endianness], str] = MappingProxyType(
    {
        ("arm64", 8, Endianness.BIG): "aarch64_be",
        ("riscv", 8, Endianness.LITTLE): "riscv64",
        ("riscv", 4, Endianness.LITTLE): "riscv32",
    }
)

#: Every key `read_kernel_config` consults. Exported so the scanner can keep
#: this subset out of a config holding several thousand options, without the
#: key list drifting between the two modules.
ARCH_CONFIG_KEYS: frozenset[str] = frozenset(
    {_64BIT, _32BIT, _BIG_ENDIAN, _LITTLE_ENDIAN, _PAE, _UML}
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
    #: What this build said about ``CONFIG_X86_PAE`` -- see `_PAE` for why this
    #: rung is the strongest witness to it, and `_read_pae` for the three
    #: states. Set only on a resolved reading: a refusal binds no architecture,
    #: so there is nothing for the fact to configure.
    pae: bool | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None

    @property
    def configured_arch(self) -> ArchDefinition | None:
        """`arch`, carrying the config facts this ``.config`` stated.

        `arch` stays the `arch.registry` singleton the family tables named, so
        identity comparisons against them keep working; this is where a caller
        about to *bind* an architecture and translate with it looks. Identical
        to `arch` -- the same object -- on every architecture but IA-32 and on
        every IA-32 build that does not set PAE. See
        `detection.configured_arch_for`.
        """
        return configured_arch_for(self.arch, pae=self.pae)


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


def read_config_header_version(text: str) -> str | None:
    """The kernel version the config's own banner comment names, or None.

    ``scripts/kconfig/confdata.c`` writes a short comment preamble above every
    generated ``.config``, and its third line is the only thing in the file
    that says **which kernel this configuration belongs to**. The preamble is
    four lines from ``v3.1`` onward and five before it, where a ``ctime`` stamp
    sits between the version line and the closing ``#``; the version is line 3
    either way. Every ``CONFIG_`` line below it describes a build; none of them
    names a release. That single line is therefore the whole basis on which a
    blob carved out of a memory image can be attributed to the running kernel
    rather than to a ``/boot/config-*`` for some other one sitting in page
    cache.

    Two grammars, because the preamble changed shape and both are still met in
    the wild. The wording changed at **v2.6.37**, read out of the trees rather
    than inferred: ``v2.6.36``'s ``confdata.c`` writes
    ``"# Linux kernel version: %s"`` and that tree has no top-level
    ``mainmenu`` at all, while ``v2.6.37``'s writes ``"# %s"`` fed by
    ``rootmenu.prompt->text`` and its top-level ``Kconfig`` already carries
    ``mainmenu "Linux/$ARCH $KERNELVERSION Kernel Configuration"``. Only the
    version line moved then; the frame around it moved separately at ``v3.1``,
    where `conf_write_heading` replaced "Automatically generated make config:
    don't edit" plus the timestamp with a single "Automatically generated file;
    DO NOT EDIT." line. A ``v2.6.37``--``v3.0`` config therefore carries the
    modern version line inside the older five-line frame, which is why this
    function matches on the line and never on the preamble's shape.

    * ``# Linux/x86_64 7.3.0-rc1 Kernel Configuration`` -- the modern form. The
      line is the top-level ``Kconfig``'s ``mainmenu`` prompt with its two Make
      variables expanded, so the first token is ``$(ARCH)`` and the second is
      ``$(KERNELVERSION)``.
    * ``# Linux kernel version: 2.6.26`` -- the 2.6-era form, hardcoded in
      ``confdata.c`` rather than taken from a prompt. It is the form the oldest
      image in the validation set (Debian lenny 2.6.26-2-686) would carry, and
      the token it would carry is ``2.6.26``: see below for why that build
      cannot write its full release here.

    **The two forms do not agree on what the token is, but the window in which
    they disagree is narrow and old.** The modern one interpolates
    ``$(KERNELVERSION)``, which excludes ``LOCALVERSION``. The legacy one takes
    a kconfig symbol, and *which* symbol changed at ``v2.6.16``: ``v2.6.12``
    through ``v2.6.15`` look up ``KERNELRELEASE``, which ``symbol.c``'s
    ``sym_init`` seeds from the environment and whose ``v2.6.12`` ``Makefile``
    definition ends in ``$(LOCALVERSION)``, so a header of that vintage may
    carry a full release. From ``v2.6.16`` through ``v2.6.36`` it is
    ``KERNELVERSION``, defined as
    ``$(VERSION).$(PATCHLEVEL).$(SUBLEVEL)$(EXTRAVERSION)`` with no
    ``LOCALVERSION`` term. **A real Debian lenny 2.6.26 config therefore reads
    ``2.6.26`` and can never read ``2.6.26-2-686``**; only a 2005-vintage build
    could. The tolerance is still worth keeping, and a caller comparing this
    against a banner release must compare on the leading dotted-decimal run
    rather than on the whole string; `claims._config_names_another_kernel`
    does, and this ambiguity is one of the reasons it has to.

    **Only the version is returned, and the architecture token is deliberately
    not.** ``$(ARCH)`` is not a stable spelling of an architecture. The
    top-level ``Makefile`` normalises it to ``$(SRCARCH)`` for locating
    ``arch/x86/`` but leaves ``$(ARCH)`` itself alone, so the same x86-64
    kernel writes ``Linux/x86_64`` or ``Linux/x86`` according to what the build
    environment set, and on mips, powerpc and s390 the token never encodes
    bitness at all. Reading it as an architecture claim would manufacture
    disagreements that say nothing about the image.

    Only the first `_HEADER_LINES` lines are examined. The preamble is the
    first four or five lines of a generated config, and a real one holds some
    ten thousand lines below it: bounding the search is both cheaper and
    narrower, since it denies any later comment the chance to match at all.

    None when the text carries neither form -- a config truncated above its
    preamble, one a tool regenerated without it, or a ``savedefconfig`` output.
    That is the *unstated* third state, not a disagreement, and
    `claims.claim_from_kernel_config` treats it as such: a config with no header
    is still read.
    """
    for raw in text.splitlines()[:_HEADER_LINES]:
        line = raw.strip()
        for pattern in (_MODERN_HEADER_RE, _LEGACY_HEADER_RE):
            if (match := pattern.match(line)) is not None:
                return match.group(1)
    return None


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


def _read_pae(options: Mapping[str, str]) -> bool | None:
    """Whether this build sets ``CONFIG_X86_PAE``, or None where nothing said.

    The same three-state read `_endianness` performs on its own symbols, and
    absence is again never read as a positive answer -- see `_PAE`.

    Deliberately **not** gated on the family. The option is meaningful on
    exactly one architecture, and the test for that lives once, in
    `detection.configured_arch_for`, which answers with the PAE instance only
    for an `arch.x86_32.X86_32Arch`. Repeating the test here would put a second
    architecture conditional in a module whose whole shape is tables rather than
    branches, and the two could then disagree. What this function owes is the
    reading; what the option *means* is the mapping's business.
    """
    stated = options.get(_PAE)
    if stated == "y":
        return True
    if stated == NOT_SET:
        return False
    return None


def read_kernel_config(options: Mapping[str, str]) -> KernelConfigReading:
    """Interpret one parsed ``.config``.

    Never guesses: a config naming no family, or naming one whose width or byte
    order it does not settle, yields an unresolved reading that says which half
    it established rather than defaulting the other. Two configurations are
    refused before any of that -- see the module docstring -- because for them
    an answer would be worse than a refusal.

    **Never raises on its input, and does raise on internal incoherence.** No
    mapping a caller can hand this -- empty, corrupt, contradictory, absent the
    keys entirely -- produces anything but a reading, which is what lets a
    caller escalating through rungs pass on whatever it got. The single
    exception is a family listed in `_FAMILIES` whose triples appear in neither
    lookup table: that reaches the `_UNMODELLED` subscript below and raises
    `KeyError`. It is a statement about this module's own tables rather than
    about the dump, `TestTheTwoTablesPartitionTheReachableTriples` keeps it
    unreachable, and it is deliberately left unguarded at both call sites --
    `arch.claims` contains no ``try`` anywhere in the module, and
    `scanners.kernel_config_scanner` wraps this call in a handler for
    ``(OSError, gzip.BadGzipFile, EOFError, zlib.error)`` only, so a `KeyError`
    propagates out through `Scanner.scan`, which logs and re-raises. Stopping
    loudly is the wanted behaviour there: the tables are wrong, and no reading
    derived from them would be worth returning.
    """
    evidence = tuple(f"{key}={options[key]}" for key in sorted(ARCH_CONFIG_KEYS) if key in options)
    refusal = _refusal(options, evidence)
    if refusal is not None:
        return refusal

    family, size = _family_and_size(options)
    if family is None:
        return _no_family_reading(evidence)

    order = _endianness(options, family)
    if size is None or order is None:
        return _incomplete(family.name, size, order, evidence)
    return _complete_reading(options, family, size, order, evidence)


def _refusal(options: Mapping[str, str], evidence: tuple[str, ...]) -> KernelConfigReading | None:
    """The reading for a configuration refused outright, or None to go on.

    User-Mode Linux is refused first, then a config naming several families.
    """
    if _is_set(options, _UML):
        return _uml_reading(evidence)
    named = _named_families(options)
    if len(named) > 1:
        return _several_families_reading(named, evidence)
    return None


def _uml_reading(evidence: tuple[str, ...]) -> KernelConfigReading:
    """The refusal for a User-Mode Linux configuration."""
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


def _several_families_reading(
    named: list[_Family], evidence: tuple[str, ...]
) -> KernelConfigReading:
    """The refusal for a configuration that claims more than one family."""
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


def _no_family_reading(evidence: tuple[str, ...]) -> KernelConfigReading:
    """The unresolved reading for a configuration that names no family."""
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


def _complete_reading(
    options: Mapping[str, str],
    family: _Family,
    size: int,
    order: Endianness,
    evidence: tuple[str, ...],
) -> KernelConfigReading:
    """The reading for a fully stated (family, width, byte order) triple.

    The definition table is consulted first and `_UNMODELLED` only as the
    fallback -- the order `machine.read_machine` resolves the identical
    contract in. The two key sets are disjoint today (a test pins that), so
    the order decides nothing now; it decides what happens the day a port
    lands. A row left in `_UNMODELLED` after its triple gains a definition is
    then merely dead, and the disjointness test says so out loud. Consulted
    first, that same stale row would keep declaring the finished port
    UNIMPLEMENTED, and the table's own promise -- "adding a port is adding a
    row" -- would be false.
    """
    if (arch := _FAMILY_ARCHS.get((family.name, size, order))) is not None:
        return KernelConfigReading(
            arch=arch,
            support=ArchSupport.for_arch(arch),
            endianness=order,
            pointer_size=size,
            family=family.name,
            evidence=evidence,
            # The one config fact that changes the shape of the answer rather
            # than a constant inside it, and the one this rung sees directly
            # where every other rung can only infer it from a name.
            pae=_read_pae(options),
        )
    return _unmodelled_reading(family, size, order, evidence)


def _unmodelled_reading(
    family: _Family, size: int, order: Endianness, evidence: tuple[str, ...]
) -> KernelConfigReading:
    """The reading for a triple Linux has but this build does not model.

    Subscripted rather than `.get`, because there is nothing left for a
    fallback to catch. `_FAMILIES` pins x86 and RISC-V to LITTLE and
    arm64/arm to 8 and 4, so the reachable triples are exactly 2 (arm64) +
    2 (arm) + 2 (x86) + 4 (mips) + 2 (riscv) = 12, and `_FAMILY_ARCHS`'s 9
    rows plus `_UNMODELLED`'s 3 -- disjoint, so 12 distinct keys -- cover all
    twelve. A family added to `_FAMILIES` without its rows in either table
    raises `KeyError` rather than returning a plausible wrong architecture,
    which is the direction this module wants to fail in.
    """
    machine = _UNMODELLED[(family.name, size, order)]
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
        name for name, value in (("pointer width", size), ("byte order", order)) if value is None
    ]
    return KernelConfigReading(
        arch=None,
        support=ArchSupport.UNKNOWN,
        endianness=order,
        pointer_size=size,
        family=family,
        evidence=evidence,
        note=(
            f"the configuration names the {family} family but does not state {' or '.join(missing)}"
        ),
    )
