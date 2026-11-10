"""Interpret a kernel's own ``.config`` as an architecture claim.

A ``CONFIG_IKCONFIG`` kernel carries its gzipped configuration between ``IKCFG_ST`` and
``IKCFG_ED`` (``kernel/configs.c``). It answers what no other rung can: byte order on a dump
with no BTF and no ELF container, such as big-endian MIPS, whose ``uname -m`` never encodes
endianness (`machine.read_machine` abstains there).

A Kconfig boolean has three written states: ``=y``, ``# ... is not set``, and no line at
all, which is what an *invisible* symbol gets and is indistinguishable from one never
defined. `parse_config_options` records an unset option as ``"n"``, and absence is never
read as an answer. ``CONFIG_CPU_BIG_ENDIAN`` is never defined on x86 or RISC-V (both
little-endian by family), is invisible on arm64 from 6.18, and was often omitted on 32-bit
arm before 5.19, where such a config abstains because ``armv7b`` is a real port.

Width is fixed by the family for arm64 and arm; x86, MIPS and RISC-V take it from
``CONFIG_64BIT``. An unsettled width or order abstains, reporting the half established.

Two configurations are refused because each would yield a confident wrong architecture: one
naming more than one family (``arch/Kconfig`` sources exactly one subtree, so this is a
false-positive ``IKCFG`` or gzip hit, not a kernel config), and User-Mode Linux, which sets
``CONFIG_X86_64`` without ``CONFIG_X86`` and does not have x86_64's address layout.

This module only interprets an already-parsed mapping; the scanner locates and decompresses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import Endianness
from pakunoda.arch.detection import configured_arch_for
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.registry import registered_archs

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

#: How far into a config `read_config_header_version` looks. The preamble is four lines from
#: ``v3.1`` and five before, so this is generous; the bound stops a comment far below from
#: ever being read as a version.
_HEADER_LINES = 16

#: The modern preamble line, e.g. ``# Linux/x86_64 7.3.0-rc1 Kernel Configuration``: the
#: top-level ``Kconfig`` ``mainmenu`` prompt. Captures ``$(KERNELVERSION)`` only; ``$(ARCH)``
#: is matched but never returned (see `read_config_header_version`).
_MODERN_HEADER_RE = re.compile(r"#\s*Linux/(?:\S+)\s+(\S+)\s+Kernel Configuration\b")

#: The 2.6-era preamble line, e.g. ``# Linux kernel version: 2.6.26``, written by
#: ``scripts/kconfig/confdata.c`` itself and naming no architecture.
_LEGACY_HEADER_RE = re.compile(r"#\s*Linux kernel version:\s*(\S+)")

#: The width-selecting option on every architecture that has both widths.
_64BIT = "CONFIG_64BIT"

#: The byte-order option, where the architecture defines it. Its absence is never read as
#: LITTLE: see the module docstring's three-state note.
_BIG_ENDIAN = "CONFIG_CPU_BIG_ENDIAN"

#: The positive arm of the byte-order choice. Load-bearing on arm64 from 6.18, where
#: ``CPU_BIG_ENDIAN`` is emitted in neither form and this is the only endianness line; it is
#: not MIPS-specific.
_LITTLE_ENDIAN = "CONFIG_CPU_LITTLE_ENDIAN"

#: User-Mode Linux. It sets ``CONFIG_X86_64`` without ``CONFIG_X86`` (``arch/x86/um/Kconfig``
#: sources only ``Kconfig.cpu``), so it would pass the direct-key shortcut as bare-metal x86_64.
_UML = "CONFIG_UML"

#: The 32-bit arm of the width choice, spelled positively. MIPS emits it where
#: x86 emits only the negative form of ``CONFIG_64BIT``.
_32BIT = "CONFIG_32BIT"

#: ``CONFIG_X86_PAE``: the build option itself, where other rungs only infer it from a name
#: (the Debian ``-686-pae`` flavour, `detection._release_flavour_pae`). PAE changes the shape
#: of the answer: `arch.x86_32.X86_32Arch.paging_format` declines it (2/9/9 has no uniform
#: stride), so a build that sets it must bind the instance that says so.
#:
#: Three-state like `_BIG_ENDIAN`. ``depends on X86_32`` makes it invisible elsewhere, so
#: absence is never a positive reading; `configured_arch_for` answers it as non-PAE, an
#: assumption `core.pagetable.PageTableWalker.self_test` guards.
_PAE = "CONFIG_X86_PAE"

#: Keys that settle family and width by themselves, tested before the family keys.
#: ``CONFIG_X86`` needs ``CONFIG_64BIT`` to fix the width; these do not.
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


#: Every family this rung reads, in test order, with the width and byte order each settles
#: by itself (None: consult `_64BIT` or the endianness symbols). x86 and RISC-V have never
#: had a big-endian mainline port. A new family is a row here; a new port of a listed family
#: only sets `ArchDefinition.kconfig_family`.
_FAMILIES: tuple[_Family, ...] = (
    _Family("CONFIG_ARM64", "arm64", 8, None),
    _Family("CONFIG_ARM", "arm", 4, None),
    _Family("CONFIG_X86", "x86", None, Endianness.LITTLE),
    _Family("CONFIG_MIPS", "mips", None, None),
    _Family("CONFIG_RISCV", "riscv", None, Endianness.LITTLE),
)


def _family_arch_table() -> Mapping[tuple[str, int, Endianness], ArchDefinition]:
    """Key each registered port by its `kconfig_family`, `pointer_size` and `endianness`.

    A triple two ports declare is refused: the config could not tell them apart.
    """
    table: dict[tuple[str, int, Endianness], ArchDefinition] = {}
    for arch in registered_archs():
        if arch.kconfig_family is None:
            continue
        triple = (arch.kconfig_family, arch.pointer_size, arch.endianness)
        if table.setdefault(triple, arch) is not arch:
            raise ValueError(f"kernel-config triple {triple} is declared by two ports")
    return MappingProxyType(table)


#: ``(family, pointer_size, endianness)`` to the definition that serves it, derived from
#: each port's `ArchDefinition.kconfig_family`.
_FAMILY_ARCHS: Mapping[tuple[str, int, Endianness], ArchDefinition] = _family_arch_table()

#: Reachable triples naming a real Linux port this build does not model, mapped to its
#: ``uname -m`` spelling (drawn from `machine.KNOWN_UNMODELLED_MACHINES`), so the refusal is
#: one an operator can act on. Covers only the families in `_FAMILIES`; a config for s390 or
#: PowerPC yields a plain UNKNOWN. Disjoint from `_FAMILY_ARCHS`: landing a port (setting its
#: `ArchDefinition.kconfig_family`) deletes its row here.
_UNMODELLED: Mapping[tuple[str, int, Endianness], str] = MappingProxyType(
    {
        ("arm64", 8, Endianness.BIG): "aarch64_be",
        ("riscv", 8, Endianness.LITTLE): "riscv64",
        ("riscv", 4, Endianness.LITTLE): "riscv32",
    }
)

#: Every key `read_kernel_config` consults, exported so the scanner filters by the same list.
ARCH_CONFIG_KEYS: frozenset[str] = frozenset(
    {_64BIT, _32BIT, _BIG_ENDIAN, _LITTLE_ENDIAN, _PAE, _UML}
    | {family.key for family in _FAMILIES}
    | set(_DIRECT_KEYS)
)


@dataclass(frozen=True)
class KernelConfigReading:
    """What a ``.config`` establishes, and what it leaves open.

    Shaped like `machine.MachineReading`. `endianness` is None only when the config does not
    state it, never as a stand-in for LITTLE.
    """

    arch: ArchDefinition | None
    support: ArchSupport
    endianness: Endianness | None = None
    pointer_size: int | None = None
    #: The family the config named, kept even when the reading resolves nothing.
    family: str | None = None
    #: The `uname -m` spelling of a named-but-unmodelled port, or None.
    machine: str | None = None
    #: Auditable fragments naming the options this reading rests on.
    evidence: tuple[str, ...] = ()
    #: Why something is unstated, for the operator. None when nothing is.
    note: str | None = None
    #: What this build said about ``CONFIG_X86_PAE`` (see `_read_pae`). Set only on a
    #: resolved reading, since a refusal binds no architecture.
    pae: bool | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None

    @property
    def configured_arch(self) -> ArchDefinition | None:
        """`arch`, carrying the config facts this ``.config`` stated.

        Use this to bind an architecture; `arch` stays the registry singleton for identity
        comparisons. The same object as `arch` except on an IA-32 build that sets PAE. See
        `detection.configured_arch_for`.
        """
        return configured_arch_for(self.arch, pae=self.pae)


def parse_config_options(text: str) -> dict[str, str]:
    """Every ``CONFIG_*`` option in a kernel ``.config``, unset ones included.

    ``# CONFIG_FOO is not set`` becomes ``{"CONFIG_FOO": "n"}``, so an option that is off
    stays distinguishable from one the build never had. Values are kept verbatim, quotes and
    all; a caller parses them in its own terms.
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
    """The kernel version the config's preamble names, or None (unstated, not a disagreement).

    The ``confdata.c`` preamble is the only part of a ``.config`` naming a release. Matched per
    line in the first `_HEADER_LINES`: ``# Linux/<arch> <ver> Kernel Configuration`` or, before
    v2.6.37, ``# Linux kernel version: <ver>``, which v2.6.12--v2.6.15 may fill with a full release,
    so callers compare the leading dotted-decimal run. ``$(ARCH)`` is never returned.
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

    A list, because more than one is grounds for refusal: ``arch/Kconfig`` sources exactly
    one ``arch/$(SRCARCH)/Kconfig``, so a two-family mapping means the bytes are not a config.
    """
    return [family for family in _FAMILIES if _is_set(options, family.key)]


def _family_and_size(
    options: Mapping[str, str],
) -> tuple[_Family | None, int | None]:
    """The architecture directory this config was built from, and its width.

    Answered together because the `_DIRECT_KEYS` settle both at once; they are tested first.
    The caller has already refused User-Mode Linux, the one build that sets
    ``CONFIG_X86_64`` while meaning something else.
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
    # Not `match`: a bare `NOT_SET` in a `case` would be a capture pattern, not a comparison.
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

    None when neither symbol is stated: absence is never read as LITTLE (see the module
    docstring's three-state note).
    """
    if family.endianness is not None:
        return family.endianness
    stated = options.get(_BIG_ENDIAN)
    if stated == "y":
        return Endianness.BIG
    if stated == NOT_SET:
        return Endianness.LITTLE
    if _is_set(options, _LITTLE_ENDIAN):
        # The only endianness line an arm64 config from 6.18 carries; see `_LITTLE_ENDIAN`.
        return Endianness.LITTLE
    return None


def _read_pae(options: Mapping[str, str]) -> bool | None:
    """Whether this build sets ``CONFIG_X86_PAE``, or None where nothing said.

    Not gated on the family: `detection.configured_arch_for` is the single place that applies
    it, and only to an `arch.x86_32.X86_32Arch`.
    """
    stated = options.get(_PAE)
    if stated == "y":
        return True
    if stated == NOT_SET:
        return False
    return None


def read_kernel_config(options: Mapping[str, str]) -> KernelConfigReading:
    """Interpret one parsed ``.config``.

    Never guesses: a config that names no family, or leaves its width or byte order open,
    yields an unresolved reading carrying whichever half it established. User-Mode Linux and
    multi-family configs are refused first (see the module docstring).

    Never raises on its input. It raises `KeyError` only if this module's own tables are
    incoherent (a `_FAMILIES` triple in neither lookup table); a test keeps that unreachable,
    and callers deliberately let it propagate.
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

    `_FAMILY_ARCHS` is consulted before `_UNMODELLED`, the order `machine.read_machine`
    uses, so a stale unmodelled row can never shadow a landed port.
    """
    if (arch := _FAMILY_ARCHS.get((family.name, size, order))) is not None:
        return KernelConfigReading(
            arch=arch,
            support=ArchSupport.for_arch(arch),
            endianness=order,
            pointer_size=size,
            family=family.name,
            evidence=evidence,
            pae=_read_pae(options),
        )
    return _unmodelled_reading(family, size, order, evidence)


def _unmodelled_reading(
    family: _Family, size: int, order: Endianness, evidence: tuple[str, ...]
) -> KernelConfigReading:
    """The reading for a triple Linux has but this build does not model.

    Subscripted, not `.get`: the two tables cover every reachable triple, so a family added
    to `_FAMILIES` without its rows raises `KeyError` rather than returning a wrong answer.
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

    Carries whichever half was established: a claim that pins only the byte order filters
    the cascade's winner instead of competing with it.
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
