"""Generate Volatility 3 ISF JSON from BTFTypeTable + symbols.

Reads BTFTypeTable (internal BTF IR) and kallsyms symbols, and
writes ISF-shaped data to TypeStore for serialization.

Fixes from prototype:
- Symbol types come from `core.vol3_contract` (not void), resolved against
  this dump's kernel release, architecture and emitted sections
- linux_banner gets base64-encoded constant_data
- RESTRICT and TYPE_TAG handled in qualifier chain
- Endianness derived from ArchDefinition
- Anonymous members get synthetic names
- FWD declarations emitted as tombstones
- Deduplication prefers full definition over FWD
"""

from __future__ import annotations

import copy
import hashlib
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeGuard

from pakunoda.core.constants import (
    ISF_FORMAT_VERSION,
    TIMEKEEPER_CORE_CONSTANT,
    TIMEKEEPER_DATA_SYMBOL,
    TIMEKEEPER_IDS_ENUM,
    TK_CORE_SYMBOL,
    TK_DATA_STRUCT,
    encode_banner_constant_data,
    producer_metadata,
)
from pakunoda.core.isf_descriptors import MAX_RESOLVE_DEPTH, descriptor_resolves
from pakunoda.core.symbol_invariants import gap_to_next_symbol
from pakunoda.core.type_store import TypeStore
from pakunoda.core.version_utils import Release, parse_kernel_version
from pakunoda.core.vol3_contract import (
    CPU_COUNT_SENTINEL,
    VOID_TYPE,
    ShapeDescriptor,
    applicable_forms,
    build_dependent_type_class_names,
    resolve_symbol_type,
)
from pakunoda.parsers.btf.kinds import (
    BTF_INT_BOOL,
    BTF_INT_CHAR,
    BTF_INT_SIGNED,
    BTFKind,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

logger = logging.getLogger(__name__)

#: Re-exported from `core.isf_descriptors`, which owns it so that the emitter
#: and `isf_validator`'s descriptor walk can share one number without the
#: validator's existing import of this module becoming a cycle. Kept as a
#: module attribute here because that is where every caller already reads it.
__all__ = [
    "MAX_RESOLVE_DEPTH",
    "ISFGenerator",
    "SymbolAlias",
    "PKMAP_COUNT_SYMBOL",
    "is_plausible_pkmap_count",
    "pkmap_count_descriptor",
    "pkmap_element_count",
    "required_base_types",
]

#: Taken from `core.vol3_contract`, which owns it precisely so that the
#: emitter, the donor path in `profile_selector` and `isf_validator` compare
#: against one object rather than three spellings of it. Copied into a plain
#: dict because `VOID_TYPE` is a read-only mapping and both uses below hand a
#: caller a dict it may rewrite in place.
_VOID_TYPE: dict[str, Any] = dict(VOID_TYPE)


def _is_usable_int(value: object) -> TypeGuard[int]:
    """True for a plain non-negative integer, which `bool` is not.

    ISF sections are plain JSON, so a value read back out of one can be any
    type at all; the alias arithmetic below needs to know it has a number
    before it multiplies with it. A `TypeGuard` rather than a plain `bool` so
    that the three reads it guards arrive at the arithmetic typed.
    """
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


@dataclass(frozen=True)
class SymbolAlias:
    """One synthetic symbol name, carried with the evidence that licensed it.

    An alias is a claim that two names denote one address, and a profile that
    states such a claim without stating its grounds cannot be audited. So the
    emitter records `justification` -- the in-image facts the address was
    computed from -- alongside the names, and the pipeline publishes the record
    into the emitted profile's provenance block.

    ``type_name`` is the `user_types` entry the synthetic symbol is typed
    against. It travels on the record rather than sitting in the emitter so
    that a second alias -- of a different type -- cannot inherit the first
    one's, which a module constant read at emission time would silently do.
    """

    alias: str
    source: str
    type_name: str
    address: int
    justification: str

    def to_metadata(self) -> dict[str, Any]:
        """The record as it appears in `PipelineResult.metadata` and the ISF."""
        return {
            "alias": self.alias,
            "source": self.source,
            "address": f"{self.address:#x}",
            "justification": self.justification,
        }


#: The alias `_emit_vol3_symbol_aliases` proves, spelled once.
#:
#: Linux 6.17 turned `tk_core` from a variable into a CPP macro -- commit
#: `22c62b9a84b8` replaced ``static struct tk_data tk_core`` with
#: ``static struct tk_data timekeeper_data[TIMEKEEPERS_MAX]`` plus
#: ``#define tk_core (timekeeper_data[TIMEKEEPER_CORE])`` -- so the name is
#: absent from kallsyms and from BTF by construction, not by accident.
_TK_CORE_ALIAS = TK_CORE_SYMBOL
_TK_CORE_SOURCE = TIMEKEEPER_DATA_SYMBOL
_TK_DATA_TYPE = TK_DATA_STRUCT

#: Why `_emit_vol3_compat_tombstones` emitted a name, as the pipeline records it.
VOL3_COMPAT_TOMBSTONE_REASON = (
    "no definition in this kernel's BTF; size-0 stand-in for the Volatility "
    "builds that bind it with a mandatory set_type_class (later builds bind "
    "it optionally)"
)
_TIMEKEEPER_IDS_ENUM = TIMEKEEPER_IDS_ENUM
_TIMEKEEPER_CORE_CONSTANT = TIMEKEEPER_CORE_CONSTANT


def size0_tombstone(kind: str) -> dict[str, Any]:
    """A fresh size-0, field-less `user_types` entry of *kind* (``struct``/``union``).

    The stand-in every emitter writes for a type it must name but cannot
    define: a BTF forward declaration, or a type-class gate name the kernel
    lacks. A new dict each call, so no two entries share mutable ``fields``.
    """
    return {"kind": kind, "size": 0, "fields": {}}


def _definition_rank(field_count: int, size: int) -> tuple[int, int]:
    """How good a `user_types` entry is; higher sorts as the better definition.

    BTF routinely carries several types under one name -- a forward
    declaration, a stub compiled from a header that had the struct opaque, and
    the real definition -- and only one of them can own the ISF key. The rank
    is lexicographic, field count first and declared size second, because the
    two signals are not equally trustworthy:

    - Field count is what Volatility actually consumes. A missing field is a
      hard failure: the plugin asking for it raises rather than degrading. A
      forward-declaration tombstone scores zero here, which is exactly what it
      is worth.
    - Declared size only strides arrays and bounds reads. A wrong size
      degrades; it does not abort. It is also the signal a hollow duplicate
      can win on by accident, since an opaque stub may carry the full
      allocated size with no members at all.

    So the more-members-but-smaller-size case resolves in favour of the
    members: three fields at size 8 beat two fields at size 100, because the
    fields are recoverable information and the size is a number we would
    otherwise have to guess. Equal on both keeps the incumbent, which makes
    the choice a function of the type table rather than of iteration luck.
    """
    return (field_count, size)


#: Volatility's 32-bit stacker reads this symbol's *element count* -- not its
#: address -- to choose a paging layer: `automagic/linux.py:79-86` selects
#: `intel.LinuxIntelPAE` when ``get_symbol("pkmap_count").type.count`` is 512
#: or 2048, and `intel.LinuxIntel` (two-level) otherwise. The read happens
#: inside `stack()` and is uncaught, so an untyped or `void`-typed
#: `pkmap_count` does not degrade -- it raises `AttributeError` before any
#: plugin runs. Measured on the sanctioned x86_64 checkout: untyped raises
#: "'NoneType' object has no attribute 'count'" (`intermed.py:670-676` leaves
#: `type` at ``None`` when an ISF symbol carries no ``"type"`` key), void-typed
#: raises "ObjectTemplate object has no attribute count". Only an `array`
#: descriptor answers ``.count`` at all, so this symbol is emitted as one or
#: not at all -- never as a base type, and never left to the void fallback.
#:
#: Public, and the only spelling of the name anywhere: the legs that build
#: their own symbol dicts -- `profile_selector._donor_leg_symbol_type` and
#: `generators.vmcoreinfo_types._emit_symbols` -- each have to recognise this
#: one name to route it through `pkmap_count_descriptor`, and a literal at any
#: of those call sites is how the spellings come to disagree.
PKMAP_COUNT_SYMBOL = "pkmap_count"

#: The plausible values of ``LAST_PKMAP``, which is what dimensions
#: ``static int pkmap_count[LAST_PKMAP]`` in ``mm/highmem.c``. On x86 it is
#: ``PTRS_PER_PTE``: 1024 on a two-level i386 kernel and 512 with
#: CONFIG_X86_PAE. PAE is a *build* option, not an architecture -- both values
#: occur on i386 -- so neither may be inferred from `ArchDefinition`. 2048 is
#: carried because Volatility's branch treats it as PAE too.
_LAST_PKMAP_VALUES = (512, 1024, 2048)

#: ``sizeof(int)``: the element width of `pkmap_count` on every target this
#: symbol exists on (highmem is 32-bit only, and `int` is 4 bytes there).
_PKMAP_ELEMENT_SIZE = 4

#: How much distance between the array's declared size and the next symbol's
#: address the span derivation tolerates as alignment padding. Measured zero on
#: both i386 ground truths: Debian 12 ``6.1.0-50-686-pae`` puts `high_memory`
#: exactly 2048 bytes above `pkmap_count` -- 512 elements, which is the count
#: its dwarf2json ISF records -- and Debian lenny ``2.6.26-2-686`` puts
#: `last_pkmap_nr` exactly 4096 above, i.e. 1024. The slack exists only to
#: survive a padded build, and stays far below the 2048-byte gap between
#: adjacent candidates: that margin is what stops a wide span from being read
#: as the *next larger* count, which would mis-select the PAE layer on a
#: two-level kernel and translate every address wrongly.
_PKMAP_SPAN_SLACK = 64


def is_plausible_pkmap_count(count: object) -> bool:
    """Whether *count* is a value ``LAST_PKMAP`` can actually take.

    The predicate a caller needs before *adopting* someone else's
    `pkmap_count` descriptor rather than deriving its own -- notably
    `donor_data_symbols.carry_donor_pkmap_count`, which carries a donor's
    descriptor across the live-kallsyms replacement.  Public for that reason:
    the tuple it tests against is the same one `pkmap_element_count` measures
    a span against, and a second list of candidates at the adopting call site
    is how the two would come to disagree.

    Rejects the ``0`` tombstone `pkmap_count_descriptor` emits when it could
    derive nothing, which matters: adopting that tombstone would launder "we
    do not know" into "we looked it up", and it reaches Volatility's two-level
    paging branch either way.  Rejects a ``bool`` too, because ``True`` is
    neither 512, 1024 nor 2048 but a caller reading JSON cannot be sure what
    it was handed.
    """
    return (
        isinstance(count, int)
        and not isinstance(count, bool)
        and count in _LAST_PKMAP_VALUES
    )


def _pkmap_count_array(count: int) -> dict[str, Any]:
    """The `pkmap_count` descriptor for *count* elements.

    A fresh dict every call, and the only place the descriptor is spelled, so
    the invariant Volatility depends on -- kind ``array``, over a base type
    `required_base_types` always emits -- holds for the derived count and for
    the ``0`` tombstone alike.
    """
    return {
        "kind": "array",
        "count": count,
        "subtype": {"kind": "base", "name": "int"},
    }


def pkmap_count_descriptor(
    symbols: Mapping[str, int], *, btf_type: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The `pkmap_count` descriptor for a profile whose symbols are *symbols*.

    Module-level and public because `pkmap_count` is consumed by Volatility's
    *stacker*, so every leg that emits a 32-bit profile has to answer for it,
    and only some of those legs are an `ISFGenerator`: the BTF leg and the
    dwarfdump donor leg run through this class, while
    `profile_selector._apply_live_kallsyms` and
    `generators.vmcoreinfo_types` build their symbol dicts themselves. One
    function, so a second answer cannot drift from this one.

    Evidence in order:

    1. the symbol's own footprint in *symbols*, which is a direct measurement
       of ``LAST_PKMAP`` on the kernel in hand (see `pkmap_element_count`);
    2. *btf_type*, when the caller has one *and* it is an array -- a non-array
       BTF answer is worse than useless here, because Volatility asks the
       descriptor for ``.count``;
    3. a ``count`` of 0 tombstone.

    The tombstone is the honest end of the ladder, and both alternatives to it
    are worse. Leaving the symbol untyped, or void, raises inside `stack()` and
    no plugin runs at all. Omitting it makes Volatility's
    ``"pkmap_count" in table.symbols`` test fail, which silently selects the
    two-level layer -- right on a non-PAE kernel and wrong on a PAE one, with
    nothing in the output saying so. A ``count`` of 0 reaches that same
    two-level fall-through without crashing, is a value no real ``LAST_PKMAP``
    can take (so it cannot be mistaken for a measurement), and is logged. The
    residual risk is exactly omission's: a PAE kernel whose count could not be
    derived still gets the two-level layer. The shape has precedent --
    `idt_table` already emits ``count: 0`` on kernels below 5.10, for the same
    "no number available here" reason.

    A caller whose symbol table has no `pkmap_count` at all should not call
    this: Volatility's branch is guarded on the name being present, so a
    profile that omits it is at worst wrong about PAE, while a *synthesised*
    entry would also have to invent an address.
    """
    count = pkmap_element_count(symbols)
    if count is not None:
        return _pkmap_count_array(count)

    if btf_type is not None and btf_type.get("kind") == "array":
        # Deep, because `ISFGenerator._make_type_descriptor` caches and hands
        # back its own dicts: a shallow copy would leave the emitted symbol
        # sharing a `subtype` with every other user of that BTF type.
        return copy.deepcopy(btf_type)

    logger.warning(
        "Could not derive LAST_PKMAP for %s; emitting a count-0 array. "
        "Volatility will select its two-level 32-bit paging layer, which is "
        "wrong if this kernel was built with CONFIG_X86_PAE.",
        PKMAP_COUNT_SYMBOL,
    )
    return _pkmap_count_array(0)


def pkmap_element_count(symbols: Mapping[str, int]) -> int | None:
    """``LAST_PKMAP`` as measured from `pkmap_count`'s span, or ``None``.

    The distance to the next symbol bounds the array from above, and on both
    i386 ground truths it bounds it exactly (see `_PKMAP_SPAN_SLACK`). A span
    that matches no candidate within the padding slack returns ``None`` rather
    than the nearest guess: the two live candidates are a factor of two apart,
    and picking the wrong one hands Volatility the wrong paging layer, so a
    span this function cannot account for is not evidence of anything.
    """
    span = gap_to_next_symbol(symbols, PKMAP_COUNT_SYMBOL)
    if span is None:
        return None
    return next(
        (
            count
            for count in _LAST_PKMAP_VALUES
            if 0 <= span - count * _PKMAP_ELEMENT_SIZE < _PKMAP_SPAN_SLACK
        ),
        None,
    )


#: name -> (size, signed, kind) for `required_base_types`. A size of ``None``
#: stands for the target's pointer width (`ArchDefinition.pointer_size`), so
#: ``long`` widens on a 64-bit target and narrows on a 32-bit one without a
#: second table. Insertion order is the emitted order.
_REQUIRED_BASE_TYPE_SPEC: dict[str, tuple[int | None, bool, str]] = {
    "void": (0, False, "void"),
    "pointer": (None, False, "int"),
    "char": (1, True, "char"),
    "unsigned char": (1, False, "char"),
    "_Bool": (1, False, "bool"),
    "short": (2, True, "int"),
    "short unsigned int": (2, False, "int"),
    "int": (4, True, "int"),
    "unsigned int": (4, False, "int"),
    "long int": (None, True, "int"),
    "long unsigned int": (None, False, "int"),
    "long": (None, True, "int"),  # alias for enum base refs
    "long long int": (8, True, "int"),
    "long long unsigned int": (8, False, "int"),
    "__int128": (16, True, "int"),
    "__int128 unsigned": (16, False, "int"),
    "ssizetype": (None, True, "int"),
    "double": (8, False, "float"),
    "float": (4, False, "float"),
}


def required_base_types(arch: ArchDefinition) -> dict[str, dict[str, Any]]:
    """The minimum ISF ``base_types`` block Volatility 3 requires, for *arch*.

    Every emitting leg needs exactly this set before it names a base type in a
    descriptor: without ``pointer`` the automagic layer cannot even detect the
    architecture, and a symbol typed ``long unsigned int`` dangles unless the
    base type is declared. `ISFGenerator.generate` emits it, but the
    vmcoreinfo-type leg builds a `TypeStore` without an `ISFGenerator` and needs
    the identical block, so the table lives here and both callers share it
    rather than spelling it twice and drifting.

    Pointer- and word-width entries are keyed off `ArchDefinition.pointer_size`,
    so ``long`` widens on a 64-bit target and would narrow on a 32-bit one
    without a second table.
    """
    ptr_size = arch.pointer_size
    endian = str(arch.endianness)
    return {
        name: {
            "size": ptr_size if size is None else size,
            "signed": signed,
            "kind": kind,
            "endian": endian,
        }
        for name, (size, signed, kind) in _REQUIRED_BASE_TYPE_SPEC.items()
    }

# Corruption guard for _derive_nr_cpus_from_btf: the largest CONFIG_NR_CPUS
# across the entire evaluation corpus (16 dumps, all architectures) is 8192,
# which is also mainline Linux's Kconfig ceiling for CONFIG_NR_CPUS on
# x86_64. This bound is set at 8x that headroom purely to reject a garbage
# BTF `cpumask` size (e.g. from a corrupted or misidentified struct)
# producing an absurd array length -- it is not itself a kernel limit.
_MAX_SANE_NR_CPUS = 65536

#: The only two descriptor kinds ISF 6.2.0 allows *inside* a `bitfield`. The
#: schema's `type_bitfield` definition spells its inner `type` as
#: ``{"oneOf": [type_base, type_enum]}`` -- so a bitfield wrapping a pointer,
#: an array, a struct or a function matches none of the seven `type_descriptor`
#: alternatives and Volatility raises `jsonschema.ValidationError` while
#: constructing the symbol table, before a single plugin runs.
_BITFIELD_INNER_KINDS = frozenset({"base", "enum"})


def _btf_leg_metadata() -> dict[str, Any]:
    """The BTF leg's ``metadata`` block (`ISFGenerator.generate` step 5)."""
    return {
        "format": ISF_FORMAT_VERSION,
        "producer": producer_metadata(),
        "linux": {
            "symbols": [{"kind": "system-map", "name": "kallsyms"}],
            "types": [{"kind": "dwarf", "name": "vmlinux_btf"}],
        },
    }


def _btf_int_base_type(t: BTFType, endian: str) -> dict[str, Any]:
    """The ``base_types`` entry for a BTF INT, decoding its encoding bits."""
    signed = bool(t.encoding & BTF_INT_SIGNED)
    if t.encoding & BTF_INT_BOOL:
        kind = "bool"
    elif t.encoding & BTF_INT_CHAR:
        kind = "char"
    else:
        kind = "int"
    return {
        "size": t.size,
        "signed": signed,
        "kind": kind,
        "endian": endian,
    }


def _tk_core_symbol_alias(base: int, index: int, size: int) -> SymbolAlias:
    """The proved ``tk_core`` alias: ``timekeeper_data[TIMEKEEPER_CORE]``."""
    return SymbolAlias(
        alias=_TK_CORE_ALIAS,
        source=_TK_CORE_SOURCE,
        type_name=_TK_DATA_TYPE,
        address=base + index * size,
        justification=(
            f"{_TIMEKEEPER_IDS_ENUM}.{_TIMEKEEPER_CORE_CONSTANT} == {index}, "
            f"sizeof({_TK_DATA_TYPE}) == {size}"
        ),
    )


def _existing_definition_rank(
    existing: dict[str, Any] | None,
) -> tuple[int, int] | None:
    """The `_definition_rank` of the entry already holding a name, if any.

    ``None`` when nothing (or an empty entry) holds it, in which case any
    challenger is accepted; see `_loses_to`.
    """
    if not existing:
        return None
    return _definition_rank(
        len(existing.get("fields", {})), existing.get("size", 0)
    )


def _loses_to(
    existing_rank: tuple[int, int] | None, field_count: int, size: int
) -> bool:
    """Whether a challenger fails to strictly out-rank the incumbent definition.

    Deduplication: the challenger has to strictly out-rank whatever already
    holds the name (see `_definition_rank`). `ISFGenerator._emit_user_types`
    tests it twice -- once on `len(t.members)`, which is only an upper bound
    on the emitted field count because same-named members collapse in the
    fields dict, and again on the fields actually built. The cheap test skips
    the descriptor work for the common no-hope duplicate; the exact one is what
    guarantees a stored entry never loses fields to its replacement.
    """
    return existing_rank is not None and _definition_rank(
        field_count, size
    ) <= existing_rank


def _bitfield_field(
    m: BTFMember, field_desc: dict[str, Any], byte_offset: int
) -> dict[str, Any]:
    """The ``fields`` entry for a bitfield member wrapping *field_desc*."""
    return {
        "type": {
            "kind": "bitfield",
            "bit_length": m.bit_size,
            "bit_position": m.bit_offset % 8,
            "type": field_desc,
        },
        "offset": byte_offset,
    }


def _enum_base_name(t: BTFType) -> str:
    """The ISF ``base`` an ENUM/ENUM64 is declared over, from its kflag sign."""
    signed = bool(t.kflag)
    if t.kind == BTFKind.ENUM64:
        return "long long int" if signed else "long long unsigned int"
    return "int" if signed else "unsigned int"


#: Kinds whose descriptor is ``{"kind": ..., "name": ...}`` by (possibly
#: synthesised) type name; see `ISFGenerator._uncached_descriptor`.
_NAMED_DESCRIPTOR_KINDS: dict[BTFKind, str] = {
    BTFKind.STRUCT: "struct",
    BTFKind.UNION: "union",
    BTFKind.ENUM: "enum",
    BTFKind.ENUM64: "enum",
}


def _can_be_a_bitfield(descriptor: dict[str, Any]) -> bool:
    """Whether a C bitfield could legally be based on *descriptor*.

    Defence in depth for `_emit_user_types`, which is fed by any
    `BTFTypeTable` -- including `research.ResearchTypeTable`, whose members are
    structurally inferred rather than parsed from real BTF. A type table that
    sets `bit_size` on a member the schema cannot wrap must degrade to a plain
    field rather than produce a profile Volatility refuses to load: an
    approximate field is still useful, an unloadable profile is not.

    Judged on the descriptor `_make_type_descriptor` already returned, not on a
    freshly resolved one, because that function *is* the resolution: TYPEDEF
    and the CONST/VOLATILE/RESTRICT/TYPE_TAG qualifiers are chased through
    before a descriptor is built, so ``unsigned int x : 3``, ``__u32 x : 3``
    and ``const int x : 3`` all arrive here as ``{"kind": "base", ...}``. The
    single exception is a typedef the emitter keeps as a named alias, and that
    exception only fires for typedefs over STRUCT/UNION -- which is not a type
    C permits a bitfield to have in the first place.

    Both allowed kinds matter: `_Bool` and ``enum``-typed bitfields are both
    real. Measured on a 6.11 x86_64 profile with 14,707 user types, all
    3,014 bitfields resolved to `base` (2,993) or `enum` (21) and nothing else,
    so this guard changes nothing on the BTF leg.
    """
    return descriptor.get("kind") in _BITFIELD_INNER_KINDS


class ISFGenerator:
    """Convert BTF types + symbols to Volatility 3 ISF TypeStore."""

    #: Every alias `_emit_vol3_symbol_aliases` proved on this run, in
    #: emission order. Replaced wholesale on each `generate` call rather
    #: than appended to, so a second call on one instance reports the run
    #: it just did and not the union of every run. Read by the pipeline
    #: after `generate` returns; see `SymbolAlias` for why the evidence
    #: travels with the name.
    symbol_aliases: tuple[SymbolAlias, ...]
    #: ``{name: reason}`` for every size-0 stand-in
    #: `_emit_vol3_compat_tombstones` emitted on this run. Replaced on each
    #: `generate` call, like `symbol_aliases`, and read by the pipeline.
    vol3_compat_tombstones: dict[str, str]

    def __init__(
        self,
        btf_table: BTFTypeTable,
        arch: ArchDefinition,
        symbols: dict[str, int] | None = None,
        banner_bytes: bytes | None = None,
        kernel_release: str | None = None,
    ) -> None:
        """``kernel_release`` is the banner's release string, e.g.
        ``"6.12.0-1-amd64"``.

        It exists so symbol typing can consult `core.vol3_contract` with the
        release *and* the architecture in hand, which is what lets the
        contract's scoped alternatives apply: ``kallsyms_num_syms`` narrowed
        at 4.20, ``idt_table`` changed element type at 5.10, and ``tk_core``
        stopped being anonymous at 6.13. Parsing is delegated to
        `core.version_utils.parse_kernel_version`, the project's one version
        parser.

        Omitting it, or passing something unparseable, is not an error: both
        land on `version_utils.VERSION_UNAVAILABLE`, which every
        `KernelRange` contains, so resolution degrades to trying every
        alternative in declaration order instead of failing.
        """
        self._btf = btf_table
        self._arch = arch
        self._symbols = symbols or {}
        self._banner_bytes = banner_bytes
        self._release: Release | None = (
            parse_kernel_version(kernel_release) if kernel_release else None
        )
        self._descriptor_cache: dict[int, dict[str, Any]] = {}
        self._typedef_alias_cache: dict[int, str] | None = None
        self._shape_cache: dict[tuple[str, ...], str | None] = {}
        self.symbol_aliases = ()
        self.vol3_compat_tombstones = {}

    def generate(self) -> TypeStore:
        """Generate a complete ISF TypeStore."""
        store = TypeStore()
        self._emit_base_type_section(store)
        self._emit_user_type_section(store)
        # 3. Enums
        self._emit_enums(store)
        self._emit_symbol_section(store)
        # 5. Metadata
        store.metadata = _btf_leg_metadata()
        logger.info(
            "Generated ISF: %d base types, %d user types, %d enums, %d symbols",
            store.base_type_count, store.type_count,
            store.enum_count, store.symbol_count,
        )
        return store

    def _emit_base_type_section(self, store: TypeStore) -> None:
        """Step 1 of `generate`: base types.

        The required set is arch-derived (endianness included), so it takes no
        endian argument; the BTF-derived set does.
        """
        endian_str = str(self._arch.endianness)
        store.base_types.update(required_base_types(self._arch))
        self._emit_btf_base_types(store, endian_str)

    def _emit_user_type_section(self, store: TypeStore) -> None:
        """Step 2 of `generate`: user types (structs + unions) and their aliases."""
        self._emit_user_types(store)
        self._emit_typedef_user_types(store)
        self._emit_vol3_type_aliases(store)
        self._emit_vol3_compat_tombstones(store)

    def _emit_symbol_section(self, store: TypeStore) -> None:
        """Step 4 of `generate`: symbols, then the synthetic symbol aliases.

        The alias pass comes after every other emitter: it reads user_types
        from step 2 and enums from step 3, and it has to see the symbol table
        this step just built to know whether the kernel already spells the
        alias itself.
        """
        self._emit_symbols(store)
        self._emit_vol3_symbol_aliases(store)

    def _emit_btf_base_types(self, store: TypeStore, endian: str) -> None:
        """Emit base types from BTF INT and FLOAT kinds."""
        for t in self._btf.types:
            if t.kind == BTFKind.INT and t.name:
                if t.name not in store.base_types:
                    store.base_types[t.name] = _btf_int_base_type(t, endian)
            elif t.kind == BTFKind.FLOAT and t.name and t.name not in store.base_types:
                store.base_types[t.name] = {
                    "size": t.size,
                    "signed": False,
                    "kind": "float",
                    "endian": endian,
                }

    def _emit_user_types(self, store: TypeStore) -> None:
        """Emit structs and unions from BTF."""
        for type_id, t in enumerate(self._btf.types):
            if t.kind not in (BTFKind.STRUCT, BTFKind.UNION):
                continue

            name = t.name or self._anon_type_name(type_id)
            existing_rank = _existing_definition_rank(store.user_types.get(name))
            if _loses_to(existing_rank, len(t.members), t.size):
                continue
            kind_str = "struct" if t.kind == BTFKind.STRUCT else "union"
            fields = self._aggregate_fields(t)
            if _loses_to(existing_rank, len(fields), t.size):
                continue
            store.user_types[name] = {
                "kind": kind_str,
                "size": t.size,
                "fields": fields,
            }
        self._emit_fwd_tombstones(store)

    def _aggregate_fields(self, t: BTFType) -> dict[str, dict[str, Any]]:
        """The ISF ``fields`` block for one STRUCT/UNION's members."""
        fields: dict[str, dict[str, Any]] = {}
        for m in t.members:
            field_desc = self._make_type_descriptor(m.type_id)
            byte_offset = m.bit_offset // 8
            if m.bit_size > 0 and _can_be_a_bitfield(field_desc):
                fields[m.name] = _bitfield_field(m, field_desc, byte_offset)
            else:
                fields[m.name] = {
                    "type": field_desc,
                    "offset": byte_offset,
                }
            if m.is_anonymous:
                fields[m.name]["anonymous"] = True
        return fields

    def _emit_fwd_tombstones(self, store: TypeStore) -> None:
        """Emit FWD tombstones for forward declarations not yet defined."""
        for t in self._btf.types:
            if t.kind == BTFKind.FWD and t.name and t.name not in store.user_types:
                fwd_kind = "union" if t.kflag else "struct"
                store.user_types[t.name] = size0_tombstone(fwd_kind)

    # Vol3 type names that were renamed in newer kernels.
    # Map: vol3_expected_name -> kernel_type_name
    _VOL3_TYPE_ALIASES: dict[str, str] = {
        "module_sect_attr": "module_sect_attrs",
    }

    def _aggregate_type_names(self) -> set[str]:
        """Every `user_types` key `_emit_user_types` will create.

        Deduplication there only decides *which* definition wins a name, never
        whether the key exists, so a single pass over the kinds that own a key
        reproduces the resulting key set exactly.
        """
        names = {
            t.name or self._anon_type_name(type_id)
            for type_id, t in enumerate(self._btf.types)
            if t.kind in (BTFKind.STRUCT, BTFKind.UNION)
        }
        names.update(
            t.name for t in self._btf.types
            if t.kind == BTFKind.FWD and t.name
        )
        return names

    def _compute_typedef_aliases(self) -> dict[int, str]:
        """Replay `_emit_typedef_user_types`' STRUCT/UNION branch, names only.

        A typedef is skipped for the same two reasons it is skipped there: its
        name is already taken by a struct, union, forward declaration or an
        earlier typedef, or the aggregate it resolves to has no entry of its
        own to copy.
        """
        defined = self._aggregate_type_names()
        aliases: dict[int, str] = {}
        for type_id, t in enumerate(self._btf.types):
            if t.kind != BTFKind.TYPEDEF or not t.name or t.name in defined:
                continue
            resolved = self._btf.resolve_type(t.type_id)
            if resolved.kind not in (BTFKind.STRUCT, BTFKind.UNION):
                continue
            source_name = resolved.name or self._anon_type_name(resolved.id)
            if source_name not in defined:
                continue
            aliases[type_id] = t.name
            defined.add(t.name)
        return aliases

    def _typedef_aliases(self) -> dict[int, str]:
        """Typedef type_id -> the `user_types` name that typedef will own.

        `_emit_user_types` builds every field descriptor *before*
        `_emit_typedef_user_types` creates the alias entries, so
        `_make_type_descriptor` has to know that decision up front: naming a
        typedef whose entry never materialises leaves a dangling reference,
        which `isf_validator` reports as an authored error in `reconstructed`
        mode. Both sides read this one map so the two cannot drift apart.
        """
        if self._typedef_alias_cache is None:
            self._typedef_alias_cache = self._compute_typedef_aliases()
        return self._typedef_alias_cache

    def _emit_typedef_user_types(self, store: TypeStore) -> None:
        """Emit TYPEDEF aliases as separate user_types/enum entries.

        For each BTF TYPEDEF that resolves to a STRUCT/UNION, emit the
        typedef name as a user_types entry with the same definition.
        This matches dwarf2json behavior where both 'atomic' and
        'atomic_t' appear as separate user_types entries.
        """
        aliases = self._typedef_aliases()
        for type_id, t in enumerate(self._btf.types):
            if t.kind != BTFKind.TYPEDEF or not t.name:
                continue
            resolved = self._btf.resolve_type(t.type_id)
            if resolved.kind in (BTFKind.STRUCT, BTFKind.UNION):
                if aliases.get(type_id) == t.name:
                    self._copy_typedef_entry(store.user_types, t.name, resolved)
            elif resolved.kind in (BTFKind.ENUM, BTFKind.ENUM64) and t.name not in store.enums:
                self._copy_typedef_entry(store.enums, t.name, resolved)

    def _copy_typedef_entry(
        self, section: dict[str, Any], alias: str, resolved: BTFType
    ) -> None:
        """Copy *resolved*'s entry in *section* under the typedef name *alias*."""
        resolved_name = resolved.name or self._anon_type_name(resolved.id)
        source = section.get(resolved_name)
        if source is not None:
            section[alias] = dict(source)

    def _emit_vol3_type_aliases(self, store: TypeStore) -> None:
        """Add aliases for kernel types that Vol3 expects under older names.

        The alias is a deep copy, not the source object. Two keys sharing one
        dict is not what the ISF describes -- ``module_sect_attr`` and
        ``module_sect_attrs`` are separate types in dwarf2json's own output,
        the plural holding an array of the singular -- and any later pass that
        patched a member on one name would silently patch the other. Nothing in
        `src/` mutates a `user_types` value in place today, so this is a latent
        hazard rather than a live bug; it is closed here because
        `core.vol3_contract`'s type-class gate now names ``module_sect_attr``,
        which puts a reader one step from writing that pass. Deep rather than
        `dict(source)` because the shallow copy still shares ``fields``, which
        is the dict such a pass would reach for.
        """
        for alias, source in self._VOL3_TYPE_ALIASES.items():
            if alias not in store.user_types and source in store.user_types:
                store.user_types[alias] = copy.deepcopy(store.user_types[source])

    def _emit_vol3_compat_tombstones(self, store: TypeStore) -> None:
        """Emit a size-0 struct for each build-dependent gate name still absent.

        A ``CONFIG_KALLSYMS=n`` kernel compiles ``module_sect_attr`` and
        ``module_sect_attrs`` out of its BTF, so `_emit_vol3_type_aliases` has
        nothing to copy and pip Volatility 2.27.0's mandatory
        ``set_type_class`` refuses the whole profile; 2.27.1 and later bind the
        name optionally and load it. The names come from
        `build_dependent_type_class_names` -- mandatory in some supported build,
        optional in another -- so the stand-in only bridges the stricter build
        and can never mask a core type such as ``task_struct``, which is
        mandatory everywhere and stays gated. Runs after the alias pass, so a
        real definition or an alias always wins. Same shape as the FWD
        tombstones the pre-BTF legs emit for the whole gate union.
        """
        self.vol3_compat_tombstones = {}
        for name in build_dependent_type_class_names():
            if name in store.user_types:
                continue
            store.user_types[name] = size0_tombstone("struct")
            self.vol3_compat_tombstones[name] = VOL3_COMPAT_TOMBSTONE_REASON

    def _emit_vol3_symbol_aliases(self, store: TypeStore) -> None:
        """Emit synthetic symbol names Vol3 looks up that the kernel no longer has.

        This is **not** a rename table. A name-to-name map with no evidence
        gate would let a profile assert an address it never established, which
        is the one thing an ISF must not do; each alias here instead carries
        its own in-image proof, and declines silently when any part of that
        proof is missing from *this* dump. Adding a second alias therefore
        means stating new evidence, not appending a row.

        The single alias today is `tk_core`. Volatility's `_get_boottime_raw`
        tests ``has_symbol("tk_core")`` first and raises ``Unsupported`` when
        it is absent, so `linux.boottime.Boottime` is dead on every 6.17+
        kernel even though the profile carries everything needed to answer.
        The proof this emitter requires is the kernel's own: `timekeeper_data`
        is the array the macro indexes, `tk_data` is its element type, and
        `timekeeper_ids` is the enum whose `TIMEKEEPER_CORE` constant is the
        index. All three are in BTF; the arithmetic is the macro's own.

        The index is read from the enum rather than written as a literal for
        two reasons. It can move -- it is an ordinary enumerator in a list the
        kernel is free to reorder -- and the enum's *width* is already
        config-dependent: `TIMEKEEPER_AUX_FIRST` and `TIMEKEEPER_AUX_LAST` sit
        inside ``#ifdef CONFIG_POSIX_AUX_CLOCKS``, so `TIMEKEEPERS_MAX` is 9
        with that option and 1 without. Nothing here may assume the enum's
        shape.
        """
        proved = self._prove_tk_core_alias(store)
        self.symbol_aliases = () if proved is None else (proved,)
        for alias in self.symbol_aliases:
            store.symbols[alias.alias] = {
                "address": alias.address,
                "type": {"kind": "struct", "name": alias.type_name},
            }

    @staticmethod
    def _prove_tk_core_alias(store: TypeStore) -> SymbolAlias | None:
        """Establish ``tk_core``'s address from the emitted profile, or decline.

        Every read is against `store`, so the proof is made of facts the
        emitted ISF itself states -- a reader holding only the profile can
        redo it. A missing or unusable part of the proof answers ``None``.
        """
        if _TK_CORE_ALIAS in store.symbols:
            return None
        base = store.symbols.get(_TK_CORE_SOURCE, {}).get("address")
        size = store.user_types.get(_TK_DATA_TYPE, {}).get("size")
        constants = store.enums.get(_TIMEKEEPER_IDS_ENUM, {}).get("constants", {})
        index = constants.get(_TIMEKEEPER_CORE_CONSTANT)
        if not _is_usable_int(base) or not _is_usable_int(index):
            return None
        if not _is_usable_int(size) or size <= 0:
            return None
        return _tk_core_symbol_alias(base, index, size)

    def _emit_enums(self, store: TypeStore) -> None:
        """Emit enums from BTF ENUM and ENUM64 kinds."""
        for type_id, t in enumerate(self._btf.types):
            if t.kind not in (BTFKind.ENUM, BTFKind.ENUM64):
                continue

            name = t.name or self._anon_type_name(type_id)
            constants: dict[str, int] = {}
            for v in t.values:
                constants[v.name] = v.value
            store.enums[name] = {
                "size": t.size,
                "base": _enum_base_name(t),
                "constants": constants,
            }

    def _resolve_symbol_type_from_btf(
        self, sym_name: str
    ) -> dict[str, Any] | None:
        """Try to resolve a symbol's type from BTF FUNC/VAR entries.

        Returns the ISF type descriptor if the symbol matches a BTF VAR,
        or None if not found or if it's a FUNC (dwarf2json uses void for
        functions, so we follow suit).
        """
        entries = self._btf.get_by_name(sym_name)
        for entry in entries:
            if entry.kind == BTFKind.VAR:
                return self._make_type_descriptor(entry.type_id)
        return None

    def _derive_nr_cpus_from_btf(self) -> int | None:
        """Derive NR_CPUS from the size of BTF's `cpumask` struct.

        `struct cpumask` is `DECLARE_BITMAP(bits, NR_CPUS)`, i.e.
        `unsigned long bits[BITS_TO_LONGS(NR_CPUS)]`, so
        `sizeof(struct cpumask) * 8 == NR_CPUS` rounded up to a multiple of
        64 (BITS_TO_LONGS rounds up to a whole `unsigned long`). Every
        measurement across the 21-dump evaluation corpus is itself a
        multiple of 64, so this is exact on all of them (1024->8192,
        640->5120, 512->4096, 64->512, 32->256) -- but a kernel built with,
        e.g., CONFIG_NR_CPUS=100 would derive 128, not 100. Callers must
        not assume this is exact in general, only that it is an upper
        bound rounded to the nearest 64.

        Returns None if no `cpumask` STRUCT is present in this dump's BTF,
        or if its size fails the sanity bound.
        """
        for entry in self._btf.get_by_name("cpumask"):
            if entry.kind != BTFKind.STRUCT or entry.size <= 0:
                continue
            nr_cpus = entry.size * 8
            if nr_cpus > _MAX_SANE_NR_CPUS:
                continue
            return nr_cpus
        return None

    def _resolve_cpu_dimensioned_array(self, sym_type: dict[str, Any]) -> dict[str, Any]:
        """Substitute the real NR_CPUS into a CPU_COUNT_SENTINEL-counted array.

        Returns `sym_type` unchanged when BTF has no usable `cpumask`
        struct, which leaves CPU_COUNT_SENTINEL's own value (1) in place --
        today's placeholder -- so an unavailable derivation cannot regress
        the emitted count below its pre-fix baseline.
        """
        nr_cpus = self._derive_nr_cpus_from_btf()
        if nr_cpus is None:
            return sym_type
        return {**sym_type, "count": nr_cpus}

    def _pkmap_count_type(self, sections: dict[str, Any]) -> dict[str, Any]:
        """The `pkmap_count` descriptor for this dump, always an ``array``.

        Asked only after `core.vol3_contract` has declined, so a curated entry
        added there later still wins. The decision itself is
        `pkmap_count_descriptor`; this method only supplies the two inputs the
        emitter has and a bare symbol table does not -- BTF's own answer, and
        the guarantee that whatever type it names this profile also defines.
        """
        return pkmap_count_descriptor(
            self._symbols,
            btf_type=self._resolvable_btf_type(PKMAP_COUNT_SYMBOL, sections),
        )

    def _emit_symbols(self, store: TypeStore) -> None:
        """Emit symbols from kallsyms with type descriptors.

        No symbol leaves here typed against a type this same profile does not
        define. `core.vol3_contract` is a static, corpus-derived table, so it
        names types the *dump in hand* need not carry: `printk_ringbuffer` does not
        exist before 5.10, and a partially recovered BTF string section can
        drop any name at all. Emitting such a reference anyway produces a
        profile that Volatility accepts at load time and then fails on inside
        whichever plugin reads that symbol.
        """
        sections = self._emitted_sections(store)
        unresolvable: list[str] = []

        for name, addr in self._symbols.items():
            sym_type = self._symbol_type(name, sections, unresolvable)
            entry: dict[str, Any] = {
                "address": addr,
                "type": sym_type,
            }
            if name == "linux_banner":
                self._add_banner_constant_data(entry)
            store.symbols[name] = entry
        self._log_unresolvable_curated_types(unresolvable)

    def _add_banner_constant_data(self, entry: dict[str, Any]) -> None:
        """linux_banner: add constant_data for Volatility 3 banner matching.

        The suffix and the encoding live in `encode_banner_constant_data` so
        this emitter and the vmcoreinfo one cannot drift apart on the exact
        needle Volatility scans `.rodata` for.
        """
        if self._banner_bytes:
            entry["constant_data"] = encode_banner_constant_data(
                self._banner_bytes
            )

    @staticmethod
    def _emitted_sections(store: TypeStore) -> dict[str, Any]:
        """The three ISF sections a type descriptor can name, as emitted so far.

        Symbols are emitted last (`generate` step 4), so every type this
        profile will ever define is already in the store by the time the guard
        consults it.
        """
        return {
            "base_types": store.base_types,
            "user_types": store.user_types,
            "enums": store.enums,
        }

    def _symbol_type(
        self, name: str, sections: dict[str, Any], unresolvable: list[str]
    ) -> dict[str, Any]:
        """The descriptor to emit for ``name``, guaranteed to resolve.

        Precedence is unchanged where the contract has an answer that holds
        up: contract first, BTF only when the contract offers nothing usable,
        void last. What changed is how much the contract gets to say. It is
        asked with this dump's release, architecture and already-emitted
        sections, so every scoped alternative applies and it hands back the
        first spelling this profile can actually satisfy -- rather than the
        one flat corpus-head spelling, which mistypes ``kallsyms_num_syms`` on
        anything below 4.20 and cannot name ``tk_core`` at all.

        Names of symbols the contract had an applicable answer for and could
        not satisfy are appended to ``unresolvable`` for a single aggregated
        log line; one line per symbol would be up to seven.
        """
        sym_type = resolve_symbol_type(
            name,
            release=self._release,
            arch=self._arch.name,
            sections=sections,
            shape_resolver=self._resolve_shape,
        )
        if sym_type is not None:
            if sym_type.get("kind") == "array" and sym_type.get("count") == CPU_COUNT_SENTINEL:
                return self._resolve_cpu_dimensioned_array(sym_type)
            return sym_type

        if name == PKMAP_COUNT_SYMBOL:
            return self._pkmap_count_type(sections)

        if applicable_forms(name, release=self._release, arch=self._arch.name):
            unresolvable.append(name)
        return self._resolvable_btf_type(name, sections) or dict(_VOID_TYPE)

    def _resolve_shape(self, form: ShapeDescriptor) -> dict[str, Any] | None:
        """The ISF descriptor for the one struct shaped like ``form``.

        A fresh dict every call, for the reason
        `known_symbols.get_symbol_type` copies: an emitted descriptor is
        handed to a caller that may rewrite it in place, and two symbols
        sharing a shape must not become aliases of one object.
        """
        name = self._shape_match_name(form.members)
        return None if name is None else {"kind": "struct", "name": name}

    def _shape_match_name(self, members: tuple[str, ...]) -> str | None:
        """The `user_types` key of the one struct carrying every named member.

        ``None`` unless the match is unique, because a shape is evidence, not
        a name: two unrelated structs that both happen to carry ``seq`` and
        ``timekeeper`` say nothing about which one the symbol points at, and
        emitting either would be a guess dressed up as a recovered type. The
        caller degrades to BTF and then to void, which is what the profile
        looked like before shapes existed.

        Candidates are counted by the name they would be *emitted* under, not
        by ``type_id``: BTF routinely carries the same anonymous struct twice,
        and `_anon_type_name` hashes kind, size and every member, so two ids
        sharing a name are one definition and one unambiguous answer. The
        result is cached because the search is a full pass over the type
        table -- 113k entries on a 6.12 x86_64 dump -- and `_emit_symbols`
        asks once per symbol carrying that shape.
        """
        if members in self._shape_cache:
            return self._shape_cache[members]
        wanted = frozenset(members)
        names = {
            t.name or self._anon_type_name(type_id)
            for type_id, t in enumerate(self._btf.types)
            if t.kind == BTFKind.STRUCT and wanted.issubset({m.name for m in t.members})
        }
        match = names.pop() if len(names) == 1 else None
        self._shape_cache[members] = match
        return match

    def _resolvable_btf_type(
        self, name: str, sections: dict[str, Any]
    ) -> dict[str, Any] | None:
        """A symbol's BTF type, or ``None`` when it names an undefined type.

        The same guard the curated map gets, applied to BTF's answer, so the
        "every reference resolves" property holds for whichever source wins
        rather than only for the one that happens to be checked. A BTF VAR
        should never name a type its own BTF table omits -- every STRUCT,
        UNION, ENUM and named FWD in the table is emitted -- so this is
        expected to be inert; it is here because the *expectation* is what a
        partially recovered BTF section is allowed to break.
        """
        btf_type = self._resolve_symbol_type_from_btf(name)
        if btf_type is None or not descriptor_resolves(btf_type, sections):
            return None
        return btf_type

    @staticmethod
    def _log_unresolvable_curated_types(unresolvable: list[str]) -> None:
        """Report, once, every symbol whose curated type this profile lacks."""
        if not unresolvable:
            return
        logger.debug(
            "%d symbol(s) fell back from their curated type because this "
            "profile defines no such type: %s",
            len(unresolvable),
            ", ".join(sorted(unresolvable)),
        )

    @staticmethod
    def _fwd_descriptor(name: str, *, kflag: bool) -> dict[str, Any]:
        """A reference to a forward-declared type, or void when it has no name.

        Paired with the tombstone loop in `_emit_user_types`, which emits a
        size-0 definition for exactly the named case. The two must agree: a
        reference this returns with a name that loop does not define is a
        dangling reference, and on the pure-BTF path that is a hard error.
        """
        if not name:
            return dict(_VOID_TYPE)
        return {"kind": "union" if kflag else "struct", "name": name}

    def _anon_type_name(self, type_id: int) -> str:
        """Generate a deterministic name for an anonymous struct/union/enum."""
        t = self._btf[type_id]
        h = hashlib.sha1()
        h.update(t.kind.name.encode())
        h.update(t.size.to_bytes(4, "little"))
        for m in t.members:
            h.update(m.name.encode())
            h.update(m.type_id.to_bytes(4, "little"))
            h.update(m.bit_offset.to_bytes(4, "little"))
            h.update(m.bit_size.to_bytes(4, "little"))
        for v in t.values:
            val_bytes = v.value.to_bytes(8, "little", signed=(v.value < 0))
            h.update(v.name.encode())
            h.update(val_bytes)
        return f"unnamed_{h.hexdigest()[:16]}"

    def _typedef_descriptor(
        self, type_id: int, target_id: int, depth: int
    ) -> dict[str, Any]:
        """The descriptor for a TYPEDEF: its own name, or its target's.

        dwarf2json keeps the typedef edge wherever the typedef names an
        aggregate -- `task_struct.alloc_lock` is `spinlock_t`, not `spinlock`,
        even though both exist as user_types -- because Volatility binds its
        extension classes (`kernel_cap_t`, `cpumask_t`, ...) by ISF type name.
        Chasing through would leave those classes unbound. Typedefs over
        scalars, pointers, arrays and enums are chased through as before,
        matching dwarf2json there too: `task_struct.pid` is plain `int`.
        """
        alias = self._typedef_aliases().get(type_id)
        if alias is None:
            return self._make_type_descriptor(target_id, depth + 1)
        resolved = self._btf.resolve_type(target_id)
        kind = "struct" if resolved.kind == BTFKind.STRUCT else "union"
        return {"kind": kind, "name": alias}

    def _make_type_descriptor(
        self, type_id: int, depth: int = 0
    ) -> dict[str, Any]:
        """Recursively build an ISF type descriptor from a BTF type_id."""
        if depth > MAX_RESOLVE_DEPTH:
            return {"kind": "base", "name": "void"}

        if type_id in self._descriptor_cache:
            return self._descriptor_cache[type_id]

        if type_id <= 0 or type_id >= len(self._btf):
            return {"kind": "base", "name": "void"}

        result = self._uncached_descriptor(type_id, self._btf[type_id], depth)
        self._descriptor_cache[type_id] = result
        return result

    def _uncached_descriptor(
        self, type_id: int, t: BTFType, depth: int
    ) -> dict[str, Any]:
        """`_make_type_descriptor`'s answer for in-range *type_id* (= *t*).

        TYPEDEF and the qualifiers resolve through to another type; every
        other kind is built here or by `_leaf_descriptor`.
        """
        if t.kind == BTFKind.TYPEDEF:
            return self._typedef_descriptor(type_id, t.type_id, depth)
        if t.kind in (BTFKind.VOLATILE, BTFKind.CONST,
                       BTFKind.RESTRICT, BTFKind.TYPE_TAG):
            return self._make_type_descriptor(t.type_id, depth + 1)
        if t.kind == BTFKind.PTR:
            subtype = self._make_type_descriptor(t.type_id, depth + 1)
            return {"kind": "pointer", "subtype": subtype}
        if t.kind == BTFKind.ARRAY:
            subtype = self._make_type_descriptor(t.elem_type, depth + 1)
            return {"kind": "array", "subtype": subtype, "count": t.nelems}
        named_kind = _NAMED_DESCRIPTOR_KINDS.get(t.kind)
        if named_kind is not None:
            return {"kind": named_kind, "name": t.name or self._anon_type_name(type_id)}
        return self._leaf_descriptor(t)

    def _leaf_descriptor(self, t: BTFType) -> dict[str, Any]:
        """The descriptor for a kind that refers to no other type.

        A *named* FWD gets a size-0 tombstone from `_emit_user_types`, so
        referring to it by name resolves. A nameless one gets nothing:
        that loop requires a truthy name, and rightly so. A FWD carries
        no members and no size, so unlike an anonymous struct there is no
        content to hash into a stable identity -- every nameless FWD in
        the table would hash alike -- and a per-type_id `__fwd_7` would
        be an entry nothing can ever refer to twice, differing between
        two dumps of the same kernel whenever the BTF ordering does.
        Void is what a nameless forward declaration actually tells us:
        nothing. Emitting the reference without the definition is the one
        option ruled out, because on the pure-BTF path the profile mode
        is `reconstructed` and every dangling reference is a hard
        validation error.
        """
        if t.kind == BTFKind.INT:
            return {"kind": "base", "name": t.name or "int"}
        if t.kind == BTFKind.FLOAT:
            return {"kind": "base", "name": t.name or "float"}
        if t.kind == BTFKind.FWD:
            return self._fwd_descriptor(t.name, kflag=bool(t.kflag))
        if t.kind == BTFKind.FUNC_PROTO:
            return {"kind": "function"}
        return {"kind": "base", "name": "void"}
