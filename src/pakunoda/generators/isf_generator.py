"""Generate a Volatility 3 ISF `TypeStore` from a `BTFTypeTable` and symbols.

`ISFGenerator` is the project's one ISF emitter: the BTF leg and the dwarfdump
donor leg both run through it, so these rules hold for every profile it writes:

- A symbol's type comes from `core.vol3_contract` (the table `known_symbols`
  derives from), resolved against this dump's release, architecture and emitted
  sections; BTF answers only when the contract has nothing usable; never a
  reference to a type the profile does not define (`_symbol_type`).
- ``linux_banner`` carries base64 ``constant_data`` (`_add_banner_constant_data`).
- Every base type's ``endian`` is ``arch.endianness``, and ``pointer`` and the
  ``long`` alias always exist (`required_base_types`).
- A named FWD becomes a size-0 tombstone (`_emit_fwd_tombstones`), and a full
  definition beats a tombstone or stub for one name (`_definition_rank`).
- RESTRICT and TYPE_TAG are chased through like CONST/VOLATILE, and anonymous
  members keep their synthetic names, marked ``anonymous``.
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

#: `MAX_RESOLVE_DEPTH` is re-exported from `core.isf_descriptors`, which owns it so
#: that `isf_validator` can share it without an import cycle.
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

#: `core.vol3_contract.VOID_TYPE` as a plain dict: callers get copies they may
#: rewrite in place, which the read-only original does not allow.
_VOID_TYPE: dict[str, Any] = dict(VOID_TYPE)


def _is_usable_int(value: object) -> TypeGuard[int]:
    """True for a plain non-negative integer, which `bool` is not.

    ISF sections are plain JSON, so a value read back out of one can be any
    type; the alias arithmetic checks it has a number before multiplying.
    """
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


@dataclass(frozen=True)
class SymbolAlias:
    """One synthetic symbol name, carried with the evidence that licensed it.

    An alias claims that two names denote one address, so the emitter records
    `justification` (the in-image facts the address was computed from) and the
    pipeline publishes it into the profile's provenance block. ``type_name`` is
    the `user_types` entry the alias is typed against, carried per record so a
    second alias of a different type cannot inherit it.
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


#: The alias `_emit_vol3_symbol_aliases` proves, spelled once. Linux 6.17 turned
#: `tk_core` from a variable into a macro (commit `22c62b9a84b8`:
#: ``#define tk_core (timekeeper_data[TIMEKEEPER_CORE])``), so the name is absent
#: from kallsyms and BTF by construction.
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

    Lexicographic on (field count, size): a missing field is a hard failure in
    Volatility, while size only strides arrays and an opaque stub may carry the
    full size with no members. Equal ranks keep the incumbent, so the choice
    depends on the type table, not iteration order.
    """
    return (field_count, size)


#: Volatility's 32-bit stacker reads this symbol's *element count*, not its
#: address, to choose a paging layer (`automagic/linux.py`): `LinuxIntelPAE` when
#: ``get_symbol("pkmap_count").type.count`` is 512 or 2048, two-level otherwise.
#: The read is unguarded inside `stack()`, so an untyped or void-typed symbol
#: raises `AttributeError` before any plugin runs; only an ``array`` answers
#: ``.count``. The one spelling of the name, shared by every leg that emits it.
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

#: How much distance between the array's size and the next symbol's address the
#: span derivation tolerates as alignment padding. Zero on both i386 ground
#: truths; kept far below the 2048-byte gap between adjacent candidates, so a
#: padded span is never read as the next larger count, which would select the PAE
#: layer on a two-level kernel.
_PKMAP_SPAN_SLACK = 64


def is_plausible_pkmap_count(count: object) -> bool:
    """Whether *count* is a value ``LAST_PKMAP`` can actually take.

    For a caller adopting another profile's descriptor
    (`donor_data_symbols.carry_donor_pkmap_count`). Rejects ``bool`` and the
    ``0`` tombstone `pkmap_count_descriptor` emits when it derives nothing, so
    "unknown" is never adopted as a derived count.
    """
    return isinstance(count, int) and not isinstance(count, bool) and count in _LAST_PKMAP_VALUES


def _pkmap_count_array(count: int) -> dict[str, Any]:
    """The `pkmap_count` descriptor for *count* elements.

    A fresh dict every call: kind ``array`` over ``int``, which
    `required_base_types` always emits.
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

    Public because not every leg emitting a 32-bit profile is an `ISFGenerator`.
    Evidence in order: the symbol's span in *symbols* (`pkmap_element_count`);
    *btf_type* if it is an array; else a logged ``count`` of 0, which reaches
    Volatility's two-level layer without crashing and is no real ``LAST_PKMAP``.
    Residual risk: an underivable PAE kernel gets the two-level layer. Do not
    call this when *symbols* has no `pkmap_count`.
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
    """``LAST_PKMAP`` derived from `pkmap_count`'s span, or ``None``.

    The distance to the next symbol bounds the array from above. A span that
    matches no candidate within `_PKMAP_SPAN_SLACK` returns ``None`` rather than
    the nearest guess, because a wrong count selects the wrong paging layer.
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

    Without ``pointer`` the automagic layer cannot detect the architecture, and
    a symbol typed ``long unsigned int`` dangles unless it is declared. Shared by
    `ISFGenerator.generate` and the `vmcoreinfo_types` leg. Word-width entries
    follow `ArchDefinition.pointer_size`; every ``endian`` is ``arch.endianness``.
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


# Corruption guard for _derive_nr_cpus_from_btf, not a kernel limit: 8x the
# largest CONFIG_NR_CPUS in the evaluation corpus (8192, also the x86_64 Kconfig
# ceiling), to reject a garbage `cpumask` size.
_MAX_SANE_NR_CPUS = 65536

#: The only two descriptor kinds ISF 6.2.0 allows *inside* a `bitfield`
#: (``type_bitfield.type`` is ``oneOf [type_base, type_enum]``); anything else
#: fails schema validation when Volatility builds the symbol table.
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
    return _definition_rank(len(existing.get("fields", {})), existing.get("size", 0))


def _loses_to(existing_rank: tuple[int, int] | None, field_count: int, size: int) -> bool:
    """Whether a challenger fails to strictly out-rank the incumbent definition.

    `ISFGenerator._emit_user_types` tests it on ``len(t.members)`` (an upper
    bound, since same-named members collapse) to skip hopeless duplicates
    cheaply, then on the fields actually built, so a stored entry never loses
    fields to its replacement.
    """
    return existing_rank is not None and _definition_rank(field_count, size) <= existing_rank


def _bitfield_field(m: BTFMember, field_desc: dict[str, Any], byte_offset: int) -> dict[str, Any]:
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

    Defence for inferred type tables (`research.ResearchTypeTable`): a member
    the schema cannot wrap degrades to a plain field rather than make the
    profile unloadable. *descriptor* is already resolved through TYPEDEF and
    the qualifiers, so ``__u32 x : 3`` arrives as ``base``.
    """
    return descriptor.get("kind") in _BITFIELD_INNER_KINDS


class ISFGenerator:
    """Convert BTF types + symbols to Volatility 3 ISF TypeStore."""

    #: Every alias `_emit_vol3_symbol_aliases` proved on the latest `generate`
    #: call, in emission order (replaced, not appended, per call). Read by the
    #: pipeline after `generate` returns.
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

        It lets symbol typing apply `core.vol3_contract`'s release-scoped
        alternatives (``kallsyms_num_syms`` narrowed at 4.20, ``idt_table``
        changed element type at 5.10, ``tk_core`` stopped being anonymous at
        6.13). Omitted or unparseable, it resolves to
        `version_utils.VERSION_UNAVAILABLE`, which every `KernelRange` contains,
        so every alternative is tried in declaration order.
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
            store.base_type_count,
            store.type_count,
            store.enum_count,
            store.symbol_count,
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

        The alias pass runs last: it reads user_types and enums, and must see
        whether the kernel already spells the alias itself.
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
        names.update(t.name for t in self._btf.types if t.kind == BTFKind.FWD and t.name)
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

        Field descriptors are built before `_emit_typedef_user_types` creates
        the alias entries, so both read this one map: naming a typedef whose
        entry never materialises would leave a dangling reference.
        """
        if self._typedef_alias_cache is None:
            self._typedef_alias_cache = self._compute_typedef_aliases()
        return self._typedef_alias_cache

    def _emit_typedef_user_types(self, store: TypeStore) -> None:
        """Emit TYPEDEF aliases as separate user_types/enum entries.

        For each BTF TYPEDEF that resolves to a STRUCT/UNION, emit the
        typedef name as a user_types entry with the same definition.
        This matches dwarf2json, where both ``atomic`` and ``atomic_t`` appear.
        A typedef over an ENUM/ENUM64 is copied into ``enums`` likewise.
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

    def _copy_typedef_entry(self, section: dict[str, Any], alias: str, resolved: BTFType) -> None:
        """Copy *resolved*'s entry in *section* under the typedef name *alias*."""
        resolved_name = resolved.name or self._anon_type_name(resolved.id)
        source = section.get(resolved_name)
        if source is not None:
            section[alias] = dict(source)

    def _emit_vol3_type_aliases(self, store: TypeStore) -> None:
        """Add aliases for kernel types that Vol3 expects under older names.

        The alias is a deep copy: ``module_sect_attr`` and ``module_sect_attrs``
        are separate types in dwarf2json's output, and a later pass patching
        ``fields`` under one name must not patch the other.
        """
        for alias, source in self._VOL3_TYPE_ALIASES.items():
            if alias not in store.user_types and source in store.user_types:
                store.user_types[alias] = copy.deepcopy(store.user_types[source])

    def _emit_vol3_compat_tombstones(self, store: TypeStore) -> None:
        """Emit a size-0 struct for each build-dependent gate name still absent.

        A ``CONFIG_KALLSYMS=n`` kernel's BTF lacks ``module_sect_attr``, which
        pip Volatility 2.27.0 binds mandatorily (2.27.1+ optionally). Only
        `build_dependent_type_class_names` are stubbed, so ``task_struct`` stays
        gated; runs after the alias pass, so a real definition always wins.
        """
        self.vol3_compat_tombstones = {}
        for name in build_dependent_type_class_names():
            if name in store.user_types:
                continue
            store.user_types[name] = size0_tombstone("struct")
            self.vol3_compat_tombstones[name] = VOL3_COMPAT_TOMBSTONE_REASON

    def _emit_vol3_symbol_aliases(self, store: TypeStore) -> None:
        """Emit synthetic symbol names Vol3 looks up that the kernel does not have.

        Not a rename table: each alias carries in-image proof and declines when
        any part is missing. The one alias is `tk_core`, which `linux.boottime`
        needs on 6.17+, proved from `timekeeper_data`, `tk_data` and the
        config-dependent `timekeeper_ids` enum's `TIMEKEEPER_CORE` index.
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

    def _resolve_symbol_type_from_btf(self, sym_name: str) -> dict[str, Any] | None:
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

        `struct cpumask` is `DECLARE_BITMAP(bits, NR_CPUS)`, so ``sizeof * 8``
        is NR_CPUS rounded up to whole ``unsigned long``s: an upper bound
        (``CONFIG_NR_CPUS=100`` derives 128). ``None`` when BTF has no `cpumask`
        STRUCT or its size fails `_MAX_SANE_NR_CPUS`.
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

        Returns `sym_type` unchanged, with CPU_COUNT_SENTINEL's own count, when
        BTF has no usable `cpumask` struct.
        """
        nr_cpus = self._derive_nr_cpus_from_btf()
        if nr_cpus is None:
            return sym_type
        return {**sym_type, "count": nr_cpus}

    def _pkmap_count_type(self, sections: dict[str, Any]) -> dict[str, Any]:
        """The `pkmap_count` descriptor for this dump, always an ``array``.

        Asked only after `core.vol3_contract` declines. Delegates to
        `pkmap_count_descriptor` with BTF's answer, if it resolves here.
        """
        return pkmap_count_descriptor(
            self._symbols,
            btf_type=self._resolvable_btf_type(PKMAP_COUNT_SYMBOL, sections),
        )

    def _emit_symbols(self, store: TypeStore) -> None:
        """Emit symbols from kallsyms with type descriptors.

        No symbol is typed against a type this profile does not define: the
        contract names types this dump need not carry (`printk_ringbuffer` does
        not exist before 5.10), and such a reference would load and then fail
        inside whichever plugin reads the symbol.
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
            entry["constant_data"] = encode_banner_constant_data(self._banner_bytes)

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

        Contract first, asked with this dump's release, architecture and
        emitted sections so it returns the first spelling this profile can
        satisfy; then the `pkmap_count` rule; then BTF; then void. A
        CPU_COUNT_SENTINEL array count is replaced by the BTF-derived NR_CPUS.
        Names the contract had an applicable answer for but could not satisfy
        are appended to ``unresolvable`` for one aggregated log line.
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

        A fresh dict every call, so two symbols sharing a shape never alias one
        object a caller may rewrite in place.
        """
        name = self._shape_match_name(form.members)
        return None if name is None else {"kind": "struct", "name": name}

    def _shape_match_name(self, members: tuple[str, ...]) -> str | None:
        """The `user_types` key of the one struct carrying every named member.

        ``None`` unless the match is unique: two structs both carrying ``seq``
        and ``timekeeper`` say nothing about which one the symbol points at.
        Candidates are counted by emitted name, not ``type_id``, because BTF can
        carry one anonymous struct twice and `_anon_type_name` hashes both alike.
        Cached, because each search is a full pass over the type table.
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

    def _resolvable_btf_type(self, name: str, sections: dict[str, Any]) -> dict[str, Any] | None:
        """A symbol's BTF type, or ``None`` when it names an undefined type.

        The contract's resolvability guard applied to BTF's answer. Normally
        inert, since every STRUCT, UNION, ENUM and named FWD is emitted, but a
        partially recovered BTF section can break that.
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

    def _typedef_descriptor(self, type_id: int, target_id: int, depth: int) -> dict[str, Any]:
        """The descriptor for a TYPEDEF: its own name, or its target's.

        Like dwarf2json, a typedef over an aggregate keeps its name
        (`task_struct.alloc_lock` is `spinlock_t`), because Volatility binds
        extension classes (`kernel_cap_t`, `cpumask_t`) by ISF type name.
        Typedefs over scalars, pointers, arrays and enums are chased through:
        `task_struct.pid` is plain `int`.
        """
        alias = self._typedef_aliases().get(type_id)
        if alias is None:
            return self._make_type_descriptor(target_id, depth + 1)
        resolved = self._btf.resolve_type(target_id)
        kind = "struct" if resolved.kind == BTFKind.STRUCT else "union"
        return {"kind": kind, "name": alias}

    def _make_type_descriptor(self, type_id: int, depth: int = 0) -> dict[str, Any]:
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

    def _uncached_descriptor(self, type_id: int, t: BTFType, depth: int) -> dict[str, Any]:
        """`_make_type_descriptor`'s answer for in-range *type_id* (= *t*).

        TYPEDEF and the qualifiers resolve through to another type; every
        other kind is built here or by `_leaf_descriptor`.
        """
        if t.kind == BTFKind.TYPEDEF:
            return self._typedef_descriptor(type_id, t.type_id, depth)
        if t.kind in (BTFKind.VOLATILE, BTFKind.CONST, BTFKind.RESTRICT, BTFKind.TYPE_TAG):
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

        A *named* FWD gets a size-0 tombstone from `_emit_user_types`, so a
        reference to it resolves. A nameless FWD becomes void: it has no content
        to hash into a stable name, and a reference without a definition would
        be a dangling reference, a hard error in `reconstructed` mode.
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
