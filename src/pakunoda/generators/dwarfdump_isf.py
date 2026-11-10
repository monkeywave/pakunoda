"""Emit a Volatility 3 ISF profile from a parsed ``module.dwarf`` donor.

`recovery.dwarfdump_profile` reads a Volatility 2 ``module.dwarf`` file into a DIE
graph. This module converts that graph *inward*, into a `BTFTypeTable`, and hands it
to `generators.isf_generator.ISFGenerator`, the project's one ISF emitter, so every
ISF rule has one author and this leg's output stays comparable with the BTF leg's.

The emitted closure is scoped to Volatility's contract, not to the donor's
completeness. `REQUIRED_TYPE_CLASSES` is the load gate; `PLUGIN_ROOT_TYPES`, wider,
is the root set the closure starts from. Every extra struct is another chance to get
a member wrong where no gate is watching, so the closure is bounded by how a type is
reached:

* **By value** (a member, an array element, or a member of something reached by
  value): the real layout is emitted, because the enclosing struct's offsets depend
  on it.
* **Through a pointer**: a named size-0 tombstone is enough for the reference to
  resolve, and this leg does not vouch for offsets nothing reads in place.

An aggregate reached both ways gets both entries, and `ISFGenerator`'s deduplication
keeps the full one.

The types come from a file that shipped beside a kernel, not from the image, so the
profile is stamped `PROFILE_MODE_SELECTED`: `isf_validator` then books the donor's
own dangling references against the donor rather than against this leg.
"""

from __future__ import annotations

import logging
from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_SELECTED,
    pakunoda_provenance,
    producer_metadata,
)
from pakunoda.core.vol3_contract import (
    mandatory_type_class_names,
    plugin_root_type_names,
    raising_type_class_names,
)
from pakunoda.errors import GenerationError
from pakunoda.generators.isf_generator import MAX_RESOLVE_DEPTH, ISFGenerator
from pakunoda.parsers.btf.kinds import (
    BTF_INT_BOOL,
    BTF_INT_CHAR,
    BTF_INT_SIGNED,
    BTFKind,
)
from pakunoda.parsers.btf.parser import BTFEnumValue, BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.dwarfdump_profile import (
    PROVENANCE,
    DwarfDumpFormatError,
    DwarfKind,
    compilation_flags,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.type_store import TypeStore
    from pakunoda.recovery.dwarfdump_profile import (
        DwarfMember,
        DwarfProfile,
        DwarfType,
        TypeRef,
    )

logger = logging.getLogger(__name__)

__all__ = [
    "PLUGIN_ROOT_TYPES",
    "REQUIRED_TYPE_CLASSES",
    "TOMBSTONED_IF_ABSENT",
    "DwarfTypeTable",
    "build_dwarfdump_type_store",
    "generate_dwarfdump_isf",
    "missing_required_types",
]

#: The types Volatility 3's ``linux`` symbol table refuses to be constructed
#: without: the names it binds with a *non-optional* ``set_type_class``.  Each
#: one absent from a loaded ISF reaches ``intermed.py``'s
#: ``raise ValueError(f"Symbol type not in {self.name} SymbolTable: {name}")``
#: during symbol-table construction, and therefore before any plugin runs.  A
#: size-0 tombstone satisfies the check; absence does not.
#:
#: Derived from `core.vol3_contract.mandatory_type_class_names`: the **union** over
#: `core.vol3_contract.SUPPORTED_VOL_BUILDS`, because the gate drifts between
#: Volatility releases (``module_sect_attr`` is mandatory on pip 2.27.0 and optional
#: from 2.27.1) and a profile is emitted once for readers on any of them. Order is
#: the contract's declaration order.
REQUIRED_TYPE_CLASSES: tuple[str, ...] = mandatory_type_class_names()

#: The root set the emission closure actually starts from, which is wider than
#: `REQUIRED_TYPE_CLASSES` on purpose.
#:
#: Loadability is a floor, not the goal. A type bound by ``optional_set_type_class``
#: does not refuse the profile when missing, but the plugin that walks it needs a
#: real layout, and a type reached only through pointers would otherwise ship as a
#: tombstone (``struct module``, which ``linux.lsmod`` walks). A root is visited in
#: `_Mode.VALUE`, so it gets a full definition while the pointer bound still applies
#: to everything it reaches. Derived by `core.vol3_contract.plugin_root_type_names`:
#: the load gate plus every type (each alternative spelling) a plugin contract
#: reads, so the set cannot grow into "every donor type".
PLUGIN_ROOT_TYPES: tuple[str, ...] = plugin_root_type_names()

#: The roots that get a size-0 tombstone when the donor defines no such
#: aggregate, rather than being left out of the profile altogether.
#:
#: Every name a *mandatory* ``set_type_class`` binds: the load gate plus the second
#: gate ``NetSymbols.apply`` runs when a network plugin starts
#: (`core.vol3_contract.NET_SYMBOLS_TYPE_CLASS_GATE`); see
#: `core.vol3_contract.raising_type_class_names`. Other roots get no tombstone,
#: because Volatility reads ``has_type`` as a dispatch signal (``ftrace_ops``,
#: ``printk_ringbuffer``, ...) and a tombstone could displace a typedef alias of the
#: same name. So: a key wherever absence raises, nothing where absence is an answer.
TOMBSTONED_IF_ABSENT: tuple[str, ...] = raising_type_class_names()

#: `BTFKind.VOID`, which `BTFTypeTable` requires at index 0 and which
#: `ISFGenerator._make_type_descriptor` renders as ``{"kind": "base", "name":
#: "void"}``.  Every reference this module cannot answer lands here rather
#: than dangling.
_VOID_ID = 0

#: ``DW_AT_encoding`` to BTF ``INT`` encoding flags.  BTF spells signedness,
#: character-ness and boolean-ness as three independent bits over one integer
#: kind, which is exactly the distinction `ISFGenerator._emit_btf_base_types`
#: turns back into an ISF ``kind`` of ``int``/``char``/``bool``.
_DWARF_INT_ENCODINGS: Mapping[str, int] = {
    "DW_ATE_signed": BTF_INT_SIGNED,
    "DW_ATE_unsigned": 0,
    "DW_ATE_signed_char": BTF_INT_SIGNED | BTF_INT_CHAR,
    "DW_ATE_unsigned_char": BTF_INT_CHAR,
    "DW_ATE_boolean": BTF_INT_BOOL,
    "DW_ATE_address": 0,
}

#: ``DW_AT_encoding`` values that make a base type a float rather than an
#: integer.  ``DW_ATE_complex_float`` is included because a complex value is
#: better described as a float than as an integer.
_DWARF_FLOAT_ENCODINGS = frozenset({"DW_ATE_float", "DW_ATE_complex_float"})

#: The one ``DwarfKind.OTHER`` tag worth a BTF entry of its own.  ISF spells a
#: function pointer's pointee ``{"kind": "function"}``, which
#: `ISFGenerator._make_type_descriptor` produces for `BTFKind.FUNC_PROTO`.
_SUBROUTINE_TAG = "DW_TAG_subroutine_type"

#: `DwarfKind`s whose layout is their target's, so the adapter emits nothing
#: for them and returns the target's id.  `ISFGenerator` chases exactly these
#: through when building a descriptor, so emitting BTF ``CONST``/``VOLATILE``/
#: ``RESTRICT`` entries would produce an identical ISF from more entries.
#: ``TYPEDEF`` is *not* here -- see `_TypeTableBuilder._emit`.
_TRANSPARENT_KINDS = frozenset({DwarfKind.CONST, DwarfKind.VOLATILE, DwarfKind.RESTRICT})

#: Name given to an anonymous struct or union member.  Shares the BTF parser's
#: ``unnamed_field_`` prefix on purpose: `init_task` treats a member whose name
#: starts with ``unnamed`` as one it must not match on, and that test has to
#: hold for every leg or the two disagree about the same struct. Only the prefix
#: is shared: `parsers.btf.parser` numbers anonymous members with their own
#: counter, while `_TypeTableBuilder._member` numbers by field position, so the
#: suffixes of the two legs differ.
_ANON_MEMBER_PREFIX = "unnamed_field_"


class _Mode(Enum):
    """How a type was reached, which is what decides how much of it to emit.

    The by-value/through-a-pointer distinction (see the module docstring) is a
    property of the *edge*, not of the type, so it travels with each request.
    """

    #: A member, an array element, or the target of a typedef reached by
    #: value.  An aggregate here gets its real layout.
    VALUE = "value"

    #: A pointer's pointee.  A *named* aggregate here gets a size-0 tombstone.
    POINTEE = "pointee"


class _TypeTableBuilder:
    """Builds the `BTFType` list for the closure of a root set over a profile.

    One instance per table.  The list it returns satisfies `BTFTypeTable`'s
    standing requirement that a type's ``id`` equal its index, which is why
    ids are allocated by appending and never assigned up front.
    """

    def __init__(self, profile: DwarfProfile, *, little_endian: bool) -> None:
        self._profile = profile
        self._little_endian = little_endian
        self._types: list[BTFType] = [BTFType(id=_VOID_ID, kind=BTFKind.VOID, name="")]
        self._ids: dict[tuple[TypeRef, _Mode], int] = {}
        self._fwd_ids: dict[str, int] = {}
        self._depth = 0

    def build(
        self,
        roots: Sequence[str],
        must_exist: Sequence[str] = TOMBSTONED_IF_ABSENT,
    ) -> list[BTFType]:
        """Every `BTFType` needed to define *roots* and resolve their members.

        Base types are declared first, so every one is present even if the walk
        pruned its edge. *must_exist* roots get a tombstone when the donor lacks
        them; other roots are declared only if the donor has them, because a
        tombstone beats a typedef alias of the same name in `ISFGenerator`'s
        deduplication (``kernel_cap_t``). Then
        `_define_tombstones_the_donor_describes` expands one pointer hop.
        """
        wanted_even_if_absent = frozenset(must_exist)
        for ref in self._profile.base_types.values():
            self._type_id(ref, _Mode.VALUE)
        for name in roots:
            self._declare_root(name, tombstone=name in wanted_even_if_absent)
        self._define_tombstones_the_donor_describes()
        return self._types

    def _define_tombstones_the_donor_describes(self) -> None:
        """Give the closure's boundary its real layout where the donor has one.

        A size-0 entry for a struct the donor fully describes makes a plugin
        reaching its fields fail. One pass over a snapshot of the tombstones, so
        the closure grows by exactly one pointer hop and stays bounded.
        """
        for name in tuple(self._fwd_ids):
            ref = self._profile.aggregates.get(name)
            if ref is not None:
                self._type_id(ref, _Mode.VALUE)

    def _declare_root(self, name: str, *, tombstone: bool = True) -> None:
        """Give *name* a full definition, or a tombstone if the donor lacks it.

        A missing aggregate is not a failure (2.6.26 predates ``struct cred``):
        Volatility needs the *key*, not the layout. ``tombstone=False`` declines
        even that, leaving the name to any other route that reaches it.
        """
        ref = self._profile.aggregates.get(name)
        if ref is None:
            if not tombstone:
                logger.debug(
                    "donor defines no aggregate %r and it is not load-gated; "
                    "leaving the name to any other route that reaches it",
                    name,
                )
                return
            logger.debug("donor defines no %r; emitting a size-0 tombstone", name)
            self._tombstone(name)
            return
        self._type_id(ref, _Mode.VALUE)

    # --- id allocation -------------------------------------------------------

    def _type_id(self, ref: TypeRef | None, mode: _Mode) -> int:
        """The BTF id for the type *ref* names, allocating it on first sight.

        ``None`` in -- an absent ``DW_AT_type``, which is how DWARF spells
        ``void`` -- yields `_VOID_ID`, so a caller can hand over a member's
        type reference without a special case.

        The depth guard is defence against a malformed donor graph: a by-value
        cycle is impossible in C, and `_emit_aggregate` registers its id before
        descending, so ``list_head``'s self-pointers terminate on the memo.
        Unlike `ISFGenerator._make_type_descriptor`, ``self._depth`` is
        instance-wide and accumulates down by-value nesting, so
        `MAX_RESOLVE_DEPTH` here bounds nested aggregates, not pointer or
        typedef hops.
        """
        resolved = self._profile.resolve(ref)
        if resolved is None:
            return _VOID_ID
        canonical = self._canonical(resolved)
        key = (canonical.ref, mode)
        if (existing := self._ids.get(key)) is not None:
            return existing
        if self._depth > MAX_RESOLVE_DEPTH:
            logger.debug("type chain at %s exceeded depth %d", key, MAX_RESOLVE_DEPTH)
            return _VOID_ID
        self._depth += 1
        try:
            allocated = self._emit(canonical, key, mode)
        finally:
            self._depth -= 1
        self._ids[key] = allocated
        return allocated

    def _canonical(self, t: DwarfType) -> DwarfType:
        """The best definition of *t*'s name, which may live in another CU.

        A donor can define a type fully in one compile unit and only as a
        ``DW_AT_declaration`` in another, so every named type is looked up through
        the profile's by-name index, which `dwarfdump_profile._index_by_name`
        resolved to the fullest definition. The kind is re-checked because
        ``aggregates`` holds structs *and* unions, and ``struct X`` and ``union X``
        may coexist: substituting one would give a plausible wrong layout.
        """
        index = self._name_index(t.kind)
        if t.name is None or index is None:
            return t
        best = self._profile.resolve(index.get(t.name))
        return t if best is None or best.kind is not t.kind else best

    def _name_index(self, kind: DwarfKind) -> Mapping[str, TypeRef] | None:
        """The profile's by-name index for *kind*, or ``None`` if it has none.

        Pointers, arrays and qualifiers are unnamed or named only by
        construction, so there is nothing to canonicalise for them.
        """
        if kind in (DwarfKind.STRUCT, DwarfKind.UNION):
            return self._profile.aggregates
        if kind is DwarfKind.ENUM:
            return self._profile.enums
        if kind is DwarfKind.BASE:
            return self._profile.base_types
        return None

    def _register(self, key: tuple[TypeRef, _Mode], entry: BTFType) -> int:
        """Append *entry* and record its id under *key*."""
        self._types.append(entry)
        self._ids[key] = entry.id
        return entry.id

    def _next_id(self) -> int:
        """The id the next appended entry will carry.

        Called only after every recursive descent an entry needs has already
        completed, because a descent appends and would otherwise make this id
        collide with a child's.
        """
        return len(self._types)

    # --- per-kind emission ---------------------------------------------------

    def _emit(self, t: DwarfType, key: tuple[TypeRef, _Mode], mode: _Mode) -> int:
        """Allocate whatever *t* needs, dispatching on its DWARF kind.

        ``TYPEDEF`` is emitted rather than chased through, unlike the
        cv-qualifiers: `ISFGenerator._typedef_descriptor` keeps a typedef edge
        that names an aggregate, because Volatility binds extension classes
        (``kernel_cap_t``) by ISF type name. Leaving that decision to the emitter
        keeps this leg's aliases the same as the BTF leg's.
        """
        if t.kind in (DwarfKind.STRUCT, DwarfKind.UNION):
            return self._emit_aggregate(t, key, mode)
        if t.kind in _TRANSPARENT_KINDS:
            return self._type_id(t.target, mode)
        if t.kind is DwarfKind.TYPEDEF:
            return self._register(key, self._typedef_entry(t, mode))
        if t.kind is DwarfKind.POINTER:
            return self._register(key, self._pointer_entry(t))
        if t.kind is DwarfKind.ARRAY:
            return self._register(key, self._array_entry(t, mode))
        if t.kind is DwarfKind.ENUM:
            return self._register(key, self._enum_entry(t))
        if t.kind is DwarfKind.BASE:
            return self._register(key, self._base_entry(t))
        if t.tag == _SUBROUTINE_TAG:
            return self._register(key, self._func_proto_entry())
        logger.debug("no BTF equivalent for %s at %s; typing it void", t.tag, t.ref)
        return _VOID_ID

    def _emit_aggregate(self, t: DwarfType, key: tuple[TypeRef, _Mode], mode: _Mode) -> int:
        """A full struct/union definition, or a named tombstone.

        A *named* aggregate becomes a tombstone when it is a bare
        ``DW_AT_declaration`` or is reached through a pointer (`_tombstone`
        memoises repeats). An anonymous one is always emitted in full, since a
        tombstone needs a name. The pointer case bounds the closure; types a
        plugin walks are reached by value through `PLUGIN_ROOT_TYPES` instead.

        The id is registered before the member walk descends, which is what makes
        ``struct list_head``'s self-pointers terminate.
        """
        if t.name and (t.is_declaration or mode is _Mode.POINTEE):
            return self._tombstone(t.name, union=t.kind is DwarfKind.UNION)
        entry = BTFType(
            id=self._next_id(),
            kind=BTFKind.STRUCT if t.kind is DwarfKind.STRUCT else BTFKind.UNION,
            name=t.name or "",
            size=t.byte_size or 0,
        )
        type_id = self._register(key, entry)
        entry.members.extend(self._member(m, index) for index, m in enumerate(t.members))
        return type_id

    def _tombstone(self, name: str, *, union: bool = False) -> int:
        """A named `BTFKind.FWD`, allocated once per name.

        `ISFGenerator._emit_user_types` emits it as a size-0, field-less entry
        unless a full definition claims the name.
        """
        if (existing := self._fwd_ids.get(name)) is not None:
            return existing
        entry = BTFType(id=self._next_id(), kind=BTFKind.FWD, name=name, kflag=int(union))
        self._types.append(entry)
        self._fwd_ids[name] = entry.id
        return entry.id

    def _member(self, m: DwarfMember, index: int) -> BTFMember:
        """One struct or union member, in `BTFMember`'s vocabulary.

        An anonymous member keeps its type reference and gains a positional
        name, so the unnamed aggregate it points at is emitted and
        `ISFGenerator` marks the field ``anonymous`` for Volatility's
        name-transparent member lookup.
        """
        bit_offset, bit_size = self._member_position(m)
        return BTFMember(
            name=m.name or f"{_ANON_MEMBER_PREFIX}{index}",
            type_id=self._type_id(m.type_ref, _Mode.VALUE),
            bit_offset=bit_offset,
            bit_size=bit_size,
            is_anonymous=m.is_anonymous,
        )

    def _member_position(self, m: DwarfMember) -> tuple[int, int]:
        """``(bit_offset, bit_size)`` as `BTFMember` counts them.

        Bits from the start of the enclosing aggregate. A bitfield adds
        `DwarfMember.bit_position` (DWARF 2/3 ``DW_AT_bit_offset``, converted with
        the target's byte order) to its storage unit's offset; one with no
        ``DW_AT_byte_size`` degrades to a plain field.
        """
        if not m.is_bitfield:
            return m.offset * 8, 0
        try:
            position = m.bit_position(little_endian=self._little_endian)
        except DwarfDumpFormatError:
            logger.debug(
                "bitfield %r has no storage size; emitting it as a plain field",
                m.name,
            )
            return m.offset * 8, 0
        return m.offset * 8 + position, m.bit_size or 0

    def _typedef_entry(self, t: DwarfType, mode: _Mode) -> BTFType:
        """A `BTFKind.TYPEDEF` over its target.

        The target is resolved in the *caller's* mode: ``bar *p`` for
        ``typedef struct foo bar`` must tombstone ``foo`` just as ``struct foo *``
        would, or every pointer-to-typedef would widen the closure.
        """
        target = self._type_id(t.target, mode)
        return BTFType(id=self._next_id(), kind=BTFKind.TYPEDEF, name=t.name or "", type_id=target)

    def _pointer_entry(self, t: DwarfType) -> BTFType:
        """A `BTFKind.PTR`, whose pointee is reached in `_Mode.POINTEE`.

        The donor's ``DW_AT_byte_size`` is kept in the IR but never reaches the
        ISF, whose pointer width comes from *arch*; hence
        `build_dwarfdump_type_store` refuses a width mismatch up front.
        """
        pointee = self._type_id(t.target, _Mode.POINTEE)
        return BTFType(
            id=self._next_id(),
            kind=BTFKind.PTR,
            name="",
            size=t.byte_size or 0,
            type_id=pointee,
        )

    def _array_entry(self, t: DwarfType, mode: _Mode) -> BTFType:
        """A `BTFKind.ARRAY`, preserving how the array itself was reached.

        ``nelems`` is 0 for a flexible array member (``array_count is None``),
        which is what dwarf2json emits for the same declaration.
        """
        element = self._type_id(t.target, mode)
        return BTFType(
            id=self._next_id(),
            kind=BTFKind.ARRAY,
            name="",
            elem_type=element,
            nelems=t.array_count or 0,
        )

    def _enum_entry(self, t: DwarfType) -> BTFType:
        """A `BTFKind.ENUM`, signed if any enumerator is negative.

        DWARF states no signedness on an enumeration, so it is inferred from the
        constants. `ISFGenerator._emit_enums` reads ``kflag`` as the sign bit.
        """
        signed = any(v.value < 0 for v in t.enumerators)
        return BTFType(
            id=self._next_id(),
            kind=BTFKind.ENUM,
            name=t.name or "",
            size=t.byte_size or 0,
            kflag=int(signed),
            values=[BTFEnumValue(name=v.name, value=v.value) for v in t.enumerators],
        )

    def _func_proto_entry(self) -> BTFType:
        """An anonymous `BTFKind.FUNC_PROTO` for a ``DW_TAG_subroutine_type``."""
        return BTFType(id=self._next_id(), kind=BTFKind.FUNC_PROTO, name="")

    def _float_entry(self, name: str, size: int) -> BTFType:
        """A `BTFKind.FLOAT` of *size* bytes."""
        return BTFType(
            id=self._next_id(),
            kind=BTFKind.FLOAT,
            name=name,
            size=size,
            bits=size * 8,
        )

    def _base_entry(self, t: DwarfType) -> BTFType:
        """A `BTFKind.INT` or `BTFKind.FLOAT` for a DWARF base type.

        `ISFGenerator._emit_btf_base_types` adds only names
        `required_base_types` has not claimed, so the architecture's widths stay
        authoritative and this supplies only the donor's extra spellings. An
        unrecognised ``DW_AT_encoding`` becomes an unsigned integer of the
        declared size: the size is what Volatility strides by.
        """
        size = t.byte_size or 0
        if t.encoding in _DWARF_FLOAT_ENCODINGS:
            return self._float_entry(t.name or "", size)
        encoding = _DWARF_INT_ENCODINGS.get(t.encoding or "")
        if encoding is None:
            logger.debug("unknown DW_AT_encoding %r on %r", t.encoding, t.name)
        return BTFType(
            id=self._next_id(),
            kind=BTFKind.INT,
            name=t.name or "",
            size=size,
            encoding=encoding or 0,
            bits=size * 8,
        )


class DwarfTypeTable(BTFTypeTable):
    """A donor `DwarfProfile` presented as the internal BTF type IR.

    Subclasses `BTFTypeTable` so `ISFGenerator` needs no knowledge of this
    leg, as `research.ResearchTypeTable` does.  Everything the base class offers (``resolve_type``,
    ``get_by_name``, the ``structs``/``unions``/``enums`` views, positional
    indexing) comes along, because the type list this builds keeps a type's
    ``id`` equal to its index.
    """

    def __init__(
        self,
        profile: DwarfProfile,
        *,
        roots: Sequence[str] = PLUGIN_ROOT_TYPES,
        little_endian: bool = True,
    ) -> None:
        builder = _TypeTableBuilder(profile, little_endian=little_endian)
        super().__init__(builder.build(roots))
        self.profile = profile


def build_dwarfdump_type_store(
    profile: DwarfProfile,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int] | None = None,
    banner_bytes: bytes | None = None,
    kernel_release: str | None = None,
    roots: Sequence[str] = PLUGIN_ROOT_TYPES,
) -> TypeStore:
    """An ISF `TypeStore` for *profile*, emitted for *arch*.

    ``symbols`` maps names to virtual addresses (a parsed ``System.map``);
    ``banner_bytes`` become ``linux_banner.constant_data``; ``kernel_release``
    scopes the symbol-typing contract. Narrow ``roots`` to `REQUIRED_TYPE_CLASSES`
    only to ask what the load gate alone needs.

    Raises:
        GenerationError: if the donor's pointer width contradicts *arch*.
    """
    _refuse_width_mismatch(profile, arch)
    table = DwarfTypeTable(
        profile,
        roots=roots,
        little_endian=arch.endianness is Endianness.LITTLE,
    )
    store = ISFGenerator(
        table,
        arch,
        symbols=dict(symbols) if symbols else None,
        banner_bytes=banner_bytes,
        kernel_release=kernel_release,
    ).generate()
    _stamp_donor_provenance(store)
    return store


def generate_dwarfdump_isf(
    profile: DwarfProfile,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int] | None = None,
    banner_bytes: bytes | None = None,
    kernel_release: str | None = None,
    roots: Sequence[str] = PLUGIN_ROOT_TYPES,
) -> dict[str, Any]:
    """The emitted ISF document, for callers that want only the JSON dict.

    A thin wrapper over `build_dwarfdump_type_store`, mirroring
    `vmcoreinfo_types.synthesize_vmcoreinfo_isf`.
    """
    return build_dwarfdump_type_store(
        profile,
        arch,
        symbols=symbols,
        banner_bytes=banner_bytes,
        kernel_release=kernel_release,
        roots=roots,
    ).to_isf_dict()


def missing_required_types(
    store: TypeStore, roots: Sequence[str] = REQUIRED_TYPE_CLASSES
) -> tuple[str, ...]:
    """Which of *roots* the emitted profile has no ``user_types`` entry for.

    The question Volatility asks during symbol-table construction, asked
    before handing the profile over.  ``()`` is the only acceptable answer:
    each name here is one ``ValueError`` inside ``intermed.py``, raised before
    any plugin runs, and a size-0 tombstone counts as present.
    """
    return tuple(name for name in roots if name not in store.user_types)


def _refuse_width_mismatch(profile: DwarfProfile, arch: ArchDefinition) -> None:
    """Refuse a donor whose pointer width contradicts *arch*.

    A mismatch is a mispaired donor: pointer members would carry the donor's
    width while `required_base_types` declares the architecture's, so the
    profile would load and read the wrong word at every dereference. ``None``
    (no pointer type, or inconsistent ones) declines to speak and is accepted.
    The producer's compile flags (``-m32``) go into the error message.
    """
    donor_width = profile.pointer_size
    if donor_width is None:
        logger.debug("donor states no single pointer width; trusting %s", arch.name)
        return
    if donor_width == arch.pointer_size:
        return
    raise GenerationError(
        f"donor module.dwarf has {donor_width}-byte pointers but "
        f"{arch.name} has {arch.pointer_size}; producer flags "
        f"{list(compilation_flags(profile))}"
    )


def _stamp_donor_provenance(store: TypeStore) -> None:
    """Record that these types were read from a donor file, not from the image.

    `PROFILE_MODE_SELECTED` rather than `PROFILE_MODE_RECONSTRUCTED`:
    `isf_validator` reads the mode to decide whether a dangling type reference
    is Pakunoda's defect or one the donor file carries. The rest of the producer
    block comes from `producer_metadata`; only the profile mode differs.
    """
    producer = producer_metadata()
    producer[PAKUNODA_PROVENANCE_KEY] = pakunoda_provenance(PROFILE_MODE_SELECTED)
    store.metadata = {
        "producer": producer,
        # ``kind`` is closed by the schema to ``dwarf|symtab|system-map``, so
        # the donor is named in ``name``, exactly as the vmcoreinfo leg names
        # its own source.
        "linux": {
            "symbols": [{"kind": "system-map", "name": "System.map"}],
            "types": [{"kind": "dwarf", "name": PROVENANCE}],
        },
    }
