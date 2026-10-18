"""Emit a Volatility 3 ISF profile from a parsed ``module.dwarf`` donor.

`recovery.dwarfdump_profile` reads a Volatility 2 ``module.dwarf`` file into a
DIE graph and deliberately stops there.  This module is the other half: it
turns that graph into the ISF ``user_types``/``enums``/``base_types`` blocks
Volatility 3 loads, and it does so by handing the existing
`generators.isf_generator.ISFGenerator` a `BTFTypeTable` rather than by
writing ISF dicts itself.

Why go through `BTFTypeTable` rather than emit ISF directly
-----------------------------------------------------------
`ISFGenerator` is not a BTF formatter; it is this project's one ISF emitter,
and every rule the project has about ISF lives inside it -- ``linux_banner``
gets ``constant_data``, base types come from `required_base_types` so
``pointer`` and the ``long`` alias exist and every ``endian`` field is
``arch.endianness``, forward declarations become size-0 tombstones, a full
definition beats a tombstone when two entries want one name, and no symbol
leaves typed against a type the same profile does not define.  A second
emitter would have to restate all of that, and the prototype this project
replaced is the evidence for what happens when two paths restate one rule.

So the adapter converts *inward*, to the internal IR, and the ISF-shaped
output has exactly one author.  `research.research_type_table.ResearchTypeTable`
established the pattern by subclassing `BTFTypeTable` for structurally
recovered types; `DwarfTypeTable` is the same trick over a donor file, and
sharing the route is what keeps the pre-BTF legs' output comparable with the
BTF leg's rather than merely similar.

Scoped to Volatility's contract, not to the donor's completeness
----------------------------------------------------------------
`REQUIRED_TYPE_CLASSES` is the load-time contract: the types Volatility's
``linux`` symbol table binds with a non-optional ``set_type_class``, each of
which raises ``ValueError`` inside ``intermed.py`` during symbol-table
construction if the profile omits it -- before any plugin runs.  A size-0
tombstone satisfies that check; absence does not.  The tuple is the *union*
over the supported Volatility builds rather than any one build's list,
because the gate drifts between releases and a profile is emitted once for
readers on all of them; `REQUIRED_TYPE_CLASSES`' own note has the per-build
counts.

`PLUGIN_ROOT_TYPES` is the emission root set, and it is wider.  Loadability
is a floor, not the goal: a name Volatility binds *optionally* still needs a
real layout for the plugin that walks it, and a tombstone there buys a
profile that loads and then finds nothing.

Emitting the donor's other several hundred aggregates would be easy and is
not free: every extra struct is another chance to get a member wrong in a way
no gate is watching, and the BTF leg's defect profile is the standard this
leg is measured against.  So the closure is bounded by *how a type is
reached*, which is the distinction that decides whether its layout matters:

* Reached **by value** -- a member of a required type, an element of an array
  of them, or a member of something itself reached by value -- and the real
  layout is load-bearing, because the enclosing struct's own offsets depend
  on it.  ``task_struct.tasks`` *is* a ``list_head``, and Volatility walks it
  in place.
* Reached **through a pointer**, and a named size-0 tombstone is enough for
  the reference to resolve.  Volatility never dereferences these on the
  ``pslist`` path, and inventing a layout for them would assert offsets this
  leg has no reason to vouch for.

An aggregate reached both ways gets both entries, and `ISFGenerator`'s
deduplication keeps the full one -- the project's stated rule, already
implemented there, so this module does not re-decide it.

The donor's provenance is recorded, and it is not "reconstructed"
-----------------------------------------------------------------
These types came from a file that shipped beside a kernel, not from the image
in hand, so the emitted profile is stamped `PROFILE_MODE_SELECTED`.  That is
what `isf_validator` reads to decide whether a dangling reference is ours to
answer for, and a ``module.dwarf`` written in 2008 carries its own
long-standing dangles.  Claiming them would turn the donor's history into
this leg's error count.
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
#: **Derived, not restated.**  This used to be a hand-maintained literal
#: tuple, and the hand-maintained copy is what went wrong: the gate drifts
#: between Volatility releases, the literal followed one release, and the
#: project pins another.  ``module_sect_attr`` is bound non-optionally at
#: ``symbols/linux/__init__.py:55`` of pip 2.27.0 -- the version
#: ``pyproject.toml`` pins -- and ``optional_set_type_class`` from 2.27.1 on.
#: The literal omitted it, so every i386 donor profile loaded cleanly on the
#: sanctioned 2.28.2 evaluation fork and was refused outright by the pinned
#: build with ``ValueError: Symbol type not in i386 SymbolTable:
#: module_sect_attr``.
#:
#: `core.vol3_contract` already models that drift, as two `TypeRequirement`
#: entries over disjoint build windows, so the fix is to *ask* it rather than
#: to add a 24th literal beside a stale comment.  The same derivation now
#: answers for `generators.vmcoreinfo_types`' own gate, which means the two
#: pre-BTF legs can no longer come to disagree about what "loadable" is.
#:
#: `core.vol3_contract.mandatory_type_class_names` takes the **union** over
#: `core.vol3_contract.SUPPORTED_VOL_BUILDS` -- 24 names, against 24 on pip
#: 2.27.0, 23 on the 2.27.1 and 2.28.2 checkouts and 22 on the 2.10.0 arm64
#: fork -- because a profile is emitted once and read by whichever build the
#: reader has.  Its docstring carries the argument for the union; the short
#: version is that a surplus tombstone costs nothing and a missing one costs
#: the profile.  Order is the contract's declaration order.
REQUIRED_TYPE_CLASSES: tuple[str, ...] = mandatory_type_class_names()

#: The root set the emission closure actually starts from, which is wider than
#: `REQUIRED_TYPE_CLASSES` on purpose.
#:
#: Loadability is a floor, not the goal.  A name Volatility binds with
#: ``optional_set_type_class`` does not refuse the profile when it is missing
#: -- but the plugin that walks it still needs a real layout, and the closure
#: rule that bounds this leg (see `_TypeTableBuilder._emit_aggregate`) emits a
#: *tombstone* for any named aggregate it reaches only through a pointer.  A
#: type that no required type contains by value therefore never got a
#: definition at all, however completely the donor described it.  Measured on
#: the 4.19 i386 donor: ``struct module`` is defined there, twice, at 512
#: bytes, and shipped as a size-0 tombstone -- so ``linux.lsmod`` and
#: ``linux.check_modules`` loaded and found nothing.
#:
#: Naming those types as *roots* fixes it within the existing rule rather than
#: by relaxing it.  A root is visited in `_Mode.VALUE`, which is the mode that
#: produces a full definition, and the pointer bound still applies to
#: everything the roots reach onward -- so the closure stays bounded and the
#: donor's remaining several hundred aggregates stay out.
#:
#: The additions are the ``optional_set_type_class`` names in
#: `core.vol3_contract.TYPE_CLASS_GATE` that a `PLUGIN_CONTRACTS` entry also
#: names as a type it reads, which is the test for "a plugin walks this".
#: Deriving that intersection rather than listing it keeps this set honest
#: when a contract gains a type, and keeps it from quietly becoming "every
#: type the donor has".
PLUGIN_ROOT_TYPES: tuple[str, ...] = plugin_root_type_names()

#: The roots that get a size-0 tombstone when the donor defines no such
#: aggregate, rather than being left out of the profile altogether.
#:
#: `REQUIRED_TYPE_CLASSES` is not enough, and the gap was measured. Volatility
#: has a *second* mandatory ``set_type_class`` gate that runs when a plugin
#: starts instead of when the table loads -- ``NetSymbols.apply``, ten names,
#: `core.vol3_contract.NET_SYMBOLS_TYPE_CLASS_GATE` -- and the CentOS 7 3.10
#: donor carries nine of the ten. The tenth, ``inet6_ifaddr``, was declared as
#: an *optional* root, so `_TypeTableBuilder._declare_root` emitted no key at
#: all for it, and ``linux.sockstat`` against Volatility 2.28.2 died with
#: ``ValueError: Symbol type not in symbol_table_name1 SymbolTable:
#: inet6_ifaddr`` -- on a profile that loads and lists processes correctly.
#:
#: It is also not the whole root set, which is the other half of the measured
#: answer. Thirty-five of the 101 roots are absent from that donor, and
#: tombstoning the other thirty-four would be a regression rather than a fix:
#: Volatility reads ``has_type`` as a *dispatch* signal (``ftrace_ops``,
#: ``ftrace_mod_map``, ``gate_desc``, ``printk_ringbuffer`` and the rest --
#: `core.vol3_contract.raising_type_class_names` lists the call sites), so a
#: tombstone there says "this kernel has one" and sends the plugin into a
#: branch that dereferences an empty struct. And a tombstone claims a *name*,
#: which `ISFGenerator`'s deduplication lets it win from a typedef alias --
#: the ``kernel_cap_t`` regression `_TypeTableBuilder.build` records.
#:
#: So: a key wherever absence *raises*, and nothing wherever absence is an
#: answer Volatility asks for.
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
#: integer.  ``DW_ATE_complex_float`` is included because a size-16 complex is
#: still better described as a float than as an integer, and neither corpus
#: file contains one.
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
#: hold for every leg or the two disagree about the same struct.
#:
#: The prefix is shared; the *suffix* is not, and a field-name diff between
#: this leg's output and the BTF leg's must not assume otherwise.
#: ``parsers.btf.parser`` numbers with a counter over anonymous members alone
#: (0, 1, 2, ...), while `_TypeTableBuilder._member` numbers by position
#: within the struct, so a struct whose first anonymous member is its fifth
#: field yields ``unnamed_field_0`` there and ``unnamed_field_4`` here.  Only
#: the ``startswith`` predicate above is load bearing today, which is why the
#: two have never had to agree -- but the literal lives at
#: ``parsers/btf/parser.py`` as an inline f-string rather than a shared
#: constant, so nothing enforces even the prefix.
_ANON_MEMBER_PREFIX = "unnamed_field_"


class _Mode(Enum):
    """How a type was reached, which is what decides how much of it to emit.

    See the module docstring: the by-value/through-a-pointer distinction is
    the whole scoping rule, and it is a property of the *edge* rather than of
    the type, so it has to travel with the request instead of being stored on
    the type.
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

        Base types are declared first and unconditionally.  There are twelve
        of them in each corpus file, and declaring the lot costs nothing while
        guaranteeing that a name any descriptor reaches for is present -- the
        alternative is discovering at validation time that one integer type
        was only ever reached through an edge this walk pruned.

        *must_exist* is the subset of *roots* that has to end up as a key even
        when the donor defines no such aggregate, so it gets a tombstone; it
        defaults to `TOMBSTONED_IF_ABSENT`, which is every name a *mandatory*
        ``set_type_class`` binds -- the load gate plus ``NetSymbols.apply``'s
        ten, the second gate, which raises when a network plugin starts rather
        than when the table is built.  Every other root is declared only if the
        donor really has it.

        That distinction is not tidiness, it is a measured defect.  A
        tombstone claims a *name*, and `ISFGenerator`'s deduplication prefers
        a full struct definition over a tombstone but a **typedef alias** is
        neither -- so a tombstone beats one.  ``kernel_cap_t`` is a typedef
        over ``kernel_cap_struct`` in the 4.19 i386 donor, and naming it an
        unconditional root turned a correct 8-byte alias into a size-0 entry,
        which took ``linux.capabilities`` from DEGRADED to BROKEN.  The names
        this widening added are all ``optional_set_type_class`` names, and
        Volatility skips those silently when absent, so a tombstone buys them
        nothing and can cost them their real definition.

        The closure the roots produce is then given one pointer hop of relief
        -- `_define_tombstones_the_donor_describes` -- because a tombstone is
        for a type this leg *cannot* describe, not for one it merely did not
        walk to.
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

        `_emit_aggregate`'s pointee rule is what bounds the closure, and it
        has to stay -- the transitive closure of a kernel struct through its
        pointers is the whole kernel. But it over-fires. A size-0 entry is
        Volatility's spelling for "this kernel has no such type", and emitting
        one for a struct the donor describes completely is not a bound, it is
        a wrong answer that looks right: ``StructType`` reports the type as
        present with no members, so a plugin that reaches a field gets
        ``AttributeError: StructType has no attribute: ...`` instead of a
        clean "unsupported for this kernel".

        Measured on the CentOS 7 3.10 donor: 113 of the aggregates the pointer
        bound tombstoned are defined there with a non-zero size, ``struct
        kernel_param`` among them at 32 bytes and 5 members. It is reached
        only through ``module.kp``, so it shipped size-0 and ``linux.lsmod``
        died with ``AttributeError: StructType has no attribute:
        ...kernel_param.name`` on a profile whose ``struct module`` was
        otherwise complete.

        One pass, over a snapshot of the tombstones the root walk produced,
        which is what keeps this a *move* of the bound rather than a removal
        of it: the promoted definitions reach further pointees, and those get
        tombstones that this pass does not revisit. The closure is therefore
        the roots' by-value closure plus exactly one pointer hop expanded by
        value. Iterating to a fixed point would emit every aggregate the donor
        reaches, which is the "every type the donor has" outcome the module
        docstring rules out.

        A name the donor does not define is left alone -- ``audit_context`` is
        an opaque pointer on every donor in the corpus and stays a tombstone,
        which is the honest answer for it.
        """
        for name in tuple(self._fwd_ids):
            ref = self._profile.aggregates.get(name)
            if ref is not None:
                self._type_id(ref, _Mode.VALUE)

    def _declare_root(self, name: str, *, tombstone: bool = True) -> None:
        """Give *name* a full definition, or a tombstone if the donor lacks it.

        The tombstone branch is the 2.6.26 case and it is not a failure: that
        kernel predates ``struct cred`` (2.6.29) and its ``module.c`` never
        included ``idr.h``, so neither type exists to be read.  Volatility
        needs the *key* to exist, not the layout, and a size-0 entry is the
        honest way to say "this kernel has no such type" while still loading.

        ``tombstone=False`` declines even that, leaving the name to whatever
        other route reaches it -- a typedef alias, or an on-demand tombstone
        from `_emit_aggregate` if some member points at it.  `build` explains
        which roots get which and why.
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

        The depth guard is defence rather than a live need: a by-value
        aggregate cycle is impossible in C, and `_emit_aggregate` registers
        its id before descending so the one cycle that *is* legal --
        ``struct list_head`` pointing at itself -- terminates on the memo.
        What the guard covers is a donor file whose type graph is not the one
        C would have produced, which is precisely the input a parser tolerant
        of malformed lines can hand over.

        `MAX_RESOLVE_DEPTH` is shared with `ISFGenerator` but counted
        differently, and the difference is worth stating rather than
        discovering.  `ISFGenerator._make_type_descriptor` takes its depth as
        a parameter and is entered at zero for every field, so its cap bounds
        one field's descriptor chain.  ``self._depth`` here is instance-wide
        and is still raised while `_emit_aggregate` walks its members, so it
        accumulates down the whole by-value nesting -- root struct, member
        struct, its member struct.  The budget is therefore 32 levels of
        nested aggregates, not 32 pointer or typedef hops; no kernel struct
        in either corpus file comes near it, which is why this stays defence.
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

        Both corpus files hold two compile units and emit the same types into
        each, sometimes fully in one and as a bare ``DW_AT_declaration`` in
        the other -- 2.6.26's ``task_struct`` is exactly that.  A member
        pointing at the declaration must reach the definition, so every named
        type is looked up through the profile's by-name index, which
        `dwarfdump_profile._index_by_name` has already resolved to the fullest
        definition.

        The kind is re-checked because ``aggregates`` is one namespace over
        structs *and* unions, and C permits ``struct X`` and ``union X`` to
        coexist.  Silently substituting one for the other would be the worst
        kind of wrong answer: a plausible layout for a different type.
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
        cv-qualifiers.  `ISFGenerator._typedef_descriptor` keeps a typedef
        edge that names an aggregate, and it does so because Volatility binds
        its extension classes by ISF type name: ``cred.cap_effective`` typed
        ``kernel_cap_struct`` leaves ``kernel_cap_t`` unbound even though the
        layout is identical.  Handing that decision to the emitter, which
        already owns it for the BTF leg, is what keeps the two legs' aliases
        the same set.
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

        Three cases collapse into the tombstone: a ``DW_AT_declaration`` with
        no layout to read, a named aggregate reached only through a pointer,
        and -- via `_tombstone`'s own memo -- a second request for either.
        An *anonymous* aggregate is always emitted in full, whichever way it
        was reached, because a tombstone needs a name to be referred to by and
        it has none.

        The pointer case tombstones a type the donor may describe perfectly
        well, and that is not an oversight -- it is what bounds the closure,
        because the transitive closure of a kernel struct through its pointers
        is the whole kernel. But the bound has a failure mode, and it was
        measured: a type that no *root* reaches by value is never requested in
        `_Mode.VALUE` at all, so it is only ever tombstoned. ``struct module``
        is defined twice at 512 bytes in the 4.19 i386 donor and shipped as a
        size-0 entry, so ``linux.lsmod`` loaded and walked nothing.

        The fix is on the other side of the rule: `PLUGIN_ROOT_TYPES` names
        every type a Volatility plugin contract reads, and a root is visited in
        `_Mode.VALUE`. So the bound is unchanged -- a pointee is still a
        tombstone -- and what changed is which types are reached by value at
        all. Widening the rule instead (preferring a definition for any named
        pointee the donor defines) would remove the bound rather than move it.

        The id is registered before the member walk descends.  That is what
        makes ``struct list_head``'s two pointers back to itself terminate,
        and it is the reason this method registers rather than returning an
        entry for `_register` the way its siblings do.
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

        `ISFGenerator._emit_user_types` turns this into a size-0, field-less
        entry -- and skips it outright if a full definition already claimed
        the name, which is the project's deduplication rule and the reason
        this module can emit both without coordinating.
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
        name-transparent member lookup.  Dropping these is on this project's
        list of prototype defects not to repeat.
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

        `BTFMember.bit_offset` is bits from the start of the enclosing
        aggregate, which for a plain member is its byte offset times eight.

        A bitfield needs the DWARF 2/3 conversion, and both corpus files are
        that dialect -- 97 and 274 ``DW_AT_bit_offset`` members, zero
        ``DW_AT_data_bit_offset``.  `DwarfMember.bit_position` does the
        MSB-to-LSB arithmetic; adding the storage unit's byte offset gives the
        total.  `ISFGenerator` then splits that total back into an ISF
        ``offset`` and ``bit_position`` with ``//8`` and ``%8``, which can
        move the offset forward past the storage unit's first byte.  On a
        little-endian target that is the same bit: byte 5 bit 4 and byte 4 bit
        12 name one position.  On a big-endian one it would not be, which is
        why `bit_position` is told the byte order rather than assuming it.

        A bitfield carrying no ``DW_AT_byte_size`` has no storage unit to
        anchor the arithmetic, so it degrades to a plain field at its recorded
        offset.  An approximate field is still readable; a bitfield with an
        invented storage width is a wrong answer that looks right.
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

        The target is resolved in the *caller's* mode rather than forced to
        `_Mode.VALUE`: ``typedef struct foo bar; bar *p;`` reaches ``foo``
        through a pointer and wants the same tombstone a bare ``struct foo *``
        would get.  Treating the alias as a by-value use would silently widen
        the closure on every pointer-to-typedef in the file.
        """
        target = self._type_id(t.target, mode)
        return BTFType(id=self._next_id(), kind=BTFKind.TYPEDEF, name=t.name or "", type_id=target)

    def _pointer_entry(self, t: DwarfType) -> BTFType:
        """A `BTFKind.PTR`, whose pointee is reached in `_Mode.POINTEE`.

        The declared ``DW_AT_byte_size`` is carried through rather than taken
        from the architecture, so the IR reports what the donor said and not
        what the target is assumed to be.  It does not reach the ISF:
        `ISFGenerator._make_type_descriptor` renders a pointer as
        ``{"kind": "pointer", "subtype": ...}`` with no width of its own, and
        the width Volatility strides by comes from the ``pointer`` base type
        that `required_base_types` derives from *arch*.  A donor whose
        pointers disagree with the architecture is therefore invisible in the
        emitted profile, which is precisely why
        `build_dwarfdump_type_store` refuses that pairing up front rather
        than relying on the disagreement being legible downstream.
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

        ``nelems`` is 0 for a flexible array member, which is what
        ``array_count is None`` means and what dwarf2json emits for the same
        declaration -- not a parse failure.  There are 21 such subranges in
        the 2.6.26 file and 93 in the 4.19 one.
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

        `ISFGenerator._emit_enums` reads ``kflag`` as the sign bit and picks
        ``int`` or ``unsigned int`` for the ISF ``base``, both of which
        `required_base_types` declares.  DWARF states no signedness on an
        enumeration, so it is inferred from the constants, which is the only
        evidence the file carries.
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

        `ISFGenerator._emit_btf_base_types` only adds a name
        `required_base_types` has not already claimed, so the architecture's
        widths stay authoritative for ``pointer``, ``long int`` and the rest,
        and this supplies only the spellings the donor uses and the arch table
        does not -- ``sizetype`` and ``long int`` variants among them.

        An unrecognised ``DW_AT_encoding`` is emitted as an unsigned integer
        of the declared size rather than dropped.  The size is the part
        Volatility strides arrays with; the sign bit only affects how a value
        prints.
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
    leg -- the same adapter shape `research.ResearchTypeTable` uses, and for
    the same reason.  Everything the base class offers (``resolve_type``,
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

    ``symbols`` is a name-to-virtual-address map -- a parsed ``System.map``,
    on this leg -- and ``banner_bytes`` the raw ``linux_banner`` bytes, which
    `ISFGenerator` base64-encodes into the ``constant_data`` Volatility scans
    ``.rodata`` for.  ``kernel_release`` lets the symbol-typing contract apply
    its version-scoped alternatives.

    ``roots`` defaults to `PLUGIN_ROOT_TYPES`, not to `REQUIRED_TYPE_CLASSES`:
    the narrower set is what Volatility refuses to *load* without, and a
    profile emitted to that floor loads and then finds nothing wherever a
    plugin walks an optionally-bound type. Narrow it deliberately -- to
    `REQUIRED_TYPE_CLASSES`, say -- only to ask what the load gate alone needs.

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

    A thin wrapper over `build_dwarfdump_type_store`, matching
    `vmcoreinfo_types.synthesize_vmcoreinfo_isf`'s relationship to its own
    store builder so the two pre-BTF legs are called the same way.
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

    A mismatch is a mispaired donor, and it is the one error here worth
    refusing rather than degrading.  Every pointer member would carry the
    donor's width while `required_base_types` declares the architecture's, so
    the profile would load, present plausible offsets, and read the wrong word
    at every dereference -- and nothing downstream is positioned to notice.

    A ``None`` pointer size is not a mismatch: `DwarfProfile.pointer_size`
    reports ``None`` both for a file holding no pointer type and for one whose
    pointers disagree, and neither contradicts *arch* so much as declines to
    speak.  The compiler's own flags go into the message, because ``-m32`` in
    the producer line is the fastest way for an operator to see which side is
    wrong.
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

    `PROFILE_MODE_SELECTED` rather than `PROFILE_MODE_RECONSTRUCTED`, and the
    distinction is load-bearing: `isf_validator` reads the mode to decide
    whether a dangling type reference is Pakunoda's defect or an inherited
    one.  A ``module.dwarf`` from 2008 forward-declares types its single
    translation unit never defines, and stamping this profile as reconstructed
    would book every one of those against this leg.

    The Vol3 compatibility identity comes from `producer_metadata`, which
    exists to be the one definition of that block -- its own docstring records
    that three sites used to spell the name and version out separately and
    that a release left a literal version string behind in two of them.  Only
    the profile mode is overridden here, because that is the one field this
    leg answers differently from every other emission path.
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
