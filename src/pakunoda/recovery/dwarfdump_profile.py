"""Parse a Volatility 2 ``module.dwarf`` -- dwarfdump ASCII -- into a typed IR.

A pre-BTF kernel publishes no type metadata a memory image can be asked for,
but the Volatility 2 era left behind a per-kernel artefact that carries the
same information in text: ``tools/linux/module.dwarf``, the ``dwarfdump -di``
rendering of a one-translation-unit kernel module compiled against that
kernel's headers.  Where such a file exists for the kernel in an image, it is
ground truth for every struct layout Volatility 3 needs, and it needs only to
be read.

This module reads it and stops there.  It produces a `DwarfProfile` -- a DIE
graph with names, sizes, member offsets and enumerator values -- and emits no
ISF.  Turning the IR into ISF ``user_types``/``enums``/``base_types`` is a
separate concern with separate failure modes, and keeping the two apart is
what lets the parser be tested against measured offsets rather than against a
downstream schema.

Two dwarfdump dialects, and why the parser does not branch on them
------------------------------------------------------------------
The corpus contains both renderings, and they disagree about more than one
thing at once.  A gcc-4.1-era dump (Debian 2.6.26, i386) writes every number
in decimal and spells a member location as a DWARF expression::

    <1><9575><DW_TAG_structure_type> DW_AT_name<task_struct> DW_AT_byte_size<1052>
    <2><9588><DW_TAG_member> DW_AT_name<state> DW_AT_data_member_location<DW_OP_plus_uconst 0>

A gcc-8-era dump (Debian 4.19, i686) writes DIE offsets, type references and
``DW_AT_byte_size`` in hex, drops the expression wrapper, and adds
``DW_AT_alignment`` and ``DW_AT_decl_column``::

    <1><0x1141><DW_TAG_structure_type> DW_AT_name<task_struct> DW_AT_byte_size<0x00001780>
    <2><0x1151><DW_TAG_member> DW_AT_name<state> DW_AT_data_member_location<0>

`detect_dialect` names which of the two a file uses, and the IR reports it,
because an operator debugging a bad profile wants to know.  The parser itself
does **not** branch on the answer: `_parse_int` accepts either rendering at
every site, so a mixed or third dialect is read correctly rather than
misread.  That matters, because the two files are not cleanly "decimal" and
"hex" -- the 4.19 dump renders ``DW_AT_byte_size`` in hex but
``DW_AT_data_member_location`` in decimal.  A parser that trusted a
file-level dialect label to decide a radix would read every 4.19 member
offset above ``0x9`` wrong.

Four traps the corpus actually contains
---------------------------------------
*DIE offsets are per-CU and they collide.*  Both files hold two compile units
(``module.c`` and ``module.mod.c``), and dwarfdump restarts the offset column
at each one: the 4.19 file has a ``<1><0xde5>`` in CU 1 even though CU 1
begins at file offset ``0x24997``.  A type identity is therefore a `TypeRef`
-- a ``(cu_index, die_offset)`` pair -- and never a bare offset.  Keying a
type map on the offset alone silently merges unrelated types.

*References are zero-padded and definitions are not.*  The 4.19 file declares
an array at ``<1><0xbfc4>`` and refers to it as ``DW_AT_type<<0x0000bfc4>>``.
The two strings differ, so offsets are compared as integers.

*dwarfdump glosses some values with a signed re-reading.*  A one-byte member
location of 128 prints as ``DW_AT_data_member_location<128 (-128)>``.  The
unsigned reading is the true one; `_parse_int` takes the first token and
discards the parenthesised gloss.  Believing the gloss would place every such
member at a negative offset.

*The same type appears in both CUs, sometimes only as a forward declaration.*
``task_struct`` is fully defined in CU 0 of both files and appears again in
CU 1 -- fully in the 4.19 file, as a bare ``DW_AT_declaration`` in the 2.6.26
one.  `_index_by_name` therefore ignores declarations outright and, among
real definitions, keeps the one carrying the most members, breaking ties on
``(cu_index, die_offset)`` so the choice is deterministic.

What the parser refuses
-----------------------
Every malformed-input path raises `DwarfDumpFormatError`, a `ParseError`, so a
caller can degrade rather than crash: a file with no compile unit, a DIE line
whose depth or offset will not parse, and an attribute whose value should be
numeric and is not.  Nothing here reads a memory image, so no bounds error
arises; the binary-read `TruncatedDataError` convention does not apply.

Absence is data, not failure.  The 2.6.26 file is missing two of the types
Volatility 3 requires -- ``cred``, which the kernel only grew in 2.6.29, and
``idr``, which that era's ``module.c`` simply never included -- and the
parser reports them missing via `DwarfProfile.missing_aggregates` rather than
refusing the file.  Synthesising tombstones for them is the emitter's job.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING, NamedTuple

from pakunoda.errors import ParseError

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence
    from pathlib import Path

logger = logging.getLogger(__name__)

#: Provenance tag, matching the convention of the other recoveries in this
#: package (``system_map.PROVENANCE``, ``kernel_tables.PROVENANCE``).  Unlike
#: those, this one names a donor *file* rather than a carve of the image, and
#: an emitter should propagate it so a reader of the profile can tell that a
#: layout came from a Volatility 2 artefact and not from the dump.
PROVENANCE = "dwarfdump module.dwarf"

#: The types Volatility 3 cannot run a Linux plugin without.  Used only by
#: `DwarfProfile.missing_aggregates` as a default question; the parser never
#: gates on it.  Measured: the 4.19 i686 file supplies all five, the 2.6.26
#: i386 file supplies three and is missing ``cred`` and ``idr``.
VOLATILITY3_REQUIRED_AGGREGATES: tuple[str, ...] = (
    "task_struct",
    "mm_struct",
    "list_head",
    "cred",
    "idr",
)

# A DIE header line: depth, offset, an optional "+len" the compile-unit line
# carries, then the tag.  Everything after the tag is the attribute run.
_DIE_LINE = re.compile(
    r"^<(?P<depth>\d+)><(?P<offset>0[xX][0-9a-fA-F]+|\d+)(?:\+\S+)?><(?P<tag>DW_TAG_\w+)>(?P<attrs>.*)$"
)

#: Start of an attribute.  The value is delimited by angle brackets that
#: nest -- ``DW_AT_type<<0x1d>>`` -- so the closing bracket is found by
#: counting rather than by a lazy regex, which would stop at the inner ``>``.
_ATTR_START = re.compile(r"DW_AT_(?P<name>\w+)<")

#: dwarfdump wraps a pre-DWARF-4 member location in a one-op expression.
_LOCATION_OPCODE = "DW_OP_plus_uconst"


class DwarfDumpFormatError(ParseError):
    """A ``module.dwarf`` file is not readable as dwarfdump ASCII.

    A `ParseError` because the disposition is the recoverable one: a caller
    handed a wrong or truncated donor file should say so and fall back to
    another source of layouts, not abort the run.  The message names the
    offending line so an operator can look at it.
    """


class DwarfDialect(Enum):
    """Which numeric rendering a dwarfdump file uses for DIE offsets.

    Informational: `parse_dwarfdump` records it and reads either rendering
    regardless.  See the module docstring for why the parser must not use it
    to pick a radix.
    """

    #: gcc-4.x-era dwarfdump: every number decimal, member locations wrapped
    #: in ``DW_OP_plus_uconst``.
    DECIMAL = "decimal"

    #: gcc-8-era dwarfdump: DIE offsets, type references and byte sizes in
    #: hex; member locations bare.
    HEXADECIMAL = "hexadecimal"


class DwarfKind(Enum):
    """The DIE tags this parser gives first-class meaning to.

    Anything else lands in `OTHER`, which is kept rather than dropped so that
    a `TypeRef` never dangles: an emitter walking a pointer chain can tell
    "target is a subroutine type" apart from "target is missing".
    """

    STRUCT = "struct"
    UNION = "union"
    ENUM = "enum"
    BASE = "base"
    POINTER = "pointer"
    ARRAY = "array"
    TYPEDEF = "typedef"
    CONST = "const"
    VOLATILE = "volatile"
    RESTRICT = "restrict"
    OTHER = "other"


#: `DwarfKind.CONST`, `VOLATILE` and `RESTRICT` are transparent wrappers: the
#: qualified type has the same layout as the type it qualifies.  Volatility 3
#: has no representation for them, so `DwarfProfile.strip_qualifiers` walks
#: through them.  ``TYPEDEF`` is included because a typedef is likewise pure
#: naming; the prototype's habit of stopping a resolution chain at the first
#: qualifier it did not recognise is exactly what this set exists to prevent.
_TRANSPARENT_KINDS = frozenset(
    {DwarfKind.CONST, DwarfKind.VOLATILE, DwarfKind.RESTRICT, DwarfKind.TYPEDEF}
)

_TAG_KINDS: Mapping[str, DwarfKind] = {
    "DW_TAG_structure_type": DwarfKind.STRUCT,
    "DW_TAG_union_type": DwarfKind.UNION,
    "DW_TAG_enumeration_type": DwarfKind.ENUM,
    "DW_TAG_base_type": DwarfKind.BASE,
    "DW_TAG_pointer_type": DwarfKind.POINTER,
    "DW_TAG_array_type": DwarfKind.ARRAY,
    "DW_TAG_typedef": DwarfKind.TYPEDEF,
    "DW_TAG_const_type": DwarfKind.CONST,
    "DW_TAG_volatile_type": DwarfKind.VOLATILE,
    "DW_TAG_restrict_type": DwarfKind.RESTRICT,
}


class TypeRef(NamedTuple):
    """A type identity: which compile unit, and which DIE offset within it.

    A `NamedTuple` rather than a frozen dataclass because it is used as a
    mapping key on every edge of the graph and an emitter reads it by
    unpacking.  It is a value object either way -- immutable, hashable, and
    compared by value.

    The pair is irreducible.  dwarfdump restarts its offset column at each
    compile unit, so `die_offset` alone is ambiguous across a file with more
    than one -- which both corpus files are.
    """

    cu_index: int
    die_offset: int


@dataclass(frozen=True)
class DwarfEnumerator:
    """One ``DW_TAG_enumerator``: a name and its constant value."""

    name: str
    value: int


@dataclass(frozen=True)
class DwarfMember:
    """One ``DW_TAG_member`` of a struct or union.

    `name` is ``None`` for an anonymous struct or union member -- the C
    idiom ``struct { union { int a; long b; }; }``.  The corpus has 24 of
    these in the 2.6.26 file and 137 in the 4.19 one, and they are kept
    rather than dropped: `type_ref` points at the unnamed aggregate DIE, so
    an emitter can flatten its members into the parent at `offset`.  Dropping
    them is one of the prototype defects this project is required not to
    repeat.

    `offset` is the byte offset from the start of the containing aggregate.
    It is 0 when ``DW_AT_data_member_location`` is absent, which is what a
    union member and a bitfield sharing a storage unit look like.
    """

    name: str | None
    type_ref: TypeRef | None
    offset: int
    #: ``DW_AT_bit_size`` -- set only on a bitfield.
    bit_size: int | None = None
    #: ``DW_AT_bit_offset`` verbatim, i.e. counted from the **most**
    #: significant bit of the storage unit, as DWARF 2 and 3 define it.  Not
    #: what ISF wants; see `bit_position`.
    bit_offset: int | None = None
    #: ``DW_AT_byte_size`` on the member itself -- the size of the storage
    #: unit the bitfield is packed into, which is the anchor `bit_position`
    #: needs.  ``None`` on a non-bitfield.
    storage_size: int | None = None

    @property
    def is_anonymous(self) -> bool:
        """Whether this is an unnamed struct/union member to be flattened."""
        return self.name is None

    @property
    def is_bitfield(self) -> bool:
        """Whether ``DW_AT_bit_size`` was present."""
        return self.bit_size is not None

    def bit_position(self, *, little_endian: bool) -> int:
        """Bit position counted from the least significant bit, as ISF wants.

        `bit_offset` counts from the MSB of the storage unit, so converting
        needs both the unit's width and the target's byte order -- which the
        dwarfdump text does not state.  The caller passes it explicitly
        rather than this module assuming a byte order, because guessing here
        would put an architecture-specific conditional in a generic parser.

        On a big-endian target the DWARF value already counts from the
        first-transmitted bit and is returned unchanged.

        Raises:
            DwarfDumpFormatError: if this member is not a bitfield, or the
                bitfield carried no storage size to anchor the arithmetic.
        """
        if self.bit_size is None or self.bit_offset is None:
            raise DwarfDumpFormatError(f"member {self.name!r} is not a bitfield")
        if not little_endian:
            return self.bit_offset
        if self.storage_size is None:
            raise DwarfDumpFormatError(
                f"bitfield {self.name!r} has no DW_AT_byte_size to anchor its storage unit"
            )
        return self.storage_size * 8 - self.bit_offset - self.bit_size


@dataclass(frozen=True)
class DwarfType:
    """One type-describing DIE, with its children folded in.

    Children are folded rather than left as separate nodes because the two
    child tags that matter carry no independent identity: a
    ``DW_TAG_member`` belongs to exactly one aggregate, and a
    ``DW_TAG_subrange_type`` exists only to state an array's length.  Every
    aggregate in both corpus files sits at depth 1 with its members at depth
    2, so the fold is lossless.
    """

    ref: TypeRef
    kind: DwarfKind
    #: The raw ``DW_TAG_*`` string, kept so an `OTHER` kind is still legible.
    tag: str
    name: str | None = None
    #: ``DW_AT_byte_size``.  ``None`` where the tag does not carry one --
    #: notably an array, whose size is `array_count` times its element size.
    byte_size: int | None = None
    #: ``DW_AT_type``: the pointee, the aliased type, the array element type,
    #: the qualified type, or an enum's underlying integer type.
    target: TypeRef | None = None
    members: tuple[DwarfMember, ...] = ()
    enumerators: tuple[DwarfEnumerator, ...] = ()
    #: Element count, from ``DW_AT_upper_bound`` + 1, multiplied across every
    #: dimension of a multi-dimensional array.  ``None`` when a
    #: subrange states no bound -- a flexible array member such as
    #: ``char name[]``.  The corpus has 21 such subranges in the 2.6.26 file
    #: and 93 in the 4.19 one, so ``None`` is common and means "unknown
    #: length", not "parse failed".
    array_count: int | None = None
    #: ``DW_AT_encoding`` verbatim, e.g. ``DW_ATE_signed_char``.
    encoding: str | None = None
    #: ``DW_AT_declaration``: a forward declaration with no layout.
    is_declaration: bool = False

    @property
    def is_aggregate(self) -> bool:
        """Whether this is a struct or a union."""
        return self.kind in (DwarfKind.STRUCT, DwarfKind.UNION)

    def member(self, name: str) -> DwarfMember | None:
        """The named member, or ``None`` if this type has no such member."""
        return next((m for m in self.members if m.name == name), None)

    def member_offset(self, name: str) -> int | None:
        """The named member's byte offset, or ``None`` if it is absent.

        Absence is the answer for a genuine question, not an error: a caller
        asking a 2.6.26 ``task_struct`` for ``cred`` gets ``None`` because
        that kernel keeps ``uid`` inline instead.
        """
        member = self.member(name)
        return None if member is None else member.offset

    @property
    def member_offsets(self) -> Mapping[str, int]:
        """Every named member's byte offset, in declaration order.

        Anonymous members are omitted, having no name to key them by; read
        `members` when they matter.
        """
        return {m.name: m.offset for m in self.members if m.name is not None}


@dataclass(frozen=True)
class DwarfProfile:
    """Everything a ``module.dwarf`` file says, indexed for lookup.

    `types` is the whole DIE graph and the only authority; the three
    by-name indexes are conveniences over it, each holding the best
    definition for a name as `_index_by_name` decides.
    """

    dialect: DwarfDialect
    types: Mapping[TypeRef, DwarfType]
    #: Struct and union definitions by name.  Forward declarations excluded.
    aggregates: Mapping[str, TypeRef]
    #: Enumeration definitions by name.
    enums: Mapping[str, TypeRef]
    #: Base-type definitions by name, e.g. ``"long unsigned int"``.
    base_types: Mapping[str, TypeRef]
    #: ``DW_AT_producer`` of the first compile unit -- the gcc command line,
    #: which is where an ``-m32``/``-march=geode`` target is legible.
    producer: str | None
    #: ``DW_AT_name`` of each compile unit, in file order.
    compilation_units: tuple[str, ...]
    #: ``DW_AT_byte_size`` shared by every ``DW_TAG_pointer_type``, which is
    #: the donor kernel's pointer width -- 4 on both corpus files.  ``None``
    #: if the file holds no pointer type, or if they disagree, since a
    #: disagreement means the value cannot be used to characterise a target.
    pointer_size: int | None

    def resolve(self, ref: TypeRef | None) -> DwarfType | None:
        """The type a reference names, or ``None`` for a dangling/void one.

        ``None`` in, ``None`` out: a ``DW_AT_type`` that is simply absent is
        how DWARF spells ``void``, so a caller can chase a pointer chain
        without a special case at the end.
        """
        return None if ref is None else self.types.get(ref)

    def aggregate(self, name: str) -> DwarfType | None:
        """The best struct/union definition for a name, or ``None``."""
        return self.resolve(self.aggregates.get(name))

    def enum(self, name: str) -> DwarfType | None:
        """The best enumeration definition for a name, or ``None``."""
        return self.resolve(self.enums.get(name))

    def base_type(self, name: str) -> DwarfType | None:
        """The best base-type definition for a name, or ``None``."""
        return self.resolve(self.base_types.get(name))

    def strip_qualifiers(self, ref: TypeRef | None) -> DwarfType | None:
        """Follow typedefs and cv-qualifiers to the type that has a layout.

        Stops at the first type that is not transparent, or at ``None`` if
        the chain runs into ``void`` or a dangling reference.  A cycle -- not
        present in the corpus but cheap to survive -- terminates instead of
        looping.
        """
        seen: set[TypeRef] = set()
        current = self.resolve(ref)
        while current is not None and current.kind in _TRANSPARENT_KINDS:
            if current.ref in seen:
                logger.debug("qualifier cycle at %s", current.ref)
                return current
            seen.add(current.ref)
            current = self.resolve(current.target)
        return current

    def missing_aggregates(
        self, required: Iterable[str] = VOLATILITY3_REQUIRED_AGGREGATES
    ) -> tuple[str, ...]:
        """Which of `required` this file does not define, in the given order.

        Measured: ``()`` for the 4.19 i686 file, ``("cred", "idr")`` for the
        2.6.26 i386 one.
        """
        return tuple(name for name in required if name not in self.aggregates)


# --- Attribute-level reading -------------------------------------------------


def _iter_attributes(attrs: str) -> Iterator[tuple[str, str]]:
    """Yield ``(name, raw_value)`` for each ``DW_AT_*<...>`` in a line tail.

    The closing bracket is found by counting depth, because a value may itself
    contain brackets: ``DW_AT_type<<0x0000001d>>`` has a value of
    ``<0x0000001d>``.  A lazy regex would truncate it, and a greedy one would
    swallow the rest of the line.

    Attribute order is not fixed -- the 2.6.26 file puts ``DW_AT_sibling``
    before ``DW_AT_name`` on some structs and after it on others -- so
    callers must read by name, which is what yielding pairs enforces.
    """
    position = 0
    while (match := _ATTR_START.search(attrs, position)) is not None:
        cursor = match.end()
        depth = 1
        while cursor < len(attrs) and depth:
            depth += (attrs[cursor] == "<") - (attrs[cursor] == ">")
            cursor += 1
        if depth:
            raise DwarfDumpFormatError(
                f"unterminated DW_AT_{match['name']} value in: {attrs.strip()[:120]!r}"
            )
        yield match["name"], attrs[match.end() : cursor - 1]
        position = cursor


def _parse_int(raw: str, attribute: str) -> int:
    """Read a dwarfdump numeric value, in either dialect's rendering.

    Accepts decimal and ``0x``-prefixed hex at every call site, deliberately:
    the dialect is a property of a file as a whole only loosely, and the 4.19
    dump mixes hex sizes with decimal member offsets.

    Discards two pieces of dwarfdump decoration.  A pre-DWARF-4 member
    location arrives as the expression ``DW_OP_plus_uconst 12``.  And a value
    whose form is narrower than its meaning arrives with a signed gloss in
    parentheses -- ``128 (-128)`` -- of which the *first*, unsigned token is
    the true offset.

    Raises:
        DwarfDumpFormatError: if no leading integer can be read.
    """
    token = raw.strip().removeprefix(_LOCATION_OPCODE).split("(")[0].strip().split()
    if not token:
        raise DwarfDumpFormatError(f"DW_AT_{attribute} has no numeric value: {raw!r}")
    try:
        return int(token[0], 16) if token[0][:2].lower() == "0x" else int(token[0], 10)
    except ValueError as exc:
        raise DwarfDumpFormatError(f"DW_AT_{attribute} value {raw!r} is not an integer") from exc


def _parse_optional_int(raw: str) -> int | None:
    """Read a numeric value, or ``None`` where the value is not one.

    For attributes that are usually integers but need not be: the 4.19 file
    carries a ``DW_AT_const_value<0180c2000000>`` -- a six-byte block, not a
    number -- on a MAC-address variable.  An enumerator with an unreadable
    value is dropped rather than allowed to abort the file.
    """
    try:
        return _parse_int(raw, "const_value")
    except DwarfDumpFormatError:
        return None


# --- DIE-level reading -------------------------------------------------------


class _Die(NamedTuple):
    """One parsed DIE header line, before children are folded into it."""

    depth: int
    offset: int
    tag: str
    attributes: dict[str, str]


def _parse_die_line(line: str) -> _Die | None:
    """Parse one line into a `_Die`, or ``None`` if it is not a DIE line.

    ``None`` covers the blank lines the 2.6.26 dialect puts between records
    and the ``.debug_info`` section banner both dialects open with.  Those two
    are the only non-DIE content in either corpus file, so a line that looks
    like neither a DIE nor a banner is still returned as ``None`` rather than
    raising -- dwarfdump versions add sections, and refusing an unknown one
    would make the parser brittle for no gain.
    """
    match = _DIE_LINE.match(line)
    if match is None:
        return None
    return _Die(
        depth=int(match["depth"]),
        offset=_parse_int(match["offset"], "die_offset"),
        tag=match["tag"],
        attributes=dict(_iter_attributes(match["attrs"])),
    )


def _type_ref(attributes: Mapping[str, str], cu_index: int) -> TypeRef | None:
    """The ``DW_AT_type`` reference, resolved within the current compile unit.

    Returns ``None`` for an absent attribute, which is DWARF for ``void``.
    The value is parsed as an integer because references are zero-padded
    where definitions are not: ``DW_AT_type<<0x0000bfc4>>`` points at the DIE
    printed as ``<1><0xbfc4>``.
    """
    raw = attributes.get("type")
    if raw is None:
        return None
    return TypeRef(cu_index, _parse_int(raw.strip("<>"), "type"))


def _build_member(die: _Die, cu_index: int) -> DwarfMember:
    """Fold one ``DW_TAG_member`` DIE into a `DwarfMember`."""
    attributes = die.attributes
    location = attributes.get("data_member_location")
    bit_size = attributes.get("bit_size")
    return DwarfMember(
        name=attributes.get("name"),
        type_ref=_type_ref(attributes, cu_index),
        offset=0 if location is None else _parse_int(location, "data_member_location"),
        bit_size=None if bit_size is None else _parse_int(bit_size, "bit_size"),
        bit_offset=_optional_attribute_int(attributes, "bit_offset"),
        storage_size=None if bit_size is None else _optional_attribute_int(attributes, "byte_size"),
    )


def _optional_attribute_int(attributes: Mapping[str, str], name: str) -> int | None:
    """`_parse_int` of an attribute, or ``None`` when it is absent."""
    raw = attributes.get(name)
    return None if raw is None else _parse_int(raw, name)


def _build_type(die: _Die, cu_index: int) -> DwarfType:
    """Fold one type-describing DIE into a `DwarfType`, without its children."""
    attributes = die.attributes
    return DwarfType(
        ref=TypeRef(cu_index, die.offset),
        kind=_TAG_KINDS.get(die.tag, DwarfKind.OTHER),
        tag=die.tag,
        name=attributes.get("name"),
        byte_size=_optional_attribute_int(attributes, "byte_size"),
        target=_type_ref(attributes, cu_index),
        encoding=attributes.get("encoding"),
        is_declaration="declaration" in attributes,
    )


def _array_count(die: _Die) -> int | None:
    """Element count from a ``DW_TAG_subrange_type``, or ``None`` if unbounded.

    DWARF states an array's extent as its last valid index, so the count is
    ``DW_AT_upper_bound`` plus one.  A subrange with no upper bound is a
    flexible array member and has no knowable count.
    """
    bound = _optional_attribute_int(die.attributes, "upper_bound")
    return None if bound is None else bound + 1


def _fold_array_count(total: int | None, dimension: int | None) -> int | None:
    """Fold one more dimension into an array's flattened element count.

    C lays a multi-dimensional array out contiguously, so its element count
    is the product of the per-dimension counts: ``unsigned long tags[3][1]``
    is three elements and 24 bytes, not one element and 8.  An unbounded
    dimension leaves the whole count unknown.

    ``None`` for `total` is also how "no subrange folded yet" looks, so a
    bounded dimension arriving after an unbounded one reports its own count
    rather than ``None``.  C admits that shape only as ``x[][4]``, which
    neither donor file contains, and both readings say the same thing to a
    caller: do not trust this length.
    """
    if dimension is None:
        return None
    return dimension if total is None else total * dimension


# --- File-level reading ------------------------------------------------------


def detect_dialect(text: str) -> DwarfDialect:
    """Name which numeric rendering a dwarfdump file uses for DIE offsets.

    The DIE offset column is the discriminator because it is present on every
    DIE line, including the compile-unit line that opens the file, so the
    answer is available from the first record and needs no heuristic over
    attribute values.  A single ``0x``-prefixed offset settles it: dwarfdump
    is internally consistent about that column even though it is not
    consistent about every attribute.

    This is reported for the operator's benefit and for tests.  It is not fed
    back into parsing -- see the module docstring for the 4.19 mixed-radix
    file that makes a dialect-driven radix wrong.

    Raises:
        DwarfDumpFormatError: if the text holds no DIE line at all.
    """
    for line in text.splitlines():
        match = _DIE_LINE.match(line)
        if match is not None:
            return (
                DwarfDialect.HEXADECIMAL
                if match["offset"][:2].lower() == "0x"
                else DwarfDialect.DECIMAL
            )
    raise DwarfDumpFormatError("no DW_TAG_* DIE lines found; not a dwarfdump listing")


def _pointer_size(types: Iterable[DwarfType]) -> int | None:
    """The pointer width every ``DW_TAG_pointer_type`` agrees on, else ``None``.

    Disagreement is reported as "unknown" rather than as a majority vote: a
    file whose pointers are not all one width does not describe a single
    target, and a width picked from it would be a guess dressed as a fact.
    """
    widths = {t.byte_size for t in types if t.kind is DwarfKind.POINTER and t.byte_size}
    if len(widths) != 1:
        if widths:
            logger.debug("pointer types disagree on width: %s", sorted(widths))
        return None
    return widths.pop()


def _index_by_name(types: Iterable[DwarfType], kinds: frozenset[DwarfKind]) -> dict[str, TypeRef]:
    """Best definition per name among `types` of the given kinds.

    "Best" is the definition with the most members, then the lowest
    ``(cu_index, die_offset)``.  Forward declarations are excluded outright,
    and so is the anonymous majority -- 97 of the 2.6.26 file's aggregates
    and 280 of the 4.19 file's have no name to index.

    Member count is the tie-break that matters because the same type is
    emitted into both compile units, and in the 2.6.26 file CU 1 holds
    ``task_struct`` only as a ``DW_AT_declaration``.  Preferring a full
    definition over a tombstone is the project's stated deduplication rule.
    """
    best: dict[str, DwarfType] = {}
    for candidate in types:
        if candidate.kind not in kinds or candidate.name is None or candidate.is_declaration:
            continue
        incumbent = best.get(candidate.name)
        if incumbent is None or _definition_rank(candidate) > _definition_rank(incumbent):
            best[candidate.name] = candidate
    return {name: chosen.ref for name, chosen in best.items()}


def _definition_rank(candidate: DwarfType) -> tuple[int, int, int]:
    """Sort key making the fullest, earliest definition of a name the best.

    Negated offsets so that "greater is better" holds on every component and
    the caller needs only ``>``.
    """
    detail = len(candidate.members) + len(candidate.enumerators)
    return (detail, -candidate.ref.cu_index, -candidate.ref.die_offset)


def _fold_child(parent: DwarfType, die: _Die, cu_index: int) -> DwarfType:
    """Return `parent` with one child DIE folded in.

    Three child tags carry layout: a member, an enumerator, and the subrange
    that states an array's length.  Any other child -- a formal parameter of
    a subroutine type, say -- leaves the parent unchanged.
    """
    if die.tag == "DW_TAG_member":
        return replace(parent, members=(*parent.members, _build_member(die, cu_index)))
    if die.tag == "DW_TAG_enumerator":
        name = die.attributes.get("name")
        value = _parse_optional_int(die.attributes.get("const_value", ""))
        if name is None or value is None:
            return parent
        return replace(parent, enumerators=(*parent.enumerators, DwarfEnumerator(name, value)))
    if die.tag == "DW_TAG_subrange_type" and parent.kind is DwarfKind.ARRAY:
        return _fold_subrange(parent, die)
    return parent


def _fold_subrange(parent: DwarfType, die: _Die) -> DwarfType:
    """Return array `parent` with one more subrange dimension multiplied in.

    A multi-dimensional array carries one subrange per dimension, and
    the corpus does have them -- 5 in the CentOS 3.10 donor, 2 in the
    2.6.26 one -- so the dimensions multiply rather than the last one
    winning.  Keeping only the last sized `radix_tree_node.tags`
    (``unsigned long tags[3][1]``) at one element and 8 bytes, where
    the donor's own struct size demands 3 and 24.  That miscount was
    latent, not harmless: `radix_tree_node` is only ever reached
    through a pointer and is emitted as a tombstone, so nothing read
    the wrong size -- the next multi-dimensional member that is
    reachable by value would have.
    """
    return replace(parent, array_count=_fold_array_count(parent.array_count, _array_count(die)))


def parse_dwarfdump(text: str) -> DwarfProfile:
    """Parse dwarfdump ASCII into a `DwarfProfile`.

    One pass over the lines, holding only the aggregate currently being
    filled: children always follow their parent, so no line is revisited and
    no offset is looked up twice.  Reading the 3.3 MB 4.19 file is a single
    traversal of its 17,080 lines.

    Raises:
        DwarfDumpFormatError: if the text holds no DIE lines, or no compile
            unit, or a malformed attribute value.
    """
    dialect = detect_dialect(text)
    types, unit_names, producer, cu_index = _collect_dies(text)
    _require_compile_unit(cu_index)
    return _assemble_profile(dialect, types, unit_names, producer)


def _collect_dies(
    text: str,
) -> tuple[dict[TypeRef, DwarfType], list[str], str | None, int]:
    """The single pass over `text`: every type, unit name, first producer and last CU index.

    Raises:
        DwarfDumpFormatError: if a DIE line arrives before any compile unit.
    """
    types: dict[TypeRef, DwarfType] = {}
    unit_names: list[str] = []
    producer: str | None = None
    cu_index = -1
    open_type: DwarfType | None = None
    for line in text.splitlines():
        die = _parse_die_line(line)
        if die is None:
            continue
        if die.tag == "DW_TAG_compile_unit":
            cu_index += 1
            unit_names.append(die.attributes.get("name", ""))
            producer = producer or die.attributes.get("producer")
            open_type = None
            continue
        open_type = _place_die(open_type, die, cu_index, line)
        if open_type is not None:
            types[open_type.ref] = open_type
    return types, unit_names, producer, cu_index


def _require_open_unit(cu_index: int, line: str) -> None:
    """Refuse a DIE `line` that arrives before any ``DW_TAG_compile_unit``."""
    if cu_index < 0:
        raise DwarfDumpFormatError(
            f"DIE before any DW_TAG_compile_unit: {line.strip()[:120]!r}"
        )


def _place_die(
    open_type: DwarfType | None, die: _Die, cu_index: int, line: str
) -> DwarfType | None:
    """The aggregate being filled after `die`.

    A new top-level type, or `open_type` with it folded in.

    A child DIE with no open type returns ``None`` and is dropped, as before.

    Raises:
        DwarfDumpFormatError: if `die` (read from `line`) precedes every compile unit.
    """
    _require_open_unit(cu_index, line)
    if die.depth == 1:
        return _build_type(die, cu_index)
    if open_type is not None:
        return _fold_child(open_type, die, cu_index)
    return None


def _require_compile_unit(cu_index: int) -> None:
    """Refuse a parse that filed nothing under a real compile unit.

    Unreachable as `parse_dwarfdump` stands, and kept anyway: `detect_dialect`
    has already refused a text holding no DIE line, and a DIE line arriving
    before any compile unit raises inside the loop of `_collect_dies`, so there is no
    input that leaves `cu_index` at -1 here.  The guard states the invariant
    the rest of the function depends on -- that every type was filed under a
    real compile unit -- so that reordering the dialect probe cannot quietly
    produce a profile with no units.
    """
    if cu_index < 0:  # pragma: no cover - invariant already enforced by detect_dialect
        raise DwarfDumpFormatError("no DW_TAG_compile_unit found; not a dwarfdump listing")


def _assemble_profile(
    dialect: DwarfDialect,
    types: dict[TypeRef, DwarfType],
    unit_names: list[str],
    producer: str | None,
) -> DwarfProfile:
    """Build the `DwarfProfile` from the collected DIEs, logging the parse summary."""
    values = list(types.values())
    logger.debug(
        "parsed %d DIEs across %d compile units (%s dialect)",
        len(values),
        len(unit_names),
        dialect.value,
    )
    return DwarfProfile(
        dialect=dialect,
        types=types,
        aggregates=_index_by_name(values, frozenset({DwarfKind.STRUCT, DwarfKind.UNION})),
        enums=_index_by_name(values, frozenset({DwarfKind.ENUM})),
        base_types=_index_by_name(values, frozenset({DwarfKind.BASE})),
        producer=producer,
        compilation_units=tuple(unit_names),
        pointer_size=_pointer_size(values),
    )


def load_dwarfdump(path: Path) -> DwarfProfile:
    """Read and parse a ``module.dwarf`` file.

    Decoded as UTF-8 with ``errors="replace"``: these files embed source
    paths and compiler command lines from arbitrary build hosts, and one
    undecodable byte in a comp-dir must not cost the whole set of layouts.

    Raises:
        DwarfDumpFormatError: if the file cannot be read, or is not a
            dwarfdump listing.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise DwarfDumpFormatError(f"cannot read {path}: {exc}") from exc
    return parse_dwarfdump(text)


def struct_layout(profile: DwarfProfile, name: str) -> tuple[int | None, Mapping[str, int]]:
    """A struct's size and named-member offsets -- the common two questions.

    Returns ``(None, {})`` for a name the file does not define, so a caller
    checking a donor file against a list of needed types can ask without
    guarding every call.
    """
    aggregate = profile.aggregate(name)
    if aggregate is None:
        return None, {}
    return aggregate.byte_size, aggregate.member_offsets


def array_length(profile: DwarfProfile, member: DwarfMember) -> int | None:
    """Element count of an array-typed member, or ``None`` if it is not one.

    Resolves through typedefs and qualifiers first, so ``char name[60]``
    behind an alias still answers 60.  Used for the fixed-size ``char``
    arrays Volatility reads as strings -- ``task_struct.comm`` and
    ``module.name``.
    """
    resolved = profile.strip_qualifiers(member.type_ref)
    if resolved is None or resolved.kind is not DwarfKind.ARRAY:
        return None
    return resolved.array_count


def compilation_flags(profile: DwarfProfile) -> Sequence[str]:
    """The producer's command-line tokens, or ``()`` if it recorded none.

    The donor's target width and CPU are legible here and nowhere else in the
    file -- the 4.19 i686 producer carries ``-m32`` and ``-march=geode`` --
    so an emitter can cross-check the pointer size it inferred from
    `DwarfProfile.pointer_size` against what the compiler was told.
    """
    if profile.producer is None:
        return ()
    return tuple(token for token in profile.producer.split() if token.startswith("-"))
