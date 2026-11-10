"""Parse a Volatility 2 ``module.dwarf`` -- dwarfdump ASCII -- into a typed IR.

``module.dwarf`` is the ``dwarfdump -di`` rendering of a small module built
against a kernel's headers, so for a pre-BTF kernel it is ground truth for the
struct layouts Volatility 3 needs.  This module only parses it into a
`DwarfProfile`; ISF emission is a separate concern.

Older dwarfdump writes every number in decimal and wraps member locations in
``DW_OP_plus_uconst``; newer dwarfdump writes DIE offsets, type references and
``DW_AT_byte_size`` in hex but member locations in decimal.  `detect_dialect`
reports which, but parsing never branches on it: `_parse_int` accepts either
radix at every site, since a file-level label would misread mixed-radix files.

Traps the parser handles: DIE offsets restart at each compile unit, so a type
identity is a `TypeRef` ``(cu_index, die_offset)``; references are zero-padded
(``DW_AT_type<<0x0000bfc4>>``) where definitions are not, so offsets compare as
integers; a value may carry a signed gloss (``128 (-128)``) whose first,
unsigned token is the true value; and one type can appear in several CUs,
sometimes only as a declaration, so `_index_by_name` ignores declarations and
keeps the fullest definition.

Malformed input raises `DwarfDumpFormatError` (a `ParseError`).  A missing type
is data, not failure: `DwarfProfile.missing_aggregates` reports it.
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

#: Provenance tag.  It names a donor *file*, not a carve of the image, so an
#: emitter should propagate it to show a layout came from a Volatility 2 artefact.
PROVENANCE = "dwarfdump module.dwarf"

#: The types Volatility 3 cannot run a Linux plugin without.  Used only as the
#: default for `DwarfProfile.missing_aggregates`; the parser never gates on it.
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

    A `ParseError`, so a caller can fall back to another source of layouts.
    The message names the offending line.
    """


class DwarfDialect(Enum):
    """Which numeric rendering a dwarfdump file uses for DIE offsets.

    Informational only: the parser reads either rendering regardless.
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


#: Kinds with the same layout as the type they wrap: the cv-qualifiers, which
#: Volatility 3 cannot represent, and ``TYPEDEF``, which is pure naming.
#: `DwarfProfile.strip_qualifiers` walks through all of them.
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

    The pair is irreducible: dwarfdump restarts its offset column at each
    compile unit, so `die_offset` alone is ambiguous.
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

    `name` is ``None`` for an anonymous struct or union member; it is kept so
    an emitter can flatten the unnamed aggregate at `type_ref` into the parent
    at `offset`.  `offset` is the byte offset within the containing aggregate,
    0 when ``DW_AT_data_member_location`` is absent (a union member, or a
    bitfield sharing a storage unit).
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

        `bit_offset` counts from the MSB of the storage unit; the caller
        supplies the byte order, and big-endian values are returned unchanged.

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

    The children that matter have no independent identity: a member belongs
    to one aggregate, and a subrange only states an array's length.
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
    #: dimension.  ``None`` when a subrange states no bound (a flexible array
    #: member such as ``char name[]``): "unknown length", not "parse failed".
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

        Absence is an answer, not an error: an old ``task_struct`` has no
        ``cred``.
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
    #: ``DW_AT_byte_size`` shared by every ``DW_TAG_pointer_type``: the donor
    #: kernel's pointer width.  ``None`` if there is no pointer type or they
    #: disagree.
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

        Stops at the first non-transparent type, or ``None`` on ``void`` or a
        dangling reference.  A cycle terminates instead of looping.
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
        """Which of `required` this file does not define, in the given order."""
        return tuple(name for name in required if name not in self.aggregates)


# --- Attribute-level reading -------------------------------------------------


def _iter_attributes(attrs: str) -> Iterator[tuple[str, str]]:
    """Yield ``(name, raw_value)`` for each ``DW_AT_*<...>`` in a line tail.

    The closing bracket is found by counting depth, because a value may itself
    contain brackets (``DW_AT_type<<0x0000001d>>``).  Attribute order is not
    fixed, so callers read by name.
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

    Accepts decimal and ``0x`` hex everywhere, since one file can mix radixes,
    and strips a ``DW_OP_plus_uconst`` wrapper and a signed gloss
    (``128 (-128)``).  Raises `DwarfDumpFormatError` if no integer leads.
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

    ``DW_AT_const_value`` can be a byte block rather than a number; an
    enumerator with an unreadable value is dropped rather than aborting.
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

    Blank lines, section banners and any other non-DIE content return
    ``None`` rather than raising, so unknown dwarfdump sections are tolerated.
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

    ``None`` for an absent attribute (DWARF for ``void``).  Parsed as an
    integer because references are zero-padded and definitions are not.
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

    The count is ``DW_AT_upper_bound`` plus one; no bound means a flexible
    array member.
    """
    bound = _optional_attribute_int(die.attributes, "upper_bound")
    return None if bound is None else bound + 1


def _fold_array_count(total: int | None, dimension: int | None) -> int | None:
    """Fold one more dimension into an array's flattened element count.

    The count is the product of the per-dimension counts; an unbounded
    dimension makes it ``None``.  A bounded dimension after an unbounded one
    (``x[][4]``) reports its own count, since ``None`` also means "nothing
    folded yet".
    """
    if dimension is None:
        return None
    return dimension if total is None else total * dimension


# --- File-level reading ------------------------------------------------------


def detect_dialect(text: str) -> DwarfDialect:
    """Name which numeric rendering a dwarfdump file uses for DIE offsets.

    Decided by the first DIE line's offset column, which dwarfdump renders
    consistently.  Informational only; parsing does not use it.  Raises
    `DwarfDumpFormatError` if the text holds no DIE line at all.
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

    Disagreement is "unknown", not a majority vote: such a file does not
    describe a single target.
    """
    widths = {t.byte_size for t in types if t.kind is DwarfKind.POINTER and t.byte_size}
    if len(widths) != 1:
        if widths:
            logger.debug("pointer types disagree on width: %s", sorted(widths))
        return None
    return widths.pop()


def _index_by_name(types: Iterable[DwarfType], kinds: frozenset[DwarfKind]) -> dict[str, TypeRef]:
    """Best definition per name among `types` of the given kinds.

    "Best" is the definition with the most members (or enumerators), then the
    lowest ``(cu_index, die_offset)``.  Forward declarations and anonymous
    types are excluded.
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
    """Sort key, greater is better: the fullest, earliest definition of a name."""
    detail = len(candidate.members) + len(candidate.enumerators)
    return (detail, -candidate.ref.cu_index, -candidate.ref.die_offset)


def _fold_child(parent: DwarfType, die: _Die, cu_index: int) -> DwarfType:
    """Return `parent` with one child DIE folded in.

    Members, enumerators and an array's subranges are folded; any other child
    leaves the parent unchanged.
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

    A multi-dimensional array has one subrange per dimension, so
    ``unsigned long tags[3][1]`` counts 3 elements, not 1.
    """
    return replace(parent, array_count=_fold_array_count(parent.array_count, _array_count(die)))


def parse_dwarfdump(text: str) -> DwarfProfile:
    """Parse dwarfdump ASCII into a `DwarfProfile`.

    One pass over the lines, holding only the aggregate currently being
    filled, since children always follow their parent.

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
        raise DwarfDumpFormatError(f"DIE before any DW_TAG_compile_unit: {line.strip()[:120]!r}")


def _place_die(
    open_type: DwarfType | None, die: _Die, cu_index: int, line: str
) -> DwarfType | None:
    """The aggregate being filled after `die`.

    A new top-level type, or `open_type` with it folded in.  A child DIE with
    no open type returns ``None`` and is dropped.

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

    Unreachable today (`detect_dialect` and `_collect_dies` already refuse such
    input); it states the invariant so a reordering cannot yield a profile
    with no units.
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

    Decoded as UTF-8 with ``errors="replace"``, so one undecodable byte in an
    embedded build path does not cost the whole file.  Raises
    `DwarfDumpFormatError` if the file cannot be read or is not a listing.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise DwarfDumpFormatError(f"cannot read {path}: {exc}") from exc
    return parse_dwarfdump(text)


def struct_layout(profile: DwarfProfile, name: str) -> tuple[int | None, Mapping[str, int]]:
    """A struct's size and named-member offsets -- the common two questions.

    Returns ``(None, {})`` for a name the file does not define.
    """
    aggregate = profile.aggregate(name)
    if aggregate is None:
        return None, {}
    return aggregate.byte_size, aggregate.member_offsets


def array_length(profile: DwarfProfile, member: DwarfMember) -> int | None:
    """Element count of an array-typed member, or ``None`` if it is not one.

    Resolves through typedefs and qualifiers first, so an aliased
    ``char name[60]`` still answers 60.
    """
    resolved = profile.strip_qualifiers(member.type_ref)
    if resolved is None or resolved.kind is not DwarfKind.ARRAY:
        return None
    return resolved.array_count


def compilation_flags(profile: DwarfProfile) -> Sequence[str]:
    """The producer's command-line tokens, or ``()`` if it recorded none.

    The donor's target width and CPU (``-m32``, ``-march=...``) are legible
    only here, so an emitter can cross-check `DwarfProfile.pointer_size`.
    """
    if profile.producer is None:
        return ()
    return tuple(token for token in profile.producer.split() if token.startswith("-"))
