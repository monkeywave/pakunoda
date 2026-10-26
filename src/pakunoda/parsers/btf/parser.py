"""Full BTF parser — header, string table, all 20 type kinds.

Two-pass design:
- Pass 1: Walk type section linearly, build type_id -> offset index
- Pass 2: On-demand resolution with memoization

Fixes from prototype:
- INT bits mask: 0xFF not 0xFFFF
- kflag bitfield decode: bits 24-31 = size, bits 0-23 = offset
- Header hdr_len: unsigned not signed
- Qualifier chain includes RESTRICT and TYPE_TAG
- Cycle detection via visited set
"""

from __future__ import annotations

import logging
import struct
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, NoReturn

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import BTF_HDR_MIN_SIZE, BTF_MAGIC, BTF_VERSION
from pakunoda.errors import CorruptedDataError, TruncatedDataError
from pakunoda.parsers.btf.header import BTFSections, decode_btf_sections
from pakunoda.parsers.btf.kinds import (
    QUALIFIER_KINDS,
    BTFKind,
)
from pakunoda.parsers.btf.layout import BTFLayoutTable, layout_table_for
from pakunoda.parsers.btf.shape import (
    BTF_INFO_KIND_MASK,
    BTF_INFO_KIND_SHIFT,
    BTF_INFO_VLEN_MASK,
    BTF_TYPE_RECORD_SIZE,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

logger = logging.getLogger(__name__)

#: Raw value -> member, because `BTFKind(value)` costs an enum construction and
#: the type walk does it once per type.
_KIND_BY_VALUE: dict[int, BTFKind] = {int(kind): kind for kind in BTFKind}


MAX_RESOLVE_DEPTH = 32


@dataclass
class BTFMember:
    """A struct/union member."""

    name: str
    type_id: int
    bit_offset: int
    bit_size: int = 0  # 0 = not a bitfield
    is_anonymous: bool = False  # True if member was originally unnamed


@dataclass
class BTFEnumValue:
    """An enum constant."""

    name: str
    value: int


@dataclass(frozen=True)
class BTFDataSec:
    """A BTF_KIND_DATASEC with its member variables resolved by name.

    ``variables`` maps a variable's C name to its offset relative to the
    start of the section, which is exactly how Volatility ISF addresses
    per-CPU symbols.
    """

    name: str
    size: int
    variables: Mapping[str, int]


@dataclass
class BTFType:
    """A parsed BTF type entry."""

    id: int
    kind: BTFKind
    name: str
    size: int = 0  # for INT, STRUCT, UNION, ENUM, ENUM64, FLOAT, DATASEC
    type_id: int = 0  # referenced type for PTR, TYPEDEF, CONST, etc.
    kflag: int = 0

    # STRUCT/UNION
    members: list[BTFMember] = field(default_factory=list)
    # ENUM/ENUM64
    values: list[BTFEnumValue] = field(default_factory=list)
    # ARRAY
    elem_type: int = 0
    index_type: int = 0
    nelems: int = 0
    # INT
    encoding: int = 0
    bits: int = 0
    int_offset: int = 0
    # FUNC_PROTO
    params: list[tuple[str, int]] = field(default_factory=list)
    # DATASEC: (var type_id, section-relative offset, size) triples
    var_secinfo: list[tuple[int, int, int]] = field(default_factory=list)


class BTFStringTable:
    """Access the BTF string section by offset."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def get(self, offset: int) -> str:
        if offset < 0 or offset >= len(self._data):
            return ""
        end = self._data.find(b"\x00", offset)
        if end < 0:
            end = len(self._data)
        return self._data[offset:end].decode("ascii", errors="replace")


def _named_var_name(types: list[BTFType], type_id: int) -> str:
    """Return the name of the VAR at ``type_id``, or "" if it is unusable.

    Unusable means out of range, not a VAR, or nameless — each of which a
    hostile or truncated blob can produce and none of which may abort the
    surrounding section.
    """
    if type_id <= 0 or type_id >= len(types):
        return ""
    var = types[type_id]
    if var.kind != BTFKind.VAR:
        return ""
    return var.name


def _build_datasecs(types: list[BTFType]) -> dict[str, BTFDataSec]:
    """Resolve every DATASEC's secinfo triples into a name -> offset map.

    This walks the already-parsed type list, not the raw type section, so
    it costs one cheap linear pass and copes with secinfo entries that
    forward-reference their VAR.  Unusable entries are dropped one by one;
    the first definition wins for a repeated name.
    """
    datasecs: dict[str, BTFDataSec] = {}
    for section in types:
        if section.kind != BTFKind.DATASEC or not section.name:
            continue
        if section.name in datasecs:
            continue
        variables: dict[str, int] = {}
        for var_type_id, offset, _var_size in section.var_secinfo:
            name = _named_var_name(types, var_type_id)
            if name and name not in variables:
                variables[name] = offset
        datasecs[section.name] = BTFDataSec(
            name=section.name, size=section.size, variables=variables
        )
    return datasecs


def ambiguous_datasec_vars(types: Iterable[BTFType]) -> dict[str, frozenset[str]]:
    """Name every VAR that a DATASEC lists more than once, per section.

    `_build_datasecs` keeps the first definition of a repeated name, which is
    harmless for `.data..percpu` (no duplicates measured) but not for a
    whole-image section, where two translation units may each define a
    `static` of the same name.  A caller turning offsets into addresses needs
    to know which names that first-wins choice may have answered wrongly.
    Only sections with at least one duplicate appear in the result.
    """
    table = list(types)
    ambiguous: dict[str, frozenset[str]] = {}
    for section in table:
        if section.kind != BTFKind.DATASEC or not section.name:
            continue
        names = [_named_var_name(table, tid) for tid, _off, _sz in section.var_secinfo]
        repeated = {n for n, count in Counter(names).items() if n and count > 1}
        if repeated:
            ambiguous[section.name] = frozenset(repeated)
    return ambiguous


class BTFTypeTable:
    """Parsed BTF type table with resolution utilities.

    This is the internal BTF IR. It preserves the type_id DAG for
    lazy resolution. Only ISFGenerator converts this to ISF-shaped output.
    """

    def __init__(self, types: list[BTFType]) -> None:
        self.types = types
        self._name_index: dict[str, list[int]] = {}
        for t in types:
            if t.name:
                self._name_index.setdefault(t.name, []).append(t.id)
        self.datasecs: Mapping[str, BTFDataSec] = _build_datasecs(types)

    def __len__(self) -> int:
        return len(self.types)

    def __getitem__(self, type_id: int) -> BTFType:
        if 0 <= type_id < len(self.types):
            return self.types[type_id]
        return self.types[0]  # void

    def __iter__(self) -> Iterator[BTFType]:
        # Explicit, because __getitem__ clamps an out-of-range id to void
        # rather than raising IndexError: without this, Python's legacy
        # sequence-iteration protocol would loop forever yielding void.
        return iter(self.types)

    def get_by_name(self, name: str) -> list[BTFType]:
        ids = self._name_index.get(name, [])
        return [self.types[i] for i in ids]

    def resolve_type(self, type_id: int, visited: frozenset[int] | None = None) -> BTFType:
        """Chase qualifier chains (TYPEDEF, CONST, VOLATILE, RESTRICT, TYPE_TAG).

        Uses a visited set for cycle detection. Max depth 32.
        """
        if visited is None:
            visited = frozenset()
        if type_id in visited or len(visited) > MAX_RESOLVE_DEPTH:
            return self.types[0]
        if type_id <= 0 or type_id >= len(self.types):
            return self.types[0]
        t = self.types[type_id]
        if t.kind in QUALIFIER_KINDS:
            return self.resolve_type(t.type_id, visited | {type_id})
        return t

    def resolve_type_name(self, type_id: int) -> str:
        t = self.resolve_type(type_id)
        return t.name or "void"

    @property
    def structs(self) -> list[BTFType]:
        return [t for t in self.types if t.kind == BTFKind.STRUCT and t.name]

    @property
    def unions(self) -> list[BTFType]:
        return [t for t in self.types if t.kind == BTFKind.UNION and t.name]

    @property
    def enums(self) -> list[BTFType]:
        return [t for t in self.types if t.kind in (BTFKind.ENUM, BTFKind.ENUM64) and t.name]

    def stats(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for t in self.types:
            name = t.kind.name
            counts[name] = counts.get(name, 0) + 1
        return counts


class BTFParser:
    """Parse a raw BTF blob into a BTFTypeTable."""

    def __init__(self, endianness: Endianness = Endianness.LITTLE) -> None:
        self._endian = endianness.value

    def parse(self, data: bytes) -> BTFTypeTable:
        """Parse a complete BTF blob (header + type section + string section)."""
        sections = self._decode_sections(data, self._decode_hdr_len(data))
        type_section, str_section = self._slice_sections(data, sections)
        _require_base_string_section(str_section)
        string_table = BTFStringTable(str_section)

        return self._parse_types(type_section, string_table, self._layouts(data, sections))

    def _decode_hdr_len(self, data: bytes) -> int:
        """Validate the fixed header prefix and return its (unsigned) hdr_len."""
        if len(data) < BTF_HDR_MIN_SIZE:
            raise TruncatedDataError("BTF blob too small for header")

        # Parse header with unsigned hdr_len
        magic, version, flags = struct.unpack_from(f"{self._endian}HBB", data, 0)
        hdr_len: int = struct.unpack_from(f"{self._endian}I", data, 4)[0]

        if magic != BTF_MAGIC:
            raise CorruptedDataError(f"Bad BTF magic: {magic:#x}")
        if version != BTF_VERSION:
            raise CorruptedDataError(f"Unsupported BTF version: {version}")
        return hdr_len

    def _decode_sections(self, data: bytes, hdr_len: int) -> BTFSections:
        """Decode the section table, rejecting one whose sections do not tile.

        Sections are addressed from the end of the header, and which pair
        means what is `header.decode_btf_sections`'s business, not this
        function's.  Asking it rather than unpacking positionally is what
        keeps a container that grows again from needing an edit here -- and
        it means the parser and the scanner judge a blob by the same rule
        instead of two that can disagree.
        """
        sections = decode_btf_sections(data[:hdr_len], hdr_len, self._endian)
        if sections is None:
            raise CorruptedDataError(
                "BTF header sections do not tile the payload; this is not a "
                "well-formed container in this byte order"
            )
        return sections

    @staticmethod
    def _slice_sections(data: bytes, sections: BTFSections) -> tuple[bytes, bytes]:
        """Return ``(type_section, str_section)``, bounds-checked against *data*."""
        type_start = sections.hdr_len + sections.type_off
        str_start = sections.hdr_len + sections.str_off
        type_end = type_start + sections.type_len
        str_end = str_start + sections.str_len

        if type_end > len(data):
            raise TruncatedDataError("Type section extends beyond BTF blob")
        if str_end > len(data):
            raise TruncatedDataError("String section extends beyond BTF blob")
        return data[type_start:type_end], data[str_start:str_end]

    def _layouts(self, data: bytes, sections: BTFSections) -> BTFLayoutTable:
        """Decode the blob's kind-layout section, if it carries one.

        Present from Linux 7.1 and emitted by default from 7.2; it is what
        lets this parser skip a kind it has never heard of by exactly the
        right number of bytes.  See :mod:`pakunoda.parsers.btf.layout`.
        """
        layouts = layout_table_for(data, sections, self._endian)
        if layouts.from_blob:
            logger.debug(
                "BTF carries a kind-layout section: %d entries",
                len(layouts.entries),
            )
        return layouts

    # The named-type gate applies only to tables at least this large; a
    # handful of types is too small a sample to judge.  This is deliberately
    # NOT a prefix window any more: `named_count` is counted over the whole
    # table.  Modern pahole emits name-sorted BTF (libbpf btf_check_sorted),
    # in which every anonymous type precedes the first named one -- measured
    # on a 7.0.0-30 vmlinux, the first named type is id 82,090 of 168,880.
    # Sampling a prefix therefore sees zero names and rejects a healthy blob.
    _INTEGRITY_MIN_TYPES = 50
    _INTEGRITY_MIN_NAMED = 3

    #: A type section at least this large is judged even if the walk bailed
    #: after a handful of types -- otherwise a multi-megabyte blob that
    #: desynchronises at type 5 would escape every gate by being "too small
    #: to judge".
    _INTEGRITY_MIN_TYPE_BYTES = 1024

    def _parse_types(
        self,
        type_section: bytes,
        strings: BTFStringTable,
        layouts: BTFLayoutTable,
    ) -> BTFTypeTable:
        """Parse all type entries from the type section."""
        walk = _TypeWalk(self._endian, type_section, strings, layouts)
        pos = walk.run()
        self._check_integrity(pos, type_section, walk.types, walk.named_count, walk.oob_names)
        logger.info("Parsed %d BTF types", len(walk.types) - 1)
        return BTFTypeTable(walk.types)

    def _check_integrity(
        self,
        pos: int,
        type_section: bytes,
        types: list[BTFType],
        named_count: int,
        oob_names: int,
    ) -> None:
        """Reject an overwritten or truncated type section.

        Every gate here is ordering-free on purpose.  The check this replaced
        sampled the first 50 types and demanded three names, which silently
        stopped working when pahole began emitting name-sorted BTF.
        """
        n_types = len(types) - 1  # types[0] is the synthetic void

        # Judge a blob only when there is enough of it to judge.  Small
        # hostile fixtures keep the documented entry-by-entry degradation
        # (see TestDataSecMalformed); the second clause stops a large blob
        # from escaping by desynchronising early.
        if (
            n_types < self._INTEGRITY_MIN_TYPES
            and len(type_section) < self._INTEGRITY_MIN_TYPE_BYTES
        ):
            return

        _require_exact_walk(pos, len(type_section), n_types)
        self._require_names(n_types, named_count, oob_names)

    def _require_names(self, n_types: int, named_count: int, oob_names: int) -> None:
        """Reject a section whose names point nowhere or that names almost nothing."""
        if oob_names:
            raise CorruptedDataError(
                f"BTF data integrity check failed: {oob_names} of {n_types} "
                f"types name a string beyond the end of the string section. "
                f"Type section data may be overwritten."
            )

        if named_count < self._INTEGRITY_MIN_NAMED:
            raise CorruptedDataError(
                f"BTF data integrity check failed: only {named_count} named "
                f"types out of {n_types} (expected >= "
                f"{self._INTEGRITY_MIN_NAMED}). "
                f"Type section data may be overwritten."
            )


def _require_base_string_section(str_section: bytes) -> None:
    """Reject split (per-module) BTF, whose string section is not self-contained."""
    if str_section and str_section[0] != 0:
        # A base BTF's string section opens with the empty string, so that
        # name_off == 0 means "anonymous".  Split (per-module) BTF
        # continues the base blob's offsets instead, which is the only
        # structural way to tell the two apart -- there is no header flag.
        raise CorruptedDataError(
            "BTF string section does not start with NUL: this is split "
            "(per-module) BTF, which cannot be resolved without its base"
        )


def _require_exact_walk(pos: int, section_len: int, n_types: int) -> None:
    """Reject a type walk that did not consume the section exactly."""
    # libbpf's btf_parse_type_sec applies exactly this rule: a type
    # section is a tight packing of variable-length records, so walking
    # it with correct per-kind sizes must land on the end precisely.
    if pos != section_len:
        raise CorruptedDataError(
            f"BTF type section is malformed: the type walk consumed "
            f"{pos} of {section_len} bytes after {n_types} types. "
            f"A well-formed section is consumed exactly."
        )


class _TypeWalk:
    """One linear pass over a BTF type section, for `BTFParser._parse_types`.

    The per-blob invariants (format strings, the payload table, the string
    section length) are hoisted into attributes because the walk runs once per
    type -- ~170,000 times on a real vmlinux, times up to ~80 candidate blobs
    per run. None of these can change inside it.

    ``types[0]`` is the synthetic void, so a record's type id is always
    ``len(types)`` at the moment it is appended.
    """

    def __init__(
        self,
        endian: str,
        type_section: bytes,
        strings: BTFStringTable,
        layouts: BTFLayoutTable,
    ) -> None:
        self.endian = endian
        self.section = type_section
        self.strings = strings
        self.layouts = layouts
        self.payloads = layouts.payload_table()
        self.str_len = len(strings)
        self.u32x2 = f"{endian}II"
        self.u32x3 = f"{endian}III"
        self.types: list[BTFType] = [BTFType(id=0, kind=BTFKind.VOID, name="")]
        self.named_count = 0
        self.oob_names = 0

    def run(self) -> int:
        """Walk every record; return the offset the walk stopped at.

        Linux 7.2 (f7a6b9eaff3e) widened vlen and kind to bits 0-23 and 24-30.
        Both widenings are backward compatible: every blob ever emitted has
        zeros in bits 16-23 and a kind of 19 or less, so there is nothing to
        detect and no older format to special-case.  kflag is untouched --
        kind occupies bits 24-30, kflag is bit 31.

        A valid blob never names a type past the end of its own string
        section; libbpf rejects such a blob outright.  Counting these
        (``oob_names``) is what separates an overwritten type section from a
        healthy one without assuming anything about type order.

        How many trailing bytes a type occupies: known kinds are sized from
        the built-in table; a kind this parser has never heard of is sized
        from the blob's own layout section, which is exactly what that section
        exists for (libbpf does the same in btf_type_size_unknown).  ``None``
        means nobody can size it, and `_reject_unsizeable_kind` raises.
        """
        section, section_len, str_len = self.section, len(self.section), self.str_len
        payloads, payload_width, header_fmt = self.payloads, len(self.payloads), self.u32x3
        pos = 0
        while pos + BTF_TYPE_RECORD_SIZE <= section_len:
            name_off, info, size_or_type = struct.unpack_from(header_fmt, section, pos)
            pos += BTF_TYPE_RECORD_SIZE
            kind_val = (info >> BTF_INFO_KIND_SHIFT) & BTF_INFO_KIND_MASK
            if name_off and name_off >= str_len:
                self.oob_names += 1
            entry = payloads[kind_val] if kind_val < payload_width else None
            if entry is None:
                self._reject_unsizeable_kind(kind_val)
            payload = entry[0] + (info & BTF_INFO_VLEN_MASK) * entry[1]
            if pos + payload > section_len:
                self._log_payload_overflow(kind_val, payload, pos, section_len)
                break
            self._append(name_off, info, kind_val, size_or_type, pos, payload)
            pos += payload
        return pos

    def _reject_unsizeable_kind(self, kind_val: int) -> NoReturn:
        """Refuse a kind neither this parser nor the blob's layout section sizes."""
        raise CorruptedDataError(
            f"BTF kind {kind_val} at type_id {len(self.types)} is unknown to "
            f"this parser and the blob's layout section "
            f"{'does not describe it' if self.layouts.from_blob else 'is absent'}. "
            f"Skipping it would desynchronise every type after it, so "
            f"the blob is rejected instead."
        )

    def _log_payload_overflow(
        self, kind_val: int, payload: int, pos: int, section_len: int
    ) -> None:
        """Report a payload running past the section; the walk then stops.

        One bounds check for every kind, replacing the nine per-branch copies
        this used to carry -- including the STRUCT/UNION "members overflow"
        warning, whose wording is kept here because it is what users quote in
        bug reports.  `BTFParser._check_integrity` then refuses the blob,
        because a section that does not tile is not a section.
        """
        logger.debug(
            "kind %d type_id %d: %d-byte payload overflows the type section at %d of %d",
            kind_val,
            len(self.types),
            payload,
            pos,
            section_len,
        )

    def _append(
        self,
        name_off: int,
        info: int,
        kind_val: int,
        size_or_type: int,
        pos: int,
        payload: int,
    ) -> None:
        """Decode one sized, in-bounds record whose payload starts at *pos*.

        The caller advances past the payload afterwards -- one authoritative
        advance, so no decoder can under- or over-read its own payload and
        shift every later type.
        """
        kind = _KIND_BY_VALUE.get(kind_val)
        if kind is None:
            self._append_placeholder(kind_val, name_off, payload)
            return
        name = self.strings.get(name_off)
        t = BTFType(id=len(self.types), kind=kind, name=name, kflag=(info >> 31) & 1)
        decode = _DECODERS.get(kind)
        if decode is not None:
            decode(self, t, size_or_type, info & BTF_INFO_VLEN_MASK, pos)
        if name:
            self.named_count += 1
        self.types.append(t)

    def _append_placeholder(self, kind_val: int, name_off: int, payload: int) -> None:
        """A future kind, skipped precisely.

        Emit a placeholder so every later type keeps its own id.
        """
        logger.debug(
            "Skipping unknown BTF kind %d at type_id %d: %d payload "
            "bytes, from the blob's layout section",
            kind_val,
            len(self.types),
            payload,
        )
        self.types.append(
            BTFType(id=len(self.types), kind=BTFKind.VOID, name=self.strings.get(name_off))
        )

    def _vlen_records(
        self, fmt: str, record_size: int, vlen: int, pos: int
    ) -> Iterator[tuple[int, ...]]:
        """The *vlen* fixed-size trailing records starting at *pos*."""
        return struct.iter_unpack(fmt, self.section[pos : pos + record_size * vlen])

    def _decode_int(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """INT: size plus the trailing encoding word.

        FIX: bits is only 8 bits (0xFF), not 16 (0xFFFF).
        """
        int_data = struct.unpack_from(f"{self.endian}I", self.section, pos)[0]
        t.size = size_or_type
        t.encoding = (int_data >> 24) & 0x0F
        t.int_offset = (int_data >> 16) & 0xFF
        t.bits = int_data & 0xFF

    def _decode_type_ref(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """PTR, the qualifiers, FUNC and DECL_TAG: the referenced type id."""
        t.type_id = size_or_type

    def _decode_size(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """FLOAT: its size, nothing trailing."""
        t.size = size_or_type

    def _decode_fwd(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """FWD: size 0 and the raw ``size_or_type`` word."""
        t.size = 0
        t.type_id = size_or_type

    def _decode_array(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """ARRAY: element type, index type and element count."""
        t.elem_type, t.index_type, t.nelems = struct.unpack_from(self.u32x3, self.section, pos)

    def _decode_members(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """STRUCT/UNION: size and members.

        FIX: kflag bitfield decode -- bits 24-31 are the size, bits 0-23 the
        offset.  An unnamed member is named ``unnamed_field_<n>``, counted per
        aggregate, and flagged anonymous.
        """
        t.size = size_or_type
        anon_counter = 0
        get_string = self.strings.get
        for m_name_off, m_type, m_offset in self._vlen_records(self.u32x3, 12, vlen, pos):
            member_name = get_string(m_name_off)
            if t.kflag:
                bit_size, bit_offset = (m_offset >> 24) & 0xFF, m_offset & 0x00FFFFFF
            else:
                bit_offset, bit_size = m_offset, 0
            is_anon = not member_name
            if is_anon:
                member_name = f"unnamed_field_{anon_counter}"
                anon_counter += 1
            t.members.append(
                BTFMember(
                    name=member_name,
                    type_id=m_type,
                    bit_offset=bit_offset,
                    bit_size=bit_size,
                    is_anonymous=is_anon,
                )
            )

    def _decode_enum(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """ENUM: size and 32-bit values, signed when kflag is set."""
        t.size = size_or_type
        fmt = f"{self.endian}Ii" if t.kflag else self.u32x2
        for e_name_off, e_val in self._vlen_records(fmt, 8, vlen, pos):
            t.values.append(BTFEnumValue(name=self.strings.get(e_name_off), value=e_val))

    def _decode_enum64(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """ENUM64: size and 64-bit values split lo/hi, signed when kflag is set."""
        t.size = size_or_type
        for e_name_off, e_val_lo, e_val_hi in self._vlen_records(self.u32x3, 12, vlen, pos):
            val = e_val_lo | (e_val_hi << 32)
            if t.kflag and val >= (1 << 63):
                val -= 1 << 64
            t.values.append(BTFEnumValue(name=self.strings.get(e_name_off), value=val))

    def _decode_func_proto(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """FUNC_PROTO: the return type and ``(name, type_id)`` parameters."""
        t.type_id = size_or_type  # return type
        for p_name_off, p_type in self._vlen_records(self.u32x2, 8, vlen, pos):
            t.params.append((self.strings.get(p_name_off), p_type))

    def _decode_var(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """VAR: the variable's type id.

        The trailing u32 is `btf_var.linkage`, and it is skipped rather than
        kept.

        REFUTED — do not retry.  Measured on two independently built
        kernels, 6.1.128 and 6.5.0-41: FUNC linkage is uniformly
        BTF_FUNC_STATIC across all 56,181 and all 60,515 FUNCs, so
        the field distinguishes nothing for functions (and this
        parser never held it anyway -- FUNC linkage lives in `vlen`,
        dropped with the other qualifier kinds above).  VAR linkage
        does vary -- 86/210 and 97/301 global/static -- but every VAR
        in a vmlinux BTF sits in the single ".data..percpu" DATASEC,
        which on both kernels has zero duplicate names to break a tie
        over and zero BTF_VAR_GLOBAL_EXTERN entries to reject.  The
        one check it could still power, "an EXPORT_PER_CPU_SYMBOL
        must not resolve to a static VAR", is already subsumed:
        `recovery/ksymtab.py` corroborates each decoded per-CPU name
        against `datasec.variables` by *offset*, which rejects every
        entry a linkage test would and more.
        """
        t.type_id = size_or_type

    def _decode_datasec(self, t: BTFType, size_or_type: int, vlen: int, pos: int) -> None:
        """DATASEC: size and ``(var type_id, offset, size)`` secinfo triples.

        DATASEC + VAR is the only BTF structure that carries an
        address for a named variable: ".data..percpu" names every
        per-CPU variable at its section-relative offset.  Names are
        resolved after the walk (see _build_datasecs) because a
        secinfo type-id may point forward.

        REFUTED — do not retry: BTF FUNC emission order is
        uncorrelated with text address order (Spearman rho 0.038,
        longest increasing subsequence 874 of 55,046 resolvable
        FUNCs), so the ~44k non-exported functions cannot be named
        by aligning BTF's name list to an ORC-derived address list.
        """
        t.size = size_or_type
        for v_type, v_offset, v_size in self._vlen_records(self.u32x3, 12, vlen, pos):
            t.var_secinfo.append((v_type, v_offset, v_size))


_Decoder = Callable[[_TypeWalk, BTFType, int, int, int], None]

#: Kind -> trailing-data decoder for `_TypeWalk._append`. A kind absent here
#: (VOID) carries nothing to decode; TYPEDEF is covered by QUALIFIER_KINDS.
_DECODERS: dict[BTFKind, _Decoder] = {
    **dict.fromkeys(QUALIFIER_KINDS, _TypeWalk._decode_type_ref),
    BTFKind.INT: _TypeWalk._decode_int,
    BTFKind.PTR: _TypeWalk._decode_type_ref,
    BTFKind.ARRAY: _TypeWalk._decode_array,
    BTFKind.STRUCT: _TypeWalk._decode_members,
    BTFKind.UNION: _TypeWalk._decode_members,
    BTFKind.ENUM: _TypeWalk._decode_enum,
    BTFKind.ENUM64: _TypeWalk._decode_enum64,
    BTFKind.FWD: _TypeWalk._decode_fwd,
    BTFKind.FUNC: _TypeWalk._decode_type_ref,
    BTFKind.FUNC_PROTO: _TypeWalk._decode_func_proto,
    BTFKind.VAR: _TypeWalk._decode_var,
    BTFKind.DATASEC: _TypeWalk._decode_datasec,
    BTFKind.FLOAT: _TypeWalk._decode_size,
    BTFKind.DECL_TAG: _TypeWalk._decode_type_ref,
}
