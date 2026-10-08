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
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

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

    def resolve_type(
        self, type_id: int, visited: frozenset[int] | None = None
    ) -> BTFType:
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
        return [
            t for t in self.types
            if t.kind in (BTFKind.ENUM, BTFKind.ENUM64) and t.name
        ]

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
        if len(data) < BTF_HDR_MIN_SIZE:
            raise TruncatedDataError("BTF blob too small for header")

        # Parse header with unsigned hdr_len
        magic, version, flags = struct.unpack_from(f"{self._endian}HBB", data, 0)
        hdr_len = struct.unpack_from(f"{self._endian}I", data, 4)[0]

        if magic != BTF_MAGIC:
            raise CorruptedDataError(f"Bad BTF magic: {magic:#x}")
        if version != BTF_VERSION:
            raise CorruptedDataError(f"Unsupported BTF version: {version}")

        # Sections are addressed from the end of the header, and which pair
        # means what is `header.decode_btf_sections`'s business, not this
        # function's.  Asking it rather than unpacking positionally is what
        # keeps a container that grows again from needing an edit here -- and
        # it means the parser and the scanner judge a blob by the same rule
        # instead of two that can disagree.
        sections = decode_btf_sections(data[:hdr_len], hdr_len, self._endian)
        if sections is None:
            raise CorruptedDataError(
                "BTF header sections do not tile the payload; this is not a "
                "well-formed container in this byte order"
            )

        type_off, type_len = sections.type_off, sections.type_len
        str_off, str_len = sections.str_off, sections.str_len
        type_start = hdr_len + type_off
        str_start = hdr_len + str_off

        if type_start + type_len > len(data):
            raise TruncatedDataError("Type section extends beyond BTF blob")
        if str_start + str_len > len(data):
            raise TruncatedDataError("String section extends beyond BTF blob")

        str_section = data[str_start : str_start + str_len]
        if str_section and str_section[0] != 0:
            # A base BTF's string section opens with the empty string, so that
            # name_off == 0 means "anonymous".  Split (per-module) BTF
            # continues the base blob's offsets instead, which is the only
            # structural way to tell the two apart -- there is no header flag.
            raise CorruptedDataError(
                "BTF string section does not start with NUL: this is split "
                "(per-module) BTF, which cannot be resolved without its base"
            )

        type_section = data[type_start : type_start + type_len]
        string_table = BTFStringTable(str_section)

        return self._parse_types(
            type_section, string_table, self._layouts(data, sections)
        )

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
        types: list[BTFType] = [BTFType(id=0, kind=BTFKind.VOID, name="")]
        pos = 0
        type_id = 1
        named_count = 0
        oob_names = 0

        # Hoisted because this loop runs once per type -- ~170,000 times on a
        # real vmlinux, times up to ~80 candidate blobs per run. None of these
        # can change inside it.
        section_len = len(type_section)
        str_len = len(strings)
        payloads = layouts.payload_table()
        payload_width = len(payloads)
        header_fmt = f"{self._endian}III"

        while pos + BTF_TYPE_RECORD_SIZE <= section_len:
            name_off, info, size_or_type = struct.unpack_from(
                header_fmt, type_section, pos
            )
            pos += BTF_TYPE_RECORD_SIZE

            # Linux 7.2 (f7a6b9eaff3e) widened these to bits 0-23 and 24-30.
            # Both widenings are backward compatible: every blob ever emitted
            # has zeros in bits 16-23 and a kind of 19 or less, so there is
            # nothing to detect and no older format to special-case.  kflag
            # is untouched -- kind occupies bits 24-30, kflag is bit 31.
            vlen = info & BTF_INFO_VLEN_MASK
            kind_val = (info >> BTF_INFO_KIND_SHIFT) & BTF_INFO_KIND_MASK
            kflag = (info >> 31) & 1

            # A valid blob never names a type past the end of its own string
            # section; libbpf rejects such a blob outright.  Counting these is
            # what separates an overwritten type section from a healthy one
            # without assuming anything about type order.
            if name_off and name_off >= str_len:
                oob_names += 1

            # How many trailing bytes this type occupies.  Known kinds are
            # sized from the built-in table; a kind this parser has never
            # heard of is sized from the blob's own layout section, which is
            # exactly what that section exists for (libbpf does the same in
            # btf_type_size_unknown).  None means nobody can size it.
            entry = payloads[kind_val] if kind_val < payload_width else None
            if entry is None:
                raise CorruptedDataError(
                    f"BTF kind {kind_val} at type_id {type_id} is unknown to "
                    f"this parser and the blob's layout section "
                    f"{'does not describe it' if layouts.from_blob else 'is absent'}. "
                    f"Skipping it would desynchronise every type after it, so "
                    f"the blob is rejected instead."
                )
            payload = entry[0] + vlen * entry[1]
            if pos + payload > section_len:
                # One bounds check for every kind, replacing the nine
                # per-branch copies this used to carry -- including the
                # STRUCT/UNION "members overflow" warning, whose wording is
                # kept here because it is what users quote in bug reports.
                # The walk stops; `_check_integrity` then refuses the blob,
                # because a section that does not tile is not a section.
                logger.debug(
                    "kind %d type_id %d: %d-byte payload overflows the type "
                    "section at %d of %d",
                    kind_val, type_id, payload, pos, section_len,
                )
                break
            end_of_type = pos + payload

            kind = _KIND_BY_VALUE.get(kind_val)
            if kind is None:
                # A future kind, skipped precisely.  Emit a placeholder so
                # every later type keeps its own id.
                logger.debug(
                    "Skipping unknown BTF kind %d at type_id %d: %d payload "
                    "bytes, from the blob's layout section",
                    kind_val, type_id, payload,
                )
                types.append(
                    BTFType(id=type_id, kind=BTFKind.VOID, name=strings.get(name_off))
                )
                type_id += 1
                pos = end_of_type
                continue

            name = strings.get(name_off)
            t = BTFType(id=type_id, kind=kind, name=name, kflag=kflag)

            # Parse kind-specific trailing data
            if kind == BTFKind.INT:
                int_data = struct.unpack_from(f"{self._endian}I", type_section, pos)[0]
                t.size = size_or_type
                # FIX: bits is only 8 bits (0xFF), not 16 (0xFFFF)
                t.encoding = (int_data >> 24) & 0x0F
                t.int_offset = (int_data >> 16) & 0xFF
                t.bits = int_data & 0xFF

            elif kind == BTFKind.PTR:
                t.type_id = size_or_type

            elif kind == BTFKind.ARRAY:
                t.elem_type, t.index_type, t.nelems = struct.unpack_from(
                    f"{self._endian}III", type_section, pos
                )

            elif kind in (BTFKind.STRUCT, BTFKind.UNION):
                t.size = size_or_type
                anon_counter = 0
                for _ in range(vlen):
                    m_name_off, m_type, m_offset = struct.unpack_from(
                        f"{self._endian}III", type_section, pos
                    )
                    pos += 12
                    member_name = strings.get(m_name_off)
                    # FIX: kflag bitfield decode
                    if kflag:
                        bit_size = (m_offset >> 24) & 0xFF
                        bit_offset = m_offset & 0x00FFFFFF
                    else:
                        bit_offset = m_offset
                        bit_size = 0
                    is_anon = False
                    if not member_name:
                        member_name = f"unnamed_field_{anon_counter}"
                        anon_counter += 1
                        is_anon = True
                    t.members.append(BTFMember(
                        name=member_name,
                        type_id=m_type,
                        bit_offset=bit_offset,
                        bit_size=bit_size,
                        is_anonymous=is_anon,
                    ))

            elif kind == BTFKind.ENUM:
                t.size = size_or_type
                signed = bool(kflag)
                fmt = f"{self._endian}Ii" if signed else f"{self._endian}II"
                for _ in range(vlen):
                    e_name_off, e_val = struct.unpack_from(fmt, type_section, pos)
                    pos += 8
                    t.values.append(BTFEnumValue(
                        name=strings.get(e_name_off), value=e_val
                    ))

            elif kind == BTFKind.ENUM64:
                t.size = size_or_type
                for _ in range(vlen):
                    e_name_off, e_val_lo, e_val_hi = struct.unpack_from(
                        f"{self._endian}III", type_section, pos
                    )
                    pos += 12
                    val = e_val_lo | (e_val_hi << 32)
                    if kflag and val >= (1 << 63):
                        val -= 1 << 64
                    t.values.append(BTFEnumValue(
                        name=strings.get(e_name_off), value=val
                    ))

            elif kind == BTFKind.FWD:
                t.size = 0
                t.type_id = size_or_type

            elif kind in QUALIFIER_KINDS or kind is BTFKind.FUNC:
                t.type_id = size_or_type

            elif kind == BTFKind.FUNC_PROTO:
                t.type_id = size_or_type  # return type
                for _ in range(vlen):
                    p_name_off, p_type = struct.unpack_from(
                        f"{self._endian}II", type_section, pos
                    )
                    pos += 8
                    t.params.append((strings.get(p_name_off), p_type))

            elif kind == BTFKind.VAR:
                t.type_id = size_or_type
                # The trailing u32 is `btf_var.linkage`, and it is skipped
                # rather than kept.
                #
                # REFUTED — do not retry.  Measured on two independently built
                # kernels, 6.1.128 and 6.5.0-41: FUNC linkage is uniformly
                # BTF_FUNC_STATIC across all 56,181 and all 60,515 FUNCs, so
                # the field distinguishes nothing for functions (and this
                # parser never held it anyway -- FUNC linkage lives in `vlen`,
                # dropped with the other qualifier kinds above).  VAR linkage
                # does vary -- 86/210 and 97/301 global/static -- but every VAR
                # in a vmlinux BTF sits in the single ".data..percpu" DATASEC,
                # which on both kernels has zero duplicate names to break a tie
                # over and zero BTF_VAR_GLOBAL_EXTERN entries to reject.  The
                # one check it could still power, "an EXPORT_PER_CPU_SYMBOL
                # must not resolve to a static VAR", is already subsumed:
                # `recovery/ksymtab.py` corroborates each decoded per-CPU name
                # against `datasec.variables` by *offset*, which rejects every
                # entry a linkage test would and more.

            elif kind == BTFKind.DATASEC:
                # DATASEC + VAR is the only BTF structure that carries an
                # address for a named variable: ".data..percpu" names every
                # per-CPU variable at its section-relative offset.  Names are
                # resolved after the walk (see _build_datasecs) because a
                # secinfo type-id may point forward.
                #
                # REFUTED — do not retry: BTF FUNC emission order is
                # uncorrelated with text address order (Spearman rho 0.038,
                # longest increasing subsequence 874 of 55,046 resolvable
                # FUNCs), so the ~44k non-exported functions cannot be named
                # by aligning BTF's name list to an ORC-derived address list.
                t.size = size_or_type
                for _ in range(vlen):
                    v_type, v_offset, v_size = struct.unpack_from(
                        f"{self._endian}III", type_section, pos
                    )
                    pos += 12
                    t.var_secinfo.append((v_type, v_offset, v_size))

            elif kind == BTFKind.FLOAT:
                t.size = size_or_type

            elif kind == BTFKind.DECL_TAG:
                t.type_id = size_or_type

            # One authoritative advance, so no branch can under- or
            # over-read its own payload and shift every later type.
            pos = end_of_type

            if name:
                named_count += 1
            types.append(t)
            type_id += 1

        self._check_integrity(pos, type_section, types, named_count, oob_names)
        logger.info("Parsed %d BTF types", len(types) - 1)
        return BTFTypeTable(types)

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
        if (n_types < self._INTEGRITY_MIN_TYPES
                and len(type_section) < self._INTEGRITY_MIN_TYPE_BYTES):
            return

        # libbpf's btf_parse_type_sec applies exactly this rule: a type
        # section is a tight packing of variable-length records, so walking
        # it with correct per-kind sizes must land on the end precisely.
        if pos != len(type_section):
            raise CorruptedDataError(
                f"BTF type section is malformed: the type walk consumed "
                f"{pos} of {len(type_section)} bytes after {n_types} types. "
                f"A well-formed section is consumed exactly."
            )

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
