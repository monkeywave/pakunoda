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
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.arch.base import Endianness
from pakunoda.errors import CorruptedDataError, TruncatedDataError
from pakunoda.parsers.btf.kinds import (
    QUALIFIER_KINDS,
    BTFKind,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

logger = logging.getLogger(__name__)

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
        if len(data) < 24:
            raise TruncatedDataError("BTF blob too small for header")

        # Parse header with unsigned hdr_len
        magic, version, flags = struct.unpack_from(f"{self._endian}HBB", data, 0)
        hdr_len = struct.unpack_from(f"{self._endian}I", data, 4)[0]

        if magic != 0xEB9F:
            raise CorruptedDataError(f"Bad BTF magic: {magic:#x}")
        if version != 1:
            raise CorruptedDataError(f"Unsupported BTF version: {version}")

        type_off, type_len, str_off, str_len = struct.unpack_from(
            f"{self._endian}IIII", data, 8
        )

        # Extract sections
        type_start = hdr_len + type_off
        str_start = hdr_len + str_off

        if type_start + type_len > len(data):
            raise TruncatedDataError("Type section extends beyond BTF blob")
        if str_start + str_len > len(data):
            raise TruncatedDataError("String section extends beyond BTF blob")

        type_section = data[type_start : type_start + type_len]
        string_table = BTFStringTable(data[str_start : str_start + str_len])

        return self._parse_types(type_section, string_table)

    # After parsing this many types, at least this many must have names.
    # Real vmlinux BTF has named INT types in the first ~10 entries.
    _INTEGRITY_CHECK_AT = 50
    _INTEGRITY_MIN_NAMED = 3

    def _parse_types(
        self, type_section: bytes, strings: BTFStringTable
    ) -> BTFTypeTable:
        """Parse all type entries from the type section."""
        types: list[BTFType] = [BTFType(id=0, kind=BTFKind.VOID, name="")]
        pos = 0
        type_id = 1
        unknown_streak = 0
        named_count = 0

        while pos + 12 <= len(type_section):
            name_off, info, size_or_type = struct.unpack_from(
                f"{self._endian}III", type_section, pos
            )
            pos += 12

            vlen = info & 0xFFFF
            kind_val = (info >> 24) & 0x1F
            kflag = (info >> 31) & 1

            try:
                kind = BTFKind(kind_val)
                unknown_streak = 0
            except ValueError:
                unknown_streak += 1
                if unknown_streak >= 3:
                    raise CorruptedDataError(
                        f"BTF parse corrupted: {unknown_streak} consecutive "
                        f"unknown kinds at type_id {type_id}, "
                        f"kind_val={kind_val}. "
                        f"This blob is likely not vmlinux BTF."
                    )
                # Debug, not warning: scanning offers up candidates that are
                # not vmlinux BTF, so an isolated unknown kind fires on healthy
                # runs and is not actionable. The actionable signal is the
                # three-consecutive-unknowns CorruptedDataError above, which
                # rejects the candidate outright.
                logger.debug(
                    "Unknown BTF kind %d at type_id %d "
                    "(vlen=%d, pos=%d), attempting heuristic skip",
                    kind_val, type_id, vlen, pos,
                )
                # Heuristic skip: vlen * 4 is the minimum BTF trailing
                # entry size (e.g. FUNC_PROTO params are 8 bytes, but 4
                # is a safe lower bound that avoids over-shooting).
                skip = vlen * 4
                pos += skip
                types.append(BTFType(id=type_id, kind=BTFKind.VOID, name=""))
                type_id += 1
                continue

            name = strings.get(name_off)
            t = BTFType(id=type_id, kind=kind, name=name, kflag=kflag)

            # Parse kind-specific trailing data
            if kind == BTFKind.INT:
                if pos + 4 > len(type_section):
                    break
                int_data = struct.unpack_from(f"{self._endian}I", type_section, pos)[0]
                pos += 4
                t.size = size_or_type
                # FIX: bits is only 8 bits (0xFF), not 16 (0xFFFF)
                t.encoding = (int_data >> 24) & 0x0F
                t.int_offset = (int_data >> 16) & 0xFF
                t.bits = int_data & 0xFF

            elif kind == BTFKind.PTR:
                t.type_id = size_or_type

            elif kind == BTFKind.ARRAY:
                if pos + 12 > len(type_section):
                    break
                t.elem_type, t.index_type, t.nelems = struct.unpack_from(
                    f"{self._endian}III", type_section, pos
                )
                pos += 12

            elif kind in (BTFKind.STRUCT, BTFKind.UNION):
                t.size = size_or_type
                skip = vlen * 12
                if pos + skip > len(type_section):
                    logger.warning("STRUCT/UNION type_id %d: members overflow", type_id)
                    break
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
                skip = vlen * 8
                if pos + skip > len(type_section):
                    break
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
                skip = vlen * 12
                if pos + skip > len(type_section):
                    break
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

            elif kind in (BTFKind.TYPEDEF, BTFKind.VOLATILE, BTFKind.CONST,
                          BTFKind.RESTRICT, BTFKind.TYPE_TAG) or kind == BTFKind.FUNC:
                t.type_id = size_or_type

            elif kind == BTFKind.FUNC_PROTO:
                t.type_id = size_or_type  # return type
                skip = vlen * 8
                if pos + skip > len(type_section):
                    break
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
                if pos + 4 > len(type_section):
                    break
                pos += 4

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
                skip = vlen * 12
                if pos + skip > len(type_section):
                    break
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
                if pos + 4 > len(type_section):
                    break
                pos += 4  # skip component_idx

            if name:
                named_count += 1
            types.append(t)
            type_id += 1

            # Early integrity check: real vmlinux BTF has named types
            # (e.g. "int", "char") in the first ~10 entries.  If none
            # are named after 50 types, the data is likely corrupt.
            if (type_id == self._INTEGRITY_CHECK_AT + 1
                    and named_count < self._INTEGRITY_MIN_NAMED):
                raise CorruptedDataError(
                    f"BTF data integrity check failed: only "
                    f"{named_count} named types in the first "
                    f"{self._INTEGRITY_CHECK_AT} entries "
                    f"(expected >= {self._INTEGRITY_MIN_NAMED}). "
                    f"Type section data may be overwritten."
                )

        logger.info("Parsed %d BTF types", len(types) - 1)
        return BTFTypeTable(types)
