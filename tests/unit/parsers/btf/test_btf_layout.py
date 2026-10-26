"""BTF kind-layout section: parsing a container newer than this parser.

Linux 7.1 grew ``struct btf_header`` from 24 to 32 bytes (``layout_off``,
``layout_len``) and 7.2 emits the layout section by default.  The section
records ``info_sz``/``elem_sz`` per kind so a reader can skip a kind it has
never heard of by exactly the right number of bytes.

Most of the blobs below describe formats that **do not exist yet**.  That is
deliberate: the commit that widened ``kind`` to seven bits states that three
more kinds are queued, and the only way to know this parser survives them is
to synthesise them now.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import (
    BTF_HDR_WITH_LAYOUT_SIZE,
    BTF_MAGIC,
    BTF_VERSION,
)
from pakunoda.errors import CorruptedDataError, TruncatedDataError
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.layout import (
    BUILTIN_KIND_LAYOUTS,
    BTFKindLayout,
    BTFLayoutTable,
)
from pakunoda.parsers.btf.parser import BTFParser
from tests.fixtures.generate_fixtures import (
    ABI_MIPS32BE,
    DEFAULT_ABI,
    SyntheticAbi,
    builtin_layout_section,
    make_btf_blob,
    make_btf_type,
)

STRINGS = b"\x00int\x00alpha\x00"
INT_NAME_OFF = 1
ALPHA_NAME_OFF = 5


def _type(name_off: int, kind: int, vlen: int, size_or_type: int, kflag: int = 0) -> bytes:
    """A 12-byte btf_type with the *modern* 24-bit vlen / 7-bit kind fields."""
    return make_btf_type(name_off, kind, vlen, size_or_type, kflag)


def _int_type(name_off: int = INT_NAME_OFF) -> bytes:
    return _type(name_off, BTFKind.INT, 0, 4) + struct.pack("<I", (0x01 << 24) | 32)


def _layout_section(extra: tuple[tuple[int, int], ...] = ()) -> bytes:
    """The 20 kinds this parser knows, then `extra` (info_sz, elem_sz) rows."""
    return builtin_layout_section(extra=extra)


def _blob(
    types: bytes,
    strings: bytes = STRINGS,
    layout: bytes | None = None,
    extra_section: bytes | None = None,
    abi: SyntheticAbi = DEFAULT_ABI,
) -> bytes:
    """Assemble ``| header | types | layout? | extra? | strings |``.

    The two- and three-section containers come from the shared
    `make_btf_blob`, so a header this suite reasons about is the same header
    every other suite builds.

    ``extra_section`` models a section a future kernel might add that this
    parser knows nothing about; it gets its own (off, len) header pair, taking
    the header to 40 bytes -- one pair more than `make_btf_blob` can express,
    so that container is still assembled here.
    """
    if extra_section is None:
        return make_btf_blob(types, strings, abi=abi, layout_data=layout)

    layout = layout or b""
    layout_off = len(types)
    extra_off = layout_off + len(layout)
    str_off = extra_off + len(extra_section)
    header = abi.pack(
        "HBBI" + "I" * 8,
        BTF_MAGIC,
        BTF_VERSION,
        0,
        40,
        0,
        len(types),
        str_off,
        len(strings),
        layout_off,
        len(layout),
        extra_off,
        len(extra_section),
    )
    return header + types + layout + extra_section + strings


class TestBuiltinLayoutTable:
    """The built-in table is derived from ``kinds``, not restated."""

    def test_every_known_kind_has_an_entry(self) -> None:
        assert len(BUILTIN_KIND_LAYOUTS) == max(BTFKind) + 1

    @pytest.mark.parametrize(
        ("kind", "info_sz", "elem_sz"),
        [
            (BTFKind.INT, 4, 0),
            (BTFKind.PTR, 0, 0),
            (BTFKind.ARRAY, 12, 0),
            (BTFKind.STRUCT, 0, 12),
            (BTFKind.UNION, 0, 12),
            (BTFKind.ENUM, 0, 8),
            (BTFKind.FUNC_PROTO, 0, 8),
            (BTFKind.VAR, 4, 0),
            (BTFKind.DATASEC, 0, 12),
            (BTFKind.DECL_TAG, 4, 0),
            (BTFKind.TYPE_TAG, 0, 0),
            (BTFKind.ENUM64, 0, 12),
        ],
    )
    def test_matches_libbpf(self, kind: BTFKind, info_sz: int, elem_sz: int) -> None:
        """Values taken from ``layouts[]`` in tools/lib/bpf/btf.c."""
        entry = BUILTIN_KIND_LAYOUTS[kind]
        assert (entry.info_sz, entry.elem_sz) == (info_sz, elem_sz)

    def test_payload_size_scales_with_vlen(self) -> None:
        assert BUILTIN_KIND_LAYOUTS[BTFKind.STRUCT].payload_size(7) == 84
        assert BUILTIN_KIND_LAYOUTS[BTFKind.INT].payload_size(7) == 4


class TestLayoutSectionDecoding:
    def test_length_must_be_a_whole_number_of_entries(self) -> None:
        with pytest.raises(CorruptedDataError, match="whole number"):
            BTFLayoutTable.from_section(b"\x00" * 6, "<")

    def test_known_kinds_come_from_the_builtin_table(self) -> None:
        """A blob cannot talk us into mis-measuring a kind we decode."""
        table = BTFLayoutTable.from_section(_layout_section(), "<")
        assert table.payload_size(BTFKind.STRUCT, 3) == 36

    def test_disagreement_about_a_known_kind_is_rejected(self) -> None:
        rows = [(e.info_sz, e.elem_sz) for e in BUILTIN_KIND_LAYOUTS]
        rows[BTFKind.STRUCT] = (0, 16)
        data = b"".join(struct.pack("<BBH", i, e, 0) for i, e in rows)

        with pytest.raises(CorruptedDataError, match="disagrees about kind STRUCT"):
            BTFLayoutTable.from_section(data, "<").validate_against_builtin()

    def test_a_kind_past_both_tables_is_unknowable(self) -> None:
        """Neither the built-in table nor the blob describes kind 99."""
        table = BTFLayoutTable.from_section(builtin_layout_section(), "<")

        assert table.payload_size(99, 0) is None

    def test_an_ill_formed_row_is_not_trusted(self) -> None:
        """Both sizes must be u32-aligned; libbpf refuses the blob otherwise."""
        table = BTFLayoutTable.from_section(_layout_section(((3, 0),)), "<")

        assert table.payload_size(20, 0) is None

    def test_a_kind_whose_row_is_ill_formed_rejects_the_blob(self) -> None:
        types = _type(0, 20, 0, 0) + _int_type()

        with pytest.raises(CorruptedDataError, match="does not describe it"):
            BTFParser().parse(_blob(types, layout=_layout_section(((3, 0),))))

    def test_a_short_layout_section_is_legal(self) -> None:
        """A section may describe fewer kinds than this parser knows.

        libbpf tolerates that, so `validate_against_builtin` must not read a
        missing row as a disagreement.
        """
        rows = [(e.info_sz, e.elem_sz) for e in BUILTIN_KIND_LAYOUTS[:3]]
        data = b"".join(struct.pack("<BBH", i, e, 0) for i, e in rows)

        table = BTFLayoutTable.from_section(data, "<")
        table.validate_against_builtin()  # must not raise

        assert not table.describes(int(BTFKind.ENUM64))
        assert table.payload_size(BTFKind.STRUCT, 2) == 24  # built-in still used

    def test_big_endian_flags_are_byte_swapped(self) -> None:
        """``flags`` is a u16, so the section is byte-order sensitive."""
        data = struct.pack(">BBH", 4, 8, 0x0102)
        assert BTFLayoutTable.from_section(data, ">").entries[0] == BTFKindLayout(4, 8, 0x0102)
        assert BTFLayoutTable.from_section(data, "<").entries[0].flags == 0x0201


class TestFutureKinds:
    """Kinds 20+ do not exist yet; the layout section is how we survive them."""

    def test_unknown_kind_is_skipped_by_exactly_its_payload(self) -> None:
        """The sentinel after it is the real assertion: it proves resync.

        Kind 20 here carries ``vlen * 8`` bytes.  The heuristic this replaced
        skipped ``vlen * 4``, which would land 8 bytes short and misread every
        following type.
        """
        types = _type(0, 20, 2, 0) + b"\xaa" * 16 + _int_type()

        table = BTFParser().parse(_blob(types, layout=_layout_section(((0, 8),))))

        assert table[1].kind is BTFKind.VOID  # the future kind
        assert table[2].kind is BTFKind.INT  # resynchronised
        assert table[2].name == "int"
        assert table[2].size == 4

    def test_unknown_kind_with_a_fixed_payload_is_skipped(self) -> None:
        """info_sz, not just elem_sz: a vlen of 0 does not mean 0 bytes."""
        types = _type(0, 21, 0, 0) + b"\xbb" * 12 + _int_type()

        table = BTFParser().parse(_blob(types, layout=_layout_section(((0, 0), (12, 0)))))

        assert table[2].name == "int"

    def test_three_queued_kinds_parse_together(self) -> None:
        """20, 21 and 22 with distinct shapes, as the BTF location work adds."""
        types = (
            _type(0, 20, 2, 0)
            + b"\x01" * 16
            + _type(0, 21, 0, 0)
            + b"\x02" * 12
            + _type(0, 22, 3, 0)
            + b"\x03" * 12
            + _int_type()
        )
        layout = _layout_section(((0, 8), (12, 0), (0, 4)))

        table = BTFParser().parse(_blob(types, layout=layout))

        assert [t.kind for t in table][1:4] == [BTFKind.VOID] * 3
        assert table[4].name == "int"

    def test_unknown_kind_absent_from_a_present_layout_section_is_refused(self) -> None:
        types = _type(0, 99, 0, 0) + _int_type()

        with pytest.raises(CorruptedDataError, match="does not describe it"):
            BTFParser().parse(_blob(types, layout=_layout_section()))

    def test_kind_above_31_is_not_truncated_to_a_known_kind(self) -> None:
        """The old 5-bit mask aliased kind 64 onto VOID and mis-sized it."""
        assert (64 >> 0) & 0x1F == 0  # what the old mask would have produced
        types = _type(0, 64, 1, 0) + b"\xcc" * 4 + _int_type()
        layout = _layout_section(tuple([(0, 0)] * 44 + [(0, 4)]))

        table = BTFParser().parse(_blob(types, layout=layout))

        assert table[2].name == "int"


class TestModernContainer:
    def test_32_byte_header_with_layout_parses_like_a_24_byte_one(self) -> None:
        types = _int_type()

        legacy = BTFParser().parse(_blob(types))
        modern = BTFParser().parse(_blob(types, layout=_layout_section()))

        assert len(legacy) == len(modern)
        assert modern[1].name == legacy[1].name == "int"
        assert modern[1].size == legacy[1].size == 4

    def test_linux_7_1_container_without_a_layout_section(self) -> None:
        """pahole < 1.31 stamps a 32-byte header but emits no layout section.

        That shipped for a whole release, so it is a real container and not a
        hypothetical one.
        """
        types = _int_type()

        modern = BTFParser().parse(_blob(types, layout=b""))
        legacy = BTFParser().parse(_blob(types))

        assert len(modern) == len(legacy)
        assert modern[1].name == legacy[1].name == "int"

    def test_a_fourth_unknown_section_does_not_break_parsing(self) -> None:
        """A 40-byte header, as a release after 7.2 might ship."""
        types = _int_type()

        table = BTFParser().parse(
            _blob(types, layout=_layout_section(), extra_section=b"\xee" * 16)
        )

        assert table[1].name == "int"

    def test_layout_section_longer_than_the_kinds_we_know_is_accepted(self) -> None:
        table = BTFParser().parse(
            _blob(_int_type(), layout=_layout_section(((0, 8), (12, 0), (0, 4))))
        )

        assert table[1].name == "int"

    def test_layout_section_that_breaks_the_tiling_is_refused(self) -> None:
        """An inflated layout_len no longer reaches the string section.

        The tiling gate catches this before any bounds check does, which is
        the better diagnosis: the header is internally inconsistent, not
        merely truncated.
        """
        blob = bytearray(_blob(_int_type(), layout=_layout_section()))
        struct.pack_into("<I", blob, 28, 1 << 20)  # layout_len

        with pytest.raises(CorruptedDataError, match="do not tile"):
            BTFParser().parse(bytes(blob))

    def test_a_truncated_layout_section_is_refused(self) -> None:
        """Reachable only when the string section is empty.

        With strings present the string bounds check fires first, because the
        layout section sits before them. An empty string section takes that
        check out of the way and leaves the layout bounds check as the one
        thing between a short file and a half-read layout table.
        """
        types = _int_type()
        layout = _layout_section()
        header = struct.pack(
            "<HBBIIIIIII",
            BTF_MAGIC,
            BTF_VERSION,
            0,
            BTF_HDR_WITH_LAYOUT_SIZE,
            0,
            len(types),
            0,
            0,
            len(types),
            len(layout),
        )
        truncated = (header + types + layout)[: BTF_HDR_WITH_LAYOUT_SIZE + len(types) + 40]

        with pytest.raises(TruncatedDataError, match="Layout section"):
            BTFParser().parse(truncated)

    def test_a_blob_shorter_than_its_header_claims_is_refused(self) -> None:
        """Truncation is still caught, just by the section bounds checks."""
        blob = _blob(_int_type(), layout=_layout_section())

        with pytest.raises(TruncatedDataError, match="section extends"):
            BTFParser().parse(blob[: len(blob) - 8])

    def test_vlen_above_16_bits_round_trips(self) -> None:
        """65,538 enumerators: the old 0xFFFF mask decoded this as 2."""
        vlen = 0x01_0002
        types = _type(0, BTFKind.ENUM, vlen, 4)
        types += b"".join(struct.pack("<Ii", 0, i) for i in range(vlen))
        # Three named types, because a section this large is past the
        # threshold at which the integrity gates start judging a blob.
        types += _int_type() + _int_type(ALPHA_NAME_OFF) + _int_type()

        table = BTFParser().parse(_blob(types, layout=_layout_section()))

        assert len(table[1].values) == vlen
        assert table[2].name == "int"  # resynchronised after 524 KB of payload
        assert table[3].name == "alpha"


class TestSplitBTF:
    def test_string_section_not_starting_with_nul_is_refused(self) -> None:
        """That is the only structural marker of split (per-module) BTF."""
        with pytest.raises(CorruptedDataError, match="split"):
            BTFParser().parse(_blob(_int_type(), strings=b"int\x00"))


class TestBigEndianModernContainer:
    def test_big_endian_blob_with_layout_parses(self) -> None:
        be_types = make_btf_type(0, 20, 2, 0, abi=ABI_MIPS32BE) + b"\x01" * 16
        be_types += make_btf_type(INT_NAME_OFF, int(BTFKind.INT), 0, 4, abi=ABI_MIPS32BE)
        be_types += ABI_MIPS32BE.pack("I", (0x01 << 24) | 32)
        layout = builtin_layout_section(ABI_MIPS32BE, extra=((0, 8),))

        table = BTFParser(endianness=Endianness.BIG).parse(
            _blob(be_types, layout=layout, abi=ABI_MIPS32BE)
        )

        assert table[2].name == "int"
        assert table[2].size == 4
