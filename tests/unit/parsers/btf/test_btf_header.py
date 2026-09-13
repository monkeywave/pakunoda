"""Direct tests for the BTF container geometry decoder.

`decode_btf_sections` is a total function with three production call sites --
the scanner, the byte-order rung in `arch.orientation`, and `BTFParser.parse`
-- and each of them pre-filters `hdr_len` before calling it. So its rejection
paths are barely reachable through any caller, and testing it only through them
leaves the contract unpinned. These tests call it directly.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.core.constants import (
    BTF_HDR_MIN_SIZE,
    BTF_HDR_WITH_LAYOUT_SIZE,
    BTF_MAGIC,
    BTF_VERSION,
)
from pakunoda.parsers.btf.header import decode_btf_sections


def _header(hdr_len: int, *pairs: tuple[int, int], endian: str = "<") -> bytes:
    """Pack a prefix plus `pairs`, padded out to `hdr_len`."""
    body = b"".join(struct.pack(f"{endian}II", off, ln) for off, ln in pairs)
    prefix = struct.pack(f"{endian}HBBI", BTF_MAGIC, BTF_VERSION, 0, hdr_len)
    return (prefix + body).ljust(hdr_len, b"\x00")


class TestAcceptedContainers:
    def test_legacy_24_byte_header(self) -> None:
        header = _header(BTF_HDR_MIN_SIZE, (0, 100), (100, 50))

        sections = decode_btf_sections(header, BTF_HDR_MIN_SIZE, "<")

        assert sections is not None
        assert (sections.type_off, sections.type_len) == (0, 100)
        assert (sections.str_off, sections.str_len) == (100, 50)
        assert not sections.has_layout
        assert sections.payload_end == 150
        assert sections.total_size == 174

    def test_modern_32_byte_header_with_layout(self) -> None:
        header = _header(BTF_HDR_WITH_LAYOUT_SIZE, (0, 100), (180, 50), (100, 80))

        sections = decode_btf_sections(header, BTF_HDR_WITH_LAYOUT_SIZE, "<")

        assert sections is not None
        assert sections.has_layout
        assert (sections.layout_off, sections.layout_len) == (100, 80)
        assert sections.payload_end == 230
        assert sections.total_size == 262

    def test_linux_7_1_header_with_no_layout_section(self) -> None:
        """pahole < 1.31 stamps a 32-byte header but emits no layout."""
        header = _header(BTF_HDR_WITH_LAYOUT_SIZE, (0, 100), (100, 50), (0, 0))

        sections = decode_btf_sections(header, BTF_HDR_WITH_LAYOUT_SIZE, "<")

        assert sections is not None
        assert not sections.has_layout
        assert sections.payload_end == 150

    def test_a_fourth_unknown_section_is_carried_not_refused(self) -> None:
        header = _header(40, (0, 100), (196, 50), (100, 80), (180, 16))

        sections = decode_btf_sections(header, 40, "<")

        assert sections is not None
        assert sections.extra == ((180, 16),)
        assert sections.payload_end == 246

    def test_alignment_padding_before_a_trailing_section_is_allowed(self) -> None:
        """The string section's length is byte-granular.

        An encoder appending a section after it must pad to 4, so demanding
        exact abutment would reject the next container -- this bug again, one
        release later.
        """
        header = _header(40, (0, 100), (100, 49), (152, 16), (0, 0))

        sections = decode_btf_sections(header, 40, "<")

        assert sections is not None
        assert sections.payload_end == 168

    def test_byte_order_changes_the_values_decoded(self) -> None:
        header = _header(BTF_HDR_MIN_SIZE, (0, 100), (100, 50), endian=">")

        native = decode_btf_sections(header, BTF_HDR_MIN_SIZE, ">")
        swapped = decode_btf_sections(header, BTF_HDR_MIN_SIZE, "<")

        assert native is not None and native.type_len == 100
        # Both readings *tile*, and that is not a defect. With type_off == 0
        # the identity `str_off == type_off + type_len` is byte-order
        # invariant: swapping 100 and 100 preserves their equality. What
        # separates the two readings is the absurd magnitude of the swapped
        # lengths, which is why `is_self_consistent_btf_header` keeps the
        # BTF_MAX_SIZE ceiling alongside the tiling check -- see its docstring
        # ("a guard against fields that are arithmetically consistent and
        # absurd") and `TestAModernBtfHeaderIsReadTheSameWay` in
        # tests/unit/arch/test_orientation.py, which tests the combination.
        assert swapped is not None
        assert swapped.type_len == 0x64000000
        assert swapped.total_size > 1 << 30


class TestRejectedContainers:
    def test_a_header_that_is_not_a_whole_number_of_pairs(self) -> None:
        """28 bytes holds two pairs and four bytes of nothing.

        No producer emits it, but `hdr_len` comes from the image, so saying so
        here is what lets every caller stop special-casing the sizes between
        the two real container widths.
        """
        assert decode_btf_sections(_header(28, (0, 100), (100, 50)), 28, "<") is None

    def test_header_too_small_for_two_pairs(self) -> None:
        assert decode_btf_sections(_header(16, (0, 100)), 16, "<") is None

    def test_buffer_shorter_than_the_declared_header(self) -> None:
        short = _header(BTF_HDR_WITH_LAYOUT_SIZE, (0, 100), (180, 50), (100, 80))[
            :BTF_HDR_MIN_SIZE
        ]

        assert decode_btf_sections(short, BTF_HDR_WITH_LAYOUT_SIZE, "<") is None

    def test_every_section_empty(self) -> None:
        """An all-zero region with a stray magic; the scanner meets these."""
        assert (
            decode_btf_sections(_header(BTF_HDR_MIN_SIZE, (0, 0), (0, 0)), BTF_HDR_MIN_SIZE, "<")
            is None
        )

    def test_a_gap_wider_than_alignment_padding(self) -> None:
        assert (
            decode_btf_sections(
                _header(BTF_HDR_MIN_SIZE, (0, 100), (104, 50)), BTF_HDR_MIN_SIZE, "<"
            )
            is None
        )

    def test_overlapping_sections(self) -> None:
        assert (
            decode_btf_sections(
                _header(BTF_HDR_MIN_SIZE, (0, 100), (96, 50)), BTF_HDR_MIN_SIZE, "<"
            )
            is None
        )

    @pytest.mark.parametrize("layout_off", [96, 104])
    def test_a_misplaced_layout_section_breaks_the_chain(
        self, layout_off: int
    ) -> None:
        header = _header(BTF_HDR_WITH_LAYOUT_SIZE, (0, 100), (180, 50), (layout_off, 80))

        assert decode_btf_sections(header, BTF_HDR_WITH_LAYOUT_SIZE, "<") is None

    def test_minimum_header_size_yields_exactly_two_pairs(self) -> None:
        """Guards the arithmetic the whole module rests on."""
        sections = decode_btf_sections(
            _header(BTF_HDR_MIN_SIZE, (0, 8), (8, 4)), BTF_HDR_MIN_SIZE, "<"
        )

        assert sections is not None
        assert sections.extra == ()
        assert not sections.has_layout
