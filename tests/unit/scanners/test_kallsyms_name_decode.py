"""Tests for KallsymsScanner's byte-level name/table decode helpers.

`_decode_first_n_symbols`, `_read_typed_array`, and `_check_address_format`
are almost entirely untested by test_kallsyms_scanner.py's higher-level,
whole-dump fixtures, because those fixtures rarely exercise ULEB128-length
names, truncated typed-array reads, or below-threshold address-format
samples. This file constructs the exact byte layouts each branch needs.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

if TYPE_CHECKING:
    from collections.abc import Callable

# Token table where token[i] == chr(i) for every byte value 0-255. Because
# every token is exactly one character, a decoded name's length always
# equals the number of compressed bytes consumed for it, which keeps the
# expected strings in each test computable by inspection.
TOKENS_IDENTITY: list[str] = [chr(i) for i in range(256)]


def _two_byte_entry(type_char: str, name_char: str) -> bytes:
    """Build one compressed kallsyms entry: [name_len=2][type][name-char]."""
    return bytes([2, ord(type_char), ord(name_char)])


class TestDecodeFirstNSymbols:
    """`_decode_first_n_symbols` walks compressed [len][tokens...] entries."""

    def test_single_byte_length_decodes_name_and_advances_pos(self) -> None:
        scanner = KallsymsScanner()
        # Layout: [name_len=4]['T','f','o','o'] -> decoded "Tfoo".
        # decoded[0] is the kallsyms type letter, decoded[1:] is the name.
        data = bytes([4, ord("T"), ord("f"), ord("o"), ord("o")])
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=1
        )
        assert decoded == [("T", "foo")]
        assert pos == 5  # 1 length byte + 4 compressed bytes

    def test_uleb128_length_over_16384_reads_full_continuation_chain(self) -> None:
        scanner = KallsymsScanner()
        # ULEB128 encoding of 16384 (2**14) needs three length bytes: two
        # groups alone only cover 14 bits (max 16383), so a third group is
        # required and the decoder's `while ... & 0x80` loop must run once
        # before the final, non-continuation byte terminates it.
        #   byte0 = 0x80 | (16384        & 0x7F) = 0x80  (continuation)
        #   byte1 = 0x80 | ((16384 >> 7) & 0x7F) = 0x80  (continuation)
        #   byte2 =        (16384 >> 14)         = 0x01  (terminator)
        length_prefix = bytes([0x80, 0x80, 0x01])
        compressed = bytes([ord("A")]) * 16384  # every token index -> "A"
        data = length_prefix + compressed
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=1
        )
        assert decoded == [("A", "A" * 16383)]
        assert pos == len(length_prefix) + 16384

    def test_zero_name_length_stops_the_loop(self) -> None:
        scanner = KallsymsScanner()
        # A name_len of 0 must terminate decoding immediately, even though
        # count=5 asks for more and bytes follow that would otherwise
        # decode as a bogus symbol.
        data = bytes([0, 99, 99, 99])
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=5
        )
        assert decoded == []
        assert pos == 1  # stopped right after the zero length byte

    def test_truncated_final_name_stops_and_keeps_prior_results(self) -> None:
        # First entry is complete and well-formed. The second declares
        # name_len=10 but only 1 compressed byte actually follows, so
        # pos + name_len (4 + 10 = 14) exceeds len(data) (5) and decoding
        # must stop without touching the first entry's result.
        #
        # This pins the observable contract rather than isolating the
        # `pos + name_len > len(data)` bound in isolation: if that half of
        # the guard were removed, the subsequent decompression loop would
        # index `data[pos + i]` out of range for large `i`, and the
        # surrounding `try/except IndexError` (see kallsyms_scanner.py,
        # intended for out-of-range token lookups) would catch that too,
        # producing the same `[("T", "f")]` result. Two independent
        # mechanisms currently produce this outcome. Roadmap item R44
        # tracks that `except IndexError` as provably unreachable dead
        # code under the CURRENT guard; if R44 is ever actioned by
        # removing that `except`, this test becomes the sole guard for the
        # `pos + name_len` bound, which is worth knowing going in.
        scanner = KallsymsScanner()
        first = _two_byte_entry("T", "f")
        second = bytes([10, ord("X")])
        data = first + second
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=5
        )
        assert decoded == [("T", "f")]
        assert pos == len(first) + 1  # advanced past the length byte only

    def test_pos_at_end_of_buffer_stops_the_loop(self) -> None:
        scanner = KallsymsScanner()
        # The buffer contains exactly one complete entry. On the second
        # loop iteration pos == len(data), which must break immediately
        # instead of indexing past the end of `data`.
        data = _two_byte_entry("T", "f")
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=5
        )
        assert decoded == [("T", "f")]
        assert pos == len(data)

    def test_out_of_range_compressed_byte_decodes_as_question_mark(self) -> None:
        scanner = KallsymsScanner()
        tokens = [chr(i) for i in range(10)]  # only indices 0-9 are valid
        # name_len=3, compressed bytes [1, 200, 2]: 200 >= len(tokens),
        # so it must fall back to "?" instead of raising IndexError.
        data = bytes([3, 1, 200, 2])
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=tokens, count=1
        )
        assert decoded == [(chr(1), "?" + chr(2))]
        assert pos == 4

    def test_short_decoded_name_is_dropped_but_decoding_continues(self) -> None:
        scanner = KallsymsScanner()
        # First entry has name_len=1, decoding to a single character. A
        # real kallsyms entry always has a type char plus >=1 name char,
        # so len(decoded) >= 2 is required; this entry must be dropped
        # without aborting the loop, and the well-formed second entry
        # must still be collected.
        first = bytes([1, ord("Q")])
        second = _two_byte_entry("T", "f")
        data = first + second
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=5
        )
        assert decoded == [("T", "f")]
        assert pos == len(data)

    def test_count_limits_number_of_names_consumed(self) -> None:
        scanner = KallsymsScanner()
        # Three well-formed entries are present, but count=2 must stop
        # after the second even though a third entry remains untouched.
        data = (
            _two_byte_entry("T", "f")
            + _two_byte_entry("T", "g")
            + _two_byte_entry("T", "h")
        )
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=2
        )
        assert decoded == [("T", "f"), ("T", "g")]
        assert pos == 6  # 2 entries * 3 bytes each; third entry untouched


class TestReadTypedArray:
    """`_read_typed_array` reads a fixed-width array, clipping on overrun."""

    def test_normal_path_reads_requested_number_of_values(self) -> None:
        values = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444]
        data = b"\x00" * 4 + struct.pack("<4I", *values)
        result = KallsymsScanner._read_typed_array(
            data, table_start=4, num_syms=4, endian="<", fmt_char="I", elem_size=4,
        )
        assert result == values

    def test_request_past_end_of_buffer_clips_to_available_count(self) -> None:
        # Only 3 u32 slots (12 bytes) exist, but num_syms asks for 10.
        # The implementation must clip to floor(12/4) == 3 elements
        # rather than raising or reading past the buffer.
        values = [1, 2, 3]
        data = struct.pack("<3I", *values)
        result = KallsymsScanner._read_typed_array(
            data, table_start=0, num_syms=10, endian="<", fmt_char="I", elem_size=4,
        )
        assert result == values
        assert len(result) == 3


class TestCheckAddressFormat:
    """`_check_address_format` is True when >=3/4 of samples satisfy predicate."""

    def test_returns_false_when_sample_would_read_past_buffer(self) -> None:
        data = b"\x00" * 8  # only two 4-byte slots available
        always_true: Callable[[int], bool] = lambda v: True  # noqa: E731
        result = KallsymsScanner._check_address_format(
            data, table_start=0, sample_count=4, endian="<", fmt_char="I",
            elem_size=4, predicate=always_true,
        )
        assert result is False

    @pytest.mark.parametrize(
        ("values", "floor", "expected"),
        [
            pytest.param([10, 20, 30, 40], 10, True, id="all_four_pass"),
            pytest.param(
                [100, 100, 100, 1],
                100,
                True,
                id="exactly_three_quarters_passing",
            ),
            pytest.param(
                [100, 100, 1, 1],
                100,
                False,
                id="just_under_three_quarters_passing",
            ),
        ],
    )
    def test_threshold_boundary(
        self, values: list[int], floor: int, expected: bool
    ) -> None:
        # sample_count * 3 // 4 == 3 of 4 samples must satisfy `v >= floor`
        # for the sample to count as plausible; each case sits at, above, or
        # just below that 3-of-4 threshold.
        data = struct.pack("<4I", *values)
        result = KallsymsScanner._check_address_format(
            data, table_start=0, sample_count=4, endian="<", fmt_char="I",
            elem_size=4, predicate=lambda v: v >= floor,
        )
        assert result is expected
