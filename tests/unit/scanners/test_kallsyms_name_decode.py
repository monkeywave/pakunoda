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

from pakunoda.scanners.kallsyms_scanner import (
    _MAX_KALLSYMS_NAME_LEN,
    _MAX_ULEB128_SHIFT,
    KallsymsScanner,
)

# Bytes `_read_name_length` consumes when nothing in the data terminates the
# chain: 1 lead byte, one continuation byte per shift step the cap allows
# (7, 14, ... up to `_MAX_ULEB128_SHIFT`), then 1 final group. Derived from the
# constant rather than hardcoded so raising the cap fails these tests loudly.
_CAPPED_LENGTH_BYTES = 1 + _MAX_ULEB128_SHIFT // 7 + 1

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


def _uleb128_length(name_len: int) -> bytes:
    """Encode *name_len* the way `kallsyms_names` does for a "big" symbol.

    Only the two-byte form is needed here (128 <= name_len < 16384), which
    covers both sides of `_MAX_KALLSYMS_NAME_LEN`.
    """
    assert 128 <= name_len < 16384
    return bytes([0x80 | (name_len & 0x7F), name_len >> 7])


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
        # ULEB128 encoding of 16384 (2**14) needs three length bytes: two
        # groups alone only cover 14 bits (max 16383), so a third group is
        # required and `_read_name_length`'s `while ... & 0x80` loop must run
        # once before the final, non-continuation byte terminates it.
        #   byte0 = 0x80 | (16384        & 0x7F) = 0x80  (continuation)
        #   byte1 = 0x80 | ((16384 >> 7) & 0x7F) = 0x80  (continuation)
        #   byte2 =        (16384 >> 14)         = 0x01  (terminator)
        length_prefix = bytes([0x80, 0x80, 0x01])
        compressed = bytes([ord("A")]) * 16384  # every token index -> "A"
        data = length_prefix + compressed

        # The length decoder still walks the whole chain and reports 16384.
        assert KallsymsScanner._read_name_length(data, 0) == (16384, 3)

        # `_decode_first_n_symbols` no longer expands it: 16384 is far above
        # `_MAX_KALLSYMS_NAME_LEN`, so no real kallsyms entry can declare it
        # and the expansion (the O(name_len) join) must not run. See
        # TestKallsymsNameLengthBound for the bound's own tests.
        scanner = KallsymsScanner()
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=1
        )
        assert decoded == []
        assert pos == len(length_prefix)  # past the length bytes only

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
        decoded, pos = scanner._decode_first_n_symbols(data, names_start=0, tokens=tokens, count=1)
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
        data = _two_byte_entry("T", "f") + _two_byte_entry("T", "g") + _two_byte_entry("T", "h")
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=2
        )
        assert decoded == [("T", "f"), ("T", "g")]
        assert pos == 6  # 2 entries * 3 bytes each; third entry untouched


class TestKallsymsNameLengthBound:
    """`_MAX_KALLSYMS_NAME_LEN` stops both name walks on an absurd length.

    A candidate table that actually points at kernel text decodes machine
    code as a `kallsyms_names` entry, and the ULEB128 branch then reports
    lengths in the millions. Without an upper bound the decompression join
    runs for every one of them -- measured at ~0.7 s per candidate and 52.5 s
    for the worst, against ~12 ms for a real table. Every *oversized* case
    below keeps the whole declared name inside the buffer, so
    `pos + name_len > len(data)` can never fire: the bound is the only thing
    that can stop the walk, which is what makes those tests fail if it is
    removed. The at-bound and realistic-name cases pull the other way -- they
    pass with or without the bound, and exist to catch it being tightened
    (512 -> 128) or turned into a `>=`.
    """

    def test_decode_stops_when_name_length_exceeds_bound(self) -> None:
        scanner = KallsymsScanner()
        over = _MAX_KALLSYMS_NAME_LEN + 1
        first = _two_byte_entry("T", "f")
        # The oversized entry's bytes are all present, so the truncation
        # half of the guard cannot be what rejects it.
        second = _uleb128_length(over) + bytes([ord("A")]) * over
        data = first + second
        assert len(data) >= len(first) + 2 + over

        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=5
        )
        assert decoded == [("T", "f")]
        assert pos == len(first) + 2  # past the two length bytes only

    def test_decode_accepts_name_length_exactly_at_bound(self) -> None:
        scanner = KallsymsScanner()
        at = _MAX_KALLSYMS_NAME_LEN
        data = _uleb128_length(at) + bytes([ord("A")]) * at
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=1
        )
        assert decoded == [("A", "A" * (at - 1))]
        assert pos == len(data)

    def test_realistic_short_name_still_decodes(self) -> None:
        scanner = KallsymsScanner()
        # 84 characters is the longest name in a real 311k-symbol 6.14 ISF,
        # and it uses the single-byte length form. The bound must not touch it.
        name = "__UNIQUE_ID___addressable_kallsyms_lookup_name".ljust(84, "x")
        data = bytes([1 + len(name), ord("T")]) + name.encode()
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=1
        )
        assert decoded == [("T", name)]
        assert pos == len(data)

    def test_names_span_returns_none_when_name_length_exceeds_bound(self) -> None:
        over = _MAX_KALLSYMS_NAME_LEN + 1
        data = _uleb128_length(over) + bytes([ord("A")]) * over
        assert KallsymsScanner._names_span(data, names_start=0, count=1) is None

    def test_names_span_accepts_name_length_exactly_at_bound(self) -> None:
        at = _MAX_KALLSYMS_NAME_LEN
        data = _uleb128_length(at) + bytes([ord("A")]) * at
        span = KallsymsScanner._names_span(data, names_start=0, count=1)
        assert span == len(data)

    def test_names_span_stops_at_oversized_entry_after_valid_ones(self) -> None:
        # Two well-formed entries then an oversized one: the walk must report
        # None rather than a span that silently includes the garbage entry,
        # because that span is what gates the published kallsyms_markers
        # anchor in `_marker_names_failure`.
        over = _MAX_KALLSYMS_NAME_LEN + 1
        prefix = _two_byte_entry("T", "f") + _two_byte_entry("T", "g")
        data = prefix + _uleb128_length(over) + bytes([ord("A")]) * over
        assert KallsymsScanner._names_span(data, names_start=0, count=3) is None
        # The same buffer measured over only the two good entries is fine.
        assert KallsymsScanner._names_span(data, names_start=0, count=2) == len(prefix)


class TestUleb128ShiftCap:
    """`_MAX_ULEB128_SHIFT` bounds the length *encoding*, not the name length.

    `_MAX_KALLSYMS_NAME_LEN` cannot help here: it is applied by the callers,
    which do not see a value until the whole chain has been read. A run of
    continuation bytes in non-name data -- an 0xFF-filled page, an MMIO hole,
    both common in real images -- would otherwise make `_read_name_length`
    grow a bignum one byte at a time across the entire run, which is O(N^2)
    for the up-to-16 MB buffers this function is handed.
    """

    def test_continuation_run_stops_after_a_bounded_number_of_bytes(self) -> None:
        # Every byte has the 0x80 continuation bit set, so nothing in the
        # data ever terminates the chain: only the shift cap can. The
        # returned `pos` is the observable proof of how many bytes were
        # consumed -- 1 lead byte + 2 continuation bytes (shift 7 and 14)
        # + 1 final group. Without the cap this walks all 200_000 bytes.
        data = b"\xff" * 200_000
        name_len, pos = KallsymsScanner._read_name_length(data, 0)
        # Pin the cap by name as well as by its effect, so changing the
        # constant fails here rather than only in an opaque byte count.
        assert _MAX_ULEB128_SHIFT == 14
        assert pos == _CAPPED_LENGTH_BYTES == 4
        # The value is still far above the name-length bound, so the callers
        # reject it exactly as they reject any other absurd length.
        assert name_len > _MAX_KALLSYMS_NAME_LEN

    def test_continuation_run_is_rejected_by_both_walks(self) -> None:
        # The two bounds compose, and this buffer isolates the second one.
        # Every byte still carries the 0x80 continuation bit, so only the
        # shift cap can stop the length read (proved by `pos`); but the
        # payload bits declare 1024, which is small enough that
        # `pos + name_len` stays inside the buffer. So the *only* clause that
        # can reject the entry is the name-length bound -- raise
        # `_MAX_KALLSYMS_NAME_LEN` and both assertions below fail.
        scanner = KallsymsScanner()
        declared = 1024
        assert declared > _MAX_KALLSYMS_NAME_LEN
        # 0x80 | (1024 >> 7) << ... : lead group 0, second group 8 -> 8 << 7.
        chain = bytes([0x80, 0x80 | (declared >> 7), 0x80, 0x80])
        data = chain + b"\xff" * (200_000 - len(chain))
        assert KallsymsScanner._read_name_length(data, 0) == (
            declared,
            _CAPPED_LENGTH_BYTES,
        )
        assert len(data) > _CAPPED_LENGTH_BYTES + declared  # in-bounds, so not that clause
        assert KallsymsScanner._names_span(data, names_start=0, count=1) is None
        decoded, pos = scanner._decode_first_n_symbols(
            data, names_start=0, tokens=TOKENS_IDENTITY, count=256
        )
        assert decoded == []
        assert pos == _CAPPED_LENGTH_BYTES  # stopped after the bounded length read

    def test_two_byte_chain_at_the_cap_is_unaffected(self) -> None:
        # 512 is the largest length a real entry can carry and needs only a
        # two-byte chain (shift 7), well inside the cap.
        at = _MAX_KALLSYMS_NAME_LEN
        assert KallsymsScanner._read_name_length(_uleb128_length(at), 0) == (at, 2)


class TestReadTypedArray:
    """`_read_typed_array` reads a fixed-width array, clipping on overrun."""

    def test_normal_path_reads_requested_number_of_values(self) -> None:
        values = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444]
        data = b"\x00" * 4 + struct.pack("<4I", *values)
        result = KallsymsScanner._read_typed_array(
            data,
            table_start=4,
            num_syms=4,
            endian="<",
            fmt_char="I",
            elem_size=4,
        )
        assert result == values

    def test_request_past_end_of_buffer_clips_to_available_count(self) -> None:
        # Only 3 u32 slots (12 bytes) exist, but num_syms asks for 10.
        # The implementation must clip to floor(12/4) == 3 elements
        # rather than raising or reading past the buffer.
        values = [1, 2, 3]
        data = struct.pack("<3I", *values)
        result = KallsymsScanner._read_typed_array(
            data,
            table_start=0,
            num_syms=10,
            endian="<",
            fmt_char="I",
            elem_size=4,
        )
        assert result == values
        assert len(result) == 3


class TestCheckAddressFormat:
    """`_check_address_format` is True when >=3/4 of samples satisfy predicate."""

    def test_returns_false_when_sample_would_read_past_buffer(self) -> None:
        data = b"\x00" * 8  # only two 4-byte slots available
        always_true: Callable[[int], bool] = lambda v: True  # noqa: E731
        result = KallsymsScanner._check_address_format(
            data,
            table_start=0,
            sample_count=4,
            endian="<",
            fmt_char="I",
            elem_size=4,
            predicate=always_true,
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
    def test_threshold_boundary(self, values: list[int], floor: int, expected: bool) -> None:
        # sample_count * 3 // 4 == 3 of 4 samples must satisfy `v >= floor`
        # for the sample to count as plausible; each case sits at, above, or
        # just below that 3-of-4 threshold.
        data = struct.pack("<4I", *values)
        result = KallsymsScanner._check_address_format(
            data,
            table_start=0,
            sample_count=4,
            endian="<",
            fmt_char="I",
            elem_size=4,
            predicate=lambda v: v >= floor,
        )
        assert result is expected
