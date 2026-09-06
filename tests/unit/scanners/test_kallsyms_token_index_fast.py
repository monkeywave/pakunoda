"""Tests for KallsymsScanner's token-index-first fast path.

Covers `_search_token_index_fast` (the mmap pattern-scan + backward
reconstruction path), `_is_valid_token_index_fast`'s rejection branches, and
`_validate_token_index`'s bounds/zero-prefix checks -- the lines the existing
suite (`test_kallsyms_scanner.py`) exercises indirectly but never lands on
directly.

Fixture helpers mirror `test_kallsyms_scanner.py`'s `_write_temp` /
`_pack_token_index` and the suffix-sharing token table built in
`TestReconstructTokenTableSuffixSharing`, copied here rather than imported so
this file stays self-contained.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.mips import MIPS32BEArch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import KALLSYMS_TOKEN_INDEX_SIZE
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.scanners.kallsyms_scanner import DecodedTable, KallsymsScanner

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition, ScanRegion


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


def _pack_token_index(values: list[int], endian: str = "<") -> bytes:
    assert len(values) == 256
    return struct.pack(f"{endian}256H", *values)


def _decoded_stub() -> DecodedTable:
    """A decode result with a non-empty `symbols`, shared by every fast-path test.

    `_search_token_index_fast` only builds a `ScanResult` when `decoded.symbols`
    is truthy (see the `if decoded and decoded.symbols:` gate right after the
    decode call), so an empty `symbols` dict would make a test's result collapse
    to `None` for a reason unrelated to what it means to assert -- which is
    exactly the bug a prior version of the non-monotonic test had. Module-level
    so the suites that need it cannot drift apart on this point.
    """
    return DecodedTable(
        symbols={"startup_64": 0xFFFFFFFF81000000},
        symbol_types={"startup_64": "T"},
        base=None,
    )


def _linear_values(step: int) -> list[int]:
    """A trivially valid, monotonically increasing 256-entry token_index.

    values[0] = 0, values[i] = i * step.  With step in a few bytes this
    satisfies `_is_valid_token_index_fast`: first entry zero, every step
    within 1..48, and values[255] = 255 * step landing inside [200, 4000]
    for the step sizes used below.
    """
    return [i * step for i in range(256)]


def _suffix_sharing_table() -> tuple[bytes, list[int]]:
    """A 516-byte token_table + matching values array that
    `_reconstruct_token_table_backward` can actually decode.

    Byte map (offsets relative to the start of the table):
        0..5    "_text\\0"   token[0] = "_text"
        1..5    (same bytes) token[1] = "text"  (suffix-shares token[0])
        6..9    "abc\\0"     token[2] = "abc"
        10..515 253 * "x\\0" tokens[3..255], one per 2-byte slot

    This is the exact layout proven to round-trip in
    `TestReconstructTokenTableSuffixSharing` in test_kallsyms_scanner.py;
    reused verbatim here because the fast path needs a real reconstructible
    table, not just a valid index.
    """
    packed_head = b"_text\x00abc\x00"  # bytes 0-9
    packed_tail = b"".join(b"x\x00" for _ in range(253))  # 506 bytes
    packed = packed_head + packed_tail
    assert len(packed) == 516

    values: list[int] = [0, 1, 6]
    next_pos = 10
    for _ in range(253):
        values.append(next_pos)
        next_pos += 2
    assert len(values) == 256
    assert values[255] == 514
    return packed, values


class TestSearchTokenIndexFastNoMatch:
    """No candidate pattern anywhere in the region -> None, no false positive."""

    def test_returns_none_when_dump_has_no_index_pattern(self) -> None:
        path = _write_temp(b"\x00" * 8192)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )
            assert result is None
        finally:
            path.unlink()


class TestSearchTokenIndexFastReadFailure:
    """A pattern hit whose 512-byte read raises must be skipped, not fatal."""

    def test_hit_at_file_tail_is_skipped_when_read_overruns(self) -> None:
        # Layout: [zero prefix][pattern "\x00\x00\x01\x00" as the LAST 4
        # bytes of the file].  The 4-byte scan pattern fits and is found,
        # but reading the full 512-byte token_index from that offset would
        # run past end-of-file, so dump.read raises OutOfBoundsError and
        # the loop must `continue` rather than propagate.
        prefix = b"\x00" * 4096
        tail = b"\x00\x00" + struct.pack("<H", 1)
        body = prefix + tail
        path = _write_temp(body)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )
            # The only candidate hit is unreadable at full size; no other
            # hits exist, so the scan must fall through to None rather than
            # raising.
            assert result is None
        finally:
            path.unlink()


class _ShortReadDump:
    """Stand-in whose `read` returns fewer bytes than requested without
    raising.

    `MemoryDump.read` cannot produce this: it either returns the full
    request or raises `OutOfBoundsError` on truncation (see
    `memory_dump.py::MemoryDump.read`).  This fake exists to drive a short
    (511-byte) buffer into the fast-path candidate loop -- but two
    independent guards reject it, not one.
    `_search_token_index_fast`'s own `len(idx_data) <
    KALLSYMS_TOKEN_INDEX_SIZE` check (the one this fixture is named after)
    catches it first; if that check were removed, the 511 bytes would still
    be rejected one line later by `_is_valid_token_index_fast`'s own
    `pos + KALLSYMS_TOKEN_INDEX_SIZE > len(data)` bounds guard. The test
    below therefore pins the observable outcome (a clean `None`, no crash)
    rather than isolating either line individually.
    """

    def __init__(self, hit_offset: int, pattern: bytes, short_by: int) -> None:
        self._hit_offset = hit_offset
        self._pattern = pattern
        self._short_by = short_by
        self.read_calls: list[tuple[int, int]] = []

    def scan_pattern(
        self, pattern: bytes, regions: list[ScanRegion], max_results: int = 512
    ) -> list[int]:
        return [self._hit_offset] if pattern == self._pattern else []

    def read(self, phys_offset: int, size: int) -> bytes:
        self.read_calls.append((phys_offset, size))
        return b"\x00" * (size - self._short_by)


class TestSearchTokenIndexFastShortRead:
    """A short (truncated) read for a candidate must be skipped, not crash."""

    def test_short_read_is_treated_as_a_miss(self) -> None:
        pattern = b"\x00\x00" + struct.pack("<H", 1)
        dump = _ShortReadDump(hit_offset=0x1000, pattern=pattern, short_by=1)
        scanner = KallsymsScanner()
        result = scanner._search_token_index_fast(
            dump, 0, 0x10000, X86_64Arch(), PakunodaConfig()  # type: ignore[arg-type]
        )
        assert result is None
        # The scanner did attempt the read -- confirms the miss came from
        # the length check, not from never reaching this candidate.
        assert (0x1000, KALLSYMS_TOKEN_INDEX_SIZE) in dump.read_calls


class _SecondReadFailsDump:
    """Dump stand-in whose index read succeeds but whose backward
    table-window read raises.

    A real `MemoryDump` can hit this too -- e.g. a LiME dump with a hole
    between the mapped segment start and the token_index, so the 512-byte
    index read lands inside the segment but the wider backward read runs
    off its edge -- but reproducing that with a real file means fabricating
    a second `DumpFormat`. Distinguishing by request size (512 = the index,
    anything else = the backward window) isolates the branch directly.
    """

    def __init__(self, hit_offset: int, pattern: bytes, idx_bytes: bytes) -> None:
        self._hit_offset = hit_offset
        self._pattern = pattern
        self._idx_bytes = idx_bytes
        self.read_calls: list[tuple[int, int]] = []

    def scan_pattern(
        self, pattern: bytes, regions: list[ScanRegion], max_results: int = 512
    ) -> list[int]:
        return [self._hit_offset] if pattern == self._pattern else []

    def read(self, phys_offset: int, size: int) -> bytes:
        self.read_calls.append((phys_offset, size))
        if size == len(self._idx_bytes):
            return self._idx_bytes
        raise RuntimeError("simulated unmapped backward window")


class TestSearchTokenIndexFastBackwardReadFailure:
    """A hit whose index read succeeds but whose backward table-window read
    raises must be skipped, not fatal."""

    def test_backward_read_failure_is_treated_as_a_miss(self) -> None:
        values = _linear_values(step=2)
        idx_bytes = _pack_token_index(values)
        pattern = b"\x00\x00" + struct.pack("<H", 2)
        dump = _SecondReadFailsDump(
            hit_offset=0x2000, pattern=pattern, idx_bytes=idx_bytes
        )
        scanner = KallsymsScanner()
        result = scanner._search_token_index_fast(
            dump, 0, 0x100000, X86_64Arch(), PakunodaConfig()  # type: ignore[arg-type]
        )
        assert result is None
        # Two reads attempted: the 512-byte index (succeeded) and the wider
        # backward table window (raised) -- proves the miss came from the
        # second read failing, not from the candidate being skipped earlier.
        assert len(dump.read_calls) == 2
        assert dump.read_calls[0] == (0x2000, KALLSYMS_TOKEN_INDEX_SIZE)
        assert dump.read_calls[1][1] != KALLSYMS_TOKEN_INDEX_SIZE


class TestSearchTokenIndexFastInvalidIndex:
    """A pattern hit whose bytes fail token_index validation is skipped.

    Both tests below lay down the *same* real, reconstructible token_table
    from `_suffix_sharing_table()` -- the exact layout
    `TestSearchTokenIndexFastSuccess` proves round-trips through
    `_reconstruct_token_table_backward` -- at the same offsets. The only
    difference is whether the token_index is monotonic. This pairing is
    what makes the negative case meaningful: without the positive control,
    a `None` result from the non-monotonic fixture could just as easily
    mean "the table was never reconstructible in the first place," which
    was the bug in the previous version of this test (an all-zero table
    region that `_reconstruct_token_table_backward` could never decode
    regardless of index validity).
    """

    @staticmethod
    def _decoded_stub() -> DecodedTable:
        # Delegates to the module-level helper of the same name, which the
        # kallsyms bound tests in test_scan_bounds.py also use. Kept as a method
        # so both tests below read unchanged.
        return _decoded_stub()

    @staticmethod
    def _build_fixture(values: list[int]) -> Path:
        # Layout identical to
        # TestSearchTokenIndexFastSuccess.test_valid_index_and_table_yield_scan_result:
        #   [0, table_read_start)      zero prefix
        #   [table_read_start, table_phys) 0xFF filler padding
        #   [table_phys, idx_offset)   the real `packed` token_table
        #   [idx_offset, idx_offset+512) token_index
        # `values[255]` is untouched by the monotonicity break below (only
        # values[100] changes), so this arithmetic -- copied verbatim from
        # the success test -- still holds for both fixtures.
        packed, _ = _suffix_sharing_table()
        idx_offset = 4096
        lookback = values[255] + 64
        assert lookback == 578
        table_read_start = idx_offset - lookback
        assert table_read_start == 3518
        table_phys = table_read_start + 62
        assert table_phys == 3580
        assert table_phys + len(packed) == idx_offset

        body = bytearray(b"\xff" * idx_offset)
        body[0:table_read_start] = b"\x00" * table_read_start
        body[table_phys : table_phys + len(packed)] = packed
        idx_bytes = _pack_token_index(values)
        body += idx_bytes
        return _write_temp(bytes(body))

    def test_monotonic_index_is_accepted_control(self) -> None:
        """Positive control for the test below: the unmodified
        suffix-sharing values are monotonic, so this exact table+index
        layout -- built by the same `_build_fixture` helper the negative
        test uses, just without the monotonicity break -- must yield a
        `ScanResult`, not `None`.  (`TestSearchTokenIndexFastSuccess`
        already proves this same layout end-to-end with a richer stub;
        this copy keeps the positive/negative pair self-contained in one
        class so the contrast is easy to read locally.)  This is what
        proves the negative test's `None` is caused by the broken
        monotonicity, not by some other property of the fixture.
        """
        _, values = _suffix_sharing_table()
        path = self._build_fixture(values)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                scanner._try_decode_symbols = (  # type: ignore[method-assign]
                    lambda *a, **kw: self._decoded_stub()
                )
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )
            assert isinstance(result, ScanResult)
        finally:
            path.unlink()

    def test_non_monotonic_index_is_rejected(self) -> None:
        # Same real, reconstructible table+index layout as the control
        # above (see `_build_fixture`), and the SAME non-empty
        # `_decoded_stub()` -- the fixtures differ ONLY in values[100],
        # which is pushed below values[99] here to break monotonicity.
        # `_reconstruct_token_table_backward` tolerates a corrupted
        # single-token offset (it degrades that one token to an empty
        # string rather than failing outright -- token 100 lands inside
        # token 98's trailing NUL in this layout), so this fixture would
        # still reach `_try_decode_symbols` and return a `ScanResult`
        # identical to the control's if `_is_valid_token_index_fast`
        # didn't reject it first on the monotonicity check.  That is the
        # difference from the previous version of this fixture, which
        # used an all-zero table region `_reconstruct_token_table_backward`
        # could never decode regardless of index validity -- making the
        # old assertion true for the wrong reason.
        _, values = _suffix_sharing_table()
        values[100] = values[99] - 1  # break monotonicity
        path = self._build_fixture(values)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                scanner._try_decode_symbols = (  # type: ignore[method-assign]
                    lambda *a, **kw: self._decoded_stub()
                )
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )
            assert result is None
        finally:
            path.unlink()


class TestSearchTokenIndexFastBackwardClamp:
    """The backward lookback must never read before the region start."""

    def test_lookback_past_region_start_is_pinned_and_still_attempted(self) -> None:
        # values[255] = 510 -> lookback = 510 + 64 = 574.  Placing the index
        # at phys_offset=540 with start=0 makes phys_offset - lookback = -34,
        # which is before `start`, so table_read_start must clamp to 0
        # (actual_lookback becomes 540, not 574).  540 >= values[255], so
        # the `len(table_data) < values[255]` length gate is *not* what
        # stops this candidate -- reconstruction is genuinely attempted, and
        # we assert
        # on the exact byte count it receives to prove the clamp happened.
        values = _linear_values(step=2)
        assert values[255] == 510
        idx_offset = 540
        assert idx_offset % 4 == 0
        idx_bytes = _pack_token_index(values)
        body = bytearray(b"\x00" * (idx_offset + len(idx_bytes)))
        body[idx_offset : idx_offset + len(idx_bytes)] = idx_bytes
        path = _write_temp(bytes(body))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                captured: dict[str, Any] = {}

                def _fake_reconstruct(
                    data: bytes,
                    index_offset_in_data: int,
                    values_arg: list[int],
                    config: PakunodaConfig,
                ) -> tuple[list[str] | None, int]:
                    captured["data_len"] = len(data)
                    captured["index_offset_in_data"] = index_offset_in_data
                    return None, 0

                scanner._reconstruct_token_table_backward = (  # type: ignore[method-assign]
                    _fake_reconstruct
                )
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )
            assert result is None
            # table_read_start clamped to 0 -> actual_lookback == idx_offset
            # (540), not the unclamped lookback of 574.
            assert captured["data_len"] == idx_offset
            assert captured["index_offset_in_data"] == idx_offset
        finally:
            path.unlink()


class TestSearchTokenIndexFastShortTableData:
    """When the clamped backward window is smaller than values[255], the
    candidate is rejected before reconstruction is even attempted."""

    def test_table_data_shorter_than_last_token_offset_is_skipped(self) -> None:
        # values[255] = 510 requires at least 510 bytes of backing table
        # data.  Placing the index at phys_offset=200 with start=0 clamps
        # the backward read to 200 bytes -- strictly less than 510 -- so
        # the scanner must `continue` without ever calling
        # `_reconstruct_token_table_backward`.
        values = _linear_values(step=2)
        assert values[255] == 510
        idx_offset = 200
        assert idx_offset % 4 == 0
        idx_bytes = _pack_token_index(values)
        body = bytearray(b"\x00" * (idx_offset + len(idx_bytes)))
        body[idx_offset : idx_offset + len(idx_bytes)] = idx_bytes
        path = _write_temp(bytes(body))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                reconstruct_calls: list[object] = []
                scanner._reconstruct_token_table_backward = (  # type: ignore[method-assign]
                    lambda *a, **kw: reconstruct_calls.append(a) or (None, 0)
                )
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )
            assert result is None
            assert reconstruct_calls == []
        finally:
            path.unlink()


class TestSearchTokenIndexFastBigEndian:
    """The prefix-scan byte order must follow arch.endianness, not assume LE.

    No dedicated big-endian x86/arm64 arch exists in `src/pakunoda/arch/`;
    `MIPS32BEArch` (endianness.value == ">") is the only big-endian
    ArchDefinition in the codebase, so it stands in here purely to reach the
    `struct.pack(">H", val1)` big-endian branch of the prefix scan.
    """

    def test_big_endian_prefix_finds_a_big_endian_packed_index(self) -> None:
        # values[1] = 2 packed big-endian gives the 4-byte prefix
        # b"\x00\x00\x00\x02".  Packed little-endian this would read as
        # b"\x00\x00\x02\x00" -- a different pattern -- so a hit here is
        # proof the scan actually used ">" packing, not "<".
        values = _linear_values(step=2)
        idx_bytes = _pack_token_index(values, endian=">")
        idx_offset = 4096
        body = bytearray(b"\x00" * (idx_offset + len(idx_bytes)))
        body[idx_offset : idx_offset + len(idx_bytes)] = idx_bytes
        path = _write_temp(bytes(body))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                captured: dict[str, Any] = {}

                def _fake_reconstruct(
                    data: bytes,
                    index_offset_in_data: int,
                    values_arg: list[int],
                    config: PakunodaConfig,
                ) -> tuple[list[str] | None, int]:
                    captured["values"] = values_arg
                    return None, 0

                scanner._reconstruct_token_table_backward = (  # type: ignore[method-assign]
                    _fake_reconstruct
                )
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), MIPS32BEArch(), PakunodaConfig()
                )
            assert result is None
            # Reconstruction was reached at all only if the big-endian
            # unpack produced a valid-looking index (values[0] == 0), which
            # would not happen had the scan used little-endian packing to
            # search for the hit in the first place.
            assert captured["values"][0] == 0
            assert captured["values"][1] == 2
        finally:
            path.unlink()


class TestSearchTokenIndexFastSuccess:
    """End-to-end: a real, reconstructible token_table + valid token_index
    yields a ScanResult built from the decoded symbols."""

    def test_valid_index_and_table_yield_scan_result(self) -> None:
        packed, values = _suffix_sharing_table()
        assert values[255] == 514

        # Layout of the dump (all offsets absolute, physical == file offset
        # for a RawFormat dump):
        #   [0, 3518)    zero prefix, outside the backward lookback window
        #   [3518, 3580) filler (0xFF, non-printable so the backward search
        #                cannot mistake it for token content) -- this is
        #                the "extra padding" _search_token_index_fast reads
        #                on top of values[255] before it knows the real
        #                table start
        #   [3580, 4096) `packed` token_table (516 bytes, see
        #                _suffix_sharing_table's docstring for its map)
        #   [4096, 4608) token_index: struct.pack("<256H", *values)
        #
        # lookback = values[255] + 64 = 514 + 64 = 578, so
        # table_read_start = 4096 - 578 = 3518, and the table itself sits
        # immediately before physical offset 4096: [3580, 4096).
        idx_offset = 4096
        lookback = values[255] + 64
        assert lookback == 578
        table_read_start = idx_offset - lookback
        assert table_read_start == 3518
        table_phys = table_read_start + 62  # 62-byte filler before the table
        assert table_phys == 3580
        assert table_phys + len(packed) == idx_offset

        body = bytearray(b"\xff" * idx_offset)
        body[0:table_read_start] = b"\x00" * table_read_start
        body[table_phys : table_phys + len(packed)] = packed
        idx_bytes = _pack_token_index(values)
        body += idx_bytes
        assert len(body) == idx_offset + len(idx_bytes)

        path = _write_temp(bytes(body))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                calls: list[tuple[Any, ...]] = []
                stub = DecodedTable(
                    symbols={"startup_64": 0xFFFFFFFF81000000},
                    symbol_types={"startup_64": "T"},
                    base=None,
                )

                def _fake_try_decode_symbols(
                    dump_arg: MemoryDump,
                    phys_offset_arg: int,
                    tokens_arg: list[str],
                    arch_arg: ArchDefinition,
                    config_arg: PakunodaConfig,
                    *,
                    token_index_phys: int | None = None,
                ) -> DecodedTable:
                    calls.append(
                        (dump_arg, phys_offset_arg, tokens_arg, token_index_phys)
                    )
                    return stub

                scanner._try_decode_symbols = (  # type: ignore[method-assign]
                    _fake_try_decode_symbols
                )
                result = scanner._search_token_index_fast(
                    dump, 0, len(dump), X86_64Arch(), PakunodaConfig()
                )

            assert isinstance(result, ScanResult)
            assert result.artifact_type == "kallsyms"
            assert "token_index_first" in result.evidence
            assert "token_table_backward" in result.evidence
            assert "token_index_valid" in result.evidence

            # The decode call is the invariant worth guarding: it must run
            # against the physical addresses this fixture actually laid the
            # table and index out at, not merely return "some" result.
            assert len(calls) == 1
            _dump_arg, phys_offset_arg, tokens_arg, token_index_phys = calls[0]
            assert phys_offset_arg == table_phys
            assert token_index_phys == idx_offset
            assert tokens_arg[0] == "_text"
            assert tokens_arg[1] == "text"
            assert tokens_arg[2] == "abc"
        finally:
            path.unlink()


class TestIsValidTokenIndexFastRejections:
    """Rejection branches of `_is_valid_token_index_fast` the acceptance
    tests in test_kallsyms_scanner.py never exercise."""

    def test_rejects_nonzero_first_value(self) -> None:
        values = _linear_values(step=2)
        values[0] = 1
        data = _pack_token_index(values)
        valid, vals_out = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
        assert valid is False
        # values are still returned even on rejection (caller may log them).
        assert vals_out[0] == 1

    @pytest.mark.parametrize("bad_value1", [0, 32])
    def test_rejects_values1_out_of_range(self, bad_value1: int) -> None:
        values = _linear_values(step=2)
        values[1] = bad_value1
        data = _pack_token_index(values)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
        assert valid is False

    @pytest.mark.parametrize("bad_last", [100, 4001])
    def test_rejects_last_value_out_of_range(self, bad_last: int) -> None:
        # 255 steps of 1 each keeps every diff within bounds; only the
        # final value is pushed outside [200, 4000].
        values = [0] + list(range(1, 255)) + [bad_last]
        assert len(values) == 256
        data = _pack_token_index(values)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
        assert valid is False


class TestValidateTokenIndexBoundsAndZeroPrefix:
    """`_validate_token_index`'s length guard and zero-prefix check, used by
    the slow (full token_table scan) path rather than the fast path."""

    def test_rejects_when_data_too_short_for_index(self) -> None:
        scanner = KallsymsScanner()
        data = b"\x00" * 10  # far short of KALLSYMS_TOKEN_INDEX_SIZE
        assert scanner._validate_token_index(data, 0, [], "<") is False

    def test_rejects_nonzero_first_entry(self) -> None:
        scanner = KallsymsScanner()
        values = _linear_values(step=2)
        values[0] = 1
        data = _pack_token_index(values)
        assert scanner._validate_token_index(data, 0, [], "<") is False
