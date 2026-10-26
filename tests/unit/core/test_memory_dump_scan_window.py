"""Windowed scans: bounded resident memory, hits identical to one unwindowed search.

`MemoryDump` scans search at most *scan_window* bytes at a time and, with
*drop_after_scan*, through short-lived per-window mappings, so an 8.6 GB image
no longer ends a scan fully resident. The contract pinned here is that the
windowing is invisible in the results: every scan below is compared against
the same dump opened with one window spanning everything, searched in place --
exactly the pre-windowing search.
"""

from __future__ import annotations

import contextlib
import gc
import mmap
import re
import tempfile
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.base import ScanRegion
from pakunoda.core import memory_dump as md
from pakunoda.core.memory_dump import (
    _SEAM_WINDOW,
    _UNWINDOWED,
    MemoryDump,
    RawFormat,
    _aligned_literal_hits,
    _is_aligned,
    _match_spans,
    _regex_finder,
    _ScanWindowing,
    _windows,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from tests.conftest import LimeFactory

_ONE_WINDOW = 1 << 62
_ODD_WINDOWS = (1, 3, 7, 1000, 4093, 4096, 4097)


def _everywhere(size: int, alignment: int = 1) -> list[ScanRegion]:
    return [ScanRegion(start=0, end=size, alignment=alignment)]


class _Pair:
    """The same raw bytes opened windowed and as the unwindowed reference."""

    def __init__(self, stack: ExitStack, path: Path, scan_window: int) -> None:
        size = path.stat().st_size
        self.size = size
        self.windowed = stack.enter_context(
            MemoryDump(path, RawFormat(size), scan_window=scan_window)
        )
        self.reference = stack.enter_context(
            MemoryDump(path, RawFormat(size), scan_window=_ONE_WINDOW, drop_after_scan=False)
        )

    def pattern(self, needle: bytes, alignment: int = 1, max_results: int = 1024) -> list[int]:
        regions = _everywhere(self.size, alignment)
        got = self.windowed.scan_pattern(needle, regions, max_results)
        assert got == self.reference.scan_pattern(needle, regions, max_results)
        return got

    def regex(
        self, pattern: re.Pattern[bytes], alignment: int = 1, max_results: int = 1024
    ) -> list[int]:
        regions = _everywhere(self.size, alignment)
        got = self.windowed.scan_regex(pattern, regions, max_results)
        assert got == self.reference.scan_regex(pattern, regions, max_results)
        return got


@pytest.fixture
def raw_pair(tmp_path: Path) -> Iterator[Callable[[bytes, int], _Pair]]:
    with ExitStack() as stack:

        def build(data: bytes, scan_window: int) -> _Pair:
            path = tmp_path / f"raw-{len(list(tmp_path.iterdir()))}.bin"
            path.write_bytes(data)
            return _Pair(stack, path, scan_window)

        yield build


# ── helpers ──────────────────────────────────────────────────────────


class TestHelpers:
    def test_windows_cover_the_span_in_order(self) -> None:
        assert list(_windows(5, 17, 4)) == [(5, 9), (9, 13), (13, 17)]

    def test_windows_of_an_empty_span(self) -> None:
        assert list(_windows(5, 5, 4)) == []

    def test_is_aligned(self) -> None:
        assert _is_aligned(7, 1)
        assert _is_aligned(8, 4)
        assert not _is_aligned(6, 4)

    def test_aligned_literal_hits_stops_at_stop_but_reads_to_search_end(self) -> None:
        buffer = b"..ab..ab..ab"
        assert list(_aligned_literal_hits(buffer, b"ab", 0, 7, 8, 0, 1)) == [2, 6]

    def test_aligned_literal_hits_steps_one_byte_past_a_misaligned_hit(self) -> None:
        assert list(_aligned_literal_hits(b"aaaa", b"aa", 0, 4, 4, 0, 2)) == [0, 2]
        assert list(_aligned_literal_hits(b"xaaaa", b"aa", 0, 5, 5, 1, 2)) == [1, 3]

    def test_match_spans_are_plain_tuples(self) -> None:
        assert list(_match_spans(re.compile(b"b+"), b"abbcb", 0, 5)) == [(1, 3), (4, 5)]

    def test_unwindowed_searches_the_buffer_itself(self) -> None:
        with _UNWINDOWED.open(b"xyz", 0, 3) as (view, base):
            assert (view, base) == (b"xyz", 0)

    def test_scan_window_must_be_positive(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="scan_window"):
            MemoryDump(tmp_path / "unused", scan_window=0)

    def test_positional_args_still_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "d.bin"
        path.write_bytes(b"\x00" * 64 + b"NEEDLE")
        with MemoryDump(path, RawFormat(70)) as dump:
            assert dump.scan_pattern(b"NEEDLE", _everywhere(70)) == [64]


# ── literal scans ────────────────────────────────────────────────────


class TestLiteralWindowBoundaries:
    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    @pytest.mark.parametrize("shift", range(-8, 2))
    def test_a_needle_straddling_every_window_boundary(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int, shift: int
    ) -> None:
        start = max(0, 3 * window + shift)
        data = bytearray(b"\x00" * (start + 64))
        data[start : start + 8] = b"KALLSYMS"
        assert raw_pair(bytes(data), window).pattern(b"KALLSYMS") == [start]

    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    def test_a_needle_ending_exactly_at_the_dump_end(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        data = b"\x00" * 5000 + b"TAIL"
        assert raw_pair(data, window).pattern(b"TAIL") == [5000]

    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    def test_overlapping_occurrences_stay_non_overlapping(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        hits = raw_pair(b"A" * 9001, window).pattern(b"AAA", max_results=10_000)
        assert hits == list(range(0, 8999, 3))

    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    def test_misaligned_hits_step_one_byte(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        raw_pair(b"xAAAAAAAAAy" * 700, window).pattern(b"AAA", alignment=4)

    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    @pytest.mark.parametrize("cap", [1, 2, 5, 37])
    def test_max_results_is_honoured(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int, cap: int
    ) -> None:
        hits = raw_pair(b"..ab" * 3000, window).pattern(b"ab", max_results=cap)
        assert hits == [2 + 4 * i for i in range(cap)]


class TestLimeSegments:
    @pytest.mark.parametrize("window", (1, 5, 100, 4096))
    def test_touching_and_gapped_segments_match_the_reference(
        self, lime_dump: LimeFactory, window: int
    ) -> None:
        segments = (
            (0x0, b"\x00" * 0xFFC + b"SEAM"),
            (0x1000, b"LINE" + b"\x00" * 0x7F8 + b"Linux"),
            (0x1801, b" version" + b"\x00" * 0x7F7),
            (0x9000, b"\x00" * 0x10 + b"SEAMLINE" + b"\x00" * 0xE8),
        )
        reference = lime_dump(*segments)
        regions = _everywhere(0x10000)
        expected = reference.scan_pattern(b"SEAMLINE", regions)
        assert expected == [0xFFC, 0x9010]
        windowed = lime_dump(*segments)
        windowed._windowing = md._ScanWindowing(size=window, open=windowed._window_mapping)
        assert windowed.scan_pattern(b"SEAMLINE", regions) == expected
        pattern = re.compile(b"Linux version")
        assert windowed.scan_regex(pattern, regions) == reference.scan_regex(pattern, regions)


# ── regex scans ──────────────────────────────────────────────────────


class TestRegexWindowBoundaries:
    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    def test_lookahead_across_a_boundary(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        data = (b"\x00" * 13 + b"ab" + b"\x00" * 3 + b"cd") * 600
        pair = raw_pair(data, window)
        assert pair.regex(re.compile(rb"ab(?=\x00{3}cd)"))
        assert pair.regex(re.compile(rb"(?=ab)"), alignment=2) is not None

    @pytest.mark.parametrize("window", _ODD_WINDOWS)
    def test_lookbehind_across_a_boundary(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        data = (b"\x00" * 11 + b"xy" + b"z") * 700
        assert raw_pair(data, window).regex(re.compile(rb"(?<=xy)z"))

    def test_lookbehind_into_the_previous_window_mapping(
        self, raw_pair: Callable[[bytes, int], _Pair]
    ) -> None:
        granule = mmap.ALLOCATIONGRANULARITY
        data = b"\x00" * (granule - 2) + b"xyz" + b"\x00" * 100
        assert raw_pair(data, granule).regex(re.compile(rb"(?<=xy)z")) == [granule]

    def test_a_truncated_greedy_match_does_not_resume_early(
        self, raw_pair: Callable[[bytes, int], _Pair]
    ) -> None:
        data = b"X" + b"aX" * (2 * _SEAM_WINDOW) + b"Z"
        assert raw_pair(data, 64).regex(re.compile(rb"X[^Z]*")) == [0]

    def test_an_end_anchor_is_not_faked_at_the_view_end(
        self, raw_pair: Callable[[bytes, int], _Pair]
    ) -> None:
        data = b"\x00" * (_SEAM_WINDOW + 300) + b"END"
        assert raw_pair(data, 64).regex(re.compile(rb"\x00+\Z")) == []

    @pytest.mark.parametrize("window", (64, 4096))
    def test_a_greedy_match_longer_than_the_seam_window(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        data = b"\x00" * 100 + b"X" + b"y" * (3 * _SEAM_WINDOW) + b"\x00" * 50
        pair = raw_pair(data, window)
        assert pair.regex(re.compile(rb"Xy+")) == [100]

    def test_end_anchor_is_not_faked_at_a_window_bound(
        self, raw_pair: Callable[[bytes, int], _Pair]
    ) -> None:
        data = b"\x00" * 3 * _SEAM_WINDOW + b"END"
        pair = raw_pair(data, 7)
        assert pair.regex(re.compile(rb"\x00\Z")) == []
        assert pair.regex(re.compile(rb"END\Z")) == [3 * _SEAM_WINDOW]

    @pytest.mark.parametrize("cap", [1, 3, 50])
    def test_max_results_is_honoured(
        self, raw_pair: Callable[[bytes, int], _Pair], cap: int
    ) -> None:
        hits = raw_pair(b"\x00\x01\x02\x03" * 5000, 4097).regex(
            re.compile(rb"\x01\x02|\x03\x00"), max_results=cap
        )
        assert len(hits) == cap

    @pytest.mark.parametrize("window", (1, 4, 4097))
    def test_an_empty_match_before_a_cut_match_is_not_repeated(
        self, raw_pair: Callable[[bytes, int], _Pair], window: int
    ) -> None:
        """Regression: re-searching a cut match from an empty one re-yielded the empty one."""
        data = b"a" * 10 + b"\x00" * (2 * _SEAM_WINDOW + 808) + b"cd"
        hits = raw_pair(data, window).regex(re.compile(rb"\x00*"))
        assert hits == [*range(11), 2 * _SEAM_WINDOW + 818, 2 * _SEAM_WINDOW + 819]

    def test_a_cut_match_is_re_searched_through_windows_not_the_whole_buffer(self) -> None:
        """Regression: the re-search after a cut match ran over the whole-file mapping.

        The buffer handed in is a decoy of zeros; only the window opener serves
        the real bytes. A search of the buffer itself would find nothing.
        """
        data = b"\x00" * 100 + b"X" + b"y" * (3 * _SEAM_WINDOW) + b"\x00" * (16 * _SEAM_WINDOW)
        opened: list[int] = []

        @contextlib.contextmanager
        def real_bytes(_buffer: object, lo: int, hi: int) -> Iterator[tuple[bytes, int]]:
            opened.append(hi - lo)
            yield data[lo:hi], lo

        windowing = _ScanWindowing(size=64, open=real_bytes)  # type: ignore[arg-type]
        decoy = bytes(len(data))
        hits = _regex_finder(re.compile(rb"Xy+"))(decoy, 0, len(data), 0, 1, windowing)
        assert list(hits) == [100]
        assert max(opened) < len(data)

    @pytest.mark.parametrize("window", (1, 2, 4097))
    def test_empty_matches(self, raw_pair: Callable[[bytes, int], _Pair], window: int) -> None:
        raw_pair(b"ab\x00cd" * 1000, window).regex(re.compile(rb"\x00*"))


# ── window mappings are made and released ────────────────────────────


class _MappingSpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.views: list[object] = []
        original = MemoryDump._window_mapping
        spy = self

        def recording(dump: MemoryDump, buffer: object, lo: int, hi: int) -> object:
            context = original(dump, buffer, lo, hi)  # type: ignore[arg-type]
            view, base = context.__enter__()
            spy.views.append(view)
            return _Entered(context, view, base)

        monkeypatch.setattr(MemoryDump, "_window_mapping", recording)


class _Entered:
    def __init__(self, context: object, view: object, base: int) -> None:
        self._context, self._value = context, (view, base)

    def __enter__(self) -> object:
        return self._value

    def __exit__(self, *exc: object) -> None:
        self._context.__exit__(*exc)  # type: ignore[attr-defined]


class TestWindowMappings:
    def _scan(self, path: Path, **kwargs: object) -> list[int]:
        size = path.stat().st_size
        with MemoryDump(path, RawFormat(size), **kwargs) as dump:  # type: ignore[arg-type]
            return dump.scan_pattern(b"HIT", _everywhere(size)) + dump.scan_regex(
                re.compile(b"HIT"), _everywhere(size)
            )

    def test_drop_after_scan_maps_each_window_and_unmaps_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "d.bin"
        path.write_bytes((b"\x00" * 1000 + b"HIT") * 40)
        spy = _MappingSpy(monkeypatch)
        hits = self._scan(path, scan_window=8192)
        assert hits[: len(hits) // 2] == hits[len(hits) // 2 :]
        assert len(spy.views) >= 2 * (40 * 1003 // 8192)
        assert all(view.closed for view in spy.views)  # type: ignore[attr-defined]

    def test_without_drop_after_scan_nothing_is_mapped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "d.bin"
        path.write_bytes((b"\x00" * 1000 + b"HIT") * 40)
        spy = _MappingSpy(monkeypatch)
        windowed = self._scan(path, scan_window=8192, drop_after_scan=False)
        assert spy.views == []
        assert windowed == self._scan(path)

    def test_a_scan_stopped_by_max_results_releases_its_window(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "d.bin"
        path.write_bytes(b"HIT" * 20000)
        spy = _MappingSpy(monkeypatch)
        with MemoryDump(path, RawFormat(60000), scan_window=4096) as dump:
            assert len(dump.scan_regex(re.compile(b"HIT"), _everywhere(60000), 3)) == 3
            assert len(dump.scan_pattern(b"HIT", _everywhere(60000), 3)) == 3
        gc.collect()
        assert spy.views and all(view.closed for view in spy.views)  # type: ignore[attr-defined]


# ── property: windowed == unwindowed ─────────────────────────────────


@settings(max_examples=150, deadline=None)
@given(
    data=st.binary(min_size=1, max_size=600).map(lambda b: bytes(c % 3 + 0x61 for c in b)),
    needle=st.binary(min_size=1, max_size=5).map(lambda b: bytes(c % 3 + 0x61 for c in b)),
    window=st.integers(min_value=1, max_value=80),
    alignment=st.sampled_from([1, 2, 4]),
    max_results=st.integers(min_value=1, max_value=40),
)
def test_windowed_scans_equal_one_window(
    data: bytes, needle: bytes, window: int, alignment: int, max_results: int
) -> None:
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        path = Path(tmp) / "d.bin"
        path.write_bytes(data)
        pair = _Pair(stack, path, window)
        pair.pattern(needle, alignment, max_results)
        pair.regex(re.compile(re.escape(needle)), alignment, max_results)
        pair.regex(
            re.compile(re.escape(needle[:1]) + b"(?=" + re.escape(needle[1:]) + b")"),
            alignment,
            max_results,
        )
        pair.regex(re.compile(re.escape(needle[:1]) + b"[ab]*"), alignment, max_results)
