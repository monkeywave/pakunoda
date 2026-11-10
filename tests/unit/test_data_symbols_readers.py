"""The shared readers `synthesize_data_symbols` and the /proc/net tier build on.

`_VaReader.raw` translates page by page (so a read crossing into vmalloc never
runs off its page into an unrelated frame), `_KernelFunctions` reads and decodes
each text symbol once, `_TextSymbolStarts` de-shifts a query instead of
re-shifting the table, `_KaslrFrame` is the one frame conversion, and
`_kernel_pointer_pairs` filters ``next`` once per distinct value.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.data_refs import DecodedFunction
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.symbol_synthesis.code_reads import _KernelFunctions, _TextSymbolStarts
from pakunoda.symbol_synthesis.frames import _KaslrFrame
from pakunoda.symbol_synthesis.module_ring import _kernel_pointer_pairs
from pakunoda.symbol_synthesis.readers import _PageMemo, _VaReader, page_memoised_reader
from tests.unit.test_pipeline_pointer_following import _StubDump

_ARCH = X86_64Arch()
_PAGE = _ARCH.page_size
_SHIFT = 0x0A00_0000
_TEXT = 0xFFFF_FFFF_8100_0000


def _reader(translate: dict[int, int], data: bytes) -> _VaReader:
    """Pages of *translate* (VA page -> phys page) over *data*."""

    def va_to_phys(va: int) -> int | None:
        base = translate.get(va - va % _PAGE)
        return None if base is None else base + va % _PAGE

    dump = _StubDump(data=data)
    return _VaReader(dump, _ARCH, va_to_phys, lambda _p: None)  # type: ignore[arg-type]


class TestVaReaderRaw:
    _DATA = bytes(range(256)) * (3 * _PAGE // 256)

    def test_each_page_is_translated_on_its_own(self) -> None:
        """Two VA pages mapped out of order read back in VA order."""
        reader = _reader({0x10_0000: _PAGE * 2, 0x10_0000 + _PAGE: 0}, self._DATA)
        raw = reader.raw(0x10_0000 + _PAGE - 4, 8)
        assert raw == self._DATA[3 * _PAGE - 4 : 3 * _PAGE] + self._DATA[0:4]

    def test_stops_at_the_first_untranslated_page(self) -> None:
        reader = _reader({0x10_0000: 0}, self._DATA)
        assert reader.raw(0x10_0000 + _PAGE - 4, 8) == self._DATA[_PAGE - 4 : _PAGE]
        assert reader.raw(0x10_0000 + _PAGE, 8) is None

    def test_non_positive_length_is_none(self) -> None:
        assert _reader({0x10_0000: 0}, self._DATA).raw(0x10_0000, 0) is None

    def test_ptr_reads_null_as_zero(self) -> None:
        data = bytearray(_PAGE)
        struct.pack_into("<Q", data, 8, _TEXT)
        reader = _reader({0x10_0000: 0}, bytes(data))
        assert reader.ptr(0x10_0000) == 0
        assert reader.ptr(0x10_0008) == _TEXT

    def test_exact_returns_the_bytes_only_when_all_of_them_read(self) -> None:
        reader = _reader({0x10_0000: 0}, self._DATA)
        assert reader.exact(0x10_0000 + 4, 8) == self._DATA[4:12]
        assert reader.exact(0x10_0000 + _PAGE - 4, 8) is None
        assert reader.exact(0x10_0000 + _PAGE, 8) is None

    def test_u32_is_none_on_a_short_read(self) -> None:
        reader = _reader({0x10_0000: 0}, self._DATA)
        assert reader.u32(0x10_0000) == struct.unpack("<I", self._DATA[0:4])[0]
        assert reader.u32(0x10_0000 + _PAGE - 2) is None


@dataclass
class _SegmentedFormat:
    ranges: list[tuple[int, int]]

    def physical_ranges(self) -> list[tuple[int, int]]:
        return list(self.ranges)


@dataclass
class _SegmentedDump:
    """Bytes served only inside its ranges; a span leaving one raises, as `MemoryDump.read` does."""

    data: bytes
    format: _SegmentedFormat
    refuse_spans_over: int | None = None
    reads: list[tuple[int, int]] = field(default_factory=list)

    def read(self, phys: int, size: int) -> bytes:
        self.reads.append((phys, size))
        if self.refuse_spans_over is not None and size > self.refuse_spans_over:
            raise OSError("span refused")
        for start, end in self.format.ranges:
            if start <= phys < end:
                if phys + size > end:
                    raise OSError("crosses a segment end")
                return self.data[phys : phys + size]
        raise OSError("unmapped")


def _naive_raw(
    dump: _SegmentedDump,
    translate: dict[int, int],
    va: int,
    length: int,
) -> bytes | None:
    """The pre-coalescing `_VaReader.raw`: translate, find segment, read, page by page."""
    out = bytearray()
    while len(out) < length:
        cursor = va + len(out)
        want = min(_PAGE - cursor % _PAGE, length - len(out))
        base = translate.get(cursor - cursor % _PAGE)
        phys = None if base is None else base + cursor % _PAGE
        segment = (
            None
            if phys is None
            else next(((s, e) for s, e in dump.format.ranges if s <= phys < e), None)
        )
        chunk = None
        if phys is not None and segment is not None:
            try:
                chunk = dump.read(phys, min(want, segment[1] - phys))
            except OSError:
                chunk = None
        if chunk:
            out += chunk
        if len(chunk or b"") < want:
            break
    return bytes(out) if out else None


def _segmented_reader(
    translate: dict[int, int],
    dump: _SegmentedDump,
    *,
    memo: bool = False,
) -> _VaReader:
    def va_to_phys(va: int) -> int | None:
        base = translate.get(va - va % _PAGE)
        return None if base is None else base + va % _PAGE

    return _VaReader(
        dump,
        _ARCH,
        va_to_phys,
        lambda _p: None,  # type: ignore[arg-type]
        page_memo=_PageMemo(_PAGE) if memo else None,
    )


_VA = 0x40_0000
_PHYS_PAGES = 16
_RANGES = [(0, 3 * _PAGE), (3 * _PAGE, 6 * _PAGE + 100), (8 * _PAGE + 200, 14 * _PAGE)]


class TestVaReaderCoalescing:
    """Coalesced reads return the bytes the page-by-page reader returned."""

    _DATA = bytes(i * 7 % 251 for i in range(_PHYS_PAGES * _PAGE))

    @settings(max_examples=300, deadline=None)
    @given(
        mapping=st.lists(
            st.one_of(st.none(), st.integers(0, _PHYS_PAGES - 1)), min_size=8, max_size=8
        ),
        start=st.integers(0, 8 * _PAGE - 1),
        length=st.integers(0, 8 * _PAGE),
        refuse=st.sampled_from([None, _PAGE, 2 * _PAGE]),
        memo=st.booleans(),
    )
    def test_matches_the_page_by_page_reader(
        self,
        mapping: list[int | None],
        start: int,
        length: int,
        refuse: int | None,
        memo: bool,
    ) -> None:
        translate = {
            _VA + i * _PAGE: page * _PAGE for i, page in enumerate(mapping) if page is not None
        }
        reference = _SegmentedDump(self._DATA, _SegmentedFormat(_RANGES), refuse)
        dump = _SegmentedDump(self._DATA, _SegmentedFormat(_RANGES), refuse)
        reader = _segmented_reader(translate, dump, memo=memo)
        expected = _naive_raw(reference, translate, _VA + start, length)
        assert reader.raw(_VA + start, length) == expected
        assert reader.raw(_VA + start, length) == expected

    def test_contiguous_pages_in_one_segment_are_one_read(self) -> None:
        dump = _SegmentedDump(self._DATA, _SegmentedFormat(_RANGES))
        reader = _segmented_reader({_VA: 0, _VA + _PAGE: _PAGE, _VA + 2 * _PAGE: 2 * _PAGE}, dump)
        assert reader.raw(_VA, 3 * _PAGE) == self._DATA[: 3 * _PAGE]
        assert dump.reads == [(0, 3 * _PAGE)]

    def test_a_segment_boundary_splits_the_read(self) -> None:
        dump = _SegmentedDump(self._DATA, _SegmentedFormat(_RANGES))
        reader = _segmented_reader({_VA: 2 * _PAGE, _VA + _PAGE: 3 * _PAGE}, dump)
        assert reader.raw(_VA, 2 * _PAGE) == self._DATA[2 * _PAGE : 4 * _PAGE]
        assert dump.reads == [(2 * _PAGE, _PAGE), (3 * _PAGE, _PAGE)]

    def test_a_refused_span_falls_back_to_single_pages(self) -> None:
        dump = _SegmentedDump(self._DATA, _SegmentedFormat(_RANGES), refuse_spans_over=_PAGE)
        reader = _segmented_reader({_VA: 0, _VA + _PAGE: _PAGE}, dump)
        assert reader.raw(_VA, 2 * _PAGE) == self._DATA[: 2 * _PAGE]


class TestVaReaderPageMemo:
    _DATA = bytes(i % 253 for i in range(_PHYS_PAGES * _PAGE))

    def test_a_repeated_read_issues_no_dump_reads_or_translations(self) -> None:
        dump = _SegmentedDump(self._DATA, _SegmentedFormat(_RANGES))
        asked: list[int] = []
        translate = {_VA: 4 * _PAGE, _VA + _PAGE: 0, _VA + 2 * _PAGE: _PAGE}

        def va_to_phys(va: int) -> int | None:
            asked.append(va)
            base = translate.get(va - va % _PAGE)
            return None if base is None else base + va % _PAGE

        reader = _VaReader(
            dump,
            _ARCH,
            va_to_phys,
            lambda _p: None,  # type: ignore[arg-type]
            page_memo=_PageMemo(_PAGE),
        )
        first = reader.raw(_VA, 3 * _PAGE)
        assert first is not None and len(first) == 3 * _PAGE
        reads, translations = len(dump.reads), len(asked)
        assert reader.raw(_VA, 3 * _PAGE) == first
        assert reader.raw(_VA + 10, 100) == first[10:110]
        assert (len(dump.reads), len(asked)) == (reads, translations)

    def test_the_budget_bounds_what_is_remembered(self) -> None:
        memo = _PageMemo(_PAGE, byte_budget=_PAGE)
        memo.remember(0, b"a" * _PAGE)
        memo.remember(_PAGE, b"b" * _PAGE)
        memo.remember(2 * _PAGE + 1, b"c" * _PAGE)
        assert set(memo.pages) == {0}

    def test_partial_pages_are_not_remembered(self) -> None:
        memo = _PageMemo(_PAGE)
        memo.remember(0, b"a" * 10)
        assert memo.cached(0, 4) is None


class TestKernelFunctions:
    def test_reads_and_decodes_each_body_once(self) -> None:
        reads: list[str] = []
        decodes: list[int] = []
        decoded = DecodedFunction(refs=(), complete=True, stop_reason="ret")

        def read(name: str) -> tuple[bytes, int] | None:
            reads.append(name)
            return (b"\xc3", _TEXT) if name == "f" else None

        def decode(code: bytes, va: int) -> DecodedFunction:
            decodes.append(va)
            return decoded

        functions = _KernelFunctions(read, decode)
        for _ in range(3):
            code = functions("f")
            assert code is not None
            assert functions.decode(*code) is decoded
            assert functions("absent") is None
        assert reads == ["f", "absent"]
        assert decodes == [_TEXT]


class TestKaslrFrame:
    def test_round_trip(self) -> None:
        frame = _KaslrFrame(_ARCH, _SHIFT)
        assert frame.reshift(_TEXT) == _TEXT + _SHIFT
        assert frame.deshift(frame.reshift(_TEXT)) == _TEXT

    def test_a_per_cpu_offset_is_left_alone(self) -> None:
        frame = _KaslrFrame(_ARCH, _SHIFT)
        assert frame.reshift(0x2_0000) == 0x2_0000


class TestTextSymbolStarts:
    def test_membership_is_tested_in_the_link_frame(self) -> None:
        frame = _KaslrFrame(_ARCH, _SHIFT)
        starts = _TextSymbolStarts(
            {"tcp4_seq_show": _TEXT, "per_cpu": 0x100},
            frame.deshift,
            lambda va: va >= _TEXT,
        )
        assert _TEXT + _SHIFT in starts
        assert _TEXT + _SHIFT + 8 not in starts
        assert _TEXT not in starts  # a link-frame value is not a runtime start
        assert 0x100 not in starts  # not text

    def test_the_text_predicate_gates_first(self) -> None:
        starts = _TextSymbolStarts({"x": _TEXT}, lambda va: va, lambda _va: False)
        assert _TEXT not in starts


class TestKernelPointerPairs:
    _WORDS = (_TEXT, _TEXT + 8, 0x1234, 0xFFFF_C900_0000_0000, _TEXT)

    def test_pairs_of_kernel_words(self) -> None:
        assert _kernel_pointer_pairs(self._WORDS, _ARCH) == [0, 3]

    def test_next_filter_is_applied_to_the_first_word_only(self) -> None:
        not_image = _kernel_pointer_pairs(self._WORDS, _ARCH, next_ok=lambda word: word < _TEXT)
        assert not_image == [3]


class TestPageMemoisedReader:
    """`page_memoised_reader` is the public seam `recovery.layout` builds on."""

    def test_reads_through_the_given_translation(self) -> None:
        data = bytes(range(256)) * (_PAGE // 256)
        dump = _StubDump(data=data)
        reader = page_memoised_reader(dump, _ARCH, lambda va: va - _TEXT)  # type: ignore[arg-type]
        assert reader.raw(_TEXT + 16, 4) == data[16:20]
        assert reader.raw(_TEXT + _PAGE, 4) is None

    def test_carries_a_page_memo_of_the_arch_page_size(self) -> None:
        reader = page_memoised_reader(_StubDump(data=b""), _ARCH, lambda _va: None)  # type: ignore[arg-type]
        assert reader.page_memo is not None
        assert reader.page_memo.page_size == _ARCH.page_size
        assert reader.read_ptr_phys(0) is None
