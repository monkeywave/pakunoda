"""A blind sweep is bounded by the dump's readable ranges, never by its length.

`ScanRegion(start=0, end=len(dump))` bounds a **physical** range by a **file**
length. Measured on `ubuntu-24.04-arm64_6.8.0-106-generic_lime.lime`, whose DRAM
runs [0x40000000, 0xc0000000), that idiom reached 49.86 % of the bytes the dump
can serve, and `AArch64Arch.btf_scan_regions` -- three SoC DRAM windows, which
also *suppressed* the fallback to that idiom -- reached 25.07 %, finding none of
the three vmlinux BTF copies the image holds.

Every dump built here therefore starts its physical space well above its own
file length, which is the property that makes the old bound cover nothing at all
rather than merely covering less.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import DTB_VERSION, KERNEL_BTF_FINGERPRINTS
from pakunoda.core.scan_result import btf_hint
from pakunoda.scanners.base import ordered_scan_regions
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from tests.conftest import btf_result
from tests.unit.scanners.test_btf_scanner import _make_btf_blob
from tests.unit.scanners.test_kallsyms_token_index_fast import (
    _decoded_stub,
    _pack_token_index,
    _suffix_sharing_table,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.core.memory_dump import MemoryDump
    from tests.conftest import LimeFactory

#: A physical base above every window `AArch64Arch.btf_scan_regions` names as a
#: hint (the highest ends at 0x90000000) and above `DTBScanner`'s conventional
#: low window (0x80000000), so a dump anchored here is reachable only by a
#: sweep that asks the dump where its bytes are.
_HIGH_PHYS_BASE = 0x1_0000_0000

CONFIG = PakunodaConfig()


class _RegionlessArch(ArchDefinition):
    """An architecture that offers no scan hints at all, which is allowed."""

    @property
    def name(self) -> str:
        return "regionless"

    @property
    def pointer_size(self) -> int:
        return 8

    @property
    def endianness(self) -> Endianness:
        return Endianness.LITTLE

    @property
    def page_size(self) -> int:
        return 4096

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return ()

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return ()

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        return (0xFFFF_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)


class _FakeDump:
    """A dump that is nothing but its two range views.

    They are separate arguments because on a `p_paddr`-less `/proc/kcore` they
    genuinely differ: `ELFCoreFormat` reports only the direct-map segment as
    physical while the vmalloc segment stays readable.
    """

    def __init__(
        self,
        readable: Sequence[tuple[int, int]],
        physical: Sequence[tuple[int, int]] | None = None,
    ) -> None:
        resolved = list(readable if physical is None else physical)
        self.format = type(
            "_FakeFormat",
            (),
            {
                "readable_ranges": lambda _self: list(readable),
                "physical_ranges": lambda _self: list(resolved),
            },
        )()


def _fake_dump(*ranges: tuple[int, int]) -> Any:
    return _FakeDump(ranges)


def _bounds(regions: Sequence[ScanRegion]) -> list[tuple[int, int]]:
    return [(r.start, r.end) for r in regions]


def _assert_covers_exactly_once(spans: Sequence[tuple[int, int]], total: int) -> None:
    """*spans* cover *total* bytes and no byte twice.

    Both halves are needed and neither implies the other: the sum alone passes
    for a sweep that scans one span twice and another not at all, and
    disjointness alone passes for a sweep that scans nothing.
    """
    ordered = sorted(spans)
    assert sum(end - start for start, end in ordered) == total
    assert all(
        earlier[1] <= later[0]
        for earlier, later in zip(ordered, ordered[1:], strict=False)
    )


def _btf_blob() -> bytes:
    """A BTF blob the 4-stage validator accepts, built by the sibling suite."""
    return _make_btf_blob(type_len=4096, fingerprints=KERNEL_BTF_FINGERPRINTS[:10])


def _dtb_blob() -> bytes:
    """A 64-byte FDT header that survives `_validate_dtb`'s cheap checks.

    Header-only on purpose. `TestDTBScanner._make_minimal_dtb` builds the
    struct and strings blocks too, which these tests do not read -- what is
    under test here is which bytes get looked at, not what is decoded from them.
    """
    totalsize = 64
    return struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED,
        totalsize,
        40,  # off_dt_struct
        56,  # off_dt_strings
        40,  # off_mem_rsvmap
        DTB_VERSION,
        DTB_VERSION,
        0,  # boot_cpuid_phys
        8,  # size_dt_strings
        16,  # size_dt_struct
    ).ljust(totalsize, b"\x00")


class TestOrderedScanRegions:
    def test_no_hint_yields_the_whole_readable_range(self) -> None:
        dump = _fake_dump((0x4000_0000, 0x5000_0000))
        assert _bounds(ordered_scan_regions(dump, (), "d")) == [
            (0x4000_0000, 0x5000_0000)
        ]

    def test_a_hint_spanning_everything_leaves_no_fallback_region(self) -> None:
        dump = _fake_dump((0x4000_0000, 0x5000_0000))
        hints = [ScanRegion(0, 1 << 40, 4, "all")]
        assert _bounds(ordered_scan_regions(dump, hints, "fb")) == [
            (0x4000_0000, 0x5000_0000)
        ]

    def test_a_middle_hint_is_visited_before_both_flanks(self) -> None:
        dump = _fake_dump((0x1000, 0x9000))
        hints = [ScanRegion(0x3000, 0x5000, 4, "hint")]
        assert _bounds(ordered_scan_regions(dump, hints, "fb")) == [
            (0x3000, 0x5000),
            (0x1000, 0x3000),
            (0x5000, 0x9000),
        ]

    def test_a_later_hint_is_trimmed_of_what_an_earlier_one_reached(self) -> None:
        """The trimming that keeps the widened sweep free.

        An `ArchDefinition` cannot consult a dump, so it states "everything
        mapped" as one very wide region. Appending the gaps instead of trimming
        would scan the narrow windows twice -- 512 MB, a quarter of the image,
        on the ARM64 capture.
        """
        dump = _fake_dump((0x0, 0x9000))
        hints = [
            ScanRegion(0x4000, 0x6000, 4, "narrow"),
            ScanRegion(0x0, 1 << 40, 4, "catch-all"),
        ]
        assert _bounds(ordered_scan_regions(dump, hints, "fb")) == [
            (0x4000, 0x6000),
            (0x0, 0x4000),
            (0x6000, 0x9000),
        ]

    def test_a_hint_nested_inside_an_earlier_one_contributes_nothing(self) -> None:
        """A later hint wholly inside an earlier one's claim must vanish.

        The nested case, as distinct from the superset case above: here the
        trimming has to erase a hint entirely rather than shorten it, and a
        region described by the inner hint would mean those bytes are scanned
        twice.
        """
        dump = _fake_dump((0x0, 0x9000))
        hints = [
            ScanRegion(0x2000, 0x8000, 4, "outer"),
            ScanRegion(0x4000, 0x5000, 4, "inner"),
        ]
        regions = ordered_scan_regions(dump, hints, "fb")
        assert _bounds(regions) == [(0x2000, 0x8000), (0x0, 0x2000), (0x8000, 0x9000)]
        assert "inner" not in {r.description for r in regions}

    def test_every_readable_byte_is_covered_exactly_once(self) -> None:
        dump = _fake_dump((0x1000, 0x2000), (0x8000, 0xA000))
        hints = [
            ScanRegion(0x8800, 0x9000, 4, "a"),
            ScanRegion(0x1400, 0x1800, 4, "b"),
            ScanRegion(0x0, 1 << 40, 4, "catch-all"),
        ]
        regions = ordered_scan_regions(dump, hints, "fb")
        _assert_covers_exactly_once(_bounds(regions), 0x1000 + 0x2000)

    def test_a_hint_wholly_above_a_range_covers_nothing_in_it(self) -> None:
        """The `start < end` guard in `_clipped_spans` is what makes this hold.

        Without it the clip of [0x8000, 0x9000) against [0, 0x1000) is the
        inverted span (0x8000, 0x1000), which sorts first and reports the
        range's entire prefix as already covered -- bytes nothing would scan.
        """
        dump = _fake_dump((0x0, 0x1000))
        hints = [ScanRegion(0x8000, 0x9000, 4, "elsewhere")]
        assert _bounds(ordered_scan_regions(dump, hints, "fb")) == [(0x0, 0x1000)]

    def test_holes_between_readable_ranges_are_not_emitted(self) -> None:
        """A gap between two ranges is not readable, so it is not a region."""
        dump = _fake_dump((0x1000, 0x2000), (0x8000, 0x9000))
        assert _bounds(ordered_scan_regions(dump, (), "fb")) == [
            (0x1000, 0x2000),
            (0x8000, 0x9000),
        ]

    def test_a_hint_in_one_range_does_not_shrink_another(self) -> None:
        dump = _fake_dump((0x1000, 0x2000), (0x8000, 0x9000))
        hints = [ScanRegion(0x1000, 0x2000, 4, "hint")]
        assert _bounds(ordered_scan_regions(dump, hints, "fb")) == [
            (0x1000, 0x2000),
            (0x8000, 0x9000),
        ]

    def test_a_scan_is_bounded_by_readable_bytes_not_physical_ones(self) -> None:
        """`physical_regions` is the wrong bound for a *scan*, and measurably so.

        `victoria-v8.kcore.img` carries no `p_paddr`, so `ELFCoreFormat`
        reports only the direct-map segment as physical while the vmalloc
        segment -- 74.6 % of the image -- remains readable. `scan_pattern`
        clips to `readable_ranges`, and `MemoryDump.read` serves those bytes:
        measured, `read(0x10801000, 32)` returns data rather than raising.
        Bounding on `physical_ranges` there would cover 25.39 % of the readable
        space where `ScanRegion(0, len(dump))` covers 100 %, so the fix would
        lose coverage on an image the defect never touched.
        """
        dump = _FakeDump(
            readable=[(0x0, 0x0FFF_0000), (0x1080_0000, 0x3F7F_E000)],
            physical=[(0x0, 0x0FFF_0000)],
        )
        assert _bounds(ordered_scan_regions(dump, (), "d")) == [
            (0x0, 0x0FFF_0000),
            (0x1080_0000, 0x3F7F_E000),
        ]

    @pytest.mark.parametrize(
        ("alignment", "expected"), [(1, 1), (4, 4), (8, 8)]
    )
    def test_alignment_is_carried_onto_every_region(
        self, alignment: int, expected: int
    ) -> None:
        dump = _fake_dump((0x1000, 0x2000), (0x8000, 0x9000))
        regions = ordered_scan_regions(dump, (), "d", alignment=alignment)
        assert {r.alignment for r in regions} == {expected}

    def test_default_alignment_assumes_nothing(self) -> None:
        dump = _fake_dump((0x1000, 0x9000))
        assert ordered_scan_regions(dump, (), "d")[0].alignment == 1

    def test_a_region_is_described_by_the_hint_that_claimed_it(self) -> None:
        """Region descriptions are the audit trail for why a byte was read."""
        dump = _fake_dump((0x1000, 0x9000))
        hints = [ScanRegion(0x3000, 0x5000, 4, "the hint")]
        regions = ordered_scan_regions(dump, hints, "the fallback")
        assert [r.description for r in regions] == [
            "the hint",
            "the fallback",
            "the fallback",
        ]


class TestBTFScannerBound:
    """A BTF blob outside every hint window is still found."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        payload = bytearray(b"\x00" * 0x8000)
        blob = _btf_blob()
        payload[0x4000 : 0x4000 + len(blob)] = blob
        return lime_dump((_HIGH_PHYS_BASE, bytes(payload)))

    def _found(self, dump: MemoryDump, arch: Any) -> list[int]:
        return [r.offset for r in BTFScanner().scan(dump, arch, CONFIG)]

    def test_no_arch_path_reaches_a_blob_past_the_file_length(
        self, dump: MemoryDump
    ) -> None:
        assert self._found(dump, None) == [_HIGH_PHYS_BASE + 0x4000]

    def test_arch_path_reaches_a_blob_outside_every_dram_window(
        self, dump: MemoryDump
    ) -> None:
        """0x100004000 is above the highest SoC window's 0x90000000 end.

        That end is also what suppressed the old full-dump fallback, which
        appended a region only when the highest arch region ended below
        `len(dump)`.
        """
        assert self._found(dump, AArch64Arch()) == [_HIGH_PHYS_BASE + 0x4000]

    def test_a_narrow_architecture_does_not_narrow_the_sweep(
        self, dump: MemoryDump
    ) -> None:
        """The scanner must not depend on an architecture being complete.

        `X86_64Arch.btf_scan_regions` tops out at 0x40000000 and names nothing
        below 0x1000000, so it reaches none of a capture based at 0x100000000.
        The bound it leaves behind is the dump's, not the architecture's --
        which is also why the old `arch_end < len(dump)` test failed here: a
        0x40000000 end is not below an 8 KB file.
        """
        assert self._found(dump, X86_64Arch()) == [_HIGH_PHYS_BASE + 0x4000]

    def test_the_dram_windows_are_still_visited_before_the_rest(self) -> None:
        """The BTF counterpart of the DTB ordering test.

        `BTFScanner` sorts its results by confidence, so pass order is not
        observable from them; it is observable in the region list the scanner
        hands `scan_pattern`, which walks regions in the order given. Asserted
        across the arch/helper seam rather than on the arch tuple alone, so a
        catch-all that swallowed the windows would show up here.
        """
        arch = AArch64Arch()
        dump = _fake_dump((0x4000_0000, 0xC000_0000))
        regions = ordered_scan_regions(
            dump, arch.btf_scan_regions, "full dump fallback", alignment=4
        )
        assert _bounds(regions)[:2] == [
            (0x8000_0000, 0x9000_0000),  # Qualcomm/Exynos window
            (0x4000_0000, 0x5000_0000),  # MediaTek/QEMU window
        ]
        assert regions[2].description == "all mapped physical memory"

    def test_an_architecture_naming_no_regions_still_gets_a_full_sweep(
        self, dump: MemoryDump
    ) -> None:
        """Adding an architecture must never mean editing this scanner.

        One that declares no scan regions at all -- a legitimate answer for a
        port with no conventional DRAM base -- must still have its whole dump
        searched.
        """
        assert self._found(dump, _RegionlessArch()) == [_HIGH_PHYS_BASE + 0x4000]


#: Where `_kallsyms_payload` plants the token_index. **Load-bearing**: the fast
#: path scans at alignment 4, and the minimal `filler + packed + index` body
#: places the index at 578, which is not 4-aligned, so nothing is found.
_KALLSYMS_INDEX_OFFSET = 4096


def _kallsyms_payload() -> bytes:
    """A token_table + token_index the fast path reconstructs.

    Non-printable filler, so the backward search has to find the real table
    start; then the packed table immediately before the index; then the index at
    `_KALLSYMS_INDEX_OFFSET`. Only the offsets matter here -- what is under test
    is which bytes the sweep looks at, not what is decoded from them, and
    `_try_decode_symbols` is stubbed by every caller.
    """
    packed, values = _suffix_sharing_table()
    body = bytearray(b"\xff" * _KALLSYMS_INDEX_OFFSET)
    body[_KALLSYMS_INDEX_OFFSET - len(packed) :] = packed
    return bytes(body) + _pack_token_index(values)


#: The offset every successful sweep over `_kallsyms_payload` reports. The
#: packed table ends exactly where the index begins, so the result offset is
#: the index offset minus the table's own length -- 3580, derived from both
#: halves rather than written down so it cannot drift from either.
_KALLSYMS_TABLE_OFFSET = _KALLSYMS_INDEX_OFFSET - len(_suffix_sharing_table()[0])


def _stub_decode(scanner: KallsymsScanner) -> None:
    """Make the decoder return one symbol without reading the dump.

    The stub must carry a non-empty `symbols`: `_search_token_index_fast` only
    builds a `ScanResult` behind an `if decoded and decoded.symbols:` gate, so an
    empty dict would collapse every result here to `None` and pass these tests
    for a reason that has nothing to do with which bytes were scanned. That is
    why the table comes from the shared `_decoded_stub` rather than a fourth
    inline copy of the literal.
    """
    table = _decoded_stub()
    scanner._try_decode_symbols = (  # type: ignore[method-assign]
        lambda *a, **k: table
    )


def _searched_spans(
    scanner: KallsymsScanner, dump: Any, arch: ArchDefinition
) -> list[tuple[int, int]]:
    """The (start, end) pairs Phase 2 hands `_search_region`, in visit order.

    Recorded at that seam rather than asserted on the region list, because the
    defect was in how the scanner *consumed* `kallsyms_scan_regions`, not in
    what the property returned -- an assertion on the tuple alone would have
    passed against the broken code.
    """
    spans: list[tuple[int, int]] = []

    def _record(
        _dump: Any, start: int, end: int, *args: Any, **kwargs: Any
    ) -> None:
        spans.append((start, end))
        return None

    scanner._search_region = _record  # type: ignore[method-assign]
    scanner._scan_for_table(dump, arch, CONFIG)
    return spans


class TestKallsymsScannerBound:
    """The architecture's windows order the Phase 2 sweep; they never bound it.

    The measured coverage this recovers is recorded at the fix itself, in
    `KallsymsScanner._scan_for_table`. What matters here is that the tier these
    tests cover runs only after every hint-guided search has already failed, so
    a window used as a bound is the difference between a profile and nothing.
    """

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        return lime_dump((_HIGH_PHYS_BASE, _kallsyms_payload()))

    def _found(self, dump: MemoryDump, arch: ArchDefinition) -> list[int]:
        scanner = KallsymsScanner()  # no hints, so Phase 1 does nothing
        _stub_decode(scanner)
        return [r.offset for r in scanner.scan(dump, arch, CONFIG)]

    def test_a_table_above_every_arch_window_is_found(
        self, dump: MemoryDump
    ) -> None:
        """0x1_0000_0dfc is above the 0x8000_0000 top of the x86-64 windows."""
        assert self._found(dump, X86_64Arch()) == [
            _HIGH_PHYS_BASE + _KALLSYMS_TABLE_OFFSET
        ]

    def test_a_narrow_architecture_does_not_narrow_the_sweep(
        self, dump: MemoryDump
    ) -> None:
        """`X86_32Arch` aliases the property to two windows ending at 1 GB.

        `arm32` and `mips` alias it the same way, so this is the shape of all
        three ports' exposure, not one port's quirk.
        """
        assert self._found(dump, X86_32Arch()) == [
            _HIGH_PHYS_BASE + _KALLSYMS_TABLE_OFFSET
        ]

    def test_an_architecture_naming_no_regions_still_gets_a_full_sweep(
        self, dump: MemoryDump
    ) -> None:
        """Adding an architecture must never mean editing this scanner."""
        assert self._found(dump, _RegionlessArch()) == [
            _HIGH_PHYS_BASE + _KALLSYMS_TABLE_OFFSET
        ]

    def test_the_arch_windows_are_still_visited_before_the_rest(self) -> None:
        """Ordering is the whole of what the KASLR windows still buy.

        The three x86-64 windows must come first and in their declared order,
        then whatever none of them reached. A catch-all that swallowed the
        windows, or a fallback that ran first, fails here.
        """
        dump = _fake_dump((0x0, 0x1_0000_0000))
        spans = _searched_spans(KallsymsScanner(), dump, X86_64Arch())
        assert spans == [
            (0x0100_0000, 0x1000_0000),
            (0x1000_0000, 0x4000_0000),
            (0x4000_0000, 0x8000_0000),
            (0x0, 0x0100_0000),
            (0x8000_0000, 0x1_0000_0000),
        ]

    def test_the_sweep_reaches_bytes_only_readable_ranges_report(self) -> None:
        """`readable_ranges`, not `physical_ranges` -- measured on a kcore.

        `victoria-v8.kcore.img` carries no `p_paddr`, so `ELFCoreFormat` reports
        only the direct-map segment as physical while the vmalloc segment stays
        readable and `MemoryDump.read` serves it. Bounding Phase 2 on
        `physical_ranges` covers 23.80 % of that image where this covers 100 %.

        Asserted as the whole list, not membership: `in spans` also passes for a
        sweep that visits the vmalloc span twice, and for one that visits
        everything in reverse. This is the only test pinning the widening the
        change exists for, so it states the order too. It also pins the clip
        itself -- the first window ends at the readable range's 0x0FFF_0000,
        not at `X86_32Arch`'s declared 0x1000_0000.

        The order changed when `X86_32Arch` went from two declared regions to
        one running 1 MB to 256 MB: the vmalloc span used to be reached by the
        second declared region and is now reached by the fallback, which emits
        its spans ascending, so the sub-1 MB remainder precedes it. Coverage is
        unchanged at 100 % -- only the priority within the fallback batch moved.
        """
        dump = _FakeDump(
            readable=[(0x0, 0x0FFF_0000), (0x1080_0000, 0x3F7F_E000)],
            physical=[(0x0, 0x0FFF_0000)],
        )
        spans = _searched_spans(KallsymsScanner(), dump, X86_32Arch())
        assert spans == [
            (0x0010_0000, 0x0FFF_0000),
            (0x0, 0x0010_0000),
            (0x1080_0000, 0x3F7F_E000),
        ]

    def test_a_hint_outside_physical_ranges_contributes_no_phase_1_span(
        self,
    ) -> None:
        """The Phase 1 / Phase 2 bound mismatch, pinned rather than fixed.

        A `p_paddr`-less `/proc/kcore` reports its vmalloc segment as readable
        but not physical. Phase 1 still clips on `physical_ranges`, so a BTF
        hint landing there clips to empty and is dropped, and the sweep
        degrades to the unhinted one. What is lost is the anchor, not the
        coverage -- Phase 2 still reaches those bytes, which is why the two
        span lists are equal rather than the second being shorter.

        This pins the behaviour the NOTE in `_scan_for_table` describes, so
        that reconciling the two phases has to come here and say so.
        """
        dump = _FakeDump(
            readable=[(0x0, 0x0FFF_0000), (0x1080_0000, 0x3F7F_E000)],
            physical=[(0x0, 0x0FFF_0000)],
        )
        arch = X86_32Arch()
        unhinted = _searched_spans(KallsymsScanner(), dump, arch)
        assert (
            _searched_spans(
                KallsymsScanner(btf_phys_hints=[btf_hint(btf_result(offset=0x2000_0000))]),
                dump,
                arch,
            )
            == unhinted
        )
        # Control: a hint the clip does *not* kill adds three Phase 1 windows
        # ahead of the same tail, so the equality above is about this hint
        # being clipped away, not about hints being ignored wholesale.
        assert _searched_spans(
            KallsymsScanner(btf_phys_hints=[btf_hint(btf_result(offset=0x0800_0000))]), dump, arch
        ) == [
            (0x07C0_0000, 0x0840_0000),
            (0x0700_0000, 0x0900_0000),
            (0x0400_0000, 0x0C00_0000),
            *unhinted,
        ]

    def test_no_byte_is_searched_twice(self) -> None:
        """Trimming rather than appending is what keeps the widening free.

        `AArch64Arch.kallsyms_scan_regions` is a lone "everything mapped" hint,
        which is the worst case for the distinction: a fallback that appended
        instead of trimming would re-emit the entire image, so every byte of the
        one tier that runs after all guided search has failed gets read twice.
        Measured against the mutation, exactly 2x the readable bytes.
        """
        dump = _fake_dump((0x0, 0x1_0000_0000))
        spans = _searched_spans(KallsymsScanner(), dump, AArch64Arch())
        _assert_covers_exactly_once(spans, 0x1_0000_0000)


class TestDTBScannerBound:
    def test_a_dtb_above_the_conventional_window_is_found(
        self, lime_dump: LimeFactory
    ) -> None:
        payload = bytearray(b"\x00" * 0x2000)
        blob = _dtb_blob()
        payload[0x1000 : 0x1000 + len(blob)] = blob
        dump = lime_dump((_HIGH_PHYS_BASE, bytes(payload)))
        results = DTBScanner().scan(dump, None, CONFIG)
        assert [r.offset for r in results] == [_HIGH_PHYS_BASE + 0x1000]

    def test_the_conventional_window_is_still_scanned_first(
        self, lime_dump: LimeFactory
    ) -> None:
        """Ordering is the whole of what the 2 GB convention still buys.

        A dump straddling 0x80000000 must yield the low hit before the high
        one, so a `max_results` cut-off keeps the behaviour the old bound had.

        The two blobs are byte-identical, so they score identically and
        `_scan`'s confidence sort -- being stable -- leaves scan order intact.
        That is what makes this an assertion about regions rather than about
        scoring; a change that ranked a high-address DTB differently would flip
        it for an unrelated reason.
        """
        payload = bytearray(b"\x00" * 0x4000)
        blob = _dtb_blob()
        payload[0 : len(blob)] = blob
        payload[0x3000 : 0x3000 + len(blob)] = blob
        base = 0x8000_0000 - 0x2000
        dump = lime_dump((base, bytes(payload)))
        results = DTBScanner().scan(dump, None, CONFIG)
        assert [r.offset for r in results] == [base, base + 0x3000]
