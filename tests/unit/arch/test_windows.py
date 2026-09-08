"""Tests for the banner-local windows the byte-order probes are handed.

Two properties carry this file, and both are pinned by *consequence* rather
than by arithmetic, because both were found as wrong answers rather than as
untidy code.

The first is alignment. `arch.orientation` keeps only offsets that are even
within the buffer it is handed, so a window whose start is odd in the image
samples exactly the positions the aligned one skips. On the Debian i386 image
that is not a loss of signal but an inversion of it: the odd offsets are where
that image's phantom big-endian tables sit, so the probe answers ``BIG`` for a
little-endian kernel. `TestAnOddStartAnswersBackwards` reproduces that shape --
one window, two starts one byte apart, two opposite answers -- so the guard is
held in place by the failure it prevents.

The second is that a region never spans a gap between two physical ranges. The
bytes on the far side of a join were never the continuation of the bytes before
it, and `MemoryDump.read` now says so instead of handing them over, so a region
that reached across a gap would turn every read derived from it into a refusal.
`TestTheSpliceIsRefused` pins that behaviour on a LiME dump built for it before
`TestNoWindowSpansAGap` asserts that no region can reach one. The property is
the same as when the read was silent; only the way it fails has changed, from a
wrong answer to no answer.

Everything here drives a **real** `MemoryDump` over a sparse temporary file, in
the shape `tests/unit/recovery/test_utsname.py` established: no mock format can
tell us whether the clipping matches what the dump will actually serve.
"""

from __future__ import annotations

from contextlib import ExitStack
from itertools import count
from typing import TYPE_CHECKING, Protocol

import pytest

from pakunoda.arch.base import (
    ORIENTATION_DESCRIPTION,
    ORIENTATION_RADIUS,
    Endianness,
    ScanRegion,
    banner_local_regions,
    hint_local_regions,
)
from pakunoda.arch.orientation import read_token_index_orientation
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.errors import OutOfBoundsError
from tests.fixtures.generate_fixtures import PROBE_FILLER, probe_token_index

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from pathlib import Path

    # The `lime_dump` fixture itself resolves out of `conftest` without an
    # import; only its type is named here.
    from tests.conftest import LimeFactory

#: Filler that holds no structure either probe would count, so every table a
#: test plants is a table the test put there. Taken from `PROBE_FILLER` rather
#: than respelled, so the byte that has to stay uninteresting to the probes is
#: chosen in one place.
FILLER = PROBE_FILLER[:1]


class RawFactory(Protocol):
    """Builds a raw dump of *size* bytes holding each blob at its offset."""

    def __call__(self, *blobs: tuple[int, bytes], size: int = ...) -> MemoryDump: ...


@pytest.fixture
def raw_dump(tmp_path: Path) -> Iterator[RawFactory]:
    """A factory for real `MemoryDump`s over a flat image, one file per call.

    Filled with `FILLER` rather than written sparsely, because a hole reads as
    zeros and zeros are what both candidate sweeps look for -- a sparse image
    would hand these tests millions of candidate offsets that no kernel put
    there.
    """
    with ExitStack() as stack:
        counter = count()

        def build(*blobs: tuple[int, bytes], size: int = 0x40000) -> MemoryDump:
            path = tmp_path / f"raw-{next(counter)}.img"
            with path.open("wb") as image:
                image.write(FILLER * size)
                for offset, blob in blobs:
                    image.seek(offset)
                    image.write(blob)
                image.truncate(size)
            return stack.enter_context(MemoryDump(path))

        yield build


def containing_ranges(
    dump: MemoryDump, region: ScanRegion
) -> Sequence[tuple[int, int]]:
    """Every physical range that wholly contains *region*."""
    return [
        (low, high)
        for low, high in dump.format.physical_ranges()
        if low <= region.start and region.end <= high
    ]


class TestEveryStartIsAligned:
    def test_starts_are_multiples_of_the_alignment(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump()
        regions = banner_local_regions(
            dump, [0x1001, 0x9003, 0x1F005], 0x400, alignment=8
        )
        assert regions
        assert all(region.start % 8 == 0 for region in regions)

    def test_a_smaller_alignment_is_honoured(self, raw_dump: RawFactory) -> None:
        """Two is the correctness minimum; eight is headroom, not the rule."""
        dump = raw_dump()
        (region,) = banner_local_regions(dump, [0x1001], 0x400, alignment=2)
        assert region.start % 2 == 0
        assert region.alignment == 2

    def test_rounding_is_upward_so_the_window_stays_inside_the_range(
        self, lime_dump: LimeFactory
    ) -> None:
        """A downward round on an unaligned range start would read before the
        first byte the dump can serve."""
        dump = lime_dump((0x1001, FILLER * 0x1000))
        (region,) = banner_local_regions(dump, [0x1400], 0x400, alignment=8)
        assert region.start == 0x1008
        assert region.start >= 0x1001

    def test_a_zero_alignment_is_refused(self, raw_dump: RawFactory) -> None:
        with pytest.raises(ValueError, match="alignment"):
            banner_local_regions(raw_dump(), [0x1000], 0x400, alignment=0)

    @pytest.mark.parametrize("alignment", [1, 3, 5])
    def test_an_odd_alignment_is_refused(
        self, raw_dump: RawFactory, alignment: int
    ) -> None:
        """The guard is on parity, not merely on being positive.

        An odd *alignment* leaves the upward round a no-op on an odd start, and
        an odd window start is what publishes `Endianness.BIG` for the
        little-endian i386 image -- ``orientation``'s token sweep keeps only
        buffer-even offsets, so the parity of the window is the parity it reads
        in. Before this guard, 1, 3, 5 and 7 were all accepted and all produced
        odd physical starts.
        """
        with pytest.raises(ValueError, match="even"):
            banner_local_regions(raw_dump(), [0x1001], 0x400, alignment=alignment)

    def test_a_negative_radius_is_refused(self, raw_dump: RawFactory) -> None:
        with pytest.raises(ValueError, match="radius"):
            banner_local_regions(raw_dump(), [0x1000], -1)


class TestAnOddStartAnswersBackwards:
    """The parity guard, pinned by the wrong answer it prevents.

    A little-endian table sits at an even physical address and a big-endian one
    at an odd address, which is the arrangement measured on
    ``victoria-v8.memdump.img``: the phantoms live at image-odd offsets. Read
    from the aligned start the probe sees the real table and not the phantom;
    read one byte earlier it sees the phantom and not the real table, and
    publishes ``BIG`` for a little-endian image. Shifts of +1 and +3 measured
    BIG on that image, +2 and +4 the correct LITTLE.
    """

    HINT = 0x8401
    RADIUS = 0x2000

    def dump_with_both_tables(self, raw_dump: RawFactory) -> MemoryDump:
        return raw_dump(
            (0x8000, probe_token_index("<")),
            (0x8801, probe_token_index(">")),
        )

    def test_the_aligned_window_reads_the_real_table(
        self, raw_dump: RawFactory
    ) -> None:
        dump = self.dump_with_both_tables(raw_dump)
        (region,) = banner_local_regions(dump, [self.HINT], self.RADIUS)
        reading = read_token_index_orientation(
            dump.read(region.start, region.end - region.start)
        )
        assert reading.endianness is Endianness.LITTLE
        assert (reading.little, reading.big) == (1, 0)

    def test_the_unaligned_clip_would_have_answered_big(
        self, raw_dump: RawFactory
    ) -> None:
        """The same bytes, seven earlier: exactly where the clip would have
        started had `banner_local_regions` not rounded up."""
        dump = self.dump_with_both_tables(raw_dump)
        (region,) = banner_local_regions(dump, [self.HINT], self.RADIUS)
        assert region.start == self.HINT - self.RADIUS + 7

        reading = read_token_index_orientation(
            dump.read(self.HINT - self.RADIUS, region.end - region.start)
        )
        assert reading.endianness is Endianness.BIG
        assert (reading.little, reading.big) == (0, 1)


class TestTheSpliceIsRefused:
    """Why a region may not span a gap: `MemoryDump.read` refuses to cross one.

    This used to be the other way round. Measured on the CentOS 7 LiME capture,
    ``read(0x3fedf000, 0x2000)`` returned 8192 bytes and raised nothing although
    the second half lived at ``0x3ff00fe0``, past a 128 KiB hole -- a spliced
    answer a caller could not tell from a whole one. `MemoryDump.read` now
    bounds a span against the end of the physical range it starts in and raises
    `OutOfBoundsError` when it leaves, so the same shape reproduced here in
    miniature refuses rather than answers.
    """

    #: Two segments with a hole between them. A read of 0x20 from 0x0FF0 ends
    #: 16 bytes past the first segment's tail.
    SEGMENTS = ((0x0, 0x1000), (0x9000, 0x1000))

    def gapped(self, lime_dump: LimeFactory) -> MemoryDump:
        return lime_dump(*(
            (start, FILLER * length) for start, length in self.SEGMENTS
        ))

    def test_reading_past_a_segment_is_refused(
        self, lime_dump: LimeFactory
    ) -> None:
        # What the old read handed back here was sixteen bytes of the first
        # segment followed by the *second segment's LiME header* -- bytes no
        # physical address in this dump names, served as though they were the
        # continuation of the first. That is the wrong answer the refusal
        # exists to prevent.
        dump = self.gapped(lime_dump)

        with pytest.raises(OutOfBoundsError, match="leaves the physical range"):
            dump.read(0x0FF0, 0x20)

    def test_the_refusal_names_the_range_it_would_have_left(
        self, lime_dump: LimeFactory
    ) -> None:
        """A caller has to be able to see *which* range ran out, or the message
        is indistinguishable from running off the end of the file."""
        dump = self.gapped(lime_dump)

        with pytest.raises(OutOfBoundsError, match=r"\[0x0, 0x1000\)"):
            dump.read(0x0FF0, 0x20)

    def test_a_read_ending_exactly_at_the_tail_still_succeeds(
        self, lime_dump: LimeFactory
    ) -> None:
        """The boundary is where it stops, not merely that big reads fail.

        ``0x0FF0 + 0x10`` is the first segment's last byte plus one, so this is
        the largest read the range can serve -- and the one a ``<=`` written
        for a ``<`` would wrongly refuse.
        """
        dump = self.gapped(lime_dump)

        assert dump.read(0x0FF0, 0x10) == FILLER * 0x10


class TestNoWindowSpansAGap:
    #: Two 64 KiB segments with a 128 KiB hole between them, so a +/-0x18000
    #: window centred in the hole reaches into both. Shared by the class
    #: because it is one arrangement being asked three questions.
    SEGMENTS = ((0x0, 0x10000), (0x30000, 0x10000))

    def gapped(self, lime_dump: LimeFactory) -> MemoryDump:
        return lime_dump(*(
            (start, FILLER * length) for start, length in self.SEGMENTS
        ))

    def test_a_span_crossing_a_boundary_is_split_rather_than_clipped(
        self, lime_dump: LimeFactory
    ) -> None:
        dump = self.gapped(lime_dump)

        regions = banner_local_regions(dump, [0x20000], 0x18000)

        assert [(r.start, r.end) for r in regions] == [
            (0x8000, 0x10000),
            (0x30000, 0x38000),
        ]

    def test_every_region_lies_inside_exactly_one_physical_range(
        self, lime_dump: LimeFactory
    ) -> None:
        dump = self.gapped(lime_dump)

        regions = banner_local_regions(dump, [0x4000, 0x20000, 0x34000], 0x18000)

        assert regions
        assert all(len(containing_ranges(dump, region)) == 1 for region in regions)

    def test_no_region_covers_a_byte_the_dump_does_not_hold(
        self, lime_dump: LimeFactory
    ) -> None:
        """Containment, checked against the declared extents, not against a read.

        A read still cannot answer this question, even now that it refuses to
        cross a gap. A read reports on the one span it was asked for, so it
        cannot distinguish a region reaching *into* the hole from one lying
        wholly inside it -- both simply fail. `containing_ranges` asks the dump
        which of its physical ranges wholly contains the region, which tells
        the two apart, and the count is pinned at exactly one rather than at
        "some", so a region reaching into the hole from either side fails while
        a region resting in a single range passes.
        """
        dump = self.gapped(lime_dump)

        regions = banner_local_regions(dump, [0x20000], 0x18000)

        below, above = ((start, start + length) for start, length in self.SEGMENTS)
        assert [containing_ranges(dump, region) for region in regions] == [
            [below],
            [above],
        ]


class TestWindowsMerge:
    def test_overlapping_hints_collapse_into_one_region(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump()

        regions = banner_local_regions(dump, [0x8000, 0x8800], 0x2000)

        assert [(r.start, r.end) for r in regions] == [(0x6000, 0xA800)]

    def test_touching_windows_are_merged_too(self, raw_dump: RawFactory) -> None:
        """Adjacency, not just overlap: probing the join twice finds nothing
        new and costs a second pass."""
        dump = raw_dump()

        regions = banner_local_regions(dump, [0x4000, 0x6000], 0x1000)

        assert [(r.start, r.end) for r in regions] == [(0x3000, 0x7000)]

    def test_distant_hints_stay_separate(self, raw_dump: RawFactory) -> None:
        dump = raw_dump()

        regions = banner_local_regions(dump, [0x4000, 0x20000], 0x1000)

        assert [(r.start, r.end) for r in regions] == [
            (0x3000, 0x5000),
            (0x1F000, 0x21000),
        ]

    def test_hint_order_does_not_change_the_result(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump()
        forward = banner_local_regions(dump, [0x4000, 0x8000, 0x20000], 0x2000)
        backward = banner_local_regions(dump, [0x20000, 0x8000, 0x4000], 0x2000)
        # Two regions, not three: the first two hints' windows touch at 0x6000
        # and merge. Pinned because ``forward == backward`` alone is f(x) == f(x)
        # and holds just as well when both sides are the empty tuple.
        assert len(forward) == 2
        assert forward == backward


class TestClippingAtTheEdgesOfARange:
    def test_a_radius_overhanging_both_ends_yields_the_whole_range(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump(size=0x1000)

        (region,) = banner_local_regions(dump, [0x800], ORIENTATION_RADIUS)

        assert (region.start, region.end) == (0, 0x1000)

    def test_a_hint_at_the_very_start_clips_to_the_range_start(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump(size=0x1000)
        (region,) = banner_local_regions(dump, [0], 0x400)
        assert (region.start, region.end) == (0, 0x400)

    def test_a_hint_at_the_very_end_clips_to_the_range_end(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump(size=0x1000)
        (region,) = banner_local_regions(dump, [0x1000], 0x400)
        assert (region.start, region.end) == (0xC00, 0x1000)

    def test_a_hint_whose_window_misses_every_range_yields_nothing(
        self, lime_dump: LimeFactory
    ) -> None:
        dump = lime_dump((0x0, FILLER * 0x1000), (0x30000, FILLER * 0x1000))
        assert banner_local_regions(dump, [0x10000], 0x100) == ()


class TestNothingToProbeIsNotAnError:
    def test_no_hints_yields_no_regions(self, raw_dump: RawFactory) -> None:
        assert banner_local_regions(raw_dump(), []) == ()

    def test_a_zero_radius_yields_no_regions(self, raw_dump: RawFactory) -> None:
        """A window of no bytes is not a window; `ScanRegion` would refuse it."""
        assert banner_local_regions(raw_dump(), [0x8000], 0) == ()


class TestTheRegionsSayWhatTheyAreFor:
    def test_every_region_carries_the_orientation_description(
        self, raw_dump: RawFactory
    ) -> None:
        regions = banner_local_regions(raw_dump(), [0x8000], 0x1000)
        # `all` over an empty sequence is True, and this is the only assertion
        # in the suite that touches `ORIENTATION_DESCRIPTION` -- so without the
        # count it holds for a `banner_local_regions` that returns nothing.
        assert len(regions) == 1
        assert all(r.description == ORIENTATION_DESCRIPTION for r in regions)

    def test_the_region_records_the_alignment_its_start_satisfies(
        self, raw_dump: RawFactory
    ) -> None:
        (region,) = banner_local_regions(raw_dump(), [0x8000], 0x1000, alignment=8)
        assert region.alignment == 8
        assert region.start % region.alignment == 0

    def test_the_default_radius_is_eight_megabytes(self) -> None:
        """Banner, BTF and kallsyms all live in `.rodata` within a few MB."""
        assert ORIENTATION_RADIUS == 8 * 1024 * 1024


class TestByteLiteralWindows:
    """`hint_local_regions` is the same construction without the parity rule.

    A window is handed to two kinds of caller. `arch.orientation` reads a
    ``u16[256]`` out of it and needs the even start `banner_local_regions`
    guards; the ``__ksymtab_strings`` anchor sweep searches it for ASCII
    literals, which no linker aligns, and `ScanRegion.alignment` filters *match*
    addresses inside `MemoryDump.scan_pattern` -- so for that caller an even
    alignment silently discards every hit at an odd address. Hence one
    construction with the alignment taken from the caller, and the parity guard
    kept on the orientation entry point that needs it.
    """

    def test_alignment_one_keeps_a_window_start_the_parity_guard_would_move(
        self, raw_dump: RawFactory
    ) -> None:
        (region,) = hint_local_regions(
            raw_dump(), [0x8001], 0x400, alignment=1, description="anchors"
        )
        assert region.start == 0x7C01
        assert region.alignment == 1

    def test_the_parity_guard_still_refuses_an_odd_alignment_on_the_banner_door(
        self, raw_dump: RawFactory
    ) -> None:
        """Generalising the construction must not generalise the guard."""
        with pytest.raises(ValueError, match="even"):
            banner_local_regions(raw_dump(), [0x8001], 0x400, alignment=1)

    def test_a_zero_alignment_is_still_refused(self, raw_dump: RawFactory) -> None:
        with pytest.raises(ValueError, match="alignment"):
            hint_local_regions(
                raw_dump(), [0x8000], 0x400, alignment=0, description="anchors"
            )

    def test_a_negative_radius_is_still_refused(self, raw_dump: RawFactory) -> None:
        with pytest.raises(ValueError, match="radius"):
            hint_local_regions(
                raw_dump(), [0x8000], -1, alignment=1, description="anchors"
            )

    def test_the_caller_names_its_own_regions(self, raw_dump: RawFactory) -> None:
        regions = hint_local_regions(
            raw_dump(), [0x8000], 0x1000, alignment=1, description="anchors"
        )
        assert len(regions) == 1
        assert all(r.description == "anchors" for r in regions)

    def test_banner_local_regions_still_answers_exactly_as_before(
        self, raw_dump: RawFactory
    ) -> None:
        """The delegation is a refactor: same windows, same order, same fields."""
        dump = raw_dump()
        hints = [0x1001, 0x9003, 0x1F005]
        assert banner_local_regions(dump, hints, 0x400, alignment=8) == (
            hint_local_regions(
                dump, hints, 0x400,
                alignment=8, description=ORIENTATION_DESCRIPTION,
            )
        )

    def test_windows_still_merge_and_clip_at_alignment_one(
        self, raw_dump: RawFactory
    ) -> None:
        """The four properties are implemented here, so they are checked here."""
        dump = raw_dump(size=0x40000)
        (region,) = hint_local_regions(
            dump, [0x8000, 0x8400], 0x1000, alignment=1, description="anchors"
        )
        assert (region.start, region.end) == (0x7000, 0x9400)
        assert containing_ranges(dump, region)
