"""Clipping a scan region to one global ceiling is safe only because
`MemoryDump.scan_pattern` re-intersects, and nothing pinned that.

Two sites clip a candidate window to ``max(end for _, end in
physical_ranges())`` -- one ceiling for the whole dump, not one per range --
and hand the result to `scan_pattern` as a single `ScanRegion`:
`BTFScanner._scan` (the research-narrowed and banner-adjacent stages) and
`init_task.synthesize_init_task_va` (the ``swapper/0`` sweep). On a dump whose
physical space has a hole, that region spans the hole.

It is nonetheless correct, because `scan_pattern` intersects every region it is
given against `MemoryDump._readable_ranges()` before scanning. That is the whole
of the safety argument, it is stated nowhere the type system can see it, and
until this suite a change making `scan_pattern` trust the region it was handed
would have broken both call sites with the rest of the suite still green. The
tests below therefore assert the property at the primitive *and* at both call
sites, rather than asserting the clip arithmetic they each perform.

The bytes inside the hole are the probe. A LiME image packs its segments back
to back with a 32-byte header before each, so the file offsets a gap-spanning
region covers are the container's own ``EMiL`` header -- the exact splice
`MemoryDump.read` was taught to refuse. Serving one as RAM is the failure being
excluded, and it is observable: `LiMEFormat.file_offset_to_physical` falls
through to returning the file offset for a header byte, so an un-intersected
scan reports a physical address inside the hole.
"""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import ScanRegion
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.errors import OutOfBoundsError
from pakunoda.init_task import (
    VALIDATOR_BACKWARD_SPAN,
    sweep_window,
    synthesize_init_task_va,
    validate_init_task_at,
)
from pakunoda.scanners.btf_scanner import BTFScanner
from tests.conftest import lime_header
from tests.unit.core.test_memory_dump import _make_elf64_core
from tests.unit.scanners.test_scan_bounds import _btf_blob
from tests.unit.test_pipeline_validate_init_task import _build_task_struct_window

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from pathlib import Path

    from tests.conftest import LimeFactory

CONFIG = PakunodaConfig()

#: The LiME magic as it appears on disk, little-endian. `LIME_HEADER_SIZE` is
#: used directly below for the same reason this is derived rather than typed
#: out: `conftest.lime_header` builds the header from exactly these two, so a
#: literal here would let the `0x2020` offset pinned below keep passing for the
#: wrong reason after a header change.
_LIME_MAGIC_BYTES = struct.pack("<I", LIME_MAGIC)

_SEG_SIZE = 0x2000
_LOW_BASE = 0x0
_HIGH_BASE = 0x10_0000
_HOLE = (_LOW_BASE + _SEG_SIZE, _HIGH_BASE)

#: An all-zero lower segment. The upper segment carries whatever a case plants;
#: the lower one exists only to put a hole between them.
_ZERO_SEG = bytes(_SEG_SIZE)


def _holed_dump(
    lime_dump: LimeFactory, low: bytes, high: bytes
) -> MemoryDump:
    """Two LiME segments with an unmapped hole between their declared extents."""
    return lime_dump((_LOW_BASE, low), (_HIGH_BASE, high))


#: The upper segment used by the synthesis suites. Large enough that both of
#: `init_task`'s read windows fit inside it: `VALIDATOR_BACKWARD_SPAN` bytes
#: below `comm`, and whatever `init_task.sweep_window` returns. Any nearer
#: to either end of a segment is declined, which is what
#: `TestBoundaryCandidatesDeclineWithATrace` exercises deliberately.
_TASK_SEG_SIZE = 0x4000
_TASK_PAD = 0x1400
_TASK_COMM_OFFSET = 0x340


#: Where `_btf_segment` plants its blob inside the upper segment. Named because
#: two cases assert on `_HIGH_BASE + _BTF_OFFSET` as the reported hit.
_BTF_OFFSET = 0x400


def _btf_segment() -> bytearray:
    """An upper-segment payload holding one kernel-sized BTF blob."""
    blob = _btf_blob()
    payload = bytearray(_SEG_SIZE)
    payload[_BTF_OFFSET : _BTF_OFFSET + len(blob)] = blob
    return payload


#: ``_build_task_struct_window`` lays out ``comm`` last and stops 16 bytes
#: later, so this is how much of the segment one planted candidate occupies.
_TASK_STRUCT_SIZE = _TASK_COMM_OFFSET + 16


def _plant_task_struct(payload: bytearray, base: int) -> None:
    """Write one validatable ``task_struct`` prefix at *base* inside *payload*.

    Copies the struct together with the `VALIDATOR_BACKWARD_SPAN` bytes below
    it, and no further. The fill below is load-bearing rather than decoration:
    `validate_init_task_at` returns the *first* 4-byte-aligned zero word in its
    backward window that has a downstream `list_head`, so a candidate sitting
    over zeroed padding is validated at the top of that window instead of at
    the planted `pid`. Bounding the copy is what lets two candidates share one
    segment without the second erasing the first.
    """
    window, _ = _build_task_struct_window(
        pid_offset=0x40,
        tasks_offset=0x80,
        comm_offset=_TASK_COMM_OFFSET,
        tasks_next=0xFFFF_8800_0000_1000,
        tasks_prev=0xFFFF_8800_0000_2000,
        pad=base,
    )
    start = max(0, base - VALIDATOR_BACKWARD_SPAN)
    end = min(len(payload), base + _TASK_STRUCT_SIZE)
    payload[start:end] = window[start:end]


def _task_segment(*bases: int) -> bytes:
    """An upper-segment payload holding one validatable `init_task` per base.

    Each *base* places that candidate's `comm` within the segment, and the
    choice is the only thing that varies across the synthesis suites:
    `_TASK_PAD` puts both read windows comfortably inside the segment,
    `_TAIL_PAD` puts the pointer sweep's far end past it, and `_HEAD_PAD` puts
    its near end below the segment. One builder, so a change to the synthetic
    ``task_struct`` recipe cannot reach one case and miss the others. Every
    caller names its bases -- there is no default, because a fixture that
    plants `_TASK_PAD` should say so where it is read.
    """
    payload = bytearray(_TASK_SEG_SIZE)
    for base in bases:
        _plant_task_struct(payload, base)
    return bytes(payload)


#: The logger both `init_task` trace arms write to, named once because four
#: cases filter on it.
_INIT_TASK_LOGGER = "pakunoda.init_task"

#: The logger `BTFScanner`'s range-less decline warns on.
_BTF_SCANNER_LOGGER = "pakunoda.scanners.btf_scanner"


def _messages(
    caplog: pytest.LogCaptureFixture, level: int, logger_name: str
) -> list[str]:
    """Messages at or above *level* from *logger_name*, in emission order.

    "At or above" rather than exactly-equal: a case asserting *one* record from
    a logger means one, and an unexpected WARNING from the same module should
    fail it rather than slip past a level test. The records are matched on
    level and logger name and never on their prose -- the contract these tests
    hold is "the decline is traceable", and rewording a message must not turn
    that into a failure. An earlier form asserted a substring and went red when
    the message was *corrected*.
    """
    return [
        r.getMessage() for r in caplog.records
        if r.levelno >= level and r.name == logger_name
    ]


def _x86_sweep_window(task_phys: int, comm_phys: int) -> tuple[int, int]:
    """`init_task.sweep_window` for x86_64, with its `None` arm asserted away.

    The cases below all plant candidates whose window is within the size
    ceiling, so a `None` here would mean the fixture stopped exercising what it
    claims to. Asserting it once beats four `assert ... is not None` lines.
    """
    window = sweep_window(task_phys, comm_phys, X86_64Arch())
    assert window is not None
    return window


def _inside_a_readable_range(dump: MemoryDump, phys: int) -> bool:
    return any(
        start <= phys < end for start, end in dump.format.readable_ranges()
    )


def _record_scanned_regions(
    monkeypatch: pytest.MonkeyPatch,
) -> list[ScanRegion]:
    """Capture every `ScanRegion` production code hands to `scan_pattern`.

    Wraps rather than replaces: the real scan still runs, so the call site
    under test behaves exactly as it does in a run. Extra arguments are
    forwarded rather than named, so this cannot come to disagree with
    `scan_pattern` about its own default -- the drift the sibling spies in
    `tests/unit/scanners/test_btf_scanner.py` carry the same note about.
    """
    seen: list[ScanRegion] = []
    original = MemoryDump.scan_pattern

    def spy(
        self: MemoryDump,
        pattern: bytes,
        regions: Sequence[ScanRegion],
        *args: object,
        **kwargs: object,
    ) -> list[int]:
        seen.extend(regions)
        return original(self, pattern, regions, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(MemoryDump, "scan_pattern", spy)
    return seen


def _record_attempted_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[int, int]]:
    """Capture every ``[start, end)`` production asks `MemoryDump.read` for.

    Recorded *before* forwarding, so a refused read is captured too -- which is
    the point: what a caller asked for is the evidence of where its loop got
    to, and a refusal leaves no other trace but a log line.
    """
    seen: list[tuple[int, int]] = []
    original = MemoryDump.read

    def spy(
        self: MemoryDump, phys: int, size: int, *args: object, **kwargs: object
    ) -> bytes:
        seen.append((phys, phys + size))
        return original(self, phys, size, *args, **kwargs)  # type: ignore[call-arg]

    monkeypatch.setattr(MemoryDump, "read", spy)
    return seen


def _spans_the_hole(regions: Sequence[ScanRegion]) -> bool:
    return any(r.start < _HOLE[0] and r.end > _HOLE[1] for r in regions)


class TestScanPatternIsGapSafe:
    """The primitive both clip sites rely on."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        low = bytearray(_SEG_SIZE)
        high = bytearray(_SEG_SIZE)
        low[0x100:0x104] = b"MRKR"
        high[0x200:0x204] = b"MRKR"
        return _holed_dump(lime_dump, bytes(low), bytes(high))

    def test_the_hole_really_is_a_hole(self, dump: MemoryDump) -> None:
        assert dump.format.physical_ranges() == [
            (_LOW_BASE, _LOW_BASE + _SEG_SIZE),
            (_HIGH_BASE, _HIGH_BASE + _SEG_SIZE),
        ]

    def test_the_container_headers_really_are_in_the_file(
        self, dump: MemoryDump
    ) -> None:
        """Establishes the premise the exclusion test below rests on.

        Without it that test could pass because the bytes it looks for were
        never written, rather than because the scan refused to serve them.
        """
        assert lime_header(_HIGH_BASE, _HIGH_BASE + _SEG_SIZE - 1)[:4] == (
            _LIME_MAGIC_BYTES
        )
        second_header_file_offset = LIME_HEADER_SIZE + _SEG_SIZE
        # 0x2020: `LiMEFormat.file_offset_to_physical` has no segment covering
        # a header byte and falls through to returning the file offset. That
        # address is in the hole, which is exactly how an un-intersected scan
        # would report it.
        assert second_header_file_offset == 0x2020
        assert dump.format.file_offset_to_physical(
            second_header_file_offset
        ) == 0x2020
        assert _HOLE[0] <= 0x2020 < _HOLE[1]
        assert not _inside_a_readable_range(dump, 0x2020)

    def test_a_gap_spanning_region_finds_both_payload_markers(
        self, dump: MemoryDump
    ) -> None:
        """Not vacuous: the region does reach real bytes on both sides."""
        region = ScanRegion(
            start=0, end=_HIGH_BASE + _SEG_SIZE, alignment=1, description="wide"
        )
        assert dump.scan_pattern(b"MRKR", [region]) == [
            _LOW_BASE + 0x100,
            _HIGH_BASE + 0x200,
        ]

    def test_a_gap_spanning_region_never_serves_container_metadata(
        self, dump: MemoryDump
    ) -> None:
        """The `EMiL` headers sit in the file, inside the hole, and stay unseen.

        Both headers are present -- one before each payload -- so a scan that
        trusted the region it was handed would report the second at physical
        ``0x2020``, thirty-two bytes of LiME bookkeeping dressed as RAM.
        """
        region = ScanRegion(
            start=0, end=_HIGH_BASE + _SEG_SIZE, alignment=1, description="wide"
        )
        assert dump.scan_pattern(_LIME_MAGIC_BYTES, [region]) == []

    def test_a_per_range_clip_scans_the_identical_byte_set(
        self, dump: MemoryDump
    ) -> None:
        """The union ceiling is scan-equivalent to clipping range by range.

        This is why the union clip is not itself the defect: the two produce
        the same hits, because `scan_pattern` performs the per-range clip
        either way.

        The hits are named rather than only compared. ``a == b`` between two
        scans is green when both return ``[]``, and both would, under any
        change that stopped either strategy reaching RAM at all -- including
        the one this file exists to exclude, since both sides run through the
        same `scan_pattern`. Pinning the two markers makes the equality a
        statement about agreement rather than about mutual emptiness.
        """
        hint, radius = 0x8_0000, 0x10_0000
        phys_end = max(e for _, e in dump.format.physical_ranges())
        union = [
            ScanRegion(
                start=max(0, hint - radius),
                end=min(phys_end, hint + radius),
                alignment=1,
                description="union",
            )
        ]
        lo, hi = max(0, hint - radius), min(phys_end, hint + radius)
        per_range = [
            ScanRegion(
                start=max(lo, rs), end=min(hi, re), alignment=1, description="per"
            )
            for rs, re in dump.format.physical_ranges()
            if max(lo, rs) < min(hi, re)
        ]
        assert _spans_the_hole(union)
        union_hits = dump.scan_pattern(b"MRKR", union)
        assert union_hits == [_LOW_BASE + 0x100, _HIGH_BASE + 0x200]
        assert union_hits == dump.scan_pattern(b"MRKR", per_range)


class TestBTFScannerClipSiteIsGapSafe:
    """`BTFScanner._scan`'s banner-adjacent stage, on a holed dump."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        high = _btf_segment()
        return _holed_dump(lime_dump, _ZERO_SEG, bytes(high))

    def test_the_banner_stage_hands_over_a_gap_spanning_region(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The clip really does produce a region covering the hole."""
        seen = _record_scanned_regions(monkeypatch)
        BTFScanner(banner_phys_hints=[_LOW_BASE + 0x100]).scan(
            dump, None, CONFIG
        )
        assert _spans_the_hole(seen)

    def test_the_blob_is_still_found_on_a_holed_dump(
        self, dump: MemoryDump
    ) -> None:
        """A positive control on production output, at a definite address.

        This was `test_no_reported_btf_lies_outside_a_readable_range` and
        carried the same unfalsifiable universal as its `init_task` counterpart
        one class down: the BTF magic occurs exactly once in this image, inside
        a payload, so ``all(_inside_a_readable_range(...))`` held whatever the
        clip did. The surviving claim is the one nothing else makes --
        `TestBTFScannerDeclinesARangelessFormat` proves the scanner finds this
        blob on an *unholed* dump; only here is it found across a hole.
        """
        results = BTFScanner(banner_phys_hints=[_LOW_BASE + 0x100]).scan(
            dump, None, CONFIG
        )
        assert [r.offset for r in results] == [_HIGH_BASE + _BTF_OFFSET]

    def test_the_regions_it_builds_never_match_inside_the_hole(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Replay the production regions against a pattern living in the hole.

        The scanner's own magic cannot be planted in a LiME header, so the
        header magic stands in for it: what is asserted is that the regions
        this call site builds cannot reach the gap, whatever is written there.
        """
        seen = _record_scanned_regions(monkeypatch)
        BTFScanner(banner_phys_hints=[_LOW_BASE + 0x100]).scan(
            dump, None, CONFIG
        )
        assert seen
        assert dump.scan_pattern(_LIME_MAGIC_BYTES, seen) == []


class TestBTFScannerDeclinesARangelessFormat:
    """A22/A: `max()` over an empty `physical_ranges()` used to raise."""

    @pytest.fixture
    def rangeless(self, tmp_path: Path) -> Iterator[MemoryDump]:
        """An ELF64 with no program headers at all.

        `_make_elf64_core([])` is the sibling suite's builder asked for zero
        segments; hand-packing a second copy of the ELF header offsets here
        would leave two definitions of one layout to keep in step.
        `detect_format` returns `ELFCoreFormat` for anything opening with the
        ELF magic and never checks that a PT_LOAD is present, so this state is
        reachable from the CLI with any object file as the argument.
        """
        path = tmp_path / "no-phdr.elf"
        path.write_bytes(_make_elf64_core([]))
        with MemoryDump(path) as dump:
            yield dump

    def test_the_format_declares_nothing(self, rangeless: MemoryDump) -> None:
        assert rangeless.format.physical_ranges() == []
        assert rangeless.format.readable_ranges() == []

    def test_the_scan_declines_instead_of_raising(
        self, rangeless: MemoryDump
    ) -> None:
        """Was ``ValueError: max() iterable argument is empty``.

        A builtin, not a `PakunodaError`, so `Pipeline.run` caught it in its
        outermost ``except Exception`` and aborted the whole run under
        "Unexpected error".
        """
        assert BTFScanner(banner_phys_hints=[0x1000]).scan(
            rangeless, None, CONFIG
        ) == []

    @pytest.mark.parametrize(
        "asked_for_a_stage",
        [
            pytest.param({"narrowed_scan_regions": [(0, 0x1000)]}, id="narrowed"),
            pytest.param({"banner_phys_hints": [0x1000]}, id="banner"),
        ],
    )
    def test_the_decline_is_not_silent(
        self,
        rangeless: MemoryDump,
        caplog: pytest.LogCaptureFixture,
        asked_for_a_stage: dict[str, object],
    ) -> None:
        """Both operands of the guard's `or`, one case each.

        The guard reads ``phys_end == 0 and (self._narrowed_regions or
        self._banner_hints)``. With only the narrowed case, replacing that
        disjunction by its left operand alone would drop the warning on every
        banner-guided run without a test noticing.
        """
        with caplog.at_level(logging.WARNING, logger=_BTF_SCANNER_LOGGER):
            BTFScanner(**asked_for_a_stage).scan(  # type: ignore[arg-type]
                rangeless, None, CONFIG
            )
        # An earlier form asserted a substring and went red when the message
        # was *corrected* -- it had promised the full sweep would cover for
        # this, which is false when `readable_ranges` is empty too. A test that
        # fails on a fix is worse than no test. The one substring kept is the
        # format name, which is data the caller supplied rather than prose.
        messages = _messages(caplog, logging.WARNING, _BTF_SCANNER_LOGGER)
        assert len(messages) == 1
        assert rangeless.format.name in messages[0]

    def test_a_scanner_asked_for_no_guided_stage_does_not_warn(
        self, rangeless: MemoryDump, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The second conjunct of the guard, which nothing else reaches.

        `coverage.py` scores ``if A and B:`` as a single branch pair, so the
        two cases above report the line fully covered while ``B`` is never
        false -- the `kernel_config.py` trap, in a file whose whole subject is
        properties the type system cannot see. A `BTFScanner()` was asked for
        neither guided stage and has nothing to be told it is skipping;
        dropping the conjunct would warn on every range-less file the blind
        sweep is pointed at. The production comment at `btf_scanner.py` states
        that intent; this is what holds it.
        """
        with caplog.at_level(logging.WARNING, logger=_BTF_SCANNER_LOGGER):
            assert BTFScanner().scan(rangeless, None, CONFIG) == []
        assert _messages(caplog, logging.WARNING, _BTF_SCANNER_LOGGER) == []

    def test_a_rangeless_format_skips_the_guided_stages_rather_than_widening(
        self, lime_dump: LimeFactory, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The decline is a decline, not a fallback to the file length.

        Every format shipped today empties `physical_ranges` and
        `readable_ranges` together, so on a real dump `default=0` and
        `default=len(dump)` are indistinguishable. They are not the same
        decision, and this stub separates them: a format that can still serve
        reads but claims no RAM must skip the guided stages, not clip them to
        a file length -- bounding a physical window by a file length is the
        idiom `ordered_scan_regions` exists to have removed.
        """
        payload = _btf_segment()
        dump = lime_dump((_HIGH_BASE, bytes(payload)))
        real_ranges = dump.format.readable_ranges()
        monkeypatch.setattr(dump.format, "physical_ranges", lambda: [])
        monkeypatch.setattr(dump.format, "readable_ranges", lambda: real_ranges)

        seen = _record_scanned_regions(monkeypatch)
        results = BTFScanner(
            banner_phys_hints=[_HIGH_BASE + _BTF_OFFSET]
        ).scan(dump, None, CONFIG)

        # A *positive* assertion on the set of regions, not a negative one on a
        # description string. `assert not any("banner-adjacent" in ...)` was the
        # earlier form and had the vacuity failure mode backwards: renaming that
        # production label would make it pass trivially rather than go red,
        # silently defanging the only test that separates `default=0` from
        # `default=len(dump)` -- a separation invisible on any real dump, per
        # this docstring. Exactly one region is swept, and it is the blind
        # sweep's, so a guided stage reappearing adds a region and fails here.
        assert len(seen) == 1
        assert seen[0].start == _HIGH_BASE
        assert seen[0].end == _HIGH_BASE + _SEG_SIZE
        assert [r.offset for r in results] == [_HIGH_BASE + _BTF_OFFSET]

    def test_a_format_that_does_declare_ranges_keeps_its_ceiling(
        self, lime_dump: LimeFactory
    ) -> None:
        """The `default=0` arm must not fire on an ordinary dump.

        A ceiling of 0 would clip every hint region to empty, silently
        disabling both guided stages on every dump in the corpus.
        """
        payload = _btf_segment()
        dump = lime_dump((_HIGH_BASE, bytes(payload)))
        results = BTFScanner(
            banner_phys_hints=[_HIGH_BASE + _BTF_OFFSET]
        ).scan(dump, None, CONFIG)
        assert [r.offset for r in results] == [_HIGH_BASE + _BTF_OFFSET]


class TestInitTaskSynthesisClipSiteIsGapSafe:
    """`synthesize_init_task_va`'s ``ScanRegion(0, max_phys)``, on a holed dump."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        return _holed_dump(lime_dump, _ZERO_SEG, _task_segment(_TASK_PAD))

    def test_the_sweep_hands_over_a_gap_spanning_region(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen = _record_scanned_regions(monkeypatch)
        synthesize_init_task_va(dump, X86_64Arch(), 0, {})
        assert _spans_the_hole(seen)

    def test_the_regions_it_builds_never_match_inside_the_hole(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen = _record_scanned_regions(monkeypatch)
        synthesize_init_task_va(dump, X86_64Arch(), 0, {})
        assert seen
        assert dump.scan_pattern(_LIME_MAGIC_BYTES, seen) == []

    def test_the_swept_regions_reach_the_planted_comm(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The coverage premise the two tests above rest on.

        This was `test_every_comm_hit_lies_inside_a_readable_range`, asserting
        ``all(_inside_a_readable_range(dump, h) for h in hits)``, and that
        could not fail: ``b"swapper/0\\x00"`` occurs exactly once in the whole
        fixture image, inside a segment payload, and the only way
        `scan_pattern` can ever report an address outside a readable range is
        `LiMEFormat.file_offset_to_physical`'s fall-through for a *container
        header* byte. The universal was therefore true for any region list
        whatsoever, production's or not -- a restatement of how the fixture is
        built rather than a test of the clip. Stripping `scan_pattern`'s
        intersection entirely left it green, while its structural twin above,
        same fixture and same call, went red on a probe that can land in the
        hole.

        What is left is the honest claim: the regions the sweep builds do cover
        the planted candidate, so the two tests above are not green because
        nothing was scanned. Same role, and same phrasing, as
        `test_the_candidate_is_reachable_at_all` in the next class.
        """
        seen = _record_scanned_regions(monkeypatch)
        synthesize_init_task_va(dump, X86_64Arch(), 0, {})
        # Snapshotted and de-duplicated before being replayed. The spy is still
        # installed, so handing `seen` back to `scan_pattern` makes it extend
        # itself mid-call; and the sweep tries two `comm` spellings against one
        # region list, so the same region is recorded twice either way. Both
        # multiply the hit, which is how the previous `assert hits` stayed
        # green while reporting the same address four times.
        swept = list(dict.fromkeys(seen))
        assert dump.scan_pattern(b"swapper/0\x00", swept) == [
            _HIGH_BASE + _TASK_PAD + _TASK_COMM_OFFSET
        ]


class TestBoundaryCandidatesDeclineWithATrace:
    """A22/C: the two `dump.read` windows near a physical-range boundary."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        """``swapper/0`` planted 0x100 bytes into the upper segment.

        `VALIDATOR_BACKWARD_SPAN` is 2400, so the backward window starts
        0x860 bytes below the segment and lands in the hole.

        The string is all that is planted: the rest of the segment is zeroed,
        so unlike the `_plant_task_struct` fixtures there is no PID=0 with a
        downstream `list_head` here, and the candidate would be discarded on
        its contents even if the read were served. That is why the decline
        alone proves nothing and
        `test_a_boundary_refusal_is_still_an_out_of_bounds_error` carries the
        claim -- an earlier version of this docstring asserted the opposite,
        that the candidate "carries PID=0 and a `list_head`", which the fixture
        never made true.
        """
        assert VALIDATOR_BACKWARD_SPAN > 0x100
        high = bytearray(_SEG_SIZE)
        high[0x100:0x110] = b"swapper/0\x00\x00\x00\x00\x00\x00\x00"
        return _holed_dump(lime_dump, _ZERO_SEG, bytes(high))

    def test_a_candidate_near_a_range_start_is_declined(
        self, dump: MemoryDump
    ) -> None:
        assert (
            validate_init_task_at(dump, _HIGH_BASE + 0x100, X86_64Arch())
            is None
        )

    def test_the_decline_leaves_a_trace(
        self, dump: MemoryDump, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger=_INIT_TASK_LOGGER):
            validate_init_task_at(dump, _HIGH_BASE + 0x100, X86_64Arch())
        messages = _messages(caplog, logging.DEBUG, _INIT_TASK_LOGGER)
        assert len(messages) == 1
        assert f"{_HIGH_BASE + 0x100:#x}" in messages[0]

    def test_a_non_boundary_fault_is_no_longer_swallowed(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The bare ``except Exception`` turned any bug here into ``None``."""

        def exploding_read(self: MemoryDump, phys: int, size: int) -> bytes:
            raise RuntimeError("a fault that is not a boundary refusal")

        monkeypatch.setattr(MemoryDump, "read", exploding_read)
        with pytest.raises(RuntimeError):
            validate_init_task_at(dump, _HIGH_BASE + 0x800, X86_64Arch())

    def test_a_boundary_refusal_is_still_an_out_of_bounds_error(
        self, dump: MemoryDump
    ) -> None:
        """The narrowed `except` is exactly what `read` promises to raise."""
        with pytest.raises(OutOfBoundsError):
            dump.read(_HIGH_BASE + 0x100 - VALIDATOR_BACKWARD_SPAN,
                      VALIDATOR_BACKWARD_SPAN)


#: `comm` placed so `sweep_window`'s far end runs past
#: the segment while the backward validation window stays inside it, which is
#: the only way to reach the sweep's own `except` arm.
_TAIL_PAD = 0x3BC0


class TestSweepWindowAtARangeEndDeclinesWithATrace:
    """The far end of `sweep_window`'s window, past `comm`."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        return _holed_dump(lime_dump, _ZERO_SEG, _task_segment(_TAIL_PAD))

    def test_validation_accepts_the_candidate_first(
        self, dump: MemoryDump
    ) -> None:
        """Guards the two below: the sweep read is only reached from here."""
        comm_phys = _HIGH_BASE + _TAIL_PAD + _TASK_COMM_OFFSET
        task_phys = _HIGH_BASE + _TAIL_PAD + 0x40
        assert validate_init_task_at(dump, comm_phys, X86_64Arch()) == task_phys
        _, read_end = _x86_sweep_window(task_phys, comm_phys)
        assert read_end > _HIGH_BASE + _TASK_SEG_SIZE

    def test_the_sweep_window_is_what_gets_refused(
        self, dump: MemoryDump
    ) -> None:
        """The premise the two tests below need, and the splice, not a gap.

        `test_a_boundary_refusal_is_still_an_out_of_bounds_error` makes the
        same move one class up, but at an address that is simply unmapped. This
        window *starts* inside the upper range and runs past its end, so it is
        the clamp that refuses it -- the splice this module's docstring is
        about, and the mechanism nothing else here discriminates.
        """
        task_phys = _HIGH_BASE + _TAIL_PAD + 0x40
        comm_phys = _HIGH_BASE + _TAIL_PAD + _TASK_COMM_OFFSET
        read_start, read_end = _x86_sweep_window(task_phys, comm_phys)
        assert _inside_a_readable_range(dump, read_start)
        assert read_end > _HIGH_BASE + _TASK_SEG_SIZE
        with pytest.raises(OutOfBoundsError):
            dump.read(read_start, read_end - read_start)

    def test_the_candidate_is_discarded(self, dump: MemoryDump) -> None:
        """Nothing escapes: the refusal becomes a decline, not an exception.

        That is the whole of what this asserts, and it is worth stating because
        deleting the `except` arm would let the `OutOfBoundsError` out of
        `synthesize_init_task_va` and into `Pipeline.run`. It does *not* pin
        the boundary as the reason -- clamp the read so no refusal happens and
        this stays green, because Stage A's majority vote needs two
        self-referential pairs and the fixture plants one, exactly as
        `TestSynthesisSweepFaultsPropagate` records for its own copy. The
        reason is pinned by the premise above and the trace below.
        """
        assert synthesize_init_task_va(dump, X86_64Arch(), 0, {}) is None

    def test_the_discard_leaves_a_trace(
        self, dump: MemoryDump, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger=_INIT_TASK_LOGGER):
            synthesize_init_task_va(dump, X86_64Arch(), 0, {})
        # `validate_init_task_at` declines silently here (its own window fits),
        # so exactly one record means the *sweep* arm is the one that fired.
        messages = _messages(caplog, logging.DEBUG, _INIT_TASK_LOGGER)
        assert len(messages) == 1
        # ``+ 0x40`` because the sweep names the *validated struct base*, which
        # is `pid_offset` into the planted window -- the same convention
        # `test_the_candidate_is_reachable_at_all` asserts for the head case.
        assert f"{_HIGH_BASE + _TAIL_PAD + 0x40:#x}" in messages[0]


class TestSynthesisSweepFaultsPropagate:
    """The pointer-sweep window's ``except`` arm, same narrowing."""

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        return _holed_dump(lime_dump, _ZERO_SEG, _task_segment(_TASK_PAD))

    def test_the_candidate_is_reachable_at_all(
        self, dump: MemoryDump
    ) -> None:
        """Guards the two tests below from passing because nothing was read.

        Both assert on what happens to the *second* `dump.read`, which is
        never reached unless `validate_init_task_at` accepts the candidate.
        """
        comm_phys = _HIGH_BASE + _TASK_PAD + _TASK_COMM_OFFSET
        assert dump.scan_pattern(
            b"swapper/0\x00",
            [ScanRegion(start=0, end=_HIGH_BASE + _TASK_SEG_SIZE,
                        alignment=1, description="all")],
        ) == [comm_phys]
        assert validate_init_task_at(dump, comm_phys, X86_64Arch()) == (
            _HIGH_BASE + _TASK_PAD + 0x40
        )

    def test_a_non_boundary_fault_in_the_sweep_propagates(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_read = MemoryDump.read
        calls = 0

        def read_then_explode(self: MemoryDump, phys: int, size: int) -> bytes:
            nonlocal calls
            calls += 1
            if calls > 1:
                raise RuntimeError("a fault that is not a boundary refusal")
            return real_read(self, phys, size)

        monkeypatch.setattr(MemoryDump, "read", read_then_explode)
        with pytest.raises(RuntimeError):
            synthesize_init_task_va(dump, X86_64Arch(), 0, {})

    def test_a_sweep_with_too_few_pairs_declines_without_raising(
        self, dump: MemoryDump
    ) -> None:
        """No exception escapes, and the sweep declines for its own reason.

        Renamed: it used to be called
        ``test_a_boundary_refusal_in_the_sweep_only_skips_that_candidate``, and
        this fixture triggers no boundary refusal at all -- instrumented, the
        run raises `OutOfBoundsError` zero times and both `dump.read` calls
        succeed. The claim that name made is now made, and tested, by
        `TestABoundaryRefusalOnlySkipsThatCandidate` below.

        ``result is None or result.phys > 0`` was the earlier form and could
        not fail: every candidate in this fixture sits at or above
        ``_HIGH_BASE``, so the disjunction holds whatever happens and the test
        asserted only "did not raise". The definite value is `None`, and it is
        `None` for a reason that has nothing to do with the boundary:
        `test_the_candidate_is_reachable_at_all` above proves the candidate is
        found *and* validated, so both `dump.read` calls succeed; the pointer
        sweep then declines because this minimal window plants one
        self-referential pair and Stage A's majority vote needs two. Asserting
        the definite `None` still bites -- a change that made this fixture
        synthesize an address would fail here -- where the disjunction could
        not.
        """
        assert synthesize_init_task_va(dump, X86_64Arch(), 0, {}) is None


#: `comm` placed so the pointer-sweep window's *near* end runs below the
#: segment while the backward validation window stays inside it -- the mirror
#: image of `_TAIL_PAD`, and the only way to get a refused candidate that a
#: later one can be scanned after. Candidates come back in ascending address
#: order, so a boundary case at the far end can never be followed by anything.
_HEAD_PAD = 0x800


class TestABoundaryRefusalOnlySkipsThatCandidate:
    """The `continue` in the sweep's `except` arm, as against a `return None`.

    Nothing pinned it: with one candidate in the segment, ending the sweep and
    skipping the candidate produce the same `None`. Two candidates, both
    refused, separate them -- ending the sweep traces one, skipping traces
    both. The class the old
    ``test_a_boundary_refusal_in_the_sweep_only_skips_that_candidate`` name
    promised and did not deliver.
    """

    @pytest.fixture
    def dump(self, lime_dump: LimeFactory) -> MemoryDump:
        return _holed_dump(lime_dump, _ZERO_SEG, _task_segment(_HEAD_PAD, _TAIL_PAD))

    @staticmethod
    def _candidate(pad: int) -> tuple[int, int]:
        """``(task_phys, comm_phys)`` for the candidate planted at *pad*."""
        return _HIGH_BASE + pad + 0x40, _HIGH_BASE + pad + _TASK_COMM_OFFSET

    def test_both_candidates_are_validated(self, dump: MemoryDump) -> None:
        """Guards the two below: the sweep read is only reached from here."""
        for pad in (_HEAD_PAD, _TAIL_PAD):
            task_phys, comm_phys = self._candidate(pad)
            assert validate_init_task_at(dump, comm_phys, X86_64Arch()) == (
                task_phys
            )

    def test_both_sweep_windows_are_refused_at_opposite_ends(
        self, dump: MemoryDump
    ) -> None:
        """One window underruns the segment, the other overruns it."""
        head = _x86_sweep_window(*self._candidate(_HEAD_PAD))
        tail = _x86_sweep_window(*self._candidate(_TAIL_PAD))
        assert head[0] < _HIGH_BASE
        assert tail[1] > _HIGH_BASE + _TASK_SEG_SIZE
        for start, end in (head, tail):
            with pytest.raises(OutOfBoundsError):
                dump.read(start, end - start)

    def test_the_first_refusal_does_not_end_the_sweep(
        self, dump: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both sweep windows are asked for, in ascending address order.

        A `return None` in place of the `continue` asks for the first only.

        Read through the reads rather than through the log, though the two
        DEBUG traces would separate the mutation just as well. Loop control and
        traceability are different contracts: the traces belong to
        `test_the_discard_leaves_a_trace` and `test_the_decline_leaves_a_trace`
        above, and folding a third claim onto them would leave this able to go
        red for a logging change, or green for a `return None` that logged
        twice on its way out. Counting records also constrains the whole
        module -- any future DEBUG line anywhere in `init_task` breaks it.
        """
        attempted = _record_attempted_reads(monkeypatch)
        assert synthesize_init_task_va(dump, X86_64Arch(), 0, {}) is None
        windows = [_x86_sweep_window(*self._candidate(p)) for p in (_HEAD_PAD, _TAIL_PAD)]
        assert [w for w in attempted if w in windows] == windows
