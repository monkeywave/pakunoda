"""`_oracle_extremes`, an all-unmeasured `place_unjudged`, and `NeverAssignedSignature.fits`."""

from __future__ import annotations

from dataclasses import replace

from pakunoda.recovery.fingerprints import NI_IA32_SYS_CALL_TABLE, NI_SYS_CALL_TABLE_X86_64
from pakunoda.recovery.system_map_residue import (
    Oracle,
    PageFrame,
    PageVerdict,
    _oracle_extremes,
    frame_envelope,
    place_unjudged,
)
from tests.unit.recovery.test_system_map_residue_frames import _judged

ORACLE = Oracle({"f": 0x1000, "g": 0x5000}, {"a": 0x9000, "b": 0x3000}, kaslr_shift=0x100)


class TestOracleExtremes:
    def test_only_the_lowest_and_highest_address_link_frame(self) -> None:
        assert _oracle_extremes(PageFrame.LINK, ORACLE) == [(0x1000, 0x1000), (0x9000, 0x9000)]

    def test_live_frame_is_shifted(self) -> None:
        assert _oracle_extremes(PageFrame.LIVE, ORACLE) == [(0x1100, 0x1100), (0x9100, 0x9100)]

    def test_an_empty_oracle_has_no_extremes(self) -> None:
        assert _oracle_extremes(PageFrame.LINK, Oracle({}, {}, 0)) == []

    def test_a_single_address_is_both_extremes(self) -> None:
        assert _oracle_extremes(PageFrame.LINK, Oracle({}, {"a": 7}, 0)) == [(7, 7), (7, 7)]

    def test_extremes_match_the_full_oracle_envelope(self) -> None:
        envelope = frame_envelope([], PageFrame.LINK, ORACLE)
        assert envelope is not None
        assert (envelope.low, envelope.high, envelope.measured) == (0x1000, 0x9000, False)


class TestNoMeasuredFrame:
    def test_nothing_is_placed_when_no_frame_validated(self) -> None:
        inside = _judged(0x2000, 0x2100, PageVerdict.UNJUDGED, None)
        placement = place_unjudged([inside], ORACLE)
        assert placement.placed == []
        assert placement.unplaced == 1
        assert placement.witnesses  # it still votes where the oracle reaches


class TestFits:
    def test_an_unpinned_width_fits_every_width(self) -> None:
        assert NI_SYS_CALL_TABLE_X86_64.word_bytes is None
        assert NI_SYS_CALL_TABLE_X86_64.fits(4) and NI_SYS_CALL_TABLE_X86_64.fits(8)

    def test_a_pinned_width_fits_only_itself(self) -> None:
        assert NI_IA32_SYS_CALL_TABLE.fits(8)
        assert not NI_IA32_SYS_CALL_TABLE.fits(4)
        assert replace(NI_IA32_SYS_CALL_TABLE, word_bytes=4).fits(4)
