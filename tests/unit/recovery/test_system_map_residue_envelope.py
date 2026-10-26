"""One envelope per frame, flagged ``measured`` -- `frame_envelope` and `measured_only`.

The wrappers (`validated_envelope`, `reach_envelope`) and the empty-oracle
``None`` are pinned in ``test_system_map_residue_frames.TestEnvelopes``; this
file covers only the ``measured`` flag and the filter built on it.
"""

from __future__ import annotations

from pakunoda.recovery.system_map_residue import (
    Envelope,
    PageFrame,
    PageVerdict,
    _if_measured,
    frame_envelope,
    measured_only,
)
from tests.unit.recovery import test_system_map_residue_frames as frames

_judged = frames._judged
ORACLE = frames.TestEnvelopes.ORACLE


class TestFrameEnvelope:
    def test_validated_page_makes_the_frame_measured(self) -> None:
        judged = [_judged(0x2000, 0x3000, PageVerdict.VALIDATED_TEXT, PageFrame.LINK)]
        envelope = frame_envelope(judged, PageFrame.LINK, ORACLE)
        assert envelope == Envelope(
            lowest_end=0x1000,
            highest_start=0x9000,
            low=0x1000,
            high=0x9000,
            measured=True,
        )

    def test_oracle_points_alone_give_an_unmeasured_shifted_envelope(self) -> None:
        envelope = frame_envelope([], PageFrame.LIVE, ORACLE)
        assert envelope is not None
        assert not envelope.measured
        assert (envelope.low, envelope.high) == (0x1100, 0x9100)

    def test_unjudged_page_does_not_measure_the_frame(self) -> None:
        judged = [_judged(0x2000, 0x3000, PageVerdict.UNJUDGED, PageFrame.LINK)]
        envelope = frame_envelope(judged, PageFrame.LINK, ORACLE)
        assert envelope is not None and not envelope.measured


class TestIfMeasured:
    def test_keeps_measured_and_drops_unmeasured_and_none(self) -> None:
        measured = Envelope(1, 2, 1, 2, measured=True)
        assert _if_measured(measured) is measured
        assert _if_measured(Envelope(1, 2, 1, 2, measured=False)) is None
        assert _if_measured(None) is None


class TestMeasuredOnly:
    def test_drops_unmeasured_and_keeps_measured_and_none(self) -> None:
        measured = Envelope(1, 2, 1, 2, measured=True)
        unmeasured = Envelope(1, 2, 1, 2, measured=False)
        result = measured_only({PageFrame.LINK: measured, PageFrame.LIVE: unmeasured})
        assert result == {PageFrame.LINK: measured, PageFrame.LIVE: None}
        assert measured_only({PageFrame.LINK: None}) == {PageFrame.LINK: None}

    def test_preserves_frame_order(self) -> None:
        envelopes = {PageFrame.LIVE: None, PageFrame.LINK: Envelope(1, 2, 1, 2)}
        assert list(measured_only(envelopes)) == [PageFrame.LIVE, PageFrame.LINK]
