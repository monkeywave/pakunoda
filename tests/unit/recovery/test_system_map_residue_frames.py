"""R219: the residue's address frame is measured from its own pages, never assumed.

A data-only page is placed in a frame by bracketing. The live frame used to
bracket with the oracle's addresses shifted up by ``kaslr_shift`` even when no
page had validated live, so a link-frame ``.bss`` page lying above the top of
the link frame's evidence -- but within ``kaslr_shift`` of it -- was bracketed
in the live frame alone and offered ``kaslr_shift`` too low. Measured on
``debian-12_6.1.0-28-arm64`` (``kaslr_shift = 0x40000``): 1,052 offers sat
exactly ``0x40000`` below ground truth.

The fixtures reuse the scattered-page image builders of
``test_system_map_residue`` so the sweep is the production one.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.system_map_residue import (
    CarvedLine,
    CarvedPage,
    JudgedPage,
    Oracle,
    PageFrame,
    PageVerdict,
    place_unjudged,
    reach_envelope,
    validated_envelope,
)
from tests.unit.recovery.test_system_map_residue import (
    DATA_BASE_64,
    TEXT_BASE_64,
    _anchors,
    _build,
    _carve,
    _file_pages,
    _image,
    _map_text,
    _tables,
)

if TYPE_CHECKING:
    from pathlib import Path

#: Smaller than the .bss stretch above the top anchor, as on debian-12 arm64.
SMALL_SHIFT = 0x2000

#: Anchors that stop mid-.bss, leaving the .bss tail above all link evidence.
SPARSE = ["data_0000", "bss_0100"]


def _offered(result: object) -> dict[str, int]:
    symbols = getattr(result, "symbols")
    return {name: address for name, (address, _) in symbols.items()}


def _judged(first: int, last: int, verdict: PageVerdict, frame: PageFrame | None) -> JudgedPage:
    lines = (CarvedLine(first, "d", "lo"), CarvedLine(last, "d", "hi"))
    return JudgedPage(CarvedPage(phys=0, lines=lines), verdict, frame)


class TestMeasuredFrames:
    def test_link_residue_is_never_offered_shifted(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, SPARSE), shift=SMALL_SHIFT)
        offered = _offered(result)
        wrong = {n: hex(data[n] - a) for n, a in offered.items() if data[n] != a}
        assert wrong == {}
        assert result.report["pages"]["validated_live_frame"] == 0

    def test_bss_tail_above_link_evidence_is_refused_not_placed(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, SPARSE), shift=SMALL_SHIFT)
        offered = _offered(result)
        tail = [f"bss_{i:04d}" for i in range(140, 200)]
        assert not set(tail) & set(offered)
        assert result.report["data_only_pages_refused"] > 0

    def test_live_residue_with_small_shift_is_deshifted(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        live = [(a + SMALL_SHIFT, t, n) for a, t, n in entries]
        path = _image(tmp_path, _file_pages(_map_text(live, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, SPARSE), shift=SMALL_SHIFT)
        offered = _offered(result)
        assert len(offered) > len(data) // 2
        assert all(data[name] == address for name, address in offered.items())
        assert result.report["pages"]["validated_link_frame"] == 0

    def test_zero_shift_behaviour_is_unchanged(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, ["data_0000", "bss_0199"]))
        offered = _offered(result)
        assert len(offered) >= len(data) - 20
        assert all(data[name] == address for name, address in offered.items())


class TestEnvelopes:
    ORACLE = Oracle({"f": 0x1000}, {"a": 0x9000}, kaslr_shift=0x100)

    def test_validated_envelope_requires_a_page_validated_in_the_frame(self) -> None:
        judged = [_judged(0x2000, 0x3000, PageVerdict.VALIDATED_TEXT, PageFrame.LINK)]
        assert validated_envelope(judged, PageFrame.LIVE, self.ORACLE) is None
        link = validated_envelope(judged, PageFrame.LINK, self.ORACLE)
        assert link is not None
        assert (link.low, link.high) == (0x1000, 0x9000)

    def test_unjudged_pages_do_not_establish_a_frame(self) -> None:
        judged = [_judged(0x2000, 0x3000, PageVerdict.UNJUDGED, PageFrame.LINK)]
        assert validated_envelope(judged, PageFrame.LINK, self.ORACLE) is None

    def test_reach_envelope_spans_the_shifted_oracle_without_validation(self) -> None:
        reach = reach_envelope([], PageFrame.LIVE, self.ORACLE)
        assert reach is not None
        assert (reach.low, reach.high) == (0x1100, 0x9100)

    def test_reach_envelope_is_none_with_nothing_at_all(self) -> None:
        assert reach_envelope([], PageFrame.LINK, Oracle({}, {}, 0)) is None

    def test_page_only_live_could_bracket_is_a_witness_not_placed(self) -> None:
        validated = _judged(0x1000, 0x2000, PageVerdict.VALIDATED_TEXT, PageFrame.LINK)
        above = _judged(0x9010, 0x9080, PageVerdict.UNJUDGED, None)
        placement = place_unjudged([validated, above], self.ORACLE)
        assert placement.placed == []
        assert [w.frame for w in placement.witnesses] == [PageFrame.LIVE]
        assert placement.unplaced == 1
