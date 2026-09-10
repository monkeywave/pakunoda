"""Naming the frame the live kallsyms symbols ended up in, and gating on it.

`deshift_and_report` runs `arch.deshift_symbols(symbols, 0)` when
`arch.resolve_kimage` declines, which is an identity: the table stays in the
*runtime* frame while the emitted profile claims the link frame. `apply_report`
already encoded that distinction in `KALLSYMS_KASLR_SHIFT_KEY` -- absent, a
published ``None`` and a published integer are three different states -- but
every consumer had to re-derive the frame from the slide. `profile_selector`
open-coded it once; a second consumer was about to open-code it again, so it is
named here instead.

`live_symbol_frame` is deliberately *derived* from `KALLSYMS_KASLR_SHIFT_KEY`
rather than published beside it. `TestTheDerivedFrameCannotDriftFromTheSlide` is
the test that protects that decision: an independently written key would agree
with the accessor only for metadata `apply_report` produced, and the suite is
full of hand-built metadata that never passes through it.

The sink stand-in, the two measured i386 addresses and the `apply_report` input
builder are imported from the two sibling suites that already own them, rather
than re-typed here: a second copy of a measurement is how two suites come to
disagree about what was measured.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.core.deshift import (
    FRAME_LINK,
    FRAME_RUNTIME,
    KALLSYMS_KASLR_SHIFT_KEY,
    LIVE_SYMBOL_FRAME_KEY,
    apply_report,
    donor_link_addresses_are_safe,
    live_frame_corrected,
    live_symbol_frame,
    measured_kaslr_shift,
)
from tests.unit.core.test_deshift import FakeSink
from tests.unit.test_kaslr_slide_reporting import (
    LINK_TEXT_419,
    RUNTIME_TEXT_419,
    SLIDE_419,
    STEXT_2626,
    _report,
)

#: The shared domain of both frame predicates, spelled once: three frames by
#: three slides, with each predicate's answer as its own column. Both are total
#: over this domain and they differ on exactly one row, so writing the two
#: columns side by side makes that difference readable rather than something a
#: reader has to reconstruct from two tables ninety lines apart.
#:
#: `live_frame_corrected` asks only "is the live half in the link frame", while
#: `donor_link_addresses_are_safe` also demands a displacement to spend -- hence
#: five open rows against four, differing at ``(FRAME_LINK, None)``.
FRAME_SLIDE_TRUTH_TABLE: list[tuple[str | None, int | None, bool, bool]] = [
    # frame, slide, corrected, safe
    #
    # No de-shift ran, so nothing corrected the live half. Only a slide of
    # exactly zero opens either gate, and it opens them by coincidence: an
    # unrelocated kernel's runtime frame *is* its link frame. A non-``None``
    # slide came from somewhere else, and refusing it is the deliberate
    # conservative over-refusal.
    (None, None, False, False),
    (None, 0, True, True),
    (None, SLIDE_419, False, False),
    # `FRAME_LINK` is the measurement itself: `resolve_kimage` answered and
    # `deshift_and_report` subtracted a real number, so the live half is in the
    # link frame whatever the donor witnesses went on to measure -- including
    # nothing at all, which is the one row where the two columns part company.
    (FRAME_LINK, None, True, False),
    (FRAME_LINK, 0, True, True),
    # ``debian32-memdump3.raw`` as it runs today.
    (FRAME_LINK, SLIDE_419, True, True),
    # The de-shift ran and declined, so `arch.deshift_symbols` was an identity
    # and the live half is still where the kernel ran it.
    (FRAME_RUNTIME, None, False, False),
    # ``victoria-v8``: the identity de-shift is harmless because the two frames
    # coincide at relocation zero.
    (FRAME_RUNTIME, 0, True, True),
    (FRAME_RUNTIME, SLIDE_419, False, False),
]

#: The two column projections. Each class asserts its own predicate against its
#: own column, so a row is stated once and checked twice.
CORRECTED_ROWS = [
    (frame, slide, corrected)
    for frame, slide, corrected, _safe in FRAME_SLIDE_TRUTH_TABLE
]
SAFE_ROWS = [
    (frame, slide, safe)
    for frame, slide, _corrected, safe in FRAME_SLIDE_TRUTH_TABLE
]


class TestApplyReportPublishesTheLiveFrame:
    """The three states, through a real `apply_report` call."""

    def test_a_relocated_table_is_published_as_the_link_frame(self) -> None:
        sink = FakeSink()
        apply_report(sink, _report({"_text": RUNTIME_TEXT_419}))

        assert sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] == SLIDE_419
        assert sink.metadata[LIVE_SYMBOL_FRAME_KEY] == FRAME_LINK

    def test_a_table_at_its_link_address_is_also_the_link_frame(self) -> None:
        """A measured zero is still a de-shift that ran: the subtraction was
        real and happened to be zero, which is not the same as no measurement."""
        sink = FakeSink()
        apply_report(sink, _report({"_text": LINK_TEXT_419}))

        assert sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] == 0
        assert sink.metadata[LIVE_SYMBOL_FRAME_KEY] == FRAME_LINK

    def test_an_undeterminable_reading_leaves_the_table_in_the_runtime_frame(
        self,
    ) -> None:
        """2.6.26: `resolve_kimage` declines, so the de-shift by zero was an
        identity and the addresses are still the ones the kernel ran at."""
        sink = FakeSink()
        apply_report(sink, _report({"_stext": STEXT_2626}))

        assert sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] is None
        assert sink.metadata[LIVE_SYMBOL_FRAME_KEY] == FRAME_RUNTIME

    def test_other_metadata_does_not_publish_a_frame(self) -> None:
        """`apply_report` is the only writer of the frame.

        Absent is the third state, and it has to survive a sink that other
        steps have written into: the accessor is keyed on the slide alone, not
        on "this mapping has something in it".
        """
        sink = FakeSink()
        sink.metadata["kernel_version"] = "4.19.0-12-686"
        sink.warnings.append("some unrelated warning")

        assert LIVE_SYMBOL_FRAME_KEY not in sink.metadata
        assert live_symbol_frame(sink.metadata) is None


class TestLiveSymbolFrameReadsBack:
    """The accessor on its own, over the four shapes metadata can take."""

    def test_metadata_without_the_key_answers_none(self) -> None:
        assert live_symbol_frame({}) is None

    def test_a_published_none_answers_the_runtime_frame(self) -> None:
        assert live_symbol_frame({KALLSYMS_KASLR_SHIFT_KEY: None}) == FRAME_RUNTIME

    def test_a_published_zero_answers_the_link_frame(self) -> None:
        assert live_symbol_frame({KALLSYMS_KASLR_SHIFT_KEY: 0}) == FRAME_LINK

    def test_a_published_slide_answers_the_link_frame(self) -> None:
        assert live_symbol_frame({KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419}) == FRAME_LINK


class TestTheDerivedFrameCannotDriftFromTheSlide:
    """The property that makes deriving rather than storing the right call.

    A separately published key would hold this only for metadata `apply_report`
    wrote. These six shapes include the two malformed ones a hand-built or
    hand-edited mapping can carry, and the frame has to agree with the accessor
    on every one of them.
    """

    @pytest.mark.parametrize(
        "metadata",
        [
            {},
            {KALLSYMS_KASLR_SHIFT_KEY: None},
            {KALLSYMS_KASLR_SHIFT_KEY: 0},
            {KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419},
            {KALLSYMS_KASLR_SHIFT_KEY: "0x4000000"},
            {KALLSYMS_KASLR_SHIFT_KEY: 1.5},
        ],
    )
    def test_the_link_frame_means_exactly_a_measured_slide(
        self, metadata: dict[str, Any]
    ) -> None:
        assert (live_symbol_frame(metadata) == FRAME_LINK) == (
            measured_kaslr_shift(metadata) is not None
        )


class TestDonorLinkAddressesAreSafe:
    """The ``safe`` column of `FRAME_SLIDE_TRUTH_TABLE`, cell by cell."""

    @pytest.mark.parametrize(("frame", "slide", "safe"), SAFE_ROWS)
    def test_the_gate_opens_only_on_a_corrected_or_coincident_frame(
        self, frame: str | None, slide: int | None, safe: bool
    ) -> None:
        assert donor_link_addresses_are_safe(frame, slide) is safe

    def test_a_frame_read_from_metadata_drives_the_predicate(self) -> None:
        """The two halves compose: `live_symbol_frame` reads, this one decides,
        and nothing in between needs the metadata mapping."""
        sink = FakeSink()
        apply_report(sink, _report({"_text": RUNTIME_TEXT_419}))

        assert donor_link_addresses_are_safe(
            live_symbol_frame(sink.metadata), SLIDE_419
        )

    def test_the_undeterminable_leg_refuses_a_non_zero_slide(self) -> None:
        sink = FakeSink()
        apply_report(sink, _report({"_stext": STEXT_2626}))

        assert not donor_link_addresses_are_safe(
            live_symbol_frame(sink.metadata), SLIDE_419
        )


class TestLiveFrameCorrected:
    """The ``corrected`` column of `FRAME_SLIDE_TRUTH_TABLE`, cell by cell.

    `donor_link_addresses_are_safe` asks two questions at once and this asks
    only the frame one, so its truth table is *wider* -- five rows open here
    against four there. The extra row is ``(FRAME_LINK, None)``, and
    `TestTheTwoPredicatesAgreeExceptWhereTheyMustNot` is where that difference
    is pinned down rather than merely produced.
    """

    @pytest.mark.parametrize(("frame", "slide", "corrected"), CORRECTED_ROWS)
    def test_only_a_measured_frame_or_a_coincident_slide_is_corrected(
        self, frame: str | None, slide: int | None, corrected: bool
    ) -> None:
        assert live_frame_corrected(frame, slide) is corrected


class TestTheTwoPredicatesAgreeExceptWhereTheyMustNot:
    """The one row that makes keeping both predicates worth it.

    `donor_link_addresses_are_safe` is defined as ``slide is not None and
    live_frame_corrected(...)``, so the two are one refactor away from being
    silently merged -- and merging them is exactly the regression the split
    exists to prevent. `_carry_donor_symbols` reports its refusal one closed
    gate part at a time, so an absent slide is already a cause of its own
    there; folding ``slide is not None`` into the frame answer would make a
    run whose de-shift measured a slide but whose donor witnesses did not
    print the frame cause, which is false.
    """

    def test_the_two_disagree_where_the_deshift_measured_and_the_witnesses_did_not(
        self,
    ) -> None:
        """The single row that is the whole reason both predicates exist.

        A ``CONFIG_KALLSYMS_ALL=n`` kernel whose de-shift *did* read a base --
        so the live half is corrected -- but whose donor witnesses agreed on
        nothing. The frames match, so `_carry_donor_symbols` must not blame the
        frame; there is no displacement to spend, so
        `_derive_donor_data_symbols` must still refuse.
        """
        assert live_frame_corrected(FRAME_LINK, None) is True
        assert donor_link_addresses_are_safe(FRAME_LINK, None) is False

    def test_the_disagreement_is_confined_to_that_one_row(self) -> None:
        """Everywhere else the two columns agree, and the table says so.

        Read off `FRAME_SLIDE_TRUTH_TABLE` rather than off either predicate, so
        this cannot become the tautology "the code agrees with the code".
        """
        differing = [
            (frame, slide)
            for frame, slide, corrected, safe in FRAME_SLIDE_TRUTH_TABLE
            if corrected != safe
        ]
        assert differing == [(FRAME_LINK, None)]
