"""Reporting the KASLR slide the run measured, instead of dropping it.

`arch.x86_32.X86_32Arch.resolve_kimage` answers ``0x4000000`` on
``debian32-memdump3.raw`` -- ``_text`` at ``0xc5000000`` against the
``0xc1000000`` link base -- and `core.deshift.deshift_and_report` carried that
number correctly. Nothing then published it: `apply_report` wrote the base
frame, the base strategy, the link base and the inferred width, and left out
the one number the de-shift exists to produce. Every consumer downstream had to
assume zero, and the run's own output said the shift was undeterminable.

Two keys close that, and their difference is load-bearing:
`KALLSYMS_KASLR_SHIFT_KEY` is one source's *reading* -- ``None`` when
`resolve_kimage` declined -- and `KASLR_SHIFT_KEY` is the run's *conclusion*,
whichever source supplied it. In both, ``None`` and ``0`` mean different
things: a kernel at its link address is a measurement, and Debian lenny's
2.6.26 is one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.deshift import (
    KALLSYMS_BASE_FRAME_KEY,
    KALLSYMS_KASLR_SHIFT_KEY,
    KASLR_SHIFT_KEY,
    DeshiftReport,
    adopted_kaslr_shift,
    apply_report,
    deshift_and_report,
    kaslr_shift_is_assumed,
    measured_kaslr_shift,
)
from pakunoda.pipeline import PipelineResult, stamp_reconstructed_provenance
from pakunoda.pipeline_stages import kaslr as slide_stage
from pakunoda.pipeline_stages import post_merge as post_merge_stage
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages import ws8_leg
from pakunoda.pipeline_stages.keys import KASLR_PROVENANCE_KEY, LINK_FRAME_NOTE_DECLINED_KEY
from pakunoda.pipeline_stages.provenance import stamp_selected_donor_provenance

#: ``debian32-memdump3.raw``: ``_text`` runs at ``0xc5000000`` and links at
#: ``0xc1000000``, so the slide is 64 MiB and 2 MiB aligned.
RUNTIME_TEXT_419 = 0xC500_0000
LINK_TEXT_419 = 0xC100_0000
SLIDE_419 = 0x0400_0000

#: ``victoria-v8.memdump.img``: 2.6.26 publishes only ``_stext``, which sits
#: ``0x10e8`` above its link base, so no candidate base explains it at 2 MiB
#: alignment and `resolve_kimage` declines. That is the undeterminable case.
STEXT_2626 = 0xC010_10E8


@dataclass
class _Sink:
    """The `SymbolReportSink` surface `apply_report` writes into."""

    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def _report(symbols: dict[str, int]) -> Any:
    return deshift_and_report(symbols, X86_32Arch(), {"base_frame": "runtime"})


class TestApplyReportPublishesTheReading:
    def test_a_measured_slide_is_published(self) -> None:
        sink = _Sink()
        apply_report(sink, _report({"_text": RUNTIME_TEXT_419}))
        assert sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] == SLIDE_419

    def test_an_unrelocated_kernel_publishes_a_measured_zero(self) -> None:
        sink = _Sink()
        apply_report(sink, _report({"_text": LINK_TEXT_419}))
        assert sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] == 0

    def test_an_undeterminable_reading_publishes_none(self) -> None:
        """Not zero: nothing measured a slide, which is a different claim."""
        sink = _Sink()
        apply_report(sink, _report({"_stext": STEXT_2626}))
        assert sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] is None

    def test_the_undeterminable_case_still_warns(self) -> None:
        sink = _Sink()
        apply_report(sink, _report({"_stext": STEXT_2626}))
        assert any("undeterminable" in w for w in sink.warnings)


class TestAccessors:
    @pytest.mark.parametrize("stored", [None, "0x4000000", 1.5, {}])
    def test_a_malformed_reading_reads_as_no_measurement(self, stored: Any) -> None:
        assert measured_kaslr_shift({KALLSYMS_KASLR_SHIFT_KEY: stored}) is None

    def test_an_absent_reading_reads_as_no_measurement(self) -> None:
        assert measured_kaslr_shift({}) is None

    def test_a_measured_zero_is_returned_as_zero(self) -> None:
        assert measured_kaslr_shift({KALLSYMS_KASLR_SHIFT_KEY: 0}) == 0

    def test_the_adopted_slide_reads_back(self) -> None:
        assert adopted_kaslr_shift({KASLR_SHIFT_KEY: SLIDE_419}) == SLIDE_419

    def test_an_absent_adopted_slide_reads_as_none(self) -> None:
        assert adopted_kaslr_shift({}) is None


class TestTellingAnAssumedZeroFromAMeasuredOne:
    """The third state `KALLSYMS_KASLR_SHIFT_KEY` cannot carry on its own.

    A zero under that key is either "`resolve_kimage` answered and this kernel
    sits at its link address" or "the addresses were already link-frame, so the
    de-shift was a no-op and zero is what a no-op reads". The separating fact is
    the base frame published beside it, which is the same pairing
    `base_provenance` fires `LINK_FRAME_WARNING` on.
    """

    def test_a_link_frame_zero_is_assumed(self) -> None:
        assert kaslr_shift_is_assumed(
            {KALLSYMS_BASE_FRAME_KEY: "link", KALLSYMS_KASLR_SHIFT_KEY: 0}
        )

    def test_a_runtime_frame_zero_is_a_measurement(self) -> None:
        """``victoria-v8``'s shape: the de-shift ran and found no relocation."""
        assert not kaslr_shift_is_assumed(
            {KALLSYMS_BASE_FRAME_KEY: "runtime", KALLSYMS_KASLR_SHIFT_KEY: 0}
        )

    def test_a_promoted_link_frame_slide_is_a_measurement(self) -> None:
        """R157's promotion: the note supplied the number, so it is measured.

        Widening the predicate to the frame alone would call this assumed and
        resurrect the `LINK_FRAME_WARNING` the promotion exists to retire.
        """
        assert not kaslr_shift_is_assumed(
            {KALLSYMS_BASE_FRAME_KEY: "link", KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419}
        )

    def test_an_undeterminable_reading_is_not_assumed_but_absent(self) -> None:
        """``None`` is already distinguishable; this predicate is about zero."""
        assert not kaslr_shift_is_assumed(
            {KALLSYMS_BASE_FRAME_KEY: "link", KALLSYMS_KASLR_SHIFT_KEY: None}
        )

    def test_metadata_with_no_frame_at_all_is_not_assumed(self) -> None:
        assert not kaslr_shift_is_assumed({KALLSYMS_KASLR_SHIFT_KEY: 0})

    def test_a_real_link_frame_deshift_reads_as_assumed(self) -> None:
        """End to end through `apply_report`, not on hand-built metadata."""
        sink = _Sink()
        apply_report(
            sink,
            deshift_and_report({"_text": LINK_TEXT_419}, X86_32Arch(), {"base_frame": "link"}),
        )
        assert kaslr_shift_is_assumed(sink.metadata)


@dataclass
class _Note:
    """The `VMCoreinfoFacts` fields the second rung and its gate read.

    The two corroboration fields default to a note that *passes*, so every test
    that is not about the gate reads as it did before the gate existed and the
    ones that are about it say so by overriding.
    """

    kernel_offset: int
    cross_validated: bool = True
    compared_symbols: int = 4


class TestPipelinePublishesTheConclusion:
    def test_the_deshift_reading_becomes_the_runs_slide(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419})
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_a_measured_zero_is_published_rather_than_read_as_unknown(self) -> None:
        """`_established_kaslr_slide` answers by truthiness; this must not."""
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: 0})
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_an_accepted_note_is_the_second_rung(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: None})
        result.vmcoreinfo = _Note(kernel_offset=SLIDE_419)  # type: ignore[assignment]
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_the_deshift_outranks_the_note(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419})
        result.vmcoreinfo = _Note(kernel_offset=0x200000)  # type: ignore[assignment]
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_nothing_is_published_when_no_source_measured_one(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: None})
        slide_stage._publish_kaslr_slide(result)
        assert KASLR_SHIFT_KEY not in result.metadata

    def test_an_already_established_slide_is_kept(self) -> None:
        result = PipelineResult(metadata={KASLR_SHIFT_KEY: SLIDE_419, KALLSYMS_KASLR_SHIFT_KEY: 0})
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419


class TestOnlyAMeasuredZeroOutranksTheNote:
    """R161's tri-state: the ladder has three rungs, not two.

    An assumed zero used to answer the first rung and starve the note rung one
    line below, which is why publishing the conclusion on the BTF branch could
    not be a one-line change. `kaslr_shift_is_assumed` separates the two zeros;
    the assumed one steps aside for a note and is published when nothing stands
    behind it. *What counts as standing behind it* is
    `TestTheAssumedZeroRungDemandsCorroboration` below -- the notes here all
    carry `_Note`'s passing defaults, so these tests read the tri-state alone.
    """

    @staticmethod
    def _result(
        frame: str,
        reading: int | None,
        note: int | None,
        *,
        declined: bool = False,
        **note_overrides: Any,
    ) -> PipelineResult:
        metadata: dict[str, Any] = {
            KALLSYMS_BASE_FRAME_KEY: frame,
            KALLSYMS_KASLR_SHIFT_KEY: reading,
        }
        if declined:
            metadata[LINK_FRAME_NOTE_DECLINED_KEY] = True
        result = PipelineResult(metadata=metadata, architecture=X86_32Arch())
        if note is not None:
            result.vmcoreinfo = _Note(  # type: ignore[assignment]
                kernel_offset=note, **note_overrides
            )
        return result

    def test_a_measured_zero_still_outranks_the_note(self) -> None:
        """Unchanged, and the reason the fix is not "prefer the note on zero".

        A runtime-frame de-shift that reads zero has *measured* an unrelocated
        kernel, and that beats any note.
        """
        result = self._result("runtime", 0, SLIDE_419)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_an_assumed_zero_steps_aside_for_the_note(self) -> None:
        result = self._result("link", 0, SLIDE_419)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_an_assumed_zero_is_published_when_no_note_stands_behind_it(
        self,
    ) -> None:
        """The third rung. Publishing nothing here would drop
        `KASLR_PROVENANCE_KEY` out of a donor-leg ISF, which is an
        emitted-bytes change and deliberately not made."""
        result = self._result("link", 0, None)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_zero_note_does_not_displace_an_assumed_zero(self) -> None:
        """`note.kernel_offset` is read by truthiness, so zero is no answer."""
        result = self._result("link", 0, 0)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_promoted_link_frame_slide_still_wins_on_the_first_rung(
        self,
    ) -> None:
        result = self._result("link", SLIDE_419, 0x200000)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419


class TestTheAssumedZeroRungDemandsCorroboration:
    """A slide the run's own symbols were not shifted by must not be published.

    `_link_frame_slide` refuses to relocate a link-frame symbol table on an
    uncorroborated ``KERNELOFFSET``; reaching the same note through an assumed
    zero used to publish it anyway, one warning apart -- a run reporting
    ``kaslr_shift = X`` whose every symbol address was still in the link frame.
    The gate is the same predicate `_link_frame_slide` applies, plus
    `LINK_FRAME_NOTE_DECLINED_KEY` for the one gate whose inputs (the kallsyms
    scan metadata) are out of scope by the time the run publishes.

    The rung reached through a *``None``* reading stays ungated, deliberately:
    kallsyms produced no base at all there, nothing was shifted by anything,
    and the note is the only source in the dump. See the last test here.
    """

    _result = staticmethod(TestOnlyAMeasuredZeroOutranksTheNote._result)

    def test_a_corroborated_note_is_adopted(self) -> None:
        result = self._result("link", 0, SLIDE_419)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_an_uncross_validated_note_is_not(self) -> None:
        result = self._result("link", 0, SLIDE_419, cross_validated=False)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_one_shared_symbol_is_below_the_floor_here_too(self) -> None:
        result = self._result("link", 0, SLIDE_419, compared_symbols=1)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_misaligned_offset_is_not_adopted(self) -> None:
        result = self._result("link", 0, SLIDE_419 + 1)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_negative_offset_is_not_adopted(self) -> None:
        result = self._result("link", 0, -SLIDE_419)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_note_the_link_frame_gate_already_declined_is_not_adopted(
        self,
    ) -> None:
        """The gate that cannot be re-run here: `_link_frame_slide` refused
        this note against the kallsyms table's own image delta, and that
        metadata is gone by now. The recorded verdict is what carries it."""
        result = self._result("link", 0, SLIDE_419, declined=True)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_no_architecture_means_no_corroboration(self) -> None:
        """Cannot happen past step 2 of a real run; conservative if it does."""
        result = self._result("link", 0, SLIDE_419)
        result.architecture = None
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_an_undeterminable_reading_still_takes_the_note_ungated(self) -> None:
        """The asymmetry is deliberate: `None` means kallsyms produced no base,
        so no symbol is in any frame the note could contradict."""
        result = self._result("link", None, SLIDE_419, cross_validated=False)
        slide_stage._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419


def _ws8_result(frame: str, text: int) -> tuple[PipelineResult, list[DeshiftReport]]:
    """A run and the kallsyms sink WS8 receives, filled as `no_btf_fallback` does.

    The report is de-shifted and applied to the result before WS8 runs, which
    is what the sink's producer (`profile_selector._scan_live_kallsyms`) does.
    `architecture` is set because a real run assigns it at step 2, long before
    WS8, and the assumed-zero rung needs it to judge a note's alignment.
    """
    result = PipelineResult(architecture=X86_32Arch())
    report = deshift_and_report({"_text": text}, X86_32Arch(), {"base_frame": frame})
    apply_report(result, report)
    return result, [report]


def _drive_ws8_symbol_table(result: PipelineResult, sink: list[DeshiftReport]) -> None:
    """Run `_ws8_symbol_table` with everything but the slide stubbed out.

    `_merge_vmcoreinfo` is stubbed so the note rung reads whatever the test put
    on `result.vmcoreinfo` rather than whatever a MagicMock dump happens to
    scan, and the layout check because it wants a real dump to read.
    """
    with (
        patch.object(vmcoreinfo_stage, "_merge_vmcoreinfo"),
        patch.object(post_merge_stage, "_check_and_omit_layout_anomalies", return_value={}),
    ):
        ws8_leg._ws8_symbol_table(MagicMock(), X86_32Arch(), MagicMock(), result, sink)


class TestTheWs8LegPublishesTheConclusion:
    """WS8's kallsyms table had the same gap as the BTF branch.

    Its producers call `apply_report`, so they record the de-shift's
    *reading*, and the corrupt-BTF entry point runs at step 3 -- upstream of
    every `_publish_kaslr_slide` call site there was. The publish now happens
    once in `_ws8_symbol_table`, where the sink and the lazy scan converge and
    where `_merge_vmcoreinfo` has already assigned `result.vmcoreinfo`. These
    tests drive the sink path.
    """

    def test_a_measured_slide_becomes_the_runs_conclusion(self) -> None:
        result, sink = _ws8_result("runtime", RUNTIME_TEXT_419)
        _drive_ws8_symbol_table(result, sink)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_an_assumed_zero_yields_to_the_note_here_too(self) -> None:
        result, sink = _ws8_result("link", LINK_TEXT_419)
        result.vmcoreinfo = _Note(kernel_offset=SLIDE_419)  # type: ignore[assignment]
        _drive_ws8_symbol_table(result, sink)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_a_run_whose_kallsyms_measured_nothing_publishes_nothing(self) -> None:
        """2.6.26's shape: `resolve_kimage` declines and no note answers."""
        result, sink = _ws8_result("runtime", STEXT_2626)
        _drive_ws8_symbol_table(result, sink)
        assert KASLR_SHIFT_KEY not in result.metadata

    def test_a_slide_the_donor_leg_already_established_is_kept(self) -> None:
        """WS8 runs after the donor leg on the no-BTF branch, which published
        first; `setdefault` is what makes the second call a no-op."""
        result, sink = _ws8_result("runtime", RUNTIME_TEXT_419)
        result.metadata[KASLR_SHIFT_KEY] = 0x200000
        _drive_ws8_symbol_table(result, sink)
        assert result.metadata[KASLR_SHIFT_KEY] == 0x200000


def _donor_isf() -> dict[str, Any]:
    return {
        "metadata": {
            "format": "6.2.0",
            "producer": {"name": "dwarf2json", "version": "0.9.0"},
        },
        "symbols": {},
        "user_types": {},
        "base_types": {},
        "enums": {},
    }


def _pakunoda_block(isf: dict[str, Any]) -> dict[str, Any]:
    block: dict[str, Any] = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
    return block


class TestDonorProvenanceCarriesTheSlide:
    """The emitted profile has to say which displacement it was proved at."""

    def test_the_slide_is_stamped_as_hex(self) -> None:
        isf = _donor_isf()
        result = PipelineResult(metadata={KASLR_SHIFT_KEY: SLIDE_419})
        stamp_selected_donor_provenance(result, isf)
        assert _pakunoda_block(isf)[KASLR_PROVENANCE_KEY] == "0x4000000"

    def test_a_measured_zero_is_stamped(self) -> None:
        isf = _donor_isf()
        result = PipelineResult(metadata={KASLR_SHIFT_KEY: 0})
        stamp_selected_donor_provenance(result, isf)
        assert _pakunoda_block(isf)[KASLR_PROVENANCE_KEY] == "0x0"

    def test_no_slide_stamps_no_key(self) -> None:
        """Absence means "no source read one" and must not read as zero."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(PipelineResult(), isf)
        assert KASLR_PROVENANCE_KEY not in _pakunoda_block(isf)

    def test_an_uncorroborated_note_does_not_reach_the_emitted_bytes(self) -> None:
        """The one place the assumed-zero rung can change a file on disk.

        Both legs stamp the slide since R166, so the assumed-zero rung is
        visible on either; this pins it on the donor leg, which is where the
        rung was introduced. An assumed zero behind a note this run did not
        corroborate has to stamp ``"0x0"``, which is what the leg stamped
        before the rung existed.
        """
        isf = _donor_isf()
        result = PipelineResult(
            architecture=X86_32Arch(),
            metadata={
                KALLSYMS_BASE_FRAME_KEY: "link",
                KALLSYMS_KASLR_SHIFT_KEY: 0,
            },
        )
        result.vmcoreinfo = _Note(  # type: ignore[assignment]
            kernel_offset=SLIDE_419, cross_validated=False
        )
        slide_stage._publish_kaslr_slide(result)
        stamp_selected_donor_provenance(result, isf)
        assert _pakunoda_block(isf)[KASLR_PROVENANCE_KEY] == "0x0"


class TestReconstructedProvenanceCarriesTheSlide:
    """R166: the BTF and WS8 legs measure a slide too, and used to drop it.

    Both `ubuntu2204` (``0x8800000``) and `tumbleweed` (``0x2fc00000``) reach
    `stamp_reconstructed_provenance` with a measured slide in
    `PipelineResult.metadata`, and before this the number reached
    ``extract --json`` and never the emitted file.
    """

    def test_a_measured_slide_is_stamped_as_hex(self) -> None:
        isf = _donor_isf()
        result = PipelineResult(metadata={KASLR_SHIFT_KEY: SLIDE_419})
        stamp_reconstructed_provenance(result, isf)
        assert _pakunoda_block(isf)[KASLR_PROVENANCE_KEY] == "0x4000000"

    def test_a_measured_zero_is_stamped(self) -> None:
        """A kernel at its link address measured zero; that is not absence."""
        isf = _donor_isf()
        result = PipelineResult(metadata={KASLR_SHIFT_KEY: 0})
        stamp_reconstructed_provenance(result, isf)
        assert _pakunoda_block(isf)[KASLR_PROVENANCE_KEY] == "0x0"

    def test_no_slide_stamps_no_key(self) -> None:
        """Absence means "no source read one" and must not read as zero."""
        isf = _donor_isf()
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert KASLR_PROVENANCE_KEY not in _pakunoda_block(isf)

    def test_both_legs_spell_one_slide_the_same_way(self) -> None:
        """One key, one format -- a reader must not have to know the leg."""
        result = PipelineResult(metadata={KASLR_SHIFT_KEY: SLIDE_419})
        reconstructed = _donor_isf()
        stamp_reconstructed_provenance(result, reconstructed)
        selected = _donor_isf()
        stamp_selected_donor_provenance(result, selected)
        assert (
            _pakunoda_block(reconstructed)[KASLR_PROVENANCE_KEY]
            == _pakunoda_block(selected)[KASLR_PROVENANCE_KEY]
        )
