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

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.core.deshift import (
    KALLSYMS_KASLR_SHIFT_KEY,
    KASLR_SHIFT_KEY,
    adopted_kaslr_shift,
    apply_report,
    deshift_and_report,
    measured_kaslr_shift,
)
from pakunoda.pipeline import (
    KASLR_PROVENANCE_KEY,
    PAKUNODA_PROVENANCE_KEY,
    Pipeline,
    PipelineResult,
    stamp_selected_donor_provenance,
)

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


@dataclass
class _Note:
    """The one `VMCoreinfoFacts` field the second rung reads."""

    kernel_offset: int


class TestPipelinePublishesTheConclusion:
    def test_the_deshift_reading_becomes_the_runs_slide(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419})
        Pipeline._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_a_measured_zero_is_published_rather_than_read_as_unknown(self) -> None:
        """`_established_kaslr_slide` answers by truthiness; this must not."""
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: 0})
        Pipeline._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_an_accepted_note_is_the_second_rung(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: None})
        result.vmcoreinfo = _Note(kernel_offset=SLIDE_419)  # type: ignore[assignment]
        Pipeline._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_the_deshift_outranks_the_note(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419})
        result.vmcoreinfo = _Note(kernel_offset=0x200000)  # type: ignore[assignment]
        Pipeline._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_nothing_is_published_when_no_source_measured_one(self) -> None:
        result = PipelineResult(metadata={KALLSYMS_KASLR_SHIFT_KEY: None})
        Pipeline._publish_kaslr_slide(result)
        assert KASLR_SHIFT_KEY not in result.metadata

    def test_an_already_established_slide_is_kept(self) -> None:
        result = PipelineResult(
            metadata={KASLR_SHIFT_KEY: SLIDE_419, KALLSYMS_KASLR_SHIFT_KEY: 0}
        )
        Pipeline._publish_kaslr_slide(result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419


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
