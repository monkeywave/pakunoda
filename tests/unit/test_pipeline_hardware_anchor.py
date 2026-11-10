"""Pipeline wiring for the profile-free hardware anchor (Ladder C).

`carve_hardware_anchors` recovers the kernel-text base -- on x86-64 as a virtual
address, and with it an upper bound on the KASLR slide -- from a CPU-mandated
table with zero symbols. It is a full-dump aligned-frame
scan, so the wiring carves it only when it can pay for itself: two cost gates,
"no KASLR slide established yet" and "required symbols still unsatisfied", and
both must open. The gates -- not the branch -- are what protect the BTF happy
path's ~24s budget, which is why the carve is now reachable with BTF present.

These tests pin that: the carve runs and is recorded when nothing else answers,
each gate independently skips it, it never runs on a BTF+kallsyms happy path, and
`_established_kaslr_slide` does *not* read the anchor at all -- its slide is
an upper bound (measured 0-18 MiB high against ``KERNELOFFSET``), so the carve's
own idempotence is asked directly on the result instead.
"""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
from inspect import signature
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.errors import ParseError
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import kaslr as kaslr_stage
from pakunoda.pipeline_stages import no_btf as no_btf_stage
from pakunoda.pipeline_stages import table_carves
from pakunoda.pipeline_stages.keys import HARDWARE_ANCHOR_KEY
from pakunoda.pipeline_stages.synthesis import _hardware_anchor_text_base, _seeks_hardware_tables
from pakunoda.recovery.hardware_anchors import (
    HARDWARE_ANCHOR_SYMBOLS,
    AnchorResult,
)
from tests.conftest import banner_result as _banner_result
from tests.conftest import btf_result as _btf_result
from tests.conftest import mock_dump_context as _mock_dump_context

_X86_SLIDE = 0x0100_0000
_X86_TEXT_BASE = 0xFFFF_FFFF_8100_0000


_REJECTED_OFFSET = 0x3A0_0000
_ACCEPTED_OFFSET = 0xC20_0000


def _accepted_note(kernel_offset: int) -> VMCoreinfoFacts:
    """The note `select_vmcoreinfo` accepted, carrying only its slide."""
    return VMCoreinfoFacts(
        osrelease="3.10.0-1062.el7.x86_64",
        kernel_offset=kernel_offset,
        symbols={},
        numbers={},
        page_size=4096,
        cross_validated=True,
        compared_symbols=4,
    )


def _rejected_note_result(kernel_offset: int) -> ScanResult:
    """A raw vmcoreinfo scan result -- published before selection judges it.

    `vmcoreinfo_stage._merge_vmcoreinfo` extends ``result.scan_results`` with every
    candidate, accepted or not, so a result of this shape says nothing about
    whether the run believes the note.
    """
    return ScanResult(
        offset=0x2000,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata={"kernel_offset": kernel_offset},
    )


def _x86_anchor(slide: int = _X86_SLIDE) -> AnchorResult:
    """A synthetic x86-64 IDT anchor carrying a virtual slide."""
    return AnchorResult(
        arch="x86_64",
        text_base=_X86_TEXT_BASE,
        text_base_phys=None,
        kaslr_slide=slide,
        confidence=0.9,
        evidence=("synthetic idt",),
        provenance="hardware_anchor:x86_64_idt",
        metadata={"table_phys": 0x1000, "valid_gates": 256},
    )


def _run_no_btf(
    *,
    carve_return: AnchorResult | None,
    kallsyms_shift: int,
    kallsyms_symbols: dict[str, int] | None = None,
    forced: frozenset[str] = frozenset(),
) -> tuple[PipelineResult, MagicMock]:
    """Drive `Pipeline.run` into the no-BTF branch with the carve patched.

    `skip_btf` forces the no-BTF branch without a BTFScanner stub;
    `_scan_live_kallsyms` is patched so the established slide is deterministic
    (a non-zero shift makes the carve unnecessary); `no_btf_fallback` returns
    None so the run ends in the branch's error tail -- by which point the carve
    decision has already been made.
    """
    carve = MagicMock(return_value=carve_return)
    with ExitStack() as stack:
        stack.enter_context(
            patch("pakunoda.pipeline.MemoryDump")
        ).return_value = _mock_dump_context()
        stack.enter_context(
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
        ).return_value.scan.return_value = [_banner_result()]
        stack.enter_context(
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
        ).return_value.can_run.return_value = False
        stack.enter_context(
            patch("pakunoda.pipeline_stages.no_btf._scan_live_kallsyms")
        ).return_value = (
            dict(kallsyms_symbols or {}),
            kallsyms_shift,
        )
        stack.enter_context(
            patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
        ).return_value = None
        stack.enter_context(patch.object(table_carves, "carve_hardware_anchors", carve))

        result = Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(
                arch="x86_64", skip_btf=True, skip_viability_check=True, force_recovery_tiers=forced
            ),
        )
    return result, carve


class TestCarveWhenNoSlideEstablished:
    def test_anchor_is_carved_and_recorded(self) -> None:
        """No slide established -> the branch carves once and records the anchor."""
        anchor = _x86_anchor()
        result, carve = _run_no_btf(carve_return=anchor, kallsyms_shift=0)

        carve.assert_called_once()
        assert result.hardware_anchor is anchor
        recorded = result.metadata[HARDWARE_ANCHOR_KEY]
        assert recorded["text_base"] == _X86_TEXT_BASE
        assert recorded["kaslr_slide"] == _X86_SLIDE
        assert recorded["provenance"] == "hardware_anchor:x86_64_idt"
        assert "hardware_anchor" in result.timings

    def test_declined_carve_leaves_the_result_unmarked(self) -> None:
        """A carve that finds nothing records neither the anchor nor the key."""
        result, carve = _run_no_btf(carve_return=None, kallsyms_shift=0)

        carve.assert_called_once()
        assert result.hardware_anchor is None
        assert HARDWARE_ANCHOR_KEY not in result.metadata
        # The timing is still booked: the scan ran, it just declined.
        assert "hardware_anchor" in result.timings


class TestCarveSkippedWhenSlideEstablished:
    def test_established_kallsyms_slide_skips_the_full_dump_scan(self) -> None:
        """A slide from kallsyms makes the anchor redundant: the scan is skipped.

        The symbol table names `idt_table` because a real kallsyms table does.
        Without it the slide gate stands aside -- deliberately, since nothing
        sharper than the sweep produces that symbol -- and this test would be
        asserting the wrong thing about a dump that cannot happen.
        """
        result, carve = _run_no_btf(
            carve_return=_x86_anchor(),
            kallsyms_shift=_X86_SLIDE,
            kallsyms_symbols=dict.fromkeys(HARDWARE_ANCHOR_SYMBOLS, 18446744071578845184),
        )

        carve.assert_not_called()
        assert result.hardware_anchor is None
        assert HARDWARE_ANCHOR_KEY not in result.metadata
        assert "hardware_anchor" not in result.timings

    def test_a_satisfied_symbol_table_skips_the_full_dump_scan(self) -> None:
        """No-BTF but kallsyms-complete: nothing is left for the anchor to
        position, so the second gate closes even with no slide established."""
        result, carve = _run_no_btf(
            carve_return=_x86_anchor(),
            kallsyms_shift=0,
            kallsyms_symbols=dict.fromkeys(VOL3_REQUIRED_SYMBOLS, 18446744071578845184),
        )

        carve.assert_not_called()
        assert result.hardware_anchor is None
        assert "hardware_anchor" not in result.timings


class TestEstablishedSlide:
    def test_nonzero_kallsyms_shift_wins(self) -> None:
        assert kaslr_stage._established_kaslr_slide(0x4000, None) == 0x4000

    def test_zero_shift_falls_back_to_vmcoreinfo_kernel_offset(self) -> None:
        assert kaslr_stage._established_kaslr_slide(0, _accepted_note(0x8000)) == 0x8000

    def test_zero_shift_and_no_note_is_none(self) -> None:
        assert kaslr_stage._established_kaslr_slide(0, None) is None

    def test_a_kallsyms_slide_still_wins_over_a_disagreeing_note(self) -> None:
        """The rungs are ordered, not merged: kallsyms outranks the note.

        Changing where the second rung reads from must not promote it above
        the first, so the note here states a slide that is not the answer.
        """
        assert kaslr_stage._established_kaslr_slide(0x4000, _accepted_note(0x8000)) == 0x4000

    def test_a_stated_zero_is_not_an_answer(self) -> None:
        """``KERNELOFFSET=0`` is read as "this rung did not answer"."""
        assert kaslr_stage._established_kaslr_slide(0, _accepted_note(0)) is None


class TestOnlyTheAcceptedNoteEstablishesASlide:
    """The rung reads `PipelineResult.vmcoreinfo`, never ``scan_results``.

    `vmcoreinfo_stage._merge_vmcoreinfo` publishes every candidate note to
    ``result.scan_results`` *before* `select_vmcoreinfo` decides which one, if
    any, describes the running kernel; ``result.vmcoreinfo`` holds only the
    survivor and stays None when every candidate was rejected. Reading the raw
    list therefore adopted a number the run had already refused to believe --
    and since the slide de-shifts every symbol, on a ``CONFIG_KALLSYMS=n`` dump
    that is a silently misplaced symbol table with exit 0.
    """

    def test_the_accepted_note_wins_over_a_rejected_one_listed_first(self) -> None:
        """List order decided this before; the acceptance decides it now."""
        result = PipelineResult()
        result.scan_results.extend(
            [
                _rejected_note_result(_REJECTED_OFFSET),
                _rejected_note_result(_ACCEPTED_OFFSET),
            ]
        )
        result.vmcoreinfo = _accepted_note(_ACCEPTED_OFFSET)

        assert kaslr_stage._established_kaslr_slide(0, result.vmcoreinfo) == 0xC20_0000

    def test_every_note_rejected_establishes_nothing(self) -> None:
        """``result.vmcoreinfo is None`` with candidate notes still on record."""
        result = PipelineResult()
        result.scan_results.append(_rejected_note_result(_REJECTED_OFFSET))
        assert result.vmcoreinfo is None

        assert kaslr_stage._established_kaslr_slide(0, result.vmcoreinfo) is None

    def test_the_gate_does_not_open_on_a_rejected_note(self) -> None:
        """End of the same path: the carve gate must not read a refused slide.

        `_maybe_carve_hardware_anchor` asks the same predicate, so a rejected
        note in ``scan_results`` used to close the first gate and skip the one
        carve a note-less, kallsyms-less dump has left.
        """
        result = PipelineResult()
        result.scan_results.append(_rejected_note_result(_REJECTED_OFFSET))
        carve = MagicMock(return_value=_x86_anchor())
        with patch.object(table_carves, "carve_hardware_anchors", carve):
            table_carves._maybe_carve_hardware_anchor(
                MagicMock(), X86_64Arch(), result, {}, 0, MagicMock()
            )
        carve.assert_called_once()


class TestTheAnchorIsNotARung:
    """The anchor's slide is an upper bound and must never establish a slide.

    It was briefly wired in as a third rung on the argument that under
    ``CONFIG_KALLSYMS=n`` it is the only source that exists. Measured against
    the kernel's own ``KERNELOFFSET`` on five x86-64 dumps it over-states the
    true slide by up to 0x1200000, because the lowest IDT handler is
    ``irq_entries_start`` rather than ``_stext``. A slide relocates every
    symbol, so the pipeline stays silent instead.
    """

    def test_the_predicate_takes_no_anchor_at_all(self) -> None:
        """Not "ignores an anchor" -- there is no parameter to pass one to."""
        params = signature(kaslr_stage._established_kaslr_slide).parameters
        assert "anchor" not in params

    def test_silence_stands_even_though_an_anchor_was_carved(self) -> None:
        result = PipelineResult()
        result.hardware_anchor = _x86_anchor()
        assert kaslr_stage._established_kaslr_slide(0, None) is None

    def test_an_already_carved_anchor_still_blocks_a_repeat_sweep(self) -> None:
        """The idempotence the anchor rung used to provide, asked directly.

        The rung is gone, so `_maybe_carve_hardware_anchor` has to ask
        "already carved?" itself or a second call would re-sweep the dump.
        """
        result = PipelineResult()
        result.hardware_anchor = _x86_anchor()
        carve = MagicMock(return_value=_x86_anchor())
        with patch.object(table_carves, "carve_hardware_anchors", carve):
            table_carves._maybe_carve_hardware_anchor(
                MagicMock(), X86_64Arch(), result, {}, 0, MagicMock()
            )
        carve.assert_not_called()
        assert "hardware_anchor" not in result.timings


class TestAnchorTextBaseFrame:
    """`_hardware_anchor_text_base` converts frames; it must not guess."""

    def test_none_without_an_anchor(self) -> None:
        assert _hardware_anchor_text_base(PipelineResult(), 0) is None

    def test_none_when_text_was_only_located_physically(self) -> None:
        """The aarch64 vector table's branches reveal no absolute VA."""
        result = PipelineResult()
        result.hardware_anchor = AnchorResult(
            arch="aarch64",
            text_base=None,
            text_base_phys=0x4008_0000,
            kaslr_slide=None,
            confidence=0.8,
            evidence=("synthetic vectors",),
            provenance="hardware_anchor:aarch64_vectors",
        )
        assert _hardware_anchor_text_base(result, 0) is None

    def test_a_zero_shift_leaves_the_runtime_base_untouched(self) -> None:
        """The CONFIG_KALLSYMS=n regime: no de-shift, so the frames coincide."""
        result = PipelineResult()
        result.hardware_anchor = _x86_anchor()
        assert _hardware_anchor_text_base(result, 0) == _X86_TEXT_BASE

    def test_a_nonzero_shift_is_subtracted(self) -> None:
        """The anchor is a runtime VA; symbols downstream are de-shifted."""
        result = PipelineResult()
        result.hardware_anchor = _x86_anchor()
        assert _hardware_anchor_text_base(result, _X86_SLIDE) == _X86_TEXT_BASE - _X86_SLIDE


class TestHappyPathDoesNotCarve:
    def test_carve_not_called_when_btf_is_present(self) -> None:
        """The full-dump carve must never run on the BTF happy path."""
        carve = MagicMock(return_value=_x86_anchor())
        with ExitStack() as stack:
            stack.enter_context(
                patch("pakunoda.pipeline.MemoryDump")
            ).return_value = _mock_dump_context()
            stack.enter_context(
                patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
            ).return_value.scan.return_value = [_banner_result()]
            stack.enter_context(
                patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
            ).return_value.can_run.return_value = False
            # A BTF blob is present, so the no-BTF branch is never entered.
            stack.enter_context(
                patch("pakunoda.pipeline_stages.btf.BTFScanner")
            ).return_value.scan.return_value = [_btf_result()]
            # Parsing the fake blob fails cleanly; the run ends without carving.
            stack.enter_context(
                patch("pakunoda.pipeline_stages.btf.BTFParser")
            ).return_value.parse.side_effect = ParseError("synthetic")
            # A failed parse now falls through to the no-BTF legs, which may
            # carve; this test is about the BTF branch, so stop it there.
            stack.enter_context(patch.object(no_btf_stage, "_run_no_btf_legs", return_value=False))
            stack.enter_context(patch.object(table_carves, "carve_hardware_anchors", carve))

            result = Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", skip_viability_check=True),
            )

        carve.assert_not_called()
        assert result.hardware_anchor is None
        assert HARDWARE_ANCHOR_KEY not in result.metadata


class TestCostGate:
    """`_maybe_carve_hardware_anchor` is the whole reason the carve may now run
    with BTF present: the gates, not the branch, protect the ~24s budget."""

    @staticmethod
    def _gate(
        symbols: dict[str, int],
        kaslr_shift: int,
        *,
        anchor: AnchorResult | None = None,
    ) -> MagicMock:
        """Drive the gate once and report whether `carve_hardware_anchors` ran."""
        result = PipelineResult()
        result.hardware_anchor = anchor
        carve = MagicMock(return_value=_x86_anchor())
        clock = MagicMock()
        with patch.object(table_carves, "carve_hardware_anchors", carve):
            table_carves._maybe_carve_hardware_anchor(
                MagicMock(), X86_64Arch(), result, symbols, kaslr_shift, clock
            )
        return carve

    def test_btf_plus_kallsyms_happy_path_never_sweeps_the_dump(self) -> None:
        """A satisfied symbol table closes the second gate on its own.

        This is the assertion that makes lifting the branch guard safe: the
        happy path reaches the gate and is turned away by the symbol table it
        already has, without a slide being needed to turn it away.
        """
        satisfied = dict.fromkeys(VOL3_REQUIRED_SYMBOLS, 18446744071578845184)
        assert TestCostGate._gate(satisfied, 0).call_count == 0

    def test_an_established_slide_closes_the_first_gate(self) -> None:
        """A sharper slide makes the sweep's own slide redundant.

        Stated over a table that already names `idt_table`, because the slide
        gate has an exception for exactly that symbol -- see the test below --
        and asserting it over an empty table would pass for the wrong reason
        if the exception ever swallowed the rule.
        """
        named = dict.fromkeys(HARDWARE_ANCHOR_SYMBOLS, 18446744071578845184)
        assert TestCostGate._gate(named, _X86_SLIDE).call_count == 0

    def test_a_missing_anchor_table_reopens_the_slide_gate(self) -> None:
        """The sweep has two products and only one of them is the slide.

        `idt_table` is a symbol no sharper rung produces: kallsyms names it,
        vmcoreinfo does not. So a run whose slide came from vmcoreinfo's
        `KERNELOFFSET` while kallsyms found nothing used to skip the one thing
        that could still recover it, and `linux.check_idt` was unreachable by
        construction rather than by any property of the dump.
        """
        TestCostGate._gate({}, _X86_SLIDE).assert_called_once()

    def test_an_already_carved_anchor_is_not_carved_twice(self) -> None:
        """The gate consults the anchor it holds, so a second call is a no-op."""
        assert TestCostGate._gate({}, 0, anchor=_x86_anchor()).call_count == 0

    def test_a_sweep_that_found_nothing_is_not_repeated(self) -> None:
        """F1: "already swept" is its own fact, not "already holds an anchor"."""
        result = PipelineResult()
        carve = MagicMock(return_value=None)
        with patch.object(table_carves, "carve_hardware_anchors", carve):
            for _ in range(2):
                table_carves._maybe_carve_hardware_anchor(
                    MagicMock(), X86_64Arch(), result, {}, 0, MagicMock()
                )
        carve.assert_called_once()
        assert result.hardware_anchor_swept is True
        assert result.hardware_anchor is None

    def test_both_gates_open_means_the_carve_runs(self) -> None:
        carve = TestCostGate._gate({}, 0)
        carve.assert_called_once()

    def test_a_table_only_need_with_a_text_symbol_defers_the_sweep(self) -> None:
        """W3: with ``_stext`` known, `idt_table` alone waits for the synthesis.

        The synthesis tries the cheap ``idt_descr`` route first and carves on
        demand only when it is silent, so the pre-synthesis sweep would be paid
        for nothing on every dump the descriptor route answers.
        """
        text_known = {"_stext": _X86_TEXT_BASE}
        assert TestCostGate._gate(text_known, _X86_SLIDE).call_count == 0


class TestOnDemandTableCarver:
    """`_on_demand_table_carver`: the deferred sweep the synthesis may ask for."""

    @staticmethod
    def _carver(
        symbols: dict[str, int],
        *,
        verify: bool = False,
        anchor: AnchorResult | None = None,
    ) -> tuple[object, PipelineResult]:
        result = PipelineResult()
        result.hardware_anchor = anchor
        config = PakunodaConfig(verify_data_symbol_recovery=verify)
        seek = _seeks_hardware_tables(result, X86_64Arch(), symbols, config)
        carver = table_carves._on_demand_table_carver(
            MagicMock(),
            X86_64Arch(),
            result,
            seek_tables=seek,
        )
        return carver, result

    def test_offered_when_the_table_is_unsatisfied(self) -> None:
        carver, _ = self._carver({})
        assert carver is not None

    def test_withheld_when_the_symbol_table_names_the_table(self) -> None:
        satisfied = dict.fromkeys(VOL3_REQUIRED_SYMBOLS, _X86_TEXT_BASE)
        carver, _ = self._carver(satisfied)
        assert carver is None

    def test_verification_lifts_the_gate(self) -> None:
        """The matrix runs with the unblinded table satisfied; it must still measure."""
        satisfied = dict.fromkeys(VOL3_REQUIRED_SYMBOLS, _X86_TEXT_BASE)
        carver, _ = self._carver(satisfied, verify=True)
        assert carver is not None

    def test_withheld_when_an_anchor_is_already_held(self) -> None:
        carver, _ = self._carver({}, anchor=_x86_anchor())
        assert carver is None

    def test_withheld_when_the_run_already_swept_and_found_nothing(self) -> None:
        """F1: the synthesis is not handed a second full-dump sweep."""
        result = PipelineResult()
        with patch(
            "pakunoda.pipeline_stages.table_carves.carve_hardware_anchors",
            MagicMock(return_value=None),
        ):
            table_carves._maybe_carve_hardware_anchor(
                MagicMock(), X86_64Arch(), result, {}, 0, MagicMock()
            )
        carver = table_carves._on_demand_table_carver(
            MagicMock(),
            X86_64Arch(),
            result,
            seek_tables=True,
        )
        assert carver is None

    def test_calling_it_carves_once_and_records_the_anchor(self) -> None:
        carver, result = self._carver({})
        anchor = _x86_anchor()
        carve = MagicMock(return_value=anchor)
        with patch.object(table_carves, "carve_hardware_anchors", carve):
            assert callable(carver)
            assert carver() is anchor
        carve.assert_called_once()
        assert result.hardware_anchor is anchor
        assert HARDWARE_ANCHOR_KEY in result.metadata


class TestForcedCarveOnTheNoBtfLeg:
    """F2: the no-BTF leg has no synthesis to record the forced carve's answer."""

    def test_an_empty_forced_carve_is_a_tier_refusal(self) -> None:
        result, carve = _run_no_btf(
            carve_return=None,
            kallsyms_shift=_X86_SLIDE,
            forced=frozenset({"hardware"}),
        )
        carve.assert_called_once()
        report = result.forced_recovery.report({})["hardware"]
        assert report["ran"] is True
        assert report["tier_refusal"] == (
            "forced hardware-anchor carve found no CPU-mandated table"
        )

    def test_a_carved_table_is_reported_as_unnamed(self) -> None:
        result, _ = _run_no_btf(
            carve_return=replace(_x86_anchor(), table_symbol="idt_table", table_phys=0x1000),
            kallsyms_shift=_X86_SLIDE,
            forced=frozenset({"hardware"}),
        )
        report = result.forced_recovery.report({})["hardware"]
        assert report["ran"] is True
        assert report["refused"] == {
            "idt_table": "the table was carved, but no synthesis ran to name it",
        }

    def test_an_unforced_run_records_nothing(self) -> None:
        result, _ = _run_no_btf(carve_return=None, kallsyms_shift=0)
        assert result.forced_recovery.active is False
        assert not any("forced hardware" in w for w in result.warnings)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
