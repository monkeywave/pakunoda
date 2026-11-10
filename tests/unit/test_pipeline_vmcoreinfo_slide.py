"""Adopting the vmcoreinfo note's KASLR slide on the BTF branch.

`_execute`'s ``kaslr_shift`` says which frame the run is reasoning in, and only
the kallsyms de-shift used to set it. A kernel built ``CONFIG_DEBUG_INFO_BTF=y``
with ``CONFIG_KALLSYMS=n`` takes the BTF branch and leaves it at zero, while
`_merge_vmcoreinfo` fills ``symbols`` with *link-frame* addresses -- the note's
own ``KERNELOFFSET`` has already been subtracted by `select_vmcoreinfo`. Every
init_task candidate below is a *runtime* VA de-shifted by ``kaslr_shift``, so
the two halves end up one whole slide apart and collide in the R25 ``_stext``
bound.

The numbers in this suite are the measured ones from the purpose-built
``CONFIG_KALLSYMS=n`` dump, written out as literals rather than derived, so a
regression in the arithmetic cannot quietly rewrite the expectation too.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.init_task import InitTaskResult, _is_plausible_init_task_va
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import merged_tiers
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

#: The note's ``KERNELOFFSET`` on the measured dump: 194.0 MiB.
MEASURED_KERNEL_OFFSET = 0x0C20_0000

#: The comm-anchored ``init_task`` candidate, as `init_task.de_shift` produced
#: it with ``kaslr_shift`` left at zero -- so still a runtime VA.
RUNTIME_INIT_TASK = 0xFFFF_FFFF_8EE1_4A40

#: The same candidate in the link frame, byte-exact against the System.map.
LINK_FRAME_INIT_TASK = 0xFFFF_FFFF_82C1_4A40

#: ``_stext`` as `_merge_vmcoreinfo` published it -- already link-frame.
LINK_FRAME_STEXT = 0xFFFF_FFFF_8100_0000

#: A slide kallsyms could have established, deliberately unequal to the note's.
KALLSYMS_SLIDE = 0x0340_0000

#: The ``KERNELOFFSET`` of a note `select_vmcoreinfo` threw out: 58.0 MiB. It
#: reaches ``scan_results`` all the same, so it is the number the run must not
#: pick up.
REJECTED_KERNEL_OFFSET = 0x03A0_0000


def _vmcoreinfo_result(kernel_offset: int) -> ScanResult:
    """A vmcoreinfo scan result carrying nothing but the slide the note states."""
    return ScanResult(
        offset=0x3000,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata={"kernel_offset": kernel_offset},
    )


def _accepted_facts(kernel_offset: int) -> VMCoreinfoFacts:
    """The note `select_vmcoreinfo` accepted, as `_merge_vmcoreinfo` records it."""
    return VMCoreinfoFacts(
        osrelease="6.5.0-41-generic",
        kernel_offset=kernel_offset,
        symbols={},
        numbers={},
        page_size=4096,
        cross_validated=True,
        compared_symbols=4,
    )


def _run_btf_branch(
    *,
    kallsyms_symbols: dict[str, int] | None,
    kallsyms_shift: int,
    note_kernel_offset: int | None,
    rejected_kernel_offset: int | None = None,
) -> int:
    """Drive `_execute` down the BTF branch and report the slide it reasoned in.

    `synthesize_init_task_va` is the first consumer of ``kaslr_shift`` after
    the vmcoreinfo merge, and it takes the slide as its third positional
    argument, so patching it reads the frame decision straight out of the run.

    *kallsyms_shift* is what the de-shift reports; a non-zero value needs
    ``_stext`` in *kallsyms_symbols* so the de-shift has something to speak
    about. *note_kernel_offset* of None models a dump with no vmcoreinfo note.
    *rejected_kernel_offset* puts a *refused* note on ``scan_results`` ahead of
    any accepted one, which is the state a dump with a stale note in a
    crashkernel region actually presents.
    """
    synth = MagicMock(
        return_value=InitTaskResult(
            va=LINK_FRAME_INIT_TASK,
            phys=0x0200_0000,
            va_to_pa_delta=0xFFFF_FFFF_8000_0000,
        )
    )

    def _stub_merge_vmcoreinfo(result: PipelineResult, *args: Any, **kwargs: Any) -> None:
        """Both channels the real merge writes, because they are not the same.

        `vmcoreinfo_stage._merge_vmcoreinfo` extends ``scan_results`` with every
        candidate note *before* `select_vmcoreinfo` judges them, and assigns
        ``result.vmcoreinfo`` only for the one it accepts. The slide rung reads
        the second; modelling only the first would let this suite pass while
        the run adopted a rejected note's offset.
        """
        if rejected_kernel_offset is not None:
            result.scan_results.append(_vmcoreinfo_result(rejected_kernel_offset))
        if note_kernel_offset is not None:
            result.scan_results.append(_vmcoreinfo_result(note_kernel_offset))
            result.vmcoreinfo = _accepted_facts(note_kernel_offset)

    def _report(
        symbols: dict[str, int],
        arch: Any,
        metadata: Any,
        *,
        link_frame_slide: int | None = None,
    ) -> Any:
        # `link_frame_slide` is accepted and ignored: this stub models the
        # default de-shift, and R157's promotion branch is exercised in
        # tests/unit/core/test_deshift.py rather than through the pipeline.
        deshifted = {name: address - kallsyms_shift for name, address in symbols.items()}
        return MagicMock(
            symbols=deshifted,
            symbol_classes={},
            kaslr_shift=kallsyms_shift,
            anomalies=[],
            warnings=[],
        )

    with (
        patch.object(vmcoreinfo_stage, "_merge_vmcoreinfo", staticmethod(_stub_merge_vmcoreinfo)),
        patch.object(merged_tiers, "_merge_page_cache_system_map", MagicMock()),
        patch("pakunoda.pipeline.MemoryDump") as mock_dump,
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        patch("pakunoda.pipeline_stages.btf.BTFScanner") as mock_btf,
        patch("pakunoda.pipeline_stages.btf.BTFParser") as mock_parser,
        patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_kallsyms,
        patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
        patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate,
        patch("pakunoda.pipeline_stages.kallsyms.deshift_and_report", _report),
        patch("pakunoda.pipeline_stages.kallsyms.apply_report", MagicMock()),
        patch(
            "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
            return_value=0xFFFF_FFFF_8140_0000,
        ),
        patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", synth),
        patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_data_symbols", return_value={}),
    ):
        mock_dump.return_value = mock_dump_context()
        mock_banner.return_value.scan.return_value = [banner_result()]
        mock_dtb.return_value.can_run.return_value = False
        mock_btf.return_value.scan.return_value = [btf_result()]
        mock_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms.return_value.can_run.return_value = True
        mock_kallsyms.return_value.scan.return_value = (
            [] if kallsyms_symbols is None else [kallsyms_result(symbols=dict(kallsyms_symbols))]
        )
        mock_generator.return_value.generate.return_value = mock_type_store()
        mock_validate.return_value = ValidationResult(is_valid=True)

        Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

    assert synth.called, "synthesize_init_task_va never ran; the probe is blind"
    return int(synth.call_args.args[2])


class TestTheNotesSlideIsAdopted:
    """``CONFIG_KALLSYMS=n``: the note is the only source of the slide."""

    def test_a_kallsyms_free_run_reasons_in_the_notes_frame(self) -> None:
        """Without this the run stays at zero and the frames disagree by
        194 MiB -- exactly the gap that rejected the correct ``init_task``."""
        slide = _run_btf_branch(
            kallsyms_symbols=None,
            kallsyms_shift=0,
            note_kernel_offset=MEASURED_KERNEL_OFFSET,
        )

        assert slide == 0x0C20_0000

    def test_a_rejected_note_listed_first_does_not_win(self) -> None:
        """Two notes in the dump, and only the accepted one may set the frame.

        Both are on ``scan_results`` -- `_merge_vmcoreinfo` puts every
        candidate there before selection -- and the refused one is first. A
        rung reading that list adopts 58 MiB instead of 194 MiB and misplaces
        every symbol by the 136 MiB difference, with no oracle on a
        ``CONFIG_KALLSYMS=n`` dump to say so.
        """
        slide = _run_btf_branch(
            kallsyms_symbols=None,
            kallsyms_shift=0,
            note_kernel_offset=MEASURED_KERNEL_OFFSET,
            rejected_kernel_offset=REJECTED_KERNEL_OFFSET,
        )

        assert slide == 0x0C20_0000

    def test_a_dump_whose_every_note_was_rejected_adopts_nothing(self) -> None:
        """``result.vmcoreinfo is None`` while a note sits in ``scan_results``.

        Rejection is a real outcome -- a note from another kernel, a note whose
        symbols share no displacement, a note whose stated ``KERNELOFFSET`` its
        own symbols contradict. The run has just decided not to believe this
        number, so it must not then reason in its frame.
        """
        slide = _run_btf_branch(
            kallsyms_symbols=None,
            kallsyms_shift=0,
            note_kernel_offset=None,
            rejected_kernel_offset=REJECTED_KERNEL_OFFSET,
        )

        assert slide == 0

    def test_no_note_leaves_the_slide_alone(self) -> None:
        """Absence of evidence, not evidence of a zero slide -- the helper
        answers None and the branch must not invent a number."""
        slide = _run_btf_branch(kallsyms_symbols=None, kallsyms_shift=0, note_kernel_offset=None)

        assert slide == 0


class TestKallsymsOutranksTheNote:
    """The regression guard for every dump that already had a slide.

    A kallsyms de-shift is a measurement over the whole symbol table; the
    note's ``KERNELOFFSET`` is one line of text. Where they disagree the run
    must keep the one it already had, or 28 corpus dumps silently re-frame.
    """

    def test_an_established_slide_survives_a_disagreeing_note(self) -> None:
        slide = _run_btf_branch(
            kallsyms_symbols={"_stext": LINK_FRAME_STEXT + KALLSYMS_SLIDE},
            kallsyms_shift=KALLSYMS_SLIDE,
            note_kernel_offset=MEASURED_KERNEL_OFFSET,
        )

        assert slide == 0x0340_0000

    def test_an_established_slide_survives_an_agreeing_note(self) -> None:
        """Same outcome by a different route: nothing is recomputed."""
        slide = _run_btf_branch(
            kallsyms_symbols={"_stext": LINK_FRAME_STEXT + MEASURED_KERNEL_OFFSET},
            kallsyms_shift=MEASURED_KERNEL_OFFSET,
            note_kernel_offset=MEASURED_KERNEL_OFFSET,
        )

        assert slide == 0x0C20_0000


class TestTheStextBoundOnTheMeasuredNumbers:
    """The bug and the fix stated once, in the units the rejection printed.

    ``init_task`` sits 28.08 MiB past ``_stext`` on this kernel, well inside
    the 128 MiB bound. Judged one slide out of frame it reads as 222.08 MiB
    and the only correct answer in the dump is thrown away.
    """

    @staticmethod
    def _symbols() -> dict[str, int]:
        return {"_stext": LINK_FRAME_STEXT}

    def test_the_two_literals_are_one_slide_apart(self) -> None:
        """Pins the hand-written pair, so neither can drift alone."""
        assert RUNTIME_INIT_TASK - MEASURED_KERNEL_OFFSET == LINK_FRAME_INIT_TASK

    def test_de_shifted_by_the_notes_slide_the_candidate_is_accepted(self) -> None:
        de_shifted = RUNTIME_INIT_TASK - MEASURED_KERNEL_OFFSET

        assert de_shifted - LINK_FRAME_STEXT == 0x01C1_4A40  # 28.08 MiB
        assert _is_plausible_init_task_va(de_shifted, self._symbols(), X86_64Arch())

    def test_with_a_zero_slide_the_same_candidate_is_rejected(self) -> None:
        de_shifted = RUNTIME_INIT_TASK - 0

        assert de_shifted - LINK_FRAME_STEXT == 0x0DE1_4A40  # 222.08 MiB
        assert not _is_plausible_init_task_va(de_shifted, self._symbols(), X86_64Arch())
