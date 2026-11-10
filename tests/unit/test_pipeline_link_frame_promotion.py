"""R157 steps 1--3: promoting a vmcoreinfo slide onto a link-frame decode.

A self-relative kallsyms container -- the Linux 7.0 shape -- is decoded against
the architecture's link text base, so the table is already in the link frame
and `deshift_and_report` measures a KASLR shift of exactly zero. That is
truthful and useless: the kernel really had moved, and the dump says by how
much, in its own vmcoreinfo note.

These tests cover the gate that decides whether the note's stated
``KERNELOFFSET`` is trustworthy enough to become the run's answer, and the
second, independent corroboration it leans on. Nothing here is wired into the
pipeline's execution path yet; the helpers are exercised directly.

Every literal is measured on ``~/Downloads/ubuntu-26.04_x86_64__lemon.lime``
(kernel 7.0.0-30-generic): ``KERNELOFFSET=2e400000`` and
``NUMBER(phys_base)=1138753536`` = ``0x43e00000``.
"""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.deshift import (
    EXTERNAL_SLIDE_SUFFIX,
    FRAME_LINK,
    KALLSYMS_BASE_FRAME_KEY,
    KALLSYMS_KASLR_SHIFT_KEY,
    KASLR_SHIFT_KEY,
    LINK_FRAME_WARNING,
    DeshiftReport,
)
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.core.vmcoreinfo import select_vmcoreinfo as _real_select_vmcoreinfo
from pakunoda.errors import PakunodaError, ScanError, ScanTimeoutError
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import kaslr as slide_stage
from pakunoda.pipeline_stages import merged_tiers, table_carves, vmcoreinfo_leg, ws8_leg
from pakunoda.pipeline_stages import post_merge as post_merge_stage
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages.kaslr import (
    _MIN_PROMOTION_OVERLAP,
    _NO_KALLSYMS_METADATA,
    _kallsyms_implied_slide,
    _note_slide_is_corroborated,
)
from pakunoda.pipeline_stages.keys import LINK_FRAME_NOTE_DECLINED_KEY
from pakunoda.pipeline_stages.vmcoreinfo import _link_frame_slide
from pakunoda.profile_selector import (
    _scan_live_kallsyms,
    extract_and_deshift_kallsyms,
)
from pakunoda.scanners.kallsyms_scanner import ANCHOR_PHYS_KEY
from tests.conftest import (
    DEFAULT_KALLSYMS_SYMBOLS,
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

#: The note's stated slide on the 7.0 capture.
NOTE_SLIDE = 0x2E40_0000
#: ``NUMBER(phys_base)`` on the same capture, decimal 1138753536.
PHYS_BASE = 0x43E0_0000
#: ``__START_KERNEL_map``; x86_64 links text at this constant at every width.
START_KERNEL_MAP = 0xFFFF_FFFF_8000_0000
#: The runtime image delta the note publishes: the constant minus `PHYS_BASE`.
NOTE_IMAGE_DELTA = START_KERNEL_MAP - PHYS_BASE
#: The image delta the *link-frame* decode implies, which is the same constant
#: minus where the image would have had to sit for the table's own addresses.
DECODE_IMAGE_DELTA = START_KERNEL_MAP - 0x7220_0000

#: Where the self-relative container's address array is expressed, and where it
#: was actually found in the dump. Their difference is `DECODE_IMAGE_DELTA`.
OFFSETS_VA = 0xFFFF_FFFF_8200_0000
TABLE_PHYS = OFFSETS_VA - DECODE_IMAGE_DELTA


def _note(**overrides: Any) -> VMCoreinfoFacts:
    defaults: dict[str, Any] = {
        "osrelease": "7.0.0-30-generic",
        "kernel_offset": NOTE_SLIDE,
        "symbols": {},
        "numbers": {"phys_base": PHYS_BASE},
        "page_size": 4096,
        "cross_validated": True,
        "compared_symbols": 14,
    }
    return VMCoreinfoFacts(**{**defaults, **overrides})


def _metadata(**overrides: Any) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "base_frame": "link",
        "kallsyms_offsets_va": OFFSETS_VA,
        ANCHOR_PHYS_KEY: {"kallsyms_offsets": TABLE_PHYS},
    }
    return {**defaults, **overrides}


class TestTheMeasuredLiteralsAreMutuallyConsistent:
    """The arithmetic, written out on the numbers it was derived from.

    Pinned because every other test here would still pass if the three
    constants drifted together into some other self-consistent set, and then
    the suite would be checking a model rather than a capture. One test rather
    than four: it is one property, and a partial failure names the line that
    broke as readably as a separate test would.
    """

    def test_the_two_deltas_differ_by_the_stated_slide(self) -> None:
        assert NOTE_IMAGE_DELTA == 0xFFFF_FFFF_3C20_0000
        assert DECODE_IMAGE_DELTA == 0xFFFF_FFFF_0DE0_0000
        assert NOTE_IMAGE_DELTA - DECODE_IMAGE_DELTA == NOTE_SLIDE == 0x2E40_0000
        # No hand-rolled constant: x86_64 itself does the subtraction.
        assert (
            X86_64Arch().image_delta_from_vmcoreinfo({"phys_base": PHYS_BASE}) == NOTE_IMAGE_DELTA
        )


#: Every way the corroboration can lose one of its inputs. Each is an
#: *abstention* rather than a disagreement: `_kallsyms_implied_slide` answers
#: None, and `_link_frame_slide` must then promote anyway. Tabulated because
#: the two properties were seven near-identical test bodies, and a new
#: degradation should cost one row rather than two more of them.
ABSTAINING_INPUTS: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    ("the architecture publishes no delta", {"numbers": {}}, {}),
    ("the scan published no offsets_va", {}, {"kallsyms_offsets_va": None}),
    (
        "the anchor map names no offsets table",
        {},
        {ANCHOR_PHYS_KEY: {"kallsyms_names": 0x1000}},
    ),
    ("the anchor map is empty", {}, {ANCHOR_PHYS_KEY: {}}),
    # Not a degraded map but *no* map: the key absent, or present holding
    # something that is not one. This is the older-strategy population itself
    # -- `*_inferred_kimage_vaddr` publishes no anchors at all -- so it is the
    # row that would matter most if the gate ever vetoed on abstention.
    ("the anchor map is not a map", {}, {ANCHOR_PHYS_KEY: None}),
]


@pytest.mark.parametrize(
    ("note_overrides", "metadata_overrides"),
    [(note, metadata) for _, note, metadata in ABSTAINING_INPUTS],
    ids=[name for name, _, _ in ABSTAINING_INPUTS],
)
class TestTheCorroborationAbstainsRatherThanVetoes:
    """Abstention must not block the older link-frame strategies.

    ``*_inferred_kimage_vaddr`` publishes no ``kallsyms_offsets_va`` at all, so
    a veto-on-abstain gate would refuse every one of them -- the exact
    population R157 is meant to serve.
    """

    def test_the_implied_slide_is_none(
        self, note_overrides: dict[str, Any], metadata_overrides: dict[str, Any]
    ) -> None:
        assert (
            _kallsyms_implied_slide(
                X86_64Arch(), _note(**note_overrides), _metadata(**metadata_overrides)
            )
            is None
        )

    def test_the_gate_still_promotes(
        self, note_overrides: dict[str, Any], metadata_overrides: dict[str, Any]
    ) -> None:
        sink = PipelineResult()

        assert (
            _link_frame_slide(
                X86_64Arch(),
                _note(**note_overrides),
                _metadata(**metadata_overrides),
                sink,
            )
            == NOTE_SLIDE
        )
        assert sink.warnings == []


class TestTheImageDeltaCorroboration:
    """`_kallsyms_implied_slide` carries the number the gate compares.

    Asserted as ``== NOTE_SLIDE`` / ``is None`` rather than through a
    tri-state ``bool | None`` wrapper, which is how `_link_frame_slide` now
    reads it: a disagreeing number vetoes, and None abstains.
    """

    def test_the_measured_capture_implies_the_stated_slide(self) -> None:
        assert _kallsyms_implied_slide(X86_64Arch(), _note(), _metadata()) == NOTE_SLIDE

    def test_a_wrong_slide_disagrees(self) -> None:
        note = _note(kernel_offset=NOTE_SLIDE + 0x20_0000)

        implied = _kallsyms_implied_slide(X86_64Arch(), note, _metadata())
        assert implied is not None
        assert implied != note.kernel_offset

    def test_it_is_architecture_generic(self) -> None:
        """aarch64 states the delta outright, and no branch here notices."""
        note = _note(numbers={"kimage_voffset": NOTE_IMAGE_DELTA})

        assert _kallsyms_implied_slide(AArch64Arch(), note, _metadata()) == NOTE_SLIDE


class TestTheGate:
    def test_the_measured_capture_is_promoted(self) -> None:
        sink = PipelineResult()

        assert _link_frame_slide(X86_64Arch(), _note(), _metadata(), sink) == NOTE_SLIDE
        assert sink.warnings == []

    def test_no_note_declines_silently(self) -> None:
        sink = PipelineResult()

        assert _link_frame_slide(X86_64Arch(), None, _metadata(), sink) is None
        assert sink.warnings == []

    def test_a_stated_zero_declines_silently(self) -> None:
        """KASLR off: the link frame *is* the runtime frame, so nothing to add.

        Silent on purpose -- `LINK_FRAME_WARNING` is the honest report there
        and a second warning would only dilute it.
        """
        sink = PipelineResult()

        assert _link_frame_slide(X86_64Arch(), _note(kernel_offset=0), _metadata(), sink) is None
        assert sink.warnings == []

    def test_an_uncross_validated_note_is_refused_and_named(self) -> None:
        sink = PipelineResult()
        note = _note(cross_validated=False, compared_symbols=0)

        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) is None
        assert len(sink.warnings) == 1
        assert "0 symbol(s)" in sink.warnings[0]

    def test_one_shared_symbol_is_below_the_floor(self) -> None:
        """One shared name defines the delta rather than confirming it."""
        sink = PipelineResult()
        note = _note(cross_validated=True, compared_symbols=1)

        assert _MIN_PROMOTION_OVERLAP == 2
        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) is None
        assert "1 symbol(s)" in sink.warnings[0]

    def test_two_shared_symbols_clear_the_floor(self) -> None:
        sink = PipelineResult()
        note = _note(cross_validated=True, compared_symbols=2)

        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) == NOTE_SLIDE

    def test_a_misaligned_slide_is_refused_and_named(self) -> None:
        sink = PipelineResult()
        arch = X86_64Arch()
        note = _note(kernel_offset=0x2E40_0001)

        assert _link_frame_slide(arch, note, _metadata(), sink) is None
        assert len(sink.warnings) == 1
        assert "0x2e400001" in sink.warnings[0]
        assert f"{arch.kaslr_alignment:#x}" in sink.warnings[0]

    def test_a_negative_slide_is_refused(self) -> None:
        sink = PipelineResult()
        note = _note(kernel_offset=-NOTE_SLIDE)

        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) is None
        assert len(sink.warnings) == 1

    def test_an_image_delta_disagreement_is_refused_and_names_both(self) -> None:
        sink = PipelineResult()
        # A slide that is aligned and cross-validated, and still not the one
        # the table's own frame implies.
        note = _note(kernel_offset=NOTE_SLIDE + 0x20_0000)

        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) is None
        assert len(sink.warnings) == 1
        assert f"{NOTE_SLIDE + 0x20_0000:#x}" in sink.warnings[0]
        assert f"{NOTE_SLIDE:#x}" in sink.warnings[0]


class TestARefusalOutlivesTheCall:
    """The symbol table and the published slide must not disagree.

    `kaslr._publish_kaslr_slide` reaches the same note through an assumed
    zero, and by then the kallsyms metadata the image-delta gate ran on is out
    of scope -- so a refusal that turned on it is recorded rather than
    recomputed. Without this the run could report a slide its own gate had just
    declined, while every symbol address sat unshifted in the link frame.
    """

    @staticmethod
    def _assumed_zero(sink: PipelineResult, note: VMCoreinfoFacts) -> PipelineResult:
        """The run as it stands after a link-frame decode measured zero."""
        sink.architecture = X86_64Arch()
        sink.metadata[KALLSYMS_BASE_FRAME_KEY] = FRAME_LINK
        sink.metadata[KALLSYMS_KASLR_SHIFT_KEY] = 0
        sink.vmcoreinfo = note
        return sink

    def test_a_promotion_records_no_refusal(self) -> None:
        sink = PipelineResult()

        assert _link_frame_slide(X86_64Arch(), _note(), _metadata(), sink) == NOTE_SLIDE
        assert LINK_FRAME_NOTE_DECLINED_KEY not in sink.metadata

    def test_a_stated_zero_records_no_refusal(self) -> None:
        """Nothing was refused: the note states there is no slide."""
        sink = PipelineResult()

        _link_frame_slide(X86_64Arch(), _note(kernel_offset=0), _metadata(), sink)
        assert LINK_FRAME_NOTE_DECLINED_KEY not in sink.metadata

    def test_an_image_delta_refusal_is_recorded(self) -> None:
        sink = PipelineResult()
        note = _note(kernel_offset=NOTE_SLIDE + 0x20_0000)

        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) is None
        assert sink.metadata[LINK_FRAME_NOTE_DECLINED_KEY] is True

    def test_the_refused_note_is_not_published_as_the_runs_slide(self) -> None:
        """The defect, end to end: a slide the symbols were not shifted by."""
        sink = PipelineResult()
        note = _note(kernel_offset=NOTE_SLIDE + 0x20_0000)
        _link_frame_slide(X86_64Arch(), note, _metadata(), sink)

        slide_stage._publish_kaslr_slide(self._assumed_zero(sink, note))

        assert sink.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_promoted_note_would_have_been_published(self) -> None:
        """The other direction, so the gate is not merely "always refuse".

        This shape does not arise on the donor leg -- a note `_link_frame_slide`
        accepts is folded into the de-shift, and the reading then stops being
        zero -- which is exactly why no emitted ISF changes. It is asserted here
        against `_publish_kaslr_slide` directly.
        """
        sink = PipelineResult()
        note = _note()
        assert _link_frame_slide(X86_64Arch(), note, _metadata(), sink) == NOTE_SLIDE

        slide_stage._publish_kaslr_slide(self._assumed_zero(sink, note))

        assert sink.metadata[KASLR_SHIFT_KEY] == NOTE_SLIDE

    def test_the_second_judgement_does_not_warn_twice(self) -> None:
        sink = PipelineResult()
        note = _note(cross_validated=False, compared_symbols=0)
        _link_frame_slide(X86_64Arch(), note, _metadata(), sink)

        slide_stage._publish_kaslr_slide(self._assumed_zero(sink, note))

        assert len(sink.warnings) == 1


class TestTheNoteRungRunsFewerGatesThanTheLinkFrameGate:
    """`_NO_KALLSYMS_METADATA` is not a cosmetic rename of the old ``{}``.

    `_link_frame_slide` holds the kallsyms scan's metadata and so runs all
    three of `_note_slide_is_corroborated`'s gates for real. Reaching the same
    predicate through `kaslr._note_slide_stands` instead -- after that
    metadata has gone out of scope -- only ever supplies
    `_NO_KALLSYMS_METADATA`, so the image-delta gate abstains there rather
    than firing. `_note_slide_stands` is not weaker for it: the verdict that
    gate would have reached was already recorded, while the metadata was
    still live, under `LINK_FRAME_NOTE_DECLINED_KEY` -- see
    `TestARefusalOutlivesTheCall` above. These tests pin the split itself
    rather than that backstop, so a *future* gate reading kallsyms metadata,
    or a `_note_slide_stands` that starts smuggling real metadata through,
    shows up here.
    """

    #: The same disagreeing shape `TestTheGate` uses against `_link_frame_slide`:
    #: aligned, cross-validated, and still not what the table's own image delta
    #: implies.
    @staticmethod
    def _disagreeing_note() -> VMCoreinfoFacts:
        return _note(kernel_offset=NOTE_SLIDE + 0x20_0000)

    def test_real_metadata_catches_the_disagreement(self) -> None:
        """Three gates: the one holding the scan metadata refuses this note."""
        sink = PipelineResult()

        assert _link_frame_slide(X86_64Arch(), self._disagreeing_note(), _metadata(), sink) is None

    def test_no_kallsyms_metadata_lets_the_same_disagreement_through(self) -> None:
        """Two gates: without the scan metadata, nothing catches it.

        Calling `_note_slide_is_corroborated` directly with
        `_NO_KALLSYMS_METADATA`, rather than through `_note_slide_stands`,
        isolates the claim to the gate count -- independent of
        `LINK_FRAME_NOTE_DECLINED_KEY`, which is the state `_note_slide_stands`
        would already have refused on had `_link_frame_slide` run first. If
        `_kallsyms_implied_slide`'s "no inputs means abstain" semantics ever
        flip to "no inputs means refuse", this fails.
        """
        assert _note_slide_is_corroborated(
            X86_64Arch(),
            self._disagreeing_note(),
            _NO_KALLSYMS_METADATA,
            PipelineResult(),
            warn=False,
        )

    def test_note_slide_stands_passes_the_shared_no_metadata_constant(self) -> None:
        """`_note_slide_stands` must keep passing this named constant through,
        not a fresh ``{}`` and not real kallsyms metadata smuggled in from
        somewhere -- either would silently change which gates fire here."""
        result = PipelineResult(architecture=X86_64Arch())

        with patch(
            "pakunoda.pipeline_stages.kaslr._note_slide_is_corroborated",
            wraps=_note_slide_is_corroborated,
        ) as spy:
            slide_stage._note_slide_stands(result, _note())

        assert spy.call_args.args[2] is _NO_KALLSYMS_METADATA


class TestTheScanIsSplitOutOfTheMerge:
    """R157 step 2: the scan can be run once and its result handed to the merge.

    The promotion gate has to read the note *before* the merge runs, and the
    vmcoreinfo scan is a whole-dump sweep timed into a single
    ``result.timings`` entry -- so running it twice would cost twice and report
    once. `vmcoreinfo_stage._scan_vmcoreinfo` is that scan on its own, and
    `_merge_vmcoreinfo` accepts what it produced.
    """

    @staticmethod
    def _pieces() -> tuple[PipelineResult, Any, Any, Any]:
        return PipelineResult(), MagicMock(), X86_64Arch(), MagicMock()

    def test_a_scanner_that_cannot_run_yields_none(self) -> None:
        result, dump, arch, config = self._pieces()
        with patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner") as scanner:
            scanner.return_value.can_run.return_value = False

            assert vmcoreinfo_stage._scan_vmcoreinfo(result, dump, arch, config) is None
        # Timed even so: the `finally` runs on the early return too.
        assert "vmcoreinfo" in result.timings

    def test_the_candidates_are_returned_untouched(self) -> None:
        result, dump, arch, config = self._pieces()
        candidates = [MagicMock(), MagicMock()]
        with patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner") as scanner:
            scanner.return_value.can_run.return_value = True
            scanner.return_value.scan.return_value = candidates

            assert vmcoreinfo_stage._scan_vmcoreinfo(result, dump, arch, config) is candidates
        # The scan half publishes nothing and selects nothing.
        assert result.scan_results == []
        assert result.vmcoreinfo is None

    def test_a_failed_scan_yields_none_and_warns(self) -> None:
        result, dump, arch, config = self._pieces()
        with patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner") as scanner:
            scanner.return_value.can_run.return_value = True
            scanner.return_value.scan.side_effect = PakunodaError("boom")

            assert vmcoreinfo_stage._scan_vmcoreinfo(result, dump, arch, config) is None
        assert result.warnings == ["Vmcoreinfo scan failed: boom"]

    def test_supplied_candidates_mean_the_merge_never_scans(self) -> None:
        result, dump, arch, config = self._pieces()
        candidates = [MagicMock()]
        with (
            patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner") as scanner,
            patch.object(vmcoreinfo_stage, "select_vmcoreinfo", return_value=(None, ())) as select,
        ):
            vmcoreinfo_stage._merge_vmcoreinfo(
                result, dump, arch, config, {}, candidates=candidates
            )

        scanner.assert_not_called()
        assert result.scan_results == candidates
        assert "vmcoreinfo" not in result.timings
        assert select.call_args.args[0] == candidates

    def test_without_candidates_the_merge_still_scans_itself(self) -> None:
        result, dump, arch, config = self._pieces()
        with patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner") as scanner:
            scanner.return_value.can_run.return_value = False
            vmcoreinfo_stage._merge_vmcoreinfo(result, dump, arch, config, {})

        scanner.return_value.can_run.assert_called_once()
        # The `KeyError` is the whole claim, as in the sibling above: a
        # duration cannot be negative, so comparing it to zero asserted
        # nothing.
        assert "vmcoreinfo" in result.timings


class TestTheSweepStillHappensOncePerRunOnTheWs8Leg:
    """WS8 merges the note a second time and must not re-sweep to do it.

    On a ``--research`` no-BTF run whose donor attempt fails, `_execute` calls
    `_merge_vmcoreinfo` twice: once for the run's shared table and again from
    `_ws8_symbol_table` for WS8's own, which is a different dict and really
    does need filling. The second call used to take no *candidates*, so it re-ran
    the dump-wide ``OSRELEASE=`` sweep -- 13.3--15.2 s cold on the 8.5 GB
    images -- appended the same candidates to `result.scan_results` again, and
    then overwrote `result.timings["vmcoreinfo"]` with the second number, so the
    duplicate did not even show up in the run's own record. The invariant both
    docstrings assert was therefore false; the list is now threaded across.
    """

    @staticmethod
    def _kallsyms_reports() -> list[DeshiftReport]:
        """The `kallsyms_sink` argument `_ws8_symbol_table` takes.

        Named for what it holds rather than for the parameter it feeds:
        "sink" means a `PipelineResult` elsewhere in this module.
        """
        return [
            DeshiftReport(
                symbols=dict(LINK_SYMBOLS),
                kaslr_shift=0,
                kimage_vaddr=None,
                base_frame="link",
                base_strategy="forward_inferred_kimage_vaddr",
                warnings=(),
                anomalies=(),
            )
        ]

    def test_the_ws8_table_hands_its_candidates_to_the_merge(self) -> None:
        candidates = [MagicMock()]
        with (
            patch.object(vmcoreinfo_stage, "_merge_vmcoreinfo") as merge,
            patch.object(post_merge_stage, "_check_and_omit_layout_anomalies", return_value={}),
        ):
            ws8_leg._ws8_symbol_table(
                MagicMock(),
                X86_64Arch(),
                MagicMock(),
                PipelineResult(),
                self._kallsyms_reports(),
                vmcoreinfo_candidates=candidates,
            )

        assert merge.call_args.kwargs["candidates"] is candidates

    def test_without_candidates_the_ws8_table_passes_none_to_the_merge(
        self,
    ) -> None:
        """Nothing has swept, so None is the honest answer and the merge sweeps
        for itself."""
        with (
            patch.object(vmcoreinfo_stage, "_merge_vmcoreinfo") as merge,
            patch.object(post_merge_stage, "_check_and_omit_layout_anomalies", return_value={}),
        ):
            ws8_leg._ws8_symbol_table(
                MagicMock(),
                X86_64Arch(),
                MagicMock(),
                PipelineResult(),
                self._kallsyms_reports(),
            )

        assert merge.call_args.kwargs["candidates"] is None

    def test_try_ws8_recovery_threads_the_candidates_to_structural_recovery(
        self,
    ) -> None:
        candidates = [MagicMock()]
        config = MagicMock()
        config.research_enabled = True
        with patch.object(ws8_leg, "_ws8_structural_recovery", return_value=None) as recovery:
            assert (
                ws8_leg._try_ws8_recovery(
                    MagicMock(),
                    X86_64Arch(),
                    config,
                    PipelineResult(),
                    vmcoreinfo_candidates=candidates,
                )
                is False
            )

        assert recovery.call_args.kwargs["vmcoreinfo_candidates"] is candidates


# ------------------------------------------------------------------
# R157 steps 4 and 5: the two pipeline branches
# ------------------------------------------------------------------

#: The release every double in the wiring tests below agrees on. `banner_result`
#: puts it in the banner, `_discovery_wave` lifts it into
#: `result.kernel_version`, and `select_vmcoreinfo` matches `OSRELEASE` against
#: it -- so a note carrying any other string is rejected rather than ignored.
NOTE_RELEASE = "7.0.0-30-generic"

#: A link-frame kallsyms table. Deliberately real x86_64 link addresses:
#: `X86_64Arch.resolve_kimage` reads these and answers a shift of exactly zero,
#: which is the precondition `deshift_and_report`'s promotion branch tests for.
#:
#: It is `tests.conftest.kallsyms_result`'s own default, aliased rather than
#: restated: this module used to hold a second, byte-identical copy and hand it
#: straight back to the fixture that would have built it anyway, so the two
#: could have drifted apart. `NOTE_SYMBOLS` below states the note's addresses as
#: these plus a slide, which is why the map still needs a name here.
LINK_SYMBOLS: dict[str, int] = DEFAULT_KALLSYMS_SYMBOLS

#: The two names the note and kallsyms share, in the note's *runtime* frame.
#: Two and not one, because `_MIN_PROMOTION_OVERLAP` is 2 -- see its comment on
#: why a single shared name restates the displacement rather than confirming it.
NOTE_SYMBOLS: dict[str, int] = {
    name: LINK_SYMBOLS[name] + NOTE_SLIDE for name in ("_stext", "init_task")
}


def _vmcoreinfo_scan_result(
    *,
    offset: int = 0x3000,
    osrelease: str = NOTE_RELEASE,
    kernel_offset: int = NOTE_SLIDE,
) -> ScanResult:
    """One vmcoreinfo candidate, shaped the way the scanner reports them."""
    return ScanResult(
        offset=offset,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata={
            "osrelease": osrelease,
            "kernel_offset": kernel_offset,
            "symbols": dict(NOTE_SYMBOLS),
            "numbers": {"phys_base": PHYS_BASE},
            "pagesize": 4096,
        },
    )


def _kallsyms_scan_result(base_frame: str) -> ScanResult:
    """A kallsyms scan in *base_frame*, carrying the R157 corroboration inputs.

    Built on `tests.conftest.kallsyms_result`, whose shape this used to restate
    field for field -- same offset, confidence, evidence and artifact type --
    so the two could have drifted apart without anything noticing.
    """
    result = kallsyms_result()
    result.metadata.update(_metadata(base_frame=base_frame))
    return result


class _Run:
    """What one driven `_execute` left behind, for the assertions to read."""

    def __init__(self) -> None:
        self.result = PipelineResult()
        self.vmcoreinfo_scanner: Any = None
        self.scan_vmcoreinfo: Any = None
        self.select_calls: list[dict[str, Any]] = []
        self.ksymtab_calls: list[tuple[Any, int]] = []


def _recording_select(run: _Run) -> Any:
    """`select_vmcoreinfo`, wrapped so each call's arguments are kept.

    Delegates to the real selector rather than returning a double: the whole
    claim under test is that the early and late selections agree, and two
    stubbed answers would agree by construction.
    """

    def _select(candidates: Any, **kwargs: Any) -> Any:
        run.select_calls.append(dict(kwargs))
        return _real_select_vmcoreinfo(candidates, **kwargs)

    return _select


def _common_patches(stack: ExitStack) -> dict[str, Any]:
    """Everything both branch drivers stub out, and nothing either one needs.

    The drivers below run the real `_execute`, the real `deshift_and_report`,
    the real `select_vmcoreinfo` and the real `_merge_vmcoreinfo` -- the wiring
    is the subject, so stubbing any of those four would test the doubles. What
    is stubbed is the I/O around them.
    """
    mocks: dict[str, Any] = {}
    stack.enter_context(patch.object(merged_tiers, "_merge_page_cache_system_map", MagicMock()))
    for module, name in (
        ("pakunoda.pipeline", "MemoryDump"),
        ("pakunoda.pipeline_stages.discovery_wave", "LinuxBannerScanner"),
        ("pakunoda.pipeline_stages.discovery_wave", "DTBScanner"),
        ("pakunoda.pipeline_stages.btf", "BTFScanner"),
        ("pakunoda.pipeline_stages.btf", "BTFParser"),
        ("pakunoda.pipeline", "ISFGenerator"),
        ("pakunoda.pipeline_stages.emit", "validate_isf"),
        ("pakunoda.pipeline_stages.vmcoreinfo", "VMCoreinfoScanner"),
        ("pakunoda.pipeline_stages.synthesis_stage", "synthesize_init_task_va"),
        ("pakunoda.pipeline_stages.synthesis_stage", "synthesize_data_symbols"),
        ("pakunoda.pipeline_stages.no_btf", "no_btf_fallback"),
    ):
        mocks[name] = stack.enter_context(patch(f"{module}.{name}"))
    mocks["MemoryDump"].return_value = mock_dump_context()
    mocks["LinuxBannerScanner"].return_value.scan.return_value = [
        banner_result(version=NOTE_RELEASE)
    ]
    mocks["DTBScanner"].return_value.can_run.return_value = False
    mocks["ISFGenerator"].return_value.generate.return_value = mock_type_store()
    mocks["validate_isf"].return_value = ValidationResult(is_valid=True)
    mocks["synthesize_data_symbols"].return_value = {}
    mocks["synthesize_init_task_va"].return_value = None
    mocks["no_btf_fallback"].return_value = None
    return mocks


def _drive_btf_branch(
    *,
    base_frame: str,
    candidates: list[ScanResult] | None,
    stub_merge: bool = False,
    mock_the_scan: bool = False,
) -> _Run:
    """Run `_execute` down the BTF branch and hand back what it did.

    *stub_merge* and *mock_the_scan* exist for one test each: with both on, a
    call count on `vmcoreinfo_stage._scan_vmcoreinfo` is attributable to step 5.4a
    alone, because the only other caller -- the merge -- is not there to make
    one. With both off the run is the production wiring end to end.
    """
    run = _Run()
    with ExitStack() as stack:
        mocks = _common_patches(stack)
        mocks["BTFScanner"].return_value.scan.return_value = [btf_result()]
        mocks["BTFParser"].return_value.parse.return_value = mock_type_table()
        kallsyms = stack.enter_context(patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner"))
        kallsyms.return_value.can_run.return_value = True
        kallsyms.return_value.scan.return_value = [_kallsyms_scan_result(base_frame)]
        mocks["VMCoreinfoScanner"].return_value.can_run.return_value = True
        mocks["VMCoreinfoScanner"].return_value.scan.return_value = (
            [] if candidates is None else candidates
        )
        for module in (vmcoreinfo_stage, vmcoreinfo_leg):
            stack.enter_context(patch.object(module, "select_vmcoreinfo", _recording_select(run)))
        if stub_merge:
            stack.enter_context(patch.object(vmcoreinfo_stage, "_merge_vmcoreinfo", MagicMock()))
        if mock_the_scan:
            run.scan_vmcoreinfo = stack.enter_context(
                patch.object(vmcoreinfo_stage, "_scan_vmcoreinfo", MagicMock(return_value=None))
            )
            # The kallsyms directing-note step is the other early caller. Its
            # sweep is the memoised one (pinned by
            # `test_the_whole_dump_sweep_happens_exactly_once`), but a mocked
            # `_scan_vmcoreinfo` memoises nothing, so it is stubbed here to keep
            # the count attributable to step 5.4a alone.
            stack.enter_context(
                patch.object(vmcoreinfo_stage, "_settle_kallsyms_directing_note", MagicMock())
            )
        run.vmcoreinfo_scanner = mocks["VMCoreinfoScanner"]
        run.result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))
    return run


def _drive_no_btf_branch(
    *,
    base_frame: str,
    candidates: list[ScanResult] | None,
) -> _Run:
    """Run `_execute` down the no-BTF branch, with `--no-btf` forcing it there.

    The kallsyms scan on this branch happens inside
    `profile_selector.extract_and_deshift_kallsyms`, so the scanner is patched
    in that module rather than in `pipeline`.
    """
    run = _Run()

    def _record_ksymtab(
        result: Any,
        dump: Any,
        arch: Any,
        config: Any,
        symbols: Any,
        kaslr_shift: int,
        **kwargs: Any,
    ) -> None:
        run.ksymtab_calls.append((result.vmcoreinfo, kaslr_shift))

    with ExitStack() as stack:
        mocks = _common_patches(stack)
        kallsyms = stack.enter_context(patch("pakunoda.profile_selector.KallsymsScanner"))
        kallsyms.return_value.can_run.return_value = True
        kallsyms.return_value.scan.return_value = [_kallsyms_scan_result(base_frame)]
        mocks["VMCoreinfoScanner"].return_value.can_run.return_value = True
        mocks["VMCoreinfoScanner"].return_value.scan.return_value = (
            [] if candidates is None else candidates
        )
        for module in (vmcoreinfo_stage, vmcoreinfo_leg):
            stack.enter_context(patch.object(module, "select_vmcoreinfo", _recording_select(run)))
        stack.enter_context(patch.object(table_carves, "_merge_ksymtab", _record_ksymtab))
        run.vmcoreinfo_scanner = mocks["VMCoreinfoScanner"]
        run.result = Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", skip_btf=True),
        )
    return run


class TestStep4TheBTFBranch:
    """Step 5.4a: the note is read before the de-shift, and only then."""

    def test_a_link_frame_run_adopts_the_notes_slide(self) -> None:
        run = _drive_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert run.result.metadata["kallsyms_kaslr_shift"] == NOTE_SLIDE
        assert run.result.metadata["kallsyms_base_strategy"].endswith(EXTERNAL_SLIDE_SUFFIX)
        # R161: the branch now publishes the run's *conclusion* too. It used to
        # publish neither -- `_publish_kaslr_slide` had a single call site, on
        # the no-BTF branch -- so a BTF-leg dump that measured a real slide
        # reported none. A promoted slide is a measurement (the note made it
        # one), so it reaches the conclusion through the first rung.
        assert run.result.metadata[KASLR_SHIFT_KEY] == NOTE_SLIDE
        # The warning the promotion exists to retire.
        assert LINK_FRAME_WARNING not in run.result.warnings

    def test_a_link_frame_run_with_no_note_keeps_the_honest_warning(self) -> None:
        """Absence of a note is not a slide, and must not become one."""
        run = _drive_btf_branch(base_frame="link", candidates=None)

        assert run.result.metadata["kallsyms_kaslr_shift"] == 0
        assert LINK_FRAME_WARNING in run.result.warnings

    def test_an_unpromoted_link_frame_zero_is_still_the_published_conclusion(
        self,
    ) -> None:
        """R161's third rung, pinned on the branch that now runs the ladder.

        The zero is an assumption -- `kaslr_shift_is_assumed` says so, and the
        warning above says so in words -- but with no note behind it there is
        nothing better to publish, and this is what every leg published before
        the rung existed. Reporting nothing here is the sharper claim and is
        deliberately not made: it would drop `KASLR_PROVENANCE_KEY` out of a
        donor-leg ISF, which is an emitted-bytes change.
        """
        run = _drive_btf_branch(base_frame="link", candidates=None)

        assert run.result.metadata[KASLR_SHIFT_KEY] == 0

    def test_a_runtime_frame_run_never_scans_early(self) -> None:
        """Cost-neutrality, pinned where the three frozen profiles live.

        Every corpus run that is not a 7.0-shaped self-relative decode reaches
        `_execute` with a runtime-frame table, and must pay exactly what it
        paid before step 5.4a existed: nothing. With the merge stubbed out the
        only caller of `_scan_vmcoreinfo` left in the run is 5.4a itself, so a
        count of zero is that claim and not a weaker one.
        """
        run = _drive_btf_branch(
            base_frame="runtime",
            candidates=[_vmcoreinfo_scan_result()],
            stub_merge=True,
            mock_the_scan=True,
        )

        assert run.scan_vmcoreinfo.call_count == 0

    def test_a_link_frame_run_does_scan_early(self) -> None:
        """The other half of the pin above: the block is reached when it should be."""
        run = _drive_btf_branch(
            base_frame="link",
            candidates=[_vmcoreinfo_scan_result()],
            stub_merge=True,
            mock_the_scan=True,
        )

        assert run.scan_vmcoreinfo.call_count == 1

    def test_the_whole_dump_sweep_happens_exactly_once(self) -> None:
        """Property (d): earlier, not twice."""
        run = _drive_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert run.vmcoreinfo_scanner.return_value.scan.call_count == 1

    def test_both_selections_see_the_same_symbols(self) -> None:
        """Property (b), asserted on the argument rather than on the outcome.

        `deshift_symbols` is the identity on a link-frame table, so the early
        and late selections are handed equal maps -- which is what makes the
        note 5.4a believed and the note 5.4b merged the same note.
        """
        run = _drive_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert len(run.select_calls) == 2
        early, late = run.select_calls
        assert early["kallsyms_symbols"] == late["kallsyms_symbols"]
        assert early["kernel_release"] == late["kernel_release"]

    def test_rejections_are_surfaced_exactly_once(self) -> None:
        """Two selections, one scan, one set of `Vmcoreinfo rejected:` lines.

        Step 5.4a drops its rejections on the floor precisely so this count
        stays at one; returning them would double every line for one sweep.
        """
        run = _drive_btf_branch(
            base_frame="link",
            candidates=[
                _vmcoreinfo_scan_result(offset=0x2000, osrelease="6.1.0-other"),
                _vmcoreinfo_scan_result(),
            ],
        )

        rejected = [w for w in run.result.warnings if w.startswith("Vmcoreinfo rejected:")]
        assert len(rejected) == 1
        assert "6.1.0-other" in rejected[0]

    def test_the_merged_note_is_still_published(self) -> None:
        """Property (a): 5.4a selects, 5.4b publishes, and only 5.4b."""
        run = _drive_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert run.result.vmcoreinfo is not None
        assert run.result.vmcoreinfo.kernel_offset == NOTE_SLIDE
        assert run.result.scan_results.count(run.result.scan_results[-1]) == 1


class TestStep5TheNoBTFBranch:
    """The donor leg reaches the same promotion through a callback."""

    def test_the_promoted_slide_is_published(self) -> None:
        """`_publish_kaslr_slide`'s *first* rung carries it -- no second ladder.

        `deshift_and_report`'s promotion branch only fires when
        `resolve_kimage` answered, so `kimage_vaddr` is set, so `apply_report`
        writes the slide under `kallsyms_kaslr_shift` rather than None. That is
        exactly what `measured_kaslr_shift` reads, and it is the first thing
        `_publish_kaslr_slide` asks -- so this branch needs no copy of the BTF
        branch's step 5.4b' ladder.
        """
        run = _drive_no_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert run.result.metadata[KASLR_SHIFT_KEY] == NOTE_SLIDE

    def test_without_the_note_the_slide_stays_zero(self) -> None:
        run = _drive_no_btf_branch(base_frame="link", candidates=None)

        assert run.result.metadata[KASLR_SHIFT_KEY] == 0

    def test_the_note_is_published_before_the_carve_runs(self) -> None:
        """N5-18: `_no_btf_vmcoreinfo` now merges the note before `_merge_ksymtab`.

        It used to sit after the carve so the carve could not receive
        `_usable_note_image_delta` on a leg with no oracle. The carve now
        vets that delta itself (`kernel_tables._vetted_carve_image_delta`), so
        the note is published first and the carve sees both it and the
        promoted slide. Step 5's closure still only selects; the publish is
        `_no_btf_vmcoreinfo`'s.
        """
        run = _drive_no_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert len(run.ksymtab_calls) == 1
        note_at_carve_time, kaslr_shift_at_carve_time = run.ksymtab_calls[0]
        assert note_at_carve_time is not None
        assert note_at_carve_time.kernel_offset == NOTE_SLIDE
        assert kaslr_shift_at_carve_time == NOTE_SLIDE

    def test_the_sweep_happens_once_here_too(self) -> None:
        run = _drive_no_btf_branch(base_frame="link", candidates=[_vmcoreinfo_scan_result()])

        assert run.vmcoreinfo_scanner.return_value.scan.call_count == 1

    def test_rejections_are_surfaced_exactly_once(self) -> None:
        run = _drive_no_btf_branch(
            base_frame="link",
            candidates=[
                _vmcoreinfo_scan_result(offset=0x2000, osrelease="6.1.0-other"),
                _vmcoreinfo_scan_result(),
            ],
        )

        rejected = [w for w in run.result.warnings if w.startswith("Vmcoreinfo rejected:")]
        assert len(rejected) == 1


class TestTheDefaultIsUnchangedByConstruction:
    """`link_frame_slide=None` must leave `extract_and_deshift_kallsyms` alone.

    Three `_scan_live_kallsyms` callers and both WS8 sites pass nothing, so the
    guarantee they rely on is that the default parameter reduces the call below
    to the one that was there before R157.
    """

    @staticmethod
    def _extract(**kwargs: Any) -> Any:
        with (
            patch("pakunoda.profile_selector.KallsymsScanner") as scanner,
            patch("pakunoda.profile_selector.deshift_and_report") as report,
        ):
            scanner.return_value.can_run.return_value = True
            scanner.return_value.scan.return_value = [_kallsyms_scan_result("link")]
            extract_and_deshift_kallsyms(MagicMock(), X86_64Arch(), MagicMock(), [], **kwargs)
        return report

    def test_the_default_offers_nothing(self) -> None:
        report = self._extract()

        assert report.call_args.kwargs == {"link_frame_slide": None}

    def test_a_source_is_consulted_on_a_link_frame_table(self) -> None:
        source = MagicMock(return_value=NOTE_SLIDE)
        report = self._extract(link_frame_slide=source)

        assert source.call_count == 1
        assert report.call_args.kwargs == {"link_frame_slide": NOTE_SLIDE}

    def test_a_source_is_not_consulted_on_a_runtime_frame_table(self) -> None:
        source = MagicMock(return_value=NOTE_SLIDE)
        with (
            patch("pakunoda.profile_selector.KallsymsScanner") as scanner,
            patch("pakunoda.profile_selector.deshift_and_report") as report,
        ):
            scanner.return_value.can_run.return_value = True
            scanner.return_value.scan.return_value = [_kallsyms_scan_result("runtime")]
            extract_and_deshift_kallsyms(
                MagicMock(),
                X86_64Arch(),
                MagicMock(),
                [],
                link_frame_slide=source,
            )

        assert source.call_count == 0
        assert report.call_args.kwargs == {"link_frame_slide": None}


class TestADeadlineSurvivesTheProfileLeg:
    """`_scan_live_kallsyms` must let a `ScanTimeoutError` out.

    The promotion callback is the first deadline-bearing thing ever to run
    inside that function's ``try``: on the no-BTF branch it is
    `Pipeline._note_slide_for_link_frame`, which reaches `_early_note_slide`,
    which calls ``clock.begin("vmcoreinfo")`` and `vmcoreinfo_stage._scan_vmcoreinfo`,
    and both of those raise `ScanTimeoutError` past a deadline --
    `_scan_vmcoreinfo` deliberately re-raising it, because a deadline is not a
    scan failure. `ScanTimeoutError` is a `ScanError` is a `PakunodaError` is
    an `Exception`, so the broad handler below the call used to swallow it: the
    leg returned ``({}, 0)`` and the run emitted a symbol-less profile with
    `timed_out` False -- a wrong answer reported as a complete one.

    The broad arm itself is deliberate and stays, so these tests pin both
    halves: the deadline escapes, and everything else -- including a plain
    `ScanError`, this error's own parent -- still degrades to ``({}, 0)``.
    """

    @staticmethod
    def _scan(raised: BaseException) -> tuple[Any, PipelineResult]:
        """Drive `_scan_live_kallsyms` with a promotion source that raises.

        The scan reports `FRAME_LINK`, which is the one condition under which
        `extract_and_deshift_kallsyms` consults the source at all -- so the
        real guard is exercised rather than stubbed, and the exception crosses
        the same two frames it crosses in a run.
        """
        result = PipelineResult()
        source = MagicMock(side_effect=raised)
        with (
            patch("pakunoda.profile_selector.KallsymsScanner") as scanner,
            patch("pakunoda.profile_selector.deshift_and_report") as report,
        ):
            scanner.return_value.can_run.return_value = True
            scanner.return_value.scan.return_value = [_kallsyms_scan_result("link")]

            def _run() -> tuple[dict[str, int], int]:
                return _scan_live_kallsyms(
                    MagicMock(),
                    X86_64Arch(),
                    PakunodaConfig(),
                    result,
                    link_frame_slide=source,
                )

            outcome: Any
            if isinstance(raised, ScanTimeoutError):
                with pytest.raises(ScanTimeoutError) as excinfo:
                    _run()
                outcome = excinfo.value
            else:
                outcome = _run()
            # Nothing may have been de-shifted: the source is consulted before
            # `deshift_and_report`, so a raising source means no report at all.
            assert report.call_count == 0
        assert source.call_count == 1
        return outcome, result

    def test_a_deadline_propagates(self) -> None:
        raised = ScanTimeoutError("deadline exceeded before stage 'vmcoreinfo'")

        escaped, _ = self._scan(raised)

        assert escaped is raised

    def test_a_deadline_is_still_timed(self) -> None:
        """The ``finally`` that records the leg's cost must survive the re-raise."""
        _, result = self._scan(ScanTimeoutError("deadline"))

        assert result.timings["no_btf_live_kallsyms"] >= 0.0

    def test_an_ordinary_failure_is_still_swallowed(self) -> None:
        outcome, result = self._scan(RuntimeError("source blew up"))

        assert outcome == ({}, 0)
        assert result.timings["no_btf_live_kallsyms"] >= 0.0

    def test_a_plain_scan_error_is_still_swallowed(self) -> None:
        """The narrow arm is narrow: the parent class keeps the old behaviour."""
        outcome, _ = self._scan(ScanError("no kallsyms table here"))

        assert outcome == ({}, 0)

    def test_a_plain_pakunoda_error_is_still_swallowed(self) -> None:
        outcome, _ = self._scan(PakunodaError("something else went wrong"))

        assert outcome == ({}, 0)
