"""Pipeline wiring for the profile-free hardware anchor (Ladder C).

`carve_hardware_anchors` recovers the kernel-text base and, on x86-64, the KASLR
slide from a CPU-mandated table with zero symbols. It is a full-dump aligned-frame
scan, so the wiring carves it only when it is actually needed: on the no-BTF
branch AND only when neither kallsyms nor vmcoreinfo already established a KASLR
slide -- the profile-free fallback for the page-table tier. These tests pin that:
the carve runs and is recorded when no slide is established, it is skipped when a
slide already exists, and it never runs on the BTF happy path.
"""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.errors import ParseError
from pakunoda.pipeline import (
    HARDWARE_ANCHOR_KEY,
    Pipeline,
    PipelineResult,
)
from pakunoda.recovery.hardware_anchors import AnchorResult
from tests.conftest import banner_result as _banner_result
from tests.conftest import btf_result as _btf_result
from tests.conftest import mock_dump_context as _mock_dump_context

_X86_SLIDE = 0x0100_0000
_X86_TEXT_BASE = 0xFFFF_FFFF_8100_0000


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
        stack.enter_context(patch("pakunoda.pipeline.MemoryDump")).return_value = (
            _mock_dump_context()
        )
        stack.enter_context(
            patch("pakunoda.pipeline.LinuxBannerScanner")
        ).return_value.scan.return_value = [_banner_result()]
        stack.enter_context(
            patch("pakunoda.pipeline.DTBScanner")
        ).return_value.can_run.return_value = False
        stack.enter_context(
            patch("pakunoda.pipeline._scan_live_kallsyms")
        ).return_value = ({}, kallsyms_shift)
        stack.enter_context(
            patch("pakunoda.pipeline.no_btf_fallback")
        ).return_value = None
        stack.enter_context(patch("pakunoda.pipeline.carve_hardware_anchors", carve))

        result = Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", skip_btf=True, skip_viability_check=True),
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
        """A slide from kallsyms makes the anchor redundant: the scan is skipped."""
        result, carve = _run_no_btf(
            carve_return=_x86_anchor(), kallsyms_shift=_X86_SLIDE
        )

        carve.assert_not_called()
        assert result.hardware_anchor is None
        assert HARDWARE_ANCHOR_KEY not in result.metadata
        assert "hardware_anchor" not in result.timings


class TestEstablishedSlide:
    def test_nonzero_kallsyms_shift_wins(self) -> None:
        assert Pipeline._established_kaslr_slide(0x4000, []) == 0x4000

    def test_zero_shift_falls_back_to_vmcoreinfo_kernel_offset(self) -> None:
        note = ScanResult(
            offset=0x2000,
            scanner_name="vmcoreinfo",
            confidence=0.95,
            evidence=("osrelease_found",),
            artifact_type="vmcoreinfo",
            metadata={"kernel_offset": 0x8000},
        )
        assert Pipeline._established_kaslr_slide(0, [note]) == 0x8000

    def test_zero_shift_and_no_note_is_none(self) -> None:
        assert Pipeline._established_kaslr_slide(0, [_banner_result()]) is None


class TestHappyPathDoesNotCarve:
    def test_carve_not_called_when_btf_is_present(self) -> None:
        """The full-dump carve must never run on the BTF happy path."""
        carve = MagicMock(return_value=_x86_anchor())
        with ExitStack() as stack:
            stack.enter_context(
                patch("pakunoda.pipeline.MemoryDump")
            ).return_value = _mock_dump_context()
            stack.enter_context(
                patch("pakunoda.pipeline.LinuxBannerScanner")
            ).return_value.scan.return_value = [_banner_result()]
            stack.enter_context(
                patch("pakunoda.pipeline.DTBScanner")
            ).return_value.can_run.return_value = False
            # A BTF blob is present, so the no-BTF branch is never entered.
            stack.enter_context(
                patch("pakunoda.pipeline.BTFScanner")
            ).return_value.scan.return_value = [_btf_result()]
            # Parsing the fake blob fails cleanly; the run ends without carving.
            stack.enter_context(
                patch("pakunoda.pipeline.BTFParser")
            ).return_value.parse.side_effect = ParseError("synthetic")
            stack.enter_context(
                patch("pakunoda.pipeline.carve_hardware_anchors", carve)
            )

            result = Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", skip_viability_check=True),
            )

        carve.assert_not_called()
        assert result.hardware_anchor is None
        assert HARDWARE_ANCHOR_KEY not in result.metadata


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
