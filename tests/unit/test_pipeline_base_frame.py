"""Tests for Pipeline._report_base_frame.

A kallsyms table based on a stored `relative_base` carries runtime addresses,
and the pipeline's de-shift turns them into the link addresses Volatility
expects. A table based on a link-time constant is already in the link frame, so
the same de-shift correctly does nothing -- but the KASLR shift then reads as
zero for a kernel that may well have been randomised. The pipeline used to
treat the two identically and report that zero as a measurement.
"""

from __future__ import annotations

from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import Pipeline, PipelineResult


def _kallsyms_result(frame: str, strategy: str) -> ScanResult:
    return ScanResult(
        offset=0x1000,
        scanner_name="kallsyms",
        confidence=0.9,
        evidence=(),
        artifact_type="kallsyms",
        metadata={
            "symbols": {"init_task": 0xFFFF_8000_82CE_40C0},
            "base_frame": frame,
            "base_strategy": strategy,
        },
    )


class TestReportBaseFrame:
    def test_link_frame_with_zero_shift_is_flagged_as_an_assumption(self) -> None:
        result = PipelineResult()
        Pipeline._report_base_frame(
            result,
            _kallsyms_result("link", "forward_inferred_kimage_vaddr"),
            kaslr_shift=0,
        )
        assert any("not a measurement" in w for w in result.warnings)

    def test_runtime_frame_with_zero_shift_is_not_flagged(self) -> None:
        """A measured zero shift is a real answer and must stay quiet."""
        result = PipelineResult()
        Pipeline._report_base_frame(
            result,
            _kallsyms_result("runtime", "forward_markers_num_syms"),
            kaslr_shift=0,
        )
        assert result.warnings == []

    def test_link_frame_with_a_nonzero_shift_is_not_flagged(self) -> None:
        result = PipelineResult()
        Pipeline._report_base_frame(
            result,
            _kallsyms_result("link", "forward_inferred_kimage_vaddr"),
            kaslr_shift=0x18_0000,
        )
        assert result.warnings == []

    def test_frame_and_strategy_reach_the_result_metadata(self) -> None:
        result = PipelineResult()
        Pipeline._report_base_frame(
            result,
            _kallsyms_result("runtime", "backward_stored_relative_base"),
            kaslr_shift=0,
        )
        assert result.metadata["kallsyms_base_frame"] == "runtime"
        assert (
            result.metadata["kallsyms_base_strategy"]
            == "backward_stored_relative_base"
        )

    def test_a_result_without_provenance_reports_unknown(self) -> None:
        """Older scan results carry no base metadata; that is not an error."""
        result = PipelineResult()
        bare = ScanResult(
            offset=0x1000,
            scanner_name="kallsyms",
            confidence=0.9,
            evidence=(),
            artifact_type="kallsyms",
            metadata={"symbols": {}},
        )
        Pipeline._report_base_frame(result, bare, kaslr_shift=0)
        assert result.metadata["kallsyms_base_frame"] == "unknown"
        assert result.warnings == []
