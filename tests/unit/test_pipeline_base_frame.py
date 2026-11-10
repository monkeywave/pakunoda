"""Tests for kallsyms_stage._report_base_frame.

A kallsyms table based on a stored `relative_base` carries runtime addresses,
and the pipeline's de-shift turns them into the link addresses Volatility
expects. A table based on a link-time constant is already in the link frame, so
the same de-shift correctly does nothing -- but the KASLR shift then reads as
zero for a kernel that may well have been randomised. The pipeline used to
treat the two identically and report that zero as a measurement.
"""

from __future__ import annotations

from pakunoda.core.deshift import (
    CONTAINER_UNKNOWN,
    KALLSYMS_CONTAINER_KEY,
    DeshiftReport,
    apply_report,
)
from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import kallsyms as kallsyms_stage
from tests.conftest import kallsyms_result


def _kallsyms_result(frame: str, strategy: str, container: str | None = None) -> ScanResult:
    """A kallsyms scan carrying base provenance, and optionally a container.

    Built on `tests.conftest.kallsyms_result` rather than restating the
    `ScanResult` field by field: the shape of a kallsyms scan is stated once
    for the whole suite there, and nothing here asserts on the offset, the
    confidence or the evidence. Only the metadata this module is about is
    spelled out.
    """
    scan = kallsyms_result(symbols={"init_task": 0xFFFF_8000_82CE_40C0})
    scan.metadata["base_frame"] = frame
    scan.metadata["base_strategy"] = strategy
    if container is not None:
        scan.metadata[KALLSYMS_CONTAINER_KEY] = container
    return scan


class TestReportBaseFrame:
    def test_link_frame_with_zero_shift_is_flagged_as_an_assumption(self) -> None:
        result = PipelineResult()
        kallsyms_stage._report_base_frame(
            result,
            _kallsyms_result("link", "forward_inferred_kimage_vaddr"),
            kaslr_shift=0,
        )
        assert any("not a measurement" in w for w in result.warnings)

    def test_runtime_frame_with_zero_shift_is_not_flagged(self) -> None:
        """A measured zero shift is a real answer and must stay quiet."""
        result = PipelineResult()
        kallsyms_stage._report_base_frame(
            result,
            _kallsyms_result("runtime", "forward_markers_num_syms"),
            kaslr_shift=0,
        )
        assert result.warnings == []

    def test_link_frame_with_a_nonzero_shift_is_not_flagged(self) -> None:
        result = PipelineResult()
        kallsyms_stage._report_base_frame(
            result,
            _kallsyms_result("link", "forward_inferred_kimage_vaddr"),
            kaslr_shift=0x18_0000,
        )
        assert result.warnings == []

    def test_frame_and_strategy_reach_the_result_metadata(self) -> None:
        result = PipelineResult()
        kallsyms_stage._report_base_frame(
            result,
            _kallsyms_result("runtime", "backward_stored_relative_base"),
            kaslr_shift=0,
        )
        assert result.metadata["kallsyms_base_frame"] == "runtime"
        assert result.metadata["kallsyms_base_strategy"] == "backward_stored_relative_base"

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
        kallsyms_stage._report_base_frame(result, bare, kaslr_shift=0)
        assert result.metadata["kallsyms_base_frame"] == "unknown"
        assert result.warnings == []


class TestTheContainerReachesTheResultMetadata:
    """R159 Commit E: `_report_base_frame` mirrors the scan's container.

    This seam does not go through `apply_report`, so it has to mirror the key
    itself. The point of the tests below is that the two seams agree: a reader
    of a finished profile can answer "which container did this kernel use"
    whichever path produced the run.
    """

    def test_the_scans_container_is_mirrored(self) -> None:
        result = PipelineResult()
        kallsyms_stage._report_base_frame(
            result,
            _kallsyms_result("link", "forward_self_relative", container="forward_self_relative"),
            kaslr_shift=0,
        )

        assert result.metadata[KALLSYMS_CONTAINER_KEY] == "forward_self_relative"

    def test_a_scan_naming_no_container_reports_unknown(self) -> None:
        result = PipelineResult()
        kallsyms_stage._report_base_frame(
            result,
            _kallsyms_result("runtime", "backward_stored_relative_base"),
            kaslr_shift=0,
        )

        assert result.metadata[KALLSYMS_CONTAINER_KEY] == CONTAINER_UNKNOWN

    def test_both_seams_agree_on_the_same_input(self) -> None:
        """`_report_base_frame` and `apply_report` are the two publishers."""
        scan = _kallsyms_result(
            "runtime",
            "forward_base_relative",
            container="forward_base_relative",
        )

        from_pipeline = PipelineResult()
        kallsyms_stage._report_base_frame(from_pipeline, scan, kaslr_shift=0)

        from_apply = PipelineResult()
        apply_report(
            from_apply,
            DeshiftReport(
                symbols={},
                kaslr_shift=0,
                kimage_vaddr=None,
                base_frame="runtime",
                base_strategy="forward_base_relative",
                warnings=(),
                anomalies=(),
                container=str(scan.metadata[KALLSYMS_CONTAINER_KEY]),
            ),
        )

        assert (
            from_pipeline.metadata[KALLSYMS_CONTAINER_KEY]
            == from_apply.metadata[KALLSYMS_CONTAINER_KEY]
            == "forward_base_relative"
        )


class TestAnExplicitlyNullContainer:
    """A stored ``None`` reads as unknown, not as the string ``"None"``.

    Both seams spelled ``str(metadata.get(KEY, CONTAINER_UNKNOWN))``, which
    renders an explicit null as a four-character container name that is neither
    a `ContainerShape` nor `CONTAINER_UNKNOWN` -- and would reach a reader of
    the finished profile as a sixth container shape.
    `core.deshift.container_from_metadata` now answers for both.
    """

    def test_the_pipeline_seam(self) -> None:
        result = PipelineResult()
        scan = _kallsyms_result("runtime", "forward_base_relative")
        scan.metadata[KALLSYMS_CONTAINER_KEY] = None

        kallsyms_stage._report_base_frame(result, scan, kaslr_shift=0)

        assert result.metadata[KALLSYMS_CONTAINER_KEY] == CONTAINER_UNKNOWN
