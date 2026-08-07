"""Tests for the shared de-shift-and-report step.

Covers the two things the three de-shift call sites used to get individually
wrong: reporting which frame the base came from (only one of three did), and
computing the KASLR shift once rather than twice per site.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from unittest.mock import patch

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.deshift import (
    LINK_FRAME_WARNING,
    UNDETERMINABLE_SHIFT_WARNING,
    DeshiftReport,
    apply_report,
    base_provenance,
    deshift_and_report,
    format_anomaly_warnings,
    format_drop_warnings,
)
from pakunoda.core.symbol_invariants import AddressClass, SymbolAnomaly

SHIFT = 0x1A80_0000
LINK_STEXT = 0xFFFF_FFFF_8100_0000
RUNTIME_STEXT = LINK_STEXT + SHIFT


@dataclass
class FakeSink:
    """Minimal stand-in satisfying the `SymbolReportSink` protocol."""

    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def _report(**overrides: Any) -> DeshiftReport:
    defaults: dict[str, Any] = {
        "symbols": {},
        "kaslr_shift": 0,
        "kimage_vaddr": None,
        "base_frame": "runtime",
        "base_strategy": "forward_markers_num_syms",
        "warnings": (),
        "anomalies": (),
    }
    return DeshiftReport(**{**defaults, **overrides})


class TestBaseProvenance:
    """The provenance rule, at the pure-function level.

    Mirrors the five cases in tests/unit/test_pipeline_base_frame.py, which
    exercise the same rule through `Pipeline._report_base_frame`.
    """

    def test_link_frame_with_zero_shift_is_flagged_as_an_assumption(self) -> None:
        frame, strategy, warnings = base_provenance({"base_frame": "link"}, 0)

        assert frame == "link"
        assert warnings == (LINK_FRAME_WARNING,)
        assert "not a measurement" in warnings[0]

    def test_runtime_frame_with_zero_shift_is_not_flagged(self) -> None:
        _, _, warnings = base_provenance({"base_frame": "runtime"}, 0)
        assert warnings == ()

    def test_link_frame_with_a_nonzero_shift_is_not_flagged(self) -> None:
        _, _, warnings = base_provenance({"base_frame": "link"}, SHIFT)
        assert warnings == ()

    def test_frame_and_strategy_pass_through(self) -> None:
        frame, strategy, _ = base_provenance(
            {"base_frame": "runtime", "base_strategy": "backward_absolute_u64"}, 0
        )
        assert (frame, strategy) == ("runtime", "backward_absolute_u64")

    def test_absent_provenance_reports_unknown(self) -> None:
        frame, strategy, warnings = base_provenance({}, 0)
        assert (frame, strategy, warnings) == ("unknown", "unknown", ())


class TestDeshiftAndReport:
    def test_resolve_kaslr_is_called_once(self) -> None:
        """Pins the R12(c) fix: the shift used to be derived twice per site."""
        arch = X86_64Arch()
        with patch.object(
            X86_64Arch, "resolve_kaslr", autospec=True,
            side_effect=X86_64Arch.resolve_kaslr,
        ) as spy:
            deshift_and_report({"_stext": RUNTIME_STEXT}, arch, {})

        assert spy.call_count == 1

    def test_kimage_vaddr_is_reported(self) -> None:
        """The `resolve_kaslr` return value no production caller ever read."""
        report = deshift_and_report({"_stext": RUNTIME_STEXT}, X86_64Arch(), {})

        assert report.kaslr_shift == SHIFT
        assert report.kimage_vaddr == LINK_STEXT

    def test_undeterminable_shift_warns_once(self) -> None:
        report = deshift_and_report({"init_task": RUNTIME_STEXT}, X86_64Arch(), {})

        assert report.kaslr_shift == 0
        assert report.kimage_vaddr is None
        assert report.warnings == (UNDETERMINABLE_SHIFT_WARNING,)

    def test_link_frame_and_undeterminable_shift_both_warn(self) -> None:
        """Two distinct conditions that can co-occur, provenance reported first."""
        report = deshift_and_report(
            {"init_task": RUNTIME_STEXT}, X86_64Arch(), {"base_frame": "link"}
        )

        assert report.warnings == (LINK_FRAME_WARNING, UNDETERMINABLE_SHIFT_WARNING)

    def test_percpu_symbols_survive_the_deshift(self) -> None:
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT, "pcpu_hot": 0x100}, X86_64Arch(), {}
        )

        assert report.symbols["pcpu_hot"] == 0x100
        assert report.symbols["_stext"] == LINK_STEXT

    def test_anomalies_are_computed_but_absent_from_warnings(self) -> None:
        """Callers decide whether an anomaly becomes a warning."""
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT, "pcpu_hot": 0x100}, X86_64Arch(), {}
        )

        assert [a.symbol for a in report.anomalies] == ["pcpu_hot"]
        assert not any("layout anomaly" in w for w in report.warnings)

    def test_a_clean_table_reports_no_anomalies(self) -> None:
        report = deshift_and_report({"_stext": RUNTIME_STEXT}, X86_64Arch(), {})
        assert report.anomalies == ()


class TestSymbolClassesOnTheReport:
    """The de-shift is where the type letters and the addresses meet.

    Classifying here rather than downstream means the anomaly list this report
    carries and the one the pipeline finally acts on are the same judgement.
    """

    def test_type_letters_in_the_metadata_reach_the_classes(self) -> None:
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT, "pcpu_hot": 0x100},
            X86_64Arch(),
            {"symbol_types": {"_stext": "T", "pcpu_hot": "A"}},
        )

        assert report.symbol_classes["pcpu_hot"] is AddressClass.PERCPU_OFFSET
        assert report.symbol_classes["_stext"] is AddressClass.KERNEL_IMAGE

    def test_a_classified_percpu_offset_is_no_longer_an_anomaly(self) -> None:
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT, "pcpu_hot": 0x100},
            X86_64Arch(),
            {"symbol_types": {"_stext": "T", "pcpu_hot": "A"}},
        )

        assert report.anomalies == ()

    def test_a_scan_without_type_letters_behaves_as_before(self) -> None:
        """Back-compat: no letters means no classes, so the old check stands."""
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT, "pcpu_hot": 0x100}, X86_64Arch(), {}
        )

        assert report.symbol_classes == {}
        assert [a.symbol for a in report.anomalies] == ["pcpu_hot"]

    def test_a_non_dict_symbol_types_entry_is_ignored(self) -> None:
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT}, X86_64Arch(), {"symbol_types": "nonsense"}
        )
        assert report.symbol_classes == {}


class TestFormatDropWarnings:
    def test_nothing_dropped_produces_no_warnings(self) -> None:
        assert format_drop_warnings(()) == ()

    def test_the_warning_carries_symbol_class_address_and_range(self) -> None:
        dropped = (
            SymbolAnomaly(
                "init_mm",
                0xFFFF_0000_C4C3_70C0,
                "below the kernel-image floor 0xffff800000000000; a static "
                "kernel symbol cannot be in the linear map",
                AddressClass.KERNEL_IMAGE,
            ),
        )
        (warning,) = format_drop_warnings(dropped)

        assert warning.startswith("symbol_dropped: init_mm [kernel-image] ")
        assert "0xffff0000c4c370c0" in warning
        assert "0xffff800000000000" in warning

    def test_drops_are_capped_with_a_count_like_anomalies(self) -> None:
        dropped = tuple(
            SymbolAnomaly(f"s{i}", i, "why", AddressClass.KERNEL_IMAGE)
            for i in range(25)
        )
        out = format_drop_warnings(dropped)

        assert len(out) == 11
        assert out[-1] == "... and 15 more dropped symbols"


class TestFormatAnomalyWarnings:
    def test_no_anomalies_produce_no_warnings(self) -> None:
        assert format_anomaly_warnings(()) == ()

    def test_each_anomaly_is_prefixed(self) -> None:
        anomalies = tuple(
            SymbolAnomaly(f"sym_{i}", i, "not a kernel virtual address")
            for i in range(3)
        )
        out = format_anomaly_warnings(anomalies)

        assert len(out) == 3
        assert all(w.startswith("Symbol layout anomaly: ") for w in out)

    def test_a_percpu_flood_is_capped_with_a_count(self) -> None:
        """360 is the measured AlmaLinux 8 per-CPU count."""
        anomalies = tuple(
            SymbolAnomaly(f"sym_{i}", i, "not a kernel virtual address")
            for i in range(360)
        )
        out = format_anomaly_warnings(anomalies)

        assert len(out) == 11
        assert out[-1] == "... and 350 more symbol layout anomalies"

    def test_exactly_the_limit_needs_no_tail(self) -> None:
        anomalies = tuple(SymbolAnomaly(f"s{i}", i, "why") for i in range(10))
        assert len(format_anomaly_warnings(anomalies)) == 10


class TestApplyReport:
    def test_provenance_reaches_the_sink_metadata(self) -> None:
        sink = FakeSink()
        apply_report(
            sink,
            _report(base_frame="link", base_strategy="s", kimage_vaddr=LINK_STEXT),
        )

        assert sink.metadata["kallsyms_base_frame"] == "link"
        assert sink.metadata["kallsyms_base_strategy"] == "s"
        assert sink.metadata["kallsyms_kimage_vaddr"] == LINK_STEXT

    def test_warnings_are_appended_in_order(self) -> None:
        sink = FakeSink(warnings=["pre-existing"])
        apply_report(sink, _report(warnings=("first", "second")))

        assert sink.warnings == ["pre-existing", "first", "second"]

    def test_anomalies_are_silent_by_default(self) -> None:
        sink = FakeSink()
        apply_report(sink, _report(anomalies=(SymbolAnomaly("s", 1, "why"),)))

        assert sink.warnings == []

    def test_anomalies_are_reported_when_asked(self) -> None:
        sink = FakeSink()
        apply_report(
            sink,
            _report(anomalies=(SymbolAnomaly("s", 1, "why"),)),
            report_anomalies=True,
        )

        assert sink.warnings == ["Symbol layout anomaly: s=0x1: why"]
