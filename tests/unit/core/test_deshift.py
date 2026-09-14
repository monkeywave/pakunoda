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
    CONTAINER_UNKNOWN,
    EXTERNAL_SLIDE_SUFFIX,
    KALLSYMS_CONTAINER_KEY,
    LINK_FRAME_WARNING,
    UNDETERMINABLE_SHIFT_WARNING,
    DeshiftReport,
    apply_report,
    base_provenance,
    container_from_metadata,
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


class TestAnExternallySuppliedLinkFrameSlide:
    """R157: a link-frame decode measures no slide, so it may carry someone's.

    On Linux 7.0 the kallsyms container is self-relative and is decoded against
    the architecture's link text base, so `resolve_kimage` truthfully reads
    zero and `LINK_FRAME_WARNING` fires. The dump's own vmcoreinfo note states
    the real slide -- measured `0x2e400000` on
    ``ubuntu-26.04_x86_64__lemon.lime`` -- and this is the report accepting it.
    """

    #: The `__vsyscall_page` wrap regression fixture: a link-frame table chosen
    #: *because* one of its addresses cannot survive a reshift round-trip. Named
    #: apart from the plain `LINK_SYMBOLS` in
    #: `tests/unit/test_pipeline_link_frame_promotion.py` (which is
    #: `tests.conftest.kallsyms_result`'s ordinary default) so the deliberate
    #: difference is visible rather than looking like a third copy of one map.
    VSYSCALL_WRAP_SYMBOLS = {
        "_stext": LINK_STEXT,
        # `__vsyscall_page` links at the very top of the kernel window and is
        # the reason the rejected design is rejected; see the test below.
        "__vsyscall_page": 0xFFFF_FFFF_FF60_0000,
    }
    NOTE_SLIDE = 0x2E40_0000
    LINK_METADATA = {"base_frame": "link", "base_strategy": "self_relative"}

    def _report(self, **overrides: Any) -> Any:
        kwargs: dict[str, Any] = {
            "symbols": dict(self.VSYSCALL_WRAP_SYMBOLS),
            "arch": X86_64Arch(),
            "kallsyms_metadata": dict(self.LINK_METADATA),
            "link_frame_slide": self.NOTE_SLIDE,
        }
        kwargs.update(overrides)
        return deshift_and_report(
            kwargs["symbols"],
            kwargs["arch"],
            kwargs["kallsyms_metadata"],
            link_frame_slide=kwargs["link_frame_slide"],
        )

    def test_the_table_is_handed_back_exactly_as_given(self) -> None:
        given = dict(self.VSYSCALL_WRAP_SYMBOLS)
        report = self._report(symbols=given)

        assert report.symbols == dict(given)

    def test_a_top_of_window_symbol_survives_byte_exact(self) -> None:
        """The regression test for the rejected reshift design.

        Re-expressing the table into the runtime frame and letting
        `deshift_symbols` take the slide back off is *not* the identity:
        `reshift_va`/`deshift_va` round-trip only while ``is_kernel_va(v +
        slide)`` holds, and ``__vsyscall_page`` at ``0xffffffffff600000`` plus
        a 0x2e400000 slide wraps out of the kernel window and returns as low
        garbage. The branch under test copies instead, so this address is
        unchanged to the byte.
        """
        report = self._report()

        assert report.symbols["__vsyscall_page"] == 0xFFFF_FFFF_FF60_0000

    def test_the_offered_slide_becomes_the_reported_shift(self) -> None:
        assert self._report().kaslr_shift == self.NOTE_SLIDE

    def test_the_link_frame_assumption_warning_is_retired(self) -> None:
        """The whole point: a measured number replaces the assumption."""
        assert self._report().warnings == ()

    def test_the_strategy_names_the_source_of_the_slide(self) -> None:
        report = self._report()

        assert report.base_strategy == "self_relative" + EXTERNAL_SLIDE_SUFFIX

    def test_a_runtime_frame_scan_ignores_the_offer(self) -> None:
        """The internal guard: a mis-gated caller falls through, quietly."""
        report = self._report(
            kallsyms_metadata={"base_frame": "runtime", "base_strategy": "s"}
        )

        assert report.kaslr_shift == 0
        assert report.base_strategy == "s"

    def test_a_measured_nonzero_shift_ignores_the_offer(self) -> None:
        """A table with a slide of its own is never overwritten by an offer."""
        report = self._report(symbols={"_stext": RUNTIME_STEXT})

        assert report.kaslr_shift == SHIFT
        assert report.symbols["_stext"] == LINK_STEXT
        assert not report.base_strategy.endswith(EXTERNAL_SLIDE_SUFFIX)

    def test_the_default_still_warns(self) -> None:
        """Without an offer the link-frame path behaves exactly as before."""
        report = deshift_and_report(
            dict(self.VSYSCALL_WRAP_SYMBOLS), X86_64Arch(), dict(self.LINK_METADATA)
        )

        assert report.kaslr_shift == 0
        assert report.warnings == (LINK_FRAME_WARNING,)

    def test_apply_report_publishes_the_slide_and_the_link_frame(self) -> None:
        sink = FakeSink()
        apply_report(sink, self._report())

        assert sink.metadata["kallsyms_kaslr_shift"] == self.NOTE_SLIDE
        assert sink.metadata["kallsyms_live_symbol_frame"] == "link"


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


class TestTheContainerReachesTheRunsMetadata:
    """R159 Commit E: the scan's container classification is republished.

    The scanner already named the container it decoded in its own
    `ScanResult.metadata`, but only selected keys were copied onward, so a real
    ``pakunoda extract --json`` run reported ``kallsyms_container: None``. The
    key exists to make "which container did this kernel use" auditable in every
    finished profile, so it has to survive the de-shift.
    """

    def test_deshift_and_report_carries_the_scans_container(self) -> None:
        report = deshift_and_report(
            {"_stext": RUNTIME_STEXT},
            X86_64Arch(),
            {KALLSYMS_CONTAINER_KEY: "forward_self_relative"},
        )

        assert report.container == "forward_self_relative"

    def test_scan_metadata_without_a_container_reports_unknown(self) -> None:
        """A de-shift may legitimately run over metadata that names none."""
        report = deshift_and_report({"_stext": RUNTIME_STEXT}, X86_64Arch(), {})

        assert report.container == CONTAINER_UNKNOWN

    def test_apply_report_publishes_the_container(self) -> None:
        sink = FakeSink()
        apply_report(sink, _report(container="forward_base_relative"))

        assert sink.metadata[KALLSYMS_CONTAINER_KEY] == "forward_base_relative"

    def test_the_field_defaults_to_unknown(self) -> None:
        """Unlike the scanner's, this field is defaulted -- every existing
        caller of the constructor predates it."""
        sink = FakeSink()
        apply_report(sink, _report())

        assert _report().container == CONTAINER_UNKNOWN
        assert sink.metadata[KALLSYMS_CONTAINER_KEY] == CONTAINER_UNKNOWN

    def test_the_key_is_the_scanners_own_spelling(self) -> None:
        """Deliberately unrenamed: this is not the `kallsyms_base_frame` trap.

        `kallsyms_base_frame` and `kallsyms_live_symbol_frame` share a
        vocabulary for two different questions and disagree routinely. The
        scanner's container key and the pipeline's ask the same question about
        the same decode, so they are one string on purpose.
        """
        from pakunoda.scanners.kallsyms_scanner import (
            KALLSYMS_CONTAINER_KEY as SCANNER_KEY,
        )

        assert SCANNER_KEY == KALLSYMS_CONTAINER_KEY == "kallsyms_container"


class TestContainerFromMetadata:
    """The one reader for `KALLSYMS_CONTAINER_KEY`, shared by both seams.

    `deshift_and_report` and `Pipeline._report_base_frame` each spelled the
    same ``str(...get(KEY, CONTAINER_UNKNOWN))`` out, for exactly the reason
    `_published_int` gives about its own three copies.
    """

    def test_an_absent_key_is_unknown(self) -> None:
        assert container_from_metadata({}) == CONTAINER_UNKNOWN

    def test_an_explicit_null_is_unknown_and_not_the_string_none(self) -> None:
        """The edge both copies had: ``str(None)`` is a name, not an absence."""
        assert (
            container_from_metadata({KALLSYMS_CONTAINER_KEY: None})
            == CONTAINER_UNKNOWN
        )

    def test_a_published_shape_is_returned_as_a_string(self) -> None:
        assert (
            container_from_metadata(
                {KALLSYMS_CONTAINER_KEY: "self_relative"}
            )
            == "self_relative"
        )

    def test_the_de_shift_reads_it_through_the_same_helper(self) -> None:
        report = deshift_and_report(
            {"_stext": LINK_STEXT},
            X86_64Arch(),
            {"base_frame": "link", KALLSYMS_CONTAINER_KEY: None},
        )

        assert report.container == CONTAINER_UNKNOWN
