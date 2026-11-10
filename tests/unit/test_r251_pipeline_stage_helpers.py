"""Direct tests for the stage helpers R251 step 19-22 split out of `pakunoda.pipeline`.

Each helper was a block inside a `Pipeline` method; the pipeline-level tests
still drive them end to end. These pin each helper's own contract so a later
edit cannot change one without a named test noticing.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from types import SimpleNamespace

import pytest

from pakunoda.arch.evidence import ArchSupport, ArchVerdict
from pakunoda.arch.registry import X86_64
from pakunoda.checks import Finding, Severity
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.symbol_invariants import AddressClass, SymbolAnomaly
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.errors import (
    MemoryAccessError,
    PakunodaError,
    ScanCancelledError,
    ScanTimeoutError,
)
from pakunoda.pipeline_stages import btf as btf_stage
from pakunoda.pipeline_stages import discovery as discovery_stage
from pakunoda.pipeline_stages import kernel_tables as tables_stage
from pakunoda.pipeline_stages import post_merge as post_merge_stage
from pakunoda.pipeline_stages import result as result_stage
from pakunoda.pipeline_stages import symbol_table as symbol_table_stage
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages.keys import (
    BUG_TABLE_KEY,
    HARDWARE_ANCHOR_KEY,
    KSYMTAB_ADOPTED_KEY,
    TRACEPOINTS_ADOPTED_KEY,
    VMCOREINFO_PROVENANCE,
)
from pakunoda.pipeline_stages.result import PipelineResult
from pakunoda.recovery.hardware_anchors import AnchorResult
from pakunoda.recovery.kernel_tables import TP_LAYOUT_PREL32, BugTableFacts, TracepointFacts
from pakunoda.recovery.ksymtab import KsymtabFacts

_LOGGER = "pakunoda.pipeline"


def _banner(offset: int, text: str = "", version: str = "") -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="banner",
        confidence=1.0,
        evidence="test",
        artifact_type="linux_banner",
        data=b"Linux version",
        metadata={"banner_text": text, "kernel_version": version},
    )


def _ksymtab(symbols: dict[str, int], percpu: dict[str, int]) -> KsymtabFacts:
    return KsymtabFacts(
        symbols=symbols,
        entry_count=len(symbols) + len(percpu),
        layout="prel32",
        strings_start=0,
        strings_end=0,
        table_start=0,
        va_pa_delta=None,
        percpu_symbols=percpu,
    )


class TestKsymtabGate:
    def test_satisfied_table_closes_the_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "pakunoda.core.constants.unsatisfied_required_symbols",
            lambda *a, **k: [],
        )
        assert not tables_stage._ksymtab_gate_open(
            PipelineResult(), X86_64, PakunodaConfig(), {}, require_suppliable=False
        )

    def test_verification_lifts_the_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "pakunoda.core.constants.unsatisfied_required_symbols",
            lambda *a, **k: [],
        )
        config = replace(PakunodaConfig(), verify_data_symbol_recovery=True)
        assert tables_stage._ksymtab_gate_open(
            PipelineResult(), X86_64, config, {}, require_suppliable=True
        )

    def test_unexported_leftovers_close_the_suppliable_gate(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(
            "pakunoda.core.constants.unsatisfied_required_symbols",
            lambda *a, **k: ["_text", "log_buf"],
        )
        args = (PipelineResult(), X86_64, PakunodaConfig(), {})
        with caplog.at_level(logging.DEBUG, logger=_LOGGER):
            assert not tables_stage._ksymtab_gate_open(*args, require_suppliable=True)
        assert "__ksymtab skipped" in caplog.text
        assert tables_stage._ksymtab_gate_open(*args, require_suppliable=False)

    def test_exported_leftover_opens_the_suppliable_gate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "pakunoda.core.constants.unsatisfied_required_symbols",
            lambda *a, **k: ["init_task"],
        )
        assert tables_stage._ksymtab_gate_open(
            PipelineResult(), X86_64, PakunodaConfig(), {}, require_suppliable=True
        )


class TestKsymtabAdoption:
    def test_carve_inputs_without_percpu_or_banner(self) -> None:
        inputs = tables_stage._ksymtab_carve_inputs(
            PipelineResult(), 0x200000, None, image_delta=None
        )
        assert inputs["va_pa_delta"] is None
        assert inputs["banner_phys_hints"] == ()
        assert inputs["kaslr_shift"] == 0x200000
        assert inputs["percpu_span"] is None and inputs["percpu_vars"] is None
        assert inputs["version_hint"] is None

    def test_take_facts_deshifts_into_the_link_frame(self) -> None:
        result = PipelineResult()
        facts = _ksymtab({"init_task": 0xFFFFFFFF82000000 + 0x1000}, {})
        link = tables_stage._take_ksymtab_facts(result, X86_64, {}, 0x1000, facts)
        assert result.ksymtab is facts
        assert link == {"init_task": 0xFFFFFFFF82000000}

    def test_adopt_fills_gaps_and_classes_percpu(self) -> None:
        result = PipelineResult()
        symbols = {"init_task": 1}
        classes: dict[str, AddressClass] = {}
        facts = _ksymtab({}, {"runqueues": 0x40})
        tables_stage._adopt_ksymtab_symbols(
            result, symbols, classes, facts, {"init_task": 2, "init_net": 3}
        )
        assert symbols == {"init_task": 1, "init_net": 3, "runqueues": 0x40}
        assert classes == {"runqueues": AddressClass.PERCPU_OFFSET}
        record = result.metadata[KSYMTAB_ADOPTED_KEY]
        assert record["symbols"] == ["init_net"]
        assert record["percpu_symbols"] == ["runqueues"]

    def test_adopt_without_class_map_still_records(self) -> None:
        result = PipelineResult()
        tables_stage._adopt_ksymtab_symbols(result, {}, None, _ksymtab({}, {}), {})
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["symbols"] == []


class TestTracepoints:
    @staticmethod
    def _gate(monkeypatch: pytest.MonkeyPatch, missing: list[str], config: PakunodaConfig) -> bool:
        monkeypatch.setattr(
            "pakunoda.core.constants.unsatisfied_required_symbols",
            lambda *a, **k: missing,
        )
        return tables_stage._tracepoints_gate_open(PipelineResult(), X86_64, config, {})

    @pytest.mark.parametrize(
        ("missing", "forced", "expected"),
        [
            ([], False, False),
            (["printk"], False, False),
            (["__start___tracepoints_ptrs"], False, True),
            ([], True, True),
        ],
        ids=["satisfied", "unsuppliable", "table_bound", "forced"],
    )
    def test_demand_gate(
        self, monkeypatch: pytest.MonkeyPatch, missing: list[str], forced: bool, expected: bool
    ) -> None:
        config = PakunodaConfig()
        if forced:
            config = replace(config, force_recovery_tiers=frozenset({"tracepoints"}))
        assert self._gate(monkeypatch, missing, config) is expected

    def test_skip_tier_records_the_timing_and_the_reason(self) -> None:
        result = PipelineResult()
        symbol_table_stage._skip_tier(result, "tracepoints", "why not")
        assert result.timings["tracepoints"] == 0.0
        assert result.warnings == ["why not"]

    def _facts(self, delta: int | None) -> TracepointFacts:
        return TracepointFacts(
            anchors={"__tracepoint_a": 5},
            entry_count=4,
            layout=TP_LAYOUT_PREL32,
            table_start=0x1000,
            va_pa_delta=delta,
        )

    def test_named_carve_adds_the_table_bounds(self) -> None:
        bounds = tables_stage._tracepoint_bounds(X86_64, self._facts(0x100), None)
        assert bounds["__start___tracepoints_ptrs"] == 0x1100
        assert bounds["__stop___tracepoints_ptrs"] > 0x1100
        assert bounds["__tracepoint_a"] == 5

    def test_refused_carve_adds_no_bounds(self) -> None:
        bounds = tables_stage._tracepoint_bounds(X86_64, self._facts(0x100), "refused")
        assert bounds == {"__tracepoint_a": 5}

    def test_adopt_surfaces_the_reason_and_records(self) -> None:
        result = PipelineResult()
        symbols: dict[str, int] = {}
        tables_stage._adopt_tracepoint_facts(
            result, X86_64, symbols, 0, self._facts(None), "located only"
        )
        assert result.warnings == ["located only"]
        assert symbols == {"__tracepoint_a": 5}
        assert result.metadata[TRACEPOINTS_ADOPTED_KEY]["named_count"] == 1


class TestBugTableAndHardwareAnchor:
    def _bug_table(self) -> BugTableFacts:
        return BugTableFacts(
            fingerprint=frozenset(),
            basename_fingerprint=frozenset(),
            digest="ab" * 20,
            entry_count=3,
            layout="rel",
            table_start=0,
            address_to_file={},
            va_pa_delta=None,
        )

    def test_rejection_is_warned(self) -> None:
        result = PipelineResult()
        tables_stage._record_bug_table_outcome(result, None, "nothing")
        assert result.warnings == ["__bug_table rejected: nothing"]
        assert BUG_TABLE_KEY not in result.metadata

    def test_unbuildable_table_is_recorded_and_explained(self) -> None:
        result = PipelineResult()
        tables_stage._record_bug_table_outcome(result, self._bug_table(), "non-verbose")
        assert result.warnings == ["__bug_table located but unbuildable: non-verbose"]
        assert result.metadata[BUG_TABLE_KEY]["fingerprint_size"] == 0

    def test_absent_anchor_records_nothing(self) -> None:
        result = PipelineResult()
        tables_stage._record_hardware_anchor(result, X86_64, None)
        assert result.hardware_anchor is None
        assert HARDWARE_ANCHOR_KEY not in result.metadata

    def test_anchor_is_recorded(self) -> None:
        anchor = AnchorResult(
            arch="x86_64",
            text_base=None,
            text_base_phys=0x1000000,
            kaslr_slide=None,
            confidence=0.9,
            evidence="idt",
            provenance="idt_table",
        )
        result = PipelineResult()
        tables_stage._record_hardware_anchor(result, X86_64, anchor)
        assert result.hardware_anchor is anchor
        assert result.metadata[HARDWARE_ANCHOR_KEY]["text_base_phys"] == 0x1000000

    def test_table_alone_needs_a_missing_text_symbol(self) -> None:
        unsatisfied = frozenset({"idt_table"})
        assert tables_stage._table_needs_sweep({}, unsatisfied)
        assert not tables_stage._table_needs_sweep({"_stext": 1}, unsatisfied)
        assert not tables_stage._table_needs_sweep({}, frozenset({"init_task"}))


class TestDiscovery:
    def test_identical_config_readings_collapse(self) -> None:
        hit = _banner(0)
        hit.metadata.update({"config_options": {"CONFIG_X86_64": "y"}})
        assert len(discovery_stage._distinct_config_readings([hit, hit])) == 1
        assert discovery_stage._distinct_config_readings([]) == []

    def test_best_banner_is_adopted_and_names_the_arch(self) -> None:
        result = PipelineResult()
        low = _banner(0x10, "x", "1.0")
        best = _banner(0x20, "Linux version 6.1.0-28-amd64 (x86_64)", "6.1.0-28-amd64")
        low = replace(low, confidence=0.5)
        results = [low, best]
        arch = discovery_stage._adopt_best_banner(result, results, None)
        assert results[0] is best
        assert result.banner_phys == 0x20
        assert result.kernel_version == "6.1.0-28-amd64"
        assert arch is X86_64

    def test_given_arch_is_kept_and_no_banner_changes_nothing(self) -> None:
        result = PipelineResult()
        assert discovery_stage._adopt_best_banner(result, [], X86_64) is X86_64
        assert result.banner_phys is None

    def test_unresolved_verdict_defaults_to_x86_64_with_a_warning(self) -> None:
        result = PipelineResult()
        verdict = ArchVerdict(arch=None, support=ArchSupport.UNKNOWN)
        assert discovery_stage._bind_cascade_arch(result, None, verdict) is X86_64
        assert "defaulting to x86_64" in result.warnings[0]

    def test_bound_arch_is_never_overruled(self) -> None:
        result = PipelineResult()
        verdict = ArchVerdict(arch=None, support=ArchSupport.UNKNOWN)
        assert discovery_stage._bind_cascade_arch(result, X86_64, verdict) is X86_64
        assert result.warnings == []

    def test_isolated_banner_switches_to_the_closer_one(self) -> None:
        far, near = _banner(0), _banner(0x10_000_000)
        result = PipelineResult()
        result.banner_phys = far.offset
        switch = discovery_stage._isolated_banner_switch(
            result, [far, near], [0x10_000_100], radius=0x1000
        )
        assert switch is not None and switch[0] is far and switch[2] is near

    def test_no_anchor_or_close_selection_stands(self) -> None:
        far, near = _banner(0), _banner(0x10_000_000)
        result = PipelineResult()
        result.banner_phys = near.offset
        stage = discovery_stage._isolated_banner_switch
        assert stage(result, [far, near], [], radius=0x1000) is None
        assert stage(result, [far, near], [0x10_000_100], radius=0x1000) is None


class TestResultHelpers:
    def test_broken_gate_names_the_first_gap(self) -> None:
        report = SimpleNamespace(plugin="linux.pslist", required_missing=("init_task", "x"))
        gate = result_stage._broken_gate(report)  # type: ignore[arg-type]
        assert (gate.contract, gate.missing_count, gate.first_missing) == (
            "linux.pslist",
            2,
            "init_task",
        )

    def test_broken_gate_without_items_has_a_placeholder(self) -> None:
        report = SimpleNamespace(plugin="p", required_missing=())
        gate = result_stage._broken_gate(report)  # type: ignore[arg-type]
        assert gate.first_missing == "no item recorded"

    def test_validation_is_surfaced_prefixed(self) -> None:
        result = PipelineResult()
        findings = [
            Finding("isf.a", Severity.ERROR, "e"),
            Finding("isf.b", Severity.WARNING, "w"),
            Finding("isf.c", Severity.ERROR, "e2"),
        ]
        result_stage._surface_findings(result, findings)
        assert result.warnings == ["Validation: w"]
        assert result.errors == ["Validation: e", "Validation: e2"]
        assert result.validation_findings == findings

    def test_surfaced_findings_accumulate_across_validations(self) -> None:
        result = PipelineResult()
        first = Finding("isf.a", Severity.WARNING, "first")
        second = Finding("isf.a", Severity.WARNING, "second")
        result_stage._surface_findings(result, [first])
        result_stage._surface_findings(result, [second])
        assert result.warnings == ["Validation: first", "Validation: second"]
        assert result.validation_findings == [first, second]

    @pytest.mark.parametrize(
        ("exc", "message", "timed_out"),
        [
            (ScanTimeoutError("late"), "late", True),
            (ScanCancelledError("stop"), "stop", False),
            (MemoryAccessError("gone"), "Fatal: gone", False),
            (PakunodaError("bad"), "bad", False),
            (RuntimeError("boom"), "Unexpected error: boom", False),
        ],
    )
    def test_run_failure_arms(self, exc: Exception, message: str, timed_out: bool) -> None:
        result = PipelineResult()
        try:
            raise exc
        except Exception as caught:
            result_stage._record_run_failure(result, caught)
        assert result.errors == [message]
        assert result.timed_out is timed_out


class TestAnomalyOmission:
    def test_reported_anomaly_is_not_warned_twice_but_still_dropped(self) -> None:
        anomaly = SymbolAnomaly(
            symbol="bad",
            address=0x10,
            reason="linear map",
            address_class=AddressClass.KERNEL_IMAGE,
        )
        result = PipelineResult()
        kept = post_merge_stage._report_and_omit_anomalies(
            result, {"bad": 0x10, "good": 0x20}, [anomaly], frozenset({"bad"})
        )
        assert "bad" not in kept and kept["good"] == 0x20
        assert result.warnings and all("bad" in w for w in result.warnings)


class TestVmcoreinfoAndBtfHelpers:
    def _facts(self, symbols: dict[str, int]) -> VMCoreinfoFacts:
        return VMCoreinfoFacts(
            osrelease="6.1.0",
            kernel_offset=0,
            symbols=symbols,
            numbers={},
            page_size=4096,
            cross_validated=False,
            compared_symbols=0,
            struct_offsets={"task_struct": {"pid": 8, "comm": 16}},
            struct_sizes={"task_struct": 64},
        )

    def test_provenance_records_the_acceptance_path(self) -> None:
        record = vmcoreinfo_stage._vmcoreinfo_types_provenance(self._facts({}), "blind_probe")
        assert record["provenance"] == VMCOREINFO_PROVENANCE
        assert record["validation"] == "blind_probe"
        assert record["members"] == ["comm", "pid"]
        assert record["task_struct_size"] == 64

    def test_blind_note_needs_a_banner_and_init_task(self) -> None:
        result = PipelineResult()
        assert not vmcoreinfo_stage._blind_note_usable(result, self._facts({"init_task": 1}))

    def test_rescan_is_pointless_only_for_a_pre_btf_release(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        result = PipelineResult()
        result.kernel_version = "2.6.26-2-686"
        with caplog.at_level(logging.INFO, logger=_LOGGER):
            assert btf_stage._rescan_pointless(result)
        assert "predates BTF" in caplog.text
        result.kernel_version = ""
        assert not btf_stage._rescan_pointless(result)
