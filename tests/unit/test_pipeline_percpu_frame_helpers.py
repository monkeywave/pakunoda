"""Direct unit tests for the per-CPU frame step's helpers in `pipeline`.

`test_pipeline_percpu_frame_step` and `test_pipeline_percpu_frame_convention`
drive these through the tiers; this file pins each helper on its own, so a
regression names the helper rather than a whole leg.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import TYPE_CHECKING

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.parsers.btf.parser import BTFDataSec
from pakunoda.pipeline import PipelineResult, _resolve_percpu_frame
from pakunoda.pipeline_stages.keys import (
    BTF_PERCPU_ADOPTED_KEY,
    BTF_PERCPU_VERIFICATION_KEY,
    KSYMTAB_ADOPTED_KEY,
    PERCPU_DATASEC_NAME,
    PERCPU_SYMBOL_FRAME_KEY,
)
from pakunoda.pipeline_stages.percpu import (
    _adopt_percpu_datasec,
    _decline_percpu_datasec,
    _drop_unplaced_percpu,
    _fill_link_frame_comparison,
    _fill_percpu_comparison,
    _pending_percpu_offsets,
    _percpu_convention,
    _percpu_offset_evidence,
    _PercpuConvention,
    _rebase_pending_percpu,
    _record_link_frame_verification,
)

if TYPE_CHECKING:
    import pytest

_BASE = 0xFFFF_8000_094B_8000
_X86_START = 0xFFFF_FFFF_8200_0000
_SECTION = BTFDataSec(
    name=PERCPU_DATASEC_NAME,
    size=0x14DE8,
    variables={"cpu_number": 0x18, "irq_stat": 0x40, "runqueues": 0x12000},
)
_OFFSET = AddressClass.PERCPU_OFFSET


def _result() -> PipelineResult:
    return PipelineResult(kernel_version="6.1.0")


class TestPercpuConvention:
    def test_aarch64_is_link_whatever_the_table_says(self) -> None:
        assert _percpu_convention(AARCH64, {}) is _PercpuConvention.LINK
        assert _percpu_convention(AARCH64, {"__per_cpu_start": 0}) is _PercpuConvention.LINK

    def test_x86_64_without_a_kernel_va_start_is_zero(self) -> None:
        assert _percpu_convention(X86_64, {}) is _PercpuConvention.ZERO
        assert _percpu_convention(X86_64, {"__per_cpu_start": 0}) is _PercpuConvention.ZERO

    def test_x86_64_with_a_kernel_va_start_declines(self) -> None:
        symbols = {"__per_cpu_start": _X86_START}
        assert _percpu_convention(X86_64, symbols) is _PercpuConvention.DECLINE


class TestAdoptAndDecline:
    def test_decline_adopts_nothing_and_records_under_verify(self) -> None:
        result, symbols = _result(), {"__per_cpu_start": _X86_START}
        classes: dict[str, AddressClass] = {}
        _adopt_percpu_datasec(result, X86_64, symbols, classes, _SECTION, verify=True)
        assert symbols == {"__per_cpu_start": _X86_START}
        assert classes == {}
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata
        record = result.metadata[BTF_PERCPU_VERIFICATION_KEY]
        assert record["section_linked_at_zero"] is False
        assert record["carved"] == {} and record["oracle"] == {}

    def test_decline_without_verify_records_nothing(self, caplog: pytest.LogCaptureFixture) -> None:
        result = _result()
        with caplog.at_level(logging.INFO, logger="pakunoda.pipeline"):
            _decline_percpu_datasec(
                result, X86_64, {"__per_cpu_start": _X86_START}, {}, _SECTION, verify=False
            )
        assert result.metadata == {}
        assert "not adopted" in caplog.text

    def test_link_adoption_leaves_offsets_classed_and_defers_the_record(self) -> None:
        result, symbols = _result(), dict[str, int]()
        classes: dict[str, AddressClass] = {}
        _adopt_percpu_datasec(result, AARCH64, symbols, classes, _SECTION, verify=True)
        assert symbols == dict(_SECTION.variables)
        assert set(classes.values()) == {_OFFSET}
        assert BTF_PERCPU_VERIFICATION_KEY not in result.metadata  # waits for the frame step

    def test_zero_adoption_records_in_the_offset_frame(self) -> None:
        result, symbols = _result(), dict[str, int]()
        _adopt_percpu_datasec(result, X86_64, symbols, {}, _SECTION, verify=True)
        record = result.metadata[BTF_PERCPU_VERIFICATION_KEY]
        assert record["section_linked_at_zero"] is True
        assert record["carved"] == dict(_SECTION.variables)


class TestPendingAndEvidence:
    def test_pending_is_only_offset_classed_names_still_in_the_table(self) -> None:
        symbols = {"a": 0x10, "b": _BASE}
        classes = {"a": _OFFSET, "b": AddressClass.KERNEL_IMAGE, "gone": _OFFSET}
        assert _pending_percpu_offsets(symbols, classes) == {"a": 0x10}

    def test_evidence_unions_datasec_carve_and_pending(self) -> None:
        result = _result()
        result.ksymtab = SimpleNamespace(percpu_symbols={"irq_stat": 0x40, "x": 0x8})  # type: ignore[assignment]
        evidence = _percpu_offset_evidence(result, _SECTION, {"p": 0x99})
        assert evidence == {**_SECTION.variables, "x": 0x8, "p": 0x99}

    def test_evidence_without_datasec_or_carve_is_just_pending(self) -> None:
        assert _percpu_offset_evidence(_result(), None, {"p": 1}) == {"p": 1}
        assert _percpu_offset_evidence(_result(), None, {}) == {}


class TestRebaseAndDrop:
    def test_rebase_moves_unclasses_and_restamps_held(self) -> None:
        result = _result()
        symbols, classes = {"a": 0x10, "k": _BASE}, {"a": _OFFSET}
        held = {"symbols": ["a"], "provenance": "btf"}
        _rebase_pending_percpu(result, symbols, classes, {"a": 0x10}, held, _BASE)
        assert symbols == {"a": _BASE + 0x10, "k": _BASE}
        assert classes == {}
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY] == {**held, "link_base": hex(_BASE)}

    def test_rebase_without_held_writes_no_adopted_record(self) -> None:
        result = _result()
        _rebase_pending_percpu(result, {"a": 1}, {"a": _OFFSET}, {"a": 1}, None, _BASE)
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata

    def test_drop_with_nothing_pending_warns_nothing(self) -> None:
        result = _result()
        _drop_unplaced_percpu(result, {"k": 1}, {}, {}, "why")
        assert result.warnings == []

    def test_drop_removes_names_and_unclaims_them_from_the_carve(self) -> None:
        result = _result()
        result.metadata[KSYMTAB_ADOPTED_KEY] = {"percpu_symbols": ["a", "kept"]}
        symbols, classes = {"a": 0x10, "k": 1}, {"a": _OFFSET}
        _drop_unplaced_percpu(result, symbols, classes, {"a": 0x10}, "no evidence")
        assert symbols == {"k": 1} and classes == {}
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["percpu_symbols"] == ["kept"]
        assert result.warnings == [
            "1 per-CPU symbols dropped: no __per_cpu_start established (no evidence)"
        ]

    def test_drop_tolerates_a_malformed_carve_record(self) -> None:
        result = _result()
        result.metadata[KSYMTAB_ADOPTED_KEY] = {"percpu_symbols": "not-a-list"}
        _drop_unplaced_percpu(result, {"a": 1}, {"a": _OFFSET}, {"a": 1}, "r")
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["percpu_symbols"] == "not-a-list"


class TestLinkFrameRecord:
    def test_the_record_excludes_names_the_tier_itself_adopted(self) -> None:
        result = _result()
        symbols = {"cpu_number": _BASE + 0x18, "irq_stat": 0x40}
        held = {"symbols": ["irq_stat"]}
        _record_link_frame_verification(result, AARCH64, symbols, _SECTION, held, _BASE)
        record = result.metadata[BTF_PERCPU_VERIFICATION_KEY]
        assert record["frame"] == "link"
        assert record["oracle"] == {"cpu_number": _BASE + 0x18}
        assert record["carved"]["irq_stat"] == _BASE + 0x40
        assert record["disagreements"] == []

    def test_a_refused_base_carves_nothing(self) -> None:
        record: dict[str, object] = {}
        _fill_link_frame_comparison(record, _result(), {}, _SECTION, frozenset(), None)
        assert record["carved"] == {} and record["frame"] == "link"

    def test_fill_comparison_reports_a_disagreement(self) -> None:
        record: dict[str, object] = {}
        _fill_percpu_comparison(record, {"a": 1}, {"a": 2})
        assert list(record) == ["carved", "oracle", "disagreements"]
        assert record["disagreements"]


class TestResolveFrameEdges:
    def test_no_evidence_writes_no_frame_record(self) -> None:
        result = _result()
        _resolve_percpu_frame(result, AARCH64, {}, {}, None, verify=True)
        assert PERCPU_SYMBOL_FRAME_KEY not in result.metadata

    def test_verify_records_the_link_frame_on_refusal(self) -> None:
        result, symbols, classes = _result(), {"runqueues": 0x12000}, {"runqueues": _OFFSET}
        _resolve_percpu_frame(result, AARCH64, symbols, classes, _SECTION, verify=True)
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]
        assert result.metadata[BTF_PERCPU_VERIFICATION_KEY]["carved"] == {}
        assert symbols == {}
