"""The one per-CPU frame step: both per-CPU tiers settled together, once.

The ``__ksymtab`` per-CPU exports (step 5.4d) and the BTF ``.data..percpu``
DATASEC (step 5.4e) both merge section offsets classed
`AddressClass.PERCPU_OFFSET`. On an architecture whose profile carries link
VAs, `_resolve_percpu_frame` -- a step of its own, run by each leg after its
last per-CPU tier -- establishes ``__per_cpu_start`` once and rebases every
pending name, or drops them all under one warning. Neither tier's output may
witness the other's base.

Driven through the real `table_carves._merge_ksymtab` (via the ksymtab tests'
`_merge` driver), `_merge_percpu_datasec` and `_resolve_percpu_frame`, with
only the full-dump carve and the demand gate replaced.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.pipeline import PipelineResult, _resolve_percpu_frame
from pakunoda.pipeline_stages.keys import (
    BTF_PERCPU_ADOPTED_KEY,
    KSYMTAB_ADOPTED_KEY,
    PERCPU_SYMBOL_FRAME_KEY,
)
from pakunoda.pipeline_stages.percpu import _merge_percpu_datasec
from tests.unit.test_pipeline_ksymtab import _facts as _ksymtab_facts
from tests.unit.test_pipeline_ksymtab import _merge as _merge_ksymtab
from tests.unit.test_pipeline_ksymtab_module_list_gate import _calls, _method
from tests.unit.test_pipeline_percpu_frame_convention import (
    _BASE,
    _SECTION,
    _VARIABLES,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    import pytest

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.recovery.ksymtab import KsymtabFacts

#: One per-CPU export the carve could only read as a section offset.
_CARVED_PERCPU = {"irq_stat": 0x40}


def _facts(percpu: Mapping[str, int]) -> KsymtabFacts:
    return _ksymtab_facts(
        symbols={},
        entry_count=1,
        va_pa_delta=None,
        percpu_symbols=MappingProxyType(dict(percpu)),
    )


def _ksymtab(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    arch: ArchDefinition,
    *,
    btf: bool,
    percpu: Mapping[str, int] = _CARVED_PERCPU,
) -> PipelineResult:
    """Step 5.4d with a carve that names only *percpu* exports.

    *btf* picks the leg: the BTF one hands the rung its DATASEC, the no-BTF
    one has none to hand. The gate stays the looser one on both, so the
    stubbed carve always runs.
    """
    return _merge_ksymtab(
        monkeypatch,
        symbols,
        missing=["runqueues"],
        carve=lambda *a, **k: (_facts(percpu), None),
        kernel_version="6.1.0",
        classes=classes,
        percpu=_SECTION if btf else None,
        arch=arch,
    )


def _btf_branch(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int],
    arch: ArchDefinition = AARCH64,
) -> tuple[PipelineResult, dict[str, AddressClass]]:
    """Steps 5.4d, 5.4e and the frame step in pipeline order, one class map."""
    classes: dict[str, AddressClass] = {}
    result = _ksymtab(monkeypatch, symbols, classes, arch, btf=True)
    _merge_percpu_datasec(result, arch, symbols, classes, _SECTION)
    _resolve_percpu_frame(result, arch, symbols, classes, _SECTION, verify=False)
    return result, classes


def _no_btf_leg(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int],
    arch: ArchDefinition,
    percpu: Mapping[str, int] = _CARVED_PERCPU,
) -> PipelineResult:
    """The ksymtab rung and the frame step, sharing the leg's own class map."""
    classes: dict[str, AddressClass] = {}
    result = _ksymtab(monkeypatch, symbols, classes, arch, btf=False, percpu=percpu)
    _resolve_percpu_frame(result, arch, symbols, classes, None, verify=False)
    return result


class TestNoBaseDropsEveryOffset:
    """No established base: both tiers' names go, under one warning."""

    def test_all_offset_classed_names_are_dropped_with_one_warning(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        symbols = {"init_task": 0xFFFF_8000_0A00_0000}
        result, classes = _btf_branch(monkeypatch, symbols)

        assert symbols == {"init_task": 0xFFFF_8000_0A00_0000}
        assert classes == {}
        assert len(result.warnings) == 1
        assert "3 per-CPU symbols dropped" in result.warnings[0]
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]

    def test_the_tiers_stop_claiming_what_was_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result, _ = _btf_branch(monkeypatch, {})

        assert result.metadata[KSYMTAB_ADOPTED_KEY]["percpu_symbols"] == []
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata


class TestOneBaseForBothTiers:
    def test_both_tiers_are_rebased_onto_one_base(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols = {"__per_cpu_start": _BASE, "cpu_number": _BASE + 0x18}
        result, classes = _btf_branch(monkeypatch, symbols)

        assert symbols["irq_stat"] == _BASE + 0x40  # the carve's export
        assert symbols["runqueues"] == _BASE + 0x12000  # the DATASEC's variable
        assert classes == {}
        assert result.warnings == []
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["percpu_symbols"] == ["irq_stat"]
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["symbols"] == ["runqueues"]
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["link_base"] == hex(_BASE)
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["base"] == hex(_BASE)

    def test_a_tier_output_never_witnesses_the_base(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """One independent witness is one piece of evidence, whatever the carve adds."""
        symbols = {"cpu_number": _BASE + 0x18}
        result, _ = _btf_branch(monkeypatch, symbols)

        assert symbols == {"cpu_number": _BASE + 0x18}
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["witnesses"] == 1
        assert "evidence" in result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]


class TestNoBtfLeg:
    """No step 5.4e: the leg settles the carve's exports right after the rung, once."""

    def test_aarch64_exports_are_rebased_in_place(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols = {"__per_cpu_start": _BASE, "cpu_number": _BASE + 0x18}
        carved = {"cpu_number": 0x18, "irq_stat": 0x40}
        result = _no_btf_leg(monkeypatch, symbols, AARCH64, carved)

        assert symbols["irq_stat"] == _BASE + 0x40
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["witnesses"] == 1

    def test_x86_64_exports_stay_offsets(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols: dict[str, int] = {}
        result = _no_btf_leg(monkeypatch, symbols, X86_64)

        assert symbols == {"irq_stat": 0x40}
        assert PERCPU_SYMBOL_FRAME_KEY not in result.metadata


def test_x86_64_btf_branch_keeps_offsets_classed(monkeypatch: pytest.MonkeyPatch) -> None:
    symbols: dict[str, int] = {}
    result, classes = _btf_branch(monkeypatch, symbols, X86_64)

    assert symbols == _VARIABLES
    assert set(classes.values()) == {AddressClass.PERCPU_OFFSET}
    assert PERCPU_SYMBOL_FRAME_KEY not in result.metadata
    assert result.warnings == []


class TestEachLegSettlesExplicitly:
    """The frame step is a step of each leg, never hidden inside a tier."""

    def test_the_btf_leg_settles_after_step_5_4e(self) -> None:
        btf = _method("_execute")
        (datasec,) = _calls("_merge_percpu_datasec", btf)
        (settle,) = _calls("_resolve_percpu_frame", btf)
        assert datasec.lineno < settle.lineno

    def test_the_no_btf_leg_settles_after_the_rung(self) -> None:
        no_btf = _method("_run_no_btf_legs")
        (rung,) = _calls("_merge_ksymtab", no_btf)
        (settle,) = _calls("_resolve_percpu_frame", no_btf)
        assert rung.lineno < settle.lineno

    def test_no_tier_settles_on_its_own(self) -> None:
        for tier in ("_merge_ksymtab", "_merge_percpu_datasec"):
            assert _calls("_resolve_percpu_frame", _method(tier)) == []
