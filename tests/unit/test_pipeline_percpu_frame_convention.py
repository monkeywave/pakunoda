"""Per-CPU symbols are emitted in the architecture's own convention, never mixed.

x86_64 links ``.data..percpu`` at zero, so a BTF DATASEC offset is the profile
value. aarch64 links it at a kernel VA, so the value is ``__per_cpu_start``
plus the offset. Measured defect this pins: debian-12 6.1.0-28 arm64
(``CONFIG_KALLSYMS_ALL=n``) emitted 268 raw offsets beside 22 ``__ksymtab``
per-CPU exports at link VAs -- two frames in one section.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.parsers.btf.parser import BTFDataSec
from pakunoda.pipeline import PipelineResult, _resolve_percpu_frame
from pakunoda.pipeline_stages.keys import (
    BTF_PERCPU_ADOPTED_KEY,
    BTF_PERCPU_VERIFICATION_KEY,
    PERCPU_DATASEC_NAME,
    PERCPU_SYMBOL_FRAME_KEY,
)
from tests.unit.test_pipeline_percpu_datasec import _merge as _merge_datasec

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

#: debian-12 6.1.0-28 arm64 ground truth.
_BASE = 0xFFFF_8000_094B_8000
_VARIABLES = {"cpu_number": 0x18, "irq_stat": 0x40, "runqueues": 0x12000}
_SECTION = BTFDataSec(name=PERCPU_DATASEC_NAME, size=0x14DE8, variables=_VARIABLES)
#: Two per-CPU exports the ``__ksymtab`` rung merged at link VAs.
_KSYMTAB_EXPORTS = {"cpu_number": _BASE + 0x18, "irq_stat": _BASE + 0x40}


def _merge(
    symbols: dict[str, int], arch: ArchDefinition = AARCH64, *, verify: bool = False
) -> tuple[PipelineResult, dict[str, int], dict[str, AddressClass]]:
    """The shared step-5.4e driver, defaulted to this file's arm64 section."""
    return _merge_datasec(symbols, _SECTION, arch, verify=verify)


def _percpu_values(symbols: dict[str, int]) -> set[bool]:
    """For each per-CPU name present: is it a kernel VA? One element = one frame."""
    return {AARCH64.is_kernel_va(symbols[n]) for n in _VARIABLES if n in symbols}


class TestAarch64LinkVaConvention:
    def test_offsets_are_rebased_onto_the_derived_start(self) -> None:
        result, symbols, classes = _merge(dict(_KSYMTAB_EXPORTS))

        assert symbols["runqueues"] == _BASE + 0x12000
        assert _percpu_values(symbols) == {True}
        assert "runqueues" not in classes  # a kernel-image address, unclassed
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["symbols"] == ["runqueues"]
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["link_base"] == hex(_BASE)
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["base"] == hex(_BASE)

    def test_a_declared_start_and_one_witness_suffice(self) -> None:
        symbols = {"__per_cpu_start": _BASE, "cpu_number": _BASE + 0x18}
        _, merged, _ = _merge(symbols)
        assert merged["runqueues"] == _BASE + 0x12000

    def test_full_kallsyms_keeps_its_own_values(self) -> None:
        full = {"__per_cpu_start": _BASE, **{n: _BASE + o for n, o in _VARIABLES.items()}}
        result, merged, _ = _merge(dict(full))
        assert merged == full
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["symbols"] == []


class TestMixedFrameRefusal:
    """No established base: nothing adopted, never offsets (A6)."""

    def test_no_evidence_adopts_nothing(self) -> None:
        result, symbols, classes = _merge({"init_task": 0xFFFF_8000_0A00_0000})

        assert "runqueues" not in symbols
        assert classes == {}
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]

    def test_contradicting_witnesses_adopt_nothing(self) -> None:
        symbols = {"cpu_number": _BASE + 0x18, "irq_stat": _BASE + 0x1040}
        result, merged, _ = _merge(symbols)
        assert "runqueues" not in merged
        assert "different bases" in result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]

    def test_the_output_is_never_mixed(self) -> None:
        for seed in ({}, {"cpu_number": _BASE + 0x18}, dict(_KSYMTAB_EXPORTS)):
            _, symbols, _ = _merge(dict(seed))
            assert len(_percpu_values(symbols)) <= 1


class TestX8664Unchanged:
    def test_offsets_are_adopted_as_offsets(self) -> None:
        result, symbols, classes = _merge({}, X86_64)
        assert symbols == _VARIABLES
        assert classes["runqueues"] is AddressClass.PERCPU_OFFSET
        assert PERCPU_SYMBOL_FRAME_KEY not in result.metadata
        assert "link_base" not in result.metadata[BTF_PERCPU_ADOPTED_KEY]


class TestRebasedVerification:
    def test_the_record_compares_link_vas(self) -> None:
        symbols = {"__per_cpu_start": _BASE, **{n: _BASE + o for n, o in _VARIABLES.items()}}
        result, _, _ = _merge(symbols, verify=True)
        record = result.metadata[BTF_PERCPU_VERIFICATION_KEY]
        assert record["frame"] == "link"
        assert record["carved"]["runqueues"] == _BASE + 0x12000
        assert record["oracle"]["runqueues"] == _BASE + 0x12000
        assert record["disagreements"] == []

    def test_a_contradicting_kallsyms_value_refuses_and_records(self) -> None:
        symbols = {"__per_cpu_start": _BASE, **{n: _BASE + o for n, o in _VARIABLES.items()}}
        symbols["runqueues"] += 0x100
        result, merged, _ = _merge(dict(symbols), verify=True)
        assert merged == symbols
        assert result.metadata[BTF_PERCPU_VERIFICATION_KEY]["carved"] == {}
        assert "different bases" in result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]


class TestKsymtabPerCpuFrame:
    """The carve's per-CPU exports arrive offset-classed and are settled once."""

    def _settle(
        self,
        symbols: dict[str, int],
        classes: dict[str, AddressClass],
        arch: ArchDefinition,
        datasec: BTFDataSec | None = None,
    ) -> PipelineResult:
        result = PipelineResult(kernel_version="6.1.0")
        _resolve_percpu_frame(result, arch, symbols, classes, datasec, verify=False)
        return result

    def test_x86_64_offsets_pass_through(self) -> None:
        symbols = {"runqueues": 0x2BC40}
        classes = {"runqueues": AddressClass.PERCPU_OFFSET}
        result = self._settle(symbols, classes, X86_64)
        assert symbols == {"runqueues": 0x2BC40}
        assert classes["runqueues"] is AddressClass.PERCPU_OFFSET
        assert PERCPU_SYMBOL_FRAME_KEY not in result.metadata

    def test_aarch64_offsets_are_rebased(self) -> None:
        symbols = {**_KSYMTAB_EXPORTS, "runqueues": 0x12000}
        classes = {"runqueues": AddressClass.PERCPU_OFFSET}
        result = self._settle(symbols, classes, AARCH64, _SECTION)
        assert symbols["runqueues"] == _BASE + 0x12000
        assert classes == {}
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["base"] == hex(_BASE)

    def test_aarch64_offsets_without_a_base_are_dropped(self) -> None:
        symbols = {"runqueues": 0x12000}
        classes = {"runqueues": AddressClass.PERCPU_OFFSET}
        result = self._settle(symbols, classes, AARCH64)
        assert symbols == {}
        assert classes == {}
        assert result.metadata[PERCPU_SYMBOL_FRAME_KEY]["refusal"]

    def test_aarch64_with_nothing_to_place_is_a_no_op(self) -> None:
        result = self._settle({}, {}, AARCH64)
        assert result.metadata == {}
