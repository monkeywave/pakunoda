"""Small pipeline helpers that replaced restated predicates.

`PipelineResult.hardware_anchor_settled`, `_unsatisfied_required`,
`_synthesizable_here(include_optional=True)`, the forced-ledger early returns,
and the two readers the MODULE layout class is built from.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.forced_recovery import ForcedRecoveryLedger
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages.post_merge import _module_resident_classes, _provenance_runtime_va
from pakunoda.pipeline_stages.synthesis import (
    _record_forced_ksymtab,
    _record_forced_synthesis,
    _synthesizable_here,
    _unsatisfied_required,
)
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS
from pakunoda.recovery.proc_net_completion import CAPTURE_SPECIFIC_PROVENANCE_KEY
from pakunoda.symbol_synthesis.mod_tree import published_module_window as _published_module_window
from pakunoda.symbol_synthesis.symbol_sets import OPTIONAL_SYNTHESIZABLE_SYMBOLS


class TestHardwareAnchorSettled:
    def test_unsettled_by_default(self) -> None:
        assert not PipelineResult().hardware_anchor_settled

    def test_a_held_anchor_settles_it(self) -> None:
        result = PipelineResult()
        result.hardware_anchor = MagicMock()
        assert result.hardware_anchor_settled

    def test_an_empty_sweep_settles_it(self) -> None:
        result = PipelineResult()
        result.hardware_anchor_swept = True
        assert result.hardware_anchor_settled


class TestUnsatisfiedRequired:
    def test_empty_table_misses_the_hardware_table_on_x86(self) -> None:
        result = PipelineResult()
        result.kernel_version = "6.1.0-28-amd64"
        missing = _unsatisfied_required(result, X86_64Arch(), {})
        assert HARDWARE_ANCHOR_SYMBOLS & missing
        assert isinstance(missing, frozenset)


class TestSynthesizableHereIncludeOptional:
    @pytest.mark.parametrize("arch", [X86_64Arch(), AArch64Arch(), None])
    def test_adds_exactly_the_optional_names(self, arch: Any) -> None:
        assert _synthesizable_here(arch, include_optional=True) == (
            _synthesizable_here(arch) | OPTIONAL_SYNTHESIZABLE_SYMBOLS
        )

    def test_default_excludes_them(self) -> None:
        assert not _synthesizable_here(X86_64Arch()) & OPTIONAL_SYNTHESIZABLE_SYMBOLS


class _CountingLedger(ForcedRecoveryLedger):
    def __init__(self, tiers: frozenset[str] = frozenset()) -> None:
        super().__init__(tiers)
        self.records = 0

    def record(self, *args: Any, **kwargs: Any) -> None:
        self.records += 1
        super().record(*args, **kwargs)


class TestForcedRecordsReturnEarly:
    def _result(self, tiers: frozenset[str] = frozenset()) -> PipelineResult:
        result = PipelineResult()
        result.forced_recovery = _CountingLedger(tiers)
        return result

    def test_synthesis_split_skipped_when_nothing_forced(self) -> None:
        result = self._result()
        _record_forced_synthesis(result, {"init_mm": 1}, {}, {})
        assert result.forced_recovery.records == 0  # type: ignore[attr-defined]

    def test_synthesis_split_runs_for_hardware_alone(self) -> None:
        result = self._result(frozenset({"hardware"}))
        _record_forced_synthesis(result, {"idt_table": 1}, {}, {})
        assert result.forced_recovery.records == 2  # type: ignore[attr-defined]

    def test_ksymtab_skipped_when_not_forced(self) -> None:
        result = self._result(frozenset({"synthesis"}))
        _record_forced_ksymtab(result, {}, {"a": 1}, {"b": 2})
        assert result.forced_recovery.records == 0  # type: ignore[attr-defined]

    def test_ksymtab_records_when_forced(self) -> None:
        result = self._result(frozenset({"ksymtab"}))
        _record_forced_ksymtab(result, {}, {"a": 1}, {"b": 2})
        assert result.forced_recovery.records == 1  # type: ignore[attr-defined]


class TestModuleResidentClasses:
    _ARCH = AArch64Arch()
    _VA = 0xFFFF_8000_7A01_6000

    def _metadata(self, runtime_va: object) -> dict[str, Any]:
        return {
            CAPTURE_SPECIFIC_PROVENANCE_KEY: {
                "tcp6_seq_ops": {"module": "ipv6", "runtime_va": runtime_va}
            }
        }

    def test_classes_a_name_held_at_its_published_address(self) -> None:
        classes = _module_resident_classes(
            self._metadata(hex(self._VA)), self._ARCH, {"tcp6_seq_ops": self._VA}, 0
        )
        assert classes == {"tcp6_seq_ops": AddressClass.MODULE}

    def test_compares_in_the_de_shifted_frame(self) -> None:
        shift = 0x40000
        held = self._ARCH.deshift_va(self._VA, shift)
        assert _module_resident_classes(
            self._metadata(hex(self._VA)),
            self._ARCH,
            {"tcp6_seq_ops": held},
            shift,
        ) == {"tcp6_seq_ops": AddressClass.MODULE}
        assert (
            _module_resident_classes(
                self._metadata(hex(self._VA)),
                self._ARCH,
                {"tcp6_seq_ops": self._VA},
                shift,
            )
            == {}
        )

    def test_absent_or_unreadable_entries_class_nothing(self) -> None:
        table = {"tcp6_seq_ops": self._VA}
        assert _module_resident_classes({}, self._ARCH, table, 0) == {}
        assert _module_resident_classes(self._metadata("zz"), self._ARCH, table, 0) == {}
        assert _module_resident_classes(self._metadata(None), self._ARCH, {}, 0) == {}


class TestProvenanceRuntimeVa:
    @pytest.mark.parametrize(
        ("entry", "expected"),
        [
            ({"runtime_va": "0x10"}, 0x10),
            ({"runtime_va": "nope"}, None),
            ({"runtime_va": 16}, None),
            ({}, None),
            ("0x10", None),
        ],
    )
    def test_reads_only_a_hex_string(self, entry: object, expected: int | None) -> None:
        assert _provenance_runtime_va(entry) == expected


class TestPublishedModuleWindow:
    def test_joins_modules_floor_to_vmalloc_ceiling_inclusive(self) -> None:
        note = MagicMock(modules_range=(0x100, 0x200), vmalloc_range=(0x200, 0x900))
        assert _published_module_window(note) == (0x100, 0x8FF)

    @pytest.mark.parametrize(
        ("modules", "vmalloc"),
        [
            (None, (0x200, 0x900)),
            ((0x100, 0x200), None),
        ],
    )
    def test_needs_both(self, modules: Any, vmalloc: Any) -> None:
        note = MagicMock(modules_range=modules, vmalloc_range=vmalloc)
        assert _published_module_window(note) is None

    def test_no_note(self) -> None:
        assert _published_module_window(None) is None
