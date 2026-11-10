"""`PipelineResult.init_task`, `.paging` and `.kaslr_shift`: the run's facts for library callers.

They report and never feed back, so these tests check what is published and
from which anchor -- on the synthetic page tables `test_paging_root` builds.
"""

from __future__ import annotations

from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.deshift import KASLR_SHIFT_KEY
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.init_task import InitTaskResult
from pakunoda.paging_root import WIDTH_FROM_SELF_TEST, WIDTH_FROM_VMCOREINFO
from pakunoda.parsers.btf.parser import BTFTypeTable
from pakunoda.pipeline_stages import synthesis_stage
from pakunoda.pipeline_stages.library_view import (
    DERIVED_ROOT_LABEL,
    placed_init_task,
    record_library_view,
)
from pakunoda.pipeline_stages.result import PipelineResult
from tests.unit.test_paging_root import DELTA, INIT_TASK, _tables

X86 = X86_64Arch()
#: A slide the link-frame table is moved by to reach the runtime frame.
SHIFT = 0x40_0000


def _link(runtime_va: int) -> int:
    return runtime_va - SHIFT


class TestKaslrShift:
    def test_reads_the_adopted_slide(self) -> None:
        assert PipelineResult(metadata={KASLR_SHIFT_KEY: 0x3B00_0000}).kaslr_shift == 0x3B00_0000

    def test_none_when_unpublished(self) -> None:
        assert PipelineResult().kaslr_shift is None


class TestRecordLibraryView:
    def test_publishes_init_task_and_the_self_tested_root(self) -> None:
        tables, result = _tables(57), PipelineResult()
        symbols = {"init_top_pgt": _link(tables.root + DELTA)}
        record_library_view(result, tables.dump, X86, INIT_TASK, symbols, SHIFT)  # type: ignore[arg-type]
        assert result.init_task is INIT_TASK
        assert result.paging is not None
        assert (result.paging.pgd_phys, result.paging.levels, result.paging.source) == (
            tables.root,
            5,
            "symbols:init_top_pgt",
        )
        assert (result.paging.la57_source, result.paging.verified) == (WIDTH_FROM_SELF_TEST, True)

    def test_the_accepted_note_states_the_depth(self) -> None:
        tables = _tables(57)
        note = VMCoreinfoFacts(
            osrelease="6.1.0",
            kernel_offset=SHIFT,
            symbols=MappingProxyType({}),
            numbers=MappingProxyType({"pgtable_l5_enabled": 1}),
            page_size=4096,
            cross_validated=True,
            compared_symbols=1,
        )
        result = PipelineResult(vmcoreinfo=note)
        symbols = {"swapper_pg_dir": _link(tables.root + DELTA)}
        record_library_view(result, tables.dump, X86, INIT_TASK, symbols, SHIFT)  # type: ignore[arg-type]
        assert result.paging is not None
        assert (result.paging.la57_source, result.paging.verified) == (WIDTH_FROM_VMCOREINFO, True)

    def test_a_derived_root_is_tried_after_the_table(self) -> None:
        tables, result = _tables(48), PipelineResult()
        record_library_view(
            result,
            tables.dump,
            X86,
            INIT_TASK,
            {},
            SHIFT,  # type: ignore[arg-type]
            derived_root_va=tables.root + DELTA,
        )
        assert result.paging is not None
        assert result.paging.source == f"{DERIVED_ROOT_LABEL}:swapper_pg_dir"

    def test_a_derived_root_is_labelled_with_its_source(self) -> None:
        tables, result = _tables(48), PipelineResult()
        record_library_view(
            result,
            tables.dump,
            X86,
            INIT_TASK,
            {},
            SHIFT,  # type: ignore[arg-type]
            derived_root_va=tables.root + DELTA,
            derived_root_source="init_mm+0x80",
        )
        assert result.paging is not None
        assert result.paging.source == "init_mm+0x80:swapper_pg_dir"

    def test_no_anchor_publishes_nothing(self) -> None:
        tables, result = _tables(48), PipelineResult()
        record_library_view(result, tables.dump, X86, None, {}, SHIFT)  # type: ignore[arg-type]
        assert (result.init_task, result.paging) == (None, None)

    def test_the_first_anchor_published_stays(self) -> None:
        tables, result = _tables(48), PipelineResult()
        record_library_view(result, tables.dump, X86, INIT_TASK, {}, SHIFT)  # type: ignore[arg-type]
        other = InitTaskResult(va=1, phys=2, va_to_pa_delta=3)
        record_library_view(result, tables.dump, X86, other, {}, SHIFT)  # type: ignore[arg-type]
        assert result.init_task is INIT_TASK
        assert result.paging is None  # the table named no root


class TestPlacedInitTask:
    def test_phys_and_delta_kept_and_va_moved_to_the_link_frame(self) -> None:
        placed = placed_init_task(X86, INIT_TASK.phys, DELTA, SHIFT)
        assert placed == InitTaskResult(
            va=INIT_TASK.phys + DELTA - SHIFT,
            phys=INIT_TASK.phys,
            va_to_pa_delta=DELTA,
        )


class TestBtfLegHook:
    """`synthesis_stage._record_btf_leg_library_view`: which anchor the BTF leg publishes."""

    @pytest.fixture
    def recorded(self, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
        calls: list[Any] = []
        monkeypatch.setattr(
            synthesis_stage,
            "record_library_view",
            lambda *args, **kwargs: calls.append(args),
        )
        return calls

    @staticmethod
    def _frame() -> Any:
        return SimpleNamespace(table=SimpleNamespace(symbols={"init_task": 1}), kaslr_shift=SHIFT)

    def test_no_arch_publishes_nothing(self, recorded: list[Any]) -> None:
        synthesis_stage._record_btf_leg_library_view(
            PipelineResult(),
            object(),
            None,
            SimpleNamespace(table=None, witness=None),
            self._frame(),
            INIT_TASK,  # type: ignore[arg-type]
        )
        assert recorded == []

    def test_the_synthesis_anchor_wins(self, recorded: list[Any]) -> None:
        synthesis_stage._record_btf_leg_library_view(
            PipelineResult(),
            object(),
            X86,
            SimpleNamespace(table=None, witness=None),
            self._frame(),
            INIT_TASK,  # type: ignore[arg-type]
        )
        assert recorded[0][3] is INIT_TASK
        assert recorded[0][5] == SHIFT

    def test_then_the_post_merge_anchor(self, recorded: list[Any]) -> None:
        result = PipelineResult(post_merge_anchor=INIT_TASK)
        synthesis_stage._record_btf_leg_library_view(
            result,
            object(),
            X86,
            SimpleNamespace(table=None, witness=None),
            self._frame(),
            None,  # type: ignore[arg-type]
        )
        assert recorded[0][3] is INIT_TASK

    def test_then_the_table_anchor_validated_in_place(
        self,
        recorded: list[Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(synthesis_stage, "_known_init_task_anchor", lambda *args: INIT_TASK)
        table = BTFTypeTable.__new__(BTFTypeTable)
        synthesis_stage._record_btf_leg_library_view(
            PipelineResult(),
            object(),
            X86,
            SimpleNamespace(table=table, witness=table),
            self._frame(),
            None,  # type: ignore[arg-type]
        )
        assert recorded[0][3] is INIT_TASK

    def test_without_btf_the_table_anchor_is_not_tried(self, recorded: list[Any]) -> None:
        synthesis_stage._record_btf_leg_library_view(
            PipelineResult(),
            object(),
            X86,
            SimpleNamespace(table=None, witness=None),
            self._frame(),
            None,  # type: ignore[arg-type]
        )
        assert recorded[0][3] is None
