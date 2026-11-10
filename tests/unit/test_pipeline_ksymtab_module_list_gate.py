"""The BTF branch never runs the no-BTF ``struct module`` sweep.

`recover_modules_symbol` is attempted (via `_attempt_modules_after_ksymtab`,
which calls `_attempt_modules_symbol`) by the no-BTF caller right after
`table_carves._merge_ksymtab`, whenever the ``__ksymtab`` carve left an image delta
on the result. On the BTF branch that sweep would
duplicate the BTF-typed ``modules`` route in `synthesize_data_symbols` and,
with no walker behind it, can only refuse. It used to be kept off that branch
by accident -- the carve failed first on ``debian-12_6.1.0-28-arm64`` -- and
when the R231 image-local retry made the carve succeed there the sweep cost
71 s to refuse. These tests pin the structure that replaced the accident: the
rung itself never sweeps, and only the no-BTF branch calls the sweep.
"""

from __future__ import annotations

import ast
import functools
import inspect
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

from pakunoda import pipeline as pipeline_module
from pakunoda.arch.registry import AARCH64
from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import no_btf as no_btf_stage
from pakunoda.pipeline_stages import percpu as percpu_stage
from pakunoda.pipeline_stages import table_carves
from pakunoda.pipeline_stages.keys import (
    KSYMTAB_ADOPTED_KEY,
    MODULES_SKIPPED_ALREADY_NAMED_WARNING,
    MODULES_SYMBOL_KEY,
)
from pakunoda.pipeline_stages.table_carves import _attempt_modules_after_ksymtab
from pakunoda.recovery.ksymtab import LAYOUT_PREL32_V3
from pakunoda.recovery.module_list import PROVENANCE as MODULE_LIST_PROVENANCE
from tests.unit.test_pipeline_ksymtab import _facts

if TYPE_CHECKING:
    import pytest

    from pakunoda.recovery.ksymtab import KsymtabFacts

_DELTA = 0xFFFF_7FFF_C000_0000


def _facts_with_delta() -> KsymtabFacts:
    """A PREL32 carve that echoed back a note-supplied delta, as on debian-12 arm64."""
    return _facts(
        symbols={"init_net": 0xFFFF_8000_0990_0000},
        entry_count=1,
        layout=LAYOUT_PREL32_V3,
        va_pa_delta=_DELTA,
    )


def _merge(
    monkeypatch: pytest.MonkeyPatch,
    recover: Any,
) -> tuple[PipelineResult, dict[str, int]]:
    """Run `_merge_ksymtab` with the carve stubbed and *recover* as the sweep."""
    monkeypatch.setattr(
        "pakunoda.core.constants.unsatisfied_required_symbols",
        lambda *a, **k: ["init_net"],
    )
    monkeypatch.setattr(
        "pakunoda.pipeline_stages.table_carves.carve_ksymtab",
        lambda *a, **k: (_facts_with_delta(), None),
    )
    monkeypatch.setattr(table_carves, "recover_modules_symbol", recover)
    result = PipelineResult(kernel_version="6.1.0-44-cloud-arm64")
    symbols: dict[str, int] = {}
    table_carves._merge_ksymtab(
        result,
        MagicMock(name="dump"),
        AARCH64,
        PakunodaConfig(),
        symbols,
        0,
        classes=None,
    )
    return result, symbols


class TestRungNeverSweeps:
    def test_the_rung_never_sweeps(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _forbidden(*a: Any, **k: Any) -> Any:
            raise AssertionError("recover_modules_symbol must not be called")

        result, symbols = _merge(monkeypatch, _forbidden)

        assert MODULES_SYMBOL_KEY not in result.metadata
        assert "modules" not in symbols

    def test_the_rung_keeps_the_ksymtab_adoption(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result, symbols = _merge(
            monkeypatch,
            lambda *a, **k: (0xCAFE, MODULE_LIST_PROVENANCE),
        )

        assert symbols["init_net"] == 0xFFFF_8000_0990_0000
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["symbols"] == ["init_net"]

    def test_the_no_btf_follow_up_still_sweeps(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The no-BTF branch has no other ``modules`` route, so it keeps the attempt.

        Runs that branch's own follow-up after the rung: it reads the carve's
        delta back off the result and hands it to the sweep.
        """
        seen: list[int] = []

        def _recover(*a: Any, **k: Any) -> tuple[int, str]:
            seen.append(k["va_pa_delta"])
            return 0xCAFE, MODULE_LIST_PROVENANCE

        result, symbols = _merge(monkeypatch, _recover)
        _attempt_modules_after_ksymtab(
            result, MagicMock(name="dump"), AARCH64, PakunodaConfig(), symbols, 0
        )

        assert seen == [_DELTA]
        assert symbols["modules"] == 0xCAFE
        assert result.metadata[MODULES_SYMBOL_KEY]["address"] == 0xCAFE


class TestAlreadyNamedGate:
    """kallsyms naming ``modules`` makes the whole-dump sweep pointless."""

    @staticmethod
    def _follow_up(
        monkeypatch: pytest.MonkeyPatch, config: PakunodaConfig, symbols: dict[str, int]
    ) -> tuple[PipelineResult, list[int]]:
        calls: list[int] = []

        def _recover(*a: Any, **k: Any) -> tuple[int, str]:
            calls.append(k["va_pa_delta"])
            return 0xCAFE, MODULE_LIST_PROVENANCE

        result, _ = _merge(monkeypatch, _recover)
        _attempt_modules_after_ksymtab(result, MagicMock(name="dump"), AARCH64, config, symbols, 0)
        return result, calls

    def test_named_modules_skips_the_sweep(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result, calls = self._follow_up(monkeypatch, PakunodaConfig(), {"modules": 0x1234})

        assert calls == []
        assert result.metadata[MODULES_SYMBOL_KEY] == {
            "skipped": MODULES_SKIPPED_ALREADY_NAMED_WARNING
        }
        assert MODULES_SKIPPED_ALREADY_NAMED_WARNING in result.warnings

    def test_force_recovery_ksymtab_runs_the_sweep(self, monkeypatch: pytest.MonkeyPatch) -> None:
        config = PakunodaConfig(force_recovery_tiers=frozenset({"ksymtab"}))
        result, calls = self._follow_up(monkeypatch, config, {"modules": 0x1234})

        assert calls == [_DELTA]
        assert result.metadata[MODULES_SYMBOL_KEY]["address"] == 0xCAFE
        assert MODULES_SKIPPED_ALREADY_NAMED_WARNING not in result.warnings

    def test_unnamed_modules_with_a_delta_runs_the_sweep(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, calls = self._follow_up(monkeypatch, PakunodaConfig(), {})

        assert calls == [_DELTA]


@functools.cache
def _pipeline_tree() -> ast.Module:
    """The pipeline and its carve, no-BTF and per-CPU stage modules as one AST, parsed once."""
    modules = (pipeline_module, table_carves, no_btf_stage, percpu_stage)
    trees = [ast.parse(inspect.getsource(m)) for m in modules]
    return ast.Module(body=[node for tree in trees for node in tree.body], type_ignores=[])


def _calls(name: str, scope: ast.AST | None = None) -> list[ast.Call]:
    """Calls to *name* (a method or a plain function) anywhere under *scope*."""
    tree = scope or _pipeline_tree()
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Attribute) and node.func.attr == name)
            or (isinstance(node.func, ast.Name) and node.func.id == name)
        )
    ]


def _method(name: str) -> ast.FunctionDef:
    return next(
        node
        for node in ast.walk(_pipeline_tree())
        if isinstance(node, ast.FunctionDef) and node.name == name
    )


def _keyword(call: ast.Call, name: str) -> object:
    for keyword in call.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value
    return None


class TestCallSites:
    """Only the no-BTF branch follows the rung with the sweep."""

    def test_both_branches_call_the_rung(self) -> None:
        assert len(_calls("_merge_ksymtab")) == 2

    def test_the_sweep_is_reached_only_through_the_follow_up(self) -> None:
        follow_up = _method("_attempt_modules_after_ksymtab")

        assert len(_calls("_attempt_modules_symbol")) == 1
        assert len(_calls("_attempt_modules_symbol", follow_up)) == 1
        assert len(_calls("_attempt_modules_after_ksymtab")) == 1

    def test_the_btf_branch_never_sweeps(self) -> None:
        btf = _method("_execute")

        assert [_keyword(c, "require_suppliable") for c in _calls("_merge_ksymtab", btf)] == [True]
        assert _calls("_attempt_modules_after_ksymtab", btf) == []
        assert _calls("_attempt_modules_symbol", btf) == []

    def test_the_no_btf_branch_sweeps_right_after_the_rung(self) -> None:
        no_btf = _method("_run_no_btf_legs")
        (merge,) = _calls("_merge_ksymtab", no_btf)
        (sweep,) = _calls("_attempt_modules_after_ksymtab", no_btf)
        (tracepoints,) = _calls("_merge_tracepoints", no_btf)

        assert _keyword(merge, "require_suppliable") is None
        assert merge.lineno < sweep.lineno < tracepoints.lineno

    def test_the_no_btf_branch_merges_the_note_between_the_anchor_and_the_rung(self) -> None:
        """N5-18: the note merges after the hardware anchor and before the carve.

        After the anchor, whose slide gate reads `result.vmcoreinfo`; before
        `_merge_ksymtab`, so the carve names a PREL32 table under the note's
        (vetted) delta in one pass.
        """
        no_btf = _method("_run_no_btf_legs")
        (anchor,) = _calls("_no_btf_hardware_anchor", no_btf)
        (note,) = _calls("_no_btf_vmcoreinfo", no_btf)
        (merge,) = _calls("_merge_ksymtab", no_btf)

        assert anchor.lineno < note.lineno < merge.lineno
