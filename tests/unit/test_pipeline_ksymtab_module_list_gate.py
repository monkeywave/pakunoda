"""The BTF branch declines the no-BTF ``struct module`` sweep explicitly.

`Pipeline._merge_ksymtab` lets `recover_modules_symbol` ride along whenever the
``__ksymtab`` carve ends up holding an image delta. On the BTF branch that sweep
duplicates the BTF-typed ``modules`` route in `synthesize_data_symbols` and,
with no walker behind it, can only refuse. It used to be kept off that branch
by accident -- the carve failed first on ``debian-12_6.1.0-28-arm64`` -- and
when the R231 image-local retry made the carve succeed there the sweep cost
71 s to refuse. These tests pin the explicit gate that replaced the accident.
"""

from __future__ import annotations

import ast
import inspect
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

from pakunoda import pipeline as pipeline_module
from pakunoda.arch.registry import AARCH64
from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import (
    KSYMTAB_ADOPTED_KEY,
    MODULE_LIST_PROVENANCE,
    MODULES_SYMBOL_KEY,
    Pipeline,
    PipelineResult,
)
from pakunoda.recovery.ksymtab import LAYOUT_PREL32_V3, KsymtabFacts

if TYPE_CHECKING:
    import pytest

_DELTA = 0xFFFF_7FFF_C000_0000


def _facts_with_delta() -> KsymtabFacts:
    """A PREL32 carve that echoed back a note-supplied delta, as on debian-12 arm64."""
    return KsymtabFacts(
        symbols={"init_net": 0xFFFF_8000_0990_0000},
        entry_count=1,
        layout=LAYOUT_PREL32_V3,
        strings_start=0x1000,
        strings_end=0x1800,
        table_start=0x4000,
        va_pa_delta=_DELTA,
    )


def _merge(
    monkeypatch: pytest.MonkeyPatch,
    recover: Any,
    **gate: bool,
) -> tuple[PipelineResult, dict[str, int]]:
    """Run `_merge_ksymtab` with the carve stubbed and *recover* as the sweep."""
    monkeypatch.setattr(
        "pakunoda.core.constants.unsatisfied_required_symbols",
        lambda *a, **k: ["init_net"],
    )
    monkeypatch.setattr(
        "pakunoda.pipeline.carve_ksymtab", lambda *a, **k: (_facts_with_delta(), None)
    )
    monkeypatch.setattr("pakunoda.pipeline.recover_modules_symbol", recover)
    result = PipelineResult(kernel_version="6.1.0-44-cloud-arm64")
    symbols: dict[str, int] = {}
    Pipeline._merge_ksymtab(
        result, MagicMock(name="dump"), AARCH64, PakunodaConfig(), symbols, 0,
        classes=None, **gate,
    )
    return result, symbols


class TestCarveModuleListGate:
    def test_declined_gate_never_sweeps(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _forbidden(*a: Any, **k: Any) -> Any:
            raise AssertionError("recover_modules_symbol must not be called")

        result, symbols = _merge(monkeypatch, _forbidden, carve_module_list=False)

        assert MODULES_SYMBOL_KEY not in result.metadata
        assert "modules" not in symbols

    def test_declined_gate_keeps_the_ksymtab_adoption(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result, symbols = _merge(
            monkeypatch, lambda *a, **k: (0xCAFE, MODULE_LIST_PROVENANCE),
            carve_module_list=False,
        )

        assert symbols["init_net"] == 0xFFFF_8000_0990_0000
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["symbols"] == ["init_net"]

    def test_default_still_rides_along(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The no-BTF branch has no other ``modules`` route, so it keeps the attempt."""
        result, symbols = _merge(
            monkeypatch, lambda *a, **k: (0xCAFE, MODULE_LIST_PROVENANCE),
        )

        assert symbols["modules"] == 0xCAFE
        assert result.metadata[MODULES_SYMBOL_KEY]["address"] == 0xCAFE


def _merge_ksymtab_calls() -> list[ast.Call]:
    tree = ast.parse(inspect.getsource(pipeline_module))
    return [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "_merge_ksymtab"
    ]


def _keyword(call: ast.Call, name: str) -> object:
    for keyword in call.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value
    return None


class TestCallSites:
    """The two branches pass the gate the way the docstring says they do."""

    def test_both_branches_call_the_rung(self) -> None:
        assert len(_merge_ksymtab_calls()) == 2

    def test_the_btf_branch_declines_the_sweep(self) -> None:
        btf = [c for c in _merge_ksymtab_calls() if _keyword(c, "require_suppliable") is True]

        assert len(btf) == 1
        assert _keyword(btf[0], "carve_module_list") is False

    def test_the_no_btf_branch_keeps_the_default(self) -> None:
        no_btf = [c for c in _merge_ksymtab_calls() if _keyword(c, "require_suppliable") is None]

        assert len(no_btf) == 1
        assert _keyword(no_btf[0], "carve_module_list") is None
