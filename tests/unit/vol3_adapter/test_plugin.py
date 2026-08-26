"""Tests for the Volatility 3 ``Extract`` plugin's reporting.

The defect these pin down: `Extract.run` branched on
``result.success and result.isf_json`` and, on that branch, reported the
profile as clean -- counts, kernel version, "ISF written to ..." -- while
looking at neither `PipelineResult.errors` (non-empty there whenever
`Pipeline._record_validation` recorded an ISF validation failure) nor
`PipelineResult.loadability` (which is the only field that says whether
Volatility can load the thing at all). So the plugin could announce
``ISF written to /path, Types: 26, Symbols: 108075`` about a profile Volatility
refuses to construct a symbol table from.

Every assertion here is on the rows the returned `TreeGrid` actually yields,
not on plugin internals: the rows are what the user reads, and the rows are
what was lying.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.core.type_store import TypeStore
from pakunoda.pipeline import BrokenGate, Pipeline, PipelineResult, Vol3Loadability
from pakunoda.volatility3 import plugin as plugin_mod

if TYPE_CHECKING:
    from volatility3.framework.renderers import TreeGrid

#: `Extract` only exists when Volatility 3 imported, and these tests drive the
#: real class rather than a re-implementation of it -- the bug was in how the
#: real `run()` reads its result, so a stand-in would have tested nothing.
pytestmark = pytest.mark.skipif(
    not plugin_mod.HAS_VOLATILITY, reason="volatility3 is not installed"
)


# --- fixtures / doubles ----------------------------------------------------


class _FakeLayer:
    """The two attributes `Extract._dump_path` walks: dependencies, location."""

    def __init__(self, dependencies: tuple[str, ...] = (), location: str | None = None):
        self.dependencies = list(dependencies)
        if location is not None:
            self.location = location


class _FakeContext:
    """A context is only ever asked for ``.layers`` here; a dict serves both
    the ``[name]`` lookup and the ``.get(name)`` the dependency walk uses."""

    def __init__(self, layers: dict[str, _FakeLayer]):
        self.layers = layers


DUMP_LOCATION = "file:///dumps/ubuntu-22.04.lime"


def _make_plugin(
    *, output: str | None = None, with_file_layer: bool = True
) -> Any:
    """An `Extract` bypassing Volatility's constructor validation.

    `PluginInterface.__init__` calls `unsatisfied()`, which would demand a real
    translation layer over a real dump -- minutes of I/O for a test about
    strings. `ConfigurableInterface` reads exactly three attributes
    (`_context`, `_config_path`, `_config_cache`), so setting them directly
    gives a genuine plugin object driving the genuine `run()`.
    """
    plugin = plugin_mod.Extract.__new__(plugin_mod.Extract)
    layers: dict[str, _FakeLayer] = {"primary": _FakeLayer(dependencies=("base",))}
    if with_file_layer:
        layers["base"] = _FakeLayer(location=DUMP_LOCATION)
    plugin._context = _FakeContext(layers)
    plugin._config_path = "plugins.Extract"
    # A plain dict stands in for Volatility's HierarchicalDict: `run()` does
    # one ``[]`` lookup and one ``.get``, and both behave identically on it.
    config: dict[str, str | None] = {"primary": "primary"}
    if output is not None:
        config["output"] = output
    plugin._config_cache = config
    return plugin


def _rows(grid: TreeGrid) -> list[str]:
    """The single-column cell text of every row, in emission order."""
    collected: list[str] = []

    def visit(node: Any, accumulator: list[str]) -> list[str]:
        accumulator.append(node.values[0])
        return accumulator

    grid.populate(visit, collected)
    return collected


ISF = {"metadata": {"format": "6.2.0"}, "symbols": {"init_task": {"address": 1}}}

LOADABLE = Vol3Loadability(document_valid=True, document_errors=(), broken_gates=())

UNLOADABLE = Vol3Loadability(
    document_valid=True,
    document_errors=(),
    broken_gates=(
        BrokenGate(
            contract="volatility3.LinuxKernelIntermedSymbols",
            missing_count=22,
            first_missing="type file: no definition",
        ),
    ),
)


def _result(
    *,
    loadability: Vol3Loadability | None = LOADABLE,
    errors: list[str] | None = None,
    success: bool = True,
    isf: dict[str, Any] | None = None,
) -> PipelineResult:
    store = TypeStore(
        user_types={"task_struct": {}, "mm_struct": {}},
        symbols={"init_task": {}, "modules": {}, "linux_banner": {}},
    )
    return PipelineResult(
        success=success,
        isf_json=ISF if isf is None else isf,
        type_store=store,
        kernel_version="6.14.0-37-generic",
        errors=errors or [],
        loadability=loadability,
    )


@pytest.fixture
def run_plugin(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Return a callable that runs `Extract.run` against a canned result."""

    def _run(result: PipelineResult, *, output: str | None = None) -> list[str]:
        monkeypatch.setattr(
            Pipeline, "run", lambda self, dump, config: result, raising=True
        )
        return _rows(_make_plugin(output=output).run())

    return _run


# --- loadable profiles -----------------------------------------------------


def test_loadable_without_output_reports_generation(run_plugin: Any) -> None:
    rows = run_plugin(_result())
    assert rows == [
        "Ready to use with Volatility 3",
        "ISF generated (use --output to save)",
        "Types: 2",
        "Symbols: 3",
        "Kernel: 6.14.0-37-generic",
    ]


def test_loadable_with_output_writes_the_isf(run_plugin: Any, tmp_path: Path) -> None:
    out = tmp_path / "nested" / "profile.isf.json"
    rows = run_plugin(_result(), output=str(out))
    assert f"ISF written to {out}" in rows
    assert json.loads(out.read_text()) == ISF


def test_loadability_none_is_treated_as_usable(run_plugin: Any) -> None:
    """Unassessed is not a defect.

    A hand-built `PipelineResult` -- a test double, a third-party driver -- has
    none of the loadability checks behind it. Manufacturing a refusal from that
    silence would report a failure nothing measured.
    """
    rows = run_plugin(_result(loadability=None))
    assert rows[0] == "Ready to use with Volatility 3"
    assert not any("not usable" in row for row in rows)


# --- unusable profiles -----------------------------------------------------


def test_unusable_with_output_still_writes_but_says_so(
    run_plugin: Any, tmp_path: Path
) -> None:
    """The artifact survives; the claim of success does not.

    Writing is kept because an explicit ``--output`` is an artifact request and
    the unusable profile is what the with/without-HMM ablation measures type
    coverage from (the CLI's `_write_isf` records the same decision). What
    changes is that the row no longer calls it a success.
    """
    out = tmp_path / "broken.isf.json"
    rows = run_plugin(_result(loadability=UNLOADABLE), output=str(out))

    assert out.exists()
    assert json.loads(out.read_text()) == ISF
    assert rows[0] == "Extraction failed: the profile is not usable"
    assert rows[1] == (
        "Volatility 3 cannot load this profile: "
        "volatility3.LinuxKernelIntermedSymbols is BROKEN "
        "(22 required item(s) missing, first: type file: no definition)."
    )
    assert rows[2] == f"Written anyway for inspection: {out}"
    assert not any(row.startswith("ISF written to") for row in rows)
    assert "Ready to use with Volatility 3" not in rows


def test_unusable_without_output_writes_nothing(
    run_plugin: Any, tmp_path: Path
) -> None:
    rows = run_plugin(_result(loadability=UNLOADABLE))
    assert list(tmp_path.iterdir()) == []
    assert rows[0] == "Extraction failed: the profile is not usable"
    assert "ISF not written; re-run with --output to keep it for inspection" in rows


def test_unusable_still_reports_the_counts_beneath_the_verdict(
    run_plugin: Any,
) -> None:
    """The counts are facts and stay; the verdict above them is what stops a
    skim-reader taking them for a clean run."""
    rows = run_plugin(_result(loadability=UNLOADABLE))
    assert rows[-2:] == ["Symbols: 3", "Kernel: 6.14.0-37-generic"]


def test_malformed_document_reason_is_reported(run_plugin: Any) -> None:
    """The other half of `Vol3Loadability.reason`: an invalid ISF document.

    It has a different fix from a broken gate -- generator bug versus missing
    type -- so the prose that tells them apart has to reach the user.
    """
    unloadable = Vol3Loadability(
        document_valid=False,
        document_errors=("'symbols' is a required property",),
        broken_gates=(),
    )
    rows = run_plugin(_result(loadability=unloadable))
    assert "'symbols' is a required property" in rows[1]


# --- errors ----------------------------------------------------------------


def test_success_branch_surfaces_recorded_errors(run_plugin: Any) -> None:
    """`success=True` with a non-empty `errors` is a real pipeline state.

    `Pipeline._record_validation` appends ISF validation failures to `errors`
    and the emitting leg sets `success` afterwards regardless, so these used to
    be dropped on exactly the runs that needed them.
    """
    rows = run_plugin(_result(errors=["Validation: symbol init_task has no type"]))
    assert "Error: Validation: symbol init_task has no type" in rows


def test_failed_run_reports_errors_only(run_plugin: Any) -> None:
    """Unchanged behaviour for `success is False`."""
    rows = run_plugin(
        _result(success=False, isf={}, errors=["No BTF found", "No kallsyms found"])
    )
    assert rows == ["Error: No BTF found", "Error: No kallsyms found"]


def test_missing_dump_path_reports_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unchanged behaviour: no file layer under the primary layer.

    Asserts the column name too -- this is the one return that keeps a
    ``Status`` column, and a consumer that grew to expect it should be told by
    a failing test if that ever changes.
    """

    def _explode(self: Pipeline, dump: Path, config: object) -> PipelineResult:
        raise AssertionError("pipeline must not run without a dump path")

    monkeypatch.setattr(Pipeline, "run", _explode, raising=True)
    grid = _make_plugin(with_file_layer=False).run()
    assert [column.name for column in grid.columns] == ["Status"]
    assert _rows(grid) == ["Error: could not determine dump path"]


# --- output contract -------------------------------------------------------


def test_report_grid_keeps_one_info_column(run_plugin: Any, monkeypatch: Any) -> None:
    """The column shape is the plugin's output contract for any consumer.

    Kept at one column deliberately (see `_INFO_COLUMN`): the verdict is
    carried by row order and wording instead, so no consumer's column handling
    breaks.
    """
    monkeypatch.setattr(Pipeline, "run", lambda self, dump, config: _result())
    grid = _make_plugin().run()
    assert [column.name for column in grid.columns] == ["Info"]


def test_dump_path_is_taken_from_the_file_layer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ``file://`` prefix is stripped before the pipeline sees the path."""
    seen: list[Path] = []

    def _capture(self: Pipeline, dump: Path, config: object) -> PipelineResult:
        seen.append(dump)
        return _result()

    monkeypatch.setattr(Pipeline, "run", _capture, raising=True)
    _make_plugin().run()
    assert seen == [Path("/dumps/ubuntu-22.04.lime")]


# --- the verdict predicate -------------------------------------------------


@pytest.mark.parametrize(
    ("loadability", "expected"),
    [
        (None, None),
        (LOADABLE, None),
        (UNLOADABLE, UNLOADABLE),
    ],
)
def test_blocking_verdict(
    loadability: Vol3Loadability | None, expected: Vol3Loadability | None
) -> None:
    assert plugin_mod._blocking_verdict(loadability) is expected


def test_output_requirement_is_optional() -> None:
    """``--output`` staying optional is what keeps the unwritten branch live.

    If it ever gained a default path, "ISF generated (use --output to save)"
    and the unusable profile's "not written" row would both become unreachable
    while still looking correct in the source.
    """
    by_name = {req.name: req for req in plugin_mod.Extract.get_requirements()}
    assert set(by_name) == {"primary", "output"}
    assert by_name["output"].optional
    assert by_name["output"].default is None
