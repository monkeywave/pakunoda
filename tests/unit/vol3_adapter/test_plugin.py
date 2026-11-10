"""Tests for the Volatility 3 ``Extract`` plugin's reporting.

The defect these pin down: `Extract.run` branched on
``result.success and result.isf_json`` and, on that branch, reported the
profile as clean -- counts, kernel version, "ISF written to ..." -- while
looking at neither `PipelineResult.errors` (non-empty there whenever
`pipeline_stages.emit._record_validation` recorded an ISF validation failure) nor
`PipelineResult.loadability` (which is the only field that says whether
Volatility can load the thing at all). So the plugin could announce
``ISF written to /path, Types: 26, Symbols: 108075`` about a profile Volatility
refuses to construct a symbol table from.

Two later defects are pinned here as well. The plugin built a bare
`PakunodaConfig()`, so a user inside Volatility could not pick an architecture,
force the no-BTF path, turn on research mode or bypass the viability pre-flight
-- most of the tool was unreachable from the plugin. And a failing run with an
empty `PipelineResult.errors` produced a grid with zero rows, which renders as
an empty table: indistinguishable from a run that worked and had nothing to say.

Every assertion here is on the rows the returned `TreeGrid` actually yields,
not on plugin internals: the rows are what the user reads, and the rows are
what was lying.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.registry import list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.core.type_store import TypeStore
from pakunoda.pipeline import Pipeline, PipelineResult, Vol3Loadability
from pakunoda.pipeline_stages.result import BrokenGate
from pakunoda.research.registry import resolve_research_spec
from pakunoda.volatility3 import plugin as plugin_mod

if TYPE_CHECKING:
    from collections.abc import Sequence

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
    *,
    output: str | None = None,
    with_file_layer: bool = True,
    locations: Sequence[str | None] = (DUMP_LOCATION,),
    options: dict[str, Any] | None = None,
    layers: dict[str, _FakeLayer] | None = None,
) -> Any:
    """An `Extract` bypassing Volatility's constructor validation.

    `PluginInterface.__init__` calls `unsatisfied()`, which would demand a real
    translation layer over a real dump -- minutes of I/O for a test about
    strings. `ConfigurableInterface` reads exactly three attributes
    (`_context`, `_config_path`, `_config_cache`), so setting them directly
    gives a genuine plugin object driving the genuine `run()`.

    `locations` builds one dependency layer per entry, in order; a ``None``
    entry makes a layer with no ``location`` attribute at all, which is what a
    non-file layer in the stack looks like to `_dump_path`. `options` carries
    the parsed requirement values a real Volatility run would have put in the
    config, keyed by requirement name. `layers` replaces the built stack
    outright (it must name a ``"primary"`` layer), for stack shapes the
    one-level `locations` form cannot express.
    """
    plugin = plugin_mod.Extract.__new__(plugin_mod.Extract)
    plugin._context = _FakeContext(
        layers if layers is not None else _one_level_stack(locations, with_file_layer)
    )
    plugin._config_path = "plugins.Extract"
    # A plain dict stands in for Volatility's HierarchicalDict: `run()` does
    # one ``[]`` lookup and the rest through ``.get``, and both behave
    # identically on it.
    config: dict[str, Any] = {"primary": "primary"}
    if output is not None:
        config["output"] = output
    config.update(options or {})
    plugin._config_cache = config
    return plugin


def _one_level_stack(
    locations: Sequence[str | None], with_file_layer: bool
) -> dict[str, _FakeLayer]:
    """A ``primary`` layer over one dependency per entry of *locations*."""
    dep_names = tuple(f"base{index}" for index in range(len(locations)))
    layers = {"primary": _FakeLayer(dependencies=dep_names)}
    if with_file_layer:
        for name, location in zip(dep_names, locations, strict=True):
            layers[name] = _FakeLayer(location=location)
    return layers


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
    warnings: list[str] | None = None,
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
        warnings=warnings or [],
        loadability=loadability,
    )


@pytest.fixture
def run_plugin(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Return a callable that runs `Extract.run` against a canned result."""

    def _run(
        result: PipelineResult,
        *,
        output: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> list[str]:
        monkeypatch.setattr(Pipeline, "run", lambda self, dump, config: result, raising=True)
        return _rows(_make_plugin(output=output, options=options).run())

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


def test_unusable_with_output_still_writes_but_says_so(run_plugin: Any, tmp_path: Path) -> None:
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


def test_unusable_without_output_writes_nothing(run_plugin: Any, tmp_path: Path) -> None:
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

    `pipeline_stages.emit._record_validation` appends ISF validation failures to `errors`
    and the emitting leg sets `success` afterwards regardless, so these used to
    be dropped on exactly the runs that needed them.
    """
    rows = run_plugin(_result(errors=["Validation: symbol init_task has no type"]))
    assert "Error: Validation: symbol init_task has no type" in rows


def test_failed_run_leads_with_the_verdict_then_the_errors(run_plugin: Any) -> None:
    """The errors are unchanged; the header above them is new.

    It was added for the empty-`errors` case below -- a header is what makes
    that branch non-empty by construction -- but it earns its place here too:
    the rows used to open with a bare ``Error: No BTF found``, which reads as a
    warning about one step rather than as the outcome of the run. The wording
    is `cli._echo_extraction_failure`'s, which prints "Extraction failed:"
    above the same list.
    """
    rows = run_plugin(_result(success=False, isf={}, errors=["No BTF found", "No kallsyms found"]))
    assert rows == [
        "Extraction failed",
        "Error: No BTF found",
        "Error: No kallsyms found",
    ]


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


def _requirements() -> dict[str, Any]:
    return {req.name: req for req in plugin_mod.Extract.get_requirements()}


def test_output_requirement_is_optional() -> None:
    """``--output`` staying optional is what keeps the unwritten branch live.

    If it ever gained a default path, "ISF generated (use --output to save)"
    and the unusable profile's "not written" row would both become unreachable
    while still looking correct in the source.
    """
    by_name = _requirements()
    assert by_name["output"].optional
    assert by_name["output"].default is None


# --- the requirement surface -----------------------------------------------


#: What `pakunoda extract` offers, spelled the way it spells it. A name here
#: that is not a CLI flag -- or a CLI flag that never reaches this set -- is the
#: two front ends diverging, which is the whole thing this test exists to catch.
_EXPECTED_REQUIREMENTS = {
    "primary",
    "output",
    "arch",
    "research",
    "no_btf",
    "allow_unvalidated_profile",
    "no_donor",
    "offline",
    "skip_viability_check",
}


def test_requirement_surface_mirrors_the_cli() -> None:
    assert set(_requirements()) == _EXPECTED_REQUIREMENTS


def test_verify_data_symbol_recovery_is_not_exposed() -> None:
    """A `PakunodaConfig` field deliberately left off the plugin's surface.

    `cli.py` does not expose it either: its only caller is
    `experiments/socket_symbol_gate.py`, which sets it to force the
    memory-content recoveries to run on dumps whose kallsyms already answers so
    the two halves can be compared. That is a reproduction harness talking to a
    library. Putting it in front of Volatility users would offer a knob the
    tool's own CLI does not.
    """
    assert "verify_data_symbol_recovery" not in _requirements()


def test_force_recovery_is_not_exposed() -> None:
    """``extract --force-recovery`` is CLI-only for now: a plugin run keeps
    every recovery gate at its default, and an unset argv still parses to the
    library default config (no tier forced)."""
    assert not {"force_recovery", "force_recovery_tiers"} & set(_requirements())
    assert PakunodaConfig().force_recovery_tiers == frozenset()


def test_every_option_is_optional_and_defaults_to_the_library_value() -> None:
    """The invariant behind "setting nothing changes nothing".

    Each requirement's default is read from `PakunodaConfig` in the plugin
    rather than written out again, so this asserts that the reading is of the
    right field -- ``no_btf`` really does carry ``skip_btf``'s default, not
    some other flag's.
    """
    by_name = _requirements()
    defaults = PakunodaConfig()

    for name in _EXPECTED_REQUIREMENTS - {"primary"}:
        assert by_name[name].optional, f"{name} must not be required"

    assert by_name["arch"].default == defaults.arch
    assert by_name["no_btf"].default == defaults.skip_btf
    assert by_name["allow_unvalidated_profile"].default is defaults.allow_unvalidated_profile
    assert by_name["skip_viability_check"].default is defaults.skip_viability_check
    # `research_algorithms` defaults to an empty frozenset, which argparse
    # cannot carry as a default; `None` is how an absent list arrives and
    # `_research_algorithms` maps it back to that empty frozenset.
    assert by_name["research"].default is None
    assert defaults.research_algorithms == frozenset()


def test_arch_choices_come_from_the_registry() -> None:
    """Not a hardcoded list: a new `ArchDefinition` becomes selectable here the
    moment it is registered, exactly as it does for `pakunoda extract`, whose
    ``--arch`` builds its `click.Choice` from the same call."""
    assert _requirements()["arch"].choices == ["auto"] + list_archs()


# --- requirements reaching the config --------------------------------------


@pytest.fixture
def captured_config(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run the plugin with the given options and return the config it built."""

    def _capture(options: dict[str, Any] | None = None) -> PakunodaConfig:
        seen: list[PakunodaConfig] = []

        def _run(self: Pipeline, dump: Path, config: PakunodaConfig) -> PipelineResult:
            seen.append(config)
            return _result()

        monkeypatch.setattr(Pipeline, "run", _run, raising=True)
        _make_plugin(options=options).run()
        assert len(seen) == 1
        return seen[0]

    return _capture


def test_no_options_produces_the_library_default_config(captured_config: Any) -> None:
    """The compatibility guarantee for every existing invocation.

    Before the options existed, `run()` passed a literal `PakunodaConfig()`. An
    invocation that sets none of the new requirements must still produce
    exactly that -- equality over the whole dataclass, not over the five fields
    the plugin happens to touch, so a field wired up with the wrong default
    fails here rather than in a real extraction.
    """
    assert captured_config() == PakunodaConfig()


def test_config_defaults_survive_options_present_but_unset(
    captured_config: Any,
) -> None:
    """What a real Volatility run actually looks like.

    Volatility populates every optional requirement it parsed, so the config
    holds explicit ``None``/``False`` entries rather than nothing at all.
    ``None`` there means "no opinion" and must resolve to the library default,
    not to a falsy value cast into the field.
    """
    options = {"arch": None, "research": None, "output": None} | {
        flag.name: None for flag in plugin_mod._BOOLEAN_FLAGS
    }
    assert captured_config(options) == PakunodaConfig()


def test_empty_research_list_leaves_research_off(captured_config: Any) -> None:
    """The trap in `resolve_research_spec`, pinned.

    It reads an empty spec as "enable everything" (``stripped == ""`` returns
    every algorithm). Volatility's `ListRequirement` yields ``[]`` for an option
    nobody gave, so joining and forwarding blindly would have turned every
    default plugin run into a full research run.
    """
    config = captured_config({"research": []})
    assert config.research_algorithms == frozenset()
    assert not config.research_enabled


@pytest.mark.parametrize(
    ("requirement", "field"),
    [
        ("no_btf", "skip_btf"),
        ("allow_unvalidated_profile", "allow_unvalidated_profile"),
        ("skip_viability_check", "skip_viability_check"),
    ],
)
def test_boolean_flag_reaches_its_config_field(
    captured_config: Any, requirement: str, field: str
) -> None:
    """One flag moves one field and nothing else.

    The equality is against `dataclasses.replace` of the default rather than a
    single ``getattr``, so a flag wired to two fields -- or to the wrong one --
    is caught here.
    """
    assert captured_config({requirement: True}) == replace(PakunodaConfig(), **{field: True})


def test_arch_choice_reaches_the_config(captured_config: Any) -> None:
    assert captured_config({"arch": "aarch64"}) == replace(PakunodaConfig(), arch="aarch64")


def test_research_tokens_are_resolved_by_the_cli_parser(
    captured_config: Any,
) -> None:
    """``--research structural constellation`` arrives as a list of tokens.

    Resolved through the same `resolve_research_spec` the CLI's callback uses,
    so group aliases expand identically on both front ends.
    """
    config = captured_config({"research": ["structural", "constellation"]})
    assert config.research_algorithms == resolve_research_spec("structural,constellation")
    assert config.research_enabled


def test_research_accepts_a_single_comma_separated_string(
    captured_config: Any,
) -> None:
    """The other spelling: one token carrying the CLI's own spec grammar.

    ``all,-constellation`` is a single argv word, and a config file may set the
    requirement to a bare string rather than a list. Exclusions have to survive
    both.
    """
    config = captured_config({"research": "all,-constellation"})
    assert config.research_algorithms == resolve_research_spec("all,-constellation")
    assert "constellation" not in config.research_algorithms
    assert "pointer_oracle" in config.research_algorithms


def test_unknown_research_algorithm_is_reported_not_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A typo is a user error, not a traceback out of a Volatility plugin.

    The message names the flag, the way Click's "Invalid value for
    '--research'" does, and the pipeline never starts.
    """

    def _explode(self: Pipeline, dump: Path, config: object) -> PipelineResult:
        raise AssertionError("pipeline must not run on an unparsable option")

    monkeypatch.setattr(Pipeline, "run", _explode, raising=True)
    grid = _make_plugin(options={"research": ["strucutral"]}).run()

    assert [column.name for column in grid.columns] == ["Status"]
    rows = _rows(grid)
    assert len(rows) == 1
    assert rows[0].startswith("Error: invalid --research value 'strucutral'")


def test_research_algorithms_helper_maps_absent_to_off() -> None:
    assert plugin_mod._research_algorithms(None) == frozenset()
    assert plugin_mod._research_algorithms([]) == frozenset()
    assert plugin_mod._research_algorithms(["  "]) == frozenset()


# --- the dump location ------------------------------------------------------


@pytest.fixture
def captured_dump_path(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run the plugin over the given layer locations, return the path scanned.

    Keyword arguments go to `_make_plugin`, so ``layers=`` drives a whole stack.
    """

    def _capture(locations: Sequence[str | None] = (DUMP_LOCATION,), **plugin_kwargs: Any) -> Path:
        seen: list[Path] = []

        def _run(self: Pipeline, dump: Path, config: object) -> PipelineResult:
            seen.append(dump)
            return _result()

        monkeypatch.setattr(Pipeline, "run", _run, raising=True)
        _make_plugin(locations=locations, **plugin_kwargs).run()
        assert len(seen) == 1
        return seen[0]

    return _capture


def test_percent_encoded_location_is_decoded(captured_dump_path: Any) -> None:
    """The defect ``.replace("file://", "")`` had.

    Volatility builds a `FileLayer`'s ``location`` with `Path.as_uri`, which
    percent-encodes, so a dump whose name contains a space arrived as
    ``file:///dumps/my%20dump.lime``. Stripping the scheme left the literal
    ``%20`` and the run then failed against a file that does not exist, naming
    a path the user can see is nearly right. The decoding contract itself is
    tested in `test_location.py`; this asserts the plugin uses it.
    """
    assert captured_dump_path(("file:///dumps/my%20dump.lime",)) == Path("/dumps/my dump.lime")


def test_non_local_location_is_declined(monkeypatch: pytest.MonkeyPatch) -> None:
    """A location this process cannot open folds into "could not determine".

    Not a row of its own: "no file layer at all" and "the file layer names
    something unopenable" differ in cause but not in remedy -- there is no local
    dump to scan and the user has to point Volatility at one.
    `dump_path_from_location` logs which location it declined, so the detail is
    not lost.
    """

    def _explode(self: Pipeline, dump: Path, config: object) -> PipelineResult:
        raise AssertionError("pipeline must not run without a local dump")

    monkeypatch.setattr(Pipeline, "run", _explode, raising=True)
    grid = _make_plugin(locations=("http://example.invalid/dump.lime",)).run()

    assert [column.name for column in grid.columns] == ["Status"]
    assert _rows(grid) == ["Error: could not determine dump path"]


def test_a_declined_dependency_does_not_hide_the_file_layer(
    captured_dump_path: Any,
) -> None:
    """Every dependency is tried, not just the first one carrying a location.

    The old loop returned on the first dependency with a ``location`` attribute
    whatever it said, so one non-file layer in the stack made the real file
    layer beneath it unreachable. ``None`` here is a dependency with no
    ``location`` at all -- the third shape the walk has to survive.
    """
    path = captured_dump_path((None, "http://example.invalid/dump.lime", DUMP_LOCATION))
    assert path == Path("/dumps/ubuntu-22.04.lime")


def _bare_file_layer(location: str) -> dict[str, _FakeLayer]:
    """A dependency-less ``primary`` that *is* the file layer."""
    return {"primary": _FakeLayer(location=location)}


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("file:///dumps/memdump.img", Path("/dumps/memdump.img")),
        (
            "file:///dumps/temp_extract_dir%202/memdump.img",
            Path("/dumps/temp_extract_dir 2/memdump.img"),
        ),
    ],
    ids=["bare-primary", "url-decoded"],
)
def test_bare_file_layer_as_primary_is_the_dump(
    captured_dump_path: Any, location: str, expected: Path
) -> None:
    """DOC-F1: a raw ``--single-location`` image with nothing stacked on it.

    Measured on `victoria-v8.memdump.img` (i386, no ISF): `LayerStacker`
    logs "Stacked layers: ['FileLayer']" and makes that `FileLayer` the
    ``primary`` layer. It has no dependencies, so a walk over dependencies
    alone found nothing and reported "could not determine dump path". Its
    location goes through the same decoder as a dependency's.
    """
    assert captured_dump_path(layers=_bare_file_layer(location)) == expected


def test_non_local_bare_file_layer_is_declined(monkeypatch: pytest.MonkeyPatch) -> None:
    """A primary layer naming another host still folds into the error row."""

    def _explode(self: Pipeline, dump: Path, config: object) -> PipelineResult:
        raise AssertionError("pipeline must not run without a local dump")

    monkeypatch.setattr(Pipeline, "run", _explode, raising=True)
    layers = _bare_file_layer("file://elsewhere/dumps/memdump.img")
    grid = _make_plugin(layers=layers).run()

    assert [column.name for column in grid.columns] == ["Status"]
    assert _rows(grid) == ["Error: could not determine dump path"]


def test_primary_location_does_not_shadow_a_dependency_when_declined(
    captured_dump_path: Any,
) -> None:
    """A declined primary location falls through to the file layer beneath it."""
    layers = {
        "primary": _FakeLayer(dependencies=("base0",), location="http://example.invalid/dump.lime"),
        "base0": _FakeLayer(location=DUMP_LOCATION),
    }
    assert captured_dump_path(layers=layers) == Path("/dumps/ubuntu-22.04.lime")


def test_file_layer_two_levels_below_primary_is_the_dump(captured_dump_path: Any) -> None:
    """A LiME image with a matching ISF: ``Intel32e`` -> `LimeLayer` -> `FileLayer`.

    Measured with Volatility 2.28.2 on `debian-10_4.19.0-27-amd64.lime`: the
    file layer is a dependency of the `LimeLayer`, not of ``primary``, so a
    walk one level deep reported "could not determine dump path".
    """
    layers = {
        "primary": _FakeLayer(dependencies=("memory_layer",)),
        "memory_layer": _FakeLayer(dependencies=("base_layer",)),
        "base_layer": _FakeLayer(location=DUMP_LOCATION),
    }
    assert captured_dump_path(layers=layers) == Path("/dumps/ubuntu-22.04.lime")


def test_layer_walk_is_depth_first_and_yields_each_layer_once() -> None:
    """Primary first, then each dependency's subtree in order; a shared layer once."""
    layers = {
        "primary": _FakeLayer(dependencies=("a", "b", "missing")),
        "a": _FakeLayer(dependencies=("shared",)),
        "b": _FakeLayer(dependencies=("shared",)),
        "shared": _FakeLayer(location=DUMP_LOCATION),
    }
    plugin = _make_plugin(layers=layers)
    expected = [layers[name] for name in ("primary", "a", "shared", "b")]
    assert plugin._layers_top_down("primary") == expected


# --- the grid is never empty ------------------------------------------------


def test_failure_without_errors_still_says_something(run_plugin: Any) -> None:
    """The zero-row grid, which reported a failure as silence.

    `_report_lines` returned ``[f"Error: {e}" for e in result.errors]`` on this
    branch, and Volatility renders an empty row list as an empty table -- so a
    failed extraction looked exactly like a successful one with nothing to
    report. Both rows here are load-bearing: the first answers "did it work",
    the second answers the follow-up it provokes.
    """
    rows = run_plugin(_result(success=False, isf={}, errors=[]))
    assert rows == ["Extraction failed", plugin_mod._NO_RECORDED_REASON]


def test_failure_grid_keeps_the_info_column(monkeypatch: pytest.MonkeyPatch) -> None:
    """The no-reason path is still a report on a run, so it is an ``Info``
    grid; ``Status`` is reserved for the two paths where nothing ran at all --
    no local dump, and options that do not parse."""
    result = _result(success=False, isf={}, errors=[])
    monkeypatch.setattr(Pipeline, "run", lambda self, dump, config: result)
    grid = _make_plugin().run()
    assert [column.name for column in grid.columns] == ["Info"]


@pytest.mark.parametrize(
    "result",
    [
        _result(),
        _result(loadability=UNLOADABLE),
        _result(success=False, isf={}, errors=[]),
        _result(success=False, isf={}, errors=["No BTF found"]),
        _result(success=False, isf={}, errors=[], warnings=["Donor profile used"]),
    ],
    ids=["loadable", "unloadable", "silent-failure", "failure", "warning-only"],
)
def test_no_path_produces_an_empty_grid(run_plugin: Any, result: PipelineResult) -> None:
    """The guarantee, over every branch `_report_lines` has."""
    assert run_plugin(result)


def test_warnings_are_surfaced_on_the_failure_path(run_plugin: Any) -> None:
    """`PipelineResult.warnings` reached the user through neither branch before.

    A run that fell back to a donor profile, or disagreed with itself about a
    symbol base, said so only in `warnings` -- which this plugin never read.
    The CLI has printed them all along (`cli._echo_extraction_failure`), errors
    first, which is the order kept here.
    """
    rows = run_plugin(
        _result(
            success=False,
            isf={},
            errors=["No BTF found"],
            warnings=["kallsyms token table looked truncated"],
        )
    )
    assert rows == [
        "Extraction failed",
        "Error: No BTF found",
        "Warning: kallsyms token table looked truncated",
    ]


def test_warnings_are_surfaced_beneath_a_successful_report(run_plugin: Any) -> None:
    rows = run_plugin(_result(warnings=["Donor profile selected: 6.14.0-36"]))
    assert rows == [
        "Ready to use with Volatility 3",
        "ISF generated (use --output to save)",
        "Types: 2",
        "Symbols: 3",
        "Kernel: 6.14.0-37-generic",
        "Warning: Donor profile selected: 6.14.0-36",
    ]


# --- the flags a user actually types ----------------------------------------


def _parse_argv(argv: list[str]) -> dict[str, Any]:
    """Push argv through Volatility's own requirement-to-argparse bridge.

    `CommandLine.populate_requirements_argparse` is what turns a requirement
    into a flag, and it renders the name as ``"--" + name.replace("_", "-")``.
    Driving the real bridge is the only way to assert the spelling a user types
    -- ``--no-btf``, not ``--skip-btf`` -- rather than the internal name, and it
    also proves the requirement objects are ones the bridge can render at all
    (it silently skips types it does not understand).
    """
    import argparse

    from volatility3.cli import CommandLine

    parser = argparse.ArgumentParser(prog="vol.py plugin.Extract")
    CommandLine.populate_requirements_argparse(
        CommandLine.__new__(CommandLine), parser, plugin_mod.Extract
    )
    return vars(parser.parse_args(argv))


def test_argv_spellings_are_the_cli_flag_names() -> None:
    """Measured 2026-08-26 against the volatility3 2.27.0 in env/.

    ``skip_btf`` is spelled ``--no-btf`` because that is what
    `pakunoda extract` calls it; a user should not have to learn a second name
    for one switch when moving between the front ends.
    """
    parsed = _parse_argv(
        ["--arch", "aarch64", "--no-btf", "--research", "structural", "constellation"]
    )
    assert plugin_mod._pakunoda_config(parsed) == replace(
        PakunodaConfig(),
        arch="aarch64",
        skip_btf=True,
        research_algorithms=resolve_research_spec("structural,constellation"),
    )


def test_empty_argv_parses_to_the_library_default_config() -> None:
    """The same guarantee as `test_no_options_produces_the_library_default_config`,
    one layer down: it is argparse, not the plugin, that decides what an unset
    optional flag looks like (``None`` for a list, ``False`` for a
    ``store_true``), and both spellings have to land on the dataclass default."""
    assert plugin_mod._pakunoda_config(_parse_argv([])) == PakunodaConfig()


def test_config_is_read_from_a_real_hierarchical_dict() -> None:
    """The fixtures above stand a plain dict in for `self.config`; this checks
    the stand-in is honest.

    `HierarchicalDict.get` returns ``None`` for an absent key rather than
    raising -- measured 2026-08-26 against the volatility3 2.27.0 in env/ --
    which is the behaviour `_flag_value` reads as "no opinion".
    """
    from volatility3.framework.interfaces.configuration import HierarchicalDict

    config = HierarchicalDict()
    assert plugin_mod._pakunoda_config(config) == PakunodaConfig()

    config["arch"] = "aarch64"
    config["no_btf"] = True
    assert plugin_mod._pakunoda_config(config) == replace(
        PakunodaConfig(), arch="aarch64", skip_btf=True
    )
