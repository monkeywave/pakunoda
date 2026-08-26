"""Tests for `pakunoda.volatility3.automagic`.

The behaviour under test is a refusal: `PakunodaAutomagic` must not contribute
a profile Volatility 3 cannot load, and must not leave one behind in
Volatility's symbol store where a later run could pick it up.

Everything here drives the real `PakunodaAutomagic` against a real
`volatility3.framework.contexts.Context`; only `Pipeline.run` is replaced,
because the thing being tested is what the adapter does with a
`PipelineResult`, not how one is produced. Running the real pipeline would need
a memory dump and minutes per case.

Two safety properties are asserted in every test by the autouse
`real_symbol_cache_untouched` fixture: `Path.home` is redirected into
`tmp_path`, and the *actual* ~/.cache/volatility3/symbols tree is snapshotted
before and after. A test that writes into the developer's real Volatility
symbol store fails here rather than being discovered later as a mysteriously
poisoned banner cache.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.pipeline import BrokenGate, PipelineResult, Vol3Loadability
from pakunoda.volatility3 import automagic as automagic_module

pytestmark = pytest.mark.skipif(
    not automagic_module.HAS_VOLATILITY,
    reason="volatility3 is an optional dependency and is not installed",
)

#: Resolved at import time, i.e. before any test redirects `Path.home`, so it
#: names the developer's genuine cache rather than a tmp_path stand-in.
REAL_SYMBOL_CACHE = Path.home() / ".cache" / "volatility3" / "symbols"

BANNER = b"Linux version 6.14.0-37-generic (buildd@lcy02) #37-Ubuntu\n"
ISF_DOCUMENT: dict[str, Any] = {
    "metadata": {"producer": {"name": "pakunoda"}},
    "base_types": {},
    "user_types": {},
    "symbols": {},
    "enums": {},
}

INJECTED_CLASS = "volatility3.framework.symbols.linux.LinuxKernelIntermedSymbols"
CONFIG_PATH = "plugins.PsList.kernel"


def _expected_cache_name() -> str:
    """The banner-keyed filename `_cache_isf` derives for `BANNER`."""
    return f"{hashlib.sha256(BANNER).hexdigest()[:16]}-x86_64.json"


def _snapshot(root: Path) -> object:
    """A comparable description of every ISF under `root`, or None if absent."""
    if not root.exists():
        return None
    return sorted(
        (str(p.relative_to(root)), p.stat().st_size, p.stat().st_mtime_ns)
        for p in root.rglob("*")
        if p.is_file()
    )


@pytest.fixture(autouse=True)
def real_symbol_cache_untouched() -> Any:
    """Fail the test if it wrote anything into the real Volatility cache."""
    before = _snapshot(REAL_SYMBOL_CACHE)
    yield
    assert _snapshot(REAL_SYMBOL_CACHE) == before, (
        f"a test modified the real Volatility symbol store at {REAL_SYMBOL_CACHE}"
    )


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Redirect `Path.home()` into `tmp_path` and return that home."""
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    return tmp_path


def _cache_dir(home: Path) -> Path:
    """Where `_cache_isf` writes, given a home directory."""
    return home / ".cache" / "volatility3" / "symbols" / "pakunoda"


def _loadable() -> Vol3Loadability:
    return Vol3Loadability(document_valid=True, document_errors=(), broken_gates=())


def _broken_gate() -> Vol3Loadability:
    return Vol3Loadability(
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


def _invalid_document() -> Vol3Loadability:
    return Vol3Loadability(
        document_valid=False,
        document_errors=("'symbols' is a required property",),
        broken_gates=(),
    )


#: Distinguishes "caller said nothing about isf_json" from "caller said None".
#: `None` is a value under test -- a success flag with no document behind it --
#: so it cannot double as the default.
_UNSET = object()


def _result(
    loadability: Vol3Loadability | None,
    *,
    success: bool = True,
    isf_json: Any = _UNSET,
    type_store: Any = None,
) -> PipelineResult:
    """A PipelineResult shaped like a real emitting leg's output."""
    return PipelineResult(
        success=success,
        isf_json=ISF_DOCUMENT if isf_json is _UNSET else isf_json,
        architecture=X86_64Arch(),
        banner_bytes=BANNER,
        kernel_version="6.14.0-37-generic",
        type_store=type_store,
        errors=[] if success else ["no BTF found", "no kallsyms found"],
        loadability=loadability,
    )


def _run(
    monkeypatch: pytest.MonkeyPatch,
    result: PipelineResult,
) -> tuple[Any, Any, list[object]]:
    """Drive `_try_extract` over `result`; return (context, requirement, ret)."""
    from volatility3.framework import contexts

    monkeypatch.setattr(
        "pakunoda.pipeline.Pipeline.run",
        lambda self, dump_path, config=None: result,
    )
    context = contexts.Context()
    magic = automagic_module.PakunodaAutomagic(
        context, "automagic.PakunodaAutomagic"
    )
    requirement = MagicMock(name="SymbolTableRequirement")
    returned = magic._try_extract(
        context, CONFIG_PATH, requirement, Path("/nonexistent/dump.lime")
    )
    return context, requirement, returned


def _assert_refused(
    home: Path,
    context: Any,
    requirement: Any,
    returned: list[object],
) -> None:
    """No cache file, no injected class, no construct, nothing contributed."""
    assert not _cache_dir(home).exists()
    # Stronger than checking the leaf: `_cache_isf` calls mkdir(parents=True),
    # so a refusal that ran too late would leave the whole chain behind even
    # with no JSON in it.
    assert not (home / ".cache").exists()
    assert context.config.get(f"{CONFIG_PATH}.class") is None
    assert context.config.get(f"{CONFIG_PATH}.isf_url") is None
    requirement.construct.assert_not_called()
    assert returned == []


class TestBlockingVerdict:
    """`_blocking_verdict` maps a loadability to "refuse" or "proceed"."""

    def test_unassessed_is_treated_as_usable(self) -> None:
        # Not assessed is not the same as unusable: a hand-built PipelineResult
        # carries no evidence either way, and inventing a failure from silence
        # is the error this predicate exists to avoid.
        assert automagic_module._blocking_verdict(None) is None

    def test_loadable_verdict_does_not_block(self) -> None:
        assert automagic_module._blocking_verdict(_loadable()) is None

    def test_broken_gate_blocks_and_returns_the_verdict(self) -> None:
        verdict = _broken_gate()
        # The verdict itself comes back, not True, so the caller can log
        # `reason` without re-testing for None.
        assert automagic_module._blocking_verdict(verdict) is verdict

    def test_invalid_document_blocks(self) -> None:
        verdict = _invalid_document()
        assert automagic_module._blocking_verdict(verdict) is verdict


class TestLoadableProfileIsContributed:
    """The unchanged happy path: cache, inject, construct."""

    def test_writes_cache_injects_class_and_constructs(
        self, fake_home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        context, requirement, returned = _run(monkeypatch, _result(_loadable()))

        cache_path = _cache_dir(fake_home) / _expected_cache_name()
        assert cache_path.is_file()
        with open(cache_path) as handle:
            assert json.load(handle) == ISF_DOCUMENT

        assert context.config[f"{CONFIG_PATH}.class"] == INJECTED_CLASS
        assert context.config[f"{CONFIG_PATH}.isf_url"] == cache_path.as_uri()
        requirement.construct.assert_called_once_with(context, CONFIG_PATH)
        assert returned == []

    def test_unassessed_loadability_is_contributed(
        self, fake_home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # `loadability is None` means nobody looked. Refusing here would break
        # every caller that builds a PipelineResult by hand.
        context, requirement, returned = _run(monkeypatch, _result(None))

        assert (_cache_dir(fake_home) / _expected_cache_name()).is_file()
        assert context.config[f"{CONFIG_PATH}.class"] == INJECTED_CLASS
        requirement.construct.assert_called_once_with(context, CONFIG_PATH)
        assert returned == []

    def test_text_symbol_becomes_symbol_mask(
        self, fake_home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = SimpleNamespace(symbols={"_text": {"address": 0xFFFFFFFF81000000}})
        context, _, _ = _run(
            monkeypatch, _result(_loadable(), type_store=store)
        )

        assert context.config[f"{CONFIG_PATH}.symbol_mask"] == 0xFFFFFFFF81000000

    def test_construct_failure_is_logged_not_raised(
        self,
        fake_home: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # A residual failure the static loadability judgement cannot model --
        # this is the case the surviving try/except around `construct` covers.
        from volatility3.framework import contexts

        monkeypatch.setattr(
            "pakunoda.pipeline.Pipeline.run",
            lambda self, dump_path, config=None: _result(_loadable()),
        )
        context = contexts.Context()
        magic = automagic_module.PakunodaAutomagic(
            context, "automagic.PakunodaAutomagic"
        )
        requirement = MagicMock(name="SymbolTableRequirement")
        requirement.construct.side_effect = ValueError("symbol table refused")

        with caplog.at_level(logging.ERROR, logger=automagic_module.__name__):
            returned = magic._try_extract(
                context, CONFIG_PATH, requirement, Path("/nonexistent/dump.lime")
            )

        assert returned == []
        assert "Failed to construct symbol table" in caplog.text


class TestUnloadableProfileIsRefused:
    """The defect this module was changed to fix."""

    def test_broken_gate_writes_nothing_and_injects_nothing(
        self,
        fake_home: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            context, requirement, returned = _run(
                monkeypatch, _result(_broken_gate())
            )

        _assert_refused(fake_home, context, requirement, returned)
        # The reason is the whole finding: it names the contract, the count and
        # the first gap, so the log line alone diagnoses the run.
        assert "Volatility 3 cannot load this profile" in caplog.text
        assert "volatility3.LinuxKernelIntermedSymbols is BROKEN" in caplog.text
        assert "22 required item(s) missing" in caplog.text
        assert "type file: no definition" in caplog.text

    def test_refusal_is_logged_at_warning(
        self,
        fake_home: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger=automagic_module.__name__):
            _run(monkeypatch, _result(_broken_gate()))

        refusals = [
            record
            for record in caplog.records
            if "cannot load this profile" in record.getMessage()
        ]
        assert [record.levelno for record in refusals] == [logging.WARNING]

    def test_invalid_document_writes_nothing_and_injects_nothing(
        self,
        fake_home: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            context, requirement, returned = _run(
                monkeypatch, _result(_invalid_document())
            )

        _assert_refused(fake_home, context, requirement, returned)
        assert "the ISF document fails validation" in caplog.text
        assert "'symbols' is a required property" in caplog.text


class TestFailedExtractionIsUnchanged:
    """The pre-existing gate keeps its behaviour."""

    def test_unsuccessful_run_reports_errors_and_contributes_nothing(
        self,
        fake_home: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            context, requirement, returned = _run(
                monkeypatch, _result(None, success=False, isf_json=None)
            )

        _assert_refused(fake_home, context, requirement, returned)
        assert "Pakunoda extraction failed" in caplog.text
        assert "no BTF found" in caplog.text

    def test_success_without_isf_contributes_nothing(
        self, fake_home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # `success=True` with no document should not reach the cache write:
        # `json.dump(None, ...)` would create a file holding the text "null".
        context, requirement, returned = _run(
            monkeypatch, _result(_loadable(), isf_json=None)
        )

        _assert_refused(fake_home, context, requirement, returned)


class TestCallGuards:
    """`__call__` decides whether to look at the dump at all.

    Kept separate from the `_try_extract` tests because these exercise the
    Volatility-facing half: requirement filtering, layer discovery, and the
    blanket exception handler that keeps a pakunoda failure from surfacing as a
    stack trace in vol.py's output.
    """

    @staticmethod
    def _magic(context: Any) -> Any:
        return automagic_module.PakunodaAutomagic(
            context, "automagic.PakunodaAutomagic"
        )

    @staticmethod
    def _unsatisfied_symbol_requirement() -> Any:
        from volatility3.framework.configuration import requirements

        requirement = MagicMock(spec=requirements.SymbolTableRequirement)
        requirement.unsatisfied.return_value = {"kernel": "unsatisfied"}
        return requirement

    def test_ignores_requirements_that_are_not_symbol_tables(self) -> None:
        from volatility3.framework import contexts

        context = contexts.Context()
        # A TranslationLayerRequirement reaches this automagic too; only symbol
        # tables are ours to fill.
        assert self._magic(context)(context, CONFIG_PATH, MagicMock()) == []

    def test_ignores_already_satisfied_symbol_requirement(self) -> None:
        from volatility3.framework import contexts

        context = contexts.Context()
        requirement = self._unsatisfied_symbol_requirement()
        requirement.unsatisfied.return_value = {}

        assert self._magic(context)(context, CONFIG_PATH, requirement) == []

    def test_no_layer_requirement_means_no_extraction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from volatility3.framework import contexts

        context = contexts.Context()
        magic = self._magic(context)
        monkeypatch.setattr(magic, "find_requirements", lambda *a, **kw: [])
        extract = MagicMock()
        monkeypatch.setattr(magic, "_try_extract", extract)

        assert magic(context, CONFIG_PATH, self._unsatisfied_symbol_requirement()) == []
        extract.assert_not_called()

    def test_delegates_with_the_backing_files_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The physical layer's `location` is a file:// URL; the pipeline needs
        # the plain path.
        physical = SimpleNamespace(location="file:///dumps/x86_64.lime")
        virtual = SimpleNamespace(dependencies=["physical"])
        layers = {"virtual": virtual, "physical": physical}
        context = SimpleNamespace(layers=SimpleNamespace(get=layers.get))
        magic = self._magic(context)
        monkeypatch.setattr(magic, "find_requirements", lambda *a, **kw: ["virtual"])
        extract = MagicMock(return_value=[])
        monkeypatch.setattr(magic, "_try_extract", extract)

        requirement = self._unsatisfied_symbol_requirement()
        assert magic(context, CONFIG_PATH, requirement) == []
        extract.assert_called_once_with(
            context, CONFIG_PATH, requirement, Path("/dumps/x86_64.lime")
        )

    def test_layer_without_a_backing_file_is_skipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # `None` for a named dependency, and a dependency with no `location`:
        # neither yields a dump path, so nothing is extracted.
        virtual = SimpleNamespace(dependencies=["gone", "locationless"])
        layers = {"virtual": virtual, "locationless": SimpleNamespace()}
        context = SimpleNamespace(layers=SimpleNamespace(get=layers.get))
        magic = self._magic(context)
        monkeypatch.setattr(
            magic, "find_requirements", lambda *a, **kw: ["missing", "virtual"]
        )
        extract = MagicMock()
        monkeypatch.setattr(magic, "_try_extract", extract)

        assert magic(context, CONFIG_PATH, self._unsatisfied_symbol_requirement()) == []
        extract.assert_not_called()

    def test_failure_is_logged_and_contributes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # This is the blanket `except Exception` in `__call__`. Volatility's
        # runner would otherwise collect the traceback and print it on a run
        # the user never asked pakunoda to join.
        from volatility3.framework import contexts

        context = contexts.Context()
        magic = self._magic(context)

        def explode(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("layer enumeration blew up")

        monkeypatch.setattr(magic, "find_requirements", explode)

        with caplog.at_level(logging.ERROR, logger=automagic_module.__name__):
            returned = magic(
                context, CONFIG_PATH, self._unsatisfied_symbol_requirement()
            )

        assert returned == []
        assert "PakunodaAutomagic failed" in caplog.text
        assert "layer enumeration blew up" in caplog.text


class TestDumpPathDecoding:
    """`__call__` turns a layer `location` into a path via the shared decoder.

    These drive the real loop in `__call__`, but with `find_requirements`
    monkeypatched -- which is load-bearing, not stylistic. The unpatched call a
    few lines above the decoding is defective (roadmap R100: it omits an
    argument and raises `TypeError` into the blanket handler), so a test that
    let the real one run would never reach the decoding at all and would pass
    while asserting nothing. `test_r100_keeps_the_real_call_unreachable` below
    pins that, so the day R100 is fixed this rationale is re-read rather than
    silently inherited.

    `_try_extract` is a MagicMock throughout: the path it is handed IS the
    behaviour under test, and running the real one would need a dump.
    """

    @staticmethod
    def _drive(
        monkeypatch: pytest.MonkeyPatch,
        dependencies: list[str],
        layers: dict[str, Any],
    ) -> tuple[Any, Any, Any]:
        """Run `__call__` over a fake layer stack.

        Returns (context, requirement, _try_extract) -- the three values an
        assertion on the delegation needs.
        """
        all_layers: dict[str, Any] = {
            "virtual": SimpleNamespace(dependencies=dependencies), **layers,
        }
        context = SimpleNamespace(layers=SimpleNamespace(get=all_layers.get))
        magic = automagic_module.PakunodaAutomagic(
            context, "automagic.PakunodaAutomagic"
        )
        monkeypatch.setattr(magic, "find_requirements", lambda *a, **kw: ["virtual"])
        extract = MagicMock(return_value=[])
        monkeypatch.setattr(magic, "_try_extract", extract)

        requirement = TestCallGuards._unsatisfied_symbol_requirement()
        assert magic(context, CONFIG_PATH, requirement) == []
        return context, requirement, extract

    def test_a_percent_encoded_location_resolves_to_the_real_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The reported defect: a space in the dump path.

        Volatility builds `location` with `Path.as_uri()`, so the space arrives
        as `%20`. The old `.replace("file://", "")` handed the pipeline
        `/dumps/my%20dump.lime`, a file that does not exist.
        """
        dump = Path("/dumps/my dump.lime")
        context, requirement, extract = self._drive(
            monkeypatch,
            ["physical"],
            {"physical": SimpleNamespace(location=dump.as_uri())},
        )

        extract.assert_called_once_with(context, CONFIG_PATH, requirement, dump)
        # Spelled out separately because it is the exact residue the old
        # implementation left behind, and an equality assertion alone would not
        # say so to a reader.
        assert "%" not in str(extract.call_args.args[3])

    def test_a_remote_location_is_declined_without_extracting(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An `http://` layer names no file this process can scan."""
        with caplog.at_level(logging.WARNING):
            _, _, extract = self._drive(
                monkeypatch,
                ["remote"],
                {"remote": SimpleNamespace(location="http://example.com/dump.lime")},
            )

        extract.assert_not_called()
        assert "not a local file" in caplog.text

    def test_a_foreign_host_location_is_declined_without_extracting(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Scanning a same-named local file would be worse than declining."""
        with caplog.at_level(logging.WARNING):
            _, _, extract = self._drive(
                monkeypatch,
                ["elsewhere"],
                {"elsewhere": SimpleNamespace(location="file://otherhost/d/x.lime")},
            )

        extract.assert_not_called()
        assert "not this machine" in caplog.text

    def test_a_declined_dependency_does_not_hide_a_later_local_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The control-flow decision: `None` continues the search, not ends it.

        Measured against the volatility3 2.27.0 in env/: `Intel.dependencies`
        is `[self._base_layer] + self._swap_layers`
        (framework/layers/intel.py:403-406), so a swap layer sits in the same
        list as the memory image. Returning on the first undecodable location
        would drop pakunoda out of a run whose real dump is the next entry.
        """
        dump = Path("/dumps/x86_64.lime")
        context, requirement, extract = self._drive(
            monkeypatch,
            ["remote_swap", "physical"],
            {
                "remote_swap": SimpleNamespace(location="http://example.com/swap"),
                "physical": SimpleNamespace(location=dump.as_uri()),
            },
        )

        extract.assert_called_once_with(context, CONFIG_PATH, requirement, dump)

    def test_a_bare_path_location_is_passed_through_undecoded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A location with no scheme is a filename, and may hold a literal %."""
        _, _, extract = self._drive(
            monkeypatch,
            ["physical"],
            {"physical": SimpleNamespace(location="/dumps/literal%20name.lime")},
        )

        assert extract.call_args.args[3] == Path("/dumps/literal%20name.lime")

    def test_r100_keeps_the_real_call_unreachable(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Why every test above must monkeypatch `find_requirements`.

        `find_requirements` is called with the requirement-type tuple in the
        `requirement_root` position, so the real call raises `TypeError` before
        any layer is inspected and the blanket handler swallows it. This is
        deliberately NOT fixed here -- it needs a Volatility-over-dump run to
        verify -- but it is pinned, so that a test which merely calls
        `__call__` cannot pass by never running the code it claims to test.

        When R100 is fixed this test fails, which is the intended prompt to
        revisit the monkeypatching above.
        """
        from volatility3.framework import contexts

        context = contexts.Context()
        magic = automagic_module.PakunodaAutomagic(
            context, "automagic.PakunodaAutomagic"
        )

        with caplog.at_level(logging.ERROR, logger=automagic_module.__name__):
            returned = magic(
                context,
                CONFIG_PATH,
                TestCallGuards._unsatisfied_symbol_requirement(),
            )

        assert returned == []
        assert "PakunodaAutomagic failed" in caplog.text
        assert "find_requirements()" in caplog.text
        assert "requirement_type" in caplog.text
