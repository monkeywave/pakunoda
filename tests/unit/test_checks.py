"""Tests for the public validation-check extension point."""

from __future__ import annotations

import ast
import subprocess
import sys
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda import checks
from pakunoda.checks import (
    Check,
    CheckContext,
    Finding,
    Severity,
    check,
    register_check,
    registered_checks,
    run_checks,
    unregister_check,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator


@pytest.fixture(autouse=True)
def _restore_registry() -> Iterator[None]:
    saved = dict(checks._registry)
    yield
    with checks._registry_lock:
        checks._registry.clear()
        checks._registry.update(saved)


def _named(name: str, *findings: Finding) -> Check:
    @check(name)
    def fn(_ctx: CheckContext) -> Iterable[Finding]:
        return list(findings)

    return fn


class _CountingDict(dict[str, Any]):
    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.gets = 0

    def get(self, key: str, default: Any = None) -> Any:
        self.gets += 1
        return super().get(key, default)


# --- Finding ---------------------------------------------------------------


def test_finding_equality_and_hash_ignore_details() -> None:
    a = Finding("c", Severity.ERROR, "m", {"x": 1})
    b = Finding("c", Severity.ERROR, "m", {"x": 2})
    assert a == b
    assert hash(a) == hash(b)
    assert Finding("c", Severity.WARNING, "m") != a


def test_finding_details_default_is_empty() -> None:
    assert Finding("c", Severity.WARNING, "m").details == {}


# --- decorator and protocol -----------------------------------------------


def test_check_decorator_builds_a_check_with_name() -> None:
    @check("site.gen")
    def gen(_ctx: CheckContext) -> Iterator[Finding]:
        yield Finding("site.gen", Severity.WARNING, "w")

    assert isinstance(gen, Check)
    assert gen.name == "site.gen"
    assert list(gen.run(CheckContext({}))) == [Finding("site.gen", Severity.WARNING, "w")]


def test_runtime_checkable_rejects_non_checks() -> None:
    assert not isinstance(object(), Check)

    class Custom:
        name = "x"

        def run(self, context: CheckContext) -> Iterable[Finding]:
            return []

    assert isinstance(Custom(), Check)


# --- registry ---------------------------------------------------------------


def test_register_and_unregister() -> None:
    c = _named("site.a")
    register_check(c)
    assert c in registered_checks()
    unregister_check("site.a")
    assert c not in registered_checks()


def test_registration_order_preserved() -> None:
    first, second = _named("site.1"), _named("site.2")
    register_check(first)
    register_check(second)
    names = [c.name for c in registered_checks()]
    assert names.index("site.1") < names.index("site.2")


def test_duplicate_name_rejected_unless_replace() -> None:
    register_check(_named("site.dup"))
    replacement = _named("site.dup")
    with pytest.raises(ValueError, match="already registered"):
        register_check(replacement)
    register_check(replacement, replace=True)
    assert replacement in registered_checks()


def test_reserved_prefix_rejected() -> None:
    with pytest.raises(ValueError, match="reserved"):
        register_check(_named("isf.anything"))


def test_non_check_rejected() -> None:
    with pytest.raises(TypeError):
        register_check(object())  # type: ignore[arg-type]


def test_unregister_missing_raises_keyerror() -> None:
    with pytest.raises(KeyError):
        unregister_check("site.never")


def test_snapshot_is_isolated_from_later_mutation() -> None:
    snapshot = registered_checks()
    register_check(_named("site.later"))
    assert all(c.name != "site.later" for c in snapshot)


# --- run_checks -------------------------------------------------------------


def test_run_checks_preserves_order_and_foreign_check_names() -> None:
    f1 = Finding("site.1", Severity.ERROR, "one")
    f2 = Finding("other", Severity.WARNING, "two")
    result = run_checks([_named("site.1", f1), _named("site.2", f2)], CheckContext({}))
    assert result == [f1, f2]
    assert result[1].check == "other"


def test_raising_check_becomes_error_finding() -> None:
    @check("site.boom")
    def boom(_ctx: CheckContext) -> Iterable[Finding]:
        raise RuntimeError("bad")

    ok = Finding("site.ok", Severity.WARNING, "fine")
    result = run_checks([boom, _named("site.ok", ok)], CheckContext({}))
    assert result[0] == Finding(
        "site.boom", Severity.ERROR, "Check 'site.boom' could not run: RuntimeError: bad"
    )
    assert result[1] == ok


def test_generator_failing_midway_drops_partial_findings() -> None:
    @check("site.half")
    def half(_ctx: CheckContext) -> Iterator[Finding]:
        yield Finding("site.half", Severity.WARNING, "first")
        raise ValueError("later")

    [only] = run_checks([half], CheckContext({}))
    assert only.severity is Severity.ERROR
    assert "ValueError: later" in only.message


def test_non_finding_item_becomes_error_finding() -> None:
    @check("site.bad")
    def bad(_ctx: CheckContext) -> Iterable[Finding]:
        return ["not a finding"]  # type: ignore[list-item]

    [only] = run_checks([bad], CheckContext({}))
    assert only.severity is Severity.ERROR
    assert only.message.startswith("Check 'site.bad' could not run: TypeError:")


# --- CheckContext -----------------------------------------------------------


def test_context_views() -> None:
    isf = {
        "symbols": {"a": {"address": 16}, "b": {"address": "x"}, "c": {}},
        "user_types": {"task_struct": {"size": 1}},
        "base_types": {"int": {"size": 4}},
    }
    ctx = CheckContext(isf, arch="x86_64")
    assert ctx.arch == "x86_64"
    assert set(ctx.symbols) == {"a", "b", "c"}
    assert set(ctx.user_types) == {"task_struct"}
    assert set(ctx.base_types) == {"int"}
    assert ctx.symbol_addresses == {"a": 16}


def test_context_symbol_addresses_drops_malformed_entries() -> None:
    ctx = CheckContext({"symbols": {"a": {"address": 8}, "bad": 5, "worse": None}})
    assert ctx.symbol_addresses == {"a": 8}


def test_context_symbol_addresses_match_the_invariant_view() -> None:
    from pakunoda.core.symbol_invariants import isf_symbol_addresses

    symbols = {"a": {"address": 8}, "b": {"address": "x"}, "c": {}, "d": 3}
    assert CheckContext({"symbols": symbols}).symbol_addresses == isf_symbol_addresses(symbols)


def test_context_views_empty_when_sections_absent() -> None:
    ctx = CheckContext({})
    assert ctx.symbols == {} and ctx.user_types == {} and ctx.base_types == {}
    assert ctx.symbol_addresses == {}


def test_context_views_are_computed_once() -> None:
    isf = _CountingDict({"symbols": {"a": {"address": 1}}})
    ctx = CheckContext(isf)
    for _ in range(3):
        assert ctx.symbols is ctx.symbols
        _ = ctx.symbol_addresses
    assert isf.gets == 1
    assert ctx.symbol_addresses is ctx.symbol_addresses


def test_context_is_frozen() -> None:
    from dataclasses import FrozenInstanceError

    with pytest.raises(FrozenInstanceError):
        CheckContext({}).arch = "x"  # type: ignore[misc]


# --- import hygiene ---------------------------------------------------------


def _loaded_pakunoda_modules(statement: str) -> list[str]:
    listing = "print(sorted(m for m in sys.modules if m.startswith('pakunoda')))"
    code = f"{statement}; import sys; {listing}"
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout
    modules: list[str] = ast.literal_eval(out)
    return modules


def test_import_pulls_in_nothing_beyond_package_root() -> None:
    baseline = _loaded_pakunoda_modules("import pakunoda")
    loaded = _loaded_pakunoda_modules("import pakunoda.checks")
    assert sorted({*baseline, "pakunoda.checks"}) == loaded
    assert loaded == ["pakunoda", "pakunoda.checks"]


def test_import_isf_does_not_load_the_scanners() -> None:
    loaded = _loaded_pakunoda_modules("import pakunoda.isf")
    assert "pakunoda.isf" in loaded
    assert not [m for m in loaded if m == "pakunoda.scanners" or m.startswith("pakunoda.scanners.")]
    assert "pakunoda.probes" not in loaded
