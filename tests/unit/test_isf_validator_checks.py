"""`validate_isf` as a sequence of pluggable `pakunoda.checks.Check`s.

Pins the built-in checks' names and order, that ``findings`` mirrors
``errors``/``warnings``, and how caller-supplied checks run.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.checks import CheckContext, Finding, Severity, check
from pakunoda.core import symbol_invariants
from pakunoda.core.symbol_invariants import SYMBOL_TABLE_INVARIANTS, check_symbol_invariants
from pakunoda.generators import isf_validator
from pakunoda.generators.isf_validator import _BUILTIN_CHECKS, validate_isf
from tests.unit.test_isf_validator_golden import VARIANTS

if TYPE_CHECKING:
    from collections.abc import Iterator

EXPECTED_BUILTIN_NAMES = (
    "isf.pointer-base-type",
    "isf.format-version",
    "isf.critical-names",
    "isf.printk-group",
    "isf.task-struct-fields",
    "isf.dangling-types",
    "isf.banner-constant-data",
    "isf.banner-address",
    "isf.dtb-symbol",
    "isf.symbol-invariant.ksymtab-stride",
    "isf.symbol-invariant.ksymtab-bounds",
    "isf.symbol-invariant.ksymtab-slots",
    "isf.symbol-invariant.kernel-text-order",
)


@check("site.always-warns")
def _always_warns(context: CheckContext) -> Iterator[Finding]:
    yield Finding("site.always-warns", Severity.WARNING, "site warning")


@check("site.raises")
def _raises(context: CheckContext) -> Iterator[Finding]:
    raise RuntimeError("boom")
    yield  # pragma: no cover - makes this a generator


def _messages(findings: list[Finding], severity: Severity) -> list[str]:
    return [finding.message for finding in findings if finding.severity is severity]


def test_builtin_names_and_order_are_pinned() -> None:
    assert tuple(each.name for each in _BUILTIN_CHECKS) == EXPECTED_BUILTIN_NAMES


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_is_valid_means_no_errors(name: str) -> None:
    result = validate_isf(VARIANTS[name](), check_schema=False)
    assert result.is_valid == (not result.errors)


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_findings_mirror_errors_and_warnings(name: str) -> None:
    result = validate_isf(VARIANTS[name](), check_schema=False)
    assert _messages(result.findings, Severity.ERROR) == result.errors
    assert _messages(result.findings, Severity.WARNING) == result.warnings


def test_missing_section_finding_is_recorded() -> None:
    result = validate_isf(VARIANTS["missing_symbols"](), check_schema=False)
    assert [f.check for f in result.findings] == ["isf.sections"]


def test_schema_finding_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    def reject(_isf: dict[str, Any]) -> None:
        raise ValueError("bad")

    monkeypatch.setattr(isf_validator, "_compiled_schema_validator", lambda: reject)
    result = validate_isf(VARIANTS["small_valid"](), check_schema=True)
    assert result.findings[0] == Finding("isf.schema", Severity.ERROR, "JSON schema violation: bad")


def test_extra_check_runs_after_builtins() -> None:
    result = validate_isf(VARIANTS["small_valid"](), check_schema=False, checks=[_always_warns])
    assert result.findings[-1] == Finding("site.always-warns", Severity.WARNING, "site warning")
    assert result.warnings[-1] == "site warning"
    assert result.is_valid


def test_extra_check_is_skipped_when_a_section_is_missing() -> None:
    result = validate_isf(VARIANTS["missing_enums"](), check_schema=False, checks=[_always_warns])
    assert "site warning" not in result.warnings
    assert all(f.check != "site.always-warns" for f in result.findings)


def test_raising_extra_check_becomes_an_error_finding() -> None:
    result = validate_isf(VARIANTS["small_valid"](), check_schema=False, checks=[_raises])
    expected = "Check 'site.raises' could not run: RuntimeError: boom"
    assert result.findings[-1] == Finding("site.raises", Severity.ERROR, expected)
    assert result.errors[-1] == expected
    assert not result.is_valid


def test_extra_checks_do_not_change_the_builtin_verdict() -> None:
    plain = validate_isf(VARIANTS["small_valid"](), check_schema=False)
    extended = validate_isf(VARIANTS["small_valid"](), check_schema=False, checks=[_always_warns])
    assert extended.findings[:-1] == plain.findings


def test_symbol_table_invariants_drive_check_symbol_invariants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def spy(name: str) -> symbol_invariants.SymbolTableInvariant:
        def run(symbols: Any, size: Any) -> tuple[Any, ...]:
            calls.append(name)
            return ()

        return run

    names = [name for name, _ in SYMBOL_TABLE_INVARIANTS]
    monkeypatch.setattr(
        symbol_invariants,
        "SYMBOL_TABLE_INVARIANTS",
        tuple((name, spy(name)) for name in names),
    )
    assert check_symbol_invariants({}, None) == ()
    assert calls == names


def test_symbol_table_invariant_names_match_their_results() -> None:
    for name, invariant in SYMBOL_TABLE_INVARIANTS:
        assert {result.name for result in invariant({}, None)} == {name}
