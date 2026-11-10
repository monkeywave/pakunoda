"""Caller-supplied validation checks inside a full extraction.

`Pipeline._execute` is replaced by a stub that publishes a canned profile the
way an emitting leg does (via `emit._record_validation`), so these tests pin
the user-check contract without depending on any scanner.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.checks import (
    Check,
    CheckContext,
    Finding,
    Severity,
    check,
    register_check,
    registered_checks,
    unregister_check,
)
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import emit
from pakunoda.pipeline_stages.result import Vol3Loadability

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

DUMP = Path("/fake/dump.lime")
ISF: dict[str, Any] = {"symbols": {"init_task": {"address": 0x1000}}, "user_types": {}}
BUILTIN = Finding("isf.builtin", Severity.WARNING, "built-in note")
LOADABLE = Vol3Loadability(document_valid=True, document_errors=(), broken_gates=())


def _builtin_validation() -> ValidationResult:
    return ValidationResult(is_valid=True, warnings=[BUILTIN.message], findings=[BUILTIN])


def _publishing_execute(dump_path: Path, config: Any, result: PipelineResult, clock: Any) -> None:
    """An `_execute` that publishes `ISF` through the real validation funnel."""
    result.architecture = X86_64Arch()
    emit._record_validation(
        result, dict(ISF), validation=_builtin_validation(), loadability=LOADABLE
    )
    result.isf_json = dict(ISF)
    result.success = True


def _failing_execute(dump_path: Path, config: Any, result: PipelineResult, clock: Any) -> None:
    result.errors.append("no profile")


def _run(execute: Callable[..., None] = _publishing_execute, **kwargs: Any) -> PipelineResult:
    with (
        patch.object(Pipeline, "_execute", side_effect=execute),
        patch.object(emit, "_report_vmcoreinfo_layout"),
    ):
        return pakunoda.extract_isf(DUMP, **kwargs)


def _finding_check(name: str, severity: Severity, message: str) -> Check:
    @check(name)
    def run(ctx: CheckContext) -> Iterator[Finding]:
        yield Finding(name, severity, message)

    return run


@check("site.boom")
def _raising_check(ctx: CheckContext) -> Iterator[Finding]:
    raise RuntimeError("kaput")


@pytest.fixture
def registered() -> Iterator[Check]:
    """A WARNING check registered for one test, removed afterwards."""
    each = _finding_check("site.registered", Severity.WARNING, "from the registry")
    register_check(each)
    yield each
    unregister_check(each.name)


class TestNoUserChecks:
    def test_result_carries_only_the_builtin_validation(self) -> None:
        assert registered_checks() == ()
        result = _run()
        assert result.success
        assert result.warnings == ["Validation: built-in note"]
        assert result.errors == []
        assert result.validation_findings == [BUILTIN]
        assert set(result.timings) == {"isf_validate", "total"}

    def test_empty_checks_matches_default(self) -> None:
        default, empty = _run(), _run(checks=[])
        assert default.warnings == empty.warnings
        assert default.errors == empty.errors
        assert set(default.timings) == set(empty.timings)
        assert default.metadata == empty.metadata

    def test_record_validation_appends_to_earlier_findings(self) -> None:
        earlier = Finding("isf.earlier", Severity.ERROR, "x")
        result = PipelineResult(validation_findings=[earlier], errors=["Validation: x"])
        with patch.object(emit, "_report_vmcoreinfo_layout"):
            emit._record_validation(
                result, dict(ISF), validation=_builtin_validation(), loadability=LOADABLE
            )
        assert result.validation_findings == [earlier, BUILTIN]
        assert result.errors == ["Validation: x"]
        assert result.warnings == ["Validation: built-in note"]

    def test_hand_built_validation_without_findings_is_still_surfaced(self) -> None:
        validation = ValidationResult(is_valid=False, errors=["e1", "e2"], warnings=["w1"])
        result = PipelineResult()
        with patch.object(emit, "_report_vmcoreinfo_layout"):
            emit._record_validation(result, dict(ISF), validation=validation, loadability=LOADABLE)
        unattributed = emit.UNATTRIBUTED_VALIDATION_CHECK
        assert result.validation_findings == [
            Finding(unattributed, Severity.ERROR, "e1"),
            Finding(unattributed, Severity.ERROR, "e2"),
            Finding(unattributed, Severity.WARNING, "w1"),
        ]
        assert result.errors == ["Validation: e1", "Validation: e2"]
        assert result.warnings == ["Validation: w1"]

    def test_validator_findings_are_surfaced_unchanged(self) -> None:
        validation = _builtin_validation()
        assert emit._validation_findings(validation) is validation.findings

    def test_empty_validation_surfaces_nothing(self) -> None:
        assert emit._validation_findings(ValidationResult(is_valid=True)) == []


class TestUserChecks:
    def test_warning_check_is_surfaced_and_recorded(self) -> None:
        warn = _finding_check("site.warn", Severity.WARNING, "looks odd")
        result = _run(checks=[warn])
        assert "Validation: looks odd" in result.warnings
        assert result.validation_findings == [
            BUILTIN,
            Finding("site.warn", Severity.WARNING, "looks odd"),
        ]
        assert "user_checks" in result.timings

    def test_error_check_is_advisory(self) -> None:
        error = _finding_check("site.err", Severity.ERROR, "bad profile")
        result = _run(checks=[error])
        assert result.errors == ["Validation: bad profile"]
        assert result.success
        assert result.loadability is LOADABLE
        assert result.isf_json == ISF

    def test_raising_check_becomes_an_error_finding(self) -> None:
        result = _run(checks=[_raising_check])
        assert result.success
        (finding,) = [f for f in result.validation_findings if f.check == "site.boom"]
        assert finding.severity is Severity.ERROR
        assert "RuntimeError: kaput" in finding.message
        assert any("kaput" in error for error in result.errors)

    def test_check_sees_profile_and_architecture(self) -> None:
        seen: list[CheckContext] = []

        @check("site.spy")
        def spy(ctx: CheckContext) -> Iterator[Finding]:
            seen.append(ctx)
            return iter(())

        _run(checks=[spy])
        (context,) = seen
        assert context.isf == ISF
        assert context.arch == "x86_64"

    def test_check_mutating_its_profile_leaves_the_result_alone(self) -> None:
        @check("site.vandal")
        def vandal(ctx: CheckContext) -> Iterator[Finding]:
            ctx.isf["symbols"]["init_task"]["address"] = 0xDEAD  # type: ignore[index]
            ctx.isf.pop("user_types")  # type: ignore[attr-defined]
            return iter(())

        result = _run(checks=[vandal])
        assert result.isf_json == ISF

    def test_failed_run_skips_user_checks(self) -> None:
        spy = _finding_check("site.never", Severity.ERROR, "should not run")
        result = _run(_failing_execute, checks=[spy])
        assert not result.success
        assert result.validation_findings == []
        assert result.errors == ["no profile"]
        assert "user_checks" not in result.timings

    def test_cancelled_run_skips_user_checks(self) -> None:
        def cancelled_execute(
            dump_path: Path, config: Any, result: PipelineResult, clock: Any
        ) -> None:
            clock.begin("btf_scan")

        spy = _finding_check("site.never", Severity.ERROR, "should not run")
        result = _run(cancelled_execute, checks=[spy], cancel=lambda: True)
        assert result.cancelled
        assert result.validation_findings == []
        assert "user_checks" not in result.timings


class TestExtractIsfDefault:
    def test_none_runs_registered_checks(self, registered: Check) -> None:
        result = _run()
        assert "Validation: from the registry" in result.warnings
        assert result.validation_findings[-1].check == registered.name

    def test_empty_list_runs_none_even_when_registered(self, registered: Check) -> None:
        result = _run(checks=[])
        assert result.validation_findings == [BUILTIN]
        assert "user_checks" not in result.timings
