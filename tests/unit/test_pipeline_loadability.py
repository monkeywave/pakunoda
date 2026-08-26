"""Unit tests for the "can Volatility load this profile" verdict.

The predicate under test is the one the user asked for verbatim: a profile is
usable by Volatility iff `validate_isf(..., check_schema=True).is_valid` and
neither of the two pre-plugin gates in `plugin_readiness` is BROKEN. DEGRADED
counts as usable, and that is the load-bearing half -- see
`Vol3Loadability`'s docstring for the measured three-leg table behind it.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS
from pakunoda.generators.isf_validator import (
    MissingRequirement,
    PluginReadiness,
    ValidationResult,
    Verdict,
)
from pakunoda.pipeline import (
    VOL3_LOAD_GATE_CONTRACTS,
    BrokenGate,
    Pipeline,
    PipelineResult,
    Vol3Loadability,
    assess_vol3_loadability,
)
from tests.conftest import isf

_CTOR = "volatility3.LinuxKernelIntermedSymbols"
_STACKER = "volatility3.automagic.LinuxStacker"


def _valid() -> ValidationResult:
    return ValidationResult(is_valid=True)


def _invalid(*errors: str) -> ValidationResult:
    return ValidationResult(is_valid=False, errors=list(errors))


def _report(
    plugin: str, verdict: Verdict, *, missing: tuple[MissingRequirement, ...] = (),
) -> PluginReadiness:
    return PluginReadiness(plugin=plugin, verdict=verdict, missing=missing)


def _gap(name: str, *, optional: bool = False) -> MissingRequirement:
    return MissingRequirement(
        kind="type", name=name, detail="no definition", optional=optional,
    )


def _patch_readiness(
    monkeypatch: pytest.MonkeyPatch, reports: tuple[PluginReadiness, ...],
) -> None:
    """Feed `assess_vol3_loadability` a hand-built readiness listing.

    Driving the filter directly is the only way to test it against verdict
    combinations no real ISF in the test corpus produces -- a BROKEN ordinary
    plugin sitting beside two intact gates, in particular, which is the case
    the predicate must NOT fail.
    """
    monkeypatch.setattr(
        "pakunoda.pipeline.plugin_readiness", lambda _isf: reports,
    )


class TestLoadGateNames:
    def test_both_gate_names_exist_in_the_contract_table(self) -> None:
        """A typo here would make the whole gate silently vacuous.

        `VOL3_LOAD_GATE_CONTRACTS` matches on plugin name. A renamed or
        misspelt entry matches nothing, every profile passes, and the bug the
        gate exists to catch comes back with no test failing.
        """
        for name in VOL3_LOAD_GATE_CONTRACTS:
            assert name in PLUGIN_CONTRACTS

    def test_exactly_the_two_pre_plugin_gates(self) -> None:
        assert set(VOL3_LOAD_GATE_CONTRACTS) == {_CTOR, _STACKER}


class TestLoadableProperty:
    def test_valid_document_and_no_broken_gate_is_loadable(self) -> None:
        assert Vol3Loadability(True, (), ()).loadable is True

    def test_invalid_document_is_not_loadable(self) -> None:
        assert Vol3Loadability(False, ("boom",), ()).loadable is False

    def test_broken_gate_is_not_loadable(self) -> None:
        gate = BrokenGate(contract=_CTOR, missing_count=1, first_missing="type file")
        assert Vol3Loadability(True, (), (gate,)).loadable is False


class TestReasonProse:
    def test_loadable_profile_has_no_reason(self) -> None:
        assert Vol3Loadability(True, (), ()).reason == ""

    def test_malformed_document_says_so(self) -> None:
        reason = Vol3Loadability(False, ("schema violation: bad bitfield",), ()).reason
        assert "the ISF document fails validation" in reason
        assert "bad bitfield" in reason

    def test_broken_gate_names_the_contract_and_the_first_gap(self) -> None:
        gate = BrokenGate(
            contract=_CTOR, missing_count=23, first_missing="type file: no definition",
        )
        reason = Vol3Loadability(True, (), (gate,)).reason
        assert _CTOR in reason
        assert "23 required item(s) missing" in reason
        assert "type file: no definition" in reason

    def test_both_causes_are_stated_when_both_apply(self) -> None:
        """The user must not have to guess which of the two failures it was."""
        gate = BrokenGate(contract=_STACKER, missing_count=1, first_missing="type task_struct")
        reason = Vol3Loadability(False, ("schema violation",), (gate,)).reason
        assert "fails validation" in reason
        assert _STACKER in reason

    def test_invalid_document_with_no_recorded_errors_still_reads(self) -> None:
        """Defensive: the count-only phrasing must not dangle a "first:"."""
        reason = Vol3Loadability(False, (), ()).reason
        assert "0 error(s))" in reason
        assert "first:" not in reason


class TestAssessVol3Loadability:
    def test_degraded_gate_counts_as_loadable(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The donor leg. DEGRADED is not BROKEN and must not fail the run.

        Measured: the centos-7 `--no-btf` profile grades DEGRADED on the
        constructor contract and produces 101 correct processes under Vol3
        `pslist`. A predicate demanding READY would fail a known-good leg.
        """
        _patch_readiness(monkeypatch, (
            _report(_CTOR, Verdict.DEGRADED, missing=(_gap("module", optional=True),)),
            _report(_STACKER, Verdict.READY),
        ))
        assert assess_vol3_loadability({}, _valid()).loadable is True

    def test_broken_ordinary_plugin_does_not_fail_the_profile(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A BROKEN `linux.sockstat` is a profile that loads and runs the rest."""
        _patch_readiness(monkeypatch, (
            _report(_CTOR, Verdict.READY),
            _report(_STACKER, Verdict.READY),
            _report("linux.sockstat", Verdict.BROKEN, missing=(_gap("unix_sock"),)),
        ))
        assessment = assess_vol3_loadability({}, _valid())
        assert assessment.loadable is True
        assert assessment.broken_gates == ()

    def test_broken_constructor_fails_the_profile(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _patch_readiness(monkeypatch, (
            _report(_CTOR, Verdict.BROKEN, missing=(_gap("file"), _gap("idr"))),
            _report(_STACKER, Verdict.READY),
        ))
        assessment = assess_vol3_loadability({}, _valid())
        assert assessment.loadable is False
        assert [g.contract for g in assessment.broken_gates] == [_CTOR]
        assert assessment.broken_gates[0].missing_count == 2

    def test_broken_stacker_fails_the_profile(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _patch_readiness(monkeypatch, (
            _report(_CTOR, Verdict.READY),
            _report(_STACKER, Verdict.BROKEN, missing=(_gap("task_struct"),)),
        ))
        assert assess_vol3_loadability({}, _valid()).loadable is False

    def test_optional_gaps_do_not_inflate_the_missing_count(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Only required items stop the table constructing, so only they count."""
        _patch_readiness(monkeypatch, (
            _report(_CTOR, Verdict.BROKEN, missing=(
                _gap("file"), _gap("module", optional=True),
            )),
        ))
        gate = assess_vol3_loadability({}, _valid()).broken_gates[0]
        assert gate.missing_count == 1
        assert "file" in gate.first_missing

    def test_broken_gate_with_only_optional_gaps_records_a_placeholder(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Defensive: a contract-shape change must not raise IndexError here."""
        _patch_readiness(monkeypatch, (
            _report(_CTOR, Verdict.BROKEN, missing=(_gap("module", optional=True),)),
        ))
        gate = assess_vol3_loadability({}, _valid()).broken_gates[0]
        assert gate.first_missing == "no item recorded"

    def test_document_errors_are_carried_verbatim(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _patch_readiness(monkeypatch, ())
        assessment = assess_vol3_loadability({}, _invalid("a", "b"))
        assert assessment.document_valid is False
        assert assessment.document_errors == ("a", "b")

    def test_a_bare_skeleton_isf_is_not_loadable(self) -> None:
        """End-to-end against the real `plugin_readiness`, no monkeypatching.

        Guards the wiring the monkeypatched tests above deliberately bypass: a
        profile with no `task_struct` at all must come back unloadable through
        the actual contract table.
        """
        assessment = assess_vol3_loadability(isf(), _valid())
        assert assessment.loadable is False
        assert {g.contract for g in assessment.broken_gates} == VOL3_LOAD_GATE_CONTRACTS


class TestRecordValidationStoresTheVerdict:
    def test_every_emitting_leg_judges_what_it_emits(self) -> None:
        """`_record_validation` is the single funnel all three legs pass through.

        The CLI treats an unassessed result as usable, so the invariant that
        the pipeline never leaves one unassessed is what keeps that default
        from hiding a real defect.
        """
        result = PipelineResult()
        Pipeline._record_validation(result, isf())
        assert result.loadability is not None
        assert result.loadability.loadable is False

    def test_a_fresh_result_carries_no_verdict(self) -> None:
        """None means "not assessed", which is not the same as unusable."""
        assert PipelineResult().loadability is None


def test_isf_skeleton_is_schema_valid_but_still_unloadable() -> None:
    """The two halves of the predicate really are independent.

    If a broken gate always came with a schema violation, the gate half would
    be dead code and the WS8 leg -- schema-valid, both gates BROKEN -- would
    never have been mislabelled a success in the first place.
    """
    result = PipelineResult()
    profile: dict[str, Any] = isf()
    Pipeline._record_validation(result, profile)
    assert result.loadability is not None
    assert result.loadability.broken_gates != ()
