"""Regression tests for experiments/run_gt_ablation.py.

Pins the evidence a gate reproduction has to keep. A cell's ``status`` says that
a plugin failed; only ``failure_detail`` says *which symbol* was missing, and the
recovery work is scoped by the symbol name. Before this, a run confirmed
"sockstat symbol_fail" without confirming that the symbol was
``socket_file_ops``.

Also pins the union-of-dump-IDs hazard: an arm that discovers nothing still
produces a full grid of cells, scored ``n_a`` on the missing side, which
classifies as a failure. That reads as eight profile defects rather than as a
staging error, and it exits 0.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))

from coverage_staleness import audit_coverage_artifact  # noqa: E402
from run_gt_ablation import (  # noqa: E402
    _failure_detail,
    _guard_cached_results,
    compare_results,
    compute_summary,
    describe_arm_asymmetry,
    emit_failure_details,
    results_to_dict,
)

SOCKSTAT = "linux.sockstat.Sockstat"
PSLIST = "linux.pslist.PsList"


def _coverage(
    dump_id: str,
    runs: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Build a one-dump plugin_coverage payload from plugin -> run fields."""
    return {
        "results": [{
            "dump_id": dump_id,
            "architecture": "arm64",
            "kernel_version": "6.1.0-28-arm64",
            "plugin_runs": [
                {"plugin": plugin, "row_count": 0, "status": "ok", **fields}
                for plugin, fields in runs.items()
            ],
        }],
    }


# --- failure_detail normalisation -------------------------------------------


def test_null_detail_from_a_pre_classify_artifact_reads_as_empty() -> None:
    """Artifacts predating the classify_failure split store `null`, not "".

    ``dict.get`` with a default cannot help here: the key is present and its
    value is ``None``, so the default never applies.
    """
    assert _failure_detail({"failure_detail": None}) == ""


def test_absent_detail_reads_as_empty() -> None:
    assert _failure_detail({"status": "ok"}) == ""


def test_recorded_detail_is_returned_verbatim() -> None:
    assert _failure_detail({"failure_detail": "socket_file_ops"}) == "socket_file_ops"


# --- detail propagation through the comparison ------------------------------


def test_comparison_carries_the_missing_symbol_name() -> None:
    """The fact the recovery work is scoped by, not merely the failure class."""
    gt = _coverage("debian-12", {SOCKSTAT: {"status": "ok", "row_count": 61}})
    pak = _coverage("debian-12", {
        SOCKSTAT: {"status": "symbol_fail", "failure_detail": "socket_file_ops"},
    })

    cell = compare_results(gt, pak, plugins=[SOCKSTAT])[0].cells[0]

    assert cell.verdict == "pak_only"
    assert cell.pak_detail == "socket_file_ops"
    assert cell.gt_detail == ""


def test_both_fail_carries_a_detail_from_each_arm() -> None:
    """A Vol3 bug should be attributable on both sides, not just one."""
    gt = _coverage("fedora-40", {
        PSLIST: {"status": "stack_fail", "failure_detail": "ValueError"},
    })
    pak = _coverage("fedora-40", {
        PSLIST: {"status": "stack_fail", "failure_detail": "ValueError"},
    })

    cell = compare_results(gt, pak, plugins=[PSLIST])[0].cells[0]

    assert cell.verdict == "both_fail"
    assert (cell.gt_detail, cell.pak_detail) == ("ValueError", "ValueError")


def test_a_missing_arm_leaves_no_detail_to_attribute() -> None:
    """`n_a` is the silent-8 trap's signature: a failure with no cause at all."""
    gt = _coverage("debian-12", {SOCKSTAT: {"status": "ok", "row_count": 61}})

    cell = compare_results(gt, {"results": []}, plugins=[SOCKSTAT])[0].cells[0]

    assert (cell.pak_status, cell.pak_detail) == ("n_a", "")
    assert cell.verdict == "pak_only"


def test_failure_report_names_the_symbol_not_only_the_class() -> None:
    gt = _coverage("debian-12", {SOCKSTAT: {"status": "ok", "row_count": 61}})
    pak = _coverage("debian-12", {
        SOCKSTAT: {"status": "symbol_fail", "failure_detail": "socket_file_ops"},
    })

    report = emit_failure_details(compare_results(gt, pak, plugins=[SOCKSTAT]))

    assert "symbol_fail [socket_file_ops]" in report


def test_report_omits_the_bracket_when_no_cause_was_extracted() -> None:
    """An empty annotation must not render as an empty pair of brackets."""
    gt = _coverage("debian-12", {SOCKSTAT: {"status": "ok", "row_count": 61}})
    pak = _coverage("debian-12", {SOCKSTAT: {"status": "crash"}})

    report = emit_failure_details(compare_results(gt, pak, plugins=[SOCKSTAT]))

    assert "Pak=crash" in report
    assert "[]" not in report


# --- arm asymmetry ----------------------------------------------------------


def test_matched_arms_produce_no_warning() -> None:
    gt = _coverage("debian-12", {SOCKSTAT: {}})
    pak = _coverage("debian-12", {SOCKSTAT: {}})

    assert describe_arm_asymmetry(gt, pak) == ""


def test_an_empty_pakunoda_arm_is_named_rather_than_scored() -> None:
    """The silent-8 trap: eight `pak_only` cells and exit 0, with no error.

    ``compare_results`` unions the dump IDs, so the GT arm's dump survives with
    ``pak_status="n_a"``. ``total_cells`` is 8 either way, so the count cannot
    detect it.
    """
    gt = _coverage("debian-12", {SOCKSTAT: {"status": "ok", "row_count": 61}})
    pak: dict[str, Any] = {"results": []}

    warning = describe_arm_asymmetry(gt, pak)

    assert "debian-12" in warning
    assert "GT arm only (1)" in warning
    summary = compute_summary(compare_results(gt, pak, plugins=[SOCKSTAT]))
    assert (summary.total_cells, summary.pak_only_fail) == (1, 1)


def test_asymmetry_in_both_directions_is_reported_separately() -> None:
    """Four corpus dumps legitimately have no ground truth, so this is a warning."""
    gt = _coverage("has-gt", {SOCKSTAT: {}})
    pak = _coverage("no-gt", {SOCKSTAT: {}})

    warning = describe_arm_asymmetry(gt, pak)

    assert "GT arm only (1): has-gt" in warning
    assert "Pakunoda arm only (1): no-gt" in warning


# --- the fail-closed staleness gate -----------------------------------------
#
# This is the safety mechanism, so it is pinned directly rather than only through
# `coverage_staleness`. A guard that exits 0 on stale input is worse than none:
# it reads as a clean pass.


def _audit(tmp_path: Path, *, stale: bool, unverifiable: bool = False) -> Any:
    """Build a real StalenessReport by auditing a staged artifact."""
    measured = datetime(2026, 5, 10, tzinfo=timezone.utc)
    isf = tmp_path / f"stale{stale}{unverifiable}.isf.json"
    if not unverifiable:
        isf.write_text("{}", encoding="utf-8")
        written = measured + timedelta(days=9) if stale else measured - timedelta(days=9)
        os.utime(isf, (written.timestamp(), written.timestamp()))
    data = {
        "timestamp": measured.isoformat(),
        "results": [{"dump_id": "d", "isf_path": str(isf), "plugin_runs": []}],
    }
    artifact = tmp_path / f"cov{stale}{unverifiable}.json"
    artifact.write_text(json.dumps(data), encoding="utf-8")
    return audit_coverage_artifact(artifact, data)


def test_a_stale_arm_aborts_the_comparison(tmp_path: Path) -> None:
    """Fail closed. A warning above a summary table is what got ignored before."""
    audits = {"Pakunoda": _audit(tmp_path, stale=True)}

    with pytest.raises(SystemExit) as exc:
        _guard_cached_results(audits, allow_stale=False)

    assert exc.value.code == 1


def test_allow_stale_results_proceeds_deliberately(tmp_path: Path) -> None:
    """The escape hatch exists to reproduce a historical number on purpose."""
    audits = {"Pakunoda": _audit(tmp_path, stale=True)}

    _guard_cached_results(audits, allow_stale=True)  # must not raise


def test_fresh_arms_pass_the_gate_silently(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    audits = {"Pakunoda": _audit(tmp_path, stale=False)}

    _guard_cached_results(audits, allow_stale=False)

    assert capsys.readouterr().err == ""


def test_an_unverifiable_row_is_reported_but_does_not_abort(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """A vanished ISF cannot be checked either way, so it is not a stale verdict."""
    audits = {"GT": _audit(tmp_path, stale=False, unverifiable=True)}

    _guard_cached_results(audits, allow_stale=False)  # must not raise

    assert "UNVERIFIABLE" in capsys.readouterr().err


def test_one_stale_arm_aborts_even_when_the_other_is_fresh(tmp_path: Path) -> None:
    audits = {
        "GT": _audit(tmp_path, stale=False),
        "Pakunoda": _audit(tmp_path, stale=True),
    }

    with pytest.raises(SystemExit):
        _guard_cached_results(audits, allow_stale=False)


# --- provenance recorded in the artifact ------------------------------------


def test_a_fresh_run_records_null_rather_than_an_empty_audit(tmp_path: Path) -> None:
    """`{}` would read as "audited, nothing wrong"; there was nothing to audit."""
    payload = results_to_dict([], _empty_summary(), "fresh", "fresh",
                              audits=None, arm_asymmetry="")

    assert payload["input_staleness"] is None


def test_a_cached_run_records_each_arms_verdict(tmp_path: Path) -> None:
    audits = {"Pakunoda": _audit(tmp_path, stale=True)}

    payload = results_to_dict([], _empty_summary(), "cached", "cached",
                              audits=audits, arm_asymmetry="")

    assert payload["input_staleness"]["Pakunoda"]["is_stale"] is True
    assert json.dumps(payload)  # must survive the JSON round trip


def test_the_asymmetry_warning_is_recorded_not_only_printed() -> None:
    payload = results_to_dict([], _empty_summary(), "s", "s",
                              audits=None, arm_asymmetry="WARNING: mismatch")

    assert payload["arm_asymmetry"] == "WARNING: mismatch"


def _empty_summary() -> Any:
    return compute_summary([])
