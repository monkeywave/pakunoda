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

And pins both halves of the row-divergence contract: a ``both_ok`` cell whose two
arms disagree on row count is flagged and counted, while ``_classify_cell``'s
verdicts stay a pure function of the two statuses. Published numbers depend on
those verdicts, so the reporting must never move one.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from _shared import sha256_file
from coverage_staleness import audit_coverage_artifact
from run_gt_ablation import (
    _classify_cell,
    _failure_detail,
    _guard_cached_results,
    _verdict_cell,
    compare_results,
    compute_summary,
    describe_arm_asymmetry,
    emit_ablation_latex,
    emit_compact_latex,
    emit_failure_details,
    results_to_dict,
)

from tests.conftest import isf_file

REPO_ROOT = Path(__file__).resolve().parents[3]

SOCKSTAT = "linux.sockstat.Sockstat"
PSLIST = "linux.pslist.PsList"
LSMOD = "linux.lsmod.Lsmod"


def _coverage(
    dump_id: str,
    runs: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Build a one-dump plugin_coverage payload from plugin -> run fields."""
    return {
        "results": [
            {
                "dump_id": dump_id,
                "architecture": "arm64",
                "kernel_version": "6.1.0-28-arm64",
                "plugin_runs": [
                    {"plugin": plugin, "row_count": 0, "status": "ok", **fields}
                    for plugin, fields in runs.items()
                ],
            }
        ],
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
    pak = _coverage(
        "debian-12",
        {
            SOCKSTAT: {"status": "symbol_fail", "failure_detail": "socket_file_ops"},
        },
    )

    cell = compare_results(gt, pak, plugins=[SOCKSTAT])[0].cells[0]

    assert cell.verdict == "pak_only"
    assert cell.pak_detail == "socket_file_ops"
    assert cell.gt_detail == ""


def test_both_fail_carries_a_detail_from_each_arm() -> None:
    """A Vol3 bug should be attributable on both sides, not just one."""
    gt = _coverage(
        "fedora-40",
        {
            PSLIST: {"status": "stack_fail", "failure_detail": "ValueError"},
        },
    )
    pak = _coverage(
        "fedora-40",
        {
            PSLIST: {"status": "stack_fail", "failure_detail": "ValueError"},
        },
    )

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
    pak = _coverage(
        "debian-12",
        {
            SOCKSTAT: {"status": "symbol_fail", "failure_detail": "socket_file_ops"},
        },
    )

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


def _audit(
    tmp_path: Path,
    *,
    stale: bool,
    unverifiable: bool = False,
    hashed: bool = False,
) -> Any:
    """Build a real StalenessReport by auditing a staged artifact.

    ``hashed`` records an ``isf_sha256`` for the row, which is what a current
    coverage run writes. Without it the audit falls back to mtime ordering, and a
    mtime-only verdict is annotated even when it passes.
    """
    measured = datetime(2026, 5, 10, tzinfo=timezone.utc)
    name = f"stale{stale}{unverifiable}{hashed}.isf.json"
    isf = tmp_path / name
    if not unverifiable:
        written = measured + timedelta(days=9) if stale else measured - timedelta(days=9)
        isf_file(tmp_path, name, mtime=written)
    row: dict[str, Any] = {"dump_id": "d", "isf_path": str(isf), "plugin_runs": []}
    if hashed and isf.is_file():
        row["isf_sha256"] = sha256_file(isf)
    data = {"timestamp": measured.isoformat(), "results": [row]}
    artifact = tmp_path / f"cov{stale}{unverifiable}{hashed}.json"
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


def test_fresh_hash_checked_arms_pass_the_gate_silently(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    audits = {"Pakunoda": _audit(tmp_path, stale=False, hashed=True)}

    _guard_cached_results(audits, allow_stale=False)

    assert capsys.readouterr().err == ""


def test_a_fresh_but_hashless_arm_is_annotated_without_aborting(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Passing on a timestamp is not the same claim as passing on content."""
    audits = {"Pakunoda": _audit(tmp_path, stale=False)}

    _guard_cached_results(audits, allow_stale=False)  # must not raise

    err = capsys.readouterr().err
    assert "mtime fallback" in err
    assert "STALE" not in err


def test_an_unverifiable_row_is_reported_but_does_not_abort(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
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
    payload = results_to_dict([], _empty_summary(), "fresh", "fresh", audits=None, arm_asymmetry="")

    assert payload["input_staleness"] is None


def test_a_cached_run_records_each_arms_verdict(tmp_path: Path) -> None:
    audits = {"Pakunoda": _audit(tmp_path, stale=True)}

    payload = results_to_dict(
        [], _empty_summary(), "cached", "cached", audits=audits, arm_asymmetry=""
    )

    assert payload["input_staleness"]["Pakunoda"]["is_stale"] is True
    assert json.dumps(payload)  # must survive the JSON round trip


def test_the_asymmetry_warning_is_recorded_not_only_printed() -> None:
    payload = results_to_dict(
        [], _empty_summary(), "s", "s", audits=None, arm_asymmetry="WARNING: mismatch"
    )

    assert payload["arm_asymmetry"] == "WARNING: mismatch"


def _empty_summary() -> Any:
    return compute_summary([])


# --- row divergence: reported, never gated ----------------------------------
#
# `both_ok` means both arms produced a table, not the same table. On
# debian-12_6.1.0-28-arm64 the lsmod cell used to be GT 44 rows against Pakunoda
# 1293 -- a wrong `modules` symbol walking `ftrace_events` -- and it scored
# `both_ok`. (The numbers below are illustrative of that shape, not a current
# measurement: the walker closed that cell, and GT is 44 rather than the 46 an
# earlier note claimed.)
# Nine such cells exist corpus-wide, so `pak_only_fail == 0` is necessary but not
# sufficient. These pin that the divergence is visible without letting it move a
# verdict.


def _cell(
    gt: dict[str, Any],
    pak: dict[str, Any],
    plugin: str = LSMOD,
) -> Any:
    """Compare one plugin on one dump and return the single resulting cell."""
    return compare_results(
        _coverage("debian-12", {plugin: gt}),
        _coverage("debian-12", {plugin: pak}),
        plugins=[plugin],
    )[0].cells[0]


def test_a_divergent_both_ok_cell_is_flagged_with_delta_and_ratio() -> None:
    """The real lsmod case: 46 GT modules against 1293 ftrace_events entries."""
    cell = _cell({"row_count": 46}, {"row_count": 1293})

    assert cell.verdict == "both_ok"
    assert cell.row_divergence is True
    assert cell.row_delta == 1247
    assert cell.row_ratio == 28.109


def test_a_divergent_both_ok_cell_is_counted_in_the_summary() -> None:
    summary = compute_summary(
        [
            compare_results(
                _coverage("debian-12", {LSMOD: {"row_count": 46}}),
                _coverage("debian-12", {LSMOD: {"row_count": 1293}}),
                plugins=[LSMOD],
            )[0]
        ]
    )

    assert summary.both_ok_row_divergent == 1
    assert summary.both_ok == 1  # still a both_ok cell, not reclassified


def test_matching_row_counts_are_not_a_divergence() -> None:
    cell = _cell({"row_count": 46}, {"row_count": 46})

    assert cell.row_divergence is False
    assert (cell.row_delta, cell.row_ratio) == (0, 1.0)


def test_two_empty_but_successful_tables_agree() -> None:
    """A plugin can legitimately return no rows on both arms.

    0/0 admits no ratio, so the delta is what reports the agreement. The cell is
    still comparable -- ``row_delta`` is 0, not None.
    """
    cell = _cell({"row_count": 0}, {"row_count": 0})

    assert cell.row_divergence is False
    assert cell.row_delta == 0
    assert cell.row_ratio is None


def test_a_zero_row_gt_arm_diverges_with_a_delta_but_no_ratio() -> None:
    """No ratio exists against 0, so the delta carries the comparability signal."""
    cell = _cell({"row_count": 0}, {"row_count": 5})

    assert cell.row_divergence is True
    assert cell.row_delta == 5
    assert cell.row_ratio is None


def test_a_pak_only_failure_is_not_a_row_divergence() -> None:
    """Rows are 0 by construction on failure; the verdict already reports it."""
    cell = _cell(
        {"row_count": 61},
        {"status": "symbol_fail", "failure_detail": "socket_file_ops"},
        plugin=SOCKSTAT,
    )

    assert cell.verdict == "pak_only"
    assert cell.row_divergence is False
    assert (cell.row_delta, cell.row_ratio) == (None, None)
    assert (
        compute_summary(
            [
                compare_results(
                    _coverage("debian-12", {SOCKSTAT: {"row_count": 61}}),
                    _coverage("debian-12", {SOCKSTAT: {"status": "symbol_fail"}}),
                    plugins=[SOCKSTAT],
                )[0]
            ]
        ).both_ok_row_divergent
        == 0
    )


def test_a_both_fail_cell_is_not_a_row_divergence() -> None:
    cell = _cell({"status": "stack_fail"}, {"status": "stack_fail"}, plugin=PSLIST)

    assert cell.verdict == "both_fail"
    assert cell.row_divergence is False
    assert (cell.row_delta, cell.row_ratio) == (None, None)


def test_a_gt_only_failure_is_not_a_row_divergence() -> None:
    cell = _cell({"status": "crash"}, {"row_count": 61}, plugin=SOCKSTAT)

    assert cell.verdict == "gt_only"
    assert cell.row_divergence is False
    assert cell.row_delta is None


def test_a_missing_arm_is_not_a_row_divergence() -> None:
    """`n_a` scores 0 rows on the absent side; comparing them would be fiction."""
    gt = _coverage("debian-12", {SOCKSTAT: {"row_count": 61}})

    cell = compare_results(gt, {"results": []}, plugins=[SOCKSTAT])[0].cells[0]

    assert cell.pak_status == "n_a"
    assert cell.row_divergence is False
    assert cell.row_delta is None


# --- the verdicts must not move ---------------------------------------------


def test_classify_cell_verdicts_are_unchanged() -> None:
    """Regression lock. `pak_only_fail == 2` is a published number.

    ``_classify_cell`` takes the two statuses and nothing else. Row counts are
    reported beside the verdict, never folded into it, so this table is pinned
    exhaustively over ok / a failure class / the missing-arm sentinel.
    """
    statuses = ["ok", "symbol_fail", "stack_fail", "crash", "timeout", "n_a"]
    expected = {
        ("ok", "ok"): "both_ok",
        ("ok", "other"): "pak_only",
        ("other", "ok"): "gt_only",
        ("other", "other"): "both_fail",
    }

    for gt in statuses:
        for pak in statuses:
            key = ("ok" if gt == "ok" else "other", "ok" if pak == "ok" else "other")
            assert _classify_cell(gt, pak) == expected[key], (gt, pak)


def test_a_row_divergence_does_not_become_an_isf_defect() -> None:
    """The distinction the user asked for: report the divergence, do not gate it."""
    summary = compute_summary(
        [
            compare_results(
                _coverage("debian-12", {LSMOD: {"row_count": 46}}),
                _coverage("debian-12", {LSMOD: {"row_count": 1293}}),
                plugins=[LSMOD],
            )[0]
        ]
    )

    assert summary.pak_only_fail == 0
    assert summary.both_fail == 0
    assert summary.gt_only_fail == 0
    assert summary.pak_ok_rate == 1.0


# --- the divergence reaches every output ------------------------------------


def test_the_json_artifact_carries_the_divergence_per_cell() -> None:
    """A consumer must not have to recompute it from gt_rows/pak_rows."""
    comparisons = compare_results(
        _coverage("debian-12", {LSMOD: {"row_count": 46}}),
        _coverage("debian-12", {LSMOD: {"row_count": 1293}}),
        plugins=[LSMOD],
    )

    payload = results_to_dict(
        comparisons,
        compute_summary(comparisons),
        "gt",
        "pak",
        audits=None,
        arm_asymmetry="",
    )
    cell = json.loads(json.dumps(payload))["comparisons"][0]["cells"][0]

    assert cell["row_divergence"] is True
    assert cell["row_delta"] == 1247
    assert cell["row_ratio"] == 28.109
    assert (cell["gt_rows"], cell["pak_rows"]) == (46, 1293)  # kept, not replaced
    assert payload["summary"]["both_ok_row_divergent"] == 1


def test_the_latex_cell_marks_a_divergence_but_keeps_the_row_count() -> None:
    divergent = _cell({"row_count": 46}, {"row_count": 1293})
    agreeing = _cell({"row_count": 46}, {"row_count": 46})

    assert _verdict_cell(divergent) == r"\cellcolor{yellow!25}\num{1293}$^\dagger$"
    assert _verdict_cell(agreeing) == r"\num{46}"


def test_the_ablation_table_keeps_its_column_count() -> None:
    """The mark must not add a column: LaTeX would refuse to compile."""
    comparisons = compare_results(
        _coverage("debian-12", {LSMOD: {"row_count": 46}}),
        _coverage("debian-12", {LSMOD: {"row_count": 1293}}),
        plugins=[LSMOD],
    )
    tex = emit_ablation_latex(comparisons, compute_summary(comparisons), [LSMOD])

    body = [ln for ln in tex.splitlines() if ln.startswith("  ") and ln.endswith(r"\\")]
    assert body, tex
    assert {ln.count("&") for ln in body} == {1}  # 2 columns => 1 separator
    assert r"$^\dagger$ = both succeed but the row " in tex.replace("\n", "")


def test_the_compact_summary_table_reports_the_divergence_count() -> None:
    comparisons = compare_results(
        _coverage("debian-12", {LSMOD: {"row_count": 46}}),
        _coverage("debian-12", {LSMOD: {"row_count": 1293}}),
        plugins=[LSMOD],
    )
    tex = emit_compact_latex(comparisons, compute_summary(comparisons))

    assert r"\emph{of which row counts disagree} & \num{1}" in tex
    assert r"Total & \num{1} & 100\%" in tex  # accounting untouched


def test_the_failure_report_lists_the_divergence_with_both_counts() -> None:
    comparisons = compare_results(
        _coverage("debian-12", {LSMOD: {"row_count": 46}}),
        _coverage("debian-12", {LSMOD: {"row_count": 1293}}),
        plugins=[LSMOD],
    )

    report = emit_failure_details(comparisons)

    assert "ROW DIVERGENCES (both ok, row counts differ): 1" in report
    assert "GT=46 rows, Pak=1293 rows (delta +1247, 28.109x)" in report


def test_the_failure_report_says_none_when_the_arms_agree() -> None:
    comparisons = compare_results(
        _coverage("debian-12", {LSMOD: {"row_count": 46}}),
        _coverage("debian-12", {LSMOD: {"row_count": 46}}),
        plugins=[LSMOD],
    )

    report = emit_failure_details(comparisons)

    assert "ROW DIVERGENCES (both ok, row counts differ): 0" in report
