"""Regression tests for the plugin-coverage loader in experiments/pub_tables.py.

Pins the provenance guards that had no test coverage, and in particular the
hazard that the stale top-level ``plugin_coverage.json`` (86/160, 2026-04-30)
passes *every* strict gate -- its dump count is exactly
``EXPECTED_COVERAGE_DUMPS`` and its ISF provenance is uniform -- so keeping it as
a fallback meant a renamed canonical run would silently publish 86/160.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))

from pub_tables import (  # noqa: E402
    CANONICAL_COVERAGE_RUN,
    EXPECTED_COVERAGE_DUMPS,
    UNTESTABLE_DUMPS,
    _aggregate_plugin_coverage,
    _is_untestable_dump,
    _load_plugin_coverage_summary,
    _run_failure_class,
)

ANDROID_ID = "android-api36_6.6.66-android15"


def _dump(dump_id: str, *statuses: str, isf_suffix: str = ".isf.json") -> dict[str, Any]:
    return {
        "dump_id": dump_id,
        "isf_path": f"/dumps/{dump_id}{isf_suffix}",
        "plugin_runs": [
            {"plugin": f"linux.p{i}.P", "status": s, "stderr": ""}
            for i, s in enumerate(statuses)
        ],
    }


def _raw(*dumps: dict[str, Any]) -> dict[str, Any]:
    plugins = sorted({r["plugin"] for d in dumps for r in d["plugin_runs"]})
    return {"timestamp": "2026-07-28T00:00:00Z", "plugins": plugins, "results": list(dumps)}


def _write_coverage(root: Path, run: str, raw: dict[str, Any]) -> Path:
    target = root / "plugin_coverage_results" / run
    target.mkdir(parents=True, exist_ok=True)
    (target / "plugin_coverage.json").write_text(json.dumps(raw), encoding="utf-8")
    return target


# --- dump exclusion ---------------------------------------------------------


def test_excluded_dump_is_matched_by_exact_id() -> None:
    assert _is_untestable_dump({"dump_id": ANDROID_ID})


def test_exclusion_does_not_match_a_merely_similar_id() -> None:
    """The old substring test for "android" would also drop a working dump."""
    assert not _is_untestable_dump({"dump_id": "android-api37_physical_lemon"})


def test_every_exclusion_states_a_reason() -> None:
    assert UNTESTABLE_DUMPS
    assert all(reason.strip() for reason in UNTESTABLE_DUMPS.values())


def test_excluded_dump_is_reported_not_just_dropped() -> None:
    """A shrunken denominator must be visible, not inferred from the count."""
    summary = _aggregate_plugin_coverage(
        _raw(_dump("alma-8", "ok"), _dump(ANDROID_ID, "crash"))
    )
    assert summary["num_dumps"] == 1
    assert summary["excluded_dumps"] == [ANDROID_ID]


def test_summary_carries_ids_not_prose() -> None:
    """The summary is a comparison baseline; reworded prose must not break it."""
    summary = _aggregate_plugin_coverage(_raw(_dump(ANDROID_ID, "crash")))
    assert summary["excluded_dumps"] == [ANDROID_ID]
    assert UNTESTABLE_DUMPS[ANDROID_ID] not in json.dumps(summary)


def test_excluded_dump_contributes_no_failures() -> None:
    summary = _aggregate_plugin_coverage(
        _raw(_dump("alma-8", "ok"), _dump(ANDROID_ID, "crash", "crash"))
    )
    assert summary["failure_counts_by_class"] == {}
    assert summary["total_runs"] == 1


# --- retroactive failure classification -------------------------------------


def test_bare_crash_is_refined_from_stored_stderr() -> None:
    """Rows predating the taxonomy carry "crash" for every failure.

    ``classify_failure`` is pure, so the split is recoverable from the stderr
    already in the artifact rather than requiring a re-run of the corpus.
    """
    assert _run_failure_class(
        {"status": "crash", "stderr": "x!y: Unknown symbol: socket_file_ops"}
    ) == "symbol_fail"
    assert _run_failure_class(
        {"status": "crash", "stderr": "ERROR volatility3.framework.automagic.linux: bad"}
    ) == "stack_fail"


def test_already_classified_status_is_preserved() -> None:
    assert _run_failure_class({"status": "stack_fail", "stderr": ""}) == "stack_fail"


def test_successful_run_has_no_failure_class() -> None:
    assert _run_failure_class({"status": "ok", "stderr": ""}) == ""


def test_unclassifiable_failure_stays_a_crash() -> None:
    assert _run_failure_class({"status": "crash", "stderr": "?"}) == "crash"


def test_summary_failure_key_does_not_collide_with_the_raw_report() -> None:
    """The raw report's ``failures_by_class`` maps to lists, not counts."""
    summary = _aggregate_plugin_coverage(_raw(_dump("alma-8", "ok", "crash")))
    assert summary["failure_counts_by_class"] == {"crash": 1}
    assert "failures_by_class" not in summary


# --- candidate resolution ---------------------------------------------------


def test_canonical_run_is_preferred_over_the_stale_top_level_file(
    tmp_path: Path,
) -> None:
    canonical = _raw(*[_dump(f"d{i}", "ok") for i in range(EXPECTED_COVERAGE_DUMPS)])
    stale = _raw(*[_dump(f"d{i}", "crash") for i in range(EXPECTED_COVERAGE_DUMPS)])
    _write_coverage(tmp_path, CANONICAL_COVERAGE_RUN, canonical)
    _write_coverage(tmp_path, ".", stale)

    summary = _load_plugin_coverage_summary(tmp_path / "cv_results")
    assert summary is not None
    assert summary["total_ok"] == EXPECTED_COVERAGE_DUMPS


def test_missing_canonical_run_raises_rather_than_using_the_stale_file(
    tmp_path: Path,
) -> None:
    """The stale file passes every strict gate, so it must not be a fallback.

    Its dump count is exactly EXPECTED_COVERAGE_DUMPS and its provenance is
    uniform, so nothing downstream would have flagged an 86/160 publication.
    """
    stale = _raw(*[_dump(f"d{i}", "crash") for i in range(EXPECTED_COVERAGE_DUMPS)])
    _write_coverage(tmp_path, ".", stale)

    assert _load_plugin_coverage_summary(tmp_path / "cv_results") is None


def test_explicit_results_dir_wins_over_the_canonical_run(tmp_path: Path) -> None:
    explicit = tmp_path / "explicit"
    explicit.mkdir()
    (explicit / "plugin_coverage.json").write_text(
        json.dumps(_raw(*[_dump(f"d{i}", "ok") for i in range(EXPECTED_COVERAGE_DUMPS)])),
        encoding="utf-8",
    )
    _write_coverage(
        tmp_path,
        CANONICAL_COVERAGE_RUN,
        _raw(*[_dump(f"z{i}", "crash") for i in range(EXPECTED_COVERAGE_DUMPS)]),
    )

    summary = _load_plugin_coverage_summary(explicit)
    assert summary is not None
    assert summary["total_ok"] == EXPECTED_COVERAGE_DUMPS


# --- strict gates -----------------------------------------------------------


def test_wrong_dump_count_raises(tmp_path: Path) -> None:
    _write_coverage(tmp_path, CANONICAL_COVERAGE_RUN, _raw(_dump("d0", "ok")))
    with pytest.raises(ValueError, match="expected"):
        _load_plugin_coverage_summary(tmp_path / "cv_results")


def test_mixed_isf_provenance_raises(tmp_path: Path) -> None:
    dumps = [_dump(f"d{i}", "ok", isf_suffix=".gt.isf.json")
             for i in range(EXPECTED_COVERAGE_DUMPS - 1)]
    dumps.append(_dump("leaked", "ok", isf_suffix=".isf.json"))
    _write_coverage(tmp_path, CANONICAL_COVERAGE_RUN, _raw(*dumps))
    with pytest.raises(ValueError, match="mix ground-truth"):
        _load_plugin_coverage_summary(tmp_path / "cv_results")


def test_substituted_isf_flag_raises(tmp_path: Path) -> None:
    dumps = [_dump(f"d{i}", "ok") for i in range(EXPECTED_COVERAGE_DUMPS)]
    dumps[0]["suffix_matched"] = False
    _write_coverage(tmp_path, CANONICAL_COVERAGE_RUN, _raw(*dumps))
    with pytest.raises(ValueError, match="substituted ISF"):
        _load_plugin_coverage_summary(tmp_path / "cv_results")


def test_stale_frozen_summary_raises(tmp_path: Path) -> None:
    target = _write_coverage(
        tmp_path,
        CANONICAL_COVERAGE_RUN,
        _raw(*[_dump(f"d{i}", "ok") for i in range(EXPECTED_COVERAGE_DUMPS)]),
    )
    (target / "plugin_coverage_summary.json").write_text(
        json.dumps({"num_dumps": EXPECTED_COVERAGE_DUMPS, "total_ok": 127,
                    "total_runs": 160}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="stale relative to"):
        _load_plugin_coverage_summary(tmp_path / "cv_results")
